// audit_client.cpp - see audit_client.h.

#include <ces/l2/audit_client.h>

#include <ces/buffer.h>
#include <ces/cesplex/session.h>
#include <ces/ramfilestore.h>
#include <ces/types.h>

#include <boost/json.hpp>

#include <chrono>
#include <cstdint>
#include <cstring>
#include <string>

namespace ces {

namespace json = boost::json;

namespace {

constexpr uint8_t kVerbAuditCaps = 1;
constexpr uint8_t kVerbAuditRun  = 2;
constexpr const char* kAuditProto = "/ces/audit/1";
constexpr size_t kMaxReplyJsonBytes = 65536;

bool jsonGetU64(const json::object& obj, const char* key, uint64_t& out) {
  auto* v = obj.if_contains(key);
  if (!v) return false;
  if (v->is_uint64()) {
    out = v->as_uint64();
    return true;
  }
  if (v->is_int64() && v->as_int64() >= 0) {
    out = static_cast<uint64_t>(v->as_int64());
    return true;
  }
  return false;
}

bool verifyBodyHash(const ces::Bytes& respPre, const ces::Bytes& body) {
  if (respPre.size() < 4 + 32) return false;
  minx::Hash got = ces::sha256(body.data(), body.size());
  return std::memcmp(got.data(), respPre.data() + 4, 32) == 0;
}

}  // namespace

class CesAuditClient::Impl {
 public:
  CesPlexClient owned;
  CesPlexChannel* chan = nullptr;
};

CesAuditClient::CesAuditClient() : impl_(std::make_unique<Impl>()) {}
CesAuditClient::~CesAuditClient() = default;

uint8_t CesAuditClient::connect(const std::string& host, uint16_t rpcPort,
                                const KeyPair& signerKey) {
  uint8_t rc = impl_->owned.connect(host, rpcPort, kAuditProto, signerKey);
  impl_->chan = rc == CES_OK ? impl_->owned.channel() : nullptr;
  return rc;
}

void CesAuditClient::attach(CesPlexChannel& channel) { impl_->chan = &channel; }

void CesAuditClient::disconnect() {
  if (impl_->chan && impl_->chan != impl_->owned.channel()) {
    impl_->chan->close();
  }
  impl_->owned.disconnect();
  impl_->chan = nullptr;
}

void CesAuditClient::setServerPubkey(const minx::Hash& pk) {
  if (impl_->chan) impl_->chan->setServerPubkey(pk);
  else impl_->owned.setServerPubkey(pk);
}

uint8_t CesAuditClient::caps(std::string& outJson) {
  outJson.clear();
  if (!impl_->chan) return CES_ERROR_INTERNAL;
  ces::Bytes pre;
  ces::Buffer::put<uint32_t>(pre, CES_NONCELESS);
  auto env = impl_->chan->buildEnvelope(kVerbAuditCaps, pre);

  ces::Bytes respPre, respBody;
  uint8_t rc = impl_->chan->driveVerb(
      kVerbAuditCaps, env, /*fixedPre=*/4 + 32, nullptr,
      [](const ces::Bytes& p) -> uint64_t {
        uint32_t n = ces::Buffer::peek<uint32_t>(p.data());
        return n <= kMaxReplyJsonBytes ? n : 0;
      },
      {}, respPre, respBody);
  if (rc != CES_OK) return rc;
  if (respPre.size() < 4 + 32 ||
      ces::Buffer::peek<uint32_t>(respPre.data()) > kMaxReplyJsonBytes ||
      !verifyBodyHash(respPre, respBody)) {
    disconnect();
    return CES_ERROR_INTERNAL;
  }
  outJson.assign(respBody.begin(), respBody.end());
  return CES_OK;
}

uint8_t CesAuditClient::run(const std::string& script,
                            AuditRunReply& outReply) {
  outReply = {};
  if (!impl_->chan) return CES_ERROR_INTERNAL;
  if (script.empty() || script.size() > UINT32_MAX) return CES_ERROR_BAD_INPUT;

  ces::Bytes body(script.begin(), script.end());
  minx::Hash scriptHash = ces::sha256(body.data(), body.size());
  ces::Bytes pre;
  ces::Buffer::put<uint32_t>(pre, CES_NONCELESS);
  ces::Buffer::put<uint32_t>(pre, static_cast<uint32_t>(body.size()));
  pre.insert(pre.end(), scriptHash.begin(), scriptHash.end());
  auto env = impl_->chan->buildEnvelope(kVerbAuditRun, pre);

  ces::Bytes respPre, respBody;
  uint8_t rc = impl_->chan->driveStreamVerb(
      kVerbAuditRun, env, body,
      [&](const ces::Bytes& frame) -> bool {
        if (frame.size() > kMaxReplyJsonBytes ||
            respBody.size() > kMaxReplyJsonBytes - frame.size()) {
          return false;
        }
        respBody.insert(respBody.end(), frame.begin(), frame.end());
        return true;
      },
      std::chrono::seconds(60), std::chrono::seconds(360),
      /*respFixedPreambleLen=*/4 + 32, respPre);
  if (rc != CES_OK) {
    // Server uses finishAndClose() on shutdown or undrained >256 KiB scripts;
    // mark dirty so the next call reselects cleanly without a spurious error.
    if (rc == CES_ERROR_DISABLED ||
        (rc == CES_ERROR_BAD_INPUT && body.size() > 256u * 1024)) {
      impl_->chan->markDirty();
    }
    return rc;
  }
  if (respPre.size() < 4 + 32 ||
      ces::Buffer::peek<uint32_t>(respPre.data()) != respBody.size() ||
      !verifyBodyHash(respPre, respBody)) {
    disconnect();
    return CES_ERROR_INTERNAL;
  }

  outReply.rawJson.assign(respBody.begin(), respBody.end());
  boost::system::error_code ec;
  json::value val = json::parse(outReply.rawJson, ec);
  if (ec || !val.is_object()) {
    disconnect();
    return CES_ERROR_INTERNAL;
  }
  const auto& obj = val.as_object();
  if (auto* v = obj.if_contains("ok"); v && v->is_bool())
    outReply.ok = v->as_bool();
  if (auto* v = obj.if_contains("error"); v && v->is_string())
    outReply.error = std::string(v->as_string());
  if (auto* v = obj.if_contains("submitted"); v && v->is_bool())
    outReply.submitted = v->as_bool();
  uint64_t tmpU64 = 0;
  if (jsonGetU64(obj, "status", tmpU64)) {
    if (tmpU64 > 255) {
      disconnect();
      return CES_ERROR_INTERNAL;
    }
    outReply.innerStatus = static_cast<uint8_t>(tmpU64);
  }
  if (auto* v = obj.if_contains("verdict"); v && v->is_string())
    outReply.verdict = std::string(v->as_string());
  if (auto* v = obj.if_contains("action"); v && v->is_string())
    outReply.action = std::string(v->as_string());
  if (auto* v = obj.if_contains("stage"); v && v->is_string())
    outReply.stage = std::string(v->as_string());
  if (auto* v = obj.if_contains("cached"); v && v->is_bool())
    outReply.cached = v->as_bool();
  if (jsonGetU64(obj, "charged", tmpU64))
    outReply.charged = tmpU64;
  if (jsonGetU64(obj, "files_acted", tmpU64)) {
    if (tmpU64 > UINT32_MAX) {
      disconnect();
      return CES_ERROR_INTERNAL;
    }
    outReply.filesActed = static_cast<uint32_t>(tmpU64);
  }
  if (auto* v = obj.if_contains("detail"); v && v->is_string())
    outReply.detail = std::string(v->as_string());
  return CES_OK;
}

}  // namespace ces
