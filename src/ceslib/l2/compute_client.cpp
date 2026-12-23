// compute_client.cpp - CesComputeClient.
//
// A thin verb layer over a CesPlexChannel (see cesplex/session.h) — the
// shared CesPlex client protocol. Each method is just the verb's preamble
// building + response parsing; the channel drives the wire on whatever
// transport it was handed (connect() = owned socket, attach() = external).

#include <ces/l2/compute_client.h>
#include <ces/cesplex/session.h>
#include <ces/buffer.h>
#include <ces/ramfilestore.h> // ces::sha256
#include <ces/types.h>

#include <cstdint>
#include <cstring>
#include <functional>
#include <vector>

namespace ces {

namespace {

constexpr uint8_t kVerbLaunch         = 0x01;
constexpr uint8_t kVerbKill           = 0x02;
constexpr uint8_t kVerbList           = 0x03;
constexpr uint8_t kVerbStat           = 0x04;
constexpr uint8_t kVerbInstances      = 0x05;
constexpr uint8_t kVerbCall           = 0x06;
constexpr uint8_t kVerbResolve        = 0x07;
constexpr uint8_t kVerbServiceCreate  = 0x08;
constexpr uint8_t kVerbServiceUpdate  = 0x09;
constexpr uint8_t kVerbServiceStart   = 0x0a;
constexpr uint8_t kVerbServiceStop    = 0x0b;
constexpr uint8_t kVerbServiceList    = 0x0c;
constexpr uint8_t kVerbServiceDestroy = 0x0d;
constexpr uint8_t kVerbCallByName     = 0x0e;

constexpr uint8_t kSvcCreateFlagPin       = 0x01;
constexpr uint8_t kSvcCreateFlagUnpin     = 0x02;
constexpr uint8_t kSvcCreateFlagAutoStart = 0x04;

constexpr uint16_t kSvcUpdateMaskCode        = 0x0001;
constexpr uint16_t kSvcUpdateMaskCodeSha256  = 0x0002;
constexpr uint16_t kSvcUpdateMaskPin         = 0x0004;
constexpr uint16_t kSvcUpdateMaskUnpin       = 0x0008;
constexpr uint16_t kSvcUpdateMaskWakePolicy  = 0x0010;
constexpr uint16_t kSvcUpdateMaskIdleSleepS  = 0x0020;
constexpr uint16_t kSvcUpdateMaskTier        = 0x0040;
constexpr uint16_t kSvcUpdateMaskMemMax      = 0x0080;
constexpr uint16_t kSvcUpdateMaskRestart     = 0x0100;

constexpr uint32_t kMaxVarRespBytes = 4 * 1024 * 1024;

constexpr const char* kComputeProto = "/ces/compute/1";

void putStr16(ces::Bytes& out, const std::string& s) {
  ces::Buffer::put<uint16_t>(out, static_cast<uint16_t>(s.size()));
  out.insert(out.end(),
             reinterpret_cast<const uint8_t*>(s.data()),
             reinterpret_cast<const uint8_t*>(s.data()) + s.size());
}

std::string getStr16(ces::Buffer& buf) {
  uint16_t n = buf.get<uint16_t>();
  return n > 0 ? buf.getBytes<std::string>(n) : std::string();
}

uint8_t driveVarVerb(CesPlexChannel& chan, uint8_t verb,
                     const minx::Bytes& env, ces::Bytes& outBody) {
  outBody.clear();
  auto reader = [&chan](ces::Bytes& preamble) -> bool {
    if (preamble.size() < 4) return false;
    uint32_t len = ces::Buffer::peek<uint32_t>(preamble.data());
    if (len > kMaxVarRespBytes) return false;
    if (len == 0) return true;
    ces::Bytes tail;
    if (!chan.readExact(tail, len)) return false;
    preamble.insert(preamble.end(), tail.begin(), tail.end());
    return true;
  };
  ces::Bytes full;
  uint8_t rc = chan.driveVerb(verb, env, /*fixedPre=*/4, reader, full);
  if (rc != CES_OK) return rc;
  if (full.size() < 4) return CES_ERROR_INTERNAL;
  outBody.assign(full.begin() + 4, full.end());
  return CES_OK;
}

// Parse a STAT response preamble: after the 72-byte fixed header
// (id | started_at | file_balance | cpu_bp | rss_bytes | client_port |
// rpc_port | program_pubkey) comes u16 name_len + name. Pulls the variable
// tail off the channel.
uint8_t statVariableReader(CesPlexChannel& chan,
                           CesComputeClient::InstanceInfo& out,
                           ces::Bytes& preamble) {
  ces::Bytes lenBuf;
  if (!chan.readExact(lenBuf, 2)) return CES_ERROR_INTERNAL;
  preamble.insert(preamble.end(), lenBuf.begin(), lenBuf.end());
  uint16_t nameLen = ces::Buffer::peek<uint16_t>(lenBuf.data());
  ces::Bytes nameBuf;
  if (nameLen > 0) {
    if (!chan.readExact(nameBuf, nameLen)) return CES_ERROR_INTERNAL;
    preamble.insert(preamble.end(), nameBuf.begin(), nameBuf.end());
  }
  out.pid     = ces::Buffer::peek<uint64_t>(preamble.data());
  out.startedAtUs    = ces::Buffer::peek<uint64_t>(preamble.data() + 8);
  out.fileBalance    = ces::Buffer::peek<uint64_t>(preamble.data() + 16);
  out.cpuBasisPoints = ces::Buffer::peek<uint32_t>(preamble.data() + 24);
  out.rssBytes       = ces::Buffer::peek<uint64_t>(preamble.data() + 28);
  out.clientPort     = ces::Buffer::peek<uint16_t>(preamble.data() + 36);
  out.rpcPort        = ces::Buffer::peek<uint16_t>(preamble.data() + 38);
  std::memcpy(out.programPubkey.data(), preamble.data() + 40, 32);
  out.sourceName.assign(nameBuf.begin(), nameBuf.end());
  return CES_OK;
}

} // namespace

class CesComputeClient::Impl {
public:
  // See CesFileClient::Impl: `owned` drives connect(); in attach() mode
  // `chan` points at a channel the caller owns. The verb codec rides `chan`.
  CesPlexClient owned;
  CesPlexChannel* chan = nullptr;
};

CesComputeClient::CesComputeClient() : impl_(std::make_unique<Impl>()) {}
CesComputeClient::~CesComputeClient() = default;

uint8_t CesComputeClient::connect(const std::string& host, uint16_t rpcPort,
                                  const KeyPair& signerKey) {
  uint8_t rc = impl_->owned.connect(host, rpcPort, kComputeProto, signerKey);
  impl_->chan = rc == CES_OK ? impl_->owned.channel() : nullptr;
  return rc;
}

// Drive verbs over a channel the caller owns + has already select()ed.
// Mutually exclusive with connect().
void CesComputeClient::attach(CesPlexChannel& channel) {
  impl_->chan = &channel;
}

void CesComputeClient::disconnect() {
  impl_->owned.disconnect();
  impl_->chan = nullptr;
}

void CesComputeClient::_testSetNopEvery(std::chrono::milliseconds every) {
  if (impl_->chan) impl_->chan->_testSetNopEvery(every);
}

void CesComputeClient::cancel() {
  if (impl_->chan) impl_->chan->cancel();
}

void CesComputeClient::setServerPubkey(const minx::Hash& pk) {
  if (impl_->chan) impl_->chan->setServerPubkey(pk);
  else impl_->owned.setServerPubkey(pk);
}

uint8_t CesComputeClient::launch(const std::string& name,
                                 uint64_t& outInstanceId,
                                 uint64_t& outStartedAtUs) {
  ces::Bytes pre;
  ces::Buffer::put<uint32_t>(pre, CES_NONCELESS);
  ces::Buffer::put<uint16_t>(pre, static_cast<uint16_t>(name.size()));
  pre.insert(pre.end(), name.begin(), name.end());
  auto env = impl_->chan->buildEnvelope(kVerbLaunch, pre);

  ces::Bytes resp;
  uint8_t rc = impl_->chan->driveVerb(kVerbLaunch, env, /*fixedPre=*/16,
                                     nullptr, resp);
  if (rc != CES_OK) return rc;
  outInstanceId  = ces::Buffer::peek<uint64_t>(resp.data());
  outStartedAtUs = ces::Buffer::peek<uint64_t>(resp.data() + 8);
  return CES_OK;
}

uint8_t CesComputeClient::kill(uint64_t pid) {
  ces::Bytes pre;
  ces::Buffer::put<uint32_t>(pre, CES_NONCELESS);
  ces::Buffer::put<uint64_t>(pre, pid);
  auto env = impl_->chan->buildEnvelope(kVerbKill, pre);

  ces::Bytes resp;
  return impl_->chan->driveVerb(kVerbKill, env, /*fixedPre=*/0, nullptr, resp);
}

uint8_t CesComputeClient::list(std::vector<InstanceInfo>& out) {
  ces::Bytes pre;
  ces::Buffer::put<uint32_t>(pre, CES_NONCELESS);
  auto env = impl_->chan->buildEnvelope(kVerbList, pre);

  out.clear();
  // Variable preamble: read u32 count, then count × entries.
  auto readVariable = [&](ces::Bytes& preamble) -> bool {
    ces::Bytes countBuf;
    if (!impl_->chan->readExact(countBuf, 4)) return false;
    preamble.insert(preamble.end(), countBuf.begin(), countBuf.end());
    uint32_t count = ces::Buffer::peek<uint32_t>(countBuf.data());
    for (uint32_t i = 0; i < count; ++i) {
      ces::Bytes header;
      if (!impl_->chan->readExact(header, sizeof(uint64_t) + sizeof(uint16_t)))
        return false;
      preamble.insert(preamble.end(), header.begin(), header.end());
      uint16_t nameLen = ces::Buffer::peek<uint16_t>(header.data() + 8);
      ces::Bytes nameBuf;
      if (nameLen > 0) {
        if (!impl_->chan->readExact(nameBuf, nameLen)) return false;
        preamble.insert(preamble.end(), nameBuf.begin(), nameBuf.end());
      }
      // Per-entry trailer: startedAtUs | fileBalance | cpuBp | rssBytes |
      // client_port | rpc_port | program_pubkey.
      ces::Bytes tail;
      if (!impl_->chan->readExact(tail, sizeof(uint64_t) + sizeof(uint64_t)
                                          + sizeof(uint32_t) + sizeof(uint64_t)
                                          + sizeof(uint16_t) + sizeof(uint16_t)
                                          + 32))
        return false;
      preamble.insert(preamble.end(), tail.begin(), tail.end());

      InstanceInfo info;
      info.pid     = ces::Buffer::peek<uint64_t>(header.data());
      info.sourceName.assign(nameBuf.begin(), nameBuf.end());
      info.startedAtUs    = ces::Buffer::peek<uint64_t>(tail.data());
      info.fileBalance    = ces::Buffer::peek<uint64_t>(tail.data() + 8);
      info.cpuBasisPoints = ces::Buffer::peek<uint32_t>(tail.data() + 16);
      info.rssBytes       = ces::Buffer::peek<uint64_t>(tail.data() + 20);
      info.clientPort     = ces::Buffer::peek<uint16_t>(tail.data() + 28);
      info.rpcPort        = ces::Buffer::peek<uint16_t>(tail.data() + 30);
      std::memcpy(info.programPubkey.data(), tail.data() + 32, 32);
      out.push_back(std::move(info));
    }
    return true;
  };

  ces::Bytes resp;
  uint8_t rc = impl_->chan->driveVerb(kVerbList, env, /*fixedPre=*/0,
                                     readVariable, resp);
  if (rc != CES_OK) out.clear();
  return rc;
}

uint8_t CesComputeClient::stat(uint64_t pid, InstanceInfo& out) {
  ces::Bytes pre;
  ces::Buffer::put<uint32_t>(pre, CES_NONCELESS);
  ces::Buffer::put<uint64_t>(pre, pid);
  auto env = impl_->chan->buildEnvelope(kVerbStat, pre);

  out = InstanceInfo{};
  auto reader = [this, &out](ces::Bytes& preamble) -> bool {
    return statVariableReader(*impl_->chan, out, preamble) == CES_OK;
  };
  ces::Bytes resp;
  return impl_->chan->driveVerb(kVerbStat, env, /*fixedPre=*/72, reader, resp);
}

uint8_t CesComputeClient::instances(const std::string& path,
                                    std::vector<InstanceInfo>& out) {
  ces::Bytes pre;
  ces::Buffer::put<uint32_t>(pre, CES_NONCELESS);
  ces::Buffer::put<uint16_t>(pre, static_cast<uint16_t>(path.size()));
  pre.insert(pre.end(), path.begin(), path.end());
  auto env = impl_->chan->buildEnvelope(kVerbInstances, pre);

  out.clear();
  // Variable preamble: read u32 count, then count × fixed 64-byte entries:
  // id | started_at | cpu_bp | rss_bytes | client_port | rpc_port |
  // program_pubkey.
  auto reader = [this, &out, path](ces::Bytes& preamble) -> bool {
    ces::Bytes countBuf;
    if (!impl_->chan->readExact(countBuf, 4)) return false;
    preamble.insert(preamble.end(), countBuf.begin(), countBuf.end());
    uint32_t count = ces::Buffer::peek<uint32_t>(countBuf.data());
    // Don't pre-allocate on a server-declared count; a hostile value would OOM.
    // The loop self-limits: readExact fails once the real entries run out.
    out.reserve(count < 65536 ? count : 65536);
    for (uint32_t i = 0; i < count; ++i) {
      ces::Bytes e;
      if (!impl_->chan->readExact(e, 64)) return false;
      preamble.insert(preamble.end(), e.begin(), e.end());
      InstanceInfo info;
      info.pid     = ces::Buffer::peek<uint64_t>(e.data());
      info.startedAtUs    = ces::Buffer::peek<uint64_t>(e.data() + 8);
      info.cpuBasisPoints = ces::Buffer::peek<uint32_t>(e.data() + 16);
      info.rssBytes       = ces::Buffer::peek<uint64_t>(e.data() + 20);
      info.clientPort     = ces::Buffer::peek<uint16_t>(e.data() + 28);
      info.rpcPort        = ces::Buffer::peek<uint16_t>(e.data() + 30);
      std::memcpy(info.programPubkey.data(), e.data() + 32, 32);
      info.sourceName     = path;  // the query key, echoed for convenience
      out.push_back(std::move(info));
    }
    return true;
  };
  ces::Bytes resp;
  uint8_t rc = impl_->chan->driveVerb(kVerbInstances, env, /*fixedPre=*/0,
                                     reader, resp);
  if (rc != CES_OK) out.clear();
  return rc;
}

uint8_t CesComputeClient::call(uint64_t pid, uint64_t value,
                               const ces::Bytes& memo, ces::Bytes& reply) {
  if (memo.size() > CES_L2_CALL_MAX_MEMO) return CES_ERROR_BAD_INPUT;
  // The memo rides as the request body (hash-committed in the preamble, like
  // file WRITE), so it is not packet-bounded.
  minx::Hash memoHash = ces::sha256(memo.data(), memo.size());
  ces::Bytes pre;
  ces::Buffer::put<uint32_t>(pre, CES_NONCELESS);
  ces::Buffer::put<uint64_t>(pre, pid);
  ces::Buffer::put<uint64_t>(pre, value);
  ces::Buffer::put<uint32_t>(pre, static_cast<uint32_t>(memo.size()));
  pre.insert(pre.end(), memoHash.begin(), memoHash.end());
  auto env = impl_->chan->buildEnvelope(kVerbCall, pre);

  reply.clear();
  // Reply framing: [u32 len][32 sha256(reply)] fixed preamble + `len` reply
  // bytes as the body. The body follows the response's signed tail, so it
  // rides respBodyLen, not the preamble reader. The declared length is capped
  // at CES_L2_CALL_MAX_REPLY so a hostile or buggy server can't make us
  // allocate an unbounded response (the server truncates to the same cap).
  constexpr size_t kCallRespPre = sizeof(uint32_t) + 32;
  auto bodyLen = [](const ces::Bytes& preamble) -> uint64_t {
    if (preamble.size() < kCallRespPre) return 0;
    uint64_t declared = ces::Buffer::peek<uint32_t>(preamble.data());
    return declared < CES_L2_CALL_MAX_REPLY ? declared : CES_L2_CALL_MAX_REPLY;
  };
  ces::Bytes outPre;
  uint8_t rc = impl_->chan->driveVerb(kVerbCall, env, /*fixedPre=*/kCallRespPre,
                                     /*readVariablePreamble=*/nullptr, bodyLen,
                                     /*extraBodyToSend=*/memo, outPre, reply,
                                     /*untilClosed=*/true);
  if (rc != CES_OK) { reply.clear(); return rc; }
  // The response sig covers only the preamble; the digest in it is what
  // authenticates the reply bytes.
  minx::Hash gotHash = ces::sha256(reply.data(), reply.size());
  if (outPre.size() < kCallRespPre ||
      std::memcmp(gotHash.data(), outPre.data() + sizeof(uint32_t), 32) != 0) {
    reply.clear();
    return CES_ERROR_INTERNAL;
  }
  return CES_OK;
}

uint8_t CesComputeClient::resolve(const std::string& target,
                                  ServiceResolveInfo& out) {
  out = ServiceResolveInfo{};
  if (target.empty() || target.size() > 512) return CES_ERROR_BAD_NAME;
  ces::Bytes pre;
  ces::Buffer::put<uint32_t>(pre, CES_NONCELESS);
  putStr16(pre, target);
  auto env = impl_->chan->buildEnvelope(kVerbResolve, pre);

  ces::Bytes body;
  uint8_t rc = driveVarVerb(*impl_->chan, kVerbResolve, env, body);
  if (rc != CES_OK) return rc;
  try {
    ces::Buffer buf(std::move(body));
    out.exists          = buf.get<uint8_t>() != 0;
    out.state           = buf.get<uint8_t>();
    out.isService       = buf.get<uint8_t>() != 0;
    out.path            = getStr16(buf);
    out.codePath        = getStr16(buf);
    out.codeSha256      = buf.get<std::array<uint8_t, 32>>();
    out.ownerPubkey     = buf.get<std::array<uint8_t, 32>>();
    out.programPubkey   = buf.get<std::array<uint8_t, 32>>();
    out.pid             = buf.get<uint64_t>();
    out.rpcPort         = buf.get<uint16_t>();
    out.plexPort        = buf.get<uint16_t>();
    out.acceptsConn     = buf.get<uint8_t>() != 0;
    out.startedAtUs     = buf.get<uint64_t>();
    out.wakePolicy      = buf.get<uint8_t>();
    out.idleSleepS      = buf.get<uint32_t>();
    out.tier            = buf.get<uint8_t>();
    out.memMax          = buf.get<uint64_t>();
    out.manifestName    = getStr16(buf);
    out.manifestVersion = getStr16(buf);
    out.manifestDesc    = getStr16(buf);
    out.redirect        = getStr16(buf);
    // An older server ends the reply here.
    if (buf.remaining() >= out.runningCodeSha256.size())
      out.runningCodeSha256 = buf.get<std::array<uint8_t, 32>>();
    if (buf.remaining() >= 2) {
      out.canWake    = buf.get<uint8_t>() != 0;
      out.lowBalance = buf.get<uint8_t>() != 0;
    } else if (out.exists && out.redirect.empty()) {
      out.canWake = true;
      out.lowBalance = false;
    }
  } catch (const std::out_of_range&) {
    return CES_ERROR_INTERNAL;
  }
  return CES_OK;
}

uint8_t CesComputeClient::serviceCreate(const ServiceCreateParams& p,
                                        ServiceCreateResult& out) {
  out = ServiceCreateResult{};
  if (p.path.empty() || p.path.size() > 512 ||
      p.codePath.empty() || p.codePath.size() > 512) {
    return CES_ERROR_BAD_NAME;
  }
  uint8_t flags = 0;
  if (p.pinCode)   flags |= kSvcCreateFlagPin;
  if (p.unpinCode) flags |= kSvcCreateFlagUnpin;
  if (p.autoStart) flags |= kSvcCreateFlagAutoStart;

  ces::Bytes pre;
  ces::Buffer::put<uint32_t>(pre, CES_NONCELESS);
  putStr16(pre, p.path);
  putStr16(pre, p.codePath);
  pre.insert(pre.end(), p.codeSha256.begin(), p.codeSha256.end());
  pre.push_back(flags);
  ces::Buffer::put<uint64_t>(pre, p.initialDeposit);
  pre.push_back(p.wakePolicy);
  ces::Buffer::put<uint32_t>(pre, p.idleSleepS);
  pre.push_back(p.tier);
  ces::Buffer::put<uint64_t>(pre, p.memMax);
  auto env = impl_->chan->buildEnvelope(kVerbServiceCreate, pre);

  ces::Bytes body;
  uint8_t rc = driveVarVerb(*impl_->chan, kVerbServiceCreate, env, body);
  if (rc != CES_OK) return rc;
  try {
    ces::Buffer buf(std::move(body));
    out.programPubkey = buf.get<std::array<uint8_t, 32>>();
    out.codeSha256    = buf.get<std::array<uint8_t, 32>>();
    out.balance       = buf.get<uint64_t>();
    out.costDebited   = buf.get<uint64_t>();
    out.pid           = buf.get<uint64_t>();
    out.startedAtUs   = buf.get<uint64_t>();
  } catch (const std::out_of_range&) {
    return CES_ERROR_INTERNAL;
  }
  return CES_OK;
}

uint8_t CesComputeClient::serviceUpdate(const ServiceUpdateParams& p,
                                        ServiceUpdateResult& out) {
  out = ServiceUpdateResult{};
  if (p.target.empty() || p.target.size() > 512 || p.codePath.size() > 512)
    return CES_ERROR_BAD_NAME;
  uint16_t mask = 0;
  if (p.updateCode)       mask |= kSvcUpdateMaskCode;
  if (p.updateCodeSha256) mask |= kSvcUpdateMaskCodeSha256;
  if (p.pinCode)          mask |= kSvcUpdateMaskPin;
  if (p.unpinCode)        mask |= kSvcUpdateMaskUnpin;
  if (p.updateWakePolicy) mask |= kSvcUpdateMaskWakePolicy;
  if (p.updateIdleSleepS) mask |= kSvcUpdateMaskIdleSleepS;
  if (p.updateTier)       mask |= kSvcUpdateMaskTier;
  if (p.updateMemMax)     mask |= kSvcUpdateMaskMemMax;
  if (p.restart)          mask |= kSvcUpdateMaskRestart;

  ces::Bytes pre;
  ces::Buffer::put<uint32_t>(pre, CES_NONCELESS);
  putStr16(pre, p.target);
  ces::Buffer::put<uint16_t>(pre, mask);
  putStr16(pre, p.codePath);
  pre.insert(pre.end(), p.codeSha256.begin(), p.codeSha256.end());
  pre.push_back(p.wakePolicy);
  ces::Buffer::put<uint32_t>(pre, p.idleSleepS);
  pre.push_back(p.tier);
  ces::Buffer::put<uint64_t>(pre, p.memMax);
  auto env = impl_->chan->buildEnvelope(kVerbServiceUpdate, pre);

  ces::Bytes body;
  uint8_t rc = driveVarVerb(*impl_->chan, kVerbServiceUpdate, env, body);
  if (rc != CES_OK) return rc;
  try {
    ces::Buffer buf(std::move(body));
    out.codeSha256  = buf.get<std::array<uint8_t, 32>>();
    out.pid         = buf.get<uint64_t>();
    out.startedAtUs = buf.get<uint64_t>();
    out.wakePolicy  = buf.get<uint8_t>();
    out.idleSleepS  = buf.get<uint32_t>();
    out.tier        = buf.get<uint8_t>();
    out.memMax      = buf.get<uint64_t>();
  } catch (const std::out_of_range&) {
    return CES_ERROR_INTERNAL;
  }
  return CES_OK;
}

uint8_t CesComputeClient::serviceStart(const std::string& target,
                                       uint64_t& outPid,
                                       uint64_t& outStartedAtUs) {
  outPid = 0; outStartedAtUs = 0;
  if (target.empty() || target.size() > 512) return CES_ERROR_BAD_NAME;
  ces::Bytes pre;
  ces::Buffer::put<uint32_t>(pre, CES_NONCELESS);
  putStr16(pre, target);
  auto env = impl_->chan->buildEnvelope(kVerbServiceStart, pre);

  ces::Bytes resp;
  uint8_t rc = impl_->chan->driveVerb(kVerbServiceStart, env, /*fixedPre=*/16,
                                      nullptr, resp);
  if (rc != CES_OK) return rc;
  outPid         = ces::Buffer::peek<uint64_t>(resp.data());
  outStartedAtUs = ces::Buffer::peek<uint64_t>(resp.data() + 8);
  return CES_OK;
}

uint8_t CesComputeClient::serviceStop(const std::string& target,
                                      bool& outWasRunning) {
  outWasRunning = false;
  if (target.empty() || target.size() > 512) return CES_ERROR_BAD_NAME;
  ces::Bytes pre;
  ces::Buffer::put<uint32_t>(pre, CES_NONCELESS);
  putStr16(pre, target);
  auto env = impl_->chan->buildEnvelope(kVerbServiceStop, pre);

  ces::Bytes resp;
  uint8_t rc = impl_->chan->driveVerb(kVerbServiceStop, env, /*fixedPre=*/1,
                                      nullptr, resp);
  if (rc != CES_OK) return rc;
  outWasRunning = !resp.empty() && resp[0] != 0;
  return CES_OK;
}

uint8_t CesComputeClient::serviceList(std::vector<ServiceInfo>& out) {
  out.clear();
  ces::Bytes pre;
  ces::Buffer::put<uint32_t>(pre, CES_NONCELESS);
  auto env = impl_->chan->buildEnvelope(kVerbServiceList, pre);

  ces::Bytes body;
  uint8_t rc = driveVarVerb(*impl_->chan, kVerbServiceList, env, body);
  if (rc != CES_OK) return rc;
  try {
    ces::Buffer buf(std::move(body));
    uint32_t count = buf.get<uint32_t>();
    out.reserve(count < 65536 ? count : 65536);
    for (uint32_t i = 0; i < count; ++i) {
      ServiceInfo info;
      info.path           = getStr16(buf);
      info.codePath       = getStr16(buf);
      info.codeSha256     = buf.get<std::array<uint8_t, 32>>();
      info.programPubkey  = buf.get<std::array<uint8_t, 32>>();
      info.state          = buf.get<uint8_t>();
      info.pid            = buf.get<uint64_t>();
      info.balance        = buf.get<uint64_t>();
      info.startedAtUs    = buf.get<uint64_t>();
      info.cpuBasisPoints = buf.get<uint32_t>();
      info.rssBytes       = buf.get<uint64_t>();
      info.rpcPort        = buf.get<uint16_t>();
      info.wakePolicy     = buf.get<uint8_t>();
      info.idleSleepS     = buf.get<uint32_t>();
      info.tier           = buf.get<uint8_t>();
      info.memMax         = buf.get<uint64_t>();
      out.push_back(std::move(info));
    }
  } catch (const std::out_of_range&) {
    out.clear();
    return CES_ERROR_INTERNAL;
  }
  return CES_OK;
}

uint8_t CesComputeClient::serviceDestroy(const std::string& target,
                                         uint64_t& outRefunded) {
  outRefunded = 0;
  if (target.empty() || target.size() > 512) return CES_ERROR_BAD_NAME;
  ces::Bytes pre;
  ces::Buffer::put<uint32_t>(pre, CES_NONCELESS);
  putStr16(pre, target);
  auto env = impl_->chan->buildEnvelope(kVerbServiceDestroy, pre);

  ces::Bytes resp;
  uint8_t rc = impl_->chan->driveVerb(kVerbServiceDestroy, env, /*fixedPre=*/8,
                                      nullptr, resp);
  if (rc != CES_OK) return rc;
  outRefunded = ces::Buffer::peek<uint64_t>(resp.data());
  return CES_OK;
}

uint8_t CesComputeClient::callByName(const std::string& target, uint64_t value,
                                     const ces::Bytes& memo,
                                     ces::Bytes& reply) {
  if (target.empty() || target.size() > 512) return CES_ERROR_BAD_NAME;
  if (memo.size() > CES_L2_CALL_MAX_MEMO) return CES_ERROR_BAD_INPUT;
  minx::Hash memoHash = ces::sha256(memo.data(), memo.size());
  ces::Bytes pre;
  ces::Buffer::put<uint32_t>(pre, CES_NONCELESS);
  putStr16(pre, target);
  ces::Buffer::put<uint64_t>(pre, value);
  ces::Buffer::put<uint32_t>(pre, static_cast<uint32_t>(memo.size()));
  pre.insert(pre.end(), memoHash.begin(), memoHash.end());
  auto env = impl_->chan->buildEnvelope(kVerbCallByName, pre);

  reply.clear();
  constexpr size_t kCallRespPre = sizeof(uint32_t) + 32;
  auto bodyLen = [](const ces::Bytes& preamble) -> uint64_t {
    if (preamble.size() < kCallRespPre) return 0;
    uint64_t declared = ces::Buffer::peek<uint32_t>(preamble.data());
    return declared < CES_L2_CALL_MAX_REPLY ? declared : CES_L2_CALL_MAX_REPLY;
  };
  ces::Bytes outPre;
  uint8_t rc = impl_->chan->driveVerb(kVerbCallByName, env,
                                      /*fixedPre=*/kCallRespPre,
                                      /*readVariablePreamble=*/nullptr, bodyLen,
                                      /*extraBodyToSend=*/memo, outPre, reply,
                                      /*untilClosed=*/true);
  if (rc != CES_OK) { reply.clear(); return rc; }
  minx::Hash gotHash = ces::sha256(reply.data(), reply.size());
  if (outPre.size() < kCallRespPre ||
      std::memcmp(gotHash.data(), outPre.data() + sizeof(uint32_t), 32) != 0) {
    reply.clear();
    return CES_ERROR_INTERNAL;
  }
  return CES_OK;
}

} // namespace ces
