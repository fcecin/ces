#include "rpc/methods.h"

#include "common.h"
#include "disk_file.h"
#include "platform.h"

#include <ces/alias.h>
#include <ces/account.h>
#include <ces/util/hex.h>

#include <cryptopp/base64.h>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <limits>
#include <optional>
#include <thread>

namespace ces::rpc {

namespace json = boost::json;

std::atomic<bool> stopMining{false};

namespace {

// The largest file in a reply line. A larger one goes to "out_path".
constexpr uint64_t kMaxInlineFile = 12ull * 1024 * 1024;
constexpr uint64_t kMaxLuaHttpRequest = 8ull * 1024 * 1024;
constexpr uint64_t kDefaultLuaHttpMaxResponse = 8ull * 1024 * 1024;
// Keep base64-encoded response + JSON envelope strictly under the 16 MiB line limit.
constexpr uint64_t kMaxLuaHttpMaxResponse = kMaxInlineFile - 4096;
constexpr size_t kMaxLuaAttachTargetLen = 512;
constexpr size_t kMaxStorePath = 512;     // the server's limit for a file name
constexpr size_t kMaxDestServer = 255;    // CesCrossTransfer has one byte for it

[[noreturn]] void badParams(const std::string& why) {
  throw RpcError("BAD_PARAMS", true, why);
}

// Length of the UTF-8 character at s[i], or 0 when the bytes there are not one.
size_t utf8Len(std::string_view s, size_t i) {
  const auto at = [&](size_t k) { return static_cast<unsigned char>(s[k]); };
  const unsigned char c = at(i);
  if (c < 0x80) return 1;
  const size_t n = c >= 0xC2 && c <= 0xDF ? 2 : (c & 0xF0) == 0xE0 ? 3 : c >= 0xF0 && c <= 0xF4 ? 4 : 0;
  if (n == 0 || i + n > s.size()) return 0;
  for (size_t k = 1; k < n; ++k)
    if ((at(i + k) & 0xC0) != 0x80) return 0;
  const unsigned char d = at(i + 1);
  // No overlong forms, no surrogates, nothing over U+10FFFF.
  if ((c == 0xE0 && d < 0xA0) || (c == 0xED && d > 0x9F) || (c == 0xF0 && d < 0x90) ||
      (c == 0xF4 && d > 0x8F))
    return 0;
  return n;
}

// The object that the command line prints with -q.
json::object cliJson(const std::string& text) {
  return json::parse(validUtf8(text)).as_object();
}

void check(const char* what, uint8_t rc) {
  if (rc != CES_OK) fail(what, rc, refused(rc));
}

std::array<uint8_t, 32> sha256Param(Params& p, bool& given) {
  std::array<uint8_t, 32> out{};
  const std::string hex = p.str("sha256", "");
  given = !hex.empty();
  if (given && !parseHex32(hex, out)) badParams("\"sha256\" must be 64 hex characters");
  return out;
}

// A path in the store, as on the command line.
std::string pathParam(Session& s, Params& p, const char* name = "path") {
  std::string path;
  try {
    path = remoteFilePath(s.wallet(), s.signerHex(), p.str(name));
  } catch (const RpcError&) {
    throw;
  } catch (const std::exception& e) {
    badParams(e.what());
  }
  // The answer that the server gives. A path that is much longer does not fit into a
  // request, so the server never sees it.
  if (path.size() > kMaxStorePath) fail(name, CES_ERROR_BAD_NAME, true);
  return path;
}

// The path of a service: a full path, or a form that the server knows, such as
// name@user.
std::string servicePath(Session& s, Params& p, const char* name) {
  const std::string raw = p.str(name);
  return raw[0] == '/' ? pathParam(s, p, name) : raw;
}

// An account param as a key. An unknown name fails before anything else is sent.
minx::Hash accountParam(Session& s, const std::string& arg, NameQuery how = NameQuery::Free) {
  minx::Hash h;
  if (!arg.empty() && arg[0] != '@' && !is32ByteHex(arg)) {   // a name
    bool found = false;
    const ces::Bytes name(arg.begin(), arg.end());
    const uint8_t rc = how == NameQuery::Signed
      ? s.main().queryKeyNameByNameSigned(name, h, found)
      : s.read([&](CesClient& cc) { return cc.queryKeyNameByName(name, h, found); });
    // Nothing but this question went out.
    if (rc != CES_OK) fail("the key name \"" + arg + "\"", rc, true);
    if (!found)
      badParams("\"" + arg + "\" is not a key: give a public key (64 hex), @N, "
                "or a key name that this server knows");
    return h;
  }
  std::string hex;
  try {
    hex = s.wallet().resolveKey(arg);
  } catch (const RpcError&) {
    throw;
  } catch (const std::exception& e) {
    badParams(e.what());
  }
  minx::stringToHash(h, hex);
  return h;
}

// ---- Network and ledger ----

json::object ping(Session& s, Params& p) {
  p.done();
  const auto t0 = Clock::now();
  const CesClient& cc = s.handshake();
  json::object o = cliJson(pingJson(cc));
  o["rtt_ms"] = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t0).count();
  return o;
}

json::object peerInfo(Session& s, Params& p) {
  const auto index = static_cast<uint16_t>(p.num("index", 0, 0xFFFF));
  p.done();
  uint16_t count = 0;
  bool found = false;
  minx::Hash key{};
  std::string address;
  check("peer_info", s.read([&](CesClient& cc) {
    return cc.queryPeerInfo(index, count, found, key, address);
  }));
  return {{"index", index}, {"count", count}, {"found", found},
          {"pubkey", found ? minx::hashToString(key) : ""}, {"address", validUtf8(address)}};
}

struct AccountState {
  int64_t balance = 0;
  uint32_t nonce = 0;
  HashPrefix dest{};
  uint64_t amount = 0;
  uint32_t time = 0;
  uint32_t aliasId = 0;
};

AccountState account(Session& s, const minx::Hash& key) {
  AccountState a;
  check("balance", s.read([&](CesClient& cc) {
    const uint8_t rc = cc.queryAccount(Account::getMapKey(key), a.balance, a.nonce, a.dest,
                                       a.amount, a.time);
    a.aliasId = cc.getLastQueryAccountAliasId();
    return rc;
  }));
  return a;
}

// "key", or the signer.
minx::Hash keyParam(Session& s, Params& p) {
  const std::string arg = p.str("key", "");
  p.done();
  return arg.empty() ? s.signer().getPublicKeyAsHash() : accountParam(s, arg);
}

json::object balance(Session& s, Params& p) {
  const minx::Hash key = keyParam(s, p);
  const AccountState a = account(s, key);
  json::object o = cliJson(accountJson(minx::hashToString(key), a.balance, a.nonce, a.dest,
                                       a.amount, a.time));
  // The reply for a key with no account is all zeros.
  o["exists"] = a.balance != 0 || a.nonce != 0 || a.amount != 0 || a.time != 0;
  return o;
}

json::object serverInfo(Session& s, Params& p) {
  p.done();
  std::vector<ServerInfoEntry> entries;
  check("server_info", s.main().queryServerInfo(entries));
  return cliJson(kvInfoJson(entries));
}

json::object builtinInfo(Session& s, Params& p) {
  const std::string name = p.str("name");
  p.done();
  std::vector<ServerInfoEntry> entries;
  check("builtin_info", s.main().queryBuiltinInfo(name, entries));
  return cliJson(kvInfoJson(entries));
}

json::object mine(Session& s, Params& p) {
  const uint64_t count = std::max<uint64_t>(1, p.num("count", 1, 1'000'000));
  const uint64_t hw = std::max(1u, std::thread::hardware_concurrency());
  const auto threads = static_cast<int>(std::clamp<uint64_t>(p.num("threads", 1), 1, hw));
  const bool cacheOnly = p.flag("cache_only", false);
  p.done();
  CesClient& cc = s.miner(cacheOnly);
  if (cc.getServerPowEngine() == 0)
    throw RpcError("DISABLED", true, "the server has no PoW engine, so it takes no solutions");
  if (const unsigned wait = cc.minutesUntilPoW(); wait > 0)
    throw RpcError("UNTIMELY", true, powDelayText(wait));

  // The search looks at the time between windows of nonces. Without the dataset a
  // hash takes much longer, so its window is smaller.
  const uint64_t window = (cacheOnly ? 32ull : 256ull) * static_cast<uint64_t>(threads);
  struct Stopped {};   // the search has no other way to end early
  uint64_t shares = 0, credit = 0;
  bool submitted = false;
  std::string stopped, why = "no share was mined";
  // The program ends, or nobody reads the reply any more. The end of stdin alone is no reason: a
  // script closes stdin and waits for the reply.
  auto ending = [] { return stopMining || platform::stdoutReaderGone(); };
  auto goOn = [&] { return !ending() && s.left() > Clock::duration::zero(); };
  try {
    // The first request of a session builds the dataset. When its time is over, the
    // build goes on, and the next request finds it.
    if (!cc.preparePoWEngine(goOn))
      stopped = ending() ? "SHUTDOWN" : goOn() ? "UNREACHABLE" : "TIMEOUT";
    while (shares < count && stopped.empty()) {
      const MineResult r = mineOnce(
          cc, 1, {}, threads,
          [&](int status) {
            submitted = true;
            if (status != minx::MINX_SOLUTION_SPENT && !goOn()) throw Stopped{};
          },
          [&](uint64_t) {
            if (!goOn()) throw Stopped{};
          },
          window);
      if (r.success) {
        ++shares;
        credit += r.credit;
      } else {
        stopped = r.status == minx::MINX_SOLUTION_UNTIMELY ? "UNTIMELY"
                  : r.status < 0 ? "UNREACHABLE" : "NOT_VERIFIED";
      }
    }
  } catch (const Stopped&) {
    stopped = ending() ? "SHUTDOWN" : "TIMEOUT";
  } catch (const std::exception& e) {   // no memory for the engine, or no thread
    stopped = "INTERNAL";
    why = std::string("the search failed: ") + e.what();
  }
  if (shares == 0 && stopped != "SHUTDOWN")
    throw RpcError(stopped, !submitted && stopped != "NOT_VERIFIED", why);
  json::object o{{"shares", shares}, {"credit", credit}};
  if (!stopped.empty()) o["stopped"] = stopped;
  return o;
}

json::object transfer(Session& s, Params& p) {
  const std::string to = p.str("to");
  const uint64_t amount = p.num("amount");
  const bool open = p.flag("open", false);
  p.done();
  const minx::Hash dest = accountParam(s, to, NameQuery::Signed);
  int64_t left = 0;
  CesClient& cc = s.main();
  check("transfer", open ? cc.openTransfer(dest, amount, left) : cc.transfer(dest, amount, left));
  return {{"to", minx::hashToString(dest)}, {"amount", amount}, {"balance", left}};
}

json::object crossTransfer(Session& s, Params& p) {
  const std::string to = p.str("to"), server = p.str("dest_server");
  const uint64_t amount = p.num("amount");
  p.done();
  // A name of this server can be another key on the other one, so none here.
  if (to[0] != '@' && !is32ByteHex(to)) badParams("\"to\" must be 64 hex characters or @N");
  if (server.size() > kMaxDestServer)
    badParams("\"dest_server\" has at most " + std::to_string(kMaxDestServer) + " bytes");
  const minx::Hash dest = accountParam(s, to);
  int64_t left = 0;
  check("cross_transfer", s.main().crossTransfer(dest, amount, server, left));
  return {{"to", minx::hashToString(dest)}, {"amount", amount}, {"dest_server", server},
          {"balance", left}};
}

json::object keynameRegister(Session& s, Params& p) {
  const std::string name = p.str("name");
  p.done();
  if (name.size() > 32) badParams("\"name\" has at most 32 bytes");
  check("keyname_register", s.main().registerKeyName(ces::Bytes(name.begin(), name.end())));
  return {{"name", name}, {"key", s.signerHex()}};
}

json::object keynameResolve(Session& s, Params& p) {
  const std::string name = p.str("name");
  p.done();
  minx::Hash key{};
  bool found = false;
  check("keyname_resolve", s.read([&](CesClient& cc) {
    return cc.queryKeyNameByName(ces::Bytes(name.begin(), name.end()), key, found);
  }));
  return cliJson(keyNameJson(name, found, key));
}

// ---- Aliases ----

json::object aliasSet(Session& s, Params& p) {
  const auto id = static_cast<uint32_t>(p.num("id", 0, UINT32_MAX));
  ces::Bytes patch;
  uint64_t offset = 0;
  if (p.has("text")) {
    // A string alias: the op, the text, and a zero that ends a longer old text.
    const std::string text = p.str("text", "");
    offset = ALIAS_OFF_OP;
    ces::Buffer::putLE<uint16_t>(patch, ALIAS_OP_STRING);
    patch.insert(patch.end(), text.begin(), text.end());
    if (text.size() < ALIAS_CONTENT_BYTES) patch.push_back(0);
  } else {
    offset = p.num("offset");
    patch = p.bytes("data", "data_b64");
  }
  p.done();
  if (offset > ALIAS_VALUE_BYTES || patch.size() > ALIAS_VALUE_BYTES - offset)
    badParams("the alias has only " + std::to_string(ALIAS_VALUE_BYTES) + " bytes");
  uint32_t out = 0;
  check("alias_set", s.main().writeAlias(id, static_cast<uint16_t>(offset), patch, out));
  return {{"aliasId", out}};
}

json::object aliasGet(Session& s, Params& p) {
  uint32_t id = 0;
  if (p.has("id")) {
    id = static_cast<uint32_t>(p.num("id", 0, UINT32_MAX));
    p.done();
  } else {
    id = account(s, keyParam(s, p)).aliasId;
  }
  ces::Bytes image;
  bool found = false;
  if (id != 0)
    check("alias_get", s.read([&](CesClient& cc) {
      return cc.readAlias(id, 0, static_cast<uint16_t>(ALIAS_VALUE_BYTES), image, found);
    }));
  json::object o{{"aliasId", id}, {"found", found}};
  if (!found || image.size() < ALIAS_OFF_CONTENT) return o;
  const auto op = ces::Buffer::peekLE<uint16_t>(image.data() + ALIAS_OFF_OP);
  o["op"] = op;
  o["data_b64"] = base64(image);
  if (op == ALIAS_OP_STRING) {
    const auto begin = image.begin() + ALIAS_OFF_CONTENT;
    o["text"] = validUtf8(std::string(begin, std::find(begin, image.end(), uint8_t{0})));
  }
  return o;
}

// ---- Files ----

json::object statOf(Session& s, const std::string& path) {
  CesFileClient::StatInfo info;
  check("file_stat", s.file(true, [&](CesFileClient& fc) { return fc.stat(path, info); }));
  return cliJson(fileStatJson(path, info));
}

json::object fileStat(Session& s, Params& p) {
  const std::string path = pathParam(s, p);
  p.done();
  return statOf(s, path);
}

json::object filePut(Session& s, Params& p) {
  const std::string path = pathParam(s, p);
  const std::string local = p.str("file_path", "");
  const uint64_t deposit = p.num("deposit", 0);
  if (!local.empty() && (p.has("data") || p.has("data_b64")))
    badParams("give one of \"data\", \"data_b64\" and \"file_path\"");
  if (local.empty() && !p.has("data") && !p.has("data_b64"))
    badParams("give \"data\", \"data_b64\" or \"file_path\"");
  ces::Bytes bytes = p.bytes("data", "data_b64");
  p.done();
  if (!local.empty()) {
    namespace fs = std::filesystem;
    std::error_code ec;
    const fs::file_status st = fs::status(local, ec);
    if (ec || !fs::is_regular_file(st))
      throw RpcError("LOCAL_FILE", true, "cannot read " + local + ": not a regular file");
    const uint64_t sz = fs::file_size(local, ec);
    if (ec) throw RpcError("LOCAL_FILE", true, "cannot stat " + local + ": " + ec.message());
    if (sz == 0) badParams("a file has at least 1 byte");
    std::ifstream probe(local, std::ios::binary);
    if (!probe) throw RpcError("LOCAL_FILE", true, "cannot read " + local);
  } else if (bytes.empty()) {
    badParams("a file has at least 1 byte");
  }
  auto getMain = [&s]() -> CesClient& { return s.main(); };
  const minx::Hash signer = s.signer().getPublicKeyAsHash();
  DiskPut put;
  std::string localErr;
  const uint8_t rc = s.file(false, [&](CesFileClient& fc) {
    put = local.empty()
        ? putDiskFile(getMain, fc, signer, path, bytes, deposit)
        : putDiskFileFrom(getMain, fc, signer, path, local, deposit, localErr);
    // After a change the upload must not run again: it can pay a deposit twice.
    if (!localErr.empty()) return uint8_t(CES_OK);
    return put.changed ? uint8_t(CES_OK) : put.rc;
  });
  if (!localErr.empty()) throw RpcError("LOCAL_FILE", !put.changed, localErr);
  if (put.what.empty()) check("file_put", rc);   // the connection failed
  if (put.rc != CES_OK)
    fail("file_put: " + put.what, put.rc, put.onlyAsked || (!put.changed && refused(put.rc)));
  // Nobody can stat the private zone, its owner included.
  if (path.rfind("/m/", 0) == 0) return {{"remote", path}, {"owner", s.signerHex()}};
  try {
    return statOf(s, path);
  } catch (const RpcError& e) {
    throw RpcError(e.code, false, e.message);
  }
}

json::object fileGet(Session& s, Params& p) {
  const std::string path = pathParam(s, p);
  const std::string out = p.str("out_path", "");
  const uint64_t max = p.num("max_bytes", out.empty() ? kMaxInlineFile : UINT64_MAX);
  std::optional<uint64_t> maxPricePerKb;
  if (p.has("max_price_per_kb")) maxPricePerKb = p.num("max_price_per_kb");
  p.done();
  if (out.empty() && max > kMaxInlineFile)
    badParams("\"max_bytes\" is at most " + std::to_string(kMaxInlineFile) +
              " without \"out_path\"");
  json::object o = statOf(s, path);
  const uint64_t pricePerKb = json::value_to<uint64_t>(o.at("pricePerKb"));
  if (maxPricePerKb && pricePerKb > *maxPricePerKb)
    throw RpcError("PRICE_TOO_HIGH", true,
                   path + " has pricePerKb " + std::to_string(pricePerKb) +
                     ", and the limit is " + std::to_string(*maxPricePerKb));
  const uint64_t size = json::value_to<uint64_t>(o.at("size"));
  if (size > max)
    throw RpcError("TOO_BIG", true, path + " has " + std::to_string(size) +
                     " bytes, and the limit is " + std::to_string(max) +
                     (out.empty() ? " (give \"out_path\" for a large file)" : ""));
  ces::Bytes data;
  DiskGet got;
  // The server takes the price when a read arrives. So only a file with no price
  // can be read again when the answer is late or lost, and only its first try has
  // the short limit that keeps time for a second one.
  const uint8_t rc = s.file(/*readOnly=*/pricePerKb == 0, [&](CesFileClient& fc) {
    data.clear();
    got = out.empty() ? getDiskFile(fc, path, size,
                                    [&](const ces::Bytes& chunk) {
                                      data.insert(data.end(), chunk.begin(), chunk.end());
                                      return true;
                                    }, maxPricePerKb)
                      : getDiskFileTo(fc, path, size, out, maxPricePerKb);
    // Do not retry from offset 0 after a priced read already billed a chunk.
    if (got.anyRead && pricePerKb > 0) return uint8_t(CES_OK);
    return got.rc;
  });
  if (got.rc != CES_OK) fail("file_get", got.rc, !got.anyRead && refused(got.rc));
  if (rc != CES_OK) fail("file_get", rc, !got.anyRead && refused(rc));
  if (!got.ok()) throw RpcError("LOCAL_FILE", !got.anyRead, got.what);
  if (out.empty()) o["data_b64"] = base64(data);
  else o["out_path"] = out;
  return o;
}

json::object fileDeposit(Session& s, Params& p) {
  const std::string path = pathParam(s, p);
  const uint64_t amount = p.num("amount");
  std::optional<uint64_t> targetBalance;
  if (p.has("target_balance")) targetBalance = p.num("target_balance");
  p.done();
  if (targetBalance.has_value()) {
    std::vector<ServerInfoEntry> bEntries;
    // A question. When it fails, no deposit was sent.
    if (const uint8_t rc = s.main().queryBuiltinInfo("file", bEntries); rc != CES_OK)
      fail("file_deposit", rc, true);
    bool hasTarget = false;
    for (const auto& e : bEntries) {
      if (e.key == "depositTarget" && e.value == "1") {
        hasTarget = true;
        break;
      }
    }
    if (!hasTarget) {
      throw RpcError("UNSUPPORTED", true,
                     "file_deposit: server does not advertise depositTarget capability");
    }
  }
  uint64_t left = 0;
  check("file_deposit", s.file(false, [&](CesFileClient& fc) {
    return fc.deposit(path, amount, left, targetBalance);
  }));
  return {{"remote", path}, {"balance", left}};
}

json::object fileSeal(Session& s, Params& p) {
  const std::string path = pathParam(s, p);
  p.done();
  std::string casPath;
  minx::Hash sha{};
  uint64_t left = 0;
  bool dedup = false;
  check("file_seal", s.file(false, [&](CesFileClient& fc) {
    return fc.sealCas(path, casPath, sha, left, dedup);
  }));
  return {{"remote", casPath},
          {"sha256", minx::hashToString(sha)},
          {"balance", left},
          {"deduplicated", dedup}};
}

json::object fileHeadPut(Session& s, Params& p) {
  const std::string path = pathParam(s, p);
  const uint64_t seqMs = p.num("seq_ms");
  const uint64_t deposit = p.num("deposit", 0);
  const uint64_t targetBalance = p.num("target_balance", 0);
  const std::string sigHex = p.str("sig");
  if (!p.has("data") && !p.has("data_b64"))
    badParams("give \"data\" or \"data_b64\"");
  const ces::Bytes payload = p.bytes("data", "data_b64");
  p.done();
  if (payload.empty() || payload.size() > 4096)
    badParams("head payload must be 1..4096 bytes");
  if (sigHex.size() != 130 && sigHex.size() != 128)
    badParams("\"sig\" must be 130 hex characters (65-byte ces::Signature) or 128 hex characters (Ed25519)");
  ces::Signature sig{};
  auto hexVal = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  const size_t dstOff = (sigHex.size() == 128) ? 1 : 0;
  if (dstOff == 1) sig[0] = static_cast<uint8_t>(ces::SigType::ED25519);
  const size_t nBytes = sigHex.size() / 2;
  for (size_t i = 0; i < nBytes; ++i) {
    int hi = hexVal(sigHex[i * 2]);
    int lo = hexVal(sigHex[i * 2 + 1]);
    if (hi < 0 || lo < 0) badParams("\"sig\" contains non-hex characters");
    sig[dstOff + i] = static_cast<uint8_t>((hi << 4) | lo);
  }
  bool updated = false;
  uint64_t outSeq = 0, outBal = 0;
  check("file_head_put", s.file(false, [&](CesFileClient& fc) {
    return fc.headPut(path, seqMs, deposit, targetBalance, sig, payload,
                      updated, outSeq, outBal);
  }));
  return {{"remote", path},
          {"updated", updated},
          {"seq_ms", outSeq},
          {"balance", outBal}};
}

json::object fileDelete(Session& s, Params& p) {
  const std::string path = pathParam(s, p);
  p.done();
  uint64_t refunded = 0;
  check("file_delete", s.file(false, [&](CesFileClient& fc) {
    return fc.deleteFile(path, refunded);
  }));
  return {{"remote", path}, {"refunded", refunded}};
}

// ---- Services ----

json::object resolveOf(Session& s, const std::string& target) {
  CesComputeClient::ServiceResolveInfo info;
  check("service_resolve", s.compute(true, [&](CesComputeClient& cc) {
    return cc.resolve(target, info);
  }));
  return cliJson(serviceResolveJson(info));
}

json::object serviceResolve(Session& s, Params& p) {
  const std::string target = p.str("target");
  p.done();
  return resolveOf(s, target);
}

// A create or an update that also starts the service gives one status for both
// steps. When the status can come from ensureServiceRunning (including
// readCodeBytesAndSha256), step 1 may already have mutated the service.
void checkServiceStep(Session& s, const char* what, uint8_t rc, bool starts,
                      bool creating, const std::string& target) {
  if (rc == CES_OK) return;
  bool pre = refused(rc);
  if (starts) {
    switch (rc) {
      case CES_ERROR_FILE_NOT_FOUND:
      case CES_ERROR_BAD_NAME:
      case CES_ERROR_NOT_OWNER:
      case CES_ERROR_BAD_INPUT:
      case CES_ERROR_DISABLED:
      case CES_ERROR_COMPUTE_DISABLED:
      case CES_ERROR_COMPUTE_NO_FILE_HANDLER:
      case CES_ERROR_COMPUTE_FUND_TOO_LOW:
      case CES_ERROR_COMPUTE_MAX_INSTANCES:
      case CES_ERROR_COMPUTE_CODE_MISMATCH:
      case CES_ERROR_COMPUTE_SERVICE_OFFLINE:
        if (!creating && rc != CES_ERROR_FILE_NOT_FOUND) {
          pre = false;
        } else {
          try {
            CesComputeClient::ServiceResolveInfo info;
            const uint8_t look = s.compute(true, [&](CesComputeClient& cc) {
              return cc.resolve(target, info);
            });
            pre = look == CES_OK && !(info.exists && info.isService);
          } catch (const RpcError&) {
            pre = false;
          }
        }
        break;
      default: break;
    }
  }
  fail(what, rc, pre);
}

json::object serviceCreate(Session& s, Params& p) {
  CesComputeClient::ServiceCreateParams c;
  c.path = servicePath(s, p, "path");
  c.codePath = servicePath(s, p, "code_path");
  bool sha = false;
  c.codeSha256 = sha256Param(p, sha);
  c.initialDeposit = p.num("deposit", 0);
  c.idleSleepS = static_cast<uint32_t>(p.num("idle_sleep_s", c.idleSleepS, UINT32_MAX));
  c.memMax = p.num("mem_max", 0);
  c.pinCode = p.flag("pin", false);
  c.unpinCode = p.flag("unpin", false);
  c.autoStart = p.flag("start", false);
  if (const std::string w = p.str("wake_policy", ""); !w.empty() && !parseWakePolicy(w, c.wakePolicy))
    badParams("\"wake_policy\" is manual or wake_on_call");
  if (const std::string t = p.str("tier", ""); !t.empty() && !parseServiceTier(t, c.tier))
    badParams("\"tier\" is micro or dedicated");
  p.done();
  CesComputeClient::ServiceCreateResult r;
  const uint8_t rc = s.compute(false, [&](CesComputeClient& cc) { return cc.serviceCreate(c, r); });
  checkServiceStep(s, "service_create", rc, c.autoStart, /*creating=*/true, c.path);
  return cliJson(serviceCreateJson(r));
}

json::object serviceUpdate(Session& s, Params& p) {
  CesComputeClient::ServiceUpdateParams u;
  u.target = p.str("target");
  if (p.has("code_path")) {
    u.updateCode = true;
    u.codePath = servicePath(s, p, "code_path");
  }
  u.codeSha256 = sha256Param(p, u.updateCodeSha256);
  u.pinCode = p.flag("pin", false);
  u.unpinCode = p.flag("unpin", false);
  if (const std::string w = p.str("wake_policy", ""); !w.empty()) {
    if (!parseWakePolicy(w, u.wakePolicy)) badParams("\"wake_policy\" is manual or wake_on_call");
    u.updateWakePolicy = true;
  }
  if (p.has("idle_sleep_s")) {
    u.updateIdleSleepS = true;
    u.idleSleepS = static_cast<uint32_t>(p.num("idle_sleep_s", 0, UINT32_MAX));
  }
  if (const std::string t = p.str("tier", ""); !t.empty()) {
    if (!parseServiceTier(t, u.tier)) badParams("\"tier\" is micro or dedicated");
    u.updateTier = true;
  }
  if (p.has("mem_max")) {
    u.updateMemMax = true;
    u.memMax = p.num("mem_max");
  }
  // As the command line: `upgrade` restarts a running service, `policy` does not.
  u.restart = p.flag("restart", u.updateCode || u.updateCodeSha256 || u.pinCode || u.unpinCode);
  p.done();
  CesComputeClient::ServiceUpdateResult r;
  const uint8_t rc = s.compute(false, [&](CesComputeClient& cc) { return cc.serviceUpdate(u, r); });
  checkServiceStep(s, "service_update", rc, u.restart, /*creating=*/false, u.target);
  return {{"codeSha256", isNonZeroSha(r.codeSha256) ? bytesToHex(r.codeSha256) : ""},
          {"pid", r.pid}, {"startedAtUs", r.startedAtUs},
          {"wakePolicy", wakePolicyName(r.wakePolicy)}, {"idleSleepS", r.idleSleepS},
          {"tier", serviceTierName(r.tier)}, {"memMax", r.memMax}};
}

json::object serviceList(Session& s, Params& p) {
  p.done();
  std::vector<CesComputeClient::ServiceInfo> list;
  check("service_list", s.compute(true, [&](CesComputeClient& cc) { return cc.serviceList(list); }));
  json::array services;
  for (const auto& e : list) services.push_back(cliJson(serviceInfoJson(e)));
  return {{"services", std::move(services)}};
}

json::object serviceStart(Session& s, Params& p) {
  const std::string target = p.str("target");
  p.done();
  uint64_t pid = 0, started = 0;
  check("service_start", s.compute(false, [&](CesComputeClient& cc) {
    return cc.serviceStart(target, pid, started);
  }));
  return {{"pid", pid}, {"startedAtUs", started}};
}

json::object serviceStop(Session& s, Params& p) {
  const std::string target = p.str("target");
  p.done();
  bool wasRunning = false;
  check("service_stop", s.compute(false, [&](CesComputeClient& cc) {
    return cc.serviceStop(target, wasRunning);
  }));
  return {{"stopped", true}, {"wasRunning", wasRunning}};
}

json::object serviceDestroy(Session& s, Params& p) {
  const std::string target = p.str("target");
  p.done();
  uint64_t refunded = 0;
  check("service_destroy", s.compute(false, [&](CesComputeClient& cc) {
    return cc.serviceDestroy(target, refunded);
  }));
  return {{"destroyed", true}, {"refunded", refunded}};
}

// ---- Calls and instances ----

// True for the codes that a call gives only before its program runs. After the
// program ran, a failed payment to it gives the code of that transfer.
bool callRefused(uint8_t rc) {
  switch (rc) {
    case CES_ERROR_ORIGIN_NOT_FOUND:
    case CES_ERROR_WRONG_NONCE:
    case CES_ERROR_INSUFFICIENT_BALANCE:
    case CES_ERROR_TARGET_NOT_FOUND:
    case CES_ERROR_QUEUE_FULL:
    case CES_ERROR_DISABLED:
    case CES_ERROR_PROTO_REJECTED:
    case CES_ERROR_FILE_NOT_FOUND:
    case CES_ERROR_BAD_NAME:
    case CES_ERROR_NOT_OWNER:
    case CES_ERROR_BAD_INPUT:
    case CES_ERROR_UNSUPPORTED:
    case CES_ERROR_UNREACHABLE:
    case CES_ERROR_COMPUTE_DISABLED:
    case CES_ERROR_COMPUTE_NO_FILE_HANDLER:
    case CES_ERROR_COMPUTE_FUND_TOO_LOW:
    case CES_ERROR_COMPUTE_INSTANCE_NOT_FOUND:
    case CES_ERROR_COMPUTE_MAX_INSTANCES:
    case CES_ERROR_COMPUTE_CODE_MISMATCH:
    case CES_ERROR_COMPUTE_SERVICE_OFFLINE:
      return true;
    default:
      return false;
  }
}

json::object computeCall(Session& s, Params& p) {
  if (p.has("pid") == p.has("target")) badParams("give one of \"target\" and \"pid\"");
  const bool byPid = p.has("pid");
  const uint64_t pid = byPid ? p.num("pid") : 0;
  const std::string target = byPid ? "" : p.str("target");
  const uint64_t value = p.num("value", 0);
  const ces::Bytes memo = p.bytes("memo", "memo_b64");
  p.done();
  if (memo.size() > CES_L2_CALL_MAX_MEMO)
    badParams("the memo has at most " + std::to_string(CES_L2_CALL_MAX_MEMO) + " bytes");
  ces::Bytes reply;
  const uint8_t rc = s.compute(false, [&](CesComputeClient& cc) {
    return byPid ? cc.call(pid, value, memo, reply) : cc.callByName(target, value, memo, reply);
  });
  if (rc != CES_OK) fail("compute_call", rc, callRefused(rc));
  const std::string_view text(reinterpret_cast<const char*>(reply.data()), reply.size());
  json::object o{{"reply_b64", base64(reply)}};
  o["reply"] = isUtf8(text) ? json::value(text) : json::value(nullptr);
  return o;
}

json::object instancesJson(const std::vector<CesComputeClient::InstanceInfo>& list,
                           bool withBalance = true) {
  json::array a;
  for (const auto& e : list) a.push_back(cliJson(instanceJson(e, withBalance)));
  return {{"instances", std::move(a)}};
}

json::object computePs(Session& s, Params& p) {
  p.done();
  std::vector<CesComputeClient::InstanceInfo> list;
  check("compute_ps", s.compute(true, [&](CesComputeClient& cc) { return cc.list(list); }));
  return instancesJson(list);
}

// One instance by its pid. Public, so the signer need not own it.
json::object computeStat(Session& s, Params& p) {
  const uint64_t pid = p.num("pid");
  p.done();
  CesComputeClient::InstanceInfo info;
  check("compute_stat", s.compute(true, [&](CesComputeClient& cc) { return cc.stat(pid, info); }));
  return cliJson(instanceJson(info));
}

json::object computeInstances(Session& s, Params& p) {
  const std::string path = pathParam(s, p);
  p.done();
  std::vector<CesComputeClient::InstanceInfo> list;
  check("compute_instances", s.compute(true, [&](CesComputeClient& cc) {
    return cc.instances(path, list);
  }));
  return instancesJson(list, /*withBalance=*/false);
}

json::object computeKill(Session& s, Params& p) {
  const uint64_t pid = p.num("pid");
  p.done();
  check("compute_kill", s.compute(false, [&](CesComputeClient& cc) { return cc.kill(pid); }));
  return {{"pid", pid}, {"killed", true}};
}

json::object computeSpawn(Session& s, Params& p) {
  const std::string path = pathParam(s, p);
  p.done();
  uint64_t pid = 0, started = 0;
  check("compute_spawn", s.compute(false, [&](CesComputeClient& cc) {
    return cc.launch(path, pid, started);
  }));
  return {{"pid", pid}, {"startedAtUs", started}};
}

json::object luaHttp(Session& s, Params& p) {
  if (p.has("pid") == p.has("target")) badParams("give one of \"target\" and \"pid\"");
  LuaHttpRequest req;
  req.byPid = p.has("pid");
  if (req.byPid) {
    req.pid = p.num("pid");
  } else {
    req.target = p.str("target");
    if (req.target.size() > kMaxLuaAttachTargetLen)
      badParams("\"target\" has at most " + std::to_string(kMaxLuaAttachTargetLen) + " bytes");
  }
  if (!p.has("request") && !p.has("request_b64"))
    badParams("give \"request\" or \"request_b64\"");
  req.request = p.bytes("request", "request_b64");
  if (req.request.size() > kMaxLuaHttpRequest)
    badParams("\"request\" has at most " + std::to_string(kMaxLuaHttpRequest) + " bytes");
  req.maxResponseBytes = p.num("max_response_bytes", kDefaultLuaHttpMaxResponse,
                               kMaxLuaHttpMaxResponse);
  p.done();

  LuaHttpResponse resp = s.luaHttp(req);
  if (!resp.ok) {
    const std::string code = resp.code.empty() ? statusCode(resp.status) : resp.code;
    throw RpcError(code, resp.preExec,
                   resp.message.empty() ? ("lua_http: " + code) : resp.message);
  }
  return {{"response_b64", base64(resp.body)}, {"bytes", resp.body.size()}};
}

// ---- Think and mail ----

json::object think(Session& s, Params& p) {
  const std::string prompt = p.str("prompt");
  const std::string file = p.has("file") ? pathParam(s, p, "file") : "";
  p.done();
  std::string text;
  uint64_t charged = 0;
  uint8_t append = CES_OK;
  ThinkReport report;
  const uint8_t rc = s.think([&](CesThinkClient& tc) {
    return tc.think(prompt, nullptr, text, charged, file, &append, &report);
  });
  // A partial reply is work that the caller can pay for.
  if (rc != CES_OK) fail("think", rc, text.empty() && refused(rc));
  json::object o{{"text", validUtf8(text)}, {"charged", charged}};
  if (!file.empty()) o["file_error"] = append == CES_OK ? "" : statusCode(append);
  if (report.usageKnown)
    o["usage"] = {{"prompt_tokens", report.usage.promptTokens},
                  {"cached_tokens", report.usage.cachedTokens},
                  {"output_tokens", report.usage.outputTokens}};
  if (report.maxInputBytes)
    o["limits"] = {{"context_tokens", report.contextTokens},
                   {"max_input_bytes", report.maxInputBytes},
                   {"max_output_tokens", report.maxOutTokens}};
  return o;
}

json::object mailSend(Session& s, Params& p) {
  const std::string to = p.str("to"), subject = p.str("subject", "");
  const ces::Bytes body = p.bytes("body", "body_b64");
  const std::string attach = p.has("attach") ? pathParam(s, p, "attach") : "";
  p.done();
  check("mail_send", s.mail([&](CesMailClient& mc) { return mc.send(to, subject, body, attach); }));
  return {{"sent", true}};
}

}  // namespace

// ---- Params ----

const json::value* Params::find(const char* name) const {
  used_.insert(name);
  const json::value* v = o_.if_contains(name);
  return v && !v->is_null() ? v : nullptr;
}

std::string Params::str(const char* name) {
  const std::string s = str(name, "");
  if (s.empty()) badParams("\"" + std::string(name) + "\" is missing");
  return s;
}

std::string Params::str(const char* name, const std::string& def) {
  const json::value* v = find(name);
  if (!v) return def;
  if (!v->is_string()) badParams("\"" + std::string(name) + "\" must be a string");
  return json::value_to<std::string>(*v);
}

uint64_t Params::num(const char* name) {
  if (!find(name)) badParams("\"" + std::string(name) + "\" is missing");
  return num(name, 0);
}

uint64_t Params::num(const char* name, uint64_t def, uint64_t max) {
  const json::value* v = find(name);
  if (!v) return def;
  uint64_t n = 0;
  if (v->is_uint64()) n = v->get_uint64();
  else if (v->is_int64() && v->get_int64() >= 0) n = static_cast<uint64_t>(v->get_int64());
  else badParams("\"" + std::string(name) + "\" must be an integer that is not negative");
  if (n > max) badParams("\"" + std::string(name) + "\" is at most " + std::to_string(max));
  return n;
}

bool Params::flag(const char* name, bool def) {
  const json::value* v = find(name);
  if (!v) return def;
  if (!v->is_bool()) badParams("\"" + std::string(name) + "\" must be true or false");
  return v->get_bool();
}

ces::Bytes Params::bytes(const char* text, const char* b64) {
  if (has(text) && has(b64))
    badParams("give one of \"" + std::string(text) + "\" and \"" + b64 + "\"");
  const std::string t = str(text, "");
  const std::string enc = str(b64, "");
  if (enc.empty()) return ces::Bytes(t.begin(), t.end());
  // The decoder ignores a character that is not base64, so check them here.
  size_t end = enc.find_last_not_of('=');
  end = end == std::string::npos ? 0 : end + 1;
  if (enc.size() % 4 != 0 || enc.size() - end > 2 ||
      enc.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/") < end)
    badParams("\"" + std::string(b64) + "\" is not base64 with padding");
  ces::Bytes out;
  CryptoPP::Base64Decoder dec;
  dec.Put(reinterpret_cast<const CryptoPP::byte*>(enc.data()), enc.size());
  dec.MessageEnd();
  out.resize(static_cast<size_t>(dec.MaxRetrievable()));
  if (!out.empty()) dec.Get(out.data(), out.size());
  return out;
}

void Params::done() const {
  for (const auto& kv : o_)
    if (!used_.count(std::string(kv.key())))
      badParams("unknown param \"" + std::string(kv.key()) + "\"");
}

// ---- Text ----

std::string base64(const ces::Bytes& data) {
  std::string out;
  CryptoPP::Base64Encoder enc(nullptr, /*insertLineBreaks=*/false);
  enc.Put(data.data(), data.size());
  enc.MessageEnd();
  out.resize(static_cast<size_t>(enc.MaxRetrievable()));
  if (!out.empty()) enc.Get(reinterpret_cast<CryptoPP::byte*>(out.data()), out.size());
  return out;
}

bool isUtf8(std::string_view s) {
  for (size_t i = 0; i < s.size();) {
    const size_t n = utf8Len(s, i);
    if (n == 0) return false;
    i += n;
  }
  return true;
}

std::string validUtf8(const std::string& s) {
  if (isUtf8(s)) return s;
  std::string out;
  for (size_t i = 0; i < s.size();) {
    const size_t n = utf8Len(s, i);
    if (n == 0) { out += "\xEF\xBF\xBD"; ++i; continue; }
    out.append(s, i, n);
    i += n;
  }
  return out;
}

// ---- The table ----

const std::vector<Method>& methods() {
  static const std::vector<Method> table = {
    // name                run               signs  timeout
    {"ping",               ping,             false,  10'000},
    {"peer_info",          peerInfo,         false,  10'000},
    {"balance",            balance,          false,  10'000},
    {"server_info",        serverInfo,       true,   15'000},
    {"builtin_info",       builtinInfo,      true,   15'000},
    {"mine",               mine,             true,  120'000},
    {"transfer",           transfer,         true,   15'000},
    {"cross_transfer",     crossTransfer,    true,   15'000},
    {"keyname_register",   keynameRegister,  true,   15'000},
    {"keyname_resolve",    keynameResolve,   false,  10'000},
    {"alias_set",          aliasSet,         true,   15'000},
    {"alias_get",          aliasGet,         false,  10'000},
    {"file_put",           filePut,          true,   60'000},
    {"file_get",           fileGet,          true,   60'000},
    {"file_stat",          fileStat,         true,   15'000},
    {"file_deposit",       fileDeposit,      true,   15'000},
    {"file_seal",          fileSeal,         true,   30'000},
    {"file_head_put",      fileHeadPut,      true,   15'000},
    {"file_delete",        fileDelete,       true,   15'000},
    {"service_create",     serviceCreate,    true,   30'000},
    {"service_resolve",    serviceResolve,   true,   15'000},
    {"service_list",       serviceList,      true,   15'000},
    {"service_update",     serviceUpdate,    true,   30'000},
    {"service_start",      serviceStart,     true,   30'000},
    {"service_stop",       serviceStop,      true,   15'000},
    {"service_destroy",    serviceDestroy,   true,   15'000},
    {"compute_call",       computeCall,      true,   30'000},
    {"compute_ps",         computePs,        true,   15'000},
    {"compute_stat",       computeStat,      true,   15'000},
    {"compute_instances",  computeInstances, true,   15'000},
    {"compute_kill",       computeKill,      true,   15'000},
    {"compute_spawn",      computeSpawn,     true,   30'000},
    {"lua_http",           luaHttp,          true,   15'000},
    {"think",              think,            true,  180'000},
    {"mail_send",          mailSend,         true,   30'000},
  };
  return table;
}

const Method* findMethod(std::string_view name) {
  for (const Method& m : methods())
    if (name == m.name) return &m;
  return nullptr;
}

}  // namespace ces::rpc
