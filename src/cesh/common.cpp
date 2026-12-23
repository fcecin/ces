#include "common.h"

#include <ces/account.h>
#include <ces/util/hex.h>

#include <cstdio>
#include <cstring>
#include <stdexcept>

using namespace ces;

// Minimal JSON string escaper for --quiet structured output. cesh has no
// JSON dependency and these objects are tiny, so we hand-roll.
std::string jesc(const std::string& s) {
  std::string o;
  o.reserve(s.size() + 2);
  for (unsigned char c : s) {
    switch (c) {
      case '"':  o += "\\\""; break;
      case '\\': o += "\\\\"; break;
      case '\n': o += "\\n";  break;
      case '\r': o += "\\r";  break;
      case '\t': o += "\\t";  break;
      default:
        if (c < 0x20) {
          char buf[8];
          std::snprintf(buf, sizeof buf, "\\u%04x", c);
          o += buf;
        } else {
          o += static_cast<char>(c);
        }
    }
  }
  return o;
}

// One compute instance as a JSON object (shared by compute ps/stat/instances
// in --quiet mode).
std::string instanceJson(const ces::CesComputeClient::InstanceInfo& e, bool withBalance) {
  std::string o = "{";
  o += "\"pid\":"     + std::to_string(e.pid);
  o += ",\"sourceName\":\""  + jesc(e.sourceName) + "\"";
  o += ",\"startedAtUs\":"   + std::to_string(e.startedAtUs);
  if (withBalance) o += ",\"fileBalance\":" + std::to_string(e.fileBalance);
  o += ",\"cpuBasisPoints\":"+ std::to_string(e.cpuBasisPoints);
  o += ",\"rssBytes\":"      + std::to_string(e.rssBytes);
  o += ",\"clientPort\":"    + std::to_string(e.clientPort);
  o += ",\"rpcPort\":"       + std::to_string(e.rpcPort);
  o += ",\"programPubkey\":\"" + ces::bytesToHex(e.programPubkey) + "\"";
  o += "}";
  return o;
}

bool parseNumericPid(const std::string& s, uint64_t& outPid) {
  if (s.empty()) return false;
  for (unsigned char c : s) {
    if (c < '0' || c > '9') return false;
  }
  try {
    size_t pos = 0;
    unsigned long long v = std::stoull(s, &pos, 10);
    if (pos != s.size()) return false;
    outPid = static_cast<uint64_t>(v);
    return true;
  } catch (...) {
    return false;
  }
}

const char* serviceStateName(uint8_t st) {
  switch (st) {
    case 0: return "offline";
    case 1: return "hibernated";
    case 2: return "online";
    default: return "unknown";
  }
}

const char* wakePolicyName(uint8_t wp) {
  switch (wp) {
    case 0: return "manual";
    case 1: return "wake_on_call";
    default: return "unknown";
  }
}

bool parseWakePolicy(const std::string& s, uint8_t& out) {
  if (s == "manual") { out = 0; return true; }
  if (s == "wake_on_call" || s == "wake-on-call" || s == "ondemand") { out = 1; return true; }
  return false;
}

const char* serviceTierName(uint8_t tier) {
  switch (tier) {
    case 0: return "micro";
    case 1: return "dedicated";
    default: return "unknown";
  }
}

bool parseServiceTier(const std::string& s, uint8_t& out) {
  if (s == "micro") { out = 0; return true; }
  if (s == "dedicated") { out = 1; return true; }
  return false;
}

bool parseHex32(const std::string& hex, std::array<uint8_t, 32>& out) {
  if (!is32ByteHex(hex)) return false;   // parseHex throws for another character
  auto b = ces::parseHex(hex);
  if (b.size() != 32) return false;
  std::memcpy(out.data(), b.data(), 32);
  return true;
}

bool isNonZeroSha(const std::array<uint8_t, 32>& a) {
  for (auto b : a) if (b != 0) return true;
  return false;
}

std::string serviceResolveJson(const ces::CesComputeClient::ServiceResolveInfo& r) {
  std::string o = "{";
  o += "\"exists\":" + std::string(r.exists ? "true" : "false");
  o += ",\"state\":\"" + std::string(serviceStateName(r.state)) + "\"";
  o += ",\"isService\":" + std::string(r.isService ? "true" : "false");
  o += ",\"path\":\"" + jesc(r.path) + "\"";
  o += ",\"codePath\":\"" + jesc(r.codePath) + "\"";
  o += ",\"codeSha256\":\"" + (isNonZeroSha(r.codeSha256) ? ces::bytesToHex(r.codeSha256) : "") + "\"";
  o += ",\"runningCodeSha256\":\"" +
       (isNonZeroSha(r.runningCodeSha256) ? ces::bytesToHex(r.runningCodeSha256) : "") + "\"";
  o += ",\"ownerPubkey\":\"" + ces::bytesToHex(r.ownerPubkey) + "\"";
  o += ",\"programPubkey\":\"" + ces::bytesToHex(r.programPubkey) + "\"";
  o += ",\"pid\":" + std::to_string(r.pid);
  o += ",\"rpcPort\":" + std::to_string(r.rpcPort);
  o += ",\"plexPort\":" + std::to_string(r.plexPort);
  o += ",\"acceptsConn\":" + std::string(r.acceptsConn ? "true" : "false");
  o += ",\"startedAtUs\":" + std::to_string(r.startedAtUs);
  o += ",\"wakePolicy\":\"" + std::string(wakePolicyName(r.wakePolicy)) + "\"";
  o += ",\"idleSleepS\":" + std::to_string(r.idleSleepS);
  o += ",\"tier\":\"" + std::string(serviceTierName(r.tier)) + "\"";
  o += ",\"memMax\":" + std::to_string(r.memMax);
  o += ",\"canWake\":" + std::string(r.canWake ? "true" : "false");
  o += ",\"lowBalance\":" + std::string(r.lowBalance ? "true" : "false");
  o += ",\"manifest\":{\"name\":\"" + jesc(r.manifestName) +
       "\",\"version\":\"" + jesc(r.manifestVersion) +
       "\",\"description\":\"" + jesc(r.manifestDesc) + "\"}";
  o += ",\"redirect\":\"" + jesc(r.redirect) + "\"";
  o += "}";
  return o;
}

std::string serviceInfoJson(const ces::CesComputeClient::ServiceInfo& s) {
  std::string o = "{";
  o += "\"path\":\"" + jesc(s.path) + "\"";
  o += ",\"codePath\":\"" + jesc(s.codePath) + "\"";
  o += ",\"codeSha256\":\"" + (isNonZeroSha(s.codeSha256) ? ces::bytesToHex(s.codeSha256) : "") + "\"";
  o += ",\"programPubkey\":\"" + ces::bytesToHex(s.programPubkey) + "\"";
  o += ",\"state\":\"" + std::string(serviceStateName(s.state)) + "\"";
  o += ",\"pid\":" + std::to_string(s.pid);
  o += ",\"balance\":" + std::to_string(s.balance);
  o += ",\"startedAtUs\":" + std::to_string(s.startedAtUs);
  o += ",\"cpuBasisPoints\":" + std::to_string(s.cpuBasisPoints);
  o += ",\"rssBytes\":" + std::to_string(s.rssBytes);
  o += ",\"rpcPort\":" + std::to_string(s.rpcPort);
  o += ",\"wakePolicy\":\"" + std::string(wakePolicyName(s.wakePolicy)) + "\"";
  o += ",\"idleSleepS\":" + std::to_string(s.idleSleepS);
  o += ",\"tier\":\"" + std::string(serviceTierName(s.tier)) + "\"";
  o += ",\"memMax\":" + std::to_string(s.memMax);
  o += "}";
  return o;
}

std::string pingJson(const CesClient& cc) {
  std::string o = "{\"status\":\"ok\"";
  o += ",\"serverPublicKey\":\"" + minx::hashToString(cc.getServerKey()) + "\"";
  o += ",\"serverId\":\"" + hashPrefixToString(cc.getServerId()) + "\"";
  o += ",\"minDifficulty\":" + std::to_string(cc.getMinDifficulty());
  o += ",\"minSecsPoW\":" + std::to_string(cc.getMinSecsPoW() * 60);   // from minutes
  o += ",\"pendingPoWs\":" + std::to_string(cc.getPendingPoWs());
  o += ",\"tps\":" + std::to_string(cc.getTps());
  o += ",\"rpcPort\":" + std::to_string(cc.getServerRpcPort());
  o += ",\"powEngine\":" + std::to_string(int(cc.getServerPowEngine()));
  o += "}";
  return o;
}

std::string powDelayText(unsigned minutes) {
  const std::string time = minutes >= 255 ? "255 minutes or more"
                           : minutes == 1 ? "about 1 more minute"
                                          : "about " + std::to_string(minutes) + " more minutes";
  return "the server started a short time ago, and takes no proof of work for " + time;
}

std::string accountJson(const std::string& keyHex, int64_t balance, uint32_t nonce,
                        const HashPrefix& lastXferDest, uint64_t lastXferAmount,
                        uint32_t lastXferTime) {
  std::string o = "{\"key\":\"" + jesc(keyHex) + "\"";
  o += ",\"balance\":" + std::to_string(balance);
  o += ",\"nonce\":" + std::to_string(nonce);
  o += ",\"lastXferDest\":\"" + jesc(hashPrefixToString(lastXferDest)) + "\"";
  o += ",\"lastXferAmount\":" + std::to_string(lastXferAmount);
  o += ",\"lastXferTime\":" + std::to_string(lastXferTime);
  o += "}";
  return o;
}

std::string assetJson(const std::string& queryId, const HashPrefix& owner,
                      uint16_t balance, uint32_t price, const AssetData& content) {
  auto flag = [](bool on) { return on ? "true" : "false"; };
  std::string o = "{\"queryId\":\"" + jesc(queryId) + "\"";
  o += ",\"owner\":\"" + jesc(hashPrefixToString(owner)) + "\"";
  o += ",\"days\":" + std::to_string(assetDays(balance));
  o += std::string(",\"private\":") + flag(isAssetPrivate(balance));
  o += std::string(",\"assetOwned\":") + flag(isAssetOwned(balance));
  o += std::string(",\"immutable\":") + flag(isAssetImmutable(balance));
  o += std::string(",\"ownerPays\":") + flag(isAssetOwnerPays(balance));
  o += ",\"price\":" + std::to_string(price);
  o += ",\"contentHex\":\"" + ces::bytesToHex(content) + "\"}";
  return o;
}

std::string kvInfoJson(const std::vector<ServerInfoEntry>& entries) {
  std::string o = "{";
  for (size_t i = 0; i < entries.size(); ++i)
    o += std::string(i ? "," : "") + "\"" + jesc(entries[i].key) + "\":\"" +
         jesc(entries[i].value) + "\"";
  return o + "}";
}

std::string keyNameJson(const std::string& name, bool found, const minx::Hash& key) {
  return "{\"name\":\"" + jesc(name) + "\",\"found\":" + (found ? "true" : "false") +
         ",\"key\":\"" + (found ? minx::hashToString(key) : "") + "\"}";
}

std::string fileStatJson(const std::string& remote, const CesFileClient::StatInfo& info) {
  std::string o = "{\"remote\":\"" + jesc(remote) + "\"";
  o += ",\"owner\":\"" + minx::hashToString(info.ownerPubkey) + "\"";
  o += ",\"size\":" + std::to_string(info.size);
  o += ",\"balance\":" + std::to_string(info.fileBalance);
  o += ",\"pricePerKb\":" + std::to_string(info.pricePerKb);
  o += ",\"createdUs\":" + std::to_string(info.createdUs);
  o += ",\"modifiedUs\":" + std::to_string(info.modifiedUs);
  o += "}";
  return o;
}

std::string serviceCreateJson(const CesComputeClient::ServiceCreateResult& r) {
  std::string o = "{\"programPubkey\":\"" + bytesToHex(r.programPubkey) + "\"";
  o += ",\"codeSha256\":\"" + (isNonZeroSha(r.codeSha256) ? bytesToHex(r.codeSha256) : "") + "\"";
  o += ",\"balance\":" + std::to_string(r.balance);
  o += ",\"costDebited\":" + std::to_string(r.costDebited);
  o += ",\"pid\":" + std::to_string(r.pid);
  o += ",\"startedAtUs\":" + std::to_string(r.startedAtUs);
  o += "}";
  return o;
}

std::string resolveAccountArg(const Wallet& wallet, CesClient& cc,
                              const std::string& arg, NameQuery how) {
  std::string r = wallet.resolveKey(arg);
  auto isHex64 = [](const std::string& h) {
    return h.size() == 64 &&
           h.find_first_not_of("0123456789abcdefABCDEF") == std::string::npos;
  };
  if (isHex64(r)) return r;
  minx::Hash key{};
  bool found = false;
  ces::Bytes name(arg.begin(), arg.end());
  if (!arg.empty() && arg[0] != '@') {
    const uint8_t rc = how == NameQuery::Signed
                         ? cc.queryKeyNameByNameSigned(name, key, found)
                         : cc.queryKeyNameByName(name, key, found);
    // The paid question can change the balance, so say that no payment went out.
    if (rc != CES_OK)
      throw std::runtime_error("cannot look up the key name \"" + arg + "\": " + errorString(rc) +
                               (how == NameQuery::Signed ? ". No credits were sent." : ""));
    if (found) return minx::hashToString(key);
  }
  throw std::runtime_error("\"" + arg + "\" is not a key: give a public key (64 hex), @N, "
                           "or a key name that this server knows");
}

std::string remoteFilePath(const Wallet& wallet, const std::string& signerHex,
                           const std::string& raw) {
  if (raw.rfind("/h/@", 0) == 0) {
    size_t slash = raw.find('/', 3);
    std::string label = raw.substr(3, slash == std::string::npos ? std::string::npos : slash - 3);
    std::string rest = slash == std::string::npos ? "" : raw.substr(slash);
    return "/h/" + wallet.resolveKey(label) + rest;
  }
  if (!raw.empty() && raw[0] == '/') return raw;
  return "/h/" + signerHex + "/" + raw;
}
