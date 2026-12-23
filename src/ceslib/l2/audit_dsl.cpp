// audit_dsl.cpp - see audit_dsl.h.

#include <ces/l2/audit_dsl.h>

#include <ces/ramfilestore.h>
#include <ces/util/hex.h>

#include <cryptopp/aes.h>
#include <cryptopp/base64.h>
#include <cryptopp/chacha.h>
#include <cryptopp/chachapoly.h>
#include <cryptopp/crc.h>
#include <cryptopp/filters.h>
#include <cryptopp/gcm.h>
#include <cryptopp/gzip.h>
#include <cryptopp/hex.h>
#include <cryptopp/modes.h>
#include <cryptopp/zinflate.h>
#include <cryptopp/zlib.h>

extern "C" {
#include <lauxlib.h>
#include <lua.h>
#include <luajit.h>
#include <lualib.h>
}

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstring>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace ces {

const std::vector<std::string>& auditDslTransformNames() {
  static const std::vector<std::string> kNames = {
      "read",       "stat",         "len",         "slice",
      "concat",     "reverse",      "deinterleave","rot",
      "xor_key",    "aes_ctr",      "aes_cbc",     "aes_gcm",
      "chacha20",   "chacha20_poly1305",
      "base64_decode", "hex_decode","gunzip",      "inflate",
      "zip_entry",  "submit"};
  return kNames;
}

namespace {

// Lightuserdata registry keys: rawget/rawset on lightuserdata performs zero
// allocations, zero string interning, and never triggers metamethods or
// LuaJIT foreign exceptions inside C++ try blocks.
const char kCtxKey = 0;
const char kHandleMtKey = 0;
const char kModeKey = 0;

constexpr size_t kLuaMemLimitBytes = 2u * 1024 * 1024;
constexpr int kHookStride = 500;
constexpr size_t kMaxDagExprLen = 512;
constexpr size_t kMaxXorKeyBytes = 64;
constexpr size_t kMinXorKeyRepeat = 8;
constexpr uint64_t kMinMultiOwnerShardBytes = 16;

enum class AuthPolicy : uint8_t {
  kSetStrongAeadIfPure,
  kSetGcmIfPure,
  kPreserve,
  kClear
};

struct BombLimitExceeded : std::runtime_error {
  BombLimitExceeded() : std::runtime_error("output exceeds max_handle_bytes") {}
};

struct TrailingBytesErr : std::runtime_error {
  TrailingBytesErr() : std::runtime_error("trailing bytes after stream end") {}
};

// Bounded CryptoPP sink that aborts mid-stream the instant output exceeds cap,
// and optionally rejects any data emitted after the first MessageEnd signal
// (defeating CryptoPP Inflator/Gunzip/ZlibDecompressor AFTER_END passthrough).
class BoundedBytesSink final : public CryptoPP::Bufferless<CryptoPP::Sink> {
 public:
  BoundedBytesSink(ces::Bytes& out, size_t cap, bool rejectAfterEnd = false,
                   bool* sawEndOut = nullptr)
      : out_(out),
        cap_(cap),
        rejectAfterEnd_(rejectAfterEnd),
        sawEndOut_(sawEndOut) {}

  size_t Put2(const CryptoPP::byte* inString, size_t length, int messageEnd,
              bool /*blocking*/) override {
    if (length > 0) {
      if (rejectAfterEnd_ && ended_) throw TrailingBytesErr();
      if (length > cap_ || out_.size() > cap_ - length) {
        throw BombLimitExceeded();
      }
      out_.insert(out_.end(), inString, inString + length);
    }
    if (messageEnd != 0) {
      ended_ = true;
      if (sawEndOut_) *sawEndOut_ = true;
    }
    return 0;
  }

 private:
  ces::Bytes& out_;
  size_t cap_;
  bool rejectAfterEnd_ = false;
  bool ended_ = false;
  bool* sawEndOut_ = nullptr;
};

// Wraps LuaJIT's own allocator to enforce a hard per-state memory cap while
// preserving LuaJIT's internal address-range guarantees (MAP_32BIT / GC64).
struct BoundedLuaAlloc {
  lua_Alloc orig = nullptr;
  void* origUd = nullptr;
  size_t used = 0;
  size_t cap = kLuaMemLimitBytes;
  bool hitLimit = false;
};

void* boundedLuaAllocFn(void* ud, void* ptr, size_t osize, size_t nsize) {
  auto* a = static_cast<BoundedLuaAlloc*>(ud);
  size_t oldSz = ptr ? osize : 0;
  if (nsize == 0) {
    if (oldSz <= a->used) a->used -= oldSz;
    else a->used = 0;
    return a->orig(a->origUd, ptr, osize, 0);
  }
  size_t nextUsed = (oldSz <= a->used) ? (a->used - oldSz) : 0;
  if (nsize > a->cap || nextUsed > a->cap - nsize) {
    a->hitLimit = true;
    return nullptr;
  }
  void* res = a->orig(a->origUd, ptr, osize, nsize);
  if (res) a->used = nextUsed + nsize;
  return res;
}

using SpanList = std::vector<std::pair<uint64_t, uint64_t>>;
using SourceSpanMap = std::map<std::string, SpanList>;

void addInterval(SpanList& list, uint64_t lo, uint64_t hi) {
  if (hi <= lo) return;
  list.emplace_back(lo, hi);
  std::sort(list.begin(), list.end());
  SpanList merged;
  merged.reserve(list.size());
  for (const auto& iv : list) {
    if (merged.empty() || iv.first > merged.back().second) {
      merged.push_back(iv);
    } else if (iv.second > merged.back().second) {
      merged.back().second = iv.second;
    }
  }
  list.swap(merged);
}

void mergeSpans(SourceSpanMap& dst, const SourceSpanMap& src) {
  for (const auto& [path, list] : src) {
    auto& d = dst[path];
    for (const auto& iv : list) addInterval(d, iv.first, iv.second);
  }
}

uint64_t totalSpanBytes(const SourceSpanMap& spans) {
  uint64_t sum = 0;
  for (const auto& [_, list] : spans) {
    for (const auto& iv : list) sum += (iv.second - iv.first);
  }
  return sum;
}

constexpr int kFromFile = -1;
constexpr int kFromThisHandle = -2;   // storeHandle puts the id in

struct ByteSeg {
  std::string path;
  uint64_t fileOffset = 0;
  uint64_t len = 0;
  // Only in BufEntry::origin. Not kFromFile: the handle of a decoder, and
  // fileOffset is a place in its output.
  int from = kFromFile;
  bool reversed = false;
};

constexpr size_t kMaxExactSegments = 256;

// The part [lo, hi) of a row of segments.
std::vector<ByteSeg> cutSegments(const std::vector<ByteSeg>& in, uint64_t lo,
                                 uint64_t hi) {
  std::vector<ByteSeg> out;
  uint64_t cur = 0;
  for (const auto& seg : in) {
    const uint64_t end = cur + seg.len;
    const uint64_t a = std::max(cur, lo);
    const uint64_t b = std::min(end, hi);
    if (a < b) {
      ByteSeg part = seg;
      part.fileOffset += seg.reversed ? end - b : a - cur;
      part.len = b - a;
      out.push_back(std::move(part));
    }
    cur = end;
  }
  return out;
}

struct BufEntry {
  ces::Bytes data;
  std::vector<AuditSourceRef> sources;
  SourceSpanMap sourceSpans;
  // Monotonic union of exact (path, [lo, hi)) intervals read into this handle
  // (never collapsed to sentinel "").
  SourceSpanMap rawReadSpans;
  // Source paths that contributed to any opaque sentinel "" span in
  // sourceSpans; prevents "" + real-path concat from double-counting bytes of
  // the same file.
  std::set<std::string> opaqueRawPaths;
  std::vector<ByteSeg> segments;
  bool hasExactSegments = false;
  // Where the bytes come from, also after reverse, rot and xor_key. Empty when
  // the segments are too many.
  std::vector<ByteSeg> origin;
  bool isTransformed = false;
  bool usedAuthenticatedTransform = false;
  bool usedStrongAead = false;
  // True only when no partial read, slicing, subsetting, xor_key, or
  // unauthenticated cipher/mutation has touched this handle; required before
  // AEAD can stamp usedAuthenticatedTransform / usedStrongAead.
  bool pureForAead = true;
  bool hasXorOrSubsetting = false;
  // True once an invertible-IV unauthenticated AES mode (aes_cbc, aes_ctr, or
  // non-strict aes_gcm) or chacha20 has touched this handle; blocks chaining,
  // concat, xor_key, reversing, slicing, deinterleaving, raw inflate, and zip
  // extraction (anti-otp).
  bool hasUnauthIv = false;
  bool hasOpaqueMultiSourceSubset = false;
  // True on a raw full-file multi-source concat until a unifying container or
  // strict AEAD transform (gunzip/inflate/strict aes_gcm/chacha20_poly1305)
  // binds the shards together.
  bool needsUnifyingMultiSourceTransform = false;
  bool hasPartialRead = false;
  bool hasSmallSource = false;
  bool hasPostTransformMultiOwnerConcat = false;
  bool needsIndivisibleAfterMultiOwnerConcat = false;
  uint64_t totalXorKeyBytes = 0;
  std::string dagExpr;
};

// Collapse a handle's tracked source spans onto the shared opaque sentinel ""
// bounded by min(maxBytes, totalSpanBytes(sourceSpans)), recording every path
// in rawReadSpans into opaqueRawPaths so concatenating "" with a real read of
// the same file cannot double-count unique source bytes.
void clampOpaqueSpans(BufEntry& e, uint64_t maxBytes) {
  const uint64_t cap = std::min(maxBytes, totalSpanBytes(e.sourceSpans));
  for (const auto& [path, _] : e.rawReadSpans) {
    e.opaqueRawPaths.insert(path);
  }
  e.sourceSpans.clear();
  if (cap > 0) e.sourceSpans[""].emplace_back(0, cap);
}

struct HandleUd {
  uint32_t id = 0;
};

struct DslCtx {
  AuditDslHost* host = nullptr;
  const std::atomic<bool>* stopFlag = nullptr;
  AuditLimits lim;
  AuditCapabilities caps;
  AuditRates rates;
  std::vector<BufEntry> pool;
  size_t poolBytes = 0;
  uint32_t opCount = 0;
  uint32_t sliceCount = 0;
  uint32_t submitCount = 0;
  uint32_t paramBytesUsed = 0;
  uint32_t luaInstructions = 0;
  std::chrono::steady_clock::time_point deadline;
  bool inSubmit = false;
  bool submitted = false;
  AuditVerdict lastVerdict;
  uint64_t totalCharged = 0;
  uint32_t totalFilesActed = 0;
  std::string abortError;
  bool internalErrorRaised = false;
  std::string lastInternalError;
  // Staging fields populated inside C++ inner scopes and read by Lua API calls
  // AFTER all local C++ objects with destructors have been destroyed.
  std::string pendingErr;
  bool pendingFatal = false;
  std::string pendingSha;
  AuditVerdict pendingVerdict;
};

DslCtx* getCtx(lua_State* L) {
  lua_pushlightuserdata(L, const_cast<char*>(&kCtxKey));
  lua_rawget(L, LUA_REGISTRYINDEX);
  auto* ctx = static_cast<DslCtx*>(lua_touserdata(L, -1));
  lua_pop(L, 1);
  return ctx;
}

// Raise ctx->pendingErr AFTER all C++ locals in the calling binding have
// already exited scope (safe on both DWARF and setjmp/longjmp LuaJIT builds).
int raiseCtxErr(lua_State* L, DslCtx* ctx) {
  ctx->internalErrorRaised = true;
  ctx->lastInternalError = ctx->pendingErr;
  if (ctx->pendingFatal && ctx->abortError.empty()) {
    ctx->abortError = ctx->pendingErr;
  }
  const char* data = ctx->lastInternalError.data();
  const size_t len = ctx->lastInternalError.size();
  ctx->pendingErr.clear();
  ctx->pendingFatal = false;
  lua_pushlstring(L, data, len);
  return lua_error(L);
}

void hookBudget(lua_State* L, lua_Debug* /*ar*/) {
  DslCtx* ctx = getCtx(L);
  if (!ctx) return;
  if (!ctx->abortError.empty()) {
    lua_pushlstring(L, ctx->abortError.data(), ctx->abortError.size());
    lua_error(L);
    return;
  }
  ctx->luaInstructions += kHookStride;
  const char* reason = nullptr;
  if (ctx->stopFlag && ctx->stopFlag->load()) {
    reason = "server stopping";
  } else if (ctx->luaInstructions > ctx->lim.maxLuaInstructions) {
    reason = "max_lua_instructions exceeded";
  } else if (ctx->host->now() > ctx->deadline) {
    reason = "timeout_ms exceeded";
  }
  if (reason) {
    ctx->abortError = reason;
    // Re-arm on every instruction/call/return so nested pcall cannot outrun it.
    lua_sethook(L, hookBudget, LUA_MASKCOUNT | LUA_MASKCALL | LUA_MASKRET, 1);
    lua_pushstring(L, reason);
    lua_error(L);
  }
}

// Wrapped pcall/xpcall: immediately re-raise fatal budget/timeout/stop aborts
// so user scripts cannot trap infinite loops inside pcall().
int l_safe_pcall(lua_State* L) {
  DslCtx* ctx = getCtx(L);
  if (ctx && !ctx->abortError.empty()) {
    lua_pushlstring(L, ctx->abortError.data(), ctx->abortError.size());
    return lua_error(L);
  }
  luaL_checkany(L, 1);
  int status = lua_pcall(L, lua_gettop(L) - 1, LUA_MULTRET, 0);
  if (ctx && !ctx->abortError.empty()) {
    lua_pushlstring(L, ctx->abortError.data(), ctx->abortError.size());
    return lua_error(L);
  }
  if (status != 0 && ctx) {
    ctx->internalErrorRaised = false;
    ctx->lastInternalError.clear();
  }
  lua_pushboolean(L, status == 0 ? 1 : 0);
  lua_insert(L, 1);
  return lua_gettop(L);
}

int l_safe_xpcall(lua_State* L) {
  DslCtx* ctx = getCtx(L);
  if (ctx && !ctx->abortError.empty()) {
    lua_pushlstring(L, ctx->abortError.data(), ctx->abortError.size());
    return lua_error(L);
  }
  luaL_checkany(L, 2);
  lua_settop(L, 2);
  lua_insert(L, 1);  // errfunc at index 1, fn at index 2
  int status = lua_pcall(L, 0, LUA_MULTRET, 1);
  if (ctx && !ctx->abortError.empty()) {
    lua_pushlstring(L, ctx->abortError.data(), ctx->abortError.size());
    return lua_error(L);
  }
  if (status != 0 && ctx) {
    ctx->internalErrorRaised = false;
    ctx->lastInternalError.clear();
  }
  lua_pushboolean(L, status == 0 ? 1 : 0);
  lua_replace(L, 1);
  return lua_gettop(L);
}

// Non-throwing C++ validators (never call luaL_error or allocating Lua APIs
// while C++ locals exist).
bool checkOpBudget(DslCtx* ctx) {
  if (!ctx->abortError.empty()) {
    ctx->pendingErr = ctx->abortError;
    ctx->pendingFatal = true;
    return false;
  }
  if (ctx->stopFlag && ctx->stopFlag->load()) {
    ctx->pendingErr = "server stopping";
    ctx->pendingFatal = true;
    return false;
  }
  if (ctx->host->now() > ctx->deadline) {
    ctx->pendingErr = "timeout_ms exceeded";
    ctx->pendingFatal = true;
    return false;
  }
  if (ctx->opCount >= ctx->lim.maxOps) {
    ctx->pendingErr = "max_ops exceeded";
    return false;
  }
  ctx->opCount++;
  return true;
}

bool chargeParams(DslCtx* ctx, size_t n) {
  if (n > ctx->lim.maxParamBytes ||
      ctx->paramBytesUsed > ctx->lim.maxParamBytes - static_cast<uint32_t>(n)) {
    ctx->pendingErr = "max_param_bytes exceeded";
    return false;
  }
  ctx->paramBytesUsed += static_cast<uint32_t>(n);
  return true;
}

bool getStringArg(lua_State* L, DslCtx* ctx, int idx, std::string& out) {
  if (lua_type(L, idx) != LUA_TSTRING) {
    ctx->pendingErr = "expected string argument";
    return false;
  }
  size_t len = 0;
  const char* p = lua_tolstring(L, idx, &len);
  out.assign(p ? p : "", len);
  return true;
}

bool getParamStringArg(lua_State* L, DslCtx* ctx, int idx, std::string& out) {
  if (!getStringArg(L, ctx, idx, out)) return false;
  return chargeParams(ctx, out.size());
}

bool getIntArg(lua_State* L, DslCtx* ctx, int idx, int64_t& out) {
  if (lua_type(L, idx) != LUA_TNUMBER) {
    ctx->pendingErr = "expected integer argument";
    return false;
  }
  double d = lua_tonumber(L, idx);
  if (!std::isfinite(d) || d < -9007199254740992.0 ||
      d > 9007199254740992.0 || std::floor(d) != d) {
    ctx->pendingErr = "expected integer argument";
    return false;
  }
  out = static_cast<int64_t>(d);
  return true;
}

bool getHandleId(lua_State* L, DslCtx* ctx, int idx, uint32_t& outId) {
  void* p = lua_touserdata(L, idx);
  if (!p || !lua_getmetatable(L, idx)) {
    ctx->pendingErr = "expected buffer handle";
    return false;
  }
  lua_pushlightuserdata(L, const_cast<char*>(&kHandleMtKey));
  lua_rawget(L, LUA_REGISTRYINDEX);
  bool match = (lua_rawequal(L, -1, -2) != 0);
  lua_pop(L, 2);
  if (!match) {
    ctx->pendingErr = "expected buffer handle";
    return false;
  }
  auto* ud = static_cast<HandleUd*>(p);
  if (ud->id >= ctx->pool.size()) {
    ctx->pendingErr = "invalid buffer handle";
    return false;
  }
  outId = ud->id;
  return true;
}

std::string clipDag(const std::string& s) {
  if (s.size() <= kMaxDagExprLen) return s;
  return s.substr(0, kMaxDagExprLen - 3) + "...";
}

size_t remainingHandleCap(const DslCtx* ctx) {
  if (ctx->poolBytes >= ctx->lim.maxTotalBytes) return 0;
  size_t rem = ctx->lim.maxTotalBytes - ctx->poolBytes;
  return std::min<size_t>(rem, ctx->lim.maxHandleBytes);
}

bool storeHandle(DslCtx* ctx, BufEntry entry, uint32_t& outId) {
  if (ctx->pool.size() >= ctx->lim.maxHandles) {
    ctx->pendingErr = "max_handles exceeded";
    return false;
  }
  if (entry.data.empty()) {
    ctx->pendingErr = "empty transform output";
    return false;
  }
  if (entry.data.size() > ctx->lim.maxHandleBytes) {
    ctx->pendingErr = "max_handle_bytes exceeded";
    return false;
  }
  if (entry.data.size() > ctx->lim.maxTotalBytes ||
      ctx->poolBytes > ctx->lim.maxTotalBytes - entry.data.size()) {
    ctx->pendingErr = "max_total_bytes exceeded";
    return false;
  }
  entry.dagExpr = clipDag(entry.dagExpr);
  ctx->poolBytes += entry.data.size();
  outId = static_cast<uint32_t>(ctx->pool.size());
  for (auto& seg : entry.origin)
    if (seg.from == kFromThisHandle) seg.from = static_cast<int>(outId);
  ctx->pool.push_back(std::move(entry));
  return true;
}

int pushHandleId(lua_State* L, uint32_t id) {
  auto* ud = static_cast<HandleUd*>(lua_newuserdata(L, sizeof(HandleUd)));
  ud->id = id;
  lua_pushlightuserdata(L, const_cast<char*>(&kHandleMtKey));
  lua_rawget(L, LUA_REGISTRYINDEX);
  lua_setmetatable(L, -2);
  return 1;
}

// A file in /c/ or /k/ has an all-zero owner key. Two of them have no
// known common author, so each one counts by its path.
bool hasMultipleDistinctOwners(const std::vector<AuditSourceRef>& sources) {
  const std::string* first = nullptr;
  for (const auto& s : sources) {
    if (s.ownerHex.empty()) continue;
    const bool ownerless =
        s.ownerHex.find_first_not_of('0') == std::string::npos;
    const std::string& who = ownerless ? s.path : s.ownerHex;
    if (!first) {
      first = &who;
    } else if (*first != who) {
      return true;
    }
  }
  return false;
}

bool rejectIfMultiOwner(const BufEntry& in, const char* opName, DslCtx* ctx) {
  if (hasMultipleDistinctOwners(in.sources)) {
    ctx->pendingErr =
        std::string(opName) + " not permitted on multi-owner handle";
    return false;
  }
  return true;
}

void mergeSources(std::vector<AuditSourceRef>& dst,
                  const std::vector<AuditSourceRef>& src) {
  for (const auto& s : src) {
    bool found = false;
    for (auto& d : dst) {
      if (d.path == s.path && d.sha256Hex == s.sha256Hex) {
        d.length += s.length;
        found = true;
        break;
      }
    }
    if (!found) dst.push_back(s);
  }
}

uint64_t uniqueSourceBytes(const BufEntry& e) {
  uint64_t opaqueBytes = 0;
  uint64_t overlapRealBytes = 0;
  uint64_t disjointRealBytes = 0;
  for (const auto& [path, list] : e.sourceSpans) {
    uint64_t sum = 0;
    for (const auto& iv : list) sum += (iv.second - iv.first);
    if (path.empty()) {
      opaqueBytes += sum;
    } else if (e.opaqueRawPaths.count(path)) {
      overlapRealBytes += sum;
    } else {
      disjointRealBytes += sum;
    }
  }
  return std::min(totalSpanBytes(e.rawReadSpans),
                  disjointRealBytes + std::max(opaqueBytes, overlapRealBytes));
}

BufEntry derivedEntry(const BufEntry& in, ces::Bytes outData,
                      const std::string& opExpr, bool isTransform,
                      AuthPolicy authPolicy, bool preservesPureForAead,
                      bool setsXorOrSubsetting, uint64_t addXorKeyBytes = 0,
                      bool setsUnauthIv = false,
                      bool setsOpaqueMultiSourceSubset = false,
                      bool unifiesMultiSource = false) {
  BufEntry e;
  e.data = std::move(outData);
  e.sources = in.sources;
  e.sourceSpans = in.sourceSpans;
  e.rawReadSpans = in.rawReadSpans;
  e.opaqueRawPaths = in.opaqueRawPaths;
  e.hasExactSegments = false;
  // The output of a decoder is a text of its own, but not when the caller put its
  // input together: some cuts of one letter can give any text.
  if (in.origin.size() == 1)
    e.origin.push_back(ByteSeg{"", 0, e.data.size(), kFromThisHandle});
  e.isTransformed = in.isTransformed || isTransform;
  if (authPolicy == AuthPolicy::kSetStrongAeadIfPure) {
    e.usedAuthenticatedTransform = in.pureForAead;
    e.usedStrongAead = in.pureForAead;
  } else if (authPolicy == AuthPolicy::kSetGcmIfPure) {
    e.usedAuthenticatedTransform = in.pureForAead;
    e.usedStrongAead = false;
  } else if (authPolicy == AuthPolicy::kPreserve) {
    e.usedAuthenticatedTransform = in.usedAuthenticatedTransform;
    e.usedStrongAead = in.usedStrongAead;
  } else {
    e.usedAuthenticatedTransform = false;
    e.usedStrongAead = false;
  }
  e.pureForAead = in.pureForAead && preservesPureForAead;
  e.hasXorOrSubsetting = in.hasXorOrSubsetting || setsXorOrSubsetting;
  e.hasUnauthIv = in.hasUnauthIv || setsUnauthIv;
  e.hasOpaqueMultiSourceSubset =
      in.hasOpaqueMultiSourceSubset || setsOpaqueMultiSourceSubset;
  e.needsUnifyingMultiSourceTransform =
      unifiesMultiSource ? false : in.needsUnifyingMultiSourceTransform;
  e.hasPartialRead = in.hasPartialRead;
  e.hasSmallSource = in.hasSmallSource;
  e.hasPostTransformMultiOwnerConcat = in.hasPostTransformMultiOwnerConcat;
  // Only PRF-keyed empty-AAD AEAD (chacha20_poly1305) clears multi-owner guard
  // (AES-GCM J0 tags are forgeable in 2^32 chosen-key work).
  e.needsIndivisibleAfterMultiOwnerConcat =
      (authPolicy == AuthPolicy::kSetStrongAeadIfPure && in.pureForAead)
          ? false
          : in.needsIndivisibleAfterMultiOwnerConcat;
  e.totalXorKeyBytes = in.totalXorKeyBytes + addXorKeyBytes;
  e.dagExpr = opExpr;
  return e;
}

std::string sha256HexOf(const ces::Bytes& data) {
  minx::Hash h = ces::sha256(data.data(), data.size());
  return ces::bytesToHex(std::span<const uint8_t>(h.data(), h.size()));
}

// Redact caller-chosen path suffixes from dagExpr (keep zone + 12-hex hash) so
// arbitrary /p/ filenames cannot inject prompt text into Stage-2 LLM calls.
std::string redactPathForDag(const std::string& path) {
  std::string zone = "/";
  if (path.rfind("/p/", 0) == 0) zone = "/p/";
  else if (path.rfind("/f/", 0) == 0) zone = "/f/";
  else if (path.rfind("/h/", 0) == 0) zone = "/h/";
  else if (path.rfind("/c/", 0) == 0) zone = "/c/";
  else if (path.rfind("/k/", 0) == 0) zone = "/k/";
  minx::Hash h = ces::sha256(
      reinterpret_cast<const uint8_t*>(path.data()), path.size());
  return zone + "#" + ces::bytesToHex(std::span<const uint8_t>(h.data(), 6));
}

bool pumpBounded(CryptoPP::BufferedTransformation& filter,
                 const ces::Bytes& input, size_t maxOut, ces::Bytes& out,
                 std::string& errOut, bool rejectAfterEnd = false) {
  out.clear();
  try {
    bool sawEnd = false;
    filter.Attach(new BoundedBytesSink(out, maxOut, rejectAfterEnd, &sawEnd));
    constexpr size_t kChunk = 4096;
    for (size_t off = 0; off < input.size(); off += kChunk) {
      size_t n = std::min(kChunk, input.size() - off);
      filter.Put(input.data() + off, n);
    }
    filter.MessageEnd();
    if (rejectAfterEnd && !sawEnd) {
      errOut = "truncated compressed stream";
      return false;
    }
    return true;
  } catch (const BombLimitExceeded& e) {
    errOut = e.what();
    return false;
  } catch (const TrailingBytesErr& e) {
    errOut = e.what();
    return false;
  } catch (const CryptoPP::Exception& e) {
    errOut = e.what();
    return false;
  }
}

bool isAsciiWs(uint8_t c) {
  return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

// Verify every contributing source file in a multi-source base64/hex input
// provides at least one non-whitespace (and, for base64, non-'=') data byte
// (prevents framing an innocent whitespace/padding-only sibling file whose
// bytes are completely stripped by decoding).
bool allSourcesHaveNonWhitespace(const BufEntry& in, bool ignoreEquals) {
  if (in.sources.size() <= 1) return true;
  if (!in.hasExactSegments) return false;
  std::set<std::string> active;
  size_t off = 0;
  for (const auto& seg : in.segments) {
    size_t segEnd = std::min(in.data.size(), off + static_cast<size_t>(seg.len));
    for (size_t i = off; i < segEnd; ++i) {
      uint8_t c = in.data[i];
      if (!isAsciiWs(c) && !(ignoreEquals && c == '=')) {
        active.insert(seg.path);
        break;
      }
    }
    off = segEnd;
  }
  for (const auto& s : in.sources) {
    if (!active.count(s.path)) return false;
  }
  return true;
}

bool validateStrictHex(const ces::Bytes& in) {
  size_t digits = 0;
  for (uint8_t c : in) {
    if (isAsciiWs(c)) continue;
    bool isHex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                 (c >= 'A' && c <= 'F');
    if (!isHex) return false;
    digits++;
  }
  return digits > 0 && (digits % 2) == 0;
}

bool validateStrictBase64(const ces::Bytes& in) {
  size_t chars = 0;
  size_t padCount = 0;
  for (uint8_t c : in) {
    if (isAsciiWs(c)) continue;
    if (c == '=') {
      padCount++;
      if (padCount > 2) return false;
      chars++;
      continue;
    }
    if (padCount > 0) return false;  // data after '=' padding
    bool isB64 = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                 (c >= '0' && c <= '9') || c == '+' || c == '/';
    if (!isB64) return false;
    chars++;
  }
  if (chars == 0 || (chars % 4) == 1) return false;
  if (padCount > 0 && (chars % 4) != 0) return false;
  return (chars - padCount) >= 2;
}

// Extract one named entry from a ZIP archive via EOCD + Central Directory,
// supporting stored (0) and deflate (8), with overflow-safe bounds checks.
bool extractZipEntryBounded(const ces::Bytes& zip, const std::string& target,
                            size_t maxOut, ces::Bytes& out,
                            std::string& errOut) {
  out.clear();
  if (zip.size() < 22) {
    errOut = "invalid zip";
    return false;
  }
  size_t minOff = zip.size() > 65557 ? zip.size() - 65557 : 0;
  size_t eocd = std::string::npos;
  for (size_t i = zip.size() - 22;; --i) {
    if (ces::Buffer::peekLE<uint32_t>(zip.data() + i) == 0x06054b50u) {
      uint16_t commentLen = ces::Buffer::peekLE<uint16_t>(zip.data() + i + 20);
      if (i + 22u + static_cast<size_t>(commentLen) == zip.size()) {
        eocd = i;
        break;
      }
    }
    if (i == minOff) break;
  }
  if (eocd == std::string::npos) {
    errOut = "zip eocd not found";
    return false;
  }
  uint16_t totalEntries = ces::Buffer::peekLE<uint16_t>(zip.data() + eocd + 10);
  uint32_t cdSize = ces::Buffer::peekLE<uint32_t>(zip.data() + eocd + 12);
  uint32_t cdOff = ces::Buffer::peekLE<uint32_t>(zip.data() + eocd + 16);
  if (cdOff > zip.size() || cdSize > zip.size() - cdOff) {
    errOut = "corrupt zip central directory";
    return false;
  }

  size_t pos = static_cast<size_t>(cdOff);
  const size_t cdEnd = static_cast<size_t>(cdOff) + static_cast<size_t>(cdSize);
  for (uint16_t idx = 0; idx < totalEntries && pos + 46 <= cdEnd; ++idx) {
    if (ces::Buffer::peekLE<uint32_t>(zip.data() + pos) != 0x02014b50u) {
      errOut = "corrupt zip cd header";
      return false;
    }
    uint16_t method = ces::Buffer::peekLE<uint16_t>(zip.data() + pos + 10);
    uint32_t cdCrc = ces::Buffer::peekLE<uint32_t>(zip.data() + pos + 16);
    uint32_t compSize = ces::Buffer::peekLE<uint32_t>(zip.data() + pos + 20);
    uint32_t uncompSize = ces::Buffer::peekLE<uint32_t>(zip.data() + pos + 24);
    uint16_t nameLen = ces::Buffer::peekLE<uint16_t>(zip.data() + pos + 28);
    uint16_t extraLen = ces::Buffer::peekLE<uint16_t>(zip.data() + pos + 30);
    uint16_t commentLen = ces::Buffer::peekLE<uint16_t>(zip.data() + pos + 32);
    uint32_t lfhOff = ces::Buffer::peekLE<uint32_t>(zip.data() + pos + 42);
    size_t entryMeta = 46u + static_cast<size_t>(nameLen) +
                       static_cast<size_t>(extraLen) +
                       static_cast<size_t>(commentLen);
    if (entryMeta > cdEnd - pos) {
      errOut = "truncated zip cd entry";
      return false;
    }
    std::string name(reinterpret_cast<const char*>(zip.data() + pos + 46),
                     nameLen);
    pos += entryMeta;
    if (name != target) continue;

    if (uncompSize > maxOut) {
      errOut = "output exceeds max_handle_bytes";
      return false;
    }
    const size_t lfh = static_cast<size_t>(lfhOff);
    if (lfh > zip.size() || zip.size() - lfh < 30 ||
        ces::Buffer::peekLE<uint32_t>(zip.data() + lfh) != 0x04034b50u) {
      errOut = "corrupt zip local header";
      return false;
    }
    uint16_t lNameLen = ces::Buffer::peekLE<uint16_t>(zip.data() + lfh + 26);
    uint16_t lExtraLen = ces::Buffer::peekLE<uint16_t>(zip.data() + lfh + 28);
    size_t hdrBytes = 30u + static_cast<size_t>(lNameLen) +
                      static_cast<size_t>(lExtraLen);
    if (hdrBytes > zip.size() - lfh) {
      errOut = "truncated zip local header";
      return false;
    }
    size_t dataOff = lfh + hdrBytes;
    if (compSize > zip.size() - dataOff) {
      errOut = "truncated zip entry data";
      return false;
    }
    bool extracted = false;
    if (method == 0) {
      if (compSize > maxOut || compSize != uncompSize) {
        errOut = compSize > maxOut ? "output exceeds max_handle_bytes"
                                   : "zip entry size mismatch";
        return false;
      }
      out.assign(zip.begin() + static_cast<ptrdiff_t>(dataOff),
                 zip.begin() + static_cast<ptrdiff_t>(dataOff + compSize));
      extracted = true;
    } else if (method == 8) {
      ces::Bytes comp(zip.begin() + static_cast<ptrdiff_t>(dataOff),
                      zip.begin() + static_cast<ptrdiff_t>(dataOff + compSize));
      CryptoPP::Inflator inf;
      if (!pumpBounded(inf, comp, maxOut, out, errOut,
                       /*rejectAfterEnd=*/true)) {
        return false;
      }
      extracted = true;
    } else {
      errOut = "unsupported zip compression method";
      return false;
    }
    if (extracted) {
      if (out.size() != uncompSize) {
        errOut = "zip entry size mismatch";
        return false;
      }
      uint8_t gotDigest[4] = {};
      CryptoPP::CRC32 crc32;
      crc32.CalculateDigest(gotDigest, out.data(), out.size());
      if (ces::Buffer::peekLE<uint32_t>(gotDigest) != cdCrc) {
        errOut = "zip entry crc32 mismatch";
        return false;
      }
      return true;
    }
  }
  errOut = "zip entry not found";
  return false;
}

bool validAesKeyLen(size_t n) { return n == 16 || n == 24 || n == 32; }

// --- Lua bindings ---
// Every binding scopes ALL C++ locals with non-trivial destructors inside an
// inner block that exits BEFORE any lua_error() or allocating Lua C API call.

int l_caps(lua_State* L) {
  DslCtx* ctx = getCtx(L);
  lua_newtable(L);
  lua_pushboolean(L, ctx->caps.stage0 ? 1 : 0);
  lua_setfield(L, -2, "stage0");
  lua_pushboolean(L, ctx->caps.llm ? 1 : 0);
  lua_setfield(L, -2, "llm");
  lua_pushboolean(L, ctx->caps.vision ? 1 : 0);
  lua_setfield(L, -2, "vision");

  lua_newtable(L);
  const auto& names = auditDslTransformNames();
  for (size_t i = 0; i < names.size(); ++i) {
    lua_pushlstring(L, names[i].data(), names[i].size());
    lua_rawseti(L, -2, static_cast<int>(i + 1));
  }
  lua_setfield(L, -2, "transforms");

  lua_newtable(L);
  lua_pushnumber(L, static_cast<double>(ctx->lim.maxOps));
  lua_setfield(L, -2, "max_ops");
  lua_pushnumber(L, static_cast<double>(ctx->lim.maxSlices));
  lua_setfield(L, -2, "max_slices");
  lua_pushnumber(L, static_cast<double>(ctx->lim.maxHandles));
  lua_setfield(L, -2, "max_handles");
  lua_pushnumber(L, static_cast<double>(ctx->lim.maxSubmits));
  lua_setfield(L, -2, "max_submits");
  lua_pushnumber(L, static_cast<double>(ctx->lim.maxParamBytes));
  lua_setfield(L, -2, "max_param_bytes");
  lua_pushnumber(L, static_cast<double>(ctx->lim.maxHandleBytes));
  lua_setfield(L, -2, "max_handle_bytes");
  lua_pushnumber(L, static_cast<double>(ctx->lim.maxTotalBytes));
  lua_setfield(L, -2, "max_total_bytes");
  lua_pushnumber(L, static_cast<double>(ctx->lim.maxLuaInstructions));
  lua_setfield(L, -2, "max_lua_instructions");
  lua_pushnumber(L, static_cast<double>(ctx->lim.timeoutMs));
  lua_setfield(L, -2, "timeout_ms");
  lua_setfield(L, -2, "limits");
  return 1;
}

int l_rates(lua_State* L) {
  DslCtx* ctx = getCtx(L);
  lua_newtable(L);
  lua_pushnumber(L, static_cast<double>(ctx->rates.flatFee));
  lua_setfield(L, -2, "flat_fee");
  lua_pushnumber(L, static_cast<double>(ctx->rates.byteFee));
  lua_setfield(L, -2, "byte_fee");
  lua_pushnumber(L, static_cast<double>(ctx->rates.llmSurcharge));
  lua_setfield(L, -2, "llm_surcharge");
  lua_pushnumber(L, static_cast<double>(ctx->rates.feeQuery));
  lua_setfield(L, -2, "fee_query");
  lua_pushnumber(L, static_cast<double>(ctx->rates.priceUnit));
  lua_setfield(L, -2, "price_unit");
  return 1;
}

int l_balance(lua_State* L) {
  DslCtx* ctx = getCtx(L);
  int64_t bal = 0;
  ctx->pendingErr.clear();
  ctx->pendingFatal = false;
  try {
    if (checkOpBudget(ctx)) {
      bal = ctx->host->callerBalance();
    }
  } catch (const std::exception& e) {
    ctx->pendingErr = e.what();
    ctx->pendingFatal = true;
  } catch (...) {
    ctx->pendingErr = "balance query failed";
    ctx->pendingFatal = true;
  }
  if (!ctx->pendingErr.empty()) return raiseCtxErr(L, ctx);
  lua_pushnumber(L, static_cast<double>(bal));
  return 1;
}

int l_stat(lua_State* L) {
  DslCtx* ctx = getCtx(L);
  bool found = false;
  uint64_t sz = 0;
  ctx->pendingErr.clear();
  ctx->pendingFatal = false;
  ctx->pendingSha.clear();
  {
    try {
      std::string path, owner;
      if (checkOpBudget(ctx) && getStringArg(L, ctx, 1, path)) {
        found = ctx->host->statPublicFile(path, sz, ctx->pendingSha, owner);
      }
    } catch (const std::exception& e) {
      ctx->pendingErr = e.what();
    } catch (...) {
      ctx->pendingErr = "stat failed";
    }
  }
  if (!ctx->pendingErr.empty()) return raiseCtxErr(L, ctx);
  if (!found) {
    lua_pushnil(L);
    return 1;
  }
  lua_newtable(L);
  lua_pushboolean(L, 1);
  lua_setfield(L, -2, "exists");
  lua_pushnumber(L, static_cast<double>(sz));
  lua_setfield(L, -2, "size");
  lua_pushlstring(L, ctx->pendingSha.data(), ctx->pendingSha.size());
  lua_setfield(L, -2, "sha256");
  return 1;
}

int l_len(lua_State* L) {
  DslCtx* ctx = getCtx(L);
  size_t len = 0;
  ctx->pendingErr.clear();
  ctx->pendingFatal = false;
  {
    uint32_t id = 0;
    if (checkOpBudget(ctx) && getHandleId(L, ctx, 1, id)) {
      len = ctx->pool[id].data.size();
    }
  }
  if (!ctx->pendingErr.empty()) return raiseCtxErr(L, ctx);
  lua_pushnumber(L, static_cast<double>(len));
  return 1;
}

int l_read(lua_State* L) {
  DslCtx* ctx = getCtx(L);
  uint32_t newId = 0;
  ctx->pendingErr.clear();
  ctx->pendingFatal = false;
  {
    try {
      std::string path;
      int64_t offset = 0;
      bool hasLen = !lua_isnoneornil(L, 3);
      int64_t reqLen = 0;
      if (checkOpBudget(ctx) && getStringArg(L, ctx, 1, path) &&
          (lua_isnoneornil(L, 2) || getIntArg(L, ctx, 2, offset)) &&
          (!hasLen || getIntArg(L, ctx, 3, reqLen))) {
        if (offset < 0 || (hasLen && reqLen <= 0)) {
          ctx->pendingErr = "offset must be >= 0 and length must be > 0";
        } else if ((offset > 0 || hasLen) &&
                   ctx->sliceCount >= ctx->lim.maxSlices) {
          ctx->pendingErr = "max_slices exceeded";
        } else {
          size_t cap = remainingHandleCap(ctx);
          if (cap == 0) {
            ctx->pendingErr = "max_total_bytes exceeded";
          } else if (hasLen && static_cast<uint64_t>(reqLen) > cap) {
            ctx->pendingErr = "max_handle_bytes exceeded";
          } else {
            uint64_t want = hasLen ? static_cast<uint64_t>(reqLen)
                                   : static_cast<uint64_t>(cap);
            ces::Bytes raw;
            uint64_t totalSize = 0;
            std::string sha, owner;
            if (!ctx->host->readPublicFile(path, static_cast<uint64_t>(offset),
                                           want, raw, totalSize, sha, owner)) {
              if (offset > 0 || hasLen) ctx->sliceCount++;
              ctx->pendingErr = "file not found";
            } else if (static_cast<uint64_t>(offset) > totalSize) {
              if (offset > 0 || hasLen) ctx->sliceCount++;
              ctx->pendingErr = "offset past eof";
            } else if (!hasLen &&
                       totalSize - static_cast<uint64_t>(offset) > cap) {
              if (offset > 0 || hasLen) ctx->sliceCount++;
              ctx->pendingErr = "max_handle_bytes exceeded";
            } else if (raw.empty()) {
              if (offset > 0 || hasLen) ctx->sliceCount++;
              ctx->pendingErr = "empty read";
            } else {
              const bool isPartial = (offset > 0 || raw.size() < totalSize);
              if (isPartial && ctx->sliceCount >= ctx->lim.maxSlices) {
                ctx->pendingErr = "max_slices exceeded";
              } else {
                if (isPartial) ctx->sliceCount++;
                BufEntry entry;
                entry.data = std::move(raw);
                entry.isTransformed = isPartial;
                entry.pureForAead = !isPartial;
                entry.hasXorOrSubsetting = isPartial;
                entry.hasPartialRead = isPartial;
                entry.hasSmallSource = (totalSize < kMinMultiOwnerShardBytes);
                entry.hasExactSegments = true;
                entry.segments.push_back(ByteSeg{
                    path, static_cast<uint64_t>(offset), entry.data.size()});
                entry.origin = entry.segments;
                addInterval(entry.sourceSpans[path],
                            static_cast<uint64_t>(offset),
                            static_cast<uint64_t>(offset) + entry.data.size());
                entry.rawReadSpans = entry.sourceSpans;
                AuditSourceRef ref;
                ref.path = path;
                ref.ownerHex = owner;
                ref.sha256Hex = sha;
                ref.offset = static_cast<uint64_t>(offset);
                ref.length = entry.data.size();
                ref.totalSize = totalSize;
                entry.sources.push_back(std::move(ref));
                entry.dagExpr = "read(\"" + redactPathForDag(path) + "\"," +
                                std::to_string(offset) + "," +
                                std::to_string(entry.data.size()) + ")";
                storeHandle(ctx, std::move(entry), newId);
              }
            }
          }
        }
      }
    } catch (const std::exception& e) {
      ctx->pendingErr = e.what();
    } catch (...) {
      ctx->pendingErr = "read failed";
    }
  }
  if (!ctx->pendingErr.empty()) return raiseCtxErr(L, ctx);
  return pushHandleId(L, newId);
}

int l_slice(lua_State* L) {
  DslCtx* ctx = getCtx(L);
  uint32_t newId = 0;
  ctx->pendingErr.clear();
  ctx->pendingFatal = false;
  {
    try {
      uint32_t id = 0;
      int64_t offset = 0, len = 0;
      if (checkOpBudget(ctx) && getHandleId(L, ctx, 1, id) &&
          getIntArg(L, ctx, 2, offset) && getIntArg(L, ctx, 3, len)) {
        if (ctx->sliceCount >= ctx->lim.maxSlices) {
          ctx->pendingErr = "max_slices exceeded";
        } else {
          ctx->sliceCount++;
          const BufEntry& in = ctx->pool[id];
          if (!rejectIfMultiOwner(in, "slice", ctx)) {
            // error populated
          } else if (in.totalXorKeyBytes > 0) {
            ctx->pendingErr = "slice not permitted after xor_key (anti-otp)";
          } else if (in.hasUnauthIv) {
            ctx->pendingErr =
                "slice not permitted after unauthenticated IV cipher (anti-otp)";
          } else if (offset < 0 || len <= 0 ||
                     static_cast<uint64_t>(offset) > in.data.size() ||
                     static_cast<uint64_t>(len) >
                         in.data.size() - static_cast<uint64_t>(offset)) {
            ctx->pendingErr = "slice out of range";
          } else {
            ces::Bytes out(
                in.data.begin() + static_cast<ptrdiff_t>(offset),
                in.data.begin() + static_cast<ptrdiff_t>(offset + len));
            std::string expr = "slice(" + in.dagExpr + "," +
                               std::to_string(offset) + "," +
                               std::to_string(len) + ")";
            BufEntry derived = derivedEntry(in, std::move(out), expr, true,
                                            AuthPolicy::kClear, false, true);
            const uint64_t sliceLo = static_cast<uint64_t>(offset);
            const uint64_t sliceHi = sliceLo + static_cast<uint64_t>(len);
            derived.origin = cutSegments(in.origin, sliceLo, sliceHi);
            if (in.hasExactSegments) {
              // Slice exact ordered byte segments so sourceSpans and sources
              // reflect only files that actually contributed bytes to [offset,
              // offset + len).
              derived.segments = cutSegments(in.segments, sliceLo, sliceHi);
              derived.sourceSpans.clear();
              for (const auto& seg : derived.segments)
                addInterval(derived.sourceSpans[seg.path], seg.fileOffset,
                            seg.fileOffset + seg.len);
              derived.hasExactSegments = true;
              derived.rawReadSpans = derived.sourceSpans;
              derived.opaqueRawPaths.clear();
              std::vector<AuditSourceRef> keptSources;
              for (const auto& s : in.sources) {
                if (derived.sourceSpans.count(s.path)) {
                  keptSources.push_back(s);
                }
              }
              if (!keptSources.empty()) derived.sources = std::move(keptSources);
            } else {
              if (in.sources.size() > 1) {
                derived.hasOpaqueMultiSourceSubset = true;
              }
              clampOpaqueSpans(derived, derived.data.size());
            }
            storeHandle(ctx, std::move(derived), newId);
          }
        }
      }
    } catch (const std::exception& e) {
      ctx->pendingErr = e.what();
    } catch (...) {
      ctx->pendingErr = "slice failed";
    }
  }
  if (!ctx->pendingErr.empty()) return raiseCtxErr(L, ctx);
  return pushHandleId(L, newId);
}

int l_concat(lua_State* L) {
  DslCtx* ctx = getCtx(L);
  uint32_t newId = 0;
  ctx->pendingErr.clear();
  ctx->pendingFatal = false;
  {
    try {
      if (checkOpBudget(ctx)) {
        std::vector<uint32_t> ids;
        int nargs = lua_gettop(L);
        if (nargs == 1 && lua_istable(L, 1)) {
          size_t n = lua_objlen(L, 1);
          if (n == 0) {
            ctx->pendingErr = "concat requires at least one handle";
          } else if (n > ctx->lim.maxHandles) {
            ctx->pendingErr = "concat exceeds max_handles";
          } else {
            ids.reserve(n);
            for (size_t i = 1; i <= n; ++i) {
              lua_rawgeti(L, 1, static_cast<int>(i));
              uint32_t id = 0;
              bool ok = getHandleId(L, ctx, -1, id);
              lua_pop(L, 1);
              if (!ok) break;
              ids.push_back(id);
            }
          }
        } else {
          if (nargs < 1) {
            ctx->pendingErr = "concat requires at least one handle";
          } else if (static_cast<uint32_t>(nargs) > ctx->lim.maxHandles) {
            ctx->pendingErr = "concat exceeds max_handles";
          } else {
            ids.reserve(static_cast<size_t>(nargs));
            for (int i = 1; i <= nargs; ++i) {
              uint32_t id = 0;
              if (!getHandleId(L, ctx, i, id)) break;
              ids.push_back(id);
            }
          }
        }

        if (ctx->pendingErr.empty()) {
          size_t totalLen = 0;
          size_t cap = remainingHandleCap(ctx);
          for (uint32_t id : ids) {
            size_t n = ctx->pool[id].data.size();
            if (n > cap || totalLen > cap - n) {
              ctx->pendingErr = "max_handle_bytes exceeded";
              break;
            }
            totalLen += n;
          }
          if (ctx->pendingErr.empty()) {
            BufEntry out;
            out.data.reserve(totalLen);
            bool anyTransformed = false;
            bool allPure = !ids.empty();
            bool allExact = !ids.empty();
            bool allPlaced = !ids.empty();
            bool anyXorSub = (ids.size() > 1);
            bool anyUnauthIv = false;
            bool anyOpaqueSubset = false;
            bool anyNeedsUnifying = false;
            bool anyPartialRead = false;
            bool anySmallSource = false;
            bool anyPostFlag = false;
            bool anyNeedsIndiv = false;
            uint64_t sumXorKeyBytes = 0;
            std::string dag = "concat(";
            bool dagClipped = false;
            for (size_t i = 0; i < ids.size(); ++i) {
              const BufEntry& part = ctx->pool[ids[i]];
              out.data.insert(out.data.end(), part.data.begin(),
                              part.data.end());
              mergeSources(out.sources, part.sources);
              mergeSpans(out.sourceSpans, part.sourceSpans);
              mergeSpans(out.rawReadSpans, part.rawReadSpans);
              out.opaqueRawPaths.insert(part.opaqueRawPaths.begin(),
                                        part.opaqueRawPaths.end());
              if (allExact) {
                if (!part.hasExactSegments ||
                    out.segments.size() + part.segments.size() >
                        kMaxExactSegments) {
                  allExact = false;
                  out.segments.clear();
                } else {
                  out.segments.insert(out.segments.end(),
                                      part.segments.begin(),
                                      part.segments.end());
                }
              }
              if (part.origin.empty() ||
                  out.origin.size() + part.origin.size() > kMaxExactSegments)
                allPlaced = false;
              if (allPlaced)
                out.origin.insert(out.origin.end(), part.origin.begin(),
                                  part.origin.end());
              anyTransformed = anyTransformed || part.isTransformed;
              allPure = allPure && part.pureForAead;
              anyXorSub = anyXorSub || part.hasXorOrSubsetting;
              anyUnauthIv = anyUnauthIv || part.hasUnauthIv;
              anyOpaqueSubset =
                  anyOpaqueSubset || part.hasOpaqueMultiSourceSubset;
              anyNeedsUnifying =
                  anyNeedsUnifying || part.needsUnifyingMultiSourceTransform;
              anyPartialRead = anyPartialRead || part.hasPartialRead;
              anySmallSource = anySmallSource || part.hasSmallSource;
              anyPostFlag = anyPostFlag || part.hasPostTransformMultiOwnerConcat;
              anyNeedsIndiv =
                  anyNeedsIndiv || part.needsIndivisibleAfterMultiOwnerConcat;
              if (part.totalXorKeyBytes > kMaxXorKeyBytes - sumXorKeyBytes) {
                ctx->pendingErr =
                    "xor_key total key bytes exceeds 64 (anti-otp)";
                break;
              }
              sumXorKeyBytes += part.totalXorKeyBytes;
              if (!dagClipped) {
                if (i > 0) dag.push_back(',');
                if (dag.size() + part.dagExpr.size() > kMaxDagExprLen) {
                  dag += "...";
                  dagClipped = true;
                } else {
                  dag += part.dagExpr;
                }
              }
            }
            dag.push_back(')');
            out.hasExactSegments = allExact;
            if (!allPlaced) out.origin.clear();
            out.isTransformed = anyTransformed || (ids.size() > 1);
            // Multi-handle concat never stays authenticated (prevents post-AEAD
            // splicing or duplication).
            out.usedAuthenticatedTransform =
                (ids.size() == 1) ? ctx->pool[ids[0]].usedAuthenticatedTransform
                                  : false;
            out.usedStrongAead =
                (ids.size() == 1) ? ctx->pool[ids[0]].usedStrongAead : false;
            out.pureForAead = allPure;
            out.hasXorOrSubsetting = anyXorSub;
            out.hasUnauthIv = anyUnauthIv;
            out.hasOpaqueMultiSourceSubset = anyOpaqueSubset;
            out.needsUnifyingMultiSourceTransform = anyNeedsUnifying;
            out.hasPartialRead = anyPartialRead;
            out.hasSmallSource = anySmallSource;
            out.hasPostTransformMultiOwnerConcat = anyPostFlag;
            out.needsIndivisibleAfterMultiOwnerConcat = anyNeedsIndiv;
            out.totalXorKeyBytes = sumXorKeyBytes;
            if (ids.size() > 1 && anyUnauthIv && ctx->pendingErr.empty()) {
              ctx->pendingErr =
                  "concat not permitted on unauthenticated IV cipher handles "
                  "(anti-otp)";
            }
            if (out.sources.size() > 1) {
              if (anyPartialRead || anyTransformed) {
                out.hasOpaqueMultiSourceSubset = true;
              } else {
                out.needsUnifyingMultiSourceTransform = true;
              }
            }
            if (hasMultipleDistinctOwners(out.sources)) {
              if (anyTransformed || anyPartialRead || anySmallSource) {
                out.hasPostTransformMultiOwnerConcat = true;
              } else {
                out.needsIndivisibleAfterMultiOwnerConcat = true;
              }
            }
            out.dagExpr = std::move(dag);
            if (ctx->pendingErr.empty()) {
              storeHandle(ctx, std::move(out), newId);
            }
          }
        }
      }
    } catch (const std::exception& e) {
      ctx->pendingErr = e.what();
    } catch (...) {
      ctx->pendingErr = "concat failed";
    }
  }
  if (!ctx->pendingErr.empty()) return raiseCtxErr(L, ctx);
  return pushHandleId(L, newId);
}

int l_reverse(lua_State* L) {
  DslCtx* ctx = getCtx(L);
  uint32_t newId = 0;
  ctx->pendingErr.clear();
  ctx->pendingFatal = false;
  {
    try {
      uint32_t id = 0;
      if (checkOpBudget(ctx) && getHandleId(L, ctx, 1, id)) {
        const BufEntry& in = ctx->pool[id];
        if (!rejectIfMultiOwner(in, "reverse", ctx)) {
          // error populated
        } else if (in.hasUnauthIv) {
          ctx->pendingErr =
              "reverse not permitted after unauthenticated IV cipher (anti-otp)";
        } else {
          ces::Bytes out(in.data.rbegin(), in.data.rend());
          BufEntry derived =
              derivedEntry(in, std::move(out), "reverse(" + in.dagExpr + ")",
                           true, AuthPolicy::kClear, false, false);
          derived.origin.assign(in.origin.rbegin(), in.origin.rend());
          for (auto& seg : derived.origin) seg.reversed = !seg.reversed;
          storeHandle(ctx, std::move(derived), newId);
        }
      }
    } catch (const std::exception& e) {
      ctx->pendingErr = e.what();
    } catch (...) {
      ctx->pendingErr = "reverse failed";
    }
  }
  if (!ctx->pendingErr.empty()) return raiseCtxErr(L, ctx);
  return pushHandleId(L, newId);
}

int l_deinterleave(lua_State* L) {
  DslCtx* ctx = getCtx(L);
  uint32_t newId = 0;
  ctx->pendingErr.clear();
  ctx->pendingFatal = false;
  {
    try {
      uint32_t id = 0;
      int64_t stride = 0, offset = 0;
      if (checkOpBudget(ctx) && getHandleId(L, ctx, 1, id) &&
          getIntArg(L, ctx, 2, stride) &&
          (lua_isnoneornil(L, 3) || getIntArg(L, ctx, 3, offset))) {
        if (ctx->sliceCount >= ctx->lim.maxSlices) {
          ctx->pendingErr = "max_slices exceeded";
        } else {
          ctx->sliceCount++;
          const BufEntry& in = ctx->pool[id];
          if (!rejectIfMultiOwner(in, "deinterleave", ctx)) {
            // error populated
          } else if (in.totalXorKeyBytes > 0) {
            ctx->pendingErr =
                "deinterleave not permitted after xor_key (anti-otp)";
          } else if (in.hasUnauthIv) {
            ctx->pendingErr =
                "deinterleave not permitted after unauthenticated IV cipher "
                "(anti-otp)";
          } else if (stride < 2 || stride > 4096 || offset < 0 ||
                     offset >= stride) {
            ctx->pendingErr = "invalid deinterleave stride or offset";
          } else {
            ces::Bytes out;
            out.reserve(in.data.size() / static_cast<size_t>(stride) + 1);
            for (size_t i = static_cast<size_t>(offset); i < in.data.size();
                 i += static_cast<size_t>(stride)) {
              out.push_back(in.data[i]);
            }
            std::string expr = "deinterleave(" + in.dagExpr + "," +
                               std::to_string(stride) + "," +
                               std::to_string(offset) + ")";
            BufEntry derived = derivedEntry(
                in, std::move(out), expr, true, AuthPolicy::kClear, false, true,
                0, false, in.sources.size() > 1);
            clampOpaqueSpans(derived, derived.data.size());
            storeHandle(ctx, std::move(derived), newId);
          }
        }
      }
    } catch (const std::exception& e) {
      ctx->pendingErr = e.what();
    } catch (...) {
      ctx->pendingErr = "deinterleave failed";
    }
  }
  if (!ctx->pendingErr.empty()) return raiseCtxErr(L, ctx);
  return pushHandleId(L, newId);
}

int l_rot(lua_State* L) {
  DslCtx* ctx = getCtx(L);
  uint32_t newId = 0;
  ctx->pendingErr.clear();
  ctx->pendingFatal = false;
  {
    try {
      uint32_t id = 0;
      int64_t bits = 0;
      if (checkOpBudget(ctx) && getHandleId(L, ctx, 1, id) &&
          getIntArg(L, ctx, 2, bits)) {
        const BufEntry& in = ctx->pool[id];
        if (rejectIfMultiOwner(in, "rot", ctx)) {
          unsigned int r = static_cast<unsigned int>(((bits % 8) + 8) % 8);
          ces::Bytes out(in.data.size());
          for (size_t i = 0; i < in.data.size(); ++i) {
            uint8_t b = in.data[i];
            out[i] =
                r == 0 ? b : static_cast<uint8_t>((b << r) | (b >> (8 - r)));
          }
          BufEntry derived = derivedEntry(
              in, std::move(out),
              "rot(" + in.dagExpr + "," + std::to_string(bits) + ")", true,
              AuthPolicy::kClear, false, false);
          derived.origin = in.origin;
          storeHandle(ctx, std::move(derived), newId);
        }
      }
    } catch (const std::exception& e) {
      ctx->pendingErr = e.what();
    } catch (...) {
      ctx->pendingErr = "rot failed";
    }
  }
  if (!ctx->pendingErr.empty()) return raiseCtxErr(L, ctx);
  return pushHandleId(L, newId);
}

int l_xor_key(lua_State* L) {
  DslCtx* ctx = getCtx(L);
  uint32_t newId = 0;
  ctx->pendingErr.clear();
  ctx->pendingFatal = false;
  {
    try {
      uint32_t id = 0;
      std::string key;
      if (checkOpBudget(ctx) && getHandleId(L, ctx, 1, id) &&
          getParamStringArg(L, ctx, 2, key)) {
        const BufEntry& in = ctx->pool[id];
        if (!rejectIfMultiOwner(in, "xor_key", ctx)) {
          // error populated
        } else if (in.hasUnauthIv) {
          ctx->pendingErr =
              "xor_key not permitted after unauthenticated IV cipher (anti-otp)";
        } else if (key.empty() || key.size() > kMaxXorKeyBytes) {
          ctx->pendingErr = "xor_key requires 1..64 byte key";
        } else if (key.size() > kMaxXorKeyBytes - in.totalXorKeyBytes) {
          ctx->pendingErr = "xor_key total key bytes exceeds 64 (anti-otp)";
        } else {
          const uint64_t nextXorBytes = in.totalXorKeyBytes + key.size();
          const uint64_t minLen = nextXorBytes * kMinXorKeyRepeat;
          if (in.data.size() < minLen ||
              uniqueSourceBytes(in) < minLen) {
            ctx->pendingErr =
                "xor_key input too short for key length (anti-otp)";
          } else {
            ces::Bytes out(in.data.size());
            for (size_t i = 0; i < in.data.size(); ++i) {
              out[i] = static_cast<uint8_t>(
                  in.data[i] ^ static_cast<uint8_t>(key[i % key.size()]));
            }
            std::string expr = "xor_key(" + in.dagExpr + ",key=" +
                               std::to_string(key.size()) + "B)";
            BufEntry derived =
                derivedEntry(in, std::move(out), expr, true, AuthPolicy::kClear,
                             false, true, key.size());
            derived.origin = in.origin;
            storeHandle(ctx, std::move(derived), newId);
          }
        }
      }
    } catch (const std::exception& e) {
      ctx->pendingErr = e.what();
    } catch (...) {
      ctx->pendingErr = "xor_key failed";
    }
  }
  if (!ctx->pendingErr.empty()) return raiseCtxErr(L, ctx);
  return pushHandleId(L, newId);
}

int l_aes_ctr(lua_State* L) {
  DslCtx* ctx = getCtx(L);
  uint32_t newId = 0;
  ctx->pendingErr.clear();
  ctx->pendingFatal = false;
  {
    try {
      uint32_t id = 0;
      std::string key, iv;
      if (checkOpBudget(ctx) && getHandleId(L, ctx, 1, id) &&
          getParamStringArg(L, ctx, 2, key) &&
          getParamStringArg(L, ctx, 3, iv)) {
        const BufEntry& in = ctx->pool[id];
        if (!rejectIfMultiOwner(in, "aes_ctr", ctx)) {
          // error populated
        } else if (in.hasUnauthIv) {
          ctx->pendingErr =
              "aes_ctr not permitted after unauthenticated IV cipher (anti-otp)";
        } else if (!validAesKeyLen(key.size()) || iv.size() != 16) {
          ctx->pendingErr = "aes_ctr requires 16/24/32B key and 16B iv";
        } else if (in.data.size() < 64 || uniqueSourceBytes(in) < 64) {
          // Require at least 4 AES blocks (48 uncontrolled trailing bytes) so
          // caller-chosen 16B IV + offline key search cannot produce coherent
          // printable text from an innocent file.
          ctx->pendingErr =
              "aes_ctr requires at least 64 unique input bytes (anti-otp)";
        } else {
          ces::Bytes out(in.data.size());
          CryptoPP::CTR_Mode<CryptoPP::AES>::Decryption dec;
          dec.SetKeyWithIV(reinterpret_cast<const CryptoPP::byte*>(key.data()),
                           key.size(),
                           reinterpret_cast<const CryptoPP::byte*>(iv.data()),
                           iv.size());
          if (!in.data.empty()) {
            dec.ProcessData(out.data(), in.data.data(), in.data.size());
          }
          std::string expr = "aes_ctr(" + in.dagExpr + ",key=" +
                             std::to_string(key.size()) + "B)";
          storeHandle(ctx,
                      derivedEntry(in, std::move(out), expr, true,
                                   AuthPolicy::kClear, false, false, 0, true),
                      newId);
        }
      }
    } catch (const std::exception& e) {
      ctx->pendingErr = std::string("aes_ctr failed: ") + e.what();
    } catch (...) {
      ctx->pendingErr = "aes_ctr failed";
    }
  }
  if (!ctx->pendingErr.empty()) return raiseCtxErr(L, ctx);
  return pushHandleId(L, newId);
}

int l_aes_cbc(lua_State* L) {
  DslCtx* ctx = getCtx(L);
  uint32_t newId = 0;
  ctx->pendingErr.clear();
  ctx->pendingFatal = false;
  {
    try {
      uint32_t id = 0;
      std::string key, iv;
      bool noPad = lua_toboolean(L, 4) != 0;
      if (checkOpBudget(ctx) && getHandleId(L, ctx, 1, id) &&
          getParamStringArg(L, ctx, 2, key) &&
          getParamStringArg(L, ctx, 3, iv)) {
        const BufEntry& in = ctx->pool[id];
        if (!rejectIfMultiOwner(in, "aes_cbc", ctx)) {
          // error populated
        } else if (in.hasUnauthIv) {
          ctx->pendingErr =
              "aes_cbc not permitted after unauthenticated IV cipher (anti-otp)";
        } else if (!validAesKeyLen(key.size()) || iv.size() != 16) {
          ctx->pendingErr = "aes_cbc requires 16/24/32B key and 16B iv";
        } else if (in.data.size() < 64 || (in.data.size() % 16) != 0 ||
                   uniqueSourceBytes(in) < 64) {
          // Require at least 4 AES blocks (48 uncontrolled trailing bytes) so
          // caller-chosen 16B IV + offline key search cannot produce coherent
          // printable text from an innocent file.
          ctx->pendingErr =
              "aes_cbc input length must be >= 64 and multiple of 16 "
              "(anti-otp)";
        } else {
          // Verify trailing CBC ciphertext blocks (C_1, C_2, ...) contain at
          // least 3 distinct 16B block values so repeated-block padding (e.g.
          // C,C,C,C) cannot collapse all trailing plaintext blocks into one.
          std::set<std::string> distinctTrailing;
          for (size_t off = 16; off + 16 <= in.data.size(); off += 16) {
            distinctTrailing.emplace(
                reinterpret_cast<const char*>(in.data.data() + off), 16);
            if (distinctTrailing.size() >= 3) break;
          }
          if (distinctTrailing.size() < 3) {
            ctx->pendingErr =
                "aes_cbc requires at least 3 distinct trailing 16B blocks "
                "(anti-otp)";
          } else {
          ces::Bytes out;
          std::string perr;
          CryptoPP::CBC_Mode<CryptoPP::AES>::Decryption dec;
          dec.SetKeyWithIV(reinterpret_cast<const CryptoPP::byte*>(key.data()),
                           key.size(),
                           reinterpret_cast<const CryptoPP::byte*>(iv.data()),
                           iv.size());
          auto pad = noPad ? CryptoPP::BlockPaddingSchemeDef::NO_PADDING
                           : CryptoPP::BlockPaddingSchemeDef::PKCS_PADDING;
          CryptoPP::StreamTransformationFilter stf(dec, nullptr, pad);
          if (!pumpBounded(stf, in.data, remainingHandleCap(ctx), out, perr)) {
            ctx->pendingErr = "aes_cbc failed: " + perr;
          } else {
            std::string expr = "aes_cbc(" + in.dagExpr + ",key=" +
                               std::to_string(key.size()) + "B)";
            BufEntry derived = derivedEntry(
                in, std::move(out), expr, true, AuthPolicy::kClear, false,
                false, 0, true);
            if (derived.data.size() < totalSpanBytes(derived.sourceSpans)) {
              clampOpaqueSpans(derived, derived.data.size());
            }
            storeHandle(ctx, std::move(derived), newId);
          }
          }
        }
      }
    } catch (const std::exception& e) {
      ctx->pendingErr = std::string("aes_cbc failed: ") + e.what();
    } catch (...) {
      ctx->pendingErr = "aes_cbc failed";
    }
  }
  if (!ctx->pendingErr.empty()) return raiseCtxErr(L, ctx);
  return pushHandleId(L, newId);
}

int l_aes_gcm(lua_State* L) {
  DslCtx* ctx = getCtx(L);
  uint32_t newId = 0;
  ctx->pendingErr.clear();
  ctx->pendingFatal = false;
  {
    try {
      uint32_t id = 0;
      std::string key, iv, aad;
      int64_t tagLen = 16;
      if (checkOpBudget(ctx) && getHandleId(L, ctx, 1, id) &&
          getParamStringArg(L, ctx, 2, key) &&
          getParamStringArg(L, ctx, 3, iv) &&
          (lua_isnoneornil(L, 4) || getParamStringArg(L, ctx, 4, aad)) &&
          (lua_isnoneornil(L, 5) || getIntArg(L, ctx, 5, tagLen))) {
        const BufEntry& in = ctx->pool[id];
        const bool strictAead =
            aad.empty() && iv.size() == 12 && tagLen == 16;
        if (!validAesKeyLen(key.size()) || iv.empty() || iv.size() > 64 ||
            tagLen < 12 || tagLen > 16) {
          ctx->pendingErr = "invalid aes_gcm parameters";
        } else if (in.data.size() < static_cast<size_t>(tagLen)) {
          ctx->pendingErr = "aes_gcm input shorter than tag";
        } else if (!strictAead && in.hasUnauthIv) {
          ctx->pendingErr =
              "non-strict aes_gcm not permitted after unauthenticated IV "
              "cipher (anti-otp)";
        } else if (!strictAead &&
                   (in.data.size() - static_cast<size_t>(tagLen) < 64 ||
                    uniqueSourceBytes(in) <
                        64 + static_cast<size_t>(tagLen))) {
          // Non-12B IV + caller AAD lets caller solve J0 linearly over
          // GF(2^128) for a 16B block-0 OTP; enforce >= 4 ciphertext blocks.
          ctx->pendingErr =
              "non-strict aes_gcm requires at least 64 ciphertext bytes "
              "(anti-otp)";
        } else {
          ces::Bytes out;
          CryptoPP::GCM<CryptoPP::AES>::Decryption dec;
          dec.SetKeyWithIV(reinterpret_cast<const CryptoPP::byte*>(key.data()),
                           key.size(),
                           reinterpret_cast<const CryptoPP::byte*>(iv.data()),
                           iv.size());
          size_t cap = remainingHandleCap(ctx);
          CryptoPP::AuthenticatedDecryptionFilter adf(
              dec, new BoundedBytesSink(out, cap),
              CryptoPP::AuthenticatedDecryptionFilter::DEFAULT_FLAGS,
              static_cast<int>(tagLen));
          if (!aad.empty()) {
            adf.ChannelPut(CryptoPP::AAD_CHANNEL,
                           reinterpret_cast<const CryptoPP::byte*>(aad.data()),
                           aad.size());
            adf.ChannelMessageEnd(CryptoPP::AAD_CHANNEL);
          }
          if (!in.data.empty()) {
            adf.ChannelPut(CryptoPP::DEFAULT_CHANNEL, in.data.data(),
                           in.data.size());
          }
          adf.ChannelMessageEnd(CryptoPP::DEFAULT_CHANNEL);
          if (!adf.GetLastResult()) {
            ctx->pendingErr = "aes_gcm authentication failed";
          } else {
            std::string expr = "aes_gcm(" + in.dagExpr + ",key=" +
                               std::to_string(key.size()) + "B";
            if (iv.size() != 12) expr += ",iv=" + std::to_string(iv.size()) + "B";
            if (!aad.empty()) expr += ",aad=" + std::to_string(aad.size()) + "B";
            if (tagLen != 16) expr += ",tag=" + std::to_string(tagLen) + "B";
            expr.push_back(')');
            // Standard 12B-IV, 16B-tag, empty-AAD GCM resists AAD/IV GHASH
            // forgery, but chosen-key/IV J0 forgery remains 2^32, so stamp
            // kSetGcmIfPure rather than kSetStrongAeadIfPure.
            BufEntry derived = derivedEntry(
                in, std::move(out), expr, true,
                strictAead ? AuthPolicy::kSetGcmIfPure : AuthPolicy::kClear,
                strictAead, !strictAead, 0, !strictAead, false,
                strictAead && in.pureForAead);
            if (derived.data.size() < totalSpanBytes(derived.sourceSpans)) {
              clampOpaqueSpans(derived, derived.data.size());
            }
            storeHandle(ctx, std::move(derived), newId);
          }
        }
      }
    } catch (const std::exception& e) {
      ctx->pendingErr = std::string("aes_gcm failed: ") + e.what();
    } catch (...) {
      ctx->pendingErr = "aes_gcm failed";
    }
  }
  if (!ctx->pendingErr.empty()) return raiseCtxErr(L, ctx);
  return pushHandleId(L, newId);
}

int l_chacha20(lua_State* L) {
  DslCtx* ctx = getCtx(L);
  uint32_t newId = 0;
  ctx->pendingErr.clear();
  ctx->pendingFatal = false;
  {
    try {
      uint32_t id = 0;
      std::string key, nonce;
      if (checkOpBudget(ctx) && getHandleId(L, ctx, 1, id) &&
          getParamStringArg(L, ctx, 2, key) &&
          getParamStringArg(L, ctx, 3, nonce)) {
        const BufEntry& in = ctx->pool[id];
        if (!rejectIfMultiOwner(in, "chacha20", ctx)) {
          // error populated
        } else if (in.hasUnauthIv) {
          ctx->pendingErr =
              "chacha20 not permitted after unauthenticated IV cipher "
              "(anti-otp)";
        } else if (in.data.size() < 32 || uniqueSourceBytes(in) < 32) {
          // Require at least 32 unique input bytes so short files cannot be
          // brute-forced in ~2^32 offline ChaCha20 trials into arbitrary text.
          ctx->pendingErr =
              "chacha20 requires at least 32 unique input bytes (anti-otp)";
        } else {
          ces::Bytes out(in.data.size());
          if (nonce.size() == 12) {
            if (key.size() != 32) {
              ctx->pendingErr = "chacha20 (12B nonce) requires 32B key";
            } else {
              CryptoPP::ChaChaTLS::Decryption dec;
              dec.SetKeyWithIV(
                  reinterpret_cast<const CryptoPP::byte*>(key.data()),
                  key.size(),
                  reinterpret_cast<const CryptoPP::byte*>(nonce.data()),
                  nonce.size());
              if (!in.data.empty()) {
                dec.ProcessData(out.data(), in.data.data(), in.data.size());
              }
            }
          } else if (nonce.size() == 8) {
            if (key.size() != 16 && key.size() != 32) {
              ctx->pendingErr = "chacha20 (8B nonce) requires 16B or 32B key";
            } else {
              CryptoPP::ChaCha::Decryption dec;
              dec.SetKeyWithIV(
                  reinterpret_cast<const CryptoPP::byte*>(key.data()),
                  key.size(),
                  reinterpret_cast<const CryptoPP::byte*>(nonce.data()),
                  nonce.size());
              if (!in.data.empty()) {
                dec.ProcessData(out.data(), in.data.data(), in.data.size());
              }
            }
          } else {
            ctx->pendingErr = "chacha20 requires 8B or 12B nonce";
          }
          if (ctx->pendingErr.empty()) {
            std::string expr = "chacha20(" + in.dagExpr + ",key=" +
                               std::to_string(key.size()) + "B)";
            storeHandle(ctx,
                        derivedEntry(in, std::move(out), expr, true,
                                     AuthPolicy::kClear, false, false, 0, true),
                        newId);
          }
        }
      }
    } catch (const std::exception& e) {
      ctx->pendingErr = std::string("chacha20 failed: ") + e.what();
    } catch (...) {
      ctx->pendingErr = "chacha20 failed";
    }
  }
  if (!ctx->pendingErr.empty()) return raiseCtxErr(L, ctx);
  return pushHandleId(L, newId);
}

int l_chacha20_poly1305(lua_State* L) {
  DslCtx* ctx = getCtx(L);
  uint32_t newId = 0;
  ctx->pendingErr.clear();
  ctx->pendingFatal = false;
  {
    try {
      uint32_t id = 0;
      std::string key, nonce, aad;
      if (checkOpBudget(ctx) && getHandleId(L, ctx, 1, id) &&
          getParamStringArg(L, ctx, 2, key) &&
          getParamStringArg(L, ctx, 3, nonce) &&
          (lua_isnoneornil(L, 4) || getParamStringArg(L, ctx, 4, aad))) {
        const BufEntry& in = ctx->pool[id];
        // Non-empty caller-supplied AAD allows O(1) Poly1305 tag forgery over
        // GF(2^130-5); empty-AAD ChaCha20-Poly1305 has full 128-bit PRF-MAC.
        const bool strictAead = aad.empty();
        if (key.size() != 32 || nonce.size() != 12) {
          ctx->pendingErr = "chacha20_poly1305 requires 32B key and 12B nonce";
        } else if (in.data.size() < 16) {
          ctx->pendingErr = "chacha20_poly1305 input shorter than 16B tag";
        } else if (!strictAead && in.hasUnauthIv) {
          ctx->pendingErr =
              "non-strict chacha20_poly1305 not permitted after "
              "unauthenticated IV cipher (anti-otp)";
        } else if (!strictAead &&
                   (in.data.size() - 16 < 32 ||
                    uniqueSourceBytes(in) < 32 + 16)) {
          ctx->pendingErr =
              "non-strict chacha20_poly1305 requires at least 32 ciphertext "
              "bytes (anti-otp)";
        } else {
          size_t ctLen = in.data.size() - 16;
          if (ctLen > remainingHandleCap(ctx)) {
            ctx->pendingErr = "max_handle_bytes exceeded";
          } else {
            ces::Bytes out(ctLen);
            CryptoPP::ChaCha20Poly1305::Decryption dec;
            dec.SetKeyWithIV(
                reinterpret_cast<const CryptoPP::byte*>(key.data()), key.size(),
                reinterpret_cast<const CryptoPP::byte*>(nonce.data()),
                nonce.size());
            bool ok = dec.DecryptAndVerify(
                ctLen ? out.data() : nullptr, in.data.data() + ctLen, 16,
                reinterpret_cast<const CryptoPP::byte*>(nonce.data()),
                static_cast<int>(nonce.size()),
                aad.empty()
                    ? nullptr
                    : reinterpret_cast<const CryptoPP::byte*>(aad.data()),
                aad.size(), ctLen ? in.data.data() : nullptr, ctLen);
            if (!ok) {
              ctx->pendingErr = "chacha20_poly1305 authentication failed";
            } else {
              std::string expr = "chacha20_poly1305(" + in.dagExpr + ",key=32B";
              if (!aad.empty()) {
                expr += ",aad=" + std::to_string(aad.size()) + "B";
              }
              expr.push_back(')');
              BufEntry derived = derivedEntry(
                  in, std::move(out), expr, true,
                  strictAead ? AuthPolicy::kSetStrongAeadIfPure
                             : AuthPolicy::kClear,
                  strictAead, !strictAead, 0, !strictAead, false,
                  strictAead && in.pureForAead);
              if (derived.data.size() < totalSpanBytes(derived.sourceSpans)) {
                clampOpaqueSpans(derived, derived.data.size());
              }
              storeHandle(ctx, std::move(derived), newId);
            }
          }
        }
      }
    } catch (const std::exception& e) {
      ctx->pendingErr = std::string("chacha20_poly1305 failed: ") + e.what();
    } catch (...) {
      ctx->pendingErr = "chacha20_poly1305 failed";
    }
  }
  if (!ctx->pendingErr.empty()) return raiseCtxErr(L, ctx);
  return pushHandleId(L, newId);
}

int l_base64_decode(lua_State* L) {
  DslCtx* ctx = getCtx(L);
  uint32_t newId = 0;
  ctx->pendingErr.clear();
  ctx->pendingFatal = false;
  {
    try {
      uint32_t id = 0;
      if (checkOpBudget(ctx) && getHandleId(L, ctx, 1, id)) {
        const BufEntry& in = ctx->pool[id];
        if (!rejectIfMultiOwner(in, "base64_decode", ctx)) {
          // error populated
        } else if (in.totalXorKeyBytes > 0) {
          ctx->pendingErr =
              "base64_decode not permitted after xor_key (anti-otp)";
        } else if (!validateStrictBase64(in.data)) {
          ctx->pendingErr = "base64_decode invalid input";
        } else {
          ces::Bytes out;
          std::string perr;
          CryptoPP::Base64Decoder dec;
          if (!pumpBounded(dec, in.data, remainingHandleCap(ctx), out, perr)) {
            ctx->pendingErr = "base64_decode failed: " + perr;
          } else {
            const bool allActive = allSourcesHaveNonWhitespace(in, true);
            BufEntry derived = derivedEntry(
                in, std::move(out), "base64_decode(" + in.dagExpr + ")", true,
                AuthPolicy::kPreserve, allActive, !allActive, 0, false,
                !allActive);
            clampOpaqueSpans(derived, derived.data.size());
            storeHandle(ctx, std::move(derived), newId);
          }
        }
      }
    } catch (const std::exception& e) {
      ctx->pendingErr = e.what();
    } catch (...) {
      ctx->pendingErr = "base64_decode failed";
    }
  }
  if (!ctx->pendingErr.empty()) return raiseCtxErr(L, ctx);
  return pushHandleId(L, newId);
}

int l_hex_decode(lua_State* L) {
  DslCtx* ctx = getCtx(L);
  uint32_t newId = 0;
  ctx->pendingErr.clear();
  ctx->pendingFatal = false;
  {
    try {
      uint32_t id = 0;
      if (checkOpBudget(ctx) && getHandleId(L, ctx, 1, id)) {
        const BufEntry& in = ctx->pool[id];
        if (!rejectIfMultiOwner(in, "hex_decode", ctx)) {
          // error populated
        } else if (in.totalXorKeyBytes > 0) {
          ctx->pendingErr =
              "hex_decode not permitted after xor_key (anti-otp)";
        } else if (!validateStrictHex(in.data)) {
          ctx->pendingErr = "hex_decode invalid input";
        } else {
          ces::Bytes out;
          std::string perr;
          CryptoPP::HexDecoder dec;
          if (!pumpBounded(dec, in.data, remainingHandleCap(ctx), out, perr)) {
            ctx->pendingErr = "hex_decode failed: " + perr;
          } else {
            const bool allActive = allSourcesHaveNonWhitespace(in, false);
            BufEntry derived = derivedEntry(
                in, std::move(out), "hex_decode(" + in.dagExpr + ")", true,
                AuthPolicy::kPreserve, allActive, !allActive, 0, false,
                !allActive);
            clampOpaqueSpans(derived, derived.data.size());
            storeHandle(ctx, std::move(derived), newId);
          }
        }
      }
    } catch (const std::exception& e) {
      ctx->pendingErr = e.what();
    } catch (...) {
      ctx->pendingErr = "hex_decode failed";
    }
  }
  if (!ctx->pendingErr.empty()) return raiseCtxErr(L, ctx);
  return pushHandleId(L, newId);
}

int l_gunzip(lua_State* L) {
  DslCtx* ctx = getCtx(L);
  uint32_t newId = 0;
  ctx->pendingErr.clear();
  ctx->pendingFatal = false;
  {
    try {
      uint32_t id = 0;
      if (checkOpBudget(ctx) && getHandleId(L, ctx, 1, id)) {
        const BufEntry& in = ctx->pool[id];
        // Reject multi-owner handles, post-xor_key streams, and gzip optional
        // header fields that skip raw bytes. The gzip program writes the name
        // of the file (FNAME). With one source the skipped bytes are of that
        // same file, so FNAME (0x08) and FCOMMENT (0x10) pass there.
        const bool oneSource = in.sources.size() == 1 && !in.hasUnauthIv;
        const uint8_t refusedFlags = oneSource ? 0xE4 : 0xFC;
        if (!rejectIfMultiOwner(in, "gunzip", ctx)) {
          // error populated
        } else if (in.totalXorKeyBytes > 0) {
          ctx->pendingErr = "gunzip not permitted after xor_key (anti-otp)";
        } else if (in.data.size() < 18 || in.data[0] != 0x1F ||
                   in.data[1] != 0x8B || in.data[2] != 0x08 ||
                   (in.data[3] & refusedFlags) != 0) {
          ctx->pendingErr = "gunzip unsupported or invalid header";
        } else {
          ces::Bytes out;
          std::string perr;
          CryptoPP::Gunzip gz;
          if (!pumpBounded(gz, in.data, remainingHandleCap(ctx), out, perr,
                           /*rejectAfterEnd=*/true)) {
            ctx->pendingErr = "gunzip failed: " + perr;
          } else {
            BufEntry derived = derivedEntry(
                in, std::move(out), "gunzip(" + in.dagExpr + ")", true,
                AuthPolicy::kPreserve, true, false, 0, false, false, true);
            if (derived.data.size() < totalSpanBytes(derived.sourceSpans)) {
              clampOpaqueSpans(derived, derived.data.size());
            }
            storeHandle(ctx, std::move(derived), newId);
          }
        }
      }
    } catch (const std::exception& e) {
      ctx->pendingErr = e.what();
    } catch (...) {
      ctx->pendingErr = "gunzip failed";
    }
  }
  if (!ctx->pendingErr.empty()) return raiseCtxErr(L, ctx);
  return pushHandleId(L, newId);
}

int l_inflate(lua_State* L) {
  DslCtx* ctx = getCtx(L);
  uint32_t newId = 0;
  ctx->pendingErr.clear();
  ctx->pendingFatal = false;
  {
    try {
      uint32_t id = 0;
      bool rawDeflate = lua_toboolean(L, 2) != 0;
      if (checkOpBudget(ctx) && getHandleId(L, ctx, 1, id)) {
        const BufEntry& in = ctx->pool[id];
        if (!rejectIfMultiOwner(in, "inflate", ctx)) {
          // error populated
        } else if (in.totalXorKeyBytes > 0) {
          ctx->pendingErr = "inflate not permitted after xor_key (anti-otp)";
        } else if (in.hasUnauthIv) {
          ctx->pendingErr =
              "inflate not permitted after unauthenticated IV cipher "
              "(anti-otp)";
        } else if (!rawDeflate &&
                   (in.data.size() < 6 || (in.data[0] & 0x0F) != 8 ||
                    (in.data[0] >> 4) > 7 ||
                    (((static_cast<uint16_t>(in.data[0]) << 8) | in.data[1]) %
                     31) != 0 ||
                    (in.data[1] & 0x20) != 0)) {
          // Enforce RFC 1950 CM=8, CINFO<=7 (<=32 KiB window), valid FCHECK,
          // and FDICT=0 before constructing ZlibDecompressor (prevents 8 MiB
          // CryptoPP window allocation via CINFO=15).
          ctx->pendingErr = "inflate invalid zlib header";
        } else {
          ces::Bytes out;
          std::string perr;
          bool ok = false;
          if (rawDeflate) {
            CryptoPP::Inflator inf;
            ok = pumpBounded(inf, in.data, remainingHandleCap(ctx), out, perr,
                             /*rejectAfterEnd=*/true);
          } else {
            CryptoPP::ZlibDecompressor zd;
            ok = pumpBounded(zd, in.data, remainingHandleCap(ctx), out, perr,
                             /*rejectAfterEnd=*/true);
          }
          if (!ok) {
            ctx->pendingErr = "inflate failed: " + perr;
          } else {
            BufEntry derived = derivedEntry(
                in, std::move(out), "inflate(" + in.dagExpr + ")", true,
                AuthPolicy::kPreserve, true, false, 0, false, false,
                !rawDeflate);
            if (derived.data.size() < totalSpanBytes(derived.sourceSpans)) {
              clampOpaqueSpans(derived, derived.data.size());
            }
            storeHandle(ctx, std::move(derived), newId);
          }
        }
      }
    } catch (const std::exception& e) {
      ctx->pendingErr = e.what();
    } catch (...) {
      ctx->pendingErr = "inflate failed";
    }
  }
  if (!ctx->pendingErr.empty()) return raiseCtxErr(L, ctx);
  return pushHandleId(L, newId);
}

int l_zip_entry(lua_State* L) {
  DslCtx* ctx = getCtx(L);
  uint32_t newId = 0;
  ctx->pendingErr.clear();
  ctx->pendingFatal = false;
  {
    try {
      uint32_t id = 0;
      std::string entryName;
      if (checkOpBudget(ctx) && getHandleId(L, ctx, 1, id) &&
          getParamStringArg(L, ctx, 2, entryName)) {
        const BufEntry& in = ctx->pool[id];
        if (ctx->sliceCount >= ctx->lim.maxSlices) {
          ctx->pendingErr = "max_slices exceeded";
        } else if (!rejectIfMultiOwner(in, "zip_entry", ctx)) {
          // error populated
        } else if (in.totalXorKeyBytes > 0) {
          ctx->pendingErr = "zip_entry not permitted after xor_key (anti-otp)";
        } else if (in.hasUnauthIv) {
          ctx->pendingErr =
              "zip_entry not permitted after unauthenticated IV cipher "
              "(anti-otp)";
        } else if (entryName.empty()) {
          ctx->pendingErr = "zip_entry requires entry name";
        } else {
          ctx->sliceCount++;
          ces::Bytes out;
          std::string perr;
          if (!extractZipEntryBounded(in.data, entryName,
                                      remainingHandleCap(ctx), out, perr)) {
            ctx->pendingErr = "zip_entry failed: " + perr;
          } else {
            // Redact caller-controlled entry name in DAG summary (prevents
            // prompt injection via arbitrary ZIP entry names).
            std::string expr = "zip_entry(" + in.dagExpr + ",entry=" +
                               std::to_string(entryName.size()) + "B)";
            const bool multiSrc = in.sources.size() > 1;
            BufEntry derived = derivedEntry(
                in, std::move(out), expr, true, AuthPolicy::kPreserve,
                !multiSrc, true, 0, false, multiSrc && !in.usedStrongAead);
            clampOpaqueSpans(derived, derived.data.size());
            storeHandle(ctx, std::move(derived), newId);
          }
        }
      }
    } catch (const std::exception& e) {
      ctx->pendingErr = e.what();
    } catch (...) {
      ctx->pendingErr = "zip_entry failed";
    }
  }
  if (!ctx->pendingErr.empty()) return raiseCtxErr(L, ctx);
  return pushHandleId(L, newId);
}

int l_submit(lua_State* L) {
  DslCtx* ctx = getCtx(L);
  ctx->pendingErr.clear();
  ctx->pendingFatal = false;
  ctx->pendingVerdict = {};

  {
    // Read optional mode via rawget on a pre-interned key OUTSIDE try/catch so
    // user __index metamethods never execute and no LuaJIT foreign exception
    // can enter C++ catch(...).
    std::string mode = "auto";
    if (lua_type(L, 2) == LUA_TTABLE) {
      lua_pushlightuserdata(L, const_cast<char*>(&kModeKey));
      lua_rawget(L, LUA_REGISTRYINDEX);
      lua_rawget(L, 2);
      if (lua_type(L, -1) == LUA_TSTRING) {
        size_t mlen = 0;
        const char* mp = lua_tolstring(L, -1, &mlen);
        mode.assign(mp ? mp : "", mlen);
      }
      lua_pop(L, 1);
    }

    try {
      if (ctx->inSubmit) {
        ctx->pendingErr = "recursive submit not allowed";
      } else {
        struct SubmitGuard {
          bool& flag;
          ~SubmitGuard() { flag = false; }
        } sg{ctx->inSubmit};
        ctx->inSubmit = true;

        uint32_t id = 0;
        if (checkOpBudget(ctx) && getHandleId(L, ctx, 1, id)) {
          if (ctx->submitCount >= ctx->lim.maxSubmits) {
            ctx->pendingErr = "max_submits exceeded";
          } else {
            const BufEntry& in = ctx->pool[id];
            const uint64_t minXorOut = in.totalXorKeyBytes * kMinXorKeyRepeat;
            if (mode != "auto" && mode != "stage0" && mode != "llm") {
              ctx->pendingErr =
                  "invalid submit mode (expected auto, stage0, or llm)";
            } else if (mode == "llm" && !ctx->caps.llm) {
              ctx->pendingErr = "llm capability not available on this box";
            } else if (mode == "stage0" && !ctx->caps.stage0) {
              ctx->pendingErr = "stage0 capability not available on this box";
            } else if (in.sources.empty()) {
              ctx->pendingErr = "handle has no source provenance";
            } else if (in.data.empty()) {
              ctx->pendingErr = "empty artifact";
            } else if (in.totalXorKeyBytes > 0 &&
                       (in.data.size() < minXorOut ||
                        uniqueSourceBytes(in) < minXorOut)) {
              ctx->pendingErr =
                  "xor_key output too short for key length (anti-otp)";
            } else {
              ctx->submitCount++;
              AuditVerdict v;
              bool multiOwner = hasMultipleDistinctOwners(in.sources);
              if (in.hasPostTransformMultiOwnerConcat ||
                  in.needsIndivisibleAfterMultiOwnerConcat ||
                  (multiOwner && !in.usedStrongAead)) {
                v.cesStatus = CES_OK;
                v.verdict = "rejected";
                v.action = "none";
                v.stage = "guard";
                v.detail = "multi_owner_framing_rejected";
              } else {
                AuditSubmission sub;
                sub.mode = mode;
                sub.artifact = in.data;
                sub.artifactSha256Hex = sha256HexOf(in.data);
                sub.dagSummary = in.dagExpr;
                sub.sources = in.sources;
                // Normalize reported source read_len to unique covered bytes
                // (never inflated past totalSize by repeated concats).
                for (auto& sref : sub.sources) {
                  auto sit = in.sourceSpans.find(sref.path);
                  if (sit != in.sourceSpans.end()) {
                    uint64_t cov = 0;
                    for (const auto& iv : sit->second) cov += (iv.second - iv.first);
                    sref.length = std::min(cov, sref.totalSize);
                  } else {
                    sref.length = std::min(sref.length, sref.totalSize);
                  }
                }
                sub.opCount = ctx->opCount;
                sub.sliceCount = ctx->sliceCount;
                sub.paramBytesUsed = ctx->paramBytesUsed;
                sub.isTransformed = in.isTransformed;
                sub.hasMultiOwner = multiOwner;
                sub.usedAuthenticatedTransform = in.usedAuthenticatedTransform;
                sub.usedStrongAead = in.usedStrongAead;
                sub.hasXorOrSubsetting = in.hasXorOrSubsetting;
                sub.hasOpaqueMultiSourceSubset =
                    in.hasOpaqueMultiSourceSubset ||
                    in.needsUnifyingMultiSourceTransform;
                for (const auto& seg : in.origin)
                  sub.pieces.push_back(AuditPiece{
                      seg.from == kFromFile ? nullptr
                                            : &ctx->pool[seg.from].data,
                      seg.fileOffset, seg.len, seg.reversed});
                // Exclude remote LLM inference latency from Lua script CPU
                // timeout; backend HTTP timeouts and stopFlag bound host calls.
                const auto evalStart = ctx->host->now();
                v = ctx->host->evaluateSubmission(sub);
                ctx->deadline += (ctx->host->now() - evalStart);
              }
              ctx->submitted = true;
              ctx->lastVerdict = v;
              ctx->totalCharged += v.charged;
              ctx->totalFilesActed += v.filesActed;
              ctx->pendingVerdict = std::move(v);
            }
          }
        }
      }
    } catch (const std::exception& e) {
      ctx->pendingErr = e.what();
    } catch (...) {
      ctx->pendingErr = "submit failed";
    }
  }
  if (!ctx->pendingErr.empty()) return raiseCtxErr(L, ctx);

  const AuditVerdict& v = ctx->pendingVerdict;
  lua_newtable(L);
  lua_pushnumber(L, static_cast<double>(v.cesStatus));
  lua_setfield(L, -2, "status");
  lua_pushlstring(L, v.verdict.data(), v.verdict.size());
  lua_setfield(L, -2, "verdict");
  lua_pushlstring(L, v.action.data(), v.action.size());
  lua_setfield(L, -2, "action");
  lua_pushlstring(L, v.stage.data(), v.stage.size());
  lua_setfield(L, -2, "stage");
  lua_pushboolean(L, v.cached ? 1 : 0);
  lua_setfield(L, -2, "cached");
  lua_pushnumber(L, static_cast<double>(v.charged));
  lua_setfield(L, -2, "charged");
  lua_pushnumber(L, static_cast<double>(v.filesActed));
  lua_setfield(L, -2, "files_acted");
  lua_pushlstring(L, v.detail.data(), v.detail.size());
  lua_setfield(L, -2, "detail");
  return 1;
}

void openAuditSandboxLibs(lua_State* L) {
  static const luaL_Reg kLibs[] = {
      {"", luaopen_base},
      {"table", luaopen_table},
      {"string", luaopen_string},
      {"math", luaopen_math},
      {nullptr, nullptr},
  };
  for (const luaL_Reg* lib = kLibs; lib->func; ++lib) {
    lua_pushcfunction(L, lib->func);
    lua_pushstring(L, lib->name);
    lua_call(L, 1, 0);
  }

  static const char* const kStrip[] = {
      "load",     "loadstring", "dofile",         "loadfile",
      "getfenv",  "setfenv",    "collectgarbage", "gcinfo",
      "newproxy", "print",      "coroutine",      nullptr,
  };
  for (int i = 0; kStrip[i] != nullptr; ++i) {
    lua_pushnil(L);
    lua_setglobal(L, kStrip[i]);
  }

  // Replace pcall/xpcall so fatal budget/timeout/stop aborts cannot be trapped.
  lua_pushcfunction(L, l_safe_pcall);
  lua_setglobal(L, "pcall");
  lua_pushcfunction(L, l_safe_xpcall);
  lua_setglobal(L, "xpcall");

  // Strip pattern matching (C backtracking DoS), string.format, string.rep,
  // string.dump, and table.concat (bulk memory amplification).
  lua_getglobal(L, "string");
  if (lua_istable(L, -1)) {
    static const char* const kStripStr[] = {
        "dump", "rep", "find", "match", "gsub", "gmatch", "format", nullptr};
    for (int i = 0; kStripStr[i] != nullptr; ++i) {
      lua_pushnil(L);
      lua_setfield(L, -2, kStripStr[i]);
    }
  }
  lua_pop(L, 1);

  // Strip all C-loop table helpers (table.sort is an unhooked O(N^2) C
  // Quicksort; table.concat/insert/remove/move/maxn amplify CPU/RAM in C).
  lua_getglobal(L, "table");
  if (lua_istable(L, -1)) {
    static const char* const kStripTbl[] = {
        "concat", "sort", "insert",  "remove",
        "move",   "maxn", "foreach", "foreachi", nullptr};
    for (int i = 0; kStripTbl[i] != nullptr; ++i) {
      lua_pushnil(L);
      lua_setfield(L, -2, kStripTbl[i]);
    }
  }
  lua_pop(L, 1);
}

void registerAuditApi(lua_State* L) {
  // Store locked handle metatable and pre-interned "mode" string under
  // lightuserdata registry keys so lookups inside bindings never allocate.
  lua_pushlightuserdata(L, const_cast<char*>(&kHandleMtKey));
  lua_newtable(L);
  lua_pushliteral(L, "locked");
  lua_setfield(L, -2, "__metatable");
  lua_rawset(L, LUA_REGISTRYINDEX);

  lua_pushlightuserdata(L, const_cast<char*>(&kModeKey));
  lua_pushliteral(L, "mode");
  lua_rawset(L, LUA_REGISTRYINDEX);

  static const luaL_Reg kAuditFuncs[] = {
      {"caps", l_caps},
      {"rates", l_rates},
      {"balance", l_balance},
      {"stat", l_stat},
      {"len", l_len},
      {"read", l_read},
      {"slice", l_slice},
      {"concat", l_concat},
      {"reverse", l_reverse},
      {"deinterleave", l_deinterleave},
      {"rot", l_rot},
      {"xor_key", l_xor_key},
      {"aes_ctr", l_aes_ctr},
      {"aes_cbc", l_aes_cbc},
      {"aes_gcm", l_aes_gcm},
      {"chacha20", l_chacha20},
      {"chacha20_poly1305", l_chacha20_poly1305},
      {"base64_decode", l_base64_decode},
      {"hex_decode", l_hex_decode},
      {"gunzip", l_gunzip},
      {"inflate", l_inflate},
      {"zip_entry", l_zip_entry},
      {"submit", l_submit},
      {nullptr, nullptr},
  };
  lua_newtable(L);
  luaL_register(L, nullptr, kAuditFuncs);
  lua_setglobal(L, "audit");
}

}  // namespace

AuditDslRunResult runAuditDsl(const std::string& script, AuditDslHost& host,
                              const std::atomic<bool>* stopFlag) {
  AuditDslRunResult res;
  if (script.empty()) {
    res.error = "empty audit script";
    return res;
  }
  if (static_cast<unsigned char>(script[0]) == 0x1b) {
    res.error = "bytecode chunks are rejected";
    return res;
  }

  lua_State* L = luaL_newstate();
  if (!L) {
    res.error = "failed to allocate lua state";
    return res;
  }

  // Disable JIT compilation so LUA_MASKCOUNT fires deterministically on all
  // loops while heavy crypto/decompression stays in native C++.
  luaJIT_setmode(L, 0, LUAJIT_MODE_ENGINE | LUAJIT_MODE_OFF);

  DslCtx ctx;
  ctx.host = &host;
  ctx.stopFlag = stopFlag;
  ctx.lim = host.limits();
  ctx.caps = host.capabilities();
  ctx.rates = host.rates();
  ctx.deadline = host.now() + std::chrono::milliseconds(ctx.lim.timeoutMs);

  lua_pushlightuserdata(L, const_cast<char*>(&kCtxKey));
  lua_pushlightuserdata(L, &ctx);
  lua_rawset(L, LUA_REGISTRYINDEX);

  openAuditSandboxLibs(L);
  registerAuditApi(L);

  // Install hard 2 MiB allocator wrapper AFTER safe stdlibs are loaded.
  BoundedLuaAlloc allocWrap;
  allocWrap.orig = lua_getallocf(L, &allocWrap.origUd);
  allocWrap.used = static_cast<size_t>(lua_gc(L, LUA_GCCOUNT, 0)) * 1024u;
  lua_setallocf(L, boundedLuaAllocFn, &allocWrap);

  lua_sethook(L, hookBudget, LUA_MASKCOUNT, kHookStride);

  int loadRc =
      luaL_loadbufferx(L, script.data(), script.size(), "=audit", "t");
  if (loadRc != 0) {
    const char* msg = lua_tostring(L, -1);
    res.error = allocWrap.hitLimit ? "lua memory limit exceeded"
                                   : (msg ? msg : "syntax error");
    lua_sethook(L, nullptr, 0, 0);
    lua_setallocf(L, allocWrap.orig, allocWrap.origUd);
    lua_close(L);
    return res;
  }

  int callRc = lua_pcall(L, 0, 0, 0);
  lua_sethook(L, nullptr, 0, 0);

  res.submitted = ctx.submitted;
  res.lastVerdict = std::move(ctx.lastVerdict);
  res.totalCharged = ctx.totalCharged;
  res.totalFilesActed = ctx.totalFilesActed;

  if (callRc != 0) {
    if (!ctx.abortError.empty()) {
      res.error = ctx.abortError;
    } else if (allocWrap.hitLimit || callRc == LUA_ERRMEM) {
      res.error = "lua memory limit exceeded";
    } else if (ctx.internalErrorRaised && !ctx.lastInternalError.empty()) {
      res.error = ctx.lastInternalError;
    } else {
      // Do not reflect arbitrary user error(payload) strings (oracle defense).
      res.error = "script runtime error";
    }
    res.ok = false;
  } else {
    res.ok = true;
  }

  lua_setallocf(L, allocWrap.orig, allocWrap.origUd);
  lua_close(L);
  return res;
}

}  // namespace ces
