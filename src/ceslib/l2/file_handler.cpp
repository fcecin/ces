// file_handler.cpp - builtin:file CesPlex handler (v2)
//
// Disk-backed file storage. This file implements:
//
//   - Name validation + filesystem-path mapping (5-component cap,
//     leading slash, no dotfiles, etc.)
//   - TOML sidecar load/save with write-rename atomicity
//   - Per-server .store.toml guarded by the handler's store-meta mutex
//   - The verbs of the wire: CREATE, WRITE, READ, STAT, DEPOSIT,
//     WITHDRAW, SET_PRICE, DELETE, APPEND, RESIZE, KV_DEPOSIT, SEAL and
//     HEAD_PUT, and the kv verbs of programs
//   - Preamble-first wire framing; the server checks the sig before it
//     reads a body, and charges after it read and hashed the body
//   - Server-signed response envelope on every verb (bound to the
//     request's sig hash so clients get a receipt)
//   - Handler loops on one channel: read verb -> serve -> read next verb
//   - Rent GC + startup reconciliation hooks for CesServer
//
// Economic rule: every signed op pays feeQuery from signer's account
// (the nonce/dedup machinery the rest of CES already uses). "Big"
// economic flows (amount deposited, amount withdrawn, write cost,
// read price) go where the spec says - file_balance, or between
// signer and file_balance, as each verb defines. For a program, STAT and
// the kv verbs except the create take no feeQuery. A kv verb that loads a
// closed store pays feeFileRead for its bytes.
//
// Fee-discount policy. The per-channel RUDP rates that apply to a
// bound CesPlex channel are discounted at the ChannelMeter tick
// layer under FeeKind::Net (see cesplex/meter.cpp). The per-verb
// feeQuery debits dispatched here against the bound signer are
// intentionally raw - they are the flat anti-spam toll on top of
// the channel-level dynamic pricing. The compute handler discounts
// its per-verb feeQuery via FeeKind::Query because compute jobs are
// discrete one-shot work consuming l1cpu; file-handler verbs are
// bound-channel work whose dynamic component is already priced via
// Net, so the per-verb toll stays flat by design.

#include <ces/cesplex/mux.h>
#include <ces/cesplex/session.h>
#include <ces/l2/file_handler.h>
#include <ces/l2/builtin_site.h>
#include <ces/l2/think_backend.h>   // thinkValidUtf8
#include <ces/buffer.h>
#include <ces/ramfilestore.h>
#include <ces/keynames.h>
#include <ces/keys.h>
#include <ces/server.h>
#include <ces/types.h>
#include <ces/util/sync_call.h>

#include <minx/blog.h>

#include <toml++/toml.hpp>

#include <logkv/store.h>
#include <logkv/bytes.h>

#include <boost/unordered/unordered_flat_map.hpp>

#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unordered_map>

#include <cryptopp/sha.h>

#include <boost/asio/buffer.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/write.hpp>

#include <atomic>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <algorithm>
#include <chrono>
#include <filesystem>
#include <future>
#include <optional>
#include <fstream>
#include <limits>
#include <memory>
#include <mutex>
#include <span>
#include <sstream>
#include <string>
#include <thread>
#include <vector>
#ifndef _WIN32
#include <fcntl.h>
#include <unistd.h>
#endif

LOG_MODULE("file");

namespace ces {

namespace {

// ---------------------------------------------------------------------------
// Deletion notify - fire the owning handler's registered callbacks right
// after a file is deleted internally. The callback list + its mutex, the
// store-meta mutex, and the kv cache are all per-server FileHandler members,
// reached from these free helpers via server->fileHandler().
// ---------------------------------------------------------------------------

void notifyDeletion(CesServer* server, const std::string& name) {
  FileHandler* fh = server ? server->fileHandler() : nullptr;
  if (!fh) return;
  std::vector<std::function<void(const std::string&)>> cbs;
  {
    std::lock_guard lk(fh->deletionCallbacksMutex_);
    cbs = fh->deletionCallbacks_; // copy under lock; fire outside
  }
  for (auto& cb : cbs) {
    try { cb(name); } catch (...) {}
  }
}

// notifyDeletion, and the callbacks for a file that the operator, the content
// monitor or an audit hides or deletes. Its code must not run on.
void notifyBlocked(CesServer* server, const std::string& name) {
  notifyDeletion(server, name);
  FileHandler* fh = server ? server->fileHandler() : nullptr;
  if (!fh) return;
  std::vector<std::function<void(const std::string&)>> cbs;
  {
    std::lock_guard lk(fh->deletionCallbacksMutex_);
    cbs = fh->blockCallbacks_;
  }
  for (auto& cb : cbs) {
    try { cb(name); } catch (...) {}
  }
}

bool isMailZone(const std::string& name) {
  return name.size() >= 3 && name[0] == '/' && name[1] == 'm' && name[2] == '/';
}

void notifyFileEvent(CesServer* server, const std::string& op,
                     const std::string& name, uint64_t size,
                     const std::string& ownerHex = "") {
  if (isMailZone(name)) return;   // Hard invariant: never emit /m/ private mail events
  FileHandler* fh = server ? server->fileHandler() : nullptr;
  if (!fh || !fh->fileEventsEnabled_.load(std::memory_order_relaxed)) return;
  FileEvent ev;
  std::vector<std::function<void(const FileEvent&)>> cbs;
  {
    std::lock_guard lk(fh->fileEventsMutex_);
    ev.seq = fh->nextFileEventSeq_++;
    ev.tsUs = ces::getMicrosSinceEpoch();
    ev.op = op;
    ev.name = name;
    ev.size = size;
    ev.ownerHex = ownerHex;
    fh->fileEventsRing_.push_back(ev);
    constexpr size_t kFileEventRingCap = 1000;
    while (fh->fileEventsRing_.size() > kFileEventRingCap)
      fh->fileEventsRing_.pop_front();
    cbs.reserve(fh->fileEventCallbacks_.size());
    for (const auto& entry : fh->fileEventCallbacks_)
      cbs.push_back(entry.second);
  }
  for (auto& cb : cbs) {
    try { cb(ev); } catch (...) {}
  }
}

// ---------------------------------------------------------------------------
// Protocol constants
// ---------------------------------------------------------------------------

constexpr uint8_t kVerbCreate   = 0x01;
constexpr uint8_t kVerbWrite    = 0x02;
constexpr uint8_t kVerbRead     = 0x03;
constexpr uint8_t kVerbStat     = 0x04;
constexpr uint8_t kVerbDeposit  = 0x05;
constexpr uint8_t kVerbWithdraw = 0x06;
constexpr uint8_t kVerbSetPrice = 0x07;
constexpr uint8_t kVerbDelete   = 0x08;
constexpr uint8_t kVerbAppend   = 0x09;  // extend-write N bytes past size
constexpr uint8_t kVerbResize   = 0x0a;  // set new size (sparse extend or truncate)

// File types (kFileTypeFlat, kFileTypeKv, kFileTypeService) and helpers
// (isKvBacked, hasProgramAccount) are declared in <ces/l2/file_handler.h>.

// kv-file verbs. Exec-only except kVerbKvDeposit, which also has a wire path
// (external funders bind /ces/file/1 and fund a key).
constexpr uint8_t kVerbKvCreate  = 0x0b;
constexpr uint8_t kVerbKvPut     = 0x0c;
constexpr uint8_t kVerbKvGet     = 0x0d;
constexpr uint8_t kVerbKvErase   = 0x0e;
constexpr uint8_t kVerbKvIter    = 0x0f;
constexpr uint8_t kVerbKvDeposit = 0x10;
constexpr uint8_t kVerbKvRange   = 0x11;
constexpr uint8_t kVerbKvStat    = 0x12;
constexpr uint8_t kVerbSeal      = 0x13;
constexpr uint8_t kVerbHeadPut   = 0x14;
constexpr size_t  kMaxHeadPayloadBytes = 4096;
constexpr uint64_t kHeadMaxFutureMs = 86'400'000ULL; // 24 hours

// Max kv key length (bytes). Values are bounded by kMaxWriteLen like a write.
constexpr size_t kMaxKvKeyLen = 256;

// Hard cap on a KV_RANGE response payload (sum of returned key+value bytes),
// well under the IPC frame so the reply always fits. A caller's requested
// budget is clamped to this; one in-range pair is always returned so a lone
// oversized value can't stall a paginated scan.
constexpr uint64_t kKvRangeMaxBytes = 8u * 1024 * 1024;

constexpr uint16_t kMaxNameLen = 512;
constexpr uint32_t kMaxWriteLen = 1024 * 1024; // 1 MB per WRITE
constexpr uint32_t kMaxReadLen  = 1024 * 1024; // 1 MB per READ
constexpr size_t   kMaxPathComponents = 5;
constexpr uint64_t kMaxFileSize = 64ull * 1024 * 1024 * 1024; // 64 GB
// The largest source of a program. It stays below the 2 MiB frame between the
// host and a compute child, with room for the other bootstrap fields.
constexpr uint64_t kMaxCodeBytes = 2ull * 1024 * 1024 - 4096;

constexpr const char* kSidecarSuffix = ".sidecar.toml";
constexpr const char* kStoreMetaName = ".store.toml";
// Auto-generated catalog of the /s/ zone (see regenerateServerIndex).
constexpr const char* kServerIndexName = "/s/index.html";
// Sidecar schema: `program_pubkey` (32B reference to a real Account in
// accountStore_) replaced the old sidecar-resident `file_balance` pool;
// the file's credits now live in the ledger account store like any other
// account (pays daily rent, supports deposit/withdraw/transfer, shared by
// every running instance). Older sidecars carrying the removed
// content_sha256 field are rejected on load.
constexpr uint32_t kSidecarVersion = 5;

// Microseconds per day - denominator in per-byte-day rent math.
constexpr uint64_t kUsecsPerDay = 86'400'000'000ull;

// ---------------------------------------------------------------------------
// Hex helpers
// ---------------------------------------------------------------------------

std::string hexOf(const uint8_t* data, size_t len) {
  static const char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(len * 2);
  for (size_t i = 0; i < len; ++i) {
    out.push_back(kHex[data[i] >> 4]);
    out.push_back(kHex[data[i] & 0xF]);
  }
  return out;
}

bool hexTo(const std::string& s, uint8_t* out, size_t outLen) {
  if (s.size() != outLen * 2) return false;
  auto nibble = [](char c, uint8_t& v) -> bool {
    if (c >= '0' && c <= '9') { v = c - '0'; return true; }
    if (c >= 'a' && c <= 'f') { v = c - 'a' + 10; return true; }
    if (c >= 'A' && c <= 'F') { v = c - 'A' + 10; return true; }
    return false;
  };
  for (size_t i = 0; i < outLen; ++i) {
    uint8_t hi, lo;
    if (!nibble(s[i * 2], hi) || !nibble(s[i * 2 + 1], lo)) return false;
    out[i] = (hi << 4) | lo;
  }
  return true;
}

// ---------------------------------------------------------------------------
// Name validation + path mapping
// ---------------------------------------------------------------------------

// Validates a CES file name against the spec. Returns CES_OK or a
// specific CES_ERROR_BAD_NAME. Never throws.
//
// Five mandatory zones - the first path component must be one of:
//   "h" -> /h/<64 hex>/<path...>   (self-owned "home" dir; see dispatchCreate)
//   "m" -> /m/<64 hex>/<path...>   (private files of that key)
//   "f" -> /f/<name>/<path...>    (of the key that holds the name)
//   "p" -> /p/<anything>/<...>    (public, first-come-first-served)
//   "s" -> /s/<anything>/<...>    (server-deployed, unmetered, outside
//                                 the cap - only the server's own
//                                 private key may CREATE/WRITE here)
//
// The minimum path is /<zone>/<something> (2 components). Zone-specific
// rules on the second component are enforced here; ledger/asset checks
// are the caller's job (dispatchCreate).
uint8_t validateCesFileName(const std::string& name) {
  if (name.empty()) return CES_ERROR_BAD_NAME;
  if (name[0] != '/') return CES_ERROR_BAD_NAME;
  if (name.size() > kMaxNameLen) return CES_ERROR_BAD_NAME;
  if (name.size() == 1) return CES_ERROR_BAD_NAME; // just "/"
  if (name.back() == '/') return CES_ERROR_BAD_NAME;

  // Walk components.
  size_t n = name.size();
  size_t comp_count = 0;
  size_t i = 1;
  size_t firstStart = 0, firstLen = 0;
  size_t secondStart = 0, secondLen = 0;
  const size_t sidecarSuffixLen = std::strlen(kSidecarSuffix);
  while (i < n) {
    size_t start = i;
    while (i < n && name[i] != '/') {
      if (name[i] == '\0') return CES_ERROR_BAD_NAME;
      ++i;
    }
    size_t len = i - start;
    if (len == 0) return CES_ERROR_BAD_NAME; // empty component
    if (len > 255) return CES_ERROR_BAD_NAME; // filesystem limit
    // The last part also names the sidecar.
    if (i == n && len > 255 - sidecarSuffixLen) return CES_ERROR_BAD_NAME;
    // Reject any component starting with '.' - one check covers ".", "..",
    // and dotfiles, blocking traversal and hidden entries.
    if (name[start] == '.') return CES_ERROR_BAD_NAME;
    // ".sidecar.toml" is reserved: a component ending in it would map a
    // content path onto a sidecar file on disk. Reject in any component.
    if (len >= sidecarSuffixLen &&
        name.compare(start + len - sidecarSuffixLen,
                     sidecarSuffixLen, kSidecarSuffix) == 0)
      return CES_ERROR_BAD_NAME;
    ++comp_count;
    if (comp_count > kMaxPathComponents) return CES_ERROR_BAD_NAME;
    if (comp_count == 1) { firstStart = start; firstLen = len; }
    else if (comp_count == 2) { secondStart = start; secondLen = len; }
    if (i < n) ++i; // skip '/'
  }

  // Must have at least 2 components total: zone + something.
  if (comp_count < 2) return CES_ERROR_BAD_NAME;

  // First component must be exactly one of the zone markers.
  if (firstLen != 1) return CES_ERROR_BAD_NAME;
  char zone = name[firstStart];
  if (zone != 'h' && zone != 'f' && zone != 'p' && zone != 's' &&
      zone != 'm')
    return CES_ERROR_BAD_NAME;

  // Zone-specific rules on the second component.
  if (zone == 'h' || zone == 'm') {
    // Must be exactly 64 lowercase hex chars = 32-byte pubkey. /m/ is the
    // private mail zone: same account-keyed naming as /h/, but not
    // wire-readable (only builtin:mail reads it, in-process).
    if (secondLen != 64) return CES_ERROR_BAD_NAME;
    for (size_t j = 0; j < secondLen; ++j) {
      char c = name[secondStart + j];
      if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
        return CES_ERROR_BAD_NAME;
    }
  }
  // /f/, /p/, /s/ all accept any valid segment (already filtered by
  // the dotfile / . / .. / length rules above). For a new file only,
  // checkZoneOwnership checks the owner in /f/ and /s/, and createCore
  // checks the form of the name in /f/.
  return CES_OK;
}

// Per-KB fee arithmetic. feeFileWrite and feeFileRead are charged
// "credits per 1024 bytes" (ceiling-rounded); at the default values
// a per-byte reading would make a 1 MB file cost 20 B credits. Use
// this for every length -> fee conversion.
inline uint64_t kbCeil(uint64_t bytes) {
  return (bytes + 1023u) / 1024u;
}

// The sum and the product of two amounts. One that does not fit is the largest
// number, which no account can pay.
inline uint64_t addAmounts(uint64_t a, uint64_t b) {
  return a > UINT64_MAX - b ? UINT64_MAX : a + b;
}
inline uint64_t mulAmounts(uint64_t a, uint64_t b) {
  return b != 0 && a > UINT64_MAX / b ? UINT64_MAX : a * b;
}

std::filesystem::path resolveContentPath(const std::string& dir,
                                         const std::string& name) {
  // name starts with '/', strip it for relative path under dir.
  std::string rel = name.substr(1);
  return std::filesystem::path(dir) / rel;
}

std::filesystem::path resolveSidecarPath(const std::string& dir,
                                         const std::string& name) {
  auto p = resolveContentPath(dir, name);
  p += kSidecarSuffix;
  return p;
}

std::filesystem::path storeMetaPath(const std::string& dir) {
  return std::filesystem::path(dir) / kStoreMetaName;
}

// ---------------------------------------------------------------------------
// kv file type: a logkv key-value store living in the file's content
// directory. The file driver owns the directory (creation, billing, eviction)
// the same way it owns flat files; logkv only uses the directory. Stores are
// opened lazily and cached, keyed by file name; access is serialized by
// the kv cache mutex (logkv::Store has no internal locking). Keys and values are byte
// strings (logkv::Bytes); logkv treats an empty value as "absent", so a kv
// PUT of an empty value is an erase and callers must not rely on storing one.
// ---------------------------------------------------------------------------
// Ordered backing (std::map, not unordered): keys iterate and bisect in sorted
// byte order, so range queries are native (lower_bound/upper_bound) and RBSR
// gets the sorted keyspace it needs. logkv::Store needs only standard
// associative API, which std::map provides.
//
// The order is UNSIGNED byte order (memcmp). logkv::Bytes is vector<char> whose
// default operator< compares signed chars, which would sort a 0x80-prefixed key
// before a 0x00-prefixed one; DHT keys are hashes treated as unsigned, so the
// comparator must match memcmp. A 2-arg alias carries the comparator through
// logkv::Store's M<K,V> template parameter.
struct KvKeyLess {
  bool operator()(const logkv::Bytes& a, const logkv::Bytes& b) const {
    size_t n = a.size() < b.size() ? a.size() : b.size();
    int c = n ? std::memcmp(a.data(), b.data(), n) : 0;
    if (c != 0) return c < 0;
    return a.size() < b.size();
  }
};
template <class K, class V> using KvMap = std::map<K, V, KvKeyLess>;
using KvStore = logkv::Store<KvMap, logkv::Bytes, logkv::Bytes>;

// What each cell of an open store takes in memory next to its bytes: a node of
// the map and two allocations.
constexpr uint64_t kKvCellOverhead = 140;

// The first size of the buffer of an open store. It grows for a larger value.
constexpr size_t kKvBufferBytes = 64 * 1024;

}  // namespace (anon)

// Per-server kv-store cache: the open-store map plus the mutex serializing
// access to it and to logkv (which has no internal locking). Held by the
// FileHandler; the free helpers below reach it via server->fileHandler()->kv_.
// TODO: those free helpers take CesServer* and round-trip server->fileHandler()
// to get back to effectively `this`. Passing the FileHandler* (or making them
// methods) would drop the round-trip; only valid because they run inside a
// mounted handler.
struct FileKvCache {
  std::mutex mutex;
  std::unordered_map<std::string, std::unique_ptr<KvStore>> stores;
  // Bounded LRU over open logkv::Store handles so 1,000+ installed/running
  // kFileTypeService stores never exhaust RLIMIT_NOFILE (e.g. default 1024).
  // Front = most recently used; back = eviction victim.
  std::list<std::string> lruOrder;
  std::unordered_map<std::string, std::list<std::string>::iterator> lruPos;
  size_t maxOpenStores = 128;
  // logkv holds an open store in memory in full. All of them together stay below
  // this, a quarter of the RAM.
  uint64_t maxOpenBytes = uint64_t(1) << 30;

  FileKvCache() {
    rlimit rl{};
    if (::getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur > 0) {
      size_t target = static_cast<size_t>(rl.rlim_cur / 4);
      maxOpenStores = std::clamp<size_t>(target, 32, 512);
    }
    const long pages = ::sysconf(_SC_PHYS_PAGES);
    const long pageBytes = ::sysconf(_SC_PAGESIZE);
    if (pages > 0 && pageBytes > 0)
      maxOpenBytes = static_cast<uint64_t>(pages) / 4 * static_cast<uint64_t>(pageBytes);
  }

  // The memory that an open store takes.
  uint64_t openBytesLocked(const std::string& key) const {
    KvStore& st = *stores.at(key);
    return liveBytes.at(key) + st.getObjects().size() * kKvCellOverhead +
           st.getBufferSize();
  }

  void touchLocked(const std::string& key) {
    auto it = lruPos.find(key);
    if (it != lruPos.end()) {
      lruOrder.splice(lruOrder.begin(), lruOrder, it->second);
    } else {
      lruOrder.push_front(key);
      lruPos[key] = lruOrder.begin();
    }
  }

  // Close the stores that were idle the longest, until the others fit. The one
  // that was used last stays. When only their number is too high, the smallest of
  // the idle half goes. Else cheap loads of small stores close a large one, and
  // another program pays to load it again.
  void evictLocked() {
    uint64_t open = 0;
    for (const auto& [key, st] : stores) open += openBytesLocked(key);
    while (lruOrder.size() > 1 &&
           (stores.size() > maxOpenStores || open > maxOpenBytes)) {
      auto pick = std::prev(lruOrder.end());
      if (open <= maxOpenBytes) {
        uint64_t least = openBytesLocked(*pick);
        auto it = pick;
        for (size_t left = lruOrder.size() / 2; left > 1; --left) {
          const uint64_t bytes = openBytesLocked(*--it);
          if (bytes < least) { least = bytes; pick = it; }
        }
      }
      const std::string victim = *pick;
      lruOrder.erase(pick);
      lruPos.erase(victim);
      if (auto sit = stores.find(victim); sit != stores.end()) {
        open -= openBytesLocked(victim);
        try { sit->second->flush(true); } catch (...) {}
        stores.erase(sit);
      }
      liveBytes.erase(victim);
      reservedBytes.erase(victim);
    }
  }

  void dropKeyLocked(const std::string& key) {
    if (auto lit = lruPos.find(key); lit != lruPos.end()) {
      lruOrder.erase(lit->second);
      lruPos.erase(lit);
    }
    stores.erase(key);
    liveBytes.erase(key);
    reservedBytes.erase(key);
    mutationGen.erase(key);
  }

  void clearAllLocked() {
    for (auto& [k, st] : stores) {
      try { st->flush(true); } catch (...) {}
    }
    stores.clear();
    lruOrder.clear();
    lruPos.clear();
  }

  // Live byte size per open store: sum of (key + stored value) bytes in the RAM
  // map. Seeded from the map on open, updated by the mutation cores, re-derived
  // on the daily sweep. Drives event-log compaction. Keyed by absolute content
  // path, like `stores`.
  std::unordered_map<std::string, uint64_t> liveBytes;
  // Last value written to the sidecar `size` for this store (its estimated disk
  // use = live bytes + events-on-disk, floored). Cached so the per-op check
  // needs no sidecar read, and held equal to the sidecar so the global store
  // meta stays consistent (global total == sum of sidecar sizes).
  std::unordered_map<std::string, uint64_t> reservedBytes;
  // Monotonic per-KV-store mutation generation counter (incremented on every
  // KV_PUT, KV_ERASE, KV_DEPOSIT, and rent-sweep eviction/update under mutex)
  // so TOCTOU checks detect sub-64 KiB mutations even when sidecar modified_us
  // and size did not change.
  std::unordered_map<std::string, uint64_t> mutationGen;
};

namespace {

// Compact a kv store when its files hold more dead bytes than live ones, and
// more than this floor (so a small store does not snapshot on every write).
constexpr uint64_t kKvCompactFloorBytes = 64 * 1024;

// Base disk use of a file (the block of its sidecar) and of a kv-backed store,
// and the step of the sidecar size of a store.
constexpr uint64_t kStoreBaseBytes = 4 * 1024;

// Open (or return the cached) logkv store for kv-file `name`. The content
// directory must already exist (the driver creates it at CREATE). Returns
// nullptr if the directory is missing or logkv fails to load. Caller holds
// the kv cache mutex. Nobody pays for the load: a verb opens a store with
// kvOpenPaidLocked.
KvStore* kvStoreOpenLocked(CesServer* server, const std::string& dir,
                           const std::string& name) {
  auto& kv = *server->fileHandler()->kv_;
  auto& stores = kv.stores;
  auto cPath = resolveContentPath(dir, name);
  // Cache key is the ABSOLUTE content path, not the bare CES name: a logical
  // name reused across store dirs (a stop/start with dir reuse) must not alias.
  std::string key = cPath.string();
  std::error_code ec;
  auto it = stores.find(key);
  if (it != stores.end()) {
    // A cached store whose directory was deleted (rent GC / DELETE) is stale:
    // drop it (closes logkv's file handles) and fail. The op's sidecar read
    // reports FILE_NOT_FOUND. This lazy check lets delete paths just
    // remove_all the dir without taking the kv mutex (avoids a lock-order
    // inversion with gcTurn, which deletes under the store-meta mutex).
    if (std::filesystem::is_directory(cPath, ec)) {
      kv.touchLocked(key);
      return it->second.get();
    }
    kv.dropKeyLocked(key);
    return nullptr;
  }
  if (!std::filesystem::is_directory(cPath, ec)) return nullptr;
  try {
    auto st = std::make_unique<KvStore>(cPath.string(), logkv::StoreFlags::none,
                                        kKvBufferBytes);   // loads existing data
    KvStore* raw = st.get();
    // Seed the live byte size from the just-loaded map.
    uint64_t lb = 0;
    for (auto& entry : raw->getObjects()) lb += entry.first.size() + entry.second.size();
    stores.emplace(key, std::move(st));
    kv.touchLocked(key);
    kv.liveBytes[key] = lb;
    kv.evictLocked();
    return raw;
  } catch (...) {
    return nullptr;
  }
}

// The bytes of the files of a store, its snapshot and its log. A load reads them all.
uint64_t kvFileBytes(const std::filesystem::path& cPath) {
  uint64_t bytes = 0;
  std::error_code ec, sizeEc;
  for (auto it = std::filesystem::directory_iterator(cPath, ec);
       !ec && it != std::filesystem::directory_iterator(); it.increment(ec)) {
    const uint64_t n = it->file_size(sizeEc);
    if (!sizeEc) bytes += n;
  }
  return bytes;
}

// ces::Bytes (vector<uint8_t>) <-> logkv::Bytes (vector<char>).
inline logkv::Bytes toLogkvBytes(const ces::Bytes& b) {
  const char* p = reinterpret_cast<const char*>(b.data());
  return logkv::Bytes(p, p + b.size());
}
inline ces::Bytes fromLogkvBytes(const logkv::Bytes& b) {
  const uint8_t* p = reinterpret_cast<const uint8_t*>(b.data());
  return ces::Bytes(p, p + b.size());
}

// ---------------------------------------------------------------------------
// Per-cell billing header. Every kv value is stored as
//   [balance u64 BE][last_charged_us u64 BE][user bytes]
// The file service owns the 16-byte header: KV_DEPOSIT/KV_PUT fund the cell,
// the daily sweep counts rent down against it and erases the key at balance 0,
// and GET strips it (the program sees only its own bytes). `balance` is a
// prepaid rent counter in credits (not a days-to-live: rent is recomputed at
// the live fee rate, so a fee change can never strand a cell). The credits that
// fund a cell are burned to the server on deposit; a kv file has NO program
// account, so this header is the sole record.
// ---------------------------------------------------------------------------
constexpr size_t kKvHeaderLen = 16;

struct KvCell {
  uint64_t balance = 0;
  uint64_t lastChargedUs = 0;
  const char* user = nullptr;   // pointer into the stored value (after header)
  size_t userLen = 0;
};

// Parse a stored value into its header + user span. Returns false if the value
// is too short to hold a header (the file service writes every kv value, so
// this is a fail-safe).
inline bool kvCellParse(const logkv::Bytes& v, KvCell& out) {
  if (v.size() < kKvHeaderLen) return false;
  const uint8_t* p = reinterpret_cast<const uint8_t*>(v.data());
  out.balance       = ces::Buffer::peek<uint64_t>(p);
  out.lastChargedUs = ces::Buffer::peek<uint64_t>(p + 8);
  out.user    = v.data() + kKvHeaderLen;
  out.userLen = v.size() - kKvHeaderLen;
  return true;
}

// Build a stored value from header fields + user bytes (raw pointer span).
inline logkv::Bytes kvCellBuild(uint64_t balance, uint64_t lastChargedUs,
                                const char* user, size_t userLen) {
  logkv::Bytes v;
  v.resize(kKvHeaderLen + userLen);
  uint8_t* p = reinterpret_cast<uint8_t*>(v.data());
  ces::Buffer::poke<uint64_t>(p, balance);
  ces::Buffer::poke<uint64_t>(p + 8, lastChargedUs);
  if (userLen) std::memcpy(v.data() + kKvHeaderLen, user, userLen);
  return v;
}

bool insideKvStore(const std::string& dir, const std::string& name);

// Verify that a CES name doesn't collide with an existing path.
// Specifically: every prefix of the name's directory chain must
// either not exist, or exist as a directory (not a file, and not the
// directory of a kv store); and the name itself must not collide with
// an existing directory.
uint8_t checkPathConflict(const std::string& dir,
                          const std::string& name,
                          bool createMode) {
  namespace fs = std::filesystem;
  if (insideKvStore(dir, name)) return CES_ERROR_PATH_CONFLICT;
  fs::path full = resolveContentPath(dir, name);
  // Check intermediate parents.
  fs::path cur = dir;
  std::string rel = name.substr(1);
  size_t start = 0;
  while (true) {
    size_t slash = rel.find('/', start);
    if (slash == std::string::npos) break;
    std::string comp = rel.substr(start, slash - start);
    cur /= comp;
    std::error_code ec;
    if (fs::exists(cur, ec)) {
      if (!fs::is_directory(cur, ec)) return CES_ERROR_PATH_CONFLICT;
    }
    start = slash + 1;
  }
  // If CREATE: full path must not already be a directory or file.
  // If not CREATE: full path must exist and be a regular file.
  std::error_code ec;
  if (createMode) {
    if (fs::exists(full, ec)) {
      if (fs::is_directory(full, ec)) return CES_ERROR_PATH_CONFLICT;
      return CES_ERROR_FILE_EXISTS;
    }
  } else {
    if (!fs::exists(full, ec)) return CES_ERROR_FILE_NOT_FOUND;
    if (!fs::is_regular_file(full, ec)) return CES_ERROR_PATH_CONFLICT;
  }
  return CES_OK;
}

// ---------------------------------------------------------------------------
// Sidecar TOML
// ---------------------------------------------------------------------------

struct Sidecar {
  uint32_t version = kSidecarVersion;
  std::string name;
  std::array<uint8_t, 32> owner_pubkey{};
  // The file's "program account" keypair, allocated at CREATE. For a FLAT file
  // this keys a real Account in accountStore_ (the file's withdrawable balance,
  // referenced by every running instance): program_pubkey keys the account,
  // program_privkey is the private half the program signs its own remote ops
  // with. The private half lives only here on disk (server-side) - STAT never
  // returns it (allowlist), and the sidecar is unreachable as content
  // (.sidecar.toml is a reserved suffix). Inbound transfers work normally; the
  // account pays daily rent like any account. A kv file carries the same
  // keypair for symmetry but does NOT back a ledger account: its cells hold
  // prepaid rent burned at deposit, so there is nothing to hold, withdraw, or
  // sum against.
  std::array<uint8_t, 32> program_pubkey{};
  std::array<uint8_t, 32> program_privkey{};
  uint64_t price_per_kb = 0;
  uint64_t size = 0;
  uint64_t created_us = 0;
  uint64_t modified_us = 0;
  // Microseconds since epoch of the last moment rent was charged
  // against this file. Every non-DEPOSIT op rolls rent forward from
  // this to now before proceeding. Initialized to created_us at
  // CREATE.
  uint64_t last_rent_us = 0;
  // The rent index (FileHandler::rentIndex) at the last rent charge. The
  // rent owed is the index span since then. Optional in the sidecar:
  // sidecars written before the index pay the base price since
  // last_rent_us, then get an index at their next charge.
  uint64_t rent_index = 0;
  bool has_rent_index = false;
  // sha256 of the content of a sealed file or a signed head. The start
  // compares it with the content of a head. All-zero for each other file.
  std::array<uint8_t, 32> program_hash{};
  // kFileTypeFlat (opaque bytes), kFileTypeKv (logkv key-value store), or
  // kFileTypeService (permanent compute service: logkv store + L1 program
  // account + code binding & wake/tier policy). Optional in the sidecar;
  // sidecars written before this field load as flat.
  uint8_t type = kFileTypeFlat;
  // Compute service metadata (written only when type == kFileTypeService).
  std::string service_code_path;
  std::array<uint8_t, 32> service_code_sha256{}; // all-zero = unpinned
  bool service_allow_foreign_unpinned = false;
  std::array<uint8_t, 32> service_code_author{}; // whose code that is
  uint8_t service_wake_policy =
      static_cast<uint8_t>(ServiceWakePolicy::WakeOnCall);
  uint32_t service_idle_sleep_s = kDefaultServiceIdleSleepS;
  uint8_t service_tier = static_cast<uint8_t>(ServiceTier::Micro);
  uint64_t service_mem_max = 0;
  bool service_started = false;   // see FileHandler::setServiceStarted
  // Optional operator quarantine metadata (written only when quarantined).
  // When true, wire/program READ/STAT/WRITE/APPEND/RESIZE/KV return
  // FILE_NOT_FOUND while admin inspection/release/delete remain available.
  bool quarantined = false;
  std::string quarantine_reason;
  std::string quarantine_category;
  uint64_t quarantined_us = 0;
  // The marks of the moderator. checked_us is the time of the check of the present
  // content, and 0 means that no check saw it. `released`: FileHandler::isReleased.
  uint64_t checked_us = 0;
  bool released = false;
  // Server-enforced ownerless CAS / signed-head metadata.
  bool sealed_cas = false;
  uint64_t head_seq_ms = 0;
  std::array<uint8_t, 32> head_sha256{};
};

// The file gets new content. Each operation that changes the bytes of a file calls
// this before it writes the sidecar. A new sidecar has no marks.
void markContentChanged(Sidecar& sc) {
  sc.checked_us = 0;
  if (sc.type == kFileTypeFlat) sc.released = false;
}

bool isNonZero32(const std::array<uint8_t, 32>& a) {
  for (auto b : a) if (b != 0) return true;
  return false;
}

// Owner authorization gate: explicitly rejects all-zero owner_pubkey (ownerless
// commons files) as defense-in-depth against small-order Ed25519 keys.
bool isOwnerMatch(const std::array<uint8_t, 32>& ownerPubkey,
                  const minx::Hash& caller) {
  return isNonZero32(ownerPubkey) &&
         std::memcmp(ownerPubkey.data(), caller.data(), 32) == 0;
}

// Reserved server-enforced public subzones where direct CREATE is forbidden.
bool isReservedPublicPath(const std::string& name) {
  return name == "/p/cas" || name.rfind("/p/cas/", 0) == 0 ||
         name == "/p/key" || name.rfind("/p/key/", 0) == 0;
}

// Exclusive per-path guard serializing mutations, GC, quarantine, and
// reserved-zone (/p/cas/, /p/key/) READ/STAT rent-advance sidecar writes.
struct SealPathGuard {
  FileHandler* fh = nullptr;
  std::string path;
  bool locked = false;
  SealPathGuard(FileHandler* f, std::string p, bool acquire = true)
      : fh(f), path(std::move(p)) {
    if (!fh || !acquire) return;
    tryLockOnce();
  }
  bool tryLockOnce() {
    if (locked || !fh) return locked;
    std::lock_guard<std::mutex> lk(fh->sealMutex_);
    if (fh->sealingPaths_.count(path) == 0) {
      fh->sealingPaths_.insert(path);
      locked = true;
      return true;
    }
    return false;
  }
  bool tryAcquireWait(int attempts = 4, int sleepMs = 25) {
    if (locked || !fh) return locked;
    std::unique_lock<std::mutex> lk(fh->sealMutex_);
    const int waitMs = std::max(0, (attempts - 1) * sleepMs);
    if (!fh->sealCv_.wait_for(lk, std::chrono::milliseconds(waitMs), [&] {
          return fh->sealingPaths_.count(path) == 0;
        })) {
      return false;
    }
    fh->sealingPaths_.insert(path);
    locked = true;
    return true;
  }
  ~SealPathGuard() {
    if (locked && fh) {
      {
        std::lock_guard<std::mutex> lk(fh->sealMutex_);
        fh->sealingPaths_.erase(path);
      }
      fh->sealCv_.notify_all();
    }
  }
  SealPathGuard(const SealPathGuard&) = delete;
  SealPathGuard& operator=(const SealPathGuard&) = delete;
};

void fsyncPathBestEffort(const std::filesystem::path& p) {
#ifndef _WIN32
  int fd = ::open(p.string().c_str(), O_RDONLY);
  if (fd >= 0) {
    (void)::fsync(fd);
    ::close(fd);
  }
#else
  (void)p;
#endif
}

void fsyncParentDirBestEffort(const std::filesystem::path& p) {
#ifndef _WIN32
  auto parent = p.parent_path();
  if (parent.empty()) return;
  int fd = ::open(parent.string().c_str(), O_RDONLY | O_DIRECTORY);
  if (fd >= 0) {
    (void)::fsync(fd);
    ::close(fd);
  }
#else
  (void)p;
#endif
}

// The bytes of a new file go to the disk before the rename that names it. XFS, for
// one, can save the rename first, and a power loss then leaves an empty file.
void writeBeforeRename(const std::filesystem::path& p) {
#ifdef __linux__
  // The order is enough here. An fsync also waits for the cache of the disk.
  int fd = ::open(p.string().c_str(), O_RDONLY);
  if (fd < 0) return;
  (void)::sync_file_range(fd, 0, 0,
                          SYNC_FILE_RANGE_WAIT_BEFORE | SYNC_FILE_RANGE_WRITE |
                              SYNC_FILE_RANGE_WAIT_AFTER);
  ::close(fd);
#else
  fsyncPathBestEffort(p);
#endif
}

// The credits that left the account of a file go to the disk before the sidecar goes,
// which has the only key of that account. A power loss can save the deletion only.
void writeRefundBeforeDelete(CesServer* server) {
  writeBeforeRename(server->accountLogPath());
}

bool copyAndSha256File(const std::filesystem::path& srcPath,
                       const std::filesystem::path& tmpDstPath,
                       minx::Hash& outHash,
                       uint64_t& outBytes) {
  outBytes = 0;
  std::ifstream in(srcPath, std::ios::binary);
  if (!in) return false;
  std::ofstream out(tmpDstPath, std::ios::binary | std::ios::trunc);
  if (!out) return false;
  CryptoPP::SHA256 hasher;
  char buf[65536];
  while (in) {
    in.read(buf, sizeof(buf));
    std::streamsize n = in.gcount();
    if (n > 0) {
      hasher.Update(reinterpret_cast<const uint8_t*>(buf), static_cast<size_t>(n));
      out.write(buf, n);
      if (!out.good()) return false;
      outBytes += static_cast<uint64_t>(n);
    }
  }
  if (!in.eof() && in.fail()) return false;
  out.flush();
  if (!out.good()) return false;
  out.close();
  fsyncPathBestEffort(tmpDstPath);
  hasher.Final(outHash.data());
  return true;
}

std::string base64EncodeSimple(const uint8_t* data, size_t len) {
  static constexpr char kTab[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  out.reserve(((len + 2) / 3) * 4);
  for (size_t i = 0; i < len; i += 3) {
    uint32_t v = static_cast<uint32_t>(data[i]) << 16;
    if (i + 1 < len) v |= static_cast<uint32_t>(data[i + 1]) << 8;
    if (i + 2 < len) v |= static_cast<uint32_t>(data[i + 2]);
    out.push_back(kTab[(v >> 18) & 0x3F]);
    out.push_back(kTab[(v >> 12) & 0x3F]);
    out.push_back((i + 1 < len) ? kTab[(v >> 6) & 0x3F] : '=');
    out.push_back((i + 2 < len) ? kTab[v & 0x3F] : '=');
  }
  return out;
}

// Parse `/p/key/<64-lowercase-hex-pubkey>/<label>` where label is 1..32
// lowercase [a-z0-9_-] starting and ending with [a-z0-9].
bool parseHeadPath(const std::string& name, std::string& outPubHex,
                   minx::Hash& outPubHash, std::string& outLabel) {
  static constexpr const char* kPrefix = "/p/key/";
  if (name.rfind(kPrefix, 0) != 0) return false;
  const size_t pubStart = 7;
  if (name.size() < pubStart + 64 + 2) return false;
  if (name[pubStart + 64] != '/') return false;
  std::string pub = name.substr(pubStart, 64);
  for (char c : pub) {
    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
  }
  std::string label = name.substr(pubStart + 65);
  if (label.empty() || label.size() > 32) return false;
  auto isAlnum = [](char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z');
  };
  if (!isAlnum(label.front()) || !isAlnum(label.back())) return false;
  for (char c : label) {
    if (!isAlnum(c) && c != '_' && c != '-') return false;
  }
  minx::Hash h{};
  if (!hexTo(pub, h.data(), h.size())) return false;
  if (!isNonZero32(h)) return false;
  outPubHex = std::move(pub);
  outPubHash = h;
  outLabel = std::move(label);
  return true;
}

ServiceMeta sidecarToServiceMeta(const Sidecar& s) {
  ServiceMeta m;
  m.path = s.name;
  m.codePath = (s.type == kFileTypeService) ? s.service_code_path : s.name;
  m.codeSha256 = s.service_code_sha256;
  m.ownerPubkey = s.owner_pubkey;
  m.programPubkey = s.program_pubkey;
  m.createdUs = s.created_us;
  m.modifiedUs = s.modified_us;
  m.wakePolicy = s.service_wake_policy;
  m.idleSleepS = s.service_idle_sleep_s;
  m.tier = s.service_tier;
  m.memMax = s.service_mem_max;
  m.isService = (s.type == kFileTypeService);
  m.hasCodePin = isNonZero32(s.service_code_sha256);
  m.allowForeignUnpinned = s.service_allow_foreign_unpinned;
  m.codeAuthor = s.service_code_author;
  m.started = s.service_started;
  return m;
}

void unindexFile(FileHandler* fh, const std::string& name) {
  if (!fh || name.empty()) return;
  std::lock_guard<std::mutex> lk(fh->serviceIndexMutex_);
  auto pit = fh->pathToProgramPubkeyHex_.find(name);
  if (pit != fh->pathToProgramPubkeyHex_.end()) {
    auto it = fh->programPubkeyIndex_.find(pit->second);
    if (it != fh->programPubkeyIndex_.end() && it->second == name)
      fh->programPubkeyIndex_.erase(it);
    fh->pathToProgramPubkeyHex_.erase(pit);
  }
  auto oit = fh->pathToOwnerHex_.find(name);
  if (oit != fh->pathToOwnerHex_.end()) {
    auto sit = fh->servicesByOwner_.find(oit->second);
    if (sit != fh->servicesByOwner_.end()) {
      sit->second.erase(name);
      if (sit->second.empty()) fh->servicesByOwner_.erase(sit);
    }
    fh->pathToOwnerHex_.erase(oit);
  }
}

void indexSidecar(FileHandler* fh, const Sidecar& sc) {
  if (!fh || sc.name.empty()) return;
  if (sc.quarantined || isMailZone(sc.name)) {
    unindexFile(fh, sc.name);
    return;
  }
  std::lock_guard<std::mutex> lk(fh->serviceIndexMutex_);
  if (hasProgramAccount(sc.type) && isNonZero32(sc.program_pubkey)) {
    std::string progHex = hexOf(sc.program_pubkey.data(), 32);
    fh->programPubkeyIndex_[progHex] = sc.name;
    fh->pathToProgramPubkeyHex_[sc.name] = progHex;
  }
  if (sc.type == kFileTypeService) {
    std::string ownerHex = hexOf(sc.owner_pubkey.data(), 32);
    fh->servicesByOwner_[ownerHex][sc.name] = sidecarToServiceMeta(sc);
    fh->pathToOwnerHex_[sc.name] = ownerHex;
  }
}

bool writeSidecar(const std::filesystem::path& path, const Sidecar& s) {
  // Serialize through tomlplusplus (symmetric with readSidecar). A name can have
  // quotes and line breaks: validateCesFileName only filters '/' and NUL.
  toml::table tbl;
  tbl.insert_or_assign("version", static_cast<int64_t>(s.version));
  tbl.insert_or_assign("name", s.name);
  tbl.insert_or_assign("owner_pubkey",
                       hexOf(s.owner_pubkey.data(), s.owner_pubkey.size()));
  tbl.insert_or_assign("program_pubkey",
                       hexOf(s.program_pubkey.data(), s.program_pubkey.size()));
  tbl.insert_or_assign("program_privkey",
                       hexOf(s.program_privkey.data(), s.program_privkey.size()));
  tbl.insert_or_assign("price_per_kb", static_cast<int64_t>(s.price_per_kb));
  tbl.insert_or_assign("size", static_cast<int64_t>(s.size));
  tbl.insert_or_assign("created_us", static_cast<int64_t>(s.created_us));
  tbl.insert_or_assign("modified_us", static_cast<int64_t>(s.modified_us));
  tbl.insert_or_assign("last_rent_us", static_cast<int64_t>(s.last_rent_us));
  if (s.has_rent_index)
    tbl.insert_or_assign("rent_index", static_cast<int64_t>(s.rent_index));
  tbl.insert_or_assign("program_hash",
                       hexOf(s.program_hash.data(), s.program_hash.size()));
  tbl.insert_or_assign("type", static_cast<int64_t>(s.type));
  if (s.type == kFileTypeService) {
    tbl.insert_or_assign("service_code_path", s.service_code_path);
    if (isNonZero32(s.service_code_sha256)) {
      tbl.insert_or_assign("service_code_sha256",
                           hexOf(s.service_code_sha256.data(),
                                 s.service_code_sha256.size()));
    }
    if (s.service_allow_foreign_unpinned) {
      tbl.insert_or_assign("service_allow_foreign_unpinned", true);
      tbl.insert_or_assign("service_code_author",
                           hexOf(s.service_code_author.data(), s.service_code_author.size()));
    }
    tbl.insert_or_assign("service_wake_policy",
                         static_cast<int64_t>(s.service_wake_policy));
    tbl.insert_or_assign("service_idle_sleep_s",
                         static_cast<int64_t>(s.service_idle_sleep_s));
    tbl.insert_or_assign("service_tier", static_cast<int64_t>(s.service_tier));
    tbl.insert_or_assign("service_mem_max",
                         static_cast<int64_t>(s.service_mem_max));
    if (s.service_started) tbl.insert_or_assign("service_started", true);
  }
  if (s.quarantined) {
    tbl.insert_or_assign("quarantined", true);
    if (!s.quarantine_reason.empty())
      tbl.insert_or_assign("quarantine_reason", s.quarantine_reason);
    if (!s.quarantine_category.empty())
      tbl.insert_or_assign("quarantine_category", s.quarantine_category);
    tbl.insert_or_assign("quarantined_us",
                         static_cast<int64_t>(s.quarantined_us));
  }
  if (s.checked_us > 0)
    tbl.insert_or_assign("checked_us", static_cast<int64_t>(s.checked_us));
  if (s.released) tbl.insert_or_assign("released", true);
  if (s.sealed_cas) {
    tbl.insert_or_assign("sealed_cas", true);
  }
  if (s.head_seq_ms > 0) {
    tbl.insert_or_assign("head_seq_ms", static_cast<int64_t>(s.head_seq_ms));
    tbl.insert_or_assign("head_sha256",
                         hexOf(s.head_sha256.data(), s.head_sha256.size()));
  }

  static std::atomic<uint64_t> tmpSeq{1};
  // Its own short name: a long file name has no place for a second suffix.
  const std::filesystem::path tmp = path.parent_path() /
      (".sidecar.tmp." + std::to_string(tmpSeq.fetch_add(1, std::memory_order_relaxed)));
  bool written = false;
  {
    std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
    if (!f) return false;
    // It has the private key of the program account.
    std::error_code permEc;
    std::filesystem::permissions(tmp, std::filesystem::perms::owner_read |
                                        std::filesystem::perms::owner_write, permEc);
    // One line for each key, with escapes. By default the formatter writes a text with
    // line breaks raw between ''', and a name with ''' in it goes on with its own keys.
    using Fmt = toml::toml_formatter;
    f << Fmt{tbl, Fmt::default_flags & ~(toml::format_flags::allow_literal_strings |
                                         toml::format_flags::allow_multi_line_strings)}
      << '\n';
    f.flush();   // a full disk shows only here
    written = f.good();
  }
  std::error_code ec;
  if (written) {
    writeBeforeRename(tmp);
    std::filesystem::rename(tmp, path, ec);
  }
  if (written && !ec) return true;
  // The old sidecar stays. It has the only copy of the program key.
  std::filesystem::remove(tmp, ec);
  return false;
}

bool readSidecar(const std::filesystem::path& path, Sidecar& s) {
  std::error_code ec;
  if (!std::filesystem::exists(path, ec)) return false;
  toml::table tbl;
  try {
    tbl = toml::parse_file(path.string());
  } catch (...) {
    return false;
  }
  auto getU64 = [&](const char* k, uint64_t& out) -> bool {
    auto v = tbl[k].value<int64_t>();
    if (!v) return false;
    out = static_cast<uint64_t>(*v);
    return true;
  };
  auto getStr = [&](const char* k, std::string& out) -> bool {
    auto v = tbl[k].value<std::string>();
    if (!v) return false;
    out = *v;
    return true;
  };
  uint64_t version = 0;
  if (!getU64("version", version)) return false;
  if (version != kSidecarVersion) return false;
  if (!getStr("name", s.name)) return false;
  std::string ownerHex;
  if (!getStr("owner_pubkey", ownerHex)) return false;
  if (!hexTo(ownerHex, s.owner_pubkey.data(), s.owner_pubkey.size()))
    return false;
  std::string progPubkeyHex;
  if (!getStr("program_pubkey", progPubkeyHex)) return false;
  if (!hexTo(progPubkeyHex, s.program_pubkey.data(),
             s.program_pubkey.size()))
    return false;
  std::string progPrivkeyHex;
  if (!getStr("program_privkey", progPrivkeyHex)) return false;
  if (!hexTo(progPrivkeyHex, s.program_privkey.data(),
             s.program_privkey.size()))
    return false;
  if (!getU64("price_per_kb", s.price_per_kb)) return false;
  if (!getU64("size", s.size)) return false;
  if (!getU64("created_us", s.created_us)) return false;
  if (!getU64("modified_us", s.modified_us)) return false;
  if (!getU64("last_rent_us", s.last_rent_us)) return false;
  s.has_rent_index = getU64("rent_index", s.rent_index);
  // program_hash is optional. Missing or unparseable is all-zero.
  std::string hashHex;
  if (getStr("program_hash", hashHex)) {
    if (!hexTo(hashHex, s.program_hash.data(), s.program_hash.size()))
      s.program_hash.fill(0);
  } else {
    s.program_hash.fill(0);
  }
  // type is optional (sidecars predating it load as flat).
  uint64_t typeVal = kFileTypeFlat;
  getU64("type", typeVal);
  s.type = static_cast<uint8_t>(typeVal);
  if (s.type == kFileTypeService) {
    getStr("service_code_path", s.service_code_path);
    std::string codeShaHex;
    if (getStr("service_code_sha256", codeShaHex) && !codeShaHex.empty()) {
      if (!hexTo(codeShaHex, s.service_code_sha256.data(),
                 s.service_code_sha256.size())) {
        // Refuse to silently drop a malformed code pin (security fail-closed).
        return false;
      }
    } else {
      s.service_code_sha256.fill(0);
    }
    s.service_allow_foreign_unpinned =
        tbl["service_allow_foreign_unpinned"].value_or<bool>(false);
    std::string authorHex;
    if (getStr("service_code_author", authorHex) &&
        !hexTo(authorHex, s.service_code_author.data(), s.service_code_author.size()))
      return false;
    uint64_t wp = 0, idleS = kDefaultServiceIdleSleepS, tier = 0, memMax = 0;
    if (getU64("service_wake_policy", wp))
      s.service_wake_policy = static_cast<uint8_t>(wp);
    if (getU64("service_idle_sleep_s", idleS))
      s.service_idle_sleep_s = static_cast<uint32_t>(idleS);
    if (getU64("service_tier", tier))
      s.service_tier = static_cast<uint8_t>(tier);
    if (getU64("service_mem_max", memMax))
      s.service_mem_max = memMax;
    s.service_started = tbl["service_started"].value_or<bool>(false);
  }
  s.quarantined = tbl["quarantined"].value_or<bool>(false);
  if (s.quarantined) {
    getStr("quarantine_reason", s.quarantine_reason);
    getStr("quarantine_category", s.quarantine_category);
    getU64("quarantined_us", s.quarantined_us);
  }
  s.checked_us = 0;
  getU64("checked_us", s.checked_us);
  s.released = tbl["released"].value_or<bool>(false);
  s.sealed_cas = tbl["sealed_cas"].value_or<bool>(false);
  s.head_seq_ms = 0;
  s.head_sha256.fill(0);
  if (getU64("head_seq_ms", s.head_seq_ms) && s.head_seq_ms > 0) {
    std::string hsha;
    if (!getStr("head_sha256", hsha) ||
        !hexTo(hsha, s.head_sha256.data(), s.head_sha256.size())) {
      return false;
    }
  }
  s.version = kSidecarVersion;
  return true;
}

// True when a parent of `name` is the directory of a kv store or a service. Such a
// directory has a sidecar next to it, and all files in it belong to logkv: it
// takes the snapshot with the highest number for the store. In /s/ the operator
// can put a directory where a flat file was, and its old sidecar stays.
bool insideKvStore(const std::string& dir, const std::string& name) {
  std::error_code ec;
  for (size_t at = name.find('/', 1); at != std::string::npos;
       at = name.find('/', at + 1)) {
    const auto sPath = resolveSidecarPath(dir, name.substr(0, at));
    Sidecar sc{};
    if (std::filesystem::exists(sPath, ec) &&
        (!readSidecar(sPath, sc) || isKvBacked(sc.type)))
      return true;
  }
  return false;
}

// ---------------------------------------------------------------------------
// Global store metadata (.store.toml)
// ---------------------------------------------------------------------------

struct StoreMeta {
  uint64_t total_files = 0;
  uint64_t total_bytes = 0;
  // Microseconds-since-epoch of the start of the last GC pass. Used to
  // debounce JIT GC on CREATE so a flood of over-cap requests can't
  // force a full-store scan on every failed CREATE.
  uint64_t last_gc_us = 0;
  // The rent index (util/rent_index.h) when the totals were written. On a
  // restart the index goes on from here, at the multiplier of these totals,
  // for the time the server was down. has_rent_index false: none saved.
  bool has_rent_index = false;
  RentIndex::State rent_index;
  RentIndex::State kv_sweep;   // the index at the last kv sweep
  int64_t rent_fee = -1;       // FileHandler::rentFee_
  // The kStoreBaseBytes that the totals and the rent marks of the flat files have.
  // 0: from before a flat file had a base.
  uint64_t base_bytes = 0;
};

// Debounce window for JIT GC on CREATE. If the last GC pass started
// less than this long ago, a CREATE that can't fit in the cap fails
// with STORE_FULL without rescanning - the just-completed GC already
// reflects the best we can do.
//
// This is also the upfront-rent window: every op that grows a file's
// size (CREATE, APPEND, RESIZE-grow) requires the file_balance to
// be able to cover 15 minutes of rent on the new bytes. Reasoning:
// a griefer can pin bytes in the cap for at most one GC cycle. Making
// them prepay that cycle's rent forces the grief to be economically
// painful - for the size of cap they're locking, at the rent rate
// for the window.
constexpr uint64_t kGcDebounceUs = 15ull * 60 * 1'000'000; // 15 min

bool readStoreMeta(const std::filesystem::path& path, StoreMeta& m) {
  std::error_code ec;
  if (!std::filesystem::exists(path, ec)) {
    m = StoreMeta{};
    return true;
  }
  toml::table tbl;
  try {
    tbl = toml::parse_file(path.string());
  } catch (...) {
    return false;
  }
  m.total_files = static_cast<uint64_t>(
    tbl["total_files"].value_or<int64_t>(0));
  m.total_bytes = static_cast<uint64_t>(
    tbl["total_bytes"].value_or<int64_t>(0));
  m.last_gc_us = static_cast<uint64_t>(
    tbl["last_gc_us"].value_or<int64_t>(0));
  auto idx = tbl["rent_index"].value<int64_t>();
  auto idxUs = tbl["rent_index_us"].value<int64_t>();
  auto idxBp = tbl["rent_index_bp"].value<int64_t>();
  m.has_rent_index = idx && idxUs && idxBp && *idx >= 0 && *idxUs >= 0 &&
                     *idxBp >= 1 && *idxBp <= 10000;
  if (m.has_rent_index)
    m.rent_index = RentIndex::State{static_cast<uint64_t>(*idx),
                                    static_cast<uint64_t>(*idxUs),
                                    static_cast<uint16_t>(*idxBp)};
  // With none saved, the next kv sweep counts from the index above.
  auto kvIdx = tbl["kv_sweep_index"].value<int64_t>();
  auto kvUs = tbl["kv_sweep_us"].value<int64_t>();
  m.kv_sweep = m.rent_index;
  if (kvIdx && kvUs && *kvIdx >= 0 && *kvUs >= 0) {
    m.kv_sweep.index = static_cast<uint64_t>(*kvIdx);
    m.kv_sweep.atUs = static_cast<uint64_t>(*kvUs);
  }
  m.rent_fee = tbl["rent_fee"].value_or<int64_t>(-1);
  m.base_bytes = static_cast<uint64_t>(tbl["base_bytes"].value_or<int64_t>(0));
  return true;
}

// The one writer of the store totals. It also sets the handler's rent gauge
// (FileHandler::rentBp), so the price follows the store with no file read,
// and saves the rent index with the totals.
bool writeStoreMeta(FileHandler* fh, const std::filesystem::path& path,
                    const StoreMeta& m) {
  std::ostringstream oss;
  oss << "version = 1\n";
  oss << "total_files = " << m.total_files << "\n";
  oss << "total_bytes = " << m.total_bytes << "\n";
  oss << "last_gc_us = " << m.last_gc_us << "\n";
  oss << "base_bytes = " << kStoreBaseBytes << "\n";
  if (fh) {
    fh->noteStoreBytes(m.total_bytes);
    const RentIndex::State ri = fh->rentIndexState();
    oss << "rent_index = " << ri.index << "\n";
    oss << "rent_index_us = " << ri.atUs << "\n";
    oss << "rent_index_bp = " << ri.bp << "\n";
    const RentIndex::State kv = fh->kvSweepState();
    oss << "kv_sweep_index = " << kv.index << "\n";
    oss << "kv_sweep_us = " << kv.atUs << "\n";
    if (fh->rentFee_ >= 0) oss << "rent_fee = " << fh->rentFee_ << "\n";
  }
  std::filesystem::path tmp = path;
  tmp += ".tmp";
  {
    std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
    if (!f) return false;
    const std::string body = oss.str();
    f.write(body.data(), body.size());
    f.flush();
    if (!f.good()) return false;
  }
  writeBeforeRename(tmp);
  std::error_code ec;
  std::filesystem::rename(tmp, path, ec);
  return !ec;
}

// Updates the store meta by (delta_files, delta_bytes). Caller must
// hold the store-meta mutex. Creates .store.toml if missing.
void adjustStoreMeta(FileHandler* fh, const std::string& dir, int64_t df,
                     int64_t db) {
  auto p = storeMetaPath(dir);
  StoreMeta m;
  readStoreMeta(p, m); // tolerant of missing file
  if (df >= 0) m.total_files += static_cast<uint64_t>(df);
  else m.total_files -= std::min(m.total_files, uint64_t(-df));
  if (db >= 0) m.total_bytes += static_cast<uint64_t>(db);
  else m.total_bytes -= std::min(m.total_bytes, uint64_t(-db));
  writeStoreMeta(fh, p, m);
}

// ---------------------------------------------------------------------------
// Rent math + per-op rent collection
// ---------------------------------------------------------------------------

// Owed rent in credits for `elapsed_us` microseconds, floored.
// Uses __uint128_t for safety - realistic inputs don't come close to
// overflow, but a malicious tamper of last_rent_us or extreme values
// can; we clamp to UINT64_MAX in that case (effectively "dead file").
// `bp` scales the base rent (FileHandler::rentBp). Applied before the one
// division, so a small base rent keeps its precision at low bp.
uint64_t computeOwedRent(uint64_t size, int64_t feeRent,
                         uint64_t lastRentUs, uint64_t nowUs,
                         uint16_t bp = 10000) {
  if (nowUs <= lastRentUs) return 0;
  if (feeRent <= 0 || size == 0 || bp == 0) return 0;
  __uint128_t owed = static_cast<__uint128_t>(size)
                   * static_cast<__uint128_t>(static_cast<uint64_t>(feeRent))
                   * static_cast<__uint128_t>(nowUs - lastRentUs)
                   * static_cast<__uint128_t>(bp);
  owed /= static_cast<__uint128_t>(kUsecsPerDay) * 10000u;
  if (owed > std::numeric_limits<uint64_t>::max())
    return std::numeric_limits<uint64_t>::max();
  return static_cast<uint64_t>(owed);
}

// Bytes that a file takes of the store cap. The size of a kv-backed store has its
// base in it already.
inline uint64_t storeBytesOf(const Sidecar& s) {
  return isKvBacked(s.type) ? s.size : s.size + kStoreBaseBytes;
}

// Bytes that pay whole-file rent from the program account. The cells of a
// service and of a kv file pay their own rent (sweepKvRent).
inline uint64_t wholeFileRentBytes(const Sidecar& s) {
  if (s.type == kFileTypeService) return kStoreBaseBytes;
  if (s.type == kFileTypeKv)      return 0;
  return storeBytesOf(s);
}

// The rent a file owes from its last charge to now: the rent index span
// since its last charge (FileHandler::rentIndex), and at most the base price
// for the time, because the index starts again when the store meta is lost.
// A sidecar from before the index pays the base price. GC and the rent charge
// both use this, so they agree on which files are broke.
uint64_t owedRentOf(const Sidecar& sc, int64_t feeRent, uint64_t nowUs,
                    uint64_t indexNow) {
  const uint64_t bytes = wholeFileRentBytes(sc);
  if (sc.has_rent_index && indexNow >= sc.rent_index) {
    // The clock and the index are read one after the other, so add 1 ms.
    const uint64_t ms =
        (nowUs > sc.last_rent_us ? (nowUs - sc.last_rent_us) / 1000 : 0) + 1;
    return rentForIndexSpan(bytes, feeRent,
                            std::min(indexNow - sc.rent_index, ms * 10000));
  }
  return computeOwedRent(bytes, feeRent, sc.last_rent_us, nowUs);
}

// Mark a rent charge at (nowUs, indexNow) in the sidecar.
void markRentCharged(Sidecar& sc, uint64_t nowUs, uint64_t indexNow) {
  sc.last_rent_us = nowUs;
  sc.rent_index = indexNow;
  sc.has_rent_index = true;
}

// The bytes of a file that pay rent grow from `from` to `to` at (nowUs, indexNow).
// Its mark moves up, so the rent that is not charged yet stays the same and the new
// bytes pay from now on.
void growRentBytes(Sidecar& sc, uint64_t from, uint64_t to, uint64_t nowUs,
                   uint64_t indexNow) {
  auto moved = [&](uint64_t mark, uint64_t now) -> uint64_t {
    if (mark >= now) return mark;
    return now - static_cast<uint64_t>(
                     static_cast<__uint128_t>(now - mark) * from / to);
  };
  sc.last_rent_us = moved(sc.last_rent_us, nowUs);
  if (sc.has_rent_index) sc.rent_index = moved(sc.rent_index, indexNow);
}

// Set the size of a flat file at (nowUs, indexNow).
void setFlatSize(Sidecar& sc, uint64_t newSize, uint64_t nowUs,
                 uint64_t indexNow) {
  const uint64_t from = wholeFileRentBytes(sc);
  sc.size = newSize;
  const uint64_t to = wholeFileRentBytes(sc);
  if (to > from) growRentBytes(sc, from, to, nowUs, indexNow);
}

// Credits that a call in flight holds for the file's program account
// (util/account_holds.h). They come back when the call ends.
uint64_t heldFor(CesServer* server, const Sidecar& sc) {
  if (!server) return 0;
  minx::Hash pk{};
  std::memcpy(pk.data(), sc.program_pubkey.data(), 32);
  return server->accountHolds().of(pk);
}

// Roll rent forward on a file up to now. Mutates `sc` in place.
//
// - If the file can cover the owed rent: deducts it, advances
//   `last_rent_us` in the sidecar on disk, returns true.
// - If the owed rent exceeds balance: deletes content + sidecar on
//   disk, bumps store meta (-1 file, -size bytes), returns false.
//   Caller should treat this as CES_ERROR_FILE_NOT_FOUND for the
//   in-flight op.
// - If owed is zero (same microsecond, free-tier, etc.): no-op,
//   returns true.
// True iff sc.program_pubkey is non-zero (the file has a program account).
bool sidecarHasProgramAccount(const Sidecar& sc) {
  for (auto b : sc.program_pubkey)
    if (b != 0) return true;
  return false;
}

// Read the file's program-account balance synchronously (sync hop
// to logicStrand_). Returns 0 if the account doesn't exist (e.g.,
// rent-collected by daily maintenance) or the sidecar has no
// program_pubkey (defensive - shouldn't happen post-v5).
uint64_t readProgramAccountBalance(CesServer* server, const Sidecar& sc) {
  if (!sidecarHasProgramAccount(sc)) return 0;
  minx::Hash pubkey{};
  std::memcpy(pubkey.data(), sc.program_pubkey.data(), 32);
  int64_t bal = server->_l2ProgramAccountBalanceSync(pubkey);
  return bal < 0 ? 0 : static_cast<uint64_t>(bal);
}

// Atomically debit `amount` from the file's program account.
// Returns (true, newBalance) on success or (false, currentBalance)
// on insufficient funds / missing account. Caller decides what
// "insufficient" means policy-wise.
struct ProgAcctDebitResult { bool ok; uint64_t newBalance; };
ProgAcctDebitResult
debitProgramAccount(CesServer* server, const Sidecar& sc, uint64_t amount) {
  if (!sidecarHasProgramAccount(sc)) return {false, 0};
  minx::Hash pubkey{};
  std::memcpy(pubkey.data(), sc.program_pubkey.data(), 32);
  auto r = server->_l2DebitProgramAccountSync(
    pubkey, static_cast<int64_t>(amount));
  return {r.ok,
          static_cast<uint64_t>(r.newBalance < 0 ? 0 : r.newBalance)};
}

// True when the file's program account has `need`, with the credits that a call in
// flight holds for it. One ledger transaction reads both, because a call can end,
// with its refund, right after an earlier look at the balance.
bool coveredWithHold(CesServer* server, const Sidecar& sc, uint64_t need) {
  if (!server || !sidecarHasProgramAccount(sc)) return false;
  minx::Hash prog{};
  std::memcpy(prog.data(), sc.program_pubkey.data(), 32);
  bool covered = false;
  server->_l2Transact([&](ces::LedgerTxn& t) {
    const int64_t bal = t.balance(prog);
    covered = static_cast<__uint128_t>(bal > 0 ? bal : 0) +
                server->accountHolds().of(prog) >= need;
  });
  return covered;
}

// Credit `amount` into the file's program account. Creates the
// account from thin air if missing (server-mediated mint).
void creditProgramAccount(CesServer* server, const Sidecar& sc, uint64_t amount) {
  if (!sidecarHasProgramAccount(sc)) return;
  minx::Hash pubkey{};
  std::memcpy(pubkey.data(), sc.program_pubkey.data(), 32);
  server->_l2CreditProgramAccountSync(pubkey, static_cast<int64_t>(amount));
}

enum class ServiceDebit { Paid, Deferred, Short };

// Debit `amount` from the wallet of a service in one ledger transaction, and
// leave `reserve` there. A debit that cannot leave it takes nothing, or the
// credits above the reserve with `collectPartial`. The transaction reads the
// holds with the balance. A call lists its hold with the burn and removes it
// after the refund, so the sum is never too low.
ServiceDebit debitServiceWallet(CesServer* server, const Sidecar& sc,
                                uint64_t amount, uint64_t reserve,
                                bool collectPartial) {
  if (!sidecarHasProgramAccount(sc)) return ServiceDebit::Short;
  minx::Hash prog{};
  std::memcpy(prog.data(), sc.program_pubkey.data(), 32);
  const __uint128_t need = static_cast<__uint128_t>(amount) + reserve;
  ServiceDebit out = ServiceDebit::Short;
  server->_l2Transact([&](ces::LedgerTxn& t) {
    const int64_t raw = t.balance(prog);
    const uint64_t bal = raw > 0 ? static_cast<uint64_t>(raw) : 0;
    if (bal >= need) {
      if (t.debitAccount(prog, amount)) out = ServiceDebit::Paid;
      return;
    }
    if (static_cast<__uint128_t>(bal) + server->accountHolds().of(prog) >= need) {
      out = ServiceDebit::Deferred;
      return;
    }
    if (collectPartial && bal > reserve) t.debitAccount(prog, bal - reserve);
  });
  return out;
}

// Top up a /s/ program account to the server's per-extension local budget (credit
// only the deficit, never burn). Shared by the boot/lazy reconcile and the daily
// sweep. cap 0 = off. Returns true if it credited.
static bool topUpProgramAccountToCap(CesServer* server, const Sidecar& sc) {
  if (!server || !sidecarHasProgramAccount(sc)) return false;
  uint64_t cap = server->extLocalBudget();
  if (cap == 0) return false;
  uint64_t bal = readProgramAccountBalance(server, sc);
  if (bal < cap) { creditProgramAccount(server, sc, cap - bal); return true; }
  return false;
}

// True when the sidecar of a flat /s/ file does not describe its content, because
// another version was copied over it. The content has another size, or it was
// written after the sidecar. `writtenUs` gets the write time.
bool serverZoneContentIsNew(const std::filesystem::path& cPath,
                            const Sidecar& sc, uint64_t& writtenUs) {
  writtenUs = 0;
  struct stat st{};
  if (::stat(cPath.c_str(), &st) != 0) return false;
  writtenUs = static_cast<uint64_t>(st.st_mtim.tv_sec) * 1'000'000ull +
              static_cast<uint64_t>(st.st_mtim.tv_nsec) / 1000ull;
  return static_cast<uint64_t>(st.st_size) != sc.size ||
         writtenUs > sc.modified_us;
}

// Reconcile one /s/ file: ensure it has a valid server-owned sidecar (minting a
// fresh program keypair on first sight, preserving an existing one across
// reboots, rewriting a stale one) and top up its program account. Pure disk
// plus a sync hop to logicStrand_ for the credit, so it MUST run off
// logicStrand_ (the file/rpc strand or boot). Returns the resulting sidecar in
// `out`; false if the content file is unreadable. Shared by the boot scan
// (reconcileServerZone) and the on-access lazy path (loadSidecar).
bool reconcileOneServerZoneFile(CesServer* server, const std::string& dir,
                                const std::string& name, Sidecar& out) {
  namespace fs = std::filesystem;
  auto cPath = resolveContentPath(dir, name);
  std::error_code sec;
  uint64_t size = static_cast<uint64_t>(fs::file_size(cPath, sec));
  if (sec) return false;

  std::array<uint8_t, 32> serverPk{};
  std::memcpy(serverPk.data(),
              server->_serverKeyPair().getPublicKeyAsHash().data(), 32);

  auto sPath = resolveSidecarPath(dir, name);
  Sidecar existing{};
  bool haveExisting = readSidecar(sPath, existing);

  // Preserve an existing non-zero program keypair across reboots so assets
  // already stamped with that identity stay resolvable; generate a fresh one
  // only on first sight.
  std::array<uint8_t, 32> programPubkey{};
  std::array<uint8_t, 32> programPrivkey{};
  bool existingHasPubkey = haveExisting && sidecarHasProgramAccount(existing);
  if (existingHasPubkey) {
    programPubkey = existing.program_pubkey;
    programPrivkey = existing.program_privkey;
  } else {
    ces::KeyPair kp = ces::KeyPair::generate();
    std::memcpy(programPubkey.data(), kp.getPublicKeyAsHash().data(), 32);
    std::memcpy(programPrivkey.data(), kp.getPrivateKey().data(), 32);
  }

  uint64_t writtenUs = 0;
  const bool contentIsNew = serverZoneContentIsNew(cPath, existing, writtenUs);
  bool sidecarOk = haveExisting && !contentIsNew &&
    existing.size == size &&
    existing.owner_pubkey == serverPk &&
    existing.name == name &&
    existingHasPubkey;

  out = existing;
  if (!sidecarOk) {
    Sidecar s{};
    s.version = kSidecarVersion;
    s.name = name;
    s.owner_pubkey = serverPk;
    s.program_pubkey = programPubkey;
    s.program_privkey = programPrivkey;
    s.price_per_kb = 0;
    s.size = size;
    s.created_us = haveExisting && existing.created_us > 0
      ? existing.created_us : getMicrosSinceEpoch();
    // Not before the write time, or a file from the future gets a new sidecar
    // at each access.
    s.modified_us = std::max(getMicrosSinceEpoch(), writtenUs);
    s.last_rent_us = s.modified_us;
    if (!writeSidecar(sPath, s)) {
      LOGWARNING << "/s/ sidecar write failed" << SVAR(name);
      return false;
    }
    LOGDEBUG << "/s/ sidecar generated" << SVAR(name) << VAR(size);
    out = s;
  }

  // Top up the program account to the per-extension local budget (deficit only).
  topUpProgramAccountToCap(server, out);
  indexSidecar(server->fileHandler(), out);
  return true;
}

// Fetch a file's sidecar by name. For the /s/ zone, if the sidecar is missing
// but the content file is present (the operator dropped it on disk without a
// signed CREATE), mint it on the fly via the same reconcile the boot scan runs
// -- so "cp into /s/ and use it" works without a restart. A new version that was
// copied over the old one gets the same. The generated /s/
// catalog and the bundled welcome site are static server content whose sidecars
// are seeded elsewhere; they are never auto-minted a program account. MUST run
// off logicStrand_ (the lazy mint may top up the program account via a sync
// hop). Non-/s/ names: a plain readSidecar, no auto-create.
bool loadSidecar(CesServer* server, const std::string& dir,
                 const std::string& name, Sidecar& sc) {
  auto sPath = resolveSidecarPath(dir, name);
  // The files of a store are its data, and not files of /s/. An older server made
  // sidecars for some of them.
  if (isServerZone(name) && insideKvStore(dir, name)) return false;
  const bool have = readSidecar(sPath, sc);
  if (!server || !isServerZone(name)) return have;
  if (name == kServerIndexName || isBuiltinSitePath(name)) return have;
  uint64_t writtenUs = 0;
  if (have && (sc.type != kFileTypeFlat ||
               !serverZoneContentIsNew(resolveContentPath(dir, name), sc, writtenUs)))
    return true;
  // When the new sidecar cannot be written, the old one is still in `sc`.
  return reconcileOneServerZoneFile(server, dir, name, sc) || have;
}

// Remove a metered file from the disk and the indexes, and notify. The caller
// holds neither the kv mutex nor the store-meta mutex.
void removeMeteredFile(CesServer* server, const std::string& dir,
                       const std::filesystem::path& cPath,
                       const std::filesystem::path& sPath,
                       const Sidecar& sc) {
  FileHandler* fh = server->fileHandler();
  const bool kvBacked = isKvBacked(sc.type);
  if (kvBacked && fh->kv_) {
    std::lock_guard<std::mutex> klk(fh->kv_->mutex);
    fh->kv_->dropKeyLocked(cPath.string());
  }
  std::error_code ec;
  if (kvBacked) std::filesystem::remove_all(cPath, ec);
  else          std::filesystem::remove(cPath, ec);
  std::filesystem::remove(sPath, ec);
  {
    std::lock_guard qlk(fh->quarantineIndexMutex_);
    fh->quarantinedFiles_.erase(sc.name);
  }
  {
    std::filesystem::path p = cPath.parent_path();
    std::filesystem::path base = dir;
    while (p != base) {
      std::error_code rmec;
      if (!std::filesystem::remove(p, rmec)) break;
      p = p.parent_path();
    }
  }
  {
    std::lock_guard lk(fh->storeMetaMutex_);
    adjustStoreMeta(fh, dir, -1, -static_cast<int64_t>(storeBytesOf(sc)));
  }
  unindexFile(fh, sc.name);
  notifyDeletion(server, sc.name);
  notifyFileEvent(server, "delete", sc.name, sc.size,
                  hexOf(sc.owner_pubkey.data(), sc.owner_pubkey.size()));
}

bool payRentOrDelete(CesServer* server,
                     const std::filesystem::path& cPath,
                     const std::filesystem::path& sPath,
                     Sidecar& sc,
                     int64_t feeRent,
                     const std::string& dir) {
  // /s/ files are unmetered. Never accrue rent, never die of
  // exhaustion.
  if (isServerZone(sc.name)) return true;
  // A kv file pays rent per cell only (sweepKvRent).
  if (sc.type == kFileTypeKv) return true;
  uint64_t now = getMicrosSinceEpoch();
  // The elapsed rent follows the multiplier over the elapsed time.
  uint64_t indexNow = server && server->fileHandler()
      ? server->fileHandler()->rentIndex() : RentIndex::fresh(now).index;
  uint64_t owed = owedRentOf(sc, feeRent, now, indexNow);
  if (owed == 0) return true;

  if (!server) return false;
  minx::Hash pubkey{};
  std::memcpy(pubkey.data(), sc.program_pubkey.data(), 32);
  auto r = server->_l2DebitProgramAccountSync(
    pubkey, static_cast<int64_t>(owed));
  if (!r.ok) {
    // A call in flight holds credits of this account that come back when it
    // ends. When they cover the shortfall, the rent waits: it stays owed and
    // the next charge takes it.
    if (coveredWithHold(server, sc, owed)) return true;
    // Exhausted. Delete content + sidecar, update store meta, and notify.
    removeMeteredFile(server, dir, cPath, sPath, sc);
    return false;
  }
  // Rent whose mark is not saved goes back and stays owed. Else each touch
  // takes it again.
  const Sidecar before = sc;
  markRentCharged(sc, now, indexNow);
  if (!writeSidecar(sPath, sc)) {
    sc = before;
    creditProgramAccount(server, sc, owed);
  }
  return true;
}

std::string truncateUtf8Copy(std::string_view s, size_t maxBytes) {
  if (s.size() <= maxBytes) return std::string(s);
  size_t n = maxBytes;
  while (n > 0 && (static_cast<unsigned char>(s[n]) & 0xC0u) == 0x80u) --n;
  return std::string(s.substr(0, n));
}

bool isQuarantineTtlExpired(const Sidecar& sc, uint64_t nowUs,
                            CesServer* server) {
  if (!sc.quarantined || sc.quarantined_us == 0 || !server) return false;
  uint64_t ttlH = std::min<uint64_t>(
      server->_config().agent.quarantineTtlHours, 876'000ULL);
  if (ttlH == 0) return false;
  uint64_t ttlUs = ttlH * 3600ULL * 1'000'000ULL;
  return nowUs >= sc.quarantined_us && (nowUs - sc.quarantined_us) >= ttlUs;
}

void refundProgramAccountToOwner(CesServer* server, const Sidecar& sc) {
  if (!server || !hasProgramAccount(sc.type)) return;
  minx::Hash prog{}, owner{};
  std::memcpy(prog.data(), sc.program_pubkey.data(), 32);
  const bool hasOwner = isNonZero32(sc.owner_pubkey);
  if (hasOwner) std::memcpy(owner.data(), sc.owner_pubkey.data(), 32);
  bool paid = false;
  server->_l2Transact([&](ces::LedgerTxn& t) {
    int64_t bal = t.balance(prog);
    if (bal > 0) {
      t.debitAccount(prog, static_cast<uint64_t>(bal));
      if (hasOwner) t.credit(owner, bal);
      paid = hasOwner;
    }
  });
  if (paid) writeRefundBeforeDelete(server);
}

// /f/<name>/ belongs to the key that holds the name. True when that is another key
// than the owner of the file. While nobody holds the name, its files stay.
bool zoneWentToAnother(CesServer* server, const Sidecar& sc) {
  if (!server || sc.name.compare(0, 3, "/f/") != 0) return false;
  minx::Hash holder{};
  return server->_l2QueryKeyNameByNameSync(
             sc.name.substr(3, sc.name.find('/', 3) - 3), holder) &&
         std::memcmp(holder.data(), sc.owner_pubkey.data(), holder.size()) != 0;
}

// Each verb on a file calls this. False when the file is gone: it could not pay its
// rent, or its zone went to another key, and then its credits went to its owner.
bool chargeRentOrDelete(CesServer* server,
                        const std::filesystem::path& cPath,
                        const std::filesystem::path& sPath,
                        Sidecar& sc,
                        int64_t feeRent,
                        const std::string& dir) {
  if (!payRentOrDelete(server, cPath, sPath, sc, feeRent, dir)) return false;
  if (!zoneWentToAnother(server, sc)) return true;
  refundProgramAccountToOwner(server, sc);
  removeMeteredFile(server, dir, cPath, sPath, sc);
  return false;
}

// ---------------------------------------------------------------------------
// Wire helpers (BE int readers/writers on byte vectors)
// ---------------------------------------------------------------------------

// All BE serialization goes through ces::Buffer (see ces/buffer.h).

// ---------------------------------------------------------------------------
// Common per-request state
// ---------------------------------------------------------------------------

// The signed-request loop lives in the CesPlex framework (cesPlexServe /
// CesPlexRequest, see cesplex/mux.h). ReqCtx aliases the framework
// request so the dispatchers below need no changes; the thin senders
// forward to its respond/error helpers. respond's `extraBody` streams a
// READ payload after the envelope; errorAndClose drops the channel for a
// body-bearing verb rejected before its trailing body was consumed (a
// loop there would desync the stream).

using ReqCtx = ces::CesPlexRequest;

// The CesPlex bus is host-generic (it knows only CesPlexHost). builtin:file
// is a CES core feature, so its host is always the CesServer - recover the
// concrete server for the ledger-facing calls below.
inline CesServer* reqServer(const std::shared_ptr<ReqCtx>& ctx) {
  return static_cast<CesServer*>(ctx->host);
}

inline void sendResponseAndLoop(std::shared_ptr<ReqCtx> ctx, uint8_t status,
                                ces::Bytes preamble,
                                ces::Bytes extraBody = {}) {
  ctx->respond(status, std::move(preamble), std::move(extraBody));
}
inline void sendErrorAndLoop(std::shared_ptr<ReqCtx> ctx, uint8_t status) {
  ctx->error(status);
}
inline void sendErrorAndClose(std::shared_ptr<ReqCtx> ctx, uint8_t status) {
  ctx->errorAndClose(status);
}

// Per-verb dispatch after signed envelope is verified and debited.
// Declared here; defined below verb-by-verb.
void dispatchCreate (std::shared_ptr<ReqCtx> ctx, ces::Bytes pre);
void dispatchStat   (std::shared_ptr<ReqCtx> ctx, ces::Bytes pre);
void dispatchAppend (std::shared_ptr<ReqCtx> ctx, ces::Bytes pre);
void dispatchResize (std::shared_ptr<ReqCtx> ctx, ces::Bytes pre);
void dispatchSeal   (std::shared_ptr<ReqCtx> ctx, ces::Bytes pre);
void dispatchHeadPut(std::shared_ptr<ReqCtx> ctx, ces::Bytes pre);

// Cap-and-GC helper. Returns CES_OK if `addBytes` fits under `cap`
// (possibly after the first turn of a debounced GC), CES_ERROR_STORE_FULL
// otherwise. In a store with many files the GC goes on after the answer, so a
// later request can fit.
// Caller must hold the store-meta mutex. Does not bump total_bytes -
// caller commits after the op's disk work succeeds.
uint8_t checkCapAndMaybeGc(CesServer* server,
                           const std::string& dir,
                           uint64_t cap,
                           uint64_t addBytes);
void dispatchWrite  (std::shared_ptr<ReqCtx> ctx, ces::Bytes pre);
void dispatchRead   (std::shared_ptr<ReqCtx> ctx, ces::Bytes pre);
void dispatchDeposit(std::shared_ptr<ReqCtx> ctx, ces::Bytes pre);
void dispatchKvDeposit(std::shared_ptr<ReqCtx> ctx, ces::Bytes pre);
void dispatchWithdraw(std::shared_ptr<ReqCtx> ctx, ces::Bytes pre);
void dispatchSetPrice(std::shared_ptr<ReqCtx> ctx, ces::Bytes pre);
void dispatchDelete (std::shared_ptr<ReqCtx> ctx, ces::Bytes pre);

// ---------------------------------------------------------------------------
// Dispatch: CREATE
//   preamble (after reqNonce):
//     u64 size, u64 price_per_kb, u64 initial_deposit,
//     u16 ct_len, ct, u16 name_len, name
// ---------------------------------------------------------------------------

// Extract zone ('h', 'f', or 'p') and the second-component offset +
// length from a name that has already passed validateCesFileName.
// Pre: name starts with /<zone>/<second>/... with zone exactly 1
// char. Returns zone char, and span of the second component.
void extractZoneAndNamespace(const std::string& name,
                             char& zone,
                             std::string& secondComponent) {
  zone = name[1];
  size_t start = 3;                // past "/x/"
  size_t end = name.find('/', start);
  if (end == std::string::npos) end = name.size();
  secondComponent = name.substr(start, end - start);
}

// Hex-decode 64 lowercase hex chars into a 32-byte Hash. Pre:
// already validated as 64 lowercase-hex (via validateCesFileName).
// True when `name` is "/m/<64-hex of owner>/...": the owner's own private
// zone. (validateCesFileName checks the form first.)
bool ownMailPath(const std::string& name, const minx::Hash& owner);

void hexDecodePubkey32(const std::string& hex64, minx::Hash& out) {
  auto nib = [](char c) -> uint8_t {
    if (c >= '0' && c <= '9') return c - '0';
    return c - 'a' + 10;
  };
  for (size_t i = 0; i < 32; ++i) {
    out[i] = static_cast<uint8_t>(
      (nib(hex64[i * 2]) << 4) | nib(hex64[i * 2 + 1]));
  }
}

bool ownMailPath(const std::string& name, const minx::Hash& owner) {
  if (name.size() < 3 + 64 || name.compare(0, 3, "/m/") != 0) return false;
  minx::Hash pk;
  hexDecodePubkey32(name.substr(3, 64), pk);
  return pk == owner;
}

// Perform the zone-ownership check for a CREATE. For /h/ and /p/
// this returns synchronously via `onDone`. For /f/ it hops to the
// ledger strand to check who holds the name and calls `onDone` from
// cbExecutor.
void checkZoneOwnership(
    CesServer* server,
    const std::string& name,
    const std::array<uint8_t, 32>& signerKey,
    boost::asio::any_io_executor cbExecutor,
    std::function<void(uint8_t rc)> onDone) {
  char zone;
  std::string second;
  extractZoneAndNamespace(name, zone, second);
  if (zone == 'p') {
    onDone(CES_OK);
    return;
  }
  if (zone == 's') {
    // Server-deployed zone: only the server's own public key may
    // create (or otherwise mutate) files here. The operator signs
    // with their server private key - same one in server.toml.
    const auto& srvPk = server->_serverKeyPair().getPublicKeyAsHash();
    if (std::memcmp(srvPk.data(), signerKey.data(), 32) != 0) {
      onDone(CES_ERROR_NOT_OWNER);
    } else {
      onDone(CES_OK);
    }
    return;
  }
  if (zone == 'h' || zone == 'm') {
    // /h/ home dir and /m/ private mail zone: both account-keyed, owner is the
    // 64-hex pubkey in the path. (Wire READ/STAT on /m/ is denied separately;
    // only builtin:mail reads it in-process.)
    minx::Hash pathPk;
    hexDecodePubkey32(second, pathPk);
    if (std::memcmp(pathPk.data(), signerKey.data(), 32) != 0) {
      onDone(CES_ERROR_NOT_OWNER);
    } else {
      onDone(CES_OK);
    }
    return;
  }
  // zone == 'f': async ownership check. /f/<name>/ is owned SOLELY by the
  // key_name holder (crypto-owned, unsquattable); there is no asset gate.
  ces::PublicKey signer(signerKey);
  server->_l2CheckFZoneOwner(
    second, signer,
    [onDone](bool isOwner) {
      onDone(isOwner ? CES_OK : CES_ERROR_NOT_OWNER);
    },
    cbExecutor);
}

// ---------------------------------------------------------------------------
// /s/ auto-index - the one zone where enumeration is safe.
//
// /s/ is the only WRITE-operator-only zone (server key alone can create/write
// there), so listing it can only ever reveal operator-curated, public content -
// no untrusted uploads, no abuse surface. No other zone has a list. So we keep
// a generated /s/index.html catalog in sync: regenerated on every /s/ file-set
// change, and at boot if it is missing.
//
// Pure disk I/O on the file/rpc strand: it never touches logicStrand_ (no fee,
// no program account), and it writes the index DIRECTLY here - not through the
// CREATE verb - so it can never re-trigger itself (no churn loop). /s/ changes
// only when the operator acts, so unconditional regen is fine forever.
void regenerateServerIndex(CesServer* server, const std::string& dir) {
  if (!server) return;
  namespace fs = std::filesystem;
  std::error_code ec;
  fs::path sRoot = fs::path(dir) / "s";
  if (!fs::exists(sRoot, ec)) return;

  const std::string suffix = kSidecarSuffix;
  std::vector<std::string> names;   // CES names, e.g. "/s/dice.lua"
  for (auto it = fs::recursive_directory_iterator(
           sRoot, fs::directory_options::skip_permission_denied, ec);
       !ec && it != fs::recursive_directory_iterator(); it.increment(ec)) {
    if (!it->is_regular_file()) continue;
    std::string fn = it->path().filename().string();
    if (fn.size() >= suffix.size() &&
        fn.compare(fn.size() - suffix.size(), suffix.size(), suffix) == 0)
      continue;                                   // skip sidecars
    fs::path rel = fs::relative(it->path(), fs::path(dir), ec);
    if (ec) { ec.clear(); continue; }
    std::string nm = "/" + rel.generic_string();
    if (nm == kServerIndexName) continue;         // never list the index itself
    if (insideKvStore(dir, nm)) continue;         // the data of a store
    names.push_back(std::move(nm));
  }
  std::sort(names.begin(), names.end());

  std::string html =
    "<!doctype html><html lang=en><meta charset=utf-8>"
    "<meta name=viewport content=\"width=device-width,initial-scale=1\">"
    "<title>/s/ \xe2\x80\x94 server catalog</title>"
    "<style>body{font:16px/1.6 system-ui,sans-serif;max-width:48rem;"
    "margin:2.5rem auto;padding:0 1rem;color:#1c1c1e}h1{font-size:1.4rem}"
    "ul{list-style:none;padding:0}li{padding:.3em 0;border-bottom:1px solid #eee}"
    "a{color:#0a7d33;text-decoration:none}a:hover{text-decoration:underline}"
    "footer{margin-top:1.5rem;color:#999;font-size:.85rem}</style>"
    "<h1>/s/ \xe2\x80\x94 server catalog</h1><ul>";
  for (const auto& nm : names)
    html += "<li><a href=\"" + nm + "\">" + nm + "</a></li>";
  html += "</ul><footer>auto-generated index of the operator-curated /s/ zone ("
          + std::to_string(names.size()) + " files)</footer></html>\n";

  // Write content atomically (temp + rename) so a concurrent READ never sees a
  // partial index.
  fs::path cPath = resolveContentPath(dir, kServerIndexName);
  fs::create_directories(cPath.parent_path(), ec);
  fs::path tmp = cPath; tmp += ".tmp";
  {
    std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
    if (!f) { LOGWARNING << "/s/ index: open failed"; return; }
    f.write(html.data(), static_cast<std::streamsize>(html.size()));
    f.flush();
    if (!f.good()) { LOGWARNING << "/s/ index: write failed"; return; }
  }
  fs::rename(tmp, cPath, ec);
  if (ec) {
    LOGWARNING << "/s/ index: rename failed";
    std::filesystem::remove(tmp, ec);
    return;
  }

  // Minimal sidecar so READ serves it (owner = server; no program account - a
  // generated static file, not a program). reconcileServerZone skips this name,
  // so the zero program account is never "fixed up". Pure disk, no logicStrand_.
  Sidecar s{};
  s.version = kSidecarVersion;
  s.name = kServerIndexName;
  std::memcpy(s.owner_pubkey.data(),
              server->_serverKeyPair().getPublicKeyAsHash().data(), 32);
  s.price_per_kb = 0;
  s.size = html.size();
  s.created_us = getMicrosSinceEpoch();
  s.modified_us = s.created_us;
  s.last_rent_us = s.created_us;
  writeSidecar(resolveSidecarPath(dir, kServerIndexName), s);
  LOGDEBUG << "/s/ index regenerated" << VAR(names.size());
}

// Hook fired at the success of a /s/ file-set change (CREATE / DELETE). Guarded
// to the /s/ zone and self-bypassing (the index write above never goes through
// the verbs, so this can't recurse). Runs on the file/rpc strand.
void noteServerZoneMutation(CesServer* server, const std::string& name) {
  if (!isServerZone(name)) return;
  if (name == kServerIndexName) return;          // recursion guard (belt + braces)
  if (!server) return;
  regenerateServerIndex(server, server->_config().cesFileStoreDir);
}

// ---------------------------------------------------------------------------
// A verb is a pure body plus an injected billing policy, run inside one ledger
// transaction (CesServer::_l2Transact). bill returns {rc, duplicate}: rc != OK
// is an error; duplicate is an idempotent replay (no re-credit); rc == OK and
// not duplicate proceeds with the mutation. The session adapter supplies
// signerBilling (network signer + dedup); the in-process adapter supplies a
// source-balance policy.
struct L2ChargeResult { uint8_t rc; bool duplicate; bool paid = true; };
using L2Billing = std::function<L2ChargeResult(ces::LedgerTxn&, uint64_t cost)>;

// Network billing: signer pays `cost`, with NONCELESS replay dedup. The first
// charge uses up the request, and a later one of the same verb is a plain debit.
inline L2Billing signerBilling(const ces::PublicKey& signer, uint32_t reqNonce,
                               uint64_t sigHash, int64_t errFee) {
  minx::Hash signerHash = signer.getHash();
  return [signerHash, reqNonce, sigHash, errFee, charged = false]
         (ces::LedgerTxn& t, uint64_t cost) mutable -> L2ChargeResult {
    if (charged)
      return { t.debitAccount(signerHash, cost)
                 ? CES_OK : CES_ERROR_INSUFFICIENT_BALANCE, false };
    if (reqNonce == CES_NONCELESS && t.isReplay(sigHash)) return { CES_OK, true };
    uint8_t rc = t.signerSpend(signerHash, cost, reqNonce, errFee);
    if (rc != CES_OK) return { rc, false };
    if (reqNonce == CES_NONCELESS) t.recordDedup(sigHash);
    charged = true;
    return { CES_OK, false };
  };
}

struct CreateOutcome { uint8_t status; uint64_t fileBalance; uint64_t costDebited; Sidecar sidecar{}; };

struct ServiceSidecarInit {
  std::string codePath;
  std::array<uint8_t, 32> codeSha256{};
  bool allowForeignUnpinned = false;
  std::array<uint8_t, 32> codeAuthor{};
  uint8_t wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::WakeOnCall);
  uint32_t idleSleepS = kDefaultServiceIdleSleepS;
  uint8_t tier = static_cast<uint8_t>(ServiceTier::Micro);
  uint64_t memMax = 0;
};

// Touch the files that keep `name` from being made, so the ones that are over go:
// the file at it, at each parent, and below it until the first one that stays.
void touchFilesInTheWay(CesServer* server, const std::string& name);

// CREATE core, shared by both adapters and createService; runs after the async
// zone gate. Off-strand: path/cap/GC/upfront checks, keypair gen, sidecar + file
// write. Two transactions: dedup and feeQuery before the disk work, and the deposit
// of `payer` (nullptr: nobody pays) after it, when the key of the new account is on
// the disk.
CreateOutcome createCore(CesServer* server, const std::string& name,
                         uint64_t size, uint64_t pricePerKb,
                         uint64_t initialDeposit, const minx::Hash& caller,
                         const L2Billing& bill, const minx::Hash* payer,
                         uint8_t type = kFileTypeFlat,
                         const ServiceSidecarInit* svcInit = nullptr) {
  if (isReservedPublicPath(name)) return { CES_ERROR_BAD_NAME, 0, 0 };
  // The sidecar is TOML, so another name does not come back from it, and then no
  // rent, no GC and no owner reaches the file.
  if (!thinkValidUtf8(name)) return { CES_ERROR_BAD_NAME, 0, 0 };
  const auto& cfg = server->_config();
  touchFilesInTheWay(server, name);
  uint8_t rc = checkPathConflict(cfg.cesFileStoreDir, name, /*createMode=*/true);
  if (rc != CES_OK) return { rc, 0, 0 };
  // A name has one zone, at the form that the ledger stores. "My Zone" for
  // "My_Zone" would be a second directory of the same name.
  char zone;
  std::string zoneName;
  extractZoneAndNamespace(name, zone, zoneName);
  if (zone == 'f') {
    KeyNameData asked{};
    std::memcpy(asked.data(), zoneName.data(), std::min(zoneName.size(), asked.size()));
    if (KeyNames::normalize(asked) != asked) return { CES_ERROR_BAD_NAME, 0, 0 };
  }
  const bool serverZone = isServerZone(name);
  const bool kvBacked = isKvBacked(type);
  const uint64_t storeBytes = kStoreBaseBytes + (kvBacked ? 0 : size);
  if (!serverZone) {
    std::lock_guard lk(server->fileHandler()->storeMetaMutex_);
    uint8_t capRc = checkCapAndMaybeGc(server, cfg.cesFileStoreDir, cfg.cesFileStoreMaxBytes,
                                       storeBytes);
    if (capRc != CES_OK) return { capRc, 0, 0 };
  }
  uint64_t upfrontBurn = 0;
  if (serverZone || type == kFileTypeKv) {
    // /s/ is unmetered; a plain kv store starts empty and has no store-level pot
    // (cells are funded, and burned, per-key).
    initialDeposit = 0;
  } else {
    upfrontBurn = computeOwedRent(storeBytes, cfg.feeFileRent, 0, kGcDebounceUs,
                                  server->fileHandler()->rentBpWith(storeBytes));
    if (initialDeposit < upfrontBurn) return { CES_ERROR_INSUFFICIENT_BALANCE, 0, 0 };
  }
  const uint64_t programAccountInitial =
      initialDeposit > upfrontBurn ? initialDeposit - upfrontBurn : 0;
  const uint64_t costDebited = addAmounts(cfg.feeQuery, initialDeposit);

  ces::KeyPair kp = ces::KeyPair::generate();   // off-strand; never on the logic strand
  minx::Hash progPub = kp.getPublicKeyAsHash();
  minx::Hash progPriv = kp.getPrivateKey();

  uint8_t status = CES_ERROR_INTERNAL;
  bool duplicate = false;
  server->_l2Transact([&](ces::LedgerTxn& t) {
    L2ChargeResult c = bill(t, costDebited);
    if (c.rc != CES_OK) { status = c.rc; return; }
    if (c.duplicate) { duplicate = true; status = CES_OK; return; }
    // `payer` can pay all of it, and keeps the deposit until the disk work is done.
    if (payer) t.credit(*payer, static_cast<int64_t>(initialDeposit));
    status = CES_OK;
  });
  if (status != CES_OK) return { status, 0, 0 };
  if (duplicate) return { CES_OK, programAccountInitial, costDebited };

  auto cPath = resolveContentPath(cfg.cesFileStoreDir, name);
  auto sPath = resolveSidecarPath(cfg.cesFileStoreDir, name);
  std::error_code ec;
  std::filesystem::create_directories(cPath.parent_path(), ec);
  if (ec) return { CES_ERROR_INTERNAL, 0, 0 };

  Sidecar s{};
  s.version = kSidecarVersion;
  s.name = name;
  std::memcpy(s.owner_pubkey.data(), caller.data(), 32);
  std::memcpy(s.program_pubkey.data(), progPub.data(), 32);
  std::memcpy(s.program_privkey.data(), progPriv.data(), 32);
  s.price_per_kb = pricePerKb;
  // A flat file's sidecar size is its byte length; a kv/service store's is its
  // estimated disk use (live + events), which starts at the base size.
  s.size = kvBacked ? kStoreBaseBytes : size;
  s.type = type;
  if (type == kFileTypeService && svcInit) {
    s.service_code_path = svcInit->codePath;
    s.service_code_sha256 = svcInit->codeSha256;
    s.service_allow_foreign_unpinned = svcInit->allowForeignUnpinned;
    s.service_code_author = svcInit->codeAuthor;
    s.service_wake_policy = svcInit->wakePolicy;
    s.service_idle_sleep_s = svcInit->idleSleepS;
    s.service_tier = svcInit->tier;
    s.service_mem_max = svcInit->memMax;
  }
  s.created_us = getMicrosSinceEpoch();
  s.modified_us = s.created_us;
  markRentCharged(s, s.created_us, server->fileHandler()->rentIndex());
  // The sidecar comes before the content. After a stop between the two the name is
  // free, because checkPathConflict looks for the content.
  if (!writeSidecar(sPath, s)) return { CES_ERROR_INTERNAL, 0, 0 };
  auto fail = [&](uint8_t why = CES_ERROR_INTERNAL) -> CreateOutcome {
    std::error_code rm;
    if (kvBacked) {
      std::lock_guard<std::mutex> lk(server->fileHandler()->kv_->mutex);
      server->fileHandler()->kv_->dropKeyLocked(cPath.string());
      std::filesystem::remove_all(cPath, rm);
    } else {
      std::filesystem::remove(cPath, rm);
    }
    std::filesystem::remove(sPath, rm);
    return { why, 0, 0 };
  };
  if (kvBacked) {
    // kv and service content is a directory: the driver creates it, logkv uses it.
    std::filesystem::create_directory(cPath, ec);
    if (ec) return fail();
    bool opened = false;
    {
      std::lock_guard<std::mutex> lk(server->fileHandler()->kv_->mutex);
      // GC removes a store's directory and leaves its handle in the cache.
      server->fileHandler()->kv_->dropKeyLocked(cPath.string());
      opened = kvStoreOpenLocked(server, cfg.cesFileStoreDir, name) != nullptr;
    }
    if (!opened) return fail();
  } else {
    if (!std::ofstream(cPath, std::ios::binary | std::ios::trunc)) return fail();
    std::filesystem::resize_file(cPath, size, ec);
    if (ec) return fail();
  }
  // Flat files and Compute Services hold a real, withdrawable balance in a program
  // account. Plain kv files hold none (prepaid rent burned per cell).
  if (initialDeposit > 0) {
    bool paid = true;
    server->_l2Transact([&](ces::LedgerTxn& t) {
      if (payer) paid = t.debitAccount(*payer, initialDeposit);
      if (paid) t.credit(progPub, static_cast<int64_t>(programAccountInitial));
    });
    if (!paid) return fail(CES_ERROR_INSUFFICIENT_BALANCE);
  }
  if (serverZone && type == kFileTypeService) {
    topUpProgramAccountToCap(server, s);
  }
  indexSidecar(server->fileHandler(), s);
  if (!serverZone) {
    std::lock_guard lk(server->fileHandler()->storeMetaMutex_);
    adjustStoreMeta(server->fileHandler(), cfg.cesFileStoreDir, +1,
                    static_cast<int64_t>(storeBytes));
  }
  noteServerZoneMutation(server, name);
  notifyFileEvent(server, "create", name, s.size,
                  hexOf(s.owner_pubkey.data(), s.owner_pubkey.size()));
  return { CES_OK, programAccountInitial, costDebited, s };
}

void dispatchCreate(std::shared_ptr<ReqCtx> ctx, ces::Bytes pre) {
  ces::Buffer buf(std::move(pre));
  uint64_t size = 0, pricePerKb = 0, initialDeposit = 0;
  std::string name;
  try {
    size = buf.get<uint64_t>();
    pricePerKb = buf.get<uint64_t>();
    initialDeposit = buf.get<uint64_t>();
    uint16_t nameLen = buf.get<uint16_t>();
    if (nameLen == 0 || nameLen > kMaxNameLen) {
      sendErrorAndLoop(ctx, CES_ERROR_BAD_NAME); return;
    }
    name = buf.getBytes<std::string>(nameLen);
  } catch (const std::out_of_range&) {
    sendErrorAndLoop(ctx, CES_ERROR_BAD_INPUT); return;
  }

  if (size == 0 || size > kMaxFileSize) {
    sendErrorAndLoop(ctx, CES_ERROR_BAD_INPUT); return;
  }
  uint8_t rc = validateCesFileName(name);
  if (rc != CES_OK) { sendErrorAndLoop(ctx, rc); return; }

  // Zone-ownership gate. For /h/ this resolves sync; for /f/ it
  // hops to the ledger strand and back. After it resolves, we
  // finish the CREATE under `finishCreate` below.
  auto finishCreate =
    [ctx, size, pricePerKb, initialDeposit, name]
    (uint8_t zoneRc) mutable {
    if (zoneRc != CES_OK) { sendErrorAndLoop(ctx, zoneRc); return; }

    const auto& cfg = reqServer(ctx)->_config();
    const minx::Hash signer = ctx->bound.boundPubkey.getHash();
    CreateOutcome out = createCore(
      reqServer(ctx), name, size, pricePerKb, initialDeposit,
      signer,
      signerBilling(ctx->bound.boundPubkey, ctx->reqNonce, ctx->reqSigHash,
                    static_cast<int64_t>(cfg.getFeeError())),
      &signer);
    if (out.status != CES_OK) { sendErrorAndLoop(ctx, out.status); return; }
    ces::Bytes pre;
    ces::Buffer::put<uint64_t>(pre, out.fileBalance);
    ces::Buffer::put<uint64_t>(pre, out.costDebited);
    sendResponseAndLoop(ctx, CES_OK, std::move(pre));
  };  // end finishCreate lambda

  // Kick off the zone check. /h/ and /p/ resolve synchronously;
  // /f/ hops to logicStrand_ to verify who holds the name.
  checkZoneOwnership(
    reqServer(ctx), name, ctx->bound.boundPubkey.getHash(),
    ctx->stream->get_executor(), std::move(finishCreate));
}

// ---------------------------------------------------------------------------
// Dispatch: WRITE
//   preamble (after reqNonce):
//     u64 offset, u32 length, u8[32] content_hash,
//     u16 name_len, name
//   body: `length` bytes
// ---------------------------------------------------------------------------

struct WriteBodyState : std::enable_shared_from_this<WriteBodyState> {
  std::shared_ptr<ReqCtx> ctx;
  ces::Bytes body;
  uint64_t offset = 0;
  uint32_t length = 0;
  std::array<uint8_t, 32> contentHash{};
  std::string name;
};

struct WriteOutcome { uint8_t status; uint64_t balance; };

// WRITE core: overwrite [offset, offset+len) with `body`. feeQuery via bill +
// writeCost from the target program account in one transaction. writeCost
// balance is checked before the fee, so an insufficient target burns no fee and
// never touches the source.
WriteOutcome writeCore(CesServer* server, const std::string& name,
                       uint64_t offset, const ces::Bytes& body,
                       const minx::Hash& caller, const L2Billing& bill) {
  uint32_t length = static_cast<uint32_t>(body.size());
  if (length == 0 || length > kMaxWriteLen) return { CES_ERROR_BAD_INPUT, 0 };
  uint8_t rc = validateCesFileName(name);
  if (rc != CES_OK) return { rc, 0 };
  rc = FileHandler::checkPrivateZone(name, caller);
  if (rc != CES_OK) return { rc, 0 };
  SealPathGuard pathGuard(server->fileHandler(), name, /*acquire=*/false);
  if (!pathGuard.tryAcquireWait(3, 15)) return { CES_ERROR_BUSY, 0 };
  const auto& cfg = server->_config();
  auto sPath = resolveSidecarPath(cfg.cesFileStoreDir, name);
  auto cPath = resolveContentPath(cfg.cesFileStoreDir, name);
  Sidecar sc{};
  if (!readSidecar(sPath, sc)) return { CES_ERROR_FILE_NOT_FOUND, 0 };
  if (sc.quarantined) return { CES_ERROR_FILE_NOT_FOUND, 0 };
  if (isKvBacked(sc.type)) return { CES_ERROR_BAD_INPUT, 0 };
  if (!chargeRentOrDelete(server, cPath, sPath, sc, cfg.feeFileRent, cfg.cesFileStoreDir))
    return { CES_ERROR_FILE_NOT_FOUND, 0 };
  if (!isOwnerMatch(sc.owner_pubkey, caller))
    return { CES_ERROR_NOT_OWNER, 0 };
  if (offset > sc.size || offset + uint64_t(length) > sc.size)
    return { CES_ERROR_BAD_INPUT, 0 };
  uint64_t writeCost = isServerZone(name) ? 0 : kbCeil(length) * uint64_t(cfg.feeFileWrite);
  minx::Hash prog{};
  std::memcpy(prog.data(), sc.program_pubkey.data(), 32);

  uint8_t status = CES_ERROR_INTERNAL;
  bool duplicate = false;
  uint64_t newBal = 0;
  server->_l2Transact([&](ces::LedgerTxn& t) {
    if (writeCost > 0 && t.balance(prog) < static_cast<int64_t>(writeCost)) {
      status = CES_ERROR_INSUFFICIENT_BALANCE; return;          // before fee
    }
    L2ChargeResult c = bill(t, cfg.feeQuery);
    if (c.rc != CES_OK) { status = c.rc; return; }
    if (c.duplicate) { duplicate = true; status = CES_OK; newBal = static_cast<uint64_t>(t.balance(prog)); return; }
    // The query fee can come from this same account.
    if (writeCost > 0 && !t.debitAccount(prog, writeCost)) {
      status = CES_ERROR_INSUFFICIENT_BALANCE; return;
    }
    newBal = static_cast<uint64_t>(t.balance(prog));
    status = CES_OK;
  });
  if (status != CES_OK) return { status, 0 };
  if (!duplicate) {
    FILE* fp = std::fopen(cPath.string().c_str(), "rb+");
    if (!fp) return { CES_ERROR_INTERNAL, 0 };
    if (std::fseek(fp, static_cast<long>(offset), SEEK_SET) != 0) {
      std::fclose(fp); return { CES_ERROR_INTERNAL, 0 };
    }
    const size_t wrote = std::fwrite(body.data(), 1, body.size(), fp);
    if (std::fclose(fp) != 0 || wrote != body.size())
      return { CES_ERROR_INTERNAL, 0 };
    Sidecar sc2{};
    if (!readSidecar(sPath, sc2)) return { CES_ERROR_INTERNAL, 0 };
    sc2.modified_us = std::max(sc2.modified_us + 1, getMicrosSinceEpoch());
    sc2.program_hash.fill(0);
    markContentChanged(sc2);
    if (!writeSidecar(sPath, sc2)) return { CES_ERROR_INTERNAL, 0 };
    notifyFileEvent(server, "write", name, sc2.size,
                    hexOf(sc2.owner_pubkey.data(), sc2.owner_pubkey.size()));
  }
  return { CES_OK, newBal };
}

void dispatchWrite(std::shared_ptr<ReqCtx> ctx, ces::Bytes pre) {
  // A header that does not parse closes the channel, because it does not tell how
  // long the body is. The body is always consumed before writeCore runs, so every
  // other outcome can loop (the wire stays in sync).
  ces::Buffer buf(std::move(pre));
  uint64_t offset = 0;
  uint32_t length = 0;
  std::array<uint8_t, 32> contentHash{};
  std::string name;
  try {
    offset = buf.get<uint64_t>();
    length = buf.get<uint32_t>();
    contentHash = buf.get<std::array<uint8_t, 32>>();
    uint16_t nameLen = buf.get<uint16_t>();
    if (nameLen == 0 || nameLen > kMaxNameLen) {
      ctx->errorAfterBody(CES_ERROR_BAD_NAME, length); return;
    }
    name = buf.getBytes<std::string>(nameLen);
  } catch (const std::out_of_range&) {
    sendErrorAndClose(ctx, CES_ERROR_BAD_INPUT); return;
  }
  if (length == 0 || length > kMaxWriteLen) {
    ctx->errorAfterBody(CES_ERROR_BAD_INPUT, length); return;
  }
  ces::PublicKey signer = ctx->bound.boundPubkey;
  uint32_t reqNonce = ctx->reqNonce;
  uint64_t sigHash = ctx->reqSigHash;
  int64_t errFee = static_cast<int64_t>(reqServer(ctx)->_config().getFeeError());
  ctx->readBody(length,
    [ctx, offset, contentHash, name, signer, reqNonce, sigHash, errFee]
    (std::shared_ptr<ces::Bytes> body) {
      minx::Hash got = ces::sha256(body->data(), body->size());
      if (std::memcmp(got.data(), contentHash.data(), 32) != 0) {
        sendErrorAndLoop(ctx, CES_ERROR_INTERNAL); return;
      }
      WriteOutcome out = writeCore(
        reqServer(ctx), name, offset, *body, signer.getHash(),
        signerBilling(signer, reqNonce, sigHash, errFee));
      if (out.status != CES_OK) { sendErrorAndLoop(ctx, out.status); return; }
      ces::Bytes resp;
      ces::Buffer::put<uint64_t>(resp, out.balance);
      sendResponseAndLoop(ctx, CES_OK, std::move(resp));
    });
}

// ---------------------------------------------------------------------------
// Dispatch: READ
//   preamble (after reqNonce):
//     u64 offset, u32 length, u16 name_len, name
//     optional trailing: u8 has_max_price (0|1), [u64 max_price_per_kb if 1]
// ---------------------------------------------------------------------------

struct ReadOutcome { uint8_t status; ces::Bytes data; };

// READ core: three-cost model in one transaction. Signer pays feeQuery + IO +
// price; the price portion credits the file's program account for a non-owner
// read. The disk read runs off-strand. A copy of a request pays nothing and gets
// no data: a signer can make each READ look like a copy (sigDedupHash).
ReadOutcome readCore(CesServer* server, const std::string& name,
                     uint64_t offset, uint32_t length, const minx::Hash& caller,
                     const L2Billing& bill, bool ownPrivate = false,
                     std::optional<uint64_t> maxPricePerKb = std::nullopt) {
  if (length == 0 || length > kMaxReadLen) return { CES_ERROR_BAD_INPUT, {} };
  uint8_t rc = validateCesFileName(name);
  if (rc != CES_OK) return { rc, {} };
  // The /m/ zone is private: nothing reads it over the wire or from a
  // program. builtin:mail reads it in-process (readAttachment), and
  // builtin:think reads a signer's own /m/ conversation (ownPrivate).
  if (name.size() > 1 && name[1] == 'm' && !(ownPrivate && ownMailPath(name, caller)))
    return { CES_ERROR_NOT_OWNER, {} };
  const bool reservedPath = isReservedPublicPath(name);
  SealPathGuard pathGuard(server->fileHandler(), name, /*acquire=*/false);
  if (reservedPath && !pathGuard.tryAcquireWait(4, 15)) return { CES_ERROR_BUSY, {} };
  const auto& cfg = server->_config();
  auto sPath = resolveSidecarPath(cfg.cesFileStoreDir, name);
  auto cPath = resolveContentPath(cfg.cesFileStoreDir, name);
  Sidecar sc{};
  if (!loadSidecar(server, cfg.cesFileStoreDir, name, sc)) return { CES_ERROR_FILE_NOT_FOUND, {} };
  if (sc.quarantined) return { reservedPath ? CES_ERROR_QUARANTINED : CES_ERROR_FILE_NOT_FOUND, {} };
  if (isKvBacked(sc.type)) return { CES_ERROR_BAD_INPUT, {} };
  if (!chargeRentOrDelete(server, cPath, sPath, sc, cfg.feeFileRent, cfg.cesFileStoreDir))
    return { CES_ERROR_FILE_NOT_FOUND, {} };
  if (offset > sc.size || offset + uint64_t(length) > sc.size)
    return { CES_ERROR_BAD_INPUT, {} };
  if (maxPricePerKb && sc.price_per_kb > *maxPricePerKb)
    return { CES_ERROR_PRICE_TOO_HIGH, {} };

  const bool isOwner = isOwnerMatch(sc.owner_pubkey, caller);
  const bool serverZone = isServerZone(name);
  const uint64_t readIoCost = serverZone ? 0 : kbCeil(length) * uint64_t(cfg.feeFileRead);
  const uint64_t readPrice =
    (!serverZone && !isOwner) ? mulAmounts(kbCeil(length), sc.price_per_kb) : 0;
  const uint64_t cost = addAmounts(addAmounts(cfg.feeQuery, readIoCost), readPrice);
  minx::Hash prog{};
  std::memcpy(prog.data(), sc.program_pubkey.data(), 32);

  uint8_t status = CES_ERROR_INTERNAL;
  bool credited = false;
  server->_l2Transact([&](ces::LedgerTxn& t) {
    L2ChargeResult c = bill(t, cost);
    if (c.rc != CES_OK) { status = c.rc; return; }
    if (c.duplicate) { status = CES_ERROR_WRONG_NONCE; return; }
    if (c.paid && readPrice > 0) {     // owner already excluded (readPrice==0)
      t.credit(prog, static_cast<int64_t>(readPrice));
      credited = true;
    }
    status = CES_OK;
  });
  if (status != CES_OK) return { status, {} };
  if (credited) {
    sc.modified_us = std::max(sc.modified_us, getMicrosSinceEpoch());
    writeSidecar(sPath, sc);
  }

  std::ifstream f(cPath, std::ios::binary);
  if (!f) return { CES_ERROR_INTERNAL, {} };
  f.seekg(static_cast<std::streamoff>(offset), std::ios::beg);
  ces::Bytes data(length);
  f.read(reinterpret_cast<char*>(data.data()), length);
  if (f.gcount() != static_cast<std::streamsize>(length)) return { CES_ERROR_INTERNAL, {} };
  return { CES_OK, std::move(data) };
}

void dispatchRead(std::shared_ptr<ReqCtx> ctx, ces::Bytes pre) {
  ces::Buffer buf(std::move(pre));
  uint64_t offset = 0;
  uint32_t length = 0;
  std::string name;
  std::optional<uint64_t> maxPricePerKb;
  try {
    offset = buf.get<uint64_t>();
    length = buf.get<uint32_t>();
    uint16_t nameLen = buf.get<uint16_t>();
    if (nameLen == 0 || nameLen > kMaxNameLen) {
      sendErrorAndLoop(ctx, CES_ERROR_BAD_NAME); return;
    }
    name = buf.getBytes<std::string>(nameLen);
    if (buf.remaining() > 0) {
      uint8_t hasMax = buf.get<uint8_t>();
      if (hasMax != 0 && hasMax != 1) {
        sendErrorAndLoop(ctx, CES_ERROR_BAD_INPUT); return;
      }
      if (hasMax == 1) maxPricePerKb = buf.get<uint64_t>();
      if (buf.remaining() != 0) {
        sendErrorAndLoop(ctx, CES_ERROR_BAD_INPUT); return;
      }
    }
  } catch (const std::out_of_range&) {
    sendErrorAndLoop(ctx, CES_ERROR_BAD_INPUT); return;
  }
  const auto& cfg = reqServer(ctx)->_config();
  ReadOutcome out = readCore(
    reqServer(ctx), name, offset, length, ctx->bound.boundPubkey.getHash(),
    signerBilling(ctx->bound.boundPubkey, ctx->reqNonce, ctx->reqSigHash,
                  static_cast<int64_t>(cfg.getFeeError())),
    /*ownPrivate=*/false, maxPricePerKb);
  if (out.status != CES_OK) { sendErrorAndLoop(ctx, out.status); return; }
  // [u64 length][u8[32] sha256_of_range] + body
  minx::Hash h = ces::sha256(out.data.data(), out.data.size());
  ces::Bytes resp;
  ces::Buffer::put<uint64_t>(resp, uint64_t(out.data.size()));
  resp.insert(resp.end(), h.begin(), h.end());
  sendResponseAndLoop(ctx, CES_OK, std::move(resp), std::move(out.data));
}

// ---------------------------------------------------------------------------
// Dispatch: DEPOSIT
//   preamble (after reqNonce):
//     u64 amount, u16 name_len, name
// ---------------------------------------------------------------------------

struct DepositOutcome { uint8_t status; uint64_t balance; };

// DEPOSIT core: credit a file's program account, charged via `bill`. One body,
// one strand transaction (dedup + debit + credit + balance, atomic).
// It never deletes an overdue file. It refuses a deposit that does not cover the
// rent that the file owes, because the next touch deletes that file.
// When `targetBalance` is provided, credits only the shortfall needed to reach
// `*targetBalance` net of accrued rent (capped at `amount`), and settles
// accrued rent atomically when the post-credit balance covers it.
DepositOutcome depositCore(CesServer* server, const std::string& name,
                           uint64_t amount, const minx::Hash& caller,
                           const L2Billing& bill,
                           std::optional<uint64_t> targetBalance = std::nullopt) {
  uint8_t rc = validateCesFileName(name);
  if (rc != CES_OK) return { rc, 0 };
  rc = FileHandler::checkPrivateZone(name, caller);
  if (rc != CES_OK) return { rc, 0 };
  SealPathGuard pathGuard(server->fileHandler(), name, /*acquire=*/false);
  if (!pathGuard.tryAcquireWait(3, 15)) return { CES_ERROR_BUSY, 0 };
  const auto& cfg = server->_config();
  auto sPath = resolveSidecarPath(cfg.cesFileStoreDir, name);
  Sidecar sc{};
  if (!readSidecar(sPath, sc)) return { CES_ERROR_FILE_NOT_FOUND, 0 };
  if (sc.quarantined)
    return { isReservedPublicPath(name) ? CES_ERROR_QUARANTINED : CES_ERROR_FILE_NOT_FOUND, 0 };
  // The keys of a kv file pay their own rent (KV_DEPOSIT), and a generated /s/
  // page has no account. Credits here would pay for nothing.
  if (!hasProgramAccount(sc.type) || !sidecarHasProgramAccount(sc))
    return { CES_ERROR_BAD_INPUT, 0 };
  // The next touch ends this file and gives its credits to the last holder of the name.
  if (zoneWentToAnother(server, sc)) return { CES_ERROR_FILE_NOT_FOUND, 0 };

  const uint64_t now = getMicrosSinceEpoch();
  const uint64_t indexNow = server->fileHandler()->rentIndex();
  const uint64_t owed = (!isServerZone(sc.name) && sc.type != kFileTypeKv)
                            ? owedRentOf(sc, cfg.feeFileRent, now, indexNow)
                            : 0;
  minx::Hash prog{};
  std::memcpy(prog.data(), sc.program_pubkey.data(), 32);

  uint8_t status = CES_ERROR_INTERNAL;
  uint64_t bal = 0;
  bool mutated = false;
  bool rentSettled = false;
  server->_l2Transact([&](ces::LedgerTxn& t) {
    const uint64_t curBal = static_cast<uint64_t>(std::max<int64_t>(t.balance(prog), 0));
    uint64_t toCredit = amount;
    if (targetBalance) {
      const uint64_t wantGross = addAmounts(*targetBalance, owed);
      toCredit = (wantGross > curBal)
                     ? std::min<uint64_t>(amount, wantGross - curBal)
                     : 0;
    }
    // Credits that a call in flight holds for the file count as its own, as in
    // chargeRentOrDelete.
    if (addAmounts(addAmounts(curBal, toCredit), heldFor(server, sc)) < owed) {
      status = CES_ERROR_INSUFFICIENT_BALANCE;
      return;
    }
    const uint64_t cost = addAmounts(cfg.feeQuery, toCredit);
    L2ChargeResult c = bill(t, cost);
    if (c.rc != CES_OK) { status = c.rc; return; }
    if (c.duplicate)    { status = CES_OK; bal = curBal; return; }
    if (toCredit > 0) {
      t.credit(prog, static_cast<int64_t>(toCredit));
      mutated = true;
    }
    if (targetBalance && owed > 0) {
      const uint64_t postCredit = static_cast<uint64_t>(std::max<int64_t>(t.balance(prog), 0));
      if (postCredit >= owed) {
        t.debitAccount(prog, owed);
        rentSettled = true;
      }
    }
    status = CES_OK;
    bal = static_cast<uint64_t>(std::max<int64_t>(t.balance(prog), 0));
  });
  if (status == CES_OK && (mutated || rentSettled)) {
    if (rentSettled) markRentCharged(sc, now, indexNow);
    if (mutated) sc.modified_us = std::max(sc.modified_us, now);
    // As in chargeRentOrDelete.
    if (!writeSidecar(sPath, sc) && rentSettled) {
      creditProgramAccount(server, sc, owed);
      bal = addAmounts(bal, owed);
    }
  }
  return { status, bal };
}

void dispatchDeposit(std::shared_ptr<ReqCtx> ctx, ces::Bytes pre) {
  ces::Buffer buf(std::move(pre));
  uint64_t amount = 0;
  std::string name;
  std::optional<uint64_t> targetBalance;
  try {
    amount = buf.get<uint64_t>();
    uint16_t nameLen = buf.get<uint16_t>();
    if (nameLen == 0 || nameLen > kMaxNameLen) {
      sendErrorAndLoop(ctx, CES_ERROR_BAD_NAME); return;
    }
    name = buf.getBytes<std::string>(nameLen);
    if (buf.remaining() > 0) {
      uint8_t hasTarget = buf.get<uint8_t>();
      if (hasTarget != 0 && hasTarget != 1) {
        sendErrorAndLoop(ctx, CES_ERROR_BAD_INPUT); return;
      }
      if (hasTarget == 1) targetBalance = buf.get<uint64_t>();
      if (buf.remaining() != 0) {
        sendErrorAndLoop(ctx, CES_ERROR_BAD_INPUT); return;
      }
    }
  } catch (const std::out_of_range&) {
    sendErrorAndLoop(ctx, CES_ERROR_BAD_INPUT); return;
  }
  const auto& cfg = reqServer(ctx)->_config();
  DepositOutcome out = depositCore(
    reqServer(ctx), name, amount, ctx->bound.boundPubkey.getHash(),
    signerBilling(ctx->bound.boundPubkey, ctx->reqNonce, ctx->reqSigHash,
                  static_cast<int64_t>(cfg.getFeeError())),
    targetBalance);
  if (out.status != CES_OK) { sendErrorAndLoop(ctx, out.status); return; }
  ces::Bytes resp;
  ces::Buffer::put<uint64_t>(resp, out.balance);
  sendResponseAndLoop(ctx, CES_OK, std::move(resp));
}

// ---------------------------------------------------------------------------
// Dispatch: WITHDRAW (owner only)
//   preamble (after reqNonce):
//     u64 amount, u16 name_len, name
// ---------------------------------------------------------------------------

struct WithdrawOutcome { uint8_t status; uint64_t balance; };

// WITHDRAW core: owner pulls `amount` from the program account to creditDest.
// Off-strand authz, then one transaction. Balance is checked before dedup/fee,
// so a replay whose first withdraw drained the balance returns INSUFFICIENT
// rather than idempotent-OK.
WithdrawOutcome withdrawCore(CesServer* server, const std::string& name,
                             uint64_t amount, const minx::Hash& caller,
                             const std::optional<minx::Hash>& creditDest,
                             const L2Billing& bill) {
  uint8_t rc = validateCesFileName(name);
  if (rc != CES_OK) return { rc, 0 };
  rc = FileHandler::checkPrivateZone(name, caller);
  if (rc != CES_OK) return { rc, 0 };
  SealPathGuard pathGuard(server->fileHandler(), name, /*acquire=*/false);
  if (!pathGuard.tryAcquireWait(3, 15)) return { CES_ERROR_BUSY, 0 };
  const auto& cfg = server->_config();
  auto sPath = resolveSidecarPath(cfg.cesFileStoreDir, name);
  auto cPath = resolveContentPath(cfg.cesFileStoreDir, name);
  Sidecar sc{};
  if (!readSidecar(sPath, sc)) return { CES_ERROR_FILE_NOT_FOUND, 0 };
  if (sc.quarantined) return { CES_ERROR_FILE_NOT_FOUND, 0 };
  if (!chargeRentOrDelete(server, cPath, sPath, sc, cfg.feeFileRent, cfg.cesFileStoreDir))
    return { CES_ERROR_FILE_NOT_FOUND, 0 };
  if (!isOwnerMatch(sc.owner_pubkey, caller))
    return { CES_ERROR_NOT_OWNER, 0 };
  minx::Hash prog{};
  std::memcpy(prog.data(), sc.program_pubkey.data(), 32);

  uint8_t status = CES_ERROR_INTERNAL;
  uint64_t bal = 0;
  bool mutated = false;
  server->_l2Transact([&](ces::LedgerTxn& t) {
    if (!balanceCovers(t.balance(prog), amount)) {
      status = CES_ERROR_INSUFFICIENT_BALANCE; return;          // before fee
    }
    L2ChargeResult c = bill(t, cfg.feeQuery);
    if (c.rc != CES_OK) { status = c.rc; return; }
    if (c.duplicate) { status = CES_OK; bal = static_cast<uint64_t>(t.balance(prog)); return; }
    // The query fee can come from this same account.
    if (amount > 0 && !t.debitAccount(prog, amount)) {
      status = CES_ERROR_INSUFFICIENT_BALANCE; return;
    }
    if (creditDest) t.credit(*creditDest, static_cast<int64_t>(amount));
    status = CES_OK; bal = static_cast<uint64_t>(t.balance(prog)); mutated = true;
  });
  if (status == CES_OK && mutated) {
    sc.modified_us = std::max(sc.modified_us, getMicrosSinceEpoch());
    writeSidecar(sPath, sc);
  }
  return { status, bal };
}

void dispatchWithdraw(std::shared_ptr<ReqCtx> ctx, ces::Bytes pre) {
  ces::Buffer buf(std::move(pre));
  uint64_t amount = 0;
  std::string name;
  try {
    amount = buf.get<uint64_t>();
    uint16_t nameLen = buf.get<uint16_t>();
    if (nameLen == 0 || nameLen > kMaxNameLen) {
      sendErrorAndLoop(ctx, CES_ERROR_BAD_NAME); return;
    }
    name = buf.getBytes<std::string>(nameLen);
  } catch (const std::out_of_range&) {
    sendErrorAndLoop(ctx, CES_ERROR_BAD_INPUT); return;
  }
  const auto& cfg = reqServer(ctx)->_config();
  minx::Hash signerHash = ctx->bound.boundPubkey.getHash();
  WithdrawOutcome out = withdrawCore(
    reqServer(ctx), name, amount, signerHash, signerHash,   // owner == signer == dest
    signerBilling(ctx->bound.boundPubkey, ctx->reqNonce, ctx->reqSigHash,
                  static_cast<int64_t>(cfg.getFeeError())));
  if (out.status != CES_OK) { sendErrorAndLoop(ctx, out.status); return; }
  ces::Bytes resp;
  ces::Buffer::put<uint64_t>(resp, out.balance);
  sendResponseAndLoop(ctx, CES_OK, std::move(resp));
}

// ---------------------------------------------------------------------------
// Dispatch: SET_PRICE (owner only)
//   preamble (after reqNonce):
//     u64 price_per_kb, u16 name_len, name
// ---------------------------------------------------------------------------

struct SetPriceOutcome { uint8_t status; uint64_t price; };

// SET_PRICE core: owner sets price_per_kb. Off-strand authz; fee in one
// transaction; the sidecar price is written off-strand after a non-duplicate
// commit (a replay leaves the already-set price).
SetPriceOutcome setPriceCore(CesServer* server, const std::string& name,
                             uint64_t newPrice, const minx::Hash& caller,
                             const L2Billing& bill) {
  uint8_t rc = validateCesFileName(name);
  if (rc != CES_OK) return { rc, 0 };
  rc = FileHandler::checkPrivateZone(name, caller);
  if (rc != CES_OK) return { rc, 0 };
  SealPathGuard pathGuard(server->fileHandler(), name, /*acquire=*/false);
  if (!pathGuard.tryAcquireWait(3, 15)) return { CES_ERROR_BUSY, 0 };
  const auto& cfg = server->_config();
  auto sPath = resolveSidecarPath(cfg.cesFileStoreDir, name);
  auto cPath = resolveContentPath(cfg.cesFileStoreDir, name);
  Sidecar sc{};
  if (!readSidecar(sPath, sc)) return { CES_ERROR_FILE_NOT_FOUND, 0 };
  if (sc.quarantined) return { CES_ERROR_FILE_NOT_FOUND, 0 };
  if (!chargeRentOrDelete(server, cPath, sPath, sc, cfg.feeFileRent, cfg.cesFileStoreDir))
    return { CES_ERROR_FILE_NOT_FOUND, 0 };
  if (!isOwnerMatch(sc.owner_pubkey, caller))
    return { CES_ERROR_NOT_OWNER, 0 };

  uint8_t status = CES_ERROR_INTERNAL;
  bool mutated = false;
  server->_l2Transact([&](ces::LedgerTxn& t) {
    L2ChargeResult c = bill(t, cfg.feeQuery);
    if (c.rc != CES_OK) { status = c.rc; return; }
    status = CES_OK; mutated = !c.duplicate;
  });
  if (status != CES_OK) return { status, 0 };
  if (mutated) {
    sc.price_per_kb = newPrice;
    sc.modified_us = std::max(sc.modified_us, getMicrosSinceEpoch());
    // The price is in the sidecar only. One that is not saved is not set.
    if (!writeSidecar(sPath, sc)) return { CES_ERROR_INTERNAL, 0 };
  }
  return { CES_OK, sc.price_per_kb };
}

void dispatchSetPrice(std::shared_ptr<ReqCtx> ctx, ces::Bytes pre) {
  ces::Buffer buf(std::move(pre));
  uint64_t newPrice = 0;
  std::string name;
  try {
    newPrice = buf.get<uint64_t>();
    uint16_t nameLen = buf.get<uint16_t>();
    if (nameLen == 0 || nameLen > kMaxNameLen) {
      sendErrorAndLoop(ctx, CES_ERROR_BAD_NAME); return;
    }
    name = buf.getBytes<std::string>(nameLen);
  } catch (const std::out_of_range&) {
    sendErrorAndLoop(ctx, CES_ERROR_BAD_INPUT); return;
  }
  const auto& cfg = reqServer(ctx)->_config();
  SetPriceOutcome out = setPriceCore(
    reqServer(ctx), name, newPrice, ctx->bound.boundPubkey.getHash(),
    signerBilling(ctx->bound.boundPubkey, ctx->reqNonce, ctx->reqSigHash,
                  static_cast<int64_t>(cfg.getFeeError())));
  if (out.status != CES_OK) { sendErrorAndLoop(ctx, out.status); return; }
  ces::Bytes resp;
  ces::Buffer::put<uint64_t>(resp, out.price);
  sendResponseAndLoop(ctx, CES_OK, std::move(resp));
}

// ---------------------------------------------------------------------------
// Dispatch: STAT
//   preamble (after reqNonce): u16 name_len, name
//
// Like every verb, STAT is on a bound channel and verifies through the
// same envelope; the channel signer pays feeQuery. No unsigned fast path.
// ---------------------------------------------------------------------------

struct StatOutcome {
  uint8_t status;
  std::array<uint8_t, 32> owner;
  uint64_t fileBalance, price, size, createdUs, modifiedUs;
};

// STAT core: read-only metadata + program-account balance, charged feeQuery.
// loadSidecar lazy-mints a dropped /s/ file on first stat. A copy is refused, as
// for READ.
StatOutcome statCore(CesServer* server, const std::string& name,
                     const L2Billing& bill, const minx::Hash* privateOwner = nullptr) {
  uint8_t rc = validateCesFileName(name);
  if (rc != CES_OK) return { rc, {}, 0, 0, 0, 0, 0 };
  // The /m/ zone is private: no STAT (metadata) from the wire or from a
  // program either. builtin:mail reads it in-process, and builtin:think
  // stats a signer's own /m/ conversation (privateOwner).
  if (name.size() > 1 && name[1] == 'm' && !(privateOwner && ownMailPath(name, *privateOwner)))
    return { CES_ERROR_NOT_OWNER, {}, 0, 0, 0, 0, 0 };
  const bool reservedPath = isReservedPublicPath(name);
  SealPathGuard pathGuard(server->fileHandler(), name, /*acquire=*/false);
  if (reservedPath && !pathGuard.tryAcquireWait(4, 15)) return { CES_ERROR_BUSY, {}, 0, 0, 0, 0, 0 };
  const auto& cfg = server->_config();
  auto sPath = resolveSidecarPath(cfg.cesFileStoreDir, name);
  auto cPath = resolveContentPath(cfg.cesFileStoreDir, name);
  Sidecar sc{};
  if (!loadSidecar(server, cfg.cesFileStoreDir, name, sc))
    return { CES_ERROR_FILE_NOT_FOUND, {}, 0, 0, 0, 0, 0 };
  if (sc.quarantined)
    return { reservedPath ? CES_ERROR_QUARANTINED : CES_ERROR_FILE_NOT_FOUND, {}, 0, 0, 0, 0, 0 };
  if (!chargeRentOrDelete(server, cPath, sPath, sc, cfg.feeFileRent, cfg.cesFileStoreDir))
    return { CES_ERROR_FILE_NOT_FOUND, {}, 0, 0, 0, 0, 0 };
  // The size of an open kv store is its live data. A STAT loads no store, so a
  // closed one gives the bytes of its files.
  uint64_t reportSize = sc.size;
  if (isKvBacked(sc.type)) {
    FileKvCache& kv = *server->fileHandler()->kv_;
    std::lock_guard<std::mutex> kvLk(kv.mutex);
    const auto live = kv.liveBytes.find(cPath.string());
    reportSize = live != kv.liveBytes.end() ? live->second : kvFileBytes(cPath);
  }

  minx::Hash prog{};
  std::memcpy(prog.data(), sc.program_pubkey.data(), 32);
  uint8_t status = CES_ERROR_INTERNAL;
  uint64_t bal = 0;
  server->_l2Transact([&](ces::LedgerTxn& t) {
    L2ChargeResult c = bill(t, cfg.feeQuery);
    if (c.rc != CES_OK) { status = c.rc; return; }
    if (c.duplicate) { status = CES_ERROR_WRONG_NONCE; return; }
    bal = static_cast<uint64_t>(t.balance(prog));
    status = CES_OK;
  });
  if (status != CES_OK) return { status, {}, 0, 0, 0, 0, 0 };
  return { CES_OK, sc.owner_pubkey, bal, sc.price_per_kb, reportSize,
           sc.created_us, sc.modified_us };
}

void dispatchStat(std::shared_ptr<ReqCtx> ctx, ces::Bytes pre) {
  ces::Buffer buf(std::move(pre));
  std::string name;
  try {
    uint16_t nameLen = buf.get<uint16_t>();
    if (nameLen == 0 || nameLen > kMaxNameLen) {
      sendErrorAndLoop(ctx, CES_ERROR_BAD_NAME); return;
    }
    name = buf.getBytes<std::string>(nameLen);
  } catch (const std::out_of_range&) {
    sendErrorAndLoop(ctx, CES_ERROR_BAD_NAME); return;
  }
  // /m/ mail zone is private: no wire STAT (metadata) either.
  if (name.size() > 1 && name[1] == 'm') {
    sendErrorAndLoop(ctx, CES_ERROR_NOT_OWNER); return;
  }
  const auto& cfg = reqServer(ctx)->_config();
  StatOutcome out = statCore(
    reqServer(ctx), name,
    signerBilling(ctx->bound.boundPubkey, ctx->reqNonce, ctx->reqSigHash,
                  static_cast<int64_t>(cfg.getFeeError())));
  if (out.status != CES_OK) { sendErrorAndLoop(ctx, out.status); return; }
  // [u8[32] owner][u64 file_balance][u64 price][u64 size][u64 created][u64 modified]
  ces::Bytes resp;
  resp.insert(resp.end(), out.owner.begin(), out.owner.end());
  ces::Buffer::put<uint64_t>(resp, out.fileBalance);
  ces::Buffer::put<uint64_t>(resp, out.price);
  ces::Buffer::put<uint64_t>(resp, out.size);
  ces::Buffer::put<uint64_t>(resp, out.createdUs);
  ces::Buffer::put<uint64_t>(resp, out.modifiedUs);
  sendResponseAndLoop(ctx, CES_OK, std::move(resp));
}

// ---------------------------------------------------------------------------
// Dispatch: DELETE (owner only)
//   preamble (after reqNonce):
//     u16 name_len, name
// ---------------------------------------------------------------------------

struct DeleteOutcome { uint8_t status; uint64_t refunded; };

// The rent that the keys of a store owe now and that their balances do not cover.
uint64_t unpaidKeyRent(CesServer* server, const std::string& name);

// DELETE core: owner removes a file. Fee + drain-refund (program account ->
// creditDest) are one atomic transaction; the disk removal happens off-strand
// after a non-duplicate commit. A replay returns refund 0 (already gone).
DeleteOutcome deleteCore(CesServer* server, const std::string& name,
                         const minx::Hash& caller,
                         const std::optional<minx::Hash>& creditDest,
                         const L2Billing& bill) {
  uint8_t rc = validateCesFileName(name);
  if (rc != CES_OK) return { rc, 0 };
  rc = FileHandler::checkPrivateZone(name, caller);
  if (rc != CES_OK) return { rc, 0 };
  SealPathGuard pathGuard(server->fileHandler(), name, /*acquire=*/false);
  if (!pathGuard.tryAcquireWait(3, 15)) return { CES_ERROR_BUSY, 0 };
  const auto& cfg = server->_config();
  auto sPath = resolveSidecarPath(cfg.cesFileStoreDir, name);
  auto cPath = resolveContentPath(cfg.cesFileStoreDir, name);
  Sidecar sc{};
  if (!readSidecar(sPath, sc)) return { CES_ERROR_FILE_NOT_FOUND, 0 };
  if (sc.quarantined) return { CES_ERROR_FILE_NOT_FOUND, 0 };
  if (!chargeRentOrDelete(server, cPath, sPath, sc, cfg.feeFileRent, cfg.cesFileStoreDir))
    return { CES_ERROR_FILE_NOT_FOUND, 0 };
  if (!isOwnerMatch(sc.owner_pubkey, caller))
    return { CES_ERROR_NOT_OWNER, 0 };

  minx::Hash prog{};  std::memcpy(prog.data(), sc.program_pubkey.data(), 32);
  // The keys of a store go with it, and pay as at an erase.
  const uint64_t cost = addAmounts(
      cfg.feeQuery, isKvBacked(sc.type) ? unpaidKeyRent(server, name) : 0);
  uint8_t status = CES_ERROR_INTERNAL;
  uint64_t refund = 0;
  bool mutated = false;
  server->_l2Transact([&](ces::LedgerTxn& t) {
    L2ChargeResult c = bill(t, cost);
    if (c.rc != CES_OK)  { status = c.rc; return; }
    if (c.duplicate)     { status = CES_OK; return; }       // already deleted
    int64_t bal = t.balance(prog);                          // drain to dest
    if (bal > 0) { t.debitAccount(prog, static_cast<uint64_t>(bal));
                   if (creditDest) t.credit(*creditDest, bal);
                   refund = static_cast<uint64_t>(bal); }
    status = CES_OK; mutated = true;
  });
  if (status != CES_OK) return { status, 0 };
  if (mutated) {
    if (refund > 0) writeRefundBeforeDelete(server);
    uint64_t size = sc.size;
    if (isKvBacked(sc.type) && server->fileHandler() && server->fileHandler()->kv_) {
      std::lock_guard<std::mutex> klk(server->fileHandler()->kv_->mutex);
      std::string key = cPath.string();
      server->fileHandler()->kv_->dropKeyLocked(key);
    }
    std::error_code ec;
    if (isKvBacked(sc.type)) std::filesystem::remove_all(cPath, ec);
    else                     std::filesystem::remove(cPath, ec);
    std::filesystem::remove(sPath, ec);
    unindexFile(server->fileHandler(), name);
    if (!isServerZone(name)) {
      std::lock_guard lk(server->fileHandler()->storeMetaMutex_);
      adjustStoreMeta(server->fileHandler(), cfg.cesFileStoreDir, -1,
                      -static_cast<int64_t>(storeBytesOf(sc)));
    }
    std::filesystem::path p = cPath.parent_path();
    std::filesystem::path base = cfg.cesFileStoreDir;
    while (p != base) {
      std::error_code rmec;
      if (!std::filesystem::remove(p, rmec)) break;
      p = p.parent_path();
    }
    notifyDeletion(server, name);
    noteServerZoneMutation(server, name);
    notifyFileEvent(server, "delete", name, size,
                    hexOf(sc.owner_pubkey.data(), sc.owner_pubkey.size()));
  }
  return { CES_OK, refund };
}

void dispatchDelete(std::shared_ptr<ReqCtx> ctx, ces::Bytes pre) {
  ces::Buffer buf(std::move(pre));
  std::string name;
  try {
    uint16_t nameLen = buf.get<uint16_t>();
    if (nameLen == 0 || nameLen > kMaxNameLen) {
      sendErrorAndLoop(ctx, CES_ERROR_BAD_NAME); return;
    }
    name = buf.getBytes<std::string>(nameLen);
  } catch (const std::out_of_range&) {
    sendErrorAndLoop(ctx, CES_ERROR_BAD_INPUT); return;
  }
  const auto& cfg = reqServer(ctx)->_config();
  minx::Hash signerHash = ctx->bound.boundPubkey.getHash();
  DeleteOutcome out = deleteCore(
    reqServer(ctx), name, signerHash, signerHash,   // owner == signer == refund dest
    signerBilling(ctx->bound.boundPubkey, ctx->reqNonce, ctx->reqSigHash,
                  static_cast<int64_t>(cfg.getFeeError())));
  if (out.status != CES_OK) { sendErrorAndLoop(ctx, out.status); return; }
  ces::Bytes resp;
  ces::Buffer::put<uint64_t>(resp, out.refunded);
  sendResponseAndLoop(ctx, CES_OK, std::move(resp));
}

// ---------------------------------------------------------------------------
// Dispatch: APPEND (owner only) - extend-write `length` bytes past
// current end. Like WRITE, but grows size, so it charges feeFileWrite
// AND hits the store-wide cap (with JIT GC fallback).
//   preamble (after reqNonce):
//     u32 length, u8[32] content_hash, u16 name_len, name
//   body: `length` bytes
// ---------------------------------------------------------------------------

struct AppendBodyState : std::enable_shared_from_this<AppendBodyState> {
  std::shared_ptr<ReqCtx> ctx;
  ces::Bytes body;
  uint32_t length = 0;
  uint64_t oldSize = 0;
  std::array<uint8_t, 32> contentHash{};
  std::string name;
};

struct AppendOutcome { uint8_t status; uint64_t balance; uint64_t size; };

// APPEND core: extend the file with `body`. Like WRITE plus grow: cap check +
// writeCost + upfront-rent, all from the target program account, with the
// grow-cost balance checked before the fee.
AppendOutcome appendCore(CesServer* server, const std::string& name,
                         const ces::Bytes& body, const minx::Hash& caller,
                         const L2Billing& bill) {
  uint32_t length = static_cast<uint32_t>(body.size());
  if (length == 0 || length > kMaxWriteLen) return { CES_ERROR_BAD_INPUT, 0, 0 };
  uint8_t rc = validateCesFileName(name);
  if (rc != CES_OK) return { rc, 0, 0 };
  rc = FileHandler::checkPrivateZone(name, caller);
  if (rc != CES_OK) return { rc, 0, 0 };
  SealPathGuard pathGuard(server->fileHandler(), name, /*acquire=*/false);
  if (!pathGuard.tryAcquireWait(3, 15)) return { CES_ERROR_BUSY, 0, 0 };
  const auto& cfg = server->_config();
  auto sPath = resolveSidecarPath(cfg.cesFileStoreDir, name);
  auto cPath = resolveContentPath(cfg.cesFileStoreDir, name);
  Sidecar sc{};
  if (!readSidecar(sPath, sc)) return { CES_ERROR_FILE_NOT_FOUND, 0, 0 };
  if (sc.quarantined) return { CES_ERROR_FILE_NOT_FOUND, 0, 0 };
  if (isKvBacked(sc.type)) return { CES_ERROR_BAD_INPUT, 0, 0 };
  if (!chargeRentOrDelete(server, cPath, sPath, sc, cfg.feeFileRent, cfg.cesFileStoreDir))
    return { CES_ERROR_FILE_NOT_FOUND, 0, 0 };
  if (!isOwnerMatch(sc.owner_pubkey, caller))
    return { CES_ERROR_NOT_OWNER, 0, 0 };
  if (length > kMaxFileSize - sc.size) return { CES_ERROR_BAD_INPUT, 0, 0 };

  const bool serverZone = isServerZone(name);
  if (!serverZone) {
    std::lock_guard lk(server->fileHandler()->storeMetaMutex_);
    uint8_t capRc = checkCapAndMaybeGc(server, cfg.cesFileStoreDir, cfg.cesFileStoreMaxBytes,
                                       length);
    if (capRc != CES_OK) return { capRc, 0, 0 };
  }
  uint64_t writeCost = serverZone ? 0 : kbCeil(length) * uint64_t(cfg.feeFileWrite);
  uint64_t upfront = serverZone ? 0 : computeOwedRent(length, cfg.feeFileRent, 0, kGcDebounceUs,
                                                      server->fileHandler()->rentBpWith(length));
  uint64_t oldSize = sc.size;
  minx::Hash prog{};
  std::memcpy(prog.data(), sc.program_pubkey.data(), 32);

  uint8_t status = CES_ERROR_INTERNAL;
  bool duplicate = false;
  uint64_t newBal = 0;
  server->_l2Transact([&](ces::LedgerTxn& t) {
    uint64_t totalDebit = writeCost + upfront;
    if (totalDebit > 0 && t.balance(prog) < static_cast<int64_t>(totalDebit)) {
      status = CES_ERROR_INSUFFICIENT_BALANCE; return;          // before fee
    }
    L2ChargeResult c = bill(t, cfg.feeQuery);
    if (c.rc != CES_OK) { status = c.rc; return; }
    if (c.duplicate) { duplicate = true; status = CES_OK; newBal = static_cast<uint64_t>(t.balance(prog)); return; }
    if (totalDebit > 0 && !t.debitAccount(prog, totalDebit)) {
      status = CES_ERROR_INSUFFICIENT_BALANCE; return;
    }
    newBal = static_cast<uint64_t>(t.balance(prog));
    status = CES_OK;
  });
  if (status != CES_OK) return { status, 0, 0 };
  if (duplicate) {
    Sidecar scd{};
    if (!readSidecar(sPath, scd)) return { CES_ERROR_INTERNAL, 0, 0 };
    return { CES_OK, newBal, scd.size };
  }
  // A LAUNCH and a SEAL read all bytes of the content, so an append that fails
  // leaves none behind the size in the sidecar.
  auto fail = [&]() -> AppendOutcome {
    std::error_code ec;
    std::filesystem::resize_file(cPath, oldSize, ec);
    return { CES_ERROR_INTERNAL, 0, 0 };
  };
  FILE* fp = std::fopen(cPath.string().c_str(), "rb+");
  if (!fp) return { CES_ERROR_INTERNAL, 0, 0 };
  if (std::fseek(fp, static_cast<long>(oldSize), SEEK_SET) != 0) {
    std::fclose(fp); return { CES_ERROR_INTERNAL, 0, 0 };
  }
  const size_t wrote = std::fwrite(body.data(), 1, body.size(), fp);
  if (std::fclose(fp) != 0 || wrote != body.size()) return fail();
  Sidecar sc2{};
  if (!readSidecar(sPath, sc2)) return fail();
  setFlatSize(sc2, oldSize + length, getMicrosSinceEpoch(),
              server->fileHandler()->rentIndex());
  sc2.modified_us = std::max(sc2.modified_us + 1, getMicrosSinceEpoch());
  sc2.program_hash.fill(0);
  markContentChanged(sc2);
  if (!writeSidecar(sPath, sc2)) return fail();
  if (!serverZone) {
    std::lock_guard lk(server->fileHandler()->storeMetaMutex_);
    adjustStoreMeta(server->fileHandler(), cfg.cesFileStoreDir, 0, static_cast<int64_t>(length));
  }
  notifyFileEvent(server, "append", name, sc2.size,
                  hexOf(sc2.owner_pubkey.data(), sc2.owner_pubkey.size()));
  return { CES_OK, newBal, sc2.size };
}

void dispatchAppend(std::shared_ptr<ReqCtx> ctx, ces::Bytes pre) {
  ces::Buffer buf(std::move(pre));
  uint32_t length = 0;
  std::array<uint8_t, 32> contentHash{};
  std::string name;
  try {
    length = buf.get<uint32_t>();
    contentHash = buf.get<std::array<uint8_t, 32>>();
    uint16_t nameLen = buf.get<uint16_t>();
    if (nameLen == 0 || nameLen > kMaxNameLen) {
      ctx->errorAfterBody(CES_ERROR_BAD_NAME, length); return;
    }
    name = buf.getBytes<std::string>(nameLen);
  } catch (const std::out_of_range&) {
    sendErrorAndClose(ctx, CES_ERROR_BAD_INPUT); return;
  }
  if (length == 0 || length > kMaxWriteLen) {
    ctx->errorAfterBody(CES_ERROR_BAD_INPUT, length); return;
  }
  ces::PublicKey signer = ctx->bound.boundPubkey;
  uint32_t reqNonce = ctx->reqNonce;
  uint64_t sigHash = ctx->reqSigHash;
  int64_t errFee = static_cast<int64_t>(reqServer(ctx)->_config().getFeeError());
  ctx->readBody(length,
    [ctx, contentHash, name, signer, reqNonce, sigHash, errFee]
    (std::shared_ptr<ces::Bytes> body) {
      minx::Hash got = ces::sha256(body->data(), body->size());
      if (std::memcmp(got.data(), contentHash.data(), 32) != 0) {
        sendErrorAndLoop(ctx, CES_ERROR_INTERNAL); return;
      }
      AppendOutcome out = appendCore(
        reqServer(ctx), name, *body, signer.getHash(),
        signerBilling(signer, reqNonce, sigHash, errFee));
      if (out.status != CES_OK) { sendErrorAndLoop(ctx, out.status); return; }
      ces::Bytes resp;
      ces::Buffer::put<uint64_t>(resp, out.balance);
      ces::Buffer::put<uint64_t>(resp, out.size);
      sendResponseAndLoop(ctx, CES_OK, std::move(resp));
    });
}

// ---------------------------------------------------------------------------
// Dispatch: RESIZE (owner only) - change file's logical size. Sparse
// on grow (ftruncate, no bytes transferred; same as CREATE's sparse
// allocation - no feeFileWrite charge). Truncates tail on shrink.
// Cap check fires only on growth.
//   preamble (after reqNonce):
//     u64 new_size, u16 name_len, name
// ---------------------------------------------------------------------------

struct ResizeOutcome { uint8_t status; uint64_t size; uint64_t balance; };

// RESIZE core: grow (cap + upfront burn from the target program account) or
// shrink. No body. Off-strand authz; fee + upfront fold into one transaction,
// balance checked before the fee.
ResizeOutcome resizeCore(CesServer* server, const std::string& name,
                         uint64_t newSize, const minx::Hash& caller,
                         const L2Billing& bill) {
  if (newSize == 0 || newSize > kMaxFileSize) return { CES_ERROR_BAD_INPUT, 0, 0 };
  uint8_t rc = validateCesFileName(name);
  if (rc != CES_OK) return { rc, 0, 0 };
  rc = FileHandler::checkPrivateZone(name, caller);
  if (rc != CES_OK) return { rc, 0, 0 };
  SealPathGuard pathGuard(server->fileHandler(), name, /*acquire=*/false);
  if (!pathGuard.tryAcquireWait(3, 15)) return { CES_ERROR_BUSY, 0, 0 };
  const auto& cfg = server->_config();
  auto sPath = resolveSidecarPath(cfg.cesFileStoreDir, name);
  auto cPath = resolveContentPath(cfg.cesFileStoreDir, name);
  Sidecar sc{};
  if (!readSidecar(sPath, sc)) return { CES_ERROR_FILE_NOT_FOUND, 0, 0 };
  if (sc.quarantined) return { CES_ERROR_FILE_NOT_FOUND, 0, 0 };
  if (isKvBacked(sc.type)) return { CES_ERROR_BAD_INPUT, 0, 0 };
  if (!chargeRentOrDelete(server, cPath, sPath, sc, cfg.feeFileRent, cfg.cesFileStoreDir))
    return { CES_ERROR_FILE_NOT_FOUND, 0, 0 };
  if (!isOwnerMatch(sc.owner_pubkey, caller))
    return { CES_ERROR_NOT_OWNER, 0, 0 };

  int64_t bytesDelta = static_cast<int64_t>(newSize) - static_cast<int64_t>(sc.size);
  const bool serverZone = isServerZone(name);
  uint64_t upfront = 0;
  if (bytesDelta > 0 && !serverZone) {
    { std::lock_guard lk(server->fileHandler()->storeMetaMutex_);
      uint8_t capRc = checkCapAndMaybeGc(server, cfg.cesFileStoreDir, cfg.cesFileStoreMaxBytes,
                                         static_cast<uint64_t>(bytesDelta));
      if (capRc != CES_OK) return { capRc, 0, 0 }; }
    upfront = computeOwedRent(static_cast<uint64_t>(bytesDelta), cfg.feeFileRent, 0,
                              kGcDebounceUs,
                              server->fileHandler()->rentBpWith(
                                  static_cast<uint64_t>(bytesDelta)));
  }
  minx::Hash prog{};
  std::memcpy(prog.data(), sc.program_pubkey.data(), 32);

  uint8_t status = CES_ERROR_INTERNAL;
  bool duplicate = false;
  uint64_t bal = 0;
  server->_l2Transact([&](ces::LedgerTxn& t) {
    if (upfront > 0 && t.balance(prog) < static_cast<int64_t>(upfront)) {
      status = CES_ERROR_INSUFFICIENT_BALANCE; return;          // before fee
    }
    L2ChargeResult c = bill(t, cfg.feeQuery);
    if (c.rc != CES_OK) { status = c.rc; return; }
    if (c.duplicate) { duplicate = true; status = CES_OK; bal = static_cast<uint64_t>(t.balance(prog)); return; }
    if (upfront > 0 && !t.debitAccount(prog, upfront)) {
      status = CES_ERROR_INSUFFICIENT_BALANCE; return;
    }
    bal = static_cast<uint64_t>(t.balance(prog));
    status = CES_OK;
  });
  if (status != CES_OK) return { status, 0, 0 };
  if (duplicate) {
    Sidecar scd{};
    if (!readSidecar(sPath, scd)) return { CES_ERROR_INTERNAL, 0, 0 };
    return { CES_OK, scd.size, bal };
  }
  // The sidecar never gives more bytes than the content has, also when the disk
  // is full or the server stops here. So a growth extends the content first, and
  // a shrink cuts it last. Bytes that a stop left behind the end go first.
  std::error_code ec;
  if (bytesDelta >= 0) {
    std::filesystem::resize_file(cPath, sc.size, ec);
    if (!ec) std::filesystem::resize_file(cPath, newSize, ec);
    if (ec) return { CES_ERROR_INTERNAL, 0, 0 };
  }
  Sidecar sc2{};
  if (!readSidecar(sPath, sc2)) return { CES_ERROR_INTERNAL, 0, 0 };
  setFlatSize(sc2, newSize, getMicrosSinceEpoch(),
              server->fileHandler()->rentIndex());
  sc2.modified_us = std::max(sc2.modified_us + 1, getMicrosSinceEpoch());
  sc2.program_hash.fill(0);
  markContentChanged(sc2);
  if (!writeSidecar(sPath, sc2)) {
    if (bytesDelta > 0) std::filesystem::resize_file(cPath, sc.size, ec);
    return { CES_ERROR_INTERNAL, 0, 0 };
  }
  if (bytesDelta < 0) {
    std::filesystem::resize_file(cPath, newSize, ec);
    if (ec) {
      LOGWARNING << "file: the content is longer than its size" << SVAR(name);
    }
  }
  if (bytesDelta != 0 && !serverZone) {
    std::lock_guard lk(server->fileHandler()->storeMetaMutex_);
    adjustStoreMeta(server->fileHandler(), cfg.cesFileStoreDir, 0, bytesDelta);
  }
  notifyFileEvent(server, "resize", name, sc2.size,
                  hexOf(sc2.owner_pubkey.data(), sc2.owner_pubkey.size()));
  return { CES_OK, sc2.size, bal };
}

void dispatchResize(std::shared_ptr<ReqCtx> ctx, ces::Bytes pre) {
  ces::Buffer buf(std::move(pre));
  uint64_t newSize = 0;
  std::string name;
  try {
    newSize = buf.get<uint64_t>();
    uint16_t nameLen = buf.get<uint16_t>();
    if (nameLen == 0 || nameLen > kMaxNameLen) {
      sendErrorAndLoop(ctx, CES_ERROR_BAD_NAME); return;
    }
    name = buf.getBytes<std::string>(nameLen);
  } catch (const std::out_of_range&) {
    sendErrorAndLoop(ctx, CES_ERROR_BAD_INPUT); return;
  }
  const auto& cfg = reqServer(ctx)->_config();
  ResizeOutcome out = resizeCore(
    reqServer(ctx), name, newSize, ctx->bound.boundPubkey.getHash(),
    signerBilling(ctx->bound.boundPubkey, ctx->reqNonce, ctx->reqSigHash,
                  static_cast<int64_t>(cfg.getFeeError())));
  if (out.status != CES_OK) { sendErrorAndLoop(ctx, out.status); return; }
  ces::Bytes resp;
  ces::Buffer::put<uint64_t>(resp, out.size);
  sendResponseAndLoop(ctx, CES_OK, std::move(resp));
}

// ---------------------------------------------------------------------------
// kv-file cores. Billing differs from the flat cores: the daily sweep
// (sweepKvRent, run from CesServer::dailyTaskTick) charges every cell its
// per-byte rent and erases zero-balance keys. Between two sweeps a PUT on a cell, an
// ERASE and a DELETE of the store charge it (settleCellRent). A PUT pays the
// per-KB write cost (feeFileWrite; 0 in the /s/ zone) and its deposit. Both are
// burned, and the cell header records the deposit. On growth it runs the cap/GC
// check (checkCapAndMaybeGc) -- there is no 15-min upfront rent on kv puts. Each
// verb that loads a closed store pays for the load (kvOpenPaidLocked). The
// sidecar `size` is an estimate of the disk use. The logkv store is accessed under the
// kv cache mutex; the ledger transaction is taken while holding it (no path takes
// the store-meta mutex then the kv mutex, so the brief store-meta acquisitions
// here cannot deadlock).
// ---------------------------------------------------------------------------

struct KvPutOutcome     { uint8_t status; uint64_t balance; uint64_t size; };
struct KvGetOutcome     { uint8_t status; ces::Bytes value; bool found; };
struct KvEraseOutcome   { uint8_t status; uint64_t size; };
struct KvIterOutcome    { uint8_t status; std::vector<ces::Bytes> keys; };
struct KvDepositOutcome { uint8_t status; uint64_t balance; };
struct KvStatOutcome    { uint8_t status; bool found; uint64_t size;
                          uint64_t balance; uint64_t ttlSecs; minx::Hash owner; };
struct KvRangeOutcome   { uint8_t status; ces::Bytes effectiveHi;
                          std::vector<ces::Bytes> keys;
                          std::vector<ces::Bytes> values; };

// Open the store of `name` for a verb. The load of a closed store holds up all other
// verbs, so this one first pays the read fee for its files, and for 4 KiB at least. In
// /s/ a load is free, as a READ is. Caller holds the kv mutex.
uint8_t kvOpenPaidLocked(CesServer* server, const std::string& name,
                         const L2Billing& bill, KvStore*& st) {
  const auto& cfg = server->_config();
  const auto cPath = resolveContentPath(cfg.cesFileStoreDir, name);
  uint64_t cost = 0;
  if (!isServerZone(name) && !server->fileHandler()->kv_->stores.contains(cPath.string()))
    cost = mulAmounts(kbCeil(std::max(kvFileBytes(cPath), kStoreBaseBytes)),
                      static_cast<uint64_t>(cfg.feeFileRead));
  if (cost > 0) {
    uint8_t rc = CES_ERROR_INTERNAL;
    server->_l2Transact([&](ces::LedgerTxn& t) {
      const L2ChargeResult c = bill(t, cost);
      rc = c.rc;
      if (c.duplicate) rc = CES_ERROR_WRONG_NONCE;   // a copy pays nothing
    });
    if (rc != CES_OK) return rc;
  }
  st = kvStoreOpenLocked(server, cfg.cesFileStoreDir, name);
  return st ? CES_OK : CES_ERROR_INTERNAL;
}

// Update a kv store's sidecar `size` -- its estimated disk use (live bytes or
// snapshot, whichever is larger, + current events log, floored at
// kStoreBaseBytes) -- and the matching global
// store meta, but only when that estimate has moved by at least
// kStoreBaseBytes since the last write, so ordinary ops write no sidecar.
// reservedBytes caches the last-written size (seeded from the sidecar on first
// touch) so the check needs no sidecar read and stays equal to the sidecar
// (global total == sum of sidecar sizes). Caller holds the kv mutex.
void kvRefreshQuotaLocked(CesServer* server, const std::string& dir,
                          const std::string& name, KvStore* st) {
  auto& cache = *server->fileHandler()->kv_;
  std::string key = resolveContentPath(dir, name).string();
  auto sPath = resolveSidecarPath(dir, name);

  auto rit = cache.reservedBytes.find(key);
  Sidecar sc{};
  bool haveSc = false;
  uint64_t reserved;
  if (rit == cache.reservedBytes.end()) {
    // First touch since open: seed the reservation from the persisted sidecar.
    if (!readSidecar(sPath, sc)) return;
    haveSc = true;
    reserved = sc.size;
    cache.reservedBytes[key] = reserved;
  } else {
    reserved = rit->second;
  }

  uint64_t live = cache.liveBytes[key];
  uint64_t estDisk = std::max<uint64_t>(
      kStoreBaseBytes,
      std::max(live, st->getSnapshotFileSize()) + st->getEventsFileSize());
  uint64_t diff = estDisk > reserved ? estDisk - reserved : reserved - estDisk;
  if (diff < kStoreBaseBytes) return;                      // immaterial: no write

  if (!haveSc && !readSidecar(sPath, sc)) return;
  sc.size = estDisk;
  sc.modified_us = std::max(sc.modified_us + 1, getMicrosSinceEpoch());
  if (!writeSidecar(sPath, sc)) return;
  if (!isServerZone(name)) {
    std::lock_guard<std::mutex> mlk(server->fileHandler()->storeMetaMutex_);
    adjustStoreMeta(server->fileHandler(), dir, 0,
        static_cast<int64_t>(estDisk) - static_cast<int64_t>(reserved));
  }
  cache.reservedBytes[key] = estDisk;
}

// Write the live data of a store into a new snapshot once its files, the log and
// the old snapshot, hold too many dead bytes. The log has every change already, so
// a save that fails (a full disk) fails no verb.
void kvCompact(KvStore* st, uint64_t live) {
  if (st->getSnapshotFileSize() + st->getEventsFileSize() <=
      live + std::max(live, kKvCompactFloorBytes))
    return;
  try {
    st->save(logkv::StoreSaveMode::syncSave);
  } catch (const std::exception& e) {
    LOGWARNING << "kv compaction failed, the log stays" << SVAR(e.what());
  }
}

// After a kv mutation: update the live byte counter (sizeDelta bytes, 0 for a
// deposit that only rewrites the fixed header), compact the events log if it has
// outgrown the live data, then update the sidecar disk-size estimate. Returns
// the new live size. Caller holds the kv mutex.
uint64_t kvOnMutationLocked(CesServer* server, const std::string& dir,
                            const std::string& name, KvStore* st, int64_t sizeDelta) {
  auto& cache = *server->fileHandler()->kv_;
  std::string key = resolveContentPath(dir, name).string();
  cache.mutationGen[key]++;
  uint64_t& lb = cache.liveBytes[key];
  if (sizeDelta < 0) {
    uint64_t d = static_cast<uint64_t>(-sizeDelta);
    lb = lb > d ? lb - d : 0;
  } else {
    lb += static_cast<uint64_t>(sizeDelta);
  }
  uint64_t live = lb;
  kvCompact(st, live);
  kvRefreshQuotaLocked(server, dir, name, st);
  if (sizeDelta > 0) cache.evictLocked();
  return live;
}

// The rent that a cell owes at `nowUs`, at the price `rate`.
uint64_t kvOwedRent(uint64_t bytes, int64_t feeRent, const KvCell& c,
                    uint64_t nowUs, const RentRate& rate) {
  if (nowUs <= c.lastChargedUs) return 0;
  return rentForIndexSpan(bytes, feeRent, rate.over(nowUs - c.lastChargedUs));
}

// The rent of a cell of `bytes` until `nowUs`, when a put or an erase ends its
// value before the daily sweep. Its prepaid balance pays, and the caller owes
// `unpaid`. Rent below one unit stays owed.
struct KvRent { uint64_t balance, chargedUs, unpaid; };
KvRent settleCellRent(CesServer* server, const std::string& name,
                      const KvCell& c, uint64_t bytes, uint64_t nowUs) {
  const uint64_t owed = isServerZone(name) ? 0
    : kvOwedRent(bytes, server->_config().feeFileRent, c, nowUs,
                 server->fileHandler()->kvRentRate(nowUs));
  if (owed == 0) return { c.balance, c.lastChargedUs, 0 };
  const uint64_t paid = std::min(owed, c.balance);
  return { c.balance - paid, nowUs, owed - paid };
}

uint64_t unpaidKeyRent(CesServer* server, const std::string& name) {
  if (isServerZone(name)) return 0;
  std::lock_guard<std::mutex> kvLk(server->fileHandler()->kv_->mutex);
  KvStore* st = kvStoreOpenLocked(server, server->_config().cesFileStoreDir, name);
  if (!st) return 0;   // a store that does not open can still be deleted
  const uint64_t now = getMicrosSinceEpoch();
  uint64_t unpaid = 0;
  for (auto& [key, stored] : st->getObjects()) {
    KvCell c{};
    if (kvCellParse(stored, c))
      unpaid = addAmounts(unpaid, settleCellRent(server, name, c,
                                                 key.size() + stored.size(), now).unpaid);
  }
  return unpaid;
}

// Store (or overwrite) a key's record, adding `deposit` to the cell's prepaid
// rent (burned to the server, recorded in the cell header). The funder pays a
// one-time write cost. An overwrite charges the rent of the old value, and keeps
// the rest of the cell balance, so funding survives content updates.
KvPutOutcome kvPutCore(CesServer* server, const std::string& name,
                       const ces::Bytes& key, const ces::Bytes& value,
                       const minx::Hash& caller, uint64_t deposit,
                       const L2Billing& bill) {
  if (key.empty() || key.size() > kMaxKvKeyLen) return { CES_ERROR_BAD_INPUT, 0, 0 };
  if (value.empty() || value.size() > kMaxWriteLen) return { CES_ERROR_BAD_INPUT, 0, 0 };
  uint8_t rc = validateCesFileName(name);
  if (rc != CES_OK) return { rc, 0, 0 };
  rc = FileHandler::checkPrivateZone(name, caller);
  if (rc != CES_OK) return { rc, 0, 0 };
  const auto& cfg = server->_config();
  auto sPath = resolveSidecarPath(cfg.cesFileStoreDir, name);
  Sidecar sc{};
  if (!readSidecar(sPath, sc)) return { CES_ERROR_FILE_NOT_FOUND, 0, 0 };
  if (sc.quarantined) return { CES_ERROR_FILE_NOT_FOUND, 0, 0 };
  if (!isKvBacked(sc.type)) return { CES_ERROR_BAD_INPUT, 0, 0 };
  if (!isOwnerMatch(sc.owner_pubkey, caller))
    return { CES_ERROR_NOT_OWNER, 0, 0 };

  const bool serverZone = isServerZone(name);
  logkv::Bytes k = toLogkvBytes(key);
  uint64_t now = getMicrosSinceEpoch();

  uint64_t cellBalance = 0, lastCharged = now, oldStored = 0, live = 0;
  uint64_t unpaidRent = 0;
  {
    std::lock_guard<std::mutex> kvLk(server->fileHandler()->kv_->mutex);
    KvStore* st = nullptr;
    rc = kvOpenPaidLocked(server, name, bill, st);
    if (rc != CES_OK) return { rc, 0, 0 };

    { auto it = st->find(k);
      if (it != st->end()) {
        oldStored = key.size() + it->second.size();
        KvCell c{};
        if (kvCellParse(it->second, c)) {
          const KvRent r = settleCellRent(server, name, c, oldStored, now);
          cellBalance = r.balance; lastCharged = r.chargedUs; unpaidRent = r.unpaid;
        }
      } }
    uint64_t newStored = key.size() + kKvHeaderLen + value.size();
    int64_t storedDelta = static_cast<int64_t>(newStored) - static_cast<int64_t>(oldStored);
    uint64_t grow = storedDelta > 0 ? static_cast<uint64_t>(storedDelta) : 0;

    const auto& cache = *server->fileHandler()->kv_;
    if (grow > 0 &&
        cache.openBytesLocked(resolveContentPath(cfg.cesFileStoreDir, name).string()) +
            grow > cache.maxOpenBytes)
      return { CES_ERROR_STORE_FULL, 0, 0 };
    if (grow > 0 && !serverZone) {
      std::lock_guard<std::mutex> mlk(server->fileHandler()->storeMetaMutex_);
      uint8_t capRc = checkCapAndMaybeGc(server, cfg.cesFileStoreDir, cfg.cesFileStoreMaxBytes,
                                         grow);
      if (capRc != CES_OK) return { capRc, 0, 0 };
    }
    uint64_t writeCost = serverZone ? 0 : kbCeil(value.size()) * uint64_t(cfg.feeFileWrite);

    uint8_t status = CES_ERROR_INTERNAL;
    bool duplicate = false;
    server->_l2Transact([&](ces::LedgerTxn& t) {
      L2ChargeResult c = bill(t, addAmounts(addAmounts(writeCost, unpaidRent), deposit));
      if (c.rc != CES_OK) { status = c.rc; return; }
      if (c.duplicate) { duplicate = true; status = CES_OK; return; }
      // The deposit is burned here (charged via bill, never credited to any
      // account), exactly like writeCost; the cell header below holds it as
      // prepaid rent.
      status = CES_OK;
    });
    if (status != CES_OK) return { status, 0, 0 };
    if (duplicate) return { CES_OK, cellBalance, sc.size };

    cellBalance = addAmounts(cellBalance, deposit);
    logkv::Bytes nv = kvCellBuild(cellBalance, lastCharged,
        reinterpret_cast<const char*>(value.data()), value.size());
    // The first change after a check takes the mark away. The next puts find none, and
    // write no sidecar for it.
    if (Sidecar cur{}; sc.checked_us != 0 && readSidecar(sPath, cur)) {
      markContentChanged(cur);
      writeSidecar(sPath, cur);
    }
    st->update(k, nv);
    st->flush(true);
    live = kvOnMutationLocked(server, cfg.cesFileStoreDir, name, st, storedDelta);
  }
  notifyFileEvent(server, "kv_put", name, live,
                  hexOf(sc.owner_pubkey.data(), sc.owner_pubkey.size()));
  return { CES_OK, cellBalance, live };
}

// The checks of each kv read. Reads the sidecar into `sc`. The KV state of a
// service and each store in /m/ are private to their owner, and any other kv
// file is public.
uint8_t kvReadGate(CesServer* server, const std::string& name,
                   const minx::Hash& caller, Sidecar& sc) {
  uint8_t rc = validateCesFileName(name);
  if (rc != CES_OK) return rc;
  // Before the file is read, so nobody learns which stores exist.
  if (isMailZone(name) && !ownMailPath(name, caller)) return CES_ERROR_NOT_OWNER;
  auto sPath = resolveSidecarPath(server->_config().cesFileStoreDir, name);
  if (!readSidecar(sPath, sc)) return CES_ERROR_FILE_NOT_FOUND;
  if (sc.quarantined) return CES_ERROR_FILE_NOT_FOUND;
  if (!isKvBacked(sc.type)) return CES_ERROR_BAD_INPUT;
  if (sc.type == kFileTypeService && !isOwnerMatch(sc.owner_pubkey, caller)) {
    return CES_ERROR_NOT_OWNER;
  }
  return CES_OK;
}

// Add `amount` to an existing key's prepaid rent. For plain kv files any signer
// may fund a key; for a kFileTypeService only the owner may (matches kvReadGate
// so non-owners cannot probe private service keys or cell balances).
// The amount is burned (charged to the signer, credited nowhere) and recorded
// in the cell header. The key must already exist.
KvDepositOutcome kvDepositCore(CesServer* server, const std::string& name,
                               const ces::Bytes& key, const minx::Hash& caller,
                               uint64_t amount, const L2Billing& bill) {
  if (key.empty() || key.size() > kMaxKvKeyLen) return { CES_ERROR_BAD_INPUT, 0 };
  // No key in /s/ pays rent, so credits there would pay for nothing.
  if (amount == 0 || isServerZone(name)) return { CES_ERROR_BAD_INPUT, 0 };
  const auto& cfg = server->_config();
  Sidecar sc{};
  uint8_t rc = kvReadGate(server, name, caller, sc);
  if (rc != CES_OK) return { rc, 0 };
  logkv::Bytes k = toLogkvBytes(key);

  std::lock_guard<std::mutex> kvLk(server->fileHandler()->kv_->mutex);
  KvStore* st = nullptr;
  rc = kvOpenPaidLocked(server, name, bill, st);
  if (rc != CES_OK) return { rc, 0 };
  auto it = st->find(k);
  if (it == st->end()) return { CES_ERROR_FILE_NOT_FOUND, 0 };
  KvCell c{};
  if (!kvCellParse(it->second, c)) return { CES_ERROR_INTERNAL, 0 };
  // Copy the user bytes before the update (c.user points into the stored value).
  const uint64_t funded = addAmounts(c.balance, amount);
  // The next sweep erases a key that cannot pay what it owes, so a deposit that does
  // not cover it takes nothing, as in depositCore.
  const uint64_t now = getMicrosSinceEpoch();
  const uint64_t owed = kvOwedRent(key.size() + it->second.size(), cfg.feeFileRent,
                                   c, now, server->fileHandler()->kvRentRate(now));
  if (owed > 0 && funded <= owed) return { CES_ERROR_INSUFFICIENT_BALANCE, 0 };
  // The log gets the full value again, as for a put.
  const uint64_t writeCost = kbCeil(c.userLen) * uint64_t(cfg.feeFileWrite);
  logkv::Bytes nv = kvCellBuild(funded, c.lastChargedUs, c.user, c.userLen);

  uint8_t status = CES_ERROR_INTERNAL;
  server->_l2Transact([&](ces::LedgerTxn& t) {
    L2ChargeResult ch = bill(t, addAmounts(amount, writeCost));
    if (ch.rc != CES_OK) { status = ch.rc; return; }
    // A copy gets no OK: the request can have paid for the load only.
    if (ch.duplicate) { status = CES_ERROR_WRONG_NONCE; return; }
    // Burned, not credited: the cell's prepaid-rent counter (updated below) is
    // the only record; there is no program account to hold it.
    status = CES_OK;
  });
  if (status != CES_OK) return { status, 0 };

  st->update(k, nv);
  st->flush(true);
  // A deposit rewrites only the fixed header, so the live size is unchanged;
  // still check compaction, since the rewrite appended to the events log.
  kvOnMutationLocked(server, cfg.cesFileStoreDir, name, st, 0);
  return { CES_OK, funded };
}

// Seconds that the prepaid rent of a cell lasts from now, at the multiplier of
// now. The sweep erases a cell with no balance at any price.
uint64_t kvCellTtlSecs(FileHandler* fh, uint64_t bytes, int64_t feeRent,
                       const KvCell& c, uint64_t nowUs) {
  if (c.balance == 0) return 0;
  if (feeRent <= 0 || bytes == 0) return kKvNoExpiry;
  const uint64_t owed = kvOwedRent(bytes, feeRent, c, nowUs, fh->kvRentRate(nowUs));
  if (owed >= c.balance) return 0;
  const __uint128_t secs = static_cast<__uint128_t>(c.balance - owed) *
                           (kUsecsPerDay / 1'000'000) * 10000u /
                           (static_cast<__uint128_t>(bytes) *
                            static_cast<uint64_t>(feeRent) * fh->rentBp());
  return static_cast<uint64_t>(std::min<__uint128_t>(secs, kKvNoExpiry - 1));
}

// Size, prepaid rent and time to live of one key. No value bytes, and no charge
// but for the load of a closed store.
KvStatOutcome kvStatCore(CesServer* server, const std::string& name,
                         const ces::Bytes& key, const minx::Hash& caller,
                         const L2Billing& bill) {
  if (key.empty() || key.size() > kMaxKvKeyLen)
    return { CES_ERROR_BAD_INPUT, false, 0, 0, 0, {} };
  const auto& cfg = server->_config();
  Sidecar sc{};
  uint8_t rc = kvReadGate(server, name, caller, sc);
  if (rc != CES_OK) return { rc, false, 0, 0, 0, {} };

  std::lock_guard<std::mutex> kvLk(server->fileHandler()->kv_->mutex);
  KvStore* st = nullptr;
  rc = kvOpenPaidLocked(server, name, bill, st);
  if (rc != CES_OK) return { rc, false, 0, 0, 0, {} };
  auto it = st->find(toLogkvBytes(key));
  if (it == st->end()) return { CES_OK, false, 0, 0, 0, {} };
  KvCell c{};
  if (!kvCellParse(it->second, c)) return { CES_ERROR_INTERNAL, false, 0, 0, 0, {} };
  minx::Hash owner;
  std::memcpy(owner.data(), sc.owner_pubkey.data(), 32);
  // The /s/ zone has no rent sweep.
  const uint64_t ttl = isServerZone(name)
    ? kKvNoExpiry
    : kvCellTtlSecs(server->fileHandler(), key.size() + it->second.size(),
                    cfg.feeFileRent, c, getMicrosSinceEpoch());
  return { CES_OK, true, c.userLen, c.balance, ttl, owner };
}

KvGetOutcome kvGetCore(CesServer* server, const std::string& name,
                       const ces::Bytes& key, const minx::Hash& caller,
                       const L2Billing& bill) {
  if (key.empty() || key.size() > kMaxKvKeyLen) return { CES_ERROR_BAD_INPUT, {}, false };
  Sidecar sc{};
  uint8_t rc = kvReadGate(server, name, caller, sc);
  if (rc != CES_OK) return { rc, {}, false };

  // A read of an open store is free here: the channel meters the bytes.
  std::lock_guard<std::mutex> kvLk(server->fileHandler()->kv_->mutex);
  KvStore* st = nullptr;
  rc = kvOpenPaidLocked(server, name, bill, st);
  if (rc != CES_OK) return { rc, {}, false };
  auto it = st->find(toLogkvBytes(key));
  if (it == st->end()) return { CES_OK, {}, false };
  KvCell c{};
  if (!kvCellParse(it->second, c)) return { CES_ERROR_INTERNAL, {}, false };
  ces::Bytes user(reinterpret_cast<const uint8_t*>(c.user),
                  reinterpret_cast<const uint8_t*>(c.user) + c.userLen);
  return { CES_OK, std::move(user), true };
}

KvEraseOutcome kvEraseCore(CesServer* server, const std::string& name,
                           const ces::Bytes& key, const minx::Hash& caller,
                           const L2Billing& bill) {
  if (key.empty() || key.size() > kMaxKvKeyLen) return { CES_ERROR_BAD_INPUT, 0 };
  uint8_t rc = validateCesFileName(name);
  if (rc != CES_OK) return { rc, 0 };
  rc = FileHandler::checkPrivateZone(name, caller);
  if (rc != CES_OK) return { rc, 0 };
  const auto& cfg = server->_config();
  auto sPath = resolveSidecarPath(cfg.cesFileStoreDir, name);
  Sidecar sc{};
  if (!readSidecar(sPath, sc)) return { CES_ERROR_FILE_NOT_FOUND, 0 };
  if (sc.quarantined) return { CES_ERROR_FILE_NOT_FOUND, 0 };
  if (!isKvBacked(sc.type)) return { CES_ERROR_BAD_INPUT, 0 };
  if (!isOwnerMatch(sc.owner_pubkey, caller))
    return { CES_ERROR_NOT_OWNER, 0 };
  uint64_t live = 0;
  {
    std::lock_guard<std::mutex> kvLk(server->fileHandler()->kv_->mutex);
    KvStore* st = nullptr;
    rc = kvOpenPaidLocked(server, name, bill, st);
    if (rc != CES_OK) return { rc, 0 };
    logkv::Bytes k = toLogkvBytes(key);
    auto it = st->find(k);
    if (it != st->end()) {
      uint64_t oldStored = key.size() + it->second.size();
      KvCell c{};
      const uint64_t unpaid = kvCellParse(it->second, c)
        ? settleCellRent(server, name, c, oldStored, getMicrosSinceEpoch()).unpaid : 0;
      if (unpaid > 0) {
        uint8_t status = CES_ERROR_INTERNAL;
        server->_l2Transact([&](ces::LedgerTxn& t) { status = bill(t, unpaid).rc; });
        if (status != CES_OK) return { status, 0 };
      }
      st->erase(k); st->flush(true);
      live = kvOnMutationLocked(server, cfg.cesFileStoreDir, name, st,
                                -static_cast<int64_t>(oldStored));
    } else {
      live = server->fileHandler()->kv_->liveBytes[
          resolveContentPath(cfg.cesFileStoreDir, name).string()];
    }
  }
  // The cell's prepaid rent was burned at deposit, so erase forfeits nothing to
  // reclaim; kvOnMutationLocked updates the live counter and the sidecar size.
  return { CES_OK, live };
}

// The keys, in order. With `maxBytes` above 0 the list stops at the first key
// that is past this many bytes (2 and its length for each key). The caller
// refuses such an answer, so the rest of a large store is not copied for it.
KvIterOutcome kvIterCore(CesServer* server, const std::string& name,
                         const minx::Hash& caller, const L2Billing& bill,
                         uint64_t maxBytes) {
  Sidecar sc{};
  uint8_t rc = kvReadGate(server, name, caller, sc);
  if (rc != CES_OK) return { rc, {} };

  std::lock_guard<std::mutex> kvLk(server->fileHandler()->kv_->mutex);
  KvStore* st = nullptr;
  rc = kvOpenPaidLocked(server, name, bill, st);
  if (rc != CES_OK) return { rc, {} };
  std::vector<ces::Bytes> keys;
  uint64_t bytes = 0;
  for (auto& kv : st->getObjects()) {
    keys.push_back(fromLogkvBytes(kv.first));
    bytes += 2 + kv.first.size();
    if (maxBytes > 0 && bytes > maxBytes) break;
  }
  return { CES_OK, std::move(keys) };
}

// Ordered range scan: return sorted (key, value) pairs in [lo, hi) up to a byte
// budget and a number of entries (0 = no limit), with the effective upper bound
// covered. lo empty = start of store; hi empty = end of store. effectiveHi == hi means the whole range was
// delivered; effectiveHi < hi is the next undelivered key (resume point), so
// the caller continues with range(effectiveHi, hi). At least one in-range pair
// is always returned so a lone oversized value cannot stall a scan. Read-only,
// and free while the store is open (the channel meters the bytes).
KvRangeOutcome kvRangeCore(CesServer* server, const std::string& name,
                           const ces::Bytes& lo, const ces::Bytes& hi,
                           uint64_t maxBytes, uint32_t maxEntries,
                           const minx::Hash& caller, const L2Billing& bill) {
  Sidecar sc{};
  uint8_t rc = kvReadGate(server, name, caller, sc);
  if (rc != CES_OK) return { rc, {}, {}, {} };

  if (maxBytes == 0 || maxBytes > kKvRangeMaxBytes) maxBytes = kKvRangeMaxBytes;
  const bool hasHi = !hi.empty();
  logkv::Bytes hiB = toLogkvBytes(hi);

  std::lock_guard<std::mutex> kvLk(server->fileHandler()->kv_->mutex);
  KvStore* st = nullptr;
  rc = kvOpenPaidLocked(server, name, bill, st);
  if (rc != CES_OK) return { rc, {}, {}, {} };
  auto& m = st->getObjects();

  KvRangeOutcome out{}; out.status = CES_OK;
  out.effectiveHi = hi;                       // default: whole range delivered
  uint64_t used = 0;
  auto less = m.key_comp();                   // the map's unsigned-byte order
  auto it = lo.empty() ? m.begin() : m.lower_bound(toLogkvBytes(lo));
  for (; it != m.end(); ++it) {
    if (hasHi && !less(it->first, hiB)) break; // reached hi (same order as the map)
    KvCell c{};
    if (!kvCellParse(it->second, c)) continue;
    uint64_t entryBytes = it->first.size() + c.userLen;
    const bool full = used + entryBytes > maxBytes ||
                      (maxEntries > 0 && out.keys.size() >= maxEntries);
    if (!out.keys.empty() && full) {
      out.effectiveHi = fromLogkvBytes(it->first);  // truncated: resume here
      return out;
    }
    out.keys.push_back(fromLogkvBytes(it->first));
    out.values.emplace_back(reinterpret_cast<const uint8_t*>(c.user),
                            reinterpret_cast<const uint8_t*>(c.user) + c.userLen);
    used += entryBytes;
  }
  return out;                                 // ran to hi or end of store
}

// Wire KV_DEPOSIT: a bound signer funds a key in a kv-store directly. Any
// signer, no owner check. Preamble: u64 amount, u16 key_len, key, u16 name_len,
// name. Defined here, after kvDepositCore, so KvDepositOutcome is in scope; the
// serve switch reaches it through the forward declaration above.
void dispatchKvDeposit(std::shared_ptr<ReqCtx> ctx, ces::Bytes pre) {
  ces::Buffer buf(std::move(pre));
  uint64_t amount = 0;
  ces::Bytes key;
  std::string name;
  try {
    amount = buf.get<uint64_t>();
    uint16_t klen = buf.get<uint16_t>();
    if (klen == 0 || klen > kMaxKvKeyLen) {
      sendErrorAndLoop(ctx, CES_ERROR_BAD_INPUT); return;
    }
    key = buf.getBytes<ces::Bytes>(klen);
    uint16_t nameLen = buf.get<uint16_t>();
    if (nameLen == 0 || nameLen > kMaxNameLen) {
      sendErrorAndLoop(ctx, CES_ERROR_BAD_NAME); return;
    }
    name = buf.getBytes<std::string>(nameLen);
  } catch (const std::out_of_range&) {
    sendErrorAndLoop(ctx, CES_ERROR_BAD_INPUT); return;
  }
  const auto& cfg = reqServer(ctx)->_config();
  // kvDepositCore touches logkv, which throws on a disk error. The CesPlex
  // dispatch path does not catch, so contain it here (other file dispatchers
  // use error codes and never throw).
  KvDepositOutcome out{};
  try {
    out = kvDepositCore(
      reqServer(ctx), name, key, ctx->bound.boundPubkey.getHash(), amount,
      signerBilling(ctx->bound.boundPubkey, ctx->reqNonce, ctx->reqSigHash,
                    static_cast<int64_t>(cfg.getFeeError())));
  } catch (...) {
    sendErrorAndLoop(ctx, CES_ERROR_INTERNAL); return;
  }
  if (out.status != CES_OK) { sendErrorAndLoop(ctx, out.status); return; }
  ces::Bytes resp;
  ces::Buffer::put<uint64_t>(resp, out.balance);
  sendResponseAndLoop(ctx, CES_OK, std::move(resp));
}

// ---------------------------------------------------------------------------
// Rent + reconciliation (called from CesServer)
// ---------------------------------------------------------------------------

}  // namespace

struct StoreWalk {
  std::error_code ec;
  std::filesystem::recursive_directory_iterator it;
  uint64_t freed = 0;   // bytes, by the GC pass

  // A directory that the server may not open, such as the `lost+found` of a
  // volume, must not end the walk.
  explicit StoreWalk(const std::filesystem::path& root)
      : it(root, std::filesystem::directory_options::skip_permission_denied, ec) {}

  bool done() const {
    return ec || it == std::filesystem::recursive_directory_iterator();
  }

  // Visit the next entries until the time is over, and one at least. `visit` gets
  // the paths of the sidecar and of the content, and the sidecar. It, and the work
  // between two calls, can remove files and directories.
  template <class Visit>
  void step(std::chrono::steady_clock::time_point until, Visit&& visit) {
    const std::string suffix = kSidecarSuffix;
    while (!done()) {
      const std::filesystem::path p = it->path();
      const std::string fn = p.filename().string();
      std::error_code dec;
      // The iterator ends when it cannot open a directory that is gone.
      if (it->is_directory(dec) && !std::filesystem::exists(p, dec))
        it.disable_recursion_pending();
      Sidecar s{};
      if (fn.size() > suffix.size() && fn.ends_with(suffix) &&
          it->is_regular_file(dec) && readSidecar(p, s)) {
        // Content path = sidecar path minus the ".sidecar.toml" suffix.
        std::filesystem::path content = p;
        content.replace_filename(fn.substr(0, fn.size() - suffix.size()));
        visit(p, content, s);
      }
      it.increment(ec);
      if (std::chrono::steady_clock::now() >= until) break;
    }
    if (ec) { LOGWARNING << "file store walk ended early" << SVAR(ec.message()); }
  }
};

namespace {

void walkFileStore(const std::filesystem::path& root,
                   const std::function<void(
                     const std::filesystem::path& /*sidecarPath*/,
                     const std::filesystem::path& /*contentPath*/,
                     Sidecar&)>& visitor) {
  std::error_code ec;
  if (!std::filesystem::exists(root, ec)) return;
  StoreWalk(root).step(std::chrono::steady_clock::time_point::max(), visitor);
}

void touchFilesInTheWay(CesServer* server, const std::string& name) {
  const auto& cfg = server->_config();
  const std::string& dir = cfg.cesFileStoreDir;
  bool stays = false;
  const auto touch = [&](const std::filesystem::path& sPath,
                         const std::filesystem::path& cPath, Sidecar& sc) {
    stays = sc.quarantined ||
            chargeRentOrDelete(server, cPath, sPath, sc, cfg.feeFileRent, dir);
  };
  for (size_t end = 0; end != std::string::npos;) {
    end = name.find('/', end + 1);
    const std::string path = name.substr(0, end);
    const auto sPath = resolveSidecarPath(dir, path);
    Sidecar sc{};
    if (readSidecar(sPath, sc)) touch(sPath, resolveContentPath(dir, path), sc);
  }
  if (stays) return;
  std::error_code ec;
  const auto root = resolveContentPath(dir, name);
  if (!std::filesystem::is_directory(root, ec)) return;
  const auto until =
      std::chrono::steady_clock::now() + server->fileHandler()->gcFirstTurn_;
  StoreWalk walk(root);
  while (!walk.done() && !stays && std::chrono::steady_clock::now() < until)
    walk.step({}, touch);
}

// One turn of the GC pass that runs (FileHandler::gcWalk_). Removes each file that
// cannot pay its rent. A turn that throws ends the pass. The caller holds the
// store-meta mutex.
void gcTurn(CesServer* server, std::chrono::milliseconds length) {
  FileHandler* fh = server->fileHandler();
  const std::string& dir = server->_config().cesFileStoreDir;
  const int64_t feeRent = server->_config().feeFileRent;
  std::unique_ptr<StoreWalk> walk = std::move(fh->gcWalk_);
  int64_t files_delta = 0;
  int64_t bytes_delta = 0;
  uint64_t now = getMicrosSinceEpoch();
  const uint64_t indexNow = fh->rentIndex();
  walk->step(std::chrono::steady_clock::now() + length,
    [&](const std::filesystem::path& sp,
        const std::filesystem::path& cp, Sidecar& s) {
      // /s/ files are exempt from rent-based GC - unmetered by
      // definition. A kv file owes no whole-file rent (sweepKvRent removes
      // an empty one).
      if (isServerZone(s.name)) return;
      if (s.type == kFileTypeKv) return;
      // Skip paths currently locked by an active mutation or reserved-zone READ/STAT
      // and re-read sidecar under lock so GC never races with an in-flight commit or rescue.
      SealPathGuard gcGuard(fh, s.name, /*acquire=*/true);
      if (!gcGuard.locked) return;
      if (!readSidecar(sp, s)) return;
      // The same price as the rent charge (owedRentOf), and the credits
      // that a call in flight holds for the account count as its own.
      // Flat quarantined files past quarantine_ttl_hours are also reaped
      // (with remaining prepaid balance refunded to owner). A kv-backed file
      // past that time is reaped in sweepQuarantine().
      // The store-meta mutex is held, so the kv mutex is not taken here. The
      // cached handle of a removed service is closed by kvStoreOpenLocked or
      // createCore.
      const bool ttlDead = (s.type == kFileTypeFlat) &&
                           isQuarantineTtlExpired(s, now, server);
      uint64_t owed = owedRentOf(s, feeRent, now, indexNow);
      const bool rentDead = owed > 0 && !coveredWithHold(server, s, owed);
      const bool reservedBanned = s.quarantined && isReservedPublicPath(s.name);
      // For quarantined /p/cas/ and /p/key/ ban records whose rent ran out before
      // quarantineTtlHours: reclaim the content bytes immediately so banned files
      // hold zero store space, while keeping the sidecar ban stub until ttlDead.
      if (!ttlDead && reservedBanned && rentDead && s.size > 0) {
        std::error_code rmec;
        std::filesystem::remove(cp, rmec);
        const uint64_t freed = s.size;
        s.size = 0;
        writeSidecar(sp, s);
        walk->freed += freed;
        bytes_delta -= static_cast<int64_t>(freed);
        return;
      }
      if (ttlDead || (!reservedBanned && rentDead)) {
        if (ttlDead) refundProgramAccountToOwner(server, s);
        // Dead. Delete content + sidecar. Best-effort rmdir of
        // empty parents.
        std::error_code ec;
        if (isKvBacked(s.type)) std::filesystem::remove_all(cp, ec);
        else                    std::filesystem::remove(cp, ec);
        std::filesystem::remove(sp, ec);
        unindexFile(fh, s.name);
        {
          std::lock_guard qlk(fh->quarantineIndexMutex_);
          fh->quarantinedFiles_.erase(s.name);
        }
        std::filesystem::path p = cp.parent_path();
        std::filesystem::path base = dir;
        while (p != base) {
          std::error_code rmec;
          if (!std::filesystem::remove(p, rmec)) break;
          p = p.parent_path();
        }
        walk->freed += storeBytesOf(s);
        files_delta -= 1;
        bytes_delta -= static_cast<int64_t>(storeBytesOf(s));
        notifyDeletion(server, s.name);
        notifyFileEvent(server, "delete", s.name, s.size,
                        hexOf(s.owner_pubkey.data(), s.owner_pubkey.size()));
      }
      // Live files: leave alone. Their rent advances on next touch.
    });
  if (files_delta != 0 || bytes_delta != 0)
    adjustStoreMeta(fh, dir, files_delta, bytes_delta);
  if (walk->done())
    LOGINFO << "file-store: GC done" << VAR(walk->freed);
  else
    fh->gcWalk_ = std::move(walk);
}

uint8_t checkCapAndMaybeGc(CesServer* server,
                           const std::string& dir,
                           uint64_t cap,
                           uint64_t addBytes) {
  StoreMeta m;
  auto metaP = storeMetaPath(dir);
  readStoreMeta(metaP, m);
  if (m.total_bytes + addBytes <= cap) return CES_OK;
  FileHandler* fh = server->fileHandler();
  if (fh->gcWalk_) return CES_ERROR_STORE_FULL;   // a pass runs already
  uint64_t now = getMicrosSinceEpoch();
  if (m.last_gc_us != 0 && now - m.last_gc_us < kGcDebounceUs) {
    return CES_ERROR_STORE_FULL;
  }
  uint64_t need = (m.total_bytes + addBytes) - cap;
  LOGINFO << "file-store: JIT GC" << VAR(need);
  fh->gcWalk_ = std::make_unique<StoreWalk>(dir);
  gcTurn(server, fh->gcFirstTurn_);
  readStoreMeta(metaP, m);
  m.last_gc_us = now;
  writeStoreMeta(fh, metaP, m);
  if (fh->gcWalk_) fh->postGcTurn();
  if (m.total_bytes + addBytes > cap) return CES_ERROR_STORE_FULL;
  return CES_OK;
}

// In-process verb execution (cross-handler path). Parallel to dispatch* but
// takes an already-authorized owner pubkey: no wire I/O, sig verify, nonce, or
// dedup. Wire fees still apply, paid from req.sourceName's file_balance (the
// program's wallet), not the owner's account. Each exec* completes by calling
// cb(resp) on cbEx; the only strand hop is the /f/-zone ownership check on CREATE.

// In-process (exec) adapters: the same verb cores as the session path, billed to
// the source file's program account instead of a network signer. The source
// charge is two parts: resolveSourceForBilling (rent-roll the source off-strand
// -> its program pubkey) and sourceBilling (debit it inside the core's
// transaction). A verb that the source cannot pay fails, and the source stays:
// only its rent and its compute fees end it. /s/ sources are unmetered.
uint8_t resolveSourceForBilling(CesServer* server, const std::string& sourceName,
                                minx::Hash& outProg, bool& outMetered) {
  outMetered = false;
  if (isServerZone(sourceName)) return CES_OK;          // /s/ unmetered
  if (sourceName.empty()) return CES_ERROR_INTERNAL;    // compute must set it
  const auto& cfg = server->_config();
  auto sPath = resolveSidecarPath(cfg.cesFileStoreDir, sourceName);
  auto cPath = resolveContentPath(cfg.cesFileStoreDir, sourceName);
  Sidecar sc{};
  if (!readSidecar(sPath, sc)) return CES_ERROR_FILE_NOT_FOUND;
  if (sc.quarantined) return CES_ERROR_FILE_NOT_FOUND;
  if (!chargeRentOrDelete(server, cPath, sPath, sc, cfg.feeFileRent, cfg.cesFileStoreDir))
    return CES_ERROR_FILE_NOT_FOUND;
  std::memcpy(outProg.data(), sc.program_pubkey.data(), 32);
  outMetered = true;
  return CES_OK;
}

bool isServiceFile(CesServer* server, const std::string& name) {
  Sidecar sc{};
  return !name.empty() &&
         readSidecar(resolveSidecarPath(server->_config().cesFileStoreDir, name), sc) &&
         sc.type == kFileTypeService;
}

inline L2Billing sourceBilling(minx::Hash sourceProg, bool metered) {
  return [sourceProg, metered]
         (ces::LedgerTxn& t, uint64_t cost) -> L2ChargeResult {
    if (!metered) return { CES_OK, false, false };     // /s/ unmetered
    if (!t.debitAccount(sourceProg, cost))
      return { CES_ERROR_INSUFFICIENT_BALANCE, false };
    return { CES_OK, false };
  };
}

// Account billing: `payer` pays `cost` from its ledger account. No dedup (the
// in-process caller made one request).
inline L2Billing accountBilling(minx::Hash payer) {
  return [payer](ces::LedgerTxn& t, uint64_t cost) -> L2ChargeResult {
    if (cost == 0) return { CES_OK, false };
    if (!t.debitAccount(payer, cost))
      return { CES_ERROR_INSUFFICIENT_BALANCE, false };
    return { CES_OK, false };
  };
}

inline L2Billing noBilling() {
  return [](ces::LedgerTxn&, uint64_t) -> L2ChargeResult { return { CES_OK, false, false }; };
}

inline minx::Hash hashOf(const std::array<uint8_t, 32>& a) {
  minx::Hash h{}; std::memcpy(h.data(), a.data(), 32); return h;
}

L2Billing serviceAboveReserveBilling(CesServer* server,
                                     const std::string& sourceName,
                                     L2Billing bill, minx::Hash srcProg,
                                     bool metered) {
  // A service pays only the credits above the reserve for its shell rent.
  const uint64_t reserve =
    metered && isServiceFile(server, sourceName)
      ? server->fileHandler()->serviceComputeReserve() : 0;
  if (reserve == 0) return bill;
  return [bill = std::move(bill), srcProg, reserve](
             ces::LedgerTxn& t, uint64_t cost) -> L2ChargeResult {
    if (cost == 0) return bill(t, cost);
    const int64_t bal = t.balance(srcProg);
    if (static_cast<__uint128_t>(bal > 0 ? bal : 0) <
          static_cast<__uint128_t>(cost) + reserve)
      return { CES_ERROR_INSUFFICIENT_BALANCE, false };
    return bill(t, cost);
  };
}

// Resolve source, run the verb core with source billing, post the FileExecResp.
template <typename Fn>
void execWithSource(CesServer* server, const FileExecReq& req,
                    std::function<void(FileExecResp)> cb,
                    boost::asio::any_io_executor cbEx, Fn&& run) {
  if (req.payByAccount) {
    // The account pays and takes the refunds.
    minx::Hash payer = hashOf(req.payerAccount);
    FileExecResp r = run(accountBilling(payer), payer, true);
    boost::asio::post(cbEx, [cb = std::move(cb), r = std::move(r)]() mutable {
      cb(std::move(r));
    });
    return;
  }
  minx::Hash srcProg{}; bool metered = false;
  uint8_t srcRc = resolveSourceForBilling(server, req.sourceName, srcProg, metered);
  if (srcRc != CES_OK) {
    FileExecResp r; r.status = srcRc;
    boost::asio::post(cbEx, [cb, r]() { cb(r); }); return;
  }
  L2Billing bill = serviceAboveReserveBilling(
    server, req.sourceName, sourceBilling(srcProg, metered), srcProg, metered);
  FileExecResp r = run(std::move(bill), srcProg, metered);
  boost::asio::post(cbEx, [cb = std::move(cb), r = std::move(r)]() mutable {
    cb(std::move(r));
  });
}

void execStat(CesServer* server, FileExecReq req,
              std::function<void(FileExecResp)> cb,
              boost::asio::any_io_executor cbEx) {
  // STAT is free for the in-process caller (no source charge).
  const minx::Hash owner = hashOf(req.ownerPubkey);
  StatOutcome out = statCore(server, req.name, noBilling(), req.ownPrivate ? &owner : nullptr);
  FileExecResp r; r.status = out.status;
  if (out.status == CES_OK) {
    r.ownerPubkey = out.owner;
    r.fileBalance = out.fileBalance;
    r.pricePerKb = out.price;
    r.size = out.size;
    r.createdUs = out.createdUs;
    r.modifiedUs = out.modifiedUs;
  }
  boost::asio::post(cbEx, [cb, r]() { cb(r); });
}

void execRead(CesServer* server, FileExecReq req,
              std::function<void(FileExecResp)> cb,
              boost::asio::any_io_executor cbEx) {
  execWithSource(server, req, cb, cbEx, [&](L2Billing bill, minx::Hash, bool) -> FileExecResp {
    ReadOutcome out = readCore(server, req.name, req.offset, req.length,
                               hashOf(req.ownerPubkey), bill, req.ownPrivate,
                               req.maxPricePerKb);
    FileExecResp r; r.status = out.status;
    if (out.status == CES_OK) r.data = std::move(out.data);
    return r;
  });
}

void execSetPrice(CesServer* server, FileExecReq req,
                  std::function<void(FileExecResp)> cb,
                  boost::asio::any_io_executor cbEx) {
  execWithSource(server, req, cb, cbEx, [&](L2Billing bill, minx::Hash, bool) -> FileExecResp {
    SetPriceOutcome out = setPriceCore(server, req.name, req.pricePerKb,
                                       hashOf(req.ownerPubkey), bill);
    FileExecResp r; r.status = out.status; r.pricePerKb = out.price;
    return r;
  });
}

void execWrite(CesServer* server, FileExecReq req,
               std::function<void(FileExecResp)> cb,
               boost::asio::any_io_executor cbEx) {
  execWithSource(server, req, cb, cbEx,
    [&](L2Billing bill, minx::Hash, bool) -> FileExecResp {
      WriteOutcome out = writeCore(server, req.name, req.offset, req.body,
                                   hashOf(req.ownerPubkey), bill);
      FileExecResp r; r.status = out.status; r.fileBalance = out.balance;
      return r;
    });
}

void execDeposit(CesServer* server, FileExecReq req,
                 std::function<void(FileExecResp)> cb,
                 boost::asio::any_io_executor cbEx) {
  execWithSource(server, req, cb, cbEx, [&](L2Billing bill, minx::Hash, bool) -> FileExecResp {
    DepositOutcome out = depositCore(server, req.name, req.amount,
                                     hashOf(req.ownerPubkey), bill);
    FileExecResp r; r.status = out.status; r.fileBalance = out.balance;
    return r;
  });
}

void execWithdraw(CesServer* server, FileExecReq req,
                  std::function<void(FileExecResp)> cb,
                  boost::asio::any_io_executor cbEx) {
  execWithSource(server, req, cb, cbEx,
    [&](L2Billing bill, minx::Hash srcProg, bool metered) -> FileExecResp {
      // Withdrawn amount returns to the source program account (burned if /s/).
      std::optional<minx::Hash> dest =
        metered ? std::optional<minx::Hash>(srcProg) : std::nullopt;
      WithdrawOutcome out = withdrawCore(server, req.name, req.amount,
                                         hashOf(req.ownerPubkey), dest, bill);
      FileExecResp r; r.status = out.status; r.fileBalance = out.balance;
      return r;
    });
}

void execDelete(CesServer* server, FileExecReq req,
                std::function<void(FileExecResp)> cb,
                boost::asio::any_io_executor cbEx) {
  execWithSource(server, req, cb, cbEx,
    [&](L2Billing bill, minx::Hash srcProg, bool metered) -> FileExecResp {
      // Refund returns to the source program account (burned if /s/). When the
      // file is the source, that account goes with it, so the owner gets the
      // refund, as on the wire.
      std::optional<minx::Hash> dest =
        metered ? std::optional<minx::Hash>(srcProg) : std::nullopt;
      if (metered && req.name == req.sourceName) dest = hashOf(req.ownerPubkey);
      DeleteOutcome out = deleteCore(server, req.name, hashOf(req.ownerPubkey),
                                     dest, bill);
      FileExecResp r; r.status = out.status; r.refunded = out.refunded;
      return r;
    });
}

void execResize(CesServer* server, FileExecReq req,
                std::function<void(FileExecResp)> cb,
                boost::asio::any_io_executor cbEx) {
  execWithSource(server, req, cb, cbEx,
    [&](L2Billing bill, minx::Hash, bool) -> FileExecResp {
      ResizeOutcome out = resizeCore(server, req.name, req.size,
                                     hashOf(req.ownerPubkey), bill);
      FileExecResp r; r.status = out.status; r.fileBalance = out.balance;
      r.size = out.size;
      return r;
    });
}

void execAppend(CesServer* server, FileExecReq req,
                std::function<void(FileExecResp)> cb,
                boost::asio::any_io_executor cbEx) {
  execWithSource(server, req, cb, cbEx,
    [&](L2Billing bill, minx::Hash, bool) -> FileExecResp {
      AppendOutcome out = appendCore(server, req.name, req.body,
                                     hashOf(req.ownerPubkey), bill);
      FileExecResp r; r.status = out.status; r.fileBalance = out.balance;
      r.size = out.size;
      return r;
    });
}

void execCreate(CesServer* server, FileExecReq req,
                std::function<void(FileExecResp)> cb,
                boost::asio::any_io_executor cbEx) {
  if (req.size == 0 || req.size > kMaxFileSize) {
    FileExecResp r; r.status = CES_ERROR_BAD_INPUT;
    boost::asio::post(cbEx, [cb, r]() { cb(r); }); return;
  }
  uint8_t rc = validateCesFileName(req.name);
  if (rc != CES_OK) {
    FileExecResp r; r.status = rc;
    boost::asio::post(cbEx, [cb, r]() { cb(r); }); return;
  }
  std::array<uint8_t, 32> signerKey = req.ownerPubkey;
  std::string nameCopy = req.name;
  auto finish = [server, cb, cbEx, req = std::move(req)](uint8_t zoneRc) mutable {
    if (zoneRc != CES_OK) {
      FileExecResp r; r.status = zoneRc;
      boost::asio::post(cbEx, [cb, r]() { cb(r); }); return;
    }
    minx::Hash srcProg{}; bool metered = false;
    uint8_t srcRc = resolveSourceForBilling(server, req.sourceName, srcProg, metered);
    if (srcRc != CES_OK) {
      FileExecResp r; r.status = srcRc;
      boost::asio::post(cbEx, [cb, r]() { cb(r); }); return;
    }
    L2Billing bill = serviceAboveReserveBilling(
      server, req.sourceName, sourceBilling(srcProg, metered), srcProg, metered);
    CreateOutcome out = createCore(
      server, req.name, req.size, req.pricePerKb, req.initialDeposit,
      hashOf(req.ownerPubkey), bill, metered ? &srcProg : nullptr);
    FileExecResp r; r.status = out.status; r.fileBalance = out.fileBalance;
    boost::asio::post(cbEx, [cb, r]() { cb(r); });
  };
  checkZoneOwnership(server, nameCopy, signerKey, cbEx, std::move(finish));
}

void execKvPut(CesServer* server, FileExecReq req,
               std::function<void(FileExecResp)> cb,
               boost::asio::any_io_executor cbEx) {
  execWithSource(server, req, cb, cbEx,
    [&](L2Billing bill, minx::Hash, bool) -> FileExecResp {
      KvPutOutcome out = kvPutCore(server, req.name, req.key, req.value,
                                   hashOf(req.ownerPubkey), req.amount, bill);
      FileExecResp r; r.status = out.status; r.fileBalance = out.balance;
      r.size = out.size; return r;
    });
}

void execKvDeposit(CesServer* server, FileExecReq req,
                   std::function<void(FileExecResp)> cb,
                   boost::asio::any_io_executor cbEx) {
  execWithSource(server, req, cb, cbEx,
    [&](L2Billing bill, minx::Hash, bool) -> FileExecResp {
      KvDepositOutcome out = kvDepositCore(server, req.name, req.key,
                                           hashOf(req.ownerPubkey),
                                           req.amount, bill);
      FileExecResp r; r.status = out.status; r.fileBalance = out.balance;
      return r;
    });
}

void execKvStat(CesServer* server, FileExecReq req,
                std::function<void(FileExecResp)> cb,
                boost::asio::any_io_executor cbEx) {
  auto run = [&](L2Billing bill, minx::Hash, bool) -> FileExecResp {
    KvStatOutcome out = kvStatCore(server, req.name, req.key,
                                   hashOf(req.ownerPubkey), bill);
    FileExecResp r; r.status = out.status; r.found = out.found;
    r.size = out.size; r.fileBalance = out.balance; r.ttlSecs = out.ttlSecs;
    std::memcpy(r.ownerPubkey.data(), out.owner.data(), 32);
    return r;
  };
  // KV_STAT is free for the in-process caller (no source rent roll or sidecar
  // rewrite), matching execStat. Only a load costs. So the first run can pay
  // nothing, and for a closed store the source pays in a second one.
  FileExecResp r = run([](ces::LedgerTxn&, uint64_t) -> L2ChargeResult {
    return { CES_ERROR_INSUFFICIENT_BALANCE, false };
  }, {}, false);
  if (r.status == CES_ERROR_INSUFFICIENT_BALANCE) {
    execWithSource(server, req, std::move(cb), cbEx, run);
    return;
  }
  boost::asio::post(cbEx, [cb = std::move(cb), r = std::move(r)]() mutable {
    cb(std::move(r));
  });
}

void execKvGet(CesServer* server, FileExecReq req,
               std::function<void(FileExecResp)> cb,
               boost::asio::any_io_executor cbEx) {
  execWithSource(server, req, cb, cbEx,
    [&](L2Billing bill, minx::Hash, bool) -> FileExecResp {
      KvGetOutcome out = kvGetCore(server, req.name, req.key,
                                   hashOf(req.ownerPubkey), bill);
      FileExecResp r; r.status = out.status; r.value = std::move(out.value);
      r.found = out.found; return r;
    });
}

void execKvErase(CesServer* server, FileExecReq req,
                 std::function<void(FileExecResp)> cb,
                 boost::asio::any_io_executor cbEx) {
  execWithSource(server, req, cb, cbEx,
    [&](L2Billing bill, minx::Hash, bool) -> FileExecResp {
      KvEraseOutcome out = kvEraseCore(server, req.name, req.key,
                                       hashOf(req.ownerPubkey), bill);
      FileExecResp r; r.status = out.status; r.size = out.size; return r;
    });
}

void execKvIter(CesServer* server, FileExecReq req,
                std::function<void(FileExecResp)> cb,
                boost::asio::any_io_executor cbEx) {
  execWithSource(server, req, cb, cbEx,
    [&](L2Billing bill, minx::Hash, bool) -> FileExecResp {
      KvIterOutcome out = kvIterCore(server, req.name,
                                     hashOf(req.ownerPubkey), bill, req.amount);
      FileExecResp r; r.status = out.status; r.keys = std::move(out.keys); return r;
    });
}

void execKvRange(CesServer* server, FileExecReq req,
                 std::function<void(FileExecResp)> cb,
                 boost::asio::any_io_executor cbEx) {
  execWithSource(server, req, cb, cbEx,
    [&](L2Billing bill, minx::Hash, bool) -> FileExecResp {
      KvRangeOutcome out = kvRangeCore(server, req.name, req.rangeLo,
                                       req.rangeHi, req.amount, req.maxEntries,
                                       hashOf(req.ownerPubkey), bill);
      FileExecResp r; r.status = out.status;
      r.keys = std::move(out.keys); r.values = std::move(out.values);
      r.rangeEnd = std::move(out.effectiveHi); return r;
    });
}

// kv CREATE mirrors flat CREATE: zone-check, then createCore with type=kv and
// size 0 (kv logical size starts empty and grows with PUT).
void execKvCreate(CesServer* server, FileExecReq req,
                  std::function<void(FileExecResp)> cb,
                  boost::asio::any_io_executor cbEx) {
  uint8_t rc = validateCesFileName(req.name);
  if (rc != CES_OK) {
    FileExecResp r; r.status = rc;
    boost::asio::post(cbEx, [cb, r]() { cb(r); }); return;
  }
  std::array<uint8_t, 32> signerKey = req.ownerPubkey;
  std::string nameCopy = req.name;
  auto finish = [server, cb, cbEx, req = std::move(req)](uint8_t zoneRc) mutable {
    if (zoneRc != CES_OK) {
      FileExecResp r; r.status = zoneRc;
      boost::asio::post(cbEx, [cb, r]() { cb(r); }); return;
    }
    minx::Hash srcProg{}; bool metered = false;
    uint8_t srcRc = resolveSourceForBilling(server, req.sourceName, srcProg, metered);
    if (srcRc != CES_OK) {
      FileExecResp r; r.status = srcRc;
      boost::asio::post(cbEx, [cb, r]() { cb(r); }); return;
    }
    L2Billing bill = serviceAboveReserveBilling(
      server, req.sourceName, sourceBilling(srcProg, metered), srcProg, metered);
    CreateOutcome out = createCore(
      server, req.name, /*size=*/0, req.pricePerKb, req.initialDeposit,
      hashOf(req.ownerPubkey), bill, metered ? &srcProg : nullptr, kFileTypeKv);
    FileExecResp r; r.status = out.status; r.fileBalance = out.fileBalance;
    boost::asio::post(cbEx, [cb, r]() { cb(r); });
  };
  checkZoneOwnership(server, nameCopy, signerKey, cbEx, std::move(finish));
}

// ---------------------------------------------------------------------------
// Dispatch: SEAL (kVerbSeal = 0x13, CAS-only atomic promote to /p/cas/<sha256>)
//   preamble (after reqNonce):
//     u8 flags (must be 0x01), u16 name_len, name
// ---------------------------------------------------------------------------

struct SealOutcome {
  uint8_t status = CES_ERROR_INTERNAL;
  bool deduplicated = false;
  minx::Hash sha256{};
  uint64_t balance = 0;
};

SealOutcome sealCasCore(CesServer* server, const std::string& sourceName,
                        uint8_t flags, const minx::Hash& caller,
                        const L2Billing& bill) {
  if (flags != 0x01) return { CES_ERROR_BAD_INPUT, false, {}, 0 };
  uint8_t rc = validateCesFileName(sourceName);
  if (rc != CES_OK) return { rc, false, {}, 0 };
  rc = FileHandler::checkPrivateZone(sourceName, caller);
  if (rc != CES_OK) return { rc, false, {}, 0 };
  if (isServerZone(sourceName) || isReservedPublicPath(sourceName))
    return { CES_ERROR_BAD_INPUT, false, {}, 0 };

  const auto& cfg = server->_config();
  auto srcSPath = resolveSidecarPath(cfg.cesFileStoreDir, sourceName);
  auto srcCPath = resolveContentPath(cfg.cesFileStoreDir, sourceName);

  constexpr uint64_t kMaxSealBytes = 16ULL * 1024 * 1024;
  // Authorize owner BEFORE taking the path guard or revealing quarantine state
  // (ordinary quarantined paths stay masked as FILE_NOT_FOUND, matching READ/STAT).
  {
    Sidecar preSc{};
    if (!readSidecar(srcSPath, preSc)) return { CES_ERROR_FILE_NOT_FOUND, false, {}, 0 };
    if (preSc.quarantined) return { CES_ERROR_FILE_NOT_FOUND, false, {}, 0 };
    if (!isOwnerMatch(preSc.owner_pubkey, caller)) return { CES_ERROR_NOT_OWNER, false, {}, 0 };
    if (preSc.type != kFileTypeFlat || preSc.size == 0 || preSc.size > kMaxSealBytes)
      return { CES_ERROR_BAD_INPUT, false, {}, 0 };
  }

  FileHandler* fh = server->fileHandler();
  SealPathGuard srcGuard(fh, sourceName);
  if (!srcGuard.locked) return { CES_ERROR_BUSY, false, {}, 0 };

  Sidecar sc{};
  if (!readSidecar(srcSPath, sc)) return { CES_ERROR_FILE_NOT_FOUND, false, {}, 0 };
  if (sc.quarantined) return { CES_ERROR_FILE_NOT_FOUND, false, {}, 0 };
  if (!isOwnerMatch(sc.owner_pubkey, caller)) return { CES_ERROR_NOT_OWNER, false, {}, 0 };
  if (sc.type != kFileTypeFlat || sc.size == 0 || sc.size > kMaxSealBytes)
    return { CES_ERROR_BAD_INPUT, false, {}, 0 };
  if (!chargeRentOrDelete(server, srcCPath, srcSPath, sc, cfg.feeFileRent, cfg.cesFileStoreDir))
    return { CES_ERROR_FILE_NOT_FOUND, false, {}, 0 };

  // Charge feeQuery + read-proportional hashing cost BEFORE touching disk bytes
  // so unpaid accounts cannot trigger free hashing I/O.
  const uint64_t hashCost = addAmounts(
      cfg.feeQuery,
      mulAmounts(kbCeil(sc.size), static_cast<uint64_t>(cfg.feeFileRead)));
  uint8_t chargeRc = CES_ERROR_INTERNAL;
  bool duplicate = false;
  server->_l2Transact([&](ces::LedgerTxn& t) {
    L2ChargeResult c = bill(t, hashCost);
    if (c.rc != CES_OK) { chargeRc = c.rc; return; }
    duplicate = c.duplicate;
    chargeRc = CES_OK;
  });
  if (chargeRc != CES_OK) return { chargeRc, false, {}, 0 };
  // Never re-hash/copy unbilled on a replayed signed request while staging survives.
  if (duplicate) return { CES_ERROR_BUSY, false, {}, 0 };

  auto refundHashCost = [&]() {
    if (hashCost == 0) return;
    server->_l2Transact([&](ces::LedgerTxn& t) {
      t.credit(caller, static_cast<int64_t>(hashCost));
    });
  };

  // Single-pass copy + SHA-256 into a private temp file under the store dir so
  // the hashed bytes and the committed CAS file are guaranteed bit-identical.
  static std::atomic<uint64_t> casTmpSeq{1};
  std::filesystem::path tmpDir = std::filesystem::path(cfg.cesFileStoreDir) / "p" / "cas";
  std::error_code ec;
  std::filesystem::create_directories(tmpDir, ec);
  if (ec) { refundHashCost(); return { CES_ERROR_INTERNAL, false, {}, 0 }; }
  std::filesystem::path tmpC =
      tmpDir / (".cas.tmp." + std::to_string(casTmpSeq.fetch_add(1, std::memory_order_relaxed)));
  struct TmpCleanup {
    std::filesystem::path p;
    bool armed = true;
    ~TmpCleanup() {
      if (armed && !p.empty()) {
        std::error_code rmec;
        std::filesystem::remove(p, rmec);
      }
    }
  } tmpGuard{tmpC, true};

  minx::Hash sha{};
  uint64_t copiedBytes = 0;
  if (!copyAndSha256File(srcCPath, tmpC, sha, copiedBytes) || copiedBytes != sc.size) {
    refundHashCost();
    return { CES_ERROR_INTERNAL, false, {}, 0 };
  }

  const std::string casPath = "/p/cas/" + hexOf(sha.data(), sha.size());
  SealPathGuard dstGuard(fh, casPath, /*acquire=*/false);
  if (!dstGuard.tryAcquireWait(5, 40)) {
    // Do NOT refund hashCost on BUSY (work was already performed; prevents free-hashing DoS).
    return { CES_ERROR_BUSY, false, {}, 0 };
  }

  auto dstSPath = resolveSidecarPath(cfg.cesFileStoreDir, casPath);
  auto dstCPath = resolveContentPath(cfg.cesFileStoreDir, casPath);
  minx::Hash srcProg{};
  std::memcpy(srcProg.data(), sc.program_pubkey.data(), 32);

  Sidecar dstSc{};
  bool dstExists = readSidecar(dstSPath, dstSc);
  bool hasSalvagedProg = false;
  minx::Hash salvagedProg{};
  if (dstExists) {
    if (dstSc.quarantined) return { CES_ERROR_QUARANTINED, false, {}, 0 };
    if (!chargeRentOrDelete(server, dstCPath, dstSPath, dstSc, cfg.feeFileRent, cfg.cesFileStoreDir)) {
      dstExists = false;
    } else {
      std::error_code szec;
      const bool contentOk = std::filesystem::is_regular_file(dstCPath, szec) && !szec &&
                             std::filesystem::file_size(dstCPath, szec) == sc.size && !szec;
      const bool validCas = contentOk &&
                            !isNonZero32(dstSc.owner_pubkey) &&
                            dstSc.price_per_kb == 0 &&
                            dstSc.sealed_cas &&
                            dstSc.type == kFileTypeFlat &&
                            dstSc.size == sc.size;
      if (!validCas) {
        if (!isNonZero32(dstSc.owner_pubkey) && sidecarHasProgramAccount(dstSc)) {
          std::memcpy(salvagedProg.data(), dstSc.program_pubkey.data(), 32);
          hasSalvagedProg = true;
        } else {
          refundProgramAccountToOwner(server, dstSc);
        }
        removeMeteredFile(server, cfg.cesFileStoreDir, dstCPath, dstSPath, dstSc);
        dstExists = false;
      }
    }
  }

  if (dstExists) {
    minx::Hash dstProg{};
    std::memcpy(dstProg.data(), dstSc.program_pubkey.data(), 32);
    uint64_t newBal = 0;
    bool txnRan = false;
    server->_l2Transact([&](ces::LedgerTxn& t) {
      int64_t sbal = t.balance(srcProg);
      if (sbal > 0) {
        t.debitAccount(srcProg, static_cast<uint64_t>(sbal));
        t.credit(dstProg, sbal);
      }
      newBal = static_cast<uint64_t>(std::max<int64_t>(t.balance(dstProg), 0));
      txnRan = true;
    });
    if (!txnRan) { refundHashCost(); return { CES_ERROR_INTERNAL, false, {}, 0 }; }
    dstSc.modified_us = std::max(dstSc.modified_us, getMicrosSinceEpoch());
    writeSidecar(dstSPath, dstSc);
    writeRefundBeforeDelete(server);
    removeMeteredFile(server, cfg.cesFileStoreDir, srcCPath, srcSPath, sc);
    return { CES_OK, true, sha, newBal };
  }

  uint8_t conflictRc = checkPathConflict(cfg.cesFileStoreDir, casPath, /*createMode=*/true);
  if (conflictRc != CES_OK) { refundHashCost(); return { conflictRc, false, {}, 0 }; }

  // Create fresh ownerless CAS entry with a brand-new program account (never
  // share program_pubkey with the staging file!). Persist and fsync the sidecar
  // BEFORE transferring balance so a crash never strands funds in an unpersisted
  // key; `dstGuard` keeps the GC away from the path until return.
  ces::KeyPair kp = ces::KeyPair::generate();
  minx::Hash dstProg = kp.getPublicKeyAsHash();
  minx::Hash dstPriv = kp.getPrivateKey();

  std::filesystem::create_directories(dstCPath.parent_path(), ec);
  if (ec) { refundHashCost(); return { CES_ERROR_INTERNAL, false, {}, 0 }; }

  std::filesystem::rename(tmpC, dstCPath, ec);
  if (ec) { refundHashCost(); return { CES_ERROR_INTERNAL, false, {}, 0 }; }
  tmpGuard.armed = false;
  fsyncParentDirBestEffort(dstCPath);

  const uint64_t now = getMicrosSinceEpoch();
  Sidecar nsc{};
  nsc.version = kSidecarVersion;
  nsc.name = casPath;
  nsc.owner_pubkey.fill(0);
  std::memcpy(nsc.program_pubkey.data(), dstProg.data(), 32);
  std::memcpy(nsc.program_privkey.data(), dstPriv.data(), 32);
  nsc.price_per_kb = 0;
  nsc.size = sc.size;
  nsc.created_us = now;
  nsc.modified_us = now;
  nsc.program_hash = sha;
  nsc.type = kFileTypeFlat;
  nsc.sealed_cas = true;
  markRentCharged(nsc, now, fh->rentIndex());

  if (!writeSidecar(dstSPath, nsc)) {
    std::filesystem::remove(dstCPath, ec);
    refundHashCost();
    return { CES_ERROR_INTERNAL, false, {}, 0 };
  }
  fsyncPathBestEffort(dstSPath);
  fsyncParentDirBestEffort(dstSPath);

  uint64_t newBal = 0;
  bool txnRan = false;
  server->_l2Transact([&](ces::LedgerTxn& t) {
    int64_t sbal = t.balance(srcProg);
    if (sbal > 0) {
      t.debitAccount(srcProg, static_cast<uint64_t>(sbal));
      t.credit(dstProg, sbal);
    }
    if (hasSalvagedProg) {
      int64_t oldBal = t.balance(salvagedProg);
      if (oldBal > 0) {
        t.debitAccount(salvagedProg, static_cast<uint64_t>(oldBal));
        t.credit(dstProg, oldBal);
      }
    }
    newBal = static_cast<uint64_t>(std::max<int64_t>(t.balance(dstProg), 0));
    txnRan = true;
  });
  if (!txnRan) {
    std::filesystem::remove(dstSPath, ec);
    std::filesystem::remove(dstCPath, ec);
    refundHashCost();
    return { CES_ERROR_INTERNAL, false, {}, 0 };
  }

  indexSidecar(fh, nsc);
  {
    std::lock_guard lk(fh->storeMetaMutex_);
    adjustStoreMeta(fh, cfg.cesFileStoreDir, +1, static_cast<int64_t>(storeBytesOf(nsc)));
  }
  writeRefundBeforeDelete(server);
  removeMeteredFile(server, cfg.cesFileStoreDir, srcCPath, srcSPath, sc);
  notifyFileEvent(server, "seal", casPath, nsc.size,
                  hexOf(nsc.owner_pubkey.data(), nsc.owner_pubkey.size()));
  return { CES_OK, false, sha, newBal };
}

void dispatchSeal(std::shared_ptr<ReqCtx> ctx, ces::Bytes pre) {
  ces::Buffer buf(std::move(pre));
  uint8_t flags = 0;
  std::string name;
  try {
    flags = buf.get<uint8_t>();
    uint16_t nameLen = buf.get<uint16_t>();
    if (nameLen == 0 || nameLen > kMaxNameLen) {
      sendErrorAndLoop(ctx, CES_ERROR_BAD_NAME); return;
    }
    name = buf.getBytes<std::string>(nameLen);
    if (buf.remaining() != 0) {
      sendErrorAndLoop(ctx, CES_ERROR_BAD_INPUT); return;
    }
  } catch (const std::out_of_range&) {
    sendErrorAndLoop(ctx, CES_ERROR_BAD_INPUT); return;
  }
  const auto& cfg = reqServer(ctx)->_config();
  SealOutcome out = sealCasCore(
      reqServer(ctx), name, flags, ctx->bound.boundPubkey.getHash(),
      signerBilling(ctx->bound.boundPubkey, ctx->reqNonce, ctx->reqSigHash,
                    static_cast<int64_t>(cfg.getFeeError())));
  if (out.status != CES_OK) { sendErrorAndLoop(ctx, out.status); return; }
  ces::Bytes resp;
  ces::Buffer::put<uint8_t>(resp, out.deduplicated ? uint8_t{1} : uint8_t{0});
  resp.insert(resp.end(), out.sha256.begin(), out.sha256.end());
  ces::Buffer::put<uint64_t>(resp, out.balance);
  sendResponseAndLoop(ctx, CES_OK, std::move(resp));
}

// ---------------------------------------------------------------------------
// Dispatch: HEAD_PUT (kVerbHeadPut = 0x14, signed mutable head /p/key/<pub>/<label>)
//   preamble (after reqNonce):
//     u64 seq_ms, u64 deposit, u64 target_balance, u32 payload_len,
//     u8[65] ces::Signature, u16 name_len, name
//   body: `payload_len` bytes (1..4096)
// ---------------------------------------------------------------------------

struct HeadPutOutcome {
  uint8_t status = CES_ERROR_INTERNAL;
  bool updated = false;
  uint64_t seqMs = 0;
  uint64_t balance = 0;
};

HeadPutOutcome headPutCore(CesServer* server, const std::string& name,
                           uint64_t seqMs, uint64_t deposit,
                           uint64_t targetBalance,
                           const ces::Signature& sig,
                           const ces::Bytes& payload,
                           const minx::Hash& caller,
                           const L2Billing& bill) {
  if (payload.empty() || payload.size() > kMaxHeadPayloadBytes || seqMs == 0)
    return { CES_ERROR_BAD_INPUT, false, 0, 0 };
  if (validateCesFileName(name) != CES_OK) return { CES_ERROR_BAD_NAME, false, 0, 0 };
  std::string pubHex, label;
  minx::Hash pubHash{};
  if (!parseHeadPath(name, pubHex, pubHash, label))
    return { CES_ERROR_BAD_NAME, false, 0, 0 };

  const uint64_t nowUs = getMicrosSinceEpoch();
  const uint64_t nowMs = nowUs / 1000ULL;
  if (seqMs > nowMs + kHeadMaxFutureMs)
    return { CES_ERROR_BAD_INPUT, false, 0, 0 };

  const auto& cfg = server->_config();
  // Authorize signature BEFORE taking the path guard so forged heads cannot
  // block genuine updates with BUSY. Check feeQuery balance first to prevent
  // unpaid verification CPU abuse.
  bool canAffordQuery = false;
  server->_l2Transact([&](ces::LedgerTxn& t) {
    canAffordQuery = t.balance(caller) >= static_cast<int64_t>(cfg.feeQuery);
  });
  if (!canAffordQuery) return { CES_ERROR_INSUFFICIENT_BALANCE, false, 0, 0 };

  minx::Hash payloadSha = ces::sha256(payload.data(), payload.size());
  const std::string shaHex = hexOf(payloadSha.data(), payloadSha.size());
  const std::string canon =
      "CESH1|" + pubHex + "|" + label + "|" + std::to_string(seqMs) + "|" + shaHex;

  ces::PublicKey headPub(pubHash);
  if (!headPub.verifySignature(canon.data(), canon.size(), sig)) {
    server->_l2Transact([&](ces::LedgerTxn& t) {
      (void)bill(t, cfg.feeQuery);
    });
    return { CES_ERROR_BAD_INPUT, false, 0, 0 };
  }

  FileHandler* fh = server->fileHandler();
  SealPathGuard guard(fh, name, /*acquire=*/false);
  if (!guard.tryAcquireWait(3, 15)) return { CES_ERROR_BUSY, false, 0, 0 };

  auto sPath = resolveSidecarPath(cfg.cesFileStoreDir, name);
  auto cPath = resolveContentPath(cfg.cesFileStoreDir, name);
  Sidecar sc{};
  bool exists = readSidecar(sPath, sc);
  auto billQueryOnly = [&]() {
    server->_l2Transact([&](ces::LedgerTxn& t) {
      (void)bill(t, cfg.feeQuery);
    });
  };

  if (exists) {
    if (sc.quarantined) {
      billQueryOnly();
      return { CES_ERROR_QUARANTINED, false, 0, 0 };
    }
    if (!chargeRentOrDelete(server, cPath, sPath, sc, cfg.feeFileRent, cfg.cesFileStoreDir)) {
      exists = false;
    } else if (isNonZero32(sc.owner_pubkey) || sc.type != kFileTypeFlat || sc.head_seq_ms == 0) {
      // Evict any pre-upgrade non-head squatted file under /p/key/.
      refundProgramAccountToOwner(server, sc);
      removeMeteredFile(server, cfg.cesFileStoreDir, cPath, sPath, sc);
      exists = false;
    } else {
      // Persist rent advance immediately so STALE_HEAD / deposit=0 exits cannot double-charge rent.
      writeSidecar(sPath, sc);
    }
  }

  if (exists) {
    const bool same = (seqMs == sc.head_seq_ms && payloadSha == sc.head_sha256);
    const bool older = (seqMs < sc.head_seq_ms) ||
                       (seqMs == sc.head_seq_ms && payloadSha < sc.head_sha256);
    if (older) {
      billQueryOnly();
      return { CES_ERROR_STALE_HEAD, false, sc.head_seq_ms, 0 };
    }
    if (same) {
      // Idempotent deposit-up-to-target on an identical already-stored head.
      minx::Hash prog{};
      std::memcpy(prog.data(), sc.program_pubkey.data(), 32);
      uint8_t status = CES_ERROR_INTERNAL;
      uint64_t bal = 0;
      bool mutated = false;
      server->_l2Transact([&](ces::LedgerTxn& t) {
        const uint64_t curBal = static_cast<uint64_t>(std::max<int64_t>(t.balance(prog), 0));
        uint64_t toCredit = deposit;
        if (targetBalance > 0) {
          toCredit = (targetBalance > curBal)
                         ? std::min<uint64_t>(deposit, targetBalance - curBal)
                         : 0;
        }
        L2ChargeResult c = bill(t, addAmounts(cfg.feeQuery, toCredit));
        if (c.rc != CES_OK) { status = c.rc; return; }
        if (!c.duplicate && toCredit > 0) {
          t.credit(prog, static_cast<int64_t>(toCredit));
          mutated = true;
        }
        bal = static_cast<uint64_t>(std::max<int64_t>(t.balance(prog), 0));
        status = CES_OK;
      });
      if (status != CES_OK) return { status, false, sc.head_seq_ms, 0 };
      if (mutated) {
        sc.modified_us = std::max(sc.modified_us, nowUs);
        writeSidecar(sPath, sc);
      }
      return { CES_OK, false, sc.head_seq_ms, bal };
    }
  } else {
    uint8_t conflictRc = checkPathConflict(cfg.cesFileStoreDir, name, /*createMode=*/true);
    if (conflictRc != CES_OK) {
      billQueryOnly();
      return { conflictRc, false, 0, 0 };
    }
  }

  // Build self-verifying canonical JSON envelope stored as a normal readable flat file.
  const std::string envJson =
      "{\"v\":1,\"pubkey\":\"" + pubHex +
      "\",\"label\":\"" + label +
      "\",\"seq\":" + std::to_string(seqMs) +
      ",\"payload_b64\":\"" + base64EncodeSimple(payload.data(), payload.size()) +
      "\",\"sha256\":\"" + shaHex +
      "\",\"sig\":\"" + hexOf(sig.data(), sig.size()) + "\"}\n";
  const uint64_t newSize = envJson.size();
  const uint64_t writeCost = mulAmounts(kbCeil(newSize), static_cast<uint64_t>(cfg.feeFileWrite));
  const uint64_t newBytes = newSize + kStoreBaseBytes;
  const uint64_t upfront = exists ? 0
      : computeOwedRent(newBytes, cfg.feeFileRent, 0, kGcDebounceUs, fh->rentBpWith(newBytes));
  // Check minimum upfront deposit AND full caller balance BEFORE cap check or ANY disk I/O
  // (billing feeQuery on refusal so underfunded spam cannot trigger mkdir/fsync for free).
  if (!exists && deposit < upfront) {
    billQueryOnly();
    return { CES_ERROR_INSUFFICIENT_BALANCE, false, 0, 0 };
  }
  {
    minx::Hash curProg{};
    if (exists) std::memcpy(curProg.data(), sc.program_pubkey.data(), 32);
    bool canAffordFull = false;
    server->_l2Transact([&](ces::LedgerTxn& t) {
      const uint64_t curBal = exists
          ? static_cast<uint64_t>(std::max<int64_t>(t.balance(curProg), 0))
          : 0;
      uint64_t estSpend = deposit;
      if (!exists) {
        const uint64_t afterUp = deposit - upfront;
        const uint64_t toCr = (targetBalance > 0) ? std::min<uint64_t>(afterUp, targetBalance) : afterUp;
        estSpend = addAmounts(upfront, toCr);
      } else if (targetBalance > 0) {
        estSpend = (targetBalance > curBal) ? std::min<uint64_t>(deposit, targetBalance - curBal) : 0;
      }
      const uint64_t estTotal = addAmounts(addAmounts(cfg.feeQuery, writeCost), estSpend);
      const int64_t cbal = t.balance(caller);
      canAffordFull = (cbal >= 0 && static_cast<uint64_t>(cbal) >= estTotal);
    });
    if (!canAffordFull) {
      billQueryOnly();
      return { CES_ERROR_INSUFFICIENT_BALANCE, false, 0, 0 };
    }
  }

  const int64_t sizeDelta = static_cast<int64_t>(newBytes) -
      (exists ? static_cast<int64_t>(storeBytesOf(sc)) : 0);
  if (sizeDelta > 0) {
    std::lock_guard lk(fh->storeMetaMutex_);
    uint8_t capRc = checkCapAndMaybeGc(
        server, cfg.cesFileStoreDir, cfg.cesFileStoreMaxBytes,
        static_cast<uint64_t>(sizeDelta));
    if (capRc != CES_OK) {
      billQueryOnly();
      return { capRc, false, 0, 0 };
    }
  }

  // Write and fsync the temp content file BEFORE charging caller so a full disk
  // or I/O error never forfeits the deposit into an unreferenced key.
  // Remove an empty parent /p/key/<pub>/ directory if creation fails later.
  std::error_code ec;
  const bool parentExisted = std::filesystem::exists(cPath.parent_path(), ec);
  std::filesystem::create_directories(cPath.parent_path(), ec);
  if (ec) return { CES_ERROR_INTERNAL, false, 0, 0 };
  auto cleanupEmptyParent = [&]() {
    if (!parentExisted) {
      std::error_code rmec;
      std::filesystem::remove(cPath.parent_path(), rmec);
    }
  };
  static std::atomic<uint64_t> headTmpSeq{1};
  const uint64_t tmpId = headTmpSeq.fetch_add(1, std::memory_order_relaxed);
  std::filesystem::path tmpC = cPath;
  tmpC += ".head.tmp." + std::to_string(tmpId);
  struct HeadTmpCleanup {
    std::filesystem::path p;
    bool armed = true;
    ~HeadTmpCleanup() {
      if (armed && !p.empty()) {
        std::error_code rmec;
        std::filesystem::remove(p, rmec);
      }
    }
  } tmpGuard{tmpC, true};
  {
    std::ofstream f(tmpC, std::ios::binary | std::ios::trunc);
    if (!f) {
      tmpGuard.armed = false;
      std::filesystem::remove(tmpC, ec);
      cleanupEmptyParent();
      return { CES_ERROR_INTERNAL, false, 0, 0 };
    }
    f.write(envJson.data(), static_cast<std::streamsize>(envJson.size()));
    f.flush();
    if (!f.good()) {
      f.close();
      tmpGuard.armed = false;
      std::filesystem::remove(tmpC, ec);
      cleanupEmptyParent();
      return { CES_ERROR_INTERNAL, false, 0, 0 };
    }
  }
  fsyncPathBestEffort(tmpC);

  minx::Hash prog{}, priv{};
  if (exists) {
    std::memcpy(prog.data(), sc.program_pubkey.data(), 32);
    std::memcpy(priv.data(), sc.program_privkey.data(), 32);
  } else {
    ces::KeyPair kp = ces::KeyPair::generate();
    prog = kp.getPublicKeyAsHash();
    priv = kp.getPrivateKey();
  }

  uint8_t status = CES_ERROR_INTERNAL;
  bool duplicate = false;
  uint64_t bal = 0;
  uint64_t creditedAmt = 0;
  uint64_t chargedTotal = 0;
  server->_l2Transact([&](ces::LedgerTxn& t) {
    const uint64_t curBal = exists
        ? static_cast<uint64_t>(std::max<int64_t>(t.balance(prog), 0))
        : 0;
    uint64_t toCredit = deposit;
    uint64_t depositSpend = deposit;
    if (!exists) {
      if (deposit < upfront) { status = CES_ERROR_INSUFFICIENT_BALANCE; return; }
      const uint64_t afterUpfront = deposit - upfront;
      toCredit = (targetBalance > 0) ? std::min<uint64_t>(afterUpfront, targetBalance) : afterUpfront;
      depositSpend = addAmounts(upfront, toCredit);
    } else if (targetBalance > 0) {
      toCredit = (targetBalance > curBal)
                     ? std::min<uint64_t>(deposit, targetBalance - curBal)
                     : 0;
      depositSpend = toCredit;
    }
    const uint64_t totalCharge = addAmounts(
        addAmounts(cfg.feeQuery, writeCost), depositSpend);
    L2ChargeResult c = bill(t, totalCharge);
    if (c.rc != CES_OK) { status = c.rc; return; }
    if (c.duplicate) {
      duplicate = true;
      bal = curBal;
      status = CES_OK;
      return;
    }
    if (toCredit > 0) t.credit(prog, static_cast<int64_t>(toCredit));
    creditedAmt = toCredit;
    chargedTotal = totalCharge;
    bal = static_cast<uint64_t>(std::max<int64_t>(t.balance(prog), 0));
    status = CES_OK;
  });
  if (status != CES_OK) {
    tmpGuard.armed = false;
    std::filesystem::remove(tmpC, ec);
    cleanupEmptyParent();
    return { status, false, 0, 0 };
  }
  if (duplicate) {
    tmpGuard.armed = false;
    std::filesystem::remove(tmpC, ec);
    cleanupEmptyParent();
    return { CES_ERROR_INTERNAL, false, 0, 0 };
  }

  auto rollbackCharge = [&]() {
    server->_l2Transact([&](ces::LedgerTxn& t) {
      if (creditedAmt > 0) {
        const uint64_t pbal = static_cast<uint64_t>(std::max<int64_t>(t.balance(prog), 0));
        const uint64_t rev = std::min<uint64_t>(pbal, creditedAmt);
        if (rev > 0) t.debitAccount(prog, rev);
      }
      if (chargedTotal > 0) t.credit(caller, static_cast<int64_t>(chargedTotal));
    });
  };

  // Hard-link existing content to a backup before overwriting so a failed
  // writeSidecar() can restore the exact previous content cleanly.
  std::filesystem::path bakC;
  bool haveBak = false;
  if (exists) {
    bakC = cPath;
    bakC += ".head.bak." + std::to_string(tmpId);
    std::filesystem::create_hard_link(cPath, bakC, ec);
    if (!ec) haveBak = true;
    ec.clear();
  }
  HeadTmpCleanup bakGuard{bakC, haveBak};

  std::filesystem::rename(tmpC, cPath, ec);
  if (ec) {
    rollbackCharge();
    cleanupEmptyParent();
    return { CES_ERROR_INTERNAL, false, 0, 0 };
  }
  tmpGuard.armed = false;
  fsyncParentDirBestEffort(cPath);

  Sidecar nsc{};
  nsc.version = kSidecarVersion;
  nsc.name = name;
  nsc.owner_pubkey.fill(0);
  std::memcpy(nsc.program_pubkey.data(), prog.data(), 32);
  std::memcpy(nsc.program_privkey.data(), priv.data(), 32);
  nsc.price_per_kb = 0;
  nsc.size = newSize;
  nsc.created_us = exists ? sc.created_us : nowUs;
  nsc.modified_us = nowUs;
  nsc.program_hash = ces::sha256(
      reinterpret_cast<const uint8_t*>(envJson.data()), envJson.size());
  nsc.type = kFileTypeFlat;
  nsc.head_seq_ms = seqMs;
  nsc.head_sha256 = payloadSha;
  markRentCharged(nsc, nowUs, fh->rentIndex());

  if (!writeSidecar(sPath, nsc)) {
    if (exists && haveBak) {
      std::filesystem::rename(bakC, cPath, ec);
      if (!ec) bakGuard.armed = false;
    } else if (!exists) {
      std::filesystem::remove(cPath, ec);
      cleanupEmptyParent();
    }
    rollbackCharge();
    return { CES_ERROR_INTERNAL, false, 0, 0 };
  }
  fsyncPathBestEffort(sPath);
  fsyncParentDirBestEffort(sPath);
  indexSidecar(fh, nsc);
  {
    std::lock_guard lk(fh->storeMetaMutex_);
    adjustStoreMeta(fh, cfg.cesFileStoreDir, exists ? 0 : +1, sizeDelta);
  }
  notifyFileEvent(server, "head_put", name, nsc.size,
                  hexOf(nsc.owner_pubkey.data(), nsc.owner_pubkey.size()));
  return { CES_OK, true, seqMs, bal };
}

void dispatchHeadPut(std::shared_ptr<ReqCtx> ctx, ces::Bytes pre) {
  ces::Buffer buf(std::move(pre));
  uint64_t seqMs = 0, deposit = 0, targetBalance = 0;
  uint32_t payloadLen = 0;
  ces::Signature sig{};
  std::string name;
  try {
    seqMs = buf.get<uint64_t>();
    deposit = buf.get<uint64_t>();
    targetBalance = buf.get<uint64_t>();
    payloadLen = buf.get<uint32_t>();
    sig = buf.get<ces::Signature>();
    uint16_t nameLen = buf.get<uint16_t>();
    if (nameLen == 0 || nameLen > kMaxNameLen) {
      ctx->errorAfterBody(CES_ERROR_BAD_NAME, payloadLen); return;
    }
    name = buf.getBytes<std::string>(nameLen);
    if (buf.remaining() != 0) {
      ctx->errorAfterBody(CES_ERROR_BAD_INPUT, payloadLen); return;
    }
  } catch (const std::out_of_range&) {
    sendErrorAndClose(ctx, CES_ERROR_BAD_INPUT); return;
  }
  if (payloadLen == 0 || payloadLen > kMaxHeadPayloadBytes) {
    ctx->errorAfterBody(CES_ERROR_BAD_INPUT, payloadLen); return;
  }
  ces::PublicKey signer = ctx->bound.boundPubkey;
  minx::Hash callerHash = signer.getHash();
  uint64_t sigHash = ctx->reqSigHash;
  int64_t errFee = static_cast<int64_t>(reqServer(ctx)->_config().getFeeError());
  auto body = std::make_shared<ces::Bytes>(payloadLen);

  boost::asio::async_read(
      *ctx->stream, boost::asio::buffer(*body),
      [ctx, name, seqMs, deposit, targetBalance, sig, signer, callerHash, sigHash, errFee, body]
      (const boost::system::error_code& ec, std::size_t) {
        if (ec) return;
        // headPutCore writes and syncs the text before it charges. A copy pays nothing,
        // and a wrong number pays nothing, so this verb takes no number.
        bool copy = false;
        reqServer(ctx)->_l2Transact([&](ces::LedgerTxn& t) {
          copy = t.isReplay(sigHash);
        });
        if (copy) { sendErrorAndLoop(ctx, CES_ERROR_WRONG_NONCE); return; }
        HeadPutOutcome out = headPutCore(
            reqServer(ctx), name, seqMs, deposit, targetBalance, sig, *body,
            callerHash, signerBilling(signer, CES_NONCELESS, sigHash, errFee));
        if (out.status != CES_OK) { sendErrorAndLoop(ctx, out.status); return; }
        ces::Bytes resp;
        ces::Buffer::put<uint8_t>(resp, out.updated ? uint8_t{1} : uint8_t{0});
        ces::Buffer::put<uint64_t>(resp, out.seqMs);
        ces::Buffer::put<uint64_t>(resp, out.balance);
        sendResponseAndLoop(ctx, CES_OK, std::move(resp));
      });
}

} // namespace

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

FileHandler::FileHandler(CesServer* server)
    : server_(server), kv_(std::make_unique<FileKvCache>()) {}

FileHandler::~FileHandler() { stop(); }

void FileHandler::stop() {
  stopped_.store(true);
  // Release kv handles so logkv flushes and a rebind reloads from disk. Each
  // mutation already flushed, so the flush here is belt-and-braces.
  std::lock_guard<std::mutex> lk(kv_->mutex);
  kv_->clearAllLocked();
}

void FileHandler::postGcTurn() {
  CesServer* server = server_;
  if (auto ex = server->_rpcTaskIOExecutor())
    boost::asio::post(ex, [server]() {
      FileHandler* fh = server->fileHandler();
      if (!fh || fh->stopped_.load()) return;
      std::lock_guard lk(fh->storeMetaMutex_);
      if (!fh->gcWalk_) return;
      try {
        gcTurn(server, fh->gcTurn_);
      } catch (const std::exception& e) {
        LOGWARNING << "file-store: GC pass ended" << SVAR(e.what());
      }
      if (fh->gcWalk_) fh->postGcTurn();
    });
}

void FileHandler::cesplexInfo(
    std::vector<std::pair<std::string, std::string>>& out) {
  // Rent is the base price; the store's use scales it now by fileRentBp.
  // Writes and reads are not scaled.
  const CesConfig& c = server_->_config();
  out.emplace_back("feeFileRent", std::to_string(c.feeFileRent));
  out.emplace_back("fileRentBp", std::to_string(rentBp()));
  out.emplace_back("fileBaseBytes", std::to_string(kStoreBaseBytes));
  out.emplace_back("feeFileWrite", std::to_string(c.feeFileWrite));
  out.emplace_back("feeFileRead", std::to_string(c.feeFileRead));
  out.emplace_back("cesFileStoreMaxBytes", std::to_string(c.cesFileStoreMaxBytes));
  out.emplace_back("cas", "1");
  out.emplace_back("head", "1");
  out.emplace_back("depositTarget", "1");
  out.emplace_back("maxSealBytes", "16777216");
}

void FileHandler::serve(std::shared_ptr<minx::RudpStream> stream,
                        BoundChannelContext bound) {
  CesServer* server = server_;
  CesPlexProtocol proto;
  // accepts() also gates "still serving?" - false after stop() ends the loop.
  proto.accepts = [this](uint8_t verb) {
    return !stopped_.load() &&
           (verb == kVerbStat || (verb >= kVerbCreate && verb <= kVerbResize) ||
            verb == kVerbKvDeposit || verb == kVerbSeal || verb == kVerbHeadPut);
  };
  proto.dispatch = [](std::shared_ptr<ReqCtx> ctx, ces::Bytes pre) {
    switch (ctx->verb) {
      case kVerbCreate:    dispatchCreate   (ctx, std::move(pre)); break;
      case kVerbWrite:     dispatchWrite    (ctx, std::move(pre)); break;
      case kVerbRead:      dispatchRead     (ctx, std::move(pre)); break;
      case kVerbStat:      dispatchStat     (ctx, std::move(pre)); break;
      case kVerbDeposit:   dispatchDeposit  (ctx, std::move(pre)); break;
      case kVerbWithdraw:  dispatchWithdraw (ctx, std::move(pre)); break;
      case kVerbSetPrice:  dispatchSetPrice (ctx, std::move(pre)); break;
      case kVerbDelete:    dispatchDelete   (ctx, std::move(pre)); break;
      case kVerbAppend:    dispatchAppend   (ctx, std::move(pre)); break;
      case kVerbResize:    dispatchResize   (ctx, std::move(pre)); break;
      case kVerbKvDeposit: dispatchKvDeposit(ctx, std::move(pre)); break;
      case kVerbSeal:      dispatchSeal     (ctx, std::move(pre)); break;
      case kVerbHeadPut:   dispatchHeadPut  (ctx, std::move(pre)); break;
      default:             ctx->error(CES_ERROR_BAD_INPUT); break;
    }
  };
  cesPlexServe(std::move(stream), std::move(bound), server, std::move(proto));
}

uint64_t FileHandler::getMicrosNow() { return getMicrosSinceEpoch(); }

uint16_t FileHandler::bpFor(uint64_t bytes) const {
  if (pinnedRentBp_) return pinnedRentBp_;
  CesServer* server = server_;
  if (!server) return 10000;
  const uint64_t cap = server->_config().cesFileStoreMaxBytes;
  if (cap == 0) return 10000;
  const __uint128_t bp = static_cast<__uint128_t>(bytes) * 10000u / cap;
  if (bp < 1) return 1;
  if (bp > 10000) return 10000;
  return static_cast<uint16_t>(bp);
}

uint16_t FileHandler::rentBp() {
  std::lock_guard<std::mutex> lk(rentMu_);
  return bpFor(storeBytes_);
}

uint16_t FileHandler::rentBpWith(uint64_t extraBytes) {
  std::lock_guard<std::mutex> lk(rentMu_);
  const uint64_t b = storeBytes_ > UINT64_MAX - extraBytes
                         ? UINT64_MAX : storeBytes_ + extraBytes;
  return bpFor(b);
}

uint64_t FileHandler::rentIndex() {
  std::lock_guard<std::mutex> lk(rentMu_);
  return rentIndex_.at(getMicrosSinceEpoch());
}

void FileHandler::noteStoreBytes(uint64_t bytes) {
  std::lock_guard<std::mutex> lk(rentMu_);
  storeBytes_ = bytes;
  rentIndex_.setBp(bpFor(bytes), getMicrosSinceEpoch());
}

RentIndex::State FileHandler::rentIndexState() {
  std::lock_guard<std::mutex> lk(rentMu_);
  return rentIndex_.state();
}

RentIndex::State FileHandler::kvSweepState() {
  std::lock_guard<std::mutex> lk(rentMu_);
  return kvSweep_;
}

void FileHandler::loadRentIndex(const RentIndex::State& s,
                                const RentIndex::State& kvSweep) {
  std::lock_guard<std::mutex> lk(rentMu_);
  rentIndex_ = RentIndex(s);
  kvSweep_ = kvSweep;
}

RentRate FileHandler::kvRentRate(uint64_t nowUs) {
  std::lock_guard<std::mutex> lk(rentMu_);
  return rentIndex_.meanSince(kvSweep_, nowUs);
}

RentRate FileHandler::beginKvSweep(uint64_t nowUs) {
  RentRate rate;
  {
    std::lock_guard<std::mutex> lk(rentMu_);
    rate = rentIndex_.meanSince(kvSweep_, nowUs);
    kvSweep_ = {rentIndex_.at(nowUs), nowUs, rentIndex_.bp()};
  }
  std::lock_guard<std::mutex> lk(storeMetaMutex_);
  adjustStoreMeta(this, server_->_config().cesFileStoreDir, 0, 0);   // save it
  return rate;
}

size_t FileHandler::_testSetKvMemory(uint64_t bytes, size_t stores) {
  std::lock_guard<std::mutex> lk(kv_->mutex);
  kv_->maxOpenBytes = bytes;
  if (stores > 0) kv_->maxOpenStores = stores;
  return kv_->stores.size();
}

void FileHandler::_testPinRentBp(uint16_t bp) {
  std::lock_guard<std::mutex> lk(rentMu_);
  pinnedRentBp_ = bp;
  rentIndex_.setBp(bpFor(storeBytes_), getMicrosSinceEpoch());
  kvSweep_ = rentIndex_.state();
}

namespace {

// Idle time after which the daily sweep removes an empty kv file.
constexpr uint64_t kKvEmptyGraceUs = kUsecsPerDay;

// Last activity of a kv store: the newest of the sidecar's modified_us and the
// write times of the store's files. logkv writes at each mutation and not at
// an open.
uint64_t kvLastActivityUs(const std::filesystem::path& cPath, const Sidecar& sc) {
  uint64_t last = sc.modified_us;
  auto note = [&last](const std::filesystem::path& p) {
    struct stat st{};
    if (::stat(p.c_str(), &st) != 0) return;
    const uint64_t us = static_cast<uint64_t>(st.st_mtim.tv_sec) * 1'000'000ull +
                        static_cast<uint64_t>(st.st_mtim.tv_nsec) / 1000ull;
    if (us > last) last = us;
  };
  note(cPath);
  std::error_code ec;
  for (auto it = std::filesystem::directory_iterator(cPath, ec);
       !ec && it != std::filesystem::directory_iterator(); it.increment(ec))
    note(it->path());
  return last;
}

// The metered kv-backed stores. The content of a store is a directory with the
// sidecar next to it, so this reads no sidecar of a flat file.
std::vector<std::string> meteredStoreNames(const std::string& dir) {
  namespace fs = std::filesystem;
  std::vector<std::string> names;
  std::error_code ec;
  // It goes past a directory that does not open, as StoreWalk does.
  for (auto it = fs::recursive_directory_iterator(
           dir, fs::directory_options::skip_permission_denied, ec);
       !ec && it != fs::recursive_directory_iterator(); it.increment(ec)) {
    std::error_code dec;
    if (!it->is_directory(dec)) continue;
    fs::path sp = it->path();
    sp += kSidecarSuffix;
    Sidecar s{};
    if (readSidecar(sp, s) && isKvBacked(s.type) && !isServerZone(s.name))
      names.push_back(s.name);
  }
  if (ec) {
    LOGWARNING << "kv rent pass ended early" << SVAR(ec.message());
  }
  return names;
}

} // namespace

void FileHandler::sweepExpired() {
  std::lock_guard lk(storeMetaMutex_);
  if (!gcWalk_)
    gcWalk_ = std::make_unique<StoreWalk>(server_->_config().cesFileStoreDir);
  gcTurn(server_, std::chrono::hours(24));
}

void FileHandler::sweepExpiredInTurns() {
  std::lock_guard lk(storeMetaMutex_);
  if (gcWalk_) return;   // a pass runs already
  gcWalk_ = std::make_unique<StoreWalk>(server_->_config().cesFileStoreDir);
  postGcTurn();
}

void FileHandler::sweepKvRent(uint64_t nowUs) {
  const RentRate rate = beginKvSweep(nowUs);
  const auto& cfg = server_->_config();
  for (const auto& name : meteredStoreNames(cfg.cesFileStoreDir))
    sweepKvStore(name, nowUs, rate, cfg.feeFileRent);
}

void FileHandler::sweepKvRentInTurns() {
  sweepKvStoresFrom(std::make_shared<const std::vector<std::string>>(
                        meteredStoreNames(server_->_config().cesFileStoreDir)),
                    0, beginKvSweep(getMicrosSinceEpoch()));
}

void FileHandler::sweepKvStoresFrom(
    std::shared_ptr<const std::vector<std::string>> names, size_t at,
    RentRate rate) {
  if (stopped_.load() || at >= names->size()) return;
  CesServer* server = server_;
  sweepKvStore((*names)[at], getMicrosSinceEpoch(), rate,
               server->_config().feeFileRent);
  if (auto ex = server->_rpcTaskIOExecutor())
    boost::asio::post(ex, [server, names, at, rate]() {
      if (FileHandler* fh = server->fileHandler())
        fh->sweepKvStoresFrom(names, at + 1, rate);
    });
}

void FileHandler::settleRent(int64_t fee, const boost::asio::any_io_executor& ex) {
  const std::string& dir = server_->_config().cesFileStoreDir;
  const int64_t old = rentFee_;
  if (old >= 0 && old != fee) {
    const RentRate kvRate = beginKvSweep(getMicrosSinceEpoch());
    std::vector<std::string> names;
    walkFileStore(dir, [&](const std::filesystem::path&,
                           const std::filesystem::path&, Sidecar& s) {
      if (!isServerZone(s.name)) names.push_back(s.name);
    });
    for (const auto& name : names) {
      auto settle = [&] { settleFile(name, old, kvRate); };
      if (ex) runSync(ex, settle);
      else settle();
    }
    LOGINFO << "file rent settled" << VAR(old) << VAR(fee) << VAR(names.size());
  }
  std::lock_guard lk(storeMetaMutex_);
  rentFee_ = fee;
  adjustStoreMeta(this, dir, 0, 0);
}

void FileHandler::settleFile(const std::string& name, int64_t fee, RentRate kvRate) {
  const std::string& dir = server_->_config().cesFileStoreDir;
  const auto sPath = resolveSidecarPath(dir, name);
  Sidecar sc{};
  if (!readSidecar(sPath, sc)) return;
  if (isKvBacked(sc.type))
    sweepKvStore(name, getMicrosSinceEpoch(), kvRate, fee);
  if (sc.type == kFileTypeKv) return;

  SealPathGuard guard(this, name, /*acquire=*/false);
  if (!guard.tryAcquireWait() || !readSidecar(sPath, sc)) return;
  const uint64_t now = getMicrosSinceEpoch();
  const uint64_t index = rentIndex();
  const uint64_t owed = owedRentOf(sc, fee, now, index);
  if (owed == 0) {
    markRentCharged(sc, now, index);
    writeSidecar(sPath, sc);
    return;
  }
  // The record of a hidden file does not end with its rent.
  if (sc.quarantined && !coveredWithHold(server_, sc, owed)) return;
  chargeRentOrDelete(server_, resolveContentPath(dir, name), sPath, sc, fee, dir);
}

void FileHandler::noteCapChange() {
  std::lock_guard lk(storeMetaMutex_);
  adjustStoreMeta(this, server_->_config().cesFileStoreDir, 0, 0);
}

void FileHandler::sweepKvStore(const std::string& name, uint64_t now,
                               RentRate rate, int64_t feeRent) {
  CesServer* server = server_;
  const auto& cfg = server->_config();

  // logkv update/flush throw on a disk error. This runs on rpcTaskIO_, so an
  // escaped throw would terminate the server; contain it per store (one bad
  // store is skipped, the rest still sweep).
  try {
      auto sPath = resolveSidecarPath(cfg.cesFileStoreDir, name);
      Sidecar sc{};
      if (!readSidecar(sPath, sc)) return;       // removed between walk and now
      if (!isKvBacked(sc.type)) return;

      uint64_t liveBytes = 0;
      bool emptyStore = false;
      {
        std::lock_guard<std::mutex> kvLk(server->fileHandler()->kv_->mutex);
        KvStore* st = kvStoreOpenLocked(server, cfg.cesFileStoreDir, name);
        if (!st) return;
        std::vector<logkv::Bytes> toErase;
        std::vector<std::pair<logkv::Bytes, logkv::Bytes>> toUpdate;
        for (auto& kv : st->getObjects()) {
          KvCell c{};
          if (!kvCellParse(kv.second, c)) continue;
          uint64_t bytes = kv.first.size() + kv.second.size();
          uint64_t owed = kvOwedRent(bytes, feeRent, c, now, rate);
          uint64_t charge = owed < c.balance ? owed : c.balance;
          uint64_t nb = c.balance - charge;
          if (nb == 0) {
            toErase.push_back(kv.first);
            continue;
          }
          liveBytes += bytes;
          // Rent below one unit stays owed, and adds up.
          if (owed == 0 && feeRent > 0) continue;
          // Copy user bytes now: c.user points into the stored value.
          toUpdate.emplace_back(kv.first, kvCellBuild(nb, now, c.user, c.userLen));
        }
        for (auto& [k, v] : toUpdate) st->update(k, v);
        for (auto& k : toErase) st->erase(k);
        if (!toUpdate.empty() || !toErase.empty()) {
          st->flush(true);
          server->fileHandler()->kv_->mutationGen[
              resolveContentPath(cfg.cesFileStoreDir, name).string()]++;
        }
        // The sweep iterated the whole live map, so set the live counter from
        // it (correcting any drift), then compact: the sweep's rewrites have
        // grown the events log; once it outgrows the live data, fold it into a
        // fresh snapshot.
        server->fileHandler()->kv_->liveBytes[
            resolveContentPath(cfg.cesFileStoreDir, name).string()] = liveBytes;
        kvCompact(st, liveBytes);
        // Rent was prepaid (burned) at deposit; the sweep only counts it down in
        // each cell header and evicts at 0. No ledger debit. Update the sidecar
        // disk-size estimate against the now-smaller live data.
        kvRefreshQuotaLocked(server, cfg.cesFileStoreDir, name, st);
        emptyStore = st->getObjects().empty();
      }
      // An empty kv file pays no rent. A service pays its shell rent, and
      // sweepQuarantine owns a quarantined file.
      if (emptyStore && sc.type == kFileTypeKv) {
        auto cPath = resolveContentPath(cfg.cesFileStoreDir, name);
        Sidecar cur{};   // the sweep can change the sidecar size
        if (readSidecar(sPath, cur) && cur.type == kFileTypeKv && !cur.quarantined) {
          const uint64_t last = kvLastActivityUs(cPath, cur);
          if (now > last && now - last >= kKvEmptyGraceUs)
            removeMeteredFile(server, cfg.cesFileStoreDir, cPath, sPath, cur);
        }
      }
  } catch (const std::exception& e) {
    LOGDEBUG << "kv rent sweep skipped a store" << SVAR(name) << SVAR(e.what());
  } catch (...) {
    LOGDEBUG << "kv rent sweep skipped a store" << SVAR(name);
  }
}

bool FileHandler::readProgramPubkey(
    const std::string& name,
    std::array<uint8_t, 32>& outProgramPubkey) {
  CesServer* server = server_;
  if (!server) return false;
  const auto& cfg = server->_config();
  Sidecar sc{};
  if (!loadSidecar(server, cfg.cesFileStoreDir, name, sc)) return false;
  outProgramPubkey = sc.program_pubkey;
  return true;
}

// Read the file's program-account ed25519 private key from its sidecar.
// All-zero on success means the account has no signing key (no remote
// signing). False if the sidecar is unreadable.
bool FileHandler::readProgramPrivkey(
    const std::string& name,
    std::array<uint8_t, 32>& outProgramPrivkey) {
  CesServer* server = server_;
  if (!server) return false;
  const auto& cfg = server->_config();
  Sidecar sc{};
  if (!loadSidecar(server, cfg.cesFileStoreDir, name, sc)) return false;
  outProgramPrivkey = sc.program_privkey;
  return true;
}

uint8_t FileHandler::checkName(const std::string& name) {
  return validateCesFileName(name);
}

uint8_t FileHandler::checkPrivateZone(const std::string& name,
                                      const minx::Hash& caller) {
  return isMailZone(name) && !ownMailPath(name, caller) ? CES_ERROR_NOT_OWNER
                                                        : CES_OK;
}

bool FileHandler::readOwnerAndBalance(
    const std::string& name,
    std::array<uint8_t, 32>& outOwnerPubkey,
    uint64_t& outFileBalance) {
  CesServer* server = server_;
  if (!server) return false;
  const auto& cfg = server->_config();
  auto sPath = resolveSidecarPath(cfg.cesFileStoreDir, name);
  auto cPath = resolveContentPath(cfg.cesFileStoreDir, name);
  Sidecar sc{};
  if (!loadSidecar(server, cfg.cesFileStoreDir, name, sc)) return false;
  if (sc.quarantined) return false;
  if (!chargeRentOrDelete(server, cPath, sPath, sc, cfg.feeFileRent,
                          cfg.cesFileStoreDir)) {
    // chargeRentOrDelete already fired notifyDeletion + removed disk.
    return false;
  }
  outOwnerPubkey = sc.owner_pubkey;
  outFileBalance = readProgramAccountBalance(server, sc);
  return true;
}

bool FileHandler::creditBalance(const std::string& name, uint64_t amount) {
  CesServer* server = server_;
  if (!server) return false;
  if (amount == 0) return true;
  // /s/ files are unmetered - operator donates via the reconcile-time
  // top-up. Treat additional credits as a no-op; the /s/ balance is
  // decorative and never consulted for billing.
  if (isServerZone(name)) return true;
  const auto& cfg = server->_config();
  auto sPath = resolveSidecarPath(cfg.cesFileStoreDir, name);
  auto cPath = resolveContentPath(cfg.cesFileStoreDir, name);
  Sidecar sc{};
  if (!readSidecar(sPath, sc)) return false;
  if (sc.quarantined) return false;
  if (!chargeRentOrDelete(server, cPath, sPath, sc, cfg.feeFileRent,
                          cfg.cesFileStoreDir)) {
    return false; // chargeRentOrDelete already notified
  }
  creditProgramAccount(server, sc, amount);
  sc.modified_us = std::max(sc.modified_us, getMicrosSinceEpoch());
  writeSidecar(sPath, sc);
  return true;
}

uint64_t FileHandler::serviceComputeReserve() const {
  if (!server_) return 0;
  const auto& cfg = server_->_config();
  if (cfg.feeFileRent <= 0) return 0;
  // The wallet is an account. The daily maintenance takes the account fee from
  // it, and erases an account that has no more than the fee.
  return computeOwedRent(kStoreBaseBytes, cfg.feeFileRent, 0, kUsecsPerDay) +
         server_->discountFee(FeeKind::AccountRent, cfg.feeAccount);
}

uint64_t FileHandler::reserveOf(const minx::Hash& account) {
  std::string path;
  if (!findPathByProgramPubkey(account, path) || isServerZone(path)) return 0;
  std::lock_guard<std::mutex> lk(serviceIndexMutex_);
  return pathToOwnerHex_.count(path) ? serviceComputeReserve() : 0;   // only services are in it
}

bool FileHandler::debitBalance(const std::string& name, uint64_t amount,
                               bool* deferred, bool collectPartial,
                               bool purchase) {
  if (deferred) *deferred = false;
  CesServer* server = server_;
  if (!server) return false;
  // /s/ files are unmetered - operator donates everything via the
  // reconcile-time top-up. Treat any debit as a successful no-op so
  // the compute supervisor tick / /s/ program ops don't accidentally
  // trip the balance-exhausted deletion path.
  if (isServerZone(name)) return true;
  const auto& cfg = server->_config();
  auto sPath = resolveSidecarPath(cfg.cesFileStoreDir, name);
  auto cPath = resolveContentPath(cfg.cesFileStoreDir, name);
  Sidecar sc{};
  if (!readSidecar(sPath, sc)) return false;
  if (sc.quarantined) return false;
  if (!chargeRentOrDelete(server, cPath, sPath, sc, cfg.feeFileRent,
                          cfg.cesFileStoreDir)) {
    return false; // chargeRentOrDelete already notified
  }

  // A service stays, and the compute supervisor ends its Activation only.
  // Its shell rent removes it later (chargeRentOrDelete, gcTurn).
  if (sc.type == kFileTypeService) {
    const ServiceDebit d = debitServiceWallet(
        server, sc, amount, serviceComputeReserve(), collectPartial);
    if (d == ServiceDebit::Paid) {
      sc.modified_us = std::max(sc.modified_us, getMicrosSinceEpoch());
      writeSidecar(sPath, sc);
      return true;
    }
    if (d == ServiceDebit::Deferred && deferred) *deferred = true;
    return false;
  }

  auto debit = debitProgramAccount(server, sc, amount);
  bool insufficient = !debit.ok;

  // A call in flight holds credits of this account that come back when it
  // ends. When they cover the shortfall the file stays: the debit fails and
  // the caller can try again later.
  if (insufficient && coveredWithHold(server, sc, amount)) {
    if (deferred) *deferred = true;
    return false;
  }
  if (insufficient && purchase) return false;
  if (insufficient) {
    // Flat file debit exhaustion - treat exactly like rent exhaustion: delete.
    std::error_code ec;
    std::filesystem::remove(cPath, ec);
    std::filesystem::remove(sPath, ec);
    unindexFile(server->fileHandler(), sc.name);
    {
      std::filesystem::path p = cPath.parent_path();
      std::filesystem::path base = cfg.cesFileStoreDir;
      while (p != base) {
        std::error_code rmec;
        if (!std::filesystem::remove(p, rmec)) break;
        p = p.parent_path();
      }
    }
    {
      std::lock_guard lk(server->fileHandler()->storeMetaMutex_);
      adjustStoreMeta(server->fileHandler(), cfg.cesFileStoreDir, -1,
                      -static_cast<int64_t>(storeBytesOf(sc)));
    }
    notifyDeletion(server, sc.name);
    return false;
  }
  sc.modified_us = std::max(sc.modified_us, getMicrosSinceEpoch());
  writeSidecar(sPath, sc);
  return true;   // the credits moved, also when only the time stamp is not saved
}

void FileHandler::registerDeletionCallback(
    std::function<void(const std::string&)> cb) {
  if (!cb) return;
  std::lock_guard lk(deletionCallbacksMutex_);
  deletionCallbacks_.push_back(std::move(cb));
}

void FileHandler::registerBlockCallback(
    std::function<void(const std::string&)> cb) {
  if (!cb) return;
  std::lock_guard lk(deletionCallbacksMutex_);
  blockCallbacks_.push_back(std::move(cb));
}

uint64_t FileHandler::registerFileEventCallback(
    std::function<void(const FileEvent&)> cb) {
  if (!cb) return 0;
  std::lock_guard lk(fileEventsMutex_);
  uint64_t id = nextFileEventCbId_++;
  fileEventCallbacks_.emplace_back(id, std::move(cb));
  fileEventsEnabled_.store(true, std::memory_order_relaxed);
  return id;
}

void FileHandler::unregisterFileEventCallback(uint64_t id) {
  if (id == 0) return;
  std::lock_guard lk(fileEventsMutex_);
  fileEventCallbacks_.erase(
      std::remove_if(fileEventCallbacks_.begin(), fileEventCallbacks_.end(),
                     [id](const auto& e) { return e.first == id; }),
      fileEventCallbacks_.end());
  if (fileEventCallbacks_.empty())
    fileEventsEnabled_.store(false, std::memory_order_relaxed);
}

std::vector<FileEvent> FileHandler::fileEventsSince(uint64_t sinceSeq,
                                                    uint64_t& outHi) {
  std::lock_guard lk(fileEventsMutex_);
  outHi = nextFileEventSeq_ > 0 ? nextFileEventSeq_ - 1 : 0;
  std::vector<FileEvent> out;
  for (const auto& ev : fileEventsRing_) {
    if (ev.seq > sinceSeq) out.push_back(ev);
  }
  return out;
}

namespace {

AdminFileInfo sidecarToAdminInfo(const Sidecar& s) {
  AdminFileInfo info;
  info.name = s.name;
  info.size = s.size;
  info.createdUs = s.created_us;
  info.modifiedUs = s.modified_us;
  info.ownerHex = hexOf(s.owner_pubkey.data(), s.owner_pubkey.size());
  info.type = s.type;
  info.quarantined = s.quarantined;
  info.quarantineReason = s.quarantine_reason;
  info.quarantineCategory = s.quarantine_category;
  info.quarantinedUs = s.quarantined_us;
  info.checkedUs = s.checked_us;
  info.released = s.released;
  return info;
}

template <typename Fn>
bool runSerializedOnRpcTask(CesServer* server, std::atomic<bool>& stopped,
                            Fn&& fn) {
  if (!server || stopped.load()) return false;
  auto ex = server->_rpcTaskIOExecutor();
  if (!ex) return false;
  auto pr = std::make_shared<std::promise<bool>>();
  auto fut = pr->get_future();
  // 0 = queued, 1 = started, 2 = abandoned. An abandoned op never starts,
  // and an already-started op is waited on before returning so caller state
  // cannot outlive stack/member lifetimes.
  auto state = std::make_shared<std::atomic<int>>(0);
  boost::asio::post(ex, [pr, state, f = std::forward<Fn>(fn)]() mutable {
    int queued = 0;
    if (!state->compare_exchange_strong(queued, 1)) return;
    try {
      pr->set_value(f());
    } catch (...) {
      pr->set_value(false);
    }
  });
  if (fut.wait_for(std::chrono::seconds(10)) != std::future_status::ready) {
    int queued = 0;
    if (state->compare_exchange_strong(queued, 2)) return false;
    fut.wait();
  }
  try {
    return fut.get();
  } catch (const std::future_error&) {
    return false;
  }
}

}  // namespace

std::vector<AdminFileInfo> FileHandler::listFiles(
    const std::vector<std::string>& zones, bool onlyQuarantined, size_t limit) {
  std::vector<AdminFileInfo> out;
  if (!server_) return out;
  auto zoneAllowed = [&](const std::string& name) -> bool {
    if (isMailZone(name)) return false;   // Hard invariant: never expose /m/
    if (zones.empty()) return onlyQuarantined || !isServerZone(name);
    for (const auto& z : zones) {
      if (z.empty() || z.rfind("/m", 0) == 0) continue;
      if (z.back() == '/') {
        if (name.rfind(z, 0) == 0) return true;
      } else {
        if (name == z || name.rfind(z + "/", 0) == 0) return true;
      }
    }
    return false;
  };

  // Fast O(Q) in-memory index for quarantine views (avoids walking disk on 1s ticks).
  if (onlyQuarantined) {
    std::lock_guard lk(quarantineIndexMutex_);
    for (const auto& [k, info] : quarantinedFiles_) {
      if (!zoneAllowed(info.name)) continue;
      out.push_back(info);
    }
    std::sort(out.begin(), out.end(),
              [](const AdminFileInfo& a, const AdminFileInfo& b) {
                return a.quarantinedUs > b.quarantinedUs;
              });
    if (limit > 0 && out.size() > limit) out.resize(limit);
    return out;
  }

  const std::string& dir = server_->_config().cesFileStoreDir;
  if (dir.empty()) return out;
  walkFileStore(std::filesystem::path(dir),
    [&](const std::filesystem::path&, const std::filesystem::path&, Sidecar& s) {
      if (!zoneAllowed(s.name)) return;
      out.push_back(sidecarToAdminInfo(s));
    });
  std::sort(out.begin(), out.end(),
            [](const AdminFileInfo& a, const AdminFileInfo& b) {
              return a.modifiedUs > b.modifiedUs;
            });
  if (limit > 0 && out.size() > limit) out.resize(limit);
  return out;
}

bool FileHandler::adminReadFile(const std::string& name, uint64_t maxBytes,
                                ces::Bytes& outData, uint64_t& outTotalSize,
                                std::string& outSha256Hex,
                                uint8_t& outFileType) {
  outData.clear();
  outTotalSize = 0;
  outSha256Hex.clear();
  outFileType = kFileTypeFlat;
  if (!server_ || validateCesFileName(name) != CES_OK) return false;
  if (isMailZone(name)) return false;   // Hard invariant: never read /m/
  const std::string& dir = server_->_config().cesFileStoreDir;
  if (dir.empty()) return false;
  auto sPath = resolveSidecarPath(dir, name);
  auto cPath = resolveContentPath(dir, name);
  Sidecar sc{};
  if (!readSidecar(sPath, sc)) return false;
  outFileType = sc.type;

  // Public KV or Service store: serialize bounded "key: value\n" text and hash in one pass.
  if (isKvBacked(sc.type)) {
    if (!kv_) return false;
    std::lock_guard<std::mutex> kvLk(kv_->mutex);
    KvStore* st = kvStoreOpenLocked(server_, dir, name);
    if (!st) return false;
    CryptoPP::SHA256 hasher;
    const uint64_t cap = std::min<uint64_t>(maxBytes, 1024ull * 1024);
    for (const auto& entry : st->getObjects()) {
      KvCell c{};
      if (!kvCellParse(entry.second, c)) continue;
      if (outData.size() >= cap) break;
      auto appendBounded = [&](const uint8_t* p, size_t n) {
        if (n == 0 || outData.size() >= cap) return;
        size_t take = std::min<size_t>(n, static_cast<size_t>(cap - outData.size()));
        outData.insert(outData.end(), p, p + take);
        hasher.Update(p, take);
      };
      appendBounded(reinterpret_cast<const uint8_t*>(entry.first.data()),
                    entry.first.size());
      static constexpr uint8_t kSep[2] = {':', ' '};
      appendBounded(kSep, 2);
      appendBounded(reinterpret_cast<const uint8_t*>(c.user), c.userLen);
      static constexpr uint8_t kNl[1] = {'\n'};
      appendBounded(kNl, 1);
    }
    outTotalSize = outData.size();
    uint8_t digest[32];
    hasher.Final(digest);
    outSha256Hex = hexOf(digest, sizeof(digest));
    return true;
  }

  // Flat file: single streaming pass computes SHA-256 (up to 64 MiB) while
  // capturing up to maxBytes directly with zero base64 or sidecar reparsing.
  std::ifstream f(cPath, std::ios::binary);
  if (!f) return false;
  outTotalSize = sc.size;
  constexpr uint64_t kHashCap = 64ull * 1024 * 1024;
  const uint64_t readCap = std::min<uint64_t>(maxBytes, kHashCap);
  if (readCap > 0 && outTotalSize > 0)
    outData.reserve(static_cast<size_t>(std::min<uint64_t>(readCap, outTotalSize)));

  CryptoPP::SHA256 hasher;
  uint64_t pos = 0;
  uint8_t buf[32768];
  while (pos < kHashCap) {
    f.read(reinterpret_cast<char*>(buf), sizeof(buf));
    std::streamsize got = f.gcount();
    if (got <= 0) break;
    uint64_t n = static_cast<uint64_t>(got);
    hasher.Update(buf, static_cast<size_t>(n));
    if (pos < readCap) {
      uint64_t end = std::min<uint64_t>(n, readCap - pos);
      outData.insert(outData.end(), buf, buf + end);
    }
    pos += n;
  }
  if (outTotalSize <= kHashCap) {
    uint8_t digest[32];
    hasher.Final(digest);
    outSha256Hex = hexOf(digest, sizeof(digest));
  }
  return true;
}

namespace {

constexpr uint64_t kAuditHashCap = 64ull * 1024 * 1024;
constexpr uint64_t kAuditKvCap = 1024ull * 1024;

bool serializeKvForAuditLocked(CesServer* server, FileKvCache* kv,
                               const std::string& dir, const std::string& name,
                               const L2Billing& bill, ces::Bytes& outFull,
                               std::string* outSha256Hex = nullptr,
                               uint64_t* outMutationGen = nullptr) {
  if (!kv) return false;
  std::lock_guard<std::mutex> kvLk(kv->mutex);
  KvStore* st = nullptr;
  if (kvOpenPaidLocked(server, name, bill, st) != CES_OK) return false;
  if (outMutationGen) {
    std::string key = resolveContentPath(dir, name).string();
    auto git = kv->mutationGen.find(key);
    *outMutationGen = (git != kv->mutationGen.end()) ? git->second : 0;
  }
  outFull.clear();
  CryptoPP::SHA256 hasher;
  for (const auto& entry : st->getObjects()) {
    KvCell c{};
    if (!kvCellParse(entry.second, c)) continue;
    if (outFull.size() >= kAuditKvCap) break;
    auto appendBounded = [&](const uint8_t* p, size_t n) {
      if (n == 0 || outFull.size() >= kAuditKvCap) return;
      size_t take = std::min<size_t>(
          n, static_cast<size_t>(kAuditKvCap - outFull.size()));
      outFull.insert(outFull.end(), p, p + take);
      if (outSha256Hex) hasher.Update(p, take);
    };
    appendBounded(reinterpret_cast<const uint8_t*>(entry.first.data()),
                  entry.first.size());
    static constexpr uint8_t kSep[2] = {':', ' '};
    appendBounded(kSep, 2);
    appendBounded(reinterpret_cast<const uint8_t*>(c.user), c.userLen);
    static constexpr uint8_t kNl[1] = {'\n'};
    appendBounded(kNl, 1);
  }
  if (outSha256Hex) {
    uint8_t digest[32];
    hasher.Final(digest);
    *outSha256Hex = hexOf(digest, sizeof(digest));
  }
  return true;
}

std::string hashBytesOffThread(const ces::Bytes& data) {
  CryptoPP::SHA256 hasher;
  if (!data.empty()) hasher.Update(data.data(), data.size());
  uint8_t digest[32];
  hasher.Final(digest);
  return hexOf(digest, sizeof(digest));
}

// Compute SHA-256 of an open flat-file stream off rpcTaskIOThread_.
bool hashOpenFlatFileOffThread(FILE* fp, uint64_t offset, uint64_t want,
                               ces::Bytes* outData, std::string& outSha256Hex,
                               uint64_t& outReadBytes) {
  outReadBytes = 0;
  if (outData) {
    outData->clear();
    if (want > 0) outData->reserve(static_cast<size_t>(want));
  }
  const uint64_t captureEnd = offset + want;
  CryptoPP::SHA256 hasher;
  uint64_t pos = 0;
  uint8_t buf[32768];
  while (true) {
    size_t got = std::fread(buf, 1, sizeof(buf), fp);
    if (got == 0) {
      if (std::ferror(fp)) return false;
      break;
    }
    uint64_t n = static_cast<uint64_t>(got);
    if (pos + n > kAuditHashCap) {
      outReadBytes = pos + n;
      return false;
    }
    hasher.Update(buf, got);
    uint64_t chunkEnd = pos + n;
    if (outData && want > 0 && chunkEnd > offset && pos < captureEnd) {
      uint64_t s = std::max(pos, offset) - pos;
      uint64_t e = std::min(chunkEnd, captureEnd) - pos;
      outData->insert(outData->end(), buf + s, buf + e);
    }
    pos = chunkEnd;
  }
  outReadBytes = pos;
  uint8_t digest[32];
  hasher.Final(digest);
  outSha256Hex = hexOf(digest, sizeof(digest));
  return true;
}

// Moves when the bytes of a flat file change. The modified_us of the sidecar also
// moves with a deposit, a sale, a new price and the bill of a program.
struct ContentStamp {
  uint64_t inode = 0;
  uint64_t size = 0;
  int64_t sec = 0;
  int64_t nsec = 0;
  bool operator==(const ContentStamp&) const = default;
};

bool readContentStamp(const std::filesystem::path& cPath, ContentStamp& out) {
  struct stat st{};
  if (::stat(cPath.c_str(), &st) != 0) return false;
  out = {static_cast<uint64_t>(st.st_ino), static_cast<uint64_t>(st.st_size),
         static_cast<int64_t>(st.st_mtim.tv_sec),
         static_cast<int64_t>(st.st_mtim.tv_nsec)};
  return true;
}

struct AuditOpenSnapshot {
  bool isKv = false;
  uint8_t origType = kFileTypeFlat;
  uint64_t size = 0;
  uint64_t modifiedUs = 0;
  uint64_t kvMutationGen = 0;
  ContentStamp stamp;   // of a flat file
  std::array<uint8_t, 32> ownerPubkey{};
  std::array<uint8_t, 32> programPubkey{};
  std::string ownerHex;
  std::shared_ptr<FILE> fp;
  ces::Bytes kvData;
  std::string kvSha256Hex;
};

}  // namespace

bool FileHandler::isValidPublicAuditPath(const std::string& name) {
  if (validateCesFileName(name) != CES_OK) return false;
  if (isMailZone(name) || isServerZone(name)) return false;
  return true;
}

bool FileHandler::auditStatPublicFile(const std::string& name,
                                      const std::string& callerHex,
                                      uint64_t& outTotalSize,
                                      std::string& outSha256Hex,
                                      std::string& outOwnerHex,
                                      uint64_t* outModifiedUs) {
  ces::Bytes dummy;
  return auditReadPublicFile(name, callerHex, 0, 0, dummy, outTotalSize,
                             outSha256Hex, outOwnerHex, outModifiedUs);
}

bool FileHandler::auditReadPublicFile(
    const std::string& name, const std::string& callerHex, uint64_t offset,
    uint64_t maxBytes, ces::Bytes& outData, uint64_t& outTotalSize,
    std::string& outSha256Hex, std::string& outOwnerHex,
    uint64_t* outModifiedUs, std::array<uint8_t, 32>* outProgramPubkey,
    uint64_t knownModifiedUs, uint64_t knownTotalSize,
    const std::string* knownSha256Hex, const std::string* knownOwnerHex,
    const std::array<uint8_t, 32>* knownProgramPubkey,
    uint64_t* outDiskBytesRead, ces::Bytes* outKvSnapshot) {
  outData.clear();
  outTotalSize = 0;
  outSha256Hex.clear();
  outOwnerHex.clear();
  if (outModifiedUs) *outModifiedUs = 0;
  if (outProgramPubkey) outProgramPubkey->fill(0);
  if (outDiskBytesRead) *outDiskBytesRead = 0;
  if (outKvSnapshot) outKvSnapshot->clear();
  if (!server_ || !isValidPublicAuditPath(name)) return false;
  const std::string dir = server_->_config().cesFileStoreDir;
  if (dir.empty()) return false;

  // All inputs are captured by value and outputs live in heap-owned `snap` so
  // no stack reference ever crosses rpcTaskIO_ (safe even on timeout).
  auto snap = std::make_shared<AuditOpenSnapshot>();
  const bool opened = runSerializedOnRpcTask(
      server_, stopped_,
      [this, dir, name, callerHex, offset, snap]() -> bool {
        auto sPath = resolveSidecarPath(dir, name);
        auto cPath = resolveContentPath(dir, name);
        Sidecar sc{};
        if (!readSidecar(sPath, sc)) return false;
        if (sc.quarantined) return false;
        std::string ownerHex =
            hexOf(sc.owner_pubkey.data(), sc.owner_pubkey.size());
        // Non-owners cannot use builtin:audit to read paywalled files for free. No
        // reader pays the price of a kv store (kvReadGate), so it hides nothing.
        if (sc.price_per_kb > 0 && !isKvBacked(sc.type) && callerHex != ownerHex)
          return false;
        // The KV state of a service is private to its owner (see kvReadGate).
        if (sc.type == kFileTypeService && callerHex != ownerHex) return false;
        snap->ownerPubkey = sc.owner_pubkey;
        snap->programPubkey = sc.program_pubkey;
        snap->ownerHex = std::move(ownerHex);
        snap->modifiedUs = sc.modified_us;
        snap->origType = sc.type;

        if (isKvBacked(sc.type)) {
          snap->isKv = true;
          // The caller pays for the load of a closed store, as a program does.
          minx::Hash payer{};
          if (!hexTo(callerHex, payer.data(), payer.size())) return false;
          // Copy bounded KV bytes on rpcTaskIO_ without hashing; SHA-256 runs
          // off-thread below so rpcTaskIO_ is not stalled by hashing.
          if (!serializeKvForAuditLocked(server_, kv_.get(), dir, name,
                                         accountBilling(payer), snap->kvData,
                                         nullptr)) {
            return false;
          }
          snap->size = snap->kvData.size();
          return true;
        }

        if (sc.size > kAuditHashCap || offset > sc.size) return false;
        snap->size = sc.size;
        if (!readContentStamp(cPath, snap->stamp)) return false;
        FILE* raw = std::fopen(cPath.string().c_str(), "rb");
        if (!raw) return false;
        snap->fp = std::shared_ptr<FILE>(raw, [](FILE* f) {
          if (f) std::fclose(f);
        });
        return true;
      });
  if (!opened) return false;

  if (snap->isKv) {
    outOwnerHex = snap->ownerHex;
    outTotalSize = snap->size;
    outSha256Hex = hashBytesOffThread(snap->kvData);
    if (outModifiedUs) *outModifiedUs = snap->modifiedUs;
    if (outProgramPubkey) *outProgramPubkey = snap->programPubkey;
    if (outDiskBytesRead) *outDiskBytesRead = snap->size;
    if (outKvSnapshot) *outKvSnapshot = snap->kvData;
    if (offset > snap->size) return false;
    size_t take = std::min<size_t>(
        static_cast<size_t>(maxBytes),
        snap->kvData.size() - static_cast<size_t>(offset));
    outData.assign(snap->kvData.begin() + static_cast<ptrdiff_t>(offset),
                   snap->kvData.begin() + static_cast<ptrdiff_t>(offset + take));
    return true;
  }

  // Heavy flat-file read and SHA-256 hashing run OFF rpcTaskIOThread_ on the
  // audit worker thread, then sidecar metadata is re-verified atomically on
  // rpcTaskIO_ so concurrent mutations never produce torn reads.
  const uint64_t avail = snap->size - offset;
  const uint64_t want = std::min<uint64_t>(maxBytes, avail);
  ces::Bytes localData;
  std::string localSha;
  uint64_t readBytes = 0;

  const bool canFastSeek =
      knownSha256Hex != nullptr && !knownSha256Hex->empty() &&
      knownOwnerHex != nullptr && snap->ownerHex == *knownOwnerHex &&
      knownProgramPubkey != nullptr &&
      snap->programPubkey == *knownProgramPubkey &&
      knownModifiedUs != 0 && snap->modifiedUs == knownModifiedUs &&
      snap->size == knownTotalSize;
  if (canFastSeek) {
    if (want > 0) {
      if (std::fseek(snap->fp.get(), static_cast<long>(offset), SEEK_SET) != 0)
        return false;
      localData.resize(static_cast<size_t>(want));
      size_t got = std::fread(localData.data(), 1, static_cast<size_t>(want),
                              snap->fp.get());
      readBytes = static_cast<uint64_t>(got);
      if (outDiskBytesRead) *outDiskBytesRead = readBytes;
      if (std::ferror(snap->fp.get())) return false;
      localData.resize(got);
    }
    localSha = *knownSha256Hex;
  } else {
    bool ok = hashOpenFlatFileOffThread(snap->fp.get(), offset, want,
                                        want > 0 ? &localData : nullptr,
                                        localSha, readBytes);
    if (outDiskBytesRead) *outDiskBytesRead = readBytes;
    if (!ok) return false;
  }
  snap->fp.reset();

  const ContentStamp expStamp = snap->stamp;
  const std::array<uint8_t, 32> expOwner = snap->ownerPubkey;
  const std::array<uint8_t, 32> expProg = snap->programPubkey;
  const bool unchanged = runSerializedOnRpcTask(
      server_, stopped_,
      [dir, name, expStamp, expOwner, expProg]() -> bool {
        Sidecar sc2{};
        if (!readSidecar(resolveSidecarPath(dir, name), sc2)) return false;
        ContentStamp now;
        return !sc2.quarantined && sc2.type == kFileTypeFlat &&
               readContentStamp(resolveContentPath(dir, name), now) &&
               now == expStamp &&
               sc2.owner_pubkey == expOwner && sc2.program_pubkey == expProg;
      });
  if (!unchanged) return false;

  outData = std::move(localData);
  outTotalSize = snap->size;
  outSha256Hex = std::move(localSha);
  outOwnerHex = std::move(snap->ownerHex);
  if (outModifiedUs) *outModifiedUs = snap->modifiedUs;
  if (outProgramPubkey) *outProgramPubkey = snap->programPubkey;
  return true;
}

bool FileHandler::isReleased(const std::string& name) {
  Sidecar sc{};
  return server_ && isValidPublicAuditPath(name) &&
         readSidecar(resolveSidecarPath(server_->_config().cesFileStoreDir, name), sc) &&
         sc.released;
}

bool FileHandler::markChecked(const std::string& name,
                              std::function<bool()> unchanged) {
  if (!server_ || !isValidPublicAuditPath(name)) return false;
  const std::string dir = server_->_config().cesFileStoreDir;
  if (dir.empty()) return false;
  // A flat file tells its change under the path guard, and a store in the same task
  // of rpcTaskIO_ that changes it. So `unchanged` knows each change before this one.
  return runSerializedOnRpcTask(
      server_, stopped_,
      [this, dir, name, unchanged = std::move(unchanged)]() -> bool {
        SealPathGuard pathGuard(this, name, /*acquire=*/false);
        if (!pathGuard.tryAcquireWait(8, 25)) return false;
        auto sPath = resolveSidecarPath(dir, name);
        Sidecar sc{};
        if (!readSidecar(sPath, sc) || sc.quarantined || !unchanged()) return false;
        sc.checked_us = getMicrosSinceEpoch();
        return writeSidecar(sPath, sc);
      });
}

bool FileHandler::quarantineFile(const std::string& name,
                                 const std::string& reason,
                                 const std::string& category,
                                 bool evenReleased) {
  if (!server_ || validateCesFileName(name) != CES_OK) return false;
  // Hard invariant: never quarantine /s/ server files or /m/ private mail.
  if (isServerZone(name) || isMailZone(name)) return false;
  const std::string dir = server_->_config().cesFileStoreDir;
  if (dir.empty()) return false;
  return runSerializedOnRpcTask(server_, stopped_, [=, this]() -> bool {
    SealPathGuard pathGuard(this, name, /*acquire=*/false);
    if (!pathGuard.tryAcquireWait(8, 25)) return false;
    auto sPath = resolveSidecarPath(dir, name);
    Sidecar sc{};
    if (!readSidecar(sPath, sc) || (sc.released && !evenReleased)) return false;
    sc.quarantined = true;
    sc.quarantine_reason = truncateUtf8Copy(reason, 512);
    sc.quarantine_category = truncateUtf8Copy(category, 64);
    sc.quarantined_us = getMicrosSinceEpoch();
    sc.released = false;
    if (!writeSidecar(sPath, sc)) return false;
    {
      std::lock_guard lk(quarantineIndexMutex_);
      quarantinedFiles_[name] = sidecarToAdminInfo(sc);
    }
    unindexFile(this, name);
    // Terminate any running compute (cesluajitd) instances sourced from this file.
    notifyBlocked(server_, name);
    LOGWARNING << "file: quarantined" << SVAR(name) << SVAR(sc.quarantine_category)
               << SVAR(sc.quarantine_reason);
    notifyFileEvent(server_, "quarantine", name, sc.size,
                    hexOf(sc.owner_pubkey.data(), sc.owner_pubkey.size()));
    return true;
  });
}

bool FileHandler::quarantineFileIfMatch(const std::string& name,
                                        const std::string& expectedOwnerHex,
                                        const std::string& expectedSha256Hex,
                                        const std::string& reason,
                                        const std::string& category,
                                        bool evenReleased) {
  if (!server_ || !isValidPublicAuditPath(name)) return false;
  if (expectedOwnerHex.empty() || expectedSha256Hex.empty()) return false;
  const std::string dir = server_->_config().cesFileStoreDir;
  if (dir.empty()) return false;

  // Snapshot metadata + open flat FD on rpcTaskIO_, hash off-thread, then
  // atomically verify the file (its content stamp and its owner) and quarantine
  // on rpcTaskIO_.
  auto snap = std::make_shared<AuditOpenSnapshot>();
  const bool prepared = runSerializedOnRpcTask(
      server_, stopped_,
      [this, dir, name, expectedOwnerHex, expectedSha256Hex, snap]() -> bool {
        auto sPath = resolveSidecarPath(dir, name);
        Sidecar sc{};
        if (!readSidecar(sPath, sc) || sc.quarantined) return false;
        std::string curOwner =
            hexOf(sc.owner_pubkey.data(), sc.owner_pubkey.size());
        if (curOwner != expectedOwnerHex) return false;
        snap->ownerPubkey = sc.owner_pubkey;
        snap->programPubkey = sc.program_pubkey;
        snap->ownerHex = std::move(curOwner);
        snap->modifiedUs = sc.modified_us;
        snap->size = sc.size;
        snap->origType = sc.type;
        if (isKvBacked(sc.type)) {
          snap->isKv = true;
          return serializeKvForAuditLocked(server_, kv_.get(), dir, name,
                                           noBilling(), snap->kvData, nullptr,
                                           &snap->kvMutationGen);
        }
        if (sc.size > kAuditHashCap) return false;
        auto cPath = resolveContentPath(dir, name);
        if (!readContentStamp(cPath, snap->stamp)) return false;
        FILE* raw = std::fopen(cPath.string().c_str(), "rb");
        if (!raw) return false;
        snap->fp = std::shared_ptr<FILE>(raw, [](FILE* f) {
          if (f) std::fclose(f);
        });
        return true;
      });
  if (!prepared) return false;

  if (snap->isKv) {
    if (hashBytesOffThread(snap->kvData) != expectedSha256Hex) return false;
    snap->kvData.clear();
  } else {
    std::string curSha;
    uint64_t readBytes = 0;
    bool ok = hashOpenFlatFileOffThread(snap->fp.get(), 0, 0, nullptr, curSha,
                                        readBytes);
    snap->fp.reset();
    if (!ok || curSha != expectedSha256Hex) return false;
  }

  const ContentStamp expStamp = snap->stamp;
  const uint64_t expKvGen = snap->kvMutationGen;
  const std::array<uint8_t, 32> expOwner = snap->ownerPubkey;
  const std::array<uint8_t, 32> expProg = snap->programPubkey;
  const bool isKv = snap->isKv;
  const uint8_t expType = snap->origType;
  if (_testAfterHash) _testAfterHash();
  return runSerializedOnRpcTask(
      server_, stopped_,
      [this, dir, name, expectedOwnerHex, expectedSha256Hex, reason, category,
       expStamp, expKvGen, expOwner, expProg, isKv, expType, evenReleased]() -> bool {
        SealPathGuard pathGuard(this, name, /*acquire=*/false);
        if (!pathGuard.tryAcquireWait(8, 25)) return false;
        auto sPath = resolveSidecarPath(dir, name);
        Sidecar sc{};
        if (!readSidecar(sPath, sc) || sc.quarantined) return false;
        if (sc.released && !evenReleased) return false;
        if (sc.type != expType || sc.owner_pubkey != expOwner ||
            sc.program_pubkey != expProg) {
          return false;
        }
        ContentStamp now;
        if (!isKv && (!readContentStamp(resolveContentPath(dir, name), now) ||
                      !(now == expStamp))) {
          return false;
        }
        if (isKv && kv_) {
          std::lock_guard<std::mutex> klk(kv_->mutex);
          std::string key = resolveContentPath(dir, name).string();
          auto git = kv_->mutationGen.find(key);
          uint64_t curGen = (git != kv_->mutationGen.end()) ? git->second : 0;
          if (curGen != expKvGen) return false;
        }
        (void)expectedOwnerHex;
        (void)expectedSha256Hex;
        sc.quarantined = true;
        sc.quarantine_reason = truncateUtf8Copy(reason, 512);
        sc.quarantine_category = truncateUtf8Copy(category, 64);
        sc.quarantined_us = getMicrosSinceEpoch();
        sc.released = false;
        if (!writeSidecar(sPath, sc)) return false;
        {
          std::lock_guard lk(quarantineIndexMutex_);
          quarantinedFiles_[name] = sidecarToAdminInfo(sc);
        }
        unindexFile(this, name);
        notifyBlocked(server_, name);
        LOGWARNING << "file: quarantined" << SVAR(name)
                   << SVAR(sc.quarantine_category)
                   << SVAR(sc.quarantine_reason);
        notifyFileEvent(server_, "quarantine", name, sc.size, expectedOwnerHex);
        return true;
      });
}

bool FileHandler::unquarantineFile(const std::string& name) {
  if (!server_ || validateCesFileName(name) != CES_OK) return false;
  if (isServerZone(name) || isMailZone(name)) return false;
  const std::string dir = server_->_config().cesFileStoreDir;
  if (dir.empty()) return false;
  return runSerializedOnRpcTask(server_, stopped_, [=, this]() -> bool {
    SealPathGuard pathGuard(this, name, /*acquire=*/false);
    if (!pathGuard.tryAcquireWait(8, 25)) return false;
    auto sPath = resolveSidecarPath(dir, name);
    Sidecar sc{};
    if (!readSidecar(sPath, sc)) return false;
    if (!sc.quarantined) {
      std::lock_guard lk(quarantineIndexMutex_);
      quarantinedFiles_.erase(name);
      return true;
    }
    auto cPath = resolveContentPath(dir, name);
    std::error_code qec;
    auto cst = std::filesystem::status(cPath, qec);
    const bool contentMissing =
        (cst.type() == std::filesystem::file_type::not_found &&
         (!qec || qec == std::errc::no_such_file_or_directory));
    // If GC already stripped content bytes from a rent-expired quarantined reserved stub
    // (size == 0 or content confirmed missing — never on transient EIO!), remove the stub
    // cleanly via removeMeteredFile so store-meta totals stay exact.
    if (isReservedPublicPath(name) && (sc.size == 0 || contentMissing)) {
      refundProgramAccountToOwner(server_, sc);
      removeMeteredFile(server_, dir, cPath, sPath, sc);
      {
        std::lock_guard lk(quarantineIndexMutex_);
        quarantinedFiles_.erase(name);
      }
      LOGINFO << "file: unquarantined (removed rent-expired reserved stub)" << SVAR(name);
      return true;
    }
    sc.quarantined = false;
    sc.quarantine_reason.clear();
    sc.quarantine_category.clear();
    sc.quarantined_us = 0;
    sc.released = true;
    sc.checked_us = getMicrosSinceEpoch();   // the operator looked at it
    if (!writeSidecar(sPath, sc)) return false;
    {
      std::lock_guard lk(quarantineIndexMutex_);
      quarantinedFiles_.erase(name);
    }
    indexSidecar(this, sc);
    LOGINFO << "file: unquarantined" << SVAR(name);
    notifyFileEvent(server_, "unquarantine", name, sc.size,
                    hexOf(sc.owner_pubkey.data(), sc.owner_pubkey.size()));
    return true;
  });
}

bool FileHandler::adminDeleteFile(const std::string& name, bool evenReleased) {
  if (!server_ || validateCesFileName(name) != CES_OK) return false;
  // Hard invariant: never admin-delete /s/ server files or /m/ private mail.
  if (isServerZone(name) || isMailZone(name)) return false;
  const std::string dir = server_->_config().cesFileStoreDir;
  if (dir.empty()) return false;
  return runSerializedOnRpcTask(server_, stopped_, [=, this]() -> bool {
    auto sPath = resolveSidecarPath(dir, name);
    auto cPath = resolveContentPath(dir, name);
    Sidecar sc{};
    if (!readSidecar(sPath, sc) || (sc.released && !evenReleased)) return false;
    uint64_t size = sc.size;
    std::string ownerHex = hexOf(sc.owner_pubkey.data(), sc.owner_pubkey.size());
    // Refund any remaining prepaid rent balance from the file's program account
    // back to its owner so credits are never permanently orphaned in the ledger.
    refundProgramAccountToOwner(server_, sc);
    if (isKvBacked(sc.type) && kv_) {
      std::lock_guard<std::mutex> klk(kv_->mutex);
      std::string key = cPath.string();
      kv_->dropKeyLocked(key);
    }
    std::error_code ec;
    if (isKvBacked(sc.type)) std::filesystem::remove_all(cPath, ec);
    else                     std::filesystem::remove(cPath, ec);
    std::filesystem::remove(sPath, ec);
    unindexFile(this, name);
    {
      std::lock_guard lk(quarantineIndexMutex_);
      quarantinedFiles_.erase(name);
    }
    {
      std::lock_guard lk(storeMetaMutex_);
      adjustStoreMeta(this, dir, -1, -static_cast<int64_t>(storeBytesOf(sc)));
    }
    std::filesystem::path p = cPath.parent_path();
    std::filesystem::path base = dir;
    while (p != base) {
      std::error_code rmec;
      if (!std::filesystem::remove(p, rmec)) break;
      p = p.parent_path();
    }
    notifyBlocked(server_, name);
    notifyFileEvent(server_, "delete", name, size, ownerHex);
    LOGWARNING << "file: admin deleted" << SVAR(name) << VAR(size);
    return true;
  });
}

bool FileHandler::adminDeleteFileIfMatch(const std::string& name,
                                         const std::string& expectedOwnerHex,
                                         const std::string& expectedSha256Hex,
                                         bool evenReleased) {
  if (!server_ || !isValidPublicAuditPath(name)) return false;
  if (expectedOwnerHex.empty() || expectedSha256Hex.empty()) return false;
  const std::string dir = server_->_config().cesFileStoreDir;
  if (dir.empty()) return false;

  auto snap = std::make_shared<AuditOpenSnapshot>();
  const bool prepared = runSerializedOnRpcTask(
      server_, stopped_,
      [this, dir, name, expectedOwnerHex, expectedSha256Hex, snap]() -> bool {
        auto sPath = resolveSidecarPath(dir, name);
        Sidecar sc{};
        if (!readSidecar(sPath, sc) || sc.quarantined) return false;
        std::string ownerHex =
            hexOf(sc.owner_pubkey.data(), sc.owner_pubkey.size());
        if (ownerHex != expectedOwnerHex) return false;
        snap->ownerPubkey = sc.owner_pubkey;
        snap->programPubkey = sc.program_pubkey;
        snap->ownerHex = std::move(ownerHex);
        snap->modifiedUs = sc.modified_us;
        snap->size = sc.size;
        snap->origType = sc.type;
        if (isKvBacked(sc.type)) {
          snap->isKv = true;
          return serializeKvForAuditLocked(server_, kv_.get(), dir, name,
                                           noBilling(), snap->kvData, nullptr,
                                           &snap->kvMutationGen);
        }
        if (sc.size > kAuditHashCap) return false;
        auto cPath = resolveContentPath(dir, name);
        if (!readContentStamp(cPath, snap->stamp)) return false;
        FILE* raw = std::fopen(cPath.string().c_str(), "rb");
        if (!raw) return false;
        snap->fp = std::shared_ptr<FILE>(raw, [](FILE* f) {
          if (f) std::fclose(f);
        });
        return true;
      });
  if (!prepared) return false;

  if (snap->isKv) {
    if (hashBytesOffThread(snap->kvData) != expectedSha256Hex) return false;
    snap->kvData.clear();
  } else {
    std::string curSha;
    uint64_t readBytes = 0;
    bool ok = hashOpenFlatFileOffThread(snap->fp.get(), 0, 0, nullptr, curSha,
                                        readBytes);
    snap->fp.reset();
    if (!ok || curSha != expectedSha256Hex) return false;
  }

  const ContentStamp expStamp = snap->stamp;
  const uint64_t expKvGen = snap->kvMutationGen;
  const std::array<uint8_t, 32> expOwner = snap->ownerPubkey;
  const std::array<uint8_t, 32> expProg = snap->programPubkey;
  const bool isKv = snap->isKv;
  const uint8_t expType = snap->origType;
  return runSerializedOnRpcTask(
      server_, stopped_,
      [this, dir, name, expectedOwnerHex, expectedSha256Hex, expStamp,
       expKvGen, expOwner, expProg, isKv, expType, evenReleased]() -> bool {
        auto sPath = resolveSidecarPath(dir, name);
        auto cPath = resolveContentPath(dir, name);
        Sidecar sc{};
        if (!readSidecar(sPath, sc) || sc.quarantined) return false;
        if (sc.released && !evenReleased) return false;
        if (sc.type != expType || sc.owner_pubkey != expOwner ||
            sc.program_pubkey != expProg) {
          return false;
        }
        ContentStamp now;
        if (!isKv && (!readContentStamp(resolveContentPath(dir, name), now) ||
                      !(now == expStamp))) {
          return false;
        }
        if (isKv && kv_) {
          std::lock_guard<std::mutex> klk(kv_->mutex);
          std::string key = cPath.string();
          auto git = kv_->mutationGen.find(key);
          uint64_t curGen = (git != kv_->mutationGen.end()) ? git->second : 0;
          if (curGen != expKvGen) return false;
        }
        (void)expectedOwnerHex;
        (void)expectedSha256Hex;
        uint64_t size = sc.size;
        refundProgramAccountToOwner(server_, sc);
        if (isKvBacked(sc.type) && kv_) {
          std::lock_guard<std::mutex> klk(kv_->mutex);
          std::string key = cPath.string();
          kv_->dropKeyLocked(key);
        }
        std::error_code ec;
        if (isKvBacked(sc.type)) std::filesystem::remove_all(cPath, ec);
        else                     std::filesystem::remove(cPath, ec);
        std::filesystem::remove(sPath, ec);
        unindexFile(this, name);
        {
          std::lock_guard lk(quarantineIndexMutex_);
          quarantinedFiles_.erase(name);
        }
        {
          std::lock_guard lk(storeMetaMutex_);
          adjustStoreMeta(this, dir, -1, -static_cast<int64_t>(storeBytesOf(sc)));
        }
        std::filesystem::path p = cPath.parent_path();
        std::filesystem::path base = dir;
        while (p != base) {
          std::error_code rmec;
          if (!std::filesystem::remove(p, rmec)) break;
          p = p.parent_path();
        }
        notifyBlocked(server_, name);
        notifyFileEvent(server_, "delete", name, size, expectedOwnerHex);
        LOGWARNING << "file: admin deleted" << SVAR(name) << VAR(size);
        return true;
      });
}

size_t FileHandler::sweepQuarantine() {
  if (!server_) return 0;
  const auto& cfg = server_->_config();
  const std::string& dir = cfg.cesFileStoreDir;
  if (dir.empty()) return 0;

  std::vector<std::string> names;
  {
    std::lock_guard lk(quarantineIndexMutex_);
    names.reserve(quarantinedFiles_.size());
    for (const auto& [k, _] : quarantinedFiles_) names.push_back(k);
  }
  if (names.empty()) return 0;

  const uint64_t now = getMicrosSinceEpoch();
  const uint64_t indexNow = rentIndex();
  const int64_t feeRent = cfg.feeFileRent;
  size_t reaped = 0;

  for (const auto& name : names) {
    if (isServerZone(name) || isMailZone(name)) continue;
    auto sPath = resolveSidecarPath(dir, name);
    auto cPath = resolveContentPath(dir, name);
    Sidecar sc{};
    if (!readSidecar(sPath, sc) || !sc.quarantined) {
      std::lock_guard lk(quarantineIndexMutex_);
      quarantinedFiles_.erase(name);
      continue;
    }

    const bool ttlDead = isQuarantineTtlExpired(sc, now, server_);
    bool rentDead = false;
    if (!ttlDead && hasProgramAccount(sc.type)) {
      uint64_t owed = owedRentOf(sc, feeRent, now, indexNow);
      rentDead = owed > 0 && !coveredWithHold(server_, sc, owed);
    }
    if (!ttlDead && !rentDead) continue;

    // A ban under /p/cas/ or /p/key/ stays until the TTL, as in gcTurn. When
    // only its rent ran out, the content goes and the sidecar stays.
    if (!ttlDead && isReservedPublicPath(name)) {
      if (sc.size == 0) continue;
      std::error_code rmec;
      std::filesystem::remove(cPath, rmec);
      const uint64_t freed = sc.size;
      sc.size = 0;
      if (!writeSidecar(sPath, sc)) continue;
      std::lock_guard lk(storeMetaMutex_);
      adjustStoreMeta(this, dir, 0, -static_cast<int64_t>(freed));
      continue;
    }

    uint64_t size = sc.size;
    std::string ownerHex = hexOf(sc.owner_pubkey.data(), sc.owner_pubkey.size());
    if (ttlDead) refundProgramAccountToOwner(server_, sc);
    if (isKvBacked(sc.type) && kv_) {
      std::lock_guard<std::mutex> klk(kv_->mutex);
      std::string key = cPath.string();
      kv_->dropKeyLocked(key);
    }
    std::error_code ec;
    if (isKvBacked(sc.type)) std::filesystem::remove_all(cPath, ec);
    else                     std::filesystem::remove(cPath, ec);
    std::filesystem::remove(sPath, ec);
    unindexFile(this, name);
    {
      std::lock_guard lk(quarantineIndexMutex_);
      quarantinedFiles_.erase(name);
    }
    {
      std::lock_guard lk(storeMetaMutex_);
      adjustStoreMeta(this, dir, -1, -static_cast<int64_t>(storeBytesOf(sc)));
    }
    std::filesystem::path p = cPath.parent_path();
    std::filesystem::path base = dir;
    while (p != base) {
      std::error_code rmec;
      if (!std::filesystem::remove(p, rmec)) break;
      p = p.parent_path();
    }
    notifyDeletion(server_, name);
    notifyFileEvent(server_, "delete", name, size, ownerHex);
    LOGINFO << "file: quarantined file expired" << SVAR(name)
            << VAR(ttlDead) << VAR(rentDead);
    ++reaped;
  }
  return reaped;
}

void FileHandler::exec(
    const FileExecReq& req,
    std::function<void(FileExecResp)> cb,
    boost::asio::any_io_executor cbEx) {
  CesServer* server = server_;
  if (!server) {
    FileExecResp r; r.status = CES_ERROR_DISABLED;
    boost::asio::post(cbEx, [cb, r]() { cb(r); });
    return;
  }
  // The kv cores call into logkv, which throws std::runtime_error on any
  // filesystem/write error (disk full, IO fault); the synchronous exec path
  // runs on rpcTaskIO, so an escaped throw would std::terminate the server. A
  // catch-all here converts it into an INTERNAL reply: the verb fails, the
  // server lives. The flat cores never throw past their own narrow catches, so
  // this is the real guard for the kv verbs.
  try {
    switch (req.verb) {
      case kVerbCreate:   execCreate  (server, req, cb, cbEx); return;
      case kVerbWrite:    execWrite   (server, req, cb, cbEx); return;
      case kVerbRead:     execRead    (server, req, cb, cbEx); return;
      case kVerbStat:     execStat    (server, req, cb, cbEx); return;
      case kVerbDeposit:  execDeposit (server, req, cb, cbEx); return;
      case kVerbWithdraw: execWithdraw(server, req, cb, cbEx); return;
      case kVerbSetPrice: execSetPrice(server, req, cb, cbEx); return;
      case kVerbDelete:   execDelete  (server, req, cb, cbEx); return;
      case kVerbAppend:   execAppend  (server, req, cb, cbEx); return;
      case kVerbResize:   execResize  (server, req, cb, cbEx); return;
      case kVerbKvCreate: execKvCreate(server, req, cb, cbEx); return;
      case kVerbKvPut:    execKvPut   (server, req, cb, cbEx); return;
      case kVerbKvGet:    execKvGet   (server, req, cb, cbEx); return;
      case kVerbKvErase:  execKvErase (server, req, cb, cbEx); return;
      case kVerbKvIter:   execKvIter  (server, req, cb, cbEx); return;
      case kVerbKvDeposit: execKvDeposit(server, req, cb, cbEx); return;
      case kVerbKvRange:  execKvRange (server, req, cb, cbEx); return;
      case kVerbKvStat:   execKvStat  (server, req, cb, cbEx); return;
      default: break;
    }
  } catch (const std::exception& e) {
    LOGDEBUG << "exec threw" << VAR((int)req.verb) << SVAR(e.what());
  } catch (...) {
    LOGDEBUG << "exec threw (non-std)" << VAR((int)req.verb);
  }
  FileExecResp r; r.status = CES_ERROR_INTERNAL;
  boost::asio::post(cbEx, [cb, r]() { cb(r); });
}


// Walk <storeDir>/s/ and ensure every regular non-sidecar file has a
// well-formed sidecar pointing at the server's pubkey. Handles two cases:
//   * sidecar missing entirely (operator dropped a fresh file)
//   * sidecar present but stale (size changed, owner not server, or
//     parse-failure). Rewritten in place; /s/ is unmetered so there's no
//     balance to preserve.
// Already-correct sidecars are left alone (no atomic rewrite churn).
//
// Each /s/ file gets a dedicated program account in accountStore_, with a
// fresh ed25519 keypair minted on first reconcile and preserved across
// reboots (the keypair stays in the sidecar). Every reconcile pass tops the
// program account up to the default; the operator funds the program's bankroll.
void reconcileServerZone(CesServer* server, const std::string& dir) {
  namespace fs = std::filesystem;
  fs::path sRoot = fs::path(dir) / "s";
  std::error_code ec;
  if (!fs::exists(sRoot, ec)) return;

  const std::string suffix = kSidecarSuffix;
  for (auto it = fs::recursive_directory_iterator(
           sRoot, fs::directory_options::skip_permission_denied, ec);
       !ec && it != fs::recursive_directory_iterator(); it.increment(ec)) {
    if (!it->is_regular_file()) continue;
    auto cPath = it->path();
    std::string fn = cPath.filename().string();
    // Skip sidecars themselves.
    if (fn.size() >= suffix.size() &&
        fn.compare(fn.size() - suffix.size(), suffix.size(), suffix) == 0)
      continue;

    // Compute the canonical CES name: "/s/<rel>". it->path() is absolute;
    // strip the dir prefix and prepend "/".
    fs::path rel = fs::relative(cPath, fs::path(dir));
    std::string name = "/" + rel.generic_string();
    // The generated /s/ catalog and the bundled welcome site are static server
    // content (seeded with their own sidecars elsewhere) - never mint them a
    // program account.
    if (name == kServerIndexName) continue;
    if (isBuiltinSitePath(name)) continue;
    if (insideKvStore(dir, name)) continue;   // the data of a store

    // Same per-file mint the on-access lazy path uses: one mechanism, two
    // callers. Boot eagerly walks the whole zone so already-deployed programs
    // are stamped and topped up before launchExtensions runs.
    Sidecar s{};
    reconcileOneServerZoneFile(server, dir, name, s);
  }
}

// Daily per-extension local-budget sweep: top every /s/ program account up to the
// server's extLocalBudget (deficit only). The top-up hops to logicStrand_ and
// waits, so this runs on rpcTaskIO_, which dailyTaskTick posts it to: not on
// logicStrand_ and not on a task thread. No-op if the file feature or the
// budget is off.
void FileHandler::sweepExtensionBudget() {
  CesServer* server = server_;
  const auto& cfg = server->_config();
  // No cap gate: /s/ is unmetered and present whenever file is mounted (this
  // is a FileHandler method, so the handler exists), even at cap 0. The only
  // gate is the budget itself.
  if (server->extLocalBudget() == 0) return;
  namespace fs = std::filesystem;
  const std::string& dir = cfg.cesFileStoreDir;
  fs::path sRoot = fs::path(dir) / "s";
  std::error_code ec;
  if (!fs::exists(sRoot, ec)) return;
  const std::string suffix = kSidecarSuffix;
  size_t topped = 0;
  for (auto it = fs::recursive_directory_iterator(
           sRoot, fs::directory_options::skip_permission_denied, ec);
       !ec && it != fs::recursive_directory_iterator(); it.increment(ec)) {
    if (!it->is_regular_file()) continue;
    std::string fn = it->path().filename().string();
    if (fn.size() >= suffix.size() &&
        fn.compare(fn.size() - suffix.size(), suffix.size(), suffix) == 0) continue;
    fs::path rel = fs::relative(it->path(), fs::path(dir));
    std::string name = "/" + rel.generic_string();
    if (name == kServerIndexName || isBuiltinSitePath(name)) continue;
    Sidecar sc{};
    if (!loadSidecar(server, dir, name, sc)) continue;
    if (topUpProgramAccountToCap(server, sc)) ++topped;
  }
  // Also top up /s/ Compute Services (directories, skipped by is_regular_file above).
  std::array<uint8_t, 32> srvPk{};
  std::memcpy(srvPk.data(),
              server->_serverKeyPair().getPublicKeyAsHash().data(), 32);
  for (const auto& svc : listServicesByOwner(srvPk, false)) {
    if (!isServerZone(svc.path)) continue;
    Sidecar sc{};
    if (readSidecar(resolveSidecarPath(dir, svc.path), sc) &&
        topUpProgramAccountToCap(server, sc)) {
      ++topped;
    }
  }
  LOGINFO << "extension budget swept" << VAR(topped);
}

// Publish the bundled /s/welcome site into the file store. Forced by the file
// feature (no switch) and overwritten on every boot, so the served demo always
// matches the binary. Pure disk on the file/rpc strand (like
// regenerateServerIndex): no verbs, no logicStrand_, no program account. Each
// file gets a minimal server-owned sidecar; reconcileServerZone skips these
// names (isBuiltinSitePath), so they're never minted one.
void seedBuiltinSite(CesServer* server, const std::string& dir) {
  if (!server) return;
  namespace fs = std::filesystem;
  std::array<uint8_t, 32> serverPk{};
  std::memcpy(serverPk.data(),
              server->_serverKeyPair().getPublicKeyAsHash().data(), 32);
  for (const auto& f : builtinSiteFiles()) {
    const std::string name = "/s/" + f.relPath;
    std::error_code ec;
    fs::path cPath = resolveContentPath(dir, name);
    fs::create_directories(cPath.parent_path(), ec);
    fs::path tmp = cPath; tmp += ".tmp";
    {
      std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
      if (!out) { LOGWARNING << "/s/ site open failed" << SVAR(name); continue; }
      out.write(f.content.data(), static_cast<std::streamsize>(f.content.size()));
      out.flush();
      if (!out.good()) { LOGWARNING << "/s/ site write failed" << SVAR(name); continue; }
    }
    fs::rename(tmp, cPath, ec);
    if (ec) { LOGWARNING << "/s/ site rename failed" << SVAR(name); fs::remove(tmp, ec); continue; }

    Sidecar s{};
    s.version = kSidecarVersion;
    s.name = name;
    s.owner_pubkey = serverPk;
    s.price_per_kb = 0;
    s.size = f.content.size();
    s.created_us = getMicrosSinceEpoch();
    s.modified_us = s.created_us;
    s.last_rent_us = s.created_us;
    writeSidecar(resolveSidecarPath(dir, name), s);
  }
  LOGDEBUG << "/s/welcome site published";
}

void FileHandler::startupReconcile() {
  CesServer* server = server_;
  if (!server) return;
  const std::string& dir = server->_config().cesFileStoreDir;
  std::error_code ec;
  std::filesystem::create_directories(dir, ec);
  // Go on from the saved rent index. The time the server was down counts
  // at the multiplier of the saved totals; the first write below moves the
  // index to now at that multiplier.
  uint64_t oldBase = 0;
  {
    StoreMeta old;
    if (readStoreMeta(storeMetaPath(dir), old)) {
      oldBase = old.base_bytes;
      std::lock_guard lk(storeMetaMutex_);
      if (old.has_rent_index) loadRentIndex(old.rent_index, old.kv_sweep);
      rentFee_ = old.rent_fee;
      std::lock_guard<std::mutex> rl(rentMu_);
      storeBytes_ = old.total_bytes;
    }
  }
  // Publish the bundled /s/welcome site (forced with the file feature), then
  // auto-generate sidecars for any /s/ files the operator dropped on disk.
  seedBuiltinSite(server, dir);
  reconcileServerZone(server, dir);
  // (Re)generate the /s/ catalog at boot so it reflects the seeded site plus
  // whatever the operator dropped. Runtime /s/ changes keep it current after.
  regenerateServerIndex(server, dir);
  StoreMeta m{};
  std::map<std::string, AdminFileInfo> qIndex;
  std::unordered_map<std::string, std::string> progIdx;
  std::unordered_map<std::string, std::string> pathToProg;
  std::unordered_map<std::string, std::string> pathToOwner;
  std::unordered_map<std::string, std::map<std::string, ServiceMeta>> svcByOwner;
  std::unordered_set<std::string> preserveBakPrefixes;
  std::array<uint8_t, 32> serverPk{};
  std::memcpy(serverPk.data(),
              server->_serverKeyPair().getPublicKeyAsHash().data(), 32);
  walkFileStore(dir, [&](const std::filesystem::path& sp,
                         const std::filesystem::path& cp, Sidecar& s) {
    // /s/ belongs to the server. After a change of its key, the stores and the
    // services there follow, as the flat files do.
    if (isServerZone(s.name) && s.owner_pubkey != serverPk) {
      s.owner_pubkey = serverPk;
      writeSidecar(sp, s);
    }
    // A service from an older version does not say whose code it follows. Write
    // down whose code it is now.
    if (s.type == kFileTypeService && s.service_allow_foreign_unpinned &&
        !isNonZero32(s.service_code_author)) {
      Sidecar code{};
      if (readSidecar(resolveSidecarPath(dir, s.service_code_path), code) &&
          isNonZero32(code.owner_pubkey)) {
        s.service_code_author = code.owner_pubkey;
        writeSidecar(sp, s);
      }
    }
    // Evict any pre-upgrade squatted/unsealed files under /p/cas/ or /p/key/
    // on startup (refunding owner balance) while keeping quarantined evidence.
    if (!s.quarantined && isReservedPublicPath(s.name)) {
      const bool isCas = (s.name.rfind("/p/cas/", 0) == 0);
      const bool validReserved = isCas
          ? (!isNonZero32(s.owner_pubkey) && s.price_per_kb == 0 && s.sealed_cas && s.type == kFileTypeFlat)
          : (!isNonZero32(s.owner_pubkey) && s.head_seq_ms > 0 && s.type == kFileTypeFlat);
      if (!validReserved) {
        refundProgramAccountToOwner(server, s);
        std::error_code rmec;
        if (isKvBacked(s.type)) std::filesystem::remove_all(cp, rmec);
        else                    std::filesystem::remove(cp, rmec);
        std::filesystem::remove(sp, rmec);
        return;
      }
      // Crash-recovery self-heal for /p/key/ heads:
      // 1) If content is missing (crash mid-rollback), restore matching `.head.bak.*` BEFORE sweeping!
      // 2) If content differs from sidecar (crash between rename and writeSidecar), rebuild sidecar
      //    from the verified signed envelope on disk.
      if (!isCas) {
        std::error_code existEc;
        if (!std::filesystem::is_regular_file(cp, existEc)) {
          const std::string bakPrefix = cp.filename().string() + ".head.bak.";
          std::error_code itEc;
          for (auto it = std::filesystem::directory_iterator(cp.parent_path(), itEc);
               !itEc && it != std::filesystem::directory_iterator();
               it.increment(itEc)) {
            const std::string fn = it->path().filename().string();
            if (fn.rfind(bakPrefix, 0) != 0) continue;
            std::ifstream bf(it->path(), std::ios::binary);
            if (!bf) continue;
            std::string bbytes((std::istreambuf_iterator<char>(bf)),
                               std::istreambuf_iterator<char>());
            minx::Hash bHash = ces::sha256(
                reinterpret_cast<const uint8_t*>(bbytes.data()), bbytes.size());
            if (bbytes.size() == s.size && bHash == s.program_hash) {
              std::error_code rnec;
              std::filesystem::rename(it->path(), cp, rnec);
              if (!rnec) break;
            }
          }
          std::error_code postEc;
          if (!std::filesystem::is_regular_file(cp, postEc)) {
            preserveBakPrefixes.insert((cp.parent_path() / bakPrefix).string());
          }
        }
        std::ifstream cf(cp, std::ios::binary);
        if (cf) {
          std::string bytes((std::istreambuf_iterator<char>(cf)),
                            std::istreambuf_iterator<char>());
          minx::Hash diskHash = ces::sha256(
              reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size());
          if (diskHash != s.program_hash || bytes.size() != s.size) {
            std::string pHex, lbl;
            minx::Hash pHash{};
            if (parseHeadPath(s.name, pHex, pHash, lbl)) {
              auto findStr = [&](const std::string& key, std::string& out) -> bool {
                size_t pos = bytes.find("\"" + key + "\":\"");
                if (pos == std::string::npos) return false;
                pos += key.size() + 4;
                size_t end = bytes.find('"', pos);
                if (end == std::string::npos) return false;
                out = bytes.substr(pos, end - pos);
                return true;
              };
              auto findU64 = [&](const std::string& key, uint64_t& out) -> bool {
                size_t pos = bytes.find("\"" + key + "\":");
                if (pos == std::string::npos) return false;
                pos += key.size() + 3;
                size_t end = pos;
                while (end < bytes.size() && bytes[end] >= '0' && bytes[end] <= '9') ++end;
                if (end == pos) return false;
                try { out = std::stoull(bytes.substr(pos, end - pos)); return true; }
                catch (...) { return false; }
              };
              uint64_t dSeq = 0;
              std::string dSha, dSig;
              minx::Hash shaH{};
              ces::Signature sigBytes{};
              auto decodeHexBuf = [](const std::string& h, uint8_t* dst, size_t nBytes) -> bool {
                if (h.size() != nBytes * 2) return false;
                auto hv = [](char c) -> int {
                  if (c >= '0' && c <= '9') return c - '0';
                  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                  return -1;
                };
                for (size_t i = 0; i < nBytes; ++i) {
                  int hi = hv(h[i * 2]), lo = hv(h[i * 2 + 1]);
                  if (hi < 0 || lo < 0) return false;
                  dst[i] = static_cast<uint8_t>((hi << 4) | lo);
                }
                return true;
              };
              if (findU64("seq", dSeq) && dSeq > 0 &&
                  findStr("sha256", dSha) && decodeHexBuf(dSha, shaH.data(), 32) &&
                  findStr("sig", dSig) && decodeHexBuf(dSig, sigBytes.data(), 65)) {
                const std::string canon =
                    "CESH1|" + pHex + "|" + lbl + "|" + std::to_string(dSeq) + "|" + dSha;
                ces::PublicKey hp(pHash);
                if (hp.verifySignature(canon.data(), canon.size(), sigBytes)) {
                  s.size = bytes.size();
                  s.program_hash = diskHash;
                  s.head_seq_ms = dSeq;
                  s.head_sha256 = shaH;
                  // A cache that has the old text looks at the size and the time.
                  s.modified_us = std::max(s.modified_us + 1, getMicrosSinceEpoch());
                  markContentChanged(s);
                  writeSidecar(sp, s);
                }
              }
            }
          }
        }
      }
    }
    // A stop between the content and the sidecar can leave bytes behind the end
    // of a file. No READ gives them, but a LAUNCH and a SEAL read them.
    if (s.type == kFileTypeFlat && !s.quarantined && !isServerZone(s.name) &&
        !isReservedPublicPath(s.name)) {
      std::error_code lec;
      const uint64_t length = std::filesystem::file_size(cp, lec);
      if (!lec && length > s.size) std::filesystem::resize_file(cp, s.size, lec);
      // A power loss can take the bytes of an APPEND and leave its size. Then no READ
      // up to the end works.
      if (!lec && length < s.size) {
        s.size = length;
        s.modified_us = std::max(s.modified_us + 1, getMicrosSinceEpoch());
        writeSidecar(sp, s);
      }
    }
    if (!s.quarantined && !isMailZone(s.name)) {
      if (hasProgramAccount(s.type) && isNonZero32(s.program_pubkey)) {
        std::string progHex = hexOf(s.program_pubkey.data(), 32);
        progIdx[progHex] = s.name;
        pathToProg[s.name] = progHex;
      }
      if (s.type == kFileTypeService) {
        std::string ownerHex = hexOf(s.owner_pubkey.data(), 32);
        svcByOwner[ownerHex][s.name] = sidecarToServiceMeta(s);
        pathToOwner[s.name] = ownerHex;
      }
    }
    // /s/ files live outside the cap - don't count them.
    if (isServerZone(s.name)) return;
    if (oldBase == 0 && s.type == kFileTypeFlat) {
      growRentBytes(s, s.size, storeBytesOf(s), getMicrosSinceEpoch(), rentIndex());
      writeSidecar(sp, s);
    }
    m.total_files += 1;
    m.total_bytes += storeBytesOf(s);
    if (s.quarantined && !isMailZone(s.name))
      qIndex[s.name] = sidecarToAdminInfo(s);
  });
  // Sweep leftover crash temp/backup files from interrupted SEAL / HEAD_PUT commits
  // AFTER walkFileStore has restored any needed `.head.bak.*` recovery backups.
  for (const char* sub : {"p/cas", "p/key"}) {
    std::error_code swec;
    std::filesystem::path root = std::filesystem::path(dir) / sub;
    if (!std::filesystem::is_directory(root, swec)) continue;
    for (auto it = std::filesystem::recursive_directory_iterator(
             root, std::filesystem::directory_options::skip_permission_denied, swec);
         !swec && it != std::filesystem::recursive_directory_iterator();
         it.increment(swec)) {
      if (!it->is_regular_file(swec)) continue;
      const std::string fn = it->path().filename().string();
      // Content with no sidecar is the rest of a SEAL or HEAD_PUT that stopped
      // between the rename and the sidecar. Nothing can read it, and its name
      // would stay taken (checkPathConflict).
      const std::string name =
          "/" + it->path().lexically_relative(dir).generic_string();
      std::string pubHex, label;
      minx::Hash pub{};
      const bool isCas =
          name.size() == 7 + 64 && name.rfind("/p/cas/", 0) == 0 &&
          name.find_first_not_of("0123456789abcdef", 7) == std::string::npos;
      if (isCas || parseHeadPath(name, pubHex, pub, label)) {
        std::error_code scec;
        if (!std::filesystem::exists(resolveSidecarPath(dir, name), scec) && !scec) {
          LOGWARNING << "file: removed content with no sidecar" << SVAR(name);
          std::filesystem::remove(it->path(), scec);
        }
        continue;
      }
      if (fn.rfind(".cas.tmp.", 0) == 0 ||
          fn.find(".head.tmp.") != std::string::npos ||
          fn.find(".head.bak.") != std::string::npos) {
        const std::string fullStr = it->path().string();
        bool keepBak = false;
        for (const auto& pfx : preserveBakPrefixes) {
          if (fullStr.rfind(pfx, 0) == 0) { keepBak = true; break; }
        }
        if (keepBak) continue;
        std::error_code rmec;
        std::filesystem::remove(it->path(), rmec);
      }
    }
  }
  {
    std::lock_guard qlk(quarantineIndexMutex_);
    quarantinedFiles_ = std::move(qIndex);
  }
  {
    std::lock_guard slk(serviceIndexMutex_);
    programPubkeyIndex_ = std::move(progIdx);
    pathToProgramPubkeyHex_ = std::move(pathToProg);
    pathToOwnerHex_ = std::move(pathToOwner);
    servicesByOwner_ = std::move(svcByOwner);
  }
  {
    std::lock_guard lk(storeMetaMutex_);
    writeStoreMeta(this, storeMetaPath(dir), m);
  }
  LOGINFO << "store reconciled"
          << VAR(m.total_files) << VAR(m.total_bytes);
  settleRent(server->_config().feeFileRent, {});
}

// --- /s/ file read/write/remove for L2 cross-handler use (the extension manager) -
// A /s/ file is content-on-disk plus a reconcile-stamped sidecar. The write is
// atomic and re-stamps the sidecar; it runs off logicStrand_ (its reconcile
// sync-hops to it), like the boot scan.

std::string FileHandler::readServerFile(const std::string& name) {
  CesServer* server = server_;
  if (!server || !isServerZone(name)) return "";
  std::ifstream f(resolveContentPath(server->_config().cesFileStoreDir, name),
                  std::ios::binary);
  if (!f) return "";
  std::ostringstream ss;
  ss << f.rdbuf();
  return ss.str();
}

// A mail attaches what READ gives. The files inside a kv store and the
// temporary files have no sidecar, and can hold private state or a key.
static bool attachable(CesServer* server, const std::string& dir,
                       const std::string& name) {
  Sidecar sc{};
  return loadSidecar(server, dir, name, sc) && !sc.quarantined &&
         !isKvBacked(sc.type);
}

bool FileHandler::attachmentSize(const std::string& name, uint64_t& outSize) {
  CesServer* server = server_;
  if (!server || validateCesFileName(name) != CES_OK) return false;
  const std::string& dir = server->_config().cesFileStoreDir;
  if (!attachable(server, dir, name)) return false;
  std::error_code ec;
  auto sz = std::filesystem::file_size(resolveContentPath(dir, name), ec);
  if (ec) return false;
  outSize = sz;
  return true;
}

bool FileHandler::hasPriceFor(const std::string& name, const minx::Hash& reader) {
  Sidecar sc{};
  return server_ && validateCesFileName(name) == CES_OK &&
         readSidecar(resolveSidecarPath(server_->_config().cesFileStoreDir, name), sc) &&
         sc.price_per_kb > 0 && !isOwnerMatch(sc.owner_pubkey, reader);
}

uint8_t FileHandler::readAttachment(const std::string& name, uint64_t maxBytes,
                                    ces::Bytes& out) {
  CesServer* server = server_;
  if (!server) return CES_ERROR_INTERNAL;
  if (uint8_t rc = validateCesFileName(name); rc != CES_OK) return rc;
  const std::string& dir = server->_config().cesFileStoreDir;
  if (!attachable(server, dir, name)) return CES_ERROR_FILE_NOT_FOUND;
  auto cPath = resolveContentPath(dir, name);
  std::error_code ec;
  auto sz = std::filesystem::file_size(cPath, ec);
  if (ec) return CES_ERROR_FILE_NOT_FOUND;
  if (sz > maxBytes) return CES_ERROR_BAD_INPUT;
  std::ifstream f(cPath, std::ios::binary);
  if (!f) return CES_ERROR_FILE_NOT_FOUND;
  std::ostringstream ss;
  ss << f.rdbuf();
  const std::string s = ss.str();
  out.assign(s.begin(), s.end());
  return CES_OK;
}

namespace {

// The dashboard changes files of /s/ on its own thread. The rpc thread makes the
// catalog.
void postServerZoneMutation(CesServer* server, const std::string& name) {
  if (auto ex = server->_rpcTaskIOExecutor())
    boost::asio::post(ex, [server, name] { noteServerZoneMutation(server, name); });
}

}  // namespace

bool FileHandler::writeServerFile(const std::string& name, const std::string& content) {
  CesServer* server = server_;
  if (!server || !isServerZone(name)) return false;
  const std::string& dir = server->_config().cesFileStoreDir;
  auto cPath = resolveContentPath(dir, name);
  std::error_code ec;
  const bool isNew = !std::filesystem::exists(cPath, ec);
  std::filesystem::create_directories(cPath.parent_path(), ec);
  // Atomic temp + rename: a crash mid-write never leaves a half file.
  auto tmp = cPath; tmp += ".tmp";
  {
    std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
    if (!f) return false;
    f.write(content.data(), static_cast<std::streamsize>(content.size()));
    f.flush();
    if (!f.good()) return false;
  }
  writeBeforeRename(tmp);
  std::filesystem::rename(tmp, cPath, ec);
  if (ec) return false;
  // Re-stamp the sidecar to the new content (reconcileOneServerZoneFile).
  Sidecar sc{};
  reconcileOneServerZoneFile(server, dir, name, sc);
  if (isNew) postServerZoneMutation(server, name);
  return true;
}

bool FileHandler::removeServerFile(const std::string& name) {
  CesServer* server = server_;
  if (!server || !isServerZone(name)) return false;
  const std::string& dir = server->_config().cesFileStoreDir;
  std::error_code ec;
  std::filesystem::remove(resolveContentPath(dir, name), ec);
  std::filesystem::remove(resolveSidecarPath(dir, name), ec);
  postServerZoneMutation(server, name);
  return true;
}

bool FileHandler::storeStats(uint64_t& outTotalFiles, uint64_t& outTotalBytes) {
  CesServer* server = server_;
  if (!server) return false;
  const std::string& dir = server->_config().cesFileStoreDir;
  StoreMeta m{};
  std::lock_guard lk(server->fileHandler()->storeMetaMutex_);
  readStoreMeta(storeMetaPath(dir), m);  // tolerant of a missing file
  outTotalFiles = m.total_files;
  outTotalBytes = m.total_bytes;
  return true;
}

// ---------------------------------------------------------------------------
// Compute Service primitives (kFileTypeService = 2)
// ---------------------------------------------------------------------------

namespace {

// The checks before `callerPubkey` may use the file at `codePath` as the code
// of a program. Rolls its rent, reads its sidecar into `sc`, and reads no code.
uint8_t codeGate(CesServer* server, const std::string& codePath,
                 const std::array<uint8_t, 32>& callerPubkey, Sidecar& sc) {
  uint8_t rc = validateCesFileName(codePath);
  if (rc != CES_OK) return rc;
  if (isMailZone(codePath)) return CES_ERROR_NOT_OWNER;
  const auto& cfg = server->_config();
  const std::string& dir = cfg.cesFileStoreDir;
  auto sPath = resolveSidecarPath(dir, codePath);
  if (!loadSidecar(server, dir, codePath, sc)) return CES_ERROR_FILE_NOT_FOUND;
  if (sc.quarantined) return CES_ERROR_FILE_NOT_FOUND;
  if (sc.type != kFileTypeFlat) return CES_ERROR_BAD_INPUT;
  if (!chargeRentOrDelete(server, resolveContentPath(dir, codePath), sPath, sc,
                          cfg.feeFileRent, dir))
    return CES_ERROR_FILE_NOT_FOUND;
  if (sc.price_per_kb > 0 && sc.owner_pubkey != callerPubkey)
    return CES_ERROR_NOT_OWNER;
  if (sc.size == 0 || sc.size > kMaxCodeBytes) return CES_ERROR_BAD_INPUT;
  return CES_OK;
}

}  // namespace

uint8_t FileHandler::readCodeBytesAndSha256(
    const std::string& codePath,
    const std::array<uint8_t, 32>& callerPubkey,
    std::string& outCode,
    std::array<uint8_t, 32>& outSha256,
    std::array<uint8_t, 32>* outCodeOwner) {
  outCode.clear();
  outSha256.fill(0);
  if (!server_) return CES_ERROR_DISABLED;
  Sidecar sc{};
  if (uint8_t rc = codeGate(server_, codePath, callerPubkey, sc); rc != CES_OK)
    return rc;

  std::ifstream f(resolveContentPath(server_->_config().cesFileStoreDir, codePath),
                  std::ios::binary);
  if (!f) return CES_ERROR_FILE_NOT_FOUND;
  outCode.resize(static_cast<size_t>(sc.size));
  f.read(outCode.data(), static_cast<std::streamsize>(sc.size));
  if (f.gcount() != static_cast<std::streamsize>(sc.size)) {
    outCode.clear();
    return CES_ERROR_INTERNAL;
  }

  CryptoPP::SHA256 hasher;
  hasher.Update(reinterpret_cast<const CryptoPP::byte*>(outCode.data()),
                outCode.size());
  hasher.Final(reinterpret_cast<CryptoPP::byte*>(outSha256.data()));
  if (outCodeOwner) *outCodeOwner = sc.owner_pubkey;
  // The operator changes files in /s/ on the disk, so they are read each time.
  if (!isServerZone(codePath)) {
    std::lock_guard<std::mutex> lk(codeShaMutex_);
    if (codeSha_.size() >= 1024) codeSha_.clear();
    codeSha_[codePath] =
        CodeSha{sc.program_pubkey, sc.size, sc.modified_us, outSha256};
  }
  return CES_OK;
}

uint8_t FileHandler::codeSha256(const std::string& codePath,
                                const std::array<uint8_t, 32>& callerPubkey,
                                std::array<uint8_t, 32>& outSha256,
                                std::array<uint8_t, 32>* outCodeOwner) {
  outSha256.fill(0);
  if (!server_) return CES_ERROR_DISABLED;
  Sidecar sc{};
  if (uint8_t rc = codeGate(server_, codePath, callerPubkey, sc); rc != CES_OK)
    return rc;
  {
    std::lock_guard<std::mutex> lk(codeShaMutex_);
    auto it = codeSha_.find(codePath);
    if (it != codeSha_.end() && it->second.program == sc.program_pubkey &&
        it->second.size == sc.size && it->second.modifiedUs == sc.modified_us) {
      outSha256 = it->second.sha;
      if (outCodeOwner) *outCodeOwner = sc.owner_pubkey;
      return CES_OK;
    }
  }
  std::string code;
  return readCodeBytesAndSha256(codePath, callerPubkey, code, outSha256, outCodeOwner);
}

bool FileHandler::readServiceMeta(const std::string& path, ServiceMeta& out,
                                  bool includeBalance, bool requireService) {
  out = ServiceMeta{};
  if (!server_ || validateCesFileName(path) != CES_OK) return false;
  if (isMailZone(path)) return false;
  const auto& cfg = server_->_config();
  const std::string& dir = cfg.cesFileStoreDir;
  Sidecar sc{};
  if (!loadSidecar(server_, dir, path, sc)) return false;
  if (sc.quarantined) return false;
  if (requireService && sc.type != kFileTypeService) return false;
  if (!requireService && !hasProgramAccount(sc.type)) return false;
  if (sc.type == kFileTypeService) {
    // Roll the shell rent: a service that cannot pay does not resolve.
    if (!chargeRentOrDelete(server_, resolveContentPath(dir, path),
                            resolveSidecarPath(dir, path), sc, cfg.feeFileRent,
                            dir))
      return false;
  }
  out = sidecarToServiceMeta(sc);
  if (includeBalance) out.balance = readProgramAccountBalance(server_, sc);
  return true;
}

void FileHandler::createService(ServiceCreateReq req,
                                std::function<void(ServiceCreateResp)> cb,
                                boost::asio::any_io_executor cbExecutor) {
  auto reply = [cb = std::move(cb), cbExecutor](ServiceCreateResp r) mutable {
    boost::asio::post(cbExecutor, [cb = std::move(cb), r = std::move(r)]() mutable {
      cb(std::move(r));
    });
  };
  if (!server_ || stopped_.load()) {
    ServiceCreateResp r; r.status = CES_ERROR_DISABLED;
    reply(std::move(r));
    return;
  }
  uint8_t rc = validateCesFileName(req.path);
  if (rc != CES_OK) {
    ServiceCreateResp r; r.status = rc;
    reply(std::move(r));
    return;
  }
  if (isMailZone(req.path)) {
    ServiceCreateResp r; r.status = CES_ERROR_BAD_NAME;
    reply(std::move(r));
    return;
  }
  uint8_t codeNameRc = validateCesFileName(req.codePath);
  if (codeNameRc != CES_OK) {
    ServiceCreateResp r; r.status = codeNameRc;
    reply(std::move(r));
    return;
  }
  if (isMailZone(req.codePath)) {
    ServiceCreateResp r; r.status = CES_ERROR_NOT_OWNER;
    reply(std::move(r));
    return;
  }
  // A /s/ service carries the server key and unmetered status; refuse code outside /s/.
  if (isServerZone(req.path) && !isServerZone(req.codePath)) {
    ServiceCreateResp r; r.status = CES_ERROR_BAD_NAME;
    reply(std::move(r));
    return;
  }
  if (!isServiceWakePolicy(req.wakePolicy) || !isServiceTier(req.tier)) {
    ServiceCreateResp r; r.status = CES_ERROR_BAD_INPUT;
    reply(std::move(r));
    return;
  }

  const minx::Hash callerHash = req.signer.getHash();
  std::array<uint8_t, 32> callerArr{};
  std::memcpy(callerArr.data(), callerHash.data(), 32);

  // Check zone ownership BEFORE reading/hashing up to 2 MiB of codePath on disk.
  std::string pathCopy = req.path;
  checkZoneOwnership(
      server_, pathCopy, callerArr, cbExecutor,
      [this, req = std::move(req), callerHash, callerArr,
       reply = std::move(reply)](uint8_t zoneRc) mutable {
        if (zoneRc != CES_OK) {
          ServiceCreateResp r; r.status = zoneRc;
          reply(std::move(r));
          return;
        }
        std::array<uint8_t, 32> actualSha{};
        std::array<uint8_t, 32> codeOwner{};
        uint8_t codeRc = codeSha256(req.codePath, callerArr, actualSha, &codeOwner);
        if (codeRc != CES_OK) {
          ServiceCreateResp r; r.status = codeRc;
          reply(std::move(r));
          return;
        }
        std::array<uint8_t, 32> effectivePin{};
        if (isNonZero32(req.codeSha256)) {
          if (req.codeSha256 != actualSha) {
            ServiceCreateResp r; r.status = CES_ERROR_COMPUTE_CODE_MISMATCH;
            reply(std::move(r));
            return;
          }
          effectivePin = req.codeSha256;
        } else if (req.pinCode || (codeOwner != callerArr && !req.unpinCode)) {
          // Safe default: pin foreign code SHA-256 so third-party authors cannot
          // silently backdoor an existing installation.
          effectivePin = actualSha;
        }

        const auto& cfg = server_->_config();
        ServiceSidecarInit init;
        init.codePath = req.codePath;
        init.codeSha256 = effectivePin;
        init.allowForeignUnpinned =
            (!isNonZero32(effectivePin) && codeOwner != callerArr && req.unpinCode);
        init.codeAuthor = codeOwner;
        init.wakePolicy = req.wakePolicy;
        init.idleSleepS = req.idleSleepS;
        init.tier = req.tier;
        init.memMax = req.memMax;
        CreateOutcome out = createCore(
            server_, req.path, /*size=*/0, /*pricePerKb=*/0,
            req.initialDeposit, callerHash,
            signerBilling(req.signer, req.reqNonce, req.reqSigHash,
                          static_cast<int64_t>(cfg.getFeeError())),
            &callerHash, kFileTypeService, &init);
        ServiceCreateResp resp;
        resp.status = out.status;
        resp.costDebited = out.costDebited;
        if (out.status == CES_OK) {
          if (out.sidecar.name.empty()) {
            // Idempotent duplicate replay: reload existing service meta.
            readServiceMeta(req.path, resp.meta, /*includeBalance=*/true,
                            /*requireService=*/true);
          } else {
            resp.meta = sidecarToServiceMeta(out.sidecar);
            resp.meta.balance = readProgramAccountBalance(server_, out.sidecar);
          }
        }
        reply(std::move(resp));
      });
}

FileHandler::ServiceUpdateResp FileHandler::updateService(
    const ServiceUpdateReq& req) {
  ServiceUpdateResp resp;
  if (!server_ || stopped_.load()) {
    resp.status = CES_ERROR_DISABLED;
    return resp;
  }
  uint8_t rc = validateCesFileName(req.path);
  if (rc != CES_OK) { resp.status = rc; return resp; }
  if (isMailZone(req.path)) { resp.status = CES_ERROR_BAD_NAME; return resp; }
  if ((req.updateWakePolicy && !isServiceWakePolicy(req.wakePolicy)) ||
      (req.updateTier && !isServiceTier(req.tier))) {
    resp.status = CES_ERROR_BAD_INPUT;
    return resp;
  }

  const auto& cfg = server_->_config();
  const std::string& dir = cfg.cesFileStoreDir;
  auto sPath = resolveSidecarPath(dir, req.path);
  Sidecar sc{};
  if (!readSidecar(sPath, sc) || sc.quarantined) {
    resp.status = CES_ERROR_FILE_NOT_FOUND;
    return resp;
  }
  if (sc.type != kFileTypeService) {
    resp.status = CES_ERROR_BAD_INPUT;
    return resp;
  }
  const minx::Hash callerHash = req.signer.getHash();
  if (std::memcmp(sc.owner_pubkey.data(), callerHash.data(), 32) != 0) {
    resp.status = CES_ERROR_NOT_OWNER;
    return resp;
  }

  std::string newCodePath = req.updateCode ? req.codePath : sc.service_code_path;
  if (isServerZone(req.path) && !isServerZone(newCodePath)) {
    resp.status = CES_ERROR_BAD_NAME;
    return resp;
  }
  std::array<uint8_t, 32> newCodeSha = sc.service_code_sha256;
  bool newAllowForeignUnpinned = sc.service_allow_foreign_unpinned;
  std::array<uint8_t, 32> newCodeAuthor = sc.service_code_author;
  if (req.updateCode || req.updateCodeSha256 || req.pinCode || req.unpinCode) {
    std::array<uint8_t, 32> actualSha{};
    std::array<uint8_t, 32> codeOwner{};
    uint8_t codeRc = codeSha256(newCodePath, sc.owner_pubkey, actualSha, &codeOwner);
    if (codeRc != CES_OK) { resp.status = codeRc; return resp; }
    newCodeAuthor = codeOwner;
    if (req.updateCodeSha256 && isNonZero32(req.codeSha256)) {
      if (req.codeSha256 != actualSha) {
        resp.status = CES_ERROR_COMPUTE_CODE_MISMATCH;
        return resp;
      }
      newCodeSha = req.codeSha256;
      newAllowForeignUnpinned = false;
    } else if (req.pinCode) {
      newCodeSha = actualSha;
      newAllowForeignUnpinned = false;
    } else if (req.unpinCode || req.updateCodeSha256) {
      newCodeSha.fill(0);
      newAllowForeignUnpinned = (codeOwner != sc.owner_pubkey && req.unpinCode);
    } else if (req.updateCode) {
      if (codeOwner != sc.owner_pubkey) {
        newCodeSha = actualSha;
        newAllowForeignUnpinned = false;
      } else {
        newCodeSha.fill(0);
        newAllowForeignUnpinned = false;
      }
    }
  }

  uint8_t status = CES_ERROR_INTERNAL;
  bool mutated = false;
  auto bill = signerBilling(req.signer, req.reqNonce, req.reqSigHash,
                            static_cast<int64_t>(cfg.getFeeError()));
  server_->_l2Transact([&](ces::LedgerTxn& t) {
    L2ChargeResult c = bill(t, cfg.feeQuery);
    if (c.rc != CES_OK) { status = c.rc; return; }
    status = CES_OK;
    mutated = !c.duplicate;
  });
  if (status != CES_OK) { resp.status = status; return resp; }

  if (mutated) {
    sc.service_code_path = newCodePath;
    sc.service_code_sha256 = newCodeSha;
    sc.service_allow_foreign_unpinned = newAllowForeignUnpinned;
    sc.service_code_author = newCodeAuthor;
    if (req.updateWakePolicy) sc.service_wake_policy = req.wakePolicy;
    if (sc.service_wake_policy != static_cast<uint8_t>(ServiceWakePolicy::Manual))
      sc.service_started = false;
    if (req.updateIdleSleepS) sc.service_idle_sleep_s = req.idleSleepS;
    if (req.updateTier)       sc.service_tier = req.tier;
    if (req.updateMemMax)     sc.service_mem_max = req.memMax;
    sc.modified_us = std::max(sc.modified_us + 1, getMicrosSinceEpoch());
    if (!writeSidecar(sPath, sc)) {
      resp.status = CES_ERROR_INTERNAL;
      return resp;
    }
    indexSidecar(this, sc);
  }
  resp.status = CES_OK;
  resp.meta = sidecarToServiceMeta(sc);
  resp.meta.balance = readProgramAccountBalance(server_, sc);
  return resp;
}

FileHandler::ServiceDestroyResp FileHandler::destroyService(
    const std::string& path,
    const ces::PublicKey& signer,
    uint32_t reqNonce,
    uint64_t reqSigHash) {
  ServiceDestroyResp resp;
  if (!server_ || stopped_.load()) {
    resp.status = CES_ERROR_DISABLED;
    return resp;
  }
  const auto& cfg = server_->_config();
  Sidecar sc{};
  if (!readSidecar(resolveSidecarPath(cfg.cesFileStoreDir, path), sc) ||
      sc.quarantined) {
    resp.status = CES_ERROR_FILE_NOT_FOUND;
    return resp;
  }
  if (sc.type != kFileTypeService) {
    resp.status = CES_ERROR_BAD_INPUT;
    return resp;
  }
  minx::Hash signerHash = signer.getHash();
  DeleteOutcome out = deleteCore(
      server_, path, signerHash, signerHash,
      signerBilling(signer, reqNonce, reqSigHash,
                    static_cast<int64_t>(cfg.getFeeError())));
  resp.status = out.status;
  resp.refunded = out.refunded;
  return resp;
}

bool FileHandler::setServiceStarted(const std::string& path, bool started) {
  if (!server_) return false;
  const auto sPath = resolveSidecarPath(server_->_config().cesFileStoreDir, path);
  Sidecar sc{};
  if (!readSidecar(sPath, sc) || sc.type != kFileTypeService) return true;   // it is gone
  started = started &&
            sc.service_wake_policy == static_cast<uint8_t>(ServiceWakePolicy::Manual);
  if (sc.service_started == started) return true;
  sc.service_started = started;
  if (!writeSidecar(sPath, sc)) {
    LOGWARNING << "service: the start state is not saved" << SVAR(path) << VAR(started);
    return false;
  }
  indexSidecar(this, sc);
  return true;
}

std::vector<std::string> FileHandler::startedServices() {
  std::vector<std::string> out;
  std::lock_guard<std::mutex> lk(serviceIndexMutex_);
  for (const auto& [owner, services] : servicesByOwner_)
    for (const auto& [path, meta] : services)
      if (meta.started) out.push_back(path);
  return out;
}

bool FileHandler::findPathByProgramPubkey(
    const std::array<uint8_t, 32>& programPubkey,
    std::string& outPath) {
  outPath.clear();
  if (!isNonZero32(programPubkey)) return false;
  std::string progHex = hexOf(programPubkey.data(), 32);
  std::lock_guard<std::mutex> lk(serviceIndexMutex_);
  auto it = programPubkeyIndex_.find(progHex);
  if (it == programPubkeyIndex_.end()) return false;
  outPath = it->second;
  return true;
}

std::vector<ServiceMeta> FileHandler::listServicesByOwner(
    const std::array<uint8_t, 32>& ownerPubkey,
    bool includeBalance) {
  std::vector<ServiceMeta> out;
  std::string ownerHex = hexOf(ownerPubkey.data(), 32);
  {
    std::lock_guard<std::mutex> lk(serviceIndexMutex_);
    auto it = servicesByOwner_.find(ownerHex);
    if (it != servicesByOwner_.end()) {
      out.reserve(it->second.size());
      for (const auto& [path, meta] : it->second) out.push_back(meta);
    }
  }
  if (includeBalance && server_ && !out.empty()) {
    // Batch all program-account balance lookups in a single logicStrand hop.
    server_->_l2Transact([&](ces::LedgerTxn& t) {
      for (auto& m : out) {
        minx::Hash pk{};
        std::memcpy(pk.data(), m.programPubkey.data(), 32);
        int64_t bal = t.balance(pk);
        m.balance = bal < 0 ? 0 : static_cast<uint64_t>(bal);
      }
    });
  }
  return out;
}


} // namespace ces
