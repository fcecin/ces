// file_handler.h - builtin:file: per-server disk file storage handler.
//
// Mounts /ces/file/1 on the plex (rpc) port. Disk-backed file storage with
// four-zone naming, per-byte/day rent, and a kv-store file type.
//
// One FileHandler OBJECT per CesServer (owned by the server, holds a back
// pointer to it). No process-global state: N servers coexist in one process.
//
// Lifecycle: the server constructs a FileHandler(this) and mounts it into its
// CesPlex when /ces/file/1 is wired in [cesplex_mounts], then calls
// startupReconcile(); on shutdown it calls stop() and drops the object (before
// CesPlex / rpcRudp_ go away). cesFileStoreMaxBytes is only the metered-zone
// cap (/s/ is unmetered and served whenever mounted), not the on/off switch.
//
// Rent is collected lazily, on every non-DEPOSIT op touching a file. A file that
// cannot pay goes at that op, at the JIT GC of a CREATE when the store is at
// capacity, or at the daily sweepExpired. kv cells pay in the daily sweepKvRent.

#pragma once

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include <boost/asio/any_io_executor.hpp>

#include <ces/buffer.h>            // ces::Bytes
#include <ces/cesplex/mux.h>      // CesPlexHandler, BoundChannelContext
#include <ces/keys.h>              // ces::PublicKey
#include <ces/types.h>             // CES_NONCELESS
#include <ces/util/rent_index.h>
#include <minx/rudp/rudp_stream.h>

namespace ces {

class CesServer;

// The single /s/ ("server zone") predicate. /s/ paths are operator-deployed:
// unmetered, outside the store cap, server-key-write-only; a compute program
// sourced from /s/ runs privileged (may use operator-only API such as ces.log).
// Every /s/ and privilege decision routes through here -- do not re-derive it.
inline bool isServerZone(const std::string& name) {
  return name.size() >= 3 && name[0] == '/' &&
         name[1] == 's' && name[2] == '/';
}

// File types persisted in sidecars.
//   Flat:    opaque bytes on disk + real L1 program_pubkey account.
//   Kv:      logkv directory on disk + per-cell prepaid rent (no L1 account).
//   Service: logkv directory on disk (permanent state, per-cell prepaid rent)
//            + real L1 program_pubkey account (wallet, compute fees, rent on
//            the 4 KiB shell, optional L1 keyname) + code binding and
//            wake/tier policy in sidecar.
constexpr uint8_t kFileTypeFlat    = 0;
constexpr uint8_t kFileTypeKv      = 1;
constexpr uint8_t kFileTypeService = 2;

inline bool isKvBacked(uint8_t type) {
  return type == kFileTypeKv || type == kFileTypeService;
}
inline bool hasProgramAccount(uint8_t type) {
  return type == kFileTypeFlat || type == kFileTypeService;
}

enum class ServiceWakePolicy : uint8_t {
  Manual     = 0,
  WakeOnCall = 1,
};

enum class ServiceTier : uint8_t {
  Micro     = 0,  // packed in cesluaworkerd isolate pool (falls back to cesluajitd if pool disabled)
  Dedicated = 1,  // standalone cesluajitd OS process
};

inline bool isServiceWakePolicy(uint8_t v) {
  return v <= static_cast<uint8_t>(ServiceWakePolicy::WakeOnCall);
}
inline bool isServiceTier(uint8_t v) {
  return v <= static_cast<uint8_t>(ServiceTier::Dedicated);
}

constexpr uint32_t kDefaultServiceIdleSleepS = 600;

struct ServiceMeta {
  std::string path;
  std::string codePath;
  std::array<uint8_t, 32> codeSha256{};  // all-zero = unpinned (follow codePath)
  std::array<uint8_t, 32> ownerPubkey{};
  std::array<uint8_t, 32> programPubkey{};
  uint64_t balance = 0;                  // current L1 program_pubkey balance (when requested)
  uint64_t createdUs = 0;
  uint64_t modifiedUs = 0;
  uint8_t wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::WakeOnCall);
  uint32_t idleSleepS = kDefaultServiceIdleSleepS;
  uint8_t tier = static_cast<uint8_t>(ServiceTier::Micro);
  uint64_t memMax = 0;                   // 0 = server default for tier
  bool isService = false;                // true iff sidecar type == kFileTypeService
  bool hasCodePin = false;               // true iff codeSha256 is non-zero
  bool allowForeignUnpinned = false;     // true iff owner explicitly unpinned foreign codePath
  std::array<uint8_t, 32> codeAuthor{};  // whose code that is
  bool started = false;                  // see FileHandler::setServiceStarted
};

// ---------------------------------------------------------------------------
// In-process verb execution for L2 cross-handler use
// ---------------------------------------------------------------------------
//
// Parallel to the wire verbs, but takes an already-authorized owner
// pubkey (no wire signature verify, no nonce, no dedup). Intended
// for builtin:compute: a Lua program running under an owner's
// authority invokes these to touch the file store 1:1 as the owner
// would.
//
// Fees mirror the wire path (feeQuery per op, feeFileWrite
// on WRITE/APPEND, feeFileRead + price_per_kb on non-owner READ,
// upfront rent on CREATE/APPEND/RESIZE-grow, initial_deposit on
// CREATE, etc.), except that STAT and the kv verbs other than the
// create take no feeQuery. A kv verb that loads a closed store pays feeFileRead
// for its bytes. The PAYER for every credit that would normally hit
// the wire signer's account is `sourceName` - the file_balance of
// the program's source file ("the program's wallet"). Refunds that
// would normally go to the wire signer's account (WITHDRAW amount,
// DELETE refund) also land in sourceName's file_balance.
//
// Zone-ownership gate (/h/, /f/, /p/, /s/) still applies.
//
// Returns via callback on `cbExecutor`. Thread-safe: internal calls
// hop to logicStrand_ as needed (/f/ zone check).

struct FileExecReq {
  std::array<uint8_t, 32> ownerPubkey{};
  std::string sourceName;         // program's source file - pays all fees
  // When set, payerAccount pays the fees instead of sourceName, and refunds
  // (WITHDRAW, DELETE) go to it. For in-process work done for a network
  // signer (builtin:think's conversation file).
  bool payByAccount = false;
  std::array<uint8_t, 32> payerAccount{};
  // When set, READ and STAT may open a /m/ (private) file whose path key is
  // ownerPubkey: builtin:think, for the signer of a call on its own /m/
  // conversation. Nothing on the wire and no program sets it.
  bool ownPrivate = false;
  uint8_t verb = 0;               // 0x01..0x12 (matches wire verb codes)
  std::string name;
  uint64_t offset = 0;            // WRITE, READ
  uint32_t length = 0;            // READ
  uint64_t size = 0;              // CREATE, RESIZE
  uint64_t pricePerKb = 0;        // CREATE, SET_PRICE
  std::optional<uint64_t> maxPricePerKb;  // READ: a higher price fails, at no cost
  uint64_t initialDeposit = 0;    // CREATE
  uint64_t amount = 0;            // DEPOSIT, WITHDRAW, KV_DEPOSIT, byte budget of KV_RANGE and KV_ITER
  uint32_t maxEntries = 0;        // KV_RANGE: at most this many entries (0 = no limit)
  ces::Bytes body;      // WRITE, APPEND
  ces::Bytes key;       // KV_PUT, KV_GET, KV_ERASE, KV_DEPOSIT, KV_STAT
  ces::Bytes value;     // KV_PUT
  ces::Bytes rangeLo;   // KV_RANGE (inclusive lower bound; empty = start of store)
  ces::Bytes rangeHi;   // KV_RANGE (exclusive upper bound; empty = end of store)
};

// FileExecResp::ttlSecs of a kv cell that pays no rent.
constexpr uint64_t kKvNoExpiry = UINT64_MAX;

struct FileExecResp {
  uint8_t status = 0xFF;          // CES_OK on success, else error_code_t
  // Verb-specific outputs. Zero-valued on verbs that don't set them.
  uint64_t fileBalance = 0;       // CREATE, WRITE, DEPOSIT, WITHDRAW, APPEND, RESIZE, STAT,
                                  // KV_PUT, KV_DEPOSIT, KV_STAT (the key's prepaid rent)
  uint64_t size = 0;              // STAT, APPEND (new size), RESIZE (new size), KV_STAT (value)
  uint64_t ttlSecs = 0;           // KV_STAT (kKvNoExpiry = the cell pays no rent)
  uint64_t pricePerKb = 0;        // STAT, SET_PRICE
  uint64_t createdUs = 0;         // STAT
  uint64_t modifiedUs = 0;        // STAT
  uint64_t refunded = 0;          // DELETE
  std::array<uint8_t, 32> ownerPubkey{};  // STAT, KV_STAT
  ces::Bytes data;      // READ
  ces::Bytes value;             // KV_GET
  bool found = false;           // KV_GET, KV_STAT
  std::vector<ces::Bytes> keys; // KV_ITER, KV_RANGE (sorted; parallel to values)
  std::vector<ces::Bytes> values; // KV_RANGE (parallel to keys)
  ces::Bytes rangeEnd;          // KV_RANGE: == requested hi if complete, else
                                // the next undelivered key (resume point)
};

// File mutation event delivered to operator-side subscribers (e.g. content monitor).
// Private /m/ mail paths are never emitted here.
struct FileEvent {
  uint64_t seq = 0;
  uint64_t tsUs = 0;
  std::string op;        // create | write | append | resize | kv_put | seal | head_put |
                         // delete | quarantine | unquarantine
  std::string name;      // CES path (/p/..., /f/..., /h/..., /s/...)
  uint64_t size = 0;
  std::string ownerHex;  // 64-hex owner pubkey (empty when unknown)
};

// Operator-side file metadata returned by FileHandler::listFiles.
// Never exposes private keys or /m/ mail entries.
struct AdminFileInfo {
  std::string name;
  uint64_t size = 0;
  uint64_t createdUs = 0;
  uint64_t modifiedUs = 0;
  std::string ownerHex;
  uint8_t type = 0;
  bool quarantined = false;
  std::string quarantineReason;
  std::string quarantineCategory;
  uint64_t quarantinedUs = 0;
  uint64_t checkedUs = 0;   // when the moderator checked the present content (0 = never)
  bool released = false;    // see FileHandler::isReleased
};

// One key of a store, as the moderator reads it.
struct StoreEntry {
  ces::Bytes key;
  std::string text;   // the line "key: value\n"
};

// Per-server kv-store cache (mutex + open-store map). Defined in the .cpp,
// where the logkv store type is visible; the handler holds it by pointer so
// this header stays free of logkv.
struct FileKvCache;
// A walk over the sidecars of the store that can stop and go on later.
struct StoreWalk;

class FileHandler : public CesPlexHandler {
public:
  explicit FileHandler(CesServer* server);
  ~FileHandler();

  FileHandler(const FileHandler&) = delete;
  FileHandler& operator=(const FileHandler&) = delete;

  // CesPlexHandler: a freshly-bound /ces/file/1 channel. Runs the signed
  // per-op verb loop (cesPlexServe).
  void serve(std::shared_ptr<minx::RudpStream> stream,
             BoundChannelContext bound) override;

  // CES_QUERY_BUILTIN_INFO: the file fees and the store's size cap.
  void cesplexInfo(
      std::vector<std::pair<std::string, std::string>>& out) override;

  // Release kv handles and stop accepting verbs. Call on shutdown before
  // CesPlex / rpcRudp_ go away.
  void stop();

  // One-time startup walk of the file store directory: publish the bundled
  // /s/ site, reconcile /s/ sidecars, regenerate the /s/ index, and recompute
  // total_files/total_bytes into .store.toml. Safe with no files present.
  void startupReconcile();

  // Daily per-extension local-budget sweep: top every /s/ program account up
  // to the server's extLocalBudget (deficit only). Called from dailyTaskTick.
  // No-op if the file feature is off or the budget is 0.
  void sweepExtensionBudget();

  // Daily per-key rent sweep for kv files and services: count each cell's
  // rent down in its prepaid header and evict cells whose balance hits 0.
  // Removes a kv file that is empty and idle for a day. MUST run OFF
  // logicStrand_. Sweeps all stores before it returns. `nowUs` is the time that
  // the cells pay up to.
  void sweepKvRent(uint64_t nowUs = getMicrosNow());
  // The same for the daily pass. Call it on rpcTaskIO_. Each store is a task of
  // its own there, so the other work of that thread goes on between two stores,
  // and this returns after the first one.
  void sweepKvRentInTurns();

  // Daily: remove the flat files and services that cannot pay their rent. The
  // rent price of all files counts the bytes of the store, and below the cap no
  // CREATE starts the GC. MUST run OFF logicStrand_. The first one ends before it
  // returns, the second one works in turns on rpcTaskIO_.
  void sweepExpired();
  void sweepExpiredInTurns();

  // /s/ file read/write/remove for L2 cross-handler use (the extension
  // manager). Read returns "" and write/remove false if not /s/.
  std::string readServerFile(const std::string& name);
  bool writeServerFile(const std::string& name, const std::string& content);
  bool removeServerFile(const std::string& name);

  // Read store-level stats from .store.toml (under the store mutex) for
  // monitoring. Fills the totals (0/0 when empty). Any-thread safe.
  bool storeStats(uint64_t& outTotalFiles, uint64_t& outTotalBytes);

  // The rule for the form and the zone of a path. CES_OK, or the code of the
  // fault. A handler that takes a path from outside checks it before its use.
  static uint8_t checkName(const std::string& name);
  // CES_ERROR_NOT_OWNER for a path in the private zone (/m/) of another key, so
  // that a stranger gets one answer whether the file exists or not. Else CES_OK.
  static uint8_t checkPrivateZone(const std::string& name,
                                  const minx::Hash& caller);

  // -------------------------------------------------------------------------
  // Cross-handler primitives (builtin:compute). In-process, unsigned; no
  // feeQuery / nonce / dedup. See the per-method comments in file_handler.cpp.
  // -------------------------------------------------------------------------

  // Roll rent forward and return the file's owner pubkey + program-account
  // balance. False if missing/unreadable or rent drove it into deletion.
  bool readOwnerAndBalance(const std::string& name,
                           std::array<uint8_t, 32>& outOwnerPubkey,
                           uint64_t& outFileBalance);
  // Read the file's program-account ed25519 public key from its sidecar.
  bool readProgramPubkey(const std::string& name,
                         std::array<uint8_t, 32>& outProgramPubkey);
  // Read the file's program-account ed25519 private key from its sidecar.
  bool readProgramPrivkey(const std::string& name,
                          std::array<uint8_t, 32>& outProgramPrivkey);
  // Read a file's size in bytes (for mail-attachment cost estimation, before
  // any read work). Returns false if the file doesn't exist.
  bool attachmentSize(const std::string& name, uint64_t& outSize);
  // True when `reader` must pay a price to read the file. A mail pays none, so it
  // takes such a file from its owner only.
  bool hasPriceFor(const std::string& name, const minx::Hash& reader);
  // Read a file's content for a mail attachment, bounded by maxBytes. Returns
  // CES_OK, CES_ERROR_FILE_NOT_FOUND, or CES_ERROR_BAD_INPUT (over maxBytes).
  uint8_t readAttachment(const std::string& name, uint64_t maxBytes,
                         ces::Bytes& outContent);
  // Debit `amount` from the file's program account (rolls rent first). The
  // file is DELETED if the post-roll balance cannot cover it; returns false.
  // When a call in flight holds credits of the account (CesServer::
  // accountHolds) that cover the shortfall, the file stays, nothing is
  // debited, the result is false and `*deferred` (when given) is true.
  // A service stays (only its rent removes it). Its debit must leave
  // serviceComputeReserve() in the wallet. A debit that cannot do so takes
  // nothing and returns false. `collectPartial` is for a fee that is already
  // due. That debit takes the credits above the reserve before it fails.
  // `purchase` is for a thing that the program can go without. A balance that
  // cannot cover it stays, and so does the file.
  bool debitBalance(const std::string& name, uint64_t amount,
                    bool* deferred = nullptr, bool collectPartial = false,
                    bool purchase = false);
  // The credits that a debit leaves in the wallet of a service. They are 24
  // hours of rent on its 4 KiB shell at the base price and one daily account
  // fee, or 0 with no file rent.
  uint64_t serviceComputeReserve() const;
  // The credits that a network bill leaves in the account `account`:
  // serviceComputeReserve() in the wallet of a service, and 0 in each other
  // account. Any thread.
  uint64_t reserveOf(const minx::Hash& account);
  // Credit `amount` into the file's program account (rolls rent first).
  bool creditBalance(const std::string& name, uint64_t amount);
  // Register a callback invoked right after a file is deleted by any internal
  // path. Fires in registration order on the deleting thread. No deregister.
  void registerDeletionCallback(std::function<void(const std::string&)> cb);
  // Register a callback invoked after the operator, the content monitor or an
  // audit hides or deletes a file. The deletion callbacks run too. No
  // deregister.
  void registerBlockCallback(std::function<void(const std::string&)> cb);

  // -------------------------------------------------------------------------
  // Compute Service primitives (kFileTypeService = 2).
  // -------------------------------------------------------------------------

  // Validate and read a flat Lua code file's bytes + SHA-256 for execution.
  // Refuses /m/, quarantined files, non-flat files, and paywalled files
  // (price_per_kb > 0) when caller != owner.
  uint8_t readCodeBytesAndSha256(const std::string& codePath,
                                 const std::array<uint8_t, 32>& callerPubkey,
                                 std::string& outCode,
                                 std::array<uint8_t, 32>& outSha256,
                                 std::array<uint8_t, 32>* outCodeOwner = nullptr);
  // The same checks and the SHA-256, without the bytes. The hash of a file that
  // did not change comes from memory, so a request that the server refuses
  // makes no large read.
  uint8_t codeSha256(const std::string& codePath,
                     const std::array<uint8_t, 32>& callerPubkey,
                     std::array<uint8_t, 32>& outSha256,
                     std::array<uint8_t, 32>* outCodeOwner = nullptr);

  // Read metadata for a permanent service (or any flat/service file when
  // requireService == false). Returns false if missing, quarantined, or wrong type.
  // Rolls the rent of a service first (false and deleted if it cannot pay).
  bool readServiceMeta(const std::string& path, ServiceMeta& out,
                       bool includeBalance = false,
                       bool requireService = true);

  struct ServiceCreateReq {
    std::string path;
    std::string codePath;
    std::array<uint8_t, 32> codeSha256{}; // non-zero -> explicit pin (must match codePath)
    bool pinCode = false;                 // force pin even when owner owns codePath
    bool unpinCode = false;               // explicit opt-out of foreign-code auto-pin
    uint64_t initialDeposit = 0;
    uint8_t wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::WakeOnCall);
    uint32_t idleSleepS = kDefaultServiceIdleSleepS;
    uint8_t tier = static_cast<uint8_t>(ServiceTier::Micro);
    uint64_t memMax = 0;
    ces::PublicKey signer;
    uint32_t reqNonce = CES_NONCELESS;
    uint64_t reqSigHash = 0;
  };
  struct ServiceCreateResp {
    uint8_t status = CES_ERROR_INTERNAL;
    ServiceMeta meta;
    uint64_t costDebited = 0;
  };
  void createService(ServiceCreateReq req,
                     std::function<void(ServiceCreateResp)> cb,
                     boost::asio::any_io_executor cbExecutor);

  struct ServiceUpdateReq {
    std::string path;
    bool updateCode = false;
    std::string codePath;
    bool updateCodeSha256 = false;
    std::array<uint8_t, 32> codeSha256{}; // all-zero clears pin (unless pinCode set)
    bool pinCode = false;                 // recompute & pin SHA-256 of effective codePath
    bool unpinCode = false;               // explicit opt-out of foreign-code auto-pin
    bool updateWakePolicy = false;
    uint8_t wakePolicy = 0;
    bool updateIdleSleepS = false;
    uint32_t idleSleepS = 0;
    bool updateTier = false;
    uint8_t tier = 0;
    bool updateMemMax = false;
    uint64_t memMax = 0;
    ces::PublicKey signer;
    uint32_t reqNonce = CES_NONCELESS;
    uint64_t reqSigHash = 0;
  };
  struct ServiceUpdateResp {
    uint8_t status = CES_ERROR_INTERNAL;
    ServiceMeta meta;
  };
  ServiceUpdateResp updateService(const ServiceUpdateReq& req);

  struct ServiceDestroyResp {
    uint8_t status = CES_ERROR_INTERNAL;
    uint64_t refunded = 0;
  };
  ServiceDestroyResp destroyService(const std::string& path,
                                    const ces::PublicKey& signer,
                                    uint32_t reqNonce,
                                    uint64_t reqSigHash);

  // Save that the manual service at `path` runs, or that it ended. The next start of
  // the server starts the ones that run (startedServices). For a wake_on_call service
  // this saves false. Returns false when the disk does not take it.
  bool setServiceStarted(const std::string& path, bool started);
  std::vector<std::string> startedServices();

  // O(1) reverse lookup: program_pubkey -> CES path (services and flat files).
  bool findPathByProgramPubkey(const std::array<uint8_t, 32>& programPubkey,
                               std::string& outPath);

  // List all permanent Compute Services owned by `ownerPubkey`.
  std::vector<ServiceMeta> listServicesByOwner(
      const std::array<uint8_t, 32>& ownerPubkey,
      bool includeBalance = false);

  // -------------------------------------------------------------------------
  // Operator / content-moderation primitives (never exposed on wire or Lua).
  // All paths in /m/ (private mail) are strictly excluded. quarantineFile and
  // adminDeleteFile also refuse /s/ (operator/server zone).
  // -------------------------------------------------------------------------
  uint64_t registerFileEventCallback(std::function<void(const FileEvent&)> cb);
  void unregisterFileEventCallback(uint64_t id);
  std::vector<FileEvent> fileEventsSince(uint64_t sinceSeq, uint64_t& outHi);
  // limit == 0 returns all matching files (no cap).
  std::vector<AdminFileInfo> listFiles(const std::vector<std::string>& zones,
                                       bool onlyQuarantined = false,
                                       size_t limit = 0);
  // Single-pass direct read + SHA-256 for both flat files (type=0) and KV
  // stores (type=1, serialized as bounded "key: value\n" text). Refuses /m/.
  bool adminReadFile(const std::string& name, uint64_t maxBytes,
                     ces::Bytes& outData, uint64_t& outTotalSize,
                     std::string& outSha256Hex, uint8_t& outFileType);
  // The lines of a public store in the order of their keys, from the key `from` on: 1 MiB
  // of them, and always one full line. `next` gets the key after them, or nothing at the
  // end of the store. False for a file that is no store.
  bool adminReadStore(const std::string& name, const ces::Bytes& from,
                      std::vector<StoreEntry>& out, ces::Bytes& next);
  // Erases a key of a public store that still begins with `entry.text`. A hidden store
  // and one that the operator released keep all keys.
  bool adminEraseEntry(const std::string& name, const StoreEntry& entry);
  // Public-zone helpers for builtin:audit: refuse /m/, /s/, invalid names, and
  // for non-owners also paywalled files (price_per_kb > 0) and the stores of
  // services. Serialized on rpcTaskIO_ so sidecar metadata and content bytes
  // are read atomically. `callerHex` (64 hex) pays the load of a closed kv store.
  static bool isValidPublicAuditPath(const std::string& name);
  bool auditStatPublicFile(const std::string& name,
                           const std::string& callerHex,
                           uint64_t& outTotalSize,
                           std::string& outSha256Hex,
                           std::string& outOwnerHex,
                           uint64_t* outModifiedUs = nullptr);
  bool auditReadPublicFile(
      const std::string& name, const std::string& callerHex, uint64_t offset,
      uint64_t maxBytes, ces::Bytes& outData, uint64_t& outTotalSize,
      std::string& outSha256Hex, std::string& outOwnerHex,
      uint64_t* outModifiedUs = nullptr,
      std::array<uint8_t, 32>* outProgramPubkey = nullptr,
      uint64_t knownModifiedUs = 0, uint64_t knownTotalSize = 0,
      const std::string* knownSha256Hex = nullptr,
      const std::string* knownOwnerHex = nullptr,
      const std::array<uint8_t, 32>* knownProgramPubkey = nullptr,
      uint64_t* outDiskBytesRead = nullptr,
      ces::Bytes* outKvSnapshot = nullptr);
  // The operator can hide and delete each file, and hiding one ends its release. A
  // verdict of the moderator or of an audit leaves a released file alone. It passes
  // `evenReleased` only for a sha256_block rule of the operator.
  bool quarantineFile(const std::string& name, const std::string& reason,
                      const std::string& category = "", bool evenReleased = true);
  // The two IfMatch forms act on a flat file with this content only. A store changes all
  // the time, and only the moderator acts on one (adminEraseEntry).
  bool quarantineFileIfMatch(const std::string& name,
                             const std::string& expectedOwnerHex,
                             const std::string& expectedSha256Hex,
                             const std::string& reason,
                             const std::string& category = "",
                             bool evenReleased = false);
  // The operator opens a file in quarantine, and releases its content.
  bool unquarantineFile(const std::string& name);
  // True when the operator released the file. For a flat file that ends with its next
  // change. A store changes all the time, so its release lasts.
  bool isReleased(const std::string& name);
  // The moderator checked the content of the file. `unchanged` runs under the lock of
  // the file. When it gives false, the content is new and gets no mark.
  bool markChecked(const std::string& name, std::function<bool()> unchanged);
  bool adminDeleteFile(const std::string& name, bool evenReleased = true);
  bool adminDeleteFileIfMatch(const std::string& name,
                              const std::string& expectedOwnerHex,
                              const std::string& expectedSha256Hex,
                              bool evenReleased = false);
  // Daily maintenance pass (runs on rpcTaskIO_): reaps quarantined files past
  // quarantine_ttl_hours (refunding remaining flat balance to owner) or
  // rent-exhausted flat quarantined files. Returns number of files deleted.
  size_t sweepQuarantine();
  // The rent multiplier now, in basis points of fee_file_rent: the used
  // fraction of the metered store (total bytes / file_store_max_bytes),
  // floored at 1 bp. An empty store pays almost nothing (up to 99.99% off);
  // a full one pays the base rent. Space is the scarce thing, so its price
  // follows how much of it is held. Only rent scales, that of files and of kv
  // cells: writes (mechanical wear), reads and the GC cap check stay at base.
  // Thread-safe.
  uint16_t rentBp();
  // The multiplier after `extraBytes` more are stored. The upfront rent of
  // a request that grows the store uses it, so a request pays the price that
  // its own bytes make.
  uint16_t rentBpWith(uint64_t extraBytes);
  // The rent index now (util/rent_index.h): the sum of rentBp over time.
  // The rent of a file is the index span since its last charge. GC and the
  // rent charge both use it. Thread-safe.
  uint64_t rentIndex();
  // The mean multiplier since the last kv sweep, which the cells pay. A store
  // that is full for a short time thus does not set the price of a day.
  RentRate kvRentRate(uint64_t nowUs);
  // Set the gauge that rentBp reads, and move the index to now at the old
  // multiplier. writeStoreMeta calls it each time it writes the store
  // totals.
  void noteStoreBytes(uint64_t bytes);
  // The index state to save with the store totals, and to load at start: now,
  // and at the last kv sweep.
  RentIndex::State rentIndexState();
  RentIndex::State kvSweepState();
  void loadRentIndex(const RentIndex::State& s, const RentIndex::State& kvSweep);
  // fee_file_rent is `fee` from now on. Each file and each kv cell first pays the
  // time until now at the old price. `ex` runs a task for each file, so its other
  // work goes on. Do not call this on `ex`. With no `ex` it all runs here.
  void settleRent(int64_t fee, const boost::asio::any_io_executor& ex);
  // file_store_max_bytes changed. The multiplier follows it from now on.
  void noteCapChange();
  // Test hook: make rentBp return `bp` (0 = follow the gauge again). For
  // tests that check rent at a known price. The index follows the pin, and the
  // time before the pin is not in the price of the next kv sweep.
  void _testPinRentBp(uint16_t bp);
  // Test hook: runs in quarantineFileIfMatch between the hash and the action.
  std::function<void()> _testAfterHash;
  // Test hook: the memory that all open kv stores together can take, and how many
  // can be open (0 = as it is). Gives the number of open stores.
  size_t _testSetKvMemory(uint64_t bytes, size_t stores = 0);

  // In-process verb execution. See FileExecReq / FileExecResp above.
  void exec(const FileExecReq& req,
            std::function<void(FileExecResp)> cb,
            boost::asio::any_io_executor cbExecutor);

  // Per-server state. Public so this translation unit's free helpers
  // (file_handler.cpp) reach it via server->fileHandler(); not a stable API
  // for other code.
  CesServer* server_ = nullptr;
  std::mutex storeMetaMutex_;
  std::mutex deletionCallbacksMutex_;
  std::vector<std::function<void(const std::string&)>> deletionCallbacks_;
  std::vector<std::function<void(const std::string&)>> blockCallbacks_;
  std::atomic<bool> fileEventsEnabled_{false};
  std::mutex fileEventsMutex_;
  std::deque<FileEvent> fileEventsRing_;
  uint64_t nextFileEventSeq_ = 1;
  uint64_t nextFileEventCbId_ = 1;
  std::vector<std::pair<uint64_t, std::function<void(const FileEvent&)>>>
      fileEventCallbacks_;
  std::mutex quarantineIndexMutex_;
  std::map<std::string, AdminFileInfo> quarantinedFiles_;
  // Leaf lock guarding O(1) program-pubkey and per-owner service indexes.
  std::mutex serviceIndexMutex_;
  std::unordered_map<std::string, std::string> programPubkeyIndex_;
  std::unordered_map<std::string, std::string> pathToProgramPubkeyHex_;
  std::unordered_map<std::string, std::string> pathToOwnerHex_;
  std::unordered_map<std::string, std::map<std::string, ServiceMeta>> servicesByOwner_;
  // Exclusive per-path lock serializing mutations (SEAL, HEAD_PUT, WRITE,
  // DEPOSIT, WITHDRAW, SET_PRICE, DELETE, APPEND, RESIZE, GC, quarantine)
  // and reserved-zone (/p/cas/, /p/key/) READ/STAT rent-advance writes.
  std::mutex sealMutex_;
  std::condition_variable sealCv_;
  std::unordered_set<std::string> sealingPaths_;
  std::unique_ptr<FileKvCache> kv_;
  // The fee_file_rent of the time that is not paid yet. Saved with the totals, so
  // a new price in the config settles at the start. -1: none saved. Written under
  // storeMetaMutex_.
  int64_t rentFee_ = -1;
  // The GC pass that runs now, or null. It works in turns, with the other work of
  // rpcTaskIO_ between them. The first turn is in the request that found the store
  // full. Under storeMetaMutex_.
  std::unique_ptr<StoreWalk> gcWalk_;
  std::chrono::milliseconds gcFirstTurn_{500};
  std::chrono::milliseconds gcTurn_{20};
  // Post the next turn. The caller holds storeMetaMutex_.
  void postGcTurn();

private:
  // The price of a kv sweep at `nowUs`. The next sweep counts from there.
  RentRate beginKvSweep(uint64_t nowUs);
  void sweepKvStore(const std::string& name, uint64_t nowUs, RentRate rate,
                    int64_t feeRent);
  void settleFile(const std::string& name, int64_t fee, RentRate kvRate);
  void sweepKvStoresFrom(std::shared_ptr<const std::vector<std::string>> names,
                         size_t at, RentRate rate);
  std::atomic<bool> stopped_{false};
  // The hashes of the code files read last, by path (codeSha256). An entry is
  // good for one program key, size and modified time.
  struct CodeSha {
    std::array<uint8_t, 32> program{};
    uint64_t size = 0;
    uint64_t modifiedUs = 0;
    std::array<uint8_t, 32> sha{};
  };
  std::mutex codeShaMutex_;
  std::unordered_map<std::string, CodeSha> codeSha_;
  uint16_t bpFor(uint64_t bytes) const;
  std::mutex rentMu_;                     // guards the four below
  uint64_t storeBytes_ = 0;               // store total_bytes (rent gauge)
  uint16_t pinnedRentBp_ = 0;             // test pin (0 = none)
  RentIndex rentIndex_{RentIndex::fresh(getMicrosNow())};
  RentIndex::State kvSweep_ = rentIndex_.state();   // at the last kv sweep
  static uint64_t getMicrosNow();
};

} // namespace ces
