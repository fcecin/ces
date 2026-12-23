// compute_handler.cpp - builtin:compute CesPlex handler.
//
// See the header for the bind-prereq list.
//
// One child process per running instance (default cesluajitd, a sandboxed
// LuaJIT VM; cescompmockd is the no-Lua test stub), connected via a named
// Unix domain socket. The supervisor ticks periodically, samples the child's
// /proc CPU + RSS, debits slot/cpu/rss/bucket fees from the source file's
// file_balance via the file handler's debitBalance, and SIGKILLs the instance when a
// debit would delete the source file. The end of an instance bills the time
// since its last tick. A 15-minute upfront slot fee is debited at LAUNCH to
// prevent create-and-abandon on the scheduler.
//
// Verbs (wire format mirrors builtin:file — preamble-first, signed
// envelope binding to sha256(verb || preamble), server-signed
// response):
//   0x01 LAUNCH  (owner): u16 path_len, path
//     resp: u64 pid, u64 started_at_us
//   0x02 KILL    (owner): u64 pid
//     resp: (empty)
//   0x03 LIST    (any, scoped to signer's own): (no preamble beyond reqNonce)
//     resp: u32 count, [u64 id, u16 path_len, path,
//                       u64 started_at_us, u64 file_balance,
//                       u32 cpu_bp, u64 rss_bytes,
//                       u16 client_port, u16 rpc_port]*
//   0x04 STAT    (any): u64 pid
//     resp: u64 pid, u64 started_at_us, u64 file_balance,
//           u32 cpu_bp, u64 rss_bytes, u16 client_port, u16 rpc_port,
//           u16 path_len, path
//   0x05 INSTANCES (any): u16 path_len, path
//     resp: u32 count, [u64 id, u64 started_at_us, u32 cpu_bp,
//                       u64 rss_bytes, u16 client_port, u16 rpc_port]*
//
// Inspectability: STAT (by id) and INSTANCES (by source path) are public
// to any signer and expose a live instance's leased ports, so anyone can
// discover a running service and dial it — relayed via the server's own
// rpc port (/ces/lua/1) or direct to the instance's own host port
// (/ces/luarpc/1). A port reads 0 when the instance got no lease. Only
// LAUNCH/KILL stay owner-gated (they mutate); LIST is scoped to the
// signer's own instances. file_balance is funding info on a public
// ledger (already readable via the file handler), so it rides along.
//
// The signed-request loop (verb read, envelope verify, server-signed
// response) is the shared cesPlexServe engine in cesplex/mux.h.

#include <ces/cesplex/mux.h>
#include <ces/cesplex/session.h>
#include <ces/l2/compute_handler.h>
#include <ces/l2/compute_lua_handler.h>
#include <ces/l2/file_handler.h>
#include <ces/l2/loadable.h>
#include <ces/l2/mail_handler.h>
#include <ces/l2/peer_handler.h>
#include <ces/l2/think_handler.h>
#include <ces/buffer.h>
#include <ces/client.h>
#include <ces/ramfilestore.h>
#include <ces/keys.h>
#include <ces/server.h>
#include <ces/types.h>
#include <ces/util/resolver.h>

#include <thread>

#include <minx/blog.h>
#include <minx/bucketcache.h>

#include <boost/asio/buffer.hpp>
#include <boost/asio/local/stream_protocol.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/write.hpp>

#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <pwd.h>
#include <signal.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <deque>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <span>
#include <sstream>
#include <string>
#include <vector>

LOG_MODULE("compute");

namespace ces {

namespace {

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

constexpr uint8_t kVerbLaunch         = 0x01;
constexpr uint8_t kVerbKill           = 0x02;
constexpr uint8_t kVerbList           = 0x03;
constexpr uint8_t kVerbStat           = 0x04;
constexpr uint8_t kVerbInstances      = 0x05;
constexpr uint8_t kVerbCall           = 0x06;   // paid call into a live instance's on_l2call
constexpr uint8_t kVerbResolve        = 0x07;   // public live service/target resolution
constexpr uint8_t kVerbServiceCreate  = 0x08;   // owner: create permanent kFileTypeService
constexpr uint8_t kVerbServiceUpdate  = 0x09;   // owner: upgrade code/pin/policy
constexpr uint8_t kVerbServiceStart   = 0x0a;   // owner: idempotent singleton start
constexpr uint8_t kVerbServiceStop    = 0x0b;   // owner: stop Activation (preserve state/wallet)
constexpr uint8_t kVerbServiceList    = 0x0c;   // owner: list permanent services + runtime state
constexpr uint8_t kVerbServiceDestroy = 0x0d;   // owner: kill Activation + delete service + refund
constexpr uint8_t kVerbCallByName     = 0x0e;   // paid call by target (auto-wakes WakeOnCall)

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

constexpr uint64_t kServiceWakeUpfrontSeconds = 60;

constexpr uint16_t kMaxNameLen = 512;   // matches file handler
constexpr uint16_t kAppPayloadMax = 1024;

// Supervisor cadence is taken from cfg.computeTickIntervalMs (60 s
// default in production). One tick does procfs sampling + slot-fee
// debit through the source file's sidecar — each of those is
// measurable in microseconds per instance, so 60 s gives us decent
// eviction responsiveness with near-zero steady-state overhead.
// Tests override the cadence down to 1 s so CPU/RSS assertions
// don't need a full-minute wait.

// LAUNCH-time burn against create-and-abandon churn. At LAUNCH the
// source file_balance is debited feeComputeSlotSec × kUpfrontSeconds
// — a commitment fee, not a runtime credit. Billing starts at
// t=0 as usual.
constexpr uint64_t kUpfrontSeconds = 15 * 60;

// The server kills a service that did not end this long after it was asked to
// (endService). Some more than kGracefulSleepUs of cesluaworkerd, which ends its
// isolate first.
constexpr std::chrono::milliseconds kServiceEndLimit{5500};

// IPC tags (mirror cesluajitd/main.cpp).
constexpr uint8_t kIpcTagBootstrap = 0x00;
constexpr uint8_t kIpcTagDeliver   = 0x01;
constexpr uint8_t kIpcTagApiCall   = 0x02;
constexpr uint8_t kIpcTagApiReply  = 0x03;
// /ces/lua/1 connection routing tags. Server↔child for forwarding
// bytes between Lua programs and external users.
constexpr uint8_t kIpcTagConnOpened   = 0x04;  // server → child
constexpr uint8_t kIpcTagConnDataIn   = 0x05;  // server → child
constexpr uint8_t kIpcTagConnClosed   = 0x06;  // server → child
constexpr uint8_t kIpcTagConnDataOut  = 0x07;  // child → server
constexpr uint8_t kIpcTagConnClose    = 0x08;  // child → server
constexpr uint8_t kIpcTagListenOn     = 0x09;  // child → server
constexpr uint8_t kIpcTagListenOff    = 0x0a;  // child → server
constexpr uint8_t kIpcTagLog          = 0x0b;  // child → server (ces.log)
constexpr uint8_t kIpcTagHostLog      = 0x0c;  // child → server (host C++)
constexpr uint8_t kIpcTagNetUsage     = 0x15;  // child -> server (channel usage)
constexpr uint8_t kIpcTagDirectConns  = 0x23;  // child -> server ([u32 open dials into the program])
constexpr uint8_t kIpcTagDirectOpen   = 0x24;  // child -> server ([32B key] of a new dial into the program)
constexpr uint8_t kIpcTagNetUnpaid    = 0x25;  // server -> child ([8B payer]: end its dials)
constexpr uint8_t kIpcTagEnded        = 0x26;  // child -> server (the program ended by itself)
constexpr uint8_t kIpcTagSleep        = 0x27;  // server -> child (run on_sleep(), then end)

// Extension contract (must match cesluajitd TAG_EXT_*).
constexpr uint8_t kIpcTagExtRegister    = 0x0d;  // child → server
constexpr uint8_t kIpcTagExtReq         = 0x0e;  // server → child (status/command)
constexpr uint8_t kIpcTagExtRep         = 0x0f;  // child → server (reply)
constexpr uint8_t kIpcTagExtConfig      = 0x10;  // server → child (on_config)
constexpr uint8_t kIpcTagExtDisableSelf = 0x11;  // child → server
constexpr uint8_t kIpcTagExtManifest    = 0x12;  // child → server (ces.manifest)
constexpr uint8_t kIpcTagExtSaveConfig  = 0x19;  // child → server (persist conf)
constexpr uint8_t kIpcTagExtUiPush      = 0x1a;  // child → server (panel frame)
constexpr uint8_t kIpcTagExtUiWatch     = 0x1b;  // server → child ([u8 on])

constexpr uint8_t kIpcTagGossipIn       = 0x13;  // server → child (flooded message)
constexpr uint8_t kIpcTagGossipOut      = 0x14;  // child → server (ces.gossip.send)

// Paid L2 call routed into a live instance's on_l2call (VM syscall or CALL verb).
constexpr uint8_t kIpcTagL2CallIn       = 0x1c;  // server → child (paid call)
constexpr uint8_t kIpcTagL2CallResult   = 0x1d;  // child → server (asks to start / no-handler)
// Status byte of kIpcTagL2CallResult. Each other value is "no handler".
constexpr uint8_t kL2CallAccepted       = 0;
constexpr uint8_t kL2CallBusy           = 2;
// The program ends, and did not start this call, which it had asked for.
constexpr uint8_t kL2CallNotStarted     = 3;
constexpr uint8_t kIpcTagL2CallGo       = 0x21;  // server -> child ([u64 callId][u8 start?])
constexpr uint8_t kIpcTagConnTaken      = 0x22;  // child → server ([u64 connId][u32 len]: takes a CONN_DATA_IN)
constexpr uint8_t kIpcTagL2CallReply    = 0x1f;  // child → server (on_l2call return bytes)
// ces.think reply text, one frame per piece, under the API call's corr_id.
constexpr uint8_t kIpcTagThinkPiece     = 0x20;  // server → child
#ifdef CES_MAIL
constexpr uint8_t kIpcTagMailOut        = 0x1e;  // child → server (ces.mail.send)
#endif

// Peer-mesh messaging (must match cesluajitd TAG_PEER_*). Targeted, free,
// service-tagged messages over /ces/peer/1 between same-named extensions.
constexpr uint8_t kIpcTagPeerMsgIn      = 0x16;  // server → child (mesh message)
constexpr uint8_t kIpcTagPeerMsgOut     = 0x17;  // child → server (ces.peer.send)
constexpr uint8_t kIpcTagPeerListen     = 0x18;  // child → server (ces.peer.listen)

constexpr uint8_t kExtReqStatus  = 0x00;
constexpr uint8_t kExtReqCommand = 0x01;
constexpr size_t  kLuaProgramLogMax   = 4096;  // cap a program log line

constexpr uint16_t kApiMethodClientSend = 0x0001;
constexpr uint16_t kApiMethodFileCreate   = 0x0100;
constexpr uint16_t kApiMethodFileWrite    = 0x0101;
constexpr uint16_t kApiMethodFileRead     = 0x0102;
constexpr uint16_t kApiMethodFileStat     = 0x0103;
constexpr uint16_t kApiMethodFileDeposit  = 0x0104;
constexpr uint16_t kApiMethodFileWithdraw = 0x0105;
constexpr uint16_t kApiMethodFileSetPrice = 0x0106;
constexpr uint16_t kApiMethodFileDelete   = 0x0107;
constexpr uint16_t kApiMethodFileAppend   = 0x0108;
constexpr uint16_t kApiMethodFileResize   = 0x0109;
// kv-file (logkv-backed) bindings: the persistent key-value store a program
// reaches via ces.store(path). Same in-process file path, kv verbs.
constexpr uint16_t kApiMethodKvCreate     = 0x010a;
constexpr uint16_t kApiMethodKvPut        = 0x010b;
constexpr uint16_t kApiMethodKvGet        = 0x010c;
constexpr uint16_t kApiMethodKvErase      = 0x010d;
constexpr uint16_t kApiMethodKvIter       = 0x010e;
constexpr uint16_t kApiMethodKvDeposit    = 0x010f;
constexpr uint16_t kApiMethodKvRange      = 0x0110;
constexpr uint16_t kApiMethodKvStat       = 0x0111;
// Ledger / RNG bindings exposed to the Lua sandbox:
//   TRANSFER     — program-initiated transfer from the file's program
//                  account (ces.program_pubkey()). On /s/ that account is
//                  topped up to ext_local_budget at boot and daily.
//   RANDOM_BYTES — crypto-grade RNG, n ≤ 256.
//   ACCOUNT_READ — unsigned account query, no fee.
constexpr uint16_t kApiMethodTransfer     = 0x0200;
constexpr uint16_t kApiMethodCrossTransfer = 0x0201;
constexpr uint16_t kApiMethodRandomBytes  = 0x0202;
constexpr uint16_t kApiMethodAccountRead  = 0x0203;
constexpr uint16_t kApiMethodKeyName      = 0x0204;
constexpr uint16_t kApiMethodKeyOf        = 0x0205;
// Per-instance rotating bucket cache (minx::BucketCache wrapper):
//   BUCKET_NEW — allocate a bucket with TTL + size cap; returns u32 id
//   BUCKET_PUT — set k → v in the bucket
//   BUCKET_GET — read v for k, or "missing" status
// Used by Lua programs that need replay-protection tables with
// guaranteed forgetting (e.g. dice.lua's per-user last-consumed
// transfer time). Capacity is billed on the supervisor tick via
// feeBucketByteSec (see committedBytes below).
constexpr uint16_t kApiMethodBucketNew    = 0x0210;
constexpr uint16_t kApiMethodBucketPut    = 0x0211;
constexpr uint16_t kApiMethodBucketGet    = 0x0212;

// ces.authentic_asset_create(asset_id, recipient_pubkey, payload, days).
// Mints an IMMUTABLE asset whose first 32 bytes are the program's
// identity hash sha256(source_file_bytes || source_file_path) of the
// code that the instance runs (Instance::programHash), also when the
// file on the disk is another one now. User payload occupies
// the remaining 178 bytes of asset content. The new asset is owned
// by `recipient_pubkey` (may differ from the program's owner — the
// typical case is "program mints loot to a player"). Asset rent is
// paid by the program's owner account.
constexpr uint16_t kApiMethodAuthenticAssetCreate = 0x0220;
constexpr uint16_t kApiMethodPeers        = 0x0230;
constexpr uint16_t kApiMethodServerInfo   = 0x0239;
constexpr uint16_t kApiMethodPeerAdd       = 0x0231;
constexpr uint16_t kApiMethodPeerRemove    = 0x0232;
constexpr uint16_t kApiMethodPeerTargetSet = 0x0233;
constexpr uint16_t kApiMethodPeerTargetGet = 0x0234;
// ces.request_funds(addr, amount): petition the server to fund THIS program's key
// at remote `addr` — a regular server-signed transfer at the remote (NOT
// settlement), gated by the global funding rate.
constexpr uint16_t kApiMethodRequestFunds  = 0x0235;
constexpr uint16_t kApiMethodPeerGrief     = 0x0236;
constexpr uint16_t kApiMethodPeerBan       = 0x0237;
constexpr uint16_t kApiMethodServerSign    = 0x0238;
// ces.think(prompt [, on_piece [, file]]): builtin:think for the program,
// billed to its program account. Args: [u32 len][prompt] then optionally
// [u16 pathLen][path]. Reply: [u8 CES status][u64 charged][u8 appendError].
constexpr uint16_t kApiMethodThink         = 0x0240;
// ces.load(path). Body [u16 len][path], reply [u8 status][file].
constexpr uint16_t kApiMethodLoad          = 0x0241;

// Authentic-asset content layout (a compute-SDK concept, opaque to the
// server): first 32 bytes are the program-identity hash
// sha256(source_bytes || source_path); the rest is the user payload. The
// handler assembles the full AssetData and hands raw bytes to createAssetAsync.
constexpr size_t AUTHENTIC_ASSET_HASH_SIZE = 32;
constexpr size_t AUTHENTIC_ASSET_PAYLOAD_SIZE =
  std::tuple_size_v<AssetData> - AUTHENTIC_ASSET_HASH_SIZE;

// File-verb codes mirror file_handler.cpp. Exposed to
// FileHandler::exec via FileExecReq.verb.
constexpr uint8_t kFileVerbCreate   = 0x01;
constexpr uint8_t kFileVerbWrite    = 0x02;
constexpr uint8_t kFileVerbRead     = 0x03;
constexpr uint8_t kFileVerbStat     = 0x04;
constexpr uint8_t kFileVerbDeposit  = 0x05;
constexpr uint8_t kFileVerbWithdraw = 0x06;
constexpr uint8_t kFileVerbSetPrice = 0x07;
constexpr uint8_t kFileVerbDelete   = 0x08;
constexpr uint8_t kFileVerbAppend   = 0x09;
constexpr uint8_t kFileVerbResize   = 0x0a;
constexpr uint8_t kFileVerbKvCreate = 0x0b;
constexpr uint8_t kFileVerbKvPut    = 0x0c;
constexpr uint8_t kFileVerbKvGet    = 0x0d;
constexpr uint8_t kFileVerbKvErase  = 0x0e;
constexpr uint8_t kFileVerbKvIter    = 0x0f;
constexpr uint8_t kFileVerbKvDeposit = 0x10;
constexpr uint8_t kFileVerbKvRange   = 0x11;
constexpr uint8_t kFileVerbKvStat    = 0x12;

constexpr uint8_t kApiStatusOk            = 0x00;
constexpr uint8_t kApiStatusNotConnected  = 0x01;
constexpr uint8_t kApiStatusInsufficient  = 0x02;
constexpr uint8_t kApiStatusDenied        = 0x03;  // privileged API, non-/s/ caller
constexpr uint8_t kApiStatusBucketFull    = 0x04;  // bucket at capacity, put refused
constexpr uint8_t kApiStatusNotFound      = 0x05;  // no such loadable
constexpr uint8_t kApiStatusTooBig        = 0x06;  // loadable over kLoadableMaxBytes
constexpr uint8_t kApiStatusInternal      = 0xFF;

constexpr uint32_t kIpcMaxFrameLen = 2 * 1024 * 1024;   // 2 MB safety cap
constexpr uint32_t kWorkerFrameHdrLen = 8 + 1 + 2;      // inst_id + tag + corr
constexpr uint32_t kWorkerMaxFrameLen = kIpcMaxFrameLen + 8;

// Worker control tags (inst_id == 0 on cesluaworkerd multiplexed Unix socket).
constexpr uint8_t kWorkerTagHello     = 0xF0;
constexpr uint8_t kWorkerTagSpawn     = 0xF1;
constexpr uint8_t kWorkerTagKill      = 0xF2;
constexpr uint8_t kWorkerTagSpawnAck  = 0xF3;
constexpr uint8_t kWorkerTagExited    = 0xF4;
constexpr uint8_t kWorkerTagStats     = 0xF5;

// Per-instance cap on queued outbound IPC frames before a best-effort frame
// (a DELIVER of an incoming CES_APP_COMPUTE_MSG, or a gossip) is dropped
// instead of enqueued.
// CES_APP_COMPUTE_MSG is a lossy lane by contract — an undeliverable
// message is dropped silently — so shedding it when the child is behind
// is correct, and it bounds server memory against a remote flood aimed at
// a slow or non-reading program. Correctness-critical frames (API replies,
// conn routing, bootstrap) ignore this cap; kMaxOutboxBytes bounds the replies.
constexpr size_t kMaxDeliverBacklog = 1024;

// While more bytes than this wait for a child, the server takes no new frame
// from it.
constexpr size_t kMaxOutboxBytes = 64u * 1024u * 1024u;

} // namespace
namespace {

// All BE serialization goes through ces::Buffer (see ces/buffer.h).

// ---------------------------------------------------------------------------
// File-handler cross-calls. builtin:file is a per-server object; compute
// reaches its primitives through the bound server. Each wrapper matches the
// old contract (false / no-op when the file feature is unavailable).
// ---------------------------------------------------------------------------

inline FileHandler* fileHOf(CesServer* sv) {
  return sv ? sv->fileHandler() : nullptr;
}
inline bool fhDebitBalance(CesServer* sv, const std::string& name, uint64_t amount,
                           bool* deferred = nullptr, bool collectPartial = false) {
  FileHandler* fh = fileHOf(sv);
  if (deferred) *deferred = false;
  return fh && fh->debitBalance(name, amount, deferred, collectPartial);
}
// Pay for a thing that the program can go without, or pay nothing.
inline bool fhPurchase(CesServer* sv, const std::string& name, uint64_t amount) {
  FileHandler* fh = fileHOf(sv);
  return fh && fh->debitBalance(name, amount, nullptr, /*collectPartial=*/false,
                                /*purchase=*/true);
}
inline bool fhCreditBalance(CesServer* sv, const std::string& name, uint64_t amount) {
  FileHandler* fh = fileHOf(sv);  return fh && fh->creditBalance(name, amount);
}
inline bool fhReadOwnerAndBalance(CesServer* sv, const std::string& name,
                                  std::array<uint8_t, 32>& o, uint64_t& b) {
  FileHandler* fh = fileHOf(sv);  return fh && fh->readOwnerAndBalance(name, o, b);
}
inline bool fhReadProgramPubkey(CesServer* sv, const std::string& name,
                                std::array<uint8_t, 32>& o) {
  FileHandler* fh = fileHOf(sv);  return fh && fh->readProgramPubkey(name, o);
}
inline bool fhReadProgramPrivkey(CesServer* sv, const std::string& name,
                                 std::array<uint8_t, 32>& o) {
  FileHandler* fh = fileHOf(sv);  return fh && fh->readProgramPrivkey(name, o);
}

} // namespace

// UnixSocket/UnixAcceptor + Instance + ExtPending live in the named ces
// namespace so the handler header can forward-declare Instance/ExtPending
// (its members hold them only through shared_ptr).
using UnixSocket = boost::asio::local::stream_protocol::socket;
using UnixAcceptor = boost::asio::local::stream_protocol::acceptor;

struct LaunchSlot;

struct WorkerProc : std::enable_shared_from_this<WorkerProc> {
  ComputeHandler* owner = nullptr;
  uint64_t workerId = 0;
  pid_t ospid = -1;
  std::string socketPath;
  std::shared_ptr<UnixAcceptor> acceptor;
  std::shared_ptr<UnixSocket> sock;
  std::shared_ptr<boost::asio::steady_timer> acceptTimer;
  bool connected = false;
  bool dead = false;
  bool writing = false;
  std::deque<std::shared_ptr<ces::Bytes>> outbox;
  size_t outboxBytes = 0;    // the sum of the outbox
  bool readPaused = false;   // no read is armed (see kMaxOutboxBytes)
  std::array<uint8_t, 4> rxLenBuf{};
  ces::Bytes rxBodyBuf;

  uint64_t rssBytes = 0;
  uint64_t lastStatsMonoUs = 0;
  uint64_t tookFrameUs = 0;   // the last frame that it took in a pause (readPaused)
  uint64_t allocMax = 0;   // the worker refuses a start above it (0 = no limit)
  std::string runStatePath;
  std::atomic<uint64_t>* activeInstShm = nullptr;
  std::set<uint64_t> isolates;

  std::vector<std::function<void(std::shared_ptr<WorkerProc>)>> onReady;

  struct PendingSpawn {
    std::shared_ptr<Instance> inst;
    std::shared_ptr<boost::asio::steady_timer> timer;
    std::function<void(uint64_t, bool)> done;  // (pid, hostFailure)
    bool settled = false;
  };
  std::map<uint64_t, std::shared_ptr<PendingSpawn>> pendingSpawns;
};

struct Instance : std::enable_shared_from_this<Instance> {
  // Owning handler (per-server). Set at creation; the supervisor state the
  // free helpers touch hangs off here.
  ComputeHandler* owner = nullptr;
  // CES process id -- the computing-layer "pid" (1, 2, 3, ...). It names one
  // instance during one run of the server, and the next run starts at 1 again. The
  // address of a program that lasts is its name (resolveTarget).
  uint64_t pid = 0;
  std::string sourceName;
  std::string codePath;                 // equals sourceName for flat files; service_code_path for services
  std::array<uint8_t, 32> codeSha256{}; // SHA-256 of loaded code bytes
  std::array<uint8_t, 32> programHash{}; // sha256(loaded code bytes || sourceName)
  bool isService = false;               // true iff backed by kFileTypeService
  bool privileged = false;              // true iff isServerZone(sourceName) && isServerZone(codePath)
  uint8_t wakePolicy = 0;
  uint32_t idleSleepS = 0;
  uint8_t tier = 0;
  uint64_t memMax = 0;
  uint64_t lastActiveUs = 0;
  std::string lastLog;  // last ces.log / host line this instance emitted; its crash diagnostic
  std::array<uint8_t, 32> ownerPk{};
  // Program account pubkey from the source file's sidecar.
  std::array<uint8_t, 32> programPubkey{};
  // Program account ed25519 private half, copied to the child at bootstrap
  // so it can sign its own remote ops.
  std::array<uint8_t, 32> programPrivkey{};
  std::array<uint8_t, 8> progPrefix{};  // first 8B of sha256(sourceName)
  // OS process id of the cesluajitd child. Internal bookkeeping only
  // (waitpid/kill//proc) -- never spoken in Lua, the protocol, or the UI; the
  // CES-facing process id is `pid` above.
  pid_t ospid = -1;
  // UDP port the server statically assigned this instance for its
  // outbound CES client, from the configured compute port range. 0 =
  // no range configured (instance has no network). Handed to the child
  // in the bootstrap frame; freed back to the pool on death.
  uint16_t clientPort = 0;
  // UDP port the server reserved for this instance's inbound CesPlex host
  // (/ces/luarpc/1), from the same range. 0 = none. Independent of
  // clientPort; freed back to the pool on death.
  uint16_t rpcPort = 0;
  uint64_t startedAtUs = 0;
  uint64_t lastTickUs = 0;              // supervisor's last-charged time (monoMicros)
  uint64_t upfrontDeposit = 0;
  // CPU + RSS monitoring. Sampled each supervisor tick from
  // /proc/<pid>/stat + /proc/<pid>/statm. CPU is in basis points of
  // one core: 10000 = 100% of a single CPU; sustained ≥10000 on a
  // multi-core box means this (single-threaded Lua) child is fully
  // saturating its core. cpuBasisPoints reflects usage between the
  // last two samples, not cumulative since launch.
  uint64_t lastCpuTicks = 0;            // utime+stime at last sample (clock ticks)
  uint64_t lastSampleUs = 0;            // time of the last sample (monoMicros)
  uint32_t cpuBasisPoints = 0;          // 0..10000, of one core
  uint64_t cpuNsUnbilled = 0;           // worker isolate: CPU since the last bill
  uint64_t rssBytes = 0;                // resident pages × page size, last sample
  uint64_t rssAtUs = 0;                 // time of that sample (monoMicros)
  __uint128_t rssByteUs = 0;            // bytes x time from the last bill to that sample
  std::string socketPath;
  // Async-I/O endpoint to the child. Wraps the accepted fd as an
  // asio::local::stream_protocol::socket. All reads and writes run
  // on rpcTaskIO_.
  std::shared_ptr<UnixSocket> peer;
  // Non-null when this instance runs as a lightweight isolate inside a shared
  // cesluaworkerd shard process (ospid == -1, peer == nullptr).
  std::shared_ptr<WorkerProc> worker;
  // The heap ceiling that its isolate got at the start (memMax can change).
  uint64_t heapMax = 0;
  bool workerAlreadyExited = false;
  // The server ends it on purpose (endService). It gets no new work.
  bool hibernating = false;
  bool hibernateAllowRewake = false;
  std::shared_ptr<boost::asio::steady_timer> hibernateTimer;
  std::vector<std::function<void()>> onEnd;   // run when it is gone
  uint32_t activeConnCount = 0;  // mirrored by activeConns.size()
  std::set<uint64_t> activeConns;
  uint32_t directConns = 0;  // the open dials into the instance's own port
  // The paid calls that the program works on, from the start to the reply frame.
  // One whose caller is gone stays here, because the program goes on with it.
  std::set<uint64_t> runningCalls;
  uint64_t pendingDebit = 0;
  uint64_t lastDebitFlushUs = 0;        // (monoMicros)
  uint64_t lastKnownBalance = 0;
  // Outbound frame queue. Kept serial: when empty and caller wants
  // to write, we start async_write of the new head; completion pops
  // head and, if the queue is non-empty, starts the next write.
  // Lets bootstrap + deliver + api-reply interleave safely from
  // different call sites without torn frames.
  std::deque<std::shared_ptr<ces::Bytes>> outbox;
  size_t outboxBytes = 0;    // the sum of the outbox
  bool readPaused = false;   // no read is armed (see kMaxOutboxBytes)
  bool writing = false;
  // The child closed its end. Nothing goes out any more, and the reader takes
  // what the child wrote before.
  bool writeEnded = false;
  bool endedByItself = false;   // ces.exit(), or the end of the main chunk
  // Inbound-frame read state.
  std::array<uint8_t, 4> rxLenBuf{};
  ces::Bytes rxBodyBuf;

  // Identity, reported live via ces.manifest{} (EXT_MANIFEST). Independent of the
  // contract — a program may have a manifest with no contract (dice) or both.
  std::string extName, extVersion, extDescription;
  // Launched via [extension] / launchInternal (operator infrastructure), not a user
  // LAUNCH verb. Exempt from computeMaxInstances: that cap bounds USER instances, and a
  // user filling it must never block the operator's own extensions. Extensions are
  // bounded by the configured compute port range instead.
  bool internalLaunch = false;
  // Admin contract. Populated when the child sends EXT_REGISTER
  // (ces.extension_admin{}); honored only for /s/ instances.
  bool isExtension = false;
  uint8_t extCaps = 0;
  std::vector<std::pair<std::string, std::string>> extCommands;   // {id, label}
  std::string extConfigDefaults;

  // /ces/lua/1 connection state. The accept gate (default closed) is
  // flipped by the child via TAG_LISTEN_ON / TAG_LISTEN_OFF. The
  // routing table for active connections is owned by the lua handler
  // (compute_lua_handler.cpp), keyed by (pid, connId); the
  // supervisor calls into it via forward-declared dispatchers when
  // CONN_DATA_OUT / CONN_CLOSE frames arrive from the child.
  bool acceptsConnections = false;
  // Optional greeting (opening bytes) declared via ces.conn.set_listener{hello};
  // delivered atomically in each ATTACH reply. Empty = request-driven (HTTP-ish).
  std::vector<uint8_t> hello;
  uint64_t nextConnId = 1;
  // Waiters awaiting TAG_LISTEN_ON after an ATTACH_BY_NAME auto-wake.
  struct ListenWaiter {
    std::shared_ptr<boost::asio::steady_timer> timer;
    std::function<void(uint8_t)> done;
    bool fired = false;
  };
  std::vector<std::shared_ptr<ListenWaiter>> listenWaiters;

  // Per-instance rotating bucket caches, surfaced to Lua as
  // ces.bucket_new(ttl_secs, max_entries, max_entry_bytes).
  // Caches die with the instance — the bucket map clears when the
  // Instance is destroyed. BucketCache itself is thread-safe
  // (internal mutex), so reads/writes from the rpcTaskIO_ strand
  // are fine without extra locks.
  //
  // committedBytes is the worst-case footprint pre-declared at
  // bucket_new time: max_entries × max_entry_bytes. It's what the
  // supervisor bills against, so the program pays a predictable
  // capacity rent regardless of actual fill. Per-entry size is
  // capped at put time against max_entry_bytes (key + value sum).
  struct LuaBucket {
    std::shared_ptr<BucketCache<std::string, std::string>> cache;
    uint32_t maxEntries = 0;
    uint32_t maxEntryBytes = 0;     // klen + vlen cap per entry
    uint64_t committedBytes = 0;    // maxEntries × maxEntryBytes
    uint64_t heldBytes = 0;         // the most memory of the server that it can take
  };
  std::map<uint32_t, LuaBucket> buckets;
  uint32_t nextBucketId = 1;
};

// In-flight EXT_REQ correlation. The reply (EXT_REP) lands on rpcTaskIO_ in
// handleChildFrame; the caller (e.g. the webadmin worker thread) blocks on the
// shared state until it is filled or times out. corr_id is host-allocated for
// this direction, separate from the child-allocated api_call corr_ids.
struct ExtPending {
  uint16_t corr = 0;
  bool dead = false;           // timed out -> drop a late reply (rpcTaskIO_-only)
  std::mutex m;
  std::condition_variable cv;
  bool done = false;
  bool ok = false;
  ces::Bytes reply;            // EXT_REP payload after the status byte
};

struct LaunchSlot {
  ComputeHandler* H;
  explicit LaunchSlot(ComputeHandler* h) : H(h) { ++H->pendingLaunches_; }
  ~LaunchSlot() { if (H->pendingLaunches_ > 0) --H->pendingLaunches_; }
  LaunchSlot(const LaunchSlot&) = delete;
  LaunchSlot& operator=(const LaunchSlot&) = delete;
};

namespace {

// The credits that a purchase of this program leaves in its wallet. Only a
// service outside /s/ has such a reserve.
uint64_t purchaseReserve(const Instance& inst) {
  CesServer* sv = inst.owner ? inst.owner->server_ : nullptr;
  FileHandler* fh = sv ? sv->fileHandler() : nullptr;
  if (!fh || !inst.isService || isServerZone(inst.sourceName)) return 0;
  return fh->serviceComputeReserve();
}

inline bool instConnected(const Instance& inst) {
  return inst.peer != nullptr || (inst.worker != nullptr && !inst.worker->dead);
}

inline boost::asio::any_io_executor instExecutor(const Instance& inst) {
  if (inst.peer) return inst.peer->get_executor();
  return inst.owner->server_->_rpcTaskIOExecutor();
}

// Forward decls for WorkerProc helpers used by killByPid / enqueueOutbound.
void enqueueWorkerFrame(std::shared_ptr<WorkerProc> w,
                        std::shared_ptr<ces::Bytes> frame);
std::shared_ptr<ces::Bytes> makeWorkerFrame(uint64_t instId, uint8_t tag,
                                            uint16_t corrId,
                                            const uint8_t* body, size_t bodyLen);
void refreshPoolMemUsedBytes(ComputeHandler& H);
uint64_t feesSinceLastBill(const CesServer& server, const Instance& inst, uint64_t now,
                           uint32_t cpuBp);
bool accrueFees(const CesServer& server, Instance& inst, uint64_t now);
void applyChildProcessContainment(const ComputeHandler& H, pid_t ospid);

// USER launch slots spoken for = user instances + in-flight launches. The LAUNCH cap is
// checked against this. Operator extensions (internalLaunch) are exempt -- bounded by the
// compute port range, not this cap -- so a user filling the cap never blocks an extension.
inline std::size_t launchSlotsInUse(ComputeHandler& H) {
  std::size_t n = static_cast<std::size_t>(H.pendingLaunches_);
  for (const auto& kv : H.instances_) if (!kv.second->internalLaunch) ++n;
  return n;
}

// L2 compute program port allocator. Each running instance gets two UDP
// ports from the configured range [computePortBase, computePortBase +
// computePortCount - 1]: one for its child's outbound CES client and one
// for its inbound CesPlex host (/ces/luarpc/1). The
// server owns the whole lifecycle — no child picks its own port — so a
// firewalled L2 host can open exactly this range. Strand-only (rpcTaskIO_).
//
// Claim the lowest free port in the configured range. Returns false if
// the range is configured (base != 0) but fully spoken for. With base
// == 0 there is no range: returns true with out = 0, which the child
// reads as "no network" — its outbound remote_* verbs fail cleanly
// rather than binding an unreachable ephemeral port.
bool allocateComputePort(ComputeHandler& H, const CesConfig& cfg, uint16_t& out) {
  if (cfg.computePortBase == 0) { out = 0; return true; }
  uint32_t base = cfg.computePortBase;
  uint32_t end = base + cfg.computePortCount;   // exclusive
  for (uint32_t p = base; p < end && p <= 0xFFFF; ++p) {
    uint16_t port = static_cast<uint16_t>(p);
    if (H.usedComputePorts_.insert(port).second) { out = port; return true; }
  }
  return false;
}

void releaseComputePort(ComputeHandler& H, uint16_t port) {
  if (port != 0) H.usedComputePorts_.erase(port);
}

// RAII reservation for a claimed compute port — mirrors LaunchSlot.
// Holds the port across the async launch chain and returns it to the
// pool on destruction unless commit()ted. A failed launch drops the
// lease and frees the port; on success the port is committed to the
// Instance, and killByPid frees it when the instance dies.
struct PortLease {
  ComputeHandler* H;
  uint16_t port = 0;
  bool committed = false;
  PortLease(ComputeHandler* h, uint16_t p) : H(h), port(p) {}
  ~PortLease() { if (!committed) releaseComputePort(*H, port); }
  void commit() { committed = true; }
  PortLease(const PortLease&) = delete;
  PortLease& operator=(const PortLease&) = delete;
};

// ---------------------------------------------------------------------------
// Unix socket / process helpers
// ---------------------------------------------------------------------------

std::filesystem::path resolveWorkDir(const CesConfig& cfg) {
  if (!cfg.cesComputeWorkDir.empty()) return cfg.cesComputeWorkDir;
  return std::filesystem::path(cfg.dataDir.string()) / "cescompute";
}

std::filesystem::path instanceSocketPath(const CesConfig& cfg, uint64_t pid) {
  return resolveWorkDir(cfg) / (std::to_string(pid) + ".sock");
}

// Compute 8B prefix = first 8 bytes of sha256(name).
std::array<uint8_t, 8> progPrefixOf(const std::string& name) {
  minx::Hash h = ces::sha256(
    reinterpret_cast<const uint8_t*>(name.data()), name.size());
  std::array<uint8_t, 8> pf{};
  std::memcpy(pf.data(), h.data(), 8);
  return pf;
}

// Create + bind + listen on a Unix socket at `path`. Returns fd or
// -errno.
int createListenSocket(const std::string& path) {
  // Clean up any stale socket file; we own this path.
  std::error_code ec;
  std::filesystem::remove(path, ec);

  int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return -errno;
  sockaddr_un a{};
  a.sun_family = AF_UNIX;
  if (path.size() >= sizeof(a.sun_path)) { ::close(fd); return -ENAMETOOLONG; }
  std::memcpy(a.sun_path, path.data(), path.size());
  if (::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) < 0) {
    int e = errno; ::close(fd); return -e;
  }
  if (::listen(fd, 1) < 0) {
    int e = errno; ::close(fd); return -e;
  }
  return fd;
}

// fork+exec the configured child binary. argv[1] is the IPC socket
// path; argv[2] (optional) is the non-root user to drop to if the
// server is running as root. Returns pid > 0 on success, -errno
// on failure.
pid_t spawnChild(const std::string& binary,
                 const std::string& sockPath,
                 const std::string& dropUser,
                 uint64_t memMaxBytes,
                 uint32_t clientPoolSize) {
  // Build argv strings before fork — only async-signal-safe work may run
  // between fork and exec. dropUser is passed positionally ("" when no
  // drop is requested) so memMax lands at a fixed argv slot.
  std::string memMaxStr = std::to_string(memMaxBytes);
  std::string poolStr = std::to_string(clientPoolSize);
  pid_t pid = ::fork();
  if (pid < 0) return -errno;
  if (pid == 0) {
    // Child. Close stdin and every descriptor above stderr; leave
    // stdout/stderr for the runtime's panic messages (which should only
    // ever fire on host bugs).
    ::close(STDIN_FILENO);
    ::close_range(3, ~0U, 0);
    const char* arg0 = binary.c_str();
    const char* arg1 = sockPath.c_str();
    const char* arg2 = dropUser.c_str();   // "" = no privilege drop
    const char* arg3 = memMaxStr.c_str();  // RLIMIT_AS ceiling, bytes
    const char* arg4 = poolStr.c_str();    // #3 verb-client worker pool size
    ::execlp(arg0, arg0, arg1, arg2, arg3, arg4, nullptr);
    std::_Exit(127);
  }
  return pid;
}

// SIGKILL + reap a child. `statusOut` gets its wait status, or 0. A child that
// crashed before keeps the status of its crash.
void endProcess(ComputeHandler& H, pid_t pid, int* statusOut = nullptr) {
  if (statusOut) *statusOut = 0;
  if (pid <= 0) return;
  ::kill(pid, SIGKILL);
  // The child is dead or dying, so this wait is short.
  for (auto left = H.reapWait_; left.count() > 0; left -= std::chrono::milliseconds(1)) {
    int status = 0;
    pid_t r = ::waitpid(pid, &status, WNOHANG);
    if (r == pid && statusOut) *statusOut = status;
    if (r == pid || r < 0) return;
    ::usleep(1000);
  }
  // It ends late, for example while cpu.max holds its group back.
  H.unreaped_.push_back(pid);
}

void collectLateChildren(ComputeHandler& H) {
  std::erase_if(H.unreaped_, [](pid_t pid) {
    return ::waitpid(pid, nullptr, WNOHANG) != 0;   // ended, or not a child any more
  });
}

// ---------------------------------------------------------------------------
// CPU + RSS sampling from /proc
// ---------------------------------------------------------------------------
//
// /proc/<pid>/stat — many space-separated fields; field 2 is the comm
//   in parens and may itself contain spaces/parens. Safe parse: split
//   AFTER the last ')'. utime (field 14) and stime (field 15) become
//   the 12th + 13th tokens of that tail.
// /proc/<pid>/statm — 7 space-separated page counts; field 2 is
//   "resident" (the RSS in pages).

struct ProcSample {
  uint64_t ticks = 0;   // utime + stime, in clock ticks
  uint64_t rssBytes = 0;
};

bool readRssBytes(pid_t pid, uint64_t& out) {
  std::ifstream f("/proc/" + std::to_string(pid) + "/statm");
  uint64_t sizePages = 0, residentPages = 0;
  if (!(f >> sizePages >> residentPages)) return false;
  long ps = ::sysconf(_SC_PAGESIZE);
  if (ps <= 0) ps = 4096;
  out = residentPages * static_cast<uint64_t>(ps);
  return true;
}

bool readProcSample(pid_t pid, ProcSample& out) {
  {
    std::string path = "/proc/" + std::to_string(pid) + "/stat";
    std::ifstream f(path);
    if (!f) return false;
    std::string line;
    if (!std::getline(f, line)) return false;
    auto rp = line.rfind(')');
    if (rp == std::string::npos || rp + 2 >= line.size()) return false;
    std::istringstream ss(line.substr(rp + 2));
    std::vector<std::string> toks;
    std::string t;
    while (ss >> t) toks.push_back(t);
    // Indices 11 + 12 correspond to utime (14th field) + stime (15th field).
    if (toks.size() < 13) return false;
    uint64_t utime = 0, stime = 0;
    try {
      utime = std::stoull(toks[11]);
      stime = std::stoull(toks[12]);
    } catch (...) {
      return false;
    }
    out.ticks = utime + stime;
  }
  return readRssBytes(pid, out.rssBytes);
}

// Monotonic microseconds, for the time that the supervisor bills. A step of the
// wall clock must not change what a program pays.
uint64_t monoMicros() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

// The start of the time whose memory is not in rssByteUs yet.
uint64_t rssFrom(const Instance& inst) {
  return std::max(inst.rssAtUs, inst.lastTickUs);
}

// The instance has `bytes` of memory at `now`. The time since the last look pays for them.
void noteRss(Instance& inst, uint64_t bytes, uint64_t now) {
  const uint64_t from = rssFrom(inst);
  if (now > from) inst.rssByteUs += static_cast<__uint128_t>(bytes) * (now - from);
  inst.rssBytes = bytes;
  inst.rssAtUs = now;
}

// Sample the instance's process and refresh cpuBasisPoints + rssBytes.
// Stale state is kept on failure (process may have gone; the zombie
// reap path is responsible for teardown). CPU basis points are the
// mean over the interval since last sample — so a busy-loop Lua will
// pin at ~10000 (= 100% of one core).
void sampleInstanceProc(Instance& inst, uint64_t nowUs) {
  if (inst.ospid <= 0) return;
  ProcSample s;
  if (!readProcSample(inst.ospid, s)) return;
  uint64_t deltaUs = (nowUs > inst.lastSampleUs)
    ? (nowUs - inst.lastSampleUs) : 0;
  uint64_t deltaTicks = (s.ticks >= inst.lastCpuTicks)
    ? (s.ticks - inst.lastCpuTicks) : 0;
  long tps = ::sysconf(_SC_CLK_TCK);
  if (tps <= 0) tps = 100;
  uint32_t bp = 0;
  if (deltaUs > 0) {
    // bp = deltaTicks * 10000 * 1e6 / (tps * deltaUs)
    // 128-bit to avoid overflow on longer intervals.
    __uint128_t num =
      static_cast<__uint128_t>(deltaTicks) * 10000ull * 1'000'000ull;
    __uint128_t den =
      static_cast<__uint128_t>(tps) * deltaUs;
    __uint128_t q = (den > 0) ? (num / den) : 0;
    uint64_t bp64 = (q > 10000) ? 10000 : static_cast<uint64_t>(q);
    bp = static_cast<uint32_t>(bp64);
  }
  inst.cpuBasisPoints = bp;
  if (s.rssBytes > 0) noteRss(inst, s.rssBytes, nowUs);   // a child that ended has no pages
  inst.lastCpuTicks = s.ticks;
  inst.lastSampleUs = nowUs;
}

// Tear down per-instance resources (sockets, socket file). Does not
// manipulate instances_ / byPrefix_ / byName_ — caller handles the
// registry.
void teardownInstance(Instance& inst) {
  if (inst.peer) {
    boost::system::error_code ec;
    inst.peer->close(ec);
    inst.peer.reset();
  }
  if (!inst.socketPath.empty()) {
    std::error_code ec;
    std::filesystem::remove(inst.socketPath, ec);
  }
}

// Public instance catalog (/s/instances.html): a pre-computed page listing
// every live /s/-sourced instance with its pid, source, start time, and
// endpoints. The /s/ pid set changes only at launch commit, kill/death, and
// boot, so the catalog is regenerated at those boundaries and served as a
// plain /s/ file -- readers (cwb's portless luarpc://) get static content,
// never a per-hit query fan-out. Other sources stay unlisted by design;
// INSTANCES answers exact-source queries. Runs on the rpcTaskIO strand (every
// call site already does).
void regenerateInstanceCatalog(ComputeHandler& H) {
  CesServer* server = H.server_;
  if (!server) return;
  FileHandler* fh = server->fileHandler();
  if (!fh) return;
  std::string host = server->_config().serverName;  // "host[:port]" or ""
  // An IPv6 host is in brackets, and its colons do not start the port.
  const size_t bracket = host.rfind(']');
  if (auto c = host.find(':', bracket == std::string::npos ? 0 : bracket);
      c != std::string::npos)
    host.resize(c);
  const uint16_t plexPort = server->_config().rpcPort;

  auto esc = [](const std::string& s) {
    std::string o;
    o.reserve(s.size());
    for (char c : s) {
      if (c == '&') o += "&amp;";
      else if (c == '<') o += "&lt;";
      else if (c == '>') o += "&gt;";
      else if (c == '"') o += "&quot;";
      else o += c;
    }
    return o;
  };

  std::vector<uint64_t> pids;
  for (auto& [pid, inst] : H.instances_)
    if (inst->sourceName.rfind("/s/", 0) == 0) pids.push_back(pid);
  std::sort(pids.begin(), pids.end());

  std::string html =
    "<!doctype html><html lang=en><meta charset=utf-8>"
    "<meta name=viewport content=\"width=device-width,initial-scale=1\">"
    "<title>/s/ \xe2\x80\x94 public instances</title>"
    "<style>body{font:16px/1.6 system-ui,sans-serif;max-width:48rem;"
    "margin:2.5rem auto;padding:0 1rem;color:#1c1c1e}h1{font-size:1.4rem}"
    "table{width:100%;border-collapse:collapse}"
    "th{text-align:left;color:#888;font-weight:600;border-bottom:2px solid #ddd;"
    "padding:.3em .6em .3em 0}td{padding:.3em .6em .3em 0;"
    "border-bottom:1px solid #eee}.mono{font-family:monospace}"
    "a{color:#0a7d33;text-decoration:none}a:hover{text-decoration:underline}"
    "p{color:#666}footer{margin-top:1.5rem;color:#999;font-size:.85rem}</style>"
    "<h1>/s/ \xe2\x80\x94 public instances</h1>";
  if (pids.empty()) {
    html += "<p>No public instances running.</p>";
  } else {
    html += "<table><tr><th>pid</th><th>source</th><th>started</th>"
            "<th>open</th></tr>";
    for (uint64_t pid : pids) {
      auto& inst = H.instances_[pid];
      char when[40] = "";
      std::time_t t = static_cast<std::time_t>(inst->startedAtUs / 1000000ULL);
      std::tm tmv{};
      gmtime_r(&t, &tmv);
      std::strftime(when, sizeof when, "%Y-%m-%d %H:%M UTC", &tmv);
      html += "<tr><td class=mono>" + std::to_string(pid) + "</td><td><a href=\"" +
              esc(inst->sourceName) + "\">" + esc(inst->sourceName) +
              "</a></td><td>" + when + "</td><td>";
      if (!host.empty()) {
        html += "<a href=\"lua://" + std::to_string(pid) + "@" + esc(host) + ":" +
                std::to_string(plexPort) + "/\">relay</a>";
        if (inst->rpcPort)
          html += " <a href=\"luarpc://" + esc(host) + ":" +
                  std::to_string(inst->rpcPort) + "/\">direct</a>";
      } else {
        html += "relay via /ces/lua/1";
        if (inst->rpcPort)
          html += ", rpc port " + std::to_string(inst->rpcPort);
      }
      html += "</td></tr>";
    }
    html += "</table>";
  }
  html += "<footer>auto-generated catalog of running /s/ instances (" +
          std::to_string(pids.size()) +
          "); regenerated on instance start/stop</footer></html>\n";
  fh->writeServerFile("/s/instances.html", html);

  // Machine-readable sidecar: one "pid<TAB>source<TAB>rpc_port" line per live
  // /s/ instance, regenerated in lockstep with the HTML. A directory service
  // reads this to resolve a source to its live instance without parsing HTML
  // or querying the network.
  std::string idx;
  for (uint64_t pid : pids) {
    auto& inst = H.instances_[pid];
    idx += std::to_string(pid) + "\t" + inst->sourceName + "\t" +
           std::to_string(inst->rpcPort) + "\n";
  }
  fh->writeServerFile("/s/instances.idx", idx);
}

// The signal that ended a child, or 0. The crash handlers of ceslib print a trace and
// exit with the number of the signal. cesluajitd itself exits with 0, 1 or 2.
int crashSignal(int status) {
  if (WIFSIGNALED(status)) return WTERMSIG(status);
  const int code = WEXITSTATUS(status);
  return code == SIGABRT || code == SIGSEGV ? code : 0;
}

void noteInstanceCrash(ComputeHandler& H, const Instance& inst, int signal) {
  ++H.crashedInstances_;
  LOGWARNING << "compute instance crashed" << VAR(inst.pid)
             << " signal=" << signal << SVAR(inst.sourceName);
}

// Kill an instance by pid, remove from registries, clean up resources.
// No fee refund on kill: the upfront slot-fee paid for a commitment the
// host already honored by running.
// Add the fees of a program up to now to its pending debit.
void accrueUntilNow(ComputeHandler& H, Instance& inst) {
  if (isServerZone(inst.sourceName)) return;
  const uint64_t now = monoMicros();
  if (!inst.worker) sampleInstanceProc(inst, now);
  accrueFees(*H.server_, inst, now);
}

// Answer the calls and the starts that wait until the Activation of `path` ends.
void refuseWaitingStarts(ComputeHandler& H, const std::string& path) {
  auto waiting = H.pendingWakes_.extract(path);
  if (waiting.empty()) return;
  for (const auto& cb : waiting.mapped())
    if (cb) cb(CES_ERROR_COMPUTE_SERVICE_OFFLINE, 0);
}

void killByPid(ComputeHandler& H, uint64_t pid) {
  auto it = H.instances_.find(pid);
  if (it == H.instances_.end()) return;
  auto inst = it->second;
  // Record why this instance is going away (its last log line), so a failed enable
  // can tell the operator what the extension actually said before it died.
  H.lastExtDeath_[inst->sourceName] = { getMicrosSinceEpoch(), inst->lastLog };
  // Fail any pending ATTACH_BY_NAME listener waiters before erasing.
  if (!inst->listenWaiters.empty()) {
    auto waiters = std::move(inst->listenWaiters);
    inst->listenWaiters.clear();
    for (auto& w : waiters) {
      if (w->fired) continue;
      w->fired = true;
      if (w->timer) w->timer->cancel();
      if (w->done) w->done(CES_ERROR_COMPUTE_INSTANCE_NOT_FOUND);
    }
  }
  if (inst->hibernateTimer) {
    inst->hibernateTimer->cancel();
    inst->hibernateTimer.reset();
  }
  // Bill the time since the last tick, or a program that ends before each tick
  // runs for nothing.
  if (!H.stopped_.load()) accrueUntilNow(H, *inst);
  // Flush any coalesced pending debit before teardown (unless handler stopping).
  if (!H.stopped_.load() && inst->pendingDebit > 0) {
    uint64_t pd = inst->pendingDebit;
    inst->pendingDebit = 0;
    // After a removal a new file can stand at the path. It does not pay the bill
    // of a program that ran from the old one.
    std::array<uint8_t, 32> key{};
    if (!isServerZone(inst->sourceName) &&
        fhReadProgramPubkey(H.server_, inst->sourceName, key) &&
        key == inst->programPubkey)
      fhDebitBalance(H.server_, inst->sourceName, pd, nullptr,
                     /*collectPartial=*/true);
  }
  // It ended, so the next start of the server leaves it off. A service that lost its
  // worker did not end by itself, and comes back then.
  if (!H.stopped_.load() && inst->isService && !inst->hibernating &&
      inst->wakePolicy == static_cast<uint8_t>(ServiceWakePolicy::Manual) &&
      !(inst->worker && inst->worker->dead))
    if (FileHandler* fh = fileHOf(H.server_)) fh->setServiceStarted(inst->sourceName, false);
  // Tear down any /ces/lua/1 connections routed to this instance
  // before we drop the registry entry, so the lua handler can
  // still find it (and so the bytes-and-onClosed cascade fires
  // while the supervisor is still in a coherent state).
  if (CesServer* sv = H.server_; sv && sv->luaHandler())
    sv->luaHandler()->onInstanceDying(pid, inst->endedByItself);
  if (inst->worker) {
    auto w = inst->worker;
    w->isolates.erase(pid);
    // Settle any pending spawn callback if killed before SPAWN_ACK arrived.
    if (auto psit = w->pendingSpawns.find(pid); psit != w->pendingSpawns.end()) {
      auto ps = psit->second;
      w->pendingSpawns.erase(psit);
      if (!ps->settled) {
        ps->settled = true;
        if (ps->timer) ps->timer->cancel();
        if (ps->done) ps->done(0, /*hostFailure=*/false);
      }
    }
    if (!inst->workerAlreadyExited && !w->dead && w->connected) {
      ces::Bytes kb;
      ces::Buffer::put<uint64_t>(kb, pid);
      kb.push_back(0);  // immediate kill
      enqueueWorkerFrame(w, makeWorkerFrame(0, kWorkerTagKill, 0, kb.data(), kb.size()));
    }
    inst->worker.reset();
  } else {
    // A child that crashed closes its socket, so its end comes here first and
    // not to the tick. SIGKILL is the signal of this server.
    int status = 0;
    endProcess(H, inst->ospid, &status);
    if (const int sig = crashSignal(status); sig != 0 && sig != SIGKILL)
      noteInstanceCrash(H, *inst, sig);
    teardownInstance(*inst);
  }
  releaseComputePort(H, inst->clientPort);
  releaseComputePort(H, inst->rpcPort);
  // Drop this instance's gossip sink registration (refcounted).
  if (CesServer* sv = H.server_)
    sv->unregisterSinkTarget(inst->programPubkey);
  H.instances_.erase(it);
  // Its paid calls get no answer. A handler that stops does not settle: the
  // threads that settle are gone.
  if (!H.stopped_.load()) H.l2InstanceEnded(*inst);
  if (auto pit = H.byPrefix_.find(inst->progPrefix); pit != H.byPrefix_.end()) {
    pit->second.erase(pid);
    if (pit->second.empty()) H.byPrefix_.erase(pit);
  }
  if (auto nit = H.byName_.find(inst->sourceName); nit != H.byName_.end()) {
    nit->second.erase(pid);
    if (nit->second.empty()) H.byName_.erase(nit);
  }
  // Drop any peer-mesh service tags this instance registered.
  for (auto sit = H.serviceTags_.begin(); sit != H.serviceTags_.end();) {
    if (sit->second == pid) sit = H.serviceTags_.erase(sit);
    else ++sit;
  }
  LOGDEBUG << "instance terminated"
           << VAR(pid) << SVAR(inst->sourceName);
  // Not during handler teardown: the reconcile inside the regen sync-hops to
  // logicStrand_, whose io threads are already joined by the time
  // ComputeHandler::stop() kills instances -- the hop would wait forever
  // (shutdown deadlock). A dying server serves no catalog; boot rebuilds it.
  if (!H.stopped_.load() && inst->sourceName.rfind("/s/", 0) == 0)
    regenerateInstanceCatalog(H);

  const auto ended = std::move(inst->onEnd);
  if (!H.stopped_.load())
    for (const auto& then : ended) then();

  // A call or a start that came while this Activation ended waits in pendingWakes_.
  // It starts the service again, or gets an error when the Activation was killed.
  if (inst->hibernating && !H.stopped_.load() && !H.byName_.count(inst->sourceName)) {
    if (!inst->hibernateAllowRewake) {
      refuseWaitingStarts(H, inst->sourceName);
    } else if (auto wit = H.pendingWakes_.find(inst->sourceName);
               wit != H.pendingWakes_.end()) {
      auto cbs = std::move(wit->second);
      H.pendingWakes_.erase(wit);
      H.ensureServiceRunning(
          inst->sourceName, /*autoWake=*/false,
          [cbs = std::move(cbs)](uint8_t rc, uint64_t newPid) {
            for (const auto& cb : cbs) {
              if (cb) cb(rc, newPid);
            }
          });
    }
  }
}

// ---------------------------------------------------------------------------
// IPC framing helpers (host ↔ cesluajitd)
// ---------------------------------------------------------------------------
//
// Frame layout (both directions):
//   [u32 BE length][u8 tag][u16 BE corr_id][body]
//
// `length` covers tag + corr_id + body. Frames that arrive with a
// malformed length or that miss the pipe cause the instance to be
// killed — we treat IPC errors as terminal.

// Forward decls for the async reader + dispatcher.
void startIpcReader(std::shared_ptr<Instance> inst);
void handleChildFrame(std::shared_ptr<Instance> inst);
void handleChildApiCall(std::shared_ptr<Instance> inst,
                        uint16_t corr_id,
                        const uint8_t* body, size_t bodyLen);

// Build a framed outbound message. Caller fills tag, corr_id, body
// bytes; this returns the full wire packet with the length prefix.
std::shared_ptr<ces::Bytes> makeFrame(
    uint8_t tag, uint16_t corr_id,
    const uint8_t* body, size_t body_len) {
  uint32_t len = static_cast<uint32_t>(
      sizeof(uint8_t) + sizeof(uint16_t) + body_len);   // tag + corr + body
  ces::Buffer buf(sizeof(uint32_t) + len);              // length prefix + frame
  buf.put<uint32_t>(len)
     .put<uint8_t>(tag)
     .put<uint16_t>(corr_id);
  if (body_len > 0) {
    buf.putBytes(std::span<const uint8_t>(body, body_len));
  }
  return std::make_shared<ces::Bytes>(std::move(buf).take());
}

// Forward decl: after a write completes, this tries to kick the
// next one if the outbox has more.
void kickOutboundIfIdle(std::shared_ptr<Instance> inst);

// Enqueue a pre-framed packet for async_write. If the outbox was
// idle, kicks off the next write. Worker-hosted isolates transparently
// multiplex their inner frame onto the shard's Unix socket.
void enqueueOutbound(std::shared_ptr<Instance> inst,
                     std::shared_ptr<ces::Bytes> frame) {
  if (!frame || frame->size() < 7) return;
  uint32_t innerLen = static_cast<uint32_t>(frame->size() - 4);
  if (innerLen > kIpcMaxFrameLen) {
    LOGWARNING << "outbound ipc frame exceeds limit; dropping"
               << VAR(inst->pid) << VAR(innerLen);
    if ((*frame)[4] == kIpcTagApiReply) {
      uint16_t corrId = ces::Buffer::peek<uint16_t>(frame->data() + 5);
      uint8_t errStatus = kApiStatusTooBig;
      frame = makeFrame(kIpcTagApiReply, corrId, &errStatus, 1);
      innerLen = static_cast<uint32_t>(frame->size() - 4);
    } else {
      return;
    }
  }
  if (inst->worker) {
    if (inst->worker->dead || !inst->worker->connected) return;
    uint32_t outerLen = innerLen + 8;
    auto wf = std::make_shared<ces::Bytes>();
    wf->reserve(4 + outerLen);
    ces::Buffer::put<uint32_t>(*wf, outerLen);
    ces::Buffer::put<uint64_t>(*wf, inst->pid);
    wf->insert(wf->end(), frame->begin() + 4, frame->end());
    enqueueWorkerFrame(inst->worker, std::move(wf));
    return;
  }
  if (!inst->peer || inst->writeEnded) return;
  inst->outboxBytes += frame->size();
  inst->outbox.push_back(std::move(frame));
  kickOutboundIfIdle(inst);
}

void kickOutboundIfIdle(std::shared_ptr<Instance> inst) {
  if (!inst->peer) return;
  if (inst->writing) return;
  if (inst->outbox.empty()) return;
  inst->writing = true;
  auto head = inst->outbox.front();
  // Hold the socket for the whole write. A large frame goes out in steps, and
  // teardownInstance() can drop inst->peer between two of them.
  auto sock = inst->peer;
  boost::asio::async_write(
    *sock, boost::asio::buffer(*head),
    [inst, sock, head](const boost::system::error_code& ec, std::size_t) {
      inst->writing = false;
      if (!inst->outbox.empty()) {
        inst->outboxBytes -= inst->outbox.front()->size();
        inst->outbox.pop_front();
      }
      if (ec) {
        LOGDEBUG << "ipc write failed"
                 << VAR(inst->pid) << SVAR(ec.message());
        // The child ended. Its last frames can still be in the socket, so the
        // reader ends the instance after them.
        const bool childEnded = ec == boost::asio::error::broken_pipe ||
                                ec == boost::asio::error::connection_reset;
        if (!childEnded) {
          killByPid(*inst->owner, inst->pid);
          return;
        }
        inst->writeEnded = true;
        inst->outbox.clear();
        inst->outboxBytes = 0;
      }
      if (inst->readPaused && inst->outboxBytes <= kMaxOutboxBytes) {
        inst->readPaused = false;
        startIpcReader(inst);
      }
      kickOutboundIfIdle(inst);
    });
}

// The bytes that wait for the process of this instance. The isolates of a worker share
// one queue.
size_t waitingBytes(const Instance& inst) {
  return inst.worker ? inst.worker->outboxBytes : inst.outboxBytes;
}

// True when the child is so far behind that a best-effort frame is dropped.
// The isolates of a worker share one queue.
bool deliverBacklogFull(const Instance& inst) {
  if (inst.worker) return inst.worker->outbox.size() >= kMaxDeliverBacklog * 8;
  return inst.peer && inst.outbox.size() >= kMaxDeliverBacklog;
}

// Send a TAG_DELIVER frame to the child.
// Body = [8B sender_pfx][payload bytes].
void sendDeliverFrame(std::shared_ptr<Instance> inst,
                      const std::array<uint8_t, 8>& senderPfx,
                      const uint8_t* payload, size_t payloadLen) {
  // Best-effort lane: if the child is already deep behind on its outbound
  // queue, drop this message rather than grow the server's memory without
  // bound. A program that wants every message must keep draining.
  if (deliverBacklogFull(*inst)) {
    LOGDEBUG << "deliver dropped (outbox full)" << VAR(inst->pid);
    return;
  }
  ces::Bytes body;
  body.reserve(sizeof(senderPfx) + payloadLen);
  body.insert(body.end(), senderPfx.begin(), senderPfx.end());
  if (payloadLen > 0)
    body.insert(body.end(), payload, payload + payloadLen);
  enqueueOutbound(inst, makeFrame(kIpcTagDeliver, 0,
                                  body.data(), body.size()));
}

// Send a TAG_API_REPLY frame to the child. Reply body is a 1-byte
// status code optionally followed by a method-specific payload.
// The payer of a direct dial has no credit: the process of the program ends its dials.
void sendNetUnpaid(const std::shared_ptr<Instance>& inst, const HashPrefix& payer) {
  enqueueOutbound(inst, makeFrame(kIpcTagNetUnpaid, 0, payer.data(), payer.size()));
}

void sendApiReply(std::shared_ptr<Instance> inst,
                  uint16_t corr_id, uint8_t status) {
  uint8_t body = status;
  enqueueOutbound(inst, makeFrame(kIpcTagApiReply, corr_id, &body, 1));
}

void sendApiReplyWithBody(std::shared_ptr<Instance> inst,
                          uint16_t corr_id, uint8_t status,
                          const ces::Bytes& tail) {
  ces::Bytes body;
  body.reserve(sizeof(uint8_t) + tail.size());
  body.push_back(status);
  body.insert(body.end(), tail.begin(), tail.end());
  enqueueOutbound(inst,
    makeFrame(kIpcTagApiReply, corr_id, body.data(), body.size()));
}

// ---- Extension funding worker. ces.request_funds reserves from the server's
// global rate bucket (server->extFundingGrant) on the rpc strand, then a bounded
// set of detached threads run the actual server-signed remote open-transfer
// off-strand (CesClient is blocking) and reply to the child async. On failure the
// reservation is refunded, so the granted amount the child sees is the CONFIRMED one.
// The in-flight count is the per-server handler's fundingInFlight_ member.
constexpr int    kFundingMaxInFlight = 4;

void fundingWorker(std::shared_ptr<Instance> inst, uint16_t corr,
                   minx::Hash dest, uint64_t amount, std::string destServer,
                   CesServer* server, ces::KeyPair serverKey) {
  struct Guard {
    ComputeHandler* H;
    ~Guard() { H->fundingInFlight_.fetch_sub(1); }
  } guard{inst->owner};
  bool ok = false;
  try {
    auto ep = ces::Resolver::resolveUdp(destServer);
    // A client for one round-trip, with loopback trusted.
    minx::MinxConfig ccfg = ces::CesClient::clientConfig("fundcl");
    ccfg.trustLoopback = true;
    ces::CesClient client(ep, /*useDataset=*/false, ccfg);
    client.setKey(serverKey);
    // The payment is good at the server whose key we are shown. A stranger who shows
    // the key of a peer would pass it on, and use up our account there.
    if (client.start(0) && client.connect() &&
        !server->_isPeerElsewhere(client.getServerKey(), ep)) {
      int64_t newBal = 0;
      // Open-transfer, not a safe transfer: the program's account almost never
      // exists at the remote on the first grant, and a safe transfer rejects a
      // missing destination (CES_ERROR_TARGET_NOT_FOUND). Open mode creates it.
      // Still a direct signed op (origin = server's reserve there, dest =
      // program), NOT a cross-transfer/settlement.
      ok = (client.openTransfer(dest, amount, newBal) == CES_OK);
      client.disconnect();
    }
    client.stop();
  } catch (...) {
    ok = false;
  }
  if (!ok) server->extFundingRefund(amount);            // failed -> give the rate back
  uint64_t granted = ok ? amount : 0;
  if (ok)
    LOGINFO  << "ext funding: server sent " << amount
             << " to a program account at " << destServer;
  else
    LOGDEBUG << "ext funding: transfer to " << destServer
             << " failed; refunded " << amount;
  try {
    // Not instExecutor(): the rpc thread can drop inst->peer at this moment.
    boost::asio::post(server->_rpcTaskIOExecutor(), [inst, corr, granted]() {
      ces::Bytes tail;
      ces::Buffer::put<uint64_t>(tail, granted);
      sendApiReplyWithBody(inst, corr, kApiStatusOk, tail);
    });
  } catch (...) {
  }
}

// Send the bootstrap frame at LAUNCH time. Body layout:
//   [8B prog_prefix][32B owner_pubkey][32B program_pubkey]
//   [32B program_privkey][2B client_port BE][2B rpc_port BE]
//   [1B privileged][32B server_secret][8B start_time_us BE][u32 BE src_len][src bytes]
// - server_secret: the server's own ed25519 private half, sent ONLY to a /s/
//   (operator-write-only) instance on an ed25519 server; 32 zero bytes otherwise.
//   Consumed in-process by ces.hyle.net.start to run as a hyle validator under
//   the server identity; the raw key is never surfaced to the Lua sandbox.
// - privileged: 1 for an operator /s/ program (server-deployed, runs under the
//   server identity), 0 otherwise. Gates operator-only API like ces.log so an
//   untrusted user program can't reach it.
// - prog_prefix: first 8B of sha256(source path); used as the
//   "prog_pfx" field on outbound CES_APP_COMPUTE_MSG packets so the
//   remote CES client can demux by program.
// - owner_pubkey: full 32B pubkey of the source file's owner.
//   Programs surface it via ces.owner_pubkey().
// - program_pubkey: full 32B pubkey of the file's dedicated program
//   account — the pool ces.transfer spends from. Programs surface it
//   via ces.program_pubkey() and advertise it as their receive address
//   (e.g. a game's "house"), so deposits and payouts share one pool.
// - program_privkey: the program account's ed25519 private half, so the
//   program can sign its own remote ops.
// - start_time_us: this instance's birth wall-clock micros (same
//   value as inst->startedAtUs). Programs use it as a freshness
//   anchor for replay protection — a payment whose lastXferTime is
//   ≤ this couldn't have been intended for this program-instance.
// - client_port: the UDP port the server reserved for this instance's
//   outbound CES client (0 = no range → the instance has no network).
//   The child binds its client to this port so it sends from a known,
//   firewall-configurable source port.
// - rpc_port: the UDP port the server reserved for this instance's inbound
//   CesPlex host (/ces/luarpc/1). 0 = none → the instance hosts nothing.
//   Independent of client_port: an instance may get one, both, or neither.
ces::Bytes buildBootstrapBody(const Instance& inst,
                              const uint8_t* src, size_t srcLen) {
  ces::Bytes body;
  body.reserve(sizeof(inst.progPrefix) + sizeof(inst.ownerPk)
               + sizeof(inst.programPubkey) + sizeof(inst.programPrivkey)
               + sizeof(uint16_t) + sizeof(uint16_t) + 1 + 32 + sizeof(uint64_t)
               + sizeof(uint32_t) + srcLen
               + sizeof(uint16_t) + inst.sourceName.size()
               + sizeof(uint16_t) + inst.codePath.size()
               + sizeof(inst.codeSha256) + 1);
  body.insert(body.end(),
              inst.progPrefix.begin(), inst.progPrefix.end());
  body.insert(body.end(),
              inst.ownerPk.begin(), inst.ownerPk.end());
  body.insert(body.end(),
              inst.programPubkey.begin(), inst.programPubkey.end());
  body.insert(body.end(),
              inst.programPrivkey.begin(), inst.programPrivkey.end());
  ces::Buffer::put<uint16_t>(body, inst.clientPort);
  ces::Buffer::put<uint16_t>(body, inst.rpcPort);
  body.push_back(inst.privileged ? 1 : 0);
  {
    std::array<uint8_t, 32> ssec{};
    if (inst.privileged && inst.owner->server_ &&
        inst.owner->server_->_serverKeyPair().getAlgorithm() == ces::KeyAlgo::ED25519) {
      const minx::Hash& sk = inst.owner->server_->_serverKeyPair().getPrivateKey();
      std::memcpy(ssec.data(), sk.data(), 32);
    }
    body.insert(body.end(), ssec.begin(), ssec.end());
  }
  ces::Buffer::put<uint64_t>(body, inst.startedAtUs);
  ces::Buffer::put<uint32_t>(body, static_cast<uint32_t>(srcLen));
  if (srcLen > 0)
    body.insert(body.end(), src, src + srcLen);
  const std::string& effectiveCode =
      inst.codePath.empty() ? inst.sourceName : inst.codePath;
  ces::Buffer::put<uint16_t>(body, static_cast<uint16_t>(inst.sourceName.size()));
  body.insert(body.end(), inst.sourceName.begin(), inst.sourceName.end());
  ces::Buffer::put<uint16_t>(body, static_cast<uint16_t>(effectiveCode.size()));
  body.insert(body.end(), effectiveCode.begin(), effectiveCode.end());
  body.insert(body.end(), inst.codeSha256.begin(), inst.codeSha256.end());
  body.push_back(inst.isService ? 1 : 0);
  if (inst.owner->hurryPrograms_ > 1)
    ces::Buffer::put<uint16_t>(body, inst.owner->hurryPrograms_);
  return body;
}

void sendBootstrapFrame(std::shared_ptr<Instance> inst,
                        const uint8_t* src, size_t srcLen) {
  ces::Bytes body = buildBootstrapBody(*inst, src, srcLen);
  enqueueOutbound(inst, makeFrame(kIpcTagBootstrap, 0,
                                  body.data(), body.size()));
}

// Handle one frame of a child or of a worker. A throw, for example of a ledger
// write, loses this frame only. Else nobody reads the socket any more.
template <class F>
void containFrame(uint64_t id, F&& handle) {
  try {
    handle();
  } catch (const std::exception& e) {
    LOGERROR << "ipc frame lost" << VAR(id) << SVAR(e.what());
  } catch (...) {
    LOGERROR << "ipc frame lost" << VAR(id);
  }
}

// Async-read one frame from the child. On success, dispatches and
// re-arms itself for the next frame.
void startIpcReader(std::shared_ptr<Instance> inst) {
  // Hold the socket shared_ptr for the whole read: teardownInstance() may close()
  // and reset() inst->peer while a read is pending (rampant when instances churn
  // under rapid enable/disable). Capturing `sock` keeps the UnixSocket alive so a
  // concurrent teardown becomes a clean operation_aborted here, not a use-after-free.
  auto sock = inst->peer;
  if (!sock) return;
  boost::asio::async_read(
    *sock, boost::asio::buffer(inst->rxLenBuf),
    [inst, sock](const boost::system::error_code& ec, std::size_t) {
      if (ec) {
        // Child closed its end (or the socket was torn down). Reap and clean up.
        inst->hibernateAllowRewake = true;   // as in workerIsolateEnded
        killByPid(*inst->owner, inst->pid);
        return;
      }
      uint32_t len = ces::Buffer::peek<uint32_t>(inst->rxLenBuf.data());
      if (len < 3 || len > kIpcMaxFrameLen) {
        LOGDEBUG << "ipc bad frame len"
                 << VAR(inst->pid) << VAR(len);
        killByPid(*inst->owner, inst->pid);
        return;
      }
      inst->rxBodyBuf.assign(len, 0);
      boost::asio::async_read(
        *sock, boost::asio::buffer(inst->rxBodyBuf),
        [inst, sock](const boost::system::error_code& ec2, std::size_t) {
          if (ec2) {
            killByPid(*inst->owner, inst->pid);
            return;
          }
          containFrame(inst->pid, [&] { handleChildFrame(inst); });
          // Re-arm only if the instance is still live AND still owns this socket
          // (teardown nulls inst->peer). startIpcReader re-checks inst->peer too.
          // With a full outbox, the write that makes room arms the read.
          if (inst->owner->instances_.count(inst->pid) && inst->peer == sock) {
            if (inst->outboxBytes > kMaxOutboxBytes) inst->readPaused = true;
            else startIpcReader(inst);
          }
        });
    });
}

// (Cross-handler dispatchers for the lua handler are forward-declared
// at the top of this file, near the IPC tag constants, so they're
// visible to both handleChildFrame and killByPid.)

// Emit a privileged (/s/) program's ces.log line under the "compute" module --
// the deployed program talking, hosted by builtin:compute. Tagged with the
// readable source path and the CES pid (the instance id: the computing-layer
// process id, server-assigned -- NOT the internal ospid). The
// program chooses the level (0=trace 1=debug 2=info 3=warn 4=error; unknown ->
// info); the operator chooses what's visible via blog's "compute" level.
void emitProgramLog(uint64_t pid, const std::string& source,
                    uint8_t level, const char* msg, size_t len) {
  std::string body(msg, len);
  switch (level) {
    case 0: LOGTRACE   << source << " pid " << pid << ": " << body; break;
    case 1: LOGDEBUG   << source << " pid " << pid << ": " << body; break;
    case 3: LOGWARNING << source << " pid " << pid << ": " << body; break;
    case 4: LOGERROR   << source << " pid " << pid << ": " << body; break;
    default: LOGINFO   << source << " pid " << pid << ": " << body; break;
  }
}

// Emit a log line from the C++ HOST side of a compute instance (cesluajitd's own
// runtime -- e.g. a failed outbound ces.ping), as distinct from the program's
// own ces.log. The "[host]" marker tells the operator this is the runtime
// talking, not the deployed program. Same instance + source prefix; the level is
// chosen host-side. Like program logs, gated to /s/ instances: a child controls
// its IPC socket, so "[host]" attribution is only as trustworthy as the source.
void emitHostLog(uint64_t pid, const std::string& source,
                 uint8_t level, const char* msg, size_t len) {
  std::string body(msg, len);
  switch (level) {
    case 0: LOGTRACE   << source << " pid " << pid << " [host]: " << body; break;
    case 1: LOGDEBUG   << source << " pid " << pid << " [host]: " << body; break;
    case 3: LOGWARNING << source << " pid " << pid << " [host]: " << body; break;
    case 4: LOGERROR   << source << " pid " << pid << " [host]: " << body; break;
    default: LOGINFO   << source << " pid " << pid << " [host]: " << body; break;
  }
}

// Read /s/<name>.conf for a /s/<name>.lua source ("" if absent). The startup
// config push: an extension's persisted config is delivered to its on_config the
// moment it registers, so its live state matches the file from the first tick.
std::string readExtensionConfig(CesServer* server, const std::string& sourceName) {
  if (!server || sourceName.empty() || sourceName[0] != '/') return "";
  auto dot = sourceName.rfind(".lua");
  if (dot == std::string::npos) return "";
  std::string conf = sourceName.substr(0, dot) + ".conf";   // "/s/<name>.conf"
  std::filesystem::path p =
    std::filesystem::path(server->_config().cesFileStoreDir) / conf.substr(1);
  std::ifstream f(p, std::ios::binary);
  if (!f) return "";
  std::ostringstream ss;
  ss << f.rdbuf();
  return ss.str();
}

void handleChildFrame(std::shared_ptr<Instance> inst) {
  const auto& body = inst->rxBodyBuf;
  if (body.size() < 3) return;
  uint8_t tag = body[0];
  uint16_t corr = ces::Buffer::peek<uint16_t>(body.data() + 1);
  // /ces/lua/1 routing tags. Don't carry corr_id semantics — corr
  // is reserved zero by the child.
  if (tag == kIpcTagListenOn || tag == kIpcTagListenOff) {
    inst->acceptsConnections = (tag == kIpcTagListenOn);
    // LISTEN_ON payload after the [u8 tag][u16 corr] header is the greeting.
    if (tag == kIpcTagListenOn && body.size() > 3)
      inst->hello.assign(body.begin() + 3, body.end());
    else
      inst->hello.clear();
    LOGDEBUG << "listener gate"
             << VAR(inst->pid) << VAR(inst->acceptsConnections);
    if (inst->acceptsConnections && !inst->listenWaiters.empty()) {
      auto waiters = std::move(inst->listenWaiters);
      inst->listenWaiters.clear();
      for (auto& w : waiters) {
        if (w->fired) continue;
        w->fired = true;
        if (w->timer) w->timer->cancel();
        if (w->done) w->done(CES_OK);
      }
    }
    return;
  }
  // `body` still carries the [u8 tag][u16 corr_id] frame header; the
  // routing payload begins after it.
  constexpr size_t kIpcHdr = sizeof(uint8_t) + sizeof(uint16_t);
  if (tag == kIpcTagConnDataOut) {
    // Payload: [u64 conn_id][u32 BE len][len bytes]
    constexpr size_t kConnIdOff = kIpcHdr;
    constexpr size_t kLenOff    = kConnIdOff + sizeof(uint64_t);
    constexpr size_t kDataOff   = kLenOff + sizeof(uint32_t);
    if (body.size() < kDataOff) return;
    uint64_t connId = ces::Buffer::peek<uint64_t>(body.data() + kConnIdOff);
    uint32_t dlen  = ces::Buffer::peek<uint32_t>(body.data() + kLenOff);
    if (body.size() < kDataOff + dlen) return;
    if (CesServer* sv = inst->owner->server_; sv && sv->luaHandler())
      sv->luaHandler()->handleConnDataOut(inst->pid, connId,
                                          body.data() + kDataOff, dlen);
    return;
  }
  if (tag == kIpcTagConnClose) {
    if (body.size() < kIpcHdr + sizeof(uint64_t)) return;
    uint64_t connId = ces::Buffer::peek<uint64_t>(body.data() + kIpcHdr);
    inst->activeConns.erase(connId);
    inst->activeConnCount = static_cast<uint32_t>(inst->activeConns.size());
    inst->lastActiveUs = getMicrosSinceEpoch();
    if (CesServer* sv = inst->owner->server_; sv && sv->luaHandler())
      sv->luaHandler()->handleConnClose(inst->pid, connId);
    return;
  }
  if (tag == kIpcTagConnTaken) {
    // Payload: [u64 conn_id][u32 len], the head of the CONN_DATA_IN that the
    // program takes now.
    if (body.size() < kIpcHdr + sizeof(uint64_t) + sizeof(uint32_t)) return;
    if (CesServer* sv = inst->owner->server_; sv && sv->luaHandler())
      sv->luaHandler()->handleConnTaken(
          inst->pid, ces::Buffer::peek<uint64_t>(body.data() + kIpcHdr),
          ces::Buffer::peek<uint32_t>(body.data() + kIpcHdr + sizeof(uint64_t)));
    return;
  }
  if (tag == kIpcTagL2CallResult) {
    // Payload: [u64 callId][u8 status] (kL2CallAccepted and the refusals). The
    // child sends this the moment it accepts (or refuses) a paid L2 call.
    // Accepted marks the pending call; a refusal settles it (refund).
    if (body.size() < kIpcHdr + sizeof(uint64_t) + 1) return;
    uint64_t callId = ces::Buffer::peek<uint64_t>(body.data() + kIpcHdr);
    inst->owner->l2Result(inst->pid, callId, body[kIpcHdr + sizeof(uint64_t)]);
    return;
  }
  if (tag == kIpcTagL2CallReply) {
    // Payload: [u64 callId][reply bytes]. on_l2call's return; settles the call
    // Delivered and routes the bytes to its sink (channel respond / followup).
    if (body.size() < kIpcHdr + sizeof(uint64_t)) return;
    uint64_t callId = ces::Buffer::peek<uint64_t>(body.data() + kIpcHdr);
    const uint8_t* rb = body.data() + kIpcHdr + sizeof(uint64_t);
    size_t rlen = body.size() - kIpcHdr - sizeof(uint64_t);
    inst->owner->l2Reply(inst->pid, callId, rb, rlen);
    return;
  }
#ifdef CES_MAIL
  if (tag == kIpcTagMailOut) {
    // ces.mail.send from a program. Routes into builtin:mail, which burns the
    // program's OWN account per encoded MB. With no price, only a program in
    // /s/ sends. Payload:
    //   [u16 toLen][to][u16 subjLen][subject][u32 bodyLen][body]
    //   [u16 pathLen][attachment path]  (BE).
    const uint8_t* p = body.data() + kIpcHdr;
    size_t n = body.size() - kIpcHdr, off = 0;
    auto has = [&](size_t k) { return off + k <= n; };
    if (!has(2)) return;
    uint16_t toLen = ces::Buffer::peek<uint16_t>(p + off); off += 2;
    if (!has(toLen)) return;
    std::string to(reinterpret_cast<const char*>(p + off), toLen); off += toLen;
    if (!has(2)) return;
    uint16_t sjLen = ces::Buffer::peek<uint16_t>(p + off); off += 2;
    if (!has(sjLen)) return;
    std::string subj(reinterpret_cast<const char*>(p + off), sjLen); off += sjLen;
    if (!has(4)) return;
    uint32_t bdLen = ces::Buffer::peek<uint32_t>(p + off); off += 4;
    if (!has(bdLen)) return;
    std::string bdy(reinterpret_cast<const char*>(p + off), bdLen); off += bdLen;
    std::string path;
    if (has(2)) {
      uint16_t pLen = ces::Buffer::peek<uint16_t>(p + off); off += 2;
      if (has(pLen))
        path.assign(reinterpret_cast<const char*>(p + off), pLen);
    }
    CesServer* sv = inst->owner->server_;
    if (sv && sv->mailHandler() &&
        (isServerZone(inst->sourceName) || sv->mailHandler()->openToUsers())) {
      minx::Hash payer;
      std::memcpy(payer.data(), inst->programPubkey.data(), 32);
      sv->mailHandler()->mailSubmit(payer, to, subj, bdy, path, purchaseReserve(*inst),
                                    &inst->ownerPk);
    }
    return;
  }
#endif  // CES_MAIL
  if (tag == kIpcTagGossipOut) {
    // Payload: [u64 budget BE][32 dest][u32 BE len][len bytes]. ces.gossip.send
    // from the program: originate a flood from this server (server-funded out
    // of its own peer reserves). One-way.
    constexpr size_t kBudgetOff = kIpcHdr;
    constexpr size_t kDestOff   = kBudgetOff + sizeof(uint64_t);
    constexpr size_t kLenOff    = kDestOff + sizeof(minx::Hash);
    constexpr size_t kMsgOff    = kLenOff + sizeof(uint32_t);
    if (body.size() < kMsgOff) return;
    uint64_t budget = ces::Buffer::peek<uint64_t>(body.data() + kBudgetOff);
    minx::Hash dest;
    std::memcpy(dest.data(), body.data() + kDestOff, sizeof(minx::Hash));
    uint32_t mlen = ces::Buffer::peek<uint32_t>(body.data() + kLenOff);
    if (body.size() < kMsgOff + mlen) return;
    CesServer* server = inst->owner->server_;
    if (server) {
      // Charge the program's source file_balance the full budget up front so a
      // non-/s/ program can't flood on the OPERATOR's PoW reserves without
      // bound. With too little balance nothing is debited, and we skip the
      // originate. Each program here gets the message, so it costs the fee of a
      // transfer, out of the budget. A budget of 0, or below the fee, sends
      // nothing and costs nothing. A program in /s/ pays nothing, and a sink
      // here gets nothing from it.
      const bool metered = !isServerZone(inst->sourceName);
      const uint64_t fee = metered
        ? server->discountFee(FeeKind::Tx, server->_config().feeTx)
        : 0;
      if (metered && (budget == 0 || budget < fee ||
                      !fhPurchase(server, inst->sourceName, budget)))
        return;
      ces::Bytes m(body.data() + kMsgOff, body.data() + kMsgOff + mlen);
      const uint64_t rest = budget - fee;
      const uint64_t used =
        fee + server->originateGossip(m, rest, dest, metered ? rest : 0);
      // Refund what could not fan out: the program pays the fee and what
      // propagated.
      if (metered && used < budget)
        fhCreditBalance(server, inst->sourceName, budget - used);
    }
    return;
  }
  if (tag == kIpcTagPeerListen) {
    // Payload: [u16 service_len][service]. Register this instance as the
    // handler for inbound /ces/peer/1 messages tagged `service`.
    if (inst->worker || !inst->privileged) return;
    constexpr size_t kSlenOff = kIpcHdr;
    constexpr size_t kSvcOff  = kSlenOff + sizeof(uint16_t);
    if (body.size() < kSvcOff) return;
    uint16_t slen = ces::Buffer::peek<uint16_t>(body.data() + kSlenOff);
    if (body.size() < kSvcOff + slen) return;
    std::string service(reinterpret_cast<const char*>(body.data() + kSvcOff),
                        slen);
    if (service.empty()) return;
    inst->owner->serviceTags_[service] = inst->pid;
    LOGDEBUG << "peer service registered" << VAR(inst->pid) << SVAR(service);
    return;
  }
  if (tag == kIpcTagPeerMsgOut) {
    // Payload: [32 dest_pubkey][u16 service_len][service][payload].
    // ces.peer.send: relay over /ces/peer/1 to the dest peer's same service.
    if (inst->worker || !inst->privileged) return;
    constexpr size_t kDestOff = kIpcHdr;
    constexpr size_t kSlenOff = kDestOff + sizeof(minx::Hash);
    constexpr size_t kSvcOff  = kSlenOff + sizeof(uint16_t);
    if (body.size() < kSvcOff) return;
    minx::Hash dest;
    std::memcpy(dest.data(), body.data() + kDestOff, sizeof(minx::Hash));
    uint16_t slen = ces::Buffer::peek<uint16_t>(body.data() + kSlenOff);
    size_t payOff = kSvcOff + slen;
    if (body.size() < payOff) return;
    std::string service(reinterpret_cast<const char*>(body.data() + kSvcOff),
                        slen);
    size_t plen = body.size() - payOff;
    if (CesServer* sv = inst->owner->server_; sv && sv->peerHandler())
      sv->peerHandler()->sendMessage(dest, service, body.data() + payOff, plen);
    return;
  }
  if (tag == kIpcTagLog) {
    // Payload: [u8 level][message bytes]. ces.log from a privileged (/s/)
    // program. Level + message are the program's; the instance + program prefix
    // are stamped host-side (not trusted from the child). Emitted through blog
    // under the "lua" module. One-way. /s/-only -- a non-privileged (or
    // compromised) child can't inject attributed program log lines.
    if (!inst->privileged) return;
    if (body.size() < kIpcHdr + 1) return;
    uint8_t level = body[kIpcHdr];
    size_t mlen = body.size() - kIpcHdr - 1;
    if (mlen > kLuaProgramLogMax) mlen = kLuaProgramLogMax;
    const char* msg = reinterpret_cast<const char*>(body.data() + kIpcHdr + 1);
    // Remember the last thing the program said: if it dies right after, this is the
    // crash diagnostic surfaced to the operator (e.g. by a failed enable).
    inst->lastLog.assign(msg, mlen);
    emitProgramLog(inst->pid, inst->sourceName, level, msg, mlen);
    return;
  }
  if (tag == kIpcTagHostLog) {
    // Payload: [u8 level][message bytes]. A log line from cesluajitd's own C++
    // host (not the program's ces.log) -- e.g. an unexpected exception in an
    // outbound ces.* call. Same gating + stamping as program logs; rendered
    // with a "[host]" marker so the runtime is distinguishable from the program.
    if (!inst->privileged) return;
    if (body.size() < kIpcHdr + 1) return;
    uint8_t level = body[kIpcHdr];
    size_t mlen = body.size() - kIpcHdr - 1;
    if (mlen > kLuaProgramLogMax) mlen = kLuaProgramLogMax;
    const char* msg = reinterpret_cast<const char*>(body.data() + kIpcHdr + 1);
    inst->lastLog.assign("[host] ").append(msg, mlen);  // host-side death diagnostic
    emitHostLog(inst->pid, inst->sourceName, level, msg, mlen);
    return;
  }
  if (tag == kIpcTagEnded) {
    if (!inst->worker) inst->endedByItself = true;
    return;
  }
  if (tag == kIpcTagDirectConns) {
    if (inst->worker || body.size() < kIpcHdr + sizeof(uint32_t)) return;
    inst->directConns = ces::Buffer::peek<uint32_t>(body.data() + kIpcHdr);
    inst->lastActiveUs = getMicrosSinceEpoch();
    return;
  }
  if (tag == kIpcTagDirectOpen) {
    // As for an ATTACH: a visitor with no credit cannot stay.
    if (inst->worker || body.size() < kIpcHdr + sizeof(minx::Hash)) return;
    CesServer* server = inst->owner->server_;
    if (!server) return;
    minx::Hash key;
    std::memcpy(key.data(), body.data() + kIpcHdr, key.size());
    server->_l2QueryAccount(key,
      [inst, key](int64_t balance, uint32_t, HashPrefix, uint64_t, uint32_t) {
        if (balance <= 0) sendNetUnpaid(inst, Account::getMapKey(key));
      }, instExecutor(*inst));
    return;
  }
  if (tag == kIpcTagNetUsage) {
    // Worker-hosted micro isolates have no dedicated UDP endpoints and cannot
    // submit network billing claims (prevents spoofed payee billing).
    if (inst->worker) return;
    // Payload: [8B payerPfx][u64 bytesSent][u64 bytesReceived][u64 memByteSec]
    //          [u64 ageSeconds]. The child's endpoint meter reporting one
    // channel tick. The payer is this instance's own program prefix for an
    // OUTBOUND channel (bill the source file's file_balance) or the remote
    // caller's prefix for an INBOUND one (bill that caller). One-way, no reply.
    constexpr size_t kNeed = kIpcHdr + 8 + 4 * sizeof(uint64_t);
    if (body.size() < kNeed) return;
    size_t o = kIpcHdr;
    ces::HashPrefix payer{};
    std::memcpy(payer.data(), body.data() + o, payer.size()); o += payer.size();
    ces::CesPlexUsage usage{};
    usage.bytesSent      = ces::Buffer::peek<uint64_t>(body.data() + o); o += 8;
    usage.bytesReceived  = ces::Buffer::peek<uint64_t>(body.data() + o); o += 8;
    usage.memByteSeconds = ces::Buffer::peek<uint64_t>(body.data() + o); o += 8;
    usage.ageSeconds     = ces::Buffer::peek<uint64_t>(body.data() + o);
    CesServer* server = inst->owner->server_;
    if (!server) return;
    const uint64_t amount = server->priceNetUsage(usage);
    if (amount == 0) return;
    ces::HashPrefix self{};
    std::memcpy(self.data(), inst->programPubkey.data(), self.size());
    // Inbound: the caller pays, and the program gets the compute payout, as
    // on an ATTACH over /ces/lua/1 (see instancePayee): none in the server
    // zone. The caller's bind signed this program's key and the challenge of
    // this channel, so it is good here only. This uses `inst` itself, so the
    // last report of an instance that is gone pays too.
    if (payer == self) {
      fhDebitBalance(inst->owner->server_, inst->sourceName, amount, nullptr,
                     /*collectPartial=*/true);                         // outbound: instance pays
    } else {
      const ces::HashPrefix payee =
        isServerZone(inst->sourceName) ? ces::HashPrefix{} : self;
      // inbound: caller pays, or loses its dials
      server->debitNetworkBill(payer, payee, amount, [inst, payer](bool ok) {
        if (!ok) sendNetUnpaid(inst, payer);
      });
    }
    return;
  }
  if (tag == kIpcTagExtManifest) {
    // ces.manifest{} -> store identity (name/version/description). Reported live;
    // allowed for privileged /s/ extensions and Compute Services (bounded sizes).
    if (!inst->privileged && !inst->isService) return;
    size_t o = kIpcHdr;
    auto getLp = [&](std::string& dst, size_t cap) -> bool {
      if (body.size() < o + 2) return false;
      uint16_t n = ces::Buffer::peek<uint16_t>(body.data() + o); o += 2;
      if (body.size() < o + n) return false;
      size_t take = std::min<size_t>(n, cap);
      dst.assign(reinterpret_cast<const char*>(body.data() + o), take); o += n;
      return true;
    };
    getLp(inst->extName, 64);
    getLp(inst->extVersion, 32);
    getLp(inst->extDescription, 256);
    return;
  }
  if (tag == kIpcTagExtRegister) {
    // ces.extension_admin{} -> store caps + commands + defaults. Privileged /s/ only.
    if (inst->worker || !inst->privileged) return;
    size_t o = kIpcHdr;
    if (body.size() < o + 1) return;
    inst->extCaps = body[o]; o += 1;
    auto getLp = [&](std::string& dst) -> bool {
      if (body.size() < o + 2) return false;
      uint16_t n = ces::Buffer::peek<uint16_t>(body.data() + o); o += 2;
      if (body.size() < o + n) return false;
      dst.assign(reinterpret_cast<const char*>(body.data() + o), n); o += n;
      return true;
    };
    if (body.size() < o + 2) return;
    uint16_t cmdCount = ces::Buffer::peek<uint16_t>(body.data() + o); o += 2;
    inst->extCommands.clear();
    for (uint16_t i = 0; i < cmdCount; i++) {
      std::string id, label;
      if (!getLp(id) || !getLp(label)) return;
      inst->extCommands.emplace_back(std::move(id), std::move(label));
    }
    getLp(inst->extConfigDefaults);
    inst->isExtension = true;
    // Deliver the persisted config now so the extension's live state matches its
    // /s/<name>.conf from the first tick (not only after a Save/Reset).
    if (inst->extCaps & kComputeExtCapOnConfig) {
      std::string cfg = readExtensionConfig(inst->owner->server_, inst->sourceName);
      if (!cfg.empty())
        enqueueOutbound(inst, makeFrame(kIpcTagExtConfig, 0,
          reinterpret_cast<const uint8_t*>(cfg.data()), cfg.size()));
    }
    LOGDEBUG << "extension registered"
             << VAR(inst->pid) << SVAR(inst->sourceName) << VAR(int(inst->extCaps));
    return;
  }
  if (tag == kIpcTagExtRep) {
    // Reply to a host EXT_REQ: [u8 status][payload]. Match corr -> pending.
    if (inst->worker || !inst->privileged) return;
    auto pit = inst->owner->extPending_.find(corr);
    if (pit == inst->owner->extPending_.end()) return;
    auto pend = pit->second;
    inst->owner->extPending_.erase(pit);
    std::lock_guard<std::mutex> lk(pend->m);
    if (!pend->dead) {
      const uint8_t* p = body.data() + kIpcHdr;
      size_t plen = body.size() - kIpcHdr;
      pend->ok = (plen >= 1 && p[0] == kApiStatusOk);
      if (plen >= 1) pend->reply.assign(p + 1, p + plen);
      pend->done = true;
      pend->cv.notify_all();
    }
    return;
  }
  if (tag == kIpcTagExtDisableSelf) {
    if (inst->worker) return;
    killByPid(*inst->owner, inst->pid);
    return;
  }
  if (tag == kIpcTagExtUiPush) {
    if (inst->worker || !inst->privileged || !inst->isExtension) return;
    const std::string& src = inst->sourceName;   // "/s/<name>.lua"
    auto dot = src.rfind(".lua");
    if (dot == std::string::npos || dot <= 3) return;
    std::string name = src.substr(3, dot - 3);
    std::string frame(reinterpret_cast<const char*>(body.data()) + kIpcHdr,
                      body.size() - kIpcHdr);
    if (!frame.empty()) {
      CesServer* server = inst->owner->server_;
      if (server) server->notifyExtPanelPush(name, frame);
    }
    return;
  }
  if (tag == kIpcTagExtSaveConfig) {
    if (inst->worker || !inst->privileged || !inst->isExtension) return;
    const std::string& src = inst->sourceName;
    auto dot = src.rfind(".lua");
    if (dot == std::string::npos) return;
    std::string conf = src.substr(0, dot) + ".conf";
    std::string text(reinterpret_cast<const char*>(body.data()) + kIpcHdr,
                     body.size() - kIpcHdr);
    if (text.size() > 65535) text.resize(65535);
    CesServer* server = inst->owner->server_;
    FileHandler* fh = server ? server->fileHandler() : nullptr;
    if (!fh || !fh->writeServerFile(conf, text)) {
      LOGDEBUG << "extension save_config failed"
               << VAR(inst->pid) << SVAR(conf);
    }
    return;
  }
  if (tag != kIpcTagApiCall) {
    // Child is only supposed to send API_CALL or one of the lua
    // routing tags above. Anything else is a protocol error.
    LOGDEBUG << "unexpected child tag"
             << VAR(inst->pid) << VAR(int(tag));
    killByPid(*inst->owner, inst->pid);
    return;
  }
  if (body.size() < 5) {
    sendApiReply(inst, corr, kApiStatusInternal);
    return;
  }
  handleChildApiCall(inst, corr, body.data() + 3, body.size() - 3);
}

// ces.think's sink: each reply piece goes to the child as a TAG_THINK_PIECE
// frame under the call's corr_id, then the API reply ends the call. The
// handler calls these from its worker thread, so every touch of the
// instance hops to the instance's executor. An instance that went away
// (peer gone) closes the sink, and the call stops at its next piece.
class InstanceThinkSink : public ThinkSink {
 public:
  InstanceThinkSink(std::shared_ptr<Instance> inst, uint16_t corr,
                    boost::asio::any_io_executor ex)
      : inst_(std::move(inst)), corr_(corr), ex_(std::move(ex)) {}
  bool open() override { return !gone_->load(); }
  void piece(std::string_view t) override {
    auto f = makeFrame(kIpcTagThinkPiece, corr_,
                       reinterpret_cast<const uint8_t*>(t.data()), t.size());
    boost::asio::post(ex_, [inst = inst_, f, gone = gone_]() {
      if (!instConnected(*inst)) { *gone = true; return; }
      enqueueOutbound(inst, f);
    });
  }
  void finish(uint8_t status, uint64_t charged, const std::string&,
              uint8_t appendError) override {
    boost::asio::post(ex_, [inst = inst_, corr = corr_, status, charged,
                            appendError]() {
      ces::Bytes tail;
      ces::Buffer::put<uint64_t>(tail, charged);
      ces::Buffer::put<uint8_t>(tail, appendError);
      sendApiReplyWithBody(inst, corr, status, tail);
    });
  }

 private:
  std::shared_ptr<Instance> inst_;
  uint16_t corr_;
  boost::asio::any_io_executor ex_;
  std::shared_ptr<std::atomic<bool>> gone_ =
      std::make_shared<std::atomic<bool>>(false);
};

void handleChildApiCall(std::shared_ptr<Instance> inst,
                        uint16_t corr_id,
                        const uint8_t* args, size_t argsLen) {
  if (argsLen < 2) { sendApiReply(inst, corr_id, kApiStatusInternal); return; }
  uint16_t method = ces::Buffer::peek<uint16_t>(args);
  const uint8_t* mbody = args + 2;
  size_t mlen = argsLen - 2;
  if (method == kApiMethodClientSend) {
    // Body: [8B target_pfx][u16 BE len][bytes]
    if (mlen < sizeof(uint64_t) + sizeof(uint16_t)) {
      sendApiReply(inst, corr_id, kApiStatusInternal); return;
    }
    HashPrefix target{};
    std::memcpy(target.data(), mbody, 8);
    uint16_t plen = ces::Buffer::peek<uint16_t>(mbody + 8);
    if (plen > kAppPayloadMax) {
      sendApiReply(inst, corr_id, kApiStatusInternal); return;
    }
    if (mlen < size_t(sizeof(uint64_t) + sizeof(uint16_t) + plen)) {
      sendApiReply(inst, corr_id, kApiStatusInternal); return;
    }
    const uint8_t* payload = mbody + 10;
    // Build the CES_APP_COMPUTE_MSG packet. Wire format (app-data,
    // after MINX strips its opcode byte):
    //   [1B flags=0][8B prog_pfx][2B len BE][N payload]
    minx::Bytes pkt;
    ces::Buffer::put<uint8_t>(pkt, 0); // flags
    pkt.insert(pkt.end(),
               inst->progPrefix.begin(), inst->progPrefix.end());
    ces::Buffer::put<uint16_t>(pkt, plen);
    pkt.insert(pkt.end(),
               reinterpret_cast<const char*>(payload),
               reinterpret_cast<const char*>(payload) + plen);
    CesServer* server = inst->owner->server_;
    bool ok = server && server->send(target, CES_APP_COMPUTE_MSG, pkt);
    if (ok) {
      // It pays the network rate, as the bytes of a channel do. The next tick
      // takes it.
      ces::CesPlexUsage sent{};
      sent.bytesSent = pkt.size();
      inst->pendingDebit += server->priceNetUsage(sent);
    }
    sendApiReply(inst, corr_id,
                 ok ? kApiStatusOk : kApiStatusNotConnected);
    return;
  }

  // ---- ces.think(prompt). The payer is the file's PROGRAM account, read
  // from the server's own instance record (never from the child), as for
  // ces.transfer and ces.mail.send. Whoever funds that account pays: the
  // owner, or a caller who sends it credits. On /s/ it is the server-funded
  // account that daily maintenance tops up to ext_local_budget, which caps
  // what an extension can spend. builtin:think must be mounted. A
  // conversation file is read and appended with the authority of the
  // program's owner and billed to the source file, as for ces.file_*.
  if (method == kApiMethodThink) {
    auto refuse = [&](uint8_t rc) {
      ces::Bytes tail;
      ces::Buffer::put<uint64_t>(tail, 0);
      ces::Buffer::put<uint8_t>(tail, 0);
      sendApiReplyWithBody(inst, corr_id, rc, tail);
    };
    if (mlen < sizeof(uint32_t)) { refuse(CES_ERROR_BAD_INPUT); return; }
    uint32_t plen = ces::Buffer::peek<uint32_t>(mbody);
    if (mlen < sizeof(uint32_t) + size_t(plen)) {
      refuse(CES_ERROR_BAD_INPUT); return;
    }
    CesServer* server = inst->owner->server_;
    ThinkHandler* th = server ? server->thinkHandler() : nullptr;
    if (!th || !instConnected(*inst)) { refuse(CES_ERROR_DISABLED); return; }
    ThinkFile file;
    size_t off = sizeof(uint32_t) + plen;
    if (mlen >= off + sizeof(uint16_t)) {
      uint16_t fl = ces::Buffer::peek<uint16_t>(mbody + off);
      off += sizeof(uint16_t);
      if (mlen < off + fl) { refuse(CES_ERROR_BAD_INPUT); return; }
      file.path.assign(reinterpret_cast<const char*>(mbody + off), fl);
      file.caller = inst->ownerPk;
      file.sourceName = inst->sourceName;
    }
    // The refund goes back to the program account, or to the owner when the
    // source file is gone by the end of the call.
    ThinkPayer payer;
    std::memcpy(payer.account.data(), inst->programPubkey.data(), 32);
    payer.source = inst->sourceName;
    std::memcpy(payer.owner.data(), inst->ownerPk.data(), 32);
    payer.keep = purchaseReserve(*inst);
    th->submit(payer,
               ThinkInput{std::string(reinterpret_cast<const char*>(mbody + 4), plen)},
               std::make_shared<InstanceThinkSink>(
                   inst, corr_id, instExecutor(*inst)),
               std::move(file));
    return;
  }

  // ---- ces.transfer(target_pubkey, amount). Origin is the file's
  // dedicated PROGRAM account (ces.program_pubkey()), NOT the owner —
  // the program spends its own bankroll, not the deployer's wallet. This
  // is what makes a deposit-funded game like /s/dice net-zero: bets are
  // transferred into the program account and winnings are paid back out
  // of it. (File-store ops are the ones billed to the owner's authority;
  // transfers are not.) On /s/ the boot reconcile auto-tops the program
  // account; off /s/ the deployer funds it with `cesh file deposit`.
  // Reply: [u8 status][u64 BE new_origin_balance].
  if (method == kApiMethodTransfer) {
    if (mlen < ces::KEY_SIZE + sizeof(uint64_t)) {
      sendApiReply(inst, corr_id, kApiStatusInternal); return;
    }
    minx::Hash dest{};
    std::memcpy(dest.data(), mbody, 32);
    uint64_t amount = ces::Buffer::peek<uint64_t>(mbody + 32);
    CesServer* server = inst->owner->server_;
    if (!server) {
      sendApiReply(inst, corr_id, kApiStatusInternal); return;
    }
    // Origin = the file's program account.
    minx::Hash origin{};
    std::memcpy(origin.data(), inst->programPubkey.data(), 32);
    auto inst_cap = inst;
    server->_l2Transfer(origin, dest, amount,
      [inst_cap, corr_id](uint8_t rc, int64_t newBal) {
        ces::Bytes tail;
        ces::Buffer::put<uint64_t>(tail, static_cast<uint64_t>(
          newBal < 0 ? 0 : newBal));
        sendApiReplyWithBody(inst_cap, corr_id, rc, tail);
      },
      instExecutor(*inst));
    return;
  }

  // ---- ces.cross_transfer(dest_pubkey, amount, dest_server). The home
  // server is the cross-transfer originator: debit the program's account
  // here, settle `amount` to `dest` on peer `dest_server`. Origin = the
  // program account, same as ces.transfer.
  // Args: [32B dest][u64 amount][u8 srv_len][srv]. Reply: [u8 status][u64 BE bal].
  if (method == kApiMethodCrossTransfer) {
    if (mlen < ces::KEY_SIZE + sizeof(uint64_t) + 1) {
      sendApiReply(inst, corr_id, kApiStatusInternal); return;
    }
    uint8_t srvLen = mbody[ces::KEY_SIZE + sizeof(uint64_t)];
    if (srvLen == 0 ||
        mlen < ces::KEY_SIZE + sizeof(uint64_t) + 1 + srvLen) {
      sendApiReply(inst, corr_id, kApiStatusInternal); return;
    }
    minx::Hash dest{};
    std::memcpy(dest.data(), mbody, 32);
    uint64_t amount = ces::Buffer::peek<uint64_t>(mbody + 32);
    std::string destServer(
      reinterpret_cast<const char*>(mbody + ces::KEY_SIZE + sizeof(uint64_t) + 1),
      srvLen);
    CesServer* server = inst->owner->server_;
    if (!server) {
      sendApiReply(inst, corr_id, kApiStatusInternal); return;
    }
    minx::Hash origin{};
    std::memcpy(origin.data(), inst->programPubkey.data(), 32);
    auto inst_cap = inst;
    server->_l2CrossTransfer(origin, dest, amount, destServer,
      [inst_cap, corr_id](uint8_t rc, int64_t newBal) {
        ces::Bytes tail;
        ces::Buffer::put<uint64_t>(tail, static_cast<uint64_t>(
          newBal < 0 ? 0 : newBal));
        sendApiReplyWithBody(inst_cap, corr_id, rc, tail);
      },
      instExecutor(*inst));
    return;
  }

  // ---- ces.request_funds(amount, dest_server): petition the server to fund THIS
  // program's key at the remote. Reserve from the global rate bucket, then a
  // detached worker does a server-signed REGULAR transfer at the remote (origin =
  // server's reserve there, dest = program), replying with the CONFIRMED granted
  // amount (the reservation is refunded if the transfer fails). NOT settlement.
  // Args: [u64 amount][u8 srvLen][srv]. Reply: [u8 status][u64 BE granted].
  if (method == kApiMethodRequestFunds) {
    if (!inst->privileged) {
      sendApiReply(inst, corr_id, kApiStatusDenied); return;
    }
    if (mlen < sizeof(uint64_t) + 1) {
      sendApiReply(inst, corr_id, kApiStatusInternal); return;
    }
    uint64_t amount = ces::Buffer::peek<uint64_t>(mbody);
    uint8_t srvLen = mbody[sizeof(uint64_t)];
    if (srvLen == 0 || mlen < sizeof(uint64_t) + 1 + srvLen) {
      sendApiReply(inst, corr_id, kApiStatusInternal); return;
    }
    std::string destServer(
      reinterpret_cast<const char*>(mbody + sizeof(uint64_t) + 1), srvLen);
    CesServer* server = inst->owner->server_;
    if (!server) { sendApiReply(inst, corr_id, kApiStatusInternal); return; }
    auto reply = [&](uint64_t g) {
      ces::Bytes tail;
      ces::Buffer::put<uint64_t>(tail, g);
      sendApiReplyWithBody(inst, corr_id, kApiStatusOk, tail);
    };
    uint64_t granted = server->extFundingGrant(amount);
    LOGDEBUG << "ext funding: petition " << amount << " at " << destServer
             << " -> reserved " << granted;
    if (granted == 0) { reply(0); return; }               // budget exhausted / off
    if (inst->owner->fundingInFlight_.load() >= kFundingMaxInFlight) {  // busy -> back off
      server->extFundingRefund(granted); reply(0); return;
    }
    minx::Hash dest{};
    std::memcpy(dest.data(), inst->programPubkey.data(), 32);
    inst->owner->fundingInFlight_.fetch_add(1);
    try {
      std::thread(fundingWorker, inst, corr_id, dest, granted, destServer,
                  server, server->_serverKeyPair()).detach();
    } catch (...) {
      inst->owner->fundingInFlight_.fetch_sub(1);
      server->extFundingRefund(granted); reply(0);
    }
    return;
  }

  // ---- ces.random_bytes(n). Pulls n ≤ 256 bytes from the host's
  // thread-local AutoSeededRandomPool (CryptoPP). Synchronous — no
  // strand hop.
  // Reply: [u8 status][n bytes].
  if (method == kApiMethodRandomBytes) {
    if (mlen < 2) {
      sendApiReply(inst, corr_id, kApiStatusInternal); return;
    }
    uint16_t n = ces::Buffer::peek<uint16_t>(mbody);
    if (n == 0 || n > 256) {
      sendApiReply(inst, corr_id, kApiStatusInternal); return;
    }
    ces::Bytes tail(n);
    ces::getThreadLocalPRNG().GenerateBlock(
      reinterpret_cast<CryptoPP::byte*>(tail.data()), n);
    sendApiReplyWithBody(inst, corr_id, kApiStatusOk, tail);
    return;
  }

  // ---- ces.bucket_new(ttl_secs, max_entries, max_entry_bytes).
  // Per-instance rotating cache; entries last between ttl_secs and
  // 2×ttl_secs. Worst-case footprint = max_entries × max_entry_bytes
  // is what the supervisor bills against (predictable capacity rent),
  // not actual fill — so a program declares its budget upfront.
  //   Args: [u32 BE ttl_secs][u32 BE max_entries][u32 BE max_entry_bytes]
  //   Reply: [u8 status][u32 BE bucket_id]
  if (method == kApiMethodBucketNew) {
    if (mlen < sizeof(uint32_t) + sizeof(uint32_t) + sizeof(uint32_t)) {
      sendApiReply(inst, corr_id, kApiStatusInternal); return;
    }
    uint32_t ttl  = ces::Buffer::peek<uint32_t>(mbody);
    uint32_t maxE = ces::Buffer::peek<uint32_t>(mbody + 4);
    uint32_t maxB = ces::Buffer::peek<uint32_t>(mbody + 8);
    if (ttl == 0 || maxE == 0 || maxB == 0 ||
        maxE > 1'000'000 || maxB > 65'536) {
      sendApiReply(inst, corr_id, kApiStatusInternal); return;
    }
    // The entries are in the memory of the server, and not of the program. A full bucket
    // has two generations of them, each one in a node of a map.
    constexpr uint64_t kEntryOverhead = 128;
    const uint64_t held = 2 * uint64_t{maxE} * (uint64_t{maxB} + kEntryOverhead);
    uint64_t all = held;
    for (const auto& [_id, b] : inst->buckets) all += b.heldBytes;
    if (!isServerZone(inst->sourceName) &&
        all > inst->owner->server_->_config().computeProcessMemMax) {
      sendApiReply(inst, corr_id, kApiStatusTooBig); return;
    }
    uint32_t id = inst->nextBucketId++;
    Instance::LuaBucket lb;
    lb.heldBytes = held;
    lb.cache = std::make_shared<BucketCache<std::string, std::string>>(
      maxE, static_cast<int64_t>(ttl));
    lb.maxEntries = maxE;
    lb.maxEntryBytes = maxB;
    lb.committedBytes =
      static_cast<uint64_t>(maxE) * static_cast<uint64_t>(maxB);
    inst->buckets[id] = std::move(lb);
    ces::Bytes tail;
    ces::Buffer::put<uint32_t>(tail, id);
    sendApiReplyWithBody(inst, corr_id, kApiStatusOk, tail);
    return;
  }

  // ---- ces.bucket_put(handle, key, value).
  // klen + vlen must fit in the bucket's declared max_entry_bytes
  // (the per-entry budget the program committed to at bucket_new).
  //   Args: [u32 BE bucket_id][u16 BE klen][k][u32 BE vlen][v]
  //   Reply: [u8 status]
  if (method == kApiMethodBucketPut) {
    if (mlen < sizeof(uint32_t) + sizeof(uint16_t)) {
      sendApiReply(inst, corr_id, kApiStatusInternal); return;
    }
    uint32_t id = ces::Buffer::peek<uint32_t>(mbody);
    size_t off = 4;
    uint16_t klen = ces::Buffer::peek<uint16_t>(mbody + off); off += 2;
    if (off + klen + 4 > mlen) {
      sendApiReply(inst, corr_id, kApiStatusInternal); return;
    }
    std::string key(reinterpret_cast<const char*>(mbody + off), klen);
    off += klen;
    uint32_t vlen = ces::Buffer::peek<uint32_t>(mbody + off); off += 4;
    if (off + vlen > mlen) {
      sendApiReply(inst, corr_id, kApiStatusInternal); return;
    }
    auto it = inst->buckets.find(id);
    if (it == inst->buckets.end()) {
      sendApiReply(inst, corr_id, kApiStatusInternal); return;
    }
    if (klen + vlen > it->second.maxEntryBytes) {
      sendApiReply(inst, corr_id, kApiStatusInternal); return;
    }
    std::string val(reinterpret_cast<const char*>(mbody + off), vlen);
    if (!it->second.cache->tryPut(key, val)) {
      sendApiReply(inst, corr_id, kApiStatusBucketFull); return;
    }
    sendApiReply(inst, corr_id, kApiStatusOk);
    return;
  }

  // ---- ces.bucket_get(handle, key).
  //   Args: [u32 BE bucket_id][u16 BE klen][k]
  //   Reply: [u8 status][u8 found_flag][u32 BE vlen][v]
  // status is OK whether found or not; the found_flag distinguishes.
  // Internal status only on malformed args / bad handle.
  if (method == kApiMethodBucketGet) {
    if (mlen < sizeof(uint32_t) + sizeof(uint16_t)) {
      sendApiReply(inst, corr_id, kApiStatusInternal); return;
    }
    uint32_t id = ces::Buffer::peek<uint32_t>(mbody);
    size_t off = 4;
    uint16_t klen = ces::Buffer::peek<uint16_t>(mbody + off); off += 2;
    if (off + klen > mlen) {
      sendApiReply(inst, corr_id, kApiStatusInternal); return;
    }
    std::string key(reinterpret_cast<const char*>(mbody + off), klen);
    auto it = inst->buckets.find(id);
    if (it == inst->buckets.end()) {
      sendApiReply(inst, corr_id, kApiStatusInternal); return;
    }
    auto v = it->second.cache->get(key);
    ces::Bytes tail;
    if (v.has_value()) {
      tail.push_back(1);
      ces::Buffer::put<uint32_t>(tail, static_cast<uint32_t>(v->size()));
      tail.insert(tail.end(), v->begin(), v->end());
    } else {
      tail.push_back(0);
    }
    sendApiReplyWithBody(inst, corr_id, kApiStatusOk, tail);
    return;
  }

  // ---- ces.account_read(pubkey). Read-only ledger access. No fee.
  // Reply: [u8 status][i64 BE balance][u32 BE nonce]
  //        [8B last_xfer_dest][u64 BE last_xfer_amount]
  //        [u32 BE last_xfer_time].
  if (method == kApiMethodAccountRead) {
    if (mlen < 32) {
      sendApiReply(inst, corr_id, kApiStatusInternal); return;
    }
    minx::Hash key{};
    std::memcpy(key.data(), mbody, 32);
    CesServer* server = inst->owner->server_;
    if (!server) {
      sendApiReply(inst, corr_id, kApiStatusInternal); return;
    }
    auto inst_cap = inst;
    server->_l2QueryAccount(key,
      [inst_cap, corr_id](int64_t bal, uint32_t nonce,
                          HashPrefix lastDest, uint64_t lastAmount,
                          uint32_t lastTime) {
        ces::Bytes tail;
        // Cast int64 → uint64 bit-pattern preserves sign for the
        // child's 8-byte read. Account balances on the wire are
        // signed (payment accounts); ces.account_read on the Lua
        // side returns a Lua number, which is float-double — fine
        // for everyday balances, may lose precision past 2^53. The
        // dice game's bet sizes are far below that.
        ces::Buffer::put<uint64_t>(tail, static_cast<uint64_t>(bal));
        ces::Buffer::put<uint32_t>(tail, nonce);
        tail.insert(tail.end(), lastDest.begin(), lastDest.end());
        ces::Buffer::put<uint64_t>(tail, lastAmount);
        ces::Buffer::put<uint32_t>(tail, lastTime);
        sendApiReplyWithBody(inst_cap, corr_id, kApiStatusOk, tail);
      },
      instExecutor(*inst));
    return;
  }

  // ---- ces.keyname(pubkey) → the key_name registered to that key on THIS
  // server ("" if none). Reply: [u8 status][name bytes]. Read-only, no fee.
  // Lets a program gate on whether the caller holds a name.
  if (method == kApiMethodKeyName) {
    if (mlen < 32) { sendApiReply(inst, corr_id, kApiStatusInternal); return; }
    minx::Hash key{};
    std::memcpy(key.data(), mbody, 32);
    CesServer* server = inst->owner->server_;
    if (!server) { sendApiReply(inst, corr_id, kApiStatusInternal); return; }
    auto inst_cap = inst;
    server->_l2QueryKeyName(key,
      [inst_cap, corr_id](const std::string& name) {
        ces::Bytes tail(name.begin(), name.end());
        sendApiReplyWithBody(inst_cap, corr_id, kApiStatusOk, tail);
      },
      instExecutor(*inst));
    return;
  }

  // ---- ces.key_of(name): the key that has this key_name on THIS server. Args:
  // [name bytes]. Reply: [u8 status][32B key], or the status alone when no key has
  // it. Read-only, no fee.
  if (method == kApiMethodKeyOf) {
    CesServer* server = inst->owner->server_;
    if (!server) { sendApiReply(inst, corr_id, kApiStatusInternal); return; }
    minx::Hash key{};
    ces::Bytes tail;
    if (server->_l2QueryKeyNameByNameSync(
            std::string(reinterpret_cast<const char*>(mbody), mlen), key))
      tail.assign(key.begin(), key.end());
    sendApiReplyWithBody(inst, corr_id, kApiStatusOk, tail);
    return;
  }

  // ---- ces.peers() → the server's peer-table snapshot.
  //   Request: (no args)
  //   Reply body (after the u8 status): [u16 count] then per peer
  //     [32B ckey][u16 addr_len][addr][u8 flags][u16 rpc_port]
  //     flags: bit0 reachable, bit1 verified, bit2 outbound, bit3 inbound
  //   Same data as the public CES_QUERY_PEER_INFO opcode; _peerSnapshot()
  //   locks the peer-table mutex internally, so it is safe off logicStrand_.
  if (method == kApiMethodPeers) {
    CesServer* server = inst->owner->server_;
    if (!server) {
      sendApiReply(inst, corr_id, kApiStatusInternal); return;
    }
    auto peers = server->_peerSnapshot();
    // A grief-banned peer must not register to extensions: hide it from ces.peers().
    const uint64_t nowSecs = minx::getSecsSinceEpoch();
    peers.erase(std::remove_if(peers.begin(), peers.end(),
      [&](const CesServer::PeerInfo& p) {
        return p.bannedUntil != 0 && nowSecs < p.bannedUntil; }), peers.end());
    ces::Bytes body;
    ces::Buffer::put<uint16_t>(body, static_cast<uint16_t>(peers.size()));
    for (const auto& p : peers) {
      body.insert(body.end(), p.ckey.begin(), p.ckey.end());
      ces::Buffer::put<uint16_t>(
        body, static_cast<uint16_t>(p.declaredAddress.size()));
      body.insert(body.end(), p.declaredAddress.begin(),
                  p.declaredAddress.end());
      uint8_t flags = 0;
      if (p.reachable) flags |= 0x01;
      if (p.verified)  flags |= 0x02;
      if (p.outbound)  flags |= 0x04;
      if (p.inbound)   flags |= 0x08;
      body.push_back(flags);
      ces::Buffer::put<uint16_t>(body, p.rpcPort);
      // Lifetime PoW exchanged with the peer (raw units): the econ signal an
      // autopeering extension uses to tell a committed peering from a dead one.
      ces::Buffer::put<uint64_t>(body, p.totalInboundPoW);
      ces::Buffer::put<uint64_t>(body, p.totalOutboundPoW);
    }
    sendApiReplyWithBody(inst, corr_id, kApiStatusOk, body);
    return;
  }

  // ces.load(path) -> the file at kLoadablesDir/path.
  if (method == kApiMethodLoad) {
    if (mlen < 2) { sendApiReply(inst, corr_id, kApiStatusInternal); return; }
    uint16_t n = ces::Buffer::peek<uint16_t>(mbody);
    if (mlen < 2u + n) { sendApiReply(inst, corr_id, kApiStatusInternal); return; }
    std::string_view path(reinterpret_cast<const char*>(mbody + 2), n);
    CesServer* server = inst->owner->server_;
    if (!server) { sendApiReply(inst, corr_id, kApiStatusInternal); return; }
    if (!ces::isLoadablePath(path)) { sendApiReply(inst, corr_id, kApiStatusDenied); return; }
    std::error_code ec;
    const std::filesystem::path file =
      std::filesystem::path(server->_config().cesFileStoreDir) / ces::kLoadablesDir / path;
    if (!std::filesystem::is_regular_file(file, ec)) {
      sendApiReply(inst, corr_id, kApiStatusNotFound); return;
    }
    const uintmax_t size = std::filesystem::file_size(file, ec);
    if (ec) { sendApiReply(inst, corr_id, kApiStatusInternal); return; }
    if (size > ces::kLoadableMaxBytes) { sendApiReply(inst, corr_id, kApiStatusTooBig); return; }
    ces::Bytes text(static_cast<size_t>(size));
    std::ifstream f(file, std::ios::binary);
    if (!f.read(reinterpret_cast<char*>(text.data()), static_cast<std::streamsize>(size))) {
      sendApiReply(inst, corr_id, kApiStatusInternal); return;
    }
    sendApiReplyWithBody(inst, corr_id, kApiStatusOk, text);
    return;
  }

  // ces.server_info() -> the server's public stats. A CES server is a public
  // entity (only its private key is secret), so this is unguarded and read-only.
  // Generic named-KV reply: u16 nInts, [u16 klen, key, u64 val]*; then u16 nStrs,
  // [u16 klen, key, u16 vlen, val]*. Adding a stat never touches the Lua parser.
  if (method == kApiMethodServerInfo) {
    CesServer* server = inst->owner->server_;
    if (!server) { sendApiReply(inst, corr_id, kApiStatusInternal); return; }
    const CesConfig& c = server->_config();
    auto st = server->_adminStats();
    const std::pair<std::string, uint64_t> ints[] = {
      {"accounts", st.accounts}, {"assets", st.assets}, {"aliases", st.aliases},
      {"circulating", static_cast<uint64_t>(st.circulating)}, {"tx_count", st.txCount},
      {"tps", server->getTps()}, {"min_difficulty", c.minDiff},
      {"fee_tx", c.feeTx}, {"fee_query", c.feeQuery}, {"fee_account", c.feeAccount},
      {"fee_file_rent", static_cast<uint64_t>(c.feeFileRent)},
      {"file_rent_bp", server->fileHandler() ? server->fileHandler()->rentBp() : 0u},
      {"fee_file_write", static_cast<uint64_t>(c.feeFileWrite)},
      {"rpc_port", static_cast<uint64_t>(server->_rpcBoundPort())},
    };
    const std::pair<std::string, const std::string*> strs[] = {
      {"version", &c.version}, {"server_name", &c.serverName},
      {"web_gateway", &c.webGateway},
    };
    ces::Bytes body;
    ces::Buffer::put<uint16_t>(body, static_cast<uint16_t>(sizeof(ints) / sizeof(ints[0])));
    for (const auto& kv : ints) {
      ces::Buffer::put<uint16_t>(body, static_cast<uint16_t>(kv.first.size()));
      body.insert(body.end(), kv.first.begin(), kv.first.end());
      ces::Buffer::put<uint64_t>(body, kv.second);
    }
    ces::Buffer::put<uint16_t>(body, static_cast<uint16_t>(sizeof(strs) / sizeof(strs[0])));
    for (const auto& kv : strs) {
      ces::Buffer::put<uint16_t>(body, static_cast<uint16_t>(kv.first.size()));
      body.insert(body.end(), kv.first.begin(), kv.first.end());
      ces::Buffer::put<uint16_t>(body, static_cast<uint16_t>(kv.second->size()));
      body.insert(body.end(), kv.second->begin(), kv.second->end());
    }
    sendApiReplyWithBody(inst, corr_id, kApiStatusOk, body);
    return;
  }

  // ---- Peering control (privileged: /s/ programs only). The supervisor is the
  //   authority -- it gates on the instance's own source zone, so the boundary
  //   holds even if a child bypasses cesluajitd's registration-time gate.

  // ces.add_peer(pubkey, address) — establish an outbound peering.
  //   Request: [32B pubkey][address bytes]. Reply: [u8 status].
  if (method == kApiMethodPeerAdd) {
    if (!inst->privileged) {
      sendApiReply(inst, corr_id, kApiStatusDenied); return;
    }
    if (mlen <= 32 || mlen > 32 + 256) {
      sendApiReply(inst, corr_id, kApiStatusInternal); return;
    }
    CesServer* server = inst->owner->server_;
    if (!server) { sendApiReply(inst, corr_id, kApiStatusInternal); return; }
    minx::Hash ckey{};
    std::memcpy(ckey.data(), mbody, 32);
    std::string address(reinterpret_cast<const char*>(mbody + 32), mlen - 32);
    // Denied when the server does not take the peer: it is banned, or the operator
    // removed it.
    const bool added = !server->_isPeerRefused(ckey) &&
                       server->_addOutboundPeer(ckey, address, /*pinned=*/false);
    sendApiReply(inst, corr_id, added ? kApiStatusOk : kApiStatusDenied);
    return;
  }

  // ces.remove_peer(pubkey) — drop a peering.
  //   Request: [32B pubkey]. Reply: [u8 status][u8 removed].
  if (method == kApiMethodPeerRemove) {
    if (!inst->privileged) {
      sendApiReply(inst, corr_id, kApiStatusDenied); return;
    }
    if (mlen < 32) { sendApiReply(inst, corr_id, kApiStatusInternal); return; }
    CesServer* server = inst->owner->server_;
    if (!server) { sendApiReply(inst, corr_id, kApiStatusInternal); return; }
    minx::Hash ckey{};
    std::memcpy(ckey.data(), mbody, 32);
    bool removed = server->_removePeer(ckey);
    ces::Bytes body;
    body.push_back(removed ? 1 : 0);
    sendApiReplyWithBody(inst, corr_id, kApiStatusOk, body);
    return;
  }

  // ces.grief_peer(pubkey) — raise a peer's grief; the C++ side bans it at the
  //   threshold. Request: [32B pubkey]. Reply: [u8 status].
  if (method == kApiMethodPeerGrief) {
    if (!inst->privileged) {
      sendApiReply(inst, corr_id, kApiStatusDenied); return;
    }
    if (mlen < 32) { sendApiReply(inst, corr_id, kApiStatusInternal); return; }
    CesServer* server = inst->owner->server_;
    if (!server) { sendApiReply(inst, corr_id, kApiStatusInternal); return; }
    minx::Hash ckey{};
    std::memcpy(ckey.data(), mbody, 32);
    // Optional [u32 BE amount] after the pubkey; absent (older callers) => 1.
    uint32_t amount = (mlen >= 36) ? ces::Buffer::peek<uint32_t>(mbody + 32) : 1;
    server->griefPeer(ckey, amount);
    sendApiReply(inst, corr_id, kApiStatusOk);
    return;
  }

  if (method == kApiMethodPeerBan) {
    if (!inst->privileged) {
      sendApiReply(inst, corr_id, kApiStatusDenied); return;
    }
    if (mlen < 32) { sendApiReply(inst, corr_id, kApiStatusInternal); return; }
    CesServer* server = inst->owner->server_;
    if (!server) { sendApiReply(inst, corr_id, kApiStatusInternal); return; }
    minx::Hash ckey{};
    std::memcpy(ckey.data(), mbody, 32);
    server->banPeer(ckey);
    sendApiReply(inst, corr_id, kApiStatusOk);
    return;
  }

  // ces.serverSign(bytes) — sign with the server key for a privileged /s/ extension.
  //   The host applies the reserved domain tag and hashes (server.cpp), so the signed
  //   message is always SHA256(tag || bytes). Request: [bytes]. Reply: [u8 status][sig].
  if (method == kApiMethodServerSign) {
    if (!inst->privileged) {
      sendApiReply(inst, corr_id, kApiStatusDenied); return;
    }
    CesServer* server = inst->owner->server_;
    if (!server) { sendApiReply(inst, corr_id, kApiStatusInternal); return; }
    ces::Signature sig = server->serverSign(mbody, mlen);
    ces::Bytes tail(sig.begin(), sig.end());
    sendApiReplyWithBody(inst, corr_id, kApiStatusOk, tail);
    return;
  }

  // ces.set_peer_target(credits) — set the reserve-mining target the peer miner
  //   drives toward. Request: [u64 BE]. Reply: [u8 status].
  if (method == kApiMethodPeerTargetSet) {
    if (!inst->privileged) {
      sendApiReply(inst, corr_id, kApiStatusDenied); return;
    }
    if (mlen < sizeof(uint64_t)) {
      sendApiReply(inst, corr_id, kApiStatusInternal); return;
    }
    CesServer* server = inst->owner->server_;
    if (!server) { sendApiReply(inst, corr_id, kApiStatusInternal); return; }
    server->_setPeerTarget(ces::Buffer::peek<uint64_t>(mbody));
    sendApiReply(inst, corr_id, kApiStatusOk);
    return;
  }

  // ces.peer_target() — read the current reserve-mining target.
  //   Reply: [u8 status][u64 BE target].
  if (method == kApiMethodPeerTargetGet) {
    if (!inst->privileged) {
      sendApiReply(inst, corr_id, kApiStatusDenied); return;
    }
    CesServer* server = inst->owner->server_;
    if (!server) { sendApiReply(inst, corr_id, kApiStatusInternal); return; }
    ces::Bytes body;
    ces::Buffer::put<uint64_t>(body, server->_peerTarget());
    sendApiReplyWithBody(inst, corr_id, kApiStatusOk, body);
    return;
  }

  // ---- ces.authentic_asset_create(asset_id, recipient_pubkey,
  //                                  payload, days).
  //   Request: [32B asset_id][32B recipient_pubkey][u16 BE days][payload <= 178B]
  //   Reply:   [u8 status]      (CES_OK or error_code_t)
  if (method == kApiMethodAuthenticAssetCreate) {
    constexpr size_t kAuthHeaderLen =
        sizeof(minx::Hash) + ces::KEY_SIZE + sizeof(uint16_t);
    if (mlen < kAuthHeaderLen) {
      sendApiReply(inst, corr_id, kApiStatusInternal); return;
    }
    minx::Hash assetId{};
    std::memcpy(assetId.data(), mbody, 32);
    minx::Hash recipient{};
    std::memcpy(recipient.data(), mbody + 32, 32);
    const uint16_t days = std::min<uint16_t>(
      ces::Buffer::peek<uint16_t>(mbody + 64), 0x0FFF);   // 12 bits in the asset
    const uint8_t* payload = mbody + kAuthHeaderLen;
    size_t payloadLen = mlen - kAuthHeaderLen;
    if (payloadLen > AUTHENTIC_ASSET_PAYLOAD_SIZE) {
      sendApiReply(inst, corr_id, kApiStatusInternal); return;
    }

    CesServer* server = inst->owner->server_;
    if (!server) {
      sendApiReply(inst, corr_id, kApiStatusInternal); return;
    }

    // Assemble the 210-byte content: [32B programHash][payload, zero-padded].
    AssetData content{};
    std::memcpy(content.data(), inst->programHash.data(), AUTHENTIC_ASSET_HASH_SIZE);
    if (payloadLen > 0)
      std::memcpy(content.data() + AUTHENTIC_ASSET_HASH_SIZE, payload, payloadLen);

    // IMMUTABLE; not private, not asset-owned. createAsset adds the
    // standard 1-day grace and re-derives the flags from this balance.
    uint16_t balance = assetBalance(days, /*priv=*/false, /*aowned=*/false,
                                    /*immutable=*/true);

    // Origin = the file's program account.
    minx::Hash origin{};
    std::memcpy(origin.data(), inst->programPubkey.data(), 32);
    HashPrefix recipientPrefix = ces::Account::getMapKey(recipient);

    auto inst_cap = inst;
    server->createAssetAsync(
      origin, recipientPrefix, assetId, content, balance,
      [inst_cap, corr_id](uint8_t rc) {
        sendApiReply(inst_cap, corr_id, rc);
      },
      instExecutor(*inst));
    return;
  }

  // ---- File verbs. Reply tail formats are verb-specific (see each
  // case); reply status is a raw error_code_t (CES_OK = 0x00 on
  // success; any non-zero is a file-handler error, e.g.
  // FILE_NOT_FOUND=0x16, NOT_OWNER=0x0a, INSUFFICIENT_BALANCE=0x03,
  // BAD_NAME=0x18). The Lua side exposes this as the first return
  // value of ces.file_*.

  // Helper: parse [u16 BE name_len][name] starting at mbody+start.
  // Returns true with outName populated, false on malformed.
  auto parseName = [](const uint8_t* mbody, size_t mlen, size_t& off,
                      std::string& outName) -> bool {
    if (off + 2 > mlen) return false;
    uint16_t nl = ces::Buffer::peek<uint16_t>(mbody + off);
    off += 2;
    if (nl == 0 || off + nl > mlen) return false;
    outName.assign(reinterpret_cast<const char*>(mbody + off), nl);
    off += nl;
    return true;
  };

  CesServer* server = inst->owner->server_;
  if (!server) {
    sendApiReply(inst, corr_id, kApiStatusInternal); return;
  }
  auto cbEx = instExecutor(*inst);

  FileExecReq req{};
  req.ownerPubkey = inst->ownerPk;
  req.sourceName = inst->sourceName;

  size_t off = 0;
  switch (method) {
    case kApiMethodFileStat: {
      if (!parseName(mbody, mlen, off, req.name)) {
        sendApiReply(inst, corr_id, kApiStatusInternal); return;
      }
      req.verb = kFileVerbStat;
      break;
    }
    case kApiMethodFileRead: {
      if (mlen < sizeof(uint64_t) + sizeof(uint32_t)) {
        sendApiReply(inst, corr_id, kApiStatusInternal); return;
      }
      req.offset = ces::Buffer::peek<uint64_t>(mbody + off); off += 8;
      req.length = ces::Buffer::peek<uint32_t>(mbody + off); off += 4;
      if (!parseName(mbody, mlen, off, req.name)) {
        sendApiReply(inst, corr_id, kApiStatusInternal); return;
      }
      if (mlen - off >= sizeof(uint64_t))
        req.maxPricePerKb = ces::Buffer::peek<uint64_t>(mbody + off);
      req.verb = kFileVerbRead;
      break;
    }
    case kApiMethodFileWrite: {
      if (mlen < 8) {
        sendApiReply(inst, corr_id, kApiStatusInternal); return;
      }
      req.offset = ces::Buffer::peek<uint64_t>(mbody + off); off += 8;
      if (!parseName(mbody, mlen, off, req.name)) {
        sendApiReply(inst, corr_id, kApiStatusInternal); return;
      }
      if (off + 4 > mlen) {
        sendApiReply(inst, corr_id, kApiStatusInternal); return;
      }
      uint32_t blen = ces::Buffer::peek<uint32_t>(mbody + off); off += 4;
      if (off + blen > mlen) {
        sendApiReply(inst, corr_id, kApiStatusInternal); return;
      }
      req.body.assign(mbody + off, mbody + off + blen);
      off += blen;
      req.verb = kFileVerbWrite;
      break;
    }
    case kApiMethodFileAppend: {
      if (!parseName(mbody, mlen, off, req.name)) {
        sendApiReply(inst, corr_id, kApiStatusInternal); return;
      }
      if (off + 4 > mlen) {
        sendApiReply(inst, corr_id, kApiStatusInternal); return;
      }
      uint32_t blen = ces::Buffer::peek<uint32_t>(mbody + off); off += 4;
      if (off + blen > mlen) {
        sendApiReply(inst, corr_id, kApiStatusInternal); return;
      }
      req.body.assign(mbody + off, mbody + off + blen);
      off += blen;
      req.verb = kFileVerbAppend;
      break;
    }
    case kApiMethodFileCreate: {
      if (mlen < sizeof(uint64_t) + sizeof(uint64_t) + sizeof(uint64_t)) {
        sendApiReply(inst, corr_id, kApiStatusInternal); return;
      }
      req.size           = ces::Buffer::peek<uint64_t>(mbody + off); off += 8;
      req.pricePerKb     = ces::Buffer::peek<uint64_t>(mbody + off); off += 8;
      req.initialDeposit = ces::Buffer::peek<uint64_t>(mbody + off); off += 8;
      if (!parseName(mbody, mlen, off, req.name)) {
        sendApiReply(inst, corr_id, kApiStatusInternal); return;
      }
      req.verb = kFileVerbCreate;
      break;
    }
    case kApiMethodFileDeposit:
    case kApiMethodFileWithdraw: {
      if (mlen < 8) {
        sendApiReply(inst, corr_id, kApiStatusInternal); return;
      }
      req.amount = ces::Buffer::peek<uint64_t>(mbody + off); off += 8;
      if (!parseName(mbody, mlen, off, req.name)) {
        sendApiReply(inst, corr_id, kApiStatusInternal); return;
      }
      req.verb = (method == kApiMethodFileDeposit)
        ? kFileVerbDeposit : kFileVerbWithdraw;
      break;
    }
    case kApiMethodFileSetPrice: {
      if (mlen < 8) {
        sendApiReply(inst, corr_id, kApiStatusInternal); return;
      }
      req.pricePerKb = ces::Buffer::peek<uint64_t>(mbody + off); off += 8;
      if (!parseName(mbody, mlen, off, req.name)) {
        sendApiReply(inst, corr_id, kApiStatusInternal); return;
      }
      req.verb = kFileVerbSetPrice;
      break;
    }
    case kApiMethodFileDelete: {
      if (!parseName(mbody, mlen, off, req.name)) {
        sendApiReply(inst, corr_id, kApiStatusInternal); return;
      }
      req.verb = kFileVerbDelete;
      break;
    }
    case kApiMethodFileResize: {
      if (mlen < 8) {
        sendApiReply(inst, corr_id, kApiStatusInternal); return;
      }
      req.size = ces::Buffer::peek<uint64_t>(mbody + off); off += 8;
      if (!parseName(mbody, mlen, off, req.name)) {
        sendApiReply(inst, corr_id, kApiStatusInternal); return;
      }
      req.verb = kFileVerbResize;
      break;
    }
    case kApiMethodKvCreate: {
      // [u16 namelen][name]. A store has no balance and no read price.
      if (!parseName(mbody, mlen, off, req.name)) {
        sendApiReply(inst, corr_id, kApiStatusInternal); return;
      }
      req.verb = kFileVerbKvCreate;
      break;
    }
    case kApiMethodKvPut: {
      // [u64 deposit][u16 keylen][key][u32 vallen][value][u16 namelen][name]
      if (mlen < sizeof(uint64_t)) {
        sendApiReply(inst, corr_id, kApiStatusInternal); return;
      }
      req.amount = ces::Buffer::peek<uint64_t>(mbody + off); off += 8;
      std::string keyStr;
      if (!parseName(mbody, mlen, off, keyStr)) {
        sendApiReply(inst, corr_id, kApiStatusInternal); return;
      }
      req.key.assign(keyStr.begin(), keyStr.end());
      if (off + 4 > mlen) {
        sendApiReply(inst, corr_id, kApiStatusInternal); return;
      }
      uint32_t vlen = ces::Buffer::peek<uint32_t>(mbody + off); off += 4;
      if (off + vlen > mlen) {
        sendApiReply(inst, corr_id, kApiStatusInternal); return;
      }
      req.value.assign(mbody + off, mbody + off + vlen); off += vlen;
      if (!parseName(mbody, mlen, off, req.name)) {
        sendApiReply(inst, corr_id, kApiStatusInternal); return;
      }
      req.verb = kFileVerbKvPut;
      break;
    }
    case kApiMethodKvDeposit: {
      // [u64 amount][u16 keylen][key][u16 namelen][name]
      if (mlen < sizeof(uint64_t)) {
        sendApiReply(inst, corr_id, kApiStatusInternal); return;
      }
      req.amount = ces::Buffer::peek<uint64_t>(mbody + off); off += 8;
      std::string keyStr;
      if (!parseName(mbody, mlen, off, keyStr)) {
        sendApiReply(inst, corr_id, kApiStatusInternal); return;
      }
      req.key.assign(keyStr.begin(), keyStr.end());
      if (!parseName(mbody, mlen, off, req.name)) {
        sendApiReply(inst, corr_id, kApiStatusInternal); return;
      }
      req.verb = kFileVerbKvDeposit;
      break;
    }
    case kApiMethodKvGet:
    case kApiMethodKvStat:
    case kApiMethodKvErase: {
      // [u16 keylen][key][u16 namelen][name]
      std::string keyStr;
      if (!parseName(mbody, mlen, off, keyStr)) {
        sendApiReply(inst, corr_id, kApiStatusInternal); return;
      }
      req.key.assign(keyStr.begin(), keyStr.end());
      if (!parseName(mbody, mlen, off, req.name)) {
        sendApiReply(inst, corr_id, kApiStatusInternal); return;
      }
      req.verb = (method == kApiMethodKvGet)    ? kFileVerbKvGet
                 : (method == kApiMethodKvStat) ? kFileVerbKvStat
                                                : kFileVerbKvErase;
      break;
    }
    case kApiMethodKvIter: {
      // [u16 namelen][name]
      if (!parseName(mbody, mlen, off, req.name)) {
        sendApiReply(inst, corr_id, kApiStatusInternal); return;
      }
      req.verb = kFileVerbKvIter;
      req.amount = kIpcMaxFrameLen - 64;   // what the reply can hold (kMaxReplyTail)
      break;
    }
    case kApiMethodKvRange: {
      // [u16 lo_len][lo][u16 hi_len][hi][u64 limit][u16 namelen][name]
      // lo/hi may be empty (start/end of store), so parse lengths inline.
      auto parseOptBytes = [&](ces::Bytes& outB) -> bool {
        if (off + 2 > mlen) return false;
        uint16_t bl = ces::Buffer::peek<uint16_t>(mbody + off); off += 2;
        if (off + bl > mlen) return false;
        outB.assign(mbody + off, mbody + off + bl); off += bl;
        return true;
      };
      if (!parseOptBytes(req.rangeLo) || !parseOptBytes(req.rangeHi) ||
          off + 8 > mlen) {
        sendApiReply(inst, corr_id, kApiStatusInternal); return;
      }
      req.amount = ces::Buffer::peek<uint64_t>(mbody + off); off += 8;
      // Cap IPC range payload to 1 MiB so the serialized reply always fits
      // inside kIpcMaxFrameLen (2 MiB) without triggering frame drop/teardown.
      constexpr uint64_t kIpcKvRangeMaxBytes = 1024ULL * 1024;
      if (req.amount == 0 || req.amount > kIpcKvRangeMaxBytes)
        req.amount = kIpcKvRangeMaxBytes;
      // An entry takes some 200 bytes of the Lua heap besides its key and value.
      // A part takes at most a quarter of the heap of an isolate.
      if (inst->worker) {
        const uint64_t share = inst->heapMax / 4;
        req.amount = std::min(req.amount, share);
        req.maxEntries = static_cast<uint32_t>(share / 200);
      }
      if (!parseName(mbody, mlen, off, req.name)) {
        sendApiReply(inst, corr_id, kApiStatusInternal); return;
      }
      req.verb = kFileVerbKvRange;
      break;
    }
    default:
      sendApiReply(inst, corr_id, kApiStatusInternal); return;
  }

  // Dispatch to the in-process file primitive. Callback builds the
  // method-specific reply tail (only on OK) and sends API_REPLY.
  uint16_t saved_method = method;
  auto inst_cap = inst;
  FileHandler* fh = server->fileHandler();
  if (!fh) { sendApiReply(inst, corr_id, kApiStatusInternal); return; }
  fh->exec(req,
    [inst_cap, corr_id, saved_method](FileExecResp resp) {
      if (resp.status != CES_OK) {
        sendApiReply(inst_cap, corr_id, resp.status);
        return;
      }
      ces::Bytes tail;
      switch (saved_method) {
        case kApiMethodFileStat: {
          tail.insert(tail.end(),
            resp.ownerPubkey.begin(), resp.ownerPubkey.end());
          ces::Buffer::put<uint64_t>(tail, resp.fileBalance);
          ces::Buffer::put<uint64_t>(tail, resp.pricePerKb);
          ces::Buffer::put<uint64_t>(tail, resp.size);
          ces::Buffer::put<uint64_t>(tail, resp.createdUs);
          ces::Buffer::put<uint64_t>(tail, resp.modifiedUs);
          break;
        }
        case kApiMethodFileRead: {
          ces::Buffer::put<uint32_t>(tail, static_cast<uint32_t>(resp.data.size()));
          tail.insert(tail.end(), resp.data.begin(), resp.data.end());
          break;
        }
        case kApiMethodFileCreate:
        case kApiMethodFileWrite:
        case kApiMethodFileDeposit:
        case kApiMethodFileWithdraw: {
          ces::Buffer::put<uint64_t>(tail, resp.fileBalance);
          break;
        }
        case kApiMethodFileSetPrice: {
          ces::Buffer::put<uint64_t>(tail, resp.pricePerKb);
          break;
        }
        case kApiMethodFileDelete: {
          ces::Buffer::put<uint64_t>(tail, resp.refunded);
          break;
        }
        case kApiMethodFileAppend:
        case kApiMethodFileResize: {
          ces::Buffer::put<uint64_t>(tail, resp.fileBalance);
          ces::Buffer::put<uint64_t>(tail, resp.size);
          break;
        }
        case kApiMethodKvPut: {
          ces::Buffer::put<uint64_t>(tail, resp.fileBalance);
          ces::Buffer::put<uint64_t>(tail, resp.size);
          break;
        }
        case kApiMethodKvGet: {
          tail.push_back(resp.found ? 1 : 0);
          ces::Buffer::put<uint32_t>(tail,
            static_cast<uint32_t>(resp.value.size()));
          tail.insert(tail.end(), resp.value.begin(), resp.value.end());
          break;
        }
        case kApiMethodKvStat: {
          tail.push_back(resp.found ? 1 : 0);
          ces::Buffer::put<uint64_t>(tail, resp.size);
          ces::Buffer::put<uint64_t>(tail, resp.fileBalance);
          ces::Buffer::put<uint64_t>(tail, resp.ttlSecs);
          tail.insert(tail.end(),
            resp.ownerPubkey.begin(), resp.ownerPubkey.end());
          break;
        }
        case kApiMethodKvErase: {
          ces::Buffer::put<uint64_t>(tail, resp.size);
          break;
        }
        case kApiMethodKvDeposit: {
          ces::Buffer::put<uint64_t>(tail, resp.fileBalance);
          break;
        }
        case kApiMethodKvRange: {
          constexpr size_t kMaxReplyTail = kIpcMaxFrameLen - 64;
          if (2 + resp.rangeEnd.size() + 4 > kMaxReplyTail) {
            sendApiReply(inst_cap, corr_id, kApiStatusTooBig);
            return;
          }
          ces::Buffer::put<uint16_t>(tail,
            static_cast<uint16_t>(resp.rangeEnd.size()));
          tail.insert(tail.end(), resp.rangeEnd.begin(), resp.rangeEnd.end());
          ces::Buffer::put<uint32_t>(tail,
            static_cast<uint32_t>(resp.keys.size()));
          for (size_t i = 0; i < resp.keys.size(); ++i) {
            size_t add = 2 + resp.keys[i].size() + 4 + resp.values[i].size();
            if (tail.size() + add > kMaxReplyTail) {
              sendApiReply(inst_cap, corr_id, kApiStatusTooBig);
              return;
            }
            ces::Buffer::put<uint16_t>(tail,
              static_cast<uint16_t>(resp.keys[i].size()));
            tail.insert(tail.end(), resp.keys[i].begin(), resp.keys[i].end());
            ces::Buffer::put<uint32_t>(tail,
              static_cast<uint32_t>(resp.values[i].size()));
            tail.insert(tail.end(), resp.values[i].begin(), resp.values[i].end());
          }
          break;
        }
        case kApiMethodKvIter: {
          constexpr size_t kMaxReplyTail = kIpcMaxFrameLen - 64;
          ces::Buffer::put<uint32_t>(tail,
            static_cast<uint32_t>(resp.keys.size()));
          for (const auto& k : resp.keys) {
            if (tail.size() + 2 + k.size() > kMaxReplyTail) {
              sendApiReply(inst_cap, corr_id, kApiStatusTooBig);
              return;
            }
            ces::Buffer::put<uint16_t>(tail,
              static_cast<uint16_t>(k.size()));
            tail.insert(tail.end(), k.begin(), k.end());
          }
          break;
        }
        default: break;
      }
      sendApiReplyWithBody(inst_cap, corr_id, resp.status, tail);
    }, cbEx);
}

// The source goes to the child in one bootstrap frame, with less than 4 KiB of
// other fields. So a larger file never runs.
bool sourceFitsFrame(const CesConfig& cfg, const std::string& name) {
  std::error_code ec;
  const uintmax_t n = std::filesystem::file_size(
    std::filesystem::path(cfg.cesFileStoreDir) / name.substr(1), ec);
  return !ec && n <= kIpcMaxFrameLen - 4096;
}

// The price of one byte of a bucket for a day. A price for a second can be 1 raw or less,
// and then the discount would round it to 0.
int64_t bucketFeePerByteDay(const CesConfig& cfg) {
  constexpr int64_t kDay = 86'400;
  if (cfg.feeBucketByteSec < 0) return cfg.feeComputeRssByteDay;
  return std::min(cfg.feeBucketByteSec, std::numeric_limits<int64_t>::max() / kDay) * kDay;
}

// Read the Lua source from disk for a source-file path (e.g.
// /h/<hex>/echo.lua). Returns empty vector on any failure. The
// handler is the caller; it already validated that the file exists
// via the file handler's readOwnerAndBalance.
ces::Bytes readSourceBytes(const CesConfig& cfg,
                                     const std::string& name) {
  if (!sourceFitsFrame(cfg, name)) return {};
  auto p = std::filesystem::path(cfg.cesFileStoreDir) /
           name.substr(1);   // name is "/h/..."; drop the leading /
  std::ifstream f(p, std::ios::binary);
  if (!f) return {};
  ces::Bytes out(
    (std::istreambuf_iterator<char>(f)),
    std::istreambuf_iterator<char>());
  return out;
}

// The identity of a program that runs `code` as `name`: sha256(code || name).
std::array<uint8_t, 32> programIdentityHash(const ces::Bytes& code,
                                            const std::string& name) {
  ces::Bytes in;
  in.reserve(code.size() + name.size());
  in.insert(in.end(), code.begin(), code.end());
  in.insert(in.end(), name.begin(), name.end());
  const minx::Hash h = ces::sha256(in.data(), in.size());
  std::array<uint8_t, 32> out{};
  std::memcpy(out.data(), h.data(), out.size());
  return out;
}

// ---------------------------------------------------------------------------
// Verb dispatch — the signed-request loop lives in the CesPlex framework
// (cesPlexServe / CesPlexRequest, see cesplex/mux.h). ReqCtx aliases
// the framework request so the dispatchers below need no changes; the
// thin senders forward to its respond/error helpers.
// ---------------------------------------------------------------------------

using ReqCtx = ces::CesPlexRequest;

// The CesPlex bus is host-generic (it knows only CesPlexHost). builtin:compute
// is a CES core feature, so its host is always the CesServer — recover the
// concrete server for the ledger-facing calls below.
inline CesServer* reqServer(const std::shared_ptr<ReqCtx>& ctx) {
  return static_cast<CesServer*>(ctx->host);
}

inline void sendResponseAndLoop(std::shared_ptr<ReqCtx> ctx, uint8_t status,
                                ces::Bytes preamble) {
  ctx->respond(status, std::move(preamble));
}
inline void sendErrorAndLoop(std::shared_ptr<ReqCtx> ctx, uint8_t status) {
  ctx->error(status);
}

// Verb dispatch forward decls.
void dispatchLaunch        (std::shared_ptr<ReqCtx> ctx, ces::Bytes pre);
void dispatchKill          (std::shared_ptr<ReqCtx> ctx, ces::Bytes pre);
void dispatchList          (std::shared_ptr<ReqCtx> ctx, ces::Bytes pre);
void dispatchStat          (std::shared_ptr<ReqCtx> ctx, ces::Bytes pre);
void dispatchInstances     (std::shared_ptr<ReqCtx> ctx, ces::Bytes pre);
void dispatchCall          (std::shared_ptr<ReqCtx> ctx, ces::Bytes pre);
void dispatchResolve       (std::shared_ptr<ReqCtx> ctx, ces::Bytes pre);
void dispatchServiceCreate (std::shared_ptr<ReqCtx> ctx, ces::Bytes pre);
void dispatchServiceUpdate (std::shared_ptr<ReqCtx> ctx, ces::Bytes pre);
void dispatchServiceStart  (std::shared_ptr<ReqCtx> ctx, ces::Bytes pre);
void dispatchServiceStop   (std::shared_ptr<ReqCtx> ctx, ces::Bytes pre);
void dispatchServiceList   (std::shared_ptr<ReqCtx> ctx, ces::Bytes pre);
void dispatchServiceDestroy(std::shared_ptr<ReqCtx> ctx, ces::Bytes pre);
void dispatchCallByName    (std::shared_ptr<ReqCtx> ctx, ces::Bytes pre);

// ---------------------------------------------------------------------------
// Helper: compute slot-fee window in credits.
// ---------------------------------------------------------------------------

uint64_t slotFeePerSec(const CesConfig& cfg) {
  int64_t s = cfg.feeComputeSlotSec;
  if (s <= 0) {
    // Derive: rent on a nominal 1 KB file per second.
    // feeFileRent is credits per (byte × day). Seconds-per-day = 86400.
    // result = feeFileRent * 1024 / 86400, floored to >= 1.
    int64_t rent = cfg.feeFileRent;
    if (rent <= 0) rent = 1;
    int64_t v = (rent * 1024) / 86'400;
    if (v < 1) v = 1;
    return static_cast<uint64_t>(v);
  }
  return static_cast<uint64_t>(s);
}

uint64_t serviceWakeUpfront(const CesServer* server, const ServiceMeta& meta) {
  if (isServerZone(meta.path)) return 0;
  const auto& cfg = server->_config();
  const uint64_t slot =
      server->discountFee(FeeKind::ComputeSlot, slotFeePerSec(cfg));
  const uint64_t upfrontSecs =
      (meta.wakePolicy == static_cast<uint8_t>(ServiceWakePolicy::WakeOnCall))
          ? kServiceWakeUpfrontSeconds
          : kUpfrontSeconds;
  return slot * upfrontSecs;
}

bool serviceHasWakeFunds(const CesServer* server, const FileHandler* fh,
                         const ServiceMeta& meta) {
  if (isServerZone(meta.path)) return true;
  const uint64_t upfront = serviceWakeUpfront(server, meta);
  return meta.balance >= upfront &&
         meta.balance - upfront >= fh->serviceComputeReserve();
}

// ---------------------------------------------------------------------------
// LAUNCH
// ---------------------------------------------------------------------------

// In-flight LAUNCH accept state. Held by shared_ptr so the async_accept
// completion and the deadline timer share one `finished` guard —
// whichever fires first wins, the other no-ops. Everything runs on
// rpcTaskIO_, so the bool needs no atomic.
struct LaunchAccept {
  std::shared_ptr<Instance> inst;
  std::shared_ptr<UnixAcceptor> acceptor;
  std::shared_ptr<UnixSocket> peer;
  std::shared_ptr<boost::asio::steady_timer> timer;
  ces::Bytes src;
  std::function<void(uint64_t)> done;
  uint64_t now = 0;
  uint64_t upfront = 0;
  bool finished = false;
  std::shared_ptr<LaunchSlot> slot;
  std::shared_ptr<PortLease> portLease;
  std::shared_ptr<PortLease> rpcPortLease;
};

// End a start whose process does not get the program. The executor can hold `st`
// longer than the handler lives, so nothing in it may use the handler after this.
void failStart(const std::shared_ptr<LaunchAccept>& st) {
  if (st->finished) return;
  st->finished = true;
  ComputeHandler& H = *st->inst->owner;
  H.startsInFlight_.erase(st->inst->pid);
  boost::system::error_code ec;
  st->timer->cancel();
  st->acceptor->close(ec);
  endProcess(H, st->inst->ospid);
  teardownInstance(*st->inst);
  st->slot.reset();
  st->portLease.reset();
  st->rpcPortLease.reset();
  auto done = std::move(st->done);
  done(0);
}

// Strand-only (rpcTaskIO_). Allocate a fresh instance, spawn the child
// binary, and asynchronously await its connect-back on the per-instance
// Unix socket. On success: register in instances_, send the bootstrap
// frame, arm the IPC reader, invoke `done(id)`. On any failure:
// `done(0)` after tearing down whatever was allocated.
//
// The connect-back is awaited via async_accept bounded by an
// acceptTimeout_ timer: it must NEVER block rpcTaskIO_, which also
// drives every other CesPlex channel, ChannelMeter, and the
// supervisor.
//
// Caller has already validated source-file existence + ownership and
// (if applicable) debited the upfront commitment fee from file_balance.
// `upfront` is recorded on the Instance for visibility, not debited
// here. `now` is the instance's birth wall-clock and the start of its
// first billing tick.
struct SpawnServiceOpts {
  bool isService = false;
  std::string codePath;
  std::array<uint8_t, 32> codeSha256{};
  ces::Bytes preloadedSrc;
  uint8_t wakePolicy = 0;
  uint32_t idleSleepS = 0;
  uint8_t tier = 0;
  uint64_t memMax = 0;
};

void allocateAndSpawnInstance(
    CesServer* server, const std::string& name,
    const std::array<uint8_t, 32>& ownerPk,
    uint64_t upfront, uint64_t now, bool internal,
    std::shared_ptr<LaunchSlot> slot,
    std::shared_ptr<PortLease> portLease,
    std::shared_ptr<PortLease> rpcPortLease,
    std::function<void(uint64_t pid)> done,
    const SpawnServiceOpts* svcOpts = nullptr) {
  const auto& cfg = server->_config();

  auto workDir = resolveWorkDir(cfg);
  std::error_code ec;
  std::filesystem::create_directories(workDir, ec);

  // Read the source's program-account keypair from its sidecar.
  std::array<uint8_t, 32> programPubkey{};
  std::array<uint8_t, 32> programPrivkey{};
  fhReadProgramPubkey(server, name, programPubkey);
  fhReadProgramPrivkey(server, name, programPrivkey);

  ComputeHandler* H = server->computeHandler();
  uint64_t pid = H->nextPid_++;
  auto inst = std::make_shared<Instance>();
  inst->owner = H;
  inst->pid = pid;
  inst->sourceName = name;
  inst->codePath = (svcOpts && !svcOpts->codePath.empty()) ? svcOpts->codePath : name;
  inst->isService = (svcOpts && svcOpts->isService);
  inst->privileged = isServerZone(inst->sourceName) && isServerZone(inst->codePath);
  if (svcOpts) {
    inst->codeSha256 = svcOpts->codeSha256;
    inst->wakePolicy = svcOpts->wakePolicy;
    inst->idleSleepS = svcOpts->idleSleepS;
    inst->tier = svcOpts->tier;
    inst->memMax = svcOpts->memMax;
  }
  inst->lastActiveUs = now;
  inst->lastDebitFlushUs = monoMicros();
  {
    std::array<uint8_t, 32> tmpOwner{};
    uint64_t bal = 0;
    if (fhReadOwnerAndBalance(server, name, tmpOwner, bal))
      inst->lastKnownBalance = bal;
  }
  inst->ownerPk = ownerPk;
  inst->programPubkey = programPubkey;
  inst->programPrivkey = programPrivkey;
  inst->progPrefix = progPrefixOf(name);
  inst->socketPath = instanceSocketPath(cfg, pid).string();
  inst->upfrontDeposit = upfront;
  inst->internalLaunch = internal;

  // Slurp the Lua source before the socket exists, because a read can throw.
  // For Compute Services use the already SHA-256-verified preloaded code
  // bytes from service_code_path.
  ces::Bytes srcBytes;
  if (svcOpts && !svcOpts->preloadedSrc.empty()) {
    srcBytes = svcOpts->preloadedSrc;
  } else {
    srcBytes = readSourceBytes(cfg, inst->codePath);
    if (!srcBytes.empty()) {
      minx::Hash h = ces::sha256(srcBytes.data(), srcBytes.size());
      std::memcpy(inst->codeSha256.data(), h.data(), 32);
    }
  }
  if (srcBytes.empty()) {
    LOGWARNING << "source read failed" << SVAR(inst->codePath);
    teardownInstance(*inst);
    done(0);
    return;
  }
  inst->programHash = programIdentityHash(srcBytes, inst->sourceName);

  int lfd = createListenSocket(inst->socketPath);
  if (lfd < 0) {
    LOGWARNING << "socket create failed" << VAR(lfd);
    done(0);
    return;
  }

  // The limit counts the address space of the runtime too. Below this floor the
  // process ends before the first line of the program.
  constexpr uint64_t kMinProcessMem = 64ULL * 1024 * 1024;
  const uint64_t procMemMax =
    inst->memMax > 0 ? std::min(std::max(inst->memMax, kMinProcessMem),
                                cfg.computeProcessMemMax)
                     : cfg.computeProcessMemMax;
  pid_t ospid = spawnChild(cfg.cesComputeChildBinary,
                           inst->socketPath,
                           cfg.cesComputeUser,
                           procMemMax,
                           cfg.computeClientPoolSize);
  if (ospid <= 0) {
    LOGWARNING << "spawn failed"
               << VAR(ospid) << SVAR(cfg.cesComputeChildBinary);
    ::close(lfd);
    teardownInstance(*inst);
    done(0);
    return;
  }
  inst->ospid = ospid;
  applyChildProcessContainment(*H, ospid);

  auto io = server->_rpcTaskIOExecutor();
  auto st = std::make_shared<LaunchAccept>();
  st->inst = inst;
  st->acceptor = std::make_shared<UnixAcceptor>(io);
  st->peer = std::make_shared<UnixSocket>(io);
  st->timer = std::make_shared<boost::asio::steady_timer>(io);
  st->src = std::move(srcBytes);
  st->done = std::move(done);
  st->now = now;
  st->upfront = upfront;
  st->slot = std::move(slot);
  st->portLease = std::move(portLease);
  st->rpcPortLease = std::move(rpcPortLease);

  // Adopt the listen fd into the acceptor — it now owns + closes it.
  boost::system::error_code aec;
  st->acceptor->assign(boost::asio::local::stream_protocol(), lfd, aec);
  if (aec) {
    LOGWARNING << "acceptor assign failed"
               << SVAR(aec.message());
    ::close(lfd);
    failStart(st);
    return;
  }
  H->startsInFlight_[pid] = [st] { failStart(st); };

  // Deadline: the child must connect back within acceptTimeout_. On
  // expiry, abort the accept, reap the child, tear the instance down.
  st->timer->expires_after(H->acceptTimeout_);
  st->timer->async_wait([st](const boost::system::error_code& tec) {
    if (tec || st->finished) return;
    LOGWARNING << "accept timed out" << VAR(st->inst->pid);
    failStart(st);
  });

  // Async accept the child's connect-back. Never blocks the strand.
  st->acceptor->async_accept(
    *st->peer,
    [st](const boost::system::error_code& cec) {
      if (st->finished) return;
      if (cec) {
        LOGWARNING << "accept failed" << SVAR(cec.message());
        failStart(st);
        return;
      }
      st->finished = true;
      boost::system::error_code ig;
      st->timer->cancel();
      st->acceptor->close(ig);
      auto inst = st->inst;
      ComputeHandler& H = *inst->owner;
      H.startsInFlight_.erase(inst->pid);
      inst->peer = st->peer;
      inst->startedAtUs = st->now;
      inst->lastTickUs = inst->lastSampleUs = monoMicros();
      inst->lastCpuTicks = 0;

      // Commit the reserved port to the instance: killByPid now
      // owns freeing it, so the lease must not also free it on drop.
      inst->clientPort = st->portLease->port;
      st->portLease->commit();
      inst->rpcPort = st->rpcPortLease->port;
      st->rpcPortLease->commit();

      H.instances_[inst->pid] = inst;
      H.byPrefix_[inst->progPrefix].insert(inst->pid);
      H.byName_[inst->sourceName].insert(inst->pid);
      H.launchingUntil_.erase(inst->sourceName);  // registered; byName_ now dedups
      // Make this program's account a gossip sink target.
      if (CesServer* sv = H.server_)
        sv->registerSinkTarget(inst->programPubkey);
      // Registered in instances_ now — drop the launch-slot reservation
      // so it isn't double-counted against the cap.
      st->slot.reset();

      // Bootstrap the child with its Lua source + identity (incl. the
      // assigned client port), then arm the IPC reader loop.
      sendBootstrapFrame(inst, st->src.data(), st->src.size());
      startIpcReader(inst);

      LOGINFO << "launched"
              << VAR(inst->pid) << SVAR(inst->sourceName)
              << VAR(inst->ospid) << VAR(st->upfront);
      if (inst->sourceName.rfind("/s/", 0) == 0) regenerateInstanceCatalog(H);
      st->done(inst->pid);
    });
}

// ---------------------------------------------------------------------------
// Cgroup v2 pool containment & oom_score_adj (Linux, best-effort)
// ---------------------------------------------------------------------------

uint64_t readHostMemTotalBytes() {
  std::ifstream f("/proc/meminfo");
  std::string key;
  uint64_t kb = 0;
  std::string unit;
  while (f >> key >> kb >> unit) {
    if (key == "MemTotal:") return kb * 1024ULL;
  }
  return 0;
}

bool writeTextFile(const std::string& path, const std::string& content) {
  int fd = ::open(path.c_str(), O_WRONLY | O_CLOEXEC);
  if (fd < 0) return false;
  ssize_t w = ::write(fd, content.data(), content.size());
  ::close(fd);
  return w == static_cast<ssize_t>(content.size());
}

void initComputeCgroup(ComputeHandler& H) {
  const auto& cfg = H.server_->_config();
  uint64_t budget = cfg.computeMemBudget;
  if (budget == 0) {
    uint64_t hostMem = readHostMemTotalBytes();
    budget = (hostMem > 0) ? (hostMem / 2) : (512ULL * 1024 * 1024);
  }
  H.effectiveMemBudgetBytes_ = budget;

  // Locate current cgroup v2 unified path from /proc/self/cgroup ("0::<path>").
  std::string selfCg;
  {
    std::ifstream f("/proc/self/cgroup");
    std::string line;
    while (std::getline(f, line)) {
      if (line.rfind("0::", 0) == 0) {
        selfCg = line.substr(3);
        break;
      }
    }
  }
  if (selfCg.empty()) {
    LOGWARNING << "compute cgroup v2 containment inactive (cgroup v2 not detected); "
                  "relying on per-isolate allocator limits + oom_score_adj";
    return;
  }
  std::filesystem::path cgRoot("/sys/fs/cgroup");
  std::filesystem::path base = cgRoot;
  if (selfCg != "/") {
    std::string rel = (selfCg[0] == '/') ? selfCg.substr(1) : selfCg;
    base /= rel;
  }

  auto pruneStaleCgroups = [](const std::filesystem::path& parent) {
    std::error_code ec;
    for (auto it = std::filesystem::directory_iterator(parent, ec);
         !ec && it != std::filesystem::directory_iterator(); it.increment(ec)) {
      if (!it->is_directory(ec)) continue;
      std::string fn = it->path().filename().string();
      if (fn.rfind("ces.compute.", 0) != 0) continue;
      size_t dot = fn.find('.', 12);
      if (dot == std::string::npos || dot <= 12) continue;
      long deadPid = std::strtol(fn.substr(12, dot - 12).c_str(), nullptr, 10);
      if (deadPid > 0 && ::kill(static_cast<pid_t>(deadPid), 0) < 0 && errno == ESRCH) {
        std::filesystem::remove(it->path(), ec);
      }
    }
  };

  std::ostringstream tag;
  tag << "ces.compute." << ::getpid() << "." << std::hex
      << reinterpret_cast<uintptr_t>(&H);
  const std::string dirName = tag.str();
  uint64_t highBytes = (budget * 85ULL) / 100ULL;

  // Try creating the child cgroup under our own cgroup first; if Linux's
  // "no internal processes" rule blocks subtree_control on a non-root leaf
  // holding our PID, also try creating a sibling under base.parent_path().
  std::vector<std::filesystem::path> candidates = { base };
  auto parent = base.parent_path();
  if (!parent.empty() && parent != base &&
      parent.string().rfind(cgRoot.string(), 0) == 0) {
    candidates.push_back(parent);
  }

  for (const auto& candBase : candidates) {
    // Only prune stale directories under our own cgroup base (never across a
    // shared parent slice where other PID namespaces might coexist).
    if (candBase == base) pruneStaleCgroups(candBase);
    (void)writeTextFile((candBase / "cgroup.subtree_control").string(), "+memory +cpu\n");
    auto cgDir = candBase / dirName;
    std::error_code ec;
    if (!std::filesystem::create_directory(cgDir, ec) &&
        !std::filesystem::is_directory(cgDir, ec)) {
      continue;
    }
    if (!writeTextFile((cgDir / "memory.max").string(),
                       std::to_string(budget) + "\n")) {
      std::filesystem::remove(cgDir, ec);
      continue;
    }
    (void)writeTextFile((cgDir / "memory.high").string(),
                        std::to_string(highBytes) + "\n");
    if (cfg.computeCpuBudgetPct > 0) {
      uint64_t ncpus = std::max<uint64_t>(1, std::thread::hardware_concurrency());
      uint64_t quotaUs = (uint64_t(cfg.computeCpuBudgetPct) * ncpus * 100000ULL) / 100ULL;
      if (quotaUs < 1000) quotaUs = 1000;
      (void)writeTextFile((cgDir / "cpu.max").string(),
                          std::to_string(quotaUs) + " 100000\n");
    }
    H.cgroupPath_ = cgDir.string();
    H.cgroupActive_.store(true, std::memory_order_relaxed);
    LOGINFO << "compute cgroup v2 active"
            << SVAR(H.cgroupPath_) << VAR(budget) << VAR(highBytes)
            << VAR(cfg.computeCpuBudgetPct);
    return;
  }

  LOGWARNING << "compute cgroup v2 containment inactive (non-delegated cgroup or "
                "missing permissions); relying on per-isolate allocator limits + oom_score_adj"
             << SVAR(base.string());
}

void applyChildProcessContainment(const ComputeHandler& H, pid_t ospid) {
  if (ospid <= 0) return;
  if (!H.cgroupPath_.empty()) {
    (void)writeTextFile(H.cgroupPath_ + "/cgroup.procs",
                        std::to_string(ospid) + "\n");
  }
  // Bias the Linux OOM killer to sacrifice L2 compute processes before ces L1.
  (void)writeTextFile("/proc/" + std::to_string(ospid) + "/oom_score_adj",
                      "500\n");
}

void cleanupComputeCgroup(ComputeHandler& H) {
  if (H.cgroupPath_.empty()) return;
  H.cgroupActive_.store(false, std::memory_order_relaxed);
  std::error_code ec;
  std::filesystem::remove(H.cgroupPath_, ec);
  H.cgroupPath_.clear();
}

// ---------------------------------------------------------------------------
// Multi-isolate cesluaworkerd shard pool (Phase 2)
// ---------------------------------------------------------------------------

std::string resolveWorkerBinaryPath(const CesConfig& cfg) {
  auto isExec = [](const std::filesystem::path& p) {
    std::error_code ec;
    return std::filesystem::exists(p, ec) && !std::filesystem::is_directory(p, ec) &&
           ::access(p.c_str(), X_OK) == 0;
  };
  // If child binary is explicitly set to the no-Lua test mock, do not divert
  // micro services onto cesluaworkerd unless computeWorkerCount was explicitly set.
  if (cfg.computeWorkerCount == 0 &&
      cfg.cesComputeChildBinary.find("cescompmockd") != std::string::npos) {
    return {};
  }
  const std::string& wbin = cfg.cesComputeWorkerBinary;
  if (wbin.empty()) return {};
  if (wbin.find('/') != std::string::npos) {
    return isExec(wbin) ? wbin : std::string{};
  }
  // 1. Sibling of cesComputeChildBinary (covers tests & build dirs).
  if (cfg.cesComputeChildBinary.find('/') != std::string::npos) {
    auto sib = std::filesystem::path(cfg.cesComputeChildBinary).parent_path() / wbin;
    if (isExec(sib)) return sib.string();
  }
  // 2. Sibling of /proc/self/exe (covers installed ces + cesluaworkerd).
  {
    char exePath[4096];
    ssize_t n = ::readlink("/proc/self/exe", exePath, sizeof(exePath) - 1);
    if (n > 0) {
      exePath[n] = '\0';
      auto sib = std::filesystem::path(exePath).parent_path() / wbin;
      if (isExec(sib)) return sib.string();
    }
  }
  // 3. PATH lookup.
  if (const char* pathEnv = std::getenv("PATH")) {
    std::string ps(pathEnv);
    size_t pos = 0;
    while (pos <= ps.size()) {
      size_t col = ps.find(':', pos);
      std::string dir = ps.substr(pos, col == std::string::npos ? std::string::npos : col - pos);
      if (!dir.empty()) {
        auto cand = std::filesystem::path(dir) / wbin;
        if (isExec(cand)) return cand.string();
      }
      if (col == std::string::npos) break;
      pos = col + 1;
    }
  }
  return {};
}

pid_t spawnWorkerBinary(const std::string& binary,
                        const std::string& sockPath,
                        const std::string& dropUser,
                        uint64_t workerAllocMaxBytes,
                        uint32_t reportMs, uint32_t slowStartMs) {
  const std::string maxStr = std::to_string(workerAllocMaxBytes);
  const std::string reportStr = std::to_string(reportMs);
  const std::string slowStr = std::to_string(slowStartMs);
  pid_t pid = ::fork();
  if (pid < 0) return -errno;
  if (pid == 0) {
    ::close(STDIN_FILENO);
    ::close_range(3, ~0U, 0);
    const char* arg0 = binary.c_str();
    const char* arg1 = sockPath.c_str();
    const char* arg2 = dropUser.c_str();
    const char* arg3 = maxStr.c_str();
    ::execlp(arg0, arg0, arg1, arg2, arg3, reportStr.c_str(), slowStr.c_str(), nullptr);
    std::_Exit(127);
  }
  return pid;
}

std::shared_ptr<ces::Bytes> makeWorkerFrame(uint64_t instId, uint8_t tag,
                                            uint16_t corrId,
                                            const uint8_t* body, size_t bodyLen) {
  uint32_t len = static_cast<uint32_t>(kWorkerFrameHdrLen + bodyLen);
  ces::Buffer buf(sizeof(uint32_t) + len);
  buf.put<uint32_t>(len)
     .put<uint64_t>(instId)
     .put<uint8_t>(tag)
     .put<uint16_t>(corrId);
  if (bodyLen > 0) {
    buf.putBytes(std::span<const uint8_t>(body, bodyLen));
  }
  return std::make_shared<ces::Bytes>(std::move(buf).take());
}

void handleWorkerDeath(std::shared_ptr<WorkerProc> w);
void kickWorkerOutboundIfIdle(std::shared_ptr<WorkerProc> w);
void startWorkerReader(std::shared_ptr<WorkerProc> w);

void enqueueWorkerFrame(std::shared_ptr<WorkerProc> w,
                        std::shared_ptr<ces::Bytes> frame) {
  if (!w || w->dead || !w->sock || !w->connected) return;
  w->outboxBytes += frame->size();
  w->outbox.push_back(std::move(frame));
  kickWorkerOutboundIfIdle(std::move(w));
}

void kickWorkerOutboundIfIdle(std::shared_ptr<WorkerProc> w) {
  if (!w || w->dead || !w->sock || !w->connected) return;
  if (w->writing || w->outbox.empty()) return;
  w->writing = true;
  auto head = w->outbox.front();
  auto sock = w->sock;
  boost::asio::async_write(
      *sock, boost::asio::buffer(*head),
      [w, sock, head](const boost::system::error_code& ec, std::size_t) {
        w->writing = false;
        if (!w->outbox.empty()) {
          w->outboxBytes -= w->outbox.front()->size();
          w->outbox.pop_front();
        }
        if (ec) {
          LOGWARNING << "worker ipc write failed"
                     << VAR(w->workerId) << SVAR(ec.message());
          handleWorkerDeath(w);
          return;
        }
        if (w->readPaused) w->tookFrameUs = monoMicros();
        if (w->readPaused && w->outboxBytes <= kMaxOutboxBytes) {
          w->readPaused = false;
          startWorkerReader(w);
        }
        kickWorkerOutboundIfIdle(w);
      });
}

void refreshPoolMemUsedBytes(ComputeHandler& H) {
  uint64_t total = 0;
  for (const auto& w : H.workers_) {
    if (!w || w->dead) continue;
    uint64_t r = w->rssBytes;
    if (r == 0 && w->ospid > 0) {
      ProcSample ps;
      if (readProcSample(w->ospid, ps)) r = ps.rssBytes;
    }
    total += r;
  }
  for (const auto& [pid, inst] : H.instances_) {
    if (!inst->worker) total += inst->rssBytes;
  }
  H.poolMemUsedBytes_.store(total, std::memory_order_relaxed);
}

void handleWorkerDeath(std::shared_ptr<WorkerProc> w) {
  if (!w || w->dead) return;
  w->dead = true;
  w->connected = false;
  if (w->acceptTimer) {
    w->acceptTimer->cancel();
    w->acceptTimer.reset();
  }
  if (w->acceptor) {
    boost::system::error_code ec;
    w->acceptor->close(ec);
    w->acceptor.reset();
  }
  if (w->sock) {
    boost::system::error_code ec;
    w->sock->close(ec);
    w->sock.reset();
  }
  endProcess(*w->owner, w->ospid);
  w->ospid = -1;
  // The program that ran last can be the one that ended the worker.
  uint64_t lastRan = 0;
  if (w->activeInstShm) {
    lastRan = w->activeInstShm->load(std::memory_order_relaxed);
    ::munmap(w->activeInstShm, 64);
    w->activeInstShm = nullptr;
  }
  if (!w->runStatePath.empty()) {
    std::error_code ec;
    std::filesystem::remove(w->runStatePath, ec);
    w->runStatePath.clear();
  }
  if (!w->socketPath.empty()) {
    std::error_code ec;
    std::filesystem::remove(w->socketPath, ec);
  }
  ComputeHandler& H = *w->owner;
  H.workers_.erase(
      std::remove(H.workers_.begin(), H.workers_.end(), w),
      H.workers_.end());

  // Fail any pending connects awaiting this worker.
  auto readyCbs = std::move(w->onReady);
  w->onReady.clear();
  for (auto& cb : readyCbs) {
    if (cb) cb(nullptr);
  }

  // Fail any pending spawns awaiting SPAWN_ACK (host/worker crash -> refund).
  auto pspawns = std::move(w->pendingSpawns);
  w->pendingSpawns.clear();
  for (auto& [pid, ps] : pspawns) {
    if (!ps->settled) {
      ps->settled = true;
      if (ps->timer) ps->timer->cancel();
      if (ps->done) ps->done(0, /*hostFailure=*/true);
    }
  }

  // Tear down only the isolates hosted on THIS crashed shard.
  std::vector<uint64_t> ids(w->isolates.begin(), w->isolates.end());
  w->isolates.clear();
  for (uint64_t pid : ids) {
    if (auto it = H.instances_.find(pid); it != H.instances_.end()) {
      it->second->workerAlreadyExited = true;
      const std::string path = it->second->sourceName;
      killByPid(H, pid);
      if (pid == lastRan && H.tickRunning_.load())
        if (FileHandler* fh = fileHOf(H.server_)) fh->setServiceStarted(path, false);
    }
  }
  refreshPoolMemUsedBytes(H);
  // The other manual services did not end by themselves, so they start again. A worker
  // that had no program yet starts nothing, or a broken worker binary would loop.
  if (!ids.empty() && H.tickRunning_.load())
    boost::asio::post(H.server_->_rpcTaskIOExecutor(), [Hp = &H] {
      Hp->restartManualServices();
    });
}

// The worker says that this isolate is gone. Its instance goes too.
void workerIsolateEnded(const std::shared_ptr<WorkerProc>& w, uint64_t pid,
                        const std::string& diag) {
  ComputeHandler& H = *w->owner;
  auto it = H.instances_.find(pid);
  if (it == H.instances_.end() || it->second->worker != w) return;
  auto inst = it->second;
  if (!diag.empty()) inst->lastLog = diag;
  inst->workerAlreadyExited = true;
  if (inst->hibernating) inst->hibernateAllowRewake = true;
  killByPid(H, pid);
}

void handleWorkerFrame(std::shared_ptr<WorkerProc> w) {
  const auto& body = w->rxBodyBuf;
  if (body.size() < kWorkerFrameHdrLen) return;
  uint64_t instId = ces::Buffer::peek<uint64_t>(body.data());
  uint8_t tag = body[8];
  const uint8_t* payload = body.data() + kWorkerFrameHdrLen;
  size_t payloadLen = body.size() - kWorkerFrameHdrLen;
  ComputeHandler& H = *w->owner;

  if (instId > 0) {
    auto it = H.instances_.find(instId);
    if (it == H.instances_.end()) return;
    auto inst = it->second;
    // Never let a worker shard spoof an instance hosted by another worker or
    // a dedicated/privileged process.
    if (inst->worker != w) {
      LOGERROR << "worker spoofed foreign instance id; killing shard"
               << VAR(w->workerId) << VAR(instId);
      handleWorkerDeath(w);
      return;
    }
    // Strip the 8-byte inst_id prefix and reuse handleChildFrame verbatim!
    inst->rxBodyBuf.assign(body.begin() + 8, body.end());
    handleChildFrame(inst);
    return;
  }

  // Worker control frames (inst_id == 0).
  if (tag == kWorkerTagHello) {
    if (payloadLen >= 8) {
      uint32_t ver = ces::Buffer::peek<uint32_t>(payload);
      uint32_t pid = ces::Buffer::peek<uint32_t>(payload + 4);
      LOGDEBUG << "worker hello" << VAR(w->workerId) << VAR(ver) << VAR(pid);
    }
    return;
  }
  if (tag == kWorkerTagSpawnAck) {
    if (payloadLen < 9) return;
    uint64_t pid = ces::Buffer::peek<uint64_t>(payload);
    uint8_t st = payload[8];
    std::string err(reinterpret_cast<const char*>(payload + 9), payloadLen - 9);
    auto psit = w->pendingSpawns.find(pid);
    if (psit == w->pendingSpawns.end()) {
      // The answer of this start went out before (allocateAndSpawnOnWorker). An
      // isolate that ends before ces.run() sends this frame and no EXITED.
      if (st != 0) workerIsolateEnded(w, pid, err);
      return;
    }
    auto ps = psit->second;
    w->pendingSpawns.erase(psit);
    if (ps->settled) return;
    ps->settled = true;
    if (ps->timer) ps->timer->cancel();
    if (st == 0 && H.instances_.count(pid)) {
      if (ps->done) ps->done(pid, /*hostFailure=*/false);
    } else {
      LOGWARNING << "worker isolate spawn failed"
                 << VAR(w->workerId) << VAR(pid) << VAR(int(st)) << SVAR(err);
      if (auto iit = H.instances_.find(pid); iit != H.instances_.end()) {
        if (!err.empty()) iit->second->lastLog = err;
        iit->second->workerAlreadyExited = true;
        killByPid(H, pid);
      }
      // Only refund upfront on host-side worker capacity rejection
      // (SPAWN_STATUS_CAPACITY == 5, never emitted by tenant errors/OOM).
      bool hostCapFail = (st == 5);
      if (ps->done) ps->done(0, hostCapFail);
    }
    return;
  }
  if (tag == kWorkerTagExited) {
    if (payloadLen < 9) return;
    uint64_t pid = ces::Buffer::peek<uint64_t>(payload);
    uint8_t reason = payload[8];
    std::string diag(reinterpret_cast<const char*>(payload + 9), payloadLen - 9);
    if (auto iit = H.instances_.find(pid); iit != H.instances_.end()) {
      auto inst = iit->second;
      if (inst->worker != w) return;
      if (reason == 2 || reason == 3) {
        LOGWARNING << "worker isolate terminated"
                   << VAR(w->workerId) << VAR(pid) << VAR(int(reason))
                   << SVAR(inst->sourceName) << SVAR(diag);
      }
      inst->endedByItself = reason == 0;
      workerIsolateEnded(w, pid, diag);
    }
    return;
  }
  if (tag == kWorkerTagStats) {
    if (payloadLen < 12) return;
    uint64_t nowMono = monoMicros();
    uint64_t deltaUs = (w->lastStatsMonoUs > 0 && nowMono > w->lastStatsMonoUs)
                           ? (nowMono - w->lastStatsMonoUs)
                           : 500'000ULL;
    if (deltaUs < 1000) deltaUs = 1000;
    uint64_t workerRss = ces::Buffer::peek<uint64_t>(payload);
    uint32_t count = ces::Buffer::peek<uint32_t>(payload + 8);
    w->rssBytes = workerRss;
    w->lastStatsMonoUs = nowMono;
    H.workerReports_.fetch_add(1);
    const uint8_t* p = payload + 12;
    size_t rem = payloadLen - 12;
    for (uint32_t i = 0; i < count && rem >= 24; ++i, p += 24, rem -= 24) {
      uint64_t pid = ces::Buffer::peek<uint64_t>(p);
      uint64_t memBytes = ces::Buffer::peek<uint64_t>(p + 8);
      uint64_t cpuNs = ces::Buffer::peek<uint64_t>(p + 16);
      if (auto it = H.instances_.find(pid);
          it != H.instances_.end() && it->second->worker == w) {
        auto& inst = *it->second;
        noteRss(inst, memBytes, nowMono);
        __uint128_t bp = (static_cast<__uint128_t>(cpuNs) * 10000ULL) /
                         (static_cast<__uint128_t>(deltaUs) * 1000ULL);
        inst.cpuBasisPoints = static_cast<uint32_t>(bp > 10000 ? 10000 : bp);
        inst.cpuNsUnbilled += cpuNs;
        inst.lastSampleUs = nowMono;
      }
    }
    refreshPoolMemUsedBytes(H);
    return;
  }
}

void startWorkerReader(std::shared_ptr<WorkerProc> w) {
  auto sock = w->sock;
  if (!sock || w->dead) return;
  boost::asio::async_read(
      *sock, boost::asio::buffer(w->rxLenBuf),
      [w, sock](const boost::system::error_code& ec, std::size_t) {
        if (ec) {
          if (!w->dead && !w->owner->stopped_.load()) {
            LOGWARNING << "worker process ended" << VAR(w->workerId)
                       << " services=" << w->isolates.size();
          }
          handleWorkerDeath(w);
          return;
        }
        uint32_t len = ces::Buffer::peek<uint32_t>(w->rxLenBuf.data());
        if (len < kWorkerFrameHdrLen || len > kWorkerMaxFrameLen) {
          LOGWARNING << "worker bad frame len" << VAR(w->workerId) << VAR(len);
          handleWorkerDeath(w);
          return;
        }
        w->rxBodyBuf.assign(len, 0);
        boost::asio::async_read(
            *sock, boost::asio::buffer(w->rxBodyBuf),
            [w, sock](const boost::system::error_code& ec2, std::size_t) {
              if (ec2) {
                handleWorkerDeath(w);
                return;
              }
              containFrame(w->workerId, [&] { handleWorkerFrame(w); });
              // With a full outbox, the write that makes room arms the read.
              if (!w->dead && w->sock == sock) {
                if (w->outboxBytes > kMaxOutboxBytes) w->readPaused = true;
                else startWorkerReader(w);
              }
            });
      });
}

uint32_t computeTargetWorkers(const CesConfig& cfg) {
  if (cfg.computeWorkerCount > 0) return cfg.computeWorkerCount;
  uint32_t hw = std::thread::hardware_concurrency();
  return std::clamp<uint32_t>(hw / 2, 2u, 8u);
}

std::shared_ptr<WorkerProc> spawnWorkerProc(ComputeHandler& H) {
  CesServer* server = H.server_;
  if (!server || H.resolvedWorkerBinary_.empty() || H.stopped_.load())
    return nullptr;
  const auto& cfg = server->_config();
  auto workDir = resolveWorkDir(cfg);
  std::error_code ec;
  std::filesystem::create_directories(workDir, ec);

  auto w = std::make_shared<WorkerProc>();
  w->owner = &H;
  w->workerId = H.nextWorkerId_++;
  w->socketPath = (workDir / ("worker-" + std::to_string(w->workerId) + ".sock")).string();
  int lfd = createListenSocket(w->socketPath);
  if (lfd < 0) {
    LOGWARNING << "worker socket create failed" << VAR(lfd);
    return nullptr;
  }
  // Create 64-byte shared state file (<socketPath>.run) so the host watchdog
  // can identify the exact active isolate if a shard ever hangs.
  w->runStatePath = w->socketPath + ".run";
  {
    int rfd = ::open(w->runStatePath.c_str(), O_CREAT | O_RDWR | O_TRUNC, 0660);
    if (rfd >= 0) {
      if (::ftruncate(rfd, 64) == 0) {
        void* p = ::mmap(nullptr, 64, PROT_READ | PROT_WRITE, MAP_SHARED, rfd, 0);
        if (p != MAP_FAILED) {
          w->activeInstShm = static_cast<std::atomic<uint64_t>*>(p);
          w->activeInstShm->store(0, std::memory_order_relaxed);
        }
      }
      ::close(rfd);
    }
  }

  uint64_t workerAllocMax = 0;
  if (H.effectiveMemBudgetBytes_ > 0) {
    uint32_t targetW = computeTargetWorkers(cfg);
    workerAllocMax = std::max<uint64_t>(
        64ULL * 1024 * 1024, H.effectiveMemBudgetBytes_ / std::max<uint32_t>(1u, targetW));
  }
  w->allocMax = workerAllocMax;
  pid_t ospid = spawnWorkerBinary(H.resolvedWorkerBinary_, w->socketPath,
                                  cfg.cesComputeUser, workerAllocMax,
                                  H.workerReportMs_, H.slowStartMs_);
  if (ospid <= 0) {
    LOGWARNING << "worker spawn failed" << VAR(ospid) << SVAR(H.resolvedWorkerBinary_);
    ::close(lfd);
    std::filesystem::remove(w->socketPath, ec);
    return nullptr;
  }
  w->ospid = ospid;
  applyChildProcessContainment(H, ospid);

  auto io = server->_rpcTaskIOExecutor();
  w->acceptor = std::make_shared<UnixAcceptor>(io);
  w->sock = std::make_shared<UnixSocket>(io);
  w->acceptTimer = std::make_shared<boost::asio::steady_timer>(io);

  boost::system::error_code aec;
  w->acceptor->assign(boost::asio::local::stream_protocol(), lfd, aec);
  if (aec) {
    ::close(lfd);
    endProcess(H, w->ospid);
    std::filesystem::remove(w->socketPath, ec);
    return nullptr;
  }

  H.workers_.push_back(w);

  w->acceptTimer->expires_after(H.workerAcceptTimeout_);
  w->acceptTimer->async_wait([w](const boost::system::error_code& tec) {
    if (tec || w->connected || w->dead) return;
    LOGWARNING << "worker accept timed out" << VAR(w->workerId);
    handleWorkerDeath(w);
  });

  auto acceptSock = w->sock;
  w->acceptor->async_accept(
      *acceptSock, [w, acceptSock](const boost::system::error_code& cec) {
        if (w->dead) return;
        boost::system::error_code ig;
        if (w->acceptTimer) { w->acceptTimer->cancel(); w->acceptTimer.reset(); }
        if (w->acceptor) { w->acceptor->close(ig); w->acceptor.reset(); }
        if (cec || w->owner->stopped_.load()) {
          handleWorkerDeath(w);
          return;
        }
        w->connected = true;
        w->lastStatsMonoUs = monoMicros();
        LOGINFO << "worker shard ready"
                << VAR(w->workerId) << VAR(w->ospid);
        startWorkerReader(w);
        auto cbs = std::move(w->onReady);
        w->onReady.clear();
        for (auto& cb : cbs) {
          if (cb) cb(w);
        }
      });
  return w;
}

// True when the worker has room for one more isolate, by its last report. The
// same rule as in handle_spawn of cesluaworkerd.
bool workerHasRoom(const ComputeHandler& H, const WorkerProc& w) {
  if (w.allocMax == 0) return true;
  uint64_t live = 0;
  for (uint64_t pid : w.isolates)
    if (auto it = H.instances_.find(pid); it != H.instances_.end())
      live += it->second->rssBytes;
  return live + 256ULL * 1024 <= w.allocMax;
}

void pickOrSpawnWorker(ComputeHandler& H,
                       std::function<void(std::shared_ptr<WorkerProc>)> cb) {
  if (H.stopped_.load() || H.resolvedWorkerBinary_.empty()) {
    cb(nullptr);
    return;
  }
  const auto& cfg = H.server_->_config();
  uint32_t targetWorkers = computeTargetWorkers(cfg);

  // `full` is the choice when no worker has room and no more can start.
  std::shared_ptr<WorkerProc> best, full;
  size_t bestLoad = std::numeric_limits<size_t>::max();
  size_t fullLoad = bestLoad;
  for (const auto& w : H.workers_) {
    if (!w || w->dead) continue;
    size_t load = w->isolates.size() + w->pendingSpawns.size() + w->onReady.size();
    const bool room = workerHasRoom(H, *w);
    size_t& least = room ? bestLoad : fullLoad;
    if (load < least) {
      least = load;
      (room ? best : full) = w;
    }
  }

  // Lazily scale worker count: when computeWorkerCount was explicitly configured,
  // fan out across shards as soon as each existing shard holds >= 1 isolate; in
  // auto mode, spawn 1 shard per 32 active micro isolates so tiny workloads stay
  // at 1 OS worker process while 1K+ workloads spread evenly across shards.
  const size_t scaleThreshold = (cfg.computeWorkerCount > 0) ? 1u : 32u;
  const bool canGrow = H.workers_.size() < targetWorkers;
  if ((!best && !full) || (canGrow && (!best || bestLoad >= scaleThreshold))) {
    auto fresh = spawnWorkerProc(H);
    if (fresh) {
      fresh->onReady.push_back(std::move(cb));
      return;
    }
  }
  if (!best) best = full;
  if (!best) {
    cb(nullptr);
    return;
  }
  if (best->connected) {
    cb(best);
  } else {
    best->onReady.push_back(std::move(cb));
  }
}

void allocateAndSpawnOnWorker(
    CesServer* server, const std::string& name,
    const std::array<uint8_t, 32>& ownerPk,
    uint64_t upfront, uint64_t now,
    std::shared_ptr<LaunchSlot> slot,
    std::function<void(uint64_t pid, bool hostFailure)> done,
    const SpawnServiceOpts& svcOpts) {
  const auto& cfg = server->_config();
  ComputeHandler* H = server->computeHandler();

  std::array<uint8_t, 32> programPubkey{};
  std::array<uint8_t, 32> programPrivkey{};
  fhReadProgramPubkey(server, name, programPubkey);
  fhReadProgramPrivkey(server, name, programPrivkey);

  uint64_t pid = H->nextPid_++;
  auto inst = std::make_shared<Instance>();
  inst->owner = H;
  inst->pid = pid;
  inst->sourceName = name;
  inst->codePath = !svcOpts.codePath.empty() ? svcOpts.codePath : name;
  inst->codeSha256 = svcOpts.codeSha256;
  inst->isService = svcOpts.isService;
  inst->privileged = isServerZone(inst->sourceName) && isServerZone(inst->codePath);
  inst->wakePolicy = svcOpts.wakePolicy;
  inst->idleSleepS = svcOpts.idleSleepS;
  inst->tier = svcOpts.tier;
  inst->memMax = svcOpts.memMax;
  inst->startedAtUs = now;
  inst->lastActiveUs = now;
  inst->lastTickUs = inst->lastSampleUs = inst->lastDebitFlushUs = monoMicros();
  {
    std::array<uint8_t, 32> tmpOwner{};
    uint64_t bal = 0;
    if (fhReadOwnerAndBalance(server, name, tmpOwner, bal))
      inst->lastKnownBalance = bal;
  }
  inst->ownerPk = ownerPk;
  inst->programPubkey = programPubkey;
  inst->programPrivkey = programPrivkey;
  inst->progPrefix = progPrefixOf(name);
  inst->ospid = -1;
  inst->clientPort = 0;  // Lazy UDP ports: 0 ports reserved for micro tier!
  inst->rpcPort = 0;
  inst->upfrontDeposit = upfront;
  inst->internalLaunch = false;

  ces::Bytes srcBytes = svcOpts.preloadedSrc;
  if (srcBytes.empty()) {
    srcBytes = readSourceBytes(cfg, inst->codePath);
    if (!srcBytes.empty()) {
      minx::Hash h = ces::sha256(srcBytes.data(), srcBytes.size());
      std::memcpy(inst->codeSha256.data(), h.data(), 32);
    }
  }
  if (srcBytes.empty()) {
    done(0, /*hostFailure=*/true);
    return;
  }
  inst->programHash = programIdentityHash(srcBytes, inst->sourceName);

  ces::Bytes bsBody = buildBootstrapBody(*inst, srcBytes.data(), srcBytes.size());
  pickOrSpawnWorker(
      *H, [H, server, inst, slot = std::move(slot), bsBody = std::move(bsBody),
           done = std::move(done)](std::shared_ptr<WorkerProc> w) mutable {
        if (!w || w->dead || !w->connected || H->stopped_.load()) {
          slot.reset();
          done(0, /*hostFailure=*/true);
          return;
        }
        const auto& cfg2 = server->_config();
        inst->worker = w;
        H->instances_[inst->pid] = inst;
        H->byPrefix_[inst->progPrefix].insert(inst->pid);
        H->byName_[inst->sourceName].insert(inst->pid);
        w->isolates.insert(inst->pid);
        server->registerSinkTarget(inst->programPubkey);
        slot.reset();   // instances_ counts it now

        auto ps = std::make_shared<WorkerProc::PendingSpawn>();
        ps->inst = inst;
        ps->done = std::move(done);
        ps->timer = std::make_shared<boost::asio::steady_timer>(
            server->_rpcTaskIOExecutor());
        w->pendingSpawns[inst->pid] = ps;

        uint64_t pidCopy = inst->pid;
        ps->timer->expires_after(std::chrono::milliseconds(H->slowStartMs_));
        ps->timer->async_wait([w, pidCopy, ps](const boost::system::error_code& ec) {
          if (ec || ps->settled) return;
          ps->settled = true;
          w->pendingSpawns.erase(pidCopy);
          // The program is still at its top, for example it loads its data. It
          // lives and pays, so the start worked, as on the dedicated tier.
          if (ps->done) ps->done(pidCopy, /*hostFailure=*/false);
        });

        // Compute per-isolate hard byte ceiling for isolate_alloc.
        // Never allow micro tier mem_max to exceed computeMicroMemMax.
        uint64_t microCap = cfg2.computeMicroMemMax > 0
                                ? cfg2.computeMicroMemMax
                                : DEFAULT_COMPUTE_MICRO_MEM_MAX;
        uint64_t isoMemMax = microCap;
        if (inst->memMax > 0) {
          constexpr uint64_t kMinIsolateMem = 256ULL * 1024;
          isoMemMax = std::clamp<uint64_t>(inst->memMax, kMinIsolateMem, microCap);
        }
        inst->heapMax = isoMemMax;
        uint32_t quantumMs = cfg2.computeMicroQuantumMs > 0
                                 ? cfg2.computeMicroQuantumMs
                                 : DEFAULT_COMPUTE_MICRO_QUANTUM_MS;

        // TAG_ISOLATE_SPAWN:
        // [u64 inst_id][u64 mem_max][u32 quantum_ms][u8 reserved][u8 flags][bootstrap...]
        ces::Bytes spawnBody;
        spawnBody.reserve(22 + bsBody.size());
        ces::Buffer::put<uint64_t>(spawnBody, inst->pid);
        ces::Buffer::put<uint64_t>(spawnBody, isoMemMax);
        ces::Buffer::put<uint32_t>(spawnBody, quantumMs);
        spawnBody.push_back(0);  // reserved
        spawnBody.push_back(0);  // flags
        spawnBody.insert(spawnBody.end(), bsBody.begin(), bsBody.end());
        enqueueWorkerFrame(
            w, makeWorkerFrame(0, kWorkerTagSpawn, 0, spawnBody.data(), spawnBody.size()));
      });
}

// Charge the bound signer `cost` (with NONCELESS dedup) in one atomic
// _l2Transact. Returns the status + whether this was a replay; the verb then
// runs its `after` body inline. allowMissingOrigin lets a no-account signer read
// public verbs for free (cross-server discovery). LAUNCH and the paid calls
// refuse a replay, because the salt of the envelope tells two real ones apart.
struct SignerChargeResult { uint8_t status; bool duplicate; };
SignerChargeResult chargeSignerSync(CesServer* server, const ces::PublicKey& signer,
                                    int64_t cost, uint32_t reqNonce, uint64_t sigHash,
                                    int64_t errFee, bool allowMissingOrigin) {
  minx::Hash signerHash = signer.getHash();
  uint8_t status = CES_ERROR_INTERNAL;
  bool duplicate = false;
  server->_l2Transact([&](ces::LedgerTxn& t) {
    if (reqNonce == CES_NONCELESS && t.isReplay(sigHash)) {
      duplicate = true; status = CES_OK; return;
    }
    uint8_t r = t.signerSpend(signerHash, static_cast<uint64_t>(cost), reqNonce, errFee);
    if (r != CES_OK) {
      if (allowMissingOrigin && r == CES_ERROR_ORIGIN_NOT_FOUND) { status = CES_OK; return; }
      status = r; return;
    }
    if (reqNonce == CES_NONCELESS) t.recordDedup(sigHash);
    status = CES_OK;
  });
  return { status, duplicate };
}

void dispatchLaunch(std::shared_ptr<ReqCtx> ctx, ces::Bytes pre) {
  if (pre.size() < 2) {
    sendErrorAndLoop(ctx, CES_ERROR_INTERNAL); return;
  }
  uint16_t nameLen = ces::Buffer::peek<uint16_t>(pre.data());
  if (nameLen == 0 || nameLen > kMaxNameLen || pre.size() < sizeof(uint16_t) + nameLen) {
    sendErrorAndLoop(ctx, CES_ERROR_BAD_NAME); return;
  }
  std::string name(reinterpret_cast<const char*>(pre.data() + 2), nameLen);
  // The path gives the zone of the program, and a program in /s/ has the
  // operator calls. A path such as "/s/../h/..." is a file of another zone.
  if (uint8_t rc = FileHandler::checkName(name); rc != CES_OK) {
    sendErrorAndLoop(ctx, rc); return;
  }
  if (uint8_t rc = FileHandler::checkPrivateZone(
          name, ctx->bound.boundPubkey.getHash()); rc != CES_OK) {
    sendErrorAndLoop(ctx, rc); return;
  }

  const auto& cfg = reqServer(ctx)->_config();

  // Check instance cap against registered + in-flight launches. LAUNCH
  // always mints a fresh id; multiple instances of the same source path
  // are allowed up to the cap.
  if (launchSlotsInUse(*reqServer(ctx)->computeHandler()) >= cfg.computeMaxInstances) {
    sendErrorAndLoop(ctx, CES_ERROR_COMPUTE_MAX_INSTANCES); return;
  }
  // start() refused, and the log has the reason. No timer bills, so nothing runs.
  if (!reqServer(ctx)->computeHandler()->tickRunning_.load()) {
    sendErrorAndLoop(ctx, CES_ERROR_COMPUTE_DISABLED); return;
  }

  // Source-file owner + balance check via the file handler.
  // Legacy LAUNCH targets flat .lua files only; permanent services use SERVICE_START.
  if (FileHandler* fh = reqServer(ctx)->fileHandler()) {
    ServiceMeta sm;
    if (fh->readServiceMeta(name, sm, /*includeBalance=*/false, /*requireService=*/true)) {
      sendErrorAndLoop(ctx, CES_ERROR_BAD_INPUT); return;
    }
  }
  std::array<uint8_t, 32> ownerPk{};
  uint64_t fileBalance = 0;
  if (!fhReadOwnerAndBalance(reqServer(ctx), name, ownerPk, fileBalance)) {
    sendErrorAndLoop(ctx, CES_ERROR_FILE_NOT_FOUND); return;
  }
  if (std::memcmp(ownerPk.data(), ctx->bound.boundPubkey.getHash().data(), 32) != 0) {
    sendErrorAndLoop(ctx, CES_ERROR_NOT_OWNER); return;
  }
  // /s/ programs are operator-deployed and unmetered: supervisor billing
  // no-ops on them (their file_balance is decorative), so the LAUNCH-time
  // upfront commitment must be waived too. Otherwise a /s/ program -- the
  // "ships standard" model (dht, dice) -- cannot be launched via the explicit
  // verb at all, only via the internal extension path.
  const bool serverZone = isServerZone(name);

  // Discounted slot rate for the upfront commitment (LAUNCH-time price).
  uint64_t slot = reqServer(ctx)->discountFee(
    FeeKind::ComputeSlot, slotFeePerSec(cfg));
  uint64_t upfront = serverZone ? 0 : slot * kUpfrontSeconds;

  if (!serverZone && fileBalance < upfront) {
    sendErrorAndLoop(ctx, CES_ERROR_COMPUTE_FUND_TOO_LOW); return;
  }

  // Compute dedup hash + signer for the _l2 call.
  const ces::PublicKey& signer = ctx->bound.boundPubkey;

  // Claim the child's outbound-client port from the configured range,
  // best-effort. An exhausted (or zero) range leaves clientPort 0; the
  // instance still launches — it stays reachable via the server's own rpc
  // port (/ces/lua/1 ATTACH relay), so compute_port_count == 0 is a valid
  // config. Only the child's OUTBOUND remote_* verbs go dark, and they
  // error permanently on port 0.
  uint16_t clientPort = 0;
  allocateComputePort(*reqServer(ctx)->computeHandler(), cfg, clientPort);
  auto portLease = std::make_shared<PortLease>(reqServer(ctx)->computeHandler(), clientPort);

  // Second best-effort lease: the child's inbound CesPlex host port
  // (/ces/luarpc/1). Independent of clientPort — exhaustion here leaves
  // rpcPort 0 (the instance hosts nothing) without failing the launch.
  uint16_t rpcPort = 0;
  allocateComputePort(*reqServer(ctx)->computeHandler(), cfg, rpcPort);
  auto rpcPortLease = std::make_shared<PortLease>(reqServer(ctx)->computeHandler(), rpcPort);

  // Reserve a launch slot now and hold it across the async validate +
  // spawn chain (released when the instance registers or the launch
  // fails). Race-free: nothing else runs on this strand between the cap
  // check above and here, so the reservation reflects that decision.
  auto launchSlot = std::make_shared<LaunchSlot>(reqServer(ctx)->computeHandler());

  auto after = [ctx, name, upfront, ownerPk, launchSlot, portLease, rpcPortLease](
                   uint8_t rc, bool /*duplicate*/) mutable {
    if (rc != CES_OK) { sendErrorAndLoop(ctx, rc); return; }
    // LAUNCH passes reqNonce=0 (opted out of dedup) so `duplicate` is never
    // true here; each call independently mints + charges a fresh instance.
    if (!sourceFitsFrame(reqServer(ctx)->_config(), name)) {
      sendErrorAndLoop(ctx, CES_ERROR_BAD_INPUT); return;
    }

    // Debit the 15-min upfront from the source file's file_balance.
    // This is a commitment the host honors by starting + monitoring
    // the instance; no refund on KILL.
    if (!fhDebitBalance(reqServer(ctx), name, upfront)) {
      sendErrorAndLoop(ctx, CES_ERROR_COMPUTE_FUND_TOO_LOW); return;
    }

    uint64_t now = getMicrosSinceEpoch();
    allocateAndSpawnInstance(
      reqServer(ctx), name, ownerPk, upfront, now, /*internal=*/false, std::move(launchSlot),
      std::move(portLease), std::move(rpcPortLease),
      [ctx, now, name, upfront](uint64_t pid) {
        if (pid == 0) {
          // The child never got the program, so the host did not honor the
          // commitment.
          if (upfront > 0) fhCreditBalance(reqServer(ctx), name, upfront);
          sendErrorAndLoop(ctx, CES_ERROR_INTERNAL); return;
        }
        ces::Bytes resp;
        ces::Buffer::put<uint64_t>(resp, pid);
        ces::Buffer::put<uint64_t>(resp, now);
        sendResponseAndLoop(ctx, CES_OK, std::move(resp));
      });
  };

  // Each LAUNCH starts and pays for a new instance, also for the same name.
  auto chg = chargeSignerSync(
    reqServer(ctx), signer,
    static_cast<int64_t>(reqServer(ctx)->discountFee(FeeKind::Query, cfg.feeQuery)),
    CES_NONCELESS, ctx->reqSigHash,
    static_cast<int64_t>(cfg.getFeeError()), /*allowMissingOrigin=*/false);
  after(chg.duplicate ? static_cast<uint8_t>(CES_ERROR_WRONG_NONCE) : chg.status,
        chg.duplicate);
}

// ---------------------------------------------------------------------------
// KILL
// ---------------------------------------------------------------------------

void dispatchKill(std::shared_ptr<ReqCtx> ctx, ces::Bytes pre) {
  // Wire: [u64 pid]. Truncated preamble = caller wire-format bug,
  // not a server failure → BAD_INPUT.
  if (pre.size() < 8) { sendErrorAndLoop(ctx, CES_ERROR_BAD_INPUT); return; }
  uint64_t pid = ces::Buffer::peek<uint64_t>(pre.data());

  auto it = reqServer(ctx)->computeHandler()->instances_.find(pid);
  if (it == reqServer(ctx)->computeHandler()->instances_.end()) {
    sendErrorAndLoop(ctx, CES_ERROR_COMPUTE_INSTANCE_NOT_FOUND); return;
  }
  if (std::memcmp(it->second->ownerPk.data(), ctx->bound.boundPubkey.getHash().data(), 32) != 0) {
    sendErrorAndLoop(ctx, CES_ERROR_NOT_OWNER); return;
  }

  const auto& cfg = reqServer(ctx)->_config();
  const ces::PublicKey& signer = ctx->bound.boundPubkey;

  auto after = [ctx, pid](uint8_t rc, bool duplicate) {
    if (rc != CES_OK) { sendErrorAndLoop(ctx, rc); return; }
    // Duplicate (resent envelope): the kill already committed; don't re-run it
    // (idempotent anyway), just reply OK so the wire shape matches.
    if (duplicate) { sendResponseAndLoop(ctx, CES_OK, {}); return; }
    killByPid(*reqServer(ctx)->computeHandler(), pid);
    sendResponseAndLoop(ctx, CES_OK, {});
  };

  auto chg = chargeSignerSync(
    reqServer(ctx), signer,
    static_cast<int64_t>(reqServer(ctx)->discountFee(FeeKind::Query, cfg.feeQuery)),
    ctx->reqNonce, ctx->reqSigHash,
    static_cast<int64_t>(cfg.getFeeError()), /*allowMissingOrigin=*/false);
  after(chg.status, chg.duplicate);
}

// ---------------------------------------------------------------------------
// LIST
// ---------------------------------------------------------------------------

void dispatchList(std::shared_ptr<ReqCtx> ctx, ces::Bytes /* pre */) {
  const auto& cfg = reqServer(ctx)->_config();
  const ces::PublicKey& signer = ctx->bound.boundPubkey;

  auto after = [ctx](uint8_t rc, bool /*duplicate*/) {
    if (rc != CES_OK) { sendErrorAndLoop(ctx, rc); return; }
    // Read-only: a duplicate just re-reads current state — correct, no skip.
    ces::Bytes resp;
    uint32_t countOff = resp.size();
    ces::Buffer::put<uint32_t>(resp, 0); // placeholder
    uint32_t count = 0;
    for (auto& [pid, inst] : reqServer(ctx)->computeHandler()->instances_) {
      if (std::memcmp(inst->ownerPk.data(),
                      ctx->bound.boundPubkey.getHash().data(), 32) != 0) continue;
      ces::Buffer::put<uint64_t>(resp, inst->pid);
      ces::Buffer::put<uint16_t>(resp, static_cast<uint16_t>(inst->sourceName.size()));
      resp.insert(resp.end(),
                  reinterpret_cast<const uint8_t*>(inst->sourceName.data()),
                  reinterpret_cast<const uint8_t*>(inst->sourceName.data())
                    + inst->sourceName.size());
      ces::Buffer::put<uint64_t>(resp, inst->startedAtUs);
      // file_balance as of now — a convenience for clients. We read
      // it via the file handler (rent-roll included) and subtract any
      // coalesced pendingDebit not yet flushed to disk.
      std::array<uint8_t, 32> opk{};
      uint64_t bal = 0;
      fhReadOwnerAndBalance(reqServer(ctx), inst->sourceName, opk, bal);
      inst->lastKnownBalance = bal;
      uint64_t displayBal = (bal > inst->pendingDebit) ? (bal - inst->pendingDebit) : 0;
      ces::Buffer::put<uint64_t>(resp, displayBal);
      // CPU basis points + RSS bytes from last supervisor sample.
      ces::Buffer::put<uint32_t>(resp, inst->cpuBasisPoints);
      ces::Buffer::put<uint64_t>(resp, inst->rssBytes);
      // Leased ports (0 = none): outbound CES-client, inbound luarpc host.
      ces::Buffer::put<uint16_t>(resp, inst->clientPort);
      ces::Buffer::put<uint16_t>(resp, inst->rpcPort);
      resp.insert(resp.end(), inst->programPubkey.begin(), inst->programPubkey.end());
      count++;
    }
    // Patch count.
    ces::Buffer::poke<uint32_t>(resp.data() + countOff, count);
    sendResponseAndLoop(ctx, CES_OK, std::move(resp));
  };

  auto chg = chargeSignerSync(
    reqServer(ctx), signer,
    static_cast<int64_t>(reqServer(ctx)->discountFee(FeeKind::Query, cfg.feeQuery)),
    ctx->reqNonce, ctx->reqSigHash,
    static_cast<int64_t>(cfg.getFeeError()), /*allowMissingOrigin=*/false);
  after(chg.status, chg.duplicate);
}

// ---------------------------------------------------------------------------
// STAT
// ---------------------------------------------------------------------------

void dispatchStat(std::shared_ptr<ReqCtx> ctx, ces::Bytes pre) {
  // Wire: [u64 pid]. ID is the only identity — a path can refer
  // to N instances, so name-keyed STAT is not well-defined (use INSTANCES).
  // Public: any signer may inspect a live instance — its uptime, last
  // cpu/rss sample, and leased ports — so a running service is discoverable
  // and dialable by anyone. Only LAUNCH/KILL stay owner-gated.
  if (pre.size() < 8) { sendErrorAndLoop(ctx, CES_ERROR_BAD_INPUT); return; }
  uint64_t pid = ces::Buffer::peek<uint64_t>(pre.data());

  auto it = reqServer(ctx)->computeHandler()->instances_.find(pid);
  if (it == reqServer(ctx)->computeHandler()->instances_.end()) {
    sendErrorAndLoop(ctx, CES_ERROR_COMPUTE_INSTANCE_NOT_FOUND); return;
  }
  std::string name = it->second->sourceName;

  // file_balance is best-effort: read the sidecar (which also rolls rent),
  // but a missing source file (instance about to be reaped) is not fatal
  // to inspection — report the live instance with balance 0.
  std::array<uint8_t, 32> ownerPk{};
  uint64_t fileBalance = 0;
  fhReadOwnerAndBalance(reqServer(ctx), name, ownerPk, fileBalance);
  it->second->lastKnownBalance = fileBalance;
  if (fileBalance > it->second->pendingDebit) fileBalance -= it->second->pendingDebit;
  else fileBalance = 0;

  const auto& cfg = reqServer(ctx)->_config();
  const ces::PublicKey& signer = ctx->bound.boundPubkey;

  auto after = [ctx, name, fileBalance, pid](uint8_t rc,
                                                    bool /*duplicate*/) {
    if (rc != CES_OK) { sendErrorAndLoop(ctx, rc); return; }
    // Read-only: a duplicate just re-reads current state — correct, no skip.
    auto it = reqServer(ctx)->computeHandler()->instances_.find(pid);
    if (it == reqServer(ctx)->computeHandler()->instances_.end()) {
      sendErrorAndLoop(ctx, CES_ERROR_COMPUTE_INSTANCE_NOT_FOUND); return;
    }
    auto& inst = *it->second;
    ces::Bytes resp;
    ces::Buffer::put<uint64_t>(resp, inst.pid);
    ces::Buffer::put<uint64_t>(resp, inst.startedAtUs);
    ces::Buffer::put<uint64_t>(resp, fileBalance);
    ces::Buffer::put<uint32_t>(resp, inst.cpuBasisPoints);
    ces::Buffer::put<uint64_t>(resp, inst.rssBytes);
    // Leased ports (0 = none): outbound CES-client, inbound luarpc host.
    ces::Buffer::put<uint16_t>(resp, inst.clientPort);
    ces::Buffer::put<uint16_t>(resp, inst.rpcPort);
    resp.insert(resp.end(), inst.programPubkey.begin(), inst.programPubkey.end());
    ces::Buffer::put<uint16_t>(resp, static_cast<uint16_t>(name.size()));
    resp.insert(resp.end(),
                reinterpret_cast<const uint8_t*>(name.data()),
                reinterpret_cast<const uint8_t*>(name.data())
                  + name.size());
    sendResponseAndLoop(ctx, CES_OK, std::move(resp));
  };

  // STAT is public to any signer: allow a signer with no account here to read
  // for free (cross-server discovery).
  auto chg = chargeSignerSync(
    reqServer(ctx), signer,
    static_cast<int64_t>(reqServer(ctx)->discountFee(FeeKind::Query, cfg.feeQuery)),
    ctx->reqNonce, ctx->reqSigHash,
    static_cast<int64_t>(cfg.getFeeError()), /*allowMissingOrigin=*/true);
  after(chg.status, chg.duplicate);
}

// ---------------------------------------------------------------------------
// INSTANCES — public discovery: list ids for a given source path
// ---------------------------------------------------------------------------
//
// Wire in:    [u16 path_len][path]
// Wire out:   [u32 count][u64 id, u64 started_at_us, u32 cpu_bp,
//                         u64 rss_bytes, u16 client_port, u16 rpc_port]*
//
// No owner check, no file-existence check, no path validation beyond
// the length cap. The path is just a key into byName_; absent -> empty
// list. Same per-op fee as STAT/LIST so signers can't free-flood the
// lookup, but anyone with a credited account can ask. Each entry carries
// the instance's leased ports so a single call discovers a service AND
// where to dial it (the source path is the query key, so it isn't echoed
// per entry).
void dispatchInstances(std::shared_ptr<ReqCtx> ctx,
                       ces::Bytes pre) {
  if (pre.size() < 2) { sendErrorAndLoop(ctx, CES_ERROR_BAD_INPUT); return; }
  uint16_t nameLen = ces::Buffer::peek<uint16_t>(pre.data());
  if (nameLen == 0 || nameLen > kMaxNameLen ||
      pre.size() < sizeof(uint16_t) + nameLen) {
    sendErrorAndLoop(ctx, CES_ERROR_BAD_NAME); return;
  }
  std::string name(reinterpret_cast<const char*>(pre.data() + 2), nameLen);

  const auto& cfg = reqServer(ctx)->_config();
  const ces::PublicKey& signer = ctx->bound.boundPubkey;

  auto after = [ctx, name](uint8_t rc, bool /*duplicate*/) {
    if (rc != CES_OK) { sendErrorAndLoop(ctx, rc); return; }
    // Read-only: a duplicate just re-reads current state — correct, no skip.
    ces::Bytes resp;
    uint32_t countOff = resp.size();
    ces::Buffer::put<uint32_t>(resp, 0); // placeholder, patched below
    uint32_t count = 0;
    auto it = reqServer(ctx)->computeHandler()->byName_.find(name);
    if (it != reqServer(ctx)->computeHandler()->byName_.end()) {
      // std::set ⇒ ascending iteration; clients shouldn't depend on
      // the order. Two clients querying the same path back-to-back
      // see the same list as long as no LAUNCH/KILL hit in between.
      for (uint64_t pid : it->second) {
        auto iit = reqServer(ctx)->computeHandler()->instances_.find(pid);
        if (iit == reqServer(ctx)->computeHandler()->instances_.end()) continue;  // index/registry skew
        auto& inst = *iit->second;
        ces::Buffer::put<uint64_t>(resp, inst.pid);
        ces::Buffer::put<uint64_t>(resp, inst.startedAtUs);
        ces::Buffer::put<uint32_t>(resp, inst.cpuBasisPoints);
        ces::Buffer::put<uint64_t>(resp, inst.rssBytes);
        ces::Buffer::put<uint16_t>(resp, inst.clientPort);
        ces::Buffer::put<uint16_t>(resp, inst.rpcPort);
        resp.insert(resp.end(), inst.programPubkey.begin(), inst.programPubkey.end());
        count++;
      }
    }
    ces::Buffer::poke<uint32_t>(resp.data() + countOff, count);
    sendResponseAndLoop(ctx, CES_OK, std::move(resp));
  };

  // INSTANCES is public to any signer: allow a signer with no account here
  // (a peer's P2P node discovering us) to read for free.
  auto chg = chargeSignerSync(
    reqServer(ctx), signer,
    static_cast<int64_t>(reqServer(ctx)->discountFee(FeeKind::Query, cfg.feeQuery)),
    ctx->reqNonce, ctx->reqSigHash,
    static_cast<int64_t>(cfg.getFeeError()), /*allowMissingOrigin=*/true);
  after(chg.status, chg.duplicate);
}

// ---------------------------------------------------------------------------
// Supervisor tick — lazy sidecar debit coalescing + eviction on exhaustion,
// plus lightweight 1Hz idle & >85% memory-pressure LRU auto-hibernation.
// ---------------------------------------------------------------------------

bool flushInstanceDebit(ComputeHandler& H, Instance& inst, uint64_t now,
                        bool* deferredOut = nullptr) {
  if (deferredOut) *deferredOut = false;
  if (inst.pendingDebit == 0) return true;
  if (isServerZone(inst.sourceName)) {
    inst.pendingDebit = 0;
    inst.lastDebitFlushUs = now;
    return true;
  }
  bool deferred = false;
  const uint64_t owed = inst.pendingDebit;
  if (fhDebitBalance(H.server_, inst.sourceName, owed, &deferred,
                     /*collectPartial=*/true)) {
    if (inst.lastKnownBalance > owed)
      inst.lastKnownBalance -= owed;
    else
      inst.lastKnownBalance = 0;
    inst.pendingDebit = 0;
    inst.lastDebitFlushUs = now;
    return true;
  }
  if (deferred) {
    if (deferredOut) *deferredOut = true;
    return true;
  }
  inst.lastKnownBalance = 0;
  inst.pendingDebit = 0;
  return false;
}

void checkWorkerWatchdog(ComputeHandler& H) {
  uint64_t nowMono = monoMicros();
  // idleCheckTick runs this each second. After a longer gap (the daily kv sweep
  // keeps this strand busy) the reports of the workers can still wait in the
  // sockets, so count from now. The first run counts from now too.
  if (nowMono > H.watchdogRunUs_ +
        2 * static_cast<uint64_t>(std::chrono::microseconds(H.idleCheckEvery_).count()))
    H.watchdogFromUs_ = nowMono;
  H.watchdogRunUs_ = nowMono;
  std::vector<std::shared_ptr<WorkerProc>> stalled;
  for (const auto& w : H.workers_) {
    if (!w || w->dead || !w->connected) continue;
    // The reports wait while the server does not read the worker. A worker that takes
    // its frames meanwhile is alive.
    const uint64_t from =
        std::max({w->lastStatsMonoUs, w->tookFrameUs, H.watchdogFromUs_});
    if (w->lastStatsMonoUs > 0 && nowMono > from + H.workerStatsTimeoutUs_) {
      stalled.push_back(w);
    }
  }
  for (auto& w : stalled) {
    uint64_t culpritPid = w->activeInstShm
        ? w->activeInstShm->load(std::memory_order_relaxed) : 0ULL;
    std::string culpritSrc;
    if (culpritPid > 0) {
      if (auto it = H.instances_.find(culpritPid); it != H.instances_.end()) {
        culpritSrc = it->second->sourceName;
      }
    }
    LOGERROR << "worker shard unresponsive (watchdog); killing shard"
             << VAR(w->workerId) << VAR(w->ospid)
             << " stale_ms=" << ((nowMono - w->lastStatsMonoUs) / 1000ULL)
             << VAR(culpritPid) << SVAR(culpritSrc);
    handleWorkerDeath(w);
  }
}

// End a service on purpose. Its on_sleep() runs first and saves what is only in memory.
// `then` runs when the Activation is gone.
void endService(ComputeHandler& H, uint64_t pid, std::function<void()> then = {}) {
  auto it = H.instances_.find(pid);
  if (it == H.instances_.end()) {
    if (then) then();
    return;
  }
  auto inst = it->second;
  if (then) inst->onEnd.push_back(std::move(then));
  if (inst->hibernating) return;   // it ends already
  // A program that still starts has nothing to save. One that cannot pay its bill gets
  // no more time.
  const bool atOnce = H.pendingWakes_.count(inst->sourceName) > 0 ||
                      !flushInstanceDebit(H, *inst, monoMicros());
  inst->hibernating = true;   // after the bill, which can throw
  if (atOnce) {
    killByPid(H, pid);
    return;
  }
  if (inst->worker) {
    ces::Bytes kb;
    ces::Buffer::put<uint64_t>(kb, pid);
    kb.push_back(1);  // graceful=1 -> invoke optional Lua on_sleep()
    enqueueWorkerFrame(
        inst->worker,
        makeWorkerFrame(0, kWorkerTagKill, 0, kb.data(), kb.size()));
  } else {
    enqueueOutbound(inst, makeFrame(kIpcTagSleep, 0, nullptr, 0));
  }
  inst->hibernateTimer =
      std::make_shared<boost::asio::steady_timer>(H.server_->_rpcTaskIOExecutor());
  inst->hibernateTimer->expires_after(kServiceEndLimit);
  ComputeHandler* Hp = &H;
  inst->hibernateTimer->async_wait([Hp, pid](const boost::system::error_code& ec) {
    if (ec || Hp->stopped_.load()) return;
    auto late = Hp->instances_.find(pid);
    if (late == Hp->instances_.end()) return;
    late->second->hibernateAllowRewake = true;
    killByPid(*Hp, pid);
  });
  LOGDEBUG << "service ends" << VAR(pid) << SVAR(inst->sourceName);
}

// A bill of this size does not wait for the tick. Until it is paid, the owner or the
// program can move the credits away.
constexpr uint64_t kLargeBill = 5 * PRICE_UNIT;

// The tick bills each 60 s. Between two ticks, take the large bills, and end each program
// that owes more than it has. Else somebody computes for nothing until the tick.
void endUnpaidPrograms(ComputeHandler& H) {
  const uint64_t now = monoMicros();
  struct Due { std::shared_ptr<Instance> inst; __uint128_t most = 0; uint64_t has = 0; };
  std::vector<Due> due;
  for (auto& [pid, inst] : H.instances_) {
    if (isServerZone(inst->sourceName)) continue;
    // The bill counts the memory at each of these looks.
    if (uint64_t rss = 0; !inst->worker && readRssBytes(inst->ospid, rss) && rss > 0)
      noteRss(*inst, rss, now);
    // The caller that waits for a start can bring the credits.
    if (inst->hibernating || H.pendingWakes_.count(inst->sourceName)) continue;
    const __uint128_t most = static_cast<__uint128_t>(inst->pendingDebit) +
      feesSinceLastBill(*H.server_, *inst, now, /*cpuBp=*/10000);
    if (most > 0) due.push_back({inst, most});
  }
  if (due.empty()) return;
  H.server_->_l2Transact([&](ces::LedgerTxn& t) {
    for (auto& d : due) {
      minx::Hash key;
      std::copy(d.inst->programPubkey.begin(), d.inst->programPubkey.end(), key.begin());
      d.has = static_cast<uint64_t>(std::max<int64_t>(t.balance(key), 0));
    }
  });
  for (auto& [inst, most, has] : due) {
    if (!H.instances_.count(inst->pid)) continue;   // it ended with another one of its file
    const uint64_t keep = purchaseReserve(*inst);
    const uint64_t canPay = has > keep ? has - keep : 0;
    if (most <= canPay && most < kLargeBill) continue;
    accrueUntilNow(H, *inst);
    if (inst->pendingDebit <= canPay && inst->pendingDebit < kLargeBill) continue;
    if (!flushInstanceDebit(H, *inst, now)) killByPid(H, inst->pid);
  }
}

void idleCheckTick(ComputeHandler& H) {
  if (!H.server_ || H.stopped_.load()) return;
  uint64_t now = getMicrosSinceEpoch();
  checkWorkerWatchdog(H);
  collectLateChildren(H);
  if (H.instances_.empty()) return;
  endUnpaidPrograms(H);

  // Never hibernate an Activation with an in-flight paid L2 call, or one that
  // still works on a call whose caller is gone (runningCalls).
  std::set<uint64_t> busyPids;
  for (const auto& [callId, pl2] : H.pendingL2_) busyPids.insert(pl2.pid);

  std::vector<std::shared_ptr<Instance>> toHibernate;
  std::vector<std::shared_ptr<Instance>> lruCandidates;

  for (auto& [pid, inst] : H.instances_) {
    if (!inst->isService || inst->hibernating) continue;
    if (inst->wakePolicy != static_cast<uint8_t>(ServiceWakePolicy::WakeOnCall)) continue;
    if (!inst->activeConns.empty() || inst->directConns > 0 ||
        !inst->runningCalls.empty() || busyPids.count(pid)) continue;
    // A caller waits for the end of the start, or for the listener.
    if (H.pendingWakes_.count(inst->sourceName) || !inst->listenWaiters.empty()) continue;

    if (inst->idleSleepS > 0 &&
        now >= inst->lastActiveUs + uint64_t(inst->idleSleepS) * 1'000'000ULL) {
      toHibernate.push_back(inst);
    } else {
      lruCandidates.push_back(inst);
    }
  }

  // >85% memory-pressure LRU hibernation: shed oldest-idle WakeOnCall services
  // until projected pool usage drops below 75% of effectiveMemBudgetBytes_.
  refreshPoolMemUsedBytes(H);
  uint64_t budget = H.effectiveMemBudgetBytes_;
  uint64_t used = H.poolMemUsedBytes();
  if (budget > 0 && used > (budget * 85ULL) / 100ULL && !lruCandidates.empty()) {
    std::sort(lruCandidates.begin(), lruCandidates.end(),
              [](const std::shared_ptr<Instance>& a,
                 const std::shared_ptr<Instance>& b) {
                return a->lastActiveUs < b->lastActiveUs;
              });
    uint64_t target = (budget * 75ULL) / 100ULL;
    uint64_t projected = used;
    auto less = [&](const Instance& inst) {
      const uint64_t est = std::max<uint64_t>(inst.rssBytes, 64ULL * 1024);
      projected = (projected > est) ? (projected - est) : 0;
    };
    // The ones that run on_sleep() now free their memory soon.
    for (const auto& [pid, inst] : H.instances_)
      if (inst->hibernating) less(*inst);
    size_t shed = 0;
    for (auto& inst : lruCandidates) {
      if (projected <= target || shed >= 64) break;
      toHibernate.push_back(inst);
      less(*inst);
      ++shed;
    }
  }

  for (auto& inst : toHibernate) endService(H, inst->pid);
}

void scheduleNextIdleCheck(ComputeHandler& H) {
  if (!H.idleTimer_ || !H.tickRunning_.load()) return;
  H.idleTimer_->expires_after(H.idleCheckEvery_);
  ComputeHandler* Hp = &H;
  H.idleTimer_->async_wait([Hp](const boost::system::error_code& ec) {
    if (ec) return;
    scheduleNextIdleCheck(*Hp);   // first, so that a throw ends this check only
    idleCheckTick(*Hp);
  });
}

// The operator, the content monitor or an audit took a file away. Each
// instance that runs it as its code ends, also an Activation of a service,
// which has the path of the service as its name.
void onFileBlocked(ComputeHandler& H, const std::string& name) {
  CesServer* server = H.server_;
  if (!server) return;
  auto io = server->_rpcTaskIOExecutor();
  if (!io) return;
  ComputeHandler* Hp = &H;
  boost::asio::post(io, [Hp, name]() {
    std::vector<uint64_t> ids;
    for (const auto& [pid, inst] : Hp->instances_)
      if (inst->codePath == name) ids.push_back(pid);
    for (uint64_t pid : ids) killByPid(*Hp, pid);
  });
}

// The fees of an instance since its last bill, at the prices of now. `cpuBp` is the
// CPU of a dedicated child in that time.
uint64_t feesSinceLastBill(const CesServer& server, const Instance& inst, uint64_t now,
                           uint32_t cpuBp) {
  if (now <= inst.lastTickUs) return 0;
  // The metrics pulse refreshes the FeeKind multipliers from l2cpu (slot/cpu)
  // and l2mem (rss/bucket).
  const auto& cfg = server._config();
  const auto rate = [&](FeeKind kind, int64_t fee) -> __uint128_t {
    return server.discountFee(kind, static_cast<uint64_t>(std::max<int64_t>(fee, 0)));
  };
  const __uint128_t slotRate = server.discountFee(FeeKind::ComputeSlot, slotFeePerSec(cfg));
  const __uint128_t rssRate = rate(FeeKind::ComputeRss, cfg.feeComputeRssByteDay);
  const __uint128_t cpuRate = rate(FeeKind::ComputeCpu, cfg.feeComputeCpuSec);
  const __uint128_t bucketRate = rate(FeeKind::BucketByteSec, bucketFeePerByteDay(cfg));

  const uint64_t elapsedUs = now - inst.lastTickUs;
  uint64_t bucketBytes = 0;
  for (const auto& [_bid, lb] : inst.buckets) bucketBytes += lb.committedBytes;
  const __uint128_t cpuDebit = inst.worker
    ? std::min<uint64_t>(inst.cpuNsUnbilled, elapsedUs * 1000) * cpuRate / 1'000'000'000
    : cpuBp * cpuRate * elapsedUs / (10000ull * 1'000'000);
  const uint64_t from = rssFrom(inst);
  const __uint128_t rssByteUs = inst.rssByteUs +
    static_cast<__uint128_t>(inst.rssBytes) * (now > from ? now - from : 0);
  const __uint128_t total =
    slotRate * elapsedUs / 1'000'000 +
    rssByteUs * rssRate / (86400ull * 1'000'000) +
    cpuDebit +
    bucketBytes * bucketRate * elapsedUs / (86400ull * 1'000'000);
  return static_cast<uint64_t>(std::min<__uint128_t>(total, UINT64_MAX));
}

// Add the fees of an instance since its last bill to its pending debit. False when
// they are less than one unit: then the time stays open.
bool accrueFees(const CesServer& server, Instance& inst, uint64_t now) {
  const uint64_t total = feesSinceLastBill(server, inst, now, inst.cpuBasisPoints);
  if (total == 0) return false;
  inst.pendingDebit = static_cast<uint64_t>(std::min<__uint128_t>(
    static_cast<__uint128_t>(inst.pendingDebit) + total, UINT64_MAX));
  inst.lastTickUs = now;
  inst.cpuNsUnbilled = 0;
  inst.rssByteUs = 0;
  return true;
}

void supervisorTick(ComputeHandler& H, bool forceFlush = false) {
  CesServer* server = H.server_;
  if (!server) return;
  const auto& cfg = server->_config();
  uint64_t now = monoMicros();
  checkWorkerWatchdog(H);

  const uint64_t slot = server->discountFee(FeeKind::ComputeSlot, slotFeePerSec(cfg));
  const uint64_t flushThreshold = std::max<uint64_t>(100'000ULL, slot * 600ULL);
  constexpr uint64_t kDebitCoalesceMaxUs = 600'000'000ULL;  // 10 minutes

  std::vector<uint64_t> toKill;
  for (auto& [pid, inst] : H.instances_) {
    // Worker-hosted isolates get O(1) batched RAM + CPU samples from
    // TAG_WORKER_STATS instead of per-isolate /proc reads.
    if (!inst->worker) sampleInstanceProc(*inst, now);
    if (accrueFees(*server, *inst, now)) {
      // Coalesce small ticks into periodic sidecar writes to avoid 1K/min
      // disk IOPS, while bounding unflushed debt by the upfront commitment
      // and flushing immediately when balance is low, threshold is reached,
      // tick interval is fast (tests), or forceFlush is requested.
      const uint64_t instThreshold =
          (inst->upfrontDeposit > 0)
              ? std::min(flushThreshold, inst->upfrontDeposit)
              : flushThreshold;
      const bool shouldFlush =
          forceFlush ||
          cfg.computeTickIntervalMs < 10000 ||
          inst->pendingDebit >= instThreshold ||
          (inst->lastDebitFlushUs == 0) ||
          (now >= inst->lastDebitFlushUs + kDebitCoalesceMaxUs) ||
          (inst->lastKnownBalance == 0) ||
          (inst->pendingDebit >= inst->lastKnownBalance / 4);
      if (shouldFlush) {
        if (!flushInstanceDebit(H, *inst, now)) {
          toKill.push_back(pid);
        }
      }
    }

    // Reap zombies for dedicated per-process children (worker shards detect
    // isolate exits via TAG_ISOLATE_EXITED and worker crashes via socket EOF).
    if (!inst->worker && inst->ospid > 0) {
      int status = 0;
      pid_t r = ::waitpid(inst->ospid, &status, WNOHANG);
      if (r == inst->ospid) {
        if (const int sig = crashSignal(status)) {
          noteInstanceCrash(H, *inst, sig);
        } else {
          LOGDEBUG << "child exited" << VAR(pid) << VAR(status);
        }
        inst->ospid = -1;   // the number can name another process now
        toKill.push_back(pid);
      }
    }
  }
  for (uint64_t pid : toKill) killByPid(H, pid);
  refreshPoolMemUsedBytes(H);
}

void scheduleNextTick(ComputeHandler& H) {
  if (!H.tickTimer_) return;
  if (!H.tickRunning_.load()) return;
  CesServer* server = H.server_;
  uint32_t ms = (server && server->_config().computeTickIntervalMs > 0)
    ? server->_config().computeTickIntervalMs : 60000u;
  H.tickTimer_->expires_after(std::chrono::milliseconds(ms));
  ComputeHandler* Hp = &H;
  H.tickTimer_->async_wait([Hp](const boost::system::error_code& ec) {
    if (ec) return;
    scheduleNextTick(*Hp);   // first, so that a throw ends this tick only
    supervisorTick(*Hp);
  });
}

// Run `then` now, or after the start of the service at `path` that is in flight.
// Its instance is not in byName_ until its process connects.
void afterPendingStart(ComputeHandler& H, const std::string& path,
                       std::function<void()> then) {
  auto wit = H.pendingWakes_.find(path);
  if (wit == H.pendingWakes_.end() || H.byName_.count(path)) { then(); return; }
  // `then` can kill an instance, and killByPid runs these waiters from its
  // middle, so a waiter posts and looks again.
  wit->second.push_back([Hp = &H, path, then = std::move(then)](uint8_t, uint64_t) {
    boost::asio::post(Hp->server_->_rpcTaskIOExecutor(), [Hp, path, then] {
      if (!Hp->stopped_.load()) afterPendingStart(*Hp, path, then);
    });
  });
}

// ---------------------------------------------------------------------------
// File-deletion interlock: any file handler delete path fires our
// callback. If the deleted file has a running instance, kill it.
// ---------------------------------------------------------------------------

void onFileDeleted(ComputeHandler& H, const std::string& name) {
  // Runs on whatever thread drove the deletion — typically rpcTaskIO_,
  // but we don't assume. Hop onto rpcTaskIO_ so we can touch the
  // instance registry without taking a lock.
  CesServer* server = H.server_;
  if (!server) return;
  auto io = server->_rpcTaskIOExecutor();
  if (!io) return;
  ComputeHandler* Hp = &H;
  boost::asio::post(io, [Hp, name]() {
    afterPendingStart(*Hp, name, [Hp, name]() {
      auto it = Hp->byName_.find(name);
      if (it == Hp->byName_.end()) return;
      // Snapshot ids — killByPid mutates byName_.
      std::vector<uint64_t> ids(it->second.begin(), it->second.end());
      for (uint64_t pid : ids) killByPid(*Hp, pid);
    });
  });
}

// CALL(pid, amount, memo) -> reply. A client is just another caller of the L2
// call: the bound signer's `amount` is escrowed and settled to the instance's
// program account exactly as SYS_L2_CALL does (never drawn back from the payee),
// the memo rides as the request body (hash-committed, up to CES_L2_CALL_MAX_MEMO
// -- RUDP, not packet-bounded), and the held request is answered by the shared
// completeL2Call with the program's reply, or an error on no-handler / timeout.
// Preamble (after nonce): [u64 pid BE][u64 amount BE][u32 memoLen][32 memoHash];
// body = memo bytes.
void dispatchCall(std::shared_ptr<ReqCtx> ctx, ces::Bytes pre) {
  ces::Buffer buf(std::move(pre));
  uint64_t pid = 0, value = 0;
  uint32_t memoLen = 0;
  std::array<uint8_t, 32> memoHash{};
  try {
    pid      = buf.get<uint64_t>();
    value    = buf.get<uint64_t>();
    memoLen  = buf.get<uint32_t>();
    memoHash = buf.get<std::array<uint8_t, 32>>();
  } catch (const std::out_of_range&) {
    ctx->errorAndClose(CES_ERROR_BAD_INPUT); return;   // body length unknown
  }
  if (memoLen > CES_L2_CALL_MAX_MEMO) {
    ctx->errorAndClose(CES_ERROR_BAD_INPUT); return;   // body in flight -> close
  }

  // Consume the memo body before any check that could loop, so the wire stays
  // in sync (mirrors file WRITE). memoLen == 0 is a valid bare paid call.
  ctx->readBody(memoLen, [ctx, pid, value, memoHash](
                             std::shared_ptr<ces::Bytes> memo) {
    minx::Hash got = ces::sha256(memo->data(), memo->size());
    if (std::memcmp(got.data(), memoHash.data(), 32) != 0) {
      sendErrorAndLoop(ctx, CES_ERROR_INTERNAL); return;
    }
    CesServer* server = reqServer(ctx);
    ComputeHandler* H = server->computeHandler();
    // Check the target exists before escrowing (no burn-then-refund in the
    // common case); a race with instance death still refunds via NoHandler.
    if (H->instances_.find(pid) == H->instances_.end()) {
      sendErrorAndLoop(ctx, CES_ERROR_COMPUTE_INSTANCE_NOT_FOUND); return;
    }
    // Per-op fee, like every compute verb. A copy of a call must not pay `value`
    // again. The fee is not refunded on no-handler / timeout; only the escrowed
    // `value` is.
    const auto& cfg = server->_config();
    auto chg = chargeSignerSync(
      server, ctx->bound.boundPubkey,
      static_cast<int64_t>(server->discountFee(FeeKind::Query, cfg.feeQuery)),
      CES_NONCELESS, ctx->reqSigHash,
      static_cast<int64_t>(cfg.getFeeError()), /*allowMissingOrigin=*/false);
    if (chg.duplicate) { sendErrorAndLoop(ctx, CES_ERROR_WRONG_NONCE); return; }
    if (chg.status != CES_OK) { sendErrorAndLoop(ctx, chg.status); return; }
    minx::Hash signer = ctx->bound.boundPubkey.getHash();
    ces::Bytes blob;   // [u64 pid BE][memo]: the provider-ABI the syscall builds
    ces::Buffer::put<uint64_t>(blob, pid);
    blob.insert(blob.end(), memo->begin(), memo->end());
    uint8_t rc = server->enqueueChannelL2Call(H, signer, value,
                                              std::move(blob), ctx);
    if (rc != CES_OK) { sendErrorAndLoop(ctx, rc); return; }
    // Deferred: completeL2Call responds on ctx and loops to the next verb.
  });
}

// ---------------------------------------------------------------------------
// Permanent Compute Service verbs (0x07..0x0e)
// ---------------------------------------------------------------------------

void putLenPrefixedStr(ces::Bytes& out, const std::string& s) {
  ces::Buffer::put<uint16_t>(out, static_cast<uint16_t>(s.size()));
  out.insert(out.end(),
             reinterpret_cast<const uint8_t*>(s.data()),
             reinterpret_cast<const uint8_t*>(s.data()) + s.size());
}

// Wrap a variable-length response payload in a leading [u32 bodyLen] fixed
// preamble so clients read the entire payload in one readExact().
ces::Bytes wrapVarResp(const ces::Bytes& body) {
  ces::Bytes out;
  out.reserve(sizeof(uint32_t) + body.size());
  ces::Buffer::put<uint32_t>(out, static_cast<uint32_t>(body.size()));
  out.insert(out.end(), body.begin(), body.end());
  return out;
}

// 0x07 RESOLVE (public, allowMissingOrigin = true)
//   Req:  [u16 targetLen][target]
//   Resp: [u32 bodyLen] + ComputeResolveResult wire encoding
void dispatchResolve(std::shared_ptr<ReqCtx> ctx, ces::Bytes pre) {
  ces::Buffer buf(std::move(pre));
  std::string target;
  try {
    uint16_t len = buf.get<uint16_t>();
    if (len == 0 || len > kMaxNameLen) {
      sendErrorAndLoop(ctx, CES_ERROR_BAD_NAME); return;
    }
    target = buf.getBytes<std::string>(len);
  } catch (const std::out_of_range&) {
    sendErrorAndLoop(ctx, CES_ERROR_BAD_INPUT); return;
  }

  CesServer* server = reqServer(ctx);
  const auto& cfg = server->_config();
  auto chg = chargeSignerSync(
      server, ctx->bound.boundPubkey,
      static_cast<int64_t>(server->discountFee(FeeKind::Query, cfg.feeQuery)),
      ctx->reqNonce, ctx->reqSigHash,
      static_cast<int64_t>(cfg.getFeeError()), /*allowMissingOrigin=*/true);
  if (chg.status != CES_OK) { sendErrorAndLoop(ctx, chg.status); return; }

  ComputeResolveResult r;
  server->computeHandler()->resolveTarget(target, r);

  ces::Bytes body;
  body.push_back(r.exists ? 1 : 0);
  body.push_back(r.state);
  body.push_back(r.isService ? 1 : 0);
  putLenPrefixedStr(body, r.path);
  putLenPrefixedStr(body, r.codePath);
  body.insert(body.end(), r.codeSha256.begin(), r.codeSha256.end());
  body.insert(body.end(), r.ownerPubkey.begin(), r.ownerPubkey.end());
  body.insert(body.end(), r.programPubkey.begin(), r.programPubkey.end());
  ces::Buffer::put<uint64_t>(body, r.pid);
  ces::Buffer::put<uint16_t>(body, r.rpcPort);
  ces::Buffer::put<uint16_t>(body, r.plexPort);
  body.push_back(r.acceptsConn ? 1 : 0);
  ces::Buffer::put<uint64_t>(body, r.startedAtUs);
  body.push_back(r.wakePolicy);
  ces::Buffer::put<uint32_t>(body, r.idleSleepS);
  body.push_back(r.tier);
  ces::Buffer::put<uint64_t>(body, r.memMax);
  putLenPrefixedStr(body, r.manifestName);
  putLenPrefixedStr(body, r.manifestVersion);
  putLenPrefixedStr(body, r.manifestDesc);
  putLenPrefixedStr(body, r.redirect);
  // New fields go at the end: an older client does not read them.
  body.insert(body.end(), r.runningCodeSha256.begin(), r.runningCodeSha256.end());
  body.push_back(r.canWake ? 1 : 0);
  body.push_back(r.lowBalance ? 1 : 0);
  sendResponseAndLoop(ctx, CES_OK, wrapVarResp(body));
}

// 0x08 SERVICE_CREATE (owner)
//   Req:  [u16 pathLen][path][u16 codePathLen][codePath][32B codeSha256]
//         [u8 flags][u64 initialDeposit][u8 wakePolicy][u32 idleSleepS]
//         [u8 tier][u64 memMax]
//   Resp: [u32 bodyLen][32B progPubkey][32B effectiveSha256]
//         [u64 balance][u64 costDebited][u64 pid][u64 startedAtUs]
void dispatchServiceCreate(std::shared_ptr<ReqCtx> ctx, ces::Bytes pre) {
  ces::Buffer buf(std::move(pre));
  std::string rawPath, rawCodePath;
  std::array<uint8_t, 32> codeSha256{};
  uint8_t flags = 0, wakePolicy = 0, tier = 0;
  uint64_t initialDeposit = 0, memMax = 0;
  uint32_t idleSleepS = kDefaultServiceIdleSleepS;
  try {
    uint16_t plen = buf.get<uint16_t>();
    if (plen == 0 || plen > kMaxNameLen) {
      sendErrorAndLoop(ctx, CES_ERROR_BAD_NAME); return;
    }
    rawPath = buf.getBytes<std::string>(plen);
    uint16_t clen = buf.get<uint16_t>();
    if (clen == 0 || clen > kMaxNameLen) {
      sendErrorAndLoop(ctx, CES_ERROR_BAD_NAME); return;
    }
    rawCodePath = buf.getBytes<std::string>(clen);
    codeSha256 = buf.get<std::array<uint8_t, 32>>();
    flags = buf.get<uint8_t>();
    initialDeposit = buf.get<uint64_t>();
    wakePolicy = buf.get<uint8_t>();
    idleSleepS = buf.get<uint32_t>();
    tier = buf.get<uint8_t>();
    memMax = buf.get<uint64_t>();
  } catch (const std::out_of_range&) {
    sendErrorAndLoop(ctx, CES_ERROR_BAD_INPUT); return;
  }

  if (!isServiceWakePolicy(wakePolicy) || !isServiceTier(tier)) {
    sendErrorAndLoop(ctx, CES_ERROR_BAD_INPUT); return;
  }

  CesServer* server = reqServer(ctx);
  FileHandler* fh = server->fileHandler();
  ComputeHandler* H = server->computeHandler();
  if (!fh || !H) { sendErrorAndLoop(ctx, CES_ERROR_COMPUTE_NO_FILE_HANDLER); return; }

  std::string canonPath, canonCodePath;
  if (!H->expandServiceCreatePath(rawPath, canonPath)) {
    sendErrorAndLoop(ctx, CES_ERROR_BAD_NAME); return;
  }
  if (!H->expandServiceCreatePath(rawCodePath, canonCodePath)) {
    sendErrorAndLoop(ctx, CES_ERROR_BAD_NAME); return;
  }

  FileHandler::ServiceCreateReq req;
  req.path = canonPath;
  req.codePath = canonCodePath;
  req.codeSha256 = codeSha256;
  req.pinCode = (flags & kSvcCreateFlagPin) != 0;
  req.unpinCode = (flags & kSvcCreateFlagUnpin) != 0;
  req.initialDeposit = initialDeposit;
  req.wakePolicy = wakePolicy;
  req.idleSleepS = idleSleepS;
  req.tier = tier;
  req.memMax = memMax;
  req.signer = ctx->bound.boundPubkey;
  req.reqNonce = ctx->reqNonce;
  req.reqSigHash = ctx->reqSigHash;
  const bool autoStart = (flags & kSvcCreateFlagAutoStart) != 0;

  fh->createService(
      std::move(req),
      [ctx, H, autoStart](FileHandler::ServiceCreateResp r) mutable {
        if (r.status != CES_OK) { sendErrorAndLoop(ctx, r.status); return; }
        auto sendOk = [ctx, meta = r.meta, cost = r.costDebited](
                          uint64_t pid, uint64_t startedAtUs) {
          ces::Bytes body;
          body.insert(body.end(), meta.programPubkey.begin(), meta.programPubkey.end());
          body.insert(body.end(), meta.codeSha256.begin(), meta.codeSha256.end());
          ces::Buffer::put<uint64_t>(body, meta.balance);
          ces::Buffer::put<uint64_t>(body, cost);
          ces::Buffer::put<uint64_t>(body, pid);
          ces::Buffer::put<uint64_t>(body, startedAtUs);
          sendResponseAndLoop(ctx, CES_OK, wrapVarResp(body));
        };
        if (!autoStart) { sendOk(0, 0); return; }
        H->ensureServiceRunning(
            r.meta.path, /*autoWake=*/false,
            [ctx, H, sendOk = std::move(sendOk)](uint8_t src, uint64_t pid) mutable {
              if (src != CES_OK) { sendErrorAndLoop(ctx, src); return; }
              uint64_t started = 0;
              if (auto it = H->instances_.find(pid); it != H->instances_.end())
                started = it->second->startedAtUs;
              sendOk(pid, started);
            });
      },
      ctx->stream->get_executor());
}

// 0x09 SERVICE_UPDATE (owner)
//   Req:  [u16 targetLen][target][u16 mask][u16 codePathLen][codePath]
//         [32B codeSha256][u8 wakePolicy][u32 idleSleepS][u8 tier][u64 memMax]
//   Resp: [u32 bodyLen][32B effectiveSha256][u64 pid][u64 startedAtUs]
//         [u8 wakePolicy][u32 idleSleepS][u8 tier][u64 memMax]
void dispatchServiceUpdate(std::shared_ptr<ReqCtx> ctx, ces::Bytes pre) {
  ces::Buffer buf(std::move(pre));
  std::string rawTarget, rawCodePath;
  uint16_t mask = 0;
  std::array<uint8_t, 32> codeSha256{};
  uint8_t wakePolicy = 0, tier = 0;
  uint32_t idleSleepS = 0;
  uint64_t memMax = 0;
  try {
    uint16_t tlen = buf.get<uint16_t>();
    if (tlen == 0 || tlen > kMaxNameLen) {
      sendErrorAndLoop(ctx, CES_ERROR_BAD_NAME); return;
    }
    rawTarget = buf.getBytes<std::string>(tlen);
    mask = buf.get<uint16_t>();
    uint16_t clen = buf.get<uint16_t>();
    if (clen > kMaxNameLen) {
      sendErrorAndLoop(ctx, CES_ERROR_BAD_NAME); return;
    }
    if (clen > 0) rawCodePath = buf.getBytes<std::string>(clen);
    codeSha256 = buf.get<std::array<uint8_t, 32>>();
    wakePolicy = buf.get<uint8_t>();
    idleSleepS = buf.get<uint32_t>();
    tier = buf.get<uint8_t>();
    memMax = buf.get<uint64_t>();
  } catch (const std::out_of_range&) {
    sendErrorAndLoop(ctx, CES_ERROR_BAD_INPUT); return;
  }

  if (((mask & kSvcUpdateMaskWakePolicy) != 0 && !isServiceWakePolicy(wakePolicy)) ||
      ((mask & kSvcUpdateMaskTier) != 0 && !isServiceTier(tier))) {
    sendErrorAndLoop(ctx, CES_ERROR_BAD_INPUT); return;
  }

  CesServer* server = reqServer(ctx);
  FileHandler* fh = server->fileHandler();
  ComputeHandler* H = server->computeHandler();
  if (!fh || !H) { sendErrorAndLoop(ctx, CES_ERROR_COMPUTE_NO_FILE_HANDLER); return; }

  ComputeResolveResult resolved;
  if (!H->resolveTarget(rawTarget, resolved) || !resolved.exists ||
      !resolved.isService || !resolved.redirect.empty()) {
    sendErrorAndLoop(ctx, CES_ERROR_FILE_NOT_FOUND); return;
  }

  FileHandler::ServiceUpdateReq req;
  req.path = resolved.path;
  req.updateCode = (mask & kSvcUpdateMaskCode) != 0;
  if (req.updateCode) {
    if (!H->expandServiceCreatePath(rawCodePath, req.codePath)) {
      sendErrorAndLoop(ctx, CES_ERROR_BAD_NAME); return;
    }
  }
  req.updateCodeSha256 = (mask & kSvcUpdateMaskCodeSha256) != 0;
  req.codeSha256 = codeSha256;
  req.pinCode = (mask & kSvcUpdateMaskPin) != 0;
  req.unpinCode = (mask & kSvcUpdateMaskUnpin) != 0;
  req.updateWakePolicy = (mask & kSvcUpdateMaskWakePolicy) != 0;
  req.wakePolicy = wakePolicy;
  req.updateIdleSleepS = (mask & kSvcUpdateMaskIdleSleepS) != 0;
  req.idleSleepS = idleSleepS;
  req.updateTier = (mask & kSvcUpdateMaskTier) != 0;
  req.tier = tier;
  req.updateMemMax = (mask & kSvcUpdateMaskMemMax) != 0;
  req.memMax = memMax;
  req.signer = ctx->bound.boundPubkey;
  req.reqNonce = ctx->reqNonce;
  req.reqSigHash = ctx->reqSigHash;

  FileHandler::ServiceUpdateResp r = fh->updateService(req);
  if (r.status != CES_OK) { sendErrorAndLoop(ctx, r.status); return; }

  auto sendOk = [ctx, meta = r.meta](uint64_t pid, uint64_t startedAtUs) {
    ces::Bytes body;
    body.insert(body.end(), meta.codeSha256.begin(), meta.codeSha256.end());
    ces::Buffer::put<uint64_t>(body, pid);
    ces::Buffer::put<uint64_t>(body, startedAtUs);
    body.push_back(meta.wakePolicy);
    ces::Buffer::put<uint32_t>(body, meta.idleSleepS);
    body.push_back(meta.tier);
    ces::Buffer::put<uint64_t>(body, meta.memMax);
    sendResponseAndLoop(ctx, CES_OK, wrapVarResp(body));
  };

  const bool wantRestart = (mask & kSvcUpdateMaskRestart) != 0;
  afterPendingStart(*H, resolved.path, [ctx, H, fh, path = resolved.path, meta = r.meta,
                                        wantRestart, sendOk]() {
    // Check if an Activation is currently live for this service.
    uint64_t livePid = 0;
    if (auto nit = H->byName_.find(path);
        nit != H->byName_.end() && !nit->second.empty()) {
      livePid = *nit->second.begin();
    }
    if (livePid != 0 && wantRestart) {
      endService(*H, livePid);
      H->ensureServiceRunning(   // it waits for that end
          path, /*autoWake=*/false,
          [ctx, H, sendOk](uint8_t src, uint64_t pid) {
            if (src != CES_OK) { sendErrorAndLoop(ctx, src); return; }
            uint64_t started = 0;
            if (auto it = H->instances_.find(pid); it != H->instances_.end())
              started = it->second->startedAtUs;
            sendOk(pid, started);
          });
      return;
    }
    uint64_t started = 0;
    if (livePid != 0) {
      if (auto it = H->instances_.find(livePid); it != H->instances_.end()) {
        it->second->wakePolicy = meta.wakePolicy;
        it->second->idleSleepS = meta.idleSleepS;
        it->second->tier = meta.tier;
        it->second->memMax = meta.memMax;
        started = it->second->startedAtUs;
        // It can become manual while it runs.
        if (!it->second->hibernating) fh->setServiceStarted(path, true);
      }
    }
    sendOk(livePid, started);
  });
}

// 0x0a SERVICE_START (owner): idempotent singleton start
//   Req:  [u16 targetLen][target]
//   Resp: [u64 pid][u64 startedAtUs]
void dispatchServiceStart(std::shared_ptr<ReqCtx> ctx, ces::Bytes pre) {
  ces::Buffer buf(std::move(pre));
  std::string rawTarget;
  try {
    uint16_t len = buf.get<uint16_t>();
    if (len == 0 || len > kMaxNameLen) {
      sendErrorAndLoop(ctx, CES_ERROR_BAD_NAME); return;
    }
    rawTarget = buf.getBytes<std::string>(len);
  } catch (const std::out_of_range&) {
    sendErrorAndLoop(ctx, CES_ERROR_BAD_INPUT); return;
  }

  CesServer* server = reqServer(ctx);
  ComputeHandler* H = server->computeHandler();
  ComputeResolveResult resolved;
  if (!H->resolveTarget(rawTarget, resolved) || !resolved.exists ||
      !resolved.isService || !resolved.redirect.empty()) {
    sendErrorAndLoop(ctx, CES_ERROR_FILE_NOT_FOUND); return;
  }
  if (std::memcmp(resolved.ownerPubkey.data(),
                  ctx->bound.boundPubkey.getHash().data(), 32) != 0) {
    sendErrorAndLoop(ctx, CES_ERROR_NOT_OWNER); return;
  }

  const auto& cfg = server->_config();
  auto chg = chargeSignerSync(
      server, ctx->bound.boundPubkey,
      static_cast<int64_t>(server->discountFee(FeeKind::Query, cfg.feeQuery)),
      ctx->reqNonce, ctx->reqSigHash,
      static_cast<int64_t>(cfg.getFeeError()), /*allowMissingOrigin=*/false);
  if (chg.status != CES_OK) { sendErrorAndLoop(ctx, chg.status); return; }

  H->ensureServiceRunning(
      resolved.path, /*autoWake=*/false,
      [ctx, H](uint8_t rc, uint64_t pid) {
        if (rc != CES_OK || pid == 0) {
          sendErrorAndLoop(ctx, rc != CES_OK ? rc : static_cast<uint8_t>(CES_ERROR_INTERNAL));
          return;
        }
        uint64_t started = 0;
        if (auto it = H->instances_.find(pid); it != H->instances_.end())
          started = it->second->startedAtUs;
        ces::Bytes resp;
        ces::Buffer::put<uint64_t>(resp, pid);
        ces::Buffer::put<uint64_t>(resp, started);
        sendResponseAndLoop(ctx, CES_OK, std::move(resp));
      });
}

// 0x0b SERVICE_STOP (owner): stop live Activation PID, preserve permanent state
//   Req:  [u16 targetLen][target]
//   Resp: [u8 wasRunning]
void dispatchServiceStop(std::shared_ptr<ReqCtx> ctx, ces::Bytes pre) {
  ces::Buffer buf(std::move(pre));
  std::string rawTarget;
  try {
    uint16_t len = buf.get<uint16_t>();
    if (len == 0 || len > kMaxNameLen) {
      sendErrorAndLoop(ctx, CES_ERROR_BAD_NAME); return;
    }
    rawTarget = buf.getBytes<std::string>(len);
  } catch (const std::out_of_range&) {
    sendErrorAndLoop(ctx, CES_ERROR_BAD_INPUT); return;
  }

  CesServer* server = reqServer(ctx);
  ComputeHandler* H = server->computeHandler();
  ComputeResolveResult resolved;
  if (!H->resolveTarget(rawTarget, resolved) || !resolved.exists ||
      !resolved.isService || !resolved.redirect.empty()) {
    sendErrorAndLoop(ctx, CES_ERROR_FILE_NOT_FOUND); return;
  }
  if (std::memcmp(resolved.ownerPubkey.data(),
                  ctx->bound.boundPubkey.getHash().data(), 32) != 0) {
    sendErrorAndLoop(ctx, CES_ERROR_NOT_OWNER); return;
  }

  const auto& cfg = server->_config();
  auto chg = chargeSignerSync(
      server, ctx->bound.boundPubkey,
      static_cast<int64_t>(server->discountFee(FeeKind::Query, cfg.feeQuery)),
      ctx->reqNonce, ctx->reqSigHash,
      static_cast<int64_t>(cfg.getFeeError()), /*allowMissingOrigin=*/false);
  if (chg.status != CES_OK) { sendErrorAndLoop(ctx, chg.status); return; }

  if (chg.duplicate) { sendResponseAndLoop(ctx, CES_OK, ces::Bytes(1, 0)); return; }
  afterPendingStart(*H, resolved.path, [ctx, H, path = resolved.path]() {
    auto answer = [ctx, path](uint8_t wasRunning) {
      // Also when nothing runs: the start of the server can still have it in line.
      FileHandler* fh = reqServer(ctx)->fileHandler();
      if (fh && !fh->setServiceStarted(path, false)) {
        sendErrorAndLoop(ctx, CES_ERROR_INTERNAL); return;
      }
      sendResponseAndLoop(ctx, CES_OK, ces::Bytes(1, wasRunning));
    };
    const auto it = H->byName_.find(path);
    if (it == H->byName_.end() || it->second.empty()) { answer(0); return; }
    const uint64_t pid = *it->second.begin();   // a service has one Activation
    // When it ends already, a start that waits for that came before this stop.
    if (auto live = H->instances_.find(pid);
        live != H->instances_.end() && live->second->hibernating)
      refuseWaitingStarts(*H, path);
    endService(*H, pid, [answer] { answer(1); });
  });
}

// 0x0c SERVICE_LIST (owner): list all permanent services owned by signer
//   Req:  (empty after reqNonce)
//   Resp: [u32 bodyLen][u32 count] + count * service entry
void dispatchServiceList(std::shared_ptr<ReqCtx> ctx, ces::Bytes /*pre*/) {
  CesServer* server = reqServer(ctx);
  FileHandler* fh = server->fileHandler();
  ComputeHandler* H = server->computeHandler();
  if (!fh || !H) { sendErrorAndLoop(ctx, CES_ERROR_COMPUTE_NO_FILE_HANDLER); return; }

  const auto& cfg = server->_config();
  auto chg = chargeSignerSync(
      server, ctx->bound.boundPubkey,
      static_cast<int64_t>(server->discountFee(FeeKind::Query, cfg.feeQuery)),
      ctx->reqNonce, ctx->reqSigHash,
      static_cast<int64_t>(cfg.getFeeError()), /*allowMissingOrigin=*/false);
  if (chg.status != CES_OK) { sendErrorAndLoop(ctx, chg.status); return; }

  std::array<uint8_t, 32> ownerArr{};
  std::memcpy(ownerArr.data(), ctx->bound.boundPubkey.getHash().data(), 32);
  auto svcs = fh->listServicesByOwner(ownerArr, /*includeBalance=*/true);

  ces::Bytes body;
  ces::Buffer::put<uint32_t>(body, static_cast<uint32_t>(svcs.size()));
  for (const auto& s : svcs) {
    putLenPrefixedStr(body, s.path);
    putLenPrefixedStr(body, s.codePath);
    body.insert(body.end(), s.codeSha256.begin(), s.codeSha256.end());
    body.insert(body.end(), s.programPubkey.begin(), s.programPubkey.end());

    uint8_t state =
        (s.wakePolicy == static_cast<uint8_t>(ServiceWakePolicy::WakeOnCall))
            ? static_cast<uint8_t>(ServiceRunState::Hibernated)
            : static_cast<uint8_t>(ServiceRunState::Offline);
    uint64_t pid = 0, startedAt = 0, rss = 0;
    uint32_t cpuBp = 0;
    uint16_t rpcPort = 0;
  uint64_t balance = s.balance;
  if (auto nit = H->byName_.find(s.path);
      nit != H->byName_.end() && !nit->second.empty()) {
    uint64_t p = *nit->second.begin();
    if (auto iit = H->instances_.find(p); iit != H->instances_.end()) {
      iit->second->lastKnownBalance = s.balance;
      balance = (s.balance > iit->second->pendingDebit)
                    ? (s.balance - iit->second->pendingDebit)
                    : 0;
      if (!iit->second->hibernating) {
        state = static_cast<uint8_t>(ServiceRunState::Online);
        pid = iit->second->pid;
        startedAt = iit->second->startedAtUs;
        cpuBp = iit->second->cpuBasisPoints;
        rss = iit->second->rssBytes;
        rpcPort = iit->second->rpcPort;
      }
    }
  }
  body.push_back(state);
  ces::Buffer::put<uint64_t>(body, pid);
  ces::Buffer::put<uint64_t>(body, balance);
    ces::Buffer::put<uint64_t>(body, startedAt);
    ces::Buffer::put<uint32_t>(body, cpuBp);
    ces::Buffer::put<uint64_t>(body, rss);
    ces::Buffer::put<uint16_t>(body, rpcPort);
    body.push_back(s.wakePolicy);
    ces::Buffer::put<uint32_t>(body, s.idleSleepS);
    body.push_back(s.tier);
    ces::Buffer::put<uint64_t>(body, s.memMax);
  }
  sendResponseAndLoop(ctx, CES_OK, wrapVarResp(body));
}

// 0x0d SERVICE_DESTROY (owner): kill Activation + delete kFileTypeService + refund
//   Req:  [u16 targetLen][target]
//   Resp: [u64 refunded]
void dispatchServiceDestroy(std::shared_ptr<ReqCtx> ctx, ces::Bytes pre) {
  ces::Buffer buf(std::move(pre));
  std::string rawTarget;
  try {
    uint16_t len = buf.get<uint16_t>();
    if (len == 0 || len > kMaxNameLen) {
      sendErrorAndLoop(ctx, CES_ERROR_BAD_NAME); return;
    }
    rawTarget = buf.getBytes<std::string>(len);
  } catch (const std::out_of_range&) {
    sendErrorAndLoop(ctx, CES_ERROR_BAD_INPUT); return;
  }

  CesServer* server = reqServer(ctx);
  FileHandler* fh = server->fileHandler();
  ComputeHandler* H = server->computeHandler();
  if (!fh || !H) { sendErrorAndLoop(ctx, CES_ERROR_COMPUTE_NO_FILE_HANDLER); return; }

  ComputeResolveResult resolved;
  if (!H->resolveTarget(rawTarget, resolved) || !resolved.exists ||
      !resolved.isService || !resolved.redirect.empty()) {
    sendErrorAndLoop(ctx, CES_ERROR_FILE_NOT_FOUND); return;
  }
  if (std::memcmp(resolved.ownerPubkey.data(),
                  ctx->bound.boundPubkey.getHash().data(), 32) != 0) {
    sendErrorAndLoop(ctx, CES_ERROR_NOT_OWNER); return;
  }

  // Stop any live Activation first so it cannot touch the store during delete.
  afterPendingStart(*H, resolved.path, [ctx, H, fh, path = resolved.path]() {
    if (auto it = H->byName_.find(path); it != H->byName_.end()) {
      std::vector<uint64_t> ids(it->second.begin(), it->second.end());
      for (uint64_t pid : ids) killByPid(*H, pid);
    }

    FileHandler::ServiceDestroyResp r = fh->destroyService(
        path, ctx->bound.boundPubkey, ctx->reqNonce, ctx->reqSigHash);
    if (r.status != CES_OK) { sendErrorAndLoop(ctx, r.status); return; }

    ces::Bytes resp;
    ces::Buffer::put<uint64_t>(resp, r.refunded);
    sendResponseAndLoop(ctx, CES_OK, std::move(resp));
  });
}

// 0x0e CALL_BY_NAME (any signer): paid call by target, auto-waking WakeOnCall
//   Req preamble: [u16 targetLen][target][u64 value][u32 memoLen][32B memoHash]
//   Req body:     memo bytes
//   Resp:         identical to 0x06 CALL ([u32 replyLen][32B sha256] + body)
void dispatchCallByName(std::shared_ptr<ReqCtx> ctx, ces::Bytes pre) {
  ces::Buffer buf(std::move(pre));
  std::string target;
  uint64_t value = 0;
  uint32_t memoLen = 0;
  std::array<uint8_t, 32> memoHash{};
  try {
    uint16_t tlen = buf.get<uint16_t>();
    if (tlen == 0 || tlen > kMaxNameLen) {
      ctx->errorAndClose(CES_ERROR_BAD_NAME); return;
    }
    target = buf.getBytes<std::string>(tlen);
    value = buf.get<uint64_t>();
    memoLen = buf.get<uint32_t>();
    memoHash = buf.get<std::array<uint8_t, 32>>();
  } catch (const std::out_of_range&) {
    ctx->errorAndClose(CES_ERROR_BAD_INPUT); return;
  }
  if (memoLen > CES_L2_CALL_MAX_MEMO) {
    ctx->errorAndClose(CES_ERROR_BAD_INPUT); return;
  }

  ctx->readBody(memoLen, [ctx, target, value, memoHash](
                             std::shared_ptr<ces::Bytes> memo) {
    minx::Hash got = ces::sha256(memo->data(), memo->size());
    if (std::memcmp(got.data(), memoHash.data(), 32) != 0) {
      sendErrorAndLoop(ctx, CES_ERROR_INTERNAL); return;
    }
    CesServer* server = reqServer(ctx);
    ComputeHandler* H = server->computeHandler();

    ComputeResolveResult info;
    if (!H->resolveTarget(target, info) || !info.exists ||
        !info.redirect.empty()) {
      sendErrorAndLoop(ctx, CES_ERROR_TARGET_NOT_FOUND); return;
    }
    if (info.state == static_cast<uint8_t>(ServiceRunState::Offline)) {
      sendErrorAndLoop(ctx, CES_ERROR_COMPUTE_SERVICE_OFFLINE); return;
    }

    const auto& cfg = server->_config();
    const int64_t queryFee =
        static_cast<int64_t>(server->discountFee(FeeKind::Query, cfg.feeQuery));
    const int64_t errFee = static_cast<int64_t>(cfg.getFeeError());
    auto charged = std::make_shared<bool>(false);
    auto chargeCallFee = [server, ctx, queryFee, errFee, charged]() -> uint8_t {
      auto chg = chargeSignerSync(
          server, ctx->bound.boundPubkey, queryFee,
          CES_NONCELESS, ctx->reqSigHash, errFee, /*allowMissingOrigin=*/false);
      if (chg.duplicate) return CES_ERROR_WRONG_NONCE;
      if (chg.status == CES_OK && queryFee > 0) *charged = true;
      return chg.status;
    };
    auto refundCallFee = [server, ctx, queryFee, charged]() {
      if (!*charged || queryFee <= 0) return;
      *charged = false;
      minx::Hash signerHash = ctx->bound.boundPubkey.getHash();
      server->_l2Transact([&](ces::LedgerTxn& t) {
        t.credit(signerHash, queryFee);
      });
    };

    auto deliverToPid = [ctx, server, H, value, memo](uint64_t pid) {
      minx::Hash signer = ctx->bound.boundPubkey.getHash();
      ces::Bytes blob;
      ces::Buffer::put<uint64_t>(blob, pid);
      blob.insert(blob.end(), memo->begin(), memo->end());
      uint8_t rc = server->enqueueChannelL2Call(H, signer, value,
                                                std::move(blob), ctx);
      if (rc != CES_OK) { sendErrorAndLoop(ctx, rc); return; }
    };

    if (info.state == static_cast<uint8_t>(ServiceRunState::Online)) {
      const uint8_t feeRc = chargeCallFee();
      if (feeRc != CES_OK) { sendErrorAndLoop(ctx, feeRc); return; }
      deliverToPid(info.pid);
      return;
    }
    // Hibernated WakeOnCall service: validate wake eligibility inside
    // ensureServiceRunning before charging the caller's query fee.
    H->ensureServiceRunning(
        info.path, /*autoWake=*/true,
        [ctx, deliverToPid = std::move(deliverToPid)](uint8_t wrc, uint64_t pid) {
          if (wrc != CES_OK || pid == 0) {
            sendErrorAndLoop(ctx, wrc != CES_OK ? wrc : static_cast<uint8_t>(CES_ERROR_INTERNAL));
            return;
          }
          deliverToPid(pid);
        },
        std::move(chargeCallFee), std::move(refundCallFee));
  });
}

} // namespace

// ---------------------------------------------------------------------------
// ComputeHandler methods
// ---------------------------------------------------------------------------

ComputeHandler::ComputeHandler(CesServer* server) : server_(server) {}
ComputeHandler::~ComputeHandler() = default;

void ComputeHandler::serve(std::shared_ptr<minx::RudpStream> stream,
                           BoundChannelContext bound) {
  if (stopped_.load()) return;
  CesPlexProtocol proto;
  ComputeHandler* self = this;
  // accepts() also gates "still serving?" — false on stop() ends the loop.
  proto.accepts = [self](uint8_t verb) {
    return !self->stopped_.load() &&
           verb >= kVerbLaunch && verb <= kVerbCallByName;
  };
  proto.dispatch = [](std::shared_ptr<ReqCtx> ctx, ces::Bytes pre) {
    switch (ctx->verb) {
      case kVerbLaunch:         dispatchLaunch        (ctx, std::move(pre)); break;
      case kVerbKill:           dispatchKill          (ctx, std::move(pre)); break;
      case kVerbList:           dispatchList          (ctx, std::move(pre)); break;
      case kVerbStat:           dispatchStat          (ctx, std::move(pre)); break;
      case kVerbInstances:      dispatchInstances     (ctx, std::move(pre)); break;
      case kVerbCall:           dispatchCall          (ctx, std::move(pre)); break;
      case kVerbResolve:        dispatchResolve       (ctx, std::move(pre)); break;
      case kVerbServiceCreate:  dispatchServiceCreate (ctx, std::move(pre)); break;
      case kVerbServiceUpdate:  dispatchServiceUpdate (ctx, std::move(pre)); break;
      case kVerbServiceStart:   dispatchServiceStart  (ctx, std::move(pre)); break;
      case kVerbServiceStop:    dispatchServiceStop   (ctx, std::move(pre)); break;
      case kVerbServiceList:    dispatchServiceList   (ctx, std::move(pre)); break;
      case kVerbServiceDestroy: dispatchServiceDestroy(ctx, std::move(pre)); break;
      case kVerbCallByName:     dispatchCallByName    (ctx, std::move(pre)); break;
      default:                  ctx->error(CES_ERROR_BAD_INPUT); break;
    }
  };
  cesPlexServe(std::move(stream), std::move(bound), server_,
               std::move(proto));
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

// Read a running instance's extension metadata (manifest + caps + commands +
// config defaults). Synchronous hop onto rpcTaskIO_. false if pid is unknown.
bool ComputeHandler::extInfo(uint64_t pid, ComputeExtInfo& out) {
  CesServer* server = server_;
  if (!server) return false;
  auto ex = server->_rpcTaskIOExecutor();
  if (!ex) return false;
  std::mutex m; std::condition_variable cv; bool done = false, found = false;
  ComputeExtInfo info;
  boost::asio::post(ex, [&]() {
    auto it = instances_.find(pid);
    if (it != instances_.end()) {
      auto& inst = it->second;
      info.name           = inst->extName;
      info.version        = inst->extVersion;
      info.description    = inst->extDescription;
      info.isExtension    = inst->isExtension;
      info.caps           = inst->extCaps;
      info.commands       = inst->extCommands;
      info.configDefaults = inst->extConfigDefaults;
      found = true;
    }
    std::lock_guard<std::mutex> lk(m); done = true; cv.notify_all();
  });
  std::unique_lock<std::mutex> lk(m);
  cv.wait(lk, [&]{ return done; });
  if (found) out = std::move(info);
  return found;
}

// Send an EXT_REQ (status/command) to a running extension and block for the
// EXT_REP, up to timeoutMs. `out` is the reply payload (after the status byte).
// false on timeout, unknown pid, non-extension, or a child-side error.
bool ComputeHandler::extRequest(uint64_t pid, uint8_t kind, const ces::Bytes& in,
                                ces::Bytes& out, int timeoutMs) {
  CesServer* server = server_;
  if (!server) return false;
  auto ex = server->_rpcTaskIOExecutor();
  if (!ex) return false;
  auto pend = std::make_shared<ExtPending>();
  boost::asio::post(ex, [this, pend, pid, kind, in]() {
    auto it = instances_.find(pid);
    if (it == instances_.end() || !it->second->isExtension) {
      std::lock_guard<std::mutex> lk(pend->m);
      pend->done = true; pend->ok = false; pend->cv.notify_all();
      return;
    }
    uint16_t corr = extCorr_++; if (corr == 0) corr = extCorr_++;
    pend->corr = corr;
    extPending_[corr] = pend;
    ces::Bytes b; b.reserve(1 + in.size());
    b.push_back(kind);
    b.insert(b.end(), in.begin(), in.end());
    enqueueOutbound(it->second, makeFrame(kIpcTagExtReq, corr, b.data(), b.size()));
  });
  std::unique_lock<std::mutex> lk(pend->m);
  bool got = pend->cv.wait_for(lk, std::chrono::milliseconds(timeoutMs),
                               [&]{ return pend->done; });
  bool ok = got && pend->ok;
  if (ok) out = pend->reply;
  lk.unlock();
  if (!got) {
    boost::asio::post(ex, [this, pend]() {
      pend->dead = true;
      if (pend->corr) extPending_.erase(pend->corr);
    });
  }
  return ok;
}

// Tell a running extension whether any webadmin client is watching its panel
// (drives the child's change-detect push tick). One-way, best-effort,
// idempotent — webadmin re-sends it periodically so a relaunched child
// re-arms on its own.
void ComputeHandler::extPanelWatch(uint64_t pid, bool on) {
  CesServer* server = server_;
  if (!server) return;
  auto ex = server->_rpcTaskIOExecutor();
  if (!ex) return;
  boost::asio::post(ex, [this, pid, on]() {
    auto it = instances_.find(pid);
    if (it == instances_.end() || !it->second->isExtension) return;
    ces::Bytes b{static_cast<uint8_t>(on ? 1 : 0)};
    if (const uint32_t ms = panelCheckMs_.load()) ces::Buffer::put<uint32_t>(b, ms);
    enqueueOutbound(it->second, makeFrame(kIpcTagExtUiWatch, 0, b.data(), b.size()));
  });
}

// Push a config blob to a running extension (one-way on_config). Best-effort.
void ComputeHandler::extConfig(uint64_t pid, const std::string& cfg) {
  CesServer* server = server_;
  if (!server) return;
  auto ex = server->_rpcTaskIOExecutor();
  if (!ex) return;
  boost::asio::post(ex, [this, pid, cfg]() {
    auto it = instances_.find(pid);
    if (it == instances_.end() || !it->second->isExtension) return;
    enqueueOutbound(it->second, makeFrame(kIpcTagExtConfig, 0,
      reinterpret_cast<const uint8_t*>(cfg.data()), cfg.size()));
  });
}

void ComputeHandler::fundingDrain() {
  // Bounded wait for in-flight ces.request_funds remote transfers so the
  // CesServer isn't torn down under one. Each is bounded by CesClient's own
  // network timeout anyway.
  for (int i = 0; i < 100 && fundingInFlight_.load() > 0; ++i)
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
}

void ComputeHandler::killBySource(const std::string& sourceName) {
  CesServer* server = server_;
  if (!server) return;
  auto io = server->_rpcTaskIOExecutor();
  if (!io) return;
  boost::asio::post(io, [this, sourceName]() {
    auto it = byName_.find(sourceName);
    if (it == byName_.end()) return;
    std::vector<uint64_t> ids(it->second.begin(), it->second.end());
    for (uint64_t pid : ids) killByPid(*this, pid);
  });
}

void ComputeHandler::reloadBySource(const std::string& sourceName) {
  CesServer* server = server_;
  if (!server) return;
  auto io = server->_rpcTaskIOExecutor();
  if (!io) return;
  // Kill then relaunch as ONE strand task: launchInternal mutates byName_/
  // instances_/port-leases and MUST run on this strand, never the caller's
  // thread. Kill precedes launch in program order, so the fresh pid is not yet
  // in byName_ when the kill loop reads it (no self-kill).
  boost::asio::post(io, [this, sourceName]() {
    auto it = byName_.find(sourceName);
    if (it != byName_.end()) {
      std::vector<uint64_t> ids(it->second.begin(), it->second.end());
      for (uint64_t pid : ids) killByPid(*this, pid);
    }
    launchInternal(sourceName);
  });
}

std::string computeUserError(bool cesIsRoot, const std::string& user) {
  if (!cesIsRoot) return "";
  if (user.empty()) return "ces runs as root, and compute_user is empty";
  const struct passwd* pw = ::getpwnam(user.c_str());
  if (!pw) return "ces runs as root, and compute_user does not exist on this host";
  if (pw->pw_uid == 0 || pw->pw_gid == 0) return "compute_user must not be root";
  return "";
}

uint8_t ComputeHandler::start() {
  CesServer* server = server_;
  const auto& cfg = server->_config();

  if (cfg.computeMaxInstances == 0)
    return CES_ERROR_COMPUTE_DISABLED;

  // The file handler must be up (per-server object, gated by the file-store cap).
  if (server->fileHandler() == nullptr) {
    LOGERROR << "requires builtin:file; refusing to bind";
    return CES_ERROR_COMPUTE_NO_FILE_HANDLER;
  }

  if (const std::string err = computeUserError(::geteuid() == 0, cfg.cesComputeUser);
      !err.empty()) {
    LOGERROR << err << SVAR(cfg.cesComputeUser);
    return CES_ERROR_COMPUTE_DISABLED;
  }

  // Create the workdir eagerly — if we can't, bail now.
  auto workDir = resolveWorkDir(cfg);
  std::error_code ec;
  std::filesystem::create_directories(workDir, ec);
  if (ec) {
    LOGERROR << "workdir unusable"
             << SVAR(workDir.string());
    return CES_ERROR_INTERNAL;
  }

  // Register the file-deletion interlock into THIS server's file handler.
  if (FileHandler* fh = server->fileHandler()) {
    fh->registerDeletionCallback(
      [this](const std::string& name) { onFileDeleted(*this, name); });
    fh->registerBlockCallback(
      [this](const std::string& name) { onFileBlocked(*this, name); });
  }

  resolvedWorkerBinary_ = resolveWorkerBinaryPath(cfg);
  initComputeCgroup(*this);

  // Start supervisor timer + 1Hz idle/pressure hibernation timer on rpcTaskIO_.
  auto io = server->_rpcTaskIOExecutor();
  if (!io) {
    LOGERROR << "rpcTaskIO not available";
    return CES_ERROR_INTERNAL;
  }
  tickTimer_ = std::make_shared<boost::asio::steady_timer>(io);
  idleTimer_ = std::make_shared<boost::asio::steady_timer>(io);
  l2Timer_ = std::make_shared<boost::asio::steady_timer>(io);
  tickRunning_.store(true);
  scheduleNextTick(*this);
  scheduleNextIdleCheck(*this);

  LOGINFO << "bound"
          << VAR(cfg.computeMaxInstances)
          << SVAR(cfg.cesComputeChildBinary)
          << SVAR(resolvedWorkerBinary_)
          << SVAR(workDir.string());
  return CES_OK;
}

void ComputeHandler::endServices() {
  if (!server_ || stopped_.load()) return;
  auto ex = server_->_rpcTaskIOExecutor();
  if (!ex) return;
  auto gone = std::make_shared<std::promise<void>>();
  auto allGone = gone->get_future();
  runSync(ex, [&]() {
    tickRunning_.store(false);   // nothing starts any more
    // Each service holds `all` until it is gone.
    std::shared_ptr<void> all(nullptr, [gone](void*) { gone->set_value(); });
    std::vector<uint64_t> services;
    for (const auto& [pid, inst] : instances_)
      if (inst->isService) services.push_back(pid);
    for (uint64_t pid : services) endService(*this, pid, [all] {});
  });
  // endService bounds each end. This is for a strand that is behind.
  allGone.wait_for(kServiceEndLimit + std::chrono::seconds(1));
}

void ComputeHandler::flushPendingDebits() {
  if (!server_ || stopped_.load()) return;
  auto ex = server_->_rpcTaskIOExecutor();
  if (!ex) return;
  runSync(ex, [&]() {
    if (stopped_.load()) return;
    uint64_t now = monoMicros();
    for (auto& [pid, inst] : instances_) {
      if (!inst) continue;
      accrueUntilNow(*this, *inst);
      flushInstanceDebit(*this, *inst, now);
    }
  });
}

void ComputeHandler::stop() {
  // SIGKILL every instance and cancel the tick.
  stopped_.store(true);
  tickRunning_.store(false);
  if (tickTimer_) {
    boost::system::error_code ec;
    tickTimer_->cancel();
  }
  if (idleTimer_) {
    boost::system::error_code ec;
    idleTimer_->cancel();
  }
  auto starts = std::move(startsInFlight_);
  startsInFlight_.clear();
  for (auto& [pid, end] : starts) end();
  // Kill all instances. Iterate over a snapshot since killByPid erases.
  std::vector<uint64_t> ids;
  ids.reserve(instances_.size());
  for (auto& [pid, _] : instances_) ids.push_back(pid);
  for (uint64_t pid : ids) killByPid(*this, pid);
  // Tear down all cesluaworkerd shard processes.
  auto ws = workers_;
  for (auto& w : ws) handleWorkerDeath(w);
  workers_.clear();
  cleanupComputeCgroup(*this);
  tickTimer_.reset();
  idleTimer_.reset();
  l2Timer_.reset();
}

uint8_t ComputeHandler::launchInternal(const std::string& name) {
  CesServer* server = server_;
  if (!server) return CES_ERROR_COMPUTE_DISABLED;
  const auto& cfg = server->_config();
  if (cfg.computeMaxInstances == 0 || !tickRunning_.load())
    return CES_ERROR_COMPUTE_DISABLED;
  // No user-cap check: extensions are operator infrastructure, exempt from
  // computeMaxInstances (which bounds USER instances). A user filling the cap must never
  // block the operator's own extensions; they are bounded by the compute port range.
  uint16_t clientPort = 0;
  allocateComputePort(*this, cfg, clientPort);   // best-effort; 0 = local-only
  auto portLease = std::make_shared<PortLease>(this, clientPort);
  uint16_t rpcPort = 0;
  allocateComputePort(*this, cfg, rpcPort);   // best-effort 2nd port (/ces/luarpc/1 host)
  auto rpcPortLease = std::make_shared<PortLease>(this, rpcPort);

  // Source file must exist; ownership must be the server. /s/-zone
  // requirement is enforced at deploy time by the file handler's
  // writeServerFile, so we don't double-check the path shape here.
  std::array<uint8_t, 32> ownerPk{};
  uint64_t fileBalance = 0;
  if (!fhReadOwnerAndBalance(server, name, ownerPk, fileBalance)) {
    return CES_ERROR_FILE_NOT_FOUND;
  }
  std::array<uint8_t, 32> serverPk{};
  std::memcpy(serverPk.data(),
              server->_serverKeyPair().getPublicKeyAsHash().data(), 32);
  if (ownerPk != serverPk) {
    LOGWARNING << "internal launch: source not owned by server"
               << SVAR(name);
    return CES_ERROR_NOT_OWNER;
  }

  // /s/ files are unmetered → no upfront fee, no rent debit. Pass
  // upfront=0 so the Instance's bookkeeping field is honest about
  // what was committed.
  //
  // The spawn awaits the child's connect-back asynchronously; success
  // or failure is logged from the callback. CES_OK here means
  // "validated + spawn started," not "child connected."
  uint64_t now = getMicrosSinceEpoch();
  allocateAndSpawnInstance(server, name, ownerPk, 0, now, /*internal=*/true,
    std::make_shared<LaunchSlot>(this), std::move(portLease), std::move(rpcPortLease),
    [name](uint64_t pid) {
      if (pid == 0) {
        LOGWARNING << "internal launch spawn failed"
                   << SVAR(name);
      }
    });
  return CES_OK;
}

void ComputeHandler::restartManualServices() {
  FileHandler* fh = fileHOf(server_);
  if (!fh || !tickRunning_.load()) return;
  auto paths = std::make_shared<const std::vector<std::string>>(fh->startedServices());
  if (!paths->empty()) {
    LOGINFO << "starting the manual services again" << " services=" << paths->size();
  }
  startServicesFrom(std::move(paths), 0);
}

void ComputeHandler::startServicesFrom(
    std::shared_ptr<const std::vector<std::string>> paths, std::size_t at) {
  FileHandler* fh = fileHOf(server_);
  if (!fh || !tickRunning_.load() || at >= paths->size()) return;
  const std::string path = (*paths)[at];
  // The next one is a task of its own, so the other work goes on between two starts.
  auto next = [server = server_, paths, at]() {
    boost::asio::post(server->_rpcTaskIOExecutor(), [server, paths, at]() {
      if (ComputeHandler* H = server->computeHandler()) H->startServicesFrom(paths, at + 1);
    });
  };
  // Its owner can have stopped it while it waited.
  ServiceMeta meta;
  if (!fh->readServiceMeta(path, meta) || !meta.started) { next(); return; }
  ensureServiceRunning(path, /*autoWake=*/false, [fh, path, next](uint8_t rc, uint64_t) {
    if (rc != CES_OK) {
      LOGINFO << "manual service not started again" << SVAR(path) << VAR(int(rc));
    }
    // Its credits ended. After each other error, the next start of the server tries again.
    if (rc == CES_ERROR_COMPUTE_FUND_TOO_LOW) fh->setServiceStarted(path, false);
    next();
  });
}

void ComputeHandler::onApplicationMsg(
    const uint8_t* data, std::size_t len,
    const std::array<uint8_t, 8>& senderPfx) {
  if (!server_) return;
  // Wire shape (op byte already stripped by CesServer::incomingApplication):
  //   [1B flags][8B prog_pfx][2B len BE][N payload]
  if (len < sizeof(uint8_t) + sizeof(uint64_t) + sizeof(uint16_t)) return;
  if (data[0] != 0) return; // flags must be 0 in v1
  std::array<uint8_t, 8> pfx{};
  std::memcpy(pfx.data(), data + 1, 8);
  uint16_t payloadLen = ces::Buffer::peek<uint16_t>(data + 9);
  if (payloadLen > kAppPayloadMax) return;
  if (len < static_cast<size_t>(11 + payloadLen)) return;

  auto it = byPrefix_.find(pfx);
  if (it == byPrefix_.end()) return; // no local instance for this prefix; drop
  // Broadcast to every local instance sharing this content-addressed
  // prefix. Sibling instances see sibling traffic — same as if they
  // were on different servers in the swarm.
  for (uint64_t pid : it->second) {
    auto inst = instances_.find(pid);
    if (inst == instances_.end()) continue;
    // No activity for the idle sleep: anybody sends this for free, and the
    // owner would pay for a service that never sleeps.
    sendDeliverFrame(inst->second, senderPfx, data + 11, payloadLen);
  }
}

bool _computeTestReadProcSample(int pid,
                                uint64_t& outTicks,
                                uint64_t& outRssBytes) {
  ProcSample s;
  if (!readProcSample(static_cast<pid_t>(pid), s)) return false;
  outTicks = s.ticks;
  outRssBytes = s.rssBytes;
  return true;
}

void ComputeHandler::testForceTick() {
  CesServer* server = server_;
  if (!server) return;
  auto ex = server->_rpcTaskIOExecutor();
  if (!ex) return;
  // Post a blocking supervisorTick onto the CesPlex strand and wait
  // for it to finish, so the caller sees side effects synchronously.
  std::mutex m;
  std::condition_variable cv;
  bool done = false;
  boost::asio::post(ex, [&]() {
    supervisorTick(*this, /*forceFlush=*/true);
    std::lock_guard lk(m);
    done = true;
    cv.notify_all();
  });
  std::unique_lock lk(m);
  cv.wait(lk, [&]{ return done; });
}

void ComputeHandler::testForceIdleCheck() {
  CesServer* server = server_;
  if (!server) return;
  auto ex = server->_rpcTaskIOExecutor();
  if (!ex) return;
  runSync(ex, [&]() { idleCheckTick(*this); });
}

size_t ComputeHandler::testFloodDeliver(uint64_t pid, size_t count) {
  CesServer* server = server_;
  if (!server) return 0;
  auto ex = server->_rpcTaskIOExecutor();
  if (!ex) return 0;
  // Push `count` best-effort DELIVER frames at the instance back-to-back
  // inside a SINGLE strand task. Because the task never yields, no
  // async_write completion runs between pushes — nothing drains — so the
  // outbox depth read at the end is the exact saturation point: the cap
  // (kMaxDeliverBacklog) when the flood guard is in place, or `count` when
  // it is not. Deterministic, with no socket-buffer or timing dependence.
  return runSync(ex, [&]() -> size_t {
    auto it = instances_.find(pid);
    if (it == instances_.end()) return 0;
    std::array<uint8_t, 8> sender{};
    std::array<uint8_t, 16> payload{};
    for (size_t i = 0; i < count; ++i)
      sendDeliverFrame(it->second, sender, payload.data(), payload.size());
    return it->second->outbox.size();
  });
}

size_t ComputeHandler::testOutboxBytes(uint64_t pid) {
  CesServer* server = server_;
  if (!server) return 0;
  auto ex = server->_rpcTaskIOExecutor();
  if (!ex) return 0;
  return runSync(ex, [&]() -> size_t {
    auto it = instances_.find(pid);
    return it == instances_.end() ? 0 : it->second->outboxBytes;
  });
}

int ComputeHandler::testInstanceOsPid(uint64_t pid) {
  return runSync(server_->_rpcTaskIOExecutor(), [&]() -> int {
    auto it = instances_.find(pid);
    return it == instances_.end() || it->second->ospid <= 0 ? 0 : it->second->ospid;
  });
}

uint16_t ComputeHandler::testInstanceClientPort(uint64_t pid) {
  CesServer* server = server_;
  if (!server) return 0;
  auto ex = server->_rpcTaskIOExecutor();
  if (!ex) return 0;
  return runSync(ex, [&]() -> uint16_t {
    auto it = instances_.find(pid);
    return it == instances_.end() ? 0 : it->second->clientPort;
  });
}

bool ComputeHandler::testInstanceConnected(uint64_t pid) {
  CesServer* server = server_;
  if (!server) return false;
  auto ex = server->_rpcTaskIOExecutor();
  if (!ex) return false;
  return runSync(ex, [&]() {
    auto it = instances_.find(pid);
    return it != instances_.end() && instConnected(*it->second);
  });
}

void ComputeHandler::testSetIdleCheckEvery(std::chrono::milliseconds every) {
  runSync(server_->_rpcTaskIOExecutor(), [&] {
    idleCheckEvery_ = every;
    scheduleNextIdleCheck(*this);
  });
}

void ComputeHandler::testMakeIdle(uint64_t pid, bool check) {
  runSync(server_->_rpcTaskIOExecutor(), [&] {
    auto it = instances_.find(pid);
    if (it == instances_.end()) return;
    it->second->lastActiveUs =
      getMicrosSinceEpoch() - uint64_t(it->second->idleSleepS) * 1'000'000ULL;
    if (check) idleCheckTick(*this);
  });
}

size_t ComputeHandler::testWaitingStarts() {
  return runSync(server_->_rpcTaskIOExecutor(), [&] { return pendingWakes_.size(); });
}

size_t ComputeHandler::testOpenCalls() {
  return runSync(server_->_rpcTaskIOExecutor(), [&] { return pendingL2_.size(); });
}

size_t ComputeHandler::testRunningCalls(uint64_t pid) {
  return runSync(server_->_rpcTaskIOExecutor(), [&]() -> size_t {
    auto it = instances_.find(pid);
    return it == instances_.end() ? 0 : it->second->runningCalls.size();
  });
}

bool ComputeHandler::testInstanceOnWorker(uint64_t pid) {
  CesServer* server = server_;
  if (!server) return false;
  auto ex = server->_rpcTaskIOExecutor();
  if (!ex) return false;
  return runSync(ex, [&]() {
    auto it = instances_.find(pid);
    return it != instances_.end() && it->second->worker != nullptr;
  });
}

uint32_t ComputeHandler::workerProcessCount() {
  CesServer* server = server_;
  if (!server) return 0;
  auto ex = server->_rpcTaskIOExecutor();
  if (!ex) return 0;
  return runSync(ex, [&]() -> uint32_t {
    uint32_t n = 0;
    for (const auto& w : workers_) {
      if (w && !w->dead && w->connected) ++n;
    }
    return n;
  });
}

uint64_t ComputeHandler::totalWorkerRssBytes() {
  CesServer* server = server_;
  if (!server) return 0;
  auto ex = server->_rpcTaskIOExecutor();
  if (!ex) return 0;
  return runSync(ex, [&]() -> uint64_t {
    uint64_t total = 0;
    for (const auto& w : workers_) {
      if (!w || w->dead || w->ospid <= 0) continue;
      ProcSample ps;
      if (readProcSample(w->ospid, ps)) {
        w->rssBytes = ps.rssBytes;
        total += ps.rssBytes;
      } else {
        total += w->rssBytes;
      }
    }
    return total;
  });
}

uint16_t ComputeHandler::testInstanceRpcPort(uint64_t pid) {
  CesServer* server = server_;
  if (!server) return 0;
  auto ex = server->_rpcTaskIOExecutor();
  if (!ex) return 0;
  return runSync(ex, [&]() -> uint16_t {
    auto it = instances_.find(pid);
    return it == instances_.end() ? 0 : it->second->rpcPort;
  });
}

// ---------------------------------------------------------------------------
// /ces/lua/1 + /ces/peer/1 + Compute Service cross-handler primitives — all
// run on rpcTaskIO_'s strand. See compute_handler.h.
// ---------------------------------------------------------------------------

namespace {

std::string hexLower32(const uint8_t* p) {
  static const char kHex[] = "0123456789abcdef";
  std::string out(64, '0');
  for (size_t i = 0; i < 32; ++i) {
    out[i * 2]     = kHex[p[i] >> 4];
    out[i * 2 + 1] = kHex[p[i] & 0xF];
  }
  return out;
}

bool validTargetChars(const std::string& s) {
  if (s.empty() || s.size() > kMaxNameLen) return false;
  for (unsigned char c : s) {
    if (c < 0x21 || c == 0x7f) return false;
  }
  return true;
}

bool hasLuaSuffix(const std::string& p) {
  return p.size() >= 4 && p.compare(p.size() - 4, 4, ".lua") == 0;
}

} // namespace

bool ComputeHandler::expandServiceCreatePath(const std::string& rawPath,
                                             std::string& outPath) {
  outPath.clear();
  if (!server_ || !validTargetChars(rawPath)) return false;
  if (rawPath[0] == '/') {
    if (FileHandler::checkName(rawPath) != CES_OK) return false;
    outPath = rawPath;
    return true;
  }
  std::string kn, rel;
  if (rawPath[0] == '@') {
    auto slash = rawPath.find('/');
    if (slash == std::string::npos || slash <= 1 || slash + 1 >= rawPath.size())
      return false;
    kn = rawPath.substr(1, slash - 1);
    rel = rawPath.substr(slash + 1);
  } else if (auto at = rawPath.rfind('@'); at != std::string::npos) {
    if (at == 0 || at + 1 >= rawPath.size()) return false;
    rel = rawPath.substr(0, at);
    kn = rawPath.substr(at + 1);
    if (rel.find('/') != std::string::npos || kn.find('/') != std::string::npos)
      return false;
  } else {
    return false;
  }
  minx::Hash ownerKey{};
  if (!server_->_l2QueryKeyNameByNameSync(kn, ownerKey)) return false;
  std::string expanded = "/h/" + hexLower32(ownerKey.data()) + "/" + rel;
  if (FileHandler::checkName(expanded) != CES_OK) return false;
  outPath = std::move(expanded);
  return true;
}

bool ComputeHandler::resolveTarget(const std::string& rawTarget,
                                   ComputeResolveResult& out,
                                   bool allowAliasHop) {
  out = ComputeResolveResult{};
  if (!server_) return false;
  FileHandler* fh = server_->fileHandler();
  if (!fh || !validTargetChars(rawTarget)) return false;
  out.plexPort = server_->_rpcBoundPort() ? server_->_rpcBoundPort()
                                          : server_->_config().rpcPort;

  std::vector<std::string> candidates;
  auto pushWithLuaFallback = [&](const std::string& p) {
    if (FileHandler::checkName(p) == CES_OK) {
      candidates.push_back(p);
      if (!hasLuaSuffix(p)) {
        std::string pLua = p + ".lua";
        if (FileHandler::checkName(pLua) == CES_OK) candidates.push_back(pLua);
      }
    }
  };

  if (rawTarget[0] == '/') {
    // Explicit zone path (/h/..., /f/..., /p/..., /s/...).
    if (rawTarget.rfind("/m/", 0) == 0) return false;
    pushWithLuaFallback(rawTarget);
  } else if (rawTarget[0] == '@' && rawTarget.find('/') != std::string::npos) {
    // User-scoped @<keyname>/<rel>
    auto slash = rawTarget.find('/');
    std::string kn = rawTarget.substr(1, slash - 1);
    std::string rel = rawTarget.substr(slash + 1);
    minx::Hash ownerKey{};
    if (!kn.empty() && !rel.empty() &&
        server_->_l2QueryKeyNameByNameSync(kn, ownerKey)) {
      pushWithLuaFallback("/h/" + hexLower32(ownerKey.data()) + "/" + rel);
    }
  } else if (auto at = rawTarget.rfind('@');
             at != std::string::npos && at > 0 && at + 1 < rawTarget.size() &&
             rawTarget.find('/') == std::string::npos) {
    // Single-segment email-style <rel>@<keyname>
    std::string rel = rawTarget.substr(0, at);
    std::string kn = rawTarget.substr(at + 1);
    minx::Hash ownerKey{};
    if (server_->_l2QueryKeyNameByNameSync(kn, ownerKey)) {
      pushWithLuaFallback("/h/" + hexLower32(ownerKey.data()) + "/" + rel);
    }
  } else if (rawTarget.find('/') == std::string::npos) {
    // Top-level global @<keyname> or bare <keyname>
    std::string kn = (rawTarget[0] == '@') ? rawTarget.substr(1) : rawTarget;
    minx::Hash pk{};
    if (!kn.empty() && server_->_l2QueryKeyNameByNameSync(kn, pk)) {
      std::array<uint8_t, 32> pkArr{};
      std::memcpy(pkArr.data(), pk.data(), 32);
      std::string foundPath;
      if (fh->findPathByProgramPubkey(pkArr, foundPath)) {
        candidates.push_back(foundPath);
      } else if (allowAliasHop) {
        std::string aliasStr;
        if (server_->_l2QueryAccountAliasStringSync(pk, aliasStr) &&
            aliasStr.rfind("service:", 0) == 0) {
          std::string dest = aliasStr.substr(8);
          if (!validTargetChars(dest)) return false;
          if (dest.find("://") != std::string::npos) {
            out.exists = true;
            out.redirect = dest;
            return true;
          }
          // Local 1-hop non-recursive alias redirect (e.g. "service:/h/.../app").
          return resolveTarget(dest, out, /*allowAliasHop=*/false);
        }
      }
    }
  }

  for (const auto& cand : candidates) {
    ServiceMeta meta;
    if (!fh->readServiceMeta(cand, meta, /*includeBalance=*/false,
                             /*requireService=*/false)) {
      continue;
    }
    const Instance* live = nullptr;
    if (auto nit = byName_.find(meta.path);
        nit != byName_.end() && !nit->second.empty()) {
      if (auto iit = instances_.find(*nit->second.begin());
          iit != instances_.end() && !iit->second->hibernating)
        live = iit->second.get();
    }
    // A dormant flat file does not resolve, so RESOLVE does not show that a
    // path exists.
    if (!meta.isService && !live) continue;
    out.exists = true;
    out.isService = meta.isService;
    out.path = meta.path;
    out.codePath = meta.codePath;
    out.codeSha256 = meta.codeSha256;
    // Strip owner and program keys for non-service flat files so unauthenticated
    // RESOLVE cannot be used as a free metadata oracle on arbitrary files.
    if (meta.isService) {
      out.ownerPubkey = meta.ownerPubkey;
      out.programPubkey = meta.programPubkey;
    }
    out.wakePolicy = meta.wakePolicy;
    out.idleSleepS = meta.idleSleepS;
    out.tier = meta.tier;
    out.memMax = meta.memMax;

    if (live) {
      out.state = static_cast<uint8_t>(ServiceRunState::Online);
      out.runningCodeSha256 = live->codeSha256;
      out.tier = static_cast<uint8_t>(live->worker ? ServiceTier::Micro
                                                   : ServiceTier::Dedicated);
      out.pid = live->pid;
      out.rpcPort = live->rpcPort;
      out.acceptsConn = live->acceptsConnections;
      out.startedAtUs = live->startedAtUs;
      out.manifestName = live->extName;
      out.manifestVersion = live->extVersion;
      out.manifestDesc = live->extDescription;
      out.canWake = true;
      out.lowBalance = false;
      return true;
    }
    // Only a service gets here. Check wake funding from ledger balance without
    // waking the service.
    out.state = static_cast<uint8_t>(
        meta.wakePolicy == static_cast<uint8_t>(ServiceWakePolicy::WakeOnCall)
            ? ServiceRunState::Hibernated
            : ServiceRunState::Offline);
    if (isServerZone(meta.path)) {
      out.canWake = true;
      out.lowBalance = false;
    } else {
      bool hasProg = false;
      for (uint8_t b : meta.programPubkey) {
        if (b != 0) { hasProg = true; break; }
      }
      if (hasProg) {
        minx::Hash progKey{};
        std::memcpy(progKey.data(), meta.programPubkey.data(), 32);
        const int64_t rawBal = server_->_l2ProgramAccountBalanceSync(progKey);
        meta.balance = rawBal < 0 ? 0 : static_cast<uint64_t>(rawBal);
      }
      out.canWake = serviceHasWakeFunds(server_, fh, meta);
      out.lowBalance = !out.canWake;
    }
    return true;
  }
  return false;
}

void ComputeHandler::ensureServiceRunning(
    const std::string& servicePath, bool autoWake,
    std::function<void(uint8_t rc, uint64_t pid)> done,
    std::function<uint8_t()> chargeCaller,
    std::function<void()> refundCaller) {
  if (!server_ || stopped_.load() || !tickRunning_.load()) {
    if (done) done(CES_ERROR_COMPUTE_DISABLED, 0);
    return;
  }
  // 1. Already running? Singleton fast path! (If currently draining on_sleep()
  // hibernation, validate wake eligibility first, then coalesce onto pendingWakes_.)
  bool isDraining = false;
  if (auto nit = byName_.find(servicePath);
      nit != byName_.end() && !nit->second.empty()) {
    uint64_t pid = *nit->second.begin();
    if (auto iit = instances_.find(pid); iit != instances_.end()) {
      if (iit->second->hibernating) {
        isDraining = true;
      } else {
        if (chargeCaller) {
          const uint8_t feeRc = chargeCaller();
          if (feeRc != CES_OK) {
            if (done) done(feeRc, 0);
            return;
          }
        }
        iit->second->lastActiveUs = getMicrosSinceEpoch();
        if (done) done(CES_OK, pid);
        return;
      }
    }
  }
  // 2. Wake/start already in flight? Coalesce waiters onto the single spawn!
  if (!isDraining) {
    if (auto wit = pendingWakes_.find(servicePath); wit != pendingWakes_.end()) {
      if (chargeCaller) {
        const uint8_t feeRc = chargeCaller();
        if (feeRc != CES_OK) {
          if (done) done(feeRc, 0);
          return;
        }
      }
      if (done) wit->second.push_back(std::move(done));
      return;
    }
  }

  FileHandler* fh = server_->fileHandler();
  if (!fh) {
    if (done) done(CES_ERROR_COMPUTE_NO_FILE_HANDLER, 0);
    return;
  }
  ServiceMeta meta;
  if (!fh->readServiceMeta(servicePath, meta, /*includeBalance=*/true,
                           /*requireService=*/true)) {
    if (done) done(CES_ERROR_FILE_NOT_FOUND, 0);
    return;
  }
  if (autoWake &&
      meta.wakePolicy == static_cast<uint8_t>(ServiceWakePolicy::Manual)) {
    if (done) done(CES_ERROR_COMPUTE_SERVICE_OFFLINE, 0);
    return;
  }

  // Verify the SHA-256 pin and ownership continuity before charging or
  // spawning. The code itself is read when the start is paid for.
  std::array<uint8_t, 32> actualSha{};
  std::array<uint8_t, 32> codeOwner{};
  uint8_t crc = fh->codeSha256(meta.codePath, meta.ownerPubkey, actualSha,
                               &codeOwner);
  if (crc != CES_OK) {
    if (done) done(crc, 0);
    return;
  }
  if (meta.hasCodePin && actualSha != meta.codeSha256) {
    if (done) done(CES_ERROR_COMPUTE_CODE_MISMATCH, 0);
    return;
  }
  // A service with --unpin follows one author. A new file of somebody else at the same
  // path is not that code. An older sidecar names no author.
  const bool follows = meta.allowForeignUnpinned &&
      (meta.codeAuthor == codeOwner || meta.codeAuthor == std::array<uint8_t, 32>{});
  if (!meta.hasCodePin && codeOwner != meta.ownerPubkey && !follows) {
    if (done) done(CES_ERROR_COMPUTE_CODE_MISMATCH, 0);
    return;
  }

  const auto& cfg = server_->_config();
  const bool serverZone = isServerZone(meta.path);
  const bool privileged = serverZone && isServerZone(meta.codePath);

  if (!isDraining && !privileged &&
      launchSlotsInUse(*this) >= cfg.computeMaxInstances) {
    if (done) done(CES_ERROR_COMPUTE_MAX_INSTANCES, 0);
    return;
  }

  const uint64_t upfront = serviceWakeUpfront(server_, meta);
  if (!serviceHasWakeFunds(server_, fh, meta)) {
    if (done) done(CES_ERROR_COMPUTE_FUND_TOO_LOW, 0);
    return;
  }

  // All synchronous pre-spawn checks passed: charge the caller now.
  if (chargeCaller) {
    const uint8_t feeRc = chargeCaller();
    if (feeRc != CES_OK) {
      if (done) done(feeRc, 0);
      return;
    }
  }

  if (isDraining) {
    if (done) pendingWakes_[servicePath].push_back(std::move(done));
    return;
  }

  std::string codeStr;
  crc = fh->readCodeBytesAndSha256(meta.codePath, meta.ownerPubkey, codeStr, actualSha);
  // The hash above can come from memory, and a WRITE on a full disk changes the bytes
  // and not the sidecar. The pin is for the bytes that run.
  if (crc == CES_OK && meta.hasCodePin && actualSha != meta.codeSha256)
    crc = CES_ERROR_COMPUTE_CODE_MISMATCH;
  if (crc != CES_OK) {
    if (refundCaller) refundCaller();
    if (done) done(crc, 0);
    return;
  }

  if (upfront > 0 && !fhDebitBalance(server_, meta.path, upfront)) {
    if (refundCaller) refundCaller();
    if (done) done(CES_ERROR_COMPUTE_FUND_TOO_LOW, 0);
    return;
  }

  // Register coalesced waiter list BEFORE spawning.
  auto& waiters = pendingWakes_[servicePath];
  if (done) waiters.push_back(std::move(done));

  auto launchSlot = std::make_shared<LaunchSlot>(this);

  SpawnServiceOpts opts;
  opts.isService = true;
  opts.codePath = meta.codePath;
  opts.codeSha256 = actualSha;
  opts.preloadedSrc.assign(
      reinterpret_cast<const uint8_t*>(codeStr.data()),
      reinterpret_cast<const uint8_t*>(codeStr.data()) + codeStr.size());
  opts.wakePolicy = meta.wakePolicy;
  opts.idleSleepS = meta.idleSleepS;
  opts.tier = meta.tier;
  opts.memMax = meta.memMax;

  const bool manual = meta.wakePolicy == static_cast<uint8_t>(ServiceWakePolicy::Manual);
  auto finishWake = [this, servicePath, upfront, serverZone, manual](uint64_t pid,
                                                                     bool hostFailure) {
    if (pid == 0 && hostFailure && upfront > 0 && !serverZone && server_) {
      // Refund upfront commitment only on host/worker failure (never on tenant
      // script errors).
      fhCreditBalance(server_, servicePath, upfront);
    }
    if (pid != 0 && manual)
      if (FileHandler* files = fileHOf(server_)) files->setServiceStarted(servicePath, true);
    // The idle time counts from the end of the start.
    if (auto live = instances_.find(pid); live != instances_.end())
      live->second->lastActiveUs = getMicrosSinceEpoch();
    auto it = pendingWakes_.find(servicePath);
    if (it == pendingWakes_.end()) return;
    auto cbs = std::move(it->second);
    pendingWakes_.erase(it);
    uint8_t rc = (pid != 0) ? CES_OK : CES_ERROR_INTERNAL;
    for (auto& cb : cbs) {
      if (cb) cb(rc, pid);
    }
  };

  uint64_t now = getMicrosSinceEpoch();
  const bool useWorkerPool =
      !privileged &&
      meta.tier == static_cast<uint8_t>(ServiceTier::Micro) &&
      !resolvedWorkerBinary_.empty();
  if (useWorkerPool) {
    allocateAndSpawnOnWorker(
        server_, meta.path, meta.ownerPubkey, upfront, now,
        std::move(launchSlot), std::move(finishWake), opts);
    return;
  }

  uint16_t clientPort = 0, rpcPort = 0;
  allocateComputePort(*this, cfg, clientPort);
  auto portLease = std::make_shared<PortLease>(this, clientPort);
  allocateComputePort(*this, cfg, rpcPort);
  auto rpcPortLease = std::make_shared<PortLease>(this, rpcPort);

  allocateAndSpawnInstance(
      server_, meta.path, meta.ownerPubkey, upfront, now,
      /*internal=*/privileged, std::move(launchSlot),
      std::move(portLease), std::move(rpcPortLease),
      [finishWake = std::move(finishWake)](uint64_t pid) mutable {
        // No pid means that the child never got the program.
        finishWake(pid, /*hostFailure=*/pid == 0);
      }, &opts);
}

void ComputeHandler::waitForListener(uint64_t pid, int timeoutMs,
                                     std::function<void(uint8_t rc)> done) {
  auto it = instances_.find(pid);
  if (it == instances_.end()) {
    if (done) done(CES_ERROR_COMPUTE_INSTANCE_NOT_FOUND);
    return;
  }
  auto inst = it->second;
  if (inst->acceptsConnections) {
    if (done) done(CES_OK);
    return;
  }
  auto io = server_ ? server_->_rpcTaskIOExecutor() : boost::asio::any_io_executor();
  if (!io) {
    if (done) done(CES_ERROR_NOT_LISTENING);
    return;
  }
  auto w = std::make_shared<Instance::ListenWaiter>();
  w->timer = std::make_shared<boost::asio::steady_timer>(io);
  w->done = std::move(done);
  inst->listenWaiters.push_back(w);
  w->timer->expires_after(std::chrono::milliseconds(timeoutMs > 0 ? timeoutMs : 2000));
  w->timer->async_wait([inst, w](const boost::system::error_code& ec) {
    if (ec || w->fired) return;
    w->fired = true;
    auto& vec = inst->listenWaiters;
    vec.erase(std::remove(vec.begin(), vec.end(), w), vec.end());
    if (w->done) w->done(CES_ERROR_NOT_LISTENING);
  });
}

bool ComputeHandler::instanceExists(uint64_t pid) {
  return instances_.find(pid) != instances_.end();
}

void ComputeHandler::regenerateInstanceCatalogNow() {
  regenerateInstanceCatalog(*this);
}

std::vector<ComputeInstanceStat> ComputeHandler::snapshot() {
  std::vector<ComputeInstanceStat> out;
  CesServer* server = server_;
  if (!server) return out;
  auto ex = server->_rpcTaskIOExecutor();
  if (!ex) return out;
  uint64_t nowUs = getMicrosSinceEpoch();
  std::mutex m;
  std::condition_variable cv;
  bool done = false;
  boost::asio::post(ex, [&]() {
    out.reserve(instances_.size());
    for (auto& [pid, inst] : instances_) {
      ComputeInstanceStat s;
      s.pid = inst->pid;
      s.source = inst->sourceName;
      s.cpuBasisPoints = inst->cpuBasisPoints;
      s.rssBytes = inst->rssBytes;
      s.uptimeSecs = (inst->startedAtUs && nowUs > inst->startedAtUs)
                       ? (nowUs - inst->startedAtUs) / 1000000ULL
                       : 0;
      s.clientPort = inst->clientPort;
      s.rpcPort = inst->rpcPort;
      s.isService = inst->isService;
      s.isMicro = inst->worker != nullptr;
      s.workerId = inst->worker ? inst->worker->workerId : 0;
      out.push_back(std::move(s));
    }
    std::lock_guard lk(m);
    done = true;
    cv.notify_all();
  });
  std::unique_lock lk(m);
  cv.wait(lk, [&] { return done; });
  return out;
}

bool ComputeHandler::enableExtension(const std::string& source, std::string& errOut) {
  CesServer* server = server_;
  if (!server) return false;
  auto ex = server->_rpcTaskIOExecutor();
  if (!ex) return false;
  uint64_t launchStart = getMicrosSinceEpoch();
  // Run `fn` on the compute strand and block for it (like snapshot()).
  auto onStrand = [&](auto&& fn) {
    std::mutex m;
    std::condition_variable cv;
    bool done = false;
    boost::asio::post(ex, [&]() {
      fn();
      std::lock_guard lk(m);
      done = true;
      cv.notify_all();
    });
    std::unique_lock lk(m);
    cv.wait(lk, [&] { return done; });
  };
  auto isRunning = [&]() {
    bool r = false;
    onStrand([&]() {
      auto it = byName_.find(source);
      r = (it != byName_.end() && !it->second.empty());
    });
    return r;
  };

  // Step 1: idempotent singleton launch on the strand. launchInternal MUST run there.
  bool alreadyRunning = false, validated = false;
  onStrand([&]() {
    uint64_t now = getMicrosSinceEpoch();
    auto it = byName_.find(source);
    if (it != byName_.end() && !it->second.empty()) { alreadyRunning = true; return; }
    auto lit = launchingUntil_.find(source);
    if (lit != launchingUntil_.end() && lit->second > now) { validated = true; return; }
    launchingUntil_[source] = now + 5000000ULL;  // 5s covers connect-back
    if (launchInternal(source) == CES_OK) validated = true;
    else launchingUntil_.erase(source);  // failed validation (bad file/owner)
  });
  if (alreadyRunning) return true;
  if (!validated) return false;

  // Step 2: report the TRUTH, not "spawn started". CES_OK from launchInternal means
  // only that a child was spawned -- a broken extension (e.g. one that self-terminates
  // on load) registers for an instant, or never, then dies. Require a STABLE running
  // window (running on two consecutive checks). Otherwise enable honestly reports
  // failure instead of a misleading "ok". Poll up to ~2s (good extensions connect in ~ms).
  int stable = 0;
  for (int i = 0; i < 20; i++) {
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    if (isRunning()) { if (++stable >= 2) return true; }
    else stable = 0;
  }
  // Never stabilized -> it crashed on launch or exited. Surface the extension's own
  // last words (its final ces.log / host line), recorded on death after launchStart.
  onStrand([&]() {
    auto dit = lastExtDeath_.find(source);
    if (dit != lastExtDeath_.end() && dit->second.first >= launchStart && !dit->second.second.empty())
      errOut = dit->second.second;
  });
  return false;
}

bool ComputeHandler::instanceAcceptsConnections(uint64_t pid) {
  auto it = instances_.find(pid);
  if (it == instances_.end()) return false;
  // A program that is this far behind gets no new visitors. The old ones left their
  // bytes in the outbox.
  return it->second->acceptsConnections && waitingBytes(*it->second) <= kMaxOutboxBytes;
}

std::vector<uint8_t> ComputeHandler::instanceHello(uint64_t pid) {
  auto it = instances_.find(pid);
  if (it == instances_.end()) return {};
  return it->second->hello;
}

HashPrefix ComputeHandler::instancePayee(uint64_t pid) {
  HashPrefix out{};
  auto it = instances_.find(pid);
  if (it == instances_.end() || isServerZone(it->second->sourceName)) return out;
  std::memcpy(out.data(), it->second->programPubkey.data(), out.size());
  return out;
}

void ComputeHandler::cesplexInfo(
    std::vector<std::pair<std::string, std::string>>& out) {
  // The rates that the supervisor tick charges now (see the tick's
  // "Discounted rates for this tick").
  const CesConfig& c = server_->_config();
  auto rate = [](int64_t v) { return static_cast<uint64_t>(v > 0 ? v : 0); };
  out.emplace_back("feeComputeSlotSec", std::to_string(
    server_->discountFee(FeeKind::ComputeSlot, slotFeePerSec(c))));
  out.emplace_back("feeComputeCpuSec", std::to_string(
    server_->discountFee(FeeKind::ComputeCpu, rate(c.feeComputeCpuSec))));
  out.emplace_back("feeComputeRssByteDay", std::to_string(
    server_->discountFee(FeeKind::ComputeRss, rate(c.feeComputeRssByteDay))));
  out.emplace_back("feeBucketByteDay", std::to_string(
    server_->discountFee(FeeKind::BucketByteSec, rate(bucketFeePerByteDay(c)))));
  out.emplace_back("computePayoutFactor", basisPointsText(c.computePayoutFactorBp));
}

uint64_t ComputeHandler::openConnection(uint64_t pid,
                                const std::array<uint8_t, 32>& userPubkey) {
  auto it = instances_.find(pid);
  if (it == instances_.end() || it->second->hibernating) return 0;
  auto inst = it->second;
  inst->lastActiveUs = getMicrosSinceEpoch();
  uint64_t connId = inst->nextConnId++;
  inst->activeConns.insert(connId);
  inst->activeConnCount = static_cast<uint32_t>(inst->activeConns.size());
  // Body: [u64 conn_id BE][32B user_pubkey].
  ces::Bytes body;
  body.reserve(sizeof(uint64_t) + sizeof(userPubkey));
  ces::Buffer::put<uint64_t>(body, connId);
  body.insert(body.end(), userPubkey.begin(), userPubkey.end());
  enqueueOutbound(inst, makeFrame(kIpcTagConnOpened, 0,
                                   body.data(), body.size()));
  return connId;
}

void ComputeHandler::sendConnDataIn(uint64_t pid, uint64_t connId,
                            const uint8_t* data, std::size_t len) {
  auto it = instances_.find(pid);
  if (it == instances_.end()) return;
  it->second->lastActiveUs = getMicrosSinceEpoch();
  // Body: [u64 conn_id BE][u32 BE len][len bytes].
  ces::Bytes body;
  body.reserve(sizeof(uint64_t) + sizeof(uint32_t) + len);
  ces::Buffer::put<uint64_t>(body, connId);
  ces::Buffer::put<uint32_t>(body, static_cast<uint32_t>(len));
  if (len > 0) body.insert(body.end(), data, data + len);
  enqueueOutbound(it->second, makeFrame(kIpcTagConnDataIn, 0,
                                         body.data(), body.size()));
}

void ComputeHandler::sendConnClosed(uint64_t pid, uint64_t connId,
                            uint8_t reason) {
  auto it = instances_.find(pid);
  if (it == instances_.end()) return;
  it->second->activeConns.erase(connId);
  it->second->activeConnCount = static_cast<uint32_t>(it->second->activeConns.size());
  it->second->lastActiveUs = getMicrosSinceEpoch();
  // Body: [u64 conn_id BE][u8 reason].
  ces::Bytes body;
  body.reserve(sizeof(uint64_t) + sizeof(uint8_t));
  ces::Buffer::put<uint64_t>(body, connId);
  body.push_back(reason);
  enqueueOutbound(it->second, makeFrame(kIpcTagConnClosed, 0,
                                         body.data(), body.size()));
}

void ComputeHandler::routePeerMsg(const std::string& service, const minx::Hash& fromKey,
                         const uint8_t* data, std::size_t len) {
  // Route an inbound /ces/peer/1 message (from the peer handler) to the local
  // instance that registered `service` via ces.peer.listen. Single instance,
  // not a broadcast.
  auto sit = serviceTags_.find(service);
  if (sit == serviceTags_.end()) return;
  auto it = instances_.find(sit->second);
  if (it == instances_.end()) return;
  // A peer pays nothing for its link, so an extension that is this far behind loses
  // the message.
  if (it->second->outboxBytes > kMaxOutboxBytes) return;
  // Body to child: [32 from][u16 service_len][service][u32 BE len][payload].
  ces::Bytes body;
  body.reserve(sizeof(minx::Hash) + sizeof(uint16_t) + service.size()
               + sizeof(uint32_t) + len);
  body.insert(body.end(), fromKey.begin(), fromKey.end());
  ces::Buffer::put<uint16_t>(body, static_cast<uint16_t>(service.size()));
  body.insert(body.end(), service.begin(), service.end());
  ces::Buffer::put<uint32_t>(body, static_cast<uint32_t>(len));
  if (len > 0) body.insert(body.end(), data, data + len);
  enqueueOutbound(it->second, makeFrame(kIpcTagPeerMsgIn, 0,
                                         body.data(), body.size()));
}

void ComputeHandler::deliverGossip(const minx::Hash& sender,
                                 const minx::Hash& msgId,
                                 const minx::Hash& dest,
                                 const uint8_t* msg, std::size_t len) {
  if (instances_.empty()) return;
  // Body: [32 sender][32 msgId][32 dest][u32 BE len][len bytes].
  ces::Bytes body;
  body.reserve(3 * sizeof(minx::Hash) + sizeof(uint32_t) + len);
  body.insert(body.end(), sender.begin(), sender.end());
  body.insert(body.end(), msgId.begin(), msgId.end());
  body.insert(body.end(), dest.begin(), dest.end());
  ces::Buffer::put<uint32_t>(body, static_cast<uint32_t>(len));
  if (len > 0) body.insert(body.end(), msg, msg + len);
  // Fan to every local instance; the child calls its on_gossip if defined.
  // Best-effort, as DELIVER: a program that is far behind loses the message.
  for (auto& [pid, inst] : instances_) {
    if (deliverBacklogFull(*inst)) continue;
    enqueueOutbound(inst, makeFrame(kIpcTagGossipIn, 0,
                                    body.data(), body.size()));
  }
}

uint8_t ComputeHandler::cesplexL2Call(const L2CallRequest& req,
                                      L2CallReport report) {
  // Blob (provider-ABI): [u64 pid BE][payload...]. Paid RPC to a specific live
  // instance, addressed by pid. The pid is ephemeral (per launch); a caller
  // learns it from compute STAT / INSTANCES (a VM caller gets it from its own
  // run input). The address of a program that lasts is its name, and
  // dispatchCallByName finds the pid of a name before this. A refusal here
  // surfaces upstream as a refund.
  if (req.blob.size() < sizeof(uint64_t)) return CES_ERROR_BAD_INPUT;
  uint64_t pid = ces::Buffer::peek<uint64_t>(req.blob.data());
  const uint8_t* payload = req.blob.data() + sizeof(uint64_t);
  std::size_t payloadLen = req.blob.size() - sizeof(uint64_t);
  auto it = instances_.find(pid);
  if (it == instances_.end() || it->second->hibernating)
    return CES_ERROR_COMPUTE_INSTANCE_NOT_FOUND;
  auto inst = it->second;
  inst->lastActiveUs = getMicrosSinceEpoch();
  // A caller that hung up before this gets its credits back, and nothing runs.
  if (req.caller && !server_->channelAlive(*req.caller)) return CES_ERROR_CONNECTION_LOST;
  // The memo of a caller that hangs up stays in the queue of the program.
  if (waitingBytes(*inst) > kMaxOutboxBytes) {
    report(req.callId, L2CallOutcome::Busy, minx::Hash{}, ces::Bytes{});
    return CES_OK;
  }
  // Frame body: [u64 callId][u64 value][32 payer][u32 payloadLen][payload].
  ces::Bytes b;
  ces::Buffer::put<uint64_t>(b, req.callId);
  ces::Buffer::put<uint64_t>(b, req.value);
  b.insert(b.end(), req.payer.begin(), req.payer.end());
  ces::Buffer::put<uint32_t>(b, static_cast<uint32_t>(payloadLen));
  if (payloadLen) b.insert(b.end(), payload, payload + payloadLen);
  enqueueOutbound(inst, makeFrame(kIpcTagL2CallIn, 0, b.data(), b.size()));
  minx::Hash payee;
  std::memcpy(payee.data(), inst->programPubkey.data(),
              inst->programPubkey.size());
  PendingL2 p;
  p.report     = std::move(report);
  p.pid        = pid;
  p.payee      = payee;
  p.caller     = req.caller;
  p.deadline   = req.caller ? std::chrono::steady_clock::time_point::max()
                            : std::chrono::steady_clock::now() + l2CallTimeout_;
  pendingL2_[req.callId] = std::move(p);
  if (!req.caller) l2Deadlines();
  return CES_OK;   // accepted; the reply, or one of the ends above settles it
}

void ComputeHandler::l2Result(uint64_t pid, uint64_t callId, uint8_t status) {
  auto it = pendingL2_.find(callId);
  // Already settled, or a call of another instance.
  bool live = it != pendingL2_.end() && it->second.pid == pid;
  if (status == kL2CallAccepted) {
    const auto inst = instances_.find(pid);
    // A program that ends starts no call. on_sleep() would not save what the call does.
    if (live && inst != instances_.end() && inst->second->hibernating) {
      l2NoAnswer(it);   // a refund
      live = false;
    }
    // The program starts the call only if the call did not end meanwhile. An ended
    // call gave its credits back, so it must not run.
    if (live) it->second.delivered = true;   // wait for the reply frame to settle
    if (inst != instances_.end()) {
      if (live) inst->second->runningCalls.insert(callId);
      ces::Bytes b;
      ces::Buffer::put<uint64_t>(b, callId);
      b.push_back(live ? 1 : 0);
      enqueueOutbound(inst->second, makeFrame(kIpcTagL2CallGo, 0, b.data(), b.size()));
    }
    return;
  }
  if (!live) return;
  // Refund now (empty reply), the payee is never touched.
  it->second.report(callId,
                    status == kL2CallBusy         ? L2CallOutcome::Busy
                    : status == kL2CallNotStarted ? L2CallOutcome::Timeout
                                                  : L2CallOutcome::NoHandler,
                    minx::Hash{}, ces::Bytes{});
  pendingL2_.erase(it);
}

void ComputeHandler::l2Reply(uint64_t pid, uint64_t callId, const uint8_t* data, size_t len) {
  // The program is done with the call, also when nobody waits for the answer. The
  // idle time counts from here.
  if (auto inst = instances_.find(pid);
      inst != instances_.end() && inst->second->runningCalls.erase(callId) > 0)
    inst->second->lastActiveUs = getMicrosSinceEpoch();
  auto it = pendingL2_.find(callId);
  // Already settled, or a call of another instance.
  if (it == pendingL2_.end() || it->second.pid != pid) return;
  it->second.report(callId, L2CallOutcome::Delivered, it->second.payee,
                    ces::Bytes(data, data + len));
  pendingL2_.erase(it);
}

std::map<uint64_t, ComputeHandler::PendingL2>::iterator
ComputeHandler::l2NoAnswer(std::map<uint64_t, PendingL2>::iterator it) {
  // Either way the payee is never drawn from.
  if (it->second.delivered)
    it->second.report(it->first, L2CallOutcome::Delivered, it->second.payee, ces::Bytes{});
  else
    it->second.report(it->first, L2CallOutcome::Timeout, minx::Hash{}, ces::Bytes{});
  return pendingL2_.erase(it);
}

void ComputeHandler::callerGone(const minx::SockAddr& peer, uint32_t channelId) {
  for (auto it = pendingL2_.begin(); it != pendingL2_.end();) {
    const auto& c = it->second.caller;
    it = c && c->peer == peer && c->channelId == channelId ? l2NoAnswer(it) : std::next(it);
  }
}

void ComputeHandler::endCalls() {
  for (auto it = pendingL2_.begin(); it != pendingL2_.end();) it = l2NoAnswer(it);
}

void ComputeHandler::l2InstanceEnded(const Instance& inst) {
  // The key of the program account goes with its file. The payment goes to the owner
  // then, as the balance of the file does.
  std::array<uint8_t, 32> key{};
  const bool fileGone = !inst.runningCalls.empty() &&
    (!fhReadProgramPubkey(server_, inst.sourceName, key) || key != inst.programPubkey);
  for (auto it = pendingL2_.begin(); it != pendingL2_.end();) {
    if (it->second.pid != inst.pid) { ++it; continue; }
    if (fileGone)
      std::memcpy(it->second.payee.data(), inst.ownerPk.data(), inst.ownerPk.size());
    it = l2NoAnswer(it);
  }
}

void ComputeHandler::l2Deadlines() {
  const auto now = std::chrono::steady_clock::now();
  auto next = std::chrono::steady_clock::time_point::max();
  for (auto it = pendingL2_.begin(); it != pendingL2_.end();) {
    if (it->second.deadline <= now) { it = l2NoAnswer(it); continue; }
    next = std::min(next, it->second.deadline);
    ++it;
  }
  if (next == std::chrono::steady_clock::time_point::max() || !l2Timer_) return;
  l2Timer_->expires_at(next);
  l2Timer_->async_wait([this](const boost::system::error_code& ec) {
    if (!ec) l2Deadlines();
  });
}

} // namespace ces
