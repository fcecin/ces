// compute_handler.h - builtin:compute: per-server program-hosting handler.
//
// Mounts /ces/compute/1 on the plex (rpc) port. Each LAUNCH spawns
// `cesComputeChildBinary` (default `cesluajitd`, a sandboxed LuaJIT VM per
// process) as a separate OS process, holds a Unix domain socket to it, and
// charges slot/cpu/rss/bucket fees to the source file's `file_balance` while
// the instance runs. When the balance can't cover a tick the instance is
// SIGKILLed; likewise when the source file is deleted (file handler delete /
// rent-exhaust / GC).
//
// One ComputeHandler OBJECT per CesServer (owned by the server, holds a back
// pointer to it). No process-global state: N servers coexist in one process.
//
// Lifecycle: the server constructs a ComputeHandler(this) and mounts it into
// its CesPlex when /ces/compute/1 is wired in [cesplex_mounts], then calls
// start() (which self-gates on its prereqs: computeMaxInstances > 0, builtin:
// file mounted, work dir); on shutdown it calls endServices(), fundingDrain()
// and stop(), and drops the object (before CesPlex /
// rpcRudp_ go away).

#pragma once

#include <ces/types.h>
#include <ces/buffer.h>
#include <ces/cesplex/mux.h>      // CesPlexHandler, BoundChannelContext

#include <minx/rudp/rudp_stream.h>

#include <boost/asio/steady_timer.hpp>
#include <chrono>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace ces {

class CesServer;

// Per-instance supervisor state, defined in compute_handler.cpp (the only TU
// that touches it). Held here only through shared_ptr, so the header stays
// free of its definition.
struct Instance;
// Multi-isolate cesluaworkerd shard process state, defined in compute_handler.cpp.
struct WorkerProc;
// In-flight EXT_REQ correlation state, also defined in the .cpp.
struct ExtPending;
// The CesPlex per-op request (cesplex/session.h); held by shared_ptr for the
// deferred reply of a client CALL verb.
struct CesPlexRequest;

// Per-instance monitoring snapshot, surfaced to the web dashboard's
// Compute tab. CPU is in basis points of one core (10000 = a full core);
// rssBytes + cpuBasisPoints are the supervisor's last per-tick sample.
struct ComputeInstanceStat {
  uint64_t pid = 0;
  std::string source;          // source file path (e.g. /s/dice.lua)
  uint32_t cpuBasisPoints = 0; // 0..10000, of one core
  uint64_t rssBytes = 0;
  uint64_t uptimeSecs = 0;
  uint16_t clientPort = 0;     // outbound CES-client port (0 = none)
  uint16_t rpcPort = 0;        // inbound /ces/luarpc/1 host port (0 = none)
  bool isService = false;      // the source is a kFileTypeService
  bool isMicro = false;        // an isolate in a cesluaworkerd process
  uint64_t workerId = 0;       // that worker's id (0 = a dedicated process)
};

// ---- Extension contract (ces.extension_admin{}). Read/drive a running /s/
// extension through the management surface the ExtensionManager exposes to the
// webadmin. Metadata (name/version/description) is NOT here — it comes from the
// file's static manifest header; this contract is caps/commands/config only. ----
constexpr uint8_t kComputeExtCapStatus         = 0x01;
constexpr uint8_t kComputeExtCapCommands       = 0x02;
constexpr uint8_t kComputeExtCapConfigDefaults = 0x04;
constexpr uint8_t kComputeExtCapOnConfig       = 0x08;
constexpr uint8_t kComputeExtCapPanel          = 0x10;  // mene UI panel registered
constexpr uint8_t kComputeExtReqStatus      = 0x00;
constexpr uint8_t kComputeExtReqCommand     = 0x01;
constexpr uint8_t kComputeExtReqPanelRender = 0x02;  // reply = render/toast frame JSON
constexpr uint8_t kComputeExtReqPanelEvent  = 0x03;  // body = event JSON; reply as RENDER
constexpr uint8_t kComputeExtReqTestClock   = 0x7f;  // tests: [u32 secs] for the clock of hyle

struct ComputeExtInfo {
  // Identity, reported live via ces.manifest{} (may be set even with no contract).
  std::string name, version, description;
  // Admin contract, from ces.extension_admin{}.
  bool isExtension = false;
  uint8_t caps = 0;            // kComputeExtCap* bits the program registered
  std::vector<std::pair<std::string, std::string>> commands;  // {id, label}
  std::string configDefaults;
};

// Runtime state of a Compute Service (or flat program) reported by RESOLVE
// and SERVICE_LIST.
enum class ServiceRunState : uint8_t {
  Offline    = 0,  // exists on disk; not running and will not auto-wake
  Hibernated = 1,  // exists on disk; wake_policy == WakeOnCall, 0 RAM, wakes on demand
  Online     = 2,  // live Activation PID running right now
};

struct ComputeResolveResult {
  bool exists = false;
  uint8_t state = static_cast<uint8_t>(ServiceRunState::Offline);
  bool isService = false;
  std::string path;
  std::string codePath;
  std::array<uint8_t, 32> codeSha256{};         // the pin on disk, zero = none
  std::array<uint8_t, 32> runningCodeSha256{};  // the code that runs, zero = not online
  std::array<uint8_t, 32> ownerPubkey{};
  std::array<uint8_t, 32> programPubkey{};
  uint64_t pid = 0;
  uint16_t rpcPort = 0;
  uint16_t plexPort = 0;
  bool acceptsConn = false;
  uint64_t startedAtUs = 0;
  uint8_t wakePolicy = 0;
  uint32_t idleSleepS = 0;
  uint8_t tier = 0;              // online: the tier that runs, else the policy
  uint64_t memMax = 0;
  std::string manifestName;
  std::string manifestVersion;
  std::string manifestDesc;
  std::string redirect;          // non-empty for 1-hop cross-server L1 Alias redirect
  bool canWake = false;          // true if online or wallet covers wake/start above reserve
  bool lowBalance = false;       // true if local target exists and !canWake
};

class ComputeHandler : public CesPlexHandler {
public:
  explicit ComputeHandler(CesServer* server);
  ~ComputeHandler();

  ComputeHandler(const ComputeHandler&) = delete;
  ComputeHandler& operator=(const ComputeHandler&) = delete;

  // CesPlexHandler: a freshly-bound /ces/compute/1 channel. Runs the signed
  // per-op verb loop (cesPlexServe).
  void serve(std::shared_ptr<minx::RudpStream> stream,
             BoundChannelContext bound) override;

  // CES_QUERY_BUILTIN_INFO: the instance fees and compute_payout_factor.
  void cesplexInfo(
      std::vector<std::pair<std::string, std::string>>& out) override;

  // Bring the handler up: validate prereqs (computeMaxInstances > 0,
  // builtin:file up, work-dir + child binary resolvable), create the
  // work-dir, register the file-deletion interlock, and start the
  // supervisor tick. Returns CES_OK or a CES_ERROR_COMPUTE_* code.
  uint8_t start();

  // SIGKILL every running instance, cancel the supervisor tick, and stop
  // accepting verbs. Call on shutdown before CesPlex / rpcRudp_ go away.
  void stop();

  // End all services, each one after its on_sleep(), and let nothing start any
  // more. Returns when they are gone, after 6.5 s at the latest. Call it on
  // shutdown while taskIO_ and rpcTaskIO_ still run.
  void endServices();

  // Synchronously flush all coalesced lazy sidecar debits while taskIO_ /
  // logicStrand_ and rpcTaskIO_ are still running (called during shutdown).
  void flushPendingDebits();

  // Bounded wait for in-flight ces.request_funds remote transfers to finish,
  // so the CesServer isn't destroyed under them. Call before stop().
  void fundingDrain();

  // Boot-time launch path for /s/ extensions. Bypasses the
  // wire-auth/dedup/upfront-fee sequence used by the LAUNCH verb -- the caller
  // is the server itself. The source file at `name` must already exist on disk
  // (deploy via fileHandler), be in /s/, and be owned by the server's pubkey.
  // Must be called from rpcTaskIO_'s strand. CES_OK means "validated + spawn
  // started," not "child connected."
  uint8_t launchInternal(const std::string& name);

  // Rebuild the public /s/instances.html catalog from the live instance
  // table (the pre-computed page portless luarpc:// readers land on). Fires
  // automatically at every /s/ pid-set change (launch commit, kill/death);
  // this entry point covers boot so the file exists even with zero
  // extensions. Must be called from rpcTaskIO_'s strand (launchExtensions is).
  void regenerateInstanceCatalogNow();

  // Start the manual services again that ran when the server stopped, one after the
  // other. Each one pays for its start. Must be called from rpcTaskIO_'s strand.
  void restartManualServices();
  void startServicesFrom(std::shared_ptr<const std::vector<std::string>> paths,
                         std::size_t at);

  // Enable an extension by source path: idempotent, singleton, thread-safe. Marshals
  // onto rpcTaskIO_ (blocking post+wait) so the launch is serialized with the IPC
  // readers/kills, and refuses a duplicate if the source already has a live instance
  // OR a spawn in flight. Returns true if it is now (or was already) running; on
  // failure sets errOut to the extension's own last log line (crash diagnostic) if any.
  bool enableExtension(const std::string& source, std::string& errOut);

  // Deliver an inbound CES_APP_COMPUTE_MSG-shaped packet. Called from
  // CesServer::incomingApplication after the hop onto rpcTaskIO_. `senderPfx`
  // is the 8-byte prefix of the sending client's pubkey (reply-to target for
  // ces.client_send); all-zero means the sender wasn't in presence.
  void onApplicationMsg(const uint8_t* data, std::size_t len,
                        const std::array<uint8_t, 8>& senderPfx);

  // Snapshot every running instance for monitoring. Safe to call from any
  // thread; runs on the CesPlex strand internally (blocking post+wait).
  std::vector<ComputeInstanceStat> snapshot();

  // What a running instance reported: identity (ces.manifest) + the contract
  // (ces.extension_admin). false if pid unknown. Synchronous (CesPlex strand).
  bool extInfo(uint64_t pid, ComputeExtInfo& out);

  // Round-trip a status/command request to a running extension; `out` is the
  // reply payload after the status byte. false on timeout / unknown / non-ext /
  // child error.
  bool extRequest(uint64_t pid, uint8_t kind, const ces::Bytes& in,
                  ces::Bytes& out, int timeoutMs);

  // Push a config blob (text) to a running extension's on_config. Best-effort.
  void extConfig(uint64_t pid, const std::string& cfg);
  // Panel watch on/off (drives the child's change-detect push tick). One-way,
  // idempotent; the caller re-sends periodically to survive child relaunches.
  void extPanelWatch(uint64_t pid, bool on);

  // Kill every running instance of `sourceName` (e.g. "/s/discovery.lua").
  // Async (hops onto the CesPlex strand). The ExtensionManager's Disable.
  void killBySource(const std::string& sourceName);
  // Relaunch every instance of `sourceName` (kill + launchInternal) as one task
  // on the rpcTaskIO strand, so the launch's map mutations never race the tick.
  void reloadBySource(const std::string& sourceName);

  // Deliver a flooded gossip message to EVERY local compute instance (each
  // child calls its program's on_gossip handler if defined). Must run on the
  // compute supervisor thread (rpcTaskIO_).
  void deliverGossip(const minx::Hash& sender, const minx::Hash& msgId,
                     const minx::Hash& dest, const uint8_t* msg, std::size_t len);

  // SYS_L2_CALL delivery: route the paid call into the target live instance
  // (blob = [u64 pid BE][payload]) via TAG_L2_CALL_IN. The child asks to start it
  // with a TAG_L2_CALL_RESULT, gets a TAG_L2_CALL_GO, and settles it with a
  // TAG_L2_CALL_REPLY. The end of the instance settles it too. A call over a
  // connection ends with the connection, and a call of a VM run has a deadline
  // (l2NoAnswer). Runs on the CesPlex strand (like every handler entry).
  uint8_t cesplexL2Call(const L2CallRequest& req, L2CallReport report) override;
  // The child's TAG_L2_CALL_RESULT: the child asks to start the call, and the server
  // answers with TAG_L2_CALL_GO, "start" or "it ended" (then the credits went back).
  // With no handler, it reports the call (refund) at once.
  void l2Result(uint64_t pid, uint64_t callId, uint8_t status);
  // The connection of a caller ended, so its calls end. One that has not started is
  // refunded, and never starts. One that started pays its program, which goes on.
  void callerGone(const minx::SockAddr& peer, uint32_t channelId);
  // The server stops: end every call in the same way (CesServer::endL2Calls).
  void endCalls();
  // The child's TAG_L2_CALL_REPLY: on_l2call's return bytes. Reports the call
  // as Delivered, carrying the reply to the sink (channel respond / followup).
  void l2Reply(uint64_t pid, uint64_t callId, const uint8_t* data, size_t len);
  // Resolve the L2 calls of an instance that ended, which answers no more.
  void l2InstanceEnded(const Instance& inst);
  // Resolve the L2 calls whose deadline passed, and wait for the next one.
  void l2Deadlines();

  // ---- /ces/lua/1 + /ces/peer/1 cross-handler primitives. Used by the lua /
  // peer handlers; all run on rpcTaskIO_'s strand. ----

  // Live service/target resolution (zero stale DynDNS cache). Accepts explicit
  // paths (/h/..., /f/..., /p/..., /s/...), @user/rel, rel@user, @keyname, or
  // bare keyname. Runs on rpcTaskIO_'s strand.
  bool resolveTarget(const std::string& rawTarget, ComputeResolveResult& out,
                     bool allowAliasHop = true);

  // Expand a target/shorthand path (such as @alice/lobby or lobby@alice) into a
  // canonical /h/<owner_hex>/<rel> path even before the service exists on disk.
  // Explicit /h|/f|/p|/s paths are returned verbatim.
  bool expandServiceCreatePath(const std::string& rawPath, std::string& outPath);

  // Idempotently ensure a permanent Compute Service has a live singleton
  // Activation PID. Coalesces concurrent wakeups onto one spawn. If autoWake is
  // true and wake_policy == Manual, returns CES_ERROR_COMPUTE_SERVICE_OFFLINE.
  // Optional `chargeCaller` runs only after all synchronous pre-spawn checks
  // succeed; optional `refundCaller` runs if the service's upfront debit fails.
  // Runs on rpcTaskIO_'s strand.
  void ensureServiceRunning(const std::string& servicePath, bool autoWake,
                            std::function<void(uint8_t rc, uint64_t pid)> done,
                            std::function<uint8_t()> chargeCaller = {},
                            std::function<void()> refundCaller = {});

  // Wait up to `timeoutMs` for `pid` to open its listener gate (TAG_LISTEN_ON).
  // Calls `done(CES_OK)` immediately if already listening, or when TAG_LISTEN_ON
  // arrives; calls `done(CES_ERROR_NOT_LISTENING)` on timeout or
  // `CES_ERROR_COMPUTE_INSTANCE_NOT_FOUND` if the instance dies before listening.
  void waitForListener(uint64_t pid, int timeoutMs,
                       std::function<void(uint8_t rc)> done);

  // True iff `pid` is currently registered in the supervisor.
  bool instanceExists(uint64_t pid);
  // True iff the instance has its accept gate open (ces.conn.set_listener).
  bool instanceAcceptsConnections(uint64_t pid);
  // The instance's declared greeting (empty if none / request-driven).
  std::vector<uint8_t> instanceHello(uint64_t pid);
  // The account that gets the compute payout for a channel into the
  // instance: its program account. Zero for an instance in the server zone
  // (/s/), which gets no payout, or for no such instance.
  HashPrefix instancePayee(uint64_t pid);
  // Allocate a fresh server-side conn_id and send TAG_CONN_OPENED to the child
  // (with the user's pubkey). Returns the new conn_id, or 0 if the instance
  // is gone before the allocation lands.
  uint64_t openConnection(uint64_t pid,
                          const std::array<uint8_t, 32>& userPubkey);
  // Send TAG_CONN_DATA_IN (bytes user -> program). No-op if instance is gone.
  void sendConnDataIn(uint64_t pid, uint64_t connId,
                      const uint8_t* data, std::size_t len);
  // Send TAG_CONN_CLOSED (channel ended). No-op if instance is gone. The lua
  // handler cleans up its own (pid, connId) routing entry separately.
  void sendConnClosed(uint64_t pid, uint64_t connId, uint8_t reason);
  // Route an inbound /ces/peer/1 mesh message to the local instance that
  // registered `service` via ces.peer.listen. No-op if none did.
  void routePeerMsg(const std::string& service, const minx::Hash& fromKey,
                    const uint8_t* data, std::size_t len);

  // ---- Test hooks (see comments at the definitions). ----
  void testForceTick();
  void testForceIdleCheck();
  std::size_t testFloodDeliver(uint64_t pid, std::size_t count);
  // The process of the dedicated child of `pid`, 0 = none. Any thread.
  int testInstanceOsPid(uint64_t pid);
  // Bytes that wait for the dedicated child of `pid`. Any thread.
  std::size_t testOutboxBytes(uint64_t pid);
  uint16_t testInstanceClientPort(uint64_t pid);
  uint16_t testInstanceRpcPort(uint64_t pid);
  // True once the child of `pid` has connected its IPC socket. A deliver
  // sent before then is dropped (the lane is lossy), so a test waits for
  // this instead of sleeping for a guessed time. Any thread.
  bool testInstanceConnected(uint64_t pid);
  // The service `pid` was idle for its whole idle time. An idle check runs now, and
  // hibernates it if nothing keeps it. Any thread.
  void testMakeIdle(uint64_t pid, bool check = true);
  // The time between two idle checks, from now on. Any thread.
  void testSetIdleCheckEvery(std::chrono::milliseconds every);
  // The services that wait for a start or for the end of their on_sleep(). Any thread.
  std::size_t testWaitingStarts();
  // The workers that start from now on report each `report`. A start of a micro
  // service that still runs its top after `slowStart` counts as done.
  void testSetWorkerTimes(std::chrono::milliseconds report,
                          std::chrono::milliseconds slowStart) {
    workerReportMs_ = static_cast<uint32_t>(report.count());
    slowStartMs_ = static_cast<uint32_t>(slowStart.count());
  }
  // The reports of all workers that came so far. Each has the memory and the CPU
  // time of its programs. Any thread.
  uint64_t testWorkerReports() const { return workerReports_.load(); }
  // The paid calls that nobody settled yet, and the ones that the program of `pid`
  // runs. Any thread.
  std::size_t testOpenCalls();
  std::size_t testRunningCalls(uint64_t pid);
  // True iff `pid` is hosted inside a shared cesluaworkerd shard process.
  bool testInstanceOnWorker(uint64_t pid);
  // Live worker shard process count & aggregate OS RSS bytes across all workers.
  uint32_t workerProcessCount();
  uint64_t totalWorkerRssBytes();
  // Live pool memory footprint (workers + dedicated children), lock-free read
  // for CesServer::metricsCompute() l2memBp_ calculation.
  uint64_t poolMemUsedBytes() const {
    return poolMemUsedBytes_.load(std::memory_order_relaxed);
  }
  // The pool RAM budget in effect, and whether its cgroup v2 is in use.
  uint64_t effectiveMemBudgetBytes() const {
    return effectiveMemBudgetBytes_.load(std::memory_order_relaxed);
  }
  bool cgroupActive() const {
    return cgroupActive_.load(std::memory_order_relaxed);
  }

  // The deadline of the calls of VM runs from now on. Set it on the rpc strand
  // while no call is in flight.
  void testSetL2CallTimeout(std::chrono::microseconds t) { l2CallTimeout_ = t; }
  // The time without a report after which the watchdog kills a worker. Set it on
  // the rpc strand.
  void testSetWorkerStatsTimeout(std::chrono::microseconds t) {
    workerStatsTimeoutUs_ = static_cast<uint64_t>(t.count());
  }
  // The time in which a process that was just started must connect. Set it on the
  // rpc strand.
  void testSetAcceptTimeout(std::chrono::milliseconds t) {
    acceptTimeout_ = workerAcceptTimeout_ = t;
  }
  // How long the server waits for a process that it just killed. Set it on the
  // rpc strand.
  void testSetReapWait(std::chrono::milliseconds t) { reapWait_ = t; }
  // The own timers of each dedicated program process run `by` times faster, from
  // the next launch on. Set it on the rpc strand.
  void testHurryPrograms(uint16_t by) { hurryPrograms_ = by; }
  // The pause between two looks of a program at its watched panel, in ms (0 = its own).
  // The next watch frame carries it. Any thread.
  void testSetPanelCheckMs(uint32_t ms) { panelCheckMs_.store(ms); }

  // Count of child instances that terminated by a signal (a crash, e.g. SIGSEGV
  // on a bad shutdown). Surfaced in the supervisor WARNING; lets a test assert
  // an instance shut down cleanly.
  std::size_t crashedCount() const { return crashedInstances_.load(); }

  // Per-server supervisor state. Public so this translation unit's free
  // helpers reach it via server->computeHandler(); not a stable API.
  CesServer* server_ = nullptr;
  std::map<uint64_t, std::shared_ptr<Instance>> instances_;
  // In-flight L2 calls awaiting the child's reply (or timeout). Keyed by the
  // host-owned callId, one map for both callers (VM syscall and client CALL
  // verb) -- they differ only in the report's sink, which the host owns.
  // Touched only on the CesPlex strand. RAM-ONLY: a hard crash between accept
  // and the reply loses the refund. See the DURABILITY GAP note on
  // CesServer::PendingL2Call (server.h) for the full analysis and the fix.
  struct PendingL2 {
    L2CallReport report;
    uint64_t pid = 0;
    minx::Hash payee;          // instance program pubkey, minted on delivery
    bool delivered = false;    // the program started it: it keeps the credits
    std::optional<L2CallerChannel> caller;   // no deadline: it ends with the connection
    std::chrono::steady_clock::time_point deadline;   // of a call with no connection
  };
  std::map<uint64_t, PendingL2> pendingL2_;
  std::chrono::microseconds l2CallTimeout_ = std::chrono::seconds(30);
  std::shared_ptr<boost::asio::steady_timer> l2Timer_;   // the next deadline
  // Settle a call with no answer, and erase it. A delivered call keeps the
  // payment (empty reply). One that was not delivered is refunded. Returns the
  // next call.
  std::map<uint64_t, PendingL2>::iterator l2NoAnswer(std::map<uint64_t, PendingL2>::iterator it);

  std::map<std::array<uint8_t, 8>, std::set<uint64_t>> byPrefix_;
  std::map<std::string, std::set<uint64_t>> byName_;
  // Coalesced wake-on-call / start waiters per service path (strand-only).
  // Prevents thundering-herd spawns when multiple calls/attaches hit a
  // hibernated service concurrently.
  std::map<std::string, std::vector<std::function<void(uint8_t, uint64_t)>>> pendingWakes_;
  // Source path -> expiry (us) of a spawn in flight. Bridges the async connect-back
  // window so a rapid second enable does not double-launch a singleton extension;
  // byName_ takes over once the child registers. Short TTL -> never a stuck entry.
  std::map<std::string, uint64_t> launchingUntil_;
  // Source path -> {when(us), diagnostic} of the most recent instance death, so a
  // failed enable can surface WHY it died (the extension's own last log line).
  std::map<std::string, std::pair<uint64_t, std::string>> lastExtDeath_;
  std::map<std::string, uint64_t> serviceTags_;
  uint64_t nextPid_ = 1;
  // The starts that wait for the connection of their process, by pid. A function
  // ends its start, which gives its slot, its ports and its fee back.
  std::map<uint64_t, std::function<void()>> startsInFlight_;
  std::map<uint16_t, std::shared_ptr<ExtPending>> extPending_;
  uint16_t extCorr_ = 1;
  uint64_t pendingLaunches_ = 0;
  std::set<uint16_t> usedComputePorts_;
  std::vector<std::shared_ptr<WorkerProc>> workers_;
  // The killed children that did not end in reapWait_. The idle check collects
  // them. rpc strand only.
  std::vector<int> unreaped_;
  std::chrono::milliseconds reapWait_{50};
  uint64_t nextWorkerId_ = 1;
  // The worker watchdog, on the rpc strand only, in monotonic microseconds: its
  // last run, and the end of the last time that the strand was busy for long.
  uint64_t watchdogRunUs_ = 0;
  uint64_t watchdogFromUs_ = 0;
  uint64_t workerStatsTimeoutUs_ = 10'000'000;
  // A process that does not connect in this time is killed, and its start fails.
  std::chrono::milliseconds acceptTimeout_ = std::chrono::seconds(2);
  std::chrono::milliseconds workerAcceptTimeout_ = std::chrono::seconds(3);
  uint16_t hurryPrograms_ = 1;   // testHurryPrograms
  std::atomic<uint64_t> workerReports_{0};
  std::atomic<uint32_t> panelCheckMs_{0};   // testSetPanelCheckMs
  uint32_t workerReportMs_ = 500;
  uint32_t slowStartMs_ = 5000;
  std::chrono::milliseconds idleCheckEvery_{1000};
  std::string resolvedWorkerBinary_;
  std::atomic<uint64_t> poolMemUsedBytes_{0};
  std::atomic<uint64_t> effectiveMemBudgetBytes_{0};
  std::string cgroupPath_;                 // rpc strand only
  std::atomic<bool> cgroupActive_{false};  // cgroupPath_ is set
  std::shared_ptr<boost::asio::steady_timer> tickTimer_;
  std::shared_ptr<boost::asio::steady_timer> idleTimer_;
  std::atomic<bool> tickRunning_{false};
  std::atomic<int> fundingInFlight_{0};
  std::atomic<bool> stopped_{false};
  std::atomic<std::size_t> crashedInstances_{0};
};

// Test hook: reads CPU ticks (utime + stime from /proc/<pid>/stat) and
// resident-set-size bytes for the given pid. Stateless; not tied to a handler.
bool _computeTestReadProcSample(int pid,
                                uint64_t& outTicks,
                                uint64_t& outRssBytes);

// Why no program can run as `user`, or "" when it can. A ces that runs as root
// starts each program under that user, and a program process that stays root
// ends before its first line.
std::string computeUserError(bool cesIsRoot, const std::string& user);

} // namespace ces
