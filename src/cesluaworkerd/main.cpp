// cesluaworkerd — sharded multi-isolate LuaJIT GC64 worker pool daemon for
// /ces/compute/1 micro-tier services.
//
// Packs hundreds to thousands of concurrent Lua isolates into a single OS
// process while preserving hard per-isolate isolation:
//   * Memory: lua_newstate(isolate_alloc, &budget) enforces a hard per-isolate
//     byte ceiling. Exhaustion returns NULL -> LuaJIT raises LUA_ERRMEM only
//     inside the offending isolate; all sibling isolates keep running.
//   * CPU: LUA_MASKCOUNT hook enforces a per-dispatch wall-time quantum; an
//     uncatchable fatal flag unwinds through wrapped pcall/xpcall and reaps
//     only the runaway isolate.
//   * Sandbox: default-deny safe stdlib subset (base, table, string, math, bit),
//     text-only chunk loading (0x1B bytecode rejected), the JIT always off.
//   * Concurrency: every isolate's main chunk and event callbacks run in Lua
//     coroutines driven by a single non-blocking poll() loop over one
//     multiplexed Unix domain socket to the host server.
//
// Invocation:
//   cesluaworkerd <ipc-socket-path> [drop-to-user] [worker-alloc-max-bytes]
//
// Multiplexed wire format (both directions):
//   [u32 BE len][u64 BE inst_id][u8 tag][u16 BE corr_id][body...]
// where len = 8 + 1 + 2 + body.size().
//
// inst_id == 0: worker control frames (0xF0..0xF5).
// inst_id >  0: identical per-instance tags/methods/bodies as cesluajitd.

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <fstream>
#include <functional>
#include <iterator>
#include <limits>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

#include <fcntl.h>
#include <grp.h>
#include <malloc.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

extern "C" {
#include <lauxlib.h>
#include <lua.h>
#include <luajit.h>
#include <lualib.h>
}

#include <ces/keys.h>
#include <ces/l2/loadable.h>
#include <ces/types.h>

#include "../cesluajitd/sha256.h"

namespace cesluaworkerd {

using cesluajitd::Sha256Ctx;
using cesluajitd::sha256_init;
using cesluajitd::sha256_update;
using cesluajitd::sha256_final;

// ---------------------------------------------------------------------------
// Wire constants (per-isolate tags & methods mirror cesluajitd 1:1)
// ---------------------------------------------------------------------------

constexpr uint8_t TAG_BOOTSTRAP        = 0x00;
constexpr uint8_t TAG_DELIVER          = 0x01;
constexpr uint8_t TAG_API_CALL         = 0x02;
constexpr uint8_t TAG_API_REPLY        = 0x03;
constexpr uint8_t TAG_CONN_OPENED      = 0x04;
constexpr uint8_t TAG_CONN_DATA_IN     = 0x05;
constexpr uint8_t TAG_CONN_CLOSED      = 0x06;
constexpr uint8_t TAG_CONN_DATA_OUT    = 0x07;
constexpr uint8_t TAG_CONN_CLOSE       = 0x08;
constexpr uint8_t TAG_LISTEN_ON        = 0x09;
constexpr uint8_t TAG_LISTEN_OFF       = 0x0a;
constexpr uint8_t TAG_LOG              = 0x0b;
constexpr uint8_t TAG_HOST_LOG         = 0x0c;
constexpr uint8_t TAG_EXT_MANIFEST     = 0x12;
constexpr uint8_t TAG_GOSSIP_IN        = 0x13;
constexpr uint8_t TAG_GOSSIP_OUT       = 0x14;
constexpr uint8_t TAG_L2_CALL_IN       = 0x1c;
constexpr uint8_t TAG_L2_CALL_RESULT   = 0x1d;
#ifdef CES_MAIL
constexpr uint8_t TAG_MAIL_OUT         = 0x1e;
#endif
constexpr uint8_t TAG_L2_CALL_REPLY    = 0x1f;
constexpr uint8_t TAG_THINK_PIECE      = 0x20;
constexpr uint8_t TAG_L2_CALL_GO       = 0x21;
constexpr uint8_t TAG_CONN_TAKEN       = 0x22;

// Worker control tags (inst_id == 0).
constexpr uint8_t TAG_WORKER_HELLO     = 0xF0;  // W->H: [u32 ver][u32 pid]
constexpr uint8_t TAG_ISOLATE_SPAWN    = 0xF1;  // H->W: [u64 id][u64 memMax][u32 quantumMs][u8 reserved][u8 flags][bootstrap...]
constexpr uint8_t TAG_ISOLATE_KILL     = 0xF2;  // H->W: [u64 id][u8 graceful]
constexpr uint8_t TAG_ISOLATE_SPAWN_ACK = 0xF3; // W->H: [u64 id][u8 status][err...]
constexpr uint8_t TAG_ISOLATE_EXITED   = 0xF4;  // W->H: [u64 id][u8 reason][diag...]
constexpr uint8_t TAG_WORKER_STATS     = 0xF5;  // W->H: [u64 workerRss][u32 n][u64 id, u64 mem, u64 cpuNs]*

constexpr uint8_t SPAWN_STATUS_OK       = 0;
constexpr uint8_t SPAWN_STATUS_LOAD     = 1;
constexpr uint8_t SPAWN_STATUS_OOM      = 2;
constexpr uint8_t SPAWN_STATUS_RUNTIME  = 3;
constexpr uint8_t SPAWN_STATUS_BAD      = 4;
constexpr uint8_t SPAWN_STATUS_CAPACITY = 5;  // host-side worker admission cap (unforgeable by Lua)

constexpr uint8_t EXIT_REASON_NORMAL   = 0;
constexpr uint8_t EXIT_REASON_ERROR    = 1;
constexpr uint8_t EXIT_REASON_OOM      = 2;
constexpr uint8_t EXIT_REASON_CPU      = 3;
constexpr uint8_t EXIT_REASON_KILLED   = 4;

constexpr uint16_t METHOD_CLIENT_SEND            = 0x0001;
constexpr uint16_t METHOD_FILE_CREATE            = 0x0100;
constexpr uint16_t METHOD_FILE_WRITE             = 0x0101;
constexpr uint16_t METHOD_FILE_READ              = 0x0102;
constexpr uint16_t METHOD_FILE_STAT              = 0x0103;
constexpr uint16_t METHOD_FILE_DEPOSIT           = 0x0104;
constexpr uint16_t METHOD_FILE_WITHDRAW          = 0x0105;
constexpr uint16_t METHOD_FILE_SET_PRICE         = 0x0106;
constexpr uint16_t METHOD_FILE_DELETE            = 0x0107;
constexpr uint16_t METHOD_FILE_APPEND            = 0x0108;
constexpr uint16_t METHOD_FILE_RESIZE            = 0x0109;
constexpr uint16_t METHOD_KV_CREATE              = 0x010a;
constexpr uint16_t METHOD_KV_PUT                 = 0x010b;
constexpr uint16_t METHOD_KV_GET                 = 0x010c;
constexpr uint16_t METHOD_KV_ERASE               = 0x010d;
constexpr uint16_t METHOD_KV_ITER                = 0x010e;
constexpr uint16_t METHOD_KV_DEPOSIT             = 0x010f;
constexpr uint16_t METHOD_KV_RANGE               = 0x0110;
constexpr uint16_t METHOD_KV_STAT                = 0x0111;
constexpr uint16_t METHOD_TRANSFER               = 0x0200;
constexpr uint16_t METHOD_CROSS_TRANSFER         = 0x0201;
constexpr uint16_t METHOD_RANDOM_BYTES           = 0x0202;
constexpr uint16_t METHOD_ACCOUNT_READ           = 0x0203;
constexpr uint16_t METHOD_KEYNAME                = 0x0204;
constexpr uint16_t METHOD_KEY_OF                 = 0x0205;
constexpr uint16_t METHOD_BUCKET_NEW             = 0x0210;
constexpr uint16_t METHOD_BUCKET_PUT             = 0x0211;
constexpr uint16_t METHOD_BUCKET_GET             = 0x0212;
constexpr uint16_t METHOD_AUTHENTIC_ASSET_CREATE = 0x0220;
constexpr uint16_t METHOD_PEERS                  = 0x0230;
constexpr uint16_t METHOD_SERVER_INFO            = 0x0239;
constexpr uint16_t METHOD_THINK                  = 0x0240;
constexpr uint16_t METHOD_LOAD                   = 0x0241;

// Status byte of TAG_L2_CALL_RESULT.
constexpr uint8_t L2_CALL_ACCEPTED   = 0;
constexpr uint8_t L2_CALL_NO_HANDLER = 1;
constexpr uint8_t L2_CALL_BUSY       = 2;
constexpr uint8_t L2_CALL_NOT_STARTED = 3;  // the isolate ends, and did not start the call

constexpr uint8_t STATUS_OK               = 0x00;
constexpr uint8_t STATUS_NOT_CONNECTED    = 0x01;
constexpr uint8_t STATUS_INSUFFICIENT_BAL = 0x02;
constexpr uint8_t STATUS_DENIED           = 0x03;
constexpr uint8_t STATUS_BUCKET_FULL      = 0x04;
constexpr uint8_t STATUS_NOT_FOUND        = 0x05;
constexpr uint8_t STATUS_TOO_BIG          = 0x06;
constexpr uint8_t STATUS_INTERNAL         = 0xFF;

constexpr size_t WIRE_KEY_LEN    = 32;
constexpr size_t WIRE_PREFIX_LEN = 8;

constexpr uint32_t kIpcMaxFrameLen     = 2u * 1024u * 1024u;
constexpr uint32_t kWorkerFrameHdrLen  = 8 + 1 + 2;  // inst_id + tag + corr
constexpr uint32_t kWorkerMaxFrameLen  = kIpcMaxFrameLen + 8;
constexpr size_t   kThinkPromptMax     = kIpcMaxFrameLen - 3 - 2 - 4 - 2 - 1024;
constexpr uint64_t kStatsIntervalMs       = 500;
constexpr uint64_t kSlowStartMs           = 5000;   // the server waits as long for a start
// The time of on_sleep(). It writes the state of the program, and each put waits
// for the disk, behind the puts of the others that fall asleep now.
constexpr uint64_t kGracefulSleepUs       = 5'000'000ULL;
constexpr int      kHookInstructionStep   = 10000;
constexpr suseconds_t kSliceCheckUs       = 10'000;  // CPU time between two SIGPROF
constexpr size_t   kMaxEveryTimersPerIsolate = 64;
constexpr size_t   kMaxSleepTimersPerIsolate = 512;
constexpr size_t   kMaxChannelsPerIsolate = 64;
constexpr size_t   kMaxCorosPerIsolate    = 512;
constexpr size_t   kMaxConnsPerIsolate    = 256;
constexpr size_t   kMaxInboxFrames        = 128;
// The server holds back a connection at 64 KB, so these are for a server that
// does not.
constexpr size_t   kMaxConnPendingFrames  = 256;
constexpr size_t   kMaxConnPendingBytes   = 2u * 1024u * 1024u;
constexpr size_t   kMaxGossipQFrames      = 128;
// The on_gossip tasks that live at one time (see Isolate::gossip_ready). A gossip
// is free for its sender, and each task holds its message on the heap.
constexpr size_t   kMaxGossipTasks        = 256;
constexpr size_t   kMaxL2CallQFrames      = 256;
// Ceiling of the bytes of the calls that an isolate holds, from the arrival of
// a call to its end. The memo of a call that runs is on the Lua heap, so a
// small isolate gets a quarter of its heap. Each queued/running call also
// charges fixed coroutine + table overhead so tiny/empty memos cannot spawn
// thousands of yielding coroutines. The other inbound queues hold datagrams,
// and their frame limits bound their bytes.
constexpr size_t   kMaxL2CallBytes        = 512u * 1024u;
constexpr size_t   kL2CallOverheadBytes   = 1024u;
constexpr size_t   kMaxTxBytesPerIsolate  = 2u * 1024u * 1024u;
// A host call may go past that by as much again. So a program that just wrote 2 MB
// to its connections can still save its state, and two tasks can save 1 MB each.
constexpr size_t   kMaxTxBytesWithCalls   = 2u * kMaxTxBytesPerIsolate;
constexpr size_t   kMaxPatternSubject     = 256u * 1024u;
constexpr size_t   kMaxPatternLen         = 64u;   // a step can read all of a [set]
constexpr size_t   kMaxPatternQuantifiers = 6u;
constexpr size_t   kMaxPatternOptionals   = 2u;    // each one doubles the steps
constexpr uint32_t kMaxFullCpuStreak      = 10u;
constexpr size_t   kMaxResumesPerStep     = 32u;
// One turn of the loop reads at most this much from the host.
constexpr size_t   kMaxReadPerTurn        = 256u * 1024u;
// The host calls of one isolate that are at the server at one time. A reply can have
// 2 MB, and all isolates get their frames over one socket.
constexpr size_t   kMaxCallsOut           = 16u;

constexpr const char* kRegListenerTable = "ces.conn.listener";
constexpr const char* kRegConnsTable    = "ces.conn.relay.live";
constexpr uint8_t  CONN_CLOSE_PROGRAM     = 0x03;   // the reason in a CONN_CLOSED
constexpr const char* kRegOnError       = "ces.on_error";
constexpr const char* kChanMT           = "ces.chan.mt";

// ---------------------------------------------------------------------------
// Byte helpers & clocks
// ---------------------------------------------------------------------------

inline void put_u16(std::vector<uint8_t>& o, uint16_t v) {
  o.push_back(uint8_t((v >> 8) & 0xFF));
  o.push_back(uint8_t(v & 0xFF));
}
inline void put_u32(std::vector<uint8_t>& o, uint32_t v) {
  o.push_back(uint8_t((v >> 24) & 0xFF));
  o.push_back(uint8_t((v >> 16) & 0xFF));
  o.push_back(uint8_t((v >> 8) & 0xFF));
  o.push_back(uint8_t(v & 0xFF));
}
inline void put_u64(std::vector<uint8_t>& o, uint64_t v) {
  for (int i = 7; i >= 0; --i)
    o.push_back(uint8_t((v >> (i * 8)) & 0xFF));
}
inline void put_bytes(std::vector<uint8_t>& o, const void* p, size_t n) {
  if (n == 0) return;
  const auto* b = static_cast<const uint8_t*>(p);
  o.insert(o.end(), b, b + n);
}
inline void put_name(std::vector<uint8_t>& o, const char* name, size_t nlen) {
  put_u16(o, static_cast<uint16_t>(nlen));
  put_bytes(o, name, nlen);
}
inline uint16_t get_u16(const uint8_t* p) {
  return (uint16_t(p[0]) << 8) | uint16_t(p[1]);
}
inline uint32_t get_u32(const uint8_t* p) {
  return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
         (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}
inline uint64_t get_u64(const uint8_t* p) {
  uint64_t v = 0;
  for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
  return v;
}

// The time of the day, for ces.now() only. It can jump, so the timers and the waits
// use ces::getMonotonicMicros().
// True for a number that uint64_t() can take. Of any other one, such as math.huge or
// NaN, it can make a 0.
inline bool fits_u64(lua_Number n) { return n >= 0 && n < 18446744073709551616.0; }

inline uint64_t wall_now_us() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::system_clock::now().time_since_epoch())
          .count());
}

inline uint64_t mono_now_ns() {
  timespec ts{};
  ::clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<uint64_t>(ts.tv_sec) * 1'000'000'000ULL +
         static_cast<uint64_t>(ts.tv_nsec);
}

inline uint64_t thread_cpu_ns() {
  timespec ts{};
  ::clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts);
  return static_cast<uint64_t>(ts.tv_sec) * 1'000'000'000ULL +
         static_cast<uint64_t>(ts.tv_nsec);
}

uint64_t read_self_rss_bytes() {
  std::ifstream f("/proc/self/statm");
  uint64_t szPages = 0, resPages = 0;
  if (!(f >> szPages >> resPages)) return 0;
  long ps = ::sysconf(_SC_PAGESIZE);
  if (ps <= 0) ps = 4096;
  return resPages * static_cast<uint64_t>(ps);
}

// ---------------------------------------------------------------------------
// Data structures: Worker & Isolate
// ---------------------------------------------------------------------------

struct Frame {
  uint8_t tag = 0;
  uint16_t corr_id = 0;
  std::vector<uint8_t> body;
};

struct Worker;

struct AllocBudget {
  size_t used = 0;
  size_t max_bytes = 8u * 1024u * 1024u;
  bool oom = false;
};

static void* isolate_alloc(void* ud, void* ptr, size_t osize, size_t nsize) {
  auto* b = static_cast<AllocBudget*>(ud);
  // Lua 5.1 contract: when ptr == nullptr, osize is an object type tag, NOT size!
  const size_t old_sz = ptr ? osize : 0;
  if (nsize == 0) {
    if (ptr) {
      b->used = (b->used >= old_sz) ? (b->used - old_sz) : 0;
      std::free(ptr);
    }
    return nullptr;
  }
  if (nsize > old_sz) {
    const size_t diff = nsize - old_sz;
    if (diff > b->max_bytes || b->used > b->max_bytes - diff) {
      b->oom = true;
      return nullptr;
    }
  }
  void* p = std::realloc(ptr, nsize);
  if (!p) {
    b->oom = true;
    return nullptr;
  }
  if (nsize >= old_sz) {
    b->used += (nsize - old_sz);
  } else {
    const size_t diff = old_sz - nsize;
    b->used = (b->used >= diff) ? (b->used - diff) : 0;
  }
  return p;
}

using IoDecoder = std::function<int(lua_State*, const Frame&)>;

struct IoWaiter {
  lua_State* co = nullptr;
  IoDecoder decode;
};

struct ThinkCall {
  std::string text;
  int cb = LUA_NOREF;
};

// A call whose on_l2call runs. `bytes` is its part of Isolate::l2call_bytes.
struct L2CallRun {
  uint64_t call_id = 0;
  size_t bytes = 0;
};

struct ConnExec {
  std::deque<Frame> pending;
  bool busy = false;
  bool ended = false;   // its CONN_CLOSED came
};

struct HandlerCo {
  uint64_t id = 0;
  bool isClose = false;
};

struct LuaTimer {
  uint64_t next_us = 0;
  uint64_t interval_us = 0;
  int ref = LUA_NOREF;
  lua_State* resume_co = nullptr;
  bool active = true;
  lua_State* busy_co = nullptr;
  uint64_t id = 0;  // what ces.every gave. Not `ref`: a later timer can get that again
};

struct ReadyCoro {
  lua_State* co = nullptr;
  int nargs = 0;
  // An event from outside made it ready (a call, a gossip, a timer), and not
  // another task of the program (ces.spawn, ch:send).
  bool outside = false;
};

struct Channel {
  std::deque<int> queue;
  std::deque<lua_State*> recvers;
  bool closed = false;
};

struct ChanWaiter {
  Channel* ch = nullptr;
  uint64_t deadline_us = 0;
};

struct Isolate {
  Worker* worker = nullptr;
  uint64_t inst_id = 0;
  lua_State* L = nullptr;
  lua_State* main_co = nullptr;
  AllocBudget budget;

  // Identity (from bootstrap)
  uint8_t prog_prefix[8]{};
  uint8_t owner_pubkey[32]{};
  uint8_t program_pubkey[32]{};
  uint8_t program_privkey[32]{};
  uint64_t start_time_us = 0;
  bool privileged = false;
  std::string self_path;
  std::string code_path;
  uint8_t code_sha256[32]{};
  bool is_service = false;

  // Limits & telemetry
  uint64_t quantum_ns = 50'000'000ULL;
  uint64_t born_ns = mono_now_ns();
  uint64_t slice_deadline_ns = 0;  // CLOCK_THREAD_CPUTIME_ID deadline
  uint64_t cpu_ns_delta = 0;
  uint32_t full_cpu_streak = 0;
  uint64_t ready_busy_ns = 0;      // CPU time since the ready queue was last empty
  size_t channel_count = 0;
  size_t tx_queued_bytes = 0;
  size_t conn_pending_bytes = 0;

  // Lifecycle state
  bool spawn_ack_sent = false;
  bool manifest_sent = false;
  bool in_run_loop = false;
  bool exiting = false;       // ces.exit() called
  bool cpu_exceeded = false;  // CPU quantum hook tripped
  bool dead = false;
  uint8_t exit_reason = EXIT_REASON_NORMAL;
  std::string exit_msg;

  // Graceful hibernation (on_sleep)
  bool hibernating = false;
  lua_State* sleep_co = nullptr;
  uint64_t sleep_deadline_us = 0;

  // Per-isolate scheduler & IPC state
  uint16_t next_corr_id = 1;
  uint64_t conn_uid_next = 1;
  uint64_t timer_next_id = 1;
  std::deque<Frame> inbox;
  lua_State* recv_waiter = nullptr;  // coroutine parked in ces.client_recv()

  std::set<lua_State*> parked;
  std::map<uint16_t, IoWaiter> io_waiters;
  std::deque<Frame> io_ready;
  size_t calls_out = 0;                      // the calls at the server, without ces.think
  std::deque<std::vector<uint8_t>> call_q;   // the frames of the next ones
  std::map<uint16_t, ThinkCall> think_calls;
  std::deque<Frame> think_q;

  std::map<uint64_t, ConnExec> conn_exec;
  std::map<lua_State*, HandlerCo> handler_co;
  std::deque<uint64_t> conn_advance;
  std::map<lua_State*, int> coro_refs;
  std::set<lua_State*> error_co;

  std::deque<Frame> gossip_q;
  std::set<lua_State*> gossip_co;  // the on_gossip tasks that did not end
  std::deque<Frame> l2call_q;
  std::deque<Frame> l2call_go_q;
  std::map<uint64_t, Frame> l2call_wait;
  std::map<lua_State*, L2CallRun> l2call_co;
  size_t l2call_bytes = 0;  // frames of the calls that arrived and did not end

  std::vector<LuaTimer> timers;
  std::deque<ReadyCoro> ready;
  std::map<lua_State*, ChanWaiter> chan_waiters;

  bool main_sleeps() const {
    return main_co && std::any_of(timers.begin(), timers.end(), [&](const LuaTimer& t) {
      return t.active && t.resume_co == main_co;
    });
  }
  // Connections, gossip and ces.every wait until the program is ready (ces.run),
  // as in cesluajitd: the main chunk can still load what their callbacks use.
  bool conn_ready() const { return spawn_ack_sent && !conn_advance.empty(); }
  // Another on_gossip can start. A small isolate gets a quarter of its heap for
  // these tasks, at 4 KiB for each one.
  bool gossip_ready() const {
    return spawn_ack_sent && !gossip_q.empty() &&
           gossip_co.size() < std::clamp<size_t>(budget.max_bytes / 16384, 8,
                                                 kMaxGossipTasks);
  }
  static size_t l2call_charge(size_t body_bytes) {
    return body_bytes + kL2CallOverheadBytes;
  }
  size_t l2call_active() const {
    return l2call_q.size() + l2call_wait.size() + l2call_co.size();
  }
  // A call that can go on. A call that comes before the program is ready (ces.run)
  // waits, because the main chunk can still be above its on_l2call.
  bool l2call_ready() const {
    return spawn_ack_sent && (!l2call_q.empty() || !l2call_go_q.empty());
  }
  // The first call always fits, so no call is refused for ever.
  bool l2call_fits(size_t charge) const {
    if (l2call_active() >= kMaxL2CallQFrames) return false;
    const size_t cap = std::min(kMaxL2CallBytes, budget.max_bytes / 4);
    return l2call_bytes == 0 || (charge <= cap && l2call_bytes <= cap - charge);
  }
  void l2call_ended(size_t charge) { l2call_bytes -= std::min(charge, l2call_bytes); }

  bool corr_in_use(uint16_t corr) const {
    return io_waiters.count(corr) != 0 || think_calls.count(corr) != 0;
  }

  bool is_fatal() const {
    return dead || exiting || cpu_exceeded || budget.oom;
  }
};

struct Worker {
  int sock_fd = -1;
  bool socket_dead = false;

  // Non-blocking RX / TX buffers (+ oversize-frame skip state)
  std::vector<uint8_t> rx_buf;
  size_t rx_off = 0;
  size_t rx_skip_rem = 0;
  uint64_t rx_skip_inst_id = 0;

  struct TxEntry {
    uint64_t inst_id = 0;
    std::vector<uint8_t> data;
  };
  std::deque<TxEntry> tx_q;
  size_t tx_off = 0;

  // Live isolates keyed by inst_id
  std::unordered_map<uint64_t, std::unique_ptr<Isolate>> isolates;
  std::vector<uint64_t> reap_list;
  uint64_t last_stats_ns = 0;
  uint64_t stats_interval_ns = kStatsIntervalMs * 1'000'000ULL;
  uint64_t slow_start_ns = kSlowStartMs * 1'000'000ULL;
  size_t reaped_since_trim = 0;
  size_t worker_alloc_max = 0;
  std::atomic<uint64_t>* active_inst_shm = nullptr;

  bool enqueue_frame(uint64_t inst_id, uint8_t tag, uint16_t corr_id,
                     const uint8_t* body, size_t body_len) {
    if (socket_dead) return false;
    if (body_len > kIpcMaxFrameLen - 3) return false;
    uint32_t len = static_cast<uint32_t>(kWorkerFrameHdrLen + body_len);
    size_t wireLen = 4 + size_t(len);
    Isolate* iso = nullptr;
    // Only frames that the host bounds bypass the per-isolate TX cap: a reply to
    // each of its calls, and one CONN_CLOSE for each connection that it opened.
    // All other frames (conn:write, gossip, mail, set_listener, api_call,
    // manifest) are strictly capped so an isolate cannot grow tx_q unboundedly
    // outside its AllocBudget.
    const bool isMandatoryReply =
        (tag == TAG_L2_CALL_REPLY || tag == TAG_L2_CALL_RESULT ||
         tag == TAG_CONN_CLOSE || tag == TAG_CONN_TAKEN);
    if (inst_id > 0) {
      auto it = isolates.find(inst_id);
      if (it != isolates.end()) {
        iso = it->second.get();
        const size_t cap = tag == TAG_API_CALL ? kMaxTxBytesWithCalls : kMaxTxBytesPerIsolate;
        if (!isMandatoryReply && iso->tx_queued_bytes + wireLen > cap) {
          return false;
        }
      }
    }
    std::vector<uint8_t> wire;
    wire.reserve(wireLen);
    put_u32(wire, len);
    put_u64(wire, inst_id);
    wire.push_back(tag);
    put_u16(wire, corr_id);
    if (body_len > 0) wire.insert(wire.end(), body, body + body_len);
    if (iso) iso->tx_queued_bytes += wire.size();
    // ces.think takes no place, because it can take minutes.
    if (iso && tag == TAG_API_CALL && get_u16(body) != METHOD_THINK) {
      if (iso->calls_out >= kMaxCallsOut) {
        iso->call_q.push_back(std::move(wire));
        return true;
      }
      ++iso->calls_out;
    }
    tx_q.push_back(TxEntry{inst_id, std::move(wire)});
    return true;
  }

  void flush_tx() {
    while (!tx_q.empty() && !socket_dead) {
      const auto& front = tx_q.front();
      const uint8_t* p = front.data.data() + tx_off;
      size_t rem = front.data.size() - tx_off;
      ssize_t w = ::write(sock_fd, p, rem);
      if (w > 0) {
        tx_off += static_cast<size_t>(w);
        if (tx_off >= front.data.size()) {
          uint64_t fid = front.inst_id;
          size_t fsz = front.data.size();
          tx_q.pop_front();
          tx_off = 0;
          if (fid > 0) {
            auto it = isolates.find(fid);
            if (it != isolates.end()) {
              auto& q = it->second->tx_queued_bytes;
              q = (q >= fsz) ? (q - fsz) : 0;
            }
          }
        }
      } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
        break;
      } else if (w < 0 && errno == EINTR) {
        continue;
      } else {
        socket_dead = true;
        break;
      }
    }
  }
};

// Currently executing isolate (single-threaded worker loop; always set around
// every Lua entry point via ActiveGuard).
Isolate* g_cur = nullptr;

struct ActiveGuard {
  Isolate* prev;
  explicit ActiveGuard(Isolate* iso) : prev(g_cur) {
    g_cur = iso;
    if (iso && iso->worker && iso->worker->active_inst_shm) {
      iso->worker->active_inst_shm->store(iso->inst_id, std::memory_order_relaxed);
    }
  }
  ~ActiveGuard() {
    if (g_cur && g_cur->worker && g_cur->worker->active_inst_shm) {
      g_cur->worker->active_inst_shm->store(
          prev ? prev->inst_id : 0ULL, std::memory_order_relaxed);
    }
    g_cur = prev;
  }
};

inline Isolate* cur_iso() { return g_cur; }

// ---------------------------------------------------------------------------
// Forward declarations
// ---------------------------------------------------------------------------

void mark_dead(Isolate* iso, uint8_t reason, const std::string& msg);
void emit_spawn_ack_if_needed(Isolate* iso, uint8_t status = SPAWN_STATUS_OK,
                              const std::string& err = {});
void resume_coro(Isolate* iso, lua_State* co, int nargs, uint64_t budget_ns = 0);
void step_isolate(Isolate* iso);
void send_manifest_from_global(Isolate* iso);

// ---------------------------------------------------------------------------
// Host logging & error helpers
// ---------------------------------------------------------------------------

void host_log(Isolate* iso, uint8_t level, const std::string& msg) {
  if (!iso || !iso->worker) return;
  std::vector<uint8_t> body;
  size_t n = std::min<size_t>(msg.size(), 4096);
  body.reserve(1 + n);
  body.push_back(level);
  body.insert(body.end(), msg.begin(), msg.begin() + n);
  iso->worker->enqueue_frame(iso->inst_id, TAG_HOST_LOG, 0, body.data(), body.size());
}

// The text of a number, as tostring gives it. It takes no memory of the isolate.
std::string number_text(lua_Number n) {
  char buf[48];
  std::snprintf(buf, sizeof buf, "%.14g", n);
  return buf;
}

// Allocation-free error string reader: lua_tostring() allocates when the value
// is a number, which can panic under a full AllocBudget outside lua_pcall.
std::string lua_err_str(lua_State* s) {
  if (lua_gettop(s) <= 0) return "(no error)";
  if (lua_type(s, -1) == LUA_TNUMBER) return number_text(lua_tonumber(s, -1));
  if (lua_type(s, -1) != LUA_TSTRING) return "(non-string error)";
  size_t n = 0;
  const char* m = lua_tolstring(s, -1, &n);
  if (!m) return "(error)";
  if (n > 512) n = 512;
  return std::string(m, n);
}

// Raw table lookup that NEVER invokes __index metamethods. For CES_MANIFEST. The
// tables that a program gives to a call (a listener, a conn, a store) can be
// objects with a metatable, so those use lua_getfield, as cesluajitd does.
void rawget_field(lua_State* L, int idx, const char* key) {
  int absIdx = (idx > 0 || idx <= LUA_REGISTRYINDEX) ? idx : (lua_gettop(L) + idx + 1);
  lua_pushlstring(L, key, std::strlen(key));
  lua_rawget(L, absIdx);
}

void rawget_global(lua_State* L, const char* key) {
  lua_pushlstring(L, key, std::strlen(key));
  lua_rawget(L, LUA_GLOBALSINDEX);
}

void mark_dead(Isolate* iso, uint8_t reason, const std::string& msg) {
  if (!iso || iso->dead) return;
  iso->dead = true;
  iso->exit_reason = reason;
  iso->exit_msg = msg;
  iso->worker->reap_list.push_back(iso->inst_id);
}

void emit_spawn_ack_if_needed(Isolate* iso, uint8_t status, const std::string& err) {
  if (!iso || iso->spawn_ack_sent) return;
  iso->spawn_ack_sent = true;
  std::vector<uint8_t> body;
  put_u64(body, iso->inst_id);
  body.push_back(status);
  if (!err.empty()) {
    size_t n = std::min<size_t>(err.size(), 512);
    body.insert(body.end(), err.begin(), err.begin() + n);
  }
  iso->worker->enqueue_frame(0, TAG_ISOLATE_SPAWN_ACK, 0, body.data(), body.size());
}

// Exception firewall around every C function exposed to Lua.
template <lua_CFunction Fn>
int guarded(lua_State* L) {
  try {
    return Fn(L);
  } catch (const std::exception& e) {
    try {
      host_log(cur_iso(), 4, std::string("uncaught native exception: ") + e.what());
    } catch (...) {}
    return luaL_error(L, "internal error");
  }
}

// ---------------------------------------------------------------------------
// CPU quota hook + uncatchable fatal rethrow for wrapped pcall/xpcall
// ---------------------------------------------------------------------------

// The state that runs now and the end of its slice, for on_sigprof. Null while
// no Lua code runs.
std::atomic<lua_State*> g_slice_L{nullptr};
std::atomic<uint64_t>   g_slice_end_ns{0};

void cpu_quota_hook(lua_State* L, lua_Debug*) {
  Isolate* iso = cur_iso();
  if (!iso) return;
  if (iso->is_fatal() || thread_cpu_ns() >= iso->slice_deadline_ns) {
    g_slice_L = nullptr;
    if (!iso->exiting && !iso->budget.oom && !iso->dead) {
      iso->cpu_exceeded = true;
    }
    // Tightly arm the hook so even a tight pcall loop cannot burn extra time.
    lua_sethook(L, cpu_quota_hook, LUA_MASKCOUNT, 1);
    luaL_error(L, iso->budget.oom ? "not enough memory"
                                  : (iso->exiting ? "exit" : "cpu quantum exceeded"));
  }
}

// The count hook comes late when one instruction takes milliseconds, such as a
// library call on a long text. After the end of the slice, this makes it run at
// the next instruction. A signal handler may call lua_sethook, as luajit.c does.
void on_sigprof(int) {
  const int saved = errno;
  lua_State* L = g_slice_L;
  if (L && thread_cpu_ns() >= g_slice_end_ns) {
    g_slice_L = nullptr;
    lua_sethook(L, cpu_quota_hook, LUA_MASKCOUNT, 1);
  }
  errno = saved;
}

void check_cpu_after_c_call(lua_State* L) {
  Isolate* iso = cur_iso();
  if (!iso) return;
  if (iso->is_fatal() || thread_cpu_ns() >= iso->slice_deadline_ns) {
    if (!iso->exiting && !iso->budget.oom && !iso->dead) {
      iso->cpu_exceeded = true;
    }
    luaL_error(L, iso->budget.oom ? "not enough memory"
                                  : (iso->exiting ? "exit" : "cpu quantum exceeded"));
  }
}

int lua_check_fatal(lua_State* L) {
  Isolate* iso = cur_iso();
  if (iso && iso->is_fatal()) {
    return luaL_error(L, iso->budget.oom ? "not enough memory"
                                         : (iso->exiting ? "exit" : "cpu quantum exceeded"));
  }
  return 0;
}

// A dry run of a pattern over its subject, with a look at the clock. It takes
// the steps of the matcher of LuaJIT (lib_string.c), which has no hook. A
// malformed pattern stops the run, and the library then gives its error.
class PatternRun {
public:
  PatternRun(const char* s, size_t n, uint64_t until_ns)
      : begin_(s), end_(s + n), until_ns_(until_ns) {}

  // string.find and string.match: up to the first match at `s` or after it.
  void first(const char* s, const char* p) {
    const bool anchor = *p == '^';
    if (anchor) ++p;
    do {
      if (match_at(s, p) || stop_) return;
    } while (s++ < end_ && !anchor);
  }

  // string.gmatch and string.gsub: all matches.
  void all(const char* p, bool anchor) {
    const char* s = begin_;
    for (;;) {
      const char* e = match_at(s, p);
      if (stop_ || anchor) return;
      if (e && e > s) s = e;
      else if (s < end_) ++s;
      else return;
    }
  }

  bool late() const { return late_; }

private:
  static constexpr ptrdiff_t kOpen = -1;
  static constexpr ptrdiff_t kPosition = -2;
  static constexpr int kMaxDepth = 200;   // LJ_MAX_XLEVEL
  struct Capture { const char* at; ptrdiff_t len; };

  static int uc(char c) { return static_cast<unsigned char>(c); }
  const char* fail() { stop_ = true; return nullptr; }

  bool tick(uint64_t n = 1) {
    steps_ += n;
    if (steps_ >= look_) {
      look_ = steps_ + 1024;
      if (thread_cpu_ns() >= until_ns_) stop_ = late_ = true;
    }
    return !stop_;
  }

  const char* match_at(const char* s, const char* p) {
    level_ = depth_ = 0;
    return match(s, p);
  }

  // The end of the class at `p` (one character, %x or [set]).
  const char* class_end(const char* p) {
    const char c = *p++;
    if (c == '%') return *p == '\0' ? fail() : p + 1;
    if (c != '[') return p;
    if (*p == '^') ++p;
    do {
      if (*p == '\0') return fail();
      if (*p++ == '%' && *p != '\0') ++p;
    } while (*p != ']');
    return p + 1;
  }

  static bool in_class(int c, int cl) {
    bool r = false;
    switch (std::tolower(cl)) {
      case 'a': r = std::isalpha(c) != 0; break;
      case 'c': r = std::iscntrl(c) != 0; break;
      case 'd': r = std::isdigit(c) != 0; break;
      case 'g': r = std::isgraph(c) != 0; break;
      case 'l': r = std::islower(c) != 0; break;
      case 'p': r = std::ispunct(c) != 0; break;
      case 's': r = std::isspace(c) != 0; break;
      case 'u': r = std::isupper(c) != 0; break;
      case 'w': r = std::isalnum(c) != 0; break;
      case 'x': r = std::isxdigit(c) != 0; break;
      case 'z': r = c == 0; break;
      default: return cl == c;
    }
    return std::isupper(cl) ? !r : r;
  }

  // `p` is at the '[' and `ec` at the ']'.
  static bool in_set(int c, const char* p, const char* ec) {
    bool in = true;
    if (p[1] == '^') { in = false; ++p; }
    while (++p < ec) {
      if (*p == '%') {
        ++p;
        if (in_class(c, uc(*p))) return in;
      } else if (p[1] == '-' && p + 2 < ec) {
        p += 2;
        if (uc(p[-2]) <= c && c <= uc(*p)) return in;
      } else if (uc(*p) == c) {
        return in;
      }
    }
    return !in;
  }

  bool single(int c, const char* p, const char* ep) {
    if (*p == '.') return true;
    if (*p == '%') return in_class(c, uc(p[1]));
    if (*p != '[') return uc(*p) == c;
    tick(static_cast<uint64_t>(ep - p) / 16);
    return in_set(c, p, ep - 1);
  }

  const char* balance(const char* s, const char* p) {
    if (p[0] == '\0' || p[1] == '\0') return fail();
    if (*s != p[0]) return nullptr;
    int open = 1;
    while (++s < end_) {
      if (!tick()) return nullptr;
      if (*s == p[1]) {
        if (--open == 0) return s + 1;
      } else if (*s == p[0]) {
        ++open;
      }
    }
    return nullptr;
  }

  const char* expand_max(const char* s, const char* p, const char* ep) {
    ptrdiff_t i = 0;
    while (s + i < end_ && single(uc(s[i]), p, ep)) {
      if (!tick()) return nullptr;
      ++i;
    }
    for (; i >= 0 && !stop_; --i)
      if (const char* r = match(s + i, ep + 1)) return r;
    return nullptr;
  }

  const char* expand_min(const char* s, const char* p, const char* ep) {
    while (!stop_) {
      if (const char* r = match(s, ep + 1)) return r;
      if (s >= end_ || !single(uc(*s), p, ep)) return nullptr;
      ++s;
    }
    return nullptr;
  }

  const char* open_capture(const char* s, const char* p, ptrdiff_t what) {
    if (level_ >= LUA_MAXCAPTURES) return fail();
    cap_[level_++] = Capture{s, what};
    const char* r = match(s, p);
    if (!r) --level_;
    return r;
  }

  const char* close_capture(const char* s, const char* p) {
    int i = level_ - 1;
    while (i >= 0 && cap_[i].len != kOpen) --i;
    if (i < 0) return fail();
    cap_[i].len = s - cap_[i].at;
    const char* r = match(s, p);
    if (!r) cap_[i].len = kOpen;
    return r;
  }

  const char* back_ref(const char* s, char digit) {
    const int i = digit - '1';
    if (i < 0 || i >= level_ || cap_[i].len == kOpen) return fail();
    const size_t n = static_cast<size_t>(cap_[i].len);   // a position never fits
    if (static_cast<size_t>(end_ - s) < n || !tick(n / 64)) return nullptr;
    return std::memcmp(cap_[i].at, s, n) == 0 ? s + n : nullptr;
  }

  const char* match(const char* s, const char* p) {
    if (++depth_ > kMaxDepth) return fail();
    for (;;) {
      if (!tick()) { s = nullptr; break; }
      if (*p == '\0') break;                              // all of it matched
      if (*p == '(') {
        s = p[1] == ')' ? open_capture(s, p + 2, kPosition)
                        : open_capture(s, p + 1, kOpen);
        break;
      }
      if (*p == ')') { s = close_capture(s, p + 1); break; }
      if (*p == '$' && p[1] == '\0') { if (s != end_) s = nullptr; break; }
      if (*p == '%' && p[1] == 'b') {
        s = balance(s, p + 2);
        if (!s) break;
        p += 4;
        continue;
      }
      if (*p == '%' && p[1] == 'f') {
        p += 2;
        const char* ep = *p == '[' ? class_end(p) : fail();
        if (!ep) { s = nullptr; break; }
        const int prev = s == begin_ ? 0 : uc(s[-1]);
        if (in_set(prev, p, ep - 1) || !in_set(uc(*s), p, ep - 1)) { s = nullptr; break; }
        p = ep;
        continue;
      }
      if (*p == '%' && std::isdigit(uc(p[1]))) {
        s = back_ref(s, p[1]);
        if (!s) break;
        p += 2;
        continue;
      }
      const char* ep = class_end(p);
      if (!ep || !tick(static_cast<uint64_t>(ep - p) / 16)) { s = nullptr; break; }
      const bool m = s < end_ && single(uc(*s), p, ep);
      if (*ep == '?') {
        const char* r = m ? match(s + 1, ep + 1) : nullptr;
        if (r || stop_) { s = r; break; }
        p = ep + 1;
        continue;
      }
      if (*ep == '*') { s = expand_max(s, p, ep); break; }
      if (*ep == '+') { s = m ? expand_max(s + 1, p, ep) : nullptr; break; }
      if (*ep == '-') { s = expand_min(s, p, ep); break; }
      if (!m) { s = nullptr; break; }
      ++s;
      p = ep;
    }
    --depth_;
    return s;
  }

  const char* const begin_;
  const char* const end_;
  const uint64_t until_ns_;
  uint64_t steps_ = 0;
  uint64_t look_ = 1024;    // the step of the next look at the clock
  int level_ = 0;           // captures, open and closed
  int depth_ = 0;
  bool stop_ = false;
  bool late_ = false;       // stop_ because of the clock
  std::array<Capture, LUA_MAXCAPTURES> cap_{};
};

// True when the form of the pattern alone says that it is cheap on a subject of
// this length: C(N+q, q) <= 2e6 for q backtracking quantifiers.
bool pattern_is_cheap(const char* pat, size_t plen, size_t slen, bool forceUnanchored) {
  if (slen > kMaxPatternSubject || plen > kMaxPatternLen) return false;
  size_t quantifiers = 0;
  size_t optionals = 0;
  bool itemQuantifiable = false;
  for (size_t i = 0; i < plen; ) {
    char c = pat[i];
    if (c == '%') {
      if (i + 1 >= plen) break;
      char nc = pat[i + 1];
      if (nc == 'b') {
        // %bxy performs a linear scan to end-of-subject on mismatch, adding
        // one polynomial degree just like a backtracking quantifier.
        ++quantifiers;
        i += (i + 3 < plen) ? 4 : plen - i;
        itemQuantifiable = false;
      } else if (nc == 'f' && i + 2 < plen && pat[i + 2] == '[') {
        i += 3;
        if (i < plen && pat[i] == '^') ++i;
        if (i < plen && pat[i] == ']') ++i;
        while (i < plen && pat[i] != ']') {
          if (pat[i] == '%' && i + 1 < plen) i += 2;
          else ++i;
        }
        if (i < plen) ++i;
        itemQuantifiable = false;
      } else if (nc >= '1' && nc <= '9') {
        i += 2;
        itemQuantifiable = false;
      } else {
        i += 2;
        itemQuantifiable = true;
      }
      continue;
    }
    if (c == '[') {
      ++i;
      if (i < plen && pat[i] == '^') ++i;
      if (i < plen && pat[i] == ']') ++i;
      while (i < plen && pat[i] != ']') {
        if (pat[i] == '%' && i + 1 < plen) i += 2;
        else ++i;
      }
      if (i < plen) ++i;
      itemQuantifiable = true;
      continue;
    }
    if (c == '(' || c == ')') {
      ++i;
      itemQuantifiable = false;
      continue;
    }
    if (itemQuantifiable && (c == '*' || c == '+' || c == '-')) {
      ++quantifiers;
      itemQuantifiable = false;
      ++i;
      continue;
    }
    if (itemQuantifiable && c == '?') {
      ++optionals;
      itemQuantifiable = false;
      ++i;
      continue;
    }
    // gmatch takes a `^` at the start for a plain character.
    if ((i == 0 && c == '^' && !forceUnanchored) || (i + 1 == plen && c == '$')) {
      itemQuantifiable = false;
    } else {
      itemQuantifiable = true;
    }
    ++i;
  }
  if (quantifiers > kMaxPatternQuantifiers || optionals > kMaxPatternOptionals) {
    return false;
  }
  // Account for unanchored start-position restart (+1 polynomial degree):
  // total steps <= C(slen + effQ, effQ) <= ~2e6 (< 5 ms in C).
  const bool anchored = !forceUnanchored && plen > 0 && pat[0] == '^';
  const size_t effQ = quantifiers + (anchored ? 0u : 1u);
  static constexpr size_t kMaxSubjectByEffQ[] = {
      262144u,  // effQ == 0 (anchored, 0 quantifiers): 256 KiB
       65536u,  // effQ == 1 (unanchored literal or anchored 1-q): 64 KiB
        2000u,  // effQ == 2 (e.g. unanchored %bxy or 1-q): ~2M steps
         200u,  // effQ == 3 (e.g. unanchored .-%bxy or 2-q): ~1.3M steps
          64u,  // effQ == 4: ~810K steps
          36u,  // effQ == 5: ~750K steps
          24u,  // effQ == 6: ~590K steps
          20u,  // effQ == 7 (unanchored 6-q, fits 19B ISO timestamps): < 5 ms
  };
  return effQ < std::size(kMaxSubjectByEffQ) && slen <= kMaxSubjectByEffQ[effQ];
}

// The place in a text of `slen` bytes where `init` of a string function starts.
size_t start_of(lua_Integer init, size_t slen) {
  if (init > 0)
    return static_cast<size_t>(
        std::min<uint64_t>(static_cast<uint64_t>(init) - 1, slen));
  const uint64_t back = 0 - static_cast<uint64_t>(init);
  return init < 0 && back < slen ? slen - static_cast<size_t>(back) : 0;
}

// An error of a check that a wrapper of kWrapSandboxLua calls, with the line of
// the program.
int program_error(lua_State* L, const char* msg) {
  luaL_where(L, 2);
  lua_pushstring(L, msg);
  lua_concat(L, 2);
  return lua_error(L);
}

// Let a pattern reach the library only when it ends soon. Arguments: the
// subject, the pattern, init (find and match), and the kind: 0 for find and
// match, 1 for gmatch, 2 for gsub. A wrong argument gets its error from the
// library.
int lua_check_pattern_args(lua_State* L) {
  if (!lua_isstring(L, 1) || !lua_isstring(L, 2)) return 0;
  size_t slen = 0, plen = 0;
  const char* s = lua_tolstring(L, 1, &slen);
  const char* pat = lua_tolstring(L, 2, &plen);
  const lua_Integer kind = lua_tointeger(L, 4);
  if (pattern_is_cheap(pat, plen, slen, kind != 0)) return 0;
  Isolate* iso = cur_iso();
  if (!iso) return 0;
  PatternRun run(s, slen, std::min(iso->slice_deadline_ns,
      thread_cpu_ns() + iso->quantum_ns / 10 + 16 * static_cast<uint64_t>(slen)));
  if (kind == 0) {
    run.first(s + start_of(lua_isnumber(L, 3) ? lua_tointeger(L, 3) : 1, slen), pat);
  } else {
    const bool anchor = kind == 2 && pat[0] == '^';
    run.all(anchor ? pat + 1 : pat, anchor);
  }
  if (run.late()) return program_error(L, "string pattern takes too long");
  return 0;
}

// string.find(s, p, init, true). LuaJIT compares the whole pattern at each
// place, so two long strings take minutes in one call. memmem is linear.
int lua_plain_find(lua_State* L) {
  size_t slen = 0, plen = 0;
  const char* s = luaL_checklstring(L, 1, &slen);
  const char* p = luaL_checklstring(L, 2, &plen);
  const size_t at = start_of(luaL_optinteger(L, 3, 1), slen);
  const void* q = ::memmem(s + at, slen - at, p, plen);
  if (!q) { lua_pushnil(L); return 1; }
  const size_t first = static_cast<size_t>(static_cast<const char*>(q) - s);
  lua_pushinteger(L, static_cast<lua_Integer>(first + 1));
  lua_pushinteger(L, static_cast<lua_Integer>(first + plen));
  return 2;
}

// table.insert. The library moves the elements down to the position, also to one
// below 1, so a position of -2^31 takes many seconds in one call.
int lua_table_insert(lua_State* L) {
  luaL_checktype(L, 1, LUA_TTABLE);
  const int end = static_cast<int>(lua_objlen(L, 1)) + 1;
  const int nargs = lua_gettop(L);
  if (nargs == 2) { lua_rawseti(L, 1, end); return 0; }
  if (nargs != 3) return luaL_error(L, "wrong number of arguments to 'insert'");
  const lua_Number n = luaL_checknumber(L, 2);
  if (!(n >= std::numeric_limits<int>::min() && n <= std::numeric_limits<int>::max()))
    return luaL_argerror(L, 2, "position out of range");
  const int pos = static_cast<int>(n);
  for (int i = end; i > pos; --i) {
    if ((i & 0xFFFF) == 0) check_cpu_after_c_call(L);
    lua_rawgeti(L, 1, i - 1);
    lua_rawseti(L, 1, i);
  }
  lua_rawseti(L, 1, pos);
  return 0;
}

int lua_check_rep_args(lua_State* L) {
  if (!lua_isstring(L, 1) || !lua_isnumber(L, 2)) return 0;   // the library says it
  Isolate* iso = cur_iso();
  size_t slen = 0;
  lua_tolstring(L, 1, &slen);
  lua_Integer n = lua_tointeger(L, 2);
  if (n <= 0 || slen == 0) return 0;
  size_t limit = iso ? (iso->budget.max_bytes / 2) : (1024u * 1024u);
  if (static_cast<uint64_t>(n) > limit / slen) {
    return program_error(L, "string.rep result exceeds isolate memory limit");
  }
  return 0;
}

// ---------------------------------------------------------------------------
// Sandbox: default-deny stdlib + yieldable fatal-propagating pcall/xpcall
// ---------------------------------------------------------------------------

static const char kWrapSandboxLua[] =
    "local orig_pcall, orig_xpcall, check_fatal, check_pat, check_rep, plain_find = ...\n"
    "local function pass(ok, ...)\n"
    "  if not ok then check_fatal() end\n"
    "  return ok, ...\n"
    "end\n"
    "pcall = function(f, ...)\n"
    "  return pass(orig_pcall(f, ...))\n"
    "end\n"
    "xpcall = function(f, errh, ...)\n"
    "  return pass(orig_xpcall(f, function(e)\n"
    "    check_fatal()\n"
    "    return errh(e)\n"
    "  end, ...))\n"
    "end\n"
    "local s = string\n"
    "local o_find, o_match, o_gmatch, o_gsub, o_rep = s.find, s.match, s.gmatch, s.gsub, s.rep\n"
    "s.find = function(str, pat, init, plain)\n"
    "  if plain then return plain_find(str, pat, init) end\n"
    "  check_pat(str, pat, init, 0)\n"
    "  return o_find(str, pat, init)\n"
    "end\n"
    "s.match = function(str, pat, init)\n"
    "  check_pat(str, pat, init, 0)\n"
    "  return o_match(str, pat, init)\n"
    "end\n"
    "s.gmatch = function(str, pat)\n"
    "  check_pat(str, pat, nil, 1)\n"
    "  return o_gmatch(str, pat)\n"
    "end\n"
    "s.gsub = function(str, pat, repl, n)\n"
    "  check_pat(str, pat, nil, 2)\n"
    "  return o_gsub(str, pat, repl, n)\n"
    "end\n"
    "s.rep = function(str, n, sep)\n"
    "  check_rep(str, n)\n"
    "  return o_rep(str, n, sep)\n"
    "end\n"
    // The sort of the library takes n*n steps for some lists. A long list gets a
    // merge sort.
    "local o_sort, min, type = table.sort, math.min, type\n"
    "local function lt(x, y) return x < y end\n"
    "local function merge_sort(t, n, less)\n"
    "  local from, to, width = t, {}, 1\n"
    "  while width < n do\n"
    "    for i = 1, n, 2 * width do\n"
    "      local mid, stop = min(i + width, n + 1), min(i + 2 * width, n + 1)\n"
    "      local l, r = i, mid\n"
    "      for k = i, stop - 1 do\n"
    "        if l < mid and (r >= stop or not less(from[r], from[l])) then\n"
    "          to[k], l = from[l], l + 1\n"
    "        else\n"
    "          to[k], r = from[r], r + 1\n"
    "        end\n"
    "      end\n"
    "    end\n"
    "    from, to, width = to, from, 2 * width\n"
    "  end\n"
    "  if from ~= t then\n"
    "    for i = 1, n do t[i] = from[i] end\n"
    "  end\n"
    "end\n"
    "table.sort = function(t, comp)\n"
    "  if type(t) == 'table' and #t > 4096 then\n"
    "    return merge_sort(t, #t, comp or lt)\n"
    "  end\n"
    // The hook can end a sort in a comparison of Lua, not in one of C.
    "  return o_sort(t, comp or lt)\n"
    "end\n";

void load_safe_libs(lua_State* L) {
  static const luaL_Reg kSafeLibs[] = {
      {"", luaopen_base},
      {"table", luaopen_table},
      {"string", luaopen_string},
      {"math", luaopen_math},
      {"bit", luaopen_bit},
      {nullptr, nullptr},
  };
  for (const luaL_Reg* lib = kSafeLibs; lib->func; ++lib) {
    lua_pushcfunction(L, lib->func);
    lua_pushstring(L, lib->name);
    lua_call(L, 1, 0);
  }
  static const char* const kRemoveGlobals[] = {
      "coroutine",
      "load", "loadstring", "dofile", "loadfile",
      "getfenv", "setfenv",
      "collectgarbage", "gcinfo",
      "newproxy",
      "print",
      nullptr,
  };
  for (int i = 0; kRemoveGlobals[i] != nullptr; ++i) {
    lua_pushnil(L);
    lua_setglobal(L, kRemoveGlobals[i]);
  }
  lua_getglobal(L, "string");
  if (lua_istable(L, -1)) {
    lua_pushnil(L);
    lua_setfield(L, -2, "dump");
  }
  lua_pop(L, 1);
  lua_getglobal(L, "table");
  lua_pushcfunction(L, lua_table_insert);
  lua_setfield(L, -2, "insert");
  lua_pop(L, 1);

  // Wrap pcall/xpcall (uncatchable fatal kills) and string pattern/rep ops.
  if (luaL_loadbufferx(L, kWrapSandboxLua, sizeof(kWrapSandboxLua) - 1, "=sandbox_wrap", "t") == 0) {
    lua_getglobal(L, "pcall");
    lua_getglobal(L, "xpcall");
    lua_pushcfunction(L, lua_check_fatal);
    lua_pushcfunction(L, lua_check_pattern_args);
    lua_pushcfunction(L, lua_check_rep_args);
    lua_pushcfunction(L, lua_plain_find);
    lua_call(L, 6, 0);
  } else {
    lua_pop(L, 1);
  }
}

// ---------------------------------------------------------------------------
// Host API IPC helpers (always coroutine-yielding inside cesluaworkerd!)
// ---------------------------------------------------------------------------

uint16_t send_api_call(Isolate* iso, uint16_t method,
                       const std::vector<uint8_t>& args) {
  if (!iso || !iso->worker || iso->worker->socket_dead) return 0;
  std::vector<uint8_t> body;
  body.reserve(2 + args.size());
  put_u16(body, method);
  body.insert(body.end(), args.begin(), args.end());
  uint16_t corr = 0;
  for (uint32_t tries = 0; tries < 65536; ++tries) {
    corr = iso->next_corr_id++;
    if (corr != 0 && !iso->corr_in_use(corr)) break;
    corr = 0;
  }
  if (corr == 0) return 0;
  if (!iso->worker->enqueue_frame(iso->inst_id, TAG_API_CALL, corr,
                                  body.data(), body.size())) {
    return 0;
  }
  return corr;
}

inline int lua_code(int status) {
  return status == STATUS_INTERNAL ? ces::CES_ERROR_INTERNAL : status;
}

int push_file_err(lua_State* L, int status) {
  lua_pushnil(L);
  lua_pushinteger(L, lua_code(status));
  return 2;
}

int push_ipc_fail(lua_State* L) {
  lua_pushnil(L);
  lua_pushstring(L, "ipc_failure");
  return 2;
}

// Only scheduler-owned coroutines pinned in iso->coro_refs may park/yield on
// host I/O, timers, or channels. User-created coroutine.create/wrap threads
// can be garbage-collected by Lua while parked, which would cause UAF.
// A call under a C function (a string.gsub callback) cannot yield at all.
bool io_yieldable(lua_State* L) {
  Isolate* iso = cur_iso();
  return iso && iso->coro_refs.count(L) != 0 && lua_isyieldable(L);
}

int io_call(lua_State* L, uint16_t method,
            const std::vector<uint8_t>& args, IoDecoder decode) {
  Isolate* iso = cur_iso();
  if (!iso) return push_ipc_fail(L);
  if (!io_yieldable(L)) {
    lua_pushnil(L);
    lua_pushstring(L, "cannot wait in a callback of a library function");
    return 2;
  }
  uint16_t corr = send_api_call(iso, method, args);
  if (corr == 0) return push_ipc_fail(L);
  iso->io_waiters[corr] = IoWaiter{L, std::move(decode)};
  iso->parked.insert(L);
  return lua_yield(L, 0);
}

// ---------------------------------------------------------------------------
// Core ces.* bindings
// ---------------------------------------------------------------------------

int lua_ces_now(lua_State* L) {
  lua_pushnumber(L, static_cast<lua_Number>(wall_now_us()));
  return 1;
}

int lua_ces_sha256(lua_State* L) {
  size_t n = 0;
  const char* s = luaL_checklstring(L, 1, &n);
  Sha256Ctx c{};
  sha256_init(c);
  sha256_update(c, reinterpret_cast<const uint8_t*>(s), n);
  uint8_t digest[32];
  sha256_final(c, digest);
  check_cpu_after_c_call(L);
  lua_pushlstring(L, reinterpret_cast<const char*>(digest), 32);
  return 1;
}

uint8_t log_level_from_name(lua_State* L, const char* name) {
  if (std::strcmp(name, "trace") == 0) return 0;
  if (std::strcmp(name, "debug") == 0) return 1;
  if (std::strcmp(name, "info") == 0) return 2;
  if (std::strcmp(name, "warn") == 0 || std::strcmp(name, "warning") == 0) return 3;
  if (std::strcmp(name, "error") == 0) return 4;
  return static_cast<uint8_t>(luaL_error(L, "ces.log: invalid level '%s'", name));
}

int lua_ces_log(lua_State* L) {
  Isolate* iso = cur_iso();
  if (!iso || !iso->privileged) return 0;
  uint8_t level = 2;
  size_t n = 0;
  const char* s;
  if (lua_gettop(L) >= 2) {
    level = log_level_from_name(L, luaL_checkstring(L, 1));
    s = luaL_checklstring(L, 2, &n);
  } else {
    s = luaL_checklstring(L, 1, &n);
  }
  if (n > 4096) n = 4096;
  std::vector<uint8_t> body;
  body.reserve(1 + n);
  body.push_back(level);
  body.insert(body.end(), s, s + n);
  iso->worker->enqueue_frame(iso->inst_id, TAG_LOG, 0, body.data(), body.size());
  return 0;
}

int lua_ces_sign(lua_State* L) {
  Isolate* iso = cur_iso();
  size_t n = 0;
  const char* s = luaL_checklstring(L, 1, &n);
  ces::Hash priv{};
  std::memcpy(priv.data(), iso->program_privkey, 32);
  ces::KeyPair kp(priv, ces::KeyAlgo::ED25519);
  ces::Signature sig = kp.signData(s, n);
  check_cpu_after_c_call(L);
  lua_pushlstring(L, reinterpret_cast<const char*>(sig.data()), sig.size());
  return 1;
}

int lua_ces_verify(lua_State* L) {
  size_t pkn = 0, dn = 0, sn = 0;
  const char* pk = luaL_checklstring(L, 1, &pkn);
  const char* data = luaL_checklstring(L, 2, &dn);
  const char* sigs = luaL_checklstring(L, 3, &sn);
  if (pkn != 32 || sn != ces::SIG_SIZE) {
    lua_pushboolean(L, 0);
    return 1;
  }
  ces::Hash pkh{};
  std::memcpy(pkh.data(), pk, 32);
  ces::PublicKey pub(pkh);
  ces::Signature sig{};
  std::memcpy(sig.data(), sigs, ces::SIG_SIZE);
  bool ok = false;
  try {
    ok = pub.verifySignature(data, dn, sig);
  } catch (...) {
    ok = false;
  }
  check_cpu_after_c_call(L);
  lua_pushboolean(L, ok ? 1 : 0);
  return 1;
}

constexpr char kExtAttestTag[] = "CES_EXT_ATTEST_V1";

int lua_ces_server_verify(lua_State* L) {
  size_t pkn = 0, dn = 0, sn = 0;
  const char* pk = luaL_checklstring(L, 1, &pkn);
  const char* data = luaL_checklstring(L, 2, &dn);
  const char* sigs = luaL_checklstring(L, 3, &sn);
  if (pkn != 32 || sn != ces::SIG_SIZE) {
    lua_pushboolean(L, 0);
    return 1;
  }
  Sha256Ctx c{};
  sha256_init(c);
  sha256_update(c, reinterpret_cast<const uint8_t*>(kExtAttestTag),
                sizeof(kExtAttestTag) - 1);
  sha256_update(c, reinterpret_cast<const uint8_t*>(data), dn);
  uint8_t digest[32];
  sha256_final(c, digest);
  ces::Hash pkh{};
  std::memcpy(pkh.data(), pk, 32);
  ces::PublicKey pub(pkh);
  ces::Signature sig{};
  std::memcpy(sig.data(), sigs, ces::SIG_SIZE);
  bool ok = false;
  try {
    ok = pub.verifySignature(reinterpret_cast<const char*>(digest), 32, sig);
  } catch (...) {
    ok = false;
  }
  check_cpu_after_c_call(L);
  lua_pushboolean(L, ok ? 1 : 0);
  return 1;
}

int lua_ces_prog_prefix(lua_State* L) {
  Isolate* iso = cur_iso();
  lua_pushlstring(L, reinterpret_cast<const char*>(iso->prog_prefix), 8);
  return 1;
}

int lua_ces_owner_pubkey(lua_State* L) {
  Isolate* iso = cur_iso();
  lua_pushlstring(L, reinterpret_cast<const char*>(iso->owner_pubkey), 32);
  return 1;
}

int lua_ces_program_pubkey(lua_State* L) {
  Isolate* iso = cur_iso();
  lua_pushlstring(L, reinterpret_cast<const char*>(iso->program_pubkey), 32);
  return 1;
}

int lua_ces_rpc_port(lua_State* L) {
  lua_pushnumber(L, 0);  // micro-tier isolates hold 0 UDP ports
  return 1;
}

int lua_ces_start_time(lua_State* L) {
  Isolate* iso = cur_iso();
  lua_pushnumber(L, static_cast<lua_Number>(iso->start_time_us));
  return 1;
}

int lua_ces_self(lua_State* L) {
  Isolate* iso = cur_iso();
  lua_newtable(L);
  lua_pushlstring(L, iso->self_path.data(), iso->self_path.size());
  lua_setfield(L, -2, "path");
  lua_pushlstring(L, iso->code_path.data(), iso->code_path.size());
  lua_setfield(L, -2, "code_path");
  lua_pushlstring(L, reinterpret_cast<const char*>(iso->code_sha256), 32);
  lua_setfield(L, -2, "code_sha256");
  lua_pushlstring(L, reinterpret_cast<const char*>(iso->program_pubkey), 32);
  lua_setfield(L, -2, "pubkey");
  lua_pushlstring(L, reinterpret_cast<const char*>(iso->owner_pubkey), 32);
  lua_setfield(L, -2, "owner");
  lua_pushboolean(L, iso->is_service ? 1 : 0);
  lua_setfield(L, -2, "is_service");
  return 1;
}

int lua_ces_exit(lua_State* L) {
  Isolate* iso = cur_iso();
  if (iso) {
    iso->exiting = true;
    iso->exit_reason = EXIT_REASON_NORMAL;
  }
  return luaL_error(L, "exit");
}

// ---------------------------------------------------------------------------
// Messaging: client_recv / client_send / gossip / mail
// ---------------------------------------------------------------------------

int lua_ces_client_recv(lua_State* L) {
  Isolate* iso = cur_iso();
  bool nowait = lua_toboolean(L, 1) != 0;
  if (!iso->inbox.empty()) {
    Frame f = std::move(iso->inbox.front());
    iso->inbox.pop_front();
    if (f.body.size() < 8) return 0;
    lua_pushlstring(L, reinterpret_cast<const char*>(f.body.data()), 8);
    lua_pushlstring(L, reinterpret_cast<const char*>(f.body.data() + 8),
                    f.body.size() - 8);
    return 2;
  }
  if (nowait || !io_yieldable(L)) return 0;
  // A script looping on blocking client_recv() is ready to receive messages.
  send_manifest_from_global(iso);
  emit_spawn_ack_if_needed(iso, SPAWN_STATUS_OK);
  iso->recv_waiter = L;
  iso->parked.insert(L);
  return lua_yield(L, 0);
}

int lua_ces_client_send(lua_State* L) {
  size_t pfx_len = 0, bytes_len = 0;
  const char* pfx = luaL_checklstring(L, 1, &pfx_len);
  const char* bytes = luaL_checklstring(L, 2, &bytes_len);
  if (pfx_len != 8) {
    lua_pushnil(L);
    lua_pushstring(L, "prefix must be 8 bytes");
    return 2;
  }
  if (bytes_len > 1024) {
    lua_pushnil(L);
    lua_pushstring(L, "payload too large (max 1024)");
    return 2;
  }
  std::vector<uint8_t> args;
  args.reserve(WIRE_PREFIX_LEN + 2 + bytes_len);
  put_bytes(args, pfx, 8);
  put_u16(args, static_cast<uint16_t>(bytes_len));
  put_bytes(args, bytes, bytes_len);
  return io_call(L, METHOD_CLIENT_SEND, args,
                 [](lua_State* L, const Frame& reply) -> int {
                   uint8_t st = reply.body[0];
                   if (st == STATUS_OK) {
                     lua_pushboolean(L, 1);
                     return 1;
                   }
                   lua_pushnil(L);
                   switch (st) {
                     case STATUS_NOT_CONNECTED:
                       lua_pushstring(L, "not_connected");
                       break;
                     case STATUS_INSUFFICIENT_BAL:
                       lua_pushstring(L, "insufficient_balance");
                       break;
                     default:
                       lua_pushstring(L, "internal");
                       break;
                   }
                   return 2;
                 });
}

int lua_ces_gossip_send(lua_State* L) {
  Isolate* iso = cur_iso();
  size_t mlen = 0;
  const char* m = luaL_checklstring(L, 1, &mlen);
  if (mlen > 1024) return luaL_error(L, "ces.gossip.send: msg exceeds 1024 bytes");
  lua_Number budget = luaL_checknumber(L, 2);
  if (budget < 0) budget = 0;
  if (!(budget <= 9.2233720368547e18))
    return luaL_error(L, "ces.gossip.send: budget out of range");
  uint8_t zero[32]{};
  const uint8_t* dest = zero;
  if (!lua_isnoneornil(L, 3)) {
    size_t dlen = 0;
    const char* d = luaL_checklstring(L, 3, &dlen);
    if (dlen != 32)
      return luaL_error(L, "ces.gossip.send: dest must be a 32-byte key");
    dest = reinterpret_cast<const uint8_t*>(d);
  }
  std::vector<uint8_t> body;
  put_u64(body, static_cast<uint64_t>(budget));
  put_bytes(body, dest, 32);
  put_u32(body, static_cast<uint32_t>(mlen));
  put_bytes(body, m, mlen);
  iso->worker->enqueue_frame(iso->inst_id, TAG_GOSSIP_OUT, 0, body.data(), body.size());
  return 0;
}

#ifdef CES_MAIL
int lua_ces_mail_send(lua_State* L) {
  Isolate* iso = cur_iso();
  luaL_checktype(L, 1, LUA_TTABLE);
  lua_getfield(L, 1, "to");
  size_t tolen = 0;
  const char* to = luaL_checklstring(L, -1, &tolen);
  lua_getfield(L, 1, "subject");
  size_t sjlen = 0;
  const char* sj = luaL_optlstring(L, -1, "", &sjlen);
  lua_getfield(L, 1, "body");
  size_t bdlen = 0;
  const char* bd = luaL_optlstring(L, -1, "", &bdlen);
  if (tolen == 0 || tolen > 0xFFFF)
    return luaL_error(L, "ces.mail.send: 'to' must be 1..65535 bytes");
  if (sjlen > 0xFFFF)
    return luaL_error(L, "ces.mail.send: 'subject' exceeds 65535 bytes");
  if (bdlen > 256u * 1024u)
    return luaL_error(L, "ces.mail.send: 'body' exceeds 256 KiB");
  lua_getfield(L, 1, "attach");
  size_t atlen = 0;
  const char* at = luaL_optlstring(L, -1, "", &atlen);
  if (atlen > 0xFFFF)
    return luaL_error(L, "ces.mail.send: 'attach' path too long");
  std::vector<uint8_t> body;
  put_u16(body, static_cast<uint16_t>(tolen));
  put_bytes(body, to, tolen);
  put_u16(body, static_cast<uint16_t>(sjlen));
  put_bytes(body, sj, sjlen);
  put_u32(body, static_cast<uint32_t>(bdlen));
  put_bytes(body, bd, bdlen);
  put_u16(body, static_cast<uint16_t>(atlen));
  put_bytes(body, at, atlen);
  iso->worker->enqueue_frame(iso->inst_id, TAG_MAIL_OUT, 0, body.data(), body.size());
  return 0;
}
#endif

// ---------------------------------------------------------------------------
// Ledger & host utility APIs
// ---------------------------------------------------------------------------

int lua_ces_transfer(lua_State* L) {
  size_t pk_len = 0;
  const char* pk = luaL_checklstring(L, 1, &pk_len);
  if (pk_len != 32) {
    lua_pushnil(L);
    lua_pushstring(L, "target pubkey must be 32 bytes");
    return 2;
  }
  lua_Number amt_n = luaL_checknumber(L, 2);
  if (!(amt_n >= 0 && amt_n <= 9.2233720368547e18)) {   // NaN too
    lua_pushnil(L);
    lua_pushstring(L, "amount out of range");
    return 2;
  }
  std::vector<uint8_t> args;
  put_bytes(args, pk, 32);
  put_u64(args, static_cast<uint64_t>(amt_n));
  return io_call(L, METHOD_TRANSFER, args, [](lua_State* L, const Frame& reply) -> int {
    uint8_t st = reply.body[0];
    if (st != STATUS_OK) return push_file_err(L, st);
    if (reply.body.size() < 9) return push_file_err(L, STATUS_INTERNAL);
    lua_pushboolean(L, 1);
    lua_pushnumber(L, static_cast<lua_Number>(get_u64(reply.body.data() + 1)));
    return 2;
  });
}

int lua_ces_cross_transfer(lua_State* L) {
  size_t pk_len = 0;
  const char* pk = luaL_checklstring(L, 1, &pk_len);
  if (pk_len != 32) {
    lua_pushnil(L);
    lua_pushstring(L, "dest pubkey must be 32 bytes");
    return 2;
  }
  lua_Number amt_n = luaL_checknumber(L, 2);
  if (!(amt_n >= 0 && amt_n <= 9.2233720368547e18)) {   // NaN too
    lua_pushnil(L);
    lua_pushstring(L, "amount out of range");
    return 2;
  }
  size_t dsrv_len = 0;
  const char* dsrv = luaL_checklstring(L, 3, &dsrv_len);
  if (dsrv_len == 0 || dsrv_len > 255) {
    lua_pushnil(L);
    lua_pushstring(L, "dest_server length out of range");
    return 2;
  }
  std::vector<uint8_t> args;
  put_bytes(args, pk, 32);
  put_u64(args, static_cast<uint64_t>(amt_n));
  args.push_back(static_cast<uint8_t>(dsrv_len));
  put_bytes(args, dsrv, dsrv_len);
  return io_call(L, METHOD_CROSS_TRANSFER, args, [](lua_State* L, const Frame& reply) -> int {
    uint8_t st = reply.body[0];
    if (st != STATUS_OK) return push_file_err(L, st);
    if (reply.body.size() < 9) return push_file_err(L, STATUS_INTERNAL);
    lua_pushboolean(L, 1);
    lua_pushnumber(L, static_cast<lua_Number>(get_u64(reply.body.data() + 1)));
    return 2;
  });
}

int lua_ces_random_bytes(lua_State* L) {
  lua_Integer n = luaL_checkinteger(L, 1);
  if (n < 1 || n > 256) {
    lua_pushnil(L);
    lua_pushstring(L, "n must be in [1, 256]");
    return 2;
  }
  std::vector<uint8_t> args;
  put_u16(args, static_cast<uint16_t>(n));
  return io_call(L, METHOD_RANDOM_BYTES, args, [n](lua_State* L, const Frame& reply) -> int {
    uint8_t st = reply.body[0];
    if (st != STATUS_OK) return push_file_err(L, st);
    if (reply.body.size() < 1 + static_cast<size_t>(n))
      return push_file_err(L, STATUS_INTERNAL);
    lua_pushlstring(L, reinterpret_cast<const char*>(reply.body.data() + 1),
                    static_cast<size_t>(n));
    return 1;
  });
}

int lua_ces_account_read(lua_State* L) {
  size_t pk_len = 0;
  const char* pk = luaL_checklstring(L, 1, &pk_len);
  if (pk_len != 32) {
    lua_pushnil(L);
    lua_pushstring(L, "pubkey must be 32 bytes");
    return 2;
  }
  std::vector<uint8_t> args;
  put_bytes(args, pk, 32);
  return io_call(L, METHOD_ACCOUNT_READ, args, [](lua_State* L, const Frame& reply) -> int {
    uint8_t st = reply.body[0];
    if (st != STATUS_OK) return push_file_err(L, st);
    constexpr size_t TAIL = 8 + 4 + 8 + 8 + 4;
    if (reply.body.size() < 1 + TAIL) return push_file_err(L, STATUS_INTERNAL);
    const uint8_t* p = reply.body.data() + 1;
    uint64_t balU = get_u64(p); p += 8;
    uint32_t nonce = get_u32(p); p += 4;
    const uint8_t* lastDest = p; p += 8;
    uint64_t lastAmt = get_u64(p); p += 8;
    uint32_t lastTime = get_u32(p);
    int64_t balS = 0;
    std::memcpy(&balS, &balU, sizeof(int64_t));
    lua_newtable(L);
    lua_pushnumber(L, static_cast<lua_Number>(balS)); lua_setfield(L, -2, "balance");
    lua_pushnumber(L, static_cast<lua_Number>(nonce)); lua_setfield(L, -2, "nonce");
    lua_pushlstring(L, reinterpret_cast<const char*>(lastDest), 8);
    lua_setfield(L, -2, "last_xfer_dest");
    lua_pushnumber(L, static_cast<lua_Number>(lastAmt)); lua_setfield(L, -2, "last_xfer_amount");
    lua_pushnumber(L, static_cast<lua_Number>(lastTime)); lua_setfield(L, -2, "last_xfer_time");
    return 1;
  });
}

int lua_ces_keyname(lua_State* L) {
  size_t pk_len = 0;
  const char* pk = luaL_checklstring(L, 1, &pk_len);
  if (pk_len != 32) {
    lua_pushnil(L);
    lua_pushstring(L, "pubkey must be 32 bytes");
    return 2;
  }
  std::vector<uint8_t> args;
  put_bytes(args, pk, 32);
  return io_call(L, METHOD_KEYNAME, args, [](lua_State* L, const Frame& reply) -> int {
    uint8_t st = reply.body[0];
    if (st != STATUS_OK) return push_file_err(L, st);
    if (reply.body.size() <= 1) {
      lua_pushnil(L);
      return 1;
    }
    lua_pushlstring(L, reinterpret_cast<const char*>(reply.body.data() + 1),
                    reply.body.size() - 1);
    return 1;
  });
}

int lua_ces_key_of(lua_State* L) {
  size_t n = 0;
  const char* name = luaL_checklstring(L, 1, &n);
  std::vector<uint8_t> args;
  put_bytes(args, name, n);
  return io_call(L, METHOD_KEY_OF, args, [](lua_State* L, const Frame& reply) -> int {
    uint8_t st = reply.body[0];
    if (st != STATUS_OK) return push_file_err(L, st);
    if (reply.body.size() < 1 + WIRE_KEY_LEN) {
      lua_pushnil(L);
      return 1;
    }
    lua_pushlstring(L, reinterpret_cast<const char*>(reply.body.data() + 1),
                    WIRE_KEY_LEN);
    return 1;
  });
}

int lua_ces_authentic_asset_create(lua_State* L) {
  size_t aid_len = 0, rcpt_len = 0, pl_len = 0;
  const char* aid = luaL_checklstring(L, 1, &aid_len);
  const char* rcpt = luaL_checklstring(L, 2, &rcpt_len);
  const char* pl = luaL_checklstring(L, 3, &pl_len);
  lua_Integer days_i = luaL_checkinteger(L, 4);
  if (aid_len != 32 || rcpt_len != 32 || pl_len > 178 || days_i < 1 || days_i > 8191) {
    lua_pushnil(L);
    lua_pushstring(L, "bad args");
    return 2;
  }
  std::vector<uint8_t> args;
  put_bytes(args, aid, 32);
  put_bytes(args, rcpt, 32);
  put_u16(args, static_cast<uint16_t>(days_i));
  put_bytes(args, pl, pl_len);
  return io_call(L, METHOD_AUTHENTIC_ASSET_CREATE, args,
                 [](lua_State* L, const Frame& reply) -> int {
                   uint8_t st = reply.body[0];
                   if (st != STATUS_OK) return push_file_err(L, st);
                   lua_pushboolean(L, 1);
                   return 1;
                 });
}

int lua_ces_peers(lua_State* L) {
  std::vector<uint8_t> args;
  return io_call(L, METHOD_PEERS, args, [](lua_State* L, const Frame& reply) -> int {
    if (reply.body.empty() || reply.body[0] != STATUS_OK)
      return push_file_err(L, reply.body.empty() ? STATUS_INTERNAL : reply.body[0]);
    const uint8_t* p = reply.body.data() + 1;
    const uint8_t* end = reply.body.data() + reply.body.size();
    if (p + 2 > end) return push_file_err(L, STATUS_INTERNAL);
    uint16_t count = get_u16(p); p += 2;
    lua_newtable(L);
    for (uint16_t i = 0; i < count; ++i) {
      if (p + 32 + 2 > end) break;
      const uint8_t* ckey = p; p += 32;
      uint16_t alen = get_u16(p); p += 2;
      if (p + size_t(alen) + 1 + 2 + 16 > end) break;
      const char* addr = reinterpret_cast<const char*>(p); p += alen;
      uint8_t flags = *p++;
      uint16_t rpcPort = get_u16(p); p += 2;
      uint64_t powIn = get_u64(p); p += 8;
      uint64_t powOut = get_u64(p); p += 8;
      lua_newtable(L);
      lua_pushlstring(L, reinterpret_cast<const char*>(ckey), 32); lua_setfield(L, -2, "pubkey");
      lua_pushlstring(L, addr, alen); lua_setfield(L, -2, "address");
      lua_pushboolean(L, (flags & 0x01) ? 1 : 0); lua_setfield(L, -2, "reachable");
      lua_pushboolean(L, (flags & 0x02) ? 1 : 0); lua_setfield(L, -2, "verified");
      lua_pushboolean(L, (flags & 0x04) ? 1 : 0); lua_setfield(L, -2, "outbound");
      lua_pushboolean(L, (flags & 0x08) ? 1 : 0); lua_setfield(L, -2, "inbound");
      lua_pushnumber(L, static_cast<lua_Number>(rpcPort)); lua_setfield(L, -2, "rpc_port");
      lua_pushnumber(L, static_cast<lua_Number>(powIn)); lua_setfield(L, -2, "inbound_pow");
      lua_pushnumber(L, static_cast<lua_Number>(powOut)); lua_setfield(L, -2, "outbound_pow");
      lua_rawseti(L, -2, i + 1);
    }
    return 1;
  });
}

int lua_ces_server_info(lua_State* L) {
  std::vector<uint8_t> args;
  return io_call(L, METHOD_SERVER_INFO, args, [](lua_State* L, const Frame& reply) -> int {
    if (reply.body.empty() || reply.body[0] != STATUS_OK)
      return push_file_err(L, reply.body.empty() ? STATUS_INTERNAL : reply.body[0]);
    const uint8_t* p = reply.body.data() + 1;
    const uint8_t* end = reply.body.data() + reply.body.size();
    lua_newtable(L);
    if (p + 2 > end) return 1;
    uint16_t ni = get_u16(p); p += 2;
    for (uint16_t i = 0; i < ni; ++i) {
      if (p + 2 > end) break;
      uint16_t kl = get_u16(p); p += 2;
      if (p + size_t(kl) + 8 > end) break;
      std::string k(reinterpret_cast<const char*>(p), kl); p += kl;
      uint64_t v = get_u64(p); p += 8;
      lua_pushnumber(L, static_cast<lua_Number>(v));
      lua_setfield(L, -2, k.c_str());
    }
    if (p + 2 > end) return 1;
    uint16_t ns = get_u16(p); p += 2;
    for (uint16_t i = 0; i < ns; ++i) {
      if (p + 2 > end) break;
      uint16_t kl = get_u16(p); p += 2;
      if (p + size_t(kl) + 2 > end) break;
      std::string k(reinterpret_cast<const char*>(p), kl); p += kl;
      uint16_t vl = get_u16(p); p += 2;
      if (p + size_t(vl) > end) break;
      lua_pushlstring(L, reinterpret_cast<const char*>(p), vl); p += vl;
      lua_setfield(L, -2, k.c_str());
    }
    return 1;
  });
}

// ---------------------------------------------------------------------------
// Buckets & File storage & Persistent KV store (ces.store / ces.kv)
// ---------------------------------------------------------------------------

uint32_t bucket_self_id(lua_State* L, int idx) {
  lua_getfield(L, idx, "id");
  uint32_t id = static_cast<uint32_t>(lua_tonumber(L, -1));
  lua_pop(L, 1);
  return id;
}

int lua_ces_bucket_put(lua_State* L) {
  luaL_checktype(L, 1, LUA_TTABLE);
  uint32_t id = bucket_self_id(L, 1);
  size_t klen = 0, vlen = 0;
  const char* k = luaL_checklstring(L, 2, &klen);
  const char* v = luaL_checklstring(L, 3, &vlen);
  if (klen > 65535) {
    lua_pushnil(L); lua_pushstring(L, "key too long"); return 2;
  }
  std::vector<uint8_t> args;
  put_u32(args, id);
  put_u16(args, static_cast<uint16_t>(klen));
  put_bytes(args, k, klen);
  put_u32(args, static_cast<uint32_t>(vlen));
  put_bytes(args, v, vlen);
  return io_call(L, METHOD_BUCKET_PUT, args, [](lua_State* L, const Frame& reply) -> int {
    uint8_t st = reply.body[0];
    if (st == STATUS_BUCKET_FULL) { lua_pushboolean(L, 0); return 1; }
    if (st != STATUS_OK) return push_file_err(L, st);
    lua_pushboolean(L, 1);
    return 1;
  });
}

int lua_ces_bucket_get(lua_State* L) {
  luaL_checktype(L, 1, LUA_TTABLE);
  uint32_t id = bucket_self_id(L, 1);
  size_t klen = 0;
  const char* k = luaL_checklstring(L, 2, &klen);
  if (klen > 65535) {
    lua_pushnil(L); lua_pushstring(L, "key too long"); return 2;
  }
  std::vector<uint8_t> args;
  put_u32(args, id);
  put_u16(args, static_cast<uint16_t>(klen));
  put_bytes(args, k, klen);
  return io_call(L, METHOD_BUCKET_GET, args, [](lua_State* L, const Frame& reply) -> int {
    uint8_t st = reply.body[0];
    if (st != STATUS_OK) return push_file_err(L, st);
    if (reply.body.size() < 2) return push_file_err(L, STATUS_INTERNAL);
    if (!reply.body[1]) { lua_pushnil(L); return 1; }
    if (reply.body.size() < 6) return push_file_err(L, STATUS_INTERNAL);
    uint32_t vlen = get_u32(reply.body.data() + 2);
    if (reply.body.size() < 6 + size_t(vlen)) return push_file_err(L, STATUS_INTERNAL);
    lua_pushlstring(L, reinterpret_cast<const char*>(reply.body.data() + 6), vlen);
    return 1;
  });
}

int lua_ces_bucket_new(lua_State* L) {
  lua_Integer ttl = luaL_checkinteger(L, 1);
  lua_Integer maxE = luaL_checkinteger(L, 2);
  lua_Integer maxB = luaL_checkinteger(L, 3);
  if (ttl < 1 || ttl > 86400 * 30 || maxE < 1 || maxE > 1000000 || maxB < 1 || maxB > 65536) {
    lua_pushnil(L); lua_pushstring(L, "bad bucket args"); return 2;
  }
  std::vector<uint8_t> args;
  put_u32(args, static_cast<uint32_t>(ttl));
  put_u32(args, static_cast<uint32_t>(maxE));
  put_u32(args, static_cast<uint32_t>(maxB));
  return io_call(L, METHOD_BUCKET_NEW, args, [](lua_State* L, const Frame& reply) -> int {
    uint8_t st = reply.body[0];
    if (st == STATUS_TOO_BIG) {
      lua_pushnil(L);
      lua_pushstring(L, "the buckets of the program are too large together");
      return 2;
    }
    if (st != STATUS_OK) return push_file_err(L, st);
    if (reply.body.size() < 5) return push_file_err(L, STATUS_INTERNAL);
    uint32_t id = get_u32(reply.body.data() + 1);
    lua_newtable(L);
    lua_pushnumber(L, static_cast<lua_Number>(id)); lua_setfield(L, -2, "id");
    lua_pushcfunction(L, guarded<lua_ces_bucket_put>); lua_setfield(L, -2, "put");
    lua_pushcfunction(L, guarded<lua_ces_bucket_get>); lua_setfield(L, -2, "get");
    return 1;
  });
}

int lua_ces_file_stat(lua_State* L) {
  size_t nlen = 0;
  const char* name = luaL_checklstring(L, 1, &nlen);
  std::vector<uint8_t> args;
  put_name(args, name, nlen);
  return io_call(L, METHOD_FILE_STAT, args, [](lua_State* L, const Frame& reply) -> int {
    uint8_t st = reply.body[0];
    if (st != STATUS_OK) return push_file_err(L, st);
    if (reply.body.size() < 1 + 32 + 40) return push_file_err(L, STATUS_INTERNAL);
    const uint8_t* p = reply.body.data() + 1;
    lua_newtable(L);
    lua_pushlstring(L, reinterpret_cast<const char*>(p), 32); lua_setfield(L, -2, "owner_pubkey"); p += 32;
    lua_pushnumber(L, double(get_u64(p))); lua_setfield(L, -2, "file_balance"); p += 8;
    lua_pushnumber(L, double(get_u64(p))); lua_setfield(L, -2, "price_per_kb"); p += 8;
    lua_pushnumber(L, double(get_u64(p))); lua_setfield(L, -2, "size"); p += 8;
    lua_pushnumber(L, double(get_u64(p))); lua_setfield(L, -2, "created_us"); p += 8;
    lua_pushnumber(L, double(get_u64(p))); lua_setfield(L, -2, "modified_us");
    return 1;
  });
}

int lua_ces_file_read(lua_State* L) {
  size_t nlen = 0;
  const char* name = luaL_checklstring(L, 1, &nlen);
  lua_Number off_n = luaL_checknumber(L, 2);
  lua_Number len_n = luaL_checknumber(L, 3);
  if (!fits_u64(off_n) || !(len_n > 0 && len_n <= (1024 * 1024))) {
    lua_pushnil(L); lua_pushstring(L, "bad args"); return 2;
  }
  std::vector<uint8_t> args;
  put_u64(args, uint64_t(off_n));
  put_u32(args, uint32_t(len_n));
  put_name(args, name, nlen);
  if (!lua_isnoneornil(L, 4)) {   // the most that it pays per KB
    const lua_Number most = luaL_checknumber(L, 4);
    if (!(most >= 0)) { lua_pushnil(L); lua_pushstring(L, "bad args"); return 2; }
    put_u64(args, most < 18446744073709551616.0 ? uint64_t(most) : UINT64_MAX);
  }
  return io_call(L, METHOD_FILE_READ, args, [](lua_State* L, const Frame& reply) -> int {
    uint8_t st = reply.body[0];
    if (st != STATUS_OK) return push_file_err(L, st);
    if (reply.body.size() < 5) return push_file_err(L, STATUS_INTERNAL);
    uint32_t dlen = get_u32(reply.body.data() + 1);
    if (reply.body.size() < 5 + size_t(dlen)) return push_file_err(L, STATUS_INTERNAL);
    lua_pushlstring(L, reinterpret_cast<const char*>(reply.body.data() + 5), dlen);
    return 1;
  });
}

int lua_ces_file_write(lua_State* L) {
  size_t nlen = 0, dlen = 0;
  const char* name = luaL_checklstring(L, 1, &nlen);
  lua_Number off_n = luaL_checknumber(L, 2);
  const char* data = luaL_checklstring(L, 3, &dlen);
  if (!fits_u64(off_n) || dlen == 0 || dlen > (1024 * 1024)) {
    lua_pushnil(L); lua_pushstring(L, "bad args"); return 2;
  }
  std::vector<uint8_t> args;
  put_u64(args, uint64_t(off_n));
  put_name(args, name, nlen);
  put_u32(args, uint32_t(dlen));
  put_bytes(args, data, dlen);
  return io_call(L, METHOD_FILE_WRITE, args, [](lua_State* L, const Frame& reply) -> int {
    uint8_t st = reply.body[0];
    if (st != STATUS_OK) return push_file_err(L, st);
    if (reply.body.size() < 9) return push_file_err(L, STATUS_INTERNAL);
    lua_pushboolean(L, 1);
    lua_pushnumber(L, double(get_u64(reply.body.data() + 1)));
    return 2;
  });
}

int lua_ces_file_append(lua_State* L) {
  size_t nlen = 0, dlen = 0;
  const char* name = luaL_checklstring(L, 1, &nlen);
  const char* data = luaL_checklstring(L, 2, &dlen);
  if (dlen == 0 || dlen > (1024 * 1024)) {
    lua_pushnil(L); lua_pushstring(L, "bad args"); return 2;
  }
  std::vector<uint8_t> args;
  put_name(args, name, nlen);
  put_u32(args, uint32_t(dlen));
  put_bytes(args, data, dlen);
  return io_call(L, METHOD_FILE_APPEND, args, [](lua_State* L, const Frame& reply) -> int {
    uint8_t st = reply.body[0];
    if (st != STATUS_OK) return push_file_err(L, st);
    if (reply.body.size() < 17) return push_file_err(L, STATUS_INTERNAL);
    lua_pushboolean(L, 1);
    lua_pushnumber(L, double(get_u64(reply.body.data() + 1)));
    lua_pushnumber(L, double(get_u64(reply.body.data() + 9)));
    return 3;
  });
}

int lua_ces_file_create(lua_State* L) {
  size_t nlen = 0;
  const char* name = luaL_checklstring(L, 1, &nlen);
  lua_Number sz_n = luaL_checknumber(L, 2);
  lua_Number ppk_n = luaL_optnumber(L, 3, 0);
  lua_Number dep_n = luaL_optnumber(L, 4, 0);
  // A number of 2^64 or more can become 0 in uint64_t(). NaN fails too.
  if (!(sz_n > 0 && sz_n <= 9.2233720368547e18) ||
      !(ppk_n >= 0 && ppk_n <= 9.2233720368547e18) ||
      !(dep_n >= 0 && dep_n <= 9.2233720368547e18)) {
    lua_pushnil(L); lua_pushstring(L, "bad args"); return 2;
  }
  std::vector<uint8_t> args;
  put_u64(args, uint64_t(sz_n));
  put_u64(args, uint64_t(ppk_n));
  put_u64(args, uint64_t(dep_n));
  put_name(args, name, nlen);
  return io_call(L, METHOD_FILE_CREATE, args, [](lua_State* L, const Frame& reply) -> int {
    uint8_t st = reply.body[0];
    if (st != STATUS_OK) return push_file_err(L, st);
    if (reply.body.size() < 9) return push_file_err(L, STATUS_INTERNAL);
    lua_pushboolean(L, 1);
    lua_pushnumber(L, double(get_u64(reply.body.data() + 1)));
    return 2;
  });
}

int lua_ces_file_deposit(lua_State* L) {
  size_t nlen = 0;
  const char* name = luaL_checklstring(L, 1, &nlen);
  lua_Number amt_n = luaL_checknumber(L, 2);
  if (!(amt_n >= 0 && amt_n <= 9.2233720368547e18)) {
    lua_pushnil(L); lua_pushstring(L, "bad args"); return 2;
  }
  std::vector<uint8_t> args;
  put_u64(args, uint64_t(amt_n));
  put_name(args, name, nlen);
  return io_call(L, METHOD_FILE_DEPOSIT, args, [](lua_State* L, const Frame& reply) -> int {
    uint8_t st = reply.body[0];
    if (st != STATUS_OK) return push_file_err(L, st);
    if (reply.body.size() < 9) return push_file_err(L, STATUS_INTERNAL);
    lua_pushboolean(L, 1);
    lua_pushnumber(L, double(get_u64(reply.body.data() + 1)));
    return 2;
  });
}

int lua_ces_file_withdraw(lua_State* L) {
  size_t nlen = 0;
  const char* name = luaL_checklstring(L, 1, &nlen);
  lua_Number amt_n = luaL_checknumber(L, 2);
  if (!(amt_n >= 0 && amt_n <= 9.2233720368547e18)) {
    lua_pushnil(L); lua_pushstring(L, "bad args"); return 2;
  }
  std::vector<uint8_t> args;
  put_u64(args, uint64_t(amt_n));
  put_name(args, name, nlen);
  return io_call(L, METHOD_FILE_WITHDRAW, args, [](lua_State* L, const Frame& reply) -> int {
    uint8_t st = reply.body[0];
    if (st != STATUS_OK) return push_file_err(L, st);
    if (reply.body.size() < 9) return push_file_err(L, STATUS_INTERNAL);
    lua_pushboolean(L, 1);
    lua_pushnumber(L, double(get_u64(reply.body.data() + 1)));
    return 2;
  });
}

int lua_ces_file_set_price(lua_State* L) {
  size_t nlen = 0;
  const char* name = luaL_checklstring(L, 1, &nlen);
  lua_Number ppk_n = luaL_checknumber(L, 2);
  if (!fits_u64(ppk_n)) { lua_pushnil(L); lua_pushstring(L, "bad args"); return 2; }
  std::vector<uint8_t> args;
  put_u64(args, uint64_t(ppk_n));
  put_name(args, name, nlen);
  return io_call(L, METHOD_FILE_SET_PRICE, args, [](lua_State* L, const Frame& reply) -> int {
    uint8_t st = reply.body[0];
    if (st != STATUS_OK) return push_file_err(L, st);
    if (reply.body.size() < 9) return push_file_err(L, STATUS_INTERNAL);
    lua_pushboolean(L, 1);
    lua_pushnumber(L, double(get_u64(reply.body.data() + 1)));
    return 2;
  });
}

int lua_ces_file_delete(lua_State* L) {
  size_t nlen = 0;
  const char* name = luaL_checklstring(L, 1, &nlen);
  std::vector<uint8_t> args;
  put_name(args, name, nlen);
  return io_call(L, METHOD_FILE_DELETE, args, [](lua_State* L, const Frame& reply) -> int {
    uint8_t st = reply.body[0];
    if (st != STATUS_OK) return push_file_err(L, st);
    if (reply.body.size() < 9) return push_file_err(L, STATUS_INTERNAL);
    lua_pushboolean(L, 1);
    lua_pushnumber(L, double(get_u64(reply.body.data() + 1)));
    return 2;
  });
}

int lua_ces_file_resize(lua_State* L) {
  size_t nlen = 0;
  const char* name = luaL_checklstring(L, 1, &nlen);
  lua_Number sz_n = luaL_checknumber(L, 2);
  if (sz_n <= 0 || !fits_u64(sz_n)) {
    lua_pushnil(L); lua_pushstring(L, "bad args"); return 2;
  }
  std::vector<uint8_t> args;
  put_u64(args, uint64_t(sz_n));
  put_name(args, name, nlen);
  return io_call(L, METHOD_FILE_RESIZE, args, [](lua_State* L, const Frame& reply) -> int {
    uint8_t st = reply.body[0];
    if (st != STATUS_OK) return push_file_err(L, st);
    if (reply.body.size() < 17) return push_file_err(L, STATUS_INTERNAL);
    lua_pushboolean(L, 1);
    lua_pushnumber(L, double(get_u64(reply.body.data() + 1)));
    lua_pushnumber(L, double(get_u64(reply.body.data() + 9)));
    return 3;
  });
}

bool store_path_arg(lua_State* L, std::string& out) {
  if (lua_type(L, 1) != LUA_TTABLE) return false;
  lua_getfield(L, 1, "path");
  size_t n = 0;
  const char* p = (lua_type(L, -1) == LUA_TSTRING) ? lua_tolstring(L, -1, &n) : nullptr;
  if (!p || n == 0) { lua_pop(L, 1); return false; }
  out.assign(p, n);
  lua_pop(L, 1);
  return true;
}

int lua_ces_store_create(lua_State* L) {
  std::string path;
  if (!store_path_arg(L, path)) {
    lua_pushnil(L); lua_pushstring(L, "bad store handle"); return 2;
  }
  std::vector<uint8_t> args;
  put_name(args, path.data(), path.size());
  return io_call(L, METHOD_KV_CREATE, args, [](lua_State* L, const Frame& reply) -> int {
    uint8_t st = reply.body[0];
    if (st != STATUS_OK) return push_file_err(L, st);
    lua_pushboolean(L, 1);
    return 1;
  });
}

int lua_ces_store_put(lua_State* L) {
  std::string path;
  if (!store_path_arg(L, path)) {
    lua_pushnil(L); lua_pushstring(L, "bad store handle"); return 2;
  }
  size_t klen = 0, vlen = 0;
  const char* key = luaL_checklstring(L, 2, &klen);
  const char* val = luaL_checklstring(L, 3, &vlen);
  lua_Number dep_n = luaL_optnumber(L, 4, 0);
  if (klen == 0 || klen > 256 || vlen == 0 || vlen > (1024 * 1024) ||
      !(dep_n >= 0 && dep_n <= 9.2233720368547e18)) {
    lua_pushnil(L); lua_pushstring(L, "bad args"); return 2;
  }
  std::vector<uint8_t> args;
  put_u64(args, uint64_t(dep_n));
  put_name(args, key, klen);
  put_u32(args, uint32_t(vlen));
  put_bytes(args, val, vlen);
  put_name(args, path.data(), path.size());
  return io_call(L, METHOD_KV_PUT, args, [](lua_State* L, const Frame& reply) -> int {
    uint8_t st = reply.body[0];
    if (st != STATUS_OK) return push_file_err(L, st);
    if (reply.body.size() < 17) return push_file_err(L, STATUS_INTERNAL);
    lua_pushboolean(L, 1);
    lua_pushnumber(L, double(get_u64(reply.body.data() + 1)));
    lua_pushnumber(L, double(get_u64(reply.body.data() + 9)));
    return 3;
  });
}

int lua_ces_store_get(lua_State* L) {
  std::string path;
  if (!store_path_arg(L, path)) {
    lua_pushnil(L); lua_pushstring(L, "bad store handle"); return 2;
  }
  size_t klen = 0;
  const char* key = luaL_checklstring(L, 2, &klen);
  if (klen == 0 || klen > 256) {
    lua_pushnil(L); lua_pushstring(L, "bad args"); return 2;
  }
  std::vector<uint8_t> args;
  put_name(args, key, klen);
  put_name(args, path.data(), path.size());
  return io_call(L, METHOD_KV_GET, args, [](lua_State* L, const Frame& reply) -> int {
    uint8_t st = reply.body[0];
    if (st != STATUS_OK) return push_file_err(L, st);
    if (reply.body.size() < 6) return push_file_err(L, STATUS_INTERNAL);
    if (!reply.body[1]) { lua_pushnil(L); return 1; }
    uint32_t vlen = get_u32(reply.body.data() + 2);
    if (reply.body.size() < 6 + size_t(vlen)) return push_file_err(L, STATUS_INTERNAL);
    lua_pushlstring(L, reinterpret_cast<const char*>(reply.body.data() + 6), vlen);
    return 1;
  });
}

int lua_ces_store_stat(lua_State* L) {
  std::string path;
  if (!store_path_arg(L, path)) {
    lua_pushnil(L); lua_pushstring(L, "bad store handle"); return 2;
  }
  size_t klen = 0;
  const char* key = luaL_checklstring(L, 2, &klen);
  if (klen == 0 || klen > 256) {
    lua_pushnil(L); lua_pushstring(L, "bad args"); return 2;
  }
  std::vector<uint8_t> args;
  put_name(args, key, klen);
  put_name(args, path.data(), path.size());
  return io_call(L, METHOD_KV_STAT, args, [](lua_State* L, const Frame& reply) -> int {
    uint8_t st = reply.body[0];
    if (st != STATUS_OK) return push_file_err(L, st);
    // Tail: [u8 found][u64 size][u64 balance][u64 ttl_s][32B owner]
    if (reply.body.size() < 1 + 1 + 3 * 8 + 32) return push_file_err(L, STATUS_INTERNAL);
    const uint8_t* p = reply.body.data() + 1;
    const bool found = *p++ != 0;
    lua_newtable(L);
    lua_pushboolean(L, found ? 1 : 0); lua_setfield(L, -2, "exists");
    if (!found) return 1;
    lua_pushnumber(L, double(get_u64(p))); lua_setfield(L, -2, "size"); p += 8;
    lua_pushnumber(L, double(get_u64(p))); lua_setfield(L, -2, "balance"); p += 8;
    const uint64_t ttl = get_u64(p); p += 8;
    lua_pushnumber(L, ttl == UINT64_MAX ? HUGE_VAL : double(ttl)); lua_setfield(L, -2, "ttl_s");
    char hex[64];
    for (int i = 0; i < 32; ++i) {
      hex[2 * i]     = "0123456789abcdef"[p[i] >> 4];
      hex[2 * i + 1] = "0123456789abcdef"[p[i] & 15];
    }
    lua_pushlstring(L, hex, sizeof hex); lua_setfield(L, -2, "owner");
    return 1;
  });
}

int lua_ces_store_erase(lua_State* L) {
  std::string path;
  if (!store_path_arg(L, path)) {
    lua_pushnil(L); lua_pushstring(L, "bad store handle"); return 2;
  }
  size_t klen = 0;
  const char* key = luaL_checklstring(L, 2, &klen);
  if (klen == 0 || klen > 256) {
    lua_pushnil(L); lua_pushstring(L, "bad args"); return 2;
  }
  std::vector<uint8_t> args;
  put_name(args, key, klen);
  put_name(args, path.data(), path.size());
  return io_call(L, METHOD_KV_ERASE, args, [](lua_State* L, const Frame& reply) -> int {
    uint8_t st = reply.body[0];
    if (st != STATUS_OK) return push_file_err(L, st);
    lua_pushboolean(L, 1);
    return 1;
  });
}

// STATUS_TOO_BIG is a status of the pipe to the host, and not a CES code.
int push_reply_too_big(lua_State* L) {
  lua_pushnil(L);
  lua_pushstring(L, "the reply is over 2 MB: use range with a smaller max_bytes");
  return 2;
}
int lua_ces_store_keys(lua_State* L) {
  std::string path;
  if (!store_path_arg(L, path)) {
    lua_pushnil(L); lua_pushstring(L, "bad store handle"); return 2;
  }
  std::vector<uint8_t> args;
  put_name(args, path.data(), path.size());
  return io_call(L, METHOD_KV_ITER, args, [](lua_State* L, const Frame& reply) -> int {
    uint8_t st = reply.body[0];
    if (st == STATUS_TOO_BIG) return push_reply_too_big(L);
    if (st != STATUS_OK) return push_file_err(L, st);
    if (reply.body.size() < 5) return push_file_err(L, STATUS_INTERNAL);
    uint32_t cnt = get_u32(reply.body.data() + 1);
    const uint8_t* p = reply.body.data() + 5;
    const uint8_t* end = reply.body.data() + reply.body.size();
    lua_newtable(L);
    for (uint32_t i = 0; i < cnt; ++i) {
      if (p + 2 > end) return push_file_err(L, STATUS_INTERNAL);
      uint16_t kl = get_u16(p); p += 2;
      if (p + kl > end) return push_file_err(L, STATUS_INTERNAL);
      lua_pushlstring(L, reinterpret_cast<const char*>(p), kl); p += kl;
      lua_rawseti(L, -2, int(i) + 1);
    }
    return 1;
  });
}

int lua_ces_store_range(lua_State* L) {
  std::string path;
  if (!store_path_arg(L, path)) {
    lua_pushnil(L); lua_pushstring(L, "bad store handle"); return 2;
  }
  size_t lolen = 0, hilen = 0;
  const char* lo = luaL_optlstring(L, 2, "", &lolen);
  const char* hi = luaL_optlstring(L, 3, "", &hilen);
  lua_Number max_n = luaL_optnumber(L, 4, 0);
  if (lolen > 256 || hilen > 256 || max_n < 0) {
    lua_pushnil(L); lua_pushstring(L, "bad args"); return 2;
  }
  std::vector<uint8_t> args;
  put_u16(args, static_cast<uint16_t>(lolen)); put_bytes(args, lo, lolen);
  put_u16(args, static_cast<uint16_t>(hilen)); put_bytes(args, hi, hilen);
  put_u64(args, uint64_t(max_n));
  put_name(args, path.data(), path.size());
  return io_call(L, METHOD_KV_RANGE, args, [](lua_State* L, const Frame& reply) -> int {
    uint8_t st = reply.body[0];
    if (st == STATUS_TOO_BIG) return push_reply_too_big(L);
    if (st != STATUS_OK) return push_file_err(L, st);
    const uint8_t* p = reply.body.data() + 1;
    const uint8_t* end = reply.body.data() + reply.body.size();
    if (p + 2 > end) return push_file_err(L, STATUS_INTERNAL);
    uint16_t endLen = get_u16(p); p += 2;
    if (p + endLen + 4 > end) return push_file_err(L, STATUS_INTERNAL);
    const uint8_t* effHi = p; p += endLen;
    uint32_t cnt = get_u32(p); p += 4;
    lua_newtable(L);
    for (uint32_t i = 0; i < cnt; ++i) {
      if (p + 2 > end) return push_file_err(L, STATUS_INTERNAL);
      uint16_t kl = get_u16(p); p += 2;
      if (p + kl + 4 > end) return push_file_err(L, STATUS_INTERNAL);
      const uint8_t* k = p; p += kl;
      uint32_t vl = get_u32(p); p += 4;
      if (p + vl > end) return push_file_err(L, STATUS_INTERNAL);
      const uint8_t* v = p; p += vl;
      lua_newtable(L);
      lua_pushlstring(L, reinterpret_cast<const char*>(k), kl); lua_setfield(L, -2, "key");
      lua_pushlstring(L, reinterpret_cast<const char*>(v), vl); lua_setfield(L, -2, "value");
      lua_rawseti(L, -2, int(i) + 1);
    }
    lua_pushlstring(L, reinterpret_cast<const char*>(effHi), endLen);
    return 2;
  });
}

int lua_ces_store_deposit(lua_State* L) {
  std::string path;
  if (!store_path_arg(L, path)) {
    lua_pushnil(L); lua_pushstring(L, "bad store handle"); return 2;
  }
  size_t klen = 0;
  const char* key = luaL_checklstring(L, 2, &klen);
  lua_Number amt_n = luaL_checknumber(L, 3);
  if (klen == 0 || klen > 256 || !(amt_n >= 1 && amt_n <= 9.2233720368547e18)) {
    lua_pushnil(L); lua_pushstring(L, "bad args"); return 2;
  }
  std::vector<uint8_t> args;
  put_u64(args, uint64_t(amt_n));
  put_name(args, key, klen);
  put_name(args, path.data(), path.size());
  return io_call(L, METHOD_KV_DEPOSIT, args, [](lua_State* L, const Frame& reply) -> int {
    uint8_t st = reply.body[0];
    if (st != STATUS_OK) return push_file_err(L, st);
    if (reply.body.size() < 9) return push_file_err(L, STATUS_INTERNAL);
    lua_pushnumber(L, double(get_u64(reply.body.data() + 1)));
    return 1;
  });
}

void push_store_handle(lua_State* L, const char* path, size_t plen) {
  lua_newtable(L);
  lua_pushlstring(L, path, plen);                       lua_setfield(L, -2, "path");
  lua_pushcfunction(L, guarded<lua_ces_store_create>);  lua_setfield(L, -2, "create");
  lua_pushcfunction(L, guarded<lua_ces_store_put>);     lua_setfield(L, -2, "put");
  lua_pushcfunction(L, guarded<lua_ces_store_get>);     lua_setfield(L, -2, "get");
  lua_pushcfunction(L, guarded<lua_ces_store_erase>);   lua_setfield(L, -2, "erase");
  lua_pushcfunction(L, guarded<lua_ces_store_keys>);    lua_setfield(L, -2, "keys");
  lua_pushcfunction(L, guarded<lua_ces_store_range>);   lua_setfield(L, -2, "range");
  lua_pushcfunction(L, guarded<lua_ces_store_deposit>); lua_setfield(L, -2, "deposit");
  lua_pushcfunction(L, guarded<lua_ces_store_stat>);    lua_setfield(L, -2, "stat");
}

int lua_ces_store(lua_State* L) {
  size_t plen = 0;
  const char* path = luaL_checklstring(L, 1, &plen);
  if (plen == 0 || plen > 1024) {
    lua_pushnil(L); lua_pushstring(L, "bad path"); return 2;
  }
  push_store_handle(L, path, plen);
  return 1;
}

// ---------------------------------------------------------------------------
// ces.think + ces.load
// ---------------------------------------------------------------------------

int think_finish(Isolate* iso, lua_State* L, uint16_t corr, const Frame& reply) {
  ThinkCall call;
  auto it = iso->think_calls.find(corr);
  if (it != iso->think_calls.end()) {
    call = std::move(it->second);
    iso->think_calls.erase(it);
  }
  if (call.cb != LUA_NOREF) luaL_unref(L, LUA_REGISTRYINDEX, call.cb);
  uint8_t st = reply.body.empty() ? uint8_t(ces::CES_ERROR_INTERNAL) : reply.body[0];
  if (st == ces::CES_OK && reply.body.size() < 9) st = ces::CES_ERROR_INTERNAL;
  if (st != ces::CES_OK) {
    lua_pushnil(L);
    lua_pushinteger(L, lua_code(st));
    lua_pushlstring(L, call.text.data(), call.text.size());
    return 3;
  }
  lua_pushlstring(L, call.text.data(), call.text.size());
  lua_pushnumber(L, static_cast<lua_Number>(get_u64(reply.body.data() + 1)));
  lua_pushinteger(L, reply.body.size() > 9 ? reply.body[9] : 0);
  return 3;
}

int lua_ces_think(lua_State* L) {
  Isolate* iso = cur_iso();
  size_t plen = 0;
  const char* p = luaL_checklstring(L, 1, &plen);
  if (plen == 0 || plen > kThinkPromptMax) {
    lua_pushnil(L);
    lua_pushstring(L, plen == 0 ? "prompt must not be empty" : "prompt too large");
    return 2;
  }
  size_t flen = 0;
  const char* fpath = luaL_optlstring(L, 3, "", &flen);
  if (flen > 1024) {
    lua_pushnil(L); lua_pushstring(L, "file path too long"); return 2;
  }
  if (!io_yieldable(L)) {
    lua_pushnil(L); lua_pushstring(L, "cannot wait in a callback of a library function"); return 2;
  }
  int cb = LUA_NOREF;
  if (!lua_isnoneornil(L, 2)) {
    luaL_checktype(L, 2, LUA_TFUNCTION);
    lua_pushvalue(L, 2);
    cb = luaL_ref(L, LUA_REGISTRYINDEX);
  }
  std::vector<uint8_t> args;
  put_u32(args, static_cast<uint32_t>(plen));
  put_bytes(args, p, plen);
  if (flen > 0) put_name(args, fpath, flen);
  uint16_t corr = send_api_call(iso, METHOD_THINK, args);
  if (corr == 0) {
    if (cb != LUA_NOREF) luaL_unref(L, LUA_REGISTRYINDEX, cb);
    return push_ipc_fail(L);
  }
  iso->think_calls[corr] = ThinkCall{{}, cb};
  iso->io_waiters[corr] = IoWaiter{L, [iso, corr](lua_State* co, const Frame& r) {
    return think_finish(iso, co, corr, r);
  }};
  iso->parked.insert(L);
  return lua_yield(L, 0);
}

int lua_ces_load_fetch(lua_State* L) {
  size_t n = 0;
  const char* p = luaL_checklstring(L, 1, &n);
  std::string path(p, n);
  if (!ces::isLoadablePath(path)) {
    lua_pushnil(L);
    std::string why = "not a path of a loadable: " + path;
    lua_pushlstring(L, why.data(), why.size());
    return 2;
  }
  std::vector<uint8_t> args;
  put_u16(args, static_cast<uint16_t>(n));
  put_bytes(args, path.data(), path.size());
  return io_call(L, METHOD_LOAD, args, [path](lua_State* L, const Frame& reply) -> int {
    auto fail = [L](const std::string& why) {
      lua_pushnil(L);
      lua_pushlstring(L, why.data(), why.size());
      return 2;
    };
    if (reply.body.empty()) return fail("no reply from the server for " + path);
    if (reply.body[0] == STATUS_NOT_FOUND) return fail("no loadable " + path);
    if (reply.body[0] == STATUS_TOO_BIG)
      return fail(path + " is bigger than " + std::to_string(ces::kLoadableMaxBytes) + " bytes");
    if (reply.body[0] != STATUS_OK) return fail("the server cannot read " + path);
    const char* src = reinterpret_cast<const char*>(reply.body.data() + 1);
    const size_t len = reply.body.size() - 1;
    if (len > 0 && static_cast<unsigned char>(src[0]) == 0x1b)
      return fail(path + " is bytecode, not Lua text");
    std::string chunk = "=" + path;
    if (luaL_loadbufferx(L, src, len, chunk.c_str(), "t") != 0) {
      lua_pushnil(L);
      lua_insert(L, -2);
      return 2;
    }
    return 1;
  });
}

// For ces.load: the task that calls, as a value that Lua can compare, and true when
// it can wait.
int lua_ces_load_task(lua_State* L) {
  lua_pushlightuserdata(L, L);
  lua_pushboolean(L, io_yieldable(L));
  return 2;
}

static const char kLoadLua[] =
    "local fetch, done, loading, task, chan = ...\n"
    "local error, pcall, type, tostring = error, pcall, type, tostring\n"
    "local by = {}\n"   // path -> the task that loads it, and a channel that closes at the end
    "return function(path)\n"
    "  if type(path) ~= 'string' then error('ces.load: the path is not a string', 2) end\n"
    "  local v, me, waits = done[path], task()\n"
    // Another task loads the file now, so wait for its value. The limit is there because
    // two files that load each other in two tasks never end.
    "  while v == loading and waits and by[path].task ~= me do\n"
    "    local l = by[path]\n"
    "    l.ended = l.ended or chan()\n"
    "    local _, why = l.ended:recv(10000)\n"
    "    if why == 'timeout' then break end\n"
    "    v = done[path]\n"
    "  end\n"
    "  if v == loading then error('ces.load: ' .. path .. ' is loading', 2) end\n"
    "  if v ~= nil then return v end\n"
    "  local l = {task = me}\n"
    "  done[path], by[path] = loading, l\n"
    "  local function finish(value)\n"
    "    done[path], by[path] = value, nil\n"
    "    if l.ended then l.ended:close() end\n"
    "  end\n"
    "  local got, fn, err = pcall(fetch, path)\n"
    "  if not (got and fn) then\n"
    "    finish(nil)\n"
    "    error('ces.load: ' .. tostring(got and err or fn), 2)\n"
    "  end\n"
    "  local ok, r = pcall(fn)\n"
    "  if not ok then finish(nil); error(r, 0) end\n"
    "  if r == nil then r = true end\n"
    "  finish(r)\n"
    "  return r\n"
    "end\n";

// ---------------------------------------------------------------------------
// Relay connections (/ces/lua/1)
// ---------------------------------------------------------------------------

void push_conn_table(lua_State* L, uint64_t conn_id) {
  lua_getfield(L, LUA_REGISTRYINDEX, kRegConnsTable);
  if (!lua_istable(L, -1)) {
    lua_pop(L, 1);
    lua_pushnil(L);
    return;
  }
  lua_pushnumber(L, static_cast<lua_Number>(conn_id));
  lua_rawget(L, -2);
  lua_remove(L, -2);
}

// With no listener nothing else marks the connection closed, and a write must fail
// from now on.
void remove_conn(lua_State* L, uint64_t id) {
  push_conn_table(L, id);
  if (lua_istable(L, -1)) {
    lua_pushboolean(L, 1);
    lua_setfield(L, -2, "closed");
  }
  lua_pop(L, 1);
  lua_getfield(L, LUA_REGISTRYINDEX, kRegConnsTable);
  if (lua_istable(L, -1)) {
    lua_pushnumber(L, static_cast<lua_Number>(id));
    lua_pushnil(L);
    lua_rawset(L, -3);
  }
  lua_pop(L, 1);
}

// End a connection from this side. The data that waits is dropped. The server sends no
// CONN_CLOSED for a close from here, so this one runs on_close, after the callback of
// the connection that runs now.
void end_conn(Isolate* iso, uint64_t id) {
  ConnExec& ce = iso->conn_exec[id];
  std::erase_if(ce.pending, [iso](const Frame& f) {
    if (f.tag == TAG_CONN_CLOSED) return false;
    iso->conn_pending_bytes -= std::min(iso->conn_pending_bytes, f.body.size());
    return true;
  });
  if (ce.ended) return;
  ce.ended = true;
  Frame closed;
  closed.tag = TAG_CONN_CLOSED;
  put_u64(closed.body, id);
  iso->worker->enqueue_frame(iso->inst_id, TAG_CONN_CLOSE, 0, closed.body.data(), closed.body.size());
  closed.body.push_back(CONN_CLOSE_PROGRAM);
  iso->conn_pending_bytes += closed.body.size();
  ce.pending.push_back(std::move(closed));
  iso->conn_advance.push_back(id);
}

int lua_ces_conn_write(lua_State* L) {
  Isolate* iso = cur_iso();
  if (!lua_istable(L, 1)) {
    lua_pushnil(L); lua_pushstring(L, "expected conn table"); return 2;
  }
  lua_getfield(L, 1, "closed");
  bool closed = lua_toboolean(L, -1) != 0;
  lua_pop(L, 1);
  if (closed) { lua_pushnil(L); lua_pushstring(L, "closed"); return 2; }
  lua_getfield(L, 1, "__sid");
  if (!lua_isnumber(L, -1)) {
    lua_pop(L, 1);
    lua_pushnil(L); lua_pushstring(L, "missing routing id"); return 2;
  }
  uint64_t id = static_cast<uint64_t>(lua_tonumber(L, -1));
  lua_pop(L, 1);
  // The other side is gone, and its CONN_CLOSED waits behind a callback of this
  // connection. A callback that writes in a loop must learn it here.
  if (auto ce = iso->conn_exec.find(id); ce != iso->conn_exec.end() && ce->second.ended) {
    lua_pushnil(L); lua_pushstring(L, "closed"); return 2;
  }
  size_t n = 0;
  const char* s = luaL_checklstring(L, 2, &n);
  if (n > 1024 * 1024) {
    lua_pushnil(L); lua_pushstring(L, "payload too large (max 1 MB per write)"); return 2;
  }
  std::vector<uint8_t> body;
  body.reserve(8 + 4 + n);
  put_u64(body, id);
  put_u32(body, static_cast<uint32_t>(n));
  put_bytes(body, s, n);
  if (!iso->worker->enqueue_frame(iso->inst_id, TAG_CONN_DATA_OUT, 0, body.data(), body.size())) {
    lua_pushnil(L); lua_pushstring(L, "tx_backpressure"); return 2;
  }
  lua_pushboolean(L, 1);
  return 1;
}

int lua_ces_conn_close(lua_State* L) {
  Isolate* iso = cur_iso();
  if (!lua_istable(L, 1)) {
    lua_pushnil(L); lua_pushstring(L, "expected conn table"); return 2;
  }
  lua_getfield(L, 1, "closed");
  bool already = lua_toboolean(L, -1) != 0;
  lua_pop(L, 1);
  if (already) { lua_pushboolean(L, 1); return 1; }
  lua_getfield(L, 1, "__sid");
  uint64_t id = static_cast<uint64_t>(lua_tonumber(L, -1));
  lua_pop(L, 1);
  // This frame passes the TX cap, so it never goes out for a table that the
  // program made itself.
  push_conn_table(L, id);
  const bool open = lua_istable(L, -1);
  lua_pop(L, 1);
  if (open) end_conn(iso, id);
  lua_pushboolean(L, 1);
  lua_setfield(L, 1, "closed");
  lua_pushboolean(L, 1);
  return 1;
}

int lua_ces_conn_set_listener(lua_State* L) {
  Isolate* iso = cur_iso();
  if (lua_isnil(L, 1)) {
    lua_pushnil(L);
    lua_setfield(L, LUA_REGISTRYINDEX, kRegListenerTable);
    iso->worker->enqueue_frame(iso->inst_id, TAG_LISTEN_OFF, 0, nullptr, 0);
    lua_pushboolean(L, 1);
    return 1;
  }
  if (!lua_istable(L, 1)) {
    return luaL_error(L, "ces.conn.set_listener: expected table or nil");
  }
  lua_pushvalue(L, 1);
  lua_setfield(L, LUA_REGISTRYINDEX, kRegListenerTable);
  lua_getfield(L, LUA_REGISTRYINDEX, kRegConnsTable);
  if (!lua_istable(L, -1)) {
    lua_pop(L, 1);
    lua_newtable(L);
    lua_setfield(L, LUA_REGISTRYINDEX, kRegConnsTable);
  } else {
    lua_pop(L, 1);
  }
  size_t helloLen = 0;
  const char* hello = nullptr;
  lua_getfield(L, 1, "hello");
  if (lua_type(L, -1) == LUA_TSTRING) hello = lua_tolstring(L, -1, &helloLen);
  if (helloLen > 65535) helloLen = 65535;
  iso->worker->enqueue_frame(iso->inst_id, TAG_LISTEN_ON, 0,
                             reinterpret_cast<const uint8_t*>(hello), helloLen);
  lua_pop(L, 1);
  lua_pushboolean(L, 1);
  return 1;
}

void make_and_register_conn(Isolate* iso, lua_State* L, uint64_t conn_id,
                            const uint8_t* pubkey) {
  lua_newtable(L);
  lua_pushnumber(L, static_cast<lua_Number>(iso->conn_uid_next++));
  lua_setfield(L, -2, "id");
  lua_pushinteger(L, 0);  // CONN_SOURCE_RELAY
  lua_setfield(L, -2, "source");
  lua_pushnumber(L, static_cast<lua_Number>(conn_id));
  lua_setfield(L, -2, "__sid");
  lua_pushlstring(L, reinterpret_cast<const char*>(pubkey), 32);
  lua_setfield(L, -2, "pubkey");
  lua_pushboolean(L, 0);
  lua_setfield(L, -2, "closed");
  lua_pushcfunction(L, guarded<lua_ces_conn_write>);
  lua_setfield(L, -2, "write");
  lua_pushcfunction(L, guarded<lua_ces_conn_close>);
  lua_setfield(L, -2, "close");
  lua_getfield(L, LUA_REGISTRYINDEX, kRegConnsTable);
  if (lua_istable(L, -1)) {
    lua_pushnumber(L, static_cast<lua_Number>(conn_id));
    lua_pushvalue(L, -3);
    lua_rawset(L, -3);
  }
  lua_pop(L, 1);
}

int setup_handler_co(Isolate* iso, lua_State* mainL, lua_State* co, const Frame& f) {
  if (f.body.size() < 8) return -1;
  uint64_t id = get_u64(f.body.data());
  constexpr size_t dataHdr = 8 + 4;
  if (f.tag == TAG_CONN_OPENED && f.body.size() < 8 + WIRE_KEY_LEN) return -1;
  if (f.tag == TAG_CONN_DATA_IN) {
    if (f.body.size() < dataHdr) return -1;
    uint32_t dlen = get_u32(f.body.data() + 8);
    if (f.body.size() < dataHdr + dlen) return -1;
  }
  if (f.tag == TAG_CONN_CLOSED && f.body.size() < 9) return -1;

  lua_getfield(mainL, LUA_REGISTRYINDEX, kRegListenerTable);
  if (!lua_istable(mainL, -1)) { lua_pop(mainL, 1); return -1; }
  const char* cbname = (f.tag == TAG_CONN_OPENED) ? "on_open"
                     : (f.tag == TAG_CONN_DATA_IN) ? "on_data"
                                                   : "on_close";

  if (f.tag == TAG_CONN_OPENED) {
    make_and_register_conn(iso, mainL, id, f.body.data() + 8);
    lua_getfield(mainL, -2, cbname);
    if (!lua_isfunction(mainL, -1)) { lua_pop(mainL, 3); return -1; }
    lua_xmove(mainL, co, 1);
    lua_xmove(mainL, co, 1);
    lua_pop(mainL, 1);
    return 1;
  }
  lua_getfield(mainL, -1, cbname);
  bool hasCb = lua_isfunction(mainL, -1);
  push_conn_table(mainL, id);
  if (lua_isnil(mainL, -1)) { lua_pop(mainL, 3); return -1; }
  if (f.tag == TAG_CONN_CLOSED) {
    lua_pushboolean(mainL, 1);
    lua_setfield(mainL, -2, "closed");
  }
  if (!hasCb) { lua_pop(mainL, 3); return -1; }
  lua_pushvalue(mainL, -2);
  lua_xmove(mainL, co, 1);
  lua_xmove(mainL, co, 1);
  lua_pop(mainL, 2);
  if (f.tag == TAG_CONN_DATA_IN) {
    uint32_t dlen = get_u32(f.body.data() + 8);
    lua_pushlstring(co, reinterpret_cast<const char*>(f.body.data() + dataHdr), dlen);
    return 2;
  }
  return 1;
}

// ---------------------------------------------------------------------------
// Timers, spawn, sleep, chan, on_error, ces.run()
// ---------------------------------------------------------------------------

// A time in ms from Lua, in us. A time too long for the clock (math.huge) is
// 300 years, not 0. A negative one, or NaN, is 0.
uint64_t lua_ms_to_us(lua_Number ms) {
  constexpr lua_Number kLongestMs = 1e13;
  if (!(ms > 0)) return 0;
  return static_cast<uint64_t>(std::min(ms, kLongestMs) * 1000.0);
}

int lua_ces_every(lua_State* L) {
  Isolate* iso = cur_iso();
  size_t activeEvery = 0;
  for (const auto& t : iso->timers)
    if (t.active && t.resume_co == nullptr) ++activeEvery;
  if (activeEvery >= kMaxEveryTimersPerIsolate)
    return luaL_error(L, "ces.every: timer limit exceeded");
  lua_Number ms = luaL_checknumber(L, 1);
  luaL_checktype(L, 2, LUA_TFUNCTION);
  if (!(ms >= 1)) ms = 1;
  lua_pushvalue(L, 2);
  int ref = luaL_ref(L, LUA_REGISTRYINDEX);
  uint64_t iv = lua_ms_to_us(ms);
  iso->timers.push_back({ces::getMonotonicMicros() + iv, iv, ref, nullptr, true, nullptr});
  iso->timers.back().id = iso->timer_next_id;
  lua_pushnumber(L, static_cast<lua_Number>(iso->timer_next_id++));
  return 1;
}

int lua_ces_cancel(lua_State* L) {
  Isolate* iso = cur_iso();
  const lua_Number id = luaL_checknumber(L, 1);
  for (auto& t : iso->timers) {
    if (t.active && t.resume_co == nullptr && static_cast<lua_Number>(t.id) == id) {
      t.active = false;
      luaL_unref(L, LUA_REGISTRYINDEX, t.ref);
      break;
    }
  }
  return 0;
}

int lua_ces_spawn(lua_State* L) {
  Isolate* iso = cur_iso();
  if (iso->coro_refs.size() >= kMaxCorosPerIsolate)
    return luaL_error(L, "ces.spawn: coroutine limit exceeded");
  luaL_checktype(L, 1, LUA_TFUNCTION);
  lua_State* co = lua_newthread(L);
  int ref = luaL_ref(L, LUA_REGISTRYINDEX);
  iso->coro_refs[co] = ref;
  lua_pushvalue(L, 1);
  lua_xmove(L, co, 1);
  iso->ready.push_back({co, 0});
  return 0;
}

int lua_ces_sleep(lua_State* L) {
  Isolate* iso = cur_iso();
  if (!io_yieldable(L))
    return luaL_error(L, "ces.sleep: only inside scheduler coroutine");
  size_t activeSleeps = 0;
  for (const auto& t : iso->timers)
    if (t.active && t.resume_co != nullptr) ++activeSleeps;
  if (activeSleeps >= kMaxSleepTimersPerIsolate)
    return luaL_error(L, "ces.sleep: concurrent sleep limit exceeded");
  const uint64_t iv = lua_ms_to_us(luaL_checknumber(L, 1));
  iso->timers.push_back({ces::getMonotonicMicros() + iv, 0, LUA_NOREF, L, true, nullptr});
  return lua_yield(L, 0);
}

int lua_ces_on_error(lua_State* L) {
  if (!lua_isnoneornil(L, 1)) luaL_checktype(L, 1, LUA_TFUNCTION);
  lua_settop(L, 1);
  lua_setfield(L, LUA_REGISTRYINDEX, kRegOnError);
  return 0;
}

Channel* check_chan(lua_State* L, int idx) {
  void* ud = luaL_checkudata(L, idx, kChanMT);
  Channel* ch = ud ? *static_cast<Channel**>(ud) : nullptr;
  if (!ch) luaL_error(L, "invalid channel");
  return ch;
}

int lua_chan_new(lua_State* L) {
  Isolate* iso = cur_iso();
  if (iso && iso->channel_count >= kMaxChannelsPerIsolate) {
    // The count has the channels that the collector did not free yet.
    lua_gc(L, LUA_GCCOLLECT, 0);
    if (iso->channel_count >= kMaxChannelsPerIsolate)
      return luaL_error(L, "ces.chan: channel limit exceeded");
  }
  auto** ud = static_cast<Channel**>(lua_newuserdata(L, sizeof(Channel*)));
  *ud = new Channel();
  if (iso) ++iso->channel_count;
  luaL_getmetatable(L, kChanMT);
  lua_setmetatable(L, -2);
  return 1;
}

int lua_chan_send(lua_State* L) {
  Isolate* iso = cur_iso();
  Channel* ch = check_chan(L, 1);
  if (ch->closed) { lua_pushboolean(L, 0); return 1; }
  while (!ch->recvers.empty()) {
    lua_State* co = ch->recvers.front();
    ch->recvers.pop_front();
    if (iso->parked.erase(co)) {
      iso->chan_waiters.erase(co);
      lua_checkstack(co, 1);
      lua_pushvalue(L, 2);
      lua_xmove(L, co, 1);
      iso->ready.push_back({co, 1});
      lua_pushboolean(L, 1);
      return 1;
    }
  }
  // Each value has a slot in the registry, so the memory limit of the isolate
  // bounds the queue. A nil has none.
  if (lua_isnoneornil(L, 2) && ch->queue.size() >= 1024) {
    lua_pushboolean(L, 0);
    return 1;
  }
  lua_pushvalue(L, 2);
  ch->queue.push_back(luaL_ref(L, LUA_REGISTRYINDEX));
  lua_pushboolean(L, 1);
  return 1;
}

int lua_chan_recv(lua_State* L) {
  Isolate* iso = cur_iso();
  Channel* ch = check_chan(L, 1);
  const uint64_t waitUs = lua_ms_to_us(std::trunc(luaL_optnumber(L, 2, 10000)));
  if (!ch->queue.empty()) {
    int ref = ch->queue.front();
    ch->queue.pop_front();
    lua_rawgeti(L, LUA_REGISTRYINDEX, ref);
    luaL_unref(L, LUA_REGISTRYINDEX, ref);
    return 1;
  }
  if (ch->closed) { lua_pushnil(L); lua_pushstring(L, "closed"); return 2; }
  if (!io_yieldable(L) || waitUs == 0) {
    lua_pushnil(L); lua_pushstring(L, "timeout"); return 2;
  }
  iso->parked.insert(L);
  ch->recvers.push_back(L);
  iso->chan_waiters[L] = ChanWaiter{
      ch, ces::getMonotonicMicros() + waitUs};
  // Yield the channel, so that it stays on the stack of the task, and the
  // collector does not free it under its waiter.
  lua_settop(L, 1);
  return lua_yield(L, 1);
}

int lua_chan_close(lua_State* L) {
  Isolate* iso = cur_iso();
  Channel* ch = check_chan(L, 1);
  ch->closed = true;
  while (!ch->recvers.empty()) {
    lua_State* co = ch->recvers.front();
    ch->recvers.pop_front();
    if (iso->parked.erase(co)) {
      iso->chan_waiters.erase(co);
      lua_checkstack(co, 2);
      lua_pushnil(co);
      lua_pushstring(co, "closed");
      iso->ready.push_back({co, 2});
    }
  }
  return 0;
}

int lua_chan_gc(lua_State* L) {
  void* ud = lua_touserdata(L, 1);
  if (!ud) return 0;
  Channel* ch = *static_cast<Channel**>(ud);
  if (!ch) return 0;
  if (Isolate* iso = cur_iso()) {
    for (auto it = iso->chan_waiters.begin(); it != iso->chan_waiters.end();) {
      if (it->second.ch == ch) {
        iso->parked.erase(it->first);
        it = iso->chan_waiters.erase(it);
      } else {
        ++it;
      }
    }
    if (iso->channel_count > 0) --iso->channel_count;
  }
  for (int ref : ch->queue) luaL_unref(L, LUA_REGISTRYINDEX, ref);
  delete ch;
  *static_cast<Channel**>(ud) = nullptr;
  return 0;
}

int lua_micro_udp_disabled(lua_State* L) {
  lua_pushnil(L);
  lua_pushstring(L, "networking disabled on micro tier (use tier=dedicated)");
  return 2;
}

void send_manifest_from_global(Isolate* iso) {
  if (!iso || iso->manifest_sent) return;
  iso->manifest_sent = true;
  lua_State* L = iso->L;
  auto str_field = [&](int tbl, const char* key) -> std::string {
    rawget_field(L, tbl, key);
    std::string s;
    if (lua_type(L, -1) == LUA_TSTRING) {
      size_t n = 0;
      const char* p = lua_tolstring(L, -1, &n);
      if (p) s.assign(p, std::min<size_t>(n, 512));
    }
    lua_pop(L, 1);
    return s;
  };
  rawget_global(L, "CES_MANIFEST");
  if (lua_istable(L, -1)) {
    int t = lua_gettop(L);
    std::string name = str_field(t, "name");
    std::string version = str_field(t, "version");
    std::string desc = str_field(t, "description");
    std::vector<uint8_t> body;
    put_name(body, name.data(), name.size());
    put_name(body, version.data(), version.size());
    put_name(body, desc.data(), desc.size());
    iso->worker->enqueue_frame(iso->inst_id, TAG_EXT_MANIFEST, 0,
                               body.data(), body.size());
  }
  lua_pop(L, 1);
}

// ces.run() (= ces.conn.run): marks this isolate live in the worker's shared
// event loop and yields main_co forever (while callbacks/timers/l2call/conns
// run on demand).
int lua_ces_run(lua_State* L) {
  Isolate* iso = cur_iso();
  send_manifest_from_global(iso);
  iso->in_run_loop = true;
  emit_spawn_ack_if_needed(iso, SPAWN_STATUS_OK);
  if (io_yieldable(L)) {
    iso->parked.insert(L);
    return lua_yield(L, 0);
  }
  return 0;
}

// ---------------------------------------------------------------------------
// Install ces.* API table on an isolate's lua_State
// ---------------------------------------------------------------------------

void install_ces_err_table(lua_State* L) {
  lua_newtable(L);
  for (int code = 0; code <= ces::CES_ERROR_LAST; ++code) {
    std::string name = ces::errorString(static_cast<uint8_t>(code));
    for (const std::string prefix : {"CES_", "ERROR_"})
      if (name.rfind(prefix, 0) == 0) name.erase(0, prefix.size());
    lua_pushinteger(L, code);
    lua_setfield(L, -2, name.c_str());
  }
  lua_setfield(L, -2, "err");
}

void install_ces_api(Isolate* iso) {
  lua_State* L = iso->L;
  lua_newtable(L);
  if (luaL_loadbufferx(L, kLoadLua, sizeof(kLoadLua) - 1, "=ces.load", "t") == 0) {
    lua_pushcfunction(L, guarded<lua_ces_load_fetch>);
    lua_newtable(L);                             // done: path -> what it returned
    lua_newtable(L);                             // the mark of a load in progress
    lua_pushcfunction(L, lua_ces_load_task);
    lua_pushcfunction(L, guarded<lua_chan_new>);
    lua_call(L, 5, 1);
    lua_setfield(L, -2, "load");
  } else {
    lua_pop(L, 1);
  }
  lua_pushcfunction(L, guarded<lua_ces_now>);           lua_setfield(L, -2, "now");
  lua_pushcfunction(L, guarded<lua_ces_sha256>);        lua_setfield(L, -2, "sha256");
  lua_pushcfunction(L, guarded<lua_ces_log>);           lua_setfield(L, -2, "log");
  lua_pushcfunction(L, guarded<lua_ces_sign>);          lua_setfield(L, -2, "sign");
  lua_pushcfunction(L, guarded<lua_ces_verify>);        lua_setfield(L, -2, "verify");
  lua_pushcfunction(L, guarded<lua_ces_server_verify>); lua_setfield(L, -2, "serverVerify");
  lua_pushcfunction(L, guarded<lua_ces_every>);         lua_setfield(L, -2, "every");
  lua_pushcfunction(L, guarded<lua_ces_cancel>);        lua_setfield(L, -2, "cancel");
  lua_pushcfunction(L, guarded<lua_ces_spawn>);         lua_setfield(L, -2, "spawn");
  lua_pushcfunction(L, guarded<lua_ces_on_error>);      lua_setfield(L, -2, "on_error");
  lua_pushcfunction(L, guarded<lua_ces_sleep>);         lua_setfield(L, -2, "sleep");
  lua_pushcfunction(L, guarded<lua_ces_exit>);          lua_setfield(L, -2, "exit");
  lua_pushcfunction(L, guarded<lua_chan_new>);          lua_setfield(L, -2, "chan");

  // Separate methods table + locked __metatable = false so scripts can NEVER
  // read, invoke, or overwrite __gc on ces.chan userdata!
  luaL_newmetatable(L, kChanMT);
  lua_newtable(L);
  lua_pushcfunction(L, guarded<lua_chan_send>);  lua_setfield(L, -2, "send");
  lua_pushcfunction(L, guarded<lua_chan_recv>);  lua_setfield(L, -2, "recv");
  lua_pushcfunction(L, guarded<lua_chan_close>); lua_setfield(L, -2, "close");
  lua_setfield(L, -2, "__index");
  lua_pushcfunction(L, lua_chan_gc);             lua_setfield(L, -2, "__gc");
  lua_pushboolean(L, 0);                         lua_setfield(L, -2, "__metatable");
  lua_pop(L, 1);

  lua_pushcfunction(L, guarded<lua_ces_client_recv>);   lua_setfield(L, -2, "client_recv");
  lua_pushcfunction(L, guarded<lua_ces_client_send>);   lua_setfield(L, -2, "client_send");
  lua_pushcfunction(L, guarded<lua_ces_prog_prefix>);   lua_setfield(L, -2, "prog_prefix");
  lua_pushcfunction(L, guarded<lua_ces_owner_pubkey>);  lua_setfield(L, -2, "owner_pubkey");
  lua_pushcfunction(L, guarded<lua_ces_program_pubkey>);lua_setfield(L, -2, "program_pubkey");
  lua_pushcfunction(L, guarded<lua_ces_rpc_port>);      lua_setfield(L, -2, "rpc_port");
  lua_pushcfunction(L, guarded<lua_ces_start_time>);    lua_setfield(L, -2, "start_time");
  lua_pushcfunction(L, guarded<lua_ces_self>);          lua_setfield(L, -2, "self");
  if (iso->is_service && !iso->self_path.empty()) {
    push_store_handle(L, iso->self_path.data(), iso->self_path.size());
    lua_setfield(L, -2, "kv");
  }
  lua_pushcfunction(L, guarded<lua_ces_transfer>);      lua_setfield(L, -2, "transfer");
  lua_pushcfunction(L, guarded<lua_ces_cross_transfer>);lua_setfield(L, -2, "cross_transfer");
  lua_pushcfunction(L, guarded<lua_ces_random_bytes>);  lua_setfield(L, -2, "random_bytes");
  lua_pushcfunction(L, guarded<lua_ces_account_read>);  lua_setfield(L, -2, "account_read");
  lua_pushcfunction(L, guarded<lua_ces_keyname>);       lua_setfield(L, -2, "keyname");
  lua_pushcfunction(L, guarded<lua_ces_key_of>);        lua_setfield(L, -2, "key_of");
  lua_pushcfunction(L, guarded<lua_ces_peers>);         lua_setfield(L, -2, "peers");
  lua_pushcfunction(L, guarded<lua_ces_server_info>);   lua_setfield(L, -2, "server_info");
  lua_pushcfunction(L, guarded<lua_ces_authentic_asset_create>);
  lua_setfield(L, -2, "authentic_asset_create");
  lua_pushcfunction(L, guarded<lua_ces_bucket_new>);    lua_setfield(L, -2, "bucket_new");
  lua_pushcfunction(L, guarded<lua_ces_file_create>);   lua_setfield(L, -2, "file_create");
  lua_pushcfunction(L, guarded<lua_ces_file_write>);    lua_setfield(L, -2, "file_write");
  lua_pushcfunction(L, guarded<lua_ces_file_read>);     lua_setfield(L, -2, "file_read");
  lua_pushcfunction(L, guarded<lua_ces_file_stat>);     lua_setfield(L, -2, "file_stat");
  lua_pushcfunction(L, guarded<lua_ces_file_deposit>);  lua_setfield(L, -2, "file_deposit");
  lua_pushcfunction(L, guarded<lua_ces_file_withdraw>); lua_setfield(L, -2, "file_withdraw");
  lua_pushcfunction(L, guarded<lua_ces_file_set_price>);lua_setfield(L, -2, "file_set_price");
  lua_pushcfunction(L, guarded<lua_ces_file_delete>);   lua_setfield(L, -2, "file_delete");
  lua_pushcfunction(L, guarded<lua_ces_file_append>);   lua_setfield(L, -2, "file_append");
  lua_pushcfunction(L, guarded<lua_ces_file_resize>);   lua_setfield(L, -2, "file_resize");
  lua_pushcfunction(L, guarded<lua_ces_store>);         lua_setfield(L, -2, "store");
  lua_pushcfunction(L, guarded<lua_ces_think>);         lua_setfield(L, -2, "think");
  lua_pushcfunction(L, guarded<lua_ces_run>);           lua_setfield(L, -2, "run");

  // Direct UDP / dedicated-only APIs return a clean error on micro tier.
  lua_pushcfunction(L, lua_micro_udp_disabled); lua_setfield(L, -2, "ping");
  lua_pushcfunction(L, lua_micro_udp_disabled); lua_setfield(L, -2, "peer_info");
  lua_pushcfunction(L, lua_micro_udp_disabled); lua_setfield(L, -2, "remote_account_read");
  lua_pushcfunction(L, lua_micro_udp_disabled); lua_setfield(L, -2, "remote_transfer");
  lua_pushcfunction(L, lua_micro_udp_disabled); lua_setfield(L, -2, "remote_cross_transfer");
  lua_pushcfunction(L, lua_micro_udp_disabled); lua_setfield(L, -2, "file_client");
  lua_pushcfunction(L, lua_micro_udp_disabled); lua_setfield(L, -2, "compute_client");
  lua_pushcfunction(L, lua_micro_udp_disabled); lua_setfield(L, -2, "think_client");

  // ces.conn
  lua_newtable(L);
  lua_pushcfunction(L, guarded<lua_ces_conn_set_listener>); lua_setfield(L, -2, "set_listener");
  lua_pushcfunction(L, guarded<lua_ces_run>);               lua_setfield(L, -2, "run");
  lua_pushcfunction(L, lua_micro_udp_disabled);             lua_setfield(L, -2, "connect");
  lua_setfield(L, -2, "conn");

  // ces.gossip
  lua_newtable(L);
  lua_pushcfunction(L, guarded<lua_ces_gossip_send>); lua_setfield(L, -2, "send");
  lua_setfield(L, -2, "gossip");

#ifdef CES_MAIL
  lua_newtable(L);
  lua_pushcfunction(L, guarded<lua_ces_mail_send>); lua_setfield(L, -2, "send");
  lua_setfield(L, -2, "mail");
#endif

  install_ces_err_table(L);
  lua_setglobal(L, "ces");
}

// ---------------------------------------------------------------------------
// Per-isolate coroutine scheduler & dispatch
// ---------------------------------------------------------------------------

bool deliver_error(Isolate* iso, const std::string& msg) {
  lua_State* L = iso->L;
  lua_getfield(L, LUA_REGISTRYINDEX, kRegOnError);
  if (!lua_isfunction(L, -1)) {
    lua_pop(L, 1);
    return false;
  }
  lua_State* co = lua_newthread(L);
  iso->coro_refs[co] = luaL_ref(L, LUA_REGISTRYINDEX);
  iso->error_co.insert(co);
  lua_xmove(L, co, 1);
  lua_pushlstring(co, msg.data(), msg.size());
  iso->ready.push_back({co, 1});
  return true;
}

// Run any host-side Lua API sequence (pushlstring, newtable, newthread, etc.)
// inside lua_cpcall so an OOM (LUA_ERRMEM) when an isolate is near its
// AllocBudget ceiling is ALWAYS caught cleanly and kills only this isolate,
// never triggering Lua's process-wide panic handler.
template <typename Fn>
bool protected_run(Isolate* iso, Fn&& fn) {
  if (!iso || !iso->L || iso->dead) return false;
  struct Ctx {
    Fn* f;
  } ctx{&fn};
  auto tramp = [](lua_State* L) -> int {
    auto* c = static_cast<Ctx*>(lua_touserdata(L, 1));
    (*c->f)(L);
    return 0;
  };
  ActiveGuard guard(iso);
  int top = lua_gettop(iso->L);
  uint64_t t0 = thread_cpu_ns();
  iso->slice_deadline_ns = t0 + iso->quantum_ns;
  lua_sethook(iso->L, cpu_quota_hook, LUA_MASKCOUNT, kHookInstructionStep);
  g_slice_end_ns = iso->slice_deadline_ns;
  g_slice_L = iso->L;
  int rc = lua_cpcall(iso->L, tramp, &ctx);
  g_slice_L = nullptr;
  uint64_t t1 = thread_cpu_ns();
  lua_sethook(iso->L, nullptr, 0, 0);
  if (t1 > t0) iso->cpu_ns_delta += (t1 - t0);
  if (rc != 0) {
    std::string err = lua_err_str(iso->L);
    lua_settop(iso->L, top);
    if (iso->budget.oom || rc == LUA_ERRMEM) {
      host_log(iso, 4, "isolate OOM (memory budget exceeded)");
      mark_dead(iso, EXIT_REASON_OOM, "memory budget exceeded");
    } else if (iso->cpu_exceeded) {
      mark_dead(iso, EXIT_REASON_CPU, "cpu quantum exceeded");
    } else {
      host_log(iso, 4, "isolate host op error: " + err);
      mark_dead(iso, EXIT_REASON_ERROR, err);
    }
    return false;
  }
  lua_settop(iso->L, top);
  return !iso->dead;
}

void resume_coro(Isolate* iso, lua_State* co, int nargs, uint64_t budget_ns) {
  if (!iso || iso->dead) return;
  ActiveGuard guard(iso);
  uint64_t slice_ns = (budget_ns > 0) ? budget_ns : iso->quantum_ns;
  uint64_t t0 = thread_cpu_ns();
  iso->slice_deadline_ns = t0 + slice_ns;
  lua_sethook(co, cpu_quota_hook, LUA_MASKCOUNT, kHookInstructionStep);
  g_slice_end_ns = iso->slice_deadline_ns;
  g_slice_L = co;
  int r = lua_resume(co, nargs);
  g_slice_L = nullptr;
  uint64_t t1 = thread_cpu_ns();
  lua_sethook(co, nullptr, 0, 0);
  if (t1 > t0) iso->cpu_ns_delta += (t1 - t0);

  if (iso->budget.oom || r == LUA_ERRMEM) {
    host_log(iso, 4, "isolate OOM (memory budget exceeded)");
    mark_dead(iso, EXIT_REASON_OOM, "memory budget exceeded");
    return;
  }
  if (iso->cpu_exceeded) {
    host_log(iso, 4, "isolate CPU quantum exceeded");
    mark_dead(iso, EXIT_REASON_CPU, "cpu quantum exceeded");
    return;
  }
  if (iso->exiting) {
    // A program can be done before ces.run(). Its start worked.
    emit_spawn_ack_if_needed(iso, SPAWN_STATUS_OK);
    mark_dead(iso, EXIT_REASON_NORMAL, "ces.exit");
    return;
  }

  if (r == LUA_YIELD) return;

  lua_State* mainL = iso->L;
  if (r != 0) {
    std::string err = lua_err_str(co);
    bool isErrHandler = iso->error_co.count(co) > 0;
    if (co == iso->sleep_co) {
      host_log(iso, 3, "on_sleep error: " + err);
      mark_dead(iso, EXIT_REASON_KILLED, "hibernated");
      return;
    }
    if (isErrHandler) {
      host_log(iso, 4, "error handler: " + err);
      mark_dead(iso, EXIT_REASON_ERROR, err);
      return;
    }
    bool delivered = false;
    if (!protected_run(iso, [&](lua_State*) { delivered = deliver_error(iso, err); })) {
      return;
    }
    if (!delivered) {
      host_log(iso, 4, "uncaught: " + err);
      mark_dead(iso, EXIT_REASON_ERROR, err);
      return;
    }
  }

  // on_l2call completion -> send TAG_L2_CALL_REPLY (read return string safely).
  // The reply is the first string or number, as in cesluajitd.
  auto l2 = iso->l2call_co.find(co);
  if (l2 != iso->l2call_co.end()) {
    std::vector<uint8_t> rb;
    put_u64(rb, l2->second.call_id);
    int ret = 1;
    while (ret <= lua_gettop(co) && !lua_isstring(co, ret)) ++ret;
    if (r == 0 && ret <= lua_gettop(co)) {
      if (lua_type(co, ret) == LUA_TSTRING) {
        size_t rl = 0;
        const char* rs = lua_tolstring(co, ret, &rl);
        if (rs) {
          if (rl > ces::CES_L2_CALL_MAX_REPLY) {
            host_log(iso, 3, "on_l2call: a reply of " + std::to_string(rl) +
                             " bytes is cut at 64 KB");
            rl = ces::CES_L2_CALL_MAX_REPLY;
          }
          rb.insert(rb.end(), rs, rs + rl);
        }
      } else {
        const std::string ns = number_text(lua_tonumber(co, ret));
        rb.insert(rb.end(), ns.begin(), ns.end());
      }
    }
    iso->worker->enqueue_frame(iso->inst_id, TAG_L2_CALL_REPLY, 0, rb.data(), rb.size());
    iso->l2call_ended(l2->second.bytes);
    iso->l2call_co.erase(l2);
  }

  // on_sleep completion -> finish hibernation immediately
  if (co == iso->sleep_co) {
    iso->sleep_co = nullptr;
    mark_dead(iso, EXIT_REASON_KILLED, "hibernated");
    return;
  }

  // Main chunk returned without calling ces.run(): the program ends, as in
  // cesluajitd, also with a task that did not start yet.
  if (co == iso->main_co) {
    iso->main_co = nullptr;
    if (r != 0) {
      // The handler (ces.on_error) took the error, so the program goes on in the
      // loop, as in cesluajitd (run_after_error).
      if (!protected_run(iso, [&](lua_State*) { send_manifest_from_global(iso); }))
        return;
      iso->in_run_loop = true;
      emit_spawn_ack_if_needed(iso, SPAWN_STATUS_OK);
    } else if (!iso->in_run_loop) {
      emit_spawn_ack_if_needed(iso, SPAWN_STATUS_OK);
      mark_dead(iso, EXIT_REASON_NORMAL, "main chunk returned");
      return;
    }
  }

  // Belt-and-suspenders scrub: remove any residual wait handles pointing at co
  // before unref so a finished coroutine can never be resumed again.
  iso->parked.erase(co);
  if (iso->recv_waiter == co) iso->recv_waiter = nullptr;
  for (auto& t : iso->timers) {
    if (t.resume_co == co) { t.active = false; t.resume_co = nullptr; }
    if (t.busy_co == co) t.busy_co = nullptr;
  }
  if (auto cw = iso->chan_waiters.find(co); cw != iso->chan_waiters.end()) {
    Channel* ch = cw->second.ch;
    if (ch) {
      ch->recvers.erase(std::remove(ch->recvers.begin(), ch->recvers.end(), co),
                        ch->recvers.end());
    }
    iso->chan_waiters.erase(cw);
  }
  for (auto iit = iso->io_waiters.begin(); iit != iso->io_waiters.end(); ) {
    if (iit->second.co == co) iit = iso->io_waiters.erase(iit);
    else ++iit;
  }

  auto it = iso->coro_refs.find(co);
  if (it != iso->coro_refs.end()) {
    int ref = it->second;
    iso->coro_refs.erase(it);
    protected_run(iso, [&](lua_State* L) { luaL_unref(L, LUA_REGISTRYINDEX, ref); });
  }
  iso->error_co.erase(co);
  iso->gossip_co.erase(co);

  auto h = iso->handler_co.find(co);
  if (h != iso->handler_co.end()) {
    uint64_t id = h->second.id;
    bool isClose = h->second.isClose;
    iso->handler_co.erase(h);
    auto ce = iso->conn_exec.find(id);
    if (ce != iso->conn_exec.end()) {
      ce->second.busy = false;
      if (isClose) {
        for (const auto& pf : ce->second.pending) {
          iso->conn_pending_bytes = (iso->conn_pending_bytes >= pf.body.size())
              ? (iso->conn_pending_bytes - pf.body.size()) : 0;
        }
        iso->conn_exec.erase(id);
        protected_run(iso, [&](lua_State* L) { remove_conn(L, id); });
      } else {
        iso->conn_advance.push_back(id);
      }
    }
  }
}

struct StepBudget {
  uint64_t deadline_ns = 0;
  size_t resumes = 0;
  bool outside = false;   // a task ran for an event from outside
  bool time_up() const { return thread_cpu_ns() >= deadline_ns; }
  bool exhausted() const { return resumes >= kMaxResumesPerStep || time_up(); }
};

// Runs on_piece until the budget of the turn is used, and at least one time. The
// next pieces wait for the next turn, so the other isolates get theirs.
void drain_think(Isolate* iso, StepBudget& step) {
  bool took = false;
  while (!iso->think_q.empty() && !iso->dead && !(took && step.exhausted())) {
    Frame f = std::move(iso->think_q.front());
    iso->think_q.pop_front();
    auto it = iso->think_calls.find(f.corr_id);
    if (it == iso->think_calls.end()) continue;
    const char* b = reinterpret_cast<const char*>(f.body.data());
    if (it->second.text.size() + f.body.size() <= kIpcMaxFrameLen)
      it->second.text.append(b, f.body.size());
    int cb = it->second.cb;
    if (cb == LUA_NOREF) continue;
    uint16_t corrCopy = f.corr_id;
    took = true;
    ++step.resumes;
    protected_run(iso, [&](lua_State* L) {
      lua_rawgeti(L, LUA_REGISTRYINDEX, cb);
      lua_pushlstring(L, b, f.body.size());
      int pr = lua_pcall(L, 1, 0, 0);
      if (pr != 0) {
        if (iso->is_fatal() || pr == LUA_ERRMEM) {
          lua_error(L);
        }
        host_log(iso, 3, "ces.think on_piece: " + lua_err_str(L));
        lua_pop(L, 1);
        auto again = iso->think_calls.find(corrCopy);
        if (again != iso->think_calls.end() && again->second.cb == cb) {
          luaL_unref(L, LUA_REGISTRYINDEX, cb);
          again->second.cb = LUA_NOREF;
        }
      }
    });
  }
}

// Each turn takes at least one reply, also when the timers used its budget. The
// replies wait outside the heap of the isolate, so a program that takes none
// would fill the memory of the worker.
void drain_io_completions(Isolate* iso, StepBudget& step) {
  bool took = false;
  while (!iso->io_ready.empty() && !iso->dead && !(took && step.exhausted())) {
    // The pieces of a ces.think call go to its on_piece before its reply.
    if (!iso->think_q.empty() &&
        iso->think_calls.count(iso->io_ready.front().corr_id)) {
      drain_think(iso, step);
      if (iso->dead || !iso->think_q.empty()) return;
    }
    Frame f = std::move(iso->io_ready.front());
    iso->io_ready.pop_front();
    auto it = iso->io_waiters.find(f.corr_id);
    if (it == iso->io_waiters.end()) continue;
    took = true;
    lua_State* co = it->second.co;
    IoDecoder decode = std::move(it->second.decode);
    iso->io_waiters.erase(it);
    if (!iso->parked.erase(co) || !iso->coro_refs.count(co)) continue;
    int n = 0;
    bool ok = protected_run(iso, [&](lua_State*) {
      if (f.body.empty()) {
        lua_checkstack(co, 2);
        lua_pushnil(co);
        lua_pushstring(co, "ipc_failure");
        n = 2;
      } else {
        lua_checkstack(co, LUA_MINSTACK);
        n = decode(co, f);
      }
    });
    if (!ok) return;
    resume_coro(iso, co, n);
    ++step.resumes;
  }
}

void drain_inbox(Isolate* iso, StepBudget& step) {
  if (iso->dead || !iso->recv_waiter || iso->inbox.empty() || step.exhausted()) return;
  lua_State* co = iso->recv_waiter;
  iso->recv_waiter = nullptr;
  iso->parked.erase(co);
  if (!iso->coro_refs.count(co)) return;
  Frame f = std::move(iso->inbox.front());
  iso->inbox.pop_front();
  if (f.body.size() < 8) {
    resume_coro(iso, co, 0);
    ++step.resumes;
    return;
  }
  bool ok = protected_run(iso, [&](lua_State*) {
    lua_checkstack(co, 2);
    lua_pushlstring(co, reinterpret_cast<const char*>(f.body.data()), 8);
    lua_pushlstring(co, reinterpret_cast<const char*>(f.body.data() + 8),
                    f.body.size() - 8);
  });
  if (!ok) return;
  resume_coro(iso, co, 2);
  ++step.resumes;
}

void conn_advance(Isolate* iso, uint64_t id, StepBudget& step) {
  if (iso->dead) return;
  auto it = iso->conn_exec.find(id);
  if (it == iso->conn_exec.end()) return;
  ConnExec& ce = it->second;
  if (ce.busy || ce.pending.empty()) return;
  Frame f = std::move(ce.pending.front());
  ce.pending.pop_front();
  iso->conn_pending_bytes = (iso->conn_pending_bytes >= f.body.size())
      ? (iso->conn_pending_bytes - f.body.size()) : 0;
  bool isClose = (f.tag == TAG_CONN_CLOSED);
  // The head of the frame, [u64 conn_id][u32 len], says what is taken.
  if (f.tag == TAG_CONN_DATA_IN && f.body.size() >= 12)
    iso->worker->enqueue_frame(iso->inst_id, TAG_CONN_TAKEN, 0, f.body.data(), 12);

  lua_State* co = nullptr;
  int nargs = -1;
  bool ok = protected_run(iso, [&](lua_State* mainL) {
    co = lua_newthread(mainL);
    int ref = luaL_ref(mainL, LUA_REGISTRYINDEX);
    nargs = setup_handler_co(iso, mainL, co, f);
    if (nargs < 0) {
      luaL_unref(mainL, LUA_REGISTRYINDEX, ref);
      if (isClose) {
        remove_conn(mainL, id);
        for (const auto& pf : ce.pending) {
          iso->conn_pending_bytes = (iso->conn_pending_bytes >= pf.body.size())
              ? (iso->conn_pending_bytes - pf.body.size()) : 0;
        }
        iso->conn_exec.erase(id);
      } else {
        iso->conn_advance.push_back(id);
      }
      co = nullptr;
      return;
    }
    iso->coro_refs[co] = ref;
    ce.busy = true;
    iso->handler_co[co] = HandlerCo{id, isClose};
  });
  if (ok && co && nargs >= 0) {
    resume_coro(iso, co, nargs);
    ++step.resumes;
  }
}

void drain_conn_advance(Isolate* iso, StepBudget& step) {
  while (iso->conn_ready() && !iso->dead && !step.exhausted()) {
    uint64_t id = iso->conn_advance.front();
    iso->conn_advance.pop_front();
    conn_advance(iso, id, step);
  }
}

void drain_gossip(Isolate* iso) {
  constexpr size_t H = 3 * WIRE_KEY_LEN + 4;
  // The messages above the limit of tasks wait in the queue, which drops when full.
  while (iso->gossip_ready() && !iso->dead) {
    Frame f = std::move(iso->gossip_q.front());
    iso->gossip_q.pop_front();
    if (f.body.size() < H) continue;
    uint32_t mlen = get_u32(f.body.data() + 3 * WIRE_KEY_LEN);
    if (f.body.size() < H + mlen) continue;
    protected_run(iso, [&](lua_State* mainL) {
      rawget_global(mainL, "on_gossip");
      if (!lua_isfunction(mainL, -1)) { lua_pop(mainL, 1); return; }
      lua_State* co = lua_newthread(mainL);
      iso->coro_refs[co] = luaL_ref(mainL, LUA_REGISTRYINDEX);
      iso->gossip_co.insert(co);
      lua_xmove(mainL, co, 1);
      const uint8_t* b = f.body.data();
      lua_pushlstring(co, reinterpret_cast<const char*>(b + H), mlen);
      lua_createtable(co, 0, 3);
      lua_pushlstring(co, reinterpret_cast<const char*>(b + 0 * WIRE_KEY_LEN), WIRE_KEY_LEN);
      lua_setfield(co, -2, "sender");
      lua_pushlstring(co, reinterpret_cast<const char*>(b + 1 * WIRE_KEY_LEN), WIRE_KEY_LEN);
      lua_setfield(co, -2, "msgid");
      lua_pushlstring(co, reinterpret_cast<const char*>(b + 2 * WIRE_KEY_LEN), WIRE_KEY_LEN);
      lua_setfield(co, -2, "dest");
      iso->ready.push_back({co, 2, true});
    });
  }
}

void start_l2call(Isolate* iso, const Frame& f) {
  const uint8_t* b = f.body.data();
  const uint64_t callId = get_u64(b);
  const uint64_t value = get_u64(b + 8);
  const uint8_t* payer = b + 16;
  const uint32_t mlen = get_u32(b + 48);
  const uint8_t* memo = b + 52;
  const size_t charge = Isolate::l2call_charge(f.body.size());
  protected_run(iso, [&](lua_State* mainL) {
    rawget_global(mainL, "on_l2call");
    if (!lua_isfunction(mainL, -1)) {
      lua_pop(mainL, 1);
      std::vector<uint8_t> rb;
      put_u64(rb, callId);
      iso->worker->enqueue_frame(iso->inst_id, TAG_L2_CALL_REPLY, 0, rb.data(), rb.size());
      iso->l2call_ended(charge);
      return;
    }
    lua_State* co = lua_newthread(mainL);
    iso->coro_refs[co] = luaL_ref(mainL, LUA_REGISTRYINDEX);
    iso->l2call_co[co] = L2CallRun{callId, charge};
    lua_xmove(mainL, co, 1);
    lua_pushlstring(co, reinterpret_cast<const char*>(memo), mlen);
    lua_createtable(co, 0, 3);
    lua_pushlstring(co, reinterpret_cast<const char*>(payer), 32);
    lua_setfield(co, -2, "payer");
    lua_pushnumber(co, static_cast<lua_Number>(value));
    lua_setfield(co, -2, "value");
    lua_pushnumber(co, static_cast<lua_Number>(callId));
    lua_setfield(co, -2, "callid");
    iso->ready.push_back({co, 2, true});
  });
}

void drain_l2call(Isolate* iso) {
  constexpr size_t H = 8 + 8 + 32 + 4;
  if (!iso->l2call_ready()) return;
  while (!iso->l2call_q.empty() && !iso->dead) {
    Frame f = std::move(iso->l2call_q.front());
    iso->l2call_q.pop_front();
    const size_t charge = Isolate::l2call_charge(f.body.size());
    if (f.body.size() < H || f.body.size() < H + get_u32(f.body.data() + 48)) {
      iso->l2call_ended(charge);
      continue;
    }
    uint64_t callId = get_u64(f.body.data());
    bool haveHandler = false;
    if (!protected_run(iso, [&](lua_State* L) {
          rawget_global(L, "on_l2call");
          haveHandler = lua_isfunction(L, -1);
          lua_pop(L, 1);
        })) {
      return;
    }
    std::vector<uint8_t> rb;
    put_u64(rb, callId);
    const uint8_t status =
        !haveHandler ? L2_CALL_NO_HANDLER
        : (iso->l2call_wait.size() + iso->l2call_co.size()) >= kMaxL2CallQFrames
            ? L2_CALL_BUSY
            : L2_CALL_ACCEPTED;
    rb.push_back(status);
    if (status == L2_CALL_ACCEPTED) iso->l2call_wait[callId] = std::move(f);
    else iso->l2call_ended(charge);
    iso->worker->enqueue_frame(iso->inst_id, TAG_L2_CALL_RESULT, 0, rb.data(), rb.size());
  }
  while (!iso->l2call_go_q.empty() && !iso->dead) {
    Frame g = std::move(iso->l2call_go_q.front());
    iso->l2call_go_q.pop_front();
    if (g.body.size() < 9) continue;
    auto it = iso->l2call_wait.find(get_u64(g.body.data()));
    if (it == iso->l2call_wait.end()) continue;
    Frame f = std::move(it->second);
    iso->l2call_wait.erase(it);
    if (g.body[8] != 0) start_l2call(iso, f);
    else iso->l2call_ended(Isolate::l2call_charge(f.body.size()));
  }
}

void fire_due_timers(Isolate* iso, uint64_t now, StepBudget& step) {
  if (iso->dead) return;
  if (iso->hibernating && iso->sleep_deadline_us > 0 && now >= iso->sleep_deadline_us) {
    mark_dead(iso, EXIT_REASON_KILLED, "hibernated (on_sleep deadline)");
    return;
  }
  if (iso->timers.empty()) return;
  for (size_t i = 0; i < iso->timers.size() && !iso->dead && !step.exhausted(); ++i) {
    if (!iso->timers[i].active || iso->timers[i].next_us > now) continue;
    if (iso->timers[i].resume_co) {
      lua_State* rco = iso->timers[i].resume_co;
      iso->timers[i].active = false;
      iso->timers[i].resume_co = nullptr;
      if (iso->coro_refs.count(rco)) iso->ready.push_back({rco, 0, true});
      continue;
    }
    if (!iso->spawn_ack_sent) continue;   // ces.every waits for ces.run
    int ref = iso->timers[i].ref;
    if (!iso->timers[i].busy_co) {
      lua_State* co = nullptr;
      bool ok = protected_run(iso, [&](lua_State* L) {
        lua_rawgeti(L, LUA_REGISTRYINDEX, ref);
        if (lua_isfunction(L, -1)) {
          co = lua_newthread(L);
          iso->coro_refs[co] = luaL_ref(L, LUA_REGISTRYINDEX);
          lua_xmove(L, co, 1);
          iso->timers[i].busy_co = co;
        } else {
          lua_pop(L, 1);
        }
      });
      if (ok && co) {
        resume_coro(iso, co, 0);
        ++step.resumes;
      }
    }
    if (!iso->dead && i < iso->timers.size() && iso->timers[i].ref == ref &&
        iso->timers[i].active) {
      iso->timers[i].next_us += iso->timers[i].interval_us;
      if (iso->timers[i].next_us <= now)
        iso->timers[i].next_us = now + iso->timers[i].interval_us;
    }
  }
  iso->timers.erase(
      std::remove_if(iso->timers.begin(), iso->timers.end(),
                     [](const LuaTimer& t) { return !t.active; }),
      iso->timers.end());
}

void drain_chan_timeouts(Isolate* iso, uint64_t now, StepBudget& step) {
  if (iso->dead || iso->chan_waiters.empty()) return;
  std::vector<lua_State*> due;
  for (auto& kv : iso->chan_waiters)
    if (kv.second.deadline_us <= now) due.push_back(kv.first);
  for (lua_State* co : due) {
    if (iso->dead || step.exhausted()) return;
    auto it = iso->chan_waiters.find(co);
    if (it == iso->chan_waiters.end()) continue;
    Channel* ch = it->second.ch;
    iso->chan_waiters.erase(it);
    if (!iso->parked.erase(co) || !iso->coro_refs.count(co)) continue;
    for (auto rit = ch->recvers.begin(); rit != ch->recvers.end(); ++rit) {
      if (*rit == co) { ch->recvers.erase(rit); break; }
    }
    bool ok = protected_run(iso, [&](lua_State*) {
      lua_checkstack(co, 2);
      lua_pushnil(co);
      lua_pushstring(co, "timeout");
    });
    if (ok) {
      resume_coro(iso, co, 2);
      ++step.resumes;
    }
  }
}

// Runs the ready tasks until the budget of the turn is used, and at least one,
// so that a connection that sends without end does not hold up the calls.
void drain_ready(Isolate* iso, StepBudget& step) {
  bool took = false;
  while (!iso->ready.empty() && !iso->dead) {
    if (took && step.exhausted()) {
      // Defer remaining ready coroutines to the next round-robin pass so
      // sibling isolates, KILL frames, and TAG_WORKER_STATS never starve.
      return;
    }
    ReadyCoro rc = iso->ready.front();
    iso->ready.pop_front();
    if (!iso->coro_refs.count(rc.co)) continue;
    if (rc.outside) step.outside = true;
    took = true;
    // Always give each coroutine its own full quantum_ns (never kill innocent
    // coroutines merely for straddling a step boundary).
    resume_coro(iso, rc.co, rc.nargs);
    ++step.resumes;
  }
}

// The server ends this isolate. Its optional global on_sleep() saves what is only in
// memory. resume_coro ends the isolate after it.
void start_on_sleep(Isolate* iso) {
  lua_State* sleep_co = nullptr;
  bool ok = protected_run(iso, [&](lua_State* L) {
    rawget_global(L, "on_sleep");
    if (!lua_isfunction(L, -1)) {
      lua_pop(L, 1);
      mark_dead(iso, EXIT_REASON_KILLED, "hibernated");
      return;
    }
    sleep_co = lua_newthread(L);
    iso->coro_refs[sleep_co] = luaL_ref(L, LUA_REGISTRYINDEX);
    iso->sleep_co = sleep_co;
    lua_xmove(L, sleep_co, 1);
  });
  if (ok && sleep_co && !iso->dead) resume_coro(iso, sleep_co, 0);
}

void step_isolate(Isolate* iso) {
  if (!iso || iso->dead) return;
  const uint64_t start_ns = thread_cpu_ns();
  StepBudget step{start_ns + iso->quantum_ns, 0};
  uint64_t now = ces::getMonotonicMicros();
  // A main chunk that still sleeps after the slow start, as a loop with no ces.run
  // does, counts as ready. One that waits for the server still loads its data.
  if (!iso->spawn_ack_sent && iso->main_sleeps() && mono_now_ns() - iso->born_ns >= iso->worker->slow_start_ns)
    emit_spawn_ack_if_needed(iso, SPAWN_STATUS_OK);
  fire_due_timers(iso, now, step);
  drain_chan_timeouts(iso, now, step);
  drain_think(iso, step);
  drain_io_completions(iso, step);
  drain_inbox(iso, step);
  drain_conn_advance(iso, step);
  // Each resume up to here was for a timer, a reply, a message or a connection.
  step.outside = step.resumes > 0;
  drain_gossip(iso);
  drain_l2call(iso);
  drain_ready(iso, step);
  // After the events that came before the end, as in cesluajitd.
  if (!iso->dead && iso->hibernating && !iso->sleep_co) start_on_sleep(iso);
  if (iso->dead) return;
  // Both guards below end a program that feeds itself. A turn that served events
  // from outside does not count: what is left then is a queue.
  // A program that makes a new task in each task never gets idle, and does so
  // little in each step that the streak below does not see it.
  if (iso->ready.empty() || step.outside) {
    iso->ready_busy_ns = 0;
  } else if ((iso->ready_busy_ns += thread_cpu_ns() - start_ns) >=
             kMaxFullCpuStreak * iso->quantum_ns) {
    host_log(iso, 4, "isolate runaway coroutine loop");
    mark_dead(iso, EXIT_REASON_CPU, "cpu quantum exceeded (runaway coroutine loop)");
    return;
  }
  // Full turns in a row, without ever going idle.
  bool stillBusy = !iso->ready.empty() || iso->conn_ready();
  if (step.time_up() && stillBusy && !step.outside) {
    if (++iso->full_cpu_streak >= kMaxFullCpuStreak) {
      host_log(iso, 4, "isolate sustained CPU saturation");
      mark_dead(iso, EXIT_REASON_CPU, "cpu quantum exceeded (sustained saturation)");
    }
  } else {
    iso->full_cpu_streak = 0;
  }
}

// ---------------------------------------------------------------------------
// Control frame handlers (SPAWN, KILL) + Isolate frame routing
// ---------------------------------------------------------------------------

// The text of a program for the compiler, in pieces, with a look at the clock before
// each one. The compiler runs in C with no hook, and some texts take it n*n steps, such
// as a chain of n elseif.
struct SourceReader {
  const char* at;
  size_t left;
  uint64_t until_ns;
  bool late = false;

  static const char* next(lua_State*, void* ud, size_t* size) {
    auto* r = static_cast<SourceReader*>(ud);
    if (r->left > 0 && thread_cpu_ns() >= r->until_ns) r->late = true;
    const char* p = r->at;
    const size_t n = r->late ? 0 : std::min<size_t>(r->left, 4096);
    r->at += n;
    r->left -= n;
    *size = n;
    return n > 0 ? p : nullptr;
  }
};

// Compile the text of a program, as luaL_loadbufferx does. It has the time of the main
// chunk (4 slices) and 100 ns for each byte, more than a normal text needs.
int load_program(const Isolate& iso, lua_State* L, const char* src, size_t len) {
  SourceReader r{src, len,
                 thread_cpu_ns() + 4 * iso.quantum_ns + 100 * static_cast<uint64_t>(len)};
  const int rc = lua_loadx(L, SourceReader::next, &r, "=program", "t");
  if (!r.late) return rc;
  // The compiler saw only a part of the text, so its result means nothing.
  lua_pop(L, 1);
  lua_pushstring(L, "the program takes too long to compile");
  return LUA_ERRSYNTAX;
}

void handle_spawn(Worker& w, const uint8_t* body, size_t len) {
  // [u64 inst_id][u64 mem_max][u32 quantum_ms][u8 reserved][u8 flags][bootstrap...]
  constexpr size_t kSpawnHdr = 8 + 8 + 4 + 1 + 1;
  if (len < kSpawnHdr) return;
  uint64_t inst_id = get_u64(body);
  uint64_t mem_max = get_u64(body + 8);
  uint32_t quantum_ms = get_u32(body + 16);

  auto send_fail = [&](uint8_t status, const std::string& msg) {
    std::vector<uint8_t> rep;
    put_u64(rep, inst_id);
    rep.push_back(status);
    rep.insert(rep.end(), msg.begin(), msg.end());
    w.enqueue_frame(0, TAG_ISOLATE_SPAWN_ACK, 0, rep.data(), rep.size());
  };

  if (inst_id == 0 || w.isolates.count(inst_id)) {
    send_fail(SPAWN_STATUS_BAD, "duplicate or zero inst_id");
    return;
  }
  // Admission check against worker_alloc_max without ever OOM-killing siblings.
  if (w.worker_alloc_max > 0) {
    size_t liveBytes = 0;
    for (const auto& [_, existing] : w.isolates) {
      if (existing && !existing->dead) liveBytes += existing->budget.used;
    }
    if (liveBytes + 256u * 1024u > w.worker_alloc_max) {
      send_fail(SPAWN_STATUS_CAPACITY, "worker memory budget reached");
      return;
    }
  }

  const uint8_t* bs = body + kSpawnHdr;
  size_t bs_len = len - kSpawnHdr;
  constexpr size_t kOffPrefix  = 0;
  constexpr size_t kOffOwner   = kOffPrefix + WIRE_PREFIX_LEN;
  constexpr size_t kOffProgram = kOffOwner + WIRE_KEY_LEN;
  constexpr size_t kOffPrivkey = kOffProgram + WIRE_KEY_LEN;
  constexpr size_t kOffPort    = kOffPrivkey + WIRE_KEY_LEN;
  constexpr size_t kOffRpcPort = kOffPort + 2;
  constexpr size_t kOffPriv    = kOffRpcPort + 2;
  constexpr size_t kOffSrvSec  = kOffPriv + 1;
  constexpr size_t kOffStart   = kOffSrvSec + WIRE_KEY_LEN;
  constexpr size_t kOffSrcLen  = kOffStart + 8;
  constexpr size_t BS_HEADER   = kOffSrcLen + 4;
  if (bs_len < BS_HEADER) {
    send_fail(SPAWN_STATUS_BAD, "bootstrap too short");
    return;
  }
  uint32_t src_len = get_u32(bs + kOffSrcLen);
  if (bs_len < BS_HEADER + src_len) {
    send_fail(SPAWN_STATUS_BAD, "bootstrap truncated");
    return;
  }
  const char* src = reinterpret_cast<const char*>(bs + BS_HEADER);
  if (src_len > 0 && static_cast<unsigned char>(src[0]) == 0x1b) {
    send_fail(SPAWN_STATUS_LOAD, "refusing bytecode program (text only)");
    return;
  }

  auto iso = std::make_unique<Isolate>();
  iso->worker = &w;
  iso->inst_id = inst_id;
  iso->budget.max_bytes = (mem_max > 0) ? static_cast<size_t>(mem_max)
                                        : (8u * 1024u * 1024u);
  iso->quantum_ns = (quantum_ms > 0) ? (uint64_t(quantum_ms) * 1'000'000ULL)
                                     : 50'000'000ULL;

  std::memcpy(iso->prog_prefix, bs + kOffPrefix, WIRE_PREFIX_LEN);
  std::memcpy(iso->owner_pubkey, bs + kOffOwner, WIRE_KEY_LEN);
  std::memcpy(iso->program_pubkey, bs + kOffProgram, WIRE_KEY_LEN);
  std::memcpy(iso->program_privkey, bs + kOffPrivkey, WIRE_KEY_LEN);
  iso->privileged = bs[kOffPriv] != 0;
  iso->start_time_us = get_u64(bs + kOffStart);

  // Optional v2 bootstrap tail:
  //   [u16 self_path_len][self_path][u16 code_path_len][code_path]
  //   [32B code_sha256][u8 is_service]
  {
    size_t off = BS_HEADER + src_len;
    if (off + 2 <= bs_len) {
      uint16_t spLen = get_u16(bs + off); off += 2;
      if (off + spLen + 2 <= bs_len) {
        iso->self_path.assign(reinterpret_cast<const char*>(bs + off), spLen);
        off += spLen;
        uint16_t cpLen = get_u16(bs + off); off += 2;
        if (off + cpLen + 33 <= bs_len) {
          iso->code_path.assign(reinterpret_cast<const char*>(bs + off), cpLen);
          off += cpLen;
          std::memcpy(iso->code_sha256, bs + off, 32);
          off += 32;
          iso->is_service = bs[off] != 0;
        }
      }
    }
  }

  lua_State* L = lua_newstate(isolate_alloc, &iso->budget);
  if (!L) {
    send_fail(SPAWN_STATUS_OOM, "lua_newstate failed (OOM or non-GC64)");
    return;
  }
  iso->L = L;
  // Hard invariant: JIT must remain off in shared multi-isolate workers so
  // LUA_MASKCOUNT hooks always fire deterministically.
  luaJIT_setmode(L, 0, LUAJIT_MODE_ENGINE | LUAJIT_MODE_OFF);
  // Collect when the heap is 1.5 times the live data, and do the full cycle at
  // once. In small steps, a few large strings (file_read of 1 MB) fill the heap
  // before a cycle ends, and LuaJIT does not collect when an allocation fails.
  lua_gc(L, LUA_GCSETPAUSE, 150);
  lua_gc(L, LUA_GCSETSTEPMUL, 1000000);

  Isolate* raw = iso.get();
  w.isolates[inst_id] = std::move(iso);

  bool initOk = protected_run(raw, [&](lua_State* L2) {
    load_safe_libs(L2);
    install_ces_api(raw);
    if (load_program(*raw, L2, src, src_len) != 0) {
      std::string err = lua_err_str(L2);
      host_log(raw, 4, "load failed: " + err);
      mark_dead(raw, EXIT_REASON_ERROR, err);
      return;
    }
    lua_State* main_co = lua_newthread(L2);
    raw->coro_refs[main_co] = luaL_ref(L2, LUA_REGISTRYINDEX);
    raw->main_co = main_co;
    lua_xmove(L2, main_co, 1);
  });
  if (!initOk || raw->dead || !raw->main_co) return;

  // Init slice gets 4x the normal quantum to cover module setup cleanly.
  resume_coro(raw, raw->main_co, 0, raw->quantum_ns * 4);
}

void handle_kill(Worker& w, const uint8_t* body, size_t len) {
  if (len < 9) return;
  uint64_t inst_id = get_u64(body);
  bool graceful = body[8] != 0;
  auto it = w.isolates.find(inst_id);
  if (it == w.isolates.end()) return;
  Isolate* iso = it->second.get();
  if (iso->dead) return;
  // A program that still loads its data has nothing to save, and its on_sleep() would
  // write over what it did not read yet.
  if (!graceful || !iso->spawn_ack_sent) {
    mark_dead(iso, EXIT_REASON_KILLED, "killed");
    return;
  }
  if (iso->hibernating) return;
  iso->hibernating = true;   // step_isolate starts on_sleep()
  iso->sleep_deadline_us = ces::getMonotonicMicros() + kGracefulSleepUs;
}

void dispatch_isolate_frame(Worker& w, uint64_t inst_id, Frame f) {
  auto it = w.isolates.find(inst_id);
  if (it == w.isolates.end()) return;
  Isolate* iso = it->second.get();
  if (iso->dead) return;
  if (f.tag == TAG_API_REPLY) {
    if (!iso->think_calls.count(f.corr_id)) {
      // The next call takes the place of this one.
      if (!iso->call_q.empty()) {
        w.tx_q.push_back({inst_id, std::move(iso->call_q.front())});
        iso->call_q.pop_front();
      } else if (iso->calls_out > 0) {
        --iso->calls_out;
      }
    }
    if (iso->io_waiters.count(f.corr_id)) {
      iso->io_ready.push_back(std::move(f));
    }
  } else if (f.tag == TAG_THINK_PIECE) {
    iso->think_q.push_back(std::move(f));
  } else if (f.tag == TAG_DELIVER) {
    if (iso->inbox.size() < kMaxInboxFrames) iso->inbox.push_back(std::move(f));
  } else if (f.tag == TAG_CONN_OPENED || f.tag == TAG_CONN_DATA_IN ||
             f.tag == TAG_CONN_CLOSED) {
    if (f.body.size() >= 8) {
      uint64_t cid = get_u64(f.body.data());
      const bool known = iso->conn_exec.count(cid) != 0;
      // A late frame of a connection that this side closed or refused.
      if (!known && f.tag != TAG_CONN_OPENED) return;
      if (!known && iso->conn_exec.size() >= kMaxConnsPerIsolate) {
        std::vector<uint8_t> cb;
        put_u64(cb, cid);
        w.enqueue_frame(inst_id, TAG_CONN_CLOSE, 0, cb.data(), cb.size());
        return;
      }
      auto& q = iso->conn_exec[cid].pending;
      if (f.tag == TAG_CONN_DATA_IN &&
          (q.size() >= kMaxConnPendingFrames ||
           iso->conn_pending_bytes + f.body.size() > kMaxConnPendingBytes)) {
        // Close backpressured connection cleanly instead of silently dropping
        // chunks and corrupting the byte stream.
        end_conn(iso, cid);
        return;
      }
      iso->conn_pending_bytes += f.body.size();
      if (f.tag == TAG_CONN_CLOSED) iso->conn_exec[cid].ended = true;
      q.push_back(std::move(f));
      iso->conn_advance.push_back(cid);
    }
  } else if (f.tag == TAG_GOSSIP_IN) {
    if (iso->gossip_q.size() < kMaxGossipQFrames) iso->gossip_q.push_back(std::move(f));
  } else if (f.tag == TAG_L2_CALL_IN) {
    const size_t charge = Isolate::l2call_charge(f.body.size());
    if (iso->l2call_fits(charge)) {
      iso->l2call_bytes += charge;
      iso->l2call_q.push_back(std::move(f));
    } else if (f.body.size() >= 8) {
      // Full: explicitly reject so caller is never charged for a dropped call.
      std::vector<uint8_t> rb;
      put_u64(rb, get_u64(f.body.data()));
      rb.push_back(L2_CALL_BUSY);
      w.enqueue_frame(inst_id, TAG_L2_CALL_RESULT, 0, rb.data(), rb.size());
    }
  } else if (f.tag == TAG_L2_CALL_GO) {
    iso->l2call_go_q.push_back(std::move(f));
  }
}

// The calls that this isolate asked for and did not start. Their callers get their
// credits back. A task that never ran has the status 0, and one that waits has
// LUA_YIELD.
void give_back_unstarted_calls(Worker& w, const Isolate& iso) {
  auto back = [&](uint64_t callId) {
    std::vector<uint8_t> rb;
    put_u64(rb, callId);
    rb.push_back(L2_CALL_NOT_STARTED);
    w.enqueue_frame(iso.inst_id, TAG_L2_CALL_RESULT, 0, rb.data(), rb.size());
  };
  for (const auto& [callId, f] : iso.l2call_wait) back(callId);
  for (const auto& rc : iso.ready) {
    auto it = iso.l2call_co.find(rc.co);
    if (it != iso.l2call_co.end() && lua_status(rc.co) == 0) back(it->second.call_id);
  }
}

void send_stats(Worker& w) {
  w.last_stats_ns = mono_now_ns();
  uint64_t rss = read_self_rss_bytes();
  std::vector<uint8_t> body;
  body.reserve(8 + 4 + w.isolates.size() * 24);
  put_u64(body, rss);
  put_u32(body, static_cast<uint32_t>(w.isolates.size()));
  for (auto& [id, iso] : w.isolates) {
    put_u64(body, id);
    put_u64(body, static_cast<uint64_t>(iso->budget.used));
    put_u64(body, iso->cpu_ns_delta);
    iso->cpu_ns_delta = 0;
  }
  w.enqueue_frame(0, TAG_WORKER_STATS, 0, body.data(), body.size());
}

void reap_dead_isolates(Worker& w) {
  if (w.reap_list.empty()) return;
  // The server makes the last bill of an isolate when it hears that it ended. The bill
  // needs the time since the last report.
  send_stats(w);
  auto list = std::move(w.reap_list);
  w.reap_list.clear();
  for (uint64_t id : list) {
    auto it = w.isolates.find(id);
    if (it == w.isolates.end()) continue;
    auto iso = std::move(it->second);
    w.isolates.erase(it);

    give_back_unstarted_calls(w, *iso);
    if (!iso->spawn_ack_sent) {
      uint8_t st = SPAWN_STATUS_RUNTIME;
      if (iso->exit_reason == EXIT_REASON_OOM) st = SPAWN_STATUS_OOM;
      emit_spawn_ack_if_needed(iso.get(), st, iso->exit_msg);
    } else {
      std::vector<uint8_t> body;
      put_u64(body, iso->inst_id);
      body.push_back(iso->exit_reason);
      if (!iso->exit_msg.empty()) {
        size_t n = std::min<size_t>(iso->exit_msg.size(), 512);
        body.insert(body.end(), iso->exit_msg.begin(), iso->exit_msg.begin() + n);
      }
      w.enqueue_frame(0, TAG_ISOLATE_EXITED, 0, body.data(), body.size());
    }

    if (iso->L) {
      ActiveGuard guard(iso.get());
      lua_close(iso->L);
      iso->L = nullptr;
    }
    ++w.reaped_since_trim;
  }
  if (w.reaped_since_trim >= 8 || (w.isolates.empty() && w.reaped_since_trim > 0)) {
    ::malloc_trim(0);
    w.reaped_since_trim = 0;
  }
}

void maybe_send_stats(Worker& w) {
  if (mono_now_ns() - w.last_stats_ns >= w.stats_interval_ns) send_stats(w);
}

int compute_poll_timeout_ms(const Worker& w) {
  if (w.socket_dead) return 0;
  // Cap at 500ms so TAG_WORKER_STATS always fires on schedule.
  uint64_t now_ns = mono_now_ns();
  uint64_t stats_rem_ms = (now_ns - w.last_stats_ns >= w.stats_interval_ns)
                              ? 0
                              : (w.stats_interval_ns - (now_ns - w.last_stats_ns)) / 1'000'000ULL + 1;
  uint64_t best_ms = std::min<uint64_t>(stats_rem_ms, 500);
  uint64_t now_us = ces::getMonotonicMicros();

  for (const auto& [id, iso] : w.isolates) {
    if (iso->dead) return 0;
    if (!iso->ready.empty() || iso->conn_ready() || !iso->io_ready.empty() ||
        iso->l2call_ready() || iso->gossip_ready() ||
        !iso->think_q.empty() || (iso->recv_waiter && !iso->inbox.empty())) {
      return 0;
    }
    auto consider_us = [&](uint64_t target_us) {
      if (target_us <= now_us) {
        best_ms = 0;
      } else {
        uint64_t ms = (target_us - now_us) / 1000ULL + 1;
        if (ms < best_ms) best_ms = ms;
      }
    };
    if (iso->hibernating && iso->sleep_deadline_us > 0) {
      consider_us(iso->sleep_deadline_us);
    }
    for (const auto& t : iso->timers) {
      // A due ces.every that waits for ces.run must not wake the loop.
      if (t.active && (t.resume_co || iso->spawn_ack_sent)) consider_us(t.next_us);
    }
    for (const auto& kv : iso->chan_waiters) {
      consider_us(kv.second.deadline_us);
    }
    if (best_ms == 0) return 0;
  }
  return static_cast<int>(best_ms);
}

void process_rx_frames(Worker& w) {
  while (!w.socket_dead) {
    size_t avail = w.rx_buf.size() - w.rx_off;
    if (w.rx_skip_rem > 0) {
      size_t take = std::min(avail, w.rx_skip_rem);
      w.rx_off += take;
      w.rx_skip_rem -= take;
      if (w.rx_skip_rem == 0 && w.rx_skip_inst_id > 0) {
        if (auto it = w.isolates.find(w.rx_skip_inst_id); it != w.isolates.end()) {
          mark_dead(it->second.get(), EXIT_REASON_ERROR, "oversize IPC frame");
          reap_dead_isolates(w);
        }
        w.rx_skip_inst_id = 0;
      }
      if (w.rx_skip_rem > 0) break;
      avail = w.rx_buf.size() - w.rx_off;
    }
    if (avail < 4) break;
    uint32_t flen = get_u32(w.rx_buf.data() + w.rx_off);
    if (flen < kWorkerFrameHdrLen || flen > (64u * 1024u * 1024u)) {
      w.socket_dead = true;
      break;
    }
    if (flen > kWorkerMaxFrameLen) {
      // Skip an oversize frame cleanly and reap ONLY its addressee, never the shard!
      if (avail < 4 + 8) break;
      w.rx_skip_inst_id = get_u64(w.rx_buf.data() + w.rx_off + 4);
      w.rx_off += 4;
      w.rx_skip_rem = flen;
      continue;
    }
    if (avail < 4 + size_t(flen)) break;
    const uint8_t* p = w.rx_buf.data() + w.rx_off + 4;
    uint64_t inst_id = get_u64(p);
    uint8_t tag = p[8];
    uint16_t corr = get_u16(p + 9);
    const uint8_t* body = p + kWorkerFrameHdrLen;
    size_t body_len = flen - kWorkerFrameHdrLen;

    // Advance rx_off BEFORE dispatching (in case rx_buf is untouched, copy frame).
    std::vector<uint8_t> bodyCopy(body, body + body_len);
    w.rx_off += 4 + size_t(flen);

    if (inst_id == 0) {
      if (tag == TAG_ISOLATE_SPAWN) {
        handle_spawn(w, bodyCopy.data(), bodyCopy.size());
      } else if (tag == TAG_ISOLATE_KILL) {
        handle_kill(w, bodyCopy.data(), bodyCopy.size());
      }
    } else {
      Frame f;
      f.tag = tag;
      f.corr_id = corr;
      f.body = std::move(bodyCopy);
      dispatch_isolate_frame(w, inst_id, std::move(f));
    }
    reap_dead_isolates(w);
    // A start runs the top of its program here, for up to 4 slices. A row of
    // starts must not stop the heartbeat, or the host kills this worker.
    maybe_send_stats(w);
    if (!w.tx_q.empty()) w.flush_tx();
  }
  // Compact consumed prefix.
  if (w.rx_off > 0) {
    if (w.rx_off >= w.rx_buf.size()) {
      w.rx_buf.clear();
      w.rx_off = 0;
    } else if (w.rx_off >= 65536) {
      w.rx_buf.erase(w.rx_buf.begin(), w.rx_buf.begin() + static_cast<ptrdiff_t>(w.rx_off));
      w.rx_off = 0;
    }
  }
}

void read_socket_nonblocking(Worker& w) {
  uint8_t tmp[65536];
  // Not until the socket is empty: the isolates take their replies between two
  // turns, and the next poll sees what is left.
  for (size_t got = 0; got < kMaxReadPerTurn;) {
    ssize_t r = ::read(w.sock_fd, tmp, sizeof(tmp));
    if (r > 0) {
      got += static_cast<size_t>(r);
      w.rx_buf.insert(w.rx_buf.end(), tmp, tmp + r);
      // Avoid unbounded RX buffering before parsing.
      if (w.rx_buf.size() - w.rx_off >= 256 * 1024) {
        process_rx_frames(w);
        if (w.socket_dead) return;
      }
    } else if (r == 0) {
      w.socket_dead = true;
      return;
    } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
      return;
    } else if (errno == EINTR) {
      continue;
    } else {
      w.socket_dead = true;
      return;
    }
  }
}

// ---------------------------------------------------------------------------
// Startup helpers
// ---------------------------------------------------------------------------

int connect_unix_socket(const char* path) {
  int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    std::perror("cesluaworkerd: socket");
    return -1;
  }
  sockaddr_un a{};
  a.sun_family = AF_UNIX;
  if (std::strlen(path) >= sizeof(a.sun_path)) {
    std::fprintf(stderr, "cesluaworkerd: socket path too long\n");
    ::close(fd);
    return -1;
  }
  std::strncpy(a.sun_path, path, sizeof(a.sun_path) - 1);
  if (::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) < 0) {
    std::perror("cesluaworkerd: connect");
    ::close(fd);
    return -1;
  }
  int flags = ::fcntl(fd, F_GETFL, 0);
  if (flags >= 0) ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
  return fd;
}

bool drop_privileges_if_root(const char* user_name) {
  if (::geteuid() != 0) return true;
  if (!user_name || user_name[0] == '\0') {
    std::fprintf(stderr, "cesluaworkerd: running as root with no drop-to-user; refusing\n");
    return false;
  }
  struct passwd* pw = ::getpwnam(user_name);
  if (!pw) {
    std::fprintf(stderr, "cesluaworkerd: unknown drop-to-user '%s'\n", user_name);
    return false;
  }
  if (::setgroups(0, nullptr) < 0 || ::setgid(pw->pw_gid) < 0 || ::setuid(pw->pw_uid) < 0) {
    std::perror("cesluaworkerd: privilege drop");
    return false;
  }
  return ::geteuid() != 0 && ::getegid() != 0;
}

}  // namespace cesluaworkerd

int main(int argc, char** argv) {
  using namespace cesluaworkerd;
  ::signal(SIGPIPE, SIG_IGN);
  // Ctrl+C, a terminal that closes, and systemd signal the whole group of
  // processes. The server ends its programs itself.
  ::signal(SIGHUP, SIG_IGN);
  ::signal(SIGINT, SIG_IGN);
  ::signal(SIGTERM, SIG_IGN);
  if (argc < 2) {
    std::fprintf(stderr,
                 "usage: %s <ipc-socket-path> [drop-to-user] [worker-alloc-max-bytes]"
                 " [report-ms] [slow-start-ms]\n",
                 argc > 0 ? argv[0] : "cesluaworkerd");
    return 2;
  }
  const char* sock_path = argv[1];
  const char* drop_user = argc >= 3 ? argv[2] : "";
  const auto number = [&](int i, uint64_t none) -> uint64_t {
    if (i >= argc) return none;
    char* end = nullptr;
    const unsigned long long v = std::strtoull(argv[i], &end, 10);
    return end != argv[i] && v > 0 ? v : none;
  };

  // Keep glibc to a single malloc arena to avoid 64 MiB virtual arena bloat.
  ::mallopt(M_ARENA_MAX, 1);

  int fd = connect_unix_socket(sock_path);
  if (fd < 0) return 1;

  // Map host-created 64-byte shared state file (<sock_path>.run) BEFORE dropping
  // privileges so the host watchdog can identify any hung isolate with 0 syscalls.
  std::atomic<uint64_t>* active_shm = nullptr;
  {
    std::string run_path = std::string(sock_path) + ".run";
    int rfd = ::open(run_path.c_str(), O_RDWR);
    if (rfd >= 0) {
      void* p = ::mmap(nullptr, 64, PROT_READ | PROT_WRITE, MAP_SHARED, rfd, 0);
      ::close(rfd);
      if (p != MAP_FAILED) active_shm = static_cast<std::atomic<uint64_t>*>(p);
    }
  }

  if (!drop_privileges_if_root(drop_user)) {
    if (active_shm) ::munmap(active_shm, 64);
    ::close(fd);
    return 1;
  }

  rlimit nofile{};
  nofile.rlim_cur = nofile.rlim_max = 64;
  ::setrlimit(RLIMIT_NOFILE, &nofile);

  struct sigaction prof{};
  prof.sa_handler = on_sigprof;
  prof.sa_flags = SA_RESTART;
  ::sigaction(SIGPROF, &prof, nullptr);
  itimerval every{};
  every.it_interval.tv_usec = every.it_value.tv_usec = kSliceCheckUs;
  ::setitimer(ITIMER_PROF, &every, nullptr);

  Worker w;
  w.sock_fd = fd;
  w.worker_alloc_max = static_cast<size_t>(number(3, 0));
  w.stats_interval_ns = number(4, kStatsIntervalMs) * 1'000'000ULL;
  w.slow_start_ns = number(5, kSlowStartMs) * 1'000'000ULL;
  w.active_inst_shm = active_shm;
  w.last_stats_ns = mono_now_ns();

  // Send TAG_WORKER_HELLO immediately.
  {
    std::vector<uint8_t> hello;
    put_u32(hello, 1u);  // protocol version 1
    put_u32(hello, static_cast<uint32_t>(::getpid()));
    w.enqueue_frame(0, TAG_WORKER_HELLO, 0, hello.data(), hello.size());
    w.flush_tx();
  }

  while (!w.socket_dead) {
    // Only step isolates that actually have queued work or active timers/sleep.
    std::vector<uint64_t> dueIds;
    for (const auto& [id, iso] : w.isolates) {
      if (iso->dead) continue;
      if (iso->hibernating || !iso->timers.empty() || !iso->chan_waiters.empty() ||
          !iso->ready.empty() || iso->conn_ready() || !iso->io_ready.empty() ||
          iso->l2call_ready() || iso->gossip_ready() ||
          !iso->think_q.empty() || (iso->recv_waiter && !iso->inbox.empty())) {
        dueIds.push_back(id);
      }
    }
    for (uint64_t id : dueIds) {
      auto it = w.isolates.find(id);
      if (it != w.isolates.end()) step_isolate(it->second.get());
      // Keep stats heartbeat and TX drain flowing even under heavy multi-isolate load.
      maybe_send_stats(w);
      if (!w.tx_q.empty()) w.flush_tx();
      if (w.socket_dead) break;
    }
    reap_dead_isolates(w);
    maybe_send_stats(w);
    w.flush_tx();
    if (w.socket_dead) break;

    pollfd pfd{};
    pfd.fd = w.sock_fd;
    pfd.events = POLLIN | (w.tx_q.empty() ? 0 : POLLOUT);
    int timeout_ms = compute_poll_timeout_ms(w);
    int pr = ::poll(&pfd, 1, timeout_ms);
    if (pr < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
      // Drain any remaining inbound bytes before exiting cleanly.
      if (pfd.revents & POLLIN) {
        read_socket_nonblocking(w);
        process_rx_frames(w);
      }
      break;
    }
    if (pfd.revents & POLLIN) {
      read_socket_nonblocking(w);
      process_rx_frames(w);
    }
    if (pfd.revents & POLLOUT) {
      w.flush_tx();
    }
  }

  // Clean shutdown: close all remaining isolates.
  for (auto& [id, iso] : w.isolates) {
    if (iso && iso->L) {
      ActiveGuard guard(iso.get());
      lua_close(iso->L);
      iso->L = nullptr;
    }
  }
  w.isolates.clear();
  if (w.active_inst_shm) {
    ::munmap(w.active_inst_shm, 64);
    w.active_inst_shm = nullptr;
  }
  ::close(w.sock_fd);
  return 0;
}
