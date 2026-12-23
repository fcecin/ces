#pragma once

#include <boost/filesystem/path.hpp>
#include <ces/types.h>
#include <chrono>
#include <map>
#include <minx/minx.h>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include <ces/account.h>
#include <ces/accounts.h>
#include <ces/asset.h>
#include <ces/assets.h>
#include <ces/alias.h>
#include <ces/aliases.h>
#include <ces/keyname.h>
#include <ces/keynames.h>
#include <ces/cesvm.h>
#include <ces/client.h>
#include <ces/clientasync.h>
#include <ces/feemult.h>
#include <ces/keys.h>
#include <ces/util/account_holds.h>
#include <ces/util/ctrlc.h>
#include <ces/util/metrics.h>
#include <ces/util/sync_call.h>
#include <ces/cesplex/meter.h>
#include <ces/l2/ledger_txn.h>
#include <functional>
#include <ces/cesplex/mux.h>   // CesPlexHost (CesServer implements it)
#include <ces/protocol.h>
#include <minx/bucketcache.h>
#include <cppsiphash/siphash.hpp>
#include <minx/rudp/rudp.h>

using namespace minx;

namespace ces {

// Forward declaration — defined in ces/cesplex/mux.h. CesServer holds
// a unique_ptr to one; the full type is only needed in server.cpp.
class CesPlex;
#ifdef CES_AGENT
namespace agent {
class ContentMonitor;
}
#endif

// Forward declaration — defined in ces/cesplex/session.h. A PendingL2Call
// bound to a client CALL verb holds one as its reply sink; the full type is
// only needed in server.cpp.
struct CesPlexRequest;

// L1 RAM is one uniform good: every ledger row's daily rent is its byte
// footprint times this one price. Fixed, not load-discounted -- rent tracks
// occupancy, which the throughput gauge can't see. Disk, compute RSS, and
// net-mem all derive from feeAsset, so they scale with it.
constexpr uint64_t MEMORY_PRICE = 10'000;   // raw credits per byte-day of RAM

// Row footprint (value + key + overhead), in bytes. Account 64 : Asset 256
// holds the 4x ratio. Alias is the resizable memory area, pinned at the most
// a fixed CES_* UDP op can carry (a whole-value CES_SET_ALIAS patch rides
// inside MINX's 1280-byte payload ceiling, like the gossip msg cap). Growing
// past it needs chunked RUDP.
constexpr uint64_t ACCOUNT_BYTES = 64;
constexpr uint64_t ASSET_BYTES   = 256;
constexpr uint64_t ALIAS_BYTES   = ALIAS_ENTRY_BYTES;

constexpr uint64_t BASE_FEE_ACCOUNT = ACCOUNT_BYTES * MEMORY_PRICE;   // 640,000
constexpr uint64_t BASE_FEE_ASSET   = ASSET_BYTES   * MEMORY_PRICE;   // 2,560,000
// Alias and key_name rent derive from feeAccount at their byte ratios
// (ALIAS_BYTES/ACCOUNT_BYTES = 16x, KEYNAME_BYTES/ACCOUNT_BYTES = 2x); neither
// is an independent price, so neither has a BASE_FEE_* constant or config
// knob. KEYNAME_BYTES: 32-byte key + 32-byte name in the forward store,
// doubled by the derived reverse index (normalized-name -> key).
constexpr uint64_t KEYNAME_BYTES = 128;
constexpr uint64_t BASE_FEE_TRANSACTION = 32'000;
// Query fee covers dedup + state write. The network share is billed
// separately (feeNetKiB*) and the bind contract removed the per-op
// envelope verify, leaving this well below feeTx.
constexpr uint64_t BASE_FEE_QUERY = 2'000;
// Gas-to-credits policy multiplier for CES_RUN_ASSET. The CESVM_COST_*
// constants (cesvm.h) price VM work uniformly at 1 gas unit = 0.1 ns of
// logic-strand time, so a run at multiplier m burns ~10*m credits per
// strand-ns. The anchor is the strand's opportunity cost — what the
// server earns settling instead: feeTx x measured transfer capacity
// (cesbench: ~80k TPS, ~12 us/transfer) ≈ 2.6 credits per strand-ns.
// m = 5 prices VM compute at ~19x that: enough margin that a
// strand-hogging program is a well-paying customer rather than a denial
// of service, while leaving the load discount (FeeKind::VMMult, which
// scales gasMult toward 1 on an idle server) a real 5:1 dynamic range.
// Ledger-touching syscalls bill their protocol fees separately
// (billCredits); this multiplier prices pure compute only.
constexpr uint64_t BASE_FEE_VM_MULT = 5;

// ---------------------------------------------------------------------------
// Default config values. Single source of truth: the CesConfig member
// initializers below, main.cpp's CLI option defaults, and the `ces --config`
// dumped template all read these constants, so the three cannot drift apart.
// 0/-1 sentinels ("off" / "derive at startup") are left as literals at their
// field; only real default values live here.
// ---------------------------------------------------------------------------
constexpr uint64_t DEFAULT_MIN_ACC         = 131072;
constexpr uint64_t DEFAULT_MAX_ACC         = 16777216;
constexpr uint64_t DEFAULT_MIN_ASSET       = 131072;
constexpr uint64_t DEFAULT_MAX_ASSET       = 16777216;
constexpr uint64_t DEFAULT_MIN_ALIAS       = 131072;
constexpr uint64_t DEFAULT_MAX_ALIAS       = 16777216;
constexpr uint64_t DEFAULT_MIN_KEYNAME     = 131072;
constexpr uint64_t DEFAULT_MAX_KEYNAME     = 16777216;
// A solution at this difficulty pays for a new account (static_assert in server.cpp).
constexpr uint8_t  DEFAULT_MIN_DIFF        = 11;
constexpr uint64_t DEFAULT_POW_DELAY       = 0;
// Seconds after the boot in which a ledger with an earlier run refuses each
// CES_NONCELESS time (CesServer::noncelessCutoffUs_). Two future drifts: the
// earlier run took times up to one drift after it stopped. 0 turns it off.
constexpr uint64_t DEFAULT_NONCELESS_DELAY =
  2 * CES_NONCELESS_FUTURE_DRIFT_US / 1000000;
// fee_discount_enabled: the fee multipliers follow the load gauges.
constexpr bool DEFAULT_FEE_DISCOUNT_ENABLED = true;
// compute_payout_factor, in basis points: 2x, the program gets what the
// network gets.
constexpr uint32_t DEFAULT_COMPUTE_PAYOUT_FACTOR_BP = 20000;
// builtin:mail and builtin:think.
constexpr uint16_t    DEFAULT_MAIL_RELAY_PORT        = 587;
constexpr uint64_t    DEFAULT_MAIL_MAX_ENCODED_BYTES = 20ull * 1024 * 1024;
constexpr const char* DEFAULT_THINK_BASE_URL         = "https://api.deepseek.com";
constexpr const char* DEFAULT_THINK_MODEL            = "deepseek-flash";
constexpr uint32_t    DEFAULT_THINK_MAX_OUT_TOKENS   = 8192;
constexpr uint32_t    DEFAULT_THINK_MAX_INPUT_BYTES  = 1024 * 1024;
constexpr uint32_t    DEFAULT_THINK_TIMEOUT_SECS     = 300;
constexpr uint32_t    DEFAULT_THINK_MAX_CONCURRENT   = 8;
constexpr uint16_t    DEFAULT_THINK_SUBSIDY_FLOOR_BP = 10000;
constexpr uint64_t DEFAULT_SPEND_SLOT_SIZE = 3600;
constexpr uint64_t DEFAULT_FLUSH_VALUE     = 0;          // 0 = flush every change
constexpr uint64_t DEFAULT_MAX_LOG_SIZE_GB = 100;
constexpr uint64_t DEFAULT_PEER_TARGET     = 500000000;  // 5 full credits; 0 = no peering
constexpr uint64_t DEFAULT_PEER_POW_INBOUND_RECIPROCATION_BPS = 0;
constexpr int      DEFAULT_PEER_MINER_INTERVAL_SECS  = 60;
constexpr uint32_t DEFAULT_PEER_GRIEF_BAN_THRESHOLD  = 20;      // grief points to ban
constexpr uint64_t DEFAULT_PEER_BAN_SECS             = 604800;  // 1 week. Post-decision
                                                               // only (does not affect the
                                                               // detector); a threshold-
                                                               // crossing peer is excluded
                                                               // regardless of intent, and
                                                               // removal-on-expiry + a large
                                                               // peer population make a long
                                                               // ban free, so set it long.
constexpr uint64_t PEER_GRIEF_DECAY_SECS             = 86400;   // 1 day to shed 1 grief
                                                               // point (forgiveness; never
                                                               // applied to a banned peer).
                                                               // Relaxed to the L2 timescale:
                                                               // a coalition griefs a
                                                               // withholder on the order of
                                                               // once an hour, so the decay
                                                               // must be slower than that for
                                                               // sustained grief to ban.
constexpr size_t   DEFAULT_MAX_PEERS                 = 100;     // peer-table size: peers
                                                               // persisted/exposed. In-mem
                                                               // hard cap is 3x for ban-
                                                               // tombstone headroom. Small
                                                               // values bound the candidate
                                                               // view (useful for testing).
constexpr uint64_t DEFAULT_MAX_PEER_RESERVE_DISTURBANCE = 100'000;
constexpr uint32_t DEFAULT_GOSSIP_FANOUT_DEGREE      = 6;
constexpr size_t   DEFAULT_PRESENCE_CACHE_SIZE       = 250'000;
constexpr const char* DEFAULT_WEB_BIND               = "127.0.0.1";
constexpr uint32_t DEFAULT_RPC_MAX_PENDING           = 1000;
constexpr size_t   DEFAULT_RPC_MAX_REQUEST_BYTES     = 64 * 1024;
constexpr size_t   DEFAULT_RPC_MAX_RESPONSE_BYTES    = 64 * 1024;
constexpr uint32_t DEFAULT_RPC_RESPONSE_TIMEOUT_MS   = 30000;
constexpr uint32_t DEFAULT_RPC_RUDP_BYTES_PER_SECOND = 0xFFFFFFFFu;
constexpr uint32_t DEFAULT_RPC_RUDP_BURST_BYTES      = 0xFFFFFFFFu;
// A Lua program of another server opens a channel for each visitor that it
// serves at one time, all from its one port. builtin:peer keeps two for each link.
constexpr size_t   DEFAULT_RPC_RUDP_MAX_CHANNELS_PER_PEER = 64;
constexpr int64_t  DEFAULT_RPC_RUDP_MAX_REORDER_BYTES = -1;   // -1 = library default
constexpr int64_t  DEFAULT_RPC_RUDP_MAX_REORDER_MSGS  = -1;   // -1 = library default
constexpr uint32_t DEFAULT_RPC_RUDP_CHANNEL_IDLE_SECS = 60;
constexpr uint64_t DEFAULT_EXT_FUNDING_PER_DAY       = 500'000'000;     // 5 credits
constexpr uint64_t DEFAULT_EXT_LOCAL_BUDGET          = 100'000'000'000; // 1000 credits
constexpr uint64_t DEFAULT_COMPUTE_PROCESS_MEM_MAX   = 268435456;       // 256 MB
constexpr uint64_t DEFAULT_COMPUTE_MICRO_MEM_MAX     = 8 * 1024 * 1024; // 8 MiB per micro isolate
constexpr uint32_t DEFAULT_COMPUTE_MICRO_QUANTUM_MS  = 50;              // 50 ms CPU dispatch slice
constexpr uint32_t DEFAULT_COMPUTE_CLIENT_POOL_SIZE  = 4;
constexpr const char* DEFAULT_COMPUTE_USER           = "cesluad";
constexpr uint64_t DEFAULT_AGENT_DAILY_TOKEN_BUDGET  = 2'000'000;
constexpr uint32_t DEFAULT_AGENT_MAX_SCAN_BYTES      = 262'144;
constexpr uint32_t DEFAULT_AGENT_CHUNK_BYTES         = 32'768;
constexpr uint32_t DEFAULT_AGENT_SCORE_THRESHOLD     = 700;
constexpr uint32_t DEFAULT_AGENT_QUARANTINE_TTL_HOURS = 168;

// The default of `threads`: half of the hardware threads less 2, and at least
// 1. The count is 0 when the system does not tell it.
constexpr int defaultTaskThreads(unsigned hardwareThreads) {
  const int n = static_cast<int>(hardwareThreads / 2) - 2;
  return n < 1 ? 1 : n;
}

struct CesConfig {

  boost::filesystem::path dataDir;
  minx::Hash serverPrivKey;
  KeyAlgo serverKeyAlgo = KeyAlgo::ED25519;
  std::string version;

  // What the ces program got at its start and CesServer itself does not use. The
  // live export writes it, so that a start with the exported file gives the same
  // server. serverKeyFile is empty when the key did not come from a file.
  std::string logLevel = "info";
  bool noPowEngine = false;
  bool cacheOnlyPow = false;
  std::string serverKeyFile;

  uint64_t minAcc = DEFAULT_MIN_ACC;
  uint64_t maxAcc = DEFAULT_MAX_ACC;
  uint8_t minDiff = DEFAULT_MIN_DIFF;
  uint64_t spendSlotSize = DEFAULT_SPEND_SLOT_SIZE;
  // pow_delay: the server refuses PoW until the boot plus this many seconds
  // (CesServer::minProveWorkTimestamp_).
  uint64_t powDelaySecs = DEFAULT_POW_DELAY;
  // See DEFAULT_NONCELESS_DELAY. 0 turns the restart cutoff off.
  uint64_t noncelessDelaySecs = DEFAULT_NONCELESS_DELAY;

  uint64_t minAsset = DEFAULT_MIN_ASSET;
  uint64_t maxAsset = DEFAULT_MAX_ASSET;
  uint64_t minAlias = DEFAULT_MIN_ALIAS;
  uint64_t maxAlias = DEFAULT_MAX_ALIAS;
  uint64_t minKeyName = DEFAULT_MIN_KEYNAME;
  uint64_t maxKeyName = DEFAULT_MAX_KEYNAME;

  // Runtime default is hardware_concurrency/2 - 2 (computed in main.cpp); this
  // is the floor used by direct construction (tests override it).
  int taskThreads = 1;
  uint64_t flushValue = DEFAULT_FLUSH_VALUE;
  uint64_t maxLogBytes = DEFAULT_MAX_LOG_SIZE_GB * 1024ULL * 1024 * 1024;
  size_t accountStoreBufferSize = 1 << 19;
  size_t assetStoreBufferSize = 1 << 19;

  uint64_t feeAccount = BASE_FEE_ACCOUNT;
  uint64_t feeAsset = BASE_FEE_ASSET;
  // (no feeAlias/feeKeyName knobs: alias + key_name rent derive from feeAccount
  // at their byte ratios -- see the BASE_FEE_* note above)
  uint64_t feeTx = BASE_FEE_TRANSACTION;
  uint64_t feeQuery = BASE_FEE_QUERY;
  uint64_t feeVmMult = BASE_FEE_VM_MULT;

  // Fee-discount system (see feemult.h). When true, the metrics pulse
  // refreshes a per-FeeKind multiplier from the relevant gauge bp; idle
  // server → fees subsidized → full free; saturated → full price. When
  // false, every multiplier is pinned to 10000 (full price always).
  // Tests set this false to keep static-fee assertions.
  bool feeDiscountEnabled = DEFAULT_FEE_DISCOUNT_ENABLED;

  size_t recvBuffersSize = MinxConfig::DEFAULT_RECV_BUFFERS_SIZE;

  uint64_t getFeeError() const { return feeQuery; }

  // Server identity (optional, e.g. "myserver.example.com:53830")
  // Used in PoW appData to declare this server's address to peers.
  // If empty, falls back to ":port".
  std::string serverName;

  // Public HTTP(S) web gateway origin serving this server (optional, e.g.
  // "https://ces.pubcom.org"). Exposed in CES_QUERY_SERVER_INFO as
  // "webGateway" and Lua ces.server_info() as "web_gateway".
  // The operator sets this value; clients must not treat it as verified.
  std::string webGateway;
  // The public keys of web gateways. A gateway pays for its visitors, and a visitor
  // can own the program. So a channel that one of these keys opens pays the network
  // price only, with no compute payout.
  std::vector<minx::Hash> gatewayKeys;

  // Peering
  struct PeerConfig {
    std::string pubKeyHex; // 64-char hex
    std::string address;   // host:port
  };
  uint64_t peerTarget = DEFAULT_PEER_TARGET;  // credit target on each peer (0 = no peering)
  // Inbound PoW reciprocation, basis points: outbound PoW we mine per inbound
  // PoW received. 0 = off. 10000 = 1:1. Outbound peers ignore it (use peerTarget).
  uint64_t peerPowInboundReciprocationBps = DEFAULT_PEER_POW_INBOUND_RECIPROCATION_BPS;
  int peerMinerIntervalSecs = DEFAULT_PEER_MINER_INTERVAL_SECS;
  // Grief/ban: an extension raises a peer's grief via ces.grief_peer; at the
  // threshold the C++ side bans it for peerBanSecs (hidden from ces.peers(),
  // refused at bind, not dialed, not re-added, no gossip to it, and no mining for
  // it unless it is pinned). 0 threshold disables the ban.
  uint32_t peerGriefBanThreshold = DEFAULT_PEER_GRIEF_BAN_THRESHOLD;
  uint64_t peerBanSecs = DEFAULT_PEER_BAN_SECS;
  // Peer-table size: peers persisted to disk and exposed to ces.peers(). The in-memory
  // hard cap is 3x this (ban-tombstone headroom). Small values bound each node's
  // candidate view, which is what makes larger-scale formation testable.
  size_t maxPeers = DEFAULT_MAX_PEERS;
  std::vector<PeerConfig> peers;

  // Max reserve (raw) one operation may spend at one peer. It caps each gossip
  // fan-out leg (each peer at min(our reserve there, this)); the unallocated
  // remainder reverts to the originator. Bounds a single op's upstream-reserve
  // reach. 0 = uncapped.
  uint64_t maxPeerReserveDisturbance = DEFAULT_MAX_PEER_RESERVE_DISTURBANCE;

  // Peers each gossip hop forwards to: a random subset of this size drawn from
  // the reachable peers we hold reserve with. 0 = forward to every peer.
  uint32_t gossipFanoutDegree = DEFAULT_GOSSIP_FANOUT_DEGREE;

  // Presence cache: max tracked client addresses for push (send()).
  size_t presenceCacheSize = DEFAULT_PRESENCE_CACHE_SIZE;

  // Autoexec key pattern: assets whose key matches this pattern
  // are parsed as signed CesRunAsset packets and executed on server boot.
  // Key layout: [8 zero bytes][8 AUTOEXEC_MAGIC bytes][8 account prefix][8 random]
  static constexpr uint64_t AUTOEXEC_KEY_MAGIC = ces::AUTOEXEC_KEY_MAGIC;

  // Scheduled runAsset (cron) settings
  size_t maxScheduledEntries = 1000000;
  static constexpr uint64_t CRON_TICK_INTERVAL_MS = 100; // 10 Hz
  static constexpr uint64_t CRON_TICK_DEADLINE_MS = 100; // max realtime per tick

  // Cesco admin console (Unix domain socket). Empty = disabled.
  std::string adminSocket;

  // Web dashboard — an HTTP admin UI embedded in the server, bound to
  // loopback only. There is NO authentication: reach it by SSH-tunneling
  // to the host. 0 = disabled (default). The bind address is loopback by
  // design (127.0.0.1); an operator who fronts it with their own auth
  // proxy can repoint it, and gets a warning if it isn't a loopback IP.
  uint16_t webPort = 0;
  std::string webBind = DEFAULT_WEB_BIND;
  // The web dashboard has NO authentication (see webadmin.h). Binding it to a
  // non-loopback address is refused unless this is explicitly set true -- the
  // operator must acknowledge exposing a no-auth credit/debit surface.
  bool webAllowPublic = false;

  // Dedicated MINX/RUDP port for the SYS_RPC syscall. This is a SECOND
  // Minx instance bound to a separate UDP port, held
  // inside CesServer for deployment convenience. It carries no CES
  // protocol traffic — only outbound (initially) RUDP streams.
  //
  //   0 = disabled (default). Minx is not constructed, no socket is
  //       bound, SYS_RPC returns CES_ERROR_DISABLED.
  //
  // When nonzero, CesServer::start() binds a second Minx on this UDP
  // port with a no-op listener. Inbound RUDP handshakes are rejected
  // at Rudp's ChannelAccept predicate (outbound only). Operators can
  // open or close this port independently from the CES protocol port
  // via firewall rules.
  uint16_t rpcPort = 0;

  // Test-only: when true AND rpcPort == 0, the rpc Minx socket is
  // bound on an OS-allocated free port instead of being treated as
  // "disabled." Production callers leave this false; tests set it
  // so they don't have to negotiate port collisions.
  bool rpcAutoPort = false;

  // --- SYS_RPC outbound flow control ---
  // Backpressure against buggy VM programs and slow peers. rpcMaxPending
  // caps concurrent in-flight outbound calls; queueRpc returns
  // CES_ERROR_QUEUE_FULL past this. rpcMaxRequestBytes /
  // rpcMaxResponseBytes cap the body size in either direction.
  // rpcResponseTimeoutMs arms an asio timer per session.
  uint32_t rpcMaxPending       = DEFAULT_RPC_MAX_PENDING;
  size_t   rpcMaxRequestBytes  = DEFAULT_RPC_MAX_REQUEST_BYTES;
  size_t   rpcMaxResponseBytes = DEFAULT_RPC_MAX_RESPONSE_BYTES;
  uint32_t rpcResponseTimeoutMs = DEFAULT_RPC_RESPONSE_TIMEOUT_MS;
  // SYS_L2_CALL: caps concurrent in-flight VM->L2 calls. queueL2Call returns
  // CES_ERROR_QUEUE_FULL past this, burning nothing.
  uint32_t l2MaxPending        = 4096;

  // Per-channel RUDP pacing advertised in the handshake. The effective
  // bucket is min(local, peer) per parameter. Defaults mean "unlimited"
  // (matches current behavior); operators who run adversarial SYS_RPC
  // workloads can clamp. 0xFFFFFFFFu == minx::RudpConfig::PER_CHANNEL_UNLIMITED.
  uint32_t rpcRudpBytesPerSecond = DEFAULT_RPC_RUDP_BYTES_PER_SECOND;
  uint32_t rpcRudpBurstBytes     = DEFAULT_RPC_RUDP_BURST_BYTES;

  // RUDP transport caps on the rpc_port. CES ships an opinion on
  // channels (DEFAULT_RPC_RUDP_MAX_CHANNELS_PER_PEER) and stays
  // passthrough on the two reorder buffers (-1 = keep the
  // minx::RudpConfig library default).
  size_t  rpcRudpMaxChannelsPerPeer         = DEFAULT_RPC_RUDP_MAX_CHANNELS_PER_PEER;
  int64_t rpcRudpMaxReorderBytesPerChannel  = DEFAULT_RPC_RUDP_MAX_REORDER_BYTES;
  int64_t rpcRudpMaxReorderMsgsPerChannel   = DEFAULT_RPC_RUDP_MAX_REORDER_MSGS;

  // rpc_port RUDP channel idle GC, in seconds: a channel with no traffic for
  // this long is dropped. A quiet `cesh dial` sends a probe each 20 s
  // (DialArgs::keepAlive), so its channel stays.
  uint32_t rpcRudpChannelIdleSecs           = DEFAULT_RPC_RUDP_CHANNEL_IDLE_SECS;

  // --- File storage feature (CesPlex builtin:file, v2) ---
  // Capacity cap of the user zones (/h/, /f/, /p/), not the switch of the
  // feature: the FileHandler exists when builtin:file is in cesplexMounts.
  // 0 = no user storage; /s/ is still served. A positive value is a hard ceiling
  // on store-wide total_bytes: CREATE is rejected with
  // CES_ERROR_STORE_FULL when the new file's size would push past
  // the cap. WRITE cannot extend files (size fixed at CREATE), so
  // CREATE is the single gate the cap enforces at.
  uint64_t cesFileStoreMaxBytes = 0;
  // Directory where bytes + sidecars live. Empty means
  // "<dataDir>/cesfilestore/". Operators can repoint for
  // bigger / faster / separately-provisioned storage.
  std::string cesFileStoreDir;
  // Read-only catalog of installable extensions (single .lua files). The
  // Extensions page lists these as available; Install copies one into /s/.
  // Empty disables the catalog (already-installed /s/ extensions still show).
  std::string cesExtensionsDir;
  // Extension funding budget: the global rate (raw credit units per day, over all
  // extensions and remotes) the server grants /s/ programs that call
  // ces.request_funds to spend at remotes. The discovery extension needs it.
  // 0 = off. Enforced here, never in Lua.
  uint64_t extFundingPerDay = DEFAULT_EXT_FUNDING_PER_DAY;
  // Local extension budget: raw credit units each /s/ program account is topped up
  // to (per extension) on boot and at daily maintenance. 0 = off (no auto top-up).
  uint64_t extLocalBudget = DEFAULT_EXT_LOCAL_BUDGET;
  // Three fee knobs mapping to the three physical costs of file
  // storage:
  //   feeFileRent  = retention (byte sitting on disk over time)
  //   feeFileWrite = networking + SSD write (per-KB, one-shot)
  //   feeFileRead  = networking + SSD read  (per-KB, one-shot)
  //
  // Defaults (resolved in CesServer ctor; a negative value means "derive", and
  // 0 is a price: free):
  //   feeFileRent  = feeAsset / 100 / 256 (disk 100x cheaper than
  //                   asset-cell RAM; the asset pays for its full
  //                   256 B cell, so per-byte-day of RAM is
  //                   feeAsset/256 and disk is /100 of that)
  //   feeFileWrite = 9 * feeFileRent    (the wear of the disk)
  //   feeFileRead  = feeFileRent / 8    (no wear)
  //
  // Write/read charges are ceil(bytes/1024) × fee. At defaults
  // feeAsset=2.56M → feeFileRent=100, feeFileWrite=900; a 1 MB
  // WRITE = 1024 × 900 = 921600 raw units. CREATE has no per-byte
  // cost — sparse allocation. Rent starts accruing, covered by the
  // signer's initial_deposit landing in file_balance.
  int64_t feeFileRent   = -1;  // credits per (byte × day) — retention
  int64_t feeFileWrite  = -1;  // credits per KB — WRITE I/O
  int64_t feeFileRead   = -1;  // credits per KB — READ I/O

  // --- RUDP-tier pricing. The server's own price per resource dimension
  //     the CesPlex bus measures, applied live each ChannelMeter tick in
  //     cesplexReportUsage — the bus reports raw counts, the server prices
  //     them here. The bus never carries these on the wire; pricing is the
  //     host's private concern, not part of the bind contract.
  //
  //   feeNetChannelSec    - per-second "channel is open" rate.
  //                         Pays for the supervisor + memory baseline
  //                         of holding a RUDP channel.
  //   feeNetMemByteDay    - per (byte x day) of RUDP buffer state
  //                         (reorder + send + ack caches).
  //   feeNetKiBSent       per KiB sent server to client.
  //   feeNetKiBReceived   per KiB received client to server.
  // Throughput is metered per KiB so the rate can sit below 1 raw/byte.
  //
  // 0 is a sentinel, not free: the CesServer constructor derives a non-zero
  // rate from the ledger anchors (floored to >= 1), so a live server always
  // meters and evicts. Setting 0 re-derives; it does not disable metering. An
  // explicit non-zero is honored. See the constructor for the anchors.
  uint64_t feeNetChannelSec   = 0;
  uint64_t feeNetMemByteDay   = 0;
  uint64_t feeNetKiBSent      = 0;
  uint64_t feeNetKiBReceived  = 0;

  // --- Compute feature (CesPlex builtin:compute) ---
  //
  // Master switch + hard caps for the L2 compute feature. The feature
  // is entirely disabled when
  // computeMaxInstances == 0 — the compute handler refuses to bind,
  // inbound /ces/compute/1 selects NACK, and the cesluad child binary
  // is never spawned.
  //
  // Bind-time prerequisites (all must hold for bind to succeed):
  //   1. computeMaxInstances > 0
  //   2. builtin:file is also registered in the CesPlex registry
  //      (compute uses the file handler's internals for owner-
  //      authority file ops on behalf of running programs).
  //   3. computeUser exists on the host system (a dedicated
  //      unprivileged uid each cesluad child drops to).
  uint32_t computeMaxInstances    = 0;   // 0 = feature OFF
  // computeMaxInstances is the whole admission story. It caps concurrent
  // child processes; worst-casing every instance at one saturated core +
  // computeProcessMemMax of RAM, it statically bounds both resources —
  // RAM = instances × mem-cap, CPU = instances cores. Size it to the host
  // (min of cores × factor and RAM ÷ mem-cap). No runtime load sampling:
  // measuring CPU load without chasing instant peaks or reinventing a load
  // monitor isn't worth it; a static process cap is simpler and safe.
  //
  // Per-process memory ceiling, enforced merciless + instant by the
  // child's RLIMIT_AS: the kernel denies any allocation past it, so a
  // runaway or malicious program can never OOM the host (OOM is an
  // instant, machine-wide attack vector the 60 s billing tick can't react
  // to in time). The program controls its own footprint, and instances ×
  // this value is the hard global bound on total L2-compute memory.
  //
  // No per-process CPU cap — CPU is a flow, billed (feeComputeCpuSec) and
  // shared by the scheduler; the process cap above is the CPU bound. No
  // pids cap — the sandbox exposes no fork/exec, so a child is one process.
  uint64_t computeProcessMemMax   = DEFAULT_COMPUTE_PROCESS_MEM_MAX;
  // Worker threads each Lua child uses for OUTBOUND verb-client calls
  // (ces.file_client / ces.compute_client): how many such round-trips can be in
  // flight concurrently before further ones queue. Bounds the child's blocking
  // pool; the main-port client pool (ces.ping / ces.remote_*) is fixed at 1
  // (one leased outbound port). Passed to the child on spawn; clamped [1, 64].
  uint32_t computeClientPoolSize  = DEFAULT_COMPUTE_CLIENT_POOL_SIZE;
  // Fee knobs for compute — credits per unit time / per byte.
  // Every non-zero on a tick is accumulated against the source file's
  // file_balance. A negative value means "derive" (CesServer ctor), and 0 is a
  // price: free. A slot is never free: 0 derives it too. The four knobs:
  //
  //   feeComputeSlotSec    — flat "slot is occupied" overhead, per
  //                          wall-clock second (pays for supervisor
  //                          state + the per-tick sidecar rewrite).
  //   feeComputeCpuSec     — full-core-second cost. Billed as
  //                          cpu_bp × feeComputeCpuSec / 10000 × sec.
  //                          A 100%-of-one-core second pays the full
  //                          amount; 25% pays a quarter, etc.
  //   feeComputeRssByteDay — RAM residency, credits per byte per day.
  //                          Billed as rss_bytes × rate × sec / 86400.
  //   feeComputeNetByte    — reserved for outbound APPLICATION bytes
  //                          (not yet wired).
  //
  // Defaults:
  //   feeComputeSlotSec    = feeAsset / 86400, floor 1
  //                          Tracking a running instance costs far
  //                          more than a single 64 B account — it's
  //                          a child process, a unix-domain socket,
  //                          a task_struct, supervisor bookkeeping.
  //                          "One asset-day of fixed overhead" is
  //                          the conservative minimum. ~296/sec.
  //   feeComputeRssByteDay = feeAsset / 256, floor 1
  //                          "RAM is RAM" — same per-byte-day as the
  //                          full asset cell. 100K/byte-day at stock.
  //   feeComputeCpuSec     = 5_000_000, floor 1
  //                          Full-core-second cost: 0.005 credits per
  //                          ns of a background core. Deliberately far
  //                          below the logic-strand VM lane (see
  //                          BASE_FEE_VM_MULT): compute cores are
  //                          fungible, the strand is the global lock.
  //                          At 10000 bp (full core) × 1 sec = 5M; at
  //                          500 bp (5% usage) × 1 sec = 250K.
  //
  // Orientation: a 1 MB idle service at stock fees pays roughly
  // ~72M (RAM) + ~18K (slot) per 60 s tick ≈ 104.9B/day
  // (≈ 4100 assets/day), dominated by RAM residency.
  int64_t feeComputeCpuSec     = -1;
  int64_t feeComputeRssByteDay = -1;
  int64_t feeComputeNetByte    = 0;
  int64_t feeComputeSlotSec    = -1;
  // Per-byte-second rate billed for ces.bucket_new() committed
  // capacity (max_entries × max_entry_bytes per bucket, summed across
  // all of an instance's buckets). Charged on the same supervisor
  // tick that bills slot/cpu/rss, against the source file's
  // file_balance. /s/ files are exempt (the file handler's debitBalance is a
  // no-op there). Negative = the price of a byte of RSS. It stays negative,
  // because that price is less than 1 raw for a second.
  int64_t feeBucketByteSec     = -1;
  // compute_payout_factor, in basis points (10000 = 1x). A channel that
  // ATTACHes to a compute instance over /ces/lua/1, or that dials it over
  // /ces/luarpc/1, costs its caller the network price times this factor. The
  // server keeps the network price, and the part above it goes to the account of
  // the program. A program in the server zone (/s/) gets no payout, and its
  // callers pay the network price only. The default, 20000 (2x), gives the
  // program what the network gets. 10000 charges the network price only. The
  // server clamps the value to 10000 .. kComputePayoutFactorMaxBp.
  uint32_t computePayoutFactorBp = DEFAULT_COMPUTE_PAYOUT_FACTOR_BP;
  static constexpr uint32_t kComputePayoutFactorMaxBp = 100'000'000;  // 10000x
  // Supervisor tick cadence in milliseconds. One tick does: /proc
  // sample (CPU delta + RSS) + accrued slot-fee debit + source-file
  // sidecar rewrite. 60 s is the production default — rare enough
  // that the sidecar rewrite is nearly free per instance, while
  // procfs sampling stays cheap and balance-drift stays bounded.
  // Tests override this to a short interval so they don't wait a
  // full minute for the first sample.
  uint32_t computeTickIntervalMs = 60000;
  // Per-instance scratch / IPC socket directory. Empty means
  // "<dataDir>/cescompute/". Operators can repoint for faster /
  // separately-provisioned storage.
  std::string cesComputeWorkDir;
  // Unix user that cesluad child processes drop to. Must exist on the
  // host. Bind fails if the user can't be resolved.
  std::string cesComputeUser = DEFAULT_COMPUTE_USER;
  // Path to the compute child binary. The CES CLI (src/ces/main.cpp)
  // auto-discovers `cesluajitd` next to /proc/self/exe when this is
  // empty, with bare-name PATH fallback — operators with the typical
  // sibling-binaries install don't need to set anything. Tests and
  // other in-process consumers (which don't go through main.cpp) get
  // the literal default `"cesluajitd"` and rely on PATH or override
  // explicitly. Absolute path → used directly. The original
  // `cescompmockd` stub is still built and kept for regression
  // testing of the plumbing itself (LAUNCH / KILL / inbox delivery)
  // without pulling Lua into the mix.
  std::string cesComputeChildBinary = "cesluajitd";
  // Sharded multi-isolate worker binary for micro-tier services (Phase 2).
  // Auto-discovered next to cesComputeChildBinary or /proc/self/exe when bare.
  std::string cesComputeWorkerBinary = "cesluaworkerd";
  // Target number of cesluaworkerd shard processes (0 = auto-scale lazily by
  // active micro isolate count up to clamp(hw/2, 2, 8)).
  uint32_t computeWorkerCount = 0;
  // Default per-isolate hard memory cap in bytes for micro-tier services
  // (enforced via LuaJIT custom allocator; per-service mem_max may clamp lower).
  uint64_t computeMicroMemMax = DEFAULT_COMPUTE_MICRO_MEM_MAX;
  // Per-dispatch wall-time CPU hook budget in ms for micro-tier isolates.
  uint32_t computeMicroQuantumMs = DEFAULT_COMPUTE_MICRO_QUANTUM_MS;
  // Pool-wide RAM budget in bytes for cgroup v2 memory.max, convex l2memBp_,
  // and >85% pressure LRU hibernation (0 = auto 50% of host MemTotal).
  uint64_t computeMemBudget = 0;
  // Pool-wide cgroup v2 CPU percentage ceiling across all cores (0 = uncapped).
  uint32_t computeCpuBudgetPct = 0;

#ifdef CES_MAIL
  // Outbound mail relay (ces.mail.send). Empty host => mail is logged + dropped.
  // Credentials ride AUTH LOGIN; keep them in an operator secrets file, never
  // committed. STARTTLS is used when the relay advertises it (see util/smtp.h).
  std::string mailRelayHost;
  uint16_t    mailRelayPort = DEFAULT_MAIL_RELAY_PORT;
  std::string mailFrom;
  std::string mailUser;
  std::string mailPass;

  // Outbound mail charging (builtin:mail / ces.mail.send). mailFeePerMB is the
  // raw units burned per megabyte of encoded (on-the-wire) message. With 0, only
  // the programs in /s/ can send.
  // mailMaxEncodedBytes caps one message's encoded size (default 20 MiB).
  uint64_t mailFeePerMB = 0;
  uint64_t mailMaxEncodedBytes = DEFAULT_MAIL_MAX_ENCODED_BYTES;
#endif  // CES_MAIL

  // builtin:think (text in, text out, through an OpenAI-format chat API).
  // thinkApiKeyFile names a file that holds the API key, so the key is not
  // in the config. The handler serves only when the key file is readable (in
  // a CES_THINK build) and thinkFeeIn and thinkFeeOut are not zero. Fees are
  // raw credit units per one million tokens. thinkReasoning turns the model's
  // reasoning on (slower and more output tokens). thinkMaxOutTokens is
  // max_tokens for every call and sizes the hold.
  std::string thinkBaseUrl = DEFAULT_THINK_BASE_URL;
  std::string thinkModel = DEFAULT_THINK_MODEL;
  std::string thinkApiKeyFile;
  bool        thinkReasoning = false;
  std::string thinkReasoningEffort;
  uint64_t    thinkFeeIn = 0;
  uint64_t    thinkFeeCachedIn = 0;
  uint64_t    thinkFeeOut = 0;
  uint32_t    thinkMaxOutTokens = DEFAULT_THINK_MAX_OUT_TOKENS;
  uint32_t    thinkMaxInputBytes = DEFAULT_THINK_MAX_INPUT_BYTES;
  // A ceiling on the context window told to callers, in tokens. The window
  // comes from the model API when it states one (thinkWindow); this lowers
  // it, or stands in for it when the API does not state one. 0 = no ceiling.
  uint32_t    thinkContextTokens = 0;
  uint32_t    thinkTimeoutSecs = DEFAULT_THINK_TIMEOUT_SECS;
  uint32_t    thinkMaxConcurrent = DEFAULT_THINK_MAX_CONCURRENT;
  // builtin:think global subsidy (util/heat_subsidy.h). The price multiplier
  // (basis points of the full price, as in feemult.h) cools to
  // thinkSubsidyFloorBp while nobody thinks, and heats back to 10000 with use.
  // The subsidy given over any window T is at most budget + T * budget / tau
  // (raw credit units). Off when the budget or tau is 0 or the floor is
  // 10000. The heat is saved in <data_dir>/think_subsidy.state.
  uint64_t    thinkSubsidyBudget = 0;
  uint64_t    thinkSubsidyTauSecs = 0;
  uint16_t    thinkSubsidyFloorBp = DEFAULT_THINK_SUBSIDY_FLOOR_BP;

  // --- Operator content-moderation agent (--agent build, [agent] table) ---
  // Runs in-process inside ces behind CES_AGENT with its own independent
  // ThinkHttpsBackend instance (completely separate from builtin:think), under
  // a daily token budget, sandboxing external media/AV extractors via execv +
  // RLIMIT subprocesses.
  struct AgentConfig {
    bool enabled = false;
    std::string action = "quarantine";         // report | quarantine | delete
    uint64_t dailyTokenBudget = DEFAULT_AGENT_DAILY_TOKEN_BUDGET;
    std::vector<std::string> zones = {"/h/", "/f/", "/p/"};
    uint32_t maxScanBytes = DEFAULT_AGENT_MAX_SCAN_BYTES;
    uint32_t chunkBytes = DEFAULT_AGENT_CHUNK_BYTES;
    uint32_t scoreThreshold = DEFAULT_AGENT_SCORE_THRESHOLD;
    bool visionEnabled = true;                 // set false for text-only model
    std::string baseUrl;                       // e.g. "http://127.0.0.1:8081/v1" (empty = Stage-0 only)
    std::string model;                         // e.g. "qwen4-35b-a3b-tablefree"
    std::string apiKeyFile;                    // optional for loopback http://
    bool reasoning = false;                    // default off for fast JSON verdicts
    std::string reasoningEffort;               // optional OpenAI/Gemini reasoning_effort
    uint32_t timeoutSecs = DEFAULT_THINK_TIMEOUT_SECS;
    std::string workDir;                       // default: <data_dir>/agent
    uint32_t quarantineTtlHours = DEFAULT_AGENT_QUARANTINE_TTL_HOURS;
  };
  AgentConfig agent;

  // --- Paid opaque-handle Lua decryption audit (builtin:audit, [audit]) ---
  // Fat-struct config with all audit knobs. An audit checks a file with the rules
  // and the model of the CES_AGENT moderator, or with the model of a mounted
  // builtin:think (CES_THINK build). With neither, the server refuses each audit
  // (AuditHandler::canCheck).
  struct AuditConfig {
    uint64_t flatFee = 1'000'000;
    uint64_t byteFee = 100;
    uint64_t llmSurcharge = 5'000'000;
    uint32_t maxScriptBytes = 16'384;
    uint32_t maxOps = 128;
    uint32_t maxSlices = 32;
    uint32_t maxHandles = 64;
    uint32_t maxSubmits = 1;
    uint32_t maxParamBytes = 256;
    uint32_t maxHandleBytes = 4u * 1024 * 1024;
    uint32_t maxTotalBytes = 16u * 1024 * 1024;
    uint32_t maxLuaInstructions = 200'000;
    uint32_t timeoutMs = 2'000;
    uint32_t maxConcurrent = 4;
    uint32_t reviewCacheMax = 4'096;
    uint32_t scoreThreshold = 700;
    std::string action = "quarantine";  // report | quarantine | delete
    std::vector<std::string> zones = {"/h/", "/f/", "/p/"};
    bool enableLlm = true;
    bool enableThinkFallback = true;
    bool visionEnabled = true;
    bool addSha256BlockOnFlag = true;
    std::string policyText;
  };
  AuditConfig audit;

  // L2 compute program UDP port range: [computePortBase, computePortBase
  // + computePortCount - 1]. Each launched child gets two ports that the
  // server allocates statically from this range: one for its outbound CES
  // client and one for its inbound CesPlex host (/ces/luarpc/1). The
  // child never picks its own (ephemeral) port: a firewalled L2 host opens
  // only known ports, and an OS-assigned egress port is neither reachable
  // nor configurable. The server owns the whole lifecycle — it tracks
  // which ports are free, assigns them at LAUNCH, hands them to the child in
  // the bootstrap frame, and frees them when the instance dies. Port
  // allocation is best-effort: a spent range leaves the instance with port
  // 0 (local-only), but the LAUNCH still succeeds — the instance stays
  // reachable via the server's own rpc port (/ces/lua/1 relay).
  //
  // Base and count are independent of computeMaxInstances on purpose:
  // ports and instance slots are orthogonal resources. Size the range to
  // your firewall opening; a count below 2 x computeMaxInstances means
  // the instances past the range run local-only (no outbound network).
  //
  // computePortBase == 0 = no range: instances launch local-only — their
  // outbound network verbs (ces.remote_transfer / remote_account_read /
  // remote_cross_transfer) fail cleanly with "networking disabled" rather
  // than binding an unreachable ephemeral port. When set, open [base,
  // base + count - 1]/udp at the firewall to match.
  uint16_t computePortBase  = 0;
  uint16_t computePortCount = 0;

  // --- /s/ extensions ---
  // Each name in `extensions` is the basename of a Lua program the
  // operator dropped into <storeDir>/s/ (e.g. "dice" → /s/dice.lua).
  // /s/ is operator-controlled at the disk level — fileHandler's
  // startup reconcile auto-generates sidecars for any files the
  // operator placed there. At boot, CesServer::launchExtensions
  // calls computeHandlerLaunchInternal("/s/<name>.lua") for each
  // entry: source missing → WRN, skip; otherwise one cesluajitd
  // instance is launched.
  // Requires: rpcPort > 0, cesplex builtin:file mounted with
  // cesFileStoreMaxBytes > 0, builtin:compute mounted with
  // computeMaxInstances > 0. If prereqs are missing the autolaunch
  // is skipped with a warning; the server otherwise runs fine.
  std::set<std::string> extensions;

  // --- CesPlex protocol mounts ---
  // The L2 bus (CesPlex) runs on the secondary port (rpcPort). Every
  // inbound RUDP channel does a bind handshake, which selects the protocol; the table
  // below says which protocol names are mounted, and which handler
  // each name resolves to.
  //
  // Key: protocol name (e.g. "/ces/file/1").
  // Value: target — "builtin:<name>" to bind to a statically-linked
  //   handler registered in the CesPlex registry.
  //
  // Empty map = CesPlex has no bindings; every inbound select is
  // NACK'd. This is the right default for a pure ledger deployment.
  std::map<std::string, std::string> cesplexMounts;
};

// No-op MinxListener for the dedicated RPC Minx (see rpcPort above).
// All MinxListener methods fall through to their empty defaults; this
// subclass exists only so the second Minx has an owner for its
// listener pointer.
class CesRpcListener : public minx::MinxListener {};

class CesServer;
struct MineResult;

// Defined in ces/l2/peer_handler.h; returned by _peerLinkTargets() for
// the /ces/peer/1 mesh reconcile.
struct PeerLinkTarget;

// builtin:peer / builtin:lua handlers, per-server objects owned by CesServer
// (defined in ces/l2/*.h, included only in server.cpp). Forward-declared so
// server.h does not pull the L2 handler headers into every consumer.
class PeerHandler;
class LuaHandler;
class FileHandler;
class ComputeHandler;
#ifdef CES_MAIL
class MailHandler;
#endif
class ThinkHandler;
class AuditHandler;

// Rudp::Listener for the rpc port. Owns the back-pointer to CesServer
// for onSend (forward to rpcMinx_) and onAccept (delegate to CesPlex
// for inbound channel handler factory).
class CesRpcRudpListener : public minx::Rudp::Listener {
public:
  explicit CesRpcRudpListener(CesServer* owner) : owner_(owner) {}
  void onSend(const minx::SockAddr& peer, const minx::Bytes& bytes) override;
  std::shared_ptr<minx::Rudp::ChannelHandler> onAccept(
      const minx::SockAddr& peer, uint32_t channelId) override;
private:
  CesServer* owner_;
};

// A factor in basis points as decimal text: 10000 is "1", 15000 is "1.5".
inline std::string basisPointsText(uint32_t bp) {
  std::string out = std::to_string(bp / 10000);
  if (const uint32_t frac = bp % 10000) {
    std::string d = std::to_string(10000 + frac).substr(1);
    d.erase(d.find_last_not_of('0') + 1);
    out += "." + d;
  }
  return out;
}

// Validate and normalize an optional web_gateway origin URL.
// Empty/whitespace-only input normalizes to "" and returns true.
// Non-empty input must be an http:// or https:// origin with no path, query,
// fragment, userinfo, ASCII control characters, or interior whitespace, and
// trimmed length <= 256. Scheme and host are lowercased and trailing '/'
// characters are stripped.
bool normalizeWebGateway(const std::string& raw, std::string& out,
                         std::string* err = nullptr);

class CesServer : public minx::MinxListener, public CesPlexHost {
  friend class CesRpcRudpListener;
  friend struct ServerLedgerTxn;   // L2 verb ledger transaction (server.cpp)
public:
  using ActiveAccount = Accounts::ActiveAccount;
  using ActiveAsset = Assets::ActiveAsset;

  CesServer(const CesConfig& config);
  virtual ~CesServer();

  uint16_t start(uint16_t serverPort = DEFAULT_PORT);
  void createPoWEngine(bool fullMem = true);
  bool isPoWEngineReady();
  void startPeerMiner();
  void stop(bool flushEvents = true);

  void pause();
  void resume();

  uint64_t getTxCount();

  virtual bool isConnected(const SockAddr& addr);
  virtual bool delegateProveWork(const SockAddr& addr,
                                 const MinxProveWork& msg);
  virtual void incomingInit(const SockAddr& addr, const MinxInit& msg);
  virtual void incomingMessage(const SockAddr& addr, const MinxMessage& msg);
  virtual void incomingGetInfo(const SockAddr& addr, const MinxGetInfo& msg);
  virtual void incomingInfo(const SockAddr& addr, const MinxInfo& msg);
  virtual void incomingProveWork(const SockAddr& addr, const MinxProveWork& msg,
                                 const int difficulty);
  virtual void incomingApplication(const SockAddr& addr, const uint8_t code,
                                   const minx::Bytes& data);

  // Send an unsolicited APPLICATION message to a connected client.
  // Looks up the client's address in the presence cache.
  // Returns true if the client was found and the message was sent.
  bool send(const HashPrefix& clientId, const minx::Bytes& data);

  // Like send() but with an explicit APPLICATION opcode byte.
  // Used by builtin:compute to push CES_APP_COMPUTE_MSG (0x81) to
  // program clients — the default overload sends as
  // MINX_APPLICATION_DEFAULT, which wouldn't route back to the
  // compute inbox on the receiving side.
  bool send(const HashPrefix& clientId, uint8_t code, const minx::Bytes& data);

  // Schedule a delayed runAsset. time_us=0 or past means next tick.
  // Cost is deducted from caller upfront. Returns CES_ERROR_QUEUE_FULL if
  // the scheduled-run queue is at capacity, CES_OK otherwise.
  // `allowance` is the per-run caller-debit cap the future run will see;
  // UINT64_MAX = no enforcement (the autoexec / cron-from-API default).
  // `aliasId` nonzero schedules an alias's inline program instead (assetId
  // ignored; the fired run boots the cell's code area with self = 0 and
  // programOwner = the cell's owner).
  // `allowanceLeft` takes the place of `allowance` (see VmRunRequest).
  uint8_t scheduleRun(const HashPrefix& callerPrefix, const minx::Hash& assetId,
                      uint64_t budget, uint64_t allowance,
                      const ces::Bytes& input,
                      uint64_t time_us, bool prepaid = false,
                      uint32_t aliasId = 0,
                      uint64_t invokeKind = INVOKE_SCHEDULED,
                      std::shared_ptr<uint64_t> allowanceLeft = nullptr);

  // Fee-free credit move used to escrow an L2 call: the payer's `value` burn
  // into the bottomless self-account (Sync, returns success, blocks on the
  // logic strand). Settlement mints self -> payee or refunds self -> payer.
  bool l2TransferSync(const minx::Hash& from, const minx::Hash& to,
                      uint64_t amount);

  // Client CALL-verb entry into the same L2-call machinery. Called on
  // rpcTaskIO_ by a handler's verb dispatcher: applies backpressure, burns
  // payer -> self (escrow), mints the callId, and posts drainL2Call. The reply
  // sink is the held request, and the call ends with its connection. Returns
  // CES_OK once escrowed (response is then deferred to completeL2Call), or an
  // error to answer synchronously (nothing burned).
  uint8_t enqueueChannelL2Call(CesPlexHandler* handler, const minx::Hash& payer,
                               uint64_t value, ces::Bytes blob,
                               std::shared_ptr<CesPlexRequest> replyCtx);

  // No L2 call can start: too many are in flight, or the server stops. The calls
  // of VM runs have their own count: they pay nothing while they wait, so they
  // must not take the places of the calls over connections, which do.
  bool l2CallsFull(bool fromVm) const {
    const auto& pending = fromVm ? l2PendingVm_ : l2PendingCount_;
    return !receiving_.load() || pending.load() >= cfg_.l2MaxPending;
  }
  // The server stops: settle every L2 call in flight, while the logic strand and
  // rpcTaskIO_ still run. A started call pays its program, and the others are
  // refunded.
  void endL2Calls();

  uint8_t crossTransfer(const minx::Hash& originKey,
                        const minx::Hash& destKey, uint64_t amount,
                        const std::string& destServer,
                        uint32_t providedNonce,
                        int64_t& outOriginBalance,
                        int64_t txFee = -1, int64_t errFee = -1);

  enum class TransferMode : uint8_t {
    Safe = 0,       // fail if dest not found
    Open = 1,       // auto-create dest if not found
    Payment = 2     // create payment account (negative balance)
  };

  uint8_t transfer(const minx::Hash& originKey, const minx::Hash& destKey,
                   uint64_t amount, TransferMode mode,
                   uint8_t paymentDays,
                   uint32_t providedNonce, int64_t& outOriginBalance,
                   int64_t txFee = -1, int64_t rentFee = -1,
                   int64_t errFee = -1);

  uint8_t bulkTransfer(const minx::Hash& originKey,
                       const std::vector<BulkTransferItem>& items,
                       uint32_t providedNonce, int64_t& outOriginBalance,
                       uint8_t& outSuccessfulCount, int64_t txFee = -1,
                       int64_t rentFee = -1, int64_t errFee = -1);

  uint8_t queryAccount(const minx::Hash& originKey, const HashPrefix& queryId,
                       uint8_t items, uint32_t providedNonce,
                       int64_t& outOriginBalance,
                       std::vector<AccountEntry>& outResults,
                       int64_t queryFee = -1, int64_t errFee = -1);

  void unsignedQueryAccount(const HashPrefix& queryId, int64_t& outBalance,
                            uint32_t& outNonce, HashPrefix& outLastXferDest,
                            uint64_t& outLastXferAmount,
                            uint32_t& outLastXferTime, uint32_t& outAliasId);
  void unsignedQueryAccount(const HashPrefix& queryId, int64_t& outBalance,
                            uint32_t& outNonce, HashPrefix& outLastXferDest,
                            uint64_t& outLastXferAmount,
                            uint32_t& outLastXferTime) {
    uint32_t aliasId = 0;
    unsignedQueryAccount(queryId, outBalance, outNonce, outLastXferDest,
                         outLastXferAmount, outLastXferTime, aliasId);
  }

  uint8_t createAsset(const minx::Hash& originKey, const HashPrefix& ownerId,
                      const minx::Hash& assetId, const AssetData& content,
                      uint16_t balance, uint32_t providedNonce,
                      int64_t rentFee = -1, int64_t errFee = -1,
                      uint32_t price = 0);

  // Atomically create `count` account-owned cells at firstKey||0..count-1
  // (firstKey is prefix||0). Rejects the whole batch if any key exists.
  uint8_t createAssetRange(const minx::Hash& originKey, const HashPrefix& ownerId,
                           const minx::Hash& firstKey, uint32_t count,
                           uint16_t days, uint32_t providedNonce,
                           int64_t rentFee = -1, int64_t errFee = -1);

  uint8_t updateAsset(const minx::Hash& originKey, const minx::Hash& assetId,
                      const HashPrefix& newOwnerId, const AssetData& content,
                      uint32_t price, uint32_t providedNonce,
                      int64_t updateFee = -1, int64_t errFee = -1);

  uint8_t updateAssetMeta(const minx::Hash& originKey,
                          const minx::Hash& assetId,
                          const HashPrefix& newOwnerId, uint32_t price,
                          uint32_t providedNonce, int64_t updateFee = -1,
                          int64_t errFee = -1);

  // Owner-only toggle of the asset's owner-pays (auto-fund) bit. Preserves days
  // and the other flags; charges feeTx. Allowed on immutable assets (the seal
  // is content-only).
  uint8_t setAssetOwnerPays(const minx::Hash& originKey,
                            const minx::Hash& assetId, bool ownerPays,
                            uint32_t providedNonce, int64_t fee = -1,
                            int64_t errFee = -1);

  uint8_t updateAssetFast(const minx::Hash& originKey,
                          const minx::Hash& assetId, const AssetData& content,
                          uint32_t providedNonce, int64_t fastUpdateFee = -1,
                          int64_t errFee = -1);

  uint8_t fundAsset(const minx::Hash& originKey, const minx::Hash& assetId,
                    uint16_t balance, uint32_t providedNonce,
                    int64_t fundFee = -1, int64_t rentFee = -1,
                    int64_t errFee = -1);

  uint8_t buyAsset(const minx::Hash& originKey, const minx::Hash& assetId,
                   uint64_t priceLimit, uint32_t providedNonce,
                   int64_t buyFee = -1, int64_t errFee = -1);

  // Alias ops: a dependable, account-owned 1 KiB sidecar (local/aliases.md).
  // setAlias patches bytes into an alias's value image at offset. aliasId 0
  // targets the origin's own alias: with no live alias it allocates a fresh
  // id (zeroed image), otherwise it patches in place (the id is stable across
  // patches; delete to drop or rotate it). A nonzero aliasId targets any
  // alias the origin owns or edits; an editor may write content only
  // (ALIAS_PATCH_MIN_EDITOR), an owner everything but the server-set owner
  // field (ALIAS_PATCH_MIN_OWNER). Out-of-bounds or under-floor patches
  // reject whole. Charges the signer one day at the feeAlias rate.
  // deleteAlias erases the origin's own alias and clears the account link;
  // queryAlias is a public read. All run on logicStrand_.
  uint8_t setAlias(const minx::Hash& originKey, uint32_t aliasId,
                   uint16_t offset, const ces::Bytes& bytes,
                   uint32_t providedNonce, uint32_t& outAliasId,
                   int64_t fee = -1, int64_t errFee = -1);

  uint8_t deleteAlias(const minx::Hash& originKey, uint32_t providedNonce,
                      int64_t errFee = -1);

  bool queryAlias(uint32_t aliasId, Alias& out);

  // key_names: the signer's own key IS the entry owner (originKey == the key).
  uint8_t registerKeyName(const minx::Hash& originKey, const ces::Bytes& name,
                          uint32_t providedNonce, int64_t errFee = -1);
  uint8_t clearKeyName(const minx::Hash& originKey, uint32_t providedNonce,
                       int64_t errFee = -1);
  bool queryKeyName(const minx::Hash& key, KeyNameData& outName);
  bool queryKeyNameByName(const ces::Bytes& name, minx::Hash& outKey);
  // The same lookup, paid by originKey. "Nobody has the name" is an answer too,
  // at the same price.
  uint8_t signedQueryKeyNameByName(const minx::Hash& originKey,
                                   const ces::Bytes& name,
                                   uint32_t providedNonce, bool& outFound,
                                   minx::Hash& outKey, int64_t queryFee = -1,
                                   int64_t errFee = -1);

  uint8_t giveAsset(const minx::Hash& originKey, const minx::Hash& assetId,
                    const HashPrefix& newOwnerId, uint32_t providedNonce,
                    int64_t giveFee = -1, int64_t errFee = -1);

  uint8_t queryAsset(const minx::Hash& originKey, const minx::Hash& assetId,
                     uint8_t items, uint32_t providedNonce,
                     std::vector<AssetEntry>& outResults, int64_t queryFee = -1,
                     int64_t errFee = -1);

  uint8_t queryServerInfo(const minx::Hash& originKey, uint32_t providedNonce,
                          int64_t& outOriginBalance,
                          std::vector<ServerInfoEntry>& outEntries,
                          int64_t queryFee = -1, int64_t errFee = -1);

  // The KV info of the mounted builtin `name` (the part after "builtin:" in
  // a mount target), at the price of a query. CES_ERROR_TARGET_NOT_FOUND
  // (at the error fee) when the server mounts no builtin of that name.
  uint8_t queryBuiltinInfo(const minx::Hash& originKey, uint32_t providedNonce,
                           const std::string& name, int64_t& outOriginBalance,
                           std::vector<ServerInfoEntry>& outEntries,
                           int64_t queryFee = -1, int64_t errFee = -1);

  void unsignedQueryAsset(const minx::Hash& assetId, HashPrefix& outOwner,
                          AssetData& outContent, uint16_t& outBalance,
                          uint32_t& outPrice);

  void liveSnapshot(std::function<void(bool ok, std::string msg)> cb = {});

  void _brr(const minx::Hash& accountKey, int64_t amount);
  void _burn(const minx::Hash& accountKey, int64_t amount);
  // Register a key_name for `key` directly (test hook; bypasses the signed op
  // and fee). Returns true on success.
  bool _registerKeyName(const minx::Hash& key, const std::string& name);
  // Operator wallet send: transfer `amount` from the server's own (bottomless)
  // account to `destKey`, creating dest if missing. Debits the server exactly
  // and credits dest — net totalCredits unchanged. The destination follows the
  // rules of a signed transfer: a payment account takes its own amount only,
  // which settles it. On an error nothing moves.
  uint8_t _walletSend(const minx::Hash& destKey, uint64_t amount);
  void _save();

  // Credits in circulation: the raw account tally minus the server's own
  // bottomless account, which is counted like any other account and
  // subtracted here so the core ledger class stays unaware of it.
  int64_t circulatingCredits() {
    return accounts_.getTotalCredits() -
           accounts_.get(serverKeyPair_.getPublicKeyAsHash()).balance();
  }
  int64_t _getTotalCredits() { return circulatingCredits(); }

  // Test hooks: an account's current balance / nonce (0 if absent). Read
  // accounts_ directly like circulatingCredits(); tests call them between ops,
  // never concurrently with logicStrand mutations.
  int64_t _balanceOf(const minx::Hash& key) {
    auto a = accounts_.get(Account::getMapKey(key));
    return a.exists() ? a.balance() : 0;
  }
  uint32_t _nonceOf(const minx::Hash& key) {
    auto a = accounts_.get(Account::getMapKey(key));
    return a.exists() ? a.nonce() : 0;
  }
  bool _accountExists(const minx::Hash& key) {
    return accounts_.get(Account::getMapKey(key)).exists();
  }
  uint32_t _aliasIdOf(const minx::Hash& key) {
    auto a = accounts_.get(Account::getMapKey(key));
    return a.exists() ? a.data().getAliasId() : 0;
  }
  // Force the id-generator's next-id (entry 0). Test-only: drives the allocator
  // to the wrap boundary or onto an occupied slot without minting 2^32 aliases.
  // Call on a quiescent logic strand (drain first).
  void _setAliasNextId(uint32_t next);

  void _runDailyMaintenance();

  // Test hooks for peer table. Production code reaches peer state through
  // the peer miner loop (probe + writeback). Tests that only care about
  // cross-transfer behavior — not reachability detection itself — use
  // these to skip the miner and set up a reachable outbound peer directly.
  void _markPeerReachable(const minx::Hash& ckey, const std::string& address);
  bool _isPeerReachable(const minx::Hash& ckey);

  // Test hook: how many settlement clients the server has, or how many of them
  // have work.
  size_t _settlementClientCount(bool busyOnly = false);

  // True iff `ckey` is currently in the peer table (membership, not
  // reachability). The /ces/peer/1 bind gate uses it.
  bool _isPeerByKey(const minx::Hash& ckey);

  // True when a peer at another address than `ep` has the key `ckey`, so what shows
  // that key at `ep` is not this peer. A signed request names its server by the first
  // 8 bytes of the key, so only those count.
  bool _isPeerElsewhere(const minx::Hash& ckey,
                        const boost::asio::ip::udp::endpoint& ep);

  // Reachable peers flattened into mesh targets for the /ces/peer/1
  // reconcile. dialable = resolved IP known and plex port advertised.
  // Unreachable peers are omitted (the reconcile drops their links).
  std::vector<PeerLinkTarget> _peerLinkTargets();

  // rpcRudp accessor for the peer-mesh dialer (server-to-server). Null
  // when the plex port is down. Used by builtin:peer to open outbound
  // channels on the server's own rpc Rudp.
  minx::Rudp* _rpcRudp() { return rpcRudp_.get(); }

  // This server's builtin handler instances, or null when the protocol is not
  // wired in [cesplex_mounts] (e.g. file is null unless /ces/file/1 is mounted;
  // file_store_max_bytes is only the metered cap, not the on/off switch).
  // Cross-handler callers reach them through these accessors.
  PeerHandler* peerHandler() { return peerHandler_.get(); }
  LuaHandler* luaHandler() { return luaHandler_.get(); }
  FileHandler* fileHandler() { return fileHandler_.get(); }
  ComputeHandler* computeHandler() { return computeHandler_.get(); }
#ifdef CES_MAIL
  MailHandler* mailHandler() { return mailHandler_.get(); }
#endif
  ThinkHandler* thinkHandler() { return thinkHandler_.get(); }
  AuditHandler* auditHandler() { return auditHandler_.get(); }
#ifdef CES_AGENT
  agent::ContentMonitor* contentMonitor() const {
    return contentMonitor_.load(std::memory_order_acquire);
  }
  void setContentMonitor(agent::ContentMonitor* mon) {
    contentMonitor_.store(mon, std::memory_order_release);
  }
#endif
  // Credits that calls in flight hold for accounts (util/account_holds.h).
  // The file store does not delete a file for exhaustion while a hold on its
  // program account covers the shortfall.
  AccountHolds& accountHolds() { return accountHolds_; }

  // Test hook: add a peer with a pre-resolved plex endpoint (simulates a
  // completed probe) without starting the peer miner. Drives the
  // /ces/peer/1 reconcile deterministically in tests.
  void _testAddPeerWithRpc(const minx::Hash& ckey,
                           const std::string& declaredAddr,
                           const boost::asio::ip::address& ip,
                           uint16_t rpcPort, bool outbound = true);

  // TEST-ONLY (`_`-prefixed). Marks an existing peer as fully reciprocated
  // (reserve held, inbound PoW proved, verified), as a completed mining cycle
  // would, so an in-process test drives the discovery/clusterer/coalition stack
  // without RandomX. No production path reaches this: real reciprocation comes
  // only from the peer miner.
  void _testCompletePeering(const minx::Hash& ckey, int64_t reserve,
                            uint64_t inboundPoW);

  // TEST-ONLY (`_`-prefixed). Mounts an arbitrary CesPlex handler object on
  // the live bus, for tests that exercise a non-core handler (e.g. echo).
  // This is NOT a production extension point: prod handlers are mounted only
  // by resolveBuiltin() in start() (the hardcoded builtin:<name> -> class
  // switch). Do not call this outside tests. Posts onto rpcTaskIO_ and blocks
  // (race-free vs live accepts); the handler must outlive the server. No-op
  // if the plex port is down.
  void _mountCesPlexHandler(const std::string& proto, CesPlexHandler* handler);

  // Test hook: post runAutoexec() onto logicStrand_ and block until done.
  // Production callers go through the one-shot boot post in start().
  void _runAutoexecSync();

  // Test hook: barrier on logicStrand_. Posts a no-op and blocks until it runs,
  // so every mutation posted earlier (e.g. _brr) has been applied. Deterministic
  // replacement for a timed settle. Caller MUST NOT run on logicStrand_.
  void _drainLogic();

  // Test hook: `f` as one logicStrand_ task, as a request does it. A test that changes
  // the ledger on its own thread races with the tasks that write the logs.
  template <class F> auto _onLogic(F&& f) {
    if (!running_) return f();
    return logicSync(std::forward<F>(f));
  }

  // Test hook: the clock that dates the transfers of the ledger, in seconds. It
  // runs on logicStrand_.
  void _testSetXferClock(std::function<uint32_t()> clock);

  // Test hooks: the record of the CES_NONCELESS signatures that the server
  // saw, at a time that the test gives, so a test can walk the clock through
  // its rotation.
  bool _dedupSeen(uint64_t sigHash, uint64_t epochNowUs) {
    return isDuplicateDedup(sigHash, epochNowUs);
  }
  void _dedupRecord(uint64_t sigHash, uint64_t epochNowUs) {
    recordDedup(sigHash, epochNowUs);
  }

  // Test hooks: the restart cutoff of CES_NONCELESS timestamps (see
  // noncelessCutoffUs_).
  uint64_t _noncelessCutoffUs() const { return noncelessCutoffUs_.load(); }
  void _setNoncelessCutoffUs(uint64_t us) { noncelessCutoffUs_.store(us); }

  // Test hook: the answer of the PoW spend table for a solution time, as for a
  // CES_UNSIGNED_QUERY_SOLUTION (a minx::MINX_SOLUTION_* value).
  int _queryPoW(uint64_t time, const minx::Hash& solution) {
    return minx_->queryPoW(time, solution);
  }
  // Test hook: put the PoW spend window where a boot at `epochSecs` puts it. Returns
  // the first second that it covers.
  uint64_t _testSpendWindowAt(uint64_t epochSecs) {
    return minx_->updatePoWSpendCache(epochSecs);
  }

  // Test hook: fire a scheduled (cron) VM run synchronously — build a
  // ScheduledRun, post it onto logicStrand_, and block until it completes.
  // Bypasses the cron timer so crash-recovery tests can drive the cron path
  // deterministically. Returns executeScheduledRun's result.
  bool _executeScheduledRunSync(const HashPrefix& callerPrefix,
                                const minx::Hash& assetId, uint64_t budget,
                                uint64_t allowance, const ces::Bytes& input);

  // Test hook: number of pending scheduled (cron) runs. Used to assert that a
  // VM abort rolls back a SYS_SCHEDULE enqueue.
  size_t _scheduledRunCount() const { return scheduledRuns_.size(); }

  // Test hook: one cron tick at the time `nowUs`. Returns how many runs it took.
  size_t _testCronTick(uint64_t nowUs);

  // Test hook: prime the presence cache (both directions) with a
  // (pubkey prefix, addr) pair. Normally presence is populated by
  // the server's signed-op dispatch; tests that just want to
  // receive unsolicited APPLICATION pushes (e.g. from a running
  // compute program) can bypass authentication with this.
  void _primePresence(const HashPrefix& prefix, const minx::SockAddr& addr);
  std::optional<minx::SockAddr> _presenceOf(const HashPrefix& key) const {
    return presence_.get(key);
  }
  size_t _presenceReverseSize() {
    std::lock_guard lk(presenceReverseMutex_);
    return presenceReverse_.size();
  }

  // Test hook: observe the UDP port the SYS_RPC Minx instance ended up
  // bound to. Non-zero after start() when cfg_.rpcPort was non-zero.
  uint16_t _rpcBoundPort() const { return rpcBoundPort_; }

  // ChannelMeter accessor — used by cesco for the `netbill`
  // command and by tests. Returns nullptr when the rpc port is
  // disabled (no rpcRudp_, no ChannelMeter).
  ChannelMeter* _channelMeter() { return channelMeter_.get(); }

  // ---------------------------------------------------------------------------
  // Dashboard / admin surface (web dashboard, cesco)
  // ---------------------------------------------------------------------------
  // Read-only, lock-free getters (atomics / set-once boot state).
  uint16_t _boundPort() const { return boundPort_; }
  uint16_t getTps() const { return tpsCurrent_.load(); }

  // Ledger-derived stats. The account/asset stores are logicStrand-only,
  // so these hop onto the strand and block the caller on a future. The
  // caller MUST NOT be the logic strand (the web/cesco threads aren't).
  struct AdminStats {
    int64_t  circulating = 0;  // credits in circulation (server-self excluded)
    uint64_t accounts = 0;
    uint64_t assets = 0;
    uint64_t aliases = 0;
    uint64_t txCount = 0;
  };
  AdminStats _adminStats();

  // Read-only account lookup (strand-hopped). `exists` distinguishes a
  // missing account from a zero-balance one.
  struct AdminAccount {
    bool exists = false;
    // The 8-byte map-key prefix is occupied, but by a DIFFERENT full key (the
    // stored 24-byte keyTail doesn't match the queried one) — a prefix
    // collision. The queried account does NOT exist; creating it would clash.
    bool prefixTaken = false;
    int64_t balance = 0;
    uint32_t nonce = 0;
    HashPrefix lastXferDest{};
    uint64_t lastXferAmount = 0;
    uint32_t lastXferTime = 0;
  };
  AdminAccount _adminQueryAccount(const minx::Hash& accountKey);

  // Read-only asset lookup (strand-hopped). Returns the raw 16-bit balance
  // word (days + flag bits); the dashboard masks/labels it.
  struct AdminAsset {
    bool exists = false;
    HashPrefix owner{};
    uint16_t balance = 0;
    uint32_t price = 0;
    AssetData content{};
  };
  AdminAsset _adminQueryAsset(const minx::Hash& assetId);

  // L2 file STAT for the dashboard's file lookup. Public/unsigned (no signer).
  // `enabled` is false when the file feature is off; `found` false when the
  // path has no file. Rolls rent forward like a real STAT (a rent-dead file
  // reports not-found).
  struct FileStat {
    bool enabled = false;
    bool found = false;
    std::array<uint8_t, 32> ownerPubkey{};
    uint64_t fileBalance = 0;
    uint64_t size = 0;
    uint64_t pricePerKb = 0;
    uint64_t createdUs = 0;
    uint64_t modifiedUs = 0;
  };
  FileStat _fileStat(const std::string& path);

  // Peer table, flattened for display. `inbound` is derived (the peer has
  // submitted PoW to us); `outbound` means we mine/settle to them.
  struct PeerInfo {
    minx::Hash ckey{};
    std::string declaredAddress;
    std::string resolvedIP;
    bool outbound = false;
    bool inbound = false;
    bool reachable = false;
    bool verified = false;
    int64_t ourBalanceThere = -1;
    uint64_t totalInboundPoW = 0;
    uint64_t totalOutboundPoW = 0;
    uint64_t lastInboundTime = 0;
    uint64_t lastCheckTime = 0;
    uint32_t pingFailures = 0;
    uint16_t rpcPort = 0;   // peer's CesPlex rpc port (0 = not yet probed)
    uint32_t grief = 0;         // L2-reported grief (ces.grief_peer)
    uint64_t bannedUntil = 0;   // unix seconds; 0 = not banned
  };
  // Author and fan out a gossip from this server (no client, no ticket).
  // Returns the amount actually used; the caller may refund budget minus that
  // (a program refunds it to its file_balance). When this server hosts `dest`,
  // the gossip ends here: `dest` gets `paid` (what the caller took for the budget,
  // 0 for a program in /s/), and all of the budget is used.
  uint64_t originateGossip(const ces::Bytes& msg, uint64_t budget,
                           const Hash& dest, uint64_t paid = 0);
  // Count of gossips received and processed (non-sink).
  uint64_t gossipReceivedCount() const {
    return gossipRecvCount_.load(std::memory_order_relaxed);
  }
  // Count of gossip sink events (dest was an entity hosted here).
  uint64_t gossipSinkCount() const {
    return gossipSinkCount_.load(std::memory_order_relaxed);
  }

  // Gossip sink registry: a `dest` matching a pubkey registered here is terminal
  // (handleGossip flushes the budget into it, no fan-out). Refcounted. Both run
  // on logicStrand_ (post from elsewhere) and the set is read there, so no lock.
  void registerSinkTarget(const minx::Hash& pubkey);
  void unregisterSinkTarget(const minx::Hash& pubkey);

  // Even split of `budget` over `caps` with redistribution of capped-off excess;
  // `pocket` takes the remainder. sum(alloc) + pocket == budget. Static so the
  // allocator can be unit-tested directly.
  static std::vector<uint64_t> splitCapped(uint64_t budget,
                                              const std::vector<uint64_t>& caps,
                                              uint64_t& pocket);

  std::vector<PeerInfo> _peerSnapshot();
  // Vostro balances: for each peer pubkey, the balance of THAT peer's account on
  // THIS server (what we owe them) — the other half of the nostro/vostro pair
  // (PeerInfo.ourBalanceThere is our reserve on them, what they owe us). Lives in
  // the ledger, not the peer table, so it's looked up on logicStrand_. Aligned
  // with `keys`; a peer with no local account reads 0.
  std::vector<int64_t> _peerVostroBalances(const std::vector<minx::Hash>& keys);

  // Add (or upgrade an existing entry to) an outbound peer — one we mine to
  // peerTarget and can cross-transfer through. Persists immediately so it
  // survives restart even if the miner hasn't ticked yet.
  // `pinned`: the operator chose this peer. False for a peer that an extension found.
  // Returns false when nothing was added: the peer is banned, or a new one has no
  // host:port address.
  bool _addOutboundPeer(const minx::Hash& ckey, const std::string& address,
                        bool pinned = true);
  // Remove a peer entirely. Returns true if an entry was erased.
  bool _removePeer(const minx::Hash& ckey);
  // The keys that the operator removed in the dashboard. ces.add_peer refuses them, so
  // no extension brings such a peer back. An add in the dashboard takes the key out.
  // peerdata.toml keeps them: the next savePeerData writes a change.
  void _setPeerRefused(const minx::Hash& ckey, bool refused);
  bool _isPeerRefused(const minx::Hash& ckey);

  // Raise a peer's grief by `amount` (called by extensions via ces.grief_peer).
  // At peerGriefBanThreshold the peer is banned for peerBanSecs. An expired ban is
  // reset here before the new grief is applied. Returns the resulting grief.
  uint32_t griefPeer(const minx::Hash& ckey, uint32_t amount);

  // Ban a peer immediately on conclusive evidence (bypasses the accumulating counter).
  void banPeer(const minx::Hash& ckey);

  // Sign `data` with the server key for a privileged /s/ extension (ces.serverSign).
  // The host applies a reserved domain tag and hashes, so the signed message is always
  // SHA256(tag || data): an extension attestation can never collide with another
  // server-key op, and a 32-byte payload cannot be a raw pre-image of one. The server
  // private key never leaves C++.
  Signature serverSign(const uint8_t* data, size_t len);

  // Test hooks: drive the inbound-PoW peer-table path (inboundCredit > 0) and set
  // the verified flag, so the address-claim policy (a verified address is sticky
  // against an unsigned inbound claim; unverified entries are freely overwritten)
  // can be unit-tested without real PoW + a live signed server-info exchange.
  void _upsertPeerForTest(const minx::Hash& ckey, const std::string& address,
                          uint64_t inboundCredit) {
    upsertPeer(ckey, address, inboundCredit, /*payback=*/false);
  }
  bool _setPeerVerifiedForTest(const minx::Hash& ckey, bool v) {
    std::lock_guard<std::mutex> lock(peerTableMutex_);
    for (auto& p : peerTable_)
      if (p.ckey == ckey) { p.verified = v; return true; }
    return false;
  }
  // Test hook: the ban of `ckey` is over, and its entry is still in the table.
  void _testEndBan(const minx::Hash& ckey) {
    std::lock_guard<std::mutex> lock(peerTableMutex_);
    for (auto& p : peerTable_)
      if (p.ckey == ckey && p.bannedUntil != 0) p.bannedUntil = 1;
  }
  // Test hook: count one packet of `addr` in the spam filter of the main port, as
  // MINX does. True when the block of `addr` has no budget left.
  bool _testCountSpam(const boost::asio::ip::address& addr) {
    return minx_->checkSpam(addr, /*alsoUpdate=*/true);
  }
  // Test hook: the server counts as one with a PoW engine, and none is built.
  void _testClaimPoWEngine() { testClaimPoWEngine_ = true; }

  // Runtime peer-credit target. Reading/writing goes through an atomic the
  // miner consults each cycle; setting it >0 starts the miner if it wasn't
  // already running (e.g. a server that booted with target 0). Note: this
  // is runtime-only — it does not rewrite the TOML, so it resets on restart.
  uint64_t _peerTarget() const { return peerTarget_.load(); }
  void _setPeerTarget(uint64_t target);
  size_t _maxPeers() const { return maxPeers_.load(); }
  void _setMaxPeers(size_t n);
  bool _peerMinerRunning() const { return peerMinerRunning_.load(); }
  // Peer miner heartbeat for the dashboard: unix seconds of the last completed
  // cycle (0 = never), and a cumulative cycle count.
  uint64_t _peerMinerLastCycle() const { return lastPeerMinerCycle_.load(); }
  uint64_t _peerMinerCycles() const { return peerMinerCycles_.load(); }
  // The loop of the miner ended: a stop, or a signal.
  bool _peerMinerEnded() const { return peerMinerEnded_.load(); }
  // Test hooks, before the miner starts: the wait for each answer of a peer, and
  // what takes the place of the RandomX search.
  using PeerMineFn = std::function<MineResult(
    const std::string& address, int difficulty,
    const std::map<std::string, std::string>& appData)>;
  void _testSetPeerRetryMs(int ms) { peerRetryMs_ = ms; }
  void _testSetPeerMine(PeerMineFn fn) { peerMine_ = std::move(fn); }
  // What the miner is doing RIGHT NOW: `mining` is true only while actually
  // computing a PoW solution (not merely looping/probing). When true, `peer`
  // and `difficulty` say where and at what target difficulty.
  struct PeerMinerActivity {
    bool mining = false;
    std::string peer;
    uint8_t difficulty = 0;
    uint64_t startSecs = 0;   // unix secs this solve began (0 = not mining)
    double hashRate = 0.0;    // smoothed H/s from completed solves (0 = unknown)
    uint64_t hashesTried = 0; // hashes tried so far in the current solve (live)
    uint64_t expectedHashes = 0; // 2^difficulty: mean hashes for one solution
  };
  PeerMinerActivity _peerMinerActivity() const {
    std::lock_guard<std::mutex> lock(peerMinerActivityMutex_);
    return {peerMinerMining_, peerMinerMiningPeer_, peerMinerMiningDiff_,
            peerMinerMiningStartSecs_, peerMinerHashRate_,
            peerMinerHashesTried_, peerMinerExpectedHashes_};
  }

  // Export the current effective server config (knobs, with the LIVE runtime
  // peer target) as a TOML config file written to <data_dir>/ces.toml — the
  // resolution to the "config is a boot snapshot but the dashboard mutates it"
  // paradox: change values live, then export and feed the file back on the
  // next boot. Deliberately excludes the peer table (own peerdata.toml) and
  // the hello banner (own hello.txt), which already persist themselves.
  // Returns the absolute path written, or empty string on failure.
  std::string _exportConfig(std::string* errReason = nullptr);

  // Set a runtime-editable config knob live (mutated on logicStrand_, where it
  // is read; the export reads cfg_ so the change persists on the next export).
  // Supported keys: fee_account, fee_asset, fee_tx, fee_query, fee_vm_mult,
  // fee_discount_enabled (0/1). Returns false for an unknown/non-editable key.
  bool _setConfigKnob(const std::string& key, uint64_t value);

  // Inspect a remote server by address. Runs a blocking CesClient handshake
  // on the CALLER's thread (never the logic strand) — discovers the peer's
  // pubkey + min-difficulty + reachability for free off the MINX handshake.
  // If `fetchPaidInfo` and we already hold a balance there, also pulls the
  // paid CES_QUERY_SERVER_INFO KV map (empty otherwise). This is how the
  // dashboard discovers a server before adding it as a peer.
  struct RemoteServerInfo {
    bool reachable = false;
    minx::Hash serverKey{};
    uint8_t minDifficulty = 0;
    std::vector<ServerInfoEntry> entries;  // paid KV info, may be empty
  };
  RemoteServerInfo _inspectRemoteServer(const std::string& address,
                                        bool fetchPaidInfo);

  // Mine `count` solutions on a remote server (our key is the beneficiary) —
  // the way to bootstrap a reserve balance on a server before peering with
  // it. Blocking, on the caller's thread; reuses the same path as the peer
  // miner. RandomX makes this slow, so callers run it off the I/O thread.
  struct RemoteMineResult {
    bool ok = false;
    uint64_t credit = 0;
    int status = 0;
    std::string error;
  };
  RemoteMineResult _mineRemoteServer(const std::string& address, int count);

  // Operator "hello" banner — a UTF-8 string served in CES_QUERY_SERVER_INFO
  // as the "hello" field. Capped at HELLO_MAX_BYTES of UTF-8, trimmed on a
  // codepoint boundary (never mid-sequence). Seeded at boot from
  // <dataDir>/hello.txt if present; the only other way it changes is the
  // dashboard's save (_setHello, which also rewrites the file).
  static constexpr size_t HELLO_MAX_BYTES = 160;
  std::string _getHello();
  // Normalize `raw` (strip trailing newlines, cap to HELLO_MAX_BYTES on a
  // codepoint boundary), write it to <dataDir>/hello.txt (creating the file
  // if absent), set it as the served hello, and return the normalized value.
  std::string _setHello(const std::string& raw);
  // Read <dataDir>/hello.txt and return its normalized contents (for the
  // dashboard's "load" button). Does NOT change the served hello; `existed`
  // reports whether the file was present.
  std::string _loadHelloFile(bool& existed);

  // ---- L2 handler support ----

  // ChannelMeter per-tick debit. Looks up the account
  // by `payerPfx`; if it exists AND has at least the charge,
  // debits and calls cb(true). Otherwise leaves the account alone
  // and calls cb(false) — the caller (ChannelMeter) responds by
  // closing the channel.
  //
  // The charge is `amount`. When `payeePfx` is not zero (a channel into a
  // compute instance), the charge is `amount` times compute_payout_factor,
  // and the part above `amount` goes to the payee's account if it exists.
  //
  // No nonce, no dedup — billing is server-authoritative and the
  // tick's idempotency comes from "we already advanced the gauges
  // and stored the new lastBilledAt". Posts to logicStrand, callback
  // hops to cbExecutor.
  void _l2DebitNetworkBill(
      const HashPrefix& payerPfx,
      const HashPrefix& payeePfx,
      uint64_t amount,
      std::function<void(bool ok)> cb,
      boost::asio::any_io_executor cbExecutor);

  // Name the program account `payeePfx` as the payee of the bus channel
  // (peer, channelId), for the compute payout. Called by builtin:lua when a
  // channel ATTACHes to an instance.
  void _l2SetChannelPayee(const minx::SockAddr& peer, uint32_t channelId,
                          const HashPrefix& payeePfx);

  // Asset-ownership check — looks up the asset at `assetId` and
  // returns whether it exists AND its owner prefix matches the
  // signer's pubkey prefix. Used by the file handler's /f/ zone
  // to gate CREATE. Read-only ledger access. Posts to logicStrand,
  // callback hops to cbExecutor.
  void _l2CheckAssetOwner(
      const minx::Hash& assetId,
      const ces::PublicKey& signer,
      std::function<void(bool isOwner)> cb,
      boost::asio::any_io_executor cbExecutor);

  // The /f/<fname>/ zone owner check: the signer owns the zone iff they own the
  // NAME `fname` in key_names (crypto-owned, unsquattable). This is the SOLE
  // gate -- no asset gate, so there is never a second, racing source of truth.
  void _l2CheckFZoneOwner(
      const std::string& fname,
      const ces::PublicKey& signer,
      std::function<void(bool isOwner)> cb,
      boost::asio::any_io_executor cbExecutor);

  // ---------------------------------------------------------------------------
  // Program-account primitives
  // ---------------------------------------------------------------------------
  //
  // Files in the L2 file store carry an associated "program account":
  // a regular ledger Account in accountStore_, identified by a 32B
  // ed25519 public key. This is the unified balance pool that compute
  // supervision, Lua-side ces.transfer / ces.authentic_asset_create, and
  // file handler fee collection all debit. Inbound transfers (anyone →
  // this account) work normally; the program can also sign outbound ops
  // with the account's private key (held in the sidecar).
  //
  // The keypair is allocated once at file CREATE and stored in the
  // sidecar (program_pubkey / program_privkey). All running instances of
  // the same source file share the same program account.

  // Atomically debit `amount` from the program account at `pubkey`
  // on logicStrand_. If the account doesn't exist or balance <
  // amount, calls cb(false, currentBalance) and the account is
  // unchanged. On success calls cb(true, newBalance). Used by
  // every server-mediated outbound flow (compute supervisor,
  // Lua transfers, file fee collection).
  void _l2DebitProgramAccount(
      const minx::Hash& pubkey,
      int64_t amount,
      std::function<void(bool ok, int64_t newBalance)> cb,
      boost::asio::any_io_executor cbExecutor);

  // SYNC-BLOCKING variants of program-account ops.
  //
  // The caller's thread is blocked on a std::future while the work
  // runs on logicStrand_. The strand sets the promise and returns;
  // the caller wakes up. **Caller MUST NOT be running on
  // logicStrand_** (would deadlock).
  //
  // Sync helper for callers that are not yet async (file handler
  // CREDIT/DEBIT, compute supervisor tick). Slated for removal once
  // those callers go fully async.
  struct ProgramAccountDebitResult {
    bool ok;
    int64_t newBalance;
  };
  ProgramAccountDebitResult _l2DebitProgramAccountSync(
      const minx::Hash& pubkey, int64_t amount);
  void _l2CreditProgramAccountSync(
      const minx::Hash& pubkey, int64_t amount);
  // Read-only balance query. Returns the account's balance, or 0 if
  // the account doesn't exist (collected by daily maintenance).
  int64_t _l2ProgramAccountBalanceSync(const minx::Hash& pubkey);

  // Test hook: register an L2-call handler under `name` (its discriminator =
  // first 8 bytes of sha256(name)) so a VM SYS_L2_CALL routes to it. Handlers
  // wired via [cesplex_mounts] register automatically in the mount loop; this
  // is for unit tests that mount a mock handler directly.
  void _testRegisterL2Handler(const std::string& name, CesPlexHandler* handler);

#ifdef CES_MAIL
  // Outbound email (send-only). ces.mail.send from an /s/ extension frames to
  // the compute handler, which calls mailDeliver on the CesPlex strand. The
  // default logs and drops; a production build wires an SMTP relay here, and
  // tests install a recording sink via _testSetMailSink.
  struct MailMessage {
    std::string to, subject, body;
    std::string attachmentName;   // empty = no attachment
    std::string attachmentData;
  };
  void mailDeliver(const MailMessage& m);
  // False when the mails that wait for the relay hold too much memory to add one
  // with `bytes` of text and attachment. Ask before the charge.
  bool mailHasRoom(uint64_t bytes) const;
  void _testSetMailSink(std::function<void(const MailMessage&)> sink);
  // Log the mails that the relay did not take, on the metrics pulse. The threads
  // that deliver do not log, because they can outlive the log.
  void logLostMails();

  // Charge (burn) `price` from `payer` for one outbound mail. Returns false if
  // the account can't cover it and leave `keep` (nothing is burned then). Blocking;
  // runs the check-and-burn atomically on the logic strand. No payee -- the fee
  // is destroyed (anti-spam), never credited.
  bool mailChargeSync(const minx::Hash& payer, uint64_t price, uint64_t keep = 0);
#endif  // CES_MAIL

  // Charge (burn) `price` from `payer` for builtin:audit. Returns false if the
  // account cannot cover it. Atomic on logicStrand_.
  bool auditChargeSync(const minx::Hash& payer, uint64_t price);
  // Refund `amount` back to `payer` on pre-work audit backend failure.
  void auditRefundSync(const minx::Hash& payer, uint64_t amount);
  // Read current balance for `payer` synchronously on logicStrand_ (0 if absent).
  int64_t auditBalanceSync(const minx::Hash& payer);

  // The L2 verb primitive: run `fn` as one atomic logicStrand_ task with a
  // LedgerTxn over the account/asset stores (dedup + debit + credit + reads).
  // Blocks until the task completes, and throws what `fn` throws. The caller
  // must not be on logicStrand_ (would deadlock); a verb makes at most one of
  // these per request.
  void _l2Transact(const std::function<void(LedgerTxn&)>& fn);
  // The log file of the accounts, with each change that _l2Transact made. The caller
  // must not be on logicStrand_.
  std::string accountLogPath();

  // Program-initiated transfer. Origin is the program's owner pubkey
  // (the program acts as its owner — same model as FileHandler::exec).
  // Mode = Open (auto-creates destination), CES_NONCELESS, standard
  // tx + rent fees out of origin's balance. Wraps transfer() onto
  // logicStrand_, hops back to cbExecutor with the result code and
  // origin's post-call balance.
  void _l2Transfer(
      const minx::Hash& originKey,
      const minx::Hash& destKey,
      uint64_t amount,
      std::function<void(uint8_t rc, int64_t newOriginBalance)> cb,
      boost::asio::any_io_executor cbExecutor);

  // Program-initiated cross-transfer (home server is the originator).
  // Wraps crossTransfer() onto logicStrand_ — debits origin here, credits
  // the vostro for `destServer`, settles to destKey on that peer. Hops back
  // to cbExecutor with the result code and origin's post-call balance.
  void _l2CrossTransfer(
      const minx::Hash& originKey,
      const minx::Hash& destKey,
      uint64_t amount,
      const std::string& destServer,
      std::function<void(uint8_t rc, int64_t newOriginBalance)> cb,
      boost::asio::any_io_executor cbExecutor);

  // Off-strand asset creation for in-process callers (e.g. L2 service
  // handlers running on rpcTaskIO_). Hops onto logicStrand_, runs the
  // generic createAsset (origin pays/authorizes; ownerId controls the
  // result; balance carries days + flag bits; NONCELESS), then posts
  // the result code to cbExecutor. The caller supplies the full
  // 210-byte content — the server attaches no meaning to its bytes.
  void createAssetAsync(
      const minx::Hash& originKey,
      const HashPrefix& ownerId,
      const minx::Hash& assetId,
      const AssetData& content,
      uint16_t balance,
      std::function<void(uint8_t rc)> cb,
      boost::asio::any_io_executor cbExecutor);

  // Unsigned account query. Reads balance + nonce + lastXfer* on
  // logicStrand_, hops back to cbExecutor with the fields. Used by
  // ces.account_read in cesluajitd; identical semantics to
  // unsignedQueryAccount but async-and-thread-hopped.
  void _l2QueryAccount(
      const minx::Hash& accountKey,
      std::function<void(int64_t balance, uint32_t nonce,
                         HashPrefix lastXferDest,
                         uint64_t lastXferAmount,
                         uint32_t lastXferTime)> cb,
      boost::asio::any_io_executor cbExecutor);

  // Resolve a pubkey to its key_name (the stored normalized/underscore form),
  // off the logic strand via the executor. Empty string if the key has none.
  void _l2QueryKeyName(
      const minx::Hash& key,
      std::function<void(const std::string& name)> cb,
      boost::asio::any_io_executor cbExecutor);

  // Synchronous L2 read helpers (hop to logicStrand_ via logicSync). Used by
  // ComputeHandler::resolveTarget for keyname -> pubkey and 1-hop ALIAS_OP_STRING
  // service redirects. Never call from logicStrand_.
  bool _l2QueryKeyNameByNameSync(const std::string& name, minx::Hash& outKey);
  bool _l2QueryAccountAliasStringSync(const minx::Hash& accountKey,
                                      std::string& outString);

  // ---- Extension funding rate gate. A token
  // bucket refilling at cfg_.extFundingPerDay raw units/day, capped at one day's
  // worth. The grant is the only thing bounding what /s/ programs spend at remotes
  // (the server account is bottomless), so it lives here, never in Lua.
  // extFundingGrant RESERVES up to `requested` (returns what it could reserve);
  // the caller does the remote transfer and either keeps it or extFundingRefunds
  // on failure. Thread-safe (own mutex) — called off logicStrand_.
  uint64_t extFundingGrant(uint64_t requested);
  void     extFundingRefund(uint64_t amount);
  uint64_t extFundingRemaining();              // live available, for the gauge
  uint64_t extFundingPerDay() const {          // live rate (boot value, or last set)
    std::lock_guard<std::mutex> lk(extFundingMu_); return extFundingRatePerDay_;
  }
  void     extFundingSetPerDay(uint64_t perDay);   // operator sets the rate

  // Local extension budget (raw units): each /s/ program account is topped up to
  // this on boot and daily. Live-settable from the dashboard.
  uint64_t extLocalBudget() const {
    return extLocalBudget_.load(std::memory_order_relaxed);
  }
  void     extLocalBudgetSet(uint64_t v) {
    extLocalBudget_.store(v, std::memory_order_relaxed);
  }

  // Extension panel push sink (webadmin's WebSocket lane). The compute handler
  // calls notifyExtPanelPush from rpcTaskIO with an unsolicited mene frame from
  // a /s/ extension; the registered handler must be thread-safe (webadmin posts
  // onto its own io_context). Unregistered = pushes dropped (pull still works).
  void setExtPanelPushHandler(
      std::function<void(const std::string& name, const std::string& frame)> h) {
    std::lock_guard<std::mutex> lk(extPanelPushMu_);
    extPanelPush_ = std::move(h);
  }
  void notifyExtPanelPush(const std::string& name, const std::string& frame) {
    std::function<void(const std::string&, const std::string&)> h;
    {
      std::lock_guard<std::mutex> lk(extPanelPushMu_);
      h = extPanelPush_;
    }
    if (h) h(name, frame);
  }

  // CesConfig accessor — the file handler needs the resolved
  // feeFile / fileMaxBytes / cesplexFileDir after start() has
  // defaulted them.
  const CesConfig& _config() const { return cfg_; }

  // Server keypair accessor — L2 handlers (file handler) sign
  // their responses with the server's key so clients can store
  // receipts that prove "the server committed this state at this
  // time." Cost covered by per-op fees.
  const ces::KeyPair& _serverKeyPair() const { return serverKeyPair_; }

  // CesPlexHost — CesServer hosts the L2 bus on its rpc port. It signs
  // bind replies / responses with its own key and prices the per-channel
  // resource usage the bus measures.
  const ces::KeyPair& cesplexSigningKey() const override {
    return serverKeyPair_;
  }
  // The bus measures; the server prices. Charges `payer` for this report's
  // resource usage at the live discounted feeNet* rates (with the compute
  // payout to `payee`, when not zero) and closes the channel if the payer
  // can't cover it. Defined in server.cpp.
  void cesplexReportUsage(const HashPrefix& payer, const HashPrefix& payee,
                          const minx::SockAddr& peer, uint32_t channelId,
                          const CesPlexUsage& usage) override;

  // Metering opt-out: the /ces/peer/1 mesh is never metered (both ends are
  // sovereign servers paying from their bottomless accounts). Every other
  // protocol is metered. Defined in server.cpp. (The peer-only access gate
  // lives in PeerHandler::serve, not here.)
  bool cesplexChannelMetered(const std::string& proto) override;
  // True while the connection that a call came over is still that connection. On
  // rpcTaskIO_, as the other access to rpcRudp_.
  bool channelAlive(const L2CallerChannel& c) const;
  // A connection ended, so its calls end (ComputeHandler::callerGone).
  void cesplexChannelClosed(const minx::SockAddr& peer, uint32_t channelId) override;

  // Price a CesPlexUsage tick at the live discounted feeNet* rates -> credits
  // (0 = free). Shared by cesplexReportUsage and the compute handler's
  // per-instance-endpoint billing.
  uint64_t priceNetUsage(const CesPlexUsage& usage) const;

  // Debit a pre-priced net bill to `payerPfx` on logicStrand_. Used by the
  // compute handler to bill a child's INBOUND luarpc usage to the caller. Pair
  // with priceNetUsage. `payeePfx` is the instance's program account, or zero for
  // no payout (see _l2DebitNetworkBill). `cb` runs on rpcTaskIO_, with false when
  // the payer is short.
  void debitNetworkBill(const HashPrefix& payerPfx, const HashPrefix& payeePfx,
                        uint64_t amount, std::function<void(bool ok)> cb = nullptr);

  // The rpcTaskIO executor — L2 handlers that need to post work onto
  // the CesPlex / handler strand (e.g. the compute supervisor tick,
  // file-deletion interlocks) fetch the executor through this hook.
  // Returns a default-constructed executor if the rpc port isn't up
  // (no secondary Minx running); handlers should check with .target()
  // or equality-against-default before posting.
  boost::asio::any_io_executor _rpcTaskIOExecutor() {
    if (!rpcMinx_) return boost::asio::any_io_executor{};
    return rpcTaskIO_.get_executor();
  }

  // Test hook: the executor of the task threads, which also run the logic
  // strand and the daily timer.
  boost::asio::any_io_executor _taskIOExecutor() { return taskIO_.get_executor(); }

  // Test hook: what the daily timer does when it fires, on the caller's thread.
  // Unlike _runDailyMaintenance, it does not wait for the file sweeps.
  void _fireDailyTimer() {
    boost::system::error_code ec;
    dailyTaskTick(ec);
  }

  // Test hook: if set, fires on logicStrand_ at the end of completeRpc
  // with the status code that would be handed to the followup VM
  // program's input. Lets tests observe async failures (timeout,
  // oversized response) without depending on a followup's side effects.
  std::function<void(uint8_t status)> _rpcCompletionObserver;

private:
  // Strand-only. `force` skips the cooldown. The daily pass writes no events, so
  // only its snapshot has it.
  bool doSnapshot(const char* reason, bool force = false);
  void logSnapshotResults();           // strand-only
  void _brrInner(const minx::Hash& accountKey, int64_t amount);
  void _burnInner(const minx::Hash& accountKey, int64_t amount);

  // A paid VM->L2 call in flight (SYS_L2_CALL). Built by the VmHost l2 sink,
  // buffered in executeVmRun, fired on commit as a drainL2Call post. The burn
  // already parked `value` in the self-account (undo-logged); settlement moves
  // it self->payee (delivered) or self->payer (refund).
  //
  // DURABILITY GAP (deliberate, documented, not yet closed): this record is
  // RAM-ONLY. It lives as a shared_ptr flowing drainL2Call -> completeL2Call
  // (and, once handed to builtin:compute, in ComputeHandler::pendingL2_) and is
  // never journaled. The two ledger LEGS it coordinates ARE persisted -- the
  // burn (committed atomically with the VM run) and the settle (its own
  // logicStrand mutation). What is not persisted is the in-flight INTENT
  // between them.
  //
  // Consequence of a HARD crash in the burn..settle window: on restart the burn
  // is recovered (payer debited; the self-account resets to its bottomless
  // baseline), but this record is gone, so no settle ever fires. The payer is
  // neither refunded nor served -- `value` is silently lost. Conservation still
  // holds (totalCredits_ recomputes from the loaded accounts and matches the
  // sum; nothing is minted), so this is a durability/fairness gap, NOT a ledger
  // integrity bug. It is bounded: only calls in-flight at the instant of a hard
  // crash. A call over a connection has no time limit, so it can be an old one.
  // A shutdown settles them (endL2Calls).
  //
  // To close it: make the pending set a persisted, transactional
  // logKV structure. The burn+enqueue already commit atomically; also durably
  // record {payerKey, value, target, deadline, callId}. On boot, recovery walks
  // the surviving entries and either re-dispatches them or refunds the payer
  // (treat unresolved-at-restart as a timeout) -- exactly-once across a crash.
  struct PendingL2Call {
    uint64_t callId = 0;
    CesPlexHandler* handler = nullptr;   // resolved at accept (stable ptr)
    minx::Hash payerKey;                 // burned account; the refund target
    uint64_t value = 0;                  // credits burned; settled on delivery
    ces::Bytes blob;                     // provider-ABI payload
    // Return sink: exactly one is set. A VM caller resolves through a followup
    // run; a client CALL verb resolves by responding on its held request.
    minx::Hash followupProgramKey;       // resolution run (0 = fire-and-forget)
    uint64_t followupBudget = 0;
    std::shared_ptr<uint64_t> allowanceLeft;   // see VmRunRequest
    uint32_t followupTag = 0;
    std::shared_ptr<CesPlexRequest> replyCtx;   // client CALL sink (null = VM)
    // The connection that the caller waits on, with the sink. The call ends with it.
    std::optional<L2CallerChannel> caller;
    // The reason of a refund (0 = the one of its outcome): the code of the
    // built-in that refused the call (e.g. the instance is gone), or of the
    // payee's account that cannot take the payment. The channel sink answers
    // with it.
    uint8_t refuseRc = 0;
    bool resolved = false;               // logic-strand-guarded idempotency
    bool fromVm = false;                 // counted in l2PendingVm_
  };
  struct PendingRpc;   // a SYS_RPC in flight, below

  // How executeVmRun wires the host of one run, on the wire or scheduled: the undo
  // log, and the side effects that wait for the commit.
  struct VmHostSetup {
    HashPrefix callerPrefix;
    HashPrefix programOwnerPrefix;
    // The account whose assets the run may write besides those of its
    // principal: the caller, who signed the run. A hook run has no signer, so
    // it is the principal there (empty for a gate and for foreign code).
    HashPrefix assetWriterPrefix;

    // Hook called before mutating an account. Empty = no undo tracking.
    std::function<void(const HashPrefix&)> saveAccountFn;
    // Hook called before mutating an asset. Empty = no undo tracking.
    std::function<void(const minx::Hash&)> saveAssetFn;
    // Hook called before mutating an alias. Empty = no undo tracking.
    std::function<void(uint32_t)> saveAliasFn;

    // Deferred side effects. Empty = side effect is discarded.
    std::function<void(const std::string&, uint16_t,
                       const uint8_t*, size_t)> sendUdpFn;
    // Invoked by VmHost::crossTransfer *after* it has pre-validated the peer,
    // checked settlement backpressure, and debited the caller + credited the
    // peer vostro via the undo log. executeVmRun buffers the dispatch and
    // fires it on commit, so an aborted VM cleanly rolls everything back. Both
    // run paths (wire and cron) go through executeVmRun, so both are atomic.
    // `peerKey` is the resolved peer public key (the settlement client key).
    std::function<void(const minx::Hash& dest, uint64_t amount,
                       const std::string& server,
                       const minx::Hash& peerKey)> crossTransferFn;

    // Invoked by VmHost::l2call after it resolves the discriminator, checks
    // backpressure, and burns `value` (caller -> self-account) via the undo
    // log. executeVmRun buffers the PendingL2Call and posts the drain on
    // commit, so an aborted VM rolls the burn back and never dispatches.
    // Empty = syscall disabled.
    std::function<void(PendingL2Call)> l2CallFn;

    // Invoked by VmHost::rpc after queueRpc took the call. executeVmRun sends it
    // on commit, so an aborted VM sends nothing. Empty = syscall disabled.
    std::function<void(std::shared_ptr<PendingRpc>)> rpcFn;

    // Invoked by SYS_SCHEDULE. Enqueues a future VM run paid by `callerPrefix`
    // and returns the schedule rc (CES_OK / QUEUE_FULL). executeVmRun records
    // the enqueue in the undo log so a VM abort rolls it back — an aborted run
    // must not leave a live scheduled run behind. Empty = syscall disabled.
    std::function<uint8_t(const minx::Hash& assetId, uint64_t budget,
                          uint64_t allowance, const ces::Bytes& input,
                          uint64_t time_us)> scheduleFn;

    // Invoked by SYS_SCHEDULE_ALIAS; same contract as scheduleFn with an
    // alias id target. Empty = syscall disabled.
    std::function<uint8_t(uint32_t aliasId, uint64_t budget,
                          uint64_t allowance, const ces::Bytes& input,
                          uint64_t time_us)> scheduleAliasFn;

    // Invoked by VmHost::creditDest when a transfer of a program credits an
    // account: lets executeVmRun record a deferred XFER_VM hook to fire after
    // the run commits (a program transfer cannot be gated; the hook is a
    // watch). `payer` is the account that the credits came from. Empty = no
    // hooks recorded.
    std::function<void(const HashPrefix& payer, const minx::Hash& dest,
                       uint64_t amount)> creditHookFn;

    // true = real signature verification; false = always return false.
    bool enableVerifySig = false;

    // Per-run cap on caller-account debits inside the VM (transfers, asset
    // purchases, protocol fees). UINT64_MAX = no enforcement. Both run paths
    // forward a per-run cap: the wire field on CES_RUN_ASSET, or the scheduled
    // run's carried-over allowance.
    uint64_t allowance = std::numeric_limits<uint64_t>::max();
  };

  // Production CesVMHost implementation. Defined in server.cpp; both VM
  // run paths (CES_RUN_ASSET dispatch and executeScheduledRun) construct
  // one inline as `VmHost vmHost(*this, setup);`, then assign callerKey /
  // selfAssetKey / programOwner / input before calling vm.execute().
  class VmHost;

  // CES_RUN_ASSET dispatch. Invoked on logicStrand_ after dispatchSigned
  // has verified the wire signature. Materializes the program asset,
  // opens an undo-log + deferred-effects context, runs the VM, and
  // commits or reverts. Factored out of the incomingMessage switch to
  // keep that function readable.
  void handleRunAsset(const CesRunAsset& req, const HashPrefix& originPrefix,
                      const SockAddr& addr, const MinxMessage& msg);

  // CES_RUN_ALIAS dispatch: public invocation of an ALIAS_OP_INLINE_PROGRAM
  // cell. Caller pays gas; the run gets self = 0 and programOwner = the
  // cell's owner (consented code). Same dedup/scheduling shape as
  // handleRunAsset.
  void handleRunAlias(const CesRunAlias& req, const HashPrefix& originPrefix,
                      const SockAddr& addr, const MinxMessage& msg);
  // What a wire run pays for its place in the schedule, on top of its budget: 0
  // for a run for now, else what a program pays with SYS_SCHEDULE.
  uint64_t schedulePlaceFee(uint64_t timeUs, uint32_t reqNonce) const;

  // CES_GOSSIP: sink-or-dedup, collect the sender's budget (leg 2), skim, fan
  // out, ack the charge (leg 1), deliver to local programs.
  void handleGossip(const CesGossip& req, const SockAddr& addr,
                    const MinxMessage& msg);

  // A planned fan-out: one re-signed gossip per leg carrying that leg's
  // allocation as its budget. `fanned` = sum of allocations.
  struct FanoutLeg { std::string address; minx::Hash key; uint64_t alloc; };
  struct FanoutPlan { std::vector<FanoutLeg> legs; uint64_t fanned = 0; };
  // Plan the fan-out of `budget` over a random gossipFanoutDegree subset of
  // reachable peers (!= exclude), each capped by reserve and disturbance.
  // Any-thread (peer table mutex). The unallocated remainder is not charged.
  FanoutPlan computeGossipFanout(uint64_t budget, const Hash& excludeKey);
  // Dispatch a planned fan-out via CesClientAsync, wiring the leg-1 credit
  // callbacks. MUST run on logicStrand_ (touches settlementClients_).
  void dispatchGossipFanout(const Hash& authorId, const Hash& msgId,
                            const Hash& dest, const ces::Bytes& msg,
                            const FanoutPlan& plan);
  // Deliver a gossip to local compute programs (on_gossip). Hops onto
  // rpcTaskIO_ (the compute supervisor thread). Called for received and
  // self-originated gossip, so local programs see this node's own messages.
  // `sender` is the last hop. Programs do not get the author, a claim that no
  // signature covers.
  void deliverGossipLocal(const Hash& sender, const Hash& msgId,
                          const Hash& dest, const ces::Bytes& msg);

  // NONCELESS resolution, shared by the two time-boxed escape-hatch ops
  // (CES_OPEN_TRANSFER and CES_RUN_ASSET). Validates the dedup time window +
  // replay, then resolves the server-assigned nonce into `outNonce`. A non-
  // NONCELESS reqNonce short-circuits to Proceed with outNonce = reqNonce.
  // Callers map the verdict to their own reply shape.
  //
  // Dedup is CHECK-ONLY here: on Proceed it returns the op's sig-hash in
  // `outSigHash` (0 for non-NONCELESS), and the caller must `recordDedup` it
  // ONLY after the op commits a ledger event. This keys dedup on the committed
  // event, not the request — a failed op records nothing and stays retryable.
  enum class NoncelessResult { Proceed, Stale, Duplicate };
  NoncelessResult resolveNonceless(uint64_t time, const Signature& sig,
                                   const HashPrefix& originPrefix,
                                   uint32_t reqNonce, uint32_t& outNonce,
                                   uint64_t& outSigHash);

  // The neutral VM-execution transaction core. Both run paths (CES_RUN_ASSET
  // dispatch and executeScheduledRun) call this with the gas budget already
  // debited from the caller. It owns the undo log, the deferred side effects,
  // VM execution, commit-or-revert, the refund of unused budget, and the
  // durability flush — so a scheduled run is atomic exactly like a wire run.
  // Each caller keeps only what genuinely differs: gas reservation (nonce vs
  // prepaid), program-not-found policy, and the after-step (signed reply vs
  // schedule followup).
  struct VmRunRequest {
    HashPrefix callerPrefix;
    minx::Hash callerKey;          // full pubkey, preloaded into VM io
    minx::Hash selfAssetKey;       // the program's own asset key
    HashPrefix programOwnerPrefix;
    ces::Bytes code;               // program bytecode
    ces::Bytes input;
    uint64_t   budget = 0;         // already debited from the caller
    uint64_t   allowance = std::numeric_limits<uint64_t>::max();
    // What a run leaves of its allowance is for the followups of its SYS_RPC and
    // SYS_L2_CALL. They share it, so that all of them together take no more than the
    // caller signed. Set for such a followup, in place of `allowance`.
    std::shared_ptr<uint64_t> allowanceLeft;
    uint64_t   gasMult = 0;        // discounted (wire) or raw (cron)
    bool       enableVerifySig = false;
    // Free gas that was NOT debited from anyone (the account-hook grant).
    // executeVmRun must then NOT refund the unused remainder to the caller,
    // which would mint. Undo-log rollback of the run's own effects is
    // unaffected. See runAccountHook.
    bool       freeBudget = false;
    // Preloaded into io[CESVM_IO_INVOKE_KIND] (a CesVMInvoke value): which
    // entry path started this run. Default INVOKE_DIRECT.
    uint64_t   invokeKind = INVOKE_DIRECT;
    // SYS_REFILL cap: max gas the run may draw from the caller account past
    // `budget` (0 = refill disabled). Used by account hooks.
    uint64_t   refillCeiling = 0;
  };
  struct VmRunResult {
    uint8_t    rcode = 0;
    uint64_t   vmError = 0;
    uint64_t   budgetUsed = 0;
    uint64_t   allowanceUsed = 0;
    ces::Bytes output;
  };
  VmRunResult executeVmRun(const VmRunRequest& req);

  // Run an account's CESVM trigger (account hook) on already-resolved code.
  // Runs on the free grant (minimum compute, CESVM_HOOK_GRANT_*) with the
  // hooked account as caller, allowance 0 (no caller spend), and an event
  // descriptor in io[INPUT]. `selfAssetKey` is the trigger asset for pointer
  // hooks or all-zero for inline code; `programOwnerPrefix` is the consenting
  // principal (the hooked account for inline / owned-trigger WATCHES; empty
  // for every GATE — purity — and for foreign immutable code). Returns true =
  // accept (clean TERM), false = reject (abort/fault/out-of-gas). Must run on
  // logicStrand_; callers must not hold an ActiveAccount/ActiveAsset handle
  // across it (the run may rehash the maps).
  bool runAccountHook(const minx::Hash& hookedKey, ces::Bytes code,
                      const minx::Hash& selfAssetKey,
                      const HashPrefix& programOwnerPrefix,
                      uint64_t invokeKind,
                      const minx::Hash& counterpartyKey, uint64_t amount,
                      int64_t balance, uint64_t refillCeiling);
  // Fire `accountKey`'s hook iff it exists, matches `wantOp`'s CLASS (gate or
  // watch, pointer or inline form), and the account is a real positive-balance
  // match for the key. Returns true = accept / no hook (proceed), false =
  // reject (GATE only; callers of a WATCH ignore the result). Read-only peek:
  // holds no ActiveAccount/alias handle across the run. Resolves the code
  // (trigger asset or inline area), refill ceiling, self, and principal.
  bool fireAccountHook(const minx::Hash& accountKey, uint16_t wantOp,
                       uint64_t invokeKind, const minx::Hash& counterpartyKey,
                       uint64_t amount);
  // The watches of a local payment that is made: the receiver's, above the dust
  // floor, then the payer's. A caller uses no ActiveAccount after it.
  void fireXferWatches(const minx::Hash& from, const minx::Hash& to,
                       uint64_t amount);
  // The account-hook free grant = MINIMUM COMPUTE at the live rates
  // (CESVM_HOOK_GRANT_*). Doubles as the inbound dust floor: a transfer worth
  // less than the cost of screening it fires no hook ("thanks for the money").
  // One quantity, so the grant a screen gets and the floor it must clear are
  // provably identical.
  uint64_t hookFreeGrant();
  // True when a program's transfer of `amount` to `dest` starts a watch there.
  // The run of that program pays the grant.
  bool creditFiresWatch(const minx::Hash& dest, uint64_t amount);
  // Re-entrancy guard: a hook never fires from inside a hook. logicStrand_-only,
  // so a plain bool suffices.
  bool inHook_ = false;

  CesConfig cfg_;

  std::unique_ptr<minx::Minx> minx_;
  // `ticket` with the name of `addr` as its low half. The name is a keyed hash of
  // `addr` and of the high half. A ticket names `addr` when this gives it back.
  // So the number that a server picks shows the address that it went to, as the
  // first sequence number of a TCP connection does (RFC 6528).
  uint64_t named(uint64_t ticket, const SockAddr& addr) const;
  bool overSpamBudget(const SockAddr& addr);
  siphash::Key ticketKey_{0, 0};   // random at boot
  IOContext netIO_, taskIO_;
  std::thread netIOThread_;
  std::vector<std::thread> taskIOThreads_;

  // Second Minx instance, bound to a dedicated UDP port for the SYS_RPC
  // syscall. Only constructed if cfg_.rpcPort != 0 — otherwise rpcMinx_
  // stays null and the whole RPC path is disabled. The listener is a
  // value member (always present, always no-op) so we don't need a
  // conditional pointer owning it. IO contexts and threads are likewise
  // always present but only `run()` when the second Minx is active.
  CesRpcListener rpcListener_;
  // Rudp::Listener for rpcRudp_ — value member (always present), bound
  // to the Rudp at construction. Forwards onSend to rpcMinx_ and
  // onAccept to cesplex_ when the latter is alive.
  CesRpcRudpListener rpcRudpListener_{this};
  std::unique_ptr<minx::Minx> rpcMinx_;
  IOContext rpcNetIO_, rpcTaskIO_;
  std::thread rpcNetIOThread_;
  std::thread rpcTaskIOThread_;
  uint16_t rpcBoundPort_ = 0;

  // RUDP transport layered on rpcMinx_'s EXTENSION lane. Drives
  // outbound SYS_RPC calls (inbound handshakes are accepted at the
  // Rudp level but drop at the session demux when no session is
  // registered for the (peer, channel_id) pair). All Rudp access is
  // serialized on rpcTaskIO_'s single thread: the extension handler
  // (which calls Rudp::onPacket), the tick timer (which calls
  // Rudp::tick), and any push() initiated by an RpcSession. Only
  // constructed when cfg_.rpcPort != 0 — otherwise stays null.
  std::unique_ptr<minx::Rudp> rpcRudp_;
  std::shared_ptr<boost::asio::steady_timer> rpcTickTimer_;

  // RUDP-tier billing. Constructed alongside rpcRudp_ when rpc_port is
  // enabled. Each tick it reports the byte/memory/age deltas of each channel,
  // and cesplexReportUsage prices them and debits the bound payer.
  std::unique_ptr<ChannelMeter> channelMeter_;

  // CesPlex — the L2 protocol multiplexer. Lives on rpcTaskIO_,
  // owns inbound-channel dispatch for the secondary port. Handed the
  // mount map from cfg_.cesplexMounts at ctor. Null only when
  // cfg_.rpcPort == 0 (no second Minx); otherwise constructed whenever the
  // plex port is up, even with an empty mount map (inbound binds then NACK).
  // All callbacks on rpcRudp_ that CesPlex installs run on rpcTaskIO_.
  //
  // Forward-declared: defined in ces/cesplex/mux.h — only included where
  // needed (server.cpp) to avoid pulling the rudp headers into every
  // consumer of server.h.
  std::unique_ptr<CesPlex> cesplex_;

  // builtin:peer / lua / file / compute handler instances, owned per-server.
  // Each is created only when its protocol is wired in [cesplex_mounts] (so any
  // may be null), mounted into cesplex_, destroyed on stop(). Per-server
  // objects (migrated off process-globals).
  std::unique_ptr<PeerHandler> peerHandler_;
  std::unique_ptr<LuaHandler> luaHandler_;
  std::unique_ptr<FileHandler> fileHandler_;
  std::unique_ptr<ComputeHandler> computeHandler_;
#ifdef CES_MAIL
  std::unique_ptr<MailHandler> mailHandler_;
#endif
  std::unique_ptr<ThinkHandler> thinkHandler_;
  std::unique_ptr<AuditHandler> auditHandler_;
#ifdef CES_AGENT
  std::atomic<agent::ContentMonitor*> contentMonitor_{nullptr};
#endif
  AccountHolds accountHolds_;

  // SYS_RPC dispatcher state. queueRpc runs on the logic strand
  // (validates the file, materializes request bytes); executeRpc runs
  // on rpcTaskIO_ (allocates a channel, constructs an RpcSession, which
  // binds it with the server key and sends the raw bytes); completeRpc
  // runs on the logic strand (writes response into the same file,
  // schedules the followup).
  std::atomic<size_t> rpcPendingCount_{0};

  // RpcSession holds per-call RudpStream + async state. Defined
  // out-of-line as a nested class in server.cpp — the header only
  // needs a forward declaration because all uses here are via
  // shared_ptr members, and the destructor of this class runs in
  // server.cpp where RpcSession is complete.
  class RpcSession;
  std::map<std::pair<minx::SockAddr, uint32_t>,
           std::shared_ptr<RpcSession>> rpcSessions_; // rpcTaskIO_ only

  // Host-callback entry point. Runs on the logic strand. Validates
  // the destination, the request file's auth + size, and materializes
  // the request bytes. The run counts the call, and posts it to rpcTaskIO_
  // when it commits. Returns CES_OK when the call can go out, error code
  // otherwise.
  struct PendingRpc {
    std::string host;                  // an IP address as text, no name
    uint16_t port = 0;
    minx::Hash fileHeadKey;            // the file — request source AND
                                       // response destination
    minx::Hash followupProgramKey;     // scheduled on completion
    minx::Hash selfAssetKey;           // running VM program's boot asset
    HashPrefix callerPrefix;           // account paying for the followup
    HashPrefix programOwnerPrefix{};   // owner of the boot asset
    uint64_t followupBudget = 0;
    std::shared_ptr<uint64_t> allowanceLeft;   // see VmRunRequest
    uint32_t followupInputTag = 0;

    // Filled in by queueRpc.
    // Just the raw request body: the signed bind handshake happens once
    // on the channel, so the body itself is unwrapped (the bound channel
    // authenticates the sender — no per-rpc envelope).
    ces::Bytes requestBody;
  };

  uint8_t queueRpc(PendingRpc& pending);
  void    executeRpc(std::shared_ptr<PendingRpc> pending);
  void    completeRpc(std::shared_ptr<PendingRpc> pending,
                       uint8_t errorCode,
                       ces::Bytes responseBody);

  // SYS_L2_CALL dispatcher trio (mirrors the RPC trio's threading). The
  // enqueue is deferred: the VmHost l2 sink buffers a PendingL2Call and
  // executeVmRun posts the drain on commit, so an aborted run rolls the burn
  // back and never dispatches. drainL2Call runs on rpcTaskIO_ (hand to the
  // built-in); completeL2Call on the logic strand (settle once, via a
  // self-account transfer). l2Registry_ maps the 8-byte discriminator
  // (sha256 of the built-in mount name, first 8 bytes, read big-endian) to
  // the mounted handler; built once in the mount loop. PendingL2Call is
  // declared above (VmHostSetup's l2 sink carries it).
  void    drainL2Call(std::shared_ptr<PendingL2Call> pending);
  void    completeL2Call(std::shared_ptr<PendingL2Call> pending,
                         L2CallOutcome outcome, const minx::Hash& payee,
                         const ces::Bytes& reply);

  std::unordered_map<uint64_t, CesPlexHandler*> l2Registry_;
  // Each mounted builtin by name (the part after "builtin:"), with the
  // protocols that it serves. Built with l2Registry_ in the mount loop and
  // installed on the logic strand, which reads both.
  struct MountedBuiltin {
    CesPlexHandler* handler = nullptr;
    std::vector<std::string> protos;
  };
  std::map<std::string, MountedBuiltin> builtins_;
  std::atomic<size_t> l2PendingCount_{0};   // the calls over connections
  std::atomic<size_t> l2PendingVm_{0};      // the calls of VM runs
  // Logic strand only. Programs keep records under these numbers, so a run starts
  // at the time in ms, above the last run. Lua writes up to 14 digits in full.
  uint64_t l2NextCallId_ = getMicrosSinceEpoch() / 1000;
#ifdef CES_MAIL
  std::function<void(const MailMessage&)> mailSink_;   // relay / test override
#endif

  boost::asio::strand<boost::asio::io_context::executor_type> logicStrand_;
  std::thread verifyPoWThread_;
  std::atomic<bool> receiving_{false};
  std::atomic<bool> running_{false};
  ces::WaitPoint stopping_;   // the threads that pause end their pause at stop()
  uint16_t boundPort_ = 0;
  std::atomic<bool> paused_{false};
  std::atomic<uint64_t> txCount_{0};

  KeyPair serverKeyPair_;

  // Extension funding token bucket (see extFundingGrant). ratePerDay_ is the live
  // rate (cfg_.extFundingPerDay copied at start, then operator-settable);
  // allowance_ in raw credit units; lastUs_ a steady-clock micros stamp. Mutex is
  // mutable so the const extFundingPerDay() accessor can lock.
  std::atomic<uint64_t> extLocalBudget_{0};   // seeded from cfg_.extLocalBudget at boot
  mutable std::mutex extFundingMu_;

  // Extension panel push sink (see setExtPanelPushHandler).
  std::mutex extPanelPushMu_;
  std::function<void(const std::string&, const std::string&)> extPanelPush_;
  uint64_t           extFundingRatePerDay_ = 0;
  double             extFundingAllowance_ = 0.0;
  int64_t            extFundingLastUs_ = 0;
  void               extFundingRefillLocked();   // refill; caller holds the mutex

  // Operator hello banner (see _getHello/_setHello). Guarded by its own
  // mutex: read on the logic strand by queryServerInfo, written by the
  // dashboard's web thread.
  std::mutex helloMutex_;
  std::string helloMessage_;
  void loadHelloFromFile();  // boot seed from <dataDir>/hello.txt

  std::atomic<uint64_t> lastTimePoWQueueSizeUpdated_ = 0;
  std::atomic<uint16_t> powQueueSize_ = 0;
  std::atomic<bool> testClaimPoWEngine_{false};   // _testClaimPoWEngine
  bool hasPoWEngine();

  // 1Hz metrics pulse. Drives every BucketGauge roll and every PointGauge
  // resample on a single shared timer (see metricsTick).
  BucketGauge<60>       tpsGauge_;
  BucketGauge<60>       l1cpuGauge_;     // strand busy_ns per second
  BucketGauge<60>       netRxTxGauge_;   // /proc/net/dev rx+tx delta per second
  std::atomic<uint16_t> tpsCurrent_{0};  // cached average for getters
  PointGauge            l1cpuBp_;
  PointGauge            l2cpuBp_;
  PointGauge            l1memacBp_;
  PointGauge            l1memasBp_;
  PointGauge            l2memBp_;
  PointGauge            netBp_;

  // Net sampler state (touched only on taskIO_ from metricsTick).
  uint64_t lastNetCumulative_      = 0;
  bool     lastNetCumulativeValid_ = false;
  double   netPeakBps_             = 0.0;

  // Per-FeeKind discount multiplier (basis points 0..10000). Refreshed
  // by metricsTick from the gauge each FeeKind is mapped to. Reads are
  // lock-free from any thread; the writer is the metrics tick.
  std::array<std::atomic<uint16_t>, kFeeKindCount> feeMult_;
  // The pins of _testSetFeeMult: bp + 1, or 0 for no pin.
  std::array<std::atomic<uint16_t>, kFeeKindCount> feeMultPin_{};

  std::shared_ptr<boost::asio::steady_timer> metricsTimer_;
  std::shared_ptr<boost::asio::system_timer> dailyTimer_;

  static constexpr uint64_t SNAPSHOT_COOLDOWN_SECS = 30;
  uint64_t lastSnapshotTime_ = 0; // epoch seconds, strand-only access

  Accounts accounts_;
  Assets assets_;
  Aliases aliases_;
  KeyNames keyNames_;

  // Scheduled (delayed) runAsset entries — RAM only, not persisted.
  struct ScheduledRun {
    HashPrefix callerPrefix;     // account that pays for gas
    minx::Hash assetId;          // program to run (aliasId == 0)
    uint64_t budget;             // gas budget
    uint64_t allowance =         // per-run caller-debit cap (default = none)
      std::numeric_limits<uint64_t>::max();
    ces::Bytes input;  // input data
    // true = budget already debited at submission (future-time wire
    // CES_RUN_ASSET); executeScheduledRun must not debit again.
    bool prepaid = false;
    // Discriminant: 0 = asset run (assetId is live); nonzero = run this
    // alias's inline program (assetId ignored; op re-checked at fire time).
    uint32_t aliasId = 0;
    // Invoke kind the fired run self-describes as (INVOKE_SCHEDULED for cron;
    // INVOKE_L2_RETURN and INVOKE_RPC_RETURN for the followup of a call).
    uint64_t invokeKind = INVOKE_SCHEDULED;
    std::shared_ptr<uint64_t> allowanceLeft;   // see VmRunRequest
  };
  // Map key: (timeUs, seq) tuple. `timeUs` sorts entries by their firing
  // deadline; `seq` is a monotonic tiebreaker so two runs scheduled for
  // the same microsecond preserve insertion order (FIFO within the slot).
  struct ScheduleKey {
    uint64_t timeUs;
    uint64_t seq;
    auto operator<=>(const ScheduleKey&) const = default;
  };
  std::map<ScheduleKey, ScheduledRun> scheduledRuns_;
  uint64_t scheduledSeq_ = 0;   // monotonic sequence for insertion order
  std::shared_ptr<boost::asio::steady_timer> cronTimer_;

  // scheduleRun's core, plus the inserted ScheduleKey so a VM transaction's
  // undo log can erase the enqueue on abort. scheduleRun() is the thin wrapper
  // that discards the key (for callers with no rollback context).
  uint8_t scheduleRunUndoable(const HashPrefix& callerPrefix,
                              const minx::Hash& assetId, uint64_t budget,
                              uint64_t allowance, const ces::Bytes& input,
                              uint64_t time_us, bool prepaid,
                              ScheduleKey& outKey, uint32_t aliasId = 0,
                              uint64_t invokeKind = INVOKE_SCHEDULED,
                              std::shared_ptr<uint64_t> allowanceLeft = nullptr);

  // Presence cache: tracks last known address of authenticated clients
  // for unsolicited push (send()). Updated by each signed op that applies.
  BucketCache<HashPrefix, SockAddr> presence_;

  // Gossip dedup record: who we charged for a msgId and how much (leg 2). A
  // retried copy from the same sender re-acks the same amount (idempotent
  // leg 1); a cycle copy from a different peer (never charged) acks 0.
  struct GossipCharge {
    HashPrefix sender{};
    uint64_t paid = 0;
  };
  // Gossip dedup: seen message-ids (first 8 bytes) -> charge record. Bounded:
  // two rotating buckets of this size each (~2x entries live across a flip),
  // ~6 MB total at this capacity. Never grows.
  static constexpr uint64_t GOSSIP_SEEN_CAPACITY = 65536;
  BucketCache<HashPrefix, GossipCharge> gossipSeen_{GOSSIP_SEEN_CAPACITY};
  std::atomic<uint64_t> gossipRecvCount_{0};
  std::atomic<uint64_t> gossipSinkCount_{0};
  // dest-prefix -> (full pubkey, refcount). logicStrand_-owned (see
  // registerSinkTarget). Seeded at construction with this server's own pubkey.
  std::unordered_map<HashPrefix, std::pair<minx::Hash, int>> localSinkKeys_;

  // Reverse of presence_: addr → HashPrefix. Populated alongside
  // presence_.put and used by CES_APP_COMPUTE_MSG dispatch to stamp
  // a real sender_pfx on inbound program-bound messages. Guarded
  // by its own mutex since incomingApplication fires on taskIO_
  // while the compute handler reads on rpcTaskIO_. Entries may
  // outlive the presence cache's rotations (stale addresses never
  // evict); lookups that matter are validated by checking
  // presence_.get(prefix) == addr before trusting the result.
  std::mutex presenceReverseMutex_;
  std::map<SockAddr, HashPrefix> presenceReverse_;
  // The server applied a signed request of `key` that came from `addr`.
  void notePresence(const HashPrefix& key, const SockAddr& addr);

  struct PendingReply {
    minx::SockAddr addr;
    minx::MinxMessage msg;
    std::chrono::steady_clock::time_point triggerTime;
  };

  std::mutex replyMutex_;
  std::deque<PendingReply> replyQueueFast_;
  std::deque<PendingReply> replyQueueSlow_;
  std::shared_ptr<boost::asio::steady_timer> replyTimer_;

  void checkPause();

  void replyStartTimer();
  void replyTick(const boost::system::error_code& ec);

  void tpsInc();
  void metricsTick(const boost::system::error_code& ec);
  void metricsStartTimer();
  // Body of one metrics tick. Always runs on taskIO_ — both the timer
  // and runMetricsTickOnce serialize through that executor.
  void metricsCompute();

  // /proc parsers used by metricsTick. Linux-only; plain ASCII files.
  double   readLoadAvg();        // /proc/loadavg field 1, or 0.0
  uint64_t readMemUsedBp();      // (MemTotal-MemAvailable)*10000/MemTotal
  uint64_t readNetCumulative();  // /proc/net/dev sum of rx+tx (skip lo:)

  // Wrap a strand-bound handler with chrono so its on-strand wall time
  // accumulates into l1cpuGauge_. This is the canonical way to enqueue
  // work on logicStrand_ from anywhere in CesServer; the alternative —
  // direct boost::asio::post(logicStrand_, ...) — is uninstrumented and
  // should be avoided except for the metrics path itself.
  //
  // Perf note: the wrapper captures [this, fn], so the composed handler is
  // larger than a bare post. Captures already near Boost.Asio's ~32 B
  // small-object buffer can tip over and heap-allocate per post (~100 ns).
  // Currently negligible (strand handlers do microseconds of real work). If a
  // profiler flags it, pool-allocate handler frames via
  // boost::asio::associated_allocator<Handler> rather than adding it now.
  // Logs a logic-handler exception (definition in server.cpp, where the log
  // macros live). noexcept: it is called from a catch and must not re-throw.
  void onLogicHandlerThrew(const char* what) noexcept;
  // Reports a logicSync on a task thread (definition in server.cpp).
  void logicSyncOnTaskThread() noexcept;

  // Every logicStrand_ task ends with this, so that no path can leave its
  // changes only in memory. flush_value batches the credits of the accounts. An
  // owner, a price, a cell or a name is worth more than the fee of its change.
  struct FlushAtEnd {
    CesServer& server;
    ~FlushAtEnd() {
      server.accounts_.checkFlush();
      server.assets_.flushLog();
      server.aliases_.flushLog();
      server.keyNames_.flushLog();
    }
  };

  template <class F>
  void postLogic(F&& f) {
    boost::asio::post(logicStrand_,
      [this, fn = std::forward<F>(f)]() mutable {
        auto t0 = std::chrono::steady_clock::now();
        // A logic handler must never let an exception escape: it would unwind the
        // strand out to runGuardedThread, which re-enters run() with no rollback
        // and no context. Catch, log, and drop the op; the strand keeps serving.
        // Ledger mutations are validate-then-mutate and the VM/hook path
        // self-reverts via its undo log, so a caught throw does not leave the
        // committed ledger inconsistent on the paths that mutate after validation.
        try {
          FlushAtEnd flush{*this};
          fn();
        } catch (const std::exception& e) {
          onLogicHandlerThrew(e.what());
        } catch (...) {
          onLogicHandlerThrew(nullptr);
        }
        auto dt = std::chrono::steady_clock::now() - t0;
        l1cpuGauge_.record(static_cast<uint64_t>(
          std::chrono::duration_cast<std::chrono::nanoseconds>(dt).count()));
      });
  }

  // Run `f` as one logicStrand_ task and wait for it (util/sync_call.h).
  // Returns f's result. A throw in f is logged as for any logic handler, and
  // then reaches the caller as the same exception, so the caller never waits
  // for ever. The caller must not be on logicStrand_ (that would deadlock).
  template <class F>
  auto logicSync(F&& f) {
    // logicStrand_ runs on the task threads. A task thread that waits for it
    // holds a thread that the strand can need: with one task thread, the wait
    // never ends.
    if (taskIO_.get_executor().running_in_this_thread()) logicSyncOnTaskThread();
    auto logged = [this, &f]() -> decltype(f()) {
      try {
        FlushAtEnd flush{*this};   // before the caller goes on
        return f();
      } catch (const std::exception& e) {
        onLogicHandlerThrew(e.what());
        throw;
      } catch (...) {
        onLogicHandlerThrew(nullptr);
        throw;
      }
    };
    auto [task, fut] = makeSyncTask(logged);
    postLogic(std::move(task));
    return fut.get();
  }

 public:
  // Gauge readouts (basis points, 0..10000). Readable from any thread.
  uint16_t getL1cpuBp() const  { return static_cast<uint16_t>(l1cpuBp_.load()); }
  uint16_t getL2cpuBp() const  { return static_cast<uint16_t>(l2cpuBp_.load()); }
  uint16_t getL1memacBp() const{ return static_cast<uint16_t>(l1memacBp_.load()); }
  uint16_t getL1memasBp() const{ return static_cast<uint16_t>(l1memasBp_.load()); }
  uint16_t getL2memBp() const  { return static_cast<uint16_t>(l2memBp_.load()); }
  uint16_t getNetBp() const    { return static_cast<uint16_t>(netBp_.load()); }

  // Test hook: raw strand busy-ns sum over the active 60s window.
  // bp truncates anything below ~6ms, so unit tests assert on this
  // directly to detect that postLogic instrumentation is wired.
  uint64_t getL1cpuBusyNs() const  { return l1cpuGauge_.sum(); }

  // Test hook: run the metrics readout/refresh once, synchronously.
  // Equivalent to one timer fire without rescheduling. Lets tests
  // exercise gauge → bp → multiplier wiring without sleeping.
  void runMetricsTickOnce();

  // Look up the discount multiplier (bp 0..10000) for a fee kind.
  // Pinned to 10000 when cfg_.feeDiscountEnabled is false.
  uint16_t getFeeMult(FeeKind k) const {
    const auto i = static_cast<std::size_t>(k);
    const uint16_t pin = feeMultPin_[i].load(std::memory_order_relaxed);
    return pin ? pin - 1 : feeMult_[i].load(std::memory_order_relaxed);
  }

  // Apply the discount: raw fee × FeeKind's multiplier / 10000. Use
  // this at every named-fee debit site instead of billing raw.
  uint64_t discountFee(FeeKind k, uint64_t raw) const {
    // 128-bit product: a raw fee above 2^64 / 10000 must not wrap. The bp is
    // at most 10000, so the result fits.
    const uint64_t bp = getFeeMult(k);
    return (raw == 0) ? 0
                      : static_cast<uint64_t>(static_cast<__uint128_t>(raw) * bp / 10000);
  }

  // The price of one second of an open channel. The discount does not bring it to
  // 0: the bill is what ends the channel of a payer with no credit, and the rpc
  // port takes no ticket.
  uint64_t channelSecPrice() const {
    return std::max<uint64_t>(1, discountFee(FeeKind::Net, cfg_.feeNetChannelSec));
  }

  // Test hook: pin the multiplier of one fee kind. The metrics pulse does not
  // change a pinned one.
  void _testSetFeeMult(FeeKind k, uint16_t bp) {
    feeMultPin_[static_cast<std::size_t>(k)].store(bp + 1, std::memory_order_relaxed);
  }

  // Convenience: resolveFee + flat discount in one. Prepay-days fees
  // use attenuatedFundCost separately; this is for one-shot op fees.
  int64_t discountedFlatFee(int64_t passedFee, int64_t defaultFee,
                            FeeKind k) const {
    int64_t f = resolveFee(passedFee, defaultFee);
    return static_cast<int64_t>(discountFee(k, static_cast<uint64_t>(f)));
  }

  // The fee of a refused request. Nothing stops a copy of a refused CES_NONCELESS
  // request, so that one is free, as a wrong number is.
  int64_t errorFee(uint32_t reqNonce) const {
    return reqNonce == CES_NONCELESS ? 0 : static_cast<int64_t>(cfg_.getFeeError());
  }

  // What a peer can take from this server's account there for one settlement,
  // above the amount: its transfer fee, and three days of rent for a receiver that
  // is new there. This server cannot see if it is new, so the sender of each
  // cross-transfer pays both, at the full price.
  uint64_t crossPeerCost() const {
    const __uint128_t cost = static_cast<__uint128_t>(cfg_.feeAccount) * 3 + cfg_.feeTx;
    return static_cast<uint64_t>(std::min<__uint128_t>(cost, BALANCE_MAX));
  }

  // Cost of prepaying `daysAdded` days of a per-day fee, given that
  // `daysAlreadyHeld` days are already on the cell. The discount
  // attenuates linearly to zero over kPrepaidDiscountWindowDays —
  // every day at distance D ≥ window from now is full price, every
  // day closer than that pays a blended (bp..10000) rate. Prevents
  // funding years of cheap rent during idle bp.
  uint64_t attenuatedFundCost(FeeKind k,
                              uint64_t feePerDay,
                              uint32_t daysAdded,
                              uint32_t daysAlreadyHeld) const;
 private:

  void dailyTaskTick(const boost::system::error_code& ec);
  void dailyTaskStartTimer();

  void cronTick(const boost::system::error_code& ec);
  // One turn for each run that is due at `now`. Returns how many it took.
  size_t runDueSchedules(uint64_t now);
  void cronStartTimer();
  bool executeScheduledRun(ScheduledRun& run); // returns false if account gone/broke
  void runAutoexec(); // scan assets for autoexec keys, execute on boot

  // One-shot at boot: force the server's own account to exactly the
  // TARGET balance. Deeply bottomless yet far below INT64_MAX, so
  // deposits and fee receipts can never overflow signed-int64 addition;
  // forcing (not just topping up) also heals a stale balance corrupted
  // by an older build. The server account is counted in the raw credit
  // tally like any other and subtracted out at the stat
  // (circulatingCredits()).
  // Strand-only access (called via post(logicStrand_, ...)).
  void topUpServerAccount();

  // One-shot at boot, after the asset store has loaded from disk and
  // the server account has been topped up. Unconditionally writes the
  // canonical bytecode for each shipped `/b/<name>` program over
  // whatever asset (if any) sits at sha256("/b/<name>"). The `/b/`
  // prefix is reserved by convention for server-deployed bytecode
  // programs — owner = server, content = current build's bytecode,
  // days = max, no flag bits, price = 0. Squat-resistant: a user who
  // races to register the well-known key before this build first ships
  // the program loses on the next boot. Idempotent across reboots.
  // Strand-only access.
  void deployBuiltinVmPrograms();

  // One-shot at boot, after CesPlex/file/compute handlers have all
  // bound: deploy any [extension] /s/<name>.lua sources to the file
  // store (if missing) and launch one cesluajitd instance of each.
  // Posted onto rpcTaskIO_ — the file deploy uses the
  // fileHandlerEnsureServerFile cross-handler primitive; the launch
  // uses computeHandlerLaunchInternal. Skipped silently if any
  // prereq is missing (compute disabled, file disabled, etc.).
  void launchExtensions();

  void reply(const SockAddr& addr, const MinxMessage& msg);

  template <typename ResT>
  void sendSignedReply(const SockAddr& addr, const MinxMessage& msg, ResT res);

  // True when the server gave the ticket of this message to `addr`. MINX asks no ticket
  // of a connected or a loopback address, so a request with no signature needs this.
  // Else a server takes the reply of another server as a query, and the two answer
  // each other for ever.
  bool ticketIsOf(const MinxMessage& msg, const SockAddr& addr) const {
    return msg.spassword == named(msg.spassword, addr);
  }

  template <typename ResT>
  void sendUnsignedReply(const SockAddr& addr, const MinxMessage& msg, ResT res);

  template <typename ReqT, typename Fn>
  void dispatchSigned(const SockAddr& addr, const MinxMessage& msg,
                      ReqT req, const Hash& keyField, Fn&& fn,
                      bool noncelessOk = false);

  int64_t resolveFee(int64_t passedFee, int64_t defaultFee) const;
  void checkAutoSnapshot();

  // -- Peer table --
  struct PeerEntry {
    minx::Hash ckey{};
    std::string declaredAddress;
    boost::asio::ip::address resolvedIP;
    // Full endpoint the peer miner resolved off-strand, so
    // getOrCreateSettlementClient never does a blocking getaddrinfo on the logic
    // strand. The peer file keeps it with `reachable`.
    boost::asio::ip::udp::endpoint resolvedEndpoint;
    bool resolvedEndpointValid = false;
    uint64_t totalInboundPoW = 0;
    // The part of totalInboundPoW that paid back our own work. We do not pay it
    // back again, or two servers never stop.
    uint64_t inboundPayback = 0;
    uint64_t totalOutboundPoW = 0;
    int64_t ourBalanceThere = -1;
    uint64_t lastInboundTime = 0;
    uint64_t lastCheckTime = 0;
    bool reachable = false;
    // False while the peer refuses settlements after a restart, as its last INFO said.
    bool settles = true;
    bool verified = false;
    bool outbound = false;
    // The operator chose it ([[peers]], the dashboard). Only then the miner
    // believes the reserve that the peer reports. The miner never deletes such an
    // entry, and a proof of work never moves its address.
    bool pinned = false;
    uint32_t pingFailures = 0;
    uint16_t rpcPort = 0;   // peer's CesPlex rpc port, learned at probe time
    // Grief: raised by extensions (ces.grief_peer, amount = confidence) when a peer
    // misbehaves at L2. The peer maintenance pass decays it toward 0 (PEER_GRIEF_DECAY_SECS
    // per point) while the peer is well-behaved, so a one-off does not accumulate; only a
    // sustained pattern outruns the decay. At peerGriefBanThreshold the C++ side bans the
    // peer until bannedUntil: hidden from ces.peers(), refused at the bind gate, not
    // dialed, not re-added, no gossip to it, and no mining for it unless it is pinned. A
    // banned peer's grief never decays; when the ban expires the maintenance pass removes
    // the peer outright (it re-enters fresh if it returns).
    uint32_t grief = 0;
    uint64_t bannedUntil = 0;   // unix seconds; 0 = not banned
    uint64_t lastDecayTime = 0; // unix seconds; decay clock, reset on each grief increment
  };

  // The order in which the peer file and the peer miner keep peers when there
  // are more than max_peers: the operator's own peers, the ones that an extension
  // found, then the most inbound PoW.
  static bool keepPeerFirst(const PeerEntry& a, const PeerEntry& b) {
    if (a.pinned != b.pinned) return a.pinned;
    if (a.outbound != b.outbound) return a.outbound;
    return a.totalInboundPoW > b.totalInboundPoW;
  }

  // This server's account at a peer pays the settlements that go there. Its
  // value is the last reading of the peer miner, moved by the settlements since
  // then. False when it cannot pay `amount` and what the peer can take for it, after
  // `before` more is gone. No reading (-1) refuses nothing.
  bool reserveCovers(const PeerEntry& p, uint64_t amount, uint64_t before) const {
    return p.ourBalanceThere == -1 ||
           (p.ourBalanceThere >= 0 &&
            static_cast<uint64_t>(p.ourBalanceThere) >=
              static_cast<__uint128_t>(amount) + crossPeerCost() + before);
  }
  void moveReserve(const minx::Hash& peerKey, int64_t delta);
  // The key of the reachable peer at `address` that takes a settlement of `amount`.
  // CES_ERROR_UNKNOWN_PEER when no peer is there, and CES_ERROR_QUEUE_FULL when it
  // would refuse the settlement. A peer of the operator goes before other claims.
  // `taken` is what the caller already takes from the reserve at each peer, and the
  // server did not count yet.
  uint8_t findSettlementPeer(const std::string& address, uint64_t amount,
                             minx::Hash& outKey,
                             const std::map<minx::Hash, uint64_t>& taken = {});

  std::mutex peerTableMutex_;
  std::vector<PeerEntry> peerTable_;
  std::set<minx::Hash> refusedPeers_;   // see _setPeerRefused; under peerTableMutex_
  void upsertPeer(const minx::Hash& ckey, const std::string& address,
                   uint64_t inboundCredit, bool payback);

  // -- Auto-nonce dedup constants --
  static constexpr uint64_t DEDUP_WINDOW_US = CES_NONCELESS_DEDUP_WINDOW_US;
  static constexpr uint64_t DEDUP_FUTURE_DRIFT_US = CES_NONCELESS_FUTURE_DRIFT_US;

  // Peer-table caps, driven by the runtime-settable maxPeers_ (seeded from cfg_.maxPeers).
  // The persisted/exposed cap is maxPeers; the in-mem hard cap is 3x, headroom so
  // grief-banned tombstones (held until their ban expires) do not crowd out live peers.
  size_t maxPersistedPeers() const { return maxPeers_.load(); }
  size_t maxInmemPeers() const { return 3 * maxPeers_.load(); }
  static constexpr uint32_t PEER_EVICTION_THRESHOLD = 5000;

  // Peer management
  void loadPeerData();
  void savePeerData();
  std::thread peerMinerThread_;
  std::atomic<bool> peerMinerRunning_{false};
  // Serializes ensurePeerMinerStarted()'s spawn against stop()'s join decision.
  std::mutex peerMinerLifecycleMutex_;
  // The client of the probe that runs, so that stop() can end its wait.
  std::mutex peerProbeMutex_;
  CesClient* peerProbe_ = nullptr;
  void peerMinerLoop();

  // Runtime peer-credit target. Seeded from cfg_.peerTarget in the ctor and
  // read by the miner each cycle; the dashboard can change it live (CesConfig
  // is copyable, so its field can't itself be atomic). `peerMinerRunning_`
  // doubles as the spawn guard: ensurePeerMinerStarted() compare-exchanges it
  // so the miner thread is created exactly once even if peering is turned on
  // at runtime from a server that booted with target 0.
  std::atomic<uint64_t> peerTarget_{0};
  std::atomic<size_t> maxPeers_{DEFAULT_MAX_PEERS};
  void ensurePeerMinerStarted();

  // Peer miner heartbeat — unix seconds of the last completed cycle and a
  // cumulative cycle count, surfaced to the dashboard so the operator can see
  // that the otherwise-opaque peering thread is alive and working.
  std::atomic<uint64_t> lastPeerMinerCycle_{0};
  std::atomic<uint64_t> peerMinerCycles_{0};
  std::atomic<bool> peerMinerEnded_{false};
  int peerRetryMs_ = 0;    // _testSetPeerRetryMs; 0 = the default of CesClient
  PeerMineFn peerMine_;    // _testSetPeerMine
  // Live "actively mining" state (vs. just looping/probing) for the dashboard —
  // set only around the mineOnce() call. Guarded by its own mutex (the string
  // can't be atomic); read off-thread by the web layer via _peerMinerActivity().
  mutable std::mutex peerMinerActivityMutex_;
  bool peerMinerMining_ = false;
  std::string peerMinerMiningPeer_;
  uint8_t peerMinerMiningDiff_ = 0;
  uint64_t peerMinerMiningStartSecs_ = 0;  // when the current solve began
  double peerMinerHashRate_ = 0.0;         // EMA H/s from completed solves
  uint64_t peerMinerHashesTried_ = 0;      // live hashes tried in current solve
  uint64_t peerMinerExpectedHashes_ = 0;   // 2^difficulty for current solve

  // The boot plus cfg_.powDelaySecs, in seconds since the epoch: the server
  // refuses PoW before it. 0 means no delay. The constructor sets it.
  uint64_t minProveWorkTimestamp_ = 0;

  // The restart cutoff of CES_NONCELESS timestamps, in microseconds since the
  // epoch: resolveNonceless refuses each timestamp before it. The constructor
  // sets it to the boot plus cfg_.noncelessDelaySecs when the ledger has an
  // earlier run, because the record of seen signatures does not survive a
  // restart. 0 means no cutoff.
  std::atomic<uint64_t> noncelessCutoffUs_{0};
  // The same for a gossip: the boot, when the ledger has an earlier run. A gossip
  // carries little, so it does not wait for the drift of the clocks.
  uint64_t gossipCutoffUs_ = 0;

  // Auto-nonce dedup table
  std::mutex dedupMutex_;
  std::unordered_set<uint64_t> dedupCurrent_;
  std::unordered_set<uint64_t> dedupOlder_;
  uint64_t dedupBaseTime_ = 0;
  // Split check / record — used by NONCELESS ops, which must record the
  // dedup only after the op commits a ledger event (so a failed op stays
  // retryable). See resolveNonceless / recordDedup call sites.
  bool isDuplicateDedup(uint64_t sigHash, uint64_t epochNow = 0);
  void recordDedup(uint64_t sigHash, uint64_t epochNow = 0);
  void rotateDedupLocked(uint64_t epochNow);  // caller holds dedupMutex_

  // Async cross-transfer settlement
  // The settlements that have no end yet. A clean stop waits for them.
  std::atomic<size_t> settling_{0};
  IOContext settlementIO_;
  std::unique_ptr<boost::asio::executor_work_guard<IOContext::executor_type>>
    settlementWorkGuard_;
  std::thread settlementThread_;
  // By the key of the peer: its address can change.
  std::map<minx::Hash, std::unique_ptr<CesClientAsync>> settlementClients_;
  CesClientAsync* getOrCreateSettlementClient(const std::string& address,
                                               const minx::Hash& peerKey);
  // End each client whose peer left the table and that has nothing in flight.
  // When there are as many clients as the table can have peers, one with work in
  // flight ends too. On logicStrand_, the only place that gives a client work.
  void dropUnusedSettlementClients();

};

} // namespace ces