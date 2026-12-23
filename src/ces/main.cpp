/**
 * ces - A Hashcash server built on MINX
 *
 * Supports TOML config file (--config file.toml) and CLI switches.
 * CLI switches override config file values.
 * --config without argument dumps default config to stdout and exits.
 */

#include <chrono>
#include <cerrno>
#include <cmath>
#include <csignal>
#include <filesystem>
#include <set>
#include <thread>
#include <utility>
#include <fcntl.h>
#include <pthread.h>
#include <sys/file.h>
#include <unistd.h>

#include <CLI/CLI.hpp>
#include <toml++/toml.hpp>

#include <ces/util/server_key_file.h>

#include <ces/cesco.h>
#ifdef CES_AGENT
#include <ces/agent/content_monitor.h>
#include <ces/l2/think_handler.h>
#endif
#include <ces/webadmin.h>
#include <ces/util/cli_numbers.h>
#include <ces/util/ctrlc.h>
#include <ces/util/log.h>
#include <ces/util/helpers.h>
#include <ces/util/resolver.h>
#include <ces/util/wallet.h>
#include <ces/server.h>
#include <ces/l2/audit_handler.h>

#include <minx/blog.h>

using namespace ces;

static const std::string DEFAULT_DATA_DIR = "./data";
static const std::string DEFAULT_PRIV_KEY_HEX_STR =
  "3fdade772f129d5b43e36fab610c77db6a4a697e9d0899b24b4254f0968aa7b5";

// Config default values are the DEFAULT_* / BASE_FEE_* constants in
// <ces/server.h> (namespace ces) -- the single source the CesConfig struct,
// the CLI option defaults below, and dumpDefaultConfig() all read. DATA_DIR
// and the dump's sample key are main-only, so they stay here.

// Takes the lock of a ledger until this process ends. False when another
// process has it: a second ces deletes the event log that the first one writes.
// The lock is on the directory itself, so it leaves no file.
bool lockDataDir(const std::string& dir) {
  static int fd = -1;
  if (fd < 0) {
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    fd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    // A snapshot child can live longer than a server that was killed.
    ::pthread_atfork(nullptr, nullptr, [] { if (fd >= 0) ::close(fd); });
  }
  return fd < 0 || ::flock(fd, LOCK_EX | LOCK_NB) == 0 || errno != EWOULDBLOCK;
}

void dumpKeyPair(const KeyPair& keyPair) {
  std::cout << "Private Key: " << keyPair.getPrivateKeyHexStr() << std::endl;
  std::cout << "Public Key:  " << keyPair.getPublicKeyHexStr() << std::endl;
  exit(0);
}

// Dump default config to stdout.
void dumpDefaultConfig() {
  const int defaultThreads =
    defaultTaskThreads(std::thread::hardware_concurrency());

  // Mint a fresh key for this dump so the emitted config is unique and
  // runnable as-is, never a shared well-known one.
  std::string freshServerKey = KeyPair().getPrivateKeyHexStr();

  std::cout << R"(# CES Server Configuration
#
# Generated from the binary: this template lists every knob THIS build
# understands, set to its default value. Dump it, edit, then run:
#   ces --config > server.toml      # dump this template
#   ces --config server.toml        # run with it
# CLI flags override file values. -1 on a fee means "use the built-in default".
#
# CRUCIAL: the rpc-port L2 protocols (file / lua / compute / peer) are wired in
# the [cesplex_mounts] table further down -- that map is what turns them on.
# It's a TOML table, so it has to live below the top-level keys.

# Log level: trace, debug, info, warning, error, fatal
log_level = "info"

# Data directory for account/asset persistence
data_dir = ")" << DEFAULT_DATA_DIR << R"("

# Server UDP port
port = )" << DEFAULT_PORT << R"(

# Server private key (32-byte hex). This value is freshly generated on every
# `ces --config` dump, so this file is unique and ready to run as-is -- it is a
# real, usable key, not a shared placeholder. Replace it only if you already
# have one (e.g. from ces --genkeypair).
server_key = ")" << freshServerKey << R"("

# Or keep the key out of this file: server_key_file names a file that holds
# it, as the hex alone or as server_key = "<hex>". Set one of the two.
# server_key_file = ""

# Minimum proof-of-work difficulty: the per-solution hash floor. Higher
# mints scarcer credit and costs more CPU per solution.
min_difficulty = )" << static_cast<int>(DEFAULT_MIN_DIFF) << R"(

# Delay in seconds before accepting PoW after startup (0 = immediate). A
# delay lets the RandomX dataset finish initializing before solutions count.
# On a server that mints, set it to at least 2 * spend_slot_size + )"
            << minx::Minx::PROVE_WORK_FUTURE_DRIFT_SECS << R"( (the PoW future
# drift), or a solution that the server paid before a restart is good again.
pow_delay = )" << DEFAULT_POW_DELAY << R"(

# On a ledger with an earlier run (also one seeded with `ces credit`), refuse
# each nonceless request (the settlement of a cross transfer, a nonceless run)
# stamped before the boot plus this many seconds, so a copy of a request that
# the earlier run applied cannot apply again. The default is two future drifts
# (a nonceless time may be up to )" << CES_NONCELESS_FUTURE_DRIFT_US / 1000000
            << R"( s ahead). 0 turns it off, for test networks.
nonceless_delay = )" << DEFAULT_NONCELESS_DELAY << R"(

# Size of the PoW double-spend tracking slots in seconds
spend_slot_size = )" << DEFAULT_SPEND_SLOT_SIZE << R"(

# Don't create the RandomX verifier (nobody can mine here). true = the server
# accepts no mints (instant boot, no RandomX RAM). All its other operations
# still work: transfers, assets, program runs, names, files and compute. Leave
# false for any node that mints.
no_pow_engine = false

# Use cache-only RandomX: ~256 MB instead of the full ~2.5 GB dataset, at
# slower verification. true only when RAM is tight. This and no_pow_engine are
# only for the check of proofs of work. While the server mines on a peer, it
# always takes ~2.5 GB more. A server with no room for that must not mine: set
# peer_target and peer_pow_inbound_reciprocation_bps to 0, and min_peer_target
# to 0 in the config of the extension `discovery`.
cache_only_pow = false

# Number of task processing threads (default = hardware_concurrency/2 - 2).
threads = )" << defaultThreads << R"(

# Account DB capacity (power of 2). min = reserved at boot, max = hard cap.
# RAM is roughly 64 bytes/account plus hash-map load factor (2^24 = 16M
# accounts ~ 1.2 GB).
min_accounts = )" << DEFAULT_MIN_ACC << R"(
max_accounts = )" << DEFAULT_MAX_ACC << R"(

# Asset DB capacity (power of 2). RAM is ~256 bytes/asset plus load factor.
min_assets = )" << DEFAULT_MIN_ASSET << R"(
max_assets = )" << DEFAULT_MAX_ASSET << R"(

# Alias DB capacity (power of 2). RAM is 1024 bytes/alias plus load factor
# (2^24 = 16M aliases ~ 20 GB).
min_aliases = )" << DEFAULT_MIN_ALIAS << R"(
max_aliases = )" << DEFAULT_MAX_ALIAS << R"(

# Credits that accounts can move before their log goes to the OS buffers. 0 =
# flush every change (max durability); a larger batch cuts write syscalls under
# load. The logs of assets, aliases and names are flushed at each change.
flush_value = )" << DEFAULT_FLUSH_VALUE << R"(

# Max events log (WAL) size in GB before an auto-snapshot compacts it
# (0 = disable). Smaller compacts more often (faster restart-replay) at the
# cost of more snapshot forks.
max_log_size_gb = )" << DEFAULT_MAX_LOG_SIZE_GB << R"(

# Fees (internal units). -1 = use the value compiled into this binary; the
# inline comment shows what that built-in default currently is.
fee_account = -1   # built-in: )" << ces::BASE_FEE_ACCOUNT << R"(
fee_asset   = -1   # built-in: )" << ces::BASE_FEE_ASSET << R"(
fee_tx      = -1   # built-in: )" << ces::BASE_FEE_TRANSACTION << R"(
fee_query   = -1   # built-in: )" << ces::BASE_FEE_QUERY << R"(
fee_vm_mult = -1   # built-in: )" << ces::BASE_FEE_VM_MULT << R"(

# Let the fee multipliers follow the load gauges (the fee discount). false
# keeps every fee at its full price.
fee_discount_enabled = )" << (DEFAULT_FEE_DISCOUNT_ENABLED ? "true" : "false") << R"(

# Server's public address (optional, for peer discovery)
# If set, included in PoW submissions to peer servers. With no port, the server
# adds its own. Write the port when the public one is another (a port forward).
# With no name, the peers use the IP address of this server. A peer that verified it
# keeps the old address for days after a change, so use a DNS name that follows it.
# server_name = "myserver.example.com:53830"

# Public HTTP(S) web gateway origin serving this server (optional, e.g. cesweb).
# If set, exposed in CES_QUERY_SERVER_INFO (webGateway) and ces.server_info()
# (web_gateway). Must be an http:// or https:// origin with no path or query.
# web_gateway = "https://myserver.example.com"

# The public keys (64 hex characters each) of web gateways, also of a gateway on
# another host. A gateway pays for its visitors, and a visitor can own the program.
# So these keys pay the network price only, and their visits pay nothing to a program
# (see compute_payout_factor).
# gateway_keys = []

# Peering: the reserve to maintain on each peer server, in raw credit units
# (1 credit = 100000000). The server mines for it, with ~2.5 GB more RAM while
# it does (see cache_only_pow). 0 = no mining for a target.
peer_target = )" << DEFAULT_PEER_TARGET << R"(

# Seconds between two cycles of the peer miner.
peer_miner_interval = )" << DEFAULT_PEER_MINER_INTERVAL_SECS << R"(

# Inbound PoW reciprocation (basis points): outbound PoW we mine per unit of
# inbound PoW a peer mines on us. 0 = off (never mine on inbound-only peers).
# 10000 = 1:1, 20000 = 2x, 5000 = half. Outbound peers ignore this. Work that
# pays back ours does not count.
peer_pow_inbound_reciprocation_bps = )" << DEFAULT_PEER_POW_INBOUND_RECIPROCATION_BPS << R"(

# Peer-table size: peers persisted to disk and exposed to ces.peers(). The number
# held in RAM is 3x this (headroom so grief-banned tombstones do not crowd out live
# peers). Small values bound each node's candidate view; raise for larger meshes.
max_peers = )" << DEFAULT_MAX_PEERS << R"(

# Max reserve (raw) one operation may spend at one peer. Caps each gossip
# fan-out leg; the unallocated remainder reverts to the originator.
# 0 = uncapped (only the reserve on hand bounds a leg).
max_peer_reserve_disturbance = )" << DEFAULT_MAX_PEER_RESERVE_DISTURBANCE << R"(

# Peers each gossip hop forwards to: a random subset of this size from the
# reachable peers we hold reserve with. 0 = forward to every peer.
gossip_fanout_degree = )" << DEFAULT_GOSSIP_FANOUT_DEGREE << R"(

# Admin console (Unix domain socket). Empty or omitted = disabled.
# admin_socket = "./admin.sock"

# Web dashboard (HTTP). Loopback only, NO authentication — reach it by
# SSH-tunneling to the host (e.g. ssh -L 8080:127.0.0.1:8080 host). The
# operator's control panel: peering, minting, lookups, billing, live log
# tail, and the server-info "hello" banner. 0 = disabled (default).
# web_port = 0
# web_bind = ")" << DEFAULT_WEB_BIND << R"("
# web_allow_public = false   # allow a web_bind that is not loopback. A browser then
#                            # opens it by its IP address. A host name gets 403.

# Dedicated MINX/RUDP UDP port for CesPlex -- the gateway for the ENTIRE
# L2 stack (file / lua / compute / peer mesh) plus the SYS_RPC syscall.
# 0 = disabled: no second Minx, no L2 binds, no peer mesh, SYS_RPC returns
# CES_ERROR_DISABLED. Nonzero binds a second Minx here; open or close it at
# the firewall independently from the main port. When up, which protocols
# are actually served is decided entirely by [cesplex_mounts] below -- nothing
# auto-mounts.
# The conventional CES rpc port is )" << DEFAULT_RPC_PORT << R"( (the main port + 1,
# DEFAULT_RPC_PORT). Clients assume it when an address names no port (cwb's
# file:// compute:// lua:// default here), so serve on it unless you have a
# reason not to. Both ports sit in the IANA dynamic range (49152-65535,
# RFC 6335), which is never assigned to protocols.
rpc_port = 0

# SYS_RPC outbound flow control (only relevant when rpc_port != 0).
# - rpc_max_pending: cap on concurrent outbound calls; queueRpc returns
#   CES_ERROR_QUEUE_FULL beyond this. At most max_channels_per_peer (see
#   [rpc_rudp]) of them go to one address and port at one time. A call over
#   that ends with the status CES_ERROR_QUEUE_FULL.
# - rpc_max_request_bytes / rpc_max_response_bytes: size caps per call.
# - rpc_response_timeout_ms: per-call asio timer firing CES_ERROR_TIMEOUT.
# - rpc_rudp_bytes_per_second / rpc_rudp_burst_bytes: the most that one
#   connection of the rpc port sends in each direction, and how much of it can
#   go at once. 4294967295 = unlimited. A rate with no burst gets a burst of
#   one second.
rpc_max_pending = )" << DEFAULT_RPC_MAX_PENDING << R"(
rpc_max_request_bytes = )" << DEFAULT_RPC_MAX_REQUEST_BYTES << R"(
rpc_max_response_bytes = )" << DEFAULT_RPC_MAX_RESPONSE_BYTES << R"(
rpc_response_timeout_ms = )" << DEFAULT_RPC_RESPONSE_TIMEOUT_MS << R"(
rpc_rudp_bytes_per_second = )" << DEFAULT_RPC_RUDP_BYTES_PER_SECOND << R"(
rpc_rudp_burst_bytes = )" << DEFAULT_RPC_RUDP_BURST_BYTES << R"(

# (The [rpc_rudp] sub-table for these transport caps is at the end, with the
# other TOML tables -- all top-level keys must come before any [table] header.)

# --- File-storage feature (CesPlex builtin:file) ---
# File storage is integral to the system, so its knobs are active below (not
# commented). They still read as defaults; editing them is the common case.
#
# Metered-storage cap (bytes) for the user zones (all but /s/). This is NOT the
# on/off switch -- the file handler is on iff /ces/file/1 is wired in
# [cesplex_mounts]. 0 = no metered user storage (CREATE in those zones is
# rejected); the unmetered /s/ zone (extensions, operator content) still works
# whenever file is mounted. >0 = allow metered storage up to this many bytes.
file_store_max_bytes = 0

# Storage directory. Empty = "<data_dir>/cesfilestore".
file_store_dir = ""

# Read-only catalog of installable extensions (single .lua files). The
# Extensions page lists these as available. Empty = no catalog.
extensions_dir = ""

# Extension funding budget: global rate (raw credit units/day, over all
# extensions and remotes) the server grants /s/ programs that call
# ces.request_funds. The discovery extension needs it. 0 = off.
ext_funding_per_day = )" << DEFAULT_EXT_FUNDING_PER_DAY << R"(

# Local extension budget: raw credit units each /s/ program account is topped
# up to (per extension) on boot and at daily maintenance. 0 = off.
ext_local_budget = )" << DEFAULT_EXT_LOCAL_BUDGET << R"(

# File fees. -1 = derive at startup (the math is shown inline per knob). 0 = free.
# CREATE has no per-byte cost; rent accrues from the file's file_balance.
fee_file_rent  = -1   # when -1: fee_asset / 100 / 256  (retention, per byte-day)
fee_file_write = -1   # when -1: fee_file_rent * 9       (write, per KB)
fee_file_read  = -1   # when -1: fee_file_rent / 8       (read, per KB)

# --- Compute feature (CesPlex builtin:compute) ---
#
# Mounted iff /ces/compute/1 is wired in [cesplex_mounts]. It also requires
# builtin:file mounted (it uses the file handler for owner-authority file ops)
# and compute_user to exist on the host; if a wired compute is missing those
# it stays inert (logged at boot), it does not crash. compute_max_instances is
# the admission cap: 0 = mounted but admits no instances; >0 caps child
# processes (× mem cap = total RAM bound).
# compute_max_instances    = 0
#
# L2 compute program UDP port range: [compute_port_base,
# compute_port_base + compute_port_count - 1]. Each instance gets two
# server-assigned ports from this range, for its outbound CES client and
# its inbound CesPlex host. The child never picks an ephemeral port (a
# firewalled L2 host opens only known ports). Base and count are
# independent of compute_max_instances: 2 x compute_max_instances ports
# serve every instance. Open exactly [base, base+count-1] at the firewall
# to match. base = 0 = no range: instances run local-only and their
# outbound network verbs fail with "networking disabled". An exhausted
# range is NOT a launch failure — those instances just run local-only too.
# compute_port_base        = 0
# compute_port_count       = 0
#
# Per-process memory ceiling — RLIMIT_AS in the child (the kernel denies
# allocations past it; OOM is an instant, machine-wide attack vector).
# With compute_max_instances this bounds total compute memory. CPU is
# billed, not capped; the sandbox forbids forking.
# compute_process_mem_max  = )" << DEFAULT_COMPUTE_PROCESS_MEM_MAX << R"(   # bytes (RLIMIT_AS per process)
#
# Worker threads each Lua child uses for outbound ces.file_client /
# ces.compute_client calls — how many such round-trips can be in flight before
# more queue. The main-port client pool (ces.ping / ces.remote_*) is fixed at 1.
# compute_client_pool_size = )" << DEFAULT_COMPUTE_CLIENT_POOL_SIZE << R"(            # clamped 1..64
#
# Fees — credits per unit time / per byte. -1 = use default.
#   fee_compute_cpu_sec      — CPU time, per second of one full core
#   fee_compute_rss_byte_day — RSS, per byte per day
#   fee_compute_net_byte     — outbound APPLICATION bytes (reserved, unused)
#   fee_compute_slot_sec     — an instance that exists, per second
#   fee_bucket_byte_sec      — bucket capacity, per byte per second
# fee_compute_cpu_sec      = -1   # when -1: 5000000 (flat)
# fee_compute_rss_byte_day = -1   # when -1: fee_asset / 256
# fee_compute_net_byte     = -1   # when -1: 0 (reserved, unused)
# fee_compute_slot_sec     = -1   # when -1: fee_asset / 86400
# fee_bucket_byte_sec      = -1   # when -1: the price of a byte of RSS
#
# A channel that ATTACHes to a compute instance costs its caller the network
# price times compute_payout_factor (1 to 10000). The server keeps the network price, and
# the part above it goes to the account of the program. At the default of )"
            << DEFAULT_COMPUTE_PAYOUT_FACTOR_BP / 10000.0 << R"(,
# the program gets what the network gets. Programs in /s/ get no payout, and
# their callers pay the network price only.
# compute_payout_factor    = )" << DEFAULT_COMPUTE_PAYOUT_FACTOR_BP / 10000.0 << R"(
#
# ChannelMeter (CesPlex net metering) rates. Throughput is metered per KiB so
# the rate can sit below 1 raw/byte. 0 is a sentinel, not "free": the server
# derives a non-zero default from the ledger anchors at startup, so metering
# stays on. An explicit non-zero overrides (small = cheap, large = dear).
# fee_net_kib_sent       = 0   # when 0: fee_file_rent / 2
# fee_net_kib_received   = 0   # when 0: fee_net_kib_sent
# fee_net_channel_sec    = 0   # when 0: fee_asset / 86400
# fee_net_mem_byte_day   = 0   # when 0: fee_asset / 256
#
# Storage dir for per-instance scratch / IPC sockets.
# compute_work_dir = ""   # default "<data_dir>/cescompute/"
#
# Unix user cesluad child processes drop to (must exist on host).
# compute_user = ")" << DEFAULT_COMPUTE_USER << R"("
#
# Compute child binary path. Empty/unset (default) = auto-discover
# `cesluajitd` next to ces's own binary (/proc/self/exe), then fall
# back to bare-name PATH lookup. Set explicitly to use a specific
# binary or pin a path that's not next to ces.
# compute_child_binary = ""
#
# --- Micro-tier worker pool and pool budgets ---
#
# A service of tier "micro" runs as a Lua isolate in a shared cesluaworkerd
# process. A "dedicated" service, a LAUNCHed flat program and each /s/
# extension run as their own cesluajitd process.
#
# Worker binary path. Empty/unset (default) = auto-discover `cesluaworkerd`
# next to ces's own binary, then fall back to bare-name PATH lookup. When no
# worker binary is found, micro services run as dedicated cesluajitd processes.
# compute_worker_binary    = ""
#
# Number of cesluaworkerd processes. 0 (default) = automatic: one more worker
# for each 32 micro isolates, up to clamp(cores / 2, 2, 8).
# compute_worker_count     = 0
#
# Memory ceiling of one micro isolate, in bytes (its Lua allocator refuses
# more). The mem_max of a service can only lower it.
# compute_micro_mem_max    = )" << DEFAULT_COMPUTE_MICRO_MEM_MAX << R"(
#
# CPU time slice of one isolate dispatch, in ms. An isolate that runs past it
# is ended. The other isolates of its worker go on.
# compute_micro_quantum_ms = )" << DEFAULT_COMPUTE_MICRO_QUANTUM_MS << R"(
#
# RAM budget of all compute processes together, in bytes. 0 (default) = half
# of the host RAM. It is the cgroup v2 memory.max of the pool (memory.high is
# 85% of it). Above 85% of it, idle wake_on_call services hibernate. The
# memory part of the compute fee multipliers reads it.
# compute_mem_budget       = 0
#
# CPU ceiling of all compute processes together, in percent of all host cores
# (cgroup v2 cpu.max). 0 (default) = no ceiling.
# compute_cpu_budget_pct   = 0
#
# Linux cgroup v2: ces makes a child cgroup for its compute processes and sets
# memory.max, memory.high and cpu.max there. Under systemd, a unit that does not
# run as root needs Delegate=yes and DelegateSubgroup=main (systemd 254 or later)
# in its [Service] section. Delegate=yes alone is not enough, because a cgroup
# with a process of its own cannot limit its children. Without them (an older
# systemd, a non-root shell, an unprivileged container) ces logs a WARNING at
# startup and relies on the memory ceiling of each isolate, the admission limit
# of each worker, and oom_score_adj = 500.
)"
#ifdef CES_MAIL
       << R"(#
# Outbound mail relay (mount "/ces/mail/1" = "builtin:mail"). Empty relay host =
# mail is logged and dropped. With a price, each user can send mail through this
# relay, with cesh or from a program. With mail_fee_per_mb = 0 only the programs
# in /s/ can. Credentials ride AUTH LOGIN; STARTTLS is used when the relay
# advertises it. Secure this file if you set a password.
# mail_relay_host = ""      # e.g. "localhost"
# mail_relay_port = )" << DEFAULT_MAIL_RELAY_PORT << R"(
# mail_from       = ""      # e.g. "no-reply@your-domain.example"
# mail_user       = ""      # SMTP AUTH user (empty = no AUTH)
# mail_pass       = ""      # SMTP AUTH password (empty = no AUTH)
# mail_fee_per_mb        = 0          # raw units (1 credit = 100000000) burned per MB
# mail_max_encoded_bytes = )" << DEFAULT_MAIL_MAX_ENCODED_BYTES << R"(   # 20 MiB cap on one message
)"
#endif
       << R"(#
# builtin:think: text in, text out, through an OpenAI-format chat API
# (mount "/ces/think/1" = "builtin:think"). The API key is read from
# think_api_key_file, so it is never in this file. THINK is served only when
# the key file is readable (in a --think build) and both fees are not zero.
# Fees are raw credit units (1 credit = 100000000) per one million tokens.
# think_base_url        = ")" << DEFAULT_THINK_BASE_URL << R"("
# think_model           = ")" << DEFAULT_THINK_MODEL << R"("
# think_api_key_file    = ""        # e.g. "/opt/ces/think.key" (mode 600)
# think_reasoning       = false     # model reasoning: slower, more tokens
# think_reasoning_effort = ""       # OpenAI/Gemini reasoning_effort (low/medium/high/xhigh/none)
# think_fee_in          = 0         # per 1M input tokens not in the cache
# think_fee_cached_in   = 0         # per 1M input tokens from the cache
# think_fee_out         = 0         # per 1M output tokens
# think_max_out_tokens  = )" << DEFAULT_THINK_MAX_OUT_TOKENS << R"(      # max_tokens of every call
# think_max_input_bytes = )" << DEFAULT_THINK_MAX_INPUT_BYTES << R"(   # largest prompt text
# think_context_tokens  = 0         # ceiling on the model's window (0 = the API's)
# think_timeout_secs    = )" << DEFAULT_THINK_TIMEOUT_SECS << R"(       # one call, end to end
# think_max_concurrent  = )" << DEFAULT_THINK_MAX_CONCURRENT << R"(         # calls in flight
# Global subsidy: the price multiplier (basis points of the full price, as in
# the fee multipliers) cools to think_subsidy_floor_bp while nobody thinks and
# heats back to 10000 with use. The most it gives over a window T is
# budget + T * budget / tau (raw credit units). Off when the budget or tau is
# 0 or the floor is 10000.
# think_subsidy_budget   = 0        # e.g. 200000000000 (2000 credits)
# think_subsidy_tau_secs = 0        # e.g. 172800 (2 days)
# think_subsidy_floor_bp = )" << DEFAULT_THINK_SUBSIDY_FLOOR_BP << R"(    # e.g. 1 (99.99% off at rest)
)"
       << R"(
# === CesPlex mounts: the crucial L2 wiring (rpc_port only). ===
# CesPlex is implementation-agnostic. Each entry wires a protocol name to a
# builtin handler impl, and this map is the ONLY thing that decides what the
# rpc port serves -- nothing auto-mounts. A protocol absent here is not served
# (a badly-wired or empty map just means those features are off). file + peer
# are wired by default. Uncomment lua + compute to enable them; compute also
# needs compute_max_instances > 0, and lua is the dial-in relay for compute
# instances. (This is a TOML table, so it must sit below all top-level keys.)
[cesplex_mounts]
"/ces/file/1"    = "builtin:file"
"/ces/peer/1"    = "builtin:peer"
# "/ces/lua/1"     = "builtin:lua"
# "/ces/compute/1" = "builtin:compute"
# "/ces/think/1"   = "builtin:think"
# "/ces/audit/1"   = "builtin:audit"

# Transport caps on the rpc_port's RUDP (a TOML sub-table). max_channels_per_peer
# is the most channels that one peer (one IP and port) keeps open at one time.
# A Lua program of another server opens a channel for each visitor that it
# serves at one time, all from its one port. The two reorder caps bound
# per-channel reassembly; -1 = leave the library default (minx::RudpConfig).
# channel_idle_secs: a channel with no traffic for this long ends. A quiet
# `cesh dial` sends a probe each 20 s, so a person can pause between commands.
[rpc_rudp]
max_channels_per_peer = )" << DEFAULT_RPC_RUDP_MAX_CHANNELS_PER_PEER << R"(
max_reorder_bytes_per_channel = )" << DEFAULT_RPC_RUDP_MAX_REORDER_BYTES << R"(
max_reorder_msgs_per_channel = )" << DEFAULT_RPC_RUDP_MAX_REORDER_MSGS << R"(
channel_idle_secs = )" << DEFAULT_RPC_RUDP_CHANNEL_IDLE_SECS << R"(

# /s/ extensions — operator-deployed Lua programs that get
# autolaunched at boot. Drop dice.lua / chat.lua / etc. into
# <storeDir>/s/; the server auto-generates the sidecar (owner =
# server pubkey, /s/ is unmetered) and, for any name listed below
# as truthy, launches one cesluajitd instance. ces.transfer of such
# a program takes from the account of the program, which the server
# fills up to ext_local_budget at boot and once a day.
#
# Names are arbitrary; the value just needs to be truthy.
# Requires: rpc_port > 0, builtin:file mounted, and builtin:compute mounted
# with compute_max_instances > 0.
# [extension]
# dice = 1         # /s/dice.lua
# discovery = 1    # /s/discovery.lua (network registry crawler)
# chat = 1         # /s/chat.lua, etc.
)"
#ifdef CES_AGENT
       << R"(
# Operator content-moderation agent (built with ./build.sh --agent).
# Runs in-process with its own independent OpenAI-format LLM backend (completely
# separate from builtin:think), auditing file writes post-facto in a deduplicated
# random-order pending bag without blocking uploads. Managed from WebAdmin -> Agent.
# A file that changes all the time is checked by sample, so that it uses about a
# twentieth of the daily budget. The budget is spread over the UTC day. After a
# restart the agent goes on with the files that have no check yet.
# [agent]
# enabled = true
# action = "quarantine"           # report | quarantine | delete
# zones = ["/h/", "/f/", "/p/", "/c/", "/k/"]   # zones to inspect (never /m/ and /s/)
# daily_token_budget = )" << DEFAULT_AGENT_DAILY_TOKEN_BUDGET << R"(   # hard daily cap (input + output tokens)
# max_scan_bytes = )" << DEFAULT_AGENT_MAX_SCAN_BYTES << R"(         # max bytes of a file that one check reads
# chunk_bytes = )" << DEFAULT_AGENT_CHUNK_BYTES << R"(             # page size per Stage-2 classification call
# score_threshold = )" << DEFAULT_AGENT_SCORE_THRESHOLD << R"(           # 0..1000 score triggering action
# vision_enabled = true           # send images/contact-sheets to multimodal model
# base_url = ""                   # e.g. "http://127.0.0.1:8081/v1" (llama-server --reasoning off)
# model = ""                      # e.g. "qwen4-35b-a3b-tablefree"
# api_key_file = ""               # optional for loopback http://; required for remote APIs
# reasoning = false               # default off for fast JSON verdicts
# reasoning_effort = ""           # optional OpenAI/Gemini reasoning_effort
# timeout_secs = )" << DEFAULT_THINK_TIMEOUT_SECS << R"(              # per-call HTTP timeout
# work_dir = ""                   # empty = <data_dir>/agent
# quarantine_ttl_hours = )" << DEFAULT_AGENT_QUARANTINE_TTL_HOURS << R"(        # max hours before quarantined file auto-deletes (0 = rent only)
)"
#endif
       << R"(
# Paid opaque-handle Lua decryption audit (mount "/ces/audit/1" = "builtin:audit").
# It checks a file with the rules and the model of the [agent] moderator (in an
# --agent build), or with the model of a mounted builtin:think (in a --think build).
# With neither, the server refuses each audit, and the caller pays nothing.
# The fees are in raw credit units (1 credit = 100000000): for each audit, for each
# byte that it submits, and when it asks the model.
# [audit]
# flat_fee = 1000000
# byte_fee = 100
# llm_surcharge = 5000000
# max_script_bytes = 16384
# max_ops = 128
# max_slices = 32
# max_handles = 64
# max_submits = 1
# max_param_bytes = 256
# max_handle_bytes = 4194304
# max_total_bytes = 16777216
# max_lua_instructions = 200000
# timeout_ms = 2000
# max_concurrent = 4
# review_cache_max = 4096
# score_threshold = 700
# action = "quarantine"           # report | quarantine | delete
# zones = ["/h/", "/f/", "/p/", "/c/", "/k/"]   # /m/ and /s/ are always excluded
# enable_llm = true
# enable_think_fallback = true
# vision_enabled = true
# block_sha256_on_flag = true
# policy = ""                     # your rules for the model (the server adds the
#                                 # answer format); empty = the default rules
#
# Peer servers
#
# A peer that you take out of this list goes at the next start. The peers that you
# add in the dashboard are in <data_dir>/peerdata.toml, and stay.
# [[peers]]
# key = "public_key_hex_of_peer_server"
# address = "host:port"
#
# [[peers]]
# key = "another_peer_key"
# address = "host2:port2"
)";
}

int main(int argc, char* argv[]) {
  // A terminal that closes stops the server as SIGTERM does. Under `nohup` the
  // signal is ignored, and stays so.
  if (std::signal(SIGHUP, [](int) { std::raise(SIGTERM); }) == SIG_IGN)
    std::signal(SIGHUP, SIG_IGN);
  blog::enable("minx");
  blog::enable("powengine");

  // -- CLI Options --
  std::string optLogLevel;
  std::string optDataDir;
  uint32_t optTestLockWaitMs = 5000;
  uint16_t optServerPort;
  std::string optServerPrivKey;
  uint64_t optMinAcc;
  uint64_t optMaxAcc;
  uint64_t optMinAsset;
  uint64_t optMaxAsset;
  uint64_t optMinAlias;
  uint64_t optMaxAlias;
  uint8_t optMinDiff;
  uint64_t optPoWDelay;
  uint64_t optNoncelessDelay;
  uint64_t optSpendSlotSize;
  std::string optGeneratePubKey;
  uint64_t optFlushValue = DEFAULT_FLUSH_VALUE;
  uint64_t optMaxLogSizeGB = DEFAULT_MAX_LOG_SIZE_GB;
  int64_t optFeeAccount = -1;
  int64_t optFeeAsset = -1;
  int64_t optFeeTx = -1;
  int64_t optFeeQuery = -1;
  int64_t optFeeVmMult = -1;
  bool optGenerateKeyPair = false;
  bool optNoPowEngine = false;
  bool optNoFeeDiscount = !DEFAULT_FEE_DISCOUNT_ENABLED;
  bool optCacheOnlyPoWEngine = false;
  const int defaultOptTaskThreads =
    defaultTaskThreads(std::thread::hardware_concurrency());
  int optTaskThreads = defaultOptTaskThreads;
  std::string optConfigFile;
  std::string optServerKeyFile;
  std::string optServerName;
  std::string optWebGateway;
  std::vector<std::string> optGatewayKeys;
  uint64_t optPeerTarget = DEFAULT_PEER_TARGET;
  uint64_t optPeerPowInboundReciprocationBps = DEFAULT_PEER_POW_INBOUND_RECIPROCATION_BPS;
  int optPeerMinerInterval = DEFAULT_PEER_MINER_INTERVAL_SECS;
  uint64_t optMaxPeers = DEFAULT_MAX_PEERS;
  uint64_t optMaxPeerReserveDisturbance = DEFAULT_MAX_PEER_RESERVE_DISTURBANCE;
  uint32_t optGossipFanoutDegree = DEFAULT_GOSSIP_FANOUT_DEGREE;
  std::string optAdminSocket;
  uint16_t optWebPort = 0;
  std::string optWebBind = DEFAULT_WEB_BIND;
  bool optWebAllowPublic = false;
  uint16_t optRpcPort = 0;
  uint32_t optRpcMaxPending        = DEFAULT_RPC_MAX_PENDING;
  uint64_t optRpcMaxRequestBytes   = DEFAULT_RPC_MAX_REQUEST_BYTES;
  uint64_t optRpcMaxResponseBytes  = DEFAULT_RPC_MAX_RESPONSE_BYTES;
  uint32_t optRpcResponseTimeoutMs = DEFAULT_RPC_RESPONSE_TIMEOUT_MS;
  uint32_t optRpcRudpBytesPerSecond = DEFAULT_RPC_RUDP_BYTES_PER_SECOND;
  uint32_t optRpcRudpBurstBytes     = DEFAULT_RPC_RUDP_BURST_BYTES;
  uint64_t optRpcRudpMaxChannelsPerPeer        = DEFAULT_RPC_RUDP_MAX_CHANNELS_PER_PEER;
  int64_t  optRpcRudpMaxReorderBytesPerChannel = -1;
  int64_t  optRpcRudpMaxReorderMsgsPerChannel  = -1;
  uint32_t optRpcRudpChannelIdleSecs           = DEFAULT_RPC_RUDP_CHANNEL_IDLE_SECS;
  // File-storage feature (CesPlex builtin:file, v2).
  uint64_t optFileStoreMaxBytes = 0;
  std::string optFileStoreDir;
  std::string optExtensionsDir;
  uint64_t optExtFundingPerDay = DEFAULT_EXT_FUNDING_PER_DAY;
  uint64_t optExtLocalBudget = DEFAULT_EXT_LOCAL_BUDGET;
  int64_t optFeeFileRent  = -1;
  int64_t optFeeFileWrite = -1;
  int64_t optFeeFileRead  = -1;
  // Compute feature (CesPlex builtin:compute).
  uint32_t optComputeMaxInstances    = 0;
  uint16_t optComputePortBase        = 0;   // 0 = no range (network off)
  uint16_t optComputePortCount       = 0;   // ports in the range
  uint64_t optComputeProcessMemMax   = DEFAULT_COMPUTE_PROCESS_MEM_MAX;
  uint32_t optComputeClientPoolSize  = DEFAULT_COMPUTE_CLIENT_POOL_SIZE;
  int64_t optFeeComputeCpuSec     = -1;
  int64_t optFeeComputeRssByteSec = -1;
  int64_t optFeeComputeNetByte    = -1;
  int64_t optFeeComputeSlotSec    = -1;
  int64_t optFeeBucketByteSec     = -1;
  double  optComputePayoutFactor  = DEFAULT_COMPUTE_PAYOUT_FACTOR_BP / 10000.0;
  // net meter (ChannelMeter). 0 is a sentinel: the CesServer ctor derives a
  // non-zero rate from the ledger anchors (floored to >= 1), so metering stays
  // on. Pass an explicit non-zero to override.
  uint64_t optFeeNetKiBSent       = 0;
  uint64_t optFeeNetKiBReceived   = 0;
  uint64_t optFeeNetChannelSec    = 0;
  uint64_t optFeeNetMemByteDay    = 0;
  std::string optComputeWorkDir;
  std::string optComputeUser = DEFAULT_COMPUTE_USER;
  // Empty default → auto-discover next to /proc/self/exe at startup
  // (typical case: ces and cesluajitd are siblings in the same dir).
  // Operators who want PATH lookup or an absolute path set it
  // explicitly via TOML or --computechildbinary.
  std::string optComputeChildBinary;
  std::string optComputeWorkerBinary;
  uint32_t optComputeWorkerCount = 0;
  uint64_t optComputeMicroMemMax = DEFAULT_COMPUTE_MICRO_MEM_MAX;
  uint32_t optComputeMicroQuantumMs = DEFAULT_COMPUTE_MICRO_QUANTUM_MS;
  uint64_t optComputeMemBudget = 0;
  uint32_t optComputeCpuBudgetPct = 0;
  // /s/ extensions — operator-deployed Lua programs in
  // <storeDir>/s/<name>.lua, autolaunched at boot when enabled.
  // Names are arbitrary basenames; CLI flag is repeatable.
  std::vector<std::string> optExtensions;
#ifdef CES_MAIL
  // Mail relay (SMTP submission for ces.mail.send / builtin:mail).
  std::string optMailRelayHost;
  uint16_t    optMailRelayPort = DEFAULT_MAIL_RELAY_PORT;
  std::string optMailFrom, optMailUser, optMailPass;
  uint64_t    optMailFeePerMB = 0;
  uint64_t    optMailMaxEncodedBytes = DEFAULT_MAIL_MAX_ENCODED_BYTES;
#endif  // CES_MAIL
  // builtin:think.
  std::string optThinkBaseUrl = DEFAULT_THINK_BASE_URL;
  std::string optThinkModel = DEFAULT_THINK_MODEL;
  std::string optThinkApiKeyFile;
  bool        optThinkReasoning = false;
  std::string optThinkReasoningEffort;
  uint64_t    optThinkFeeIn = 0, optThinkFeeCachedIn = 0, optThinkFeeOut = 0;
  uint32_t    optThinkMaxOutTokens = DEFAULT_THINK_MAX_OUT_TOKENS;
  uint32_t    optThinkMaxInputBytes = DEFAULT_THINK_MAX_INPUT_BYTES;
  uint32_t    optThinkContextTokens = 0;
  uint32_t    optThinkTimeoutSecs = DEFAULT_THINK_TIMEOUT_SECS;
  uint32_t    optThinkMaxConcurrent = DEFAULT_THINK_MAX_CONCURRENT;
  uint64_t    optThinkSubsidyBudget = 0, optThinkSubsidyTauSecs = 0;
  uint16_t    optThinkSubsidyFloorBp = DEFAULT_THINK_SUBSIDY_FLOOR_BP;
  // operator content-moderation agent ([agent] table).
  CesConfig::AgentConfig optAgent;
  // paid opaque-handle Lua decryption audit ([audit] table).
  CesConfig::AuditConfig optAudit;
  // CesPlex mounts — `proto=target` pairs. Target is
  // "builtin:<name>" (statically linked handler).
  std::vector<std::string> optCesplexMounts;
  std::vector<std::string> optPeers; // key@host:port
  std::string optCreditAccount, optDebitAccount;
  int64_t optCreditAmount = 0, optDebitAmount = 0;
  CLI::App* cmd_credit = nullptr;
  CLI::App* cmd_debit = nullptr;
  CLI::App* cmd_snapshot = nullptr;

  CLI::App app{"ces"};
  try {
#ifndef CES_GIT_HASH
#define CES_GIT_HASH "unknown"
#endif
    app.set_version_flag("--version", std::string(CES_GIT_HASH));
    app.add_option("-l,--loglevel", optLogLevel,
      "Log level ([t]race, [d]ebug, [i]nfo, [w]arning, [e]rror, [f]atal)")
      ->default_val("info");
    app.add_option("-d,--datadir", optDataDir, "Data directory")
      ->default_val(DEFAULT_DATA_DIR);
    // Hidden, for the tests: how long a server waits for a ledger in use, in ms.
    app.add_option("--test-lock-wait-ms", optTestLockWaitMs)->group("");
    app.add_option("-p,--port", optServerPort, "Server port")
      ->default_val(DEFAULT_PORT);
    app.add_option("-k,--serverkey", optServerPrivKey,
      "Server key (32-byte hex)")
      ->default_val(DEFAULT_PRIV_KEY_HEX_STR);
    app.add_option("--serverkeyfile", optServerKeyFile,
      "File that holds the server key: the hex alone, or server_key = \"<hex>\"")
      ->default_val("");
    app.add_option("--minacc", optMinAcc,
      "Reserved account DB store capacity")
      ->default_val(std::to_string(DEFAULT_MIN_ACC));
    app.add_option("--maxacc", optMaxAcc,
      "Maximum account DB size")
      ->default_val(std::to_string(DEFAULT_MAX_ACC));
    app.add_option("--minasset", optMinAsset,
      "Reserved asset DB store capacity")
      ->default_val(std::to_string(DEFAULT_MIN_ASSET));
    app.add_option("--maxasset", optMaxAsset,
      "Maximum asset DB size")
      ->default_val(std::to_string(DEFAULT_MAX_ASSET));
    app.add_option("--minalias", optMinAlias,
      "Reserved alias DB store capacity")
      ->default_val(std::to_string(DEFAULT_MIN_ALIAS));
    app.add_option("--maxalias", optMaxAlias,
      "Maximum alias DB size")
      ->default_val(std::to_string(DEFAULT_MAX_ALIAS));
    app.add_option("--flushvalue", optFlushValue,
      "Minimum value delta for flushing")
      ->default_val(std::to_string(DEFAULT_FLUSH_VALUE));
    app.add_option("--mindiff", optMinDiff,
      "Minimum proof-of-work difficulty")
      ->default_val(std::to_string(DEFAULT_MIN_DIFF));
    app.add_option("--powdelay", optPoWDelay,
      "Delay in seconds before accepting PoW. On a server that mints, set it "
      "to at least 2 * spend_slot_size + the PoW future drift, or a solution "
      "spent before a restart is good again after it")
      ->default_val(std::to_string(DEFAULT_POW_DELAY));
    app.add_option("--noncelessdelay", optNoncelessDelay,
      "After a restart, refuse nonceless requests stamped before boot + this "
      "many seconds (0 = off)")
      ->default_val(std::to_string(DEFAULT_NONCELESS_DELAY));
    app.add_option("--spendslotsize", optSpendSlotSize,
      "Size of spend db slots in seconds")
      ->default_val(std::to_string(DEFAULT_SPEND_SLOT_SIZE));
    app.add_option("--genpubkey", optGeneratePubKey,
      "Generate public key from private key")->default_val("");
    app.add_option("--threads", optTaskThreads,
      "Number of task processing threads")->default_val(defaultOptTaskThreads);
    app.add_option("--maxlogsize", optMaxLogSizeGB,
      "Max events log size in GB (0=disable)")
      ->default_val(std::to_string(DEFAULT_MAX_LOG_SIZE_GB));
    app.add_flag("--genkeypair", optGenerateKeyPair,
      "Generate a new Ed25519 key pair");
    app.add_flag("--nopowengine,-x", optNoPowEngine,
      "Don't create the RandomX verifier");
    app.add_flag("--cacheonlypowengine,-c", optCacheOnlyPoWEngine,
      "Cache-only RandomX verifier (slower, less RAM)");
    app.add_flag("--nofeediscount", optNoFeeDiscount,
      "Disable the load-based fee discount (pin every fee at full price). For "
      "tests/benchmarks that need fees to actually bite.");
    app.add_option("--feeaccount", optFeeAccount, "Fee for account rent");
    app.add_option("--feeasset", optFeeAsset, "Fee for asset operations");
    app.add_option("--feetx", optFeeTx, "Fee for transactions");
    app.add_option("--feequery", optFeeQuery, "Fee for queries");
    app.add_option("--feevmmult", optFeeVmMult, "VM gas cost multiplier");
    app.add_option("--config", optConfigFile,
      "Load TOML config file (no arg = dump default config)")
      ->expected(0, 1);
    app.add_option("--servername", optServerName,
      "Server's public address (e.g. myserver.com:53830)");
    app.add_option("--webgateway", optWebGateway,
      "Public HTTP(S) web gateway origin serving this server "
      "(e.g. https://ces.pubcom.org)");
    app.add_option("--gatewaykey", optGatewayKeys,
      "Public key (64 hex characters) of a web gateway. It pays the network price "
      "only, with no payout to a program (repeatable)");
    app.add_option("--peertarget", optPeerTarget,
      "Reserve to maintain on each peer server, raw units (1 credit = 100000000)")
      ->default_val(std::to_string(DEFAULT_PEER_TARGET));
    app.add_option("--peerpowinboundreciprocationbps",
      optPeerPowInboundReciprocationBps,
      "Inbound PoW reciprocation, basis points (0=off, 10000=1:1)")
      ->default_val(std::to_string(DEFAULT_PEER_POW_INBOUND_RECIPROCATION_BPS));
    app.add_option("--peerminerinterval", optPeerMinerInterval,
      "Seconds between peer miner cycles (lower for local/dev)")
      ->default_val(std::to_string(DEFAULT_PEER_MINER_INTERVAL_SECS));
    app.add_option("--maxpeers", optMaxPeers,
      "Peer-table size (persisted/exposed; RAM holds 3x). Small bounds the view")
      ->default_val(std::to_string(DEFAULT_MAX_PEERS));
    app.add_option("--maxpeerreservedisturbance", optMaxPeerReserveDisturbance,
      "Max reserve (raw) one op may spend at one peer; caps each gossip "
      "fan-out leg, remainder refunds the originator (0 = uncapped)")
      ->default_val(std::to_string(DEFAULT_MAX_PEER_RESERVE_DISTURBANCE));
    app.add_option("--gossipfanoutdegree", optGossipFanoutDegree,
      "Peers each gossip hop forwards to, a random subset of funded peers "
      "(0 = forward to every peer)")
      ->default_val(std::to_string(DEFAULT_GOSSIP_FANOUT_DEGREE));
    app.add_option("--adminsocket", optAdminSocket,
      "Admin console Unix socket path (empty = disabled)")->default_val("");
    app.add_option("--webport", optWebPort,
      "Web dashboard port (0 = disabled). Loopback only, no auth — "
      "reach it via SSH tunnel.")->default_val("0");
    app.add_option("--webbind", optWebBind,
      "Web dashboard bind address (loopback by design)")
      ->default_val(DEFAULT_WEB_BIND);
    app.add_flag("--web-allow-public", optWebAllowPublic,
      "Permit a non-loopback web_bind despite the dashboard having no auth "
      "(exposes a credit/debit surface; off by default)");
    app.add_option("--rpcport", optRpcPort,
      "Dedicated MINX/RUDP UDP port for the SYS_RPC syscall "
      "(0 = disabled)")->default_val("0");
    app.add_option("--rpcmaxpending", optRpcMaxPending,
      "SYS_RPC: max concurrent outbound calls in flight")
      ->default_val(std::to_string(DEFAULT_RPC_MAX_PENDING));
    app.add_option("--rpcmaxreqbytes", optRpcMaxRequestBytes,
      "SYS_RPC: max request body size in bytes")
      ->default_val(std::to_string(DEFAULT_RPC_MAX_REQUEST_BYTES));
    app.add_option("--rpcmaxrespbytes", optRpcMaxResponseBytes,
      "SYS_RPC: max response body size in bytes")
      ->default_val(std::to_string(DEFAULT_RPC_MAX_RESPONSE_BYTES));
    app.add_option("--rpctimeoutms", optRpcResponseTimeoutMs,
      "SYS_RPC: per-call response timeout in milliseconds")
      ->default_val(std::to_string(DEFAULT_RPC_RESPONSE_TIMEOUT_MS));
    app.add_option("--rpcrudpbps", optRpcRudpBytesPerSecond,
      "SYS_RPC: per-channel RUDP pacing rate in bytes/sec "
      "(0xFFFFFFFF = unlimited)")
      ->default_val(std::to_string(DEFAULT_RPC_RUDP_BYTES_PER_SECOND));
    app.add_option("--rpcrudpburst", optRpcRudpBurstBytes,
      "SYS_RPC: per-channel RUDP burst bytes "
      "(0xFFFFFFFF = unlimited)")
      ->default_val(std::to_string(DEFAULT_RPC_RUDP_BURST_BYTES));
    app.add_option("--rpcrudpmaxchannels",
      optRpcRudpMaxChannelsPerPeer,
      "rpc_port RUDP: max RUDP channels per peer (a program of another "
      "server needs one for each visitor that it serves at one time)")
      ->default_val(std::to_string(DEFAULT_RPC_RUDP_MAX_CHANNELS_PER_PEER));
    app.add_option("--rpcrudpmaxreorderbytes",
      optRpcRudpMaxReorderBytesPerChannel,
      "rpc_port RUDP: per-channel reorder buffer cap in bytes "
      "(-1 = library default)")
      ->default_val(std::to_string(DEFAULT_RPC_RUDP_MAX_REORDER_BYTES));
    app.add_option("--rpcrudpmaxreordermsgs",
      optRpcRudpMaxReorderMsgsPerChannel,
      "rpc_port RUDP: per-channel reorder buffer cap in messages "
      "(-1 = library default)")
      ->default_val(std::to_string(DEFAULT_RPC_RUDP_MAX_REORDER_MSGS));
    app.add_option("--rpcrudpidlesecs", optRpcRudpChannelIdleSecs,
      "rpc_port RUDP channel idle-GC timeout in seconds. A channel "
      "with no traffic for this long is dropped; raise it for long-lived "
      "interactive dial terminals where a human pauses between commands.")
      ->default_val(std::to_string(DEFAULT_RPC_RUDP_CHANNEL_IDLE_SECS));
    app.add_option("--peer", optPeers,
      "Peer server as key@host:port (repeatable)");

#ifdef CES_MAIL
    // --- Mail relay (ces.mail.send / builtin:mail) ---
    app.add_option("--mailrelayhost", optMailRelayHost,
      "SMTP submission relay host for outbound mail (empty = log + drop)")
      ->default_val("");
    app.add_option("--mailrelayport", optMailRelayPort,
      "SMTP submission relay port")
      ->default_val(std::to_string(DEFAULT_MAIL_RELAY_PORT));
    app.add_option("--mailfrom", optMailFrom,
      "From address for outbound mail")->default_val("");
    app.add_option("--mailuser", optMailUser,
      "SMTP AUTH LOGIN user (empty = no AUTH)")->default_val("");
    app.add_option("--mailpass", optMailPass,
      "SMTP AUTH LOGIN password (empty = no AUTH)")->default_val("");
    app.add_option("--mailfeepermb", optMailFeePerMB,
      "Raw credit units burned per MB of outgoing mail (0 = only for programs in /s/)")
      ->default_val("0");
    app.add_option("--mailmaxencodedbytes", optMailMaxEncodedBytes,
      "Max encoded size of one email, bytes")
      ->default_val(std::to_string(DEFAULT_MAIL_MAX_ENCODED_BYTES));
#endif  // CES_MAIL

    // --- builtin:think ---
    app.add_option("--thinkbaseurl", optThinkBaseUrl,
      "OpenAI-format API base URL for builtin:think")
      ->default_val(DEFAULT_THINK_BASE_URL);
    app.add_option("--thinkmodel", optThinkModel,
      "Model name for builtin:think")->default_val(DEFAULT_THINK_MODEL);
    app.add_option("--thinkapikeyfile", optThinkApiKeyFile,
      "File that holds the builtin:think API key (empty = THINK off)")
      ->default_val("");
    app.add_option("--thinkreasoning", optThinkReasoning,
      "Turn on model reasoning for builtin:think")->default_val("false");
    app.add_option("--thinkreasoningeffort", optThinkReasoningEffort,
      "OpenAI/Gemini reasoning_effort for builtin:think (empty = auto)")
      ->default_val("");
    app.add_option("--thinkfeein", optThinkFeeIn,
      "Raw credits per 1M uncached input tokens (0 = THINK off)")
      ->default_val("0");
    app.add_option("--thinkfeecachedin", optThinkFeeCachedIn,
      "Raw credits per 1M cached input tokens")->default_val("0");
    app.add_option("--thinkfeeout", optThinkFeeOut,
      "Raw credits per 1M output tokens (0 = THINK off)")->default_val("0");
    app.add_option("--thinkmaxouttokens", optThinkMaxOutTokens,
      "max_tokens of every builtin:think call")
      ->default_val(std::to_string(DEFAULT_THINK_MAX_OUT_TOKENS));
    app.add_option("--thinkmaxinputbytes", optThinkMaxInputBytes,
      "Largest builtin:think prompt, bytes")
      ->default_val(std::to_string(DEFAULT_THINK_MAX_INPUT_BYTES));
    app.add_option("--thinkcontexttokens", optThinkContextTokens,
      "Ceiling on the model's context window told to callers, in tokens "
      "(0 = the window that the model API states)")->default_val("0");
    app.add_option("--thinktimeoutsecs", optThinkTimeoutSecs,
      "Timeout of one builtin:think call, seconds")
      ->default_val(std::to_string(DEFAULT_THINK_TIMEOUT_SECS));
    app.add_option("--thinkmaxconcurrent", optThinkMaxConcurrent,
      "builtin:think calls in flight")
      ->default_val(std::to_string(DEFAULT_THINK_MAX_CONCURRENT));
    app.add_option("--thinksubsidybudget", optThinkSubsidyBudget,
      "builtin:think subsidy heat budget, raw credits (0 = off)")
      ->default_val("0");
    app.add_option("--thinksubsidytausecs", optThinkSubsidyTauSecs,
      "builtin:think subsidy cool-down time constant, seconds (0 = off)")
      ->default_val("0");
    app.add_option("--thinksubsidyfloorbp", optThinkSubsidyFloorBp,
      "builtin:think subsidy price multiplier at rest, bp of full price "
      "(1 = 99.99% off; 10000 = off)")
      ->default_val(std::to_string(DEFAULT_THINK_SUBSIDY_FLOOR_BP));

    // --- File-storage feature (CesPlex builtin:file) ---
    app.add_option("--filestoremaxbytes", optFileStoreMaxBytes,
      "Cap on the bytes that users store in /h/, /f/ and /p/ (0 = no user "
      "storage; /s/ is served whenever builtin:file is mounted)")
      ->default_val("0");
    app.add_option("--filestoredir", optFileStoreDir,
      "File-storage directory (empty = <datadir>/cesfilestore/)")
      ->default_val("");
    app.add_option("--extensionsdir", optExtensionsDir,
      "Read-only extension catalog directory (empty = none)")
      ->default_val("");
    app.add_option("--extfundingperday", optExtFundingPerDay,
      "Extension funding budget: global raw credit units/day the server grants "
      "ces.request_funds petitions (0 = off)")->default_val(std::to_string(DEFAULT_EXT_FUNDING_PER_DAY));
    app.add_option("--extlocalbudget", optExtLocalBudget,
      "Local extension budget: raw credit units each /s/ program account is topped "
      "up to on boot and daily (0 = off)")->default_val(std::to_string(DEFAULT_EXT_LOCAL_BUDGET));
    app.add_option("--feefilerent", optFeeFileRent,
      "File-storage rent fee (credits per byte per day, -1 = default)");
    app.add_option("--feefilewrite", optFeeFileWrite,
      "File-storage write fee (credits per KB, -1 = default)");
    app.add_option("--feefileread", optFeeFileRead,
      "File-storage read fee (credits per KB, -1 = default)");
    app.add_option("--cesplexmount", optCesplexMounts,
      "CesPlex mount as proto=target "
      "(e.g. /ces/file/1=builtin:file; repeatable)");

    // --- Compute feature (CesPlex builtin:compute) ---
    app.add_option("--computemaxinstances", optComputeMaxInstances,
      "Compute feature max concurrent instances "
      "(0 = feature off)")->default_val("0");
    app.add_option("--computeportbase", optComputePortBase,
      "Base UDP port for the L2 compute program range. 0 = no range: the "
      "instances run local-only. Open [base, base+count-1] at the firewall "
      "to match.")->default_val("0");
    app.add_option("--computeportcount", optComputePortCount,
      "Number of UDP ports in the L2 compute program range "
      "(independent of computemaxinstances).")->default_val("0");
    app.add_option("--computeprocessmemmax", optComputeProcessMemMax,
      "Per-process memory ceiling in bytes (child RLIMIT_AS)")
      ->default_val(std::to_string(DEFAULT_COMPUTE_PROCESS_MEM_MAX));
    app.add_option("--computeclientpoolsize", optComputeClientPoolSize,
      "Worker threads per Lua child for outbound file_client/compute_client "
      "calls (concurrent in-flight verb round-trips; clamped 1..64)")
      ->default_val(std::to_string(DEFAULT_COMPUTE_CLIENT_POOL_SIZE));
    app.add_option("--feecomputecpusec", optFeeComputeCpuSec,
      "Compute fee for CPU time (credits per second, -1 = default)");
    app.add_option("--feecomputerssbyteday", optFeeComputeRssByteSec,
      "Compute fee for RSS (credits per byte per day, -1 = default)");
    app.add_option("--feecomputenetbyte", optFeeComputeNetByte,
      "Compute fee for outbound app bytes (credits per byte, -1 = default)");
    app.add_option("--feecomputeslotsec", optFeeComputeSlotSec,
      "Compute fee for just existing / occupying a monitoring slot "
      "(credits per second, -1 = default)");
    app.add_option("--feebucketbytesec", optFeeBucketByteSec,
      "Bucket cache fee per byte per second of declared capacity "
      "(credits, -1 = derive from feeComputeRssByteDay)");
    app.add_option("--computepayoutfactor", optComputePayoutFactor,
      "A channel that ATTACHes to a compute instance costs its caller the network "
      "price times this factor (1 to 10000). The part above the price "
      "goes to the program's account")
      ->default_val(DEFAULT_COMPUTE_PAYOUT_FACTOR_BP / 10000.0);
    app.add_option("--feenetkibsent", optFeeNetKiBSent,
      "Net meter: credits per KiB sent server->client (0 = derive default)");
    app.add_option("--feenetkibreceived", optFeeNetKiBReceived,
      "Net meter: credits per KiB received client->server (0 = derive default)");
    app.add_option("--feenetchannelsec", optFeeNetChannelSec,
      "Net meter: credits per channel-second open (0 = derive default)");
    app.add_option("--feenetmembyteday", optFeeNetMemByteDay,
      "Net meter: credits per RUDP-buffer byte-day (0 = derive default)");
    app.add_option("--computeworkdir", optComputeWorkDir,
      "Compute per-instance scratch / IPC socket dir "
      "(empty = <datadir>/cescompute/)")->default_val("");
    app.add_option("--computeuser", optComputeUser,
      "Unix user cesluad child processes drop to")
      ->default_val(DEFAULT_COMPUTE_USER);
    app.add_option("--computechildbinary", optComputeChildBinary,
      "Compute child binary path. Empty default = auto-discover "
      "`cesluajitd` next to ces's own binary (/proc/self/exe), with "
      "bare-name PATH fallback. Set explicitly to bypass discovery.");
    app.add_option("--computeworkerbinary", optComputeWorkerBinary,
      "Compute multi-isolate worker binary path (default auto-discover cesluaworkerd)");
    app.add_option("--computeworkercount", optComputeWorkerCount,
      "Target cesluaworkerd shard process count (0 = auto-scale)")
      ->default_val("0");
    app.add_option("--computemicromemmax", optComputeMicroMemMax,
      "Per-isolate hard memory ceiling in bytes for micro-tier services")
      ->default_val(std::to_string(DEFAULT_COMPUTE_MICRO_MEM_MAX));
    app.add_option("--computemicroquantumms", optComputeMicroQuantumMs,
      "Per-dispatch CPU hook quantum in ms for micro-tier services")
      ->default_val(std::to_string(DEFAULT_COMPUTE_MICRO_QUANTUM_MS));
    app.add_option("--computemembudget", optComputeMemBudget,
      "Pool-wide RAM budget in bytes for cgroup v2 / pressure hibernation (0 = 50% host RAM)")
      ->default_val("0");
    app.add_option("--computecpubudgetpct", optComputeCpuBudgetPct,
      "Pool-wide cgroup v2 CPU % cap across host cores (0 = uncapped)")
      ->default_val("0");

    // --- /s/ extensions ---
    // Repeatable: --extension dice --extension chat. Each entry
    // is the basename of a Lua file the operator deployed to
    // <storeDir>/s/<name>.lua; the server autolaunches one
    // cesluajitd instance per entry at boot.
    app.add_option("--extension", optExtensions,
      "Autolaunch /s/<name>.lua at boot (repeatable)");

    // -- Subcommands (mutually exclusive with running the server) --
    cmd_credit = app.add_subcommand("credit",
      "Credit an account and exit (the server of this ledger must be stopped)");
    cmd_credit->add_option("amount", optCreditAmount,
      "Amount to credit, raw units (1 credit = 100000000)")->required();
    cmd_credit->add_option("account", optCreditAccount,
      "Full public key hex (64 chars)")->required();

    cmd_debit = app.add_subcommand("debit",
      "Debit an account and exit (the server of this ledger must be stopped)");
    cmd_debit->add_option("amount", optDebitAmount,
      "Amount to debit, raw units (1 credit = 100000000)")->required();
    cmd_debit->add_option("account", optDebitAccount,
      "Full public key hex (64 chars)")->required();

    cmd_snapshot = app.add_subcommand("snapshot",
      "Load data, write a snapshot, and exit (the server of this ledger must "
      "be stopped)");

    app.require_subcommand(0, 1);
    ces::readNumbersAsDecimal(app);

    app.parse(argc, argv);
  } catch (const CLI::ParseError& e) {
    return app.exit(e);
  }

  // -- --config with no argument: dump default config and exit --
  if (app.count("--config") && optConfigFile.empty()) {
    dumpDefaultConfig();
    return 0;
  }

  // -- Load config file (if provided), then let CLI switches override --
  if (!optConfigFile.empty()) {
    try {
      auto tbl = toml::parse_file(optConfigFile);

      // The top-level keys that this loader reads. A key of the file that is
      // not in it has no effect, and the loader says so at the end.
      std::set<std::string> readKeys;

      // Helper: apply a TOML value into `var` only if the matching CLI
      // flag wasn't explicitly set on the command line. Precedence is
      // CLI > TOML > compiled default.
      auto applyIfDefault = [&](const char* tomlKey, auto& var,
                                 const char* cliFlag) {
        readKeys.insert(tomlKey);
        if (app[cliFlag]->count() != 0)
          return;  // CLI wins
        auto v = tbl[tomlKey];
        if (!v)
          return;  // not in config file
        using T = std::decay_t<decltype(var)>;
        if constexpr (std::is_unsigned_v<T> && !std::is_same_v<T, bool>) {
          // -1 means the default. A cast would make it the largest number.
          if (auto n = v.template value<int64_t>(); n && *n < 0) {
            std::cerr << "Warning: the config key \"" << tomlKey
                      << "\" cannot be negative. ces uses its default.\n";
            return;
          }
        }
        if constexpr (std::is_same_v<T, std::string> ||
                      std::is_same_v<T, bool> || std::is_same_v<T, double>) {
          if (auto x = v.template value<T>()) {
            var = *x;
            return;
          }
        } else {
          if (auto n = v.template value<int64_t>(); n && std::in_range<T>(*n)) {
            var = static_cast<T>(*n);
            return;
          }
        }
        // For example a number in quotes, or one that is too large.
        std::cerr << "Warning: ces cannot use the value of the config key \""
                  << tomlKey << "\" (its type or its size is wrong). ces uses "
                  << "its default.\n";
      };

      applyIfDefault("log_level", optLogLevel, "--loglevel");
      applyIfDefault("data_dir", optDataDir, "--datadir");
      applyIfDefault("port", optServerPort, "--port");
      applyIfDefault("server_key", optServerPrivKey, "--serverkey");
      applyIfDefault("server_key_file", optServerKeyFile, "--serverkeyfile");
      if (tbl["server_key"] && tbl["server_key_file"]) {
        std::cerr << "Error: the config sets server_key and server_key_file. Keep one.\n";
        return 1;
      }
      applyIfDefault("min_difficulty", optMinDiff, "--mindiff");
      applyIfDefault("pow_delay", optPoWDelay, "--powdelay");
      applyIfDefault("nonceless_delay", optNoncelessDelay, "--noncelessdelay");
      applyIfDefault("spend_slot_size", optSpendSlotSize, "--spendslotsize");
      applyIfDefault("no_pow_engine", optNoPowEngine, "--nopowengine");
      applyIfDefault("cache_only_pow", optCacheOnlyPoWEngine, "--cacheonlypowengine");
      applyIfDefault("threads", optTaskThreads, "--threads");
      applyIfDefault("min_accounts", optMinAcc, "--minacc");
      applyIfDefault("max_accounts", optMaxAcc, "--maxacc");
      applyIfDefault("min_assets", optMinAsset, "--minasset");
      applyIfDefault("max_assets", optMaxAsset, "--maxasset");
      applyIfDefault("min_aliases", optMinAlias, "--minalias");
      applyIfDefault("max_aliases", optMaxAlias, "--maxalias");
      applyIfDefault("flush_value", optFlushValue, "--flushvalue");
      applyIfDefault("max_log_size_gb", optMaxLogSizeGB, "--maxlogsize");
      applyIfDefault("server_name", optServerName, "--servername");
      applyIfDefault("web_gateway", optWebGateway, "--webgateway");
      applyIfDefault("peer_target", optPeerTarget, "--peertarget");
      applyIfDefault("peer_pow_inbound_reciprocation_bps",
                     optPeerPowInboundReciprocationBps,
                     "--peerpowinboundreciprocationbps");
      applyIfDefault("peer_miner_interval", optPeerMinerInterval,
                     "--peerminerinterval");
      applyIfDefault("max_peers", optMaxPeers, "--maxpeers");
      applyIfDefault("max_peer_reserve_disturbance", optMaxPeerReserveDisturbance,
                     "--maxpeerreservedisturbance");
      applyIfDefault("gossip_fanout_degree", optGossipFanoutDegree,
                     "--gossipfanoutdegree");
      applyIfDefault("admin_socket", optAdminSocket, "--adminsocket");
      applyIfDefault("web_port", optWebPort, "--webport");
      applyIfDefault("web_bind", optWebBind, "--webbind");
      applyIfDefault("web_allow_public", optWebAllowPublic, "--web-allow-public");
      applyIfDefault("rpc_port", optRpcPort, "--rpcport");
      applyIfDefault("rpc_max_pending", optRpcMaxPending, "--rpcmaxpending");
      applyIfDefault("rpc_max_request_bytes", optRpcMaxRequestBytes, "--rpcmaxreqbytes");
      applyIfDefault("rpc_max_response_bytes", optRpcMaxResponseBytes, "--rpcmaxrespbytes");
      applyIfDefault("rpc_response_timeout_ms", optRpcResponseTimeoutMs, "--rpctimeoutms");
      applyIfDefault("rpc_rudp_bytes_per_second", optRpcRudpBytesPerSecond, "--rpcrudpbps");
      applyIfDefault("rpc_rudp_burst_bytes", optRpcRudpBurstBytes, "--rpcrudpburst");

      // [rpc_rudp] table — transport caps on the rpc_port. Mirror the
      // CLI > TOML precedence the rest of the loader uses.
      readKeys.insert("rpc_rudp");
      if (auto t = tbl["rpc_rudp"].as_table()) {
        // The keys of [rpc_rudp] that this loader reads, as for the top level.
        std::set<std::string> rpcKeys;
        auto rpcKey = [&](const char* name) {
          rpcKeys.insert(name);
          return (*t)[name];
        };
        auto maxChannels = rpcKey("max_channels_per_peer");
        auto reorderBytes = rpcKey("max_reorder_bytes_per_channel");
        auto reorderMsgs = rpcKey("max_reorder_msgs_per_channel");
        auto idleSecs = rpcKey("channel_idle_secs");
        if (app["--rpcrudpmaxchannels"]->count() == 0) {
          if (auto v = maxChannels.value<int64_t>(); v && *v >= 0)
            optRpcRudpMaxChannelsPerPeer = static_cast<uint64_t>(*v);
        }
        if (app["--rpcrudpmaxreorderbytes"]->count() == 0) {
          if (auto v = reorderBytes.value<int64_t>())
            optRpcRudpMaxReorderBytesPerChannel = *v;
        }
        if (app["--rpcrudpmaxreordermsgs"]->count() == 0) {
          if (auto v = reorderMsgs.value<int64_t>())
            optRpcRudpMaxReorderMsgsPerChannel = *v;
        }
        if (app["--rpcrudpidlesecs"]->count() == 0) {
          if (auto v = idleSecs.value<int64_t>(); v && *v > 0)
            optRpcRudpChannelIdleSecs = static_cast<uint32_t>(*v);
        }
        for (const auto& [k, v] : *t) {
          if (!rpcKeys.count(std::string(k.str())))
            std::cerr << "Warning: the config key \"rpc_rudp." << k.str()
                      << "\" has no effect in this build of ces.\n";
        }
      }

      // Fees: config uses the same -1 = unset convention as the CLI.
      applyIfDefault("fee_account", optFeeAccount, "--feeaccount");
      applyIfDefault("fee_asset",   optFeeAsset,   "--feeasset");
      applyIfDefault("fee_tx",      optFeeTx,      "--feetx");
      applyIfDefault("fee_query",   optFeeQuery,   "--feequery");
      applyIfDefault("fee_vm_mult", optFeeVmMult,  "--feevmmult");
      // fee_discount_enabled = false is the TOML form of --nofeediscount.
      readKeys.insert("fee_discount_enabled");
      if (app["--nofeediscount"]->count() == 0) {
        if (auto v = tbl["fee_discount_enabled"].value<bool>())
          optNoFeeDiscount = !*v;
      }

      // File-storage feature knobs.
      applyIfDefault("file_store_max_bytes", optFileStoreMaxBytes,
                     "--filestoremaxbytes");
      applyIfDefault("file_store_dir", optFileStoreDir, "--filestoredir");
      applyIfDefault("extensions_dir", optExtensionsDir, "--extensionsdir");
      applyIfDefault("ext_funding_per_day", optExtFundingPerDay,
                     "--extfundingperday");
      applyIfDefault("ext_local_budget", optExtLocalBudget,
                     "--extlocalbudget");
      applyIfDefault("fee_file_rent",  optFeeFileRent,  "--feefilerent");
      applyIfDefault("fee_file_write", optFeeFileWrite, "--feefilewrite");
      applyIfDefault("fee_file_read",  optFeeFileRead,  "--feefileread");

#ifdef CES_MAIL
      // Mail relay (ces.mail.send / builtin:mail).
      applyIfDefault("mail_relay_host", optMailRelayHost, "--mailrelayhost");
      applyIfDefault("mail_relay_port", optMailRelayPort, "--mailrelayport");
      applyIfDefault("mail_from",       optMailFrom,      "--mailfrom");
      applyIfDefault("mail_user",       optMailUser,      "--mailuser");
      applyIfDefault("mail_pass",       optMailPass,      "--mailpass");
      applyIfDefault("mail_fee_per_mb", optMailFeePerMB,  "--mailfeepermb");
      applyIfDefault("mail_max_encoded_bytes", optMailMaxEncodedBytes,
                     "--mailmaxencodedbytes");
#endif  // CES_MAIL

      // builtin:think.
      applyIfDefault("think_base_url", optThinkBaseUrl, "--thinkbaseurl");
      applyIfDefault("think_model", optThinkModel, "--thinkmodel");
      applyIfDefault("think_api_key_file", optThinkApiKeyFile,
                     "--thinkapikeyfile");
      applyIfDefault("think_reasoning", optThinkReasoning, "--thinkreasoning");
      applyIfDefault("think_reasoning_effort", optThinkReasoningEffort,
                     "--thinkreasoningeffort");
      applyIfDefault("think_fee_in", optThinkFeeIn, "--thinkfeein");
      applyIfDefault("think_fee_cached_in", optThinkFeeCachedIn,
                     "--thinkfeecachedin");
      applyIfDefault("think_fee_out", optThinkFeeOut, "--thinkfeeout");
      applyIfDefault("think_max_out_tokens", optThinkMaxOutTokens,
                     "--thinkmaxouttokens");
      applyIfDefault("think_max_input_bytes", optThinkMaxInputBytes,
                     "--thinkmaxinputbytes");
      applyIfDefault("think_context_tokens", optThinkContextTokens,
                     "--thinkcontexttokens");
      applyIfDefault("think_timeout_secs", optThinkTimeoutSecs,
                     "--thinktimeoutsecs");
      applyIfDefault("think_max_concurrent", optThinkMaxConcurrent,
                     "--thinkmaxconcurrent");
      applyIfDefault("think_subsidy_budget", optThinkSubsidyBudget,
                     "--thinksubsidybudget");
      applyIfDefault("think_subsidy_tau_secs", optThinkSubsidyTauSecs,
                     "--thinksubsidytausecs");
      applyIfDefault("think_subsidy_floor_bp", optThinkSubsidyFloorBp,
                     "--thinksubsidyfloorbp");

      // Compute feature knobs.
      applyIfDefault("compute_max_instances",    optComputeMaxInstances,
                     "--computemaxinstances");
      applyIfDefault("compute_port_base",        optComputePortBase,
                     "--computeportbase");
      applyIfDefault("compute_port_count",       optComputePortCount,
                     "--computeportcount");
      applyIfDefault("compute_process_mem_max",  optComputeProcessMemMax,
                     "--computeprocessmemmax");
      applyIfDefault("compute_client_pool_size", optComputeClientPoolSize,
                     "--computeclientpoolsize");
      applyIfDefault("fee_compute_cpu_sec",      optFeeComputeCpuSec,
                     "--feecomputecpusec");
      applyIfDefault("fee_compute_rss_byte_day", optFeeComputeRssByteSec,
                     "--feecomputerssbyteday");
      applyIfDefault("fee_compute_net_byte",     optFeeComputeNetByte,
                     "--feecomputenetbyte");
      applyIfDefault("fee_compute_slot_sec",     optFeeComputeSlotSec,
                     "--feecomputeslotsec");
      applyIfDefault("fee_bucket_byte_sec",      optFeeBucketByteSec,
                     "--feebucketbytesec");
      applyIfDefault("compute_payout_factor",    optComputePayoutFactor,
                     "--computepayoutfactor");
      applyIfDefault("fee_net_kib_sent",         optFeeNetKiBSent,
                     "--feenetkibsent");
      applyIfDefault("fee_net_kib_received",     optFeeNetKiBReceived,
                     "--feenetkibreceived");
      applyIfDefault("fee_net_channel_sec",      optFeeNetChannelSec,
                     "--feenetchannelsec");
      applyIfDefault("fee_net_mem_byte_day",     optFeeNetMemByteDay,
                     "--feenetmembyteday");
      applyIfDefault("compute_work_dir",         optComputeWorkDir,
                     "--computeworkdir");
      applyIfDefault("compute_user",             optComputeUser,
                     "--computeuser");
      applyIfDefault("compute_child_binary",     optComputeChildBinary,
                     "--computechildbinary");
      applyIfDefault("compute_worker_binary",    optComputeWorkerBinary,
                     "--computeworkerbinary");
      applyIfDefault("compute_worker_count",     optComputeWorkerCount,
                     "--computeworkercount");
      applyIfDefault("compute_micro_mem_max",    optComputeMicroMemMax,
                     "--computemicromemmax");
      applyIfDefault("compute_micro_quantum_ms", optComputeMicroQuantumMs,
                     "--computemicroquantumms");
      applyIfDefault("compute_mem_budget",       optComputeMemBudget,
                     "--computemembudget");
      applyIfDefault("compute_cpu_budget_pct",   optComputeCpuBudgetPct,
                     "--computecpubudgetpct");

      // /s/ extensions from config. Names are arbitrary; any
      // truthy entry enables autolaunch of /s/<name>.lua. CLI's
      // repeatable --extension overrides the TOML list when set.
      //   [extension]
      //   dice = 1
      //   chat = 1
      readKeys.insert("extension");
      if (optExtensions.empty()) {
        if (auto t = tbl["extension"].as_table()) {
          for (auto& [k, v] : *t) {
            bool enabled = false;
            if (auto i = v.value<int64_t>()) enabled = (*i != 0);
            else if (auto b = v.value<bool>()) enabled = *b;
            if (enabled) optExtensions.push_back(std::string(k.str()));
          }
        }
      }

      // Operator content-moderation agent ([agent] table):
      //   [agent]
      //   enabled = true
      //   action = "quarantine"
      //   zones = ["/h/", "/f/", "/p/", "/c/", "/k/"]
      //   daily_token_budget = 2000000
      readKeys.insert("agent");
      if (auto agTbl = tbl["agent"].as_table()) {
        if (auto b = (*agTbl)["enabled"].value<bool>()) optAgent.enabled = *b;
        if (auto s = (*agTbl)["action"].value<std::string>()) optAgent.action = *s;
        if (auto n = (*agTbl)["daily_token_budget"].value<int64_t>())
          if (*n >= 0) optAgent.dailyTokenBudget = static_cast<uint64_t>(*n);
        if (auto n = (*agTbl)["max_scan_bytes"].value<int64_t>())
          optAgent.maxScanBytes = static_cast<uint32_t>(
              std::clamp<int64_t>(*n, 1024, 32LL * 1024 * 1024));
        if (auto n = (*agTbl)["chunk_bytes"].value<int64_t>())
          optAgent.chunkBytes = static_cast<uint32_t>(
              std::clamp<int64_t>(*n, 1024, 262144));
        if (auto n = (*agTbl)["score_threshold"].value<int64_t>())
          if (*n >= 0 && *n <= 1000)
            optAgent.scoreThreshold = static_cast<uint32_t>(*n);
        if (auto b = (*agTbl)["vision_enabled"].value<bool>())
          optAgent.visionEnabled = *b;
        if (auto s = (*agTbl)["base_url"].value<std::string>())
          optAgent.baseUrl = *s;
        if (auto s = (*agTbl)["model"].value<std::string>()) optAgent.model = *s;
        if (auto s = (*agTbl)["api_key_file"].value<std::string>())
          optAgent.apiKeyFile = *s;
        if (auto b = (*agTbl)["reasoning"].value<bool>())
          optAgent.reasoning = *b;
        if (auto s = (*agTbl)["reasoning_effort"].value<std::string>())
          optAgent.reasoningEffort = *s;
        if (auto n = (*agTbl)["timeout_secs"].value<int64_t>())
          if (*n > 0)
            optAgent.timeoutSecs = static_cast<uint32_t>(
                std::clamp<int64_t>(*n, 5, 3600));
        if (auto s = (*agTbl)["work_dir"].value<std::string>()) optAgent.workDir = *s;
        if (auto n = (*agTbl)["quarantine_ttl_hours"].value<int64_t>())
          if (*n >= 0)
            optAgent.quarantineTtlHours = static_cast<uint32_t>(
                std::clamp<int64_t>(*n, 0, 876'000));
        if (auto arr = (*agTbl)["zones"].as_array()) {
          optAgent.zones.clear();
          for (auto& elem : *arr) {
            if (auto z = elem.value<std::string>()) {
              // Hard invariant: never allow /m/ private mail or /s/ server zone scanning.
              if (z->rfind("/m", 0) != 0 && z->rfind("/s", 0) != 0)
                optAgent.zones.push_back(*z);
            }
          }
        }
        static const std::set<std::string> kAgentKeys = {
            "enabled", "action", "daily_token_budget", "max_scan_bytes",
            "chunk_bytes", "score_threshold", "vision_enabled", "base_url",
            "model", "api_key_file", "reasoning", "reasoning_effort",
            "timeout_secs", "work_dir", "quarantine_ttl_hours", "zones"};
        for (const auto& [k, v] : *agTbl) {
          if (!kAgentKeys.count(std::string(k.str()))) {
            std::cerr << "Warning: the [agent] config key \"" << k.str()
                      << "\" has no effect in this build of ces.\n";
          }
        }
      }

      // Paid opaque-handle Lua audit ([audit] table, fat-struct config).
      readKeys.insert("audit");
      if (auto auTbl = tbl["audit"].as_table()) {
        if (auto n = (*auTbl)["flat_fee"].value<int64_t>())
          if (*n >= 0) optAudit.flatFee = static_cast<uint64_t>(*n);
        if (auto n = (*auTbl)["byte_fee"].value<int64_t>())
          if (*n >= 0) optAudit.byteFee = static_cast<uint64_t>(*n);
        if (auto n = (*auTbl)["llm_surcharge"].value<int64_t>())
          if (*n >= 0) optAudit.llmSurcharge = static_cast<uint64_t>(*n);
        if (auto n = (*auTbl)["max_script_bytes"].value<int64_t>())
          optAudit.maxScriptBytes = static_cast<uint32_t>(
              std::clamp<int64_t>(*n, 256, 262144));
        if (auto n = (*auTbl)["max_ops"].value<int64_t>())
          optAudit.maxOps = static_cast<uint32_t>(
              std::clamp<int64_t>(*n, 1, 4096));
        if (auto n = (*auTbl)["max_slices"].value<int64_t>())
          optAudit.maxSlices = static_cast<uint32_t>(
              std::clamp<int64_t>(*n, 1, 1024));
        if (auto n = (*auTbl)["max_handles"].value<int64_t>())
          optAudit.maxHandles = static_cast<uint32_t>(
              std::clamp<int64_t>(*n, 1, 1024));
        if (auto n = (*auTbl)["max_submits"].value<int64_t>())
          optAudit.maxSubmits = static_cast<uint32_t>(
              std::clamp<int64_t>(*n, 1, 16));
        if (auto n = (*auTbl)["max_param_bytes"].value<int64_t>())
          optAudit.maxParamBytes = static_cast<uint32_t>(
              std::clamp<int64_t>(*n, 64, 65536));
        if (auto n = (*auTbl)["max_handle_bytes"].value<int64_t>())
          optAudit.maxHandleBytes = static_cast<uint32_t>(
              std::clamp<int64_t>(*n, 1024, 64LL * 1024 * 1024));
        if (auto n = (*auTbl)["max_total_bytes"].value<int64_t>())
          optAudit.maxTotalBytes = static_cast<uint32_t>(
              std::clamp<int64_t>(*n, 1024, 256LL * 1024 * 1024));
        if (auto n = (*auTbl)["max_lua_instructions"].value<int64_t>())
          optAudit.maxLuaInstructions = static_cast<uint32_t>(
              std::clamp<int64_t>(*n, 1000, 10'000'000));
        if (auto n = (*auTbl)["timeout_ms"].value<int64_t>())
          optAudit.timeoutMs = static_cast<uint32_t>(
              std::clamp<int64_t>(*n, 100, 60'000));
        if (auto n = (*auTbl)["max_concurrent"].value<int64_t>())
          optAudit.maxConcurrent = static_cast<uint32_t>(
              std::clamp<int64_t>(*n, 1, 64));
        if (auto n = (*auTbl)["review_cache_max"].value<int64_t>())
          if (*n >= 0)
            optAudit.reviewCacheMax = static_cast<uint32_t>(
                std::clamp<int64_t>(*n, 0, 100'000));
        if (auto n = (*auTbl)["score_threshold"].value<int64_t>())
          if (*n >= 0 && *n <= 1000)
            optAudit.scoreThreshold = static_cast<uint32_t>(*n);
        if (auto s = (*auTbl)["action"].value<std::string>()) {
          if (*s == "report" || *s == "quarantine" || *s == "delete") {
            optAudit.action = *s;
          } else {
            std::cerr << "Warning: invalid [audit] action \"" << *s
                      << "\"; using \"quarantine\".\n";
          }
        }
        if (auto b = (*auTbl)["enable_llm"].value<bool>())
          optAudit.enableLlm = *b;
        if (auto b = (*auTbl)["enable_think_fallback"].value<bool>())
          optAudit.enableThinkFallback = *b;
        if (auto b = (*auTbl)["vision_enabled"].value<bool>())
          optAudit.visionEnabled = *b;
        if (auto b = (*auTbl)["block_sha256_on_flag"].value<bool>())
          optAudit.addSha256BlockOnFlag = *b;
        if (auto s = (*auTbl)["policy"].value<std::string>())
          optAudit.policyText = *s;
        if (auto arr = (*auTbl)["zones"].as_array()) {
          optAudit.zones.clear();
          for (auto& elem : *arr) {
            if (auto z = elem.value<std::string>()) {
              if (z->rfind("/m", 0) != 0 && z->rfind("/s", 0) != 0)
                optAudit.zones.push_back(*z);
            }
          }
        }
        static const std::set<std::string> kAuditKeys = {
            "flat_fee", "byte_fee", "llm_surcharge", "max_script_bytes",
            "max_ops", "max_slices", "max_handles", "max_submits",
            "max_param_bytes", "max_handle_bytes", "max_total_bytes",
            "max_lua_instructions", "timeout_ms", "max_concurrent",
            "review_cache_max", "score_threshold", "action", "zones",
            "enable_llm", "enable_think_fallback", "vision_enabled",
            "block_sha256_on_flag", "policy"};
        for (const auto& [k, v] : *auTbl) {
          if (!kAuditKeys.count(std::string(k.str()))) {
            std::cerr << "Warning: the [audit] config key \"" << k.str()
                      << "\" has no effect in this build of ces.\n";
          }
        }
      }

      // CesPlex mounts from config (only if no --cesplexmount on CLI).
      // TOML shape:
      //   [cesplex_mounts]
      //   "/ces/file/1" = "builtin:file"
      readKeys.insert("cesplex_mounts");
      if (optCesplexMounts.empty()) {
        if (auto t = tbl["cesplex_mounts"].as_table()) {
          for (auto& [k, v] : *t) {
            auto s = v.value<std::string>();
            if (s && !s->empty())
              optCesplexMounts.push_back(
                std::string(k.str()) + "=" + *s);
          }
        }
      }

      readKeys.insert("gateway_keys");
      if (optGatewayKeys.empty()) {
        if (auto keys = tbl["gateway_keys"].as_array())
          for (const auto& k : *keys)
            optGatewayKeys.push_back(k.value_or(std::string("")));
        else if (auto key = tbl["gateway_keys"])
          optGatewayKeys.push_back(key.value_or(std::string("")));
      }

      // Peers from config (only if no CLI peers specified)
      readKeys.insert("peers");
      if (optPeers.empty()) {
        if (auto peers = tbl["peers"].as_array()) {
          for (auto& p : *peers) {
            if (auto t = p.as_table()) {
              auto key = (*t)["key"].value_or(std::string(""));
              auto addr = (*t)["address"].value_or(std::string(""));
              if (!key.empty() && !addr.empty())
                optPeers.push_back(key + "@" + addr);
            }
          }
        }
      }

      // A key that no line above reads has no effect. Say so, so that a
      // misspelled or retired key does not pass unseen.
      for (const auto& [k, v] : tbl) {
        if (!readKeys.count(std::string(k.str())))
          std::cerr << "Warning: the config key \"" << k.str()
                    << "\" has no effect in this build of ces.\n";
      }

    } catch (const toml::parse_error& err) {
      std::cerr << "Config parse error: " << err.description() << "\n"
                << "  " << err.source().path->c_str() << ":"
                << err.source().begin.line << "\n";
      return 1;
    }
  }

  // -- Setup logging --
  try {
    ces::setupLogger(optLogLevel);
  } catch (const std::exception& e) {
    std::cerr << "ERROR: " << e.what() << std::endl;
    std::exit(1);
  }

  // -- Key generation utilities (exit after) --
  if (optGenerateKeyPair) {
    KeyPair keyPair;
    dumpKeyPair(keyPair);
  }
  if (!optGeneratePubKey.empty()) {
    try {
      dumpKeyPair(KeyPair(optGeneratePubKey));   // ends the process
    } catch (const std::exception&) {
      std::cerr << "Error: --genpubkey needs a private key of 64 hex characters.\n";
      return 1;
    }
  }

  // -- Validate peers (key@host:port) --
  for (auto& p : optPeers) {
    const auto at = p.find('@');
    if (at == std::string::npos) {
      std::cerr << "ERROR: invalid peer format (expected key@host:port): " << p << "\n";
      return 1;
    }
    minx::Hash key;
    try {
      minx::stringToHash(key, p.substr(0, at));
    } catch (const std::exception&) {
      std::cerr << "ERROR: the key of this peer is not 64 hex characters: " << p << "\n";
      return 1;
    }
  }

  // The account of credit and debit. Checked here, before the ledger is loaded.
  minx::Hash cliAccount{};
  if (cmd_credit->parsed() || cmd_debit->parsed()) {
    const std::string& hex =
      cmd_credit->parsed() ? optCreditAccount : optDebitAccount;
    try {
      minx::stringToHash(cliAccount, hex);
    } catch (const std::exception&) {
      std::cerr << "Error: the account must be a public key of 64 hex characters: "
                << hex << "\n";
      return 1;
    }
  }
  for (const auto& hex : optGatewayKeys) {
    if (!is32ByteHex(hex)) {
      std::cerr << "Error: gateway_keys takes public keys of 64 hex characters, not \""
                << hex << "\".\n";
      return 1;
    }
  }

  LOGINFO << "ces start" << VAL("version", CES_GIT_HASH);

  // The key file gives the key, unless -k gives it on the command line.
  if (!optServerKeyFile.empty() && app["--serverkey"]->count() == 0) {
    optServerPrivKey = ces::readServerKeyFile(optServerKeyFile);
    if (optServerPrivKey.empty()) {
      std::cerr << "Error: no server key in server_key_file " << optServerKeyFile << "\n";
      return 1;
    }
  }

  minx::Hash serverPrivKey;
  if (optServerPrivKey.size() != 64) {
    std::cerr << "Error: server_key must be a 64-character hex string.\n"
              << "Generate one with: ces --genkeypair\n";
    return 1;
  }
  try {
    minx::stringToHash(serverPrivKey, optServerPrivKey);
  } catch (std::exception& e) {
    std::cerr << "Error: invalid server_key: " << e.what() << "\n";
    return 1;
  }

  if (optServerPrivKey == DEFAULT_PRIV_KEY_HEX_STR)
    LOGWARNING << "server_key is the well-known default sample key; generate "
                  "your own with ces --genkeypair (every ces --config dump "
                  "mints a fresh one)";

  // -- Configure server --
  CesConfig config;
  config.dataDir = optDataDir;
  config.serverPrivKey = serverPrivKey;
  config.version = CES_GIT_HASH;
  config.logLevel = optLogLevel;
  config.noPowEngine = optNoPowEngine;
  config.cacheOnlyPow = optCacheOnlyPoWEngine;
  if (app["--serverkey"]->count() == 0) config.serverKeyFile = optServerKeyFile;
  config.minAcc = optMinAcc;
  config.maxAcc = optMaxAcc;
  config.minAsset = optMinAsset;
  config.maxAsset = optMaxAsset;
  config.minAlias = optMinAlias;
  config.maxAlias = optMaxAlias;
  config.minDiff = optMinDiff;
  config.spendSlotSize = optSpendSlotSize;
  config.taskThreads = optTaskThreads;
  config.flushValue = optFlushValue;
  config.maxLogBytes = optMaxLogSizeGB * 1024ULL * 1024 * 1024;

  if (optFeeAccount >= 0) config.feeAccount = static_cast<uint64_t>(optFeeAccount);
  if (optFeeAsset >= 0)   config.feeAsset   = static_cast<uint64_t>(optFeeAsset);
  if (optFeeTx >= 0)      config.feeTx      = static_cast<uint64_t>(optFeeTx);
  if (optFeeQuery >= 0)   config.feeQuery   = static_cast<uint64_t>(optFeeQuery);
  if (optFeeVmMult >= 0)  config.feeVmMult  = static_cast<uint64_t>(optFeeVmMult);
  config.feeDiscountEnabled = !optNoFeeDiscount;

  config.powDelaySecs = optPoWDelay;
  config.noncelessDelaySecs = optNoncelessDelay;

  // Trim and normalize server name (empty/whitespace = unset)
  {
    auto s = optServerName;
    s.erase(0, s.find_first_not_of(" \t\r\n"));
    s.erase(s.find_last_not_of(" \t\r\n") + 1);
    config.serverName = s;
    // A name with only a port is good: the other server takes the host of the packet.
    if (!s.empty() && !ces::Resolver::isHostPort(ces::Resolver::fillHost(
                        ces::Resolver::fillPort(s, DEFAULT_PORT), {})))
      std::cerr << "Warning: server_name must be host or host:port. Other servers do not "
                   "use this one: " << s << "\n";
  }
  // Trim, validate, and normalize optional web_gateway origin URL.
  {
    std::string webGatewayErr;
    if (!ces::normalizeWebGateway(optWebGateway, config.webGateway,
                                  &webGatewayErr)) {
      std::cerr << "Error: invalid web_gateway (" << webGatewayErr << "): "
                << optWebGateway << "\n";
      return 1;
    }
  }
  for (const auto& hex : optGatewayKeys)
    minx::stringToHash(config.gatewayKeys.emplace_back(), hex);
  config.peerTarget = optPeerTarget;
  config.peerPowInboundReciprocationBps = optPeerPowInboundReciprocationBps;
  config.peerMinerIntervalSecs = optPeerMinerInterval;
  config.maxPeers = static_cast<size_t>(optMaxPeers < 1 ? 1 : optMaxPeers);
  config.maxPeerReserveDisturbance = optMaxPeerReserveDisturbance;
  config.gossipFanoutDegree = optGossipFanoutDegree;
  config.adminSocket = optAdminSocket;
  config.webPort = optWebPort;
  config.webBind = optWebBind;
  config.webAllowPublic = optWebAllowPublic;
  config.rpcPort = optRpcPort;
  config.rpcMaxPending        = optRpcMaxPending;
  config.rpcMaxRequestBytes   = static_cast<size_t>(optRpcMaxRequestBytes);
  config.rpcMaxResponseBytes  = static_cast<size_t>(optRpcMaxResponseBytes);
  config.rpcResponseTimeoutMs = optRpcResponseTimeoutMs;
  config.rpcRudpBytesPerSecond = optRpcRudpBytesPerSecond;
  config.rpcRudpBurstBytes     = optRpcRudpBurstBytes;
  config.rpcRudpMaxChannelsPerPeer        = static_cast<size_t>(optRpcRudpMaxChannelsPerPeer);
  config.rpcRudpMaxReorderBytesPerChannel = optRpcRudpMaxReorderBytesPerChannel;
  config.rpcRudpMaxReorderMsgsPerChannel  = optRpcRudpMaxReorderMsgsPerChannel;
  config.rpcRudpChannelIdleSecs           = optRpcRudpChannelIdleSecs;

  // File-storage feature config.
  config.cesFileStoreMaxBytes = optFileStoreMaxBytes;
  config.cesFileStoreDir      = optFileStoreDir;
  config.cesExtensionsDir     = optExtensionsDir;

#ifdef CES_MAIL
  // Mail relay (ces.mail.send / builtin:mail). Empty relay host => log + drop.
  config.mailRelayHost = optMailRelayHost;
  config.mailRelayPort = optMailRelayPort;
  config.mailFrom      = optMailFrom;
  config.mailUser      = optMailUser;
  config.mailPass      = optMailPass;
  config.mailFeePerMB        = optMailFeePerMB;
  config.mailMaxEncodedBytes = optMailMaxEncodedBytes;
#endif  // CES_MAIL
  config.thinkBaseUrl       = optThinkBaseUrl;
  config.thinkModel         = optThinkModel;
  config.thinkApiKeyFile    = optThinkApiKeyFile;
  config.thinkReasoning     = optThinkReasoning;
  config.thinkReasoningEffort = optThinkReasoningEffort;
  config.thinkFeeIn         = optThinkFeeIn;
  config.thinkFeeCachedIn   = optThinkFeeCachedIn;
  config.thinkFeeOut        = optThinkFeeOut;
  config.thinkMaxOutTokens  = optThinkMaxOutTokens;
  config.thinkMaxInputBytes = optThinkMaxInputBytes;
  config.thinkContextTokens = optThinkContextTokens;
  config.thinkTimeoutSecs   = optThinkTimeoutSecs;
  config.thinkMaxConcurrent = optThinkMaxConcurrent;
  config.thinkSubsidyBudget  = optThinkSubsidyBudget;
  config.thinkSubsidyTauSecs = optThinkSubsidyTauSecs;
  config.thinkSubsidyFloorBp = optThinkSubsidyFloorBp;
  config.agent               = optAgent;
  config.audit               = optAudit;
  config.extFundingPerDay     = optExtFundingPerDay;
  config.extLocalBudget       = optExtLocalBudget;
  if (optFeeFileRent  >= 0) config.feeFileRent  = optFeeFileRent;
  if (optFeeFileWrite >= 0) config.feeFileWrite = optFeeFileWrite;
  if (optFeeFileRead  >= 0) config.feeFileRead  = optFeeFileRead;

  // Compute feature config.
  config.computeMaxInstances   = optComputeMaxInstances;
  config.computePortBase       = optComputePortBase;
  config.computePortCount      = optComputePortCount;
  config.computeProcessMemMax  = optComputeProcessMemMax;
  config.computeClientPoolSize = optComputeClientPoolSize;
  if (optFeeComputeCpuSec     >= 0)
    config.feeComputeCpuSec     = optFeeComputeCpuSec;
  if (optFeeComputeRssByteSec >= 0)
    config.feeComputeRssByteDay = optFeeComputeRssByteSec;
  if (optFeeComputeNetByte    >= 0)
    config.feeComputeNetByte    = optFeeComputeNetByte;
  if (optFeeComputeSlotSec    >= 0)
    config.feeComputeSlotSec    = optFeeComputeSlotSec;
  if (optFeeBucketByteSec     >= 0)
    config.feeBucketByteSec     = optFeeBucketByteSec;
  if (!(optComputePayoutFactor >= 1.0 && optComputePayoutFactor <= 10000.0)) {
    std::cerr << "Error: compute_payout_factor must be from 1 to 10000.\n";
    return 1;
  }
  config.computePayoutFactorBp =
    static_cast<uint32_t>(std::llround(optComputePayoutFactor * 10000.0));
  config.feeNetKiBSent        = optFeeNetKiBSent;
  config.feeNetKiBReceived    = optFeeNetKiBReceived;
  config.feeNetChannelSec     = optFeeNetChannelSec;
  config.feeNetMemByteDay     = optFeeNetMemByteDay;
  config.cesComputeWorkDir      = optComputeWorkDir;
  config.cesComputeUser         = optComputeUser;
  config.cesComputeChildBinary  = optComputeChildBinary;
  config.cesComputeWorkerBinary = optComputeWorkerBinary;
  config.computeWorkerCount     = optComputeWorkerCount;
  config.computeMicroMemMax     = optComputeMicroMemMax;
  config.computeMicroQuantumMs  = optComputeMicroQuantumMs;
  config.computeMemBudget       = optComputeMemBudget;
  config.computeCpuBudgetPct    = optComputeCpuBudgetPct;
  // Auto-discover cesluajitd and cesluaworkerd next to our own binary.
  {
    char exePath[4096];
    ssize_t n = ::readlink("/proc/self/exe", exePath, sizeof(exePath) - 1);
    std::filesystem::path exeDir;
    if (n > 0) {
      exePath[n] = '\0';
      exeDir = std::filesystem::path(exePath).parent_path();
    }
    auto discover = [&](std::string& field, const char* name) {
      if (!field.empty()) return;
      if (!exeDir.empty()) {
        auto cand = exeDir / name;
        std::error_code ec;
        if (std::filesystem::exists(cand, ec)) {
          field = cand.string();
          LOGINFO << "compute: auto-discovered " << name << " next to ces"
                  << SVAR(field);
        }
      }
      if (field.empty()) field = name;
    };
    discover(config.cesComputeChildBinary, "cesluajitd");
    discover(config.cesComputeWorkerBinary, "cesluaworkerd");
  }

  // /s/ extensions. Dedup via std::set semantics.
  for (const auto& n : optExtensions) {
    if (!n.empty()) config.extensions.insert(n);
  }

  // CesPlex mounts: parse "proto=target" entries, skip malformed ones
  // with a warning (rather than exit — a typo shouldn't kill the whole
  // server if other mounts are fine).
  for (const auto& m : optCesplexMounts) {
    auto eq = m.find('=');
    if (eq == std::string::npos || eq == 0 || eq == m.size() - 1) {
      std::cerr << "WARN: ignoring malformed cesplex mount: " << m
                << " (expected proto=target)\n";
      continue;
    }
    config.cesplexMounts[m.substr(0, eq)] = m.substr(eq + 1);
  }

  LOGINFO << "ces config"
          << VAR(optServerPort) << VAR(config.dataDir)
          << VAR(config.minAcc) << VAR(config.maxAcc)
          << VAR(config.minDiff) << VAR(config.powDelaySecs)
          << VAR(config.spendSlotSize) << VAR(config.taskThreads)
          << VAR(config.feeAccount) << VAR(config.feeAsset)
          << VAR(config.feeTx) << VAR(config.feeQuery) << VAR(config.feeVmMult)
          << VAR(config.minAsset) << VAR(config.maxAsset)
          << VAR(config.flushValue) << VAR(config.maxLogBytes)
          << VAR(config.serverName) << VAR(config.webGateway) << VAR(config.peerTarget)
          << VAR(config.peerPowInboundReciprocationBps)
          << VAR(config.rpcPort)
          << VAR(config.cesFileStoreMaxBytes)
          << VAR(config.computePayoutFactorBp)
          << VAR(optNoPowEngine);
  for (auto& p : optPeers) {
    auto at = p.find('@');
    if (at == std::string::npos) continue; // already validated above
    CesConfig::PeerConfig pc;
    pc.pubKeyHex = p.substr(0, at);
    pc.address = p.substr(at + 1);
    if (!ces::Resolver::isHostPort(pc.address))
      std::cerr << "Warning: the address of a peer must be host:port. ces does not use "
                   "this one: " << p << "\n";
    config.peers.push_back(pc);
  }

  if (!config.peers.empty()) {
    LOGINFO << "ces peers configured: " << config.peers.size()
            << " target=" << config.peerTarget;
    for (size_t i = 0; i < config.peers.size(); ++i)
      LOGINFO << "  peer " << i << ": " << config.peers[i].address
              << " key=" << config.peers[i].pubKeyHex.substr(0, 16) << "...";
  }

  bool locked = lockDataDir(optDataDir);
  if (!locked && !cmd_credit->parsed() && !cmd_debit->parsed() &&
      !cmd_snapshot->parsed()) {
    // A server that is still stopping gets 5 seconds. Ctrl+C ends the wait.
    locked = ces::waitFor(optTestLockWaitMs, [&] {
      return lockDataDir(optDataDir);
    }) == ces::WaitResult::Success;
  }
  if (!locked) {
    std::cerr << "Error: another ces process uses the ledger in " << optDataDir
              << ". Stop it first, or use its admin console (admin_socket) or "
                 "its dashboard (web_port).\n";
    return 1;
  }

  auto server = std::make_unique<CesServer>(config);

  // -- Handle credit/debit commands (no networking needed) --
  if (cmd_credit->parsed() || cmd_debit->parsed()) {
    // Report what moved: a debit takes at most the balance, and an account
    // holds at most BALANCE_MAX. A balance below 0 is a bill, not credits.
    const auto report = [&](const char* verb, const char* prep, int64_t moved,
                            int64_t asked, const std::string& account) {
      LOGINFO << verb << " " << moved << " " << prep << " " << account;
      std::cout << verb << " " << moved << " " << prep << " " << account << "\n";
      if (moved != asked)
        std::cerr << "Warning: " << asked << " was asked. "
                  << "Look at the key and at the balance of the account.\n";
    };
    const auto held = [&](const minx::Hash& key) {
      return std::max<int64_t>(0, server->_balanceOf(key));
    };
    if (cmd_credit->parsed()) {
      if (optCreditAmount <= 0) {
        std::cerr << "Error: amount must be a positive number.\n";
        return 1;
      }
      const int64_t before = held(cliAccount);
      server->_brr(cliAccount, optCreditAmount);
      report("Credited", "to", held(cliAccount) - before, optCreditAmount, optCreditAccount);
    } else {
      if (optDebitAmount <= 0) {
        std::cerr << "Error: amount must be a positive number.\n";
        return 1;
      }
      const int64_t before = held(cliAccount);
      server->_burn(cliAccount, optDebitAmount);
      report("Debited", "from", before - held(cliAccount), optDebitAmount, optDebitAccount);
    }

    server->_save();
    server.reset();
    return 0;
  }

  // -- Handle snapshot command (no networking needed) --
  if (cmd_snapshot->parsed()) {
    LOGINFO << "writing snapshot...";
    server->_save();
    LOGINFO << "snapshot complete";
    std::cout << "Snapshot written.\n";
    server.reset();
    return 0;
  }

  LOGINFO << "ces starting server";

  uint16_t boundPort = server->start(optServerPort);
  if (boundPort == 0) {
    LOGERROR << "ces failed to bind the server port; aborting"
             << VAR(optServerPort);
    server.reset();
    return 1;
  }

  // Start in-process content-moderation agent if [agent] enabled = true. People can
  // write files already, so it does not wait for the PoW engine.
#ifdef CES_AGENT
  std::unique_ptr<ces::agent::ContentMonitor> contentMonitor;
  if (config.agent.enabled) {
    contentMonitor = std::make_unique<ces::agent::ContentMonitor>(*server);
    server->setContentMonitor(contentMonitor.get());
    contentMonitor->start();
  }
#else
  if (config.agent.enabled) {
    LOGWARNING << "agent: [agent] is enabled in config, but this ces binary was "
                  "built without --agent (build with ./build.sh --agent)";
  }
#endif
  if (auto* audit = server->auditHandler(); audit && !audit->canCheck()) {
    LOGWARNING << "audit: builtin:audit refuses each audit, because it has no "
                  "rules and no model. It needs the [agent] moderator, or "
                  "builtin:think with a model (see [audit] in ces --config)";
  }

  if (optNoPowEngine) {
    LOGINFO << "ces will not create the PoW engine";
  } else {
    LOGINFO << "ces creating pow engine" << VAR(optCacheOnlyPoWEngine);
    server->createPoWEngine(!optCacheOnlyPoWEngine);
  }

  if (!optNoPowEngine) {
    LOGINFO << "ces waiting for PoW engine to be ready (press Ctrl+C to stop)";
    int c = 0;
    while (ces::notInterrupted()) {
      ces::sleep(100);
      bool ready = false;
      try {
        ready = server->isPoWEngineReady();
      } catch (const std::exception& e) {
        LOGERROR << "ces cannot start the PoW engine; stopping" << SVAR(e.what());
        std::cerr << "Error: the PoW engine cannot start (" << e.what() << ").\n"
                  << "The full RandomX dataset needs about 2.5 GB of RAM. Set "
                     "cache_only_pow = true to use about 256 MB, or no_pow_engine = "
                     "true for a server that takes no proof of work.\n";
        server->stop();
        return 1;
      }
      if (ready) {
        LOGINFO << "ces pow engine ready";
        break;
      }
      if (++c >= 50) {
        c = 0;
        LOGTRACE << "ces waiting for PoW engine to be ready...";
      }
    }
  }

  // Start peer miner (if peers configured and target > 0)
  server->startPeerMiner();

  // Start admin console (Cesco) if configured
  boost::asio::io_context cescoIO;
  std::unique_ptr<ces::Cesco> cesco;
  std::thread cescoThread;
  if (!config.adminSocket.empty()) {
    cesco = std::make_unique<ces::Cesco>(cescoIO, *server);
    if (cesco->listen(config.adminSocket)) {
      cescoThread = std::thread(
        [&cescoIO]() { ces::runGuardedThread([&cescoIO]{ cescoIO.run(); }, "cescoIO"); });
    } else {
      cesco.reset();
    }
  }

  // Start web dashboard if configured. Loopback only, no auth — reach it
  // over an SSH tunnel. Runs on its own io_context, like Cesco.
  boost::asio::io_context webIO;
  std::unique_ptr<ces::WebAdmin> webadmin;
  std::vector<std::thread> webThreads;
  if (config.webPort != 0) {
    webadmin = std::make_unique<ces::WebAdmin>(webIO, *server);
    if (webadmin->listen(config.webBind, config.webPort, config.webAllowPublic)) {
      // A small pool, not one thread: the dashboard's ledger reads block the
      // serving thread on a logicStrand_ hop, and a browser polls several
      // endpoints concurrently — a single thread stalls (dashboard "flicker")
      // whenever one read waits on a busy strand (e.g. a server being mined
      // on). The handlers are thread-safe (strand hops / mutexes / atomics),
      // so serving them across a few threads is safe.
      for (int i = 0; i < 4; ++i)
        webThreads.emplace_back(
          [&webIO]() { ces::runGuardedThread([&webIO]{ webIO.run(); }, "webIO"); });
    } else {
      webadmin.reset();
    }
  }

  LOGINFO << "ces running server" << VAR(boundPort)
          << "(press Ctrl+C to stop)";

  while (ces::notInterrupted()) {
    ces::sleep(100);
  }

  LOGINFO << "ces stopping server";
#ifdef CES_AGENT
  if (contentMonitor) {
    contentMonitor->setChangeCallback(nullptr);
    // Cancel any in-flight agent LLM HTTP calls before joining audit workers,
    // webadmin chat workers, and contentMonitor's scanner thread.
    contentMonitor->requestStop();
    if (auto* ah = server->auditHandler()) ah->stop();
  }
#endif
  if (webadmin) {
    webadmin->stop();
    webIO.stop();
    for (auto& t : webThreads)
      if (t.joinable())
        t.join();
    webadmin.reset();
  }
  if (cesco) {
    cescoIO.stop();
    if (cescoThread.joinable())
      cescoThread.join();
    cesco->stop();
    cesco.reset();
  }
#ifdef CES_AGENT
  if (contentMonitor) {
    server->setContentMonitor(nullptr);
    contentMonitor->stop();
  }
#endif
  server->stop();
#ifdef CES_AGENT
  // Destroy contentMonitor only after server->stop() joins taskIO and rpcTaskIO
  // so no in-flight builtin:info or audit CAPS handler can dereference it.
  contentMonitor.reset();
#endif
  LOGINFO << "ces destroying server";
  server.reset();
  LOGINFO << "ces exit";
  return 0;
}
