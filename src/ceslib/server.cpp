#include <ces/cesplex/bind_client.h>
#include <ces/cesplex/mux.h>
#include <ces/cesplex/session.h>
#include <ces/buffer.h>
#include <ces/l2/compute_handler.h>
#include <ces/l2/file_handler.h>
#include <ces/l2/mail_handler.h>
#include <ces/l2/think_handler.h>
#include <ces/l2/audit_handler.h>
#include <ces/l2/compute_lua_handler.h>
#include <ces/l2/peer_handler.h>
#include <ces/cesvm.h>
#include <ces/util/ctrlc.h>
#include <ces/util/fileperm.h>
#include <ces/util/filesync.h>
#include <ces/util/hash.h>
#include <ces/util/helpers.h>
#include <ces/ramfilestore.h>
#include <ces/protocol.h>
#include <ces/server.h>
#include <ces/util/resolver.h>
#include <ces/util/smtp.h>
#include <ces/util/vmprogram.h>
#include <ces/util/wallet.h>

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <filesystem>
#include <fstream>
#include <future>
#include <limits>
#include <algorithm>
#include <random>
#include <set>
#include <sstream>
#include <stdexcept>
#include <thread>
#include <minx/blog.h>
#include <minx/rudp/rudp.h>
#include <minx/rudp/rudp_stream.h>
#include <minx/stdext.h>
#include <toml++/toml.hpp>

#include <boost/asio/read.hpp>
#include <boost/asio/write.hpp>
#include <boost/endian/conversion.hpp>

#include <logkv/serializer.h>
#include <logkv/autoser.h>
#include <logkv/autoser/bytes.h>
#include <logkv/autoser/associative.h>

LOG_MODULE("csv");

namespace ces {

bool normalizeWebGateway(const std::string& raw, std::string& out,
                         std::string* err) {
  auto fail = [&](const char* msg) {
    out.clear();
    if (err) *err = msg;
    return false;
  };

  const size_t first = raw.find_first_not_of(" \t\r\n");
  if (first == std::string::npos) {
    out.clear();
    return true;
  }
  const size_t last = raw.find_last_not_of(" \t\r\n");
  const std::string s = raw.substr(first, last - first + 1);

  if (s.size() > 256)
    return fail("must be at most 256 bytes");

  for (unsigned char c : s) {
    if (c < 0x20 || c == 0x7f)
      return fail("must not contain ASCII control characters");
    if (c == ' ')
      return fail("must not contain whitespace");
    if (c >= 0x80)
      return fail("must use ASCII characters (use punycode for IDN hosts)");
  }

  auto toLowerAscii = [](char c) -> char {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
  };

  std::string scheme;
  size_t pos = 0;
  if (s.size() >= 8) {
    std::string p8;
    p8.reserve(8);
    for (size_t i = 0; i < 8; ++i) p8.push_back(toLowerAscii(s[i]));
    if (p8 == "https://") {
      scheme = "https";
      pos = 8;
    }
  }
  if (scheme.empty() && s.size() >= 7) {
    std::string p7;
    p7.reserve(7);
    for (size_t i = 0; i < 7; ++i) p7.push_back(toLowerAscii(s[i]));
    if (p7 == "http://") {
      scheme = "http";
      pos = 7;
    }
  }
  if (scheme.empty())
    return fail("must start with https:// or http://");

  std::string authority = s.substr(pos);
  while (!authority.empty() && authority.back() == '/')
    authority.pop_back();
  if (authority.empty())
    return fail("missing host after scheme://");

  if (authority.find_first_of("/?#@\\") != std::string::npos)
    return fail("must be an origin only (no path, query, fragment, or userinfo)");

  std::string host;
  std::string portStr;
  bool hasPort = false;
  if (authority.front() == '[') {
    const size_t rb = authority.find(']');
    if (rb == std::string::npos || rb == 1)
      return fail("invalid IPv6 host literal");
    host = authority.substr(0, rb + 1);
    bool hasColon = false;
    for (size_t i = 1; i < rb; ++i) {
      const char c = toLowerAscii(host[i]);
      if (c == ':') hasColon = true;
      const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                      c == ':' || c == '.';
      if (!ok)
        return fail("invalid character in IPv6 host literal");
      host[i] = c;
    }
    if (!hasColon)
      return fail("invalid IPv6 host literal");
    boost::system::error_code ec;
    const auto v6 = boost::asio::ip::make_address_v6(host.substr(1, rb - 1), ec);
    if (ec || v6.scope_id() != 0)
      return fail("invalid IPv6 host literal");
    if (rb + 1 < authority.size()) {
      if (authority[rb + 1] != ':')
        return fail("unexpected characters after IPv6 host literal");
      hasPort = true;
      portStr = authority.substr(rb + 2);
    }
  } else {
    if (authority.find_first_of("[]") != std::string::npos)
      return fail("unexpected bracket in host");
    const size_t colon = authority.find(':');
    if (colon != std::string::npos) {
      host = authority.substr(0, colon);
      hasPort = true;
      portStr = authority.substr(colon + 1);
    } else {
      host = authority;
    }
    if (host.empty())
      return fail("empty host");
    bool hasAlnum = false;
    for (char& ch : host) {
      ch = toLowerAscii(ch);
      const bool isAlnum = (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9');
      if (isAlnum) hasAlnum = true;
      if (!isAlnum && ch != '.' && ch != '-')
        return fail("invalid character in host");
    }
    if (!hasAlnum || host.front() == '-' || host.back() == '-' ||
        host.front() == '.' || host.back() == '.' ||
        host.find("..") != std::string::npos ||
        host.find(".-") != std::string::npos ||
        host.find("-.") != std::string::npos)
      return fail("invalid host");
  }

  if (hasPort) {
    if (portStr.empty() || portStr.size() > 5 || portStr[0] == '0')
      return fail("invalid port");
    uint32_t portVal = 0;
    for (char ch : portStr) {
      if (ch < '0' || ch > '9')
        return fail("invalid port");
      portVal = portVal * 10 + static_cast<uint32_t>(ch - '0');
    }
    if (portVal == 0 || portVal > 65535)
      return fail("port out of range (1-65535)");
    if (portVal == (scheme == "https" ? 443u : 80u))
      hasPort = false;
  }

  out = scheme + "://" + host;
  if (hasPort) out += ":" + portStr;
  return true;
}

constexpr size_t RANDOMX_VMS_TO_KEEP = 256;

// Spam filter (MINX count-min sketch, bucketed per /24 or /56). Servers run the
// max threshold; with 1-in-SPAM_SAMPLE_RATE sampling on handshaked packets that
// is a ~33.5M packets/window budget — the server-grade setting. (P2P nodes use a
// far lower threshold; MINX treats threshold 0 as disabled.)
constexpr uint16_t SPAM_SAMPLE_RATE = 512;

// Upper bound on `taskThreads` config value (sanity check).
constexpr int MAX_TASK_THREADS = 256;

// Cap on accounts logged at DEBUG during startup.
constexpr int BOOT_ACCOUNT_DUMP_MAX = 32;

// Refuse to delegate PoW verification when the MINX work queue exceeds this.
constexpr size_t POW_QUEUE_DELEGATE_LIMIT = 50000;

// Throttle: only refresh the cached PoW queue size every N seconds.
constexpr uint64_t POW_QUEUE_REFRESH_SECS = 3;

// PoW mining reward base: amount = (1 << (difficulty - 1)) * POW_REWARD_BASE.
constexpr uint64_t POW_REWARD_BASE = 1000;
static_assert((uint64_t{1} << (DEFAULT_MIN_DIFF - 1)) * POW_REWARD_BASE >= BASE_FEE_ACCOUNT,
              "a solution at the default minimum difficulty must pay for a new account");
// Ceiling on the difficulty used for the mint reward. (1<<(D-1))*POW_REWARD_BASE
// must not overflow uint64 (and the shift must stay < 64). With base≈2^10, D=54
// gives (1<<53)*1000 ≈ 9.0e18, well under 2^64; D≥56 overflows and D≥65
// is shift UB. A higher-difficulty solution still mints — capped at this reward.
// The exponential reward is bounded; the solution's validity is not.
constexpr int MAX_POW_DIFFICULTY = 54;

// What a CES server pays for a solution of this difficulty.
static uint64_t powReward(int difficulty) {
  return (uint64_t{1} << (std::clamp(difficulty, 1, MAX_POW_DIFFICULTY) - 1)) *
         POW_REWARD_BASE;
}

// Reply retransmission schedule (UDP loss recovery on server -> client).
// Each delay is relative to the previous retransmission, not the original send.
constexpr int REPLY_FAST_DELAY_MS      = 250;  // first retransmit after initial
constexpr int REPLY_SLOW_DELAY_MS      = 1750; // second retransmit after first
constexpr int REPLY_TIMER_INITIAL_MS   = 50;   // startup tick
constexpr int REPLY_TIMER_TICK_MS      = 20;   // steady-state tick

// Daily maintenance timer: fires at 09:00 UTC every day.
constexpr uint64_t SECS_PER_DAY              = 86400;
constexpr uint64_t DAILY_MAINTENANCE_HOUR_UTC = 9;
// Network throughput is metered per KiB (see feeNetKiB* sentinel note).
constexpr uint64_t BYTES_PER_KIB            = 1024;

// Peer miner policy: skip peers whose minimum difficulty exceeds our own
// minDifficulty by more than MARGIN, or whose absolute difficulty exceeds MAX.
constexpr uint8_t PEER_MINER_DIFF_MARGIN = 6;
constexpr uint8_t PEER_MINER_DIFF_MAX    = 24;
// How many difficulty levels above a peer's own minimum the smart-difficulty
// miner may scale UP to when sizing a single solution to the remaining credit
// gap. This bound is RELATIVE to the peer's floor, not absolute, on purpose: a
// solution N levels up costs 2^N times the per-solution RandomX work the peer's
// network is calibrated for, so an absolute cap would let a low-minDiff peer
// pull the miner into a solution thousands of times too large — locking the
// thread for hours/days on one peer and starving every other peer of its
// reserve top-up. Bounding it at +5 keeps each solution cheap enough that the
// cycle returns quickly and the miner fills every peer's quota round-robin.
constexpr uint8_t PEER_MINER_MAX_DIFF_ABOVE = 5;

constexpr const char* ACCOUNTS_DATA_SUBDIRECTORY = "accounts";
constexpr const char* ASSETS_DATA_SUBDIRECTORY = "assets";
constexpr const char* ALIASES_DATA_SUBDIRECTORY = "aliases";
constexpr const char* KEYNAMES_DATA_SUBDIRECTORY = "keynames";

// Asset-range cell conventions, shared by the VM syscall host and the
// CES_CREATE_ASSET_RANGE handler: cell i's key is prefix||i with a native index
// in the last 8 bytes; cell 0's content carries the range length as a native
// uint32 at bytes 0..3.
static void rangeSetCellIndex(minx::Hash& key, uint64_t index) {
  std::memcpy(key.data() + 24, &index, sizeof(index));
}
static void rangeSetLength(AssetData& content, uint32_t count) {
  std::memcpy(content.data(), &count, sizeof(count));
}

// Who owns the asset, for VM host callbacks that change its owner or price.
// - Asset-owned assets: only the executing boot asset itself can write.
// - Account-owned assets: runner or program owner can write.
// The `owner == programOwner` branch is a capability: it lets the run
// rewrite programOwner's assets without programOwner signing. Sound only
// while programOwner has consented to this bytecode (see the programOwner
// field doc in cesvm.h). A run executing code its programOwner did not
// consent to must pass programOwner empty, so only this branch's
// caller-owned assets remain writable.
// Returns CES_OK or CES_ERROR_NOT_OWNER.
static inline uint8_t checkAssetOwnerAuth(const Asset& asset,
                                           const HashPrefix& caller,
                                           const HashPrefix& programOwner,
                                           const minx::Hash& selfAssetKey) {
  const auto& owner = asset.getOwnerId();
  if (isAssetOwned(asset.getBalance())) {
    if (owner != managedOwnerId(selfAssetKey))
      return CES_ERROR_NOT_OWNER;
  } else {
    // An asset with no owner is not the one of a run that acts for nobody.
    if (owner == HashPrefix{} || (owner != caller && owner != programOwner))
      return CES_ERROR_NOT_OWNER;
  }
  return CES_OK;
}

// The same, for a change of the content. IMMUTABLE seals the content only: no
// caller (not even the owner) may rewrite it.
static inline uint8_t checkAssetWriteAuth(const Asset& asset,
                                           const HashPrefix& caller,
                                           const HashPrefix& programOwner,
                                           const minx::Hash& selfAssetKey) {
  if (isAssetImmutable(asset.getBalance()))
    return CES_ERROR_IMMUTABLE;
  return checkAssetOwnerAuth(asset, caller, programOwner, selfAssetKey);
}

// Saturating credit: add `amount` to a balance, clamping at BALANCE_MAX (the
// int48 account cap) instead of wrapping — matching the wire path's
// ActiveAccount::credit so the VM-host and wire credit paths never diverge on
// overflow. Reachable only at ~1.4M credits on one account; keeps the two
// paths symmetric and stops a credit from overflowing the 48-bit field.
static inline int64_t saturatingAddBalance(int64_t cur, uint64_t amount) {
  if (cur >= 0 &&
      static_cast<uint64_t>(BALANCE_MAX - cur) < amount)
    return BALANCE_MAX;
  return cur + static_cast<int64_t>(amount);
}

// ===========================================================================
// SYS_RPC dispatcher — helpers + RpcSession class
// ===========================================================================
//
// Defined here (above the CesServer constructor / start / stop)
// alongside the three-stage dispatcher trio (queueRpc / executeRpc /
// completeRpc, further down in the file). Each RpcSession owns a
// RudpStream that IS the per-channel handler — RUDP routes inbound
// bytes into the stream directly via the new ChannelHandler API, so
// the server's listener has nothing to demux at receive time.

namespace {

// Walk a cesh file chain via the server's asset store (no client
// round trip), returning `header.fileSize` bytes of payload. Pure
// read, runs on the logic strand. Returns CES_OK with outBytes
// populated, or an error code.
uint8_t readFileChunkBytes(Assets::AssetStore& store,
                            const minx::Hash& headKey,
                            ces::Bytes& outBytes,
                            size_t maxBytes = std::numeric_limits<size_t>::max()) {
  auto it = store.find(headKey);
  if (it == store.end()) return CES_ERROR_ASSET_NOT_FOUND;
  AssetData headContent = it->second.getContent();
  RamfileHeader header = parseRamfileHeader(headContent);
  if (!header.valid) return CES_ERROR_INTERNAL;
  // Enforce the caller's cap BEFORE reserve() — a hostile file header
  // with fileSize = 4 GiB would otherwise trigger that allocation.
  if (header.fileSize > maxBytes) return CES_ERROR_INSUFFICIENT_PAYMENT;
  if (header.fileSize == 0) { outBytes.clear(); return CES_OK; }
  outBytes.clear();
  outBytes.reserve(header.fileSize);
  minx::Hash nextKey = header.firstChunk;
  uint64_t remaining = header.fileSize;
  while (remaining > 0) {
    bool zero = true;
    for (auto b : nextKey) if (b) { zero = false; break; }
    if (zero) break;
    auto chunkIt = store.find(nextKey);
    if (chunkIt == store.end()) return CES_ERROR_INTERNAL;
    AssetData chunkContent = chunkIt->second.getContent();
    size_t take = std::min<size_t>(
      remaining, static_cast<size_t>(RAMFILE_CHUNK_DATA_SIZE));
    outBytes.insert(outBytes.end(),
                    chunkContent.begin(),
                    chunkContent.begin() + take);
    remaining -= take;
    std::memcpy(nextKey.data(), &chunkContent[RAMFILE_NEXT_OFFSET],
                RAMFILE_NEXT_SIZE);
  }
  return CES_OK;
}

} // anonymous namespace

// ---------------------------------------------------------------------------
// RpcSession: one outbound SYS_RPC call in flight
// ---------------------------------------------------------------------------

class CesServer::RpcSession
    : public std::enable_shared_from_this<CesServer::RpcSession> {
public:
  using Callback = std::function<void(uint8_t errorCode,
                                       ces::Bytes responseBody)>;

  RpcSession(boost::asio::io_context& io,
             minx::Rudp& rudp,
             const minx::SockAddr& peer,
             uint32_t channelId,
             ces::Bytes requestBody,
             uint32_t responseTimeoutMs,
             size_t maxResponseBytes,
             std::chrono::microseconds keepAliveEvery,
             ChannelMeter* netBilling,
             const ces::KeyPair& serverKey,
             Callback cb)
    : io_(io),
      rudp_(rudp),
      peer_(peer),
      channelId_(channelId),
      stream_(std::make_shared<minx::RudpStream>(io.get_executor())),
      requestBody_(std::move(requestBody)),
      responseTimeoutMs_(responseTimeoutMs),
      maxResponseBytes_(maxResponseBytes),
      keepAliveEvery_(keepAliveEvery),
      channelMeter_(netBilling),
      serverKey_(serverKey),
      cb_(std::move(cb)),
      timeoutTimer_(io) {}

  // Kick off the request/response exchange. Must be called on
  // rpcTaskIO_ after the session is registered in rpcSessions_.
  //
  // Wire sequence:
  //
  //   1. The CesPlex bind on "/ces/rpc/1", signed with the server key
  //      (bind_client.h). A NACK means that the target doesn't mount
  //      /ces/rpc/1: CES servers don't mount it, since rpc is an
  //      outbound-only capability on CES. Content-server binaries and
  //      the test MockRpcServer do. It fails with CES_ERROR_PROTO_REJECTED.
  //   2. Write [u32 BE len][body]: the program's raw request bytes, with
  //      no signature of their own. So the target sees the server as the
  //      sender of each program's call.
  //   3. Read [u32 BE len][body] response.
  void start() {
    // Seed Rudp's clock before registerChannel — registerChannel
    // stamps the channel's lastActivityUs from currentTimeUs_,
    // which is zero until the first tick(). The next tick() would
    // then jump the clock and idle-GC the fresh channel.
    rudp_.tick(getMonotonicMicros());
    // Bind the stream to the channel — RUDP starts the handshake on
    // the next pulse and routes per-channel events into the stream
    // automatically. Failure means that this address has all the channels that
    // it can have (max_channels_per_peer). The end of another call gives a place.
    if (!rudp_.registerChannel(peer_, channelId_, stream_)) {
      finish(CES_ERROR_QUEUE_FULL, {});
      return;
    }
    // ChannelMeter tracking starts after the bind succeeds (see bind()),
    // so a refused or failed bind is not metered.
    arm_timeout();
    bind();
  }

  const minx::SockAddr& peer() const { return peer_; }
  uint32_t channelId() const { return channelId_; }

  // Make this session inert, for a server stop. Call it after the thread of
  // rpcTaskIO_ joined, while the Rudp and the meter still exist. The session
  // never calls back, its timer ends, and its pending reads and writes end
  // with eof. Their completions can run after a restart, when this Rudp and
  // this meter are gone: each one then finds finished_ and does nothing.
  void retire() {
    finished_ = true;
    cb_ = nullptr;
    timeoutTimer_.cancel();
    if (stream_) stream_->detach();
  }

private:
  // Hard-coded CesPlex protocol name for the rpc protocol. Matches
  // the builtin registration on the receive side.
  static constexpr const char* kRpcProtoName = "/ces/rpc/1";

  boost::asio::io_context& io_;
  minx::Rudp& rudp_;
  minx::SockAddr peer_;
  uint32_t channelId_;
  std::shared_ptr<minx::RudpStream> stream_;
  ces::Bytes requestBody_;
  uint32_t responseTimeoutMs_;
  size_t maxResponseBytes_;
  std::chrono::microseconds keepAliveEvery_;
  ChannelMeter* channelMeter_;
  const ces::KeyPair& serverKey_;
  Callback cb_;
  boost::asio::steady_timer timeoutTimer_;
  ces::Bytes requestWireBuf_;
  std::array<uint8_t, 4> respLenBuf_{};
  ces::Bytes respBodyBuf_;
  bool finished_ = false;

  // The CesPlex bind, signed with the server key. It takes the key that the
  // target sends in its hello: a SYS_RPC caller names no key.
  void bind() {
    auto self = shared_from_this();
    ces::asyncClientBind(
      stream_, kRpcProtoName, serverKey_, std::nullopt,
      [self](ces::BindError err, ces::ServerHello, ces::BindDigest) {
        // The timeout can finish the session after the reply came and before
        // this runs. Then a success must not meter or write.
        if (self->finished_) return;
        if (err == ces::BindError::Rejected) {
          self->finish(CES_ERROR_PROTO_REJECTED, {});
          return;
        }
        if (err != ces::BindError::None) {
          self->finish(CES_ERROR_INTERNAL, {});
          return;
        }
        // Bind reply landed; register the outbound channel with the
        // local ChannelMeter for delta tracking. Billing uses the
        // local CesConfig rates (consistent with inbound channels)
        // and the local server's own pubkey as payer — which is the
        // bottomless server-self account, so the debit is effectively
        // observability. The remote's own ledger bills however it
        // likes on its end.
        if (self->channelMeter_) {
          std::ostringstream tag;
          tag << "rpc-out:" << self->peer_;
          self->channelMeter_->track(
            self->peer_, self->channelId_, tag.str(),
            getHashPrefix(self->serverKey_.getPublicKeyAsHash()));
        }
        // The answer can take longer than the idle time of a channel. Only the
        // response timer limits it.
        self->stream_->setKeepAlive(self->keepAliveEvery_);
        self->write_request_body();
      });
  }

  void write_request_body() {
    // Wire layout post-bind: [u32 body_len][body bytes].
    requestWireBuf_.clear();
    requestWireBuf_.reserve(sizeof(uint32_t) + requestBody_.size());
    ces::Buffer::put<uint32_t>(
      requestWireBuf_, static_cast<uint32_t>(requestBody_.size()));
    ces::Buffer::putBytes(
      requestWireBuf_, std::span<const uint8_t>(requestBody_));
    auto self = shared_from_this();
    boost::asio::async_write(
      *stream_, boost::asio::buffer(requestWireBuf_),
      [self](const boost::system::error_code& ec, std::size_t) {
        if (ec) { self->finish(CES_ERROR_INTERNAL, {}); return; }
        self->read_length();
      });
  }

  void arm_timeout() {
    auto self = shared_from_this();
    timeoutTimer_.expires_after(
      std::chrono::milliseconds(responseTimeoutMs_));
    timeoutTimer_.async_wait(
      [self](const boost::system::error_code& ec) {
        if (ec) return; // cancelled
        self->finish(CES_ERROR_TIMEOUT, {});
      });
  }

  void read_length() {
    auto self = shared_from_this();
    boost::asio::async_read(
      *stream_, boost::asio::buffer(respLenBuf_),
      [self](const boost::system::error_code& ec, std::size_t) {
        if (ec) { self->finish(CES_ERROR_INTERNAL, {}); return; }
        uint32_t len = ces::Buffer::peek<uint32_t>(
          std::span<const uint8_t>(self->respLenBuf_), 0);
        if (len > self->maxResponseBytes_) {
          self->finish(CES_ERROR_INTERNAL, {});
          return;
        }
        if (len == 0) {
          self->finish(CES_OK, {});
          return;
        }
        self->respBodyBuf_.resize(len);
        self->read_body();
      });
  }

  void read_body() {
    auto self = shared_from_this();
    boost::asio::async_read(
      *stream_, boost::asio::buffer(respBodyBuf_),
      [self](const boost::system::error_code& ec, std::size_t) {
        if (ec) { self->finish(CES_ERROR_INTERNAL, {}); return; }
        self->finish(CES_OK, std::move(self->respBodyBuf_));
      });
  }

  void finish(uint8_t rc, ces::Bytes body) {
    if (finished_) return;
    finished_ = true;
    boost::system::error_code ec;
    timeoutTimer_.cancel();
    if (stream_) stream_->close();
    if (cb_) {
      cb_(rc, std::move(body));
      cb_ = nullptr;
    }
  }
};

// ---------------------------------------------------------------------------
// CesServer::VmHost — production CesVMHost. Constructed inline at each VM
// run site with a CesServer& and a VmHostSetup that carries the per-run
// policy (undo-log hooks, deferred sinks, allowance, verifySig toggle).
// One vtable, no per-run closure construction.
// ---------------------------------------------------------------------------

class CesServer::VmHost final : public CesVMHost {
public:
  VmHost(CesServer& server, const VmHostSetup& setup)
      : server_(server),
        caller_(setup.callerPrefix),
        programOwnerPrefix_(setup.programOwnerPrefix),
        assetWriter_(setup.assetWriterPrefix),
        saveAccountFn_(setup.saveAccountFn),
        saveAssetFn_(setup.saveAssetFn),
        saveAliasFn_(setup.saveAliasFn),
        udpSink_(setup.sendUdpFn),
        crossSink_(setup.crossTransferFn),
        l2Sink_(setup.l2CallFn),
        rpcSink_(setup.rpcFn),
        scheduleSink_(setup.scheduleFn),
        scheduleAliasSink_(setup.scheduleAliasFn),
        creditHookSink_(setup.creditHookFn),
        enableVerifySig_(setup.enableVerifySig) {
    this->allowance = setup.allowance;
    // Per-op fees mirror the protocol-side handlers (transfer/createAsset/...).
    // Each VM syscall that mutates or reads the ledger debits the same fee
    // its UDP-equivalent would debit, on top of the gas cost — otherwise a
    // VM run would be a multi-thousand-x discount on every state operation
    // and bypass the rent and tx-fee economics. Flat-discounted
    // fees ship to the VM with the multiplier already applied; syscall
    // handlers bill them as-is.
    this->feeQuery   = server_.discountFee(FeeKind::Query,       server_.cfg_.feeQuery);
    this->feeTx      = server_.discountFee(FeeKind::Tx,          server_.cfg_.feeTx);
    this->feePeerCost = server_.crossPeerCost();
    this->feeAsset   = server_.discountFee(FeeKind::AssetRent,   server_.cfg_.feeAsset);
    this->feeAccount = server_.discountFee(FeeKind::AccountRent, server_.cfg_.feeAccount);
    this->feeAlias   = server_.discountFee(FeeKind::AccountRent,
        server_.cfg_.feeAccount * ALIAS_BYTES / ACCOUNT_BYTES);
    // SYS_SEND_CLIENT has no UDP equivalent; pick a placeholder bounded by
    // existing fees. TODO: resolve this fee/cost properly — outbound push
    // is its own resource (presence cache + UDP bandwidth) and probably
    // wants its own config knob with a per-recipient rate cap.
    this->feeSendClient = server_.discountFee(FeeKind::Tx,
        std::min<uint64_t>(server_.cfg_.feeQuery * 10, server_.cfg_.feeTx));
    // Inputs for attenuated prepay math (CREATE/FUND asset). The bp is
    // snapshotted at VmHost construction (start of the program run),
    // not re-read per syscall. A program's view of "now" is the moment
    // it started; the metrics tick refreshes the multiplier at 1 Hz so
    // any drift across a sub-second VM run is invisible. Scheduled and
    // RPC-followup runs construct a fresh VmHost at fire time, so they
    // see today's bp too.
    this->feeAssetRaw     = server_.cfg_.feeAsset;
    this->assetRentMultBp = server_.getFeeMult(FeeKind::AssetRent);
    this->feeAccountRaw     = server_.cfg_.feeAccount;
    this->accountRentMultBp = server_.getFeeMult(FeeKind::AccountRent);
  }

  // ---- Reads --------------------------------------------------------------
  bool accountExists(const HashPrefix& id) override {
    return server_.accounts_->find(id) != server_.accounts_->end();
  }
  int64_t readAccountBalance(const HashPrefix& id) override {
    auto aa = server_.accounts_.get(id);
    return aa.exists() ? aa.balance() : 0;
  }
  uint32_t readAccountNonce(const HashPrefix& id) override {
    auto aa = server_.accounts_.get(id);
    return aa.exists() ? aa.nonce() : 0;
  }
  uint32_t readAccountAliasId(const HashPrefix& id) override {
    auto aa = server_.accounts_.get(id);
    return aa.exists() ? aa.data().getAliasId() : 0;
  }
  bool readAlias(uint32_t id, uint32_t offset, uint32_t len,
                 uint8_t* dest) override {
    Alias al;
    if (!server_.queryAlias(id, al)) return false;
    if (offset > ALIAS_VALUE_BYTES || len > ALIAS_VALUE_BYTES ||
        offset + len > ALIAS_VALUE_BYTES)
      return false;
    if (len > 0) std::memcpy(dest, al.imageData() + offset, len);
    return true;
  }
  bool readAsset(const minx::Hash& key, HashPrefix& owner, AssetData& content,
                 uint16_t& balance, uint32_t& price) override {
    auto aa = server_.assets_.get(key);
    if (!aa.exists()) return false;
    owner   = aa.data().getOwnerId();
    content = aa.data().getContent();
    // Raw 16-bit balance: bits 0..11 days (0..4095), bit 12 owner-pays, bit 13
    // immut, bit 14 aowned, bit 15 priv. Programs mask with 0x0FFF for days;
    // the unstripped form is what lets them branch on the flag bits at all.
    balance = aa.data().getBalance();
    price   = aa.data().getPrice();
    return true;
  }

  // ---- Caller debit chokepoint --------------------------------------------
  uint8_t debitCaller(uint64_t amount) override {
    if (amount == 0) return CES_OK;
    if (amount > this->allowance) return CES_ERROR_ALLOWANCE_EXCEEDED;
    auto callerIt = server_.accounts_->find(caller_);
    if (callerIt == server_.accounts_->end()) return CES_ERROR_ORIGIN_NOT_FOUND;
    if (!balanceCovers(callerIt->second.getBalance(), amount))
      return CES_ERROR_INSUFFICIENT_BALANCE;
    maybeSaveAccount(caller_);
    callerIt->second.setBalance(callerIt->second.getBalance() -
                                static_cast<int64_t>(amount));
    // Saturate at 0 if we're already at UINT64_MAX (no enforcement) so the
    // io-mirrored remaining-allowance value still makes sense for programs
    // that read it without prior knowledge of the sentinel.
    if (this->allowance != std::numeric_limits<uint64_t>::max())
      this->allowance -= amount;
    return CES_OK;
  }

  // ---- Value-bearing writes ----------------------------------------------
  uint8_t transfer(const minx::Hash& dest, uint64_t amount) override {
    if (uint8_t rc = checkCredit(dest, amount); rc != CES_OK) return rc;
    if (uint8_t rc = debitCaller(amount); rc != CES_OK) return rc;
    creditDest(caller_, dest, amount);
    return CES_OK;
  }

  uint8_t ownerTransfer(const minx::Hash& dest, uint64_t amount) override {
    if (uint8_t rc = checkCredit(dest, amount); rc != CES_OK) return rc;
    if (uint8_t rc = debitProgramOwner(amount); rc != CES_OK) return rc;
    creditDest(programOwnerPrefix_, dest, amount);
    return CES_OK;
  }

  uint64_t creditHookFee(const minx::Hash& dest, uint64_t amount) override {
    return server_.creditFiresWatch(dest, amount) ? server_.hookFreeGrant() : 0;
  }

  uint8_t deposit(uint64_t amount) override {
    if (uint8_t rc = checkCredit(programOwnerPrefix_, amount); rc != CES_OK) return rc;
    auto ownerIt = programOwnerAccount();
    if (ownerIt == server_.accounts_->end()) return CES_ERROR_ORIGIN_NOT_FOUND;
    if (uint8_t rc = debitCaller(amount); rc != CES_OK) return rc;
    maybeSaveAccount(programOwnerPrefix_);
    creditAccount(ownerIt->second, amount);
    return CES_OK;
  }

  uint8_t withdraw(uint64_t amount) override {
    // programOwner -> caller. Not allowance-bound (the owner deployed the
    // bytecode, so they consented). Caller is the recipient: it has no account
    // when the run's budget took all of its balance.
    if (uint8_t rc = checkCredit(caller_, amount); rc != CES_OK) return rc;
    auto callerIt = server_.accounts_->find(caller_);
    if (callerIt == server_.accounts_->end()) return CES_ERROR_ORIGIN_NOT_FOUND;
    if (uint8_t rc = debitProgramOwner(amount); rc != CES_OK) return rc;
    maybeSaveAccount(caller_);
    creditAccount(callerIt->second, amount);
    return CES_OK;
  }

  uint64_t refillGas(uint64_t requested) override {
    if (this->refillCeiling == 0) return 0;
    uint64_t room = this->refillCeiling > this->refilledTotal
                      ? this->refillCeiling - this->refilledTotal : 0;
    uint64_t granted = std::min(requested, room);
    // Cap by what the caller can cover for the post-run charge: keep the
    // granted total at or below the account balance, so the (<= granted-total)
    // post-run debit in executeVmRun always clears. No debit here.
    auto it = server_.accounts_->find(caller_);
    int64_t bal = (it != server_.accounts_->end()) ? it->second.getBalance() : 0;
    uint64_t avail = bal > static_cast<int64_t>(this->refilledTotal)
                       ? static_cast<uint64_t>(bal) - this->refilledTotal : 0;
    granted = std::min(granted, avail);
    this->refilledTotal += granted;
    return granted;
  }

  // ---- Asset writes -------------------------------------------------------
  uint8_t createAsset(const minx::Hash& key, const AssetData& content,
                      uint16_t days) override {
    if (key == minx::Hash{}) return CES_ERROR_BAD_INPUT;   // reserved sentinel
    auto it = server_.assets_->find(key);
    if (it != server_.assets_->end()) return CES_ERROR_ASSET_EXISTS;
    if (assetsFull(1)) return CES_ERROR_INTERNAL;
    maybeSaveAsset(key);
    bool priv = isAssetPrivate(days);
    bool immut = isAssetImmutable(days);
    uint32_t storeDays = 1u + assetDays(days);
    if (storeDays > 0x0FFF) storeDays = 0x0FFF;
    Asset newAsset(caller_, content,
                   assetBalance(static_cast<uint16_t>(storeDays), priv,
                                /*aowned=*/false, immut,
                                isAssetOwnerPays(days) && mayBillCaller()), 0);
    newAsset.setForeign(caller_ != programOwnerPrefix_);
    server_.assets_->getObjects().emplace(key, newAsset);
    return CES_OK;
  }

  uint8_t createAssetManaged(const minx::Hash& key, const AssetData& content,
                             uint16_t days) override {
    if (key == minx::Hash{}) return CES_ERROR_BAD_INPUT;   // reserved sentinel
    auto it = server_.assets_->find(key);
    if (it != server_.assets_->end()) return CES_ERROR_ASSET_EXISTS;
    if (assetsFull(1)) return CES_ERROR_INTERNAL;
    maybeSaveAsset(key);
    // No boot asset (self is the zero sentinel): nothing for a managed
    // asset to be owned by.
    if (this->selfAssetKey == minx::Hash{}) return CES_ERROR_DISABLED;
    bool priv = isAssetPrivate(days);
    bool immut = isAssetImmutable(days);
    uint32_t storeDays = 1u + assetDays(days);
    if (storeDays > 0x0FFF) storeDays = 0x0FFF;
    Asset newAsset(managedOwnerId(this->selfAssetKey), content,
                   assetBalance(static_cast<uint16_t>(storeDays), priv,
                                /*aowned=*/true, immut,
                                isAssetOwnerPays(days)), 0);
    server_.assets_->getObjects().emplace(key, newAsset);
    return CES_OK;
  }

  // Atomically create n account-owned cells keyed firstKey with its last 8
  // bytes = 0..n-1 written in native order (matching CesVM readIoBytes/
  // writeIoBytes, so a program's counter cell drops straight into the key).
  // Collision-checked: any existing target key abandons the batch untouched so
  // the caller can retry a fresh prefix. Cell 0 carries uint32_t n at
  // content[0..3], native.
  uint8_t createAssetRange(const minx::Hash& firstKey, uint32_t n,
                           uint16_t days) override {
    if (assetsFull(n)) return CES_ERROR_INTERNAL;
    minx::Hash key = firstKey;
    for (uint32_t i = 0; i < n; ++i) {
      rangeSetCellIndex(key, i);
      if (server_.assets_->find(key) != server_.assets_->end())
        return CES_ERROR_ASSET_EXISTS;
    }
    bool priv = isAssetPrivate(days);
    bool immut = isAssetImmutable(days);
    uint32_t storeDays = 1u + assetDays(days);
    if (storeDays > 0x0FFF) storeDays = 0x0FFF;
    auto bal = assetBalance(static_cast<uint16_t>(storeDays), priv,
                            /*aowned=*/false, immut,
                            isAssetOwnerPays(days) && mayBillCaller());
    for (uint32_t i = 0; i < n; ++i) {
      rangeSetCellIndex(key, i);
      maybeSaveAsset(key);
      AssetData content{};
      if (i == 0) rangeSetLength(content, n);
      server_.assets_->getObjects().emplace(key, Asset(caller_, content, bal, 0));
    }
    return CES_OK;
  }

  uint8_t updateAsset(const minx::Hash& key, const AssetData& content) override {
    auto it = server_.assets_->find(key);
    if (it == server_.assets_->end()) return CES_ERROR_ASSET_NOT_FOUND;
    uint8_t authRc = checkAssetWriteAuth(
      it->second, assetWriter_, programOwnerPrefix_, this->selfAssetKey);
    if (authRc != CES_OK) return authRc;
    maybeSaveAsset(key);
    it->second.setContent(content);
    if (it->second.getOwnerId() != programOwnerPrefix_)
      it->second.setForeign(true);
    return CES_OK;
  }

  uint8_t updateAssetMeta(const minx::Hash& key, const HashPrefix& newOwner,
                          uint32_t price) override {
    auto it = server_.assets_->find(key);
    if (it == server_.assets_->end()) return CES_ERROR_ASSET_NOT_FOUND;
    // The same path as giveAsset: the VM permits programOwner and asset-owned
    // chains, not just strict caller ownership the way the wire
    // CES_UPDATE_ASSET_META does.
    uint8_t authRc = checkAssetOwnerAuth(
      it->second, assetWriter_, programOwnerPrefix_, this->selfAssetKey);
    if (authRc != CES_OK) return authRc;
    maybeSaveAsset(key);
    if (newOwner != it->second.getOwnerId())
      it->second.setBalance(clearOwnerPays(it->second.getBalance()));
    setAssetOwner(it->second, newOwner);
    it->second.setPrice(price);
    return CES_OK;
  }

  uint8_t fundAsset(const minx::Hash& key, uint16_t days) override {
    auto it = server_.assets_->find(key);
    if (it == server_.assets_->end()) return CES_ERROR_ASSET_NOT_FOUND;
    maybeSaveAsset(key);
    bool priv   = isAssetPrivate  (it->second.getBalance());
    bool aowned = isAssetOwned    (it->second.getBalance());
    bool immut  = isAssetImmutable(it->second.getBalance());
    uint16_t curDays = assetDays(it->second.getBalance());
    uint32_t newDays = curDays + days;
    if (newDays > 0x0FFF) newDays = 0x0FFF;
    it->second.setBalance(
      assetBalance(static_cast<uint16_t>(newDays), priv, aowned, immut,
                   isAssetOwnerPays(it->second.getBalance())));
    return CES_OK;
  }

  uint8_t buyAsset(const minx::Hash& key, uint64_t maxPrice) override {
    auto it = server_.assets_->find(key);
    if (it == server_.assets_->end()) return CES_ERROR_ASSET_NOT_FOUND;
    uint32_t storedPrice = it->second.getPrice();
    if (storedPrice == 0) return CES_ERROR_NOT_FOR_SALE;
    uint64_t realPrice = storedToRealPrice(storedPrice);
    if (realPrice > maxPrice) return CES_ERROR_INSUFFICIENT_PAYMENT;
    HashPrefix sellerId = it->second.getOwnerId();
    // With no account of the seller, nobody would get the price.
    auto sellerIt = server_.accounts_->find(sellerId);
    if (sellerIt == server_.accounts_->end()) return CES_ERROR_TARGET_NOT_FOUND;
    if (uint8_t rc = checkCredit(sellerId, realPrice); rc != CES_OK) return rc;
    if (uint8_t rc = debitCaller(realPrice); rc != CES_OK) return rc;
    maybeSaveAccount(sellerId);
    creditAccount(sellerIt->second, realPrice);
    maybeSaveAsset(key);
    setAssetOwner(it->second, caller_);
    it->second.setPrice(0);
    return CES_OK;
  }

  uint8_t giveAsset(const minx::Hash& key, const HashPrefix& newOwner) override {
    auto it = server_.assets_->find(key);
    if (it == server_.assets_->end()) return CES_ERROR_ASSET_NOT_FOUND;
    uint8_t authRc = checkAssetOwnerAuth(
      it->second, assetWriter_, programOwnerPrefix_, this->selfAssetKey);
    if (authRc != CES_OK) return authRc;
    maybeSaveAsset(key);
    if (newOwner != it->second.getOwnerId())
      it->second.setBalance(clearOwnerPays(it->second.getBalance()));
    setAssetOwner(it->second, newOwner);
    it->second.setPrice(0);
    return CES_OK;
  }

  // ---- Deferred / optional side effects -----------------------------------
  void sendUdp(const std::string& addr, uint16_t port,
               const uint8_t* data, size_t len) override {
    if (udpSink_) udpSink_(addr, port, data, len);
  }

  // Cross-transfer is special. Unlike the other syscalls, two concerns
  // touch the VM side: ledger mutation (caller debit + peer vostro credit
  // — must be rollback-safe via the undo log) and network dispatch (fire
  // settlement over CesClientAsync — must NOT fire if the VM later aborts).
  // Both are handled here, synchronously on the logic strand; the outer
  // crossSink decides *when* the network dispatch happens: it buffers into
  // deferredCrossXfers, and the commit branch of executeVmRun fires them. A
  // VM abort rolls back the ledger via the undo log and drops the buffer.
  //
  // VM users get the same "free local transfer" discount as SYS_TRANSFER
  // (no txFee), since they're already paying gas for the syscall. The
  // operation is net-zero on totalCredits_ (caller - amount, vostro +
  // amount), so bypassing ActiveAccount bookkeeping is safe here, the
  // same way it is for SYS_TRANSFER above.
  uint8_t crossTransfer(const minx::Hash& dest, uint64_t amount,
                        const std::string& server) override {
    if (!crossSink_) return CES_ERROR_DISABLED;
    minx::Hash peerKey{};
    if (uint8_t rc = server_.findSettlementPeer(server, amount, peerKey, crossSent_);
        rc != CES_OK) {
      LOGDEBUG << "VM cross-transfer: no peer takes it" << SVAR(server)
               << VAR(int(rc));
      return rc;
    }
    auto* settlementClient = server_.getOrCreateSettlementClient(server, peerKey);
    if (!settlementClient || settlementClient->load() >= 95) {
      LOGDEBUG << "VM cross-transfer: settlement queue full" << SVAR(server);
      return CES_ERROR_QUEUE_FULL;
    }
    HashPrefix peerPrefix = Account::getMapKey(peerKey);
    // Not checkCredit: a payment account on the key of a peer must not stop the
    // cross-transfers to it. creditAccount ends it.
    if (creditWouldOverflow(readAccountBalance(peerPrefix), amount))
      return CES_ERROR_BALANCE_OVERFLOW;
    if (uint8_t rc = debitCaller(amount); rc != CES_OK) {
      LOGDEBUG << "VM cross-transfer: debit failed" << VAR(amount) << VAR(rc);
      return rc;
    }
    maybeSaveAccount(peerPrefix);
    auto peerIt = server_.accounts_->find(peerPrefix);
    if (peerIt != server_.accounts_->end()) {
      creditAccount(peerIt->second, amount);
    } else {
      Account newAcc(peerKey, static_cast<int64_t>(amount), 0);
      server_.accounts_->getObjects().emplace(peerPrefix, newAcc);
    }
    crossSink_(dest, amount, server, peerKey);
    crossSent_[peerKey] += amount + this->feePeerCost;
    return CES_OK;
  }

  bool sendClient(const HashPrefix& clientId,
                  const uint8_t* data, size_t len) override {
    minx::Bytes payload(data, data + len);
    return server_.send(clientId, payload);
  }

  uint8_t schedule(const minx::Hash& assetId, uint64_t budget,
                   uint64_t allowance,
                   const uint8_t* input, size_t inputLen,
                   uint64_t time_us) override {
    // Route through the sink so executeVmRun can undo the enqueue if the VM
    // later aborts — an aborted run must not leave a scheduled run behind.
    if (!scheduleSink_ || !mayRunLater()) return CES_ERROR_DISABLED;
    return scheduleSink_(assetId, budget, allowance,
                         {input, input + inputLen}, time_us);
  }

  uint8_t scheduleAlias(uint32_t aliasId, uint64_t budget, uint64_t allowance,
                        const uint8_t* input, size_t inputLen,
                        uint64_t time_us) override {
    if (!scheduleAliasSink_ || !mayRunLater()) return CES_ERROR_DISABLED;
    return scheduleAliasSink_(aliasId, budget, allowance,
                              {input, input + inputLen}, time_us);
  }

  // Patch an alias's value image as the programOwner principal. Same rules
  // as the wire CES_SET_ALIAS minus create-on-first-use (a VM run cannot
  // mint cells; it patches cells that exist). A principal-less run (empty
  // programOwner: every gate, foreign-code hooks, an asset that its owner did
  // not write) gets NOT_OWNER: no consenting principal means no write
  // authority, and the same emptiness keeps gates pure. Undo-log tracked; the
  // wire path's hook-target validation runs against the resulting image with
  // the principal as setter.
  uint8_t writeAlias(uint32_t id, uint32_t offset, const uint8_t* src,
                     uint32_t len) override {
    if (programOwnerPrefix_ == HashPrefix{}) return CES_ERROR_NOT_OWNER;
    if (id == 0) return CES_ERROR_ALIAS_NOT_FOUND;
    auto al = server_.aliases_.get(id);
    if (!al.exists()) return CES_ERROR_ALIAS_NOT_FOUND;
    size_t patchFloor;
    if (al.getOwner() == programOwnerPrefix_)
      patchFloor = ALIAS_PATCH_MIN_OWNER;
    else if (al.getEditor() == programOwnerPrefix_)
      patchFloor = ALIAS_PATCH_MIN_EDITOR;
    else
      return CES_ERROR_NOT_OWNER;
    if (offset > ALIAS_VALUE_BYTES || len > ALIAS_VALUE_BYTES ||
        offset + len > ALIAS_VALUE_BYTES)
      return CES_ERROR_BAD_INPUT;
    if (offset < patchFloor)   // wire parity: a floor violation is NOT_OWNER
      return CES_ERROR_NOT_OWNER;
    Alias next = al.data();
    if (len > 0) std::memcpy(next.imageData() + offset, src, len);
    if (aliasOpIsHook(next.getOp())) {
      minx::Hash triggerKey{};
      std::memcpy(triggerKey.data(), next.getContent().data(), KEY_SIZE);
      auto trigger = server_.assets_.get(triggerKey);
      bool ok = trigger.exists() &&
                (isAssetImmutable(trigger.data().getBalance()) ||
                 trigger.data().getOwnerId() == programOwnerPrefix_);
      if (!ok) return CES_ERROR_HOOK_TARGET;
    }
    if (saveAliasFn_) saveAliasFn_(id);
    al.data() = next;
    return CES_OK;
  }

  uint8_t rpc(const std::string& host, uint16_t port,
              const minx::Hash& fileHeadKey,
              const minx::Hash& followupProgramKey,
              uint64_t followupBudget,
              uint32_t followupInputTag) override {
    if (!rpcSink_ || !mayRunLater()) return CES_ERROR_DISABLED;
    LOGTRACE << "sys_rpc host callback fired" << SVAR(host) << VAR(port)
             << VAR(followupBudget) << VAR(followupInputTag);
    auto pending = std::make_shared<PendingRpc>();
    pending->host               = host;
    pending->port               = port;
    pending->fileHeadKey        = fileHeadKey;
    pending->followupProgramKey = followupProgramKey;
    pending->selfAssetKey       = this->selfAssetKey;
    pending->callerPrefix       = Account::getMapKey(this->callerKey);
    pending->programOwnerPrefix = this->programOwner;
    pending->followupBudget     = followupBudget;
    pending->followupInputTag   = followupInputTag;
    if (uint8_t rc = server_.queueRpc(*pending); rc != CES_OK) return rc;
    rpcSink_(std::move(pending));
    return CES_OK;
  }

  uint8_t l2call(const uint8_t* disc, uint64_t value,
                 const uint8_t* blob, size_t blobLen,
                 const minx::Hash& followupKey, uint64_t followupBudget,
                 uint32_t followupTag) override {
    if (!l2Sink_ || !mayRunLater()) return CES_ERROR_DISABLED;
    // Discriminator: first 8 bytes of sha256(built-in name), matched as a
    // flat array. peek<uint64_t> is a fixed big-endian read, so the routing
    // key is identical on any architecture.
    uint64_t discKey = ces::Buffer::peek<uint64_t>(disc);
    auto it = server_.l2Registry_.find(discKey);
    if (it == server_.l2Registry_.end()) return CES_ERROR_UNSUPPORTED;
    if (server_.l2CallsFull(/*fromVm=*/true))
      return CES_ERROR_QUEUE_FULL;   // backpressure; nothing burned
    // Burn: park `value` in the bottomless self-account. Undo-logged (caller
    // and self both saved), so an abort rolls it back; on commit executeVmRun
    // posts the drain.
    minx::Hash selfKey = server_.serverKeyPair_.getPublicKeyAsHash();
    if (uint8_t rc = transfer(selfKey, value); rc != CES_OK) return rc;
    CesServer::PendingL2Call p;
    p.fromVm             = true;
    p.handler            = it->second;
    p.payerKey           = this->callerKey;
    p.value              = value;
    p.blob.assign(blob, blob + blobLen);
    p.followupProgramKey = followupKey;
    p.followupBudget     = followupBudget;
    p.followupTag        = followupTag;
    l2Sink_(std::move(p));
    return CES_OK;
  }

  bool verifySig(const uint8_t* data, size_t dataLen,
                 const uint8_t* sig, const uint8_t* pubkey) override {
    if (!enableVerifySig_) return false;
    try {
      Hash keyHash;
      std::memcpy(keyHash.data(), pubkey, 32);
      PublicKey pk(keyHash);
      Signature sigArr;
      std::memcpy(sigArr.data(), sig, 65);
      return pk.verifySignature(
        std::span<const uint8_t>(data, dataLen), sigArr);
    } catch (...) {
      return false;
    }
  }

private:
  CesServer& server_;
  HashPrefix caller_;
  HashPrefix programOwnerPrefix_;
  HashPrefix assetWriter_;
  std::function<void(const HashPrefix&)>                 saveAccountFn_;
  std::function<void(const minx::Hash&)>                 saveAssetFn_;
  std::function<void(uint32_t)>                          saveAliasFn_;
  std::function<void(const std::string&, uint16_t,
                     const uint8_t*, size_t)>            udpSink_;
  std::function<void(const minx::Hash&, uint64_t,
                     const std::string&,
                     const minx::Hash&)>                 crossSink_;
  std::function<void(PendingL2Call)>                    l2Sink_;
  std::function<void(std::shared_ptr<PendingRpc>)>      rpcSink_;
  std::function<uint8_t(const minx::Hash&, uint64_t, uint64_t,
                        const ces::Bytes&, uint64_t)>    scheduleSink_;
  std::function<uint8_t(uint32_t, uint64_t, uint64_t,
                        const ces::Bytes&, uint64_t)>    scheduleAliasSink_;
  std::function<void(const HashPrefix&, const minx::Hash&,
                     uint64_t)>                          creditHookSink_;
  bool enableVerifySig_;
  // What the cross-transfers of this run take from the reserve at each peer. The
  // server counts it when the run ends.
  std::map<minx::Hash, uint64_t> crossSent_;

  // A run for later takes its budget from the account of the caller when it
  // starts. Nobody signs a hook run, so there it needs the consent of the
  // account to the code: a principal. A gate and foreign code have none.
  bool mayRunLater() const {
    return !server_.inHook_ || programOwnerPrefix_ != HashPrefix{};
  }

  void maybeSaveAccount(const HashPrefix& id) {
    if (saveAccountFn_) saveAccountFn_(id);
  }
  void maybeSaveAsset(const minx::Hash& key) {
    if (saveAssetFn_) saveAssetFn_(key);
  }

  // The account that the run acts for, or end(). Zeros name nobody, also when
  // somebody sent credits to a key that starts with them.
  Accounts::AccountStore::iterator programOwnerAccount() {
    return programOwnerPrefix_ == HashPrefix{}
             ? server_.accounts_->end()
             : server_.accounts_->find(programOwnerPrefix_);
  }

  // A managed asset leaves its program for an account. For the id of another
  // program it stays asset-owned. A program that names itself by the first 8
  // bytes of its key keeps the asset.
  void setAssetOwner(Asset& asset, const HashPrefix& newOwner) {
    const bool toAccount =
      newOwner == caller_ || newOwner == programOwnerPrefix_ ||
      server_.accounts_->find(newOwner) != server_.accounts_->end();
    if (!toAccount && isAssetOwned(asset.getBalance()) &&
        newOwner == getHashPrefix(this->selfAssetKey))
      return;
    asset.setOwnerId(newOwner);
    if (toAccount) asset.leaveProgram();
  }

  // Owner-pays spends the credits of the caller after the run, outside its
  // budget and its allowance. So only a program of the caller can set it.
  bool mayBillCaller() const { return programOwnerPrefix_ == caller_; }

  // CES_OK if the account at `prefix` (or a fresh 0-balance account) takes
  // `amount` (creditError). Value moves check this before debiting, so a move
  // never destroys credits.
  uint8_t checkCredit(const HashPrefix& prefix, uint64_t amount) {
    auto it = server_.accounts_->find(prefix);
    int64_t bal = (it != server_.accounts_->end()) ? it->second.getBalance() : 0;
    return creditError(bal, amount);
  }
  // A transfer to a key with no account makes one, up to max_accounts. An account
  // with the same 8 bytes and another key is not the target. A program that has
  // only the 8 bytes (the owner of SYS_READ_ASSET) gives zeros for the rest.
  uint8_t checkCredit(const minx::Hash& key, uint64_t amount) {
    const HashPrefix prefix = Account::getMapKey(key);
    auto it = server_.accounts_->find(prefix);
    if (it == server_.accounts_->end()) {
      if (server_.accounts_->getObjects().size() >= server_.cfg_.maxAcc)
        return CES_ERROR_INTERNAL;
    } else if (getHashTail(key) != HashTail{} &&
               it->second.getKey(prefix) != key) {
      return CES_ERROR_WRONG_TARGET_ACCOUNT;
    }
    return checkCredit(prefix, amount);
  }

  // Add `amount` to `acc`. It ends a payment account, as ActiveAccount::credit does.
  static void creditAccount(Account& acc, uint64_t amount) {
    if (acc.getBalance() < 0 && amount > 0) {
      acc.setBalance(static_cast<int64_t>(amount));
      acc.setNonce(0);
      return;
    }
    acc.setBalance(saturatingAddBalance(acc.getBalance(), amount));
  }

  bool assetsFull(uint64_t n) const {
    return server_.assets_->getObjects().size() + n > server_.cfg_.maxAsset;
  }

  // Credit-side of any transfer. Both transfer (caller-as-source) and
  // ownerTransfer (programOwner-as-source) credit through here. `payer` is the
  // source.
  void creditDest(const HashPrefix& payer, const minx::Hash& dest,
                  uint64_t amount) {
    HashPrefix destPrefix = Account::getMapKey(dest);
    maybeSaveAccount(destPrefix);
    auto destIt = server_.accounts_->find(destPrefix);
    if (destIt != server_.accounts_->end()) {
      creditAccount(destIt->second, amount);
    } else {
      Account newAcc(dest, amount, 0);
      server_.accounts_->getObjects().emplace(destPrefix, newAcc);
    }
    // Record a deferred XFER_VM hook (fires as a watch after the run commits).
    if (creditHookSink_) creditHookSink_(payer, dest, amount);
  }

  // Debit programOwner's account directly. No allowance check — the owner
  // deployed the bytecode and thereby consented to its semantics. The
  // caller still pays the syscall's protocol fee (debited separately in
  // the SYS_OWNER_TRANSFER handler), but the value transfer drains the
  // owner. Returns ORIGIN_NOT_FOUND if programOwner has no account
  // (e.g. an asset-owned program chain).
  uint8_t debitProgramOwner(uint64_t amount) {
    if (amount == 0) return CES_OK;
    auto ownerIt = programOwnerAccount();
    if (ownerIt == server_.accounts_->end()) return CES_ERROR_ORIGIN_NOT_FOUND;
    // The gas that a hook got with SYS_REFILL stays in its account until the
    // charge at the end of the run.
    const int64_t owed = programOwnerPrefix_ == caller_
                           ? static_cast<int64_t>(this->refilledTotal) : 0;
    if (!balanceCovers(ownerIt->second.getBalance() - owed, amount))
      return CES_ERROR_INSUFFICIENT_BALANCE;
    maybeSaveAccount(programOwnerPrefix_);
    ownerIt->second.setBalance(ownerIt->second.getBalance() -
                               static_cast<int64_t>(amount));
    return CES_OK;
  }
};

// ---------------------------------------------------------------------------
// CesRpcRudpListener — Rudp::Listener wired into CesServer
// ---------------------------------------------------------------------------

void CesRpcRudpListener::onSend(const minx::SockAddr& peer,
                                const minx::Bytes& bytes) {
  // minx::Bytes already start with the MinxStdExtensions routing key
  // that Rudp prepended. sendExtension takes the payload as-is.
  // Swallow the "no socket" exception during teardown — Rudp can
  // emit HS_CLOSE from RudpStream::close() at any point in the
  // shutdown sequence, including after rpcMinx_->closeSocket().
  if (!owner_->rpcMinx_) return;
  try {
    owner_->rpcMinx_->sendExtension(peer, bytes);
  } catch (const std::exception&) {
    // Socket already closed; nothing to do.
  }
}

std::shared_ptr<minx::Rudp::ChannelHandler>
CesRpcRudpListener::onAccept(const minx::SockAddr& peer,
                             uint32_t channelId) {
  // CesPlex inactive → reject inbound HS_OPEN silently. Outbound
  // channels (SYS_RPC) don't fire onAccept; this path is purely
  // inbound.
  if (!owner_->cesplex_) return nullptr;
  return owner_->cesplex_->acceptInbound(peer, channelId);
}

// Normalize the operator hello banner: strip trailing CR/LF, then cap the
// UTF-8 encoding at HELLO_MAX_BYTES, backing up off any continuation byte so
// a multi-byte codepoint is never split.
static std::string normalizeHello(std::string s) {
  while (!s.empty() && (s.back() == '\n' || s.back() == '\r'))
    s.pop_back();
  if (s.size() > CesServer::HELLO_MAX_BYTES) {
    size_t cut = CesServer::HELLO_MAX_BYTES;
    while (cut > 0 && (static_cast<unsigned char>(s[cut]) & 0xC0) == 0x80)
      --cut;
    s.resize(cut);
  }
  return s;
}

// Write a small file in full, or leave the old one (a temporary file, then a
// rename). It keeps the mode of the old file, or is for its owner only. Throws
// on a failure.
static void replaceFile(const std::string& path, const std::string& content,
                        bool ownerOnly = false) {
  const std::string tmp = path + ".tmp";
  std::error_code ec;
  std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
  if (ownerOnly) {
    if (const std::string why = setSecurePermission(tmp); !why.empty())
      throw std::runtime_error("cannot protect " + tmp + ": " + why);
  } else if (const auto old = std::filesystem::status(path, ec);
             std::filesystem::exists(old)) {
    std::filesystem::permissions(tmp, old.permissions(), ec);
  }
  f << content;
  f.close();
  if (!f) {
    const std::string why = std::strerror(errno);
    std::filesystem::remove(tmp, ec);
    throw std::runtime_error("write to " + path + " failed: " + why);
  }
  writeBeforeRename(tmp);
  std::filesystem::rename(tmp, path);
}

// The config of this start has the peer.
static bool configHasPeer(const CesConfig& cfg, const minx::Hash& ckey) {
  return std::any_of(cfg.peers.begin(), cfg.peers.end(), [&](const auto& pc) {
    minx::Hash key;
    minx::stringToHash(key, pc.pubKeyHex);
    return key == ckey;
  });
}

CesServer::CesServer(const CesConfig& config)
    : cfg_(config),
      logicStrand_(boost::asio::make_strand(taskIO_)),
      serverKeyPair_(config.serverPrivKey, config.serverKeyAlgo),
      accounts_((config.dataDir / ACCOUNTS_DATA_SUBDIRECTORY).string(),
                config.minAcc, config.flushValue,
                config.accountStoreBufferSize),
      assets_((config.dataDir / ASSETS_DATA_SUBDIRECTORY).string(),
              config.minAsset, config.flushValue, config.assetStoreBufferSize),
      aliases_((config.dataDir / ALIASES_DATA_SUBDIRECTORY).string(),
               config.minAlias, config.flushValue),
      keyNames_((config.dataDir / KEYNAMES_DATA_SUBDIRECTORY).string(),
                config.minKeyName, config.flushValue),
      presence_(config.presenceCacheSize) {
  // pow_delay: refuse PoW until the boot plus that many seconds.
  minProveWorkTimestamp_ =
    cfg_.powDelaySecs ? minx::getSecsSinceEpoch() + cfg_.powDelaySecs : 0;

  // The record of the CES_NONCELESS signatures that the server saw is in
  // memory, so a restart loses it. An earlier run of this ledger took
  // timestamps up to one future drift after the moment that it stopped. So a
  // ledger with an earlier run refuses each CES_NONCELESS timestamp before the
  // boot plus nonceless_delay (by default two future drifts), and a copy of a
  // request that the earlier run applied cannot apply again. This holds if the
  // clock at boot is not more than one drift behind the clock of the earlier
  // run. A ledger with no earlier run applied nothing, and has no cutoff.
  const bool earlierRun = !accounts_->getObjects().empty();
  if (earlierRun) gossipCutoffUs_ = getMicrosSinceEpoch();
  if (cfg_.noncelessDelaySecs > 0 && earlierRun) {
    noncelessCutoffUs_.store(getMicrosSinceEpoch() +
                             cfg_.noncelessDelaySecs * 1000000);
    LOGINFO << "nonceless requests stamped before the restart cutoff are "
               "refused" << VAR(cfg_.noncelessDelaySecs);
  }

  // Default every fee multiplier to full price (10000 bp). The metrics
  // pulse sets them once a tick: from the gauge of each kind, or to the full
  // price when feeDiscountEnabled is false.
  for (auto& m : feeMult_)
    m.store(10000, std::memory_order_relaxed);

  // Register our own pubkey as a sink target: a gossip with dest == us is
  // terminal and its budget burns into our bottomless self-account.
  {
    Hash self = serverKeyPair_.getPublicKeyAsHash();
    localSinkKeys_[Account::getMapKey(self)] = {self, 1};
  }

  // Seed the runtime peer target from config. The miner reads this atomic
  // (not cfg_.peerTarget) so the dashboard can change it live.
  peerTarget_.store(cfg_.peerTarget, std::memory_order_relaxed);
  maxPeers_.store(cfg_.maxPeers < 1 ? 1 : cfg_.maxPeers, std::memory_order_relaxed);
  // Seed the live extension-funding rate from config (the dashboard sets it live
  // thereafter; the bucket reads this member, not cfg_). Start the bucket full so
  // a boot-configured budget is available immediately, like a dashboard set.
  extFundingRatePerDay_ = cfg_.extFundingPerDay;
  extFundingAllowance_  = static_cast<double>(cfg_.extFundingPerDay);
  extLocalBudget_.store(cfg_.extLocalBudget, std::memory_order_relaxed);
  minx_ = std::make_unique<minx::Minx>(
    this, minx::MinxConfig{
      .instanceName = "sv",
      .minProveWorkTimestamp = minProveWorkTimestamp_,
      .spendSlotSize = cfg_.spendSlotSize,
      .randomXVMsToKeep = RANDOMX_VMS_TO_KEEP,
      .randomXInitThreads = 0,
      .spamThreshold = minx::MinxConfig::MAX_SPAM_THRESHOLD,
      .spamSampleRate = SPAM_SAMPLE_RATE,
      .trustLoopback = true,
      .recvBuffersSize = cfg_.recvBuffersSize});
  ticketKey_ = siphash::Key(minx_->generatePassword(), minx_->generatePassword());
  if (cfg_.taskThreads < 1 || cfg_.taskThreads > MAX_TASK_THREADS) {
    throw std::runtime_error("bad value for taskThreads");
  }

  // Default the three file-storage fee knobs. Physical cost model:
  //   feeFileRent  — retention (per-byte-day), disk 100x cheaper
  //                   than asset-cell RAM. An asset is 256 B of RAM
  //                   costing feeAsset per day, so the per-byte-day
  //                   RAM rate is feeAsset / 256 and disk is that
  //                   divided by 100.
  //   feeFileWrite — network + SSD write (per-byte), ~10 days of
  //                   rent per byte
  //   feeFileRead  — SSD read (per-byte). Most of what was previously
  //                   bundled here moved to feeNetKiB* (it was
  //                   network bandwidth, not SSD work). The remainder
  //                   covers the SSD's read-bandwidth-share — a small
  //                   floor since reads have no wear cost.
  // A negative value (-1 in the config) derives the default. Its clamp of 1
  // prevents free ops when feeAsset is tuned unusually low in tests. An explicit
  // 0 is a price, as in _setConfigKnob: free.
  if (cfg_.feeFileRent < 0) {
    cfg_.feeFileRent = static_cast<int64_t>(cfg_.feeAsset) / 100 / 256;
    if (cfg_.feeFileRent == 0) cfg_.feeFileRent = 1;
  }
  if (cfg_.feeFileWrite < 0) {
    // The network share is billed separately via feeNetKiBReceived
    // against the body bytes. Wear stays heavy: WRITE pays ~9x
    // per-byte-day rent per KB, vs READ's ~0.125x, preserving NAND's
    // ~10:1 wear-vs-bandwidth asymmetry.
    cfg_.feeFileWrite = cfg_.feeFileRent * 9;
    if (cfg_.feeFileWrite == 0) cfg_.feeFileWrite = 1;
  }
  if (cfg_.feeFileRead < 0) {
    // The network share is billed separately via feeNetKiBSent. What
    // remains here is the SSD read-bandwidth share — a small floor (no
    // wear, no replacement cost, just bus time and power).
    cfg_.feeFileRead = cfg_.feeFileRent / 8;
    if (cfg_.feeFileRead == 0) cfg_.feeFileRead = 1;
  }
  // --- RUDP-tier billing rates ---
  // The bundled file/query fees implicitly priced networking; we
  // pull that share out and bill it explicitly per-byte/per-second
  // here. ChannelMeter reads these into each channel's bound
  // contract at bind time and debits the payer per tick.
  //
  // 0 is a sentinel meaning "derive a default", not "free": each feeNet* of 0
  // is overwritten below with a value from the ledger anchors (floored to >= 1).
  // A live server always meters and evicts; setting 0 re-derives, it does not
  // disable metering. An explicit non-zero is honored.
  if (cfg_.feeNetKiBSent == 0) {
    // Per-KiB throughput rate, priced below disk retention since network is a
    // regenerative flow. Anchor: feeFileRent/2 per KiB.
    uint64_t v = static_cast<uint64_t>(cfg_.feeFileRent) / 2;
    if (v == 0) v = 1;
    cfg_.feeNetKiBSent = v;
  }
  if (cfg_.feeNetKiBReceived == 0) {
    cfg_.feeNetKiBReceived = cfg_.feeNetKiBSent;
  }
  if (cfg_.feeNetMemByteDay == 0) {
    // RAM equivalence: a byte sitting in a RUDP buffer for a day
    // costs the same as a byte of ledger RAM for a day. Same anchor
    // as feeComputeRssByteDay.
    uint64_t v = static_cast<uint64_t>(cfg_.feeAsset) / 256;
    if (v == 0) v = 1;
    cfg_.feeNetMemByteDay = v;
  }
  if (cfg_.feeNetChannelSec == 0) {
    // "Channel is open" rate. Anchor: one asset-day of supervisor +
    // bookkeeping overhead per second (≈ 296/sec at stock).
    uint64_t v = static_cast<uint64_t>(cfg_.feeAsset) / 86400;
    if (v == 0) v = 1;
    cfg_.feeNetChannelSec = v;
  }
  // feeQuery default lives in the BASE_FEE_QUERY constant (see the
  // comment on its declaration).
  // --- Compute fees (see comments on CesConfig). Derive from the
  //     ledger anchors; explicit values are honored as-is. A slot is never
  //     free, so its 0 derives too. ---
  if (cfg_.feeComputeSlotSec <= 0) {
    cfg_.feeComputeSlotSec =
      std::max<int64_t>(1, static_cast<int64_t>(cfg_.feeAsset) / 86400);
  }
  if (cfg_.feeComputeRssByteDay < 0) {
    cfg_.feeComputeRssByteDay = static_cast<int64_t>(cfg_.feeAsset) / 256;
    if (cfg_.feeComputeRssByteDay == 0) cfg_.feeComputeRssByteDay = 1;
  }
  if (cfg_.feeComputeCpuSec < 0) {
    cfg_.feeComputeCpuSec = 5'000'000;
  }
  // compute_payout_factor is 1x .. 10000x. Below 1x the payer would pay less
  // than the price.
  if (cfg_.computePayoutFactorBp < 10000 ||
      cfg_.computePayoutFactorBp > CesConfig::kComputePayoutFactorMaxBp) {
    LOGWARNING << "compute_payout_factor out of range, clamped"
               << VAR(cfg_.computePayoutFactorBp);
    cfg_.computePayoutFactorBp = std::clamp<uint32_t>(
      cfg_.computePayoutFactorBp, 10000, CesConfig::kComputePayoutFactorMaxBp);
  }
  // Default file store dir under dataDir. Used only when the
  // feature is active (cesFileStoreMaxBytes > 0); harmless to set
  // regardless.
  if (cfg_.cesFileStoreDir.empty()) {
    cfg_.cesFileStoreDir =
      (cfg_.dataDir / "cesfilestore").string();
  }

  LOGDEBUG << "CesServer fees"
           << VAR(cfg_.feeAsset) << VAR(cfg_.feeAccount)
           << VAR(cfg_.feeTx) << VAR(cfg_.feeQuery)
           << VAR(cfg_.feeFileRent) << VAR(cfg_.feeFileWrite)
           << VAR(cfg_.feeFileRead)
           << VAR(cfg_.feeNetKiBSent) << VAR(cfg_.feeNetKiBReceived)
           << VAR(cfg_.feeNetMemByteDay) << VAR(cfg_.feeNetChannelSec)
           << VAR(cfg_.feeComputeSlotSec)
           << VAR(cfg_.feeComputeRssByteDay)
           << VAR(cfg_.feeComputeCpuSec);

  minx_->setServerKey(serverKeyPair_.getPublicKeyAsHash());
  minx_->setMinimumDifficulty(cfg_.minDiff);
  minx_->setUseDataset(true);

  // Load persisted peer data, then seed with outbound config peers
  loadPeerData();
  loadHelloFromFile();
  for (auto& pc : cfg_.peers) {
    minx::Hash key;
    minx::stringToHash(key, pc.pubKeyHex);
    upsertPeer(key, pc.address, 0, false);
    // Mark as outbound
    std::lock_guard lock(peerTableMutex_);
    for (auto& p : peerTable_) {
      if (p.ckey == key) { p.outbound = p.pinned = true; break; }
    }
  }

  if (cfg_.maxAcc < cfg_.minAcc)
    throw std::runtime_error("maxAcc must be >= minAcc");
  if (cfg_.maxAsset < cfg_.minAsset)
    throw std::runtime_error("maxAsset must be >= minAsset");

  // Pre-threading startup logs (No locks needed, runs before threads spawn)
  {
    LOGDEBUG << "--- DB LOADED: " << accounts_->getObjects().size()
             << " ACCOUNTS ---";
    int shown = 0;
    for (auto& [prefix, acc] : accounts_->getObjects()) {
      if (shown >= BOOT_ACCOUNT_DUMP_MAX) {
        LOGDEBUG << "... ("
                 << (accounts_->getObjects().size() - BOOT_ACCOUNT_DUMP_MAX)
                 << " more accounts omitted) ...";
        break;
      }
      ++shown;
      minx::Hash fullKey = acc.getKey(prefix);
      LOGDEBUG << "[" << std::setw(2) << shown << "] "
               << minx::hashToString(fullKey)
               << " | Balance: " << acc.getBalance()
               << " | Nonce: " << acc.getNonce();
    }
  }
  LOGDEBUG << "-----------------------------------------------";
}

CesServer::~CesServer() {
  LOGTRACE << "~CesServer";
  stop(false);
  LOGTRACE << "~CesServer done";
}

uint16_t CesServer::start(uint16_t serverPort) {
  if (running_)
    return 0;
  if (netIO_.stopped())
    netIO_.restart();
  if (taskIO_.stopped())
    taskIO_.restart();
  LOGDEBUG << "server opening socket" << VAR(serverPort);
  receiving_ = true;
  running_ = true;
  // The rpc port opens at the end, after the store read all its files. INFO tells
  // it from the first packet on, because 0 means that this server has no files.
  rpcBoundPort_ = cfg_.rpcPort;
  uint16_t boundPort = minx_->openSocket(boost::asio::ip::address_v6::any(),
                                         serverPort, netIO_, taskIO_);
  if (boundPort == 0) {
    LOGDEBUG << "server failed to open socket";
    receiving_ = false;
    running_ = false;
    rpcBoundPort_ = 0;
    return 0;
  }
  boundPort_ = boundPort;
  LOGDEBUG << "server opened socket" << VAR(boundPort);
  LOGDEBUG << "starting IO threads" << VAR(cfg_.taskThreads);
  netIOThread_ =
    std::thread([this]() { runGuardedThread([this]{ netIO_.run(); }, "netIO"); });
  for (int i = 0; i < cfg_.taskThreads; ++i) {
    taskIOThreads_.emplace_back(
      [this]() { runGuardedThread([this]{ taskIO_.run(); }, "taskIO"); });
  }
  LOGDEBUG << "starting verifyPoW thread";
  verifyPoWThread_ = std::thread([this]() {
    while (running_) {
      try {
        // Move the PoW spend window to the present before each check, as MINX
        // asks. Without this, the window stays where the boot put it, and a
        // solution that the server paid before a restart is good again.
        minx_->updatePoWSpendCache();
        minx_->verifyPoWs();
      } catch (const std::exception& e) {
        LOGERROR << "verifyPoW handler escaped an exception; continuing"
                 << SVAR(e.what());
      } catch (...) {
        LOGERROR << "verifyPoW handler escaped an unknown exception; continuing";
      }
      stopping_.waitFor(100, [this] { return !running_; });
    }
  });
  metricsStartTimer();
  dailyTaskStartTimer();
  replyStartTimer();
  cronStartTimer();
  // Set the server's own account to 2^46 raw units. Runs once
  // per boot, before any other strand work that might read or
  // mutate account state. See topUpServerAccount() for rationale.
  postLogic( [this]() { topUpServerAccount(); });
  // Deploy server-built /b/<name> bytecode programs over whatever
  // sits at their well-known asset keys. Posted after topUp so the
  // server account exists (these programs run as owner = server).
  postLogic( [this]() { deployBuiltinVmPrograms(); });
  // Start settlement worker (async cross-transfer delivery)
  if (settlementIO_.stopped())
    settlementIO_.restart();
  settlementWorkGuard_ = std::make_unique<
    boost::asio::executor_work_guard<IOContext::executor_type>>(
    settlementIO_.get_executor());
  settlementThread_ = std::thread(
    [this]() { runGuardedThread([this]{ settlementIO_.run(); }, "settlementIO"); });

  // SYS_RPC bridge: if the operator configured a dedicated RPC UDP
  // port (cfg_.rpcPort != 0), bind a second Minx instance on it with
  // a RUDP transport layered on its EXTENSION lane.
  //
  // Build order:
  //   1. Create rpcMinx_ with a no-op listener (the RPC Minx carries
  //      no CES protocol traffic).
  //   2. Create rpcRudp_ (passive state machine, no threads).
  //   3. Wire rpcRudp_'s send callback → rpcMinx_->sendExtension.
  //   4. Wire rpcRudp_'s receive callback (empty placeholder until
  //      the SYS_RPC dispatcher lands; any inbound message is
  //      dropped with a TRACE log).
  //   5. Register Rudp's KEY_V0 routing key with a MinxStdExtensions
  //      builder and install the resulting dispatcher as rpcMinx_'s
  //      extension handler.
  //   6. openSocket, start rpcNetIO_ / rpcTaskIO_ threads.
  //   7. Start the Rudp tick timer on rpcTaskIO_ (20ms cadence).
  //
  // All rpcRudp_ access (push, onPacket, tick, flush, callbacks) runs
  // on rpcTaskIO_'s single thread, so no mutex is needed on Rudp
  // state. The extension handler is invoked from rpcMinx_'s taskIO
  // callback path, which IS rpcTaskIO_ — same thread.
  if (cfg_.rpcPort != 0 || cfg_.rpcAutoPort) {
    LOGDEBUG << "rpc: opening dedicated MINX socket" << VAR(cfg_.rpcPort);
    if (rpcNetIO_.stopped())
      rpcNetIO_.restart();
    if (rpcTaskIO_.stopped())
      rpcTaskIO_.restart();

    rpcMinx_ = std::make_unique<minx::Minx>(
      &rpcListener_, minx::MinxConfig{
        .instanceName = "rpc",
        .minProveWorkTimestamp = minProveWorkTimestamp_,
        .spendSlotSize = cfg_.spendSlotSize,
        .randomXVMsToKeep = 0,           // no PoW engine on the RPC port
        .randomXInitThreads = 0,
        .spamThreshold = minx::MinxConfig::MAX_SPAM_THRESHOLD,
        .spamSampleRate = SPAM_SAMPLE_RATE,
        .trustLoopback = true,
        .recvBuffersSize = cfg_.recvBuffersSize});
    rpcMinx_->setServerKey(serverKeyPair_.getPublicKeyAsHash());

    // Construct the Rudp transport before opening the socket so no
    // packet can hit an unwired handler. The Rudp::Listener
    // (rpcRudpListener_) is bound at construction; it forwards onSend
    // to rpcMinx_ and onAccept to CesPlex when the latter is alive.
    // Per-channel pacing comes from config; defaults are
    // PER_CHANNEL_UNLIMITED so this is a no-op on stock deployments.
    minx::RudpConfig rudpCfg{};
    rudpCfg.perChannelBytesPerSecond = cfg_.rpcRudpBytesPerSecond;
    rudpCfg.perChannelBurstBytes     = cfg_.rpcRudpBurstBytes;
    // RUDP limits a channel only when the rate and the burst both have a
    // limit. A rate with no burst gets a burst of one second, and at least
    // 64 KiB.
    constexpr uint32_t kNoLimit = minx::RudpConfig::PER_CHANNEL_UNLIMITED;
    if (rudpCfg.perChannelBytesPerSecond != kNoLimit &&
        rudpCfg.perChannelBurstBytes == kNoLimit)
      rudpCfg.perChannelBurstBytes =
        std::max<uint32_t>(rudpCfg.perChannelBytesPerSecond, 64 * 1024);
    rudpCfg.maxChannelsPerPeer       = cfg_.rpcRudpMaxChannelsPerPeer;
    if (cfg_.rpcRudpMaxReorderBytesPerChannel >= 0)
      rudpCfg.maxReorderBytesPerChannel =
        static_cast<size_t>(cfg_.rpcRudpMaxReorderBytesPerChannel);
    if (cfg_.rpcRudpMaxReorderMsgsPerChannel >= 0)
      rudpCfg.maxReorderMessagesPerChannel =
        static_cast<size_t>(cfg_.rpcRudpMaxReorderMsgsPerChannel);
    rudpCfg.channelInactivityTimeout =
      std::chrono::seconds(cfg_.rpcRudpChannelIdleSecs);
    rudpCfg.handshakeMaxRetries      = kRudpOpenRetries;   // peer links, SYS_RPC
    // RUDP's default 100 ms pulse emits only one packet per
    // channel-with-data per pulse. For a 275 MB file-store upload
    // that's ~198000 packets × 100 ms = 5.5 hours. 1 ms pulse gets
    // us ~1000 pkt/s per channel — the pulse only fires when there's
    // data to send, so a quiet channel stays quiet.
    rudpCfg.baseTickInterval = std::chrono::milliseconds(1);
    rudpCfg.clock = getMonotonicMicros;
    rpcRudp_ = std::make_unique<minx::Rudp>(
      &rpcRudpListener_, rudpCfg, rpcMinx_.get());

    // ChannelMeter: per-channel billing tick that debits the bound
    // payer at the channel's bound rates. Constructed before CesPlex so
    // CesPlex's Session can call track() with the bound rate schedule
    // at acceptInbound time.
    channelMeter_ = std::make_unique<ChannelMeter>(
      *rpcRudp_, rpcTaskIO_, this);

    // CesPlex — the L2 protocol multiplexer. Built whenever the plex port is
    // up. Builtins are builtins: their C++ is linked and every server speaks
    // the whole suite. CesPlex resolves the operator's cfg mounts (file /
    // compute / lua, plus any non-core handler) via the builtin registry;
    // builtin:peer is a per-server object mounted directly. Whether a mounted
    // handler does real work is the handler's own decision (its capability /
    // params); a disabled or unauthorized bind is refused IN THE HANDLER.
    // Construction happens before the socket is opened so the listener sees a
    // coherent CesPlex pointer before any packet can arrive.
    // The logic strand reads l2Registry_ and builtins_, and it already runs
    // (the main port is open). So build them here, and install them there
    // when the rpc socket is up.
    std::unordered_map<uint64_t, CesPlexHandler*> l2Registry;
    std::map<std::string, MountedBuiltin> builtins;
    {
      // CesPlex is impl-agnostic: each [cesplex_mounts] entry wires a protocol
      // name to a builtin handler impl. The map is the ONLY thing that decides
      // what is served -- nothing auto-mounts (auto would hardcode the impl
      // choice). A protocol absent from the map is simply not served.
      //
      // resolveBuiltin is the hardcoded list of core builtin implementors: it
      // maps a "builtin:<name>" string to exactly one concrete class, the
      // single place that knows name->class. Each role is constructed once as a
      // per-server object (lazily, so several protos may share one handler) and
      // returned as the base handler to mount. An alternative impl (e.g.
      // "builtin:peeralt" -> a second peer class) is a new case here -- but the
      // role members hold concrete types today, so a real alternative needs the
      // role's abstract base first. There is no global registry: a target this
      // switch does not know is logged and skipped (the server serves only what
      // it can construct).
      auto resolveBuiltin = [this](const std::string& target) -> CesPlexHandler* {
        if (target == "builtin:peer") {
          if (!peerHandler_) peerHandler_ = std::make_unique<PeerHandler>(this);
          return peerHandler_.get();
        }
        if (target == "builtin:lua") {
          if (!luaHandler_) luaHandler_ = std::make_unique<LuaHandler>(this);
          return luaHandler_.get();
        }
        if (target == "builtin:file") {
          if (!fileHandler_) fileHandler_ = std::make_unique<FileHandler>(this);
          return fileHandler_.get();
        }
        if (target == "builtin:compute") {
          if (!computeHandler_)
            computeHandler_ = std::make_unique<ComputeHandler>(this);
          return computeHandler_.get();
        }
#ifdef CES_MAIL
        if (target == "builtin:mail") {
          if (!mailHandler_) mailHandler_ = std::make_unique<MailHandler>(this);
          return mailHandler_.get();
        }
#endif
        if (target == "builtin:think") {
          if (!thinkHandler_)
            thinkHandler_ = std::make_unique<ThinkHandler>(this);
          return thinkHandler_.get();
        }
        if (target == "builtin:audit") {
          if (!auditHandler_)
            auditHandler_ = std::make_unique<AuditHandler>(this);
          return auditHandler_.get();
        }
        return nullptr;  // unknown builtin -> skipped below
      };

      cesplex_ = std::make_unique<CesPlex>(
        rpcTaskIO_, this, channelMeter_.get());
      for (const auto& [proto, target] : cfg_.cesplexMounts) {
        if (CesPlexHandler* h = resolveBuiltin(target)) {
          cesplex_->mount(proto, h);
          // SYS_L2_CALL routing: key this built-in by the 8-byte discriminator
          // = first 8 bytes of sha256(mount target name), read big-endian. A
          // VM program addresses the built-in by that same hash.
          minx::Hash dh = ces::sha256(
              reinterpret_cast<const uint8_t*>(target.data()), target.size());
          l2Registry[ces::Buffer::peek<uint64_t>(dh.data())] = h;
          // resolveBuiltin knows only "builtin:<name>" targets.
          auto& b = builtins[target.substr(std::string_view("builtin:").size())];
          b.handler = h;
          b.protos.push_back(proto);
        } else {
          LOGWARNING << "cesplex: mount skipped, unknown builtin"
                     << SVAR(proto) << SVAR(target);
        }
      }

      // Per-role startup hooks, in dependency order. file_store_max_bytes is
      // only the metered-zone cap (/s/ is unmetered and served whenever file is
      // mounted), not an on/off switch. peer start() kicks off the reconcile
      // pass; file before compute (compute needs the file store); compute
      // start() self-gates on its prerequisites (instance cap > 0, file handler
      // present, work dir) and logs if unmet -- a badly-wired compute mount is
      // inert, not a crash. lua has no startup hook.
      if (peerHandler_) peerHandler_->start();
      if (fileHandler_) fileHandler_->startupReconcile();
      if (computeHandler_) {
        uint8_t rc = computeHandler_->start();
        if (rc != CES_OK) {
          LOGWARNING << "compute: handler start refused" << VAR(int(rc));
        }
      }

      // Deploy + launch /s/ extensions on the supervisor strand, then start the
      // manual services of the users again.
      boost::asio::post(rpcTaskIO_, [this]() {
        launchExtensions();
        if (computeHandler_) computeHandler_->restartManualServices();
      });
    }

    // Register the Rudp family with a MinxStdExtensions builder.
    // Rudp::KEY_V0 is the sentinel routing key; the family id is
    // what matters, the sub-protocol byte is masked off by stdext.
    {
      minx::MinxStdExtensions stdExt;
      stdExt.registerExtension(
        minx::Rudp::KEY_V0,
        [this](const minx::SockAddr& peer, uint64_t key,
               const minx::Bytes& payload) {
          if (rpcRudp_) {
            rpcRudp_->onPacket(peer, key, payload, getMonotonicMicros());
          }
        });
      rpcMinx_->setExtensionHandler(std::move(stdExt).build());
    }

    rpcBoundPort_ = rpcMinx_->openSocket(
      boost::asio::ip::address_v6::any(), cfg_.rpcPort,
      rpcNetIO_, rpcTaskIO_);
    if (rpcBoundPort_ == 0) {
      LOGERROR << "rpc: cannot open the rpc port. Does another program use it? "
                  "This server has the ledger only, with no files, no programs "
                  "and no peer links"
               << VAL("rpc_port", cfg_.rpcPort);
      // Tear down in reverse construction order: CesPlex holds
      // references into rpcRudp_ and must go first; channelMeter_
      // also references rpcRudp_.
      if (thinkHandler_) thinkHandler_->stop();
      if (auditHandler_) auditHandler_->stop();
      if (peerHandler_) peerHandler_->stop();
      if (luaHandler_) luaHandler_->stop();
      if (computeHandler_) computeHandler_->stop();
      if (fileHandler_) fileHandler_->stop();   // after compute (depends on file)
      cesplex_.reset();
      thinkHandler_.reset();
      auditHandler_.reset();
      peerHandler_.reset();
      luaHandler_.reset();
      computeHandler_.reset();
      fileHandler_.reset();
      channelMeter_.reset();
      rpcMinx_.reset();
      rpcRudp_.reset();
    } else {
      LOGINFO << "rpc: MINX/RUDP port listening" << VAR(rpcBoundPort_);
      logicSync([&]() {
        for (const auto& [key, h] : l2Registry) l2Registry_[key] = h;
        builtins_ = std::move(builtins);
      });
      rpcNetIOThread_ = std::thread(
        [this]() { runGuardedThread([this]{ rpcNetIO_.run(); }, "rpcNetIO"); });
      rpcTaskIOThread_ = std::thread(
        [this]() { runGuardedThread([this]{ rpcTaskIO_.run(); }, "rpcTaskIO"); });

      // Start the Rudp tick pulse. The timer schedules itself
      // recursively on rpcTaskIO_ until stop() cancels it.
      // Indirection via shared_ptr<std::function> so the recursive lambda can
      // reference itself: a locally-defined recursive std::function would be
      // captured before it is assigned.
      rpcTickTimer_ = std::make_shared<boost::asio::steady_timer>(rpcTaskIO_);
      // Server-side rpcRudp tick cadence. baseTickInterval (set above
      // to 1 ms) rate-limits packet emission to 1000 pkt/sec/channel;
      // this timer just has to call tick() often enough that we don't
      // lose pulse budget to the MAX_PULSES_PER_CALL=100 cap. A 10 ms
      // timer gives 10 pulses/call × 100 calls/sec = same 1000 pkt/sec
      // with 1/10th the wakeup cost. scheduleHalvedFire() accelerates
      // the next pulse automatically on inbound traffic.
      auto scheduleTick = std::make_shared<std::function<void()>>();
      *scheduleTick = [this, scheduleTick]() {
        if (!rpcTickTimer_ || !running_) return;
        rpcTickTimer_->expires_after(std::chrono::milliseconds(10));
        auto timer = rpcTickTimer_;
        timer->async_wait(
          [this, scheduleTick](const boost::system::error_code& ec) {
            if (ec || !running_ || !rpcRudp_) return;
            rpcRudp_->tick(getMonotonicMicros());
            (*scheduleTick)();
          });
      };
      boost::asio::post(rpcTaskIO_, [scheduleTick]() { (*scheduleTick)(); });
    }
  }

  // Run the autoexec programs of this boot (async, on the strand). Last, so
  // that they find the rpc port and the mounted built-ins (SYS_RPC,
  // SYS_L2_CALL).
  postLogic( [this]() { runAutoexec(); });

  LOGDEBUG << "server started";
  return boundPort;
}

void CesServer::stop(bool flushEvents) {
  if (!running_)
    return;
  LOGDEBUG << "stop flagging server for termination";
  receiving_ = false;
  // End the builtin:think calls in flight first, while the logic strand
  // takes their refunds and the rpc port still carries their last replies.
  if (thinkHandler_) thinkHandler_->stop();
  if (auditHandler_) auditHandler_->stop();
  // The services save what is only in memory (on_sleep), while all threads still
  // serve them.
  if (computeHandler_) computeHandler_->endServices();
  // Flush coalesced compute debits while both rpcTaskIO_ and logicStrand_ are
  // still alive so clean shutdown never forgives accrued compute fees.
  if (computeHandler_) computeHandler_->flushPendingDebits();
  // Drain rpcTaskIO_ once while taskIO_ is still live so any pre-stopped_
  // CesPlex callback (e.g. builtin:audit/think charge/refund/balance) completes
  // its logicSync calls before taskIO_.stop().
  if (rpcTaskIOThread_.joinable()) {
    runSync(rpcTaskIO_.get_executor(), [] {});
  }
  endL2Calls();   // the paid calls too, for the same reason
  const int maxCtrlCCount = 5;
  // Without a usable PoW engine verifyPoWs() bails before popping work, so
  // the queue can never drain; waiting on it would hang shutdown forever
  // (SIGTERM/SIGINT appear ignored). Queued solutions are in-memory only;
  // drop them.
  bool powEngineUsable = false;
  try {
    powEngineUsable = isPoWEngineReady();
  } catch (...) {
  }
  if (!powEngineUsable) {
    size_t powQueueSize = minx_->getVerifyPoWQueueSize();
    if (powQueueSize) {
      LOGINFO << "stop dropping unverifiable PoW queue (no usable PoW engine)"
              << VAR(powQueueSize);
    }
  }
  LOGDEBUG << "stop checking that PoW queue is empty";
  while (powEngineUsable) {
    size_t powQueueSize = minx_->getVerifyPoWQueueSize();
    if (!powQueueSize)
      break;
    // Re-read the interrupt count every iteration — capturing it once before
    // the loop made the ctrl-C escape dead, so a stuck verify queue could
    // hang shutdown with no way out.
    int ctrlCCount = ces::interruptCount();
    if (ctrlCCount >= maxCtrlCCount) {
      LOGINFO << "stop interrupted waiting for PoW queue to empty out"
              << VAR(powQueueSize);
      break;
    }
    LOGTRACE << "stop waiting for PoW queue to empty out" << VAR(powQueueSize)
             << VAR(ctrlCCount) << VAR(maxCtrlCCount);
    ces::sleep(100);
  }
  running_ = false;

  // Stop peer miner if running. Flip the run flag under the lifecycle lock so a
  // concurrent ensurePeerMinerStarted() either already spawned (joined below) or
  // now sees running_==false and won't spawn — no thread can appear past here.
  {
    std::lock_guard lock(peerMinerLifecycleMutex_);
    peerMinerRunning_ = false;
  }
  stopping_.notify();
  {
    // A silent peer holds a probe for 9 s.
    std::lock_guard lock(peerProbeMutex_);
    if (peerProbe_) peerProbe_->cancel();
  }
  if (peerMinerThread_.joinable()) {
    LOGDEBUG << "stop stopping peer miner";
    peerMinerThread_.join();
    LOGDEBUG << "stop peer miner stopped";
  }

  // The rpc threads end first, while logicStrand_ still runs, because their
  // handlers wait for that strand (logicSync).
  if (rpcMinx_) {
    LOGDEBUG << "rpc: closing dedicated MINX socket";
    rpcMinx_->closeSocket(false);
    rpcNetIO_.stop();
    rpcTaskIO_.stop();
    if (rpcNetIOThread_.joinable())
      rpcNetIOThread_.join();
    if (rpcTaskIOThread_.joinable())
      rpcTaskIOThread_.join();
    rpcTickTimer_.reset();
    // Compute gives the fee of a start that is not done back, on logicStrand_.
    if (luaHandler_) luaHandler_->stop();
    if (computeHandler_) {
      computeHandler_->fundingDrain();  // let in-flight request_funds transfers finish
      computeHandler_->stop();
    }
  }

  LOGDEBUG << "stop closing socket";
  minx_->closeSocket(false);
  // The task threads arm the timers, so a cancel here is a data race. The
  // stop of their context ends them.
  LOGDEBUG << "stop stopping IO contexts";
  netIO_.stop();
  taskIO_.stop();
  LOGDEBUG << "joining netIO threads";
  if (netIOThread_.joinable()) {
    netIOThread_.join();
  }
  LOGDEBUG << "joining taskIO threads";
  for (auto& thread : taskIOThreads_) {
    if (thread.joinable()) {
      thread.join();
    }
  }
  LOGDEBUG << "joining verifyPoWThread";
  if (verifyPoWThread_.joinable()) {
    verifyPoWThread_.join();
  }
  LOGDEBUG << "stopping settlement worker";
  // The main port is closed. The settlements of the cross-transfers that it took go out
  // first: their senders read "OK", and nobody signs a settlement again. A signal ends
  // each wait of a WaitPoint, so this is a plain sleep.
  for (int i = 0; flushEvents && i < 500 && settling_.load() > 0; ++i)
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  // Stop and join settlementThread_ BEFORE closing the clients. close()
  // mutates per-channel state, the queue and the socket — all of which
  // otherwise live solely on settlementThread_ — so closing while that thread
  // still runs settlementIO_ would be a data race.
  settlementWorkGuard_.reset();
  settlementIO_.stop();
  if (settlementThread_.joinable())
    settlementThread_.join();
  for (auto& [addr, client] : settlementClients_)
    client->close();
  settlementClients_.clear();

  // SYS_RPC bridge teardown: destroy Rudp and Minx. Both rpc threads joined
  // above, so no onPacket call can race with the destructors.
  if (rpcMinx_) {
    // Outbound SYS_RPC calls in flight: make each one inert while its Rudp
    // and the meter still exist (see RpcSession::retire). A retired call
    // never reaches completeRpc, so take it off the pending count here.
    rpcPendingCount_.fetch_sub(rpcSessions_.size());
    for (auto& [key, session] : rpcSessions_) session->retire();
    rpcSessions_.clear();
    // CesPlex holds references into rpcRudp_ (via its per-session
    // RudpStreams) and registers callbacks on it. Tear it down
    // before rpcRudp_ so no callback fires into a half-destroyed
    // CesPlex, and no RudpStream outlives its Rudp.
    if (thinkHandler_) thinkHandler_->stop();   // no-op: stopped above
    if (auditHandler_) auditHandler_->stop();   // no-op: stopped above
    if (peerHandler_) peerHandler_->stop();
    if (fileHandler_) fileHandler_->stop();   // after compute (depends on file)
    cesplex_.reset();
    thinkHandler_.reset();
    auditHandler_.reset();
    peerHandler_.reset();
    luaHandler_.reset();
    computeHandler_.reset();
    fileHandler_.reset();
    channelMeter_.reset();
    rpcRudp_.reset();
    rpcMinx_.reset();
    rpcBoundPort_ = 0;
  }

  if (flushEvents) {
    // The schedule is only in memory. A run that paid before its time and still
    // waits gets its budget back.
    std::erase_if(scheduledRuns_, [this](const auto& entry) {
      const ScheduledRun& run = entry.second;
      if (!run.prepaid) return false;
      auto caller = accounts_.get(run.callerPrefix);
      if (caller.exists()) caller.credit(run.budget);
      return true;
    });
    LOGINFO << "flushing event logs...";
    accounts_.flushLog(true);
    assets_.flushLog(true);
    aliases_.flushLog(true);
    keyNames_.flushLog(true);
    LOGINFO << "event logs flushed";
    // A fast asset update and the daily rent are only in RAM until a snapshot.
    try {
      _save();
      LOGINFO << "snapshot written";
    } catch (const std::exception& e) {
      LOGERROR << "no snapshot at the stop" << SVAR(e.what());
    }
  }
  LOGDEBUG << "destroying minx";
  minx_.reset();
  LOGDEBUG << "server stopped";
}

void CesServer::pause() { paused_ = true; }
void CesServer::resume() { paused_ = false; }
bool CesServer::send(const HashPrefix& clientId, const minx::Bytes& data) {
  auto addr = presence_.get(clientId);
  if (!addr) return false;
  if (minx_)
    minx_->sendApplication(*addr, data);
  return true;
}

bool CesServer::send(const HashPrefix& clientId, uint8_t code,
                     const minx::Bytes& data) {
  auto addr = presence_.get(clientId);
  if (!addr) return false;
  if (minx_)
    minx_->sendApplication(*addr, data, code);
  return true;
}

void CesServer::checkPause() {
  while (paused_) {
    ces::sleep(10);
  }
}

uint64_t CesServer::getTxCount() { return txCount_.load(); }

// Smallest PoW difficulty D whose mint, (1<<(D-1))*POW_REWARD_BASE, can cover
// account creation (one fee_account). Below this, a freshly-mined account
// can't be created and the solution is dropped. Uses the file-local mint
// constants POW_REWARD_BASE / MAX_POW_DIFFICULTY defined above.
static uint8_t minViableDifficulty(uint64_t feeAccount) {
  if (feeAccount <= POW_REWARD_BASE) return 1;
  uint64_t need = (feeAccount + POW_REWARD_BASE - 1) / POW_REWARD_BASE;  // ceil
  uint8_t d = 1;
  while (d < MAX_POW_DIFFICULTY && (1ULL << (d - 1)) < need) ++d;
  return d;
}

void CesServer::createPoWEngine(bool fullMem) {
  // Config sanity, loud at boot: can a minimum-difficulty PoW solution actually
  // pay for account creation? A solution at difficulty D mints
  // (2^(D-1))*POW_REWARD_BASE; creating a new (mined) account requires that mint
  // be >= fee_account (server.cpp incomingProveWork: `if (creditAmount <
  // feeAccount) return;`). If min_difficulty is below that, freshly-mined
  // accounts CANNOT be created — incoming PoW is silently dropped (clients see
  // MINX_SOLUTION_UNKNOWN) and the server mints nothing despite looking healthy.
  // This is precisely the trap a peer miner falls into.
  uint8_t needed = minViableDifficulty(cfg_.feeAccount);
  if (cfg_.minDiff < needed) {
    uint64_t mintAtMin =
      (cfg_.minDiff >= 1 && cfg_.minDiff <= MAX_POW_DIFFICULTY)
        ? (1ULL << (cfg_.minDiff - 1)) * POW_REWARD_BASE
        : 0;
    LOGWARNING << "PoW min_difficulty too low to mint: a freshly mined account"
                  " cannot pay its own creation fee, so solutions are dropped"
                  " (clients see MINX_SOLUTION_UNKNOWN) and the server mints"
                  " nothing despite looking healthy"
               << VAR(static_cast<int>(cfg_.minDiff)) << VAR(cfg_.feeAccount)
               << "; mint(D)=(2^(D-1))*" << POW_REWARD_BASE
               << ", a new account needs mint(D)>=fee_account, but at this"
                  " difficulty mint=" << mintAtMin << " < fee_account="
               << cfg_.feeAccount << "; FIX: set min_difficulty>="
               << static_cast<int>(needed) << " or fee_account<=" << mintAtMin;
  }
  minx_->setUseDataset(fullMem);
  minx_->createPoWEngine(serverKeyPair_.getPublicKeyAsHash());
}

bool CesServer::hasPoWEngine() {
  return testClaimPoWEngine_ || minx_->getPoWEngine(serverKeyPair_.getPublicKeyAsHash());
}

bool CesServer::isPoWEngineReady() {
  return minx_->checkPoWEngine(serverKeyPair_.getPublicKeyAsHash());
}

bool CesServer::isConnected(const SockAddr& addr) {
  auto ip = Resolver::unmapV4(addr.address());
  std::lock_guard lock(peerTableMutex_);
  for (const auto& p : peerTable_) {
    if (p.verified && Resolver::unmapV4(p.resolvedIP) == ip) return true;
  }
  return false;
}

int64_t CesServer::resolveFee(int64_t passedFee, int64_t defaultFee) const {
  return (passedFee < 0) ? defaultFee : passedFee;
}

// Must be called on logicStrand_. Returns true if snapshot was taken.
bool CesServer::doSnapshot(const char* reason, bool force) {
  uint64_t now = minx::getSecsSinceEpoch();
  if (!force && now - lastSnapshotTime_ < SNAPSHOT_COOLDOWN_SECS) {
    LOGWARNING << "snapshot debounced (cooldown " << SNAPSHOT_COOLDOWN_SECS
               << "s)" << VAL("reason", reason);
    return false;
  }
  lastSnapshotTime_ = now;
  LOGINFO << "snapshot" << VAL("reason", reason);
  accounts_->flush(true);
  accounts_->save(logkv::StoreSaveMode::forkSave);
  aliases_->flush(true);
  aliases_->save(logkv::StoreSaveMode::forkSave);
  keyNames_->flush(true);
  keyNames_->save(logkv::StoreSaveMode::forkSave);
  assets_->flush(true);
  assets_->save(logkv::StoreSaveMode::forkSave);
  return true;
}

void CesServer::logSnapshotResults() {
  int written = 0, failed = 0;
  const auto add = [&](auto& table) {
    const auto r = table.takeSnapshotResults();
    written += r.written;
    failed += r.failed;
  };
  add(*accounts_);
  add(*aliases_);
  add(*keyNames_);
  add(*assets_);
  if (written > 0) {
    LOGINFO << "snapshot written" << VAL("tables", written);
  }
  if (failed > 0) {
    LOGERROR << "snapshot failed. Is the disk full? The old snapshot and the "
                "event logs stay"
             << VAL("tables", failed);
  }
}

void CesServer::checkAutoSnapshot() {
  if (cfg_.maxLogBytes == 0)
    return;
  // Skip the size read during cooldown — called on every mutation, so an
  // over-threshold condition without debounce would spam both the snapshot
  // queue and the log. doSnapshot enforces the cooldown too; this just
  // dampens here so we don't emit hundreds of "limit reached" INFO lines
  // while the previous snapshot is still draining event files.
  uint64_t now = minx::getSecsSinceEpoch();
  if (now - lastSnapshotTime_ < SNAPSHOT_COOLDOWN_SECS)
    return;
  const uint64_t largest =
    std::max({accounts_->getEventsFileSize(), assets_->getEventsFileSize(),
              aliases_->getEventsFileSize(), keyNames_->getEventsFileSize()});
  if (largest >= cfg_.maxLogBytes) {
    LOGINFO << "auto-snapshot: event log size limit reached" << VAR(largest)
            << VAL("maxLogBytes", cfg_.maxLogBytes);
    postLogic( [this]() {
      doSnapshot("auto (event log size)");
    });
  }
}

// ----------------------------------------------------------------------------
// DISPATCH HELPERS
// ----------------------------------------------------------------------------

uint64_t CesServer::named(uint64_t ticket, const SockAddr& addr) const {
  const uint64_t random = ticket >> 32;
  const std::string s = addr.address().to_string() + ' ' +
                        std::to_string(addr.port()) + ' ' + std::to_string(random);
  return random << 32 |
         static_cast<uint32_t>(siphash::siphash24(s.data(), s.size(), &ticketKey_));
}

template <typename ResT>
void CesServer::sendSignedReply(const SockAddr& addr, const MinxMessage& msg,
                                ResT res) {
  tpsInc();
  boost::asio::post(taskIO_, [this, addr, msg, res = std::move(res)]() mutable {
    reply(addr, MinxMessage{msg.version, named(minx_->generatePassword(), addr),
                            msg.gpassword, res.toBytes(serverKeyPair_)});
  });
}

template <typename ResT>
void CesServer::sendUnsignedReply(const SockAddr& addr, const MinxMessage& msg,
                                  ResT res) {
  if (!ticketIsOf(msg, addr))
    return;
  tpsInc();
  boost::asio::post(taskIO_, [this, addr, msg, res = std::move(res)]() {
    reply(addr, MinxMessage{msg.version, named(minx_->generatePassword(), addr),
                            msg.gpassword, res.toBytes()});
  });
}

template <typename ReqT, typename Fn>
void CesServer::dispatchSigned(const SockAddr& addr, const MinxMessage& msg,
                               ReqT req, const Hash& keyField, Fn&& fn,
                               bool noncelessOk) {
  if (!req.verifySignature(msg.data, PublicKey(keyField)))
    throw std::runtime_error("bad sig");

  // NONCELESS is the time-boxed settlement / run-asset escape hatch — only
  // the handlers that dedup it (OPEN_TRANSFER, RUN_ASSET) opt in. Any other
  // signed op carrying it is misuse: drop it before it reaches validateSpend,
  // which would otherwise skip the nonce check and let the op replay.
  if (req.reqNonce == CES_NONCELESS && !noncelessOk)
    return;
  // 0 is for calls inside the server. It uses up no number, so each copy of
  // such a request would run.
  if (req.reqNonce == 0)
    return;

  // Verify server ID to prevent cross-server replay
  HashPrefix myId = Account::getMapKey(serverKeyPair_.getPublicKeyAsHash());
  if (req.serverId != myId) {
    LOGDEBUG << "dispatchSigned: wrong serverId";
    return;
  }

  Hash key = keyField; // copy before req is moved
  postLogic(
    [this, addr, msg, req = std::move(req), key,
     fn = std::forward<Fn>(fn)]() {
      HashPrefix prefix = Account::getMapKey(key);
      ActiveAccount acc = accounts_.get(prefix);
      if (!acc.exists() || acc.data().getKey(prefix) != key)
        return;
      const uint32_t nonce = acc.nonce();
      fn(req, prefix, addr, msg);
      ActiveAccount after = accounts_.get(prefix);
      // The nonce of a payment account counts days.
      if (req.reqNonce == nonce + 1 && after.exists() && after.balance() >= 0 &&
          after.nonce() == nonce)
        after.useNonce();
      // A copy of an old request does not move the nonce.
      if (!after.exists() || after.nonce() != nonce)
        notePresence(prefix, addr);
    });
}

void CesServer::notePresence(const HashPrefix& key, const SockAddr& addr) {
  const auto old = presence_.get(key);
  presence_.put(key, addr);
  std::lock_guard lk(presenceReverseMutex_);
  // One address for each key: forget the one that it had.
  if (old && *old != addr) {
    auto it = presenceReverse_.find(*old);
    if (it != presenceReverse_.end() && it->second == key)
      presenceReverse_.erase(it);
  }
  presenceReverse_[addr] = key;
  // presence_ keeps at most two times its size. Forget the keys that it forgot.
  if (cfg_.presenceCacheSize > 0 &&
      presenceReverse_.size() > 2 * cfg_.presenceCacheSize)
    std::erase_if(presenceReverse_, [this](const auto& e) {
      return presence_.get(e.second) != e.first;
    });
}

CesServer::NoncelessResult CesServer::resolveNonceless(
    uint64_t time, const Signature& sig, const HashPrefix& originPrefix,
    uint32_t reqNonce, uint32_t& outNonce, uint64_t& outSigHash) {
  outNonce = reqNonce;
  outSigHash = 0;
  if (reqNonce != CES_NONCELESS)
    return NoncelessResult::Proceed;
  uint64_t now = getMicrosSinceEpoch();
  // A timestamp before the restart cutoff can be the copy of a request that
  // an earlier run applied (see noncelessCutoffUs_).
  if (time > now + DEDUP_FUTURE_DRIFT_US || time + DEDUP_WINDOW_US < now ||
      time < noncelessCutoffUs_.load())
    return NoncelessResult::Stale;
  uint64_t sigHash;
  std::memcpy(&sigHash, sig.data(), sizeof(sigHash));
  // Check only — the caller records the dedup after the op commits a ledger
  // event (recordDedup). A failed op records nothing and stays retryable.
  if (isDuplicateDedup(sigHash))
    return NoncelessResult::Duplicate;
  outSigHash = sigHash;
  auto acc = accounts_.get(originPrefix);
  outNonce = acc.exists() ? acc.nonce() + 1 : 1;
  return NoncelessResult::Proceed;
}

// A debug build stops here, so that a test finds the caller. A release build
// logs it: with more than one task thread, the wait can still end.
void CesServer::logicSyncOnTaskThread() noexcept {
  try {
    LOGERROR << "logicSync on a task thread: it waits for logicStrand_, which runs on the task threads";
  } catch (...) {}
#ifndef NDEBUG
  std::abort();
#endif
}

void CesServer::onLogicHandlerThrew(const char* what) noexcept {
  // Called from postLogic's catch. Must not re-throw (noexcept), so guard the
  // log itself. A handler reaching here dropped its op; the strand keeps serving.
  try {
    LOGERROR << "logic handler threw; op dropped" << SVAR(what ? what : "(unknown)");
  } catch (...) {}
}

// ----------------------------------------------------------------------------
// DATA MODEL MUTATORS
// ----------------------------------------------------------------------------

uint8_t CesServer::transfer(const minx::Hash& originKey,
                            const minx::Hash& destKey, uint64_t amount,
                            TransferMode mode, uint8_t paymentDays,
                            uint32_t providedNonce,
                            int64_t& outOriginBalance, int64_t txFee,
                            int64_t rentFee, int64_t errFee) {

  txFee = discountedFlatFee(txFee, cfg_.feeTx, FeeKind::Tx);
  // Keep rentFee raw — it's a per-day rate; the prepay-days creation
  // cost below routes through attenuatedFundCost.
  rentFee = resolveFee(rentFee, cfg_.feeAccount);
  errFee = discountedFlatFee(errFee, cfg_.getFeeError(), FeeKind::Query);
  // A payment account starts with a debt. Its creator pays the fees only, and the
  // payer brings the amount.
  const uint64_t moved = mode == TransferMode::Payment ? 0 : amount;
  uint64_t totalDeduction = moved + txFee;

  // GATE hooks, before any state change. Safe mode only: an incoming cross
  // settlement (TransferMode::Open) and a payment-account settle
  // (TransferMode::Payment) already committed on the origin / are a distinct
  // mechanism, so a gate must never reject them (it would break vostro/reserve
  // conservation). The origin's OUT gate (self-veto of its own send) fires
  // first, then the dest's IN gate (a courtesy signal to the sender). A non-OK
  // verdict rejects the whole transfer with nothing mutated. Read-only peeks
  // inside the helper: no handle is held across the run, which may rehash maps.
  if (mode == TransferMode::Safe) {
    ActiveAccount signer = accounts_.get(Account::getMapKey(originKey));
    if (signer.exists() && !signer.takesNonce(providedNonce)) {
      outOriginBalance = signer.balance();
      return CES_ERROR_WRONG_NONCE;
    }
    // Inbound dust floor: a deposit worth less than the cost of screening it
    // fires no inbound hook. Outbound has no floor (your account, your
    // footgun), so the OUT gate always runs.
    uint64_t floor = hookFreeGrant();
    bool ok = fireAccountHook(originKey, ALIAS_OP_HOOK_GATE,
                              INVOKE_HOOK_XFER_OUT, destKey, amount) &&
              (amount < floor ||
               fireAccountHook(destKey, ALIAS_OP_HOOK_GATE,
                               INVOKE_HOOK_XFER_IN, originKey, amount));
    if (!ok) {
      ActiveAccount o = accounts_.get(Account::getMapKey(originKey));
      if (o.exists()) {
        o.chargeError(errFee);
        outOriginBalance = o.balance();
      }
      LOGDEBUG << "transfer: GATE rejected";
      return CES_ERROR_HOOK_REJECTED;
    }
  }

  ActiveAccount origin = accounts_.get(Account::getMapKey(originKey));
  uint8_t rc = origin.validateSpend(moved, txFee, providedNonce, errFee);
  if (rc != CES_OK) {
    outOriginBalance = origin.balance();
    LOGDEBUG << "transfer: validateSpend failed" << VAR(rc);
    return rc;
  }

  HashPrefix destId = Account::getMapKey(destKey);
  ActiveAccount dest = accounts_.get(destId);

  if (!dest.exists()) {
    // Destination doesn't exist
    if (mode == TransferMode::Safe) {
      origin.chargeError(errFee);
      outOriginBalance = origin.balance();
      LOGDEBUG << "transfer: safe mode, target not found";
      return CES_ERROR_TARGET_NOT_FOUND;
    }

    if (accounts_->getObjects().size() >= cfg_.maxAcc) {
      LOGDEBUG << "transfer: max accounts reached";
      return CES_ERROR_INTERNAL;
    }

    uint64_t creationCost =
      (mode == TransferMode::Payment)
        ? attenuatedFundCost(FeeKind::AccountRent, rentFee,
                             2u + static_cast<uint32_t>(paymentDays), 0)
        : attenuatedFundCost(FeeKind::AccountRent, rentFee, 3, 0);

    if (Accounts::checkAddOverflow(totalDeduction, creationCost,
                                   totalDeduction)) {
      origin.chargeError(errFee);
      outOriginBalance = origin.balance();
      LOGDEBUG << "transfer: overflow with create cost";
      return CES_ERROR_INSUFFICIENT_BALANCE_WITH_CREATE;
    }

    if (origin.balance() < static_cast<int64_t>(totalDeduction)) {
      origin.chargeError(errFee);
      outOriginBalance = origin.balance();
      LOGDEBUG << "transfer: insufficient balance for create";
      return CES_ERROR_INSUFFICIENT_BALANCE_WITH_CREATE;
    }

    if (creditWouldOverflow(0, amount)) {
      origin.chargeError(errFee);
      outOriginBalance = origin.balance();
      LOGDEBUG << "transfer: create would exceed balance cap";
      return CES_ERROR_BALANCE_OVERFLOW;
    }

    Account newAccount;
    if (mode == TransferMode::Payment) {
      newAccount =
        Account(destKey, -static_cast<int64_t>(amount), 1 + paymentDays);
    } else {
      newAccount = Account(destKey, amount, 0);
    }
    accounts_.createAccount(destId, newAccount);
    // The new account can move the others in the map.
    origin.it = accounts_->find(origin.id);

  } else {
    // Destination exists
    if (mode == TransferMode::Payment) {
      origin.chargeError(errFee);
      outOriginBalance = origin.balance();
      LOGDEBUG << "transfer: payment mode, target already exists";
      return CES_ERROR_INVALID_TARGET_ACCOUNT;
    }

    if (dest.data().getKey(dest.id) != destKey) {
      origin.chargeError(errFee);
      outOriginBalance = origin.balance();
      LOGDEBUG << "transfer: wrong target account key";
      return CES_ERROR_WRONG_TARGET_ACCOUNT;
    }

    if (dest.balance() < 0) {
      if (amount != static_cast<uint64_t>(-dest.balance())) {
        origin.chargeError(errFee);
        outOriginBalance = origin.balance();
        LOGDEBUG << "transfer: wrong payment amount" << VAR(amount);
        return CES_ERROR_WRONG_PAYMENT_AMOUNT;
      }
      dest.settlePayment(amount);
    } else {
      if (creditWouldOverflow(dest.balance(), amount)) {
        origin.chargeError(errFee);
        outOriginBalance = origin.balance();
        LOGDEBUG << "transfer: destination would exceed balance cap";
        return CES_ERROR_BALANCE_OVERFLOW;
      }
      dest.credit(amount);
    }
  }

  origin.debitTransfer(totalDeduction, destId, moved);
  outOriginBalance = origin.balance();
  accounts_.checkFlush();
  checkAutoSnapshot();

  // WATCH hooks: fire AFTER the transfer commits. Observe-only - the verdict is
  // ignored, delivery already happened (fail-open). Safe mode only, same
  // exemption as the gates above (settlement / payment legs never fire a hook).
  // An account has one sidecar, so at most one of GATE (above) / WATCH fires per
  // side.
  if (mode == TransferMode::Safe)
    fireXferWatches(originKey, destKey, amount);

  LOGTRACE << "transfer ok" << VAR(amount) << VAR(outOriginBalance);
  return CES_OK;
}

void CesServer::fireXferWatches(const minx::Hash& from, const minx::Hash& to,
                                uint64_t amount) {
  if (amount >= hookFreeGrant())   // inbound dust floor; outbound has none
    fireAccountHook(to, ALIAS_OP_HOOK_WATCH, INVOKE_HOOK_XFER_IN, from, amount);
  fireAccountHook(from, ALIAS_OP_HOOK_WATCH, INVOKE_HOOK_XFER_OUT, to, amount);
}

uint8_t CesServer::bulkTransfer(const minx::Hash& originKey,
                                const std::vector<BulkTransferItem>& items,
                                uint32_t providedNonce,
                                int64_t& outOriginBalance,
                                uint8_t& outSuccessfulCount, int64_t txFee,
                                int64_t rentFee, int64_t errFee) {

  txFee = discountedFlatFee(txFee, cfg_.feeTx, FeeKind::Tx);
  rentFee = resolveFee(rentFee, cfg_.feeAccount); // raw per-day rate
  errFee = discountedFlatFee(errFee, cfg_.getFeeError(), FeeKind::Query);

  ActiveAccount origin = accounts_.get(Account::getMapKey(originKey));

  // Validate nonce and charge the base fee for the envelope ONCE
  uint8_t rc = origin.validateSpend(0, txFee, providedNonce, errFee);
  if (rc != CES_OK) {
    outOriginBalance = origin.balance();
    outSuccessfulCount = 0;
    return rc;
  }

  outSuccessfulCount = 0;

  // The Stop-And-Commit Loop
  for (const auto& item : items) {
    // Charge the standard txFee for each internal transfer as well
    uint64_t totalDeduction = item.amount + txFee;

    HashPrefix destId = Account::getMapKey(item.destKey);
    ActiveAccount dest = accounts_.get(destId);

    if (!dest.exists()) {
      // Bulk transfer always auto-creates (Open mode)
      if (accounts_->getObjects().size() >= cfg_.maxAcc) {
        rc = CES_ERROR_INTERNAL;
        break;
      }

      uint64_t creationCost =
        attenuatedFundCost(FeeKind::AccountRent, rentFee, 3, 0);

      if (Accounts::checkAddOverflow(totalDeduction, creationCost,
                                     totalDeduction)) {
        origin.chargeError(errFee);
        rc = CES_ERROR_INSUFFICIENT_BALANCE_WITH_CREATE;
        break;
      }
      if (origin.balance() < static_cast<int64_t>(totalDeduction)) {
        origin.chargeError(errFee);
        rc = CES_ERROR_INSUFFICIENT_BALANCE_WITH_CREATE;
        break;
      }

      if (creditWouldOverflow(0, item.amount)) {
        origin.chargeError(errFee);
        rc = CES_ERROR_BALANCE_OVERFLOW;
        break;
      }

      Account newAccount(item.destKey, item.amount, 0);
      accounts_.createAccount(destId, newAccount);
      // The new account can move the others in the map.
      origin.it = accounts_->find(origin.id);
    } else {
      if (dest.data().getKey(dest.id) != item.destKey) {
        origin.chargeError(errFee);
        rc = CES_ERROR_WRONG_TARGET_ACCOUNT;
        break;
      }
      if (origin.balance() < static_cast<int64_t>(totalDeduction)) {
        origin.chargeError(errFee);
        rc = CES_ERROR_INSUFFICIENT_BALANCE;
        break;
      }

      if (dest.balance() < 0) {
        if (item.amount != static_cast<uint64_t>(-dest.balance())) {
          origin.chargeError(errFee);
          rc = CES_ERROR_WRONG_PAYMENT_AMOUNT;
          break;
        }
        dest.settlePayment(item.amount);
      } else {
        if (creditWouldOverflow(dest.balance(), item.amount)) {
          origin.chargeError(errFee);
          rc = CES_ERROR_BALANCE_OVERFLOW;
          break;
        }
        dest.credit(item.amount);
      }
    }

    origin.debit(totalDeduction);
    accounts_.checkFlush();
    outSuccessfulCount++;
  }

  outOriginBalance = origin.balance();
  checkAutoSnapshot();

  // After the last payment, so that no watch changes which ones are made. No
  // gate, as for an open transfer. `origin` is not valid after a run.
  for (size_t i = 0; i < outSuccessfulCount; ++i)
    fireXferWatches(originKey, items[i].destKey, items[i].amount);
  return rc;
}

uint8_t CesServer::queryAccount(const minx::Hash& originKey,
                                const HashPrefix& queryId, uint8_t items,
                                uint32_t providedNonce,
                                int64_t& outOriginBalance,
                                std::vector<AccountEntry>& outResults,
                                int64_t queryFee, int64_t errFee) {
  if (items >= CesQueryAccount::MAX_ITEMS) {
    throw std::runtime_error("too many items");
  }
  // A longer page does not fit the reply. The client gets the first accounts of
  // it, and pays for those.
  items = std::min<uint8_t>(items, CesQueryAccountResult::MAX_ACCOUNTS - 1);

  queryFee = discountedFlatFee(queryFee, cfg_.feeQuery, FeeKind::Query);
  if (items > 0) {
    queryFee += (queryFee * (items + 1)) / CesQueryAccount::MAX_ITEMS;
  }
  errFee = discountedFlatFee(errFee, cfg_.getFeeError(), FeeKind::Query);

  ActiveAccount origin = accounts_.get(Account::getMapKey(originKey));

  uint8_t rc = origin.validateSpend(0, queryFee, providedNonce, errFee);
  if (rc != CES_OK) {
    if (origin.exists())
      outOriginBalance = origin.balance();
    return rc;
  }

  ActiveAccount target =
    LOGKV_IS_EMPTY(queryId) ? accounts_.getFirst() : accounts_.get(queryId);

  if (!target.exists()) {
    origin.chargeError(errFee);
    outOriginBalance = origin.balance();
    LOGDEBUG << "queryAccount: target not found";
    return CES_ERROR_INVALID_TARGET_ACCOUNT;
  }

  auto itQuery = target.it;
  size_t count = static_cast<size_t>(items) + 1;
  outResults.reserve(count);
  while (outResults.size() < count && itQuery != accounts_->end()) {
    AccountEntry entry;
    entry.key = itQuery->second.getKey(itQuery->first);
    entry.balance = itQuery->second.getBalance();
    entry.nonce = itQuery->second.getNonce();
    entry.lastXferDest = itQuery->second.getLastXferDest();
    entry.lastXferAmount = itQuery->second.getLastXferAmount();
    entry.lastXferTime = itQuery->second.getLastXferTime();
    outResults.push_back(entry);
    ++itQuery;
  }

  origin.debit(queryFee);
  outOriginBalance = origin.balance();
  accounts_.checkFlush();

  LOGTRACE << "queryAccount ok" << VAR(outResults.size());
  return CES_OK;
}

void CesServer::unsignedQueryAccount(const HashPrefix& queryId,
                                     int64_t& outBalance, uint32_t& outNonce,
                                     HashPrefix& outLastXferDest,
                                     uint64_t& outLastXferAmount,
                                     uint32_t& outLastXferTime,
                                     uint32_t& outAliasId) {
  ActiveAccount acc = accounts_.get(queryId);
  if (acc.exists()) {
    outBalance = acc.balance();
    outNonce = acc.nonce();
    outLastXferDest = acc.data().getLastXferDest();
    outLastXferAmount = acc.data().getLastXferAmount();
    outLastXferTime = acc.data().getLastXferTime();
    outAliasId = acc.data().getAliasId();
  } else {
    outBalance = 0;
    outNonce = 0;
    outLastXferDest = {};
    outLastXferAmount = 0;
    outLastXferTime = 0;
    outAliasId = 0;
  }
}

uint8_t CesServer::queryServerInfo(const minx::Hash& originKey,
                                   uint32_t providedNonce,
                                   int64_t& outOriginBalance,
                                   std::vector<ServerInfoEntry>& outEntries,
                                   int64_t queryFee, int64_t errFee) {
  queryFee = discountedFlatFee(queryFee, cfg_.feeQuery, FeeKind::Query);
  errFee = discountedFlatFee(errFee, cfg_.getFeeError(), FeeKind::Query);

  ActiveAccount origin = accounts_.get(Account::getMapKey(originKey));

  uint8_t rc = origin.validateSpend(0, queryFee, providedNonce, errFee);
  if (rc != CES_OK) {
    if (origin.exists())
      outOriginBalance = origin.balance();
    return rc;
  }

  origin.debit(queryFee);
  outOriginBalance = origin.balance();
  accounts_.checkFlush();

  auto kv = [&](const char* k, const std::string& v) {
    outEntries.push_back({k, v});
  };

  kv("totalAccounts", std::to_string(accounts_->getObjects().size()));
  kv("totalAssets", std::to_string(assets_->getObjects().size()));
  kv("totalAliases", std::to_string(aliases_->getObjects().size()));
  kv("totalCredits", std::to_string(circulatingCredits()));
  kv("feeAccount", std::to_string(cfg_.feeAccount));
  kv("feeAsset", std::to_string(cfg_.feeAsset));
  kv("feeTx", std::to_string(cfg_.feeTx));
  kv("feeQuery", std::to_string(cfg_.feeQuery));
  kv("feeError", std::to_string(cfg_.getFeeError()));
  kv("feeVmMult", std::to_string(cfg_.feeVmMult));
  kv("minAccounts", std::to_string(cfg_.minAcc));
  kv("maxAccounts", std::to_string(cfg_.maxAcc));
  kv("minAssets", std::to_string(cfg_.minAsset));
  kv("maxAssets", std::to_string(cfg_.maxAsset));
  kv("minAliases", std::to_string(cfg_.minAlias));
  kv("maxAliases", std::to_string(cfg_.maxAlias));
  kv("minDifficulty", std::to_string(cfg_.minDiff));
  kv("spendSlotSize", std::to_string(cfg_.spendSlotSize));
  kv("tps", std::to_string(tpsCurrent_.load()));
  {
    std::lock_guard lock(peerTableMutex_);
    kv("peerCount", std::to_string(peerTable_.size()));
  }
  kv("serverPublicKey", minx::hashToString(serverKeyPair_.getPublicKeyAsHash()));
  // Where this server's CesPlex (file/compute/lua) listens; 0 = disabled.
  // Already advertised in the free MINX GetInfo (rdata), mirrored here so the
  // paid KV is self-complete too.
  kv("rpcPort", std::to_string(rpcBoundPort_));
  if (!cfg_.serverName.empty())
    kv("serverName", cfg_.serverName);
  if (!cfg_.webGateway.empty())
    kv("webGateway", cfg_.webGateway);
  if (!cfg_.version.empty())
    kv("version", cfg_.version);
  // Always emit hello, even when empty — an inspector wants to see that the
  // field exists and the server simply has no banner set, not have it vanish.
  kv("hello", _getHello());
  // The mounted builtins, comma-separated (empty with no L2). Each one tells
  // its own facts in CES_QUERY_BUILTIN_INFO.
  std::string names;
  for (const auto& [name, b] : builtins_)
    names += (names.empty() ? "" : ",") + name;
  kv("builtin", names);

  return CES_OK;
}

uint8_t CesServer::queryBuiltinInfo(const minx::Hash& originKey,
                                    uint32_t providedNonce,
                                    const std::string& name,
                                    int64_t& outOriginBalance,
                                    std::vector<ServerInfoEntry>& outEntries,
                                    int64_t queryFee, int64_t errFee) {
  queryFee = discountedFlatFee(queryFee, cfg_.feeQuery, FeeKind::Query);
  errFee = discountedFlatFee(errFee, cfg_.getFeeError(), FeeKind::Query);

  ActiveAccount origin = accounts_.get(Account::getMapKey(originKey));
  uint8_t rc = origin.validateSpend(0, queryFee, providedNonce, errFee);
  if (rc != CES_OK) {
    if (origin.exists())
      outOriginBalance = origin.balance();
    return rc;
  }

  auto it = builtins_.find(name);
  if (it == builtins_.end()) {
    origin.chargeError(errFee);
    outOriginBalance = origin.balance();
    return CES_ERROR_TARGET_NOT_FOUND;
  }

  const MountedBuiltin& b = it->second;
  std::vector<ServerInfoEntry> entries;
  auto kv = [&](const char* k, const std::string& v) { entries.push_back({k, v}); };
  std::string protos;
  bool metered = false;
  for (const auto& p : b.protos) {
    protos += (protos.empty() ? "" : ",") + p;
    metered = metered || cesplexChannelMetered(p);
  }
  kv("mounts", protos);
  // Every metered channel of the bus pays these network rates now (as
  // priceNetUsage prices them).
  if (metered) {
    kv("feeNetKiBSent", std::to_string(discountFee(FeeKind::Net, cfg_.feeNetKiBSent)));
    kv("feeNetKiBReceived", std::to_string(discountFee(FeeKind::Net, cfg_.feeNetKiBReceived)));
    kv("feeNetChannelSec", std::to_string(channelSecPrice()));
    kv("feeNetMemByteDay", std::to_string(discountFee(FeeKind::Net, cfg_.feeNetMemByteDay)));
  }
  std::vector<std::pair<std::string, std::string>> own;
  b.handler->cesplexInfo(own);
  for (auto& [k, v] : own) entries.push_back({std::move(k), std::move(v)});

  // The reply is one datagram. Refuse one that does not fit before the fee,
  // with no charge (the mounts, not the caller, make it too long).
  CesQueryBuiltinInfoResult probe;
  probe.rcode = CES_OK;
  probe.entries = entries;
  if (1 + probe.getPayloadSize() + sizeof(Signature) > kMaxInfoReplyBytes) {
    LOGWARNING << "builtin-info reply does not fit one datagram" << SVAR(name);
    outOriginBalance = origin.balance();
    return CES_ERROR_INTERNAL;
  }

  origin.debit(queryFee);
  outOriginBalance = origin.balance();
  accounts_.checkFlush();
  outEntries = std::move(entries);
  return CES_OK;
}

uint8_t CesServer::crossTransfer(const minx::Hash& originKey,
                                  const minx::Hash& destKey, uint64_t amount,
                                  const std::string& destServer,
                                  uint32_t providedNonce,
                                  int64_t& outOriginBalance,
                                  int64_t txFee, int64_t errFee) {
  txFee = discountedFlatFee(txFee, cfg_.feeTx, FeeKind::Tx) +
          static_cast<int64_t>(crossPeerCost());
  errFee = discountedFlatFee(errFee, cfg_.getFeeError(), FeeKind::Query);

  // 1. Validate origin account
  ActiveAccount origin = accounts_.get(Account::getMapKey(originKey));
  uint8_t rc = origin.validateSpend(amount, txFee, providedNonce, errFee);
  if (rc != CES_OK) {
    outOriginBalance = origin.balance();
    LOGDEBUG << "crossTransfer: validateSpend failed" << VAR(rc);
    return rc;
  }

  // 2. Find peer in table
  minx::Hash peerKey{};
  rc = findSettlementPeer(destServer, amount, peerKey);
  if (rc != CES_OK) {
    origin.chargeError(errFee);
    outOriginBalance = origin.balance();
    LOGDEBUG << "crossTransfer: no peer takes it" << VAR(destServer) << VAR(amount)
             << VAR(int(rc));
    return rc;
  }

  // 3. Resolve the settlement client and check queue capacity. A null
  // client means the peer's address would not resolve right now
  // (getOrCreateSettlementClient already logged it): reject BEFORE any
  // debit, so we never commit a local debit with no settlement dispatch
  // behind it. Mirrors the unreachable-peer rejection above.
  auto* settlementClient = getOrCreateSettlementClient(destServer, peerKey);
  if (!settlementClient) {
    origin.chargeError(errFee);
    outOriginBalance = origin.balance();
    return CES_ERROR_UNKNOWN_PEER;
  }
  if (settlementClient->load() >= 95) {
    origin.chargeError(errFee);
    outOriginBalance = origin.balance();
    return CES_ERROR_QUEUE_FULL;
  }

  // 4. Reject before any debit if the peer's vostro can't hold the amount, so
  // a cross-transfer never destroys credits by saturating; then debit origin
  // and credit the vostro.
  uint64_t totalDeduction = amount + txFee;
  HashPrefix peerMapKey = Account::getMapKey(peerKey);
  {
    ActiveAccount v = accounts_.get(peerMapKey);
    int64_t vbal = v.exists() ? v.balance() : 0;
    if (creditWouldOverflow(vbal, amount)) {
      origin.chargeError(errFee);
      outOriginBalance = origin.balance();
      LOGDEBUG << "crossTransfer: vostro would exceed balance cap";
      return CES_ERROR_BALANCE_OVERFLOW;
    }
  }
  origin.debitTransfer(totalDeduction, peerMapKey, amount);
  outOriginBalance = origin.balance();

  ActiveAccount peerVostro = accounts_.get(peerMapKey);
  if (peerVostro.exists()) {
    peerVostro.credit(amount);
  } else {
    Account newAcc(peerKey, amount, 0);
    accounts_.createAccount(peerMapKey, newAcc);
  }

  accounts_.checkFlush();

  // 5. Dispatch remote transfer (settlementClient is non-null here). The
  // callback fires when the settlement ends; it logs only a failure: the peer
  // refused the settlement, it did not confirm it within the dedup window, or
  // this server stopped with the settlement pending. After a
  // restart, a peer refuses each settlement stamped before its restart cutoff
  // (nonceless_delay), so a give-up is expected for the settlements of the
  // first minutes after a peer restart. If the peer applied the settlement
  // before it restarted and the reply was lost, the settlement stands and the
  // give-up is not true. Log every detail at INFO. The local debit + vostro
  // credit already stand: on a give-up, the amount stays in the vostro.
  moveReserve(peerKey, -static_cast<int64_t>(amount + crossPeerCost()));
  ++settling_;
  settlementClient->openTransfer(destKey, amount,
    [this, originKey, destKey, peerKey, destServer, amount](uint8_t rc) {
      --settling_;
      if (rc != CES_OK) {
        LOGINFO << "cross-transfer settlement GAVE UP (the peer refused it "
                   "or did not confirm it; expected after a peer restart)"
                << VAR(rc) << SVAR(destServer) << VAR(amount)
                << BVAR(originKey) << BVAR(destKey) << BVAR(peerKey);
      }
    });

  // SETTLE_OUT watch: record this cross-send in the sender's history. Watch only.
  // It runs last: the run may rehash the maps and end settlement clients, so
  // nothing above may be used after it.
  fireAccountHook(originKey, ALIAS_OP_HOOK_WATCH, INVOKE_HOOK_SETTLE_OUT,
                  destKey, amount);

  checkAutoSnapshot();
  return CES_OK;
}

uint8_t CesServer::createAsset(const minx::Hash& originKey,
                               const HashPrefix& ownerId,
                               const minx::Hash& assetId,
                               const AssetData& content, uint16_t balance,
                               uint32_t providedNonce, int64_t rentFee,
                               int64_t errFee, uint32_t price) {
  rentFee = resolveFee(rentFee, cfg_.feeAsset);  // raw per-day rate
  errFee = discountedFlatFee(errFee, cfg_.getFeeError(), FeeKind::Query);

  // The all-zero key is reserved: it is the VM's "no boot asset" self
  // sentinel (an alias program's io self-key), so it must never name a real
  // asset.
  if (assetId == minx::Hash{})
    return CES_ERROR_BAD_INPUT;

  const HashPrefix originId = Account::getMapKey(originKey);
  ActiveAccount origin = accounts_.get(originId);
  if (!origin.exists())
    return CES_ERROR_ORIGIN_NOT_FOUND;

  uint64_t totalCost = attenuatedFundCost(
    FeeKind::AssetRent, rentFee,
    2u + static_cast<uint32_t>(assetDays(balance)), 0);

  uint8_t rc = origin.validateSpend(0, totalCost, providedNonce, errFee);
  if (rc != CES_OK)
    return rc;

  ActiveAsset asset = assets_.get(assetId);

  if (asset.exists()) {
    origin.chargeError(errFee);
    LOGDEBUG << "createAsset: asset already exists";
    return CES_ERROR_ASSET_EXISTS;
  }
  if (assets_->getObjects().size() >= cfg_.maxAsset) {
    LOGDEBUG << "createAsset: max assets reached";
    return CES_ERROR_INTERNAL;
  }

  origin.debit(totalCost);
  accounts_.checkFlush();

  bool priv = isAssetPrivate(balance);
  bool immut = isAssetImmutable(balance);
  uint32_t storeDays = 1u + assetDays(balance);
  if (storeDays > 0x0FFF) storeDays = 0x0FFF;
  Asset newAsset(ownerId, content,
                 assetBalance(static_cast<uint16_t>(storeDays), priv,
                              /*aowned=*/false, immut,
                              isAssetOwnerPays(balance)), 0);
  newAsset.setForeign(ownerId != originId);
  newAsset.setPrice(price);
  Asset::SerModeGuard guard(Asset::SerMode::Full);
  assets_->update(assetId, newAsset);

  assets_.checkFlush(totalCost);
  checkAutoSnapshot();
  LOGTRACE << "createAsset ok" << VAR(assetId) << VAR(balance);
  return CES_OK;
}

uint8_t CesServer::createAssetRange(const minx::Hash& originKey,
                                    const HashPrefix& ownerId,
                                    const minx::Hash& firstKey, uint32_t count,
                                    uint16_t days, uint32_t providedNonce,
                                    int64_t rentFee, int64_t errFee) {
  rentFee = resolveFee(rentFee, cfg_.feeAsset);
  errFee = discountedFlatFee(errFee, cfg_.getFeeError(), FeeKind::Query);

  ActiveAccount origin = accounts_.get(Account::getMapKey(originKey));
  if (!origin.exists())
    return CES_ERROR_ORIGIN_NOT_FOUND;

  // The key of the first cell may not be the reserved all-zero one (VM self
  // sentinel), whatever the last 8 bytes of firstKey are.
  minx::Hash key = firstKey;
  rangeSetCellIndex(key, 0);
  if (count == 0 || count > CESVM_MAX_ASSET_RANGE || key == minx::Hash{})
    return CES_ERROR_BAD_INPUT;

  uint64_t perCell = attenuatedFundCost(
    FeeKind::AssetRent, rentFee,
    2u + static_cast<uint32_t>(assetDays(days)), 0);
  uint64_t totalCost = perCell * count;

  uint8_t rc = origin.validateSpend(0, totalCost, providedNonce, errFee);
  if (rc != CES_OK)
    return rc;

  if (assets_->getObjects().size() + count > cfg_.maxAsset) {
    origin.chargeError(errFee);
    LOGDEBUG << "createAssetRange: max assets reached";
    return CES_ERROR_INTERNAL;
  }

  // Atomic: reject the whole batch if any target key already exists.
  for (uint32_t i = 0; i < count; ++i) {
    rangeSetCellIndex(key, i);
    if (assets_.get(key).exists()) {
      origin.chargeError(errFee);
      return CES_ERROR_ASSET_EXISTS;
    }
  }

  origin.debit(totalCost);
  accounts_.checkFlush();

  bool priv = isAssetPrivate(days);
  bool immut = isAssetImmutable(days);
  uint32_t storeDays = 1u + assetDays(days);
  if (storeDays > 0x0FFF) storeDays = 0x0FFF;
  auto bal = assetBalance(static_cast<uint16_t>(storeDays), priv,
                          /*aowned=*/false, immut, isAssetOwnerPays(days));
  Asset::SerModeGuard guard(Asset::SerMode::Full);
  for (uint32_t i = 0; i < count; ++i) {
    rangeSetCellIndex(key, i);
    AssetData content{};
    if (i == 0) rangeSetLength(content, count);
    assets_->update(key, Asset(ownerId, content, bal, 0));
  }
  assets_.checkFlush(totalCost);
  checkAutoSnapshot();
  LOGTRACE << "createAssetRange ok" << VAR(count) << VAR(days);
  return CES_OK;
}

uint8_t CesServer::updateAsset(const minx::Hash& originKey,
                               const minx::Hash& assetId,
                               const HashPrefix& newOwnerId,
                               const AssetData& content, uint32_t price,
                               uint32_t providedNonce, int64_t updateFee,
                               int64_t errFee) {
  updateFee = discountedFlatFee(updateFee, cfg_.feeAsset, FeeKind::AssetRent);
  errFee = discountedFlatFee(errFee, cfg_.getFeeError(), FeeKind::Query);

  ActiveAccount origin = accounts_.get(Account::getMapKey(originKey));
  if (!origin.exists())
    return CES_ERROR_ORIGIN_NOT_FOUND;

  uint8_t rc = origin.validateSpend(0, updateFee, providedNonce, errFee);
  if (rc != CES_OK)
    return rc;

  ActiveAsset asset = assets_.get(assetId);

  if (!asset.exists()) {
    origin.chargeError(errFee);
    LOGDEBUG << "updateAsset: not found";
    return CES_ERROR_ASSET_NOT_FOUND;
  }
  if (asset.getOwnerId() != origin.id) {
    origin.chargeError(errFee);
    LOGDEBUG << "updateAsset: not owner";
    return CES_ERROR_NOT_OWNER;
  }
  if (isAssetImmutable(asset.getBalance())) {
    origin.chargeError(errFee);
    LOGDEBUG << "updateAsset: immutable";
    return CES_ERROR_IMMUTABLE;
  }

  origin.debit(updateFee);
  accounts_.checkFlush();

  if (newOwnerId != asset.getOwnerId() && isAssetOwnerPays(asset.getBalance()))
    asset.setBalance(clearOwnerPays(asset.getBalance()));
  asset.updateFull(newOwnerId, content, price);

  assets_.checkFlush(updateFee);
  checkAutoSnapshot();
  LOGTRACE << "updateAsset ok" << VAR(assetId);
  return CES_OK;
}

uint8_t CesServer::updateAssetMeta(const minx::Hash& originKey,
                                   const minx::Hash& assetId,
                                   const HashPrefix& newOwnerId, uint32_t price,
                                   uint32_t providedNonce, int64_t updateFee,
                                   int64_t errFee) {
  updateFee = discountedFlatFee(updateFee, cfg_.feeTx, FeeKind::Tx);
  errFee = discountedFlatFee(errFee, cfg_.getFeeError(), FeeKind::Query);

  ActiveAccount origin = accounts_.get(Account::getMapKey(originKey));
  if (!origin.exists())
    return CES_ERROR_ORIGIN_NOT_FOUND;

  uint8_t rc = origin.validateSpend(0, updateFee, providedNonce, errFee);
  if (rc != CES_OK)
    return rc;

  ActiveAsset asset = assets_.get(assetId);

  if (!asset.exists()) {
    origin.chargeError(errFee);
    LOGDEBUG << "updateAssetMeta: not found";
    return CES_ERROR_ASSET_NOT_FOUND;
  }
  if (asset.getOwnerId() != origin.id) {
    origin.chargeError(errFee);
    LOGDEBUG << "updateAssetMeta: not owner";
    return CES_ERROR_NOT_OWNER;
  }

  origin.debit(updateFee);
  accounts_.checkFlush();

  if (newOwnerId != asset.getOwnerId() && isAssetOwnerPays(asset.getBalance()))
    asset.setBalance(clearOwnerPays(asset.getBalance()));
  asset.setPrice(price);
  asset.setOwner(newOwnerId);

  assets_.checkFlush(updateFee);
  checkAutoSnapshot();
  LOGTRACE << "updateAssetMeta ok" << VAR(assetId);
  return CES_OK;
}

uint8_t CesServer::updateAssetFast(const minx::Hash& originKey,
                                   const minx::Hash& assetId,
                                   const AssetData& content,
                                   uint32_t providedNonce,
                                   int64_t fastUpdateFee, int64_t errFee) {
  fastUpdateFee = discountedFlatFee(fastUpdateFee, cfg_.feeAsset,
                                    FeeKind::AssetRent);
  errFee = discountedFlatFee(errFee, cfg_.getFeeError(), FeeKind::Query);

  ActiveAccount origin = accounts_.get(Account::getMapKey(originKey));
  if (!origin.exists())
    return CES_ERROR_ORIGIN_NOT_FOUND;

  uint8_t rc = origin.validateSpend(0, fastUpdateFee, providedNonce, errFee);
  if (rc != CES_OK)
    return rc;

  ActiveAsset asset = assets_.get(assetId);

  if (!asset.exists()) {
    origin.chargeError(errFee);
    LOGDEBUG << "updateAssetFast: not found";
    return CES_ERROR_ASSET_NOT_FOUND;
  }
  if (asset.getOwnerId() != origin.id) {
    origin.chargeError(errFee);
    LOGDEBUG << "updateAssetFast: not owner";
    return CES_ERROR_NOT_OWNER;
  }
  if (isAssetImmutable(asset.getBalance())) {
    origin.chargeError(errFee);
    LOGDEBUG << "updateAssetFast: immutable";
    return CES_ERROR_IMMUTABLE;
  }

  origin.debit(fastUpdateFee);
  accounts_.checkFlush();

  asset.setContent(content);

  checkAutoSnapshot();
  LOGTRACE << "updateAssetFast ok" << VAR(assetId);
  return CES_OK;
}

uint8_t CesServer::fundAsset(const minx::Hash& originKey,
                             const minx::Hash& assetId, uint16_t balance,
                             uint32_t providedNonce, int64_t fundFee,
                             int64_t rentFee, int64_t errFee) {
  fundFee = discountedFlatFee(fundFee, cfg_.feeTx, FeeKind::Tx);
  rentFee = resolveFee(rentFee, cfg_.feeAsset);  // raw per-day rate
  errFee = discountedFlatFee(errFee, cfg_.getFeeError(), FeeKind::Query);

  ActiveAccount origin = accounts_.get(Account::getMapKey(originKey));
  if (!origin.exists())
    return CES_ERROR_ORIGIN_NOT_FOUND;

  // Read existing days first so attenuation is correct against current
  // prepaid balance — funding when many days are already held costs
  // close to full price for the trailing days.
  ActiveAsset asset = assets_.get(assetId);
  uint32_t held = asset.exists() ? assetDays(asset.getBalance()) : 0u;
  // The day field caps at 0x0FFF, so bill only for the days actually
  // added: funding past the cap grants fewer days than requested.
  uint32_t granted = std::min<uint32_t>(0x0FFF, held + balance) - held;
  uint64_t rentCost = attenuatedFundCost(
    FeeKind::AssetRent, rentFee, granted, held);
  uint64_t totalCost = rentCost + fundFee;

  uint8_t rc = origin.validateSpend(0, totalCost, providedNonce, errFee);
  if (rc != CES_OK)
    return rc;

  if (!asset.exists()) {
    origin.chargeError(errFee);
    LOGDEBUG << "fundAsset: not found";
    return CES_ERROR_ASSET_NOT_FOUND;
  }

  origin.debit(totalCost);
  accounts_.checkFlush();

  bool priv = isAssetPrivate(asset.getBalance());
  bool aowned = isAssetOwned(asset.getBalance());
  bool immut = isAssetImmutable(asset.getBalance());
  uint16_t curDays = assetDays(asset.getBalance());
  uint32_t newDays = curDays + balance;
  if (newDays > 0x0FFF) newDays = 0x0FFF;
  asset.setBalance(
    assetBalance(static_cast<uint16_t>(newDays), priv, aowned, immut,
                 isAssetOwnerPays(asset.getBalance())));

  assets_.checkFlush(totalCost);
  checkAutoSnapshot();
  LOGTRACE << "fundAsset ok" << VAR(assetId) << VAR(newDays);
  return CES_OK;
}

uint8_t CesServer::setAssetOwnerPays(const minx::Hash& originKey,
                                     const minx::Hash& assetId, bool ownerPays,
                                     uint32_t providedNonce, int64_t fee,
                                     int64_t errFee) {
  fee = discountedFlatFee(fee, cfg_.feeTx, FeeKind::Tx);
  errFee = discountedFlatFee(errFee, cfg_.getFeeError(), FeeKind::Query);

  ActiveAccount origin = accounts_.get(Account::getMapKey(originKey));
  if (!origin.exists())
    return CES_ERROR_ORIGIN_NOT_FOUND;

  uint8_t rc = origin.validateSpend(0, fee, providedNonce, errFee);
  if (rc != CES_OK)
    return rc;

  ActiveAsset asset = assets_.get(assetId);
  if (!asset.exists()) {
    origin.chargeError(errFee);
    return CES_ERROR_ASSET_NOT_FOUND;
  }
  if (asset.getOwnerId() != origin.id) {
    origin.chargeError(errFee);
    LOGDEBUG << "setAssetOwnerPays: not owner";
    return CES_ERROR_NOT_OWNER;
  }

  asset.leaveProgram();   // the owner signed, so it is an account
  uint16_t bal = asset.getBalance();
  asset.setBalance(assetBalance(assetDays(bal), isAssetPrivate(bal),
                                isAssetOwned(bal), isAssetImmutable(bal),
                                ownerPays));
  origin.debit(fee);
  accounts_.checkFlush();
  assets_.checkFlush(fee);
  checkAutoSnapshot();
  LOGTRACE << "setAssetOwnerPays ok" << VAR(assetId) << VAR(ownerPays);
  return CES_OK;
}

uint8_t CesServer::buyAsset(const minx::Hash& originKey,
                            const minx::Hash& assetId, uint64_t priceLimit,
                            uint32_t providedNonce, int64_t buyFee,
                            int64_t errFee) {
  buyFee = discountedFlatFee(buyFee, cfg_.feeTx, FeeKind::Tx);
  errFee = discountedFlatFee(errFee, cfg_.getFeeError(), FeeKind::Query);

  ActiveAccount buyer = accounts_.get(Account::getMapKey(originKey));
  if (!buyer.exists())
    return CES_ERROR_ORIGIN_NOT_FOUND;
  if (!buyer.takesNonce(providedNonce))
    return CES_ERROR_WRONG_NONCE;

  ActiveAsset asset = assets_.get(assetId);

  if (!asset.exists()) {
    buyer.chargeError(errFee);
    LOGDEBUG << "buyAsset: not found";
    return CES_ERROR_ASSET_NOT_FOUND;
  }

  if (asset.getOwnerId() == buyer.id) {
    buyer.chargeError(errFee);
    LOGDEBUG << "buyAsset: buyer is already owner";
    return CES_ERROR_INVALID_TARGET_ACCOUNT;
  }

  uint64_t price = storedToRealPrice(asset.getPrice());
  if (price == 0) {
    buyer.chargeError(errFee);
    LOGDEBUG << "buyAsset: not for sale";
    return CES_ERROR_NOT_FOR_SALE;
  }
  if (priceLimit < price) {
    buyer.chargeError(errFee);
    LOGDEBUG << "buyAsset: price exceeds limit" << VAR(price)
             << VAR(priceLimit);
    return CES_ERROR_INSUFFICIENT_PAYMENT;
  }

  uint8_t rc = buyer.validateSpend(price, buyFee, providedNonce, errFee);
  if (rc != CES_OK)
    return rc;

  // Reject before debiting the buyer if the seller has no account or can't hold
  // the price, so a purchase never destroys credits.
  ActiveAccount seller = accounts_.get(asset.getOwnerId());
  uint8_t crc = CES_ERROR_TARGET_NOT_FOUND;
  if (seller.exists())
    crc = creditError(seller.balance(), price);
  if (crc != CES_OK) {
    buyer.chargeError(errFee);
    LOGDEBUG << "buyAsset: the seller cannot take the price" << VAR(int(crc));
    return crc;
  }

  uint64_t totalCost = price + buyFee;
  buyer.debit(totalCost);
  seller.credit(price);
  accounts_.checkFlush();

  asset.transferOwnership(Account::getMapKey(originKey));
  asset.leaveProgram();

  assets_.checkFlush(totalCost);
  checkAutoSnapshot();
  LOGTRACE << "buyAsset ok" << VAR(assetId) << VAR(price);
  return CES_OK;
}

// ===========================================================================
// Alias ops (local/aliases.md)
// ===========================================================================

// Allocate the next alias id from the generator cell (id 0). Seeds it if
// absent, finds a free id at/after next-id (wrapping past 2^32, skipping id 0
// and occupied slots; live count << 2^32, so a free slot is always near),
// bumps next-id first (a crash between skips one id, harmless), and returns
// the id for the caller to insert at.
static uint32_t allocAliasId(Aliases& aliases) {
  Alias gen;
  auto g0 = aliases.get(0);
  if (g0.exists())
    gen = g0.data();
  else
    gen.setOp(ALIAS_OP_SYSTEM);   // reserved: never empty, never billed

  uint32_t next = 0;
  std::memcpy(&next, gen.getContent().data(), sizeof(next));
  if (next == 0) next = 1;

  uint32_t id = next;
  while (id == 0 || aliases.get(id).exists())
    id = (id == UINT32_MAX) ? 1u : id + 1;

  uint32_t bumped = (id == UINT32_MAX) ? 1u : id + 1;
  std::memcpy(gen.accessContent().data(), &bumped, sizeof(bumped));
  Alias::SerModeGuard guard(Alias::SerMode::Full);
  aliases->update(0, gen);
  return id;
}

void CesServer::_setAliasNextId(uint32_t next) {
  Alias gen;
  auto g0 = aliases_.get(0);
  if (g0.exists())
    gen = g0.data();
  else
    gen.setOp(ALIAS_OP_SYSTEM);
  std::memcpy(gen.accessContent().data(), &next, sizeof(next));
  Alias::SerModeGuard guard(Alias::SerMode::Full);
  aliases_->update(0, gen);
}

uint8_t CesServer::setAlias(const minx::Hash& originKey, uint32_t aliasId,
                            uint16_t offset, const ces::Bytes& bytes,
                            uint32_t providedNonce, uint32_t& outAliasId,
                            int64_t fee, int64_t errFee) {
  fee = discountedFlatFee(fee, cfg_.feeAccount * ALIAS_BYTES / ACCOUNT_BYTES,
                          FeeKind::AccountRent);
  errFee = discountedFlatFee(errFee, cfg_.getFeeError(), FeeKind::Query);
  outAliasId = 0;

  ActiveAccount origin = accounts_.get(Account::getMapKey(originKey));
  if (!origin.exists())
    return CES_ERROR_ORIGIN_NOT_FOUND;

  // Bounds: nobody writes the server-set owner field, and a patch may not run
  // past the end of the value image. An illegal write rejects whole.
  if (offset < ALIAS_PATCH_MIN_OWNER ||
      offset + bytes.size() > ALIAS_VALUE_BYTES)
    return CES_ERROR_BAD_INPUT;

  // Resolve the target cell and the signer's patch floor. aliasId 0 is the
  // signer's own alias (create on first use); nonzero must be a live cell the
  // signer owns or edits.
  uint32_t targetId = aliasId == 0 ? origin.data().getAliasId() : aliasId;
  Aliases::ActiveAlias existing = aliases_.get(targetId);
  bool live = targetId != 0 && existing.exists();
  bool create = false;
  size_t patchFloor = ALIAS_PATCH_MIN_OWNER;
  if (aliasId == 0) {
    // Own alias: a stale link (cell reclaimed) counts as none.
    create = !(live && existing.getOwner() == origin.id);
  } else {
    if (!live)
      return CES_ERROR_ALIAS_NOT_FOUND;
    if (existing.getOwner() == origin.id)
      patchFloor = ALIAS_PATCH_MIN_OWNER;
    // An all-zero editor is "no grant", never the account at the zero prefix.
    else if (existing.getEditor() != HashPrefix{} &&
             existing.getEditor() == origin.id)
      patchFloor = ALIAS_PATCH_MIN_EDITOR;
    else
      return CES_ERROR_NOT_OWNER;
  }
  if (offset < patchFloor)
    return CES_ERROR_NOT_OWNER;

  // Build the resulting value image (zeroed on create) so hook validation
  // sees exactly what would be committed.
  Alias next = create ? Alias(origin.id, HashPrefix{}, 0, AliasData{})
                      : existing.data();
  if (!bytes.empty())
    std::memcpy(next.imageData() + offset, bytes.data(), bytes.size());

  // Hook sidecars point at a trigger program that runs with unbounded gas
  // headroom relative to the account's own money; if the target could change
  // after this check, a stranger could swap in draining bytecode. Require the
  // trigger asset to be IMMUTABLE or owned by the setter. Checked on every
  // patch that leaves a hook op in place. The setter is the signer, so an
  // editor can name a program of their own (docs/aliases.md section 9).
  if (aliasOpIsHook(next.getOp())) {
    minx::Hash triggerKey{};
    std::memcpy(triggerKey.data(), next.getContent().data(), KEY_SIZE);
    auto trigger = assets_.get(triggerKey);
    bool ok = trigger.exists() &&
              (isAssetImmutable(trigger.data().getBalance()) ||
               trigger.data().getOwnerId() == origin.id);
    if (!ok) {
      LOGDEBUG << "setAlias: hook target not immutable or owned";
      return CES_ERROR_HOOK_TARGET;
    }
  }

  uint8_t rc = origin.validateSpend(0, static_cast<uint64_t>(fee),
                                    providedNonce, errFee);
  if (rc != CES_OK)
    return rc;

  if (!create) {
    // Patch in place: the id stays dependable across edits.
    existing.updateValue(next);   // persists Full
    outAliasId = targetId;
  } else {
    // No live alias of ours: allocate a fresh id and bind it to the account.
    if (aliases_->getObjects().size() >= cfg_.maxAlias) {
      origin.chargeError(errFee);
      LOGDEBUG << "setAlias: max aliases reached";
      return CES_ERROR_INTERNAL;
    }
    uint32_t newId = allocAliasId(aliases_);
    {
      Alias::SerModeGuard guard(Alias::SerMode::Full);
      aliases_->update(newId, next);
    }
    {
      origin.data().setAliasId(newId);
      Account::SerModeGuard guard(Account::SerMode::Full);
      accounts_->persist(origin.it);
    }
    outAliasId = newId;
  }

  // Charge the day (debit persists BalanceNonce, advancing the nonce and
  // preserving aliasId).
  origin.debit(static_cast<uint64_t>(fee));
  accounts_.flushLog();   // the account has the link to its cell
  aliases_.checkFlush(static_cast<uint64_t>(fee));
  checkAutoSnapshot();
  LOGTRACE << "setAlias ok" << VAR(outAliasId) << VAR(offset)
           << VAR(bytes.size());
  return CES_OK;
}

uint8_t CesServer::deleteAlias(const minx::Hash& originKey,
                               uint32_t providedNonce, int64_t errFee) {
  int64_t fee = discountedFlatFee(-1, cfg_.feeQuery, FeeKind::Query);
  errFee = discountedFlatFee(errFee, cfg_.getFeeError(), FeeKind::Query);

  ActiveAccount origin = accounts_.get(Account::getMapKey(originKey));
  if (!origin.exists())
    return CES_ERROR_ORIGIN_NOT_FOUND;

  uint8_t rc = origin.validateSpend(0, static_cast<uint64_t>(fee),
                                    providedNonce, errFee);
  if (rc != CES_OK)
    return rc;

  uint32_t id = origin.data().getAliasId();
  // A stale link can name a cell of another account. It counts as none, as in
  // setAlias.
  auto cell = aliases_.get(id);
  if (id == 0 || !cell.exists() || cell.getOwner() != origin.id) {
    origin.chargeError(errFee);
    return CES_ERROR_ALIAS_NOT_FOUND;
  }

  aliases_->erase(id);
  {
    origin.data().setAliasId(0);
    Account::SerModeGuard guard(Account::SerMode::Full);
    accounts_->persist(origin.it);
  }
  origin.debit(static_cast<uint64_t>(fee));

  accounts_.flushLog();
  aliases_.checkFlush(static_cast<uint64_t>(fee));
  checkAutoSnapshot();
  LOGTRACE << "deleteAlias ok" << VAR(id);
  return CES_OK;
}

bool CesServer::queryAlias(uint32_t aliasId, Alias& out) {
  if (aliasId == 0)
    return false;   // id 0 is the generator cell, not a user alias
  auto a = aliases_.get(aliasId);
  if (!a.exists())
    return false;
  out = a.data();
  return true;
}

// key_names ---------------------------------------------------------------
// The signer's key IS the entry owner: originKey is the 32-byte public key
// whose signature the dispatch already verified, so binding it to a name can
// never impersonate. Fee + nonce charged to the key's account, like an alias.
uint8_t CesServer::registerKeyName(const minx::Hash& originKey,
                                   const ces::Bytes& name,
                                   uint32_t providedNonce, int64_t errFee) {
  // Byte-proportional rent, derived from the account fee at the byte ratio
  // (128/64 = 2x), the same base the daily maintenance charges. No independent
  // knob: it tracks feeAccount.
  int64_t fee = discountedFlatFee(
      -1, cfg_.feeAccount * KEYNAME_BYTES / ACCOUNT_BYTES, FeeKind::AccountRent);
  errFee = discountedFlatFee(errFee, cfg_.getFeeError(), FeeKind::Query);

  ActiveAccount origin = accounts_.get(Account::getMapKey(originKey));
  if (!origin.exists())
    return CES_ERROR_ORIGIN_NOT_FOUND;

  uint8_t rc = origin.validateSpend(0, static_cast<uint64_t>(fee),
                                    providedNonce, errFee);
  if (rc != CES_OK)
    return rc;

  KeyNameData nm{};
  std::memcpy(nm.data(), name.data(),
              std::min<size_t>(name.size(), nm.size()));

  KeyNames::RegisterResult res =
      keyNames_.registerName(originKey, nm, cfg_.maxKeyName);
  if (res != KeyNames::RegisterResult::Ok) {
    origin.chargeError(errFee);
    switch (res) {
      case KeyNames::RegisterResult::NameTaken:    return CES_ERROR_KEYNAME_TAKEN;
      case KeyNames::RegisterResult::CapacityFull: return CES_ERROR_STORE_FULL;
      default:                                     return CES_ERROR_BAD_INPUT;
    }
  }

  origin.debit(static_cast<uint64_t>(fee));
  accounts_.checkFlush();
  keyNames_.flushLog();   // another key can take a name that a crash loses
  checkAutoSnapshot();
  LOGTRACE << "registerKeyName ok";
  return CES_OK;
}

uint8_t CesServer::clearKeyName(const minx::Hash& originKey,
                                uint32_t providedNonce, int64_t errFee) {
  int64_t fee = discountedFlatFee(-1, cfg_.feeQuery, FeeKind::Query);
  errFee = discountedFlatFee(errFee, cfg_.getFeeError(), FeeKind::Query);

  ActiveAccount origin = accounts_.get(Account::getMapKey(originKey));
  if (!origin.exists())
    return CES_ERROR_ORIGIN_NOT_FOUND;

  uint8_t rc = origin.validateSpend(0, static_cast<uint64_t>(fee),
                                    providedNonce, errFee);
  if (rc != CES_OK)
    return rc;

  if (!keyNames_.clearName(originKey)) {
    origin.chargeError(errFee);
    return CES_ERROR_KEYNAME_NOT_FOUND;
  }
  origin.debit(static_cast<uint64_t>(fee));
  accounts_.checkFlush();
  keyNames_.flushLog();   // another key can take a name that a crash loses
  checkAutoSnapshot();
  return CES_OK;
}

bool CesServer::queryKeyName(const minx::Hash& key, KeyNameData& outName) {
  return keyNames_.nameForKey(key, outName);
}

bool CesServer::queryKeyNameByName(const ces::Bytes& name, minx::Hash& outKey) {
  KeyNameData nm{};
  std::memcpy(nm.data(), name.data(),
              std::min<size_t>(name.size(), nm.size()));
  return keyNames_.keyForName(KeyNames::normalize(nm), outKey);
}

uint8_t CesServer::signedQueryKeyNameByName(const minx::Hash& originKey,
                                            const ces::Bytes& name,
                                            uint32_t providedNonce,
                                            bool& outFound, minx::Hash& outKey,
                                            int64_t queryFee, int64_t errFee) {
  queryFee = discountedFlatFee(queryFee, cfg_.feeQuery, FeeKind::Query);
  errFee = discountedFlatFee(errFee, cfg_.getFeeError(), FeeKind::Query);

  ActiveAccount origin = accounts_.get(Account::getMapKey(originKey));
  uint8_t rc = origin.validateSpend(0, queryFee, providedNonce, errFee);
  if (rc != CES_OK)
    return rc;

  outFound = queryKeyNameByName(name, outKey);
  origin.debit(queryFee);
  accounts_.checkFlush();
  return CES_OK;
}

uint8_t CesServer::giveAsset(const minx::Hash& originKey,
                             const minx::Hash& assetId,
                             const HashPrefix& newOwnerId,
                             uint32_t providedNonce, int64_t giveFee,
                             int64_t errFee) {
  giveFee = discountedFlatFee(giveFee, cfg_.feeTx, FeeKind::Tx);
  errFee = discountedFlatFee(errFee, cfg_.getFeeError(), FeeKind::Query);

  ActiveAccount origin = accounts_.get(Account::getMapKey(originKey));
  if (!origin.exists())
    return CES_ERROR_ORIGIN_NOT_FOUND;

  uint8_t rc = origin.validateSpend(0, giveFee, providedNonce, errFee);
  if (rc != CES_OK)
    return rc;

  ActiveAsset asset = assets_.get(assetId);

  if (!asset.exists()) {
    origin.chargeError(errFee);
    LOGDEBUG << "giveAsset: not found";
    return CES_ERROR_ASSET_NOT_FOUND;
  }
  if (asset.getOwnerId() != origin.id) {
    origin.chargeError(errFee);
    LOGDEBUG << "giveAsset: not owner";
    return CES_ERROR_NOT_OWNER;
  }

  origin.debit(giveFee);
  accounts_.checkFlush();

  if (newOwnerId != asset.getOwnerId() && isAssetOwnerPays(asset.getBalance()))
    asset.setBalance(clearOwnerPays(asset.getBalance()));
  asset.transferOwnership(newOwnerId);

  assets_.checkFlush(giveFee);
  checkAutoSnapshot();
  LOGTRACE << "giveAsset ok" << VAR(assetId) << VAR(newOwnerId);
  return CES_OK;
}

uint8_t CesServer::queryAsset(const minx::Hash& originKey,
                              const minx::Hash& assetId, uint8_t items,
                              uint32_t providedNonce,
                              std::vector<AssetEntry>& outResults,
                              int64_t queryFee, int64_t errFee) {
  if (items >= CesQueryAsset::MAX_ITEMS) {
    throw std::runtime_error("too many items");
  }
  queryFee = discountedFlatFee(queryFee, cfg_.feeQuery, FeeKind::Query);
  if (items > 0) {
    queryFee += (queryFee * (items + 1)) / CesQueryAsset::MAX_ITEMS;
  }
  errFee = discountedFlatFee(errFee, cfg_.getFeeError(), FeeKind::Query);

  ActiveAccount origin = accounts_.get(Account::getMapKey(originKey));
  if (!origin.exists())
    return CES_ERROR_ORIGIN_NOT_FOUND;

  uint8_t rc = origin.validateSpend(0, queryFee, providedNonce, errFee);
  if (rc != CES_OK)
    return rc;

  const bool fromStart = LOGKV_IS_EMPTY(assetId);
  ActiveAsset target = fromStart ? assets_.getFirst() : assets_.get(assetId);

  if (!target.exists()) {
    origin.chargeError(errFee);
    LOGDEBUG << "queryAsset: not found";
    return CES_ERROR_ASSET_NOT_FOUND;
  }

  // Treat private assets not owned by requester as not found. A page from the
  // start names no asset, and the loop below skips them.
  HashPrefix requesterPrefix = Account::getMapKey(originKey);
  if (!fromStart && isAssetPrivate(target.data().getBalance()) &&
      target.data().getOwnerId() != requesterPrefix) {
    origin.chargeError(errFee);
    return CES_ERROR_ASSET_NOT_FOUND;
  }

  auto itAsset = target.it;
  size_t count = static_cast<size_t>(items) + 1;
  while (outResults.size() < count && itAsset != assets_->end()) {
    // Skip private assets not owned by the requester
    if (isAssetPrivate(itAsset->second.getBalance()) &&
        itAsset->second.getOwnerId() != requesterPrefix) {
      ++itAsset;
      continue;
    }
    AssetEntry entry;
    entry.ownerId = itAsset->second.getOwnerId();
    entry.content = itAsset->second.getContent();
    // Raw 16-bit balance — clients mask with assetDays() for the day count
    // and check bits 13/14/15 for immut/aowned/priv. Stripping here would
    // hide the flag bits from any wire client.
    entry.balance = itAsset->second.getBalance();
    entry.price = itAsset->second.getPrice();
    outResults.push_back(entry);
    ++itAsset;
  }
  if (outResults.empty()) {   // each asset is a private one of somebody else
    origin.chargeError(errFee);
    return CES_ERROR_ASSET_NOT_FOUND;
  }

  origin.debit(queryFee);
  accounts_.checkFlush();

  LOGTRACE << "queryAsset ok" << VAR(outResults.size());
  return CES_OK;
}

void CesServer::unsignedQueryAsset(const minx::Hash& assetId,
                                   HashPrefix& outOwner, AssetData& outContent,
                                   uint16_t& outBalance, uint32_t& outPrice) {
  ActiveAsset asset = assets_.get(assetId);

  if (asset.exists()) {
    outOwner = asset.getOwnerId();
    outContent = asset.getContent();
    // The raw 16 bits, as in the signed query.
    outBalance = asset.getBalance();
    outPrice = asset.getPrice();
  } else {
    outOwner = {};
    outContent = {};
    outBalance = 0;
    outPrice = 0;
  }
}

// ----------------------------------------------------------------------------
// NETWORK MESSAGE INGESTION
// ----------------------------------------------------------------------------

void CesServer::incomingInit(const SockAddr& addr, const MinxInit& msg) {
  checkPause();
  LOGTRACE << "got MinxInit" << VAR(addr);
  minx_->sendMessage(
    addr,
    MinxMessage{msg.version, named(minx_->generatePassword(), addr), msg.gpassword, {}});
}

// True when the address block of `addr` is over its spam budget. MINX counts one
// of SPAM_SAMPLE_RATE packets, so this only reads the filter. A connected
// address passes, as it does in MINX.
bool CesServer::overSpamBudget(const SockAddr& addr) {
  return minx_->checkSpam(addr.address(), /*alsoUpdate=*/false) &&
         !isConnected(addr);
}

void CesServer::incomingMessage(const SockAddr& addr, const MinxMessage& msg) {
  checkPause();
  if (overSpamBudget(addr))
    return;

  LOGTRACE << "got MinxMessage" << VAR(addr) << SVAR(msg);
  try {
    ConstBuffer buf(msg.data);
    uint8_t opCode = buf.get<uint8_t>();
    switch (opCode) {

    case CES_TRANSFER: {
      CesTransfer req;
      req.fromBytes(msg.data);
      Hash key = req.originId;
      dispatchSigned(addr, msg, std::move(req), key,
        [this](const CesTransfer& req, const HashPrefix& originPrefix,
               const SockAddr& addr, const MinxMessage& msg) {
          int64_t newBal = 0;
          uint8_t rc = transfer(req.originId, req.destKey, req.amount,
                                TransferMode::Safe, 0, req.reqNonce, newBal);

          CesTransferResult res;
          res.originId = originPrefix;
          res.reqNonce = req.reqNonce;
          res.destId = Account::getMapKey(req.destKey);
          res.amount = req.amount;
          res.originNewBalance = newBal;
          res.rcode = rc;
          sendSignedReply(addr, msg, std::move(res));
        });
      break;
    }

    case CES_OPEN_TRANSFER: {
      CesOpenTransfer req;
      req.fromBytes(msg.data);
      Hash key = req.originId;
      dispatchSigned(addr, msg, std::move(req), key,
        [this](const CesOpenTransfer& req, const HashPrefix& originPrefix,
               const SockAddr& addr, const MinxMessage& msg) {
          auto reply = [&](uint32_t nonce, int64_t bal, uint8_t rc) {
            CesOpenTransferResult res;
            res.originId = originPrefix;
            res.reqNonce = nonce;
            res.destId = Account::getMapKey(req.destKey);
            res.amount = req.amount;
            res.originNewBalance = bal;
            res.rcode = rc;
            sendSignedReply(addr, msg, std::move(res));
          };

          uint32_t effectiveNonce;
          uint64_t sigHash = 0;
          switch (resolveNonceless(req.time, req.sig, originPrefix,
                                   req.reqNonce, effectiveNonce, sigHash)) {
            case NoncelessResult::Stale:
              return reply(req.reqNonce, 0, CES_ERROR_WRONG_NONCE);
            case NoncelessResult::Duplicate:
              return reply(req.reqNonce, 0, CES_OK);
            case NoncelessResult::Proceed:
              break;
          }

          int64_t newBal = 0;
          uint8_t rc = transfer(req.originId, req.destKey, req.amount,
                                TransferMode::Open, 0, effectiveNonce, newBal,
                                /*txFee=*/-1, /*rentFee=*/-1, errorFee(req.reqNonce));
          // SETTLE_IN watch: money landed on the dest via an open-transfer
          // (the wire form of an incoming cross settlement). transfer() in Open
          // mode is hook-exempt (a gate rejecting a committed cross would break
          // vostro/reserve), so record it here instead - WATCH ONLY, after the
          // credit commits, so there is no conservation risk. No settlement-vs-
          // user-open discriminator: Open mode is overloaded and there is no
          // reliable local signal (isConnected needs a probed peer; settlement
          // can arrive from an unprobed one), so any Open landing on a hooked
          // account is recorded. A rare local user open-transfer thus tags as
          // SETTLE_IN; the event (a receipt) is real either way.
          if (rc == CES_OK && req.amount >= hookFreeGrant())  // inbound floor
            fireAccountHook(req.destKey, ALIAS_OP_HOOK_WATCH,
                            INVOKE_HOOK_SETTLE_IN, req.originId, req.amount);
          // For the sender it is a local transfer out, as in transfer().
          if (rc == CES_OK)
            fireAccountHook(req.originId, ALIAS_OP_HOOK_WATCH,
                            INVOKE_HOOK_XFER_OUT, req.destKey, req.amount);
          // Record the dedup only once the transfer has committed: a NONCELESS
          // open-transfer that failed (e.g. insufficient balance) leaves no
          // event and must stay retryable so a later attempt can land.
          if (rc == CES_OK && req.reqNonce == CES_NONCELESS)
            recordDedup(sigHash);
          // A settlement of a peer. The peer put the amount in our account there.
          if (rc == CES_OK)
            moveReserve(req.originId, static_cast<int64_t>(req.amount));
          reply(effectiveNonce, newBal, rc);
        }, /*noncelessOk=*/true);
      break;
    }

    case CES_CREATE_PAYMENT: {
      CesCreatePayment req;
      req.fromBytes(msg.data);
      Hash key = req.originId;
      dispatchSigned(addr, msg, std::move(req), key,
        [this](const CesCreatePayment& req, const HashPrefix& originPrefix,
               const SockAddr& addr, const MinxMessage& msg) {
          int64_t newBal = 0;
          uint8_t rc = transfer(req.originId, req.destKey, req.amount,
                                TransferMode::Payment, req.days,
                                req.reqNonce, newBal);

          CesCreatePaymentResult res;
          res.originId = originPrefix;
          res.reqNonce = req.reqNonce;
          res.destId = Account::getMapKey(req.destKey);
          res.amount = req.amount;
          res.originNewBalance = newBal;
          res.rcode = rc;
          sendSignedReply(addr, msg, std::move(res));
        });
      break;
    }

    case CES_BULK_TRANSFER: {
      CesBulkTransfer req;
      req.fromBytes(msg.data);
      Hash key = req.originId;
      dispatchSigned(addr, msg, std::move(req), key,
        [this](const CesBulkTransfer& req, const HashPrefix& originPrefix,
               const SockAddr& addr, const MinxMessage& msg) {
          int64_t newBal = 0;
          uint8_t successfulCount = 0;
          uint8_t rc = bulkTransfer(req.originId, req.transfers, req.reqNonce,
                                    newBal, successfulCount);

          CesBulkTransferResult res;
          res.originId = originPrefix;
          res.reqNonce = req.reqNonce;
          res.rcode = rc;
          res.successfulCount = successfulCount;
          res.originNewBalance = newBal;
          sendSignedReply(addr, msg, std::move(res));
        });
      break;
    }

    case CES_QUERY_ACCOUNT: {
      CesQueryAccount req;
      req.fromBytes(msg.data);
      Hash key = req.originId;
      dispatchSigned(addr, msg, std::move(req), key,
        [this](const CesQueryAccount& req, const HashPrefix& originPrefix,
               const SockAddr& addr, const MinxMessage& msg) {
          int64_t newBal = 0;
          std::vector<AccountEntry> results;
          uint8_t rc = queryAccount(req.originId, req.queryId, req.items,
                                    req.reqNonce, newBal, results);

          CesQueryAccountResult res;
          res.originId = originPrefix;
          res.reqNonce = req.reqNonce;
          res.queryId = req.queryId;
          res.rcode = rc;
          if (rc == CES_OK) {
            res.accounts = std::move(results);
            res.items =
              res.accounts.empty() ? 0 : static_cast<uint8_t>(res.accounts.size() - 1);
          } else {
            res.items = req.items;
          }
          sendSignedReply(addr, msg, std::move(res));
        });
      break;
    }

    case CES_CREATE_ASSET: {
      CesCreateAsset req;
      req.fromBytes(msg.data);
      Hash key = req.ownerId;
      dispatchSigned(addr, msg, std::move(req), key,
        [this](const CesCreateAsset& req, const HashPrefix& ownerPrefix,
               const SockAddr& addr, const MinxMessage& msg) {
          uint8_t rc = createAsset(req.ownerId, Account::getMapKey(req.ownerId),
                                   req.assetId, req.content,
                                   req.amount, req.reqNonce,
                                   /*rentFee=*/-1, /*errFee=*/-1, req.price);

          CesCreateAssetResult res;
          res.ownerId = ownerPrefix;
          res.reqNonce = req.reqNonce;
          res.assetId = req.assetId;
          res.amount = req.amount;
          res.price = req.price;
          res.rcode = rc;
          sendSignedReply(addr, msg, std::move(res));
        });
      break;
    }

    case CES_CREATE_ASSET_RANGE: {
      CesCreateAssetRange req;
      req.fromBytes(msg.data);
      Hash key = req.ownerId;
      dispatchSigned(addr, msg, std::move(req), key,
        [this](const CesCreateAssetRange& req, const HashPrefix& ownerPrefix,
               const SockAddr& addr, const MinxMessage& msg) {
          uint8_t rc = createAssetRange(req.ownerId,
                                        Account::getMapKey(req.ownerId),
                                        req.firstKey, req.count, req.days,
                                        req.reqNonce);
          CesCreateAssetRangeResult res;
          res.ownerId = ownerPrefix;
          res.reqNonce = req.reqNonce;
          res.firstKey = req.firstKey;
          res.rcode = rc;
          sendSignedReply(addr, msg, std::move(res));
        });
      break;
    }

    case CES_UPDATE_ASSET: {
      CesUpdateAsset req;
      req.fromBytes(msg.data);
      Hash key = req.ownerId;
      dispatchSigned(addr, msg, std::move(req), key,
        [this](const CesUpdateAsset& req, const HashPrefix& ownerPrefix,
               const SockAddr& addr, const MinxMessage& msg) {
          uint8_t rc = updateAsset(req.ownerId, req.assetId, req.newOwnerId,
                                   req.content, req.price, req.reqNonce);

          CesUpdateAssetResult res;
          res.ownerId = ownerPrefix;
          res.reqNonce = req.reqNonce;
          res.assetId = req.assetId;
          res.newOwnerId = req.newOwnerId;
          res.price = req.price;
          res.rcode = rc;
          sendSignedReply(addr, msg, std::move(res));
        });
      break;
    }

    case CES_UPDATE_ASSET_META: {
      CesUpdateAssetMeta req;
      req.fromBytes(msg.data);
      Hash key = req.ownerId;
      dispatchSigned(addr, msg, std::move(req), key,
        [this](const CesUpdateAssetMeta& req, const HashPrefix& ownerPrefix,
               const SockAddr& addr, const MinxMessage& msg) {
          uint8_t rc = updateAssetMeta(req.ownerId, req.assetId, req.newOwnerId,
                                       req.price, req.reqNonce);

          CesUpdateAssetMetaResult res;
          res.ownerId = ownerPrefix;
          res.reqNonce = req.reqNonce;
          res.assetId = req.assetId;
          res.newOwnerId = req.newOwnerId;
          res.price = req.price;
          res.rcode = rc;
          sendSignedReply(addr, msg, std::move(res));
        });
      break;
    }

    case CES_SET_ASSET_OWNER_PAYS: {
      CesSetAssetOwnerPays req;
      req.fromBytes(msg.data);
      Hash key = req.ownerId;
      dispatchSigned(addr, msg, std::move(req), key,
        [this](const CesSetAssetOwnerPays& req, const HashPrefix& ownerPrefix,
               const SockAddr& addr, const MinxMessage& msg) {
          uint8_t rc = setAssetOwnerPays(req.ownerId, req.assetId,
                                         req.ownerPays != 0, req.reqNonce);
          CesSetAssetOwnerPaysResult res;
          res.ownerId = ownerPrefix;
          res.reqNonce = req.reqNonce;
          res.assetId = req.assetId;
          res.rcode = rc;
          sendSignedReply(addr, msg, std::move(res));
        });
      break;
    }

    case CES_UPDATE_ASSET_FAST: {
      CesUpdateAssetFast req;
      req.fromBytes(msg.data);
      Hash key = req.ownerId;
      dispatchSigned(addr, msg, std::move(req), key,
        [this](const CesUpdateAssetFast& req, const HashPrefix& ownerPrefix,
               const SockAddr& addr, const MinxMessage& msg) {
          uint8_t rc =
            updateAssetFast(req.ownerId, req.assetId, req.content, req.reqNonce);

          CesUpdateAssetFastResult res;
          res.ownerId = ownerPrefix;
          res.reqNonce = req.reqNonce;
          res.assetId = req.assetId;
          res.rcode = rc;
          sendSignedReply(addr, msg, std::move(res));
        });
      break;
    }

    case CES_FUND_ASSET: {
      CesFundAsset req;
      req.fromBytes(msg.data);
      Hash key = req.originId;
      dispatchSigned(addr, msg, std::move(req), key,
        [this](const CesFundAsset& req, const HashPrefix& originPrefix,
               const SockAddr& addr, const MinxMessage& msg) {
          uint8_t rc =
            fundAsset(req.originId, req.assetId, req.amount, req.reqNonce);

          CesFundAssetResult res;
          res.originId = originPrefix;
          res.reqNonce = req.reqNonce;
          res.assetId = req.assetId;
          res.amount = req.amount;
          res.rcode = rc;
          sendSignedReply(addr, msg, std::move(res));
        });
      break;
    }

    case CES_BUY_ASSET: {
      CesBuyAsset req;
      req.fromBytes(msg.data);
      Hash key = req.originId;
      dispatchSigned(addr, msg, std::move(req), key,
        [this](const CesBuyAsset& req, const HashPrefix& originPrefix,
               const SockAddr& addr, const MinxMessage& msg) {
          uint8_t rc =
            buyAsset(req.originId, req.assetId, req.priceLimit, req.reqNonce);

          CesBuyAssetResult res;
          res.originId = originPrefix;
          res.reqNonce = req.reqNonce;
          res.assetId = req.assetId;
          res.priceLimit = req.priceLimit;
          res.rcode = rc;
          sendSignedReply(addr, msg, std::move(res));
        });
      break;
    }

    case CES_GIVE_ASSET: {
      CesGiveAsset req;
      req.fromBytes(msg.data);
      Hash key = req.ownerId;
      dispatchSigned(addr, msg, std::move(req), key,
        [this](const CesGiveAsset& req, const HashPrefix& ownerPrefix,
               const SockAddr& addr, const MinxMessage& msg) {
          uint8_t rc =
            giveAsset(req.ownerId, req.assetId, req.newOwnerId, req.reqNonce);

          CesGiveAssetResult res;
          res.ownerId = ownerPrefix;
          res.reqNonce = req.reqNonce;
          res.assetId = req.assetId;
          res.newOwnerId = req.newOwnerId;
          res.rcode = rc;
          sendSignedReply(addr, msg, std::move(res));
        });
      break;
    }

    case CES_QUERY_ASSET: {
      CesQueryAsset req;
      req.fromBytes(msg.data);
      Hash key = req.originId;
      dispatchSigned(addr, msg, std::move(req), key,
        [this](const CesQueryAsset& req, const HashPrefix& originPrefix,
               const SockAddr& addr, const MinxMessage& msg) {
          std::vector<AssetEntry> results;
          uint8_t rc = queryAsset(req.originId, req.assetId, req.items,
                                  req.reqNonce, results);

          CesQueryAssetResult res;
          res.originId = originPrefix;
          res.reqNonce = req.reqNonce;
          res.rcode = rc;
          if (rc == CES_OK) {
            res.assets = std::move(results);
            res.items = res.assets.empty() ? 0 : static_cast<uint8_t>(res.assets.size() - 1);
          } else {
            res.items = req.items;
          }
          sendSignedReply(addr, msg, std::move(res));
        });
      break;
    }

    case CES_SET_ALIAS: {
      CesSetAlias req;
      req.fromBytes(msg.data);
      Hash key = req.originId;
      dispatchSigned(addr, msg, std::move(req), key,
        [this](const CesSetAlias& req, const HashPrefix& originPrefix,
               const SockAddr& addr, const MinxMessage& msg) {
          uint32_t outId = 0;
          uint8_t rc = setAlias(req.originId, req.aliasId, req.offset,
                                req.bytes, req.reqNonce, outId);
          CesSetAliasResult res;
          res.originId = originPrefix;
          res.reqNonce = req.reqNonce;
          res.aliasId = outId;
          res.rcode = rc;
          sendSignedReply(addr, msg, std::move(res));
        });
      break;
    }

    case CES_DELETE_ALIAS: {
      CesDeleteAlias req;
      req.fromBytes(msg.data);
      Hash key = req.originId;
      dispatchSigned(addr, msg, std::move(req), key,
        [this](const CesDeleteAlias& req, const HashPrefix& originPrefix,
               const SockAddr& addr, const MinxMessage& msg) {
          uint8_t rc = deleteAlias(req.originId, req.reqNonce);
          CesDeleteAliasResult res;
          res.originId = originPrefix;
          res.reqNonce = req.reqNonce;
          res.rcode = rc;
          sendSignedReply(addr, msg, std::move(res));
        });
      break;
    }

    case CES_QUERY_ALIAS: {
      CesQueryAlias req;
      req.fromBytes(msg.data);
      postLogic( [this, addr, msg, req]() {
        Alias al;
        bool found = queryAlias(req.aliasId, al);
        CesQueryAliasResult res;
        res.aliasId = req.aliasId;
        res.offset = req.offset;
        size_t off = req.offset, len = req.length;
        if (found && off + len <= ALIAS_VALUE_BYTES) {
          res.bytes.assign(al.imageData() + off, al.imageData() + off + len);
          res.found = 1;
        } else {
          res.found = 0;   // unknown id or out-of-bounds window
        }
        sendUnsignedReply(addr, msg, std::move(res));
      });
      break;
    }

    case CES_REGISTER_KEYNAME: {
      CesRegisterKeyName req;
      req.fromBytes(msg.data);
      Hash key = req.originId;
      dispatchSigned(addr, msg, std::move(req), key,
        [this](const CesRegisterKeyName& req, const HashPrefix& originPrefix,
               const SockAddr& addr, const MinxMessage& msg) {
          uint8_t rc = registerKeyName(req.originId, req.name, req.reqNonce);
          CesRegisterKeyNameResult res;
          res.originId = originPrefix;
          res.reqNonce = req.reqNonce;
          res.rcode = rc;
          sendSignedReply(addr, msg, std::move(res));
        });
      break;
    }

    case CES_CLEAR_KEYNAME: {
      CesClearKeyName req;
      req.fromBytes(msg.data);
      Hash key = req.originId;
      dispatchSigned(addr, msg, std::move(req), key,
        [this](const CesClearKeyName& req, const HashPrefix& originPrefix,
               const SockAddr& addr, const MinxMessage& msg) {
          uint8_t rc = clearKeyName(req.originId, req.reqNonce);
          CesClearKeyNameResult res;
          res.originId = originPrefix;
          res.reqNonce = req.reqNonce;
          res.rcode = rc;
          sendSignedReply(addr, msg, std::move(res));
        });
      break;
    }

    case CES_QUERY_KEYNAME: {
      CesQueryKeyName req;
      req.fromBytes(msg.data);
      postLogic( [this, addr, msg, req]() {
        KeyNameData nm{};
        CesQueryKeyNameResult res;
        res.key = req.key;
        if (queryKeyName(req.key, nm)) {
          size_t len = 0;
          while (len < nm.size() && nm[len] != 0) ++len;
          res.name.assign(nm.data(), nm.data() + len);
          res.found = 1;
        } else {
          res.found = 0;
        }
        sendUnsignedReply(addr, msg, std::move(res));
      });
      break;
    }

    case CES_QUERY_KEYNAME_BY_NAME: {
      CesQueryKeyNameByName req;
      req.fromBytes(msg.data);
      postLogic( [this, addr, msg, req]() {
        Hash key{};
        CesQueryKeyNameByNameResult res;
        res.name = req.name;  // echo for the client's stale-reply guard
        if (queryKeyNameByName(req.name, key)) {
          res.found = 1;
          res.key = key;
        } else {
          res.found = 0;
        }
        sendUnsignedReply(addr, msg, std::move(res));
      });
      break;
    }

    case CES_SIGNED_QUERY_KEYNAME_BY_NAME: {
      CesSignedQueryKeyNameByName req;
      req.fromBytes(msg.data);
      Hash key = req.originId;
      dispatchSigned(addr, msg, std::move(req), key,
        [this](const CesSignedQueryKeyNameByName& req,
               const HashPrefix& originPrefix, const SockAddr& addr,
               const MinxMessage& msg) {
          bool found = false;
          CesSignedQueryKeyNameByNameResult res;
          res.originId = originPrefix;
          res.reqNonce = req.reqNonce;
          res.challenge = req.challenge;
          res.rcode = signedQueryKeyNameByName(req.originId, req.name,
                                               req.reqNonce, found, res.key);
          res.found = found ? 1 : 0;
          sendSignedReply(addr, msg, std::move(res));
        });
      break;
    }

    case CES_UNSIGNED_QUERY_ACCOUNT: {
      CesUnsignedQueryAccount req;
      req.fromBytes(msg.data);
      postLogic( [this, addr, msg, req]() {
        int64_t bal = 0;
        uint32_t nonce = 0;
        HashPrefix lastXferDest{};
        uint64_t lastXferAmount = 0;
        uint32_t lastXferTime = 0;
        uint32_t aliasId = 0;
        unsignedQueryAccount(req.accountMapKey, bal, nonce,
                             lastXferDest, lastXferAmount, lastXferTime,
                             aliasId);

        CesUnsignedQueryAccountResult res{req.accountMapKey, bal, nonce,
                                          lastXferDest, lastXferAmount,
                                          lastXferTime, aliasId};
        if (auto acc = accounts_.get(req.accountMapKey); acc.exists())
          res.keyTail = acc.data().getKeyTail();
        sendUnsignedReply(addr, msg, std::move(res));
      });
      break;
    }

    case CES_QUERY_NONCE: {
      CesQueryNonce req;
      req.fromBytes(msg.data);
      if (!ticketIsOf(msg, addr)) break;
      postLogic( [this, addr, msg, req]() {
        const auto acc = accounts_.get(req.accountMapKey);
        CesQueryNonceResult res{req.accountMapKey, req.challenge,
                                acc.exists() ? acc.balance() : 0,
                                acc.exists() ? acc.nonce() : 0};
        sendSignedReply(addr, msg, std::move(res));
      });
      break;
    }

    case CES_UNSIGNED_QUERY_SOLUTION: {
      CesUnsignedQuerySolution req;
      req.fromBytes(msg.data);
      int queryResult = minx_->queryPoW(req.time, req.solution);
      CesUnsignedQuerySolutionResult res{req.solution,
                                         static_cast<uint8_t>(queryResult)};
      sendUnsignedReply(addr, msg, std::move(res));
      break;
    }

    case CES_UNSIGNED_QUERY_ASSET: {
      CesUnsignedQueryAsset req;
      req.fromBytes(msg.data);

      postLogic( [this, addr, msg, req]() {
        HashPrefix owner;
        AssetData content;
        uint16_t balance;
        uint32_t price;

        unsignedQueryAsset(req.assetId, owner, content, balance, price);

        // Privacy: hide CONTENT from unsigned queries. Metadata (owner, days,
        // price) stays visible by design — a private asset is "content-private",
        // not invisible (see PrivateAssetUnsignedQueryHidesContent). The signed
        // path is stricter for non-owners (not-found), but that asymmetry is
        // intentional.
        auto aa = assets_.get(req.assetId);
        if (aa.exists() && isAssetPrivate(aa.data().getBalance()))
          content = {};

        CesUnsignedQueryAssetResult res;
        res.assetId = req.assetId;
        res.ownerId = owner;
        res.content = content;
        res.balance = balance;
        res.price = price;
        sendUnsignedReply(addr, msg, std::move(res));
      });
      break;
    }

    case CES_QUERY_PEER_INFO: {
      CesUnsignedQueryPeerInfo req;
      req.fromBytes(msg.data);
      CesUnsignedQueryPeerInfoResult res;
      res.index = req.index;
      res.found = 0;
      res.pubkey = {};
      res.address = {};
      {
        std::lock_guard lock(peerTableMutex_);
        res.peerCount =
          static_cast<uint16_t>(std::min<size_t>(peerTable_.size(), 0xFFFFu));
        if (req.index < peerTable_.size()) {
          const auto& pe = peerTable_[req.index];
          res.found = 1;
          res.pubkey = pe.ckey;
          size_t n = std::min(pe.declaredAddress.size(), res.address.size());
          std::memcpy(res.address.data(), pe.declaredAddress.data(), n);
        }
      }
      sendUnsignedReply(addr, msg, std::move(res));
      break;
    }

    case CES_QUERY_SERVER_INFO: {
      CesQueryServerInfo req;
      req.fromBytes(msg.data);
      Hash key = req.originId;
      dispatchSigned(addr, msg, std::move(req), key,
        [this](const CesQueryServerInfo& req, const HashPrefix& originPrefix,
               const SockAddr& addr, const MinxMessage& msg) {
          int64_t newBal = 0;
          std::vector<ServerInfoEntry> entries;
          uint8_t rc =
            queryServerInfo(req.originId, req.reqNonce, newBal, entries);

          CesQueryServerInfoResult res;
          res.originId = originPrefix;
          res.reqNonce = req.reqNonce;
          res.rcode = rc;
          if (rc == CES_OK)
            res.entries = std::move(entries);
          sendSignedReply(addr, msg, std::move(res));
        });
      break;
    }

    case CES_QUERY_BUILTIN_INFO: {
      CesQueryBuiltinInfo req;
      req.fromBytes(msg.data);
      Hash key = req.originId;
      dispatchSigned(addr, msg, std::move(req), key,
        [this](const CesQueryBuiltinInfo& req, const HashPrefix& originPrefix,
               const SockAddr& addr, const MinxMessage& msg) {
          int64_t newBal = 0;
          std::vector<ServerInfoEntry> entries;
          uint8_t rc = queryBuiltinInfo(req.originId, req.reqNonce, req.name,
                                        newBal, entries);

          CesQueryBuiltinInfoResult res;
          res.originId = originPrefix;
          res.reqNonce = req.reqNonce;
          res.rcode = rc;
          if (rc == CES_OK)
            res.entries = std::move(entries);
          sendSignedReply(addr, msg, std::move(res));
        });
      break;
    }

    case CES_CROSS_TRANSFER: {
      CesCrossTransfer req;
      req.fromBytes(msg.data);
      Hash key = req.originId;
      dispatchSigned(addr, msg, std::move(req), key,
        [this](const CesCrossTransfer& req, const HashPrefix& originPrefix,
               const SockAddr& addr, const MinxMessage& msg) {
          int64_t newBal = 0;
          uint8_t rc = crossTransfer(req.originId, req.destKey, req.amount,
                                      req.destServer, req.reqNonce, newBal);

          CesCrossTransferResult res;
          res.originId = originPrefix;
          res.reqNonce = req.reqNonce;
          res.amount = req.amount;
          res.originNewBalance = newBal;
          res.rcode = rc;
          sendSignedReply(addr, msg, std::move(res));
        });
      break;
    }

    case CES_RUN_ASSET: {
      CesRunAsset req;
      req.fromBytes(msg.data);
      Hash key = req.originId;
      dispatchSigned(addr, msg, std::move(req), key,
        [this](const CesRunAsset& req, const HashPrefix& originPrefix,
               const SockAddr& addr, const MinxMessage& msg) {
          handleRunAsset(req, originPrefix, addr, msg);
        }, /*noncelessOk=*/true);
      break;
    }

    case CES_RUN_ALIAS: {
      CesRunAlias req;
      req.fromBytes(msg.data);
      Hash key = req.originId;
      dispatchSigned(addr, msg, std::move(req), key,
        [this](const CesRunAlias& req, const HashPrefix& originPrefix,
               const SockAddr& addr, const MinxMessage& msg) {
          handleRunAlias(req, originPrefix, addr, msg);
        }, /*noncelessOk=*/true);
      break;
    }

    case CES_GOSSIP: {
      CesGossip req;
      req.fromBytes(msg.data);
      // Self-certifying: verify the immediate sender's signature directly
      // against originId (the op carries the full pubkey; the sender may be a
      // peer server with no local account, so there is no ledger lookup here).
      PublicKey pk(req.originId);
      if (!req.verifySignature(msg.data, pk)) {
        LOGDEBUG << "gossip: bad signature";
        return;   // drop; see the catch below on why we do not banAddress
      }
      if (req.serverId !=
          Account::getMapKey(serverKeyPair_.getPublicKeyAsHash())) {
        LOGDEBUG << "gossip: wrong serverId";
        return;
      }
      handleGossip(req, addr, msg);
      break;
    }

    default:
      LOGTRACE << "unknown opcode";
      return;   // drop; see the catch below
    }
  } catch (const std::exception& e) {
    // Drop the packet, do NOT banAddress. MINX delivers a MINX_MESSAGE to us once
    // the sender spent a valid spassword, but that ticket is a GLOBAL anti-spam
    // token (minx spendPassword is a set-erase, not address-bound), so the source
    // address is NOT authenticated -- an attacker holding any ticket can spoof a
    // victim's IP in a malformed packet and get the victim banned. Banning here is
    // a spoofable censorship vector. Flood protection is MINX's job (spam filter,
    // PoW gate, non-handshaked-packet limits); a single bad packet just drops.
    LOGTRACE << "malformed packet" << VAR(e.what());
    return;
  }
}

// ----------------------------------------------------------------------------
// executeVmRun
// The neutral VM-execution transaction core, shared by the wire run path
// (handleRunAsset) and the cron path (executeScheduledRun). Precondition:
// the gas budget has already been debited from the caller. Owns the undo
// log, deferred side effects, VM execution, commit-or-revert, the refund of
// unused budget, and the durability flush. See the durability note at the
// commit branch and the flush for why both are required (VM syscalls mutate
// the in-memory store directly, bypassing the WAL).
// ----------------------------------------------------------------------------

CesServer::VmRunResult CesServer::executeVmRun(const VmRunRequest& req) {
  VmRunResult out;

  // --- Atomic context: undo log + deferred effects ---
  struct UndoEntry {
    enum Kind { AccountEntry, AssetEntry, AliasEntry, ScheduleEntry } kind;
    HashPrefix accountKey;
    Account oldAccount;
    bool accountExisted;
    minx::Hash assetKey;
    Asset oldAsset;
    bool assetExisted;
    uint32_t aliasKey;
    Alias oldAlias;
    bool aliasExisted;
    ScheduleKey scheduleKey;       // Schedule kind: the enqueued run to erase
  };
  std::vector<UndoEntry> undoLog;

  struct DeferredUdp {
    std::string addr;
    uint16_t port;
    ces::Bytes data;
  };
  struct DeferredCrossXfer {
    minx::Hash dest;
    uint64_t amount;
    std::string server;
    minx::Hash peerKey;
  };
  struct DeferredHook {
    minx::Hash dest;
    minx::Hash counterparty;
    uint64_t amount;
  };
  std::vector<DeferredUdp> deferredUdp;
  std::vector<DeferredCrossXfer> deferredCrossXfers;
  std::vector<DeferredHook> deferredHooks;
  std::vector<std::shared_ptr<PendingL2Call>> newL2Calls;
  std::vector<std::shared_ptr<PendingRpc>> newRpcs;

  // A followup goes on with what the runs before it left of the allowance.
  const std::shared_ptr<uint64_t> allowanceLeft =
    req.allowanceLeft ? req.allowanceLeft
                      : std::make_shared<uint64_t>(req.allowance);
  const uint64_t allowanceAtStart = *allowanceLeft;

  // A program can change one cell any number of times. The undo log needs its first
  // value only.
  std::set<HashPrefix> savedAccounts;
  std::set<minx::Hash> savedAssets;
  std::set<uint32_t> savedAliases;

  auto saveAccount = [&](const HashPrefix& id) {
    if (!savedAccounts.insert(id).second) return;
    auto it = accounts_->find(id);
    UndoEntry e{};
    e.kind = UndoEntry::AccountEntry;
    e.accountKey = id;
    if (it != accounts_->end()) {
      e.oldAccount = it->second;
      e.accountExisted = true;
    } else {
      e.accountExisted = false;
    }
    undoLog.push_back(std::move(e));
  };
  auto saveAsset = [&](const minx::Hash& id) {
    if (!savedAssets.insert(id).second) return;
    auto it = assets_->find(id);
    UndoEntry e{};
    e.kind = UndoEntry::AssetEntry;
    e.assetKey = id;
    if (it != assets_->end()) {
      e.oldAsset = it->second;
      e.assetExisted = true;
    } else {
      e.assetExisted = false;
    }
    undoLog.push_back(std::move(e));
  };
  auto saveAlias = [&](uint32_t id) {
    if (!savedAliases.insert(id).second) return;
    auto it = aliases_->find(id);
    UndoEntry e{};
    e.kind = UndoEntry::AliasEntry;
    e.aliasKey = id;
    if (it != aliases_->end()) {
      e.oldAlias = it->second;
      e.aliasExisted = true;
    } else {
      e.aliasExisted = false;
    }
    undoLog.push_back(std::move(e));
  };
  auto revert = [&]() {
    for (auto it = undoLog.rbegin(); it != undoLog.rend(); ++it) {
      if (it->kind == UndoEntry::AccountEntry) {
        if (it->accountExisted) {
          auto mapIt = accounts_->find(it->accountKey);
          if (mapIt != accounts_->end())
            mapIt->second = it->oldAccount;
          else
            accounts_->getObjects().emplace(it->accountKey, it->oldAccount);
        } else {
          accounts_->getObjects().erase(it->accountKey);
        }
      } else if (it->kind == UndoEntry::AssetEntry) {
        if (it->assetExisted) {
          auto mapIt = assets_->find(it->assetKey);
          if (mapIt != assets_->end())
            mapIt->second = it->oldAsset;
          else
            assets_->getObjects().emplace(it->assetKey, it->oldAsset);
        } else {
          assets_->getObjects().erase(it->assetKey);
        }
      } else if (it->kind == UndoEntry::AliasEntry) {
        if (it->aliasExisted) {
          auto mapIt = aliases_->find(it->aliasKey);
          if (mapIt != aliases_->end())
            mapIt->second = it->oldAlias;
          else
            aliases_->getObjects().emplace(it->aliasKey, it->oldAlias);
        } else {
          aliases_->getObjects().erase(it->aliasKey);
        }
      } else { // Schedule: undo the SYS_SCHEDULE enqueue
        scheduledRuns_.erase(it->scheduleKey);
      }
    }
  };

  // --- Wire CesVMHost (sinks buffer side effects until commit) ---
  VmHostSetup setup;
  setup.callerPrefix = req.callerPrefix;
  setup.programOwnerPrefix = req.programOwnerPrefix;
  // freeBudget marks a hook run: nobody signed it.
  setup.assetWriterPrefix =
    req.freeBudget ? req.programOwnerPrefix : req.callerPrefix;
  setup.saveAccountFn = [&](const HashPrefix& id) { saveAccount(id); };
  setup.saveAssetFn = [&](const minx::Hash& key) { saveAsset(key); };
  setup.saveAliasFn = [&](uint32_t id) { saveAlias(id); };
  setup.sendUdpFn = [&](const std::string& addr, uint16_t port,
                        const uint8_t* data, size_t len) {
    deferredUdp.push_back({addr, port, {data, data + len}});
  };
  setup.crossTransferFn = [&](const minx::Hash& dest, uint64_t amount,
                               const std::string& server,
                               const minx::Hash& peerKey) {
    deferredCrossXfers.push_back({dest, amount, server, peerKey});
  };
  // SYS_L2_CALL: the host already burned `value` (caller -> self) under the
  // undo log; buffer the call and post the drain on commit (below), so an
  // aborted run rolls the burn back and never dispatches. The call takes its place
  // now, so that the limit holds inside one run too.
  setup.l2CallFn = [&](PendingL2Call p) {
    p.allowanceLeft = allowanceLeft;
    newL2Calls.push_back(std::make_shared<PendingL2Call>(std::move(p)));
    l2PendingVm_.fetch_add(1);
  };
  // SYS_RPC: the call goes out on commit too. It takes its place in the queue
  // now, and an aborted run gives the place back.
  setup.rpcFn = [&](std::shared_ptr<PendingRpc> p) {
    p->allowanceLeft = allowanceLeft;
    newRpcs.push_back(std::move(p));
    rpcPendingCount_.fetch_add(1);
  };
  // A program's transfer to a hooked account: record it to fire the dest's WATCH
  // after this run commits (XFER_VM). The counterparty is the account that paid.
  // A program can name the dest by its first 8 bytes, so the keys come from the
  // rows. Both exist: the transfer changed them just now.
  setup.creditHookFn = [&](const HashPrefix& payer, const minx::Hash& dest,
                           uint64_t amount) {
    if (!creditFiresWatch(dest, amount)) return;
    const auto keyOf = [&](const HashPrefix& id) {
      return accounts_.get(id).data().getKey(id);
    };
    deferredHooks.push_back({keyOf(Account::getMapKey(dest)), keyOf(payer), amount});
  };
  // SYS_SCHEDULE: enqueue synchronously (so the program sees the real
  // QUEUE_FULL/OK rc) but record the enqueue in the undo log, so a later VM
  // abort rolls it back. scheduledRuns_ is RAM-only, so commit needs no
  // re-journal — only the abort path matters.
  setup.scheduleFn = [&](const minx::Hash& assetId, uint64_t budget,
                         uint64_t allowance, const ces::Bytes& input,
                         uint64_t time_us) -> uint8_t {
    ScheduleKey key;
    uint8_t rc = scheduleRunUndoable(req.callerPrefix, assetId, budget,
                                     allowance, input, time_us,
                                     /*prepaid=*/false, key);
    if (rc == CES_OK) {
      UndoEntry e{};
      e.kind = UndoEntry::ScheduleEntry;
      e.scheduleKey = key;
      undoLog.push_back(std::move(e));
    }
    return rc;
  };
  // SYS_SCHEDULE_ALIAS: same undo contract, alias-id target. The target must
  // be a live ALIAS_OP_INLINE_PROGRAM cell at queue time (re-checked at fire).
  setup.scheduleAliasFn = [&](uint32_t aliasId, uint64_t budget,
                              uint64_t allowance, const ces::Bytes& input,
                              uint64_t time_us) -> uint8_t {
    auto al = aliases_.get(aliasId);
    if (aliasId == 0 || !al.exists())
      return CES_ERROR_ALIAS_NOT_FOUND;
    if (al.getOp() != ALIAS_OP_INLINE_PROGRAM)
      return CES_ERROR_BAD_INPUT;
    ScheduleKey key;
    uint8_t rc = scheduleRunUndoable(req.callerPrefix, minx::Hash{}, budget,
                                     allowance, input, time_us,
                                     /*prepaid=*/false, key, aliasId);
    if (rc == CES_OK) {
      UndoEntry e{};
      e.kind = UndoEntry::ScheduleEntry;
      e.scheduleKey = key;
      undoLog.push_back(std::move(e));
    }
    return rc;
  };
  setup.enableVerifySig = req.enableVerifySig;
  setup.allowance = allowanceAtStart;

  VmHost vmHost(*this, setup);
  vmHost.callerKey    = req.callerKey;
  vmHost.selfAssetKey = req.selfAssetKey;
  vmHost.programOwner = req.programOwnerPrefix;
  vmHost.input        = req.input;
  vmHost.invokeKind   = req.invokeKind;
  vmHost.refillCeiling = req.refillCeiling;

  // --- Execute VM ---
  CesVM vm;
  ces::Bytes code = req.code;
  CesVMResult vmResult;
  // Catch any exception that escapes the VM (host lambda throwing, logkv
  // serialization error, std::bad_alloc, CryptoPP throw, etc.). A VM
  // exception is a server-side failure, not client abuse.
  try {
    vmResult = vm.execute(code, vmHost, req.budget, req.gasMult);
  } catch (...) {
    vmResult.error = CESVM_HOST;
  }

  out.vmError = vmResult.error;
  out.budgetUsed = vmResult.budgetUsed;
  // Allowance consumed = initial cap minus what's left. The unlimited
  // sentinel skips decrement entirely (see debitCaller), so it reports 0.
  // So does a failed run: the revert below gives the caller all of it back.
  if (vmResult.error == CESVM_OK &&
      allowanceAtStart != std::numeric_limits<uint64_t>::max() &&
      vmHost.allowance <= allowanceAtStart) {
    out.allowanceUsed = allowanceAtStart - vmHost.allowance;
  } else {
    out.allowanceUsed = 0;
  }

  if (vmResult.error == CESVM_OK) {
    // Commit: fire deferred effects, output available.
    out.rcode = CES_OK;
    out.output = std::move(vmResult.output);
    *allowanceLeft = vmHost.allowance;
    for (auto& udp : deferredUdp) {
      try {
        if (minx_) {
          minx::Bytes payload;
          ces::Buffer::putBytes(payload, std::span<const uint8_t>(udp.data));
          minx_->sendApplication(
            SockAddr(Resolver::parseIp(udp.addr), udp.port), payload);
        }
      } catch (...) {}
    }
    // Fire deferred cross-transfers (ledger legs already ran via the undo
    // log; this only dispatches the wire-level settlement). Fire-and-forget.
    for (auto& cx : deferredCrossXfers) {
      auto* client = getOrCreateSettlementClient(cx.server, cx.peerKey);
      if (client) {
        // Terminal-failure callback (see crossTransfer): a non-OK rc means
        // the peer refused the settlement or did not confirm it. That is
        // expected after a peer restart; log it all at INFO.
        moveReserve(cx.peerKey, -static_cast<int64_t>(cx.amount + crossPeerCost()));
        ++settling_;
        client->openTransfer(cx.dest, cx.amount,
          [this, server = cx.server, peerKey = cx.peerKey,
           dest = cx.dest, amount = cx.amount](uint8_t rc) {
            --settling_;
            if (rc != CES_OK) {
              LOGINFO << "VM cross-transfer settlement GAVE UP (the peer "
                         "refused it or did not confirm it; expected after a "
                         "peer restart)"
                      << VAR(rc) << SVAR(server) << VAR(amount)
                      << BVAR(dest) << BVAR(peerKey);
            }
          });
      } else {
        // Null client: the peer address won't resolve right now, so the
        // deferred wire settlement is dropped while the VM's vostro credit
        // already stands (the ledger legs ran during execution and can't be
        // rejected here). Same "should not happen" peering-bug signal — log
        // every detail at INFO.
        LOGINFO << "VM cross-transfer settlement DROPPED "
                   "(peer address unresolvable; likely a peering bug)"
                << SVAR(cx.server) << VAR(cx.amount)
                << BVAR(cx.dest) << BVAR(cx.peerKey);
      }
    }
    // Fire deferred L2 calls: assign the call id and post the drain to
    // rpcTaskIO_. The burn already committed above via the undo log; an
    // aborted run never reaches here (newL2Calls discarded).
    for (auto& sp : newL2Calls) {
      sp->callId = l2NextCallId_++;
      boost::asio::post(rpcTaskIO_, [this, sp]() { drainL2Call(sp); });
    }
    // rpcRudp_ access must happen on the thread of rpcTaskIO_.
    for (auto& rpc : newRpcs)
      boost::asio::post(rpcTaskIO_, [this, rpc]() { executeRpc(rpc); });
    // Durably journal the VM's committed ledger mutations. VM syscalls mutate
    // the in-memory store directly through the undo log (for atomic rollback),
    // which bypasses the WAL — so without this the run's effects survive only
    // to the next snapshot. Re-journal every touched cell at its final value
    // (Full mode handles both modified and VM-created cells); the flush below
    // makes the whole run (gas debit + these cells + refund) reach disk
    // atomically, preserving conservation across a crash.
    for (const auto& e : undoLog) {
      if (e.kind == UndoEntry::AccountEntry) {
        auto ait = accounts_->find(e.accountKey);
        if (ait != accounts_->end()) {
          Account::SerModeGuard guard(Account::SerMode::Full);
          accounts_->persist(ait);
        }
      } else if (e.kind == UndoEntry::AssetEntry) {
        auto sit = assets_->find(e.assetKey);
        if (sit != assets_->end()) {
          Asset::SerModeGuard guard(Asset::SerMode::Full);
          assets_->persist(sit);
        }
      } else if (e.kind == UndoEntry::AliasEntry) {
        auto lit = aliases_->find(e.aliasKey);
        if (lit != aliases_->end()) {
          Alias::SerModeGuard guard(Alias::SerMode::Full);
          aliases_->persist(lit);
        }
      }
      // Schedule entries: scheduledRuns_ is RAM-only, nothing to journal.
    }
  } else {
    // Revert all atomic mutations, and give the places of its L2 calls back.
    revert();
    l2PendingVm_.fetch_sub(newL2Calls.size());
    rpcPendingCount_.fetch_sub(newRpcs.size());
    out.rcode = CES_ERROR_VM_FAILED;
  }

  // Refund unused budget on every termination path. ABORT and OK get the full
  // unused remainder; non-abort failures (crashes) eat a small crash fee.
  uint64_t penalty = (vmResult.error == CESVM_OK ||
                      vmResult.error == CESVM_ABORT)
                       ? 0
                       : CESVM_CRASH_FEE;
  uint64_t spent = vmResult.budgetUsed + penalty;
  // A free budget (the account-hook grant) was debited from no one, so there
  // is nothing to refund; crediting the caller with the unused remainder would
  // mint. Only refund a budget the caller actually pre-paid.
  if (!req.freeBudget && spent < req.budget) {
    auto caller = accounts_.get(req.callerPrefix);
    if (caller.exists())
      caller.credit(req.budget - spent);
  }

  // Refill charge: the caller pays for gas consumed PAST the free grant (what
  // SYS_REFILL made available). Applied here, after revert() and outside the
  // undo log, so a crash still pays for the strand time it burned -- otherwise
  // "refill, compute hard, crash" is free compute. Charge only the consumed
  // portion (unused refill is free), bounded by what was granted and by the
  // balance. `spent` includes the crash penalty; charge on budgetUsed alone so
  // the refill charge is purely the gas the program actually burned.
  if (vmHost.refilledTotal > 0 && vmResult.budgetUsed > req.budget) {
    uint64_t consumed =
        std::min(vmResult.budgetUsed - req.budget, vmHost.refilledTotal);
    auto caller = accounts_.get(req.callerPrefix);
    if (caller.exists() && consumed > 0) {
      uint64_t pay = std::min<uint64_t>(
          consumed, static_cast<uint64_t>(std::max<int64_t>(0, caller.balance())));
      // A refill that consumes the whole balance deletes the account (debit's
      // newBal<=0 branch) - the owner's footgun, bounded by the sidecar
      // refill ceiling they chose.
      if (pay > 0) caller.debitBill(pay);
    }
  }

  // Flush the run's ledger events to the WAL. The gas refund just above and
  // the VM-mutated cells re-journaled on commit are otherwise unflushed, while
  // the pre-run gas debit already flushed — leaving a half-state on the WAL
  // that breaks conservation on crash-recovery. Flushing here makes the run
  // atomic with respect to durability.
  if (!undoLog.empty() || spent < req.budget || vmHost.refilledTotal > 0) {
    accounts_.flushLog();
    assets_.flushLog();
    aliases_.flushLog();
  }

  // Fire deferred XFER_VM watch hooks: a program's SYS_TRANSFER credited a
  // hooked account. Only on commit (a reverted run never happened), and only as
  // a WATCH (the credit is already committed; a program transfer cannot be
  // gated). Each fires as a separate top-level run after this one is fully
  // committed and flushed; fireAccountHook re-peeks and filters for a WATCH,
  // and inHook_ (set during each) stops any cascade.
  if (vmResult.error == CESVM_OK) {
    for (const auto& h : deferredHooks) {
      fireAccountHook(h.dest, ALIAS_OP_HOOK_WATCH, INVOKE_HOOK_XFER_VM,
                      h.counterparty, h.amount);
    }
  }

  return out;
}

uint64_t CesServer::hookFreeGrant() {
  uint64_t gasMult = discountFee(FeeKind::VMMult, cfg_.feeVmMult);
  if (gasMult == 0) gasMult = 1;
  uint64_t fq = discountFee(FeeKind::Query, cfg_.feeQuery);
  return CESVM_HOOK_GRANT_OPS * CESVM_COST_PER_OP * gasMult +
         CESVM_HOOK_GRANT_READS * (CESVM_COST_PER_SYSCALL * gasMult + fq);
}

bool CesServer::creditFiresWatch(const minx::Hash& dest, uint64_t amount) {
  if (inHook_ || amount < hookFreeGrant()) return false;   // inbound dust floor
  auto it = accounts_->find(Account::getMapKey(dest));
  if (it == accounts_->end() || it->second.getAliasId() == 0) return false;
  auto al = aliases_.get(it->second.getAliasId());
  return al.exists() && aliasOpIsWatch(al.getOp());
}

// ----------------------------------------------------------------------------
// runAccountHook - account-hook (CESVM trigger) execution.
// See the declaration in server.h for the identity/economics model and
// local/account_hooks_design.md for the full design.
// ----------------------------------------------------------------------------
bool CesServer::runAccountHook(const minx::Hash& hookedKey, ces::Bytes code,
                               const minx::Hash& selfAssetKey,
                               const HashPrefix& programOwnerPrefix,
                               uint64_t invokeKind,
                               const minx::Hash& counterpartyKey,
                               uint64_t amount, int64_t balance,
                               uint64_t refillCeiling) {
  // A hook never fires from inside a hook (no cascades, bounded nesting).
  if (inHook_) return true;

  uint64_t gasMult = discountFee(FeeKind::VMMult, cfg_.feeVmMult);
  if (gasMult == 0) gasMult = 1;
  uint64_t grant = hookFreeGrant();

  // Event descriptor into io[INPUT]:
  //   [0..31]  counterparty pubkey
  //   [32..39] amount (u64 LE)
  //   [40..47] account balance at hook fire time (u64 LE): PRE-mutation for a
  //            GATE (it runs before the credit/debit), POST-mutation for a
  //            WATCH (it runs after). A gate computes the projected balance as
  //            balance +/- amount; a watch already sees the settled balance.
  ces::Bytes input(48, 0);
  std::memcpy(input.data(), counterpartyKey.data(), KEY_SIZE);
  ces::Buffer::pokeLE<uint64_t>(input.data() + 32, amount);
  ces::Buffer::pokeLE<uint64_t>(input.data() + 40,
                                static_cast<uint64_t>(balance));

  VmRunRequest vreq;
  vreq.callerPrefix       = Account::getMapKey(hookedKey);
  vreq.callerKey          = hookedKey;
  vreq.selfAssetKey       = selfAssetKey;   // zero = inline (no boot asset)
  vreq.programOwnerPrefix = programOwnerPrefix;
  vreq.code               = std::move(code);
  vreq.input              = std::move(input);
  vreq.budget             = grant;
  vreq.allowance          = 0;              // read-only: no caller-account spend
  vreq.gasMult            = gasMult;
  vreq.invokeKind         = invokeKind;
  vreq.freeBudget         = true;           // grant debited from no one
  vreq.refillCeiling      = refillCeiling;  // SYS_REFILL cap (0 = off)
  vreq.enableVerifySig    = true;

  inHook_ = true;
  VmRunResult vres;
  try {
    vres = executeVmRun(vreq);
  } catch (...) {
    vres.vmError = CESVM_HOST;
  }
  inHook_ = false;

  // Verdict: clean TERM = accept; ABORT / fault / out-of-gas = reject.
  return vres.vmError == CESVM_OK;
}

bool CesServer::fireAccountHook(const minx::Hash& accountKey, uint16_t wantOp,
                                uint64_t invokeKind,
                                const minx::Hash& counterpartyKey,
                                uint64_t amount) {
  ActiveAccount peek = accounts_.get(Account::getMapKey(accountKey));
  if (!(peek.exists() && peek.balance() >= 0 &&
        peek.data().getKey(peek.id) == accountKey &&
        peek.data().getAliasId() != 0))
    return true;  // no eligible account / no sidecar
  auto al = aliases_.get(peek.data().getAliasId());
  uint16_t op = al.exists() ? al.getOp() : ALIAS_OP_NONE;
  // Match the requested hook CLASS across pointer and inline forms.
  bool wantGate = (wantOp == ALIAS_OP_HOOK_GATE);
  if (!(al.exists() && al.getOwner() == peek.id &&
        (wantGate ? aliasOpIsGate(op) : aliasOpIsWatch(op))))
    return true;  // no hook of the requested type
  const AliasData& sc = al.data().getContent();

  ces::Bytes code;
  minx::Hash selfAssetKey{};
  HashPrefix principal{};
  uint64_t ceiling;
  if (aliasOpIsInline(op)) {
    // Inline: the content is the code (fixed area, zero-padded so load bases
    // are link-time constants); the ceiling rides the content trailer. The
    // hooked account patched this exact bytecode into its own cell — that is
    // consent — so a WATCH runs with the account as programOwner
    // (allowance-exempt syscalls and alias writes). self stays zero: no
    // boot asset.
    code.assign(sc.data(), sc.data() + ALIAS_INLINE_CODE_BYTES);
    ceiling = ces::Buffer::peekLE<uint64_t>(
      sc.data() + (ALIAS_OFF_INLINE_CEILING - ALIAS_OFF_CONTENT));
    if (!wantGate) principal = peek.id;
  } else {
    // Pointer: content[0..32) names the trigger asset, ceiling at [32..40).
    minx::Hash triggerKey{};
    std::memcpy(triggerKey.data(), sc.data(), KEY_SIZE);
    auto trigger = assets_.get(triggerKey);
    if (!trigger.exists()) {
      // Rotted/missing trigger (e.g. rent-starved): a GATE fails closed.
      LOGDEBUG << "fireAccountHook: trigger asset missing" << BVAR(triggerKey);
      return false;
    }
    const AssetData& content = trigger.data().getContent();
    code.assign(content.begin(), content.end());
    selfAssetKey = triggerKey;
    ceiling = ces::Buffer::peekLE<uint64_t>(sc.data() + 32);
    // A WATCH whose trigger acts for the account AT FIRE TIME is consented
    // code (same trust statement as inline): it runs with the account as
    // principal. Foreign code never gets a principal. Installing a stranger's
    // watch grants it the refill ceiling, never the authority to act as the
    // account, also when the stranger gives the trigger to the account.
    if (!wantGate && trigger.data().principal() == peek.id)
      principal = peek.id;
  }
  // A GATE runs as a PURE PREDICATE: no refill and no principal, so it has no
  // money side effect. That keeps the composed sequence (OUT gate + IN gate +
  // the transfer) atomic even though each hook run commits in its own
  // executeVmRun and there is no journal enclosing the whole transfer: a later
  // gate's reject cannot strand an earlier gate's charge, because gates never
  // charge. Only WATCHES (which run AFTER the transfer commits, so there is
  // nothing to be atomic with) may refill, spend programOwner through the
  // allowance-exempt syscalls, or write cells. A gate that needs more than
  // the free grant is too expensive to run
  // synchronously before every transfer anyway - that logic belongs in a
  // watch.
  if (wantGate) ceiling = 0;
  int64_t bal = peek.balance();
  // peek's iterator is invalid after this call; do not reuse it.
  return runAccountHook(accountKey, std::move(code), selfAssetKey, principal,
                        invokeKind, counterpartyKey, amount, bal, ceiling);
}

// ----------------------------------------------------------------------------
// handleRunAsset
// Wire CES_RUN_ASSET path. Invoked on logicStrand_ with an already-verified
// CesRunAsset. Handles the dedup window, the gas reservation, the future-time
// scheduling fork, and the signed reply; the VM transaction itself runs in
// executeVmRun.
// ----------------------------------------------------------------------------

uint64_t CesServer::schedulePlaceFee(uint64_t timeUs, uint32_t reqNonce) const {
  const uint64_t now = getMicrosSinceEpoch();
  if (reqNonce == CES_NONCELESS || timeUs <= now)
    return 0;
  const uint64_t mult =
    std::max<uint64_t>(1, discountFee(FeeKind::VMMult, cfg_.feeVmMult));
  const uint64_t gas = scheduleHostingCost(timeUs - now);
  constexpr uint64_t kMax = std::numeric_limits<uint64_t>::max();
  return gas > kMax / mult ? kMax : gas * mult;
}

void CesServer::handleRunAsset(const CesRunAsset& req,
                                const HashPrefix& originPrefix,
                                const SockAddr& addr,
                                const MinxMessage& msg) {
  CesRunAssetResult res;
  res.originId = originPrefix;
  res.vmError = CESVM_OK;
  res.budgetUsed = 0;
  res.allowanceUsed = 0;

  // --- Nonceless dedup ---
  uint32_t effectiveNonce;
  uint64_t sigHash = 0;
  switch (resolveNonceless(req.time, req.sig, originPrefix,
                           req.reqNonce, effectiveNonce, sigHash)) {
    case NoncelessResult::Stale:
      res.reqNonce = req.reqNonce;
      res.rcode = CES_ERROR_WRONG_NONCE;
      sendSignedReply(addr, msg, std::move(res));
      return;
    case NoncelessResult::Duplicate:
      res.reqNonce = req.reqNonce;
      res.rcode = CES_OK; // already processed
      sendSignedReply(addr, msg, std::move(res));
      return;
    case NoncelessResult::Proceed:
      break;
  }
  res.reqNonce = effectiveNonce;

  // --- Pre-execution: validate and debit gas ---
  const uint64_t place = schedulePlaceFee(req.time, req.reqNonce);
  {
    auto origin = accounts_.get(originPrefix);
    uint8_t rc = origin.validateSpend(req.budget, place, effectiveNonce,
                                      errorFee(req.reqNonce));
    if (rc != CES_OK) {
      // No gas debited — nothing committed. Leave the dedup unrecorded so a
      // NONCELESS run that couldn't afford the budget stays retryable.
      res.rcode = rc;
      sendSignedReply(addr, msg, std::move(res));
      return;
    }
    // Reserve the full budget upfront (WAL-logged, nonce incremented).
    // Unused portion is refunded once the VM finishes — see the
    // refund block after vm.execute returns.
    origin.reserve(req.budget + place);
    accounts_.checkFlush();
  }

  // Gas is committed: this is the run's first ledger event, so record the
  // NONCELESS dedup here. Everything past this point (asset lookup, VM run,
  // vmError) is part of the same committed run and a retry must dedup to it.
  if (req.reqNonce == CES_NONCELESS)
    recordDedup(sigHash);
  notePresence(originPrefix, addr);   // the program can push to its caller

  // --- Scheduled execution? ---
  if (place > 0) {
    // Schedule for future execution. Gas was already debited above, so
    // mark the run prepaid (executeScheduledRun must not debit again).
    // The allowance cap travels verbatim into the eventual execution.
    res.rcode = scheduleRun(originPrefix, req.assetId, req.budget,
                            req.allowance, req.input, req.time,
                            /*prepaid=*/true);
    if (res.rcode != CES_OK) {
      // Nothing was queued: refund the budget and the price of the place.
      auto refund = accounts_.get(originPrefix);
      if (refund.exists()) refund.credit(req.budget + place);
    }
    sendSignedReply(addr, msg, std::move(res));
    return;
  }

  // --- Load program asset ---
  auto programAsset = assets_.get(req.assetId);
  if (!programAsset.exists()) {
    // Nothing ran: refund the reserved budget (the same contract as the
    // unused-budget refund inside executeVmRun and the schedule-failure
    // branch above).
    auto refund = accounts_.get(originPrefix);
    if (refund.exists()) refund.credit(req.budget);
    res.rcode = CES_ERROR_ASSET_NOT_FOUND;
    sendSignedReply(addr, msg, std::move(res));
    return;
  }

  HashPrefix programOwnerPrefix = programAsset.data().principal();
  AssetData programContent = programAsset.data().getContent();

  // --- Run the VM transaction. executeVmRun owns the undo log, deferred
  // effects, commit/abort, refund, and durability flush. ---
  VmRunRequest vreq;
  vreq.callerPrefix       = originPrefix;
  vreq.callerKey          = req.originId;
  vreq.selfAssetKey       = req.assetId;
  vreq.programOwnerPrefix = programOwnerPrefix;
  vreq.code               = ces::Bytes(programContent.begin(), programContent.end());
  vreq.input              = req.input;
  vreq.budget             = req.budget;
  vreq.allowance          = req.allowance;
  vreq.gasMult            = discountFee(FeeKind::VMMult, cfg_.feeVmMult);
  vreq.enableVerifySig    = true;

  VmRunResult vres = executeVmRun(vreq);
  res.rcode         = vres.rcode;
  res.vmError       = vres.vmError;
  res.budgetUsed    = vres.budgetUsed;
  res.allowanceUsed = vres.allowanceUsed;
  res.output        = std::move(vres.output);

  tpsInc();
  checkAutoSnapshot();
  sendSignedReply(addr, msg, std::move(res));
}

// ----------------------------------------------------------------------------
// handleRunAlias
// Wire CES_RUN_ALIAS path: public invocation of an ALIAS_OP_INLINE_PROGRAM
// cell. Same dedup / gas-reservation / future-time shape as handleRunAsset;
// the run boots the cell's inline code area with self = 0 (no boot asset)
// and programOwner = the cell's owner (consented code) while the caller
// pays gas and allowance-bounded spend.
// ----------------------------------------------------------------------------

void CesServer::handleRunAlias(const CesRunAlias& req,
                               const HashPrefix& originPrefix,
                               const SockAddr& addr,
                               const MinxMessage& msg) {
  CesRunAliasResult res;
  res.originId = originPrefix;
  res.vmError = CESVM_OK;
  res.budgetUsed = 0;
  res.allowanceUsed = 0;

  // --- Nonceless dedup ---
  uint32_t effectiveNonce;
  uint64_t sigHash = 0;
  switch (resolveNonceless(req.time, req.sig, originPrefix,
                           req.reqNonce, effectiveNonce, sigHash)) {
    case NoncelessResult::Stale:
      res.reqNonce = req.reqNonce;
      res.rcode = CES_ERROR_WRONG_NONCE;
      sendSignedReply(addr, msg, std::move(res));
      return;
    case NoncelessResult::Duplicate:
      res.reqNonce = req.reqNonce;
      res.rcode = CES_OK; // already processed
      sendSignedReply(addr, msg, std::move(res));
      return;
    case NoncelessResult::Proceed:
      break;
  }
  res.reqNonce = effectiveNonce;

  // --- Pre-execution: validate and debit gas ---
  const uint64_t place = schedulePlaceFee(req.time, req.reqNonce);
  {
    auto origin = accounts_.get(originPrefix);
    uint8_t rc = origin.validateSpend(req.budget, place, effectiveNonce,
                                      errorFee(req.reqNonce));
    if (rc != CES_OK) {
      res.rcode = rc;
      sendSignedReply(addr, msg, std::move(res));
      return;
    }
    origin.reserve(req.budget + place);
    accounts_.checkFlush();
  }

  if (req.reqNonce == CES_NONCELESS)
    recordDedup(sigHash);
  notePresence(originPrefix, addr);   // the program can push to its caller

  // --- Scheduled execution? ---
  if (place > 0) {
    res.rcode = scheduleRun(originPrefix, minx::Hash{}, req.budget,
                            req.allowance, req.input, req.time,
                            /*prepaid=*/true, req.aliasId);
    if (res.rcode != CES_OK) {
      auto refund = accounts_.get(originPrefix);
      if (refund.exists()) refund.credit(req.budget + place);
    }
    sendSignedReply(addr, msg, std::move(res));
    return;
  }

  // --- Load the inline program ---
  auto al = aliases_.get(req.aliasId);
  if (req.aliasId == 0 || !al.exists() ||
      al.getOp() != ALIAS_OP_INLINE_PROGRAM) {
    // Missing cell, or one that has not opted in to public invocation
    // (hooks fire only from their own deposit path; data cells are not
    // code). Nothing ran: refund the reserved budget.
    auto refund = accounts_.get(originPrefix);
    if (refund.exists()) refund.credit(req.budget);
    res.rcode = (req.aliasId == 0 || !al.exists())
                  ? CES_ERROR_ALIAS_NOT_FOUND
                  : CES_ERROR_BAD_INPUT;
    sendSignedReply(addr, msg, std::move(res));
    return;
  }
  const AliasData& sc = al.data().getContent();

  VmRunRequest vreq;
  vreq.callerPrefix       = originPrefix;
  vreq.callerKey          = req.originId;
  vreq.selfAssetKey       = minx::Hash{};   // no boot asset
  vreq.programOwnerPrefix = al.getOwner();  // consented: the cell's owner
  vreq.code = ces::Bytes(sc.data(), sc.data() + ALIAS_INLINE_CODE_BYTES);
  vreq.input              = req.input;
  vreq.budget             = req.budget;
  vreq.allowance          = req.allowance;
  vreq.gasMult            = discountFee(FeeKind::VMMult, cfg_.feeVmMult);
  vreq.enableVerifySig    = true;
  vreq.invokeKind         = INVOKE_DIRECT_ALIAS;

  VmRunResult vres = executeVmRun(vreq);
  res.rcode         = vres.rcode;
  res.vmError       = vres.vmError;
  res.budgetUsed    = vres.budgetUsed;
  res.allowanceUsed = vres.allowanceUsed;
  res.output        = std::move(vres.output);

  tpsInc();
  checkAutoSnapshot();
  sendSignedReply(addr, msg, std::move(res));
}

void CesServer::incomingGetInfo(const SockAddr& addr, const MinxGetInfo& msg) {
  checkPause();
  LOGTRACE << "got MinxGetInfo" << VAR(addr);
  uint64_t now = minx::getSecsSinceEpoch();
  uint64_t minUntilAcceptPoW;
  if (now > minProveWorkTimestamp_) {
    minUntilAcceptPoW = 0;
  } else {
    minUntilAcceptPoW = (minProveWorkTimestamp_ - now) / 60;
    if (minUntilAcceptPoW == 0)
      minUntilAcceptPoW = 1;
    else if (minUntilAcceptPoW > 255)
      minUntilAcceptPoW = 255;
  }
  uint8_t minSecsPoW = static_cast<uint8_t>(minUntilAcceptPoW);

  if (now > lastTimePoWQueueSizeUpdated_ + POW_QUEUE_REFRESH_SECS) {
    lastTimePoWQueueSizeUpdated_ = now;
    size_t q = minx_->getVerifyPoWQueueSize();
    constexpr size_t kU16Max = std::numeric_limits<uint16_t>::max();
    if (q > kU16Max)
      q = kU16Max;
    powQueueSize_ = q;
  }
  uint16_t pendingPoWs = powQueueSize_.load(std::memory_order_relaxed);
  uint16_t tps = tpsCurrent_.load(std::memory_order_relaxed);
  uint16_t rpcPort = rpcBoundPort_;
  // bit 0: a PoW engine exists (mining submissions can be verified).
  // bit 1: this server restarted and refuses nonceless requests now.
  // Then the clock of this server: it refuses a nonceless request whose time is too far
  // from it. Appended after the original 7 bytes; older clients read only those.
  uint8_t powFlags = hasPoWEngine() ? 0x01 : 0x00;
  const uint64_t clockUs = getMicrosSinceEpoch();
  if (clockUs < noncelessCutoffUs_.load()) powFlags |= 0x02;

  minx::Bytes rdata(sizeof(minSecsPoW) + sizeof(pendingPoWs) + sizeof(tps) +
              sizeof(rpcPort) + sizeof(powFlags) + sizeof(clockUs));
  minx::Buffer rces(rdata);
  rces.put(minSecsPoW);
  rces.put(pendingPoWs);
  rces.put(tps);
  rces.put(rpcPort);
  rces.put(powFlags);
  rces.put(clockUs);
  auto rmsg =
    MinxInfo{msg.version,  named(minx_->generatePassword(), addr),     msg.gpassword,
             cfg_.minDiff, serverKeyPair_.getPublicKeyAsHash(), std::move(rdata)};
  minx_->sendInfo(addr, rmsg);
}

void CesServer::incomingInfo(const SockAddr& addr, const MinxInfo& /* msg */) {
  checkPause();
  // A server does not expect to RECEIVE a MinxInfo (servers send them, clients
  // receive them). Drop it; do NOT banAddress -- the source is not
  // address-authenticated, so a ban is spoofable (see incomingMessage's catch).
  LOGTRACE << "got MinxInfo" << VAR(addr);
}

bool CesServer::delegateProveWork(const SockAddr& addr,
                                  const MinxProveWork& msg) {
  checkPause();
  if (!receiving_ || !running_)
    return false;
  // MINX bans the address block of a wrong solution, so the ticket must show
  // that the sender is there.
  if (msg.spassword != named(msg.spassword, addr))
    return false;
  // No PoW engine (no_pow_engine): drop at the door. Queued submissions
  // could never be verified and would sit in pending_pows forever.
  if (!hasPoWEngine())
    return false;
  if (overSpamBudget(addr))
    return false;
  if (minx_->getVerifyPoWQueueSize() >= POW_QUEUE_DELEGATE_LIMIT)
    return false;
  return true;
}

// A name in the data of a proof of work: the peer miner pays back work that it got.
static constexpr const char* kPaybackField = "payback";

void CesServer::incomingProveWork(const SockAddr& addr,
                                  const MinxProveWork& msg,
                                  const int difficulty) {
  checkPause();
  // Reject difficulty < 1: a difficulty-0 solution is ~free (≈half of all
  // hashes) and would underflow the `1ULL << (difficulty - 1)` reward shift
  // into an astronomical mint. min_difficulty should floor this, but guard
  // the mint math directly so a 0 floor can never become a credit faucet.
  if (difficulty < 1)
    return;
  postLogic( [this, addr, msg, difficulty]() {
    minx::Hash actualBeneficiaryFullKey;
    HashPrefix mapKey = Account::getMapKey(msg.ckey);
    // Cap the difficulty used for the reward so the shift/multiply can't
    // overflow (or become shift UB) on an extreme-difficulty solution.
    int effDiff = (difficulty > MAX_POW_DIFFICULTY) ? MAX_POW_DIFFICULTY
                                                    : difficulty;
    uint64_t generatedAmount = (1ULL << (effDiff - 1)) * POW_REWARD_BASE;
    uint64_t creditAmount = generatedAmount;

    ActiveAccount acc = accounts_.get(mapKey);

    if (!acc.exists()) {
      if (accounts_.getStore().getObjects().size() >= cfg_.maxAcc)
        return;
      actualBeneficiaryFullKey = msg.ckey;
      // Account-slot allocation on the PoW-mint side is intentionally
      // raw (no FeeKind::AccountRent discount). Daily account rent
      // (search for cfg_.feeAccount under daily maintenance below)
      // discounts because that is consumer carrying cost; here we
      // are charging the structural cost of bringing a new slot
      // into existence. Discounting it would subsidize account
      // creation from minting, opening a Sybil vector.
      if (creditAmount < cfg_.feeAccount)
        return;
      creditAmount -= cfg_.feeAccount;
      if (creditAmount > static_cast<uint64_t>(BALANCE_MAX))
        creditAmount = static_cast<uint64_t>(BALANCE_MAX);
      Account newAccount(msg.ckey, creditAmount, 0);
      accounts_.createAccount(mapKey, newAccount);
    } else {
      actualBeneficiaryFullKey = acc.data().getKey(mapKey);
      // A transfer can name a key that nobody has, with the first 8 bytes of
      // another one. The work of the miner does not go to such an account.
      if (actualBeneficiaryFullKey != msg.ckey)
        return;
      if (acc.balance() < 0) {
        // Anybody can open a bill on this key. The work of its owner makes it an
        // account, at the price of a new one.
        if (creditAmount <= cfg_.feeAccount)
          return;
        creditAmount = std::min<uint64_t>(creditAmount - cfg_.feeAccount, BALANCE_MAX);
        acc.settlePayment(creditAmount);
      } else {
        acc.credit(creditAmount);
      }
    }

    tpsInc();

    // Collect inbound peer info from appData (if present). The solution holds the
    // hash of it, so nobody on the way can change it.
    if (!msg.data.empty() &&
        ces::sha256(reinterpret_cast<const uint8_t*>(msg.data.data()), msg.data.size()) ==
          msg.hdata) {
      try {
        std::map<std::string, std::string> appData;
        logkv::serializer<std::map<std::string, std::string>>::read(
          msg.data.data(), msg.data.size(), appData);
        auto it = appData.find("server");
        if (it != appData.end() && !it->second.empty()) {
          // The peer advertises its listen port; the routable HOST comes from
          // the packet we just received from it (addr) — never from anything it
          // claims about itself. A peer with a real serverName is kept verbatim.
          std::string peerAddr = Resolver::fillHost(it->second, addr.address());
          // 0 means the operator there. The fee of a new account can take all that
          // this solution is worth.
          upsertPeer(msg.ckey, peerAddr, std::max<uint64_t>(creditAmount, 1),
                     appData.count(kPaybackField) != 0);
          // Start the peer miner (idempotent) so the discovered inbound peer is
          // probed for reachability and the table is persisted each cycle. A
          // pure-receiver node (peer_target 0) otherwise never runs the miner,
          // so every inbound discovery is in-memory only and lost on restart —
          // making the dashboard's inbound list look dead once mining stops.
          ensurePeerMinerStarted();
          LOGDEBUG << "inbound peer PoW: " << peerAddr
                   << " (advertised " << it->second << ") credited "
                   << creditAmount;
        }
      } catch (...) {
        // Invalid appData — ignore silently
      }
    }

    CesProveWorkResult res{msg.solution, actualBeneficiaryFullKey, creditAmount,
                           getSecsSinceEpoch(), {}};

    boost::asio::post(taskIO_, [this, addr, msg, res]() mutable {
      reply(addr, MinxMessage{msg.version, named(minx_->generatePassword(), addr),
                              msg.gpassword, res.toBytes(serverKeyPair_)});
    });
  });
}

void CesServer::incomingApplication(const SockAddr& addr, const uint8_t code,
                                    const minx::Bytes& data) {
  if (code == CES_APP_COMPUTE_MSG) {
    // Hop onto rpcTaskIO_ — the compute handler's strand owns the
    // instance map + peer sockets. We have a plain minx::Bytes here, copy
    // into a shared_ptr so the closure owns it.
    auto io = _rpcTaskIOExecutor();
    if (!io) return; // compute feature not wired (rpc port off)
    auto buf = std::make_shared<minx::Bytes>(data);
    // Stamp the real sender_pfx from the presence cache so the
    // program can ces.client_send a reply. If the client isn't
    // in presence yet (unsigned-only traffic), the senderPfx
    // stays zeroed and the program has no way to reply. Not a
    // protocol error — that caller should have done a signed op
    // first.
    std::array<uint8_t, 8> senderPfx{};
    {
      std::lock_guard lk(presenceReverseMutex_);
      auto it = presenceReverse_.find(addr);
      if (it != presenceReverse_.end()) senderPfx = it->second;
    }
    // An entry of presenceReverse_ can be old. Trust it only when presence_
    // still has this address for that key.
    {
      auto fwd = presence_.get(senderPfx);
      if (!fwd || *fwd != addr)
        senderPfx = {};
    }
    boost::asio::post(io, [this, buf, senderPfx]() {
      if (computeHandler_)
        computeHandler_->onApplicationMsg(
          reinterpret_cast<const uint8_t*>(buf->data()), buf->size(),
          senderPfx);
    });
    return;
  }
  // Unknown application code: drop silently (per the app_code_t contract). No
  // banAddress -- the source address is not authenticated (see incomingMessage).
}

void CesServer::reply(const SockAddr& addr, const MinxMessage& msg) {
  try {
    minx_->sendMessage(addr, msg);
  } catch (...) {
  }

  auto now = std::chrono::steady_clock::now();
  {
    std::lock_guard lock(replyMutex_);
    replyQueueFast_.push_back(
      {addr, msg, now + std::chrono::milliseconds(REPLY_FAST_DELAY_MS)});
  }
}

void CesServer::replyStartTimer() {
  if (!replyTimer_) {
    replyTimer_ = std::make_shared<boost::asio::steady_timer>(taskIO_);
  }
  replyTimer_->expires_after(std::chrono::milliseconds(REPLY_TIMER_INITIAL_MS));
  replyTimer_->async_wait(
    [this](const boost::system::error_code& ec) { replyTick(ec); });
}

void CesServer::replyTick(const boost::system::error_code& ec) {
  if (ec)
    return;

  auto now = std::chrono::steady_clock::now();
  std::lock_guard lock(replyMutex_);

  while (!replyQueueFast_.empty()) {
    auto& item = replyQueueFast_.front();
    if (item.triggerTime > now)
      break;

    try {
      minx_->sendMessage(item.addr, item.msg);
    } catch (...) {
    }

    item.triggerTime =
      now + std::chrono::milliseconds(REPLY_SLOW_DELAY_MS);
    replyQueueSlow_.push_back(std::move(item));

    replyQueueFast_.pop_front();
  }

  while (!replyQueueSlow_.empty()) {
    auto& item = replyQueueSlow_.front();
    if (item.triggerTime > now)
      break;

    try {
      minx_->sendMessage(item.addr, item.msg);
    } catch (...) {
    }

    replyQueueSlow_.pop_front();
  }

  replyTimer_->expires_after(std::chrono::milliseconds(REPLY_TIMER_TICK_MS));
  replyTimer_->async_wait([this](const auto& e) { replyTick(e); });
}

void CesServer::tpsInc() {
  tpsGauge_.record(1);
  ++txCount_;
}

// Run the metrics readout / sample / roll / multiplier-refresh logic
// once, on taskIO_, and wait for it to finish. Same path the live
// timer drives — letting tests exercise the wiring without sleeping.
// Serializing on taskIO_ also keeps net-sampler state (lastNetCumulative_,
// netPeakBps_) free of data races against the live tick.
void CesServer::runMetricsTickOnce() {
  runSync(taskIO_.get_executor(), [this]() { metricsCompute(); });
}

// Body of one tick. Touches mutable net-sampler doubles, must run on
// taskIO_ to serialize with the timer-driven invocation.
void CesServer::metricsCompute() {
#ifdef CES_MAIL
  logLostMails();
#endif
  // tps: average ops/sec across the 60s window.
  uint64_t tpsAvg = tpsGauge_.average();
  constexpr uint64_t kU16Max = std::numeric_limits<uint16_t>::max();
  if (tpsAvg > kU16Max)
    tpsAvg = kU16Max;
  tpsCurrent_.store(static_cast<uint16_t>(tpsAvg), std::memory_order_relaxed);

  // l1cpu: strand busy_ns over the 60s window. 100% utilization of one
  // strand-thread for 60s = 60 * 1e9 ns. Cap at 10000 bp.
  constexpr uint64_t kWindowNs = 60ULL * 1'000'000'000ULL;
  uint64_t busyNs = l1cpuGauge_.sum();
  l1cpuBp_.store(clampBp(busyNs * 10000ULL / kWindowNs));

  // l2cpu: /proc/loadavg field 1, normalized by hardware concurrency.
  unsigned int hwc = std::thread::hardware_concurrency();
  if (hwc == 0) hwc = 1;
  double loadavg = readLoadAvg();
  uint64_t l2cpuRaw = static_cast<uint64_t>(loadavg * 10000.0 / hwc);
  l2cpuBp_.store(clampBp(l2cpuRaw));

  // l2mem: max(host RAM pressure, compute pool budget pressure), with a convex
  // ramp above 70% (7000 bp) so RSS & bucket fees escalate steeply well before
  // cgroup memory.max / host OOM.
  {
    uint64_t hostMemBp = readMemUsedBp();
    uint64_t poolMemBp = 0;
    if (computeHandler_) {
      uint64_t budget = computeHandler_->effectiveMemBudgetBytes();
      uint64_t used   = computeHandler_->poolMemUsedBytes();
      if (budget > 0 && used > 0) {
        poolMemBp = (used >= budget) ? 10000ULL : (used * 10000ULL / budget);
      }
    }
    uint64_t rawMemBp = std::max(hostMemBp, poolMemBp);
    uint64_t shapedBp = rawMemBp;
    if (rawMemBp > 7000 && rawMemBp < 10000) {
      uint64_t rem = 10000 - rawMemBp;
      shapedBp = 10000 - (rem * rem) / 3000;
    }
    l2memBp_.store(clampBp(shapedBp));
  }

  // l1memac, l1memas: store sizes — must be read on logicStrand_.
  postLogic([this]() {
    logSnapshotResults();
    if (cfg_.maxAcc > 0) {
      uint64_t sz = static_cast<uint64_t>(accounts_->getObjects().size());
      l1memacBp_.store(clampBp(sz * 10000ULL / cfg_.maxAcc));
    }
    if (cfg_.maxAsset > 0) {
      uint64_t sz = static_cast<uint64_t>(assets_->getObjects().size());
      l1memasBp_.store(clampBp(sz * 10000ULL / cfg_.maxAsset));
    }
  });

  // net: bytes/sec averaged over 60s, with EWMA-decaying RAM peak.
  // First tick has no previous reading — establish baseline only.
  uint64_t netCumulative = readNetCumulative();
  if (lastNetCumulativeValid_) {
    uint64_t delta = (netCumulative >= lastNetCumulative_)
                         ? netCumulative - lastNetCumulative_
                         : 0;
    netRxTxGauge_.record(delta);
  }
  lastNetCumulative_ = netCumulative;
  lastNetCumulativeValid_ = true;

  uint64_t currentBps = netRxTxGauge_.average();
  // Lifetime watermark: the highest sustained throughput we've seen on
  // this host since process start. "100%" means "as busy as we've ever
  // been." Stable reference, no time-decay tunable, never-decreasing
  // until a new high arrives.
  if (static_cast<double>(currentBps) > netPeakBps_)
    netPeakBps_ = static_cast<double>(currentBps);
  if (netPeakBps_ > 0.0) {
    uint64_t bp = static_cast<uint64_t>(
      static_cast<double>(currentBps) * 10000.0 / netPeakBps_);
    netBp_.store(clampBp(bp));
  } else {
    netBp_.store(0);
  }

  // Roll all bucket gauges into the next 1s slot.
  tpsGauge_.roll();
  l1cpuGauge_.roll();
  netRxTxGauge_.roll();

  // Refresh per-FeeKind multipliers from the gauge each is mapped to.
  // Pinned to 10000 (full price) when the discount is disabled.
  //
  // Invariant: the mapper must never write 0 into a multiplier just
  // because its source gauge is at 0. Two distinct cases:
  //   (a) the gauge is well-defined and legitimately reads 0
  //       (e.g. l1cpuBp_ when the strand is fully idle)
  //   (b) the gauge is undefined — i.e. its computation requires a
  //       config knob that's zero, so metricsCompute skips updating
  //       it (l1memacBp_ when maxAcc=0; l1memasBp_ when maxAsset=0).
  // Case (a) is the discount working; case (b) would charge zero
  // fees forever, which is the worst possible failure mode. Snap
  // undefined gauges to 10000 here so debit sites stay safe.
  if (cfg_.feeDiscountEnabled) {
    auto set = [&](FeeKind k, uint16_t bp) {
      feeMult_[static_cast<std::size_t>(k)].store(bp,
        std::memory_order_relaxed);
    };
    uint16_t l1cpu = static_cast<uint16_t>(l1cpuBp_.load());
    uint16_t l1mac = (cfg_.maxAcc   > 0) ? static_cast<uint16_t>(l1memacBp_.load()) : 10000;
    uint16_t l1mas = (cfg_.maxAsset > 0) ? static_cast<uint16_t>(l1memasBp_.load()) : 10000;
    uint16_t l2cpu = static_cast<uint16_t>(l2cpuBp_.load());
    uint16_t l2mem = static_cast<uint16_t>(l2memBp_.load());
    // netPeakBps_ is 0 until the first non-zero rx+tx delta is seen.
    // Until then, netBp_ reads 0 — undefined for fee purposes, snap
    // to 10000 (same pattern as the maxAcc=0 / maxAsset=0 cases).
    uint16_t net   = (netPeakBps_ > 0.0) ? static_cast<uint16_t>(netBp_.load()) : 10000;
    set(FeeKind::Tx,            l1cpu);
    set(FeeKind::Query,         l1cpu);
    set(FeeKind::VMMult,        l1cpu);
    set(FeeKind::AccountRent,   l1mac);
    set(FeeKind::AssetRent,     l1mas);
    set(FeeKind::ComputeSlot,   l2cpu);
    set(FeeKind::ComputeCpu,    l2cpu);
    set(FeeKind::ComputeRss,    l2mem);
    set(FeeKind::BucketByteSec, l2mem);
    set(FeeKind::Net,           net);
  } else {
    for (auto& m : feeMult_)
      m.store(10000, std::memory_order_relaxed);
  }
}

// Single 1Hz pulse. Already runs on taskIO_ via the timer — call
// metricsCompute directly (no post + wait dance) and reschedule.
void CesServer::metricsTick(const boost::system::error_code& ec) {
  if (ec)
    return;
  metricsCompute();
  metricsTimer_->expires_at(metricsTimer_->expiry() + std::chrono::seconds(1));
  metricsTimer_->async_wait(
    [this](const boost::system::error_code& ec) { metricsTick(ec); });
}

// Defers to computePrepayCost (feemult.h) so cesvm.cpp's syscall path
// bills off the same formula as the wire-protocol path.
uint64_t CesServer::attenuatedFundCost(FeeKind k,
                                       uint64_t feePerDay,
                                       uint32_t daysAdded,
                                       uint32_t daysAlreadyHeld) const {
  return computePrepayCost(feePerDay, getFeeMult(k),
                           daysAdded, daysAlreadyHeld);
}

double CesServer::readLoadAvg() {
  std::ifstream f("/proc/loadavg");
  if (!f) return 0.0;
  double v = 0.0;
  f >> v;
  return v;
}

uint64_t CesServer::readMemUsedBp() {
  std::ifstream f("/proc/meminfo");
  if (!f) return 0;
  uint64_t total = 0, available = 0;
  std::string line;
  while (std::getline(f, line)) {
    auto digit = line.find_first_of("0123456789");
    if (digit == std::string::npos) continue;
    if (line.starts_with("MemTotal:")) {
      total = std::stoull(line.substr(digit));
    } else if (line.starts_with("MemAvailable:")) {
      available = std::stoull(line.substr(digit));
    }
    if (total && available) break;
  }
  if (total == 0 || available > total) return 0;
  uint64_t used = total - available;
  return used * 10000ULL / total;
}

uint64_t CesServer::readNetCumulative() {
  // /proc/net/dev format:
  //   Inter-|   Receive                                                |  Transmit
  //    face |bytes packets errs drop fifo frame compressed multicast | bytes packets ...
  //   eth0:  12345  100   0    0    0    0     0          0           67890  120 ...
  //     lo:  ...
  std::ifstream f("/proc/net/dev");
  if (!f) return 0;
  std::string line;
  // skip two header lines
  std::getline(f, line);
  std::getline(f, line);
  uint64_t total = 0;
  while (std::getline(f, line)) {
    auto colon = line.find(':');
    if (colon == std::string::npos) continue;
    std::string ifname = line.substr(0, colon);
    auto first = ifname.find_first_not_of(" \t");
    auto last = ifname.find_last_not_of(" \t");
    if (first == std::string::npos) continue;
    ifname = ifname.substr(first, last - first + 1);
    if (ifname == "lo") continue;
    std::istringstream iss(line.substr(colon + 1));
    uint64_t rx = 0, tx = 0, skip = 0;
    iss >> rx;
    for (int i = 0; i < 7; ++i) iss >> skip;
    iss >> tx;
    total += rx + tx;
  }
  return total;
}

void CesServer::metricsStartTimer() {
  if (!metricsTimer_)
    metricsTimer_ = std::make_shared<boost::asio::steady_timer>(taskIO_);
  metricsTimer_->expires_after(std::chrono::seconds(1));
  metricsTimer_->async_wait(
    [this](const boost::system::error_code& ec) { metricsTick(ec); });
}

void CesServer::dailyTaskTick(const boost::system::error_code& ec) {
  if (ec)
    return;

  postLogic( [this]() {
    size_t accBefore = 0, accPayExpired = 0, accFeeDeleted = 0,
           accFeeDebited = 0;
    int64_t creditsDelta = 0;
    {
      // Daily account rent — billed at today's discounted rate. The
      // discount for AccountRent floats with l1memac (account slot
      // pressure), so an idle ledger costs ~nothing to keep accounts
      // alive while a saturated ledger pays full BASE_FEE_ACCOUNT.
      uint64_t dailyAccFee = discountFee(FeeKind::AccountRent,
                                         cfg_.feeAccount);
      auto& map = accounts_.getStore().getObjects();
      accBefore = map.size();
      boost::unordered::erase_if(map, [&](auto& pair) {
        Account& acc = pair.second;
        int64_t bal = acc.getBalance();
        if (bal < 0) {
          // Payment account (negative balance = marker, no real credits)
          uint32_t nonce = acc.getNonce();
          if (nonce <= 1) {
            ++accPayExpired;
            return true;
          }
          acc.setNonce(nonce - 1);
        } else {
          if (bal <= static_cast<int64_t>(dailyAccFee)) {
            creditsDelta -= bal;
            ++accFeeDeleted;
            return true;
          }
          creditsDelta -= static_cast<int64_t>(dailyAccFee);
          acc.setBalance(bal - static_cast<int64_t>(dailyAccFee));
          ++accFeeDebited;
        }
        return false;
      });
      accounts_.adjustTotalCredits(creditsDelta);
    }
    size_t astBefore = 0, astExpired = 0, astAutoFunded = 0;
    {
      // Asset rent is prepaid days that deplete one per pass. An owner-pays
      // asset does not die at the floor: the owner account is charged one day
      // at the discounted feeAsset rate and the asset is held at 0 days
      // (owner-sustained). It dies only when the owner is an asset, is gone, or
      // cannot pay. Prepaid days deplete first, so shared funding is spent
      // before the owner is billed. The charged rent is burned (like account
      // rent), so it leaves circulation via adjustTotalCredits.
      uint64_t dailyAssetFee = discountFee(FeeKind::AssetRent, cfg_.feeAsset);
      int64_t astCreditsDelta = 0;
      auto& map = assets_->getObjects();
      astBefore = map.size();
      boost::unordered::erase_if(map, [&](auto& pair) {
        Asset& asset = pair.second;
        bool priv = isAssetPrivate(asset.getBalance());
        bool aowned = isAssetOwned(asset.getBalance());
        bool immut = isAssetImmutable(asset.getBalance());
        bool ownerPays = isAssetOwnerPays(asset.getBalance());
        uint16_t days = assetDays(asset.getBalance());
        if (days <= 1) {
          if (ownerPays && !aowned) {
            ActiveAccount owner = accounts_.get(asset.getOwnerId());
            if (owner.exists() &&
                owner.balance() > static_cast<int64_t>(dailyAssetFee)) {
              owner.data().setBalance(owner.balance() -
                                      static_cast<int64_t>(dailyAssetFee));
              astCreditsDelta -= static_cast<int64_t>(dailyAssetFee);
              asset.setBalance(assetBalance(0, priv, aowned, immut, ownerPays));
              ++astAutoFunded;
              return false;
            }
          }
          ++astExpired;
          return true;
        }
        asset.setBalance(assetBalance(days - 1, priv, aowned, immut, ownerPays));
        return false;
      });
      accounts_.adjustTotalCredits(astCreditsDelta);
    }
    // Alias rent: sized by the alias's byte footprint (derived from feeAccount
    // at ALIAS_BYTES/ACCOUNT_BYTES = 16x), charged to the owner in RAM like
    // account/asset rent (the snapshot below captures it). Owner gone or unable
    // to pay -> erase the alias and clear its aliasId. The id-generator cell
    // (id 0) is never billed.
    size_t aliasBefore = 0, aliasReclaimed = 0;
    {
      uint64_t dailyAliasFee =
        discountFee(FeeKind::AccountRent,
                    cfg_.feeAccount * ALIAS_BYTES / ACCOUNT_BYTES);
      auto& map = aliases_->getObjects();
      aliasBefore = map.size();
      int64_t aliasCreditsDelta = 0;
      boost::unordered::erase_if(map, [&](auto& pair) {
        if (pair.first == 0)
          return false;   // id-generator cell, never billed
        HashPrefix ownerPfx = pair.second.getOwner();
        ActiveAccount owner = accounts_.get(ownerPfx);
        // The cell died with its account: the account is gone, or a new one at
        // the same key does not link to this cell.
        if (!owner.exists() || owner.data().getAliasId() != pair.first) {
          ++aliasReclaimed;
          return true;
        }
        int64_t bal = owner.balance();
        if (bal <= static_cast<int64_t>(dailyAliasFee)) {
          if (owner.data().getAliasId() == pair.first)
            owner.data().setAliasId(0);
          ++aliasReclaimed;
          return true;
        }
        owner.data().setBalance(bal - static_cast<int64_t>(dailyAliasFee));
        aliasCreditsDelta -= static_cast<int64_t>(dailyAliasFee);
        // The program of a pointer hook can have ended in the asset pass above,
        // and then anyone can make other code at its key. So the hook gets the
        // zero key, which no asset has: a gate rejects and a watch does nothing.
        if (aliasOpIsHook(pair.second.getOp())) {
          minx::Hash trigger{};
          std::memcpy(trigger.data(), pair.second.getContent().data(), KEY_SIZE);
          if (!assets_.get(trigger).exists())
            std::memset(pair.second.accessContent().data(), 0, KEY_SIZE);
        }
        return false;
      });
      accounts_.adjustTotalCredits(aliasCreditsDelta);
    }
    // key_name rent: charged to the KEY's account (getMapKey of the 32-byte
    // key). Account gone or unable to pay -> reclaim the entry. Erasing on the
    // store bypasses the wrapper's reverse index, so rebuild it after (once a
    // day, O(n), fine).
    size_t knBefore = 0, knReclaimed = 0;
    {
      uint64_t dailyKnFee = discountFee(
          FeeKind::AccountRent, cfg_.feeAccount * KEYNAME_BYTES / ACCOUNT_BYTES);
      auto& map = keyNames_->getObjects();
      knBefore = map.size();
      int64_t knCreditsDelta = 0;
      std::vector<Hash> gone;
      for (auto& [key, name] : map) {
        ActiveAccount owner = accounts_.get(Account::getMapKey(key));
        if (!owner.exists() || owner.balance() <= static_cast<int64_t>(dailyKnFee)) {
          gone.push_back(key);
          continue;
        }
        owner.data().setBalance(owner.balance() - static_cast<int64_t>(dailyKnFee));
        knCreditsDelta -= static_cast<int64_t>(dailyKnFee);
      }
      // Through the store, so the log has the end of each name. Another key can take
      // the name before the next snapshot.
      for (const Hash& key : gone) keyNames_->erase(key);
      knReclaimed = gone.size();
      accounts_.adjustTotalCredits(knCreditsDelta);
      if (knReclaimed > 0) keyNames_.rebuildReverse();  // resync the reverse map
    }
    LOGINFO << "daily maintenance"
            << VAR(accBefore) << VAR(accPayExpired)
            << VAR(accFeeDeleted) << VAR(accFeeDebited)
            << VAR(creditsDelta)
            << VAR(astBefore) << VAR(astExpired) << VAR(astAutoFunded)
            << VAR(aliasBefore) << VAR(aliasReclaimed)
            << VAR(knBefore) << VAR(knReclaimed);
    // Re-clamp the server's own account so incoming transfers can't drift its
    // 48-bit balance toward the cap between reboots.
    topUpServerAccount();
    doSnapshot("daily maintenance", /*force=*/true);
  });

  // Flat-file rent is collected lazily (per-op + JIT GC on CREATE). The daily
  // pass only removes the files that cannot pay. Each key of a kv store is a
  // self-renting cell, which the KV sweep counts down. The /s/ budget sweep tops
  // up program accounts.
  //
  // The sweeps run on rpcTaskIO_, where the file verbs run. They take the kv
  // mutex and hop to logicStrand_ and wait, in the order of the file verbs.
  // Not here on taskIO_: logicStrand_ runs on the task threads, so a hop from
  // a task thread waits for the strand on its own pool. With one task thread
  // it waited for ever, and the server stopped answering at this hour. Not on
  // logicStrand_ either: a kv verb holds the kv mutex while it waits for the
  // strand, so the sweep there would take the two in the other order.
  if (fileHandler_) {
    if (auto ex = _rpcTaskIOExecutor()) {
      boost::asio::post(ex, [this]() {
        fileHandler_->sweepExtensionBudget();
        fileHandler_->sweepQuarantine();
        // These two go on in later tasks.
        fileHandler_->sweepExpiredInTurns();
        fileHandler_->sweepKvRentInTurns();
      });
    }
  }

  dailyTaskStartTimer();
}

void CesServer::dailyTaskStartTimer() {
  if (!dailyTimer_)
    dailyTimer_ = std::make_shared<boost::asio::system_timer>(taskIO_);
  auto now = std::chrono::system_clock::now();
  uint64_t nowSec =
    std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch())
      .count();
  uint64_t secondsIntoDay = nowSec % SECS_PER_DAY;
  uint64_t targetSeconds = DAILY_MAINTENANCE_HOUR_UTC * 3600;
  uint64_t secondsToWait;
  if (secondsIntoDay < targetSeconds)
    secondsToWait = targetSeconds - secondsIntoDay;
  else
    secondsToWait = (SECS_PER_DAY - secondsIntoDay) + targetSeconds;
  dailyTimer_->expires_after(std::chrono::seconds(secondsToWait));
  dailyTimer_->async_wait(
    [this](const boost::system::error_code& ec) { dailyTaskTick(ec); });
}

void CesServer::_runDailyMaintenance() {
  boost::system::error_code ec;
  dailyTaskTick(ec);
  // The file sweeps run on rpcTaskIO_. Wait for them, so the caller sees their
  // result. The caller must not be on rpcTaskIO_ or on a task thread.
  if (fileHandler_)
    if (auto ex = _rpcTaskIOExecutor())
      runSync(ex, [this]() {
        fileHandler_->sweepExpired();
        fileHandler_->sweepKvRent();
      });
}

void CesServer::_brr(const minx::Hash& accountKey, int64_t amount) {
  if (running_) {
    postLogic( [this, accountKey, amount]() {
      _brrInner(accountKey, amount);
    });
  } else {
    _brrInner(accountKey, amount);
  }
}

bool CesServer::_registerKeyName(const minx::Hash& key, const std::string& name) {
  KeyNameData nm{};
  std::memcpy(nm.data(), name.data(), std::min(name.size(), nm.size()));
  auto doIt = [&]() {
    return keyNames_.registerName(key, nm, cfg_.maxKeyName) ==
           KeyNames::RegisterResult::Ok;
  };
  if (!running_) return doIt();
  return logicSync(doIt);
}

// Boot-time autolaunch of /s/ extensions. For each name in
// cfg_.extensions, calls computeHandler_->launchInternal on
// /s/<name>.lua. The file itself is operator-deployed: drop it into
// <storeDir>/s/, the file handler's startup reconcile auto-generates
// the sidecar before this runs. Source missing → WRN, skip; the
// server keeps running.
//
// Runs on rpcTaskIO_ (caller posts it there). Posted after
// fileHandler startupReconcile so reconcile has already filled in any
// missing /s/ sidecars.
void CesServer::launchExtensions() {
  if (!computeHandler_) return;
  for (const auto& name : cfg_.extensions) {
    std::string path = "/s/" + name + ".lua";
    uint8_t rc = computeHandler_->launchInternal(path);
    if (rc != CES_OK) {
      LOGWARNING << "extension: launch failed"
                 << SVAR(name) << SVAR(path) << VAR(int(rc));
      continue;
    }
    LOGINFO << "extension launched"
            << SVAR(name) << SVAR(path);
  }
  // Ensure /s/instances.html exists from boot (launch commits rewrite it as
  // each child registers; this covers the zero-extension case too).
  computeHandler_->regenerateInstanceCatalogNow();
}

// Resets the server's own account to exactly TARGET, at boot and on every
// daily maintenance pass. Created at TARGET if absent; otherwise its balance
// is forced to TARGET whether it was below or above.
//
// Account balances are 48-bit (BALANCE_MAX), so TARGET sits at 2^46: a deeply
// bottomless balance that still leaves 2^46 of headroom before the cap, with
// the daily re-clamp keeping incoming transfers (dice bets, fee receipts) from
// drifting it toward that ceiling between reboots. Forcing rather than topping
// up heals a stale balance corrupted (negative or near-saturation) by an
// older build.
//
// Runs on logicStrand_ (caller posts it there).
void CesServer::topUpServerAccount() {
  static constexpr int64_t TARGET = int64_t(1) << 46;
  const minx::Hash& serverPubKey = serverKeyPair_.getPublicKeyAsHash();
  ActiveAccount acc = accounts_.get(serverPubKey);

  // Fresh account: create it at TARGET.
  if (!acc.exists()) {
    accounts_.createAccount(Account::getMapKey(serverPubKey),
                            Account(serverPubKey, TARGET, 0));
    LOGINFO << "server account created at bottomless target" << VAR(TARGET);
    return;
  }

  // Existing account: force the balance to exactly TARGET — reset it
  // whether it's below (underfunded) or above (accumulated deposits, or
  // a stale value corrupted negative / near-saturation by an older
  // build). Forcing rather than topping up means a wrong balance can
  // never get stuck overflowed. The direct setBalance bypasses the
  // credit/debit tally maintenance, so adjust totalCredits_ by the delta.
  int64_t cur = acc.balance();
  if (cur == TARGET) return;
  acc.data().setBalance(TARGET);
  Account::SerModeGuard guard(Account::SerMode::Full);
  accounts_->persist(acc.it);
  accounts_.adjustTotalCredits(TARGET - cur);
  LOGINFO << "server account forced to bottomless target"
          << VAR(cur) << VAR(TARGET);
}

namespace {

// /b/dice — fair-coin double-or-nothing as pure-L1 bytecode.
//
// No input data, no preloaded house pubkey: the program uses
// SYS_DEPOSIT (caller → owner) for the bet and SYS_WITHDRAW (owner →
// caller) for the heads payout. Both endpoints are implicit on the
// C++ side. cesh just signs CES_RUN_ASSET with allowance = bet.
//
// Why allowance == bet works:
//   - Allowance is the cap on caller-side *spending* (transfer
//     amounts), not on protocol fees.
//   - Syscall fees (feeTx) come out of the run's pre-paid `budget`
//     via CesVM::billCredits — separate accounting bucket.
//
// VM flow:
//   1. Snapshot the bet (= io[ALLOWANCE]) into GPR0 — step 2 will
//      drain io[ALLOWANCE] to zero, but we still need 2*bet for the
//      heads payout in step 5.
//   2. SYS_DEPOSIT amount = GPR0 (caller pays owner the bet).
//   3. OP_RND fills R; R & 1 = the coin.
//   4. JF tails on R == 0.
//   5. heads: SHL bet, 1 -> R = 2*bet. SYS_WITHDRAW amount = R
//             (owner pays caller). Output byte 0 = 0x01.
//   6. tails: output byte 0 = 0x00.
//
// Net heads: caller -N (deposit) +2N (withdraw) = +N. Owner net -N.
// Net tails: caller -N. Owner +N.
ces::AssetData buildDiceVmProgram() {
  ces::VmProgram p;
  ces::VmLabel tails = p.label();

  // Snapshot bet — SYS_DEPOSIT will zero io[ALLOWANCE].
  p.set(ces::Imm(ces::CESVM_CELL_GPR0),
        ces::Ref(ces::CESVM_IO_ALLOWANCE));

  // Caller deposits the bet to the owner (the house). sysDeposit emits a
  // hostx (abort-on-S!=0) op: this is THE GUARD. SYS_WITHDRAW below is an
  // unbounded, allowance-exempt spend of the house (programOwner), so the
  // payout must be unreachable unless the bet actually cleared. If the
  // caller can't cover the bet, this aborts the run (undo-log rollback)
  // before the flip -- an underfunded caller can never win house money.
  // Do NOT weaken this to a non-aborting deposit. See the programOwner
  // field doc in cesvm.h for the general model.
  p.sysDeposit({.amount = ces::Ref(ces::CESVM_CELL_GPR0)});

  // Coin flip.
  p.rnd();
  p.and_(ces::Ref(ces::CESVM_CELL_R), ces::Imm(1));
  p.jf(ces::Ref(ces::CESVM_CELL_R), tails);

  // Heads: owner withdraws 2 * bet to caller.
  p.shl(ces::Ref(ces::CESVM_CELL_GPR0), ces::Imm(1));
  p.sysWithdraw({.amount = ces::Ref(ces::CESVM_CELL_R)});
  p.setOutput(ces::Imm(0x01), 1);  // HEADS marker
  p.term();

  // Tails: bet stays with the owner, output 0x00.
  p.place(tails);
  p.setOutput(ces::Imm(0x00), 1);
  p.term();

  return p.buildBootBlock();
}

} // namespace

void CesServer::deployBuiltinVmPrograms() {
  // Single shipped program for now: /b/dice. Add more here as they
  // come; each entry is (path, bytecode-builder).
  const std::string path = "/b/dice";
  AssetData content = buildDiceVmProgram();

  // Asset key derivation matches cesh's parseAssetKey for short
  // names: literal path bytes, zero-padded to 32 bytes. Lets users
  // refer to the program as `/b/dice` from the CLI without any extra
  // resolver step on the cesh side.
  minx::Hash key{};
  std::memcpy(key.data(), path.data(),
              std::min(path.size(), key.size()));

  HashPrefix serverOwner =
    Account::getMapKey(serverKeyPair_.getPublicKeyAsHash());

  // The asset still belongs to the key of the last start. After a change of the key,
  // the account of the old one is an ordinary account with the balance of a server,
  // for everybody who has that key. No user comes near half of this balance.
  const ActiveAsset last = assets_.get(key);
  if (last.exists() && last.getOwnerId() != serverOwner) {
    ActiveAccount old = accounts_.get(last.getOwnerId());
    if (old.balance() > int64_t(1) << 45) {
      LOGWARNING << "the server has a new key, the account of its old key ends"
                 << VAR(old.balance());
      old.debitBill(static_cast<uint64_t>(old.balance()));
    }
  }

  // Canonical state: server-owned, current bytecode, max days, no
  // private/asset-owned/immutable bits, no price. Same struct on
  // first boot, on every subsequent boot, and after any squat.
  uint16_t bal = assetBalance(/*days=*/0x0FFF, /*priv=*/false,
                               /*assetOwned=*/false, /*immutable=*/false);
  Asset canonical(serverOwner, content, bal, /*price=*/0);

  Asset::SerModeGuard guard(Asset::SerMode::Full);
  assets_->update(key, canonical);

  LOGDEBUG << "deployed /b/<name> bytecode program" << SVAR(path);
}

void CesServer::_brrInner(const minx::Hash& accountKey, int64_t amount) {
  if (amount <= 0)
    return;
  if (amount > BALANCE_MAX)
    amount = BALANCE_MAX;
  HashPrefix id = Account::getMapKey(accountKey);
  ActiveAccount acc = accounts_.get(id);
  if (acc.exists()) {
    acc.credit(amount);
  } else {
    Account newAcc(accountKey, amount, 0);
    accounts_.createAccount(id, newAcc);
  }
}

void CesServer::_burn(const minx::Hash& accountKey, int64_t amount) {
  if (running_) {
    postLogic( [this, accountKey, amount]() {
      _burnInner(accountKey, amount);
    });
  } else {
    _burnInner(accountKey, amount);
  }
}

uint8_t CesServer::_walletSend(const minx::Hash& destKey, uint64_t amount) {
  return logicSync([&]() -> uint8_t {
    // One strand task so the balance check and the two ledger moves are atomic.
    ActiveAccount sacc = accounts_.get(serverKeyPair_.getPublicKeyAsHash());
    if (amount == 0 || !sacc.exists() || !balanceCovers(sacc.balance(), amount))
      return CES_ERROR_INSUFFICIENT_BALANCE;
    const HashPrefix destId = Account::getMapKey(destKey);
    ActiveAccount dest = accounts_.get(destId);
    if (dest.exists() && dest.data().getKey(destId) != destKey)
      return CES_ERROR_WRONG_TARGET_ACCOUNT;
    const bool bill = dest.balance() < 0;
    if (bill && amount != static_cast<uint64_t>(-dest.balance()))
      return CES_ERROR_WRONG_PAYMENT_AMOUNT;
    if (creditWouldOverflow(dest.balance(), amount))
      return CES_ERROR_BALANCE_OVERFLOW;
    // balance >= amount, so _burnInner debits exactly `amount` (its min() is
    // a no-op here); _brrInner credits/creates dest. Tally nets to zero.
    _burnInner(serverKeyPair_.getPublicKeyAsHash(), static_cast<int64_t>(amount));
    if (bill)
      accounts_.get(destId).settlePayment(amount);
    else
      _brrInner(destKey, static_cast<int64_t>(amount));
    LOGINFO << "wallet send from server account" << VAR(amount);
    return CES_OK;
  });
}

void CesServer::_burnInner(const minx::Hash& accountKey, int64_t amount) {
  HashPrefix id = Account::getMapKey(accountKey);
  ActiveAccount acc = accounts_.get(id);
  if (acc.exists()) {
    int64_t bal = acc.balance();
    int64_t toDebit = std::min(amount, bal);
    if (toDebit > 0)
      acc.debitBill(static_cast<uint64_t>(toDebit));
  }
}

// Concrete LedgerTxn over CesServer's private stores. Constructed and used only
// inside _l2Transact's logicStrand_ task, so every op here runs on the strand.
struct ServerLedgerTxn : ces::LedgerTxn {
  CesServer* s;
  explicit ServerLedgerTxn(CesServer* srv) : s(srv) {}

  uint8_t signerSpend(const minx::Hash& signer, uint64_t amount,
                      uint32_t reqNonce, int64_t errFee) override {
    // A zero charge needs no account: an accountless signer can run a free op
    // (e.g. a feeQuery-0 read of a donated /s/ file). Replay of free ops is
    // bounded by the channel's own dedup, not the account.
    if (amount == 0) return CES_OK;
    auto acc = s->accounts_.get(Account::getMapKey(signer));
    uint8_t rc = acc.validateSpend(amount, 0, reqNonce, errFee);
    if (rc != CES_OK) return rc;
    acc.debit(amount);            // committed event; amount is burned
    return CES_OK;
  }
  bool debitAccount(const minx::Hash& pubkey, uint64_t amount) override {
    auto acc = s->accounts_.get(Account::getMapKey(pubkey));
    if (!acc.exists() || !balanceCovers(acc.balance(), amount))
      return false;
    acc.debitBill(amount);
    return true;
  }
  void credit(const minx::Hash& pubkey, int64_t amount) override {
    s->_brrInner(pubkey, amount);
  }
  int64_t balance(const minx::Hash& pubkey) override {
    auto acc = s->accounts_.get(Account::getMapKey(pubkey));
    return acc.exists() ? acc.balance() : 0;
  }
  bool isReplay(uint64_t sigHash) override { return s->isDuplicateDedup(sigHash); }
  void recordDedup(uint64_t sigHash) override { s->recordDedup(sigHash); }
  bool assetOwnedBy(const minx::Hash& assetId, const minx::Hash& who) override {
    Assets::ActiveAsset asset = s->assets_.get(assetId);
    return asset.exists() && asset.getOwnerId() == Account::getMapKey(who);
  }
};

void CesServer::_l2Transact(const std::function<void(LedgerTxn&)>& fn) {
  logicSync([this, &fn]() {
    ServerLedgerTxn txn(this);
    fn(txn);
  });
}

std::string CesServer::accountLogPath() {
  return logicSync([this] { return accounts_.logPath(); });
}

void CesServer::_l2DebitProgramAccount(
    const minx::Hash& pubkey,
    int64_t amount,
    std::function<void(bool ok, int64_t newBalance)> cb,
    boost::asio::any_io_executor cbExecutor) {
  auto self = this;
  postLogic(
    [self, pubkey, amount, cb, cbExecutor]() {
      HashPrefix id = Account::getMapKey(pubkey);
      ActiveAccount acc = self->accounts_.get(id);
      if (!acc.exists()) {
        if (cb)
          boost::asio::post(cbExecutor,
            [cb]() { cb(false, 0); });
        return;
      }
      int64_t bal = acc.balance();
      if (amount < 0 || bal < amount) {
        if (cb)
          boost::asio::post(cbExecutor,
            [cb, bal]() { cb(false, bal); });
        return;
      }
      acc.debitBill(static_cast<uint64_t>(amount));
      int64_t newBal = bal - amount;
      if (cb)
        boost::asio::post(cbExecutor,
          [cb, newBal]() { cb(true, newBal); });
    });
}

CesServer::ProgramAccountDebitResult
CesServer::_l2DebitProgramAccountSync(
    const minx::Hash& pubkey, int64_t amount) {
  return logicSync(
    [this, pubkey, amount]() -> ProgramAccountDebitResult {
      HashPrefix id = Account::getMapKey(pubkey);
      ActiveAccount acc = accounts_.get(id);
      if (!acc.exists()) return {false, 0};
      int64_t bal = acc.balance();
      if (amount < 0 || bal < amount) return {false, bal};
      acc.debitBill(static_cast<uint64_t>(amount));
      return {true, bal - amount};
    });
}

void CesServer::_l2CreditProgramAccountSync(
    const minx::Hash& pubkey, int64_t amount) {
  logicSync([this, pubkey, amount]() { _brrInner(pubkey, amount); });
}

int64_t CesServer::_l2ProgramAccountBalanceSync(
    const minx::Hash& pubkey) {
  return logicSync([this, pubkey]() -> int64_t {
    HashPrefix id = Account::getMapKey(pubkey);
    ActiveAccount acc = accounts_.get(id);
    return acc.exists() ? acc.balance() : 0;
  });
}

void CesServer::_testRegisterL2Handler(const std::string& name,
                                       CesPlexHandler* handler) {
  minx::Hash dh = ces::sha256(
      reinterpret_cast<const uint8_t*>(name.data()), name.size());
  uint64_t key = ces::Buffer::peek<uint64_t>(dh.data());
  logicSync([this, key, handler]() { l2Registry_[key] = handler; });
}

#ifdef CES_MAIL
namespace {

// The mails that wait for the relay. A relay takes few connections at a time from
// one client, so few threads deliver, one mail after the other. Never destroyed: a
// detached thread can use it while the process ends.
struct MailQueue {
  struct Job {
    SmtpConfig relay;
    CesServer::MailMessage mail;
  };
  std::mutex mu;
  std::deque<Job> waiting;
  uint64_t bytes = 0;   // the texts and attachments in `waiting`
  int threads = 0;
  uint64_t lost = 0;    // the mails that the relay did not take
  std::string reason;   // of the last one
};
MailQueue& mailQueue() {
  static auto* q = new MailQueue;
  return *q;
}
constexpr int kMailThreads = 2;
constexpr uint64_t kMailWaitingMax = 64ull * 1024 * 1024;

// One thread of the queue. It ends when no mail waits.
void deliverMails() {
  MailQueue& q = mailQueue();
  for (;;) {
    MailQueue::Job job;
    {
      std::lock_guard<std::mutex> lk(q.mu);
      if (q.waiting.empty()) {
        --q.threads;
        return;
      }
      job = std::move(q.waiting.front());
      q.waiting.pop_front();
      q.bytes -= job.mail.body.size() + job.mail.attachmentData.size();
    }
    bool sent = false;
    std::string reason = "refused";
    try {
      ces::MailAttachment att;
      const bool hasAtt = !job.mail.attachmentName.empty();
      if (hasAtt) {
        att.filename = job.mail.attachmentName;
        att.data = std::move(job.mail.attachmentData);
      }
      sent = ces::smtpSend(job.relay, job.mail.to, job.mail.subject,
                           job.mail.body, hasAtt ? &att : nullptr, &reason);
    } catch (...) {}
    if (!sent) {
      std::lock_guard<std::mutex> lk(q.mu);
      ++q.lost;
      q.reason = std::move(reason);
    }
  }
}

}  // namespace

void CesServer::logLostMails() {
  uint64_t lost = 0;
  std::string reason;
  {
    MailQueue& q = mailQueue();
    std::lock_guard<std::mutex> lk(q.mu);
    lost = std::exchange(q.lost, 0);
    reason.swap(q.reason);
  }
  if (lost > 0) {
    LOGWARNING << "mail: the relay did not take it, so it is lost"
               << VAL("mails", lost) << SVAR(reason);
  }
}

bool CesServer::mailHasRoom(uint64_t bytes) const {
  if (mailSink_ || cfg_.mailRelayHost.empty()) return true;
  MailQueue& q = mailQueue();
  std::lock_guard<std::mutex> lk(q.mu);
  return q.waiting.empty() || q.bytes + bytes <= kMailWaitingMax;
}

void CesServer::mailDeliver(const MailMessage& m) {
  if (mailSink_) { mailSink_(m); return; }   // test / custom relay hook
  if (cfg_.mailRelayHost.empty()) {
    LOGINFO << "mail send (no relay configured; dropped)"
            << SVAR(m.to) << SVAR(m.subject) << VAR(m.body.size());
    return;
  }
  // Off-strand: SMTP blocks. The queue has copies, and its threads touch no
  // server state, so they are safe across shutdown. Best-effort; no logging
  // from them.
  SmtpConfig sc;
  sc.host = cfg_.mailRelayHost;
  sc.port = cfg_.mailRelayPort;
  sc.from = cfg_.mailFrom;
  sc.user = cfg_.mailUser;
  sc.pass = cfg_.mailPass;
  MailQueue& q = mailQueue();
  std::lock_guard<std::mutex> lk(q.mu);
  q.waiting.push_back({std::move(sc), m});
  q.bytes += m.body.size() + m.attachmentData.size();
  if (q.threads >= kMailThreads) return;
  try {
    std::thread(deliverMails).detach();
    ++q.threads;   // the new thread waits for q.mu
  } catch (const std::system_error&) {
    // The process can make no thread now. The mail waits for a thread that runs,
    // or for the next mail.
  }
}

void CesServer::_testSetMailSink(std::function<void(const MailMessage&)> sink) {
  mailSink_ = std::move(sink);
}

bool CesServer::mailChargeSync(const minx::Hash& payer, uint64_t price,
                               uint64_t keep) {
  if (price == 0) return true;
  return logicSync([this, payer, price, keep]() {
    HashPrefix id = Account::getMapKey(payer);
    ActiveAccount acc = accounts_.get(id);
    if (!acc.exists() || acc.balance() < static_cast<int64_t>(price + keep))
      return false;
    _burnInner(payer, static_cast<int64_t>(price));   // debit + destroy (burn)
    return true;
  });
}
#endif  // CES_MAIL

bool CesServer::auditChargeSync(const minx::Hash& payer, uint64_t price) {
  if (price == 0) return true;
  if (price > static_cast<uint64_t>(INT64_MAX)) return false;
  const int64_t iPrice = static_cast<int64_t>(price);
  return logicSync([this, payer, iPrice]() {
    HashPrefix id = Account::getMapKey(payer);
    ActiveAccount acc = accounts_.get(id);
    if (!acc.exists() || acc.balance() < iPrice) return false;
    _burnInner(payer, iPrice);
    return true;
  });
}

void CesServer::auditRefundSync(const minx::Hash& payer, uint64_t amount) {
  if (amount == 0 || amount > static_cast<uint64_t>(INT64_MAX)) return;
  const int64_t iAmt = static_cast<int64_t>(amount);
  logicSync([this, payer, iAmt]() {
    // Do not bail on !acc.exists(): auditChargeSync may have depleted an
    // exact-balance account (causing debitBill to erase it), and _brrInner
    // recreates absent accounts cleanly.
    _brrInner(payer, iAmt);
  });
}

int64_t CesServer::auditBalanceSync(const minx::Hash& payer) {
  return logicSync([this, payer]() -> int64_t {
    HashPrefix id = Account::getMapKey(payer);
    ActiveAccount acc = accounts_.get(id);
    if (!acc.exists() || acc.balance() < 0) return 0;
    return acc.balance();
  });
}

void CesServer::_l2Transfer(
    const minx::Hash& originKey,
    const minx::Hash& destKey,
    uint64_t amount,
    std::function<void(uint8_t rc, int64_t newOriginBalance)> cb,
    boost::asio::any_io_executor cbExecutor) {
  auto self = this;
  postLogic(
    [self, originKey, destKey, amount, cb, cbExecutor]() {
      int64_t newBal = 0;
      uint8_t rc = self->transfer(originKey, destKey, amount,
                                  TransferMode::Open, 0,
                                  CES_NONCELESS, newBal);
      // An Open transfer runs no hook. This one is a local transfer, so its watches
      // run here, as in transfer().
      if (rc == CES_OK) self->fireXferWatches(originKey, destKey, amount);
      boost::asio::post(cbExecutor,
        [cb, rc, newBal]() { cb(rc, newBal); });
    });
}

void CesServer::_l2CrossTransfer(
    const minx::Hash& originKey,
    const minx::Hash& destKey,
    uint64_t amount,
    const std::string& destServer,
    std::function<void(uint8_t rc, int64_t newOriginBalance)> cb,
    boost::asio::any_io_executor cbExecutor) {
  auto self = this;
  postLogic(
    [self, originKey, destKey, amount, destServer, cb, cbExecutor]() {
      int64_t newBal = 0;
      uint8_t rc = self->crossTransfer(originKey, destKey, amount, destServer,
                                       CES_NONCELESS, newBal);
      boost::asio::post(cbExecutor,
        [cb, rc, newBal]() { cb(rc, newBal); });
    });
}

// ---- Extension funding rate gate. A token bucket refilling at
// extFundingRatePerDay_ raw units/day, capped at one day's worth. Caller holds
// extFundingMu_.
void CesServer::extFundingRefillLocked() {
  int64_t now = std::chrono::duration_cast<std::chrono::microseconds>(
      std::chrono::steady_clock::now().time_since_epoch()).count();
  double cap = static_cast<double>(extFundingRatePerDay_);
  if (extFundingLastUs_ == 0) {
    extFundingLastUs_ = now;               // first touch: just stamp; start empty
  } else {
    double rate = static_cast<double>(extFundingRatePerDay_) / 86400.0 / 1e6;
    double elapsed = static_cast<double>(now - extFundingLastUs_);
    if (elapsed > 0) {
      extFundingAllowance_ += elapsed * rate;
      extFundingLastUs_ = now;
    }
  }
  if (extFundingAllowance_ > cap) extFundingAllowance_ = cap;   // also clamps after a rate cut
  if (extFundingAllowance_ < 0)   extFundingAllowance_ = 0;
}

uint64_t CesServer::extFundingGrant(uint64_t requested) {
  std::lock_guard<std::mutex> lk(extFundingMu_);
  extFundingRefillLocked();
  uint64_t avail = static_cast<uint64_t>(extFundingAllowance_);
  uint64_t granted = requested < avail ? requested : avail;
  extFundingAllowance_ -= static_cast<double>(granted);
  return granted;
}

void CesServer::extFundingRefund(uint64_t amount) {
  std::lock_guard<std::mutex> lk(extFundingMu_);
  extFundingAllowance_ += static_cast<double>(amount);
  double cap = static_cast<double>(extFundingRatePerDay_);
  if (extFundingAllowance_ > cap) extFundingAllowance_ = cap;
}

uint64_t CesServer::extFundingRemaining() {
  std::lock_guard<std::mutex> lk(extFundingMu_);
  extFundingRefillLocked();
  return static_cast<uint64_t>(extFundingAllowance_);
}

void CesServer::extFundingSetPerDay(uint64_t perDay) {
  std::lock_guard<std::mutex> lk(extFundingMu_);
  extFundingRefillLocked();                // settle accrual at the old rate first
  bool raised = perDay > extFundingRatePerDay_;
  extFundingRatePerDay_ = perDay;
  double cap = static_cast<double>(perDay);
  if (raised) extFundingAllowance_ = cap;                       // enable/raise: full now
  else if (extFundingAllowance_ > cap) extFundingAllowance_ = cap;   // lower: clamp now
}

void CesServer::createAssetAsync(
    const minx::Hash& originKey,
    const HashPrefix& ownerId,
    const minx::Hash& assetId,
    const AssetData& content,
    uint16_t balance,
    std::function<void(uint8_t rc)> cb,
    boost::asio::any_io_executor cbExecutor) {
  auto self = this;
  postLogic(
    [self, originKey, ownerId, assetId, content, balance, cb, cbExecutor]() {
      uint8_t rc = self->createAsset(originKey, ownerId, assetId, content,
                                     balance, CES_NONCELESS);
      boost::asio::post(cbExecutor, [cb, rc]() { cb(rc); });
    });
}

void CesServer::_l2QueryAccount(
    const minx::Hash& accountKey,
    std::function<void(int64_t, uint32_t, HashPrefix,
                       uint64_t, uint32_t)> cb,
    boost::asio::any_io_executor cbExecutor) {
  auto self = this;
  postLogic(
    [self, accountKey, cb, cbExecutor]() {
      HashPrefix qid = Account::getMapKey(accountKey);
      int64_t bal = 0;
      uint32_t nonce = 0;
      HashPrefix lastDest{};
      uint64_t lastAmount = 0;
      uint32_t lastTime = 0;
      uint32_t aliasId = 0;
      self->unsignedQueryAccount(qid, bal, nonce, lastDest,
                                 lastAmount, lastTime, aliasId);
      boost::asio::post(cbExecutor,
        [cb, bal, nonce, lastDest, lastAmount, lastTime]() {
          cb(bal, nonce, lastDest, lastAmount, lastTime);
        });
    });
}

void CesServer::_l2QueryKeyName(
    const minx::Hash& key,
    std::function<void(const std::string&)> cb,
    boost::asio::any_io_executor cbExecutor) {
  auto self = this;
  postLogic([self, key, cb, cbExecutor]() {
    KeyNameData nm{};
    std::string name;
    if (self->keyNames_.nameForKey(key, nm)) {
      size_t len = 0;
      while (len < nm.size() && nm[len] != 0) ++len;
      name.assign(reinterpret_cast<const char*>(nm.data()), len);
    }
    boost::asio::post(cbExecutor, [cb, name]() { cb(name); });
  });
}

bool CesServer::_l2QueryKeyNameByNameSync(const std::string& name,
                                          minx::Hash& outKey) {
  if (name.empty() || name.size() > KeyNameData{}.size()) return false;
  bool found = false;
  logicSync([&]() {
    ces::Bytes b(name.begin(), name.end());
    found = queryKeyNameByName(b, outKey);
  });
  return found;
}

bool CesServer::_l2QueryAccountAliasStringSync(const minx::Hash& accountKey,
                                               std::string& outString) {
  outString.clear();
  bool found = false;
  logicSync([&]() {
    auto acc = accounts_.get(Account::getMapKey(accountKey));
    if (!acc.exists()) return;
    uint32_t aliasId = acc.data().getAliasId();
    if (aliasId == 0) return;
    Alias al{};
    if (!queryAlias(aliasId, al) || al.getOwner() != acc.id) return;
    if (al.getOp() != ALIAS_OP_STRING) return;
    const auto& c = al.getContent();
    size_t len = 0;
    while (len < c.size() && c[len] != 0) ++len;
    outString.assign(reinterpret_cast<const char*>(c.data()), len);
    found = !outString.empty();
  });
  return found;
}

uint64_t CesServer::priceNetUsage(const CesPlexUsage& usage) const {
  // Price a channel's measured resource usage in credits at the live discounted
  // feeNet* rates. mem-byte-seconds → the per-byte-DAY rate (divide by
  // seconds/day); __uint128_t guards the conversion against overflow.
  const uint64_t feeChanSec = channelSecPrice();
  const uint64_t feeMemDay  = discountFee(FeeKind::Net, cfg_.feeNetMemByteDay);
  const uint64_t feeKiBSent = discountFee(FeeKind::Net, cfg_.feeNetKiBSent);
  const uint64_t feeKiBRecv = discountFee(FeeKind::Net, cfg_.feeNetKiBReceived);

  __uint128_t debit = 0;
  // Throughput rates are per KiB, so divide the byte counts by 1024.
  debit += (static_cast<__uint128_t>(usage.bytesSent)     * feeKiBSent)
           / BYTES_PER_KIB;
  debit += (static_cast<__uint128_t>(usage.bytesReceived) * feeKiBRecv)
           / BYTES_PER_KIB;
  debit += (static_cast<__uint128_t>(usage.memByteSeconds) * feeMemDay)
           / SECS_PER_DAY;
  debit += static_cast<__uint128_t>(usage.ageSeconds)     * feeChanSec;
  return debit > std::numeric_limits<uint64_t>::max()
           ? std::numeric_limits<uint64_t>::max()
           : static_cast<uint64_t>(debit);
}

void CesServer::cesplexReportUsage(const HashPrefix& payer,
                                   const HashPrefix& payee,
                                   const minx::SockAddr& peer,
                                   uint32_t channelId,
                                   const CesPlexUsage& usage) {
  const uint64_t amount = priceNetUsage(usage);
  if (amount == 0) return;  // free at current rates — nothing to charge

  // A final report runs inside the Rudp's close: the channel is gone, and its
  // id can name a new channel by the time the debit is done. Close nothing.
  if (usage.final) {
    _l2DebitNetworkBill(payer, payee, amount, nullptr, rpcTaskIO_.get_executor());
    return;
  }
  // Debit the payer on logicStrand; if it can't cover the tick, the host
  // closes the channel (on the rpc strand), if the id still names the
  // channel that was billed. The bus never sees the cost and never evicts
  // for non-payment.
  const uint64_t token = rpcRudp_ ? rpcRudp_->sessionToken(peer, channelId) : 0;
  _l2DebitNetworkBill(
    payer, payee, amount,
    [this, peer, channelId, amount, token](bool ok) {
      if (ok || !rpcRudp_ || rpcRudp_->sessionToken(peer, channelId) != token) return;
      LOGDEBUG << "netbill: insufficient funds → close"
               << SVAR(peer) << VAR(channelId) << VAR(amount);
      rpcRudp_->closeChannel(peer, channelId, minx::Rudp::CloseReason::ABORTED);
    },
    rpcTaskIO_.get_executor());
}

void CesServer::debitNetworkBill(const HashPrefix& payerPfx,
                                 const HashPrefix& payeePfx, uint64_t amount,
                                 std::function<void(bool ok)> cb) {
  // Per-instance endpoint billing: charge a child's INBOUND luarpc caller. The
  // child owns the channel, so `cb` tells it when the caller cannot pay.
  if (amount == 0) return;
  _l2DebitNetworkBill(payerPfx, payeePfx, amount, std::move(cb),
                      rpcTaskIO_.get_executor());
}

void CesServer::_l2SetChannelPayee(const minx::SockAddr& peer,
                                   uint32_t channelId,
                                   const HashPrefix& payeePfx) {
  if (channelMeter_) channelMeter_->setPayee(peer, channelId, payeePfx);
}

void CesServer::_l2DebitNetworkBill(
    const HashPrefix& payerPfx,
    const HashPrefix& payeePfx,
    uint64_t amount,
    std::function<void(bool ok)> cb,
    boost::asio::any_io_executor cbExecutor) {
  auto self = this;
  postLogic(
    [self, payerPfx, payeePfx, amount, cb, cbExecutor]() {
      // The compute payout: the payer pays `amount` and the payout, and the
      // server keeps `amount`. The payout is `amount` times (factor - 1), and
      // never more than the payee can hold. A payee that is the payer, that
      // has no account, or that is a payment record (a negative balance)
      // gets none, and the payer pays `amount` only. The same goes for a payer
      // that is a web gateway.
      uint64_t payout = 0;
      const auto& gateways = self->cfg_.gatewayKeys;
      const bool fromGateway =
        std::any_of(gateways.begin(), gateways.end(), [&](const minx::Hash& k) {
          return Account::getMapKey(k) == payerPfx;
        });
      if (payeePfx != HashPrefix{} && payeePfx != payerPfx && !fromGateway) {
        ActiveAccount payee = self->accounts_.get(payeePfx);
        if (payee.exists() && payee.balance() >= 0) {
          const __uint128_t surcharge =
            static_cast<__uint128_t>(amount) *
            (self->cfg_.computePayoutFactorBp - 10000) / 10000;
          const uint64_t room = static_cast<uint64_t>(BALANCE_MAX - payee.balance());
          payout = surcharge > room ? room : static_cast<uint64_t>(surcharge);
        }
      }
      // A payer short of the charge pays what it has, the server's part
      // first, and the bill is not ok (a tick report then closes the
      // channel). A charge that no account can hold is a bug, not a price,
      // and moves nothing.
      const __uint128_t charge = static_cast<__uint128_t>(amount) + payout;
      bool ok = false;
      ActiveAccount acc = self->accounts_.get(payerPfx);
      // A service keeps the reserve for its shell rent, as with each other fee that is
      // due (FileHandler::debitBalance).
      const uint64_t keep = acc.exists() && self->fileHandler_
        ? self->fileHandler_->reserveOf(acc.data().getKey(payerPfx)) : 0;
      const uint64_t bal = static_cast<uint64_t>(std::max<int64_t>(acc.balance(), 0));
      if (charge <= static_cast<uint64_t>(BALANCE_MAX) && bal > keep) {
        const uint64_t has = bal - keep;
        ok = has >= charge;
        const uint64_t paid = ok ? static_cast<uint64_t>(charge) : has;
        const uint64_t toPayee = paid > amount ? paid - amount : 0;
        acc.debitBill(paid);
        if (toPayee > 0) self->accounts_.get(payeePfx).credit(toPayee);
      }
      // Account already-not-exists OR balance < charge → leave alone,
      // signal failure. ChannelMeter will closeChannel on the
      // callback hop.
      if (cb) boost::asio::post(cbExecutor, [cb, ok]() { cb(ok); });
    });
}

void CesServer::_l2CheckAssetOwner(
    const minx::Hash& assetId,
    const ces::PublicKey& signer,
    std::function<void(bool)> cb,
    boost::asio::any_io_executor cbExecutor) {
  auto self = this;
  minx::Hash signerKey = signer.getHash();
  postLogic(
    [self, assetId, signerKey, cb, cbExecutor]() {
      ActiveAsset asset = self->assets_.get(assetId);
      bool isOwner = false;
      if (asset.exists()) {
        HashPrefix signerPrefix = Account::getMapKey(signerKey);
        isOwner = (asset.getOwnerId() == signerPrefix);
      }
      boost::asio::post(cbExecutor, [cb, isOwner]() { cb(isOwner); });
    });
}

void CesServer::_l2CheckFZoneOwner(
    const std::string& fname,
    const ces::PublicKey& signer,
    std::function<void(bool)> cb,
    boost::asio::any_io_executor cbExecutor) {
  auto self = this;
  minx::Hash signerKey = signer.getHash();
  postLogic([self, fname, signerKey, cb, cbExecutor]() {
    bool ok = false;
    // The /f/<name>/ zone is owned SOLELY by the key_name holder: one source of
    // truth, unsquattable, no asset gate (an asset gate would be a second,
    // racing source of truth for the same zone). The path segment can be another
    // form of the name, so normalize it. createCore refuses a new file there. A
    // name that cannot be a key_name (empty or >32 bytes) has no owner and no zone.
    if (!fname.empty() && fname.size() <= KEYNAME_NAME_BYTES) {
      KeyNameData nm{};
      std::memcpy(nm.data(), fname.data(), fname.size());
      Hash knKey{};
      if (self->keyNames_.keyForName(KeyNames::normalize(nm), knKey))
        ok = (knKey == signerKey);
    }
    boost::asio::post(cbExecutor, [cb, ok]() { cb(ok); });
  });
}

void CesServer::liveSnapshot(std::function<void(bool ok, std::string msg)> cb) {
  postLogic( [this, cb]() {
    try {
      if (doSnapshot("cesco")) {
        if (cb) cb(true, "Snapshot started. The log says when it is written, or if it fails.");
      } else {
        if (cb) cb(true, "Snapshot debounced (cooldown).");
      }
    } catch (std::exception& e) {
      LOGERROR << "live snapshot failed" << SVAR(e.what());
      if (cb) cb(false, std::string("Snapshot failed: ") + e.what());
    }
  });
}

void CesServer::_save() {
  if (running_)
    throw std::runtime_error("_save() cannot be called while server is running");
  accounts_->flush(true);
  accounts_->save(logkv::StoreSaveMode::syncSave);
  aliases_->flush(true);
  aliases_->save(logkv::StoreSaveMode::syncSave);
  keyNames_->flush(true);
  keyNames_->save(logkv::StoreSaveMode::syncSave);
  assets_->flush(true);
  assets_->save(logkv::StoreSaveMode::syncSave);
}

// An entry stays for at least one rotation period. A request can be stamped up
// to the future drift ahead, and it is good until one window after its stamp.
// So the period is the window plus the future drift: a copy cannot arrive
// after its entry is gone. A clock that steps back does not rotate, so the
// entries stay longer.
void CesServer::rotateDedupLocked(uint64_t epochNow) {
  if (dedupBaseTime_ == 0) dedupBaseTime_ = epochNow;
  if (epochNow >= dedupBaseTime_ &&
      epochNow - dedupBaseTime_ >= DEDUP_WINDOW_US + DEDUP_FUTURE_DRIFT_US) {
    dedupOlder_ = std::move(dedupCurrent_);
    dedupCurrent_.clear();
    dedupBaseTime_ = epochNow;
  }
}

bool CesServer::isDuplicateDedup(uint64_t sigHash, uint64_t epochNow) {
  if (epochNow == 0) epochNow = getMicrosSinceEpoch();
  std::lock_guard lock(dedupMutex_);
  rotateDedupLocked(epochNow);
  return dedupOlder_.count(sigHash) || dedupCurrent_.count(sigHash);
}

void CesServer::recordDedup(uint64_t sigHash, uint64_t epochNow) {
  if (epochNow == 0) epochNow = getMicrosSinceEpoch();
  std::lock_guard lock(dedupMutex_);
  rotateDedupLocked(epochNow);
  dedupCurrent_.insert(sigHash);
}

// Even split of `budget` over `caps`, each alloc <= caps[i], the excess from
// capped entries redistributed to those with headroom; `pocket` takes the
// remainder. sum(alloc) + pocket == budget.
std::vector<uint64_t> CesServer::splitCapped(
    uint64_t budget, const std::vector<uint64_t>& caps, uint64_t& pocket) {
  std::vector<uint64_t> alloc(caps.size(), 0);
  uint64_t remaining = budget;
  std::vector<size_t> active;
  for (size_t i = 0; i < caps.size(); ++i)
    if (caps[i] > 0) active.push_back(i);
  while (remaining > 0 && !active.empty()) {
    uint64_t share = remaining / active.size();
    if (share == 0) break;  // indivisible crumb -> pocket the remainder
    bool progress = false;
    std::vector<size_t> still;
    for (size_t idx : active) {
      uint64_t headroom = caps[idx] - alloc[idx];
      uint64_t give = std::min(share, headroom);
      alloc[idx] += give;
      remaining -= give;
      if (give > 0) progress = true;
      if (alloc[idx] < caps[idx]) still.push_back(idx);
    }
    active.swap(still);
    if (!progress) break;
  }
  pocket = remaining;
  return alloc;
}

// Plan the fan-out: cap each reachable peer (!= excludeKey) at our reserve there
// (ourBalanceThere; -1 unknown -> uncapped) and at maxPeerReserveDisturbance,
// take a random gossipFanoutDegree subset, split `budget` across them. Any-thread
// (peer table mutex). plan.fanned = sum of allocations; the rest is not charged.
CesServer::FanoutPlan CesServer::computeGossipFanout(uint64_t budget,
                                                     const Hash& excludeKey) {
  FanoutPlan plan;
  if (budget == 0) return plan;
  struct Cand { std::string address; minx::Hash key; uint64_t cap; };
  std::vector<Cand> cands;
  {
    std::lock_guard lock(peerTableMutex_);
    for (const auto& p : peerTable_) {
      if (!p.reachable || p.declaredAddress.empty()) continue;
      // As in _isPeerByKey. The sender of a PoW chose the key and the address.
      if (!p.outbound && !p.verified) continue;
      if (p.ckey == excludeKey) continue;
      if (p.bannedUntil != 0 && minx::getSecsSinceEpoch() < p.bannedUntil) continue;
      uint64_t cap = p.ourBalanceThere >= 0
                       ? static_cast<uint64_t>(p.ourBalanceThere)
                       : std::numeric_limits<uint64_t>::max();
      if (cfg_.maxPeerReserveDisturbance > 0 &&
          cap > cfg_.maxPeerReserveDisturbance)
        cap = cfg_.maxPeerReserveDisturbance;
      if (cap == 0) continue;   // no headroom
      cands.push_back({p.declaredAddress, p.ckey, cap});
    }
  }
  if (cands.empty()) return plan;
  // Forward to a random gossipFanoutDegree subset (0 = every peer).
  if (cfg_.gossipFanoutDegree > 0 &&
      cands.size() > cfg_.gossipFanoutDegree) {
    static thread_local std::mt19937_64 rng{std::random_device{}()};
    std::shuffle(cands.begin(), cands.end(), rng);
    cands.resize(cfg_.gossipFanoutDegree);
  }
  std::vector<uint64_t> caps;
  caps.reserve(cands.size());
  for (auto& c : cands) caps.push_back(c.cap);
  uint64_t pocket = 0;
  std::vector<uint64_t> allocs = splitCapped(budget, caps, pocket);
  for (size_t i = 0; i < cands.size(); ++i) {
    if (allocs[i] == 0) continue;
    plan.legs.push_back({cands[i].address, cands[i].key, allocs[i]});
    plan.fanned += allocs[i];
  }
  return plan;
}

// Dispatch a planned fan-out: one re-signed gossip per leg with that leg's
// allocation as its budget. Leg 1: credit the peer's reserve here by what it
// acked draining (leg 2), capped at what we authorized. paid==0 credits
// nothing. Runs on logicStrand_ (touches settlementClients_).
void CesServer::dispatchGossipFanout(const Hash& authorId, const Hash& msgId,
                                     const Hash& dest, const ces::Bytes& msg,
                                     const FanoutPlan& plan) {
  for (const auto& leg : plan.legs) {
    auto* c = getOrCreateSettlementClient(leg.address, leg.key);
    if (!c) continue;
    Hash peerKey = leg.key;
    uint64_t authorized = leg.alloc;
    c->gossip(authorId, msgId, dest, leg.alloc, msg,
      [this, peerKey, authorized](uint8_t rc, uint64_t paid) {
        if (rc != CES_OK || paid == 0) return;
        uint64_t credit = paid < authorized ? paid : authorized;
        if (credit > static_cast<uint64_t>(BALANCE_MAX))
          credit = static_cast<uint64_t>(BALANCE_MAX);
        postLogic([this, peerKey, credit]() {
          HashPrefix pid = Account::getMapKey(peerKey);
          ActiveAccount peer = accounts_.get(pid);
          if (peer.exists() && peer.data().getKey(pid) == peerKey)
            peer.credit(credit);
          else
            accounts_.createAccount(
              pid, Account(peerKey, static_cast<int64_t>(credit), 0));
          LOGTRACE << "gossip leg1 credit" << VAR(credit)
                   << SVAR(minx::hashToString(peerKey));
        });
      });
  }
}

void CesServer::registerSinkTarget(const minx::Hash& pubkey) {
  postLogic([this, pubkey]() {
    auto& e = localSinkKeys_[Account::getMapKey(pubkey)];
    e.first = pubkey;
    ++e.second;
    LOGTRACE << "gossip sink target +"
             << SVAR(minx::hashToString(pubkey)) << VAR(e.second);
  });
}

void CesServer::unregisterSinkTarget(const minx::Hash& pubkey) {
  postLogic([this, pubkey]() {
    auto it = localSinkKeys_.find(Account::getMapKey(pubkey));
    if (it == localSinkKeys_.end()) return;
    if (--it->second.second <= 0) localSinkKeys_.erase(it);
  });
}

// A gossip `dest` with 128 leading zero bits is NOT a real pubkey: the low 128
// bits are a protocol/type id (a TYPED BROADCAST, delivered to on_gossip for
// demux), or, if fully zero, an untyped broadcast. Such a dest can never be a
// sink, so it floods like a broadcast and we skip the sink path. Only a real
// pubkey (high 128 bits nonzero) is a sink candidate. Reserving the
// 128-zero-prefix space as "not a pubkey" is a CES-wide convention.
static bool gossipDestIsSinkablePubkey(const minx::Hash& dest) {
  for (int i = 0; i < 16; ++i)
    if (dest[i] != 0) return true;
  return false;
}

void CesServer::handleGossip(const CesGossip& req, const SockAddr& addr,
                             const MinxMessage& msg) {
  // Runs on logicStrand_: race-free dedup and all ledger touches on one thread.
  postLogic([this, req, addr, msg]() {
    HashPrefix mid = Account::getMapKey(req.msgId);
    HashPrefix senderPfx = Account::getMapKey(req.originId);

    auto reply = [&](uint8_t rcode, uint64_t paid) {
      CesGossipResult res;
      res.originId = senderPfx;
      res.rcode = rcode;
      res.paid = paid;
      accounts_.checkFlush();   // the debit is in the log before the peer counts on it
      sendSignedReply(addr, msg, std::move(res));
    };

    // gossipSeen_ forgets. Then the time and the signature stop a copy, as for
    // the other CES_NONCELESS requests. A restart forgets the signatures too, so a
    // message from before the boot can be a copy that the earlier run charged.
    uint64_t sigHash = 0;
    std::memcpy(&sigHash, req.sig.data(), sizeof(sigHash));
    if (!gossipSeen_.get(mid).has_value()) {
      const uint64_t now = getMicrosSinceEpoch();
      if (req.time > now + DEDUP_FUTURE_DRIFT_US ||
          req.time + DEDUP_WINDOW_US < now || req.time < gossipCutoffUs_) {
        reply(CES_ERROR_WRONG_NONCE, 0);
        return;
      }
      if (isDuplicateDedup(sigHash)) {
        reply(CES_OK, 0);
        return;
      }
    }

    // Each program here gets the message, so its sender pays the fee of a transfer. A
    // budget divides at each hop, so a peer can bring less.
    const uint64_t fee =
      static_cast<uint64_t>(discountedFlatFee(-1, cfg_.feeTx, FeeKind::Tx));
    const uint64_t least =
      _isPeerByKey(req.originId) ? 1 : std::max<uint64_t>(fee, 1);
    const uint8_t tooLittle = req.budget < least ? CES_ERROR_INSUFFICIENT_PAYMENT
                                                 : CES_ERROR_INSUFFICIENT_BALANCE;

    // SINK: if `dest` is an entity we host (a compute program or this server),
    // the gossip is terminal. Drain the sender and credit `dest`'s account here,
    // no fan-out. Reply paid == skim so the sender mirrors only the toll (leg 1);
    // the delivered remainder has no leg 1. Deduped by msgId so a retransmit
    // re-acks without re-draining. A typed-broadcast dest (128 leading zero bits)
    // is never a sink -> skip straight to the broadcast fan-out below.
    if (gossipDestIsSinkablePubkey(req.dest)) {
      HashPrefix destPfx = Account::getMapKey(req.dest);
      auto sit = localSinkKeys_.find(destPfx);
      if (sit != localSinkKeys_.end() && sit->second.first == req.dest) {
        auto seen = gossipSeen_.get(mid);
        if (seen.has_value()) {
          reply(CES_OK, seen->sender == senderPfx ? seen->paid : 0);
          return;
        }
        uint64_t senderReserve = 0;
        {
          ActiveAccount s = accounts_.get(senderPfx);
          if (s.exists() && s.data().getKey(senderPfx) == req.originId &&
              s.balance() > 0)
            senderReserve = static_cast<uint64_t>(s.balance());
        }
        uint64_t collectable = std::min<uint64_t>(req.budget, senderReserve);
        if (collectable < least) {
          // Unpaid: dropped and not recorded, as on the relay path below.
          reply(tooLittle, 0);
          return;
        }
        const uint64_t skim = std::min(fee, collectable);
        uint64_t delivered = collectable - skim;
        if (delivered > static_cast<uint64_t>(BALANCE_MAX))
          delivered = static_cast<uint64_t>(BALANCE_MAX);
        {
          ActiveAccount s = accounts_.get(senderPfx);
          if (s.exists()) s.debit(collectable);   // leg 2
        }
        bool toSelf = (req.dest == serverKeyPair_.getPublicKeyAsHash());
        if (!toSelf && delivered > 0) {
          ActiveAccount d = accounts_.get(destPfx);
          if (d.exists() && d.data().getKey(destPfx) == req.dest)
            d.credit(delivered);
          else
            accounts_.createAccount(
              destPfx, Account(req.dest, static_cast<int64_t>(delivered), 0));
        }
        // toSelf: nothing credited, the delivered amount burns
        gossipSinkCount_.fetch_add(1, std::memory_order_relaxed);
        LOGDEBUG << "gossip sink" << SVAR(minx::hashToString(req.dest))
                << VAR(collectable) << VAR(skim) << VAR(delivered)
                << VAR(toSelf);
        gossipSeen_.put(mid, GossipCharge{senderPfx, skim});
        recordDedup(sigHash);
        deliverGossipLocal(req.originId, req.msgId, req.dest, req.msg);
        reply(CES_OK, skim);  // leg 1: sender mirrors only our skim
        return;
      }
    }

    auto seen = gossipSeen_.get(mid);
    if (seen.has_value()) {
      // Duplicate. Re-ack the SAME amount only to the peer we actually charged
      // (so a retry from it completes leg 1 exactly once); a cycle copy from
      // any other peer was never charged -> ack 0. Never re-charge/re-forward.
      reply(CES_OK, seen->sender == senderPfx ? seen->paid : 0);
      LOGTRACE << "gossip dup" << SVAR(minx::hashToString(req.msgId));
      return;
    }

    // First sight: collect what the sender authorized and holds (leg 2), skim,
    // plan the fan-out, charge skim + what we push, ack the charge (leg 1),
    // deliver, dispatch.
    uint64_t senderReserve = 0;
    {
      ActiveAccount s = accounts_.get(senderPfx);
      if (s.exists() && s.data().getKey(senderPfx) == req.originId &&
          s.balance() > 0)
        senderReserve = static_cast<uint64_t>(s.balance());
    }
    uint64_t collectable = std::min<uint64_t>(req.budget, senderReserve);
    if (collectable < least) {
      // Not recorded: another peer can still bring a paid copy of this message.
      reply(tooLittle, 0);
      return;
    }
    const uint64_t skim = std::min(fee, collectable);
    uint64_t forwardable = collectable - skim;
    FanoutPlan plan = computeGossipFanout(forwardable, req.originId);
    uint64_t charge = skim + plan.fanned;
    {
      ActiveAccount s = accounts_.get(senderPfx);
      if (s.exists()) s.debit(charge);          // leg 2
    }
    gossipSeen_.put(mid, GossipCharge{senderPfx, charge});
    recordDedup(sigHash);
    gossipRecvCount_.fetch_add(1, std::memory_order_relaxed);
    reply(CES_OK, charge);                       // leg 1
    LOGDEBUG << "gossip recv" << SVAR(minx::hashToString(req.msgId))
            << VAR(collectable) << VAR(skim) << VAR(plan.fanned) << VAR(charge);
    deliverGossipLocal(req.originId, req.msgId, req.dest, req.msg);
    dispatchGossipFanout(req.authorId, req.msgId, req.dest, req.msg, plan);
  });
}

uint64_t CesServer::originateGossip(const ces::Bytes& msg, uint64_t budget,
                                   const Hash& dest, uint64_t paid) {
  // Author a gossip: msgId from author+time+msg, seed it seen so a loop-back
  // dedups, then fan out.
  Hash authorId = serverKeyPair_.getPublicKeyAsHash();
  uint64_t t = getMicrosSinceEpoch();
  ces::Bytes seed;
  seed.insert(seed.end(), authorId.begin(), authorId.end());
  for (int i = 0; i < 8; ++i)
    seed.push_back(static_cast<uint8_t>((t >> (i * 8)) & 0xff));
  seed.insert(seed.end(), msg.begin(), msg.end());
  Hash msgId = sha256(seed.data(), seed.size());

  gossipSeen_.put(Account::getMapKey(msgId), GossipCharge{});
  // This server hosts `dest`, so it is the sink, as in handleGossip. No peer
  // gets the gossip.
  if (gossipDestIsSinkablePubkey(dest)) {
    const bool sunk = logicSync([&]() {
      auto sit = localSinkKeys_.find(Account::getMapKey(dest));
      if (sit == localSinkKeys_.end() || sit->second.first != dest) return false;
      if (paid > 0 && dest != authorId)   // for this server itself it burns
        _brrInner(dest, static_cast<int64_t>(
          std::min<uint64_t>(paid, static_cast<uint64_t>(BALANCE_MAX))));
      gossipSinkCount_.fetch_add(1, std::memory_order_relaxed);
      return true;
    });
    if (sunk) {
      deliverGossipLocal(authorId, msgId, dest, msg);
      return budget;
    }
  }
  // Plan synchronously so the caller gets `fanned` (to refund the remainder).
  // Self-deliver, then dispatch on logicStrand_ (settlementClients_ is
  // strand-only). The author pays nothing to itself; the fan-out spends this
  // server's reserves at peers.
  FanoutPlan plan = computeGossipFanout(budget, /*excludeKey=*/Hash{});
  LOGDEBUG << "gossip originate" << SVAR(minx::hashToString(msgId))
          << VAR(budget) << VAR(plan.fanned);
  deliverGossipLocal(authorId, msgId, dest, msg);
  postLogic([this, authorId, msgId, dest, msg, plan]() {
    dispatchGossipFanout(authorId, msgId, dest, msg, plan);
  });
  return plan.fanned;
}

void CesServer::deliverGossipLocal(const Hash& sender, const Hash& msgId,
                                   const Hash& dest, const ces::Bytes& msg) {
  // The compute instance map lives on rpcTaskIO_; hop onto it. Copy the bytes
  // into a shared_ptr the closure owns. No-op when the rpc port (and thus
  // compute) is off.
  auto io = _rpcTaskIOExecutor();
  if (!io) return;
  auto m = std::make_shared<ces::Bytes>(msg);
  boost::asio::post(io, [this, sender, msgId, dest, m]() {
    if (computeHandler_)
      computeHandler_->deliverGossip(sender, msgId, dest, m->data(), m->size());
  });
}

CesClientAsync* CesServer::getOrCreateSettlementClient(
    const std::string& address, const minx::Hash& peerKey) {
  try {
    // Prefer the endpoint the peer miner already resolved off-strand. A
    // cross-transfer only reaches here for a `reachable` peer, and the miner
    // sets reachability and resolvedEndpoint together, so this avoids a blocking
    // getaddrinfo on the logic strand (the ledger heartbeat). The peer file keeps
    // the endpoint with the reachability, so this holds after a restart too.
    boost::asio::ip::udp::endpoint ep;
    bool haveEp = false;
    {
      std::lock_guard lock(peerTableMutex_);
      for (const auto& p : peerTable_) {
        if (p.ckey == peerKey && p.resolvedEndpointValid) {
          ep = p.resolvedEndpoint;
          haveEp = true;
          break;
        }
      }
    }
    if (auto it = settlementClients_.find(peerKey);
        it != settlementClients_.end()) {
      // The miner resolves the address again at each pass, so a peer that
      // moved gets its settlements at the new place.
      if (haveEp) it->second->setEndpoint(ep);
      return it->second.get();
    }
    if (!haveEp) {
      LOGDEBUG << "settlement: the peer has no endpoint yet" << SVAR(address);
      return nullptr;
    }
    dropUnusedSettlementClients();
    auto client = std::make_unique<CesClientAsync>(
      settlementIO_, ep, serverKeyPair_, peerKey);
    auto* ptr = client.get();
    settlementClients_[peerKey] = std::move(client);
    return ptr;
  } catch (std::exception& e) {
    LOGWARNING << "getOrCreateSettlementClient: " << e.what()
               << VAR(address);
    return nullptr;
  }
}

void CesServer::dropUnusedSettlementClients() {
  std::set<minx::Hash> live;
  {
    std::lock_guard lock(peerTableMutex_);
    for (const auto& p : peerTable_) live.insert(p.ckey);
  }
  for (auto it = settlementClients_.begin(); it != settlementClients_.end();) {
    const bool keep =
      live.count(it->first) ||
      (!it->second->idle() && settlementClients_.size() < maxInmemPeers());
    if (keep) {
      ++it;
      continue;
    }
    std::shared_ptr<CesClientAsync> old(std::move(it->second));
    it = settlementClients_.erase(it);
    // close() belongs to the settlement thread. The handlers that it ends come
    // before the second task, which holds the last reference.
    boost::asio::post(settlementIO_, [this, old]() {
      old->close();
      boost::asio::post(settlementIO_, [old]() {});
    });
  }
}

size_t CesServer::_settlementClientCount(bool busyOnly) {
  return logicSync([this, busyOnly]() -> size_t {
    return std::count_if(settlementClients_.begin(), settlementClients_.end(),
                         [&](const auto& c) { return !busyOnly || !c.second->idle(); });
  });
}

// =============================================================================
// Peer Table
// =============================================================================

// Split "host:port" (and "[ipv6]:port") on the last colon into host + port. False
// if there is no port. No-throw, for comparing address representations.
static bool splitHostPort(const std::string& a,
                          std::string& host, std::string& port) {
  auto pos = a.find_last_of(':');
  if (pos == std::string::npos || pos == 0 || pos + 1 >= a.size()) return false;
  host = a.substr(0, pos);
  port = a.substr(pos + 1);
  if (host.size() >= 2 && host.front() == '[' && host.back() == ']')
    host = host.substr(1, host.size() - 2);
  return !host.empty();
}

void CesServer::upsertPeer(const minx::Hash& ckey, const std::string& address,
                            uint64_t inboundCredit, bool payback) {
  // NOTE: this runs on the logic strand (incomingProveWork posts here with an
  // UNTRUSTED appData["server"] address). Do NOT resolve DNS here — a blocking
  // getaddrinfo on a hostile hostname would stall the whole ledger thread.
  // resolvedIP is populated off-strand by the peer miner when it probes the
  // peer (which already resolves declaredAddress, and is cost-gated to the
  // top peers by inbound PoW).
  if (!address.empty() && !Resolver::isHostPort(address)) {
    LOGDEBUG << "peer address rejected (not host:port)" << SVAR(address);
    return;
  }
  // A proof of work can name any key, also ours. The work that the miner pays
  // back to us would then count as new inbound work, without end.
  if (inboundCredit > 0 && ckey == serverKeyPair_.getPublicKeyAsHash()) return;
  std::lock_guard lock(peerTableMutex_);
  for (auto& p : peerTable_) {
    if (p.ckey == ckey) {
      // Banned: refuse to re-add or upgrade until the ban expires, so neither the
      // peer maintenance nor an extension can resurrect a grief-banned peer.
      if (p.bannedUntil != 0 && minx::getSecsSinceEpoch() < p.bannedUntil) return;
      // Address-claim policy. An UNVERIFIED entry's address is up for grabs:
      // whatever PoW spoke last wins (unverified claims brawl to the death, and
      // none is trusted while they do). But a VERIFIED address is STICKY — an
      // inbound PoW (inboundCredit > 0) carries no proof of identity, so it must
      // never move a binding we paid a signed server-info to confirm. That is
      // the whole anti-takeover rule: you cannot re-point a known server key with
      // unsigned work. Operator/discovery updates (inboundCredit == 0) stay
      // authoritative. On any real address change, reset the probe state so the
      // newcomer is re-checked — and re-verified — from scratch.
      bool fromInbound = (inboundCredit > 0);
      bool mayWrite = !address.empty() &&
                      (!fromInbound || (!p.verified && !p.pinned));
      // A peer re-added under a different address representation (a hostname vs the
      // IP it resolves to) is not a real change: keep the binding so a re-add never
      // resets/re-verifies a settled entry. Resolution stays off-strand (resolvedIP
      // is set by the miner); compare the incoming host to it on the same port.
      bool addrChanged = p.declaredAddress != address;
      if (addrChanged && !p.resolvedIP.is_unspecified()) {
        std::string nh, np, dh, dp;
        if (splitHostPort(address, nh, np) &&
            splitHostPort(p.declaredAddress, dh, dp) &&
            nh == p.resolvedIP.to_string() && np == dp)
          addrChanged = false;
      }
      if (mayWrite && addrChanged) {
        p.declaredAddress = address;
        p.verified = false;
        p.reachable = false;
        p.lastCheckTime = 0;
        p.resolvedIP = boost::asio::ip::address();   // it belongs to the old address
      }
      p.totalInboundPoW += inboundCredit;
      if (payback) p.inboundPayback += inboundCredit;
      if (inboundCredit > 0) p.lastInboundTime = minx::getSecsSinceEpoch();
      return;
    }
  }
  // New entry. Bound the in-memory table so sustained inbound PoW from many
  // distinct keys can't grow it without limit between restarts (persistence and
  // the miner already keep only the top MAX_PERSISTED_PEERS). Operator/server
  // adds pass inboundCredit == 0 (configured peers, outbound adds, reachability
  // probes) and are always admitted; only the untrusted inbound-discovery path
  // (inboundCredit > 0) is capped. When full, make room by evicting the weakest
  // non-outbound resident (lowest accumulated inbound PoW) — NOT by refusing the
  // newcomer: a fresh peer always arrives with just one solution's credit, so
  // comparing that against residents' accumulated PoW would lock every new peer
  // out forever. Outbound (operator-pinned) peers are never evicted; if every
  // slot is one, drop the newcomer.
  if (inboundCredit > 0 && peerTable_.size() >= maxInmemPeers()) {
    const uint64_t nowSecs = minx::getSecsSinceEpoch();
    auto victim = peerTable_.end();
    for (auto it = peerTable_.begin(); it != peerTable_.end(); ++it) {
      if (it->outbound) continue;
      // Never evict an active ban: the tombstone must outlive the newcomer, or the
      // banned peer would be silently re-admitted.
      if (it->bannedUntil != 0 && nowSecs < it->bannedUntil) continue;
      if (victim == peerTable_.end() ||
          it->totalInboundPoW < victim->totalInboundPoW)
        victim = it;
    }
    if (victim == peerTable_.end())
      return;  // every slot is outbound-pinned or an active ban
    peerTable_.erase(victim);
  }
  PeerEntry pe;
  pe.ckey = ckey;
  pe.declaredAddress = address;
  pe.totalInboundPoW = inboundCredit;
  if (payback) pe.inboundPayback = inboundCredit;
  if (inboundCredit > 0) pe.lastInboundTime = minx::getSecsSinceEpoch();
  peerTable_.push_back(pe);
}

void CesServer::_markPeerReachable(const minx::Hash& ckey,
                                   const std::string& address) {
  upsertPeer(ckey, address, 0, false);
  const auto ep = Resolver::resolveUdp(address);   // on this thread, as a probe does
  std::lock_guard lock(peerTableMutex_);
  for (auto& p : peerTable_) {
    if (p.ckey == ckey) {
      p.resolvedEndpoint = ep;
      p.resolvedEndpointValid = true;
      p.reachable = true;
      p.outbound = true;
      return;
    }
  }
}

bool CesServer::_isPeerReachable(const minx::Hash& ckey) {
  std::lock_guard lock(peerTableMutex_);
  for (auto& p : peerTable_) {
    if (p.ckey == ckey) return p.reachable;
  }
  return false;
}

void CesServer::moveReserve(const minx::Hash& peerKey, int64_t delta) {
  std::lock_guard lock(peerTableMutex_);
  for (auto& p : peerTable_)
    if (p.ckey == peerKey && p.ourBalanceThere >= 0)
      p.ourBalanceThere = std::max<int64_t>(p.ourBalanceThere + delta, 0);
}

uint8_t CesServer::findSettlementPeer(const std::string& address, uint64_t amount,
                                      minx::Hash& outKey,
                                      const std::map<minx::Hash, uint64_t>& taken) {
  std::lock_guard lock(peerTableMutex_);
  const PeerEntry* peer = nullptr;
  for (const auto& p : peerTable_)
    if (p.reachable && p.declaredAddress == address &&
        (!peer || (p.pinned && !peer->pinned)))
      peer = &p;
  if (!peer) return CES_ERROR_UNKNOWN_PEER;
  outKey = peer->ckey;
  const auto it = taken.find(peer->ckey);
  // Else the peer would refuse the settlement, and the credits would stay in its
  // vostro here.
  return peer->settles && reserveCovers(*peer, amount, it == taken.end() ? 0 : it->second)
           ? CES_OK
           : CES_ERROR_QUEUE_FULL;
}

bool CesServer::_isPeerByKey(const minx::Hash& ckey) {
  std::lock_guard lock(peerTableMutex_);
  for (const auto& p : peerTable_) {
    if (p.ckey == ckey)
      // A banned peer is not a peer: the bind gate rejects it. An entry that
      // only an inbound PoW made (its sender chose the key) is not one either.
      return (p.outbound || p.verified) &&
             !(p.bannedUntil != 0 && minx::getSecsSinceEpoch() < p.bannedUntil);
  }
  return false;
}

bool CesServer::_isPeerElsewhere(const minx::Hash& ckey,
                                 const boost::asio::ip::udp::endpoint& ep) {
  std::lock_guard lock(peerTableMutex_);
  for (const auto& p : peerTable_)
    if (getHashPrefix(p.ckey) == getHashPrefix(ckey) &&
        p.resolvedEndpointValid && p.resolvedEndpoint != ep)
      return true;
  return false;
}

std::vector<PeerLinkTarget> CesServer::_peerLinkTargets() {
  std::vector<PeerLinkTarget> out;
  std::lock_guard lock(peerTableMutex_);
  out.reserve(peerTable_.size());
  for (const auto& p : peerTable_) {
    if (p.bannedUntil != 0 && minx::getSecsSinceEpoch() < p.bannedUntil) continue;
    if (!p.outbound && !p.verified) continue;
    PeerLinkTarget t;
    t.ckey = p.ckey;
    // The peer miner clears `reachable` when the main port of the peer does
    // not answer a probe. We do not dial such a peer. A link with it stays: it
    // proves that the peer is there, and its keepalive ends a dead one.
    t.dialable =
      p.reachable && (p.rpcPort != 0) && !p.resolvedIP.is_unspecified();
    if (t.dialable) {
      // The rpc RUDP socket is IPv6 dual-stack (v6_only=false), so it reports a
      // v4 peer's address in v4-mapped form (::ffff:a.b.c.d). Dial a v4 peer
      // under that mapped form, else the outbound channel is keyed by the bare
      // v4 address while the acceptor's bind reply arrives as ::ffff:..., the
      // keys never match, and the handshake stalls (SYN delivered, reply lost).
      auto ip = p.resolvedIP;
      if (ip.is_v4())
        ip = boost::asio::ip::make_address_v6(boost::asio::ip::v4_mapped,
                                              ip.to_v4());
      t.endpoint = minx::SockAddr(ip, p.rpcPort);
    }
    out.push_back(t);
  }
  return out;
}

bool CesServer::channelAlive(const L2CallerChannel& c) const {
  return c.token != 0 && rpcRudp_ &&
         rpcRudp_->sessionToken(c.peer, c.channelId) == c.token;
}

void CesServer::cesplexChannelClosed(const minx::SockAddr& peer, uint32_t channelId) {
  if (computeHandler_) computeHandler_->callerGone(peer, channelId);
  // After this close, because the end of another connection calls into the Rudp.
  boost::asio::post(rpcTaskIO_, [this, peer, channelId] {
    if (luaHandler_) luaHandler_->channelEnded(peer, channelId);
  });
}

bool CesServer::cesplexChannelMetered(const std::string& proto) {
  // POSSIBLE TODO: this keys off the proto NAME, not the handler identity. If
  // builtin:peer is ever wired at a non-standard proto name, its channel would
  // be metered. Keying off "is this the peerHandler_ instance" would be robust.
  return proto != ces::CES_PEER_PROTO;
}

void CesServer::_testAddPeerWithRpc(const minx::Hash& ckey,
                                    const std::string& declaredAddr,
                                    const boost::asio::ip::address& ip,
                                    uint16_t rpcPort, bool outbound) {
  uint16_t mainPort = rpcPort;
  if (auto colon = declaredAddr.rfind(':'); colon != std::string::npos) {
    try {
      unsigned long port = std::stoul(declaredAddr.substr(colon + 1));
      if (port > 0 && port <= 65535) mainPort = static_cast<uint16_t>(port);
    } catch (...) {}
  }
  std::lock_guard lock(peerTableMutex_);
  for (auto& p : peerTable_) {
    if (p.ckey == ckey) {
      p.declaredAddress = declaredAddr;
      p.resolvedIP = ip;
      p.resolvedEndpoint = minx::SockAddr(ip, mainPort);
      p.resolvedEndpointValid = true;
      p.rpcPort = rpcPort;
      p.reachable = true;
      p.outbound = outbound;
      return;
    }
  }
  PeerEntry pe;
  pe.ckey = ckey;
  pe.declaredAddress = declaredAddr;
  pe.resolvedIP = ip;
  pe.resolvedEndpoint = minx::SockAddr(ip, mainPort);
  pe.resolvedEndpointValid = true;
  pe.rpcPort = rpcPort;
  pe.reachable = true;
  pe.outbound = outbound;
  peerTable_.push_back(pe);
}

void CesServer::_testCompletePeering(const minx::Hash& ckey, int64_t reserve,
                                     uint64_t inboundPoW) {
  std::lock_guard lock(peerTableMutex_);
  for (auto& p : peerTable_) {
    if (p.ckey == ckey) {
      p.verified = true;
      p.reachable = true;
      p.ourBalanceThere = std::max(p.ourBalanceThere, reserve);
      if (p.totalInboundPoW < inboundPoW) p.totalInboundPoW = inboundPoW;
      return;
    }
  }
}

void CesServer::_mountCesPlexHandler(const std::string& proto,
                                     CesPlexHandler* handler) {
  if (!cesplex_) return;
  runSync(rpcTaskIO_.get_executor(),
          [&]() { cesplex_->mount(proto, handler); });
}

// =============================================================================
// Dashboard / admin surface
// =============================================================================

CesServer::AdminStats CesServer::_adminStats() {
  return logicSync([&]() {
    AdminStats s;
    s.circulating = circulatingCredits();
    s.accounts = accounts_->getObjects().size();
    s.assets = assets_->getObjects().size();
    s.aliases = aliases_->getObjects().size();
    s.txCount = txCount_.load();
    return s;
  });
}

std::vector<int64_t> CesServer::_peerVostroBalances(
    const std::vector<minx::Hash>& keys) {
  return logicSync([&]() {
    std::vector<int64_t> out;
    out.reserve(keys.size());
    for (const auto& k : keys) {
      ActiveAccount acc = accounts_.get(Account::getMapKey(k));
      out.push_back(acc.exists() ? acc.data().getBalance() : 0);
    }
    return out;
  });
}

CesServer::AdminAccount CesServer::_adminQueryAccount(
    const minx::Hash& accountKey) {
  return logicSync([&]() {
    AdminAccount a;
    ActiveAccount acc = accounts_.get(Account::getMapKey(accountKey));
    if (acc.exists()) {
      const Account& d = acc.data();
      // The map is keyed by the 8-byte prefix only; confirm the full 32-byte
      // identity by matching the stored 24-byte keyTail. A mismatch means a
      // DIFFERENT account occupies this prefix (collision), not the one asked
      // for — so the queried account does not exist.
      if (d.getKeyTail() == getHashTail(accountKey)) {
        a.exists = true;
        a.balance = d.getBalance();
        a.nonce = d.getNonce();
        a.lastXferDest = d.getLastXferDest();
        a.lastXferAmount = d.getLastXferAmount();
        a.lastXferTime = d.getLastXferTime();
      } else {
        a.prefixTaken = true;
      }
    }
    return a;
  });
}

CesServer::AdminAsset CesServer::_adminQueryAsset(const minx::Hash& assetId) {
  return logicSync([&]() {
    AdminAsset a;
    ActiveAsset as = assets_.get(assetId);
    if (as.exists()) {
      a.exists = true;
      a.owner = as.getOwnerId();
      a.balance = as.getBalance();
      a.price = as.getPrice();
      a.content = as.getContent();
    }
    return a;
  });
}

CesServer::FileStat CesServer::_fileStat(const std::string& path) {
  FileStat out;
  // The file handler must be mounted. The cap is not the switch: at 0 the /s/
  // zone is still served. The BOUND rpc port says that the IO thread runs
  // (cfg_.rpcPort may be 0 under auto-port).
  if (!fileHandler_ || _rpcBoundPort() == 0) return out;
  out.enabled = true;
  FileExecReq req;
  req.verb = 0x04;  // kVerbStat — public, no signer/owner required
  req.name = path;
  auto pr = std::make_shared<std::promise<FileExecResp>>();
  auto fut = pr->get_future();
  // FileHandler::exec runs the verb body (sidecar read-modify-write + lazy rent)
  // on the CALLER thread; only the callback is posted to the executor. Run the
  // whole call on rpcTaskIO so it stays serialized with the handler's other
  // verbs instead of racing them from this web thread, then block on the future.
  // A throw in the verb body reaches this caller, so it does not wait for ever.
  boost::asio::post(_rpcTaskIOExecutor(), [this, &req, pr]() {
    try {
      if (!fileHandler_) {
        FileExecResp r; r.status = CES_ERROR_DISABLED; pr->set_value(std::move(r));
        return;
      }
      fileHandler_->exec(req, [pr](FileExecResp r) { pr->set_value(std::move(r)); },
                         _rpcTaskIOExecutor());
    } catch (...) {
      try { pr->set_exception(std::current_exception()); }
      catch (const std::future_error&) {}   // the callback already answered
    }
  });
  FileExecResp r = fut.get();
  if (r.status == CES_OK) {
    out.found = true;
    out.ownerPubkey = r.ownerPubkey;
    out.fileBalance = r.fileBalance;
    out.size = r.size;
    out.pricePerKb = r.pricePerKb;
    out.createdUs = r.createdUs;
    out.modifiedUs = r.modifiedUs;
  }
  return out;
}

std::vector<CesServer::PeerInfo> CesServer::_peerSnapshot() {
  std::vector<PeerInfo> out;
  std::lock_guard lock(peerTableMutex_);
  out.reserve(peerTable_.size());
  for (const auto& p : peerTable_) {
    PeerInfo pi;
    pi.ckey = p.ckey;
    pi.declaredAddress = p.declaredAddress;
    if (!p.resolvedIP.is_unspecified())
      pi.resolvedIP = p.resolvedIP.to_string();
    pi.outbound = p.outbound;
    pi.inbound = (p.totalInboundPoW > 0);
    pi.reachable = p.reachable;
    pi.verified = p.verified;
    pi.ourBalanceThere = p.ourBalanceThere;
    pi.totalInboundPoW = p.totalInboundPoW;
    pi.totalOutboundPoW = p.totalOutboundPoW;
    pi.lastInboundTime = p.lastInboundTime;
    pi.lastCheckTime = p.lastCheckTime;
    pi.pingFailures = p.pingFailures;
    pi.rpcPort = p.rpcPort;
    pi.grief = p.grief;
    pi.bannedUntil = p.bannedUntil;
    out.push_back(std::move(pi));
  }
  return out;
}

bool CesServer::_addOutboundPeer(const minx::Hash& ckey,
                                 const std::string& address, bool pinned) {
  // An extension has the key and the address from an answer that nobody signed. It does
  // not move a peer that proved its key and still answers.
  bool proven = false;
  if (!pinned) {
    std::lock_guard lock(peerTableMutex_);
    for (const auto& p : peerTable_)
      if (p.ckey == ckey) proven = p.verified && p.reachable;
  }
  if (!proven) upsertPeer(ckey, address, 0, false);  // locks peerTableMutex_ internally
  bool added = false;
  {
    std::lock_guard lock(peerTableMutex_);
    for (auto& p : peerTable_) {
      if (p.ckey == ckey) {
        if (p.bannedUntil != 0 && minx::getSecsSinceEpoch() < p.bannedUntil) break;
        p.outbound = true;
        if (pinned) p.pinned = true;
        added = true;
        break;
      }
    }
  }
  if (!added) return false;
  // Persist now so a dashboard-added peer survives restart even if the
  // miner (which also persists each cycle) hasn't ticked yet.
  savePeerData();
  LOGINFO << "peer added via admin" << SVAR(address);
  // Start the probe/mine thread if it wasn't running — so the new peer gets
  // its reachability checked right away, even at target 0.
  ensurePeerMinerStarted();
  return true;
}

bool CesServer::_removePeer(const minx::Hash& ckey) {
  bool removed = false;
  {
    std::lock_guard lock(peerTableMutex_);
    auto it = std::remove_if(peerTable_.begin(), peerTable_.end(),
      [&](const PeerEntry& p) { return p.ckey == ckey; });
    if (it != peerTable_.end()) {
      peerTable_.erase(it, peerTable_.end());
      removed = true;
    }
  }
  if (removed) {
    savePeerData();
    LOGINFO << "peer removed via admin" << SVAR(minx::hashToString(ckey));
  }
  return removed;
}

void CesServer::_setPeerRefused(const minx::Hash& ckey, bool refused) {
  std::lock_guard lock(peerTableMutex_);
  if (refused) refusedPeers_.insert(ckey);
  else refusedPeers_.erase(ckey);
}

bool CesServer::_isPeerRefused(const minx::Hash& ckey) {
  std::lock_guard lock(peerTableMutex_);
  return refusedPeers_.count(ckey) > 0;
}

uint32_t CesServer::griefPeer(const minx::Hash& ckey, uint32_t amount) {
  if (amount == 0) amount = 1;
  uint32_t result = 0;
  bool banned = false;
  {
    std::lock_guard lock(peerTableMutex_);
    for (auto& p : peerTable_) {
      if (p.ckey != ckey) continue;
      uint64_t now = minx::getSecsSinceEpoch();
      if (p.bannedUntil != 0 && now >= p.bannedUntil) { p.grief = 0; p.bannedUntil = 0; }
      p.grief += amount;
      p.lastDecayTime = now;   // a fresh offense restarts the decay clock
      if (cfg_.peerGriefBanThreshold != 0 && p.grief >= cfg_.peerGriefBanThreshold &&
          p.bannedUntil == 0) {
        p.bannedUntil = now + cfg_.peerBanSecs;
        banned = true;
      }
      result = p.grief;
      break;
    }
  }
  if (banned) {
    savePeerData();
    LOGINFO << "peer banned for grief" << SVAR(minx::hashToString(ckey));
  }
  return result;
}

void CesServer::banPeer(const minx::Hash& ckey) {
  // Conclusive evidence (an extension is certain, e.g. two signed votes of the peer that
  // contradict each other): ban immediately, not via the accumulating counter. The
  // ban is enforced and lifted exactly like a grief ban (hidden from ces.peers(),
  // refused at bind, not dialed, removed when it expires).
  bool banned = false;
  {
    std::lock_guard lock(peerTableMutex_);
    for (auto& p : peerTable_) {
      if (p.ckey != ckey) continue;
      // A ban that is over counts as none. Its entry stays here until the next
      // round of the peer miner.
      const uint64_t now = minx::getSecsSinceEpoch();
      if (now >= p.bannedUntil) {
        p.bannedUntil = now + cfg_.peerBanSecs;
        banned = true;
      }
      break;
    }
  }
  if (banned) {
    savePeerData();
    LOGINFO << "peer banned (conclusive)" << SVAR(minx::hashToString(ckey));
  }
}

Signature CesServer::serverSign(const uint8_t* data, size_t len) {
  static constexpr char kAttestTag[] = "CES_EXT_ATTEST_V1";
  constexpr size_t tagLen = sizeof(kAttestTag) - 1;
  std::vector<uint8_t> buf;
  buf.reserve(tagLen + len);
  buf.insert(buf.end(), kAttestTag, kAttestTag + tagLen);
  buf.insert(buf.end(), data, data + len);
  minx::Hash digest = sha256(buf.data(), buf.size());
  return serverKeyPair_.signData(std::span<const uint8_t>(digest.data(), digest.size()));
}

void CesServer::_setPeerTarget(uint64_t target) {
  peerTarget_.store(target);
  LOGINFO << "peer target set via admin" << VAR(target);
  if (target > 0) ensurePeerMinerStarted();
}

void CesServer::_setMaxPeers(size_t n) {
  if (n < 1) n = 1;
  maxPeers_.store(n);
  LOGINFO << "max peers set via admin" << VAR(n);
}

CesServer::RemoteServerInfo CesServer::_inspectRemoteServer(
    const std::string& address, bool fetchPaidInfo) {
  RemoteServerInfo out;
  boost::asio::ip::udp::endpoint ep;
  try {
    ep = Resolver::resolveUdp(address);
  } catch (std::exception& e) {
    LOGDEBUG << "inspect: resolve failed" << SVAR(address) << SVAR(e.what());
    return out;
  }
  try {
    // No RandomX dataset — this is a handshake/query probe, not mining.
    CesClient client(ep, false);
    client.setKey(serverKeyPair_);
    client.start(0);
    // Snappy interactive probe: an unreachable host should fail fast (a few
    // seconds), not the default nested-retry handshake (tens of seconds).
    client.setTries(2);
    if (client.connect()) {
      out.reachable = true;
      out.serverKey = client.getServerKey();
      out.minDifficulty = client.getMinDifficulty();
      // The paid KV info needs a funded account on the peer; if we have
      // none the query just errors and entries stays empty.
      if (fetchPaidInfo) {
        std::vector<ServerInfoEntry> entries;
        if (client.queryServerInfo(entries) == CES_OK)
          out.entries = std::move(entries);
      }
      client.disconnect();
    }
    client.stop();
  } catch (std::exception& e) {
    LOGDEBUG << "inspect: client error" << SVAR(address) << SVAR(e.what());
  }
  return out;
}

CesServer::RemoteMineResult CesServer::_mineRemoteServer(
    const std::string& address, int count) {
  RemoteMineResult r;
  if (count < 1) count = 1;
  boost::asio::ip::udp::endpoint ep;
  try {
    ep = Resolver::resolveUdp(address);
  } catch (std::exception& e) {
    r.error = std::string("resolve: ") + e.what();
    return r;
  }
  try {
    // Cache-only RandomX: an occasional dashboard bootstrap mine doesn't
    // justify a fresh ~2 GB dataset (the server already holds one for
    // verification — a second would risk OOM). Slower per hash, but this is
    // a few solutions, not the continuous peer miner.
    CesClient client(ep, false);
    client.setKey(serverKeyPair_);
    client.start(0);
    if (!client.connect()) {
      r.error = "unreachable";
      client.stop();
      return r;
    }
    if (const unsigned wait = client.minutesUntilPoW(); wait > 0) {
      r.error = "the server started a short time ago, and takes no proof of work "
                "for about " + std::to_string(wait) + " more minutes";
      client.disconnect();
      client.stop();
      return r;
    }
    std::map<std::string, std::string> appData;
    appData["server"] = Resolver::fillPort(cfg_.serverName, boundPort_);
    for (int i = 0; i < count && ces::notInterrupted(); ++i) {
      // In windows, so that a stop does not wait for a solution.
      auto m = mineOnce(client, 1, appData, 1, nullptr, [](uint64_t) {}, 256);
      if (m.success) { r.ok = true; r.credit += m.credit; }
      else { r.status = m.status; break; }
    }
    client.disconnect();
    client.stop();
  } catch (std::exception& e) {
    r.error = e.what();
  }
  return r;
}

void CesServer::loadHelloFromFile() {
  auto path = (cfg_.dataDir / "hello.txt").string();
  std::error_code ec;
  if (!std::filesystem::exists(path, ec)) return;
  try {
    std::ifstream f(path, std::ios::binary);
    std::ostringstream ss;
    ss << f.rdbuf();
    std::lock_guard lock(helloMutex_);
    helloMessage_ = normalizeHello(ss.str());
    LOGINFO << "loaded hello banner" << VAR(helloMessage_.size());
  } catch (std::exception& e) {
    LOGWARNING << "failed to read hello.txt" << SVAR(e.what());
  }
}

std::string CesServer::_getHello() {
  std::lock_guard lock(helloMutex_);
  return helloMessage_;
}

std::string CesServer::_setHello(const std::string& raw) {
  std::string norm = normalizeHello(raw);
  auto path = (cfg_.dataDir / "hello.txt").string();
  try {
    replaceFile(path, norm);
  } catch (const std::exception& e) {
    LOGWARNING << "hello banner not saved" << SVAR(e.what());
  }
  {
    std::lock_guard lock(helloMutex_);
    helloMessage_ = norm;
  }
  LOGINFO << "hello banner set via admin" << VAR(norm.size());
  return norm;
}

std::string CesServer::_loadHelloFile(bool& existed) {
  auto path = (cfg_.dataDir / "hello.txt").string();
  std::error_code ec;
  existed = std::filesystem::exists(path, ec);
  if (!existed) return std::string();
  std::ifstream f(path, std::ios::binary);
  std::ostringstream ss;
  ss << f.rdbuf();
  return normalizeHello(ss.str());
}

bool CesServer::_setConfigKnob(const std::string& key, uint64_t value) {
  // Mutate on logicStrand_. Base fees (account/asset/tx/query/vm) are also read
  // there during charging, so they are race-free. The L2/net fee and cap fields
  // are read off-strand (meter, compute supervisor, file handler, dashboard), so
  // those reads formally race this write; being aligned word-size scalars they
  // can only read the old or new value, never a torn one, taking effect next
  // tick (benign in practice). The fully race-free form would publish the config
  // as an immutable shared_ptr<const CesConfig> snapshot (RCU) loaded atomically,
  // skipped here as the only writer is this rare operator action.
  bool ok = false;
  // Rent for the time until now is due at the old price. This charges through the
  // strand, so it runs before the task on it.
  if (key == "fee_file_rent" && fileHandler_)
    fileHandler_->settleRent(static_cast<int64_t>(value), _rpcTaskIOExecutor());
  logicSync([&]() {
    if      (key == "fee_account")  { cfg_.feeAccount = value; ok = true; }
    else if (key == "fee_asset")    { cfg_.feeAsset   = value; ok = true; }
    else if (key == "fee_tx")       { cfg_.feeTx      = value; ok = true; }
    else if (key == "fee_query")    { cfg_.feeQuery   = value; ok = true; }
    else if (key == "fee_vm_mult")  { cfg_.feeVmMult  = value; ok = true; }
    // L2 file-store fees (per byte-day / per KB), live per-op like the base fees.
    else if (key == "fee_file_rent")  { cfg_.feeFileRent  = static_cast<int64_t>(value); ok = true; }
    else if (key == "fee_file_write") { cfg_.feeFileWrite = static_cast<int64_t>(value); ok = true; }
    else if (key == "fee_file_read")  { cfg_.feeFileRead  = static_cast<int64_t>(value); ok = true; }
    // L2 compute fees, live on the supervisor tick. Keys are the TOML keys
    // verbatim (no token-dropping drift): the switch IS the config name.
    // A slot is never free: 0 gives the price of the constructor.
    else if (key == "fee_compute_slot_sec") {
      cfg_.feeComputeSlotSec = value ? static_cast<int64_t>(value)
        : std::max<int64_t>(1, static_cast<int64_t>(cfg_.feeAsset) / 86400);
      ok = true;
    }
    else if (key == "fee_compute_cpu_sec")      { cfg_.feeComputeCpuSec     = static_cast<int64_t>(value); ok = true; }
    else if (key == "fee_compute_rss_byte_day") { cfg_.feeComputeRssByteDay = static_cast<int64_t>(value); ok = true; }
    else if (key == "fee_compute_net_byte")     { cfg_.feeComputeNetByte    = static_cast<int64_t>(value); ok = true; }
    else if (key == "fee_bucket_byte_sec")      { cfg_.feeBucketByteSec     = static_cast<int64_t>(value); ok = true; }
    // ChannelMeter (net metering) rates, live on the meter tick. Floored to >= 1
    // to preserve the constructor invariant that feeNet* is never a literal 0 --
    // a runtime 0 would silently DISABLE the meter (the ctor's 0-sentinel
    // derivation only runs at startup, so it would not re-derive here). To get
    // the derived default back, restart; to go cheap, set 1.
    else if (key == "fee_net_kib_sent")      { cfg_.feeNetKiBSent      = value ? value : 1; ok = true; }
    else if (key == "fee_net_kib_received")  { cfg_.feeNetKiBReceived  = value ? value : 1; ok = true; }
    else if (key == "fee_net_channel_sec")   { cfg_.feeNetChannelSec   = value ? value : 1; ok = true; }
    else if (key == "fee_net_mem_byte_day")  { cfg_.feeNetMemByteDay   = value ? value : 1; ok = true; }
    // Feature caps: the value is read live (file GC / compute LAUNCH admission),
    // but the handler binds/unbinds only at boot, so the 0 boundary is frozen in
    // both directions — a feature off at boot can't be enabled live, and an
    // enabled one can't be zeroed live. The `current != 0 && value != 0` guard
    // enforces exactly that; crossing 0 needs a config edit + restart.
    else if (key == "file_store_max_bytes") {
      if (cfg_.cesFileStoreMaxBytes != 0 && value != 0) { cfg_.cesFileStoreMaxBytes = value; ok = true; }
    }
    else if (key == "compute_max_instances") {
      if (cfg_.computeMaxInstances != 0 && value != 0) { cfg_.computeMaxInstances = static_cast<uint32_t>(value); ok = true; }
    }
    else if (key == "fee_discount_enabled") {
      cfg_.feeDiscountEnabled = (value != 0); ok = true;
    }
    else if (key == "min_difficulty") {
      // The PoW floor is not swallowed on construction: minx_ reads its minDiff_
      // live on every solution (filterPoW), and cfg_.minDiff is read live when we
      // advertise server-info, so updating both here takes effect immediately. We
      // only gate the main minting port; rpcMinx_ has no minting floor.
      if (value >= 1 && value <= static_cast<uint64_t>(MAX_POW_DIFFICULTY)) {
        cfg_.minDiff = static_cast<uint8_t>(value);
        if (minx_) minx_->setMinimumDifficulty(cfg_.minDiff);
        ok = true;
      }
    }
    if (ok) { LOGINFO << "config knob set via admin" << SVAR(key) << VAR(value); }
  });
  if (ok && key == "file_store_max_bytes" && fileHandler_) fileHandler_->noteCapChange();
  return ok;
}

std::string CesServer::_exportConfig(std::string* errReason) {
  auto path = (cfg_.dataDir / "ces.toml").string();
  try {
    // A TOML basic string: quote it, and escape its quotes, backslashes and
    // control characters.
    auto q = [](const std::string& v) {
      std::string r = "\"";
      for (unsigned char c : v) {
        if (c == '"' || c == '\\') {
          r += '\\';
          r += static_cast<char>(c);
        } else if (c < 0x20 || c == 0x7f) {
          char buf[8];
          std::snprintf(buf, sizeof buf, "\\u%04x", c);
          r += buf;
        } else {
          r += static_cast<char>(c);
        }
      }
      return r + "\"";
    };
    std::ostringstream o;
    o << "# CES server config — exported live from the running server.\n"
      << "# Feed it back on the next boot with:  ces --config " << path << "\n"
      << "# The peers of the dashboard are in peerdata.toml and the hello banner is\n"
      << "# in hello.txt. Both load automatically and are NOT duplicated here.\n\n";

    // The live effective config, so a re-feed reproduces the running server
    // and set-vs-default is never ambiguous.
    // Every key is exactly the TOML/CLI name (the switch IS the config name —
    // no drift). Top-level scalars first; [table]s last (TOML scoping). Add new
    // CesConfig fields here when you add them, or the export silently rots.
    o << "log_level = " << q(cfg_.logLevel) << "\n";
    o << "data_dir = " << q(cfg_.dataDir.string()) << "\n";
    o << "port = " << boundPort_ << "\n";
    if (!cfg_.serverKeyFile.empty()) {
      o << "# The private key of the server stays in its own file.\n";
      o << "server_key_file = " << q(cfg_.serverKeyFile) << "\n";
    } else {
      o << "# server_key is the 32-byte private key (same identity on re-feed).\n";
      o << "server_key = \"" << minx::hashToString(cfg_.serverPrivKey) << "\"\n";
    }
    if (!cfg_.serverName.empty())
      o << "server_name = " << q(cfg_.serverName) << "\n";
    if (!cfg_.webGateway.empty())
      o << "web_gateway = " << q(cfg_.webGateway) << "\n";
    if (!cfg_.gatewayKeys.empty()) {
      o << "gateway_keys = [";
      for (size_t i = 0; i < cfg_.gatewayKeys.size(); ++i)
        o << (i ? ", " : "") << q(minx::hashToString(cfg_.gatewayKeys[i]));
      o << "]\n";
    }
    o << "min_difficulty = " << static_cast<int>(cfg_.minDiff) << "\n";
    o << "spend_slot_size = " << cfg_.spendSlotSize << "\n";
    o << "pow_delay = " << cfg_.powDelaySecs << "\n";
    o << "nonceless_delay = " << cfg_.noncelessDelaySecs << "\n";
    o << "threads = " << cfg_.taskThreads << "\n";
    o << "min_accounts = " << cfg_.minAcc << "\n";
    o << "max_accounts = " << cfg_.maxAcc << "\n";
    o << "min_assets = " << cfg_.minAsset << "\n";
    o << "max_assets = " << cfg_.maxAsset << "\n";
    o << "min_aliases = " << cfg_.minAlias << "\n";
    o << "max_aliases = " << cfg_.maxAlias << "\n";
    // A TOML integer is signed.
    o << "flush_value = "
      << std::min<uint64_t>(cfg_.flushValue, std::numeric_limits<int64_t>::max()) << "\n";
    o << "max_log_size_gb = "
      << (cfg_.maxLogBytes / (1024ULL * 1024 * 1024)) << "\n\n";

    o << "no_pow_engine = " << (cfg_.noPowEngine ? "true" : "false") << "\n";
    o << "cache_only_pow = " << (cfg_.cacheOnlyPow ? "true" : "false") << "\n\n";

    o << "# Base fees\n";
    o << "fee_account = " << cfg_.feeAccount << "\n";
    o << "fee_asset = " << cfg_.feeAsset << "\n";
    o << "fee_tx = " << cfg_.feeTx << "\n";
    o << "fee_query = " << cfg_.feeQuery << "\n";
    o << "fee_vm_mult = " << cfg_.feeVmMult << "\n";
    o << "fee_discount_enabled = "
      << (cfg_.feeDiscountEnabled ? "true" : "false") << "\n\n";

    o << "# L2 file-store fees\n";
    o << "fee_file_rent = "  << cfg_.feeFileRent  << "\n";
    o << "fee_file_write = " << cfg_.feeFileWrite << "\n";
    o << "fee_file_read = "  << cfg_.feeFileRead  << "\n\n";

    o << "# L2 compute fees\n";
    o << "fee_compute_slot_sec = "     << cfg_.feeComputeSlotSec    << "\n";
    o << "fee_compute_cpu_sec = "      << cfg_.feeComputeCpuSec     << "\n";
    o << "fee_compute_rss_byte_day = " << cfg_.feeComputeRssByteDay << "\n";
    o << "fee_compute_net_byte = "     << cfg_.feeComputeNetByte    << "\n";
    o << "fee_bucket_byte_sec = "      << cfg_.feeBucketByteSec     << "\n";
    o << "compute_payout_factor = "    << basisPointsText(cfg_.computePayoutFactorBp) << "\n\n";

    o << "# ChannelMeter net-metering rates (0 = derive a non-zero default, NOT free)\n";
    o << "fee_net_kib_sent = "      << cfg_.feeNetKiBSent      << "\n";
    o << "fee_net_kib_received = "  << cfg_.feeNetKiBReceived  << "\n";
    o << "fee_net_channel_sec = "   << cfg_.feeNetChannelSec   << "\n";
    o << "fee_net_mem_byte_day = "  << cfg_.feeNetMemByteDay   << "\n\n";

    o << "# Peering — peer_target is the LIVE runtime value (dashboard edits land here).\n";
    o << "peer_target = " << peerTarget_.load() << "\n";
    o << "peer_miner_interval = " << cfg_.peerMinerIntervalSecs << "\n";
    o << "peer_pow_inbound_reciprocation_bps = "
      << cfg_.peerPowInboundReciprocationBps << "\n";
    o << "max_peers = " << maxPeers_.load() << "\n";
    o << "max_peer_reserve_disturbance = "
      << cfg_.maxPeerReserveDisturbance << "\n";
    o << "gossip_fanout_degree = " << cfg_.gossipFanoutDegree << "\n\n";

    o << "# Interfaces\n";
    if (!cfg_.adminSocket.empty())
      o << "admin_socket = " << q(cfg_.adminSocket) << "\n";
    o << "web_port = " << cfg_.webPort << "\n";
    o << "web_bind = " << q(cfg_.webBind) << "\n";
    o << "web_allow_public = " << (cfg_.webAllowPublic ? "true" : "false") << "\n";
    o << "rpc_port = " << cfg_.rpcPort << "\n";
    o << "rpc_max_pending = "        << cfg_.rpcMaxPending        << "\n";
    o << "rpc_max_request_bytes = "  << cfg_.rpcMaxRequestBytes   << "\n";
    o << "rpc_max_response_bytes = " << cfg_.rpcMaxResponseBytes  << "\n";
    o << "rpc_response_timeout_ms = "<< cfg_.rpcResponseTimeoutMs << "\n";
    o << "rpc_rudp_bytes_per_second = " << cfg_.rpcRudpBytesPerSecond << "\n";
    o << "rpc_rudp_burst_bytes = "      << cfg_.rpcRudpBurstBytes     << "\n\n";

    o << "# File store / compute\n";
    o << "file_store_max_bytes = " << cfg_.cesFileStoreMaxBytes << "\n";
    if (!cfg_.cesFileStoreDir.empty())
      o << "file_store_dir = " << q(cfg_.cesFileStoreDir) << "\n";
    o << "compute_max_instances = " << cfg_.computeMaxInstances << "\n";
    o << "compute_port_base = " << cfg_.computePortBase << "\n";
    o << "compute_port_count = " << cfg_.computePortCount << "\n";
    o << "compute_process_mem_max = " << cfg_.computeProcessMemMax << "\n";
    o << "compute_client_pool_size = " << cfg_.computeClientPoolSize << "\n";
    if (!cfg_.cesComputeUser.empty())
      o << "compute_user = " << q(cfg_.cesComputeUser) << "\n";
    if (!cfg_.cesComputeWorkDir.empty())
      o << "compute_work_dir = " << q(cfg_.cesComputeWorkDir) << "\n";
    // A program that ces found by itself (next to its own binary, or by the bare
    // name) is not written, so that another version of ces finds its own.
    std::error_code exeEc;
    const auto exeDir =
      std::filesystem::read_symlink("/proc/self/exe", exeEc).parent_path();
    const auto binary = [&](const char* key, const std::string& path,
                            const char* name) {
      if (!path.empty() && path != name && path != (exeDir / name).string())
        o << key << " = " << q(path) << "\n";
    };
    binary("compute_child_binary", cfg_.cesComputeChildBinary, "cesluajitd");
    binary("compute_worker_binary", cfg_.cesComputeWorkerBinary, "cesluaworkerd");
    o << "compute_worker_count = " << cfg_.computeWorkerCount << "\n";
    o << "compute_micro_mem_max = " << cfg_.computeMicroMemMax << "\n";
    o << "compute_micro_quantum_ms = " << cfg_.computeMicroQuantumMs << "\n";
    o << "compute_mem_budget = " << cfg_.computeMemBudget << "\n";
    o << "compute_cpu_budget_pct = " << cfg_.computeCpuBudgetPct << "\n";
    if (!cfg_.cesExtensionsDir.empty())
      o << "extensions_dir = " << q(cfg_.cesExtensionsDir) << "\n";
    o << "ext_funding_per_day = " << extFundingPerDay() << "\n";
    o << "ext_local_budget = " << extLocalBudget() << "\n\n";

    o << "# builtin:think (the API key stays in its own file)\n";
    o << "think_base_url = " << q(cfg_.thinkBaseUrl) << "\n";
    o << "think_model = " << q(cfg_.thinkModel) << "\n";
    if (!cfg_.thinkApiKeyFile.empty())
      o << "think_api_key_file = " << q(cfg_.thinkApiKeyFile) << "\n";
    o << "think_reasoning = " << (cfg_.thinkReasoning ? "true" : "false") << "\n";
    if (!cfg_.thinkReasoningEffort.empty())
      o << "think_reasoning_effort = " << q(cfg_.thinkReasoningEffort) << "\n";
    o << "think_fee_in = " << cfg_.thinkFeeIn << "\n";
    o << "think_fee_cached_in = " << cfg_.thinkFeeCachedIn << "\n";
    o << "think_fee_out = " << cfg_.thinkFeeOut << "\n";
    o << "think_max_out_tokens = " << cfg_.thinkMaxOutTokens << "\n";
    o << "think_max_input_bytes = " << cfg_.thinkMaxInputBytes << "\n";
    o << "think_context_tokens = " << cfg_.thinkContextTokens << "\n";
    o << "think_timeout_secs = " << cfg_.thinkTimeoutSecs << "\n";
    o << "think_max_concurrent = " << cfg_.thinkMaxConcurrent << "\n";
    o << "think_subsidy_budget = " << cfg_.thinkSubsidyBudget << "\n";
    o << "think_subsidy_tau_secs = " << cfg_.thinkSubsidyTauSecs << "\n";
    o << "think_subsidy_floor_bp = " << cfg_.thinkSubsidyFloorBp << "\n\n";
#ifdef CES_MAIL
    o << "# builtin:mail\n";
    o << "mail_relay_host = " << q(cfg_.mailRelayHost) << "\n";
    o << "mail_relay_port = " << cfg_.mailRelayPort << "\n";
    o << "mail_from = " << q(cfg_.mailFrom) << "\n";
    o << "mail_user = " << q(cfg_.mailUser) << "\n";
    o << "mail_pass = " << q(cfg_.mailPass) << "\n";
    o << "mail_fee_per_mb = " << cfg_.mailFeePerMB << "\n";
    o << "mail_max_encoded_bytes = " << cfg_.mailMaxEncodedBytes << "\n\n";
#endif

    // Tables last (everything after a [table] header belongs to that table).
    if (!cfg_.cesplexMounts.empty()) {
      o << "[cesplex_mounts]\n";
      for (const auto& [proto, handler] : cfg_.cesplexMounts)
        o << q(proto) << " = " << q(handler) << "\n";
      o << "\n";
    }

    o << "[rpc_rudp]\n";
    o << "max_channels_per_peer = " << cfg_.rpcRudpMaxChannelsPerPeer << "\n";
    o << "max_reorder_bytes_per_channel = "
      << cfg_.rpcRudpMaxReorderBytesPerChannel << "\n";
    o << "max_reorder_msgs_per_channel = "
      << cfg_.rpcRudpMaxReorderMsgsPerChannel << "\n";
    o << "channel_idle_secs = " << cfg_.rpcRudpChannelIdleSecs << "\n\n";

    // Also when the agent is off or not in this build: quarantine_ttl_hours counts
    // on each server, and the rest must be there when the agent is on again.
    {
      o << "[agent]\n";
      o << "enabled = " << (cfg_.agent.enabled ? "true" : "false") << "\n";
      o << "action = " << q(cfg_.agent.action) << "\n";
      o << "daily_token_budget = " << cfg_.agent.dailyTokenBudget << "\n";
      o << "max_scan_bytes = " << cfg_.agent.maxScanBytes << "\n";
      o << "chunk_bytes = " << cfg_.agent.chunkBytes << "\n";
      o << "score_threshold = " << cfg_.agent.scoreThreshold << "\n";
      o << "vision_enabled = " << (cfg_.agent.visionEnabled ? "true" : "false") << "\n";
      if (!cfg_.agent.baseUrl.empty())
        o << "base_url = " << q(cfg_.agent.baseUrl) << "\n";
      if (!cfg_.agent.model.empty())
        o << "model = " << q(cfg_.agent.model) << "\n";
      if (!cfg_.agent.apiKeyFile.empty())
        o << "api_key_file = " << q(cfg_.agent.apiKeyFile) << "\n";
      o << "reasoning = " << (cfg_.agent.reasoning ? "true" : "false") << "\n";
      if (!cfg_.agent.reasoningEffort.empty())
        o << "reasoning_effort = " << q(cfg_.agent.reasoningEffort) << "\n";
      o << "timeout_secs = " << cfg_.agent.timeoutSecs << "\n";
      if (!cfg_.agent.workDir.empty())
        o << "work_dir = " << q(cfg_.agent.workDir) << "\n";
      o << "quarantine_ttl_hours = " << cfg_.agent.quarantineTtlHours << "\n";
      o << "zones = [";
      for (size_t i = 0; i < cfg_.agent.zones.size(); ++i) {
        if (i) o << ", ";
        o << q(cfg_.agent.zones[i]);
      }
      o << "]\n\n";
    }

    o << "[audit]\n";
    o << "flat_fee = " << cfg_.audit.flatFee << "\n";
    o << "byte_fee = " << cfg_.audit.byteFee << "\n";
    o << "llm_surcharge = " << cfg_.audit.llmSurcharge << "\n";
    o << "max_script_bytes = " << cfg_.audit.maxScriptBytes << "\n";
    o << "max_ops = " << cfg_.audit.maxOps << "\n";
    o << "max_slices = " << cfg_.audit.maxSlices << "\n";
    o << "max_handles = " << cfg_.audit.maxHandles << "\n";
    o << "max_submits = " << cfg_.audit.maxSubmits << "\n";
    o << "max_param_bytes = " << cfg_.audit.maxParamBytes << "\n";
    o << "max_handle_bytes = " << cfg_.audit.maxHandleBytes << "\n";
    o << "max_total_bytes = " << cfg_.audit.maxTotalBytes << "\n";
    o << "max_lua_instructions = " << cfg_.audit.maxLuaInstructions << "\n";
    o << "timeout_ms = " << cfg_.audit.timeoutMs << "\n";
    o << "max_concurrent = " << cfg_.audit.maxConcurrent << "\n";
    o << "review_cache_max = " << cfg_.audit.reviewCacheMax << "\n";
    o << "score_threshold = " << cfg_.audit.scoreThreshold << "\n";
    o << "action = " << q(cfg_.audit.action) << "\n";
    o << "zones = [";
    for (size_t i = 0; i < cfg_.audit.zones.size(); ++i) {
      if (i) o << ", ";
      o << q(cfg_.audit.zones[i]);
    }
    o << "]\n";
    o << "enable_llm = " << (cfg_.audit.enableLlm ? "true" : "false") << "\n";
    o << "enable_think_fallback = "
      << (cfg_.audit.enableThinkFallback ? "true" : "false") << "\n";
    o << "vision_enabled = "
      << (cfg_.audit.visionEnabled ? "true" : "false") << "\n";
    o << "block_sha256_on_flag = "
      << (cfg_.audit.addSha256BlockOnFlag ? "true" : "false") << "\n";
    if (!cfg_.audit.policyText.empty())
      o << "policy = " << q(cfg_.audit.policyText) << "\n";
    o << "\n";

    {
      std::lock_guard lock(peerTableMutex_);
      for (const auto& p : peerTable_)
        if (configHasPeer(cfg_, p.ckey))
          o << "[[peers]]\nkey = " << q(minx::hashToString(p.ckey))
            << "\naddress = " << q(p.declaredAddress) << "\n\n";
    }
    // The extensions that run now are the programs /s/<name>.lua. A service in
    // /s/ starts by its own policy.
    if (computeHandler_) {
      const std::string pre = "/s/", suf = ".lua";
      std::set<std::string> running;
      for (const auto& st : computeHandler_->snapshot())
        if (!st.isService && st.source.starts_with(pre) && st.source.ends_with(suf))
          running.insert(
            st.source.substr(pre.size(), st.source.size() - pre.size() - suf.size()));
      if (!running.empty()) o << "[extension]\n";
      for (const auto& name : running) o << q(name) << " = 1\n";
    }

    replaceFile(path, o.str(), /*ownerOnly=*/true);   // it has the private key
    LOGINFO << "config exported via admin" << SVAR(path);
    return path;
  } catch (std::exception& e) {
    LOGWARNING << "config export failed" << SVAR(e.what());
    if (errReason) *errReason = e.what();
    return "";
  }
}

void CesServer::_runAutoexecSync() {
  logicSync([this]() { runAutoexec(); });
}

void CesServer::_drainLogic() {
  if (!running_) return;
  logicSync([]() {});
}

void CesServer::_testSetXferClock(std::function<uint32_t()> clock) {
  logicSync([this, &clock]() { accounts_._testSetXferClock(std::move(clock)); });
}

bool CesServer::_executeScheduledRunSync(const HashPrefix& callerPrefix,
                                         const minx::Hash& assetId,
                                         uint64_t budget, uint64_t allowance,
                                         const ces::Bytes& input) {
  return logicSync([&]() {
    ScheduledRun run;
    run.callerPrefix = callerPrefix;
    run.assetId      = assetId;
    run.budget       = budget;
    run.allowance    = allowance;
    run.input        = input;
    return executeScheduledRun(run);
  });
}

size_t CesServer::_testCronTick(uint64_t nowUs) {
  return logicSync([this, nowUs]() { return runDueSchedules(nowUs); });
}

void CesServer::_primePresence(const HashPrefix& prefix,
                               const minx::SockAddr& addr) {
  notePresence(prefix, addr);
}

void CesServer::loadPeerData() {
  auto path = (cfg_.dataDir / "peerdata.toml").string();
  try {
    if (!std::filesystem::exists(path)) return;
    auto tbl = toml::parse_file(path);
    if (auto keys = tbl["refused"].as_array())
      for (auto& k : *keys)
        if (auto hex = k.value<std::string>(); hex && hex->size() == 64) {
          minx::Hash h{};
          minx::stringToHash(h, *hex);
          refusedPeers_.insert(h);
        }
    if (auto peers = tbl["peers"].as_array()) {
      for (auto& p : *peers) {
        if (auto t = p.as_table()) {
          PeerEntry pe;
          auto keyHex = (*t)["key"].value_or(std::string(""));
          if (keyHex.empty()) continue;
          minx::stringToHash(pe.ckey, keyHex);
          pe.declaredAddress = (*t)["address"].value_or(std::string(""));
          // The operator took it out of the config. No extension brings it back.
          if ((*t)["from_config"].value_or(false) && !configHasPeer(cfg_, pe.ckey)) {
            LOGINFO << "peer dropped, the config does not have it any more"
                    << SVAR(pe.declaredAddress);
            refusedPeers_.insert(pe.ckey);
            continue;
          }
          // resolvedIP is left empty; the peer miner fills it on first probe
          // (off-strand). Keeps DNS off any path that could be hit eagerly.
          pe.totalInboundPoW = static_cast<uint64_t>(
            (*t)["total_inbound_pow"].value_or(int64_t(0)));
          pe.inboundPayback = static_cast<uint64_t>(
            (*t)["inbound_payback"].value_or(int64_t(0)));
          pe.totalOutboundPoW = static_cast<uint64_t>(
            (*t)["total_outbound_pow"].value_or(int64_t(0)));
          pe.ourBalanceThere = (*t)["our_balance"].value_or(int64_t(-1));
          pe.lastInboundTime = static_cast<uint64_t>(
            (*t)["last_inbound_time"].value_or(int64_t(0)));
          pe.lastCheckTime = static_cast<uint64_t>(
            (*t)["last_check_time"].value_or(int64_t(0)));
          // Reachable needs the endpoint that the last probe used. It is for
          // settlement only: resolvedIP, which isConnected trusts, stays empty.
          boost::system::error_code ipEc;
          const auto ip = Resolver::parseIp(
            (*t)["resolved_ip"].value_or(std::string("")), ipEc);
          const int64_t epPort = (*t)["resolved_port"].value_or(int64_t(0));
          if (!ipEc && epPort > 0 && epPort <= 65535) {
            pe.resolvedEndpoint = {ip, static_cast<uint16_t>(epPort)};
            pe.resolvedEndpointValid = true;
          }
          pe.reachable = pe.resolvedEndpointValid &&
                         (*t)["reachable"].value_or(false);
          pe.verified = (*t)["verified"].value_or(false);
          pe.outbound = (*t)["outbound"].value_or(false);
          pe.pinned = (*t)["pinned"].value_or(false);
          pe.pingFailures = static_cast<uint32_t>(
            (*t)["ping_failures"].value_or(int64_t(0)));
          peerTable_.push_back(pe);
        }
      }
    }
    LOGINFO << "loaded " << peerTable_.size() << " peer(s) from " << path;
  } catch (std::exception& e) {
    LOGWARNING << "failed to load peer data: " << e.what();
  }
}

void CesServer::savePeerData() {
  std::lock_guard lock(peerTableMutex_);
  auto path = (cfg_.dataDir / "peerdata.toml").string();

  // Never persist a banned peer: the ban is RAM-only (a restart clears all bans),
  // and writing it would either leave junk in the file or reload it as a live peer.
  const uint64_t nowSecs = minx::getSecsSinceEpoch();
  auto sorted = peerTable_;
  sorted.erase(std::remove_if(sorted.begin(), sorted.end(),
    [&](const PeerEntry& p) {
      return !p.pinned && p.bannedUntil != 0 && nowSecs < p.bannedUntil;
    }),
    sorted.end());
  std::sort(sorted.begin(), sorted.end(), keepPeerFirst);
  if (sorted.size() > maxPersistedPeers()) sorted.resize(maxPersistedPeers());

  // A number in TOML has a sign. One larger value makes the whole file
  // unreadable, and then the next start has no peers.
  const auto num = [](uint64_t v) {
    return std::min<uint64_t>(v, std::numeric_limits<int64_t>::max());
  };

  try {
    std::ostringstream f;
    f << "# CES peer data (auto-generated, top peers by inbound PoW)\n\n";
    if (!refusedPeers_.empty()) {
      f << "# Removed by the operator. No extension adds them again.\nrefused = [";
      const char* sep = "";
      for (const auto& k : refusedPeers_) {
        f << sep << '"' << minx::hashToString(k) << '"';
        sep = ", ";
      }
      f << "]\n\n";
    }
    for (auto& pe : sorted) {
      f << "[[peers]]\n";
      f << "key = \"" << minx::hashToString(pe.ckey) << "\"\n";
      f << "address = \"" << pe.declaredAddress << "\"\n";
      f << "total_inbound_pow = " << num(pe.totalInboundPoW) << "\n";
      f << "inbound_payback = " << num(pe.inboundPayback) << "\n";
      f << "total_outbound_pow = " << num(pe.totalOutboundPoW) << "\n";
      f << "our_balance = " << pe.ourBalanceThere << "\n";
      f << "last_inbound_time = " << pe.lastInboundTime << "\n";
      f << "last_check_time = " << pe.lastCheckTime << "\n";
      f << "reachable = " << (pe.reachable ? "true" : "false") << "\n";
      if (pe.resolvedEndpointValid) {
        f << "resolved_ip = \"" << pe.resolvedEndpoint.address().to_string() << "\"\n";
        f << "resolved_port = " << pe.resolvedEndpoint.port() << "\n";
      }
      f << "verified = " << (pe.verified ? "true" : "false") << "\n";
      f << "outbound = " << (pe.outbound ? "true" : "false") << "\n";
      f << "pinned = " << (pe.pinned ? "true" : "false") << "\n";
      f << "from_config = " << (configHasPeer(cfg_, pe.ckey) ? "true" : "false") << "\n";
      f << "ping_failures = " << pe.pingFailures << "\n\n";
    }
    replaceFile(path, f.str());
    LOGDEBUG << "saved " << sorted.size() << " peer(s) to " << path;
  } catch (std::exception& e) {
    LOGWARNING << "failed to save peer data: " << e.what();
  }
}

// =============================================================================
// Peer Miner (unified: outbound + inbound autopeering)
// =============================================================================

void CesServer::ensurePeerMinerStarted() {
  // Hold the lifecycle lock across the running_ check + CAS + thread assign so
  // it's atomic w.r.t. stop() flipping peerMinerRunning_ and deciding whether to
  // join — a solution arriving at shutdown can't spawn a thread after stop() has
  // already passed the join.
  std::lock_guard lock(peerMinerLifecycleMutex_);
  if (!running_) return;
  // peerMinerRunning_ is both the loop's run flag and the one-shot spawn
  // guard: only the thread that flips it false→true creates the miner.
  bool expected = false;
  if (peerMinerRunning_.compare_exchange_strong(expected, true))
    peerMinerThread_ = std::thread(&CesServer::peerMinerLoop, this);
}

void CesServer::startPeerMiner() {
  bool havePeers;
  { std::lock_guard lock(peerTableMutex_); havePeers = !peerTable_.empty(); }
  // Run the miner whenever there's something to do: a target to mine toward,
  // OR peers whose reachability/verification we want kept fresh (the dashboard
  // and settlement both want live peer state, even at target 0 — mining itself
  // stays gated on the target inside the loop).
  if (peerTarget_.load() == 0 && !havePeers) return;
  LOGINFO << "starting peer miner thread" << VAR(peerTarget_.load())
          << VAR(havePeers);
  ensurePeerMinerStarted();
}

void CesServer::peerMinerLoop() {
  LOGINFO << "peer miner loop started";

  auto serverPubKey = serverKeyPair_.getPublicKeyAsHash();
  auto serverMapKey = Account::getMapKey(serverPubKey);

  const std::string myServerAddr = Resolver::fillPort(cfg_.serverName, boundPort_);

  // Gives the client of a probe to stop(). After a stop its calls end at once.
  struct OpenProbe {
    CesServer& server;
    OpenProbe(CesServer& s, CesClient& client) : server(s) {
      std::lock_guard lock(server.peerProbeMutex_);
      server.peerProbe_ = &client;
      if (!server.peerMinerRunning_) client.cancel();
    }
    ~OpenProbe() {
      std::lock_guard lock(server.peerProbeMutex_);
      server.peerProbe_ = nullptr;
    }
  };

  // After a try that gave no credits the peers in need take turns, and these had theirs.
  // So a peer that never pays does not get the work of all cycles.
  std::set<minx::Hash> hadTurn;

  // A signal ends the miner too. After one, no wait and no sleep takes time, so
  // a new round would find no peer.
  while (peerMinerRunning_ && ces::notInterrupted()) {
   // A background maintenance thread must never take the process down: any
   // error in a cycle is logged and the loop keeps going (next cycle retries).
   try {
    // Peer-table maintenance: evict dead peers, drop expired bans, decay grief.
    {
      std::lock_guard lock(peerTableMutex_);
      const uint64_t nowSecs = minx::getSecsSinceEpoch();
      // A pinned peer stays in the table. A ban of it just ends.
      for (auto& p : peerTable_)
        if (p.pinned && p.bannedUntil != 0 && nowSecs >= p.bannedUntil) {
          p.bannedUntil = 0;
          p.grief = 0;
        }
      // A grief ban that has expired removes the peer outright: it re-enters fresh
      // (grief 0) if it returns and is worth re-discovering, otherwise it is gone.
      // Combined with the ping-failure eviction in one pass.
      auto it = std::remove_if(peerTable_.begin(), peerTable_.end(),
        [&](const PeerEntry& p) {
          if (p.pinned) return false;
          if (p.pingFailures >= PEER_EVICTION_THRESHOLD) return true;
          if (p.bannedUntil != 0 && nowSecs >= p.bannedUntil) return true;
          return false;
        });
      if (it != peerTable_.end()) {
        LOGINFO << "peer miner: removing " << std::distance(it, peerTable_.end())
                << " dead/ban-expired peer(s)";
        peerTable_.erase(it, peerTable_.end());
      }
      // Decay sub-threshold grief on the survivors. Never decay a banned peer (it is
      // serving its ban); only decay a peer that has grief and is not banned.
      for (auto& p : peerTable_) {
        if (p.grief == 0 || p.bannedUntil != 0) continue;
        if (p.lastDecayTime == 0) { p.lastDecayTime = nowSecs; continue; }
        if (nowSecs <= p.lastDecayTime) continue;
        uint64_t steps = (nowSecs - p.lastDecayTime) / PEER_GRIEF_DECAY_SECS;
        if (steps == 0) continue;
        p.grief = (steps >= p.grief) ? 0 : (p.grief - static_cast<uint32_t>(steps));
        p.lastDecayTime += steps * PEER_GRIEF_DECAY_SECS;
      }
    }

    // The peers of this round: at most max_peers, in the order of keepPeerFirst.
    std::vector<PeerEntry> candidates;
    {
      std::lock_guard lock(peerTableMutex_);
      candidates = peerTable_;
    }
    std::sort(candidates.begin(), candidates.end(), keepPeerFirst);
    if (candidates.size() > maxPersistedPeers()) candidates.resize(maxPersistedPeers());

    // Mining modes:
    //   pinned (trusted): maintain a CREDIT LEVEL — target = peerTarget,
    //     progress = our queried reserve there (ourBalanceThere).
    //   outbound, not pinned (an extension found it): the same target one time.
    //     Progress is our self-counted PoW, because the peer reports what it likes.
    //   inbound (untrusted): pure PoW reciprocation — target = H_in * bps /
    //     10000, progress = our self-counted lifetime PoW on them
    //     (totalOutboundPoW). Never trusts a remote balance reading. bps =
    //     peerPowInboundReciprocationBps (0 = off); for bps <= 10000 our total
    //     mined stays <= their proven work, for any number of hosts. H_in has no
    //     work that paid back ours.
    const uint64_t inboundBps = cfg_.peerPowInboundReciprocationBps;
    auto mineTarget = [&](const PeerEntry& p) -> int64_t {
      if (p.outbound) return static_cast<int64_t>(peerTarget_.load());
      if (inboundBps == 0) return 0;
      // H_in * bps / 10000, split so it stays within uint64 for realistic H_in.
      const uint64_t hin =
        p.totalInboundPoW - std::min(p.inboundPayback, p.totalInboundPoW);
      return static_cast<int64_t>((hin / 10000) * inboundBps
                                  + (hin % 10000) * inboundBps / 10000);
    };
    auto mineProgress = [](const PeerEntry& p) -> int64_t {
      // A pinned peer needs BOTH a credit reserve and a PoW stake at target;
      // mine while either lags. Using min() means funding (peerfunder, a peer's
      // bonus) can fill the reserve but cannot stand in for our PoW: a funded
      // reserve with zero PoW still mines until the PoW reaches target.
      return p.pinned
          ? std::min(p.ourBalanceThere, static_cast<int64_t>(p.totalOutboundPoW))
          : static_cast<int64_t>(p.totalOutboundPoW);
    };

    // Merge the probe or mining result of one candidate back into peerTable_.
    // `lastCheckTime != 0` means that a probe ran on it. Called after each probe,
    // so cross-transfers see its reachability at once, and after mining for the new
    // PoW total. Only a probe writes the reading of the reserve: settlements move
    // the value while the miner works.
    auto mergeCandidate = [&](const PeerEntry& c, bool reading) {
      if (c.lastCheckTime == 0) return;
      std::lock_guard lock(peerTableMutex_);
      for (auto& p : peerTable_) {
        if (p.ckey == c.ckey) {
          p.totalOutboundPoW = c.totalOutboundPoW;
          // The address changed since this round began. What the probe found is
          // about the old one.
          if (p.declaredAddress != c.declaredAddress) break;
          if (reading) p.ourBalanceThere = c.ourBalanceThere;
          p.reachable = c.reachable;
          p.settles = c.settles;
          p.verified = c.verified;
          p.pingFailures = c.pingFailures;
          p.rpcPort = c.rpcPort;
          p.lastCheckTime = c.lastCheckTime;
          p.resolvedIP = c.resolvedIP;
          p.resolvedEndpoint = c.resolvedEndpoint;
          p.resolvedEndpointValid = c.resolvedEndpointValid;
          break;
        }
      }
    };

    // Pick the neediest reachable peer: largest positive gap (target - progress).
    // The ones in `hadTurn` come after all the others.
    int bestIdx = -1;
    std::pair<bool, int64_t> best{false, 0};   // {not in `hadTurn`, gap}
    // A peer with a higher minimum difficulty gets no work from us.
    const uint8_t maxDiff = std::max<uint8_t>(
      cfg_.minDiff + PEER_MINER_DIFF_MARGIN, PEER_MINER_DIFF_MAX);

    const int candidateCount = static_cast<int>(candidates.size());
    int i = 0;
    for (; i < candidateCount; ++i) {
      // The peer before this one is checked. Its result does not wait for the rest.
      if (i > 0) mergeCandidate(candidates[i - 1], true);
      // A stop ends the round. No signal ends a DNS lookup, so each peer that is
      // left could hold the stop for some seconds more.
      if (!peerMinerRunning_ || ces::interrupted()) break;
      auto& peer = candidates[i];
      if (peer.declaredAddress.empty()) continue;
      bool takesWork = false;
      uint8_t peerDiff = 0;   // its minimum, from the handshake below

      // Always probe every peer for reachability — a free connect + handshake
      // + unsigned balance query, independent of whether we'll mine it. Mining
      // is gated separately below on the credit target, so a peer with target 0
      // still reports accurate reachability/verification (e.g. to the
      // dashboard). Reachability TRANSITIONS log at INFO (a lifecycle event);
      // steady-state re-checks stay at DEBUG so a 60 s probe loop isn't spam.
      bool wasReachable = peer.reachable;
      bool everChecked = (peer.lastCheckTime != 0);

      // Try to connect and query balance (this IS the verification)
      try {
        auto ep = Resolver::resolveUdp(peer.declaredAddress);
        // Populate resolvedIP off-strand (here on the miner thread) — this is
        // the single source for it, feeding isConnected's peer-IP trust check.
        peer.resolvedIP = ep.address();
        // And the full endpoint, so settlement dispatch never has to resolve
        // DNS on the logic strand (see getOrCreateSettlementClient).
        peer.resolvedEndpoint = ep;
        peer.resolvedEndpointValid = true;
        CesClient client(ep, false);
        if (peerRetryMs_ > 0) client.setRetryIntervalMs(peerRetryMs_);
        const OpenProbe probe(*this, client);
        client.setKey(serverKeyPair_);  // to sign + pay for the verification query
        client.start(0);
        const bool answered = client.connect();
        // A server with another key is not this peer. Anybody can name the address of
        // a server in a proof of work, with another key.
        if (!answered || client.getServerKey() != peer.ckey) {
          // A stop ends the wait for the answer. That says nothing about this peer.
          if (!peerMinerRunning_ || ces::interrupted()) break;
          peer.reachable = false;
          peer.pingFailures++;
          peer.lastCheckTime = minx::getSecsSinceEpoch();
          const char* what = answered ? "peer miner: another key answers at "
                                      : "peer miner: unreachable ";
          if (wasReachable || !everChecked)
            LOGINFO << what << peer.declaredAddress
                    << " failures=" << peer.pingFailures;
          else
            LOGDEBUG << what << peer.declaredAddress
                     << " failures=" << peer.pingFailures;
          client.stop();
          continue;
        }

        // The connect/getInfo above is the FREE liveness probe — reachability,
        // never trust. `verified` is deliberately NOT set from the key the peer
        // merely CLAIMS in getInfo (a lying host can echo any pubkey); it flips
        // true only via the signed server-info below, and stays sticky after.
        peer.reachable = true;
        // The handshake already carries the peer's rpc port; capture it so the
        // peer table (and ces.peers()) expose where to reach the peer's CesPlex
        // handlers, no separate ces.ping needed on the discovery hot path.
        peer.rpcPort = client.getServerRpcPort();
        const bool refuses = client.getServerRefusesNonceless();
        if (refuses && peer.settles) {
          LOGINFO << "peer miner: " << peer.declaredAddress
                  << " refuses settlements now. It restarted, or its clock and the one "
                     "of this server are too far apart";
        }
        peer.settles = !refuses;
        peerDiff = client.getMinDifficulty();
        takesWork = client.getServerPowEngine() != 0 && peerDiff <= maxDiff &&
                    client.getMinSecsPoW() == 0;   // else it is in its pow_delay
        peer.pingFailures = 0;
        peer.lastCheckTime = minx::getSecsSinceEpoch();

        // Our reserve at the peer — the mining-progress reading AND the
        // affordability gate for the paid verification below.
        int64_t balance = 0;
        uint32_t nonce = 0;
        uint8_t rc = client.queryAccount(serverMapKey, balance, nonce);
        if (!peerMinerRunning_ || ces::interrupted()) break;
        // An account with our first 8 bytes and another key is not ours. The peer
        // drops each settlement that we sign.
        if (client.getLastQueryAccountKeyTail() != getHashTail(serverPubKey))
          balance = 0;
        // A balance below 0 is a bill that somebody opened on our key. It holds no
        // credits, and our next solution ends it. -1 is no reading.
        peer.ourBalanceThere = (rc == CES_OK) ? std::max<int64_t>(balance, 0) : -1;

        // Verification toll, paid once. A peer becomes `verified` only after a
        // SIGNED, paid server-info whose reply authenticates against its key —
        // proof the box actually holds the private half (an impostor that merely
        // echoes the pubkey in getInfo can't sign the reply). Fire it only while
        // still unverified, the claimed key matches what we expect, and we hold
        // enough at the peer to cover the query fee; otherwise the free getInfo
        // was liveness only. Once verified it is sticky — and upsertPeer won't let
        // an unsigned inbound PoW move a verified address. So an inbound PoW can
        // never bind a key to an address we didn't go confirm and pay to prove.
        if (!peer.verified &&
            client.getServerKey() == peer.ckey &&
            peer.ourBalanceThere >=
                static_cast<int64_t>(std::max<uint64_t>(cfg_.feeQuery, 1))) {
          std::vector<ServerInfoEntry> entries;
          if (client.queryServerInfo(entries) == CES_OK) {
            peer.verified = true;
            LOGINFO << "peer miner: verified " << peer.declaredAddress
                    << " via signed server-info";
          }
        }

        if (!wasReachable || !everChecked) {
          LOGINFO << "peer miner: reachable " << peer.declaredAddress
                  << " verified=" << peer.verified;
        }

        client.disconnect();
        client.stop();

      } catch (std::exception& e) {
        peer.reachable = false;
        peer.pingFailures++;
        peer.lastCheckTime = minx::getSecsSinceEpoch();
        if (wasReachable || !everChecked)
          LOGINFO << "peer miner: error checking " << peer.declaredAddress
                  << " " << e.what();
        else
          LOGDEBUG << "peer miner: error checking " << peer.declaredAddress
                   << " " << e.what() << " failures=" << peer.pingFailures;
        continue;
      }

      // A banned peer that is not pinned gets no work, because its entry goes when the ban
      // ends. The probe above goes on, because a cross-transfer reads `reachable`.
      if (!peer.pinned && peer.bannedUntil != 0 &&
          minx::getSecsSinceEpoch() < peer.bannedUntil)
        continue;
      // Outbound needs a valid reserve reading; inbound is self-measured.
      if (peer.outbound && peer.ourBalanceThere < 0) continue;
      // A peer that takes no work keeps the full gap for ever. As the choice of
      // each cycle, it would keep the work from all the others.
      if (!takesWork) continue;
      int64_t gap = mineTarget(peer) - mineProgress(peer);
      // A peer that is not pinned gets no more than its target. When the smallest
      // solution that it takes is worth more, wait until it proved more.
      if (!peer.pinned && gap > 0 &&
          powReward(peerDiff) > static_cast<uint64_t>(gap))
        continue;
      const std::pair<bool, int64_t> need{hadTurn.count(peer.ckey) == 0, gap};
      if (gap > 0 && need > best) {
        best = need;
        bestIdx = i;
      }
    }

    if (i > 0 && i == candidateCount) mergeCandidate(candidates[i - 1], true);

    if (bestIdx >= 0 && peerMinerRunning_ && ces::notInterrupted()) {
      auto& peer = candidates[bestIdx];
      LOGDEBUG << "peer miner: mining on " << peer.declaredAddress
               << " (" << (peer.outbound ? "outbound R=" : "inbound Hout=")
               << mineProgress(peer) << " target=" << mineTarget(peer) << ")";
      if (!best.first) hadTurn.clear();   // each one had its turn
      bool paid = false;

      try {
        auto ep = Resolver::resolveUdp(peer.declaredAddress);
        // The peer miner ALWAYS uses the full RandomX dataset.
        //
        // TOMBSTONE — do NOT "upgrade" this to a cache-only / light-mode option
        // (a previous one was deliberately removed). It buys nothing: the miner
        // holds exactly ONE dataset at a time (it mines a single peer per cycle),
        // so there is no memory to save — while cache mode cripples the hash rate
        // so badly that reaching any real credit target crawls. If you want cheap
        // PoW for simulations or tests, MOCK the proofs; never run real mining in
        // cache mode. Full dataset, always.
        CesClient client(ep, /*useFullDataset=*/true);
        client.setKey(serverKeyPair_);
        client.start(0);

        if (client.connect()) {
          // Skip peers with unreasonable difficulty
          uint8_t peerDiff = client.getMinDifficulty();
          if (client.getServerPowEngine() == 0) {
            LOGDEBUG << "peer miner: skipping " << peer.declaredAddress
                     << " (peer has no PoW engine)";
          } else if (peerDiff > maxDiff) {
            LOGDEBUG << "peer miner: skipping " << peer.declaredAddress
                     << " (diff " << (int)peerDiff << " > max " << (int)maxDiff << ")";
          } else {
            std::map<std::string, std::string> appData;
            appData["server"] = myServerAddr;
            if (!peer.outbound) appData[kPaybackField] = "1";

            // Smart difficulty: scale UP from the peer's floor toward the
            // remaining credit gap, so a large target is reached in a few big
            // solutions instead of thousands of tiny ones. The hash cost per
            // credit is constant regardless of difficulty, so only the
            // per-solution network/cycle overhead differs — fewer, bigger
            // solutions amortize it. mint(D) = 2^(D-1) * POW_REWARD_BASE; grow D
            // while the next solution's mint still fits the gap. Floor = peerDiff
            // (never below: a fresh reserve account needs mint(D) >= the peer's
            // feeAccount, which a correctly configured peer keeps below
            // mint(peerDiff); and a missing account makes gap == full target, so
            // the floor is moot — the gap forces a high difficulty anyway). Cap
            // RELATIVE to peerDiff (PEER_MINER_MAX_DIFF_ABOVE) so one solution's
            // work stays a small multiple of what this peer expects — the cycle
            // returns quickly and the miner round-robins quotas across all peers
            // instead of locking for hours on one oversized solution.
            int64_t gap = mineTarget(peer) - mineProgress(peer);
            uint8_t mineCap = peerDiff + PEER_MINER_MAX_DIFF_ABOVE;
            uint8_t mineDiff = peerDiff;
            while (mineDiff < mineCap &&
                   (uint64_t(1) << mineDiff) * POW_REWARD_BASE <=
                       static_cast<uint64_t>(std::max<int64_t>(gap, 0)))
              ++mineDiff;
            LOGDEBUG << "peer miner: mining " << peer.declaredAddress
                     << " at difficulty " << static_cast<int>(mineDiff)
                     << " (peerMin=" << static_cast<int>(peerDiff)
                     << " gap=" << gap << ")";

            // Mark "actively mining" only around the real PoW work, so the
            // dashboard can distinguish hashing from a merely-looping thread.
            const uint64_t expectedHashes =
                mineDiff < 64 ? (uint64_t{1} << mineDiff) : UINT64_MAX;
            uint64_t chunkIters = expectedHashes / 64;
            if (chunkIters < 256) chunkIters = 256;
            if (chunkIters > (1u << 20)) chunkIters = 1u << 20;
            {
              std::lock_guard<std::mutex> lk(peerMinerActivityMutex_);
              peerMinerMining_ = true;
              peerMinerMiningPeer_ = peer.declaredAddress;
              peerMinerMiningDiff_ = mineDiff;
              peerMinerMiningStartSecs_ = minx::getSecsSinceEpoch();
              peerMinerHashesTried_ = 0;
              peerMinerExpectedHashes_ = expectedHashes;
            }
            auto mineT0 = std::chrono::steady_clock::now();
            // Chunked search so the dashboard sees live hashes-tried during a
            // long solve (a single solve at high difficulty can take minutes).
            auto result = peerMine_
              ? peerMine_(peer.declaredAddress, mineDiff, appData)
              : mineOnce(
                client, mineDiff - peerDiff, appData, 1, nullptr,
                [this](uint64_t tried) {
                  std::lock_guard<std::mutex> lk(peerMinerActivityMutex_);
                  peerMinerHashesTried_ = tried;
                },
                chunkIters, /*untrusted=*/true);
            double mineSecs = std::chrono::duration<double>(
                std::chrono::steady_clock::now() - mineT0).count();
            {
              std::lock_guard<std::mutex> lk(peerMinerActivityMutex_);
              peerMinerMining_ = false;
              // Smoothed hash-rate estimate for the dashboard ETA: a solution at
              // difficulty D takes ~2^D hashes in expectation, so rate ≈ 2^D /
              // solve_time. EMA so one unlucky/lucky solve doesn't whipsaw it.
              if (result.success && mineSecs > 0.0 && mineDiff < 64) {
                double rate = std::ldexp(1.0, mineDiff) / mineSecs;  // 2^D / secs
                peerMinerHashRate_ = peerMinerHashRate_ > 0.0
                    ? 0.5 * peerMinerHashRate_ + 0.5 * rate
                    : rate;
              }
              peerMinerHashesTried_ = 0;
              peerMinerExpectedHashes_ = 0;
            }
            // Not pinned: count the work that we did, not the credit that the
            // peer reports. A peer that reports 0 would get work for ever.
            if (!peer.pinned && result.difficulty > 0)
              peer.totalOutboundPoW += powReward(result.difficulty);
            if (result.success) {
              // The peer wrote this number into its receipt. No server pays more
              // than the reward of the solution.
              const uint64_t credit =
                std::min(result.credit, powReward(result.difficulty));
              LOGDEBUG << "peer miner: mined " << credit
                       << " credits on " << peer.declaredAddress;
              paid = credit > 0;
              if (peer.pinned) peer.totalOutboundPoW += credit;
              moveReserve(peer.ckey, static_cast<int64_t>(credit));
            } else {
              LOGDEBUG << "peer miner: mine failed on " << peer.declaredAddress
                       << " status=" << result.status;
            }
          }
          client.disconnect();
        }
        client.stop();
      } catch (std::exception& e) {
        {  // mineOnce may have thrown mid-hash — don't leave "mining" stuck on.
          std::lock_guard<std::mutex> lk(peerMinerActivityMutex_);
          peerMinerMining_ = false;
        }
        LOGDEBUG << "peer miner: mining error " << peer.declaredAddress
                 << " " << e.what();
      }
      if (!paid || !hadTurn.empty()) hadTurn.insert(peer.ckey);
    } else {
      LOGTRACE << "peer miner: all peers at target or unreachable";
    }

    if (bestIdx >= 0) mergeCandidate(candidates[bestIdx], false);
    savePeerData();

    // Heartbeat — a visible "the thread is alive and just cycled" signal for
    // the dashboard, so peering isn't an opaque background process.
    lastPeerMinerCycle_.store(minx::getSecsSinceEpoch(),
                              std::memory_order_relaxed);
    peerMinerCycles_.fetch_add(1, std::memory_order_relaxed);
   } catch (const std::exception& e) {
     LOGWARNING << "peer miner: cycle error (continuing): " << e.what();
   } catch (...) {
     LOGWARNING << "peer miner: unknown cycle error (continuing)";
   }

    // Pause between cycles
    stopping_.waitFor(uint64_t{1000} * std::max(cfg_.peerMinerIntervalSecs, 0),
                      [this] { return !peerMinerRunning_; });
  }

  savePeerData();
  peerMinerEnded_.store(true);
  LOGINFO << "peer miner loop stopped";
}

// --- Cron (scheduled runAsset) ---

void CesServer::cronStartTimer() {
  cronTimer_ = std::make_shared<boost::asio::steady_timer>(taskIO_);
  cronTimer_->expires_after(
    std::chrono::milliseconds(CesConfig::CRON_TICK_INTERVAL_MS));
  auto timer = cronTimer_;
  cronTimer_->async_wait(
    boost::asio::bind_executor(logicStrand_,
      [this, timer](const boost::system::error_code& ec) {
        auto t0 = std::chrono::steady_clock::now();
        cronTick(ec);
        auto dt = std::chrono::steady_clock::now() - t0;
        l1cpuGauge_.record(static_cast<uint64_t>(
          std::chrono::duration_cast<std::chrono::nanoseconds>(dt).count()));
      }));
}


size_t CesServer::runDueSchedules(uint64_t now) {
  const uint64_t deadline =
    getMicrosSinceEpoch() + CesConfig::CRON_TICK_DEADLINE_MS * 1000;
  size_t ran = 0;

  // A run that is queued during this tick waits for the next one, also when its
  // time is over. Otherwise a program that queues itself for "now" uses the
  // whole tick, and no other entry gets its turn.
  const uint64_t seqEnd = scheduledSeq_;
  for (auto it = scheduledRuns_.begin();
       it != scheduledRuns_.end() && it->first.timeUs <= now;) {
    if (it->first.seq >= seqEnd) { ++it; continue; }

    LOGTRACE << "cronTick: executing entry"
             << VAR(it->first.timeUs) << VAR(now);
    auto run = std::move(it->second);
    it = scheduledRuns_.erase(it);
    ++ran;
    // Swallow any exception that escapes executeScheduledRun (host
    // lambda throwing, logkv serialization error, std::bad_alloc, etc.).
    // The scheduledRuns_ entry has already been erased above, so the
    // cron job is gone either way. No logging: a misbehaving program
    // shouldn't get to spam the server's logs as it fails out.
    try {
      executeScheduledRun(run);
    } catch (...) {
    }

    // Check deadline
    if (getMicrosSinceEpoch() > deadline) break;
  }
  return ran;
}

void CesServer::cronTick(const boost::system::error_code& ec) {
  if (ec || !running_) return;
  FlushAtEnd flush{*this};
  runDueSchedules(getMicrosSinceEpoch());

  // Reschedule
  cronTimer_->expires_after(
    std::chrono::milliseconds(CesConfig::CRON_TICK_INTERVAL_MS));
  auto timer = cronTimer_;
  cronTimer_->async_wait(
    boost::asio::bind_executor(logicStrand_,
      [this, timer](const boost::system::error_code& ec) {
        auto t0 = std::chrono::steady_clock::now();
        cronTick(ec);
        auto dt = std::chrono::steady_clock::now() - t0;
        l1cpuGauge_.record(static_cast<uint64_t>(
          std::chrono::duration_cast<std::chrono::nanoseconds>(dt).count()));
      }));
}

bool CesServer::executeScheduledRun(ScheduledRun& run) {
  // This runs on the logic strand — same as a normal runAsset handler
  // but without network, without signature, without nonce.
  // The caller is the account that scheduled it.

  auto origin = accounts_.get(run.callerPrefix);
  if (!origin.exists())
    return false;

  // Caller's full key (reconstructed from prefix + tail) for the VM io
  // preload — captured before the gas debit, which can delete a just-emptied
  // account and invalidate the accessor.
  minx::Hash callerKey = origin.data().getKey(run.callerPrefix);

  if (!run.prepaid && !balanceCovers(origin.balance(), run.budget))
    return false;

  // Load program: an asset (aliasId == 0) or an alias's inline code area.
  // Before the debit: a run whose program is gone takes nothing.
  VmRunRequest vreq;
  if (run.aliasId != 0) {
    auto al = aliases_.get(run.aliasId);
    // The cell must still exist and still opt in as a public program at fire
    // time (the owner may have repurposed or dropped it since queue time).
    if (!al.exists() || al.getOp() != ALIAS_OP_INLINE_PROGRAM)
      return true; // program gone but account OK
    const AliasData& sc = al.data().getContent();
    vreq.selfAssetKey       = minx::Hash{};   // no boot asset
    vreq.programOwnerPrefix = al.getOwner();  // consented: the cell's owner
    vreq.code = ces::Bytes(sc.data(), sc.data() + ALIAS_INLINE_CODE_BYTES);
    vreq.invokeKind         = INVOKE_SCHEDULED_ALIAS;
  } else {
    auto programAsset = assets_.get(run.assetId);
    if (!programAsset.exists()) return true; // program gone but account OK
    const AssetData& programContent = programAsset.data().getContent();
    vreq.selfAssetKey       = run.assetId;
    vreq.programOwnerPrefix = programAsset.data().principal();
    vreq.code = ces::Bytes(programContent.begin(), programContent.end());
    // Scheduled and autoexec runs self-describe as SCHEDULED, and who schedules
    // one chooses its input. The followups of SYS_L2_CALL and SYS_RPC have kinds
    // of their own, because the server writes their input.
    vreq.invokeKind         = run.invokeKind;
  }

  // Reserve the full budget upfront; unused is refunded inside executeVmRun.
  // A prepaid run (future-time wire CES_RUN_ASSET) was already debited at
  // submission, so it does not pay two times.
  if (!run.prepaid) {
    origin.reserve(run.budget, /*signedOp=*/false);
    accounts_.checkFlush();
  }

  // Same transactional core as the wire path: a scheduled run is now atomic
  // (undo-log rollback, durable re-journal, deferred cross-transfer) instead
  // of mutating directly. The raw (undiscounted) gas multiplier preserves the
  // prepaid budget contract locked in at schedule time; wire CES_RUN_ASSET
  // discounts via FeeKind::VMMult because the caller spends a fresh budget.
  vreq.callerPrefix       = run.callerPrefix;
  vreq.callerKey          = callerKey;
  vreq.input              = run.input;
  vreq.budget             = run.budget;
  vreq.allowance          = run.allowance;
  vreq.allowanceLeft      = run.allowanceLeft;
  vreq.gasMult            = cfg_.feeVmMult;
  vreq.enableVerifySig    = true;
  executeVmRun(vreq);

  tpsInc();
  checkAutoSnapshot();
  return true;
}

uint8_t CesServer::scheduleRun(const HashPrefix& callerPrefix,
                                const minx::Hash& assetId,
                                uint64_t budget,
                                uint64_t allowance,
                                const ces::Bytes& input,
                                uint64_t time_us, bool prepaid,
                                uint32_t aliasId,
                                uint64_t invokeKind,
                                std::shared_ptr<uint64_t> allowanceLeft) {
  ScheduleKey key;
  return scheduleRunUndoable(callerPrefix, assetId, budget, allowance, input,
                             time_us, prepaid, key, aliasId, invokeKind,
                             std::move(allowanceLeft));
}

uint8_t CesServer::scheduleRunUndoable(const HashPrefix& callerPrefix,
                                        const minx::Hash& assetId,
                                        uint64_t budget, uint64_t allowance,
                                        const ces::Bytes& input,
                                        uint64_t time_us, bool prepaid,
                                        ScheduleKey& outKey,
                                        uint32_t aliasId,
                                        uint64_t invokeKind,
                                        std::shared_ptr<uint64_t> allowanceLeft) {
  if (scheduledRuns_.size() >= cfg_.maxScheduledEntries)
    return CES_ERROR_QUEUE_FULL;
  if (time_us == 0) time_us = 1; // "next tick"
  outKey = ScheduleKey{time_us, scheduledSeq_++};
  LOGTRACE << "scheduleRun" << VAR(time_us) << VAR(budget) << VAR(allowance)
           << VAR(aliasId) << VAR(scheduledRuns_.size());
  scheduledRuns_.emplace(
    outKey,
    ScheduledRun{callerPrefix, assetId, budget, allowance, input, prepaid,
                 aliasId, invokeKind, std::move(allowanceLeft)});
  return CES_OK;
}

// ===========================================================================
// SYS_RPC dispatcher trio — queueRpc / executeRpc / completeRpc
// ===========================================================================
//
// Three-stage flow, each stage on a specific thread:
//
//   1. queueRpc — LOGIC STRAND
//      Validate destination + file auth, walk the chain to materialize
//      the raw request bytes. executeVmRun posts the call to rpcTaskIO_
//      when the run commits. No per-op envelope — the signed bind
//      contract authenticates the channel once at open, and the body
//      flows raw on it.
//
//   2. executeRpc — rpcTaskIO_ THREAD
//      Resolve (host, port) to a SockAddr (numeric IPs only for MVP),
//      allocate a channel_id, construct an RpcSession bound to a
//      RudpStream, register in rpcSessions_, kick off the write.
//
//   3. completeRpc — LOGIC STRAND
//      Write response bytes into the same file chain, update
//      header.fileSize, schedule the followup VM program.
//
// The RpcSession class lives near the top of this file (above
// CesServer::CesServer) because start()'s Rudp receive callback demuxes
// to shared_ptr<RpcSession> and needs the complete type at the point
// where the lambda is defined.

// ---------------------------------------------------------------------------
// queueRpc (logic strand)
// ---------------------------------------------------------------------------

uint8_t CesServer::queueRpc(PendingRpc& pending) {
  LOGTRACE << "queueRpc enter" << SVAR(pending.host) << VAR(pending.port);

  if (!rpcRudp_ || !rpcMinx_ ||
      (cfg_.rpcPort == 0 && !cfg_.rpcAutoPort)) {
    LOGDEBUG << "queueRpc: rpc port not configured on this server";
    return CES_ERROR_DISABLED;
  }
  if (pending.host.empty() || pending.host.size() > 255) {
    return CES_ERROR_BAD_INPUT;
  }
  if (pending.port == 0) {
    return CES_ERROR_BAD_INPUT;
  }

  // Backpressure: bounce before touching the asset store or allocating
  // any request bytes. The run increments rpcPendingCount_ after we pass
  // this check (executeVmRun), and completeRpc decrements it.
  if (rpcPendingCount_.load() >= cfg_.rpcMaxPending) {
    LOGDEBUG << "queueRpc: queue full"
             << VAR(rpcPendingCount_.load()) << VAR(cfg_.rpcMaxPending);
    return CES_ERROR_QUEUE_FULL;
  }

  // Validate the request file: must exist and be writable by the
  // caller. (Readable → writable for our purposes; the completion
  // path writes the response into this same file.)
  auto headIt = assets_->find(pending.fileHeadKey);
  if (headIt == assets_->end()) return CES_ERROR_ASSET_NOT_FOUND;
  uint8_t authRc = checkAssetWriteAuth(
    headIt->second, pending.callerPrefix, pending.programOwnerPrefix,
    pending.selfAssetKey);
  if (authRc != CES_OK) return authRc;

  // Walk the chain and materialize the request bytes. The cap is
  // enforced inside readFileChunkBytes BEFORE the destination vector
  // reserves, so a hostile fileSize in the head can't drive a huge
  // allocation. No per-rpc envelope — the body flows raw on the bound
  // channel; the signed bind contract authenticates the sender (this
  // server) once at channel open.
  return readFileChunkBytes(*assets_, pending.fileHeadKey,
                            pending.requestBody, cfg_.rpcMaxRequestBytes);
}

// ---------------------------------------------------------------------------
// executeRpc (rpcTaskIO_ thread)
// ---------------------------------------------------------------------------

void CesServer::executeRpc(std::shared_ptr<PendingRpc> pending) {
  LOGTRACE << "executeRpc enter" << SVAR(pending->host)
           << VAR(pending->port);

  if (!rpcRudp_) {
    postLogic(
      [this, pending]() { completeRpc(pending, CES_ERROR_INTERNAL, {}); });
    return;
  }

  // The host is an IP address as text. A name gets no lookup, because a slow one
  // would stop the other work of this thread.
  boost::system::error_code resolveEc;
  auto addr = Resolver::parseIp(pending->host, resolveEc);
  if (resolveEc) {
    LOGDEBUG << "executeRpc: host is not a numeric IP"
             << SVAR(pending->host);
    postLogic(
      [this, pending]() { completeRpc(pending, CES_ERROR_BAD_INPUT, {}); });
    return;
  }
  // RUDP finds a channel by its address, and the rpc socket gives an IPv4
  // source as ::ffff:a.b.c.d.
  if (addr.is_v4())
    addr = boost::asio::ip::make_address_v6(boost::asio::ip::v4_mapped,
                                            addr.to_v4());
  minx::SockAddr peer(addr, pending->port);
  // Channel ID from the OS CSPRNG. rpcTaskIO_ is a single thread, so a
  // function-local random_device is fine. An id that a live session to this
  // peer has is drawn again, so no session replaces another one in
  // rpcSessions_ (stop() retires each session that the map holds).
  std::random_device rd;
  uint32_t channelId = static_cast<uint32_t>(rd());
  while (rpcSessions_.count(std::make_pair(peer, channelId)))
    channelId = static_cast<uint32_t>(rd());

  auto self = this;
  const std::chrono::seconds idle(std::max<uint32_t>(cfg_.rpcRudpChannelIdleSecs, 1));
  auto session = std::make_shared<RpcSession>(
    rpcTaskIO_, *rpcRudp_, peer, channelId,
    std::move(pending->requestBody),
    cfg_.rpcResponseTimeoutMs, cfg_.rpcMaxResponseBytes,
    std::min(std::chrono::microseconds(std::chrono::seconds(20)),
             std::chrono::microseconds(idle) / 3),
    channelMeter_.get(), serverKeyPair_,
    [self, pending, peer, channelId]
    (uint8_t rc, ces::Bytes body) {
      // Runs on rpcTaskIO_'s thread. Unregister the session from the
      // demux map, then hop to the logic strand to apply the response
      // to the file and schedule the followup.
      self->rpcSessions_.erase(std::make_pair(peer, channelId));
      self->postLogic(
        [self, pending, rc, body = std::move(body)]() mutable {
          self->completeRpc(pending, rc, std::move(body));
        });
    });

  rpcSessions_[std::make_pair(peer, channelId)] = session;
  session->start();
}

// ---------------------------------------------------------------------------
// completeRpc (logic strand)
// ---------------------------------------------------------------------------

void CesServer::completeRpc(std::shared_ptr<PendingRpc> pending,
                             uint8_t errorCode,
                             ces::Bytes responseBody) {
  LOGTRACE << "completeRpc enter" << VAR(int(errorCode))
           << VAR(responseBody.size());

  rpcPendingCount_.fetch_sub(1);

  uint32_t status = (errorCode == CES_OK) ? 0u : uint32_t(errorCode);
  const uint32_t wireBodyLen = static_cast<uint32_t>(responseBody.size());
  uint32_t bytesWritten = 0;

  if (status == 0) {
    auto headIt = assets_->find(pending->fileHeadKey);
    if (headIt == assets_->end()) {
      status = CES_ERROR_ASSET_NOT_FOUND;
    } else {
      uint8_t authRc = checkAssetWriteAuth(
        headIt->second, pending->callerPrefix,
        pending->programOwnerPrefix, pending->selfAssetKey);
      if (authRc != CES_OK) {
        status = authRc;
      } else {
        AssetData headContent = headIt->second.getContent();
        RamfileHeader header = parseRamfileHeader(headContent);
        if (!header.valid) {
          status = CES_ERROR_INTERNAL;
        } else {
          // Walk the chain, writing the response bytes into each
          // chunk. Stops at end of response, end of chain, or the
          // first auth/query failure. Preserves each chunk's next-
          // pointer so the chain topology doesn't change.
          minx::Hash nextKey = header.firstChunk;
          while (bytesWritten < wireBodyLen) {
            bool zero = true;
            for (auto b : nextKey) if (b) { zero = false; break; }
            if (zero) break;
            auto chunkIt = assets_->find(nextKey);
            if (chunkIt == assets_->end()) break;
            if (checkAssetWriteAuth(
                  chunkIt->second, pending->callerPrefix,
                  pending->programOwnerPrefix,
                  pending->selfAssetKey) != CES_OK) break;

            AssetData chunkContent = chunkIt->second.getContent();
            minx::Hash chunkNext;
            std::memcpy(chunkNext.data(),
                        &chunkContent[RAMFILE_NEXT_OFFSET],
                        RAMFILE_NEXT_SIZE);

            size_t take = std::min<size_t>(
              wireBodyLen - bytesWritten,
              static_cast<size_t>(RAMFILE_CHUNK_DATA_SIZE));
            AssetData newChunk{};
            std::memcpy(newChunk.data(),
                        responseBody.data() + bytesWritten, take);
            std::memcpy(&newChunk[RAMFILE_NEXT_OFFSET],
                        chunkNext.data(), RAMFILE_NEXT_SIZE);
            chunkIt->second.setContent(newChunk);
            // An outside service wrote it, so a program in it acts for nobody.
            chunkIt->second.setForeign(true);

            bytesWritten += static_cast<uint32_t>(take);
            nextKey = chunkNext;
          }

          // Rewrite the head with the new declared size = bytesWritten.
          // Zero the content hash (dirty) and bump mtime.
          const uint64_t now = getMicrosSinceEpoch();
          headIt->second.setContent(buildRamfileHeader(
            bytesWritten, minx::Hash{},
            header.createdTime, now,
            header.metadata.data(), RAMFILE_HEAD_META_SIZE,
            header.firstChunk));
        }
      }
    }
  }

  // Followup input: [u32 tag][u32 status][u32 wire_body_len]
  //                 [u32 bytes_written][32 file_head_key]
  // Integers go into VM cells in little-endian (matches the cell layout
  // the VM reads when accessing input).
  ces::Bytes input(48, 0);
  ces::Buffer::pokeLE<uint32_t>(input.data() +  0, pending->followupInputTag);
  ces::Buffer::pokeLE<uint32_t>(input.data() +  4, status);
  ces::Buffer::pokeLE<uint32_t>(input.data() +  8, wireBodyLen);
  ces::Buffer::pokeLE<uint32_t>(input.data() + 12, bytesWritten);
  std::memcpy(input.data() + 16, pending->fileHeadKey.data(), 32);

  if (scheduleRun(pending->callerPrefix, pending->followupProgramKey,
                   pending->followupBudget, /*allowance=*/0, input, 0,
                   /*prepaid=*/false, /*aliasId=*/0, INVOKE_RPC_RETURN,
                   pending->allowanceLeft) != CES_OK) {
    LOGDEBUG << "completeRpc: failed to schedule followup (queue full)"
             << SVAR(pending->followupProgramKey);
  }

  if (_rpcCompletionObserver)
    _rpcCompletionObserver(static_cast<uint8_t>(status));
}

// ---------------------------------------------------------------------------
// SYS_L2_CALL — drainL2Call (rpcTaskIO_) + completeL2Call (logic strand)
// ---------------------------------------------------------------------------

void CesServer::drainL2Call(std::shared_ptr<PendingL2Call> pending) {
  L2CallRequest req;
  req.callId = pending->callId;
  req.payer  = pending->payerKey;
  req.value  = pending->value;
  req.blob   = pending->blob;
  req.caller = pending->caller;
  // The handler either refuses synchronously (returns non-OK => refund now)
  // or accepts (CES_OK) and reports the delivery outcome later via this
  // callback, which hops to the logic strand and settles exactly once.
  auto self = pending;
  L2CallReport report =
    [this, self](uint64_t /*callId*/, L2CallOutcome outcome,
                 const minx::Hash& payee, const ces::Bytes& reply) {
      auto rep = std::make_shared<ces::Bytes>(reply);
      postLogic(
        [this, self, outcome, payee, rep]() {
          completeL2Call(self, outcome, payee, *rep);
        });
    };
  uint8_t rc = pending->handler->cesplexL2Call(req, report);
  if (rc != CES_OK) {
    // Synchronous refuse (e.g. the target instance is gone): refund the payer.
    // Keep the concrete code so a channel caller sees why, not the generic
    // outcome mapping.
    pending->refuseRc = rc;
    postLogic(
      [this, pending]() {
        completeL2Call(pending, L2CallOutcome::NoHandler, minx::Hash{},
                       ces::Bytes{});
      });
  }
}

void CesServer::completeL2Call(std::shared_ptr<PendingL2Call> pending,
                               L2CallOutcome outcome,
                               const minx::Hash& payee,
                               const ces::Bytes& reply) {
  if (pending->resolved) return;   // idempotent: ignore duplicate reports
  pending->resolved = true;
  (pending->fromVm ? l2PendingVm_ : l2PendingCount_).fetch_sub(1);

  // Settle from the self-account (holds the burned value; bottomless). Zero
  // fees so exactly `value` passes through. Delivered pays the payee; a
  // failure (NoHandler / Timeout) refunds the payer. The payee is never drawn
  // from: a payment, once delivered, is final. A Delivered report with no
  // payee is treated as a refund (handler-contract violation, fail safe), and
  // so is one whose payee's account cannot take the payment (its balance cap).
  minx::Hash selfKey = serverKeyPair_.getPublicKeyAsHash();
  auto settle = [&](const minx::Hash& target) -> uint8_t {
    if (pending->value == 0) return CES_OK;
    int64_t outBal = 0;
    return transfer(selfKey, target, pending->value,
                    TransferMode::Open, 0, CES_NONCELESS, outBal,
                    /*txFee=*/0, /*rentFee=*/0, /*errFee=*/0);
  };
  bool payeeZero = true;
  for (auto b : payee) if (b) { payeeZero = false; break; }
  bool delivered = (outcome == L2CallOutcome::Delivered && !payeeZero);
  uint8_t rc = settle(delivered ? payee : pending->payerKey);
  if (delivered && rc != CES_OK) {
    delivered = false;
    outcome = L2CallOutcome::NoHandler;
    pending->refuseRc = rc;
    rc = settle(pending->payerKey);
  }
  if (rc != CES_OK) {
    LOGWARNING << "completeL2Call: the refund failed"
               << VAR(int(rc)) << VAR(int(outcome)) << VAR(pending->value);
  }

  // Reply sink. A client CALL verb (replyCtx set) responds on its held request;
  // a VM caller resolves through the INVOKE_L2_RETURN followup run. Exactly one.
  if (pending->replyCtx) {
    auto ctx = pending->replyCtx;
    // Failure mapping for the channel caller, one code per cause: a refund
    // with a reason carries its code (e.g. COMPUTE_INSTANCE_NOT_FOUND when the
    // instance died before the delivery); NoHandler = the program defines no
    // on_l2call (UNSUPPORTED); Busy = the program holds too many calls
    // (QUEUE_FULL); a call that is not delivered before the deadline or before
    // the end of the instance = TIMEOUT.
    uint8_t errRc =
      pending->refuseRc != 0
        ? pending->refuseRc
        : static_cast<uint8_t>(
            outcome == L2CallOutcome::Timeout ? CES_ERROR_TIMEOUT
            : outcome == L2CallOutcome::Busy  ? CES_ERROR_QUEUE_FULL
                                              : CES_ERROR_UNSUPPORTED);
    // The reply rides RUDP: capped at the channel ceiling, not packet-bounded.
    ces::Bytes rep(reply);
    if (rep.size() > CES_L2_CALL_MAX_REPLY) rep.resize(CES_L2_CALL_MAX_REPLY);
    boost::asio::post(rpcTaskIO_,
      [ctx, delivered, errRc, rep = std::move(rep)]() mutable {
        if (delivered) {
          // Response framing: [u32 len][32 sha256(reply)] preamble + `len`
          // reply bytes as body. The response sig covers only the preamble,
          // so the digest is what makes the body tamper-evident (same shape
          // as file READ's range hash).
          ces::Bytes pre;
          ces::Buffer::put<uint32_t>(pre, static_cast<uint32_t>(rep.size()));
          minx::Hash h = sha256(rep.data(), rep.size());
          pre.insert(pre.end(), h.begin(), h.end());
          ctx->respond(CES_OK, std::move(pre), std::move(rep));
        } else {
          ctx->error(errRc);
        }
      });
    return;
  }

  // Followup run (INVOKE_L2_RETURN): notify the caller of the resolution. Fires
  // as the payer, next tick, input io[INPUT]=tag, io[INPUT+1]=outcome (0
  // delivered, 1 no-handler, 2 timeout, 3 busy), io[INPUT+2..5]=the key of the
  // account that was paid (zero on a refund), io[INPUT+6..]=reply truncated to
  // the VM's input window. The caller picks the service and the followup, so only
  // that key tells the followup who replied. Skipped when no followup key was set.
  bool fuZero = true;
  for (auto b : pending->followupProgramKey) if (b) { fuZero = false; break; }
  if (!fuZero) {
    ces::Bytes fin(16, 0);
    ces::Buffer::pokeLE<uint64_t>(fin.data() + 0, pending->followupTag);
    ces::Buffer::pokeLE<uint64_t>(fin.data() + 8, static_cast<uint64_t>(outcome));
    const minx::Hash paid = delivered ? payee : minx::Hash{};
    fin.insert(fin.end(), paid.begin(), paid.end());
    if (delivered) {
      size_t n = std::min<size_t>(reply.size(), CES_L2_CALL_VM_REPLY);
      fin.insert(fin.end(), reply.begin(), reply.begin() + n);
    }
    if (scheduleRun(Account::getMapKey(pending->payerKey),
                    pending->followupProgramKey, pending->followupBudget,
                    /*allowance=*/0, fin, 0, false, 0, INVOKE_L2_RETURN,
                    pending->allowanceLeft) != CES_OK) {
      LOGDEBUG << "completeL2Call: followup schedule failed";
    }
  }
}

uint8_t CesServer::enqueueChannelL2Call(CesPlexHandler* handler,
                                        const minx::Hash& payer, uint64_t value,
                                        ces::Bytes blob,
                                        std::shared_ptr<CesPlexRequest> replyCtx) {
  if (l2CallsFull(/*fromVm=*/false)) return CES_ERROR_QUEUE_FULL;
  // Escrow burn: park `value` in the bottomless self-account. Same model as
  // the VM syscall; settlement mints self -> payee or refunds self -> payer.
  if (value > 0 &&
      !l2TransferSync(payer, serverKeyPair_.getPublicKeyAsHash(), value))
    return CES_ERROR_INSUFFICIENT_BALANCE;
  auto pending = std::make_shared<PendingL2Call>();
  pending->handler  = handler;
  pending->payerKey = payer;
  pending->value    = value;
  pending->blob     = std::move(blob);
  if (replyCtx)
    pending->caller = L2CallerChannel{
      replyCtx->bound.peer, replyCtx->bound.channelId,
      rpcRudp_ ? rpcRudp_->sessionToken(replyCtx->bound.peer, replyCtx->bound.channelId) : 0};
  pending->replyCtx = std::move(replyCtx);
  postLogic([this, pending]() {
    pending->callId = l2NextCallId_++;
    l2PendingCount_.fetch_add(1);
    boost::asio::post(rpcTaskIO_, [this, pending]() { drainL2Call(pending); });
  });
  return CES_OK;
}

void CesServer::endL2Calls() {
  if (!computeHandler_) return;
  const auto rpc = rpcTaskIO_.get_executor();
  // receiving_ is false, so no new call starts. One that started has its drain on
  // rpcTaskIO_ after these two, so the handler has it before it ends them all.
  runSync(rpc, [] {});
  logicSync([] {});
  runSync(rpc, [this] { computeHandler_->endCalls(); });
  logicSync([] {});   // and they are settled
}

bool CesServer::l2TransferSync(const minx::Hash& from, const minx::Hash& to,
                               uint64_t amount) {
  if (amount == 0) return true;
  return logicSync([this, from, to, amount]() {
    int64_t outBal = 0;
    uint8_t rc = transfer(from, to, amount, TransferMode::Open, 0, CES_NONCELESS,
                          outBal, /*txFee=*/0, /*rentFee=*/0, /*errFee=*/0);
    return rc == CES_OK;
  });
}

// --- Autoexec (cron assets on boot) ---

void CesServer::runAutoexec() {
  // Key layout: [8 zero bytes][8 CRON_MAGIC BE][16 rest]
  size_t found = 0, executed = 0;
  std::vector<minx::Hash> toDelete; // collect dead autoexec assets
  std::set<Signature> ran;          // the packets of this start

  // A run can make assets, and the table can move them all. So find the keys before
  // the first run. An asset that a run makes here waits for the next start.
  std::vector<minx::Hash> keys;
  for (const auto& [key, asset] : assets_->getObjects()) {
    // Check key pattern: first 8 bytes zero, next 8 bytes = magic.
    // peek<uint64_t> reads BE so the comparison is direct.
    if (ces::Buffer::peek<uint64_t>(key.data()) == 0 &&
        ces::Buffer::peek<uint64_t>(key.data() + 8) ==
          CesConfig::AUTOEXEC_KEY_MAGIC)
      keys.push_back(key);
  }

  for (const minx::Hash& key : keys) {
    auto it = assets_->find(key);
    if (it == assets_->end()) continue;
    const Asset asset = it->second;
    found++;
    LOGINFO << "autoexec: found autoexec asset" << SVAR(key);

    // Parse content: [2 byte BE length][packet bytes including opcode]
    try {
      AssetData content = asset.getContent();
      uint16_t pktLen = ces::Buffer::peek<uint16_t>(
        std::span<const uint8_t>(content.data(), content.size()), 0);
      if (pktLen < 10 || pktLen > 208) {
        LOGTRACE << "autoexec: bad packet length, deleting" << VAR(pktLen);
        toDelete.push_back(key);
        continue;
      }
      minx::Bytes packet;
      ces::Buffer::putBytes(packet,
        std::span<const uint8_t>(content.data() + 2, pktLen));

      CesRunAsset req;
      req.fromBytes(packet);

      // Verify signature
      PublicKey pk(req.originId);
      if (!req.verifySignature(packet, pk)) {
        LOGTRACE << "autoexec: bad signature, deleting";
        toDelete.push_back(key);
        continue;
      }

      // Verify server ID
      HashPrefix myId = Account::getMapKey(serverKeyPair_.getPublicKeyAsHash());
      if (req.serverId != myId) {
        LOGTRACE << "autoexec: wrong serverId, deleting";
        toDelete.push_back(key);
        continue;
      }

      // The packet is public, so anyone can put a copy in an asset, also in one
      // that is a gift to its signer. Run it only from an asset that its signer
      // wrote, one time, and only if it was signed for autoexec (a run on the
      // wire carries the next nonce of its account).
      if (req.reqNonce != CES_NONCELESS ||
          asset.principal() != Account::getMapKey(req.originId) ||
          !ran.insert(req.sig).second) {
        LOGTRACE << "autoexec: not installed by its signer, deleting";
        toDelete.push_back(key);
        continue;
      }

      // Execute as a scheduled run (no nonce check, no time check). "No limit" in the
      // packet holds while the signer owns the program. When the program is sold, or
      // its key goes to another account, the signer did not choose the new code.
      HashPrefix callerPrefix = Account::getMapKey(req.originId);
      const auto program = assets_->find(req.assetId);
      const bool ownProgram =
        program != assets_->end() && program->second.getOwnerId() == callerPrefix;
      ScheduledRun run;
      run.callerPrefix = callerPrefix;
      run.assetId = req.assetId;
      run.budget = req.budget;
      run.allowance =
        ownProgram || req.allowance != std::numeric_limits<uint64_t>::max()
          ? req.allowance : 0;
      run.input = req.input;
      if (executeScheduledRun(run)) {
        executed++;
        LOGINFO << "autoexec: executed" << SVAR(req.assetId);
      } else {
        // Account gone or broke — mark for deletion
        toDelete.push_back(key);
        LOGINFO << "autoexec: account dead, will delete" << SVAR(key);
      }

    } catch (const std::exception& e) {
      LOGTRACE << "autoexec: parse failed, deleting" << VAR(e.what());
      toDelete.push_back(key);
    }
  }

  // Delete dead autoexec assets
  for (auto& k : toDelete)
    assets_->getObjects().erase(k);

  if (found > 0) {
    LOGINFO << "autoexec:" << VAR(found) << VAR(executed);
  }
}

} // namespace ces