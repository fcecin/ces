#pragma once

#include <ces/account.h>
#include <ces/keys.h>
#include <ces/protocol.h>
#include <ces/types.h>
#include <minx/buffer.h>
#include <minx/types.h>

#include <boost/asio.hpp>

#include <deque>
#include <functional>
#include <random>
#include <vector>

namespace ces {

/**
 * Async CES client for server-to-server settlement.
 *
 * Runs entirely on an externally-provided io_context (no threads of its own).
 * Maintains N independent ticket channels to one peer server. Each channel
 * handles one operation at a time with proper MINX ticket chaining.
 * Operations are queued and dispatched to idle channels.
 */
class CesClientAsync {
public:
  using Callback = std::function<void(uint8_t rc)>;
  // Gossip result carries the amount the peer drained for the hop (leg 2); the
  // local server credits the peer's reserve on itself by it (leg 1). rc != OK
  // (e.g. terminal timeout) arrives with paid = 0 -> no credit -> a burn.
  using GossipCallback = std::function<void(uint8_t rc, uint64_t paid)>;

  CesClientAsync(boost::asio::io_context& io,
                 const boost::asio::ip::udp::endpoint& serverEndpoint,
                 const KeyPair& keyPair,
                 const Hash& peerServerKey,
                 size_t numChannels = DEFAULT_CHANNELS);

  ~CesClientAsync();

  void openTransfer(const Hash& destKey, uint64_t amount, Callback cb);

  // Queue a CES_GOSSIP op to this peer. Re-signs as the local server (originId);
  // authorId (an unproven claim) and msgId (for dedup) are carried unchanged,
  // budget is per-hop. Reuses the same ticketed-channel machinery as openTransfer.
  void gossip(const Hash& authorId, const Hash& msgId, const Hash& dest,
              uint64_t budget, const ces::Bytes& msg, GossipCallback cb);

  // Queue fill percentage [0..100]. The server uses this to backpressure:
  // callers bounce with CES_ERROR_QUEUE_FULL around 95%.
  static constexpr int LOAD_PERCENT_SCALE = 100;
  int load() const {
    size_t n = pendingCount_.load(std::memory_order_relaxed);
    return n >= MAX_QUEUE ? LOAD_PERCENT_SCALE
                          : static_cast<int>(n * LOAD_PERCENT_SCALE / MAX_QUEUE);
  }

  // No operation waits or runs. An operation counts from the call of
  // openTransfer or gossip until its end.
  bool idle() const { return pendingCount_.load() == 0; }

  void close();

  // The peer is at `ep` now. The ops that wait go there at their next try.
  void setEndpoint(const boost::asio::ip::udp::endpoint& ep);

  // Test hooks. Each posts to the io_context. `_testForgetTickets` replaces
  // every held ticket with a value the server never issued. `_testAgeTickets`
  // moves the time each held ticket was received back by `age`.
  void _testForgetTickets();
  void _testAgeTickets(std::chrono::steady_clock::duration age);
  // Test hook: each retry, and the end of a gossip, comes `by` times sooner.
  // Call it before the first op.
  void _testHurry(int by) { hurry_ = by; }

  static constexpr size_t DEFAULT_CHANNELS = 16;

private:
  enum class OpKind { OpenTransfer, Gossip };

  // Queued operation (not yet assigned to a channel)
  struct QueuedOp {
    OpKind kind = OpKind::OpenTransfer;
    Hash destKey;
    uint64_t amount;
    Callback cb;        // OpenTransfer result (rc)
    GossipCallback gcb; // Gossip result (rc, paid)
    minx::Bytes signedPayload; // cached, stable across retries
    std::chrono::steady_clock::time_point deadline{};  // gossip give-up time
  };

  // Fire whichever callback the op carries, with a uniform (rc, paid) shape.
  // Gossip uses paid; OpenTransfer ignores it. Used by the result path and by
  // every failure path (timeout / close) with paid = 0 so a failed gossip hop
  // burns rather than mints.
  static void fireOpCallback(QueuedOp& op, uint8_t rc, uint64_t paid) {
    if (op.kind == OpKind::Gossip) { if (op.gcb) op.gcb(rc, paid); }
    else { if (op.cb) op.cb(rc); }
  }

  // Per-channel state
  enum class ChState { Idle, Handshaking, Ready, Busy };

  struct Channel {
    ChState state = ChState::Idle;
    uint64_t ticket = 0;       // server's gpassword to spend next
    std::chrono::steady_clock::time_point ticketAt{};  // when `ticket` arrived
    uint64_t sentGPass = 0;    // our gpassword on the in-flight packet
    QueuedOp currentOp;        // the op we're working on (valid when Busy)
    std::chrono::steady_clock::time_point sentAt;
  };

  static bool ticketExpired(const Channel& ch,
                            std::chrono::steady_clock::time_point now) {
    return now - ch.ticketAt >
           std::chrono::seconds(CES_SERVER_TICKET_REFRESH_SECS);
  }

  void dispatch();
  void handshake(Channel& ch);
  void sendGetInfo(Channel& ch);
  void sendOp(Channel& ch);

  void startReceive();
  void onReceive(const boost::system::error_code& ec, size_t bytes);
  void handleInfo(const uint8_t* data, size_t len);
  void handleMessage(const uint8_t* data, size_t len);

  void sweep();
  void startSweepTimer();
  void failAll(uint8_t rc);

  size_t chIdx(const Channel& ch) const {
    return static_cast<size_t>(&ch - channels_.data());
  }

  uint64_t genPassword();

  template <size_t N>
  void sendBuf(minx::ArrayBuffer<N>& buf);

  boost::asio::io_context& io_;
  boost::asio::ip::udp::socket socket_;
  boost::asio::ip::udp::endpoint serverEp_;
  boost::asio::ip::udp::endpoint recvEp_;
  boost::asio::steady_timer sweepTimer_;

  KeyPair keyPair_;
  Hash peerServerKey_;

  std::vector<Channel> channels_;
  std::deque<QueuedOp> queue_;
  std::atomic<size_t> pendingCount_{0};

  std::array<uint8_t, 2048> recvBuf_;

  std::mt19937_64 rng_{std::random_device{}()};
  std::uniform_int_distribution<uint64_t> rngDist_{1,
    std::numeric_limits<uint64_t>::max()};

  bool closed_ = false;
  bool sweepArmed_ = false;   // a wait of sweepTimer_ is pending
  int hurry_ = 1;             // _testHurry

  static constexpr int SWEEP_MS = 1000;
  static constexpr int RETRY_MS = 3000;
  static constexpr int HANDSHAKE_RETRY_MS = 2000;
  static constexpr size_t MAX_QUEUE = 50000;
  // Gossip is best-effort and timely: it retries fast and gives up after a short
  // window (paid = 0, a burn), instead of inheriting settlement's retry.
  static constexpr int GOSSIP_RETRY_MS = 1000;
  static constexpr int GOSSIP_DEADLINE_MS = 5000;
  // Gossip rides a peer's settlement client only while its queue has no backlog
  // (nothing waiting for a channel). In-flight settlement ops do not bar it.
  // Settlement gives up after the receiver's nonceless dedup window: past it a
  // retry is stale-rejected anyway, and this also bounds a half-up peer that
  // answers handshakes but never replies to the op. Bound to the same window
  // (CES_NONCELESS_DEDUP_WINDOW_US) so the two cannot drift. A receiver also
  // refuses each settlement stamped before its restart cutoff (nonceless_delay),
  // and that refusal is final. Give-up is conserved (vostro stands).
  static constexpr int SETTLEMENT_DEADLINE_MS =
    static_cast<int>(CES_NONCELESS_DEDUP_WINDOW_US / 1000);
};

} // namespace ces
