// ===========================================================================
// ChannelMeter tests
// ===========================================================================
//
// ChannelMeter exercises track() / snapshot() / a tick that walks
// channels and computes deltas. Verifies the bookkeeping layer end-
// to-end against the live CesPlex echo handler, the in-memory
// eviction-on-tick semantics, and rate-driven debiting +
// eviction-on-insufficient-funds (in its own test below).

#define BOOST_TEST_DYN_LINK
#include "test_common.h"
#include "test_compute_wait.h"
#include "test_echo_handler.h"

#include <ces/cesplex/bind_client.h>
#include <ces/cesplex/mux.h>
#include <ces/buffer.h>
#include <ces/cesplex/meter.h>
#include <ces/cesplex/wire.h>
#include <ces/server.h>

#include <minx/minx.h>
#include <minx/rudp/rudp.h>
#include <minx/rudp/rudp_stream.h>
#include <minx/stdext.h>

#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/write.hpp>

#include <array>
#include <chrono>
#include <cstring>
#include <future>
#include <memory>
#include <thread>
#include <vector>

namespace {

// Mounted as an object by the fixture (no global handler registry). Outlives
// every fixture instance, so the server's raw pointer stays valid.
ces::EchoHandler gNbEchoHandler;

class NoopMinxListener : public minx::MinxListener {};

// Outbound-only Rudp::Listener — copies the pattern from
// test_cesplex.cpp's PlexTestPeer.
class NbPeerRudpListener : public minx::Rudp::Listener {
public:
  void setMinx(minx::Minx* m) { minx_ = m; }
  void onSend(const minx::SockAddr& peer,
              const minx::Bytes& bytes) override {
    if (!minx_) return;
    try {
      minx_->sendExtension(peer, bytes);
    } catch (const std::exception&) {
      // Socket already closed during teardown.
    }
  }
private:
  minx::Minx* minx_ = nullptr;
};

// Minimal in-process MINX+Rudp client to drive a channel into a CES
// server. Modeled on PlexTestPeer; trimmed to what these tests need.
class NbTestPeer {
public:
  NbTestPeer() = default;
  ~NbTestPeer() { stop(); }

  uint16_t start() {
    minx_ = std::make_unique<minx::Minx>(
      &listener_, minx::MinxConfig{
        .instanceName = "nbpeer",
        .randomXVMsToKeep = 0,
        .randomXInitThreads = 0,
        .trustLoopback = true,
        .recvBuffersSize = 1024,
        .spamFilterWidth = 1024});
    rudpListener_.setMinx(minx_.get());
    minx::RudpConfig rcfg;
    rcfg.baseTickInterval = std::chrono::milliseconds(1);
    rcfg.clock = ces::getMonotonicMicros;
    rudp_ = std::make_unique<minx::Rudp>(&rudpListener_, rcfg);
    {
      minx::MinxStdExtensions stdExt;
      stdExt.registerExtension(
        minx::Rudp::KEY_V0,
        [this](const minx::SockAddr& peer, uint64_t key,
               const minx::Bytes& payload) {
          if (rudp_) rudp_->onPacket(peer, key, payload, ces::getMonotonicMicros());
        });
      minx_->setExtensionHandler(std::move(stdExt).build());
    }
    port_ = minx_->openSocket(
      boost::asio::ip::address_v6::loopback(), 0, netIO_, taskIO_);
    if (port_ == 0) return 0;
    netGuard_ = std::make_unique<
      boost::asio::executor_work_guard<
        boost::asio::io_context::executor_type>>(netIO_.get_executor());
    taskGuard_ = std::make_unique<
      boost::asio::executor_work_guard<
        boost::asio::io_context::executor_type>>(taskIO_.get_executor());
    netThread_ = std::thread([this]() { netIO_.run(); });
    taskThread_ = std::thread([this]() { taskIO_.run(); });
    tickTimer_ = std::make_shared<boost::asio::steady_timer>(taskIO_);
    boost::asio::post(taskIO_, [this]() { scheduleTick(); });
    return port_;
  }

  void stop() {
    if (!minx_) return;
    minx_->closeSocket(false);
    if (netGuard_) netGuard_->reset();
    if (taskGuard_) taskGuard_->reset();
    netIO_.stop();
    taskIO_.stop();
    if (netThread_.joinable()) netThread_.join();
    if (taskThread_.joinable()) taskThread_.join();
    stream_.reset();
    tickTimer_.reset();
    rudp_.reset();
    minx_.reset();
    rudpListener_.setMinx(nullptr);
    netGuard_.reset();
    taskGuard_.reset();
    port_ = 0;
  }

  // Open a channel and run the signed CesPlex bind handshake.
  // Returns the stream on OK, nullptr otherwise. `signer` is the
  // channel principal — billed as the payer, owns per-op sigs.
  std::shared_ptr<minx::RudpStream>
  selectAndOpen(uint16_t targetPort, const std::string& protoName,
                const ces::KeyPair& signer,
                std::chrono::milliseconds timeout =
                  std::chrono::milliseconds(3000)) {
    currentPeer_ = minx::SockAddr(
      boost::asio::ip::address_v6::loopback(), targetPort);
    currentChannel_ = 1;
    auto done = std::make_shared<std::atomic<bool>>(false);
    auto status = std::make_shared<uint8_t>(0xFF);
    auto mu = std::make_shared<std::mutex>();
    auto cv = std::make_shared<std::condition_variable>();
    boost::asio::post(taskIO_,
      [this, protoName, signer, done, status, mu, cv]() {
      rudp_->tick(ces::getMonotonicMicros());
      stream_ = std::make_shared<minx::RudpStream>(
        taskIO_.get_executor());
      if (!rudp_->registerChannel(
            currentPeer_, currentChannel_, stream_)) {
        std::lock_guard<std::mutex> lk(*mu);
        done->store(true); cv->notify_all();
        return;
      }
      ces::asyncClientBind(stream_, protoName, signer, std::nullopt,
        [done, status, mu, cv](ces::BindError err, ces::ServerHello,
                               ces::BindDigest) {
          std::lock_guard<std::mutex> lk(*mu);
          if (err == ces::BindError::None) *status = 0x01;
          else if (err == ces::BindError::Rejected) *status = 0x00;
          done->store(true); cv->notify_all();
        });
    });
    std::unique_lock<std::mutex> lk(*mu);
    cv->wait_for(lk, timeout, [&]() { return done->load(); });
    if (*status == 0x01) return stream_;
    return nullptr;
  }

  // Echo round-trip: write [u64 len][body], read [u64 len][body] back.
  std::string echo(std::shared_ptr<minx::RudpStream> stream,
                   const std::string& msg,
                   std::chrono::milliseconds timeout =
                     std::chrono::milliseconds(3000)) {
    struct State : std::enable_shared_from_this<State> {
      std::shared_ptr<minx::RudpStream> stream;
      std::string msg;
      std::array<uint8_t, 8> txLen{};
      std::array<uint8_t, 8> rxLen{};
      ces::Bytes rxBody;
      std::promise<std::string> prom;
      void run() {
        ces::Buffer::poke<uint64_t>(txLen.data(), msg.size());
        auto self = shared_from_this();
        boost::asio::async_write(
          *stream, boost::asio::buffer(txLen),
          [self](const boost::system::error_code& e1, std::size_t) {
            if (e1) { self->prom.set_value({}); return; }
            boost::asio::async_write(
              *self->stream, boost::asio::buffer(self->msg),
              [self](const boost::system::error_code& e2, std::size_t) {
                if (e2) { self->prom.set_value({}); return; }
                boost::asio::async_read(
                  *self->stream, boost::asio::buffer(self->rxLen),
                  [self](const boost::system::error_code& e3, std::size_t) {
                    if (e3) { self->prom.set_value({}); return; }
                    uint64_t rn = ces::Buffer::peek<uint64_t>(self->rxLen.data());
                    self->rxBody.resize(rn);
                    boost::asio::async_read(
                      *self->stream, boost::asio::buffer(self->rxBody),
                      [self](const boost::system::error_code& e4,
                             std::size_t) {
                        if (e4) { self->prom.set_value({}); return; }
                        self->prom.set_value(
                          std::string(self->rxBody.begin(),
                                      self->rxBody.end()));
                      });
                  });
              });
          });
      }
    };
    auto st = std::make_shared<State>();
    st->stream = stream;
    st->msg = msg;
    auto fut = st->prom.get_future();
    boost::asio::post(taskIO_, [st]() { st->run(); });
    if (fut.wait_for(timeout) != std::future_status::ready) return {};
    return fut.get();
  }

  void closeStream() {
    auto strm = stream_;
    if (!strm) return;
    boost::asio::post(taskIO_, [strm]() { strm->close(); });
  }

private:
  void scheduleTick() {
    if (!tickTimer_ || !rudp_) return;
    tickTimer_->expires_after(std::chrono::milliseconds(1));
    tickTimer_->async_wait(
      [this](const boost::system::error_code& ec) {
        if (ec || !rudp_) return;
        rudp_->tick(ces::getMonotonicMicros());
        scheduleTick();
      });
  }

  NoopMinxListener listener_;
  NbPeerRudpListener rudpListener_;
  std::unique_ptr<minx::Minx> minx_;
  std::unique_ptr<minx::Rudp> rudp_;
  boost::asio::io_context netIO_;
  boost::asio::io_context taskIO_;
  std::unique_ptr<
    boost::asio::executor_work_guard<
      boost::asio::io_context::executor_type>> netGuard_;
  std::unique_ptr<
    boost::asio::executor_work_guard<
      boost::asio::io_context::executor_type>> taskGuard_;
  std::thread netThread_;
  std::thread taskThread_;
  std::shared_ptr<boost::asio::steady_timer> tickTimer_;
  uint16_t port_ = 0;
  minx::SockAddr currentPeer_;
  uint32_t currentChannel_ = 0;
  std::shared_ptr<minx::RudpStream> stream_;
};

// Fixture: CesServer on an ephemeral rpc port with the echo handler
// mounted. Re-uses CesPlexFixture's pattern. fs::path is the boost
// alias inherited from test_common.h.

struct NetBillFixture {
  std::unique_ptr<ces::CesServer> server;
  fs::path tempDir;
  uint16_t rpcPort = 0;
  ces::KeyPair testKey;  // signed-bind principal for these tests

  NetBillFixture() {
    blog::init();
    blog::set_level(blog::info);
    blog::set_level("netbill", blog::debug);

    tempDir = makeUniqueTempDir("netbill_test");

    minx::Hash serverPriv;
    serverPriv.fill(0xC4);

    ces::CesConfig cfg = makeTestConfig(
      tempDir, serverPriv, std::numeric_limits<uint64_t>::max());
    // OS-allocated rpc port (avoids colliding with the OS ephemeral range
    // that client sockets bind into).
    cfg.rpcPort = 0;
    cfg.rpcAutoPort = true;
    cfg.cesFileStoreMaxBytes = 1ull * 1024 * 1024 * 1024;
    cfg.feeFileRent = 1;

    server = std::make_unique<ces::CesServer>(cfg);
    server->start(0);
    rpcPort = server->_rpcBoundPort();
    BOOST_REQUIRE_MESSAGE(rpcPort != 0,
      "CesServer failed to bind secondary port");
    // Mount the echo handler as an object (no global registry).
    server->_mountCesPlexHandler("/ces/test/echo/1", &gNbEchoHandler);
    BOOST_REQUIRE_MESSAGE(server->_channelMeter() != nullptr,
      "ChannelMeter not constructed");

    // Fund the bind signer so feeQuery isn't blocked by zero balance
    // when handlers (none here, but keep consistent) query.
    server->_brr(testKey.getPublicKeyAsHash(), 10'000'000'000);
  }

  ~NetBillFixture() {
    if (server) server->stop(false);
    boost::system::error_code ec;
    fs::remove_all(tempDir, ec);
  }
};

} // namespace

BOOST_AUTO_TEST_SUITE(ChannelMeterSuite)

// 1. Plain happy path: open one channel via CesPlex select, run a
//    round-trip, snapshot — entry exists, has the right tag, RUDP
//    metrics show nonzero counters.
BOOST_FIXTURE_TEST_CASE(TracksOneChannelAfterSelect, NetBillFixture) {
  NbTestPeer peer;
  BOOST_REQUIRE(peer.start() != 0);

  auto stream = peer.selectAndOpen(rpcPort, "/ces/test/echo/1", testKey);
  BOOST_REQUIRE(stream != nullptr);

  auto reply = peer.echo(stream, std::string("hello-billing"));
  BOOST_REQUIRE_EQUAL(reply, "hello-billing");

  auto rows = server->_channelMeter()->snapshot();
  BOOST_REQUIRE_EQUAL(rows.size(), 1u);
  BOOST_CHECK_EQUAL(rows[0].channelId, 1u);
  BOOST_CHECK_EQUAL(rows[0].tag, std::string("plex:/ces/test/echo/1"));
  // Both directions of bytes flowed (select preamble + ack +
  // round-trip body), so cumulative counters must be > 0.
  BOOST_CHECK_GT(rows[0].metrics.bytesSent, 0u);
  BOOST_CHECK_GT(rows[0].metrics.bytesReceived, 0u);

  peer.closeStream();
}

// 2. Tick-driven delta computation: do one round-trip + tick (deltas
//    populate), then a second tick with no intervening traffic
//    (deltas drop to zero, cumulative unchanged). The echo handler is
//    one-shot — it serves a single round-trip and then drops its
//    stream ref — so we can't keep echoing on the same channel.
BOOST_FIXTURE_TEST_CASE(DeltasResetEachTick, NetBillFixture) {
  NbTestPeer peer;
  BOOST_REQUIRE(peer.start() != 0);
  auto stream = peer.selectAndOpen(rpcPort, "/ces/test/echo/1", testKey);
  BOOST_REQUIRE(stream != nullptr);

  BOOST_REQUIRE_EQUAL(peer.echo(stream, std::string(64, 'a')),
                      std::string(64, 'a'));
  server->_channelMeter()->_runTick();
  auto rows1 = server->_channelMeter()->snapshot();
  BOOST_REQUIRE_EQUAL(rows1.size(), 1u);
  BOOST_CHECK_GT(rows1[0].deltaBytesSent, 0u);
  BOOST_CHECK_GT(rows1[0].deltaBytesReceived, 0u);
  const uint64_t bsAfterTick1 = rows1[0].metrics.bytesSent;
  const uint64_t brAfterTick1 = rows1[0].metrics.bytesReceived;

  // Second tick without new traffic. Cumulative metrics may grow
  // slightly from a last ACK, but deltas should be small relative
  // to the first tick's measurement.
  server->_channelMeter()->_runTick();
  auto rows2 = server->_channelMeter()->snapshot();
  BOOST_REQUIRE_EQUAL(rows2.size(), 1u);
  BOOST_CHECK_GE(rows2[0].metrics.bytesSent, bsAfterTick1);
  BOOST_CHECK_GE(rows2[0].metrics.bytesReceived, brAfterTick1);
  // The second-tick delta must be strictly smaller than the
  // first-tick delta (no fresh round-trip happened between them).
  BOOST_CHECK_LT(rows2[0].deltaBytesSent, rows1[0].deltaBytesSent);
  BOOST_CHECK_LT(rows2[0].deltaBytesReceived, rows1[0].deltaBytesReceived);

  peer.closeStream();
}

// A reused (peer, channelId) whose stale MeteredChannel baseline exceeds a fresh
// channel's smaller counters must not unsigned-underflow the per-tick byte delta
// into a near-2^64 debit. _testSetBaseline forces the stale-high baseline;
// doTick must clamp the delta (bill the fresh counter from zero), not wrap.
BOOST_FIXTURE_TEST_CASE(ReusedChannelDoesNotUnderflowDelta, NetBillFixture) {
  NbTestPeer peer;
  BOOST_REQUIRE(peer.start() != 0);
  auto stream = peer.selectAndOpen(rpcPort, "/ces/test/echo/1", testKey);
  BOOST_REQUIRE(stream != nullptr);
  BOOST_REQUIRE_EQUAL(peer.echo(stream, std::string(64, 'a')),
                      std::string(64, 'a'));
  server->_channelMeter()->_runTick();

  auto rows0 = server->_channelMeter()->snapshot();
  BOOST_REQUIRE_EQUAL(rows0.size(), 1u);
  const auto peerAddr = rows0[0].peer;
  const uint32_t cid = rows0[0].channelId;
  const uint64_t cur = rows0[0].metrics.bytesSent;

  // Simulate a reused channelId: stale baseline far above the fresh counter.
  const uint64_t BIG = 1'000'000'000ull;
  server->_channelMeter()->_testSetBaseline(peerAddr, cid,
                                          cur + BIG, cur + BIG, BIG);
  server->_channelMeter()->_runTick();

  auto rows1 = server->_channelMeter()->snapshot();
  BOOST_REQUIRE_EQUAL(rows1.size(), 1u);
  // Pre-fix: cur - (cur+BIG) wraps to ~2^64. Post-fix: clamped to the fresh
  // counter (a few KB). Either way, far below BIG.
  BOOST_CHECK_LT(rows1[0].deltaBytesSent, BIG);
  BOOST_CHECK_LT(rows1[0].deltaBytesReceived, BIG);
  BOOST_CHECK_LT(rows1[0].deltaMemByteSeconds, BIG);

  peer.closeStream();
}

// 4. Eviction-on-tick: stop the test peer (channel disappears on
//    server side via idle GC eventually, but for the test we trigger
//    a tick after closing the stream + giving Rudp a moment to drop
//    its bookkeeping). The bill entry should evict.
//
//    NOTE: idle GC for an actively-touched channel takes 60 s in
//    Rudp's defaults. We can't realistically wait for that. Instead,
//    we use the closeChannel signal: closing the stream from the
//    client side eventually triggers HS_CLOSE on the server, which
//    drops the channel; then the next tick walks the bill map and
//    sees metricsFor() return nullopt → evicts.
BOOST_FIXTURE_TEST_CASE(EvictsAfterChannelDies, NetBillFixture) {
  NbTestPeer peer;
  BOOST_REQUIRE(peer.start() != 0);
  auto stream = peer.selectAndOpen(rpcPort, "/ces/test/echo/1", testKey);
  BOOST_REQUIRE(stream != nullptr);

  // Confirm one tracked channel
  BOOST_CHECK_EQUAL(server->_channelMeter()->snapshot().size(), 1u);

  // Close from the client side. close() emits HS_CLOSE → server's
  // RUDP marks channel PEER_CLOSED → drops state.
  peer.closeStream();
  // Drop the local stream ref so the peer's destructor runs cleanly.
  stream.reset();

  // Wait for HS_CLOSE to reach the server and evict the channel from the meter.
  BOOST_CHECK(ces::waitUntil(
    [&] { return server->_channelMeter()->snapshot().empty(); }));
  server->_channelMeter()->_runTick();
  BOOST_CHECK_EQUAL(server->_channelMeter()->snapshot().size(), 0u);
}

// 4b. A channel that closes between two ticks pays for its last stretch at
//     the close. One short connection (open, one round trip, close) charges
//     its payer with no tick, and a tick after the close charges nothing more.
//     The meter's own tick is 60 s away, so no tick runs before the close.
BOOST_FIXTURE_TEST_CASE(BillsTheLastStretchAtClose, NetBillFixture) {
  ces::KeyPair payer;
  const auto payerKey = payer.getPublicKeyAsHash();
  server->_brr(payerKey, 10'000'000);

  NbTestPeer peer;
  BOOST_REQUIRE(peer.start() != 0);
  auto stream = peer.selectAndOpen(rpcPort, "/ces/test/echo/1", payer);
  BOOST_REQUIRE(stream != nullptr);
  BOOST_REQUIRE_EQUAL(peer.echo(stream, std::string(4096, 'x')),
                      std::string(4096, 'x'));
  server->_drainLogic();
  const int64_t before = server->_balanceOf(payerKey);

  peer.closeStream();
  stream.reset();
  // Between ticks only the close makes the meter forget a channel. The
  // close posts the debit to the logic strand before that, so a drain after
  // it sees the debit.
  BOOST_REQUIRE(ces::waitUntil(
    [&] { return server->_channelMeter()->snapshot().empty(); }));
  server->_drainLogic();
  const int64_t after = server->_balanceOf(payerKey);
  BOOST_CHECK_LT(after, before);

  server->_channelMeter()->_runTick();
  server->_drainLogic();
  BOOST_CHECK_EQUAL(server->_balanceOf(payerKey), after);
}

// 4c. A close after a tick bills only the use since that tick, not the
//     channel's whole life. The tick bills the round trip; the close bills
//     the close's own few bytes.
BOOST_FIXTURE_TEST_CASE(TheCloseBillsOnlyTheUseSinceTheTick, NetBillFixture) {
  ces::KeyPair payer;
  const auto payerKey = payer.getPublicKeyAsHash();
  server->_brr(payerKey, 10'000'000);

  NbTestPeer peer;
  BOOST_REQUIRE(peer.start() != 0);
  auto stream = peer.selectAndOpen(rpcPort, "/ces/test/echo/1", payer);
  BOOST_REQUIRE(stream != nullptr);
  BOOST_REQUIRE_EQUAL(peer.echo(stream, std::string(4096, 'x')),
                      std::string(4096, 'x'));
  server->_drainLogic();
  const int64_t b0 = server->_balanceOf(payerKey);
  server->_channelMeter()->_runTick();
  server->_drainLogic();
  const int64_t b1 = server->_balanceOf(payerKey);
  const int64_t tickDebit = b0 - b1;
  BOOST_REQUIRE_GT(tickDebit, 0);

  peer.closeStream();
  stream.reset();
  BOOST_REQUIRE(ces::waitUntil(
    [&] { return server->_channelMeter()->snapshot().empty(); }));
  server->_drainLogic();
  const int64_t closeDebit = b1 - server->_balanceOf(payerKey);
  BOOST_CHECK_GE(closeDebit, 0);
  BOOST_CHECK_LT(closeDebit, tickDebit);
}

// 4d. A final report (the channel ended) closes nothing when its payer cannot
//     pay: the id can already name a new channel. A tick report, the
//     control, closes the channel.
BOOST_FIXTURE_TEST_CASE(AFinalReportClosesNothing, NetBillFixture) {
  NbTestPeer peer;
  BOOST_REQUIRE(peer.start() != 0);
  auto stream = peer.selectAndOpen(rpcPort, "/ces/test/echo/1", testKey);
  BOOST_REQUIRE(stream != nullptr);
  auto rows = server->_channelMeter()->snapshot();
  BOOST_REQUIRE_EQUAL(rows.size(), 1u);

  ces::KeyPair broke;  // no account: every debit fails
  const auto brokePfx = ces::Account::getMapKey(broke.getPublicKeyAsHash());
  auto report = [&](bool final) {
    const ces::CesPlexUsage usage{.bytesSent = 1 << 20, .bytesReceived = 0,
                                  .memByteSeconds = 0, .ageSeconds = 1,
                                  .final = final};
    ces::runSync(server->_rpcTaskIOExecutor(), [&] {
      server->cesplexReportUsage(brokePfx, ces::HashPrefix{}, rows[0].peer,
                                 rows[0].channelId, usage);
    });
    server->_drainLogic();                                  // the debit fails
    ces::runSync(server->_rpcTaskIOExecutor(), [] {});      // its callback runs
  };

  report(true);
  BOOST_CHECK_EQUAL(server->_channelMeter()->snapshot().size(), 1u);
  report(false);
  BOOST_CHECK(ces::waitUntil(
    [&] { return server->_channelMeter()->snapshot().empty(); }));
  peer.closeStream();
}

// 4e. track() of a channel that the Rudp no longer has adds no row: a row
//     would bill a later channel of the same id.
BOOST_FIXTURE_TEST_CASE(TrackIgnoresAGoneChannel, NetBillFixture) {
  const minx::SockAddr gone(boost::asio::ip::make_address("::1"), 9);
  server->_channelMeter()->track(gone, 77, "plex:/gone", ces::HashPrefix{1});
  BOOST_CHECK(server->_channelMeter()->snapshot().empty());
}

// 5. Rate-driven debit + insufficient-funds eviction. Open a channel
//    bound to a key whose account has been drained to ~zero, run
//    a tick that incurs a small debit, observe the channel get
//    closed by ChannelMeter because the debit failed.
BOOST_FIXTURE_TEST_CASE(EvictsOnInsufficientFunds, NetBillFixture) {
  // Use a fresh key (NOT testKey, which the fixture funds heavily).
  ces::KeyPair brokeKey;
  // Fund 1 raw. NetBillFixture sets feeFileRent = 1, which floors
  // feeNetKiBSent / feeNetKiBReceived to 1 raw/KiB. A 4 KiB round-trip
  // (EchoHandler's max) moves >= 8 KiB total (>= 8 raw), strictly exceeding
  // the 1-raw balance even when deltaAgeSec == 0.
  server->_brr(brokeKey.getPublicKeyAsHash(), 1);

  NbTestPeer peer;
  BOOST_REQUIRE(peer.start() != 0);
  auto stream = peer.selectAndOpen(rpcPort, "/ces/test/echo/1", brokeKey);
  BOOST_REQUIRE(stream != nullptr);

  // Drive a 4 KiB round-trip so the byte deltas strictly exceed 1 raw.
  auto reply = peer.echo(stream, std::string(4096, 'x'));
  BOOST_REQUIRE_EQUAL(reply, std::string(4096, 'x'));

  // Drain boot tasks (deployBuiltinVmPrograms) and _brr(brokeKey, 1) on the
  // logic strand before triggering the billing tick.
  server->_drainLogic();

  // Trigger a tick — debit (>= 8 raw) exceeds the 1-raw balance, so
  // ChannelMeter posts an insufficient-funds close back to rpcTaskIO_.
  server->_channelMeter()->_runTick();

  // Wait deterministically for the debit on logicStrand and its closeChannel
  // callback on rpcTaskIO_ (instead of a fixed wall-clock sleep).
  server->_drainLogic();
  ces::runSync(server->_rpcTaskIOExecutor(), [] {});
  BOOST_REQUIRE(ces::waitUntil(
    [&] { return server->_channelMeter()->snapshot().empty(); }));

  // A second tick walks the bill map; the now-dead channel stays evicted.
  server->_channelMeter()->_runTick();
  auto rows = server->_channelMeter()->snapshot();
  BOOST_CHECK_EQUAL(rows.size(), 0u);
}

// 6. Regression guard: real channel usage must be billed. The net meter rates
//    are derived non-zero in the CesServer ctor; if that derivation regresses
//    to 0 or priceNetUsage breaks, real usage would price to 0 and networking
//    would be free. At the configured (full / 0%-discount) rate a non-empty
//    tick costs > 0, and more usage costs strictly more (so a rates-to-0
//    regression - where everything collapses to 0 - is caught). An empty tick
//    is free. priceNetUsage is pure, so construct-only (no start()), mirroring
//    test_metrics.
BOOST_AUTO_TEST_CASE(RealNetUsageIsPriced) {
  auto dir = makeUniqueTempDir("net_usage_priced");
  minx::Hash priv; priv.fill(0x5A);
  ces::CesConfig cfg = makeTestConfig(
    dir, priv, std::numeric_limits<uint64_t>::max());
  ces::CesServer srv(cfg);

  ces::CesPlexUsage justOpen{};
  justOpen.ageSeconds = 1;                 // open one second, no bytes
  ces::CesPlexUsage traffic{};
  traffic.bytesSent      = 1500;
  traffic.bytesReceived  = 1500;
  traffic.memByteSeconds = 100000;
  traffic.ageSeconds     = 60;

  // Real usage is billed at the full (no-discount) rate.
  BOOST_CHECK_GT(srv.priceNetUsage(justOpen), 0u);
  BOOST_CHECK_GT(srv.priceNetUsage(traffic),  0u);
  // Rates are live: more usage costs strictly more. If the net rates regress to
  // 0, both go to 0 and this fails.
  BOOST_CHECK_GT(srv.priceNetUsage(traffic), srv.priceNetUsage(justOpen));
  // An empty tick is free.
  BOOST_CHECK_EQUAL(srv.priceNetUsage(ces::CesPlexUsage{}), 0u);

  fs::remove_all(dir);
}

// The channels of the server have a clock that never jumps. With the time of the
// day, a step of more than the idle time ends each channel, and bills its buffers
// for the hours that did not pass.
BOOST_FIXTURE_TEST_CASE(TheChannelsHaveAClockThatNeverJumps, NetBillFixture) {
  NbTestPeer peer;
  BOOST_REQUIRE(peer.start() != 0);
  auto stream = peer.selectAndOpen(rpcPort, "/ces/test/echo/1", testKey);
  BOOST_REQUIRE(stream != nullptr);

  const auto rows = server->_channelMeter()->snapshot();
  BOOST_REQUIRE_EQUAL(rows.size(), 1u);
  const auto now = static_cast<uint64_t>(
    std::chrono::duration_cast<std::chrono::microseconds>(
      std::chrono::steady_clock::now().time_since_epoch()).count());
  BOOST_CHECK_GT(rows[0].metrics.openedAtUs, 0u);
  BOOST_CHECK_LE(rows[0].metrics.openedAtUs, now);
  peer.closeStream();
}

// On a quiet server the discount brings the network prices to 0. An open channel
// still has a bill, so one whose payer has no account ends at the next tick.
BOOST_FIXTURE_TEST_CASE(AQuietServerEndsAnUnpaidChannel, NetBillFixture) {
  ces::KeyPair broke;   // no account
  NbTestPeer peer;
  BOOST_REQUIRE(peer.start() != 0);
  auto stream = peer.selectAndOpen(rpcPort, "/ces/test/echo/1", broke);
  BOOST_REQUIRE(stream != nullptr);
  const auto rows = server->_channelMeter()->snapshot();
  BOOST_REQUIRE_EQUAL(rows.size(), 1u);

  // What the meter reports of a channel that was open and quiet for one tick. The
  // pulse of the metrics can write the multiplier back, so set it in the same step.
  ces::runSync(server->_rpcTaskIOExecutor(), [&] {
    server->_testSetFeeMult(ces::FeeKind::Net, 0);
    server->cesplexReportUsage(rows[0].payerPfx, ces::HashPrefix{}, rows[0].peer,
                               rows[0].channelId,
                               ces::CesPlexUsage{.ageSeconds = 60});
  });
  server->_drainLogic();                               // the debit fails
  ces::runSync(server->_rpcTaskIOExecutor(), [] {});   // and ends the channel
  BOOST_CHECK(server->_channelMeter()->snapshot().empty());
  peer.closeStream();
}

BOOST_AUTO_TEST_SUITE_END()
