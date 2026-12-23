// ===========================================================================
// builtin:peer / /ces/peer/1 server-to-server mesh tests
// ===========================================================================
//
// Two layers:
//   PeerLinkLogic  - the pure reconcile decision (computePeerLinkActions):
//                    dial only higher-key dialable peers, drop links whose
//                    peer left the table. No I/O.
//   PeerLinkServer - the inbound path against a live rpc-enabled server via
//                    CesPlexClient: the bind gate (peers only) and the
//                    metering opt-out (peer channels are never metered).
//
// The full outbound mesh (one server dialing another) needs two
// rpc-enabled servers in one process, which the handler-singleton model
// does not support; that path is covered by the multi-process E2E harness.

#define BOOST_TEST_DYN_LINK
#include "test_common.h"

#include <ces/account.h>
#include <ces/client.h>
#include <ces/l2/peer_handler.h>
#include <ces/cesplex/session.h>
#include <ces/cesplex/meter.h>
#include <ces/server.h>
#include <ces/util/sync_call.h>

#include <boost/asio/ip/address.hpp>

#include <array>
#include <chrono>
#include <set>
#include <thread>
#include <vector>

using namespace ces;

namespace {

// A hash whose ordering is controlled by its first byte (operator< on
// std::array is lexicographic).
minx::Hash hkey(uint8_t b) {
  minx::Hash h;
  h.fill(0);
  h[0] = b;
  return h;
}

PeerLinkTarget tgt(const minx::Hash& k, bool dialable) {
  PeerLinkTarget t;
  t.ckey = k;
  t.dialable = dialable;
  if (dialable) {
    t.endpoint = minx::SockAddr(
      boost::asio::ip::make_address("127.0.0.1"), 9999);
  }
  return t;
}

bool pollLinked(CesServer* server, const minx::Hash& k, bool want) {
  return waitUntil([&] {
    return server->peerHandler() && server->peerHandler()->isLinked(k) == want;
  });
}

} // namespace

// ---------------------------------------------------------------------------
// Pure reconcile decision
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_SUITE(PeerLinkLogic)

BOOST_AUTO_TEST_CASE(EmptyNoActions) {
  auto a = computePeerLinkActions({}, hkey(0x10), {});
  BOOST_CHECK(a.toDial.empty());
  BOOST_CHECK(a.toDrop.empty());
}

BOOST_AUTO_TEST_CASE(DialsHigherKeyDialablePeer) {
  minx::Hash me = hkey(0x10), high = hkey(0x20);
  auto a = computePeerLinkActions({tgt(high, true)}, me, {});
  BOOST_REQUIRE_EQUAL(a.toDial.size(), 1u);
  BOOST_CHECK(a.toDial[0] == high);
  BOOST_CHECK(a.toDrop.empty());
}

BOOST_AUTO_TEST_CASE(DoesNotDialLowerKeyPeer) {
  // We are the higher-pubkey side; the lower side dials us. We wait.
  minx::Hash me = hkey(0x10), low = hkey(0x05);
  auto a = computePeerLinkActions({tgt(low, true)}, me, {});
  BOOST_CHECK(a.toDial.empty());
  BOOST_CHECK(a.toDrop.empty());
}

BOOST_AUTO_TEST_CASE(DoesNotDialNonDialablePeer) {
  minx::Hash me = hkey(0x10), high = hkey(0x20);
  auto a = computePeerLinkActions({tgt(high, false)}, me, {});
  BOOST_CHECK(a.toDial.empty());
  BOOST_CHECK(a.toDrop.empty());
}

BOOST_AUTO_TEST_CASE(DoesNotRedialLinkedPeer) {
  minx::Hash me = hkey(0x10), high = hkey(0x20);
  std::set<minx::Hash> links{high};
  auto a = computePeerLinkActions({tgt(high, true)}, me, links);
  BOOST_CHECK(a.toDial.empty());
  BOOST_CHECK(a.toDrop.empty());
}

BOOST_AUTO_TEST_CASE(DropsLinkToDepartedPeer) {
  minx::Hash me = hkey(0x10), gone = hkey(0x07);
  std::set<minx::Hash> links{gone};
  auto a = computePeerLinkActions({}, me, links);
  BOOST_REQUIRE_EQUAL(a.toDrop.size(), 1u);
  BOOST_CHECK(a.toDrop[0] == gone);
  BOOST_CHECK(a.toDial.empty());
}

BOOST_AUTO_TEST_CASE(MixedDialDropKeep) {
  minx::Hash me = hkey(0x10);
  minx::Hash high = hkey(0x20);        // dial (higher, dialable, unlinked)
  minx::Hash low = hkey(0x05);         // skip (lower side waits)
  minx::Hash linkedHigh = hkey(0x30);  // keep (already linked, still a peer)
  minx::Hash gone = hkey(0x40);        // drop (linked but not a peer)
  std::vector<PeerLinkTarget> peers{
    tgt(high, true), tgt(low, true), tgt(linkedHigh, true)};
  std::set<minx::Hash> links{linkedHigh, gone};
  auto a = computePeerLinkActions(peers, me, links);
  BOOST_REQUIRE_EQUAL(a.toDial.size(), 1u);
  BOOST_CHECK(a.toDial[0] == high);
  BOOST_REQUIRE_EQUAL(a.toDrop.size(), 1u);
  BOOST_CHECK(a.toDrop[0] == gone);
}

BOOST_AUTO_TEST_SUITE_END()

// ---------------------------------------------------------------------------
// Inbound bind: gate + metering opt-out against a live server
// ---------------------------------------------------------------------------

namespace {

struct PeerServerFixture {
  fs::path tempDir;
  std::unique_ptr<CesServer> server;
  uint16_t rpcPort = 0;

  PeerServerFixture() {
    blog::init();
    blog::set_level(blog::fatal);
    blog::set_level("plex", blog::fatal);
    tempDir = makeUniqueTempDir("peerlink_test");
    minx::Hash priv;
    priv.fill(0x5A);
    CesConfig cfg = makeTestConfig(
      tempDir, priv, std::numeric_limits<uint64_t>::max());
    cfg.rpcPort = 0;
    cfg.rpcAutoPort = true;
    cfg.cesplexMounts["/ces/peer/1"] = "builtin:peer";  // wire the mesh
    server = std::make_unique<CesServer>(cfg);
    server->start(0);
    rpcPort = server->_rpcBoundPort();
    BOOST_REQUIRE(rpcPort != 0);
  }

  ~PeerServerFixture() {
    if (server) server->stop(false);
    boost::system::error_code ec;
    fs::remove_all(tempDir, ec);
  }
};

// Read until the server closes the channel.
bool closedByServer(CesPlexClient& c) {
  const auto limit = std::chrono::steady_clock::now() + std::chrono::seconds(20);
  c.setDeadline(limit);
  ces::Bytes none;
  return !c.readExact(none, 1) && std::chrono::steady_clock::now() < limit;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(PeerLinkServer, PeerServerFixture)

// A non-peer's bind SUCCEEDS (every server speaks /ces/peer/1), but the
// handler refuses it: no link forms, the channel is closed. The peer-only
// gate lives in PeerHandler::serve, not in the bind handshake.
BOOST_AUTO_TEST_CASE(GateRejectsNonPeer) {
  KeyPair stranger;  // fresh key, not in the peer table
  minx::Hash strangerHash = stranger.getPublicKeyAsHash();
  CesPlexClient c;
  c.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  uint8_t rc = c.connect("localhost", rpcPort, ces::CES_PEER_PROTO, stranger);
  CES_CHECK_OK(rc);  // bind accepted; refusal is in the handler
  BOOST_CHECK(closedByServer(c));
  // No link is established for a non-peer.
  BOOST_CHECK(server->peerHandler() &&
              !server->peerHandler()->isLinked(strangerHash));
  c.disconnect();
}

// An entry that only an inbound PoW made is not a mesh peer: the PoW sender
// chose its key, and no one added or verified it.
BOOST_AUTO_TEST_CASE(GateRejectsInboundOnlyEntry) {
  KeyPair minerKey;
  minx::Hash minerHash = minerKey.getPublicKeyAsHash();
  server->_upsertPeerForTest(minerHash,
                             "127.0.0.1:" + std::to_string(rpcPort), 100);
  BOOST_REQUIRE(server->_setPeerVerifiedForTest(minerHash, false));
  CesPlexClient c;
  c.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  uint8_t rc = c.connect("localhost", rpcPort, ces::CES_PEER_PROTO, minerKey);
  CES_CHECK_OK(rc);
  BOOST_CHECK(closedByServer(c));
  BOOST_CHECK(server->peerHandler() &&
              !server->peerHandler()->isLinked(minerHash));
  c.disconnect();
}

// An entry that only an inbound PoW made is not a dial target either.
BOOST_AUTO_TEST_CASE(InboundOnlyEntryIsNotALinkTarget) {
  KeyPair minerKey;
  minx::Hash minerHash = minerKey.getPublicKeyAsHash();
  server->_testAddPeerWithRpc(minerHash, "127.0.0.1:" + std::to_string(rpcPort),
                              boost::asio::ip::make_address("127.0.0.1"),
                              rpcPort, /*outbound=*/false);
  auto isTarget = [&]() {
    for (const auto& t : server->_peerLinkTargets())
      if (t.ckey == minerHash) return true;
    return false;
  };
  BOOST_CHECK(!isTarget());
  server->_setPeerVerifiedForTest(minerHash, true);
  BOOST_CHECK(isTarget());
}

// A peer pubkey binds OK, the link registers, and the channel is never
// metered. Added with rpcPort 0 (member but non-dialable) so the server's
// own reconcile cannot race an outbound dial against this inbound bind.
BOOST_AUTO_TEST_CASE(GateAcceptsPeerUnmeteredAndLinks) {
  KeyPair peerKey;
  minx::Hash peerHash = peerKey.getPublicKeyAsHash();
  server->_testAddPeerWithRpc(
    peerHash, "127.0.0.1:0",
    boost::asio::ip::make_address("127.0.0.1"), 0);

  CesPlexClient c;
  c.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  uint8_t rc = c.connect("localhost", rpcPort, ces::CES_PEER_PROTO, peerKey);
  CES_REQUIRE_OK(rc);

  BOOST_CHECK(pollLinked(server.get(), peerHash, true));

  // The /ces/peer/1 channel must not appear in the ChannelMeter.
  auto snaps = server->_channelMeter()->snapshot();
  for (const auto& s : snaps) {
    BOOST_CHECK(s.tag.find("/ces/peer/1") == std::string::npos);
  }

  // Reconcile tears the live link down once the peer leaves the table.
  server->_removePeer(peerHash);
  server->peerHandler()->reconcileNow();
  BOOST_CHECK(!server->peerHandler()->isLinked(peerHash));

  c.disconnect();
}

// Regression: peer is no longer auto-mounted. With /ces/peer/1 absent from
// [cesplex_mounts] the mesh handler is not created, even with the plex port up.
// (The fixture above wires it, so its cases cover the mounted case.)
BOOST_AUTO_TEST_CASE(PeerNotMountedWhenNotWired) {
  fs::path d = makeUniqueTempDir("peerlink_unwired");
  minx::Hash priv; priv.fill(0x5B);
  CesConfig cfg = makeTestConfig(d, priv, std::numeric_limits<uint64_t>::max());
  cfg.rpcPort = 0;
  cfg.rpcAutoPort = true;
  cfg.cesplexMounts["/ces/file/1"] = "builtin:file";  // rpc up, but peer absent
  cfg.cesFileStoreMaxBytes = 1024;
  auto s = std::make_unique<CesServer>(cfg);
  s->start(0);  // ephemeral main port (the fixture server already holds 53830)
  BOOST_REQUIRE(s->_rpcBoundPort() != 0);
  BOOST_CHECK(s->fileHandler() != nullptr);   // file wired -> mounted
  BOOST_CHECK(s->peerHandler() == nullptr);   // peer not wired -> not mounted
  s->stop(false);
  boost::system::error_code ec; fs::remove_all(d, ec);
}

// A peer whose main port does not answer the probe keeps a link that works.
// The gate takes its dial at any time, so a drop here would only make the link
// go down and up at each reconcile.
BOOST_AUTO_TEST_CASE(AnUnreachablePeerKeepsItsLink) {
  KeyPair peerKey;
  minx::Hash peerHash = peerKey.getPublicKeyAsHash();
  server->_testAddPeerWithRpc(
    peerHash, "127.0.0.1:0",
    boost::asio::ip::make_address("127.0.0.1"), 0);

  CesPlexClient c;
  c.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(c.connect("localhost", rpcPort, ces::CES_PEER_PROTO, peerKey));
  BOOST_REQUIRE(pollLinked(server.get(), peerHash, true));

  // A new address clears `reachable`, as a failed probe does.
  server->_upsertPeerForTest(peerHash, "127.0.0.1:9", 0);
  BOOST_REQUIRE(!server->_isPeerReachable(peerHash));
  BOOST_REQUIRE(server->_isPeerByKey(peerHash));
  server->peerHandler()->reconcileNow();
  BOOST_CHECK(server->peerHandler()->isLinked(peerHash));

  // It is not dialed while it does not answer.
  for (const auto& t : server->_peerLinkTargets())
    if (t.ckey == peerHash) BOOST_CHECK(!t.dialable);
  c.disconnect();
}

BOOST_AUTO_TEST_SUITE_END()

// ---------------------------------------------------------------------------
// Bidirectional keepalive & dead-link auto-reconnect across restarts
// ---------------------------------------------------------------------------

namespace {

// The ping and the reconcile are fast. The dead time is longer than any wait here, so
// it passes only when _testAgeLink says so, and never on a slow machine.
constexpr std::chrono::milliseconds kPing{10};
constexpr std::chrono::seconds      kDead{600};
constexpr std::chrono::milliseconds kRec{10};

// The link to `k` has both its channels, and each one got a byte not long ago.
bool waitFresh(CesServer& s, const minx::Hash& k) {
  return waitUntil([&] {
    const auto age = s.peerHandler()->_testAgeLink(k);
    return age.up == 2 && age.silence < kDead / 2;
  });
}

// How many addresses the rpc Rudp of `s` has a channel to.
size_t rudpPeers(CesServer& s) {
  return runSync(s._rpcTaskIOExecutor(), [&] { return s._rpcRudp()->peerCount(); });
}

CesConfig makeKeepaliveServerConfig(const fs::path& dir, const minx::Hash& priv,
                                    uint16_t rpcPort) {
  CesConfig cfg = makeTestConfig(dir, priv, std::numeric_limits<uint64_t>::max());
  cfg.minDiff = 1;
  cfg.feeAccount = 0;
  cfg.feeTx = 0;
  cfg.feeQuery = 0;
  cfg.noncelessDelaySecs = 0;
  cfg.rpcPort = rpcPort;
  cfg.rpcAutoPort = (rpcPort == 0);
  cfg.cesplexMounts["/ces/peer/1"] = "builtin:peer";
  // Room for the two channels of one link, so dead ones are in the way of the next.
  cfg.rpcRudpMaxChannelsPerPeer = 2;
  return cfg;
}

} // namespace

BOOST_AUTO_TEST_SUITE(PeerLinkKeepalive)

// An idle peer link stays alive past the dead timeout via ping/pong, detects
// an acceptor stop/restart automatically with zero traffic and no manual
// reconcile, heals on its own, and allows a cross-server transfer to succeed.
BOOST_AUTO_TEST_CASE(IdleLinkHealsAfterAcceptorRestart) {
  blog::init();
  blog::set_level(blog::fatal);
  blog::set_level("plex", blog::fatal);

  fs::path dirA = makeUniqueTempDir("peerka_a");
  fs::path dirB = makeUniqueTempDir("peerka_b");

  // Pick two server keys so dialer < acceptor deterministically.
  minx::Hash priv1, priv2;
  priv1.fill(0x31);
  priv2.fill(0x32);
  KeyPair kp1(priv1), kp2(priv2);
  const bool k1Lower = kp1.getPublicKeyAsHash() < kp2.getPublicKeyAsHash();
  const minx::Hash dialerPriv   = k1Lower ? priv1 : priv2;
  const minx::Hash acceptorPriv = k1Lower ? priv2 : priv1;

  auto dialer = std::make_unique<CesServer>(
      makeKeepaliveServerConfig(dirA, dialerPriv, 0));
  const uint16_t dialerMainPort = dialer->start(0);
  const uint16_t dialerRpcPort  = dialer->_rpcBoundPort();
  BOOST_REQUIRE(dialerMainPort > 0 && dialerRpcPort > 0);
  const minx::Hash dialerPub = dialer->_serverKeyPair().getPublicKeyAsHash();

  auto acceptor = std::make_unique<CesServer>(
      makeKeepaliveServerConfig(dirB, acceptorPriv, 0));
  const uint16_t acceptorMainPort = acceptor->start(0);
  const uint16_t acceptorRpcPort  = acceptor->_rpcBoundPort();
  BOOST_REQUIRE(acceptorMainPort > 0 && acceptorRpcPort > 0);
  const minx::Hash acceptorPub = acceptor->_serverKeyPair().getPublicKeyAsHash();
  BOOST_REQUIRE(dialerPub < acceptorPub);

  const auto v6lo = boost::asio::ip::address(
      boost::asio::ip::address_v6::loopback());
  const std::string acceptorMainAddr =
      "127.0.0.1:" + std::to_string(acceptorMainPort);
  const std::string dialerMainAddr =
      "127.0.0.1:" + std::to_string(dialerMainPort);

  auto wirePeers = [&](CesServer* d, CesServer* a) {
    d->_testAddPeerWithRpc(acceptorPub, acceptorMainAddr, v6lo, acceptorRpcPort);
    a->_testAddPeerWithRpc(dialerPub, dialerMainAddr, v6lo, dialerRpcPort);
  };
  wirePeers(dialer.get(), acceptor.get());

  dialer->peerHandler()->_testSetTimings(kPing, kDead, kRec);
  acceptor->peerHandler()->_testSetTimings(kPing, kDead, kRec);
  dialer->peerHandler()->reconcileNow();

  BOOST_REQUIRE(waitFresh(*dialer, acceptorPub));
  BOOST_REQUIRE(waitFresh(*acceptor, dialerPub));

  // Idle link stays alive well past kDead: each time that most of it passes, a
  // ping/pong on each channel makes both sides fresh again.
  for (int i = 0; i < 3; ++i) {
    BOOST_REQUIRE_EQUAL(
        dialer->peerHandler()->_testAgeLink(acceptorPub, kDead * 2 / 3).up, 2);
    BOOST_REQUIRE_EQUAL(
        acceptor->peerHandler()->_testAgeLink(dialerPub, kDead * 2 / 3).up, 2);
    BOOST_REQUIRE(waitFresh(*dialer, acceptorPub));
    BOOST_REQUIRE(waitFresh(*acceptor, dialerPub));
  }
  BOOST_CHECK(dialer->peerHandler()->isLinked(acceptorPub));
  BOOST_CHECK(acceptor->peerHandler()->isLinked(dialerPub));

  // Immediate acceptor restart on the exact same ports while the link is idle:
  // new acceptor starts with no link; dialer must detect dead channels via
  // missed keepalives, tear them down, and reconnect automatically.
  acceptor->stop(false);
  acceptor.reset();
  acceptor = std::make_unique<CesServer>(
      makeKeepaliveServerConfig(dirB, acceptorPriv, acceptorRpcPort));
  BOOST_REQUIRE_EQUAL(acceptor->start(acceptorMainPort), acceptorMainPort);
  BOOST_REQUIRE_EQUAL(acceptor->_rpcBoundPort(), acceptorRpcPort);
  acceptor->peerHandler()->_testSetTimings(kPing, kDead, kRec);
  acceptor->_testAddPeerWithRpc(dialerPub, dialerMainAddr, v6lo, dialerRpcPort);
  BOOST_REQUIRE(!acceptor->peerHandler()->isLinked(dialerPub));

  // The dialer still has its two dead channels. Now their dead time passes.
  BOOST_REQUIRE_EQUAL(
      dialer->peerHandler()->_testAgeLink(acceptorPub, kDead).up, 2);

  // No reconcileNow(), no app traffic on dialer: keepalive alone heals the link.
  // Poll both sides: the acceptor establishes on bind msg 3 before msg 4 lands
  // back on the dialer.
  BOOST_REQUIRE_MESSAGE(
      waitFresh(*acceptor, dialerPub),
      "idle peer link did not self-heal on acceptor after restart");
  BOOST_REQUIRE_MESSAGE(
      waitFresh(*dialer, acceptorPub),
      "idle peer link did not self-heal on dialer after restart");

  // Verify a cross-server transfer from dialer to restarted acceptor succeeds.
  KeyPair alice, bob;
  dialer->_brr(alice.getPublicKeyAsHash(), 10000);
  dialer->_drainLogic();
  acceptor->_brr(dialerPub, 50000);
  acceptor->_drainLogic();
  dialer->_markPeerReachable(acceptorPub, acceptorMainAddr);

  {
    boost::asio::ip::udp::endpoint ep(
        boost::asio::ip::address_v6::loopback(), dialerMainPort);
    CesClient client(ep, false);
    client.setKey(alice);
    client.start(0);
    BOOST_REQUIRE(client.connect());
    int64_t newBal = 0;
    CES_REQUIRE_OK(client.crossTransfer(
        bob.getPublicKeyAsHash(), 4000, acceptorMainAddr, newBal));
    BOOST_CHECK_EQUAL(newBal, 6000);
    client.disconnect();
    client.stop();
  }

  BOOST_REQUIRE(waitUntilSettled(std::array{dialer.get(), acceptor.get()}));
  acceptor->_drainLogic();
  BOOST_CHECK_EQUAL(acceptor->_balanceOf(bob.getPublicKeyAsHash()), 4000);

  // Stop acceptor and leave it down: dialer drops isLinked to false cleanly.
  acceptor->stop(false);
  acceptor.reset();
  dialer->peerHandler()->_testAgeLink(acceptorPub, kDead);
  BOOST_CHECK_MESSAGE(
      pollLinked(dialer.get(), acceptorPub, false),
      "dialer did not drop dead link after acceptor stopped");

  dialer->stop(false);
  dialer.reset();
  boost::system::error_code ec;
  fs::remove_all(dirA, ec);
  fs::remove_all(dirB, ec);
}

// Dialer restarts on the exact same rpcPort, and acceptor has no room beside the
// dead inbound channels: its keepalive clears them so the new dialer reconnects
// automatically.
BOOST_AUTO_TEST_CASE(IdleLinkHealsAfterDialerRestartOnSamePort) {
  blog::init();
  blog::set_level(blog::fatal);
  blog::set_level("plex", blog::fatal);

  fs::path dirA = makeUniqueTempDir("peerka_da");
  fs::path dirB = makeUniqueTempDir("peerka_db");

  minx::Hash priv1, priv2;
  priv1.fill(0x41);
  priv2.fill(0x42);
  KeyPair kp1(priv1), kp2(priv2);
  const bool k1Lower = kp1.getPublicKeyAsHash() < kp2.getPublicKeyAsHash();
  const minx::Hash dialerPriv   = k1Lower ? priv1 : priv2;
  const minx::Hash acceptorPriv = k1Lower ? priv2 : priv1;

  auto dialer = std::make_unique<CesServer>(
      makeKeepaliveServerConfig(dirA, dialerPriv, 0));
  const uint16_t dialerMainPort = dialer->start(0);
  const uint16_t dialerRpcPort  = dialer->_rpcBoundPort();
  BOOST_REQUIRE(dialerMainPort > 0 && dialerRpcPort > 0);
  const minx::Hash dialerPub = dialer->_serverKeyPair().getPublicKeyAsHash();

  auto acceptor = std::make_unique<CesServer>(
      makeKeepaliveServerConfig(dirB, acceptorPriv, 0));
  const uint16_t acceptorMainPort = acceptor->start(0);
  const uint16_t acceptorRpcPort  = acceptor->_rpcBoundPort();
  BOOST_REQUIRE(acceptorMainPort > 0 && acceptorRpcPort > 0);
  const minx::Hash acceptorPub = acceptor->_serverKeyPair().getPublicKeyAsHash();
  BOOST_REQUIRE(dialerPub < acceptorPub);

  const auto v6lo = boost::asio::ip::address(
      boost::asio::ip::address_v6::loopback());
  const std::string acceptorMainAddr =
      "127.0.0.1:" + std::to_string(acceptorMainPort);
  const std::string dialerMainAddr =
      "127.0.0.1:" + std::to_string(dialerMainPort);

  dialer->_testAddPeerWithRpc(acceptorPub, acceptorMainAddr, v6lo, acceptorRpcPort);
  acceptor->_testAddPeerWithRpc(dialerPub, dialerMainAddr, v6lo, dialerRpcPort);

  dialer->peerHandler()->_testSetTimings(kPing, kDead, kRec);
  acceptor->peerHandler()->_testSetTimings(kPing, kDead, kRec);
  dialer->peerHandler()->reconcileNow();

  BOOST_REQUIRE(waitFresh(*dialer, acceptorPub));
  BOOST_REQUIRE(waitFresh(*acceptor, dialerPub));

  // Restart dialer on the exact same ports.
  dialer->stop(false);
  dialer.reset();
  dialer = std::make_unique<CesServer>(
      makeKeepaliveServerConfig(dirA, dialerPriv, dialerRpcPort));
  BOOST_REQUIRE_EQUAL(dialer->start(dialerMainPort), dialerMainPort);
  BOOST_REQUIRE_EQUAL(dialer->_rpcBoundPort(), dialerRpcPort);
  dialer->_testAddPeerWithRpc(acceptorPub, acceptorMainAddr, v6lo, acceptorRpcPort);

  // The dead channels have both places at acceptor, so a dial is refused.
  dialer->peerHandler()->reconcileNow();
  BOOST_REQUIRE(waitUntil([&] { return rudpPeers(*dialer) == 0; }));
  BOOST_REQUIRE(!dialer->peerHandler()->isLinked(acceptorPub));

  // Their dead time passes. Acceptor closes them, and a later dial gets in.
  dialer->peerHandler()->_testSetTimings(kPing, kDead, kRec);
  BOOST_REQUIRE_EQUAL(
      acceptor->peerHandler()->_testAgeLink(dialerPub, kDead).up, 2);
  BOOST_REQUIRE_MESSAGE(
      waitFresh(*dialer, acceptorPub),
      "dialer did not reconnect after restarting on the same rpcPort");
  BOOST_REQUIRE_MESSAGE(
      waitFresh(*acceptor, dialerPub),
      "acceptor did not link after dialer restarted on the same rpcPort");

  dialer->stop(false);
  acceptor->stop(false);
  dialer.reset();
  acceptor.reset();
  boost::system::error_code ec;
  fs::remove_all(dirA, ec);
  fs::remove_all(dirB, ec);
}

BOOST_AUTO_TEST_SUITE_END()
