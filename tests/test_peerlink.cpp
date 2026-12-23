// ===========================================================================
// builtin:peer / /ces/peer/1 server-to-server mesh tests
// ===========================================================================
//
// Three layers:
//   PeerLinkLogic     - the pure reconcile decision (computePeerLinkActions):
//                       dial only higher-key dialable peers, drop links whose
//                       peer left the table. No I/O.
//   PeerLinkServer    - the inbound path against a live rpc-enabled server via
//                       CesPlexClient: the bind gate (peers only) and the
//                       metering opt-out (peer channels are never metered).
//   PeerLinkKeepalive - two servers in one process: the link while it is idle,
//                       after a restart of each side, and after its dead time.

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

// Both channels of the link to `k` end when its dead time passes. A last packet can come
// late and make a channel fresh again, so the time passes more than once.
bool endsBySilence(CesServer& s, const minx::Hash& k) {
  PeerHandler& h = *s.peerHandler();
  return h._testAgeLink(k).up == 2 &&
         waitUntil([&] { return h._testAgeLink(k, kDead).up == 0; }) && !h.isLinked(k);
}

// Two servers that are peers. The one with the lower key dials. One that starts again
// has its old ports.
struct LinkPair {
  struct Node {
    fs::path dir = makeUniqueTempDir("peerka");
    minx::Hash priv{}, pub{};
    uint16_t mainPort = 0, rpcPort = 0;
    std::unique_ptr<CesServer> server;

    std::string address() const { return "127.0.0.1:" + std::to_string(mainPort); }
  };
  Node dialer, acceptor;

  LinkPair() {
    blog::init();
    blog::set_level(blog::fatal);
    blog::set_level("plex", blog::fatal);
    dialer.priv.fill(0x31);
    acceptor.priv.fill(0x32);
    for (Node* n : {&dialer, &acceptor}) n->pub = KeyPair(n->priv).getPublicKeyAsHash();
    if (acceptor.pub < dialer.pub) {
      std::swap(acceptor.priv, dialer.priv);
      std::swap(acceptor.pub, dialer.pub);
    }
    start(dialer);
    start(acceptor);
    addPeer(dialer, acceptor);
    addPeer(acceptor, dialer);
  }

  ~LinkPair() {
    for (Node* n : {&dialer, &acceptor}) {
      stop(*n);
      boost::system::error_code ec;
      fs::remove_all(n->dir, ec);
    }
  }

  static void start(Node& n) {
    n.server = std::make_unique<CesServer>(
        makeKeepaliveServerConfig(n.dir, n.priv, n.rpcPort));
    const uint16_t mainPort = n.server->start(n.mainPort);
    const uint16_t rpcPort = n.server->_rpcBoundPort();
    BOOST_REQUIRE(mainPort != 0 && rpcPort != 0);
    BOOST_REQUIRE(n.mainPort == 0 || (n.mainPort == mainPort && n.rpcPort == rpcPort));
    n.mainPort = mainPort;
    n.rpcPort = rpcPort;
    n.server->peerHandler()->_testSetTimings(kPing, kDead, kRec);
  }

  static void stop(Node& n) {
    if (n.server) n.server->stop(false);
    n.server.reset();
  }

  static void addPeer(Node& n, const Node& peer) {
    n.server->_testAddPeerWithRpc(peer.pub, peer.address(),
                                  boost::asio::ip::address_v6::loopback(), peer.rpcPort);
  }

  // Both sides have both channels, and each one got a byte not long ago.
  bool linked() {
    return waitFresh(*dialer.server, acceptor.pub) && waitFresh(*acceptor.server, dialer.pub);
  }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(PeerLinkKeepalive, LinkPair)

// An idle peer link stays alive past the dead timeout via ping/pong, finds an acceptor
// restart with zero traffic, a manual reconcile or the dead time, heals on its own, and
// allows a cross-server transfer to succeed.
BOOST_AUTO_TEST_CASE(IdleLinkHealsAfterAcceptorRestart) {
  BOOST_REQUIRE(linked());

  // Each time that most of the dead time passes, a ping/pong on each channel makes both
  // sides fresh again.
  for (int i = 0; i < 3; ++i) {
    BOOST_REQUIRE_EQUAL(
        dialer.server->peerHandler()->_testAgeLink(acceptor.pub, kDead * 2 / 3).up, 2);
    BOOST_REQUIRE_EQUAL(
        acceptor.server->peerHandler()->_testAgeLink(dialer.pub, kDead * 2 / 3).up, 2);
    BOOST_REQUIRE(linked());
  }
  BOOST_CHECK(dialer.server->peerHandler()->isLinked(acceptor.pub));
  BOOST_CHECK(acceptor.server->peerHandler()->isLinked(dialer.pub));

  // The new acceptor does not know the channels of the dialer, and says so to a probe.
  stop(acceptor);
  start(acceptor);
  addPeer(acceptor, dialer);
  BOOST_REQUIRE_MESSAGE(linked(), "the link did not heal after a restart of the acceptor");

  // A cross-server transfer from the dialer to the new acceptor succeeds.
  KeyPair alice, bob;
  dialer.server->_brr(alice.getPublicKeyAsHash(), 10000);
  dialer.server->_drainLogic();
  acceptor.server->_brr(dialer.pub, 50000);
  acceptor.server->_drainLogic();
  dialer.server->_markPeerReachable(acceptor.pub, acceptor.address());

  {
    boost::asio::ip::udp::endpoint ep(
        boost::asio::ip::address_v6::loopback(), dialer.mainPort);
    CesClient client(ep, false);
    client.setKey(alice);
    client.start(0);
    BOOST_REQUIRE(client.connect());
    int64_t newBal = 0;
    CES_REQUIRE_OK(client.crossTransfer(
        bob.getPublicKeyAsHash(), 4000, acceptor.address(), newBal));
    BOOST_CHECK_EQUAL(newBal, 6000);
    client.disconnect();
    client.stop();
  }

  BOOST_REQUIRE(waitUntilSettled(std::array{dialer.server.get(), acceptor.server.get()}));
  acceptor.server->_drainLogic();
  BOOST_CHECK_EQUAL(acceptor.server->_balanceOf(bob.getPublicKeyAsHash()), 4000);
}

// The dead channels of the old dialer take all the places that the acceptor has for its
// address. The first dials can get a refusal, until a probe of the acceptor tells it
// that the new dialer does not know them.
BOOST_AUTO_TEST_CASE(IdleLinkHealsAfterDialerRestartOnSamePort) {
  BOOST_REQUIRE(linked());
  stop(dialer);
  start(dialer);
  addPeer(dialer, acceptor);
  BOOST_REQUIRE_MESSAGE(linked(), "the link did not heal after a restart of the dialer");
}

// Nobody answers the probes for a server that is gone. The dead time ends its channels
// on each side, and their places are free when it comes back.
BOOST_AUTO_TEST_CASE(TheDeadTimeEndsTheChannelsOfAPeerThatIsGone) {
  BOOST_REQUIRE(linked());
  stop(dialer);
  BOOST_REQUIRE(endsBySilence(*acceptor.server, dialer.pub));
  BOOST_REQUIRE(waitUntil([&] { return rudpPeers(*acceptor.server) == 0; }));

  start(dialer);
  addPeer(dialer, acceptor);
  BOOST_REQUIRE(linked());
  stop(acceptor);
  BOOST_REQUIRE(endsBySilence(*dialer.server, acceptor.pub));
}

BOOST_AUTO_TEST_SUITE_END()
