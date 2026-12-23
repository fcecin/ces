// test_peerfunder.cpp -- smoke test for the shipped peerfunder /s/ extension.
// peerfunder transfers a bounded amount from its program account to each
// reachable peer every tick (seeding channel liquidity). The smoke: a real
// server running the real extension funds a reachable peer, so that peer's
// account on the funder's ledger grows. Catches fundamental breakage (the
// extension launching, reading peers, and emitting transfers).

#include "test_ext_common.h"
#include "test_lua_conn_common.h"
#include "test_compute_wait.h"

using namespace ces;
using namespace ces::exttest;

namespace {

// An open dial of `who` into the console of the program `pid`.
struct Console {
  PlexLuaPeer p;
  PlexLineReader rd{p};

  Console(const ExtNode& n, const KeyPair& who, uint64_t pid) {
    BOOST_REQUIRE(p.start() != 0);
    ces::BindDigest bindDigest{};
    BOOST_REQUIRE(p.bind(n.rpcPort, who, bindDigest));
    CES_REQUIRE_RC_EQ(p.attach(who, bindDigest, pid).status, CES_OK);
  }
  ~Console() { p.closeStream(); }

  // Send one line, and give back the reply.
  std::string ask(const std::string& line) {
    const std::string q = line + "\n";
    BOOST_REQUIRE(peerWrite(p, ces::Bytes(q.begin(), q.end())));
    return rd.nextLine();
  }
};

}  // namespace

BOOST_AUTO_TEST_SUITE(PeerfunderSmokeTests)

BOOST_AUTO_TEST_CASE(FundsReachablePeer) {
  blog::init();
  blog::set_level(blog::fatal);
  const std::string childBin = ces::e2e::findBinary("cesluajitd");

  // require_inbound=0: no PoW is exchanged in-process, so fund any reachable
  // peer. Fast tick, a small per-peer amount well under the program budget.
  const std::string conf =
    "emit_ms = 20\nemit_per_peer = 1000000\nper_peer_cap = 0"
    "\nmin_reserve = 0\nrequire_inbound = 0\n";

  ExtNode a;
  startExtNode(a, 0, childBin, "peerfunder", conf);

  // A reachable peer to fund. peerfunder only does local ledger transfers, so
  // the peer need not be a live server -- a reachable table entry is enough.
  KeyPair peer;
  const minx::Hash peerPub = peer.getPublicKeyAsHash();
  a.server->_testAddPeerWithRpc(
    peerPub, "127.0.0.1:1", boost::asio::ip::make_address("127.0.0.1"), 1);

  // Observe the peer's balance on A's ledger climb as peerfunder emits.
  BOOST_CHECK_MESSAGE(
    waitUntil([&] { return balanceOnLedger(a.server.get(), peerPub) > 0; }),
    "peerfunder never funded the reachable peer");

  stopExt(a);
}

// Whoever mines one solution can write the address of another live server into it. Such
// a key is not paid. A peer whose server signed with its key is.
BOOST_AUTO_TEST_CASE(FundsOnlyVerifiedInboundPeers) {
  blog::init();
  blog::set_level(blog::fatal);
  ExtNode a;
  startExtNode(a, 0, ces::e2e::findBinary("cesluajitd"), "peerfunder",
               "emit_ms = 3600000\nemit_per_peer = 1000000\nrequire_inbound = 1\n");
  KeyPair claimed, proven;
  const minx::Hash claimedPub = claimed.getPublicKeyAsHash();
  const minx::Hash provenPub = proven.getPublicKeyAsHash();
  for (const auto& key : {claimedPub, provenPub}) {
    a.server->_upsertPeerForTest(key, "127.0.0.1:1", 16'384'000);   // one solution
    a.server->_markPeerReachable(key, "127.0.0.1:1");
  }
  BOOST_REQUIRE(a.server->_setPeerVerifiedForTest(provenPub, true));

  const uint64_t pid = waitExtListening(a, "peerfunder");
  {
    Console console(a, a.server->_serverKeyPair(), pid);
    BOOST_CHECK_EQUAL(console.ask("emit").rfind("emitted=1 ", 0), 0u);
  }
  BOOST_CHECK_EQUAL(balanceOnLedger(a.server.get(), provenPub), 1000000);
  BOOST_CHECK_EQUAL(balanceOnLedger(a.server.get(), claimedPub), 0);
  stopExt(a);
}

// The console takes a command that moves credits, or that changes who gets them,
// from the owner only. The other commands answer everybody.
BOOST_AUTO_TEST_CASE(OnlyTheOwnerCommandsTheFunder) {
  blog::init();
  blog::set_level(blog::fatal);
  // No tick comes in the test, so each payment is from the console.
  const std::string conf =
    "emit_ms = 3600000\nemit_per_peer = 1000000\nrequire_inbound = 0\n";
  ExtNode a;
  startExtNode(a, 0, ces::e2e::findBinary("cesluajitd"), "peerfunder", conf);

  KeyPair peer, stranger;
  const minx::Hash peerPub = peer.getPublicKeyAsHash();
  a.server->_testAddPeerWithRpc(
    peerPub, "127.0.0.1:1", boost::asio::ip::make_address("127.0.0.1"), 1);
  a.server->_brr(stranger.getPublicKeyAsHash(), 10'000'000'000);
  a.server->_drainLogic();

  const uint64_t pid = waitExtListening(a, "peerfunder");
  {
    Console console(a, stranger, pid);
    BOOST_CHECK_EQUAL(console.ask("emit"), "err not_owner");
    BOOST_CHECK_EQUAL(console.ask("blacklist " + minx::hashToString(peerPub)),
                      "err not_owner");
    BOOST_CHECK_EQUAL(balanceOnLedger(a.server.get(), peerPub), 0);
    BOOST_CHECK_EQUAL(console.ask("status").rfind("budget=", 0), 0u);
  }
  {
    Console console(a, a.server->_serverKeyPair(), pid);
    BOOST_CHECK_EQUAL(console.ask("emit").rfind("emitted=1 ", 0), 0u);
    BOOST_CHECK_EQUAL(balanceOnLedger(a.server.get(), peerPub), 1000000);
  }
  stopExt(a);
}

// A blacklist that comes with a new config works at once. A config with no such line, as
// the form of the panel sends it, keeps the list.
BOOST_AUTO_TEST_CASE(ANewConfigBringsItsBlacklist) {
  blog::init();
  blog::set_level(blog::fatal);
  const std::string conf =
    "emit_ms = 3600000\nemit_per_peer = 1000000\nrequire_inbound = 0\n";
  ExtNode a;
  startExtNode(a, 0, ces::e2e::findBinary("cesluajitd"), "peerfunder", conf);
  KeyPair peer;
  const minx::Hash peerPub = peer.getPublicKeyAsHash();
  a.server->_testAddPeerWithRpc(
    peerPub, "127.0.0.1:1", boost::asio::ip::make_address("127.0.0.1"), 1);

  const uint64_t pid = waitExtListening(a, "peerfunder");
  extStat(a.server.get(), "peerfunder", "peers");   // it takes a config with no restart now
  Console console(a, a.server->_serverKeyPair(), pid);
  // The peers that a round pays after the program took the config `text`.
  auto paidWith = [&](const std::string& text, const std::string& paid) {
    BOOST_REQUIRE(extensionConfigSet(a.server.get(), "peerfunder", text));
    return waitUntil([&] { return console.ask("emit").rfind(paid, 0) == 0; });
  };
  BOOST_CHECK_EQUAL(console.ask("emit").rfind("emitted=1 ", 0), 0u);
  BOOST_CHECK(paidWith(conf + "blacklist = " + minx::hashToString(peerPub) + "\n",
                       "emitted=0 "));
  BOOST_REQUIRE(extensionConfigSet(a.server.get(), "peerfunder", conf));
  BOOST_CHECK_EQUAL(console.ask("emit").rfind("emitted=0 ", 0), 0u);
  BOOST_CHECK(paidWith(conf + "blacklist =\n", "emitted=1 "));
  stopExt(a);
}

BOOST_AUTO_TEST_SUITE_END()
