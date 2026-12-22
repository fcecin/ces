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

BOOST_AUTO_TEST_SUITE(PeerfunderSmokeTests)

BOOST_AUTO_TEST_CASE(FundsReachablePeer) {
  blog::init();
  blog::set_level(blog::fatal);
  const std::string childBin = ces::e2e::findBinary("cesluajitd");

  // require_inbound=0: no PoW is exchanged in-process, so fund any reachable
  // peer. Fast tick, a small per-peer amount well under the program budget.
  const std::string conf =
    "emit_ms = 400\nemit_per_peer = 1000000\nper_peer_cap = 0"
    "\nmin_reserve = 0\nrequire_inbound = 0\n";

  ExtNode a;
  startExtNode(a, 0, childBin, "peerfunder", conf);
  wait_net();

  // A reachable peer to fund. peerfunder only does local ledger transfers, so
  // the peer need not be a live server -- a reachable table entry is enough.
  KeyPair peer;
  const minx::Hash peerPub = peer.getPublicKeyAsHash();
  a.server->_testAddPeerWithRpc(
    peerPub, "127.0.0.1:1", boost::asio::ip::make_address("127.0.0.1"), 1);

  // Observe the peer's balance on A's ledger climb as peerfunder emits.
  int64_t bal = 0;
  for (int t = 0; t < 100 && bal <= 0; ++t) {
    bal = balanceOnLedger(a.server.get(), peerPub);
    if (bal <= 0) std::this_thread::sleep_for(std::chrono::milliseconds(100));
  }
  BOOST_CHECK_MESSAGE(bal > 0,
    "peerfunder never funded the reachable peer (balance " << bal << ")");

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

  uint64_t pid = 0;
  BOOST_REQUIRE(waitUntil([&] {
    CesComputeClient cc;
    cc.setServerPubkey(a.pub);
    std::vector<CesComputeClient::InstanceInfo> rows;
    if (cc.connect("localhost", a.rpcPort, stranger) == CES_OK &&
        cc.instances("/s/peerfunder.lua", rows) == CES_OK && !rows.empty())
      pid = rows[0].pid;
    cc.disconnect();
    return pid != 0;
  }, kTestWaitLimit, std::chrono::milliseconds(100)));
  BOOST_REQUIRE(waitInstanceListening(*a.server, pid));

  // Send one line to the console as `who`, and give back the reply.
  auto ask = [&](const KeyPair& who, const std::string& line) {
    PlexLuaPeer p;
    BOOST_REQUIRE(p.start() != 0);
    ces::BindDigest bindDigest{};
    BOOST_REQUIRE(p.bind(a.rpcPort, who, bindDigest));
    auto r = p.attach(who, bindDigest, pid);
    CES_REQUIRE_RC_EQ(r.status, CES_OK);
    PlexLineReader rd(p);
    const std::string q = line + "\n";
    BOOST_REQUIRE(peerWrite(p, ces::Bytes(q.begin(), q.end())));
    const std::string out = rd.nextLine();
    p.closeStream();
    return out;
  };

  BOOST_CHECK_EQUAL(ask(stranger, "emit"), "err not_owner");
  BOOST_CHECK_EQUAL(ask(stranger, "blacklist " + minx::hashToString(peerPub)),
                    "err not_owner");
  BOOST_CHECK_EQUAL(balanceOnLedger(a.server.get(), peerPub), 0);
  BOOST_CHECK_EQUAL(ask(stranger, "status").rfind("budget=", 0), 0u);

  const KeyPair owner = a.server->_serverKeyPair();
  BOOST_CHECK_EQUAL(ask(owner, "emit").rfind("emitted=1 ", 0), 0u);
  BOOST_CHECK_EQUAL(balanceOnLedger(a.server.get(), peerPub), 1000000);
  stopExt(a);
}

BOOST_AUTO_TEST_SUITE_END()
