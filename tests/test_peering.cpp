/**
 * Peering tests — automated peer miner builds bilateral reserves.
 *
 * Two CES servers configured as outbound peers of each other.
 * minDiff=1, zero fees. Tests that the peer miner loop automatically
 * creates bilateral credit reserves without manual intervention.
 */

#include "test_common.h"
#include "test_compute_wait.h"

#include <ces/buffer.h>
#include <ces/client.h>
#include <ces/clientasync.h>
#include <ces/ramfilestore.h>
#include <ces/util/ctrlc.h>
#include <ces/util/resolver.h>
#include <ces/util/vmprogram.h>
#include <ces/util/wallet.h>
#include <toml++/toml.hpp>
#include <boost/asio/ip/address.hpp>
#include <filesystem>
#include <fstream>
#include <future>
#include <sstream>

// ces/wallet.h declares ces::fs = std::filesystem, which collides with
// the boost::filesystem `fs` from test_common.h (via `using namespace ces`).
// Use `bfs` for boost::filesystem in this file to disambiguate.
namespace bfs = boost::filesystem;

// Shared config for peering tests: minDiff=1, zero fees, in-memory flush,
// 2 task threads. Tests that need extra knobs (e.g. feeAsset, minAsset,
// peer miner interval) layer them on after this returns.
static CesConfig makePeeringConfig(const bfs::path& dataDir,
                                   const minx::Hash& privKey) {
  CesConfig cfg;
  cfg.dataDir = dataDir;
  cfg.serverPrivKey = privKey;
  cfg.minAcc = 100;
  cfg.maxAcc = 10000;
  cfg.minDiff = 1;
  cfg.spendSlotSize = 10;
  cfg.taskThreads = 2;
  cfg.flushValue = std::numeric_limits<uint64_t>::max();
  cfg.feeAccount = 0;
  cfg.feeTx = 0;
  cfg.feeQuery = 0;
  return cfg;
}

// Wait until the balance of a server account is `expected`. Cross-server
// settlement is async (openTransfer over the wire).
static void waitForBalance(const std::unique_ptr<CesServer>& srv,
                           const HashPrefix& mapKey, int64_t expected) {
  waitUntil([&] {
    int64_t bal = 0;
    uint32_t nonce = 0;
    HashPrefix xd{};
    uint64_t xa = 0;
    uint32_t xt = 0;
    srv->unsignedQueryAccount(mapKey, bal, nonce, xd, xa, xt);
    return bal == expected;
  });
}

// Wait until the peer miner ends its first round.
// A solution of `key` that brings `appData`, as MINX gives it after the check.
static minx::MinxProveWork provenWork(const minx::Hash& key,
                                      const std::map<std::string, std::string>& appData) {
  using Map = logkv::serializer<std::map<std::string, std::string>>;
  std::vector<char> data(Map::get_size(appData));
  Map::write(data.data(), data.size(), appData);
  const minx::Hash hdata =
    ces::sha256(reinterpret_cast<const uint8_t*>(data.data()), data.size());
  return {0, 0, 0, key, hdata, 0, 0, {}, data};
}

static bool minerRan(const std::unique_ptr<CesServer>& srv) {
  return waitUntil([&] { return srv->_peerMinerCycles() > 0; });
}

BOOST_AUTO_TEST_SUITE(PeeringTests)

// The anti-takeover primitive: an unsigned inbound PoW can never re-point a peer
// key whose address we cryptographically verified. Unverified addresses brawl
// (last claim wins, none trusted); a verified address is sticky to inbound PoW;
// an operator/discovery update is authoritative and re-arms verification.
BOOST_AUTO_TEST_CASE(VerifiedAddressStickyAgainstInboundPoW) {
  bfs::path dir = makeUniqueTempDir("ces_peer_sticky");
  minx::Hash priv; priv.fill(0xCC);
  auto srv = std::make_unique<CesServer>(makePeeringConfig(dir, priv));

  minx::Hash key; key.fill(0xAB);
  auto entry = [&]() {
    for (auto& p : srv->_peerSnapshot())
      if (p.ckey == key) return std::make_pair(p.declaredAddress, p.verified);
    return std::make_pair(std::string{}, false);
  };

  // Unverified candidate planted by inbound PoW, then a second inbound PoW with a
  // different address overwrites it on sight.
  srv->_upsertPeerForTest(key, "1.2.3.4:5000", 100);
  BOOST_CHECK_EQUAL(entry().first, "1.2.3.4:5000");
  BOOST_CHECK(!entry().second);
  srv->_upsertPeerForTest(key, "9.9.9.9:5000", 100);
  BOOST_CHECK_EQUAL(entry().first, "9.9.9.9:5000");      // newcomer won the brawl

  // Now it's verified (as a signed server-info would mark it). An inbound PoW with
  // yet another address must NOT move it.
  BOOST_REQUIRE(srv->_setPeerVerifiedForTest(key, true));
  srv->_upsertPeerForTest(key, "6.6.6.6:5000", 100);
  BOOST_CHECK_EQUAL(entry().first, "9.9.9.9:5000");      // sticky: unchanged
  BOOST_CHECK(entry().second);                            // still verified

  // An operator/discovery update (inboundCredit == 0) is authoritative: it may
  // re-point even a verified peer, and resets verification so it is re-proven.
  srv->_upsertPeerForTest(key, "7.7.7.7:5000", 0);
  BOOST_CHECK_EQUAL(entry().first, "7.7.7.7:5000");
  BOOST_CHECK(!entry().second);
}

// The IP address of a peer's host name is the same place, until the peer gets another
// address. Then it is a claim like each other one, and the last claim wins.
BOOST_AUTO_TEST_CASE(AChangedAddressForgetsTheOldPlace) {
  bfs::path dir = makeUniqueTempDir("ces_peer_oldplace");
  minx::Hash priv; priv.fill(0xDC);
  auto srv = std::make_unique<CesServer>(makePeeringConfig(dir, priv));
  minx::Hash key; key.fill(0x71);
  srv->_testAddPeerWithRpc(key, "peer.example:5000",
                           boost::asio::ip::make_address("10.0.0.7"), 0);
  const auto entry = [&] { return srv->_peerSnapshot().at(0); };

  srv->_upsertPeerForTest(key, "10.0.0.7:5000", 100);
  BOOST_CHECK_EQUAL(entry().declaredAddress, "peer.example:5000");

  srv->_upsertPeerForTest(key, "evil.example:5000", 100);
  BOOST_CHECK_EQUAL(entry().declaredAddress, "evil.example:5000");
  BOOST_CHECK_EQUAL(entry().resolvedIP, "");   // nobody looked there yet

  srv->_upsertPeerForTest(key, "10.0.0.7:5000", 100);
  BOOST_CHECK_EQUAL(entry().declaredAddress, "10.0.0.7:5000");
  srv.reset();
  boost::system::error_code ec;
  bfs::remove_all(dir, ec);
}

BOOST_AUTO_TEST_CASE(AutomatedBilateralPeering) {
  blog::init();
  blog::set_level(blog::info);


  bfs::path dirA = makeUniqueTempDir("ces_peer_a");
  bfs::path dirB = makeUniqueTempDir("ces_peer_b");

  minx::Hash privA; privA.fill(0xAA);
  minx::Hash privB; privB.fill(0xBB);
  ces::KeyPair kpA(privA);
  ces::KeyPair kpB(privB);

  CesConfig cfgA = makePeeringConfig(dirA, privA);
  cfgA.peerMinerIntervalSecs = 1;
  cfgA.peerTarget = 2000;

  auto serverA = std::make_unique<CesServer>(cfgA);
  uint16_t portA = serverA->start(0);
  BOOST_REQUIRE(portA > 0);
  serverA->_testClaimPoWEngine();

  // B knows A from its config, and A gets B from the dashboard.
  CesConfig cfgB = cfgA;
  cfgB.dataDir = dirB;
  cfgB.serverPrivKey = privB;
  cfgB.peers.push_back({minx::hashToString(kpA.getPublicKeyAsHash()),
                         "localhost:" + std::to_string(portA)});
  auto serverB = std::make_unique<CesServer>(cfgB);
  uint16_t portB = serverB->start(0);
  BOOST_REQUIRE(portB > 0);
  serverB->_testClaimPoWEngine();
  BOOST_REQUIRE(serverA->_addOutboundPeer(kpB.getPublicKeyAsHash(),
                                          "localhost:" + std::to_string(portB)));

  // The other server gets each solution as MINX gives it after the check.
  const auto solveFor = [](CesServer& at, const ces::KeyPair& minerKey) {
    return [&at, key = minerKey.getPublicKeyAsHash()](
             const std::string&, int difficulty,
             const std::map<std::string, std::string>& appData) {
      at.incomingProveWork(
        minx::SockAddr(boost::asio::ip::address_v6::loopback(), 40000),
        provenWork(key, appData), difficulty);
      at._drainLogic();
      return MineResult{true, 1000ull << (difficulty - 1), minx::MINX_SOLUTION_SPENT,
                        difficulty};
    };
  };
  serverA->_testSetPeerMine(solveFor(*serverB, kpA));
  serverB->_testSetPeerMine(solveFor(*serverA, kpB));

  // Start peer miners
  serverA->startPeerMiner();
  serverB->startPeerMiner();

  LOGINFO << "Both peer miners started. Waiting for bilateral reserves...";

  // `miner` has a reserve at `at`, and its peer table has the work.
  const auto mined = [](CesServer& miner, const ces::KeyPair& minerKey,
                        CesServer& at, const ces::KeyPair& atKey) {
    if (at._adminQueryAccount(minerKey.getPublicKeyAsHash()).balance <= 0) return false;
    for (const auto& p : miner._peerSnapshot())
      if (p.ckey == atKey.getPublicKeyAsHash()) return p.totalOutboundPoW > 0;
    return false;
  };
  BOOST_CHECK_MESSAGE(
    waitUntil([&] { return mined(*serverA, kpA, *serverB, kpB); }),
    "A never got credits on B");
  BOOST_CHECK_MESSAGE(
    waitUntil([&] { return mined(*serverB, kpB, *serverA, kpA); }),
    "B never got credits on A");

  // Stop servers (triggers savePeerData on shutdown)
  serverA->stop();
  serverB->stop();
  serverA.reset();
  serverB.reset();

  // Assert peer data files were written
  auto peerFileA = (dirA / "peerdata.toml").string();
  auto peerFileB = (dirB / "peerdata.toml").string();
  BOOST_CHECK_MESSAGE(std::filesystem::exists(peerFileA),
                      "Server A peerdata.toml not written");
  BOOST_CHECK_MESSAGE(std::filesystem::exists(peerFileB),
                      "Server B peerdata.toml not written");

  // Reload servers and verify peer tables were restored
  auto serverA2 = std::make_unique<CesServer>(cfgA);
  auto serverB2 = std::make_unique<CesServer>(cfgB);

  // Check A's peer table has B with outbound + credits.
  // peerTable_ is private; we verify via the persisted peerdata.toml.
  {
    bool foundB = false;
    auto tbl = toml::parse_file(peerFileA);
    auto peers = tbl["peers"].as_array();
    BOOST_REQUIRE(peers);
    for (auto& p : *peers) {
      auto t = p.as_table();
      BOOST_REQUIRE(t);
      auto key = (*t)["key"].value_or(std::string(""));
      if (key == minx::hashToString(kpB.getPublicKeyAsHash())) {
        foundB = true;
        auto inbound = (*t)["total_inbound_pow"].value_or(int64_t(0));
        auto outbound = (*t)["total_outbound_pow"].value_or(int64_t(0));
        auto balance = (*t)["our_balance"].value_or(int64_t(-1));
        auto isOutbound = (*t)["outbound"].value_or(false);
        BOOST_CHECK(isOutbound);
        BOOST_CHECK_GT(outbound, 0);
        BOOST_CHECK_GE(balance, 0);
        LOGINFO << "A's persisted peer B: outbound_pow=" << outbound
                << " balance=" << balance << " outbound=" << isOutbound;
      }
    }
    BOOST_CHECK_MESSAGE(foundB, "B not found in A's persisted peer table");
  }

  // Check B's peer table has A with outbound + credits
  {
    bool foundA = false;
    auto tbl = toml::parse_file(peerFileB);
    auto peers = tbl["peers"].as_array();
    BOOST_REQUIRE(peers);
    for (auto& p : *peers) {
      auto t = p.as_table();
      BOOST_REQUIRE(t);
      auto key = (*t)["key"].value_or(std::string(""));
      if (key == minx::hashToString(kpA.getPublicKeyAsHash())) {
        foundA = true;
        auto inbound = (*t)["total_inbound_pow"].value_or(int64_t(0));
        auto outbound = (*t)["total_outbound_pow"].value_or(int64_t(0));
        auto balance = (*t)["our_balance"].value_or(int64_t(-1));
        auto isOutbound = (*t)["outbound"].value_or(false);
        BOOST_CHECK(isOutbound);
        BOOST_CHECK_GT(outbound, 0);
        BOOST_CHECK_GE(balance, 0);
        LOGINFO << "B's persisted peer A: outbound_pow=" << outbound
                << " balance=" << balance << " outbound=" << isOutbound;
      }
    }
    BOOST_CHECK_MESSAGE(foundA, "A not found in B's persisted peer table");
  }

  serverA2.reset();
  serverB2.reset();

  // Cleanup
  boost::system::error_code ec;
  bfs::remove_all(dirA, ec);
  bfs::remove_all(dirB, ec);
}

BOOST_AUTO_TEST_CASE(CrossServerTransfer) {
  blog::init();
  blog::set_level(blog::info);


  bfs::path dirA = makeUniqueTempDir("ces_cross_a");
  bfs::path dirB = makeUniqueTempDir("ces_cross_b");

  minx::Hash privA; privA.fill(0xAA);
  minx::Hash privB; privB.fill(0xBB);
  ces::KeyPair kpA(privA);
  ces::KeyPair kpB(privB);
  ces::KeyPair alice; // user on A
  ces::KeyPair bob;   // recipient on B

  CesConfig cfgA = makePeeringConfig(dirA, privA);
  CesConfig cfgB = cfgA;
  cfgB.dataDir = dirB;
  cfgB.serverPrivKey = privB;

  // Start both servers
  auto serverA = std::make_unique<CesServer>(cfgA);
  uint16_t portA = serverA->start(0);
  BOOST_REQUIRE(portA > 0);

  auto serverB = std::make_unique<CesServer>(cfgB);
  uint16_t portB = serverB->start(0);
  BOOST_REQUIRE(portB > 0);

  // A v4 LITERAL on purpose (the sibling cross-server tests use "localhost",
  // which resolves to ::1 first on a dual-stack host and hides the v4 path).
  // Settlement opens a v6 dual-stack socket, so a plain-v4 destination must be
  // v4-mapped before sending; this exercises that — it fails without the
  // CesClientAsync v4-mapped normalization.
  std::string addrB = "127.0.0.1:" + std::to_string(portB);

  // Fund Alice on Server A
  serverA->_brr(alice.getPublicKeyAsHash(), 10000);
  serverA->_drainLogic();

  // Fund Server A's account on Server B (the bilateral reserve)
  serverB->_brr(kpA.getPublicKeyAsHash(), 50000);
  serverB->_drainLogic();

  // Register B as a reachable peer on A
  serverA->_markPeerReachable(kpB.getPublicKeyAsHash(), addrB);

  // Alice sends 5000 credits to Bob on Server B via cross-transfer
  {
    auto ep = boost::asio::ip::udp::endpoint(
      boost::asio::ip::address_v6::loopback(), portA);
    CesClient client(ep, false);
    client.setKey(alice);
    client.start(0);
    BOOST_REQUIRE(client.connect());

    int64_t newBal = 0;
    uint8_t rc = client.crossTransfer(
      bob.getPublicKeyAsHash(), 5000, addrB, newBal);

    CES_CHECK_OK(rc);
    BOOST_CHECK_EQUAL(newBal, 5000); // 10000 - 5000
    LOGINFO << "Cross-transfer result: rc=" << (int)rc << " newBal=" << newBal;

    client.disconnect();
    client.stop();
  }

  // Verify: Alice's balance on A decreased
  {
    auto mapKey = Account::getMapKey(alice.getPublicKeyAsHash());
    int64_t bal = 0;
    uint32_t nonce = 0;
    HashPrefix xd{};
    uint64_t xa = 0;
    uint32_t xt = 0;
    serverA->unsignedQueryAccount(mapKey, bal, nonce, xd, xa, xt);
    BOOST_CHECK_EQUAL(bal, 5000);
    LOGINFO << "Alice's balance on A: " << bal;
  }

  // Verify: B's vostro on A increased
  {
    auto mapKey = Account::getMapKey(kpB.getPublicKeyAsHash());
    int64_t bal = 0;
    uint32_t nonce = 0;
    HashPrefix xd{};
    uint64_t xa = 0;
    uint32_t xt = 0;
    serverA->unsignedQueryAccount(mapKey, bal, nonce, xd, xa, xt);
    BOOST_CHECK_EQUAL(bal, 5000);
    LOGINFO << "B's vostro on A: " << bal;
  }

  // Wait for async cross-server settlement to land (polls; normally < 1s).
  waitForBalance(serverB, Account::getMapKey(bob.getPublicKeyAsHash()), 5000);

  // Verify: A's reserve on B decreased
  {
    auto mapKey = Account::getMapKey(kpA.getPublicKeyAsHash());
    int64_t bal = 0;
    uint32_t nonce = 0;
    HashPrefix xd{};
    uint64_t xa = 0;
    uint32_t xt = 0;
    serverB->unsignedQueryAccount(mapKey, bal, nonce, xd, xa, xt);
    BOOST_CHECK_EQUAL(bal, 45000); // 50000 - 5000
    LOGINFO << "A's reserve on B: " << bal;
  }

  // Verify: Bob got credits on B
  {
    auto mapKey = Account::getMapKey(bob.getPublicKeyAsHash());
    int64_t bal = 0;
    uint32_t nonce = 0;
    HashPrefix xd{};
    uint64_t xa = 0;
    uint32_t xt = 0;
    serverB->unsignedQueryAccount(mapKey, bal, nonce, xd, xa, xt);
    BOOST_CHECK_EQUAL(bal, 5000);
    LOGINFO << "Bob's balance on B: " << bal;
  }

  // Cleanup
  serverA->stop();
  serverB->stop();
  serverA.reset();
  serverB.reset();
  boost::system::error_code ec;
  bfs::remove_all(dirA, ec);
  bfs::remove_all(dirB, ec);
}

// Bug 0010. A server that restarts on an earlier ledger refuses each
// settlement stamped before its restart cutoff. The refusal is final: the
// sender does not sign the settlement again, the amount stays in the vostro
// (the receiving server's account at the sender), and the sender's reserve at
// the receiver does not move. With the cutoff cleared, the next settlement
// lands.
BOOST_AUTO_TEST_CASE(SettlementIntoARestartedServerStaysInTheVostro) {
  blog::init();
  blog::set_level(blog::info);
  bfs::path dirA = makeUniqueTempDir("ces_cutoff_a");
  bfs::path dirB = makeUniqueTempDir("ces_cutoff_b");
  minx::Hash privA; privA.fill(0xA1);
  minx::Hash privB; privB.fill(0xB1);
  ces::KeyPair kpA(privA);
  ces::KeyPair kpB(privB);
  ces::KeyPair alice;  // user on A
  ces::KeyPair bob;    // recipient on B
  CesConfig cfgA = makePeeringConfig(dirA, privA);
  CesConfig cfgB = cfgA;
  cfgB.dataDir = dirB;
  cfgB.serverPrivKey = privB;

  auto serverA = std::make_unique<CesServer>(cfgA);
  const uint16_t portA = serverA->start(0);
  BOOST_REQUIRE(portA > 0);
  auto serverB = std::make_unique<CesServer>(cfgB);
  BOOST_REQUIRE(serverB->start(0) > 0);
  serverA->_brr(alice.getPublicKeyAsHash(), 10000);
  serverA->_drainLogic();
  serverB->_brr(kpA.getPublicKeyAsHash(), 50000);  // A's reserve on B
  serverB->_drainLogic();

  auto bal = [](const std::unique_ptr<CesServer>& srv, const ces::KeyPair& k) {
    int64_t b = 0;
    uint32_t nonce = 0, xt = 0;
    HashPrefix xd{};
    uint64_t xa = 0;
    srv->unsignedQueryAccount(Account::getMapKey(k.getPublicKeyAsHash()), b,
                              nonce, xd, xa, xt);
    return b;
  };

  // B restarts on its ledger, so its restart cutoff is set.
  serverB->stop();
  serverB.reset();
  serverB = std::make_unique<CesServer>(cfgB);
  const uint16_t portB = serverB->start(0);
  BOOST_REQUIRE(portB > 0);
  BOOST_REQUIRE_EQUAL(bal(serverB, kpA), 50000);
  BOOST_REQUIRE(serverB->_noncelessCutoffUs() > ces::getMicrosSinceEpoch());
  const std::string addrB = "127.0.0.1:" + std::to_string(portB);
  serverA->_markPeerReachable(kpB.getPublicKeyAsHash(), addrB);

  auto cross = [&](int64_t amount, int64_t aliceAfter) {
    auto ep = boost::asio::ip::udp::endpoint(
      boost::asio::ip::address_v6::loopback(), portA);
    CesClient client(ep, false);
    client.setKey(alice);
    client.start(0);
    BOOST_REQUIRE(client.connect());
    int64_t newBal = 0;
    CES_CHECK_OK(client.crossTransfer(bob.getPublicKeyAsHash(), amount, addrB,
                                      newBal));
    BOOST_CHECK_EQUAL(newBal, aliceAfter);
    client.disconnect();
    client.stop();
  };

  // B refuses the settlement. That ends it at A, which does not send it again.
  cross(5000, 5000);
  BOOST_REQUIRE(waitUntilSettled(std::array{serverA.get(), serverB.get()}));
  BOOST_CHECK_EQUAL(bal(serverB, bob), 0);
  BOOST_CHECK_EQUAL(bal(serverB, kpA), 50000);  // A's reserve on B: unchanged
  BOOST_CHECK_EQUAL(bal(serverA, kpB), 5000);   // B's vostro on A: the amount

  // The cutoff clears. The next settlement lands, and Bob gets only this one.
  serverB->_setNoncelessCutoffUs(0);
  cross(2000, 3000);
  waitForBalance(serverB, Account::getMapKey(bob.getPublicKeyAsHash()), 2000);
  BOOST_CHECK_EQUAL(bal(serverB, bob), 2000);
  BOOST_CHECK_EQUAL(bal(serverB, kpA), 48000);
  BOOST_CHECK_EQUAL(bal(serverA, kpB), 7000);

  serverA->stop();
  serverB->stop();
  serverA.reset();
  serverB.reset();
  boost::system::error_code ec;
  bfs::remove_all(dirA, ec);
  bfs::remove_all(dirB, ec);
}

BOOST_AUTO_TEST_CASE(CrossServerPaymentSettlement) {
  blog::init();
  blog::set_level(blog::info);


  bfs::path dirA = makeUniqueTempDir("ces_pay_a");
  bfs::path dirB = makeUniqueTempDir("ces_pay_b");

  minx::Hash privA; privA.fill(0xAA);
  minx::Hash privB; privB.fill(0xBB);
  ces::KeyPair kpA(privA);
  ces::KeyPair kpB(privB);
  ces::KeyPair alice; // sender on A
  ces::KeyPair bob;   // receiver on B — will create a payment account

  CesConfig cfgA = makePeeringConfig(dirA, privA);
  CesConfig cfgB = cfgA;
  cfgB.dataDir = dirB;
  cfgB.serverPrivKey = privB;

  auto serverA = std::make_unique<CesServer>(cfgA);
  uint16_t portA = serverA->start(0);
  BOOST_REQUIRE(portA > 0);

  auto serverB = std::make_unique<CesServer>(cfgB);
  uint16_t portB = serverB->start(0);
  BOOST_REQUIRE(portB > 0);

  std::string addrB = "localhost:" + std::to_string(portB);

  // Fund Alice on A
  serverA->_brr(alice.getPublicKeyAsHash(), 100000);
  serverA->_drainLogic();

  // Fund A's reserve on B (bilateral liquidity)
  serverB->_brr(kpA.getPublicKeyAsHash(), 500000);
  serverB->_drainLogic();

  // Register B as reachable peer on A
  serverA->_markPeerReachable(kpB.getPublicKeyAsHash(), addrB);

  // Bob creates a payment account on B: "I expect exactly 7000"
  {
    auto ep = boost::asio::ip::udp::endpoint(
      boost::asio::ip::address_v6::loopback(), portB);
    CesClient client(ep, false);
    client.setKey(bob);
    // Bob needs funds to create the payment — fund him first
    serverB->_brr(bob.getPublicKeyAsHash(), 50000);
    serverB->_drainLogic();

    client.start(0);
    BOOST_REQUIRE(client.connect());

    int64_t newBal = 0;
    uint8_t rc = client.createPayment(alice.getPublicKeyAsHash(), 7000, 1, newBal);
    CES_CHECK_OK(rc);
    LOGINFO << "Bob created payment account for Alice on B: rc=" << (int)rc
            << " bobNewBal=" << newBal;

    client.disconnect();
    client.stop();
  }

  // Verify: Alice's payment account on B has negative balance
  {
    auto mapKey = Account::getMapKey(alice.getPublicKeyAsHash());
    int64_t bal = 0;
    uint32_t nonce = 0;
    HashPrefix xd{};
    uint64_t xa = 0;
    uint32_t xt = 0;
    serverB->unsignedQueryAccount(mapKey, bal, nonce, xd, xa, xt);
    BOOST_CHECK_EQUAL(bal, -7000);
    LOGINFO << "Alice's payment account on B (before): " << bal;
  }

  // Alice cross-transfers exactly 7000 to her payment account on B
  {
    auto ep = boost::asio::ip::udp::endpoint(
      boost::asio::ip::address_v6::loopback(), portA);
    CesClient client(ep, false);
    client.setKey(alice);
    client.start(0);
    BOOST_REQUIRE(client.connect());

    int64_t newBal = 0;
    uint8_t rc = client.crossTransfer(
      alice.getPublicKeyAsHash(), 7000, addrB, newBal);
    CES_CHECK_OK(rc);
    BOOST_CHECK_EQUAL(newBal, 93000); // 100000 - 7000
    LOGINFO << "Alice cross-transfer to payment: rc=" << (int)rc
            << " newBal=" << newBal;

    client.disconnect();
    client.stop();
  }

  // Wait for async cross-server settlement to land (polls; normally < 1s).
  waitForBalance(serverB, Account::getMapKey(alice.getPublicKeyAsHash()), 7000);

  // Verify: Alice's payment account on B is now settled (balance = 7000)
  {
    auto mapKey = Account::getMapKey(alice.getPublicKeyAsHash());
    int64_t bal = 0;
    uint32_t nonce = 0;
    HashPrefix xd{};
    uint64_t xa = 0;
    uint32_t xt = 0;
    serverB->unsignedQueryAccount(mapKey, bal, nonce, xd, xa, xt);
    BOOST_CHECK_EQUAL(bal, 7000);
    LOGINFO << "Alice's payment account on B (after settlement): " << bal;
  }

  // Verify: Alice's balance on A decreased
  {
    auto mapKey = Account::getMapKey(alice.getPublicKeyAsHash());
    int64_t bal = 0;
    uint32_t nonce = 0;
    HashPrefix xd{};
    uint64_t xa = 0;
    uint32_t xt = 0;
    serverA->unsignedQueryAccount(mapKey, bal, nonce, xd, xa, xt);
    BOOST_CHECK_EQUAL(bal, 93000);
    LOGINFO << "Alice's balance on A: " << bal;
  }

  serverA->stop();
  serverB->stop();
  serverA.reset();
  serverB.reset();
  boost::system::error_code ec;
  bfs::remove_all(dirA, ec);
  bfs::remove_all(dirB, ec);
}

// ============================================================================
// Auto-nonce dedup — end-to-end via wire replay
// ============================================================================

namespace {

// Minimal MINX client that captures INFO handshake + open-transfer replies.
// Built for dedup replay testing: we need to send the same signed payload
// bytes twice, which CesClient can't do (it resigns each call). So we use
// MinxClientTransport directly and drive the MINX envelope by hand.
class RawMinxListener : public minx::MinxListener {
public:
  std::mutex m;
  std::condition_variable cv;
  bool gotInfo = false;
  uint64_t serverTicket = 0;
  minx::Hash serverKey{};
  // Each reply, with the password of the message that it answers.
  std::vector<std::pair<uint64_t, CesOpenTransferResult>> replies;

  void incomingInfo(const minx::SockAddr&, const minx::MinxInfo& msg) override {
    std::lock_guard lk(m);
    gotInfo = true;
    serverTicket = msg.gpassword;
    serverKey = msg.skey;
    cv.notify_all();
  }

  void incomingMessage(const minx::SockAddr&,
                       const minx::MinxMessage& msg) override {
    if (msg.data.empty() || msg.data[0] != CES_OPEN_TRANSFER_RESULT) return;
    CesOpenTransferResult r;
    try { r.fromBytes(msg.data); } catch (...) { return; }
    std::lock_guard lk(m);
    replies.push_back({msg.spassword, r});
    serverTicket = msg.gpassword; // accept refreshed ticket
    cv.notify_all();
  }
};

} // anonymous namespace

// Replay the exact same signed CES_OPEN_TRANSFER bytes twice and verify
// that the ledger moves once, not twice — the auto-nonce sig-hash dedup
// must catch the second packet. This covers the dispatch path end-to-end:
// MINX envelope → signature check → CES_NONCELESS timestamp window →
// resolveNonceless → transfer execution → recordDedup.
BOOST_AUTO_TEST_CASE(DedupReplayViaWire) {
  blog::init();
  blog::set_level(blog::info);

  bfs::path dir = makeUniqueTempDir("ces_dedup_e2e");

  minx::Hash priv; priv.fill(0xCD);
  CesConfig cfg;
  cfg.dataDir = dir;
  cfg.serverPrivKey = priv;
  cfg.minAcc = 100;
  cfg.maxAcc = 10000;
  cfg.minDiff = 1;
  cfg.spendSlotSize = 10;
  cfg.powDelaySecs = 0;
  cfg.taskThreads = 2;
  cfg.flushValue = std::numeric_limits<uint64_t>::max();
  cfg.feeAccount = 0;
  cfg.feeTx = 0;
  cfg.feeQuery = 0;

  auto server = std::make_unique<CesServer>(cfg);
  uint16_t port = server->start(0);
  BOOST_REQUIRE(port > 0);

  ces::KeyPair alice;
  ces::KeyPair bob;
  const int64_t aliceFunding = 1'000'000;
  const uint64_t xferAmount = 1000;
  server->_brr(alice.getPublicKeyAsHash(), aliceFunding);
  server->_drainLogic();

  // Stand up a raw MINX client — bypasses CesClient so we can replay bytes.
  RawMinxListener listener;
  boost::asio::ip::udp::endpoint ep(
    boost::asio::ip::address_v6::loopback(), port);
  auto transport = std::make_unique<minx::MinxClientTransport>(&listener, ep);
  transport->setUseDataset(false);
  BOOST_REQUIRE(transport->start(0));

  // Handshake: GET_INFO → INFO gives us a ticket + the server's pubkey
  minx::MinxGetInfo gi{0, transport->generatePassword(), {}};
  transport->sendGetInfo(gi);
  {
    std::unique_lock lk(listener.m);
    BOOST_REQUIRE(listener.cv.wait_for(
      lk, std::chrono::seconds(5), [&] { return listener.gotInfo; }));
  }

  // Build + sign ONE auto-nonce open-transfer envelope — bytes are frozen.
  CesOpenTransfer req;
  req.originId = alice.getPublicKeyAsHash();
  req.serverId = Account::getMapKey(listener.serverKey);
  req.reqNonce = CES_NONCELESS;
  req.destKey = bob.getPublicKeyAsHash();
  req.amount = xferAmount;
  req.time = getMicrosSinceEpoch();
  minx::Bytes signedBytes = req.toBytes(alice);

  // First send — should execute the transfer.
  {
    uint64_t stick;
    { std::lock_guard lk(listener.m); stick = listener.serverTicket; }
    minx::MinxMessage m1{0, transport->generatePassword(), stick, signedBytes};
    transport->sendMessage(m1);
  }
  {
    std::unique_lock lk(listener.m);
    BOOST_REQUIRE(listener.cv.wait_for(
      lk, std::chrono::seconds(5), [&] { return !listener.replies.empty(); }));
    BOOST_CHECK_EQUAL((int)listener.replies[0].second.rcode, (int)CES_OK);
  }

  // Sanity: transfer did execute the first time.
  {
    int64_t bal = 0; uint32_t n = 0;
    HashPrefix xd{}; uint64_t xa = 0; uint32_t xt = 0;
    server->unsignedQueryAccount(
      Account::getMapKey(alice.getPublicKeyAsHash()), bal, n, xd, xa, xt);
    BOOST_REQUIRE_EQUAL(bal, aliceFunding - (int64_t)xferAmount);
  }

  // Second send — exact same signed bytes. The server answers it with CES_OK, and
  // dedup must reject it.
  const uint64_t second = transport->generatePassword();
  {
    uint64_t stick;
    { std::lock_guard lk(listener.m); stick = listener.serverTicket; }
    transport->sendMessage(minx::MinxMessage{0, second, stick, signedBytes});
  }
  {
    std::unique_lock lk(listener.m);
    BOOST_REQUIRE(listener.cv.wait_for(lk, kTestWaitLimit, [&] {
      return std::any_of(listener.replies.begin(), listener.replies.end(),
                         [&](const auto& r) { return r.first == second; });
    }));
    for (const auto& [to, r] : listener.replies)
      BOOST_CHECK_EQUAL((int)r.rcode, (int)CES_OK);
  }

  // THE test: Alice debited once, Bob credited once — not twice.
  {
    int64_t aliceBal = 0; uint32_t aliceNonce = 0;
    HashPrefix xd{}; uint64_t xa = 0; uint32_t xt = 0;
    server->unsignedQueryAccount(
      Account::getMapKey(alice.getPublicKeyAsHash()),
      aliceBal, aliceNonce, xd, xa, xt);
    BOOST_CHECK_EQUAL(aliceBal, aliceFunding - (int64_t)xferAmount);

    int64_t bobBal = 0; uint32_t bobNonce = 0;
    server->unsignedQueryAccount(
      Account::getMapKey(bob.getPublicKeyAsHash()),
      bobBal, bobNonce, xd, xa, xt);
    BOOST_CHECK_EQUAL(bobBal, (int64_t)xferAmount);
  }

  transport->stop();
  transport.reset();
  server->stop();
  server.reset();
  boost::system::error_code ec;
  bfs::remove_all(dir, ec);
}

// A CES_NONCELESS request is good from one future drift before its time to one window
// after it. Later the server forgets its signature, so only this check stops a copy.
BOOST_FIXTURE_TEST_CASE(DedupTimeRejection, CesFixture) {
  const minx::Hash bob = ces::KeyPair().getPublicKeyAsHash();
  server->_brr(bob, 5000);
  server->_drainLogic();
  const auto pays = [&](int64_t fromNow) {
    CesOpenTransfer req;
    req.originId = clientKey.getPublicKeyAsHash();
    req.serverId = Account::getMapKey(server->_serverKeyPair().getPublicKeyAsHash());
    req.reqNonce = CES_NONCELESS;
    req.destKey = bob;
    req.amount = 1000;
    req.time = getMicrosSinceEpoch() + fromNow;
    const int64_t before = server->_balanceOf(bob);
    server->incomingMessage(
      minx::SockAddr(boost::asio::ip::address_v6::loopback(), 40000),
      minx::MinxMessage{0, 0, 0, req.toBytes(clientKey)});
    server->_drainLogic();
    return server->_balanceOf(bob) == before + 1000;
  };
  constexpr int64_t kMinute = 60'000'000;
  constexpr int64_t kWindow = CES_NONCELESS_DEDUP_WINDOW_US;
  constexpr int64_t kDrift = CES_NONCELESS_FUTURE_DRIFT_US;
  BOOST_CHECK(pays(0));
  BOOST_CHECK(pays(kMinute - kWindow));
  BOOST_CHECK(!pays(-kMinute - kWindow));
  BOOST_CHECK(pays(kDrift - kMinute));
  BOOST_CHECK(!pays(kDrift + kMinute));
}

// ============================================================================
// SYS_CROSS_TRANSFER end-to-end (VM syscall path)
// ============================================================================
//
// A VM program running on server A issues SYS_CROSS_TRANSFER to Bob on
// server B. Verify that the ledger mutations on A happen synchronously
// in the VM host lambda (caller debit + peer vostro credit), and that
// the commit-phase async dispatch actually delivers the money to Bob.
//
// Regression guard: the commit-phase dispatch was a TODO until this
// session. The old code buffered the deferred list and then silently
// dropped it, so a VM program's cross-transfer syscall would report
// CES_OK to the program but the destination would never receive a
// single credit. The unit test `CesVMTests/SyscallCrossTransfer` only
// asserted "VM didn't crash" and would happily pass the broken build.
BOOST_AUTO_TEST_CASE(VmCrossTransfer) {
  blog::init();
  blog::set_level(blog::info);

  bfs::path dirA = makeUniqueTempDir("ces_vmx_a");
  bfs::path dirB = makeUniqueTempDir("ces_vmx_b");

  minx::Hash privA; privA.fill(0xAA);
  minx::Hash privB; privB.fill(0xBB);
  ces::KeyPair kpA(privA);
  ces::KeyPair kpB(privB);
  ces::KeyPair alice; // runs the VM program on A
  ces::KeyPair bob;   // recipient on B

  CesConfig cfgA = makePeeringConfig(dirA, privA);
  cfgA.minAsset = 100;
  cfgA.maxAsset = 10000;
  cfgA.feeAsset = 0;
  cfgA.feeVmMult = 1; // 1x gas multiplier — predictable billing

  CesConfig cfgB = cfgA;
  cfgB.dataDir = dirB;
  cfgB.serverPrivKey = privB;

  auto serverA = std::make_unique<CesServer>(cfgA);
  uint16_t portA = serverA->start(0);
  BOOST_REQUIRE(portA > 0);

  auto serverB = std::make_unique<CesServer>(cfgB);
  uint16_t portB = serverB->start(0);
  BOOST_REQUIRE(portB > 0);

  std::string addrB = "localhost:" + std::to_string(portB);

  // Alice: enough for runAsset gas budget + cross-transfer amount.
  serverA->_brr(alice.getPublicKeyAsHash(), 50000);
  serverA->_drainLogic();

  // Bilateral liquidity — A's reserve on B.
  serverB->_brr(kpA.getPublicKeyAsHash(), 50000);
  serverB->_drainLogic();

  // Register B as a reachable peer on A.
  serverA->_markPeerReachable(kpB.getPublicKeyAsHash(), addrB);

  // Program bytecode. Copies dest key and server string from the input
  // region (io[892..]) into addressable cells (io[16..] and io[24..])
  // and then issues SYS_CROSS_TRANSFER.
  //
  // cesvm.cpp's opcode table is file-private; redeclare the handful of
  // opcodes we actually use here to keep this test self-contained.
  constexpr uint8_t OP_SET  = 2;
  constexpr uint8_t OP_MOV  = 37;
  constexpr uint8_t OP_HOST = 20;
  constexpr uint8_t OP_TERM = 1;
  constexpr uint8_t SHORT_VAL = 0x40;
  auto sv = [](uint8_t v) -> uint8_t { return SHORT_VAL | (v & 0x3F); };
  auto rp = [](uint8_t v) -> uint8_t { return 0x80 | SHORT_VAL | (v & 0x3F); };

  AssetData pgm{};
  size_t pc = 0;
  // io[9] = 892 (start of input region, where dest key lives)
  pgm[pc++] = OP_SET; pgm[pc++] = sv(9);
  pgm[pc++] = 2;      ces::Buffer::pokeLE<uint16_t>(pgm.data() + pc, 892); pc += 2;
  // MOV io[16..19] <- 4 cells from io[io[9]] = io[892..895] (dest key)
  pgm[pc++] = OP_MOV; pgm[pc++] = sv(16); pgm[pc++] = rp(9); pgm[pc++] = sv(4);
  // io[9] = 896 (next input cell, where server string lives)
  pgm[pc++] = OP_SET; pgm[pc++] = sv(9);
  pgm[pc++] = 2;      ces::Buffer::pokeLE<uint16_t>(pgm.data() + pc, 896); pc += 2;
  // MOV io[24..31] <- 8 cells from io[io[9]] = io[896..903] (server string)
  pgm[pc++] = OP_MOV; pgm[pc++] = sv(24); pgm[pc++] = rp(9); pgm[pc++] = sv(8);
  // Arm SYS_CROSS_TRANSFER:
  pgm[pc++] = OP_SET; pgm[pc++] = sv(3); pgm[pc++] = sv(SYS_CROSS_TRANSFER);
  pgm[pc++] = OP_SET; pgm[pc++] = sv(4); pgm[pc++] = sv(16); // dest ptr cell
  pgm[pc++] = OP_SET; pgm[pc++] = sv(5); pgm[pc++] = sv(50); // amount = 50
  pgm[pc++] = OP_SET; pgm[pc++] = sv(6); pgm[pc++] = sv(24); // server ptr cell
  pgm[pc++] = OP_HOST;
  pgm[pc++] = OP_TERM;

  // Upload program asset on A.
  minx::Hash programKey;
  programKey.fill(0);
  programKey[0] = 'X';
  programKey[1] = 'F';

  uint64_t aliceInitialBalance = 0;
  uint64_t vmBudgetUsed = 0;
  {
    auto ep = boost::asio::ip::udp::endpoint(
      boost::asio::ip::address_v6::loopback(), portA);
    CesClient client(ep, false);
    client.setKey(alice);
    client.start(0);
    BOOST_REQUIRE(client.connect());

    uint8_t rc = client.createAsset(programKey, pgm, 30);
    CES_REQUIRE_OK(rc);

    // Input = 32-byte dest key + 64 bytes of server string (null-padded).
    ces::Bytes input;
    input.reserve(32 + 64);
    for (auto b : bob.getPublicKeyAsHash()) input.push_back(b);
    for (size_t i = 0; i < 64; ++i) {
      input.push_back(i < addrB.size()
        ? static_cast<uint8_t>(addrB[i])
        : uint8_t{0});
    }

    // Snapshot Alice's balance pre-runAsset so we can assert the VM
    // cross-transfer debit happened synchronously.
    {
      int64_t bal = 0; uint32_t nonce = 0;
      HashPrefix xd{}; uint64_t xa = 0; uint32_t xt = 0;
      serverA->unsignedQueryAccount(
        Account::getMapKey(alice.getPublicKeyAsHash()),
        bal, nonce, xd, xa, xt);
      aliceInitialBalance = static_cast<uint64_t>(bal);
    }

    uint64_t vmError = 0;
    ces::Bytes output;
    const uint64_t budget = 10000;
    rc = client.runAsset(programKey, budget, input,
                         vmError, vmBudgetUsed, output);
    CES_CHECK_OK(rc);
    BOOST_CHECK_EQUAL(vmError, CESVM_OK);
    LOGINFO << "VM cross-transfer: rc=" << (int)rc
            << " vmError=" << vmError
            << " budgetUsed=" << vmBudgetUsed;

    client.disconnect();
    client.stop();
  }

  // --- Synchronous assertions on server A ---
  //
  // Alice paid budgetUsed (gas, since feeTx=0 in this test config)
  // plus the cross-transfer amount. Unused budget was refunded.
  // B's vostro on A grew by exactly the cross-transfer amount.
  {
    auto aliceKey = Account::getMapKey(alice.getPublicKeyAsHash());
    int64_t bal = 0;
    uint32_t nonce = 0;
    HashPrefix xd{};
    uint64_t xa = 0;
    uint32_t xt = 0;
    serverA->unsignedQueryAccount(aliceKey, bal, nonce, xd, xa, xt);
    BOOST_CHECK_EQUAL(bal,
      static_cast<int64_t>(aliceInitialBalance)
        - static_cast<int64_t>(vmBudgetUsed) - 50);
    LOGINFO << "Alice on A after VM cross-transfer: " << bal
            << " (started " << aliceInitialBalance << ")";
  }
  {
    auto bKey = Account::getMapKey(kpB.getPublicKeyAsHash());
    int64_t bal = 0;
    uint32_t nonce = 0;
    HashPrefix xd{};
    uint64_t xa = 0;
    uint32_t xt = 0;
    serverA->unsignedQueryAccount(bKey, bal, nonce, xd, xa, xt);
    BOOST_CHECK_EQUAL(bal, 50);
    LOGINFO << "B vostro on A: " << bal;
  }

  // --- Async settlement: wait for delivery to land on B (polls; ~<1s) ---
  waitForBalance(serverB, Account::getMapKey(bob.getPublicKeyAsHash()), 50);

  // Bob should have received the credits.
  {
    auto bobKey = Account::getMapKey(bob.getPublicKeyAsHash());
    int64_t bal = 0;
    uint32_t nonce = 0;
    HashPrefix xd{};
    uint64_t xa = 0;
    uint32_t xt = 0;
    serverB->unsignedQueryAccount(bobKey, bal, nonce, xd, xa, xt);
    BOOST_CHECK_EQUAL(bal, 50);
    LOGINFO << "Bob on B after settlement: " << bal;
  }

  // A's reserve on B should have been drawn down.
  {
    auto aKey = Account::getMapKey(kpA.getPublicKeyAsHash());
    int64_t bal = 0;
    uint32_t nonce = 0;
    HashPrefix xd{};
    uint64_t xa = 0;
    uint32_t xt = 0;
    serverB->unsignedQueryAccount(aKey, bal, nonce, xd, xa, xt);
    BOOST_CHECK_EQUAL(bal, 49950); // 50000 - 50
    LOGINFO << "A reserve on B after settlement: " << bal;
  }

  // Cleanup
  serverA->stop();
  serverB->stop();
  serverA.reset();
  serverB.reset();
  boost::system::error_code ec;
  bfs::remove_all(dirA, ec);
  bfs::remove_all(dirB, ec);
}

// Focused test for the peer miner's reachability detection. Every
// cross-transfer test in this file bypasses this path by writing
// `reachable = true` directly into A's peer table — so if the real
// detection path in peerMinerLoop regresses, the cross-transfer tests
// still pass while production cross-transfers fail with "unknown /
// unreachable peer". This test is the one that would fail instead.
//
// peerMinerLoop only writes `reachable` back into peerTable_ inside the
// `bestIdx >= 0` branch — i.e. after it has decided to mine on this
// peer. So we let the miner actually mine one round at minDiff=1 with
// cache-only RandomX and assert the flag after it writes back.
BOOST_AUTO_TEST_CASE(PeerReachabilityDetection) {
  blog::init();
  blog::set_level(blog::info);

  bfs::path dirA = makeUniqueTempDir("ces_reach_a");
  bfs::path dirB = makeUniqueTempDir("ces_reach_b");

  minx::Hash privA; privA.fill(0xA1);
  minx::Hash privB; privB.fill(0xB2);
  ces::KeyPair kpA(privA);
  ces::KeyPair kpB(privB);

  CesConfig cfgB;
  cfgB.dataDir = dirB;
  cfgB.serverPrivKey = privB;
  cfgB.minAcc = 100;
  cfgB.maxAcc = 10000;
  cfgB.minDiff = 1;
  cfgB.spendSlotSize = 10;
  cfgB.taskThreads = 2;
  cfgB.flushValue = std::numeric_limits<uint64_t>::max();
  cfgB.feeAccount = 0;
  cfgB.feeTx = 0;
  cfgB.feeQuery = 0;

  auto serverB = std::make_unique<CesServer>(cfgB);
  uint16_t portB = serverB->start(0);
  BOOST_REQUIRE(portB > 0);

  CesConfig cfgA = cfgB;
  cfgA.dataDir = dirA;
  cfgA.serverPrivKey = privA;
  // Target 0: this test only asserts the miner marks B reachable (a probe),
  // not that it mines. At target 0 the miner probes without ever committing to
  // a mine, so it never builds the full RandomX dataset — pure reachability.
  cfgA.peerTarget = 0;
  cfgA.peerMinerIntervalSecs = 1;
  cfgA.peers.push_back({minx::hashToString(kpB.getPublicKeyAsHash()),
                        "localhost:" + std::to_string(portB)});

  auto serverA = std::make_unique<CesServer>(cfgA);
  uint16_t portA = serverA->start(0);
  BOOST_REQUIRE(portA > 0);

  // Sanity: seeded peer is not yet reachable before the miner runs.
  BOOST_REQUIRE(!serverA->_isPeerReachable(kpB.getPublicKeyAsHash()));

  serverA->startPeerMiner();

  BOOST_CHECK_MESSAGE(
    waitUntil([&] { return serverA->_isPeerReachable(kpB.getPublicKeyAsHash()); }),
    "peer miner never marked B reachable — cross-transfers would silently "
    "fail with CES_ERROR_UNKNOWN_PEER in production");

  serverA->stop();
  serverB->stop();
  serverA.reset();
  serverB.reset();
  boost::system::error_code ec;
  bfs::remove_all(dirA, ec);
  bfs::remove_all(dirB, ec);
}

// Drives one CesClientAsync with one channel on its own io thread.
struct SettlementSender {
  boost::asio::io_context io;
  boost::asio::executor_work_guard<boost::asio::io_context::executor_type>
    work{io.get_executor()};
  std::unique_ptr<CesClientAsync> client;
  std::thread th;

  SettlementSender(uint16_t port, const ces::KeyPair& kp, const minx::Hash& peer)
      : client(std::make_unique<CesClientAsync>(
          io,
          boost::asio::ip::udp::endpoint(
            boost::asio::ip::make_address("127.0.0.1"), port),
          kp, peer, 1)),
        th([this]() { io.run(); }) {}

  ~SettlementSender() {
    boost::asio::post(io, [this]() { client->close(); });
    work.reset();
    th.join();
    client.reset();
  }

  uint8_t transfer(const minx::Hash& dest, uint64_t amount) {
    auto p = std::make_shared<std::promise<uint8_t>>();
    auto f = p->get_future();
    client->openTransfer(dest, amount, [p](uint8_t rc) { p->set_value(rc); });
    if (f.wait_for(std::chrono::seconds(15)) != std::future_status::ready)
      return CES_ERROR_INTERNAL;
    return f.get();
  }
};

// A settlement receiver that does not trust loopback, so MINX enforces the
// ticket on every op. It answers GET_INFO and confirms each op it receives.
struct TicketCheckingPeer : minx::MinxListener {
  ces::KeyPair kp;
  boost::asio::io_context netIO, taskIO;
  boost::asio::executor_work_guard<boost::asio::io_context::executor_type>
    netWork{netIO.get_executor()}, taskWork{taskIO.get_executor()};
  std::unique_ptr<minx::Minx> minx;
  std::thread netTh, taskTh;
  std::atomic<int> handshakes{0};
  std::atomic<int> ops{0};
  uint16_t port = 0;

  TicketCheckingPeer() {
    minx = std::make_unique<minx::Minx>(
      this, minx::MinxConfig{
              .instanceName = "tkt",
              .spamThreshold = minx::MinxConfig::MAX_SPAM_THRESHOLD,
              .trustLoopback = false});
    port = minx->openSocket(
      minx::SockAddr(boost::asio::ip::address_v6::any(), 0), netIO, taskIO);
    netTh = std::thread([this]() { netIO.run(); });
    taskTh = std::thread([this]() { taskIO.run(); });
  }

  ~TicketCheckingPeer() {
    minx->closeSocket();
    netWork.reset();
    taskWork.reset();
    netIO.stop();
    taskIO.stop();
    netTh.join();
    taskTh.join();
  }

  void incomingGetInfo(const minx::SockAddr& addr,
                       const minx::MinxGetInfo& msg) override {
    ++handshakes;
    minx->sendInfo(addr, minx::MinxInfo{msg.version, minx->generatePassword(),
                                        msg.gpassword, 1,
                                        kp.getPublicKeyAsHash(), minx::Bytes(8)});
  }

  void incomingMessage(const minx::SockAddr& addr,
                       const minx::MinxMessage& msg) override {
    CesOpenTransfer req;
    try {
      req.fromBytes(msg.data);
    } catch (...) {
      return;
    }
    ++ops;
    CesOpenTransferResult res;
    res.originId = Account::getMapKey(req.originId);
    res.reqNonce = req.reqNonce;
    res.destId = Account::getMapKey(req.destKey);
    res.amount = req.amount;
    res.rcode = CES_OK;
    minx->sendMessage(addr, minx::MinxMessage{msg.version,
                                              minx->generatePassword(),
                                              msg.gpassword, res.toBytes(kp)});
  }
};

BOOST_AUTO_TEST_CASE(IsConnectedMatchesV4MappedSource) {
  bfs::path dir = makeUniqueTempDir("ces_isconn");
  minx::Hash priv; priv.fill(0xA1);
  auto srv = std::make_unique<CesServer>(makePeeringConfig(dir, priv));

  minx::Hash k4; k4.fill(0x44);
  minx::Hash k6; k6.fill(0x66);
  auto v4 = boost::asio::ip::make_address("10.20.30.40");
  auto v4b = boost::asio::ip::make_address("10.20.30.41");
  auto mapped = [](const boost::asio::ip::address& a) {
    return boost::asio::ip::address(boost::asio::ip::make_address_v6(
      boost::asio::ip::v4_mapped, a.to_v4()));
  };
  srv->_testAddPeerWithRpc(k4, "10.20.30.40:7000", v4, 0);
  srv->_testAddPeerWithRpc(k6, "10.20.30.41:7000", mapped(v4b), 0);
  srv->_setPeerVerifiedForTest(k4, true);
  srv->_setPeerVerifiedForTest(k6, true);

  BOOST_CHECK(srv->isConnected(minx::SockAddr(v4, 7000)));
  BOOST_CHECK(srv->isConnected(minx::SockAddr(mapped(v4), 7000)));
  BOOST_CHECK(srv->isConnected(minx::SockAddr(v4b, 7000)));
  BOOST_CHECK(srv->isConnected(minx::SockAddr(mapped(v4b), 7000)));
  BOOST_CHECK(!srv->isConnected(minx::SockAddr(
    boost::asio::ip::make_address("10.20.30.42"), 7000)));
  BOOST_CHECK(!srv->isConnected(minx::SockAddr(
    mapped(boost::asio::ip::make_address("10.20.30.42")), 7000)));

  srv.reset();
  boost::system::error_code ec;
  bfs::remove_all(dir, ec);
}

// isConnected trusts only a verified peer. The peer miner resolves every
// entry's address, also one that an inbound PoW named, before it verifies.
BOOST_AUTO_TEST_CASE(IsConnectedRequiresVerifiedPeer) {
  bfs::path dir = makeUniqueTempDir("ces_isconn_verified");
  minx::Hash priv; priv.fill(0xA2);
  auto srv = std::make_unique<CesServer>(makePeeringConfig(dir, priv));
  minx::Hash k; k.fill(0x45);
  auto ip = boost::asio::ip::make_address("10.20.30.50");
  srv->_testAddPeerWithRpc(k, "10.20.30.50:7000", ip, 0);
  BOOST_CHECK(!srv->isConnected(minx::SockAddr(ip, 7000)));
  srv->_setPeerVerifiedForTest(k, true);
  BOOST_CHECK(srv->isConnected(minx::SockAddr(ip, 7000)));
  srv.reset();
  boost::system::error_code ec;
  bfs::remove_all(dir, ec);
}

// An unsigned answer goes only to the address that the ticket of its question went
// to. MINX asks no ticket of a connected or a loopback address, and the server does
// not answer there without one.
BOOST_FIXTURE_TEST_CASE(AnUnsignedAnswerGoesWhereItsTicketWent, CesFixture) {
  boost::asio::io_context io;
  boost::asio::ip::udp::socket s(
    io, minx::SockAddr(boost::asio::ip::address_v6::loopback(), 0));
  const minx::SockAddr me = s.local_endpoint();
  const minx::SockAddr peer(boost::asio::ip::make_address("10.20.30.50"), 7000);
  minx::Hash k; k.fill(0x46);
  server->_testAddPeerWithRpc(k, "10.20.30.50:7000", peer.address(), 0);
  BOOST_REQUIRE(server->_setPeerVerifiedForTest(k, true));

  // The next new ticket that comes to `s`, or 0. Each answer comes three times.
  s.non_blocking(true);
  std::set<uint64_t> seen;
  const auto ticket = [&]() -> uint64_t {
    uint64_t fresh = 0;
    waitUntil([&] {
      uint8_t in[2048];
      boost::system::error_code ec;
      if (s.receive(boost::asio::buffer(in), 0, ec) < 10 || ec) return false;
      const uint64_t t = ces::Buffer::peek<uint64_t>(in + 2);
      if (seen.insert(t).second) fresh = t;
      return fresh != 0;
    }, std::chrono::seconds(3));
    return fresh;
  };
  const auto question = CesUnsignedQueryAccount{getMyId()}.toBytes();
  const auto answers = [&](const minx::SockAddr& from, uint64_t t) {
    const uint64_t n = server->getTxCount();
    server->incomingMessage(from, minx::MinxMessage{0, 1, t, question});
    server->_drainLogic();
    return server->getTxCount() - n;
  };

  server->incomingInit(me, minx::MinxInit{0, 7, {}});
  BOOST_CHECK_EQUAL(answers(me, ticket()), 1u);
  const uint64_t ofAnswer = ticket();
  BOOST_CHECK_EQUAL(answers(me, ofAnswer), 1u);
  ticket();
  CesQueryAccount signedOne{};
  signedOne.originId = clientKey.getPublicKeyAsHash();
  signedOne.serverId = Account::getMapKey(server->_serverKeyPair().getPublicKeyAsHash());
  signedOne.queryId = getMyId();
  signedOne.reqNonce = 1;
  server->incomingMessage(me, minx::MinxMessage{0, 1, 0, signedOne.toBytes(clientKey)});
  BOOST_CHECK_EQUAL(answers(me, ticket()), 1u);
  ticket();
  server->incomingGetInfo(me, minx::MinxGetInfo{{0, 7, {}}});
  const uint64_t mine = ticket();
  BOOST_CHECK_EQUAL(answers(me, mine), 1u);

  BOOST_CHECK_EQUAL(answers(me, 0), 0u);
  BOOST_CHECK_EQUAL(answers(minx::SockAddr(me.address(), me.port() ^ 1), mine), 0u);
  BOOST_CHECK_EQUAL(answers(peer, 0), 0u);
  BOOST_CHECK_EQUAL(answers(peer, mine), 0u);
}

// MINX bans the address block of a wrong proof of work. So the server takes one only
// with a ticket that went to its source address, also from a verified peer and from
// loopback, where MINX asks for no ticket.
BOOST_FIXTURE_TEST_CASE(AProofOfWorkNeedsTheTicketOfItsAddress, CesFixture) {
  server->_testClaimPoWEngine();
  boost::asio::io_context io;
  boost::asio::ip::udp::socket s(
    io, minx::SockAddr(boost::asio::ip::address_v6::loopback(), 0));
  const minx::SockAddr me = s.local_endpoint();
  const minx::SockAddr peer(boost::asio::ip::make_address("10.20.30.50"), 7000);
  minx::Hash k; k.fill(0x48);
  server->_testAddPeerWithRpc(k, "10.20.30.50:7000", peer.address(), 0);
  BOOST_REQUIRE(server->_setPeerVerifiedForTest(k, true));

  // The ticket of the INFO that the server sends to `me`.
  s.non_blocking(true);
  server->incomingGetInfo(me, minx::MinxGetInfo{{0, 7, {}}});
  uint64_t mine = 0;
  BOOST_REQUIRE(waitUntil([&] {
    uint8_t in[2048];
    boost::system::error_code ec;
    if (s.receive(boost::asio::buffer(in), 0, ec) >= 10 && !ec)
      mine = ces::Buffer::peek<uint64_t>(in + 2);
    return mine != 0;
  }));

  const auto takes = [&](const minx::SockAddr& from, uint64_t ticket) {
    return server->delegateProveWork(
      from, minx::MinxProveWork{0, 1, ticket, {}, {}, 0, 0, {}, {}});
  };
  BOOST_CHECK(takes(me, mine));
  BOOST_CHECK(!takes(minx::SockAddr(me.address(), me.port() ^ 1), mine));
  BOOST_CHECK(!takes(peer, mine));
  BOOST_CHECK(!takes(peer, 0));
}

// A verified peer passes the spam filter, also when its block has no budget left.
BOOST_FIXTURE_TEST_CASE(AVerifiedPeerPassesTheSpamFilter, CesFixture) {
  blog::set_level(blog::fatal);
  // The system refuses a send to port 0, so no answer leaves the machine.
  const auto at = [](const char* ip) {
    return minx::SockAddr(boost::asio::ip::make_address(ip), 0);
  };
  CesQueryAccount query{};
  query.originId = clientKey.getPublicKeyAsHash();
  query.serverId = Account::getMapKey(server->_serverKeyPair().getPublicKeyAsHash());
  query.queryId = getMyId();
  query.reqNonce = 1;
  const minx::Bytes question = query.toBytes(clientKey);
  const auto served = [&](const minx::SockAddr& from) {
    const uint64_t n = server->getTxCount();
    server->incomingMessage(from, minx::MinxMessage{0, 1, 0, question});
    server->_drainLogic();
    return server->getTxCount() - n == 1;
  };

  // A block with no budget left gets nothing, and its verified peer still does.
  minx::Hash k; k.fill(0x47);
  server->_testAddPeerWithRpc(k, "10.20.30.50:7000", at("10.20.30.50").address(), 0);
  BOOST_REQUIRE(server->_setPeerVerifiedForTest(k, true));
  while (!server->_testCountSpam(at("10.20.30.50").address())) {}
  BOOST_CHECK(!served(at("10.20.30.51")));
  BOOST_CHECK(served(at("10.20.30.50")));
}

// MINX counts one message of 512 in the spam filter, and the server counts none,
// so a busy address block keeps its service.
BOOST_FIXTURE_TEST_CASE(ABusyAddressBlockKeepsItsService, CesFixture) {
  blog::set_level(blog::fatal);
  // The system refuses a send to port 0, so no answer leaves the machine.
  const minx::SockAddr from(boost::asio::ip::make_address("203.0.113.7"), 0);
  // 200,000 requests, 27 a second for two hours. 0xEE is no operation.
  const minx::MinxMessage request{0, 1, 0, minx::Bytes(1, static_cast<char>(0xEE))};
  for (int i = 0; i < 200'000; ++i) server->incomingMessage(from, request);

  CesQueryAccount query{};
  query.originId = clientKey.getPublicKeyAsHash();
  query.serverId = Account::getMapKey(server->_serverKeyPair().getPublicKeyAsHash());
  query.queryId = getMyId();
  query.reqNonce = 1;
  const uint64_t n = server->getTxCount();
  server->incomingMessage(from, minx::MinxMessage{0, 1, 0, query.toBytes(clientKey)});
  server->_drainLogic();
  BOOST_CHECK_EQUAL(server->getTxCount() - n, 1u);
}

// A settlement counts only when the known peer key signed it. A server that
// answers on the peer's address with another key is not the peer.
BOOST_AUTO_TEST_CASE(SettlementIgnoresAnswerFromAnotherKey) {
  TicketCheckingPeer impostor;
  ces::KeyPair realPeer;
  ces::KeyPair kpA;
  ces::KeyPair bob;
  SettlementSender a(impostor.port, kpA, realPeer.getPublicKeyAsHash());
  a.client->_testHurry(20);
  auto p = std::make_shared<std::promise<uint8_t>>();
  auto f = p->get_future();
  a.client->openTransfer(bob.getPublicKeyAsHash(), 1000,
                         [p](uint8_t rc) { p->set_value(rc); });
  // It asks again, because the first answer had the wrong key.
  BOOST_REQUIRE(waitUntil([&] { return impostor.handshakes.load() >= 2; }));
  BOOST_CHECK(f.wait_for(std::chrono::seconds(0)) != std::future_status::ready);
  BOOST_CHECK_EQUAL(impostor.ops.load(), 0);
}

// The sender idles past the ticket refresh age and the receiver forgets the
// ticket. The sender must get a new ticket before it sends, so the receiver
// drops no op.
BOOST_AUTO_TEST_CASE(SettlementReHandshakesAfterTicketRefreshAge) {
  TicketCheckingPeer peer;
  ces::KeyPair kpA;
  ces::KeyPair bob;
  {
    SettlementSender a(peer.port, kpA, peer.kp.getPublicKeyAsHash());
    CES_CHECK_OK(a.transfer(bob.getPublicKeyAsHash(), 1000));
    a.client->_testAgeTickets(
      std::chrono::seconds(CES_SERVER_TICKET_REFRESH_SECS + 1));
    a.client->_testForgetTickets();
    CES_CHECK_OK(a.transfer(bob.getPublicKeyAsHash(), 1000));
  }
  BOOST_CHECK_EQUAL(peer.ops.load(), 2);
  BOOST_CHECK_NE(peer.minx->getLastError(), minx::MINX_ERROR_NOT_CONNECTED);
}

// A settlement whose packet is lost is sent again, also while new settlements
// keep coming.
BOOST_AUTO_TEST_CASE(SettlementRetriesUnderSteadyTraffic) {
  struct LossyPeer : TicketCheckingPeer {
    std::atomic<int> lose{1};
    void incomingMessage(const minx::SockAddr& addr,
                         const minx::MinxMessage& msg) override {
      if (lose.fetch_sub(1) > 0) return;
      TicketCheckingPeer::incomingMessage(addr, msg);
    }
  } peer;
  ces::KeyPair kpA;
  ces::KeyPair bob;
  std::atomic<int> confirmed{0};
  SettlementSender a(peer.port, kpA, peer.kp.getPublicKeyAsHash());
  a.client->_testHurry(20);
  const auto send = [&]() {
    a.client->openTransfer(bob.getPublicKeyAsHash(), 1000,
                           [&confirmed](uint8_t rc) {
                             if (rc == CES_OK) ++confirmed;
                           });
  };
  // The first one is lost. The next ones come faster than the looks of the timer.
  BOOST_CHECK(waitUntil([&] {
    send();
    return confirmed.load() > 0;
  }));
}

// A MINX peer that answers a handshake and an account query, and counts the
// handshakes. The peer miner makes one to probe, and one more to mine.
struct MinedPeer : TicketCheckingPeer {
  const uint8_t difficulty;
  const int engineAnswers;   // how many answers say that a PoW engine is there
  const uint8_t delayMinutes;   // until it takes a proof of work
  std::atomic<int> infos{0};
  std::atomic<int64_t> balance{0};   // of the account that is asked for
  minx::Hash asker{};                // the key of that account
  MinedPeer(uint8_t diff, int engine, uint8_t delay = 0)
    : difficulty(diff), engineAnswers(engine), delayMinutes(delay) {}

  void incomingGetInfo(const minx::SockAddr& addr,
                       const minx::MinxGetInfo& msg) override {
    minx::Bytes data(8);     // the last byte: bit 0 = a PoW engine
    data[0] = delayMinutes;
    data[7] = infos.fetch_add(1) < engineAnswers ? 1 : 0;
    minx->sendInfo(addr, minx::MinxInfo{msg.version, minx->generatePassword(),
                                        msg.gpassword, difficulty,
                                        kp.getPublicKeyAsHash(), std::move(data)});
  }
  void incomingMessage(const minx::SockAddr& addr,
                       const minx::MinxMessage& msg) override {
    CesUnsignedQueryAccount req;
    try { req.fromBytes(msg.data); } catch (...) { return; }
    CesUnsignedQueryAccountResult res{};
    res.queryId = req.accountMapKey;
    res.bal = balance;
    res.keyTail = getHashTail(asker);
    minx->sendMessage(addr, minx::MinxMessage{msg.version, minx->generatePassword(),
                                              msg.gpassword, res.toBytes()});
  }
};

// A bill on the key of this server at a peer is a reserve of 0, and not a missing
// reading. The miner works there, and its solution ends the bill.
BOOST_AUTO_TEST_CASE(ABillAtAPeerDoesNotStopTheMiner) {
  bfs::path dir = makeUniqueTempDir("ces_billed");
  minx::Hash priv; priv.fill(0xE8);
  CesConfig cfg = makePeeringConfig(dir, priv);
  cfg.peerTarget = 1'000'000;
  cfg.peerMinerIntervalSecs = 3600;   // one cycle
  MinedPeer peer(1, 1);
  peer.balance = -1;
  peer.asker = ces::KeyPair(priv).getPublicKeyAsHash();
  auto srv = std::make_unique<CesServer>(cfg);
  srv->_addOutboundPeer(peer.kp.getPublicKeyAsHash(),
                        "127.0.0.1:" + std::to_string(peer.port));
  BOOST_REQUIRE(srv->start(0) > 0);
  srv->startPeerMiner();
  BOOST_REQUIRE(minerRan(srv));
  BOOST_CHECK_EQUAL(peer.infos.load(), 2);   // the probe, and the handshake to mine
  BOOST_CHECK_EQUAL(srv->_peerSnapshot().at(0).ourBalanceThere, 0);
  srv->stop();
  srv.reset();
  boost::system::error_code ec;
  bfs::remove_all(dir, ec);
}

// An inbound peer gets no more work than it proved. This one proved one
// solution of difficulty 15, and takes none below 24.
BOOST_AUTO_TEST_CASE(NoWorkForAnInboundPeerBeyondItsOwn) {
  bfs::path dir = makeUniqueTempDir("ces_recip");
  minx::Hash priv; priv.fill(0xA5);
  CesConfig cfg = makePeeringConfig(dir, priv);
  cfg.peerTarget = 0;
  cfg.peerPowInboundReciprocationBps = 10000;
  cfg.peerMinerIntervalSecs = 3600;   // one cycle
  MinedPeer peer(24, 1);
  auto srv = std::make_unique<CesServer>(cfg);
  srv->_upsertPeerForTest(peer.kp.getPublicKeyAsHash(),
                          "127.0.0.1:" + std::to_string(peer.port), 16'384'000);
  BOOST_REQUIRE(srv->start(0) > 0);
  srv->startPeerMiner();
  BOOST_REQUIRE(minerRan(srv));
  BOOST_REQUIRE_EQUAL(srv->_peerMinerCycles(), 1u);
  BOOST_CHECK_EQUAL(peer.infos.load(), 1);
  srv->stop();
  srv.reset();
  boost::system::error_code ec;
  bfs::remove_all(dir, ec);
}

// A peer that restarted takes no proof of work for some time. The miner does not mine
// for it, and does not wait for it.
BOOST_AUTO_TEST_CASE(APeerInItsPowDelayIsLeftAlone) {
  bfs::path dir = makeUniqueTempDir("ces_powdelay");
  minx::Hash priv; priv.fill(0xD6);
  CesConfig cfg = makePeeringConfig(dir, priv);
  cfg.peerTarget = 1'000'000;
  cfg.peerMinerIntervalSecs = 3600;   // one cycle
  MinedPeer peer(1, 1, 125);
  auto srv = std::make_unique<CesServer>(cfg);
  srv->_addOutboundPeer(peer.kp.getPublicKeyAsHash(),
                        "127.0.0.1:" + std::to_string(peer.port));
  BOOST_REQUIRE(srv->start(0) > 0);
  srv->startPeerMiner();
  BOOST_REQUIRE(minerRan(srv));
  BOOST_CHECK_EQUAL(peer.infos.load(), 1);   // the probe, and no handshake to mine
  srv->stop();
  srv.reset();
  boost::system::error_code ec;
  bfs::remove_all(dir, ec);
}

// A server whose name has no port tells its peers the name with its own port. They
// refuse an address that has none.
BOOST_AUTO_TEST_CASE(AServerNameWithNoPortIsToldWithThePort) {
  bfs::path dir = makeUniqueTempDir("ces_name_port");
  minx::Hash priv; priv.fill(0xD9);
  CesConfig cfg = makePeeringConfig(dir, priv);
  cfg.serverName = "ces.example.org";
  cfg.peerTarget = 1'000'000;
  cfg.peerMinerIntervalSecs = 0;   // after a round with no answer comes the next one
  MinedPeer peer(1, std::numeric_limits<int>::max());
  std::string told;
  std::atomic<bool> mined{false};
  auto srv = std::make_unique<CesServer>(cfg);
  srv->_addOutboundPeer(peer.kp.getPublicKeyAsHash(),
                        "127.0.0.1:" + std::to_string(peer.port));
  srv->_testSetPeerMine([&](const std::string&, int,
                            const std::map<std::string, std::string>& appData) {
    told = appData.at("server");
    mined = true;
    return MineResult{};
  });
  const uint16_t port = srv->start(0);
  BOOST_REQUIRE(port > 0);
  srv->startPeerMiner();
  BOOST_REQUIRE(waitUntil([&] { return mined.load(); }));
  srv->stop();   // the miner ended, so nobody writes `told`
  BOOST_CHECK_EQUAL(told, "ces.example.org:" + std::to_string(port));
  srv.reset();
  boost::system::error_code ec;
  bfs::remove_all(dir, ec);
}

// A proof of work that names the server's own key makes it no peer of itself. The
// operator can still add it, and then a proof of work adds no debt.
BOOST_AUTO_TEST_CASE(AProofOfWorkForOurOwnKeyMakesNoPeer) {
  bfs::path dir = makeUniqueTempDir("ces_peer_self");
  minx::Hash priv; priv.fill(0xD2);
  {
    CesServer srv(makePeeringConfig(dir, priv));
    const minx::Hash me = srv._serverKeyPair().getPublicKeyAsHash();
    srv._upsertPeerForTest(me, "1.2.3.4:5000", 100);
    BOOST_CHECK(srv._peerSnapshot().empty());

    srv._upsertPeerForTest(me, "1.2.3.4:5000", 0);   // as the operator does
    BOOST_REQUIRE_EQUAL(srv._peerSnapshot().size(), 1u);
    srv._upsertPeerForTest(me, "1.2.3.4:5000", 100);
    BOOST_CHECK_EQUAL(srv._peerSnapshot()[0].totalInboundPoW, 0u);
  }
  boost::system::error_code ec;
  bfs::remove_all(dir, ec);
}

// The server at an address gets a new key. The settlements use the key that the
// peer table has now, not the one of the first client for that address.
BOOST_AUTO_TEST_CASE(SettlementFollowsTheKeyOfThePeer) {
  bfs::path dirA = makeUniqueTempDir("ces_rekey_a");
  bfs::path dirB = makeUniqueTempDir("ces_rekey_b");
  minx::Hash privA; privA.fill(0xA3);
  minx::Hash privB; privB.fill(0xB3);
  ces::KeyPair kpA(privA), kpB(privB), oldB, alice, bob;
  auto serverA = std::make_unique<CesServer>(makePeeringConfig(dirA, privA));
  auto serverB = std::make_unique<CesServer>(makePeeringConfig(dirB, privB));
  const uint16_t portA = serverA->start(0), portB = serverB->start(0);
  BOOST_REQUIRE(portA > 0 && portB > 0);
  const std::string addrB = "127.0.0.1:" + std::to_string(portB);
  serverA->_brr(alice.getPublicKeyAsHash(), 10000);
  serverA->_drainLogic();
  serverB->_brr(kpA.getPublicKeyAsHash(), 50000);   // A's reserve on B
  serverB->_drainLogic();

  // A gossip makes the client for this address with the old key.
  serverA->_markPeerReachable(oldB.getPublicKeyAsHash(), addrB);
  BOOST_REQUIRE_EQUAL(serverA->originateGossip(ces::Bytes{'x'}, 1000, Hash{}), 1000u);
  serverA->_drainLogic();
  BOOST_REQUIRE(serverA->_removePeer(oldB.getPublicKeyAsHash()));
  serverA->_markPeerReachable(kpB.getPublicKeyAsHash(), addrB);

  CesClient client(testServerEp(portA), false);
  client.setKey(alice);
  client.start(0);
  BOOST_REQUIRE(client.connect());
  int64_t left = 0;
  CES_CHECK_OK(client.crossTransfer(bob.getPublicKeyAsHash(), 5000, addrB, left));
  client.disconnect();
  client.stop();

  waitForBalance(serverB, Account::getMapKey(bob.getPublicKeyAsHash()), 5000);
  BOOST_CHECK_EQUAL(serverB->_balanceOf(bob.getPublicKeyAsHash()), 5000);
  serverA->stop();
  serverB->stop();
  serverA.reset();
  serverB.reset();
  boost::system::error_code ec;
  bfs::remove_all(dirA, ec);
  bfs::remove_all(dirB, ec);
}

// A settlement that waits for a peer that moved goes to its new place.
BOOST_AUTO_TEST_CASE(SettlementFollowsTheEndpointOfThePeer) {
  boost::asio::io_context io;
  boost::asio::ip::udp::socket nobody(
    io, boost::asio::ip::udp::endpoint(
          boost::asio::ip::make_address("127.0.0.1"), 0));   // never answers
  TicketCheckingPeer peer;
  ces::KeyPair kpA, bob;
  SettlementSender a(nobody.local_endpoint().port(), kpA,
                     peer.kp.getPublicKeyAsHash());
  a.client->_testHurry(20);
  auto p = std::make_shared<std::promise<uint8_t>>();
  auto f = p->get_future();
  a.client->openTransfer(bob.getPublicKeyAsHash(), 1000,
                         [p](uint8_t rc) { p->set_value(rc); });
  a.client->setEndpoint(boost::asio::ip::udp::endpoint(
    boost::asio::ip::make_address("127.0.0.1"), peer.port));
  BOOST_REQUIRE(f.wait_for(std::chrono::seconds(10)) == std::future_status::ready);
  CES_CHECK_OK(f.get());
}

// A clean stop ends the settlements first. Their senders read "OK", and nobody signs a
// settlement again.
BOOST_AUTO_TEST_CASE(AStopWaitsForTheLastSettlement) {
  // It answers no handshake before answer().
  struct LatePeer : TicketCheckingPeer {
    std::mutex m;
    bool open = false;
    std::vector<std::pair<minx::SockAddr, minx::MinxGetInfo>> asked;
    void incomingGetInfo(const minx::SockAddr& addr,
                         const minx::MinxGetInfo& msg) override {
      std::lock_guard lock(m);
      if (open) TicketCheckingPeer::incomingGetInfo(addr, msg);
      else asked.emplace_back(addr, msg);
    }
    void answer() {
      std::lock_guard lock(m);
      open = true;
      for (const auto& [addr, msg] : asked)
        TicketCheckingPeer::incomingGetInfo(addr, msg);
    }
  } peer;
  bfs::path dir = makeUniqueTempDir("ces_stop_settles");
  minx::Hash priv; priv.fill(0xAC);
  auto srv = std::make_unique<CesServer>(makePeeringConfig(dir, priv));
  const uint16_t port = srv->start(0);
  BOOST_REQUIRE(port > 0);
  ces::KeyPair alice, bob;
  const minx::Hash ak = alice.getPublicKeyAsHash();
  srv->_brr(ak, 10'000);
  srv->_drainLogic();
  const std::string addr = "127.0.0.1:" + std::to_string(peer.port);
  srv->_markPeerReachable(peer.kp.getPublicKeyAsHash(), addr);
  int64_t left = 0;
  CES_REQUIRE_OK(srv->crossTransfer(ak, bob.getPublicKeyAsHash(), 1000, addr, 0, left));

  auto stopped = std::async(std::launch::async, [&] { srv->stop(); });
  BOOST_CHECK(waitUntil([&] { return udpPortFree(port); }));   // it takes nothing more
  peer.answer();
  stopped.get();
  BOOST_CHECK_EQUAL(peer.ops.load(), 1);
  srv.reset();
  boost::system::error_code ec;
  bfs::remove_all(dir, ec);
}

// An outbound peer of the operator stays in the peer file when more than
// max_peers inbound miners have more PoW.
BOOST_AUTO_TEST_CASE(OutboundPeersAreKeptBeforeInboundMiners) {
  bfs::path dir = makeUniqueTempDir("ces_peer_pinned");
  minx::Hash priv; priv.fill(0xCD);
  CesConfig cfg = makePeeringConfig(dir, priv);
  cfg.maxPeers = 5;
  minx::Hash mine; mine.fill(0x77);
  {
    CesServer srv(cfg);
    for (int i = 1; i <= 8; ++i) {
      minx::Hash k; k.fill(static_cast<uint8_t>(i));
      srv._upsertPeerForTest(k, "10.0.0." + std::to_string(i) + ":5000", 1000);
    }
    srv._addOutboundPeer(mine, "10.0.1.1:5000");   // as the dashboard does
  }
  CesServer again(cfg);
  bool kept = false;
  for (auto& p : again._peerSnapshot())
    if (p.ckey == mine) kept = p.outbound;
  BOOST_CHECK_MESSAGE(kept, "the operator's peer is not in peerdata.toml");
  BOOST_CHECK_EQUAL(again._peerSnapshot().size(), 5u);
  boost::system::error_code ec;
  bfs::remove_all(dir, ec);
}

// A server that goes away ends the search for a solution. It is not a window with
// no solution: the peer miner would go on with a dead peer for ever.
BOOST_AUTO_TEST_CASE(ASearchEndsWhenTheServerIsGone) {
  struct GoneAfterOneAnswer : TicketCheckingPeer {
    std::atomic<int> infos{0};
    void incomingGetInfo(const minx::SockAddr& addr,
                         const minx::MinxGetInfo& msg) override {
      if (infos.fetch_add(1) > 0) return;
      minx->sendInfo(addr, minx::MinxInfo{msg.version, /*gpassword=*/0,
                                          msg.gpassword, 1,
                                          kp.getPublicKeyAsHash(), minx::Bytes(8)});
    }
  } peer;
  ces::KeyPair me;
  CesClient client(testServerEp(peer.port), /*useDataset=*/false);
  client.setKey(me);
  BOOST_REQUIRE(client.start(0));
  BOOST_REQUIRE(client.connect());
  client.setTries(1);
  client.setRetryIntervalMs(100);

  struct TooManyWindows {};
  int windows = 0;
  MineResult r;
  try {
    r = mineOnce(client, 0, {}, 1, nullptr,
                 [&](uint64_t) { if (++windows == 5) throw TooManyWindows{}; }, 256);
  } catch (const TooManyWindows&) {}
  BOOST_CHECK_EQUAL(windows, 0);
  BOOST_CHECK(!r.success);
  BOOST_CHECK_EQUAL(r.status, -1);
  BOOST_CHECK_GT(peer.infos.load(), 1);
  client.stop();
}

// A count that is too large for a TOML number does not make the peer file
// unreadable: the next start has all the peers.
BOOST_AUTO_TEST_CASE(ALargeCountDoesNotLoseThePeerFile) {
  bfs::path dir = makeUniqueTempDir("ces_peer_count");
  minx::Hash priv; priv.fill(0xDA);
  const CesConfig cfg = makePeeringConfig(dir, priv);
  minx::Hash big; big.fill(0x51);
  minx::Hash other; other.fill(0x52);
  {
    CesServer srv(cfg);
    srv._upsertPeerForTest(big, "10.0.0.1:5000",
                           std::numeric_limits<uint64_t>::max());
    srv._addOutboundPeer(other, "10.0.0.2:5000");   // it saves the table
  }
  CesServer again(cfg);
  const auto peers = again._peerSnapshot();
  BOOST_REQUIRE_EQUAL(peers.size(), 2u);
  for (const auto& p : peers)
    if (p.ckey == big)
      BOOST_CHECK_EQUAL(p.totalInboundPoW,
                        static_cast<uint64_t>(std::numeric_limits<int64_t>::max()));
  boost::system::error_code ec;
  bfs::remove_all(dir, ec);
}

// A save that fails (a full disk) leaves the old peer file as it is.
BOOST_AUTO_TEST_CASE(AFailedSaveKeepsTheOldPeerFile) {
  bfs::path dir = makeUniqueTempDir("ces_peer_full");
  minx::Hash priv; priv.fill(0xD1);
  const CesConfig cfg = makePeeringConfig(dir, priv);
  const std::string file = (dir / "peerdata.toml").string();
  const auto content = [&]() {
    std::ifstream f(file);
    std::ostringstream ss;
    ss << f.rdbuf();
    return ss.str();
  };
  minx::Hash one; one.fill(0x31);
  minx::Hash two; two.fill(0x32);
  {
    CesServer srv(cfg);
    srv._addOutboundPeer(one, "10.0.0.1:5000");
  }
  const std::string before = content();
  BOOST_REQUIRE(before.find("10.0.0.1:5000") != std::string::npos);

  std::filesystem::create_symlink("/dev/full", file + ".tmp");
  {
    CesServer srv(cfg);
    srv._addOutboundPeer(two, "10.0.0.2:5000");   // the save fails
  }
  BOOST_CHECK_EQUAL(content(), before);

  // The next save works again: the failed one took its temporary file away.
  {
    CesServer srv(cfg);
    srv._addOutboundPeer(two, "10.0.0.2:5000");
  }
  CesServer again(cfg);
  BOOST_CHECK_EQUAL(again._peerSnapshot().size(), 2u);
  boost::system::error_code ec;
  bfs::remove_all(dir, ec);
}

// The sender of a cross-transfer pays what the peer can take from the reserve of
// this server: its fee and a new account.
BOOST_AUTO_TEST_CASE(ACrossTransferPaysForTheReserve) {
  bfs::path dir = makeUniqueTempDir("ces_cross_price");
  minx::Hash priv;
  priv.fill(0xA5);
  CesConfig cfg = makePeeringConfig(dir, priv);
  cfg.feeTx = BASE_FEE_TRANSACTION;
  cfg.feeAccount = BASE_FEE_ACCOUNT;
  cfg.feeDiscountEnabled = false;
  auto srv = std::make_unique<CesServer>(cfg);
  BOOST_REQUIRE(srv->start(0) > 0);
  ces::KeyPair alice, bob, peer;
  const minx::Hash ak = alice.getPublicKeyAsHash();
  const std::string addr = "127.0.0.1:9";
  srv->_brr(ak, 1'000'000'000);
  srv->_drainLogic();
  srv->_markPeerReachable(peer.getPublicKeyAsHash(), addr);

  int64_t left = 0;
  CES_REQUIRE_OK(srv->_onLogic([&] { return srv->crossTransfer(ak, bob.getPublicKeyAsHash(), 1000, addr, 0, left); }));
  srv->_drainLogic();
  const int64_t price = 2 * BASE_FEE_TRANSACTION + 3 * BASE_FEE_ACCOUNT;
  BOOST_CHECK_EQUAL(left, 1'000'000'000 - 1000 - price);
  BOOST_CHECK_EQUAL(srv->_balanceOf(peer.getPublicKeyAsHash()), 1000);
  srv->stop(false);
  srv.reset();
  boost::system::error_code ec;
  bfs::remove_all(dir, ec);
}

// Anybody can open a bill on the key of a peer that has no account here. A
// cross-transfer to the peer ends the bill, and the peer gets the full amount, from a
// person and from a program.
BOOST_AUTO_TEST_CASE(ACrossTransferEndsABillOnThePeer) {
  bfs::path dir = makeUniqueTempDir("ces_cross_bill");
  minx::Hash priv;
  priv.fill(0xA8);
  CesConfig cfg = makePeeringConfig(dir, priv);
  cfg.feeAsset = 0;
  auto srv = std::make_unique<CesServer>(cfg);
  BOOST_REQUIRE(srv->start(0) > 0);
  ces::KeyPair alice, bob, peer, other;
  const minx::Hash ak = alice.getPublicKeyAsHash(), bk = bob.getPublicKeyAsHash(),
                   pk = peer.getPublicKeyAsHash(), ok = other.getPublicKeyAsHash();
  const std::string addr = "127.0.0.1:9", otherAddr = "127.0.0.1:10";
  srv->_brr(ak, 1'000'000'000);
  srv->_drainLogic();
  int64_t left = 0;
  for (const auto& [key, at] : {std::pair(pk, addr), std::pair(ok, otherAddr)}) {
    CES_REQUIRE_OK(srv->_onLogic([&] { return srv->transfer(ak, key, 5'000, CesServer::TransferMode::Payment, 255,
                                 0, left); }));
    srv->_markPeerReachable(key, at);
  }
  const int64_t total = srv->_getTotalCredits();

  CES_CHECK_OK(srv->_onLogic([&] { return srv->crossTransfer(ak, bk, 1'000, addr, 0, left); }));
  srv->_drainLogic();
  BOOST_CHECK_EQUAL(srv->_balanceOf(pk), 1'000);
  BOOST_CHECK_EQUAL(srv->_nonceOf(pk), 0u);
  BOOST_CHECK_EQUAL(srv->_getTotalCredits(), total);

  VmProgram p;
  Region dest = p.allocHash();
  Region at = p.alloc(8);
  p.writeBytesToIo(dest.cell, bk.data(), bk.size());
  p.writeBytesToIo(at.cell, otherAddr);
  p.sysCrossTransfer({.destKeyPtr = dest, .amount = Imm(2'000), .serverPtr = at});
  p.term();
  minx::Hash progId;
  progId.fill(0xC7);
  const HashPrefix alicePfx = Account::getMapKey(ak);
  CES_REQUIRE_OK(srv->_onLogic([&] { return srv->createAsset(ak, alicePfx, progId, p.buildBootBlock(), /*days=*/100, 0); }));
  BOOST_CHECK(srv->_executeScheduledRunSync(alicePfx, progId, 10'000'000,
                                            std::numeric_limits<uint64_t>::max(), {}));
  srv->_drainLogic();
  BOOST_CHECK_EQUAL(srv->_balanceOf(ok), 2'000);
  BOOST_CHECK_EQUAL(srv->_getTotalCredits(),
                    srv->_balanceOf(ak) + srv->_balanceOf(pk) + srv->_balanceOf(ok));
  srv->stop(false);
  srv.reset();
  boost::system::error_code ec;
  bfs::remove_all(dir, ec);
}

// Anybody can name the address of a server in a proof of work, with another key. The
// server there shows its own key, so no cross-transfer goes to that claim.
BOOST_AUTO_TEST_CASE(ACrossTransferNeverPaysAFalseClaim) {
  bfs::path dirA = makeUniqueTempDir("ces_claim_a");
  bfs::path dirB = makeUniqueTempDir("ces_claim_b");
  minx::Hash privA; privA.fill(0xA9);
  minx::Hash privB; privB.fill(0xB9);
  const minx::Hash keyA = ces::KeyPair(privA).getPublicKeyAsHash();
  const minx::Hash keyB = ces::KeyPair(privB).getPublicKeyAsHash();
  const ces::KeyPair stranger, alice, bob;
  const minx::Hash claim = stranger.getPublicKeyAsHash();
  const minx::Hash ak = alice.getPublicKeyAsHash();
  const minx::Hash bk = bob.getPublicKeyAsHash();

  CesConfig cfgA = makePeeringConfig(dirA, privA);
  cfgA.peerTarget = 0;
  cfgA.peerMinerIntervalSecs = 3600;   // one cycle
  auto serverA = std::make_unique<CesServer>(cfgA);
  auto serverB = std::make_unique<CesServer>(makePeeringConfig(dirB, privB));
  const uint16_t portB = serverB->start(0);
  BOOST_REQUIRE(portB > 0);
  serverB->_brr(keyA, 50'000);   // the reserve of A on B
  serverB->_drainLogic();
  const std::string addrB = "127.0.0.1:" + std::to_string(portB);
  serverA->_upsertPeerForTest(claim, addrB, 2000);   // more work: first in the round
  serverA->_upsertPeerForTest(keyB, addrB, 1000);
  BOOST_REQUIRE(serverA->start(0) > 0);
  serverA->_brr(ak, 10'000);
  serverA->startPeerMiner();
  BOOST_REQUIRE(minerRan(serverA));
  BOOST_CHECK(!serverA->_isPeerReachable(claim));
  BOOST_CHECK(serverA->_isPeerReachable(keyB));

  serverA->_drainLogic();
  int64_t left = 0;
  CES_CHECK_OK(serverA->_onLogic([&] { return serverA->crossTransfer(ak, bk, 1000, addrB, 0, left); }));
  BOOST_CHECK_EQUAL(serverA->_balanceOf(claim), 0);
  BOOST_CHECK_EQUAL(serverA->_balanceOf(keyB), 1000);
  waitForBalance(serverB, Account::getMapKey(bk), 1000);
  BOOST_CHECK_EQUAL(serverB->_balanceOf(bk), 1000);
  serverA->stop();
  serverB->stop();
  serverA.reset();
  serverB.reset();
  boost::system::error_code ec;
  bfs::remove_all(dirA, ec);
  bfs::remove_all(dirB, ec);
}

// Two entries of the peer table can look reachable at one address. The one of the
// operator gets the cross-transfer.
BOOST_AUTO_TEST_CASE(TheOperatorsPeerGoesBeforeAnotherClaim) {
  bfs::path dir = makeUniqueTempDir("ces_claim_order");
  minx::Hash priv; priv.fill(0xAB);
  auto srv = std::make_unique<CesServer>(makePeeringConfig(dir, priv));
  const ces::KeyPair stranger, peer, alice, bob;
  const minx::Hash claim = stranger.getPublicKeyAsHash();
  const minx::Hash pk = peer.getPublicKeyAsHash();
  const minx::Hash ak = alice.getPublicKeyAsHash();
  const std::string addr = "127.0.0.1:9";
  srv->_markPeerReachable(claim, addr);
  srv->_addOutboundPeer(pk, addr);
  srv->_markPeerReachable(pk, addr);
  BOOST_REQUIRE(srv->start(0) > 0);
  srv->_brr(ak, 10'000);
  srv->_drainLogic();

  int64_t left = 0;
  CES_CHECK_OK(srv->_onLogic([&] { return srv->crossTransfer(ak, bob.getPublicKeyAsHash(), 1000, addr, 0, left); }));
  BOOST_CHECK_EQUAL(srv->_balanceOf(claim), 0);
  BOOST_CHECK_EQUAL(srv->_balanceOf(pk), 1000);
  srv->stop(false);
  srv.reset();
  boost::system::error_code ec;
  bfs::remove_all(dir, ec);
}

// A cross-transfer that this server cannot pay at the peer is refused before the
// debit. The reserve is the last reading of the peer miner.
BOOST_AUTO_TEST_CASE(ACrossTransferOverTheReserveTakesNothing) {
  bfs::path dir = makeUniqueTempDir("ces_cross_reserve");
  minx::Hash priv;
  priv.fill(0xA7);
  auto srv = std::make_unique<CesServer>(makePeeringConfig(dir, priv));
  const uint16_t port = srv->start(0);
  BOOST_REQUIRE(port > 0);
  ces::KeyPair alice, bob, peer;
  const minx::Hash ak = alice.getPublicKeyAsHash();
  const minx::Hash bk = bob.getPublicKeyAsHash();
  const minx::Hash pk = peer.getPublicKeyAsHash();
  const std::string addr = "127.0.0.1:9";
  srv->_brr(ak, 10'000);
  srv->_drainLogic();
  srv->_markPeerReachable(pk, addr);
  srv->_testCompletePeering(pk, 5'000, 1);   // the reserve at the peer

  int64_t left = 0;
  CES_CHECK_RC_EQ(srv->_onLogic([&] { return srv->crossTransfer(ak, bk, 6'000, addr, 0, left); }),
                  CES_ERROR_QUEUE_FULL);
  BOOST_CHECK_EQUAL(left, 10'000);
  BOOST_CHECK_EQUAL(srv->_balanceOf(pk), 0);

  // A settlement spends the reserve.
  CES_CHECK_OK(srv->_onLogic([&] { return srv->crossTransfer(ak, bk, 3'000, addr, 0, left); }));
  BOOST_CHECK_EQUAL(left, 7'000);
  CES_CHECK_RC_EQ(srv->_onLogic([&] { return srv->crossTransfer(ak, bk, 3'000, addr, 0, left); }),
                  CES_ERROR_QUEUE_FULL);
  BOOST_CHECK_EQUAL(srv->_balanceOf(pk), 3'000);

  // A settlement of the peer fills it.
  {
    CesClient client(boost::asio::ip::udp::endpoint(
                       boost::asio::ip::address_v6::loopback(), port), false);
    client.setKey(peer);
    client.start(0);
    BOOST_REQUIRE(client.connect());
    int64_t rest = 0;
    CES_CHECK_OK(client.openTransfer(bk, 3'000, rest));
    client.disconnect();
    client.stop();
  }
  CES_CHECK_OK(srv->_onLogic([&] { return srv->crossTransfer(ak, bk, 5'000, addr, 0, left); }));
  BOOST_CHECK_EQUAL(left, 2'000);
  BOOST_CHECK_EQUAL(srv->_balanceOf(pk), 5'000);
  srv->stop(false);
  srv.reset();
  boost::system::error_code ec;
  bfs::remove_all(dir, ec);
}

// A transfer can name any 32 bytes, so an account at the peer can have the first 8 bytes
// of our key and belong to nobody. It is no reserve: the peer drops what we sign.
BOOST_AUTO_TEST_CASE(AMadeUpAccountAtThePeerIsNoReserve) {
  bfs::path dirA = makeUniqueTempDir("ces_madeup_a");
  bfs::path dirB = makeUniqueTempDir("ces_madeup_b");
  minx::Hash privA, privB;
  privA.fill(0xA9);
  privB.fill(0xB9);
  const minx::Hash keyB = ces::KeyPair(privB).getPublicKeyAsHash();
  minx::Hash madeUp = ces::KeyPair(privA).getPublicKeyAsHash();
  madeUp[31] ^= 0x01;
  CesConfig cfgA = makePeeringConfig(dirA, privA);
  cfgA.peerTarget = 0;
  cfgA.peerMinerIntervalSecs = 3600;   // one cycle
  auto serverA = std::make_unique<CesServer>(cfgA);
  auto serverB = std::make_unique<CesServer>(makePeeringConfig(dirB, privB));
  BOOST_REQUIRE(serverA->start(0) > 0);
  const uint16_t portB = serverB->start(0);
  BOOST_REQUIRE(portB > 0);
  serverB->_brr(madeUp, 50'000);
  serverB->_drainLogic();
  ces::KeyPair alice, bob;
  const minx::Hash ak = alice.getPublicKeyAsHash();
  serverA->_brr(ak, 10'000);
  serverA->_drainLogic();

  const std::string addrB = "127.0.0.1:" + std::to_string(portB);
  serverA->_testSetPeerRetryMs(200);
  BOOST_REQUIRE(serverA->_addOutboundPeer(keyB, addrB));   // the miner starts
  BOOST_REQUIRE(minerRan(serverA));
  BOOST_CHECK(serverA->_isPeerReachable(keyB));
  BOOST_CHECK_EQUAL(serverA->_peerSnapshot().at(0).ourBalanceThere, 0);
  int64_t left = 0;
  CES_CHECK_RC_EQ(
    serverA->crossTransfer(ak, bob.getPublicKeyAsHash(), 1000, addrB, 0, left),
    CES_ERROR_QUEUE_FULL);
  BOOST_CHECK_EQUAL(left, 10'000);
  BOOST_CHECK_EQUAL(serverA->_balanceOf(keyB), 0);
  serverA->stop();
  serverB->stop();
  serverA.reset();
  serverB.reset();
  boost::system::error_code ec;
  bfs::remove_all(dirA, ec);
  bfs::remove_all(dirB, ec);
}

// A peer that just restarted says that it refuses settlements. A cross-transfer to it
// takes nothing until it takes them again.
BOOST_AUTO_TEST_CASE(NoCrossTransferToAPeerThatJustRestarted) {
  struct Restarted : TicketCheckingPeer {
    std::atomic<uint8_t> flags{2};
    minx::Hash asker{};
    void incomingGetInfo(const minx::SockAddr& addr,
                         const minx::MinxGetInfo& msg) override {
      minx::Bytes data(8);
      data[7] = static_cast<char>(flags.load());
      minx->sendInfo(addr, minx::MinxInfo{msg.version, minx->generatePassword(),
                                          msg.gpassword, 1,
                                          kp.getPublicKeyAsHash(), std::move(data)});
    }
    void incomingMessage(const minx::SockAddr& addr,
                         const minx::MinxMessage& msg) override {
      CesUnsignedQueryAccount req;
      try { req.fromBytes(msg.data); } catch (...) { return; }
      CesUnsignedQueryAccountResult res{};
      res.queryId = req.accountMapKey;
      res.bal = 1'000'000;   // the reserve is there
      res.keyTail = getHashTail(asker);
      minx->sendMessage(addr, minx::MinxMessage{msg.version, minx->generatePassword(),
                                                msg.gpassword, res.toBytes()});
    }
  } peer;
  bfs::path dir = makeUniqueTempDir("ces_peer_restarted");
  minx::Hash priv; priv.fill(0xE9);
  peer.asker = ces::KeyPair(priv).getPublicKeyAsHash();
  CesConfig cfg = makePeeringConfig(dir, priv);
  cfg.peerTarget = 0;
  cfg.peerMinerIntervalSecs = 0;
  auto srv = std::make_unique<CesServer>(cfg);
  const minx::Hash pk = peer.kp.getPublicKeyAsHash();
  const std::string addr = "127.0.0.1:" + std::to_string(peer.port);
  srv->_addOutboundPeer(pk, addr);
  BOOST_REQUIRE(srv->_setPeerVerifiedForTest(pk, true));   // no paid query
  BOOST_REQUIRE(srv->start(0) > 0);
  ces::KeyPair alice, bob;
  const minx::Hash ak = alice.getPublicKeyAsHash();
  srv->_brr(ak, 10'000);
  srv->startPeerMiner();
  const auto rounds = [&](uint64_t n) {
    const uint64_t until = srv->_peerMinerCycles() + n;
    BOOST_REQUIRE(waitUntil([&] { return srv->_peerMinerCycles() >= until; }));
    srv->_drainLogic();
  };

  rounds(1);
  int64_t left = 0;
  CES_CHECK_RC_EQ(
    srv->_onLogic([&] { return srv->crossTransfer(ak, bob.getPublicKeyAsHash(), 1000, addr, 0, left); }),
    CES_ERROR_QUEUE_FULL);
  BOOST_CHECK_EQUAL(left, 10'000);
  BOOST_CHECK_EQUAL(srv->_balanceOf(pk), 0);

  peer.flags = 0;   // its cutoff is over
  rounds(2);
  CES_CHECK_OK(srv->_onLogic([&] { return srv->crossTransfer(ak, bob.getPublicKeyAsHash(), 1000, addr, 0, left); }));
  BOOST_CHECK_EQUAL(left, 9'000);
  srv->stop(false);
  srv.reset();
  boost::system::error_code ec;
  bfs::remove_all(dir, ec);
}

// The INFO of a server tells if it refuses nonceless requests now.
BOOST_FIXTURE_TEST_CASE(TheInfoTellsTheRestartCutoff, CesFixture) {
  CesClient c(testServerEp(serverPort), false);
  c.start(0);
  server->_setNoncelessCutoffUs(getMicrosSinceEpoch() + 60'000'000);
  BOOST_REQUIRE(c.connect());
  BOOST_CHECK(c.getServerRefusesNonceless());
  c.disconnect();
  server->_setNoncelessCutoffUs(0);
  BOOST_REQUIRE(c.connect());
  BOOST_CHECK(!c.getServerRefusesNonceless());
  c.disconnect();
  c.stop();
}

// A server pays back the work of a peer one time. The peer does not pay the payback
// back, also after a restart, or two servers never stop.
BOOST_AUTO_TEST_CASE(APaybackIsNotPaidBack) {
  struct Node {
    bfs::path dir;
    CesConfig cfg;
    std::unique_ptr<CesServer> server;
    minx::Hash key;
    uint16_t port = 0;
    std::atomic<int> works{0};
    Node(const char* name, uint8_t fill) : dir(makeUniqueTempDir(name)) {
      minx::Hash priv; priv.fill(fill);
      cfg = makePeeringConfig(dir, priv);
      cfg.peerTarget = 0;
      cfg.peerPowInboundReciprocationBps = 10000;
      cfg.peerMinerIntervalSecs = 0;
      open();
    }
    ~Node() {
      server.reset();
      boost::system::error_code ec;
      bfs::remove_all(dir, ec);
    }
    void open() {
      server = std::make_unique<CesServer>(cfg);
      key = server->_serverKeyPair().getPublicKeyAsHash();
      port = server->start(0);
      BOOST_REQUIRE(port > 0);
      server->_testClaimPoWEngine();
    }
    // The miner of this node does its work for `to`.
    void minesFor(Node& to) {
      server->_testSetPeerMine([this, &to](
          const std::string&, int difficulty,
          const std::map<std::string, std::string>& appData) {
        ++works;
        to.server->incomingProveWork(
          minx::SockAddr(boost::asio::ip::address_v6::loopback(), 40000),
          provenWork(key, appData), difficulty);
        to.server->_drainLogic();
        return MineResult{true, 1000ull << (difficulty - 1), minx::MINX_SOLUTION_SPENT,
                          difficulty};
      });
    }
    bool rounds(uint64_t n) {
      server->startPeerMiner();
      const uint64_t until = server->_peerMinerCycles() + n;
      return waitUntil([&] { return server->_peerMinerCycles() >= until; });
    }
  } a("ces_payback_a", 0xEA), b("ces_payback_b", 0xEB);

  // The first work is from A, as the dashboard does it.
  b.server->_upsertPeerForTest(a.key, "127.0.0.1:" + std::to_string(a.port), 1000);
  b.minesFor(a);
  a.minesFor(b);
  BOOST_REQUIRE(b.rounds(3));
  BOOST_REQUIRE_EQUAL(b.works.load(), 1);
  BOOST_REQUIRE_EQUAL(a.server->_peerSnapshot().size(), 1u);
  BOOST_CHECK_GT(a.server->_peerSnapshot()[0].totalInboundPoW, 0u);
  BOOST_REQUIRE(a.rounds(3));
  BOOST_CHECK_EQUAL(a.works.load(), 0);

  a.server->stop();
  a.server.reset();
  a.open();
  a.minesFor(b);
  BOOST_REQUIRE(a.rounds(3));
  BOOST_CHECK_EQUAL(a.works.load(), 0);
  a.server->stop();
  b.server->stop();
  BOOST_CHECK_EQUAL(b.works.load(), 1);
}

// A server that an extension found gets no work beyond the target. This one takes no
// solution that is worth less than 84 credits, and the target is one credit.
BOOST_AUTO_TEST_CASE(NoWorkForAFoundPeerBeyondTheTarget) {
  bfs::path dir = makeUniqueTempDir("ces_found");
  minx::Hash priv; priv.fill(0xD4);
  CesConfig cfg = makePeeringConfig(dir, priv);
  cfg.peerTarget = 100'000'000;
  cfg.peerMinerIntervalSecs = 3600;   // one cycle
  MinedPeer peer(24, 1);
  auto srv = std::make_unique<CesServer>(cfg);
  srv->_addOutboundPeer(peer.kp.getPublicKeyAsHash(),
                        "127.0.0.1:" + std::to_string(peer.port), /*pinned=*/false);
  BOOST_REQUIRE(srv->start(0) > 0);
  srv->startPeerMiner();
  BOOST_REQUIRE(minerRan(srv));
  BOOST_REQUIRE_EQUAL(srv->_peerMinerCycles(), 1u);
  BOOST_CHECK_EQUAL(peer.infos.load(), 1);
  srv->stop();
  srv.reset();
  boost::system::error_code ec;
  bfs::remove_all(dir, ec);
}

// A stranger cannot move a peer that the operator added, and a ban does not delete
// it, also when the server restarts. A peer that an extension found goes, as before.
BOOST_AUTO_TEST_CASE(APeerOfTheOperatorStays) {
  bfs::path dir = makeUniqueTempDir("ces_pinned");
  minx::Hash priv; priv.fill(0xD5);
  const CesConfig cfg = makePeeringConfig(dir, priv);
  minx::Hash mine; mine.fill(0x41);
  minx::Hash found; found.fill(0x42);
  {
    CesServer srv(cfg);
    srv._addOutboundPeer(mine, "10.0.1.1:5000");
    srv._addOutboundPeer(found, "10.0.1.2:5000", /*pinned=*/false);
    srv._upsertPeerForTest(mine, "6.6.6.6:5000", 100);   // an unsigned proof of work
    srv.banPeer(mine);
    srv.banPeer(found);
  }
  CesServer again(cfg);
  const auto peers = again._peerSnapshot();
  BOOST_REQUIRE_EQUAL(peers.size(), 1u);
  BOOST_CHECK(peers[0].ckey == mine);
  BOOST_CHECK_EQUAL(peers[0].declaredAddress, "10.0.1.1:5000");
  BOOST_CHECK(peers[0].outbound);
  BOOST_CHECK_EQUAL(peers[0].bannedUntil, 0u);
  boost::system::error_code ec;
  bfs::remove_all(dir, ec);
}

// A proof of work moves no verified peer and no peer of the operator, also when the
// fee of the new account takes all that it is worth.
BOOST_AUTO_TEST_CASE(ASolutionThatPaysOnlyTheFeeMovesNoPeer) {
  bfs::path dir = makeUniqueTempDir("ces_peer_zero");
  minx::Hash priv; priv.fill(0xDE);
  CesConfig cfg = makePeeringConfig(dir, priv);
  cfg.peerTarget = 0;
  cfg.feeAccount = 512'000;   // what a solution of difficulty 10 is worth
  const std::string at = "127.0.0.1:9";   // nobody answers there
  minx::Hash verified; verified.fill(0x73);
  minx::Hash pinned; pinned.fill(0x74);
  auto srv = std::make_unique<CesServer>(cfg);
  srv->_addOutboundPeer(verified, at, /*pinned=*/false);
  BOOST_REQUIRE(srv->_setPeerVerifiedForTest(verified, true));
  srv->_addOutboundPeer(pinned, at);
  BOOST_REQUIRE(srv->start(0) > 0);

  // MINX gives the server each solution after the check.
  const std::map<std::string, std::string> claim{{"server", "127.0.0.1:10"}};
  for (const minx::Hash& key : {verified, pinned}) {
    srv->incomingProveWork(
      minx::SockAddr(boost::asio::ip::address_v6::loopback(), 40000),
      provenWork(key, claim), 10);
    srv->_drainLogic();
    BOOST_REQUIRE(srv->_accountExists(key));
    BOOST_REQUIRE_EQUAL(srv->_balanceOf(key), 0);
  }

  const auto peers = srv->_peerSnapshot();
  BOOST_REQUIRE_EQUAL(peers.size(), 2u);
  for (const auto& p : peers) {
    BOOST_CHECK_EQUAL(p.declaredAddress, at);
    BOOST_CHECK_EQUAL(p.verified, p.ckey == verified);
    BOOST_CHECK(p.inbound);   // the solution counts as work of the peer
  }
  srv->stop();
  srv.reset();
  boost::system::error_code ec;
  bfs::remove_all(dir, ec);
}

// Somebody on the way can change the address that a peer gives with its work. The work
// counts, and that address does not.
BOOST_AUTO_TEST_CASE(AChangedAddressInAProofOfWorkIsIgnored) {
  bfs::path dir = makeUniqueTempDir("ces_pow_data");
  minx::Hash priv; priv.fill(0xDF);
  CesConfig cfg = makePeeringConfig(dir, priv);
  cfg.peerTarget = 0;
  auto srv = std::make_unique<CesServer>(cfg);
  BOOST_REQUIRE(srv->start(0) > 0);

  minx::Hash honest; honest.fill(0x75);
  minx::Hash victim; victim.fill(0x76);
  minx::MinxProveWork changed = provenWork(victim, {{"server", "127.0.0.1:10"}});
  changed.data = provenWork(victim, {{"server", "127.0.0.1:66"}}).data;
  for (const minx::MinxProveWork& pow :
       {provenWork(honest, {{"server", "127.0.0.1:10"}}), changed})
    srv->incomingProveWork(
      minx::SockAddr(boost::asio::ip::address_v6::loopback(), 40000), pow, 20);
  srv->_drainLogic();

  BOOST_CHECK_GT(srv->_balanceOf(victim), 0);
  const auto peers = srv->_peerSnapshot();
  BOOST_REQUIRE_EQUAL(peers.size(), 1u);
  BOOST_CHECK(peers[0].ckey == honest);
  srv->stop();
  srv.reset();
  boost::system::error_code ec;
  bfs::remove_all(dir, ec);
}

// A peer with no PoW engine does not keep the work from the other peers.
BOOST_AUTO_TEST_CASE(APeerThatTakesNoWorkDoesNotBlockTheOthers) {
  bfs::path dir = makeUniqueTempDir("ces_nowork");
  minx::Hash priv; priv.fill(0xA6);
  CesConfig cfg = makePeeringConfig(dir, priv);
  cfg.peerTarget = 1'000'000;
  cfg.peerMinerIntervalSecs = 3600;   // one cycle
  MinedPeer noEngine(1, 0), good(1, 1);
  auto srv = std::make_unique<CesServer>(cfg);
  // More inbound work puts the first peer at the top of the table.
  const auto add = [&](MinedPeer& p, uint64_t inbound) {
    const minx::Hash key = p.kp.getPublicKeyAsHash();
    const std::string at = "127.0.0.1:" + std::to_string(p.port);
    srv->_upsertPeerForTest(key, at, inbound);
    srv->_addOutboundPeer(key, at);
  };
  add(noEngine, 2000);
  add(good, 1000);
  BOOST_REQUIRE(srv->start(0) > 0);
  srv->startPeerMiner();
  BOOST_REQUIRE(minerRan(srv));
  BOOST_REQUIRE_EQUAL(srv->_peerMinerCycles(), 1u);
  BOOST_CHECK_EQUAL(noEngine.infos.load(), 1);
  BOOST_CHECK_EQUAL(good.infos.load(), 2);
  srv->stop();
  srv.reset();
  boost::system::error_code ec;
  bfs::remove_all(dir, ec);
}

// A peer that gives no credits for a try gets the next one after the other peers had
// theirs. While each try is paid, the first peer in need goes on.
BOOST_AUTO_TEST_CASE(APeerThatDoesNotPayTakesTurnsWithTheOthers) {
  bfs::path dir = makeUniqueTempDir("ces_unpaid");
  minx::Hash priv; priv.fill(0xD9);
  CesConfig cfg = makePeeringConfig(dir, priv);
  cfg.peerTarget = 1'000'000;
  cfg.peerMinerIntervalSecs = 0;
  constexpr int kAlways = 1'000'000;
  MinedPeer first(1, kAlways), second(1, kAlways);   // each one says that it has an engine
  const std::string atFirst = "127.0.0.1:" + std::to_string(first.port);
  const std::string atSecond = "127.0.0.1:" + std::to_string(second.port);
  std::string tries;   // the miner writes it: f = first, s = second
  auto srv = std::make_unique<CesServer>(cfg);
  srv->_testSetPeerMine([&](const std::string& at, int difficulty,
                            const std::map<std::string, std::string>&) {
    tries += at == atFirst ? 'f' : 's';
    // The first peer pays for two tries. Then it refuses one, as a peer with a wrong clock
    // does, and takes the later ones for nothing, as one with a full account table does.
    if (tries == "fff")
      return MineResult{false, 0, minx::MINX_SOLUTION_UNTIMELY, difficulty};
    if (at == atFirst && tries.size() > 3)
      return MineResult{true, 0, minx::MINX_SOLUTION_SPENT, difficulty};
    return MineResult{true, 1000ull << (difficulty - 1), minx::MINX_SOLUTION_SPENT,
                      difficulty};
  });
  // More inbound work puts the first peer at the top of the table.
  const auto add = [&](const MinedPeer& p, const std::string& at, uint64_t inbound) {
    srv->_upsertPeerForTest(p.kp.getPublicKeyAsHash(), at, inbound);
    srv->_addOutboundPeer(p.kp.getPublicKeyAsHash(), at);
  };
  add(first, atFirst, 2000);
  add(second, atSecond, 1000);
  BOOST_REQUIRE(srv->start(0) > 0);
  srv->startPeerMiner();
  // Both have the same gap in each cycle, because a mock shows no reserve.
  BOOST_REQUIRE(waitUntil([&] { return srv->_peerMinerCycles() >= 6; }));
  srv->stop();
  BOOST_CHECK_EQUAL(tries.substr(0, 6), "fffsfs");
  srv.reset();
  boost::system::error_code ec;
  bfs::remove_all(dir, ec);
}

// A peer that is reachable after a restart has its endpoint, so the ledger never
// looks up a host name.
BOOST_AUTO_TEST_CASE(AReachablePeerKeepsItsEndpointInTheFile) {
  bfs::path dir = makeUniqueTempDir("ces_peer_ep");
  minx::Hash priv; priv.fill(0xCE);
  const CesConfig cfg = makePeeringConfig(dir, priv);
  minx::Hash probed; probed.fill(0x21);
  minx::Hash other; other.fill(0x22);
  {
    CesServer srv(cfg);
    srv._testAddPeerWithRpc(probed, "peer.example:7000",
                            boost::asio::ip::make_address("10.0.0.7"), 0);
    srv._addOutboundPeer(other, "10.0.0.8:7000");   // it saves the table
  }
  auto tbl = toml::parse_file((dir / "peerdata.toml").string());
  bool checked = false;
  for (auto& p : *tbl["peers"].as_array()) {
    auto& t = *p.as_table();
    if (t["key"].value_or(std::string("")) != minx::hashToString(probed)) continue;
    checked = true;
    BOOST_CHECK(t["reachable"].value_or(false));
    BOOST_CHECK_EQUAL(t["resolved_ip"].value_or(std::string("")), "10.0.0.7");
    BOOST_CHECK_EQUAL(t["resolved_port"].value_or(int64_t(0)), 7000);
  }
  BOOST_CHECK(checked);

  // A file with no endpoint, as an older version wrote it: not reachable yet.
  {
    std::ofstream f((dir / "peerdata.toml").string());
    f << "[[peers]]\nkey = \"" << minx::hashToString(probed)
      << "\"\naddress = \"peer.example:7000\"\nreachable = true\n";
  }
  CesServer again(cfg);
  BOOST_CHECK(!again._isPeerReachable(probed));
  boost::system::error_code ec;
  bfs::remove_all(dir, ec);
}

// The address of a peer changes while the miner probes the old one. The result of
// that probe says nothing about the new address.
BOOST_AUTO_TEST_CASE(AProbeSaysNothingAboutANewAddress) {
  struct Moving : TicketCheckingPeer {
    std::function<void()> onProbe;
    void incomingGetInfo(const minx::SockAddr& addr,
                         const minx::MinxGetInfo& msg) override {
      if (onProbe) onProbe();
      minx::Bytes data(8);   // no PoW engine
      minx->sendInfo(addr, minx::MinxInfo{msg.version, minx->generatePassword(),
                                          msg.gpassword, 1,
                                          kp.getPublicKeyAsHash(), std::move(data)});
    }
    void incomingMessage(const minx::SockAddr& addr,
                         const minx::MinxMessage& msg) override {
      CesUnsignedQueryAccount req;
      try { req.fromBytes(msg.data); } catch (...) { return; }
      CesUnsignedQueryAccountResult res{};
      res.queryId = req.accountMapKey;
      minx->sendMessage(addr, minx::MinxMessage{msg.version, minx->generatePassword(),
                                                msg.gpassword, res.toBytes()});
    }
  } peer;
  bfs::path dir = makeUniqueTempDir("ces_moving");
  minx::Hash priv; priv.fill(0xA7);
  CesConfig cfg = makePeeringConfig(dir, priv);
  cfg.peerTarget = 0;
  cfg.peerMinerIntervalSecs = 3600;   // one cycle
  auto srv = std::make_unique<CesServer>(cfg);
  const minx::Hash key = peer.kp.getPublicKeyAsHash();
  srv->_upsertPeerForTest(key, "127.0.0.1:" + std::to_string(peer.port), 100);
  // An inbound proof of work names the same key and another address.
  peer.onProbe = [&]() { srv->_upsertPeerForTest(key, "10.0.0.66:5000", 100); };
  BOOST_REQUIRE(srv->start(0) > 0);
  srv->startPeerMiner();
  BOOST_REQUIRE(minerRan(srv));
  BOOST_REQUIRE_EQUAL(srv->_peerMinerCycles(), 1u);
  bool seen = false;
  for (const auto& p : srv->_peerSnapshot()) {
    if (p.ckey != key) continue;
    seen = true;
    BOOST_CHECK_EQUAL(p.declaredAddress, "10.0.0.66:5000");
    BOOST_CHECK(!p.reachable);
    BOOST_CHECK(!p.verified);
  }
  BOOST_CHECK(seen);
  srv->stop();
  srv.reset();
  boost::system::error_code ec;
  bfs::remove_all(dir, ec);
}

// An operation ends at its limit also when the peer never answers the handshake.
BOOST_AUTO_TEST_CASE(AnOperationToASilentPeerEnds) {
  boost::asio::io_context io;
  boost::asio::ip::udp::socket silent(
    io, boost::asio::ip::udp::endpoint(
          boost::asio::ip::make_address("127.0.0.1"), 0));   // never answers
  ces::KeyPair kpA, peer;
  SettlementSender a(silent.local_endpoint().port(), kpA,
                     peer.getPublicKeyAsHash());
  a.client->_testHurry(20);
  minx::Hash msgId;
  msgId.fill(0x61);
  auto p = std::make_shared<std::promise<std::pair<uint8_t, uint64_t>>>();
  auto f = p->get_future();
  a.client->gossip(kpA.getPublicKeyAsHash(), msgId, minx::Hash{}, 1000,
                   ces::Bytes{'x'}, [p](uint8_t rc, uint64_t paid) {
                     p->set_value({rc, paid});
                   });
  BOOST_REQUIRE_MESSAGE(
    f.wait_for(std::chrono::seconds(12)) == std::future_status::ready,
    "the gossip never ended");
  const auto [rc, paid] = f.get();
  BOOST_CHECK_EQUAL(int(rc), int(CES_ERROR_TIMEOUT));
  BOOST_CHECK_EQUAL(paid, 0u);
}

// An operation counts from its call, also when the settlement thread is behind. By this
// count the server refuses a cross-transfer before it takes the credits of the sender.
BOOST_AUTO_TEST_CASE(TheQueueCountsWhatIsOnItsWay) {
  boost::asio::io_context io;   // nobody runs it
  ces::KeyPair kpA, peer, bob;
  CesClientAsync client(io,
                        boost::asio::ip::udp::endpoint(
                          boost::asio::ip::make_address("127.0.0.1"), 9),
                        kpA, peer.getPublicKeyAsHash(), 1);
  const minx::Hash dest = bob.getPublicKeyAsHash();
  for (int i = 0; i < 47'500; ++i) client.openTransfer(dest, 1, [](uint8_t) {});
  BOOST_CHECK_GE(client.load(), 95);
}

// A peer that leaves the table does not keep a client, and its socket.
BOOST_AUTO_TEST_CASE(SettlementClientsEndWithTheirPeer) {
  bfs::path dirA = makeUniqueTempDir("ces_clients_a");
  bfs::path dirB = makeUniqueTempDir("ces_clients_b");
  minx::Hash privA, privB;
  privA.fill(0xA6);
  privB.fill(0xB6);
  const minx::Hash keyA = ces::KeyPair(privA).getPublicKeyAsHash();
  const minx::Hash keyB = ces::KeyPair(privB).getPublicKeyAsHash();
  CesConfig cfgA = makePeeringConfig(dirA, privA);
  cfgA.maxPeers = 2;
  auto serverA = std::make_unique<CesServer>(cfgA);
  auto serverB = std::make_unique<CesServer>(makePeeringConfig(dirB, privB));
  BOOST_REQUIRE(serverA->start(0) > 0);
  const uint16_t portB = serverB->start(0);
  BOOST_REQUIRE(portB > 0);
  serverB->_brr(keyA, 1'000'000);   // the reserve of A on B
  serverB->_drainLogic();

  // One gossip to a peer, which then leaves the table.
  const auto useOnce = [&](const minx::Hash& key) {
    serverA->_markPeerReachable(key, "127.0.0.1:" + std::to_string(portB));
    BOOST_REQUIRE_EQUAL(
      serverA->originateGossip(ces::Bytes{'x'}, 1000, minx::Hash{}), 1000u);
    serverA->_drainLogic();
    BOOST_REQUIRE(serverA->_removePeer(key));
  };
  useOnce(keyB);
  // B answers, and its client has nothing more to do. The next client ends it.
  BOOST_REQUIRE(ces::waitUntil(
    [&] { return serverA->_settlementClientCount(/*busyOnly=*/true) == 0; }));
  BOOST_CHECK_EQUAL(serverA->_settlementClientCount(), 1u);

  // No server has these keys, so the work of their clients lasts some seconds.
  minx::Hash key;
  key.fill(0x10);
  useOnce(key);
  BOOST_CHECK_EQUAL(serverA->_settlementClientCount(), 1u);
  for (uint8_t i = 1; i <= 20; ++i) {
    key[0] = i;
    useOnce(key);
  }
  BOOST_CHECK_LE(serverA->_settlementClientCount(), 6u);   // as the table: 3 * maxPeers

  serverA->stop();
  serverB->stop();
  serverA.reset();
  serverB.reset();
  boost::system::error_code ec;
  bfs::remove_all(dirA, ec);
  bfs::remove_all(dirB, ec);
}

// Takes the signal away at the end of a case.
struct ClearSignal {
  ~ClearSignal() { ces::internal::g_interrupted = 0; }
};

// A signal in the pause of the miner ends it. There is no last round, in which
// nobody can answer.
BOOST_AUTO_TEST_CASE(ASignalInThePauseKeepsThePeersReachable) {
  ClearSignal clearSignal;
  MinedPeer peer(1, 0);
  bfs::path dir = makeUniqueTempDir("ces_stoppause");
  minx::Hash priv; priv.fill(0xDD);
  CesConfig cfg = makePeeringConfig(dir, priv);
  cfg.peerTarget = 0;
  cfg.peerMinerIntervalSecs = 3600;
  const minx::Hash key = peer.kp.getPublicKeyAsHash();
  auto srv = std::make_unique<CesServer>(cfg);
  srv->_addOutboundPeer(key, "127.0.0.1:" + std::to_string(peer.port));
  BOOST_REQUIRE(srv->start(0) > 0);
  srv->startPeerMiner();
  BOOST_REQUIRE(minerRan(srv));
  BOOST_REQUIRE(srv->_isPeerReachable(key));

  ces::internal::g_interrupted = 1;
  BOOST_REQUIRE(waitUntil([&] { return srv->_peerMinerEnded(); }));
  BOOST_CHECK_EQUAL(srv->_peerMinerCycles(), 1u);
  BOOST_CHECK(srv->_isPeerReachable(key));
  srv->stop();
  srv.reset();
  CesServer again(cfg);
  BOOST_CHECK(again._isPeerReachable(key));
  boost::system::error_code ec;
  bfs::remove_all(dir, ec);
}

// A stop does not wait 9 s for a silent peer, and leaves it reachable.
BOOST_AUTO_TEST_CASE(AStopEndsAProbe) {
  struct Silent : TicketCheckingPeer {
    std::atomic<int> asked{0};
    void incomingGetInfo(const minx::SockAddr&, const minx::MinxGetInfo&) override {
      ++asked;
    }
  } silent;
  bfs::path dir = makeUniqueTempDir("ces_stopsilent");
  minx::Hash priv; priv.fill(0xDA);
  CesConfig cfg = makePeeringConfig(dir, priv);
  cfg.peerTarget = 0;
  cfg.peerMinerIntervalSecs = 3600;
  auto srv = std::make_unique<CesServer>(cfg);
  BOOST_REQUIRE(srv->start(0) > 0);
  const minx::Hash key = silent.kp.getPublicKeyAsHash();
  const std::string at = "127.0.0.1:" + std::to_string(silent.port);
  srv->_upsertPeerForTest(key, at, 1000);
  srv->_markPeerReachable(key, at);
  srv->startPeerMiner();
  BOOST_REQUIRE(waitUntil([&] { return silent.asked.load() > 0; }));

  const auto from = std::chrono::steady_clock::now();
  srv->stop();
  BOOST_CHECK(std::chrono::steady_clock::now() - from < std::chrono::seconds(5));
  BOOST_CHECK(srv->_isPeerReachable(key));
  srv.reset();
  boost::system::error_code ec;
  bfs::remove_all(dir, ec);
}

// The signal of a stop ends the wait for the answer of a peer. The peer stays
// reachable, in the table and in the file, and the miner asks nobody else.
BOOST_AUTO_TEST_CASE(ASignalDuringAProbeEndsTheMiner) {
  ClearSignal clearSignal;
  struct Asked : TicketCheckingPeer {
    std::atomic<int> infos{0};
    bool stops;
    explicit Asked(bool s) : stops(s) {}
    void incomingGetInfo(const minx::SockAddr&, const minx::MinxGetInfo&) override {
      ++infos;
      if (stops) ces::internal::g_interrupted = 1;
    }
  } first(true), second(false);
  bfs::path dir = makeUniqueTempDir("ces_stopprobe");
  minx::Hash priv; priv.fill(0xD7);
  CesConfig cfg = makePeeringConfig(dir, priv);
  cfg.peerTarget = 0;
  cfg.peerMinerIntervalSecs = 3600;
  auto srv = std::make_unique<CesServer>(cfg);
  BOOST_REQUIRE(srv->start(0) > 0);
  const auto add = [&](Asked& p, uint64_t inbound) {
    const minx::Hash key = p.kp.getPublicKeyAsHash();
    const std::string at = "127.0.0.1:" + std::to_string(p.port);
    srv->_upsertPeerForTest(key, at, inbound);   // more work: first in the round
    srv->_markPeerReachable(key, at);
    return key;
  };
  const minx::Hash one = add(first, 2000);
  const minx::Hash two = add(second, 1000);
  srv->startPeerMiner();
  BOOST_REQUIRE(waitUntil([&] { return srv->_peerMinerEnded(); }));
  BOOST_CHECK_EQUAL(srv->_peerMinerCycles(), 1u);
  BOOST_CHECK_EQUAL(first.infos.load(), 1);
  BOOST_CHECK_EQUAL(second.infos.load(), 0);
  BOOST_CHECK(srv->_isPeerReachable(one));
  srv->stop();
  srv.reset();
  CesServer again(cfg);
  BOOST_CHECK(again._isPeerReachable(one));
  BOOST_CHECK(again._isPeerReachable(two));
  boost::system::error_code ec;
  bfs::remove_all(dir, ec);
}

// A peer is verified only under a key that it holds. This one shows the key of another
// server in its handshake, and then tells its own key and signs with that one.
BOOST_AUTO_TEST_CASE(AnImpostorIsNotVerified) {
  struct Impostor : TicketCheckingPeer {
    minx::Hash shown{}, asker{};
    std::atomic<int> signedAsks{0};
    void tellKey(const minx::SockAddr& addr, uint8_t version, uint64_t ticket,
                 const minx::Hash& key) {
      minx->sendInfo(addr, minx::MinxInfo{version, minx->generatePassword(),
                                          ticket, 1, key, minx::Bytes(8)});
    }
    void answer(const minx::SockAddr& addr, const minx::MinxMessage& msg,
                minx::Bytes data) {
      minx->sendMessage(addr, minx::MinxMessage{msg.version,
                                                minx->generatePassword(),
                                                msg.gpassword, std::move(data)});
    }
    void incomingGetInfo(const minx::SockAddr& addr,
                         const minx::MinxGetInfo& msg) override {
      tellKey(addr, msg.version, msg.gpassword, shown);
    }
    void incomingMessage(const minx::SockAddr& addr,
                         const minx::MinxMessage& msg) override {
      if (msg.data.empty()) return;
      const auto op = static_cast<uint8_t>(msg.data[0]);
      if (op == CES_UNSIGNED_QUERY_ACCOUNT) {
        CesUnsignedQueryAccount req;
        req.fromBytes(msg.data);
        CesUnsignedQueryAccountResult res{};
        res.queryId = req.accountMapKey;
        res.bal = 1'000'000;
        res.keyTail = getHashTail(asker);
        answer(addr, msg, res.toBytes());
      } else if (op == CES_QUERY_NONCE) {
        if (signedAsks.fetch_add(1) == 0) {
          minx->allocatePassword(msg.spassword);   // the next copy has the same ticket
          tellKey(addr, msg.version, msg.gpassword, kp.getPublicKeyAsHash());
          return;
        }
        CesQueryNonce req;
        req.fromBytes(msg.data);
        CesQueryNonceResult res{req.accountMapKey, req.challenge, 1'000'000, 0};
        answer(addr, msg, res.toBytes(kp));
      }
    }
  } peer;
  const ces::KeyPair victim;
  peer.shown = victim.getPublicKeyAsHash();

  bfs::path dir = makeUniqueTempDir("ces_impostor");
  minx::Hash priv; priv.fill(0xD8);
  peer.asker = ces::KeyPair(priv).getPublicKeyAsHash();
  CesConfig cfg = makePeeringConfig(dir, priv);
  cfg.peerTarget = 0;
  cfg.peerMinerIntervalSecs = 3600;   // one cycle
  auto srv = std::make_unique<CesServer>(cfg);
  // An unsigned proof of work named the key of the victim and this address.
  srv->_upsertPeerForTest(peer.shown, "127.0.0.1:" + std::to_string(peer.port), 100);
  srv->_testSetPeerRetryMs(100);
  BOOST_REQUIRE(srv->start(0) > 0);
  srv->startPeerMiner();
  BOOST_REQUIRE(minerRan(srv));
  BOOST_REQUIRE_EQUAL(srv->_peerMinerCycles(), 1u);
  BOOST_CHECK_GT(peer.signedAsks.load(), 0);   // the miner asked
  const auto peers = srv->_peerSnapshot();
  BOOST_REQUIRE_EQUAL(peers.size(), 1u);
  BOOST_CHECK(peers[0].reachable);
  BOOST_CHECK(!peers[0].verified);
  srv->stop();
  srv.reset();
  boost::system::error_code ec;
  bfs::remove_all(dir, ec);
}

// What the miner found at one peer does not wait for a peer that does not answer.
BOOST_AUTO_TEST_CASE(AGoodPeerDoesNotWaitForASilentOne) {
  struct SlowPeer : MinedPeer {
    std::function<void()> atFirst;   // the miner waits for this peer meanwhile
    std::promise<void> asked;
    SlowPeer() : MinedPeer(1, 0) {}
    void incomingGetInfo(const minx::SockAddr& addr,
                         const minx::MinxGetInfo& msg) override {
      if (!atFirst) return MinedPeer::incomingGetInfo(addr, msg);
      std::exchange(atFirst, nullptr)();
      asked.set_value();
    }
  } slow;
  MinedPeer good(1, 0);
  bfs::path dir = makeUniqueTempDir("ces_slowpeer");
  minx::Hash priv; priv.fill(0xDF);
  CesConfig cfg = makePeeringConfig(dir, priv);
  cfg.peerTarget = 0;
  cfg.peerMinerIntervalSecs = 3600;   // one cycle
  auto srv = std::make_unique<CesServer>(cfg);
  const minx::Hash goodKey = good.kp.getPublicKeyAsHash();
  srv->_upsertPeerForTest(goodKey, "127.0.0.1:" + std::to_string(good.port),
                          2000);   // more work: first in the round
  srv->_upsertPeerForTest(slow.kp.getPublicKeyAsHash(),
                          "127.0.0.1:" + std::to_string(slow.port), 1000);
  srv->_testSetPeerRetryMs(300);
  bool goodIsKnown = false;
  uint64_t cycles = 1;
  slow.atFirst = [&] {
    goodIsKnown = srv->_isPeerReachable(goodKey);
    cycles = srv->_peerMinerCycles();
  };
  BOOST_REQUIRE(srv->start(0) > 0);
  srv->startPeerMiner();
  slow.asked.get_future().wait();
  BOOST_CHECK(goodIsKnown);
  BOOST_CHECK_EQUAL(cycles, 0u);   // the round still runs
  srv->stop();
  srv.reset();
  boost::system::error_code ec;
  bfs::remove_all(dir, ec);
}

// Several gossips in a row all go out, also when the client has no ticket yet. One that
// waits for the handshake of a free channel is no backlog.
BOOST_AUTO_TEST_CASE(GossipsInARowAllLeave) {
  struct GossipPeer : TicketCheckingPeer {
    void incomingMessage(const minx::SockAddr& addr,
                         const minx::MinxMessage& msg) override {
      CesGossip req;
      try { req.fromBytes(msg.data); } catch (...) { return; }
      ++ops;
      CesGossipResult res;
      res.originId = Account::getMapKey(req.originId);
      res.rcode = CES_OK;
      res.paid = req.budget;
      minx->sendMessage(addr, minx::MinxMessage{msg.version, minx->generatePassword(),
                                                msg.gpassword, res.toBytes(kp)});
    }
  } peer;
  ces::KeyPair kpA;
  boost::asio::io_context io;
  CesClientAsync client(io,
                        boost::asio::ip::udp::endpoint(
                          boost::asio::ip::make_address("127.0.0.1"), peer.port),
                        kpA, peer.kp.getPublicKeyAsHash());
  std::vector<std::pair<int, uint64_t>> got;
  for (int i = 0; i < 3; ++i) {
    minx::Hash msgId;
    msgId.fill(static_cast<uint8_t>(0x70 + i));
    client.gossip(kpA.getPublicKeyAsHash(), msgId, minx::Hash{}, 1000, ces::Bytes{'x'},
                  [&](uint8_t rc, uint64_t paid) {
                    got.emplace_back(rc, paid);
                    if (got.size() == 3) io.stop();
                  });
  }
  io.run_for(std::chrono::seconds(10));
  client.close();
  BOOST_REQUIRE_EQUAL(got.size(), 3u);
  for (const auto& [rc, paid] : got) {
    BOOST_CHECK_EQUAL(rc, int(CES_OK));
    BOOST_CHECK_EQUAL(paid, 1000u);
  }
  BOOST_CHECK_EQUAL(peer.ops.load(), 3);
}

// A banned peer is not added again, and the caller is told.
BOOST_AUTO_TEST_CASE(ABannedPeerIsNotAddedAgain) {
  bfs::path dir = makeUniqueTempDir("ces_ban_add");
  minx::Hash priv; priv.fill(0xD7);
  auto srv = std::make_unique<CesServer>(makePeeringConfig(dir, priv));
  minx::Hash bad; bad.fill(0x51);
  minx::Hash good; good.fill(0x52);
  srv->_upsertPeerForTest(bad, "10.0.2.1:5000", 100);
  srv->banPeer(bad);

  BOOST_CHECK(!srv->_addOutboundPeer(bad, "10.0.2.1:5000"));
  BOOST_CHECK(!srv->_addOutboundPeer(minx::Hash{}, "no port"));
  BOOST_CHECK(srv->_addOutboundPeer(good, "10.0.2.2:5000"));
  for (const auto& p : srv->_peerSnapshot())
    BOOST_CHECK_EQUAL(p.outbound, p.ckey == good);
  BOOST_CHECK_EQUAL(srv->_peerSnapshot().size(), 2u);
  srv.reset();
  boost::system::error_code ec;
  bfs::remove_all(dir, ec);
}

// A ban that is over counts as none, also while its entry is still in the table.
BOOST_AUTO_TEST_CASE(ANewBanHoldsAfterTheOldOneEnded) {
  bfs::path dir = makeUniqueTempDir("ces_ban_twice");
  minx::Hash priv; priv.fill(0xD9);
  {
    CesServer srv(makePeeringConfig(dir, priv));   // no miner runs and removes the entry
    minx::Hash bad; bad.fill(0x53);
    srv._upsertPeerForTest(bad, "10.0.2.3:5000", 100);
    const auto banned = [&] {
      return srv._peerSnapshot().at(0).bannedUntil > minx::getSecsSinceEpoch();
    };
    srv.banPeer(bad);
    BOOST_REQUIRE(banned());
    srv._testEndBan(bad);
    BOOST_REQUIRE(!banned());
    srv.banPeer(bad);
    BOOST_CHECK(banned());
  }
  boost::system::error_code ec;
  bfs::remove_all(dir, ec);
}

// The miner does no more work for a banned peer that an extension found. It still looks if
// the peer is reachable. A peer of the operator keeps its reserve over a ban.
BOOST_AUTO_TEST_CASE(NoWorkForABannedPeer) {
  // Who gets the work of the first cycle: b = the banned peer, o = the other one.
  const auto firstWork = [](bool pinned) {
    bfs::path dir = makeUniqueTempDir("ces_ban_work");
    minx::Hash priv; priv.fill(0xDB);
    CesConfig cfg = makePeeringConfig(dir, priv);
    cfg.peerTarget = 1'000'000;
    cfg.peerMinerIntervalSecs = 3600;   // one cycle
    constexpr int kAlways = 1'000'000;
    MinedPeer banned(1, kAlways), other(1, kAlways);   // each one says that it has an engine
    const minx::Hash key = banned.kp.getPublicKeyAsHash();
    const std::string atBanned = "127.0.0.1:" + std::to_string(banned.port);
    std::string who;   // the miner writes it
    auto srv = std::make_unique<CesServer>(cfg);
    srv->_testSetPeerMine([&](const std::string& at, int difficulty,
                              const std::map<std::string, std::string>&) {
      who += at == atBanned ? 'b' : 'o';
      return MineResult{true, 1000ull << (difficulty - 1), minx::MINX_SOLUTION_SPENT,
                        difficulty};
    });
    // Both need the same work. More inbound work puts the banned one first.
    const auto add = [&](const MinedPeer& p, uint64_t inbound) {
      const std::string at = "127.0.0.1:" + std::to_string(p.port);
      srv->_upsertPeerForTest(p.kp.getPublicKeyAsHash(), at, inbound);
      srv->_addOutboundPeer(p.kp.getPublicKeyAsHash(), at, pinned);
    };
    add(banned, 2000);
    add(other, 1000);
    srv->banPeer(key);
    BOOST_REQUIRE(srv->start(0) > 0);
    srv->startPeerMiner();
    BOOST_REQUIRE(minerRan(srv));
    srv->stop();
    BOOST_CHECK(srv->_isPeerReachable(key));
    srv.reset();
    boost::system::error_code ec;
    bfs::remove_all(dir, ec);
    return who;
  };
  BOOST_CHECK_EQUAL(firstWork(/*pinned=*/false), "o");
  BOOST_CHECK_EQUAL(firstWork(/*pinned=*/true), "b");
}

// A key that the operator removed stays refused over a restart, until he takes it back.
BOOST_AUTO_TEST_CASE(ARemovedPeerStaysRefused) {
  bfs::path dir = makeUniqueTempDir("ces_refused");
  minx::Hash priv; priv.fill(0xDA);
  const CesConfig cfg = makePeeringConfig(dir, priv);
  minx::Hash bad; bad.fill(0x61);
  minx::Hash good; good.fill(0x62);
  {
    CesServer srv(cfg);
    srv._addOutboundPeer(bad, "10.0.3.1:5000");
    srv._addOutboundPeer(good, "10.0.3.2:5000");
    srv._setPeerRefused(bad, true);
    BOOST_REQUIRE(srv._removePeer(bad));
  }
  CesServer again(cfg);
  BOOST_CHECK(again._isPeerRefused(bad));
  BOOST_CHECK(!again._isPeerRefused(good));
  BOOST_CHECK_EQUAL(again._peerSnapshot().size(), 1u);
  again._setPeerRefused(bad, false);
  BOOST_CHECK(!again._isPeerRefused(bad));
  boost::system::error_code ec;
  bfs::remove_all(dir, ec);
}

// An extension makes a verified peer outbound, and does not move it. What it knows comes
// from an answer that nobody signed. The operator can move it.
BOOST_AUTO_TEST_CASE(AnExtensionMovesNoVerifiedPeer) {
  bfs::path dir = makeUniqueTempDir("ces_peer_extmove");
  minx::Hash priv; priv.fill(0xDF);
  auto srv = std::make_unique<CesServer>(makePeeringConfig(dir, priv));
  minx::Hash key; key.fill(0x75);
  srv->_testAddPeerWithRpc(key, "w.example:5000",
                           boost::asio::ip::make_address("10.0.0.7"), 0,
                           /*outbound=*/false);
  BOOST_REQUIRE(srv->_setPeerVerifiedForTest(key, true));
  const auto entry = [&] { return srv->_peerSnapshot().at(0); };

  BOOST_CHECK(srv->_addOutboundPeer(key, "evil.example:5000", /*pinned=*/false));
  BOOST_CHECK_EQUAL(entry().declaredAddress, "w.example:5000");
  BOOST_CHECK(entry().verified);
  BOOST_CHECK(entry().outbound);

  BOOST_CHECK(srv->_addOutboundPeer(key, "new.example:5000"));
  BOOST_CHECK_EQUAL(entry().declaredAddress, "new.example:5000");
  srv.reset();
  boost::system::error_code ec;
  bfs::remove_all(dir, ec);
}

// The reserve pays the amount and what the peer takes for it. Else the sender pays, and
// the peer refuses.
BOOST_AUTO_TEST_CASE(TheReserveAlsoPaysTheFeesOfThePeer) {
  bfs::path dir = makeUniqueTempDir("ces_cross_fees");
  minx::Hash priv;
  priv.fill(0xA6);
  CesConfig cfg = makePeeringConfig(dir, priv);
  cfg.feeTx = BASE_FEE_TRANSACTION;
  cfg.feeAccount = BASE_FEE_ACCOUNT;
  cfg.feeDiscountEnabled = false;
  auto srv = std::make_unique<CesServer>(cfg);
  BOOST_REQUIRE(srv->start(0) > 0);
  ces::KeyPair alice, bob, peer;
  const minx::Hash ak = alice.getPublicKeyAsHash();
  const minx::Hash bk = bob.getPublicKeyAsHash();
  const minx::Hash pk = peer.getPublicKeyAsHash();
  const std::string addr = "127.0.0.1:9";
  const uint64_t fees = BASE_FEE_TRANSACTION + 3 * BASE_FEE_ACCOUNT;
  srv->_brr(ak, 1'000'000'000);
  srv->_drainLogic();
  srv->_markPeerReachable(pk, addr);
  srv->_testCompletePeering(pk, 100'000'000, 1);   // the reserve at the peer

  int64_t left = 0;
  CES_CHECK_RC_EQ(srv->_onLogic([&] { return srv->crossTransfer(ak, bk, 100'000'000 - fees + 1, addr, 0, left); }),
                  CES_ERROR_QUEUE_FULL);
  BOOST_CHECK_EQUAL(srv->_balanceOf(pk), 0);

  // A settlement takes the amount and the fees from the reserve.
  CES_CHECK_OK(srv->_onLogic([&] { return srv->crossTransfer(ak, bk, 40'000'000, addr, 0, left); }));
  const uint64_t rest = 60'000'000 - 2 * fees;
  CES_CHECK_RC_EQ(srv->_onLogic([&] { return srv->crossTransfer(ak, bk, rest + 1, addr, 0, left); }),
                  CES_ERROR_QUEUE_FULL);
  CES_CHECK_OK(srv->_onLogic([&] { return srv->crossTransfer(ak, bk, rest, addr, 0, left); }));
  srv->stop(false);
  srv.reset();
  boost::system::error_code ec;
  bfs::remove_all(dir, ec);
}

// The cross-transfers of one run share the reserve.
BOOST_AUTO_TEST_CASE(TheCrossTransfersOfARunShareTheReserve) {
  bfs::path dir = makeUniqueTempDir("ces_cross_run");
  minx::Hash priv;
  priv.fill(0xA8);
  CesConfig cfg = makePeeringConfig(dir, priv);
  cfg.minAsset = 100;
  cfg.maxAsset = 10000;
  cfg.feeAsset = 0;
  cfg.feeVmMult = 1;
  auto srv = std::make_unique<CesServer>(cfg);
  const uint16_t port = srv->start(0);
  BOOST_REQUIRE(port > 0);
  ces::KeyPair alice, bob, peer;
  const minx::Hash pk = peer.getPublicKeyAsHash();
  const std::string addr = "127.0.0.1:9";
  srv->_brr(alice.getPublicKeyAsHash(), 50'000);
  srv->_drainLogic();
  srv->_markPeerReachable(pk, addr);
  srv->_testCompletePeering(pk, 70, 1);

  // Two times 50 to the key in the input. The address of the peer comes after the key.
  ces::VmProgram p;
  for (int i = 0; i < 2; ++i)
    p.sysCrossTransfer({.destKeyPtr = ces::Imm(CESVM_IO_INPUT),
                        .amount = ces::Imm(50),
                        .serverPtr = ces::Imm(CESVM_IO_INPUT + 4)});
  p.term();
  const minx::Hash bk = bob.getPublicKeyAsHash();
  ces::Bytes input(bk.begin(), bk.end());
  input.insert(input.end(), addr.begin(), addr.end());
  input.resize(32 + 64);

  CesClient client(boost::asio::ip::udp::endpoint(
                     boost::asio::ip::address_v6::loopback(), port), false);
  client.setKey(alice);
  client.start(0);
  BOOST_REQUIRE(client.connect());
  minx::Hash program{};
  program[0] = 'X';
  CES_REQUIRE_OK(client.createAsset(program, p.buildBootBlock(), 30));
  uint64_t vmError = 0, used = 0;
  ces::Bytes output;
  client.runAsset(program, 10'000, input, vmError, used, output);
  BOOST_CHECK_EQUAL(vmError, CESVM_ABORT);     // the peer cannot pay the second one
  BOOST_CHECK_EQUAL(srv->_balanceOf(pk), 0);   // so the run takes nothing
  client.disconnect();
  client.stop();
  srv->stop();
  srv.reset();
  boost::system::error_code ec;
  bfs::remove_all(dir, ec);
}

// --flushvalue takes the largest number, and TOML does not.
BOOST_AUTO_TEST_CASE(TheExportOfTheLargestFlushValueParses) {
  bfs::path dir = makeUniqueTempDir("ces_config_flush");
  minx::Hash priv; priv.fill(0xDA);
  CesConfig cfg = makePeeringConfig(dir, priv);
  BOOST_REQUIRE_EQUAL(cfg.flushValue, std::numeric_limits<uint64_t>::max());
  {
    CesServer srv(cfg);
    BOOST_CHECK_EQUAL(toml::parse_file(srv._exportConfig())["flush_value"].value_or(int64_t{0}),
                      std::numeric_limits<int64_t>::max());
  }
  boost::system::error_code ec;
  bfs::remove_all(dir, ec);
}

// A peer that the operator takes out of the config goes at the next start. One that
// the dashboard added stays, and the exported config has the peers of the config.
BOOST_AUTO_TEST_CASE(APeerTakenOutOfTheConfigGoes) {
  bfs::path dir = makeUniqueTempDir("ces_config_peer");
  minx::Hash priv; priv.fill(0xDB);
  CesConfig cfg = makePeeringConfig(dir, priv);
  minx::Hash stays; stays.fill(0x71);
  minx::Hash goes; goes.fill(0x72);
  minx::Hash added; added.fill(0x73);
  cfg.peers.push_back({minx::hashToString(stays), "10.0.4.1:5000"});
  cfg.peers.push_back({minx::hashToString(goes), "10.0.4.2:5000"});
  {
    CesServer srv(cfg);
    BOOST_REQUIRE(srv._addOutboundPeer(added, "10.0.4.3:5000"));   // saves the file
  }
  cfg.peers.pop_back();
  CesServer again(cfg);
  std::set<minx::Hash> left;
  for (const auto& p : again._peerSnapshot()) left.insert(p.ckey);
  BOOST_CHECK(left == (std::set<minx::Hash>{stays, added}));
  BOOST_CHECK(again._isPeerRefused(goes));
  BOOST_CHECK(!again._isPeerRefused(stays));

  auto exported = toml::parse_file(again._exportConfig());
  const auto* peers = exported["peers"].as_array();
  BOOST_REQUIRE(peers);
  BOOST_REQUIRE_EQUAL(peers->size(), 1u);
  BOOST_CHECK_EQUAL((*peers)[0].as_table()->at("key").value_or(std::string()),
                    minx::hashToString(stays));
  boost::system::error_code ec;
  bfs::remove_all(dir, ec);
}

BOOST_AUTO_TEST_SUITE_END()

// Resolver::fillHost — give an advertised peer address a routable host from the
// observed packet source when the peer has no serverName (advertises ":port"),
// and leave an operator-set serverName (has a host) untouched. Lives here next to
// the peer-table tests because it's the peering address-resolution helper.
BOOST_AUTO_TEST_SUITE(ResolverTests)

BOOST_AUTO_TEST_CASE(FillHostLessFromIpv4Source) {
  // ":41001" advertised + packet from 203.0.113.7 -> routable host filled in,
  // listen port kept (the source PORT is ephemeral and must NOT be used).
  BOOST_CHECK_EQUAL(
    ces::Resolver::fillHost(":41001", boost::asio::ip::make_address("203.0.113.7")),
    "203.0.113.7:41001");
}

BOOST_AUTO_TEST_CASE(FillHostLessUnwrapsV4MappedV6) {
  // Loopback often arrives as an IPv4-mapped IPv6 address; unwrap to plain v4.
  BOOST_CHECK_EQUAL(
    ces::Resolver::fillHost(":41001",
                            boost::asio::ip::make_address("::ffff:127.0.0.1")),
    "127.0.0.1:41001");
}

BOOST_AUTO_TEST_CASE(FillHostLessBracketsIpv6Source) {
  // A bare IPv6 source is bracketed so the result re-parses as host:port.
  BOOST_CHECK_EQUAL(
    ces::Resolver::fillHost(":41001", boost::asio::ip::make_address("2001:db8::1")),
    "[2001:db8::1]:41001");
  BOOST_CHECK_EQUAL(
    ces::Resolver::fillHost(":41001", boost::asio::ip::make_address("::1")),
    "[::1]:41001");
}

BOOST_AUTO_TEST_CASE(IsHostPortAcceptsOnlyHostPort) {
  for (const char* ok : {"ces.pubcom.org:53830", "198.51.100.4:1",
                         "[2001:db8::99]:65535", "[fe80::1%eth0]:9",
                         "node_1.example:80"})
    BOOST_CHECK_MESSAGE(ces::Resolver::isHostPort(ok), ok);
  for (const char* bad : {"x');alert(1);('y:53830", "host:0", "host:65536",
                          "host:", ":80", "host", "ho st:80", "h\"o:1",
                          "a<b:1", "host:8a"})
    BOOST_CHECK_MESSAGE(!ces::Resolver::isHostPort(bad), bad);
}

BOOST_AUTO_TEST_CASE(KeepsServerNameVerbatim) {
  // A peer that set a real serverName already named its intentional external
  // address — keep it exactly, never overwrite with the packet source.
  auto src = boost::asio::ip::make_address("203.0.113.7");
  BOOST_CHECK_EQUAL(ces::Resolver::fillHost("ces.pubcom.org:53830", src),
                    "ces.pubcom.org:53830");
  BOOST_CHECK_EQUAL(ces::Resolver::fillHost("198.51.100.4:53830", src),
                    "198.51.100.4:53830");
  BOOST_CHECK_EQUAL(ces::Resolver::fillHost("[2001:db8::99]:53830", src),
                    "[2001:db8::99]:53830");
}

BOOST_AUTO_TEST_CASE(LeavesMalformedUntouched) {
  // No port at all: nothing sane to do, leave it untouched.
  BOOST_CHECK_EQUAL(
    ces::Resolver::fillHost("41001", boost::asio::ip::make_address("203.0.113.7")),
    "41001");
}

// Only an address with no port gets one, and each result is one that a peer table takes.
BOOST_AUTO_TEST_CASE(FillPortAddsAMissingPort) {
  for (const auto& [address, want] : std::map<std::string, std::string>{
         {"ces.example.org", "ces.example.org:53830"},
         {"198.51.100.4", "198.51.100.4:53830"},
         {"[2001:db8::99]", "[2001:db8::99]:53830"},
         {"ces.example.org:4000", "ces.example.org:4000"},
         {"[2001:db8::99]:4000", "[2001:db8::99]:4000"}}) {
    BOOST_CHECK_EQUAL(ces::Resolver::fillPort(address, 53830), want);
    BOOST_CHECK_MESSAGE(ces::Resolver::isHostPort(want), want);
  }
  BOOST_CHECK_EQUAL(ces::Resolver::fillPort("", 53830), ":53830");   // for fillHost
}

// The address that fillHost makes for an IPv6 peer resolves.
BOOST_AUTO_TEST_CASE(ResolvesABracketedIpv6Address) {
  const boost::asio::ip::udp::endpoint want(
    boost::asio::ip::make_address("::1"), 41001);
  BOOST_CHECK_EQUAL(ces::Resolver::resolveUdp("[::1]:41001"), want);
  BOOST_CHECK_EQUAL(ces::Resolver::resolveUdp("[::1]", 41001), want);
  BOOST_CHECK_EQUAL(
    ces::Resolver::resolveUdp(ces::Resolver::fillHost(
      ":41001", boost::asio::ip::make_address("::1"))),
    want);
  BOOST_CHECK_EQUAL(ces::Resolver::resolveUdp("::1:41001"), want);   // as before
}

// A probe that finds no TCP proxy says "UDP", and this is a guess. When nobody
// answers there, the next probe looks again. The guess was kept for ever.
BOOST_AUTO_TEST_CASE(AProbeThatDoesNotConnectIsForgotten) {
  namespace ip = boost::asio::ip;
  boost::asio::io_context io;
  // Bound and not listening: a TCP connect is refused, and the port is ours.
  ip::tcp::acceptor proxy(io);
  proxy.open(ip::tcp::v4());
  proxy.bind(ip::tcp::endpoint(ip::address_v4::loopback(), 0));
  const std::string addr = "127.0.0.1:" + std::to_string(proxy.local_endpoint().port());

  const auto first = ces::Resolver::probe(addr);
  BOOST_CHECK(!first.isTcp);
  auto client = first.makeClient(false);
  client->setTries(1);
  client->setRetryIntervalMs(20);
  BOOST_REQUIRE(client->start(0));
  bool looked = false;
  const auto log = [&](const std::string& line) {
    if (line.rfind("Probing ", 0) == 0) looked = true;
  };
  ces::Resolver::probe(addr, log);
  BOOST_CHECK(!looked);
  BOOST_CHECK(!first.connect(*client));
  client->stop();
  ces::Resolver::probe(addr, log);
  BOOST_CHECK(looked);
}

// Another program can have the TCP port with the number of the server. It took all
// commands, and each one ended with "no reply".
BOOST_AUTO_TEST_CASE(ATcpPortThatIsNoProxyIsNotTaken) {
  namespace ip = boost::asio::ip;
  boost::asio::io_context io;
  ip::tcp::acceptor other(io);
  std::unique_ptr<PeeringTests::TicketCheckingPeer> server;
  boost::system::error_code ec;
  do {
    server = std::make_unique<PeeringTests::TicketCheckingPeer>();
    other = ip::tcp::acceptor(io, ip::tcp::v4());
    other.bind(ip::tcp::endpoint(ip::address_v4::loopback(), server->port), ec);
  } while (ec);
  other.listen();   // it takes a connection and says nothing

  const auto probe = ces::Resolver::probe(
    "127.0.0.1:" + std::to_string(server->port), nullptr, /*proxyAnswerMs=*/20);
  BOOST_CHECK(!probe.isTcp);
  auto client = probe.makeClient(false);
  BOOST_REQUIRE(client->start(0));
  BOOST_CHECK(probe.connect(*client));
  client->stop();
}

BOOST_AUTO_TEST_SUITE_END()
