// test_discovery.cpp -- smoke test for the shipped discovery /s/ extension.
// discovery crawls the network as a CES client: it validates servers with
// ces.ping (free MINX GetInfo, so it works without the PoW engine) and projects
// the reachable, identified ones into its host's peer table via ces.add_peer.
// The smoke: given a seed pointing at a live server, discovery learns that
// server's identity and adds it as a peer. Catches fundamental breakage (the
// extension launching, pinging, and promoting).

#include "test_ext_common.h"
#include "test_compute_wait.h"
#include "test_lua_conn_common.h"

#include <ces/l2/compute_handler.h>
#include <ces/extension_manager.h>
#include <ces/l2/file_handler.h>

using namespace ces;
using namespace ces::exttest;

BOOST_AUTO_TEST_SUITE(DiscoverySmokeTests)

BOOST_AUTO_TEST_CASE(PromotesSeedIntoPeerTable) {
  blog::init();
  blog::set_level(blog::fatal);
  const std::string childBin = ces::e2e::findBinary("cesluajitd");

  // B: a plain live server, the discovery seed target.
  ExtNode b;
  startExtNode(b, 1, childBin, "", "");

  // A: runs discovery, seeded with B's main address. min_peer_target=0 so it
  // does not raise the host peer target (no RandomX miner in the test);
  // peer_min_credit=0 so it does not try to fund. Fast crawl/maint.
  const std::string conf =
    "seeds = localhost:" + std::to_string(b.mainPort) +
    "\ncrawl_ms = 400\nmaint_ms = 700\nprobe_ms = 1000\nactive_target = 20"
    "\nmin_peer_target = 0\npeer_min_credit = 0\nsave_ms = 600000\n";

  // discovery does outbound client networking (ces.ping the seed), so its
  // instance needs a leased UDP port range -- without it ces.ping is disabled.
  ExtNode a;
  startExtNode(a, 0, childBin, "discovery", conf, /*computePorts=*/16);
  wait_net();

  // discovery should ping B, learn its pubkey, and promote it into A's table.
  bool found = false;
  for (int t = 0; t < 150 && !found; ++t) {   // up to ~15s
    found = peerSet(a.server.get()).count(b.pub) > 0;
    if (!found) std::this_thread::sleep_for(std::chrono::milliseconds(100));
  }
  BOOST_CHECK_MESSAGE(found, "discovery never promoted the seed server B");

  stopExt(a);
  stopExt(b);
}

// Real 3-node gossip transport: A self-announces its address over CES_GOSSIP on
// the discovery typed-broadcast dest; an intermediary hub relays the flood; C's
// discovery hears the announce, pings A and promotes it. The gossip corridors are
// funded with printed money (_brr), not mining, so the test stays fast. Exercises
// the 128-zero-prefix typed-broadcast routing in handleGossip end to end, plus
// discovery's announce-send and on_gossip-receive.
BOOST_AUTO_TEST_CASE(AnnounceReachesPeerOverGossipHub) {
  blog::init();
  blog::set_level(blog::fatal);
  const std::string childBin = ces::e2e::findBinary("cesluajitd");

  // A announces its OWN address, so it needs a known main port up front.
  const uint16_t aPort = findFreeUdpPortRange(1);

  // A: discovery self-announcing every 500ms (and once on boot). No seeds, no
  // crawl pressure -- it only announces.
  const std::string aConf =
    "seeds =\nmin_peer_target = 0\npeer_min_credit = 0\ncrawl_ms = 60000"
    "\nannounce = localhost:" + std::to_string(aPort) +
    "\nannounce_ms = 500\nannounce_budget = 100000000\n";
  ExtNode a;
  startExtNode(a, 0, childBin, "discovery", aConf, /*computePorts=*/0,
              /*mainPort=*/aPort);

  // hub: a plain server that just relays the gossip flood.
  ExtNode hub;
  startExtNode(hub, 1, childBin, "", "");

  // C: discovery that must LEARN A from the relayed announce, then ping+promote
  // (needs a compute port for ces.ping).
  const std::string cConf =
    "seeds =\nmin_peer_target = 0\npeer_min_credit = 0\ncrawl_ms = 400"
    "\nmaint_ms = 700\nprobe_ms = 1000\nactive_target = 20\nsave_ms = 600000\n";
  ExtNode c;
  startExtNode(c, 2, childBin, "discovery", cConf, /*computePorts=*/16);
  wait_net();

  // Print money to fund the gossip path A -> hub -> C (no mining).
  fundGossipCorridor(a, hub, 10'000'000'000ll);   // hub collects A's announce
  fundGossipCorridor(hub, c, 10'000'000'000ll);   // C collects hub's relay

  // A re-announces every 500ms; once a flood carries it through hub, C learns A.
  bool found = false;
  for (int t = 0; t < 300 && !found; ++t) {   // up to ~30s
    found = peerSet(c.server.get()).count(a.pub) > 0;
    if (!found) std::this_thread::sleep_for(std::chrono::milliseconds(100));
  }
  BOOST_CHECK_MESSAGE(found,
    "C did not learn A from the announce gossip relayed via hub");

  stopExt(c);
  stopExt(hub);
  stopExt(a);
}

// discovery sheds only the peers that it added. The peers of the operator stay, also
// when there are more of them than active_target.
BOOST_AUTO_TEST_CASE(KeepsThePeersOfTheOperator) {
  blog::init();
  blog::set_level(blog::fatal);
  const std::string conf =
    "seeds =\nactive_target = 1\nmaint_ms = 200\ncrawl_ms = 60000"
    "\nmin_peer_target = 0\npeer_min_credit = 0\nsave_ms = 600000\n";
  ExtNode a;
  startExtNode(a, 0, ces::e2e::findBinary("cesluajitd"), "discovery", conf);
  for (int i = 1; i <= 3; ++i) {
    minx::Hash key;
    key.fill(static_cast<uint8_t>(i));
    a.server->_testAddPeerWithRpc(key, "127.0.0.1:" + std::to_string(i),
                                  boost::asio::ip::make_address("127.0.0.1"), 1);
  }
  uint64_t pid = 0;
  BOOST_REQUIRE(waitUntil([&] {
    for (const auto& s : a.server->computeHandler()->snapshot()) pid = s.pid;
    return pid != 0;
  }));
  BOOST_REQUIRE(waitInstanceListening(*a.server, pid));
  std::this_thread::sleep_for(std::chrono::seconds(2));   // ten rounds of maint
  BOOST_CHECK_EQUAL(peerSet(a.server.get()).size(), 3u);
  stopExt(a);
}

// A server with a long peer table does not hold the crawl. The next server gets its
// turn, and is found.
BOOST_AUTO_TEST_CASE(ALongTableDoesNotHoldTheCrawl) {
  blog::init();
  blog::set_level(blog::fatal);
  const std::string childBin = ces::e2e::findBinary("cesluajitd");
  ExtNode b, c;
  startExtNode(b, 1, childBin, "", "");
  startExtNode(c, 2, childBin, "", "");
  const std::string bAddr = "localhost:" + std::to_string(b.mainPort);
  for (uint32_t i = 1; i <= 5000; ++i) {
    minx::Hash key{};
    std::memcpy(key.data(), &i, sizeof(i));
    b.server->_upsertPeerForTest(key, bAddr, 0);
  }

  const std::string conf =
    "seeds = " + bAddr + ", localhost:" + std::to_string(c.mainPort) +
    "\ncrawl_ms = 5\nmaint_ms = 300\nprobe_ms = 1000\nactive_target = 20"
    "\nmin_peer_target = 0\npeer_min_credit = 0\nsave_ms = 600000\n";
  ExtNode a;
  startExtNode(a, 0, childBin, "discovery", conf, /*computePorts=*/16);
  bool found = false;
  for (int t = 0; t < 120 && !found; ++t) {   // up to 12 s
    found = peerSet(a.server.get()).count(c.pub) > 0;
    if (!found) std::this_thread::sleep_for(std::chrono::milliseconds(100));
  }
  BOOST_CHECK_MESSAGE(found, "the crawl still reads the table of B");
  stopExt(a);
  stopExt(b);
  stopExt(c);
}

// A seed that does not answer for a while is tried again later.
BOOST_AUTO_TEST_CASE(ASeedThatWasDownIsTriedAgain) {
  blog::init();
  blog::set_level(blog::fatal);
  const std::string childBin = ces::e2e::findBinary("cesluajitd");
  ExtNode a, b;
  startExtNode(b, 1, childBin, "", "");
  startExtNode(a, 0, childBin, "", "", /*computePorts=*/16);

  const std::string conf =
    "seeds = localhost:" + std::to_string(b.mainPort) +
    "\ncrawl_ms = 100\nmaint_ms = 300\nsave_ms = 700\nprobe_ms = 1000\ndead_after = 3"
    "\nactive_target = 20\nmin_peer_target = 0\npeer_min_credit = 0\n";
  const std::string firstThreeFail = R"lua(
do
  local ping, left = ces.ping, 3
  ces.ping = function(...)
    if left > 0 then left = left - 1; return nil, "unreachable" end
    return ping(...)
  end
end
)lua";
  auto* files = a.server->fileHandler();
  BOOST_REQUIRE(files->writeServerFile("/s/discovery.conf", conf));
  BOOST_REQUIRE(files->writeServerFile("/s/discovery.lua",
                                       firstThreeFail + readExtSource("discovery")));
  std::string err;
  BOOST_REQUIRE_MESSAGE(extensionEnable(a.server.get(), "discovery", err), err);

  bool found = false;
  for (int t = 0; t < 150 && !found; ++t) {   // up to 15 s
    found = peerSet(a.server.get()).count(b.pub) > 0;
    if (!found) std::this_thread::sleep_for(std::chrono::milliseconds(100));
  }
  BOOST_CHECK_MESSAGE(found, "discovery gave up on its seed for ever");
  stopExt(a);
  stopExt(b);
}

// A peer that the operator removes stays out.
BOOST_AUTO_TEST_CASE(ARemovedPeerDoesNotComeBack) {
  blog::init();
  blog::set_level(blog::fatal);
  const std::string childBin = ces::e2e::findBinary("cesluajitd");
  ExtNode a, b;
  startExtNode(b, 1, childBin, "", "");
  startExtNode(a, 0, childBin, "discovery",
    "seeds = localhost:" + std::to_string(b.mainPort) +
    "\ncrawl_ms = 200\nmaint_ms = 300\nprobe_ms = 1000\nactive_target = 20"
    "\nmin_peer_target = 0\npeer_min_credit = 0\nsave_ms = 600000\n",
    /*computePorts=*/16);
  bool found = false;
  for (int t = 0; t < 150 && !found; ++t) {   // up to 15 s
    found = peerSet(a.server.get()).count(b.pub) > 0;
    if (!found) std::this_thread::sleep_for(std::chrono::milliseconds(100));
  }
  BOOST_REQUIRE_MESSAGE(found, "discovery never promoted B");

  a.server->_setPeerRefused(b.pub, true);                        // as the dashboard does
  BOOST_REQUIRE(a.server->_removePeer(b.pub));
  std::this_thread::sleep_for(std::chrono::seconds(3));          // ten rounds, B is alive
  BOOST_CHECK_MESSAGE(peerSet(a.server.get()).count(b.pub) == 0, "B is back");
  stopExt(a);
  stopExt(b);
}

// The walk through the list goes on at its place when the list is cut.
BOOST_FIXTURE_TEST_CASE(ACutListKeepsThePlaceOfTheCrawl, LuaConnFixture) {
  std::string src = readExtSource("discovery");
  const size_t end = src.find("\nCES_MANIFEST = {");      // the start of the program
  BOOST_REQUIRE(end != std::string::npos);
  src.resize(end);
  src += R"lua(

local reg = require("registry").open(nil, 10)
for i = 1, 10 do reg:hear("h" .. i .. ".example:1", "test") end
for _ = 1, 4 do reg:slice(1) end
reg:seen("h9.example:1", string.rep("k", 32), 0)
reg:prune(9)
ces.conn.set_listener({ hello = reg:slice(1)[1] })
ces.run()
)lua";
  const std::string path = "/h/" + ownerKey.getPublicKeyHexStr() + "/registry.lua";
  uploadScript(path, src);
  const uint64_t pid = launchScript(path);
  BOOST_REQUIRE(waitInstanceListening(*server, pid));
  PlexLuaPeer peer;
  BOOST_REQUIRE(peer.start() != 0);
  ces::BindDigest digest{};
  BOOST_REQUIRE(peer.bind(rpcPort, userKey, digest));
  const std::string next = peer.attach(userKey, digest, pid).hello;
  peer.closeStream();
  // The cut takes one of the nine unknown addresses. When it is h5, h6 comes next.
  BOOST_CHECK_MESSAGE(next == "h5.example:1" || next == "h6.example:1", next);
}

BOOST_AUTO_TEST_SUITE_END()
