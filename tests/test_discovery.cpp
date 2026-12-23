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

#include <ces/l2/file_handler.h>

#include <iterator>

using namespace ces;
using namespace ces::exttest;

namespace {

// The server with the key `key` becomes a peer of the host of `n`.
bool becomesPeer(ExtNode& n, const minx::Hash& key) {
  return waitUntil([&] { return peerSet(n.server.get()).count(key) > 0; });
}

// Adds a dead peer, and waits for the maint round that takes it as server number `known`.
void addDeadPeer(ExtNode& n, uint8_t port, int64_t known) {
  minx::Hash key;
  key.fill(port);
  n.server->_testAddPeerWithRpc(key, "127.0.0.1:" + std::to_string(port),
                                boost::asio::ip::make_address("127.0.0.1"), 1);
  BOOST_REQUIRE(waitUntil([&] {
    return extStat(n.server.get(), "discovery", "registry") == known;
  }));
}

}  // namespace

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
    "\ncrawl_ms = 5\nmaint_ms = 20\nprobe_ms = 1000\nactive_target = 20"
    "\nmin_peer_target = 0\npeer_min_credit = 0\nsave_ms = 600000\n";

  // discovery does outbound client networking (ces.ping the seed), so its
  // instance needs a leased UDP port range -- without it ces.ping is disabled.
  ExtNode a;
  startExtNode(a, 0, childBin, "discovery", conf, /*computePorts=*/16);

  // discovery should ping B, learn its pubkey, and promote it into A's table.
  BOOST_CHECK_MESSAGE(becomesPeer(a, b.pub),
    "discovery never promoted the seed server B");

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

  // A: discovery self-announcing every 20ms (and once on boot). No seeds, no
  // crawl pressure -- it only announces.
  const std::string aConf =
    "seeds =\nmin_peer_target = 0\npeer_min_credit = 0\ncrawl_ms = 60000"
    "\nannounce = localhost:" + std::to_string(aPort) +
    "\nannounce_ms = 20\nannounce_budget = 100000000\n";
  ExtNode a;
  startExtNode(a, 0, childBin, "discovery", aConf, /*computePorts=*/0,
              /*mainPort=*/aPort);

  // hub: a plain server that just relays the gossip flood.
  ExtNode hub;
  startExtNode(hub, 1, childBin, "", "");

  // C: discovery that must LEARN A from the relayed announce, then ping+promote
  // (needs a compute port for ces.ping).
  const std::string cConf =
    "seeds =\nmin_peer_target = 0\npeer_min_credit = 0\ncrawl_ms = 5"
    "\nmaint_ms = 20\nprobe_ms = 1000\nactive_target = 20\nsave_ms = 600000\n";
  ExtNode c;
  startExtNode(c, 2, childBin, "discovery", cConf, /*computePorts=*/16);

  // Print money to fund the gossip path A -> hub -> C (no mining).
  fundGossipCorridor(a, hub, 10'000'000'000ll);   // hub collects A's announce
  fundGossipCorridor(hub, c, 10'000'000'000ll);   // C collects hub's relay

  // A re-announces every 20ms; once a flood carries it through hub, C learns A.
  BOOST_CHECK_MESSAGE(becomesPeer(c, a.pub),
    "C did not learn A from the announce gossip relayed via hub");

  stopExt(c);
  stopExt(hub);
  stopExt(a);
}

// An address that the operator sets while discovery runs goes out at once.
BOOST_AUTO_TEST_CASE(ANewAddressIsAnnouncedAtOnce) {
  blog::init();
  blog::set_level(blog::fatal);
  const std::string childBin = ces::e2e::findBinary("cesluajitd");
  const std::string quiet =
    "seeds =\nmin_peer_target = 0\npeer_min_credit = 0\nsave_ms = 600000\n";
  ExtNode a, c;
  startExtNode(a, 0, childBin, "discovery", quiet);
  startExtNode(c, 2, childBin, "discovery",
    quiet + "crawl_ms = 5\nmaint_ms = 20\nprobe_ms = 1000\nactive_target = 20\n",
    /*computePorts=*/16);
  fundGossipCorridor(a, c, 10'000'000'000ll);
  // Both programs run, so A takes the new config with no restart, and C hears A.
  for (ExtNode* n : {&a, &c}) extStat(n->server.get(), "discovery", "registry");
  BOOST_REQUIRE(extensionConfigSet(a.server.get(), "discovery",
    quiet + "announce_budget = 100000000\nannounce = localhost:" +
    std::to_string(a.mainPort) + "\n"));
  BOOST_CHECK_MESSAGE(becomesPeer(c, a.pub), "C did not hear the new address of A");
  stopExt(a);
  stopExt(c);
}

// discovery sheds only the peers that it added. The peers of the operator stay, also
// when there are more of them than active_target.
BOOST_AUTO_TEST_CASE(KeepsThePeersOfTheOperator) {
  blog::init();
  blog::set_level(blog::fatal);
  const std::string conf =
    "seeds =\nactive_target = 1\nmaint_ms = 20\ncrawl_ms = 60000"
    "\nmin_peer_target = 0\npeer_min_credit = 0\nsave_ms = 600000\n";
  ExtNode a;
  startExtNode(a, 0, ces::e2e::findBinary("cesluajitd"), "discovery", conf);
  // The rounds with two and with three peers, both over the target, end before the check.
  for (uint8_t i = 1; i <= 4; ++i) addDeadPeer(a, i, i);
  BOOST_CHECK_EQUAL(peerSet(a.server.get()).size(), 4u);
  stopExt(a);
}

// A server with a long peer table does not hold the crawl. The next server gets its
// turn, and is found, before the crawl has read that table.
BOOST_AUTO_TEST_CASE(ALongTableDoesNotHoldTheCrawl) {
  blog::init();
  blog::set_level(blog::fatal);
  const std::string childBin = ces::e2e::findBinary("cesluajitd");
  ExtNode b, c;
  startExtNode(b, 1, childBin, "", "");
  startExtNode(c, 2, childBin, "", "");
  constexpr uint32_t kPeersOfB = 400;
  for (uint32_t i = 1; i <= kPeersOfB; ++i) {
    minx::Hash key{};
    std::memcpy(key.data(), &i, sizeof(i));
    b.server->_upsertPeerForTest(key, "127.0.0.1:" + std::to_string(i), 0);
  }

  const std::string conf =
    "seeds = localhost:" + std::to_string(b.mainPort) +
    ", localhost:" + std::to_string(c.mainPort) +
    "\ncrawl_ms = 1\nmaint_ms = 20\nprobe_ms = 1000\nactive_target = 20"
    "\nmin_peer_target = 0\npeer_min_credit = 0\nsave_ms = 600000\n";
  ExtNode a;
  startExtNode(a, 0, childBin, "discovery", conf, /*computePorts=*/16);
  BOOST_CHECK_MESSAGE(becomesPeer(a, c.pub), "the crawl never came to C");
  // Each slot of B that the crawl reads gives the registry one address.
  BOOST_CHECK_MESSAGE(
    extStat(a.server.get(), "discovery", "registry") < int64_t{kPeersOfB} / 2,
    "the crawl read the table of B first");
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

  const std::string conf =
    "seeds = localhost:" + std::to_string(b.mainPort) +
    "\ncrawl_ms = 5\nmaint_ms = 20\nsave_ms = 50\nprobe_ms = 1000\ndead_after = 3"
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
  startExtNode(a, 0, childBin, "discovery", conf, /*computePorts=*/16, /*mainPort=*/0,
               firstThreeFail);
  BOOST_CHECK_MESSAGE(becomesPeer(a, b.pub), "discovery gave up on its seed for ever");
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
    "\ncrawl_ms = 5\nmaint_ms = 20\nprobe_ms = 1000\nactive_target = 20"
    "\nmin_peer_target = 0\npeer_min_credit = 0\nsave_ms = 600000\n",
    /*computePorts=*/16);
  BOOST_REQUIRE_MESSAGE(becomesPeer(a, b.pub), "discovery never promoted B");

  a.server->_setPeerRefused(b.pub, true);                        // as the dashboard does
  BOOST_REQUIRE(a.server->_removePeer(b.pub));
  // B is alive, and server number 1. A full maint round ends before the check.
  for (uint8_t i = 1; i <= 2; ++i) addDeadPeer(a, i, 1 + i);
  BOOST_CHECK_MESSAGE(peerSet(a.server.get()).count(b.pub) == 0, "B is back");
  stopExt(a);
  stopExt(b);
}

// discovery reads the list of a server whose address is an IPv6 literal. Only this list
// names C.
BOOST_AUTO_TEST_CASE(ReadsTheListOfAnIpv6Server) {
  blog::init();
  blog::set_level(blog::fatal);
  const std::string childBin = ces::e2e::findBinary("cesluajitd");
  ExtNode a, b, c;
  startExtNode(b, 1, childBin, "", "");
  startExtNode(c, 2, childBin, "", "");
  writeFile(b.dir / "cesfilestore" / "s" / "discovery.sample",
            "localhost:" + std::to_string(c.mainPort));
  startExtNode(a, 0, childBin, "discovery",
    "seeds = [::1]:" + std::to_string(b.mainPort) +
    "\ncrawl_ms = 5\nmaint_ms = 20\nprobe_ms = 1000\npull_floor_ms = 5"
    "\npull_ceil_ms = 20\nactive_target = 20\nmin_peer_target = 0"
    "\npeer_min_credit = 0\nsave_ms = 600000\n",
    /*computePorts=*/16);
  // The program reads as its own account on B.
  std::array<uint8_t, 32> prog{};
  BOOST_REQUIRE(a.server->fileHandler()->readProgramPubkey("/s/discovery.lua", prog));
  minx::Hash progKey;
  std::memcpy(progKey.data(), prog.data(), progKey.size());
  b.server->_brr(progKey, 10'000'000'000);
  BOOST_CHECK_MESSAGE(becomesPeer(a, c.pub), "A did not read the list of B");
  stopExt(a);
  stopExt(b);
  stopExt(c);
}

// A list of more than 1 MB survives a load and a save.
BOOST_AUTO_TEST_CASE(KeepsAListOverOneMegabyte) {
  blog::init();
  blog::set_level(blog::fatal);
  // The file of an earlier run. A save drops its last line, the dead server.
  const std::string earlierRun = R"lua(
do
  local lines = {}
  for i = 1, 9000 do
    lines[i] = string.format("host-%04d.example:53830\t%064x\talive\t1700000000" ..
                             "\t1700000000\t0\tpeer\t53831\t1\t0", i, i)
  end
  lines[9001] = "dead.example:53830\t\tdead\t0\t0\t0\tpeer\t0\t0\t0"
  local data, mb = table.concat(lines, "\n"), 1048576
  assert(#data > mb)
  assert(ces.file_create("/s/discovery.reg", #data, 0, 0))
  for at = 0, #data - 1, mb do
    assert(ces.file_write("/s/discovery.reg", at, data:sub(at + 1, at + mb)))
  end
end
)lua";
  ExtNode a;
  startExtNode(a, 0, ces::e2e::findBinary("cesluajitd"), "discovery",
               "seeds =\nmin_peer_target = 0\npeer_min_credit = 0\ncrawl_ms = 600000"
               "\nmaint_ms = 600000\nsave_ms = 20\n",
               0, 0, earlierRun);
  const fs::path file = a.dir / "cesfilestore" / "s" / "discovery.reg";
  std::string saved;
  auto has = [&](const char* text) { return saved.find(text) != std::string::npos; };
  BOOST_CHECK_MESSAGE(waitUntil([&] {
    std::ifstream f(file.string(), std::ios::binary);
    saved.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
    return has("host-0001.") && has("host-9000.") && !has("dead.") &&
           saved.find('\0') == std::string::npos;
  }), "the list has " << saved.size() << " bytes");
  stopExt(a);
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
