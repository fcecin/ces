/**
 * The coalition extension on real servers with a real cesluajitd.
 */

#include "test_ext_common.h"
#include "test_compute_wait.h"
#include "test_e2e_common.h"

#include <ces/extension_manager.h>
#include <ces/l2/peer_handler.h>
#include <ces/util/sync_call.h>

#include <boost/test/unit_test.hpp>

#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

using namespace ces;
using namespace ces::exttest;

namespace {

// The settings of a member of a group of `size`, where a peer needs `target` units of work.
std::string settings(int size, int target = 0) {
  return "group_size = " + std::to_string(size) +
         "\ngroup_pow_target = " + std::to_string(target) +
         "\ntick_ms = 20\nstable_ticks = 2\n"
         "attempt_timeout_ms = 60000\ncooldown_ms = 500\nmember_stale_ms = 60000\n";
}

const std::string kThreeMembers = settings(3);

// The value of `key` in the status of the program. "" when it does not answer.
std::string statusOf(ExtNode& n, const std::string& key) {
  std::vector<std::pair<std::string, std::string>> kv;
  if (extensionStatus(n.server.get(), "coalition", kv))
    for (const auto& p : kv)
      if (p.first == key) return p.second;
  return "";
}

bool formed(ExtNode& n) { return statusOf(n, "state") == "formed"; }

uint64_t ticksOf(ExtNode& n) {
  const std::string ticks = statusOf(n, "ticks");
  BOOST_REQUIRE_MESSAGE(!ticks.empty(), "the program does not answer");
  return std::stoull(ticks);
}

// The program ticks `more` times.
bool waitTicks(ExtNode& n, uint64_t more) {
  const uint64_t goal = ticksOf(n) + more;
  return waitUntil([&] { return ticksOf(n) >= goal; });
}

// A vote that `by` signed: [kind][origin 32][text][sig 65]. The text of kind 1, a vouch, is
// [fp 32][ph 32], and the text of kind 2, a confirm, is [fp 32][vhash 32][ph 32].
ces::Bytes voteOf(ExtNode& by, char kind, const std::string& text) {
  const std::string scope = "coalition/1" + std::string(1, kind) + text;
  const ces::Signature sig = by.server->serverSign(
    reinterpret_cast<const uint8_t*>(scope.data()), scope.size());
  ces::Bytes vote{static_cast<uint8_t>(kind)};
  vote.insert(vote.end(), by.pub.begin(), by.pub.end());
  vote.insert(vote.end(), text.begin(), text.end());
  vote.insert(vote.end(), sig.begin(), sig.end());
  return vote;
}

// Four servers want a group of four, and one of them has another setting. It has the smallest
// key, so a group of three would begin with it too.
struct OneDiffers {
  std::vector<std::unique_ptr<ExtNode>> nodes;
  int odd = 0;

  OneDiffers() {
    for (int i = 1; i < 4; i++)
      if (extNodeKey(i).getPublicKeyAsHash() < extNodeKey(odd).getPublicKeyAsHash()) odd = i;
    const std::string bin = ces::e2e::findBinary("cesluajitd");
    for (int i = 0; i < 4; i++) {
      nodes.push_back(std::make_unique<ExtNode>());
      startExtNode(*nodes.back(), i, bin, "coalition", settings(4, i == odd ? -1 : 0));
    }
    meshPeers(nodes);
    // The wait ends when each server knows who differs, or at the first ban.
    BOOST_REQUIRE(waitUntil([&] { return eachKnows() || !allPeers(); }));
    BOOST_REQUIRE_MESSAGE(allPeers(), "a server was banned for its settings");
  }
  ~OneDiffers() {
    for (auto& n : nodes) stopExt(*n);
  }

  bool eachKnows() {
    for (int i = 0; i < 4; i++) {
      const char* sign = i == odd ? "(other settings: 3)" : "(other settings: 1)";
      if (statusOf(*nodes[i], "last").find(sign) == std::string::npos) return false;
    }
    return true;
  }
  // No server has banned another one.
  bool allPeers() {
    for (auto& a : nodes)
      for (auto& b : nodes)
        if (a != b && !a->server->_isPeerByKey(b->pub)) return false;
    return true;
  }
  // Each server but `skip` has formed.
  bool haveFormed(int skip = -1) {
    for (int i = 0; i < 4; i++)
      if (i != skip && !formed(*nodes[i])) return false;
    return true;
  }
};

}  // namespace

BOOST_AUTO_TEST_SUITE(CoalitionTests)

// Members that have formed are quiet. They do not answer the answers of each other.
BOOST_AUTO_TEST_CASE(AFormedCoalitionIsQuiet) {
  const std::string bin = ces::e2e::findBinary("cesluajitd");
  std::vector<std::unique_ptr<ExtNode>> nodes;
  for (int i = 0; i < 3; i++) {
    nodes.push_back(std::make_unique<ExtNode>());
    startExtNode(*nodes.back(), i, bin, "coalition", kThreeMembers);
  }
  meshPeers(nodes);
  BOOST_REQUIRE(waitUntil(
    [&] { return formed(*nodes[0]) && formed(*nodes[1]) && formed(*nodes[2]); }));
  for (auto& n : nodes) BOOST_REQUIRE(waitTicks(*n, 2));   // the last copies arrive

  // In one tick a member sends its gossip to the two others, and at most one answer
  // to each. An answer is two messages.
  const PeerHandler* mesh = nodes[0]->server->peerHandler();
  const uint64_t tick0 = ticksOf(*nodes[0]);
  const uint64_t sent0 = mesh->_testSentMessages();
  BOOST_REQUIRE(waitTicks(*nodes[0], 5));
  const uint64_t sent = mesh->_testSentMessages() - sent0;
  const uint64_t ticks = ticksOf(*nodes[0]) - tick0;
  BOOST_TEST(sent <= 6 * (ticks + 1), sent << " messages in " << ticks << " ticks");
  for (auto& n : nodes) stopExt(*n);
}

// An old vote that a stranger brings does not end an attempt. Node 3 is a peer of
// the members and runs no coalition.
BOOST_AUTO_TEST_CASE(AnOldVoteFromAStrangerDoesNotStopTheMembers) {
  const std::string bin = ces::e2e::findBinary("cesluajitd");
  // Node 2 votes for the group and does not confirm, so the attempt of node 0 stays open.
  const std::string confs[] = {kThreeMembers, kThreeMembers,
                               kThreeMembers + "defect = 1\n", ""};
  std::vector<std::unique_ptr<ExtNode>> nodes;
  for (int i = 0; i < 4; i++) {
    nodes.push_back(std::make_unique<ExtNode>());
    startExtNode(*nodes.back(), i, bin, i < 3 ? "coalition" : "", confs[i]);
  }
  // The old vote of node 1, for another group, and two confirms of the stranger that
  // contradict each other.
  const std::string x(32, 'x'), y(32, 'y');
  const ces::Bytes votes[] = {voteOf(*nodes[1], 1, x + y), voteOf(*nodes[3], 2, x + x + x),
                              voteOf(*nodes[3], 2, x + y + x)};

  meshPeers(nodes);
  BOOST_REQUIRE(waitUntil([&] { return statusOf(*nodes[0], "state") == "collecting"; }));
  const std::string faults = statusOf(*nodes[0], "faults");
  BOOST_REQUIRE(!faults.empty());

  // Node 0 bans the stranger for its confirms. Then node 0 has read the old vote too, because
  // that one goes first.
  runSync(nodes[3]->server->_rpcTaskIOExecutor(), [&] {
    for (const ces::Bytes& v : votes)
      nodes[3]->server->peerHandler()->sendMessage(nodes[0]->pub, "coalition",
                                                   v.data(), v.size());
  });
  BOOST_REQUIRE(waitUntil([&] { return !nodes[0]->server->_isPeerByKey(nodes[3]->pub); }));
  BOOST_TEST(statusOf(*nodes[0], "state") == "collecting");
  BOOST_TEST(statusOf(*nodes[0], "faults") == faults);

  // Node 2 confirms now, and the same attempt ends well.
  BOOST_REQUIRE(extensionConfigSet(nodes[2]->server.get(), "coalition", kThreeMembers));
  BOOST_TEST(waitUntil(
    [&] { return formed(*nodes[0]) && formed(*nodes[1]) && formed(*nodes[2]); }));
  BOOST_TEST(statusOf(*nodes[0], "faults") == faults);
  for (auto& n : nodes) stopExt(*n);
}

// A server with another setting is left out of the group. It stays a peer.
BOOST_FIXTURE_TEST_CASE(AServerWithOtherSettingsIsLeftOut, OneDiffers) {
  for (int i = 0; i < 4; i++)                     // the others want a group of three now
    if (i != odd)
      BOOST_REQUIRE(extensionConfigSet(nodes[i]->server.get(), "coalition", settings(3)));
  BOOST_TEST(waitUntil([&] { return haveFormed(odd); }));
  BOOST_TEST(!formed(*nodes[odd]));
  BOOST_TEST(allPeers());
}

// It is in the group as soon as its setting is right.
BOOST_FIXTURE_TEST_CASE(AServerWithTheRightSettingsIsIn, OneDiffers) {
  BOOST_REQUIRE(extensionConfigSet(nodes[odd]->server.get(), "coalition", settings(4)));
  BOOST_TEST(waitUntil([&] { return haveFormed(); }));
  BOOST_TEST(allPeers());
}

// A vote for a group that a server does not know goes no further. Its origin can sign any
// number of them. Nodes 1 and 2 are peers of node 0 and run no coalition.
BOOST_AUTO_TEST_CASE(AVoteForAnUnknownGroupIsNotRelayed) {
  const std::string bin = ces::e2e::findBinary("cesluajitd");
  std::vector<std::unique_ptr<ExtNode>> nodes;
  for (int i = 0; i < 3; i++) {
    nodes.push_back(std::make_unique<ExtNode>());
    startExtNode(*nodes.back(), i, bin, i == 0 ? "coalition" : "", kThreeMembers);
  }
  meshPeers(nodes);
  BOOST_REQUIRE(waitTicks(*nodes[0], 2));   // node 0 knows its peers
  // No tick from here on. The answer to ticksOf comes after the new setting.
  BOOST_REQUIRE(extensionConfigSet(nodes[0]->server.get(), "coalition",
                                   std::string(kThreeMembers) + "tick_ms = 3600000\n"));
  ticksOf(*nodes[0]);
  const PeerHandler* mesh = nodes[0]->server->peerHandler();
  const uint64_t before = mesh->_testSentMessages();

  std::vector<ces::Bytes> votes;
  const std::string x(32, 'x'), y(32, 'y');
  for (int i = 0; i < 50; i++)
    votes.push_back(voteOf(*nodes[1], 1, std::string(32, static_cast<char>('A' + i)) + y));
  // Two confirms that contradict each other get node 1 banned, so then node 0 has read all
  // votes before them.
  votes.push_back(voteOf(*nodes[1], 2, x + x + x));
  votes.push_back(voteOf(*nodes[1], 2, x + y + x));
  runSync(nodes[1]->server->_rpcTaskIOExecutor(), [&] {
    for (const ces::Bytes& v : votes)
      nodes[1]->server->peerHandler()->sendMessage(nodes[0]->pub, "coalition", v.data(), v.size());
  });
  BOOST_REQUIRE(waitUntil([&] { return !nodes[0]->server->_isPeerByKey(nodes[1]->pub); }));
  BOOST_TEST(mesh->_testSentMessages() - before < 10u);
  for (auto& n : nodes) stopExt(*n);
}

// A list can name any number of servers. The program does not remember them all.
BOOST_AUTO_TEST_CASE(ListsOfAPeerTakeNoMemory) {
  BOOST_TEST(growthFromPeerLists("coalition", std::string(1, '\0')) < 30'000'000);
}

BOOST_AUTO_TEST_SUITE_END()
