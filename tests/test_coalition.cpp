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

const char* const kThreeMembers =
  "group_size = 3\ngroup_pow_target = 0\ntick_ms = 20\nstable_ticks = 2\n"
  "attempt_timeout_ms = 60000\ncooldown_ms = 500\nmember_stale_ms = 60000\n";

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
                               std::string(kThreeMembers) + "defect = 1\n", ""};
  std::vector<std::unique_ptr<ExtNode>> nodes;
  for (int i = 0; i < 4; i++) {
    nodes.push_back(std::make_unique<ExtNode>());
    startExtNode(*nodes.back(), i, bin, i < 3 ? "coalition" : "", confs[i]);
  }
  // [1][origin 32][fp 32][ph 32][sig 65], signed by `by` for another group.
  auto voteOf = [](ExtNode& by) {
    const std::string group = std::string(32, 'x') + std::string(32, 'y');
    const std::string scope = "coalition/1\1" + group;
    const ces::Signature sig = by.server->serverSign(
      reinterpret_cast<const uint8_t*>(scope.data()), scope.size());
    ces::Bytes vote{1};
    vote.insert(vote.end(), by.pub.begin(), by.pub.end());
    vote.insert(vote.end(), group.begin(), group.end());
    vote.insert(vote.end(), sig.begin(), sig.end());
    return vote;
  };
  const ces::Bytes oldVote = voteOf(*nodes[1]), ownVote = voteOf(*nodes[3]);

  meshPeers(nodes);
  BOOST_REQUIRE(waitUntil([&] { return statusOf(*nodes[0], "state") == "collecting"; }));
  const std::string faults = statusOf(*nodes[0], "faults");
  BOOST_REQUIRE(!faults.empty());

  // The own vote of the stranger has other settings, so node 0 bans the stranger for it.
  // Then node 0 has read the old vote too, because that one goes first.
  runSync(nodes[3]->server->_rpcTaskIOExecutor(), [&] {
    for (const ces::Bytes* v : {&oldVote, &ownVote})
      nodes[3]->server->peerHandler()->sendMessage(nodes[0]->pub, "coalition",
                                                   v->data(), v->size());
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

BOOST_AUTO_TEST_SUITE_END()
