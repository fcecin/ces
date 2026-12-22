/**
 * The coalition extension on real servers with a real cesluajitd.
 */

#include "test_ext_common.h"
#include "test_compute_wait.h"
#include "test_e2e_common.h"

#include <ces/extension_manager.h>
#include <ces/l2/compute_handler.h>
#include <ces/l2/peer_handler.h>
#include <ces/util/sync_call.h>

#include <boost/test/unit_test.hpp>

#include <chrono>
#include <memory>
#include <string>
#include <thread>
#include <utility>
#include <vector>

using namespace ces;
using namespace ces::exttest;

namespace {

const char* const kThreeMembers =
  "group_size = 3\ngroup_pow_target = 0\ntick_ms = 300\nstable_ticks = 2\n"
  "attempt_timeout_ms = 5000\ncooldown_ms = 500\nmember_stale_ms = 60000\n";

bool formed(ExtNode& n) {
  std::vector<std::pair<std::string, std::string>> kv;
  if (!extensionStatus(n.server.get(), "coalition", kv)) return false;
  for (const auto& p : kv)
    if (p.first == "state") return p.second == "formed";
  return false;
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
    [&] { return formed(*nodes[0]) && formed(*nodes[1]) && formed(*nodes[2]); },
    kTestWaitLimit, std::chrono::milliseconds(100)));
  std::this_thread::sleep_for(std::chrono::seconds(2));   // the last copies arrive

  // The processor time of the program between two samples. A quiet member needs
  // almost none.
  ComputeHandler* h = nodes[0]->server->computeHandler();
  h->testForceTick();
  std::this_thread::sleep_for(std::chrono::seconds(3));
  h->testForceTick();
  const auto stats = h->snapshot();
  BOOST_REQUIRE_EQUAL(stats.size(), 1u);
  BOOST_TEST(stats[0].cpuBasisPoints < 3000u);   // under 30% of one core
  for (auto& n : nodes) stopExt(*n);
}

// An old vote that a stranger brings does not end an attempt. Node 3 is a peer of
// the members and runs no coalition.
BOOST_AUTO_TEST_CASE(AnOldVoteFromAStrangerDoesNotStopTheMembers) {
  const std::string bin = ces::e2e::findBinary("cesluajitd");
  std::vector<std::unique_ptr<ExtNode>> nodes;
  for (int i = 0; i < 4; i++) {
    nodes.push_back(std::make_unique<ExtNode>());
    startExtNode(*nodes.back(), i, bin, i < 3 ? "coalition" : "",
                 i < 3 ? kThreeMembers : "");
  }
  // [1][origin 32][fp 32][ph 32][sig 65], signed by node 1 for another group.
  const std::string scope =
    std::string("coalition/1\1") + std::string(32, 'x') + std::string(32, 'y');
  const ces::Signature sig = nodes[1]->server->serverSign(
    reinterpret_cast<const uint8_t*>(scope.data()), scope.size());
  ces::Bytes vote{1};
  vote.insert(vote.end(), nodes[1]->pub.begin(), nodes[1]->pub.end());
  vote.insert(vote.end(), 32, 'x');
  vote.insert(vote.end(), 32, 'y');
  vote.insert(vote.end(), sig.begin(), sig.end());

  meshPeers(nodes);
  {
    std::jthread eve([&](std::stop_token st) {
      while (!st.stop_requested()) {
        runSync(nodes[3]->server->_rpcTaskIOExecutor(), [&] {
          nodes[3]->server->peerHandler()->sendMessage(
            nodes[0]->pub, "coalition", vote.data(), vote.size());
        });
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
      }
    });
    BOOST_TEST(waitUntil(
      [&] { return formed(*nodes[0]) && formed(*nodes[1]) && formed(*nodes[2]); },
      std::chrono::seconds(30), std::chrono::milliseconds(100)));
  }
  for (auto& n : nodes) stopExt(*n);
}

BOOST_AUTO_TEST_SUITE_END()
