/**
 * The coalition extension on real servers with a real cesluajitd.
 */

#include "test_ext_common.h"
#include "test_compute_wait.h"
#include "test_e2e_common.h"

#include <ces/extension_manager.h>
#include <ces/l2/compute_handler.h>

#include <boost/test/unit_test.hpp>

#include <chrono>
#include <memory>
#include <string>
#include <thread>
#include <utility>
#include <vector>

using namespace ces;
using namespace ces::exttest;

BOOST_AUTO_TEST_SUITE(CoalitionTests)

// Members that have formed are quiet. They do not answer the answers of each other.
BOOST_AUTO_TEST_CASE(AFormedCoalitionIsQuiet) {
  const std::string bin = ces::e2e::findBinary("cesluajitd");
  const std::string conf =
    "group_size = 3\ngroup_pow_target = 0\ntick_ms = 300\nstable_ticks = 2\n"
    "attempt_timeout_ms = 5000\ncooldown_ms = 500\nmember_stale_ms = 60000\n";
  std::vector<std::unique_ptr<ExtNode>> nodes;
  for (int i = 0; i < 3; i++) {
    nodes.push_back(std::make_unique<ExtNode>());
    startExtNode(*nodes.back(), i, bin, "coalition", conf);
  }
  meshPeers(nodes);
  auto formed = [&](int i) {
    std::vector<std::pair<std::string, std::string>> kv;
    if (!extensionStatus(nodes[i]->server.get(), "coalition", kv)) return false;
    for (const auto& p : kv)
      if (p.first == "state") return p.second == "formed";
    return false;
  };
  BOOST_REQUIRE(waitUntil([&] { return formed(0) && formed(1) && formed(2); },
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

BOOST_AUTO_TEST_SUITE_END()
