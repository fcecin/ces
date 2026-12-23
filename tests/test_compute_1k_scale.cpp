// ===========================================================================
// Phase 2 Scale, Isolation & Resource Governance Tests:
//   - cesluaworkerd multi-isolate sharded LuaJIT GC64 pool
//   - Lazy UDP ports (0 ports for micro tier)
//   - Idle auto-hibernation (with Lua on_sleep() flush) + fast cold wake
//   - >85% memory-pressure LRU hibernation + convex l2memBp_
//   - Hard per-isolate OOM & runaway CPU preemption (even inside pcall)
//   - 1,000+ concurrent live Lua scripts on ONE node (< 250 MiB total RAM)
// ===========================================================================

#define BOOST_TEST_DYN_LINK
#include "test_common.h"
#include "test_compute_wait.h"
#include "test_e2e_common.h"
#include "test_http.h"

#include <ces/buffer.h>
#include <ces/l2/compute_client.h>
#include <ces/l2/compute_handler.h>
#include <ces/l2/file_client.h>
#include <ces/l2/file_handler.h>
#include <ces/l2/think_backend.h>
#include <ces/l2/think_handler.h>
#include <ces/server.h>
#include <ces/webadmin.h>

#include <boost/asio/post.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <future>
#include <iostream>
#include <memory>
#include <string>
#include <thread>
#include <vector>

using namespace ces;

namespace {

struct ScaleServer {
  std::unique_ptr<CesServer> server;
  fs::path tempDir;
  uint16_t serverPort = 0;
  uint16_t rpcPort = 0;
  KeyPair alice;
  KeyPair visitor;

  explicit ScaleServer(const std::function<void(CesConfig&)>& customize) {
    blog::init();
    blog::set_level(blog::fatal);
    blog::set_level("plex", blog::fatal);

    tempDir = makeUniqueTempDir("compute_scale");
    minx::Hash serverPriv;
    serverPriv.fill(0xCE);

    CesConfig cfg = makeTestConfig(
        tempDir, serverPriv, std::numeric_limits<uint64_t>::max());
    cfg.rpcPort = 0;
    cfg.rpcAutoPort = true;
    cfg.rpcRudpMaxChannelsPerPeer = 32;
    cfg.cesplexMounts = {
      {"/ces/file/1",    "builtin:file"},
      {"/ces/compute/1", "builtin:compute"},
      {"/ces/lua/1",     "builtin:lua"},
    };
    cfg.cesFileStoreMaxBytes = 256ull * 1024 * 1024;
    cfg.feeFileRent = 1;
    cfg.computeMaxInstances = 128;
    cfg.feeComputeSlotSec = 1;
    cfg.cesComputeChildBinary = ces::e2e::findBinary("cesluajitd");
    cfg.cesComputeWorkerBinary = ces::e2e::findBinary("cesluaworkerd");
    cfg.cesComputeUser = "";
    cfg.cesComputeWorkDir = (tempDir / "cescompute").string();

    if (customize) customize(cfg);

    server = std::make_unique<CesServer>(cfg);
    serverPort = server->start(0);
    BOOST_REQUIRE_GT(serverPort, 0);
    rpcPort = server->_rpcBoundPort();
    BOOST_REQUIRE_GT(rpcPort, 0);

    server->_brr(alice.getPublicKeyAsHash(),   500'000'000'000);
    server->_brr(visitor.getPublicKeyAsHash(), 500'000'000'000);
    BOOST_REQUIRE(server->_registerKeyName(alice.getPublicKeyAsHash(), "alice"));
    server->_drainLogic();
  }

  ~ScaleServer() {
    if (server) server->stop();
    boost::system::error_code ec;
    fs::remove_all(tempDir, ec);
  }

  void uploadFile(const KeyPair& who, const std::string& path,
                  const std::string& content, uint64_t deposit = 5'000'000) {
    CesFileClient fc;
    CES_REQUIRE_OK(fc.connect("127.0.0.1", rpcPort, who));
    uint64_t fb = 0, cost = 0;
    CES_REQUIRE_OK(fc.create(path, content.size(), /*price=*/0, deposit, fb, cost));
    ces::Bytes bytes(content.begin(), content.end());
    CES_REQUIRE_OK(fc.write(path, 0, bytes, fb));
    fc.disconnect();
  }
};

// RESOLVE gives `state` for the service.
bool waitState(CesComputeClient& cc, const std::string& target, ServiceRunState state) {
  return waitUntil([&] {
    CesComputeClient::ServiceResolveInfo ri;
    CES_REQUIRE_OK(cc.resolve(target, ri));
    return ri.state == static_cast<uint8_t>(state);
  });
}

// Every worker sent a new report, so it is done with the frames that it got before.
bool waitReports(ComputeHandler& h, uint64_t workers = 1) {
  return waitUntil([&h, n = h.testWorkerReports() + 2 * workers] {
    return h.testWorkerReports() >= n;
  });
}

// A program text that waits until the file `gate` is there.
std::string waitForFile(const std::string& gate) {
  return "while not ces.file_stat('" + gate + "') do end\n";
}

}  // namespace

BOOST_AUTO_TEST_SUITE(ComputeScalePhase2Tests)

BOOST_AUTO_TEST_CASE(MicroServicesUseZeroUdpPortsAndDedicatedUsesCesluajitd) {
  ScaleServer env([](CesConfig& cfg) {
    cfg.computeMaxInstances = 32;
    cfg.computeWorkerCount = 2;
    cfg.computePortCount = 4;
    cfg.computePortBase = findFreeUdpPortRange(4);
  });

  const std::string code = R"lua(
function on_l2call(memo)
  local cur = tonumber(ces.kv:get("n") or "0") + 1
  ces.kv:put("n", tostring(cur), 100000)
  return ces.self().path .. ":" .. tostring(cur) .. ":" .. tostring(ces.rpc_port())
end
ces.run()
)lua";
  env.uploadFile(env.alice, "/p/zero_port.lua", code);

  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));

  // Start 10 micro-tier services even though only 4 UDP ports exist!
  std::vector<uint64_t> microPids;
  for (int i = 0; i < 10; ++i) {
    CesComputeClient::ServiceCreateParams p;
    p.path = "m" + std::to_string(i) + "@alice";
    p.codePath = "/p/zero_port.lua";
    p.initialDeposit = 10'000'000;
    p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::WakeOnCall);
    p.tier = static_cast<uint8_t>(ServiceTier::Micro);
    p.autoStart = true;
    CesComputeClient::ServiceCreateResult r;
    CES_REQUIRE_OK(cc.serviceCreate(p, r));
    BOOST_REQUIRE_GT(r.pid, 0u);
    microPids.push_back(r.pid);
    BOOST_CHECK(env.server->computeHandler()->testInstanceOnWorker(r.pid));
    BOOST_CHECK_EQUAL(env.server->computeHandler()->testInstanceClientPort(r.pid), 0u);
    BOOST_CHECK_EQUAL(env.server->computeHandler()->testInstanceRpcPort(r.pid), 0u);
  }
  BOOST_CHECK_LE(env.server->computeHandler()->workerProcessCount(), 2u);

  for (int i = 0; i < 10; ++i) {
    ces::Bytes rep;
    CES_REQUIRE_OK(cc.callByName("m" + std::to_string(i) + "@alice", 0, {}, rep));
    std::string s(rep.begin(), rep.end());
    BOOST_CHECK(s.find("/m" + std::to_string(i) + ":1:0") != std::string::npos);
  }

  // Dedicated tier still spawns on cesluajitd and receives UDP ports.
  CesComputeClient::ServiceCreateParams dp;
  dp.path = "ded@alice";
  dp.codePath = "/p/zero_port.lua";
  dp.initialDeposit = 10'000'000;
  dp.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
  dp.tier = static_cast<uint8_t>(ServiceTier::Dedicated);
  dp.autoStart = true;
  CesComputeClient::ServiceCreateResult dr;
  CES_REQUIRE_OK(cc.serviceCreate(dp, dr));
  BOOST_REQUIRE_GT(dr.pid, 0u);
  BOOST_CHECK(!env.server->computeHandler()->testInstanceOnWorker(dr.pid));
  BOOST_CHECK_GT(env.server->computeHandler()->testInstanceClientPort(dr.pid), 0u);
  BOOST_CHECK_GT(env.server->computeHandler()->testInstanceRpcPort(dr.pid), 0u);

  // The monitoring snapshot gives the tier of each instance: a micro service
  // names its worker, and a dedicated one names none.
  size_t micro = 0, dedicated = 0;
  for (const auto& st : env.server->computeHandler()->snapshot()) {
    BOOST_CHECK(st.isService);
    if (st.pid == dr.pid) {
      ++dedicated;
      BOOST_CHECK(!st.isMicro);
      BOOST_CHECK_EQUAL(st.workerId, 0u);
    } else {
      ++micro;
      BOOST_CHECK(st.isMicro);
      BOOST_CHECK_GT(st.workerId, 0u);
    }
  }
  BOOST_CHECK_EQUAL(micro, 10u);
  BOOST_CHECK_EQUAL(dedicated, 1u);
  // The pool has a RAM budget in effect (here the automatic one).
  BOOST_CHECK_GT(env.server->computeHandler()->effectiveMemBudgetBytes(), 0u);

  cc.disconnect();
}

BOOST_AUTO_TEST_CASE(IdleAutoHibernationRunsOnSleepAndWakesFast) {
  ScaleServer env([](CesConfig& cfg) {
    cfg.computeMaxInstances = 16;
    cfg.computeWorkerCount = 1;
  });

  const std::string code = R"lua(
local pending = nil
function on_l2call(memo)
  if memo:sub(1, 4) == "set:" then
    pending = memo:sub(5)
    return "staged"
  end
  return ces.kv:get("flushed") or "none"
end
function on_sleep()
  if pending then
    ces.kv:put("flushed", pending, 100000)
  end
end
ces.run()
)lua";
  env.uploadFile(env.alice, "/p/sleeper.lua", code);

  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));

  CesComputeClient::ServiceCreateParams p;
  p.path = "nap@alice";
  p.codePath = "/p/sleeper.lua";
  p.initialDeposit = 20'000'000;
  p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::WakeOnCall);
  p.idleSleepS = 3600;
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult cr;
  CES_REQUIRE_OK(cc.serviceCreate(p, cr));
  BOOST_REQUIRE_GT(cr.pid, 0u);
  uint64_t pid1 = cr.pid;

  // Stage state in RAM only (NOT in KV yet — only on_sleep() writes it!).
  ces::Bytes rep;
  std::string setCmd = "set:saved_by_on_sleep";
  CES_REQUIRE_OK(cc.callByName("nap@alice", 0,
                               ces::Bytes(setCmd.begin(), setCmd.end()), rep));
  BOOST_CHECK_EQUAL(std::string(rep.begin(), rep.end()), "staged");

  // The timer of the idle check finds the idle service, and on_sleep() saves.
  env.server->computeHandler()->testSetIdleCheckEvery(std::chrono::milliseconds(10));
  env.server->computeHandler()->testMakeIdle(pid1, /*check=*/false);
  BOOST_REQUIRE(waitInstanceGone(*env.server, pid1));
  BOOST_CHECK(waitState(cc, "nap@alice", ServiceRunState::Hibernated));

  // Measure cold-wake latency into the already-warm cesluaworkerd shard!
  auto t0 = std::chrono::steady_clock::now();
  CES_REQUIRE_OK(cc.callByName("nap@alice", 0, {'g', 'e', 't'}, rep));
  auto wakeMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - t0)
                    .count();
  std::cout << "[BENCH] Hibernated micro-service cold wake + CALL_BY_NAME RTT: "
            << wakeMs << " ms\n";
  BOOST_CHECK_EQUAL(std::string(rep.begin(), rep.end()), "saved_by_on_sleep");
  BOOST_CHECK_LT(wakeMs, 250);

  CesComputeClient::ServiceResolveInfo ri2;
  CES_REQUIRE_OK(cc.resolve("nap@alice", ri2));
  BOOST_CHECK_EQUAL(ri2.state, static_cast<uint8_t>(ServiceRunState::Online));
  BOOST_CHECK_NE(ri2.pid, pid1);

  cc.disconnect();
}

BOOST_AUTO_TEST_CASE(PressureLruHibernationAndConvexL2MemBp) {
  ScaleServer env([](CesConfig& cfg) {
    cfg.computeMaxInstances = 16;
    cfg.computeWorkerCount = 1;
    // Tiny 1 MiB pool budget so the live worker RSS (> 2 MiB) exceeds 85% immediately.
    cfg.computeMemBudget = 1ULL * 1024 * 1024;
    cfg.feeDiscountEnabled = true;
  });

  const std::string code = R"lua(
function on_l2call() return "ok" end
ces.run()
)lua";
  env.uploadFile(env.alice, "/p/lru.lua", code);

  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));
  ComputeHandler* h = env.server->computeHandler();
  h->testSetWorkerTimes(std::chrono::milliseconds(10), std::chrono::seconds(5));

  for (int i = 0; i < 3; ++i) {
    CesComputeClient::ServiceCreateParams p;
    p.path = "lru" + std::to_string(i) + "@alice";
    p.codePath = "/p/lru.lua";
    p.initialDeposit = 20'000'000;
    p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::WakeOnCall);
    p.idleSleepS = 3600;  // far from idle expiry
    p.autoStart = true;
    CesComputeClient::ServiceCreateResult r;
    CES_REQUIRE_OK(cc.serviceCreate(p, r));
    BOOST_REQUIRE_GT(r.pid, 0u);
  }

  // Trigger a forced idle check + metrics tick: pool RSS > 1 MiB budget ->
  // l2memBp_ hits 10000 and idle WakeOnCall services are LRU-hibernated!
  BOOST_REQUIRE(waitReports(*h));
  h->testForceIdleCheck();
  env.server->runMetricsTickOnce();
  BOOST_CHECK_GE(env.server->getL2memBp(), 9000);

  const bool anyHibernated = waitState(cc, "lru0@alice", ServiceRunState::Hibernated);
  BOOST_CHECK_MESSAGE(anyHibernated, "oldest WakeOnCall service should be LRU-hibernated under >85% budget pressure");

  cc.disconnect();
}

BOOST_AUTO_TEST_CASE(OomBombAndCpuRunawayPreemptionContainToSingleIsolate) {
  ScaleServer env([](CesConfig& cfg) {
    cfg.computeMaxInstances = 16;
    cfg.computeWorkerCount = 1;       // pack ALL isolates into ONE worker process!
    cfg.computeMicroQuantumMs = 40;   // 40 ms hard CPU quantum
  });

  const std::string canaryCode = R"lua(
local mem_hits = 0
function on_l2call()
  mem_hits = mem_hits + 1
  return "alive:" .. tostring(mem_hits)
end
ces.run()
)lua";
  // Adversarial OOM bomb wrapped in pcall to verify pcall cannot swallow OOM.
  const std::string oomCode = R"lua(
function on_l2call()
  local t = {}
  while true do
    pcall(function()
      while true do
        t[#t + 1] = string.rep("A", 65536)
      end
    end)
  end
  return "unreachable"
end
ces.run()
)lua";
  // Adversarial CPU infinite loop wrapped in pcall to verify pcall cannot swallow preemption.
  const std::string spinCode = R"lua(
function on_l2call()
  while true do
    pcall(function()
      while true do end
    end)
  end
  return "unreachable"
end
ces.run()
)lua";

  env.uploadFile(env.alice, "/p/canary.lua", canaryCode);
  env.uploadFile(env.alice, "/p/oom.lua", oomCode);
  env.uploadFile(env.alice, "/p/spin.lua", spinCode);

  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));

  auto makeSvc = [&](const std::string& name, const std::string& codePath,
                     uint64_t memMax) -> uint64_t {
    CesComputeClient::ServiceCreateParams p;
    p.path = name;
    p.codePath = codePath;
    p.initialDeposit = 20'000'000;
    p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
    p.memMax = memMax;
    p.autoStart = true;
    CesComputeClient::ServiceCreateResult r;
    CES_REQUIRE_OK(cc.serviceCreate(p, r));
    BOOST_REQUIRE_GT(r.pid, 0u);
    BOOST_REQUIRE(env.server->computeHandler()->testInstanceOnWorker(r.pid));
    return r.pid;
  };

  uint64_t canaryPid = makeSvc("canary@alice", "/p/canary.lua", 2 * 1024 * 1024);
  uint64_t oomPid    = makeSvc("oom@alice",    "/p/oom.lua",    512 * 1024);
  uint64_t spinPid   = makeSvc("spin@alice",   "/p/spin.lua",   1 * 1024 * 1024);
  (void)oomPid;
  (void)spinPid;
  BOOST_REQUIRE_EQUAL(env.server->computeHandler()->workerProcessCount(), 1u);

  ces::Bytes rep;
  CES_REQUIRE_OK(cc.callByName("canary@alice", 0, {}, rep));
  BOOST_CHECK_EQUAL(std::string(rep.begin(), rep.end()), "alive:1");

  // 1. Trigger OOM bomb on the SAME worker process!
  ces::Bytes oomRep;
  (void)cc.callByName("oom@alice", 0, {}, oomRep);
  // oom@alice must be dead (Offline), worker still alive, canary untouched!
  const bool oomDead = waitState(cc, "oom@alice", ServiceRunState::Offline);
  BOOST_CHECK_MESSAGE(oomDead, "OOM-bomb isolate must be killed by isolate_alloc");
  BOOST_CHECK_EQUAL(env.server->computeHandler()->workerProcessCount(), 1u);
  BOOST_CHECK(env.server->computeHandler()->instanceExists(canaryPid));
  CES_REQUIRE_OK(cc.callByName("canary@alice", 0, {}, rep));
  BOOST_CHECK_EQUAL(std::string(rep.begin(), rep.end()), "alive:2");

  // 2. Trigger CPU infinite loop on the SAME worker process!
  auto tSpin0 = std::chrono::steady_clock::now();
  ces::Bytes spinRep;
  (void)cc.callByName("spin@alice", 0, {}, spinRep);
  auto spinElapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                           std::chrono::steady_clock::now() - tSpin0)
                           .count();
  BOOST_CHECK_LT(spinElapsedMs, 1000);
  const bool spinDead = waitState(cc, "spin@alice", ServiceRunState::Offline);
  BOOST_CHECK_MESSAGE(spinDead, "CPU-runaway isolate must be preempted and killed");
  BOOST_CHECK_EQUAL(env.server->computeHandler()->workerProcessCount(), 1u);

  // Canary on the EXACT SAME worker process stayed alive with intact RAM state!
  auto tCanary0 = std::chrono::steady_clock::now();
  CES_REQUIRE_OK(cc.callByName("canary@alice", 0, {}, rep));
  auto canaryMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                      std::chrono::steady_clock::now() - tCanary0)
                      .count();
  BOOST_CHECK_EQUAL(std::string(rep.begin(), rep.end()), "alive:3");
  BOOST_CHECK_LT(canaryMs, 100);

  cc.disconnect();
}

// More 64 KiB calls at the same time than the heap of an isolate can hold. The
// worker takes calls up to its ceiling and refuses the others with QUEUE_FULL.
// A refused call pays nothing, and the isolate and its sibling stay alive.
BOOST_AUTO_TEST_CASE(ABurstOfLargeCallsGetsBusyAndTheIsolateStays) {
  constexpr int kCallers = 128;
  constexpr uint64_t kTip = 1000;
  ScaleServer env([](CesConfig& cfg) {
    cfg.computeWorkerCount = 1;   // the burst and the sibling share one worker
  });
  // A large call holds its memo until "go", as a call that waits for I/O does.
  // So the memos are all there at the same time, at any speed of the network.
  // "held" gives the number of the calls that wait.
  env.uploadFile(env.alice, "/p/burst.lua", R"lua(
local gate, held = ces.chan(), 0
function on_l2call(memo)
  if memo == "held" then return tostring(held) end
  if memo == "go" then gate:close() elseif memo == "wait" then gate = ces.chan() end
  if #memo > 1000 then
    held = held + 1
    gate:recv(60000)
    held = held - 1
  end
  return tostring(#memo)
end
ces.run()
)lua");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));
  auto makeSvc = [&](const std::string& name) {
    CesComputeClient::ServiceCreateParams p;
    p.path = name;
    p.codePath = "/p/burst.lua";
    p.initialDeposit = 20'000'000;
    p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
    p.autoStart = true;
    CesComputeClient::ServiceCreateResult r;
    CES_REQUIRE_OK(cc.serviceCreate(p, r));
    BOOST_REQUIRE(env.server->computeHandler()->testInstanceOnWorker(r.pid));
    return r;
  };
  const auto target = makeSvc("burst@alice");
  const auto sibling = makeSvc("sibling@alice");
  BOOST_REQUIRE_EQUAL(env.server->computeHandler()->workerProcessCount(), 1u);

  minx::Hash prog{};
  std::memcpy(prog.data(), target.programPubkey.data(), 32);
  // Lua keeps equal strings one time, so each caller has a memo of its own.
  auto bigMemo = [](size_t caller) {
    ces::Bytes m(64 * 1024, 'm');
    std::memcpy(m.data(), &caller, sizeof caller);
    return m;
  };
  std::vector<std::unique_ptr<CesComputeClient>> callers;
  for (int i = 0; i < kCallers; ++i) {
    callers.push_back(std::make_unique<CesComputeClient>());
    CES_REQUIRE_OK(callers.back()->connect("127.0.0.1", env.rpcPort, env.visitor));
  }

  // The second round finds the room of the first round free again.
  for (int round = 0; round < 2; ++round) {
    BOOST_TEST_CONTEXT("round " << round) {
      ces::Bytes rep;
      CES_REQUIRE_OK(cc.callByName("burst@alice", 0, {'w', 'a', 'i', 't'}, rep));
      const int64_t before = env.server->_l2ProgramAccountBalanceSync(prog);
      std::atomic<int> served{0}, busy{0}, other{0};
      std::vector<std::thread> threads;
      for (size_t i = 0; i < callers.size(); ++i)
        threads.emplace_back([&, i] {
          ces::Bytes rep;
          const uint8_t rc = callers[i]->callByName("burst@alice", kTip, bigMemo(i), rep);
          if (rc == CES_OK && std::string(rep.begin(), rep.end()) == "65536") ++served;
          else if (rc == CES_ERROR_QUEUE_FULL) ++busy;
          else ++other;
        });
      // Each call waits with its memo or has its answer. The calls that wait fill
      // 512 KiB at most.
      constexpr int kHeld = 512 / 64;
      BOOST_CHECK(waitUntil([&] {
        const uint8_t rc = cc.callByName("burst@alice", 0, {'h', 'e', 'l', 'd'}, rep);
        const int held = rc == CES_OK ? std::atoi(std::string(rep.begin(), rep.end()).c_str()) : 0;
        BOOST_TEST_MESSAGE("held " << held << ", busy " << busy << ", other " << other);
        return held + served + busy + other >= kCallers;
      }));
      // The sibling answers during the burst, and a small call still fits.
      CES_CHECK_OK(cc.callByName("sibling@alice", 0, {'h', 'i'}, rep));
      BOOST_CHECK_EQUAL(std::string(rep.begin(), rep.end()), "2");
      CES_CHECK_OK(cc.callByName("burst@alice", 0, {'g', 'o'}, rep));
      for (auto& t : threads) t.join();
      BOOST_TEST_MESSAGE("served " << served << ", busy " << busy);
      BOOST_CHECK_GT(served.load(), 0);
      BOOST_CHECK_LE(served.load(), kHeld);
      BOOST_CHECK_EQUAL(served + busy, kCallers);
      BOOST_CHECK_EQUAL(other.load(), 0);
      // Only the served calls paid. The supervisor can take its bill meanwhile.
      const int64_t after = env.server->_l2ProgramAccountBalanceSync(prog);
      BOOST_CHECK_LE(after - before, int64_t(served.load() * kTip));
    }
  }

  // The same runs answer the next calls.
  ces::Bytes rep;
  CES_REQUIRE_OK(cc.callByName("burst@alice", 0, bigMemo(0), rep));
  BOOST_CHECK_EQUAL(std::string(rep.begin(), rep.end()), "65536");
  CesComputeClient::ServiceResolveInfo ri;
  CES_REQUIRE_OK(cc.resolve("burst@alice", ri));
  BOOST_CHECK_EQUAL(ri.pid, target.pid);
  CES_REQUIRE_OK(cc.resolve("sibling@alice", ri));
  BOOST_CHECK_EQUAL(ri.pid, sibling.pid);
  for (auto& c : callers) c->disconnect();
  cc.disconnect();
}

// Regression: tiny/empty yielding calls still charge fixed coroutine overhead
// and count active l2call_co entries, so a burst of empty calls returns
// QUEUE_FULL instead of spawning thousands of coroutines and OOM-killing.
BOOST_AUTO_TEST_CASE(ABurstOfEmptyYieldingCallsGetsBusyAndTheIsolateStays) {
  constexpr int kCallers = 96;
  constexpr uint64_t kTip = 500;
  ScaleServer env([](CesConfig& cfg) {
    cfg.computeWorkerCount = 1;
    cfg.computeMicroMemMax = 256u * 1024u;  // quarter cap = 64 KiB -> ~60 calls fit
  });
  // Gossip ends the calls that wait, because no more calls fit then.
  env.uploadFile(env.alice, "/p/tinyburst.lua", R"lua(
local gate = ces.chan()
function on_gossip()
  local old = gate
  gate = ces.chan()
  old:close()
end
function on_l2call(memo)
  if memo == "ping" then return "pong" end
  gate:recv(60000)
  return "ok"
end
ces.run()
)lua");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "tiny@alice";
  p.codePath = "/p/tinyburst.lua";
  p.initialDeposit = 20'000'000;
  p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult target;
  CES_REQUIRE_OK(cc.serviceCreate(p, target));
  BOOST_REQUIRE(env.server->computeHandler()->testInstanceOnWorker(target.pid));

  std::vector<std::unique_ptr<CesComputeClient>> callers;
  for (int i = 0; i < kCallers; ++i) {
    callers.push_back(std::make_unique<CesComputeClient>());
    CES_REQUIRE_OK(callers.back()->connect("127.0.0.1", env.rpcPort, env.visitor));
  }

  minx::Hash prog{};
  std::memcpy(prog.data(), target.programPubkey.data(), 32);

  for (int round = 0; round < 2; ++round) {
    BOOST_TEST_CONTEXT("round " << round) {
      const int64_t before = env.server->_l2ProgramAccountBalanceSync(prog);
      std::atomic<int> served{0}, busy{0}, other{0};
      std::vector<std::thread> threads;
      for (size_t i = 0; i < callers.size(); ++i)
        threads.emplace_back([&, i] {
          ces::Bytes r;
          const uint8_t rc = callers[i]->callByName("tiny@alice", kTip, {}, r);
          if (rc == CES_OK && std::string(r.begin(), r.end()) == "ok") ++served;
          else if (rc == CES_ERROR_QUEUE_FULL) ++busy;
          else ++other;
        });
      ComputeHandler* h = env.server->computeHandler();
      BOOST_CHECK(waitUntil([&] {
        return h->testRunningCalls(target.pid) + busy + other >= size_t(kCallers);
      }));
      runSync(env.server->_rpcTaskIOExecutor(), [&] {
        const minx::Hash key{};
        h->deliverGossip(key, key, key, nullptr, 0);
      });
      for (auto& t : threads) t.join();
      BOOST_TEST_MESSAGE("served " << served << ", busy " << busy);
      BOOST_CHECK_GT(served.load(), 0);
      BOOST_CHECK_GT(busy.load(), 0);
      BOOST_CHECK_EQUAL(served + busy, kCallers);
      BOOST_CHECK_EQUAL(other.load(), 0);
      const int64_t after = env.server->_l2ProgramAccountBalanceSync(prog);
      BOOST_CHECK_LE(after - before, int64_t(served.load() * kTip));
    }
  }

  // Isolate survived without OOM and still answers under the same pid.
  ces::Bytes rep;
  CES_REQUIRE_OK(cc.callByName("tiny@alice", 0, {'p', 'i', 'n', 'g'}, rep));
  BOOST_CHECK_EQUAL(std::string(rep.begin(), rep.end()), "pong");
  CesComputeClient::ServiceResolveInfo ri;
  CES_REQUIRE_OK(cc.resolve("tiny@alice", ri));
  BOOST_CHECK_EQUAL(ri.pid, target.pid);
  for (auto& c : callers) c->disconnect();
  cc.disconnect();
}

BOOST_AUTO_TEST_CASE(OneThousandConcurrentLiveScriptsOnOneNode) {
  constexpr int kTotalScripts = 1000;
  constexpr int kWorkers = 4;
  constexpr int kClientThreads = 8;

  ScaleServer env([](CesConfig& cfg) {
    cfg.computeMaxInstances = 1500;
    cfg.computeWorkerCount = kWorkers;
    cfg.computeMicroMemMax = 4ULL * 1024 * 1024;
    cfg.computeMicroQuantumMs = 50;
    cfg.computeTickIntervalMs = 60000;
    cfg.rpcRudpMaxChannelsPerPeer = 32;
  });

  // Realistic service script using ces.self(), ces.kv, in-memory state, and on_l2call.
  const std::string code = R"lua(
local local_hits = 0
local self_info = ces.self()
function on_l2call(memo)
  local_hits = local_hits + 1
  if memo == "kv" then
    local cur = tonumber(ces.kv:get("n") or "0") + 1
    ces.kv:put("n", tostring(cur), 100000)
    return self_info.path .. "|kv=" .. tostring(cur) .. "|mem=" .. tostring(local_hits)
  end
  return self_info.path .. "|mem=" .. tostring(local_hits)
end
ces.run()
)lua";
  env.uploadFile(env.alice, "/p/scale1k.lua", code);

  env.server->computeHandler()->testSetWorkerTimes(std::chrono::milliseconds(50),
                                                   std::chrono::seconds(5));

  // Spin up 1,000 concurrent live micro-tier services across 8 parallel client channels!
  auto tStart = std::chrono::steady_clock::now();
  std::atomic<int> failures{0};
  std::vector<std::thread> threads;
  threads.reserve(kClientThreads);
  for (int t = 0; t < kClientThreads; ++t) {
    threads.emplace_back([&, t]() {
      CesComputeClient cc;
      if (cc.connect("127.0.0.1", env.rpcPort, env.alice) != CES_OK) {
        failures.fetch_add(1000);
        return;
      }
      int lo = (t * kTotalScripts) / kClientThreads;
      int hi = ((t + 1) * kTotalScripts) / kClientThreads;
      for (int i = lo; i < hi; ++i) {
        CesComputeClient::ServiceCreateParams p;
        p.path = "s" + std::to_string(i) + "@alice";
        p.codePath = "/p/scale1k.lua";
        p.initialDeposit = 5'000'000;
        p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::WakeOnCall);
        p.tier = static_cast<uint8_t>(ServiceTier::Micro);
        p.autoStart = true;
        CesComputeClient::ServiceCreateResult r;
        if (cc.serviceCreate(p, r) != CES_OK || r.pid == 0) {
          failures.fetch_add(1);
        }
      }
      cc.disconnect();
    });
  }
  for (auto& th : threads) th.join();
  auto spawnMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                     std::chrono::steady_clock::now() - tStart)
                     .count();
  BOOST_REQUIRE_EQUAL(failures.load(), 0);

  // The worker reports have the RSS of all the scripts.
  BOOST_REQUIRE(waitReports(*env.server->computeHandler(), kWorkers));

  auto snap = env.server->computeHandler()->snapshot();
  uint32_t wCount = env.server->computeHandler()->workerProcessCount();
  uint64_t totalRss = env.server->computeHandler()->totalWorkerRssBytes();
  double rssMiB = static_cast<double>(totalRss) / (1024.0 * 1024.0);
  double kiBPerScript = static_cast<double>(totalRss) / (1024.0 * kTotalScripts);

  std::cout << "[BENCH 1K] Live scripts: " << snap.size()
            << " | Worker OS procs: " << wCount
            << " | Total worker RSS: " << rssMiB << " MiB"
            << " (" << kiBPerScript << " KiB/script)"
            << " | 1K create+start time: " << spawnMs << " ms\n";

  BOOST_CHECK_EQUAL(snap.size(), static_cast<size_t>(kTotalScripts));
  BOOST_CHECK_EQUAL(wCount, static_cast<uint32_t>(kWorkers));
  BOOST_CHECK_GT(totalRss, 0u);
  BOOST_CHECK_LT(totalRss, 250ULL * 1024 * 1024);  // Hard target: < 250 MiB for 1,000 live scripts!

  // Call a spread of services across all 4 workers and verify isolated KV + RAM state.
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));
  for (int idx : {0, 1, 250, 500, 750, 999}) {
    ces::Bytes rep;
    std::string target = "s" + std::to_string(idx) + "@alice";
    CES_REQUIRE_OK(cc.callByName(target, 0, {'k', 'v'}, rep));
    std::string s(rep.begin(), rep.end());
    BOOST_CHECK(s.find("/s" + std::to_string(idx) + "|kv=1|mem=1") != std::string::npos);
  }

  // Stop s500 -> Hibernated -> measure cold wake latency into a warm 250-script shard!
  bool wasRunning = false;
  CES_REQUIRE_OK(cc.serviceStop("s500@alice", wasRunning));
  BOOST_CHECK(wasRunning);

  auto tWake0 = std::chrono::steady_clock::now();
  ces::Bytes wrep;
  CES_REQUIRE_OK(cc.callByName("s500@alice", 0, {'k', 'v'}, wrep));
  auto wakeUs = std::chrono::duration_cast<std::chrono::microseconds>(
                    std::chrono::steady_clock::now() - tWake0)
                    .count();
  std::cout << "[BENCH 1K] Cold wake into 1,000-script node (CALL_BY_NAME RTT): "
            << (static_cast<double>(wakeUs) / 1000.0) << " ms\n";
  // Persistent KV incremented from 1 -> 2, while fresh RAM mem=1!
  std::string ws(wrep.begin(), wrep.end());
  BOOST_CHECK(ws.find("/s500|kv=2|mem=1") != std::string::npos);
  BOOST_CHECK_LT(wakeUs, 100'000);  // < 100 ms end-to-end RUDP + spawn + KV + reply

  // Detonate an OOM-bomb inside the live 1,000-script cluster: 999+ siblings survive!
  env.uploadFile(env.alice, "/p/oom1k.lua",
                 "function on_l2call() local t={} while true do t[#t+1]=string.rep('x',65536) end end\nces.run()\n");
  CesComputeClient::ServiceCreateParams bp;
  bp.path = "oom1k@alice";
  bp.codePath = "/p/oom1k.lua";
  bp.initialDeposit = 5'000'000;
  bp.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
  bp.memMax = 512 * 1024;
  bp.autoStart = true;
  CesComputeClient::ServiceCreateResult br;
  CES_REQUIRE_OK(cc.serviceCreate(bp, br));
  ces::Bytes brep;
  (void)cc.callByName("oom1k@alice", 0, {}, brep);

  BOOST_CHECK_EQUAL(env.server->computeHandler()->workerProcessCount(),
                    static_cast<uint32_t>(kWorkers));
  for (int idx : {0, 500, 999}) {
    ces::Bytes rep;
    CES_REQUIRE_OK(cc.callByName("s" + std::to_string(idx) + "@alice", 0, {}, rep));
    std::string s(rep.begin(), rep.end());
    BOOST_CHECK(s.find("/s" + std::to_string(idx) + "|mem=2") != std::string::npos);
  }

  // The dashboard's compute view of this node counts all live instances and
  // sends 200 rows of them. It runs last, after the timed parts of the test.
  {
    using namespace ces::testhttp;
    const size_t live = env.server->computeHandler()->snapshot().size();
    BOOST_REQUIRE_GE(live, static_cast<size_t>(kTotalScripts));
    boost::asio::io_context webIO;
    ces::WebAdmin web(webIO, *env.server);
    BOOST_REQUIRE(web.listen("127.0.0.1", 0));
    std::thread webThread([&] { webIO.run(); });
    const std::string view = httpReq(web.boundPort(), "GET", "/api/compute").body;
    web.stop();
    webIO.stop();
    webThread.join();
    BOOST_CHECK_EQUAL(jnum(view, "totalInstances"), static_cast<long long>(live));
    BOOST_CHECK(has(view, "\"truncated\":true"));
    BOOST_CHECK_EQUAL(jnum(view, "workerCount"), kWorkers);
    BOOST_CHECK_GT(jnum(view, "poolMemUsedBytes"), 0);
    BOOST_CHECK_GT(jnum(view, "memBudgetBytes"), 0);
    size_t rows = 0;
    for (size_t at = view.find("{\"pid\":"); at != std::string::npos;
         at = view.find("{\"pid\":", at + 1))
      ++rows;
    BOOST_CHECK_EQUAL(rows, 200u);
    BOOST_CHECK(has(view, "\"isMicro\":true"));
    BOOST_CHECK(!has(view, "\"isMicro\":false"));
    BOOST_CHECK_LT(view.size(), 64u * 1024);
  }

  cc.disconnect();
}

BOOST_AUTO_TEST_CASE(AuditSandboxHardeningRegression) {
  ScaleServer env([](CesConfig& cfg) {
    cfg.computeMaxInstances = 16;
    cfg.computeWorkerCount = 1;       // single shared shard to catch any crash/hang
    cfg.computeMicroQuantumMs = 40;
  });

  const std::string canaryCode = R"lua(
local n = 0
function on_l2call()
  n = n + 1
  return "ok:" .. tostring(n)
end
ces.run()
)lua";

  // Tests F1 (foreign coroutine cannot park/UAF), F2 (channel metatable locked),
  // F4 (rawget ignores _G __index trap), F5 (ReDoS rejected immediately).
  const std::string probeCode = R"lua(
local trap_hit = false
setmetatable(_G, {
  __index = function(_, k)
    if k == "on_gossip" or k == "on_sleep" then
      trap_hit = true
      while true do end
    end
    return nil
  end
})
function on_l2call(memo)
  if memo == "f1" then
    return "CORO=" .. tostring(coroutine)
  elseif memo == "f2" then
    local ch = ces.chan()
    local mt = getmetatable(ch)
    return "MT=" .. tostring(mt)
  elseif memo == "f5" then
    -- Classic ReDoS, 6-q 300B backtracking, unanchored %bxy, and .-%bxy must
    -- all be rejected immediately, while ISO timestamps & plain finds succeed!
    local ok1 = pcall(string.find, string.rep("a", 40), string.rep("a*", 40) .. "b")
    local ok2 = pcall(string.find, string.rep("a", 300), "a*a*a*a*a*a*b")
    local ok3 = pcall(string.find, string.rep("x", 262144), "%bxy")
    local ok4 = pcall(string.find, string.rep("x", 65536), ".-%bxy")
    local y, mo, d = string.match("2026-12-20 18:00:00", "(%d+)-(%d+)-(%d+) (%d+):(%d+):(%d+)")
    local pf = string.find(string.rep("x", 300000) .. "NEEDLE", "NEEDLE", 1, true)
    if ok1 or ok2 or ok3 or ok4 then return "UNEXPECTED_OK" end
    return "BLOCKED:" .. tostring(y) .. "-" .. tostring(mo) .. "-" .. tostring(d) .. ":" .. tostring(pf)
  elseif memo == "h3" then
    -- 150 concurrent ready coroutines must complete without false runaway kill!
    local done = 0
    local ch = ces.chan()
    for i = 1, 150 do
      ces.spawn(function()
        done = done + 1
        if done == 150 then ch:send("all150") end
      end)
    end
    local v = ch:recv(2000)
    return "H3=" .. tostring(v) .. ":" .. tostring(done)
  elseif memo == "f8" then
    ces.kv:put("k1", string.rep("Z", 16384), 100000)
    local rows = ces.kv:range("", "", 50000000)
    return "ROWS=" .. tostring(#rows)
  end
  return trap_hit and "TRAP_HIT" or "CLEAN"
end
ces.run()
)lua";

  // Tests F3 (infinite ces.spawn loop across resumes cannot hang shard).
  const std::string spawnBombCode = R"lua(
function on_l2call()
  local function f()
    ces.spawn(f)
  end
  ces.spawn(f)
  return "started"
end
ces.run()
)lua";

  env.uploadFile(env.alice, "/p/audit_canary.lua", canaryCode);
  env.uploadFile(env.alice, "/p/audit_probe.lua", probeCode);
  env.uploadFile(env.alice, "/p/audit_spawnbomb.lua", spawnBombCode);

  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));

  auto startSvc = [&](const std::string& name, const std::string& codePath) {
    CesComputeClient::ServiceCreateParams p;
    p.path = name;
    p.codePath = codePath;
    p.initialDeposit = 20'000'000;
    p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
    p.autoStart = true;
    CesComputeClient::ServiceCreateResult r;
    CES_REQUIRE_OK(cc.serviceCreate(p, r));
    BOOST_REQUIRE_GT(r.pid, 0u);
    return r.pid;
  };

  uint64_t canaryPid = startSvc("acanary@alice", "/p/audit_canary.lua");
  startSvc("aprobe@alice", "/p/audit_probe.lua");
  startSvc("abomb@alice", "/p/audit_spawnbomb.lua");
  BOOST_REQUIRE_EQUAL(env.server->computeHandler()->workerProcessCount(), 1u);

  auto callStr = [&](const std::string& target, const std::string& memo) {
    ces::Bytes rep;
    ces::Bytes m(memo.begin(), memo.end());
    CES_REQUIRE_OK(cc.callByName(target, 0, m, rep));
    return std::string(rep.begin(), rep.end());
  };

  // F1: raw coroutine library completely removed from sandbox (cannot bypass scheduler).
  BOOST_CHECK_EQUAL(callStr("aprobe@alice", "f1"), "CORO=nil");

  // F2: ces.chan() metatable is hidden (false).
  BOOST_CHECK_EQUAL(callStr("aprobe@alice", "f2"), "MT=false");

  // F5 + M5: ReDoS rejected immediately while ISO timestamps & >256KiB plain find work!
  auto tRe0 = std::chrono::steady_clock::now();
  std::string rF5 = callStr("aprobe@alice", "f5");
  auto reMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                  std::chrono::steady_clock::now() - tRe0)
                  .count();
  BOOST_CHECK_EQUAL(rF5, "BLOCKED:2026-12-20:300001");
  BOOST_CHECK_LT(reMs, 200);

  // H3: 150 concurrent ready coroutines succeed cleanly without false spin kill!
  BOOST_CHECK_EQUAL(callStr("aprobe@alice", "h3"), "H3=all150:150");

  // F8: oversized kv:range limit clamped safely to IPC frame ceiling.
  BOOST_CHECK_EQUAL(callStr("aprobe@alice", "f8"), "ROWS=1");

  // F4: _G __index trap never fired during host callbacks.
  BOOST_CHECK_EQUAL(callStr("aprobe@alice", "check"), "CLEAN");

  // F3: spawn-bomb isolate is preempted & killed without hanging the shard!
  ces::Bytes bombRep;
  (void)cc.callByName("abomb@alice", 0, {}, bombRep);
  const bool bombDead = waitState(cc, "abomb@alice", ServiceRunState::Offline);
  BOOST_CHECK_MESSAGE(bombDead, "spawn-bomb isolate must be killed by per-step CPU/spin guard");
  BOOST_CHECK_EQUAL(env.server->computeHandler()->workerProcessCount(), 1u);
  BOOST_CHECK(env.server->computeHandler()->instanceExists(canaryPid));
  BOOST_CHECK_EQUAL(callStr("acanary@alice", ""), "ok:1");

  cc.disconnect();
}

// The bill of a tick counts the CPU of the full time since the last tick, and
// not only the last report of the worker.
BOOST_AUTO_TEST_CASE(ATickBillsTheCpuThatWasUsedBeforeTheLastReport) {
  ScaleServer env([](CesConfig& cfg) {
    cfg.computeMaxInstances = 4;
    cfg.computeWorkerCount = 1;
    cfg.feeComputeCpuSec = 1'000'000'000;   // 1 raw for each nanosecond
    cfg.feeComputeRssByteDay = 1;
  });
  env.uploadFile(env.alice, "/p/burn.lua", R"lua(
function on_l2call()
  local x = 0
  for slice = 1, 20 do
    for i = 1, 500000 do x = x + i end
    ces.sleep(5)
  end
  return "done"
end
ces.run()
)lua");

  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));
  CesComputeClient::ServiceCreateParams p;
  env.server->computeHandler()->testSetWorkerTimes(std::chrono::milliseconds(20),
                                                   std::chrono::seconds(5));
  p.path = "burn@alice";
  p.codePath = "/p/burn.lua";
  p.initialDeposit = 50'000'000'000;
  p.idleSleepS = 3600;
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult r;
  CES_REQUIRE_OK(cc.serviceCreate(p, r));
  BOOST_REQUIRE(env.server->computeHandler()->testInstanceOnWorker(r.pid));

  // Bill the start, so the next tick has the CPU of the call only.
  env.server->computeHandler()->testForceTick();
  ces::Bytes rep;
  CES_REQUIRE_OK(cc.callByName("burn@alice", 0, {}, rep));
  // The last report says that the program is idle.
  BOOST_REQUIRE(waitReports(*env.server->computeHandler()));
  CesComputeClient::InstanceInfo info;
  BOOST_REQUIRE(waitUntil([&] {
    CES_REQUIRE_OK(cc.stat(r.pid, info));
    return info.cpuBasisPoints == 0;
  }));

  minx::Hash wallet{};
  std::memcpy(wallet.data(), r.programPubkey.data(), 32);
  const int64_t before = env.server->_l2ProgramAccountBalanceSync(wallet);
  env.server->computeHandler()->testForceTick();
  const int64_t after = env.server->_l2ProgramAccountBalanceSync(wallet);
  // 10 million steps of the interpreter take far more than 5 ms.
  BOOST_CHECK_GE(before - after, 5'000'000);
  cc.disconnect();
}

// The bill of a tick counts the memory of the full time since the last tick, and
// not only the last report of the worker.
BOOST_AUTO_TEST_CASE(ATickBillsTheMemoryThatWasFreedBeforeTheLastReport) {
  ScaleServer env([](CesConfig& cfg) {
    cfg.computeMaxInstances = 4;
    cfg.computeWorkerCount = 1;
    cfg.computeMicroQuantumMs = 1000;   // a slow test machine
    cfg.feeComputeCpuSec = 0;
    cfg.feeComputeRssByteDay = 864'000;   // 1 MB costs 10 raw in a microsecond
  });
  env.uploadFile(env.alice, "/p/hold.lua", R"lua(
local keep
function on_l2call(memo)
  keep = nil
  if memo == "fill" then
    keep = {}
    for i = 1, 40 do keep[i] = string.rep(string.char(64 + i), 100000) end
  else
    -- Enough short strings for some full cycles of the collector.
    for i = 1, 100 do local s = string.rep("x" .. i, 30000) end
  end
end
ces.run()
)lua");

  ComputeHandler* h = env.server->computeHandler();
  h->testSetWorkerTimes(std::chrono::milliseconds(50), std::chrono::seconds(5));
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "hold@alice";
  p.codePath = "/p/hold.lua";
  p.initialDeposit = 50'000'000'000;
  p.idleSleepS = 3600;
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult r;
  CES_REQUIRE_OK(cc.serviceCreate(p, r));
  BOOST_REQUIRE(h->testInstanceOnWorker(r.pid));

  auto ask = [&](const std::string& memo) {
    ces::Bytes rep;
    CES_REQUIRE_OK(cc.callByName(p.path, 0, ces::Bytes(memo.begin(), memo.end()), rep));
  };
  auto memory = [&] {
    CesComputeClient::InstanceInfo info;
    CES_REQUIRE_OK(cc.stat(r.pid, info));
    return info.rssBytes;
  };
  minx::Hash wallet{};
  std::memcpy(wallet.data(), r.programPubkey.data(), 32);

  h->testForceTick();   // bills the start
  const int64_t before = env.server->_l2ProgramAccountBalanceSync(wallet);
  ask("fill");
  BOOST_REQUIRE(waitUntil([&] { return memory() >= 4'000'000; }));
  for (int i = 0; i < 5; ++i) BOOST_REQUIRE(waitReports(*h));   // ten reports, 500 ms
  ask("drop");
  BOOST_REQUIRE(waitUntil([&] { return memory() < 1'000'000; }));
  h->testForceTick();
  // 4 MB for half of that time.
  BOOST_CHECK_GE(before - env.server->_l2ProgramAccountBalanceSync(wallet), 10'000'000);
  cc.disconnect();
}

// The collector does not free a channel that only its waiting task holds, so
// the wait ends at its time.
BOOST_AUTO_TEST_CASE(AWaitOnAChannelThatNobodyElseHoldsEnds) {
  ScaleServer env([](CesConfig& cfg) { cfg.computeWorkerCount = 1; });
  env.uploadFile(env.alice, "/p/waiter.lua", R"lua(
function on_l2call(memo)
  if memo == "wait" then
    local v, e = ces.chan():recv(300)
    return tostring(v) .. ":" .. tostring(e)
  end
  local n = 0                               -- some full cycles of the collector
  for i = 1, 20000 do local t = {i}; n = n + #t end
  return tostring(n)
end
ces.run()
)lua");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "waiter@alice";
  p.codePath = "/p/waiter.lua";
  p.initialDeposit = 20'000'000;
  p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult r;
  CES_REQUIRE_OK(cc.serviceCreate(p, r));

  std::atomic<bool> ended{false};
  std::string got;
  std::thread caller([&] {
    CesComputeClient c;
    if (c.connect("127.0.0.1", env.rpcPort, env.visitor) == CES_OK) {
      ces::Bytes rep;
      if (c.callByName("waiter@alice", 0, {'w', 'a', 'i', 't'}, rep) == CES_OK)
        got.assign(rep.begin(), rep.end());
      c.disconnect();
    }
    ended = true;
  });
  BOOST_REQUIRE(waitUntil([&] {
    return env.server->computeHandler()->testRunningCalls(r.pid) == 1;
  }));
  ces::Bytes rep;
  for (int i = 0; i < 3; ++i) CES_CHECK_OK(cc.callByName("waiter@alice", 0, {}, rep));
  BOOST_CHECK(waitUntil([&] { return ended.load(); }, std::chrono::seconds(5)));
  bool wasRunning = false;
  CES_CHECK_OK(cc.serviceStop("waiter@alice", wasRunning));   // ends a call that hangs
  caller.join();
  BOOST_CHECK_EQUAL(got, "nil:timeout");
  cc.disconnect();
}

// The reply of a host call that could not wait does not land in a later call.
BOOST_AUTO_TEST_CASE(AHostCallInACallbackDoesNotAnswerTheNextCall) {
  ScaleServer env([](CesConfig& cfg) { cfg.computeWorkerCount = 1; });
  env.uploadFile(env.alice, "/p/callback.lua", R"lua(
function on_l2call()
  pcall(string.gsub, "ab", ".", function() return #ces.random_bytes(1) end)
  local a = ces.account_read(string.rep("\0", 32))
  return type(a)
end
ces.run()
)lua");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "callback@alice";
  p.codePath = "/p/callback.lua";
  p.initialDeposit = 20'000'000;
  p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult r;
  CES_REQUIRE_OK(cc.serviceCreate(p, r));
  ces::Bytes rep;
  CES_REQUIRE_OK(cc.callByName("callback@alice", 0, {}, rep));
  BOOST_CHECK_EQUAL(std::string(rep.begin(), rep.end()), "table");
  cc.disconnect();
}

// The rpc thread is busy for longer than the limit of the watchdog, as in the
// daily kv sweep. The reports of the workers wait meanwhile. No worker dies.
BOOST_AUTO_TEST_CASE(ABusyServerThreadDoesNotEndTheWorkers) {
  ScaleServer env([](CesConfig& cfg) {
    cfg.computeMaxInstances = 4;
    cfg.computeWorkerCount = 1;
  });
  env.uploadFile(env.alice, "/p/calm.lua",
                 "function on_l2call() return 'ok' end\nces.run()\n");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));
  ComputeHandler* h = env.server->computeHandler();
  h->testSetWorkerTimes(std::chrono::milliseconds(10), std::chrono::seconds(5));
  h->testSetIdleCheckEvery(std::chrono::milliseconds(10));
  CesComputeClient::ServiceCreateParams p;
  p.path = "calm@alice";
  p.codePath = "/p/calm.lua";
  p.initialDeposit = 20'000'000;
  p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult cr;
  CES_REQUIRE_OK(cc.serviceCreate(p, cr));

  auto ex = env.server->_rpcTaskIOExecutor();
  BOOST_REQUIRE(h->testInstanceOnWorker(cr.pid));
  // The busy time is the case. The check comes right behind it, before the reports are read.
  boost::asio::post(ex, [h] {
    h->testSetWorkerStatsTimeout(std::chrono::milliseconds(20));
    std::this_thread::sleep_for(std::chrono::milliseconds(40));
  });
  h->testForceIdleCheck();
  runSync(ex, [&] { h->testSetWorkerStatsTimeout(std::chrono::seconds(10)); });

  BOOST_CHECK(runSync(ex, [&] { return h->instanceExists(cr.pid); }));
  BOOST_CHECK_EQUAL(h->workerProcessCount(), 1u);
  ces::Bytes rep;
  CES_CHECK_OK(cc.callByName("calm@alice", 0, {}, rep));
  cc.disconnect();
}

// Programs that use all their CPU at the top start in a row. The worker still
// sends its reports, so the watchdog keeps it, and the other service stays.
BOOST_AUTO_TEST_CASE(ARowOfSlowStartsDoesNotEndTheWorker) {
  constexpr int kSpins = 10;
  ScaleServer env([](CesConfig& cfg) {
    cfg.computeMaxInstances = 32;
    cfg.computeWorkerCount = 1;
    cfg.computeMicroQuantumMs = 20;   // the top of a program can take 80 ms
  });
  env.uploadFile(env.alice, "/p/calm.lua",
                 "function on_l2call() return 'ok' end\nces.run()\n");
  env.uploadFile(env.alice, "/p/spin.lua", "while true do end\n");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));
  ComputeHandler* h = env.server->computeHandler();
  h->testSetWorkerTimes(std::chrono::milliseconds(10), std::chrono::seconds(5));
  h->testSetIdleCheckEvery(std::chrono::milliseconds(50));
  auto make = [&](const std::string& name, const std::string& code, bool start) {
    CesComputeClient::ServiceCreateParams p;
    p.path = name;
    p.codePath = code;
    p.initialDeposit = 20'000'000;
    p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
    p.autoStart = start;
    CesComputeClient::ServiceCreateResult r;
    CES_REQUIRE_OK(cc.serviceCreate(p, r));
    return r.pid;
  };
  const uint64_t calm = make("calm@alice", "/p/calm.lua", true);
  std::vector<std::string> spins;
  for (int i = 0; i < kSpins; ++i) {
    make("spin" + std::to_string(i) + "@alice", "/p/spin.lua", false);
    spins.push_back("/h/" + env.alice.getPublicKeyHexStr() + "/spin" + std::to_string(i));
  }

  auto ex = env.server->_rpcTaskIOExecutor();
  BOOST_REQUIRE(h->testInstanceOnWorker(calm));
  auto ended = std::make_shared<std::atomic<int>>(0);
  // One task, so all the starts are in the socket before the worker is done with
  // the first one.
  runSync(ex, [&] {
    h->testSetWorkerStatsTimeout(std::chrono::milliseconds(400));
    for (const auto& path : spins)
      h->ensureServiceRunning(path, /*autoWake=*/false,
                              [ended](uint8_t, uint64_t) { ++*ended; });
  });
  BOOST_REQUIRE(waitUntil([&] { return *ended == kSpins; }));
  h->testForceIdleCheck();

  BOOST_CHECK(runSync(ex, [&] { return h->instanceExists(calm); }));
  BOOST_CHECK_EQUAL(h->workerProcessCount(), 1u);
  ces::Bytes rep;
  CES_CHECK_OK(cc.callByName("calm@alice", 0, {}, rep));
  cc.disconnect();
}

// The replies of the server wait outside the heap of an isolate. A program whose
// timers fill each turn of the loop still takes them, so they do not pile up in
// the memory of the worker.
BOOST_AUTO_TEST_CASE(RepliesDoNotPileUpInTheWorker) {
  ScaleServer env([](CesConfig& cfg) { cfg.computeWorkerCount = 1; });
  env.uploadFile(env.alice, "/p/greedy.lua", R"lua(
local got, timers, all = 0, {}, ces.chan()
function on_l2call(memo)
  if memo == "all" then return tostring(all:recv(600000)) end
  ces.kv:put("k", string.rep("x", 1048576), 1000)
  for _ = 1, 150 do
    ces.spawn(function()
      if #(ces.kv:get("k") or "") == 1048576 then got = got + 1 end
      if got == 150 then
        for _, t in ipairs(timers) do ces.cancel(t) end
        all:send(got)
      end
    end)
  end
  -- The last task, so all the requests are out when the timers start.
  ces.spawn(function()
    for i = 1, 64 do
      timers[i] = ces.every(1, function()
        local t = ces.now()
        while ces.now() - t < 100 do end
      end)
    end
  end)
  return "started"
end
ces.run()
)lua");
  CesComputeClient cc, asker;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));
  CES_REQUIRE_OK(asker.connect("127.0.0.1", env.rpcPort, env.visitor));
  env.server->computeHandler()->testSetWorkerTimes(std::chrono::milliseconds(20),
                                                   std::chrono::seconds(5));
  CesComputeClient::ServiceCreateParams p;
  p.path = "greedy@alice";
  p.codePath = "/p/greedy.lua";
  p.initialDeposit = 1'000'000'000;
  p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult r;
  CES_REQUIRE_OK(cc.serviceCreate(p, r));
  BOOST_REQUIRE(env.server->computeHandler()->testInstanceOnWorker(r.pid));

  ces::Bytes rep;
  CES_REQUIRE_OK(cc.callByName("greedy@alice", 0, {'g', 'o'}, rep));
  BOOST_REQUIRE_EQUAL(std::string(rep.begin(), rep.end()), "started");
  auto all = std::async(std::launch::async, [&] {
    ces::Bytes r;
    asker.callByName("greedy@alice", 0, {'a', 'l', 'l'}, r);
    return std::string(r.begin(), r.end());
  });
  uint64_t peak = 0;
  if (!waitUntil([&] {
        peak = std::max(peak, env.server->computeHandler()->totalWorkerRssBytes());
        return all.wait_for(std::chrono::seconds(0)) == std::future_status::ready;
      }))
    asker.cancel();
  BOOST_CHECK_EQUAL(all.get(), "150");
  BOOST_CHECK_LT(peak, 80ull * 1024 * 1024);
  cc.disconnect();
}

// A pattern is refused for the time that it takes on this text, not for its
// form. So a normal pattern reads a long memo and the head of a web request.
BOOST_AUTO_TEST_CASE(NormalPatternsReadLongTexts) {
  ScaleServer env([](CesConfig& cfg) { cfg.computeWorkerCount = 1; });
  env.uploadFile(env.alice, "/p/patterns.lua", R"lua(
function on_l2call(memo)
  local board, name, text = memo:match("^post (%S+) (%S+) (.+)$")
  if board then return board .. ":" .. name .. ":" .. #text end
  if memo:sub(1, 4) == "GET " then
    local method, path = memo:match("^(%S+)%s+(%S+)")
    local len = memo:match("[Cc]ontent%-[Ll]ength:%s*(%d+)")
    return method .. ":" .. path .. ":" .. tostring(len)
  end
  if memo == "log" then
    local line = '10.0.0.1 - ana [22/Dec/2026] "GET / HTTP/1.1" 200 512'
    return table.concat({line:match('^(%S+) (%S+) (%S+) %[(.-)%] "(.-)" (%d+) (%d+)$')}, "|")
  end
  -- A pattern that is slow on its text is still refused, and soon.
  local ok, err = pcall(string.find, string.rep("a", 300), "a*a*a*a*a*a*b")
  return tostring(ok) .. ":" .. tostring(err):match("takes too long")
end
ces.run()
)lua");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "patterns@alice";
  p.codePath = "/p/patterns.lua";
  p.initialDeposit = 20'000'000;
  p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult r;
  CES_REQUIRE_OK(cc.serviceCreate(p, r));
  auto ask = [&](const std::string& memo) {
    ces::Bytes rep;
    CES_REQUIRE_OK(cc.callByName("patterns@alice", 0,
                                 ces::Bytes(memo.begin(), memo.end()), rep));
    return std::string(rep.begin(), rep.end());
  };
  BOOST_CHECK_EQUAL(ask("post news ana " + std::string(60000, 'x')), "news:ana:60000");
  BOOST_CHECK_EQUAL(
      ask("GET /blog HTTP/1.1\r\nHost: ces.example.org\r\nAccept: " + std::string(300, 'a') +
          "\r\nConnection: close"),
      "GET:/blog:nil");
  BOOST_CHECK_EQUAL(ask("log"), "10.0.0.1|-|ana|22/Dec/2026|GET / HTTP/1.1|200|512");
  BOOST_CHECK_EQUAL(ask("slow"), "false:takes too long");
  CesComputeClient::ServiceResolveInfo ri;
  CES_REQUIRE_OK(cc.resolve("patterns@alice", ri));
  BOOST_CHECK_EQUAL(ri.pid, r.pid);
  cc.disconnect();
}

// A library call of one isolate that would run for a long time in C does not
// stop the other isolates of its worker.
BOOST_AUTO_TEST_CASE(ALongLibraryCallDoesNotStopTheWorker) {
  ScaleServer env([](CesConfig& cfg) {
    cfg.computeMaxInstances = 16;
    cfg.computeWorkerCount = 1;   // both services share one worker
  });
  env.uploadFile(env.alice, "/p/calm.lua",
                 "function on_l2call() return 'ok' end\nces.run()\n");
  env.uploadFile(env.alice, "/p/long.lua", R"lua(
function on_l2call(memo)
  if memo == "find" then
    local s = string.rep("a", 2 * 1024 * 1024)
    local p = string.rep("a", 1024 * 1024) .. "b"
    return tostring(s:find(p, 1, true))
  elseif memo == "insert" then
    for _ = 1, 20 do table.insert({}, -2147483648, 1) end
  elseif memo == "loop" then
    local s, p = string.rep("a", 65536), string.rep("a", 254) .. "%d"
    while true do s:find(p) end
  elseif memo == "number" then
    local s = string.rep("0", 2 * 1024 * 1024)
    for _ = 1, 1e9 do local x = s + 0 end
  elseif memo == "sort" then
    local s = string.rep("a", 1024 * 1024)
    local x, y, t = s .. "x", s .. "y", {}
    for i = 1, 4096 do t[i] = i % 2 == 0 and x or y end
    table.sort(t)
  elseif memo == "optional" then
    -- Each `?` gives two ways.
    string.rep("a", 2000):find(".-" .. string.rep("[bcdefghijklmnopqrstuvwxyz_a]?", 8) .. "b")
  elseif memo == "caret" then
    -- In gmatch a `^` at the start is a plain character.
    for _ in string.rep("^", 65536):gmatch("^*b") do end
  end
  local t = {1, 2}
  table.insert(t, 3)
  table.insert(t, 1, 0)
  local a, b = ("abcabc"):find("ca", -5, true)
  return table.concat(t, ",") .. ":" .. a .. ":" .. b .. ":" ..
         tostring(("abc"):find("", 10, true))
end
ces.run()
)lua");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));
  auto makeSvc = [&](const std::string& name, const std::string& code,
                     ServiceWakePolicy wake) {
    CesComputeClient::ServiceCreateParams p;
    p.path = name;
    p.codePath = code;
    p.initialDeposit = 20'000'000;
    p.wakePolicy = static_cast<uint8_t>(wake);
    p.autoStart = true;
    CesComputeClient::ServiceCreateResult r;
    CES_REQUIRE_OK(cc.serviceCreate(p, r));
    BOOST_REQUIRE(env.server->computeHandler()->testInstanceOnWorker(r.pid));
    return r.pid;
  };
  const uint64_t calmPid = makeSvc("calm@alice", "/p/calm.lua", ServiceWakePolicy::Manual);
  makeSvc("long@alice", "/p/long.lua", ServiceWakePolicy::WakeOnCall);

  ces::Bytes rep;
  CES_REQUIRE_OK(cc.callByName("long@alice", 0, {}, rep));
  BOOST_CHECK_EQUAL(std::string(rep.begin(), rep.end()), "0,1,2,3:3:4:4");

  for (const std::string memo :
       {"find", "insert", "loop", "number", "sort", "optional", "caret"}) {
    BOOST_TEST_CONTEXT(memo) {
      std::atomic<bool> ended{false};
      std::thread caller([&] {
        CesComputeClient c;
        if (c.connect("127.0.0.1", env.rpcPort, env.visitor) == CES_OK) {
          ces::Bytes r;
          (void)c.callByName("long@alice", 0, ces::Bytes(memo.begin(), memo.end()), r);
          c.disconnect();
        }
        ended = true;
      });
      // The worker has the start of the long call before the call of the other one.
      BOOST_CHECK(waitUntil([&] {
        CesComputeClient::ServiceResolveInfo ri;
        CES_CHECK_OK(cc.resolve("long@alice", ri));
        return ended || env.server->computeHandler()->testRunningCalls(ri.pid) == 1;
      }));
      const auto t0 = std::chrono::steady_clock::now();
      const uint8_t rc = cc.callByName("calm@alice", 0, {}, rep);
      const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::steady_clock::now() - t0).count();
      caller.join();
      CES_REQUIRE_OK(rc);
      BOOST_CHECK_LT(ms, 2000);
      BOOST_CHECK(env.server->computeHandler()->instanceExists(calmPid));
    }
  }
  cc.disconnect();
}

// A micro service can sort a long list, with and without a comparison.
BOOST_AUTO_TEST_CASE(ALongListIsSorted) {
  ScaleServer env([](CesConfig& cfg) {
    cfg.computeWorkerCount = 1;
    cfg.computeMicroQuantumMs = 200;   // a slow test machine
  });
  env.uploadFile(env.alice, "/p/sort.lua", R"lua(
local function list(n)
  local t, x = {}, 12345
  for i = 1, n do
    x = (x * 16807) % 2147483647
    t[i] = x
  end
  return t
end
function on_l2call(memo)
  local n = tonumber(memo)
  local up, down = list(n), list(n)
  table.sort(up)
  table.sort(down, function(a, b) return a > b end)
  for i = 1, n do
    if i > 1 and up[i - 1] > up[i] then return "not sorted at " .. i end
    if up[i] ~= down[n + 1 - i] then return "lists differ at " .. i end
  end
  return "sorted " .. #up
end
ces.run()
)lua");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "sort@alice";
  p.codePath = "/p/sort.lua";
  p.initialDeposit = 20'000'000;
  p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult r;
  CES_REQUIRE_OK(cc.serviceCreate(p, r));
  for (const std::string n : {"4097", "5000", "4096", "2"}) {
    ces::Bytes rep;
    CES_REQUIRE_OK(cc.callByName("sort@alice", 0, ces::Bytes(n.begin(), n.end()), rep));
    BOOST_CHECK_EQUAL(std::string(rep.begin(), rep.end()), "sorted " + n);
  }
  cc.disconnect();
}

// A number that on_l2call returns is the reply, in the text that Lua gives it.
BOOST_AUTO_TEST_CASE(ANumberReplyHasTheTextOfLua) {
  ScaleServer env([](CesConfig& cfg) { cfg.computeWorkerCount = 1; });
  env.uploadFile(env.alice, "/p/number.lua",
                 "function on_l2call(memo) return tonumber(memo) end\nces.run()\n");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "number@alice";
  p.codePath = "/p/number.lua";
  p.initialDeposit = 20'000'000;
  p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult r;
  CES_REQUIRE_OK(cc.serviceCreate(p, r));
  const std::pair<std::string, std::string> cases[] = {
      {"42", "42"}, {"-7", "-7"}, {"1500000", "1500000"}, {"0.5", "0.5"},
      {"0.0000001", "1e-07"}, {"1795000000000000", "1.795e+15"}, {"none", ""}};
  for (const auto& [memo, want] : cases) {
    ces::Bytes rep;
    CES_REQUIRE_OK(cc.callByName("number@alice", 0,
                                 ces::Bytes(memo.begin(), memo.end()), rep));
    BOOST_CHECK_EQUAL(std::string(rep.begin(), rep.end()), want);
  }
  cc.disconnect();
}

// The limit of the channels counts the ones in use, not the ones that wait for
// the collector.
BOOST_AUTO_TEST_CASE(ShortLivedChannelsDoNotFillTheLimit) {
  ScaleServer env([](CesConfig& cfg) { cfg.computeWorkerCount = 1; });
  env.uploadFile(env.alice, "/p/chans.lua", R"lua(
function on_l2call(memo)
  if memo == "keep" then
    local keep = {}
    local ok = pcall(function() for i = 1, 65 do keep[i] = ces.chan() end end)
    return tostring(ok) .. ":" .. #keep
  end
  local sum = 0
  for i = 1, 500 do
    local ch = ces.chan()
    ch:send(i)
    sum = sum + ch:recv()
  end
  return tostring(sum)
end
ces.run()
)lua");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "chans@alice";
  p.codePath = "/p/chans.lua";
  p.initialDeposit = 20'000'000;
  p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult r;
  CES_REQUIRE_OK(cc.serviceCreate(p, r));
  ces::Bytes rep;
  CES_REQUIRE_OK(cc.callByName("chans@alice", 0, {}, rep));
  BOOST_CHECK_EQUAL(std::string(rep.begin(), rep.end()), "125250");
  // The limit stays for channels that are in use.
  CES_REQUIRE_OK(cc.callByName("chans@alice", 0, {'k', 'e', 'e', 'p'}, rep));
  BOOST_CHECK_EQUAL(std::string(rep.begin(), rep.end()), "false:64");
  cc.disconnect();
}

// A channel keeps each value that a task sends, in order.
BOOST_AUTO_TEST_CASE(AChannelKeepsAllValues) {
  ScaleServer env([](CesConfig& cfg) { cfg.computeWorkerCount = 1; });
  env.uploadFile(env.alice, "/p/queue.lua", R"lua(
function on_l2call()
  local ch, sent = ces.chan(), true
  for i = 1, 5000 do sent = ch:send(i) and sent end
  local n, sum = 0, 0
  while true do
    local v = ch:recv(0)
    if v == nil then break end
    n, sum = n + 1, sum + v
  end
  return n .. ":" .. sum .. ":" .. tostring(sent)
end
ces.run()
)lua");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "queue@alice";
  p.codePath = "/p/queue.lua";
  p.initialDeposit = 20'000'000;
  p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult r;
  CES_REQUIRE_OK(cc.serviceCreate(p, r));
  ces::Bytes rep;
  CES_REQUIRE_OK(cc.callByName("queue@alice", 0, {}, rep));
  BOOST_CHECK_EQUAL(std::string(rep.begin(), rep.end()), "5000:12502500:true");
  cc.disconnect();
}

// Two tasks can pass many values to each other in one go.
BOOST_AUTO_TEST_CASE(TwoTasksCanTalkForLong) {
  ScaleServer env([](CesConfig& cfg) { cfg.computeWorkerCount = 1; });
  env.uploadFile(env.alice, "/p/talk.lua", R"lua(
local ask, tell = ces.chan(), ces.chan()
ces.spawn(function()
  while true do
    local id = ask:recv(60000)
    if id then tell:send(id * 2) end
  end
end)
function on_l2call()
  local sum = 0
  for id = 1, 5000 do ask:send(id); sum = sum + tell:recv() end
  return tostring(sum)
end
ces.run()
)lua");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "talk@alice";
  p.codePath = "/p/talk.lua";
  p.initialDeposit = 20'000'000;
  p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult r;
  CES_REQUIRE_OK(cc.serviceCreate(p, r));
  ces::Bytes rep;
  CES_REQUIRE_OK(cc.callByName("talk@alice", 0, {}, rep));
  BOOST_CHECK_EQUAL(std::string(rep.begin(), rep.end()), "25005000");
  cc.disconnect();
}

// A micro service can read much more than its memory, one piece at a time.
BOOST_AUTO_TEST_CASE(ManyLargePiecesFitInASmallHeap) {
  ScaleServer env([](CesConfig& cfg) {
    cfg.computeWorkerCount = 1;
    cfg.computeMicroQuantumMs = 1000;   // a slow test machine
  });
  // No two places of the file have the same bytes: equal strings are one object.
  std::string data(1024 * 1024, '\0');
  uint32_t x = 1;
  for (char& c : data) { x = x * 1664525u + 1013904223u; c = static_cast<char>(x >> 24); }
  env.uploadFile(env.alice, "/p/data.bin", data);
  env.uploadFile(env.alice, "/p/pieces.lua", R"lua(
function on_l2call(memo)
  if memo == "read" then
    local n = 0
    for i = 1, 40 do
      local part, err = ces.file_read("/p/data.bin", i * 1000, 900000)
      if not part then return "error " .. tostring(err) end
      n = n + #part
    end
    return tostring(n / 900000)
  end
  local text, piece = "", string.rep("x", 10240)
  for i = 1, 100 do text = text .. piece end
  return tostring(#text)
end
ces.run()
)lua");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "pieces@alice";
  p.codePath = "/p/pieces.lua";
  p.initialDeposit = 50'000'000;
  p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult r;
  CES_REQUIRE_OK(cc.serviceCreate(p, r));
  ces::Bytes rep;
  CES_REQUIRE_OK(cc.callByName("pieces@alice", 0, {'r', 'e', 'a', 'd'}, rep));
  BOOST_CHECK_EQUAL(std::string(rep.begin(), rep.end()), "40");
  CES_REQUIRE_OK(cc.callByName("pieces@alice", 0, {}, rep));
  BOOST_CHECK_EQUAL(std::string(rep.begin(), rep.end()), "1024000");
  cc.disconnect();
}

namespace {
// A reply of 100 pieces that come at once.
struct ManyPieces : ThinkBackend {
  ThinkOutcome run(const ThinkInput&, uint32_t, const std::atomic<bool>&,
                   const std::function<bool(std::string_view)>& onText) override {
    ThinkOutcome o;
    o.status = CES_OK;
    for (int i = 0; i < 100; ++i)
      if (!onText("x")) o.status = CES_ERROR_INTERNAL;
    o.billing = ThinkOutcome::kUsage;
    o.usage = ThinkUsage{10, 0, 100};
    return o;
  }
};
}  // namespace

// The on_piece calls of one service share the time of its turn. Another service of
// the worker answers meanwhile, and the reply still comes after its pieces.
BOOST_AUTO_TEST_CASE(ASlowOnPieceDoesNotStopTheWorker) {
  ScaleServer env([](CesConfig& cfg) {
    cfg.computeMaxInstances = 8;
    cfg.computeWorkerCount = 1;
    cfg.cesplexMounts["/ces/think/1"] = "builtin:think";
    cfg.thinkFeeIn = cfg.thinkFeeCachedIn = cfg.thinkFeeOut = 1'000'000;
    cfg.thinkMaxOutTokens = 1000;
  });
  BOOST_REQUIRE(env.server->thinkHandler() != nullptr);
  env.server->thinkHandler()->_testSetBackend(std::make_shared<ManyPieces>());
  env.uploadFile(env.alice, "/p/calm.lua",
                 "function on_l2call() return 'ok' end\nces.run()\n");
  env.uploadFile(env.alice, "/p/teller.lua", R"lua(
function on_l2call()
  local n = 0
  local reply = ces.think("hi", function()
    n = n + 1
    local t = ces.now()
    while ces.now() - t < 10000 do end        -- 10 ms for each piece
  end)
  return n .. ":" .. #(reply or "")
end
ces.run()
)lua");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));
  for (const std::string name : {"calm", "teller"}) {
    CesComputeClient::ServiceCreateParams p;
    p.path = name + "@alice";
    p.codePath = "/p/" + name + ".lua";
    p.initialDeposit = 20'000'000;
    p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
    p.autoStart = true;
    CesComputeClient::ServiceCreateResult r;
    CES_REQUIRE_OK(cc.serviceCreate(p, r));
    BOOST_REQUIRE(env.server->computeHandler()->testInstanceOnWorker(r.pid));
  }
  BOOST_REQUIRE_EQUAL(env.server->computeHandler()->workerProcessCount(), 1u);

  std::atomic<bool> done{false};
  std::string told;
  std::thread caller([&] {
    CesComputeClient c;
    ces::Bytes rep;
    if (c.connect("127.0.0.1", env.rpcPort, env.visitor) == CES_OK &&
        c.callByName("teller@alice", 0, {}, rep) == CES_OK)
      told.assign(rep.begin(), rep.end());
    c.disconnect();
    done = true;
  });
  long long slowest = 0;
  while (!done) {
    const auto t0 = std::chrono::steady_clock::now();
    ces::Bytes rep;
    CES_CHECK_OK(cc.callByName("calm@alice", 0, {}, rep));
    slowest = std::max<long long>(slowest,
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count());
  }
  caller.join();
  BOOST_CHECK_EQUAL(told, "100:100");
  BOOST_CHECK_LT(slowest, 600);
  cc.disconnect();
}

// An error in the main chunk goes to the handler of ces.on_error, and the service
// answers, as a dedicated program does.
BOOST_AUTO_TEST_CASE(AHandlerKeepsAMicroServiceWhoseMainChunkFails) {
  ScaleServer env([](CesConfig& cfg) {
    cfg.computeMaxInstances = 4;
    cfg.computeWorkerCount = 1;
  });
  env.uploadFile(env.alice, "/p/caught.lua",
                 "local last = 'none'\n"
                 "ces.on_error(function(e) last = e end)\n"
                 "function on_l2call() return last end\n"
                 "error('boom')\n");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "caught@alice";
  p.codePath = "/p/caught.lua";
  p.initialDeposit = 20'000'000;
  p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult r;
  CES_REQUIRE_OK(cc.serviceCreate(p, r));
  BOOST_REQUIRE(env.server->computeHandler()->testInstanceOnWorker(r.pid));

  ces::Bytes rep;
  CES_REQUIRE_OK(cc.callByName("caught@alice", 0, {}, rep));
  BOOST_CHECK_EQUAL(std::string(rep.begin(), rep.end()), "program:4: boom");
  cc.disconnect();
}

// A program that loads its data for longer than 5 s starts, and answers when it
// is ready. One that fails after that time goes away. One that is done before
// ces.run() is a start that worked.
BOOST_AUTO_TEST_CASE(AStartThatLoadsForLongWorks) {
  ScaleServer env([](CesConfig& cfg) {
    cfg.computeMaxInstances = 8;
    cfg.computeWorkerCount = 1;
  });
  ComputeHandler* h = env.server->computeHandler();
  h->testSetWorkerTimes(std::chrono::milliseconds(500), std::chrono::milliseconds(100));
  const std::string gate = "/p/data";
  env.uploadFile(env.alice, "/p/loads.lua",
                 "function on_l2call() return 'ready' end\n" + waitForFile(gate) + "ces.run()\n");
  env.uploadFile(env.alice, "/p/late.lua", waitForFile(gate) + "error('late')\n");
  env.uploadFile(env.alice, "/p/done.lua", "ces.kv:put('did', 'it', 100000)\nces.exit()\n");
  env.uploadFile(env.alice, "/p/norun.lua", "ces.spawn(function() end)\n");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));
  auto make = [&](CesComputeClient& c, const std::string& name, ServiceWakePolicy wake,
                  bool start, CesComputeClient::ServiceCreateResult& r) {
    CesComputeClient::ServiceCreateParams p;
    p.path = name + "@alice";
    p.codePath = "/p/" + name + ".lua";
    p.initialDeposit = 20'000'000;
    p.wakePolicy = static_cast<uint8_t>(wake);
    p.autoStart = start;
    return c.serviceCreate(p, r);
  };
  CesComputeClient::ServiceCreateResult loads, late;
  CES_REQUIRE_OK(make(cc, "loads", ServiceWakePolicy::WakeOnCall, false, loads));

  auto ready = std::async(std::launch::async, [&] {
    CesComputeClient c;
    ces::Bytes rep;
    CES_CHECK_OK(c.connect("127.0.0.1", env.rpcPort, env.visitor));
    CES_CHECK_OK(c.callByName("loads@alice", 0, {}, rep));
    c.disconnect();
    return std::string(rep.begin(), rep.end());
  });
  BOOST_REQUIRE(waitState(cc, "loads@alice", ServiceRunState::Online));
  // The start of "late" ends while both programs still load.
  CES_REQUIRE_OK(make(cc, "late", ServiceWakePolicy::Manual, true, late));
  BOOST_CHECK(runSync(env.server->_rpcTaskIOExecutor(),
                      [&] { return h->instanceExists(late.pid); }));
  env.uploadFile(env.alice, gate, "x");
  BOOST_CHECK_EQUAL(ready.get(), "ready");
  BOOST_CHECK(waitInstanceGone(*env.server, late.pid));

  for (const std::string name : {"done", "norun"}) {
    BOOST_TEST_CONTEXT(name) {
      CesComputeClient::ServiceCreateResult r;
      CES_CHECK_OK(make(cc, name, ServiceWakePolicy::Manual, true, r));
      BOOST_CHECK_GT(r.pid, 0u);
      BOOST_CHECK(waitInstanceGone(*env.server, r.pid));
    }
  }
  cc.disconnect();
}

// A call that comes while the service runs its on_sleep waits for the end of the
// old Activation and wakes a new one. A dial into the old one opens nothing.
BOOST_AUTO_TEST_CASE(ACallDuringOnSleepWakesTheServiceAgain) {
  ScaleServer env([](CesConfig& cfg) {
    cfg.computeMaxInstances = 4;
    cfg.computeWorkerCount = 1;
  });
  const std::string gate = "/p/gate";
  env.uploadFile(env.alice, "/p/slowsleep.lua",
                 "function on_l2call() return 'awake' end\nfunction on_sleep()\n" +
                     waitForFile(gate) + "end\nces.run()\n");

  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "doze@alice";
  p.codePath = "/p/slowsleep.lua";
  p.initialDeposit = 20'000'000;
  p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::WakeOnCall);
  p.idleSleepS = 3600;
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult cr;
  CES_REQUIRE_OK(cc.serviceCreate(p, cr));
  ComputeHandler* h = env.server->computeHandler();
  BOOST_REQUIRE(h->testInstanceOnWorker(cr.pid));

  // RESOLVE says "hibernated" from the start of the drain on.
  h->testMakeIdle(cr.pid);
  CesComputeClient::ServiceResolveInfo ri;
  CES_REQUIRE_OK(cc.resolve("doze@alice", ri));
  BOOST_CHECK_EQUAL(ri.state, static_cast<uint8_t>(ServiceRunState::Hibernated));
  BOOST_CHECK_EQUAL(runSync(env.server->_rpcTaskIOExecutor(),
                            [&] { return h->openConnection(cr.pid, {}); }), 0u);

  auto woken = std::async(std::launch::async, [&] {
    ces::Bytes rep;
    CES_CHECK_OK(cc.callByName("doze@alice", 0, {}, rep));
    return std::string(rep.begin(), rep.end());
  });
  BOOST_CHECK(waitUntil([&] { return h->testWaitingStarts() == 1; }));
  env.uploadFile(env.alice, gate, "x");
  BOOST_CHECK_EQUAL(woken.get(), "awake");
  CES_REQUIRE_OK(cc.resolve("doze@alice", ri));
  BOOST_CHECK_EQUAL(ri.state, static_cast<uint8_t>(ServiceRunState::Online));
  BOOST_CHECK_NE(ri.pid, cr.pid);
  cc.disconnect();
}

// A call that comes while the main chunk of a service still runs waits for
// ces.run, as the call that woke the service does.
BOOST_AUTO_TEST_CASE(ACallDuringTheStartWaitsForTheProgram) {
  ScaleServer env([](CesConfig& cfg) {
    cfg.computeMaxInstances = 4;
    cfg.computeWorkerCount = 1;
  });
  const std::string gate = "/p/data";
  env.uploadFile(env.alice, "/p/slowstart.lua",
                 waitForFile(gate) + "function on_l2call() return 'ready' end\nces.run()\n");

  CesComputeClient cc, vc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));
  CES_REQUIRE_OK(vc.connect("127.0.0.1", env.rpcPort, env.visitor));
  CesComputeClient::ServiceCreateParams p;
  p.path = "slow@alice";
  p.codePath = "/p/slowstart.lua";
  p.initialDeposit = 20'000'000;
  p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::WakeOnCall);
  p.autoStart = false;
  CesComputeClient::ServiceCreateResult cr;
  CES_REQUIRE_OK(cc.serviceCreate(p, cr));

  uint8_t rc1 = CES_ERROR_INTERNAL, rc2 = CES_ERROR_INTERNAL;
  ces::Bytes rep1, rep2;
  std::thread first([&] { rc1 = cc.callByName("slow@alice", 0, {}, rep1); });
  const bool online = waitState(vc, "slow@alice", ServiceRunState::Online);
  std::thread second([&] { rc2 = vc.callByName("slow@alice", 1000, {}, rep2); });
  const bool sent = waitUntil([&] { return env.server->computeHandler()->testOpenCalls() == 1; });
  env.uploadFile(env.alice, gate, "x");
  first.join();
  second.join();
  BOOST_CHECK(online);
  BOOST_CHECK(sent);
  CES_CHECK_OK(rc1);
  CES_CHECK_OK(rc2);
  BOOST_CHECK_EQUAL(std::string(rep2.begin(), rep2.end()), "ready");
  cc.disconnect();
  vc.disconnect();
}

// The idle time of a service counts from the end of its last paid call. A call
// whose caller hung up counts until the program is done with it.
BOOST_AUTO_TEST_CASE(ALongCallKeepsAServiceAwake) {
  ScaleServer env([](CesConfig& cfg) {
    cfg.computeMaxInstances = 4;
    cfg.computeWorkerCount = 1;
  });
  env.uploadFile(env.alice, "/p/job.lua", R"lua(
local done, go = 0, ces.chan()
function on_gossip() go:send(1) end
function on_l2call(memo)
  if memo == "done?" then return tostring(done) end
  go:recv(60000)
  done = done + 1
  return "ok"
end
ces.run()
)lua");

  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "job@alice";
  p.codePath = "/p/job.lua";
  p.initialDeposit = 50'000'000;
  p.idleSleepS = 3600;
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult r;
  CES_REQUIRE_OK(cc.serviceCreate(p, r));

  const ces::Bytes work{'w', 'o', 'r', 'k'}, ask{'d', 'o', 'n', 'e', '?'};
  auto done = [&] {
    ces::Bytes rep;
    CES_REQUIRE_OK(cc.callByName("job@alice", 0, ask, rep));
    return std::string(rep.begin(), rep.end());
  };

  // The job takes longer than the idle time, and gossip ends it. A check while it runs
  // and one right after its end leave the service as it is.
  ComputeHandler* h = env.server->computeHandler();
  auto running = [&] { return h->testRunningCalls(r.pid); };
  auto endTheJob = [&] {
    h->testMakeIdle(r.pid);
    runSync(env.server->_rpcTaskIOExecutor(), [&] {
      const minx::Hash key{};
      h->deliverGossip(key, key, key, nullptr, 0);
    });
    BOOST_CHECK(waitUntil([&] { return running() == 0; }));
    h->testForceIdleCheck();
  };

  // The caller waits for the answer.
  CesComputeClient leaver;
  CES_REQUIRE_OK(leaver.connect("127.0.0.1", env.rpcPort, env.visitor));
  auto job = [&] {
    return std::async(std::launch::async, [&] {
      ces::Bytes rep;
      return leaver.callByName("job@alice", 1000, work, rep);
    });
  };
  auto answered = job();
  BOOST_REQUIRE(waitUntil([&] { return running() == 1; }));
  endTheJob();
  CES_CHECK_OK(answered.get());
  BOOST_CHECK_EQUAL(done(), "1");

  // The caller hangs up. The program goes on with the job.
  auto left = job();
  BOOST_REQUIRE(waitUntil([&] { return running() == 1; }));
  leaver.cancel();
  left.wait();
  BOOST_REQUIRE(waitUntil([&] { return h->testOpenCalls() == 0; }));
  endTheJob();
  BOOST_CHECK_EQUAL(done(), "2");
  leaver.disconnect();
  cc.disconnect();
}

// The mem_max of a dedicated service cannot be so small that the runtime itself
// has no room. The program runs, as on the micro tier.
BOOST_AUTO_TEST_CASE(ASmallMemMaxDoesNotStopADedicatedService) {
  ScaleServer env([](CesConfig& cfg) { cfg.computeMaxInstances = 4; });
  env.uploadFile(env.alice, "/p/small.lua",
                 "function on_l2call() return 'ok' end\nces.run()\n");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "small@alice";
  p.codePath = "/p/small.lua";
  p.initialDeposit = 20'000'000;
  p.tier = static_cast<uint8_t>(ServiceTier::Dedicated);
  p.memMax = 2 * 1024 * 1024;
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult r;
  CES_REQUIRE_OK(cc.serviceCreate(p, r));
  BOOST_REQUIRE(!env.server->computeHandler()->testInstanceOnWorker(r.pid));

  ces::Bytes rep;
  CES_REQUIRE_OK(cc.callByName("small@alice", 0, {}, rep));
  BOOST_CHECK_EQUAL(std::string(rep.begin(), rep.end()), "ok");
  // It is the first process, and not a second start.
  CesComputeClient::ServiceResolveInfo ri;
  CES_REQUIRE_OK(cc.resolve("small@alice", ri));
  BOOST_CHECK_EQUAL(ri.pid, r.pid);
  cc.disconnect();
}

// A worker whose memory share is full takes no more services. The next one goes
// to a new worker, also when the full one has only a few.
BOOST_AUTO_TEST_CASE(AFullWorkerSendsTheNextServiceToAnother) {
  constexpr uint64_t kMiB = 1024 * 1024;
  ScaleServer env([&](CesConfig& cfg) {
    cfg.computeMaxInstances = 16;
    cfg.computeWorkerCount = 0;             // automatic, two workers or more
    cfg.computeMemBudget = 128 * kMiB;      // a share is 64 MiB, the lowest one
    cfg.computeMicroMemMax = 32 * kMiB;
  });
  env.uploadFile(env.alice, "/p/fat.lua", R"lua(
local t = {}
for i = 1, 24 do t[i] = string.rep(string.char(64 + i), 1024 * 1024) end
function on_l2call() return tostring(#t) end
ces.run()
)lua");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));
  auto start = [&](int i) {
    CesComputeClient::ServiceCreateParams p;
    p.path = "fat" + std::to_string(i) + "@alice";
    p.codePath = "/p/fat.lua";
    p.initialDeposit = 1'000'000'000;
    p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);   // never sleeps
    p.autoStart = true;
    CesComputeClient::ServiceCreateResult r;
    return cc.serviceCreate(p, r);
  };
  for (int i = 0; i < 3; ++i) CES_REQUIRE_OK(start(i));

  ComputeHandler* h = env.server->computeHandler();
  BOOST_REQUIRE_EQUAL(h->workerProcessCount(), 1u);
  // The reports of the worker give the memory of each service.
  BOOST_REQUIRE(waitUntil([&] {
    uint64_t sum = 0;
    for (const auto& s : h->snapshot()) sum += s.rssBytes;
    return sum > 64 * kMiB;
  }, std::chrono::seconds(10)));

  CES_CHECK_OK(start(3));
  BOOST_CHECK_EQUAL(h->workerProcessCount(), 2u);
  ces::Bytes rep;
  CES_CHECK_OK(cc.callByName("fat3@alice", 0, {}, rep));
  BOOST_CHECK_EQUAL(std::string(rep.begin(), rep.end()), "24");
  cc.disconnect();
}

// on_sleep() has the time to write all that the program has in memory.
BOOST_AUTO_TEST_CASE(ALongSaveInOnSleepIsNotCut) {
  ScaleServer env([](CesConfig& cfg) {
    cfg.computeMaxInstances = 4;
    cfg.computeWorkerCount = 1;
  });
  env.uploadFile(env.alice, "/p/saver.lua", R"lua(
local dirty = false
function on_l2call(memo)
  if memo == "set" then dirty = true return "staged" end
  return tostring(ces.kv:get("a") or "none") .. ":" .. tostring(ces.kv:get("b") or "none")
end
function on_sleep()
  if not dirty then return end
  ces.kv:put("a", "first", 100000)
  ces.sleep(300)      -- the old limit was 250 ms
  ces.kv:put("b", "last", 100000)
end
ces.run()
)lua");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "saver@alice";
  p.codePath = "/p/saver.lua";
  p.initialDeposit = 20'000'000;
  p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::WakeOnCall);
  p.idleSleepS = 3600;
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult cr;
  CES_REQUIRE_OK(cc.serviceCreate(p, cr));
  ces::Bytes rep;
  CES_REQUIRE_OK(cc.callByName("saver@alice", 0, {'s', 'e', 't'}, rep));
  env.server->computeHandler()->testMakeIdle(cr.pid);
  BOOST_REQUIRE(waitInstanceGone(*env.server, cr.pid));   // the hook is done or cut
  CES_REQUIRE_OK(cc.callByName("saver@alice", 0, {'g', 'e', 't'}, rep));
  BOOST_CHECK_EQUAL(std::string(rep.begin(), rep.end()), "first:last");
  cc.disconnect();
}

// More gossip than the handlers of a service can finish does not fill its memory.
BOOST_AUTO_TEST_CASE(AFloodOfGossipDoesNotEndAService) {
  ScaleServer env([](CesConfig& cfg) {
    cfg.computeMaxInstances = 4;
    cfg.computeWorkerCount = 1;
    cfg.computeMicroMemMax = 1024 * 1024;   // room for 64 handlers
  });
  env.uploadFile(env.alice, "/p/ears.lua", R"lua(
local got, never = 0, ces.chan()
function on_gossip()
  got = got + 1
  never:recv(600000)          -- stands for a handler that waits for its calls
end
function on_l2call() return tostring(got) end
ces.run()
)lua");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "ears@alice";
  p.codePath = "/p/ears.lua";
  p.initialDeposit = 20'000'000;
  p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult r;
  CES_REQUIRE_OK(cc.serviceCreate(p, r));

  ComputeHandler* h = env.server->computeHandler();
  const minx::Hash key{};
  ces::Bytes msg(1024, 'x');
  uint32_t n = 0;
  ces::Bytes rep;
  for (int batch = 0; batch < 40; ++batch) {
    runSync(env.server->_rpcTaskIOExecutor(), [&] {
      for (int i = 0; i < 100; ++i, ++n) {
        std::memcpy(msg.data(), &n, sizeof n);
        h->deliverGossip(key, key, key, msg.data(), msg.size());
      }
    });
    // The answer comes after the worker took them.
    CES_REQUIRE_OK(cc.callByName("ears@alice", 0, {}, rep));
  }
  const int got = std::atoi(std::string(rep.begin(), rep.end()).c_str());
  BOOST_CHECK_GT(got, 0);
  BOOST_CHECK_LE(got, 64);
  BOOST_CHECK(runSync(env.server->_rpcTaskIOExecutor(),
                      [&] { return h->instanceExists(r.pid); }));
  cc.disconnect();
}

namespace {
// Gives the program eight calls in one go, "end" first, and waits for the outcomes.
std::vector<int> eightCalls(CesServer& s, uint64_t pid) {
  auto out = std::make_shared<std::array<std::atomic<int>, 8>>();
  for (auto& o : *out) o = -1;
  runSync(s._rpcTaskIOExecutor(), [&] {
    for (size_t i = 0; i < out->size(); ++i) {
      const std::string memo = i == 0 ? "end" : "x";
      L2CallRequest req;
      req.callId = 900'000 + i;
      req.payer.fill(1);
      req.value = 1000;
      ces::Buffer::put<uint64_t>(req.blob, pid);
      req.blob.insert(req.blob.end(), memo.begin(), memo.end());
      const uint8_t rc = s.computeHandler()->cesplexL2Call(
          req, [out, i](uint64_t, L2CallOutcome o, const minx::Hash&, const ces::Bytes&) {
            (*out)[i] = static_cast<int>(o);
          });
      if (rc != CES_OK) (*out)[i] = 100 + rc;
    }
  });
  BOOST_CHECK(waitUntil([&] {
    return std::all_of(out->begin(), out->end(), [](const auto& o) { return o >= 0; });
  }));
  return std::vector<int>(out->begin(), out->end());
}
}  // namespace

// The first call ends the program. It pays. The calls that did not start are refunded, also
// when the server had said to start them.
BOOST_AUTO_TEST_CASE(CallsThatAnEndingProgramDidNotStartAreRefunded) {
  ScaleServer env([](CesConfig& cfg) { cfg.computeWorkerCount = 1; });
  env.uploadFile(env.alice, "/p/ends.lua", R"lua(
function on_l2call(memo)
  if memo == "end" then error("the end") end
  return "ok"
end
ces.run()
)lua");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));
  for (const ServiceTier tier : {ServiceTier::Micro, ServiceTier::Dedicated}) {
    BOOST_TEST_CONTEXT("tier " << int(tier)) {
      CesComputeClient::ServiceCreateParams p;
      p.path = "ends" + std::to_string(int(tier)) + "@alice";
      p.codePath = "/p/ends.lua";
      p.initialDeposit = 20'000'000;
      p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
      p.tier = static_cast<uint8_t>(tier);
      p.autoStart = true;
      CesComputeClient::ServiceCreateResult r;
      CES_REQUIRE_OK(cc.serviceCreate(p, r));
      ces::Bytes rep;
      CES_REQUIRE_OK(cc.callByName(p.path, 0, {'h', 'i'}, rep));   // it takes calls now
      BOOST_REQUIRE_EQUAL(std::string(rep.begin(), rep.end()), "ok");

      const std::vector<int> out = eightCalls(*env.server, r.pid);
      BOOST_CHECK_EQUAL(out[0], static_cast<int>(L2CallOutcome::Delivered));
      for (size_t i = 1; i < out.size(); ++i)
        BOOST_CHECK_EQUAL(out[i], static_cast<int>(L2CallOutcome::Timeout));
    }
  }
  cc.disconnect();
}

// A service with more work in line than one turn of CPU is busy, and no runaway.
// Each caller waits and gets the answer.
BOOST_AUTO_TEST_CASE(AQueueOfWorkDoesNotEndAService) {
  ScaleServer env([](CesConfig& cfg) {
    cfg.computeWorkerCount = 1;
    cfg.computeMicroQuantumMs = 25;
  });
  env.uploadFile(env.alice, "/p/busy.lua", R"lua(
local function work(ms)
  local t = ces.now()
  while ces.now() - t < ms * 1000 do end
end
function on_l2call(memo)
  if memo == "short" then
    work(10)
  else                                        -- a long job, in parts of 17 ms
    for _ = 1, 10 do work(17) ces.sleep(0) end
  end
  return "done"
end
ces.run()
)lua");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "busy@alice";
  p.codePath = "/p/busy.lua";
  p.initialDeposit = 100'000'000;
  p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult r;
  CES_REQUIRE_OK(cc.serviceCreate(p, r));
  BOOST_REQUIRE(env.server->computeHandler()->testInstanceOnWorker(r.pid));

  const std::pair<std::string, size_t> rounds[] = {{"short", 40}, {"long", 4}};
  for (const auto& [memo, callers] : rounds) {
    BOOST_TEST_CONTEXT(memo) {
      std::vector<std::unique_ptr<CesComputeClient>> clients;
      for (size_t i = 0; i < callers; ++i) {
        clients.push_back(std::make_unique<CesComputeClient>());
        CES_REQUIRE_OK(clients.back()->connect("127.0.0.1", env.rpcPort, env.visitor));
      }
      std::atomic<size_t> done{0};
      std::vector<std::thread> threads;
      for (size_t i = 0; i < callers; ++i)
        threads.emplace_back([&, i, m = ces::Bytes(memo.begin(), memo.end())] {
          ces::Bytes rep;
          if (clients[i]->callByName("busy@alice", 0, m, rep) == CES_OK &&
              std::string(rep.begin(), rep.end()) == "done")
            ++done;
        });
      for (auto& t : threads) t.join();
      BOOST_CHECK_EQUAL(done.load(), callers);
      for (auto& c : clients) c->disconnect();
    }
  }
  BOOST_CHECK(runSync(env.server->_rpcTaskIOExecutor(),
                      [&] { return env.server->computeHandler()->instanceExists(r.pid); }));
  cc.disconnect();
}

// A micro service can go through a store whose entries take more memory than it has.
BOOST_AUTO_TEST_CASE(ARangeFitsTheMemoryOfAnIsolate) {
  ScaleServer env([](CesConfig& cfg) {
    cfg.computeWorkerCount = 1;
    cfg.computeMicroMemMax = 512 * 1024;
  });
  env.uploadFile(env.alice, "/p/scores.lua", R"lua(
function on_l2call(memo)
  if memo == "fill" then
    for i = 1, 2500 do
      local ok, err = ces.kv:put(string.format("p%05d", i), tostring(i * 7919), 1000)
      if not ok then return "error " .. tostring(err) end
    end
    return "filled"
  end
  local n, sum, lo = 0, 0, ""
  repeat
    local entries, hi = ces.kv:range(lo, "")
    if not entries then return "error " .. tostring(hi) end
    for _, e in ipairs(entries) do n, sum = n + 1, sum + tonumber(e.value) end
    lo = hi
  until hi == ""
  return n .. ":" .. string.format("%.0f", sum)
end
ces.run()
)lua");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "scores@alice";
  p.codePath = "/p/scores.lua";
  p.initialDeposit = 1'000'000'000;
  p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult r;
  CES_REQUIRE_OK(cc.serviceCreate(p, r));
  BOOST_REQUIRE(env.server->computeHandler()->testInstanceOnWorker(r.pid));
  auto ask = [&](const std::string& memo) {
    ces::Bytes rep;
    CES_REQUIRE_OK(cc.callByName("scores@alice", 0, ces::Bytes(memo.begin(), memo.end()), rep));
    return std::string(rep.begin(), rep.end());
  };
  BOOST_REQUIRE_EQUAL(ask("fill"), "filled");
  // 7919 times the sum of 1 to 2500.
  BOOST_CHECK_EQUAL(ask("all"), "2500:24756773750");
  cc.disconnect();
}

// The compiler runs in C, where no hook runs. A program text that takes it very long
// does not stop the other services of the worker, and its own start fails.
BOOST_AUTO_TEST_CASE(ASlowCompileDoesNotStopTheWorker) {
  ScaleServer env([](CesConfig& cfg) {
    cfg.computeMaxInstances = 8;
    cfg.computeWorkerCount = 1;   // both services share one worker
  });
  env.uploadFile(env.alice, "/p/calm.lua",
                 "function on_l2call() return 'ok' end\nces.run()\n");
  std::string chain = "if''then ";
  for (int i = 0; i < 80'000; ++i) chain += "elseif''then ";
  chain += "end\nces.run()\n";
  env.uploadFile(env.alice, "/p/chain.lua", chain);

  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));
  uint64_t calmPid = 0;
  for (const std::string name : {"calm", "chain"}) {
    CesComputeClient::ServiceCreateParams p;
    p.path = name + "@alice";
    p.codePath = "/p/" + name + ".lua";
    p.initialDeposit = 20'000'000;
    p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
    p.autoStart = name == "calm";
    CesComputeClient::ServiceCreateResult r;
    CES_REQUIRE_OK(cc.serviceCreate(p, r));
    if (name == "calm") calmPid = r.pid;
  }
  BOOST_REQUIRE(env.server->computeHandler()->testInstanceOnWorker(calmPid));

  std::atomic<uint8_t> startRc{CES_OK};
  std::atomic<bool> ended{false};
  std::thread starter([&] {
    CesComputeClient c;
    if (c.connect("127.0.0.1", env.rpcPort, env.alice) == CES_OK) {
      uint64_t pid = 0, at = 0;
      startRc = c.serviceStart("chain@alice", pid, at);
      c.disconnect();
    }
    ended = true;
  });
  BOOST_CHECK(waitUntil([&] {
    CesComputeClient::ServiceResolveInfo ri;
    CES_CHECK_OK(cc.resolve("chain@alice", ri));
    return ended || ri.pid != 0;
  }));
  const auto t0 = std::chrono::steady_clock::now();
  ces::Bytes rep;
  const uint8_t rc = cc.callByName("calm@alice", 0, {}, rep);
  const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::steady_clock::now() - t0).count();
  starter.join();
  CES_CHECK_OK(rc);
  BOOST_CHECK_LT(ms, 2000);
  BOOST_CHECK_NE(startRc.load(), CES_OK);
  BOOST_CHECK(runSync(env.server->_rpcTaskIOExecutor(),
                      [&] { return env.server->computeHandler()->instanceExists(calmPid); }));
  cc.disconnect();
}

// Three tasks of a micro service can save 900 KB each at the same moment.
BOOST_AUTO_TEST_CASE(LargeSavesAtTheSameMomentAllArrive) {
  ScaleServer env([](CesConfig& cfg) { cfg.computeWorkerCount = 1; });
  env.uploadFile(env.alice, "/p/saver.lua", R"lua(
function on_l2call()
  local v, done, bad = string.rep("x", 900000), ces.chan(), {}
  for i = 1, 3 do
    ces.spawn(function()
      local ok, err = ces.kv:put("k" .. i, v, 1000)
      if not ok then bad[#bad + 1] = tostring(err) end
      done:send(i)
    end)
  end
  for _ = 1, 3 do done:recv(60000) end
  return #bad == 0 and "all saved" or table.concat(bad, ",")
end
ces.run()
)lua");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "saver@alice";
  p.codePath = "/p/saver.lua";
  p.initialDeposit = 1'000'000'000;
  p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult r;
  CES_REQUIRE_OK(cc.serviceCreate(p, r));
  BOOST_REQUIRE(env.server->computeHandler()->testInstanceOnWorker(r.pid));
  ces::Bytes rep;
  CES_REQUIRE_OK(cc.callByName("saver@alice", 0, {}, rep));
  BOOST_CHECK_EQUAL(std::string(rep.begin(), rep.end()), "all saved");
  cc.disconnect();
}

// A service that waits for many large replies does not stop the other services of its
// worker, and the server does not take the worker for dead.
BOOST_AUTO_TEST_CASE(ManyLargeRepliesDoNotStopTheOtherServices) {
  ScaleServer env([](CesConfig& cfg) { cfg.computeWorkerCount = 1; });
  env.uploadFile(env.alice, "/p/calm.lua",
                 "function on_l2call() return 'ok' end\nces.run()\n");
  env.uploadFile(env.alice, "/p/greedy.lua", R"lua(
local got, all = 0, ces.chan()
function on_l2call(memo)
  if memo == "all" then return tostring(all:recv(600000)) end
  ces.kv:put("k", string.rep("x", 1048576), 1000)
  for _ = 1, 200 do
    ces.spawn(function()
      if #(ces.kv:get("k") or "") == 1048576 then got = got + 1 end
      if got == 200 then all:send(got) end
    end)
  end
  -- 8 ms of work in each turn of the worker.
  ces.every(1, function()
    local t = ces.now()
    while ces.now() - t < 8000 do end
  end)
  return "started"
end
ces.run()
)lua");
  CesComputeClient cc, asker;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));
  CES_REQUIRE_OK(asker.connect("127.0.0.1", env.rpcPort, env.visitor));
  ComputeHandler* h = env.server->computeHandler();
  h->testSetIdleCheckEvery(std::chrono::milliseconds(50));
  auto start = [&](const std::string& name) {
    CesComputeClient::ServiceCreateParams p;
    p.path = name + "@alice";
    p.codePath = "/p/" + name + ".lua";
    p.initialDeposit = 1'000'000'000;
    p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
    p.autoStart = true;
    CesComputeClient::ServiceCreateResult r;
    CES_REQUIRE_OK(cc.serviceCreate(p, r));
    BOOST_REQUIRE(h->testInstanceOnWorker(r.pid));
    return r.pid;
  };
  const uint64_t calm = start("calm");
  start("greedy");
  auto ex = env.server->_rpcTaskIOExecutor();
  runSync(ex, [&] { h->testSetWorkerStatsTimeout(std::chrono::seconds(2)); });

  ces::Bytes rep;
  CES_REQUIRE_OK(cc.callByName("greedy@alice", 0, {'g', 'o'}, rep));
  auto all = std::async(std::launch::async, [&] {
    ces::Bytes r;
    asker.callByName("greedy@alice", 0, {'a', 'l', 'l'}, r);
    return std::string(r.begin(), r.end());
  });
  CES_CHECK_OK(cc.callByName("calm@alice", 0, {}, rep));
  // It answers while the other service still waits for most of its replies.
  BOOST_CHECK(all.wait_for(std::chrono::seconds(0)) == std::future_status::timeout);
  BOOST_CHECK_EQUAL(all.get(), "200");
  BOOST_CHECK(runSync(ex, [&] { return h->instanceExists(calm); }));
  BOOST_CHECK_EQUAL(h->workerProcessCount(), 1u);
  cc.disconnect();
}

// The starts of large programs fill the queue of a worker, so the server does not read
// it for a while. The worker takes one start after the other, so it is alive.
BOOST_AUTO_TEST_CASE(ARowOfLargeStartsDoesNotEndTheWorker) {
  constexpr int kSpins = 100;
  ScaleServer env([](CesConfig& cfg) {
    cfg.computeWorkerCount = 1;
    cfg.computeMicroQuantumMs = 5;   // the top of a program can take 20 ms
  });
  env.uploadFile(env.alice, "/p/calm.lua",
                 "function on_l2call() return 'ok' end\nces.run()\n");
  env.uploadFile(env.alice, "/p/spin.lua",
                 "--" + std::string(1'000'000, 'x') + "\nwhile true do end\n");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));
  ComputeHandler* h = env.server->computeHandler();
  h->testSetWorkerTimes(std::chrono::milliseconds(10), std::chrono::seconds(5));
  h->testSetIdleCheckEvery(std::chrono::milliseconds(50));
  auto make = [&](const std::string& name, const std::string& code, bool start) {
    CesComputeClient::ServiceCreateParams p;
    p.path = name;
    p.codePath = code;
    p.initialDeposit = 20'000'000;
    p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
    p.autoStart = start;
    CesComputeClient::ServiceCreateResult r;
    CES_REQUIRE_OK(cc.serviceCreate(p, r));
    return r.pid;
  };
  const uint64_t calm = make("calm@alice", "/p/calm.lua", true);
  std::vector<std::string> spins;
  for (int i = 0; i < kSpins; ++i) {
    make("spin" + std::to_string(i) + "@alice", "/p/spin.lua", false);
    spins.push_back("/h/" + env.alice.getPublicKeyHexStr() + "/spin" + std::to_string(i));
  }

  auto ex = env.server->_rpcTaskIOExecutor();
  BOOST_REQUIRE(h->testInstanceOnWorker(calm));
  auto ended = std::make_shared<std::atomic<int>>(0);
  // One task, so all the starts wait before the worker takes the first one.
  runSync(ex, [&] {
    h->testSetWorkerStatsTimeout(std::chrono::milliseconds(300));
    for (const auto& path : spins)
      h->ensureServiceRunning(path, /*autoWake=*/false,
                              [ended](uint8_t, uint64_t) { ++*ended; });
  });
  BOOST_REQUIRE(waitUntil([&] { return *ended == kSpins; }));

  BOOST_CHECK(runSync(ex, [&] { return h->instanceExists(calm); }));
  BOOST_CHECK_EQUAL(h->workerProcessCount(), 1u);
  ces::Bytes rep;
  CES_CHECK_OK(cc.callByName("calm@alice", 0, {}, rep));
  cc.disconnect();
}

// The paid calls that wait for a worker have the limit of a dedicated program.
BOOST_AUTO_TEST_CASE(TheCallsThatWaitForAWorkerHaveALimit) {
  ScaleServer env([](CesConfig& cfg) { cfg.computeWorkerCount = 1; });
  env.uploadFile(env.alice, "/p/calm.lua",
                 "function on_l2call() return 'ok' end\nces.run()\n");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "calm@alice";
  p.codePath = "/p/calm.lua";
  p.initialDeposit = 20'000'000;
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult r;
  CES_REQUIRE_OK(cc.serviceCreate(p, r));
  ComputeHandler* h = env.server->computeHandler();
  BOOST_REQUIRE(h->testInstanceOnWorker(r.pid));

  constexpr int kCalls = 1100;   // 64 KB each, and the limit is 64 MB
  struct Ends { std::atomic<int> all{0}, busy{0}; };
  auto ends = std::make_shared<Ends>();
  const int refused = runSync(env.server->_rpcTaskIOExecutor(), [&] {
    L2CallRequest req;
    ces::Buffer::put<uint64_t>(req.blob, r.pid);
    req.blob.resize(req.blob.size() + CES_L2_CALL_MAX_MEMO);
    for (int i = 0; i < kCalls; ++i) {
      req.callId = (uint64_t{1} << 40) + i;   // the calls of the server start at 1
      CES_CHECK_OK(h->cesplexL2Call(
        req, [ends](uint64_t, L2CallOutcome o, const minx::Hash&, const ces::Bytes&) {
          if (o == L2CallOutcome::Busy) ++ends->busy;
          ++ends->all;
        }));
    }
    return ends->busy.load();
  });
  BOOST_CHECK_GT(refused, 0);
  BOOST_CHECK_GT(kCalls - refused, 1000);
  BOOST_REQUIRE(waitUntil([&] { return ends->all == kCalls; }));
  ces::Bytes rep;
  CES_CHECK_OK(cc.callByName(p.path, 0, {}, rep));
  cc.disconnect();
}

// A service that ends between two reports of its worker pays for its CPU: one that ends
// by itself, and one that uses up its time at its top.
BOOST_AUTO_TEST_CASE(AServiceThatEndsPaysForItsLastCpu) {
  ScaleServer env([](CesConfig& cfg) {
    cfg.computeMaxInstances = 4;
    cfg.computeWorkerCount = 1;
    cfg.feeComputeCpuSec = 1'000'000'000;   // 1 raw for each nanosecond
    cfg.feeComputeRssByteDay = 0;
  });
  env.uploadFile(env.alice, "/p/brief.lua",
                 "local x = 0\nfor i = 1, 2000000 do x = x + i end\nces.exit()\n");
  env.uploadFile(env.alice, "/p/spin.lua", "while true do end\n");
  env.server->computeHandler()->testSetWorkerTimes(std::chrono::seconds(9),
                                                   std::chrono::seconds(5));
  constexpr int64_t kDeposit = 50'000'000'000;
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", env.rpcPort, env.alice));
  auto make = [&](const std::string& name) {
    CesComputeClient::ServiceCreateParams p;
    p.path = name + "@alice";
    p.codePath = "/p/" + name + ".lua";
    p.initialDeposit = kDeposit;
    CesComputeClient::ServiceCreateResult r;
    CES_REQUIRE_OK(cc.serviceCreate(p, r));
    minx::Hash wallet{};
    std::memcpy(wallet.data(), r.programPubkey.data(), 32);
    return wallet;
  };
  auto paid = [&](const minx::Hash& wallet) {
    return kDeposit - env.server->_l2ProgramAccountBalanceSync(wallet);
  };
  const minx::Hash brief = make("brief"), spin = make("spin");

  uint64_t pid = 0, at = 0;
  CES_REQUIRE_OK(cc.serviceStart("brief@alice", pid, at));
  BOOST_REQUIRE(waitInstanceGone(*env.server, pid));
  BOOST_CHECK_GE(paid(brief), 1'000'000);     // 2 million steps take far more than 1 ms

  CES_CHECK_RC_EQ(cc.serviceStart("spin@alice", pid, at), CES_ERROR_INTERNAL);
  BOOST_CHECK_GE(paid(spin), 100'000'000);    // the top of a program may use 200 ms
  cc.disconnect();
}

BOOST_AUTO_TEST_SUITE_END()
