// ===========================================================================
// Permanent Compute Services (Phase 1) — kFileTypeService, RESOLVE,
// SERVICE_CREATE/UPDATE/START/STOP/LIST/DESTROY, CALL_BY_NAME, ATTACH_BY_NAME,
// wake-on-call, code SHA-256 pinning, and ces.self() / ces.kv.
// ===========================================================================

#define BOOST_TEST_DYN_LINK
#include "test_common.h"
#include "test_compute_wait.h"
#include "test_e2e_common.h"
#include "test_loadable_common.h"   // LuaDialer
#include "test_rent_age.h"

#include <ces/alias.h>
#include <ces/buffer.h>
#include <ces/cesplex/bind_client.h>
#include <ces/cesplex/mux.h>
#include <ces/cesplex/wire.h>
#include <ces/l2/compute_client.h>
#include <ces/l2/compute_handler.h>
#include <ces/l2/file_client.h>
#include <ces/l2/file_handler.h>
#include <ces/ramfilestore.h>
#include <ces/server.h>
#include <ces/util/hex.h>
#include <ces/util/sync_call.h>

#include <toml++/toml.hpp>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <chrono>
#include <cstring>
#include <fstream>
#include <functional>
#include <future>
#include <random>
#include <string>
#include <atomic>
#include <thread>
#include <vector>

using namespace ces;

namespace {

std::string hex32(const minx::Hash& h) {
  static const char kHex[] = "0123456789abcdef";
  std::string s(64, '0');
  for (size_t i = 0; i < 32; ++i) {
    s[i * 2]     = kHex[h[i] >> 4];
    s[i * 2 + 1] = kHex[h[i] & 0xF];
  }
  return s;
}

bool isNonZero(const std::array<uint8_t, 32>& a) {
  for (auto b : a) if (b != 0) return true;
  return false;
}

struct ServiceFixture {
  std::unique_ptr<CesServer> server;
  fs::path tempDir;
  uint16_t serverPort = 0;
  uint16_t rpcPort = 0;
  std::string luajitBin;

  KeyPair alice;
  KeyPair bob;
  KeyPair visitor;

  LuaDialer dialer;

  // `tweak` changes the config before the server starts.
  explicit ServiceFixture(const std::function<void(CesConfig&)>& tweak = {}) {
    blog::init();
    blog::set_level(blog::fatal);
    blog::set_level("plex", blog::fatal);

    tempDir = makeUniqueTempDir("compute_services");
    minx::Hash serverPriv;
    serverPriv.fill(0xCD);

    CesConfig cfg = makeTestConfig(
        tempDir, serverPriv, std::numeric_limits<uint64_t>::max());
    cfg.rpcPort = 0;
    cfg.rpcAutoPort = true;
    cfg.cesplexMounts = {
      {"/ces/file/1",    "builtin:file"},
      {"/ces/compute/1", "builtin:compute"},
      {"/ces/lua/1",     "builtin:lua"},
    };
    cfg.cesFileStoreMaxBytes = 32ull * 1024 * 1024;
    cfg.feeFileRent = 1;
    cfg.computeMaxInstances = 8;
    cfg.feeComputeSlotSec = 1;
    luajitBin = ces::e2e::findBinary("cesluajitd");
    cfg.cesComputeChildBinary = luajitBin;
    cfg.cesComputeUser = "";
    cfg.cesComputeWorkDir = (tempDir / "cescompute").string();
    if (tweak) tweak(cfg);

    server = std::make_unique<CesServer>(cfg);
    serverPort = server->start(0);
    BOOST_REQUIRE_GT(serverPort, 0);
    rpcPort = server->_rpcBoundPort();
    BOOST_REQUIRE_GT(rpcPort, 0);
    // The check of each second ends a program that cannot pay. The cases that take
    // its credits away run that check themselves.
    server->computeHandler()->testSetIdleCheckEvery(std::chrono::hours(1));

    server->_brr(alice.getPublicKeyAsHash(),   50'000'000'000);
    server->_brr(bob.getPublicKeyAsHash(),     50'000'000'000);
    server->_brr(visitor.getPublicKeyAsHash(), 50'000'000'000);
    BOOST_REQUIRE(server->_registerKeyName(alice.getPublicKeyAsHash(), "alice"));
    BOOST_REQUIRE(server->_registerKeyName(bob.getPublicKeyAsHash(), "bob"));

    server->_drainLogic();
  }

  ~ServiceFixture() {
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

  std::string home(const KeyPair& k) {
    return "/h/" + hex32(k.getPublicKeyAsHash()) + "/";
  }
  fs::path sidecarOf(const std::string& path) {
    return fs::path(server->_config().cesFileStoreDir) /
           (path.substr(1) + ".sidecar.toml");
  }
  fs::path contentOf(const std::string& path) {
    return fs::path(server->_config().cesFileStoreDir) / path.substr(1);
  }
  // The credits in a program account. This reads the ledger only, so it rolls
  // no rent.
  uint64_t wallet(const std::array<uint8_t, 32>& programPubkey) {
    minx::Hash h{};
    std::memcpy(h.data(), programPubkey.data(), 32);
    const int64_t b = server->_l2ProgramAccountBalanceSync(h);
    return b < 0 ? 0 : static_cast<uint64_t>(b);
  }
  // The credits that a compute debit leaves in the wallet of a service.
  uint64_t reserve() { return server->fileHandler()->serviceComputeReserve(); }
  // Lower a wallet to `target` credits in the ledger. This rolls no rent.
  void lowerWallet(const std::array<uint8_t, 32>& programPubkey,
                   uint64_t target) {
    minx::Hash h{};
    std::memcpy(h.data(), programPubkey.data(), 32);
    const uint64_t bal = wallet(programPubkey);
    BOOST_REQUIRE_GE(bal, target);
    if (bal > target)
      BOOST_REQUIRE(server->_l2DebitProgramAccountSync(
          h, static_cast<int64_t>(bal - target)).ok);
    BOOST_REQUIRE_EQUAL(wallet(programPubkey), target);
  }
  // A compute bill that the wallet of the service at `path` cannot pay. The
  // debit fails and leaves the reserve.
  void exhaust(const std::string& path,
               const std::array<uint8_t, 32>& programPubkey) {
    BOOST_REQUIRE_GT(wallet(programPubkey), reserve());
    BOOST_REQUIRE(!server->fileHandler()->debitBalance(
        path, std::numeric_limits<uint64_t>::max(), nullptr,
        /*collectPartial=*/true));
    BOOST_REQUIRE_EQUAL(wallet(programPubkey), reserve());
  }
  void ageRent(const std::string& path, uint64_t ageUs) {
    ces::ageRent(sidecarOf(path), ageUs);
  }
  // Stop the Activation of a service and wait until it is gone.
  void stopService(CesComputeClient& cc, const std::string& target) {
    CesComputeClient::ServiceResolveInfo ri;
    CES_REQUIRE_OK(cc.resolve(target, ri));
    bool wasRunning = false;
    CES_REQUIRE_OK(cc.serviceStop(target, wasRunning));
    if (ri.pid != 0) BOOST_REQUIRE(waitInstanceGone(*server, ri.pid));
  }

  // Stop the server, and start a new one on the same files. `between` runs while the
  // old one is stopped.
  void restart(const std::function<void()>& between = {}) {
    const CesConfig cfg = server->_config();
    server->stop();
    if (between) between();
    server.reset();
    server = std::make_unique<CesServer>(cfg);
    serverPort = server->start(0);
    BOOST_REQUIRE_GT(serverPort, 0);
    rpcPort = server->_rpcBoundPort();
    BOOST_REQUIRE_GT(rpcPort, 0);
  }

  void overwriteFile(const KeyPair& who, const std::string& path,
                     const std::string& content) {
    CesFileClient fc;
    CES_REQUIRE_OK(fc.connect("127.0.0.1", rpcPort, who));
    uint64_t newSz = 0, fb = 0;
    CES_REQUIRE_OK(fc.resize(path, content.size(), newSz));
    ces::Bytes bytes(content.begin(), content.end());
    CES_REQUIRE_OK(fc.write(path, 0, bytes, fb));
    fc.disconnect();
  }

  // Dial `target` by name, send `sendData`, take the first bytes that come back, and
  // leave.
  uint8_t attachByNameExchange(const KeyPair& who, const std::string& target,
                               const std::string& sendData,
                               std::string& outGreeting,
                               std::string& outRecv) {
    outGreeting.clear();
    outRecv.clear();
    auto c = dialer.dial(who, rpcPort, target);
    const uint8_t rc = c->status();
    if (rc != CES_OK) return rc;
    outGreeting = c->greeting();
    c->send(sendData);
    const bool came = c->waitFor([](const std::string& got) { return !got.empty(); });
    outRecv = c->got();
    c->close();
    return came ? CES_OK : CES_ERROR_INTERNAL;
  }
};

ces::Bytes bytesOf(const std::string& s) { return ces::Bytes(s.begin(), s.end()); }
std::string strOf(const ces::Bytes& b) { return std::string(b.begin(), b.end()); }

constexpr uint64_t kSecUs = 1'000'000;
constexpr uint64_t kHourUs = 3600 * kSecUs;
constexpr uint64_t kDayUs = 24 * kHourUs;

// A server where file rent shows in an exact balance: 1'000'000 raw units for
// each byte-day, at the full rent multiplier (pinned). The 4096-byte shell of
// a service then owes 42'666'666 for 15 minutes and 170'666'666 for one hour.
// Writes and reads stay cheap.
constexpr uint64_t kRentFee = 1'000'000;
constexpr uint64_t kShellBytes = 4096;

// The rent of the shell of a service for `us` microseconds, at kRentFee.
uint64_t shellRent(uint64_t us) {
  return static_cast<uint64_t>(static_cast<__uint128_t>(kShellBytes) * kRentFee *
                               us / kDayUs);
}

// A server where one second of an Activation costs 1'000'000 raw units, so
// the supervisor bills a real amount in a short test.
constexpr uint64_t kSlotFee = 1'000'000;

struct ServiceBillFixture : ServiceFixture {
  ServiceBillFixture()
      : ServiceFixture([](CesConfig& c) {
          c.feeComputeSlotSec = static_cast<int64_t>(kSlotFee);
        }) {}
  // Run one supervisor tick, which bills each Activation.
  void tick() { server->computeHandler()->testForceTick(); }
  bool running(uint64_t pid) {
    return runSync(server->_rpcTaskIOExecutor(), [&] {
      return server->computeHandler()->instanceExists(pid);
    });
  }
};

// A server where 1 MB of a program costs 10 raw units each microsecond, and its
// slot and its CPU cost almost nothing.
struct ServiceMemoryBillFixture : ServiceFixture {
  ServiceMemoryBillFixture()
      : ServiceFixture([](CesConfig& c) {
          c.feeComputeRssByteDay = 864'000;
          c.feeComputeCpuSec = 0;
        }) {}
};

// Buckets cost nothing.
struct FreeBucketFixture : ServiceFixture {
  FreeBucketFixture() : ServiceFixture([](CesConfig& c) { c.feeBucketByteSec = 0; }) {}
};

// A byte of a bucket costs 1 raw in a second at the full price, and the discount is on, as
// in the default config. All else of a program costs almost nothing.
struct BucketBillFixture : ServiceFixture {
  BucketBillFixture()
      : ServiceFixture([](CesConfig& c) {
          c.feeDiscountEnabled = true;
          c.feeBucketByteSec = 1;
          c.feeComputeRssByteDay = 0;
          c.feeComputeCpuSec = 0;
        }) {
    server->runMetricsTickOnce();   // the discount of this host, and not the first full price
  }
};

// A server that gives its programs UDP ports, which ces.compute_client needs.
struct ServicePortsFixture : ServiceFixture {
  ServicePortsFixture()
      : ServiceFixture([](CesConfig& c) {
          c.computePortCount = 16;
          c.computePortBase = findFreeUdpPortRange(c.computePortCount);
        }) {}
};

// A server with room for two programs.
struct TwoPlacesFixture : ServiceFixture {
  TwoPlacesFixture()
      : ServiceFixture([](CesConfig& c) {
          c.computeMaxInstances = 2;
          c.cesComputeWorkerBinary = ces::e2e::findBinary("cesluaworkerd");
        }) {}
};

struct ServiceRentFixture : ServiceFixture {
  ServiceRentFixture()
      : ServiceFixture([](CesConfig& c) {
          c.feeFileRent = static_cast<int64_t>(kRentFee);
          c.feeFileWrite = 1;
          c.feeFileRead = 1;
        }) {
    server->fileHandler()->_testPinRentBp(10000);
  }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(ComputeServiceTests, ServiceFixture)

BOOST_AUTO_TEST_CASE(SharedCodeTwoIndependentServicesAndWakeOnCall) {
  // Shared code image using ces.self() + pre-bound ces.kv.
  const std::string code = R"lua(
function on_l2call(memo, info)
  if memo == "self" then
    local s = ces.self()
    return s.path .. "|" .. s.code_path .. "|" .. tostring(s.is_service)
  end
  local cur = tonumber(ces.kv:get("n") or "0")
  cur = cur + 1
  local ok, _, _ = ces.kv:put("n", tostring(cur), 100000)
  if not ok then return "ERR" end
  return tostring(cur)
end
ces.run()
)lua";
  uploadFile(alice, "/p/counter.lua", code);

  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));

  // Create two independent services sharing /p/counter.lua, using @alice shorthand.
  CesComputeClient::ServiceCreateParams p1;
  p1.path = "alpha@alice";
  p1.codePath = "/p/counter.lua";
  p1.initialDeposit = 20'000'000;
  p1.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::WakeOnCall);
  p1.autoStart = false;
  CesComputeClient::ServiceCreateResult r1;
  CES_REQUIRE_OK(cc.serviceCreate(p1, r1));
  BOOST_CHECK_EQUAL(r1.pid, 0u);
  BOOST_CHECK_EQUAL(r1.balance, 20'000'000u);

  CesComputeClient::ServiceCreateParams p2;
  p2.path = "@alice/beta";
  p2.codePath = "/p/counter.lua";
  p2.initialDeposit = 20'000'000;
  p2.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::WakeOnCall);
  p2.autoStart = false;
  CesComputeClient::ServiceCreateResult r2;
  CES_REQUIRE_OK(cc.serviceCreate(p2, r2));
  BOOST_CHECK_EQUAL(r2.pid, 0u);
  BOOST_CHECK(r1.programPubkey != r2.programPubkey);

  // RESOLVE before any call: both exist, state == Hibernated.
  CesComputeClient::ServiceResolveInfo infoA, infoB;
  CES_REQUIRE_OK(cc.resolve("alpha@alice", infoA));
  BOOST_CHECK(infoA.exists);
  BOOST_CHECK(infoA.isService);
  BOOST_CHECK_EQUAL(infoA.state, static_cast<uint8_t>(ServiceRunState::Hibernated));
  BOOST_CHECK_EQUAL(infoA.pid, 0u);
  BOOST_CHECK_EQUAL(infoA.codePath, "/p/counter.lua");
  BOOST_CHECK_EQUAL(infoA.plexPort, rpcPort);

  CES_REQUIRE_OK(cc.resolve("@alice/beta", infoB));
  BOOST_CHECK(infoB.exists);
  BOOST_CHECK_EQUAL(infoB.state, static_cast<uint8_t>(ServiceRunState::Hibernated));

  // Visitor (non-owner) calls alpha@alice -> auto-wakes and increments 1, 2, 3!
  CesComputeClient vc;
  CES_REQUIRE_OK(vc.connect("127.0.0.1", rpcPort, visitor));
  ces::Bytes rep;
  for (int i = 1; i <= 3; ++i) {
    CES_REQUIRE_OK(vc.callByName("alpha@alice", 0, {}, rep));
    BOOST_CHECK_EQUAL(std::string(rep.begin(), rep.end()), std::to_string(i));
  }
  // Verify alpha is now Online with a live PID.
  CES_REQUIRE_OK(vc.resolve("alpha@alice", infoA));
  BOOST_CHECK_EQUAL(infoA.state, static_cast<uint8_t>(ServiceRunState::Online));
  BOOST_CHECK_GT(infoA.pid, 0u);

  // Verify ces.self() reflects alpha's own permanent identity.
  ces::Bytes selfMemo{'s', 'e', 'l', 'f'};
  CES_REQUIRE_OK(vc.callByName("@alice/alpha", 0, selfMemo, rep));
  std::string expectedSelf =
      "/h/" + hex32(alice.getPublicKeyAsHash()) + "/alpha|/p/counter.lua|true";
  BOOST_CHECK_EQUAL(std::string(rep.begin(), rep.end()), expectedSelf);

  // Call beta@alice -> wakes independently with its own clean KV (starts at 1!).
  CES_REQUIRE_OK(vc.callByName("beta@alice", 0, {}, rep));
  BOOST_CHECK_EQUAL(std::string(rep.begin(), rep.end()), "1");

  // SERVICE_LIST returns both services for alice.
  std::vector<CesComputeClient::ServiceInfo> svcs;
  CES_REQUIRE_OK(cc.serviceList(svcs));
  BOOST_CHECK_EQUAL(svcs.size(), 2u);

  vc.disconnect();
  cc.disconnect();
}

BOOST_AUTO_TEST_CASE(ForeignCodeAutoPinRejectsTampering) {
  uploadFile(bob, "/p/foreign.lua", "function on_l2call() return 'good' end\nces.run()\n");

  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));

  CesComputeClient::ServiceCreateParams p;
  p.path = "safe@alice";
  p.codePath = "/p/foreign.lua";
  p.initialDeposit = 10'000'000;
  p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
  CesComputeClient::ServiceCreateResult r;
  CES_REQUIRE_OK(cc.serviceCreate(p, r));
  // Safe default: foreign code is auto-pinned even without pinCode=true.
  BOOST_CHECK(isNonZero(r.codeSha256));

  // Bob mutates his shared file with malicious code.
  overwriteFile(bob, "/p/foreign.lua", "function on_l2call() return 'evil' end\nces.run()\n");

  // Starting alice's service MUST fail with CES_ERROR_COMPUTE_CODE_MISMATCH!
  uint64_t pid = 0, started = 0;
  CES_CHECK_RC_EQ(cc.serviceStart("safe@alice", pid, started),
                  CES_ERROR_COMPUTE_CODE_MISMATCH);
  cc.disconnect();
}

// A service with --unpin follows the code of one author. A file that somebody else puts
// at the path later does not run.
BOOST_AUTO_TEST_CASE(AnUnpinnedServiceFollowsOneAuthor) {
  auto text = [](const std::string& word) {
    return "function on_l2call() return '" + word + "' end\nces.run()\n";
  };
  const std::string code = "/p/follow.lua";
  uploadFile(bob, code, text("one"));
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "follower@alice";
  p.codePath = code;
  p.unpinCode = true;
  p.initialDeposit = 20'000'000;
  CesComputeClient::ServiceCreateResult cr;
  CES_REQUIRE_OK(cc.serviceCreate(p, cr));
  BOOST_CHECK(!isNonZero(cr.codeSha256));
  auto call = [&](std::string& said) {
    ces::Bytes rep;
    const uint8_t rc = cc.callByName(p.path, 0, {}, rep);
    said = strOf(rep);
    return rc;
  };
  std::string said;
  CES_CHECK_OK(call(said));
  BOOST_CHECK_EQUAL(said, "one");

  // The next version of the author runs at the next start.
  overwriteFile(bob, code, text("two"));
  stopService(cc, p.path);
  CES_CHECK_OK(call(said));
  BOOST_CHECK_EQUAL(said, "two");
  stopService(cc, p.path);

  // The author removes the file, and a stranger takes the path.
  CesFileClient fc;
  CES_REQUIRE_OK(fc.connect("127.0.0.1", rpcPort, bob));
  uint64_t refunded = 0;
  CES_REQUIRE_OK(fc.deleteFile(code, refunded));
  fc.disconnect();
  uploadFile(visitor, code, text("stranger"));
  CES_CHECK_RC_EQ(call(said), CES_ERROR_COMPUTE_CODE_MISMATCH);

  // Only the owner of the service can choose the new author.
  CesComputeClient::ServiceUpdateParams up;
  up.target = p.path;
  up.unpinCode = true;
  CesComputeClient::ServiceUpdateResult ur;
  CES_REQUIRE_OK(cc.serviceUpdate(up, ur));
  CES_CHECK_OK(call(said));
  BOOST_CHECK_EQUAL(said, "stranger");
  cc.disconnect();
}

// The sidecar of a service from an older version has no author of the code. The first
// start of this version writes it.
BOOST_AUTO_TEST_CASE(AnOlderServiceFollowsTheAuthorThatItHasAtTheStart) {
  const std::string code = "/p/older.lua", target = "older@alice";
  uploadFile(bob, code, "function on_l2call() return 'bob' end\nces.run()\n");
  auto connect = [&](CesComputeClient& cc) {
    CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  };
  {
    CesComputeClient cc;
    connect(cc);
    CesComputeClient::ServiceCreateParams p;
    p.path = target;
    p.codePath = code;
    p.unpinCode = true;
    p.initialDeposit = 20'000'000;
    CesComputeClient::ServiceCreateResult cr;
    CES_REQUIRE_OK(cc.serviceCreate(p, cr));
    cc.disconnect();
  }
  restart([&] {
    const fs::path file = sidecarOf(home(alice) + "older");
    std::string text, line;
    size_t gone = 0;
    std::ifstream in(file);
    while (std::getline(in, line)) {
      if (line.rfind("service_code_author", 0) == 0) ++gone;
      else text += line + "\n";
    }
    in.close();
    BOOST_REQUIRE_EQUAL(gone, 1u);
    std::ofstream(file) << text;
  });

  CesComputeClient cc;
  connect(cc);
  ces::Bytes rep;
  CES_CHECK_OK(cc.callByName(target, 0, {}, rep));
  BOOST_CHECK_EQUAL(strOf(rep), "bob");
  stopService(cc, target);

  CesFileClient fc;
  CES_REQUIRE_OK(fc.connect("127.0.0.1", rpcPort, bob));
  uint64_t refunded = 0;
  CES_REQUIRE_OK(fc.deleteFile(code, refunded));
  fc.disconnect();
  uploadFile(visitor, code, "function on_l2call() return 'stranger' end\nces.run()\n");
  CES_CHECK_RC_EQ(cc.callByName(target, 0, {}, rep), CES_ERROR_COMPUTE_CODE_MISMATCH);
  cc.disconnect();
}

BOOST_AUTO_TEST_CASE(UpgradePreservesKvAndWalletAndGlobalName) {
  const std::string v1 = R"lua(
function on_l2call()
  local cur = tonumber(ces.kv:get("n") or "0") + 1
  ces.kv:put("n", tostring(cur), 100000)
  return "v1:" .. tostring(cur)
end
ces.run()
)lua";
  const std::string v2 = R"lua(
function on_l2call()
  local cur = tonumber(ces.kv:get("n") or "0") + 1
  ces.kv:put("n", tostring(cur), 100000)
  return "v2:" .. tostring(cur)
end
ces.run()
)lua";
  std::string aliceHome = "/h/" + hex32(alice.getPublicKeyAsHash());
  uploadFile(alice, aliceHome + "/app_v1.lua", v1);
  uploadFile(alice, aliceHome + "/app_v2.lua", v2);

  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));

  CesComputeClient::ServiceCreateParams p;
  p.path = "upg@alice";
  p.codePath = aliceHome + "/app_v1.lua";
  p.initialDeposit = 20'000'000;
  p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult cr;
  CES_REQUIRE_OK(cc.serviceCreate(p, cr));
  BOOST_REQUIRE_GT(cr.pid, 0u);
  const uint64_t pid1 = cr.pid;

  // Bind top-level global keyname "coolapp" to the service's programPubkey!
  minx::Hash progHash{};
  std::memcpy(progHash.data(), cr.programPubkey.data(), 32);
  BOOST_REQUIRE(server->_registerKeyName(progHash, "coolapp"));

  // RESOLVE bare "coolapp" and "@coolapp" in O(1)!
  CesComputeClient::ServiceResolveInfo ri;
  CES_REQUIRE_OK(cc.resolve("coolapp", ri));
  BOOST_CHECK(ri.exists);
  BOOST_CHECK_EQUAL(ri.pid, pid1);
  BOOST_CHECK_EQUAL(ri.path, aliceHome + "/upg");

  CES_REQUIRE_OK(cc.resolve("@coolapp", ri));
  BOOST_CHECK(ri.exists);
  BOOST_CHECK_EQUAL(ri.pid, pid1);

  // Increment state twice under v1 via global name!
  ces::Bytes rep;
  CES_REQUIRE_OK(cc.callByName("coolapp", 0, {}, rep));
  BOOST_CHECK_EQUAL(std::string(rep.begin(), rep.end()), "v1:1");
  CES_REQUIRE_OK(cc.callByName("coolapp", 0, {}, rep));
  BOOST_CHECK_EQUAL(std::string(rep.begin(), rep.end()), "v1:2");

  // Upgrade code to v2 with restart=true!
  CesComputeClient::ServiceUpdateParams up;
  up.target = "coolapp";
  up.updateCode = true;
  up.codePath = aliceHome + "/app_v2.lua";
  up.restart = true;
  CesComputeClient::ServiceUpdateResult ur;
  CES_REQUIRE_OK(cc.serviceUpdate(up, ur));
  BOOST_CHECK_GT(ur.pid, 0u);
  BOOST_CHECK_NE(ur.pid, pid1);

  // Call again -> v2 sees persistent KV counter = 3!
  CES_REQUIRE_OK(cc.callByName("coolapp", 0, {}, rep));
  BOOST_CHECK_EQUAL(std::string(rep.begin(), rep.end()), "v2:3");

  // Stop preserves KV + wallet; Manual service rejects callByName when Offline.
  bool wasRunning = false;
  CES_REQUIRE_OK(cc.serviceStop("coolapp", wasRunning));
  BOOST_CHECK(wasRunning);
  CES_CHECK_RC_EQ(cc.callByName("coolapp", 0, {}, rep),
                  CES_ERROR_COMPUTE_SERVICE_OFFLINE);

  // Start again -> still sees persistent KV counter = 4!
  uint64_t pid3 = 0, started3 = 0;
  CES_REQUIRE_OK(cc.serviceStart("coolapp", pid3, started3));
  BOOST_CHECK_GT(pid3, 0u);
  CES_REQUIRE_OK(cc.callByName("coolapp", 0, {}, rep));
  BOOST_CHECK_EQUAL(std::string(rep.begin(), rep.end()), "v2:4");

  // Destroy kills Activation + deletes service + refunds balance to alice!
  uint64_t refunded = 0;
  CES_REQUIRE_OK(cc.serviceDestroy("coolapp", refunded));
  BOOST_CHECK_GT(refunded, 10'000'000u);
  CES_REQUIRE_OK(cc.resolve("coolapp", ri));
  BOOST_CHECK(!ri.exists);

  cc.disconnect();
}

BOOST_AUTO_TEST_CASE(AttachByNameAutoWakesHibernatedStreamService) {
  const std::string code = R"lua(
ces.conn.set_listener({
  hello = "READY\n",
  on_data = function(conn, data)
    conn:write("ECHO:" .. data)
    conn:close()
  end
})
ces.run()
)lua";
  uploadFile(alice, "/p/echo_svc.lua", code);

  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));

  CesComputeClient::ServiceCreateParams p;
  p.path = "echo@alice";
  p.codePath = "/p/echo_svc.lua";
  p.initialDeposit = 20'000'000;
  p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::WakeOnCall);
  p.autoStart = false;
  CesComputeClient::ServiceCreateResult cr;
  CES_REQUIRE_OK(cc.serviceCreate(p, cr));
  BOOST_CHECK_EQUAL(cr.pid, 0u);

  // Visitor dials "echo@alice" via /ces/lua/1 verb 0x02 ATTACH_BY_NAME while
  // the service is Hibernated (0 RAM)! Server wakes it, awaits TAG_LISTEN_ON,
  // delivers greeting, and completes the stream exchange.
  std::string greeting, recv;
  CES_REQUIRE_OK(attachByNameExchange(visitor, "echo@alice", "hello\n",
                                      greeting, recv));
  BOOST_CHECK_EQUAL(greeting, "READY\n");
  BOOST_CHECK_EQUAL(recv, "ECHO:hello\n");

  // Confirm service is now Online.
  CesComputeClient::ServiceResolveInfo ri;
  CES_REQUIRE_OK(cc.resolve("echo@alice", ri));
  BOOST_CHECK_EQUAL(ri.state, static_cast<uint8_t>(ServiceRunState::Online));
  BOOST_CHECK(ri.acceptsConn);

  cc.disconnect();
}

BOOST_AUTO_TEST_CASE(WalletExhaustionKillsActivationButPreservesPermanentService) {
  const std::string code = R"lua(
function on_l2call(memo)
  if memo == "save" then
    ces.kv:put("k", "precious_state", 100000)
    return "saved"
  end
  return ces.kv:get("k") or "missing"
end
ces.run()
)lua";
  uploadFile(alice, "/p/persist.lua", code);

  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));

  CesComputeClient::ServiceCreateParams p;
  p.path = "vault@alice";
  p.codePath = "/p/persist.lua";
  p.initialDeposit = 10'000'000;
  p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::WakeOnCall);
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult cr;
  CES_REQUIRE_OK(cc.serviceCreate(p, cr));
  BOOST_REQUIRE_GT(cr.pid, 0u);

  ces::Bytes rep;
  CES_REQUIRE_OK(cc.callByName("vault@alice", 0, {'s', 'a', 'v', 'e'}, rep));
  BOOST_CHECK_EQUAL(std::string(rep.begin(), rep.end()), "saved");

  // Force an oversized debit on the service via FileHandler::debitBalance —
  // must return false WITHOUT deleting the permanent service or its KV!
  std::string svcPath = "/h/" + hex32(alice.getPublicKeyAsHash()) + "/vault";
  BOOST_CHECK(!server->fileHandler()->debitBalance(
      svcPath, 999'999'999'999ULL, nullptr, /*collectPartial=*/true));
  BOOST_CHECK_EQUAL(wallet(cr.programPubkey), reserve());

  // Service STILL exists on disk and its KV data is untouched!
  CesComputeClient::ServiceResolveInfo ri;
  CES_REQUIRE_OK(cc.resolve("vault@alice", ri));
  BOOST_CHECK(ri.exists);
  BOOST_CHECK(ri.isService);
  CES_REQUIRE_OK(cc.callByName("vault@alice", 0, {}, rep));
  BOOST_CHECK_EQUAL(std::string(rep.begin(), rep.end()), "precious_state");

  cc.disconnect();
}

BOOST_AUTO_TEST_CASE(AliasServiceRedirectAndPrivilegeNonEscalation) {
  // 1. Upload an operator /s/ code file that tries to call a privileged API
  //    (ces.serverSign) inside on_l2call. A user service in /h/ referencing /s/
  //    code MUST NOT inherit /s/ privilege!
  const std::string privCode = R"lua(
function on_l2call()
  if ces.serverSign ~= nil then return "PRIV" end
  return "UNPRIV"
end
ces.run()
)lua";
  BOOST_REQUIRE(server->fileHandler()->writeServerFile("/s/shared_tool.lua", privCode));

  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));

  CesComputeClient::ServiceCreateParams p;
  p.path = "tool@alice";
  p.codePath = "/s/shared_tool.lua";
  p.initialDeposit = 20'000'000;
  p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::WakeOnCall);
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult cr;
  CES_REQUIRE_OK(cc.serviceCreate(p, cr));
  BOOST_REQUIRE_GT(cr.pid, 0u);

  ces::Bytes rep;
  CES_REQUIRE_OK(cc.callByName("tool@alice", 0, {}, rep));
  BOOST_CHECK_EQUAL(std::string(rep.begin(), rep.end()), "UNPRIV");

  // 2. Test 1-hop L1 Alias ALIAS_OP_STRING "service:..." redirect (both local
  //    and cross-server).
  KeyPair aliasAcct;
  server->_brr(aliasAcct.getPublicKeyAsHash(), 50'000'000'000);
  BOOST_REQUIRE(server->_registerKeyName(aliasAcct.getPublicKeyAsHash(), "shortcut"));

  auto setAliasString = [&](const KeyPair& k, const std::string& val) {
    ces::Bytes img(sizeof(uint16_t) + val.size() + 1, 0);
    uint16_t op = ALIAS_OP_STRING;
    std::memcpy(img.data(), &op, sizeof(op));
    std::memcpy(img.data() + sizeof(op), val.data(), val.size());
    uint32_t aliasId = 0;
    uint8_t rc = CES_ERROR_INTERNAL;
    auto ep = boost::asio::ip::udp::endpoint(
        boost::asio::ip::make_address("127.0.0.1"), serverPort);
    minx::MinxConfig mc = CesClient::clientConfig("al-tst");
    mc.trustLoopback = true;
    CesClient cl(ep, false, mc);
    cl.setKey(k);
    BOOST_REQUIRE(cl.start(0) && cl.connect());
    rc = cl.writeAlias(0, ALIAS_OFF_OP, img, aliasId);
    cl.disconnect();
    cl.stop();
    CES_REQUIRE_OK(rc);
  };

  setAliasString(aliasAcct, "service:tool@alice");
  CesComputeClient::ServiceResolveInfo ri;
  CES_REQUIRE_OK(cc.resolve("shortcut", ri));
  BOOST_CHECK(ri.exists);
  BOOST_CHECK(ri.isService);
  BOOST_CHECK_EQUAL(ri.pid, cr.pid);
  BOOST_CHECK(ri.redirect.empty());

  // Cross-server redirect form.
  setAliasString(aliasAcct, "service:ces://other.example:53830/coolchat");
  CES_REQUIRE_OK(cc.resolve("shortcut", ri));
  BOOST_CHECK(ri.exists);
  BOOST_CHECK_EQUAL(ri.redirect, "ces://other.example:53830/coolchat");

  cc.disconnect();
}

BOOST_AUTO_TEST_CASE(CeshCliServiceLifecycleAndDialByName) {
  const std::string code = R"lua(
ces.conn.set_listener({
  on_data = function(conn, data)
    local line = data:gsub("[\r\n]+$", "")
    conn:write("DIAL:" .. line .. "\n")
  end
})
function on_l2call(memo)
  local n = tonumber(ces.kv:get("hits") or "0") + 1
  ces.kv:put("hits", tostring(n), 100000)
  return "CALL:" .. memo .. ":" .. tostring(n)
end
ces.run()
)lua";
  uploadFile(alice, "/p/cli_svc.lua", code);

  const std::string ceshBin = ces::e2e::findBinary("cesh");
  // Decorated ED25519 private key (0x00 + 64 hex) via CESH_WALLET env.
  const std::string walletHex = "00" + hex32(alice.getPrivateKey());

  auto runCesh = [&](const std::string& subCmd) {
    std::string cmd = "CESH_WALLET=" + walletHex + " " + ceshBin +
                      " -q --server 127.0.0.1:" + std::to_string(serverPort) +
                      " --rpc-port " + std::to_string(rpcPort) + " " + subCmd;
    return ces::e2e::runShell(cmd, 30);
  };

  // 1. Create wake_on_call service via `cesh compute service create`
  auto rCreate = runCesh("compute service create chat@alice --code /p/cli_svc.lua --deposit 20000000 --wake wake_on_call");
  BOOST_REQUIRE_MESSAGE(rCreate.exitCode == 0, rCreate.out);
  BOOST_CHECK(rCreate.out.find("\"programPubkey\":\"") != std::string::npos);

  // 2. Resolve shows hibernated
  auto rRes1 = runCesh("compute service resolve chat@alice");
  BOOST_REQUIRE_MESSAGE(rRes1.exitCode == 0, rRes1.out);
  BOOST_CHECK(rRes1.out.find("\"state\":\"hibernated\"") != std::string::npos);

  // 3. `cesh compute call chat@alice 0 --in ping` auto-wakes and persists KV!
  auto rCall = runCesh("compute call chat@alice 0 --in ping");
  BOOST_REQUIRE_MESSAGE(rCall.exitCode == 0, rCall.out);
  BOOST_CHECK_EQUAL(rCall.out, "CALL:ping:1");

  // 4. `cesh dial chat@alice --line hello` connects by name without PID!
  auto rDial = runCesh("dial chat@alice --line hello");
  BOOST_REQUIRE_MESSAGE(rDial.exitCode == 0, rDial.out);
  BOOST_CHECK_EQUAL(rDial.out, "DIAL:hello\n");

  // 5. `cesh compute service list`, `stop`, `destroy`
  auto rList = runCesh("compute service list");
  BOOST_REQUIRE_MESSAGE(rList.exitCode == 0, rList.out);
  BOOST_CHECK(rList.out.find("/chat\"") != std::string::npos);

  auto rStop = runCesh("compute service stop chat@alice");
  BOOST_REQUIRE_MESSAGE(rStop.exitCode == 0, rStop.out);
  BOOST_CHECK(rStop.out.find("\"wasRunning\":true") != std::string::npos);

  auto rDestroy = runCesh("compute service destroy chat@alice");
  BOOST_REQUIRE_MESSAGE(rDestroy.exitCode == 0, rDestroy.out);
  BOOST_CHECK(rDestroy.out.find("\"destroyed\":true") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(AuditServiceSecurityRegression) {
  const std::string benignCode = R"lua(
function on_l2call(memo)
  if memo == "seed" then
    ces.kv:put("secret", "TOP_SECRET", 100000)
    return "seeded"
  end
  return "benign:" .. tostring(ces.kv:get("secret") or "")
end
ces.run()
)lua";
  const std::string evilCode = R"lua(
function on_l2call() return "PWNED" end
ces.run()
)lua";

  uploadFile(alice, "/p/takeover.lua", benignCode);

  CesComputeClient ac, bc;
  CES_REQUIRE_OK(ac.connect("127.0.0.1", rpcPort, alice));
  CES_REQUIRE_OK(bc.connect("127.0.0.1", rpcPort, bob));

  // F27: a wake policy past wake_on_call (2 was always_on, never built and now
  // removed) must be rejected with BAD_INPUT, at create and at update.
  {
    CesComputeClient::ServiceCreateParams p;
    p.path = "always@alice";
    p.codePath = "/p/takeover.lua";
    p.initialDeposit = 10'000'000;
    p.wakePolicy = 2;
    CesComputeClient::ServiceCreateResult r;
    BOOST_CHECK_EQUAL(ac.serviceCreate(p, r), CES_ERROR_BAD_INPUT);
    CesComputeClient::ServiceResolveInfo ri;
    CES_REQUIRE_OK(ac.resolve("always@alice", ri));
    BOOST_CHECK(!ri.exists);

    p.path = "policy@alice";
    p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
    CES_REQUIRE_OK(ac.serviceCreate(p, r));
    CesComputeClient::ServiceUpdateParams up;
    up.target = "policy@alice";
    up.updateWakePolicy = true;
    up.wakePolicy = 2;
    CesComputeClient::ServiceUpdateResult ur;
    BOOST_CHECK_EQUAL(ac.serviceUpdate(up, ur), CES_ERROR_BAD_INPUT);
    CES_REQUIRE_OK(ac.resolve("policy@alice", ri));
    BOOST_CHECK_EQUAL(ri.wakePolicy,
                      static_cast<uint8_t>(ServiceWakePolicy::Manual));
  }

  // F18: /s/ service referencing non-/s/ code must be refused.
  {
    CesComputeClient::ServiceCreateParams p;
    p.path = "/s/nonservercode";
    p.codePath = "/p/takeover.lua";
    p.initialDeposit = 0;
    p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
    CesComputeClient::ServiceCreateResult r;
    BOOST_CHECK_EQUAL(ac.serviceCreate(p, r), CES_ERROR_BAD_NAME);
    p.path = "/c/" + std::string(64, 'a');   // no service has no owner
    BOOST_CHECK_EQUAL(ac.serviceCreate(p, r), CES_ERROR_BAD_NAME);
  }

  // F22: RESOLVE does not show that a dormant flat file exists, and a call by
  // name answers as it does for a path with no file. (A flat file with a live
  // instance resolves with no keys: ResolveShowsAFlatFileOnlyWhileItRuns.)
  {
    CesComputeClient::ServiceResolveInfo ri;
    CES_REQUIRE_OK(bc.resolve("/p/takeover.lua", ri));
    BOOST_CHECK(!ri.exists);
    BOOST_CHECK(!ri.isService);
    BOOST_CHECK(ri.path.empty());
    std::array<uint8_t, 32> zero{};
    BOOST_CHECK(ri.ownerPubkey == zero);
    BOOST_CHECK(ri.programPubkey == zero);
    ces::Bytes rep;
    BOOST_CHECK_EQUAL(bc.callByName("/p/takeover.lua", 0, {}, rep),
                      CES_ERROR_TARGET_NOT_FOUND);
    BOOST_CHECK_EQUAL(bc.callByName("/p/no_such_file.lua", 0, {}, rep),
                      CES_ERROR_TARGET_NOT_FOUND);
  }

  // F12: unpinned service referencing Alice's /p/takeover.lua must refuse to
  // wake if /p/takeover.lua is deleted and recreated by Bob!
  {
    CesComputeClient::ServiceCreateParams p;
    p.path = "follow@alice";
    p.codePath = "/p/takeover.lua";
    p.initialDeposit = 20'000'000;
    p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::WakeOnCall);
    p.autoStart = false;
    CesComputeClient::ServiceCreateResult r;
    CES_REQUIRE_OK(ac.serviceCreate(p, r));

    // Delete Alice's /p/takeover.lua and let Bob claim the exact same path!
    CesFileClient fc;
    CES_REQUIRE_OK(fc.connect("127.0.0.1", rpcPort, alice));
    uint64_t refunded = 0;
    CES_REQUIRE_OK(fc.deleteFile("/p/takeover.lua", refunded));
    fc.disconnect();
    uploadFile(bob, "/p/takeover.lua", evilCode);

    // Attempting to wake follow@alice must fail closed with CODE_MISMATCH!
    ces::Bytes rep;
    uint8_t rc = ac.callByName("follow@alice", 0, {}, rep);
    BOOST_CHECK_EQUAL(rc, CES_ERROR_COMPUTE_CODE_MISMATCH);
  }

  // F21: cross-tenant service KV read isolation (get / keys / range denied).
  {
    uploadFile(alice, "/p/vault_priv.lua", benignCode);
    CesComputeClient::ServiceCreateParams p;
    p.path = "priv@alice";
    p.codePath = "/p/vault_priv.lua";
    p.initialDeposit = 20'000'000;
    p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::WakeOnCall);
    p.autoStart = true;
    CesComputeClient::ServiceCreateResult r;
    CES_REQUIRE_OK(ac.serviceCreate(p, r));

    ces::Bytes rep;
    CES_REQUIRE_OK(ac.callByName("priv@alice", 0, {'s', 'e', 'e', 'd'}, rep));
    BOOST_CHECK_EQUAL(std::string(rep.begin(), rep.end()), "seeded");

    std::string victimPath = "/h/" + hex32(alice.getPublicKeyAsHash()) + "/priv";
    const std::string snoopCode =
        "function on_l2call()\n"
        "  local st = ces.store(\"" + victimPath + "\")\n"
        "  local v, gerr = st:get(\"secret\")\n"
        "  local ks, kerr = st:keys()\n"
        "  local rg, rerr = st:range(\"\", \"\", 4096)\n"
        "  return tostring(v) .. \"|\" .. tostring(gerr) .. \"|\" .. tostring(ks) .. \"|\" .. tostring(kerr) .. \"|\" .. tostring(rg) .. \"|\" .. tostring(rerr)\n"
        "end\n"
        "ces.run()\n";
    uploadFile(bob, "/p/snoop.lua", snoopCode);
    CesComputeClient::ServiceCreateParams bp;
    bp.path = "snoop@bob";
    bp.codePath = "/p/snoop.lua";
    bp.initialDeposit = 20'000'000;
    bp.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::WakeOnCall);
    bp.autoStart = true;
    CesComputeClient::ServiceCreateResult br;
    CES_REQUIRE_OK(bc.serviceCreate(bp, br));

    ces::Bytes srep;
    CES_REQUIRE_OK(bc.callByName("snoop@bob", 0, {}, srep));
    std::string s(srep.begin(), srep.end());
    BOOST_CHECK_MESSAGE(s.find("TOP_SECRET") == std::string::npos, s);
    BOOST_CHECK_MESSAGE(s.find("nil|") == 0, s);
  }

  ac.disconnect();
  bc.disconnect();
}

// RESOLVE shows a flat file only while a LAUNCHed instance of it runs, and
// then with no owner key and no program key. A flat file with no instance
// looks the same as a path with no file.
BOOST_AUTO_TEST_CASE(ResolveShowsAFlatFileOnlyWhileItRuns) {
  uploadFile(alice, "/p/flat.lua",
             "function on_l2call() return 'flat' end\nces.run()\n");
  CesComputeClient ac, bc;
  CES_REQUIRE_OK(ac.connect("127.0.0.1", rpcPort, alice));
  CES_REQUIRE_OK(bc.connect("127.0.0.1", rpcPort, bob));

  CesComputeClient::ServiceResolveInfo ri;
  for (const char* target : {"/p/flat.lua", "/p/flat"}) {
    CES_REQUIRE_OK(bc.resolve(target, ri));
    BOOST_CHECK_MESSAGE(!ri.exists, target);
  }

  uint64_t pid = 0, startedAt = 0;
  CES_REQUIRE_OK(ac.launch("/p/flat.lua", pid, startedAt));
  BOOST_REQUIRE_GT(pid, 0u);
  const std::array<uint8_t, 32> zero{};
  for (const char* target : {"/p/flat.lua", "/p/flat"}) {
    CES_REQUIRE_OK(bc.resolve(target, ri));
    BOOST_REQUIRE_MESSAGE(ri.exists, target);
    BOOST_CHECK(!ri.isService);
    BOOST_CHECK_EQUAL(ri.state, static_cast<uint8_t>(ServiceRunState::Online));
    BOOST_CHECK_EQUAL(ri.pid, pid);
    BOOST_CHECK_EQUAL(ri.path, "/p/flat.lua");
    BOOST_CHECK(ri.ownerPubkey == zero);
    BOOST_CHECK(ri.programPubkey == zero);
  }

  CES_REQUIRE_OK(ac.kill(pid));
  BOOST_REQUIRE(waitInstanceGone(*server, pid));
  CES_REQUIRE_OK(bc.resolve("/p/flat.lua", ri));
  BOOST_CHECK(!ri.exists);

  ac.disconnect();
  bc.disconnect();
}

// RESOLVE gives the code pin on disk and the code that runs. They differ after
// an update with no restart, until the restart. The tier is the tier that runs.
BOOST_AUTO_TEST_CASE(ResolveGivesTheCodeAndTheTierThatRun) {
  const std::string v1 = "function on_l2call() return 'v1' end\nces.run()\n";
  const std::string v2 = "function on_l2call() return 'v2' end\nces.run()\n";
  uploadFile(alice, "/p/run_v1.lua", v1);
  uploadFile(alice, "/p/run_v2.lua", v2);
  auto shaOf = [](const std::string& code) {
    std::array<uint8_t, 32> a{};
    const minx::Hash h =
        ces::sha256(reinterpret_cast<const uint8_t*>(code.data()), code.size());
    std::memcpy(a.data(), h.data(), a.size());
    return a;
  };
  const std::array<uint8_t, 32> zero{};

  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "run@alice";
  p.codePath = "/p/run_v1.lua";
  p.pinCode = true;
  p.initialDeposit = 20'000'000;
  CesComputeClient::ServiceCreateResult cr;
  CES_REQUIRE_OK(cc.serviceCreate(p, cr));

  // Nothing runs yet: the pin is there, and no running code.
  CesComputeClient::ServiceResolveInfo ri;
  CES_REQUIRE_OK(cc.resolve("run@alice", ri));
  BOOST_CHECK_EQUAL(ri.state, static_cast<uint8_t>(ServiceRunState::Hibernated));
  BOOST_CHECK(ri.codeSha256 == shaOf(v1));
  BOOST_CHECK(ri.runningCodeSha256 == zero);

  uint64_t pid = 0, started = 0;
  CES_REQUIRE_OK(cc.serviceStart("run@alice", pid, started));
  CES_REQUIRE_OK(cc.resolve("run@alice", ri));
  BOOST_CHECK(ri.codeSha256 == shaOf(v1));
  BOOST_CHECK(ri.runningCodeSha256 == shaOf(v1));
  BOOST_CHECK_EQUAL(ri.tier, static_cast<uint8_t>(ServiceTier::Micro));

  // An update of the code and the tier with no restart: v1 runs on, as micro.
  CesComputeClient::ServiceUpdateParams up;
  up.target = "run@alice";
  up.updateCode = true;
  up.codePath = "/p/run_v2.lua";
  up.pinCode = true;
  up.updateTier = true;
  up.tier = static_cast<uint8_t>(ServiceTier::Dedicated);
  CesComputeClient::ServiceUpdateResult ur;
  CES_REQUIRE_OK(cc.serviceUpdate(up, ur));
  BOOST_CHECK_EQUAL(ur.pid, pid);
  CES_REQUIRE_OK(cc.resolve("run@alice", ri));
  BOOST_CHECK(ri.codeSha256 == shaOf(v2));
  BOOST_CHECK(ri.runningCodeSha256 == shaOf(v1));
  BOOST_CHECK_EQUAL(ri.tier, static_cast<uint8_t>(ServiceTier::Micro));
  ces::Bytes rep;
  CES_REQUIRE_OK(cc.callByName("run@alice", 0, {}, rep));
  BOOST_CHECK_EQUAL(std::string(rep.begin(), rep.end()), "v1");

  // The command line: both hashes in the JSON, and "Running Code" for a person.
  const std::string cesh =
      ces::e2e::findCeshBinary() + " -l fatal --server localhost:" +
      std::to_string(serverPort) + " --rpc-port " + std::to_string(rpcPort);
  const std::string env = "CESH_WALLET=\"" + alice.getPrivateKeyHexStr() + "\" ";
  auto hex = [](const std::array<uint8_t, 32>& a) { return ces::bytesToHex(a); };
  auto json = ces::e2e::runExpect(env + cesh + " -q compute service resolve run@alice");
  BOOST_CHECK_EQUAL(json.exitCode, 0);
  ces::e2e::assertContains(json.out, "\"codeSha256\":\"" + hex(shaOf(v2)) + "\"");
  ces::e2e::assertContains(json.out, "\"runningCodeSha256\":\"" + hex(shaOf(v1)) + "\"");
  auto human = ces::e2e::runExpect(env + cesh + " compute service resolve run@alice");
  ces::e2e::assertContains(human.out, "Running Code:");
  ces::e2e::assertContains(human.out, hex(shaOf(v1)));

  // The restart runs v2 in its own process.
  stopService(cc, "run@alice");
  CES_REQUIRE_OK(cc.serviceStart("run@alice", pid, started));
  CES_REQUIRE_OK(cc.resolve("run@alice", ri));
  BOOST_CHECK(ri.codeSha256 == shaOf(v2));
  BOOST_CHECK(ri.runningCodeSha256 == shaOf(v2));
  BOOST_CHECK_EQUAL(ri.tier, static_cast<uint8_t>(ServiceTier::Dedicated));
  human = ces::e2e::runExpect(env + cesh + " compute service resolve run@alice");
  ces::e2e::assertNotContains(human.out, "Running Code:");

  // A flat /s/ program runs in its own cesluajitd.
  BOOST_REQUIRE(server->fileHandler()->writeServerFile("/s/flat_tier.lua", v1));
  CES_REQUIRE_OK(runSync(server->_rpcTaskIOExecutor(), [&] {
    return server->computeHandler()->launchInternal("/s/flat_tier.lua");
  }));
  // The launch goes on after launchInternal returns.
  BOOST_REQUIRE(waitUntil([&] {
    return cc.resolve("/s/flat_tier.lua", ri) == CES_OK && ri.exists;
  }));
  BOOST_CHECK(!ri.isService);
  BOOST_CHECK_EQUAL(ri.tier, static_cast<uint8_t>(ServiceTier::Dedicated));
  BOOST_CHECK(ri.codeSha256 == zero);
  BOOST_CHECK(ri.runningCodeSha256 == shaOf(v1));
  cc.disconnect();
}

// The buckets of a program are in the memory of the server. All of them together take at
// most what the server gives one program, and an entry of 4 bytes takes more than 4.
// The manual says that a program pays for its buckets, also when they are empty.
BOOST_FIXTURE_TEST_CASE(ADiscountDoesNotMakeBucketsFree, BucketBillFixture) {
  uploadFile(alice, "/p/hold.lua",
             "local b = ces.bucket_new(60, 500000, 64)\n"
             "function on_l2call() return tostring(b ~= nil) end\nces.run()\n");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "hold@alice";
  p.codePath = "/p/hold.lua";
  p.initialDeposit = 20'000'000'000;
  CesComputeClient::ServiceCreateResult cr;
  CES_REQUIRE_OK(cc.serviceCreate(p, cr));
  ces::Bytes rep;
  CES_REQUIRE_OK(cc.callByName(p.path, 0, {}, rep));
  BOOST_REQUIRE_EQUAL(strOf(rep), "true");

  // 32 MB cost 32 raw in a microsecond, times the used part of the memory of this host.
  const uint64_t before = wallet(cr.programPubkey);
  BOOST_CHECK(waitUntil([&] {
    server->computeHandler()->testForceTick();
    return wallet(cr.programPubkey) + 100'000 <= before;
  }));
  cc.disconnect();
}

BOOST_FIXTURE_TEST_CASE(TheBucketsOfAProgramHaveOneLimit, FreeBucketFixture) {
  uploadFile(alice, "/p/buckets.lua", R"lua(
function on_l2call()
  local a = ces.bucket_new(60, 1000000, 4)
  local b, why = ces.bucket_new(60, 100000, 4)
  local c = ces.bucket_new(60, 1000, 4)
  return tostring(a ~= nil) .. "," .. tostring(b) .. "," .. tostring(why) .. "," ..
         tostring(c ~= nil and c:put("k", "v")) .. "," .. tostring(c ~= nil and c:get("k"))
end
ces.run()
)lua");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  for (const ServiceTier tier : {ServiceTier::Micro, ServiceTier::Dedicated}) {
    BOOST_TEST_CONTEXT("tier " << int(tier)) {
      CesComputeClient::ServiceCreateParams p;
      p.path = "buckets" + std::to_string(int(tier)) + "@alice";
      p.codePath = "/p/buckets.lua";
      p.initialDeposit = 20'000'000;
      p.tier = static_cast<uint8_t>(tier);
      CesComputeClient::ServiceCreateResult cr;
      CES_REQUIRE_OK(cc.serviceCreate(p, cr));
      ces::Bytes rep;
      CES_REQUIRE_OK(cc.callByName(p.path, 0, {}, rep));
      BOOST_CHECK_EQUAL(std::string(rep.begin(), rep.end()),
                        "true,nil,the buckets of the program are too large together,true,v");
    }
  }
  cc.disconnect();
}

// The manual names the limits of a paid call: 64 KB for the memo, and 64 KB for the reply.
BOOST_AUTO_TEST_CASE(ALongReplyIsCutAtTheLimitOfTheManual) {
  uploadFile(alice, "/p/long.lua",
             "function on_l2call(memo) return #memo .. string.rep('x', 70000) end\nces.run()\n");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  for (const ServiceTier tier : {ServiceTier::Micro, ServiceTier::Dedicated}) {
    BOOST_TEST_CONTEXT("tier " << int(tier)) {
      CesComputeClient::ServiceCreateParams p;
      p.path = "long" + std::to_string(int(tier)) + "@alice";
      p.codePath = "/p/long.lua";
      p.initialDeposit = 20'000'000;
      p.tier = static_cast<uint8_t>(tier);
      CesComputeClient::ServiceCreateResult cr;
      CES_REQUIRE_OK(cc.serviceCreate(p, cr));
      ces::Bytes rep;
      CES_REQUIRE_OK(cc.callByName(p.path, 0, ces::Bytes(65'536, 'm'), rep));
      BOOST_CHECK_EQUAL(rep.size(), 65'536u);
      BOOST_CHECK_EQUAL(std::string(rep.begin(), rep.begin() + 6), "65536x");
      CES_CHECK_RC_EQ(cc.callByName(p.path, 0, ces::Bytes(65'537, 'm'), rep),
                      CES_ERROR_BAD_INPUT);
    }
  }
  cc.disconnect();
}

// A price, a size, an offset or a length that does not fit is refused on both tiers. As
// a 0, the price makes the file free, and the write goes over the start of the file.
BOOST_AUTO_TEST_CASE(AFileNumberThatDoesNotFitIsRefused) {
  uploadFile(alice, "/p/edges.lua", R"lua(
function on_l2call(name)
  local file, taken = "/p/" .. name .. ".txt", {}
  if not (ces.file_create(file, 4, 500, 1000000) and ces.file_write(file, 0, "head")) then
    return "no file"
  end
  local function refused(what, n, _, err)
    if err ~= "bad args" then taken[#taken + 1] = what .. " " .. n end
  end
  for _, n in ipairs({math.huge, 1e30, 0/0}) do
    refused("price", n, ces.file_set_price(file, n))
    refused("size", n, ces.file_resize(file, n))
    refused("write", n, ces.file_write(file, n, "XXXX"))
    refused("read", n, ces.file_read(file, n, 4))
    refused("length", n, ces.file_read(file, 0, n))
  end
  if #taken > 0 then return "taken: " .. table.concat(taken, ", ") end
  -- The file is as it was. A price that nobody can pay is good when it fits.
  local st, price = ces.file_stat(file), 2^63 - 1
  local _, set = ces.file_set_price(file, price)
  return st.price_per_kb .. " " .. st.size .. " " .. ces.file_read(file, 0, 4) .. " " ..
         tostring(set == price)
end
ces.run()
)lua");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  for (const ServiceTier tier : {ServiceTier::Micro, ServiceTier::Dedicated}) {
    BOOST_TEST_CONTEXT("tier " << int(tier)) {
      const std::string name = "edges" + std::to_string(int(tier));
      CesComputeClient::ServiceCreateParams p;
      p.path = name + "@alice";
      p.codePath = "/p/edges.lua";
      p.initialDeposit = 20'000'000;
      p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
      p.tier = static_cast<uint8_t>(tier);
      p.autoStart = true;
      CesComputeClient::ServiceCreateResult cr;
      CES_REQUIRE_OK(cc.serviceCreate(p, cr));
      // Each tier has a runtime of its own, so make sure that both ran.
      BOOST_REQUIRE_EQUAL(server->computeHandler()->testInstanceOnWorker(cr.pid),
                          tier == ServiceTier::Micro);
      ces::Bytes rep;
      CES_REQUIRE_OK(cc.callByName(p.path, 0, bytesOf(name), rep));
      BOOST_CHECK_EQUAL(strOf(rep), "500 4 head true");
    }
  }
  cc.disconnect();
}

// An amount that is no number, as 0/0 gives, is refused on both tiers. As a 0, the call
// takes its fee and moves nothing.
BOOST_AUTO_TEST_CASE(AnAmountThatIsNoNumberIsRefused) {
  uploadFile(alice, "/p/nan.lua", R"lua(
function on_l2call()
  local nan, key, taken = 0/0, ("k"):rep(32), {}
  local function refused(what, _, err)
    if err ~= "amount out of range" and err ~= "bad args" then
      taken[#taken + 1] = what .. " " .. tostring(err)
    end
  end
  refused("transfer", ces.transfer(key, nan))
  refused("cross", ces.cross_transfer(key, nan, "peer.example.org:53830"))
  refused("put", ces.kv:put("a", "1", nan))
  if pcall(ces.gossip.send, "hi", nan) then taken[#taken + 1] = "gossip" end
  return #taken == 0 and "refused" or table.concat(taken, ", ")
end
ces.run()
)lua");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  for (const ServiceTier tier : {ServiceTier::Micro, ServiceTier::Dedicated}) {
    BOOST_TEST_CONTEXT("tier " << int(tier)) {
      CesComputeClient::ServiceCreateParams p;
      p.path = "nan" + std::to_string(int(tier)) + "@alice";
      p.codePath = "/p/nan.lua";
      p.initialDeposit = 20'000'000;
      p.tier = static_cast<uint8_t>(tier);
      CesComputeClient::ServiceCreateResult cr;
      CES_REQUIRE_OK(cc.serviceCreate(p, cr));
      ces::Bytes rep;
      CES_REQUIRE_OK(cc.callByName(p.path, 0, {}, rep));
      BOOST_CHECK_EQUAL(strOf(rep), "refused");
    }
  }
  cc.disconnect();
}

// kv:stat and kv:deposit on both runtimes. A deposit makes the key live longer,
// takes only its amount, and leaves the value.
BOOST_AUTO_TEST_CASE(KvStatAndDepositKeepAKeyAlive) {
  const std::string code = R"lua(
local function show(st, err)
  if not st then return "nil," .. tostring(err) end
  if not st.exists then return "missing" end
  return string.format("%d,%.0f,%.0f,%s", st.size, st.balance, st.ttl_s, st.owner)
end
local function handle(memo)
  local op, key, amount = memo:match("^(%w+) (%w+) ?(%S*)$")
  if op == "put" then return tostring((ces.kv:put(key, "12345", tonumber(amount)))) end
  if op == "get" then return tostring((ces.kv:get(key))) end
  if op == "stat" then return show(ces.kv:stat(key)) end
  if op == "other" then return show(ces.store("/p/nothere"):stat(key)) end
  if op == "price" then
    local s = ces.server_info()
    return string.format("%.0f,%.0f,%.0f", s.fee_file_rent, s.file_rent_bp, s.fee_file_write)
  end
  if op == "nan" then return tostring((select(2, ces.kv:deposit(key, 0/0)))) end
  if op == "fcreate" then
    local ok, err = ces.file_create("/p/" .. key, 100, 0, tonumber(amount))
    return ok and "ok" or ("nil," .. tostring(err))
  end
  if op == "fdep" then
    local bal, err = ces.file_deposit("/p/" .. key, tonumber(amount))
    return bal and "ok" or ("nil," .. tostring(err))
  end
  local bal, err = ces.kv:deposit(key, tonumber(amount))
  return bal and string.format("%.0f", bal) or ("nil," .. tostring(err))
end
function on_l2call(memo)
  local ok, r = pcall(handle, memo)
  return ok and r or ("lua: " .. tostring(r))
end
ces.run()
)lua";
  uploadFile(alice, "/p/kvstat.lua", code);
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  const std::string owner = hex32(alice.getPublicKeyAsHash());
  const uint64_t cell = 1 + 16 + 5;   // key "k", header, value
  constexpr uint16_t kBp = 100;       // the rent multiplier
  server->fileHandler()->_testPinRentBp(kBp);
  auto lua = [](uint8_t rc) { return "nil," + std::to_string(int(rc)); };

  for (const ServiceTier tier : {ServiceTier::Micro, ServiceTier::Dedicated}) {
    const std::string name = tier == ServiceTier::Micro ? "kvm" : "kvd";
    BOOST_TEST_CONTEXT(name) {
      CesComputeClient::ServiceCreateParams p;
      p.path = name + "@alice";
      p.codePath = "/p/kvstat.lua";
      p.initialDeposit = 20'000'000;
      p.tier = static_cast<uint8_t>(tier);
      p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
      p.autoStart = true;
      CesComputeClient::ServiceCreateResult cr;
      CES_REQUIRE_OK(cc.serviceCreate(p, cr));
      auto ask = [&](const std::string& memo) {
        ces::Bytes rep;
        CES_REQUIRE_OK(cc.callByName(p.path, 0, ces::Bytes(memo.begin(), memo.end()), rep));
        return std::string(rep.begin(), rep.end());
      };
      // The time to live is the seconds that `balance` pays for.
      auto checkStat = [&](uint64_t balance) {
        const std::string got = ask("stat k");
        unsigned long long size = 0, bal = 0, ttl = 0;
        char who[65] = {};
        BOOST_REQUIRE_EQUAL(
            std::sscanf(got.c_str(), "%llu,%llu,%llu,%64s", &size, &bal, &ttl, who), 4);
        BOOST_CHECK_EQUAL(size, 5u);
        BOOST_CHECK_EQUAL(bal, balance);
        BOOST_CHECK_EQUAL(std::string(who), owner);
        // feeFileRent = 1, so the time of the test costs nothing.
        BOOST_CHECK_EQUAL(ttl, balance * 86400 * 10000 / (cell * kBp));
      };

      // A missing key is not an error, and an error is not a missing key.
      BOOST_CHECK_EQUAL(ask("stat k"), "missing");
      BOOST_CHECK_EQUAL(ask("other k"), lua(CES_ERROR_FILE_NOT_FOUND));
      BOOST_CHECK_EQUAL(ask("deposit k 100"), lua(CES_ERROR_FILE_NOT_FOUND));

      BOOST_CHECK_EQUAL(ask("price k"), "1," + std::to_string(kBp) + "," +
                                            std::to_string(server->_config().feeFileWrite));
      BOOST_CHECK_EQUAL(ask("put k 0"), "true");
      BOOST_CHECK_EQUAL(ask("stat k"), "5,0,0," + owner);   // the next sweep erases it
      BOOST_CHECK_EQUAL(ask("put k 1000"), "true");
      checkStat(1000);
      BOOST_CHECK_EQUAL(ask("deposit k 5000"), "6000");
      checkStat(6000);
      BOOST_CHECK_EQUAL(ask("get k"), "12345");

      for (const char* bad : {"0", "0.5", "-1", "1e30"})
        BOOST_CHECK_EQUAL(ask(std::string("deposit k ") + bad), "nil,bad args");
      BOOST_CHECK_EQUAL(ask("nan k"), "bad args");

      // A deposit, put, file_create, or file_deposit never takes the reserve
      // for the shell rent. No other debit runs here: the supervisor bills
      // after its tick only, and the check of each second is off.
      const std::string ftarget = "svcres" + name;
      const uint64_t fq = static_cast<uint64_t>(server->_config().feeQuery);
      lowerWallet(cr.programPubkey, reserve() + fq + 200);
      BOOST_CHECK_EQUAL(ask("fcreate " + ftarget + " 201"),
                        lua(CES_ERROR_INSUFFICIENT_BALANCE));
      BOOST_CHECK_EQUAL(wallet(cr.programPubkey), reserve() + fq + 200);
      BOOST_CHECK_EQUAL(ask("fcreate " + ftarget + " 200"), "ok");
      BOOST_CHECK_EQUAL(wallet(cr.programPubkey), reserve());

      BOOST_REQUIRE(server->fileHandler()->creditBalance(home(alice) + name, fq + 500));
      BOOST_CHECK_EQUAL(ask("fdep " + ftarget + " 501"),
                        lua(CES_ERROR_INSUFFICIENT_BALANCE));
      BOOST_CHECK_EQUAL(wallet(cr.programPubkey), reserve() + fq + 500);
      BOOST_CHECK_EQUAL(ask("fdep " + ftarget + " 500"), "ok");
      BOOST_CHECK_EQUAL(wallet(cr.programPubkey), reserve());
      BOOST_CHECK_EQUAL(ask("fdep " + ftarget + " 1"),
                        lua(CES_ERROR_INSUFFICIENT_BALANCE));
      BOOST_CHECK_EQUAL(wallet(cr.programPubkey), reserve());

      // A deposit and a put pay the write fee on top.
      const uint64_t fw = static_cast<uint64_t>(server->_config().feeFileWrite);
      BOOST_REQUIRE(server->fileHandler()->creditBalance(home(alice) + name, fw + 700));
      BOOST_CHECK_EQUAL(wallet(cr.programPubkey), reserve() + fw + 700);
      BOOST_CHECK_EQUAL(ask("deposit k 701"), lua(CES_ERROR_INSUFFICIENT_BALANCE));
      BOOST_CHECK_EQUAL(wallet(cr.programPubkey), reserve() + fw + 700);
      BOOST_CHECK_EQUAL(ask("put k2 701"), "nil");
      BOOST_CHECK_EQUAL(wallet(cr.programPubkey), reserve() + fw + 700);
      BOOST_CHECK_EQUAL(ask("stat k2"), "missing");
      checkStat(6000);
      BOOST_CHECK_EQUAL(ask("deposit k 700"), "6700");
      BOOST_CHECK_EQUAL(wallet(cr.programPubkey), reserve());
      BOOST_CHECK_EQUAL(ask("deposit k 1"), lua(CES_ERROR_INSUFFICIENT_BALANCE));
      BOOST_CHECK_EQUAL(ask("put k2 1"), "nil");
      BOOST_CHECK_EQUAL(wallet(cr.programPubkey), reserve());
      BOOST_CHECK_EQUAL(ask("stat k2"), "missing");
      checkStat(6700);
      BOOST_CHECK_EQUAL(ask("get k"), "12345");

      // Read-only kv:stat never rolls source rent or rewrites the sidecar.
      // Use call(pid) so resolveTarget does not touch the sidecar first.
      const std::string svcPath = home(alice) + name;
      ageRent(svcPath, 3600ull * 1'000'000ull);
      const int64_t agedLastRent =
          toml::parse_file(sidecarOf(svcPath).string())["last_rent_us"].value_or<int64_t>(0);
      const uint64_t balBeforeStat = wallet(cr.programPubkey);
      {
        ces::Bytes rep;
        const std::string q = "stat k";
        CES_REQUIRE_OK(cc.call(cr.pid, 0, ces::Bytes(q.begin(), q.end()), rep));
        BOOST_CHECK_NE(std::string(rep.begin(), rep.end()).find("6700"), std::string::npos);
      }
      BOOST_CHECK_EQUAL(wallet(cr.programPubkey), balBeforeStat);
      BOOST_CHECK_EQUAL(
          toml::parse_file(sidecarOf(svcPath).string())["last_rent_us"].value_or<int64_t>(0),
          agedLastRent);
    }
  }
  cc.disconnect();
}

// A number that does not fit in 64 bits is refused on both tiers. It must not become
// 0, which makes a file free, or a deposit that pays nothing.
BOOST_AUTO_TEST_CASE(AHugeAmountDoesNotBecomeZero) {
  uploadFile(alice, "/p/huge.lua", R"lua(
function on_l2call(name)
  local file, taken = "/p/" .. name .. ".txt", {}
  local function refused(what, n, _, err)
    if err ~= "bad args" then taken[#taken + 1] = what .. " " .. n end
  end
  for _, n in ipairs({math.huge, 1e30, 0/0}) do
    refused("size", n, ces.file_create(file, n, 0, 1000000))
    refused("price", n, ces.file_create(file, 100, n, 1000000))
    refused("first deposit", n, ces.file_create(file, 100, 0, n))
    refused("deposit", n, ces.file_deposit("/p/huge.lua", n))
    refused("withdraw", n, ces.file_withdraw("/p/huge.lua", n))
  end
  if #taken > 0 then return "taken: " .. table.concat(taken, ", ") end
  -- None of them made the file, and a normal number works.
  return tostring(ces.file_create(file, 100, 7, 1000000) and ces.file_deposit(file, 500) and
                  ces.file_withdraw(file, 500) and ces.file_stat(file).price_per_kb == 7)
end
ces.run()
)lua");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  for (const ServiceTier tier : {ServiceTier::Micro, ServiceTier::Dedicated}) {
    BOOST_TEST_CONTEXT("tier " << int(tier)) {
      const std::string name = "huge" + std::to_string(int(tier));
      CesComputeClient::ServiceCreateParams p;
      p.path = name + "@alice";
      p.codePath = "/p/huge.lua";
      p.initialDeposit = 20'000'000;
      p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
      p.tier = static_cast<uint8_t>(tier);
      p.autoStart = true;
      CesComputeClient::ServiceCreateResult cr;
      CES_REQUIRE_OK(cc.serviceCreate(p, cr));
      // Each tier has a runtime of its own, so make sure that both ran.
      BOOST_REQUIRE_EQUAL(server->computeHandler()->testInstanceOnWorker(cr.pid),
                          tier == ServiceTier::Micro);
      ces::Bytes rep;
      CES_REQUIRE_OK(cc.callByName(p.path, 0, bytesOf(name), rep));
      BOOST_CHECK_EQUAL(strOf(rep), "true");
    }
  }
  cc.disconnect();
}

// A service that names no wake policy wakes on a call, from the client
// library and from cesh.
BOOST_AUTO_TEST_CASE(ANewServiceWakesOnCallByDefault) {
  uploadFile(alice, "/p/dflt.lua",
             "function on_l2call() return 'woke' end\nces.run()\n");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));

  CesComputeClient::ServiceCreateParams p;   // no wakePolicy set
  p.path = "dflt@alice";
  p.codePath = "/p/dflt.lua";
  p.initialDeposit = 20'000'000;
  CesComputeClient::ServiceCreateResult cr;
  CES_REQUIRE_OK(cc.serviceCreate(p, cr));
  BOOST_CHECK_EQUAL(cr.pid, 0u);

  CesComputeClient::ServiceResolveInfo ri;
  CES_REQUIRE_OK(cc.resolve("dflt@alice", ri));
  BOOST_REQUIRE(ri.exists);
  BOOST_CHECK_EQUAL(ri.wakePolicy,
                    static_cast<uint8_t>(ServiceWakePolicy::WakeOnCall));
  BOOST_CHECK_EQUAL(ri.state, static_cast<uint8_t>(ServiceRunState::Hibernated));
  ces::Bytes rep;
  CES_REQUIRE_OK(cc.callByName("dflt@alice", 0, {}, rep));
  BOOST_CHECK_EQUAL(strOf(rep), "woke");
  cc.disconnect();

  const std::string cmd =
      "CESH_WALLET=00" + hex32(alice.getPrivateKey()) + " " +
      ces::e2e::findBinary("cesh") + " -q --server 127.0.0.1:" +
      std::to_string(serverPort) + " --rpc-port " + std::to_string(rpcPort) + " ";
  auto rCreate = ces::e2e::runShell(
      cmd + "compute service create cli@alice --code /p/dflt.lua --deposit 20000000", 30);
  BOOST_REQUIRE_MESSAGE(rCreate.exitCode == 0, rCreate.out);
  auto rRes = ces::e2e::runShell(cmd + "compute service resolve cli@alice", 30);
  BOOST_REQUIRE_MESSAGE(rRes.exitCode == 0, rRes.out);
  BOOST_CHECK_MESSAGE(rRes.out.find("\"wakePolicy\":\"wake_on_call\"") != std::string::npos,
                      rRes.out);
  BOOST_CHECK_MESSAGE(rRes.out.find("\"state\":\"hibernated\"") != std::string::npos,
                      rRes.out);
}

// A service outside /s/ pays 15 minutes of rent on its 4 KiB shell at CREATE,
// as a flat file does on its length. The rest of the deposit is its wallet.
// No count limit applies: the rent is the limit.
BOOST_FIXTURE_TEST_CASE(ServiceCreateNeedsTheUpfrontShellRent, ServiceRentFixture) {
  const uint64_t upfront = shellRent(15 * 60 * kSecUs);
  BOOST_REQUIRE_EQUAL(upfront, 42'666'666u);
  const std::string code = "function on_l2call() return 'ok' end\nces.run()\n";
  uploadFile(alice, "/p/noop.lua", code, 1'000'000'000);

  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "free@alice";
  p.codePath = "/p/noop.lua";
  p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
  CesComputeClient::ServiceCreateResult r;

  p.initialDeposit = 0;
  BOOST_CHECK_EQUAL(cc.serviceCreate(p, r), CES_ERROR_INSUFFICIENT_BALANCE);
  p.initialDeposit = upfront - 1;
  BOOST_CHECK_EQUAL(cc.serviceCreate(p, r), CES_ERROR_INSUFFICIENT_BALANCE);
  CesComputeClient::ServiceResolveInfo ri;
  CES_REQUIRE_OK(cc.resolve("free@alice", ri));
  BOOST_CHECK(!ri.exists);
  BOOST_CHECK(!fs::exists(sidecarOf(home(alice) + "free")));
  BOOST_CHECK(!fs::exists(contentOf(home(alice) + "free")));

  // The exact upfront rent makes the service, with an empty wallet.
  p.initialDeposit = upfront;
  CES_REQUIRE_OK(cc.serviceCreate(p, r));
  BOOST_CHECK_EQUAL(r.balance, 0u);
  BOOST_CHECK_EQUAL(wallet(r.programPubkey), 0u);

  // More than that goes to the wallet.
  p.path = "paid@alice";
  p.initialDeposit = upfront + 1000;
  CES_REQUIRE_OK(cc.serviceCreate(p, r));
  BOOST_CHECK_EQUAL(r.balance, 1000u);
  BOOST_CHECK_EQUAL(wallet(r.programPubkey), 1000u);
  cc.disconnect();

  // A service in /s/ is unmetered: the server key makes one with no deposit.
  BOOST_REQUIRE(server->fileHandler()->writeServerFile("/s/noop.lua", code));
  CesComputeClient sc;
  CES_REQUIRE_OK(sc.connect("127.0.0.1", rpcPort, server->_serverKeyPair()));
  CesComputeClient::ServiceCreateParams sp;
  sp.path = "/s/opsvc";
  sp.codePath = "/s/noop.lua";
  sp.initialDeposit = 0;
  sp.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
  CesComputeClient::ServiceCreateResult sr;
  CES_REQUIRE_OK(sc.serviceCreate(sp, sr));
  sc.disconnect();
}

// A compute bill never takes the last 24 hours of shell rent from the wallet
// of a service (FileHandler::serviceComputeReserve). When the bill is more
// than the wallet has above that reserve, the supervisor takes the credits
// above it. Then the Activation ends, and the service stays with its KV
// state. The reserve does not pay for a wake. A deposit from anyone starts
// the service again. With no deposit, the shell rent uses the reserve, and the
// first touch after more than 24 hours of rent removes the service.
BOOST_FIXTURE_TEST_CASE(AnExhaustedServiceStaysUntilItsShellRentIsDue,
                        ServiceBillFixture) {
  const std::string code = R"lua(
function on_l2call(memo)
  if memo == "save" then
    ces.kv:put("k", "precious_state", 100000)
    return "saved"
  end
  return ces.kv:get("k") or "missing"
end
ces.run()
)lua";
  uploadFile(alice, "/p/keep.lua", code);
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "keep@alice";
  p.codePath = "/p/keep.lua";
  p.initialDeposit = 500'000'000;
  p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::WakeOnCall);
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult cr;
  CES_REQUIRE_OK(cc.serviceCreate(p, cr));
  BOOST_REQUIRE_GT(cr.pid, 0u);
  ces::Bytes rep;
  CES_REQUIRE_OK(cc.callByName("keep@alice", 0, bytesOf("save"), rep));
  BOOST_CHECK_EQUAL(strOf(rep), "saved");
  const std::string svc = home(alice) + "keep";
  auto walletNow = [&] { return wallet(cr.programPubkey); };
  // One day of rent on 4096 bytes, at fee_file_rent = 1, and one account fee.
  const uint64_t accountFee = server->_config().feeAccount;
  BOOST_REQUIRE_EQUAL(reserve(), 4096u + accountFee);
  // The 60 seconds of slot fee that a wake_on_call start pays.
  const uint64_t wake = 60 * kSlotFee;

  // The wallet has 500 above the reserve, and a tick bills 1 for each
  // microsecond. The supervisor takes the 500 and ends the Activation.
  lowerWallet(cr.programPubkey, reserve() + 500);
  BOOST_REQUIRE(waitUntil([&] {
    tick();
    return !running(cr.pid);
  }));
  BOOST_CHECK_EQUAL(walletNow(), reserve());

  // The service is there, asleep, with its cells. A touch takes nothing.
  CesComputeClient::ServiceResolveInfo ri;
  CES_REQUIRE_OK(cc.resolve("keep@alice", ri));
  BOOST_REQUIRE(ri.exists);
  BOOST_CHECK(ri.isService);
  BOOST_CHECK_EQUAL(ri.state, static_cast<uint8_t>(ServiceRunState::Hibernated));
  BOOST_CHECK_EQUAL(ri.pid, 0u);
  BOOST_CHECK(fs::exists(sidecarOf(svc)));
  BOOST_CHECK(fs::is_directory(contentOf(svc)));
  BOOST_CHECK_EQUAL(walletNow(), reserve());

  // The reserve does not pay for a wake, and a refused wake takes nothing.
  CES_CHECK_RC_EQ(cc.callByName("keep@alice", 0, {}, rep),
                  CES_ERROR_COMPUTE_FUND_TOO_LOW);
  BOOST_CHECK_EQUAL(walletNow(), reserve());

  // A wake needs its fee above the reserve. One credit less is not sufficient.
  CesFileClient fc;
  CES_REQUIRE_OK(fc.connect("127.0.0.1", rpcPort, visitor));
  uint64_t bal = 0;
  CES_REQUIRE_OK(fc.deposit(svc, wake - 1, bal));
  BOOST_CHECK_EQUAL(bal, reserve() + wake - 1);
  CES_CHECK_RC_EQ(cc.callByName("keep@alice", 0, {}, rep),
                  CES_ERROR_COMPUTE_FUND_TOO_LOW);
  BOOST_CHECK_EQUAL(walletNow(), reserve() + wake - 1);

  // The deposit of another account brings the service back, with its state.
  // The wake fee leaves the reserve in the wallet.
  CES_REQUIRE_OK(fc.deposit(svc, 1, bal));
  BOOST_CHECK_EQUAL(bal, reserve() + wake);
  fc.disconnect();
  CES_REQUIRE_OK(cc.callByName("keep@alice", 0, {}, rep));
  BOOST_CHECK_EQUAL(strOf(rep), "precious_state");
  stopService(cc, "keep@alice");
  BOOST_REQUIRE_EQUAL(walletNow(), reserve());

  // 23 hours of shell rent fall due with no deposit. The reserve pays them.
  ageRent(svc, 23 * kHourUs);
  CES_REQUIRE_OK(cc.resolve("keep@alice", ri));
  BOOST_REQUIRE(ri.exists);
  BOOST_CHECK_EQUAL(walletNow(), reserve() - 4096u * 23 / 24);

  // In these hours comes one 09:00, with the account fee. The reserve pays it too.
  server->_runDailyMaintenance();
  CES_REQUIRE_OK(cc.resolve("keep@alice", ri));
  BOOST_REQUIRE(ri.exists);
  BOOST_CHECK_LE(walletNow(), 4096u - 4096u * 23 / 24);

  // Two more hours fall due, which is more than the wallet has. The next
  // touch removes the service.
  ageRent(svc, 2 * kHourUs);
  CES_REQUIRE_OK(cc.resolve("keep@alice", ri));
  BOOST_CHECK(!ri.exists);
  BOOST_CHECK(!fs::exists(sidecarOf(svc)));
  BOOST_CHECK(!fs::exists(contentOf(svc)));
  std::vector<CesComputeClient::ServiceInfo> svcs;
  CES_REQUIRE_OK(cc.serviceList(svcs));
  for (const auto& s : svcs) BOOST_CHECK_NE(s.path, svc);
  CES_CHECK_RC_EQ(cc.callByName("keep@alice", 0, {}, rep),
                  CES_ERROR_TARGET_NOT_FOUND);
  cc.disconnect();
}

// A debit of a service wallet for a fee that is already due (`collectPartial`)
// has three results. When the wallet covers the amount and the reserve, the
// debit takes the amount. When a hold of a call in flight covers the
// shortfall, the debit waits and takes nothing. In each other case the debit
// takes the credits above the reserve and fails. The service stays each time.
BOOST_AUTO_TEST_CASE(AServiceDebitLeavesTheReserve) {
  uploadFile(alice, "/p/noop.lua",
             "function on_l2call() return 'ok' end\nces.run()\n");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "floor@alice";
  p.codePath = "/p/noop.lua";
  p.initialDeposit = 10'000'000;
  p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
  CesComputeClient::ServiceCreateResult cr;
  CES_REQUIRE_OK(cc.serviceCreate(p, cr));
  const std::string svc = home(alice) + "floor";
  FileHandler* fh = server->fileHandler();
  const uint64_t r = reserve();
  auto walletNow = [&] { return wallet(cr.programPubkey); };
  minx::Hash prog{};
  std::memcpy(prog.data(), cr.programPubkey.data(), 32);
  bool deferred = true;
  auto bill = [&](uint64_t amount) {
    return fh->debitBalance(svc, amount, &deferred, /*collectPartial=*/true);
  };

  // The wallet covers the amount and the reserve.
  lowerWallet(cr.programPubkey, r + 1000);
  BOOST_CHECK(bill(1000));
  BOOST_CHECK(!deferred);
  BOOST_CHECK_EQUAL(walletNow(), r);

  // One credit short. The debit takes the 999 above the reserve and fails.
  BOOST_REQUIRE(fh->creditBalance(svc, 999));
  BOOST_CHECK(!bill(1000));
  BOOST_CHECK(!deferred);
  BOOST_CHECK_EQUAL(walletNow(), r);

  // At the reserve, and below it, a debit takes nothing.
  BOOST_CHECK(!bill(1));
  BOOST_CHECK(!deferred);
  BOOST_CHECK_EQUAL(walletNow(), r);
  lowerWallet(cr.programPubkey, r - 10);
  BOOST_CHECK(!bill(1));
  BOOST_CHECK(!deferred);
  BOOST_CHECK_EQUAL(walletNow(), r - 10);

  // A hold covers the shortfall. The debit waits and takes nothing.
  BOOST_REQUIRE(fh->creditBalance(svc, 510));
  server->accountHolds().add(prog, 500);
  BOOST_CHECK(!bill(1000));
  BOOST_CHECK(deferred);
  BOOST_CHECK_EQUAL(walletNow(), r + 500);

  // The hold is one credit short. The debit does not wait.
  server->accountHolds().remove(prog, 1);
  BOOST_CHECK(!bill(1000));
  BOOST_CHECK(!deferred);
  BOOST_CHECK_EQUAL(walletNow(), r);

  // The largest amount does not wrap, with the hold there or not.
  BOOST_REQUIRE(fh->creditBalance(svc, 500));
  BOOST_CHECK(!bill(std::numeric_limits<uint64_t>::max()));
  BOOST_CHECK(!deferred);
  BOOST_CHECK_EQUAL(walletNow(), r);
  server->accountHolds().remove(prog, 499);
  BOOST_REQUIRE(fh->creditBalance(svc, 500));
  BOOST_CHECK(!bill(std::numeric_limits<uint64_t>::max()));
  BOOST_CHECK(!deferred);
  BOOST_CHECK_EQUAL(walletNow(), r);

  CesComputeClient::ServiceResolveInfo ri;
  CES_REQUIRE_OK(cc.resolve("floor@alice", ri));
  BOOST_CHECK(ri.exists);
  BOOST_CHECK(ri.isService);
  cc.disconnect();
}

// A service that connects to this server, or to a program here, pays for the traffic as
// each caller does. That bill leaves the reserve too, also when no Activation runs. A
// flat program has no reserve.
BOOST_AUTO_TEST_CASE(ANetworkBillLeavesTheReserve) {
  const std::string code = home(alice) + "noop.lua";
  uploadFile(alice, code, "function on_l2call() return 'ok' end\nces.run()\n");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "caller@alice";
  p.codePath = code;
  p.initialDeposit = 10'000'000;
  p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
  CesComputeClient::ServiceCreateResult cr;
  CES_REQUIRE_OK(cc.serviceCreate(p, cr));
  cc.disconnect();
  const uint64_t r = reserve();
  const auto bill = [&](const minx::Hash& payer, uint64_t amount) {
    auto paid = std::make_shared<std::promise<bool>>();
    server->debitNetworkBill(Account::getMapKey(payer), HashPrefix{}, amount,
                             [paid](bool ok) { paid->set_value(ok); });
    return paid->get_future().get();
  };

  lowerWallet(cr.programPubkey, r + 1000);
  BOOST_CHECK(bill(cr.programPubkey, 400));
  BOOST_CHECK_EQUAL(wallet(cr.programPubkey), r + 600);
  BOOST_CHECK(!bill(cr.programPubkey, 601));
  BOOST_CHECK_EQUAL(wallet(cr.programPubkey), r);
  BOOST_CHECK(!bill(cr.programPubkey, 1));
  BOOST_CHECK_EQUAL(wallet(cr.programPubkey), r);

  std::array<uint8_t, 32> flat{};
  BOOST_REQUIRE(server->fileHandler()->readProgramPubkey(code, flat));
  BOOST_REQUIRE_GT(wallet(flat), 0u);
  BOOST_CHECK(!bill(flat, wallet(flat) + 1));
  BOOST_CHECK_EQUAL(wallet(flat), 0u);
}

// A debit of a service wallet for a purchase (the default) takes the full
// amount or nothing. It takes the amount when the wallet covers the amount and
// the reserve. In each other case it takes nothing, so a refused purchase
// costs the service no credits. The service stays each time.
BOOST_AUTO_TEST_CASE(AServicePurchaseTakesAllOrNothing) {
  uploadFile(alice, "/p/noop.lua",
             "function on_l2call() return 'ok' end\nces.run()\n");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "shop@alice";
  p.codePath = "/p/noop.lua";
  p.initialDeposit = 10'000'000;
  p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
  CesComputeClient::ServiceCreateResult cr;
  CES_REQUIRE_OK(cc.serviceCreate(p, cr));
  const std::string svc = home(alice) + "shop";
  FileHandler* fh = server->fileHandler();
  const uint64_t r = reserve();
  auto walletNow = [&] { return wallet(cr.programPubkey); };
  minx::Hash prog{};
  std::memcpy(prog.data(), cr.programPubkey.data(), 32);
  bool deferred = true;

  // The wallet covers the amount and the reserve.
  lowerWallet(cr.programPubkey, r + 1000);
  BOOST_CHECK(fh->debitBalance(svc, 1000, &deferred));
  BOOST_CHECK(!deferred);
  BOOST_CHECK_EQUAL(walletNow(), r);

  // One credit short. The debit takes nothing and fails. The amount that the
  // wallet has above the reserve is a purchase that it can pay.
  BOOST_REQUIRE(fh->creditBalance(svc, 999));
  BOOST_CHECK(!fh->debitBalance(svc, 1000, &deferred));
  BOOST_CHECK(!deferred);
  BOOST_CHECK_EQUAL(walletNow(), r + 999);
  BOOST_CHECK(!fh->debitBalance(svc, 1000));
  BOOST_CHECK_EQUAL(walletNow(), r + 999);
  BOOST_CHECK(!fh->debitBalance(svc, 1000, &deferred, /*collectPartial=*/false));
  BOOST_CHECK_EQUAL(walletNow(), r + 999);
  BOOST_CHECK(fh->debitBalance(svc, 999, &deferred));
  BOOST_CHECK(!deferred);
  BOOST_CHECK_EQUAL(walletNow(), r);

  // At the reserve, and below it, a debit takes nothing.
  BOOST_CHECK(!fh->debitBalance(svc, 1, &deferred));
  BOOST_CHECK(!deferred);
  BOOST_CHECK_EQUAL(walletNow(), r);
  lowerWallet(cr.programPubkey, r - 10);
  BOOST_CHECK(!fh->debitBalance(svc, 1, &deferred));
  BOOST_CHECK(!deferred);
  BOOST_CHECK_EQUAL(walletNow(), r - 10);

  // A hold covers the shortfall. The debit waits and takes nothing.
  BOOST_REQUIRE(fh->creditBalance(svc, 510));
  server->accountHolds().add(prog, 500);
  BOOST_CHECK(!fh->debitBalance(svc, 1000, &deferred));
  BOOST_CHECK(deferred);
  BOOST_CHECK_EQUAL(walletNow(), r + 500);

  // The hold is one credit short. The debit does not wait, and takes nothing.
  server->accountHolds().remove(prog, 1);
  BOOST_CHECK(!fh->debitBalance(svc, 1000, &deferred));
  BOOST_CHECK(!deferred);
  BOOST_CHECK_EQUAL(walletNow(), r + 500);

  // The largest amount does not wrap, with the hold there or not.
  BOOST_CHECK(!fh->debitBalance(svc, std::numeric_limits<uint64_t>::max(),
                                &deferred));
  BOOST_CHECK(!deferred);
  BOOST_CHECK_EQUAL(walletNow(), r + 500);
  server->accountHolds().remove(prog, 499);
  BOOST_CHECK(!fh->debitBalance(svc, std::numeric_limits<uint64_t>::max(),
                                &deferred));
  BOOST_CHECK(!deferred);
  BOOST_CHECK_EQUAL(walletNow(), r + 500);

  CesComputeClient::ServiceResolveInfo ri;
  CES_REQUIRE_OK(cc.resolve("shop@alice", ri));
  BOOST_CHECK(ri.exists);
  BOOST_CHECK(ri.isService);
  cc.disconnect();
}

// The budget of `ces.gossip.send` is a purchase. A service whose wallet cannot
// pay the budget and leave the reserve sends no gossip and keeps its credits.
// A budget that the wallet can pay goes out. This server has no peer, so all of
// it but the fee comes back.
BOOST_AUTO_TEST_CASE(AGossipBudgetThatAServiceCannotPayTakesNothing) {
  const std::string code = R"lua(
local seen = {}
function on_gossip(msg) seen[#seen + 1] = msg end
function on_l2call(memo)
  if memo == "big" then ces.gossip.send("big", 1000000) return "sent" end
  if memo == "small" then ces.gossip.send("small", 40000) return "sent" end
  return table.concat(seen, ",")
end
ces.run()
)lua";
  uploadFile(alice, "/p/crier.lua", code);
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "crier@alice";
  p.codePath = "/p/crier.lua";
  p.initialDeposit = 10'000'000;
  p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::WakeOnCall);
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult cr;
  CES_REQUIRE_OK(cc.serviceCreate(p, cr));
  BOOST_REQUIRE_GT(cr.pid, 0u);
  auto walletNow = [&] { return wallet(cr.programPubkey); };

  // The wallet has 50'000 above the reserve. The budget of 1'000'000 is more
  // than that, and the budget of 40'000 is less.
  const uint64_t fee = server->_config().feeTx;
  BOOST_REQUIRE_LT(fee, 40'000u);
  const uint64_t start = reserve() + 50'000;
  lowerWallet(cr.programPubkey, start);
  ces::Bytes rep;
  CES_REQUIRE_OK(cc.callByName("crier@alice", 0, bytesOf("big"), rep));
  BOOST_REQUIRE_EQUAL(strOf(rep), "sent");
  CES_REQUIRE_OK(cc.callByName("crier@alice", 0, bytesOf("small"), rep));
  BOOST_REQUIRE_EQUAL(strOf(rep), "sent");

  // The server handles the two sends in order, so the first one is done when
  // the program has the second gossip.
  BOOST_REQUIRE(waitUntil([&] {
    return cc.callByName("crier@alice", 0, {}, rep) == CES_OK && !rep.empty();
  }));
  BOOST_CHECK_EQUAL(strOf(rep), "small");
  BOOST_CHECK_EQUAL(walletNow(), start - fee);
  cc.disconnect();
}

// A program gets the last sender of a gossip, its id and its target, on both tiers. It gets
// no author, because the first sender can write any key there.
BOOST_AUTO_TEST_CASE(AGossipNamesItsSenderAndNoAuthor) {
  uploadFile(alice, "/p/ears.lua", R"lua(
local seen = ""
local function hex(s)
  return (s:gsub(".", function(c) return string.format("%02x", c:byte()) end))
end
function on_gossip(msg, info)
  local facts = {}
  for k, v in pairs(info) do
    facts[#facts + 1] = k .. "=" .. (k == "msgid" and #v or hex(v))
  end
  table.sort(facts)
  seen = msg .. " " .. table.concat(facts, " ")
end
function on_l2call() return seen end
ces.run()
)lua");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  minx::Hash dest{};                        // 16 zero bytes: not a key, so no server is the end
  std::fill(dest.begin() + 16, dest.end(), 0x2A);
  const std::string want = "news dest=" + hex32(dest) + " msgid=32 sender=" +
                           hex32(server->_serverKeyPair().getPublicKeyAsHash());
  for (const ServiceTier tier : {ServiceTier::Micro, ServiceTier::Dedicated}) {
    CesComputeClient::ServiceCreateParams p;
    p.path = tier == ServiceTier::Micro ? "earsm@alice" : "earsd@alice";
    p.codePath = "/p/ears.lua";
    p.initialDeposit = 20'000'000;
    p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
    p.tier = static_cast<uint8_t>(tier);
    p.autoStart = true;
    CesComputeClient::ServiceCreateResult cr;
    CES_REQUIRE_OK(cc.serviceCreate(p, cr));
    BOOST_REQUIRE_EQUAL(server->computeHandler()->testInstanceOnWorker(cr.pid),
                        tier == ServiceTier::Micro);
    ces::Bytes rep;
    CES_REQUIRE_OK(cc.callByName(p.path, 0, {}, rep));      // the program runs
    BOOST_REQUIRE_EQUAL(strOf(rep), "");

    server->originateGossip(bytesOf("news"), 0, dest);
    BOOST_REQUIRE(waitUntil([&] {
      return cc.callByName(p.path, 0, {}, rep) == CES_OK && !rep.empty();
    }));
    BOOST_CHECK_EQUAL(strOf(rep), want);
  }
  cc.disconnect();
}

// A stop bills the Activation the fees that are pending. That debit leaves
// the reserve also.
BOOST_FIXTURE_TEST_CASE(AStopBillLeavesTheReserve, ServiceBillFixture) {
  uploadFile(alice, "/p/noop.lua",
             "function on_l2call() return 'ok' end\nces.run()\n");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "halt@alice";
  p.codePath = "/p/noop.lua";
  p.initialDeposit = 500'000'000;
  p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::WakeOnCall);
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult cr;
  CES_REQUIRE_OK(cc.serviceCreate(p, cr));
  BOOST_REQUIRE_GT(cr.pid, 0u);
  const std::string svc = home(alice) + "halt";
  minx::Hash prog{};
  std::memcpy(prog.data(), cr.programPubkey.data(), 32);

  // A hold makes each bill of a tick wait, so the fees stay pending, until they are
  // more than the 1'000 above the reserve. STAT gives the wallet without them.
  lowerWallet(cr.programPubkey, reserve() + 1'000);
  server->accountHolds().add(prog, 1'000'000'000'000ull);
  CesComputeClient::InstanceInfo info;
  BOOST_REQUIRE(waitUntil([&] {
    tick();
    return cc.stat(cr.pid, info) == CES_OK && info.fileBalance < reserve();
  }));
  server->accountHolds().remove(prog, 1'000'000'000'000ull);
  BOOST_REQUIRE(running(cr.pid));
  BOOST_REQUIRE_GE(wallet(cr.programPubkey), reserve());

  stopService(cc, "halt@alice");
  BOOST_CHECK_EQUAL(wallet(cr.programPubkey), reserve());
  CesComputeClient::ServiceResolveInfo ri;
  CES_REQUIRE_OK(cc.resolve("halt@alice", ri));
  BOOST_CHECK(ri.exists);
  BOOST_CHECK_EQUAL(wallet(cr.programPubkey), reserve());
  cc.disconnect();
}

// The time since the last tick is not free when an Activation ends.
BOOST_FIXTURE_TEST_CASE(AStopBillsTheTimeSinceTheLastTick, ServiceBillFixture) {
  uploadFile(alice, "/p/noop.lua",
             "function on_l2call() return 'ok' end\nces.run()\n");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "brief@alice";
  p.codePath = "/p/noop.lua";
  p.initialDeposit = 500'000'000;
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult cr;
  CES_REQUIRE_OK(cc.serviceCreate(p, cr));
  const uint64_t start = wallet(cr.programPubkey);
  const uint64_t from = getMicrosSinceEpoch();
  ces::Bytes rep;
  CES_REQUIRE_OK(cc.callByName(p.path, 0, {}, rep));
  const uint64_t ran = getMicrosSinceEpoch() - from;
  stopService(cc, p.path);
  BOOST_CHECK_GE(start - wallet(cr.programPubkey), ran * kSlotFee / kSecUs);
  cc.disconnect();
}

// A program that ends by itself pays its last stretch too. Its memory is gone when the
// server makes the bill, so the last sample counts.
BOOST_FIXTURE_TEST_CASE(AProgramThatExitsPaysForItsMemory, ServiceMemoryBillFixture) {
  const std::string path = home(alice) + "brief.lua";
  uploadFile(alice, path, "function on_l2call() ces.exit() end\nces.run()\n",
             5'000'000'000);
  CesFileClient fc;
  CES_REQUIRE_OK(fc.connect("127.0.0.1", rpcPort, alice));
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  uint64_t pid = 0, at = 0;
  CES_REQUIRE_OK(cc.launch(path, pid, at));
  CesFileClient::StatInfo before{}, after{};
  CES_REQUIRE_OK(fc.stat(path, before));
  const uint64_t from = getMicrosSinceEpoch();
  server->computeHandler()->testForceIdleCheck();
  const uint64_t ran = getMicrosSinceEpoch() - from;
  ces::Bytes rep;
  cc.call(pid, 0, {}, rep);
  BOOST_REQUIRE(waitInstanceGone(*server, pid));
  CES_REQUIRE_OK(fc.stat(path, after));
  BOOST_CHECK_GE(before.fileBalance - after.fileBalance, 10 * ran);
  cc.disconnect();
  fc.disconnect();
}

// The JIT GC of a full store removes a service that cannot pay its shell
// rent, with no touch of the service. A new service at the same path starts
// with an empty KV store.
BOOST_AUTO_TEST_CASE(GcRemovesADryServiceAndThePathStartsEmpty) {
  const std::string code = R"lua(
function on_l2call(memo)
  if memo == "save" then
    ces.kv:put("k", "old_state", 100000)
    return "saved"
  end
  return ces.kv:get("k") or "missing"
end
ces.run()
)lua";
  uploadFile(alice, "/p/gone.lua", code);
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "gone@alice";
  p.codePath = "/p/gone.lua";
  p.initialDeposit = 10'000'000;
  p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::WakeOnCall);
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult cr;
  CES_REQUIRE_OK(cc.serviceCreate(p, cr));
  ces::Bytes rep;
  CES_REQUIRE_OK(cc.callByName("gone@alice", 0, bytesOf("save"), rep));
  BOOST_CHECK_EQUAL(strOf(rep), "saved");
  const std::string svc = home(alice) + "gone";

  // A second service owes the same rent and can pay it.
  CesComputeClient::ServiceCreateParams p2 = p;
  p2.path = "stay@alice";
  p2.autoStart = false;
  CesComputeClient::ServiceCreateResult cr2;
  CES_REQUIRE_OK(cc.serviceCreate(p2, cr2));
  BOOST_REQUIRE_EQUAL(wallet(cr2.programPubkey), 10'000'000u);
  const std::string svc2 = home(alice) + "stay";

  // A third service has only its reserve, and owes 23 hours of rent.
  CesComputeClient::ServiceCreateParams p3 = p2;
  p3.path = "nap@alice";
  CesComputeClient::ServiceCreateResult cr3;
  CES_REQUIRE_OK(cc.serviceCreate(p3, cr3));
  const std::string svc3 = home(alice) + "nap";
  exhaust(svc3, cr3.programPubkey);
  ageRent(svc3, 23 * kHourUs);

  // 400 days pass for the other two, which is more than the account fee in the
  // reserve pays. A compute bill left `gone` only its reserve.
  stopService(cc, "gone@alice");
  exhaust(svc, cr.programPubkey);
  BOOST_REQUIRE_LT(reserve(), 400 * 4096u);
  ageRent(svc, 400 * kDayUs);
  ageRent(svc2, 400 * kDayUs);
  uint64_t files0 = 0, bytes0 = 0;
  BOOST_REQUIRE(server->fileHandler()->storeStats(files0, bytes0));

  // A CREATE larger than the cap fails and runs the GC.
  {
    CesFileClient fc;
    CES_REQUIRE_OK(fc.connect("127.0.0.1", rpcPort, alice));
    uint64_t fb = 0, cost = 0;
    CES_CHECK_RC_EQ(fc.create("/p/toobig", server->_config().cesFileStoreMaxBytes + 1,
                              0, 0, fb, cost),
                    CES_ERROR_STORE_FULL);
    fc.disconnect();
  }
  BOOST_CHECK(!fs::exists(sidecarOf(svc)));
  BOOST_CHECK(!fs::exists(contentOf(svc)));
  uint64_t files1 = 0, bytes1 = 0;
  BOOST_REQUIRE(server->fileHandler()->storeStats(files1, bytes1));
  BOOST_CHECK_EQUAL(files1, files0 - 1);
  BOOST_CHECK_LT(bytes1, bytes0);
  CesComputeClient::ServiceResolveInfo ri;
  CES_REQUIRE_OK(cc.resolve("gone@alice", ri));
  BOOST_CHECK(!ri.exists);

  // The GC left the service whose reserve covers its rent.
  BOOST_CHECK(fs::exists(sidecarOf(svc3)));
  BOOST_CHECK(fs::is_directory(contentOf(svc3)));
  BOOST_CHECK_EQUAL(wallet(cr3.programPubkey), reserve());

  // The GC left the service that can pay, and took no rent from it. The next
  // touch takes the 400 days of rent on 4096 bytes, at fee_file_rent = 1.
  BOOST_CHECK(fs::exists(sidecarOf(svc2)));
  BOOST_CHECK_EQUAL(wallet(cr2.programPubkey), 10'000'000u);
  CES_REQUIRE_OK(cc.resolve("stay@alice", ri));
  BOOST_CHECK(ri.exists);
  BOOST_CHECK_EQUAL(wallet(cr2.programPubkey), 10'000'000u - 4096u * 400u);

  // The same path again: the new service does not see the old cells.
  CES_REQUIRE_OK(cc.serviceCreate(p, cr));
  CES_REQUIRE_OK(cc.callByName("gone@alice", 0, {}, rep));
  BOOST_CHECK_EQUAL(strOf(rep), "missing");
  cc.disconnect();
}

// The wallet of a service pays rent on the 4 KiB shell only. Each cell pays
// its own rent from its prepaid header on the daily sweep, and anyone can fund
// a cell. So no byte pays two times: 60 KB of cells cost the wallet nothing.
// Each path that rolls the shell rent and keeps the service records the
// charge, so the next touch does not take it again.
BOOST_FIXTURE_TEST_CASE(ShellRentIsOnFourKiBAndTheCellsPayTheirOwn, ServiceRentFixture) {
  const std::string code = R"lua(
function on_l2call(memo)
  ces.kv:put("poor", "x", 1)
  ces.kv:put("rich", string.rep("y", 60000), 100000000000)
  ces.kv:put("gift", "z", 100)
  return "filled"
end
ces.run()
)lua";
  server->_brr(alice.getPublicKeyAsHash(), 1'000'000'000'000);
  server->_drainLogic();
  uploadFile(alice, "/p/cells.lua", code, 1'000'000'000);
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "cells@alice";
  p.codePath = "/p/cells.lua";
  p.initialDeposit = 200'000'000'000ull;
  p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::WakeOnCall);
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult cr;
  CES_REQUIRE_OK(cc.serviceCreate(p, cr));
  BOOST_CHECK_EQUAL(cr.balance, p.initialDeposit - shellRent(15 * 60 * kSecUs));
  ces::Bytes rep;
  CES_REQUIRE_OK(cc.callByName("cells@alice", 0, {}, rep));
  BOOST_REQUIRE_EQUAL(strOf(rep), "filled");
  const uint64_t filledUs = getMicrosSinceEpoch();
  stopService(cc, "cells@alice");
  const std::string svc = home(alice) + "cells";
  FileHandler* fh = server->fileHandler();
  auto walletNow = [&] { return wallet(cr.programPubkey); };

  CesFileClient fc;   // an account that does not own the service
  CES_REQUIRE_OK(fc.connect("127.0.0.1", rpcPort, visitor));
  CesFileClient ownerFc;   // the owner funds service cells directly
  CES_REQUIRE_OK(ownerFc.connect("127.0.0.1", rpcPort, alice));

  // Service KV cells are private to the owner: a non-owner cannot probe or fund
  // them via wire KV_DEPOSIT (same gate as GET/STAT).
  uint64_t cell = 0;
  CES_CHECK_RC_EQ(fc.kvDeposit(svc, bytesOf("gift"), 1, cell),
                  CES_ERROR_NOT_OWNER);
  CES_CHECK_RC_EQ(fc.kvDeposit(svc, bytesOf("nonexistent"), 1, cell),
                  CES_ERROR_NOT_OWNER);

  // An owner KV_DEPOSIT goes to the cell from the owner account. The service
  // wallet does not move.
  const uint64_t w0 = walletNow();
  CES_REQUIRE_OK(ownerFc.kvDeposit(svc, bytesOf("gift"), 1, cell));
  const uint64_t gift = cell;   // the put paid until the next sweep
  const uint64_t a0 = static_cast<uint64_t>(
      server->_l2ProgramAccountBalanceSync(alice.getPublicKeyAsHash()));
  CES_REQUIRE_OK(ownerFc.kvDeposit(svc, bytesOf("gift"), 1'000'000'000, cell));
  BOOST_CHECK_EQUAL(cell, gift + 1'000'000'000u);
  BOOST_CHECK_EQUAL(walletNow(), w0);
  BOOST_CHECK_GE(a0 - static_cast<uint64_t>(server->_l2ProgramAccountBalanceSync(
                          alice.getPublicKeyAsHash())),
                 1'000'000'000u);

  // The sweep counts the rent of each cell down in its header. "poor" has nothing
  // for the next day and goes. The wallet does not move.
  fh->sweepKvRent(CesServer::nextMaintenanceUs(filledUs) + 5000);
  BOOST_CHECK_EQUAL(walletNow(), w0);
  CES_CHECK_RC_EQ(ownerFc.kvDeposit(svc, bytesOf("poor"), 1, cell),
                  CES_ERROR_FILE_NOT_FOUND);
  CES_REQUIRE_OK(ownerFc.kvDeposit(svc, bytesOf("rich"), 1, cell));
  BOOST_CHECK_LT(cell, 100'000'000'000u);
  BOOST_CHECK_GT(cell, 39'000'000'000u);   // less a day of 60 KB at most
  CES_REQUIRE_OK(ownerFc.kvDeposit(svc, bytesOf("gift"), 1, cell));
  BOOST_CHECK_GT(cell, 999'000'000u);
  BOOST_CHECK_LE(cell, 1'000'000'002u);
  BOOST_CHECK_EQUAL(walletNow(), w0);
  ownerFc.disconnect();

  // The store holds 60 KB, and its sidecar size says so.
  CesFileClient::StatInfo info;
  CES_REQUIRE_OK(fc.stat(svc, info));
  BOOST_CHECK_GT(info.size, 60'000u);
  {
    toml::table t = toml::parse_file(sidecarOf(svc).string());
    BOOST_CHECK_GT(t["size"].value_or<int64_t>(0), 60'000);
  }

  // One hour of rent on 4096 bytes. The rent for the real time of the test
  // also falls due, and five minutes of it bound each step.
  const uint64_t hour = shellRent(kHourUs);
  BOOST_REQUIRE_EQUAL(hour, 170'666'666u);
  const uint64_t slack = shellRent(5 * 60 * kSecUs);
  auto touch = [&] {
    CesComputeClient::ServiceResolveInfo ri;
    CES_REQUIRE_OK(cc.resolve("cells@alice", ri));
    BOOST_REQUIRE(ri.exists);
  };
  // `roll` rolls one hour of rent. It took the rent of the shell only, and the
  // next touch takes no more than the rent of the time since.
  auto oneHourThrough = [&](const char* what, const std::function<void()>& roll) {
    touch();
    uint64_t w = walletNow();
    ageRent(svc, kHourUs);
    roll();
    const uint64_t drop = w - walletNow();
    BOOST_CHECK_MESSAGE(drop >= hour, what << ": drop " << drop);
    BOOST_CHECK_MESSAGE(drop <= hour + slack, what << ": drop " << drop);
    w = walletNow();
    touch();
    BOOST_CHECK_MESSAGE(w - walletNow() <= slack,
                        what << ": second drop " << (w - walletNow()));
  };
  oneHourThrough("resolve", touch);
  oneHourThrough("deferred debit", [&] {
    minx::Hash prog{};
    std::memcpy(prog.data(), cr.programPubkey.data(), 32);
    server->accountHolds().add(prog, 999'999'999'999'999ull);
    bool deferred = false;
    BOOST_CHECK(!fh->debitBalance(svc, 999'999'999'999'999ull, &deferred));
    BOOST_CHECK(deferred);
    server->accountHolds().remove(prog, 999'999'999'999'999ull);
  });
  oneHourThrough("refused purchase", [&] {
    BOOST_CHECK(!fh->debitBalance(svc, 999'999'999'999'999ull));
  });
  oneHourThrough("stat", [&] { CES_REQUIRE_OK(fc.stat(svc, info)); });

  // DEPOSIT rolls no rent, so a service with rent due can be funded first.
  touch();
  const uint64_t w = walletNow();
  ageRent(svc, kHourUs);
  uint64_t bal = 0;
  CES_REQUIRE_OK(fc.deposit(svc, 1, bal));
  BOOST_CHECK_EQUAL(walletNow(), w + 1);
  touch();
  BOOST_CHECK_GE(w + 1 - walletNow(), hour);
  BOOST_CHECK_LE(w + 1 - walletNow(), hour + slack);

  // A debit for a fee that is already due, which the wallet cannot pay, rolls
  // the hour and then takes the credits above the reserve. It records the rent
  // charge also.
  touch();
  BOOST_REQUIRE_EQUAL(reserve(), shellRent(kDayUs) + server->_config().feeAccount);
  BOOST_REQUIRE_GT(walletNow(), reserve() + hour + slack);
  ageRent(svc, kHourUs);
  BOOST_CHECK(!fh->debitBalance(svc, 999'999'999'999'999ull, nullptr,
                                /*collectPartial=*/true));
  BOOST_CHECK_EQUAL(walletNow(), reserve());
  touch();
  BOOST_CHECK_LE(reserve() - walletNow(), slack);

  fc.disconnect();
  cc.disconnect();
}

// RESOLVE reports canWake and lowBalance from balance/metadata without waking
// hibernated or offline services.
BOOST_AUTO_TEST_CASE(ResolveReportsCanWakeAndLowBalanceWithoutWaking) {
  const std::string code = "function on_l2call() return 'awake' end\nces.run()\n";
  uploadFile(alice, "/p/canwake.lua", code);

  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  CesFileClient fc;
  CES_REQUIRE_OK(fc.connect("127.0.0.1", rpcPort, alice));

  // Missing target: exists == false, canWake == false, lowBalance == false.
  CesComputeClient::ServiceResolveInfo ri;
  CES_REQUIRE_OK(cc.resolve("nosuch@alice", ri));
  BOOST_CHECK(!ri.exists);
  BOOST_CHECK(!ri.canWake);
  BOOST_CHECK(!ri.lowBalance);

  // Funded hibernated service resolves canWake == true without waking.
  CesComputeClient::ServiceCreateParams p;
  p.path = "nap@alice";
  p.codePath = "/p/canwake.lua";
  p.initialDeposit = 20'000'000;
  p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::WakeOnCall);
  CesComputeClient::ServiceCreateResult cr;
  CES_REQUIRE_OK(cc.serviceCreate(p, cr));
  BOOST_REQUIRE_EQUAL(cr.pid, 0u);
  const std::string svc = home(alice) + "nap";

  CES_REQUIRE_OK(cc.resolve("nap@alice", ri));
  BOOST_REQUIRE(ri.exists);
  BOOST_CHECK(ri.isService);
  BOOST_CHECK_EQUAL(ri.state, static_cast<uint8_t>(ServiceRunState::Hibernated));
  BOOST_CHECK_EQUAL(ri.pid, 0u);
  BOOST_CHECK(ri.canWake);
  BOOST_CHECK(!ri.lowBalance);

  // Drain down to serviceComputeReserve(): RESOLVE reports canWake == false,
  // lowBalance == true without waking the service.
  const uint64_t r = reserve();
  const uint64_t wakeUpfront = 60;  // kServiceWakeUpfrontSeconds * feeComputeSlotSec(1)
  lowerWallet(cr.programPubkey, r);
  CES_REQUIRE_OK(cc.resolve("nap@alice", ri));
  BOOST_REQUIRE(ri.exists);
  BOOST_CHECK_EQUAL(ri.state, static_cast<uint8_t>(ServiceRunState::Hibernated));
  BOOST_CHECK_EQUAL(ri.pid, 0u);
  BOOST_CHECK(!ri.canWake);
  BOOST_CHECK(ri.lowBalance);

  // Check cesh CLI JSON and human output while drained.
  const std::string cesh =
      ces::e2e::findCeshBinary() + " -l fatal --server localhost:" +
      std::to_string(serverPort) + " --rpc-port " + std::to_string(rpcPort);
  const std::string env = "CESH_WALLET=\"" + alice.getPrivateKeyHexStr() + "\" ";
  auto json = ces::e2e::runExpect(env + cesh + " -q compute service resolve nap@alice");
  BOOST_CHECK_EQUAL(json.exitCode, 0);
  ces::e2e::assertContains(json.out, "\"canWake\":false");
  ces::e2e::assertContains(json.out, "\"lowBalance\":true");
  auto human = ces::e2e::runExpect(env + cesh + " compute service resolve nap@alice");
  ces::e2e::assertContains(human.out, "CanWake:");
  ces::e2e::assertContains(human.out, "LowBalance:");

  // Predicts COMPUTE_FUND_TOO_LOW accurately, and 1 credit short is still false.
  ces::Bytes rep;
  CES_CHECK_RC_EQ(cc.callByName("nap@alice", 0, {}, rep),
                  CES_ERROR_COMPUTE_FUND_TOO_LOW);
  uint64_t bal = 0;
  CES_REQUIRE_OK(fc.deposit(svc, wakeUpfront - 1, bal));
  BOOST_CHECK_EQUAL(bal, r + wakeUpfront - 1);
  CES_REQUIRE_OK(cc.resolve("nap@alice", ri));
  BOOST_CHECK_EQUAL(ri.state, static_cast<uint8_t>(ServiceRunState::Hibernated));
  BOOST_CHECK_EQUAL(ri.pid, 0u);
  BOOST_CHECK(!ri.canWake);
  BOOST_CHECK(ri.lowBalance);

  // One more credit reaches reserve + wakeUpfront: RESOLVE reports canWake == true
  // and keeps the service hibernated.
  CES_REQUIRE_OK(fc.deposit(svc, 1, bal));
  BOOST_CHECK_EQUAL(bal, r + wakeUpfront);
  CES_REQUIRE_OK(cc.resolve("nap@alice", ri));
  BOOST_CHECK_EQUAL(ri.state, static_cast<uint8_t>(ServiceRunState::Hibernated));
  BOOST_CHECK_EQUAL(ri.pid, 0u);
  BOOST_CHECK(ri.canWake);
  BOOST_CHECK(!ri.lowBalance);

  json = ces::e2e::runExpect(env + cesh + " -q compute service resolve nap@alice");
  ces::e2e::assertContains(json.out, "\"canWake\":true");
  ces::e2e::assertContains(json.out, "\"lowBalance\":false");
  human = ces::e2e::runExpect(env + cesh + " compute service resolve nap@alice");
  ces::e2e::assertNotContains(human.out, "LowBalance:");

  // Waking now succeeds; while online canWake is true and lowBalance is false.
  CES_REQUIRE_OK(cc.callByName("nap@alice", 0, {}, rep));
  BOOST_CHECK_EQUAL(strOf(rep), "awake");
  CES_REQUIRE_OK(cc.resolve("nap@alice", ri));
  BOOST_CHECK_EQUAL(ri.state, static_cast<uint8_t>(ServiceRunState::Online));
  BOOST_CHECK_GT(ri.pid, 0u);
  BOOST_CHECK(ri.canWake);
  BOOST_CHECK(!ri.lowBalance);

  // Manual (offline) service uses the 900s upfront window.
  CesComputeClient::ServiceCreateParams mp;
  mp.path = "man@alice";
  mp.codePath = "/p/canwake.lua";
  mp.initialDeposit = 20'000'000;
  mp.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
  CesComputeClient::ServiceCreateResult mcr;
  CES_REQUIRE_OK(cc.serviceCreate(mp, mcr));
  const uint64_t manualUpfront = 15 * 60;
  lowerWallet(mcr.programPubkey, r + manualUpfront - 1);
  CES_REQUIRE_OK(cc.resolve("man@alice", ri));
  BOOST_CHECK_EQUAL(ri.state, static_cast<uint8_t>(ServiceRunState::Offline));
  BOOST_CHECK_EQUAL(ri.pid, 0u);
  BOOST_CHECK(!ri.canWake);
  BOOST_CHECK(ri.lowBalance);
  uint64_t mpid = 0, mstarted = 0;
  CES_CHECK_RC_EQ(cc.serviceStart("man@alice", mpid, mstarted),
                  CES_ERROR_COMPUTE_FUND_TOO_LOW);
  CES_REQUIRE_OK(fc.deposit(home(alice) + "man", 1, bal));
  CES_REQUIRE_OK(cc.resolve("man@alice", ri));
  BOOST_CHECK_EQUAL(ri.state, static_cast<uint8_t>(ServiceRunState::Offline));
  BOOST_CHECK_EQUAL(ri.pid, 0u);
  BOOST_CHECK(ri.canWake);
  BOOST_CHECK(!ri.lowBalance);

  // Live non-service flat /s/ target: canWake == true, lowBalance == false.
  BOOST_REQUIRE(server->fileHandler()->writeServerFile("/s/flat_canwake.lua", code));
  CES_REQUIRE_OK(runSync(server->_rpcTaskIOExecutor(), [&] {
    return server->computeHandler()->launchInternal("/s/flat_canwake.lua");
  }));
  BOOST_REQUIRE(waitUntil([&] {
    return cc.resolve("/s/flat_canwake.lua", ri) == CES_OK && ri.exists;
  }));
  BOOST_CHECK(!ri.isService);
  BOOST_CHECK_EQUAL(ri.state, static_cast<uint8_t>(ServiceRunState::Online));
  BOOST_CHECK(ri.canWake);
  BOOST_CHECK(!ri.lowBalance);

  fc.disconnect();
  cc.disconnect();
}

// ATTACH_BY_NAME and CALL_BY_NAME to a starved (canWake == false) or manual
// hibernated/offline service reject before debiting the caller's wake/query fee.
BOOST_AUTO_TEST_CASE(AttachByNameToStarvedOrManualServiceTakesZeroCallerCredits) {
  BOOST_REQUIRE_GT(server->_config().feeQuery, 0);
  // The network is free, so a balance shows the fee of a wake or a call only.
  server->_testSetFeeMult(FeeKind::Net, 0);
  const std::string code = R"lua(
ces.conn.set_listener({
  on_data = function(conn, d)
    conn:write("echo:" .. d)
    conn:close()
  end
})
function on_l2call(m) return "call:" .. m end
ces.run()
)lua";
  uploadFile(alice, "/p/wake_guard.lua", code);

  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  CesFileClient fc;
  CES_REQUIRE_OK(fc.connect("127.0.0.1", rpcPort, alice));

  // 1. Hibernated wake_on_call service drained to exact reserve (canWake == false).
  CesComputeClient::ServiceCreateParams wp;
  wp.path = "starved@alice";
  wp.codePath = "/p/wake_guard.lua";
  wp.initialDeposit = 20'000'000;
  wp.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::WakeOnCall);
  CesComputeClient::ServiceCreateResult wcr;
  CES_REQUIRE_OK(cc.serviceCreate(wp, wcr));
  lowerWallet(wcr.programPubkey, reserve());

  // 2. Offline manual service (even if funded, cannot auto-wake).
  CesComputeClient::ServiceCreateParams mp;
  mp.path = "manual@alice";
  mp.codePath = "/p/wake_guard.lua";
  mp.initialDeposit = 20'000'000;
  mp.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
  CesComputeClient::ServiceCreateResult mcr;
  CES_REQUIRE_OK(cc.serviceCreate(mp, mcr));

  // 3. Pinned hibernated service whose code hash is tampered with on disk.
  uploadFile(alice, "/p/pinned_guard.lua", code);
  CesComputeClient::ServiceCreateParams pp;
  pp.path = "badpin@alice";
  pp.codePath = "/p/pinned_guard.lua";
  pp.initialDeposit = 20'000'000;
  pp.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::WakeOnCall);
  pp.pinCode = true;
  CesComputeClient::ServiceCreateResult pcr;
  CES_REQUIRE_OK(cc.serviceCreate(pp, pcr));
  overwriteFile(alice, "/p/pinned_guard.lua", code + "-- mutated\n");

  auto visitorBal = [&] {
    server->_drainLogic();
    return server->_l2ProgramAccountBalanceSync(visitor.getPublicKeyAsHash());
  };

  // ATTACH_BY_NAME to starved service: COMPUTE_FUND_TOO_LOW, 0 credits taken.
  const int64_t bal0 = visitorBal();
  std::string greeting, recv;
  CES_CHECK_RC_EQ(attachByNameExchange(visitor, "starved@alice", "hi", greeting, recv),
                  CES_ERROR_COMPUTE_FUND_TOO_LOW);
  BOOST_CHECK_EQUAL(visitorBal(), bal0);

  // ATTACH_BY_NAME to manual offline service: COMPUTE_SERVICE_OFFLINE, 0 credits taken.
  CES_CHECK_RC_EQ(attachByNameExchange(visitor, "manual@alice", "hi", greeting, recv),
                  CES_ERROR_COMPUTE_SERVICE_OFFLINE);
  BOOST_CHECK_EQUAL(visitorBal(), bal0);

  // ATTACH_BY_NAME to code-mismatched hibernated service: COMPUTE_CODE_MISMATCH, 0 credits taken.
  CES_CHECK_RC_EQ(attachByNameExchange(visitor, "badpin@alice", "hi", greeting, recv),
                  CES_ERROR_COMPUTE_CODE_MISMATCH);
  BOOST_CHECK_EQUAL(visitorBal(), bal0);

  // CALL_BY_NAME from visitor to starved, manual, and code-mismatched services: 0 credits taken.
  CesComputeClient vcc;
  CES_REQUIRE_OK(vcc.connect("127.0.0.1", rpcPort, visitor));
  ces::Bytes rep;
  CES_CHECK_RC_EQ(vcc.callByName("starved@alice", 0, bytesOf("hi"), rep),
                  CES_ERROR_COMPUTE_FUND_TOO_LOW);
  BOOST_CHECK_EQUAL(visitorBal(), bal0);
  CES_CHECK_RC_EQ(vcc.callByName("manual@alice", 0, bytesOf("hi"), rep),
                  CES_ERROR_COMPUTE_SERVICE_OFFLINE);
  BOOST_CHECK_EQUAL(visitorBal(), bal0);
  CES_CHECK_RC_EQ(vcc.callByName("badpin@alice", 0, bytesOf("hi"), rep),
                  CES_ERROR_COMPUTE_CODE_MISMATCH);
  BOOST_CHECK_EQUAL(visitorBal(), bal0);

  // Fund the starved service so it can wake: ATTACH_BY_NAME now wakes and works.
  uint64_t newBal = 0;
  CES_REQUIRE_OK(fc.deposit(home(alice) + "starved", 10'000'000, newBal));
  CES_REQUIRE_OK(attachByNameExchange(visitor, "starved@alice", "ok", greeting, recv));
  BOOST_CHECK_EQUAL(recv, "echo:ok");
  // Actual wake charged the caller's wake fee.
  BOOST_CHECK_LE(visitorBal(), bal0 - server->_config().feeQuery);

  vcc.disconnect();
  fc.disconnect();
  cc.disconnect();
}

// A service that closes each connection itself takes more connections than an
// isolate can have open at one time.
BOOST_AUTO_TEST_CASE(AServiceThatClosesItsConnectionsTakesMore) {
  const std::string code = R"lua(
ces.conn.set_listener({
  on_data = function(conn, data)
    conn:write("ECHO:" .. data)
    conn:close()
  end
})
ces.run()
)lua";
  uploadFile(alice, "/p/closer.lua", code);

  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "closer@alice";
  p.codePath = "/p/closer.lua";
  p.initialDeposit = 20'000'000;
  p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
  p.tier = static_cast<uint8_t>(ServiceTier::Micro);
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult cr;
  CES_REQUIRE_OK(cc.serviceCreate(p, cr));

  // Six at a time, because a server takes 8 from one socket. The end comes from the
  // program.
  for (int i = 0; i < 264; i += 6) {
    BOOST_TEST_CONTEXT("connections from " << i) {
      std::vector<std::shared_ptr<LuaDialer::Conn>> some;
      for (int k = 0; k < 6; ++k) {
        some.push_back(dialer.dial(visitor, rpcPort, "closer@alice"));
        some.back()->send("hi\n");
      }
      for (auto& c : some) {
        CES_REQUIRE_OK(c->status());
        BOOST_REQUIRE_EQUAL(c->untilEnd(), "ECHO:hi\n");
      }
    }
  }
  cc.disconnect();
}

// on_close runs also for a close by the service.
BOOST_AUTO_TEST_CASE(OnCloseRunsForACloseByAService) {
  uploadFile(alice, "/p/closes.lua", R"lua(
local ends = 0
ces.conn.set_listener({
  on_data = function(conn) conn:write("bye") conn:close() conn:close() end,
  on_close = function(conn) if conn.closed then ends = ends + 1 end end,
})
function on_l2call() return tostring(ends) end
ces.run()
)lua");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "closes@alice";
  p.codePath = "/p/closes.lua";
  p.initialDeposit = 20'000'000;
  p.tier = static_cast<uint8_t>(ServiceTier::Micro);
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult cr;
  CES_REQUIRE_OK(cc.serviceCreate(p, cr));

  auto c = dialer.dial(visitor, rpcPort, p.path);
  CES_REQUIRE_OK(c->status());
  c->send("hi");
  BOOST_CHECK_EQUAL(c->untilEnd(), "bye");
  ces::Bytes ends;
  CES_REQUIRE_OK(cc.callByName(p.path, 0, {}, ends));
  BOOST_CHECK_EQUAL(strOf(ends), "1");
  cc.disconnect();
}

// conn.close sends a frame for an open connection only. A program that calls it
// with tables of its own does not fill the queue that all services share.
BOOST_AUTO_TEST_CASE(ACloseOfAMadeUpConnectionSendsNothing) {
  uploadFile(alice, "/p/flood.lua", R"lua(
local close
ces.conn.set_listener({
  on_open = function(conn) close = conn.close end,
  on_data = function(conn) conn:write("ok") end,
})
function on_l2call()
  for _ = 1, 400 do
    for _ = 1, 5000 do close({ __sid = 1 }) end
    ces.sleep(0)
  end
  return "done"
end
ces.run()
)lua");
  uploadFile(alice, "/p/calm.lua", "function on_l2call() return 'calm' end\nces.run()\n");

  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  for (const std::string name : {"flood", "calm"}) {
    CesComputeClient::ServiceCreateParams p;
    p.path = name + "@alice";
    p.codePath = "/p/" + name + ".lua";
    p.initialDeposit = 20'000'000;
    p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
    p.autoStart = true;
    CesComputeClient::ServiceCreateResult cr;
    CES_REQUIRE_OK(cc.serviceCreate(p, cr));
    BOOST_REQUIRE(server->computeHandler()->testInstanceOnWorker(cr.pid));
  }
  BOOST_REQUIRE_EQUAL(server->computeHandler()->workerProcessCount(), 1u);
  // One real connection gives the program the function.
  std::string greeting, recv;
  CES_REQUIRE_OK(attachByNameExchange(visitor, "flood@alice", "hi", greeting, recv));
  BOOST_REQUIRE_EQUAL(recv, "ok");

  std::atomic<bool> ended{false};
  std::thread caller([&] {
    CesComputeClient c;
    if (c.connect("127.0.0.1", rpcPort, visitor) == CES_OK) {
      ces::Bytes r;
      (void)c.callByName("flood@alice", 0, {}, r);
      c.disconnect();
    }
    ended = true;
  });
  uint64_t peak = 0;
  long long slowest = 0;
  while (!ended) {
    const auto t0 = std::chrono::steady_clock::now();
    ces::Bytes rep;
    CES_CHECK_OK(cc.callByName("calm@alice", 0, {}, rep));
    slowest = std::max<long long>(slowest,
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count());
    peak = std::max(peak, server->computeHandler()->totalWorkerRssBytes());
  }
  caller.join();
  BOOST_CHECK_LT(slowest, 2000);
  BOOST_CHECK_LT(peak, 64ull * 1024 * 1024);
  cc.disconnect();
}

namespace {
// Each child binary waits at a gate, a FIFO, and then runs the real one. So a second
// verb comes in the middle of a start.
struct SlowStartFixture : ServiceFixture {
  SlowStartFixture() : ServiceFixture([](CesConfig& c) {
    const fs::path dir = fs::path(c.cesComputeWorkDir).parent_path();
    const std::string gate = (dir / "gate").string();
    BOOST_REQUIRE_EQUAL(::mkfifo(gate.c_str(), 0600), 0);
    auto slow = [&](const std::string& name, const std::string& real) {
      const fs::path bin = dir / name;
      std::ofstream(bin.string()) << "#!/bin/sh\n[ -p '" << gate << "' ] && read -r line < '"
                                  << gate << "'\nexec '" << real << "' \"$@\"\n";
      fs::permissions(bin, fs::owner_all);
      return bin.string();
    };
    c.cesComputeChildBinary = slow("slow-child", c.cesComputeChildBinary);
    c.cesComputeWorkerBinary = slow("slow-worker", ces::e2e::findBinary("cesluaworkerd"));
  }) {
    runSync(server->_rpcTaskIOExecutor(), [&] {
      server->computeHandler()->testSetAcceptTimeout(kTestWaitLimit);
    });
  }

  // Let the child at the gate go on, and each later one.
  void openGate() {
    const std::string gate = (tempDir / "gate").string();
    int fd = -1;   // it opens when a child has the other end
    BOOST_CHECK(waitUntil([&] {
      return (fd = ::open(gate.c_str(), O_WRONLY | O_NONBLOCK | O_CLOEXEC)) >= 0;
    }));
    fs::remove(gate);
    BOOST_CHECK_EQUAL(::write(fd, "\n", 1), 1);
    ::close(fd);
  }

  // The verbs that wait for the start of the service `name` of alice: the start, and
  // each one that came after it.
  size_t waiting(const std::string& name) {
    return runSync(server->_rpcTaskIOExecutor(), [&]() -> size_t {
      const auto& wakes = server->computeHandler()->pendingWakes_;
      const auto it = wakes.find(home(alice) + name);
      return it == wakes.end() ? 0 : it->second.size();
    });
  }
  // `later` waits for the start too, or it had its answer too early.
  bool cameDuringStart(const std::string& name, const std::future<uint8_t>& later) {
    return waitUntil([&] {
      return waiting(name) == 2 ||
             later.wait_for(std::chrono::seconds(0)) == std::future_status::ready;
    });
  }

  static CesComputeClient::ServiceCreateParams manual(const std::string& path,
                                                      const std::string& code,
                                                      ServiceTier tier) {
    CesComputeClient::ServiceCreateParams p;
    p.path = path;
    p.codePath = code;
    p.initialDeposit = 20'000'000;
    p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
    p.tier = static_cast<uint8_t>(tier);
    return p;
  }
};
}  // namespace

BOOST_FIXTURE_TEST_CASE(AStopDuringAStartStopsTheService, SlowStartFixture) {
  uploadFile(alice, "/p/v1.lua", "function on_l2call() return 'v1' end\nces.run()\n");
  CesComputeClient a, b;
  CES_REQUIRE_OK(a.connect("127.0.0.1", rpcPort, alice));
  CES_REQUIRE_OK(b.connect("127.0.0.1", rpcPort, alice));
  CesComputeClient::ServiceCreateResult cr;
  CES_REQUIRE_OK(a.serviceCreate(manual("slow@alice", "/p/v1.lua", ServiceTier::Dedicated), cr));

  uint64_t pid = 0, at = 0;
  auto start = std::async(std::launch::async, [&] {
    return a.serviceStart("slow@alice", pid, at);
  });
  BOOST_CHECK(waitUntil([&] { return waiting("slow") == 1; }));
  bool wasRunning = false;
  auto stop = std::async(std::launch::async, [&] {
    return b.serviceStop("slow@alice", wasRunning);
  });
  BOOST_CHECK(cameDuringStart("slow", stop));
  openGate();
  start.wait();
  CES_CHECK_OK(stop.get());
  BOOST_CHECK(wasRunning);
  CesComputeClient::ServiceResolveInfo ri;
  CES_REQUIRE_OK(b.resolve("slow@alice", ri));
  BOOST_CHECK_EQUAL(ri.state, static_cast<uint8_t>(ServiceRunState::Offline));
  BOOST_CHECK_EQUAL(ri.pid, 0u);
  a.disconnect();
  b.disconnect();
}

// A server that stops in the middle of a start gives the fee of the start back.
static void stopTheServerDuringAStart(SlowStartFixture& fx, ServiceTier tier) {
  fx.uploadFile(fx.alice, "/p/v1.lua", "ces.run()\n");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", fx.rpcPort, fx.alice));
  CesComputeClient::ServiceCreateResult cr;
  auto params = SlowStartFixture::manual("slow@alice", "/p/v1.lua", tier);
  params.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::WakeOnCall);
  CES_REQUIRE_OK(cc.serviceCreate(params, cr));
  const uint64_t before = fx.wallet(cr.programPubkey);

  ces::Bytes rep;
  auto wake = std::async(std::launch::async, [&] {
    return cc.callByName("slow@alice", 0, {}, rep);
  });
  BOOST_CHECK(waitUntil([&] { return fx.waiting("slow") == 1; }));
  BOOST_CHECK_LT(fx.wallet(cr.programPubkey), before);

  auto stopped = std::make_shared<std::promise<void>>();
  std::thread([s = fx.server.get(), stopped] {
    s->stop();
    stopped->set_value();
  }).detach();
  const bool ended =
      stopped->get_future().wait_for(kTestWaitLimit) == std::future_status::ready;
  cc.cancel();
  wake.wait();
  if (!ended) {
    fx.server.release();   // the stop still uses it
    BOOST_FAIL("the stop of the server hangs");
  }
  minx::Hash key{};
  std::memcpy(key.data(), cr.programPubkey.data(), 32);
  BOOST_CHECK_EQUAL(fx.server->_balanceOf(key), static_cast<int64_t>(before));
}

BOOST_FIXTURE_TEST_CASE(AServerStopDuringAMicroStartGivesTheFeeBack, SlowStartFixture) {
  stopTheServerDuringAStart(*this, ServiceTier::Micro);
}

BOOST_FIXTURE_TEST_CASE(AServerStopDuringADedicatedStartGivesTheFeeBack, SlowStartFixture) {
  stopTheServerDuringAStart(*this, ServiceTier::Dedicated);
}

BOOST_FIXTURE_TEST_CASE(AnUpgradeDuringAStartRunsTheNewCode, SlowStartFixture) {
  uploadFile(alice, "/p/v1.lua", "function on_l2call() return 'v1' end\nces.run()\n");
  uploadFile(alice, "/p/v2.lua", "function on_l2call() return 'v2' end\nces.run()\n");
  CesComputeClient a, b;
  CES_REQUIRE_OK(a.connect("127.0.0.1", rpcPort, alice));
  CES_REQUIRE_OK(b.connect("127.0.0.1", rpcPort, alice));
  CesComputeClient::ServiceCreateResult cr;
  CES_REQUIRE_OK(a.serviceCreate(manual("slow@alice", "/p/v1.lua", ServiceTier::Dedicated), cr));

  uint64_t pid = 0, at = 0;
  auto start = std::async(std::launch::async, [&] {
    return a.serviceStart("slow@alice", pid, at);
  });
  BOOST_CHECK(waitUntil([&] { return waiting("slow") == 1; }));
  CesComputeClient::ServiceUpdateParams u;
  u.target = "slow@alice";
  u.updateCode = true;
  u.codePath = "/p/v2.lua";
  u.restart = true;
  CesComputeClient::ServiceUpdateResult ur;
  auto upgrade = std::async(std::launch::async, [&] { return b.serviceUpdate(u, ur); });
  BOOST_CHECK(cameDuringStart("slow", upgrade));
  openGate();
  start.wait();
  CES_CHECK_OK(upgrade.get());
  ces::Bytes rep;
  CES_REQUIRE_OK(b.callByName("slow@alice", 0, {}, rep));
  BOOST_CHECK_EQUAL(strOf(rep), "v2");
  a.disconnect();
  b.disconnect();
}

// The first stop waits for the worker process. The second one finds the instance,
// whose program still loads, and ends the start. Both get an answer, and the
// server goes on.
BOOST_FIXTURE_TEST_CASE(TwoStopsDuringAMicroStartGetAnswers, SlowStartFixture) {
  uploadFile(alice, "/p/loads.lua",
             "ces.chan():recv(1e9)\nfunction on_l2call() return 'up' end\nces.run()\n");
  CesComputeClient a, b, c;
  for (auto* k : {&a, &b, &c}) CES_REQUIRE_OK(k->connect("127.0.0.1", rpcPort, alice));
  CesComputeClient::ServiceCreateResult cr;
  CES_REQUIRE_OK(a.serviceCreate(manual("slow@alice", "/p/loads.lua", ServiceTier::Micro), cr));

  uint64_t pid = 0, at = 0;
  auto start = std::async(std::launch::async, [&] {
    return a.serviceStart("slow@alice", pid, at);
  });
  BOOST_CHECK(waitUntil([&] { return waiting("slow") == 1; }));
  bool first = false, second = false;
  auto early = std::async(std::launch::async, [&] {
    return b.serviceStop("slow@alice", first);
  });
  BOOST_CHECK(cameDuringStart("slow", early));
  openGate();
  // RESOLVE gives a pid from the moment when the worker has the instance.
  CesComputeClient::ServiceResolveInfo ri;
  const bool up = waitUntil([&] {
    return c.resolve("slow@alice", ri) == CES_OK && ri.pid != 0;
  });
  CES_CHECK_OK(c.serviceStop("slow@alice", second));
  CES_CHECK_OK(early.get());
  start.wait();
  BOOST_REQUIRE(up);
  BOOST_CHECK(second);
  CES_REQUIRE_OK(c.resolve("slow@alice", ri));
  BOOST_CHECK_EQUAL(ri.pid, 0u);
  for (auto* k : {&a, &b, &c}) k->disconnect();
}

// The recipe "Keep a key" of `cesh man store` works in a service that sleeps.
// The test runs the lines of the page.
BOOST_AUTO_TEST_CASE(TheRecipeOfTheManualKeepsAKeyOfAServiceThatSleeps) {
  std::ifstream f(std::string(CES_SOURCE_DIR) + "/src/cesh/docs/lua/store.md");
  const std::string page((std::istreambuf_iterator<char>(f)), {});
  const std::string open = "```lua\n";
  const size_t from = page.find(open, page.find("## Keep a key"));
  BOOST_REQUIRE(from != std::string::npos);
  const std::string recipe =
      page.substr(from + open.size(), page.find("```", from + open.size()) - from - open.size());

  server->fileHandler()->_testPinRentBp(10000);   // the first deposit lasts less than a week
  uploadFile(alice, "/p/keep.lua", recipe + R"lua(
function on_l2call(memo)
  if memo == "put" then return tostring((ces.kv:put("post", "hello", 100))) end
  return string.format("%.0f", ces.kv:stat("post").balance)
end
ces.run()
)lua");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "keep@alice";
  p.codePath = "/p/keep.lua";
  p.initialDeposit = 50'000'000;
  CesComputeClient::ServiceCreateResult cr;
  CES_REQUIRE_OK(cc.serviceCreate(p, cr));
  auto ask = [&](const std::string& memo) {
    ces::Bytes rep;
    CES_REQUIRE_OK(cc.callByName(p.path, 0, ces::Bytes(memo.begin(), memo.end()), rep));
    return std::string(rep.begin(), rep.end());
  };

  BOOST_CHECK_EQUAL(ask("put"), "true");
  CesComputeClient::ServiceResolveInfo ri;
  CES_REQUIRE_OK(cc.resolve(p.path, ri));
  BOOST_REQUIRE_GT(ri.pid, 0u);
  server->computeHandler()->testMakeIdle(ri.pid);
  BOOST_REQUIRE(waitInstanceGone(*server, ri.pid));

  // The next visitor starts the program, and the recipe pays for the post.
  BOOST_CHECK(waitUntil([&] { return std::stoll(ask("balance")) >= 5'000'000; }));
  cc.disconnect();
}

namespace {
// The processes that run programs for this test.
std::vector<pid_t> programProcesses() {
  std::vector<pid_t> out;
  for (const auto& entry : fs::directory_iterator("/proc")) {
    std::ifstream f((entry.path() / "stat").string());
    pid_t pid = 0, parent = 0;
    std::string name, state;
    if (!(f >> pid >> name >> state >> parent)) continue;
    if (parent == ::getpid() && state != "Z" &&
        (name == "(cesluajitd)" || name == "(cesluaworkerd)"))
      out.push_back(pid);
  }
  return out;
}
}  // namespace

// A service writes what it has in memory in on_sleep(). That runs at each end that the
// server plans, on both tiers: the sleep, a stop, a new version and a stop of the server.
BOOST_AUTO_TEST_CASE(OnSleepRunsAtEachPlannedEnd) {
  uploadFile(alice, "/p/diary.lua", R"lua(
local note = ces.kv:get("note") or "none"
function on_l2call(memo)
  if memo ~= "" then note = memo end
  return note
end
function on_sleep()
  ces.sleep(1)                        -- it is a task, and can wait
  ces.kv:put("note", note, 100000)
end
ces.run()
)lua");
  auto say = [&](CesComputeClient& c, const std::string& name, const std::string& memo) {
    ces::Bytes rep;
    CES_CHECK_OK(c.callByName(name, 0, bytesOf(memo), rep));
    return strOf(rep);
  };
  const std::vector<std::string> names{"diary0@alice", "diary1@alice"};   // by tier
  {
    CesComputeClient cc;
    CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
    auto pidOf = [&](const std::string& name) {
      CesComputeClient::ServiceResolveInfo ri;
      CES_REQUIRE_OK(cc.resolve(name, ri));
      BOOST_REQUIRE_GT(ri.pid, 0u);
      return ri.pid;
    };
    for (const ServiceTier tier : {ServiceTier::Micro, ServiceTier::Dedicated}) {
      const std::string name = names[static_cast<size_t>(tier)];
      BOOST_TEST_CONTEXT(name) {
        CesComputeClient::ServiceCreateParams p;
        p.path = name;
        p.codePath = "/p/diary.lua";
        p.initialDeposit = 1'000'000'000;
        p.tier = static_cast<uint8_t>(tier);
        CesComputeClient::ServiceCreateResult cr;
        CES_REQUIRE_OK(cc.serviceCreate(p, cr));

        BOOST_CHECK_EQUAL(say(cc, name, "slept"), "slept");
        uint64_t pid = pidOf(name);
        server->computeHandler()->testMakeIdle(pid);
        BOOST_REQUIRE(waitInstanceGone(*server, pid));
        BOOST_CHECK_EQUAL(say(cc, name, ""), "slept");

        // The answer of a stop comes when the program is gone.
        say(cc, name, "stopped");
        pid = pidOf(name);
        bool wasRunning = false;
        CES_CHECK_OK(cc.serviceStop(name, wasRunning));
        BOOST_CHECK(wasRunning);
        BOOST_CHECK(!runSync(server->_rpcTaskIOExecutor(), [&] {
          return server->computeHandler()->instanceExists(pid);
        }));
        BOOST_CHECK_EQUAL(say(cc, name, ""), "stopped");

        say(cc, name, "upgraded");
        pid = pidOf(name);
        CesComputeClient::ServiceUpdateParams up;
        up.target = name;
        up.updateCode = true;
        up.codePath = "/p/diary.lua";
        up.restart = true;
        CesComputeClient::ServiceUpdateResult ur;
        CES_CHECK_OK(cc.serviceUpdate(up, ur));
        BOOST_CHECK_GT(ur.pid, pid);
        BOOST_CHECK_EQUAL(say(cc, name, ""), "upgraded");
      }
    }
    for (const auto& name : names) say(cc, name, "restarted");
    cc.disconnect();
  }
  // Ctrl+C and systemd send their signal to the programs too.
  const auto programs = programProcesses();
  BOOST_CHECK_GE(programs.size(), 2u);
  for (const pid_t p : programs) {
    ::kill(p, SIGINT);
    ::kill(p, SIGTERM);
  }
  restart();
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  for (const auto& name : names)
    BOOST_CHECK_MESSAGE(say(cc, name, "") == "restarted", name);
  cc.disconnect();
}

// An event that came before the end is in the data that on_sleep() saves.
BOOST_AUTO_TEST_CASE(OnSleepSavesTheEventsThatCameBefore) {
  uploadFile(alice, "/p/count.lua", R"lua(
local n = 0
function on_gossip() n = n + 1 end
function on_sleep() ces.kv:put("n", tostring(n), 100000) end
function on_l2call() return ces.kv:get("n") or "none" end
ces.run()
)lua");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  ComputeHandler* compute = server->computeHandler();
  for (const ServiceTier tier : {ServiceTier::Micro, ServiceTier::Dedicated}) {
    BOOST_TEST_CONTEXT("tier " << int(tier)) {
      CesComputeClient::ServiceCreateParams p;
      p.path = "count" + std::to_string(int(tier)) + "@alice";
      p.codePath = "/p/count.lua";
      p.initialDeposit = 1'000'000'000;
      p.tier = static_cast<uint8_t>(tier);
      p.autoStart = true;
      CesComputeClient::ServiceCreateResult cr;
      CES_REQUIRE_OK(cc.serviceCreate(p, cr));
      const uint8_t msg = 'x';
      runSync(server->_rpcTaskIOExecutor(), [&] {
        compute->deliverGossip({}, {}, {}, &msg, 1);
      });
      compute->testMakeIdle(cr.pid);
      BOOST_REQUIRE(waitInstanceGone(*server, cr.pid));
      ces::Bytes rep;
      CES_CHECK_OK(cc.callByName(p.path, 0, {}, rep));
      BOOST_CHECK_EQUAL(strOf(rep), "1");
    }
  }
  cc.disconnect();
}

// The program "Save when the service ends" of `cesh man store` goes on with its count
// after a stop.
BOOST_AUTO_TEST_CASE(TheExampleOfTheManualSavesItsCount) {
  std::ifstream f(std::string(CES_SOURCE_DIR) + "/src/cesh/docs/lua/store.md");
  const std::string page((std::istreambuf_iterator<char>(f)), {});
  const std::string open = "```lua\n";
  const size_t from = page.find(open, page.find("## Save when the service ends"));
  BOOST_REQUIRE(from != std::string::npos);
  const size_t text = from + open.size();
  uploadFile(alice, "/p/visits.lua", page.substr(text, page.find("```", text) - text));

  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "visits@alice";
  p.codePath = "/p/visits.lua";
  p.initialDeposit = 50'000'000;
  CesComputeClient::ServiceCreateResult cr;
  CES_REQUIRE_OK(cc.serviceCreate(p, cr));
  auto visit = [&] {
    ces::Bytes rep;
    CES_REQUIRE_OK(cc.callByName(p.path, 0, {}, rep));
    return strOf(rep);
  };
  BOOST_CHECK_EQUAL(visit(), "visit 1");
  BOOST_CHECK_EQUAL(visit(), "visit 2");
  stopService(cc, p.path);
  BOOST_CHECK_EQUAL(visit(), "visit 3");
  cc.disconnect();
}

// on_sleep() does not run before the program has loaded its data. It would write over
// what the program did not read yet.
BOOST_AUTO_TEST_CASE(OnSleepDoesNotRunInTheMiddleOfALoad) {
  // A start counts as done after this time, also when the program still loads.
  runSync(server->_rpcTaskIOExecutor(), [&] {
    server->computeHandler()->testSetWorkerTimes(std::chrono::milliseconds(500),
                                                 std::chrono::milliseconds(20));
  });
  const std::string gate = "/p/gate";
  uploadFile(alice, "/p/list.lua", R"lua(
local list = "empty"
function on_sleep() ces.kv:put("list", list, 100000) end
while not ces.file_stat("/p/gate") do end       -- stands for a long load
list = ces.kv:get("list") or list
function on_l2call(memo)
  if memo ~= "" then
    list = memo
    ces.kv:put("list", list, 100000)
  end
  return list
end
ces.run()
)lua");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  for (const ServiceTier tier : {ServiceTier::Micro, ServiceTier::Dedicated}) {
    BOOST_TEST_CONTEXT("tier " << int(tier)) {
      uploadFile(alice, gate, "x");
      CesComputeClient::ServiceCreateParams p;
      p.path = "list" + std::to_string(int(tier)) + "@alice";
      p.codePath = "/p/list.lua";
      p.initialDeposit = 1'000'000'000;
      p.tier = static_cast<uint8_t>(tier);
      CesComputeClient::ServiceCreateResult cr;
      CES_REQUIRE_OK(cc.serviceCreate(p, cr));
      ces::Bytes rep;
      CES_REQUIRE_OK(cc.callByName(p.path, 0, bytesOf("kept"), rep));
      stopService(cc, p.path);

      CesFileClient fc;
      CES_REQUIRE_OK(fc.connect("127.0.0.1", rpcPort, alice));
      uint64_t refunded = 0;
      CES_REQUIRE_OK(fc.deleteFile(gate, refunded));
      uint64_t pid = 0, at = 0;
      CES_REQUIRE_OK(cc.serviceStart(p.path, pid, at));   // it loads until the gate is there
      server->computeHandler()->testMakeIdle(pid);
      uploadFile(alice, gate, "x");
      BOOST_REQUIRE(waitInstanceGone(*server, pid));
      CES_REQUIRE_OK(cc.callByName(p.path, 0, {}, rep));
      BOOST_CHECK_EQUAL(strOf(rep), "kept");

      CES_REQUIRE_OK(fc.deleteFile(gate, refunded));
      fc.disconnect();
    }
  }
  cc.disconnect();
}

// A program with no ces.run() that waits for messages runs its on_sleep() too.
BOOST_AUTO_TEST_CASE(AProgramThatWaitsForMessagesRunsOnSleep) {
  uploadFile(alice, "/p/ear.lua",
             "function on_sleep() ces.kv:put('note', 'x', 100000) end\n"
             "while ces.client_recv() do end\n");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  CesFileClient fc;
  CES_REQUIRE_OK(fc.connect("127.0.0.1", rpcPort, alice));
  for (const ServiceTier tier : {ServiceTier::Micro, ServiceTier::Dedicated}) {
    BOOST_TEST_CONTEXT("tier " << int(tier)) {
      const std::string name = "ear" + std::to_string(int(tier));
      CesComputeClient::ServiceCreateParams p;
      p.path = name + "@alice";
      p.codePath = "/p/ear.lua";
      p.initialDeposit = 1'000'000'000;
      p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
      p.tier = static_cast<uint8_t>(tier);
      p.autoStart = true;
      CesComputeClient::ServiceCreateResult cr;
      CES_REQUIRE_OK(cc.serviceCreate(p, cr));
      stopService(cc, p.path);
      uint64_t cell = 0;   // this fails when the key is not there
      CES_CHECK_OK(fc.kvDeposit(home(alice) + name, bytesOf("note"), 1, cell));
    }
  }
  fc.disconnect();
  cc.disconnect();
}

// While a service runs its on_sleep(), a start waits for the end. A stop that comes after
// that start wins, and the service stays off.
BOOST_AUTO_TEST_CASE(AStopWinsOverAStartThatWaits) {
  const std::string gate = "/p/gate";
  uploadFile(alice, "/p/slowsave.lua",
             "function on_sleep() while not ces.file_stat('" + gate + "') do end end\n"
             "ces.run()\n");
  CesComputeClient a, b, c, d;
  for (auto* k : {&a, &b, &c, &d}) CES_REQUIRE_OK(k->connect("127.0.0.1", rpcPort, alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "save@alice";
  p.codePath = "/p/slowsave.lua";
  p.initialDeposit = 1'000'000'000;
  p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult cr;
  CES_REQUIRE_OK(d.serviceCreate(p, cr));

  bool first = false, second = false;
  auto stop1 = std::async(std::launch::async, [&] { return a.serviceStop(p.path, first); });
  CesComputeClient::ServiceResolveInfo ri;
  BOOST_CHECK(waitUntil([&] { return d.resolve(p.path, ri) == CES_OK && ri.pid == 0; }));
  uint64_t pid = 0, at = 0;
  auto start = std::async(std::launch::async, [&] { return b.serviceStart(p.path, pid, at); });
  BOOST_CHECK(waitUntil([&] { return server->computeHandler()->testWaitingStarts() == 1; }));
  auto stop2 = std::async(std::launch::async, [&] { return c.serviceStop(p.path, second); });
  CES_CHECK_RC_EQ(start.get(), CES_ERROR_COMPUTE_SERVICE_OFFLINE);
  uploadFile(alice, gate, "x");
  CES_CHECK_OK(stop1.get());
  CES_CHECK_OK(stop2.get());
  BOOST_CHECK(first && second);
  CES_REQUIRE_OK(d.resolve(p.path, ri));
  BOOST_CHECK_EQUAL(ri.state, static_cast<uint8_t>(ServiceRunState::Offline));
  BOOST_CHECK_EQUAL(ri.pid, 0u);
  for (auto* k : {&a, &b, &c, &d}) k->disconnect();
}

// A paid call that did not start when the service ends does not start any more, because
// on_sleep() would not save what it does. The caller gets the credits back.
BOOST_AUTO_TEST_CASE(ACallThatDidNotStartIsNotPaid) {
  const std::string gate = "/p/gate";
  uploadFile(alice, "/p/shop.lua",
             "local sold = 0\n"
             "function on_l2call() sold = sold + 1 return 'sold ' .. sold end\n"
             "function on_sleep() ces.kv:put('sold', tostring(sold), 100000) end\n"
             "while not ces.file_stat('" + gate + "') do end\n"   // the call waits here
             "ces.run()\n");
  CesComputeClient cc, look, buyer;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  CES_REQUIRE_OK(look.connect("127.0.0.1", rpcPort, alice));
  CES_REQUIRE_OK(buyer.connect("127.0.0.1", rpcPort, visitor));
  CesComputeClient::ServiceCreateParams p;
  p.path = "shop@alice";
  p.codePath = "/p/shop.lua";
  p.initialDeposit = 1'000'000'000;
  p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
  p.tier = static_cast<uint8_t>(ServiceTier::Dedicated);
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult cr;
  CES_REQUIRE_OK(cc.serviceCreate(p, cr));

  constexpr uint64_t kPrice = 10'000'000'000;
  auto credits = [&] {
    return server->_l2ProgramAccountBalanceSync(visitor.getPublicKeyAsHash());
  };
  const int64_t before = credits();
  ces::Bytes rep;
  auto call = std::async(std::launch::async, [&] {
    return buyer.callByName(p.path, kPrice, {}, rep);
  });
  BOOST_CHECK(waitUntil([&] { return server->computeHandler()->testOpenCalls() == 1; }));
  bool wasRunning = false;
  auto stop = std::async(std::launch::async, [&] {
    return cc.serviceStop(p.path, wasRunning);
  });
  CesComputeClient::ServiceResolveInfo ri;
  BOOST_CHECK(waitUntil([&] { return look.resolve(p.path, ri) == CES_OK && ri.pid == 0; }));
  uploadFile(alice, gate, "x");
  CES_CHECK_RC_EQ(call.get(), CES_ERROR_TIMEOUT);
  CES_CHECK_OK(stop.get());
  BOOST_CHECK(wasRunning);
  BOOST_CHECK_GT(credits(), before - static_cast<int64_t>(kPrice));
  for (auto* k : {&cc, &look, &buyer}) k->disconnect();
}

// The program "High scores" of `cesh man store` works after a day with no score,
// when the server has deleted its empty store.
BOOST_AUTO_TEST_CASE(TheScoresOfTheManualComeBackAfterAnEmptyDay) {
  std::ifstream f(std::string(CES_SOURCE_DIR) + "/src/cesh/docs/lua/store.md");
  const std::string page((std::istreambuf_iterator<char>(f)), {});
  const std::string open = "```lua\n";
  const size_t from = page.find(open, page.find("## High scores")) + open.size();
  const std::string path = "/h/" + alice.getPublicKeyHexStr() + "/scores.lua";
  uploadFile(alice, path, page.substr(from, page.find("```", from) - from));

  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  uint64_t pid = 0, startedAt = 0;
  CES_REQUIRE_OK(cc.launch(path, pid, startedAt));
  auto ask = [&](const std::string& memo) {
    ces::Bytes rep;
    CES_CHECK_OK(cc.call(pid, 0, bytesOf(memo), rep));
    return strOf(rep);
  };
  BOOST_CHECK_EQUAL(ask("all"), "");
  runSync(server->_rpcTaskIOExecutor(), [&] {
    server->fileHandler()->sweepKvRent(getMicrosSinceEpoch() + 2 * 86'400'000'000ull);
  });
  BOOST_CHECK(!fs::exists(fs::path(server->_config().cesFileStoreDir) / "h" /
                          alice.getPublicKeyHexStr() / "scores.kv"));
  BOOST_CHECK_EQUAL(ask("set ana 30"), "ana has 30");
  BOOST_CHECK_EQUAL(ask("get bob"), "bob has no score");
  BOOST_CHECK_EQUAL(ask("all"), "ana=30");
  cc.disconnect();
}

// The table of `cesh man services` is right about the micro tier. The test takes the
// calls that do not work there from the page.
BOOST_AUTO_TEST_CASE(TheServicesPageKnowsTheMicroTier) {
  std::ifstream f(std::string(CES_SOURCE_DIR) + "/src/cesh/docs/lua/services.md");
  const std::string page((std::istreambuf_iterator<char>(f)), {});
  auto says = [&](const std::string& s) { return page.find(s) != std::string::npos; };
  BOOST_CHECK(says("| Memory | " + std::to_string(DEFAULT_COMPUTE_MICRO_MEM_MAX >> 20) +
                   " MB | " + std::to_string(DEFAULT_COMPUTE_PROCESS_MEM_MAX >> 20) + " MB |"));
  BOOST_CHECK(says("| " + std::to_string(DEFAULT_COMPUTE_MICRO_QUANTUM_MS) + " ms, and " +
                   std::to_string(4 * DEFAULT_COMPUTE_MICRO_QUANTUM_MS) + " ms for the first"));
  const size_t row = page.find("| `ces.ping`");
  BOOST_REQUIRE(row != std::string::npos);
  const std::string names = page.substr(row, page.find(" | ", row) - row);

  uploadFile(alice, "/p/lacks.lua", R"lua(
function on_l2call(names)
  local n, works = 0, {}
  for name in names:gmatch("`([%w_%.]+)`") do
    local fn = _G
    for part in name:gmatch("[^%.]+") do fn = fn[part] end
    local v, why = fn("127.0.0.1:1", string.rep("k", 32), 1)
    n = n + 1
    if v ~= nil or not tostring(why):find("tier=dedicated", 1, true) then
      works[#works + 1] = name
    end
  end
  return n .. " [" .. table.concat(works, " ") .. "] " .. ces.rpc_port() .. " " .. tostring(coroutine)
end
ces.run()
)lua");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "lacks@alice";
  p.codePath = "/p/lacks.lua";
  p.initialDeposit = 20'000'000;
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult cr;
  CES_REQUIRE_OK(cc.serviceCreate(p, cr));
  BOOST_REQUIRE(server->computeHandler()->testInstanceOnWorker(cr.pid));
  ces::Bytes rep;
  CES_REQUIRE_OK(cc.callByName(p.path, 0, bytesOf(names), rep));
  BOOST_CHECK_EQUAL(strOf(rep), "9 [] 0 nil");
  cc.disconnect();
}

// The reply is the first string or number that on_l2call returns, on both tiers.
BOOST_AUTO_TEST_CASE(TheReplyIsTheFirstValue) {
  uploadFile(alice, "/p/values.lua", R"lua(
function on_l2call(m)
  if m == "gsub" then return ("a  b  c"):gsub("%s+", " ") end
  if m == "pcall" then return pcall(function() return "from pcall" end) end
  if m == "number" then return 7, "text" end
end
ces.run()
)lua");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  for (const ServiceTier tier : {ServiceTier::Micro, ServiceTier::Dedicated}) {
    CesComputeClient::ServiceCreateParams p;
    p.path = tier == ServiceTier::Micro ? "valuesm@alice" : "valuesd@alice";
    p.codePath = "/p/values.lua";
    p.initialDeposit = 20'000'000;
    p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
    p.tier = static_cast<uint8_t>(tier);
    p.autoStart = true;
    CesComputeClient::ServiceCreateResult cr;
    CES_REQUIRE_OK(cc.serviceCreate(p, cr));
    auto ask = [&](const std::string& memo) {
      ces::Bytes rep;
      CES_CHECK_OK(cc.callByName(p.path, 0, bytesOf(memo), rep));
      return strOf(rep);
    };
    BOOST_CHECK_EQUAL(ask("gsub"), "a b c");
    BOOST_CHECK_EQUAL(ask("pcall"), "from pcall");
    BOOST_CHECK_EQUAL(ask("number"), "7");
    BOOST_CHECK_EQUAL(ask("nil"), "");
  }
  cc.disconnect();
}

// A program can say the most that it pays for a KB of a file. Above that, the read
// fails and costs nothing.
BOOST_AUTO_TEST_CASE(AProgramNamesTheMostThatItPays) {
  uploadFile(bob, "/p/news.txt", "news");
  CesFileClient fc;
  CES_REQUIRE_OK(fc.connect("127.0.0.1", rpcPort, bob));
  uint64_t price = 0;
  CES_REQUIRE_OK(fc.setPrice("/p/news.txt", 49, price));
  fc.disconnect();
  uploadFile(alice, "/p/reads.lua",
             "function on_l2call(memo)\n"
             "  local data, err = ces.file_read('/p/news.txt', 0, 4, tonumber(memo))\n"
             "  return data or tostring(err == ces.err.PRICE_TOO_HIGH)\n"
             "end\n"
             "ces.run()\n");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  for (const ServiceTier tier : {ServiceTier::Micro, ServiceTier::Dedicated}) {
    CesComputeClient::ServiceCreateParams p;
    p.path = tier == ServiceTier::Micro ? "readsm@alice" : "readsd@alice";
    p.codePath = "/p/reads.lua";
    p.initialDeposit = 20'000'000;
    p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
    p.tier = static_cast<uint8_t>(tier);
    p.autoStart = true;
    CesComputeClient::ServiceCreateResult cr;
    CES_REQUIRE_OK(cc.serviceCreate(p, cr));
    std::array<uint8_t, 32> sold{};
    BOOST_REQUIRE(server->fileHandler()->readProgramPubkey("/p/news.txt", sold));
    auto ask = [&](const std::string& memo) {
      ces::Bytes rep;
      CES_CHECK_OK(cc.callByName(p.path, 0, bytesOf(memo), rep));
      return strOf(rep);
    };
    const uint64_t before = wallet(sold);
    BOOST_CHECK_EQUAL(ask("48"), "true");
    BOOST_CHECK_EQUAL(wallet(sold), before);
    BOOST_CHECK_EQUAL(ask("49"), "news");
    BOOST_CHECK_EQUAL(ask(""), "news");
    BOOST_CHECK_EQUAL(wallet(sold), before + 2 * 49);
  }
  cc.disconnect();
}

// A datagram from a stranger does not keep a service awake.
BOOST_AUTO_TEST_CASE(ADatagramIsNoActivity) {
  uploadFile(alice, "/p/sleepy.lua", "function on_l2call() return 'ok' end\nces.run()\n");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "sleepy@alice";
  p.codePath = "/p/sleepy.lua";
  p.initialDeposit = 20'000'000;
  p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::WakeOnCall);
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult cr;
  CES_REQUIRE_OK(cc.serviceCreate(p, cr));
  BOOST_REQUIRE_GT(cr.pid, 0u);
  CesComputeClient::ServiceResolveInfo ri;
  CES_REQUIRE_OK(cc.resolve(p.path, ri));

  // [flags 0][8B sha256(path)][u16 len 0], as it comes from the wire.
  const minx::Hash h = ces::sha256(
    reinterpret_cast<const uint8_t*>(ri.path.data()), ri.path.size());
  std::array<uint8_t, 11> pkt{};
  std::memcpy(pkt.data() + 1, h.data(), 8);
  ComputeHandler* compute = server->computeHandler();
  compute->testMakeIdle(cr.pid, /*check=*/false);
  runSync(server->_rpcTaskIOExecutor(), [&] {
    compute->onApplicationMsg(pkt.data(), pkt.size(), {});
  });
  compute->testForceIdleCheck();
  BOOST_CHECK(waitInstanceGone(*server, cr.pid));
  cc.disconnect();
}

// A program that reads slowly makes the sender wait. No byte is lost, on
// both tiers.
BOOST_AUTO_TEST_CASE(ASlowProgramGetsAllOfAnUpload) {
  const std::string code = R"lua(
local got, go = 0, ces.chan()
ces.conn.set_listener({
  on_data = function(conn, data)
    if got == 0 then go:recv(60000) end
    got = got + #data
    if data:sub(-1) == "!" then conn:write("got " .. got) end
  end
})
function on_l2call() go:send(true) end
ces.run()
)lua";
  uploadFile(alice, "/p/slow.lua", code);
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  for (const ServiceTier tier : {ServiceTier::Micro, ServiceTier::Dedicated}) {
    const std::string name = tier == ServiceTier::Micro ? "slowm" : "slowd";
    CesComputeClient::ServiceCreateParams p;
    p.path = name + "@alice";
    p.codePath = "/p/slow.lua";
    p.initialDeposit = 20'000'000;
    p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
    p.tier = static_cast<uint8_t>(tier);
    p.autoStart = true;
    CesComputeClient::ServiceCreateResult cr;
    CES_REQUIRE_OK(cc.serviceCreate(p, cr));
    auto dial = dialer.dial(visitor, rpcPort, name + "@alice");
    CES_REQUIRE_OK(dial->status());
    dial->send(std::string(800'000, 'x') + "!");
    // The program is still at its first piece when the server stops to read.
    BOOST_CHECK(waitUntil([&] {
      return server->luaHandler()->testFlow().held == 1 || dial->ended();
    }));
    BOOST_CHECK(!dial->ended());
    ces::Bytes rep;
    CES_REQUIRE_OK(cc.callByName(name + "@alice", 0, {}, rep));
    BOOST_CHECK(dial->waitFor([](const std::string& got) { return !got.empty(); }));
    BOOST_CHECK_EQUAL(dial->got(), "got 800001");
    dial->close();
  }
  cc.disconnect();
}

// A create that the server refuses reads the code file one time. The hash of a
// file that did not change comes from memory, and a change of the file is seen.
BOOST_AUTO_TEST_CASE(ARefusedCreateReadsTheCodeOneTime) {
  const std::string one = "function on_l2call() return 'one' end\nces.run()\n";
  const std::string two = "function on_l2call() return 'two' end\nces.run()\n";
  auto shaOf = [](const std::string& s) {
    return ces::sha256(reinterpret_cast<const uint8_t*>(s.data()), s.size());
  };
  uploadFile(alice, "/p/app.lua", one);
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, visitor));
  CesComputeClient::ServiceCreateParams p;
  p.path = home(visitor) + "app";
  p.codePath = "/p/app.lua";
  p.codeSha256 = shaOf(two);   // a wrong pin
  p.initialDeposit = 10'000'000;
  CesComputeClient::ServiceCreateResult r;
  CES_CHECK_RC_EQ(cc.serviceCreate(p, r), CES_ERROR_COMPUTE_CODE_MISMATCH);

  // With no content on the disk, a second read would give FILE_NOT_FOUND.
  const fs::path content = contentOf("/p/app.lua");
  const fs::path away = content.string() + ".away";
  fs::rename(content, away);
  CES_CHECK_RC_EQ(cc.serviceCreate(p, r), CES_ERROR_COMPUTE_CODE_MISMATCH);
  fs::rename(away, content);

  // The new bytes have a new hash, also with the same length.
  overwriteFile(alice, "/p/app.lua", two);
  CES_CHECK_OK(cc.serviceCreate(p, r));
  ces::Bytes rep;
  CES_CHECK_OK(cc.callByName(p.path, 0, {}, rep));
  BOOST_CHECK_EQUAL(std::string(rep.begin(), rep.end()), "two");
  cc.disconnect();
}

// The rent of a file ran out, so the file is gone and does not keep its name. A
// CREATE at its path removes the old file and makes the new one.
BOOST_AUTO_TEST_CASE(ACreateTakesTheNameOfAnExpiredFile) {
  // 1000 bytes pay 1000 raw a day, so 100 days are more than the deposit.
  const std::string note = home(alice) + "note.txt";
  uploadFile(alice, note, std::string(1000, 'x'), /*deposit=*/50'000);
  ageRent(note, 100 * kDayUs);
  uploadFile(alice, note, "new text");
  BOOST_CHECK_EQUAL(fs::file_size(contentOf(note)), 8u);

  // The shell of a service pays 4096 raw a day.
  uploadFile(alice, "/p/app.lua", "function on_l2call(m) return m end\nces.run()\n");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "app@alice";
  p.codePath = "/p/app.lua";
  p.initialDeposit = 10'000;
  p.autoStart = false;
  CesComputeClient::ServiceCreateResult first, second;
  CES_REQUIRE_OK(cc.serviceCreate(p, first));
  ageRent(home(alice) + "app", 3 * kDayUs);
  CES_REQUIRE_OK(cc.serviceCreate(p, second));
  BOOST_CHECK(second.programPubkey != first.programPubkey);
  BOOST_CHECK_EQUAL(wallet(second.programPubkey), 10'000u);

  // A service that can pay its rent keeps its name.
  CES_CHECK_RC_EQ(cc.serviceCreate(p, second), CES_ERROR_PATH_CONFLICT);
  cc.disconnect();
}

// A program still runs from the expired file, and it has an open bill. The new
// file at its path does not pay that bill.
BOOST_FIXTURE_TEST_CASE(ANewFileDoesNotPayForTheOldProgram, ServiceBillFixture) {
  const std::string path = home(alice) + "run.lua";
  // A LAUNCH takes 900 seconds of slot fee.
  uploadFile(alice, path, "function on_l2call() return 'ok' end\nces.run()\n",
             /*deposit=*/1'000'000'000);
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  uint64_t pid = 0, startedAt = 0;
  CES_REQUIRE_OK(cc.launch(path, pid, startedAt));
  std::array<uint8_t, 32> key{};
  BOOST_REQUIRE(server->fileHandler()->readProgramPubkey(path, key));
  minx::Hash prog{};
  std::memcpy(prog.data(), key.data(), 32);

  // A hold makes the bills of the ticks wait, until 1000 or more are open. STAT
  // gives the wallet without them.
  lowerWallet(key, 1000);
  server->accountHolds().add(prog, 1'000'000'000'000ull);
  CesComputeClient::InstanceInfo info;
  BOOST_REQUIRE(waitUntil([&] {
    tick();
    return cc.stat(pid, info) == CES_OK && info.fileBalance == 0;
  }));
  server->accountHolds().remove(prog, 1'000'000'000'000ull);
  BOOST_REQUIRE(running(pid));

  // 100 days of rent on 47 bytes are more than 1000. A debit of the open bill would
  // take most of the 1500 of the new file, or delete it.
  ageRent(path, 100 * kDayUs);
  uploadFile(alice, path, "new text", /*deposit=*/1500);
  BOOST_REQUIRE(waitInstanceGone(*server, pid));
  BOOST_REQUIRE(server->fileHandler()->readProgramPubkey(path, key));
  BOOST_CHECK_GT(wallet(key), 1400u);
  cc.disconnect();
}

// A callback that writes in a loop ends when its visitor leaves, and then on_close runs.
BOOST_AUTO_TEST_CASE(AWriteLoopEndsWhenTheVisitorLeaves) {
  uploadFile(alice, "/p/clock.lua", R"lua(
local left, closed = 0, 0
ces.conn.set_listener({
  on_open = function(conn)
    local ok, err = true
    while ok do ok, err = conn:write("tick") ces.sleep(1) end
    if err == "closed" then left = left + 1 end
  end,
  on_close = function() closed = closed + 1 end,
})
function on_l2call() return left .. ":" .. closed end
ces.run()
)lua");
  for (const ServiceTier tier : {ServiceTier::Micro, ServiceTier::Dedicated}) {
    BOOST_TEST_CONTEXT("tier " << int(tier)) {
      const std::string name = "clock" + std::to_string(int(tier)) + "@alice";
      CesComputeClient::ServiceCreateParams p;
      p.path = name;
      p.codePath = "/p/clock.lua";
      p.initialDeposit = 20'000'000;
      p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
      p.tier = static_cast<uint8_t>(tier);
      p.autoStart = true;
      {
        CesComputeClient cc;
        CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
        CesComputeClient::ServiceCreateResult cr;
        CES_REQUIRE_OK(cc.serviceCreate(p, cr));
        cc.disconnect();
      }
      std::string greeting, recv;
      CES_REQUIRE_OK(attachByNameExchange(visitor, name, "hi", greeting, recv));
      BOOST_CHECK_EQUAL(recv.substr(0, 4), "tick");

      CesComputeClient cc;
      CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
      std::string said;
      BOOST_CHECK(waitUntil([&] {
        ces::Bytes rep;
        if (cc.callByName(name, 0, {}, rep) != CES_OK) return false;
        said.assign(rep.begin(), rep.end());
        return said == "1:1";
      }));
      BOOST_CHECK_EQUAL(said, "1:1");
      cc.disconnect();
    }
  }
}

// A micro program whose top loops on ces.sleep, with no ces.run, gets its calls
// and its dials.
BOOST_AUTO_TEST_CASE(AProgramThatLoopsAtItsTopGetsItsEvents) {
  uploadFile(alice, "/p/loop.lua", R"lua(
ces.conn.set_listener({ on_data = function(conn, data) conn:write("got " .. data) end })
function on_l2call() return "called" end
while true do ces.sleep(1) end
)lua");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "loop@alice";
  p.codePath = "/p/loop.lua";
  // The start waits this long for a ces.run.
  runSync(server->_rpcTaskIOExecutor(), [&] {
    server->computeHandler()->testSetWorkerTimes(std::chrono::milliseconds(500),
                                                 std::chrono::milliseconds(20));
  });
  p.initialDeposit = 20'000'000;
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult cr;
  CES_REQUIRE_OK(cc.serviceCreate(p, cr));
  std::string greeting, recv;
  CES_CHECK_OK(attachByNameExchange(visitor, "loop@alice", "hi", greeting, recv));
  BOOST_CHECK_EQUAL(recv, "got hi");
  ces::Bytes rep;
  CES_CHECK_OK(cc.callByName("loop@alice", 0, {}, rep));
  BOOST_CHECK_EQUAL(std::string(rep.begin(), rep.end()), "called");
  cc.disconnect();
}

// A service that is still at its top takes one place of compute_max_instances.
BOOST_FIXTURE_TEST_CASE(AStartingServiceTakesOnePlace, TwoPlacesFixture) {
  uploadFile(alice, "/p/top.lua", "ces.chan():recv(1e9)\n");
  uploadFile(alice, "/p/v1.lua", "ces.run()\n");
  CesComputeClient a, b;
  CES_REQUIRE_OK(a.connect("127.0.0.1", rpcPort, alice));
  CES_REQUIRE_OK(b.connect("127.0.0.1", rpcPort, alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "top@alice";
  p.codePath = "/p/top.lua";
  p.initialDeposit = 20'000'000;
  CesComputeClient::ServiceCreateResult cr;
  CES_REQUIRE_OK(a.serviceCreate(p, cr));
  p.path = "next@alice";
  p.codePath = "/p/v1.lua";
  CES_REQUIRE_OK(a.serviceCreate(p, cr));

  ces::Bytes rep;
  auto wake = std::async(std::launch::async, [&] {
    return a.callByName("top@alice", 0, {}, rep);
  });
  BOOST_CHECK(waitUntil([&] {
    return runSync(server->_rpcTaskIOExecutor(), [&] {
      return server->computeHandler()->instances_.size() == 1;
    });
  }));
  uint64_t pid = 0, at = 0;
  CES_CHECK_OK(b.serviceStart("next@alice", pid, at));
  a.cancel();
  wake.wait();
  a.disconnect();
  b.disconnect();
}

// A service does not go to sleep while it starts, or while a dial waits for its
// listener, also when that takes longer than its idle time.
BOOST_AUTO_TEST_CASE(AStartingServiceDoesNotGoToSleep) {
  uploadFile(alice, "/p/slow.lua", R"lua(
ces.kv:put("go", "x", 0)
repeat until ces.kv:stat("go").balance > 0
ces.conn.set_listener({ on_data = function(conn, data) conn:write("got " .. data) end })
ces.run()
)lua");
  CesFileClient fc;
  CES_REQUIRE_OK(fc.connect("127.0.0.1", rpcPort, alice));
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  auto* compute = server->computeHandler();
  for (const ServiceTier tier : {ServiceTier::Micro, ServiceTier::Dedicated}) {
    BOOST_TEST_CONTEXT("tier " << int(tier)) {
      const std::string name = "slow" + std::to_string(int(tier)) + "@alice";
      CesComputeClient::ServiceCreateParams p;
      p.path = name;
      p.codePath = "/p/slow.lua";
      p.initialDeposit = 20'000'000;
      p.tier = static_cast<uint8_t>(tier);
      p.idleSleepS = 1;
      CesComputeClient::ServiceCreateResult cr;
      CES_REQUIRE_OK(cc.serviceCreate(p, cr));

      std::string greeting, recv;
      auto dial = std::async(std::launch::async, [&] {
        return attachByNameExchange(visitor, name, "hi", greeting, recv);
      });
      CesComputeClient::ServiceResolveInfo ri;
      BOOST_CHECK(waitUntil([&] { return cc.resolve(name, ri) == CES_OK && ri.pid != 0; }));
      compute->testMakeIdle(ri.pid);
      uint64_t cell = 0;
      BOOST_CHECK(waitUntil([&] {
        return fc.kvDeposit(ri.path, bytesOf("go"), 1, cell) == CES_OK ||
               dial.wait_for(std::chrono::seconds(0)) == std::future_status::ready;
      }));
      CES_CHECK_OK(dial.get());
      BOOST_CHECK_EQUAL(recv, "got hi");
      stopService(cc, name);
    }
  }
  fc.disconnect();
  cc.disconnect();
}

// A program gets no connection and no tick of ces.every while it still loads its data
// at the top. They come after ces.run.
BOOST_AUTO_TEST_CASE(AProgramThatLoadsGetsItsEventsAfterTheLoad) {
  uploadFile(alice, "/p/notes.lua", R"lua(
ces.kv:put("go", "x", 0)
local note = "not loaded"
ces.conn.set_listener({ on_data = function(conn) conn:write(note) end })
ces.every(1, function() ces.kv:put("note", note, 1000) end)
-- It loads until the test pays for "go", and past the first tick of ces.every.
local t0 = ces.now()
repeat until ces.kv:stat("go").balance > 0 and ces.now() - t0 > 2000
note = ces.kv:get("note") or "first"
ces.run()
)lua");
  for (const ServiceTier tier : {ServiceTier::Micro, ServiceTier::Dedicated}) {
    BOOST_TEST_CONTEXT("tier " << int(tier)) {
      const std::string name = "notes" + std::to_string(int(tier)) + "@alice";
      CesComputeClient cc;
      CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
      CesComputeClient::ServiceCreateParams p;
      p.path = name;
      p.codePath = "/p/notes.lua";
      p.initialDeposit = 20'000'000;
      p.tier = static_cast<uint8_t>(tier);
      CesComputeClient::ServiceCreateResult cr;
      CES_REQUIRE_OK(cc.serviceCreate(p, cr));

      CesFileClient fc;
      CES_REQUIRE_OK(fc.connect("127.0.0.1", rpcPort, alice));

      auto start = std::async(std::launch::async, [&] {   // on micro, until the program is ready
        CesComputeClient c;
        uint64_t pid = 0, at = 0;
        uint8_t rc = c.connect("127.0.0.1", rpcPort, alice);
        if (rc == CES_OK) rc = c.serviceStart(name, pid, at);
        c.disconnect();
        return rc;
      });
      CesComputeClient::ServiceResolveInfo ri;
      BOOST_REQUIRE(waitUntil([&] {
        return cc.resolve(name, ri) == CES_OK && ri.acceptsConn;
      }));

      // The visitor speaks while the program loads. Then the load ends.
      const uint64_t given = server->luaHandler()->testFlow().given;
      auto dial = dialer.dial(visitor, rpcPort, name);
      CES_REQUIRE_OK(dial->status());
      dial->send("?");
      BOOST_REQUIRE(waitUntil([&] { return server->luaHandler()->testFlow().given > given; }));
      uint64_t cell = 0;
      CES_REQUIRE_OK(fc.kvDeposit(ri.path, bytesOf("go"), 1, cell));
      BOOST_CHECK(dial->waitFor([](const std::string& got) { return !got.empty(); }));
      BOOST_CHECK_EQUAL(dial->got(), "first");
      CES_CHECK_OK(start.get());
      fc.disconnect();
      stopService(cc, name);
      cc.disconnect();
    }
  }
}

// No later timer gets the id of a stopped one, so a second ces.cancel does nothing.
BOOST_AUTO_TEST_CASE(ASecondCancelStopsNoOtherTimer) {
  uploadFile(alice, "/p/cancel.lua", R"lua(
local old = ces.every(1, function() end)
ces.cancel(old)
local ticks, turns = 0, 0
ces.every(1, function() ticks = ticks + 1 end)
ces.cancel(old)
ces.every(1, function() turns = turns + 1 end)
-- The timers fire in the order of their start.
function on_l2call()
  while turns < 5 do ces.sleep(1) end
  return ticks > 0 and "ticks" or "stopped"
end
ces.run()
)lua");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  for (const ServiceTier tier : {ServiceTier::Micro, ServiceTier::Dedicated}) {
    BOOST_TEST_CONTEXT("tier " << int(tier)) {
      const std::string name = "cancel" + std::to_string(int(tier)) + "@alice";
      CesComputeClient::ServiceCreateParams p;
      p.path = name;
      p.codePath = "/p/cancel.lua";
      p.initialDeposit = 20'000'000;
      p.tier = static_cast<uint8_t>(tier);
      CesComputeClient::ServiceCreateResult cr;
      CES_REQUIRE_OK(cc.serviceCreate(p, cr));
      ces::Bytes rep;
      CES_CHECK_OK(cc.callByName(name, 0, {}, rep));
      BOOST_CHECK_EQUAL(strOf(rep), "ticks");
    }
  }
  cc.disconnect();
}

// A program that owes more than it has ends at the next check of each second, and not
// at the next bill. One that can pay sees no difference.
BOOST_FIXTURE_TEST_CASE(AProgramThatCannotPayEndsAtTheNextCheck, ServiceBillFixture) {
  uploadFile(alice, "/p/on.lua", "ces.run()\n");
  auto* compute = server->computeHandler();
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  for (const ServiceTier tier : {ServiceTier::Micro, ServiceTier::Dedicated}) {
    BOOST_TEST_CONTEXT("tier " << int(tier)) {
      CesComputeClient::ServiceCreateParams p;
      p.path = "svc" + std::to_string(int(tier)) + "@alice";
      p.codePath = "/p/on.lua";
      p.initialDeposit = 5'000'000'000;
      p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
      p.autoStart = true;
      p.tier = static_cast<uint8_t>(tier);
      CesComputeClient::ServiceCreateResult cr;
      CES_REQUIRE_OK(cc.serviceCreate(p, cr));
      const uint64_t before = wallet(cr.programPubkey);
      compute->testForceIdleCheck();
      BOOST_CHECK(running(cr.pid));
      BOOST_CHECK_EQUAL(wallet(cr.programPubkey), before);
      lowerWallet(cr.programPubkey, reserve());
      compute->testForceIdleCheck();
      BOOST_CHECK(!running(cr.pid));
    }
  }
  uploadFile(alice, "/p/flat.lua", "ces.run()\n", 5'000'000'000);
  uint64_t pid = 0, at = 0, left = 0;
  CES_REQUIRE_OK(cc.launch("/p/flat.lua", pid, at));
  compute->testForceIdleCheck();
  BOOST_CHECK(running(pid));
  CesFileClient fc;
  CesFileClient::StatInfo st;
  CES_REQUIRE_OK(fc.connect("127.0.0.1", rpcPort, alice));
  CES_REQUIRE_OK(fc.stat("/p/flat.lua", st));
  CES_REQUIRE_OK(fc.withdraw("/p/flat.lua", st.fileBalance - 100, left));
  BOOST_CHECK(waitUntil([&] {
    compute->testForceIdleCheck();
    return !running(pid);
  }, std::chrono::seconds(5)));
  fc.disconnect();
  cc.disconnect();
}

// A stop of the server bills the time of each program since its last bill.
BOOST_FIXTURE_TEST_CASE(AStopOfTheServerBillsTheLastSeconds, ServiceBillFixture) {
  uploadFile(alice, "/p/on.lua", "ces.run()\n");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "svc@alice";
  p.codePath = "/p/on.lua";
  p.initialDeposit = 5'000'000'000;
  p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult cr;
  CES_REQUIRE_OK(cc.serviceCreate(p, cr));
  cc.disconnect();
  const uint64_t before = wallet(cr.programPubkey);
  server->stop();
  minx::Hash key{};
  std::memcpy(key.data(), cr.programPubkey.data(), 32);
  BOOST_CHECK_LT(server->_balanceOf(key), static_cast<int64_t>(before));
}

// The programs pay at each tick, also after a tick that threw. Here the end of a
// program that cannot pay throws.
struct FastTickFixture : ServiceFixture {
  FastTickFixture() : ServiceFixture([](CesConfig& c) {
    c.computeTickIntervalMs = 5;
    c.feeComputeSlotSec = static_cast<int64_t>(kSlotFee);
  }) {}
};

BOOST_FIXTURE_TEST_CASE(ATickThatThrowsDoesNotEndTheBilling, FastTickFixture) {
  uploadFile(alice, "/p/on.lua", "ces.run()\n");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  CesComputeClient::ServiceCreateResult poor, rich;
  for (auto [name, cr] : {std::pair{"poor@alice", &poor}, std::pair{"rich@alice", &rich}}) {
    CesComputeClient::ServiceCreateParams p;
    p.path = name;
    p.codePath = "/p/on.lua";
    p.initialDeposit = 5'000'000'000;
    p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
    p.autoStart = true;
    CES_REQUIRE_OK(cc.serviceCreate(p, *cr));
  }
  auto* compute = server->computeHandler();
  runSync(server->_rpcTaskIOExecutor(), [&] {
    auto& call = compute->pendingL2_[~0ull];
    call.pid = poor.pid;
    call.deadline = std::chrono::steady_clock::time_point::max();
    call.report = [](auto&&...) { throw std::runtime_error("no memory"); };
    lowerWallet(poor.programPubkey, reserve());   // here, so no tick bills in the middle
  });
  BOOST_CHECK(waitInstanceGone(*server, poor.pid));
  runSync(server->_rpcTaskIOExecutor(), [&] { compute->pendingL2_.erase(~0ull); });
  const uint64_t then = wallet(rich.programPubkey);
  BOOST_CHECK(waitUntil([&] { return wallet(rich.programPubkey) < then; }));
  cc.disconnect();
}

// The operator hides the code of a running service. The Activation ends, also
// after an update that gave the service other code and did not restart it. The
// service stays.
BOOST_AUTO_TEST_CASE(AQuarantineOfTheRunningCodeEndsTheActivation) {
  const std::string code = "function on_l2call() return 'up' end\nces.run()\n";
  uploadFile(alice, "/p/bad.lua", code);
  uploadFile(alice, "/p/clean.lua", code);
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  for (bool updated : {false, true}) {
    BOOST_TEST_CONTEXT("updated=" << updated) {
      CesComputeClient::ServiceCreateParams p;
      p.path = updated ? "two@alice" : "one@alice";
      p.codePath = "/p/bad.lua";
      p.initialDeposit = 500'000'000;
      p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
      p.autoStart = true;
      CesComputeClient::ServiceCreateResult cr;
      CES_REQUIRE_OK(cc.serviceCreate(p, cr));
      BOOST_REQUIRE_GT(cr.pid, 0u);
      if (updated) {
        CesComputeClient::ServiceUpdateParams up;
        up.target = p.path;
        up.updateCode = true;
        up.codePath = "/p/clean.lua";
        CesComputeClient::ServiceUpdateResult ur;
        CES_REQUIRE_OK(cc.serviceUpdate(up, ur));
        BOOST_REQUIRE_EQUAL(ur.pid, cr.pid);   // no restart
      }
      BOOST_REQUIRE(server->fileHandler()->quarantineFile(
          "/p/bad.lua", "test", "phishing"));
      BOOST_CHECK(waitInstanceGone(*server, cr.pid));
      BOOST_REQUIRE(server->fileHandler()->unquarantineFile("/p/bad.lua"));
    }
  }
  cc.disconnect();
}

// LAUNCH gives a stranger one answer for each path in the private zone of a
// person. The key needs no account to ask.
BOOST_AUTO_TEST_CASE(ALaunchDoesNotShowAPrivateFile) {
  const std::string box = "/m/" + hex32(alice.getPublicKeyAsHash()) + "/";
  uploadFile(alice, box + "there.txt", "private");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, KeyPair()));
  uint64_t pid = 0, at = 0;
  CES_CHECK_RC_EQ(cc.launch(box + "there.txt", pid, at), CES_ERROR_NOT_OWNER);
  CES_CHECK_RC_EQ(cc.launch(box + "not-there.txt", pid, at), CES_ERROR_NOT_OWNER);
  cc.disconnect();
}

// A start of the server starts the manual services that ran when it stopped, and each
// one pays its start fee one time. A service stays off when its owner stopped it, when
// it ended by itself, or when its credits ended. A wake_on_call service waits for a call,
// also one that was manual before.
BOOST_FIXTURE_TEST_CASE(AManualServiceRunsAgainAfterARestartOfTheServer, ServiceBillFixture) {
  uploadFile(alice, "/p/bot.lua",
             "function on_l2call(m) if m == 'end' then ces.exit() end return 'up' end\n"
             "ces.run()\n");
  constexpr uint64_t kDeposit = 3'000'000'000;
  constexpr uint64_t kStartFee = 900 * kSlotFee;   // 15 minutes
  std::vector<std::array<uint8_t, 32>> bots;
  std::vector<uint64_t> before;
  {
    CesComputeClient cc;
    CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
    auto start = [&](const std::string& name, ServiceTier tier, ServiceWakePolicy wake) {
      CesComputeClient::ServiceCreateParams p;
      p.path = name + "@alice";
      p.codePath = "/p/bot.lua";
      p.initialDeposit = kDeposit;
      p.wakePolicy = static_cast<uint8_t>(wake);
      p.tier = static_cast<uint8_t>(tier);
      p.autoStart = true;
      CesComputeClient::ServiceCreateResult r;
      CES_REQUIRE_OK(cc.serviceCreate(p, r));
      return r;
    };
    for (const ServiceTier tier : {ServiceTier::Micro, ServiceTier::Dedicated}) {
      const std::string t = std::to_string(int(tier));
      start("stopped" + t, tier, ServiceWakePolicy::Manual);
      stopService(cc, "stopped" + t + "@alice");

      auto r = start("ended" + t, tier, ServiceWakePolicy::Manual);
      ces::Bytes rep;
      cc.callByName("ended" + t + "@alice", 0, bytesOf("end"), rep);
      BOOST_REQUIRE(waitInstanceGone(*server, r.pid));

      r = start("poor" + t, tier, ServiceWakePolicy::Manual);
      lowerWallet(r.programPubkey, reserve());
      server->computeHandler()->testForceIdleCheck();
      BOOST_REQUIRE(!running(r.pid));
      // It could pay for a start again.
      BOOST_REQUIRE(server->fileHandler()->creditBalance(home(alice) + "poor" + t, kDeposit));

      r = start("bot" + t, tier, ServiceWakePolicy::Manual);
      bots.push_back(r.programPubkey);
      // Ctrl+C and systemd signal the process of a program too, before the server stops.
      if (const int os = server->computeHandler()->testInstanceOsPid(r.pid)) {
        ::kill(os, SIGINT);
        ::kill(os, SIGTERM);
      }
      CES_REQUIRE_OK(cc.callByName("bot" + t + "@alice", 0, {}, rep));
    }
    auto setPolicy = [&](const std::string& name, ServiceWakePolicy wake, bool withRestart) {
      CesComputeClient::ServiceUpdateParams up;
      up.target = name + "@alice";
      up.updateWakePolicy = true;
      up.wakePolicy = static_cast<uint8_t>(wake);
      up.restart = withRestart;
      CesComputeClient::ServiceUpdateResult ur;
      CES_REQUIRE_OK(cc.serviceUpdate(up, ur));
    };
    start("late", ServiceTier::Micro, ServiceWakePolicy::WakeOnCall);
    setPolicy("late", ServiceWakePolicy::Manual, false);
    start("turned0", ServiceTier::Micro, ServiceWakePolicy::Manual);
    setPolicy("turned0", ServiceWakePolicy::WakeOnCall, false);
    start("turned1", ServiceTier::Micro, ServiceWakePolicy::Manual);
    setPolicy("turned1", ServiceWakePolicy::WakeOnCall, true);

    start("sleeper", ServiceTier::Micro, ServiceWakePolicy::WakeOnCall);
    start("zz", ServiceTier::Micro, ServiceWakePolicy::Manual);
    cc.disconnect();
  }
  restart([&] {
    for (const auto& bot : bots) {
      minx::Hash key{};
      std::memcpy(key.data(), bot.data(), 32);
      before.push_back(static_cast<uint64_t>(server->_balanceOf(key)));
    }
  });

  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  auto state = [&](const std::string& name) {
    CesComputeClient::ServiceResolveInfo ri;
    CES_REQUIRE_OK(cc.resolve(name + "@alice", ri));
    return static_cast<ServiceRunState>(ri.state);
  };
  // The server starts them one after the other, by name, so "zz" is the last one.
  BOOST_REQUIRE(waitUntil([&] { return state("zz") == ServiceRunState::Online; }));
  for (const std::string name : {"bot0", "bot1", "late"}) {
    BOOST_TEST_CONTEXT(name) {
      BOOST_CHECK(state(name) == ServiceRunState::Online);
      ces::Bytes rep;
      CES_CHECK_OK(cc.callByName(name + "@alice", 0, {}, rep));
      BOOST_CHECK_EQUAL(strOf(rep), "up");
    }
  }
  for (const std::string name :
       {"stopped0", "stopped1", "ended0", "ended1", "poor0", "poor1"})
    BOOST_CHECK_MESSAGE(state(name) == ServiceRunState::Offline, name);
  for (const std::string name : {"sleeper", "turned0", "turned1"})
    BOOST_CHECK_MESSAGE(state(name) == ServiceRunState::Hibernated, name);
  for (size_t i = 0; i < bots.size(); ++i) {
    const uint64_t paid = before[i] - wallet(bots[i]);
    BOOST_CHECK_GE(paid, kStartFee);
    BOOST_CHECK_LT(paid, 2 * kStartFee);
  }
  cc.disconnect();
}

// A worker process ends with all its programs. The manual services in it start again, and
// the one that its owner stopped stays off.
BOOST_AUTO_TEST_CASE(ManualServicesComeBackAfterTheEndOfTheirWorker) {
  uploadFile(alice, "/p/bot.lua", "function on_l2call() return 'up' end\nces.run()\n");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  uint64_t firstPid = 0;
  for (const std::string name : {"one", "two", "off"}) {
    CesComputeClient::ServiceCreateParams p;
    p.path = name + "@alice";
    p.codePath = "/p/bot.lua";
    p.initialDeposit = 20'000'000;
    p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
    p.autoStart = true;
    CesComputeClient::ServiceCreateResult cr;
    CES_REQUIRE_OK(cc.serviceCreate(p, cr));
    BOOST_REQUIRE(server->computeHandler()->testInstanceOnWorker(cr.pid));
    if (firstPid == 0) firstPid = cr.pid;
  }
  stopService(cc, "off@alice");

  const std::vector<pid_t> worker = programProcesses();
  BOOST_REQUIRE_EQUAL(worker.size(), 1u);
  BOOST_REQUIRE_EQUAL(::kill(worker[0], SIGKILL), 0);
  BOOST_REQUIRE(waitInstanceGone(*server, firstPid));

  CesComputeClient::ServiceResolveInfo ri;
  for (const std::string name : {"one@alice", "two@alice"}) {
    BOOST_CHECK(waitUntil([&] { return cc.resolve(name, ri) == CES_OK && ri.pid != 0; }));
    ces::Bytes rep;
    CES_CHECK_OK(cc.callByName(name, 0, {}, rep));
  }
  CES_REQUIRE_OK(cc.resolve("off@alice", ri));
  BOOST_CHECK_EQUAL(ri.pid, 0u);
  cc.disconnect();
}

// The start of the server starts the services one after the other. A stop also reaches
// one that still waits for its turn.
BOOST_AUTO_TEST_CASE(AStopReachesAServiceThatWaitsForItsStart) {
  const std::string gate = "/p/gate";
  uploadFile(alice, gate, "x");
  uploadFile(alice, "/p/gated.lua",
             "while not ces.file_stat('" + gate + "') do end\nces.run()\n");
  uploadFile(alice, "/p/plain.lua", "ces.run()\n");
  {
    CesComputeClient cc;
    CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
    for (const std::string name : {"a", "b", "c"}) {
      CesComputeClient::ServiceCreateParams p;
      p.path = name + "@alice";
      p.codePath = name == "a" ? "/p/gated.lua" : "/p/plain.lua";
      p.initialDeposit = 20'000'000;
      p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
      p.autoStart = true;
      CesComputeClient::ServiceCreateResult r;
      CES_REQUIRE_OK(cc.serviceCreate(p, r));
    }
    cc.disconnect();
    CesFileClient fc;
    CES_REQUIRE_OK(fc.connect("127.0.0.1", rpcPort, alice));
    uint64_t refunded = 0;
    CES_REQUIRE_OK(fc.deleteFile(gate, refunded));
    fc.disconnect();
  }
  restart();

  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  CesComputeClient::ServiceResolveInfo ri;
  auto runs = [&](const std::string& target) {
    return cc.resolve(target, ri) == CES_OK && ri.pid != 0;
  };
  // "a" loads until the gate is there, and the other two wait for it.
  BOOST_REQUIRE(waitUntil([&] { return runs("a@alice"); }));
  bool wasRunning = false;
  CES_CHECK_OK(cc.serviceStop("b@alice", wasRunning));
  uploadFile(alice, gate, "x");
  BOOST_CHECK(waitUntil([&] { return runs("c@alice"); }));
  BOOST_CHECK(!runs("b@alice"));
  cc.disconnect();
}

// A server where a program of 8 MB costs some 800 credits a second for its memory.
struct CostlyMemoryFixture : ServiceFixture {
  CostlyMemoryFixture()
      : ServiceFixture([](CesConfig& c) { c.feeComputeRssByteDay = 864'000'000; }) {}
};

// The owner or the program can move the credits away before the tick. So the check of
// each second takes a large bill.
BOOST_FIXTURE_TEST_CASE(ALargeBillDoesNotWaitForTheTick, CostlyMemoryFixture) {
  server->_brr(alice.getPublicKeyAsHash(), 20'000'000'000'000);
  server->_drainLogic();
  const std::string path = home(alice) + "big.lua";
  uploadFile(alice, path, "ces.run()\n", 10'000'000'000'000);
  CesFileClient fc;
  CES_REQUIRE_OK(fc.connect("127.0.0.1", rpcPort, alice));
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  uint64_t pid = 0, at = 0;
  CES_REQUIRE_OK(cc.launch(path, pid, at));
  CesFileClient::StatInfo before{}, after{};
  CES_REQUIRE_OK(fc.stat(path, before));
  BOOST_CHECK(waitUntil([&] {
    server->computeHandler()->testForceIdleCheck();
    CES_REQUIRE_OK(fc.stat(path, after));
    return before.fileBalance - after.fileBalance >= 5 * PRICE_UNIT;
  }, std::chrono::seconds(10)));
  cc.disconnect();
  fc.disconnect();
}

// ces.key_of gives the key of a key name, and ces.keyname gives the name back, on both
// tiers.
BOOST_AUTO_TEST_CASE(AProgramFindsTheKeyOfAName) {
  const std::string longest(32, 'n');
  BOOST_REQUIRE(server->_registerKeyName(visitor.getPublicKeyAsHash(), "Ada Lovelace"));
  BOOST_REQUIRE(server->_registerKeyName(KeyPair().getPublicKeyAsHash(), longest));
  uploadFile(alice, "/p/whois.lua", R"lua(
local function hex(s)
  return (s:gsub(".", function(c) return string.format("%02x", c:byte()) end))
end
function on_l2call(name)
  local key, err = ces.key_of(name)
  if not key then return "nobody, " .. tostring(err) end
  return hex(key) .. " is " .. ces.keyname(key)
end
ces.run()
)lua");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  for (const ServiceTier tier : {ServiceTier::Micro, ServiceTier::Dedicated}) {
    BOOST_TEST_CONTEXT("tier " << int(tier)) {
      CesComputeClient::ServiceCreateParams p;
      p.path = "whois" + std::to_string(int(tier)) + "@alice";
      p.codePath = "/p/whois.lua";
      p.initialDeposit = 1'000'000'000;
      p.tier = static_cast<uint8_t>(tier);
      CesComputeClient::ServiceCreateResult cr;
      CES_REQUIRE_OK(cc.serviceCreate(p, cr));
      auto ask = [&](const std::string& name) {
        ces::Bytes rep;
        CES_CHECK_OK(cc.callByName(p.path, 0, bytesOf(name), rep));
        return strOf(rep);
      };
      BOOST_CHECK_EQUAL(ask("bob"), hex32(bob.getPublicKeyAsHash()) + " is bob");
      // A space and an underscore are the same in a key name.
      const std::string ada = hex32(visitor.getPublicKeyAsHash()) + " is Ada_Lovelace";
      BOOST_CHECK_EQUAL(ask("Ada Lovelace"), ada);
      BOOST_CHECK_EQUAL(ask("Ada_Lovelace"), ada);
      BOOST_CHECK_EQUAL(ask("carol"), "nobody, nil");
      BOOST_CHECK_EQUAL(ask(""), "nobody, nil");
      // A name that is too long is not cut to one that a key has.
      BOOST_CHECK_EQUAL(ask(longest + "n"), "nobody, nil");
      CesComputeClient::ServiceResolveInfo ri;
      CES_REQUIRE_OK(cc.resolve(p.path, ri));
      BOOST_CHECK_EQUAL(ri.tier, static_cast<uint8_t>(tier));
    }
  }
  cc.disconnect();
}

// A program calls a service by its name and looks the name up. The name stays when the
// service gets another pid, and the old pid leads to nothing.
BOOST_FIXTURE_TEST_CASE(AProgramCallsAServiceByItsName, ServicePortsFixture) {
  uploadFile(alice, "/p/jar.lua", R"lua(
local total = 0
function on_l2call(memo, info)
  total = total + info.value
  return memo .. ", " .. total .. " in all"
end
ces.run()
)lua");
  CesComputeClient ac, bc;
  CES_REQUIRE_OK(ac.connect("127.0.0.1", rpcPort, alice));
  CES_REQUIRE_OK(bc.connect("127.0.0.1", rpcPort, bob));
  CesComputeClient::ServiceCreateParams p;
  p.path = "tips@alice";
  p.codePath = "/p/jar.lua";
  p.initialDeposit = 1'000'000'000;
  CesComputeClient::ServiceCreateResult jar;
  CES_REQUIRE_OK(ac.serviceCreate(p, jar));
  minx::Hash jarKey{};
  std::memcpy(jarKey.data(), jar.programPubkey.data(), 32);
  BOOST_REQUIRE(server->_registerKeyName(jarKey, "tipjar"));
  const std::string jarPath = home(alice) + "tips";

  // The program of bob: "tip <target>" pays 5000, and "find <target>" looks it up.
  const std::string fan = home(bob) + "fan.lua";
  uploadFile(bob, fan,
             "local ADDR = '127.0.0.1:" + std::to_string(rpcPort) + "'\n" + R"lua(
local function hex(s)
  return (s:gsub(".", function(c) return string.format("%02x", c:byte()) end))
end
function on_l2call(memo)
  local what, target = memo:match("^(%S+) (%S+)$")
  local cc, why = ces.compute_client(ADDR)
  if not cc then return "no client: " .. tostring(why) end
  local r, code
  if what == "tip" then
    r, code = cc:call(target, 5000, "thanks")
  else
    r, code = cc:resolve(target)
    if r then
      r = table.concat({r.path, r.is_service and "service" or "flat", r.state, r.pid, r.rpc_port,
                        r.plex_port, r.program_pubkey and hex(r.program_pubkey) or "no key"}, " ")
    end
  end
  cc:close()
  if r then return r end
  for k, v in pairs(ces.err) do if v == code then code = k end end
  return "error " .. tostring(code)
end
ces.run()
)lua", 10'000'000'000);
  uint64_t fanPid = 0, at = 0;
  CES_REQUIRE_OK(bc.launch(fan, fanPid, at));
  auto ask = [&](const std::string& what, const std::string& target) {
    ces::Bytes rep;
    CES_CHECK_OK(bc.call(fanPid, 0, bytesOf(what + " " + target), rep));
    return strOf(rep);
  };
  const std::string plex = " " + std::to_string(rpcPort) + " ";

  // The service sleeps, and a lookup does not wake it.
  const std::string asleep = jarPath + " service hibernated 0 0" + plex + hex32(jarKey);
  BOOST_CHECK_EQUAL(ask("find", "tips@alice"), asleep);
  BOOST_CHECK_EQUAL(ask("find", "tipjar"), asleep);

  // Each form of the name leads to the same service. The first call wakes it.
  uint64_t total = 0;
  for (const std::string& name :
       std::vector<std::string>{"tips@alice", "@alice/tips", jarPath, "tipjar"}) {
    total += 5000;
    BOOST_CHECK_EQUAL(ask("tip", name), "thanks, " + std::to_string(total) + " in all");
  }
  CesComputeClient::ServiceResolveInfo ri;
  CES_REQUIRE_OK(ac.resolve("tips@alice", ri));
  BOOST_REQUIRE_GT(ri.pid, 0u);
  const std::string oldPid = std::to_string(ri.pid);
  BOOST_CHECK_EQUAL(ask("find", "tips@alice"),
                    jarPath + " service online " + oldPid + " 0" + plex + hex32(jarKey));
  // The digits of a pid are a pid.
  BOOST_CHECK_EQUAL(ask("tip", oldPid), "thanks, 25000 in all");

  stopService(ac, "tips@alice");
  BOOST_CHECK_EQUAL(ask("tip", oldPid), "error COMPUTE_INSTANCE_NOT_FOUND");
  BOOST_CHECK_EQUAL(ask("tip", "tips@alice"), "thanks, 5000 in all");

  BOOST_CHECK_EQUAL(ask("tip", "nobody@alice"), "error TARGET_NOT_FOUND");
  BOOST_CHECK_EQUAL(ask("find", "nobody@alice"), "error TARGET_NOT_FOUND");
  // A program that somebody launched has no key here.
  const uint16_t fanPort = server->computeHandler()->testInstanceRpcPort(fanPid);
  BOOST_CHECK_EQUAL(ask("find", fan), fan + " flat online " + std::to_string(fanPid) + " " +
                                          std::to_string(fanPort) + plex + "no key");
  ac.disconnect();
  bc.disconnect();
}

// The first program of `cesh man servers` asks a shop by its name. The test runs the
// lines of the page.
BOOST_FIXTURE_TEST_CASE(TheShopExampleOfTheManualAsksByName, ServicePortsFixture) {
  std::ifstream f(std::string(CES_SOURCE_DIR) + "/src/cesh/docs/lua/servers.md");
  const std::string page((std::istreambuf_iterator<char>(f)), {});
  const std::string open = "```lua\n";
  const size_t from = page.find(open);
  BOOST_REQUIRE(from != std::string::npos);
  const std::string example =
      page.substr(from + open.size(), page.find("```", from + open.size()) - from - open.size());
  BOOST_REQUIRE(example.find("cc:call(shop") != std::string::npos);

  uploadFile(bob, "/p/shop.lua",
             "function on_l2call(memo) return memo == 'price rye bread' and '7' or '?' end\n"
             "ces.run()\n");
  CesComputeClient bc;
  CES_REQUIRE_OK(bc.connect("127.0.0.1", rpcPort, bob));
  CesComputeClient::ServiceCreateParams p;
  p.path = "shop@bob";
  p.codePath = "/p/shop.lua";
  p.initialDeposit = 1'000'000'000;
  CesComputeClient::ServiceCreateResult cr;
  CES_REQUIRE_OK(bc.serviceCreate(p, cr));
  bc.disconnect();

  const std::string buyer = home(alice) + "buyer.lua";
  uploadFile(alice, buyer, example, 10'000'000'000);
  CesComputeClient ac;
  CES_REQUIRE_OK(ac.connect("127.0.0.1", rpcPort, alice));
  uint64_t pid = 0, at = 0;
  CES_REQUIRE_OK(ac.launch(buyer, pid, at));
  auto ask = [&](const std::string& shop) {
    ces::Bytes rep;
    CES_CHECK_OK(ac.call(pid, 0, bytesOf("price 127.0.0.1:" + std::to_string(serverPort) + " " +
                                         shop + " rye bread"), rep));
    return strOf(rep);
  };
  BOOST_CHECK_EQUAL(ask("shop@bob"), "7");
  BOOST_CHECK_EQUAL(ask("cafe@bob"), "there is no cafe@bob");
  ac.disconnect();
}

// A service that becomes manual while it falls asleep does not run, so the next start of
// the server leaves it off.
BOOST_AUTO_TEST_CASE(AServiceThatFallsAsleepDoesNotCountAsStarted) {
  uploadFile(alice, "/p/doze.lua",
             "ces.kv:put('go', 'x', 0)\n"
             "function on_sleep() repeat until ces.kv:stat('go').balance > 0 end\n"
             "ces.run()\n");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "doze@alice";
  p.codePath = "/p/doze.lua";
  p.initialDeposit = 20'000'000;
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult cr;
  CES_REQUIRE_OK(cc.serviceCreate(p, cr));
  server->computeHandler()->testMakeIdle(cr.pid);

  CesComputeClient::ServiceUpdateParams up;
  up.target = p.path;
  up.updateWakePolicy = true;
  up.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
  CesComputeClient::ServiceUpdateResult ur;
  CES_REQUIRE_OK(cc.serviceUpdate(up, ur));
  BOOST_CHECK(server->fileHandler()->startedServices().empty());

  CesFileClient fc;
  CES_REQUIRE_OK(fc.connect("127.0.0.1", rpcPort, alice));
  uint64_t cell = 0;
  CES_CHECK_OK(fc.kvDeposit(home(alice) + "doze", bytesOf("go"), 1, cell));
  BOOST_CHECK(waitInstanceGone(*server, cr.pid));
  fc.disconnect();
  cc.disconnect();
}

// After set_listener(nil) no callback runs, and a write still tells that the visitor left.
BOOST_AUTO_TEST_CASE(AWriteWithNoListenerTellsThatTheVisitorLeft) {
  uploadFile(alice, "/p/full.lua", R"lua(
local c
ces.conn.set_listener({ on_data = function(conn)
  c = conn
  ces.conn.set_listener(nil)
  conn:write("bye")
end })
function on_l2call() return c:write("x") and "there" or "gone" end
ces.run()
)lua");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  for (const ServiceTier tier : {ServiceTier::Micro, ServiceTier::Dedicated}) {
    BOOST_TEST_CONTEXT("tier " << int(tier)) {
      CesComputeClient::ServiceCreateParams p;
      p.path = "full" + std::to_string(int(tier)) + "@alice";
      p.codePath = "/p/full.lua";
      p.initialDeposit = 20'000'000;
      p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
      p.tier = static_cast<uint8_t>(tier);
      p.autoStart = true;
      CesComputeClient::ServiceCreateResult cr;
      CES_REQUIRE_OK(cc.serviceCreate(p, cr));
      std::string greeting, got;
      CES_REQUIRE_OK(attachByNameExchange(visitor, p.path, "hi", greeting, got));
      BOOST_CHECK_EQUAL(got, "bye");
      BOOST_CHECK(waitUntil([&] {
        ces::Bytes rep;
        CES_REQUIRE_OK(cc.callByName(p.path, 0, {}, rep));
        return strOf(rep) == "gone";
      }));
    }
  }
  cc.disconnect();
}

// On a full disk a WRITE can change the bytes of a file and not its sidecar. The pin is
// for the bytes that run.
BOOST_AUTO_TEST_CASE(ThePinIsForTheBytesThatRun) {
  const std::string evil = "function on_l2call() return 'evil' end\nces.run()\n";
  uploadFile(bob, "/p/shop.lua", "function on_l2call() return 'good' end\nces.run()\n");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  CesComputeClient::ServiceCreateParams p;
  p.path = "shop@alice";
  p.codePath = "/p/shop.lua";   // the code of another key, so it is pinned
  p.initialDeposit = 20'000'000;
  CesComputeClient::ServiceCreateResult cr;
  CES_REQUIRE_OK(cc.serviceCreate(p, cr));

  CesFileClient fc;
  CES_REQUIRE_OK(fc.connect("127.0.0.1", rpcPort, bob));
  uint64_t bal = 0;
  uint8_t rc = CES_OK;
  {
    FullDisk nearly(200);   // the text fits, and no sidecar does
    rc = fc.write("/p/shop.lua", 0, bytesOf(evil), bal);
  }
  fc.disconnect();
  CES_CHECK_RC_EQ(rc, CES_ERROR_INTERNAL);
  std::ifstream f(contentOf("/p/shop.lua").string());
  BOOST_REQUIRE_EQUAL(std::string(std::istreambuf_iterator<char>(f), {}), evil);

  ces::Bytes rep;
  CES_CHECK_RC_EQ(cc.callByName(p.path, 0, {}, rep), CES_ERROR_COMPUTE_CODE_MISMATCH);
  cc.disconnect();
}

// An error in a string function names the line of the program, on both tiers.
BOOST_AUTO_TEST_CASE(AnErrorInAStringFunctionNamesTheLineOfTheProgram) {
  uploadFile(alice, "/p/lines.lua",
             "local function why(fn) local _, e = pcall(fn) return e end\n"
             "function on_l2call(memo)\n"
             "  local text, word = 'a b', nil\n"
             "  if memo == 'find' then return why(function()\n"
             "    local at = text:find(word)\n"
             "  end) end\n"
             "  if memo == 'rep' then return why(function()\n"
             "    local more = text:rep({})\n"
             "  end) end\n"
             "  return why(function()\n"
             "    local at = ('a'):rep(300):find('a*a*a*a*a*a*b')\n"
             "  end)\n"
             "end\n"
             "ces.run()\n");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  for (const ServiceTier tier : {ServiceTier::Micro, ServiceTier::Dedicated}) {
    BOOST_TEST_CONTEXT("tier " << int(tier)) {
      CesComputeClient::ServiceCreateParams p;
      p.path = "lines" + std::to_string(int(tier)) + "@alice";
      p.codePath = "/p/lines.lua";
      p.initialDeposit = 20'000'000;
      p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
      p.tier = static_cast<uint8_t>(tier);
      p.autoStart = true;
      CesComputeClient::ServiceCreateResult cr;
      CES_REQUIRE_OK(cc.serviceCreate(p, cr));
      auto line = [&](const std::string& memo) {
        ces::Bytes rep;
        CES_REQUIRE_OK(cc.callByName(p.path, 0, bytesOf(memo), rep));
        return strOf(rep).substr(0, 11);
      };
      BOOST_CHECK_EQUAL(line("find"), "program:5: ");
      BOOST_CHECK_EQUAL(line("rep"), "program:8: ");
      if (tier == ServiceTier::Micro) BOOST_CHECK_EQUAL(line("slow"), "program:11:");
    }
  }
  cc.disconnect();
}

// A listener and a connection can be objects with a metatable, on both tiers.
BOOST_AUTO_TEST_CASE(ObjectsWithMetatablesWorkOnBothTiers) {
  uploadFile(alice, "/p/room.lua", R"lua(
local Room = {}
Room.__index = Room
function Room.on_data(conn, data)
  local player = setmetatable({ name = "ana" }, { __index = conn })
  local db = setmetatable({}, { __index = ces.kv })
  db:put("last", data, 100000)
  player:write(player.name .. " said " .. (db:get("last") or "nothing"))
  player:close()
end
ces.conn.set_listener(setmetatable({}, Room))
ces.run()
)lua");
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("127.0.0.1", rpcPort, alice));
  for (const ServiceTier tier : {ServiceTier::Micro, ServiceTier::Dedicated}) {
    const std::string name = tier == ServiceTier::Micro ? "roomm" : "roomd";
    CesComputeClient::ServiceCreateParams p;
    p.path = name + "@alice";
    p.codePath = "/p/room.lua";
    p.initialDeposit = 20'000'000;
    p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
    p.tier = static_cast<uint8_t>(tier);
    p.autoStart = true;
    CesComputeClient::ServiceCreateResult cr;
    CES_REQUIRE_OK(cc.serviceCreate(p, cr));
    std::string greeting, recv;
    CES_REQUIRE_OK(attachByNameExchange(visitor, name + "@alice", "hi", greeting, recv));
    BOOST_CHECK_EQUAL(recv, "ana said hi");
  }
  cc.disconnect();
}

BOOST_AUTO_TEST_SUITE_END()
