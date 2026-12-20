// ===========================================================================
// Permanent Compute Services (Phase 1) — kFileTypeService, RESOLVE,
// SERVICE_CREATE/UPDATE/START/STOP/LIST/DESTROY, CALL_BY_NAME, ATTACH_BY_NAME,
// wake-on-call, code SHA-256 pinning, and ces.self() / ces.kv.
// ===========================================================================

#define BOOST_TEST_DYN_LINK
#include "test_common.h"
#include "test_compute_wait.h"
#include "test_e2e_common.h"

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

#include <boost/asio/buffer.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/write.hpp>
#include <minx/minx.h>
#include <minx/rudp/rudp.h>
#include <minx/rudp/rudp_stream.h>

#include <chrono>
#include <cstring>
#include <future>
#include <random>
#include <string>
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

  ServiceFixture() {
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

    server = std::make_unique<CesServer>(cfg);
    serverPort = server->start(0);
    BOOST_REQUIRE_GT(serverPort, 0);
    rpcPort = server->_rpcBoundPort();
    BOOST_REQUIRE_GT(rpcPort, 0);

    server->_brr(alice.getPublicKeyAsHash(),   50'000'000'000);
    server->_brr(bob.getPublicKeyAsHash(),     50'000'000'000);
    server->_brr(visitor.getPublicKeyAsHash(), 50'000'000'000);
    BOOST_REQUIRE(server->_registerKeyName(alice.getPublicKeyAsHash(), "alice"));
    BOOST_REQUIRE(server->_registerKeyName(bob.getPublicKeyAsHash(), "bob"));

    wait_net();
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

  // Raw /ces/lua/1 ATTACH_BY_NAME (verb 0x02) helper for testing direct stream
  // wake-on-call & greeting + round-trip echo.
  uint8_t attachByNameExchange(const KeyPair& who, const std::string& target,
                               const std::string& sendData,
                               std::string& outGreeting,
                               std::string& outRecv) {
    outGreeting.clear();
    outRecv.clear();

    struct NoopL : minx::MinxListener {};
    struct RudpL : minx::Rudp::Listener {
      minx::Minx* m = nullptr;
      void onSend(const minx::SockAddr& p, const minx::Bytes& b) override {
        if (m) m->sendExtension(p, b);
      }
    };
    NoopL nl;
    minx::MinxConfig mc{};
    mc.instanceName = "tst-attach";
    mc.randomXVMsToKeep = 0;
    mc.randomXInitThreads = 0;
    mc.trustLoopback = true;
    minx::Minx mx(&nl, mc);

    RudpL rl;
    rl.m = &mx;
    minx::RudpConfig rcfg{};
    rcfg.maxChannelsPerPeer = 2;
    rcfg.baseTickInterval = std::chrono::milliseconds(1);
    minx::Rudp rudp(&rl, rcfg);

    minx::MinxStdExtensions stdExt;
    stdExt.registerExtension(
        minx::Rudp::KEY_V0,
        [&](const minx::SockAddr& p, uint64_t k, const minx::Bytes& pay) {
          rudp.onPacket(p, k, pay, getMicrosSinceEpoch());
        });
    mx.setExtensionHandler(std::move(stdExt).build());

    boost::asio::io_context netIO, taskIO;
    uint16_t bp = mx.openSocket(boost::asio::ip::address_v6::any(), 0, netIO, taskIO);
    BOOST_REQUIRE_GT(bp, 0);
    auto ng = boost::asio::make_work_guard(netIO);
    auto tg = boost::asio::make_work_guard(taskIO);
    std::thread nt([&]() { netIO.run(); });
    std::thread tt([&]() { taskIO.run(); });

    auto timer = std::make_shared<boost::asio::steady_timer>(taskIO);
    std::function<void()> tickFn;
    tickFn = [&]() {
      timer->expires_after(std::chrono::milliseconds(2));
      timer->async_wait([&](const boost::system::error_code& ec) {
        if (ec) return;
        rudp.tick(getMicrosSinceEpoch());
        tickFn();
      });
    };
    boost::asio::post(taskIO, tickFn);

    auto addr = boost::asio::ip::make_address_v6(
        boost::asio::ip::v4_mapped,
        boost::asio::ip::make_address_v4("127.0.0.1"));
    minx::SockAddr peer(addr, rpcPort);
    uint32_t chId = 424242;

    auto resPr = std::make_shared<std::promise<uint8_t>>();
    auto resFut = resPr->get_future();

    boost::asio::post(taskIO, [&]() {
      rudp.tick(getMicrosSinceEpoch());
      auto strm = std::make_shared<minx::RudpStream>(taskIO.get_executor());
      if (!rudp.registerChannel(peer, chId, strm)) {
        resPr->set_value(CES_ERROR_INTERNAL); return;
      }
      asyncClientBind(strm, "/ces/lua/1", who, std::nullopt,
        [&, strm](BindError err, ServerHello, BindDigest bd) {
          if (err != BindError::None) {
            resPr->set_value(CES_ERROR_PROTO_REJECTED); return;
          }
          constexpr uint8_t kVerbAttachByName = 0x02;
          ces::Bytes pre;
          ces::Buffer::put<uint16_t>(pre, static_cast<uint16_t>(target.size()));
          pre.insert(pre.end(), target.begin(), target.end());
          Signature sig = signPerOp(who, kVerbAttachByName,
                                    std::span<const uint8_t>(pre.data(), pre.size()),
                                    bd);
          auto wire = std::make_shared<minx::Bytes>(
              CES_PLEX_VERB_SIZE + CES_PLEX_PREAMBLE_LEN_SIZE + pre.size() + sig.size());
          minx::Buffer wb(*wire);
          wb.put<uint8_t>(kVerbAttachByName);
          wb.put<uint32_t>(static_cast<uint32_t>(pre.size()));
          wb.put(std::span<const uint8_t>(pre.data(), pre.size()));
          wb.put(sig);

          boost::asio::async_write(*strm, boost::asio::buffer(*wire),
            [&, strm, wire](const boost::system::error_code& ec, std::size_t) {
              if (ec) { resPr->set_value(CES_ERROR_INTERNAL); return; }
              auto stBuf = std::make_shared<std::array<uint8_t, 1>>();
              boost::asio::async_read(*strm, boost::asio::buffer(*stBuf),
                [&, strm, stBuf](const boost::system::error_code& ec2, std::size_t) {
                  if (ec2) { resPr->set_value(CES_ERROR_INTERNAL); return; }
                  uint8_t st = (*stBuf)[0];
                  if (st != CES_OK) { resPr->set_value(st); return; }
                  auto hd = std::make_shared<std::array<uint8_t, 12>>();
                  boost::asio::async_read(*strm, boost::asio::buffer(*hd),
                    [&, strm, hd](const boost::system::error_code& ec3, std::size_t) {
                      if (ec3) { resPr->set_value(CES_ERROR_INTERNAL); return; }
                      uint32_t glen = ces::Buffer::peek<uint32_t>(
                          std::span<const uint8_t>(hd->data(), hd->size()), 8);
                      auto rest = std::make_shared<ces::Bytes>(
                          glen + CES_PLEX_RESP_TRAILER_SIZE);
                      boost::asio::async_read(*strm, boost::asio::buffer(*rest),
                        [&, strm, rest, glen](const boost::system::error_code& ec4, std::size_t) {
                          if (ec4) { resPr->set_value(CES_ERROR_INTERNAL); return; }
                          if (glen > 0)
                            outGreeting.assign(
                                reinterpret_cast<const char*>(rest->data()), glen);
                          auto outBuf = std::make_shared<std::string>(sendData);
                          boost::asio::async_write(*strm, boost::asio::buffer(*outBuf),
                            [&, strm, outBuf](const boost::system::error_code& ec5, std::size_t) {
                              if (ec5) { resPr->set_value(CES_ERROR_INTERNAL); return; }
                              auto rx = std::make_shared<std::array<uint8_t, 256>>();
                              strm->async_read_some(boost::asio::buffer(*rx),
                                [&, strm, rx](const boost::system::error_code& ec6, std::size_t n) {
                                  if (!ec6 && n > 0)
                                    outRecv.assign(
                                        reinterpret_cast<const char*>(rx->data()), n);
                                  strm->close();
                                  resPr->set_value(ec6 ? CES_ERROR_INTERNAL : CES_OK);
                                });
                            });
                        });
                    });
                });
            });
        });
    });

    uint8_t rc = CES_ERROR_TIMEOUT;
    if (resFut.wait_for(std::chrono::seconds(10)) == std::future_status::ready)
      rc = resFut.get();

    boost::system::error_code ig;
    timer->cancel(ig);
    mx.closeSocket(false);
    ng.reset();
    tg.reset();
    netIO.stop();
    taskIO.stop();
    nt.join();
    tt.join();
    return rc;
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
  BOOST_CHECK(!server->fileHandler()->debitBalance(svcPath, 999'999'999'999ULL));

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

  // F27: unimplemented AlwaysOn wakePolicy must be rejected with BAD_INPUT.
  {
    CesComputeClient::ServiceCreateParams p;
    p.path = "always@alice";
    p.codePath = "/p/takeover.lua";
    p.initialDeposit = 10'000'000;
    p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::AlwaysOn);
    CesComputeClient::ServiceCreateResult r;
    BOOST_CHECK_EQUAL(ac.serviceCreate(p, r), CES_ERROR_BAD_INPUT);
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
  }

  // F22: RESOLVE on a flat file strips ownerPubkey and programPubkey.
  {
    CesComputeClient::ServiceResolveInfo ri;
    CES_REQUIRE_OK(bc.resolve("/p/takeover.lua", ri));
    BOOST_CHECK(ri.exists);
    BOOST_CHECK(!ri.isService);
    std::array<uint8_t, 32> zero{};
    BOOST_CHECK(ri.ownerPubkey == zero);
    BOOST_CHECK(ri.programPubkey == zero);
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

BOOST_AUTO_TEST_SUITE_END()
