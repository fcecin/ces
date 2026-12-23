/**
 * test_webadmin.cpp — WebAdmin dashboard HTTP endpoints.
 *
 * In-process CesServer + WebAdmin bound to 127.0.0.1:0; a tiny raw-TCP HTTP
 * client drives the endpoints. No simulator — this proves the admin surface
 * (status, mint/burn, peering, hello banner, lookups, logs, config) is live
 * and behaves correctly. Filter with: --test WebAdminTests
 */

#include "test_common.h"
#include "test_compute_wait.h"
#include "test_http.h"

#include <ces/l2/file_client.h>
#include <ces/l2/file_handler.h>
#include <ces/webadmin.h>

#include <boost/asio.hpp>

#include <cctype>
#include <climits>
#include <cstdlib>
#include <filesystem>
#include <iomanip>
#include <sstream>
#include <utility>

#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>

using namespace ces::testhttp;

namespace {

struct WebAdminFix {
  std::unique_ptr<CesServer> server;
  std::unique_ptr<ces::WebAdmin> web;
  boost::asio::io_context webIO;
  std::thread webThread;
  fs::path tempDir;
  uint16_t port = 0;
  uint16_t mainPort = 0;
  KeyPair clientKey;

  WebAdminFix() {
    blog::init();
    // Log-capture tests (LogTailCapturesActivity) need INFO visible. blog
    // level is process-global, so a prior suite that left it at fatal would
    // otherwise suppress the line. Set what this suite needs at setup.
    blog::set_level(blog::info);
    tempDir = makeUniqueTempDir("ces_web_test");
    minx::Hash sp;
    sp.fill(0xEE);
    CesConfig cfg =
      makeTestConfig(tempDir, sp, std::numeric_limits<uint64_t>::max());
    server = std::make_unique<CesServer>(cfg);
    mainPort = server->start(0);
    BOOST_REQUIRE(mainPort > 0);
    web = std::make_unique<ces::WebAdmin>(webIO, *server);
    BOOST_REQUIRE(web->listen("127.0.0.1", 0));
    port = web->boundPort();
    BOOST_REQUIRE(port > 0);
    webThread = std::thread([this]() { webIO.run(); });
    server->_brr(clientKey.getPublicKeyAsHash(), 5'000'000'000);
  }

  ~WebAdminFix() {
    if (web) web->stop();
    webIO.stop();
    if (webThread.joinable()) webThread.join();
    if (server) server->stop();
    boost::system::error_code ec;
    fs::remove_all(tempDir, ec);
  }

  std::string clientHex() { return clientKey.getPublicKeyHexStr(); }
};

}  // namespace

BOOST_FIXTURE_TEST_SUITE(WebAdminTests, WebAdminFix)

// Regression for review finding A9-1: the dashboard has NO auth, so a
// non-loopback bind must be refused unless explicitly overridden. Before the
// fix, listen() only warned and bound (returned true). The refusal returns
// before installing any sinks, so it does not disturb the fixture's dashboard.
// 0.0.0.0 is bindable, so a false result here can only come from the guard.
BOOST_AUTO_TEST_CASE(RefusesNonLoopbackBindWithoutOverride) {
  // Drive a live io so the WebAdmin destructor's posted teardown completes
  // instead of blocking on its bounded 2 s wait. (Per-case fixture: this WebAdmin
  // is on this case's own server, so it does not disturb other cases.)
  boost::asio::io_context io2;
  auto work = boost::asio::make_work_guard(io2);
  std::thread t([&]{ io2.run(); });
  {
    ces::WebAdmin w(io2, *server);
    BOOST_TEST(w.listen("0.0.0.0", 0, /*allowPublic=*/false) == false);
  }
  io2.stop();
  t.join();
}

// web_allow_public opens the dashboard on the network address. A request that names
// the host by its IP address works. A name is still refused.
BOOST_AUTO_TEST_CASE(ThePublicOverrideServesAnIpHost) {
  boost::asio::io_context webIo;
  auto work = boost::asio::make_work_guard(webIo);
  std::thread t([&] { webIo.run(); });
  {
    ces::WebAdmin web(webIo, *server);
    BOOST_REQUIRE(web.listen("0.0.0.0", 0, /*allowPublic=*/true));
    const auto status = [&](const std::string& host) {
      return httpReq(web.boundPort(), "GET", "/api/status", "",
                     host + ":" + std::to_string(web.boundPort())).status;
    };
    BOOST_CHECK_EQUAL(status("10.0.0.5"), 200);
    BOOST_CHECK_EQUAL(status("[fd00::5]"), 200);
    BOOST_CHECK_EQUAL(status("evil.example"), 403);
    web.stop();
  }
  webIo.stop();
  t.join();
  // The dashboard of the fixture is on loopback, so it refuses the address.
  BOOST_CHECK_EQUAL(httpReq(port, "GET", "/api/status", "", "10.0.0.5").status, 403);
}

BOOST_AUTO_TEST_CASE(ServesDashboardHtml) {
  auto r = httpReq(port, "GET", "/");
  BOOST_CHECK_EQUAL(r.status, 200);
  BOOST_CHECK(has(r.body, "CES Server Dashboard"));
  BOOST_CHECK(has(r.body, "/api/status"));
}

// The page names a setting as the config file does.
BOOST_AUTO_TEST_CASE(ThePageNamesTheKeysOfTheConfig) {
  const std::string page = httpReq(port, "GET", "/").body;
  for (const char* wrong : {">computeMaxInstances<", "capEditorHtml('computeMaxInstances'",
                            "capEditorHtml('cesFileStoreMaxBytes'"})
    BOOST_CHECK_MESSAGE(page.find(wrong) == std::string::npos, wrong);
  BOOST_CHECK(page.find(">compute_max_instances<") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(StatusEndpoint) {
  auto r = httpReq(port, "GET", "/api/status");
  BOOST_CHECK_EQUAL(r.status, 200);
  BOOST_CHECK(has(r.body, "\"pubkey\""));
  BOOST_CHECK(has(r.body, "\"circulating\""));
  BOOST_CHECK(has(r.body, "\"aliases\""));
  BOOST_CHECK(has(r.body, "\"gauges\""));
  BOOST_CHECK(has(r.body, "\"features\""));
  BOOST_CHECK(has(r.body, "\"hello\""));
}

BOOST_AUTO_TEST_CASE(NotFound) {
  auto r = httpReq(port, "GET", "/api/nope");
  BOOST_CHECK_EQUAL(r.status, 404);
  BOOST_CHECK(has(r.body, "not found"));
}

BOOST_AUTO_TEST_CASE(CreditAndDebit) {
  std::string key = clientHex();
  auto r1 = httpReq(port, "POST", "/api/credit",
                    form({{"pubkey", key}, {"amount", "1000000"}}));
  BOOST_CHECK_EQUAL(r1.status, 200);
  BOOST_CHECK(has(r1.body, "\"ok\":true"));

  auto a = httpReq(port, "GET", "/api/account?key=" + key);
  BOOST_CHECK(has(a.body, "\"exists\":true"));
  BOOST_CHECK_GT(jnum(a.body, "balance"), 5'000'000'000LL);

  auto r2 = httpReq(port, "POST", "/api/debit",
                    form({{"pubkey", key}, {"amount", "500000"}}));
  BOOST_CHECK(has(r2.body, "\"ok\":true"));
}

// A browser POST must come from the dashboard's own origin. A page on another
// loopback port is a different origin.
BOOST_AUTO_TEST_CASE(PostFromOtherLoopbackOriginRejected) {
  std::string key = clientHex();
  std::string self = "localhost:" + std::to_string(port);
  std::string other =
    "localhost:" + std::to_string(port == 65535 ? 1024 : port + 1);
  auto before =
    jnum(httpReq(port, "GET", "/api/account?key=" + key).body, "balance");

  auto r = httpReq(port, "POST", "/api/credit",
                   form({{"pubkey", key}, {"amount", "1000000"}}), self,
                   "Origin: http://" + other + "\r\n");
  BOOST_CHECK_EQUAL(r.status, 403);
  auto ws = httpReq(port, "GET", "/ws", "", self,
                    "Origin: http://" + other + "\r\n");
  BOOST_CHECK_EQUAL(ws.status, 403);
  auto after =
    jnum(httpReq(port, "GET", "/api/account?key=" + key).body, "balance");
  BOOST_CHECK_EQUAL(after, before);

  auto ok = httpReq(port, "POST", "/api/credit",
                    form({{"pubkey", key}, {"amount", "1000000"}}), self,
                    "Origin: http://" + self + "\r\n");
  BOOST_CHECK_EQUAL(ok.status, 200);
  BOOST_CHECK(has(ok.body, "\"ok\":true"));

  auto rebound = httpReq(port, "GET", "/api/status", "", "evil.example");
  BOOST_CHECK_EQUAL(rebound.status, 403);
}

BOOST_AUTO_TEST_CASE(CreditRejectsBadInput) {
  auto r = httpReq(port, "POST", "/api/credit",
                   form({{"pubkey", "short"}, {"amount", "100"}}));
  BOOST_CHECK(has(r.body, "error"));
  auto r2 = httpReq(port, "POST", "/api/credit",
                    form({{"pubkey", clientHex()}, {"amount", "0"}}));
  BOOST_CHECK(has(r2.body, "error"));
}

BOOST_AUTO_TEST_CASE(AccountLookupMissing) {
  std::string k(64, 'a');
  auto r = httpReq(port, "GET", "/api/account?key=" + k);
  BOOST_CHECK_EQUAL(r.status, 200);
  BOOST_CHECK(has(r.body, "\"exists\":false"));
}

BOOST_AUTO_TEST_CASE(AssetLookupMissing) {
  std::string k(64, 'c');
  auto r = httpReq(port, "GET", "/api/asset?key=" + k);
  BOOST_CHECK_EQUAL(r.status, 200);
  BOOST_CHECK(has(r.body, "\"exists\":false"));
}

BOOST_AUTO_TEST_CASE(PeerAddListRemove) {
  // Point at the fixture's OWN server so the miner's first probe connects
  // instantly — a dead address would make connect() time out and stall
  // teardown (stop() joins the probe-blocked miner thread). peer_add now
  // verifies the key against the remote's handshake, so use the real one.
  std::string pk = server->_serverKeyPair().getPublicKeyHexStr();
  std::string addr = "127.0.0.1:" + std::to_string(mainPort);
  auto add = httpReq(port, "POST", "/api/peer_add",
                     form({{"key", pk}, {"address", addr}}));
  BOOST_CHECK(has(add.body, "\"ok\":true"));

  auto list = httpReq(port, "GET", "/api/peers");
  BOOST_CHECK(has(list.body, addr));
  BOOST_CHECK(has(list.body, "\"outbound\":true"));
  // The /ces/peer/1 mesh link-state column is exposed per peer.
  BOOST_CHECK(has(list.body, "\"rpcLink\":"));

  auto rm = httpReq(port, "POST", "/api/peer_remove", form({{"key", pk}}));
  BOOST_CHECK(has(rm.body, "\"ok\":true"));

  auto list2 = httpReq(port, "GET", "/api/peers");
  BOOST_CHECK(!has(list2.body, addr));
}

// An inbound PoW names its own peer address. A value that is not host:port
// never enters the peer table, which the dashboard renders into script.
BOOST_AUTO_TEST_CASE(PeerTableRejectsNonHostPortAddress) {
  minx::Hash bad{};
  bad.fill(0x51);
  minx::Hash good{};
  good.fill(0x52);
  server->_upsertPeerForTest(bad, "x');alert(1);('y:53830", 100);
  server->_upsertPeerForTest(good, "peer-two.example:53830", 100);
  auto list = httpReq(port, "GET", "/api/peers");
  BOOST_CHECK(!has(list.body, "alert(1)"));
  BOOST_CHECK(has(list.body, "peer-two.example:53830"));
}

BOOST_AUTO_TEST_CASE(PeerAddRejectsWrongKey) {
  // A wrong key for a reachable server must be rejected (the handshake reports
  // the real key) — otherwise the miner would burn PoW toward a key the server
  // doesn't hold. Point at the fixture's own server with a bogus key.
  std::string wrong(64, 'a');
  std::string addr = "127.0.0.1:" + std::to_string(mainPort);
  auto add = httpReq(port, "POST", "/api/peer_add",
                     form({{"key", wrong}, {"address", addr}}));
  BOOST_CHECK(!has(add.body, "\"ok\":true"));
  BOOST_CHECK(has(add.body, "mismatch"));
  // And it was not added.
  auto list = httpReq(port, "GET", "/api/peers");
  BOOST_CHECK(!has(list.body, addr));
}

BOOST_AUTO_TEST_CASE(PeerTargetStartsMiner) {
  auto r = httpReq(port, "POST", "/api/peer_target", form({{"target", "5000"}}));
  BOOST_CHECK(has(r.body, "\"ok\":true"));
  auto s = httpReq(port, "GET", "/api/status");
  BOOST_CHECK_EQUAL(jnum(s.body, "peerTarget"), 5000);
  BOOST_CHECK(has(s.body, "\"minerRunning\":true"));
}

BOOST_AUTO_TEST_CASE(HelloSaveGetCapAndFile) {
  auto sv = httpReq(port, "POST", "/api/hello_save",
                    form({{"text", "Hello CES network"}}));
  BOOST_CHECK(has(sv.body, "\"ok\":true"));
  BOOST_CHECK(has(sv.body, "Hello CES network"));

  auto g = httpReq(port, "GET", "/api/hello");
  BOOST_CHECK(has(g.body, "Hello CES network"));
  BOOST_CHECK(has(g.body, "\"fileExists\":true"));
  BOOST_CHECK(fs::exists(tempDir / "hello.txt"));

  // The hello shows up in /api/status (the dashboard banner).
  auto st = httpReq(port, "GET", "/api/status");
  BOOST_CHECK(has(st.body, "Hello CES network"));

  // 160-byte cap (ASCII).
  std::string big(200, 'x');
  auto cap = httpReq(port, "POST", "/api/hello_save", form({{"text", big}}));
  BOOST_CHECK_EQUAL(jnum(cap.body, "bytes"), 160);
}

BOOST_AUTO_TEST_CASE(HelloUtf8CodepointSafe) {
  // 159 'a' + 'é' (0xC3 0xA9) = 161 bytes. Trimming must drop the whole
  // 2-byte codepoint, landing on exactly 159 — never split mid-sequence.
  std::string s(159, 'a');
  s += "\xC3\xA9";
  auto r = httpReq(port, "POST", "/api/hello_save", form({{"text", s}}));
  BOOST_CHECK_EQUAL(jnum(r.body, "bytes"), 159);
}

BOOST_AUTO_TEST_CASE(LogTailCapturesActivity) {
  // The ring has the lines of the earlier cases too. Look at the new ones only.
  const long long seen = jnum(httpReq(port, "GET", "/api/logs?since=0").body, "hi");
  // An action that logs at INFO ("hello banner set via admin" in server.cpp). The sink is
  // synchronous, so the line is in the ring before the answer goes out.
  httpReq(port, "POST", "/api/hello_save", form({{"text", "logtest banner"}}));
  auto r = httpReq(port, "GET", "/api/logs?since=" + std::to_string(seen));
  BOOST_CHECK_EQUAL(r.status, 200);
  BOOST_CHECK(has(r.body, "\"hi\":"));
  BOOST_CHECK(has(r.body, "\"lines\":"));
  BOOST_CHECK(has(r.body, "hello banner set"));
}

// An open page asks for the lines above the last one that it has. After a restart of
// the server it gets the lines of the new process.
BOOST_AUTO_TEST_CASE(TheLogTailGoesOnAfterARestart) {
  uint64_t lastSeen = 0;
  {
    ces::LogRing oldProcess;
    for (int i = 0; i < 3; ++i) oldProcess.push("INF old");
    oldProcess.since(0, lastSeen);
  }
  BOOST_REQUIRE(waitUntil([&] { return getMicrosSinceEpoch() > lastSeen; }));

  ces::LogRing newProcess;
  newProcess.push("INF new");
  uint64_t hi = 0;
  const auto lines = newProcess.since(lastSeen, hi);
  BOOST_REQUIRE_EQUAL(lines.size(), 1u);
  BOOST_CHECK_EQUAL(lines[0].text, "INF new");
  BOOST_CHECK(newProcess.since(hi, hi).empty());
  // The page keeps the number as a double, which is exact below 2^53.
  BOOST_CHECK_LT(hi, uint64_t{1} << 53);
}

BOOST_AUTO_TEST_CASE(InspectRequiresAddress) {
  // Empty address → the worker-thread path returns an error JSON (no network).
  auto r = httpReq(port, "POST", "/api/inspect", form({{"address", ""}}));
  BOOST_CHECK_EQUAL(r.status, 200);
  BOOST_CHECK(has(r.body, "error"));
}

BOOST_AUTO_TEST_CASE(ConfigEndpoint) {
  auto r = httpReq(port, "GET", "/api/config");
  BOOST_CHECK_EQUAL(r.status, 200);
  BOOST_CHECK(has(r.body, "\"knobs\""));
  BOOST_CHECK(has(r.body, "\"multipliers\""));
  BOOST_CHECK(has(r.body, "feeAccount"));
  BOOST_CHECK(has(r.body, "maxAliases"));
}

BOOST_AUTO_TEST_CASE(ConfigSetKnobLive) {
  // A fee knob set live is reflected by /api/config on the next read.
  auto set = httpReq(port, "POST", "/api/config_set",
                     form({{"key", "fee_account"}, {"value", "12345"}}));
  BOOST_CHECK(has(set.body, "\"ok\":true"));
  BOOST_CHECK_EQUAL(jnum(httpReq(port, "GET", "/api/config").body, "feeAccount"),
                    12345);

  // min_difficulty within [1,54] takes effect.
  auto md = httpReq(port, "POST", "/api/config_set",
                    form({{"key", "min_difficulty"}, {"value", "7"}}));
  BOOST_CHECK(has(md.body, "\"ok\":true"));
  BOOST_CHECK_EQUAL(jnum(httpReq(port, "GET", "/api/config").body, "minDifficulty"),
                    7);

  // Out-of-range difficulty is rejected and leaves the value untouched.
  auto bad = httpReq(port, "POST", "/api/config_set",
                     form({{"key", "min_difficulty"}, {"value", "99"}}));
  BOOST_CHECK(has(bad.body, "\"ok\":false"));
  BOOST_CHECK_EQUAL(jnum(httpReq(port, "GET", "/api/config").body, "minDifficulty"),
                    7);

  // An unknown knob is rejected.
  auto unk = httpReq(port, "POST", "/api/config_set",
                     form({{"key", "no_such_knob"}, {"value", "1"}}));
  BOOST_CHECK(has(unk.body, "\"ok\":false"));
}

BOOST_AUTO_TEST_CASE(L2FeeKnobsAndStatsEndpoints) {
  // L2 fee knobs (file / compute / net) are live-editable like the base fees.
  auto setKnob = [&](const char* k, const char* v) {
    return httpReq(port, "POST", "/api/config_set",
                   form({{"key", k}, {"value", v}}));
  };
  BOOST_CHECK(has(setKnob("fee_file_rent", "321").body, "\"ok\":true"));
  BOOST_CHECK(has(setKnob("fee_compute_slot_sec", "654").body, "\"ok\":true"));
  BOOST_CHECK(has(setKnob("fee_net_kib_sent", "9").body, "\"ok\":true"));
  auto cfg = httpReq(port, "GET", "/api/config").body;
  BOOST_CHECK_EQUAL(jnum(cfg, "feeFileRent"), 321);
  BOOST_CHECK_EQUAL(jnum(cfg, "feeComputeSlotSec"), 654);
  BOOST_CHECK_EQUAL(jnum(cfg, "feeNetKiBSent"), 9);

  // The File/Compute monitoring endpoints respond with the right shape; this
  // fixture has no rpc port, so no handlers are mounted → enabled:false.
  auto fs = httpReq(port, "GET", "/api/filestore");
  BOOST_CHECK_EQUAL(fs.status, 200);
  BOOST_CHECK(has(fs.body, "\"enabled\":false"));
  BOOST_CHECK(has(fs.body, "totalFiles"));

  auto cp = httpReq(port, "GET", "/api/compute");
  BOOST_CHECK_EQUAL(cp.status, 200);
  BOOST_CHECK(has(cp.body, "\"enabled\":false"));
  BOOST_CHECK(has(cp.body, "\"instances\":[]"));
  BOOST_CHECK_EQUAL(jnum(cp.body, "totalInstances"), 0);
  BOOST_CHECK_EQUAL(jnum(cp.body, "workerCount"), 0);
  BOOST_CHECK(has(cp.body, "\"cgroupActive\":false"));

  // Extensions need file + compute mounted; neither is here -> disabled.
  auto ex = httpReq(port, "GET", "/api/extensions");
  BOOST_CHECK_EQUAL(ex.status, 200);
  BOOST_CHECK(has(ex.body, "\"enabled\":false"));

  // File STAT lookup responds; the file feature is off in this fixture.
  auto fst = httpReq(port, "GET", "/api/filestat?path=/s/x.lua");
  BOOST_CHECK_EQUAL(fst.status, 200);
  BOOST_CHECK(has(fst.body, "\"enabled\":false"));

  // Feature caps can't cross the 0 boundary live (the handler binds at boot).
  // Both features are off (cap 0) in this fixture → enabling live is rejected.
  BOOST_CHECK(has(setKnob("file_store_max_bytes", "1000000").body, "\"ok\":false"));
  BOOST_CHECK(has(setKnob("compute_max_instances", "4").body, "\"ok\":false"));
}

BOOST_AUTO_TEST_CASE(FileStatActivePathWhenEnabled) {
  // WebAdminFix has the file feature off; stand one up with it on so /api/filestat
  // takes the active path (posts onto rpcTaskIO, runs execStat) not the gate.
  fs::path d = makeUniqueTempDir("ces_web_filestat");
  minx::Hash sp; sp.fill(0xAB);
  CesConfig cfg = makeTestConfig(d, sp, std::numeric_limits<uint64_t>::max());
  cfg.rpcPort = 0;
  cfg.rpcAutoPort = true;
  cfg.cesplexMounts = {{"/ces/file/1", "builtin:file"}};
  cfg.cesFileStoreMaxBytes = 64ull * 1024 * 1024;
  cfg.feeFileRent = 1;
  auto srv = std::make_unique<CesServer>(cfg);
  srv->start(0);
  BOOST_REQUIRE(srv->_rpcBoundPort() != 0);
  boost::asio::io_context io;
  ces::WebAdmin w(io, *srv);
  BOOST_REQUIRE(w.listen("127.0.0.1", 0));
  uint16_t p = w.boundPort();
  std::thread t([&] { io.run(); });
  auto r = httpReq(p, "GET", "/api/filestat?path=/p/nope.txt");
  BOOST_CHECK_EQUAL(r.status, 200);
  BOOST_CHECK(has(r.body, "\"enabled\":true"));
  BOOST_CHECK(has(r.body, "\"found\":false"));
  w.stop();
  io.stop();
  if (t.joinable()) t.join();
  srv->stop();
  boost::system::error_code ec;
  fs::remove_all(d, ec);
}

// Regression: the File/Compute/Extensions "enabled" flags derive from whether
// the handler is MOUNTED (wired in [cesplex_mounts]), not from the old numeric
// knobs. In particular file is enabled at cesFileStoreMaxBytes = 0 (that knob
// is only the metered cap; /s/ is still served), and compute/extensions are on
// only when wired.
BOOST_AUTO_TEST_CASE(FeatureDetectionFollowsMounts) {
  auto stand = [](uint8_t seed, const std::map<std::string, std::string>& mounts,
                  uint64_t fileCap, uint32_t computeMax,
                  bool& fileOn, bool& computeOn, bool& extOn) {
    fs::path d = makeUniqueTempDir("ces_web_feat");
    minx::Hash sp; sp.fill(seed);
    CesConfig cfg = makeTestConfig(d, sp, std::numeric_limits<uint64_t>::max());
    cfg.rpcPort = 0;
    cfg.rpcAutoPort = true;
    cfg.cesplexMounts = mounts;
    cfg.cesFileStoreMaxBytes = fileCap;
    cfg.computeMaxInstances = computeMax;
    cfg.feeFileRent = 1;
    auto srv = std::make_unique<CesServer>(cfg);
    srv->start(0);
    BOOST_REQUIRE(srv->_rpcBoundPort() != 0);
    boost::asio::io_context io;
    ces::WebAdmin w(io, *srv);
    BOOST_REQUIRE(w.listen("127.0.0.1", 0));
    uint16_t p = w.boundPort();
    std::thread t([&] { io.run(); });
    fileOn    = has(httpReq(p, "GET", "/api/filestore").body,  "\"enabled\":true");
    computeOn = has(httpReq(p, "GET", "/api/compute").body,    "\"enabled\":true");
    extOn     = has(httpReq(p, "GET", "/api/extensions").body, "\"enabled\":true");
    w.stop(); io.stop(); if (t.joinable()) t.join(); srv->stop();
    boost::system::error_code ec; fs::remove_all(d, ec);
  };

  bool fileOn = false, computeOn = false, extOn = false;

  // file + compute wired, file cap 0 -> all three on (file on despite cap 0).
  stand(0xC1, {{"/ces/file/1", "builtin:file"},
               {"/ces/compute/1", "builtin:compute"}},
        /*fileCap=*/0, /*computeMax=*/1, fileOn, computeOn, extOn);
  BOOST_CHECK(fileOn);
  BOOST_CHECK(computeOn);
  BOOST_CHECK(extOn);

  // file wired, compute NOT wired -> file on, compute + extensions off.
  stand(0xC2, {{"/ces/file/1", "builtin:file"}},
        /*fileCap=*/64ull * 1024 * 1024, /*computeMax=*/0,
        fileOn, computeOn, extOn);
  BOOST_CHECK(fileOn);
  BOOST_CHECK(!computeOn);
  BOOST_CHECK(!extOn);
}

// The compute view and the config view carry the worker pool: the pool
// counters, the RAM budget in effect, the cgroup flag and the pool knobs.
BOOST_AUTO_TEST_CASE(ComputeViewHasThePoolAndItsKnobs) {
  fs::path d = makeUniqueTempDir("ces_web_pool");
  minx::Hash sp; sp.fill(0xC7);
  CesConfig cfg = makeTestConfig(d, sp, std::numeric_limits<uint64_t>::max());
  cfg.rpcPort = 0;
  cfg.rpcAutoPort = true;
  cfg.cesplexMounts = {{"/ces/file/1", "builtin:file"},
                       {"/ces/compute/1", "builtin:compute"}};
  cfg.cesFileStoreMaxBytes = 64ull * 1024 * 1024;
  cfg.feeFileRent = 1;
  cfg.computeMaxInstances = 4;
  cfg.cesComputeUser = "";
  cfg.computeWorkerCount = 3;
  cfg.computeMicroMemMax = 5ull * 1024 * 1024;
  cfg.computeMicroQuantumMs = 77;
  cfg.computeMemBudget = 123'456'789;
  cfg.computeCpuBudgetPct = 42;
  auto srv = std::make_unique<CesServer>(cfg);
  srv->start(0);
  BOOST_REQUIRE(srv->_rpcBoundPort() != 0);
  boost::asio::io_context io;
  ces::WebAdmin w(io, *srv);
  BOOST_REQUIRE(w.listen("127.0.0.1", 0));
  uint16_t p = w.boundPort();
  std::thread t([&] { io.run(); });

  const std::string c = httpReq(p, "GET", "/api/config").body;
  BOOST_CHECK_EQUAL(jnum(c, "computeWorkerCount"), 3);
  BOOST_CHECK_EQUAL(jnum(c, "computeMicroMemMax"), 5ll * 1024 * 1024);
  BOOST_CHECK_EQUAL(jnum(c, "computeMicroQuantumMs"), 77);
  BOOST_CHECK_EQUAL(jnum(c, "computeMemBudget"), 123'456'789);
  BOOST_CHECK_EQUAL(jnum(c, "computeCpuBudgetPct"), 42);

  const std::string cp = httpReq(p, "GET", "/api/compute").body;
  BOOST_CHECK(has(cp, "\"enabled\":true"));
  BOOST_CHECK_EQUAL(jnum(cp, "workerCount"), 0);        // no instance yet
  BOOST_CHECK_EQUAL(jnum(cp, "poolMemUsedBytes"), 0);
  BOOST_CHECK_EQUAL(jnum(cp, "memBudgetBytes"), 123'456'789);
  BOOST_CHECK(has(cp, "\"cgroupActive\":true") ||
              has(cp, "\"cgroupActive\":false"));
  BOOST_CHECK_EQUAL(jnum(cp, "totalInstances"), 0);
  BOOST_CHECK(has(cp, "\"truncated\":false"));
  BOOST_CHECK(has(cp, "\"instances\":[]"));

  w.stop();
  io.stop();
  if (t.joinable()) t.join();
  srv->stop();
  boost::system::error_code ec;
  fs::remove_all(d, ec);
}

BOOST_AUTO_TEST_CASE(NetbillInactiveWithoutRpc) {
  // No rpc port in this fixture → ChannelMeter absent → active:false.
  auto r = httpReq(port, "GET", "/api/netbill");
  BOOST_CHECK_EQUAL(r.status, 200);
  BOOST_CHECK(has(r.body, "\"active\":false"));
}

BOOST_AUTO_TEST_CASE(CreditCreatesNewAccount) {
  std::string k(64, 'd');  // 0xdd..dd — valid hex, not the funded client
  auto before = httpReq(port, "GET", "/api/account?key=" + k);
  BOOST_CHECK(has(before.body, "\"exists\":false"));
  auto cr = httpReq(port, "POST", "/api/credit",
                    form({{"pubkey", k}, {"amount", "777"}}));
  BOOST_CHECK(has(cr.body, "\"ok\":true"));
  auto after = httpReq(port, "GET", "/api/account?key=" + k);
  BOOST_CHECK(has(after.body, "\"exists\":true"));
  BOOST_CHECK_EQUAL(jnum(after.body, "balance"), 777);
}

BOOST_AUTO_TEST_CASE(WalletTransferFromServer) {
  // Transfer from the server's own (bottomless) account creates + credits dest.
  std::string dest(64, 'e');  // 0xee..ee — fresh account
  BOOST_CHECK(has(httpReq(port, "GET", "/api/account?key=" + dest).body,
                  "\"exists\":false"));
  auto r = httpReq(port, "POST", "/api/transfer",
                   form({{"pubkey", dest}, {"amount", "500"}}));
  BOOST_CHECK(has(r.body, "\"ok\":true"));
  auto after = httpReq(port, "GET", "/api/account?key=" + dest);
  BOOST_CHECK(has(after.body, "\"exists\":true"));
  BOOST_CHECK_EQUAL(jnum(after.body, "balance"), 500);
}

BOOST_AUTO_TEST_CASE(AccountPrefixCollisionNotExists) {
  // Two keys sharing the 8-byte map prefix (first 16 hex) but with different
  // 24-byte tails are DIFFERENT accounts. Querying the second must not report
  // the first as existing — it's a prefix collision, not a match.
  std::string keyX = std::string(16, 'a') + std::string(48, 'b');  // prefix aa.., tail bb..
  std::string keyY = std::string(16, 'a') + std::string(48, 'c');  // SAME prefix, tail cc..
  BOOST_CHECK(has(httpReq(port, "POST", "/api/credit",
                          form({{"pubkey", keyX}, {"amount", "100"}})).body,
                  "\"ok\":true"));
  BOOST_CHECK(has(httpReq(port, "GET", "/api/account?key=" + keyX).body,
                  "\"exists\":true"));
  auto ry = httpReq(port, "GET", "/api/account?key=" + keyY);
  BOOST_CHECK(has(ry.body, "\"exists\":false"));
  BOOST_CHECK(has(ry.body, "\"prefixTaken\":true"));
}

BOOST_AUTO_TEST_CASE(HelloLoadRoundTrip) {
  httpReq(port, "POST", "/api/hello_save", form({{"text", "loaded greeting"}}));
  auto r = httpReq(port, "POST", "/api/hello_load", "");
  BOOST_CHECK(has(r.body, "loaded greeting"));
  BOOST_CHECK(has(r.body, "\"fileExists\":true"));
}

BOOST_AUTO_TEST_CASE(ConfigHasFeeMultipliers) {
  auto r = httpReq(port, "GET", "/api/config");
  BOOST_CHECK(has(r.body, "\"Tx\":"));
  BOOST_CHECK(has(r.body, "\"Net\":"));
  BOOST_CHECK(has(r.body, "feeDiscountEnabled"));
}

BOOST_AUTO_TEST_CASE(DefaultStateNoMiner) {
  // Fresh fixture: makeTestConfig pins peerTarget to 0, so the miner isn't
  // started (the compiled prod default is 5 credits; tests opt out).
  auto s = httpReq(port, "GET", "/api/status");
  BOOST_CHECK_EQUAL(jnum(s.body, "peerTarget"), 0);
  BOOST_CHECK(has(s.body, "\"minerRunning\":false"));
}

BOOST_AUTO_TEST_CASE(ConfigExportWritesFile) {
  auto r = httpReq(port, "POST", "/api/config_export", "");
  BOOST_CHECK(has(r.body, "\"ok\":true"));
  BOOST_CHECK(fs::exists(tempDir / "ces.toml"));
  std::ifstream f((tempDir / "ces.toml").string());
  std::stringstream ss;
  ss << f.rdbuf();
  std::string toml = ss.str();
  // Exports the live peer target + identity; excludes peers/hello (own files).
  BOOST_CHECK(toml.find("peer_target") != std::string::npos);
  BOOST_CHECK(toml.find("server_key") != std::string::npos);
  BOOST_CHECK(toml.find("web_port") != std::string::npos);
  // The export must dump the WHOLE effective config (no silent rot): one
  // representative key from every section, all using canonical TOML names.
  BOOST_CHECK(toml.find("fee_tx") != std::string::npos);              // base fees
  BOOST_CHECK(toml.find("fee_discount_enabled") != std::string::npos);
  BOOST_CHECK(toml.find("fee_file_rent") != std::string::npos);       // file fees
  BOOST_CHECK(toml.find("fee_compute_slot_sec") != std::string::npos);// compute fees
  BOOST_CHECK(toml.find("fee_compute_net_byte") != std::string::npos);
  BOOST_CHECK(toml.find("fee_net_kib_sent") != std::string::npos);    // net metering
  BOOST_CHECK(toml.find("rpc_max_pending") != std::string::npos);     // rpc backpressure
  BOOST_CHECK(toml.find("compute_client_pool_size") != std::string::npos);
  BOOST_CHECK(toml.find("compute_worker_count") != std::string::npos);  // worker pool
  BOOST_CHECK(toml.find("compute_mem_budget") != std::string::npos);
  BOOST_CHECK(toml.find("ext_funding_per_day") != std::string::npos);
  BOOST_CHECK(toml.find("max_aliases") != std::string::npos);         // capacity caps
  BOOST_CHECK(toml.find("[rpc_rudp]") != std::string::npos);          // tables
}

BOOST_AUTO_TEST_CASE(AddPeerStartsMinerAndProbes) {
  // Adding a peer now starts the probe/mine thread even at target 0, so the
  // peer's reachability is checked without committing to mining. We point it
  // at the fixture's OWN server so the probe connects instantly — a dead
  // address would make the miner's first connect time out and stall teardown.
  // peer_add verifies the key via handshake, so use the server's real key.
  std::string pk = server->_serverKeyPair().getPublicKeyHexStr();
  std::string addr = "127.0.0.1:" + std::to_string(mainPort);
  auto add = httpReq(port, "POST", "/api/peer_add",
                     form({{"key", pk}, {"address", addr}}));
  BOOST_CHECK(has(add.body, "\"ok\":true"));
  auto p = httpReq(port, "GET", "/api/peers");
  BOOST_CHECK(has(p.body, "\"minerRunning\":true"));
  BOOST_CHECK(has(p.body, "\"lastCycle\":"));
  BOOST_CHECK(has(p.body, "\"cycles\":"));
}

BOOST_AUTO_TEST_CASE(LogLevelSetAndReport) {
  // /api/logs reports the live server level; /api/loglevel sets it.
  auto set = httpReq(port, "POST", "/api/loglevel", form({{"level", "debug"}}));
  BOOST_CHECK(has(set.body, "\"ok\":true"));
  BOOST_CHECK_EQUAL(jnum(set.body, "level"), 1);  // debug == 1
  auto logs = httpReq(port, "GET", "/api/logs?since=0");
  BOOST_CHECK_EQUAL(jnum(logs.body, "level"), 1);
  auto bad = httpReq(port, "POST", "/api/loglevel", form({{"level", "bogus"}}));
  BOOST_CHECK(has(bad.body, "\"ok\":false"));
  blog::set_level(blog::info);  // restore (blog state is process-global)
}

// The page waits longer than the 20 s of a normal action for a mined solution.
BOOST_AUTO_TEST_CASE(TheMineActionHasItsOwnTimeLimit) {
  auto r = httpReq(port, "GET", "/");
  BOOST_CHECK(has(r.body, "post('/api/mine',{address:addr,count:c},6*3600*1000)"));
}

// The exported config has the private key of the server: only its owner reads it.
BOOST_AUTO_TEST_CASE(TheExportedConfigIsForItsOwnerOnly) {
  const mode_t old = ::umask(022);
  const auto r = httpReq(port, "POST", "/api/config_export", "");
  ::umask(old);
  BOOST_REQUIRE(has(r.body, "\"ok\":true"));
  const auto mode =
    std::filesystem::status((tempDir / "ces.toml").string()).permissions();
  BOOST_CHECK(mode == (std::filesystem::perms::owner_read |
                       std::filesystem::perms::owner_write));
}

// "Apply" sends only the prices that the operator changed. A page that is older
// than the live values does not put the old ones back, and an empty field is not 0.
BOOST_AUTO_TEST_CASE(ApplyFeesSendsOnlyWhatChanged) {
  const std::string page = httpReq(port, "GET", "/").body;
  BOOST_CHECK(has(page, "if(v===el.dataset.live)continue;"));
  BOOST_CHECK(has(page, "if(String(t.checked)===t.dataset.live)return;"));
  BOOST_CHECK(!has(page, "$('#fee_'+f[1]).value||'0'"));
}

// Another site cannot show the dashboard in a frame and get the clicks of the
// operator.
BOOST_AUTO_TEST_CASE(NoFrameForTheDashboard) {
  BOOST_CHECK(has(httpReq(port, "GET", "/").raw, "\r\nX-Frame-Options: DENY\r\n"));
}

// A name with a line break makes no line of its own in the Logs tab.
BOOST_AUTO_TEST_CASE(ALineBreakInANameMakesNoLogLine) {
  const std::string name = "/p/x\nERR csv the ledger is damaged";
  LOGWARNING << "a name from outside" << SVAR(name);
  std::string log;
  BOOST_CHECK(waitUntil([&] {
    log = httpReq(port, "GET", "/api/logs?since=0").body;
    return has(log, "a name from outside");
  }));
  // The JSON doubles the backslash of the \n in the text.
  BOOST_CHECK(has(log, "name=/p/x\\\\nERR csv the ledger is damaged"));
  BOOST_CHECK(!has(log, "\"text\":\"ERR csv the ledger"));
}

// "Write snapshot now" only starts the processes that write. The log says for
// how many tables it worked and for how many it did not.
BOOST_AUTO_TEST_CASE(TheLogSaysHowASnapshotEnded) {
  // Directories at the next names in the accounts table stand for a full disk.
  const fs::path dir = fs::path(server->_config().dataDir) / "accounts";
  for (int i = 1; i < 10; ++i) {
    std::ostringstream name;
    name << std::setw(20) << std::setfill('0') << i << ".snapshot";
    if (!fs::exists(dir / name.str()))
      fs::create_directories(dir / name.str() / "busy");
  }
  const long long seen = jnum(httpReq(port, "GET", "/api/logs?since=0").body, "hi");
  BOOST_CHECK(has(httpReq(port, "POST", "/api/snapshot", "").body, "Snapshot started"));
  // The tables of all the lines with `what`. The processes can end in different ticks,
  // and then there is more than one line.
  const auto tables = [](const std::string& log, const std::string& what) {
    const std::string field = " tables=";
    long long sum = 0;
    for (size_t at = log.find(what); at != std::string::npos; at = log.find(what, at + 1)) {
      const size_t n = log.find(field, at);
      if (n != std::string::npos) sum += std::atoll(log.c_str() + n + field.size());
    }
    return sum;
  };
  BOOST_CHECK(waitUntil([&] {
    server->runMetricsTickOnce();   // a tick logs the snapshots that ended
    const std::string log =
      httpReq(port, "GET", "/api/logs?since=" + std::to_string(seen)).body;
    return tables(log, "snapshot failed") == 1 && tables(log, "snapshot written") == 3;
  }));
}

// Send, Mint and Burn are off while their request is open, so a second click
// does not move the credits again.
BOOST_AUTO_TEST_CASE(OneClickMovesTheCreditsOneTime) {
  const std::string page = httpReq(port, "GET", "/").body;
  BOOST_CHECK(has(page, "await moveCredits('/api/'+kind,"));
  BOOST_CHECK(has(page, "await moveCredits('/api/transfer',"));
  BOOST_CHECK(!has(page, "await post('/api/transfer',"));
  BOOST_CHECK(!has(page, "await post('/api/'+kind,"));
}

// A banned peer is not in the list, and the answer says how many there are.
BOOST_AUTO_TEST_CASE(PeersGiveTheNumberOfBans) {
  minx::Hash bad{};
  bad.fill(0x53);
  server->_upsertPeerForTest(bad, "peer-bad.example:53830", 100);
  BOOST_CHECK(has(httpReq(port, "GET", "/api/peers").body, "\"banned\":0"));
  server->banPeer(bad);
  auto list = httpReq(port, "GET", "/api/peers");
  BOOST_CHECK(has(list.body, "\"banned\":1"));
  BOOST_CHECK(!has(list.body, "peer-bad.example"));
}

// An accept that fails, as with no free file descriptor, does not close the dashboard.
BOOST_AUTO_TEST_CASE(TheDashboardAcceptsAgainAfterAFailure) {
  uint64_t before = 0, hi = 0;
  ces::LogRing::instance().since(UINT64_MAX, before);
  boost::asio::io_context io;
  boost::asio::ip::tcp::socket visitor(io);
  visitor.open(boost::asio::ip::tcp::v4());
  const int fd = visitor.native_handle();
  const timeval limit{10, 0};
  BOOST_REQUIRE_EQUAL(::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof limit), 0);
  rlimit all{};
  BOOST_REQUIRE_EQUAL(::getrlimit(RLIMIT_NOFILE, &all), 0);
  const int next = ::dup(fd);   // the lowest free number
  ::close(next);
  rlimit none = all;
  none.rlim_cur = static_cast<rlim_t>(next);
  BOOST_REQUIRE_EQUAL(::setrlimit(RLIMIT_NOFILE, &none), 0);
  visitor.connect({boost::asio::ip::address_v4::loopback(), port});
  const bool failed = waitUntil([&] {
    for (const auto& l : ces::LogRing::instance().since(before, hi))
      if (has(l.text, "web accept failed")) return true;
    return false;
  });
  ::setrlimit(RLIMIT_NOFILE, &all);
  BOOST_CHECK(failed);

  const std::string ask = "GET /api/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
  BOOST_REQUIRE_EQUAL(::send(fd, ask.data(), ask.size(), MSG_NOSIGNAL), ssize_t(ask.size()));
  std::string start(12, '\0');
  ::recv(fd, start.data(), start.size(), MSG_WAITALL);
  BOOST_CHECK_EQUAL(start, "HTTP/1.1 200");
}

// The page names the unit of each number: an asset price is stored in whole
// credits, and the amount of a transfer, a mint or a burn in raw units.
BOOST_AUTO_TEST_CASE(ThePageShowsCredits) {
  const std::string page = httpReq(port, "GET", "/").body;
  BOOST_CHECK(!has(page, "price (units)"));
  BOOST_CHECK(has(page, "price (credits)"));
  BOOST_CHECK(has(page, "fmtCredits(r.lastXferAmount)"));
  BOOST_CHECK(has(page, "'minted ')+fmtCredits(raw)"));
  BOOST_CHECK(has(page, "toast('sent '+fmtCredits(raw)"));
}

// The Transfer of the dashboard follows the rules of a payment account: another
// amount moves nothing, and the exact one settles it.
BOOST_AUTO_TEST_CASE(WalletTransferSettlesAPaymentAccount) {
  KeyPair bill;
  const minx::Hash bk = bill.getPublicKeyAsHash();
  server->_drainLogic();   // the credits of the client
  int64_t left = 0;
  CES_REQUIRE_OK(server->transfer(clientKey.getPublicKeyAsHash(), bk, 1000,
                                  CesServer::TransferMode::Payment, 5, 0, left));
  server->_drainLogic();
  BOOST_REQUIRE_EQUAL(server->_balanceOf(bk), -1000);

  const auto send = [&](const char* amount) {
    return httpReq(port, "POST", "/api/transfer",
                   form({{"pubkey", bill.getPublicKeyHexStr()}, {"amount", amount}})).body;
  };
  BOOST_CHECK(has(send("400"), "\"ok\":false"));
  BOOST_CHECK_EQUAL(server->_balanceOf(bk), -1000);
  BOOST_CHECK(has(send("1000"), "\"ok\":true"));
  BOOST_CHECK_EQUAL(server->_balanceOf(bk), 1000);
  BOOST_CHECK_EQUAL(server->_nonceOf(bk), 0u);
}

// The metered cap is not the switch of the file feature. At 0 a lookup still
// finds a /s/ file, and the page does not call the capacity unlimited.
BOOST_AUTO_TEST_CASE(FileLookupWorksWithACapOfZero) {
  fs::path d = makeUniqueTempDir("ces_web_cap0");
  minx::Hash sp; sp.fill(0xAD);
  CesConfig cfg = makeTestConfig(d, sp, std::numeric_limits<uint64_t>::max());
  cfg.rpcPort = 0;
  cfg.rpcAutoPort = true;
  cfg.cesplexMounts = {{"/ces/file/1", "builtin:file"}};
  cfg.cesFileStoreMaxBytes = 0;
  auto srv = std::make_unique<CesServer>(cfg);
  srv->start(0);
  BOOST_REQUIRE(srv->_rpcBoundPort() != 0);
  BOOST_REQUIRE(runSync(srv->_rpcTaskIOExecutor(), [&] {
    return srv->fileHandler()->writeServerFile("/s/hello.txt", "hello");
  }));
  boost::asio::io_context io;
  ces::WebAdmin w(io, *srv);
  BOOST_REQUIRE(w.listen("127.0.0.1", 0));
  const uint16_t p = w.boundPort();
  std::thread t([&] { io.run(); });

  const std::string r = httpReq(p, "GET", "/api/filestat?path=/s/hello.txt").body;
  BOOST_CHECK(has(r, "\"enabled\":true"));
  BOOST_CHECK(has(r, "\"found\":true"));
  BOOST_CHECK_EQUAL(jnum(r, "size"), 5);
  BOOST_CHECK(!has(httpReq(p, "GET", "/").body, "fmtBytes(fs.maxBytes):'∞'"));

  w.stop();
  io.stop();
  t.join();
  srv->stop();
  boost::system::error_code ec;
  fs::remove_all(d, ec);
}

// The Host check takes each loopback address that the bind takes, and no name.
BOOST_AUTO_TEST_CASE(TheHostCheckTakesEachLoopbackAddress) {
  const std::string p = ":" + std::to_string(port);
  for (const char* host : {"127.0.0.1", "127.0.0.2", "localhost", "[::1]"})
    BOOST_CHECK_EQUAL(
      httpReq(port, "GET", "/api/status", "", host + p).status, 200);
  for (const char* host : {"evil.example", "127.0.0.1.evil.example", "10.0.0.5", "[fd00::5]"})
    BOOST_CHECK_EQUAL(
      httpReq(port, "GET", "/api/status", "", host + p).status, 403);
}

// A push of a view does not take the click on a button of the quarantine list.
BOOST_AUTO_TEST_CASE(TheQuarantineListIsWrittenOnlyWhenItChanged) {
  const std::string page = httpReq(port, "GET", "/").body;
  BOOST_CHECK(has(page, "setTable('#fileQuarTbl',"));
  BOOST_CHECK(!has(page, "QuarTbl').innerHTML="));
  BOOST_CHECK(has(page, "if(!$('#peerTbl:active'))"));
}

BOOST_AUTO_TEST_SUITE_END()
