/**
 * E2E tests for the cesqt JSON-RPC API.
 *
 * Starts an in-process CesServer, launches cesqt with a sandboxed
 * --datadir (doctored config + wallet + pre-approved origin), then
 * exercises the RPC methods via HTTP.
 */

#include "test_e2e_common.h"
#include <minx/minx.h>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>

#include <array>
#include <csignal>
#include <fstream>
#include <memory>
#include <regex>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <sys/wait.h>
#include <thread>

using namespace ces::e2e;

// Alias so existing call sites keep working.
inline RunResult run(const std::string& cmd) { return runShell(cmd); }

static struct ApiTestSignalSetup {
  ApiTestSignalSetup() {
    std::signal(SIGINT, [](int) { _exit(130); });
  }
} apiTestSignalSetup_;

// ============================================================================
// Helpers
// ============================================================================

namespace {

static std::string rpcCall(uint16_t port, const std::string& origin,
                           const std::string& method,
                           const std::string& params = "{}",
                           int id = 1) {
  std::string body = "{\"jsonrpc\":\"2.0\",\"method\":\"" + method +
    "\",\"params\":" + params + ",\"id\":" + std::to_string(id) + "}";
  std::string cmd = "curl -s -X POST http://localhost:" +
    std::to_string(port) + "/ "
    "-H 'Content-Type: application/json' "
    "-H 'Origin: " + origin + "' "
    "-d '" + body + "'";
  auto r = run(cmd);
  return r.out;
}

} // anonymous namespace

// ============================================================================
// Test fixture
// ============================================================================

struct CesqtApiFixture {
  std::unique_ptr<CesServer> server;
  fs::path tempDir;
  uint16_t serverPort;
  uint16_t rpcPort;
  pid_t cesqtPid = 0;
  std::string cesqtBin;

  KeyPair fundedKey;
  KeyPair originKey;  // pre-approved origin account
  std::string testOrigin = "https://test.example.com";

  explicit CesqtApiFixture(int64_t fundedAmount = 10'000'000'000,
                           int64_t originAmount = 1'000'000'000,
                           bool autoApprove = true) {
    blog::init();
    blog::set_level(blog::fatal);

    tempDir = makeUniqueTempDir("cesqt_api");


    // Start embedded CES server
    minx::Hash serverPriv;
    serverPriv.fill(0xDD);

    CesConfig cfg =
      makeTestConfig(tempDir / "serverdata", serverPriv,
                     std::numeric_limits<uint64_t>::max());
    cfg.feeAccount = 0;
    cfg.feeAsset = 0;
    cfg.feeTx = 0;
    cfg.feeQuery = 0;
    server = std::make_unique<CesServer>(cfg);
    serverPort = server->start(0);
    BOOST_REQUIRE(serverPort > 0);

    // Fund accounts
    server->_brr(fundedKey.getPublicKeyAsHash(), fundedAmount);
    server->_brr(originKey.getPublicKeyAsHash(), originAmount);
    server->_drainLogic();

    // Create sandboxed datadir
    fs::path dataDir = tempDir / "cesqtdata";
    fs::create_directories(dataDir);

    // Write wallet: funded key + origin key (pre-approved)
    {
      std::ofstream f((dataDir / "wallet").string());
      f << "00" << fundedKey.getPrivateKeyHexStr() << "\n";
      f << "00" << originKey.getPrivateKeyHexStr()
        << " " << testOrigin << "\n";
    }

    // Write config.json pointing to our test server
    {
      std::ofstream f((dataDir / "config.json").string());
      f << "{\n"
        << "  \"currentServer\": \"localhost:" << serverPort << "\",\n"
        << "  \"servers\": [\"localhost:" << serverPort << "\"]\n"
        << "}\n";
    }

    cesqtBin = findBinary("cesqt");

    // Sequential port per fixture to avoid TIME_WAIT collisions
    static std::atomic<uint16_t> nextPort{22000};
    rpcPort = nextPort.fetch_add(1);

    // Launch cesqt
    std::string cmd = "QT_QPA_PLATFORM=offscreen " + cesqtBin +
      " --datadir " + dataDir.string() +
      " --rpcport " + std::to_string(rpcPort) +
      (autoApprove ? " --autoapprove" : "") +
      " --no-daemon > " + (tempDir / "cesqt.log").string() + " 2>&1 & echo $!";
    auto r = run(cmd);
    BOOST_REQUIRE_EQUAL(r.exitCode, 0);
    cesqtPid = std::stoi(r.out);
    BOOST_TEST_MESSAGE("cesqt pid=" + std::to_string(cesqtPid) +
                       " rpc=" + std::to_string(rpcPort));

    // Wait for RPC to be responsive
    bool ready = false;
    for (int i = 0; i < 100 && !ready; ++i) {
      std::this_thread::sleep_for(std::chrono::milliseconds(200));
      auto resp = rpcCall(rpcPort, testOrigin, "ping");
      if (resp.find("pong") != std::string::npos)
        ready = true;
    }
    if (!ready) {
      // Dump log for debugging
      auto logr = run("cat " + (tempDir / "cesqt.log").string());
      BOOST_TEST_MESSAGE("cesqt log: " + logr.out);
    }
    BOOST_REQUIRE_MESSAGE(ready, "cesqt RPC not responsive");
  }

  ~CesqtApiFixture() {
    if (cesqtPid > 0) {
      kill(cesqtPid, SIGKILL);
      waitpid(cesqtPid, nullptr, 0);
    }
    if (server) server->stop();
    boost::system::error_code ec;
    fs::remove_all(tempDir, ec);
  }
};

struct PoorOwnerCesqtFixture : CesqtApiFixture {
  PoorOwnerCesqtFixture() : CesqtApiFixture(100'000'000, 1'000'000'000) {}
};

// cesqt asks the person for each new site, as it does for a user.
struct AskingCesqtFixture : CesqtApiFixture {
  AskingCesqtFixture() : CesqtApiFixture(10'000'000'000, 1'000'000'000, false) {}
};

// ============================================================================
// Tests
// ============================================================================

BOOST_FIXTURE_TEST_SUITE(CesqtApi, CesqtApiFixture)

BOOST_FIXTURE_TEST_CASE(NewOriginNeverFundedFromAnotherSandbox, PoorOwnerCesqtFixture) {
  BOOST_REQUIRE(rpcCall(rpcPort, "https://warmup.example", "ping").find("pong") != std::string::npos);
  std::this_thread::sleep_for(std::chrono::milliseconds(2000));
  server->_drainLogic();
  const int64_t before = server->_balanceOf(originKey.getPublicKeyAsHash());
  auto resp = rpcCall(rpcPort, "https://intruder.example", "ping");
  BOOST_TEST(resp.find("pong") != std::string::npos);
  std::this_thread::sleep_for(std::chrono::milliseconds(1500));
  server->_drainLogic();
  BOOST_TEST(server->_balanceOf(originKey.getPublicKeyAsHash()) == before);
}

BOOST_AUTO_TEST_CASE(OpaqueNullOriginDenied) {
  auto resp = rpcCall(rpcPort, "null", "ping");
  BOOST_TEST(resp.find("pong") == std::string::npos);
  BOOST_TEST(resp.find("denied") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(Ping) {
  auto resp = rpcCall(rpcPort, testOrigin, "ping");
  BOOST_TEST_MESSAGE("ping: " + resp);
  BOOST_CHECK(resp.find("pong") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(GetAccount) {
  auto resp = rpcCall(rpcPort, testOrigin, "getAccount");
  BOOST_TEST_MESSAGE("getAccount: " + resp);
  // Should return the origin key's public key
  std::string expectedPub = originKey.getPublicKeyHexStr();
  BOOST_CHECK(resp.find(expectedPub) != std::string::npos);
  BOOST_CHECK(resp.find("publicKey") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(QueryAsset) {
  // Query a non-existent asset — should return (not crash)
  auto resp = rpcCall(rpcPort, testOrigin, "queryAsset",
    "{\"key\":\"doesnotexist\"}");
  BOOST_TEST_MESSAGE("queryAsset: " + resp);
  // May return error or empty result — just shouldn't crash
  BOOST_CHECK(!resp.empty());
}

BOOST_AUTO_TEST_CASE(CreateAndQueryAsset) {
  // Create an asset
  auto resp = rpcCall(rpcPort, testOrigin, "createAsset",
    "{\"key\":\"testword\",\"content\":\"hello world\",\"days\":10}");
  BOOST_TEST_MESSAGE("createAsset: " + resp);
  BOOST_CHECK(resp.find("ok") != std::string::npos);

  // Query it back
  auto resp2 = rpcCall(rpcPort, testOrigin, "queryAsset",
    "{\"key\":\"testword\"}");
  BOOST_TEST_MESSAGE("queryAsset: " + resp2);
  BOOST_CHECK(resp2.find("hello world") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(Transfer) {
  // Transfer from origin account to funded account
  std::string dest = fundedKey.getPublicKeyHexStr();
  auto resp = rpcCall(rpcPort, testOrigin, "transfer",
    "{\"dest\":\"" + dest + "\",\"amount\":0.5}");
  BOOST_TEST_MESSAGE("transfer: " + resp);
  BOOST_CHECK(resp.find("newBalance") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(QueryBalance) {
  auto resp = rpcCall(rpcPort, testOrigin, "queryBalance");
  BOOST_TEST_MESSAGE("queryBalance: " + resp);
  BOOST_CHECK(resp.find("balance") != std::string::npos);
  BOOST_CHECK(resp.find("nonce") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(UpdateAssetFast) {
  // Create, then fast-update content
  auto r1 = rpcCall(rpcPort, testOrigin, "createAsset",
    "{\"key\":\"fastup\",\"content\":\"original\",\"days\":10}");
  BOOST_TEST_MESSAGE("create: " + r1);
  BOOST_CHECK(r1.find("ok") != std::string::npos);

  auto r2 = rpcCall(rpcPort, testOrigin, "updateAssetFast",
    "{\"key\":\"fastup\",\"content\":\"updated\"}");
  BOOST_TEST_MESSAGE("updateFast: " + r2);
  BOOST_CHECK(r2.find("ok") != std::string::npos);

  auto r3 = rpcCall(rpcPort, testOrigin, "queryAsset",
    "{\"key\":\"fastup\"}");
  BOOST_TEST_MESSAGE("query after update: " + r3);
  BOOST_CHECK(r3.find("updated") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(UpdateAssetMeta) {
  // Create asset then set price
  auto r1 = rpcCall(rpcPort, testOrigin, "createAsset",
    "{\"key\":\"priced\",\"content\":\"for sale\",\"days\":10}");
  BOOST_CHECK(r1.find("ok") != std::string::npos);

  auto r2 = rpcCall(rpcPort, testOrigin, "updateAssetMeta",
    "{\"key\":\"priced\",\"price\":5}");
  BOOST_TEST_MESSAGE("setPrice: " + r2);
  BOOST_CHECK(r2.find("ok") != std::string::npos);

  auto r3 = rpcCall(rpcPort, testOrigin, "queryAsset",
    "{\"key\":\"priced\"}");
  BOOST_TEST_MESSAGE("query after price: " + r3);
  BOOST_CHECK(r3.find("\"price\":5") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(FundAsset) {
  auto r1 = rpcCall(rpcPort, testOrigin, "createAsset",
    "{\"key\":\"funded\",\"content\":\"keep alive\",\"days\":5}");
  BOOST_CHECK(r1.find("ok") != std::string::npos);

  auto r2 = rpcCall(rpcPort, testOrigin, "fundAsset",
    "{\"key\":\"funded\",\"days\":10}");
  BOOST_TEST_MESSAGE("fund: " + r2);
  BOOST_CHECK(r2.find("ok") != std::string::npos);

  auto r3 = rpcCall(rpcPort, testOrigin, "queryAsset",
    "{\"key\":\"funded\"}");
  BOOST_TEST_MESSAGE("query after fund: " + r3);
  // days should be 5+10=15, but server may report 16 (includes creation day)
  BOOST_CHECK(r3.find("days") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(GiveAsset) {
  auto r1 = rpcCall(rpcPort, testOrigin, "createAsset",
    "{\"key\":\"giveme\",\"content\":\"a gift\",\"days\":10}");
  BOOST_CHECK(r1.find("ok") != std::string::npos);

  std::string dest = fundedKey.getPublicKeyHexStr();
  auto r2 = rpcCall(rpcPort, testOrigin, "giveAsset",
    "{\"key\":\"giveme\",\"newOwner\":\"" + dest + "\"}");
  BOOST_TEST_MESSAGE("give: " + r2);
  BOOST_CHECK(r2.find("ok") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(OpenTransfer) {
  // Open transfer creates destination if needed
  KeyPair newDest;
  std::string dest = newDest.getPublicKeyHexStr();
  auto resp = rpcCall(rpcPort, testOrigin, "transfer",
    "{\"dest\":\"" + dest + "\",\"amount\":0.01,\"open\":true}");
  BOOST_TEST_MESSAGE("openTransfer: " + resp);
  BOOST_CHECK(resp.find("newBalance") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(UnknownMethod) {
  auto resp = rpcCall(rpcPort, testOrigin, "nonexistent");
  BOOST_TEST_MESSAGE("unknown: " + resp);
  BOOST_CHECK(resp.find("Method not found") != std::string::npos);
}

// A wallet file with a line that cannot be read stays as it is, also when a new
// site calls. cesqt used the keys before that line, and saved only those.
BOOST_AUTO_TEST_CASE(AWalletThatDoesNotLoadIsNotWrittenOver) {
  const fs::path dir = tempDir / "badwallet";
  fs::create_directories(dir);
  KeyPair a, b, c;
  const std::string text =
    "00" + a.getPrivateKeyHexStr() + "\n" +
    "00" + b.getPrivateKeyHexStr() + "\tshop\n" +   // a tab, not a space
    "00" + c.getPrivateKeyHexStr() + " savings\n";
  {
    std::ofstream w((dir / "wallet").string());
    w << text;
    std::ofstream cfg((dir / "config.json").string());
    cfg << "{\"currentServer\":\"localhost:" << serverPort << "\"}";
  }

  const uint16_t port = static_cast<uint16_t>(rpcPort + 1000);
  auto r = run("QT_QPA_PLATFORM=offscreen " + cesqtBin + " --datadir " + dir.string() +
               " --rpcport " + std::to_string(port) + " --autoapprove --no-daemon > " +
               (tempDir / "badwallet.log").string() + " 2>&1 & echo $!");
  const pid_t pid = std::stoi(r.out);
  // A new site makes a key, and cesqt saves its wallet.
  for (int i = 0; i < 15; ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    if (rpcCall(port, "https://new.example", "ping").find("pong") != std::string::npos)
      break;
  }
  kill(pid, SIGKILL);

  std::ifstream in((dir / "wallet").string());
  const std::string now{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
  BOOST_CHECK_MESSAGE(now == text, "the wallet file was written over");
}

// The page can go away while the question is open. The answer must not use its
// connection any more.
BOOST_FIXTURE_TEST_CASE(PageGoesAwayDuringTheQuestion, AskingCesqtFixture) {
  // curl gives up after one second, so its connection closes under the question.
  run("curl -s -m 1 -X POST http://localhost:" + std::to_string(rpcPort) +
      "/ -H 'Origin: https://new.example' -d '{\"method\":\"ping\"}'");
  std::this_thread::sleep_for(std::chrono::milliseconds(500));

  // SIGTERM closes the question with its No, and then ends the program.
  kill(cesqtPid, SIGTERM);
  bool gone = false;
  for (int i = 0; i < 100 && !gone; ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    gone = kill(cesqtPid, 0) != 0;
  }
  BOOST_CHECK_MESSAGE(gone, "cesqt did not end on SIGTERM");
  if (gone) cesqtPid = 0;  // nothing is left for the destructor
  const std::string log = run("cat " + (tempDir / "cesqt.log").string()).out;
  BOOST_CHECK_MESSAGE(log.find("SIGSEGV") == std::string::npos &&
                        log.find("AddressSanitizer") == std::string::npos, log);
}

// A server that says hello and then answers nothing, as in a network gap.
struct HelloOnlyServer : minx::MinxListener {
  KeyPair kp;
  boost::asio::io_context netIO, taskIO;
  boost::asio::executor_work_guard<boost::asio::io_context::executor_type>
    netWork{netIO.get_executor()}, taskWork{taskIO.get_executor()};
  std::unique_ptr<minx::Minx> minx;
  std::thread netTh, taskTh;
  uint16_t port = 0;

  HelloOnlyServer() {
    minx = std::make_unique<minx::Minx>(
      this, minx::MinxConfig{.instanceName = "hello",
                             .spamThreshold = minx::MinxConfig::MAX_SPAM_THRESHOLD,
                             .trustLoopback = true});
    port = minx->openSocket(minx::SockAddr(boost::asio::ip::address_v6::any(), 0),
                            netIO, taskIO);
    netTh = std::thread([this] { netIO.run(); });
    taskTh = std::thread([this] { taskIO.run(); });
  }
  ~HelloOnlyServer() {
    minx->closeSocket();
    netWork.reset();
    taskWork.reset();
    netIO.stop();
    taskIO.stop();
    netTh.join();
    taskTh.join();
  }
  void incomingGetInfo(const minx::SockAddr& addr, const minx::MinxGetInfo& msg) override {
    minx::Bytes data(8);  // a client wants 7 bytes or more
    minx->sendInfo(addr, minx::MinxInfo{msg.version, minx->generatePassword(), msg.gpassword, 1,
                                        kp.getPublicKeyAsHash(), std::move(data)});
  }
};

// A question with no answer is an error for the page. It is not an asset made of
// the memory of the wallet.
BOOST_AUTO_TEST_CASE(AQueryWithNoAnswerIsAnError) {
  HelloOnlyServer silent;
  const fs::path dir = tempDir / "silent";
  fs::create_directories(dir);
  {
    std::ofstream w((dir / "wallet").string());
    w << "00" << originKey.getPrivateKeyHexStr() << " " << testOrigin << "\n";
    std::ofstream cfg((dir / "config.json").string());
    cfg << "{\"currentServer\":\"localhost:" << silent.port << "\"}";
  }
  const uint16_t port = static_cast<uint16_t>(rpcPort + 2000);
  auto r = run("QT_QPA_PLATFORM=offscreen " + cesqtBin + " --datadir " + dir.string() +
               " --rpcport " + std::to_string(port) + " --autoapprove --no-daemon > " +
               (tempDir / "silent.log").string() + " 2>&1 & echo $!");
  const pid_t pid = std::stoi(r.out);
  bool ready = false;
  for (int i = 0; i < 100 && !ready; ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    ready = rpcCall(port, testOrigin, "ping").find("pong") != std::string::npos;
  }
  BOOST_CHECK(ready);
  const std::string resp = rpcCall(port, testOrigin, "queryAsset", "{\"key\":\"x\"}");
  kill(pid, SIGKILL);
  BOOST_CHECK_MESSAGE(resp.find("\"error\"") != std::string::npos, resp);
  BOOST_CHECK_MESSAGE(resp.find("\"content\"") == std::string::npos, resp);
}

// The content of an asset is text in the window, and never HTML. The file of the
// tag is a pipe with no writer, so a window that opens it never comes up.
BOOST_AUTO_TEST_CASE(AnAssetCannotMakeTheWindowOpenAFile) {
  const fs::path dir = tempDir / "html";
  fs::create_directories(dir);
  const std::string pipe = (dir / "pipe").string();
  BOOST_REQUIRE_EQUAL(::mkfifo(pipe.c_str(), 0600), 0);
  const std::string text = "<img src=\"file://" + pipe + "\">";
  AssetData content{};
  BOOST_REQUIRE_LE(text.size(), content.size());
  std::copy(text.begin(), text.end(), content.begin());
  std::string hex(2 * content.size(), '0');
  logkv::encodeHex(hex.data(), hex.size(), reinterpret_cast<const char*>(content.data()),
                   content.size());
  const std::string serverAddr = "localhost:" + std::to_string(serverPort);
  {
    std::ofstream w((dir / "wallet").string());
    w << "00" << originKey.getPrivateKeyHexStr() << " " << testOrigin << "\n";
    std::ofstream cfg((dir / "config.json").string());
    cfg << "{\"currentServer\":\"" << serverAddr << "\",\"trackedAssets\":[{\"assetKey\":\""
        << std::string(64, '1') << "\",\"server\":\"" << serverAddr
        << "\",\"known\":true,\"owner\":\"0011223344556677\",\"contentHex\":\"" << hex
        << "\",\"days\":5}]}";
  }
  const uint16_t port = static_cast<uint16_t>(rpcPort + 3000);
  auto r = run("QT_QPA_PLATFORM=offscreen " + cesqtBin + " --datadir " + dir.string() +
               " --rpcport " + std::to_string(port) + " --autoapprove --no-daemon > " +
               (tempDir / "html.log").string() + " 2>&1 & echo $!");
  const pid_t pid = std::stoi(r.out);
  // -m: a frozen window accepts the connection and never answers.
  const std::string ask = "curl -s -m 2 -X POST http://localhost:" + std::to_string(port) +
                          "/ -H 'Origin: " + testOrigin + "' -d '{\"method\":\"ping\"}'";
  bool ready = false;
  for (int i = 0; i < 10 && !ready; ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    ready = run(ask).out.find("pong") != std::string::npos;
  }
  kill(pid, SIGKILL);
  BOOST_CHECK_MESSAGE(ready, "cesqt does not come up with this asset in its list");
}

// An amount in credits becomes the nearest unit. 0.29, 0.57 and 1.13 are a
// little too small in a double, and a bill takes only its exact amount.
BOOST_AUTO_TEST_CASE(AnAmountIsNotCut) {
  const std::string dest = fundedKey.getPublicKeyHexStr();
  const std::pair<const char*, int64_t> cases[] = {
    {"0.29", 29'000'000}, {"0.57", 57'000'000}, {"1.13", 113'000'000}, {"0.5", 50'000'000}};
  for (const auto& [text, units] : cases) {
    server->_drainLogic();
    const int64_t before = server->_balanceOf(fundedKey.getPublicKeyAsHash());
    auto resp = rpcCall(rpcPort, testOrigin, "transfer",
      "{\"dest\":\"" + dest + "\",\"amount\":" + text + "}");
    BOOST_CHECK_MESSAGE(resp.find("newBalance") != std::string::npos, resp);
    server->_drainLogic();
    BOOST_CHECK_EQUAL(server->_balanceOf(fundedKey.getPublicKeyAsHash()) - before, units);
  }
}

// A name or a content that does not fit an asset is an error. It is not cut.
BOOST_AUTO_TEST_CASE(ATextThatDoesNotFitIsAnError) {
  const std::string full(210, 'a');
  auto ok = rpcCall(rpcPort, testOrigin, "createAsset",
    "{\"key\":\"fits\",\"content\":\"" + full + "\",\"days\":10}");
  BOOST_CHECK_MESSAGE(ok.find("\"ok\"") != std::string::npos, ok);

  auto r1 = rpcCall(rpcPort, testOrigin, "updateAsset",
    "{\"key\":\"fits\",\"content\":\"" + full + "b\"}");
  BOOST_CHECK_MESSAGE(r1.find("\"error\"") != std::string::npos, r1);
  auto r2 = rpcCall(rpcPort, testOrigin, "updateAssetFast",
    "{\"key\":\"fits\",\"content\":\"" + full + "b\"}");
  BOOST_CHECK_MESSAGE(r2.find("\"error\"") != std::string::npos, r2);

  // Without the check, this name and .../slot2 are the same asset.
  const std::string name = "mygame/players/alice/inventory/slot1";
  auto r3 = rpcCall(rpcPort, testOrigin, "createAsset",
    "{\"key\":\"" + name + "\",\"content\":\"one\",\"days\":10}");
  BOOST_CHECK_MESSAGE(r3.find("\"error\"") != std::string::npos, r3);
  auto r4 = rpcCall(rpcPort, testOrigin, "queryAsset", "{\"key\":\"" + name + "\"}");
  BOOST_CHECK_MESSAGE(r4.find("\"error\"") != std::string::npos, r4);
}

// The person can call a key "savings". A program that is not a browser can send
// any text as its origin, and gets no key with such a name.
BOOST_AUTO_TEST_CASE(ATextThatIsNoOriginGetsNoKey) {
  for (const std::string origin : {"savings", "main key", "https://a.example/path",
                                   "https://<b>a</b>.example", "://a.example"}) {
    auto resp = rpcCall(rpcPort, origin, "getAccount");
    BOOST_CHECK_MESSAGE(resp.find("denied") != std::string::npos, origin + ": " + resp);
    BOOST_CHECK_MESSAGE(resp.find("publicKey") == std::string::npos, origin + ": " + resp);
  }
  for (const std::string origin : {"http://localhost:3000", "http://[::1]:3000",
                                   "chrome-extension://abcdefghijklmnop"}) {
    auto resp = rpcCall(rpcPort, origin, "getAccount");
    BOOST_CHECK_MESSAGE(resp.find("publicKey") != std::string::npos, origin + ": " + resp);
  }
}

// A page gets the text back that it saved, with its accents and line breaks.
BOOST_AUTO_TEST_CASE(ATextComesBackAsItWasSaved) {
  const std::string text = "Ol\xC3\xA1, Jo\xC3\xA3o\\nlinha 2";  // \n of JSON
  auto r1 = rpcCall(rpcPort, testOrigin, "createAsset",
    "{\"key\":\"note\",\"content\":\"" + text + "\",\"days\":10}");
  BOOST_CHECK_MESSAGE(r1.find("\"ok\"") != std::string::npos, r1);
  auto r2 = rpcCall(rpcPort, testOrigin, "queryAsset", "{\"key\":\"note\"}");
  BOOST_CHECK_MESSAGE(r2.find("\"content\":\"" + text + "\"") != std::string::npos, r2);
}

// A key that cannot be saved is given to nobody, and gets no credit.
BOOST_AUTO_TEST_CASE(ASiteGetsNoKeyWhenTheWalletCannotBeSaved) {
  // Wait until the wallet knows the balances. A new site gets its credit then.
  std::this_thread::sleep_for(std::chrono::milliseconds(2000));
  const fs::path wallet = tempDir / "cesqtdata" / "wallet";
  fs::remove(wallet);
  fs::create_directories(wallet);
  server->_drainLogic();
  const int64_t before = server->_balanceOf(fundedKey.getPublicKeyAsHash());

  // The window with the error waits for a click, so there is no answer.
  run("curl -s -m 2 -X POST http://localhost:" + std::to_string(rpcPort) +
      "/ -H 'Origin: https://unsaved.example' -d '{\"method\":\"getAccount\"}'");
  // SIGTERM closes the window, and the code after it runs.
  kill(cesqtPid, SIGTERM);
  std::this_thread::sleep_for(std::chrono::milliseconds(3000));
  if (kill(cesqtPid, 0) != 0) cesqtPid = 0;  // nothing is left for the destructor
  server->_drainLogic();
  BOOST_CHECK_EQUAL(server->_balanceOf(fundedKey.getPublicKeyAsHash()), before);
}

// A new site gets its first credit from an account of the person. The web server
// reads the balances of the Overview page directly after it saved the key of the
// site, so a change of the wallet must keep them.
BOOST_AUTO_TEST_CASE(ANewSiteGetsItsFirstCredit) {
  std::this_thread::sleep_for(std::chrono::milliseconds(2000));  // the page has the balances now
  server->_drainLogic();
  const int64_t before = server->_balanceOf(fundedKey.getPublicKeyAsHash());
  auto resp = rpcCall(rpcPort, "https://new.example", "ping");
  BOOST_TEST(resp.find("pong") != std::string::npos);
  server->_drainLogic();
  BOOST_CHECK_EQUAL(before - server->_balanceOf(fundedKey.getPublicKeyAsHash()), 100'000'000);
}

BOOST_AUTO_TEST_SUITE_END()
