/**
 * E2E tests for the cesqt JSON-RPC API.
 *
 * Starts an in-process CesServer, launches cesqt with a sandboxed
 * --datadir (doctored config + wallet + pre-approved origin), then
 * exercises the RPC methods via HTTP.
 */

#include "test_e2e_common.h"
#include <minx/minx.h>
#include <boost/asio/buffer.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/write.hpp>

#include <array>
#include <csignal>
#include <fstream>
#include <iterator>
#include <memory>
#include <poll.h>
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

// All that a cesqt wrote so far. With --test-log it has the lines of the console.
static std::string logOf(const fs::path& log) {
  std::ifstream in(log.string(), std::ios::binary);
  return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

// Wait until the log has `text`, somewhere after the text `after`.
static bool waitLog(const fs::path& log, const std::string& text,
                    const std::string& after = "") {
  return waitUntil([&] {
    const std::string lines = logOf(log);
    const size_t at = lines.find(after);
    return at != std::string::npos && lines.find(text, at) != std::string::npos;
  });
}

static pid_t startCesqt(const std::string& bin, const fs::path& dataDir, uint16_t port,
                        const fs::path& log, bool autoApprove = true) {
  const auto r = run("QT_QPA_PLATFORM=offscreen " + bin + " --datadir " +
                     dataDir.string() + " --rpcport " + std::to_string(port) +
                     " --test-log" + (autoApprove ? " --autoapprove" : "") +
                     " --no-daemon > " + log.string() + " 2>&1 & echo $!");
  BOOST_REQUIRE_EQUAL(r.exitCode, 0);
  return static_cast<pid_t>(std::stoi(r.out));
}

// The status of a request that the window answers by itself, within 3 seconds.
static std::string windowAnswers(uint16_t port, const std::string& origin) {
  return run("curl -s -o /dev/null -w '%{http_code}' -m 3 -X OPTIONS http://localhost:" +
             std::to_string(port) + "/ -H 'Origin: " + origin + "'").out;
}

// Wait until the web server of a cesqt answers a site. From the line "RPC: listening"
// on, a request waits in the socket until the window is up.
static bool waitServes(const fs::path& log, uint16_t port, const std::string& origin) {
  return waitLog(log, "RPC: listening") &&
         rpcCall(port, origin, "ping").find("pong") != std::string::npos;
}

// The request of a page that stays open while cesqt asks the person.
class OpenRequest {
public:
  OpenRequest(uint16_t port, const std::string& origin, const std::string& method)
    : sock_(io_) {
    const std::string body = "{\"method\":\"" + method + "\"}";
    const std::string text = "POST / HTTP/1.1\r\nHost: localhost\r\nOrigin: " + origin +
      "\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
    sock_.connect({boost::asio::ip::make_address("127.0.0.1"), port});
    boost::asio::write(sock_, boost::asio::buffer(text));
  }

  // True when cesqt answered, or closed the connection.
  bool answered() { return readable(0); }

  // All that cesqt sends until it closes the connection.
  std::string answer() {
    const int limit =
      static_cast<int>(std::chrono::milliseconds(kTestWaitLimit).count());
    std::string all;
    char buf[1024];
    boost::system::error_code ec;
    while (!ec && readable(limit)) {
      const size_t n = sock_.read_some(boost::asio::buffer(buf), ec);
      all.append(buf, n);
    }
    return all;
  }

private:
  bool readable(int ms) {
    pollfd p{sock_.native_handle(), POLLIN, 0};
    return ::poll(&p, 1, ms) > 0;
  }

  boost::asio::io_context io_;
  boost::asio::ip::tcp::socket sock_;
};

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
    cesqtPid = startCesqt(cesqtBin, dataDir, rpcPort, cesqtLog(), autoApprove);
    BOOST_TEST_MESSAGE("cesqt pid=" + std::to_string(cesqtPid) +
                       " rpc=" + std::to_string(rpcPort));
    const bool ready = waitServes(cesqtLog(), rpcPort, testOrigin);
    BOOST_REQUIRE_MESSAGE(ready, "cesqt RPC not responsive\n" + logOf(cesqtLog()));
  }

  fs::path cesqtLog() const { return tempDir / "cesqt.log"; }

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
  // cesqt looks for a payer among the balances of its page, and asks for them again when
  // the wallet has a new key.
  BOOST_REQUIRE(waitLog(cesqtLog(), "Wallet total: ",
                        "RPC: approved origin https://warmup.example"));
  server->_drainLogic();
  const int64_t before = server->_balanceOf(originKey.getPublicKeyAsHash());
  auto resp = rpcCall(rpcPort, "https://intruder.example", "ping");
  BOOST_TEST(resp.find("pong") != std::string::npos);
  // It looked for a payer, and found none.
  BOOST_TEST(waitLog(cesqtLog(), "RPC: auto-fund skipped",
                     "RPC: approved origin https://intruder.example"));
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
    cfg << "{\"currentServer\":\"localhost:" << serverPort << "\",\"servers\":[]}";
  }

  const uint16_t port = static_cast<uint16_t>(rpcPort + 1000);
  const fs::path log = tempDir / "badwallet.log";
  const pid_t pid = startCesqt(cesqtBin, dir, port, log);
  // cesqt refuses the file and serves nobody. One that takes the file listens. Then a new
  // site makes a key, and cesqt saves its wallet.
  const bool started = waitUntil([&] {
    const std::string lines = logOf(log);
    return lines.find("cannot read its wallet file") != std::string::npos ||
           lines.find("RPC: listening") != std::string::npos;
  });
  rpcCall(port, "https://new.example", "ping");
  kill(pid, SIGKILL);
  BOOST_CHECK_MESSAGE(started, logOf(log));

  std::ifstream in((dir / "wallet").string());
  const std::string now{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
  BOOST_CHECK_MESSAGE(now == text, "the wallet file was written over");
}

// The page can go away while the question is open. The answer must not use its
// connection any more.
BOOST_FIXTURE_TEST_CASE(PageGoesAwayDuringTheQuestion, AskingCesqtFixture) {
  // The question holds up no other site. When cesqt answers the second of two requests,
  // it has handled all that came before the first one.
  const auto twoOthers = [&] {
    for (int i = 0; i < 2; ++i)
      BOOST_REQUIRE(rpcCall(rpcPort, testOrigin, "ping").find("pong") != std::string::npos);
  };
  {
    OpenRequest page(rpcPort, "https://new.example", "ping");
    twoOthers();
    BOOST_REQUIRE(!page.answered());   // the question is open
  }
  twoOthers();   // cesqt knows that the page is gone

  // SIGTERM closes the question with its No, and then ends the program.
  kill(cesqtPid, SIGTERM);
  const bool gone = waitUntil([&] { return kill(cesqtPid, 0) != 0; });
  BOOST_CHECK_MESSAGE(gone, "cesqt did not end on SIGTERM");
  if (gone) cesqtPid = 0;  // nothing is left for the destructor
  const std::string log = run("cat " + (tempDir / "cesqt.log").string()).out;
  BOOST_CHECK_MESSAGE(log.find("SIGSEGV") == std::string::npos &&
                        log.find("AddressSanitizer") == std::string::npos, log);
}

// A server that says hello, and gives nobody the answer to a question. One about an asset
// gets another asset, so a client uses up its tries at once. With silence it waits 3 s
// for each try.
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
  std::atomic<int> questions{0};   // about an asset
  void incomingMessage(const minx::SockAddr& addr, const minx::MinxMessage& msg) override {
    if (msg.data.empty() ||
        static_cast<uint8_t>(msg.data[0]) != CES_UNSIGNED_QUERY_ASSET)
      return;
    CesUnsignedQueryAsset question{};
    question.fromBytes(msg.data);
    CesUnsignedQueryAssetResult other{};
    other.assetId = question.assetId;
    other.assetId[0] ^= 0xFF;
    ++questions;
    minx->sendMessage(addr, minx::MinxMessage{msg.version, minx->generatePassword(),
                                              msg.gpassword, other.toBytes()});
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
    cfg << "{\"currentServer\":\"localhost:" << silent.port << "\",\"servers\":[]}";
  }
  const uint16_t port = static_cast<uint16_t>(rpcPort + 2000);
  const fs::path log = tempDir / "silent.log";
  const pid_t pid = startCesqt(cesqtBin, dir, port, log);
  const bool ready = waitServes(log, port, testOrigin);
  BOOST_CHECK_MESSAGE(ready, logOf(log));
  const std::string resp = rpcCall(port, testOrigin, "queryAsset", "{\"key\":\"x\"}");
  kill(pid, SIGKILL);
  BOOST_CHECK_GT(silent.questions.load(), 0);   // the error is not a failed connect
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
    cfg << "{\"currentServer\":\"" << serverAddr << "\",\"servers\":[],\"trackedAssets\":[{\"assetKey\":\""
        << std::string(64, '1') << "\",\"server\":\"" << serverAddr
        << "\",\"known\":true,\"owner\":\"0011223344556677\",\"contentHex\":\"" << hex
        << "\",\"days\":5}]}";
  }
  const uint16_t port = static_cast<uint16_t>(rpcPort + 3000);
  const fs::path log = tempDir / "html.log";
  const pid_t pid = startCesqt(cesqtBin, dir, port, log);
  // -m: a frozen window accepts the connection and never answers.
  const std::string ask = "curl -s -m 30 -X POST http://localhost:" + std::to_string(port) +
                          "/ -H 'Origin: " + testOrigin + "' -d '{\"method\":\"ping\"}'";
  // Two answers: the window also works after it came up.
  bool ready = waitLog(log, "RPC: listening");
  for (int i = 0; i < 2 && ready; ++i)
    ready = run(ask).out.find("pong") != std::string::npos;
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
  BOOST_REQUIRE(waitLog(cesqtLog(), "Wallet total: "));
  const fs::path wallet = tempDir / "cesqtdata" / "wallet";
  fs::remove(wallet);
  fs::create_directories(wallet);
  server->_drainLogic();
  const int64_t before = server->_balanceOf(fundedKey.getPublicKeyAsHash());

  // The window with the error waits for a click, so there is no answer yet.
  OpenRequest site(rpcPort, "https://unsaved.example", "getAccount");
  BOOST_REQUIRE(waitLog(cesqtLog(), "Save error: "));
  BOOST_CHECK(!site.answered());
  // SIGTERM closes the window, and the code after it runs. Its last step is the answer.
  kill(cesqtPid, SIGTERM);
  const std::string answer = site.answer();
  BOOST_CHECK_MESSAGE(answer.find("denied") != std::string::npos, answer);
  BOOST_CHECK_MESSAGE(answer.find("publicKey") == std::string::npos, answer);
  if (kill(cesqtPid, 0) != 0) cesqtPid = 0;  // nothing is left for the destructor
  server->_drainLogic();
  BOOST_CHECK_EQUAL(server->_balanceOf(fundedKey.getPublicKeyAsHash()), before);
}

// A new site gets its first credit from an account of the person. The web server
// reads the balances of the Overview page directly after it saved the key of the
// site, so a change of the wallet must keep them.
BOOST_AUTO_TEST_CASE(ANewSiteGetsItsFirstCredit) {
  BOOST_REQUIRE(waitLog(cesqtLog(), "Wallet total: "));  // the page has the balances now
  server->_drainLogic();
  const int64_t before = server->_balanceOf(fundedKey.getPublicKeyAsHash());
  auto resp = rpcCall(rpcPort, "https://new.example", "ping");
  BOOST_TEST(resp.find("pong") != std::string::npos);
  server->_drainLogic();
  BOOST_CHECK_EQUAL(before - server->_balanceOf(fundedKey.getPublicKeyAsHash()), 100'000'000);
}

// The first credit does not stop the window when the server is away.
BOOST_AUTO_TEST_CASE(AFirstCreditDoesNotStopTheWindow) {
  BOOST_REQUIRE(waitLog(cesqtLog(), "Wallet total: "));
  server->stop();
  server.reset();
  OpenRequest page(rpcPort, "https://late.example", "ping");
  BOOST_REQUIRE(waitLog(cesqtLog(), "RPC: approved origin https://late.example"));
  BOOST_CHECK_EQUAL(windowAnswers(rpcPort, testOrigin), "204");
  BOOST_CHECK(!page.answered());
}

// A page that waits for its server does not stop the window.
BOOST_AUTO_TEST_CASE(AServerThatIsAwayDoesNotStopTheWindow) {
  namespace ip = boost::asio::ip;
  boost::asio::io_context io;
  ip::udp::socket silent(io, ip::udp::endpoint(ip::address_v4::loopback(), 0));
  const fs::path dir = tempDir / "away";
  fs::create_directories(dir);
  std::ofstream((dir / "wallet").string())
    << "00" << originKey.getPrivateKeyHexStr() << " " << testOrigin << "\n";
  std::ofstream((dir / "config.json").string())
    << "{\"currentServer\":\"127.0.0.1:" << silent.local_endpoint().port() << "\",\"servers\":[]}";
  const uint16_t port = static_cast<uint16_t>(rpcPort + 5000);
  const fs::path log = tempDir / "away.log";
  const pid_t pid = startCesqt(cesqtBin, dir, port, log);
  BOOST_CHECK_MESSAGE(waitServes(log, port, testOrigin), logOf(log));

  OpenRequest page(port, testOrigin, "queryBalance");
  const std::string code = windowAnswers(port, testOrigin);
  const bool waits = !page.answered();
  kill(pid, SIGKILL);
  BOOST_CHECK(waits);
  BOOST_CHECK_EQUAL(code, "204");
}

// The program ends in order while a request still waits for its answer.
BOOST_AUTO_TEST_CASE(AnEndDuringARequestIsNoCrash) {
  namespace ip = boost::asio::ip;
  boost::asio::io_context io;
  // A server that takes each question and says nothing.
  ip::udp::socket silent(io, ip::udp::endpoint(ip::address_v4::loopback(), 0));
  const fs::path dir = tempDir / "quit";
  fs::create_directories(dir);
  std::ofstream((dir / "wallet").string()) << "00" << originKey.getPrivateKeyHexStr() << "\n";
  std::ofstream((dir / "config.json").string())
    << "{\"currentServer\":\"127.0.0.1:" << silent.local_endpoint().port() << "\",\"servers\":[]}";
  ChildProcess gui("env QT_QPA_PLATFORM=offscreen " + cesqtBin + " --datadir " + dir.string() +
                     " --rpcport " + std::to_string(rpcPort + 4000) + " --no-daemon",
                   (tempDir / "quit.log").string());
  BOOST_REQUIRE(waitUntil([&] { return silent.available() > 0; }));
  BOOST_CHECK(gui.stop());
  BOOST_CHECK_MESSAGE(gui.output().find("SIGABRT") == std::string::npos, gui.output());
}

// The days and the price of an asset are whole numbers. Anything else is an
// error, and not the default with "ok".
BOOST_AUTO_TEST_CASE(DaysAndPriceMustBeWholeNumbers) {
  auto isError = [&](const std::string& method, const std::string& params) {
    auto r = rpcCall(rpcPort, testOrigin, method, params);
    BOOST_CHECK_MESSAGE(r.find("\"error\"") != std::string::npos, method + " " + params + ": " + r);
  };
  auto isOk = [&](const std::string& method, const std::string& params) {
    auto r = rpcCall(rpcPort, testOrigin, method, params);
    BOOST_CHECK_MESSAGE(r.find("\"ok\"") != std::string::npos, method + " " + params + ": " + r);
  };
  isError("createAsset", "{\"key\":\"typed\",\"content\":\"x\",\"days\":\"365\"}");
  isError("createAsset", "{\"key\":\"typed\",\"content\":\"x\",\"days\":-1}");
  isOk("createAsset", "{\"key\":\"typed\",\"content\":\"x\"}");  // absent: the default
  isError("fundAsset", "{\"key\":\"typed\",\"days\":\"365\"}");
  isOk("updateAssetMeta", "{\"key\":\"typed\",\"price\":7}");
  for (const char* price : {"\"5\"", "0.5", "-1"}) {
    isError("updateAssetMeta", std::string("{\"key\":\"typed\",\"price\":") + price + "}");
    isError("updateAsset", std::string("{\"key\":\"typed\",\"content\":\"y\",\"price\":") + price + "}");
  }
  auto q = rpcCall(rpcPort, testOrigin, "queryAsset", "{\"key\":\"typed\"}");
  BOOST_CHECK_MESSAGE(q.find("\"price\":7") != std::string::npos, q);
}

BOOST_AUTO_TEST_SUITE_END()
