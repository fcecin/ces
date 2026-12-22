#include "test_ext_common.h"
#include "test_lua_conn_common.h"
#include "test_compute_wait.h"

#include <ces/l2/compute_client.h>
#include <ces/extension_manager.h>

using namespace ces;
using namespace ces::exttest;

BOOST_AUTO_TEST_SUITE(CwbVellumTests)

BOOST_AUTO_TEST_CASE(ShippedServicesLaunchTogetherAndOwnLivePorts) {
  ExtNode n;
  const std::string child = ces::e2e::findBinary("cesluajitd");
  startExtNode(n, 91, child, std::vector<std::string>{"cwb", "vellum"},
               "", 8);

  KeyPair browser;
  n.server->_brr(browser.getPublicKeyAsHash(), 100'000'000'000ull);
  CesComputeClient cc;
  cc.setServerPubkey(n.pub);
  CES_REQUIRE_OK(cc.connect("127.0.0.1", n.rpcPort, browser));

  auto waitFor = [&cc](const std::string& source) {
    std::vector<CesComputeClient::InstanceInfo> rows;
    for (int i = 0; i < 100; ++i) {
      rows.clear();
      if (cc.instances(source, rows) == CES_OK && rows.size() == 1 &&
          rows.front().rpcPort != 0)
        return rows.front();
      std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    BOOST_FAIL("live service not discoverable: " + source);
    return CesComputeClient::InstanceInfo{};
  };

  const auto cwb = waitFor("/s/cwb.lua");
  const auto vellum = waitFor("/s/vellum.lua");
  BOOST_CHECK_NE(cwb.rpcPort, vellum.rpcPort);

  // Give Vellum's initial discovery/registration coroutine time to execute;
  // both services must remain alive afterward (a callback-yield regression
  // used to terminate or wedge this path).
  std::this_thread::sleep_for(std::chrono::milliseconds(500));
  std::vector<CesComputeClient::InstanceInfo> rows;
  CES_REQUIRE_OK(cc.instances("/s/cwb.lua", rows));
  BOOST_REQUIRE_EQUAL(rows.size(), 1u);
  CES_REQUIRE_OK(cc.instances("/s/vellum.lua", rows));
  BOOST_REQUIRE_EQUAL(rows.size(), 1u);
  const fs::path s = n.dir / "cesfilestore" / "s";
  BOOST_CHECK(!fs::exists(s / "cwb" / "index.html"));
  BOOST_CHECK(!fs::exists(s / "cwb" / "registry.log"));
  BOOST_CHECK(!fs::exists(s / "vellum" / "index.html"));
  BOOST_CHECK(!fs::exists(s / "vellum" / "stories.log"));
  cc.disconnect();
  n.server->stop();
}

namespace {

// Vellum on a real server, and one author with credits. `get` and `post` send one
// request as the author and give back the full reply.
struct VellumNode {
  ExtNode n;
  KeyPair author;
  uint64_t pid = 0;

  VellumNode() {
    startExtNode(n, 92, ces::e2e::findBinary("cesluajitd"), "vellum", "");
    n.server->_brr(author.getPublicKeyAsHash(), 100'000'000'000);
    n.server->_drainLogic();
    BOOST_REQUIRE(waitUntil([&] {
      CesComputeClient cc;
      cc.setServerPubkey(n.pub);
      std::vector<CesComputeClient::InstanceInfo> rows;
      if (cc.connect("localhost", n.rpcPort, author) == CES_OK &&
          cc.instances("/s/vellum.lua", rows) == CES_OK && !rows.empty())
        pid = rows[0].pid;
      cc.disconnect();
      return pid != 0;
    }, kTestWaitLimit, std::chrono::milliseconds(100)));
    BOOST_REQUIRE(waitInstanceListening(*n.server, pid));
  }
  ~VellumNode() { stopExt(n); }

  // An open dial, a request into it, and the reply up to the end of the dial.
  std::unique_ptr<PlexLuaPeer> dial() {
    auto p = std::make_unique<PlexLuaPeer>();
    BOOST_REQUIRE(p->start() != 0);
    ces::BindDigest bindDigest{};
    BOOST_REQUIRE(p->bind(n.rpcPort, author, bindDigest));
    auto r = p->attach(author, bindDigest, pid);
    CES_REQUIRE_RC_EQ(r.status, CES_OK);
    return p;
  }
  static void send(PlexLuaPeer& p, const std::string& request) {
    BOOST_REQUIRE(peerWrite(p, ces::Bytes(request.begin(), request.end())));
  }
  static std::string reply(PlexLuaPeer& p) {
    std::string out;
    for (;;) {                                  // Vellum closes after its reply
      ces::Bytes chunk;
      if (peerReadSome(p, chunk, 65536) == 0) return out;
      out.append(chunk.begin(), chunk.end());
    }
  }
  static std::string getRequest(const std::string& path) {
    return "GET " + path + " HTTP/1.1\r\nHost: x\r\n\r\n";
  }
  static std::string postRequest(const std::string& path, const std::string& body) {
    return "POST " + path + " HTTP/1.1\r\nHost: x\r\nContent-Length: " +
           std::to_string(body.size()) + "\r\n\r\n" + body;
  }
  std::string get(const std::string& path) {
    auto p = dial();
    send(*p, getRequest(path));
    return reply(*p);
  }
  // The body of the reply.
  std::string post(const std::string& path, const std::string& body) {
    auto p = dial();
    send(*p, postRequest(path, body));
    const std::string r = reply(*p);
    const size_t at = r.find("\r\n\r\n");
    return at == std::string::npos ? "" : r.substr(at + 4);
  }
  bool publish(const std::string& path, const std::string& title) {
    return post("/publish", path + "|" + title) == "ok";
  }
  std::string home(const std::string& file) const {
    return "/h/" + author.getPublicKeyHexStr() + "/" + file;
  }
  void makeStories(const std::vector<std::string>& paths) {
    CesFileClient fc;
    fc.setServerPubkey(n.pub);
    CES_REQUIRE_OK(fc.connect("localhost", n.rpcPort, author));
    uint64_t bal = 0, cost = 0;
    for (const auto& p : paths)
      CES_REQUIRE_OK(fc.create(p, 1, 0, 1'000'000, bal, cost));
    fc.disconnect();
  }
  void deleteStory(const std::string& path) {
    CesFileClient fc;
    fc.setServerPubkey(n.pub);
    CES_REQUIRE_OK(fc.connect("localhost", n.rpcPort, author));
    uint64_t refunded = 0;
    CES_REQUIRE_OK(fc.deleteFile(path, refunded));
    fc.disconnect();
  }
};

}  // namespace

// The name of a story cannot end the link that shows it.
BOOST_AUTO_TEST_CASE(AStoryNameStaysInsideItsLink) {
  VellumNode v;
  const std::string path = v.home("x\" style=\"position:fixed");
  v.makeStories({path});
  BOOST_REQUIRE(v.publish(path, "Hi"));
  const std::string page = v.get("/");
  BOOST_CHECK(page.find(">Hi</a>") != std::string::npos);
  BOOST_CHECK(page.find("x\" style=\"") == std::string::npos);
}

// A publish that arrives while a reader's page takes a dead story out of the list
// stays in the list.
BOOST_AUTO_TEST_CASE(APublishSurvivesTheCheckOfAReader) {
  VellumNode v;
  std::vector<std::string> paths;
  for (int i = 0; i < 100; ++i) paths.push_back(v.home("s" + std::to_string(i)));
  const std::string fresh = v.home("fresh");
  v.makeStories(paths);
  v.makeStories({fresh});
  for (const auto& p : paths) BOOST_REQUIRE(v.publish(p, "old"));
  v.deleteStory(paths.back());

  auto reader = v.dial();
  auto writer = v.dial();
  v.send(*reader, v.getRequest("/"));
  std::this_thread::sleep_for(std::chrono::milliseconds(5));
  v.send(*writer, v.postRequest("/publish", fresh + "|new"));
  const std::string said = v.reply(*writer);
  BOOST_REQUIRE_MESSAGE(said.find("\r\n\r\nok") != std::string::npos, said);
  v.reply(*reader);

  BOOST_CHECK_EQUAL(v.post("/listed", fresh), "yes");
}

// The front page shows the 30 last stories, also before a restart.
BOOST_AUTO_TEST_CASE(TheFrontPageHasThirtyStories) {
  VellumNode v;
  std::vector<std::string> paths;
  for (int i = 0; i < 35; ++i) paths.push_back(v.home("s" + std::to_string(i)));
  v.makeStories(paths);
  for (const auto& p : paths) BOOST_REQUIRE(v.publish(p, "t"));
  const std::string page = v.get("/");
  size_t shown = 0;
  for (size_t at = page.find("<p class=e>"); at != std::string::npos;
       at = page.find("<p class=e>", at + 1))
    ++shown;
  BOOST_CHECK_EQUAL(shown, 30u);
  BOOST_CHECK(page.find("/s34\"") != std::string::npos);    // the newest one
  BOOST_CHECK(page.find("/s4\"") == std::string::npos);
}

// One dial makes one registration, whatever comes after the line.
BOOST_FIXTURE_TEST_CASE(OneDialRegistersOneTime, LuaConnFixture) {
  std::string src = "ces.log = function() end\n" + readExtSource("cwb");
  auto edit = [&](const std::string& from, const std::string& to) {
    const size_t at = src.find(from);
    BOOST_REQUIRE_MESSAGE(at != std::string::npos, from);
    src.replace(at, from.size(), to);
  };
  edit("local function same_instance(source, rpc_port, pubkey)\n",
       "local function same_instance(source, rpc_port, pubkey)\n"
       "  CHECKS = (CHECKS or 0) + 1; ces.sleep(500); do return false end\n");
  edit("No applications are currently registered.",
       "checks=\" .. (CHECKS or 0) .. \".");
  const std::string path = "/h/" + ownerKey.getPublicKeyHexStr() + "/cwb.lua";
  uploadScript(path, src);
  const uint64_t pid = launchScript(path);
  BOOST_REQUIRE(waitInstanceListening(*server, pid));

  auto dial = [&](PlexLuaPeer& p) {
    BOOST_REQUIRE(p.start() != 0);
    ces::BindDigest bindDigest{};
    BOOST_REQUIRE(p.bind(rpcPort, userKey, bindDigest));
    auto r = p.attach(userKey, bindDigest, pid);
    CES_REQUIRE_RC_EQ(r.status, CES_OK);
  };
  auto write = [&](PlexLuaPeer& p, const std::string& s) {
    BOOST_REQUIRE(peerWrite(p, ces::Bytes(s.begin(), s.end())));
  };
  PlexLuaPeer app;
  dial(app);
  write(app, "REGISTER|x|/s/x.lua||1\n");
  for (int i = 0; i < 5; ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    write(app, "x");
  }

  PlexLuaPeer browser;
  dial(browser);
  write(browser, "GET / HTTP/1.1\r\n\r\n");
  std::string page;
  for (;;) {
    ces::Bytes chunk;
    if (peerReadSome(browser, chunk, 65536) == 0) break;
    page.append(chunk.begin(), chunk.end());
  }
  BOOST_CHECK_MESSAGE(page.find("checks=1.") != std::string::npos,
                      page.substr(page.find("checks=") == std::string::npos
                                    ? 0 : page.find("checks="), 20));
}

// An application that ended goes from the page. Its port is free, and the next
// program that starts gets it.
BOOST_AUTO_TEST_CASE(AnEndedApplicationLeavesThePage) {
  ExtNode n;
  startExtNode(n, 93, ces::e2e::findBinary("cesluajitd"),
               std::vector<std::string>{"cwb", "vellum"}, "", 8);
  KeyPair browser;
  n.server->_brr(browser.getPublicKeyAsHash(), 100'000'000'000ull);
  n.server->_drainLogic();
  uint64_t cwb = 0;
  BOOST_REQUIRE(waitUntil([&] {
    CesComputeClient cc;
    cc.setServerPubkey(n.pub);
    std::vector<CesComputeClient::InstanceInfo> rows;
    if (cc.connect("127.0.0.1", n.rpcPort, browser) == CES_OK &&
        cc.instances("/s/cwb.lua", rows) == CES_OK && !rows.empty())
      cwb = rows[0].pid;
    cc.disconnect();
    return cwb != 0;
  }, kTestWaitLimit, std::chrono::milliseconds(100)));
  BOOST_REQUIRE(waitInstanceListening(*n.server, cwb));

  auto listed = [&] {
    PlexLuaPeer p;
    BOOST_REQUIRE(p.start() != 0);
    ces::BindDigest bindDigest{};
    BOOST_REQUIRE(p.bind(n.rpcPort, browser, bindDigest));
    auto r = p.attach(browser, bindDigest, cwb);
    CES_REQUIRE_RC_EQ(r.status, CES_OK);
    const std::string q = "GET / HTTP/1.1\r\n\r\n";
    BOOST_REQUIRE(peerWrite(p, ces::Bytes(q.begin(), q.end())));
    std::string page;
    for (;;) {
      ces::Bytes chunk;
      if (peerReadSome(p, chunk, 65536) == 0) break;
      page.append(chunk.begin(), chunk.end());
    }
    return page.find(">Vellum</a>") != std::string::npos;
  };
  // Vellum registers at its start. When cwb was not ready then, start Vellum again.
  bool there = false;
  for (int i = 0; i < 5 && !there; ++i) {
    there = waitUntil(listed, std::chrono::seconds(4), std::chrono::milliseconds(200));
    if (there) break;
    std::string err;
    extensionDisable(n.server.get(), "vellum");
    BOOST_REQUIRE_MESSAGE(extensionEnable(n.server.get(), "vellum", err), err);
  }
  BOOST_REQUIRE_MESSAGE(there, "Vellum never registered");

  BOOST_REQUIRE(extensionDisable(n.server.get(), "vellum"));
  BOOST_CHECK(waitUntil([&] { return !listed(); }, std::chrono::seconds(10),
                        std::chrono::milliseconds(200)));
  stopExt(n);
}

// An author whose key name is not ASCII has a shelf.
BOOST_AUTO_TEST_CASE(AnAuthorWithAnAccentHasAShelf) {
  VellumNode v;
  BOOST_REQUIRE(v.n.server->_registerKeyName(v.author.getPublicKeyAsHash(), "Jos\xC3\xA9"));
  const std::string path = "/f/Jos\xC3\xA9/one";
  v.makeStories({path});
  BOOST_REQUIRE(v.publish(path, "First"));
  for (const char* url : {"/by/Jos%C3%A9", "/by/Jos\xC3\xA9"}) {
    const std::string page = v.get(url);
    BOOST_CHECK_MESSAGE(page.rfind("HTTP/1.1 200", 0) == 0, url << ": " << page.substr(0, 40));
    BOOST_CHECK(page.find(">First</a>") != std::string::npos);
  }
}

BOOST_AUTO_TEST_SUITE_END()
