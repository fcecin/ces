#include "test_ext_common.h"
#include "test_lua_conn_common.h"
#include "test_compute_wait.h"

#include <ces/l2/compute_client.h>
#include <ces/extension_manager.h>

using namespace ces;
using namespace ces::exttest;

BOOST_AUTO_TEST_SUITE(CwbVellumTests)

namespace {

// The extensions `names` on a real server, and one author with credits. `get` and `post`
// send one request to the first one as the author, and give back the full reply.
struct WebNode {
  ExtNode n;
  KeyPair author;
  uint64_t pid = 0;

  WebNode(int idx, const std::vector<std::string>& names, uint16_t computePorts,
          const std::string& prelude) {
    startExtNode(n, idx, ces::e2e::findBinary("cesluajitd"), names, "", computePorts,
                 /*mainPort=*/0, prelude);
    n.server->_brr(author.getPublicKeyAsHash(), 100'000'000'000);
    n.server->_drainLogic();
    pid = waitExtListening(n, names.front());
  }
  ~WebNode() { stopExt(n); }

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
};

struct VellumNode : WebNode {
  explicit VellumNode(const std::string& prelude = "")
    : WebNode(92, {"vellum"}, /*computePorts=*/0, prelude) {}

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

// cwb and Vellum, with a heartbeat of 200 ms and a clock that runs 20 times faster.
struct CwbNode : WebNode {
  CwbNode() : WebNode(91, {"cwb", "vellum"}, /*computePorts=*/8, R"lua(
do
  local every, now = ces.every, ces.now
  ces.every = function(_, fn) return every(200, fn) end
  ces.now = function() return now() * 20 end
end
)lua") {}

  bool shows(const std::string& text) { return get("/").find(text) != std::string::npos; }
};

}  // namespace

BOOST_AUTO_TEST_CASE(ShippedServicesLaunchTogetherAndOwnLivePorts) {
  CwbNode node;
  CesComputeClient cc;
  cc.setServerPubkey(node.n.pub);
  CES_REQUIRE_OK(cc.connect("127.0.0.1", node.n.rpcPort, node.author));

  // The one instance of `source`, with its port, is in `rows`.
  std::vector<CesComputeClient::InstanceInfo> rows;
  auto live = [&](const std::string& source) {
    return cc.instances(source, rows) == CES_OK && rows.size() == 1 &&
           rows[0].rpcPort != 0;
  };
  BOOST_REQUIRE(waitUntil([&] { return live("/s/cwb.lua"); }));
  const auto cwb = rows[0];
  BOOST_REQUIRE(waitUntil([&] { return live("/s/vellum.lua"); }));
  const auto vellum = rows[0];
  BOOST_CHECK_NE(cwb.rpcPort, vellum.rpcPort);

  // Vellum registers at cwb. Both services must remain alive afterward (a
  // callback-yield regression used to terminate or wedge this path).
  BOOST_REQUIRE(waitUntil([&] { return node.shows(">Vellum</a>"); }));
  BOOST_REQUIRE(live("/s/cwb.lua"));
  BOOST_CHECK_EQUAL(rows[0].pid, cwb.pid);
  BOOST_REQUIRE(live("/s/vellum.lua"));
  BOOST_CHECK_EQUAL(rows[0].pid, vellum.pid);
  const fs::path s = node.n.dir / "cesfilestore" / "s";
  BOOST_CHECK(!fs::exists(s / "cwb" / "index.html"));
  BOOST_CHECK(!fs::exists(s / "cwb" / "registry.log"));
  BOOST_CHECK(!fs::exists(s / "vellum" / "index.html"));
  BOOST_CHECK(!fs::exists(s / "vellum" / "stories.log"));
  cc.disconnect();
}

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
  // The page waits at the dead story for the publish, and the publish for that page.
  VellumNode v(R"lua(
do
  local stat, log = ces.file_stat, ces.log
  local found, listed = ces.chan(), ces.chan()
  ces.file_stat = function(path)
    local st = stat(path)
    if path:find("/gone$") and not st then
      found:send(true)
      listed:recv()
    elseif path:find("/fresh$") then
      found:recv()
    end
    return st
  end
  ces.log = function(...)
    log(...)
    if (...):find("listed .*/fresh$") then listed:send(true) end
  end
end
)lua");
  const std::string gone = v.home("gone"), fresh = v.home("fresh");
  v.makeStories({gone, fresh});
  BOOST_REQUIRE(v.publish(gone, "old"));
  v.deleteStory(gone);

  auto reader = v.dial();
  auto writer = v.dial();
  v.send(*reader, v.getRequest("/"));
  v.send(*writer, v.postRequest("/publish", fresh + "|new"));
  const std::string said = v.reply(*writer);
  BOOST_REQUIRE_MESSAGE(said.find("\r\n\r\nok") != std::string::npos, said);
  v.reply(*reader);

  BOOST_CHECK_EQUAL(v.post("/listed", fresh), "yes");
}

// The front page shows the 30 last stories, also before a restart.
BOOST_AUTO_TEST_CASE(TheFrontPageHasThirtyStories) {
  // The owner of the server publishes 35 stories before Vellum opens its listener.
  VellumNode v(R"lua(
do
  local listen, me = ces.conn.set_listener, ces.owner_pubkey()
  local home = "/h/" .. me:gsub(".", function(c) return ("%02x"):format(c:byte()) end) .. "/s"
  ces.file_stat = function() return { size = 1 } end
  ces.conn.set_listener = function(web)
    ces.spawn(function()
      for i = 0, 34 do
        local body, said = home .. i .. "|t", nil
        local conn = { id = "s" .. i, pubkey = me, close = function() end,
                       write = function(_, reply) said = reply end }
        web.on_open(conn)
        web.on_data(conn, "POST /publish HTTP/1.1\r\nContent-Length: " .. #body ..
                          "\r\n\r\n" .. body)
        web.on_close(conn)
        assert(said:find("\r\n\r\nok$"), said)
      end
      listen(web)
    end)
  end
end
)lua");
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
  std::string src = "ces.log = function() end\nMORE = ces.chan()\n" + readExtSource("cwb");
  auto edit = [&](const std::string& from, const std::string& to) {
    const size_t at = src.find(from);
    BOOST_REQUIRE_MESSAGE(at != std::string::npos, from);
    src.replace(at, from.size(), to);
  };
  // The check says that it runs, and ends when more data comes.
  edit("local function same_instance(source, rpc_port, pubkey)\n",
       "local function same_instance(source, rpc_port, pubkey)\n"
       "  CHECKS = (CHECKS or 0) + 1; APP:write('checking\\n'); MORE:recv()\n"
       "  do return false end\n");
  edit("  on_data = function(conn, data)\n",
       "  on_data = function(conn, data)\n"
       "    if CHECKS then MORE:send(true) else APP = conn end\n");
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
  PlexLineReader answers(app);
  write(app, "REGISTER|x|/s/x.lua||1\n");
  BOOST_REQUIRE_EQUAL(answers.nextLine(), "checking");
  write(app, "x");
  BOOST_CHECK_EQUAL(answers.nextLine(), "ERR not live instance");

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
  CwbNode node;
  BOOST_REQUIRE_MESSAGE(waitUntil([&] { return node.shows(">Vellum</a>"); }),
                        "Vellum never registered");
  BOOST_REQUIRE(extensionDisable(node.n.server.get(), "vellum"));
  // The lease of Vellum lasts 90 s here, longer than this wait.
  BOOST_CHECK(waitUntil([&] {
    return node.shows("No applications are currently registered.");
  }));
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

// The address of the server is in each link. A Host header that is no host name is not.
BOOST_AUTO_TEST_CASE(ALongHostHeaderIsNotInThePage) {
  VellumNode v;
  const std::string path = v.home("one");
  v.makeStories({path});
  BOOST_REQUIRE(v.publish(path, "Hi"));
  auto p = v.dial();
  v.send(*p, "GET / HTTP/1.1\r\nHost: " + std::string(60000, 'x') + "\r\n\r\n");
  const std::string page = v.reply(*p);
  BOOST_CHECK(page.find(">Hi</a>") != std::string::npos);
  BOOST_CHECK_LT(page.size(), 10'000u);
}

BOOST_AUTO_TEST_SUITE_END()
