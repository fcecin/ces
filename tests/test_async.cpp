// ===========================================================================
// cesluajitd cooperative async — transparent-yield I/O.
// ===========================================================================
//
// The runtime turns every host round-trip (ces.file_*, ces.transfer,
// ces.account_read, ces.random_bytes, ces.bucket_*, ...) into a coroutine
// yield: a call made from inside a ces.spawn coroutine suspends THAT behavior
// while the run loop services everyone else, then resumes it when the host
// reply lands. No async naming, no await -- the only program-visible delta is
// that calls look blocking but interleave. From the main chunk (no coroutine
// to suspend) the same call blocks, which is the correct degenerate case.
//
// These tests pin the model's load-bearing assumptions on the REAL runtime
// (a spawned cesluajitd child):
//   * a host call from a coroutine YIELDS -- proven by interleave order
//   * the yield path returns the SAME values as the blocking path
//   * many concurrent in-flight calls all complete (corr_id -> coroutine map)
//   * a host call from the main chunk still blocks and returns correctly

#define BOOST_TEST_DYN_LINK
#include "test_common.h"
#include "test_compute_wait.h"
#include "test_e2e_common.h"
#include "test_lua_conn_common.h"  // PlexLuaPeer + LuaConnFixture (relay conn harness)

#include <ces/account.h>
#include <ces/buffer.h>
#include <ces/keys.h>
#include <ces/l2/compute_client.h>
#include <ces/l2/file_client.h>
#include <ces/ramfilestore.h> // ces::sha256
#include <ces/server.h>
#include <ces/types.h>

#include <minx/minx.h>

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>

using namespace ces;

namespace {

// Captures inbound APPLICATION messages (the program's ces.client_send
// replies) addressed to the test client's Minx.
struct AsyncCapture : public minx::MinxListener {
  std::mutex m;
  std::condition_variable cv;
  std::vector<std::string> payloads;  // decoded program payloads, in arrival order

  void incomingApplication(const minx::SockAddr&, const uint8_t,
                           const minx::Bytes& data) override {
    // Wire body: [1B flags][8B prog_pfx][u16 BE len][payload]
    if (data.size() < 11) return;
    uint16_t len = ces::Buffer::peek<uint16_t>(
      reinterpret_cast<const uint8_t*>(data.data()) + 9);
    if (data.size() < size_t(11) + len) return;
    std::string p(reinterpret_cast<const char*>(data.data() + 11), len);
    {
      std::lock_guard lk(m);
      payloads.push_back(std::move(p));
    }
    cv.notify_all();
  }

  bool wait_for(size_t minCount, std::chrono::milliseconds timeout) {
    std::unique_lock lk(m);
    return cv.wait_for(lk, timeout, [&] { return payloads.size() >= minCount; });
  }
  std::string first() {
    std::lock_guard lk(m);
    return payloads.empty() ? std::string() : payloads.front();
  }
};

struct AsyncFixture {
  std::unique_ptr<CesServer> server;
  fs::path tempDir;
  uint16_t serverPort = 0;
  uint16_t rpcPort = 0;
  std::string luajitBin;

  KeyPair ownerKey;
  KeyPair clientKey;

  std::unique_ptr<AsyncCapture> listener;
  std::unique_ptr<minx::Minx> clientMinx;
  boost::asio::io_context clientNetIO, clientTaskIO;
  using WG = boost::asio::executor_work_guard<
    boost::asio::io_context::executor_type>;
  std::unique_ptr<WG> clientNetGuard, clientTaskGuard;
  std::thread clientNetThread, clientTaskThread;
  uint16_t clientPort = 0;

  AsyncFixture() {
    blog::init();
    blog::set_level(blog::fatal);
    blog::set_level("plex", blog::fatal);

    tempDir = makeUniqueTempDir("ces_async");
    minx::Hash serverPriv;
    serverPriv.fill(0x5A);

    CesConfig cfg = makeTestConfig(
      tempDir, serverPriv, std::numeric_limits<uint64_t>::max());
    cfg.rpcPort = 0;
    cfg.rpcAutoPort = true;
    cfg.cesplexMounts = {
      {"/ces/file/1",    "builtin:file"},
      {"/ces/compute/1", "builtin:compute"},
    };
    cfg.cesFileStoreMaxBytes = 16ull * 1024 * 1024;
    cfg.feeFileRent = 1;
    cfg.computeMaxInstances = 8;
    cfg.feeComputeSlotSec = 1;
    luajitBin = ces::e2e::findBinary("cesluajitd");
    cfg.cesComputeChildBinary = luajitBin;
    cfg.cesComputeUser = "";
    cfg.cesComputeWorkDir = (tempDir / "cescompute").string();

    server = std::make_unique<CesServer>(cfg);
    serverPort = server->start(0);
    BOOST_REQUIRE_MESSAGE(serverPort > 0, "server port bind failed");
    rpcPort = server->_rpcBoundPort();
    BOOST_REQUIRE_MESSAGE(rpcPort > 0, "rpc port bind failed");

    server->_brr(ownerKey.getPublicKeyAsHash(),  100'000'000'000ULL);
    server->_brr(clientKey.getPublicKeyAsHash(),  10'000'000'000ULL);

    listener = std::make_unique<AsyncCapture>();
    minx::MinxConfig mc{};
    mc.instanceName = "tas";
    mc.randomXVMsToKeep = 0;
    mc.randomXInitThreads = 0;
    mc.trustLoopback = true;
    clientMinx = std::make_unique<minx::Minx>(listener.get(), mc);
    clientNetGuard = std::make_unique<WG>(clientNetIO.get_executor());
    clientTaskGuard = std::make_unique<WG>(clientTaskIO.get_executor());
    clientNetThread = std::thread([this]() { clientNetIO.run(); });
    clientTaskThread = std::thread([this]() { clientTaskIO.run(); });
    clientPort = clientMinx->openSocket(
      boost::asio::ip::address_v6::any(), 0, clientNetIO, clientTaskIO);
    BOOST_REQUIRE_MESSAGE(clientPort > 0, "test client minx socket failed");

    minx::SockAddr clientLoop(boost::asio::ip::make_address("::1"), clientPort);
    HashPrefix clientPfx = Account::getMapKey(clientKey.getPublicKeyAsHash());
    server->_primePresence(clientPfx, clientLoop);

    server->_drainLogic();
  }

  ~AsyncFixture() {
    if (clientMinx) clientMinx->closeSocket(false);
    if (clientNetGuard) clientNetGuard->reset();
    if (clientTaskGuard) clientTaskGuard->reset();
    clientNetIO.stop();
    clientTaskIO.stop();
    if (clientNetThread.joinable()) clientNetThread.join();
    if (clientTaskThread.joinable()) clientTaskThread.join();
    clientMinx.reset();
    if (server) server->stop();
    boost::system::error_code ec;
    fs::remove_all(tempDir, ec);
  }

  std::string ownerHex() const { return ownerKey.getPublicKeyHexStr(); }

  void uploadScript(const std::string& path, const std::string& source,
                    uint64_t initialDeposit = 5'000'000'000ULL) {
    CesFileClient fc;
    fc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
    CES_REQUIRE_OK(fc.connect("localhost", rpcPort, ownerKey));
    uint64_t bal = 0, cost = 0;
    CES_REQUIRE_OK(fc.create(path, source.size(), 0, initialDeposit, bal, cost));
    ces::Bytes content(source.begin(), source.end());
    CES_REQUIRE_OK(fc.write(path, 0, content, bal));
    fc.disconnect();
  }

  uint64_t launchScript(const std::string& path) {
    CesComputeClient cc;
    cc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
    CES_REQUIRE_OK(cc.connect("localhost", rpcPort, ownerKey));
    uint64_t instId = 0, startedAt = 0;
    CES_REQUIRE_OK(cc.launch(path, instId, startedAt));
    cc.disconnect();
    return instId;
  }

  std::array<uint8_t, 8> progPrefixOf(const std::string& path) {
    minx::Hash h = ces::sha256(
      reinterpret_cast<const uint8_t*>(path.data()), path.size());
    std::array<uint8_t, 8> pf{};
    std::memcpy(pf.data(), h.data(), 8);
    return pf;
  }

  void sendAppToProgram(const std::array<uint8_t, 8>& prog_pfx,
                        const std::string& payload) {
    minx::Bytes pkt;
    ces::Buffer::put<uint8_t>(pkt, 0);
    pkt.insert(pkt.end(), prog_pfx.begin(), prog_pfx.end());
    ces::Buffer::put<uint16_t>(pkt, static_cast<uint16_t>(payload.size()));
    pkt.insert(pkt.end(), payload.begin(), payload.end());
    minx::SockAddr srv(boost::asio::ip::make_address("::1"), serverPort);
    clientMinx->sendApplication(srv, pkt, CES_APP_COMPUTE_MSG);
  }

  // Deploy + launch `source` under a unique path, poke it once (so its main
  // chunk's ces.client_recv() returns the test client's prefix), and return
  // the single reply payload the program sends back via ces.client_send.
  std::string runAndCollect(const std::string& tag, const std::string& source,
                            std::chrono::milliseconds timeout =
                              kTestWaitLimit) {
    std::string path = "/h/" + ownerHex() + "/" + tag + ".lua";
    uploadScript(path, source);
    const uint64_t launched = launchScript(path);
    BOOST_REQUIRE(launched > 0);
    auto pfx = progPrefixOf(path);
    BOOST_REQUIRE(waitInstanceConnected(*server, launched));
    sendAppToProgram(pfx, "go");
    BOOST_REQUIRE_MESSAGE(listener->wait_for(1, timeout),
                          "timed out waiting for program reply (" + tag + ")");
    return listener->first();
  }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(AsyncTests, AsyncFixture)

// Two spawned behaviors each log a marker, hit one host call (the yield point),
// then log a second marker; the second to finish ships the log. If the host
// call YIELDS, the run loop interleaves them: A1;B1;A2;B2. If it BLOCKED, the
// first behavior would run to completion before the second starts: A1;A2;B1;B2.
// The interleaved order is the proof of transparent yielding.
BOOST_AUTO_TEST_CASE(SpawnedHostCallYields) {
  const std::string src = R"LUA(
    local pfx = ces.client_recv()
    local log, done = "", 0
    local function finish()
      done = done + 1
      if done == 2 then ces.client_send(pfx, log) end
    end
    ces.spawn(function()
      log = log .. "A1;"
      ces.account_read(string.rep("\0", 32))
      log = log .. "A2;"
      finish()
    end)
    ces.spawn(function()
      log = log .. "B1;"
      ces.account_read(string.rep("\0", 32))
      log = log .. "B2;"
      finish()
    end)
    ces.run()
  )LUA";
  BOOST_CHECK_EQUAL(runAndCollect("interleave", src), "A1;B1;A2;B2;");
}

// The yield path must reconstruct the SAME Lua return values as the blocking
// path: the decoder runs at resume and pushes the call's results. Exercise a
// handful of distinct decoder shapes (string, table, file round-trip) from
// inside a coroutine and report a single ok/bad verdict.
BOOST_AUTO_TEST_CASE(YieldPathReturnsCorrectValues) {
  const std::string src = R"LUA(
    local pfx = ces.client_recv()
    ces.spawn(function()
      local errs = {}
      -- string decoder: ces.random_bytes(n) -> n bytes
      local rb = ces.random_bytes(8)
      if type(rb) ~= "string" or #rb ~= 8 then errs[#errs+1] = "rb" end
      -- table decoder: ces.account_read -> {balance=..,nonce=..,..}
      local a = ces.account_read(string.rep("\0", 32))
      if type(a) ~= "table" or a.balance ~= 0 or a.nonce ~= 0 then
        errs[#errs+1] = "acct"
      end
      -- multi-value decoder + file round-trip through the yield path
      local fp = "/h/OWNER/rt.txt"
      local ok, bal = ces.file_create(fp, 64, 0, 1000000)
      if not ok then errs[#errs+1] = "create" end
      local wok = ces.file_write(fp, 0, "hello-async")
      if not wok then errs[#errs+1] = "write" end
      local rd = ces.file_read(fp, 0, 11)
      if rd ~= "hello-async" then errs[#errs+1] = "read:" .. tostring(rd) end
      if #errs == 0 then ces.client_send(pfx, "values_ok")
      else ces.client_send(pfx, "values_bad:" .. table.concat(errs, ",")) end
    end)
    ces.run()
  )LUA";
  std::string fixed = src;
  // Bake the owner hex into the file path the program uses.
  const std::string ph = "OWNER";
  for (size_t pos; (pos = fixed.find(ph)) != std::string::npos;)
    fixed.replace(pos, ph.size(), ownerHex());
  BOOST_CHECK_EQUAL(runAndCollect("values", fixed), "values_ok");
}

// Many coroutines each with several in-flight host calls must all complete:
// the corr_id -> coroutine map keeps every parked behavior distinct, and the
// run loop resumes each on its own reply. A deadlock or a mixed-up corr_id
// would hang (caught by the wait timeout) or drop the count.
BOOST_AUTO_TEST_CASE(ManyConcurrentInFlight) {
  const std::string src = R"LUA(
    local pfx = ces.client_recv()
    local N, done, sum = 16, 0, 0
    for i = 1, N do
      ces.spawn(function()
        for _ = 1, 4 do ces.account_read(string.rep("\0", 32)) end
        sum = sum + 1
        done = done + 1
        if done == N then ces.client_send(pfx, "done:" .. sum) end
      end)
    end
    ces.run()
  )LUA";
  BOOST_CHECK_EQUAL(runAndCollect("concurrent", src), "done:16");
}

// The same verb called from the MAIN chunk (no coroutine to suspend) must
// block and return correctly -- the degenerate case that keeps boot-time setup
// code working unchanged.
BOOST_AUTO_TEST_CASE(MainChunkBlocksAndReturns) {
  const std::string src = R"LUA(
    local pfx = ces.client_recv()
    local rb = ces.random_bytes(5)
    local a = ces.account_read(string.rep("\0", 32))
    if type(rb) == "string" and #rb == 5 and a and a.balance == 0 then
      ces.client_send(pfx, "main_ok")
    else
      ces.client_send(pfx, "main_bad")
    end
    ces.run()
  )LUA";
  BOOST_CHECK_EQUAL(runAndCollect("mainchunk", src), "main_ok");
}

// A host call works in each place where a program can make one: under a C
// function that cannot yield (a string.gsub callback), and in a coroutine of
// the program. It blocks there, and its reply does not land in a later call.
BOOST_AUTO_TEST_CASE(HostCallsWhereATaskCannotYield) {
  const std::string src = R"LUA(
    local pfx = ces.client_recv()
    ces.spawn(function()
      local n = 0
      local ok = pcall(function()
        local _ = ("ab"):gsub(".", function() n = n + #ces.random_bytes(1) end)
      end)
      local a = ces.account_read(string.rep("\0", 32))
      local gen = coroutine.wrap(function()
        coroutine.yield(#ces.random_bytes(4))
      end)
      local g = gen()
      local slept = pcall(coroutine.wrap(function() ces.sleep(1) end))
      ces.client_send(pfx, tostring(ok) .. ":" .. n .. ":" .. type(a) ..
                           ":" .. tostring(g) .. ":" .. tostring(slept))
    end)
    ces.run()
  )LUA";
  BOOST_CHECK_EQUAL(runAndCollect("noyield", src), "true:2:table:4:false");
}

// A call that blocks in one task (ces.load) reads the reply of another task.
// The loop gives it to that task and does not sleep on it.
BOOST_AUTO_TEST_CASE(AReplyThatABlockingCallReadWakesItsTask) {
  const std::string src = R"LUA(
    local pfx = ces.client_recv()
    ces.spawn(function()
      local info = ces.server_info()
      ces.client_send(pfx, "info:" .. type(info))
    end)
    ces.spawn(function() pcall(ces.load, "t/none.lua") end)
    ces.run()
  )LUA";
  BOOST_CHECK_EQUAL(runAndCollect("stashed", src), "info:table");
}

// Each call that waits has a number of its own, and there are 65535. One more call
// fails, and the program goes on.
BOOST_AUTO_TEST_CASE(ACallWithNoFreeNumberFails) {
  // The memory of so many tasks costs nothing here.
  BOOST_REQUIRE(server->_setConfigKnob("fee_compute_rss_byte_day", 0));
  const std::string src = R"LUA(
    local pfx = ces.client_recv()
    local N, ok, failed = 65536, 0, 0
    for _ = 1, N do
      ces.spawn(function()
        if ces.random_bytes(1) then ok = ok + 1 else failed = failed + 1 end
        if ok + failed == N then ces.client_send(pfx, ok .. ":" .. failed) end
      end)
    end
    ces.run()
  )LUA";
  BOOST_CHECK_EQUAL(runAndCollect("full", src, std::chrono::minutes(5)), "65535:1");
}

BOOST_AUTO_TEST_SUITE_END()

// ===========================================================================
// Conn handlers as coroutines: on_open/on_data/on_close run in their own
// coroutine, so a handler can make blocking-looking calls that yield -- and
// frames for one conn stay strictly ordered behind a parked handler.
// ===========================================================================

namespace {
// Its program has a port to ask other servers.
struct LuaConnNetFixture : LuaConnFixture {
  LuaConnNetFixture() : LuaConnFixture([](CesConfig& cfg) {
    cfg.computePortCount = 1;
    cfg.computePortBase = findFreeUdpPortRange(cfg.computePortCount);
  }) {}
};
}  // namespace

BOOST_FIXTURE_TEST_SUITE(AsyncConnTests, LuaConnFixture)

// on_data calls ces.sleep AND a host I/O verb, then replies. ces.sleep yields
// and is only legal inside a coroutine -- if on_data were dispatched on the
// main thread (as it was before handlers became coroutines) this would error
// "only inside spawn" and no reply would come back. A correct "ok:0" reply is
// the proof that the handler itself is a transparently-yielding coroutine.
BOOST_AUTO_TEST_CASE(OnDataIsAYieldingCoroutine) {
  const std::string scriptPath = "/h/" + ownerKey.getPublicKeyHexStr() + "/h_yield.lua";
  const std::string src =
    "ces.conn.set_listener({\n"
    "  on_data = function(conn, data)\n"
    "    ces.sleep(0)\n"
    "    local a = ces.account_read(string.rep('\\0', 32))\n"
    "    conn:write('ok:' .. tostring(a.balance))\n"
    "  end,\n"
    "})\n"
    "ces.conn.run()\n";
  uploadScript(scriptPath, src);
  uint64_t instId = launchScript(scriptPath);
  BOOST_REQUIRE(instId > 0);
  BOOST_REQUIRE(waitInstanceListening(*server, instId));

  PlexLuaPeer peer;
  BOOST_REQUIRE(peer.start() != 0);
  ces::BindDigest bindDigest{};
  BOOST_REQUIRE(peer.bind(rpcPort, userKey, bindDigest));
  auto r = peer.attach(userKey, bindDigest, instId);
  CES_REQUIRE_RC_EQ(r.status, CES_OK);

  ces::Bytes ping{'x'};
  BOOST_REQUIRE(peerWrite(peer, ping));
  ces::Bytes got;
  BOOST_REQUIRE(peerReadExact(peer, got, 4, kTestWaitLimit));
  BOOST_CHECK_EQUAL(std::string(got.begin(), got.end()), "ok:0");
  peer.closeStream();
}

// A ces.every timer whose body calls ces.sleep proves three things at once:
//   * the timer body runs in a COROUTINE -- ces.sleep is "only inside spawn",
//     so on the old host-thread dispatch it would error every tick and the body
//     would never get past it;
//   * an inbound on_data answering WHILE the tick is parked proves the timer no
//     longer freezes the VM;
//   * `entered` staying at 1 across the many re-fires that come due during one
//     long park proves skip-if-busy (a long tick never laps itself).
// The first tick parks until probe 'b' releases it, so each probe sees a known
// state however slow the machine is. The program replies [entered][exited] as
// two ascii digits to each conn write. To probe 'n' it replies after 5 more
// beats of a second timer with the same interval, so re-fires came due.
BOOST_AUTO_TEST_CASE(TimerBodyIsCoroutineYieldsAndSkipsIfBusy) {
  const std::string scriptPath =
    "/h/" + ownerKey.getPublicKeyHexStr() + "/h_timer.lua";
  const std::string src =
    "local entered, exited, beats, released = 0, 0, 0, false\n"
    "ces.every(1, function()\n"
    "  entered = entered + 1\n"
    "  while not released do ces.sleep(1) end\n"   // park until probe 'b'
    "  exited = exited + 1\n"
    "end)\n"
    "ces.every(1, function() beats = beats + 1 end)\n"
    "ces.conn.set_listener({\n"
    "  on_data = function(conn, data)\n"
    "    if data == 'b' then released = true end\n"
    "    local upto = beats + 5\n"
    "    while data == 'n' and beats < upto do ces.sleep(1) end\n"
    "    local e = entered > 9 and 9 or entered\n"
    "    local x = exited  > 9 and 9 or exited\n"
    "    conn:write(tostring(e) .. tostring(x))\n"
    "  end,\n"
    "})\n"
    "ces.conn.run()\n";
  uploadScript(scriptPath, src);
  uint64_t instId = launchScript(scriptPath);
  BOOST_REQUIRE(instId > 0);
  BOOST_REQUIRE(waitInstanceListening(*server, instId));

  PlexLuaPeer peer;
  BOOST_REQUIRE(peer.start() != 0);
  ces::BindDigest bindDigest{};
  BOOST_REQUIRE(peer.bind(rpcPort, userKey, bindDigest));
  auto r = peer.attach(userKey, bindDigest, instId);
  CES_REQUIRE_RC_EQ(r.status, CES_OK);

  auto probe = [&](char c) {
    BOOST_REQUIRE(peerWrite(peer, ces::Bytes{static_cast<uint8_t>(c)}));
    ces::Bytes g;
    BOOST_REQUIRE(peerReadExact(peer, g, 2, kTestWaitLimit));
    return std::string(g.begin(), g.end());
  };

  // While the first tick parks, on_data still answers (the VM is not frozen),
  // and however many re-fires come due, exactly one tick has started
  // (skip-if-busy) and none has finished.
  std::string st;
  BOOST_CHECK_EQUAL(probe('n'), "10");

  // Release the tick. It resumes past ces.sleep (a real coroutine) and the
  // timer keeps ticking after it.
  probe('b');
  BOOST_CHECK(waitUntil([&] {
    st = probe('c');
    return st[0] >= '2' && st[1] >= '1';
  }));
  peer.closeStream();
}

// on_close runs also for a close by the program, and on_data does not run after it.
BOOST_AUTO_TEST_CASE(OnCloseRunsForACloseByTheProgram) {
  const std::string scriptPath =
    "/h/" + ownerKey.getPublicKeyHexStr() + "/h_closes.lua";
  const std::string src =
    "local ends, late = 0, 0\n"
    "ces.conn.set_listener({\n"
    "  on_data = function(conn, data)\n"
    "    if conn.closed then late = late + 1 return end\n"
    "    if data == 'q' then conn:write('b') conn:close() conn:close() return end\n"
    "    conn:write(ends .. ',' .. late)\n"
    "  end,\n"
    "  on_close = function(conn) if conn.closed then ends = ends + 1 end end })\n"
    "ces.run()\n";
  uploadScript(scriptPath, src);
  uint64_t instId = launchScript(scriptPath);
  BOOST_REQUIRE(instId > 0);
  BOOST_REQUIRE(waitInstanceListening(*server, instId));
  // The frames of one ask come in one piece.
  auto ask = [&](const std::string& frames, size_t want) {
    PlexLuaPeer peer;
    BOOST_REQUIRE(peer.start() != 0);
    ces::BindDigest bindDigest{};
    BOOST_REQUIRE(peer.bind(rpcPort, userKey, bindDigest));
    auto r = peer.attach(userKey, bindDigest, instId);
    CES_REQUIRE_RC_EQ(r.status, CES_OK);
    runSync(server->_rpcTaskIOExecutor(), [&] {
      for (const char c : frames) {
        const uint8_t b = static_cast<uint8_t>(c);
        server->computeHandler()->sendConnDataIn(instId, r.connId, &b, 1);
      }
    });
    ces::Bytes got;
    BOOST_REQUIRE(peerReadExact(peer, got, want, kTestWaitLimit));
    peer.closeStream();
    return std::string(got.begin(), got.end());
  };
  BOOST_CHECK_EQUAL(ask("qxx", 1), "b");
  BOOST_CHECK_EQUAL(ask("?", 3), "1,0");
}

// The data of a connection keeps its order when a call blocks between two frames.
BOOST_FIXTURE_TEST_CASE(ABlockingCallKeepsTheOrderOfTheData, LuaConnNetFixture) {
  const std::string scriptPath =
    "/h/" + ownerKey.getPublicKeyHexStr() + "/h_order.lua";
  const minx::Hash goOn = KeyPair().getPublicKeyAsHash();
  const std::string src = luaGate(serverPort, goOn) +
    "local got = ''\n"
    "ces.conn.set_listener({ on_data = function(conn, data)\n"
    "  if data == 'go' then\n"
    "    ces.spawn(function()\n"
    "      conn:write('1') gate(1)\n"            // 'A' comes now and stays in the pipe
    "      pcall(ces.load, 't/none.lua')\n"      // reads 'A'
    "      conn:write('2') gate(2)\n"            // 'B' comes now and stays in the pipe
    "    end)\n"
    "    return\n"
    "  end\n"
    "  got = got .. data\n"
    "  if #got == 2 then conn:write(got) end\n"
    "end })\n"
    "ces.run()\n";
  uploadScript(scriptPath, src);
  uint64_t instId = launchScript(scriptPath);
  BOOST_REQUIRE(instId > 0);
  BOOST_REQUIRE(waitInstanceListening(*server, instId));

  PlexLuaPeer peer;
  BOOST_REQUIRE(peer.start() != 0);
  ces::BindDigest bindDigest{};
  BOOST_REQUIRE(peer.bind(rpcPort, userKey, bindDigest));
  auto r = peer.attach(userKey, bindDigest, instId);
  CES_REQUIRE_RC_EQ(r.status, CES_OK);

  // Puts a byte of the user into the pipe of the program, and lets the program go on.
  ComputeHandler* h = server->computeHandler();
  const auto userSends = [&](uint8_t byte) {
    runSync(server->_rpcTaskIOExecutor(),
            [&] { h->sendConnDataIn(instId, r.connId, &byte, 1); });
    BOOST_REQUIRE(waitUntil([&] { return h->testOutboxBytes(instId) == 0; }));
    server->_brr(goOn, 1);
  };
  ces::Bytes got;
  BOOST_REQUIRE(peerWrite(peer, ces::Bytes{'g', 'o'}));
  BOOST_REQUIRE(peerReadExact(peer, got, 1, kTestWaitLimit));   // "1"
  userSends('A');
  BOOST_REQUIRE(peerReadExact(peer, got, 1, kTestWaitLimit));   // "2"
  userSends('B');
  BOOST_REQUIRE(peerReadExact(peer, got, 2, kTestWaitLimit));
  BOOST_CHECK_EQUAL(std::string(got.begin(), got.end()), "AB");
  peer.closeStream();
}

BOOST_AUTO_TEST_SUITE_END()

// ===========================================================================
// ces.chan — CSP channels (Hoare). spawn = sequential processes, chan = the
// message passing between them. recv is timeout-bounded so a channel can never
// add an unbounded wait. These pin send/recv, the timeout backstop, close, the
// buffered/drain/drop-on-closed lifecycle, value-type fidelity (messages, not
// bytes), and the fan-out-collect pattern a DHT lookup is built on.
// ===========================================================================

BOOST_FIXTURE_TEST_SUITE(ChanTests, AsyncFixture)

// The headline pattern: N workers each compute (via a yielding host call) then
// send; one coordinator recvs exactly N. This is the Kademlia α-fan-out shape.
BOOST_AUTO_TEST_CASE(FanOutCollect) {
  const std::string src = R"LUA(
    local pfx = ces.client_recv()
    local ch, N = ces.chan(), 5
    for i = 1, N do
      ces.spawn(function()
        ces.account_read(string.rep("\0", 32))   -- yield first, then send
        ch:send(i * 10)
      end)
    end
    ces.spawn(function()
      local sum = 0
      for _ = 1, N do local v = ch:recv(3000); sum = sum + (v or -1000) end
      ces.client_send(pfx, "sum:" .. sum)
    end)
    ces.run()
  )LUA";
  BOOST_CHECK_EQUAL(runAndCollect("fanout", src), "sum:150");
}

// recv on an empty channel returns nil,"timeout" after the bound -- the property
// that makes a channel unable to introduce an unbounded wait.
BOOST_AUTO_TEST_CASE(RecvTimesOut) {
  const std::string src = R"LUA(
    local pfx = ces.client_recv()
    ces.spawn(function()
      local ch = ces.chan()
      local v, err = ch:recv(1)
      ces.client_send(pfx, "to:" .. tostring(v) .. "," .. tostring(err))
    end)
    ces.run()
  )LUA";
  BOOST_CHECK_EQUAL(runAndCollect("recvto", src), "to:nil,timeout");
}

// close() wakes a parked recv-er with nil,"closed" -- the prompt-shutdown path.
BOOST_AUTO_TEST_CASE(CloseWakesRecver) {
  const std::string src = R"LUA(
    local pfx = ces.client_recv()
    local ch, waits = ces.chan(), false
    ces.spawn(function()
      waits = true
      local v, err = ch:recv(5000)
      ces.client_send(pfx, "cl:" .. tostring(v) .. "," .. tostring(err))
    end)
    ces.spawn(function()
      while not waits do ces.sleep(0) end
      ch:close()
    end)
    ces.run()
  )LUA";
  BOOST_CHECK_EQUAL(runAndCollect("close", src), "cl:nil,closed");
}

// Buffered sends queue; recv drains them in order EVEN after close; a send to a
// closed channel drops (false); a drained+closed recv returns nil,"closed".
BOOST_AUTO_TEST_CASE(BufferedDrainAndClosedDrop) {
  const std::string src = R"LUA(
    local pfx = ces.client_recv()
    ces.spawn(function()
      local ch = ces.chan()
      ch:send("a"); ch:send("b")
      ch:close()
      local dropped = ch:send("c")    -- closed -> false
      local x = ch:recv(100)          -- "a"
      local y = ch:recv(100)          -- "b"
      local z, e = ch:recv(100)       -- nil,"closed"
      ces.client_send(pfx, x .. y .. "," .. tostring(dropped) ..
                           "," .. tostring(z) .. ":" .. tostring(e))
    end)
    ces.run()
  )LUA";
  BOOST_CHECK_EQUAL(runAndCollect("buffered", src), "ab,false,nil:closed");
}

// A channel carries whole Lua VALUES, not bytes: a table sent is the table
// received, intact and typed. (Why it's send/recv, not read/write.)
BOOST_AUTO_TEST_CASE(CarriesLuaValues) {
  const std::string src = R"LUA(
    local pfx = ces.client_recv()
    local ch = ces.chan()
    ces.spawn(function() ch:send({ n = 7, s = "hi" }) end)
    ces.spawn(function()
      local v = ch:recv(3000)
      ces.client_send(pfx, "tbl:" .. tostring(v.n) .. v.s)
    end)
    ces.run()
  )LUA";
  BOOST_CHECK_EQUAL(runAndCollect("values", src), "tbl:7hi");
}

// The leak we designed against: recv-ing MORE than was sent must TIME OUT, not
// hang forever. Under-recv is free (the unsent value just GCs); over-recv is
// bounded by the timeout.
BOOST_AUTO_TEST_CASE(OverRecvTimesOutNotHangs) {
  const std::string src = R"LUA(
    local pfx = ces.client_recv()
    ces.spawn(function()
      local ch = ces.chan()
      ch:send(1)
      local a = ch:recv(100)          -- 1
      local b, e = ch:recv(1)         -- nothing left -> nil,"timeout"
      ces.client_send(pfx, "ovr:" .. tostring(a) .. "," ..
                           tostring(b) .. "," .. tostring(e))
    end)
    ces.run()
  )LUA";
  BOOST_CHECK_EQUAL(runAndCollect("overrecv", src), "ovr:1,nil,timeout");
}

// A task that waits keeps its channel, also when no variable refers to it.
BOOST_AUTO_TEST_CASE(AWaitKeepsItsChannel) {
  const std::string src = R"LUA(
    local pfx = ces.client_recv()
    local weak = setmetatable({}, {__mode = "v"})
    ces.spawn(function()
      weak[1] = ces.chan()
      weak[1]:recv(20000)              -- only this wait refers to the channel
    end)
    ces.spawn(function()
      weak[2] = ces.chan()             -- nothing refers to this one
      local rounds = 0
      while weak[2] and rounds < 300 do   -- garbage, until the collector took it
        rounds = rounds + 1
        local t = {}
        for j = 1, 2000 do t[j] = {j} end
        ces.sleep(0)
      end
      ces.client_send(pfx, weak[2] and "no collection" or
                           weak[1] and "kept" or "freed")
    end)
    ces.run()
  )LUA";
  BOOST_CHECK_EQUAL(runAndCollect("keepchan", src), "kept");
}

// A program cannot reach the finalizer of a channel.
BOOST_AUTO_TEST_CASE(TheFinalizerIsHidden) {
  const std::string src = R"LUA(
    local pfx = ces.client_recv()
    local ch = ces.chan()
    ch:send(7)
    ces.client_send(pfx, tostring(ch.__gc) .. ":" .. tostring(getmetatable(ch)) ..
                         ":" .. tostring(ch:recv(0)))
    ces.run()
  )LUA";
  BOOST_CHECK_EQUAL(runAndCollect("chanmt", src), "nil:false:7");
}

// A wait with no limit waits, and lets the other tasks run.
BOOST_AUTO_TEST_CASE(AWaitWithNoLimitWaits) {
  const std::string src = R"LUA(
    local pfx = ces.client_recv()
    local ch, naps, ticks = ces.chan(), 0, 0
    ces.spawn(function()
      local v
      repeat v = ch:recv(math.huge) until v
      ces.client_send(pfx, v .. ":" .. naps .. ":" .. ticks)
    end)
    ces.spawn(function() while true do ces.sleep(math.huge) naps = naps + 1 end end)
    ces.every(math.huge, function() ticks = ticks + 1 end)
    ces.spawn(function()
      for _ = 1, 20 do ces.sleep(0) end   -- rounds of the loop for the other tasks
      ch:send("job")
    end)
    ces.run()
  )LUA";
  BOOST_CHECK_EQUAL(runAndCollect("forever", src), "job:0:0");
}

BOOST_AUTO_TEST_SUITE_END()
