// ===========================================================================
// builtin:compute × LuaJIT — hello-world echo round-trip.
// ===========================================================================
//
// The stub-process tests in test_compute.cpp verify the plumbing
// (LAUNCH / KILL / instance registry / file-deletion interlock /
// APPLICATION dispatch) using cescompmockd as the child. This file
// exercises the REAL runtime: it spawns cesluajitd, feeds it a
// three-line Lua script that echoes inbound client messages, and
// verifies the reply comes back through the server's APPLICATION
// push path.
//
// Everything is in-process except the cesluajitd child (whose
// whole point is to be a separate OS process). The test's "client"
// is a local Minx instance with a capturing listener.

#define BOOST_TEST_DYN_LINK
#include "test_common.h"
#include "test_compute_wait.h"
#include "test_e2e_common.h"

#include <ces/l2/compute_client.h>
#include <ces/buffer.h>
#include <ces/l2/file_client.h>
#include <ces/cesplex/mux.h>
#include <ces/l2/compute_handler.h>
#include <ces/l2/file_handler.h>
#include <ces/ramfilestore.h> // ces::sha256
#include <ces/server.h>

#include <unistd.h> // getpid

#include <minx/minx.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <string>
#include <thread>

using namespace ces;

namespace {

// Listener that captures inbound APPLICATION messages addressed to
// the test client's Minx.
struct CaptureListener : public minx::MinxListener {
  std::mutex m;
  std::condition_variable cv;
  std::vector<std::pair<uint8_t, minx::Bytes>> messages;

  void incomingApplication(const minx::SockAddr&, const uint8_t code,
                           const minx::Bytes& data) override {
    std::lock_guard lk(m);
    messages.emplace_back(code, data);
    cv.notify_all();
  }

  // Wait up to `timeout` for at least `minCount` messages.
  bool wait_for(size_t minCount, std::chrono::milliseconds timeout) {
    std::unique_lock lk(m);
    return cv.wait_for(lk, timeout, [&] { return messages.size() >= minCount; });
  }
};

struct LuaComputeFixture {
  std::unique_ptr<CesServer> server;
  fs::path tempDir;
  uint16_t serverPort = 0;
  uint16_t rpcPort = 0;
  std::string luajitBin;

  KeyPair ownerKey;       // owner of the Lua source file
  KeyPair clientKey;      // test "client" that talks to the program

  // Test client Minx (distinct from the CesClient the fixture also
  // stands up, to keep the APPLICATION capture path clean).
  std::unique_ptr<CaptureListener> listener;
  std::unique_ptr<minx::Minx> clientMinx;
  boost::asio::io_context clientNetIO, clientTaskIO;
  using WG = boost::asio::executor_work_guard<
    boost::asio::io_context::executor_type>;
  std::unique_ptr<WG> clientNetGuard;
  std::unique_ptr<WG> clientTaskGuard;
  std::thread clientNetThread, clientTaskThread;
  uint16_t clientPort = 0;

  // With `ports`, the programs can ask other servers.
  explicit LuaComputeFixture(uint16_t ports = 0) {
    blog::init();
    blog::set_level(blog::fatal);
    blog::set_level("plex", blog::fatal);

    tempDir = makeUniqueTempDir("compute_lua");

    minx::Hash serverPriv;
    serverPriv.fill(0xCC);

    CesConfig cfg = makeTestConfig(
      tempDir, serverPriv, std::numeric_limits<uint64_t>::max());
    // OS-allocated rpc port — no collisions, no time-modulo nonsense.
    cfg.rpcPort = 0;
    cfg.rpcAutoPort = true;
    cfg.cesplexMounts = {
      {"/ces/file/1",    "builtin:file"},
      {"/ces/compute/1", "builtin:compute"},
    };
    cfg.cesFileStoreMaxBytes = 16ull * 1024 * 1024;
    cfg.feeFileRent = 1;

    cfg.computeMaxInstances = 4;
    cfg.feeComputeSlotSec = 1;
    if (ports > 0) {
      cfg.computePortCount = ports;
      cfg.computePortBase = findFreeUdpPortRange(ports);
    }
    // Leave at production default (60 s). Tests that care about tick
    // side-effects drive them synchronously via
    // ces::_computeTestForceTick() rather than waiting on the timer.
    luajitBin = ces::e2e::findBinary("cesluajitd");
    cfg.cesComputeChildBinary = luajitBin;
    cfg.cesComputeUser = ""; // running as dev user; no drop attempted
    cfg.cesComputeWorkDir = (tempDir / "cescompute").string();

    server = std::make_unique<CesServer>(cfg);
    serverPort = server->start(0);
    BOOST_REQUIRE_MESSAGE(serverPort > 0, "server port bind failed");
    rpcPort = server->_rpcBoundPort();
    BOOST_REQUIRE_MESSAGE(rpcPort > 0, "rpc port bind failed");

    server->_brr(ownerKey.getPublicKeyAsHash(),  10'000'000'000);
    server->_brr(clientKey.getPublicKeyAsHash(), 10'000'000'000);

    // Test client Minx setup.
    listener = std::make_unique<CaptureListener>();
    minx::MinxConfig mc{};
    mc.instanceName = "tcl";
    mc.randomXVMsToKeep = 0;
    mc.randomXInitThreads = 0;
    mc.trustLoopback = true;
    clientMinx = std::make_unique<minx::Minx>(listener.get(), mc);
    clientNetGuard = std::make_unique<WG>(clientNetIO.get_executor());
    clientTaskGuard = std::make_unique<WG>(clientTaskIO.get_executor());
    clientNetThread = std::thread([this]() { clientNetIO.run(); });
    clientTaskThread = std::thread([this]() { clientTaskIO.run(); });
    clientPort = clientMinx->openSocket(
      boost::asio::ip::address_v6::any(), 0,
      clientNetIO, clientTaskIO);
    BOOST_REQUIRE_MESSAGE(clientPort > 0,
                          "test client minx socket failed to open");

    // Prime server's presence cache — lets the running program's
    // ces.client_send resolve our client's 8-byte prefix to an addr.
    minx::SockAddr clientLoop(
      boost::asio::ip::make_address("::1"), clientPort);
    HashPrefix clientPfx = Account::getMapKey(clientKey.getPublicKeyAsHash());
    server->_primePresence(clientPfx, clientLoop);

    server->_drainLogic();
  }

  ~LuaComputeFixture() {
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

  // Upload the given Lua source at path (absolute CES name) using
  // the owner key. Caller supplies enough file_balance to cover
  // CREATE upfront + WRITE costs at the fixture's fees.
  // `initialDeposit` defaults to 100M (1 user-credit) — small,
  // matches the original test budget for plumbing-only checks.
  // Tests that exercise asset minting / heavier program-account
  // spend should bump this explicitly.
  void uploadScript(const std::string& path,
                    const std::string& source,
                    uint64_t initialDeposit = 100'000'000ULL) {
    CesFileClient fc;
    fc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
    CES_REQUIRE_OK(fc.connect("localhost", rpcPort, ownerKey));
    uint64_t bal = 0, cost = 0;
    CES_REQUIRE_OK(fc.create(
      path,
      /*size=*/source.size(),
      /*pricePerKb=*/0,
      initialDeposit,
      bal, cost));
    ces::Bytes content(source.begin(), source.end());
    CES_REQUIRE_OK(fc.write(path, /*offset=*/0, content, bal));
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

  // The memory that the program `pid` has now.
  uint64_t rssOf(uint64_t pid) {
    ComputeHandler* h = server->computeHandler();
    h->testForceTick();
    for (const auto& s : h->snapshot())
      if (s.pid == pid) return s.rssBytes;
    return 0;
  }

  // Compute the 8-byte prog prefix used both to address outbound
  // CES_APP_COMPUTE_MSG packets and as the "from" ID on replies.
  std::array<uint8_t, 8> progPrefixOf(const std::string& path) {
    minx::Hash h = ces::sha256(
      reinterpret_cast<const uint8_t*>(path.data()), path.size());
    std::array<uint8_t, 8> pf{};
    std::memcpy(pf.data(), h.data(), 8);
    return pf;
  }

  // Fire a CES_APP_COMPUTE_MSG to the server destined for the
  // running program under `prog_pfx`. Payload is the opaque body.
  // Wire body (what Minx's sendApplication takes as "data"):
  //   [1B flags=0][8B prog_pfx][u16 BE len][payload]
  void sendAppToProgram(const std::array<uint8_t, 8>& prog_pfx,
                        const std::string& payload) {
    minx::Bytes pkt;
    ces::Buffer::put<uint8_t>(pkt, 0); // flags
    pkt.insert(pkt.end(), prog_pfx.begin(), prog_pfx.end());
    ces::Buffer::put<uint16_t>(pkt, static_cast<uint16_t>(payload.size()));
    pkt.insert(pkt.end(), payload.begin(), payload.end());
    minx::SockAddr srv(
      boost::asio::ip::make_address("::1"), serverPort);
    clientMinx->sendApplication(srv, pkt, CES_APP_COMPUTE_MSG);
  }
};

struct LuaComputeNetFixture : LuaComputeFixture {
  LuaComputeNetFixture() : LuaComputeFixture(1) {}
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(ComputeLuaTests, LuaComputeFixture)

BOOST_AUTO_TEST_CASE(HelloWorldEcho) {
  // Tiny echo program. `ces.client_recv` is blocking by default;
  // the while loop terminates when the socket closes (pfx == nil)
  // — the supervisor sends SIGKILL on fund depletion, which hits
  // us before the pipe closes cleanly, but a clean pipe close is
  // also handled.
  const std::string echoSource =
    "while true do\n"
    "  local pfx, msg = ces.client_recv()\n"
    "  if not pfx then break end\n"
    "  ces.client_send(pfx, 'Hello, ' .. msg .. '!')\n"
    "end\n";

  const std::string path =
    "/h/" + ownerKey.getPublicKeyHexStr() + "/echo.lua";
  uploadScript(path, echoSource);
  uint64_t instId = launchScript(path);
  BOOST_REQUIRE(instId > 0);

  auto pfx = progPrefixOf(path);

  BOOST_REQUIRE(waitInstanceConnected(*server, instId));

  sendAppToProgram(pfx, "World");

  BOOST_REQUIRE_MESSAGE(
    listener->wait_for(1, kTestWaitLimit),
    "timed out waiting for program to reply");

  std::pair<uint8_t, minx::Bytes> got;
  {
    std::lock_guard lk(listener->m);
    BOOST_REQUIRE(!listener->messages.empty());
    got = listener->messages.front();
  }

  BOOST_CHECK_EQUAL(static_cast<int>(got.first),
                    static_cast<int>(CES_APP_COMPUTE_MSG));
  const auto& data = got.second;
  // [1B flags=0][8B prog_pfx][u16 BE len][payload]
  BOOST_REQUIRE(data.size() >= 11);
  BOOST_CHECK_EQUAL(static_cast<int>(data[0]), 0);
  BOOST_CHECK(std::memcmp(data.data() + 1, pfx.data(), 8) == 0);
  uint16_t len = ces::Buffer::peek<uint16_t>(
    reinterpret_cast<const uint8_t*>(data.data()) + 9);
  BOOST_REQUIRE_EQUAL(data.size(), static_cast<size_t>(11) + len);
  std::string payload(
    reinterpret_cast<const char*>(data.data() + 11), len);
  BOOST_CHECK_EQUAL(payload, "Hello, World!");
}

// ---------------------------------------------------------------------------
// File-API round-trip: the Lua program receives a client message, stashes
// it in /h/<owner>/greet.txt via CREATE+APPEND, reads it back, and echoes
// the contents. Proves that owner-authority file ops dispatched from Lua
// through the compute handler's IPC path reach the in-process file
// primitives and that the reply data makes it all the way back to the
// Lua script.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(FileApiRoundTrip) {
  const std::string ownerHex = ownerKey.getPublicKeyHexStr();
  const std::string scriptPath = "/h/" + ownerHex + "/file_echo.lua";
  const std::string dataPath   = "/h/" + ownerHex + "/greet.txt";

  // Program does:
  //   1. wait for one inbound message (pfx, msg)
  //   2. create a 512-byte sparse file + deposit 10M credits into it
  //   3. append the message text to it
  //   4. read the message back from offset 0
  //   5. reply "Hello, <readback>!"
  const std::string src =
    std::string("local dpath = '") + dataPath + "'\n" +
    "local pfx, msg = ces.client_recv()\n"
    "if not pfx then return end\n"
    "-- CREATE: 512 bytes sparse, no price, 10M deposit, text/plain.\n"
    "local okc, fb = ces.file_create(dpath, 512, 0, 10000000, 'text/plain')\n"
    "if not okc then\n"
    "  ces.client_send(pfx, 'create_failed:' .. tostring(fb))\n"
    "  return\n"
    "end\n"
    "-- APPEND the inbound message.\n"
    "local oka, fb2, sz = ces.file_append(dpath, msg)\n"
    "if not oka then\n"
    "  ces.client_send(pfx, 'append_failed:' .. tostring(fb2))\n"
    "  return\n"
    "end\n"
    "-- READ it back at the end of the sparse region (original size=512).\n"
    "local data = ces.file_read(dpath, 512, sz - 512)\n"
    "if not data then\n"
    "  ces.client_send(pfx, 'read_failed')\n"
    "  return\n"
    "end\n"
    "ces.client_send(pfx, 'Hello, ' .. data .. '!')\n";

  uploadScript(scriptPath, src);
  uint64_t instId = launchScript(scriptPath);
  BOOST_REQUIRE(instId > 0);

  auto pfx = progPrefixOf(scriptPath);

  BOOST_REQUIRE(waitInstanceConnected(*server, instId));

  sendAppToProgram(pfx, "World");

  BOOST_REQUIRE_MESSAGE(
    listener->wait_for(1, kTestWaitLimit),
    "timed out waiting for program to reply");

  std::pair<uint8_t, minx::Bytes> got;
  {
    std::lock_guard lk(listener->m);
    BOOST_REQUIRE(!listener->messages.empty());
    got = listener->messages.front();
  }
  BOOST_CHECK_EQUAL(static_cast<int>(got.first),
                    static_cast<int>(CES_APP_COMPUTE_MSG));
  const auto& data = got.second;
  BOOST_REQUIRE(data.size() >= 11);
  uint16_t len = ces::Buffer::peek<uint16_t>(
    reinterpret_cast<const uint8_t*>(data.data()) + 9);
  BOOST_REQUIRE_EQUAL(data.size(), static_cast<size_t>(11) + len);
  std::string payload(
    reinterpret_cast<const char*>(data.data() + 11), len);
  BOOST_CHECK_EQUAL(payload, "Hello, World!");
}

// ---------------------------------------------------------------------------
// Fees: a Lua program's file ops must drain the SOURCE file's file_balance
// at the same per-op rates as if the owner had run them over `cesh file`.
// Without this drain, the feature is spammable — any running program could
// do unbounded writes/reads for free.
//
// This test checks two things:
//   1. After a few file ops, source file_balance dropped by AT LEAST
//      feeQuery × op_count.
//   2. Writes/reads drain additional per-KB fees on top.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(FileApiFeesDrainSource) {
  const std::string ownerHex = ownerKey.getPublicKeyHexStr();
  const std::string scriptPath = "/h/" + ownerHex + "/file_fees.lua";
  const std::string dataPath   = "/h/" + ownerHex + "/fees_scratch.txt";

  // Program: wait for message, then do 5 file ops in sequence, then
  // reply with "done". We'll STAT the source before/after from the
  // test-side to check its file_balance dropped.
  const std::string src =
    std::string("local dpath = '") + dataPath + "'\n" +
    "local pfx, msg = ces.client_recv()\n"
    "if not pfx then return end\n"
    "ces.file_create(dpath, 256, 0, 5000000, 'text/plain')\n"
    "ces.file_append(dpath, 'AAAA')\n"
    "ces.file_append(dpath, 'BBBB')\n"
    "ces.file_read(dpath, 256, 4)\n"
    "ces.file_delete(dpath)\n"
    "ces.client_send(pfx, 'done')\n";

  uploadScript(scriptPath, src);

  // Snapshot source file_balance BEFORE launch. LAUNCH takes a 15-min
  // upfront slot-fee off it, so we capture after the launch has
  // settled but before the program runs its file ops.
  uint64_t instId = launchScript(scriptPath);
  BOOST_REQUIRE(instId > 0);
  auto pfx = progPrefixOf(scriptPath);
  BOOST_REQUIRE(waitInstanceConnected(*server, instId));

  auto readSourceBalance = [&]() -> uint64_t {
    std::array<uint8_t, 32> ownerPk;
    uint64_t bal = 0;
    BOOST_REQUIRE(
      server->fileHandler()->readOwnerAndBalance(scriptPath, ownerPk, bal));
    return bal;
  };
  uint64_t before = readSourceBalance();

  sendAppToProgram(pfx, "x");

  BOOST_REQUIRE_MESSAGE(
    listener->wait_for(1, kTestWaitLimit),
    "timed out waiting for program to reply");

  // The answer of file_delete comes after its refund to the source.
  uint64_t after = readSourceBalance();

  // The program did: CREATE + APPEND + APPEND + READ + DELETE = 5 ops
  // each costing at LEAST feeQuery. Source file_balance must have
  // dropped by at least 5 × feeQuery, but should be close to that
  // value since the DELETE refunded most of the 5M initial deposit
  // that was pulled off source on CREATE.
  //
  // The exact delta is:
  //   feeQuery × 5
  //   + kbCeil(4)*feeFileRead = 1*feeFileRead    (READ)
  //   + initial_deposit_5M - refund               (~5M that round-trips
  //                                                to source via DELETE's
  //                                                refund, minus small
  //                                                per-op drains on target)
  // Concretely: refund ≈ 5M - 2*kbCeil(4)*feeFileWrite - tiny_upfront
  //           ≈ 5M - 2*feeFileWrite - ε
  // So (before - after) ≈ 5*feeQuery + feeFileRead + 2*feeFileWrite
  //
  // We just assert the floor — 5 × feeQuery — and that after > 0
  // (program didn't drain its wallet to zero).
  const CesConfig& cfg = server->_config();
  uint64_t expectedMin = 5ull * cfg.feeQuery;
  BOOST_CHECK_MESSAGE(before >= after + expectedMin,
    "source file_balance did not drop enough: before=" << before
    << " after=" << after << " expected_min_drop=" << expectedMin);
  BOOST_CHECK(after > 0);
}

// ---------------------------------------------------------------------------
// Direct sampler: read /proc for the test process itself. RSS must be
// positive (we're a real running process with plenty of malloc'd state);
// ticks must be readable. Tests the parser + pagesize conversion, not
// the supervisor integration.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(ReadProcSampleOfSelf) {
  uint64_t ticks = 0, rss = 0;
  BOOST_REQUIRE(ces::_computeTestReadProcSample(::getpid(), ticks, rss));
  BOOST_CHECK(rss > 0);
  BOOST_CHECK_MESSAGE(rss < uint64_t(1024) * 1024 * 1024 * 64,
    "unreasonable RSS from /proc: " << rss);
  // ticks may be 0 on a just-started process — no lower bound.
}

// ---------------------------------------------------------------------------
// Integration: a Lua program that allocates ~32 MB and busy-loops gets
// non-zero CPU basis points (ideally near 10000 — 100% of one core)
// and its RSS exceeds the allocated buffer. The test reads the process
// too, so it knows the least that the supervisor must find between two
// ticks, also on a loaded machine.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(CpuAndRssReportedForBusyLuaProgram) {
  const std::string ownerHex = ownerKey.getPublicKeyHexStr();
  const std::string scriptPath = "/h/" + ownerHex + "/burner.lua";

  constexpr uint64_t kHeld = 32ull * 1024 * 1024;
  // Allocate ~32 MB (string.rep), anchor it to a table so the GC
  // doesn't collect. Then busy-loop summing integers forever —
  // single-threaded LuaJIT will saturate one core.
  const std::string src =
    "local big = string.rep(string.rep('X', 1024), 32 * 1024)\n"
    "_G.__anchor = big\n"
    "local x = 0\n"
    "while true do\n"
    "  for i = 1, 100000 do x = x + i end\n"
    "end\n";

  uploadScript(scriptPath, src);
  uint64_t instId = launchScript(scriptPath);
  BOOST_REQUIRE(instId > 0);

  ComputeHandler* h = server->computeHandler();
  const int osPid = h->testInstanceOsPid(instId);
  BOOST_REQUIRE_GT(osPid, 0);
  uint64_t ticks = 0, rss = 0;
  const auto look = [&] { return ces::_computeTestReadProcSample(osPid, ticks, rss); };
  // The busy loop comes right after the allocation.
  BOOST_REQUIRE(waitUntil([&] { return look() && rss >= kHeld; }));

  // Two samples of the supervisor, with 3 clock ticks of CPU or more between them.
  const auto t0 = std::chrono::steady_clock::now();
  h->testForceTick();
  BOOST_REQUIRE(look());
  const uint64_t first = ticks;
  BOOST_REQUIRE(waitUntil([&] { return look() && ticks >= first + 3; }));
  const uint64_t used = ticks - first;
  h->testForceTick();
  const auto us = static_cast<uint64_t>(
    std::chrono::duration_cast<std::chrono::microseconds>(
      std::chrono::steady_clock::now() - t0).count());

  CesComputeClient cc;
  cc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(cc.connect("localhost", rpcPort, ownerKey));
  CesComputeClient::InstanceInfo info;
  CES_REQUIRE_OK(cc.stat(instId, info));
  // Tear down the busy-looping child before disconnect — on the same
  // channel so we don't rebuild the CesPlex handshake.
  CES_REQUIRE_OK(cc.kill(instId));
  cc.disconnect();

  BOOST_CHECK_EQUAL(info.pid, instId);
  // The supervisor saw `used` ticks or more, in `us` or less.
  const auto perSec = static_cast<uint64_t>(::sysconf(_SC_CLK_TCK));
  BOOST_CHECK_GE(info.cpuBasisPoints,
                 std::min<uint64_t>(10000, used * 10'000'000'000ull / (perSec * us)));
  BOOST_CHECK_GE(info.rssBytes, kHeld);
}

// ---------------------------------------------------------------------------
// A program whose allocation blows past the per-process RLIMIT_AS dies on
// the spot — the kernel denies the allocation (compute_process_mem_max,
// here the 256 MB default, wired into the child). OOM is an instant,
// machine-wide attack vector, so a memory bomb is contained — killed, not
// billed-and-tolerated — and the host + other instances are unharmed.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(MemoryBombIsContainedByRlimit) {
  const std::string ownerHex = ownerKey.getPublicKeyHexStr();
  const std::string bombPath = "/h/" + ownerHex + "/bomb.lua";
  // 1 GB allocation — far over the 256 MB RLIMIT_AS. string.rep's alloc
  // fails, the program errors out, the child exits, the supervisor reaps.
  uploadScript(bombPath,
    "local big = string.rep('X', 1024 * 1024 * 1024)\n"
    "_G.__anchor = big\n"
    "while true do ces.client_recv() end\n");
  uint64_t bombId = launchScript(bombPath);
  BOOST_REQUIRE(bombId > 0);   // launch ok: child connects before running Lua

  // The child runs the Lua, the 1 GB alloc is denied, it exits; the IPC
  // EOF path reaps the instance.
  BOOST_REQUIRE(waitInstanceGone(*server, bombId));

  CesComputeClient cc;
  cc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(cc.connect("localhost", rpcPort, ownerKey));

  // The bomb is gone.
  CesComputeClient::InstanceInfo info;
  uint8_t rc = cc.stat(bombId, info);
  BOOST_CHECK_MESSAGE(rc == CES_ERROR_COMPUTE_INSTANCE_NOT_FOUND,
    "memory-bomb instance must be reaped, got rc=" << int(rc));

  // The host still serves: a normal program launches fine afterward.
  const std::string okPath = "/h/" + ownerHex + "/ok.lua";
  uploadScript(okPath, "while true do ces.client_recv() end\n");
  uint64_t okId = launchScript(okPath);
  BOOST_CHECK(okId > 0);
  CES_REQUIRE_OK(cc.kill(okId));
  cc.disconnect();
}

// ---------------------------------------------------------------------------
// The sandbox loads only a minimal computation surface (base minus the
// dangerous primitives, plus string/table/math/bit). A program that finds
// any banned global present — or string.dump, or a missing safe library —
// errors at top level (and the child dies); a clean one runs and stays
// alive. Guards both halves of the contract: nothing dangerous is reachable
// (notably the code/bytecode loaders), and the calculator surface is intact.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(SandboxStripsDangerousGlobals) {
  const std::string ownerHex = ownerKey.getPublicKeyHexStr();
  const std::string path = "/h/" + ownerHex + "/sandbox.lua";
  uploadScript(path,
    // Code/bytecode loaders, OS/process/debug surfaces, environment
    // reflection, GC control, userdata fabrication, and stdout — all gone.
    "local banned = {'load','loadstring','loadfile','dofile','require',\n"
    "  'os','io','debug','package','ffi','newproxy','collectgarbage',\n"
    "  'getfenv','setfenv','gcinfo','print'}\n"
    "for _, n in ipairs(banned) do\n"
    "  if _G[n] ~= nil then error('sandbox breach: ' .. n) end\n"
    "end\n"
    // string.dump produces bytecode; it must be gone too (table field).
    "if string.dump ~= nil then error('sandbox breach: string.dump') end\n"
    // The safe computation surface must still be present.
    "if type(string.format) ~= 'function' then error('missing string') end\n"
    "if type(table.insert) ~= 'function' then error('missing table') end\n"
    "if type(math.floor) ~= 'function' then error('missing math') end\n"
    "if type(bit.band) ~= 'function' then error('missing bit') end\n"
    "ces.conn.set_listener({})\n"   // the checks passed: the test sees this
    "while true do ces.client_recv() end\n");
  uint64_t instId = launchScript(path);
  BOOST_REQUIRE(instId > 0);

  // If any global leaked, the top-level error kills the child before it
  // opens its listener. An open listener proves the checks passed.
  BOOST_REQUIRE(waitInstanceListening(*server, instId));

  CesComputeClient cc;
  cc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(cc.connect("localhost", rpcPort, ownerKey));
  CesComputeClient::InstanceInfo info;
  uint8_t rc = cc.stat(instId, info);
  BOOST_CHECK_MESSAGE(rc == CES_OK,
    "sandbox program must survive (all dangerous globals nil); rc=" << int(rc));
  if (rc == CES_OK) CES_REQUIRE_OK(cc.kill(instId));
  cc.disconnect();
}

// ---------------------------------------------------------------------------
// Programs are Lua TEXT only. A "source" whose first byte is the LuaJIT
// bytecode marker (0x1B) must be refused by the child — unverified bytecode
// bypasses the language-level sandbox and is an escape vector — killing the
// instance instead of executing it.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(RefusesBytecodeProgram) {
  const std::string ownerHex = ownerKey.getPublicKeyHexStr();
  const std::string path = "/h/" + ownerHex + "/bytecode.lua";
  // First byte 0x1B = the bytecode marker; the rest is irrelevant.
  uploadScript(path, std::string(1, '\x1b') + "LJ not real bytecode");
  uint64_t instId = launchScript(path);
  BOOST_REQUIRE(instId > 0);   // launch ok: child connects before it loads

  // The child reads the bootstrap, sees the bytecode marker, refuses, and
  // exits; the supervisor reaps it.
  BOOST_REQUIRE(waitInstanceGone(*server, instId));

  CesComputeClient cc;
  cc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(cc.connect("localhost", rpcPort, ownerKey));
  CesComputeClient::InstanceInfo info;
  uint8_t rc = cc.stat(instId, info);
  BOOST_CHECK_MESSAGE(rc == CES_ERROR_COMPUTE_INSTANCE_NOT_FOUND,
    "bytecode program must be refused and the child die; rc=" << int(rc));
  cc.disconnect();
}

// ---------------------------------------------------------------------------
// ces.exit() ends the instance at once. The program makes a 1-byte mark file,
// calls ces.exit() and then tries to append to the mark. The instance must go
// from the supervisor, the mark must keep its 1 byte (no code ran after the
// exit), and the source file must stay. A second coroutine that sleeps in a
// loop keeps a program without ces.exit alive.
// ---------------------------------------------------------------------------

namespace {
uint64_t markSize(CesServer& server, uint16_t rpcPort, const KeyPair& owner,
                  const std::string& path, uint8_t& rc) {
  CesFileClient fc;
  fc.setServerPubkey(server._serverKeyPair().getPublicKeyAsHash());
  rc = fc.connect("localhost", rpcPort, owner);
  if (rc != CES_OK) return 0;
  CesFileClient::StatInfo info;
  rc = fc.stat(path, info);
  fc.disconnect();
  return info.size;
}
}  // namespace

BOOST_AUTO_TEST_CASE(Exit_FromCoroutine_EndsInstance) {
  const std::string ownerHex = ownerKey.getPublicKeyHexStr();
  const std::string path = "/h/" + ownerHex + "/exit_co.lua";
  const std::string mark = "/h/" + ownerHex + "/exit_co.mark";
  uploadScript(path,
    "local p = '" + mark + "'\n"
    "ces.spawn(function() while true do ces.sleep(20) end end)\n"
    "ces.spawn(function()\n"
    "  ces.file_create(p, 1, 0, 1000000)\n"
    "  ces.exit()\n"
    "  ces.file_append(p, 'b')\n"
    "end)\n"
    "ces.run()\n");
  uint64_t instId = launchScript(path);
  BOOST_REQUIRE(instId > 0);
  BOOST_REQUIRE(waitInstanceGone(*server, instId));

  uint8_t rc = CES_ERROR_INTERNAL;
  BOOST_CHECK_EQUAL(markSize(*server, rpcPort, ownerKey, mark, rc), 1u);
  BOOST_CHECK_EQUAL(int(rc), int(CES_OK));
  markSize(*server, rpcPort, ownerKey, path, rc);
  BOOST_CHECK_MESSAGE(rc == CES_OK, "source must stay; rc=" << int(rc));
}

// In the main chunk, ces.exit() also ends the process at once, so a pcall
// around it cannot catch it and continue.
BOOST_AUTO_TEST_CASE(Exit_FromMainChunk_UnderPcall_EndsInstance) {
  const std::string ownerHex = ownerKey.getPublicKeyHexStr();
  const std::string path = "/h/" + ownerHex + "/exit_main.lua";
  const std::string mark = "/h/" + ownerHex + "/exit_main.mark";
  uploadScript(path,
    "local p = '" + mark + "'\n"
    "ces.file_create(p, 1, 0, 1000000)\n"
    "pcall(ces.exit)\n"
    "ces.file_append(p, 'b')\n"
    "ces.run()\n");
  uint64_t instId = launchScript(path);
  BOOST_REQUIRE(instId > 0);
  BOOST_REQUIRE(waitInstanceGone(*server, instId));

  uint8_t rc = CES_ERROR_INTERNAL;
  BOOST_CHECK_EQUAL(markSize(*server, rpcPort, ownerKey, mark, rc), 1u);
  BOOST_CHECK_EQUAL(int(rc), int(CES_OK));
}

// ---------------------------------------------------------------------------
// Best-effort DELIVER frames (incoming CES_APP_COMPUTE_MSG) are shed once
// the per-instance outbound queue is deep, so a remote flood aimed at a
// slow or non-reading program cannot grow the server's memory without
// bound. Floods far past the cap and asserts the queue saturates rather
// than tracking the flood size.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(DeliverFloodIsBounded) {
  const std::string path =
    "/h/" + ownerKey.getPublicKeyHexStr() + "/idle.lua";
  uploadScript(path, "while true do ces.client_recv() end\n");
  uint64_t instId = launchScript(path);
  BOOST_REQUIRE(instId > 0);
  BOOST_REQUIRE(waitInstanceConnected(*server, instId));

  // Push 5000 deliver frames at it on the strand, measured at peak (before
  // anything drains). Without the cap the outbox would hold all 5000 (and
  // keep climbing under a sustained flood → server OOM); with the cap it
  // saturates near kMaxDeliverBacklog (1024).
  size_t depth = server->computeHandler()->testFloodDeliver(instId, 5000);
  BOOST_CHECK_MESSAGE(depth > 0 && depth < 2000,
    "deliver flood must saturate at the cap, not the flood size; depth="
    << depth);

  // The instance survives the flood — it sheds messages, it does not die.
  CesComputeClient cc;
  cc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(cc.connect("localhost", rpcPort, ownerKey));
  CesComputeClient::InstanceInfo info;
  BOOST_CHECK_EQUAL(static_cast<int>(cc.stat(instId, info)),
                    static_cast<int>(CES_OK));
  cc.kill(instId);
  cc.disconnect();
}

// ---------------------------------------------------------------------------
// AuthenticAssetCreate: a Lua program calls ces.authentic_asset_create
// with a recipient pubkey and a payload. The server stamps the first
// 32 bytes of the asset's content with sha256(source || path), sets
// IMMUTABLE, owns the asset by the recipient, and returns CES_OK.
// We verify (a) the asset exists and is owned by the recipient,
// (b) the content's first 32 bytes equal the expected program hash,
// (c) the IMMUTABLE bit is enforced (updateAsset rejects).
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(AuthenticAssetCreate) {
  const std::string ownerHex = ownerKey.getPublicKeyHexStr();
  const std::string scriptPath = "/h/" + ownerHex + "/mint.lua";

  // Recipient is a fresh keypair the program will mint to.
  KeyPair recipientKey;
  std::string recipientPk(
    reinterpret_cast<const char*>(recipientKey.getPublicKeyAsHash().data()), 32);
  // Asset id is 32 fixed bytes — the test predetermines it so we
  // can query it back. The Lua source embeds it as a length-prefixed
  // string literal.
  std::array<uint8_t, 32> assetId{};
  for (int i = 0; i < 32; ++i)
    assetId[i] = static_cast<uint8_t>(0xA0 + (i & 0x1F));
  minx::Hash assetIdHash{};
  std::memcpy(assetIdHash.data(), assetId.data(), 32);

  // Encode the recipient and asset id as escaped Lua strings.
  auto luaEsc = [](const uint8_t* p, size_t n) {
    std::string out;
    char buf[8];
    for (size_t i = 0; i < n; ++i) {
      std::snprintf(buf, sizeof(buf), "\\%u",
                    static_cast<unsigned>(p[i]));
      out += buf;
    }
    return out;
  };
  std::string aidLit = luaEsc(assetId.data(), 32);
  std::string rcptLit = luaEsc(
    reinterpret_cast<const uint8_t*>(recipientPk.data()), 32);

  // Program waits for one client message. The message body is the
  // payload to mint into the asset (≤ 178 bytes).
  const std::string src =
    "local pfx, msg = ces.client_recv()\n"
    "if not pfx then return end\n"
    "local aid = '" + aidLit + "'\n"
    "local rcpt = '" + rcptLit + "'\n"
    "local ok, err = ces.authentic_asset_create(aid, rcpt, msg, 30)\n"
    "if ok then\n"
    "  ces.client_send(pfx, 'OK')\n"
    "else\n"
    "  ces.client_send(pfx, 'ERR:' .. tostring(err))\n"
    "end\n";

  // Authentic-asset mint debits the program account for asset
  // rent — give the file enough to cover (2+30) × feeAsset.
  uploadScript(scriptPath, src, /*initialDeposit=*/2'000'000'000ULL);
  uint64_t instId = launchScript(scriptPath);
  BOOST_REQUIRE(instId > 0);

  auto pfx = progPrefixOf(scriptPath);
  BOOST_REQUIRE(waitInstanceConnected(*server, instId));

  const std::string payload = "loot:gold-coin:50";
  sendAppToProgram(pfx, payload);

  BOOST_REQUIRE_MESSAGE(
    listener->wait_for(1, kTestWaitLimit),
    "timed out waiting for program to reply");
  std::pair<uint8_t, minx::Bytes> got;
  {
    std::lock_guard lk(listener->m);
    got = listener->messages.front();
  }
  const auto& data = got.second;
  BOOST_REQUIRE(data.size() >= 11);
  uint16_t len = ces::Buffer::peek<uint16_t>(
    reinterpret_cast<const uint8_t*>(data.data()) + 9);
  std::string reply(
    reinterpret_cast<const char*>(data.data() + 11), len);
  BOOST_CHECK_MESSAGE(reply == "OK",
    "program reported failure: " << reply);

  // The expected program-identity hash is sha256(source || path).
  ces::Bytes hashInput(src.begin(), src.end());
  hashInput.insert(hashInput.end(),
                   scriptPath.begin(), scriptPath.end());
  minx::Hash expectedProgHash = ces::sha256(
    hashInput.data(), hashInput.size());

  // Query the new asset via a fresh CesClient (the fixture's
  // CesClient isn't wired here — bring up our own briefly).
  CesClient queryClient(testServerEp(serverPort), false);
  queryClient.start(0);
  KeyPair queryKey;
  queryClient.setKey(queryKey);
  BOOST_REQUIRE(queryClient.connect());
  // Need a tiny balance for the signed query op.
  server->_brr(queryKey.getPublicKeyAsHash(), 1'000'000'000);
  server->_drainLogic();

  std::vector<AssetEntry> results;
  uint8_t qrc = queryClient.queryAssetSigned(assetIdHash, 0, results);
  CES_REQUIRE_OK(qrc);
  BOOST_REQUIRE_EQUAL(results.size(), 1u);
  const AssetEntry& e = results[0];

  // Owner == recipient prefix.
  HashPrefix recipientPrefix = Account::getMapKey(recipientKey.getPublicKeyAsHash());
  BOOST_CHECK(e.ownerId == recipientPrefix);

  // First 32 bytes of content are the expected program-identity hash.
  BOOST_CHECK(std::memcmp(e.content.data(),
                          expectedProgHash.data(), 32) == 0);
  // Next bytes are the user payload (zero-padded to 178).
  BOOST_CHECK(std::memcmp(e.content.data() + 32,
                          payload.data(), payload.size()) == 0);
  // Trailing bytes are zero.
  for (size_t i = 32 + payload.size(); i < e.content.size(); ++i) {
    BOOST_CHECK_EQUAL(static_cast<int>(e.content[i]), 0);
  }

  // Verify IMMUTABLE by trying to update it. First grant the
  // recipient a tiny balance so we can issue the update op as the
  // owner.
  server->_brr(recipientKey.getPublicKeyAsHash(), 1'000'000'000);
  server->_drainLogic();
  CesClient ownerClient(testServerEp(serverPort), false);
  ownerClient.start(0);
  ownerClient.setKey(recipientKey);
  BOOST_REQUIRE(ownerClient.connect());
  AssetData newData{};
  newData.fill(0xEE);
  uint8_t urc = ownerClient.updateAsset(
    assetIdHash, recipientPrefix, newData, 0);
  CES_CHECK_RC_EQ(urc, CES_ERROR_IMMUTABLE);

  ownerClient.stop();
  queryClient.stop();
}

// ---------------------------------------------------------------------------
// AuthenticAssetHashStableAcrossMints: minting two assets from the
// same program produces identical first-32B prefixes (the cached
// program_hash is reused, no re-hashing).
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(AuthenticAssetHashStableAcrossMints) {
  const std::string ownerHex = ownerKey.getPublicKeyHexStr();
  const std::string scriptPath = "/h/" + ownerHex + "/mint2.lua";

  KeyPair recipientKey;
  std::string recipientPk(
    reinterpret_cast<const char*>(recipientKey.getPublicKeyAsHash().data()), 32);

  // Two distinct asset ids.
  std::array<uint8_t, 32> aid1{}, aid2{};
  for (int i = 0; i < 32; ++i) {
    aid1[i] = static_cast<uint8_t>(0xC0 + (i & 0x1F));
    aid2[i] = static_cast<uint8_t>(0xD0 + (i & 0x1F));
  }
  minx::Hash aid1Hash{}, aid2Hash{};
  std::memcpy(aid1Hash.data(), aid1.data(), 32);
  std::memcpy(aid2Hash.data(), aid2.data(), 32);

  auto luaEsc = [](const uint8_t* p, size_t n) {
    std::string out;
    char buf[8];
    for (size_t i = 0; i < n; ++i) {
      std::snprintf(buf, sizeof(buf), "\\%u",
                    static_cast<unsigned>(p[i]));
      out += buf;
    }
    return out;
  };
  std::string aid1Lit = luaEsc(aid1.data(), 32);
  std::string aid2Lit = luaEsc(aid2.data(), 32);
  std::string rcptLit = luaEsc(
    reinterpret_cast<const uint8_t*>(recipientPk.data()), 32);

  // Program mints two assets back-to-back.
  const std::string src =
    "local pfx, msg = ces.client_recv()\n"
    "if not pfx then return end\n"
    "local rcpt = '" + rcptLit + "'\n"
    "local ok1 = ces.authentic_asset_create('" + aid1Lit +
        "', rcpt, 'first', 30)\n"
    "local ok2 = ces.authentic_asset_create('" + aid2Lit +
        "', rcpt, 'second', 30)\n"
    "if ok1 and ok2 then\n"
    "  ces.client_send(pfx, 'OK')\n"
    "else\n"
    "  ces.client_send(pfx, 'ERR')\n"
    "end\n";

  // Two mints × ~8 user-credits each — fund the program account
  // with at least 16 user-credits worth.
  uploadScript(scriptPath, src, /*initialDeposit=*/2'000'000'000ULL);
  uint64_t instId = launchScript(scriptPath);
  BOOST_REQUIRE(instId > 0);

  BOOST_REQUIRE(waitInstanceConnected(*server, instId));
  sendAppToProgram(progPrefixOf(scriptPath), "go");

  BOOST_REQUIRE_MESSAGE(
    listener->wait_for(1, kTestWaitLimit),
    "timed out waiting for program to reply");
  {
    std::lock_guard lk(listener->m);
    const auto& data = listener->messages.front().second;
    uint16_t len = (uint16_t(uint8_t(data[9])) << 8)
                 |  uint16_t(uint8_t(data[10]));
    std::string reply(
      reinterpret_cast<const char*>(data.data() + 11), len);
    BOOST_REQUIRE_EQUAL(reply, "OK");
  }

  CesClient qc(testServerEp(serverPort), false);
  qc.start(0);
  KeyPair qk;
  qc.setKey(qk);
  BOOST_REQUIRE(qc.connect());
  server->_brr(qk.getPublicKeyAsHash(), 1'000'000'000);
  server->_drainLogic();

  std::vector<AssetEntry> r1, r2;
  CES_REQUIRE_OK(qc.queryAssetSigned(aid1Hash, 0, r1));
  CES_REQUIRE_OK(qc.queryAssetSigned(aid2Hash, 0, r2));
  BOOST_REQUIRE_EQUAL(r1.size(), 1u);
  BOOST_REQUIRE_EQUAL(r2.size(), 1u);

  // Both assets share the same program-identity prefix.
  BOOST_CHECK(std::memcmp(r1[0].content.data(),
                          r2[0].content.data(), 32) == 0);
  // Different payloads survive at offset 32.
  BOOST_CHECK(std::memcmp(r1[0].content.data() + 32, "first", 5) == 0);
  BOOST_CHECK(std::memcmp(r2[0].content.data() + 32, "second", 6) == 0);

  qc.stop();
}

// ---------------------------------------------------------------------------
// Exec-path coverage for the mutators the FileApi* tests don't touch:
// DEPOSIT, SET_PRICE, RESIZE, WITHDRAW, STAT all dispatched in-process from
// Lua (source-billing). The program runs the chain on its own file and
// reports the post-mutation price+size, proving each exec* core ran and the
// sidecar reflects the changes.
// ---------------------------------------------------------------------------
BOOST_FIXTURE_TEST_CASE(FileApiExecMutatorsRoundTrip, LuaComputeFixture) {
  const std::string ownerHex = ownerKey.getPublicKeyHexStr();
  const std::string scriptPath = "/h/" + ownerHex + "/mutators.lua";
  const std::string dataPath   = "/h/" + ownerHex + "/mutators_scratch.bin";

  const std::string src =
    std::string("local p = '") + dataPath + "'\n" +
    "local pfx = ces.client_recv()\n"
    "if not pfx then return end\n"
    "if not ces.file_create(p, 256, 0, 5000000) then ces.client_send(pfx,'ERR-create'); return end\n"
    "if not ces.file_deposit(p, 1000000) then ces.client_send(pfx,'ERR-deposit'); return end\n"
    "if not ces.file_set_price(p, 7) then ces.client_send(pfx,'ERR-setprice'); return end\n"
    "if not ces.file_resize(p, 512) then ces.client_send(pfx,'ERR-resize'); return end\n"
    "if not ces.file_withdraw(p, 200000) then ces.client_send(pfx,'ERR-withdraw'); return end\n"
    "local info = ces.file_stat(p)\n"
    "if not info then ces.client_send(pfx,'ERR-stat'); return end\n"
    "ces.client_send(pfx, string.format('price=%d size=%d', info.price_per_kb, info.size))\n";

  uploadScript(scriptPath, src);
  uint64_t instId = launchScript(scriptPath);
  BOOST_REQUIRE(instId > 0);
  auto pfx = progPrefixOf(scriptPath);
  BOOST_REQUIRE(waitInstanceConnected(*server, instId));

  sendAppToProgram(pfx, "go");
  BOOST_REQUIRE_MESSAGE(
    listener->wait_for(1, kTestWaitLimit),
    "timed out waiting for program to reply");

  std::pair<uint8_t, minx::Bytes> got;
  {
    std::lock_guard lk(listener->m);
    BOOST_REQUIRE(!listener->messages.empty());
    got = listener->messages.front();
  }
  const auto& data = got.second;
  BOOST_REQUIRE(data.size() >= 11);
  uint16_t len = ces::Buffer::peek<uint16_t>(
    reinterpret_cast<const uint8_t*>(data.data()) + 9);
  std::string payload(
    reinterpret_cast<const char*>(data.data() + 11), len);
  BOOST_CHECK_EQUAL(payload, "price=7 size=512");
}

// ---------------------------------------------------------------------------
// Regression guard: a TARGET-side INSUFFICIENT must NOT delete the program's
// SOURCE file. The program (well-funded source) creates a small target then
// withdraws more than the target holds -> withdrawCore returns INSUFFICIENT
// before bill() runs, so the source-exhaustion flag never sets. The source
// must survive. (Before the fix, execWithSource deleted the source on any
// INSUFFICIENT, including this target-side one.)
// ---------------------------------------------------------------------------
BOOST_FIXTURE_TEST_CASE(ExecTargetInsufficientKeepsSource, LuaComputeFixture) {
  const std::string ownerHex = ownerKey.getPublicKeyHexStr();
  const std::string scriptPath = "/h/" + ownerHex + "/keepsrc.lua";
  const std::string targetPath = "/h/" + ownerHex + "/keepsrc_target.bin";

  const std::string src =
    std::string("local t = '") + targetPath + "'\n" +
    "local pfx = ces.client_recv()\n"
    "if not pfx then return end\n"
    "if not ces.file_create(t, 64, 0, 300000) then ces.client_send(pfx,'ERR-create'); return end\n"
    "local wok = ces.file_withdraw(t, 999999999)\n"
    "if wok then ces.client_send(pfx,'UNEXPECTED-OK') else ces.client_send(pfx,'rejected') end\n";

  uploadScript(scriptPath, src);
  uint64_t instId = launchScript(scriptPath);
  BOOST_REQUIRE(instId > 0);
  auto pfx = progPrefixOf(scriptPath);
  BOOST_REQUIRE(waitInstanceConnected(*server, instId));

  sendAppToProgram(pfx, "go");
  BOOST_REQUIRE_MESSAGE(
    listener->wait_for(1, kTestWaitLimit),
    "timed out waiting for program to reply");

  std::pair<uint8_t, minx::Bytes> got;
  {
    std::lock_guard lk(listener->m);
    BOOST_REQUIRE(!listener->messages.empty());
    got = listener->messages.front();
  }
  const auto& data = got.second;
  BOOST_REQUIRE(data.size() >= 11);
  uint16_t len = ces::Buffer::peek<uint16_t>(
    reinterpret_cast<const uint8_t*>(data.data()) + 9);
  std::string payload(
    reinterpret_cast<const char*>(data.data() + 11), len);
  BOOST_CHECK_EQUAL(payload, "rejected");

  // The SOURCE script file must still exist after the target-side failure.
  std::array<uint8_t, 32> srcOwner;
  uint64_t srcBal = 0;
  BOOST_CHECK_MESSAGE(
    server->fileHandler()->readOwnerAndBalance(scriptPath, srcOwner, srcBal),
    "source file was wrongly deleted by a target-side INSUFFICIENT");
}

// Gossip to a program that does not read its socket is dropped at the same
// depth as a DELIVER. A program sends gossip with a budget of 0 for free, so
// without the cap it fills the memory of the server.
BOOST_AUTO_TEST_CASE(GossipFloodIsBounded) {
  const std::string path =
    "/h/" + ownerKey.getPublicKeyHexStr() + "/deaf.lua";
  uploadScript(path, "while true do end\n");   // never reads its socket
  const uint64_t instId = launchScript(path);
  BOOST_REQUIRE(instId > 0);
  BOOST_REQUIRE(waitInstanceConnected(*server, instId));

  ComputeHandler* h = server->computeHandler();
  const minx::Hash key{};
  const ces::Bytes msg(1024, 'x');
  runSync(server->_rpcTaskIOExecutor(), [&] {
    for (int i = 0; i < 5000; ++i)
      h->deliverGossip(key, key, key, key, msg.data(), msg.size());
  });
  const size_t depth = h->testFloodDeliver(instId, 0);
  BOOST_CHECK_MESSAGE(depth > 0 && depth < 2000,
    "a gossip flood must stop at the cap, not at its size; depth=" << depth);

  // The program sheds gossip. It does not die.
  BOOST_CHECK(runSync(server->_rpcTaskIOExecutor(),
                      [&] { return h->instanceExists(instId); }));
}

// The replies that a program does not read stay below a bound in the server,
// and the program gets all of them later, also when it writes much meanwhile.
BOOST_FIXTURE_TEST_CASE(RepliesThatWaitAreBounded, LuaComputeNetFixture) {
  const std::string path =
    "/h/" + ownerKey.getPublicKeyHexStr() + "/greedy.lua";
  const minx::Hash goOn = KeyPair().getPublicKeyAsHash();
  uploadScript(path, luaGate(serverPort, goOn) + R"LUA(
local function hex(s)
  return (s:gsub(".", function(c) return string.format("%02x", c:byte()) end))
end
local db = ces.store("/h/" .. hex(ces.owner_pubkey()) .. "/big.kv")
db:create()
db:put("k", string.rep("x", 1024 * 1024), 1000000)
local whole = ces.chan()
for _ = 1, 100 do
  ces.spawn(function() whole:send(#(db:get("k") or "") == 1048576) end)
end
ces.spawn(function()
  gate(1)                              -- the replies stay unread
  for _ = 1, 1000 do
    ces.spawn(function() ces.client_send(string.rep("z", 8), "to nobody") end)
  end
end)
function on_l2call()
  local got = 0
  for _ = 1, 100 do
    local ok, err = whole:recv(60000)
    if err then break end
    if ok then got = got + 1 end
  end
  return tostring(got)
end
ces.run()
)LUA");
  const uint64_t pid = launchScript(path);
  BOOST_REQUIRE(pid > 0);

  ComputeHandler* h = server->computeHandler();
  BOOST_REQUIRE(waitUntil([&] { return h->testOutboxBytes(pid) > (size_t{64} << 20); }));
  // A server with no bound takes the other requests in these rounds of its loop.
  size_t peak = 0;
  for (int i = 0; i < 500; ++i) peak = std::max(peak, h->testOutboxBytes(pid));
  BOOST_CHECK_LE(peak, size_t{70} << 20);
  server->_brr(goOn, 1);

  CesComputeClient cc;
  cc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(cc.connect("localhost", rpcPort, ownerKey));
  ces::Bytes rep;   // the server refuses calls while so much waits for the program
  BOOST_REQUIRE(waitUntil([&] { return cc.call(pid, 0, {}, rep) == CES_OK; }));
  BOOST_CHECK_EQUAL(std::string(rep.begin(), rep.end()), "100");
  cc.disconnect();
}

// Client messages that nobody reads do not pile up in the program. Anybody can
// send them for free, and the owner pays for the memory.
BOOST_AUTO_TEST_CASE(UnreadMessagesDoNotGrowTheProgram) {
  const std::string path = "/h/" + ownerKey.getPublicKeyHexStr() + "/deaf.lua";
  uploadScript(path, "function on_l2call() return '' end\nces.run()\n",
               5'000'000'000ULL);
  const uint64_t instId = launchScript(path);
  BOOST_REQUIRE(instId > 0);
  auto* h = server->computeHandler();
  CesComputeClient cc;
  cc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(cc.connect("localhost", rpcPort, ownerKey));
  // The program answers the call after it took all that came before it.
  const auto rss = [&] {
    ces::Bytes rep;
    CES_REQUIRE_OK(cc.call(instId, 0, {}, rep));
    return rssOf(instId);
  };
  const uint64_t before = rss();
  BOOST_REQUIRE_GT(before, 0u);

  const auto pfx = progPrefixOf(path);
  ces::Bytes pkt;                     // the same form as in sendAppToProgram
  ces::Buffer::put<uint8_t>(pkt, 0);
  pkt.insert(pkt.end(), pfx.begin(), pfx.end());
  ces::Buffer::put<uint16_t>(pkt, 1024);
  pkt.resize(pkt.size() + 1024, 'x');
  for (int i = 0; i < 15; ++i) {      // 15 MB
    runSync(server->_rpcTaskIOExecutor(), [&] {
      for (int j = 0; j < 1000; ++j) h->onApplicationMsg(pkt.data(), pkt.size(), {});
    });
    // The server sheds nothing when each batch finds an empty queue.
    BOOST_REQUIRE(waitUntil([&] { return h->testOutboxBytes(instId) == 0; }));
  }
  const uint64_t after = rss();
  BOOST_REQUIRE_GT(after, 0u);        // it still runs
  BOOST_CHECK_LT(after, before + 8u * 1024 * 1024);
  cc.disconnect();
}

// The same limit in a dedicated program.
BOOST_AUTO_TEST_CASE(GossipHandlersHaveALimit) {
  const std::string path = "/h/" + ownerKey.getPublicKeyHexStr() + "/ears.lua";
  uploadScript(path, R"LUA(
local got, never = 0, ces.chan()
function on_gossip() got = got + 1 never:recv(600000) end
function on_l2call() return tostring(got) end
ces.run()
)LUA");
  const uint64_t pid = launchScript(path);
  BOOST_REQUIRE(pid > 0);
  BOOST_REQUIRE(waitInstanceConnected(*server, pid));
  ComputeHandler* h = server->computeHandler();
  const minx::Hash key{};
  const ces::Bytes msg(64, 'x');
  for (int batch = 0; batch < 10; ++batch) {
    runSync(server->_rpcTaskIOExecutor(), [&] {
      for (int i = 0; i < 500; ++i)
        h->deliverGossip(key, key, key, key, msg.data(), msg.size());
    });
    // The program takes each batch before the next one (0 sends nothing).
    BOOST_REQUIRE(waitUntil([&] { return h->testFloodDeliver(pid, 0) == 0; }));
  }
  CesComputeClient cc;
  cc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(cc.connect("localhost", rpcPort, ownerKey));
  ces::Bytes rep;
  CES_REQUIRE_OK(cc.call(pid, 0, {}, rep));
  const int got = std::atoi(std::string(rep.begin(), rep.end()).c_str());
  BOOST_CHECK_GT(got, 0);
  BOOST_CHECK_LE(got, 1024);
  cc.disconnect();
}

// The identity hash of an asset is the hash of the code that made it. The owner
// writes other bytes into the file of a running program, and the assets of the
// program keep the hash of the code that runs.
BOOST_AUTO_TEST_CASE(AuthenticAssetHashIsTheCodeThatRuns) {
  const std::string path = "/h/" + ownerKey.getPublicKeyHexStr() + "/swap.lua";
  minx::Hash aid{};
  aid.fill(0xE7);
  const minx::Hash rcpt = clientKey.getPublicKeyAsHash();
  auto luaEsc = [](const minx::Hash& h) {
    std::string out;
    for (uint8_t b : h) out += "\\" + std::to_string(static_cast<int>(b));
    return out;
  };
  const std::string src =
    "local pfx = ces.client_recv()\n"
    "local ok = ces.authentic_asset_create('" + luaEsc(aid) + "', '" +
      luaEsc(rcpt) + "', 'gold', 30)\n"
    "ces.client_send(pfx, ok and 'OK' or 'ERR')\n";
  uploadScript(path, src, /*initialDeposit=*/2'000'000'000ULL);
  const uint64_t pid = launchScript(path);
  BOOST_REQUIRE(waitInstanceConnected(*server, pid));

  CesFileClient fc;
  CES_REQUIRE_OK(fc.connect("localhost", rpcPort, ownerKey));
  uint64_t bal = 0;
  CES_REQUIRE_OK(fc.write(path, 0, ces::Bytes(src.size(), '-'), bal));
  fc.disconnect();

  sendAppToProgram(progPrefixOf(path), "go");
  BOOST_REQUIRE(listener->wait_for(1, kTestWaitLimit));

  CesClient qc(testServerEp(serverPort), false);
  qc.start(0);
  KeyPair qk;
  qc.setKey(qk);
  BOOST_REQUIRE(qc.connect());
  server->_brr(qk.getPublicKeyAsHash(), 1'000'000'000);
  server->_drainLogic();
  std::vector<AssetEntry> got;
  const uint8_t rc = qc.queryAssetSigned(aid, 0, got);
  qc.stop();
  CES_REQUIRE_OK(rc);
  BOOST_REQUIRE_EQUAL(got.size(), 1u);
  const std::string in = src + path;
  const minx::Hash want =
    ces::sha256(reinterpret_cast<const uint8_t*>(in.data()), in.size());
  BOOST_CHECK(std::memcmp(got[0].content.data(), want.data(), 32) == 0);
}

// Gossip that a program never takes does not pile up in it. This program works in its
// main chunk, and only ces.run() takes gossip out.
BOOST_AUTO_TEST_CASE(UnreadGossipDoesNotGrowTheProgram) {
  const std::string path =
    "/h/" + ownerKey.getPublicKeyHexStr() + "/no_loop.lua";
  uploadScript(path,
    "while true do\n"
    "  local pfx, msg = ces.client_recv()\n"
    "  if not pfx then break end\n"
    "  ces.client_send(pfx, msg)\n"
    "end\n", 5'000'000'000ULL);
  const uint64_t instId = launchScript(path);
  BOOST_REQUIRE(instId > 0);
  BOOST_REQUIRE(waitInstanceConnected(*server, instId));
  auto* h = server->computeHandler();
  size_t asked = 0;
  // The program answers the message after it took all that came before it.
  const auto rss = [&] {
    sendAppToProgram(progPrefixOf(path), "x");
    BOOST_REQUIRE(listener->wait_for(++asked, kTestWaitLimit));
    return rssOf(instId);
  };
  const uint64_t before = rss();
  BOOST_REQUIRE_GT(before, 0u);

  const minx::Hash key{};
  const ces::Bytes msg(1024, 'x');
  for (int i = 0; i < 15; ++i) {      // 15 MB
    runSync(server->_rpcTaskIOExecutor(), [&] {
      for (int j = 0; j < 1000; ++j)
        h->deliverGossip(key, key, key, key, msg.data(), msg.size());
    });
    // The server sheds nothing when each batch finds an empty queue.
    BOOST_REQUIRE(waitUntil([&] { return h->testOutboxBytes(instId) == 0; }));
  }
  const uint64_t after = rss();
  BOOST_REQUIRE_GT(after, 0u);        // it still runs
  BOOST_CHECK_LT(after, before + 8u * 1024 * 1024);
}

// A server that is a peer sends mesh messages for free. An extension that is far
// behind loses them, so a peer cannot fill the memory of the server.
BOOST_AUTO_TEST_CASE(PeerMessageFloodIsBounded) {
  const std::string path =
    "/h/" + ownerKey.getPublicKeyHexStr() + "/deafpeer.lua";
  uploadScript(path, "while true do end\n");   // never reads its socket
  const uint64_t instId = launchScript(path);
  BOOST_REQUIRE(instId > 0);
  BOOST_REQUIRE(waitInstanceConnected(*server, instId));

  ComputeHandler* h = server->computeHandler();
  const minx::Hash from{};
  const ces::Bytes msg(200'000, 'x');
  runSync(server->_rpcTaskIOExecutor(), [&] {
    h->serviceTags_["flood"] = instId;   // what ces.peer.listen does for a /s/ program
    for (int i = 0; i < 600; ++i)        // 120 MB
      h->routePeerMsg("flood", from, msg.data(), msg.size());
  });
  const size_t depth = h->testFloodDeliver(instId, 0);
  BOOST_CHECK_MESSAGE(depth > 300 && depth < 400,
    "a flood of peer messages must stop at 64 MB; depth=" << depth);
}

BOOST_AUTO_TEST_SUITE_END()
