// test_luarpc.cpp — end-to-end outbound from a lua program: /ces/luarpc/1
// (peer) plus ces.file_client / ces.compute_client (verb clients).
//
// Spins up real cesluajitd instances (the existing compute tests use the
// no-Lua cescompmockd, so they never exercise luarpc). One instance runs an
// echo SERVER program (ces.conn.set_listener + run); another runs a CLIENT
// program that ces.conn.connect()s to it over /ces/luarpc/1, writes a payload,
// and — on
// receiving its echo back via on_data — transfers to a beacon account. The
// test observes the beacon balance, which proves the whole symmetric path:
// connect (dial out) + serve (accept) + conn:write + on_data, both ways.

#include "man/manual.h"
#include "test_common.h"
#include "test_compute_wait.h"   // waitUntil
#include "test_e2e_common.h"   // ces::e2e::findBinary

#include <ces/account.h>
#include <ces/client.h>
#include <ces/keys.h>
#include <ces/server.h>
#include <ces/l2/compute_client.h>
#include <ces/l2/compute_handler.h>   // _computeTestInstanceRpcPort
#include <ces/l2/file_client.h>
#include <ces/l2/file_handler.h>      // FileHandler::readProgramPubkey
#include <ces/webadmin.h>             // LogRing

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/post.hpp>
#include <boost/test/unit_test.hpp>

#include <array>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <future>
#include <memory>
#include <string>
#include <thread>

using namespace ces;

namespace {

// Bake 32 raw bytes as a Lua string literal using 3-digit \ddd escapes
// (zero-padded so there's never any digit-run ambiguity).
std::string luaBytes(const uint8_t* p, size_t n) {
  std::string s;
  char buf[8];
  for (size_t i = 0; i < n; i++) {
    std::snprintf(buf, sizeof(buf), "\\%03u", static_cast<unsigned>(p[i]));
    s += buf;
  }
  return s;
}

// A compute-enabled server backed by the REAL cesluajitd child, with a port
// range big enough for two instances (each leases a CES + an rpc port), plus
// a CesClient on the main port for balance queries.
struct LuaRpcFixture {
  fs::path dir;
  std::unique_ptr<CesServer> server;
  std::unique_ptr<CesClient> client;
  uint16_t mainPort = 0;
  uint16_t rpcPort = 0;
  KeyPair ownerKey;

  // memMax: the address-space cap of each program (compute_process_mem_max),
  // 0 for the default. taskThreads: the threads of taskIO_, 0 for the default.
  // clientPool: compute_client_pool_size, 0 for the default.
  explicit LuaRpcFixture(uint16_t portCount = 16, uint64_t memMax = 0, int taskThreads = 0,
                         uint32_t clientPool = 0) {
    blog::init();
    blog::set_level(blog::fatal);
    dir = makeUniqueTempDir("luarpc");
    minx::Hash priv;
    priv.fill(0xD3);
    CesConfig cfg =
      makeTestConfig(dir, priv, std::numeric_limits<uint64_t>::max());
    cfg.rpcPort = 0;
    cfg.rpcAutoPort = true;
    cfg.cesplexMounts = {
      {"/ces/file/1",    "builtin:file"},
      {"/ces/compute/1", "builtin:compute"},
    };
    cfg.cesFileStoreMaxBytes = 16ull * 1024 * 1024;
    cfg.feeFileRent = 1;
    cfg.computeMaxInstances = 8;
    cfg.computePortBase = findFreeUdpPortRange(portCount);
    cfg.computePortCount = portCount;
    cfg.feeComputeSlotSec = 1;
    cfg.feeComputeCpuSec = 0;   // a busy machine takes more CPU time
    cfg.feeComputeRssByteDay = 0;
    cfg.cesComputeChildBinary = ces::e2e::findBinary("cesluajitd");
    cfg.cesComputeWorkDir = (dir / "cescompute").string();
    if (memMax != 0) cfg.computeProcessMemMax = memMax;
    if (taskThreads != 0) cfg.taskThreads = taskThreads;
    if (clientPool != 0) cfg.computeClientPoolSize = clientPool;

    server = std::make_unique<CesServer>(cfg);
    mainPort = server->start(0);
    rpcPort = server->_rpcBoundPort();
    server->_brr(ownerKey.getPublicKeyAsHash(), 100'000'000'000);

    boost::asio::ip::udp::endpoint ep(
      boost::asio::ip::address_v6::loopback(), mainPort);
    client = std::make_unique<CesClient>(ep, false);
    client->start(0);
    client->setKey(ownerKey);
    client->connect();
    server->_drainLogic();
  }

  ~LuaRpcFixture() {
    if (client) client->stop();
    if (server) server->stop();
    boost::system::error_code ec;
    fs::remove_all(dir, ec);
  }

  // Deploy `src` as a file at `path`; return its program-account pubkey.
  std::array<uint8_t, 32> deploy(const std::string& path,
                                 const std::string& src) {
    CesFileClient fc;
    fc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
    CES_REQUIRE_OK(fc.connect("localhost", rpcPort, ownerKey));
    uint64_t fb = 0, cost = 0;
    CES_REQUIRE_OK(fc.create(path, src.size(), 0, 10'000'000'000,
                             fb, cost));
    ces::Bytes content(src.begin(), src.end());
    CES_REQUIRE_OK(fc.write(path, 0, content, fb));
    fc.disconnect();
    std::array<uint8_t, 32> pk{};
    BOOST_REQUIRE(server->fileHandler()->readProgramPubkey(path, pk));
    return pk;
  }

  uint64_t launch(const std::string& path) {
    CesComputeClient cc;
    cc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
    CES_REQUIRE_OK(cc.connect("localhost", rpcPort, ownerKey));
    uint64_t id = 0, st = 0;
    CES_REQUIRE_OK(cc.launch(path, id, st));
    cc.disconnect();
    return id;
  }

  // Launch a program that listens. Its endpoint is open when this gives its rpc port.
  uint16_t launchListener(const std::string& path) {
    const uint64_t pid = launch(path);
    BOOST_REQUIRE(waitInstanceListening(*server, pid));
    const uint16_t port = server->computeHandler()->testInstanceRpcPort(pid);
    BOOST_REQUIRE_MESSAGE(port != 0, "the program got no rpc port: " + path);
    return port;
  }

  // Call `pid` with a payment of 0. The reply of its on_l2call as text.
  std::string callText(uint64_t pid, const std::string& memo) {
    CesComputeClient cc;
    cc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
    CES_REQUIRE_OK(cc.connect("localhost", rpcPort, ownerKey));
    ces::Bytes reply;
    CES_REQUIRE_OK(cc.call(pid, 0, ces::Bytes(memo.begin(), memo.end()), reply));
    cc.disconnect();
    return std::string(reply.begin(), reply.end());
  }

  int64_t balanceOf(const minx::Hash& pubkey) {
    HashPrefix mapKey = Account::getMapKey(pubkey);
    int64_t bal = 0;
    uint32_t nonce = 0;
    client->queryAccount(mapKey, bal, nonce);
    return bal;
  }
};

// Same fixture, but with NO compute port range — instances get no rpc port, so
// outbound clients must fail permanently.
struct LuaNoPortFixture : LuaRpcFixture {
  LuaNoPortFixture() : LuaRpcFixture(0) {}
};

// Another socket that has a port while it lives.
struct BusyUdpPort {
  boost::asio::io_context io;
  boost::asio::ip::udp::socket socket{io, boost::asio::ip::udp::v6()};
  explicit BusyUdpPort(uint16_t port) {
    socket.set_option(boost::asio::ip::v6_only(false));
    socket.bind({boost::asio::ip::udp::v6(), port});
  }
};

// Each program may map at most 64 MB. The cap counts what the runtime
// reserves (threads, buffers, malloc arenas), and that must leave room for Lua.
struct LuaSmallCapFixture : LuaRpcFixture {
  LuaSmallCapFixture() : LuaRpcFixture(16, 64ull * 1024 * 1024) {}
};

// The same cap, and a pool whose 64 stacks of 2 MB do not fit into it.
struct LuaLargePoolFixture : LuaRpcFixture {
  LuaLargePoolFixture() : LuaRpcFixture(16, 64ull * 1024 * 1024, 0, 64) {}
};

// One task thread, as `threads = 1` gives: the logic strand and the handlers
// of the main port share it.
struct LuaOneTaskThreadFixture : LuaRpcFixture {
  LuaOneTaskThreadFixture() : LuaRpcFixture(16, 0, 1) {}
};

}  // namespace

BOOST_AUTO_TEST_SUITE(LuaRpcTests)

BOOST_FIXTURE_TEST_CASE(ProgramToProgramEcho, LuaRpcFixture) {
  KeyPair beacon;
  const auto beaconPk = beacon.getPublicKeyAsHash();
  server->_brr(beaconPk, 1);   // create the beacon (1 credit) so we expect 1+7
  const std::string ownerHex = ownerKey.getPublicKeyHexStr();

  // 1. Echo server program.
  const std::string serverPath = "/h/" + ownerHex + "/echo.bin";
  const std::string serverSrc =
    "ces.conn.set_listener({ on_data = function(c, b) c:write(b) end })\n"
    "ces.conn.run()\n";
  const auto serverPk = deploy(serverPath, serverSrc);

  // 2. The server's rpc port, once the child has its endpoint open.
  const uint16_t serverRpc = launchListener(serverPath);

  // 3. Client program: dial the server, write PINGPONG, and on receiving the
  //    echo back transfer 7 to the beacon.
  const std::string clientSrc =
    "ces.conn.set_listener({ on_data = function(c, b)\n"
    "  if b == 'PINGPONG' then ces.transfer('"
      + luaBytes(beaconPk.data(), 32) + "', 7) end\n"
    "end })\n"
    "local conn = ces.conn.connect('127.0.0.1:" + std::to_string(serverRpc)
      + "', '" + luaBytes(serverPk.data(), 32) + "')\n"
    "if conn then conn:write('PINGPONG') end\n"
    "ces.conn.run()\n";
  const std::string clientPath = "/h/" + ownerHex + "/client.bin";
  const auto clientPk = deploy(clientPath, clientSrc);
  server->_brr(clientPk, 1'000'000'000);   // fund the client's transfer
  launch(clientPath);

  // 4. Observe: the beacon reaches 1 + 7 = 8.
  int64_t bal = 0;
  waitUntil([&] { bal = balanceOf(beaconPk); return bal >= 8; });
  BOOST_CHECK_EQUAL(bal, 8);
}

BOOST_FIXTURE_TEST_CASE(DirectCloseDeliversEveryQueuedWrite, LuaRpcFixture) {
  KeyPair beacon;
  const auto beaconPk = beacon.getPublicKeyAsHash();
  server->_brr(beaconPk, 1);
  const std::string ownerHex = ownerKey.getPublicKeyHexStr();

  const std::string serverPath = "/h/" + ownerHex + "/burst.bin";
  const std::string serverSrc =
    "ces.conn.set_listener({ on_data = function(c, b)\n"
    "  for i = 1, 50 do c:write(string.format('%03d;', i)) end\n"
    "  c:close()\n"
    "end })\n"
    "ces.conn.run()\n";
  const auto serverPk = deploy(serverPath, serverSrc);
  const uint16_t serverRpc = launchListener(serverPath);

  std::string want;
  for (int i = 1; i <= 50; ++i) {
    char b[8];
    std::snprintf(b, sizeof b, "%03d;", i);
    want += b;
  }
  const std::string beaconLua = luaBytes(beaconPk.data(), 32);
  const std::string clientSrc =
    "local got = {}\n"
    "ces.conn.set_listener({\n"
    "  on_data = function(c, b) got[#got + 1] = b end,\n"
    "  on_close = function(c)\n"
    "    if table.concat(got) == '" + want + "' then ces.transfer('" + beaconLua + "', 7)\n"
    "    else ces.transfer('" + beaconLua + "', 3) end\n"
    "  end })\n"
    "local conn = ces.conn.connect('127.0.0.1:" + std::to_string(serverRpc)
      + "', '" + luaBytes(serverPk.data(), 32) + "')\n"
    "if conn then conn:write('go') end\n"
    "ces.conn.run()\n";
  const std::string clientPath = "/h/" + ownerHex + "/burstclient.bin";
  const auto clientPk = deploy(clientPath, clientSrc);
  server->_brr(clientPk, 1'000'000'000);
  launch(clientPath);

  int64_t bal = 0;
  waitUntil([&] { bal = balanceOf(beaconPk); return bal >= 4; });
  BOOST_CHECK_EQUAL(bal, 8);
}

// on_close runs also when the program closes a direct connection itself.
BOOST_FIXTURE_TEST_CASE(OnCloseRunsForADirectCloseByTheProgram, LuaRpcFixture) {
  const std::string home = "/h/" + ownerKey.getPublicKeyHexStr();
  const auto serverPk = deploy(home + "/quiet.bin",
    "ces.conn.set_listener({ on_data = function() end })\n"
    "ces.run()\n");
  const std::string addr = "127.0.0.1:" + std::to_string(launchListener(home + "/quiet.bin"));
  deploy(home + "/closer.bin",
    "local ends = ces.chan()\n"
    "ces.conn.set_listener({ on_close = function(c) ends:send(c) end })\n"
    "function on_l2call()\n"
    "  local c = ces.conn.connect('" + addr + "', '" + luaBytes(serverPk.data(), 32) + "')\n"
    "  if not c then return 'no connection' end\n"
    "  c:close() c:close()\n"
    "  local first = ends:recv(60000)\n"
    "  return tostring(first == c) .. ' ' .. tostring(ends:recv(0))\n"
    "end\n"
    "ces.run()\n");
  BOOST_CHECK_EQUAL(callText(launch(home + "/closer.bin"), ""), "true nil");
}

// A write on a closed direct connection gives nil and the reason, as on the relay.
BOOST_FIXTURE_TEST_CASE(AWriteOnAClosedDirectConnectionSaysWhy, LuaRpcFixture) {
  const std::string home = "/h/" + ownerKey.getPublicKeyHexStr();
  const auto serverPk = deploy(home + "/idle.bin",
    "ces.conn.set_listener({ on_data = function() end })\n"
    "ces.run()\n");
  const std::string addr = "127.0.0.1:" + std::to_string(launchListener(home + "/idle.bin"));
  deploy(home + "/late.bin",
    "function on_l2call()\n"
    "  local c, why = ces.conn.connect('" + addr + "', '" + luaBytes(serverPk.data(), 32) + "')\n"
    "  if not c then return why end\n"
    "  c:close()\n"
    "  local ok, err = c:write('late')\n"
    "  return tostring(ok) .. ' ' .. tostring(err)\n"
    "end\n"
    "ces.run()\n");
  BOOST_CHECK_EQUAL(callText(launch(home + "/late.bin"), ""), "nil closed");
}

// A program that dials another program with the wrong expected key gets no
// conn and the "wrong peer" error, and the other program never sees that
// channel open: the dialer refuses the server hello before it signs a bind, so
// it pays for nothing there. A second dial with the right key, to the same
// endpoint, opens: so the first one failed for the key only.
BOOST_FIXTURE_TEST_CASE(ConnectWithAnotherKeyOpensNothing, LuaRpcFixture) {
  const std::string home = "/h/" + ownerKey.getPublicKeyHexStr();
  const minx::Hash otherPk = KeyPair().getPublicKeyAsHash();

  // The server program answers with the number of channels that opened so far.
  const auto serverPk = deploy(home + "/watched.bin",
    "local opens = 0\n"
    "ces.conn.set_listener({\n"
    "  on_open = function(c) opens = opens + 1 end,\n"
    "  on_data = function(c, b) c:write(opens .. ' open') end })\n"
    "ces.conn.run()\n");
  const std::string addr =
    "'127.0.0.1:" + std::to_string(launchListener(home + "/watched.bin")) + "'";

  // First another key at that address, then the server's own key. A channel of the
  // first dial opens before the second one asks, so the answer counts it.
  deploy(home + "/wrongkey.bin",
    "local answer = ces.chan()\n"
    "ces.conn.set_listener({ on_data = function(c, b) answer:send(b) end })\n"
    "local bad, err = ces.conn.connect(" + addr + ", '" + luaBytes(otherPk.data(), 32) + "')\n"
    "local good = ces.conn.connect(" + addr + ", '" + luaBytes(serverPk.data(), 32) + "')\n"
    "if good then good:write('how many') end\n"
    "function on_l2call()\n"
    "  return tostring(bad) .. ', ' .. tostring(err) .. ', ' .. tostring(answer:recv(60000))\n"
    "end\n"
    "ces.conn.run()\n");
  BOOST_CHECK_EQUAL(callText(launch(home + "/wrongkey.bin"), ""),
                    "nil, bind rejected or wrong peer, 1 open");
}

// Regression: a program that opens a /ces/luarpc/1 endpoint and then returns (no
// ces.conn.run()) makes the child reach static destruction on exit. That path used
// to SEGV in ~ChannelMeter, which logs through an already-destroyed Boost.Log core
// (static destruction order fiasco). The child must exit cleanly, never by a signal
// -- asserted via the supervisor's crashedCount().
BOOST_FIXTURE_TEST_CASE(InstanceCleanShutdownNoCrash, LuaRpcFixture) {
  const std::string ownerHex = ownerKey.getPublicKeyHexStr();
  const std::string path = "/h/" + ownerHex + "/exit.bin";
  // set_listener opens the endpoint (so a ChannelMeter exists); the main chunk then
  // returns, so the child exits and runs its static destructors.
  const std::string src =
    "ces.conn.set_listener({ on_open = function(c) end, "
    "on_data = function(c, b) end, on_close = function(c) end })\n";
  deploy(path, src);
  const uint64_t id = launch(path);

  // Drive the supervisor until it reaps the exited child: the program has no
  // run loop, so it exits. testForceTick runs one supervisor pass (waitpid +
  // accounting) on the CesPlex strand and blocks.
  const bool reaped = waitUntil([&] {
    server->computeHandler()->testForceTick();
    for (const auto& s : server->computeHandler()->snapshot())
      if (s.pid == id) return false;
    return true;
  });
  BOOST_REQUIRE_MESSAGE(reaped, "instance never exited / was reaped");
  BOOST_CHECK_EQUAL(server->computeHandler()->crashedCount(), 0u);
}

// A crash of the real runtime counts too. Its crash handler prints a trace and then
// exits, so no signal ends the process.
BOOST_FIXTURE_TEST_CASE(ACrashOfTheRuntimeIsCounted, LuaRpcFixture) {
  const std::string path = "/h/" + ownerKey.getPublicKeyHexStr() + "/crash.bin";
  deploy(path, "ces.conn.set_listener({ on_data = function(c, b) end })\nces.run()\n");
  const uint64_t id = launch(path);
  BOOST_REQUIRE(waitInstanceListening(*server, id));
  const int osPid = server->computeHandler()->testInstanceOsPid(id);
  BOOST_REQUIRE_GT(osPid, 0);
  ::kill(osPid, SIGSEGV);
  BOOST_REQUIRE(waitInstanceGone(*server, id));
  BOOST_CHECK_EQUAL(server->computeHandler()->crashedCount(), 1u);
}

// A program with no listener learns from a write that the other side is gone.
BOOST_FIXTURE_TEST_CASE(AWriteWithNoListenerTellsThatTheOtherSideIsGone, LuaRpcFixture) {
  const std::string home = "/h/" + ownerKey.getPublicKeyHexStr();
  const auto serverPk = deploy(home + "/brief.bin",
    "ces.conn.set_listener({ on_data = function(c) c:close() end })\n"
    "ces.run()\n");
  const std::string addr = "127.0.0.1:" + std::to_string(launchListener(home + "/brief.bin"));
  deploy(home + "/sender.bin",
    "local c\n"
    "function on_l2call()\n"
    "  c = c or ces.conn.connect('" + addr + "', '" + luaBytes(serverPk.data(), 32) + "')\n"
    "  if not c then return 'no connection' end\n"
    "  return c:write('x') and 'there' or 'gone'\n"
    "end\n"
    "ces.run()\n");
  const uint64_t sender = launch(home + "/sender.bin");
  BOOST_REQUIRE_EQUAL(callText(sender, ""), "there");
  BOOST_CHECK(waitUntil([&] { return callText(sender, "") == "gone"; }));
}

BOOST_FIXTURE_TEST_CASE(PeerMeshDeniedForUserProgram, LuaRpcFixture) {
  KeyPair beacon;
  const auto beaconPk = beacon.getPublicKeyAsHash();
  server->_brr(beaconPk, 1);
  const std::string ownerHex = ownerKey.getPublicKeyHexStr();

  const std::string path = "/h/" + ownerHex + "/meshprobe.bin";
  const std::string src =
    "if ces.peer then ces.transfer('" + luaBytes(beaconPk.data(), 32) + "', 7)\n"
    "else ces.transfer('" + luaBytes(beaconPk.data(), 32) + "', 3) end\n"
    "ces.run()\n";
  const auto probePk = deploy(path, src);
  server->_brr(probePk, 1'000'000'000);
  launch(path);

  int64_t bal = 0;
  waitUntil([&] { bal = balanceOf(beaconPk); return bal >= 4; });
  BOOST_CHECK_EQUAL(bal, 4);
}

BOOST_FIXTURE_TEST_CASE(RequestFundsDeniedForUserProgram, LuaRpcFixture) {
  KeyPair beacon;
  const auto beaconPk = beacon.getPublicKeyAsHash();
  server->_brr(beaconPk, 1);
  const std::string ownerHex = ownerKey.getPublicKeyHexStr();

  const std::string path = "/h/" + ownerHex + "/fundprobe.bin";
  const std::string src =
    "if ces.request_funds then ces.transfer('" + luaBytes(beaconPk.data(), 32) + "', 7)\n"
    "else ces.transfer('" + luaBytes(beaconPk.data(), 32) + "', 3) end\n"
    "ces.run()\n";
  const auto probePk = deploy(path, src);
  server->_brr(probePk, 1'000'000'000);
  launch(path);

  int64_t bal = 0;
  waitUntil([&] { bal = balanceOf(beaconPk); return bal >= 4; });
  BOOST_CHECK_EQUAL(bal, 4);
}

BOOST_FIXTURE_TEST_CASE(GossipBudgetBeyondInt64NeverMints, LuaRpcFixture) {
  const std::string path = "/h/" + ownerKey.getPublicKeyHexStr() + "/gossipmint.bin";
  // The server takes the requests of a program in order, so the second read sees
  // what the gossip did.
  deploy(path,
    "function on_l2call()\n"
    "  local me = ces.program_pubkey()\n"
    "  local before = ces.account_read(me).balance\n"
    "  local gap = (2^47 - 1) - before - 65536\n"
    "  pcall(ces.gossip.send, 'x', 2^64 - gap)\n"
    "  return ces.account_read(me).balance > before and 'minted' or 'same'\n"
    "end\n"
    "ces.run()\n");
  BOOST_CHECK_EQUAL(callText(launch(path), ""), "same");
}

// serverSign is only for /s/ programs: a user program (here under /h/) does not have it, so
// a malicious user program cannot forge a server-key attestation (the coalition's accountable
// formation relies on this gate). The probe proves that it ran without the call: it transfers
// 3, and would transfer 7 with it. ComputeTests/OperatorCallsOfAUserProgramAreDenied is the
// test of the server's own check.
BOOST_FIXTURE_TEST_CASE(ServerSignDeniedForUserProgram, LuaRpcFixture) {
  KeyPair beacon;
  const auto beaconPk = beacon.getPublicKeyAsHash();
  server->_brr(beaconPk, 1);   // beacon starts at 1
  const std::string ownerHex = ownerKey.getPublicKeyHexStr();

  const std::string path = "/h/" + ownerHex + "/probe.bin";
  const std::string src =
    "if ces.serverSign then ces.transfer('" + luaBytes(beaconPk.data(), 32) + "', 7)\n"
    "else ces.transfer('" + luaBytes(beaconPk.data(), 32) + "', 3) end\n"
    "ces.run()\n";
  const auto probePk = deploy(path, src);
  server->_brr(probePk, 1'000'000'000);   // fund the probe's transfer
  launch(path);

  // Observe: beacon reaches 1 + 3 = 4; a program that has the call makes it 1 + 7.
  int64_t bal = 0;
  waitUntil([&] { bal = balanceOf(beaconPk); return bal >= 4; });
  BOOST_CHECK_EQUAL(bal, 4);
}

// The path of a program gives its zone, and a program in /s/ has the operator
// calls. So LAUNCH takes only a valid path: one that starts in /s/ and goes to
// the owner's own file does not start that file as an operator program.
BOOST_FIXTURE_TEST_CASE(LaunchTakesOnlyAValidPath, LuaRpcFixture) {
  KeyPair beacon;
  const auto beaconPk = beacon.getPublicKeyAsHash();
  server->_brr(beaconPk, 1);
  BOOST_REQUIRE(server->fileHandler()->writeServerFile("/s/here.lua", "-- x"));
  const std::string ownPath = "/h/" + ownerKey.getPublicKeyHexStr() + "/probe.bin";
  const auto probePk = deploy(ownPath,
    "if ces.add_peer then ces.transfer('" + luaBytes(beaconPk.data(), 32) + "', 7)\n"
    "else ces.transfer('" + luaBytes(beaconPk.data(), 32) + "', 3) end\n"
    "ces.run()\n");
  server->_brr(probePk, 1'000'000'000);
  CesComputeClient cc;
  cc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(cc.connect("localhost", rpcPort, ownerKey));
  for (const std::string& path : {"/s/.." + ownPath, "/s/here.lua/../.." + ownPath,
                                  "/p/.." + ownPath, "/" + ownPath, ownPath.substr(1)}) {
    uint64_t pid = 0, started = 0;
    BOOST_CHECK_MESSAGE(cc.launch(path, pid, started) == CES_ERROR_BAD_NAME, path);
  }
  cc.disconnect();
  BOOST_CHECK(server->computeHandler()->snapshot().empty());
  // Its true path starts it, with no operator calls: 1 + 3, and 1 + 7 with them.
  launch(ownPath);
  int64_t bal = 0;
  waitUntil([&] { bal = balanceOf(beaconPk); return bal >= 4; });
  BOOST_CHECK_EQUAL(bal, 4);
}

// Gossip consumer: a program that defines a global on_gossip receives flooded
// messages, including ones THIS node originates itself (self-delivery). On
// receipt the handler (a coroutine — it calls the yielding ces.transfer)
// transfers 7 to a beacon. Originating one gossip moves the beacon to 1 + 7.
BOOST_FIXTURE_TEST_CASE(GossipDeliveredToProgram, LuaRpcFixture) {
  KeyPair beacon;
  const auto beaconPk = beacon.getPublicKeyAsHash();
  server->_brr(beaconPk, 1);  // create the beacon (1) so we expect 1 + 7
  const std::string ownerHex = ownerKey.getPublicKeyHexStr();

  const std::string path = "/h/" + ownerHex + "/gconsumer.bin";
  const std::string src =
    "function on_gossip(msg, meta)\n"
    "  ces.transfer('" + luaBytes(beaconPk.data(), 32) + "', 7)\n"
    "end\n"
    "ces.conn.run()\n";   // enter the event loop so gossip gets drained
  const auto progPk = deploy(path, src);
  server->_brr(progPk, 1'000'000'000);   // fund the program's transfer
  launch(path);

  // Originate one gossip from this node; self-delivery routes it to on_gossip. It
  // waits in the socket of the child until the program runs.
  ces::Bytes payload{'h', 'i'};
  server->originateGossip(payload, 1'000'000, Hash{});

  int64_t bal = 0;
  waitUntil([&] { bal = balanceOf(beaconPk); return bal >= 8; });
  BOOST_CHECK_EQUAL(bal, 8);
}

// Outbound: a program calls ces.gossip.send; the node originates the flood and
// (self-delivery) routes it straight back to the same program's on_gossip,
// which filters on the payload and transfers to the beacon. Proves the program
// send path → server originate → local delivery loop end-to-end.
BOOST_FIXTURE_TEST_CASE(GossipSendFromProgram, LuaRpcFixture) {
  KeyPair beacon;
  const auto beaconPk = beacon.getPublicKeyAsHash();
  server->_brr(beaconPk, 1);  // beacon starts at 1, expect 1 + 7
  const std::string ownerHex = ownerKey.getPublicKeyHexStr();

  const std::string path = "/h/" + ownerHex + "/gsender.bin";
  const std::string src =
    "function on_gossip(msg, meta)\n"
    "  if msg == 'ping' then ces.transfer('"
      + luaBytes(beaconPk.data(), 32) + "', 7) end\n"
    "end\n"
    "ces.gossip.send('ping', 1000000)\n"   // originate; loops back to us
    "ces.conn.run()\n";
  const auto progPk = deploy(path, src);
  server->_brr(progPk, 1'000'000'000);
  launch(path);

  int64_t bal = 0;
  waitUntil([&] { bal = balanceOf(beaconPk); return bal >= 8; });
  BOOST_CHECK_EQUAL(bal, 8);
}

// A gossip of a program costs the fee of a transfer. A budget of 0, or below that
// fee, sends nothing.
BOOST_FIXTURE_TEST_CASE(AGossipOfAProgramPaysTheFee, LuaRpcFixture) {
  const int64_t fee = static_cast<int64_t>(server->_config().feeTx);
  const std::string path = "/h/" + ownerKey.getPublicKeyHexStr() + "/crier.bin";
  const auto pk = deploy(path,
    "local seen = {}\n"
    "function on_gossip(msg) seen[#seen + 1] = msg end\n"
    "function on_l2call(m)\n"
    "  if m == 'go' then\n"
    "    ces.gossip.send('free', 0)\n"
    "    ces.gossip.send('cheap', " + std::to_string(fee - 1) + ")\n"
    "    ces.gossip.send('exact', " + std::to_string(fee) + ")\n"
    "    ces.gossip.send('paid', 1000000)\n"
    "  end\n"
    "  return table.concat(seen, ',')\n"
    "end\n"
    "ces.run()\n");
  const uint64_t pid = launch(path);
  const int64_t before = balanceOf(pk);
  callText(pid, "go");
  // The server handles the sends in order, so "free" and "cheap" would come first.
  std::string seen;
  BOOST_REQUIRE(waitUntil([&] {
    seen = callText(pid, "");
    return seen.find("paid") != std::string::npos;
  }));
  BOOST_CHECK_EQUAL(seen, "exact,paid");
  const int64_t cost = before - balanceOf(pk);
  BOOST_CHECK_GE(cost, 2 * fee);
  BOOST_CHECK_LT(cost, 1'000'000);
}

// Metadata integrity: on_gossip transfers ONLY when meta.sender equals this
// server's key (a server-originated gossip), the payload matches, msgid/dest
// are 32-byte strings, and there is no author. A pass means the
// {sender,msgid,dest} table arrived intact, not just that the handler fired.
BOOST_FIXTURE_TEST_CASE(GossipMetadataDelivered, LuaRpcFixture) {
  KeyPair beacon;
  const auto beaconPk = beacon.getPublicKeyAsHash();
  server->_brr(beaconPk, 1);
  const auto serverKey = server->_serverKeyPair().getPublicKeyAsHash();
  const std::string ownerHex = ownerKey.getPublicKeyHexStr();

  const std::string path = "/h/" + ownerHex + "/gmeta.bin";
  const std::string src =
    "function on_gossip(msg, meta)\n"
    "  if msg == 'tag' and meta.sender == '"
      + luaBytes(serverKey.data(), 32) + "'\n"
    "     and #meta.msgid == 32 and #meta.dest == 32\n"
    "     and meta.author == nil then\n"
    "    ces.transfer('" + luaBytes(beaconPk.data(), 32) + "', 7)\n"
    "  end\n"
    "end\n"
    "ces.conn.run()\n";
  const auto progPk = deploy(path, src);
  server->_brr(progPk, 1'000'000'000);
  launch(path);

  ces::Bytes payload{'t', 'a', 'g'};
  server->originateGossip(payload, 1'000'000, Hash{});

  int64_t bal = 0;
  waitUntil([&] { bal = balanceOf(beaconPk); return bal >= 8; });
  BOOST_CHECK_EQUAL(bal, 8);
}

// A program can make an unknown global an error. The host still looks for the globals
// that a program can leave out: CES_MANIFEST, on_gossip and on_l2call.
BOOST_FIXTURE_TEST_CASE(AProgramWithStrictGlobalsGoesOn, LuaRpcFixture) {
  const std::string path = "/h/" + ownerKey.getPublicKeyHexStr() + "/strict.bin";
  deploy(path,
    "setmetatable(_G, { __index = function(_, name)\n"
    "  error('undefined variable ' .. name, 2)\n"
    "end })\n"
    "ces.run()\n");
  const uint64_t pid = launch(path);
  // The program takes the gossip before the call.
  server->originateGossip(ces::Bytes{'h', 'i'}, 1'000'000, Hash{});
  CesComputeClient cc;
  cc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(cc.connect("localhost", rpcPort, ownerKey));
  ces::Bytes reply;
  CES_CHECK_RC_EQ(cc.call(pid, 0, ces::Bytes{}, reply), CES_ERROR_UNSUPPORTED);
  cc.disconnect();
}

// A launched program's pubkey becomes a gossip sink target, so a gossip with
// dest == ces.program_pubkey() is flushed into the program's account. The
// fixture's connected client originates it (ticketless). Exercises the
// launch to sink-registry to credit path with a real child.
BOOST_FIXTURE_TEST_CASE(GossipSinkCreditsProgramAccount, LuaRpcFixture) {
  const std::string ownerHex = ownerKey.getPublicKeyHexStr();
  const std::string path = "/h/" + ownerHex + "/gsink.bin";
  const std::string src = "ces.conn.run()\n";  // stay alive; key stays registered
  const auto progPk = deploy(path, src);
  launch(path);
  server->_drainLogic();   // the launch posted the sink registration there

  // The program account already holds the file's deposit; the sink TOPS IT UP
  // (a gossip-payment funds the very account the supervisor bills and the
  // program spends from). Measure the delta.
  const int64_t before = balanceOf(progPk);
  BOOST_REQUIRE_GT(before, 0);

  const uint64_t budget = 1'000'000;
  ces::Bytes payload{'p', 'a', 'y'};
  BOOST_REQUIRE_EQUAL(client->gossip(payload, budget, progPk), CES_OK);

  int64_t bal = before;
  waitUntil([&] { bal = balanceOf(progPk); return bal > before; });
  BOOST_CHECK_GT(bal, before);                  // the multicast payment landed
  BOOST_CHECK_LE(bal - before, static_cast<int64_t>(budget));  // <= budget (skim)
  BOOST_CHECK_GE(server->gossipSinkCount(), 1u);
}

// Same path, but the client dials from inside a ces.spawn coroutine — so
// ces.conn.connect runs under the event loop and must transparently YIELD
// (park, endpoint drives the bind, resume on completion) rather than block.
// The echo + beacon transfer only happens if the coroutine connect resumes
// with a live conn.
BOOST_FIXTURE_TEST_CASE(ConnectFromCoroutineYields, LuaRpcFixture) {
  KeyPair beacon;
  const auto beaconPk = beacon.getPublicKeyAsHash();
  server->_brr(beaconPk, 1);
  const std::string ownerHex = ownerKey.getPublicKeyHexStr();

  const std::string serverPath = "/h/" + ownerHex + "/echo2.bin";
  const std::string serverSrc =
    "ces.conn.set_listener({ on_data = function(c, b) c:write(b) end })\n"
    "ces.conn.run()\n";
  const auto serverPk = deploy(serverPath, serverSrc);
  const uint16_t serverRpc = launchListener(serverPath);

  const std::string clientSrc =
    "ces.conn.set_listener({ on_data = function(c, b)\n"
    "  if b == 'PINGPONG' then ces.transfer('"
      + luaBytes(beaconPk.data(), 32) + "', 7) end\n"
    "end })\n"
    "ces.spawn(function()\n"
    "  local conn = ces.conn.connect('127.0.0.1:" + std::to_string(serverRpc)
      + "', '" + luaBytes(serverPk.data(), 32) + "')\n"
    "  if conn then conn:write('PINGPONG') end\n"
    "end)\n"
    "ces.conn.run()\n";
  const std::string clientPath = "/h/" + ownerHex + "/client2.bin";
  const auto clientPk = deploy(clientPath, clientSrc);
  server->_brr(clientPk, 1'000'000'000);
  launch(clientPath);

  int64_t bal = 0;
  waitUntil([&] { bal = balanceOf(beaconPk); return bal >= 8; });
  BOOST_CHECK_EQUAL(bal, 8);
}

// ces.conn.connect bounds the bind at the SOURCE: dialing a dead /ces/luarpc/1
// target (the server's MAIN port speaks no luarpc) with a 50ms timeout must
// fail in ~that time, not park ~60s for RUDP idle-GC. The coroutine ships the
// sentinel only on the timeout error, so a failure of another kind (such as
// the end of the RUDP handshake) does not pass.
BOOST_FIXTURE_TEST_CASE(ConnectTimeoutFailsFast, LuaRpcFixture) {
  KeyPair beacon;
  const auto beaconPk = beacon.getPublicKeyAsHash();
  server->_brr(beaconPk, 1);   // expect 1 + 13
  const std::string ownerHex = ownerKey.getPublicKeyHexStr();

  const std::string path = "/h/" + ownerHex + "/ctmo.bin";
  const std::string src =
    "local B = '" + luaBytes(beaconPk.data(), 32) + "'\n"
    "ces.spawn(function()\n"
    "  local c, err = ces.conn.connect('127.0.0.1:" + std::to_string(mainPort)
      + "', string.rep('\\0', 32), 50)\n"
    "  if c == nil and err == 'connect timeout' then ces.transfer(B, 13) end\n"
    "end)\n"
    "ces.conn.run()\n";
  const auto progPk = deploy(path, src);
  server->_brr(progPk, 1'000'000'000);
  launch(path);

  // The bind ends at its own 50 ms limit, long before the 60 s idle GC.
  int64_t bal = 0;
  const auto t0 = std::chrono::steady_clock::now();
  waitUntil([&] { bal = balanceOf(beaconPk); return bal >= 14; });
  BOOST_CHECK_EQUAL(bal, 14);
  BOOST_CHECK_LT(std::chrono::duration_cast<std::chrono::seconds>(
                     std::chrono::steady_clock::now() - t0).count(), 30);
}

// Main-port verbs (ces.ping / remote_account_read / remote_transfer) called
// from a coroutine must offload to the single reused-client worker and YIELD —
// proven by exercising all three (distinct deliver shapes: table, multi-value,
// bool+number) in one coroutine against this fixture's own server, signalling
// success by a remote_transfer of 7 to the beacon. Any staged failure tops the
// beacon with a small code instead, so only the full path yields beacon == 8.
BOOST_FIXTURE_TEST_CASE(MainPortVerbsFromCoroutineYield, LuaRpcFixture) {
  KeyPair beacon;
  const auto beaconPk = beacon.getPublicKeyAsHash();
  server->_brr(beaconPk, 1);
  const std::string ownerHex = ownerKey.getPublicKeyHexStr();
  const std::string mp = std::to_string(mainPort);
  const std::string B = luaBytes(beaconPk.data(), 32);

  const std::string path = "/h/" + ownerHex + "/mpverbs.bin";
  // progPk is the program's own account; fund it so remote_transfer has funds.
  const auto progPk = deploy(path,
    "local B = '" + B + "'\n"
    "ces.spawn(function()\n"
    // Each call passes an explicit timeout_ms (parity with ces.ping); the
    // target is live so they succeed well within it -- proving the arg is
    // accepted + plumbed without breaking the happy path.
    "  local r = ces.ping('127.0.0.1:" + mp + "', 4000)\n"
    "  if not (r and #r.pubkey == 32) then ces.transfer(B, 2); return end\n"
    "  local bal = ces.remote_account_read('127.0.0.1:" + mp + "', "
      "ces.program_pubkey(), 4000)\n"
    "  if not (bal and bal > 0) then ces.transfer(B, 3); return end\n"
    "  local ok = ces.remote_transfer('127.0.0.1:" + mp + "', B, 7, 4000)\n"
    "  if not ok then ces.transfer(B, 4); return end\n"
    "end)\n"
    "ces.conn.run()\n");
  server->_brr(progPk, 1'000'000'000);
  launch(path);

  int64_t bal = 0;
  waitUntil([&] { bal = balanceOf(beaconPk); return bal >= 8; });
  BOOST_CHECK_EQUAL(bal, 8);
}

// A main-port verb to an address where no server answers gives
// CES_ERROR_UNREACHABLE, from the main chunk (which runs it inline) and from a
// task (which offloads it).
BOOST_FIXTURE_TEST_CASE(MainPortVerbsToNoServerAreUnreachable, LuaRpcFixture) {
  // A UDP port that takes packets and never answers.
  boost::asio::io_context io;
  boost::asio::ip::udp::socket silent(
    io, boost::asio::ip::udp::endpoint(boost::asio::ip::address_v4::loopback(), 0));
  const std::string addr = "127.0.0.1:" + std::to_string(silent.local_endpoint().port());

  const std::string path = "/h/" + ownerKey.getPublicKeyHexStr() + "/nobody.bin";
  deploy(path,
    "local A, K = '" + addr + "', ces.program_pubkey()\n"
    "local function codes()\n"
    "  local out = {}\n"
    "  out[1] = select(2, ces.remote_account_read(A, K, 5))\n"
    "  out[2] = select(2, ces.remote_transfer(A, K, 1, 5))\n"
    "  out[3] = select(2, ces.remote_cross_transfer(A, K, 1, 'localhost:1', 5))\n"
    "  for i = 1, 3 do out[i] = out[i] == ces.err.UNREACHABLE and 'U' or tostring(out[i]) end\n"
    "  return table.concat(out, ' ')\n"
    "end\n"
    "local main = codes()\n"
    "function on_l2call() return main .. ' ' .. codes() end\n"
    "ces.run()\n");
  BOOST_CHECK_EQUAL(callText(launch(path), ""), "U U U U U U");
}

// ces.err has a name for each CES error code, the same name as errorString's.
BOOST_FIXTURE_TEST_CASE(ErrNamesEachCode, LuaRpcFixture) {
  const std::string path = "/h/" + ownerKey.getPublicKeyHexStr() + "/errs.bin";
  deploy(path,
    "function on_l2call()\n"
    "  local names, out = {}, {}\n"
    "  for k, v in pairs(ces.err) do names[v] = k end\n"
    "  for i = 0, 255 do if names[i] then out[#out + 1] = i .. '=' .. names[i] end end\n"
    "  return table.concat(out, ' ')\n"
    "end\n"
    "ces.run()\n");
  std::string want = "0=OK";
  for (int code = 1; code <= CES_ERROR_LAST; ++code)
    want += " " + std::to_string(code) + "=" +
            std::string(errorString(static_cast<uint8_t>(code))).substr(std::strlen("CES_ERROR_"));
  BOOST_CHECK_EQUAL(callText(launch(path), ""), want);
}

// The daily timer fires on a task thread, and the logic strand runs on the
// same task threads. The file sweeps of the daily tick hop to the logic
// strand and wait. With one task thread, a sweep on that thread waited for
// ever, and the server stopped answering at 09:00 UTC each day.
BOOST_FIXTURE_TEST_CASE(DailyTimerOnTheTaskThreadEnds, LuaOneTaskThreadFixture) {
  BOOST_REQUIRE_EQUAL(server->_config().taskThreads, 1);
  BOOST_REQUIRE(server->fileHandler() != nullptr);
  std::promise<void> fired;
  boost::asio::post(server->_taskIOExecutor(), [&] {
    server->_fireDailyTimer();
    fired.set_value();
  });
  auto f = fired.get_future();
  BOOST_REQUIRE_MESSAGE(f.wait_for(kTestWaitLimit) == std::future_status::ready,
                        "the daily timer did not end on the task thread");
  // The file sweeps that the timer posted end, and the logic strand runs.
  auto swept = std::async(std::launch::async, [&] {
    runSync(server->_rpcTaskIOExecutor(), [] {});
    server->_drainLogic();
  });
  BOOST_REQUIRE_MESSAGE(swept.wait_for(kTestWaitLimit) == std::future_status::ready,
                        "the file sweeps or the logic strand did not end after the daily timer");
}

// A program that stopped its listener takes no new dials. The dialer of its
// endpoint gets the end of the connection at once, and not after the idle time.
BOOST_FIXTURE_TEST_CASE(ADialToAProgramWithNoListenerEnds, LuaRpcFixture) {
  KeyPair beacon;
  const auto beaconPk = beacon.getPublicKeyAsHash();
  server->_brr(beaconPk, 1);
  const std::string ownerHex = ownerKey.getPublicKeyHexStr();

  // The first call opens the endpoint, and nil stops new dials.
  const std::string serverPath = "/h/" + ownerHex + "/deaf.bin";
  const std::string serverSrc =
    "ces.conn.set_listener({ on_data = function(c, b) end })\n"
    "ces.conn.set_listener(nil)\n"
    "function on_l2call() return 'deaf' end\n"
    "ces.conn.run()\n";
  const auto serverPk = deploy(serverPath, serverSrc);
  const uint64_t serverId = launch(serverPath);
  const uint16_t serverRpc = server->computeHandler()->testInstanceRpcPort(serverId);
  BOOST_REQUIRE_MESSAGE(serverRpc != 0, "deaf server got no rpc port");
  // A program answers a call only after its main chunk.
  BOOST_REQUIRE_EQUAL(callText(serverId, ""), "deaf");

  // 7 for a connection that ends.
  const std::string clientSrc =
    "ces.conn.set_listener({\n"
    "  on_data = function(c, b) end,\n"
    "  on_close = function(c) ces.transfer('" + luaBytes(beaconPk.data(), 32) + "', 7) end })\n"
    "ces.conn.connect('127.0.0.1:" + std::to_string(serverRpc)
      + "', '" + luaBytes(serverPk.data(), 32) + "')\n"
    "ces.conn.run()\n";
  const std::string clientPath = "/h/" + ownerHex + "/deafclient.bin";
  const auto clientPk = deploy(clientPath, clientSrc);
  server->_brr(clientPk, 1'000'000'000);
  launch(clientPath);

  int64_t bal = 0;
  waitUntil([&] { bal = balanceOf(beaconPk); return bal >= 8; }, std::chrono::seconds(20));
  BOOST_CHECK_EQUAL(bal, 8);
}

// A gossip whose budget the program cannot pay sends nothing and takes nothing.
// The program and its file stay.
BOOST_FIXTURE_TEST_CASE(AGossipBudgetAboveTheBalanceKeepsTheProgram, LuaRpcFixture) {
  const std::string path = "/h/" + ownerKey.getPublicKeyHexStr() + "/crier.bin";
  deploy(path,
    "function on_l2call(m)\n"
    "  if m == 'cry' then ces.gossip.send('x', 1e15) end\n"
    "  return 'here'\n"
    "end\n"
    "ces.run()\n");
  const uint64_t pid = launch(path);
  BOOST_CHECK_EQUAL(callText(pid, "cry"), "here");
  BOOST_CHECK_EQUAL(callText(pid, "again"), "here");
  std::array<uint8_t, 32> pk{};
  BOOST_CHECK(server->fileHandler()->readProgramPubkey(path, pk));
}

// An address that does not resolve gives the same error in the main chunk and
// in a task.
BOOST_FIXTURE_TEST_CASE(ABadAddressGivesOneError, LuaRpcFixture) {
  const std::string path = "/h/" + ownerKey.getPublicKeyHexStr() + "/badaddr.bin";
  deploy(path,
    "local K = ces.program_pubkey()\n"
    "local function errs()\n"
    "  local out = {}\n"
    "  for _, r in ipairs({ {ces.ping('noport')}, {ces.peer_info('noport', 0)},\n"
    "      {ces.remote_account_read('noport', K)}, {ces.remote_transfer('noport', K, 1)},\n"
    "      {ces.remote_cross_transfer('noport', K, 1, 'a:1')}, {ces.conn.connect('noport', K)} }) do\n"
    "    out[#out + 1] = (r[1] == nil and r[2] == 'address resolve failed') and 'R' or tostring(r[2])\n"
    "  end\n"
    "  return table.concat(out)\n"
    "end\n"
    "local main = errs()\n"
    "function on_l2call() return main .. ' ' .. errs() end\n"
    "ces.run()\n");
  BOOST_CHECK_EQUAL(callText(launch(path), ""), "RRRRRR RRRRRR");
}

// A gossip from a program to a program on the same server pays it. The server
// that hosts the destination is the sink, also for a gossip of its own program.
BOOST_FIXTURE_TEST_CASE(AGossipToAProgramOnTheSameServerPaysIt, LuaRpcFixture) {
  const std::string home = "/h/" + ownerKey.getPublicKeyHexStr();
  const auto payeePk = deploy(home + "/payee.bin", "ces.conn.run()\n");
  launch(home + "/payee.bin");
  server->_drainLogic();   // the launch posted the sink registration there
  const int64_t before = balanceOf(payeePk);
  BOOST_REQUIRE_GT(before, 0);

  const int64_t budget = 1'000'000;
  deploy(home + "/payer.bin",
    "ces.gossip.send('pay', " + std::to_string(budget) + ", '" +
      luaBytes(payeePk.data(), 32) + "')\n"
    "ces.conn.run()\n");
  launch(home + "/payer.bin");

  int64_t bal = before;
  waitUntil([&] { bal = balanceOf(payeePk); return bal > before; });
  BOOST_CHECK_GT(bal, before);
  BOOST_CHECK_LE(bal - before, budget);
  BOOST_CHECK_EQUAL(server->gossipSinkCount(), 1u);
}

// A program that answers on a direct conn and ends at once: the dialer gets the
// full answer and then the end, as after a conn:close() of a program that lives.
BOOST_FIXTURE_TEST_CASE(AProgramThatEndsDeliversItsLastDirectWrite, LuaRpcFixture) {
  KeyPair beacon;
  const auto beaconPk = beacon.getPublicKeyAsHash();
  server->_brr(beaconPk, 1);
  const std::string ownerHex = ownerKey.getPublicKeyHexStr();

  const std::string serverPath = "/h/" + ownerHex + "/onejob.bin";
  const std::string serverSrc =
    "ces.conn.set_listener({ on_data = function(c, b)\n"
    "  c:write(string.rep('a', 200000) .. 'END')\n"
    "  ces.exit()\n"
    "end })\n"
    "ces.conn.run()\n";
  const auto serverPk = deploy(serverPath, serverSrc);
  const uint16_t serverRpc = launchListener(serverPath);

  const std::string beaconLua = luaBytes(beaconPk.data(), 32);
  const std::string clientSrc =
    "local n, last = 0, ''\n"
    "ces.conn.set_listener({\n"
    "  on_data = function(c, b) n = n + #b; last = (last .. b):sub(-3) end,\n"
    "  on_close = function(c)\n"
    "    if n == 200003 and last == 'END' then ces.transfer('" + beaconLua + "', 7)\n"
    "    else ces.transfer('" + beaconLua + "', 3) end\n"
    "  end })\n"
    "local conn = ces.conn.connect('127.0.0.1:" + std::to_string(serverRpc)
      + "', '" + luaBytes(serverPk.data(), 32) + "')\n"
    "if conn then conn:write('go') end\n"
    "ces.conn.run()\n";
  const std::string clientPath = "/h/" + ownerHex + "/onejobclient.bin";
  const auto clientPk = deploy(clientPath, clientSrc);
  server->_brr(clientPk, 1'000'000'000);
  launch(clientPath);

  int64_t bal = 0;
  waitUntil([&] { bal = balanceOf(beaconPk); return bal >= 4; }, std::chrono::seconds(20));
  BOOST_CHECK_EQUAL(bal, 8);
}

BOOST_AUTO_TEST_SUITE_END()

// ===========================================================================
// ces.file_client / ces.compute_client — outbound L2 verb clients driven from
// a lua program, riding the instance's own CesPlex endpoint (the firewall-
// correct socket) and reusing the same CesFileClient / CesComputeClient codec
// cesh uses. Each test launches a program that dials ITS OWN server and, on a
// successful round-trip, transfers a sentinel to a beacon the test polls.
// ===========================================================================

BOOST_AUTO_TEST_SUITE(LuaClientTests)

// file_client: every verb over a PINNED channel. Staged codes localize a
// failure; 77 = all verbs round-tripped.
BOOST_FIXTURE_TEST_CASE(ProgramFileClient, LuaRpcFixture) {
  KeyPair beacon;
  const auto beaconPk = beacon.getPublicKeyAsHash();
  server->_brr(beaconPk, 1);   // expect 1 + 77
  const std::string ownerHex = ownerKey.getPublicKeyHexStr();
  const std::string rpc = std::to_string(rpcPort);
  const auto serverPk = server->_serverKeyPair().getPublicKeyAsHash();

  const std::string path = "/h/" + ownerHex + "/fcprog.bin";
  const std::string src =
    "local B = '" + luaBytes(beaconPk.data(), 32) + "'\n"
    "local fc = ces.file_client('127.0.0.1:" + rpc + "', '"
      + luaBytes(serverPk.data(), 32) + "')\n"
    "if not fc then ces.transfer(B, 2); return end\n"
    "if not fc:create('/p/cov', 5, 0, 100000000) then ces.transfer(B, 3); return end\n"
    "if not fc:write('/p/cov', 0, 'hello') then ces.transfer(B, 4); return end\n"
    "if fc:read('/p/cov', 0, 5) ~= 'hello' then ces.transfer(B, 5); return end\n"
    "local st = fc:stat('/p/cov')\n"
    "if not (st and st.size == 5) then ces.transfer(B, 6); return end\n"
    "local ab, ns = fc:append('/p/cov', 'XYZ')\n"
    "if not (ab and ns == 8) then ces.transfer(B, 7); return end\n"
    "if fc:read('/p/cov', 0, 8) ~= 'helloXYZ' then ces.transfer(B, 8); return end\n"
    "if fc:resize('/p/cov', 4) ~= 4 then ces.transfer(B, 9); return end\n"
    "if not fc:deposit('/p/cov', 1000) then ces.transfer(B, 10); return end\n"
    "if not fc:withdraw('/p/cov', 500) then ces.transfer(B, 11); return end\n"
    "if fc:set_price('/p/cov', 42) ~= 42 then ces.transfer(B, 12); return end\n"
    "if not fc:delete('/p/cov') then ces.transfer(B, 13); return end\n"
    "fc:close()\n"
    "ces.transfer(B, 77)\n";
  const auto progPk = deploy(path, src);
  server->_brr(progPk, 100'000'000'000ull);   // fund the program's own ops
  launch(path);

  int64_t bal = 0;
  waitUntil([&] { bal = balanceOf(beaconPk); return bal >= 78; });
  BOOST_CHECK_EQUAL(bal, 78);
}

// The bytes that a client handle gets cost the program on its own server, as those of
// ces.conn.connect do. The first program ends with its channel open, and the second one
// goes on with no ces.run().
BOOST_FIXTURE_TEST_CASE(AClientChannelIsBilledHere, LuaRpcFixture) {
  server->_setConfigKnob("fee_discount_enabled", 0);
  server->_setConfigKnob("fee_net_kib_sent", 1);
  server->_setConfigKnob("fee_net_kib_received", 1'000'000);
  const auto serverPk = server->_serverKeyPair().getPublicKeyAsHash();
  const std::string open = "ces.file_client('127.0.0.1:" + std::to_string(rpcPort) +
    "', '" + luaBytes(serverPk.data(), 32) + "')";
  const int64_t price = int64_t{4096} * 1'000'000;   // of 4 MB
  int n = 0;
  for (const std::string& rest : {std::string(),
                                  "fc:close()\n" + open + ":stat('/p/big')\n"
                                  "ces.client_recv(60000)\n"}) {
    const std::string path =
      "/h/" + ownerKey.getPublicKeyHexStr() + "/reads" + std::to_string(++n) + ".lua";
    const auto progPk = deploy(path,
      "local fc = " + open + "\n"
      "fc:create('/p/big', 1048576, 0, 100000000)\n"
      "for _ = 1, 4 do fc:read('/p/big', 0, 1048576) end\n" + rest);
    server->_brr(progPk, 100'000'000'000ull);
    server->_drainLogic();
    const int64_t before = balanceOf(progPk);
    launch(path);
    BOOST_CHECK(waitUntil([&] { return before - balanceOf(progPk) >= price; }));
    BOOST_CHECK_LT(before - balanceOf(progPk), 2 * price);
  }
}

// A program that ends hangs up on its client handles, so that the server does not keep
// their channels until its idle timeout.
BOOST_FIXTURE_TEST_CASE(TheEndOfAProgramEndsItsClients, LuaRpcFixture) {
  const std::string rpc = std::to_string(rpcPort);
  const std::string dir = "/h/" + ownerKey.getPublicKeyHexStr();
  int n = 0;
  for (const char* end : {"", "ces.exit()\n"}) {
    KeyPair beacon;
    const auto beaconPk = beacon.getPublicKeyAsHash();
    server->_brr(beaconPk, 1);
    const std::string path = dir + "/hangup" + std::to_string(++n) + ".lua";
    const auto progPk = deploy(path,
      "local fc = ces.file_client('127.0.0.1:" + rpc + "')\n"
      "local cc = ces.compute_client('127.0.0.1:" + rpc + "')\n"
      "if fc:stat('" + path + "') and cc:list() then\n"
      "  ces.transfer('" + luaBytes(beaconPk.data(), 32) + "', 7)\n"
      "end\n" + end);
    server->_brr(progPk, 100'000'000'000ull);
    launch(path);
    BOOST_CHECK(waitUntil([&] { return balanceOf(beaconPk) == 8; }));
    BOOST_CHECK(waitUntil([&] {
      for (const auto& row : server->_channelMeter()->snapshot())
        if (row.payerPfx == Account::getMapKey(progPk)) return false;
      return true;
    }));
  }
}

// A port that is busy for a moment does not cut a program off for ever.
BOOST_FIXTURE_TEST_CASE(ABusyPortIsTriedAgain, LuaRpcFixture) {
  const std::string path = "/h/" + ownerKey.getPublicKeyHexStr() + "/busyport.bin";
  deploy(path,
    "function on_l2call()\n"
    "  local fc, err = ces.file_client('127.0.0.1:" + std::to_string(rpcPort) + "')\n"
    "  if not fc then return tostring(err) end\n"
    "  fc:close()\n"
    "  return 'open'\n"
    "end\n"
    "ces.run()\n");
  const uint64_t pid = launch(path);
  const uint16_t port = server->computeHandler()->testInstanceRpcPort(pid);
  BOOST_REQUIRE(port != 0);
  {
    BusyUdpPort other(port);
    BOOST_CHECK_EQUAL(callText(pid, ""), "networking disabled: instance has no rpc port");
  }
  BOOST_CHECK_EQUAL(callText(pid, ""), "open");
}

// The port of a listener is busy at its start. The program opens it later.
BOOST_FIXTURE_TEST_CASE(AListenerOpensItsBusyPortLater, LuaRpcFixture) {
  const std::string path = "/h/" + ownerKey.getPublicKeyHexStr() + "/latelisten.bin";
  deploy(path,
    "ces.conn.set_listener{on_data = function() end}\n"
    "function on_l2call() return 'up' end\n"
    "ces.run()\n");
  // A program tries its port again each second. Here it is each 20 ms.
  runSync(server->_rpcTaskIOExecutor(),
          [&] { server->computeHandler()->testHurryPrograms(50); });
  // An instance takes the two lowest free ports of the range.
  const uint16_t port = server->_config().computePortBase + 1;
  {
    BusyUdpPort other(port);
    const uint64_t pid = launch(path);
    BOOST_REQUIRE_EQUAL(server->computeHandler()->testInstanceRpcPort(pid), port);
    BOOST_REQUIRE_EQUAL(callText(pid, ""), "up");
  }
  BOOST_CHECK(waitUntil([&] { return !udpPortFree(port); }, std::chrono::seconds(20)));
}

// file_client verbs called from a coroutine must offload to the client worker
// pool and YIELD. The handle is dialed in the main chunk (blocking bind, fine),
// then create/write/read run inside a ces.spawn coroutine; success ships 33 to
// the beacon (1 + 33 = 34). A staged failure tops with a small code instead.
BOOST_FIXTURE_TEST_CASE(FileClientVerbsFromCoroutineYield, LuaRpcFixture) {
  KeyPair beacon;
  const auto beaconPk = beacon.getPublicKeyAsHash();
  server->_brr(beaconPk, 1);
  const std::string ownerHex = ownerKey.getPublicKeyHexStr();
  const std::string rpc = std::to_string(rpcPort);
  const auto serverPk = server->_serverKeyPair().getPublicKeyAsHash();

  const std::string path = "/h/" + ownerHex + "/fcco.bin";
  // The dial (ces.file_client → blocking bind) AND the verbs all run inside the
  // coroutine, so both the constructor bind and each verb offload + yield.
  const std::string src =
    "local B = '" + luaBytes(beaconPk.data(), 32) + "'\n"
    "ces.spawn(function()\n"
    "  local fc = ces.file_client('127.0.0.1:" + rpc + "', '"
      + luaBytes(serverPk.data(), 32) + "')\n"
    "  if not fc then ces.transfer(B, 2); return end\n"
    "  if not fc:create('/p/co3', 5, 0, 100000000) then ces.transfer(B,3); return end\n"
    "  if not fc:write('/p/co3', 0, 'hello') then ces.transfer(B,4); return end\n"
    "  if fc:read('/p/co3', 0, 5) ~= 'hello' then ces.transfer(B,5); return end\n"
    "  fc:close()\n"
    "  ces.transfer(B, 33)\n"
    "end)\n"
    "ces.conn.run()\n";
  const auto progPk = deploy(path, src);
  server->_brr(progPk, 100'000'000'000ull);
  launch(path);

  int64_t bal = 0;
  waitUntil([&] { bal = balanceOf(beaconPk); return bal >= 34; });
  BOOST_CHECK_EQUAL(bal, 34);
}

// A program holds a handle for each visitor that it serves at one time, all to one
// server.
BOOST_FIXTURE_TEST_CASE(ManyHandlesToOneServer, LuaRpcFixture) {
  KeyPair beacon;
  const auto beaconPk = beacon.getPublicKeyAsHash();
  server->_brr(beaconPk, 1);
  const auto serverPk = server->_serverKeyPair().getPublicKeyAsHash();
  const std::string path = "/h/" + ownerKey.getPublicKeyHexStr() + "/many.lua";
  const std::string src =
    "local B = '" + luaBytes(beaconPk.data(), 32) + "'\n"
    "ces.spawn(function()\n"
    "  local open = {}\n"
    "  for i = 1, 20 do\n"
    "    local fc = ces.file_client('127.0.0.1:" + std::to_string(rpcPort) + "', '"
      + luaBytes(serverPk.data(), 32) + "')\n"
    "    if not fc then break end\n"
    "    open[#open + 1] = fc\n"
    "  end\n"
    "  for _, fc in ipairs(open) do fc:close() end\n"
    "  ces.transfer(B, 100 + #open)\n"
    "end)\n"
    "ces.run()\n";
  const auto progPk = deploy(path, src);
  server->_brr(progPk, 100'000'000'000ull);
  launch(path);

  int64_t bal = 1;
  waitUntil([&] { bal = balanceOf(beaconPk); return bal != 1; });
  BOOST_CHECK_EQUAL(bal, 1 + 100 + 20);
}

// A program that dials with a client stays inside a 64 MB address-space cap.
// When the runtime reserved server-sized buffers, 8 MB thread stacks and
// 64 MB malloc arenas, one dial took 170 MB of the 256 MB default cap, and on
// a box that maps a little more, the dial failed or the program died.
BOOST_FIXTURE_TEST_CASE(FileClientFitsASmallCap, LuaSmallCapFixture) {
  KeyPair beacon;
  const auto beaconPk = beacon.getPublicKeyAsHash();
  server->_brr(beaconPk, 1);
  const std::string ownerHex = ownerKey.getPublicKeyHexStr();
  const std::string rpc = std::to_string(rpcPort);
  const auto serverPk = server->_serverKeyPair().getPublicKeyAsHash();

  const std::string path = "/h/" + ownerHex + "/smallcap.lua";
  const std::string src =
    "local B = '" + luaBytes(beaconPk.data(), 32) + "'\n"
    "ces.spawn(function()\n"
    "  local fc = ces.file_client('127.0.0.1:" + rpc + "', '"
      + luaBytes(serverPk.data(), 32) + "')\n"
    "  if not fc then ces.transfer(B, 2); return end\n"
    "  if not fc:create('/p/smallcap', 5, 0, 100000000) then ces.transfer(B,3); return end\n"
    "  if not fc:write('/p/smallcap', 0, 'hello') then ces.transfer(B,4); return end\n"
    "  if fc:read('/p/smallcap', 0, 5) ~= 'hello' then ces.transfer(B,5); return end\n"
    "  fc:close()\n"
    "  ces.transfer(B, 33)\n"
    "end)\n"
    "ces.run()\n";
  const auto progPk = deploy(path, src);
  server->_brr(progPk, 100'000'000'000ull);
  launch(path);

  int64_t bal = 1;
  waitUntil([&] { bal = balanceOf(beaconPk); return bal != 1; });
  BOOST_CHECK_EQUAL(bal, 34);
}

// The reply of a call does not fit into the memory of its waiting task. The error value
// is then on the stack of the task, where the log did not look. Only the programs in /s/
// write to the log of the server.
BOOST_FIXTURE_TEST_CASE(TheLogNamesAnEndForLackOfMemory, LuaSmallCapFixture) {
  blog::set_level("compute", blog::error);
  boost::asio::io_context io;
  ces::WebAdmin web(io, *server);   // it keeps the lines of the log
  BOOST_REQUIRE(web.listen("127.0.0.1", 0));
  const auto said = [](const std::string& words) {
    uint64_t next = 0;
    for (const auto& l : ces::LogRing::instance().since(0, next))
      if (l.text.find(words) != std::string::npos) return true;
    return false;
  };
  std::string data;   // each offset gives another text, and Lua keeps equal texts one time
  for (int i = 0; data.size() < 50'000; ++i) data += std::to_string(i);
  auto* files = server->fileHandler();
  BOOST_REQUIRE(files->writeServerFile("/s/data", data));
  BOOST_REQUIRE(files->writeServerFile("/s/full.lua",
    "ces.spawn(function()\n"
    "  local t = {}\n"
    "  while true do t[#t + 1] = assert(ces.file_read('/s/data', #t, 40000)) end\n"
    "end)\n"
    "ces.run()\n"));
  CES_REQUIRE_OK(runSync(server->_rpcTaskIOExecutor(), [&] {
    return server->computeHandler()->launchInternal("/s/full.lua");
  }));
  BOOST_REQUIRE(waitUntil([&] { return said("/s/full.lua pid"); }));
  BOOST_CHECK(said("run failed: not enough memory"));
}

// A worker starts when a call needs one, so a large pool takes no memory that the
// program does not use. Calls one after the other share one worker.
BOOST_FIXTURE_TEST_CASE(AWorkerStartsWhenACallNeedsIt, LuaLargePoolFixture) {
  const auto serverPk = server->_serverKeyPair().getPublicKeyAsHash();
  const std::string path = "/h/" + ownerKey.getPublicKeyHexStr() + "/row.lua";
  deploy(path,
    "function on_l2call()\n"
    "  local fc, err = ces.file_client('127.0.0.1:" + std::to_string(rpcPort) + "', '"
      + luaBytes(serverPk.data(), 32) + "')\n"
    "  if not fc then return 'no client: ' .. tostring(err) end\n"
    "  for i = 1, 40 do fc:stat('/p/none') end\n"
    "  fc:close()\n"
    "  return 'done'\n"
    "end\n"
    "ces.run()\n");
  BOOST_CHECK_EQUAL(callText(launch(path), ""), "done");
}

// Regression: a program must not be able to corrupt the host by SHARING a
// verb-client handle across coroutines. Coroutine A offloads a read (in flight);
// while A is parked, B runs in the same scheduler pass (A's completion can't be
// processed until the next loop turn, so A is guaranteed still in flight) and
// (1) issues a concurrent verb on the same handle and (2) closes it. Pre-fix
// this freed the client under A's worker (UAF -> the cestests process would
// crash). Post-fix: the concurrent verb returns "busy" (serialized, no second
// worker on one client) and the close is DEFERRED to A's completion. Sentinel 55
// requires A's read to have completed AND the concurrent verb to have seen "busy".
BOOST_FIXTURE_TEST_CASE(SharedHandleConcurrentVerbAndCloseNoUAF, LuaRpcFixture) {
  KeyPair beacon;
  const auto beaconPk = beacon.getPublicKeyAsHash();
  server->_brr(beaconPk, 1);   // expect 1 + 55
  const std::string ownerHex = ownerKey.getPublicKeyHexStr();
  const std::string rpc = std::to_string(rpcPort);
  const auto serverPk = server->_serverKeyPair().getPublicKeyAsHash();

  const std::string path = "/h/" + ownerHex + "/uaf.bin";
  const std::string src =
    "local B = '" + luaBytes(beaconPk.data(), 32) + "'\n"
    "local fc = ces.file_client('127.0.0.1:" + rpc + "', '"
      + luaBytes(serverPk.data(), 32) + "')\n"
    "if not fc then ces.transfer(B, 2); return end\n"
    "if not fc:create('/p/uaf', 5, 0, 100000000) then ces.transfer(B, 3); return end\n"
    "if not fc:write('/p/uaf', 0, 'hello') then ces.transfer(B, 4); return end\n"
    "local busySeen = false\n"
    "ces.spawn(function()\n"
    "  local got = fc:read('/p/uaf', 0, 5)\n"
    "  ces.transfer(B, got == 'hello' and busySeen and 55 or 9)\n"
    "end)\n"
    "ces.spawn(function()\n"
    "  local r, err = fc:read('/p/uaf', 0, 5)\n"   // A still in flight -> "busy"
    "  if r == nil and err == 'busy' then busySeen = true end\n"
    "  fc:close()\n"                                // close while A in flight -> deferred
    "end)\n"
    "ces.conn.run()\n";
  const auto progPk = deploy(path, src);
  server->_brr(progPk, 100'000'000'000ull);
  launch(path);

  int64_t bal = 0;
  waitUntil([&] { bal = balanceOf(beaconPk); return bal > 1; });
  BOOST_CHECK_EQUAL(bal, 56);
}

// compute_client: the program file_client-creates + funds a noop source it
// owns, then exercises the full lifecycle on it — launch, stat, instances,
// kill — and transfers the sentinel only if every step succeeded.
BOOST_FIXTURE_TEST_CASE(ProgramComputeClient, LuaRpcFixture) {
  KeyPair beacon;
  const auto beaconPk = beacon.getPublicKeyAsHash();
  server->_brr(beaconPk, 1);   // expect 1 + 9
  const std::string ownerHex = ownerKey.getPublicKeyHexStr();
  const std::string rpc = std::to_string(rpcPort);

  const std::string path = "/h/" + ownerHex + "/ccprog.bin";
  // Staged beacon codes localize a failure: 2 no fc, 3 create, 4 no cc,
  // 200+errcode launch, 300+errcode stat, 400+nins mismatch; 9 = full success.
  const std::string src =
    "local NOOP = 'ces.run()\\n'\n"
    "local B = '" + luaBytes(beaconPk.data(), 32) + "'\n"
    "local fc = ces.file_client('127.0.0.1:" + rpc + "')\n"
    "if not fc then ces.transfer(B, 2); return end\n"
    "local cb = fc:create('/p/cl_noop', #NOOP, 0, 10000000000, 'text/x-lua')\n"
    "if not cb then ces.transfer(B, 3); return end\n"
    "fc:write('/p/cl_noop', 0, NOOP)\n"
    "fc:close()\n"
    "local cc = ces.compute_client('127.0.0.1:" + rpc + "')\n"
    "if not cc then ces.transfer(B, 4); return end\n"
    "local id, lerr = cc:launch('/p/cl_noop')\n"
    "if not id then ces.transfer(B, 200 + (lerr or 0)); return end\n"
    "local info, serr = cc:stat(id)\n"
    "if not info then cc:kill(id); ces.transfer(B, 300 + (serr or 0)); return end\n"
    "local ids = cc:instances('/p/cl_noop')\n"
    "local mine = cc:list()\n"
    "local ok = 0\n"
    "if info.pid ~= id then ok = 410\n"
    "elseif not (ids and #ids >= 1) then ok = 411\n"
    "elseif not (mine and #mine >= 1) then ok = 412\n"
    // LIST gives the true balance of a program, and INSTANCES gives none.
    "elseif (mine[1].file_balance or 0) <= 0 then ok = 413\n"
    "elseif ids[1].file_balance ~= nil then ok = 414 end\n"
    "cc:kill(id)\n"
    "cc:close()\n"
    "if ok == 0 then ces.transfer(B, 9) else ces.transfer(B, ok) end\n";
  const auto progPk = deploy(path, src);
  server->_brr(progPk, 100'000'000'000ull);
  launch(path);

  int64_t bal = 0;
  waitUntil([&] { bal = balanceOf(beaconPk); return bal >= 10; });
  BOOST_CHECK_EQUAL(bal, 10);
}

// compute_client:call: a program pays another program and gets its reply. The
// payer is the calling program, and its account on that server pays.
BOOST_FIXTURE_TEST_CASE(ProgramCallsProgram, LuaRpcFixture) {
  const std::string home = "/h/" + ownerKey.getPublicKeyHexStr() + "/";
  const auto shopPk = deploy(home + "shop.bin",
    "local function hex(s) return (s:gsub('.', function(c) return string.format('%02x', c:byte()) end)) end\n"
    "function on_l2call(memo, info)\n"
    "  if memo == 'bytes' then return 'a\\0b' end\n"
    "  if memo == 'nothing' then return nil end\n"
    "  return memo .. ' for ' .. info.value .. ' from ' .. hex(info.payer)\n"
    "end\n"
    "ces.run()\n");
  deploy(home + "mute.bin", "ces.run()\n");   // no on_l2call
  const auto buyerPk = deploy(home + "buyer.bin",
    "local ADDR = '127.0.0.1:" + std::to_string(rpcPort) + "'\n"
    "function on_l2call(memo)\n"
    "  local pid, raw, text = memo:match('^(%S+) (%S+) (.*)$')\n"
    "  local cc, err = ces.compute_client(ADDR)\n"
    "  if not cc then return 'no client: ' .. tostring(err) end\n"
    "  if text == 'big' then text = string.rep('x', 65537) end\n"
    "  raw = raw == 'nan' and 0 / 0 or tonumber(raw)\n"
    "  local ok, reply, why = pcall(cc.call, cc, tonumber(pid), raw, text)\n"
    "  cc:close()\n"
    "  if not ok then return 'lua: ' .. tostring(reply):match('[^:]*$') end\n"
    "  if not reply then\n"
    "    for k, v in pairs(ces.err) do if v == why then why = k end end\n"
    "    return 'error ' .. tostring(why)\n"
    "  end\n"
    "  return #reply .. ' ' .. reply\n"
    "end\n"
    "ces.run()\n");
  server->_brr(buyerPk, 1'000'000'000);
  const std::string buyerHex = minx::hashToString(buyerPk);
  const uint64_t shop = launch(home + "shop.bin");
  const uint64_t mute = launch(home + "mute.bin");
  const uint64_t buyer = launch(home + "buyer.bin");
  auto call = [&](uint64_t pid, const std::string& raw, const std::string& text) {
    return callText(buyer, std::to_string(pid) + " " + raw + " " + text);
  };

  // The payment goes from the buyer to the shop, and the reply comes back.
  const int64_t shop0 = balanceOf(shopPk), buyer0 = balanceOf(buyerPk);
  const std::string bread = "bread for 5000000 from " + buyerHex;
  BOOST_CHECK_EQUAL(call(shop, "5000000", "bread"), std::to_string(bread.size()) + " " + bread);
  waitUntil([&] { return balanceOf(shopPk) >= shop0 + 5'000'000 - 100'000; });
  BOOST_CHECK_GE(balanceOf(shopPk), shop0 + 5'000'000 - 100'000);   // less its rent
  BOOST_CHECK_LE(balanceOf(buyerPk), buyer0 - 5'000'000);

  // A call that pays nothing, a reply of any bytes, and no reply.
  const std::string hi = "hi for 0 from " + buyerHex;
  BOOST_CHECK_EQUAL(call(shop, "0", "hi"), std::to_string(hi.size()) + " " + hi);
  BOOST_CHECK_EQUAL(call(shop, "0", "bytes"), std::string("3 a\0b", 5));
  BOOST_CHECK_EQUAL(call(shop, "0", "nothing"), "0 ");

  // A call that does not reach a program says why, and gives the payment back.
  const int64_t before = balanceOf(buyerPk);
  BOOST_CHECK_EQUAL(call(shop + mute + buyer + 1000, "5000000", "x"), "error COMPUTE_INSTANCE_NOT_FOUND");
  BOOST_CHECK_EQUAL(call(mute, "5000000", "x"), "error UNSUPPORTED");
  BOOST_CHECK_EQUAL(call(shop, "900000000000", "x"), "error INSUFFICIENT_BALANCE");
  BOOST_CHECK_EQUAL(call(shop, "0", "big"), "error BAD_INPUT");
  for (const char* raw : {"-1", "nan", "1e19"})
    BOOST_CHECK_MESSAGE(call(shop, raw, "x").find("out of range") != std::string::npos, raw);
  BOOST_CHECK_GE(balanceOf(buyerPk), before - 1'000'000);   // fees and rent only
}

// A program hangs up on a call by closing its handle, also while the call waits. The
// call ends with CONNECTION_LOST, and a call that had not started gives back its credits.
BOOST_FIXTURE_TEST_CASE(ClosingAHandleHangsUpOnACall, LuaRpcFixture) {
  const std::string home = "/h/" + ownerKey.getPublicKeyHexStr() + "/";
  // Its main chunk never ends, so it takes no call.
  deploy(home + "busy2.bin",
    "while ces.client_recv() do end\n"
    "function on_l2call() return 'late' end\nces.run()\n");
  const auto callerPk = deploy(home + "hanger.bin",
    "local ADDR = '127.0.0.1:" + std::to_string(rpcPort) + "'\n"
    "local cc, err\n"
    "local ended = ces.chan()\n"
    "function on_l2call(memo)\n"
    "  if memo == 'hang up' then cc:close() return ended:recv(60000) end\n"
    "  cc, err = ces.compute_client(ADDR)\n"
    "  if not cc then return 'no client: ' .. tostring(err) end\n"
    "  ces.spawn(function()\n"
    "    local ok, reply, why = pcall(cc.call, cc, tonumber(memo), 5000000, 'x')\n"
    "    for k, v in pairs(ces.err) do if v == why then why = k end end\n"
    "    ended:send(tostring(ok) .. ' ' .. tostring(reply) .. ' ' .. tostring(why))\n"
    "  end)\n"
    "  return 'calling'\n"
    "end\nces.run()\n");
  server->_brr(callerPk, 1'000'000'000);
  const uint64_t busy = launch(home + "busy2.bin");
  const uint64_t caller = launch(home + "hanger.bin");
  server->_drainLogic();
  const int64_t before = balanceOf(callerPk);
  BOOST_REQUIRE_EQUAL(callText(caller, std::to_string(busy)), "calling");
  // The call waits at the server, and it is paid.
  BOOST_REQUIRE(waitUntil([&] { return server->computeHandler()->testOpenCalls() == 1; }));
  BOOST_CHECK_LE(balanceOf(callerPk), before - 5'000'000);
  BOOST_CHECK_EQUAL(callText(caller, "hang up"), "true nil CONNECTION_LOST");
  waitUntil([&] { return balanceOf(callerPk) >= before - 1'000'000; });
  BOOST_CHECK_GE(balanceOf(callerPk), before - 1'000'000);   // fees only: the 5000000 came back
}

// STAT/INSTANCES are public and expose a live instance's REAL leased ports,
// so anyone (not just the owner) can discover a running service and learn
// where to dial it. This fixture runs real cesluajitd instances against a
// configured port range, so the instance actually leases an inbound luarpc
// host port — the thing a web gateway needs to find.
BOOST_FIXTURE_TEST_CASE(PortsInspectableByStranger, LuaRpcFixture) {
  const std::string ownerHex = ownerKey.getPublicKeyHexStr();
  const std::string path = "/h/" + ownerHex + "/noop.lua";
  deploy(path, "ces.run()\n");
  uint64_t id = launch(path);
  BOOST_REQUIRE(id != 0);

  // A stranger — does not own `path` — inspects the instance.
  KeyPair stranger;
  server->_brr(stranger.getPublicKeyAsHash(), 100'000'000'000);

  CesComputeClient cc;
  cc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(cc.connect("localhost", rpcPort, stranger));

  CesComputeClient::InstanceInfo info;
  CES_REQUIRE_OK(cc.stat(id, info));
  BOOST_CHECK_EQUAL(info.pid, id);
  // Port range is configured, so the instance leased a real inbound luarpc
  // host port — and the stranger can see it.
  BOOST_CHECK_MESSAGE(info.rpcPort != 0,
    "stranger STAT must see the instance's leased luarpc port");

  // INSTANCES (by path) reports the same port to the stranger.
  std::vector<CesComputeClient::InstanceInfo> insts;
  CES_REQUIRE_OK(cc.instances(path, insts));
  BOOST_REQUIRE_EQUAL(insts.size(), 1u);
  BOOST_CHECK_EQUAL(insts[0].pid, id);
  BOOST_CHECK_EQUAL(insts[0].rpcPort, info.rpcPort);
  cc.disconnect();

  CesComputeClient kc;
  kc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(kc.connect("localhost", rpcPort, ownerKey));
  CES_REQUIRE_OK(kc.kill(id));
  kc.disconnect();
}

// file_client error model: a wrong-pubkey pin must be rejected; a missing file
// must yield ces.err.FILE_NOT_FOUND. 44 = both behaved.
BOOST_FIXTURE_TEST_CASE(FileClientErrors, LuaRpcFixture) {
  KeyPair beacon;
  const auto beaconPk = beacon.getPublicKeyAsHash();
  server->_brr(beaconPk, 1);   // expect 1 + 44
  const std::string ownerHex = ownerKey.getPublicKeyHexStr();
  const std::string rpc = std::to_string(rpcPort);
  KeyPair wrong;   // a pubkey that is NOT the server's
  const auto wrongPk = wrong.getPublicKeyAsHash();

  const std::string path = "/h/" + ownerHex + "/errprog.bin";
  const std::string src =
    "local B = '" + luaBytes(beaconPk.data(), 32) + "'\n"
    "local bad = ces.file_client('127.0.0.1:" + rpc + "', '"
      + luaBytes(wrongPk.data(), 32) + "')\n"
    "if bad ~= nil then ces.transfer(B, 91); return end\n"
    "local fc = ces.file_client('127.0.0.1:" + rpc + "')\n"
    "if not fc then ces.transfer(B, 2); return end\n"
    "local d, err = fc:read('/p/nope', 0, 5)\n"
    "fc:close()\n"
    "if d ~= nil then ces.transfer(B, 92); return end\n"
    "if err ~= ces.err.FILE_NOT_FOUND then ces.transfer(B, 93); return end\n"
    "ces.transfer(B, 44)\n";
  const auto progPk = deploy(path, src);
  server->_brr(progPk, 100'000'000'000ull);
  launch(path);

  int64_t bal = 0;
  waitUntil([&] { bal = balanceOf(beaconPk); return bal >= 45; });
  BOOST_CHECK_EQUAL(bal, 45);
}

// A client that cannot open its service gives the code that the manual names, in the main
// chunk and in a task. This server runs no model, and its key is not 32 times an x.
BOOST_FIXTURE_TEST_CASE(AFailedDialGivesItsCode, LuaRpcFixture) {
  const std::string path = "/h/" + ownerKey.getPublicKeyHexStr() + "/dialcodes.bin";
  deploy(path,
    "local A = '127.0.0.1:" + std::to_string(rpcPort) + "'\n"
    "local function codes()\n"
    "  local tc, model = ces.think_client(A)\n"
    "  local fc, key = ces.file_client(A, string.rep('x', 32))\n"
    "  local ok = not tc and not fc and model == ces.err.PROTO_REJECTED and key == ces.err.INTERNAL\n"
    "  return ok and 'ok' or tostring(model) .. ' ' .. tostring(key)\n"
    "end\n"
    "local main = codes()\n"
    "function on_l2call() return main .. ', ' .. codes() end\n"
    "ces.run()\n");
  BOOST_CHECK_EQUAL(callText(launch(path), ""), "ok, ok");
}

// Permanent-disable contract: no compute port range → no rpc endpoint → the
// outbound file_client must fail (nil + string err), not hang or retry.
BOOST_FIXTURE_TEST_CASE(FileClientNoRpcPort, LuaNoPortFixture) {
  KeyPair beacon;
  const auto beaconPk = beacon.getPublicKeyAsHash();
  server->_brr(beaconPk, 1);   // expect 1 + 66
  const std::string ownerHex = ownerKey.getPublicKeyHexStr();
  const std::string rpc = std::to_string(rpcPort);

  const std::string path = "/h/" + ownerHex + "/noport.bin";
  const std::string src =
    "local B = '" + luaBytes(beaconPk.data(), 32) + "'\n"
    "local fc, err = ces.file_client('127.0.0.1:" + rpc + "')\n"
    "if fc ~= nil then ces.transfer(B, 91); return end\n"
    "if type(err) ~= 'string' then ces.transfer(B, 92); return end\n"
    "ces.transfer(B, 66)\n";
  const auto progPk = deploy(path, src);
  server->_brr(progPk, 100'000'000'000ull);
  launch(path);

  int64_t bal = 0;
  waitUntil([&] { bal = balanceOf(beaconPk); return bal >= 67; });
  BOOST_CHECK_EQUAL(bal, 67);
}

// A verb reads the id of its handle one time. With two reads, an __index of the
// program could give the pointer of one client and the busy mark of another.
BOOST_FIXTURE_TEST_CASE(AVerbReadsTheHandleOneTime, LuaRpcFixture) {
  const auto serverPk = server->_serverKeyPair().getPublicKeyAsHash();
  const std::string path = "/h/" + ownerKey.getPublicKeyHexStr() + "/oneread.bin";
  const auto progPk = deploy(path,
    "function on_l2call()\n"
    "  local fc, err = ces.file_client('127.0.0.1:" + std::to_string(rpcPort) + "', '"
      + luaBytes(serverPk.data(), 32) + "')\n"
    "  if not fc then return tostring(err) end\n"
    "  local reads = 0\n"
    "  local h = setmetatable({}, { __index = function(_, k)\n"
    "    if k == 'id' then reads = reads + 1 end\n"
    "    return fc[k]\n"
    "  end })\n"
    "  local st, code = fc.stat(h, '/p/none')\n"
    "  fc:close()\n"
    "  return reads .. ' ' .. tostring(code == ces.err.FILE_NOT_FOUND)\n"
    "end\n"
    "ces.run()\n");
  server->_brr(progPk, 1'000'000'000);
  BOOST_CHECK_EQUAL(callText(launch(path), ""), "1 true");
}

// A path that does not fit the header of a request gives an error code, and the
// next call on the same handle works.
BOOST_FIXTURE_TEST_CASE(ALongPathDoesNotJamTheHandle, LuaRpcFixture) {
  KeyPair beacon;
  const auto beaconPk = beacon.getPublicKeyAsHash();
  server->_brr(beaconPk, 1);   // expect 1 + 44
  const std::string rpc = std::to_string(rpcPort);
  const auto serverPk = server->_serverKeyPair().getPublicKeyAsHash();

  const std::string path = "/h/" + ownerKey.getPublicKeyHexStr() + "/longpath.bin";
  const std::string src =
    "local B = '" + luaBytes(beaconPk.data(), 32) + "'\n"
    "ces.spawn(function()\n"
    "  local fc = ces.file_client('127.0.0.1:" + rpc + "', '"
      + luaBytes(serverPk.data(), 32) + "')\n"
    "  if not fc then ces.transfer(B, 2); return end\n"
    "  local st, code = fc:stat('/p/' .. string.rep('a', 2000))\n"
    "  if st or code ~= ces.err.BAD_INPUT then ces.transfer(B, 3); return end\n"
    "  st, code = fc:stat('/p/nothing')\n"
    "  if st or code ~= ces.err.FILE_NOT_FOUND then ces.transfer(B, 4); return end\n"
    "  fc:close()\n"
    "  ces.transfer(B, 44)\n"
    "end)\n"
    "ces.run()\n";
  const auto progPk = deploy(path, src);
  server->_brr(progPk, 100'000'000'000ull);
  launch(path);

  int64_t bal = 1;
  waitUntil([&] { bal = balanceOf(beaconPk); return bal != 1; });
  BOOST_CHECK_EQUAL(bal, 45);
}

// The example of the manual that dials another program works on a server with no
// server_name.
BOOST_FIXTURE_TEST_CASE(TheDialExampleOfTheManualWorks, LuaRpcFixture) {
  const ces::man::Page* page = ces::man::Manual::builtin().find("lua/connections");
  BOOST_REQUIRE(page);
  const size_t from = page->body.find("-- Dials another program");
  BOOST_REQUIRE(from != std::string::npos);
  const std::string example =
    page->body.substr(from, page->body.find("\n```", from) - from + 1);

  const std::string home = "/h/" + ownerKey.getPublicKeyHexStr();
  deploy(home + "/echo.lua",
         "ces.conn.set_listener({ on_data = function(c, b) c:write('echo ' .. b) end })\n"
         "ces.run()\n");
  const uint64_t echo = launch(home + "/echo.lua");
  BOOST_REQUIRE(waitInstanceListening(*server, echo));
  deploy(home + "/dial.lua", example);
  BOOST_CHECK_EQUAL(callText(launch(home + "/dial.lua"), std::to_string(echo)), "echo hi\n");
}

BOOST_AUTO_TEST_SUITE_END()
