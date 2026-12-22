// ===========================================================================
// `cesh compute call` end-to-end — drive the real cesh binary as a subprocess.
// ===========================================================================
//
// In-process server with /ces/file/1, /ces/compute/1 mounted. Uploads a Lua
// program whose on_l2call echoes its memo, launches an instance, then runs
// `cesh compute call <pid> <value> --in ...` as a subprocess and checks the
// reply on stdout (raw, --hex, and --out file) plus the error exit for a dead
// pid. The escrow money path itself is pinned in test_l2call_compute.cpp; this
// is the CLI plumbing.

#define BOOST_TEST_DYN_LINK
#include "test_common.h"
#include "test_e2e_common.h"

#include <ces/l2/compute_client.h>
#include <ces/l2/file_client.h>
#include <ces/cesplex/mux.h>
#include <ces/l2/compute_handler.h>
#include <ces/l2/file_handler.h>
#include <ces/server.h>
#include <ces/keys.h>

#include <boost/test/unit_test.hpp>

#include <fstream>
#include <iterator>
#include <limits>
#include <string>
#include <thread>

using namespace ces;
using namespace ces::e2e;

namespace {

struct CeshComputeFixture {
  std::unique_ptr<CesServer> server;
  fs::path tempDir;
  uint16_t mainPort = 0;
  uint16_t rpcPort = 0;
  std::string ceshBin;
  KeyPair ownerKey;

  CeshComputeFixture() {
    blog::init();
    blog::set_level(blog::fatal);

    tempDir = makeUniqueTempDir("cesh_compute_e2e");
    ceshBin = ces::e2e::findCeshBinary();

    minx::Hash serverPriv;
    serverPriv.fill(0xC1);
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
    cfg.computeMaxInstances = 4;
    cfg.feeComputeSlotSec = 1;
    cfg.cesComputeChildBinary = ces::e2e::findBinary("cesluajitd");
    cfg.cesComputeUser = "";
    cfg.cesComputeWorkDir = (tempDir / "cescompute").string();

    server = std::make_unique<CesServer>(cfg);
    mainPort = server->start(0);
    BOOST_REQUIRE(mainPort > 0);
    rpcPort = server->_rpcBoundPort();
    BOOST_REQUIRE(rpcPort > 0);
    server->_brr(ownerKey.getPublicKeyAsHash(), 10'000'000'000);
  }

  ~CeshComputeFixture() {
    if (server) server->stop();
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    boost::system::error_code ec;
    fs::remove_all(tempDir, ec);
  }

  void uploadScript(const std::string& path, const std::string& source) {
    CesFileClient fc;
    fc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
    CES_REQUIRE_OK(fc.connect("localhost", rpcPort, ownerKey));
    uint64_t bal = 0, cost = 0;
    CES_REQUIRE_OK(fc.create(path, source.size(), 0, 100'000'000ULL, bal, cost));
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

  std::string ownerHex() { return ownerKey.getPublicKeyHexStr(); }

  // `cesh --server localhost --rpc-port <rpc> -l fatal compute call <args>`
  // with the owner wallet inline via CESH_WALLET.
  // `under` is a command that runs it.
  RunResult ceshCall(const std::string& args, const std::string& under = "") {
    return ceshCompute("call " + args, under);
  }

  // `cesh ... compute <args>`, as the owner.
  RunResult ceshCompute(const std::string& args, const std::string& under = "") {
    std::string wallet = "00" + ownerKey.getPrivateKeyHexStr();
    std::string cmd = "CESH_WALLET=\"" + wallet + "\" " + under + ceshBin +
                      " --server localhost:" + std::to_string(mainPort) +
                      " --rpc-port " + std::to_string(rpcPort) +
                      " -l fatal compute " + args;
    return runShell(cmd);
  }

  // Deploy the memo-echo program and launch it. on_l2call returns "pong:<memo>".
  uint64_t launchEcho(const std::string& leaf) {
    std::string path = "/h/" + ownerHex() + "/" + leaf;
    uploadScript(path,
      "function on_l2call(memo, ctx) return 'pong:'..memo end\nces.run()\n");
    uint64_t pid = launchScript(path);
    std::this_thread::sleep_for(std::chrono::milliseconds(800));  // child loop
    return pid;
  }
};

}  // namespace

BOOST_FIXTURE_TEST_SUITE(CeshComputeE2E, CeshComputeFixture)

// compute stat prints the program key, which pays for the program's work and
// signs as the program.
BOOST_AUTO_TEST_CASE(StatPrintsTheProgramKey) {
  std::string path = "/h/" + ownerHex() + "/key.lua";
  uploadScript(path,
    "local function hex(s) return (s:gsub('.', function(c) "
    "return string.format('%02x', c:byte()) end)) end\n"
    "function on_l2call() return hex(ces.program_pubkey()) end\nces.run()\n");
  uint64_t pid = launchScript(path);
  std::this_thread::sleep_for(std::chrono::milliseconds(800));  // child loop
  RunResult k = ceshCall(std::to_string(pid) + " 0 --in text:key");
  BOOST_REQUIRE_EQUAL(k.exitCode, 0);
  BOOST_REQUIRE_GE(k.out.size(), 64u);
  const std::string key = k.out.substr(0, 64);
  RunResult r = ceshCompute("stat " + std::to_string(pid));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "ProgramKey:", "stat");
  assertContains(r.out, key, "stat");
}

// Raw reply on stdout: the program echoes the memo, so the reply is "pong:hi".
BOOST_AUTO_TEST_CASE(CallReplyRaw) {
  uint64_t pid = launchEcho("echo.lua");
  RunResult r = ceshCall(std::to_string(pid) + " 1000000 --in text:hi");
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "pong:hi", "raw reply");
}

// --hex prints the reply as a hex string. hex("pong:hi") = 706f6e673a6869.
BOOST_AUTO_TEST_CASE(CallReplyHex) {
  uint64_t pid = launchEcho("echo_hex.lua");
  RunResult r = ceshCall(std::to_string(pid) + " 0 --in text:hi --hex");
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "706f6e673a6869", "hex reply");
}

// --out writes the raw reply bytes to a file (binary-safe).
BOOST_AUTO_TEST_CASE(CallReplyToFile) {
  uint64_t pid = launchEcho("echo_file.lua");
  std::string outPath = (tempDir / "reply.bin").string();
  RunResult r = ceshCall(std::to_string(pid) + " 0 --in text:hi --out " + outPath);
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  std::ifstream ifs(outPath, std::ios::binary);
  std::string got((std::istreambuf_iterator<char>(ifs)),
                  std::istreambuf_iterator<char>());
  BOOST_CHECK_EQUAL(got, "pong:hi");
}

// Memo assembled from multiple --in tokens in CLI order.
BOOST_AUTO_TEST_CASE(CallMemoComposesInOrder) {
  uint64_t pid = launchEcho("echo_compose.lua");
  RunResult r = ceshCall(std::to_string(pid) + " 0 --in text:ab --in hex:4344");
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "pong:abCD", "composed memo");  // 0x43 0x44 = "CD"
}

// A dead pid fails the verb with a nonzero exit and a diagnostic on stderr.
BOOST_AUTO_TEST_CASE(CallUnknownPidFails) {
  launchEcho("echo_live.lua");   // a live instance exists, but we call another
  RunResult r = ceshCall("999999 0 --in text:x");
  BOOST_CHECK_NE(r.exitCode, 0);
  assertContains(r.out, "Failed", "error diagnostic");
}

// A call has no time limit, so Ctrl+C hangs up on it. The program never took this one,
// so the credits come back.
BOOST_AUTO_TEST_CASE(CallCtrlCHangsUp) {
  const std::string path = "/h/" + ownerHex() + "/stuck.lua";
  uploadScript(path, "while true do end\n");
  const uint64_t pid = launchScript(path);
  std::this_thread::sleep_for(std::chrono::milliseconds(500));
  CesClient client(boost::asio::ip::udp::endpoint(
                     boost::asio::ip::address_v6::loopback(), mainPort), false);
  client.start(0);
  client.setKey(ownerKey);
  client.connect();
  auto balance = [&] {
    int64_t bal = 0;
    uint32_t nonce = 0;
    client.queryAccount(Account::getMapKey(ownerKey.getPublicKeyAsHash()), bal, nonce);
    return bal;
  };
  const int64_t before = balance();
  BOOST_REQUIRE_GT(before, 0);
  const auto t0 = std::chrono::steady_clock::now();
  // No -k: with it, the timeout of Ubuntu 26.04 sends SIGKILL at once.
  RunResult r = ceshCall(std::to_string(pid) + " 5000000 --in text:hi",
                         "timeout --preserve-status -s INT 3 ");
  BOOST_CHECK_LT(std::chrono::steady_clock::now() - t0, std::chrono::seconds(30));
  BOOST_CHECK_EQUAL(r.exitCode, 1);
  assertContains(r.out, "CALL Failed", "hang-up");
  int64_t left = 0;
  for (int i = 0; i < 100 && left < before - 1'000'000; ++i) {
    left = balance();
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
  BOOST_CHECK_GE(left, before - 1'000'000);   // less the fees: the 5000000 came back
  client.stop();
}

// A reply that cannot go to its file fails the command, and is not lost.
BOOST_AUTO_TEST_CASE(CallReplyToAFileThatCannotBeWritten) {
  uint64_t pid = launchEcho("echo_nofile.lua");
  const std::string outPath = (tempDir / "no_such_dir" / "reply.bin").string();
  RunResult r = ceshCall(std::to_string(pid) + " 0 --in text:hi --out " + outPath);
  BOOST_CHECK_EQUAL(r.exitCode, 1);
  assertContains(r.out, "cannot write", "diagnostic");
  assertContains(r.out, "pong:hi", "the paid reply");
}

// A create and an upgrade that also start the service: when only the start
// fails, cesh says that the service is there and does not run.
BOOST_AUTO_TEST_CASE(AFailedStartTellsHowTheServiceIs) {
  const std::string home = "/h/" + ownerHex() + "/";
  const std::string echo = "function on_l2call(m) return m end\nces.run()\n";
  uploadScript(home + "v1.lua", echo);
  uploadScript(home + "v2.lua", echo);

  RunResult poor = ceshCompute("service create " + home + "poor --code " + home +
                               "v1.lua --deposit 1000 --start");
  BOOST_CHECK_EQUAL(poor.exitCode, 1);
  assertContains(poor.out, "CES_ERROR_COMPUTE_FUND_TOO_LOW");
  assertContains(poor.out, home + "poor exists");
  assertContains(poor.out, "does not run");

  RunResult made = ceshCompute("service create " + home + "shop --code " + home +
                               "v1.lua --deposit 6000 --start");
  BOOST_REQUIRE_MESSAGE(made.exitCode == 0, made.out);
  {
    CesFileClient fc;
    fc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
    CES_REQUIRE_OK(fc.connect("localhost", rpcPort, ownerKey));
    uint64_t left = 0;
    CES_REQUIRE_OK(fc.withdraw(home + "shop", 2500, left));
    fc.disconnect();
  }
  RunResult up = ceshCompute("service upgrade " + home + "shop --code " + home + "v2.lua");
  BOOST_CHECK_EQUAL(up.exitCode, 1);
  assertContains(up.out, home + "v2.lua", "the code did change");
  assertContains(up.out, "does not run");
}

// The path of a program comes from its owner. Its control codes do not reach the
// terminal of the person who asks.
BOOST_AUTO_TEST_CASE(StatPrintsNoControlCodes) {
  const std::string path = "/p/\x1b[31mred\x07.lua";
  uploadScript(path, "ces.run()\n");
  const uint64_t pid = launchScript(path);
  RunResult r = ceshCompute("stat " + std::to_string(pid));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "?[31mred?.lua", "the codes are replaced");
  BOOST_CHECK(r.out.find('\x1b') == std::string::npos);
  BOOST_CHECK(r.out.find('\x07') == std::string::npos);
}

BOOST_AUTO_TEST_SUITE_END()
