// ===========================================================================
// `cesh dial` end-to-end — drive the real cesh binary as a subprocess.
// ===========================================================================
//
// In-process server with /ces/file/1, /ces/compute/1, /ces/lua/1 mounted.
// Uploads a one-shot echo Lua program, launches an instance, then forks a
// `cesh dial <instId>` subprocess wired to fresh stdin/stdout/stderr pipes.
// Verifies the byte round-trip and the exit codes per the dial spec
// (0 / 1 / 2 / 143).

#define BOOST_TEST_DYN_LINK
#include "test_common.h"
#include "test_compute_wait.h"
#include "test_e2e_common.h"

#include <ces/l2/compute_client.h>
#include <ces/l2/file_client.h>
#include <ces/cesplex/mux.h>
#include <ces/l2/compute_handler.h>
#include <ces/l2/file_handler.h>
#include <ces/l2/compute_lua_handler.h>
#include <ces/server.h>
#include <ces/cesplex/wire.h>     // computeBindRequestDigest / signPerOp (extsign)
#include <ces/buffer.h>
#include <ces/keys.h>

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/test/unit_test.hpp>

#include <fcntl.h>
#include <poll.h>
#include <pty.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#include <chrono>
#include <cstring>
#include <fstream>
#include <future>
#include <span>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

using namespace ces;
using namespace ces::e2e;

namespace {

struct DialChild {
  pid_t pid = -1;
  int stdinW  = -1;
  int stdoutR = -1;
  int stderrR = -1;

  ~DialChild() {
    if (stdinW  >= 0) ::close(stdinW);
    if (stdoutR >= 0) ::close(stdoutR);
    if (stderrR >= 0) ::close(stderrR);
    if (pid > 0) {
      // Best-effort reap. Tests should waitForExit() before destruction;
      // this is just a safety net.
      ::kill(pid, SIGKILL);
      int s; ::waitpid(pid, &s, 0);
    }
  }
};

// Spawn `cesh dial <instId>` with the given wallet inline-key + rpc port,
// connected to fresh pipes for all three std streams. Returns a DialChild
// owning the pipe fds + child pid. cesh's $CESH_WALLET inherits via
// fork(), so the env-var path of cesh's wallet loader is exercised end-to-
// end.
DialChild spawnCeshDial(const std::string& ceshBin,
                        const std::string& walletInline,
                        uint16_t rpcPort,
                        uint64_t instId,
                        bool verbose,
                        uint64_t keepAliveMs = 0,
                        const std::vector<std::string>& more = {}) {
  int sin[2]{-1, -1}, sout[2]{-1, -1}, serr[2]{-1, -1};
  BOOST_REQUIRE_EQUAL(::pipe(sin),  0);
  BOOST_REQUIRE_EQUAL(::pipe(sout), 0);
  BOOST_REQUIRE_EQUAL(::pipe(serr), 0);

  pid_t pid = ::fork();
  BOOST_REQUIRE(pid >= 0);

  if (pid == 0) {
    // Child. Wire pipes onto the standard fds.
    ::dup2(sin[0],  STDIN_FILENO);
    ::dup2(sout[1], STDOUT_FILENO);
    ::dup2(serr[1], STDERR_FILENO);
    ::close(sin[0]);  ::close(sin[1]);
    ::close(sout[0]); ::close(sout[1]);
    ::close(serr[0]); ::close(serr[1]);
    ::setenv("CESH_WALLET", walletInline.c_str(), 1);

    std::string portStr = std::to_string(rpcPort);
    std::string idStr   = std::to_string(instId);
    std::string aliveStr = std::to_string(keepAliveMs);
    std::vector<const char*> argv;
    argv.push_back("cesh");
    argv.push_back("--server");
    argv.push_back("localhost");
    argv.push_back("--rpc-port");
    argv.push_back(portStr.c_str());
    argv.push_back("-l"); argv.push_back("fatal");
    argv.push_back("dial");
    if (verbose) argv.push_back("-v");
    if (keepAliveMs) {
      argv.push_back("--test-keepalive-ms");
      argv.push_back(aliveStr.c_str());
    }
    argv.push_back(idStr.c_str());
    for (const std::string& a : more) argv.push_back(a.c_str());
    argv.push_back(nullptr);

    ::execvp(ceshBin.c_str(),
             const_cast<char* const*>(argv.data()));
    // execvp only returns on failure.
    ::_exit(127);
  }

  // Parent. Close the child-side ends and return read/write ends.
  ::close(sin[0]);
  ::close(sout[1]);
  ::close(serr[1]);
  DialChild ch;
  ch.pid     = pid;
  ch.stdinW  = sin[1];
  ch.stdoutR = sout[0];
  ch.stderrR = serr[1] = -1; // already closed; keep stderrR
  ch.stderrR = serr[0];
  return ch;
}

// Read `n` bytes from `fd` into `out`, with a hard wall-clock cap. Returns
// number of bytes actually read (may be < n on timeout / EOF).
size_t readUpTo(int fd, void* buf, size_t n,
                std::chrono::milliseconds timeout) {
  auto deadline = std::chrono::steady_clock::now() + timeout;
  size_t got = 0;
  while (got < n) {
    auto remaining = deadline - std::chrono::steady_clock::now();
    if (remaining <= std::chrono::milliseconds(0)) break;
    fd_set rs; FD_ZERO(&rs); FD_SET(fd, &rs);
    timeval tv{};
    auto us = std::chrono::duration_cast<std::chrono::microseconds>(remaining)
                .count();
    tv.tv_sec  = static_cast<long>(us / 1'000'000);
    tv.tv_usec = static_cast<long>(us % 1'000'000);
    int sr = ::select(fd + 1, &rs, nullptr, nullptr, &tv);
    if (sr <= 0) break;
    ssize_t r = ::read(fd, static_cast<uint8_t*>(buf) + got, n - got);
    if (r <= 0) break;
    got += static_cast<size_t>(r);
  }
  return got;
}

bool writeAll(int fd, const void* buf, size_t n) {
  size_t sent = 0;
  while (sent < n) {
    ssize_t w = ::write(fd, static_cast<const uint8_t*>(buf) + sent, n - sent);
    if (w < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    sent += static_cast<size_t>(w);
  }
  return true;
}

std::string toHex(const uint8_t* p, size_t n) {
  static const char* h = "0123456789abcdef";
  std::string s; s.reserve(n * 2);
  for (size_t i = 0; i < n; i++) { s.push_back(h[p[i] >> 4]); s.push_back(h[p[i] & 0xf]); }
  return s;
}

// Read one '\n'-terminated line (newline stripped) from a pipe, byte-by-byte so
// we don't consume past it into the raw byte pipe that follows the handshake.
std::string readLine(int fd, std::chrono::milliseconds timeout) {
  std::string s;
  auto deadline = std::chrono::steady_clock::now() + timeout;
  for (;;) {
    auto rem = deadline - std::chrono::steady_clock::now();
    if (rem <= std::chrono::milliseconds(0)) break;
    char c;
    size_t got = readUpTo(fd, &c, 1,
                          std::chrono::duration_cast<std::chrono::milliseconds>(rem));
    if (got == 0) break;
    if (c == '\n') break;
    if (c != '\r') s.push_back(c);
  }
  return s;
}

// Like spawnCeshDial, but external-signing: no CESH_WALLET; pass --extsign +
// --pubkey. The caller drives the BIND/ATTACH control handshake on the pipes.
DialChild spawnCeshDialExt(const std::string& ceshBin,
                           const std::string& pubkeyHex,
                           uint16_t rpcPort,
                           uint64_t instId,
                           const std::string& serverKeyHex = "") {
  int sin[2]{-1, -1}, sout[2]{-1, -1}, serr[2]{-1, -1};
  BOOST_REQUIRE_EQUAL(::pipe(sin),  0);
  BOOST_REQUIRE_EQUAL(::pipe(sout), 0);
  BOOST_REQUIRE_EQUAL(::pipe(serr), 0);

  pid_t pid = ::fork();
  BOOST_REQUIRE(pid >= 0);
  if (pid == 0) {
    ::dup2(sin[0],  STDIN_FILENO);
    ::dup2(sout[1], STDOUT_FILENO);
    ::dup2(serr[1], STDERR_FILENO);
    ::close(sin[0]);  ::close(sin[1]);
    ::close(sout[0]); ::close(sout[1]);
    ::close(serr[0]); ::close(serr[1]);
    ::unsetenv("CESH_WALLET");   // no key in this process — that's the point

    std::string portStr = std::to_string(rpcPort);
    std::string idStr   = std::to_string(instId);
    std::vector<const char*> argv;
    argv.push_back("cesh");
    argv.push_back("--server");   argv.push_back("localhost");
    argv.push_back("--rpc-port"); argv.push_back(portStr.c_str());
    argv.push_back("-l");         argv.push_back("fatal");
    if (!serverKeyHex.empty()) {
      argv.push_back("--server-key"); argv.push_back(serverKeyHex.c_str());
    }
    argv.push_back("dial");
    argv.push_back("--extsign");
    argv.push_back("--pubkey");   argv.push_back(pubkeyHex.c_str());
    argv.push_back(idStr.c_str());
    argv.push_back(nullptr);
    ::execvp(ceshBin.c_str(), const_cast<char* const*>(argv.data()));
    ::_exit(127);
  }
  ::close(sin[0]); ::close(sout[1]); ::close(serr[1]);
  DialChild ch;
  ch.pid = pid; ch.stdinW = sin[1]; ch.stdoutR = sout[0]; ch.stderrR = serr[0];
  return ch;
}

// waitpid with a deadline. Returns true if reaped, fills `status`.
bool waitForExit(pid_t pid, int& status,
                 std::chrono::milliseconds timeout) {
  pid_t r = 0;
  waitUntil([&] { return (r = ::waitpid(pid, &status, WNOHANG)) != 0; }, timeout);
  return r == pid;
}

// What comes out of `fd` up to `want`, or up to its end when `want` is empty.
std::string readUntil(int fd, const std::string& want) {
  std::string got;
  const auto end = std::chrono::steady_clock::now() + kTestWaitLimit;
  while (want.empty() || got.find(want) == std::string::npos) {
    const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
      end - std::chrono::steady_clock::now()).count();
    pollfd p{fd, POLLIN, 0};
    if (left <= 0 || ::poll(&p, 1, static_cast<int>(left)) <= 0) break;
    char buf[4096];
    const ssize_t n = ::read(fd, buf, sizeof buf);
    if (n <= 0) break;
    got.append(buf, static_cast<size_t>(n));
  }
  return got;
}

// Same compute+lua fixture used in test_lua_conn.cpp / test_compute_lua.cpp,
// but stripped to the minimum we need: server up with all three handlers
// mounted, an owner key prefunded, helpers to upload + launch a Lua source.
struct DialFixture {
  std::unique_ptr<CesServer> server;
  fs::path tempDir;
  uint16_t rpcPort = 0;
  uint16_t mainPort = 0;
  std::string luajitBin;
  KeyPair ownerKey;

  DialFixture() {
    blog::init();
    blog::set_level(blog::fatal);
    blog::set_level("plex", blog::fatal);

    tempDir = makeUniqueTempDir("cesh_dial_e2e");

    minx::Hash serverPriv;
    serverPriv.fill(0xDD);

    CesConfig cfg = makeTestConfig(
      tempDir, serverPriv, std::numeric_limits<uint64_t>::max());
    // OS-allocated rpc port; read back via _rpcBoundPort() below.
    cfg.rpcPort = 0;
    cfg.rpcAutoPort = true;
    cfg.cesplexMounts = {
      {"/ces/file/1",    "builtin:file"},
      {"/ces/compute/1", "builtin:compute"},
      {"/ces/lua/1",     "builtin:lua"},
    };
    cfg.cesFileStoreMaxBytes = 16ull * 1024 * 1024;
    cfg.feeFileRent = 1;

    cfg.computeMaxInstances = 4;
    cfg.feeComputeSlotSec = 1;
    luajitBin = ces::e2e::findBinary("cesluajitd");
    cfg.cesComputeChildBinary = luajitBin;
    cfg.cesComputeWorkerBinary = ces::e2e::findBinary("cesluaworkerd");
    cfg.cesComputeUser = "";
    cfg.cesComputeWorkDir = (tempDir / "cescompute").string();

    server = std::make_unique<CesServer>(cfg);
    mainPort = server->start(0);
    BOOST_REQUIRE(mainPort > 0);
    rpcPort = server->_rpcBoundPort();
    BOOST_REQUIRE(rpcPort > 0);

    server->_brr(ownerKey.getPublicKeyAsHash(), 10'000'000'000);
  }

  ~DialFixture() {
    if (server) server->stop();
    boost::system::error_code ec;
    fs::remove_all(tempDir, ec);
  }

  void uploadScript(const std::string& path,
                    const std::string& source) {
    CesFileClient fc;
    fc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
    CES_REQUIRE_OK(fc.connect("localhost", rpcPort, ownerKey));
    uint64_t bal = 0, cost = 0;
    CES_REQUIRE_OK(fc.create(
      path, source.size(), 0, 100'000'000ULL, bal, cost));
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

  uint64_t startService(const std::string& path, const std::string& code, ServiceTier tier) {
    CesComputeClient cc;
    CES_REQUIRE_OK(cc.connect("localhost", rpcPort, ownerKey));
    CesComputeClient::ServiceCreateParams p;
    p.path = path;
    p.codePath = code;
    p.initialDeposit = 100'000'000;
    p.wakePolicy = static_cast<uint8_t>(ServiceWakePolicy::Manual);
    p.tier = static_cast<uint8_t>(tier);
    p.autoStart = true;
    CesComputeClient::ServiceCreateResult made;
    CES_REQUIRE_OK(cc.serviceCreate(p, made));
    cc.disconnect();
    return made.pid;
  }

  void killScript(uint64_t pid) {
    CesComputeClient cc;
    cc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
    CES_REQUIRE_OK(cc.connect("localhost", rpcPort, ownerKey));
    CES_REQUIRE_OK(cc.kill(pid));
    cc.disconnect();
  }
};

std::string ownerWalletInline(const KeyPair& k) {
  return "00" + k.getPrivateKeyHexStr();
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(CeshDialE2E, DialFixture)

// Happy path: dial → echo round-trip → SIGTERM → exit 143.
BOOST_AUTO_TEST_CASE(EchoThenSigterm) {
  const std::string ownerHex = ownerKey.getPublicKeyHexStr();
  const std::string scriptPath = "/h/" + ownerHex + "/echo_dial.lua";
  const std::string src =
    "ces.conn.set_listener({\n"
    "  on_data = function(conn, data) conn:write(data) end,\n"
    "})\n"
    "ces.conn.run()\n";

  uploadScript(scriptPath, src);
  uint64_t instId = launchScript(scriptPath);
  BOOST_REQUIRE(instId > 0);
  BOOST_REQUIRE(ces::waitInstanceListening(*server, instId));

  std::string ceshBin = ces::e2e::findCeshBinary();
  DialChild ch = spawnCeshDial(
    ceshBin, ownerWalletInline(ownerKey), rpcPort, instId, /*verbose=*/false);

  const std::string msg = "ping\n";
  BOOST_REQUIRE(writeAll(ch.stdinW, msg.data(), msg.size()));

  // Echo should land within a couple seconds on loopback.
  ces::Bytes got(msg.size(), 0);
  size_t n = readUpTo(ch.stdoutR, got.data(), got.size(),
                      std::chrono::seconds(3));
  std::string gotStr(got.begin(), got.begin() + n);
  if (gotStr != msg) {
    std::array<uint8_t, 4096> drain{};
    size_t en = readUpTo(ch.stderrR, drain.data(), drain.size(),
                         std::chrono::milliseconds(200));
    BOOST_TEST_MESSAGE("cesh stderr: "
                       + std::string(drain.begin(),
                                     drain.begin() + en));
  }
  BOOST_CHECK_EQUAL(gotStr, msg);

  // Active tear-down via SIGTERM → exit 143 per spec.
  ::kill(ch.pid, SIGTERM);
  int status = 0;
  BOOST_REQUIRE(waitForExit(ch.pid, status, std::chrono::seconds(5)));
  BOOST_CHECK(WIFEXITED(status));
  BOOST_CHECK_EQUAL(WEXITSTATUS(status), 143);
  ch.pid = -1; // already reaped
}

// A signal can come while the dial starts its pump: the greeting of the program is out,
// and nothing reads stdin yet. A read of stdin that starts after the end of the pump
// waits for ever, because stdin blocks again. About 1 dial in 30 did that.
BOOST_AUTO_TEST_CASE(ASignalAtTheGreetingEndsTheDial) {
  const std::string path = "/h/" + ownerKey.getPublicKeyHexStr() + "/hello.lua";
  uploadScript(path, "ces.conn.set_listener({ hello = 'hello\\n' })\nces.run()\n");
  const uint64_t pid = launchScript(path);
  BOOST_REQUIRE(pid > 0);
  BOOST_REQUIRE(ces::waitInstanceListening(*server, pid));

  const std::string bin = ces::e2e::findCeshBinary();
  const std::string wallet = ownerWalletInline(ownerKey);
  for (int round = 0; round < 20; ++round) {
    std::vector<std::unique_ptr<DialChild>> dials;
    for (int i = 0; i < 8; ++i) {
      dials.emplace_back(new DialChild(
        spawnCeshDial(bin, wallet, rpcPort, pid, /*verbose=*/false)));
    }
    for (const auto& d : dials) {
      BOOST_REQUIRE_EQUAL(readUntil(d->stdoutR, "hello\n"), "hello\n");
      ::kill(d->pid, SIGTERM);
    }
    for (const auto& d : dials) {
      int status = 0;
      BOOST_REQUIRE(waitForExit(d->pid, status, ces::kTestWaitLimit));
      d->pid = -1;
      BOOST_CHECK(WIFEXITED(status));
      BOOST_CHECK_EQUAL(WEXITSTATUS(status), 143);
    }
  }
}

// While its input is open, a quiet dial sends probes, so neither side drops its
// channel for the idle time. After the end of the input it sends none.
BOOST_AUTO_TEST_CASE(AQuietDialStaysWhileItsInputIsOpen) {
  const std::string path = "/h/" + ownerKey.getPublicKeyHexStr() + "/quiet_dial.lua";
  uploadScript(path, "ces.conn.set_listener({\n"
                     "  on_data = function(conn, data) conn:write(data) end,\n"
                     "})\n"
                     "ces.conn.run()\n");
  const uint64_t pid = launchScript(path);
  BOOST_REQUIRE(ces::waitInstanceListening(*server, pid));
  DialChild ch = spawnCeshDial(ces::e2e::findCeshBinary(), ownerWalletInline(ownerKey),
                               rpcPort, pid, /*verbose=*/false, /*keepAliveMs=*/10);
  std::array<char, 5> got{};
  BOOST_REQUIRE(writeAll(ch.stdinW, "ping\n", 5));
  BOOST_REQUIRE_EQUAL(readUpTo(ch.stdoutR, got.data(), got.size(), ces::kTestWaitLimit), 5u);

  const auto received = [&]() -> uint64_t {
    for (const auto& row : server->_channelMeter()->snapshot())
      if (row.tag == "plex:/ces/lua/1") return row.metrics.bytesReceived;
    return 0;
  };
  // Nobody types, and the bytes of ten probes come.
  const uint64_t quiet = received();
  BOOST_REQUIRE_GT(quiet, 0u);
  BOOST_CHECK(ces::waitUntil([&] { return received() >= quiet + 10 * 44; }));

  ::close(ch.stdinW);
  ch.stdinW = -1;
  uint64_t last = 0;
  auto since = std::chrono::steady_clock::now();
  BOOST_CHECK(ces::waitUntil([&] {
    const auto now = std::chrono::steady_clock::now();
    if (const uint64_t bytes = received(); bytes != last) {
      last = bytes;
      since = now;
    }
    return now - since > std::chrono::milliseconds(100);   // ten pauses
  }));
  ::kill(ch.pid, SIGTERM);
  int status = 0;
  BOOST_REQUIRE(waitForExit(ch.pid, status, std::chrono::seconds(5)));
  ch.pid = -1;
}

// A dial ends with 0 when the program closes the connection. When the server loses
// it, the dial says so and ends with 1, because the output can be half an answer.
BOOST_AUTO_TEST_CASE(ALostDialIsNoCleanEnd) {
  const std::string path = "/h/" + ownerKey.getPublicKeyHexStr() + "/half.lua";
  uploadScript(path, "ces.conn.set_listener({ on_data = function(conn, data)\n"
                     "  conn:write('half\\n')\n"
                     "  if data == 'end\\n' then conn:close() end\n"
                     "end })\n"
                     "ces.conn.run()\n");
  const uint64_t pid = launchScript(path);
  BOOST_REQUIRE(ces::waitInstanceListening(*server, pid));

  for (const bool lost : {false, true}) {
    DialChild ch = spawnCeshDial(ces::e2e::findCeshBinary(), ownerWalletInline(ownerKey),
                                 rpcPort, pid, /*verbose=*/false, /*keepAliveMs=*/10);
    BOOST_REQUIRE(writeAll(ch.stdinW, lost ? "ask\n" : "end\n", 4));
    BOOST_REQUIRE_EQUAL(readLine(ch.stdoutR, ces::kTestWaitLimit), "half");
    // The server forgets the connection and sends nothing, as in a restart. The
    // next probe of the dial finds it out.
    if (lost) {
      const size_t dropped = ces::runSync(server->_rpcTaskIOExecutor(), [&] {
        return server->_rpcRudp()->gc(std::chrono::microseconds(0));
      });
      BOOST_REQUIRE_GT(dropped, 0u);
    }
    if (!lost) {   // the input of a script is at its end
      ::close(ch.stdinW);
      ch.stdinW = -1;
    }

    int status = 0;
    BOOST_REQUIRE(waitForExit(ch.pid, status, ces::kTestWaitLimit));
    ch.pid = -1;
    BOOST_CHECK(WIFEXITED(status));
    BOOST_CHECK_EQUAL(WEXITSTATUS(status), lost ? 1 : 0);
    const std::string said = readUntil(ch.stderrR, "");
    BOOST_CHECK_MESSAGE(
      (said.find("the program did not close the connection") != std::string::npos) == lost,
      "stderr: " << said);
  }
  killScript(pid);
}

// A program that fails closes nothing, so a dial into it ends with 1. A program that
// ends with ces.exit() ends with 0. Both hold in a process of its own and in a worker.
BOOST_AUTO_TEST_CASE(AFailedProgramIsNoCleanEnd) {
  const std::string home = "/h/" + ownerKey.getPublicKeyHexStr() + "/";
  uploadScript(home + "part.lua",
               "ces.conn.set_listener({ on_data = function(conn, data)\n"
               "  conn:write('half\\n')\n"
               "  if data == 'end\\n' then ces.exit() end\n"
               "  error('no more')\n"
               "end })\n"
               "ces.conn.run()\n");
  for (const bool micro : {false, true}) {
    for (const bool fails : {false, true}) {
      uint64_t pid = 0;
      if (micro) {
        pid = startService(home + (fails ? "bad" : "good"), home + "part.lua",
                           ServiceTier::Micro);
      } else {
        pid = launchScript(home + "part.lua");
      }
      BOOST_REQUIRE(ces::waitInstanceListening(*server, pid));
      DialChild ch = spawnCeshDial(ces::e2e::findCeshBinary(), ownerWalletInline(ownerKey),
                                   rpcPort, pid, /*verbose=*/false);
      BOOST_REQUIRE(writeAll(ch.stdinW, fails ? "ask\n" : "end\n", 4));
      BOOST_CHECK_EQUAL(readLine(ch.stdoutR, ces::kTestWaitLimit), "half");
      int status = 0;
      BOOST_REQUIRE(waitForExit(ch.pid, status, ces::kTestWaitLimit));
      ch.pid = -1;
      BOOST_CHECK(WIFEXITED(status));
      BOOST_CHECK_MESSAGE(WEXITSTATUS(status) == (fails ? 1 : 0),
                          "micro " << micro << ", fails " << fails << ": exit "
                                   << WEXITSTATUS(status));
    }
  }
}

// The owner stops a service while somebody is connected. The program did not end by
// itself, also when it had time to save its data, so the dial fails.
BOOST_AUTO_TEST_CASE(AStoppedServiceIsNoCleanEnd) {
  const std::string home = "/h/" + ownerKey.getPublicKeyHexStr() + "/";
  uploadScript(home + "saves.lua",
               "ces.conn.set_listener({ on_data = function(conn) conn:write('here\\n') end })\n"
               "function on_sleep() end\n"
               "ces.conn.run()\n");
  for (const bool micro : {false, true}) {
    const std::string service = home + (micro ? "micro" : "dedicated");
    const uint64_t pid = startService(service, home + "saves.lua",
                                      micro ? ServiceTier::Micro : ServiceTier::Dedicated);
    BOOST_REQUIRE(ces::waitInstanceListening(*server, pid));
    DialChild ch = spawnCeshDial(ces::e2e::findCeshBinary(), ownerWalletInline(ownerKey),
                                 rpcPort, pid, /*verbose=*/false);
    BOOST_REQUIRE(writeAll(ch.stdinW, "x\n", 2));
    BOOST_CHECK_EQUAL(readLine(ch.stdoutR, ces::kTestWaitLimit), "here");
    CesComputeClient cc;
    CES_REQUIRE_OK(cc.connect("localhost", rpcPort, ownerKey));
    bool wasRunning = false;
    CES_CHECK_OK(cc.serviceStop(service, wasRunning));
    BOOST_CHECK(wasRunning);
    int status = 0;
    BOOST_REQUIRE(waitForExit(ch.pid, status, ces::kTestWaitLimit));
    ch.pid = -1;
    BOOST_CHECK_MESSAGE(WIFEXITED(status) && WEXITSTATUS(status) == 1, "micro " << micro);
  }
}

// Parse the HELLO line of `cesh dial --extsign`: "HELLO <keyHex> <challenge>".
bool parseExtHello(const std::string& line, ServerHello& hello) {
  std::istringstream is(line);
  std::string tag, keyHex, challenge;
  if (!(is >> tag >> keyHex >> challenge) || tag != "HELLO") return false;
  if (keyHex.size() != 64) return false;
  minx::stringToHash(hello.serverPubkey, keyHex);
  hello.challenge = std::stoull(challenge);
  return true;
}

// The BIND line that a tunneler writes for `hello`, signed here. `outDigest`
// gets the digest of this bind, which the ATTACH signs.
std::string extBindLine(const KeyPair& key, const ServerHello& hello,
                        BindDigest& outDigest) {
  const std::string name = "/ces/lua/1";
  const uint64_t t = ces::getMicrosSinceEpoch();
  const auto& pk = key.getPublicKeyAsHash();
  auto digest = computeBindRequestDigest(
    std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(name.data()), name.size()),
    t, std::span<const uint8_t>(pk.data(), pk.size()), hello);
  outDigest = digest;
  Signature sig = key.signData(std::span<const uint8_t>(digest.data(), digest.size()));
  return "BIND " + std::to_string(t) + " " + toHex(sig.data(), sig.size()) + "\n";
}

// The ATTACH line for `pid`, signed over the bind digest `bindDigest`.
std::string extAttachLine(const KeyPair& key, uint64_t pid,
                          const BindDigest& bindDigest) {
  ces::Bytes preamble;
  ces::Buffer::put<uint64_t>(preamble, pid);
  Signature sig = signPerOp(key, 0x01,
    std::span<const uint8_t>(preamble.data(), preamble.size()), bindDigest);
  return "ATTACH " + toHex(sig.data(), sig.size()) + "\n";
}

// An echo program for the extsign tests, with a greeting. Returns its pid.
constexpr const char* kExtGreeting = "EXT GREETING\n";
uint64_t launchEchoExt(DialFixture& fx, const std::string& ownerHex) {
  const std::string scriptPath = "/h/" + ownerHex + "/echo_ext.lua";
  const std::string src =
    "ces.conn.set_listener({\n"
    "  hello = 'EXT GREETING\\n',\n"
    "  on_data = function(conn, data) conn:write(data) end,\n"
    "})\n"
    "ces.conn.run()\n";
  fx.uploadScript(scriptPath, src);
  uint64_t instId = fx.launchScript(scriptPath);
  BOOST_REQUIRE(ces::waitInstanceListening(*fx.server, instId));
  return instId;
}

// External-signing dial: the bind + ATTACH signatures are produced HERE (no key
// in cesh) and fed over the stdio control handshake; the server cryptographically
// verifies them. Exercises `cesh dial --extsign` / bindExt / attachSigned /
// buildBindRequestSigned end to end: the key never reaches the tunnel.
BOOST_AUTO_TEST_CASE(ExtSignEchoRoundtrip) {
  const std::string ownerHex = ownerKey.getPublicKeyHexStr();
  uint64_t instId = launchEchoExt(*this, ownerHex);
  BOOST_REQUIRE(instId > 0);

  std::string ceshBin = ces::e2e::findCeshBinary();
  DialChild ch = spawnCeshDialExt(ceshBin, ownerHex, rpcPort, instId);

  // cesh reads the server hello and hands it over first.
  std::string helloLine = readLine(ch.stdoutR, std::chrono::seconds(5));
  ServerHello hello;
  BOOST_REQUIRE_MESSAGE(parseExtHello(helloLine, hello),
                        "expected HELLO, got: " + helloLine);
  BOOST_CHECK(hello.serverPubkey == server->_serverKeyPair().getPublicKeyAsHash());

  // Both signatures need only the hello, so both lines go at once.
  BindDigest d{};
  std::string lines = extBindLine(ownerKey, hello, d);
  lines += extAttachLine(ownerKey, instId, d);
  BOOST_REQUIRE(writeAll(ch.stdinW, lines.data(), lines.size()));

  std::string readyLine = readLine(ch.stdoutR, std::chrono::seconds(5));
  BOOST_REQUIRE_EQUAL(readyLine, "READY");

  // The greeting rode the ATTACH reply: it is the first bytes after READY.
  const std::string greeting = kExtGreeting;
  ces::Bytes first(greeting.size(), 0);
  size_t g = readUpTo(ch.stdoutR, first.data(), first.size(), std::chrono::seconds(3));
  BOOST_CHECK_EQUAL(std::string(first.begin(), first.begin() + g), greeting);

  // Raw byte pipe now — echo round-trip.
  const std::string msg = "ping\n";
  BOOST_REQUIRE(writeAll(ch.stdinW, msg.data(), msg.size()));
  ces::Bytes got(msg.size(), 0);
  size_t n = readUpTo(ch.stdoutR, got.data(), got.size(), std::chrono::seconds(3));
  BOOST_CHECK_EQUAL(std::string(got.begin(), got.begin() + n), msg);

  ::kill(ch.pid, SIGTERM);
  int status = 0;
  BOOST_REQUIRE(waitForExit(ch.pid, status, std::chrono::seconds(5)));
  BOOST_CHECK(WIFEXITED(status));
  BOOST_CHECK_EQUAL(WEXITSTATUS(status), 143);
  ch.pid = -1;
}

// A bind signed for another challenge fails: `ERR bind:` and exit 4.
BOOST_AUTO_TEST_CASE(ExtSignBindForOtherChallengeFails) {
  const std::string ownerHex = ownerKey.getPublicKeyHexStr();
  const uint64_t instId = 1;   // no program: the bind comes before the ATTACH

  DialChild ch = spawnCeshDialExt(ces::e2e::findCeshBinary(), ownerHex, rpcPort, instId);
  std::string helloLine = readLine(ch.stdoutR, std::chrono::seconds(5));
  ServerHello hello;
  BOOST_REQUIRE_MESSAGE(parseExtHello(helloLine, hello),
                        "expected HELLO, got: " + helloLine);
  ServerHello other = hello;
  other.challenge += 1;
  BindDigest d{};
  std::string lines = extBindLine(ownerKey, other, d);
  lines += extAttachLine(ownerKey, instId, d);
  BOOST_REQUIRE(writeAll(ch.stdinW, lines.data(), lines.size()));

  std::string errLine = readLine(ch.stdoutR, std::chrono::seconds(5));
  BOOST_CHECK_MESSAGE(errLine.rfind("ERR bind:", 0) == 0, "got: " + errLine);
  int status = 0;
  BOOST_REQUIRE(waitForExit(ch.pid, status, std::chrono::seconds(5)));
  BOOST_CHECK(WIFEXITED(status));
  BOOST_CHECK_EQUAL(WEXITSTATUS(status), 4);
  ch.pid = -1;
}

// A --server-key of another server: `ERR connect:`, exit 4, and no HELLO line,
// so the tunneler signs nothing.
BOOST_AUTO_TEST_CASE(ExtSignWrongServerKeyFails) {
  const std::string ownerHex = ownerKey.getPublicKeyHexStr();
  const uint64_t instId = 1;   // no program: the hello comes before the ATTACH

  const std::string otherKey = KeyPair().getPublicKeyHexStr();
  DialChild ch = spawnCeshDialExt(ces::e2e::findCeshBinary(), ownerHex, rpcPort,
                                  instId, otherKey);
  std::string line = readLine(ch.stdoutR, std::chrono::seconds(5));
  BOOST_CHECK_MESSAGE(line.rfind("ERR connect:", 0) == 0, "got: " + line);
  int status = 0;
  BOOST_REQUIRE(waitForExit(ch.pid, status, std::chrono::seconds(5)));
  BOOST_CHECK(WIFEXITED(status));
  BOOST_CHECK_EQUAL(WEXITSTATUS(status), 4);
  ch.pid = -1;
}

// dial against a bogus instance id → ATTACH returns INSTANCE_NOT_FOUND
// → cesh exits 2.
// `dial <pid> --line <text>`: one line out, one line back, then the end. No
// stdin stream, and a time limit: a program that does not answer fails the
// dial after --timeout instead of a wait with no end.
BOOST_AUTO_TEST_CASE(LineMode_OneExchange) {
  const std::string ownerHex = ownerKey.getPublicKeyHexStr();
  const std::string echo = "/h/" + ownerHex + "/echo_line.lua";
  uploadScript(echo,
    "ces.conn.set_listener({\n"
    "  on_data = function(conn, data) if data ~= 'mute\\n' then conn:write(data) end end,\n"
    "})\n"
    "ces.conn.run()\n");
  uint64_t pid = launchScript(echo);
  BOOST_REQUIRE(pid > 0);
  BOOST_REQUIRE(ces::waitInstanceListening(*server, pid));
  const std::string cesh = "CESH_WALLET=" + ownerWalletInline(ownerKey) + " timeout -k 3 60 " +
                           ces::e2e::findCeshBinary() + " -l fatal --server localhost --rpc-port " +
                           std::to_string(rpcPort) + " dial ";
  auto r = ces::e2e::runShell(cesh + std::to_string(pid) + " --line ping < /dev/null", 60);
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  BOOST_CHECK_EQUAL(r.out, "ping\n");
  // With no --rpc-port, dial takes the port that the server announces.
  auto a = ces::e2e::runShell("CESH_WALLET=" + ownerWalletInline(ownerKey) + " timeout -k 3 60 " +
                              ces::e2e::findCeshBinary() + " -l fatal --server localhost:" +
                              std::to_string(mainPort) + " dial " + std::to_string(pid) +
                              " --line pong < /dev/null", 60);
  BOOST_CHECK_EQUAL(a.exitCode, 0);
  BOOST_CHECK_EQUAL(a.out, "pong\n");

  // The program does not answer this line.
  r = ces::e2e::runShell(cesh + std::to_string(pid) + " --line mute --timeout 50 < /dev/null", 60);
  BOOST_CHECK_EQUAL(r.exitCode, 1);
  BOOST_CHECK_MESSAGE(r.out.find("Dial failed") != std::string::npos, r.out);
}

BOOST_AUTO_TEST_CASE(AHandlerKeepsAProgram) {
  const std::string ownerHex = ownerKey.getPublicKeyHexStr();
  auto launch = [&](const std::string& name, const std::string& src) {
    const std::string path = "/h/" + ownerHex + "/" + name;
    uploadScript(path, src);
    uint64_t pid = launchScript(path);
    BOOST_REQUIRE(pid > 0);
    return pid;
  };
  // What a dial that sends `in` shows up to `want`, or up to its own end with no `want`.
  auto dial = [&](uint64_t pid, const std::string& in, const std::string& want = "") {
    DialChild ch = spawnCeshDial(ces::e2e::findCeshBinary(), ownerWalletInline(ownerKey),
                                 rpcPort, pid, /*verbose=*/false);
    BOOST_REQUIRE(writeAll(ch.stdinW, in.data(), in.size()));
    const std::string out = readUntil(ch.stdoutR, want);
    ::kill(ch.pid, SIGTERM);
    int status = 0;
    BOOST_REQUIRE(waitForExit(ch.pid, status, std::chrono::seconds(10)));
    ch.pid = -1;
    return out;
  };
  auto shows = [&](uint64_t pid, const std::string& in, const std::string& want) {
    const std::string out = dial(pid, in, want);
    BOOST_CHECK_MESSAGE(out.find(want) != std::string::npos, "no [" << want << "] in [" << out << "]");
  };

  // With no handler, a compile error or a main chunk error ends the program.
  BOOST_CHECK(ces::waitInstanceGone(*server, launch("bad.lua", "local x = 1 // 2\n")));
  BOOST_CHECK(ces::waitInstanceGone(*server, launch("fails.lua", "local t = nil\nt.x = 1\n")));

  // A handler gets a main chunk error, and the loop runs.
  uint64_t pid = launch("caught.lua",
                        "ces.on_error(function(e) ces.conn.set_listener({ hello = 'caught: ' .. e .. '\\n' }) end)\n"
                        "error('boom')\n");
  BOOST_REQUIRE(ces::waitInstanceListening(*server, pid));
  shows(pid, "", "caught: program:2: boom");
  killScript(pid);

  // With no handler, a task error ends the program.
  pid = launch("plain.lua",
               "ces.conn.set_listener({ on_data = function(c, d) error('bad ' .. d) end })\n"
               "ces.run()\n");
  BOOST_REQUIRE(ces::waitInstanceListening(*server, pid));
  dial(pid, "x");
  BOOST_CHECK(ces::waitInstanceGone(*server, pid));

  // A handler gets a task error, and the program goes on.
  pid = launch("task.lua",
    "local conns = {}\n"
    "ces.on_error(function(e) for _, c in pairs(conns) do c:write('caught: ' .. e .. '\\n') end end)\n"
    "ces.conn.set_listener({\n"
    "  on_open = function(c) conns[c.id] = c end,\n"
    "  on_close = function(c) conns[c.id] = nil end,\n"
    "  on_data = function(c, d) if d:find('x') then error('bad ' .. d) end c:write('ok ' .. d .. '\\n') end,\n"
    "})\n"
    "ces.run()\n");
  BOOST_REQUIRE(ces::waitInstanceListening(*server, pid));
  shows(pid, "x", "caught: program:6: bad x");
  shows(pid, "y", "ok y");
  killScript(pid);

  // Out of memory ends the program, also with a handler.
  BOOST_CHECK(ces::waitInstanceGone(*server, launch("bomb.lua",
    "ces.on_error(function(e) ces.conn.set_listener({ hello = 'kept' }) end)\n"
    "_G.big = string.rep('X', 1024 * 1024 * 1024)\n")));
  pid = launch("taskbomb.lua",
    "ces.on_error(function(e) end)\n"
    "ces.conn.set_listener({ on_data = function(c, d) _G.big = string.rep('X', 1024 * 1024 * 1024) end })\n"
    "ces.run()\n");
  BOOST_REQUIRE(ces::waitInstanceListening(*server, pid));
  dial(pid, "x");
  BOOST_CHECK(ces::waitInstanceGone(*server, pid));

  // An error in the handler ends the program after one run of the handler.
  pid = launch("again.lua",
    "local conns = {}\n"
    "ces.on_error(function(e) for _, c in pairs(conns) do c:write('h\\n') end error('again') end)\n"
    "ces.conn.set_listener({\n"
    "  on_open = function(c) conns[c.id] = c end,\n"
    "  on_data = function(c, d) error('bad') end,\n"
    "})\n"
    "ces.run()\n");
  BOOST_REQUIRE(ces::waitInstanceListening(*server, pid));
  std::string out = dial(pid, "x");
  size_t runs = 0;
  for (size_t at = out.find("h\n"); at != std::string::npos; at = out.find("h\n", at + 2)) runs++;
  BOOST_CHECK_MESSAGE(runs == 1, "the handler ran " << runs << " times");
  BOOST_CHECK(ces::waitInstanceGone(*server, pid));
}

// On a terminal, a plain dial sends a line at Enter, and --raw sends each key
// at once, with no echo and Enter as "\r". The terminal comes back as it was.
BOOST_AUTO_TEST_CASE(RawSendsEachKeyAtOnce) {
  const std::string path = "/h/" + ownerKey.getPublicKeyHexStr() + "/keys.lua";
  uploadScript(path, "ces.conn.set_listener({ hello = 'ready\\n',\n"
                     "  on_data = function(c, d) c:write('got [' .. d .. ']\\n') end })\nces.run()\n");
  uint64_t pid = launchScript(path);
  BOOST_REQUIRE(ces::waitInstanceListening(*server, pid));
  const std::string cesh = ces::e2e::findCeshBinary();
  const std::string wallet = ownerWalletInline(ownerKey);
  const std::string port = std::to_string(rpcPort), id = std::to_string(pid);

  struct Dial { pid_t pid; int master; int slave; };
  auto dial = [&](bool raw) {
    int master = -1, slave = -1;
    BOOST_REQUIRE_EQUAL(::openpty(&master, &slave, nullptr, nullptr, nullptr), 0);
    pid_t child = ::fork();
    BOOST_REQUIRE(child >= 0);
    if (child == 0) {
      ::setsid();
      ::ioctl(slave, TIOCSCTTY, 0);
      ::dup2(slave, 0); ::dup2(slave, 1); ::dup2(slave, 2);
      ::close(master);
      if (slave > 2) ::close(slave);
      ::setenv("CESH_WALLET", wallet.c_str(), 1);
      std::vector<const char*> argv{"cesh", "-l", "fatal", "--server", "localhost", "--rpc-port",
                                    port.c_str(), "dial", id.c_str()};
      if (raw) argv.push_back("--raw");
      argv.push_back(nullptr);
      ::execv(cesh.c_str(), const_cast<char* const*>(argv.data()));
      ::_exit(127);
    }
    return Dial{child, master, slave};
  };
  auto lflag = [](int fd) { termios t{}; ::tcgetattr(fd, &t); return t.c_lflag; };
  auto end = [](Dial& d) {
    BOOST_REQUIRE_EQUAL(::write(d.master, "\x03", 1), 1);     // Ctrl+C
    int st = 0;
    ::waitpid(d.pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
  };

  Dial raw = dial(true);
  BOOST_REQUIRE(readUntil(raw.master, "ready\r\n").find("ready\r\n") != std::string::npos);
  waitUntil([&] { return !(lflag(raw.slave) & ICANON); });
  BOOST_CHECK_EQUAL(lflag(raw.slave) & (ICANON | ECHO), 0u);
  BOOST_REQUIRE_EQUAL(::write(raw.master, "q", 1), 1);
  BOOST_CHECK_EQUAL(readUntil(raw.master, "]\r\n"), "got [q]\r\n");     // at once, with no echo
  BOOST_REQUIRE_EQUAL(::write(raw.master, "\r", 1), 1);
  BOOST_CHECK_EQUAL(readUntil(raw.master, "]\r\n"), "got [\r]\r\n");
  BOOST_CHECK_EQUAL(end(raw), 130);
  BOOST_CHECK_EQUAL(lflag(raw.slave) & (ICANON | ECHO), static_cast<tcflag_t>(ICANON | ECHO));
  ::close(raw.master);
  ::close(raw.slave);

  Dial line = dial(false);
  BOOST_REQUIRE(readUntil(line.master, "ready\r\n").find("ready\r\n") != std::string::npos);
  BOOST_REQUIRE_EQUAL(::write(line.master, "q", 1), 1);
  BOOST_REQUIRE_EQUAL(readUntil(line.master, "q"), "q");           // the echo
  BOOST_REQUIRE_EQUAL(::write(line.master, "\r", 1), 1);
  // The echo of Enter, and one answer to the whole line: the key did not go before Enter.
  BOOST_CHECK_EQUAL(readUntil(line.master, "]\r\n"), "\r\ngot [q\r\n]\r\n");
  BOOST_CHECK_EQUAL(end(line), 130);
  ::close(line.master);
  ::close(line.slave);
  killScript(pid);
}

BOOST_AUTO_TEST_CASE(UnknownInstanceExits2) {
  std::string ceshBin = ces::e2e::findCeshBinary();
  DialChild ch = spawnCeshDial(
    ceshBin, ownerWalletInline(ownerKey), rpcPort,
    /*bogus*/ 99999ULL, /*verbose=*/false);

  // Drain stderr so the pipe doesn't fill — we don't assert content.
  std::array<uint8_t, 4096> drain{};
  size_t en = readUpTo(ch.stderrR, drain.data(), drain.size(),
                       std::chrono::seconds(3));

  int status = 0;
  BOOST_REQUIRE(waitForExit(ch.pid, status, std::chrono::seconds(5)));
  if (!WIFEXITED(status) || WEXITSTATUS(status) != 2) {
    BOOST_TEST_MESSAGE("cesh stderr: "
                       + std::string(drain.begin(),
                                     drain.begin() + en));
  }
  BOOST_CHECK(WIFEXITED(status));
  BOOST_CHECK_EQUAL(WEXITSTATUS(status), 2);
  ch.pid = -1;
}

// --server-key pins the server of a dial with a wallet, as it does with
// --extsign. A wrong key, or text that is not a key, reaches no program.
BOOST_AUTO_TEST_CASE(ServerKeyPinsAWalletDial) {
  const std::string path = "/h/" + ownerKey.getPublicKeyHexStr() + "/echo_pin.lua";
  uploadScript(path,
    "ces.conn.set_listener({\n"
    "  on_data = function(conn, data) conn:write(data) end,\n"
    "})\n"
    "ces.conn.run()\n");
  uint64_t pid = launchScript(path);
  BOOST_REQUIRE(pid > 0);
  BOOST_REQUIRE(ces::waitInstanceListening(*server, pid));

  auto dial = [&](const std::string& key) {
    return ces::e2e::runShell(
      "CESH_WALLET=" + ownerWalletInline(ownerKey) + " timeout -k 3 60 " +
      ces::e2e::findCeshBinary() + " -l fatal --server localhost --rpc-port " +
      std::to_string(rpcPort) + " --server-key " + key + " dial " + std::to_string(pid) +
      " --line ping < /dev/null", 60);
  };
  auto right = dial(server->_serverKeyPair().getPublicKeyHexStr());
  BOOST_CHECK_EQUAL(right.exitCode, 0);
  BOOST_CHECK_EQUAL(right.out, "ping\n");

  auto wrong = dial(KeyPair().getPublicKeyHexStr());
  BOOST_CHECK_EQUAL(wrong.exitCode, 1);
  BOOST_CHECK_MESSAGE(wrong.out.find("connect:") != std::string::npos, wrong.out);

  BOOST_CHECK_EQUAL(dial("nothex").exitCode, 1);
  killScript(pid);
}

// A terminal that reads slowly gets all of a large output, and gets its
// blocking mode back at the end.
BOOST_AUTO_TEST_CASE(ASlowTerminalGetsAllTheOutput) {
  const std::string path = "/h/" + ownerKey.getPublicKeyHexStr() + "/burst.lua";
  uploadScript(path,
    "ces.conn.set_listener({ hello = 'ready\\n', on_data = function(c, d)\n"
    "  for i = 1, 200 do c:write(string.rep('x', 999) .. '\\n') end\n"
    "  c:write('end\\n') end })\nces.run()\n");
  uint64_t pid = launchScript(path);
  BOOST_REQUIRE(ces::waitInstanceListening(*server, pid));
  const std::string cesh = ces::e2e::findCeshBinary();
  const std::string wallet = ownerWalletInline(ownerKey);
  const std::string port = std::to_string(rpcPort), id = std::to_string(pid);

  int master = -1, slave = -1;
  BOOST_REQUIRE_EQUAL(::openpty(&master, &slave, nullptr, nullptr, nullptr), 0);
  pid_t child = ::fork();
  BOOST_REQUIRE(child >= 0);
  if (child == 0) {
    ::setsid();
    ::ioctl(slave, TIOCSCTTY, 0);
    ::dup2(slave, 0); ::dup2(slave, 1); ::dup2(slave, 2);
    ::close(master);
    if (slave > 2) ::close(slave);
    ::setenv("CESH_WALLET", wallet.c_str(), 1);
    ::execl(cesh.c_str(), "cesh", "-l", "fatal", "--server", "localhost", "--rpc-port",
            port.c_str(), "dial", id.c_str(), static_cast<char*>(nullptr));
    ::_exit(127);
  }
  BOOST_REQUIRE(readUntil(master, "ready\r\n").find("ready\r\n") != std::string::npos);
  BOOST_REQUIRE_EQUAL(::write(master, "go\r", 3), 3);
  // Read nothing until the terminal is full: it has no room for some looks in a row.
  // The kernel can make room and not wake the writer that waits for it. tcflow does.
  int full = 0;
  BOOST_REQUIRE(ces::waitUntil([&] {
    pollfd p{slave, POLLOUT, 0};
    full = ::poll(&p, 1, 0) == 0 ? full + 1 : 0;
    if (full == 0) {
      ::tcflow(slave, TCOOFF);
      ::tcflow(slave, TCOON);
    }
    return full == 5;
  }));
  const std::string got = readUntil(master, "end\r\n");
  BOOST_CHECK_EQUAL(std::count(got.begin(), got.end(), 'x'), 200 * 999);

  // The dial is still there, and Ctrl+C ends it.
  BOOST_REQUIRE_EQUAL(::write(master, "\x03", 1), 1);
  int st = 0;
  BOOST_REQUIRE(waitForExit(child, st, std::chrono::seconds(10)));
  BOOST_CHECK(WIFEXITED(st));
  BOOST_CHECK_EQUAL(WEXITSTATUS(st), 130);
  BOOST_CHECK_EQUAL(::fcntl(slave, F_GETFL) & O_NONBLOCK, 0);
  ::close(master);
  ::close(slave);
  killScript(pid);
}

// The end of a dial reaches the server at once: no channel waits for the
// idle timeout.
BOOST_AUTO_TEST_CASE(TheEndOfADialFreesItsChannel) {
  const std::string path = "/h/" + ownerKey.getPublicKeyHexStr() + "/echo_end.lua";
  uploadScript(path,
    "ces.conn.set_listener({\n"
    "  on_data = function(conn, data) conn:write(data) end,\n"
    "})\n"
    "ces.conn.run()\n");
  uint64_t pid = launchScript(path);
  BOOST_REQUIRE(ces::waitInstanceListening(*server, pid));
  auto free = [&] {
    return ces::runSync(server->_rpcTaskIOExecutor(),
                        [&] { return server->_rpcRudp()->peerCount() == 0; });
  };
  BOOST_REQUIRE(ces::waitUntil(free));

  const std::string one =
    "CESH_WALLET=" + ownerWalletInline(ownerKey) + " " + ces::e2e::findCeshBinary() +
    " -l fatal --server localhost --rpc-port " + std::to_string(rpcPort) + " dial " +
    std::to_string(pid) + " --line x < /dev/null > /dev/null";
  // Ten at a time. Each one has a port of its own.
  auto r = ces::e2e::runShell(
    "for n in 1 2 3; do p=; for i in $(seq 10); do " + one + " & p=\"$p $!\"; done; "
    "for i in $p; do wait $i || exit 1; done; done", 120);
  BOOST_REQUIRE_EQUAL(r.exitCode, 0);
  BOOST_CHECK(ces::waitUntil(free, std::chrono::seconds(3)));
  killScript(pid);
}

// A dial is a client with one connection. The web gateway runs one for each open
// WebSocket, so it must not take the buffers of a server.
BOOST_AUTO_TEST_CASE(ADialTakesLittleMemory, *boost::unit_test::precondition(noAddressSanitizer)) {
  const std::string path = "/h/" + ownerKey.getPublicKeyHexStr() + "/echo_rss.lua";
  uploadScript(path,
    "ces.conn.set_listener({\n"
    "  on_data = function(conn, data) conn:write(data) end,\n"
    "})\n"
    "ces.conn.run()\n");
  const uint64_t pid = launchScript(path);
  BOOST_REQUIRE(ces::waitInstanceListening(*server, pid));
  DialChild ch = spawnCeshDial(ces::e2e::findCeshBinary(), ownerWalletInline(ownerKey),
                               rpcPort, pid, /*verbose=*/false);
  BOOST_REQUIRE(writeAll(ch.stdinW, "x\n", 2));
  BOOST_REQUIRE_EQUAL(readLine(ch.stdoutR, std::chrono::seconds(10)), "x");

  // The memory that the process wrote itself, without the pages of the binary.
  std::ifstream status("/proc/" + std::to_string(ch.pid) + "/status");
  std::string word;
  long kb = 0;
  while (status >> word)
    if (word == "RssAnon:") { status >> kb; break; }
  BOOST_REQUIRE_GT(kb, 0);
  BOOST_CHECK_LT(kb, 24 * 1024);

  ::kill(ch.pid, SIGTERM);
  int code = 0;
  BOOST_REQUIRE(waitForExit(ch.pid, code, std::chrono::seconds(5)));
  ch.pid = -1;
  killScript(pid);
}

// A signal ends a dial also while it connects, and in the normal way, so that it
// closes its channel. This server never answers.
BOOST_AUTO_TEST_CASE(ASignalEndsADialThatConnects) {
  boost::asio::io_context io;
  boost::asio::ip::udp::socket silent(
    io, boost::asio::ip::udp::endpoint(boost::asio::ip::address_v6::any(), 0));
  DialChild ch = spawnCeshDial(ces::e2e::findCeshBinary(), ownerWalletInline(ownerKey),
                               silent.local_endpoint().port(), 1, /*verbose=*/false);
  // The first packet says that the dial runs, with its signal handler.
  pollfd p{silent.native_handle(), POLLIN, 0};
  BOOST_REQUIRE_EQUAL(::poll(&p, 1, 10'000), 1);

  ::kill(ch.pid, SIGTERM);
  int status = 0;
  BOOST_REQUIRE_MESSAGE(waitForExit(ch.pid, status, std::chrono::seconds(4)),
                        "the dial forgot the signal");
  ch.pid = -1;
  BOOST_CHECK(WIFEXITED(status));
}

// A dial ends its channel at the server when its output has no reader any more
// (`| head`) and when its terminal closes (SIGHUP).
BOOST_AUTO_TEST_CASE(ALostReaderOrTerminalEndsTheChannel) {
  const std::string path = "/h/" + ownerKey.getPublicKeyHexStr() + "/ticks.lua";
  uploadScript(path,
    "local conns = {}\n"
    "ces.conn.set_listener({ hello = 'ready\\n',\n"
    "  on_open = function(c) conns[c.id] = c end,\n"
    "  on_close = function(c) conns[c.id] = nil end })\n"
    "ces.every(10, function() for _, c in pairs(conns) do c:write('tick\\n') end end)\n"
    "ces.run()\n");
  const uint64_t pid = launchScript(path);
  BOOST_REQUIRE(ces::waitInstanceListening(*server, pid));
  auto peers = [&] {
    return ces::runSync(server->_rpcTaskIOExecutor(),
                        [&] { return server->_rpcRudp()->peerCount(); });
  };
  BOOST_REQUIRE(ces::waitUntil([&] { return peers() == 0; }));

  for (const bool readerGoes : {true, false}) {
    // The child must start with the default actions, however this test runs.
    auto oldPipe = ::signal(SIGPIPE, SIG_DFL);
    auto oldHup = ::signal(SIGHUP, SIG_DFL);
    DialChild ch = spawnCeshDial(ces::e2e::findCeshBinary(), ownerWalletInline(ownerKey),
                                 rpcPort, pid, /*verbose=*/false);
    ::signal(SIGPIPE, oldPipe);
    ::signal(SIGHUP, oldHup);
    // "ready" comes with the ATTACH reply. The first "tick" comes through the
    // pump, so the pump and its signal handler run after that.
    BOOST_REQUIRE_EQUAL(readLine(ch.stdoutR, std::chrono::seconds(10)), "ready");
    BOOST_REQUIRE_EQUAL(readLine(ch.stdoutR, std::chrono::seconds(10)), "tick");
    BOOST_CHECK_EQUAL(peers(), 1u);

    if (readerGoes) {
      ::close(ch.stdoutR);
      ch.stdoutR = -1;
    } else {
      ::kill(ch.pid, SIGHUP);
    }
    int status = 0;
    BOOST_REQUIRE(waitForExit(ch.pid, status, std::chrono::seconds(5)));
    ch.pid = -1;
    BOOST_CHECK(WIFEXITED(status));
    BOOST_CHECK_EQUAL(WEXITSTATUS(status), readerGoes ? 1 : 129);
    BOOST_CHECK(ces::waitUntil([&] { return peers() == 0; }, std::chrono::seconds(3)));
  }
  killScript(pid);
}

// The reply of `--line` can take longer than the idle time of a channel, so a dial that
// waits for it sends probes too.
BOOST_AUTO_TEST_CASE(ADialThatWaitsForItsLineSendsProbes) {
  const std::string path = "/h/" + ownerKey.getPublicKeyHexStr() + "/slow_line.lua";
  uploadScript(path, "local asked\n"
                     "ces.conn.set_listener({\n"
                     "  on_data = function(conn, data)\n"
                     "    if data == 'go\\n' then asked:write('done\\n') else asked = conn end\n"
                     "  end,\n"
                     "})\n"
                     "ces.conn.run()\n");
  const uint64_t pid = launchScript(path);
  BOOST_REQUIRE(ces::waitInstanceListening(*server, pid));
  const auto dial = [&](const std::string& args) {
    return ces::e2e::runShell(
      "CESH_WALLET=" + ownerWalletInline(ownerKey) + " " + ces::e2e::findCeshBinary() +
      " -l fatal --server localhost --rpc-port " + std::to_string(rpcPort) + " dial " +
      std::to_string(pid) + " " + args + " < /dev/null", 60);
  };
  auto slow = std::async(std::launch::async, [&] {
    return dial("--line ask --timeout 60000 --test-keepalive-ms 10");
  });
  // The bind, the ATTACH and the line take less than 1 KB. The rest is probes.
  BOOST_CHECK(ces::waitUntil([&] {
    for (const auto& row : server->_channelMeter()->snapshot())
      if (row.tag == "plex:/ces/lua/1") return row.metrics.bytesReceived >= 3000;
    return false;
  }));
  dial("--line go --timeout 50");   // the program answers the first dial
  BOOST_CHECK_EQUAL(slow.get().out, "done\n");
}

// A signal also ends a dial that waits for the reply to its line.
BOOST_AUTO_TEST_CASE(ASignalEndsADialThatWaitsForItsLine) {
  const std::string path = "/h/" + ownerKey.getPublicKeyHexStr() + "/waits.lua";
  uploadScript(path,
    "local waits = 0\n"
    "ces.conn.set_listener({ on_data = function(c, d)\n"
    "  if d == 'count\\n' then c:write(waits .. '\\n') else waits = waits + 1 end\n"
    "end })\n"
    "ces.run()\n");
  const uint64_t pid = launchScript(path);
  BOOST_REQUIRE(ces::waitInstanceListening(*server, pid));
  DialChild ch = spawnCeshDial(ces::e2e::findCeshBinary(), ownerWalletInline(ownerKey), rpcPort,
                               pid, /*verbose=*/false, /*keepAliveMs=*/0,
                               {"--line", "wait", "--timeout", "600000"});
  // The program has the line, so the dial waits for the reply now.
  BOOST_REQUIRE(ces::waitUntil([&] {
    return ces::e2e::runShell(
      "CESH_WALLET=" + ownerWalletInline(ownerKey) + " " + ces::e2e::findCeshBinary() +
      " -l fatal --server localhost --rpc-port " + std::to_string(rpcPort) + " dial " +
      std::to_string(pid) + " --line count < /dev/null", 60).out == "1\n";
  }));

  ::kill(ch.pid, SIGTERM);
  int status = 0;
  BOOST_REQUIRE_MESSAGE(waitForExit(ch.pid, status, std::chrono::seconds(5)),
                        "the dial forgot the signal");
  ch.pid = -1;
  BOOST_CHECK(WIFEXITED(status));
  killScript(pid);
}

BOOST_AUTO_TEST_SUITE_END()
