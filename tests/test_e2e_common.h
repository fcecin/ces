#pragma once

/**
 * Shared infrastructure for E2E tests that shell out to cesh/ces binaries.
 *
 * Provides:
 *   - RunResult / runShell() — popen wrapper
 *   - ChildProcess — a command that runs while the test goes on
 *   - findCeshBinary() / findCesBinary() — locate binaries relative to test
 *   - makeUniqueTempDir() — temp directory creation
 *   - assertContains() / assertNotContains() — output matchers
 *   - ceshCmd() / ceshProxyCmd() — env-wrapped command builders
 *   - LyingRelay — somebody on the network path between cesh and a server
 *   - E2EServerFixture — base class that starts an in-process server,
 *     locates cesh (absolute path), creates a tempDir, and funds a key.
 *     Every cesh invocation via cmd() runs with cwd = tempDir so stray
 *     files (like .scan files) get cleaned up with the tempDir.
 */

#include "test_common.h"

#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include <array>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <string>

namespace ces::e2e {

struct RunResult {
  int exitCode;
  std::string out; // combined stdout+stderr
};

/// Run a shell command via /bin/sh -c, bounded by `timeoutSecs` so a wedged
/// child (e.g. a cesh query with no client-side timeout) FAILS the test at the
/// deadline instead of hanging forever — exit 124, then fixture teardown runs.
inline RunResult runShell(const std::string& cmd, int timeoutSecs = 300) {
  // `timeout` around an inner `sh -c` keeps env-prefixes / pipes in `cmd`
  // working; SIGTERM at the deadline, SIGKILL 5 s later to reap a stuck tree.
  std::string quoted;
  quoted.reserve(cmd.size() + 16);
  for (char c : cmd) {
    if (c == '\'') quoted += "'\\''";
    else quoted += c;
  }
  std::string full = "timeout --kill-after=5 " + std::to_string(timeoutSecs) +
                     " /bin/sh -c '" + quoted + "' 2>&1";
  FILE* fp = popen(full.c_str(), "r");
  if (!fp)
    throw std::runtime_error("popen failed");

  std::string output;
  char buf[4096];
  while (fgets(buf, sizeof(buf), fp))
    output += buf;

  int status = pclose(fp);
  int code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
  return {code, output};
}

/// A shell command that runs while the test goes on. Its output goes to the
/// file `log`. It ends with SIGTERM at the latest when the object goes.
class ChildProcess {
public:
  ChildProcess(const std::string& command, const std::string& log) : log_(log) {
    { std::ofstream(log_, std::ios::trunc); }   // the lines of an earlier one go
    const std::string line = "exec " + command + " > " + log_ + " 2>&1";
    const char* argv[] = {"sh", "-c", line.c_str(), nullptr};
    const int rc = ::posix_spawn(&pid_, "/bin/sh", nullptr, nullptr,
                                 const_cast<char* const*>(argv), environ);
    BOOST_REQUIRE_EQUAL(rc, 0);
  }
  ~ChildProcess() {
    if (stop()) return;
    ::kill(pid_, SIGKILL);
    ::waitpid(pid_, nullptr, 0);
  }
  ChildProcess(const ChildProcess&) = delete;
  ChildProcess& operator=(const ChildProcess&) = delete;

  std::string output() const {
    std::ifstream in(log_);
    return std::string(std::istreambuf_iterator<char>(in), {});
  }

  bool ended() {
    if (pid_ > 0 && ::waitpid(pid_, nullptr, WNOHANG) == pid_) pid_ = -1;
    return pid_ <= 0;
  }

  pid_t pid() const { return pid_; }

  /// Send `signal`, and wait until it ended.
  bool stop(int signal = SIGTERM) {
    if (!ended()) ::kill(pid_, signal);
    return waitUntil([&] { return ended(); });
  }

private:
  std::string log_;
  pid_t pid_ = -1;
};

/// Run a command and dump output to stderr if it fails (for debugging).
inline RunResult runExpect(const std::string& cmd, int expectedExit = 0) {
  auto r = runShell(cmd);
  if (r.exitCode != expectedExit) {
    std::cerr << "--- SHELL OUTPUT (exit=" << r.exitCode << ") ---\n"
              << r.out
              << "--- END SHELL OUTPUT ---\n";
  }
  return r;
}

/// Check that output contains a substring.
inline void assertContains(const std::string& output,
                           const std::string& needle,
                           const std::string& context = "") {
  BOOST_CHECK_MESSAGE(output.find(needle) != std::string::npos,
                      "Expected output to contain \"" + needle + "\"" +
                        (context.empty() ? "" : " [" + context + "]") +
                        "\nActual output:\n" + output);
}

/// Check that output does NOT contain a substring.
inline void assertNotContains(const std::string& output,
                              const std::string& needle,
                              const std::string& context = "") {
  BOOST_CHECK_MESSAGE(output.find(needle) == std::string::npos,
                      "Expected output NOT to contain \"" + needle + "\"" +
                        (context.empty() ? "" : " [" + context + "]") +
                        "\nActual output:\n" + output);
}

/// Locate a binary in the build directory, relative to the test binary path.
/// Returns the absolute path (so it survives a cwd change).
inline std::string findBinary(const std::string& name) {
  std::string self =
    boost::unit_test::framework::master_test_suite().argv[0];
  fs::path selfPath(self);
  fs::path buildDir = selfPath.parent_path().parent_path(); // up from tests/
  fs::path candidate = buildDir / name;
  if (!fs::exists(candidate))
    candidate = name;
  boost::system::error_code ec;
  fs::path absPath = fs::absolute(candidate, ec);
  BOOST_REQUIRE_MESSAGE(fs::exists(absPath),
                        name + " binary not found at " + absPath.string());
  return absPath.string();
}

inline std::string findCeshBinary() { return findBinary("cesh"); }
inline std::string findCesBinary()  { return findBinary("ces"); }

/// Build the cesh command prefix with CESH_WALLET + CESH_SERVER env vars.
inline std::string ceshCmd(uint16_t port, const std::string& walletEnv,
                           const std::string& ceshBin,
                           int timeoutSecs = 120,
                           const std::string& logLevel = "fatal") {
  return "CESH_WALLET=\"" + walletEnv + "\" CESH_SERVER=localhost:" +
         std::to_string(port) + " timeout -k 3 " +
         std::to_string(timeoutSecs) + " " + ceshBin + " -l " + logLevel;
}

/// Build the cesh command prefix with CESH_WALLET + CESH_PROXY env vars.
inline std::string ceshProxyCmd(uint16_t proxyPort,
                                const std::string& walletEnv,
                                const std::string& ceshBin,
                                const std::string& logLevel = "fatal") {
  return "CESH_WALLET=\"" + walletEnv + "\" CESH_PROXY=localhost:" +
         std::to_string(proxyPort) + " timeout -k 3 30 " + ceshBin +
         " -l " + logLevel;
}

/// Somebody on the network path to a server. It answers each free question for the key
/// of a name with the key `liar`, and passes all other packets on.
struct LyingRelay {
  using Endpoint = boost::asio::ip::udp::endpoint;
  boost::asio::io_context io;
  boost::asio::ip::udp::socket sock{io, boost::asio::ip::udp::v6()};
  const Endpoint server;
  const minx::Hash liar;
  uint16_t port = 0;
  Endpoint from, client;
  std::array<char, 2048> buf{};
  std::thread thread;

  LyingRelay(uint16_t serverPort, const minx::Hash& liarKey)
      : server(testServerEp(serverPort)), liar(liarKey) {
    sock.set_option(boost::asio::ip::v6_only(false));   // localhost can be 127.0.0.1
    sock.bind(Endpoint(boost::asio::ip::address_v6::any(), 0));
    port = sock.local_endpoint().port();
    receive();
    thread = std::thread([this] { io.run(); });
  }
  ~LyingRelay() {
    io.stop();
    thread.join();
  }

  void receive() {
    sock.async_receive_from(boost::asio::buffer(buf), from,
      [this](const boost::system::error_code& ec, size_t n) {
        if (!ec) pass(std::string(buf.data(), n));
        receive();
      });
  }
  void pass(const std::string& packet) {
    if (from == server) return send(packet, client);
    client = from;
    // A MINX message: [type][version][u64 gpassword][u64 spassword][CES operation].
    constexpr size_t kHead = 18;
    if (packet.size() <= kHead ||
        static_cast<uint8_t>(packet[0]) != minx::MINX_MESSAGE ||
        static_cast<uint8_t>(packet[kHead]) != CES_QUERY_KEYNAME_BY_NAME)
      return send(packet, server);
    CesQueryKeyNameByName question;
    question.fromBytes(minx::Bytes(packet.begin() + kHead, packet.end()));
    CesQueryKeyNameByNameResult lie;
    lie.name = question.name;
    lie.found = 1;
    lie.key = liar;
    const minx::Bytes body = lie.toBytes();
    // The two passwords change places, so the client gets back the ticket that it had.
    send(packet.substr(0, 2) + packet.substr(10, 8) + packet.substr(2, 8) +
           std::string(body.begin(), body.end()),
         client);
  }
  void send(const std::string& packet, const Endpoint& to) {
    boost::system::error_code ec;
    sock.send_to(boost::asio::buffer(packet), to, 0, ec);
  }
};

/// Base fixture: starts an in-process CesServer, creates a tempDir,
/// locates the cesh binary (absolute path), funds a primary key.
///
/// Subclasses can override the temp dir prefix or add extra setup.
/// Every cesh command built via cmd()/cmdW() runs with cwd = tempDir,
/// so stray files (like .scan files) land in the tempdir and get
/// cleaned up by the destructor.
struct E2EServerFixture {
  std::unique_ptr<CesServer> server;
  fs::path tempDir;
  uint16_t serverPort = 0;
  std::string ceshBin;

  KeyPair fundedKey;
  std::string fundedWalletHex;

  KeyPair secondKey;
  std::string secondWalletHex;

  explicit E2EServerFixture(const std::string& tempPrefix = "cesh_e2e") {
    blog::init();
    blog::set_level(blog::fatal);

    tempDir = makeUniqueTempDir(tempPrefix);

    minx::Hash serverPriv;
    serverPriv.fill(0xEE);

    CesConfig cfg =
      makeTestConfig(tempDir, serverPriv, std::numeric_limits<uint64_t>::max());
    server = std::make_unique<CesServer>(cfg);
    serverPort = server->start(0);
    BOOST_REQUIRE_MESSAGE(serverPort > 0, "Server bind failed");

    ceshBin = findCeshBinary();

    fundedWalletHex = "00" + fundedKey.getPrivateKeyHexStr();
    server->_brr(fundedKey.getPublicKeyAsHash(), 10'000'000'000);

    secondWalletHex = "00" + secondKey.getPrivateKeyHexStr();

    server->_drainLogic();
  }

  ~E2EServerFixture() {
    if (server)
      server->stop();
    boost::system::error_code ec;
    fs::remove_all(tempDir, ec);
  }

  /// Prepend `cd tempDir && ` to any command so cesh runs with
  /// the temp dir as its cwd.
  std::string inTempDir(const std::string& c) const {
    return "cd " + tempDir.string() + " && " + c;
  }

  /// Shorthand: build a command with the funded wallet, run in tempDir.
  std::string cmd(const std::string& args) const {
    return inTempDir(ceshCmd(serverPort, fundedWalletHex, ceshBin) +
                     " " + args);
  }

  /// Build a command with a specific wallet, run in tempDir.
  std::string cmdW(const std::string& wallet, const std::string& args) const {
    return inTempDir(ceshCmd(serverPort, wallet, ceshBin) + " " + args);
  }

  /// A freshly generated key with cached wallet/pub hex strings.
  /// Useful for tests that need an isolated account.
  struct FreshKey {
    KeyPair kp;
    std::string walletHex;
    std::string pubHex;
    FreshKey() : walletHex("00" + kp.getPrivateKeyHexStr()),
                 pubHex(kp.getPublicKeyHexStr()) {}
  };

  /// Create a fresh key and fund it with the given amount.
  FreshKey makeFunded(int64_t amount = 1'000'000'000) {
    FreshKey fk;
    server->_brr(fk.kp.getPublicKeyAsHash(), amount);
    server->_drainLogic();
    return fk;
  }

  /// Create a fresh key with no funding.
  FreshKey makeUnfunded() { return FreshKey(); }

  // A key whose requests get no answer: another key has the account of its first
  // 8 bytes.
  FreshKey makeUnanswered() {
    FreshKey k;
    minx::Hash other = k.kp.getPublicKeyAsHash();
    other[31] ^= 1;
    server->_brr(other, 1'000'000'000);
    server->_drainLogic();
    return k;
  }

  /// Ensure the server's PoW engine is initialized (for tests that mine).
  void ensurePoWEngine() {
    if (!server->isPoWEngineReady()) {
      server->createPoWEngine(false);
      BOOST_REQUIRE(waitUntil([&] { return server->isPoWEngineReady(); }));
    }
  }
};

} // namespace ces::e2e
