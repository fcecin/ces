// Cross-platform tests for cesh and the portable client subset of ceslib.
// Built into both `cestests` (Linux full stack) and `ceshtests` (Windows,
// macOS, BSD/Unix, and Linux client-only builds).

#include "cesh_run.h"
#include "chat/chat.h"
#include "chat/socket.h"
#include "platform.h"
#include "test_portable_tmp.h"

#include <ces/autoexec.h>
#include <ces/keys.h>
#include <ces/ramfilestore.h>
#include <ces/util/fileperm.h>
#include <ces/util/wallet.h>

#include <minx/minx.h>

#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/test/unit_test.hpp>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace sfs = std::filesystem;
using ces::test_util::TempDirGuard;

BOOST_AUTO_TEST_SUITE(CeshPortableTests)

namespace {
// A server that answers the free hello, and nothing else.
struct HelloServer : minx::MinxListener {
  ces::KeyPair kp;
  boost::asio::io_context netIO, taskIO;
  boost::asio::executor_work_guard<boost::asio::io_context::executor_type>
    netWork{netIO.get_executor()}, taskWork{taskIO.get_executor()};
  std::unique_ptr<minx::Minx> minx;
  std::thread netTh, taskTh;
  uint16_t port = 0;

  HelloServer() {
    minx = std::make_unique<minx::Minx>(
      this, minx::MinxConfig{.instanceName = "hello",
                             .spamThreshold = minx::MinxConfig::MAX_SPAM_THRESHOLD,
                             .trustLoopback = true});
    port = minx->openSocket(minx::SockAddr(boost::asio::ip::address_v6::any(), 0),
                            netIO, taskIO);
    netTh = std::thread([this] { netIO.run(); });
    taskTh = std::thread([this] { taskIO.run(); });
  }
  ~HelloServer() {
    minx->closeSocket();
    netWork.reset();
    taskWork.reset();
    netIO.stop();
    taskIO.stop();
    netTh.join();
    taskTh.join();
  }
  void incomingGetInfo(const minx::SockAddr& addr, const minx::MinxGetInfo& msg) override {
    minx::Bytes data(8);
    minx->sendInfo(addr, minx::MinxInfo{msg.version, minx->generatePassword(), msg.gpassword, 1,
                                        kp.getPublicKeyAsHash(), std::move(data)});
  }
};
} // namespace

// A command that opens a socket writes no log to stdout: a program that reads
// `cesh -q`, and cesh chat, take stdout as data.
BOOST_AUTO_TEST_CASE(Cesh_AQuietCommandLogsNothingOnStdout) {
  HelloServer hello;
  CeshResult r = ceshCapture(
    {"-q", "--server", "localhost:" + std::to_string(hello.port), "ping"});
  BOOST_CHECK_EQUAL(r.code, 0);
  BOOST_CHECK_MESSAGE(!r.out.empty() && r.out.front() == '{', r.out);
}

BOOST_AUTO_TEST_CASE(Cesh_VersionAndKeysRoundTrip) {
  TempDirGuard tmp("cesh_port_keys");
  const sfs::path walletPath = tmp.path / "CESH_WALLET";

  CeshResult ver = ceshCapture({"--version"});
  BOOST_CHECK_EQUAL(ver.code, 0);
  BOOST_CHECK(!ver.out.empty());
  BOOST_CHECK(ver.out.find('\n') != std::string::npos);

  CeshResult gen = ceshCapture({"keys", "gen", "2", "-w", walletPath.string()});
  BOOST_CHECK_EQUAL(gen.code, 0);
  BOOST_CHECK(sfs::exists(walletPath));

  CeshResult list = ceshCapture({"-r", walletPath.string(), "keys", "list", "--public"});
  BOOST_CHECK_EQUAL(list.code, 0);
  BOOST_CHECK(list.out.find("[@0]") != std::string::npos);
  BOOST_CHECK(list.out.find("[@1]") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(Cesh_ManCommandsWorkViaCapture) {
  CeshResult r = ceshCapture({"man"});
  BOOST_CHECK_EQUAL(r.code, 0);
  BOOST_CHECK(r.out.find("files/rent  ") != std::string::npos);

  r = ceshCapture({"man", "transfer"});
  BOOST_CHECK_EQUAL(r.code, 0);
  BOOST_CHECK(r.out.find("--open") != std::string::npos);
  BOOST_CHECK(r.out.find("# Send credits") != std::string::npos);

  r = ceshCapture({"man", "file", "put"});
  BOOST_CHECK_EQUAL(r.code, 0);
  BOOST_CHECK(r.out.find("--deposit") != std::string::npos);

  r = ceshCapture({"man", "--search", "tokens"});
  BOOST_CHECK_EQUAL(r.code, 0);
  BOOST_CHECK(r.out.find("think:") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(Wallet_SaveLoadAndCrlfTolerance) {
  TempDirGuard tmp("cesh_port_wallet");
  const sfs::path wp = tmp.path / "wallet.txt";

  ces::Wallet w1;
  w1.generate(1, ces::KeyAlgo::ED25519, "alice");
  w1.generate(1, ces::KeyAlgo::SECP256K1, "bob");
  w1.saveToFile(wp);

  // Rewrite with CRLF line endings to verify cross-OS wallet portability.
  std::string content;
  {
    std::ifstream in(wp, std::ios::binary);
    content.assign(std::istreambuf_iterator<char>(in), {});
  }
  std::string crlf;
  for (char c : content) {
    if (c == '\n') crlf += "\r\n";
    else if (c != '\r') crlf += c;
  }
  {
    std::ofstream out(wp, std::ios::binary | std::ios::trunc);
    out << crlf;
  }

  ces::Wallet w2;
  w2.loadFromFile(wp);
  BOOST_REQUIRE_EQUAL(w2.size(), 2);
  BOOST_CHECK_EQUAL(w2.resolveKey("@0"), w1.resolveKey("@0"));
  BOOST_CHECK_EQUAL(w2.resolveKey("@1"), w1.resolveKey("@1"));
  BOOST_CHECK_EQUAL(w2.findByLabel("alice"), 0);
  BOOST_CHECK_EQUAL(w2.findByLabel("bob"), 1);

  // Exercise both Ed25519 and secp256k1 signing/verification in client-only mode.
  const std::string msg = "portable-cesh-test";
  for (const char* actor : {"@0", "@1"}) {
    ces::KeyPair kp = w2.resolveActor(actor);
    auto sig = kp.signData(msg.data(), msg.size());
    BOOST_CHECK(kp.verifySignature(msg.data(), msg.size(), sig));
  }
}

BOOST_AUTO_TEST_CASE(RamfileAndAutoexec_PortableHelpers) {
  const std::string payload = "hello portable ramfile";
  const minx::Hash digest = ces::sha256(
    reinterpret_cast<const uint8_t*>(payload.data()), payload.size());
  minx::Hash firstChunk{};
  firstChunk[0] = 0x42;
  const ces::AssetData rawHead = ces::buildRamfileHeader(
    payload.size(), digest, 1000, 2000,
    reinterpret_cast<const uint8_t*>("meta"), 4, firstChunk);
  const ces::RamfileHeader parsed = ces::parseRamfileHeader(rawHead);
  BOOST_REQUIRE(parsed.valid);
  BOOST_CHECK_EQUAL(parsed.fileSize, payload.size());
  BOOST_CHECK(parsed.contentHash == digest);
  BOOST_CHECK_EQUAL(parsed.createdTime, 1000u);
  BOOST_CHECK_EQUAL(parsed.modifiedTime, 2000u);
  BOOST_CHECK(parsed.firstChunk == firstChunk);

  TempDirGuard tmp("cesh_port_scan");
  const sfs::path scanPath = tmp.path / "test.scan";
  {
    std::ofstream out(scanPath, std::ios::binary);
    out << minx::hashToString(digest) << "\r\n"
        << minx::hashToString(firstChunk) << "\r\n";
  }
  auto loaded = ces::readRamfileScan(scanPath.string());
  BOOST_REQUIRE_EQUAL(loaded.size(), 2u);
  BOOST_CHECK(loaded[0] == digest);
  BOOST_CHECK(loaded[1] == firstChunk);

  ces::KeyPair kp;
  ces::HashPrefix serverId{};
  serverId[0] = 0x77;
  auto autoKey = ces::buildAutoexecKey(serverId);
  BOOST_CHECK_EQUAL(ces::Buffer::peek<uint64_t>(&autoKey[8]), ces::AUTOEXEC_KEY_MAGIC);
  auto autoContent = ces::buildAutoexecContent(digest, 100000, {1, 2, 3}, kp, serverId);
  BOOST_REQUIRE(autoContent.has_value());
}

BOOST_AUTO_TEST_CASE(ChatSocket_RoundTripAndRejectNonSocket) {
  TempDirGuard tmp("cs");

  // Non-socket file at path must be rejected rather than unlinked.
  const sfs::path regularFile = tmp.path / "not_a_socket";
  {
    std::ofstream out(regularFile);
    out << "keep me\n";
  }
  {
    ces::chat::ChatSocket sock;
    std::string err;
    BOOST_CHECK(!sock.listen(regularFile.string(), err));
    BOOST_CHECK(err.find("not a socket") != std::string::npos);
    BOOST_CHECK(sfs::exists(regularFile));
  }

  // Real AF_UNIX round-trip (works on Linux, macOS, BSD/Unix, and Windows 10+).
  const sfs::path sockPath = tmp.path / "c.sock";
  ces::chat::ChatSocket sock;
  std::string listenErr;
  BOOST_REQUIRE_MESSAGE(sock.listen(sockPath.string(), listenErr),
                        "ChatSocket::listen failed: " << listenErr);

  std::thread server([&] {
    std::string line;
    if (sock.next(line) && line == "say hello") {
      sock.send("show", "world");
      sock.send("done");
    }
    if (sock.next(line) && line == "quit") {
      sock.send("bye");
    }
  });

  // Capture chatClient stdout so the test stays quiet and verifies the events.
  std::ostringstream cap1, cap2;
  int rc1 = -1, rc2 = -1;
  {
    auto* old = std::cout.rdbuf(cap1.rdbuf());
    rc1 = ces::chat::chatClient(sockPath.string(), "say hello");
    std::cout.rdbuf(old);
  }
  {
    auto* old = std::cout.rdbuf(cap2.rdbuf());
    rc2 = ces::chat::chatClient(sockPath.string(), "quit");
    std::cout.rdbuf(old);
  }
  server.join();

  BOOST_CHECK_EQUAL(rc1, 0);
  BOOST_CHECK(cap1.str().find("show world\n") != std::string::npos);
  BOOST_CHECK(cap1.str().find("done\n") != std::string::npos);
  BOOST_CHECK_EQUAL(rc2, 0);
  BOOST_CHECK(cap2.str().find("bye\n") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(ScratchConfinement_CrossPlatformPaths) {
  TempDirGuard tmp("cesh_port_scratch");
  const sfs::path scratch = tmp.path / "scratch";
  sfs::create_directories(scratch);

  BOOST_CHECK(ces::chat::outsideScratch(
    {"file", "put", "hello.lua", "/f/hello.lua"}, scratch.string()).empty());
  BOOST_CHECK(!ces::chat::outsideScratch(
    {"file", "put", "../outside.txt", "/f/x"}, scratch.string()).empty());
  BOOST_CHECK(!ces::chat::outsideScratch(
    {"file", "put", "/etc/passwd", "/f/x"}, scratch.string()).empty());
#ifdef _WIN32
  BOOST_CHECK(!ces::chat::outsideScratch(
    {"file", "put", "C:\\Windows\\win.ini", "/f/x"}, scratch.string()).empty());
  BOOST_CHECK(!ces::chat::outsideScratch(
    {"file", "put", "\\Windows\\win.ini", "/f/x"}, scratch.string()).empty());
#endif
}

BOOST_AUTO_TEST_CASE(PlatformHelpers_BasicInvariants) {
  BOOST_CHECK(!ces::platform::defaultShell().empty());
  const std::string hint = ces::platform::envExportHint("CESH_SERVER", "example.org:53830");
  BOOST_CHECK(hint.find("CESH_SERVER=example.org:53830") != std::string::npos);
}

#ifndef _WIN32
// `cesh rpc` stops its search when nobody reads its replies any more. Its caller gives it a
// pipe, or a socket as Node does.
BOOST_AUTO_TEST_CASE(PlatformHelpers_StdoutReaderGone) {
  const int saved = ::dup(STDOUT_FILENO);
  BOOST_REQUIRE_GE(saved, 0);
  std::cout.flush();
  std::fflush(stdout);
  // What the function says while `fd` is stdout.
  const auto goneOn = [&](int fd) {
    ::dup2(fd, STDOUT_FILENO);
    const bool gone = ces::platform::stdoutReaderGone();
    ::dup2(saved, STDOUT_FILENO);
    return gone;
  };
  for (const bool socket : {false, true}) {
    BOOST_TEST_CONTEXT((socket ? "socket" : "pipe")) {
      int fds[2];
      BOOST_REQUIRE_EQUAL(socket ? ::socketpair(AF_UNIX, SOCK_STREAM, 0, fds) : ::pipe(fds), 0);
      const bool whileRead = goneOn(fds[1]);
      ::close(fds[0]);
      const bool afterwards = goneOn(fds[1]);
      ::close(fds[1]);
      BOOST_CHECK(!whileRead);
      BOOST_CHECK(afterwards);
    }
  }
  const int null = ::open("/dev/null", O_WRONLY);
  BOOST_REQUIRE_GE(null, 0);
  BOOST_CHECK(!goneOn(null));
  ::close(null);
  ::close(saved);
}
#endif

// The error about a key that cannot be read never shows the key. The error goes
// to logs, to the caller of `cesh rpc` and into the conversation of `cesh chat`.
BOOST_AUTO_TEST_CASE(Wallet_ErrorDoesNotShowTheKey) {
  TempDirGuard tmp("cesh_port_badkey");
  const sfs::path wp = tmp.path / "wallet.txt";
  const std::string good = "00" + ces::KeyPair().getPrivateKeyHexStr();
  const std::string priv = ces::KeyPair().getPrivateKeyHexStr();
  // A tab before the label, a byte order mark, one character too much.
  const std::vector<std::string> lines = {
    "00" + priv + "\tsavings", std::string("\xEF\xBB\xBF") + "00" + priv, "00" + priv + "0"};
  for (const std::string& line : lines) {
    std::ofstream(wp, std::ios::trunc) << good << "\n" << line << "\n";
    const CeshResult r = ceshCapture({"-r", wp.string(), "keys", "list"});
    BOOST_CHECK_NE(r.code, 0);
    BOOST_CHECK_MESSAGE((r.out + r.err).find(priv) == std::string::npos, r.err);
    BOOST_CHECK_MESSAGE(r.err.find("@1") != std::string::npos, r.err);
  }
}

// The label is the only link between a web site and its key in cesqt. A key that
// goes takes its own label with it, and no other one.
BOOST_AUTO_TEST_CASE(Wallet_RemoveKeyKeepsTheOtherLabels) {
  TempDirGuard tmp("cesh_port_remove");
  const sfs::path wp = tmp.path / "wallet.txt";

  ces::Wallet w;
  w.generate(1, ces::KeyAlgo::ED25519);
  w.generate(1, ces::KeyAlgo::ED25519, "https://game.example");
  w.generate(1, ces::KeyAlgo::ED25519, "old");
  w.generate(1, ces::KeyAlgo::SECP256K1, "https://notes.example");
  const std::string game = w.resolveKey("@1");
  const std::string notes = w.resolveKey("@3");

  w.removeKey(2);
  w.saveToFile(wp);

  ces::Wallet back;
  back.loadFromFile(wp);
  BOOST_REQUIRE_EQUAL(back.size(), 3);
  BOOST_CHECK_EQUAL(back.findByLabel("old"), -1);
  BOOST_REQUIRE_EQUAL(back.findByLabel("https://game.example"), 1);
  BOOST_REQUIRE_EQUAL(back.findByLabel("https://notes.example"), 2);
  BOOST_CHECK_EQUAL(back.resolveKey("@1"), game);
  BOOST_CHECK_EQUAL(back.resolveKey("@2"), notes);
  BOOST_CHECK_THROW(w.removeKey(3), std::out_of_range);
  BOOST_CHECK_THROW(w.removeKey(-1), std::out_of_range);
}

// The wallet file has one key on each line. A line break in a label must not
// make a line of its own, because no wallet with such a line loads in full.
BOOST_AUTO_TEST_CASE(Wallet_ALabelStaysOnTheLineOfItsKey) {
  TempDirGuard tmp("cesh_port_label");
  const sfs::path wp = tmp.path / "wallet.txt";
  ces::Wallet w;
  w.generate(1, ces::KeyAlgo::ED25519, "first\nkey");
  w.generate(1, ces::KeyAlgo::ED25519);
  w.generate(1, ces::KeyAlgo::ED25519, "third");
  w.setLabel(1, "second\nkey");
  w.saveToFile(wp);

  ces::Wallet back;
  BOOST_REQUIRE_NO_THROW(back.loadFromFile(wp));
  BOOST_REQUIRE_EQUAL(back.size(), 3);
  BOOST_CHECK_EQUAL(back.label(0), "first key");
  BOOST_CHECK_EQUAL(back.label(1), "second key");
  BOOST_CHECK_EQUAL(back.label(2), "third");
}

// Other programs write a private key with 0x in front. It is a raw key: the caller
// says which algorithm it has. Two other characters in front name no algorithm.
BOOST_AUTO_TEST_CASE(Wallet_KeyWith0xInFront) {
  const ces::KeyPair secp(ces::KeyAlgo::SECP256K1);
  const ces::KeyPair ed;
  ces::Wallet w;
  BOOST_CHECK(w.addKey("0x" + secp.getPrivateKeyHexStr(), ces::KeyAlgo::SECP256K1));
  BOOST_CHECK(w.addKey("0X" + ed.getPrivateKeyHexStr()));
  BOOST_REQUIRE_EQUAL(w.size(), 2);
  BOOST_CHECK_EQUAL(w.keyPair(0).getPublicKeyHexStr(), secp.getPublicKeyHexStr());
  BOOST_CHECK_EQUAL(w.keyPair(1).getPublicKeyHexStr(), ed.getPublicKeyHexStr());
  // It is the same key as the raw form, and as the form with the algorithm.
  BOOST_CHECK(!w.addKey(secp.getPrivateKeyHexStr(), ces::KeyAlgo::SECP256K1));
  BOOST_CHECK(!w.addKey("01" + secp.getPrivateKeyHexStr()));

  // A compressed public key has 66 characters too, and starts with 02 or 03.
  BOOST_CHECK_THROW(w.addKey("02" + secp.getPublicKeyHexStr()), std::runtime_error);
  BOOST_CHECK_EQUAL(w.size(), 2);
}

static std::string inCapitals(std::string s) {
  for (char& c : s) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
  return s;
}

// Some programs write a public key in capital letters.
BOOST_AUTO_TEST_CASE(Wallet_ActorInCapitalLetters) {
  ces::Wallet w;
  w.generate(2);
  const std::string second = w.keyPair(1).getPublicKeyHexStr();
  BOOST_CHECK_EQUAL(w.resolveActor(inCapitals(second)).getPublicKeyHexStr(), second);
  BOOST_CHECK_THROW(w.resolveActor(ces::KeyPair().getPublicKeyHexStr()), std::runtime_error);
}

// One key has more than one text. An import finds each of them.
BOOST_AUTO_TEST_CASE(Wallet_OneKeyHasMoreTexts) {
  const ces::KeyPair ed;
  const ces::KeyPair secp(ces::KeyAlgo::SECP256K1);
  ces::Wallet w;
  w.loadFromString(ed.getPrivateKeyHexStr() + ":01" + secp.getPrivateKeyHexStr());
  BOOST_REQUIRE_EQUAL(w.size(), 2);
  BOOST_CHECK(!w.addKey(inCapitals(ed.getPrivateKeyHexStr())));
  BOOST_CHECK(!w.addKey("00" + ed.getPrivateKeyHexStr()));
  BOOST_CHECK(!w.addKey("01" + inCapitals(secp.getPrivateKeyHexStr())));
  BOOST_CHECK(w.addKey("01" + ed.getPrivateKeyHexStr()));   // the other algorithm, so another key
  BOOST_CHECK_EQUAL(w.size(), 3);
}

// Text with only zeros after it is shown as text. With any other byte after it, the
// full content is shown as hex, so nothing is hidden.
BOOST_AUTO_TEST_CASE(AssetContent_DisplayHidesNothing) {
  ces::AssetData d{};
  std::memcpy(d.data(), "score", 5);
  BOOST_CHECK_EQUAL(ces::contentToDisplayString(d), "score");
  d[7] = 0x2A;
  const std::string shown = ces::contentToDisplayString(d);
  BOOST_CHECK_EQUAL(shown.size(), 420u);
  BOOST_CHECK_EQUAL(shown.substr(0, 16), "73636f726500002a");
  d.fill('x');   // text up to the last byte
  BOOST_CHECK_EQUAL(ces::contentToDisplayString(d), std::string(210, 'x'));
}

// The content of an asset is a text in UTF-8, and is shown as it was written.
// All other bytes are hex, in full, so nothing is hidden and no control
// character reaches a terminal.
BOOST_AUTO_TEST_CASE(AssetContent_ATextComesBackAsItWasWritten) {
  auto shown = [](const std::string& bytes) {
    ces::AssetData d{};
    std::memcpy(d.data(), bytes.data(), bytes.size());
    return ces::contentToDisplayString(d);
  };
  const std::string note = "Ol\xC3\xA1, Jo\xC3\xA3o \xE2\x82\xAC 5";
  BOOST_CHECK_EQUAL(shown(note), note);
  BOOST_CHECK_EQUAL(shown("score"), "score");
  BOOST_CHECK_EQUAL(shown(std::string(210, 'x')), std::string(210, 'x'));

  BOOST_CHECK_EQUAL(shown(std::string("score\0\0*", 8)).substr(0, 16), "73636f726500002a");
  for (const std::string bad : {"a\nb", "\x1B[2J", "\xC2\x9B" "2J", "\x7F", "\xC3", "\xFF\xFE"})
    BOOST_CHECK_EQUAL(shown(bad).size(), 420u);
}

// `cesh -a @0` on a new machine: the error names the command that makes a key.
BOOST_AUTO_TEST_CASE(Wallet_AnEmptyWalletSaysHowToMakeAKey) {
  const ces::Wallet w;
  for (const char* actor : {"@0", ""}) {
    try {
      w.resolveActor(actor);
      BOOST_ERROR("an empty wallet gave a key");
    } catch (const std::runtime_error& e) {
      BOOST_CHECK_MESSAGE(std::string(e.what()).find("keys gen -w") != std::string::npos, e.what());
    }
  }
}

BOOST_AUTO_TEST_SUITE_END()
