// ===========================================================================
// builtin:compute end-to-end tests (scaffolding pass, no Lua).
// ===========================================================================
//
// Each test stands up a CesServer with /ces/file/1 + /ces/compute/1
// mounted and points cesComputeChildBinary at the build's
// cescompmockd stub. Drives the handler through CesComputeClient
// (verb RPC) and CesFileClient (source-file creation / deposit /
// delete). No shell-out; everything is in-process.

#define BOOST_TEST_DYN_LINK
#include "test_common.h"
#include "test_compute_wait.h"
#include "test_e2e_common.h"

#include <ces/l2/compute_client.h>
#include <ces/l2/compute_handler.h>
#include <ces/l2/file_client.h>
#include <ces/cesplex/mux.h>
#include <ces/l2/file_handler.h>
#include <ces/server.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <fstream>
#include <future>
#include <set>
#include <sstream>
#include <thread>

#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

using namespace ces;

namespace {

// ---------------------------------------------------------------------------
// Fixture
// ---------------------------------------------------------------------------

struct ComputeE2EFixture {
  std::unique_ptr<CesServer> server;
  fs::path tempDir;
  uint16_t serverPort = 0;
  uint16_t rpcPort = 0;
  std::string childBin;

  KeyPair ownerKey;
  KeyPair otherKey;

  // Canonical source-file path under the owner's /h zone. Pre-computed
  // so every test can reference the same file without recomputing.
  std::string ownerPath;

  explicit ComputeE2EFixture(const std::string& child = ces::e2e::findBinary("cescompmockd")) {
    blog::init();
    blog::set_level(blog::fatal);

    tempDir = makeUniqueTempDir("compute_e2e");

    minx::Hash serverPriv;
    serverPriv.fill(0xEE);

    CesConfig cfg = makeTestConfig(
      tempDir, serverPriv, std::numeric_limits<uint64_t>::max());
    // Avoid ephemeral-port collisions with parallel test binaries.
    cfg.rpcPort = 0;
    cfg.rpcAutoPort = true;
    cfg.cesplexMounts = {
      {"/ces/file/1",    "builtin:file"},
      {"/ces/compute/1", "builtin:compute"},
    };
    cfg.cesFileStoreMaxBytes = 128ull * 1024 * 1024;
    cfg.feeFileRent = 1;

    cfg.computeMaxInstances = 8;
    cfg.feeComputeSlotSec = 1;            // tiny; predictable math
    childBin = child;
    cfg.cesComputeChildBinary = childBin;
    cfg.cesComputeWorkDir = (tempDir / "cescompute").string();

    server = std::make_unique<CesServer>(cfg);
    serverPort = server->start(0);
    BOOST_REQUIRE_MESSAGE(serverPort > 0, "server port bind failed");
    rpcPort = server->_rpcBoundPort();
    BOOST_REQUIRE_MESSAGE(rpcPort > 0, "rpc port bind failed");

    // Fund both keys so feeQuery debits don't starve mid-test.
    server->_brr(ownerKey.getPublicKeyAsHash(), 10'000'000'000);
    server->_brr(otherKey.getPublicKeyAsHash(), 10'000'000'000);

    ownerPath = "/h/" + ownerKey.getPublicKeyHexStr() + "/prog.bin";

    server->_drainLogic();
  }

  ~ComputeE2EFixture() {
    if (server) server->stop();
    boost::system::error_code ec;
    fs::remove_all(tempDir, ec);
  }

  // Helpers.

  // Create a source file owned by `signer` with `deposit` credits in
  // file_balance. Size = 1 so rent is negligible. Returns rc.
  uint8_t createSource(const KeyPair& signer, const std::string& name,
                       uint64_t deposit) {
    CesFileClient fc;
    fc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
    uint8_t rc = fc.connect("localhost", rpcPort, signer);
    if (rc != CES_OK) return rc;
    uint64_t outBal = 0, outCost = 0;
    rc = fc.create(name, /*size=*/1, /*pricePerKb=*/0,
                   deposit, outBal, outCost);
    fc.disconnect();
    return rc;
  }

  // Delete a source file owned by `signer`. Returns rc.
  uint8_t deleteSource(const KeyPair& signer, const std::string& name) {
    CesFileClient fc;
    fc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
    uint8_t rc = fc.connect("localhost", rpcPort, signer);
    if (rc != CES_OK) return rc;
    uint64_t refund = 0;
    rc = fc.deleteFile(name, refund);
    fc.disconnect();
    return rc;
  }
};

// The test's end of the socket between the server and a child. Frames are
// [u32 len][u8 tag][u16 corr_id][body], with big-endian numbers.
struct ChildSocket {
  int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  ~ChildSocket() { ::close(fd); }

  bool connect(const std::string& path) {
    const timeval limit{10, 0};
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit));
    sockaddr_un a{};
    a.sun_family = AF_UNIX;
    std::strncpy(a.sun_path, path.c_str(), sizeof(a.sun_path) - 1);
    return ::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) == 0;
  }
  bool send(uint8_t tag, uint16_t corr, const ces::Bytes& body) {
    ces::Bytes f;
    ces::Buffer::put<uint32_t>(f, static_cast<uint32_t>(3 + body.size()));
    ces::Buffer::put<uint8_t>(f, tag);
    ces::Buffer::put<uint16_t>(f, corr);
    f.insert(f.end(), body.begin(), body.end());
    return ::send(fd, f.data(), f.size(), MSG_NOSIGNAL) == static_cast<ssize_t>(f.size());
  }
  // The body of the next frame with that tag and corr_id, empty when none comes.
  ces::Bytes recv(uint8_t tag, uint16_t corr) {
    for (;;) {
      ces::Bytes len(4);
      if (::recv(fd, len.data(), len.size(), MSG_WAITALL) != 4) return {};
      ces::Bytes in(ces::Buffer::peek<uint32_t>(len.data()));
      if (::recv(fd, in.data(), in.size(), MSG_WAITALL) != static_cast<ssize_t>(in.size())) return {};
      if (in.size() >= 3 && in[0] == tag && ces::Buffer::peek<uint16_t>(in.data() + 1) == corr)
        return ces::Bytes(in.begin() + 3, in.end());
    }
  }
  // Make an API call, and return the body of its reply, empty when none comes.
  ces::Bytes call(uint16_t corr, uint16_t method, const ces::Bytes& args) {
    constexpr uint8_t kApiCall = 0x02, kApiReply = 0x03;
    ces::Bytes body;
    ces::Buffer::put<uint16_t>(body, method);
    body.insert(body.end(), args.begin(), args.end());
    return send(kApiCall, corr, body) ? recv(kApiReply, corr) : ces::Bytes{};
  }
};

// Each child ends at once, and the test connects to the server in its place.
struct TestIsTheChildFixture : ComputeE2EFixture {
  CesComputeClient cc;

  explicit TestIsTheChildFixture(const std::string& child = "true")
      : ComputeE2EFixture(child) {
    CES_REQUIRE_OK(createSource(ownerKey, ownerPath, 1'000'000));
    cc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
    CES_REQUIRE_OK(cc.connect("localhost", rpcPort, ownerKey));
  }
  ~TestIsTheChildFixture() { cc.disconnect(); }

  // Launch the program with `child` as its end of the socket. Returns the pid.
  uint64_t launch(ChildSocket& child) {
    const uint64_t pid = runSync(server->_rpcTaskIOExecutor(),
                                 [&] { return server->computeHandler()->nextPid_; });
    const std::string path = (tempDir / "cescompute" / (std::to_string(pid) + ".sock")).string();
    uint64_t got = 0, startedAt = 0;
    auto launched = std::async(std::launch::async,
                               [&] { return cc.launch(ownerPath, got, startedAt); });
    const bool connected = waitUntil([&] { return child.connect(path); }, std::chrono::seconds(5));
    CES_REQUIRE_OK(launched.get());
    BOOST_REQUIRE(connected);
    BOOST_REQUIRE_EQUAL(got, pid);
    return pid;
  }
};

} // namespace

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

BOOST_FIXTURE_TEST_SUITE(ComputeTests, ComputeE2EFixture)

// A datagram of ces.client_send pays the network rate at the next tick.
BOOST_FIXTURE_TEST_CASE(AClientSendPaysForItsBytes, TestIsTheChildFixture) {
  ChildSocket child;
  launch(child);
  const HashPrefix target = Account::getMapKey(otherKey.getPublicKeyAsHash());
  server->_primePresence(target, minx::SockAddr(
    boost::asio::ip::make_address("::1"), 9));

  ces::Bytes args(target.begin(), target.end());
  ces::Buffer::put<uint16_t>(args, 1024);
  args.insert(args.end(), 1024, 'x');
  CesPlexUsage one{};
  one.bytesSent = 11 + 1024;   // the header of the message and the payload
  const uint64_t price = server->priceNetUsage(one);
  BOOST_REQUIRE_GT(price, 0u);

  CesFileClient fc;
  fc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(fc.connect("localhost", rpcPort, ownerKey));
  CesFileClient::StatInfo before, after;
  CES_REQUIRE_OK(fc.stat(ownerPath, before));
  constexpr uint16_t kClientSend = 0x0001;
  const ces::Bytes ok{0};
  for (uint16_t i = 1; i <= 100; ++i)
    BOOST_REQUIRE(child.call(i, kClientSend, args) == ok);
  server->computeHandler()->testForceTick();
  CES_REQUIRE_OK(fc.stat(ownerPath, after));
  fc.disconnect();
  BOOST_CHECK_GE(before.fileBalance - after.fileBalance, 100 * price);
}

// cesluajitd gives the operator calls only to /s/ programs. The server checks
// the zone of the instance again, so a program with no sandbox gets nothing
// from them. Here the test is such a program: it sends each one that has a
// reply.
BOOST_FIXTURE_TEST_CASE(OperatorCallsOfAUserProgramAreDenied, TestIsTheChildFixture) {
  ChildSocket child;
  launch(child);
  const ces::Bytes key(32, 0x5a);
  ces::Bytes add = key, funds, amount;
  const std::string address = "127.0.0.1:9";
  add.insert(add.end(), address.begin(), address.end());
  ces::Buffer::put<uint64_t>(amount, 1000);
  funds = amount;
  ces::Buffer::put<uint8_t>(funds, static_cast<uint8_t>(address.size()));
  funds.insert(funds.end(), address.begin(), address.end());
  const struct { const char* name; uint16_t method; ces::Bytes args; } calls[] = {
    {"add_peer", 0x0231, add},          {"remove_peer", 0x0232, key},
    {"set_peer_target", 0x0233, amount}, {"peer_target", 0x0234, {}},
    {"request_funds", 0x0235, funds},   {"grief_peer", 0x0236, key},
    {"ban_peer", 0x0237, key},          {"serverSign", 0x0238, key},
  };
  const ces::Bytes denied{0x03};
  uint16_t corr = 0;
  for (const auto& c : calls)
    BOOST_CHECK_MESSAGE(child.call(++corr, c.method, c.args) == denied, c.name);
}

// The server signs a payment for the key that it is shown. A stranger who shows the key
// of a peer could pass the payment on to that peer, so the server pays nothing there.
BOOST_FIXTURE_TEST_CASE(NoFundsForTheKeyOfAPeerAtAnotherAddress, TestIsTheChildFixture) {
  const fs::path dir = makeUniqueTempDir("funds_peer");
  minx::Hash priv; priv.fill(0xE7);
  CesServer peer(makeTestConfig(dir, priv, std::numeric_limits<uint64_t>::max()));
  const uint16_t port = peer.start(0);
  BOOST_REQUIRE(port > 0);
  const minx::Hash us = server->_serverKeyPair().getPublicKeyAsHash();
  const int64_t reserve = 1'000'000'000;
  peer._brr(us, reserve);
  peer._drainLogic();

  // The program is one of the server, and the test is its process.
  BOOST_REQUIRE(server->fileHandler()->writeServerFile("/s/crawl.lua", "-- x"));
  auto* compute = server->computeHandler();
  const uint64_t pid = runSync(server->_rpcTaskIOExecutor(), [&] {
    const uint64_t next = compute->nextPid_;
    compute->launchInternal("/s/crawl.lua");
    return next;
  });
  const std::string path = (tempDir / "cescompute" / (std::to_string(pid) + ".sock")).string();
  ChildSocket child;
  BOOST_REQUIRE(waitUntil([&] { return child.connect(path); }));

  const std::string address = "127.0.0.1:" + std::to_string(port);
  const auto ask = [&](uint16_t corr) {
    constexpr uint16_t kRequestFunds = 0x0235;
    ces::Bytes args;
    ces::Buffer::put<uint64_t>(args, 1000);
    ces::Buffer::put<uint8_t>(args, static_cast<uint8_t>(address.size()));
    args.insert(args.end(), address.begin(), address.end());
    const ces::Bytes reply = child.call(corr, kRequestFunds, args);   // status, granted
    BOOST_REQUIRE_EQUAL(reply.size(), 9u);
    return ces::Buffer::peek<uint64_t>(reply.data() + 1);
  };

  // A payment names its server by the first 8 bytes of the key, so the rest of the key
  // of the peer does not matter.
  const minx::Hash key = peer._serverKeyPair().getPublicKeyAsHash();
  minx::Hash sameStart = key;
  sameStart[31] ^= 1;
  server->_testAddPeerWithRpc(sameStart, "10.0.4.1:5000",
                              boost::asio::ip::make_address("10.0.4.1"), 0);
  BOOST_CHECK_EQUAL(ask(1), 0u);
  peer._drainLogic();
  BOOST_CHECK_EQUAL(peer._balanceOf(us), reserve);

  // At its own address the peer takes the payment.
  BOOST_REQUIRE(server->_removePeer(sameStart));
  server->_testAddPeerWithRpc(key, address, boost::asio::ip::make_address("127.0.0.1"), 0);
  BOOST_CHECK_EQUAL(ask(2), 1000u);

  peer.stop();
  boost::system::error_code ec;
  fs::remove_all(dir, ec);
}

// Only the instance that has a paid call can answer it. The answers of another
// instance do not settle it, and the caller gets the reply of its own.
BOOST_FIXTURE_TEST_CASE(AnswersOfAnotherInstanceAreIgnored, TestIsTheChildFixture) {
  constexpr uint8_t kCallIn = 0x1c, kResult = 0x1d, kReply = 0x1f;
  constexpr uint16_t kRandomBytes = 0x0202;
  ChildSocket own, other;
  const uint64_t pid = launch(own);
  launch(other);
  CesComputeClient caller;
  caller.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(caller.connect("localhost", rpcPort, otherKey));
  ces::Bytes reply;
  auto called = std::async(std::launch::async,
                           [&] { return caller.call(pid, 1000, {}, reply); });
  ces::Bytes callId = own.recv(kCallIn, 0);
  BOOST_REQUIRE_GT(callId.size(), 8u);
  callId.resize(8);
  // Status 0 is "delivered", and 1 is "no on_l2call".
  const auto answer = [&](ChildSocket& from, uint8_t status, const std::string& text) {
    ces::Bytes result = callId, rep = callId;
    result.push_back(status);
    rep.insert(rep.end(), text.begin(), text.end());
    return from.send(kResult, 0, result) && from.send(kReply, 0, rep);
  };
  BOOST_CHECK(answer(other, 1, "forged"));
  // The server reads the frames of a socket in order, so it has read them.
  BOOST_CHECK_EQUAL(other.call(1, kRandomBytes, {0, 1}).size(), 2u);
  BOOST_CHECK(answer(own, 0, "real"));
  CES_CHECK_OK(called.get());
  BOOST_CHECK_EQUAL(std::string(reply.begin(), reply.end()), "real");
  caller.disconnect();
}

// What a program wrote before its end counts, also when the server answers it in
// that moment. Here it makes a host call, answers a paid call, and ends.
BOOST_FIXTURE_TEST_CASE(TheLastFramesOfAProgramCount, TestIsTheChildFixture) {
  constexpr uint8_t kApiCall = 0x02, kCallIn = 0x1c, kResult = 0x1d, kReply = 0x1f, kGo = 0x21;
  auto child = std::make_unique<ChildSocket>();
  const uint64_t pid = launch(*child);
  CesComputeClient caller;
  caller.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(caller.connect("localhost", rpcPort, otherKey));
  ces::Bytes reply;
  auto called = std::async(std::launch::async,
                           [&] { return caller.call(pid, 1000, {}, reply); });
  ces::Bytes last = child->recv(kCallIn, 0);
  BOOST_REQUIRE_GT(last.size(), 8u);
  last.resize(8);   // the id of the call
  ces::Bytes start = last;
  start.push_back(0);
  BOOST_REQUIRE(child->send(kResult, 0, start));
  BOOST_REQUIRE(!child->recv(kGo, 0).empty());

  // The server reads the frames after the end of the program.
  std::promise<void> held, ended;
  boost::asio::post(server->_rpcTaskIOExecutor(), [&] {
    held.set_value();
    ended.get_future().wait();
  });
  held.get_future().wait();
  const ces::Bytes randomBytes{0x02, 0x02, 0, 1};
  const std::string text = "the last words";
  last.insert(last.end(), text.begin(), text.end());
  BOOST_CHECK(child->send(kApiCall, 1, randomBytes));
  BOOST_CHECK(child->send(kReply, 0, last));
  child.reset();
  ended.set_value();

  CES_CHECK_OK(called.get());
  BOOST_CHECK_EQUAL(std::string(reply.begin(), reply.end()), text);
  BOOST_CHECK(waitInstanceGone(*server, pid));
  caller.disconnect();
}

BOOST_AUTO_TEST_CASE(LaunchKillRoundTrip) {
  CES_REQUIRE_OK(createSource(ownerKey, ownerPath, 1'000'000));

  CesComputeClient cc;
  cc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(cc.connect("localhost", rpcPort, ownerKey));

  uint64_t instId = 0, startedAt = 0;
  CES_REQUIRE_OK(cc.launch(ownerPath, instId, startedAt));
  BOOST_CHECK(instId > 0);
  BOOST_CHECK(startedAt > 0);

  std::vector<CesComputeClient::InstanceInfo> list;
  CES_REQUIRE_OK(cc.list(list));
  BOOST_REQUIRE_EQUAL(list.size(), 1u);
  BOOST_CHECK_EQUAL(list[0].pid, instId);
  BOOST_CHECK_EQUAL(list[0].sourceName, ownerPath);

  CesComputeClient::InstanceInfo info;
  CES_REQUIRE_OK(cc.stat(instId, info));
  BOOST_CHECK_EQUAL(info.pid, instId);
  BOOST_CHECK_EQUAL(info.sourceName, ownerPath);

  CES_REQUIRE_OK(cc.kill(instId));

  list.clear();
  CES_REQUIRE_OK(cc.list(list));
  BOOST_CHECK_EQUAL(list.size(), 0u);

  cc.disconnect();
}

// A compute child gets none of the server's descriptors: no socket that the
// server holds and no file under the server's data directory.
BOOST_AUTO_TEST_CASE(ChildInheritsNoServerDescriptors) {
  CES_REQUIRE_OK(createSource(ownerKey, ownerPath, 1'000'000));
  CesComputeClient cc;
  cc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(cc.connect("localhost", rpcPort, ownerKey));
  uint64_t instId = 0, startedAt = 0;
  CES_REQUIRE_OK(cc.launch(ownerPath, instId, startedAt));

  auto fdTargets = [](const fs::path& fdDir) {
    std::vector<std::pair<int, std::string>> out;
    boost::system::error_code ec;
    for (const auto& e : fs::directory_iterator(fdDir, ec)) {
      boost::system::error_code lec;
      auto target = fs::read_symlink(e.path(), lec);
      if (lec) continue;
      out.emplace_back(std::stoi(e.path().filename().string()),
                       target.string());
    }
    return out;
  };
  std::set<std::string> serverSockets;
  for (const auto& [fd, target] : fdTargets("/proc/self/fd"))
    if (target.rfind("socket:", 0) == 0) serverSockets.insert(target);

  std::vector<pid_t> children;
  for (const auto& e : fs::directory_iterator("/proc")) {
    const std::string name = e.path().filename().string();
    if (name.empty() || !std::all_of(name.begin(), name.end(), ::isdigit))
      continue;
    std::ifstream st(e.path() / "stat");
    std::string line;
    if (!std::getline(st, line)) continue;
    auto rp = line.rfind(')');
    if (rp == std::string::npos) continue;
    std::istringstream rest(line.substr(rp + 2));
    std::string state;
    pid_t ppid = 0;
    rest >> state >> ppid;
    boost::system::error_code ec;
    auto exe = fs::read_symlink(e.path() / "exe", ec);
    if (ppid == ::getpid() && !ec &&
        exe.filename().string() == fs::path(childBin).filename().string())
      children.push_back(static_cast<pid_t>(std::stoi(name)));
  }
  BOOST_REQUIRE_EQUAL(children.size(), 1u);

  const std::string dataDir = fs::weakly_canonical(tempDir).string();
  for (const auto& [fd, target] : fdTargets(
         fs::path("/proc") / std::to_string(children[0]) / "fd")) {
    if (fd <= 2) continue;
    BOOST_TEST_INFO("child fd " << fd << " -> " << target);
    BOOST_CHECK(!serverSockets.count(target));
    BOOST_CHECK(target.rfind(dataDir, 0) != 0);
  }

  CES_REQUIRE_OK(cc.kill(instId));
  cc.disconnect();
}

BOOST_AUTO_TEST_CASE(InstanceRecordExposesProgramPubkey) {
  CES_REQUIRE_OK(createSource(ownerKey, ownerPath, 1'000'000));

  CesComputeClient cc;
  cc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(cc.connect("localhost", rpcPort, ownerKey));

  uint64_t instId = 0, startedAt = 0;
  CES_REQUIRE_OK(cc.launch(ownerPath, instId, startedAt));

  const std::array<uint8_t, 32> zero{};

  CesComputeClient::InstanceInfo s;
  CES_REQUIRE_OK(cc.stat(instId, s));
  BOOST_CHECK(s.programPubkey != zero);

  std::vector<CesComputeClient::InstanceInfo> list;
  CES_REQUIRE_OK(cc.list(list));
  BOOST_REQUIRE_EQUAL(list.size(), 1u);
  BOOST_CHECK(list[0].programPubkey == s.programPubkey);

  std::vector<CesComputeClient::InstanceInfo> insts;
  CES_REQUIRE_OK(cc.instances(ownerPath, insts));
  BOOST_REQUIRE_EQUAL(insts.size(), 1u);
  BOOST_CHECK(insts[0].programPubkey == s.programPubkey);

  cc.kill(instId);
  cc.disconnect();
}

BOOST_AUTO_TEST_CASE(LaunchNotOwner) {
  CES_REQUIRE_OK(createSource(ownerKey, ownerPath, 1'000'000));

  // Connect as otherKey (not the file's owner) and try to launch.
  CesComputeClient cc;
  cc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(cc.connect("localhost", rpcPort, otherKey));

  uint64_t instId = 0, startedAt = 0;
  uint8_t rc = cc.launch(ownerPath, instId, startedAt);
  CES_CHECK_RC_EQ(rc, CES_ERROR_NOT_OWNER);

  cc.disconnect();
}

BOOST_AUTO_TEST_CASE(LaunchFundTooLow) {
  // 1 credit covers neither a 15-min upfront nor the rent.
  CES_REQUIRE_OK(createSource(ownerKey, ownerPath, 1));

  CesComputeClient cc;
  cc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(cc.connect("localhost", rpcPort, ownerKey));

  uint64_t instId = 0, startedAt = 0;
  uint8_t rc = cc.launch(ownerPath, instId, startedAt);
  CES_CHECK_RC_EQ(rc, CES_ERROR_COMPUTE_FUND_TOO_LOW);

  cc.disconnect();
}

BOOST_AUTO_TEST_CASE(LaunchMintsFreshIdEachTime) {
  // Per-source idempotency was dropped: every launch returns a new
  // pid. Multiple instances of the same source coexist up to
  // the configured cap.
  CES_REQUIRE_OK(createSource(ownerKey, ownerPath, 10'000'000));

  CesComputeClient cc;
  cc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(cc.connect("localhost", rpcPort, ownerKey));

  uint64_t a = 0, as = 0, b = 0, bs = 0;
  CES_REQUIRE_OK(cc.launch(ownerPath, a, as));
  CES_REQUIRE_OK(cc.launch(ownerPath, b, bs));
  BOOST_CHECK(a != 0 && b != 0);
  BOOST_CHECK(a != b);

  std::vector<CesComputeClient::InstanceInfo> list;
  CES_REQUIRE_OK(cc.list(list));
  BOOST_REQUIRE_EQUAL(list.size(), 2u);

  CES_REQUIRE_OK(cc.kill(a));
  CES_REQUIRE_OK(cc.kill(b));
  cc.disconnect();
}

BOOST_AUTO_TEST_CASE(KillInstanceNotFound) {
  CesComputeClient cc;
  cc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(cc.connect("localhost", rpcPort, ownerKey));

  uint8_t rc = cc.kill(/*bogus*/ 99999);
  CES_CHECK_RC_EQ(rc, CES_ERROR_COMPUTE_INSTANCE_NOT_FOUND);

  cc.disconnect();
}

BOOST_AUTO_TEST_CASE(StatUnknownIdNotFound) {
  // STAT is ID-keyed now. There is no path-based "is anyone running this?"
  // query — that would need a new LIST-by-path verb if we ever want it.
  CesComputeClient cc;
  cc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(cc.connect("localhost", rpcPort, ownerKey));

  CesComputeClient::InstanceInfo info;
  uint8_t rc = cc.stat(/*bogus*/ 99999, info);
  CES_CHECK_RC_EQ(rc, CES_ERROR_COMPUTE_INSTANCE_NOT_FOUND);

  cc.disconnect();
}

BOOST_AUTO_TEST_CASE(ListFiltersByOwner) {
  CES_REQUIRE_OK(createSource(ownerKey, ownerPath, 1'000'000));

  std::string otherPath = "/h/" + otherKey.getPublicKeyHexStr() + "/p.bin";
  CES_REQUIRE_OK(createSource(otherKey, otherPath, 1'000'000));

  // Two clients — the bind contract binds one signer per channel.
  CesComputeClient ccOwner, ccOther;
  ccOwner.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  ccOther.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(ccOwner.connect("localhost", rpcPort, ownerKey));
  CES_REQUIRE_OK(ccOther.connect("localhost", rpcPort, otherKey));

  uint64_t a = 0, as = 0, b = 0, bs = 0;
  CES_REQUIRE_OK(ccOwner.launch(ownerPath, a, as));
  CES_REQUIRE_OK(ccOther.launch(otherPath, b, bs));

  std::vector<CesComputeClient::InstanceInfo> list;
  CES_REQUIRE_OK(ccOwner.list(list));
  BOOST_REQUIRE_EQUAL(list.size(), 1u);
  BOOST_CHECK_EQUAL(list[0].pid, a);

  list.clear();
  CES_REQUIRE_OK(ccOther.list(list));
  BOOST_REQUIRE_EQUAL(list.size(), 1u);
  BOOST_CHECK_EQUAL(list[0].pid, b);

  CES_REQUIRE_OK(ccOwner.kill(a));
  CES_REQUIRE_OK(ccOther.kill(b));
  ccOwner.disconnect();
  ccOther.disconnect();
}

BOOST_AUTO_TEST_CASE(InstancesIsPublicAndEnumeratesIds) {
  // Owner launches two instances of the same source; a different
  // signer (no ownership) calls instances(path) and gets both ids.
  // Verifies (1) public access — no owner check — and (2) that
  // multi-instance is correctly reported.
  CES_REQUIRE_OK(createSource(ownerKey, ownerPath, 10'000'000));

  CesComputeClient ccOwner;
  ccOwner.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(ccOwner.connect("localhost", rpcPort, ownerKey));

  uint64_t a = 0, as = 0, b = 0, bs = 0;
  CES_REQUIRE_OK(ccOwner.launch(ownerPath, a, as));
  CES_REQUIRE_OK(ccOwner.launch(ownerPath, b, bs));
  BOOST_REQUIRE(a != 0 && b != 0 && a != b);

  // Stranger queries — must succeed without owning the source.
  CesComputeClient ccStranger;
  ccStranger.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(ccStranger.connect("localhost", rpcPort, otherKey));

  std::vector<CesComputeClient::InstanceInfo> ids;
  CES_REQUIRE_OK(ccStranger.instances(ownerPath, ids));
  BOOST_REQUIRE_EQUAL(ids.size(), 2u);
  std::set<uint64_t> got;
  for (auto& e : ids) got.insert(e.pid);
  BOOST_CHECK_EQUAL(got.count(a), 1u);
  BOOST_CHECK_EQUAL(got.count(b), 1u);

  // Empty path → empty list (no error).
  std::vector<CesComputeClient::InstanceInfo> empty;
  CES_REQUIRE_OK(ccStranger.instances(
    "/h/0123456789abcdef0123456789abcdef"
    "0123456789abcdef0123456789abcdef/nope.lua",
    empty));
  BOOST_CHECK_EQUAL(empty.size(), 0u);

  // After kill, count drops.
  CES_REQUIRE_OK(ccOwner.kill(a));
  ids.clear();
  CES_REQUIRE_OK(ccStranger.instances(ownerPath, ids));
  BOOST_REQUIRE_EQUAL(ids.size(), 1u);
  BOOST_CHECK_EQUAL(ids[0].pid, b);

  CES_REQUIRE_OK(ccOwner.kill(b));
  ccOwner.disconnect();
  ccStranger.disconnect();
}

BOOST_AUTO_TEST_CASE(StatIsPublicAcrossSigners) {
  // STAT is public: a signer who does NOT own the source file can still
  // inspect a live instance (id, uptime, ports). This is the inspectability
  // contract the web gateway relies on. (Ports are 0 here — the fixture
  // configures no compute port range — but the record must come back OK.)
  CES_REQUIRE_OK(createSource(ownerKey, ownerPath, 10'000'000));

  CesComputeClient ccOwner;
  ccOwner.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(ccOwner.connect("localhost", rpcPort, ownerKey));
  uint64_t id = 0, startedAt = 0;
  CES_REQUIRE_OK(ccOwner.launch(ownerPath, id, startedAt));
  BOOST_REQUIRE(id != 0);

  // A stranger (does not own ownerPath) stats it — must succeed.
  CesComputeClient ccStranger;
  ccStranger.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(ccStranger.connect("localhost", rpcPort, otherKey));

  CesComputeClient::InstanceInfo info;
  CES_REQUIRE_OK(ccStranger.stat(id, info));
  BOOST_CHECK_EQUAL(info.pid, id);
  BOOST_CHECK_EQUAL(info.sourceName, ownerPath);
  BOOST_CHECK_EQUAL(info.startedAtUs, startedAt);

  CES_REQUIRE_OK(ccOwner.kill(id));
  ccOwner.disconnect();
  ccStranger.disconnect();
}

BOOST_AUTO_TEST_CASE(FileDeletionKillsInstance) {
  CES_REQUIRE_OK(createSource(ownerKey, ownerPath, 1'000'000));

  CesComputeClient cc;
  cc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(cc.connect("localhost", rpcPort, ownerKey));

  uint64_t instId = 0, startedAt = 0;
  CES_REQUIRE_OK(cc.launch(ownerPath, instId, startedAt));

  // Explicitly delete the source file via the file handler.
  CES_REQUIRE_OK(deleteSource(ownerKey, ownerPath));

  // The deletion ends the instance of the file.
  BOOST_CHECK(waitInstanceGone(*server, instId));

  // LIST on the owner key must show no instances referencing the
  // deleted source.
  std::vector<CesComputeClient::InstanceInfo> list;
  CES_REQUIRE_OK(cc.list(list));
  for (auto& e : list) {
    BOOST_CHECK(e.sourceName != ownerPath);
  }

  cc.disconnect();
}

// Cap is enforced against registered + in-flight launches: launching up
// to computeMaxInstances (8 in this fixture) succeeds, the next is
// rejected, and freeing one (KILL) makes room again. Guards C3 — the
// pending-launch reservation must release exactly on registration so the
// boundary launch isn't double-counted and rejected one early.
BOOST_AUTO_TEST_CASE(LaunchRespectsInstanceCap) {
  CES_REQUIRE_OK(createSource(ownerKey, ownerPath, 1'000'000'000));

  CesComputeClient cc;
  cc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(cc.connect("localhost", rpcPort, ownerKey));

  // Fill the cap (computeMaxInstances = 8).
  std::vector<uint64_t> ids;
  for (int i = 0; i < 8; ++i) {
    uint64_t id = 0, started = 0;
    CES_REQUIRE_OK(cc.launch(ownerPath, id, started));
    BOOST_CHECK(id > 0);
    ids.push_back(id);
  }

  // One past the cap is rejected.
  uint64_t overId = 0, overStarted = 0;
  uint8_t rc = cc.launch(ownerPath, overId, overStarted);
  BOOST_CHECK_MESSAGE(rc == CES_ERROR_COMPUTE_MAX_INSTANCES,
                      "expected MAX_INSTANCES, got " << int(rc));

  // Free a slot, then a launch fits again.
  CES_REQUIRE_OK(cc.kill(ids[0]));
  uint64_t againId = 0, againStarted = 0;
  CES_REQUIRE_OK(cc.launch(ownerPath, againId, againStarted));
  BOOST_CHECK(againId > 0);

  cc.disconnect();
}

// STAT is public even to a signer that has NO account on the ledger. The
// stranger here is never funded (no _brr), so its origin is absent; the
// charge path must take the allowMissingOrigin branch and still return OK
// rather than CES_ERROR_ORIGIN_NOT_FOUND. This is the inspectability
// contract the web gateway relies on for account-less callers.
BOOST_AUTO_TEST_CASE(StatByUnfundedSignerIsPublic) {
  CES_REQUIRE_OK(createSource(ownerKey, ownerPath, 10'000'000));

  CesComputeClient ccOwner;
  ccOwner.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(ccOwner.connect("localhost", rpcPort, ownerKey));
  uint64_t id = 0, startedAt = 0;
  CES_REQUIRE_OK(ccOwner.launch(ownerPath, id, startedAt));
  BOOST_REQUIRE(id != 0);

  // Brand-new key, deliberately never funded -> no account cell exists.
  KeyPair unfundedKey;
  CesComputeClient ccUnfunded;
  ccUnfunded.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(ccUnfunded.connect("localhost", rpcPort, unfundedKey));

  CesComputeClient::InstanceInfo info;
  CES_REQUIRE_OK(ccUnfunded.stat(id, info));
  BOOST_CHECK_EQUAL(info.pid, id);
  BOOST_CHECK_EQUAL(info.sourceName, ownerPath);

  CES_REQUIRE_OK(ccOwner.kill(id));
  ccOwner.disconnect();
  ccUnfunded.disconnect();
}

// /s/instances.html: the pre-computed public catalog of /s/-sourced
// instances, regenerated at every /s/ pid-set change. Boot writes it (empty
// here: no [extension] entries), an extension launch adds its row, killing
// the instance removes it. Non-/s/ instances never appear.
BOOST_AUTO_TEST_CASE(InstanceCatalogTracksServerZonePidSet) {
  const fs::path catalog =
    fs::path(server->_config().cesFileStoreDir) / "s" / "instances.html";
  auto readCatalog = [&]() -> std::string {
    std::ifstream f(catalog, std::ios::binary);
    std::ostringstream ss;
    ss << f.rdbuf();
    return ss.str();
  };

  // Boot generated the empty catalog.
  BOOST_REQUIRE(waitUntil([&]() { return fs::exists(catalog); }));
  BOOST_CHECK(readCatalog().find("No public instances") != std::string::npos);

  // A non-/s/ instance must not appear.
  CES_REQUIRE_OK(createSource(ownerKey, ownerPath, 1'000'000));
  CesComputeClient cc;
  cc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(cc.connect("localhost", rpcPort, ownerKey));
  uint64_t homePid = 0, s = 0;
  CES_REQUIRE_OK(cc.launch(ownerPath, homePid, s));
  BOOST_CHECK(readCatalog().find("/h/") == std::string::npos);

  // An /s/ extension launch adds its row.
  BOOST_REQUIRE(server->fileHandler()->writeServerFile("/s/cat.lua", "-- x"));
  CES_REQUIRE_OK(runSync(server->_rpcTaskIOExecutor(), [&] {
    return server->computeHandler()->launchInternal("/s/cat.lua");
  }));
  BOOST_REQUIRE(waitUntil(
    [&]() { return readCatalog().find("/s/cat.lua") != std::string::npos; }));
  BOOST_CHECK(readCatalog().find("/h/") == std::string::npos);

  // Killing it removes the row.
  server->computeHandler()->killBySource("/s/cat.lua");
  BOOST_REQUIRE(waitUntil(
    [&]() { return readCatalog().find("/s/cat.lua") == std::string::npos; }));
  BOOST_CHECK(readCatalog().find("No public instances") != std::string::npos);

  cc.disconnect();
}

// The links of the catalog keep the brackets of an IPv6 address.
BOOST_AUTO_TEST_CASE(TheCatalogLinksToAnIpv6Address) {
  const fs::path dir = makeUniqueTempDir("catalog_ipv6");
  minx::Hash priv;
  priv.fill(0xED);
  CesConfig cfg = makeTestConfig(dir, priv, std::numeric_limits<uint64_t>::max());
  cfg.rpcPort = 0;
  cfg.rpcAutoPort = true;
  cfg.cesplexMounts = {{"/ces/file/1", "builtin:file"}, {"/ces/compute/1", "builtin:compute"}};
  cfg.cesFileStoreMaxBytes = 16ull * 1024 * 1024;
  cfg.computeMaxInstances = 1;
  cfg.cesComputeChildBinary = childBin;
  cfg.cesComputeWorkDir = (dir / "cescompute").string();
  cfg.serverName = "[2001:db8::5]:53830";
  {
    CesServer s(cfg);
    BOOST_REQUIRE(s.start(0) > 0);
    BOOST_REQUIRE(s.fileHandler()->writeServerFile("/s/cat.lua", "-- x"));
    CES_REQUIRE_OK(runSync(s._rpcTaskIOExecutor(), [&] {
      return s.computeHandler()->launchInternal("/s/cat.lua");
    }));
    std::string page;
    BOOST_CHECK(waitUntil([&] {
      std::ifstream f(fs::path(s._config().cesFileStoreDir) / "s" / "instances.html",
                      std::ios::binary);
      std::ostringstream all;
      all << f.rdbuf();
      page = all.str();
      return page.find("/s/cat.lua") != std::string::npos;
    }));
    BOOST_CHECK_MESSAGE(page.find("lua://1@[2001:db8::5]:") != std::string::npos, page);
  }
  boost::system::error_code ec;
  fs::remove_all(dir, ec);
}

// The source of a program goes to the child in one frame of at most 2 MiB. A
// larger file can never run, so LAUNCH refuses it and starts nothing.
BOOST_AUTO_TEST_CASE(LaunchRefusesASourceThatDoesNotFitAFrame) {
  CesFileClient fc;
  fc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(fc.connect("localhost", rpcPort, ownerKey));
  uint64_t bal = 0, cost = 0, size = 0;
  CES_REQUIRE_OK(fc.create(ownerPath, /*size=*/3ull * 1024 * 1024,
                           /*pricePerKb=*/0, /*deposit=*/1'000'000, bal, cost));

  CesComputeClient cc;
  cc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(cc.connect("localhost", rpcPort, ownerKey));
  uint64_t pid = 0, startedAt = 0;
  CES_CHECK_RC_EQ(cc.launch(ownerPath, pid, startedAt), CES_ERROR_BAD_INPUT);
  std::vector<CesComputeClient::InstanceInfo> list;
  CES_REQUIRE_OK(cc.list(list));
  BOOST_CHECK_EQUAL(list.size(), 0u);

  // The largest source that fits still starts.
  CES_REQUIRE_OK(fc.resize(ownerPath, 2ull * 1024 * 1024 - 4096, size));
  CES_REQUIRE_OK(cc.launch(ownerPath, pid, startedAt));
  BOOST_CHECK(pid > 0);
  CES_REQUIRE_OK(cc.kill(pid));
  fc.disconnect();
  cc.disconnect();
}

namespace {
// A program that ends by a signal at once, with no core dump.
struct CrashingChild {
  fs::path dir = makeUniqueTempDir("crash_child");
  std::string bin = (dir / "child").string();
  CrashingChild() {
    std::ofstream(bin) << "#!/bin/sh\nkill -USR1 $$\n";
    fs::permissions(bin, fs::owner_all);
  }
  ~CrashingChild() {
    boost::system::error_code ec;
    fs::remove_all(dir, ec);
  }
};
struct CrashingChildFixture : CrashingChild, TestIsTheChildFixture {
  CrashingChildFixture() : TestIsTheChildFixture(bin) {}
};
}  // namespace

// The server counts a child that ended by a signal, also when it sees the end of
// the socket first. That is the normal order, because the supervisor looks each 60 s.
BOOST_FIXTURE_TEST_CASE(ACrashOfAChildIsCounted, CrashingChildFixture) {
  uint64_t pid = 0;
  {
    ChildSocket child;
    pid = launch(child);
    siginfo_t end{};
    BOOST_REQUIRE_EQUAL(::waitid(P_PID, server->computeHandler()->testInstanceOsPid(pid), &end,
                                 WEXITED | WNOWAIT), 0);
  }
  BOOST_REQUIRE(waitInstanceGone(*server, pid));
  BOOST_CHECK_EQUAL(server->computeHandler()->crashedCount(), 1u);
}

// A killed process that ends after the short wait of the server is collected later,
// and does not stay as a dead process.
BOOST_AUTO_TEST_CASE(AChildThatEndsLateIsCollected) {
  CES_REQUIRE_OK(createSource(ownerKey, ownerPath, 1'000'000));
  CesComputeClient cc;
  cc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(cc.connect("localhost", rpcPort, ownerKey));
  uint64_t pid = 0, startedAt = 0;
  CES_REQUIRE_OK(cc.launch(ownerPath, pid, startedAt));
  auto* compute = server->computeHandler();
  const pid_t child = compute->testInstanceOsPid(pid);
  BOOST_REQUIRE_GT(child, 0);
  runSync(server->_rpcTaskIOExecutor(),
          [&] { compute->testSetReapWait(std::chrono::milliseconds(0)); });
  CES_REQUIRE_OK(cc.kill(pid));
  siginfo_t end{};
  ::waitid(P_PID, child, &end, WEXITED | WNOWAIT);   // an idle check can have it already
  compute->testForceIdleCheck();
  BOOST_CHECK_EQUAL(::waitpid(child, nullptr, WNOHANG), -1);
  cc.disconnect();
}

// The day field of an asset has 12 bits. A mint with more days fills the field,
// and does not wrap to a short life.
BOOST_FIXTURE_TEST_CASE(AMintWithTooManyDaysIsCapped, TestIsTheChildFixture) {
  server->_brr(ownerKey.getPublicKeyAsHash(), 1'000'000'000'000);
  server->_drainLogic();
  CesFileClient fc;
  fc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(fc.connect("localhost", rpcPort, ownerKey));
  uint64_t bal = 0;
  CES_REQUIRE_OK(fc.deposit(ownerPath, 900'000'000'000, bal));
  fc.disconnect();

  ChildSocket child;
  launch(child);
  minx::Hash id{};
  id.fill(0x51);
  const minx::Hash player = otherKey.getPublicKeyAsHash();
  ces::Bytes args(id.begin(), id.end());
  args.insert(args.end(), player.begin(), player.end());
  ces::Buffer::put<uint16_t>(args, 5000);
  constexpr uint16_t kAuthenticAssetCreate = 0x0220;
  const ces::Bytes ok{CES_OK};
  BOOST_REQUIRE(child.call(1, kAuthenticAssetCreate, args) == ok);

  CesClient query(testServerEp(serverPort), false);
  query.start(0);
  query.setKey(otherKey);
  BOOST_REQUIRE(query.connect());
  std::vector<AssetEntry> found;
  CES_REQUIRE_OK(query.queryAssetSigned(id, 0, found));
  query.stop();
  BOOST_REQUIRE_EQUAL(found.size(), 1u);
  BOOST_CHECK_EQUAL(assetDays(found[0].balance), 0x0FFF);
}

// A kv store is a directory and no program. LAUNCH refuses it, also when its
// account has credits, and it leaves no socket behind.
BOOST_AUTO_TEST_CASE(LaunchRefusesAStoreWithCredits) {
  const std::string kv = "/h/" + ownerKey.getPublicKeyHexStr() + "/x.kv";
  const minx::Hash owner = ownerKey.getPublicKeyAsHash();
  FileExecReq r;
  r.verb = 0x0b;   // KV_CREATE
  r.name = kv;
  r.sourceName = "/s/none";   // no bill
  std::memcpy(r.ownerPubkey.data(), owner.data(), 32);
  r.payByAccount = true;
  r.payerAccount = r.ownerPubkey;
  std::promise<uint8_t> made;
  server->fileHandler()->exec(
    r, [&](FileExecResp resp) { made.set_value(resp.status); },
    server->_rpcTaskIOExecutor());
  CES_REQUIRE_OK(made.get_future().get());

  std::array<uint8_t, 32> prog{};
  BOOST_REQUIRE(server->fileHandler()->readProgramPubkey(kv, prog));
  minx::Hash pk{};
  std::memcpy(pk.data(), prog.data(), 32);
  server->_brr(pk, 1'000'000);
  server->_drainLogic();

  CesComputeClient cc;
  cc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(cc.connect("localhost", rpcPort, ownerKey));
  uint64_t pid = 0, startedAt = 0;
  CES_CHECK_RC_EQ(cc.launch(kv, pid, startedAt), CES_ERROR_BAD_INPUT);
  size_t sockets = 0;
  for (const auto& e : fs::directory_iterator(tempDir / "cescompute"))
    if (e.path().extension() == ".sock") ++sockets;
  BOOST_CHECK_EQUAL(sockets, 0u);
  cc.disconnect();
}

BOOST_AUTO_TEST_SUITE_END()

// ---------------------------------------------------------------------------
// Standalone: bind-prereq refusal.
// ---------------------------------------------------------------------------
//
// A server configured with compute mount but NOT file mount should
// leave the compute handler unbound. An inbound select for
// "/ces/compute/1" passes CesPlex (binding exists) but the handler's
// serve() sees no bound server and drops — client reads zero bytes.

BOOST_AUTO_TEST_CASE(ComputeBindRequiresFileHandler) {
  fs::path tmp = makeUniqueTempDir("compute_e2e_no_file");

  minx::Hash priv; priv.fill(0xDD);
  CesConfig cfg = makeTestConfig(
    tmp, priv, std::numeric_limits<uint64_t>::max());

  cfg.rpcPort = 0;
  cfg.rpcAutoPort = true;
  cfg.cesplexMounts = {
    // compute mount present, file mount ABSENT
    {"/ces/compute/1", "builtin:compute"},
  };
  cfg.computeMaxInstances = 4;
  cfg.cesComputeChildBinary = ces::e2e::findBinary("cescompmockd");
  cfg.cesComputeWorkDir = (tmp / "cescompute").string();

  auto server = std::make_unique<CesServer>(cfg);
  server->start(0);

  // A compute-select against this server should succeed at the
  // CesPlex layer (binding present) but the handler will drop the
  // channel because its bind failed. A LAUNCH verb from the client
  // will hit read EOF and return INTERNAL.
  CesComputeClient cc;
  cc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  KeyPair someKey;
  uint8_t rc = cc.connect("localhost", server->_rpcBoundPort(), someKey);
  // Select itself succeeds (handler is registered even when unbound).
  CES_REQUIRE_OK(rc);

  uint64_t instId = 0, startedAt = 0;
  rc = cc.launch("/p/nope.bin", instId, startedAt);
  BOOST_CHECK_MESSAGE(rc != CES_OK,
                      "LAUNCH must fail without a bound server");

  cc.disconnect();
  server->stop();
  boost::system::error_code ec;
  fs::remove_all(tmp, ec);
}

// A ces that runs as root needs another user for its programs. start() refuses
// without one, as the config template says.
BOOST_AUTO_TEST_CASE(ComputeOfARootServerNeedsItsUser) {
  BOOST_CHECK(!computeUserError(/*cesIsRoot=*/true, "no-such-user-ces").empty());
  BOOST_CHECK(!computeUserError(true, "").empty());
  BOOST_CHECK(!computeUserError(true, "root").empty());
  BOOST_CHECK_EQUAL(computeUserError(false, "no-such-user-ces"), "");
}

// A server whose compute did not start takes no launch, and no fee. Here the
// parent of the work directory is a file, so the directory cannot be made.
BOOST_AUTO_TEST_CASE(ComputeThatDidNotStartTakesNoLaunch) {
  fs::path tmp = makeUniqueTempDir("compute_e2e_refused");
  std::ofstream((tmp / "file").string()) << "x";

  minx::Hash priv; priv.fill(0xCB);
  CesConfig cfg = makeTestConfig(
    tmp, priv, std::numeric_limits<uint64_t>::max());
  cfg.rpcPort = 0;
  cfg.rpcAutoPort = true;
  cfg.cesplexMounts = {
    {"/ces/file/1",    "builtin:file"},
    {"/ces/compute/1", "builtin:compute"},
  };
  cfg.cesFileStoreMaxBytes = 128ull * 1024 * 1024;
  cfg.feeFileRent = 1;
  cfg.computeMaxInstances = 8;
  cfg.feeComputeSlotSec = 1;
  cfg.cesComputeChildBinary = ces::e2e::findBinary("cescompmockd");
  cfg.cesComputeWorkDir = (tmp / "file" / "work").string();

  auto server = std::make_unique<CesServer>(cfg);
  server->start(0);
  const uint16_t rpcPort = server->_rpcBoundPort();
  BOOST_REQUIRE(rpcPort > 0);

  KeyPair ownerKey;
  server->_brr(ownerKey.getPublicKeyAsHash(), 10'000'000'000);
  server->_drainLogic();
  const std::string path = "/h/" + ownerKey.getPublicKeyHexStr() + "/prog.bin";

  CesFileClient fc;
  fc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(fc.connect("localhost", rpcPort, ownerKey));
  uint64_t balance = 0, cost = 0;
  CES_REQUIRE_OK(fc.create(path, /*size=*/1, /*pricePerKb=*/0,
                           /*deposit=*/1'000'000, balance, cost));

  CesComputeClient cc;
  cc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(cc.connect("localhost", rpcPort, ownerKey));
  uint64_t pid = 0, startedAt = 0;
  CES_CHECK_RC_EQ(cc.launch(path, pid, startedAt), CES_ERROR_COMPUTE_DISABLED);

  CesFileClient::StatInfo info;
  CES_REQUIRE_OK(fc.stat(path, info));
  BOOST_CHECK_EQUAL(info.fileBalance, balance);

  cc.disconnect();
  fc.disconnect();
  server->stop();
  boost::system::error_code ec;
  fs::remove_all(tmp, ec);
}

// ---------------------------------------------------------------------------
// Standalone: a child that never connects back must not wedge the strand.
// ---------------------------------------------------------------------------
//
// Regression for the synchronous poll()-accept that used to block
// rpcTaskIO_ for up to kAcceptTimeoutMs on every LAUNCH. The accept is
// now async + deadline-bounded: a child that fails to connect back (here
// a nonexistent child binary, so the forked child's execvp fails and it
// exits immediately) makes LAUNCH return an error at the deadline, leaks
// no instance, and leaves the channel responsive to further verbs.

BOOST_AUTO_TEST_CASE(ComputeLaunchAcceptTimeoutIsClean) {
  fs::path tmp = makeUniqueTempDir("compute_e2e_accept_timeout");

  minx::Hash priv; priv.fill(0xCC);
  CesConfig cfg = makeTestConfig(
    tmp, priv, std::numeric_limits<uint64_t>::max());

  cfg.rpcPort = 0;
  cfg.rpcAutoPort = true;
  cfg.cesplexMounts = {
    {"/ces/file/1",    "builtin:file"},
    {"/ces/compute/1", "builtin:compute"},
  };
  cfg.cesFileStoreMaxBytes = 128ull * 1024 * 1024;
  cfg.feeFileRent = 1;
  cfg.computeMaxInstances = 8;
  cfg.feeComputeSlotSec = 1;
  // Nonexistent child binary: fork() succeeds, the child's execvp fails
  // and it exits without ever connecting back, so the accept must hit
  // its deadline rather than a connection.
  cfg.cesComputeChildBinary = (tmp / "no_such_child_binary").string();
  cfg.cesComputeWorkDir = (tmp / "cescompute").string();

  auto server = std::make_unique<CesServer>(cfg);
  server->start(0);
  uint16_t rpcPort = server->_rpcBoundPort();
  BOOST_REQUIRE(rpcPort > 0);

  KeyPair ownerKey;
  server->_brr(ownerKey.getPublicKeyAsHash(), 10'000'000'000);
  std::string ownerPath = "/h/" + ownerKey.getPublicKeyHexStr() + "/prog.bin";

  server->_drainLogic();

  runSync(server->_rpcTaskIOExecutor(), [&] {
    server->computeHandler()->testSetAcceptTimeout(std::chrono::milliseconds(20));
  });

  // Source file, funded so the upfront commitment fee clears.
  uint64_t outBal = 0;
  {
    CesFileClient fc;
    fc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
    CES_REQUIRE_OK(fc.connect("localhost", rpcPort, ownerKey));
    uint64_t outCost = 0;
    CES_REQUIRE_OK(fc.create(ownerPath, /*size=*/1, /*pricePerKb=*/0,
                             /*deposit=*/1'000'000,
                             outBal, outCost));
    fc.disconnect();
  }

  CesComputeClient cc;
  cc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(cc.connect("localhost", rpcPort, ownerKey));

  uint64_t instId = 0, startedAt = 0;
  uint8_t rc = cc.launch(ownerPath, instId, startedAt);
  BOOST_CHECK_MESSAGE(rc != CES_OK,
                      "LAUNCH must fail when the child never connects back");

  // Strand not wedged: a follow-up verb on the same channel still
  // answers, and no ghost instance was registered for the source.
  std::vector<CesComputeClient::InstanceInfo> insts;
  CES_REQUIRE_OK(cc.list(insts));
  BOOST_CHECK_EQUAL(insts.size(), 0u);

  std::vector<CesComputeClient::InstanceInfo> ids;
  CES_REQUIRE_OK(cc.instances(ownerPath, ids));
  BOOST_CHECK_EQUAL(ids.size(), 0u);

  // No program ran, so the upfront fee is back in the balance of the file.
  {
    CesFileClient fc;
    fc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
    CES_REQUIRE_OK(fc.connect("localhost", rpcPort, ownerKey));
    CesFileClient::StatInfo info;
    CES_REQUIRE_OK(fc.stat(ownerPath, info));
    BOOST_CHECK_EQUAL(info.fileBalance, outBal);
    fc.disconnect();
  }

  cc.disconnect();
  server->stop();
  boost::system::error_code ec;
  fs::remove_all(tmp, ec);
}

// ---------------------------------------------------------------------------
// Standalone: each LAUNCH is independently charged (not NONCELESS-deduped).
// ---------------------------------------------------------------------------
//
// Regression for C4. Two LAUNCHes of the same source on one channel are two
// operations: the salt of the envelope gives each one its own signature. So the
// signer's account is debited feeQuery on BOTH launches. Discount is pinned off
// so feeQuery is exact.
BOOST_AUTO_TEST_CASE(LaunchIsNotDeduped) {
  fs::path tmp = makeUniqueTempDir("compute_e2e_launch_charge");

  minx::Hash priv; priv.fill(0xBB);
  CesConfig cfg = makeTestConfig(
    tmp, priv, std::numeric_limits<uint64_t>::max());

  cfg.rpcPort = 0;
  cfg.rpcAutoPort = true;
  cfg.cesplexMounts = {
    {"/ces/file/1",    "builtin:file"},
    {"/ces/compute/1", "builtin:compute"},
  };
  cfg.cesFileStoreMaxBytes = 128ull * 1024 * 1024;
  cfg.feeFileRent = 1;
  cfg.computeMaxInstances = 8;
  cfg.feeComputeSlotSec = 1;
  // Full fees: pin the load discount off so feeQuery is charged exactly.
  cfg.feeDiscountEnabled = false;
  cfg.feeQuery = 1'000'000;
  cfg.cesComputeChildBinary = ces::e2e::findBinary("cescompmockd");
  cfg.cesComputeWorkDir = (tmp / "cescompute").string();

  auto server = std::make_unique<CesServer>(cfg);
  server->start(0);
  uint16_t rpcPort = server->_rpcBoundPort();
  BOOST_REQUIRE(rpcPort > 0);

  KeyPair ownerKey;
  server->_brr(ownerKey.getPublicKeyAsHash(), 10'000'000'000);
  std::string ownerPath = "/h/" + ownerKey.getPublicKeyHexStr() + "/prog.bin";

  server->_drainLogic();

  // Source, funded so the per-launch upfront (from file_balance, not the
  // account) never limits us — the account only pays feeQuery per launch.
  {
    CesFileClient fc;
    fc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
    CES_REQUIRE_OK(fc.connect("localhost", rpcPort, ownerKey));
    uint64_t outBal = 0, outCost = 0;
    CES_REQUIRE_OK(fc.create(ownerPath, /*size=*/1, /*pricePerKb=*/0,
                             /*deposit=*/1'000'000'000,
                             outBal, outCost));
    fc.disconnect();
  }

  CesComputeClient cc;
  cc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(cc.connect("localhost", rpcPort, ownerKey));

  const minx::Hash ownerPk = ownerKey.getPublicKeyAsHash();
  int64_t bal0 = server->_l2ProgramAccountBalanceSync(ownerPk);

  // Two LAUNCHes of the SAME path on the SAME channel → identical sig.
  uint64_t a = 0, as = 0, b = 0, bs = 0;
  CES_REQUIRE_OK(cc.launch(ownerPath, a, as));
  CES_REQUIRE_OK(cc.launch(ownerPath, b, bs));
  BOOST_CHECK(a != 0 && b != 0 && a != b);   // two distinct instances

  int64_t bal1 = server->_l2ProgramAccountBalanceSync(ownerPk);
  // Both launches charged feeQuery: the dedup did NOT skip the second.
  BOOST_CHECK_EQUAL(bal0 - bal1, int64_t(2) * int64_t(cfg.feeQuery));

  cc.disconnect();
  server->stop();
  boost::system::error_code ec;
  fs::remove_all(tmp, ec);
}

// ---------------------------------------------------------------------------
// Static compute port range — allocation, free-on-kill reuse, exhaustion.
// ---------------------------------------------------------------------------
//
// These exercise the server-side allocator only (mock children don't bind
// the port). The instance's assigned port is read via the
// _computeTestInstanceClientPort hook.

BOOST_AUTO_TEST_SUITE(ComputePortTests)

namespace {
// A compute server with a configured static port range and one shared
// source file. Instances launch from it, each claiming a server-assigned
// port from [base, base + count - 1]. `count` is independent of the
// instance cap `maxInst`.
struct PortServer {
  fs::path dir;
  std::unique_ptr<CesServer> server;
  uint16_t rpcPort = 0;
  uint16_t portBase = 0;   // the probed compute_port_base (0 when count==0)
  KeyPair ownerKey;
  std::string src;

  PortServer(uint16_t count, uint32_t maxInst) {
    blog::init();
    blog::set_level(blog::fatal);
    dir = makeUniqueTempDir("compute_port");
    minx::Hash priv; priv.fill(0xC7);
    CesConfig cfg = makeTestConfig(dir, priv,
                                   std::numeric_limits<uint64_t>::max());
    cfg.rpcPort = 0;
    cfg.rpcAutoPort = true;
    cfg.cesplexMounts = {
      {"/ces/file/1",    "builtin:file"},
      {"/ces/compute/1", "builtin:compute"},
    };
    cfg.cesFileStoreMaxBytes = 16ull * 1024 * 1024;
    cfg.feeFileRent = 1;
    cfg.computeMaxInstances = maxInst;
    cfg.computePortCount = count;
    cfg.computePortBase = portBase = findFreeUdpPortRange(count);  // 0 when count==0
    cfg.feeComputeSlotSec = 1;
    cfg.cesComputeChildBinary = ces::e2e::findBinary("cescompmockd");
    cfg.cesComputeWorkDir = (dir / "cescompute").string();
    server = std::make_unique<CesServer>(cfg);
    server->start(0);
    rpcPort = server->_rpcBoundPort();
    server->_brr(ownerKey.getPublicKeyAsHash(), 10'000'000'000);
    src = "/h/" + ownerKey.getPublicKeyHexStr() + "/p.bin";
    server->_drainLogic();
    CesFileClient fc;
    fc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
    CES_REQUIRE_OK(fc.connect("localhost", rpcPort, ownerKey));
    uint64_t b = 0, c = 0;
    CES_REQUIRE_OK(fc.create(src, 1, 0, 1'000'000'000,
                             b, c));
    fc.disconnect();
  }
  ~PortServer() {
    if (server) server->stop();
    boost::system::error_code ec;
    fs::remove_all(dir, ec);
  }
};
} // namespace

// Two-port allocation: each launch leases TWO ports from the range — the
// child's outbound CES-client port, then its inbound /ces/luarpc/1 host
// port — lowest-free first. KILL returns both to the pool; the next launch
// reuses the freed pair.
BOOST_AUTO_TEST_CASE(TwoPortsAllocatedAndReused) {
  PortServer ps(/*count=*/6, /*maxInst=*/8);
  CesComputeClient cc;
  cc.setServerPubkey(ps.server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(cc.connect("localhost", ps.rpcPort, ps.ownerKey));

  uint64_t a = 0, b = 0, d = 0, s = 0;
  CES_REQUIRE_OK(cc.launch(ps.src, a, s));
  CES_REQUIRE_OK(cc.launch(ps.src, b, s));
  // Both of a's ports allocated, distinct, lowest-first; b takes the next pair.
  BOOST_CHECK_EQUAL(int(ps.server->computeHandler()->testInstanceClientPort(a)), ps.portBase + 0);
  BOOST_CHECK_EQUAL(int(ps.server->computeHandler()->testInstanceRpcPort(a)),    ps.portBase + 1);
  BOOST_CHECK_EQUAL(int(ps.server->computeHandler()->testInstanceClientPort(b)), ps.portBase + 2);
  BOOST_CHECK_EQUAL(int(ps.server->computeHandler()->testInstanceRpcPort(b)),    ps.portBase + 3);

  // Kill a → frees the first pair; the next launch reuses the lowest free pair.
  CES_REQUIRE_OK(cc.kill(a));
  CES_REQUIRE_OK(cc.launch(ps.src, d, s));
  BOOST_CHECK_EQUAL(int(ps.server->computeHandler()->testInstanceClientPort(d)), ps.portBase + 0);
  BOOST_CHECK_EQUAL(int(ps.server->computeHandler()->testInstanceRpcPort(d)),    ps.portBase + 1);

  cc.disconnect();
}

// One port available ⇒ the CES port gets it, the rpc port misses (0). Both
// leases are best-effort and independent, so a partial allocation still
// launches.
BOOST_AUTO_TEST_CASE(OnePortAllocated) {
  PortServer ps(/*count=*/1, /*maxInst=*/4);
  CesComputeClient cc;
  cc.setServerPubkey(ps.server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(cc.connect("localhost", ps.rpcPort, ps.ownerKey));

  uint64_t a = 0, s = 0;
  CES_REQUIRE_OK(cc.launch(ps.src, a, s));
  BOOST_CHECK_EQUAL(int(ps.server->computeHandler()->testInstanceClientPort(a)), ps.portBase + 0);
  BOOST_CHECK_EQUAL(int(ps.server->computeHandler()->testInstanceRpcPort(a)),    0);

  cc.disconnect();
}

// No configured range ⇒ both ports 0. The instance still launches (it stays
// reachable via the server's own rpc port); the child reads 0 as "no
// network" / "hosts nothing".
BOOST_AUTO_TEST_CASE(ZeroPortsAllocated) {
  PortServer ps(/*count=*/0, /*maxInst=*/4);
  CesComputeClient cc;
  cc.setServerPubkey(ps.server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(cc.connect("localhost", ps.rpcPort, ps.ownerKey));

  uint64_t a = 0, s = 0;
  CES_REQUIRE_OK(cc.launch(ps.src, a, s));   // launch still succeeds
  BOOST_CHECK_EQUAL(int(ps.server->computeHandler()->testInstanceClientPort(a)), 0);
  BOOST_CHECK_EQUAL(int(ps.server->computeHandler()->testInstanceRpcPort(a)),    0);

  cc.disconnect();
}

// Draining the pool across instances is never a launch failure: as the
// range empties, instances get 2 ports, then 1, then 0 — all launch.
BOOST_AUTO_TEST_CASE(PortsDrainAcrossInstancesAllLaunch) {
  // 3 ports, 8 slots ⇒ instance 1 takes 2, instance 2 takes 1, instance 3
  // takes 0.
  PortServer ps(/*count=*/3, /*maxInst=*/8);
  CesComputeClient cc;
  cc.setServerPubkey(ps.server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(cc.connect("localhost", ps.rpcPort, ps.ownerKey));

  uint64_t a = 0, b = 0, cId = 0, s = 0;
  CES_REQUIRE_OK(cc.launch(ps.src, a, s));    // base+0, base+1
  CES_REQUIRE_OK(cc.launch(ps.src, b, s));    // base+2, then 0
  CES_REQUIRE_OK(cc.launch(ps.src, cId, s));  // 0, 0
  BOOST_CHECK_EQUAL(int(ps.server->computeHandler()->testInstanceClientPort(a)),   ps.portBase + 0);
  BOOST_CHECK_EQUAL(int(ps.server->computeHandler()->testInstanceRpcPort(a)),      ps.portBase + 1);
  BOOST_CHECK_EQUAL(int(ps.server->computeHandler()->testInstanceClientPort(b)),   ps.portBase + 2);
  BOOST_CHECK_EQUAL(int(ps.server->computeHandler()->testInstanceRpcPort(b)),      0);
  BOOST_CHECK_EQUAL(int(ps.server->computeHandler()->testInstanceClientPort(cId)), 0);
  BOOST_CHECK_EQUAL(int(ps.server->computeHandler()->testInstanceRpcPort(cId)),    0);

  cc.disconnect();
}

BOOST_AUTO_TEST_SUITE_END()

