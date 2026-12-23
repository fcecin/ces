/**
 * GET_INFO reply tests — verify the MINX INFO packet's CES-custom data
 * tail (min_secs_pow, pending_pows, tps, rpc_port) round-trips correctly
 * from the server's config to the client's accessors. Also covers
 * setRemoteEndpoint: moving a client to a new server and the inbound
 * address fence that drops a previous server's stragglers.
 */

#include "test_common.h"
#include "test_compute_wait.h"

#include <fcntl.h>
#include <sys/stat.h>

#include <chrono>
#include <future>
#include <limits>

// MinxInfo carrying a server key, with >= 7 bytes of data so incomingInfo
// reaches the serverKey_ assignment.
static minx::MinxInfo makeInfo(const minx::Hash& skey) {
  minx::Bytes data;
  for (int i = 0; i < 7; ++i)
    data.push_back(0);
  return minx::MinxInfo{0, 0, 0, 1, skey, data};
}

BOOST_AUTO_TEST_SUITE(GetInfoTests)

BOOST_AUTO_TEST_CASE(RpcPortRoundtrip) {
  blog::init();
  blog::set_level(blog::info);

  fs::path dir = makeUniqueTempDir("ces_getinfo");
  minx::Hash priv; priv.fill(0xAB);

  CesConfig cfg = makeTestConfig(
    dir, priv, std::numeric_limits<uint64_t>::max());
  // OS-allocated rpc port; the test reads it back via _rpcBoundPort() below.
  cfg.rpcPort = 0;
  cfg.rpcAutoPort = true;

  auto server = std::make_unique<CesServer>(cfg);
  uint16_t serverPort = server->start(0);
  BOOST_REQUIRE(serverPort != 0);
  uint16_t boundRpc = server->_rpcBoundPort();
  BOOST_REQUIRE_MESSAGE(boundRpc != 0,
    "server failed to bind rpc port — cannot test non-zero rpc_port");

  KeyPair kp;
  CesClient client(testServerEp(serverPort), false);
  client.setKey(kp);
  BOOST_REQUIRE(client.start(0));
  BOOST_REQUIRE(client.connect());

  BOOST_CHECK_EQUAL(client.getServerRpcPort(), boundRpc);

  client.disconnect();
  client.stop();
  server->stop();
  server.reset();
  boost::system::error_code ec;
  fs::remove_all(dir, ec);
}

BOOST_AUTO_TEST_CASE(RpcPortZeroWhenDisabled) {
  blog::init();
  blog::set_level(blog::info);

  fs::path dir = makeUniqueTempDir("ces_getinfo_zero");
  minx::Hash priv; priv.fill(0xCD);

  CesConfig cfg = makeTestConfig(
    dir, priv, std::numeric_limits<uint64_t>::max());
  // cfg.rpcPort left at its 0 default

  auto server = std::make_unique<CesServer>(cfg);
  uint16_t serverPort = server->start(0);
  BOOST_REQUIRE(serverPort != 0);
  BOOST_REQUIRE_EQUAL(server->_rpcBoundPort(), 0);

  KeyPair kp;
  CesClient client(testServerEp(serverPort), false);
  client.setKey(kp);
  BOOST_REQUIRE(client.start(0));
  BOOST_REQUIRE(client.connect());

  BOOST_CHECK_EQUAL(client.getServerRpcPort(), 0);

  client.disconnect();
  client.stop();
  server->stop();
  server.reset();
  boost::system::error_code ec;
  fs::remove_all(dir, ec);
}

// A server that still reads its files tells its rpc port already, so nobody takes it
// for a server with no files and no programs.
BOOST_AUTO_TEST_CASE(AStartingServerTellsItsRpcPort) {
  blog::init();
  blog::set_level(blog::info);

  fs::path dir = makeUniqueTempDir("ces_getinfo_start");
  minx::Hash priv; priv.fill(0xD4);
  CesConfig cfg = makeTestConfig(
    dir, priv, std::numeric_limits<uint64_t>::max());
  cfg.rpcPort = findFreeUdpPortRange(1);
  cfg.cesFileStoreDir = (dir / "store").string();
  cfg.cesFileStoreMaxBytes = 1 << 20;
  cfg.cesplexMounts["/ces/file/1"] = "builtin:file";
  // The store reads this file first. A pipe with no writer holds the start there.
  fs::create_directories(dir / "store");
  const std::string gate = (dir / "store" / ".store.toml").string();
  BOOST_REQUIRE_EQUAL(::mkfifo(gate.c_str(), 0600), 0);

  CesServer server(cfg);
  auto started = std::async(std::launch::async, [&] { return server.start(0); });
  uint16_t told = 0;
  if (waitUntil([&] { return server._boundPort() != 0; })) {
    KeyPair kp;
    CesClient client(testServerEp(server._boundPort()), false);
    client.setKey(kp);
    if (client.start(0) && client.connect()) told = client.getServerRpcPort();
    client.stop();
  }
  // The start goes on. O_RDWR does not wait for the other end of the pipe.
  const int gateFd = ::open(gate.c_str(), O_RDWR | O_CLOEXEC);
  BOOST_CHECK(started.get() != 0);
  ::close(gateFd);
  BOOST_CHECK_EQUAL(told, cfg.rpcPort);
  BOOST_CHECK_EQUAL(server._rpcBoundPort(), cfg.rpcPort);

  server.stop();
  boost::system::error_code ec;
  fs::remove_all(dir, ec);
}

// pow_delay reaches the INFO reply as the minutes until the server takes PoW.
BOOST_AUTO_TEST_CASE(PowDelayReachesTheInfoReply) {
  blog::init();
  blog::set_level(blog::info);
  for (const uint64_t delay : {uint64_t{0}, uint64_t{600}}) {
    fs::path dir = makeUniqueTempDir("ces_getinfo_powdelay");
    minx::Hash priv; priv.fill(0xD1);
    CesConfig cfg = makeTestConfig(
      dir, priv, std::numeric_limits<uint64_t>::max());
    cfg.powDelaySecs = delay;
    auto server = std::make_unique<CesServer>(cfg);
    const uint16_t serverPort = server->start(0);
    BOOST_REQUIRE(serverPort != 0);

    KeyPair kp;
    CesClient client(testServerEp(serverPort), false);
    client.setKey(kp);
    BOOST_REQUIRE(client.start(0));
    BOOST_REQUIRE(client.connect());
    // 600 s is 10 minutes; the server rounds down, so a slow start gives 9.
    const unsigned minutes = client.getMinSecsPoW();
    if (delay == 0)
      BOOST_CHECK_EQUAL(minutes, 0u);
    else
      BOOST_CHECK(minutes == 9u || minutes == 10u);

    client.disconnect();
    client.stop();
    server->stop();
    server.reset();
    boost::system::error_code ec;
    fs::remove_all(dir, ec);
  }
}

// The PoW spend window moves with the clock, also with no PoW traffic. A
// solution time that the window covers at boot is untimely two slots later,
// so a solution that the server paid before a restart cannot pay again once
// pow_delay ends. (Without updatePoWSpendCache the window stayed at boot.)
BOOST_AUTO_TEST_CASE(TheSpendWindowMovesWithTheClock) {
  blog::init();
  blog::set_level(blog::info);
  fs::path dir = makeUniqueTempDir("ces_spend_window");
  minx::Hash priv; priv.fill(0xD2);
  CesConfig cfg = makeTestConfig(
    dir, priv, std::numeric_limits<uint64_t>::max());
  auto server = std::make_unique<CesServer>(cfg);
  BOOST_REQUIRE(server->start(0) != 0);

  minx::Hash solution; solution.fill(0x5A);
  const uint64_t now = minx::getSecsSinceEpoch();
  BOOST_CHECK_EQUAL(server->_queryPoW(now, solution), minx::MINX_SOLUTION_UNSPENT);
  // Put the window where a boot two slots ago puts it. It covers the time of that boot,
  // and only the verify thread moves it to the present.
  const uint64_t boot = now - 2 * cfg.spendSlotSize;
  BOOST_CHECK_LE(server->_testSpendWindowAt(boot), boot);
  BOOST_CHECK(waitUntil([&] {
    return server->_queryPoW(boot, solution) == minx::MINX_SOLUTION_UNTIMELY;
  }));

  server->stop();
  server.reset();
  boost::system::error_code ec;
  fs::remove_all(dir, ec);
}

// The inbound fence accepts the current remote and drops any other, and the
// accepted address moves when the client is re-pointed. Drives incomingInfo
// directly to stand in for replies arriving from each address; no socket.
BOOST_AUTO_TEST_CASE(SetRemoteEndpointFenceFollowsRemote) {
  auto epA = testServerEp(9501);
  auto epB = testServerEp(9502);
  minx::Hash keyA = makeHash("repoint-server-A");
  minx::Hash keyB = makeHash("repoint-server-B");

  CesClient client(epB, false);

  client.incomingInfo(epB, makeInfo(keyB));
  BOOST_TEST((client.getServerKey() == keyB));

  client.incomingInfo(epA, makeInfo(keyA));
  BOOST_TEST((client.getServerKey() == keyB));

  BOOST_TEST(client.setRemoteEndpoint(epA));

  client.incomingInfo(epA, makeInfo(keyA));
  BOOST_TEST((client.getServerKey() == keyA));

  client.incomingInfo(epB, makeInfo(keyB));
  BOOST_TEST((client.getServerKey() == keyA));
}

// A wrong-mode call reports failure rather than silently doing nothing.
BOOST_AUTO_TEST_CASE(SetRemoteEndpointWrongModeReturnsFalse) {
  CesClient udpClient(testServerEp(9503), false);
  boost::asio::ip::tcp::endpoint tcpEp(boost::asio::ip::address_v6::loopback(),
                                       9504);
  BOOST_TEST(udpClient.setRemoteEndpoint(testServerEp(9505)));
  BOOST_TEST(!udpClient.setRemoteEndpoint(tcpEp));

  CesClient tcpClient(tcpEp, false);
  BOOST_TEST(!tcpClient.setRemoteEndpoint(testServerEp(9505)));
}

// The minutes until the server takes proofs of work. A TCP proxy answers with a copy
// of an old INFO, so its number does not count: a miner would wait for ever.
BOOST_AUTO_TEST_CASE(TheMinutesOfAProxyDoNotCount) {
  const auto ep = testServerEp(9506);
  minx::Bytes data(8);
  data[0] = 125;
  data[7] = 1;   // there is a PoW engine
  const minx::MinxInfo info{0, 0, 0, 1, makeHash("a server"), data};

  CesClient direct(ep, false);
  direct.incomingInfo(ep, info);
  BOOST_CHECK_EQUAL(direct.minutesUntilPoW(), 125u);

  CesClient behindProxy(
    boost::asio::ip::tcp::endpoint(boost::asio::ip::address_v6::loopback(), 9507), false);
  behindProxy.incomingInfo(ep, info);
  BOOST_CHECK_EQUAL(static_cast<unsigned>(behindProxy.getMinSecsPoW()), 125u);
  BOOST_CHECK_EQUAL(behindProxy.minutesUntilPoW(), 0u);
}

// Re-point a live client between two servers and confirm the second handshake
// reaches the second server (distinct keys), exercising disconnect + reconnect.
BOOST_AUTO_TEST_CASE(SetRemoteEndpointRedirectBetweenLiveServers) {
  blog::init();
  fs::path dirA = makeUniqueTempDir("ces_repoint_a");
  fs::path dirB = makeUniqueTempDir("ces_repoint_b");
  minx::Hash privA;
  privA.fill(0xA1);
  minx::Hash privB;
  privB.fill(0xB2);

  CesServer serverA(
    makeTestConfig(dirA, privA, std::numeric_limits<uint64_t>::max()));
  CesServer serverB(
    makeTestConfig(dirB, privB, std::numeric_limits<uint64_t>::max()));
  uint16_t portA = serverA.start(0);
  uint16_t portB = serverB.start(0);
  BOOST_REQUIRE(portA > 0);
  BOOST_REQUIRE(portB > 0);

  KeyPair clientKey;
  CesClient client(testServerEp(portA), false);
  client.start(0);
  client.setKey(clientKey);
  BOOST_REQUIRE(client.connect());
  minx::Hash keyA = client.getServerKey();

  BOOST_TEST(client.setRemoteEndpoint(testServerEp(portB)));
  BOOST_REQUIRE(client.connect());
  minx::Hash keyB = client.getServerKey();

  BOOST_TEST((keyA != keyB));

  client.stop();
  serverA.stop();
  serverB.stop();
  boost::system::error_code ec;
  fs::remove_all(dirA, ec);
  fs::remove_all(dirB, ec);
}

// Nothing signs the key in an INFO. A client keeps the key of its handshake until it
// connects again, so a server cannot show one key and sign with another.
BOOST_AUTO_TEST_CASE(AConnectedClientKeepsTheServerKey) {
  blog::init();
  fs::path dir = makeUniqueTempDir("ces_getinfo_key");
  minx::Hash priv; priv.fill(0xD3);
  CesServer server(
    makeTestConfig(dir, priv, std::numeric_limits<uint64_t>::max()));
  const uint16_t port = server.start(0);
  BOOST_REQUIRE(port > 0);

  KeyPair clientKey;
  CesClient client(testServerEp(port), false);
  client.setKey(clientKey);
  BOOST_REQUIRE(client.start(0));
  BOOST_REQUIRE(client.connect());
  const minx::Hash key = client.getServerKey();
  const minx::Hash other = makeHash("another-server");

  client.incomingInfo(testServerEp(port), makeInfo(other));
  BOOST_TEST((client.getServerKey() == key));

  BOOST_REQUIRE(client.disconnect());
  client.incomingInfo(testServerEp(port), makeInfo(other));
  BOOST_TEST((client.getServerKey() == other));

  client.stop();
  server.stop();
  boost::system::error_code ec;
  fs::remove_all(dir, ec);
}

// A server refuses a settlement whose time is too far from its clock. Its INFO has the
// clock, so the sender knows it before it takes the credits.
BOOST_AUTO_TEST_CASE(AServerWithAnotherClockRefusesSettlements) {
  const auto ep = testServerEp(9508);
  const auto refuses = [&](int64_t aheadUs) {
    minx::Bytes data(16);
    minx::Buffer buf(data);
    buf.setWritePos(8);
    buf.put<uint64_t>(getMicrosSinceEpoch() + aheadUs);
    CesClient client(ep, false);
    client.incomingInfo(ep, minx::MinxInfo{0, 0, 0, 1, makeHash("a server"), data});
    return client.getServerRefusesNonceless();
  };
  constexpr int64_t kMinute = 60'000'000;
  BOOST_CHECK(!refuses(0));
  BOOST_CHECK(!refuses(-4 * kMinute));   // it takes a time 5 minutes ahead of its clock
  BOOST_CHECK(refuses(-6 * kMinute));
  BOOST_CHECK(!refuses(59 * kMinute));   // and one that is an hour old
  BOOST_CHECK(refuses(61 * kMinute));
}

// The INFO of a server has its clock.
BOOST_FIXTURE_TEST_CASE(TheInfoHasTheClock, CesFixture) {
  boost::asio::io_context io;
  boost::asio::ip::udp::socket s(
    io, minx::SockAddr(boost::asio::ip::address_v6::loopback(), 0));
  s.non_blocking(true);
  const uint64_t before = getMicrosSinceEpoch();
  server->incomingGetInfo(s.local_endpoint(), minx::MinxGetInfo{{0, 7, {}}});
  uint8_t in[2048];
  size_t n = 0;
  BOOST_REQUIRE(waitUntil([&] {
    boost::system::error_code ec;
    n = s.receive(boost::asio::buffer(in), 0, ec);
    return !ec && n > 0;
  }));
  // 51 bytes of MINX, then 8 bytes, then the clock.
  BOOST_REQUIRE_EQUAL(n, 67u);
  const uint64_t clock = ces::Buffer::peek<uint64_t>(in + 59);
  BOOST_CHECK(clock >= before && clock <= getMicrosSinceEpoch());
}

BOOST_AUTO_TEST_SUITE_END()
