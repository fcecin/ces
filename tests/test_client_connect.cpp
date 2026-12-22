// CesClient::connect against a server that never answers. getInfo already
// sends up to `tries` times, so connect must call it once: a dead server
// then costs `tries` waits, not `tries` squared. The test counts the
// datagrams that reach a silent UDP socket, so it does not depend on time.
//
// The default config of a CesClient has the small recv ring and the narrow
// spam filter of a client, so many clients in one process cost little.

#define BOOST_TEST_DYN_LINK
#include "test_common.h"

#include <ces/client.h>
#include <ces/protocol.h>

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/test/unit_test.hpp>

#include <unistd.h>

#include <atomic>
#include <fstream>
#include <memory>
#include <thread>
#include <vector>

using namespace ces;
namespace asio = boost::asio;

BOOST_AUTO_TEST_SUITE(ClientConnectTests)

BOOST_AUTO_TEST_CASE(Connect_SilentServer_SendsTriesGetInfos) {
  blog::init();
  blog::set_level(blog::fatal);
  asio::io_context io;
  asio::ip::udp::socket silent(
      io, asio::ip::udp::endpoint(asio::ip::address_v6::loopback(), 0));
  const uint16_t port = silent.local_endpoint().port();

  // Count datagrams until the test's own end marker arrives. The client's
  // sends all happen before connect returns, so they arrive before it.
  std::atomic<int> got{0};
  std::thread reader([&] {
    char buf[2048];
    for (;;) {
      asio::ip::udp::endpoint from;
      boost::system::error_code ec;
      size_t n = silent.receive_from(asio::buffer(buf), from, 0, ec);
      if (ec) return;
      if (n == 3 && std::string(buf, 3) == "END") return;
      ++got;
    }
  });

  {
    CesClient c(asio::ip::udp::endpoint(asio::ip::address_v6::loopback(), port),
                false);
    c.start(0);
    c.setTries(3);
    c.setRetryIntervalMs(50);
    BOOST_CHECK(!c.connect());
    c.stop();
  }

  asio::ip::udp::socket marker(io, asio::ip::udp::v6());
  marker.send_to(asio::buffer("END", 3),
                 asio::ip::udp::endpoint(asio::ip::address_v6::loopback(), port));
  reader.join();
  BOOST_CHECK_EQUAL(got.load(), 3);
}

BOOST_AUTO_TEST_CASE(DefaultClient_HasSmallRecvRing) {
  BOOST_CHECK_LT(CesClient::clientConfig().recvBuffersSize,
                 minx::MinxConfig::DEFAULT_RECV_BUFFERS_SIZE);
  BOOST_CHECK_LT(CesClient::clientConfig().spamFilterWidth,
                 minx::MinxConfig::DEFAULT_SPAM_FILTER_WIDTH);
  auto rss = [] {
    std::ifstream f("/proc/self/statm");
    size_t pages = 0, resident = 0;
    f >> pages >> resident;
    return resident * static_cast<size_t>(sysconf(_SC_PAGESIZE));
  };
  // Minx writes each buffer of the ring and its spam filter tables when it
  // builds them. A server-sized ring is about 32MB, and a server-sized filter
  // about 12MB. A client with the small ring and the narrow filter grows
  // about 1MB (the ring, and the stacks of its threads).
  constexpr size_t kClients = 16;
  const size_t before = rss();
  std::vector<std::unique_ptr<CesClient>> clients;
  for (size_t i = 0; i < kClients; ++i)
    clients.push_back(std::make_unique<CesClient>(
      asio::ip::udp::endpoint(asio::ip::address_v6::loopback(), 9), false));
  const size_t after = rss();
  const size_t grew = after > before ? after - before : 0;
  BOOST_CHECK_LT(grew, kClients * 4 * 1024 * 1024);
}

// A MINX server that the test controls. It wants a ticket for each packet, also from
// loopback, as a server does for a client on another host.
struct StrictServer : minx::MinxListener {
  ces::KeyPair kp;
  const uint8_t difficulty;
  std::atomic<int> works{0};   // the proofs of work that came in
  asio::io_context netIO, taskIO;
  asio::executor_work_guard<asio::io_context::executor_type>
    netWork{netIO.get_executor()}, taskWork{taskIO.get_executor()};
  std::unique_ptr<minx::Minx> minx;
  std::thread netTh, taskTh;
  uint16_t port = 0;

  explicit StrictServer(uint8_t diff) : difficulty(diff) {
    minx = std::make_unique<minx::Minx>(
      this, minx::MinxConfig{.instanceName = "strict",
                             .spamThreshold = minx::MinxConfig::MAX_SPAM_THRESHOLD,
                             .trustLoopback = false});
    port = minx->openSocket(minx::SockAddr(asio::ip::address_v6::any(), 0),
                            netIO, taskIO);
    netTh = std::thread([this] { netIO.run(); });
    taskTh = std::thread([this] { taskIO.run(); });
  }
  ~StrictServer() {
    minx->closeSocket();
    netWork.reset();
    taskWork.reset();
    netIO.stop();
    taskIO.stop();
    netTh.join();
    taskTh.join();
  }

  void incomingGetInfo(const minx::SockAddr& addr,
                       const minx::MinxGetInfo& msg) override {
    minx::Bytes data(8);   // a client wants 7 bytes or more
    data[7] = 1;           // there is a PoW engine
    minx->sendInfo(addr, minx::MinxInfo{msg.version, minx->generatePassword(),
                                        msg.gpassword, difficulty,
                                        kp.getPublicKeyAsHash(), std::move(data)});
  }
  // Take a proof of work and send no receipt, as a server does in its pow_delay.
  bool delegateProveWork(const minx::SockAddr&, const minx::MinxProveWork&) override {
    ++works;
    return false;
  }
  void incomingMessage(const minx::SockAddr& addr,
                       const minx::MinxMessage& msg) override {
    CesUnsignedQuerySolution req;
    try { req.fromBytes(msg.data); } catch (...) { return; }
    const CesUnsignedQuerySolutionResult res{
      req.solution, static_cast<uint8_t>(minx::MINX_SOLUTION_UNSPENT)};
    minx->sendMessage(addr, minx::MinxMessage{msg.version, minx->generatePassword(),
                                              msg.gpassword, res.toBytes()});
  }
};

// Two searches for one key do not start at the same nonce. In the same second, the
// second one would find the solution of the first one again.
BOOST_AUTO_TEST_CASE(TwoSearchesStartAtDifferentNonces) {
  blog::init();
  blog::set_level(blog::fatal);
  StrictServer server(/*diff=*/0);
  CesClient c(testServerEp(server.port), /*useDataset=*/false);
  BOOST_REQUIRE(c.start(0));
  c.setKey(KeyPair());
  BOOST_REQUIRE(c.connect());
  const auto a = c.mine(0, {}, 1, 0, 1);   // one hash
  const auto b = c.mine(0, {}, 1, 0, 1);
  BOOST_REQUIRE(a && b);
  BOOST_CHECK_NE(a->nonce, b->nonce);
  c.stop();
}

// A server that sends no receipt spent the ticket of the solution. The question for
// the state of the solution needs a new one.
BOOST_AUTO_TEST_CASE(ASolutionWithNoReceiptGetsItsState) {
  blog::init();
  blog::set_level(blog::fatal);
  StrictServer server(/*diff=*/1);
  CesClient c(testServerEp(server.port), /*useDataset=*/false);
  BOOST_REQUIRE(c.start(0));
  const KeyPair key;
  c.setKey(key);
  c.setRetryIntervalMs(200);
  BOOST_REQUIRE(c.connect());

  minx::Hash solution;
  solution.fill(0x11);
  const minx::MinxProveWork work{0, 0, 0, key.getPublicKeyAsHash(), {},
                                 minx::getSecsSinceEpoch(), 1, solution, {}};
  minx::Hash who;
  uint64_t credit = 0, at = 0;
  BOOST_CHECK_EQUAL(c.proveWork(work, who, credit, at),
                    static_cast<int>(minx::MINX_SOLUTION_UNSPENT));
  BOOST_CHECK_EQUAL(server.works.load(), 1);   // the ticket was good one time
  c.stop();
}

BOOST_AUTO_TEST_SUITE_END()
