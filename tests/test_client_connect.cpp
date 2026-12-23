// CesClient::connect against a server that never answers. getInfo already
// sends up to `tries` times, so connect must call it once: a dead server
// then costs `tries` waits, not `tries` squared. The test counts the
// datagrams that reach a silent UDP socket, so it does not depend on time.
//
// The default config of a CesClient has the small recv ring and the narrow
// spam filter of a client, so many clients in one process cost little.

#define BOOST_TEST_DYN_LINK
#include "test_common.h"

#include <ces/cesplex/endpoint.h>
#include <ces/cesplex/session.h>
#include <ces/client.h>
#include <ces/protocol.h>
#include <ces/util/wallet.h>

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/test/unit_test.hpp>

#include <pthread.h>
#include <unistd.h>

#include <atomic>
#include <fstream>
#include <functional>
#include <future>
#include <memory>
#include <thread>
#include <utility>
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
  std::atomic<uint8_t> difficulty;
  std::atomic<bool> engine{true};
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
    data[7] = engine;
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

#ifdef __GLIBC__
// While this lives, the system refuses each new thread: its stack is larger than the
// address space.
struct NoNewThreads {
  pthread_attr_t old, huge;
  NoNewThreads() {
    ::pthread_getattr_default_np(&old);
    ::pthread_attr_init(&huge);
    ::pthread_attr_setstacksize(&huge, size_t{1} << 56);
    ::pthread_setattr_default_np(&huge);
  }
  ~NoNewThreads() {
    ::pthread_setattr_default_np(&old);
    ::pthread_attr_destroy(&huge);
    ::pthread_attr_destroy(&old);
  }
};

// Each of them says that it did not start, and goes away.
BOOST_AUTO_TEST_CASE(WithNoThreadNothingHangs) {
  blog::init();
  blog::set_level(blog::fatal);
  struct Host : CesPlexHost {
    KeyPair key;
    const KeyPair& cesplexSigningKey() const override { return key; }
    void cesplexReportUsage(const HashPrefix&, const HashPrefix&, const minx::SockAddr&,
                            uint32_t, const CesPlexUsage&) override {}
  };
  auto done = std::make_shared<std::promise<int>>();   // how many of them started
  auto fut = done->get_future();
  std::thread([done] {
    int started = 0;
    {
      Host host;
      CesClient client(testServerEp(9), /*useDataset=*/false);
      CesPlexClient plex;
      NoNewThreads none;
      started += client.start(0);
      try {
        started += plex.connect("::1", 9, "/ces/file/1", host.key) == CES_OK;
      } catch (const std::exception&) {}
      try {
        CesPlexEndpoint endpoint(0, &host, {}, CesClient::clientConfig(), minx::RudpConfig{});
        started += endpoint.listening();
      } catch (const std::exception&) {}
    }
    done->set_value(started);
  }).detach();   // a client that hangs holds this thread for ever
  BOOST_REQUIRE(fut.wait_for(kTestWaitLimit) == std::future_status::ready);
  BOOST_TEST(fut.get() == 0);
}
#endif

// The operator raises the difficulty, or turns the engine off, while a search runs. The
// server can never take that solution, so the client does not send it again.
BOOST_AUTO_TEST_CASE(ASolutionThatTheServerCannotTakeIsGivenUp) {
  blog::init();
  blog::set_level(blog::fatal);
  StrictServer server(/*diff=*/0);
  CesClient c(testServerEp(server.port), /*useDataset=*/false);
  BOOST_REQUIRE(c.start(0));
  c.setKey(KeyPair());
  c.setRetryIntervalMs(50);
  const auto once = [&] {
    int asked = 0;
    return mineOnce(c, 0, {}, 1, [&](int) {
      if (++asked > 1) throw std::runtime_error("the client sent the solution again");
    });
  };
  BOOST_REQUIRE(c.connect());   // the search takes the difficulty of this INFO
  server.difficulty = 200;
  BOOST_TEST(once().status == static_cast<int>(minx::MINX_SOLUTION_UNKNOWN));

  server.difficulty = 0;
  BOOST_REQUIRE(c.connect());
  server.engine = false;
  BOOST_TEST(once().status == static_cast<int>(minx::MINX_SOLUTION_UNKNOWN));
  c.stop();
}

// A server that the test controls. With `stranger` on, it answers each signed
// request as if another key had made it. A party on the path can send such an
// answer: it is a copy of the answer to a request of its own.
struct CopiedAnswerServer : minx::MinxListener {
  ces::KeyPair kp;
  ces::KeyPair eve;                  // a party on the path
  const Hash another = ces::KeyPair().getPublicKeyAsHash();
  std::atomic<bool> stranger{false};
  std::atomic<uint64_t> paidAt{0};   // the field `time` of the last CES_OPEN_TRANSFER
  minx::Bytes nameAnswer;            // of the first CES_SIGNED_QUERY_KEYNAME_BY_NAME
  // How the server answers the question about the number of an account.
  enum class Nonce { Right, AnotherKey, NoSignature, OldAnswer };
  std::atomic<Nonce> nonce{Nonce::Right};
  std::atomic<int64_t> balance{0};   // of the account of the client
  std::atomic<uint32_t> number{41};
  minx::Bytes nonceAnswer;           // of the last question with Right
  std::atomic<int> payments{0};
  asio::io_context netIO, taskIO;
  asio::executor_work_guard<asio::io_context::executor_type>
    netWork{netIO.get_executor()}, taskWork{taskIO.get_executor()};
  std::unique_ptr<minx::Minx> minx;
  std::thread netTh, taskTh;
  uint16_t port = 0;

  CopiedAnswerServer() {
    minx = std::make_unique<minx::Minx>(
      this, minx::MinxConfig{.instanceName = "copied",
                             .spamThreshold = minx::MinxConfig::MAX_SPAM_THRESHOLD});
    port = minx->openSocket(minx::SockAddr(asio::ip::address_v6::any(), 0),
                            netIO, taskIO);
    netTh = std::thread([this] { netIO.run(); });
    taskTh = std::thread([this] { taskIO.run(); });
  }
  ~CopiedAnswerServer() {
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
    minx->sendInfo(addr, minx::MinxInfo{msg.version, minx->generatePassword(),
                                        msg.gpassword, 1, kp.getPublicKeyAsHash(),
                                        minx::Bytes(8)});
  }
  void incomingMessage(const minx::SockAddr& addr,
                       const minx::MinxMessage& msg) override {
    auto send = [&](const minx::Bytes& data) {
      minx->sendMessage(addr, minx::MinxMessage{msg.version, minx->generatePassword(),
                                                msg.gpassword, data});
    };
    auto answer = [&](auto req, auto res) {
      req.fromBytes(msg.data);
      res.originId = Account::getMapKey(stranger.load() ? another : req.originId);
      res.reqNonce = req.reqNonce;
      res.rcode = CES_OK;
      send(res.toBytes(kp));
    };
    minx::ConstBuffer buf(msg.data);
    switch (buf.get<uint8_t>()) {
    case CES_QUERY_NONCE: {
      CesQueryNonce req{};
      req.fromBytes(msg.data);
      CesQueryNonceResult res{req.accountMapKey, req.challenge, balance, number};
      minx::Bytes data = res.toBytes(kp);
      const Nonce how = nonce.load();
      if (how == Nonce::Right) nonceAnswer = data;
      if (how == Nonce::AnotherKey) data = res.toBytes(eve);
      if (how == Nonce::NoSignature) data.resize(data.size() - sizeof(res.sig));
      if (how == Nonce::OldAnswer) data = nonceAnswer;
      send(data);
      break;
    }
    case CES_UNSIGNED_QUERY_ACCOUNT: {
      CesUnsignedQueryAccount req{};
      req.fromBytes(msg.data);
      CesUnsignedQueryAccountResult res{};
      res.queryId = req.accountMapKey;
      res.nonce = 41;
      send(res.toBytes());
      break;
    }
    case CES_TRANSFER:
      ++payments;
      answer(CesTransfer{}, CesTransferResult{});
      break;
    case CES_OPEN_TRANSFER: {
      CesOpenTransfer req;
      req.fromBytes(msg.data);
      paidAt = req.time;
      answer(req, CesOpenTransferResult{});
      break;
    }
    case CES_CREATE_PAYMENT: answer(CesCreatePayment{}, CesCreatePaymentResult{}); break;
    case CES_CROSS_TRANSFER: answer(CesCrossTransfer{}, CesCrossTransferResult{}); break;
    case CES_BULK_TRANSFER:  answer(CesBulkTransfer{}, CesBulkTransferResult{}); break;
    case CES_QUERY_ASSET: {
      CesQueryAssetResult res{};
      res.assets.push_back(AssetEntry{});
      answer(CesQueryAsset{}, res);
      break;
    }
    case CES_SIGNED_QUERY_KEYNAME_BY_NAME: {
      // The first question gets its answer. Each later one gets a copy of that.
      if (nameAnswer.empty()) {
        CesSignedQueryKeyNameByName req;
        req.fromBytes(msg.data);
        CesSignedQueryKeyNameByNameResult res;
        res.originId = Account::getMapKey(req.originId);
        res.reqNonce = req.reqNonce;
        res.challenge = req.challenge;
        res.rcode = CES_OK;
        res.found = 1;
        res.key = another;
        nameAnswer = res.toBytes(kp);
      }
      send(nameAnswer);
      break;
    }
    default: break;
    }
  }
};

// The signed answer to a request of another key, with the same nonce, is not the
// answer to this one.
BOOST_AUTO_TEST_CASE(AnAnswerToAnotherKeyIsNoAnswer) {
  blog::init();
  blog::set_level(blog::fatal);
  CopiedAnswerServer server;
  CesClient c(testServerEp(server.port), /*useDataset=*/false);
  BOOST_REQUIRE(c.start(0));
  c.setKey(KeyPair());
  c.setTries(1);
  BOOST_REQUIRE(c.connect());

  const Hash to = KeyPair().getPublicKeyAsHash();
  const std::vector<BulkTransferItem> one = {BulkTransferItem{to, 5}};
  int64_t left = 0;
  uint8_t made = 0;
  std::vector<AssetEntry> assets;
  const std::vector<std::pair<std::string, std::function<uint8_t()>>> ops = {
    {"transfer", [&] { return c.transfer(to, 5, left); }},
    {"openTransfer", [&] { return c.openTransfer(to, 5, left); }},
    {"createPayment", [&] { return c.createPayment(to, 5, 1, left); }},
    {"crossTransfer", [&] { return c.crossTransfer(to, 5, "a:1", left); }},
    {"bulkTransfer", [&] { return c.bulkTransfer(one, left, made); }},
    {"queryAssetSigned", [&] { return c.queryAssetSigned(to, 0, assets); }}};
  for (const auto& [name, op] : ops) {
    BOOST_TEST_CONTEXT(name) {
      server.stranger = false;
      c.setRetryIntervalMs(3000);
      CES_CHECK_OK(op());
      server.stranger = true;
      c.setRetryIntervalMs(50);
      CES_CHECK_RC_EQ(op(), CES_ERROR_TIMEOUT);
    }
  }
  c.stop();
}

// A signed answer for a name is good for one question. A party on the path can send a
// copy of an old one, and the key in it can have lost the name since then.
BOOST_AUTO_TEST_CASE(AnOldAnswerForANameIsNoAnswer) {
  blog::init();
  blog::set_level(blog::fatal);
  CopiedAnswerServer server;
  CesClient c(testServerEp(server.port), /*useDataset=*/false);
  BOOST_REQUIRE(c.start(0));
  c.setKey(KeyPair());
  c.setTries(1);
  BOOST_REQUIRE(c.connect());

  const ces::Bytes name = {'b', 'o', 'b'};
  Hash key{};
  bool found = false;
  CES_REQUIRE_OK(c.queryKeyNameByNameSigned(name, key, found));
  BOOST_TEST(found);
  BOOST_CHECK(key == server.another);

  c.setRetryIntervalMs(50);
  BOOST_CHECK(c.queryKeyNameByNameSigned(name, key, found) != CES_OK);
  c.stop();
}

// A client numbers its request with a signed and fresh answer only. With the number of an
// old request, the signed answer to that request would fit too, and a payment that nobody
// made would look good.
BOOST_AUTO_TEST_CASE(AnOldNumberIsNoNumber) {
  blog::init();
  blog::set_level(blog::fatal);
  CopiedAnswerServer server;
  CesClient c(testServerEp(server.port), /*useDataset=*/false);
  BOOST_REQUIRE(c.start(0));
  c.setKey(KeyPair());
  c.setTries(1);
  BOOST_REQUIRE(c.connect());
  const Hash to = KeyPair().getPublicKeyAsHash();
  int64_t left = 0;
  CES_REQUIRE_OK(c.transfer(to, 5, left));
  BOOST_REQUIRE_EQUAL(server.payments.load(), 1);

  c.setRetryIntervalMs(50);
  using Nonce = CopiedAnswerServer::Nonce;
  for (const Nonce how : {Nonce::AnotherKey, Nonce::NoSignature, Nonce::OldAnswer}) {
    server.nonce = how;
    CES_CHECK_RC_EQ(c.transfer(to, 5000, left), CES_ERROR_UNREACHABLE);
  }
  BOOST_CHECK_EQUAL(server.payments.load(), 1);   // the client signed nothing

  server.nonce = Nonce::Right;
  c.setRetryIntervalMs(3000);
  CES_CHECK_OK(c.transfer(to, 5000, left));
  BOOST_CHECK_EQUAL(server.payments.load(), 2);
  c.stop();
}

// A key with no account, or with an unpaid bill, can pay nothing. A request that it signs
// is good later, when the first credits come. So the client signs none.
BOOST_AUTO_TEST_CASE(AKeyThatCanPayNothingSignsNothing) {
  blog::init();
  blog::set_level(blog::fatal);
  CopiedAnswerServer server;
  CesClient c(testServerEp(server.port), /*useDataset=*/false);
  BOOST_REQUIRE(c.start(0));
  c.setKey(KeyPair());
  BOOST_REQUIRE(c.connect());
  const Hash to = KeyPair().getPublicKeyAsHash();
  int64_t left = 0;

  server.number = 0;       // no account
  CES_CHECK_RC_EQ(c.transfer(to, 5, left), CES_ERROR_ORIGIN_NOT_FOUND);
  server.number = 2;       // a bill for one day
  server.balance = -1;
  CES_CHECK_RC_EQ(c.transfer(to, 5, left), CES_ERROR_INSUFFICIENT_BALANCE);
  BOOST_CHECK_EQUAL(server.payments.load(), 0);

  server.balance = 100;
  CES_CHECK_OK(c.transfer(to, 5, left));
  BOOST_CHECK_EQUAL(server.payments.load(), 1);
  c.stop();
}

// The wire has no encryption, so a field that nobody writes shows the memory of
// the program to each party on the path.
BOOST_AUTO_TEST_CASE(APaymentHasItsTime) {
  blog::init();
  blog::set_level(blog::fatal);
  CopiedAnswerServer server;
  CesClient c(testServerEp(server.port), /*useDataset=*/false);
  BOOST_REQUIRE(c.start(0));
  c.setKey(KeyPair());
  BOOST_REQUIRE(c.connect());
  const uint64_t before = getMicrosSinceEpoch();
  int64_t left = 0;
  CES_REQUIRE_OK(c.openTransfer(KeyPair().getPublicKeyAsHash(), 5, left));
  BOOST_TEST(server.paidAt.load() >= before);
  BOOST_TEST(server.paidAt.load() <= getMicrosSinceEpoch());
  c.stop();
}

// A call takes its answer when it comes, and not at the next look 20 ms later.
BOOST_FIXTURE_TEST_CASE(ACallTakesItsAnswerAtOnce, CesFixture, *boost::unit_test::precondition(noAddressSanitizer)) {
  const auto start = std::chrono::steady_clock::now();
  for (int i = 0; i < 100; ++i) {
    int64_t balance = 0;
    uint32_t nonce = 0;
    CES_REQUIRE_OK(client->queryAccount(getMyId(), balance, nonce));
  }
  BOOST_CHECK(std::chrono::steady_clock::now() - start < std::chrono::seconds(1));
}

// The peer miner works for servers that nobody trusts. None of them holds it: with a
// difficulty that goes up during the search, or with an answer that never changes.
BOOST_AUTO_TEST_CASE(AnUntrustedServerDoesNotHoldTheMiner) {
  blog::init();
  blog::set_level(blog::fatal);
  // It gives no ticket, so each window of the search begins with a handshake.
  struct NoTickets : StrictServer {
    NoTickets() : StrictServer(/*diff=*/1) {}
    void incomingGetInfo(const minx::SockAddr& addr,
                         const minx::MinxGetInfo& msg) override {
      minx::Bytes data(8);
      data[7] = 1;   // there is a PoW engine
      minx->sendInfo(addr, minx::MinxInfo{msg.version, /*gpassword=*/0, msg.gpassword,
                                          difficulty, kp.getPublicKeyAsHash(),
                                          std::move(data)});
    }
  } rising;
  {
    CesClient c(testServerEp(rising.port), /*useDataset=*/false);
    BOOST_REQUIRE(c.start(0));
    c.setKey(KeyPair());
    BOOST_REQUIRE(c.connect());
    rising.difficulty = 200;   // no hash has it
    struct Window {};
    bool searched = false;
    MineResult r;
    try {
      r = mineOnce(c, 0, {}, 1, nullptr, [&](uint64_t) { searched = true; throw Window{}; },
                   /*chunkIters=*/1, /*untrusted=*/true);
    } catch (const Window&) {}
    BOOST_CHECK(!searched);
    BOOST_CHECK(!r.success);
    BOOST_CHECK_EQUAL(r.status, -1);
    c.stop();
  }

  StrictServer unspent(/*diff=*/0);   // each hash is a solution
  CesClient c(testServerEp(unspent.port), /*useDataset=*/false);
  BOOST_REQUIRE(c.start(0));
  c.setKey(KeyPair());
  c.setRetryIntervalMs(50);
  BOOST_REQUIRE(c.connect());
  int asked = 0;
  const MineResult r = mineOnce(c, 0, {}, 1, [&](int) {
    if (++asked > 4) throw std::runtime_error("the server holds the miner");
  }, nullptr, 0, /*untrusted=*/true);
  BOOST_CHECK(!r.success);
  BOOST_CHECK_EQUAL(r.status, static_cast<int>(minx::MINX_SOLUTION_UNSPENT));
  c.stop();
}

BOOST_AUTO_TEST_SUITE_END()
