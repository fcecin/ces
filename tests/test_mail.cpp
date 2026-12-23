// builtin:mail tests. Exercises MailHandler::mailSubmit directly (the shared
// charge-and-send core): the per-MB fee burn, the max-size gate, can't-pay
// denial, the private /m/ owner check, and that /m/ is not wire-readable.
// Delivery is captured by a recording mail sink (no real SMTP).

#ifdef CES_MAIL

#define BOOST_TEST_DYN_LINK
#include "test_common.h"
#include "test_compute_wait.h"
#include "test_e2e_common.h"

#include <ces/account.h>
#include <ces/buffer.h>
#include <ces/cesplex/meter.h>
#include <ces/cesplex/session.h>
#include <ces/client.h>
#include <ces/keys.h>
#include <ces/server.h>
#include <ces/l2/compute_client.h>
#include <ces/l2/compute_handler.h>
#include <ces/l2/file_client.h>
#include <ces/l2/file_handler.h>
#include <ces/l2/mail_client.h>
#include <ces/l2/mail_handler.h>
#include <ces/ramfilestore.h>

#include <boost/algorithm/string/join.hpp>
#include <boost/asio.hpp>
#include <boost/log/attributes/value_extraction.hpp>
#include <boost/log/core.hpp>
#include <boost/log/sinks/sync_frontend.hpp>
#include <boost/log/sinks/text_ostream_backend.hpp>
#include <boost/make_shared.hpp>
#include <boost/test/unit_test.hpp>

#include <atomic>
#include <fstream>
#include <future>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

using namespace ces;

namespace {

std::string hexOf(const minx::Hash& k) {
  static const char* H = "0123456789abcdef";
  std::string s;
  s.reserve(64);
  for (uint8_t b : k) { s.push_back(H[b >> 4]); s.push_back(H[b & 0xF]); }
  return s;
}

struct RecordedMail {
  std::mutex mu;
  bool got = false;
  CesServer::MailMessage last;
};

struct MailFixture {
  fs::path dir;
  std::unique_ptr<CesServer> server;
  std::unique_ptr<CesClient> client;
  uint16_t mainPort = 0, rpcPort = 0;
  KeyPair ownerKey;
  RecordedMail rec;

  MailFixture() : MailFixture(1'000'000, 20ull * 1024 * 1024, 10'000'000'000ull) {}
  MailFixture(uint64_t feePerMB, uint64_t maxEncoded, uint64_t fund) {
    blog::init();
    blog::set_level(blog::fatal);
    dir = makeUniqueTempDir("mailh");
    minx::Hash priv;
    priv.fill(0xE7);
    CesConfig cfg = makeTestConfig(dir, priv,
                                   std::numeric_limits<uint64_t>::max());
    cfg.rpcPort = 0;
    cfg.rpcAutoPort = true;
    cfg.cesplexMounts = {
      {"/ces/file/1", "builtin:file"},
      {"/ces/mail/1", "builtin:mail"},
    };
    cfg.cesFileStoreDir = (dir / "cesfilestore").string();
    cfg.cesFileStoreMaxBytes = 16ull * 1024 * 1024;
    cfg.feeFileRent = 0;
    cfg.feeFileWrite = 0;
    cfg.feeQuery = 0;
    cfg.mailFeePerMB = feePerMB;
    cfg.mailMaxEncodedBytes = maxEncoded;
    server = std::make_unique<CesServer>(cfg);
    server->_testSetMailSink([this](const CesServer::MailMessage& m) {
      std::lock_guard<std::mutex> lk(rec.mu);
      rec.last = m;
      rec.got = true;
    });
    mainPort = server->start(0);
    rpcPort = server->_rpcBoundPort();
    server->_brr(ownerKey.getPublicKeyAsHash(), fund);
    boost::asio::ip::udp::endpoint ep(
      boost::asio::ip::address_v6::loopback(), mainPort);
    client = std::make_unique<CesClient>(ep, false);
    client->start(0);
    client->setKey(ownerKey);
    BOOST_REQUIRE(client->connect());
    server->_drainLogic();
  }
  ~MailFixture() {
    if (client) client->stop();
    if (server) server->stop();
    boost::system::error_code ec;
    fs::remove_all(dir, ec);
  }

  void putFile(const std::string& path, const std::string& data) {
    CesFileClient fc;
    fc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
    CES_REQUIRE_OK(fc.connect("localhost", rpcPort, ownerKey));
    uint64_t fb = 0, cost = 0;
    CES_REQUIRE_OK(fc.create(path, data.size(), 0, 100'000ull, fb, cost));
    ces::Bytes content(data.begin(), data.end());
    CES_REQUIRE_OK(fc.write(path, 0, content, fb));
    fc.disconnect();
    // The server bills the connection when it ends.
    BOOST_REQUIRE(waitUntil([&] { return server->_channelMeter()->snapshot().empty(); }));
    server->_drainLogic();
  }
  int64_t balance() {
    int64_t bal = 0;
    uint32_t nonce = 0;
    client->queryAccount(Account::getMapKey(ownerKey.getPublicKeyAsHash()),
                         bal, nonce);
    return bal;
  }
  MailHandler* mail() { return server->mailHandler(); }
  minx::Hash me() { return ownerKey.getPublicKeyAsHash(); }
  std::string myHex() { return hexOf(ownerKey.getPublicKeyAsHash()); }
};

struct MailTinyMaxFixture : MailFixture {
  MailTinyMaxFixture() : MailFixture(1'000'000, 100, 10'000'000'000ull) {}
};
struct MailBrokeFixture : MailFixture {
  MailBrokeFixture() : MailFixture(1'000'000, 20ull * 1024 * 1024, 500'000ull) {}
};

}  // namespace

BOOST_FIXTURE_TEST_SUITE(MailTests, MailFixture)

// A small message with a private /m/ attachment: charged exactly one MB
// (burned) and delivered, attachment intact.
BOOST_AUTO_TEST_CASE(Submit_BurnsFee_AndDelivers) {
  BOOST_REQUIRE(mail() != nullptr);
  const std::string path = "/m/" + myHex() + "/att.bin";
  putFile(path, "ATTACH-DATA");
  int64_t before = balance();
  uint8_t rc = mail()->mailSubmit(me(), "u@example.com", "Hi", "Body text",
                                  path);
  BOOST_CHECK_EQUAL(rc, CES_OK);
  BOOST_CHECK_EQUAL(before - balance(), 1'000'000);   // one MB burned
  std::lock_guard<std::mutex> lk(rec.mu);
  BOOST_CHECK(rec.got);
  BOOST_CHECK_EQUAL(rec.last.to, "u@example.com");
  BOOST_CHECK_EQUAL(rec.last.body, "Body text");
  BOOST_CHECK_EQUAL(rec.last.attachmentName, "att.bin");
  BOOST_CHECK_EQUAL(rec.last.attachmentData, "ATTACH-DATA");
}

// A private /m/ attachment owned by someone else can't be sent.
BOOST_AUTO_TEST_CASE(Submit_MailZone_OwnerGated) {
  const std::string otherHex(64, 'a');
  const std::string path = "/m/" + otherHex + "/x.bin";
  uint8_t rc = mail()->mailSubmit(me(), "u@example.com", "Hi", "Body", path);
  BOOST_CHECK_EQUAL(rc, CES_ERROR_NOT_OWNER);
  std::lock_guard<std::mutex> lk(rec.mu);
  BOOST_CHECK(!rec.got);
}

BOOST_AUTO_TEST_CASE(Submit_AttachmentNameIsValidated) {
  putFile("/p/att/real.bin", "DATA");
  uint8_t rc = mail()->mailSubmit(me(), "u@example.com", "Hi", "Body",
                                  "/p/att/./real.bin");
  BOOST_CHECK(rc != CES_OK);
  std::lock_guard<std::mutex> lk(rec.mu);
  BOOST_CHECK(!rec.got);
}

// The /m/ zone is not readable over the wire -- even by its owner.
BOOST_AUTO_TEST_CASE(MailZone_NotWireReadable) {
  const std::string path = "/m/" + myHex() + "/secret.bin";
  putFile(path, "SECRET");
  CesFileClient fc;
  fc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(fc.connect("localhost", rpcPort, ownerKey));
  ces::Bytes out;
  minx::Hash h;
  uint8_t rc = fc.read(path, 0, 6, out, h);
  BOOST_CHECK(rc != CES_OK);
  fc.disconnect();
}

// A line break in the address or the subject can never go out (smtpSend), so
// the mail is refused before the fee.
BOOST_AUTO_TEST_CASE(Submit_LineBreakInAHeader_RefusedBeforeCharge) {
  const int64_t before = balance();
  CES_CHECK_RC_EQ(mail()->mailSubmit(me(), "u@example.com", "Report\n", "Body", ""),
                  CES_ERROR_BAD_INPUT);
  CES_CHECK_RC_EQ(mail()->mailSubmit(me(), "u@example.com\r\n", "Hi", "Body", ""),
                  CES_ERROR_BAD_INPUT);
  BOOST_CHECK_EQUAL(balance(), before);
  std::lock_guard<std::mutex> lk(rec.mu);
  BOOST_CHECK(!rec.got);
}

// The fee leaves the credits that the payer must keep.
BOOST_AUTO_TEST_CASE(Submit_LeavesWhatThePayerMustKeep) {
  const int64_t have = balance();   // a mail costs 1'000'000
  BOOST_CHECK_EQUAL(mail()->mailSubmit(me(), "u@example.com", "Hi", "B", "", have - 999'999),
                    CES_ERROR_INSUFFICIENT_BALANCE);
  BOOST_CHECK_EQUAL(balance(), have);
  CES_CHECK_OK(mail()->mailSubmit(me(), "u@example.com", "Hi", "B", "", have - 1'000'000));
}

// The same signed mail two times on one channel is a copy, because a client signs each
// mail with a new salt. The copy sends nothing and costs nothing.
BOOST_AUTO_TEST_CASE(ACopyOfASendDoesNothing) {
  CesPlexClient cpc;
  cpc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(cpc.connect("127.0.0.1", rpcPort, "/ces/mail/1", ownerKey));
  const ces::Bytes text{'x'};
  const minx::Hash hash = ces::sha256(text.data(), text.size());
  ces::Buffer pre;
  pre.put<uint32_t>(CES_NONCELESS);
  for (const std::string s : {"u@example.com", "Hi"})
    pre.put<uint16_t>(static_cast<uint16_t>(s.size())).putBytes(s);
  pre.put<uint32_t>(1).put(hash).put<uint16_t>(0);   // the text, and no attachment
  constexpr uint8_t kSend = 1;
  const auto envelope = cpc.buildEnvelope(kSend, pre.vec());
  const auto send = [&] {
    ces::Bytes resp, body;
    return cpc.driveVerb(kSend, envelope, 0, nullptr, nullptr, text, resp, body);
  };
  const auto delivered = [&] {
    std::lock_guard<std::mutex> lk(rec.mu);
    return std::exchange(rec.got, false);
  };

  const int64_t before = balance();
  CES_CHECK_OK(send());
  BOOST_CHECK(delivered());
  CES_CHECK_RC_EQ(send(), CES_ERROR_WRONG_NONCE);
  BOOST_CHECK(!delivered());
  BOOST_CHECK_EQUAL(before - balance(), 1'000'000);
  cpc.disconnect();
}

// The relay takes one plain address. Each other form is refused before the fee.
BOOST_AUTO_TEST_CASE(Submit_OnlyOnePlainAddress) {
  const int64_t before = balance();
  for (const char* to : {"Ana <ana@example.com>", "<ana@example.com>", "ana@example.com ",
                         "ana@example.com, ben@example.com", "ana@example.com;ben@example.com"})
    BOOST_CHECK_MESSAGE(mail()->mailSubmit(me(), to, "Hi", "Body", "") == CES_ERROR_BAD_INPUT, to);
  BOOST_CHECK_EQUAL(balance(), before);
  CES_CHECK_OK(mail()->mailSubmit(me(), "ana.b+c@mail.example.com", "Hi", "Body", ""));
  std::lock_guard<std::mutex> lk(rec.mu);
  BOOST_CHECK_EQUAL(rec.last.to, "ana.b+c@mail.example.com");
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_FIXTURE_TEST_SUITE(MailTooBigTests, MailTinyMaxFixture)
BOOST_AUTO_TEST_CASE(Submit_TooBig_RejectedBeforeCharge) {
  int64_t before = balance();
  uint8_t rc = mail()->mailSubmit(me(), "u@example.com", "Hi", "Body", "");
  BOOST_CHECK_EQUAL(rc, CES_ERROR_BAD_INPUT);   // encoded > max
  BOOST_CHECK_EQUAL(before, balance());          // nothing burned
  std::lock_guard<std::mutex> lk(rec.mu);
  BOOST_CHECK(!rec.got);
}

// The server refuses a text by its length. The client gets the code, also for a
// text that fits in no buffer, and the client works after it.
BOOST_AUTO_TEST_CASE(ARefusedTextKeepsTheChannel) {
  CesMailClient mc;
  CES_REQUIRE_OK(mc.connect("127.0.0.1", rpcPort, ownerKey));
  for (int i = 0; i < 2; ++i)
    CES_CHECK_RC_EQ(mc.send("u@example.com", "Hi", ces::Bytes(4 * 1024 * 1024, 'x'), ""),
                    CES_ERROR_BAD_INPUT);
  mc.disconnect();
}
BOOST_AUTO_TEST_SUITE_END()

namespace {

// A server that runs programs. It notes the address of each mail, and the name of
// its attachment.
struct ProgramMailFixture {
  fs::path dir = makeUniqueTempDir("mailprog");
  std::unique_ptr<CesServer> server;
  uint16_t port = 0;
  const KeyPair user, other;
  std::vector<std::string> sent;
  std::mutex mu;
  std::atomic<bool> throwNext{false};   // the next mail throws, in the handler of its frame

  explicit ProgramMailFixture(uint64_t feePerMB) {
    blog::init();
    blog::set_level(blog::fatal);
    minx::Hash priv;
    priv.fill(0xE5);
    CesConfig cfg = makeTestConfig(dir, priv, std::numeric_limits<uint64_t>::max());
    cfg.rpcAutoPort = true;
    cfg.cesplexMounts = {
      {"/ces/file/1", "builtin:file"},
      {"/ces/compute/1", "builtin:compute"},
      {"/ces/mail/1", "builtin:mail"},
    };
    cfg.cesFileStoreMaxBytes = 16ull * 1024 * 1024;
    cfg.computeMaxInstances = 4;
    cfg.cesComputeChildBinary = ces::e2e::findBinary("cesluajitd");
    cfg.cesComputeWorkDir = (dir / "cescompute").string();
    cfg.mailFeePerMB = feePerMB;
    server = std::make_unique<CesServer>(cfg);
    server->_testSetMailSink([this](const CesServer::MailMessage& m) {
      if (throwNext.exchange(false)) throw std::runtime_error("no memory");
      std::lock_guard<std::mutex> lk(mu);
      sent.push_back(m.to + (m.attachmentName.empty() ? "" : "+" + m.attachmentName));
    });
    BOOST_REQUIRE(server->start(0) > 0);
    port = server->_rpcBoundPort();
    for (const KeyPair* k : {&user, &other})
      server->_brr(k->getPublicKeyAsHash(), 100'000'000'000);
  }
  ~ProgramMailFixture() {
    server->stop();
    server.reset();
    boost::system::error_code ec;
    fs::remove_all(dir, ec);
  }

  // Each call sends one mail to the address in it, with this file.
  static std::string poster(const std::string& attach = "") {
    return "function on_l2call(to) ces.mail.send{to=to, subject='s', body='b'" +
           (attach.empty() ? "" : ", attach='" + attach + "'") + "} return 'sent' end ces.run()";
  }
  void upload(const KeyPair& who, const std::string& path, const std::string& body,
              uint64_t price = 0) {
    CesFileClient fc;
    CES_REQUIRE_OK(fc.connect("localhost", port, who));
    uint64_t bal = 0, cost = 0;
    CES_REQUIRE_OK(fc.create(path, body.size(), price, 10'000'000'000, bal, cost));
    CES_REQUIRE_OK(fc.write(path, 0, ces::Bytes(body.begin(), body.end()), bal));
  }
  uint64_t launch(const KeyPair& who, const std::string& path) {
    CesComputeClient cc;
    uint64_t pid = 0, startedAt = 0;
    CES_REQUIRE_OK(cc.connect("localhost", port, who));
    CES_REQUIRE_OK(cc.launch(path, pid, startedAt));
    return pid;
  }
  // The frames of a program arrive in order, so its mail is there before the answer.
  void call(uint64_t pid, const std::string& to) {
    CesComputeClient cc;
    ces::Bytes reply;
    CES_REQUIRE_OK(cc.connect("localhost", port, user));
    CES_REQUIRE_OK(cc.call(pid, 0, ces::Bytes(to.begin(), to.end()), reply));
    BOOST_CHECK_EQUAL(std::string(reply.begin(), reply.end()), "sent");
  }
  std::string mails() {
    std::lock_guard<std::mutex> lk(mu);
    return boost::algorithm::join(sent, " ");
  }
};

struct FreeMailFixture : ProgramMailFixture { FreeMailFixture() : ProgramMailFixture(0) {} };
struct PaidMailFixture : ProgramMailFixture { PaidMailFixture() : ProgramMailFixture(1000) {} };

}  // namespace

// With no price, no user sends through the relay of the operator, by a program
// neither. The programs in /s/ do.
BOOST_AUTO_TEST_SUITE(MailFreeTests)
BOOST_FIXTURE_TEST_CASE(WithNoPriceOnlyTheServerSends, FreeMailFixture) {
  CesMailClient mc;
  CES_REQUIRE_OK(mc.connect("127.0.0.1", port, user));
  CES_CHECK_RC_EQ(mc.send("user@example.com", "Hi", ces::Bytes{'x'}, ""), CES_ERROR_DISABLED);
  mc.disconnect();

  const std::string theirs = "/h/" + user.getPublicKeyHexStr() + "/poster.lua";
  upload(user, theirs, poster());
  BOOST_REQUIRE(server->fileHandler()->writeServerFile("/s/poster.lua", poster()));
  CES_REQUIRE_OK(runSync(server->_rpcTaskIOExecutor(), [&] {
    return server->computeHandler()->launchInternal("/s/poster.lua");
  }));
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("localhost", port, user));
  std::vector<CesComputeClient::InstanceInfo> live;
  // The launch goes on after launchInternal returns.
  BOOST_REQUIRE(waitUntil([&] {
    return cc.instances("/s/poster.lua", live) == CES_OK && live.size() == 1;
  }));
  cc.disconnect();
  call(launch(user, theirs), "program@example.com");
  call(live[0].pid, "server@example.com");
  BOOST_CHECK_EQUAL(mails(), "server@example.com");
}

// A mail pays no price for a file. So a file with a price goes out for its owner
// and for the programs of its owner, and for nobody else.
BOOST_FIXTURE_TEST_CASE(APricedFileGoesOnlyToItsOwner, PaidMailFixture) {
  const std::string book = "/p/shop/book.pdf", leaflet = "/p/shop/leaflet.txt";
  upload(user, book, "BOOK", 1'000'000);
  upload(user, leaflet, "LEAFLET");

  const auto send = [&](const KeyPair& who, const std::string& to, const std::string& file) {
    CesMailClient mc;
    CES_REQUIRE_OK(mc.connect("127.0.0.1", port, who));
    return mc.send(to, "Hi", ces::Bytes{'x'}, file);
  };
  CES_CHECK_OK(send(user, "a@example.com", book));
  CES_CHECK_RC_EQ(send(other, "b@example.com", book), CES_ERROR_NOT_OWNER);
  CES_CHECK_OK(send(other, "c@example.com", leaflet));

  for (const auto& [who, to] : {std::pair{&user, "d@example.com"}, std::pair{&other, "e@example.com"}}) {
    const std::string path = "/h/" + who->getPublicKeyHexStr() + "/poster.lua";
    upload(*who, path, poster(book));
    call(launch(*who, path), to);
  }
  BOOST_CHECK_EQUAL(mails(), "a@example.com+book.pdf c@example.com+leaflet.txt d@example.com+book.pdf");
}
// A frame whose handler throws is lost alone. The server reads the next ones of the
// program, and of all programs on its worker.
BOOST_AUTO_TEST_CASE(AThrowLosesOnlyItsFrame) {
  ProgramMailFixture fx(1'000'000);
  const std::string home = "/h/" + fx.user.getPublicKeyHexStr() + "/";
  fx.upload(fx.user, home + "poster.lua", ProgramMailFixture::poster());
  CesComputeClient cc;
  CES_REQUIRE_OK(cc.connect("localhost", fx.port, fx.user));
  CesComputeClient::ServiceCreateParams p;
  p.path = home + "poster";
  p.codePath = home + "poster.lua";
  p.initialDeposit = 10'000'000'000;
  p.autoStart = true;
  CesComputeClient::ServiceCreateResult cr;
  CES_REQUIRE_OK(cc.serviceCreate(p, cr));
  BOOST_REQUIRE(fx.server->computeHandler()->testInstanceOnWorker(cr.pid));

  const std::string to = "a@b.org";
  for (const uint64_t pid : {fx.launch(fx.user, home + "poster.lua"), cr.pid}) {
    fx.throwNext = true;
    ces::Bytes reply;
    auto call = std::async(std::launch::async, [&] {
      return cc.call(pid, 0, ces::Bytes(to.begin(), to.end()), reply);
    });
    if (call.wait_for(kTestWaitLimit) != std::future_status::ready) cc.cancel();
    CES_CHECK_OK(call.get());
    BOOST_CHECK_EQUAL(std::string(reply.begin(), reply.end()), "sent");
    BOOST_CHECK(!fx.throwNext);
  }
  BOOST_CHECK_EQUAL(fx.mails(), "");
  cc.disconnect();
}
// A program owns the files that it makes with its own key.
BOOST_FIXTURE_TEST_CASE(AProgramMailsItsOwnPricedFile, PaidMailFixture) {
  const std::string path = "/h/" + user.getPublicKeyHexStr() + "/poster.lua";
  upload(user, path, poster("/p/shop/own.txt"));
  minx::Hash secret{};
  BOOST_REQUIRE(server->fileHandler()->readProgramPrivkey(path, secret));
  const KeyPair program(secret);
  server->_brr(program.getPublicKeyAsHash(), 100'000'000'000);
  upload(program, "/p/shop/own.txt", "OWN", 1'000'000);
  call(launch(user, path), "a@example.com");
  BOOST_CHECK_EQUAL(mails(), "a@example.com+own.txt");
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_FIXTURE_TEST_SUITE(MailBrokeTests, MailBrokeFixture)
BOOST_AUTO_TEST_CASE(Submit_CantPay_Denied) {
  int64_t before = balance();
  uint8_t rc = mail()->mailSubmit(me(), "u@example.com", "Hi", "Body", "");
  BOOST_CHECK_EQUAL(rc, CES_ERROR_INSUFFICIENT_BALANCE);
  BOOST_CHECK_EQUAL(before, balance());          // nothing burned
  std::lock_guard<std::mutex> lk(rec.mu);
  BOOST_CHECK(!rec.got);
}
BOOST_AUTO_TEST_SUITE_END()

namespace {

// A relay that takes many connections at a time, and counts them.
struct BusyRelay {
  using tcp = boost::asio::ip::tcp;
  boost::asio::io_context io;
  tcp::acceptor acc{io, tcp::endpoint(boost::asio::ip::address_v4::loopback(), 0)};
  std::atomic<int> now{0}, most{0}, held{0}, mails{0};
  std::atomic<bool> go{false}, stop{false};   // it holds each mail until `go`
  std::vector<std::thread> sessions;
  std::thread th{[this] { serve(); }};

  uint16_t port() const { return acc.local_endpoint().port(); }
  ~BusyRelay() {
    go = true;
    stop = true;
    boost::system::error_code ec;
    tcp::socket poke(io);
    poke.connect(acc.local_endpoint(), ec);   // ends the accept
    th.join();
    for (auto& t : sessions) t.join();
  }
  void serve() {
    for (;;) {
      auto s = std::make_shared<tcp::socket>(io);
      boost::system::error_code ec;
      acc.accept(*s, ec);
      if (ec || stop.load()) return;
      sessions.emplace_back([this, s] { session(*s); });
    }
  }
  void session(tcp::socket& s) {
    const int n = ++now;
    for (int m = most.load(); n > m && !most.compare_exchange_weak(m, n);) {}
    try {
      boost::asio::streambuf b;
      auto say = [&](const std::string& r) { boost::asio::write(s, boost::asio::buffer(r + "\r\n")); };
      auto line = [&] {
        boost::asio::read_until(s, b, "\r\n");
        std::istream is(&b);
        std::string l;
        std::getline(is, l);
        if (!l.empty()) l.pop_back();
        return l;
      };
      say("220 relay");
      for (;;) {
        const std::string l = line();
        if (l == "DATA") {
          say("354 go");
          while (line() != ".") {}
          ++held;
          waitUntil([&] { return go.load(); });
          ++mails;
          say("250 queued");
        } else if (l == "QUIT") {
          say("221 bye");
          break;
        } else {
          say("250 ok");
        }
      }
    } catch (...) {
    }
    --now;
  }
};

}  // namespace

BOOST_AUTO_TEST_SUITE(MailRelayTests)

// A burst of mails does not open a connection to the relay for each mail at the
// same time. All of them go out.
BOOST_AUTO_TEST_CASE(ABurstUsesFewConnections) {
  blog::init();
  blog::set_level(blog::fatal);
  BusyRelay relay;
  const fs::path dir = makeUniqueTempDir("mailburst");
  minx::Hash priv;
  priv.fill(0xE6);
  CesConfig cfg = makeTestConfig(dir, priv, std::numeric_limits<uint64_t>::max());
  cfg.mailRelayHost = "127.0.0.1";
  cfg.mailRelayPort = relay.port();
  cfg.mailFrom = "relay@ces";
  {
    CesServer server(cfg);
    server.start(0);
    CesServer::MailMessage m;
    m.to = "u@example.com";
    m.subject = "News";
    m.body = "Body";
    for (int i = 0; i < 20; ++i) server.mailDeliver(m);
    // The relay holds each mail. Two come, and the other 18 wait in the server.
    auto atMostWait = [&](size_t n) {
      return server.mailHasRoom((64u << 20) - n * m.body.size());
    };
    BOOST_CHECK(waitUntil([&] { return relay.held.load() == 2 && atMostWait(18); }));
    BOOST_CHECK(!atMostWait(17));
    relay.go = true;
    BOOST_CHECK(waitUntil([&] { return relay.mails.load() == 20; }));
    server.stop();
  }
  // Two at a time, and the relay can still count the two that just ended.
  BOOST_CHECK_LE(relay.most.load(), 4);
  boost::system::error_code ec;
  fs::remove_all(dir, ec);
}

// The relay does not take a mail. The sender paid already, so the operator must see it.
BOOST_AUTO_TEST_CASE(ALostMailIsInTheLog) {
  blog::init();
  blog::set_level(blog::fatal);
  // A port where nobody listens any more.
  using tcp = boost::asio::ip::tcp;
  boost::asio::io_context io;
  tcp::acceptor gone(io, tcp::endpoint(boost::asio::ip::address_v4::loopback(), 0));
  const fs::path dir = makeUniqueTempDir("maillost");
  minx::Hash priv;
  priv.fill(0xE9);
  CesConfig cfg = makeTestConfig(dir, priv, std::numeric_limits<uint64_t>::max());
  cfg.mailRelayHost = "127.0.0.1";
  cfg.mailRelayPort = gone.local_endpoint().port();
  cfg.mailFrom = "relay@ces";
  gone.close();

  namespace bl = boost::log;
  using Backend = bl::sinks::text_ostream_backend;
  std::atomic<bool> seen{false};
  auto sink = boost::make_shared<bl::sinks::synchronous_sink<Backend>>();
  sink->set_formatter([&](const bl::record_view& rec, bl::formatting_ostream&) {
    if (auto m = bl::extract<std::string>("Message", rec))
      if (m.get().find("mail: the relay") != std::string::npos) seen = true;
  });
  {
    CesServer server(cfg);
    server.start(0);
    bl::core::get()->add_sink(sink);
    blog::set_level("csv", blog::warning);
    CesServer::MailMessage m;
    m.to = "u@example.com";
    m.subject = "News";
    m.body = "Body";
    server.mailDeliver(m);
    BOOST_CHECK(waitUntil([&] {
      server.runMetricsTickOnce();
      return seen.load();
    }));
    blog::set_level("csv", blog::fatal);
    bl::core::get()->remove_sink(sink);
    server.stop();
  }
  boost::system::error_code ec;
  fs::remove_all(dir, ec);
}

// A burst of mails makes a few threads, and not one for each mail. The mails
// that wait hold a limited memory, and one that does not fit is refused.
BOOST_AUTO_TEST_CASE(ABurstUsesFewThreadsAndLittleMemory) {
  blog::init();
  blog::set_level(blog::fatal);
  // A relay that takes the connection and says nothing, so each delivery waits.
  using tcp = boost::asio::ip::tcp;
  boost::asio::io_context io;
  tcp::acceptor silent(io, tcp::endpoint(boost::asio::ip::address_v4::loopback(), 0));

  const fs::path dir = makeUniqueTempDir("mailthreads");
  minx::Hash priv;
  priv.fill(0xE8);
  CesConfig cfg = makeTestConfig(dir, priv, std::numeric_limits<uint64_t>::max());
  cfg.mailRelayHost = "127.0.0.1";
  cfg.mailRelayPort = silent.local_endpoint().port();
  cfg.mailFrom = "relay@ces";
  auto threads = [] {
    std::ifstream f("/proc/self/status");
    for (std::string l; std::getline(f, l);)
      if (l.rfind("Threads:", 0) == 0) return std::stoi(l.substr(8));
    return 0;
  };
  {
    CesServer server(cfg);
    server.start(0);
    const int before = threads();
    CesServer::MailMessage m;
    m.to = "u@example.com";
    m.subject = "News";
    m.body = "Body";
    for (int i = 0; i < 50; ++i) server.mailDeliver(m);   // it makes the threads itself
    BOOST_CHECK_LE(threads() - before, 10);   // two deliveries, each with its watchdog

    BOOST_CHECK(server.mailHasRoom(17u << 20));
    m.body.assign(17u << 20, 'x');
    for (int i = 0; i < 4; ++i) server.mailDeliver(m);
    BOOST_CHECK(!server.mailHasRoom(1));

    // The relay goes away. Each delivery fails at once, and the queue gets empty.
    silent.close();
    BOOST_CHECK(waitUntil([&] { return server.mailHasRoom(60u << 20); }));
    BOOST_CHECK(waitUntil([&] { return threads() - before < 2; }));
    server.stop();
  }
  boost::system::error_code ec;
  fs::remove_all(dir, ec);
}

BOOST_AUTO_TEST_SUITE_END()

#endif  // CES_MAIL
