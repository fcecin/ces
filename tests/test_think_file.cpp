// builtin:think with a conversation file: the server sends the backend the
// file's content plus the new text, returns only the reply, and appends the
// text and the reply to the file when the signer owns it. The reply's file
// status is the APPEND's status code. A scripted backend (no network)
// records what it was sent.

#define BOOST_TEST_DYN_LINK
#include "test_common.h"
#include "test_compute_wait.h"
#include "test_e2e_common.h"

#include <ces/keys.h>
#include <ces/server.h>
#include <ces/l2/file_client.h>
#include <ces/l2/think_backend.h>
#include <ces/l2/think_client.h>
#include <ces/l2/think_handler.h>

#include <boost/test/unit_test.hpp>

#include <atomic>
#include <chrono>
#include <cstring>
#include <future>
#include <mutex>
#include <string>
#include <thread>

using namespace ces;

namespace {

// Replies with a fixed text; records each input; can block until released.
// With `blockIf` set, only an input that ends with it blocks.
struct EchoBackend : ThinkBackend {
  std::string reply = "Hello there!";
  bool block = false;
  std::string blockIf;
  std::atomic<bool> release{false};
  std::atomic<bool> entered{false};
  std::atomic<int> calls{0};
  std::mutex mu;
  std::string lastInput;

  ThinkOutcome run(const ThinkInput& in, uint32_t,
                   const std::atomic<bool>& stop,
                   const std::function<bool(std::string_view)>& onText)
      override {
    const std::string& input = in.text;
    ++calls;
    {
      std::lock_guard<std::mutex> lk(mu);
      lastInput = input;
    }
    entered = true;
    const bool blocks =
        block && (blockIf.empty() ||
                  (input.size() >= blockIf.size() &&
                   input.compare(input.size() - blockIf.size(),
                                 blockIf.size(), blockIf) == 0));
    if (blocks) waitUntil([&] { return stop.load() || release.load(); });
    ThinkOutcome o;
    if (stop.load()) { o.status = CES_ERROR_INTERNAL; return o; }
    onText(reply);
    o.status = CES_OK;
    o.billing = ThinkOutcome::kUsage;
    o.usage = ThinkUsage{10, 0, 3};
    return o;
  }
  std::string input() {
    std::lock_guard<std::mutex> lk(mu);
    return lastInput;
  }
};

struct ThinkFileFixture {
  fs::path dir;
  std::unique_ptr<CesServer> server;
  uint16_t mainPort = 0;
  uint16_t rpcPort = 0;
  KeyPair owner, other;
  std::shared_ptr<EchoBackend> backend = std::make_shared<EchoBackend>();

  ThinkFileFixture() {
    blog::init();
    blog::set_level(blog::fatal);
    dir = makeUniqueTempDir("thinkfile");
    minx::Hash priv;
    priv.fill(0xEB);
    CesConfig cfg = makeTestConfig(dir, priv,
                                   std::numeric_limits<uint64_t>::max());
    cfg.rpcPort = 0;
    cfg.rpcAutoPort = true;
    cfg.cesplexMounts = {{"/ces/file/1", "builtin:file"},
                         {"/ces/think/1", "builtin:think"}};
    cfg.cesFileStoreDir = (dir / "cesfilestore").string();
    cfg.cesFileStoreMaxBytes = 16ull * 1024 * 1024;
    cfg.feeQuery = 0;
    cfg.thinkFeeIn = 1'000'000;
    cfg.thinkFeeOut = 2'000'000;
    cfg.thinkMaxOutTokens = 100;
    server = std::make_unique<CesServer>(cfg);
    mainPort = server->start(0);
    rpcPort = server->_rpcBoundPort();
    server->thinkHandler()->_testSetBackend(backend);
    server->_brr(owner.getPublicKeyAsHash(), 10'000'000'000);
    server->_brr(other.getPublicKeyAsHash(), 10'000'000'000);
    // _brr lands on the logic strand; wait for both funds.
    BOOST_REQUIRE(waitUntil([&] {
      return server->_l2ProgramAccountBalanceSync(owner.getPublicKeyAsHash()) > 0 &&
             server->_l2ProgramAccountBalanceSync(other.getPublicKeyAsHash()) > 0;
    }));
  }
  ~ThinkFileFixture() {
    backend->release = true;
    if (server) server->stop();
    boost::system::error_code ec;
    fs::remove_all(dir, ec);
  }

  std::string chat() { return "/h/" + owner.getPublicKeyHexStr() + "/chat.txt"; }

  void putFile(const std::string& path, const std::string& data) {
    CesFileClient fc;
    fc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
    CES_REQUIRE_OK(fc.connect("localhost", rpcPort, owner));
    uint64_t fb = 0, cost = 0;
    CES_REQUIRE_OK(fc.create(path, data.size(), 0, 100'000'000, fb, cost));
    CES_REQUIRE_OK(fc.write(path, 0, ces::Bytes(data.begin(), data.end()), fb));
    fc.disconnect();
  }
  std::string getFile(const std::string& path) {
    CesFileClient fc;
    fc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
    if (fc.connect("localhost", rpcPort, owner) != CES_OK) return "<err>";
    CesFileClient::StatInfo st{};
    if (fc.stat(path, st) != CES_OK) return "<err>";
    ces::Bytes out;
    minx::Hash h;
    if (st.size > 0 &&
        fc.read(path, 0, static_cast<uint32_t>(st.size), out, h) != CES_OK)
      return "<err>";
    fc.disconnect();
    return std::string(out.begin(), out.end());
  }
  uint8_t think(const KeyPair& who, const std::string& text,
                const std::string& file, std::string& reply,
                uint8_t& appendError) {
    CesThinkClient tc;
    tc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
    if (tc.connect("localhost", rpcPort, who) != CES_OK)
      return CES_ERROR_INTERNAL;
    uint64_t charged = 0;
    return tc.think(text, nullptr, reply, charged, file, &appendError);
  }
};

}  // namespace

BOOST_FIXTURE_TEST_SUITE(ThinkFileTests, ThinkFileFixture)

// ("hi!", file) sends file + "hi!", returns only the reply, and the file
// grows by "hi!" + reply. The next turn sends the whole transcript.
BOOST_AUTO_TEST_CASE(File_IsContext_AndGrowsByEachTurn) {
  putFile(chat(), "og|");
  std::string reply;
  uint8_t appendError = 0xFF;
  CES_REQUIRE_OK(think(owner, "hi!", chat(), reply, appendError));
  BOOST_CHECK_EQUAL(reply, "Hello there!");
  BOOST_CHECK_EQUAL(appendError, CES_OK);
  BOOST_CHECK_EQUAL(backend->input(), "og|hi!");
  BOOST_CHECK_EQUAL(getFile(chat()), "og|hi!Hello there!");

  backend->reply = "nothing new";
  CES_REQUIRE_OK(think(owner, "so whazap?", chat(), reply, appendError));
  BOOST_CHECK_EQUAL(reply, "nothing new");
  BOOST_CHECK_EQUAL(appendError, CES_OK);
  BOOST_CHECK_EQUAL(backend->input(), "og|hi!Hello there!so whazap?");
  BOOST_CHECK_EQUAL(getFile(chat()),
                    "og|hi!Hello there!so whazap?nothing new");
}

// A signer who does not own the file uses it as context only.
BOOST_AUTO_TEST_CASE(NotOwner_ContextOnly) {
  putFile(chat(), "shared|");
  std::string reply;
  uint8_t appendError = 0xFF;
  CES_REQUIRE_OK(think(other, "hi!", chat(), reply, appendError));
  BOOST_CHECK_EQUAL(appendError, CES_ERROR_NOT_OWNER);
  BOOST_CHECK_EQUAL(backend->input(), "shared|hi!");
  BOOST_CHECK_EQUAL(getFile(chat()), "shared|");
}

// A think call cannot show or limit the price of a file. So a file of another person
// that has a price is not read, and the signer keeps the credits.
BOOST_AUTO_TEST_CASE(NotOwner_PaysNoPrice) {
  putFile(chat(), "shared|");
  CesFileClient fc;
  fc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(fc.connect("localhost", rpcPort, owner));
  uint64_t set = 0;
  CES_REQUIRE_OK(fc.setPrice(chat(), 1'000'000'000, set));
  const minx::Hash pk = other.getPublicKeyAsHash();
  const int64_t before = server->_l2ProgramAccountBalanceSync(pk);
  std::string reply;
  uint8_t appendError = 0xFF;
  BOOST_CHECK_EQUAL(think(other, "hi!", chat(), reply, appendError),
                    CES_ERROR_PRICE_TOO_HIGH);
  BOOST_CHECK_EQUAL(backend->calls.load(), 0);
  BOOST_CHECK_GT(server->_l2ProgramAccountBalanceSync(pk), before - 100'000'000);

  CES_CHECK_OK(think(owner, "hi!", chat(), reply, appendError));   // the owner pays no price
  BOOST_CHECK_EQUAL(backend->input(), "shared|hi!");
}

// A file whose balance cannot pay the append: the reply comes back, the
// file does not change, and the file status says why.
BOOST_AUTO_TEST_CASE(UnfundedFile_ReplyButNoAppend) {
  putFile(chat(), "og|");
  {
    CesFileClient fc;
    fc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
    CES_REQUIRE_OK(fc.connect("localhost", rpcPort, owner));
    CesFileClient::StatInfo st{};
    CES_REQUIRE_OK(fc.stat(chat(), st));
    BOOST_REQUIRE_GT(st.fileBalance, 1u);
    uint64_t fb = 0;
    CES_REQUIRE_OK(fc.withdraw(chat(), st.fileBalance - 1, fb));
    BOOST_REQUIRE_EQUAL(fb, 1u);
  }
  std::string reply;
  uint8_t appendError = 0xFF;
  CES_REQUIRE_OK(think(owner, "hi!", chat(), reply, appendError));
  BOOST_CHECK_EQUAL(reply, "Hello there!");
  BOOST_CHECK_EQUAL(appendError, CES_ERROR_INSUFFICIENT_BALANCE);
  BOOST_CHECK_EQUAL(getFile(chat()), "og|");
}

// A missing file refuses the call before the backend runs.
BOOST_AUTO_TEST_CASE(MissingFile_Refused) {
  std::string reply;
  uint8_t appendError = 0xFF;
  BOOST_CHECK_EQUAL(think(owner, "hi!", chat(), reply, appendError),
                    CES_ERROR_FILE_NOT_FOUND);
  BOOST_CHECK_EQUAL(backend->calls.load(), 0);
}

// No file: the call is plain text in, text out.
BOOST_AUTO_TEST_CASE(NoFile_PlainCall) {
  std::string reply;
  uint8_t appendError = 0xFF;
  CES_REQUIRE_OK(think(owner, "hi!", "", reply, appendError));
  BOOST_CHECK_EQUAL(appendError, CES_OK);   // the normal outcome: no file
  BOOST_CHECK_EQUAL(backend->input(), "hi!");
}

// One call at a time per file: a second call on the same path is refused,
// so two turns never answer the same transcript.
BOOST_AUTO_TEST_CASE(SameFile_OneCallAtATime) {
  putFile(chat(), "og|");
  backend->block = true;
  uint8_t rc1 = CES_ERROR_INTERNAL;
  std::thread first([&] {
    std::string reply;
    uint8_t appendError = 0xFF;
    rc1 = think(owner, "one", chat(), reply, appendError);
  });
  BOOST_REQUIRE(waitUntil([&] { return backend->entered.load(); }));
  std::string reply;
  uint8_t appendError = 0xFF;
  BOOST_CHECK_EQUAL(think(owner, "two", chat(), reply, appendError),
                    CES_ERROR_QUEUE_FULL);
  backend->release = true;
  first.join();
  BOOST_CHECK_EQUAL(rc1, CES_OK);
  BOOST_CHECK_EQUAL(getFile(chat()), "og|oneHello there!");
}

// A signer who does not own the file cannot append to it, so its call does
// not lock the file. The owner's turn runs while that call waits.
BOOST_AUTO_TEST_CASE(NotOwner_DoesNotLockTheFile) {
  putFile(chat(), "og|");
  backend->block = true;
  backend->blockIf = "peek";
  uint8_t rcOther = CES_ERROR_INTERNAL;
  std::thread first([&] {
    std::string reply;
    uint8_t appendError = 0xFF;
    rcOther = think(other, "peek", chat(), reply, appendError);
  });
  BOOST_REQUIRE(waitUntil([&] { return backend->entered.load(); }));
  std::string reply;
  uint8_t appendError = 0xFF;
  BOOST_CHECK_EQUAL(think(owner, "mine", chat(), reply, appendError), CES_OK);
  BOOST_CHECK_EQUAL(appendError, CES_OK);
  backend->release = true;
  first.join();
  BOOST_CHECK_EQUAL(rcOther, CES_OK);
  BOOST_CHECK_EQUAL(getFile(chat()), "og|mineHello there!");
}

// The file is free again before the reply ends, so the next turn on the
// same channel never gets QUEUE_FULL.
BOOST_AUTO_TEST_CASE(SameFile_NextTurnRightAway) {
  putFile(chat(), "og|");
  CesThinkClient tc;
  tc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(tc.connect("localhost", rpcPort, owner));
  for (int i = 0; i < 20; ++i) {
    std::string reply;
    uint64_t charged = 0;
    uint8_t appendError = 0xFF;
    CES_REQUIRE_OK(tc.think("t", nullptr, reply, charged, chat(),
                            &appendError));
    BOOST_CHECK_EQUAL(appendError, CES_OK);
  }
}

// The /m/ zone is private. A THINK on someone else's /m/ path gets
// NOT_OWNER whether the file exists or not, so the status tells nothing.
BOOST_AUTO_TEST_CASE(MailZone_Refused) {
  std::string reply;
  uint8_t appendError = 0xFF;
  BOOST_CHECK_EQUAL(think(owner, "hi!", "/m/" + other.getPublicKeyHexStr() +
                                            "/inbox/x",
                          reply, appendError),
                    CES_ERROR_NOT_OWNER);
  BOOST_CHECK_EQUAL(backend->calls.load(), 0);
}

// The owner's own /m/ file is a private conversation: THINK reads it and
// appends to it in-process, and nobody reads it over the wire, the owner
// included.
BOOST_AUTO_TEST_CASE(OwnPrivateZone_IsAConversation) {
  const std::string path = "/m/" + owner.getPublicKeyHexStr() + "/chat.txt";
  putFile(path, "og|");
  std::string reply;
  uint8_t appendError = 0xFF;
  CES_REQUIRE_OK(think(owner, "hi!", path, reply, appendError));
  BOOST_CHECK_EQUAL(appendError, CES_OK);
  BOOST_CHECK_EQUAL(backend->input(), "og|hi!");
  backend->reply = "again";
  CES_REQUIRE_OK(think(owner, "more", path, reply, appendError));
  BOOST_CHECK_EQUAL(backend->input(), "og|hi!Hello there!more");
  // No wire read or stat, also for the owner.
  BOOST_CHECK_EQUAL(getFile(path), "<err>");
  // Another signer on this path: NOT_OWNER, as for a path with no file.
  const int calls = backend->calls.load();
  BOOST_CHECK_EQUAL(think(other, "hi!", path, reply, appendError), CES_ERROR_NOT_OWNER);
  BOOST_CHECK_EQUAL(think(other, "hi!", "/m/" + owner.getPublicKeyHexStr() + "/none.txt", reply,
                          appendError),
                    CES_ERROR_NOT_OWNER);
  BOOST_CHECK_EQUAL(backend->calls.load(), calls);
}

// A price above all that an account can hold refuses the read, and makes no
// credits.
BOOST_AUTO_TEST_CASE(APriceNobodyCanPay) {
  putFile(chat(), "x");
  CesFileClient fc;
  fc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(fc.connect("localhost", rpcPort, owner));
  const uint64_t top = std::numeric_limits<int64_t>::max();
  for (uint64_t price : {top, top - 1, top + 1, top + 2, 2 * top + 1, uint64_t(1) << 47}) {
    uint64_t set = 0;
    CES_REQUIRE_OK(fc.setPrice(chat(), price, set));
    CesFileClient::StatInfo before{}, after{};
    CES_REQUIRE_OK(fc.stat(chat(), before));
    std::string reply;
    uint8_t appendError = 0xFF;
    BOOST_CHECK_MESSAGE(think(other, "hi!", chat(), reply, appendError) ==
                          CES_ERROR_PRICE_TOO_HIGH, price);
    CES_REQUIRE_OK(fc.stat(chat(), after));
    BOOST_CHECK_MESSAGE(after.fileBalance <= before.fileBalance,
                        price << ": " << before.fileBalance << " to " << after.fileBalance);
  }
  BOOST_CHECK_EQUAL(backend->calls.load(), 0);
}

// `cesh think --file` takes the short names of the file commands.
BOOST_AUTO_TEST_CASE(Cesh_ABareNameIsInTheHomeOfTheSigner) {
  putFile(chat(), "og|");
  const auto r = ces::e2e::runShell(
    "CESH_WALLET=\"00" + owner.getPrivateKeyHexStr() + "\" " +
    ces::e2e::findCeshBinary() + " --server localhost:" + std::to_string(mainPort) +
    " --rpc-port " + std::to_string(rpcPort) +
    " -l fatal think --file chat.txt 'hi!'", 60);
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  BOOST_CHECK_EQUAL(getFile(chat()), "og|hi!Hello there!");
}

struct TurnSink : ThinkSink {
  std::promise<uint8_t> done;
  bool open() override { return true; }
  void piece(std::string_view) override {}
  void finish(uint8_t status, uint64_t, const std::string&, uint8_t) override {
    done.set_value(status);
  }
};

// A turn that takes the size of the file, and goes on when another turn has
// ended, has the text of that turn. It never answers the older text.
BOOST_AUTO_TEST_CASE(SameFile_ATurnNeverMissesTheOneBefore) {
  putFile(chat(), "og|");
  ThinkFile file;
  file.path = chat();
  const minx::Hash me = owner.getPublicKeyAsHash();
  std::memcpy(file.caller.data(), me.data(), 32);
  file.payByAccount = true;
  file.payerAccount = file.caller;
  auto start = [&](const std::string& text) {
    auto sink = std::make_shared<TurnSink>();
    server->thinkHandler()->submit(me, ThinkInput{text}, sink, file);
    return sink->done.get_future().share();
  };
  backend->block = true;
  backend->blockIf = "A";
  const auto a = start("A");
  BOOST_REQUIRE(waitUntil([&] { return backend->entered.load(); }));
  std::promise<void> sized;
  server->thinkHandler()->_testAfterStat = [&sized, a] {
    sized.set_value();
    a.wait();
  };
  const auto b = start("B");
  sized.get_future().wait();   // B has the size of "og|"
  backend->release = true;     // and now A adds its text
  CES_REQUIRE_OK(a.get());
  CES_REQUIRE_OK(b.get());
  BOOST_CHECK_EQUAL(backend->input(), "og|AHello there!B");
  BOOST_CHECK_EQUAL(getFile(chat()), "og|AHello there!BHello there!");
}

BOOST_AUTO_TEST_SUITE_END()
