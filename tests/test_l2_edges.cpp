// L2 file handler edge coverage on the wire path (dispatch* / signerBilling):
//   - positive per-op dedup: a replayed envelope applies once
//   - APPEND over the wire (no cesh subcommand reaches dispatchAppend)
//   - RESIZE grow and shrink over the wire (dispatchResize)
// In-process: one CesServer with /ces/file/1, driven through CesFileClient.

#define BOOST_TEST_DYN_LINK
#include "test_common.h"
#include "test_compute_wait.h"
#include "test_e2e_common.h"

#include <ces/l2/file_client.h>
#include <ces/l2/file_handler.h>
#include <ces/cesplex/mux.h>
#include <ces/cesplex/session.h>
#include <ces/ramfilestore.h>
#include <ces/server.h>

#include <chrono>
#include <fstream>
#include <thread>

#include <unistd.h>

using namespace ces;

namespace {

struct L2EdgeFixture {
  std::unique_ptr<CesServer> server;
  fs::path tempDir;
  uint16_t rpcPort = 0;
  KeyPair ownerKey;
  std::string base;   // "/h/<ownerhex>/"

  L2EdgeFixture() {
    blog::init();
    blog::set_level(blog::fatal);

    tempDir = makeUniqueTempDir("l2_edges");

    minx::Hash serverPriv;
    serverPriv.fill(0xA7);

    CesConfig cfg = makeTestConfig(
      tempDir, serverPriv, std::numeric_limits<uint64_t>::max());
    cfg.rpcPort = 0;
    cfg.rpcAutoPort = true;
    cfg.cesplexMounts = { {"/ces/file/1", "builtin:file"} };
    cfg.cesFileStoreMaxBytes = 64ull * 1024 * 1024;
    cfg.feeFileRent = 1;
    // Full fees so dedup / billing math is exact and not load-scaled.
    cfg.feeDiscountEnabled = false;
    cfg.feeQuery = 1'000'000;

    server = std::make_unique<CesServer>(cfg);
    BOOST_REQUIRE(server->start(0) > 0);
    rpcPort = server->_rpcBoundPort();
    BOOST_REQUIRE(rpcPort > 0);

    server->_brr(ownerKey.getPublicKeyAsHash(), 100'000'000'000ull);
    base = "/h/" + ownerKey.getPublicKeyHexStr() + "/";

    server->_drainLogic();
  }

  ~L2EdgeFixture() {
    if (server) server->stop();
    boost::system::error_code ec;
    fs::remove_all(tempDir, ec);
  }

  // Open a fresh CesFileClient bound as the owner.
  void connect(CesFileClient& fc) {
    fc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
    CES_REQUIRE_OK(fc.connect("localhost", rpcPort, ownerKey));
  }
};

// File-handler per-op verb bytes (TU-local in file_handler.cpp). Mirrored
// here so the raw-channel replay test can drive verbs without the client lib.
constexpr uint8_t kVerbCreate  = 0x01;
constexpr uint8_t kVerbDeposit = 0x05;

} // namespace

BOOST_AUTO_TEST_SUITE(L2EdgeTests)

// A byte-identical retransmit of a NONCELESS verb is deduped: same envelope ->
// same per-op salt -> same sig hash, so the second send returns OK without
// applying the deposit again. buildEnvelope() mints a fresh salt per call, so
// reaching the dedup branch requires reusing one envelope, not two deposit()
// calls.
BOOST_FIXTURE_TEST_CASE(DepositRetransmitDeduped, L2EdgeFixture) {
  const std::string path = base + "dedup.txt";

  CesPlexClient cpc;
  cpc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(cpc.connect("localhost", rpcPort, "/ces/file/1", ownerKey));

  const uint64_t createDeposit = 2'000'000'000ull;
  // CREATE the file (ordinary op, fresh salt).
  {
    ces::Bytes pre;
    ces::Buffer::put<uint32_t>(pre, CES_NONCELESS);
    ces::Buffer::put<uint64_t>(pre, /*size=*/64);
    ces::Buffer::put<uint64_t>(pre, /*pricePerKb=*/0);
    ces::Buffer::put<uint64_t>(pre, createDeposit);
    ces::Buffer::put<uint16_t>(pre, static_cast<uint16_t>(path.size()));
    pre.insert(pre.end(), path.begin(), path.end());
    auto env = cpc.buildEnvelope(kVerbCreate, pre);
    ces::Bytes resp;
    CES_REQUIRE_OK(cpc.driveVerb(kVerbCreate, env, /*fixedPre=*/16,
                                 nullptr, resp));
  }

  const uint64_t amount = 1'000'000'000ull;
  // ONE deposit envelope...
  ces::Bytes pre;
  ces::Buffer::put<uint32_t>(pre, CES_NONCELESS);
  ces::Buffer::put<uint64_t>(pre, amount);
  ces::Buffer::put<uint16_t>(pre, static_cast<uint16_t>(path.size()));
  pre.insert(pre.end(), path.begin(), path.end());
  auto env = cpc.buildEnvelope(kVerbDeposit, pre);

  // ...driven twice, byte-for-byte.
  ces::Bytes r1, r2;
  CES_REQUIRE_OK(cpc.driveVerb(kVerbDeposit, env, /*fixedPre=*/8, nullptr, r1));
  CES_REQUIRE_OK(cpc.driveVerb(kVerbDeposit, env, /*fixedPre=*/8, nullptr, r2));

  uint64_t fb1 = ces::Buffer::peek<uint64_t>(r1.data());
  uint64_t fb2 = ces::Buffer::peek<uint64_t>(r2.data());

  // Dedup contract: the replay reports the same balance and adds no credit.
  // (Back-to-back, lazy rent on 64 bytes is ~0, so the two reads are equal.)
  BOOST_CHECK_EQUAL(fb1, fb2);
  // Exactly one deposit landed: balance is ~create+amount, never +2*amount.
  BOOST_CHECK_LT(fb2, createDeposit + amount + amount / 2);
  BOOST_CHECK_GT(fb2, createDeposit + amount / 2);

  cpc.disconnect();
}

// APPEND over the wire grows the file by the payload length.
BOOST_FIXTURE_TEST_CASE(WireAppendGrowsFile, L2EdgeFixture) {
  const std::string path = base + "append.bin";

  CesFileClient fc;
  connect(fc);

  uint64_t fb = 0, cost = 0;
  CES_REQUIRE_OK(fc.create(path, /*size=*/10, /*pricePerKb=*/0,
                           /*initialDeposit=*/1'000'000'000ull, fb, cost));

  ces::Bytes tail = {'A', 'B', 'C', 'D', 'E'};
  uint64_t fbAfter = 0, newSize = 0;
  CES_REQUIRE_OK(fc.append(path, tail, fbAfter, newSize));
  BOOST_CHECK_EQUAL(newSize, 15u);

  CesFileClient::StatInfo info;
  CES_REQUIRE_OK(fc.stat(path, info));
  BOOST_CHECK_EQUAL(info.size, 15u);

  fc.disconnect();
}

// RESIZE over the wire shrinks then grows; STAT reflects each new size.
BOOST_FIXTURE_TEST_CASE(WireResizeGrowsAndShrinks, L2EdgeFixture) {
  const std::string path = base + "resize.bin";

  CesFileClient fc;
  connect(fc);

  uint64_t fb = 0, cost = 0;
  CES_REQUIRE_OK(fc.create(path, /*size=*/100, /*pricePerKb=*/0,
                           /*initialDeposit=*/1'000'000'000ull, fb, cost));

  uint64_t newSize = 0;
  CES_REQUIRE_OK(fc.resize(path, 40, newSize));
  BOOST_CHECK_EQUAL(newSize, 40u);
  {
    CesFileClient::StatInfo info;
    CES_REQUIRE_OK(fc.stat(path, info));
    BOOST_CHECK_EQUAL(info.size, 40u);
  }

  CES_REQUIRE_OK(fc.resize(path, 250, newSize));
  BOOST_CHECK_EQUAL(newSize, 250u);
  {
    CesFileClient::StatInfo info;
    CES_REQUIRE_OK(fc.stat(path, info));
    BOOST_CHECK_EQUAL(info.size, 250u);
  }

  fc.disconnect();
}

constexpr uint8_t kVerbRead = 0x03;

// A copy of a READ pays nothing, so it gets nothing. The signer chooses the bytes
// that the server knows a copy by, so each READ could look like one.
BOOST_FIXTURE_TEST_CASE(ACopyOfAReadGetsNoData, L2EdgeFixture) {
  const std::string path = base + "book.txt";
  CesFileClient fc;
  connect(fc);
  uint64_t fb = 0, cost = 0, price = 0;
  CES_REQUIRE_OK(fc.create(path, 64, 0, 1'000'000'000ull, fb, cost));
  CES_REQUIRE_OK(fc.setPrice(path, 5'000'000, price));

  KeyPair reader;
  server->_brr(reader.getPublicKeyAsHash(), 10'000'000'000ll);
  server->_drainLogic();
  CesPlexClient cpc;
  cpc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(cpc.connect("localhost", rpcPort, "/ces/file/1", reader));
  ces::Bytes pre;
  ces::Buffer::put<uint32_t>(pre, CES_NONCELESS);
  ces::Buffer::put<uint64_t>(pre, /*offset=*/0);
  ces::Buffer::put<uint32_t>(pre, /*length=*/64);
  ces::Buffer::put<uint16_t>(pre, static_cast<uint16_t>(path.size()));
  pre.insert(pre.end(), path.begin(), path.end());
  const auto env = cpc.buildEnvelope(kVerbRead, pre);
  auto read = [&](ces::Bytes& body) {
    ces::Bytes resp;
    return cpc.driveVerb(kVerbRead, env, /*fixedPre=*/8 + 32, nullptr,
                         [](const ces::Bytes& p) { return ces::Buffer::peek<uint64_t>(p.data()); },
                         {}, resp, body);
  };

  ces::Bytes first, copy;
  CES_REQUIRE_OK(read(first));
  BOOST_CHECK_EQUAL(first.size(), 64u);
  CES_CHECK_RC_EQ(read(copy), CES_ERROR_WRONG_NONCE);
  BOOST_CHECK(copy.empty());
  cpc.disconnect();
  fc.disconnect();
}

constexpr uint8_t kVerbHeadPut = 0x14;

// The first part of a HEAD_PUT of the head "site" of a key.
static ces::Bytes headRequest(const KeyPair& owner, uint32_t number, const std::string& text) {
  const std::string pub = owner.getPublicKeyHexStr();
  const std::string head = "/p/key/" + pub + "/site";
  const uint64_t seq = getMicrosSinceEpoch() / 1000;
  const minx::Hash sha = ces::sha256(reinterpret_cast<const uint8_t*>(text.data()), text.size());
  const std::string canon = "CESH1|" + pub + "|site|" + std::to_string(seq) + "|" + minx::hashToString(sha);
  const Signature sig = owner.signData(canon.data(), canon.size());
  ces::Bytes pre;
  ces::Buffer::put<uint32_t>(pre, number);
  ces::Buffer::put<uint64_t>(pre, seq);
  ces::Buffer::put<uint64_t>(pre, /*deposit=*/1'000'000'000ull);
  ces::Buffer::put<uint64_t>(pre, /*targetBalance=*/0);
  ces::Buffer::put<uint32_t>(pre, static_cast<uint32_t>(text.size()));
  pre.insert(pre.end(), sig.begin(), sig.end());
  ces::Buffer::put<uint16_t>(pre, static_cast<uint16_t>(head.size()));
  pre.insert(pre.end(), head.begin(), head.end());
  return pre;
}

// A copy of a HEAD_PUT pays nothing, so the server writes nothing for it. The head
// is gone here, or the copy would find its own text.
BOOST_FIXTURE_TEST_CASE(ACopyOfAHeadIsNotWritten, L2EdgeFixture) {
  const std::string text = "version 1";
  CesPlexClient cpc;
  cpc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(cpc.connect("localhost", rpcPort, "/ces/file/1", ownerKey));
  const auto env = cpc.buildEnvelope(kVerbHeadPut, headRequest(ownerKey, CES_NONCELESS, text));
  auto send = [&] {
    ces::Bytes resp, body;
    return cpc.driveVerb(kVerbHeadPut, env, /*fixedPre=*/1 + 8 + 8, nullptr, nullptr,
                         ces::Bytes(text.begin(), text.end()), resp, body);
  };
  CES_REQUIRE_OK(send());
  fs::remove_all(fs::path(server->_config().cesFileStoreDir) / "p/key");
  CES_CHECK_RC_EQ(send(), CES_ERROR_WRONG_NONCE);
  CES_CHECK_RC_EQ(send(), CES_ERROR_WRONG_NONCE);
  cpc.disconnect();
}

// A verb that the server refused does not run later. Its signer read that it failed, and
// a copy of it can come when the reason is gone.
BOOST_FIXTURE_TEST_CASE(ACopyOfARefusedVerbNeverRuns, L2EdgeFixture) {
  const std::string path = "/p/order-17";
  KeyPair ana;
  const minx::Hash ak = ana.getPublicKeyAsHash();
  server->_brr(ak, 5'000'000'000);
  server->_drainLogic();
  CesPlexClient cpc;
  cpc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(cpc.connect("localhost", rpcPort, "/ces/file/1", ana));
  ces::Bytes pre;
  ces::Buffer::put<uint32_t>(pre, CES_NONCELESS);
  ces::Buffer::put<uint64_t>(pre, /*amount=*/1'000'000'000ull);
  ces::Buffer::put<uint16_t>(pre, static_cast<uint16_t>(path.size()));
  pre.insert(pre.end(), path.begin(), path.end());
  const auto env = cpc.buildEnvelope(kVerbDeposit, pre);
  const auto send = [&] {
    ces::Bytes resp;
    return cpc.driveVerb(kVerbDeposit, env, /*fixedPre=*/8, nullptr, resp);
  };
  CES_REQUIRE_RC_EQ(send(), CES_ERROR_FILE_NOT_FOUND);

  // Another person makes the file.
  CesFileClient fc;
  connect(fc);
  uint64_t fb = 0, cost = 0;
  CES_REQUIRE_OK(fc.create(path, 64, 0, 1'000'000'000ull, fb, cost));

  const int64_t before = server->_l2ProgramAccountBalanceSync(ak);
  CES_CHECK_RC_EQ(send(), CES_ERROR_WRONG_NONCE);
  BOOST_CHECK_EQUAL(server->_l2ProgramAccountBalanceSync(ak), before);
  cpc.disconnect();
  fc.disconnect();
}

// A wrong number costs nothing, and this verb writes before it charges. So it takes no
// number, and each request pays.
BOOST_FIXTURE_TEST_CASE(AHeadWithAWrongNumberPays, L2EdgeFixture) {
  const std::string text = "version 1";
  const minx::Hash owner = ownerKey.getPublicKeyAsHash();
  CesPlexClient cpc;
  cpc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(cpc.connect("localhost", rpcPort, "/ces/file/1", ownerKey));
  const int64_t before = server->_balanceOf(owner);
  ces::Bytes resp, body;
  CES_CHECK_OK(cpc.driveVerb(kVerbHeadPut,
                             cpc.buildEnvelope(kVerbHeadPut, headRequest(ownerKey, server->_nonceOf(owner) + 1000, text)),
                             /*fixedPre=*/1 + 8 + 8, nullptr, nullptr,
                             ces::Bytes(text.begin(), text.end()), resp, body));
  BOOST_CHECK_LE(server->_balanceOf(owner), before - 1'000'000'000);
  cpc.disconnect();
}

// A body that a client promises and does not send takes no memory of the server.
// The key needs no account to promise one.
BOOST_AUTO_TEST_CASE(APromisedBodyTakesNoMemory) {
  blog::init();
  blog::set_level(blog::fatal);
  const fs::path dir = makeUniqueTempDir("promise");
  minx::Hash priv;
  priv.fill(0xA8);
  CesConfig cfg = makeTestConfig(dir, priv, std::numeric_limits<uint64_t>::max());
  cfg.rpcPort = 0;
  cfg.rpcAutoPort = true;
  cfg.cesplexMounts = {{"/ces/think/1", "builtin:think"}};
  cfg.thinkMaxInputBytes = 256u << 20;
  {
    CesServer server(cfg);
    BOOST_REQUIRE(server.start(0) > 0);
    CesPlexClient plex;
    plex.setServerPubkey(server._serverKeyPair().getPublicKeyAsHash());
    CES_REQUIRE_OK(plex.connect("localhost", server._rpcBoundPort(), "/ces/think/1", KeyPair()));

    constexpr uint8_t kVerbThink = 1;
    ces::Bytes pre;
    ces::Buffer::put<uint32_t>(pre, CES_NONCELESS);
    ces::Buffer::put<uint32_t>(pre, cfg.thinkMaxInputBytes);   // the length of the text
    pre.insert(pre.end(), 32, 0);                              // its hash
    const auto env = plex.buildEnvelope(kVerbThink, pre);

    auto rss = [] {
      std::ifstream f("/proc/self/statm");
      size_t pages = 0, resident = 0;
      f >> pages >> resident;
      return resident * static_cast<size_t>(sysconf(_SC_PAGESIZE));
    };
    auto received = [&] {
      uint64_t n = 0;
      for (const auto& c : server._channelMeter()->snapshot()) n += c.metrics.bytesReceived;
      return n;
    };
    const uint64_t bound = received();
    const size_t before = rss();
    // Sends the head only, so no answer can come.
    std::thread waiting([&] {
      ces::Bytes outPre, outBody;
      plex.channel()->driveVerb(kVerbThink, env, 0, nullptr, {}, {}, outPre, outBody,
                                /*untilClosed=*/true);
    });
    BOOST_CHECK(waitUntil([&] { return received() >= bound + env.size(); }));
    // The server answers another client after it took the head.
    CesPlexClient other;
    CES_CHECK_OK(other.connect("localhost", server._rpcBoundPort(), "/ces/think/1", KeyPair()));
    BOOST_CHECK_MESSAGE(rss() < before + (64u << 20),
                        "the server took the memory of a body that did not come");
    plex.channel()->cancel();
    waiting.join();
    other.disconnect();
    plex.disconnect();
    server.stop();
  }
  boost::system::error_code ec;
  fs::remove_all(dir, ec);
}

// The time of a step is for a server that does not answer. A body that keeps
// moving can take longer than that, in both directions.
BOOST_AUTO_TEST_CASE(ALongBodyOnASlowLinkArrives) {
  const fs::path dir = makeUniqueTempDir("plex_slow");
  minx::Hash priv;
  priv.fill(0xCE);
  CesConfig cfg = makeTestConfig(dir, priv, std::numeric_limits<uint64_t>::max());
  cfg.rpcPort = 0;
  cfg.rpcAutoPort = true;
  cfg.cesplexMounts = {{"/ces/file/1", "builtin:file"}};
  cfg.cesFileStoreMaxBytes = 64ull * 1024 * 1024;
  cfg.feeFileRent = 1;
  cfg.rpcRudpBytesPerSecond = 400'000;
  cfg.rpcRudpBurstBytes = 64 * 1024;
  {
    CesServer server(cfg);
    BOOST_REQUIRE(server.start(0) > 0);
    KeyPair owner;
    server._brr(owner.getPublicKeyAsHash(), 10'000'000'000);
    server._drainLogic();

    CesPlexClient link;
    CES_REQUIRE_OK(link.connect("localhost", server._rpcBoundPort(),
                                "/ces/file/1", owner));
    link.channel()->_testSetVerbTimeout(std::chrono::milliseconds(250));
    CesFileClient fc;
    fc.attach(*link.channel());

    const std::string path = "/h/" + owner.getPublicKeyHexStr() + "/slow.bin";
    const ces::Bytes data(320'000, 0x61);   // 0.6 s for each direction
    uint64_t fb = 0, cost = 0;
    CES_REQUIRE_OK(fc.create(path, data.size(), 0, 1'000'000'000, fb, cost));
    CES_REQUIRE_OK(fc.write(path, 0, data, fb));
    ces::Bytes got;
    minx::Hash range{};
    CES_REQUIRE_OK(fc.read(path, 0, static_cast<uint32_t>(data.size()), got, range));
    BOOST_CHECK(got == data);

    link.disconnect();
    server.stop(false);
  }
  boost::system::error_code ec;
  fs::remove_all(dir, ec);
}

// The server refuses a WRITE by its length. The client gets the code, also for a
// body that fits in no buffer, and the next verb works.
BOOST_FIXTURE_TEST_CASE(ARefusedWriteKeepsTheChannel, L2EdgeFixture) {
  const std::string path = base + "refused.bin";
  CesFileClient fc;
  connect(fc);
  uint64_t fb = 0, cost = 0;
  CES_REQUIRE_OK(fc.create(path, /*size=*/10, /*pricePerKb=*/0,
                           /*initialDeposit=*/1'000'000'000ull, fb, cost));
  CesFileClient::StatInfo info;
  for (size_t n : {size_t{0}, size_t{1024 * 1024 + 1}, size_t{8 * 1024 * 1024}}) {
    CES_CHECK_RC_EQ(fc.write(path, 0, ces::Bytes(n, 0x61), fb), CES_ERROR_BAD_INPUT);
    CES_CHECK_RC_EQ(fc.stat(path, info), CES_OK);
  }
  fc.disconnect();
}

// A rate limit of the rpc port works with no burst limit beside it.
BOOST_AUTO_TEST_CASE(ARateAloneLimitsAConnection) {
  const fs::path dir = makeUniqueTempDir("plex_rate");
  minx::Hash priv;
  priv.fill(0xCF);
  CesConfig cfg = makeTestConfig(dir, priv, std::numeric_limits<uint64_t>::max());
  cfg.rpcAutoPort = true;
  cfg.cesplexMounts = {{"/ces/file/1", "builtin:file"}};
  cfg.cesFileStoreMaxBytes = 1ull << 30;
  cfg.feeFileRent = 1;
  cfg.rpcRudpBytesPerSecond = 200'000;
  {
    CesServer server(cfg);
    server.start(0);
    BOOST_REQUIRE(server._rpcBoundPort() != 0);
    KeyPair owner;
    server._brr(owner.getPublicKeyAsHash(), 10'000'000'000);
    server._drainLogic();

    CesFileClient fc;
    CES_REQUIRE_OK(fc.connect("localhost", server._rpcBoundPort(), owner));
    const std::string path = "/h/" + owner.getPublicKeyHexStr() + "/rate.bin";
    const ces::Bytes data(260'000, 0x61);
    uint64_t fb = 0, cost = 0;
    CES_REQUIRE_OK(fc.create(path, data.size(), 0, 1'000'000'000, fb, cost));
    const auto t0 = std::chrono::steady_clock::now();
    CES_REQUIRE_OK(fc.write(path, 0, data, fb));
    // 200,000 bytes go at once, and the other 60,000 need about 300 ms.
    BOOST_CHECK(std::chrono::steady_clock::now() - t0 >= std::chrono::milliseconds(200));
    fc.disconnect();
    server.stop(false);
  }
  boost::system::error_code ec;
  fs::remove_all(dir, ec);
}

BOOST_AUTO_TEST_SUITE_END()
