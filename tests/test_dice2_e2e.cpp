// E2E: the shipped /s/dice2.lua paid via SYS_L2_CALL. Deploys dice2.lua,
// launches it, funds the house, and fires paid bets -- a gateway VM program
// issues SYS_L2_CALL at the instance's pid with value = bet and payload = the
// better's pubkey. Each round the house settles to exactly +bet (tails) or
// -bet (heads, 2x paid out); both outcomes must occur cleanly and the house
// conserves. This is the practical proof that SYS_L2_CALL carries a payment,
// routes into on_l2call, and the winnings transfer back out.
//
// Real child process (needs the cesluajitd binary), so this is an E2E suite.

#define BOOST_TEST_DYN_LINK
#include "test_common.h"
#include "test_e2e_common.h"   // ces::e2e::findBinary

#include <ces/account.h>
#include <ces/buffer.h>
#include <ces/cesvm.h>
#include <ces/client.h>
#include <ces/keys.h>
#include <ces/ramfilestore.h>          // ces::sha256
#include <ces/server.h>
#include <ces/l2/compute_client.h>
#include <ces/l2/compute_handler.h>
#include <ces/l2/file_client.h>
#include <ces/l2/file_handler.h>       // FileHandler::readProgramPubkey
#include <ces/util/vmprogram.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>

using namespace ces;

namespace {

std::array<uint8_t, 8> discOf(const std::string& name) {
  minx::Hash h =
    ces::sha256(reinterpret_cast<const uint8_t*>(name.data()), name.size());
  std::array<uint8_t, 8> d{};
  std::memcpy(d.data(), h.data(), 8);
  return d;
}

std::string hexOf(const minx::Hash& k) {
  static const char* H = "0123456789abcdef";
  std::string s;
  s.reserve(64);
  for (uint8_t b : k) { s.push_back(H[b >> 4]); s.push_back(H[b & 0xF]); }
  return s;
}

// Read the shipped dice2.lua so the test pins the real program. CES_SOURCE_DIR
// is the repo root (set by tests/CMakeLists.txt).
std::string slurpDice2() {
  std::string path = std::string(CES_SOURCE_DIR) + "/extensions/dice2.lua";
  std::ifstream f(path, std::ios::binary);
  BOOST_REQUIRE_MESSAGE(f.good(), "cannot open dice2.lua at " + path);
  std::ostringstream ss;
  ss << f.rdbuf();
  return ss.str();
}

// Test-only gateway VM program (the "tiny caller AI can write"): SYS_L2_CALL at
// builtin:compute, blob = the run input [u64 pid BE], `value` baked. The pid
// picks the target instance. Copies S to output[0].
AssetData buildDiceGateway(uint64_t value) {
  VmProgram pgm;
  const uint64_t DISC_CELL = 32, FU_CELL = 40;
  auto disc = discOf("builtin:compute");
  pgm.writeBytesToIo(DISC_CELL, disc.data(), 8);
  pgm.hostv(SYS_L2_CALL, {
    Imm(DISC_CELL), Imm(value), Imm(CESVM_IO_INPUT), Imm(8),
    Imm(FU_CELL), Imm(0), Imm(0),
  });
  pgm.set(Imm(CESVM_IO_OUTPUT_LEN), Imm(1));
  pgm.stb(Imm(CESVM_IO_OUTPUT * 8), Ref(CESVM_CELL_S));
  pgm.term();
  return pgm.buildBootBlock();
}

struct Dice2Fixture {
  fs::path dir;
  std::unique_ptr<CesServer> server;
  std::unique_ptr<CesClient> client;   // of the better, who has no other cost
  uint16_t mainPort = 0, rpcPort = 0;
  KeyPair ownerKey, betterKey;

  Dice2Fixture() {
    blog::init();
    blog::set_level(blog::fatal);
    dir = makeUniqueTempDir("dice2");
    minx::Hash priv;
    priv.fill(0xD2);
    CesConfig cfg = makeTestConfig(dir, priv,
                                   std::numeric_limits<uint64_t>::max());
    cfg.rpcPort = 0;
    cfg.rpcAutoPort = true;
    cfg.cesplexMounts = {
      {"/ces/file/1", "builtin:file"},
      {"/ces/compute/1", "builtin:compute"},
    };
    cfg.cesFileStoreMaxBytes = 16ull * 1024 * 1024;
    cfg.feeFileRent = 1;
    cfg.computeMaxInstances = 8;
    cfg.computePortBase = findFreeUdpPortRange(16);
    cfg.computePortCount = 16;
    cfg.feeComputeSlotSec = 1;
    cfg.cesComputeChildBinary = ces::e2e::findBinary("cesluajitd");
    cfg.cesComputeWorkDir = (dir / "cescompute").string();
    server = std::make_unique<CesServer>(cfg);
    mainPort = server->start(0);
    rpcPort = server->_rpcBoundPort();
    server->_brr(ownerKey.getPublicKeyAsHash(), 100'000'000'000);
    server->_brr(betterKey.getPublicKeyAsHash(), 100'000'000'000);
    server->_drainLogic();
    boost::asio::ip::udp::endpoint ep(
      boost::asio::ip::address_v6::loopback(), mainPort);
    client = std::make_unique<CesClient>(ep, false);
    client->start(0);
    client->setKey(betterKey);
    BOOST_REQUIRE(client->connect());
  }
  ~Dice2Fixture() {
    if (client) client->stop();
    if (server) server->stop();
    boost::system::error_code ec;
    fs::remove_all(dir, ec);
  }

  std::array<uint8_t, 32> deploy(const std::string& path,
                                 const std::string& src,
                                 uint64_t deposit = 10'000'000'000) {
    CesFileClient fc;
    fc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
    CES_REQUIRE_OK(fc.connect("localhost", rpcPort, ownerKey));
    uint64_t fb = 0, cost = 0;
    CES_REQUIRE_OK(fc.create(path, src.size(), 0, deposit, fb, cost));
    ces::Bytes content(src.begin(), src.end());
    CES_REQUIRE_OK(fc.write(path, 0, content, fb));
    fc.disconnect();
    std::array<uint8_t, 32> pk{};
    BOOST_REQUIRE(server->fileHandler()->readProgramPubkey(path, pk));
    return pk;
  }
  uint64_t launch(const std::string& path) {
    CesComputeClient cc;
    cc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
    CES_REQUIRE_OK(cc.connect("localhost", rpcPort, ownerKey));
    uint64_t id = 0, st = 0;
    CES_REQUIRE_OK(cc.launch(path, id, st));
    cc.disconnect();
    return id;
  }
  int64_t balanceOf(const minx::Hash& h) {
    return server->_l2ProgramAccountBalanceSync(h);
  }
  // The balance of `h` when each paid call is settled.
  int64_t settledBalanceOf(const minx::Hash& h) {
    BOOST_REQUIRE(waitUntil([&] { return server->computeHandler()->testOpenCalls() == 0; }));
    return balanceOf(h);
  }
  // An asset of the better that pays `value` to the program that its input names.
  minx::Hash gateway(uint8_t id, uint64_t value) {
    minx::Hash key{};
    key[0] = 0xD2;
    key[1] = id;
    CES_REQUIRE_OK(client->createAsset(key, buildDiceGateway(value), 1));
    return key;
  }
  // Fires the paid call of a gateway at `pid`. Returns the gas that the better paid.
  int64_t placeBet(const minx::Hash& gw, uint64_t pid) {
    ces::Bytes input(8, 0);   // blob = [u64 pid BE]
    for (int i = 0; i < 8; ++i) input[i] = uint8_t((pid >> (56 - 8 * i)) & 0xFF);
    uint64_t vmErr = 0, used = 0;
    ces::Bytes out;
    CES_REQUIRE_OK(client->runAsset(gw, 10'000'000, input, vmErr, used, out));
    BOOST_REQUIRE_EQUAL(vmErr, CESVM_OK);
    BOOST_REQUIRE(!out.empty());
    CES_REQUIRE_OK(out[0]);   // accepted synchronously => burned
    return static_cast<int64_t>(used);
  }
};

const uint64_t BET = 1'000'000;

}  // namespace

BOOST_FIXTURE_TEST_SUITE(Dice2E2ETests, Dice2Fixture)

BOOST_AUTO_TEST_CASE(PaysBothOutcomesAndConserves) {
  std::string path = "/h/" + hexOf(ownerKey.getPublicKeyAsHash()) + "/dice2.lua";
  auto housePk = deploy(path, slurpDice2());
  uint64_t pid = launch(path);

  minx::Hash houseH;
  std::memcpy(houseH.data(), housePk.data(), 32);
  const minx::Hash betterH = betterKey.getPublicKeyAsHash();
  const int64_t bet = (int64_t)BET, fee = (int64_t)server->_config().feeTx;
  const int N = 24;

  server->_brr(houseH, 500 * bet);   // cover 2x the bet many times over
  int64_t housePrev = balanceOf(houseH);
  // The house plays the bets in their order, and pays back one that it cannot cover. So
  // each round ends with such a bet: when it is back, the one before it is played and
  // paid.
  const int64_t tooMuch = housePrev + (N + 1) * bet;
  const minx::Hash betGw = gateway(1, BET), tooMuchGw = gateway(2, (uint64_t)tooMuch);

  int heads = 0, tails = 0;
  int64_t gas = 0;
  const int64_t betterStart = balanceOf(betterH);
  for (int r = 0; r < N; ++r) {
    const int64_t before = balanceOf(betterH);
    gas += placeBet(betGw, pid);
    gas += placeBet(tooMuchGw, pid);
    BOOST_REQUIRE(waitUntil([&] { return balanceOf(betterH) > before - tooMuch / 2; }));

    const int64_t house = settledBalanceOf(houseH);
    const int64_t d = house - housePrev + fee;   // the house paid the fee of the refund
    if (d == bet) {
      ++tails;                                   // exactly the bet, minted in
    } else {
      BOOST_REQUIRE_EQUAL(d, -bet - fee);        // heads: 2x paid out, with its fee
      ++heads;
    }
    housePrev = house;
  }

  BOOST_TEST_MESSAGE("dice2 over " << N << " rounds: heads=" << heads
                     << " tails=" << tails);

  // Both branches must execute cleanly; with 24 fair flips both are ~certain.
  BOOST_CHECK_GT(heads, 0);
  BOOST_CHECK_GT(tails, 0);

  // The winnings reached the better, who paid the bets and the gas.
  BOOST_CHECK_EQUAL(balanceOf(betterH), betterStart - gas - (N - 2 * heads) * bet);
}

BOOST_AUTO_TEST_CASE(RefusedBetIsRefunded) {
  std::string path = "/h/" + hexOf(ownerKey.getPublicKeyAsHash()) + "/dice2.lua";
  auto housePk = deploy(path, slurpDice2(), BET / 2);
  uint64_t pid = launch(path);

  minx::Hash houseH;
  std::memcpy(houseH.data(), housePk.data(), 32);
  const minx::Hash betterH = betterKey.getPublicKeyAsHash();
  const int64_t houseStart = balanceOf(houseH);
  BOOST_REQUIRE_LT(houseStart, (int64_t)BET);

  const minx::Hash gw = gateway(1, BET);
  const int64_t before = balanceOf(betterH);
  const int64_t gas = placeBet(gw, pid);
  // The whole bet comes back to the better, and the house keeps nothing of it.
  BOOST_REQUIRE(waitUntil([&] { return balanceOf(betterH) == before - gas; }));
  BOOST_CHECK_LE(settledBalanceOf(houseH), houseStart);
}

// A house that has nothing but the refused bet pays it back, less the fee.
BOOST_AUTO_TEST_CASE(AnEmptyHousePaysTheBetBackLessTheFee) {
  const std::string path = "/h/" + hexOf(ownerKey.getPublicKeyAsHash()) + "/dice2.lua";
  const auto housePk = deploy(path, slurpDice2(), BET / 2);
  const uint64_t pid = launch(path);
  minx::Hash houseH;
  std::memcpy(houseH.data(), housePk.data(), 32);
  const int64_t fee = static_cast<int64_t>(server->_config().feeTx);
  const int64_t left = fee / 2;
  BOOST_REQUIRE_GT(left, 0);
  BOOST_REQUIRE(server->_l2DebitProgramAccountSync(houseH, balanceOf(houseH) - left).ok);

  const minx::Hash betterH = betterKey.getPublicKeyAsHash();
  const minx::Hash gw = gateway(1, BET);
  const int64_t before = balanceOf(betterH);
  const int64_t gas = placeBet(gw, pid);
  BOOST_CHECK(waitUntil([&] { return balanceOf(betterH) == before - gas - (fee + 1 - left); }));
  BOOST_CHECK_EQUAL(settledBalanceOf(houseH), 1);
}

BOOST_AUTO_TEST_SUITE_END()
