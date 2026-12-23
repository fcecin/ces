// Whose credits a program in an asset can spend: the ones of its caller, up to
// the allowance, and the ones of an owner that put the program there.

#define BOOST_TEST_DYN_LINK
#include "test_common.h"

#include <ces/account.h>
#include <ces/keys.h>
#include <ces/server.h>
#include <ces/types.h>
#include <ces/util/vmprogram.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <limits>
#include <string>
#include <vector>

using namespace ces;

namespace {

minx::Hash keyOf(uint8_t b) { minx::Hash h; h.fill(b); return h; }

// Pays 1000 from the account that it acts for to its caller.
AssetData paysItsCaller() {
  VmProgram pgm;
  pgm.sysWithdraw({Imm(1000)});
  pgm.term();
  return pgm.buildBootBlock();
}

enum class Write { Create, CreateManaged, Update };

// Writes an asset with the key and the content of its input.
AssetData writesItsInput(Write how) {
  VmProgram pgm;
  Region key = pgm.allocHash();
  Region content = pgm.allocContent();
  pgm.copyFromInput(key, 0);
  pgm.copyFromInput(content, 4);
  switch (how) {
    case Write::Create:        pgm.sysCreateAsset({key, content, Imm(10)}); break;
    case Write::CreateManaged: pgm.sysCreateAssetManaged({key, content, Imm(10)}); break;
    case Write::Update:        pgm.sysUpdateAsset({key, content}); break;
  }
  pgm.term();
  return pgm.buildBootBlock();
}

ces::Bytes inputOf(const minx::Hash& key, const AssetData& content) {
  ces::Bytes in(key.begin(), key.end());
  in.insert(in.end(), content.begin(), content.end());
  in.resize(32 + 27 * 8, 0);
  return in;
}

struct ProgramOwnerFixture {
  std::unique_ptr<CesServer> server;
  fs::path dir;
  CesConfig cfg;
  KeyPair victim, attacker;
  HashPrefix victimId, attackerId;

  ProgramOwnerFixture() {
    blog::init();
    blog::set_level(blog::fatal);
    dir = makeUniqueTempDir("ces_programowner");
    minx::Hash priv;
    priv.fill(0xE3);
    cfg = makeTestConfig(dir, priv, std::numeric_limits<uint64_t>::max());
    cfg.feeTx = 0;
    cfg.feeAccount = 0;
    cfg.feeQuery = 0;
    cfg.feeAsset = 0;
    start();
    victimId = Account::getMapKey(victim.getPublicKeyAsHash());
    attackerId = Account::getMapKey(attacker.getPublicKeyAsHash());
    fund(victim, 1'000'000'000);
    fund(attacker, 1'000'000'000);
  }
  ~ProgramOwnerFixture() {
    if (server) server->stop();
    boost::system::error_code ec;
    fs::remove_all(dir, ec);
  }
  void start() {
    server = std::make_unique<CesServer>(cfg);
    BOOST_REQUIRE(server->start(0) > 0);
  }
  void fund(const KeyPair& k, int64_t raw) {
    server->_brr(k.getPublicKeyAsHash(), raw);
    server->_drainLogic();
  }
  int64_t bal(const KeyPair& k) { return server->_balanceOf(k.getPublicKeyAsHash()); }
  void create(const KeyPair& signer, const HashPrefix& owner, const minx::Hash& key,
              const AssetData& content, uint16_t days = 100) {
    CES_REQUIRE_OK(server->_onLogic([&] { return server->createAsset(signer.getPublicKeyAsHash(), owner, key, content, days, 0); }));
    server->_drainLogic();
  }
  // Run the program in `key` as `caller`.
  void run(const KeyPair& caller, const minx::Hash& key, const ces::Bytes& input = {}) {
    server->_executeScheduledRunSync(Account::getMapKey(caller.getPublicKeyAsHash()), key,
                                     10'000'000, std::numeric_limits<uint64_t>::max(), input);
    server->_drainLogic();
  }
  // The attacker runs `key`. The victim keeps its credits.
  void checkSpendsNobody(const minx::Hash& key, const std::string& how) {
    BOOST_REQUIRE_MESSAGE(server->_adminQueryAsset(key).exists, how << ": no program");
    const int64_t before = bal(victim), mine = bal(attacker);
    run(attacker, key);
    BOOST_CHECK_MESSAGE(bal(victim) == before, how << ": the victim lost " << before - bal(victim));
    BOOST_CHECK_MESSAGE(bal(attacker) < mine, how << ": the attacker got " << bal(attacker) - mine);
  }
};

}  // namespace

BOOST_FIXTURE_TEST_SUITE(ProgramOwnerTests, ProgramOwnerFixture)

BOOST_AUTO_TEST_CASE(AProgramActsForTheOwnerThatDeployedIt) {
  create(victim, victimId, keyOf(1), paysItsCaller());
  const int64_t before = bal(victim);
  run(attacker, keyOf(1));
  BOOST_CHECK_EQUAL(bal(victim), before - 1000);
}

// The owner of a managed asset is an asset, named by the first 8 bytes of its
// key. Anyone can take the first 8 bytes of an account for the key of an asset.
BOOST_AUTO_TEST_CASE(AManagedProgramSpendsNobody) {
  minx::Hash maker = keyOf(1);
  std::copy(victimId.begin(), victimId.end(), maker.begin());
  create(attacker, attackerId, maker, writesItsInput(Write::CreateManaged));
  run(attacker, maker, inputOf(keyOf(2), paysItsCaller()));
  checkSpendsNobody(keyOf(2), "managed");
}

// Each way to make an account the owner of a program that it did not write.
BOOST_AUTO_TEST_CASE(AGiftedProgramSpendsNobody) {
  const minx::Hash me = attacker.getPublicKeyAsHash();
  const AssetData drain = paysItsCaller();

  create(attacker, attackerId, keyOf(1), drain);
  CES_REQUIRE_OK(server->_onLogic([&] { return server->giveAsset(me, keyOf(1), victimId, 0); }));
  checkSpendsNobody(keyOf(1), "give");

  create(attacker, attackerId, keyOf(2), drain);
  CES_REQUIRE_OK(server->_onLogic([&] { return server->updateAssetMeta(me, keyOf(2), victimId, 0, 0); }));
  checkSpendsNobody(keyOf(2), "update of the owner");

  create(attacker, attackerId, keyOf(3), AssetData{});
  CES_REQUIRE_OK(server->_onLogic([&] { return server->updateAsset(me, keyOf(3), victimId, drain, 0, 0); }));
  checkSpendsNobody(keyOf(3), "update of the content and the owner");

  create(attacker, victimId, keyOf(4), drain);
  checkSpendsNobody(keyOf(4), "create for another owner");

  create(attacker, attackerId, keyOf(5), drain);
  CES_REQUIRE_OK(server->_onLogic([&] { return server->updateAssetMeta(me, keyOf(5), attackerId, 1, 0); }));
  CES_REQUIRE_OK(server->_onLogic([&] { return server->buyAsset(victim.getPublicKeyAsHash(), keyOf(5), PRICE_UNIT, 0); }));
  checkSpendsNobody(keyOf(5), "sale");

  // The victim runs the attacker's program, which makes one for the victim.
  create(attacker, attackerId, keyOf(6), writesItsInput(Write::Create));
  run(victim, keyOf(6), inputOf(keyOf(7), drain));
  checkSpendsNobody(keyOf(7), "create in a run of the victim");

  // The victim runs the attacker's program, which changes the victim's own.
  create(victim, victimId, keyOf(8), AssetData{});
  create(attacker, attackerId, keyOf(9), writesItsInput(Write::Update));
  run(victim, keyOf(9), inputOf(keyOf(8), drain));
  BOOST_CHECK(server->_adminQueryAsset(keyOf(8)).content == drain);
  checkSpendsNobody(keyOf(8), "update in a run of the victim");

  for (uint8_t k : {1, 2, 3, 4, 5, 7, 8})
    BOOST_CHECK_MESSAGE(server->_adminQueryAsset(keyOf(k)).owner == victimId, int(k));
}

// The account of the server is one of them.
BOOST_AUTO_TEST_CASE(AGiftedProgramDoesNotSpendTheServer) {
  const minx::Hash serverKey = server->_serverKeyPair().getPublicKeyAsHash();
  create(attacker, attackerId, keyOf(1), paysItsCaller());
  CES_REQUIRE_OK(server->_onLogic([&] { return server->giveAsset(attacker.getPublicKeyAsHash(), keyOf(1),
                                   Account::getMapKey(serverKey), 0); }));
  const int64_t before = server->_balanceOf(serverKey), mine = bal(attacker);
  run(attacker, keyOf(1));
  BOOST_CHECK_EQUAL(server->_balanceOf(serverKey), before);
  BOOST_CHECK_LT(bal(attacker), mine);
}

// The new owner of a program makes it act with a full update.
BOOST_AUTO_TEST_CASE(ANewOwnerTakesTheProgramWithAnUpdate) {
  const minx::Hash him = victim.getPublicKeyAsHash();
  create(attacker, attackerId, keyOf(1), AssetData{});
  CES_REQUIRE_OK(server->_onLogic([&] { return server->giveAsset(attacker.getPublicKeyAsHash(), keyOf(1), victimId, 0); }));
  CES_REQUIRE_OK(server->_onLogic([&] { return server->updateAssetFast(him, keyOf(1), paysItsCaller(), 0); }));
  checkSpendsNobody(keyOf(1), "fast update");
  CES_REQUIRE_OK(server->_onLogic([&] { return server->updateAsset(him, keyOf(1), victimId, paysItsCaller(), 0, 0); }));
  int64_t before = bal(victim);
  run(attacker, keyOf(1));
  BOOST_CHECK_EQUAL(bal(victim), before - 1000);

  // A change of the price, a gift to itself or a fast update keeps it.
  CES_REQUIRE_OK(server->_onLogic([&] { return server->updateAssetMeta(him, keyOf(1), victimId, 5, 0); }));
  CES_REQUIRE_OK(server->_onLogic([&] { return server->giveAsset(him, keyOf(1), victimId, 0); }));
  CES_REQUIRE_OK(server->_onLogic([&] { return server->updateAssetFast(him, keyOf(1), paysItsCaller(), 0); }));
  before = bal(victim);
  run(attacker, keyOf(1));
  BOOST_CHECK_EQUAL(bal(victim), before - 1000);
}

// A program of the owner writes another one of its programs.
BOOST_AUTO_TEST_CASE(AWriteThatActsForTheOwnerKeepsIt) {
  create(victim, victimId, keyOf(1), AssetData{});
  create(victim, victimId, keyOf(2), writesItsInput(Write::Update));
  run(attacker, keyOf(2), inputOf(keyOf(1), paysItsCaller()));
  const int64_t before = bal(victim);
  run(attacker, keyOf(1));
  BOOST_CHECK_EQUAL(bal(victim), before - 1000);
}

// From the log, and then from the snapshot.
BOOST_AUTO_TEST_CASE(ARestartKeepsWhoAProgramActsFor) {
  create(victim, victimId, keyOf(1), paysItsCaller());
  create(attacker, attackerId, keyOf(2), paysItsCaller());
  CES_REQUIRE_OK(server->_onLogic([&] { return server->giveAsset(attacker.getPublicKeyAsHash(), keyOf(2), victimId, 0); }));
  create(attacker, attackerId, keyOf(3), paysItsCaller());
  CES_REQUIRE_OK(server->_onLogic([&] { return server->giveAsset(attacker.getPublicKeyAsHash(), keyOf(3), victimId, 0); }));
  CES_REQUIRE_OK(server->_onLogic([&] { return server->updateAsset(victim.getPublicKeyAsHash(), keyOf(3), victimId, paysItsCaller(), 7, 0); }));
  create(victim, victimId, keyOf(4), AssetData{});
  create(attacker, attackerId, keyOf(5), writesItsInput(Write::Update));
  run(victim, keyOf(5), inputOf(keyOf(4), paysItsCaller()));
  for (bool snapshot : {false, true}) {
    BOOST_TEST_CONTEXT("snapshot " << snapshot) {
      server->stop();
      if (snapshot) server->_save();
      start();
      const int64_t before = bal(victim);
      run(attacker, keyOf(1));
      BOOST_CHECK_EQUAL(bal(victim), before - 1000);
      checkSpendsNobody(keyOf(2), "give");
      checkSpendsNobody(keyOf(4), "update in a run of the victim");
      run(attacker, keyOf(3));
      BOOST_CHECK_EQUAL(bal(victim), before - 2000);
      BOOST_CHECK_EQUAL(server->_adminQueryAsset(keyOf(3)).price, 7u);
    }
  }
}

// No price reaches the bit that marks a program of another writer.
BOOST_AUTO_TEST_CASE(APriceStaysAPrice) {
  const minx::Hash me = victim.getPublicKeyAsHash();
  create(victim, victimId, keyOf(1), paysItsCaller());
  for (uint32_t price : {0x7FFFFFFFu, 0x80000000u, 0xFFFFFFFFu}) {
    CES_REQUIRE_OK(server->_onLogic([&] { return server->updateAssetMeta(me, keyOf(1), victimId, price, 0); }));
    BOOST_CHECK_GE(server->_adminQueryAsset(keyOf(1)).price, 0x7FFFFFFFu);
    const int64_t before = bal(victim);
    run(attacker, keyOf(1));
    BOOST_CHECK_EQUAL(bal(victim), before - 1000);
  }
}

// A program with no principal acts for nobody, also when an account with a prefix
// of zeros exists.
BOOST_AUTO_TEST_CASE(NobodyIsNotTheAccountOfTheKeyOfZeros) {
  const minx::Hash zeros{};
  server->_brr(zeros, 1'000'000);
  server->_drainLogic();
  BOOST_REQUIRE(server->_accountExists(zeros));
  const auto leavesItAlone = [&](const minx::Hash& program) {
    const int64_t before = server->_balanceOf(zeros);
    run(attacker, program);
    BOOST_CHECK_EQUAL(server->_balanceOf(zeros), before);
  };

  VmProgram takesABet;
  takesABet.sysDeposit({Imm(1000)});
  takesABet.term();
  create(attacker, victimId, keyOf(1), takesABet.buildBootBlock());
  leavesItAlone(keyOf(1));

  create(attacker, victimId, keyOf(2), paysItsCaller());
  leavesItAlone(keyOf(2));
}

BOOST_AUTO_TEST_SUITE_END()
