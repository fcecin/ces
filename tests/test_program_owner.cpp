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
    CES_REQUIRE_OK(server->createAsset(signer.getPublicKeyAsHash(), owner, key, content, days, 0));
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

BOOST_AUTO_TEST_SUITE_END()
