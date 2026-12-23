#include "test_common.h"
#include "test_compute_wait.h"
#include <ces/alias.h>
#include <ces/buffer.h>
#include <ces/cesvm.h>
#include <ces/l2/file_client.h>
#include <ces/util/vmprogram.h>
#include <fstream>
#include <functional>
#include <iterator>

BOOST_AUTO_TEST_SUITE(PersistenceTests)

BOOST_AUTO_TEST_CASE(Test_FastUpdate_Volatile_Crash) {
  LOGINFO << "TEST: Starting FastUpdate_Volatile_Crash";

  fs::path pDir = makeUniqueTempDir("ces_fast_vol");
  minx::Hash sPriv;
  sPriv.fill(0xEE);

  minx::Hash aid = makeHash("VOLATILE_ASSET");
  AssetData originalContent;
  originalContent.fill(0xAA);
  AssetData fastContent;
  fastContent.fill(0xBB);
  KeyPair user;

  // --- PHASE 1: Create, Update RAM, Crash ---
  {
    CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
    CesServer srv(cfg);
    uint16_t port = srv.start(0);

    CesClient cli(testServerEp(port), false);
    cli.start(0);
    cli.setKey(user);
    cli.connect();

    // 1. Create (Persisted via WAL)
    srv._brr(user.getPublicKeyAsHash(), 10'000'000'000);
    srv._drainLogic();
    cli.createAsset(aid, originalContent, 10);
    srv._drainLogic();

    // 2. Fast Update (Memory Only)
    cli.updateAssetFast(aid, fastContent);
    srv._drainLogic();

    // Sanity Check: Verify it is updated in memory
    HashPrefix o;
    AssetData c;
    uint16_t d;
    uint32_t p;
    cli.queryAsset(aid, o, c, d, p);
    BOOST_REQUIRE(c == fastContent);

    cli.stop();
    // 3. Destructor runs -> stops threads -> SKIPS SNAPSHOT
  }

  // --- PHASE 2: Restart & Verify Revert ---
  {
    CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
    CesServer srv2(cfg);
    uint16_t port2 = srv2.start(0);

    CesClient cli2(testServerEp(port2), false);
    cli2.start(0);
    cli2.connect();

    HashPrefix owner;
    AssetData content;
    uint16_t days;
    uint32_t price;

    cli2.queryAsset(aid, owner, content, days, price);

    BOOST_CHECK_MESSAGE(
      content == originalContent,
      "Fast update persisted after crash! It should be volatile.");
    BOOST_CHECK(content != fastContent);

    cli2.stop();
    srv2.stop();
  }
  fs::remove_all(pDir);
}

BOOST_AUTO_TEST_CASE(Test_FastUpdate_Persist_On_Snapshot) {
  LOGINFO << "TEST: Starting FastUpdate_Persist_On_Snapshot";

  fs::path pDir = makeUniqueTempDir("ces_fast_snap");
  minx::Hash sPriv;
  sPriv.fill(0xEE);

  minx::Hash aid = makeHash("SNAPSHOT_ASSET");
  AssetData fastContent;
  fastContent.fill(0xCC);
  KeyPair user;

  // --- PHASE 1: Update & Clean Stop ---
  {
    CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
    CesServer srv(cfg);
    uint16_t port = srv.start(0);

    CesClient cli(testServerEp(port), false);
    cli.start(0);
    cli.setKey(user);
    cli.connect();

    srv._brr(user.getPublicKeyAsHash(), 10'000'000'000);
    srv._drainLogic();

    AssetData initial;
    initial.fill(0x00);
    cli.createAsset(aid, initial, 10);
    srv._drainLogic();

    // Fast Update
    cli.updateAssetFast(aid, fastContent);
    srv._drainLogic();

    cli.stop();
    srv.stop(false);
    srv._save(); // Explicit snapshot to persist fast-update content
  }

  // --- PHASE 2: Restart & Verify Persistence ---
  {
    CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
    CesServer srv2(cfg);
    uint16_t port2 = srv2.start(0);

    CesClient cli2(testServerEp(port2), false);
    cli2.start(0);
    cli2.connect();

    HashPrefix owner;
    AssetData content;
    uint16_t days;
    uint32_t price;

    cli2.queryAsset(aid, owner, content, days, price);

    BOOST_CHECK_MESSAGE(content == fastContent,
                        "Fast update lost despite clean snapshot!");

    cli2.stop();
    srv2.stop();
  }
  fs::remove_all(pDir);
}

// A clean stop writes a snapshot, so a fast update is there after a restart.
BOOST_AUTO_TEST_CASE(Test_FastUpdate_SurvivesACleanStop) {
  const fs::path dir = makeUniqueTempDir("ces_fast_stop");
  minx::Hash priv;
  priv.fill(0xAF);
  const CesConfig cfg = makeTestConfig(dir, priv, 0);
  const minx::Hash owner = KeyPair().getPublicKeyAsHash();
  const minx::Hash key = makeHash("fastcell");
  AssetData before{}, after{};
  before[0] = 'a';
  after[0] = 'b';
  {
    CesServer srv(cfg);
    srv._brr(owner, 1'000'000'000);
    CES_REQUIRE_OK(srv._onLogic([&] { return srv.createAsset(owner, Account::getMapKey(owner), key, before,
                                   assetBalance(30, false, false, false), 0); }));
    CES_REQUIRE_OK(srv._onLogic([&] { return srv.updateAssetFast(owner, key, after, 0); }));
    BOOST_REQUIRE(srv.start(0) != 0);
    srv.stop();
  }
  CesServer again(cfg);
  HashPrefix gotOwner{};
  AssetData content{};
  uint16_t balance = 0;
  uint32_t price = 0;
  again.unsignedQueryAsset(key, gotOwner, content, balance, price);
  BOOST_CHECK_EQUAL(content[0], 'b');

  boost::system::error_code ec;
  fs::remove_all(dir, ec);
}

BOOST_AUTO_TEST_CASE(Test_MetaUpdate_PartialPersistence) {
  LOGINFO << "TEST: Starting MetaUpdate_PartialPersistence";

  fs::path pDir = makeUniqueTempDir("ces_meta_persist");
  minx::Hash sPriv;
  sPriv.fill(0xEE);

  minx::Hash aid = makeHash("HEAVY_ASSET");
  AssetData heavyContent;
  heavyContent.fill(0xFF);
  KeyPair user;

  // --- PHASE 1: Create & Meta Update ---
  {
    CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
    CesServer srv(cfg);
    uint16_t port = srv.start(0);

    CesClient cli(testServerEp(port), false);
    cli.start(0);
    cli.setKey(user);
    cli.connect();

    srv._brr(user.getPublicKeyAsHash(), 10'000'000'000);
    srv._drainLogic();

    // 1. Create
    cli.createAsset(aid, heavyContent, 10);
    srv._drainLogic();

    // 2. Meta Update (Set Price = 999)
    cli.updateAssetMeta(aid, Account::getMapKey(user.getPublicKeyAsHash()), 999);
    srv._drainLogic();

    cli.stop();
    srv.stop(); // Clean stop
  }

  // --- PHASE 2: Restart & Verify ---
  {
    CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
    CesServer srv2(cfg);
    uint16_t port2 = srv2.start(0);

    CesClient cli2(testServerEp(port2), false);
    cli2.start(0);
    cli2.connect();

    HashPrefix owner;
    AssetData content;
    uint16_t days;
    uint32_t price;

    cli2.queryAsset(aid, owner, content, days, price);

    // 1. Check Meta
    BOOST_CHECK_EQUAL(price, 999);

    // 2. Check Content Integrity
    BOOST_CHECK_MESSAGE(content == heavyContent,
                        "Heavy content corrupted after meta update!");

    cli2.stop();
    srv2.stop();
  }
  fs::remove_all(pDir);
}

BOOST_AUTO_TEST_CASE(Test_Mixed_Mode_Partial_Isolation) {
  LOGINFO << "TEST: Starting Mixed_Mode_Partial_Isolation";

  fs::path pDir = makeUniqueTempDir("ces_mixed");
  minx::Hash sPriv;
  sPriv.fill(0xEE);

  minx::Hash aid = makeHash("MIXED_TEST");
  AssetData contentA;
  contentA.fill(0xAA);
  AssetData contentB;
  contentB.fill(0xBB);
  KeyPair user;

  // --- PHASE 1: Create, Fast Update, Meta Update, Crash ---
  {
    CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
    CesServer srv(cfg);
    uint16_t port = srv.start(0);

    CesClient cli(testServerEp(port), false);
    cli.start(0);
    cli.setKey(user);
    cli.connect();

    srv._brr(user.getPublicKeyAsHash(), 10'000'000'000);
    srv._drainLogic();

    // 1. Create (Content A) -> Writes to WAL
    cli.createAsset(aid, contentA, 10);
    srv._drainLogic();

    // 2. Fast Update (Content B) -> RAM Only
    cli.updateAssetFast(aid, contentB);
    srv._drainLogic();

    // Check RAM is B
    HashPrefix o;
    AssetData c;
    uint16_t d;
    uint32_t p;
    cli.queryAsset(aid, o, c, d, p);
    BOOST_REQUIRE(c == contentB);

    // 3. Meta Update (Price 999) -> Writes Partial Event to WAL
    cli.updateAssetMeta(aid, Account::getMapKey(user.getPublicKeyAsHash()), 999);
    srv._drainLogic();

    cli.stop();
    // 4. Crash (Skip Snapshot)
  }

  // --- PHASE 2: Restart & Verify Isolation ---
  {
    CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
    CesServer srv2(cfg);
    uint16_t port2 = srv2.start(0);

    CesClient cli2(testServerEp(port2), false);
    cli2.start(0);
    cli2.connect();

    HashPrefix owner;
    AssetData content;
    uint16_t days;
    uint32_t price;

    cli2.queryAsset(aid, owner, content, days, price);

    // CHECK 1: Meta update survived (WAL replay worked)
    BOOST_CHECK_EQUAL(price, 999);

    // CHECK 2: Fast update was DISCARDED
    BOOST_CHECK_MESSAGE(content == contentA,
                        "Partial update leaked RAM content to disk! Serializer "
                        "is not strictly partial.");
    BOOST_CHECK(content != contentB);

    cli2.stop();
    srv2.stop();
  }
  fs::remove_all(pDir);
}

// Transfer receipt survives crash (WAL replay, no snapshot)
BOOST_AUTO_TEST_CASE(Receipt_SurvivesWALReplay) {
  fs::path pDir = makeUniqueTempDir("ces_rcpt_wal");
  minx::Hash sPriv;
  sPriv.fill(0xEE);
  KeyPair user;
  HashPrefix userId = Account::getMapKey(user.getPublicKeyAsHash());

  KeyPair bob;
  while (Account::getMapKey(bob.getPublicKeyAsHash()) == userId)
    bob = KeyPair();
  HashPrefix bobId = Account::getMapKey(bob.getPublicKeyAsHash());

  // Phase 1: create, transfer, CRASH (no snapshot)
  {
    CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
    CesServer srv(cfg);
    uint16_t port = srv.start(0);

    CesClient cli(testServerEp(port), false);
    cli.start(0);
    cli.setKey(user);
    cli.connect();

    srv._brr(user.getPublicKeyAsHash(), 10'000'000'000);
    srv._drainLogic();

    int64_t newBal;
    uint8_t rc = cli.openTransfer(bob.getPublicKeyAsHash(), 4242, newBal);
    CES_REQUIRE_OK(rc);
    srv._drainLogic();

    cli.stop();
    // NO srv.stop() — simulate crash, no snapshot written
  }

  // Phase 2: restart from WAL replay
  {
    CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
    CesServer srv2(cfg);
    srv2.start(0);

    HashPrefix dest;
    uint64_t amount;
    uint32_t time;
    int64_t _bal = 0; uint32_t _nonce = 0;
    srv2.unsignedQueryAccount(userId, _bal, _nonce, dest, amount, time);
    BOOST_CHECK(dest == bobId);
    BOOST_CHECK_EQUAL(amount, 4242u);
    BOOST_CHECK(time > 0);

    srv2.stop();
  }

  boost::system::error_code ec;
  fs::remove_all(pDir, ec);
}

// BalanceNonce WAL update after transfer must NOT clobber xfer fields
BOOST_AUTO_TEST_CASE(Receipt_BalanceNonceDoesNotClobberOnReplay) {
  fs::path pDir = makeUniqueTempDir("ces_rcpt_noclob");
  minx::Hash sPriv;
  sPriv.fill(0xEE);
  KeyPair user;
  HashPrefix userId = Account::getMapKey(user.getPublicKeyAsHash());

  KeyPair bob;
  while (Account::getMapKey(bob.getPublicKeyAsHash()) == userId)
    bob = KeyPair();
  HashPrefix bobId = Account::getMapKey(bob.getPublicKeyAsHash());

  // Phase 1: transfer, then credit (BalanceNonce), then CRASH
  {
    CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
    CesServer srv(cfg);
    uint16_t port = srv.start(0);

    CesClient cli(testServerEp(port), false);
    cli.start(0);
    cli.setKey(user);
    cli.connect();

    srv._brr(user.getPublicKeyAsHash(), 10'000'000'000);
    srv._drainLogic();

    int64_t newBal;
    uint8_t rc = cli.openTransfer(bob.getPublicKeyAsHash(), 3333, newBal);
    CES_REQUIRE_OK(rc);
    srv._drainLogic();

    // This credit writes a BalanceNonce (0x01) WAL entry AFTER the
    // Transfer (0x03) entry. On replay, the 0x01 entry must not
    // zero out the xfer fields that were set by the 0x03 entry.
    srv._brr(user.getPublicKeyAsHash(), 500);
    srv._drainLogic();

    cli.stop();
    // NO srv.stop() — crash
  }

  // Phase 2: WAL replay — xfer fields must survive the 0x01 entry
  {
    CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
    CesServer srv2(cfg);
    srv2.start(0);

    HashPrefix dest;
    uint64_t amount;
    uint32_t time;
    int64_t _bal = 0; uint32_t _nonce = 0;
    srv2.unsignedQueryAccount(userId, _bal, _nonce, dest, amount, time);
    BOOST_CHECK(dest == bobId);
    BOOST_CHECK_EQUAL(amount, 3333u);
    BOOST_CHECK(time > 0);

    srv2.stop();
  }

  boost::system::error_code ec;
  fs::remove_all(pDir, ec);
}

// Receipt survives clean snapshot and restore
BOOST_AUTO_TEST_CASE(Receipt_PersistsThroughRestart) {
  fs::path pDir = makeUniqueTempDir("ces_rcpt");
  minx::Hash sPriv;
  sPriv.fill(0xEE);
  KeyPair user;
  HashPrefix userId = Account::getMapKey(user.getPublicKeyAsHash());

  KeyPair bob;
  while (Account::getMapKey(bob.getPublicKeyAsHash()) == userId)
    bob = KeyPair();
  HashPrefix bobId = Account::getMapKey(bob.getPublicKeyAsHash());

  // Phase 1: create account, transfer, stop server (writes snapshot)
  {
    CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
    CesServer srv(cfg);
    uint16_t port = srv.start(0);

    CesClient cli(testServerEp(port), false);
    cli.start(0);
    cli.setKey(user);
    cli.connect();

    srv._brr(user.getPublicKeyAsHash(), 10'000'000'000);
    srv._drainLogic();

    int64_t newBal;
    uint8_t rc = cli.openTransfer(bob.getPublicKeyAsHash(), 7777, newBal);
    CES_REQUIRE_OK(rc);
    srv._drainLogic();

    // Verify before shutdown
    HashPrefix dest;
    uint64_t amount;
    uint32_t time;
    int64_t _bal = 0; uint32_t _nonce = 0;
    srv.unsignedQueryAccount(userId, _bal, _nonce, dest, amount, time);
    BOOST_CHECK(dest == bobId);
    BOOST_CHECK_EQUAL(amount, 7777u);

    cli.stop();
    srv.stop();
  }

  // Phase 2: restart and verify fields survived
  {
    CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
    CesServer srv2(cfg);
    srv2.start(0);

    HashPrefix dest;
    uint64_t amount;
    uint32_t time;
    int64_t _bal = 0; uint32_t _nonce = 0;
    srv2.unsignedQueryAccount(userId, _bal, _nonce, dest, amount, time);
    BOOST_CHECK(dest == bobId);
    BOOST_CHECK_EQUAL(amount, 7777u);
    BOOST_CHECK(time > 0);

    srv2.stop();
  }

  boost::system::error_code ec;
  fs::remove_all(pDir, ec);
}

// Balance-only WAL entry (fundAsset) survives crash
BOOST_AUTO_TEST_CASE(Asset_BalanceUpdate_SurvivesCrash) {
  fs::path pDir = makeUniqueTempDir("ces_ast_bal");
  minx::Hash sPriv;
  sPriv.fill(0xEE);

  minx::Hash aid = makeHash("BAL_ASSET");
  AssetData content;
  content.fill(0x42);
  KeyPair user;

  // Phase 1: create, fund, crash
  {
    CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
    CesServer srv(cfg);
    uint16_t port = srv.start(0);

    CesClient cli(testServerEp(port), false);
    cli.start(0);
    cli.setKey(user);
    cli.connect();

    srv._brr(user.getPublicKeyAsHash(), 10'000'000'000);
    srv._drainLogic();

    cli.createAsset(aid, content, 5);
    srv._drainLogic();

    cli.fundAsset(aid, 20);
    srv._drainLogic();

    // Verify in RAM: balance should be 1+5+20 = 26
    HashPrefix o;
    AssetData c;
    uint16_t days;
    uint32_t p;
    cli.queryAsset(aid, o, c, days, p);
    BOOST_REQUIRE_EQUAL(days, 26);

    cli.stop();
    // NO srv.stop() — crash
  }

  // Phase 2: WAL replay
  {
    CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
    CesServer srv2(cfg);
    uint16_t port2 = srv2.start(0);

    CesClient cli2(testServerEp(port2), false);
    cli2.start(0);
    cli2.connect();

    HashPrefix owner;
    AssetData c2;
    uint16_t days;
    uint32_t price;
    cli2.queryAsset(aid, owner, c2, days, price);

    BOOST_CHECK_EQUAL(days, 26);
    BOOST_CHECK(c2 == content);

    cli2.stop();
    srv2.stop();
  }

  boost::system::error_code ec;
  fs::remove_all(pDir, ec);
}

// Balance WAL entry must not clobber owner/price/content on replay
BOOST_AUTO_TEST_CASE(Asset_BalanceDoesNotClobberOnReplay) {
  fs::path pDir = makeUniqueTempDir("ces_ast_noclob");
  minx::Hash sPriv;
  sPriv.fill(0xEE);

  minx::Hash aid = makeHash("NOCLOB_ASSET");
  AssetData content;
  content.fill(0x77);
  KeyPair user;

  // Phase 1: create with price, then fund (balance-only WAL), crash
  {
    CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
    CesServer srv(cfg);
    uint16_t port = srv.start(0);

    CesClient cli(testServerEp(port), false);
    cli.start(0);
    cli.setKey(user);
    cli.connect();

    srv._brr(user.getPublicKeyAsHash(), 10'000'000'000);
    srv._drainLogic();

    cli.createAsset(aid, content, 10);
    srv._drainLogic();

    // Set a price via meta update
    cli.updateAssetMeta(aid, Account::getMapKey(user.getPublicKeyAsHash()), 555);
    srv._drainLogic();

    // Fund (writes Balance-only WAL entry after the Meta entry)
    cli.fundAsset(aid, 5);
    srv._drainLogic();

    cli.stop();
    // NO srv.stop() — crash
  }

  // Phase 2: WAL replay — balance entry must not zero out price/content
  {
    CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
    CesServer srv2(cfg);
    uint16_t port2 = srv2.start(0);

    CesClient cli2(testServerEp(port2), false);
    cli2.start(0);
    cli2.connect();

    HashPrefix owner;
    AssetData c2;
    uint16_t days;
    uint32_t price;
    cli2.queryAsset(aid, owner, c2, days, price);

    BOOST_CHECK_EQUAL(price, 555);
    BOOST_CHECK_EQUAL(days, 16); // 1+10+5
    BOOST_CHECK(c2 == content);
    BOOST_CHECK(owner == Account::getMapKey(user.getPublicKeyAsHash()));

    cli2.stop();
    srv2.stop();
  }

  boost::system::error_code ec;
  fs::remove_all(pDir, ec);
}

// transferOwnership (buy/give) Meta WAL entry survives crash
BOOST_AUTO_TEST_CASE(Asset_TransferOwnership_SurvivesCrash) {
  fs::path pDir = makeUniqueTempDir("ces_ast_xfer");
  minx::Hash sPriv;
  sPriv.fill(0xEE);

  minx::Hash aid = makeHash("GIVE_ASSET");
  AssetData content;
  content.fill(0x55);
  KeyPair creator;
  KeyPair receiver;

  HashPrefix creatorId = Account::getMapKey(creator.getPublicKeyAsHash());
  HashPrefix receiverId = Account::getMapKey(receiver.getPublicKeyAsHash());
  // Ensure distinct prefixes
  while (receiverId == creatorId) {
    receiver = KeyPair();
    receiverId = Account::getMapKey(receiver.getPublicKeyAsHash());
  }

  // Phase 1: create, give, crash
  {
    CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
    CesServer srv(cfg);
    uint16_t port = srv.start(0);

    CesClient cli(testServerEp(port), false);
    cli.start(0);
    cli.setKey(creator);
    cli.connect();

    srv._brr(creator.getPublicKeyAsHash(), 10'000'000'000);
    srv._drainLogic();

    cli.createAsset(aid, content, 10);
    srv._drainLogic();

    // Set a price first
    cli.updateAssetMeta(aid, creatorId, 1000);
    srv._drainLogic();

    // Give away (transferOwnership sets owner=receiver, price=0)
    cli.giveAsset(aid, receiverId);
    srv._drainLogic();

    cli.stop();
    // NO srv.stop() — crash
  }

  // Phase 2: WAL replay
  {
    CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
    CesServer srv2(cfg);
    uint16_t port2 = srv2.start(0);

    CesClient cli2(testServerEp(port2), false);
    cli2.start(0);
    cli2.connect();

    HashPrefix owner;
    AssetData c2;
    uint16_t days;
    uint32_t price;
    cli2.queryAsset(aid, owner, c2, days, price);

    BOOST_CHECK(owner == receiverId);
    BOOST_CHECK_EQUAL(price, 0); // give resets price
    BOOST_CHECK(c2 == content);

    cli2.stop();
    srv2.stop();
  }

  boost::system::error_code ec;
  fs::remove_all(pDir, ec);
}

// Full update (updateAsset) persists all fields through crash
BOOST_AUTO_TEST_CASE(Asset_FullUpdate_SurvivesCrash) {
  fs::path pDir = makeUniqueTempDir("ces_ast_full");
  minx::Hash sPriv;
  sPriv.fill(0xEE);

  minx::Hash aid = makeHash("FULL_UPD_ASSET");
  AssetData contentA;
  contentA.fill(0x11);
  AssetData contentB;
  contentB.fill(0x22);
  KeyPair user;
  HashPrefix userId = Account::getMapKey(user.getPublicKeyAsHash());

  // Phase 1: create with contentA, full update to contentB + price, crash
  {
    CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
    CesServer srv(cfg);
    uint16_t port = srv.start(0);

    CesClient cli(testServerEp(port), false);
    cli.start(0);
    cli.setKey(user);
    cli.connect();

    srv._brr(user.getPublicKeyAsHash(), 10'000'000'000);
    srv._drainLogic();

    cli.createAsset(aid, contentA, 10);
    srv._drainLogic();

    // Full update: new content + price
    cli.updateAsset(aid, userId, contentB, 777);
    srv._drainLogic();

    cli.stop();
    // NO srv.stop() — crash
  }

  // Phase 2: WAL replay
  {
    CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
    CesServer srv2(cfg);
    uint16_t port2 = srv2.start(0);

    CesClient cli2(testServerEp(port2), false);
    cli2.start(0);
    cli2.connect();

    HashPrefix owner;
    AssetData c2;
    uint16_t days;
    uint32_t price;
    cli2.queryAsset(aid, owner, c2, days, price);

    BOOST_CHECK(c2 == contentB);
    BOOST_CHECK_EQUAL(price, 777);
    BOOST_CHECK(owner == userId);

    cli2.stop();
    srv2.stop();
  }

  boost::system::error_code ec;
  fs::remove_all(pDir, ec);
}

// ===========================================================================
// VM ledger effects must survive crash-recovery (WAL replay, no snapshot).
//
// A CES_RUN_ASSET commits its ledger writes straight into the in-memory store
// via the undo log (getObjects()), which emits NO WAL event — only the gas
// debit/refund journal. So on an unclean restart (WAL replay without a
// snapshot) the VM's writes are lost, while the gas refund's absolute-balance
// persist leaks the caller's in-VM debit into the WAL. One leg of a transfer
// survives, the other vanishes → conservation breaks. These tests pin the
// boundary: the committed VM state must reproduce exactly after WAL replay.
// ===========================================================================

// Append a 32-byte hash (4 cells) to a VM input buffer.
static void viAppend(ces::Bytes& b, const minx::Hash& h) {
  b.insert(b.end(), h.begin(), h.end());
}
// Append an 8-byte HashPrefix (1 cell) to a VM input buffer.
static void viAppend(ces::Bytes& b, const HashPrefix& p) {
  b.insert(b.end(), p.begin(), p.end());
}

// Shared harness for the commit/revert durability matrix. Deploys a program
// under a freshly-funded caller, runs it once, then simulates a crash (no
// snapshot) and reloads from the WAL. Conservation (_getTotalCredits) is
// asserted to reproduce exactly across every cycle — so every probe doubles
// as a regression for the gas-refund/VM-mutation flush — and the probe's
// `verify` hook checks per-cell expectations on the reloaded server.
//   build  : returns the program bytecode (may reference the caller key).
//   input  : returns the run input (dest keys, asset keys, content, …).
//   prep   : phase-1 setup after connect + 10B prefund (extra accounts/assets);
//            gets the bound port so it can spin up clients for other identities.
//   verify : phase-2 assertions on the reloaded (WAL-replayed) server.
// expectVmError defaults to CESVM_OK (commit path); set CESVM_ABORT for the
// revert-path probes.
struct VmCommitProbe {
  std::function<AssetData(const KeyPair&)> build;
  std::function<ces::Bytes(const KeyPair&)> input;
  std::function<void(CesServer&, CesClient&, uint16_t, const KeyPair&)> prep;
  std::function<void(CesServer&, const KeyPair&)> verify;
  uint64_t expectVmError = CESVM_OK;
};

static void runVmCommitProbe(const std::string& tag, const VmCommitProbe& p) {
  fs::path pDir = makeUniqueTempDir(tag);
  minx::Hash sPriv;
  sPriv.fill(0xEE);
  KeyPair user;
  minx::Hash progId = makeHash("VMCRC_PROG");

  int64_t totalAfterRun = 0;

  // Phase 1: deploy + run, then CRASH (no snapshot).
  {
    CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
    CesServer srv(cfg);
    uint16_t port = srv.start(0);

    CesClient cli(testServerEp(port), false);
    cli.start(0);
    cli.setKey(user);
    cli.connect();

    srv._brr(user.getPublicKeyAsHash(), 10'000'000'000);
    srv._drainLogic();

    if (p.prep) {
      p.prep(srv, cli, port, user);
      cli.setKey(user); // prep may have switched the signing key
    }

    uint8_t rc = cli.createAsset(progId, p.build(user), 30);
    CES_REQUIRE_OK(rc);
    srv._drainLogic();

    ces::Bytes in = p.input ? p.input(user) : ces::Bytes{};
    uint64_t vmError = 0, budgetUsed = 0;
    ces::Bytes output;
    rc = cli.runAsset(progId, 1'000'000'000, in, vmError, budgetUsed, output);
    BOOST_REQUIRE_EQUAL(vmError, p.expectVmError);
    srv._drainLogic();

    totalAfterRun = srv._getTotalCredits();

    cli.stop();
    // NO srv.stop() — crash.
  }

  // Phase 2: WAL replay. Conservation reproduces, plus per-cell checks.
  {
    CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
    CesServer srv2(cfg);
    srv2.start(0);

    BOOST_CHECK_EQUAL(srv2._getTotalCredits(), totalAfterRun);
    if (p.verify) p.verify(srv2, user);

    srv2.stop();
  }

  boost::system::error_code ec;
  fs::remove_all(pDir, ec);
}

// SYS_TRANSFER (caller -> dest) inside a VM run must survive WAL replay, and
// the conservation invariant must hold across the crash.
BOOST_AUTO_TEST_CASE(VmTransfer_SurvivesWALReplay) {
  fs::path pDir = makeUniqueTempDir("ces_vm_xfer_wal");
  minx::Hash sPriv;
  sPriv.fill(0xEE);

  KeyPair user;
  HashPrefix userId = Account::getMapKey(user.getPublicKeyAsHash());
  KeyPair dest;
  HashPrefix destId = Account::getMapKey(dest.getPublicKeyAsHash());
  while (destId == userId) {
    dest = KeyPair();
    destId = Account::getMapKey(dest.getPublicKeyAsHash());
  }

  minx::Hash progId = makeHash("VM_XFER_PROG");
  const uint64_t kAmount   = 50'000;
  const int64_t  kDestSeed = 1'000;

  int64_t userBalAfterRun = 0, destBalAfterRun = 0, totalAfterRun = 0;

  // Phase 1: deploy a transfer program, run it, CRASH (no snapshot).
  {
    CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
    CesServer srv(cfg);
    uint16_t port = srv.start(0);

    CesClient cli(testServerEp(port), false);
    cli.start(0);
    cli.setKey(user);
    cli.connect();

    srv._brr(user.getPublicKeyAsHash(), 10'000'000'000);
    srv._brr(dest.getPublicKeyAsHash(), kDestSeed);
    srv._drainLogic();

    // Program: SYS_TRANSFER caller -> (dest key from input), kAmount.
    VmProgram pgm;
    Region destKeyReg = pgm.allocHash();
    pgm.copyFromInput(destKeyReg, 0);
    pgm.sysTransfer({destKeyReg, Imm(kAmount)});
    pgm.term();

    uint8_t rc = cli.createAsset(progId, pgm.buildBootBlock(), 30);
    CES_REQUIRE_OK(rc);
    srv._drainLogic();

    ces::Bytes input(dest.getPublicKeyAsHash().begin(),
                     dest.getPublicKeyAsHash().end());
    uint64_t vmError = 0, budgetUsed = 0;
    ces::Bytes output;
    rc = cli.runAsset(progId, 1'000'000'000, input, vmError, budgetUsed, output);
    CES_REQUIRE_OK(rc);
    BOOST_REQUIRE_EQUAL(vmError, static_cast<uint64_t>(CESVM_OK));
    srv._drainLogic();

    // Capture the committed, in-RAM truth before the crash.
    HashPrefix xd; uint64_t xa; uint32_t xt, xn;
    srv.unsignedQueryAccount(userId, userBalAfterRun, xn, xd, xa, xt);
    srv.unsignedQueryAccount(destId, destBalAfterRun, xn, xd, xa, xt);
    totalAfterRun = srv._getTotalCredits();

    // Sanity: the transfer really landed in RAM.
    BOOST_REQUIRE_EQUAL(destBalAfterRun, kDestSeed + static_cast<int64_t>(kAmount));

    cli.stop();
    // NO srv.stop() — crash, no snapshot written.
  }

  // Phase 2: WAL replay. The committed VM state must reproduce exactly.
  {
    CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
    CesServer srv2(cfg);
    srv2.start(0);

    HashPrefix xd; uint64_t xa; uint32_t xt, xn;
    int64_t userBal = 0, destBal = 0;
    srv2.unsignedQueryAccount(userId, userBal, xn, xd, xa, xt);
    srv2.unsignedQueryAccount(destId, destBal, xn, xd, xa, xt);

    // The dest credit must survive the crash (today it's lost).
    BOOST_CHECK_EQUAL(destBal, destBalAfterRun);
    // The caller balance must too (today it's correct — the refund leaked it).
    BOOST_CHECK_EQUAL(userBal, userBalAfterRun);
    // Conservation must hold across recovery (today short by kAmount).
    BOOST_CHECK_EQUAL(srv2._getTotalCredits(), totalAfterRun);

    srv2.stop();
  }

  boost::system::error_code ec;
  fs::remove_all(pDir, ec);
}

// An older version named the program of a managed asset by the first 8 bytes of
// its key. A load gives the asset the id of the whole key, and writes it down.
BOOST_AUTO_TEST_CASE(AnOldManagedAssetKeepsItsProgram) {
  fs::path dir = makeUniqueTempDir("ces_old_managed");
  minx::Hash program, twin, held, shared, current;
  program.fill(0x21);
  twin.fill(0x22);
  held.fill(0x24);
  shared.fill(0x25);
  current.fill(0x26);
  const auto withTheSameStart = [](minx::Hash key) { key[31] ^= 1; return key; };
  const auto put = [](Assets& assets, const minx::Hash& key, const HashPrefix& owner,
                      bool managed) {
    assets->update(key, Asset(owner, AssetData{}, assetBalance(5, false, managed), 7));
  };
  {
    Assets assets(dir.string(), 16, 1);
    for (const auto& key : {program, twin, withTheSameStart(twin)})
      put(assets, key, HashPrefix{1}, false);
    put(assets, held, getHashPrefix(program), true);
    put(assets, shared, getHashPrefix(twin), true);
    put(assets, current, managedOwnerId(program), true);
    assets.flushLog(true);
  }
  for (int start = 0; start < 2; ++start) {
    Assets assets(dir.string(), 16, 1);
    BOOST_CHECK(assets.get(held).getOwnerId() == managedOwnerId(program));
    BOOST_CHECK_EQUAL(assets.get(held).getPrice(), 7u);
    BOOST_CHECK(isAssetOwned(assets.get(held).getBalance()));
    BOOST_CHECK(assets.get(current).getOwnerId() == managedOwnerId(program));
    // Two assets have the start of this owner, so nobody gets it.
    BOOST_CHECK(assets.get(shared).getOwnerId() == getHashPrefix(twin));
    // A key that comes later with the same start changes nothing.
    put(assets, withTheSameStart(program), HashPrefix{1}, false);
    assets.flushLog(true);
  }
  boost::system::error_code ec;
  fs::remove_all(dir, ec);
}

// SYS_CREATE_ASSET inside a VM run must survive WAL replay — the created cell
// is emplaced in-memory only, so today it vanishes on an unclean restart.
BOOST_AUTO_TEST_CASE(VmCreateAsset_SurvivesWALReplay) {
  fs::path pDir = makeUniqueTempDir("ces_vm_mkasset_wal");
  minx::Hash sPriv;
  sPriv.fill(0xEE);

  KeyPair user;
  minx::Hash progId = makeHash("VM_MKASSET_PROG");
  minx::Hash bornId = makeHash("VM_BORN_ASSET");

  // Phase 1: deploy a create-asset program, run it, CRASH.
  {
    CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
    CesServer srv(cfg);
    uint16_t port = srv.start(0);

    CesClient cli(testServerEp(port), false);
    cli.start(0);
    cli.setKey(user);
    cli.connect();

    srv._brr(user.getPublicKeyAsHash(), 10'000'000'000);
    srv._drainLogic();

    // Program: SYS_CREATE_ASSET at (key from input) with 10 days.
    VmProgram pgm;
    Region keyReg = pgm.allocHash();
    pgm.copyFromInput(keyReg, 0);
    Region content = pgm.allocContent();
    pgm.sysCreateAsset({keyReg, content, Imm(10)});
    pgm.term();

    uint8_t rc = cli.createAsset(progId, pgm.buildBootBlock(), 30);
    CES_REQUIRE_OK(rc);
    srv._drainLogic();

    ces::Bytes input(bornId.begin(), bornId.end());
    uint64_t vmError = 0, budgetUsed = 0;
    ces::Bytes output;
    rc = cli.runAsset(progId, 1'000'000'000, input, vmError, budgetUsed, output);
    CES_REQUIRE_OK(rc);
    BOOST_REQUIRE_EQUAL(vmError, static_cast<uint64_t>(CESVM_OK));
    srv._drainLogic();

    // Sanity: the VM-born asset exists in RAM (1 + 10 days).
    HashPrefix o; AssetData c; uint16_t d = 0; uint32_t p;
    rc = cli.queryAsset(bornId, o, c, d, p);
    CES_REQUIRE_OK(rc);
    BOOST_REQUIRE_EQUAL(d & 0x0FFF, 11);

    cli.stop();
    // NO srv.stop() — crash.
  }

  // Phase 2: WAL replay — the VM-born asset must still be there.
  {
    CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
    CesServer srv2(cfg);
    uint16_t port2 = srv2.start(0);

    CesClient cli2(testServerEp(port2), false);
    cli2.start(0);
    cli2.connect();

    HashPrefix o; AssetData c; uint16_t d = 0; uint32_t p;
    uint8_t rc = cli2.queryAsset(bornId, o, c, d, p);
    BOOST_CHECK_EQUAL(rc, static_cast<uint8_t>(CES_OK));  // today: ASSET_NOT_FOUND
    BOOST_CHECK_EQUAL(d & 0x0FFF, 11);

    cli2.stop();
    srv2.stop();
  }

  boost::system::error_code ec;
  fs::remove_all(pDir, ec);
}

// SYS_FUND_ASSET — the day-counter extension must survive the crash.
BOOST_AUTO_TEST_CASE(VmFundAsset_SurvivesWALReplay) {
  minx::Hash target = makeHash("VM_FUND_TARGET");
  VmCommitProbe p;
  p.prep = [target](CesServer&, CesClient& cli, uint16_t, const KeyPair&) {
    AssetData content; content.fill(0x10);
    CES_REQUIRE_OK(cli.createAsset(target, content, 5)); // 1 + 5 = 6 days
  };
  p.build = [](const KeyPair&) {
    VmProgram pgm;
    Region keyReg = pgm.allocHash();
    pgm.copyFromInput(keyReg, 0);
    pgm.sysFundAsset({keyReg, Imm(20)}); // 6 + 20 = 26 days
    pgm.term();
    return pgm.buildBootBlock();
  };
  p.input = [target](const KeyPair&) {
    ces::Bytes in;
    viAppend(in, target);
    return in;
  };
  p.verify = [target](CesServer& srv, const KeyPair&) {
    HashPrefix o; AssetData c; uint16_t days = 0; uint32_t pr;
    srv.unsignedQueryAsset(target, o, c, days, pr);
    BOOST_CHECK_EQUAL(days, 26);
  };
  runVmCommitProbe("ces_vm_fund_wal", p);
}

// SYS_UPDATE_ASSET — the content overwrite must survive the crash.
BOOST_AUTO_TEST_CASE(VmUpdateAsset_SurvivesWALReplay) {
  minx::Hash target = makeHash("VM_UPD_TARGET");
  AssetData contentB; contentB.fill(0xB7);
  VmCommitProbe p;
  p.prep = [target](CesServer&, CesClient& cli, uint16_t, const KeyPair&) {
    AssetData a; a.fill(0xA1);
    CES_REQUIRE_OK(cli.createAsset(target, a, 10));
  };
  p.build = [](const KeyPair&) {
    VmProgram pgm;
    Region keyReg = pgm.allocHash();
    pgm.copyFromInput(keyReg, 0);
    Region contentReg = pgm.allocContent();
    pgm.copyFromInput(contentReg, 4); // content begins at input cell 4
    pgm.sysUpdateAsset({keyReg, contentReg});
    pgm.term();
    return pgm.buildBootBlock();
  };
  p.input = [target, contentB](const KeyPair&) {
    ces::Bytes in;
    viAppend(in, target);
    in.insert(in.end(), contentB.begin(), contentB.end());
    return in;
  };
  p.verify = [target, contentB](CesServer& srv, const KeyPair&) {
    HashPrefix o; AssetData c; uint16_t days = 0; uint32_t pr;
    srv.unsignedQueryAsset(target, o, c, days, pr);
    BOOST_CHECK(c == contentB);
  };
  runVmCommitProbe("ces_vm_upd_wal", p);
}

// SYS_UPDATE_ASSET_META — the price (list-for-sale) must survive the crash.
BOOST_AUTO_TEST_CASE(VmUpdateAssetMeta_SurvivesWALReplay) {
  minx::Hash target = makeHash("VM_META_TARGET");
  VmCommitProbe p;
  p.prep = [target](CesServer&, CesClient& cli, uint16_t, const KeyPair&) {
    AssetData a; a.fill(0x3C);
    CES_REQUIRE_OK(cli.createAsset(target, a, 10));
  };
  p.build = [](const KeyPair&) {
    VmProgram pgm;
    Region keyReg = pgm.allocHash();
    pgm.copyFromInput(keyReg, 0);
    Region ownerReg = pgm.allocHashPrefix();
    pgm.copyFromInput(ownerReg, 4); // keep owner = caller (prefix at cell 4)
    pgm.sysUpdateAssetMeta({keyReg, ownerReg, Imm(4242)});
    pgm.term();
    return pgm.buildBootBlock();
  };
  p.input = [target](const KeyPair& user) {
    ces::Bytes in;
    viAppend(in, target);
    viAppend(in, Account::getMapKey(user.getPublicKeyAsHash()));
    return in;
  };
  p.verify = [target](CesServer& srv, const KeyPair& user) {
    HashPrefix o; AssetData c; uint16_t days = 0; uint32_t pr;
    srv.unsignedQueryAsset(target, o, c, days, pr);
    BOOST_CHECK_EQUAL(pr, 4242u);
    BOOST_CHECK(o == Account::getMapKey(user.getPublicKeyAsHash()));
  };
  runVmCommitProbe("ces_vm_meta_wal", p);
}

// SYS_GIVE_ASSET — the ownership hand-off (and price reset) must survive.
BOOST_AUTO_TEST_CASE(VmGiveAsset_SurvivesWALReplay) {
  minx::Hash target = makeHash("VM_GIVE_TARGET");
  KeyPair newOwner;
  HashPrefix newOwnerId = Account::getMapKey(newOwner.getPublicKeyAsHash());
  VmCommitProbe p;
  p.prep = [target](CesServer&, CesClient& cli, uint16_t, const KeyPair&) {
    AssetData a; a.fill(0x5A);
    CES_REQUIRE_OK(cli.createAsset(target, a, 10));
  };
  p.build = [](const KeyPair&) {
    VmProgram pgm;
    Region keyReg = pgm.allocHash();
    pgm.copyFromInput(keyReg, 0);
    Region ownerReg = pgm.allocHashPrefix();
    pgm.copyFromInput(ownerReg, 4);
    pgm.sysGiveAsset({keyReg, ownerReg});
    pgm.term();
    return pgm.buildBootBlock();
  };
  p.input = [target, newOwnerId](const KeyPair&) {
    ces::Bytes in;
    viAppend(in, target);
    viAppend(in, newOwnerId);
    return in;
  };
  p.verify = [target, newOwnerId](CesServer& srv, const KeyPair&) {
    HashPrefix o; AssetData c; uint16_t days = 0; uint32_t pr;
    srv.unsignedQueryAsset(target, o, c, days, pr);
    BOOST_CHECK(o == newOwnerId);
    BOOST_CHECK_EQUAL(pr, 0u);
  };
  runVmCommitProbe("ces_vm_give_wal", p);
}

// SYS_BUY_ASSET — a credit-moving asset op: caller pays the seller and takes
// ownership. The seller's credit surviving the crash is enforced by the
// harness conservation check (a lost credit would drop the total); here we
// also assert the ownership/price change persisted.
BOOST_AUTO_TEST_CASE(VmBuyAsset_SurvivesWALReplay) {
  minx::Hash target = makeHash("VM_BUY_TARGET");
  KeyPair seller;
  HashPrefix sellerId = Account::getMapKey(seller.getPublicKeyAsHash());
  VmCommitProbe p;
  p.prep = [target, seller, sellerId](CesServer& srv, CesClient&, uint16_t port,
                                       const KeyPair&) {
    srv._brr(seller.getPublicKeyAsHash(), 10'000'000'000);
    srv._drainLogic();
    CesClient sc(testServerEp(port), false);
    sc.start(0);
    sc.setKey(seller);
    sc.connect();
    AssetData a; a.fill(0x77);
    CES_REQUIRE_OK(sc.createAsset(target, a, 10));
    srv._drainLogic();
    CES_REQUIRE_OK(sc.updateAssetMeta(target, sellerId, 1)); // price 1 -> 1*PRICE_UNIT
    srv._drainLogic();
    sc.stop();
  };
  p.build = [](const KeyPair&) {
    VmProgram pgm;
    Region keyReg = pgm.allocHash();
    pgm.copyFromInput(keyReg, 0);
    pgm.sysBuyAsset({keyReg, Imm(1'000'000'000)}); // maxPrice cap well above 1e8
    pgm.term();
    return pgm.buildBootBlock();
  };
  p.input = [target](const KeyPair&) {
    ces::Bytes in;
    viAppend(in, target);
    return in;
  };
  p.verify = [target](CesServer& srv, const KeyPair& user) {
    HashPrefix o; AssetData c; uint16_t days = 0; uint32_t pr;
    srv.unsignedQueryAsset(target, o, c, days, pr);
    BOOST_CHECK(o == Account::getMapKey(user.getPublicKeyAsHash()));
    BOOST_CHECK_EQUAL(pr, 0u);
  };
  runVmCommitProbe("ces_vm_buy_wal", p);
}

// Multiple mutations in one run must commit atomically: two transfers plus an
// asset creation, all of which must reproduce together after WAL replay.
BOOST_AUTO_TEST_CASE(VmMultiMutation_SurvivesWALReplay) {
  KeyPair dest1, dest2;
  HashPrefix dest1Id = Account::getMapKey(dest1.getPublicKeyAsHash());
  HashPrefix dest2Id = Account::getMapKey(dest2.getPublicKeyAsHash());
  minx::Hash born = makeHash("VM_MULTI_BORN");
  const uint64_t kA = 11'111, kB = 22'222;
  VmCommitProbe p;
  p.build = [kA, kB](const KeyPair&) {
    VmProgram pgm;
    Region d1 = pgm.allocHash(); pgm.copyFromInput(d1, 0);
    Region d2 = pgm.allocHash(); pgm.copyFromInput(d2, 4);
    Region bk = pgm.allocHash(); pgm.copyFromInput(bk, 8);
    Region content = pgm.allocContent();
    pgm.sysTransfer({d1, Imm(kA)});
    pgm.sysTransfer({d2, Imm(kB)});
    pgm.sysCreateAsset({bk, content, Imm(7)}); // 1 + 7 = 8 days
    pgm.term();
    return pgm.buildBootBlock();
  };
  p.input = [dest1, dest2, born](const KeyPair&) {
    ces::Bytes in;
    viAppend(in, dest1.getPublicKeyAsHash());
    viAppend(in, dest2.getPublicKeyAsHash());
    viAppend(in, born);
    return in;
  };
  p.verify = [dest1Id, dest2Id, born, kA, kB](CesServer& srv, const KeyPair&) {
    HashPrefix xd; uint64_t xa; uint32_t xt, xn;
    int64_t b1 = 0, b2 = 0;
    srv.unsignedQueryAccount(dest1Id, b1, xn, xd, xa, xt);
    srv.unsignedQueryAccount(dest2Id, b2, xn, xd, xa, xt);
    BOOST_CHECK_EQUAL(b1, static_cast<int64_t>(kA));
    BOOST_CHECK_EQUAL(b2, static_cast<int64_t>(kB));
    HashPrefix o; AssetData c; uint16_t days = 0; uint32_t pr;
    srv.unsignedQueryAsset(born, o, c, days, pr);
    BOOST_CHECK_EQUAL(days, 8);
  };
  runVmCommitProbe("ces_vm_multi_wal", p);
}

// A VM run that mutates several cells and then ABORTs must roll everything
// back — and a crash right after must leave NOTHING on the WAL (no leak), with
// conservation intact (only gas was spent; the abort-path refund must also be
// durable, which is what the conservation check enforces here).
BOOST_AUTO_TEST_CASE(VmAbortThenCrash_NoLeak) {
  KeyPair dest;
  HashPrefix destId = Account::getMapKey(dest.getPublicKeyAsHash());
  minx::Hash born = makeHash("VM_ABORT_BORN");
  VmCommitProbe p;
  p.expectVmError = CESVM_ABORT;
  p.build = [](const KeyPair&) {
    VmProgram pgm;
    Region d = pgm.allocHash(); pgm.copyFromInput(d, 0);
    Region bk = pgm.allocHash(); pgm.copyFromInput(bk, 4);
    Region content = pgm.allocContent();
    pgm.sysTransfer({d, Imm(33'333)});
    pgm.sysCreateAsset({bk, content, Imm(9)});
    pgm.abort(); // unwind both mutations
    pgm.term();
    return pgm.buildBootBlock();
  };
  p.input = [dest, born](const KeyPair&) {
    ces::Bytes in;
    viAppend(in, dest.getPublicKeyAsHash());
    viAppend(in, born);
    return in;
  };
  p.verify = [destId, born](CesServer& srv, const KeyPair&) {
    HashPrefix xd; uint64_t xa; uint32_t xt, xn;
    int64_t b = 0;
    srv.unsignedQueryAccount(destId, b, xn, xd, xa, xt);
    BOOST_CHECK_EQUAL(b, 0); // transfer reverted: dest never created
    HashPrefix o; AssetData c; uint16_t days = 0; uint32_t pr;
    srv.unsignedQueryAsset(born, o, c, days, pr);
    BOOST_CHECK_EQUAL(days, 0); // create reverted: asset absent
  };
  runVmCommitProbe("ces_vm_abort_wal", p);
}

// A read-only VM run still reserves the full budget up front; the unused
// remainder is refunded after the run, and that refund must be durable across
// a crash. (This was the half-state that leaked before the fix — the gas debit
// flushed, the refund did not.)
BOOST_AUTO_TEST_CASE(VmRefund_SurvivesWALReplay) {
  fs::path pDir = makeUniqueTempDir("ces_vm_refund_wal");
  minx::Hash sPriv;
  sPriv.fill(0xEE);
  KeyPair user;
  HashPrefix userId = Account::getMapKey(user.getPublicKeyAsHash());
  minx::Hash progId = makeHash("VM_NOP_PROG");
  int64_t userBalAfterRun = 0;

  {
    CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
    CesServer srv(cfg);
    uint16_t port = srv.start(0);
    CesClient cli(testServerEp(port), false);
    cli.start(0);
    cli.setKey(user);
    cli.connect();

    srv._brr(user.getPublicKeyAsHash(), 10'000'000'000);
    srv._drainLogic();

    VmProgram pgm;
    pgm.term();
    CES_REQUIRE_OK(cli.createAsset(progId, pgm.buildBootBlock(), 30));
    srv._drainLogic();

    uint64_t vmError = 0, budgetUsed = 0;
    ces::Bytes output;
    uint8_t rc = cli.runAsset(progId, 1'000'000'000, {}, vmError, budgetUsed,
                              output);
    CES_REQUIRE_OK(rc);
    BOOST_REQUIRE_EQUAL(vmError, static_cast<uint64_t>(CESVM_OK));
    srv._drainLogic();

    HashPrefix xd; uint64_t xa; uint32_t xt, xn;
    srv.unsignedQueryAccount(userId, userBalAfterRun, xn, xd, xa, xt);
    cli.stop();
    // crash — no snapshot.
  }
  {
    CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
    CesServer srv2(cfg);
    srv2.start(0);
    HashPrefix xd; uint64_t xa; uint32_t xt, xn;
    int64_t bal = 0;
    srv2.unsignedQueryAccount(userId, bal, xn, xd, xa, xt);
    BOOST_CHECK_EQUAL(bal, userBalAfterRun); // refund survived
    srv2.stop();
  }

  boost::system::error_code ec;
  fs::remove_all(pDir, ec);
}

// The cron path (executeScheduledRun) now shares executeVmRun with the wire
// path, so a scheduled run must be atomic and durable exactly like a wire run.
// A scheduled SYS_TRANSFER must survive crash-recovery with conservation
// intact — before unification, cron mutated directly (unjournalled) and its
// refund went unflushed, so both legs vanished on a crash.
BOOST_AUTO_TEST_CASE(CronTransfer_SurvivesWALReplay) {
  fs::path pDir = makeUniqueTempDir("ces_cron_xfer_wal");
  minx::Hash sPriv;
  sPriv.fill(0xEE);

  KeyPair user;
  HashPrefix userId = Account::getMapKey(user.getPublicKeyAsHash());
  KeyPair dest;
  HashPrefix destId = Account::getMapKey(dest.getPublicKeyAsHash());
  while (destId == userId) {
    dest = KeyPair();
    destId = Account::getMapKey(dest.getPublicKeyAsHash());
  }

  minx::Hash progId = makeHash("CRON_XFER_PROG");
  const uint64_t kAmount = 50'000;
  const int64_t kDestSeed = 1'000;

  int64_t destBalAfterRun = 0, totalAfterRun = 0;

  // Phase 1: deploy a transfer program, fire it through the CRON path, CRASH.
  {
    CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
    CesServer srv(cfg);
    uint16_t port = srv.start(0);
    CesClient cli(testServerEp(port), false);
    cli.start(0);
    cli.setKey(user);
    cli.connect();

    srv._brr(user.getPublicKeyAsHash(), 10'000'000'000);
    srv._brr(dest.getPublicKeyAsHash(), kDestSeed);
    srv._drainLogic();

    VmProgram pgm;
    Region destKeyReg = pgm.allocHash();
    pgm.copyFromInput(destKeyReg, 0);
    pgm.sysTransfer({destKeyReg, Imm(kAmount)});
    pgm.term();
    CES_REQUIRE_OK(cli.createAsset(progId, pgm.buildBootBlock(), 30));
    srv._drainLogic();

    // Drive the CRON path (executeScheduledRun), not the wire path.
    ces::Bytes input(dest.getPublicKeyAsHash().begin(),
                     dest.getPublicKeyAsHash().end());
    bool ok = srv._executeScheduledRunSync(
      userId, progId, 1'000'000'000,
      std::numeric_limits<uint64_t>::max(), input);
    BOOST_REQUIRE(ok);
    srv._drainLogic();

    HashPrefix xd; uint64_t xa; uint32_t xt, xn;
    srv.unsignedQueryAccount(destId, destBalAfterRun, xn, xd, xa, xt);
    totalAfterRun = srv._getTotalCredits();
    BOOST_REQUIRE_EQUAL(destBalAfterRun, kDestSeed + static_cast<int64_t>(kAmount));

    cli.stop();
    // NO srv.stop() — crash.
  }

  // Phase 2: WAL replay — the scheduled transfer must reproduce.
  {
    CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
    CesServer srv2(cfg);
    srv2.start(0);
    HashPrefix xd; uint64_t xa; uint32_t xt, xn;
    int64_t destBal = 0;
    srv2.unsignedQueryAccount(destId, destBal, xn, xd, xa, xt);
    BOOST_CHECK_EQUAL(destBal, destBalAfterRun);
    BOOST_CHECK_EQUAL(srv2._getTotalCredits(), totalAfterRun);
    srv2.stop();
  }

  boost::system::error_code ec;
  fs::remove_all(pDir, ec);
}

// A cron run that mutates then ABORTs must roll back (cron now has an undo
// log) and leave nothing on the WAL after a crash, with conservation intact —
// proving the cron path is fully atomic, not merely durable.
BOOST_AUTO_TEST_CASE(CronAbortThenCrash_NoLeak) {
  fs::path pDir = makeUniqueTempDir("ces_cron_abort_wal");
  minx::Hash sPriv;
  sPriv.fill(0xEE);

  KeyPair user;
  HashPrefix userId = Account::getMapKey(user.getPublicKeyAsHash());
  KeyPair dest;
  HashPrefix destId = Account::getMapKey(dest.getPublicKeyAsHash());
  while (destId == userId) {
    dest = KeyPair();
    destId = Account::getMapKey(dest.getPublicKeyAsHash());
  }
  minx::Hash progId = makeHash("CRON_ABORT_PROG");
  minx::Hash born = makeHash("CRON_ABORT_BORN");

  int64_t totalAfterRun = 0;

  {
    CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
    CesServer srv(cfg);
    uint16_t port = srv.start(0);
    CesClient cli(testServerEp(port), false);
    cli.start(0);
    cli.setKey(user);
    cli.connect();

    srv._brr(user.getPublicKeyAsHash(), 10'000'000'000);
    srv._drainLogic();

    VmProgram pgm;
    Region d = pgm.allocHash(); pgm.copyFromInput(d, 0);
    Region bk = pgm.allocHash(); pgm.copyFromInput(bk, 4);
    Region content = pgm.allocContent();
    pgm.sysTransfer({d, Imm(33'333)});
    pgm.sysCreateAsset({bk, content, Imm(9)});
    pgm.abort();
    pgm.term();
    CES_REQUIRE_OK(cli.createAsset(progId, pgm.buildBootBlock(), 30));
    srv._drainLogic();

    ces::Bytes input;
    input.insert(input.end(), dest.getPublicKeyAsHash().begin(),
                 dest.getPublicKeyAsHash().end());
    input.insert(input.end(), born.begin(), born.end());
    bool ok = srv._executeScheduledRunSync(
      userId, progId, 1'000'000'000,
      std::numeric_limits<uint64_t>::max(), input);
    BOOST_REQUIRE(ok); // executeScheduledRun returns true even on VM abort
    srv._drainLogic();

    totalAfterRun = srv._getTotalCredits();
    cli.stop();
    // crash.
  }

  {
    CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
    CesServer srv2(cfg);
    srv2.start(0);
    HashPrefix xd; uint64_t xa; uint32_t xt, xn;
    int64_t destBal = 0;
    srv2.unsignedQueryAccount(destId, destBal, xn, xd, xa, xt);
    BOOST_CHECK_EQUAL(destBal, 0); // transfer reverted
    HashPrefix o; AssetData c; uint16_t days = 0; uint32_t pr;
    srv2.unsignedQueryAsset(born, o, c, days, pr);
    BOOST_CHECK_EQUAL(days, 0); // asset create reverted
    BOOST_CHECK_EQUAL(srv2._getTotalCredits(), totalAfterRun);
    srv2.stop();
  }

  boost::system::error_code ec;
  fs::remove_all(pDir, ec);
}

// An alias, the account->alias link, and the id-generator's counter must all
// survive a clean stop + snapshot + reload. The killer assertion: a fresh
// account creating an alias on the reloaded server gets a DISTINCT id, proving
// entry 0 (the generator) persisted its counter rather than restarting from 1.
BOOST_AUTO_TEST_CASE(Test_Alias_Persists_Across_Reload) {
  LOGINFO << "TEST: Starting Alias_Persists_Across_Reload";

  fs::path pDir = makeUniqueTempDir("ces_alias_persist");
  minx::Hash sPriv;
  sPriv.fill(0xEE);

  KeyPair a;
  // op + content as one patch at ALIAS_OFF_OP (op is host-endian in the image).
  const uint16_t op = ces::ALIAS_OP_STRING;
  const char* s = "persist me";
  ces::Bytes patch(sizeof(op));
  std::memcpy(patch.data(), &op, sizeof(op));
  for (std::size_t i = 0; s[i]; ++i)
    patch.push_back(static_cast<uint8_t>(s[i]));

  uint32_t id = 0;

  // --- PHASE 1: create an alias, patch an editor grant, mutate it through
  // a VM run (the re-journal durability path), clean stop, snapshot ---
  {
    CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
    cfg.feeAccount = 0;   // isolate persistence from rent (alias rent derives -> 0)
    cfg.feeAsset = 0;
    cfg.feeQuery = 0;
    cfg.maxAlias = 1000;
    CesServer srv(cfg);
    srv.start(0);

    srv._brr(a.getPublicKeyAsHash(), 1'000'000'000);
    srv._drainLogic();

    BOOST_REQUIRE_EQUAL(
      srv._onLogic([&] { return srv.setAlias(a.getPublicKeyAsHash(), 0, ces::ALIAS_OFF_OP, patch, 0, id); }),
      CES_OK);
    srv._drainLogic();
    BOOST_REQUIRE(id != 0);

    // Editor grant (a distinctive prefix) must survive the reload.
    ces::HashPrefix editor;
    editor.fill(0x3C);
    ces::Bytes grant(editor.begin(), editor.end());
    uint32_t id2 = 0;
    BOOST_REQUIRE_EQUAL(
      srv._onLogic([&] { return srv.setAlias(a.getPublicKeyAsHash(), 0, ces::ALIAS_OFF_EDITOR, grant,
                   0, id2); }),
      CES_OK);
    srv._drainLogic();

    // VM write path: an asset program owned by `a` (so the scheduled run's
    // principal is `a`) writes 'V' into a's own cell. VM mutations bypass
    // the store WAL and rely on executeVmRun's commit re-journal + flush;
    // this pins that the byte is durable.
    VmProgram q;
    q.set(Imm(20), Ref(CESVM_IO_PROGRAM_OWNER));
    q.sysReadAccount({.prefixPtr = Imm(20)});
    q.set(Imm(21), Imm('V'));
    q.sysWriteAlias({.aliasId = Ref(6),
                     .offset = Imm(ces::ALIAS_OFF_CONTENT + 700),
                     .len = Imm(1),
                     .srcPtr = Imm(21)});
    q.term();
    minx::Hash pgm;
    pgm.fill(0x44);
    HashPrefix aPfx = Account::getMapKey(a.getPublicKeyAsHash());
    BOOST_REQUIRE_EQUAL(
      srv._onLogic([&] { return srv.createAsset(a.getPublicKeyAsHash(), aPfx, pgm, q.buildBootBlock(),
                      2, 0); }),
      CES_OK);
    srv._drainLogic();
    BOOST_REQUIRE(
      srv._executeScheduledRunSync(aPfx, pgm, 1'000'000, 0, {}));

    srv.stop(false);
    srv._save();   // snapshot the alias store + generator cell
  }

  // --- PHASE 2: reload; alias, link, and generator all survive ---
  {
    CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
    cfg.feeAccount = 0;
    cfg.feeQuery = 0;
    cfg.maxAlias = 1000;
    CesServer srv2(cfg);
    srv2.start(0);

    // The alias cell reloaded intact: header, editor grant, wire-patched
    // content, AND the VM-written byte (re-journal durability).
    ces::Alias out;
    BOOST_CHECK(srv2.queryAlias(id, out));
    BOOST_CHECK_EQUAL(out.getOp(), ces::ALIAS_OP_STRING);
    BOOST_CHECK(out.getOwner() ==
                ces::Account::getMapKey(a.getPublicKeyAsHash()));
    ces::HashPrefix editor;
    editor.fill(0x3C);
    BOOST_CHECK(out.getEditor() == editor);
    BOOST_CHECK_EQUAL(out.getContent()[0], static_cast<uint8_t>('p'));
    BOOST_CHECK_EQUAL(out.getContent()[700], static_cast<uint8_t>('V'));

    // The account->alias link reloaded.
    BOOST_CHECK_EQUAL(srv2._aliasIdOf(a.getPublicKeyAsHash()), id);

    // The generator counter persisted: a new account gets a fresh, distinct id.
    KeyPair b;
    srv2._brr(b.getPublicKeyAsHash(), 10'000'000);
    srv2._drainLogic();
    uint32_t id2 = 0;
    BOOST_REQUIRE_EQUAL(
      srv2._onLogic([&] { return srv2.setAlias(b.getPublicKeyAsHash(), 0, ces::ALIAS_OFF_OP, patch, 0,
                    id2); }),
      CES_OK);
    srv2._drainLogic();
    BOOST_CHECK(id2 != 0);
    BOOST_CHECK(id2 != id);   // no id reuse -> entry-0 next-id survived reload

    srv2.stop();
  }
  fs::remove_all(pDir);
}

// A signed CES_NONCELESS open transfer of `amount` from `from` to `to`, for
// the server with the key `serverKey`, stamped `timeUs`.
static minx::Bytes noncelessOpenTransfer(KeyPair& from,
                                         const KeyPair& to,
                                         const minx::Hash& serverKey,
                                         uint64_t amount, uint64_t timeUs) {
  CesOpenTransfer req;
  req.originId = from.getPublicKeyAsHash();
  req.serverId = Account::getMapKey(serverKey);
  req.reqNonce = CES_NONCELESS;
  req.destKey = to.getPublicKeyAsHash();
  req.amount = amount;
  req.time = timeUs;
  return req.toBytes(from);
}

static int64_t balanceOf(CesServer& srv, const KeyPair& key) {
  int64_t bal = 0;
  uint32_t nonce = 0, xt = 0;
  HashPrefix xd{};
  uint64_t xa = 0;
  srv.unsignedQueryAccount(Account::getMapKey(key.getPublicKeyAsHash()), bal,
                           nonce, xd, xa, xt);
  return bal;
}

// Send `bytes` to `srv` as a MINX message, and let the server process it. The
// signature check runs here, and the op is posted to the logic strand, so the
// barrier waits for it.
static void sendAndSettle(CesServer& srv, const minx::Bytes& bytes) {
  const minx::SockAddr addr(boost::asio::ip::address_v6::loopback(), 40000);
  srv.incomingMessage(addr, minx::MinxMessage{0, 0, 0, bytes});
  srv._drainLogic();
}

// Bug 0010. The record of the CES_NONCELESS signatures that a server saw is in
// memory only. After a restart (`crash` = no stop), a copy of a request that
// the server applied before the restart must not apply again, also a copy
// stamped almost one future drift ahead. A new request, stamped after the
// restart cutoff, must apply.
static void checkNoncelessCopyAfterRestart(bool crash) {
  fs::path pDir = makeUniqueTempDir("ces_nl_restart");
  minx::Hash sPriv;
  sPriv.fill(0xE1);
  KeyPair rich, dest;
  const uint64_t amount = 1'000'000;
  minx::Bytes copy, ahead;
  uint64_t copyStamp = 0;
  {
    CesServer srv(makeTestConfig(pDir, sPriv, 0));
    srv.start(0);
    // A ledger with no earlier run has nothing to protect: no cutoff.
    BOOST_CHECK_EQUAL(srv._noncelessCutoffUs(), 0u);
    srv._brr(rich.getPublicKeyAsHash(), 10'000'000);
    srv._brr(dest.getPublicKeyAsHash(), 5000);
    srv._drainLogic();
    copyStamp = ces::getMicrosSinceEpoch();
    copy = noncelessOpenTransfer(rich, dest,
                                 srv._serverKeyPair().getPublicKeyAsHash(),
                                 amount, copyStamp);
    sendAndSettle(srv, copy);
    // A request stamped just under one future drift ahead, the latest stamp
    // that the server takes.
    ahead = noncelessOpenTransfer(
      rich, dest, srv._serverKeyPair().getPublicKeyAsHash(), amount,
      ces::getMicrosSinceEpoch() + CES_NONCELESS_FUTURE_DRIFT_US - 1'000'000);
    sendAndSettle(srv, ahead);
    BOOST_REQUIRE_EQUAL(balanceOf(srv, dest), 5000 + 2 * amount);
    if (!crash) srv.stop();
  }
  {
    const uint64_t before = ces::getMicrosSinceEpoch();
    CesServer srv(makeTestConfig(pDir, sPriv, 0));
    const uint64_t after = ces::getMicrosSinceEpoch();
    srv.start(0);
    BOOST_REQUIRE_EQUAL(balanceOf(srv, dest), 5000 + 2 * amount);
    // The ledger has an earlier run: the cutoff is the boot plus the default
    // nonceless_delay, two future drifts.
    const uint64_t delay = DEFAULT_NONCELESS_DELAY * 1'000'000;
    BOOST_CHECK_EQUAL(delay, 2 * CES_NONCELESS_FUTURE_DRIFT_US);
    BOOST_CHECK_GE(srv._noncelessCutoffUs(), before + delay);
    BOOST_CHECK_LE(srv._noncelessCutoffUs(), after + delay);

    // The copies are still in their window, and the server refuses them.
    sendAndSettle(srv, copy);
    sendAndSettle(srv, ahead);
    BOOST_CHECK_EQUAL(balanceOf(srv, dest), 5000 + 2 * amount);

    // Put the cutoff right after the stamp of the first copy: a request
    // stamped before the cutoff stays refused, and one after it applies.
    srv._setNoncelessCutoffUs(copyStamp + 1);
    sendAndSettle(srv, copy);
    BOOST_CHECK_EQUAL(balanceOf(srv, dest), 5000 + 2 * amount);
    sendAndSettle(srv, noncelessOpenTransfer(
                         rich, dest, srv._serverKeyPair().getPublicKeyAsHash(),
                         amount, ces::getMicrosSinceEpoch()));
    BOOST_CHECK_EQUAL(balanceOf(srv, dest), 5000 + 3 * amount);
    srv.stop();
  }
  boost::system::error_code ec;
  fs::remove_all(pDir, ec);
}

BOOST_AUTO_TEST_CASE(NoncelessCopyIsNotAppliedAgainAfterACrash) {
  checkNoncelessCopyAfterRestart(true);
}

BOOST_AUTO_TEST_CASE(NoncelessCopyIsNotAppliedAgainAfterARestart) {
  checkNoncelessCopyAfterRestart(false);
}

// nonceless_delay sets the restart cutoff: 0 turns it off (test networks), and
// another value is used as given.
BOOST_AUTO_TEST_CASE(NoncelessDelaySetsTheCutoff) {
  fs::path pDir = makeUniqueTempDir("ces_nl_delay0");
  minx::Hash sPriv;
  sPriv.fill(0xE2);
  KeyPair someone;
  {
    CesServer srv(makeTestConfig(pDir, sPriv, 0));
    srv.start(0);
    srv._brr(someone.getPublicKeyAsHash(), 1000);
    srv._drainLogic();
    srv.stop();
  }
  {
    CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
    cfg.noncelessDelaySecs = 0;
    CesServer srv(cfg);
    srv.start(0);
    BOOST_CHECK_EQUAL(balanceOf(srv, someone), 1000);
    BOOST_CHECK_EQUAL(srv._noncelessCutoffUs(), 0u);
    srv.stop();
  }
  {
    // Another value is used as given.
    CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
    cfg.noncelessDelaySecs = 7;
    const uint64_t before = ces::getMicrosSinceEpoch();
    CesServer srv(cfg);
    const uint64_t after = ces::getMicrosSinceEpoch();
    srv.start(0);
    BOOST_CHECK_GE(srv._noncelessCutoffUs(), before + 7'000'000);
    BOOST_CHECK_LE(srv._noncelessCutoffUs(), after + 7'000'000);
    srv.stop();
  }
  boost::system::error_code ec;
  fs::remove_all(pDir, ec);
}

// The account log is /dev/full, so each write to it fails as on a full disk. The
// small buffer is full after a few transfers. Each transfer still moves its
// credits one time, and tells the sender.
BOOST_AUTO_TEST_CASE(AFullDiskMakesNoCredits) {
  if (!fs::exists("/dev/full")) return;   // not on this system
  fs::path pDir = makeUniqueTempDir("ces_full_disk");
  fs::create_directories(pDir / "accounts");
  fs::create_symlink("/dev/full",
                     pDir / "accounts" / "00000000000000000000.events");
  minx::Hash sPriv;
  sPriv.fill(0xEE);
  CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
  cfg.accountStoreBufferSize = 512;
  cfg.feeTx = 0;
  cfg.feeQuery = 0;
  {
    CesServer srv(cfg);
    BOOST_REQUIRE(srv.start(0) > 0);
    KeyPair a, b;
    const minx::Hash ka = a.getPublicKeyAsHash(), kb = b.getPublicKeyAsHash();
    srv._brr(ka, 1'000'000);
    srv._brr(kb, 1'000'000);
    srv._drainLogic();
    const int64_t all = srv._getTotalCredits();
    for (int i = 1; i <= 100; ++i) {
      int64_t left = 0;
      uint8_t rc = CES_ERROR_INTERNAL;
      BOOST_REQUIRE_NO_THROW(
        rc = srv._onLogic([&] { return srv.transfer(ka, kb, 100, CesServer::TransferMode::Open, 0, 0, left); }));
      CES_REQUIRE_OK(rc);
      BOOST_REQUIRE_EQUAL(srv._balanceOf(ka), 1'000'000 - 100 * i);
      BOOST_REQUIRE_EQUAL(srv._balanceOf(kb), 1'000'000 + 100 * i);
    }
    BOOST_CHECK_EQUAL(srv._getTotalCredits(), all);
    BOOST_CHECK_NO_THROW(srv.stop());
  }
  boost::system::error_code ec;
  fs::remove_all(pDir, ec);
}

// flush_value 0 is "flush every change": also a change whose fee the idle
// discount brought to 0, and a mint. The first server ends with no stop().
BOOST_AUTO_TEST_CASE(EachChangeIsFlushedAlsoWithNoFee) {
  fs::path pDir = makeUniqueTempDir("ces_zero_fee");
  minx::Hash sPriv;
  sPriv.fill(0xEE);
  KeyPair a, b, miner;
  const minx::Hash ka = a.getPublicKeyAsHash();
  const HashPrefix pa = Account::getMapKey(ka);
  const HashPrefix pb = Account::getMapKey(b.getPublicKeyAsHash());
  const minx::Hash updated = makeHash("ZF_UPDATED");
  const minx::Hash given = makeHash("ZF_GIVEN");
  const minx::Hash toggled = makeHash("ZF_TOGGLED");
  AssetData one, two;
  one.fill(0x11);
  two.fill(0x22);
  uint32_t aliasId = 0;
  int64_t mined = 0;
  {
    CesServer srv(makeTestConfig(pDir, sPriv, 0));
    srv.start(0);
    srv._brr(ka, 10'000'000'000);
    srv._drainLogic();
    for (const minx::Hash& k : {updated, given, toggled})
      CES_REQUIRE_OK(srv._onLogic([&] { return srv.createAsset(ka, pa, k, one, 10, 0); }));

    CES_REQUIRE_OK(srv._onLogic([&] { return srv.updateAsset(ka, updated, pa, two, 0, 0, /*updateFee=*/0); }));
    CES_REQUIRE_OK(srv._onLogic([&] { return srv.giveAsset(ka, given, pb, 0, /*giveFee=*/0); }));
    CES_REQUIRE_OK(srv.setAssetOwnerPays(ka, toggled, true, 0, /*fee=*/0));
    ces::Bytes text(1, 'x');
    CES_REQUIRE_OK(srv._onLogic([&] { return srv.setAlias(ka, 0, ALIAS_OFF_CONTENT, text, 0, aliasId, /*fee=*/0); }));

    // A solution of difficulty 20, as MINX gives it to the server.
    minx::MinxProveWork pow{0, 0, 0, miner.getPublicKeyAsHash(), {}, 0, 0, {}, {}};
    srv.incomingProveWork(
      minx::SockAddr(boost::asio::ip::address_v6::loopback(), 40000), pow, 20);
    srv._drainLogic();
    mined = srv._balanceOf(miner.getPublicKeyAsHash());
    BOOST_REQUIRE_GT(mined, 0);
  }
  {
    CesServer srv(makeTestConfig(pDir, sPriv, 0));
    srv.start(0);
    srv._drainLogic();
    BOOST_CHECK(srv._adminQueryAsset(updated).content == two);
    BOOST_CHECK(srv._adminQueryAsset(given).owner == pb);
    BOOST_CHECK(isAssetOwnerPays(srv._adminQueryAsset(toggled).balance));
    ces::Alias cell;
    BOOST_CHECK(srv.queryAlias(aliasId, cell));
    BOOST_CHECK_EQUAL(srv._balanceOf(miner.getPublicKeyAsHash()), mined);
    srv.stop();
  }
  boost::system::error_code ec;
  fs::remove_all(pDir, ec);
}

// A run that finds no program costs nothing, also after a crash.
BOOST_AUTO_TEST_CASE(TheRefundOfARunWithNoProgramSurvivesACrash) {
  fs::path pDir = makeUniqueTempDir("ces_run_refund");
  minx::Hash sPriv;
  sPriv.fill(0xEE);
  KeyPair user;
  const minx::Hash uk = user.getPublicKeyAsHash();
  constexpr int64_t kFunds = 10'000'000'000;
  {
    CesServer srv(makeTestConfig(pDir, sPriv, 0));
    const uint16_t port = srv.start(0);
    BOOST_REQUIRE(port > 0);
    srv._brr(uk, kFunds);
    srv._drainLogic();
    CesClient cli(testServerEp(port), false);
    cli.start(0);
    cli.setKey(user);
    BOOST_REQUIRE(cli.connect());
    uint64_t vmError = 0, used = 0;
    ces::Bytes output;
    CES_CHECK_RC_EQ(cli.runAsset(makeHash("NO_SUCH_PROGRAM"), 500'000'000, {},
                                 vmError, used, output),
                    CES_ERROR_ASSET_NOT_FOUND);
    srv._drainLogic();
    BOOST_REQUIRE_EQUAL(srv._balanceOf(uk), kFunds);
    cli.stop();
  }   // crash
  {
    CesServer srv(makeTestConfig(pDir, sPriv, 0));
    BOOST_REQUIRE(srv.start(0) > 0);
    BOOST_CHECK_EQUAL(srv._balanceOf(uk), kFunds);
    srv.stop();
  }
  boost::system::error_code ec;
  fs::remove_all(pDir, ec);
}

// The debit of a gossip survives a crash. The sender credits its own side when it
// gets the answer, so a debit that comes back makes credits.
BOOST_AUTO_TEST_CASE(GossipDebit_SurvivesWALReplay) {
  fs::path pDir = makeUniqueTempDir("ces_gossip_wal");
  minx::Hash sPriv;
  sPriv.fill(0xE4);
  KeyPair peer, dest;
  int64_t after = 0;
  {
    CesServer srv(makeTestConfig(pDir, sPriv, 0));
    srv.start(0);
    srv._brr(peer.getPublicKeyAsHash(), 1'000'000);
    srv._drainLogic();
    srv.registerSinkTarget(dest.getPublicKeyAsHash());
    CesGossip g;
    g.originId = peer.getPublicKeyAsHash();
    g.serverId = Account::getMapKey(srv._serverKeyPair().getPublicKeyAsHash());
    g.reqNonce = CES_NONCELESS;
    g.authorId = g.originId;
    g.msgId.fill(0x5A);
    g.dest = dest.getPublicKeyAsHash();
    g.budget = 400'000;
    g.time = ces::getMicrosSinceEpoch();
    g.msg = {'h', 'i'};
    sendAndSettle(srv, g.toBytes(peer));
    after = balanceOf(srv, peer);
    BOOST_REQUIRE_EQUAL(after, 600'000);
    // No srv.stop(): a crash.
  }
  {
    CesServer srv(makeTestConfig(pDir, sPriv, 0));
    srv.start(0);
    BOOST_CHECK_EQUAL(balanceOf(srv, peer), after);
    BOOST_CHECK_GT(balanceOf(srv, dest), 0);
    srv.stop();
  }
  boost::system::error_code ec;
  fs::remove_all(pDir, ec);
}

// The credits that a file verb moves are in the log when the verb answers. Else
// a crash after a DELETE loses the refund (the file and the key of its account
// are gone), and a new file has no balance.
BOOST_AUTO_TEST_CASE(FileVerbs_SurviveWALReplay) {
  fs::path pDir = makeUniqueTempDir("ces_file_wal");
  minx::Hash sPriv;
  sPriv.fill(0xEE);
  KeyPair user;
  const minx::Hash userPk = user.getPublicKeyAsHash();
  const std::string home = "/h/" + user.getPublicKeyHexStr() + "/";
  auto config = [&] {
    CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
    cfg.rpcPort = 0;
    cfg.rpcAutoPort = true;
    cfg.cesplexMounts = {{"/ces/file/1", "builtin:file"}};
    cfg.cesFileStoreDir = (pDir / "cesfilestore").string();
    cfg.cesFileStoreMaxBytes = 16ull * 1024 * 1024;
    return cfg;
  };
  auto connect = [&](CesServer& srv, CesFileClient& fc) {
    fc.setServerPubkey(srv._serverKeyPair().getPublicKeyAsHash());
    CES_REQUIRE_OK(fc.connect("localhost", srv._rpcBoundPort(), user));
  };
  {
    CesServer srv(config());
    srv.start(0);
    srv._brr(userPk, 10'000'000'000);
    srv._drainLogic();
    CesFileClient fc;
    connect(srv, fc);
    uint64_t bal = 0, cost = 0, refund = 0;
    CES_REQUIRE_OK(fc.create(home + "kept", 1, 0, 1'000'000'000, bal, cost));
    CES_REQUIRE_OK(fc.create(home + "gone", 1, 0, 5'000'000'000, bal, cost));
    CES_REQUIRE_OK(fc.deleteFile(home + "gone", refund));
    BOOST_REQUIRE_GT(refund, 4'900'000'000u);
    fc.disconnect();
    // NO srv.stop() - crash
  }
  {
    CesServer srv(config());
    srv.start(0);
    BOOST_REQUIRE_GT(srv._l2ProgramAccountBalanceSync(userPk), 8'000'000'000);
    CesFileClient fc;
    connect(srv, fc);
    CesFileClient::StatInfo st{};
    CES_CHECK_OK(fc.stat(home + "kept", st));
    BOOST_CHECK_GT(st.fileBalance, 900'000'000u);
    fc.disconnect();
    srv.stop();
  }
  boost::system::error_code ec;
  fs::remove_all(pDir, ec);
}

// A purchase on the wire moves the price from the buyer to the seller. A crash
// right after it keeps both halves, as for a purchase by a program
// (VmBuyAsset_SurvivesWALReplay).
BOOST_AUTO_TEST_CASE(Asset_Buy_SurvivesCrash) {
  fs::path pDir = makeUniqueTempDir("ces_ast_buy");
  minx::Hash sPriv;
  sPriv.fill(0xEE);
  KeyPair seller, buyer;
  const minx::Hash sk = seller.getPublicKeyAsHash(), bk = buyer.getPublicKeyAsHash();
  const HashPrefix sellerId = Account::getMapKey(sk);
  const minx::Hash aid = makeHash("BUY_ASSET");
  int64_t sellerBal = 0, buyerBal = 0, total = 0;
  {
    CesServer srv(makeTestConfig(pDir, sPriv, 0));
    BOOST_REQUIRE(srv.start(0) > 0);
    srv._brr(sk, 1'000'000'000);
    srv._brr(bk, 1'000'000'000);
    srv._drainLogic();
    CES_REQUIRE_OK(srv._onLogic([&] { return srv.createAsset(sk, sellerId, aid, AssetData{}, /*days=*/10, 0); }));
    CES_REQUIRE_OK(srv._onLogic([&] { return srv.updateAssetMeta(sk, aid, sellerId, /*price=*/3, 0); }));
    const int64_t before = srv._balanceOf(sk);
    CES_REQUIRE_OK(srv._onLogic([&] { return srv.buyAsset(bk, aid, 3 * PRICE_UNIT, 0); }));
    sellerBal = srv._balanceOf(sk);
    buyerBal = srv._balanceOf(bk);
    total = srv._getTotalCredits();
    BOOST_REQUIRE_EQUAL(sellerBal, before + 3 * static_cast<int64_t>(PRICE_UNIT));
  }   // crash
  {
    CesServer srv(makeTestConfig(pDir, sPriv, 0));
    BOOST_REQUIRE(srv.start(0) > 0);
    srv._drainLogic();
    BOOST_CHECK(srv._adminQueryAsset(aid).owner == Account::getMapKey(bk));
    BOOST_CHECK_EQUAL(srv._balanceOf(bk), buyerBal);
    BOOST_CHECK_EQUAL(srv._balanceOf(sk), sellerBal);
    BOOST_CHECK_EQUAL(srv._getTotalCredits(), total);
    srv.stop();
  }
  boost::system::error_code ec;
  fs::remove_all(pDir, ec);
}

// A key name is on the disk when the server confirms it, also when flush_value
// is above 0: after a crash another key could take a lost name.
BOOST_AUTO_TEST_CASE(AKeyNameSurvivesACrashWithALargeFlushValue) {
  fs::path pDir = makeUniqueTempDir("ces_keyname_crash");
  minx::Hash sPriv;
  sPriv.fill(0xEE);
  KeyPair alice;
  const minx::Hash key = alice.getPublicKeyAsHash();
  const std::string word = "alice";
  const ces::Bytes name(word.begin(), word.end());
  {
    CesServer srv(makeTestConfig(pDir, sPriv, /*flushVal=*/10000));
    srv.start(0);
    srv._brr(key, 1'000'000'000);
    srv._drainLogic();
    CES_REQUIRE_OK(srv._onLogic([&] { return srv.registerKeyName(key, name, 0); }));
    srv._drainLogic();
  }
  {
    CesServer srv(makeTestConfig(pDir, sPriv, /*flushVal=*/10000));
    srv.start(0);
    srv._drainLogic();
    minx::Hash owner{};
    BOOST_CHECK(srv.queryKeyNameByName(name, owner));
    BOOST_CHECK(owner == key);
    CES_CHECK_OK(srv._onLogic([&] { return srv.clearKeyName(key, 0); }));
    srv._drainLogic();
  }
  {
    CesServer srv(makeTestConfig(pDir, sPriv, /*flushVal=*/10000));
    srv.start(0);
    srv._drainLogic();
    minx::Hash owner{};
    BOOST_CHECK(!srv.queryKeyNameByName(name, owner));
    srv.stop();
  }
  boost::system::error_code ec;
  fs::remove_all(pDir, ec);
}

// The size limit of the event log holds for the log of each table.
BOOST_AUTO_TEST_CASE(ALargeAliasLogStartsASnapshot) {
  fs::path pDir = makeUniqueTempDir("ces_alias_log");
  minx::Hash sPriv;
  sPriv.fill(0xEE);
  CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
  cfg.maxLogBytes = 20'000;
  const auto hasSnapshot = [&]() {
    for (fs::directory_iterator it(pDir / "aliases"), end; it != end; ++it)
      if (it->path().extension() == ".snapshot") return true;
    return false;
  };
  {
    CesServer srv(cfg);
    BOOST_REQUIRE(srv.start(0) > 0);
    KeyPair user;
    const minx::Hash uk = user.getPublicKeyAsHash();
    srv._brr(uk, 10'000'000'000);
    srv._drainLogic();
    uint32_t id = 0;
    for (uint8_t i = 0; i < 40; ++i) {
      CES_REQUIRE_OK(srv._onLogic([&] { return srv.setAlias(uk, 0, ALIAS_OFF_CONTENT, ces::Bytes{i}, 0, id); }));
      srv._drainLogic();   // a snapshot runs on the strand before the next write
    }
    BOOST_CHECK(waitUntil(hasSnapshot));   // its child writes the file
    srv.stop();
  }
  boost::system::error_code ec;
  fs::remove_all(pDir, ec);
}

// The daily pass writes no events, so only its snapshot has it. The pass takes one
// also right after another snapshot, and a crash does not give the rent back.
BOOST_AUTO_TEST_CASE(TheDailyPassIsSavedRightAfterASnapshot) {
  const fs::path pDir = makeUniqueTempDir("ces_daily_snap");
  const fs::path accounts = pDir / "accounts";
  minx::Hash sPriv;
  sPriv.fill(0xEE);
  const CesConfig cfg = makeTestConfig(pDir, sPriv, 0);
  const minx::Hash uk = KeyPair().getPublicKeyAsHash();
  constexpr int64_t kFunds = 1'000'000'000;
  constexpr int64_t kAfter = kFunds - static_cast<int64_t>(BASE_FEE_ACCOUNT);
  {
    CesServer srv(cfg);
    BOOST_REQUIRE(srv.start(0) > 0);
    srv._brr(uk, kFunds);
    srv.liveSnapshot();
    srv._runDailyMaintenance();
    srv._drainLogic();
    BOOST_REQUIRE_EQUAL(srv._balanceOf(uk), kAfter);

    // A snapshot starts a new log with its number, and a child writes its file.
    std::string last;
    for (fs::directory_iterator it(accounts), end; it != end; ++it)
      if (it->path().extension() == ".events")
        last = std::max(last, it->path().stem().string());
    BOOST_REQUIRE(waitUntil([&] {
      return fs::exists(accounts / (last + ".snapshot"));
    }));
  }   // crash
  CesServer again(cfg);
  BOOST_CHECK_EQUAL(again._balanceOf(uk), kAfter);

  boost::system::error_code ec;
  fs::remove_all(pDir, ec);
}

// The link of an account can outlive its cell, and the id can go to another
// account. A delete by the first account leaves the cell of the other alone.
BOOST_AUTO_TEST_CASE(DeleteAliasNeverTakesTheCellOfAnother) {
  fs::path pDir = makeUniqueTempDir("ces_alias_stale");
  minx::Hash sPriv;
  sPriv.fill(0xEE);
  KeyPair alice, bob;
  ces::Bytes text(1, 'x');
  uint32_t aliceId = 0;
  {
    CesServer srv(makeTestConfig(pDir, sPriv, 0));
    srv.start(0);
    srv._brr(alice.getPublicKeyAsHash(), 1'000'000'000);
    srv._brr(bob.getPublicKeyAsHash(), 1'000'000'000);
    srv._drainLogic();
    CES_REQUIRE_OK(srv._onLogic([&] { return srv.setAlias(alice.getPublicKeyAsHash(), 0, ALIAS_OFF_CONTENT,
                                text, 0, aliceId); }));
    srv.stop();
  }
  fs::remove_all(pDir / "aliases");
  {
    CesServer srv(makeTestConfig(pDir, sPriv, 0));
    srv.start(0);
    srv._drainLogic();
    BOOST_REQUIRE_EQUAL(srv._aliasIdOf(alice.getPublicKeyAsHash()), aliceId);
    uint32_t bobId = 0;
    CES_REQUIRE_OK(srv._onLogic([&] { return srv.setAlias(bob.getPublicKeyAsHash(), 0, ALIAS_OFF_CONTENT,
                                text, 0, bobId); }));
    BOOST_REQUIRE_EQUAL(bobId, aliceId);   // the generator started again

    CES_CHECK_RC_EQ(srv._onLogic([&] { return srv.deleteAlias(alice.getPublicKeyAsHash(), 0); }),
                    CES_ERROR_ALIAS_NOT_FOUND);
    ces::Alias cell;
    BOOST_REQUIRE(srv.queryAlias(bobId, cell));
    BOOST_CHECK(cell.getOwner() == Account::getMapKey(bob.getPublicKeyAsHash()));
    srv.stop();
  }
  boost::system::error_code ec;
  fs::remove_all(pDir, ec);
}

// A run that changes one cell many times saves it one time, and logs it one time. A
// failed run gives the first value back.
BOOST_AUTO_TEST_CASE(ARunSavesEachCellOneTime) {
  fs::path pDir = makeUniqueTempDir("ces_vm_one_save");
  minx::Hash sPriv;
  sPriv.fill(0xEE);
  const KeyPair user, dest;
  const minx::Hash uk = user.getPublicKeyAsHash();
  const minx::Hash dk = dest.getPublicKeyAsHash();
  const HashPrefix up = Account::getMapKey(uk);
  const minx::Hash progId = makeHash("VM_LOOP_PROG");
  {
    CesServer srv(makeTestConfig(pDir, sPriv, 0));
    BOOST_REQUIRE(srv.start(0) > 0);
    srv._brr(uk, 10'000'000'000);
    srv._brr(dk, 1'000);
    srv._drainLogic();

    // Input: a key, how many times to pay it 1 unit, and 0 to fail at the end.
    VmProgram pgm;
    const Region to = pgm.allocHash();
    const Region times = pgm.allocCell();
    const Region good = pgm.allocCell();
    pgm.copyFromInput(to, 0);
    pgm.copyFromInput(times, 4);
    pgm.copyFromInput(good, 5);
    const VmLabel again = pgm.label();
    pgm.place(again);
    pgm.sysTransfer({to, Imm(1)});
    pgm.dec(times);
    pgm.jt(Ref(times.cell), again);
    pgm.require(Ref(good.cell));
    pgm.term();
    CES_REQUIRE_OK(srv._onLogic([&] { return srv.createAsset(uk, up, progId, pgm.buildBootBlock(), 30, 0); }));

    // The bytes that a run adds to the log of the accounts.
    const auto logged = [&](uint64_t payments, bool ends) {
      const fs::path log = pDir / "accounts" / "00000000000000000000.events";
      const auto before = fs::file_size(log);
      ces::Bytes input(dk.begin(), dk.end());
      ces::Buffer::putLE<uint64_t>(input, payments);
      ces::Buffer::putLE<uint64_t>(input, ends ? 1 : 0);
      BOOST_REQUIRE(srv._executeScheduledRunSync(
        up, progId, 1'000'000'000, std::numeric_limits<uint64_t>::max(), input));
      return fs::file_size(log) - before;
    };
    const auto one = logged(1, true);
    BOOST_CHECK_GT(one, 0u);
    BOOST_REQUIRE_EQUAL(srv._balanceOf(dk), 1'001);
    BOOST_CHECK_EQUAL(logged(100, true), one);
    BOOST_REQUIRE_EQUAL(srv._balanceOf(dk), 1'101);

    logged(100, false);
    BOOST_CHECK_EQUAL(srv._balanceOf(dk), 1'101);
    srv.stop();
  }
  boost::system::error_code ec;
  fs::remove_all(pDir, ec);
}

// A run for later pays its budget when it is queued. The schedule is only in memory,
// so a stop of the server gives the budget back.
BOOST_AUTO_TEST_CASE(AStopGivesTheBudgetOfAWaitingRunBack) {
  fs::path pDir = makeUniqueTempDir("ces_sched_stop");
  minx::Hash sPriv;
  sPriv.fill(0xEE);
  KeyPair user;
  const minx::Hash uk = user.getPublicKeyAsHash();
  const int64_t funds = 10'000'000'000, budget = 1'000'000'000;
  int64_t waiting = 0;
  {
    CesServer srv(makeTestConfig(pDir, sPriv, 0));
    BOOST_REQUIRE(srv.start(0) > 0);
    srv._brr(uk, funds);
    srv._drainLogic();
    CesRunAsset req;
    req.originId = uk;
    req.serverId = Account::getMapKey(srv._serverKeyPair().getPublicKeyAsHash());
    req.reqNonce = srv._nonceOf(uk) + 1;
    req.assetId = makeHash("LATER_PROG");
    req.budget = budget;
    req.time = ces::getMicrosSinceEpoch() + 3'600'000'000ULL;   // in one hour
    sendAndSettle(srv, req.toBytes(user));
    BOOST_REQUIRE_EQUAL(srv._scheduledRunCount(), 1u);
    waiting = balanceOf(srv, user);
    BOOST_CHECK_LT(waiting, funds - budget);   // the place has a price too
    srv.stop();
  }
  {
    CesServer srv(makeTestConfig(pDir, sPriv, 0));
    BOOST_REQUIRE(srv.start(0) > 0);
    BOOST_CHECK_EQUAL(balanceOf(srv, user), waiting + budget);
    srv.stop();
  }
  boost::system::error_code ec;
  fs::remove_all(pDir, ec);
}

// flush_value batches the credits of the accounts. The owner and the price of an
// asset, and an alias, are on the disk when the server confirms them, also when the
// change was free.
BOOST_AUTO_TEST_CASE(AFreeChangeSurvivesACrashWithALargeFlushValue) {
  fs::path pDir = makeUniqueTempDir("ces_free_change");
  minx::Hash sPriv;
  sPriv.fill(0xEE);
  KeyPair a, b;
  const minx::Hash ka = a.getPublicKeyAsHash();
  const HashPrefix pa = Account::getMapKey(ka);
  const HashPrefix pb = Account::getMapKey(b.getPublicKeyAsHash());
  const minx::Hash given = makeHash("FC_GIVEN"), unlisted = makeHash("FC_UNLISTED");
  uint32_t aliasId = 0;
  {
    CesServer srv(makeTestConfig(pDir, sPriv, /*flushVal=*/10000));
    BOOST_REQUIRE(srv.start(0) > 0);
    srv._brr(ka, 10'000'000'000);
    srv._drainLogic();
    for (const minx::Hash& k : {given, unlisted})
      CES_REQUIRE_OK(srv._onLogic([&] { return srv.createAsset(ka, pa, k, AssetData{}, 10, 0); }));
    CES_REQUIRE_OK(srv._onLogic([&] { return srv.updateAssetMeta(ka, unlisted, pa, /*price=*/7, 0); }));
    srv._drainLogic();

    CES_REQUIRE_OK(srv._onLogic([&] { return srv.giveAsset(ka, given, pb, 0, /*giveFee=*/0); }));
    CES_REQUIRE_OK(srv._onLogic([&] { return srv.updateAssetMeta(ka, unlisted, pa, /*price=*/0, 0, /*updateFee=*/0); }));
    CES_REQUIRE_OK(srv._onLogic([&] { return srv.setAlias(ka, 0, ALIAS_OFF_CONTENT, ces::Bytes(1, 'x'), 0, aliasId,
                                /*fee=*/0); }));
    srv._drainLogic();
  }   // crash
  {
    CesServer srv(makeTestConfig(pDir, sPriv, /*flushVal=*/10000));
    BOOST_REQUIRE(srv.start(0) > 0);
    srv._drainLogic();
    BOOST_CHECK(srv._adminQueryAsset(given).owner == pb);
    BOOST_CHECK_EQUAL(srv._adminQueryAsset(unlisted).price, 0u);
    ces::Alias cell;
    BOOST_CHECK(srv.queryAlias(aliasId, cell));
    BOOST_CHECK_EQUAL(srv._aliasIdOf(ka), aliasId);
    srv.stop();
  }
  boost::system::error_code ec;
  fs::remove_all(pDir, ec);
}

// The daily pass ends the name of a key with no credits, and another key takes it.
// When the snapshot of the pass failed, a crash does not bring the first one back.
BOOST_AUTO_TEST_CASE(ANameThatEndedStaysGoneAfterAFailedSnapshot) {
  fs::path pDir = makeUniqueTempDir("ces_name_ended");
  minx::Hash sPriv;
  sPriv.fill(0xEE);
  KeyPair first, second;
  const minx::Hash old = first.getPublicKeyAsHash(), next = second.getPublicKeyAsHash();
  const std::string word = "shop";
  const ces::Bytes name(word.begin(), word.end());
  {
    CesServer srv(makeTestConfig(pDir, sPriv, 0));
    BOOST_REQUIRE(srv.start(0) > 0);
    // Enough for the name, and not for the rent of a day.
    srv._brr(old, 2 * static_cast<int64_t>(BASE_FEE_ACCOUNT) + 1000);
    srv._brr(next, 1'000'000'000);
    srv._drainLogic();
    CES_REQUIRE_OK(srv._onLogic([&] { return srv.registerKeyName(old, name, 0); }));
    {
      FullDisk full;
      srv._runDailyMaintenance();
      srv._drainLogic();
    }
    CES_REQUIRE_OK(srv._onLogic([&] { return srv.registerKeyName(next, name, 0); }));
    srv._drainLogic();
  }   // crash
  {
    CesServer srv(makeTestConfig(pDir, sPriv, 0));
    BOOST_REQUIRE(srv.start(0) > 0);
    srv._drainLogic();
    KeyNameData held{};
    BOOST_CHECK(!srv.queryKeyName(old, held));
    minx::Hash holder{};
    BOOST_REQUIRE(srv.queryKeyNameByName(name, holder));
    BOOST_CHECK(holder == next);
    srv.stop();
  }
  boost::system::error_code ec;
  fs::remove_all(pDir, ec);
}

// tools/backup.sh copies the snapshot of each table that a server writes. A restore
// with no names lets a stranger take a name and its files.
BOOST_AUTO_TEST_CASE(TheBackupScriptCopiesEachTable) {
  fs::path pDir = makeUniqueTempDir("ces_backup");
  minx::Hash sPriv;
  sPriv.fill(0xEE);
  {
    CesServer srv(makeTestConfig(pDir, sPriv, 0));
    srv._save();
  }
  std::ifstream f(std::string(CES_SOURCE_DIR) + "/tools/backup.sh");
  const std::string script((std::istreambuf_iterator<char>(f)),
                           std::istreambuf_iterator<char>());
  const size_t at = script.find("for store in ");
  BOOST_REQUIRE(at != std::string::npos);
  // The list of the loop, with a space on both sides of each name.
  const std::string loop = script.substr(at, script.find(';', at) - at) + " ";

  int tables = 0;
  for (fs::recursive_directory_iterator it(pDir), end; it != end; ++it) {
    if (it->path().extension() != ".snapshot") continue;
    ++tables;
    const std::string table = it->path().parent_path().filename().string();
    BOOST_CHECK_MESSAGE(loop.find(" " + table + " ") != std::string::npos, table);
  }
  BOOST_CHECK_EQUAL(tables, 4);

  boost::system::error_code ec;
  fs::remove_all(pDir, ec);
}

BOOST_AUTO_TEST_SUITE_END()
