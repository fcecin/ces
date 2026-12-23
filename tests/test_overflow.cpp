// Hardens the L1 account/transfer surface against the int48 balance cap
// (BALANCE_MAX = 2^47-1, ~1.4M credits). Every value-movement op must REVERT
// rather than saturate when the destination would exceed the cap, so credits
// are never destroyed; creation/mint paths may saturate (nothing is destroyed,
// the tally tracks the real delta). Conservation (circulating credits) is
// asserted after each scenario. Fees are pinned to 0 so the arithmetic is
// exact.

#include "test_common.h"

#include <ces/account.h>
#include <ces/buffer.h>
#include <ces/protocol.h>
#include <ces/types.h>
#include <ces/util/vmprogram.h>

#include <limits>
#include <vector>

BOOST_AUTO_TEST_SUITE(LedgerOverflowTests)

namespace {

struct OverflowFixture {
  std::unique_ptr<CesServer> server;
  fs::path tempDir;
  uint16_t serverPort;

  OverflowFixture() {
    blog::init();
    tempDir = makeUniqueTempDir("ces_ovf");
    minx::Hash serverPriv;
    serverPriv.fill(0xEE);
    CesConfig cfg =
      makeTestConfig(tempDir, serverPriv, std::numeric_limits<uint64_t>::max());
    cfg.feeTx = 0;
    cfg.feeAccount = 0;
    cfg.feeQuery = 0;   // getFeeError() returns feeQuery
    cfg.feeAsset = 0;
    server = std::make_unique<CesServer>(cfg);
    serverPort = server->start(0);
    BOOST_REQUIRE(serverPort > 0);
  }

  ~OverflowFixture() {
    if (server) server->stop();
    boost::system::error_code ec;
    fs::remove_all(tempDir, ec);
  }

  void fund(const minx::Hash& k, int64_t amt) {
    server->_brr(k, amt);
    server->_drainLogic();
  }
  int64_t bal(const minx::Hash& k) { return server->_balanceOf(k); }
  int64_t circ() { return server->_getTotalCredits(); }

  uint8_t xfer(const minx::Hash& from, const minx::Hash& to, uint64_t amt,
               CesServer::TransferMode mode = CesServer::TransferMode::Open) {
    int64_t outBal = 0;
    uint8_t rc = server->_onLogic([&] { return server->transfer(from, to, amt, mode, 0, 0, outBal); });
    server->_drainLogic();
    return rc;
  }
};

}  // namespace

// ---- The guard predicate itself, at every boundary --------------------------

BOOST_AUTO_TEST_CASE(CreditWouldOverflowBoundaries) {
  using ces::creditWouldOverflow;
  const int64_t M = ces::BALANCE_MAX;
  BOOST_CHECK(!creditWouldOverflow(0, 0));
  BOOST_CHECK(!creditWouldOverflow(0, static_cast<uint64_t>(M)));
  BOOST_CHECK( creditWouldOverflow(0, static_cast<uint64_t>(M) + 1));
  BOOST_CHECK(!creditWouldOverflow(M, 0));
  BOOST_CHECK( creditWouldOverflow(M, 1));
  BOOST_CHECK(!creditWouldOverflow(M - 100, 100));
  BOOST_CHECK( creditWouldOverflow(M - 100, 101));
  BOOST_CHECK( creditWouldOverflow(1, static_cast<uint64_t>(M)));
  BOOST_CHECK(!creditWouldOverflow(1000, 5000));
  // Payment accounts (balance < 0) never take a plain credit.
  BOOST_CHECK(!creditWouldOverflow(-5, 1000));
  BOOST_CHECK(!creditWouldOverflow(-1, 999999999ull));
}

// ---- Transfer into an existing account near the cap -------------------------

BOOST_FIXTURE_TEST_CASE(TransferIntoCappedAccountReverts, OverflowFixture) {
  KeyPair rich, capped;
  fund(rich.getPublicKeyAsHash(), 5'000'000);
  fund(capped.getPublicKeyAsHash(), ces::BALANCE_MAX);
  const int64_t total = 5'000'000 + ces::BALANCE_MAX;
  BOOST_CHECK_EQUAL(circ(), total);

  uint8_t rc = xfer(rich.getPublicKeyAsHash(), capped.getPublicKeyAsHash(), 1);
  CES_CHECK_RC_EQ(rc, CES_ERROR_BALANCE_OVERFLOW);
  BOOST_CHECK_EQUAL(bal(capped.getPublicKeyAsHash()), ces::BALANCE_MAX);
  BOOST_CHECK_EQUAL(bal(rich.getPublicKeyAsHash()), 5'000'000);
  BOOST_CHECK_EQUAL(circ(), total);   // nothing moved, nothing destroyed
}

BOOST_FIXTURE_TEST_CASE(TransferBoundaryExactThenReject, OverflowFixture) {
  KeyPair a, b, c;
  fund(a.getPublicKeyAsHash(), 1000);
  fund(b.getPublicKeyAsHash(), ces::BALANCE_MAX - 1000);
  fund(c.getPublicKeyAsHash(), 1000);
  const int64_t total = 1000 + (ces::BALANCE_MAX - 1000) + 1000;

  // Exactly fill b to the cap.
  CES_CHECK_OK(xfer(a.getPublicKeyAsHash(), b.getPublicKeyAsHash(), 1000));
  BOOST_CHECK_EQUAL(bal(b.getPublicKeyAsHash()), ces::BALANCE_MAX);

  // One more credit into b reverts.
  uint8_t rc = xfer(c.getPublicKeyAsHash(), b.getPublicKeyAsHash(), 1);
  CES_CHECK_RC_EQ(rc, CES_ERROR_BALANCE_OVERFLOW);
  BOOST_CHECK_EQUAL(bal(b.getPublicKeyAsHash()), ces::BALANCE_MAX);
  BOOST_CHECK_EQUAL(circ(), total);
}

BOOST_FIXTURE_TEST_CASE(TransferOnePastCapReverts, OverflowFixture) {
  KeyPair a, b;
  fund(a.getPublicKeyAsHash(), 10'000);
  fund(b.getPublicKeyAsHash(), ces::BALANCE_MAX - 500);

  // 501 would overflow (only 500 headroom); 500 exactly fits.
  CES_CHECK_RC_EQ(xfer(a.getPublicKeyAsHash(), b.getPublicKeyAsHash(), 501),
                  CES_ERROR_BALANCE_OVERFLOW);
  CES_CHECK_OK(xfer(a.getPublicKeyAsHash(), b.getPublicKeyAsHash(), 500));
  BOOST_CHECK_EQUAL(bal(b.getPublicKeyAsHash()), ces::BALANCE_MAX);
}

// ---- Account creation at / past the cap -------------------------------------

BOOST_FIXTURE_TEST_CASE(CreateNewAccountAtExactCapThenReject, OverflowFixture) {
  KeyPair a, fresh, b;
  fund(a.getPublicKeyAsHash(), ces::BALANCE_MAX);
  fund(b.getPublicKeyAsHash(), 1000);

  // a sends its entire cap to a brand-new account -> created at exactly the cap.
  CES_CHECK_OK(xfer(a.getPublicKeyAsHash(), fresh.getPublicKeyAsHash(),
                    static_cast<uint64_t>(ces::BALANCE_MAX)));
  BOOST_CHECK_EQUAL(bal(fresh.getPublicKeyAsHash()), ces::BALANCE_MAX);

  // fresh is now capped -> any further credit reverts.
  CES_CHECK_RC_EQ(xfer(b.getPublicKeyAsHash(), fresh.getPublicKeyAsHash(), 1),
                  CES_ERROR_BALANCE_OVERFLOW);
}

BOOST_FIXTURE_TEST_CASE(AccountHoldsExactCap, OverflowFixture) {
  KeyPair a;
  fund(a.getPublicKeyAsHash(), ces::BALANCE_MAX);
  BOOST_CHECK_EQUAL(bal(a.getPublicKeyAsHash()), ces::BALANCE_MAX);
  BOOST_CHECK_EQUAL(circ(), ces::BALANCE_MAX);
}

// ---- Debits are unaffected by the cap ---------------------------------------

BOOST_FIXTURE_TEST_CASE(CappedAccountCanSend, OverflowFixture) {
  KeyPair a, b;
  fund(a.getPublicKeyAsHash(), ces::BALANCE_MAX);
  fund(b.getPublicKeyAsHash(), 1000);
  CES_CHECK_OK(xfer(a.getPublicKeyAsHash(), b.getPublicKeyAsHash(), 1'000'000));
  BOOST_CHECK_EQUAL(bal(a.getPublicKeyAsHash()), ces::BALANCE_MAX - 1'000'000);
  BOOST_CHECK_EQUAL(bal(b.getPublicKeyAsHash()), 1'001'000);
}

// ---- Degenerate transfers ---------------------------------------------------

BOOST_FIXTURE_TEST_CASE(SelfTransferConserves, OverflowFixture) {
  KeyPair a;
  fund(a.getPublicKeyAsHash(), 1'000'000);
  const int64_t total = circ();
  CES_CHECK_OK(xfer(a.getPublicKeyAsHash(), a.getPublicKeyAsHash(), 5000));
  BOOST_CHECK_EQUAL(bal(a.getPublicKeyAsHash()), 1'000'000);   // net zero
  BOOST_CHECK_EQUAL(circ(), total);
}

BOOST_FIXTURE_TEST_CASE(TransferZeroAmountConserves, OverflowFixture) {
  KeyPair a, b;
  fund(a.getPublicKeyAsHash(), 1'000'000);
  fund(b.getPublicKeyAsHash(), 1000);
  const int64_t total = circ();
  xfer(a.getPublicKeyAsHash(), b.getPublicKeyAsHash(), 0);
  BOOST_CHECK_EQUAL(bal(b.getPublicKeyAsHash()), 1000);
  BOOST_CHECK_EQUAL(circ(), total);
}

BOOST_FIXTURE_TEST_CASE(SafeVsOpenMode, OverflowFixture) {
  KeyPair a, missing, missing2;
  fund(a.getPublicKeyAsHash(), 1'000'000);

  CES_CHECK_RC_EQ(xfer(a.getPublicKeyAsHash(), missing.getPublicKeyAsHash(), 5000,
                       CesServer::TransferMode::Safe),
                  CES_ERROR_TARGET_NOT_FOUND);
  BOOST_CHECK(!server->_accountExists(missing.getPublicKeyAsHash()));

  CES_CHECK_OK(xfer(a.getPublicKeyAsHash(), missing2.getPublicKeyAsHash(), 5000,
                    CesServer::TransferMode::Open));
  BOOST_CHECK_EQUAL(bal(missing2.getPublicKeyAsHash()), 5000);
}

// ---- Payment accounts (negative-balance marker) -----------------------------

BOOST_FIXTURE_TEST_CASE(PaymentAccountLifecycle, OverflowFixture) {
  KeyPair creator, payAcc, payer;
  fund(creator.getPublicKeyAsHash(), 1'000'000);
  fund(payer.getPublicKeyAsHash(), 1'000'000);

  int64_t outBal = 0;
  uint8_t rc = server->_onLogic([&] { return server->transfer(creator.getPublicKeyAsHash(),
                                payAcc.getPublicKeyAsHash(), 5000,
                                CesServer::TransferMode::Payment, 3, 0, outBal); });
  server->_drainLogic();
  CES_CHECK_OK(rc);
  BOOST_CHECK_EQUAL(bal(payAcc.getPublicKeyAsHash()), -5000);   // negative marker

  // Wrong settle amount is rejected; the pending payment is untouched.
  CES_CHECK_RC_EQ(xfer(payer.getPublicKeyAsHash(), payAcc.getPublicKeyAsHash(), 4000),
                  CES_ERROR_WRONG_PAYMENT_AMOUNT);
  BOOST_CHECK_EQUAL(bal(payAcc.getPublicKeyAsHash()), -5000);

  // Exact settle flips it positive.
  CES_CHECK_OK(xfer(payer.getPublicKeyAsHash(), payAcc.getPublicKeyAsHash(), 5000));
  BOOST_CHECK_EQUAL(bal(payAcc.getPublicKeyAsHash()), 5000);
  BOOST_CHECK_EQUAL(bal(payer.getPublicKeyAsHash()), 995'000);
}

// ---- Creation-path (mint / admin credit) saturates without minting phantoms -

BOOST_FIXTURE_TEST_CASE(CreditSaturationNoPhantomCredits, OverflowFixture) {
  KeyPair a;
  fund(a.getPublicKeyAsHash(), ces::BALANCE_MAX);
  const int64_t before = circ();
  BOOST_CHECK_EQUAL(before, ces::BALANCE_MAX);

  // Credit onto an already-capped account (the mint/admin path saturates).
  server->_brr(a.getPublicKeyAsHash(), 1'000'000);
  server->_drainLogic();

  BOOST_CHECK_EQUAL(bal(a.getPublicKeyAsHash()), ces::BALANCE_MAX);  // capped
  BOOST_CHECK_EQUAL(circ(), before);   // nothing minted past the cap
}

// ---- Conservation is the invariant ------------------------------------------

BOOST_FIXTURE_TEST_CASE(ConservationUnderRandomChurn, OverflowFixture) {
  const int N = 8;
  std::vector<KeyPair> acc(N);
  int64_t total = 0;
  uint64_t rng = 0x9e3779b97f4a7c15ull;
  auto nx = [&] { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; return rng; };

  for (int i = 0; i < N; ++i) {
    int64_t amt = 100'000 + static_cast<int64_t>(nx() % 900'000);
    fund(acc[i].getPublicKeyAsHash(), amt);
    total += amt;
  }
  BOOST_CHECK_EQUAL(circ(), total);

  for (int k = 0; k < 400; ++k) {
    int s = static_cast<int>(nx() % N);
    int d = static_cast<int>(nx() % N);
    uint64_t amt = 1 + (nx() % 200'000);
    xfer(acc[s].getPublicKeyAsHash(), acc[d].getPublicKeyAsHash(), amt);
  }
  BOOST_CHECK_EQUAL(circ(), total);   // sum of balances is invariant
}

BOOST_FIXTURE_TEST_CASE(ConservationWithRepeatedOverflowReverts, OverflowFixture) {
  KeyPair capped, rich;
  fund(capped.getPublicKeyAsHash(), ces::BALANCE_MAX);
  fund(rich.getPublicKeyAsHash(), 5'000'000);
  const int64_t total = ces::BALANCE_MAX + 5'000'000;

  for (int k = 0; k < 50; ++k) {
    CES_CHECK_RC_EQ(xfer(rich.getPublicKeyAsHash(), capped.getPublicKeyAsHash(),
                         1 + static_cast<uint64_t>(k)),
                    CES_ERROR_BALANCE_OVERFLOW);
  }
  BOOST_CHECK_EQUAL(bal(capped.getPublicKeyAsHash()), ces::BALANCE_MAX);
  BOOST_CHECK_EQUAL(bal(rich.getPublicKeyAsHash()), 5'000'000);
  BOOST_CHECK_EQUAL(circ(), total);
}

// Every value-move path -- wire and VM (transfer/ownerTransfer/deposit/withdraw/
// buyAsset/crossTransfer) -- runs checkCredit (creditWouldOverflow) before any
// debit, so a move never saturate-burns. The VM buyAsset path is exercised by
// VmBuyAssetNearCapSellerNoBurn below; the wire paths by the handler tests.

// Mint/admin credit (_brr) saturates at the cap instead of feeding a
// >2^47 value into the int48 balance (which would wrap NEGATIVE).
BOOST_FIXTURE_TEST_CASE(BrrCredit_SaturatesAtCapNoWrap, OverflowFixture) {
  KeyPair a;
  fund(a.getPublicKeyAsHash(), ces::BALANCE_MAX - 100);
  server->_brr(a.getPublicKeyAsHash(), 1'000'000);   // way past the cap
  server->_drainLogic();
  BOOST_CHECK_EQUAL(bal(a.getPublicKeyAsHash()), ces::BALANCE_MAX);
  BOOST_CHECK(bal(a.getPublicKeyAsHash()) > 0);       // never wrapped negative
}

// A fresh account minted with a >2^47 amount is capped at BALANCE_MAX, not
// truncated by the int48 constructor.
BOOST_FIXTURE_TEST_CASE(BrrCredit_FreshAccountCapsNotTruncates, OverflowFixture) {
  KeyPair a;
  server->_brr(a.getPublicKeyAsHash(),
               static_cast<int64_t>(ces::BALANCE_MAX) + 500'000);
  server->_drainLogic();
  BOOST_CHECK_EQUAL(bal(a.getPublicKeyAsHash()), ces::BALANCE_MAX);
}

// A non-positive admin credit is a no-op (a negative amount must not convert to
// a huge unsigned credit and mint a max balance).
BOOST_FIXTURE_TEST_CASE(BrrCredit_NonPositiveIsNoop, OverflowFixture) {
  KeyPair a;
  server->_brr(a.getPublicKeyAsHash(), -1);
  server->_drainLogic();
  BOOST_CHECK(!server->_accountExists(a.getPublicKeyAsHash()));
  BOOST_CHECK_EQUAL(bal(a.getPublicKeyAsHash()), 0);
}

// A VM program that buys `assetId` for up to `maxPrice` (raw internal units).
static AssetData buildBuyProgram(const minx::Hash& assetId, uint64_t maxPrice) {
  VmProgram pgm;
  Region keyReg = pgm.allocHash();                     // 32-byte asset key
  pgm.writeBytesToIo(keyReg.cell, assetId.data(), 32);
  pgm.sysBuyAsset({keyReg, Imm(maxPrice)});
  pgm.term();
  return pgm.buildBootBlock();
}

// The VM-host buyAsset syscall must checkCredit the seller BEFORE debiting the
// buyer, so buying from a near-cap seller never destroys credit (mirrors the
// wire buyAsset). Pre-fix: the buyer was debited the full price while the
// seller's credit saturated at the cap, vanishing the difference.
BOOST_FIXTURE_TEST_CASE(VmBuyAssetNearCapSellerNoBurn, OverflowFixture) {
  KeyPair seller, buyer;
  const int64_t headroom = 1000;
  fund(seller.getPublicKeyAsHash(), ces::BALANCE_MAX - headroom);
  fund(buyer.getPublicKeyAsHash(),  ces::BALANCE_MAX);
  const HashPrefix sellerPfx = Account::getMapKey(seller.getPublicKeyAsHash());
  const HashPrefix buyerPfx  = Account::getMapKey(buyer.getPublicKeyAsHash());

  // Seller owns a for-sale asset priced far above the seller's headroom.
  minx::Hash assetId; assetId.fill(0xB7);
  AssetData content; content.fill(0);
  CES_REQUIRE_OK(server->_onLogic([&] { return server->createAsset(seller.getPublicKeyAsHash(), sellerPfx,
                                     assetId, content, /*days=*/100, 0); }));
  const uint32_t priceWhole = 500;
  CES_REQUIRE_OK(server->_onLogic([&] { return server->updateAssetMeta(seller.getPublicKeyAsHash(), assetId,
                                         sellerPfx, priceWhole, 0); }));

  // A program the buyer runs that buys the asset.
  minx::Hash progId; progId.fill(0xB8);
  const uint64_t maxPrice = static_cast<uint64_t>(priceWhole) * ces::PRICE_UNIT;
  CES_REQUIRE_OK(server->_onLogic([&] { return server->createAsset(buyer.getPublicKeyAsHash(), buyerPfx, progId,
                                     buildBuyProgram(assetId, maxPrice),
                                     /*days=*/100, 0); }));
  server->_drainLogic();

  server->_executeScheduledRunSync(buyerPfx, progId, 100'000'000,
                                   std::numeric_limits<uint64_t>::max(), {});
  server->_drainLogic();

  // Seller unchanged (no saturating credit); buyer keeps the price (only VM gas
  // spent). Pre-fix: seller == BALANCE_MAX, buyer down by the full price.
  BOOST_CHECK_EQUAL(bal(seller.getPublicKeyAsHash()), ces::BALANCE_MAX - headroom);
  BOOST_CHECK_GT(bal(buyer.getPublicKeyAsHash()),
                 ces::BALANCE_MAX - static_cast<int64_t>(maxPrice));
}

// The price that a program reads is in whole credits. The limit of SYS_BUY_ASSET is in
// raw units.
BOOST_FIXTURE_TEST_CASE(AProgramSeesAPriceInWholeCredits, OverflowFixture) {
  KeyPair seller, buyer;
  const minx::Hash sk = seller.getPublicKeyAsHash(), bk = buyer.getPublicKeyAsHash();
  const HashPrefix sellerPfx = Account::getMapKey(sk), buyerPfx = Account::getMapKey(bk);
  fund(sk, 100'000'000'000);
  fund(bk, 100'000'000'000);
  minx::Hash art, shop;
  art.fill(0xE1);
  shop.fill(0xE2);

  // Input: the key of the asset. Read the price, and buy with it times PRICE_UNIT.
  VmProgram p;
  const Region own = p.allocHashPrefix(), content = p.allocContent();
  p.sysReadAsset({.keyPtr = Imm(CESVM_IO_INPUT), .ownerOutCell = own, .contentOutCell = content});
  p.mulx(Ref(8), Imm(ces::PRICE_UNIT));
  p.sysBuyAsset({.keyPtr = Imm(CESVM_IO_INPUT), .maxPrice = Ref(CESVM_CELL_R)});
  p.term();
  server->_onLogic([&] {
    CES_REQUIRE_OK(server->createAsset(sk, sellerPfx, art, AssetData{}, /*days=*/5, 0));
    CES_REQUIRE_OK(server->updateAssetMeta(sk, art, sellerPfx, /*price=*/5, 0));
    CES_REQUIRE_OK(server->createAsset(bk, buyerPfx, shop, p.buildBootBlock(), /*days=*/5, 0));
  });
  const int64_t before = bal(sk);
  BOOST_REQUIRE(server->_executeScheduledRunSync(buyerPfx, shop, 10'000'000,
                                                 std::numeric_limits<uint64_t>::max(),
                                                 ces::Bytes(art.begin(), art.end())));
  server->_drainLogic();
  BOOST_CHECK_EQUAL(bal(sk), before + 5 * static_cast<int64_t>(ces::PRICE_UNIT));
}

// Without an account of the seller, nobody would get the price. So the buyer keeps
// the credits, on the wire and in a program.
BOOST_FIXTURE_TEST_CASE(APurchaseNeedsTheAccountOfTheSeller, OverflowFixture) {
  KeyPair seller, buyer;
  const minx::Hash sk = seller.getPublicKeyAsHash(), bk = buyer.getPublicKeyAsHash();
  const HashPrefix sellerPfx = Account::getMapKey(sk), buyerPfx = Account::getMapKey(bk);
  fund(sk, 1000);
  fund(bk, 1'000'000'000);
  minx::Hash aid, progId;
  aid.fill(0xC6);
  progId.fill(0xC7);
  CES_REQUIRE_OK(server->_onLogic([&] { return server->createAsset(sk, sellerPfx, aid, AssetData{}, /*days=*/10, 0); }));
  CES_REQUIRE_OK(server->_onLogic([&] { return server->updateAssetMeta(sk, aid, sellerPfx, /*price=*/1, 0); }));
  CES_REQUIRE_OK(server->_onLogic([&] { return server->createAsset(bk, buyerPfx, progId,
                                     buildBuyProgram(aid, ces::PRICE_UNIT), /*days=*/100, 0); }));
  server->_burn(sk, ces::BALANCE_MAX);   // the account of the seller ends
  server->_drainLogic();
  BOOST_REQUIRE(!server->_accountExists(sk));

  CES_CHECK_RC_EQ(server->_onLogic([&] { return server->buyAsset(bk, aid, ces::PRICE_UNIT, 0); }), CES_ERROR_TARGET_NOT_FOUND);
  BOOST_CHECK_EQUAL(bal(bk), 1'000'000'000);

  server->_executeScheduledRunSync(buyerPfx, progId, 10'000'000,
                                   std::numeric_limits<uint64_t>::max(), {});
  server->_drainLogic();
  BOOST_CHECK(server->_adminQueryAsset(aid).owner == sellerPfx);
  BOOST_CHECK_GE(bal(bk), 1'000'000'000 - 10'000'000);   // only gas
  BOOST_CHECK_EQUAL(circ(), bal(bk));

  // The seller has an account again, and the sale works.
  fund(sk, 1);
  CES_CHECK_OK(server->_onLogic([&] { return server->buyAsset(bk, aid, ces::PRICE_UNIT, 0); }));
  BOOST_CHECK_EQUAL(bal(sk), 1 + static_cast<int64_t>(ces::PRICE_UNIT));
}

// A transfer to a new account can move the accounts in the map. Its payer pays.
BOOST_FIXTURE_TEST_CASE(ATransferThatGrowsTheTable, OverflowFixture) {
  KeyPair payer;
  const minx::Hash k = payer.getPublicKeyAsHash();
  fund(k, 1'000'000'000);
  const int64_t all = circ();
  int64_t left = bal(k);
  uint32_t next = 0;
  const auto newKey = [&next] {
    minx::Hash h{};
    ces::Buffer::poke<uint32_t>(h.data() + 4, ++next);
    return h;
  };
  for (int i = 0; i < 3000; ++i) {
    CES_REQUIRE_OK(xfer(k, newKey(), 10));
    left -= 10;
    BOOST_REQUIRE_EQUAL(bal(k), left);
  }
  for (int i = 0; i < 800; ++i) {
    std::vector<BulkTransferItem> items;
    for (int j = 0; j < 10; ++j) items.push_back({newKey(), 10});
    int64_t out = 0;
    uint8_t done = 0;
    CES_REQUIRE_OK(server->_onLogic([&] { return server->bulkTransfer(k, items, 0, out, done); }));
    BOOST_REQUIRE_EQUAL(int(done), 10);
    left -= 100;
    BOOST_REQUIRE_EQUAL(out, left);
    BOOST_REQUIRE_EQUAL(bal(k), left);
  }
  BOOST_CHECK_EQUAL(circ(), all);
}

// A program that pays `amount` from its owner to `dest`.
static AssetData buildOwnerPaysProgram(const minx::Hash& dest, uint64_t amount) {
  VmProgram pgm;
  Region keyReg = pgm.allocHash();
  pgm.writeBytesToIo(keyReg.cell, dest.data(), 32);
  pgm.sysOwnerTransfer({keyReg, Imm(amount)});
  pgm.term();
  return pgm.buildBootBlock();
}

// A scheduled run takes its whole budget before it starts, and gives the rest
// back at its end. One with a budget that its caller cannot pay does not run. Its
// caller keeps its credits, and gets none.
BOOST_FIXTURE_TEST_CASE(ScheduledRunBudgetNobodyCanPay, OverflowFixture) {
  KeyPair owner, caller;
  fund(owner.getPublicKeyAsHash(), 1'000'000'000);
  fund(caller.getPublicKeyAsHash(), 1'000'000'000);
  const HashPrefix ownerPfx  = Account::getMapKey(owner.getPublicKeyAsHash());
  const HashPrefix callerPfx = Account::getMapKey(caller.getPublicKeyAsHash());
  minx::Hash progId; progId.fill(0xB9);
  CES_REQUIRE_OK(server->_onLogic([&] { return server->createAsset(owner.getPublicKeyAsHash(), ownerPfx, progId,
                                     buildOwnerPaysProgram(caller.getPublicKeyAsHash(), 1000),
                                     /*days=*/100, 0); }));
  server->_drainLogic();
  const uint64_t top = std::numeric_limits<int64_t>::max();
  const int64_t ownerBal = bal(owner.getPublicKeyAsHash()), callerBal = bal(caller.getPublicKeyAsHash());
  const int64_t circBefore = circ();
  for (uint64_t budget : {uint64_t(callerBal) + 1, uint64_t(ces::BALANCE_MAX) + 1, top, top + 1,
                          top + 2, 2 * top, 2 * top + 1}) {
    BOOST_TEST_CONTEXT(budget) {
      BOOST_CHECK(!server->_executeScheduledRunSync(
        callerPfx, progId, budget, std::numeric_limits<uint64_t>::max(), {}));
      BOOST_CHECK_EQUAL(bal(caller.getPublicKeyAsHash()), callerBal);
      BOOST_CHECK_EQUAL(bal(owner.getPublicKeyAsHash()), ownerBal);
      BOOST_CHECK_EQUAL(circ(), circBefore);
    }
  }
  BOOST_CHECK(server->_executeScheduledRunSync(
    callerPfx, progId, 10'000'000, std::numeric_limits<uint64_t>::max(), {}));
  BOOST_CHECK_EQUAL(bal(owner.getPublicKeyAsHash()), ownerBal - 1000);
}

// A program that calls SYS_DEPOSIT or SYS_WITHDRAW for `amount`, and does not look
// at the result.
static AssetData buildMoveProgram(bool deposit, uint64_t amount) {
  VmProgram pgm;
  pgm.hostv(deposit ? SYS_DEPOSIT : SYS_WITHDRAW, {Imm(amount)});
  pgm.term();
  return pgm.buildBootBlock();
}

// A program cannot pay an account that is gone, so it takes nothing from the
// other one. A budget that takes all credits of the caller does not end its account.
BOOST_FIXTURE_TEST_CASE(DepositAndWithdrawNeedBothAccounts, OverflowFixture) {
  KeyPair owner, caller, nobody;
  const minx::Hash callerKey = caller.getPublicKeyAsHash(), ownerKey = owner.getPublicKeyAsHash();
  fund(ownerKey, 1'000'000'000);
  fund(callerKey, 10'000'000);
  const HashPrefix callerPfx = Account::getMapKey(callerKey);
  minx::Hash withdrawId; withdrawId.fill(0xBA);
  CES_REQUIRE_OK(server->_onLogic([&] { return server->createAsset(ownerKey, Account::getMapKey(ownerKey), withdrawId,
                                     buildMoveProgram(false, 1000), /*days=*/100, 0); }));
  minx::Hash depositId; depositId.fill(0xBB);
  CES_REQUIRE_OK(server->_onLogic([&] { return server->createAsset(ownerKey, Account::getMapKey(nobody.getPublicKeyAsHash()), depositId,
                                     buildMoveProgram(true, 1000), /*days=*/100, 0); }));
  server->_drainLogic();
  const uint64_t noCap = std::numeric_limits<uint64_t>::max();

  // The owner of the program has no account.
  const int64_t ownerBal = bal(ownerKey);
  int64_t before = bal(callerKey);
  BOOST_CHECK(server->_executeScheduledRunSync(callerPfx, depositId, 1'000'000, noCap, {}));
  const int64_t gas = before - bal(callerKey);
  BOOST_CHECK(!server->_accountExists(nobody.getPublicKeyAsHash()));
  // The same run to an owner with an account costs 1000 more.
  minx::Hash paidId; paidId.fill(0xBC);
  CES_REQUIRE_OK(server->_onLogic([&] { return server->createAsset(ownerKey, Account::getMapKey(ownerKey), paidId,
                                     buildMoveProgram(true, 1000), /*days=*/100, 0); }));
  server->_drainLogic();
  before = bal(callerKey);
  BOOST_CHECK(server->_executeScheduledRunSync(callerPfx, paidId, 1'000'000, noCap, {}));
  BOOST_CHECK_EQUAL(before - bal(callerKey), gas + 1000);
  BOOST_CHECK_EQUAL(bal(ownerKey), ownerBal + 1000);

  // The budget is all that the caller has. Its account stays, so the owner pays it.
  before = bal(callerKey);
  BOOST_CHECK(server->_executeScheduledRunSync(callerPfx, withdrawId, uint64_t(before), noCap, {}));
  BOOST_CHECK_GT(bal(callerKey), before - 1'000'000);
  BOOST_CHECK_EQUAL(bal(ownerKey), ownerBal);
}

BOOST_FIXTURE_TEST_CASE(NetworkBillBeyondInt64NeverMints, OverflowFixture) {
  KeyPair payer;
  const minx::Hash k = payer.getPublicKeyAsHash();
  fund(k, 1000);
  const int64_t before = bal(k);
  const int64_t circBefore = circ();

  server->debitNetworkBill(Account::getMapKey(k), HashPrefix{}, std::numeric_limits<uint64_t>::max());
  server->_drainLogic();
  BOOST_TEST(bal(k) == before);
  BOOST_TEST(circ() == circBefore);

  server->debitNetworkBill(Account::getMapKey(k), HashPrefix{}, (uint64_t(1) << 63) + 5);
  server->_drainLogic();
  BOOST_TEST(bal(k) == before);
  BOOST_TEST(circ() == circBefore);
}

// A scheduled run whose program is gone at its time is skipped, and takes nothing.
BOOST_FIXTURE_TEST_CASE(ScheduledRunOfAProgramThatIsGone, OverflowFixture) {
  KeyPair caller;
  const minx::Hash k = caller.getPublicKeyAsHash();
  fund(k, 1'000'000'000);
  const int64_t before = bal(k), circBefore = circ();
  minx::Hash gone; gone.fill(0xBD);
  BOOST_CHECK(server->_executeScheduledRunSync(
    Account::getMapKey(k), gone, 100'000'000,
    std::numeric_limits<uint64_t>::max(), {}));
  BOOST_CHECK_EQUAL(bal(k), before);
  BOOST_CHECK_EQUAL(circ(), circBefore);
}

// A program pays three days of rent for an account that its transfer makes, as
// the wire does. A transfer that fails makes no account and pays no rent.
BOOST_AUTO_TEST_CASE(AProgramPaysForAnAccountThatItMakes) {
  fs::path dir = makeUniqueTempDir("ces_vm_open");
  minx::Hash priv;
  priv.fill(0xEE);
  CesConfig cfg = makeTestConfig(dir, priv, std::numeric_limits<uint64_t>::max());
  cfg.feeTx = cfg.feeQuery = cfg.feeAsset = 0;
  cfg.feeAccount = 50'000;
  {
    CesServer srv(cfg);
    BOOST_REQUIRE(srv.start(0) > 0);
    KeyPair payer;
    const minx::Hash pk = payer.getPublicKeyAsHash();
    srv._brr(pk, 1'000'000'000);
    srv._drainLogic();
    uint8_t n = 0;
    for (uint64_t sys : {static_cast<uint64_t>(SYS_TRANSFER),
                         static_cast<uint64_t>(SYS_OWNER_TRANSFER)}) {
      KeyPair fresh;
      const minx::Hash fk = fresh.getPublicKeyAsHash();
      // What the payer loses in one run that sends `amount` to the new key.
      auto cost = [&](uint64_t amount) {
        VmProgram pgm;
        Region key = pgm.allocHash();
        pgm.writeBytesToIo(key.cell, fk.data(), 32);
        pgm.hostv(sys, {key, Imm(amount)});   // goes on after a refusal
        pgm.term();
        minx::Hash progId;
        progId.fill(++n);
        CES_REQUIRE_OK(srv._onLogic([&] { return srv.createAsset(pk, Account::getMapKey(pk), progId,
                                       pgm.buildBootBlock(), /*days=*/100, 0); }));
        const int64_t before = srv._balanceOf(pk);
        srv._executeScheduledRunSync(Account::getMapKey(pk), progId, 10'000'000,
                                     std::numeric_limits<uint64_t>::max(), {});
        srv._drainLogic();
        return before - srv._balanceOf(pk);
      };
      const int64_t refused = cost(2'000'000'000);   // more than the payer has
      BOOST_CHECK(!srv._accountExists(fk));
      const int64_t opened = cost(1'000);
      BOOST_CHECK(srv._accountExists(fk));
      const int64_t again = cost(1'000);
      BOOST_CHECK_EQUAL(refused, again - 1'000);
      BOOST_CHECK_EQUAL(opened - again, 150'000);
    }
    srv.stop();
  }
  boost::system::error_code ec;
  fs::remove_all(dir, ec);
}

// A program makes no account past max_accounts, as a transfer on the wire.
BOOST_AUTO_TEST_CASE(AProgramMakesNoAccountPastTheCap) {
  fs::path dir = makeUniqueTempDir("ces_vm_cap");
  minx::Hash priv;
  priv.fill(0xEE);
  CesConfig cfg = makeTestConfig(dir, priv, std::numeric_limits<uint64_t>::max());
  cfg.minAcc = cfg.maxAcc = 2;   // the server's own account and the payer
  cfg.feeTx = cfg.feeQuery = cfg.feeAccount = cfg.feeAsset = 0;
  {
    CesServer srv(cfg);
    BOOST_REQUIRE(srv.start(0) > 0);
    KeyPair payer, fresh;
    const minx::Hash pk = payer.getPublicKeyAsHash(), fk = fresh.getPublicKeyAsHash();
    srv._brr(pk, 1'000'000'000);
    srv._drainLogic();
    BOOST_REQUIRE_EQUAL(srv._adminStats().accounts, 2u);
    minx::Hash progId;
    progId.fill(0xC5);
    CES_REQUIRE_OK(srv._onLogic([&] { return srv.createAsset(pk, Account::getMapKey(pk), progId,
                                   buildOwnerPaysProgram(fk, 10), /*days=*/100, 0); }));
    srv._executeScheduledRunSync(Account::getMapKey(pk), progId, 10'000'000,
                                 std::numeric_limits<uint64_t>::max(), {});
    srv._drainLogic();
    BOOST_CHECK(!srv._accountExists(fk));
    BOOST_CHECK_EQUAL(srv._adminStats().accounts, 2u);
    srv.stop();
  }
  boost::system::error_code ec;
  fs::remove_all(dir, ec);
}

// A payment account takes only its own amount from a program too, and the exact
// amount settles it.
BOOST_FIXTURE_TEST_CASE(AProgramSettlesAPaymentAccount, OverflowFixture) {
  KeyPair payer, shop, bill;
  const minx::Hash pk = payer.getPublicKeyAsHash(), sk = shop.getPublicKeyAsHash(),
                   bk = bill.getPublicKeyAsHash();
  fund(pk, 1'000'000'000);
  fund(sk, 1'000'000);
  CES_REQUIRE_OK(xfer(sk, bk, 5000, CesServer::TransferMode::Payment));
  BOOST_REQUIRE_EQUAL(bal(bk), -5000);
  const auto pay = [&](uint8_t id, uint64_t amount) {
    minx::Hash progId;
    progId.fill(id);
    CES_REQUIRE_OK(server->_onLogic([&] { return server->createAsset(pk, Account::getMapKey(pk), progId,
                                       buildOwnerPaysProgram(bk, amount), /*days=*/100, 0); }));
    server->_drainLogic();
    BOOST_CHECK(server->_executeScheduledRunSync(Account::getMapKey(pk), progId, 10'000'000,
                                                 std::numeric_limits<uint64_t>::max(), {}));
    BOOST_CHECK_EQUAL(circ(), bal(pk) + bal(sk) + std::max<int64_t>(0, bal(bk)));
  };
  pay(0xC1, 3000);
  BOOST_CHECK_EQUAL(bal(bk), -5000);
  pay(0xC2, 5000);
  BOOST_CHECK_EQUAL(bal(bk), 5000);
  BOOST_CHECK_EQUAL(server->_nonceOf(bk), 0u);
}

// The price of an asset does not pay a part of a bill of its seller.
BOOST_FIXTURE_TEST_CASE(ASaleDoesNotChangeAPaymentAccount, OverflowFixture) {
  KeyPair seller, buyer;
  const minx::Hash sk = seller.getPublicKeyAsHash(), bk = buyer.getPublicKeyAsHash();
  const HashPrefix sellerPfx = Account::getMapKey(sk);
  fund(sk, 1000);
  fund(bk, 1'000'000'000);
  minx::Hash aid;
  aid.fill(0xC3);
  CES_REQUIRE_OK(server->_onLogic([&] { return server->createAsset(sk, sellerPfx, aid, AssetData{}, /*days=*/10, 0); }));
  CES_REQUIRE_OK(server->_onLogic([&] { return server->updateAssetMeta(sk, aid, sellerPfx, /*price=*/1, 0); }));
  server->_burn(sk, ces::BALANCE_MAX);   // the account of the seller ends
  server->_drainLogic();
  CES_REQUIRE_OK(xfer(bk, sk, 5000, CesServer::TransferMode::Payment));
  const int64_t before = bal(bk);
  CES_CHECK_RC_EQ(server->_onLogic([&] { return server->buyAsset(bk, aid, ces::PRICE_UNIT, 0); }), CES_ERROR_WRONG_PAYMENT_AMOUNT);
  BOOST_CHECK_EQUAL(bal(sk), -5000);
  BOOST_CHECK_EQUAL(bal(bk), before);
  BOOST_CHECK_EQUAL(circ(), before);
}

// The ledger finds an account by 8 bytes of its key. A program that pays a key
// does not pay the account of another key with the same 8 bytes.
BOOST_FIXTURE_TEST_CASE(AProgramDoesNotPayAnotherKey, OverflowFixture) {
  KeyPair owner, paula;
  const minx::Hash ok = owner.getPublicKeyAsHash(), pk = paula.getPublicKeyAsHash();
  const HashPrefix ownerPfx = Account::getMapKey(ok);
  minx::Hash madeUp = pk;
  madeUp[31] ^= 0x01;                      // the same first 8 bytes
  fund(ok, 1'000'000'000);
  CES_REQUIRE_OK(xfer(ok, madeUp, 10));    // opens the account of the other key
  CES_CHECK_RC_EQ(xfer(ok, pk, 1000), CES_ERROR_WRONG_TARGET_ACCOUNT);

  const auto pay = [&](uint8_t id, const minx::Hash& dest) {
    minx::Hash progId;
    progId.fill(id);
    CES_REQUIRE_OK(server->_onLogic([&] { return server->createAsset(ok, ownerPfx, progId,
                                       buildOwnerPaysProgram(dest, 1000), /*days=*/100, 0); }));
    server->_drainLogic();
    BOOST_CHECK(server->_executeScheduledRunSync(ownerPfx, progId, 10'000'000,
                                                 std::numeric_limits<uint64_t>::max(), {}));
    server->_drainLogic();
  };
  pay(0xD1, pk);
  BOOST_CHECK_EQUAL(bal(madeUp), 10);

  // The 8 bytes with zeros for the rest still name the account.
  minx::Hash prefixOnly{};
  std::copy(pk.begin(), pk.begin() + 8, prefixOnly.begin());
  pay(0xD2, prefixOnly);
  BOOST_CHECK_EQUAL(bal(madeUp), 1010);
}

// A run for later whose budget is the whole balance gives the unused part back, as a
// run on the wire does. Nobody signs it, so the nonce stays.
BOOST_FIXTURE_TEST_CASE(ALaterRunGivesAWholeBalanceBudgetBack, OverflowFixture) {
  KeyPair author, caller;
  const minx::Hash ak = author.getPublicKeyAsHash(), k = caller.getPublicKeyAsHash();
  fund(ak, 1'000'000'000);
  fund(k, 10'000'000);
  VmProgram p;
  p.term();
  minx::Hash prog;
  prog.fill(0xBE);
  CES_REQUIRE_OK(server->_onLogic([&] { return server->createAsset(ak, Account::getMapKey(ak), prog,
                                     p.buildBootBlock(), /*days=*/5, 0); }));
  server->_drainLogic();
  BOOST_CHECK(server->_executeScheduledRunSync(
    Account::getMapKey(k), prog, 10'000'000,
    std::numeric_limits<uint64_t>::max(), {}));
  BOOST_CHECK_GT(bal(k), 9'000'000);
  BOOST_CHECK_EQUAL(server->_nonceOf(k), 0u);
}

BOOST_AUTO_TEST_SUITE_END()
