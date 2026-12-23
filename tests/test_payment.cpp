#include "test_common.h"

BOOST_FIXTURE_TEST_SUITE(PaymentTests, CesFixture)

BOOST_AUTO_TEST_CASE(Test04_PaymentAccountCreate) {
  LOGINFO << "TEST: Starting PaymentAccountCreate";
  KeyPair bill;
  while (Account::getMapKey(bill.getPublicKeyAsHash()) == getMyId()) {
    bill = KeyPair();
  }

  int64_t newBal;
  uint8_t rc = client->createPayment(bill.getPublicKeyAsHash(), 1000, 5, newBal);
  BOOST_REQUIRE_MESSAGE(rc == CES_OK, "Payment Create Failed RC: " << (int)rc);

  CesClient check(testServerEp(serverPort), false);
  check.start(0);
  check.connect();
  int64_t b = 0;
  uint32_t n = 0;
  check.queryAccount(Account::getMapKey(bill.getPublicKeyAsHash()), b, n);

  BOOST_CHECK_EQUAL(b, -1000);
  BOOST_CHECK_EQUAL(n, 6);
}

BOOST_AUTO_TEST_CASE(Test16_PaymentSettlement) {
  LOGINFO << "TEST: Starting PaymentSettlement (Invoice Logic)";
  KeyPair bill;
  // Ensure unique
  while (Account::getMapKey(bill.getPublicKeyAsHash()) == getMyId())
    bill = KeyPair();

  int64_t newBal;
  // 1. Create Bill: Balance -1000 (Invoice for 1000)
  uint8_t rc = client->createPayment(bill.getPublicKeyAsHash(), 1000, 5, newBal);
  CES_REQUIRE_OK(rc);

  // 2. Try to pay wrong amount (e.g. 500)
  rc = client->transfer(bill.getPublicKeyAsHash(), 500, newBal);
  CES_CHECK_RC_EQ(rc, CES_ERROR_WRONG_PAYMENT_AMOUNT);

  // 3. Pay exact amount (1000)
  rc = client->transfer(bill.getPublicKeyAsHash(), 1000, newBal);
  CES_CHECK_OK(rc);

  // Verify Bill is now active with +1000 balance
  CesClient check(testServerEp(serverPort), false);
  check.start(0);
  check.connect();
  int64_t b = 0;
  uint32_t n = 0;
  check.queryAccount(Account::getMapKey(bill.getPublicKeyAsHash()), b, n);

  BOOST_CHECK_EQUAL(b, 1000);
  BOOST_CHECK_EQUAL(n, 0);
}

// A signed op from the payee's own key against their unsettled payment account
// (balance < 0) must not delete it. validateSpend routes balance<0 to
// chargeError, which would compute b = neg - fee <= 0 and erase the account, so
// a signed self-query would silently destroy the pending obligation.
BOOST_AUTO_TEST_CASE(SignedOpOnUnsettledPaymentAccountDoesNotDeleteIt) {
  LOGINFO << "TEST: signed op on payment account must not delete it";
  KeyPair bill;
  while (Account::getMapKey(bill.getPublicKeyAsHash()) == getMyId())
    bill = KeyPair();

  int64_t newBal;
  uint8_t rc = client->createPayment(bill.getPublicKeyAsHash(), 1000, 5, newBal);
  CES_REQUIRE_OK(rc);

  // The payee signs a request with the key of the bill. CesClient signs none with
  // such a key, so the request goes in by hand.
  CesQueryAccount req;
  req.originId = bill.getPublicKeyAsHash();
  req.serverId = Account::getMapKey(server->_serverKeyPair().getPublicKeyAsHash());
  req.reqNonce = 7;   // the next one: the field has 6, the days
  req.queryId = Account::getMapKey(bill.getPublicKeyAsHash());
  server->incomingMessage(
    minx::SockAddr(boost::asio::ip::address_v6::loopback(), 40000),
    minx::MinxMessage{0, 0, 0, req.toBytes(bill)});
  server->_drainLogic();

  // The payment account must still exist, still unsettled (-1000, nonce 6).
  CesClient check(testServerEp(serverPort), false);
  check.start(0);
  check.connect();
  int64_t b = 0;
  uint32_t n = 0;
  check.queryAccount(Account::getMapKey(bill.getPublicKeyAsHash()), b, n);
  BOOST_CHECK_EQUAL(b, -1000);  // pre-fix: 0 (account was deleted)
  BOOST_CHECK_EQUAL(n, 6);      // pre-fix: 0
}

// A bill on the key of a person who mines does not take the work: a solution opens
// the account, as it does for a key with no account.
BOOST_AUTO_TEST_CASE(ASolutionOpensAnAccountThatHasABill) {
  KeyPair paula;
  const minx::Hash pk = paula.getPublicKeyAsHash();
  int64_t left = 0;
  CES_REQUIRE_OK(client->createPayment(pk, 1, 255, left));
  server->_drainLogic();
  BOOST_REQUIRE_EQUAL(server->_balanceOf(pk), -1);
  const int64_t total = server->_getTotalCredits();

  const minx::SockAddr addr(boost::asio::ip::address_v6::loopback(), 40000);
  const minx::MinxProveWork pow{0, 0, 0, pk, {}, 0, 0, {}, {}};
  const int64_t mint = (int64_t(1) << 19) * 1000;   // difficulty 20
  server->incomingProveWork(addr, pow, 20);
  server->_drainLogic();
  const int64_t opened = mint - static_cast<int64_t>(BASE_FEE_ACCOUNT);
  BOOST_CHECK_EQUAL(server->_balanceOf(pk), opened);
  BOOST_CHECK_EQUAL(server->_nonceOf(pk), 0u);
  BOOST_CHECK_EQUAL(server->_getTotalCredits(), total + opened);

  // The next solution is a normal credit.
  server->incomingProveWork(addr, pow, 20);
  server->_drainLogic();
  BOOST_CHECK_EQUAL(server->_balanceOf(pk), opened + mint);
}

// The creator of a bill pays the fees, and not the amount. The settlement moves the
// amount from the payer to the bill, and no credits vanish.
BOOST_AUTO_TEST_CASE(TheCreatorPaysOnlyTheFees) {
  KeyPair shop, bill, buyer;
  server->_brr(shop.getPublicKeyAsHash(), 100'000'000);
  server->_brr(buyer.getPublicKeyAsHash(), 1'000'000'000);
  server->_drainLogic();
  const int64_t before = server->_getTotalCredits();
  const int64_t fees = 7 * BASE_FEE_ACCOUNT + BASE_FEE_TRANSACTION;   // (2 + 5) days

  int64_t bal = 0;
  CES_REQUIRE_OK(server->_onLogic([&] { return server->transfer(shop.getPublicKeyAsHash(), bill.getPublicKeyAsHash(),
                                  500'000'000, CesServer::TransferMode::Payment, 5, 0, bal); }));
  server->_drainLogic();
  BOOST_CHECK_EQUAL(bal, 100'000'000 - fees);

  CES_REQUIRE_OK(server->_onLogic([&] { return server->transfer(buyer.getPublicKeyAsHash(), bill.getPublicKeyAsHash(),
                                  500'000'000, CesServer::TransferMode::Safe, 0, 0, bal); }));
  server->_drainLogic();
  BOOST_CHECK_EQUAL(server->_balanceOf(bill.getPublicKeyAsHash()), 500'000'000);
  BOOST_CHECK_EQUAL(server->_getTotalCredits(), before - fees - BASE_FEE_TRANSACTION);
}

BOOST_AUTO_TEST_SUITE_END()
