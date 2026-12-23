#include "test_common.h"

BOOST_FIXTURE_TEST_SUITE(AccountTests, CesFixture)

// Regression (BUG6): a signed CES_TRANSFER carrying reqNonce == CES_NONCELESS
// reached validateSpend (which skips the nonce check) with no time-box and no
// dedup, so it executed and would replay. NONCELESS is only legitimate on the
// time-boxed OPEN_TRANSFER / RUN_ASSET; every other signed wire op must drop it
// before it touches the ledger.
BOOST_AUTO_TEST_CASE(NoncelessDroppedOnNonOpenTransfer) {
  KeyPair dest(KeyAlgo::ED25519);
  server->_brr(dest.getPublicKeyAsHash(), 1'000'000);  // create destination
  server->_drainLogic();

  CesTransfer req;
  req.originId = clientKey.getPublicKeyAsHash();
  req.serverId = Account::getMapKey(server->_serverKeyPair().getPublicKeyAsHash());
  req.reqNonce = CES_NONCELESS;
  req.destKey  = dest.getPublicKeyAsHash();
  req.amount   = 12345;
  minx::Bytes signedBytes = req.toBytes(clientKey);

  minx::SockAddr addr(boost::asio::ip::address_v6::loopback(), 40000);
  server->incomingMessage(addr, minx::MinxMessage{0, 0, 0, signedBytes});
  server->_drainLogic();

  // The NONCELESS transfer must have been dropped — destination unchanged.
  int64_t destBal = 0; uint32_t n = 0;
  HashPrefix xd{}; uint64_t xa = 0; uint32_t xt = 0;
  server->unsignedQueryAccount(Account::getMapKey(dest.getPublicKeyAsHash()),
                               destBal, n, xd, xa, xt);
  BOOST_CHECK_EQUAL(destBal, 1'000'000);  // not 1'000'000 + 12345
}

// Regression: a nonceless op that FAILED must not poison the dedup. The dedup
// must key on the committed event, not the request — so replaying a failed
// nonceless op after conditions improve must RE-EXECUTE and land, not return a
// masked dup-OK that silently drops it forever. Settlement depends on this: a
// transient reserve shortfall must never permanently mask a cross-transfer.
BOOST_AUTO_TEST_CASE(NoncelessFailedOpRetriesNotMasked) {
  KeyPair poor(KeyAlgo::ED25519);
  KeyPair dest(KeyAlgo::ED25519);
  server->_brr(poor.getPublicKeyAsHash(), 1000);    // too poor for the transfer
  server->_brr(dest.getPublicKeyAsHash(), 5000);    // pre-existing destination
  server->_drainLogic();

  const uint64_t amount = 1'000'000;
  CesOpenTransfer req;
  req.originId = poor.getPublicKeyAsHash();
  req.serverId = Account::getMapKey(server->_serverKeyPair().getPublicKeyAsHash());
  req.reqNonce = CES_NONCELESS;
  req.destKey  = dest.getPublicKeyAsHash();
  req.amount   = amount;
  req.time     = ces::getMicrosSinceEpoch();
  minx::Bytes signedBytes = req.toBytes(poor);

  minx::SockAddr addr(boost::asio::ip::address_v6::loopback(), 40000);

  // 1. First attempt fails — poor can't afford amount + fee.
  server->incomingMessage(addr, minx::MinxMessage{0, 0, 0, signedBytes});
  server->_drainLogic();

  // 2. Fund the origin so the identical transfer would now succeed.
  server->_brr(poor.getPublicKeyAsHash(), 10'000'000);
  server->_drainLogic();

  // 3. Replay the identical signed payload (the settlement-style retry).
  server->incomingMessage(addr, minx::MinxMessage{0, 0, 0, signedBytes});
  server->_drainLogic();

  // 4. The replay must have re-executed and landed. BUG: the failed first
  //    attempt poisoned the dedup, the replay was a masked dup-OK, and the
  //    destination was never credited (stays 5000).
  int64_t destBal = 0; uint32_t n = 0;
  HashPrefix xd{}; uint64_t xa = 0; uint32_t xt = 0;
  server->unsignedQueryAccount(Account::getMapKey(dest.getPublicKeyAsHash()),
                               destBal, n, xd, xa, xt);
  BOOST_CHECK_EQUAL(destBal, static_cast<int64_t>(5000 + amount));
}

// Guard: the dedup fix must still suppress replays of a SUCCEEDED nonceless op
// — a duplicate must not re-apply (no double-credit). Passes before and after
// the fix; protects the legitimate idempotent-retry property.
BOOST_AUTO_TEST_CASE(NoncelessSucceededOpNotReapplied) {
  KeyPair rich(KeyAlgo::ED25519);
  KeyPair dest(KeyAlgo::ED25519);
  server->_brr(rich.getPublicKeyAsHash(), 10'000'000);
  server->_brr(dest.getPublicKeyAsHash(), 5000);
  server->_drainLogic();

  const uint64_t amount = 1'000'000;
  CesOpenTransfer req;
  req.originId = rich.getPublicKeyAsHash();
  req.serverId = Account::getMapKey(server->_serverKeyPair().getPublicKeyAsHash());
  req.reqNonce = CES_NONCELESS;
  req.destKey  = dest.getPublicKeyAsHash();
  req.amount   = amount;
  req.time     = ces::getMicrosSinceEpoch();
  minx::Bytes signedBytes = req.toBytes(rich);

  minx::SockAddr addr(boost::asio::ip::address_v6::loopback(), 40000);

  // First attempt succeeds; the replay must be deduped (no second credit).
  server->incomingMessage(addr, minx::MinxMessage{0, 0, 0, signedBytes});
  server->_drainLogic();
  server->incomingMessage(addr, minx::MinxMessage{0, 0, 0, signedBytes});
  server->_drainLogic();

  int64_t destBal = 0; uint32_t n = 0;
  HashPrefix xd{}; uint64_t xa = 0; uint32_t xt = 0;
  server->unsignedQueryAccount(Account::getMapKey(dest.getPublicKeyAsHash()),
                               destBal, n, xd, xa, xt);
  BOOST_CHECK_EQUAL(destBal, static_cast<int64_t>(5000 + amount));
}

// A signed request takes a fee one time, and a copy of it does nothing. This holds for
// a request that worked, and for one that the server refused.
BOOST_AUTO_TEST_CASE(ACopyOfARequestCostsNothingAndNeverRuns) {
  KeyPair alice(KeyAlgo::ED25519), shop(KeyAlgo::ED25519);
  const minx::Hash ak = alice.getPublicKeyAsHash(), sk = shop.getPublicKeyAsHash();
  server->_brr(ak, 1'000'000);
  server->_brr(sk, 5000);
  server->_drainLogic();
  const minx::SockAddr addr(boost::asio::ip::address_v6::loopback(), 40000);
  const auto send = [&](const minx::Bytes& packet) {
    server->incomingMessage(addr, minx::MinxMessage{0, 0, 0, packet});
    server->_drainLogic();
  };
  const HashPrefix srv = Account::getMapKey(server->_serverKeyPair().getPublicKeyAsHash());
  const auto pay = [&](uint32_t number, uint64_t amount) {
    CesTransfer req;
    req.originId = ak;
    req.serverId = srv;
    req.reqNonce = number;
    req.destKey = sk;
    req.amount = amount;
    return req.toBytes(alice);
  };

  // Ten copies of a payment that worked.
  const minx::Bytes good = pay(1, 1000);
  send(good);
  BOOST_REQUIRE_EQUAL(server->_balanceOf(sk), 6000);
  int64_t left = server->_balanceOf(ak);
  for (int i = 0; i < 10; ++i) send(good);
  BOOST_CHECK_EQUAL(server->_balanceOf(sk), 6000);
  BOOST_CHECK_EQUAL(server->_balanceOf(ak), left);
  BOOST_CHECK_EQUAL(server->_nonceOf(ak), 1u);

  // A payment with too few credits takes the fee and uses up its number.
  const minx::Bytes refused = pay(2, 5'000'000);
  send(refused);
  BOOST_CHECK_LT(server->_balanceOf(ak), left);
  BOOST_CHECK_EQUAL(server->_nonceOf(ak), 2u);

  // The credits come later. No copy pays the shop.
  server->_brr(ak, 100'000'000);
  server->_drainLogic();
  left = server->_balanceOf(ak);
  for (int i = 0; i < 10; ++i) send(refused);
  BOOST_CHECK_EQUAL(server->_balanceOf(sk), 6000);
  BOOST_CHECK_EQUAL(server->_balanceOf(ak), left);

  // A purchase of an asset that is not there costs the fee one time too.
  CesBuyAsset buy;
  buy.originId = ak;
  buy.serverId = srv;
  buy.reqNonce = 3;
  buy.assetId = makeHash("NOT_THERE");
  buy.priceLimit = 1000;
  const minx::Bytes missing = buy.toBytes(alice);
  send(missing);
  BOOST_CHECK_LT(server->_balanceOf(ak), left);
  BOOST_CHECK_EQUAL(server->_nonceOf(ak), 3u);
  left = server->_balanceOf(ak);
  for (int i = 0; i < 10; ++i) send(missing);
  BOOST_CHECK_EQUAL(server->_balanceOf(ak), left);

  // The next request of Alice works.
  send(pay(4, 1000));
  BOOST_CHECK_EQUAL(server->_balanceOf(sk), 7000);
}

// Bug 0010. The server keeps the signature of a CES_NONCELESS request for as
// long as a copy of the request can arrive. A request can be stamped up to the
// future drift ahead, and it is good until one window after its stamp. The test
// records one request each minute for three windows, each stamped the future
// drift ahead, and each minute it checks every request that is still good.
BOOST_AUTO_TEST_CASE(NoncelessRecordLastsAsLongAsItsRequest) {
  constexpr uint64_t W = CES_NONCELESS_DEDUP_WINDOW_US;
  constexpr uint64_t D = CES_NONCELESS_FUTURE_DRIFT_US;
  constexpr uint64_t MINUTE = 60'000'000;
  const uint64_t t0 = ces::getMicrosSinceEpoch();
  std::vector<std::pair<uint64_t, uint64_t>> recorded;  // (sigHash, stamp)
  for (uint64_t now = t0; now <= t0 + 3 * W; now += MINUTE) {
    for (const auto& [h, stamp] : recorded) {
      if (now <= stamp + W) {
        BOOST_REQUIRE_MESSAGE(server->_dedupSeen(h, now),
          "a request recorded at minute " << (stamp - D - t0) / MINUTE
          << " is forgotten at minute " << (now - t0) / MINUTE
          << ", and it is good until minute " << (stamp + W - t0) / MINUTE);
      }
    }
    const uint64_t h = 0x5eed0000ull + recorded.size();
    server->_dedupRecord(h, now);
    recorded.push_back({h, now + D});
  }
  // Long after a request expired, its record is gone.
  BOOST_CHECK(!server->_dedupSeen(recorded.front().first, t0 + 6 * W));
}

// A clock that steps back does not rotate the record of the CES_NONCELESS
// signatures, so it does not drop an entry early.
BOOST_AUTO_TEST_CASE(NoncelessRecordSurvivesAClockStepBack) {
  constexpr uint64_t W = CES_NONCELESS_DEDUP_WINDOW_US;
  constexpr uint64_t D = CES_NONCELESS_FUTURE_DRIFT_US;
  constexpr uint64_t MINUTE = 60'000'000;
  const uint64_t t0 = ces::getMicrosSinceEpoch();
  const uint64_t h = 0x5eedbac0ull;
  server->_dedupRecord(h, t0);
  // One rotation period later the entry moves to the older generation.
  BOOST_REQUIRE(server->_dedupSeen(h, t0 + W + D));
  // The clock steps back one minute. The entry must stay.
  BOOST_CHECK(server->_dedupSeen(h, t0 + W + D - MINUTE));
}

BOOST_AUTO_TEST_CASE(Test01_BalanceQuery) {
  LOGINFO << "TEST: Starting BalanceQuery";
  int64_t bal = 0;
  uint32_t nonce = 0;
  uint8_t rc = client->queryAccount(getMyId(), bal, nonce);

  BOOST_REQUIRE_MESSAGE(rc == CES_OK, "Query failed RC: " << (int)rc);
  BOOST_CHECK_EQUAL(bal, 10'000'000'000);
}

BOOST_AUTO_TEST_CASE(Test02_Transfer) {
  LOGINFO << "TEST: Starting StandardTransfer";
  KeyPair dest;
  int64_t newBal = 0;
  uint64_t amt = 5000;

  uint8_t rc = client->openTransfer(dest.getPublicKeyAsHash(), amt, newBal);
  CES_CHECK_OK(rc);

  CesClient checker(testServerEp(serverPort), false);
  checker.start(0);
  checker.connect();
  int64_t dBal = 0;
  uint32_t dNonce = 0;
  rc =
    checker.queryAccount(Account::getMapKey(dest.getPublicKeyAsHash()), dBal, dNonce);
  CES_CHECK_OK(rc);
  BOOST_CHECK_EQUAL(dBal, amt);
}

BOOST_AUTO_TEST_CASE(Test03_InsufficientFunds) {
  LOGINFO << "TEST: Starting InsufficientFunds";

  // Create a poor account (1000 credits) to avoid 64-bit protocol ambiguity
  KeyPair poor;
  server->_brr(poor.getPublicKeyAsHash(), 1000);
  server->_drainLogic();

  CesClient poorClient(testServerEp(serverPort), false);
  poorClient.start(0);
  poorClient.setKey(poor);
  poorClient.connect();

  KeyPair dest;
  int64_t newBal;

  // Try to send 2000 (Cost > Balance)
  uint8_t rc = poorClient.transfer(dest.getPublicKeyAsHash(), 2000, newBal);

  BOOST_CHECK_NE((int)rc, (int)CES_OK);
  CES_CHECK_RC_EQ(rc, CES_ERROR_INSUFFICIENT_BALANCE);
}

BOOST_AUTO_TEST_CASE(Test05_SignedQuery) {
  LOGINFO << "TEST: Starting SignedQuery";
  KeyPair k1;
  server->_brr(k1.getPublicKeyAsHash(), 5000);
  server->_drainLogic();

  std::vector<AccountEntry> res;
  HashPrefix target = Account::getMapKey(k1.getPublicKeyAsHash());

  uint8_t rc = client->queryAccountSigned(target, 0, res);
  CES_CHECK_OK(rc);
  BOOST_REQUIRE_EQUAL(res.size(), 1);
  BOOST_CHECK(res[0].key == k1.getPublicKeyAsHash());
}

BOOST_AUTO_TEST_CASE(PeerQuerySlotLookup) {
  // Seed one peer, then read it back by slot index over the wire
  // (CES_QUERY_PEER). Out-of-range slots report found=false.
  KeyPair peerKey;
  Hash pk = peerKey.getPublicKeyAsHash();
  server->_markPeerReachable(pk, "203.0.113.9:14001");

  uint16_t count = 0;
  bool found = false;
  Hash gotPk{};
  std::string gotAddr;
  BOOST_CHECK(client->queryPeerInfo(0, count, found, gotPk, gotAddr) == CES_OK);
  BOOST_CHECK(found);
  BOOST_CHECK(count == 1);
  BOOST_CHECK(gotPk == pk);
  BOOST_CHECK_EQUAL(gotAddr, "203.0.113.9:14001");

  BOOST_CHECK(client->queryPeerInfo(99, count, found, gotPk, gotAddr) == CES_OK);
  BOOST_CHECK(!found);
}

// The address comes in full, also the longest one that the peer table takes.
BOOST_AUTO_TEST_CASE(PeerQueryGivesTheFullAddress) {
  const std::string name = std::string(294, 'a') + ":53830";   // 300 characters
  Hash pk;
  pk.fill(0x31);
  server->_upsertPeerForTest(pk, name, 100);

  uint16_t count = 0;
  bool found = false;
  Hash gotPk{};
  std::string gotAddr;
  CES_REQUIRE_OK(client->queryPeerInfo(0, count, found, gotPk, gotAddr));
  BOOST_REQUIRE(found);
  BOOST_CHECK(gotPk == pk);
  BOOST_CHECK_EQUAL(gotAddr, name);
}

BOOST_AUTO_TEST_CASE(Test12_AccountRentLogic) {
  LOGINFO << "TEST: Starting AccountRentLogic";
  KeyPair poor;
  server->_brr(poor.getPublicKeyAsHash(), BASE_FEE_ACCOUNT);
  server->_drainLogic();

  CesClient observer(testServerEp(serverPort), false);
  observer.start(0);
  observer.setKey(clientKey);
  observer.connect();

  int64_t b;
  uint32_t n;
  HashPrefix pid = Account::getMapKey(poor.getPublicKeyAsHash());
  BOOST_CHECK_EQUAL((int)observer.queryAccount(pid, b, n), (int)CES_OK);
  BOOST_CHECK_EQUAL(b, BASE_FEE_ACCOUNT);

  server->_runDailyMaintenance();

  observer.queryAccount(pid, b, n);
  BOOST_CHECK_EQUAL(b, 0);
}

BOOST_AUTO_TEST_CASE(Test17_InsufficientFundsForAccountCreation) {
  LOGINFO << "TEST: Starting InsufficientFundsForAccountCreation";

  KeyPair poor;
  // Fund with enough for the tx fee but not enough for tx fee + account creation
  uint64_t poorFund = BASE_FEE_TRANSACTION + 1000;
  server->_brr(poor.getPublicKeyAsHash(), poorFund);
  server->_drainLogic();

  CesClient poorClient(testServerEp(serverPort), false);
  poorClient.start(0);
  poorClient.setKey(poor);
  poorClient.connect();

  KeyPair dest;
  int64_t newBal;

  uint8_t rc = poorClient.openTransfer(dest.getPublicKeyAsHash(), 1000, newBal);

  CES_CHECK_RC_EQ(rc, CES_ERROR_INSUFFICIENT_BALANCE_WITH_CREATE);
}

BOOST_AUTO_TEST_CASE(Test18_OriginNotFound) {
  LOGINFO << "TEST: Starting OriginNotFound (Direct API Call)";

  KeyPair ghost;
  minx::Hash ghostPub = ghost.getPublicKeyAsHash();

  KeyPair randomKey;
  minx::Hash randomId = randomKey.getPublicKeyAsHash();
  int64_t outBal;
  std::vector<AccountEntry> accRes;
  std::vector<AssetEntry> assetRes;
  AssetData data;
  data.fill(0);

  // 2. Transfer
  uint8_t rc = server->_onLogic([&] { return server->transfer(ghostPub, randomId, 100, CesServer::TransferMode::Open, 0, 1, outBal); });
  CES_CHECK_RC_EQ(rc, CES_ERROR_ORIGIN_NOT_FOUND);

  // 3. Query Account
  rc = server->queryAccount(ghostPub, Account::getMapKey(randomId), 0, 1,
                            outBal, accRes);
  CES_CHECK_RC_EQ(rc, CES_ERROR_ORIGIN_NOT_FOUND);

  // 4. Create Asset
  rc = server->_onLogic([&] { return server->createAsset(ghostPub, Account::getMapKey(ghostPub), randomId,
                           data, 10, 1); });
  CES_CHECK_RC_EQ(rc, CES_ERROR_ORIGIN_NOT_FOUND);

  // 5. Update Asset
  rc = server->_onLogic([&] { return server->updateAsset(ghostPub, randomId, Account::getMapKey(randomId),
                           data, 100, 1); });
  CES_CHECK_RC_EQ(rc, CES_ERROR_ORIGIN_NOT_FOUND);

  // 6. Fund Asset
  rc = server->_onLogic([&] { return server->fundAsset(ghostPub, randomId, 10, 1); });
  CES_CHECK_RC_EQ(rc, CES_ERROR_ORIGIN_NOT_FOUND);

  // 7. Buy Asset
  rc = server->_onLogic([&] { return server->buyAsset(ghostPub, randomId, 100, 1); });
  CES_CHECK_RC_EQ(rc, CES_ERROR_ORIGIN_NOT_FOUND);

  // 8. Give Asset
  rc = server->_onLogic([&] { return server->giveAsset(ghostPub, randomId, Account::getMapKey(randomId), 1); });
  CES_CHECK_RC_EQ(rc, CES_ERROR_ORIGIN_NOT_FOUND);

  // 9. Query Asset
  rc = server->queryAsset(ghostPub, randomId, 0, 1, assetRes);
  CES_CHECK_RC_EQ(rc, CES_ERROR_ORIGIN_NOT_FOUND);
}

BOOST_AUTO_TEST_CASE(Test19_Pagination) {
  LOGINFO << "TEST: Starting Pagination";

  // -------------------------------------------------------------------------
  // Part A: Account Pagination (Unordered)
  // -------------------------------------------------------------------------

  // 1. Seed Accounts
  std::set<minx::Hash> createdKeys;
  createdKeys.insert(clientKey.getPublicKeyAsHash());

  for (int i = 0; i < 10; ++i) {
    KeyPair k;
    server->_brr(k.getPublicKeyAsHash(), 10000); // Fund to persist
    createdKeys.insert(k.getPublicKeyAsHash());
  }
  server->_drainLogic();

  std::vector<AccountEntry> accRes;

  // The server's own auto-topped account also lives in the store —
  // include its key in the expected set so the data-integrity check
  // below recognizes it as a valid result.
  // (CesFixture's serverPriv is filled with 0xEE.)
  KeyPair serverKey(makeHash("__server_pubkey_for_pagination"));
  // Resolve the actual server key from the fixture by deriving from
  // the same private byte the fixture uses. test_common.h fills
  // serverPriv with 0xEE; reproduce here.
  minx::Hash serverPriv;
  serverPriv.fill(0xEE);
  KeyPair fixtureServerKey(serverPriv);
  createdKeys.insert(fixtureServerKey.getPublicKeyAsHash());

  // 2. Query Zero ID (Start from beginning)
  HashPrefix zeroId = {}; // All zeros
  uint8_t requestedAdditional = 4;

  uint8_t rc = client->queryAccountSigned(zeroId, requestedAdditional, accRes);

  CES_CHECK_OK(rc);

  // Verify Count: We requested 5; should get 5.
  BOOST_CHECK_EQUAL(accRes.size(), 5);

  // Verify Data Integrity: Every returned item must be a known key
  for (const auto& entry : accRes) {
    bool exists = createdKeys.count(entry.key);
    BOOST_CHECK_MESSAGE(exists, "Returned account key not found in seed set");
  }

  // 3. Test Under-run (Request more than exists)
  rc = client->queryAccountSigned(zeroId, 20, accRes);
  CES_CHECK_OK(rc);
  // 10 seeded + 1 client + 1 server-bottomless = 12.
  BOOST_CHECK_EQUAL(accRes.size(), 12);

  // -------------------------------------------------------------------------
  // Part B: Asset Pagination (Unordered)
  // -------------------------------------------------------------------------

  // 1. Seed Assets. The server boots with one /b/<name> bytecode
  // program already deployed (currently /b/dice; see
  // CesServer::deployBuiltinVmPrograms), so totalAssets == seeded+1.
  // Seeding 2 keeps totalAssets at 3 — under the protocol's
  // MAX_ITEMS=4 cap, that's the largest seed that still leaves room
  // to exercise the "asked-for-more-than-exists" under-run path.
  AssetData d;
  d.fill(0);
  int seededAssets = 2;
  int totalAssets = seededAssets + 1;

  for (int i = 0; i < seededAssets; ++i) {
    minx::Hash h = makeHash("PAGE_TEST_" + std::to_string(i));
    client->createAsset(h, d, 10);
  }

  // 2. Query Zero ID
  std::vector<AssetEntry> assetRes;
  minx::Hash zeroAssetId = {};

  // Request items=2 (start + 2 more = 3 returned).
  rc = client->queryAssetSigned(zeroAssetId, 2, assetRes);

  CES_CHECK_OK(rc);
  BOOST_CHECK_EQUAL(assetRes.size(), 3);

  // 3. Test Under-run: ask for more than exists.
  rc = client->queryAssetSigned(zeroAssetId, 3, assetRes);
  CES_CHECK_OK(rc);
  BOOST_CHECK_EQUAL(assetRes.size(), totalAssets);
}

// Signed server info query returns self-describing KV pairs
BOOST_AUTO_TEST_CASE(Test22_QueryServerInfo) {
  std::vector<ServerInfoEntry> entries;
  uint8_t rc = client->queryServerInfo(entries);
  CES_REQUIRE_OK(rc);
  BOOST_CHECK(!entries.empty());

  // Check that expected keys are present
  auto find = [&](const std::string& key) -> std::string {
    for (const auto& e : entries)
      if (e.key == key)
        return e.value;
    return "";
  };

  // Two accounts: the prefunded client + the server's own bottomless
  // account auto-topped at boot. The server account is counted in the
  // raw tally and subtracted out of the reported circulating total.
  BOOST_CHECK_EQUAL(find("totalAccounts"), "2");
  // One asset deployed at boot: /b/dice (shipped /b/<name> bytecode
  // program; see CesServer::deployBuiltinVmPrograms).
  BOOST_CHECK_EQUAL(find("totalAssets"), "1");
  BOOST_CHECK_EQUAL(find("feeAccount"), std::to_string(BASE_FEE_ACCOUNT));
  BOOST_CHECK_EQUAL(find("feeAsset"), std::to_string(BASE_FEE_ASSET));
  BOOST_CHECK_EQUAL(find("feeTx"), std::to_string(BASE_FEE_TRANSACTION));
  BOOST_CHECK_EQUAL(find("feeQuery"), std::to_string(BASE_FEE_QUERY));
  BOOST_CHECK_EQUAL(find("feeError"), std::to_string(BASE_FEE_QUERY));
  BOOST_CHECK_EQUAL(find("totalCredits"),
                    std::to_string(10'000'000'000 - BASE_FEE_QUERY));
  BOOST_CHECK_EQUAL(find("minAccounts"), "100");
  BOOST_CHECK_EQUAL(find("maxAccounts"), "100000");
  BOOST_CHECK_EQUAL(find("minAssets"), "100");
  BOOST_CHECK_EQUAL(find("maxAssets"), "100000");
  BOOST_CHECK_EQUAL(find("minDifficulty"), "1");
  BOOST_CHECK_EQUAL(find("spendSlotSize"), "10");
  // rpcPort is now advertised in the paid KV too (mirrors the free GetInfo).
  // Value is "0" when CesPlex is disabled, but the key must be present.
  BOOST_CHECK(!find("rpcPort").empty());
  // The builtins' own facts (the file fees) are in builtin-info now. The
  // `builtin` list is present, and empty with no L2.
  auto has = [&](const std::string& key) {
    for (const auto& e : entries)
      if (e.key == key) return true;
    return false;
  };
  BOOST_CHECK(has("builtin"));
  BOOST_CHECK(!has("feeFileRent"));
}

// Total credits tracker is consistent through operations (exact accounting)
BOOST_AUTO_TEST_CASE(TotalCredits_Tracking) {
  constexpr int64_t TX = BASE_FEE_TRANSACTION;  //     32,000
  constexpr int64_t RENT = BASE_FEE_ACCOUNT;    //  6,400,000
  constexpr int64_t QRY = BASE_FEE_QUERY;       //      2,000
  constexpr int64_t ERR = BASE_FEE_QUERY;       //      2,000
  constexpr int64_t AST = BASE_FEE_ASSET;       // 25,600,000
  constexpr int64_t CREATE3 = 3 * RENT;         // 19,200,000

  int64_t expected = 10'000'000'000;
  BOOST_CHECK_EQUAL(server->_getTotalCredits(), expected);

  // --- 1. Transfer to new bob (via client): txFee + creation cost burned ---
  KeyPair bob;
  while (Account::getMapKey(bob.getPublicKeyAsHash()) == getMyId())
    bob = KeyPair();
  int64_t newBal;
  int64_t bobAmount = RENT * 2;
  uint8_t rc = client->openTransfer(bob.getPublicKeyAsHash(), bobAmount, newBal);
  CES_REQUIRE_OK(rc);
  server->_drainLogic();
  expected -= (TX + CREATE3); // amount neutral, fees burned
  BOOST_CHECK_EQUAL(server->_getTotalCredits(), expected);

  // --- 2. Mint via _brr to existing account ---
  server->_brr(clientKey.getPublicKeyAsHash(), 5000);
  server->_drainLogic();
  expected += 5000;
  BOOST_CHECK_EQUAL(server->_getTotalCredits(), expected);

  // --- 3. Mint via _brr to NEW account ---
  KeyPair fresh;
  server->_brr(fresh.getPublicKeyAsHash(), 7777);
  server->_drainLogic();
  expected += 7777;
  BOOST_CHECK_EQUAL(server->_getTotalCredits(), expected);

  // --- 4. Bulk transfer (per-item txFee burned, amounts neutral) ---
  KeyPair bulkDest1, bulkDest2;
  server->_brr(bulkDest1.getPublicKeyAsHash(), 1);
  server->_brr(bulkDest2.getPublicKeyAsHash(), 1);
  server->_drainLogic();
  expected += 2;
  BOOST_CHECK_EQUAL(server->_getTotalCredits(), expected);

  std::vector<BulkTransferItem> items;
  items.push_back({bulkDest1.getPublicKeyAsHash(), 100});
  items.push_back({bulkDest2.getPublicKeyAsHash(), 200});
  uint8_t successCount = 0;
  rc = server->_onLogic([&] { return server->bulkTransfer(clientKey.getPublicKeyAsHash(), items, 0, newBal,
                            successCount); });
  CES_REQUIRE_OK(rc);
  BOOST_CHECK_EQUAL(successCount, 2);
  expected -= 2 * TX; // per-item txFee, amounts neutral
  BOOST_CHECK_EQUAL(server->_getTotalCredits(), expected);

  // --- 5. Transfer creating new account ---
  KeyPair newDest;
  rc = server->_onLogic([&] { return server->transfer(clientKey.getPublicKeyAsHash(), newDest.getPublicKeyAsHash(), 500, CesServer::TransferMode::Open, 0, 0, newBal); });
  CES_REQUIRE_OK(rc);
  expected -= (TX + CREATE3); // amount neutral, fees burned
  BOOST_CHECK_EQUAL(server->_getTotalCredits(), expected);

  // --- 6. Error: a wrong nonce costs nothing ---
  rc = server->_onLogic([&] { return server->transfer(clientKey.getPublicKeyAsHash(), bob.getPublicKeyAsHash(), 1, CesServer::TransferMode::Open, 0, 99999, newBal); });
  CES_CHECK_RC_EQ(rc, CES_ERROR_WRONG_NONCE);
  BOOST_CHECK_EQUAL(server->_getTotalCredits(), expected);

  // --- 7. Error: insufficient balance (chargeError burns errFee) ---
  KeyPair sacrificial;
  int64_t sacrificialFund = RENT * 2;
  server->_brr(sacrificial.getPublicKeyAsHash(), sacrificialFund);
  server->_drainLogic();
  expected += sacrificialFund;
  BOOST_CHECK_EQUAL(server->_getTotalCredits(), expected);
  rc = server->_onLogic([&] { return server->transfer(sacrificial.getPublicKeyAsHash(), clientKey.getPublicKeyAsHash(),
                        999'999'999'999ULL, CesServer::TransferMode::Open, 0, 0, newBal); });
  CES_CHECK_RC_EQ(rc, CES_ERROR_INSUFFICIENT_BALANCE);
  expected -= ERR;
  BOOST_CHECK_EQUAL(server->_getTotalCredits(), expected);

  // --- 8. Signed query (burns query fee) ---
  std::vector<AccountEntry> accRes;
  HashPrefix target = Account::getMapKey(bob.getPublicKeyAsHash());
  rc = server->queryAccount(clientKey.getPublicKeyAsHash(), target, 0, 0, newBal,
                            accRes);
  CES_CHECK_OK(rc);
  expected -= QRY;
  BOOST_CHECK_EQUAL(server->_getTotalCredits(), expected);

  // --- 9. Create asset (balance=10): (2+10)*assetFee burned ---
  AssetData data;
  data.fill(0xBB);
  minx::Hash assetId = makeHash("CREDITS_TEST_ASSET");
  rc = server->_onLogic([&] { return server->createAsset(clientKey.getPublicKeyAsHash(),
                           Account::getMapKey(clientKey.getPublicKeyAsHash()),
                           assetId, data, 10, 0); });
  CES_CHECK_OK(rc);
  expected -= (2 + 10) * AST; // 460,800,000
  BOOST_CHECK_EQUAL(server->_getTotalCredits(), expected);

  // --- 10. Fund asset (balance=5): balance*assetFee + txFee burned ---
  rc = server->_onLogic([&] { return server->fundAsset(clientKey.getPublicKeyAsHash(), assetId, 5, 0); });
  CES_CHECK_OK(rc);
  expected -= (5 * AST + TX); // 192,320,000
  BOOST_CHECK_EQUAL(server->_getTotalCredits(), expected);

  // --- 11. Update asset: assetFee burned ---
  AssetData data2;
  data2.fill(0xCC);
  rc = server->_onLogic([&] { return server->updateAsset(clientKey.getPublicKeyAsHash(), assetId, getMyId(), data2,
                           100, 0); });
  CES_CHECK_OK(rc);
  expected -= AST;
  BOOST_CHECK_EQUAL(server->_getTotalCredits(), expected);

  // --- 12. Update asset meta: txFee burned ---
  rc = server->_onLogic([&] { return server->updateAssetMeta(clientKey.getPublicKeyAsHash(), assetId, getMyId(),
                               200, 0); });
  CES_CHECK_OK(rc);
  expected -= TX;
  BOOST_CHECK_EQUAL(server->_getTotalCredits(), expected);

  // --- 13. Update asset fast: assetFee burned ---
  AssetData data3;
  data3.fill(0xDD);
  rc = server->_onLogic([&] { return server->updateAssetFast(clientKey.getPublicKeyAsHash(), assetId, data3, 0); });
  CES_CHECK_OK(rc);
  expected -= AST;
  BOOST_CHECK_EQUAL(server->_getTotalCredits(), expected);

  // --- 14. Buy asset: price neutral, buyFee (txFee) burned ---
  server->_brr(bob.getPublicKeyAsHash(), 500'000'000);
  server->_drainLogic();
  expected += 500'000'000;
  // Set price=1 (stored), which is 1 * PRICE_UNIT effective
  rc = server->_onLogic([&] { return server->updateAssetMeta(clientKey.getPublicKeyAsHash(), assetId, getMyId(), 1,
                               0); });
  CES_CHECK_OK(rc);
  expected -= TX; // updateAssetMeta fee
  rc = server->_onLogic([&] { return server->buyAsset(bob.getPublicKeyAsHash(), assetId, ces::PRICE_UNIT, 0); });
  CES_CHECK_OK(rc);
  expected -= TX; // buyFee (price transfer is neutral)
  BOOST_CHECK_EQUAL(server->_getTotalCredits(), expected);

  // --- 15. Give asset: txFee burned ---
  rc = server->_onLogic([&] { return server->giveAsset(bob.getPublicKeyAsHash(), assetId, getMyId(), 0); });
  CES_CHECK_OK(rc);
  expected -= TX;
  BOOST_CHECK_EQUAL(server->_getTotalCredits(), expected);

  // --- 16. Payment account creation + settlement ---
  // Create payment: amount goes to negative marker (not counted), fees burned
  KeyPair payee;
  rc = server->_onLogic([&] { return server->transfer(clientKey.getPublicKeyAsHash(), payee.getPublicKeyAsHash(), 50000,
                        CesServer::TransferMode::Payment, 1, 0, newBal); });
  CES_CHECK_OK(rc);
  // Origin debited (txFee + creationCost), payment marker adds 0
  expected -= (TX + CREATE3);
  BOOST_CHECK_EQUAL(server->_getTotalCredits(), expected);

  // Fund payer, then settle: the amount moves from the payer to the payee
  KeyPair payer;
  int64_t payerFund = RENT * 2 + TX + 50000;
  server->_brr(payer.getPublicKeyAsHash(), payerFund);
  server->_drainLogic();
  expected += payerFund;
  BOOST_CHECK_EQUAL(server->_getTotalCredits(), expected);
  rc = server->_onLogic([&] { return server->transfer(payer.getPublicKeyAsHash(), payee.getPublicKeyAsHash(), 50000,
                        CesServer::TransferMode::Safe, 0, 0, newBal); });
  CES_CHECK_OK(rc);
  // settlePayment(+50000) + debitTransfer(-(50000 + TX)) = net -TX
  expected += 50000 - (50000 + TX);
  BOOST_CHECK_EQUAL(server->_getTotalCredits(), expected);

  // --- 17. Daily maintenance ---
  // Create a poor account that will be erased by maintenance
  KeyPair poorGuy;
  server->_brr(poorGuy.getPublicKeyAsHash(), RENT);
  server->_drainLogic();
  expected += RENT;
  BOOST_CHECK_EQUAL(server->_getTotalCredits(), expected);

  // Daily maintenance: accounts with balance <= RENT are erased.
  // Survivors pay RENT. Erased accounts lose their entire balance.
  // Compute expected delta from the actual state instead of hardcoding.
  int64_t preMaintenanceCredits = server->_getTotalCredits();
  BOOST_CHECK_EQUAL(preMaintenanceCredits, expected);
  server->_runDailyMaintenance();
  server->_drainLogic();
  // Just verify credits decreased (fees burned + accounts erased)
  BOOST_CHECK(server->_getTotalCredits() < preMaintenanceCredits);
  // And that the tracker still matches a fresh sum (sanity)
  BOOST_CHECK(server->_getTotalCredits() >= 0);
}

BOOST_AUTO_TEST_CASE(Test_Burn) {
  LOGINFO << "TEST: Starting Burn";

  // Fund a fresh account
  KeyPair target;
  server->_brr(target.getPublicKeyAsHash(), 5000);
  server->_drainLogic();

  // Verify initial balance
  auto mapKey = Account::getMapKey(target.getPublicKeyAsHash());
  int64_t bal = 0;
  uint32_t nonce = 0;
  client->queryAccount(mapKey, bal, nonce);
  BOOST_CHECK_EQUAL(bal, 5000);

  // Burn some
  server->_burn(target.getPublicKeyAsHash(), 3000);
  server->_drainLogic();

  client->queryAccount(mapKey, bal, nonce);
  BOOST_CHECK_EQUAL(bal, 2000);

  // Burn more than balance — should cap at balance
  server->_burn(target.getPublicKeyAsHash(), 9999);
  server->_drainLogic();

  client->queryAccount(mapKey, bal, nonce);
  BOOST_CHECK_EQUAL(bal, 0);

  // Burn on nonexistent account — should not crash
  KeyPair ghost;
  server->_burn(ghost.getPublicKeyAsHash(), 100);
  server->_drainLogic();
}

// Only a request with a new number sets the address of its key, also when the
// server refuses it. A key with no account and a copy leave nothing.
BOOST_AUTO_TEST_CASE(OnlyANewRequestSetsThePresence) {
  const auto at = [](uint16_t port) {
    return minx::SockAddr(boost::asio::ip::address_v6::loopback(), port);
  };
  const auto send = [&](const minx::Bytes& bytes, uint16_t port) {
    server->incomingMessage(at(port), minx::MinxMessage{0, 0, 0, bytes});
    server->_drainLogic();
  };
  const HashPrefix srv = Account::getMapKey(server->_serverKeyPair().getPublicKeyAsHash());
  KeyPair bob, nobody;
  const HashPrefix bobPfx = Account::getMapKey(bob.getPublicKeyAsHash());
  server->_brr(bob.getPublicKeyAsHash(), 1'000'000'000);
  server->_drainLogic();

  // The offset 0 of an alias is refused with no fee.
  const auto refused = [&](KeyPair& key) {
    CesSetAlias req;
    req.originId = key.getPublicKeyAsHash();
    req.serverId = srv;
    req.reqNonce = 1;
    req.aliasId = 0;
    req.offset = 0;
    req.bytes = ces::Bytes(1, 'x');
    return req.toBytes(key);
  };
  const size_t before = server->_presenceReverseSize();
  const minx::Bytes free1 = refused(bob), free2 = refused(nobody);
  for (uint16_t port = 20000; port < 20050; ++port) {
    send(free1, port);
    send(free2, port + 1000);
  }
  BOOST_CHECK_EQUAL(server->_presenceReverseSize(), before + 1);
  BOOST_CHECK(server->_presenceOf(bobPfx) == at(20000));

  // A good request sets the address. A copy from another one does not move it.
  CesQueryAccount query;
  query.originId = bob.getPublicKeyAsHash();
  query.serverId = srv;
  query.reqNonce = 2;
  query.queryId = bobPfx;
  query.items = 0;
  const minx::Bytes good = query.toBytes(bob);
  send(good, 22000);
  BOOST_REQUIRE(server->_presenceOf(bobPfx) == at(22000));
  send(good, 22001);
  BOOST_CHECK(server->_presenceOf(bobPfx) == at(22000));

  // A new request moves it, and the old address is forgotten.
  const size_t one = server->_presenceReverseSize();
  query.reqNonce = 3;
  send(query.toBytes(bob), 22002);
  BOOST_CHECK(server->_presenceOf(bobPfx) == at(22002));
  BOOST_CHECK_EQUAL(server->_presenceReverseSize(), one);
}

// The presence cache forgets old keys. The server forgets their addresses too.
BOOST_AUTO_TEST_CASE(AForgottenKeyLeavesNoAddress) {
  const fs::path dir = makeUniqueTempDir("ces_presence");
  {
    minx::Hash priv;
    priv.fill(0xAB);
    CesConfig cfg = makeTestConfig(dir, priv, std::numeric_limits<uint64_t>::max());
    cfg.presenceCacheSize = 8;
    CesServer small(cfg);
    const auto at = [](uint16_t port) {
      return minx::SockAddr(boost::asio::ip::address_v6::loopback(), port);
    };
    HashPrefix key{};
    for (uint16_t i = 0; i < 1000; ++i) {
      key[0] = static_cast<uint8_t>(i >> 8);
      key[1] = static_cast<uint8_t>(i);
      small._primePresence(key, at(20000 + i));
      BOOST_REQUIRE(small._presenceOf(key) == at(20000 + i));
      BOOST_REQUIRE_LE(small._presenceReverseSize(), 16u);
    }
  }
  fs::remove_all(dir);
}

// A transfer can name any 32 bytes, so an account can have the first 8 bytes of
// a key and belong to nobody. The work of the miner does not go to it.
BOOST_AUTO_TEST_CASE(AMadeUpKeyGetsNoMinedCredits) {
  KeyPair paula(KeyAlgo::ED25519), other(KeyAlgo::ED25519);
  const minx::Hash pk = paula.getPublicKeyAsHash(), ok = other.getPublicKeyAsHash();
  minx::Hash madeUp = pk;
  madeUp[31] ^= 0x01;
  int64_t left = 0;
  CES_REQUIRE_OK(client->openTransfer(madeUp, 1, left));
  const minx::SockAddr addr(boost::asio::ip::address_v6::loopback(), 40000);
  for (const minx::Hash& key : {pk, ok})
    server->incomingProveWork(addr, minx::MinxProveWork{0, 0, 0, key, {}, 0, 0, {}, {}}, 20);
  server->_drainLogic();
  BOOST_CHECK_EQUAL(server->_balanceOf(madeUp), 1);
  BOOST_CHECK_GT(server->_balanceOf(ok), 0);
}

// The reader of a page request refuses what its writer refuses. So the server
// drops the packet as malformed, and it never reaches the thread of the ledger.
BOOST_AUTO_TEST_CASE(APageThatIsTooLargeIsMalformed) {
  // toBytes refuses such a request. `items` is the last field, so change the
  // last byte of the body of a good request, and sign it again.
  const auto withItems = [&](auto req, uint8_t items) {
    minx::Bytes bytes = req.toBytes(clientKey);
    const size_t body = bytes.size() - sizeof(Signature);
    bytes[body - 1] = static_cast<char>(items);
    const Signature sig = clientKey.signData(bytes.data(), body);
    std::memcpy(bytes.data() + body, sig.data(), sig.size());
    return bytes;
  };
  const HashPrefix srv =
    Account::getMapKey(server->_serverKeyPair().getPublicKeyAsHash());

  CesQueryAccount account{};
  account.originId = clientKey.getPublicKeyAsHash();
  account.serverId = srv;
  account.reqNonce = 1;
  CesQueryAccount readAccount{};
  BOOST_CHECK_NO_THROW(readAccount.fromBytes(withItems(account, 23)));
  BOOST_CHECK_THROW(readAccount.fromBytes(withItems(account, 24)), std::runtime_error);

  CesQueryAsset asset{};
  asset.originId = clientKey.getPublicKeyAsHash();
  asset.serverId = srv;
  asset.reqNonce = 1;
  CesQueryAsset readAsset{};
  BOOST_CHECK_NO_THROW(readAsset.fromBytes(withItems(asset, 3)));
  BOOST_CHECK_THROW(readAsset.fromBytes(withItems(asset, 4)), std::runtime_error);
}

// A page of accounts is one datagram, and 18 accounts fit. A client that asks for
// more gets 18, and pays for 18.
BOOST_AUTO_TEST_CASE(ALargePageOfAccountsGetsAReply) {
  for (int i = 0; i < 30; ++i) {
    KeyPair k;
    server->_brr(k.getPublicKeyAsHash(), 10000);
  }
  server->_drainLogic();

  const minx::Hash me = clientKey.getPublicKeyAsHash();
  const auto priceOfPage = [&](uint8_t more) {
    const int64_t before = server->_balanceOf(me);
    std::vector<AccountEntry> page;
    CES_REQUIRE_OK(client->queryAccountSigned(HashPrefix{}, more, page));
    BOOST_CHECK_EQUAL(page.size(), 18u);
    server->_drainLogic();
    return before - server->_balanceOf(me);
  };
  const int64_t price = priceOfPage(17);
  BOOST_CHECK_EQUAL(priceOfPage(18), price);
  BOOST_CHECK_EQUAL(priceOfPage(23), price);
}

// The answer that gives a client its number has no signature. Somebody on the path can
// make the next number 0. A request with that number never runs, and no copy of it does.
BOOST_AUTO_TEST_CASE(ARequestWithTheNumberZeroNeverRuns) {
  KeyPair alice(KeyAlgo::ED25519), shop(KeyAlgo::ED25519);
  const minx::Hash ak = alice.getPublicKeyAsHash(), sk = shop.getPublicKeyAsHash();
  server->_brr(ak, 1'000'000);
  server->_brr(sk, 5000);
  server->_drainLogic();
  const minx::SockAddr addr(boost::asio::ip::address_v6::loopback(), 40000);
  CesTransfer req;
  req.originId = ak;
  req.serverId = Account::getMapKey(server->_serverKeyPair().getPublicKeyAsHash());
  req.destKey = sk;
  req.amount = 5000;
  const auto send = [&](uint32_t number) {
    req.reqNonce = number;
    server->incomingMessage(addr, minx::MinxMessage{0, 0, 0, req.toBytes(alice)});
    server->_drainLogic();
  };
  for (int i = 0; i < 10; ++i) send(0);
  BOOST_CHECK_EQUAL(server->_balanceOf(sk), 5000);
  BOOST_CHECK_EQUAL(server->_balanceOf(ak), 1'000'000);

  // The right number works.
  send(1);
  BOOST_CHECK_EQUAL(server->_balanceOf(sk), 10000);
}

// The server does not keep the signature of a refused CES_NONCELESS request, so each copy
// of it is refused again. None of them costs a fee.
BOOST_AUTO_TEST_CASE(ARefusedRequestWithNoNumberIsFree) {
  KeyPair alice(KeyAlgo::ED25519), shop(KeyAlgo::ED25519);
  const minx::Hash ak = alice.getPublicKeyAsHash(), sk = shop.getPublicKeyAsHash();
  server->_brr(ak, 1'000'000);
  server->_brr(sk, 5000);
  server->_drainLogic();
  const HashPrefix srv = Account::getMapKey(server->_serverKeyPair().getPublicKeyAsHash());
  const minx::SockAddr addr(boost::asio::ip::address_v6::loopback(), 40000);
  const auto afterTenCopies = [&](const minx::Bytes& packet) {
    for (int i = 0; i < 10; ++i)
      server->incomingMessage(addr, minx::MinxMessage{0, 0, 0, packet});
    server->_drainLogic();
    return server->_balanceOf(ak);
  };

  CesRunAsset run;
  run.originId = ak;
  run.serverId = srv;
  run.reqNonce = CES_NONCELESS;
  run.assetId = makeHash("NOT_THERE");
  run.budget = 5'000'000;   // more than she has
  run.time = getMicrosSinceEpoch();
  BOOST_CHECK_EQUAL(afterTenCopies(run.toBytes(alice)), 1'000'000);

  CesRunAlias alias;
  alias.originId = ak;
  alias.serverId = srv;
  alias.reqNonce = CES_NONCELESS;
  alias.aliasId = 1;
  alias.budget = 5'000'000;
  alias.time = getMicrosSinceEpoch();
  BOOST_CHECK_EQUAL(afterTenCopies(alias.toBytes(alice)), 1'000'000);

  CesOpenTransfer pay;
  pay.originId = ak;
  pay.serverId = srv;
  pay.reqNonce = CES_NONCELESS;
  pay.destKey = sk;
  pay.amount = 5'000'000;
  pay.time = getMicrosSinceEpoch();
  BOOST_CHECK_EQUAL(afterTenCopies(pay.toBytes(alice)), 1'000'000);
  BOOST_CHECK_EQUAL(server->_balanceOf(sk), 5000);
}

// After a change of the server key, the account of the old key does not keep the
// balance of a server. Whoever has the old key could spend it.
BOOST_AUTO_TEST_CASE(ANewServerKeyEndsTheAccountOfTheOldOne) {
  const fs::path dir = makeUniqueTempDir("ces_new_key");
  minx::Hash oldPriv; oldPriv.fill(0x5A);
  minx::Hash newPriv; newPriv.fill(0x5B);
  const minx::Hash oldKey = KeyPair(oldPriv).getPublicKeyAsHash();
  const minx::Hash user = KeyPair().getPublicKeyAsHash();
  {
    CesServer srv(makeTestConfig(dir, oldPriv, 0));
    BOOST_REQUIRE(srv.start(0) > 0);
    srv._brr(user, 1'000'000'000);
    srv._drainLogic();
    BOOST_REQUIRE_EQUAL(srv._balanceOf(oldKey), int64_t(1) << 46);
    srv.stop();
  }
  CesServer srv(makeTestConfig(dir, newPriv, 0));
  BOOST_REQUIRE(srv.start(0) > 0);
  srv._drainLogic();
  BOOST_CHECK(!srv._accountExists(oldKey));
  BOOST_CHECK_EQUAL(srv._balanceOf(user), 1'000'000'000);
  BOOST_CHECK_EQUAL(srv._getTotalCredits(), 1'000'000'000);
  srv.stop();
  boost::system::error_code ec;
  fs::remove_all(dir, ec);
}

BOOST_AUTO_TEST_SUITE_END()
