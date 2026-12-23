// File rent priced by store utilization (FileHandler::rentBp). The rent
// multiplier is the used fraction of the metered store, floored at 1 bp, and
// the store-meta writer keeps it current. The upfront 15-minute rent at
// CREATE shows the price with no waiting: at base rent (fee_file_rent = 1) a
// file that takes 1 MiB needs 1048576 * 900 / 86400 = 10922 raw units upfront. The
// upfront rent uses the multiplier after the request adds its bytes.
//
// Rent for past time follows the multiplier over that time, not the
// multiplier at the moment of the charge. The tests make time pass with
// ageFile: it moves the last rent charge of a file back, as if the time had
// passed at a given multiplier.

#define BOOST_TEST_DYN_LINK
#include "test_common.h"

#include <ces/keys.h>
#include <ces/server.h>
#include <ces/l2/file_client.h>
#include <ces/l2/file_handler.h>
#include <ces/util/rent_index.h>
#include <ces/util/sync_call.h>

#include <boost/test/unit_test.hpp>
#include <toml++/toml.hpp>

#include <cstring>
#include <filesystem>
#include <fstream>
#include <future>
#include <string>
#include <vector>

#include <sys/stat.h>

using namespace ces;

namespace {

constexpr uint64_t kMiB = 1024 * 1024;
constexpr uint64_t kCap = 16 * kMiB;
constexpr uint64_t kBase = 4096;   // the bytes that each file counts for its sidecar
constexpr uint64_t kHourUs = 3600ull * 1'000'000;

// Rent on `size` bytes at fee 1 and multiplier `bp`, for `us` microseconds.
uint64_t rentFor(uint64_t size, uint64_t bp, uint64_t us) {
  return static_cast<uint64_t>(static_cast<__uint128_t>(size) * us * bp /
                               (86400ull * 1'000'000 * 10000));
}

// Upfront rent (15 min) on `size` bytes at fee 1 and multiplier `bp`.
uint64_t upfrontAt(uint64_t size, uint64_t bp) {
  return size * 900ull * bp / (86400ull * 10000ull);
}

struct RentFixture {
  fs::path dir;
  CesConfig cfg;
  std::unique_ptr<CesServer> server;
  uint16_t rpcPort = 0;
  KeyPair ownerKey;

  RentFixture() {
    blog::init();
    blog::set_level(blog::fatal);
    dir = makeUniqueTempDir("rentprice");
    minx::Hash priv;
    priv.fill(0xE3);
    cfg = makeTestConfig(dir, priv,
                                   std::numeric_limits<uint64_t>::max());
    cfg.rpcPort = 0;
    cfg.rpcAutoPort = true;
    cfg.cesplexMounts = {{"/ces/file/1", "builtin:file"}};
    cfg.cesFileStoreDir = (dir / "cesfilestore").string();
    cfg.cesFileStoreMaxBytes = kCap;
    cfg.feeFileRent = 1;
    cfg.feeFileWrite = 1;
    cfg.feeQuery = 0;
    server = std::make_unique<CesServer>(cfg);
    server->start(0);
    rpcPort = server->_rpcBoundPort();
    server->_brr(ownerKey.getPublicKeyAsHash(), 10'000'000'000);
    server->_drainLogic();
  }
  ~RentFixture() {
    if (server) server->stop();
    boost::system::error_code ec;
    fs::remove_all(dir, ec);
  }
  FileHandler* fh() { return server->fileHandler(); }
  // A file that takes `bytes` of the store: its content and kBase.
  uint8_t create(const std::string& name, uint64_t bytes, uint64_t deposit) {
    CesFileClient fc;
    fc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
    if (fc.connect("localhost", rpcPort, ownerKey) != CES_OK)
      return CES_ERROR_INTERNAL;
    uint64_t fb = 0, cost = 0;
    uint8_t rc = fc.create(name, bytes - kBase, 0, deposit, fb, cost);
    fc.disconnect();
    return rc;
  }
  uint8_t stat(const std::string& name, CesFileClient::StatInfo& info) {
    CesFileClient fc;
    fc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
    if (fc.connect("localhost", rpcPort, ownerKey) != CES_OK)
      return CES_ERROR_INTERNAL;
    uint8_t rc = fc.stat(name, info);
    fc.disconnect();
    return rc;
  }
  fs::path sidecarOf(const std::string& name) {
    return fs::path(cfg.cesFileStoreDir) / (name.substr(1) + ".sidecar.toml");
  }
  // Move the last rent charge of `name` back by `ageUs`, as if that time had
  // passed at multiplier `bp`. `keepIndex` false removes the rent index from
  // the sidecar, as in a sidecar from before the index.
  void ageFile(const std::string& name, uint64_t ageUs, uint64_t bp,
               bool keepIndex = true) {
    const fs::path sp = sidecarOf(name);
    toml::table t = toml::parse_file(sp.string());
    const int64_t last = t["last_rent_us"].value_or<int64_t>(0);
    t.insert_or_assign("last_rent_us", last - static_cast<int64_t>(ageUs));
    if (auto idx = t["rent_index"].value<int64_t>()) {
      if (keepIndex)
        t.insert_or_assign("rent_index",
                           *idx - static_cast<int64_t>(ageUs / 1000 * bp));
      else
        t.erase("rent_index");
    }
    std::ofstream(sp, std::ios::trunc) << t << '\n';
  }
};

}  // namespace

// The rent index alone: it moves at the current bp, a new bp applies from
// the moment it is set, a clock that goes back does not move it back, and a
// span at full bp costs the same as the base rent for that time.
BOOST_AUTO_TEST_SUITE(RentIndexTests)

BOOST_AUTO_TEST_CASE(Index_IntegratesBp) {
  const uint64_t t0 = 1'000'000'000'000ull;   // us
  RentIndex ri(RentIndex::fresh(t0));
  const uint64_t i0 = ri.at(t0);
  BOOST_CHECK_EQUAL(i0, t0 / 1000 * 10000);
  BOOST_CHECK_EQUAL(ri.at(t0 + 1'000'000) - i0, 10'000'000u);   // 1 s at full
  ri.setBp(500, t0 + 1'000'000);
  BOOST_CHECK_EQUAL(ri.at(t0 + 3'000'000) - i0, 10'000'000u + 1'000'000u);
  BOOST_CHECK_EQUAL(ri.at(t0 - 5), ri.at(t0 + 1'000'000));   // no move back
  ri.setBp(1, t0 - 5);   // a clock that went back moves nothing
  BOOST_CHECK_EQUAL(ri.at(t0 + 1'000'000) - i0, 10'000'000u);
  BOOST_CHECK_EQUAL(ri.at(t0 + 2'000'000) - i0, 10'000'000u + 1000u);
}

BOOST_AUTO_TEST_CASE(SpanAtFullBp_IsBaseRent) {
  const uint64_t day = 86'400'000ull * 10000;   // one day at full, bp*ms
  BOOST_CHECK_EQUAL(rentForIndexSpan(kMiB, 1, day), kMiB);
  BOOST_CHECK_EQUAL(rentForIndexSpan(kMiB, 1500, day / 2), kMiB * 750);
  BOOST_CHECK_EQUAL(rentForIndexSpan(0, 1, day), 0u);
  BOOST_CHECK_EQUAL(rentForIndexSpan(kMiB, 0, day), 0u);
  BOOST_CHECK_EQUAL(rentForIndexSpan(UINT64_MAX, INT64_MAX, UINT64_MAX),
                    UINT64_MAX);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_FIXTURE_TEST_SUITE(RentPriceTests, RentFixture)

// The multiplier is the used fraction, floored at 1 bp, capped at full.
BOOST_AUTO_TEST_CASE(RentBp_FollowsStoreBytes) {
  fh()->noteStoreBytes(0);
  BOOST_CHECK_EQUAL(fh()->rentBp(), 1);
  fh()->noteStoreBytes(kCap / 2);
  BOOST_CHECK_EQUAL(fh()->rentBp(), 5000);
  fh()->noteStoreBytes(kCap / 4 * 3);
  BOOST_CHECK_EQUAL(fh()->rentBp(), 7500);
  fh()->noteStoreBytes(kCap);
  BOOST_CHECK_EQUAL(fh()->rentBp(), 10000);
  fh()->noteStoreBytes(kCap * 3);
  BOOST_CHECK_EQUAL(fh()->rentBp(), 10000);
  fh()->_testPinRentBp(7);
  BOOST_CHECK_EQUAL(fh()->rentBp(), 7);
}

// The upfront rent is priced after the request adds its bytes. In an empty
// store the first 1 MiB of 16 MiB pays at 625 bp, not at the 1 bp of the
// empty store. A request cannot buy cheap rent from the empty store and
// then raise the price for everyone else.
BOOST_AUTO_TEST_CASE(UpfrontRent_UsesPriceAfterTheRequest) {
  const std::string home = "/h/" + ownerKey.getPublicKeyHexStr() + "/";
  BOOST_REQUIRE_EQUAL(fh()->rentBp(), 1);
  const uint64_t first = upfrontAt(kMiB, 625);
  BOOST_REQUIRE_EQUAL(first, 682u);   // 10922 at base
  BOOST_CHECK_EQUAL(create(home + "a", kMiB, first - 1),
                    CES_ERROR_INSUFFICIENT_BALANCE);
  CES_REQUIRE_OK(create(home + "a", kMiB, first));
  BOOST_REQUIRE_EQUAL(fh()->rentBp(), 625);

  // The second MiB takes the store to 1250 bp.
  const uint64_t second = upfrontAt(kMiB, 1250);
  BOOST_CHECK_EQUAL(create(home + "b", kMiB, second - 1),
                    CES_ERROR_INSUFFICIENT_BALANCE);
  CES_REQUIRE_OK(create(home + "b", kMiB, second));
  BOOST_CHECK_EQUAL(fh()->rentBp(), 1250);
}

// A full store pays the base rent.
BOOST_AUTO_TEST_CASE(FullStore_PaysBaseRent) {
  const std::string home = "/h/" + ownerKey.getPublicKeyHexStr() + "/";
  fh()->noteStoreBytes(kCap);
  const uint64_t base = upfrontAt(kMiB, 10000);
  BOOST_REQUIRE_EQUAL(base, 10922u);
  BOOST_CHECK_EQUAL(create(home + "c", kMiB, base - 1),
                    CES_ERROR_INSUFFICIENT_BALANCE);
}

// GC finds broke files with the same price that the rent charge uses. A file
// paid at the low price is not broke, and an oversized CREATE (which runs
// GC at no cost to its sender) does not delete it.
BOOST_AUTO_TEST_CASE(Gc_UsesTheChargedPrice) {
  const std::string home = "/h/" + ownerKey.getPublicKeyHexStr() + "/";
  const std::string a = home + "a";
  const uint64_t day = rentFor(kMiB, 625, 24 * kHourUs);   // 65536
  CES_REQUIRE_OK(create(a, kMiB, upfrontAt(kMiB, 625) + day));
  BOOST_REQUIRE_EQUAL(fh()->rentBp(), 625);

  // Two hours pass at 625 bp. At the base price the file would owe
  // 87381, more than its balance.
  ageFile(a, 2 * kHourUs, 625);
  BOOST_REQUIRE_GT(rentFor(kMiB, 10000, 2 * kHourUs), day);

  // An oversized CREATE fails and runs GC.
  BOOST_CHECK_EQUAL(create(home + "big", 64 * kMiB, 0),
                    CES_ERROR_STORE_FULL);

  CesFileClient::StatInfo info;
  CES_REQUIRE_OK(stat(a, info));
  const uint64_t want = day - rentFor(kMiB, 625, 2 * kHourUs);   // 60075
  BOOST_CHECK_LE(info.fileBalance, want);
  BOOST_CHECK_GE(info.fileBalance + 50, want);
}

// Rent for past time is charged at the multiplier of that time. A file paid
// at 625 bp that is touched after the store fills up does not owe the full
// price for the hours before.
BOOST_AUTO_TEST_CASE(Touch_ChargesThePriceOverTime) {
  const std::string home = "/h/" + ownerKey.getPublicKeyHexStr() + "/";
  const std::string a = home + "a";
  const uint64_t day = rentFor(kMiB, 625, 24 * kHourUs);   // 65536
  CES_REQUIRE_OK(create(a, kMiB, upfrontAt(kMiB, 625) + day));
  ageFile(a, 4 * kHourUs, 625);

  // Fill the store: the price is now the base price.
  CES_REQUIRE_OK(create(home + "b", 15 * kMiB,
                        upfrontAt(15 * kMiB, 10000)));
  BOOST_REQUIRE_EQUAL(fh()->rentBp(), 10000);

  CesFileClient::StatInfo info;
  CES_REQUIRE_OK(stat(a, info));
  const uint64_t want = day - rentFor(kMiB, 625, 4 * kHourUs);   // 54614
  BOOST_CHECK_LE(info.fileBalance, want);
  BOOST_CHECK_GE(info.fileBalance + 50, want);
}

// A sidecar from before the rent index pays the base price for the time
// since its last charge, as it did before. Then it gets an index.
BOOST_AUTO_TEST_CASE(SidecarWithoutIndex_PaysBaseRent) {
  const std::string home = "/h/" + ownerKey.getPublicKeyHexStr() + "/";
  const std::string a = home + "a";
  const uint64_t base2h = rentFor(kMiB, 10000, 2 * kHourUs);   // 87381
  const uint64_t deposit = 3 * base2h;
  CES_REQUIRE_OK(create(a, kMiB, upfrontAt(kMiB, 625) + deposit));
  ageFile(a, 2 * kHourUs, 625, /*keepIndex=*/false);

  CesFileClient::StatInfo info;
  CES_REQUIRE_OK(stat(a, info));
  BOOST_CHECK_LE(info.fileBalance, deposit - base2h);
  BOOST_CHECK_GE(info.fileBalance + 50, deposit - base2h);
  toml::table t = toml::parse_file(sidecarOf(a).string());
  BOOST_CHECK(t["rent_index"].value<int64_t>().has_value());
}

// A debit that waits for a hold keeps the file, so it records the rent that
// it rolled. The next touch does not take that rent again.
BOOST_AUTO_TEST_CASE(DeferredDebit_RecordsItsRentCharge) {
  fh()->_testPinRentBp(10000);
  const std::string a = "/h/" + ownerKey.getPublicKeyHexStr() + "/a";
  const uint64_t hour = rentFor(kMiB, 10000, kHourUs);   // 43690
  CES_REQUIRE_OK(create(a, kMiB, upfrontAt(kMiB, 10000) + 10 * hour));
  std::array<uint8_t, 32> pk{};
  BOOST_REQUIRE(fh()->readProgramPubkey(a, pk));
  minx::Hash prog{};
  std::memcpy(prog.data(), pk.data(), 32);
  auto balance = [&] {
    return static_cast<uint64_t>(server->_l2ProgramAccountBalanceSync(prog));
  };
  BOOST_REQUIRE_EQUAL(balance(), 10 * hour);

  // A call in flight holds credits of the account. One hour passes, and a
  // debit asks for more than the balance.
  server->accountHolds().add(prog, 1'000'000'000);
  ageFile(a, kHourUs, 10000);
  bool deferred = false;
  BOOST_CHECK(!fh()->debitBalance(a, 20 * hour, &deferred));
  BOOST_CHECK(deferred);
  const uint64_t afterDebit = balance();
  BOOST_CHECK_LE(afterDebit, 9 * hour);
  BOOST_CHECK_GE(afterDebit + 50, 9 * hour);

  CesFileClient::StatInfo info;
  CES_REQUIRE_OK(stat(a, info));
  BOOST_CHECK_GE(balance() + 50, afterDebit);
  server->accountHolds().remove(prog, 1'000'000'000);
}

// The rent index is saved with the store totals and goes on after a
// restart, so a restart does not give files free (or extra) rent.
BOOST_AUTO_TEST_CASE(RentIndex_SurvivesRestart) {
  const std::string home = "/h/" + ownerKey.getPublicKeyHexStr() + "/";
  CES_REQUIRE_OK(create(home + "a", kMiB, upfrontAt(kMiB, 625)));
  const uint64_t before = fh()->rentIndex();
  server->stop();
  server.reset();
  server = std::make_unique<CesServer>(cfg);
  server->start(0);
  rpcPort = server->_rpcBoundPort();
  const uint64_t after = fh()->rentIndex();
  BOOST_CHECK_GE(after, before);
  // A fresh index would be near now_ms * 10000, far above an index that
  // moved at a low bp since the first start.
  BOOST_CHECK_LT(after, RentIndex::fresh(getMicrosSinceEpoch()).index);
  BOOST_CHECK_EQUAL(fh()->rentBp(), 625);
}

// A touch on a full disk cannot save the sidecar. The old one stays, with the
// owner and the key of the balance, and the rent is taken one time only.
BOOST_AUTO_TEST_CASE(AFullDiskKeepsTheSidecar) {
  fh()->_testPinRentBp(10000);
  const std::string a = "/h/" + ownerKey.getPublicKeyHexStr() + "/a";
  const uint64_t hour = rentFor(kMiB, 10000, kHourUs);   // 43690
  CES_REQUIRE_OK(create(a, kMiB, upfrontAt(kMiB, 10000) + 10 * hour));
  ageFile(a, kHourUs, 10000);

  CesFileClient::StatInfo info;
  uint8_t rc[3] = {};
  {
    FullDisk full;
    for (uint8_t& r : rc) r = stat(a, info);
  }
  for (uint8_t r : rc) CES_CHECK_OK(r);

  CES_REQUIRE_OK(stat(a, info));
  BOOST_CHECK(std::memcmp(info.ownerPubkey.data(),
                          ownerKey.getPublicKeyAsHash().data(), 32) == 0);
  BOOST_CHECK_LE(info.fileBalance, 9 * hour);
  BOOST_CHECK_GE(info.fileBalance + 50, 9 * hour);
  uint64_t files = 0, bytes = 0;
  BOOST_REQUIRE(fh()->storeStats(files, bytes));
  BOOST_CHECK_EQUAL(bytes, kMiB);
}

// The rent index is saved in .store.toml. When that file is lost, the index
// starts again far above the ones in the sidecars. A file then pays the base
// price since its last charge, and not all the discount of the store's life.
BOOST_AUTO_TEST_CASE(ALostStoreMeta_PaysOnlySinceTheLastCharge) {
  const std::string a = "/h/" + ownerKey.getPublicKeyHexStr() + "/a";
  const uint64_t day = rentFor(kMiB, 10000, 24 * kHourUs);   // 1048576
  CES_REQUIRE_OK(create(a, kMiB, upfrontAt(kMiB, 625) + day));
  server->stop();
  server.reset();

  // The store is 100 days old, all of them at 625 bp. So its index, and the one
  // of the sidecar, are 100 days x 9375 bp below the base price line.
  const fs::path sp = sidecarOf(a);
  toml::table t = toml::parse_file(sp.string());
  const int64_t idx = t["rent_index"].value_or<int64_t>(0);
  BOOST_REQUIRE_GT(idx, 0);
  t.insert_or_assign("rent_index",
                     idx - static_cast<int64_t>(100ull * 86'400'000 * (10000 - 625)));
  std::ofstream(sp, std::ios::trunc) << t << '\n';
  BOOST_REQUIRE(fs::remove(fs::path(cfg.cesFileStoreDir) / ".store.toml"));

  server = std::make_unique<CesServer>(cfg);
  server->start(0);
  rpcPort = server->_rpcBoundPort();
  CesFileClient::StatInfo info;
  CES_REQUIRE_OK(stat(a, info));
  // A minute of rent at the base price is 728.
  BOOST_CHECK_LE(info.fileBalance, day);
  BOOST_CHECK_GE(info.fileBalance + 728, day);
}

// The sidecar has the private key of the program account: only its owner reads it.
BOOST_AUTO_TEST_CASE(ASidecarIsForItsOwnerOnly) {
  const mode_t old = ::umask(022);
  const uint8_t rc = create("/p/keymode", kBase + 1000, 1'000'000);
  ::umask(old);
  BOOST_REQUIRE_EQUAL(int(rc), int(CES_OK));
  const auto mode =
    std::filesystem::status(sidecarOf("/p/keymode").string()).permissions();
  BOOST_CHECK(mode == (std::filesystem::perms::owner_read |
                       std::filesystem::perms::owner_write));
}

// A rent of 0 is free storage, also after a restart. The config has the 0 that the
// live setter took, as an exported config does. The files that were stored with no
// deposit stay.
BOOST_AUTO_TEST_CASE(FreeRent_StaysFreeAfterARestart) {
  const std::string a = "/h/" + ownerKey.getPublicKeyHexStr() + "/a";
  BOOST_REQUIRE(server->_setConfigKnob("fee_file_rent", 0));
  CES_REQUIRE_OK(create(a, kMiB, 0));
  ageFile(a, 24 * kHourUs, 625);

  cfg.feeFileRent = server->_config().feeFileRent;
  server->stop();
  server.reset();
  server = std::make_unique<CesServer>(cfg);
  server->start(0);
  rpcPort = server->_rpcBoundPort();
  BOOST_CHECK_EQUAL(server->_config().feeFileRent, 0);

  CesFileClient::StatInfo info;
  CES_REQUIRE_OK(stat(a, info));
}

// A new base price counts from the moment it is set. The time before is charged at
// the old one, so a file that was paid for stays.
BOOST_AUTO_TEST_CASE(NewBaseFee_DoesNotBillThePast) {
  const std::string a = "/h/" + ownerKey.getPublicKeyHexStr() + "/a";
  const uint64_t hour = rentFor(kMiB, 625, kHourUs);
  CES_REQUIRE_OK(create(a, kMiB, upfrontAt(kMiB, 625) + 10 * hour));
  ageFile(a, 6 * kHourUs, 625);   // 6 of the 10 hours are used

  BOOST_REQUIRE(server->_setConfigKnob("fee_file_rent", 5));

  CesFileClient::StatInfo info;
  CES_REQUIRE_OK(stat(a, info));
  BOOST_CHECK_LE(info.fileBalance, 4 * hour);
  BOOST_CHECK_GE(info.fileBalance + 50, 4 * hour);
}

// The same with a new price in the config and a restart.
BOOST_AUTO_TEST_CASE(NewBaseFeeAtAStart_DoesNotBillThePast) {
  const std::string a = "/h/" + ownerKey.getPublicKeyHexStr() + "/a";
  const uint64_t hour = rentFor(kMiB, 625, kHourUs);
  CES_REQUIRE_OK(create(a, kMiB, upfrontAt(kMiB, 625) + 10 * hour));
  ageFile(a, 6 * kHourUs, 625);
  server->stop();
  server.reset();
  cfg.feeFileRent = 5;
  server = std::make_unique<CesServer>(cfg);
  server->start(0);
  rpcPort = server->_rpcBoundPort();

  CesFileClient::StatInfo info;
  CES_REQUIRE_OK(stat(a, info));
  BOOST_CHECK_LE(info.fileBalance, 4 * hour);
  BOOST_CHECK_GE(info.fileBalance + 100, 4 * hour);
}

// The time of a free store stays free.
BOOST_AUTO_TEST_CASE(NewBaseFeeAfterAFreeOne_DoesNotBillThePast) {
  const std::string a = "/h/" + ownerKey.getPublicKeyHexStr() + "/a";
  BOOST_REQUIRE(server->_setConfigKnob("fee_file_rent", 0));
  const uint64_t hour = rentFor(kMiB, 625, kHourUs);
  CES_REQUIRE_OK(create(a, kMiB, hour));
  ageFile(a, 6 * kHourUs, 625);

  BOOST_REQUIRE(server->_setConfigKnob("fee_file_rent", 1));

  CesFileClient::StatInfo info;
  CES_REQUIRE_OK(stat(a, info));
  BOOST_CHECK_GE(info.fileBalance + 50, hour);
}

// The multiplier follows a new cap from the moment it is set.
BOOST_AUTO_TEST_CASE(NewCap_ChangesTheMultiplierAtOnce) {
  const std::string a = "/h/" + ownerKey.getPublicKeyHexStr() + "/a";
  CES_REQUIRE_OK(create(a, kMiB, upfrontAt(kMiB, 625)));
  BOOST_REQUIRE_EQUAL(fh()->rentIndexState().bp, 625);
  BOOST_REQUIRE(server->_setConfigKnob("file_store_max_bytes", 10 * kCap));
  BOOST_CHECK_EQUAL(fh()->rentIndexState().bp, 62);
}

// New bytes pay rent from the moment they are there. A file of 1 byte owes less than
// 1 raw for 20 seconds, so its last charge is that far back when it grows.
BOOST_AUTO_TEST_CASE(Growth_PaysNothingForTheTimeBefore) {
  fh()->_testPinRentBp(10000);
  const std::string home = "/h/" + ownerKey.getPublicKeyHexStr() + "/";
  const uint64_t big = kMiB;
  CesFileClient fc;
  fc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(fc.connect("localhost", rpcPort, ownerKey));
  for (bool append : {false, true}) {
    const std::string a = home + (append ? "appended" : "resized");
    CES_REQUIRE_OK(create(a, kBase + 1, 1'000'000));
    ageFile(a, 20'000'000, 10000);
    uint64_t bal = 0, size = 0;
    if (append) {
      CES_REQUIRE_OK(fc.append(a, ces::Bytes(big - 1, 'x'), bal, size));
    } else {
      CES_REQUIRE_OK(fc.resize(a, big, size));
    }
    BOOST_REQUIRE_EQUAL(size, big);
    // The 15 minutes upfront (10922) and the write fee (1024) are gone, and nothing
    // else. The rent of 1 MiB for the 20 seconds would be 242.
    CesFileClient::StatInfo info;
    CES_REQUIRE_OK(fc.stat(a, info));
    BOOST_CHECK_GE(info.fileBalance + 120, 1'000'000u - 10'922u - 1'024u);
  }
  fc.disconnect();
}

// A deposit that does not cover the rent that a file owes would go with the file
// at its next touch. The server refuses it, and the payer keeps the credits. A
// deposit that covers the rent saves the file, and takes no rent by itself.
BOOST_AUTO_TEST_CASE(Deposit_ThatCannotSaveTheFileIsRefused) {
  fh()->_testPinRentBp(10000);
  const std::string a = "/h/" + ownerKey.getPublicKeyHexStr() + "/a";
  const uint64_t hour = rentFor(kMiB, 10000, kHourUs);   // 43690
  CES_REQUIRE_OK(create(a, kMiB, upfrontAt(kMiB, 10000) + hour));
  ageFile(a, 10 * kHourUs, 10000);   // it owes ten hours, and can pay one

  CesFileClient fc;
  fc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(fc.connect("localhost", rpcPort, ownerKey));
  const minx::Hash pk = ownerKey.getPublicKeyAsHash();
  const int64_t before = server->_l2ProgramAccountBalanceSync(pk);
  uint64_t bal = 0;
  BOOST_CHECK_EQUAL(fc.deposit(a, 5 * hour, bal), CES_ERROR_INSUFFICIENT_BALANCE);
  BOOST_CHECK_GT(server->_l2ProgramAccountBalanceSync(pk),
                 before - static_cast<int64_t>(hour));

  CES_REQUIRE_OK(fc.deposit(a, 20 * hour, bal));
  BOOST_CHECK_EQUAL(bal, 21 * hour);
  CesFileClient::StatInfo info;
  CES_REQUIRE_OK(fc.stat(a, info));
  BOOST_CHECK_LE(info.fileBalance, 11 * hour);
  BOOST_CHECK_GE(info.fileBalance + 50, 11 * hour);
  fc.disconnect();
}

// A GC removes all files that cannot pay, and not only enough for the CREATE
// that started it. The next GC comes 15 minutes later, so an expired file that
// stays would hold its space until then.
BOOST_AUTO_TEST_CASE(Gc_RemovesAllBrokeFiles) {
  fh()->_testPinRentBp(10000);
  const std::string home = "/h/" + ownerKey.getPublicKeyHexStr() + "/";
  const uint64_t size = 4 * kMiB;
  const uint64_t hour = rentFor(size, 10000, kHourUs);
  for (const char* n : {"a", "b", "c", "d"})
    CES_REQUIRE_OK(create(home + n, size, upfrontAt(size, 10000) + hour));
  // The store is full now. Two hours pass for three files that can pay one.
  for (const char* n : {"a", "b", "c"}) ageFile(home + n, 2 * kHourUs, 10000);

  CES_CHECK_OK(create(home + "small", 2 * kBase, upfrontAt(2 * kBase, 10000) + 1000));
  const uint64_t big = 10 * kMiB;
  CES_CHECK_OK(create(home + "big", big, upfrontAt(big, 10000) + 1000));
  CesFileClient::StatInfo info;
  CES_CHECK_OK(stat(home + "d", info));   // it can pay, so it stays
}

// A sidecar takes a block of the disk, and its file pays for it. So files of 1 byte
// have a price too, and they fill the store.
BOOST_AUTO_TEST_CASE(ATinyFileCountsItsBlock) {
  fh()->_testPinRentBp(10000);
  const std::string a = "/h/" + ownerKey.getPublicKeyHexStr() + "/a";
  const uint64_t least = upfrontAt(kBase + 1, 10000);
  BOOST_CHECK_EQUAL(create(a, kBase + 1, least - 1), CES_ERROR_INSUFFICIENT_BALANCE);
  CES_REQUIRE_OK(create(a, kBase + 1, least + 10'000));
  uint64_t files = 0, bytes = 0;
  BOOST_REQUIRE(fh()->storeStats(files, bytes));
  BOOST_CHECK_EQUAL(bytes, kBase + 1);

  ageFile(a, 24 * kHourUs, 10000);
  CesFileClient fc;
  fc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(fc.connect("localhost", rpcPort, ownerKey));
  CesFileClient::StatInfo info;
  CES_REQUIRE_OK(fc.stat(a, info));
  BOOST_CHECK_EQUAL(info.size, 1u);
  BOOST_CHECK_LE(info.fileBalance, 10'000 - (kBase + 1));
  BOOST_CHECK_GE(info.fileBalance + 50, 10'000 - (kBase + 1));

  uint64_t back = 0;
  CES_REQUIRE_OK(fc.deleteFile(a, back));
  fc.disconnect();
  BOOST_REQUIRE(fh()->storeStats(files, bytes));
  BOOST_CHECK_EQUAL(files, 0u);
  BOOST_CHECK_EQUAL(bytes, 0u);
}

// The files of a store from before the base get it at the next start, and pay nothing
// for it for the time before.
BOOST_AUTO_TEST_CASE(AnOldStoreGetsTheBaseAtItsStart) {
  const std::string a = "/h/" + ownerKey.getPublicKeyHexStr() + "/a";
  CES_REQUIRE_OK(create(a, 2 * kBase, 100'000));
  ageFile(a, 24 * kHourUs, 10000);   // 4096 raw for the content
  auto restart = [&] {
    server = std::make_unique<CesServer>(cfg);
    server->start(0);
    rpcPort = server->_rpcBoundPort();
  };
  server->stop();
  server.reset();
  const fs::path meta = fs::path(cfg.cesFileStoreDir) / ".store.toml";
  toml::table t = toml::parse_file(meta.string());
  t.erase("base_bytes");
  t.insert_or_assign("total_bytes", int64_t(kBase));
  std::ofstream(meta, std::ios::trunc) << t << '\n';
  restart();
  uint64_t files = 0, bytes = 0;
  BOOST_REQUIRE(fh()->storeStats(files, bytes));
  BOOST_CHECK_EQUAL(bytes, 2 * kBase);

  server->stop();
  server.reset();
  restart();
  CesFileClient::StatInfo info;
  CES_REQUIRE_OK(stat(a, info));
  BOOST_CHECK_LE(info.fileBalance, 100'000 - kBase);
  BOOST_CHECK_GE(info.fileBalance + 50, 100'000 - kBase);
}

// A file that cannot pay goes at the next daily pass, also when the store is far below
// its cap, and stops to count in the price of the others.
BOOST_AUTO_TEST_CASE(TheDailyPassRemovesExpiredFiles) {
  const std::string home = "/h/" + ownerKey.getPublicKeyHexStr() + "/";
  CES_REQUIRE_OK(create(home + "live", kMiB, upfrontAt(kMiB, 625) + 100'000'000));
  CES_REQUIRE_OK(create(home + "dead", 7 * kMiB, upfrontAt(7 * kMiB, 5000)));
  BOOST_REQUIRE_EQUAL(fh()->rentBp(), 5000);
  ageFile(home + "live", kHourUs, 5000);
  ageFile(home + "dead", kHourUs, 5000);

  server->_runDailyMaintenance();
  BOOST_CHECK(!fs::exists(sidecarOf(home + "dead")));
  BOOST_CHECK(fs::exists(sidecarOf(home + "live")));
  BOOST_CHECK_EQUAL(fh()->rentBp(), 625);
}

// The GC of a store with many files works in turns, and the other work of the rpc
// thread goes on between them. In the end each file that cannot pay is gone.
BOOST_AUTO_TEST_CASE(Gc_WorksInTurns) {
  fh()->_testPinRentBp(10000);
  const std::string home = "/h/" + ownerKey.getPublicKeyHexStr() + "/";
  const uint64_t hour = rentFor(kMiB, 10000, kHourUs);
  std::vector<std::string> broke;
  for (int i = 0; i < 6; ++i) {
    broke.push_back(home + "f" + std::to_string(i));
    CES_REQUIRE_OK(create(broke.back(), kMiB, upfrontAt(kMiB, 10000) + hour));
    ageFile(broke.back(), 2 * kHourUs, 10000);   // it can pay one hour of two
  }
  auto left = [&] {
    size_t n = 0;
    for (const auto& f : broke) n += fs::exists(sidecarOf(f)) ? 1 : 0;
    return n;
  };
  // A turn takes one entry of the directory.
  fh()->gcFirstTurn_ = fh()->gcTurn_ = std::chrono::milliseconds(0);

  FileExecReq r;   // a CREATE larger than the cap
  std::memcpy(r.ownerPubkey.data(), ownerKey.getPublicKeyAsHash().data(), 32);
  r.sourceName = "/s/x.lua";
  r.verb = 0x01;
  r.name = home + "big";
  r.size = 64 * kMiB;
  auto ex = server->_rpcTaskIOExecutor();
  std::promise<uint8_t> answer;
  std::promise<size_t> between;
  boost::asio::post(ex, [&] {
    fh()->exec(r, [&](FileExecResp out) { answer.set_value(out.status); }, ex);
    boost::asio::post(ex, [&] { between.set_value(left()); });
  });
  BOOST_CHECK_EQUAL(answer.get_future().get(), CES_ERROR_STORE_FULL);
  BOOST_CHECK_GT(between.get_future().get(), 0u);
  while (runSync(ex, [&] { return fh()->gcWalk_ != nullptr; })) {}
  BOOST_CHECK_EQUAL(left(), 0u);
}

// The directory of a service that the GC removes can be in the listing of its walk
// already. The walk goes on after it.
BOOST_AUTO_TEST_CASE(Gc_GoesOnAfterARemovedService) {
  const std::string home = "/h/" + ownerKey.getPublicKeyHexStr() + "/";
  const std::string code = home + "code.lua";
  CES_REQUIRE_OK(create(code, kBase + 1, 1'000'000));
  std::vector<std::string> broke;
  auto ex = server->_rpcTaskIOExecutor();
  for (int i = 0; i < 12; ++i) {
    FileHandler::ServiceCreateReq r;
    r.path = home + "s" + std::to_string(i);
    r.codePath = code;
    r.initialDeposit = 1000;
    r.signer = ces::PublicKey(ownerKey.getPublicKeyAsHash());
    r.reqSigHash = 1 + i;
    std::promise<uint8_t> made;
    fh()->createService(
        r, [&](FileHandler::ServiceCreateResp out) { made.set_value(out.status); }, ex);
    CES_REQUIRE_OK(made.get_future().get());
    broke.push_back(r.path);
  }
  for (const auto& f : broke) ageFile(f, 24 * kHourUs, 10000);   // 4096 raw

  BOOST_CHECK_EQUAL(create(home + "big", 64 * kMiB, 0), CES_ERROR_STORE_FULL);
  while (runSync(ex, [&] { return fh()->gcWalk_ != nullptr; })) {}
  for (const auto& f : broke) BOOST_CHECK(!fs::exists(sidecarOf(f)));
}

BOOST_AUTO_TEST_SUITE_END()
