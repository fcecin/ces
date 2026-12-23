/**
 * E2E tests for the cesh `file` subcommand (L2 disk-backed file store).
 *
 * Starts a CesServer with the file-store feature enabled (CesPlex mount +
 * cesFileStoreMaxBytes > 0), then shells out to the cesh binary and drives
 * put/get/stat/rm/deposit/withdraw/set-price. Verifies content round-trips,
 * sidecar accounting, and zone-owner rejection.
 */

#define BOOST_TEST_DYN_LINK
#include "test_e2e_common.h"
#include "disk_file.h"

#include <ces/cesplex/mux.h>
#include <ces/l2/file_client.h>
#include <ces/server.h>
#include <ces/util/ctrlc.h>

#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/stat.h>

#include <fstream>
#include <regex>

using namespace ces::e2e;

namespace {

// Small helper: write `bytes` to a file, return the path.
std::string writeTempFile(const fs::path& dir, const std::string& name,
                          const std::string& bytes) {
  auto p = dir / name;
  std::ofstream ofs(p.string(), std::ios::binary);
  ofs.write(bytes.data(), bytes.size());
  return p.string();
}

std::string readFileStr(const std::string& path) {
  std::ifstream ifs(path, std::ios::binary);
  return std::string((std::istreambuf_iterator<char>(ifs)),
                     std::istreambuf_iterator<char>());
}

// Extract the value of a "Field: value" line from cesh output.
std::string extractField(const std::string& out, const std::string& key) {
  std::regex re("(?:^|\\n)\\s*" + key + ":\\s*([^\\n]*)");
  std::smatch m;
  if (std::regex_search(out, m, re)) {
    auto v = m[1].str();
    while (!v.empty() && std::isspace(static_cast<unsigned char>(v.back())))
      v.pop_back();
    return v;
  }
  return {};
}

// ============================================================================
// Fixture: CesServer with file store mounted on rpc_port.
// ============================================================================

struct FileE2EFixture {
  std::unique_ptr<CesServer> server;
  fs::path tempDir;
  uint16_t serverPort = 0;
  uint16_t rpcPort = 0;
  std::string ceshBin;

  KeyPair fundedKey;
  std::string fundedWalletHex;

  KeyPair secondKey;
  std::string secondWalletHex;

  FileE2EFixture() {
    blog::init();
    blog::set_level(blog::fatal);
    blog::set_level("plex", blog::fatal);
    blog::set_level("cfc", blog::fatal);

    tempDir = makeUniqueTempDir("cesh_file_e2e");

    minx::Hash serverPriv;
    serverPriv.fill(0xEE);

    CesConfig cfg =
      makeTestConfig(tempDir, serverPriv, std::numeric_limits<uint64_t>::max());
    // Enable CesPlex + file store. rpcPort must be nonzero (0 = feature
    // disabled). Pick an ephemeral one in the same range the CesPlex
    // suite uses; include microsecond jitter so parallel test runs
    // don't collide.
    cfg.rpcPort = 0;
    cfg.rpcAutoPort = true;
    cfg.cesplexMounts = { {"/ces/file/1", "builtin:file"} };
    cfg.cesFileStoreMaxBytes = 1ull * 1024 * 1024 * 1024; // 1 GB
    // Keep rent tiny so short-duration tests don't accidentally consume
    // the whole balance — matches CesPlexFixture discipline.
    cfg.feeFileRent = 1;

    server = std::make_unique<CesServer>(cfg);
    serverPort = server->start(0);
    BOOST_REQUIRE_MESSAGE(serverPort > 0, "Server bind failed");
    rpcPort = server->_rpcBoundPort();
    BOOST_REQUIRE_MESSAGE(rpcPort > 0, "RPC port bind failed");

    ceshBin = findCeshBinary();

    fundedWalletHex = "00" + fundedKey.getPrivateKeyHexStr();
    server->_brr(fundedKey.getPublicKeyAsHash(), 10'000'000'000);

    secondWalletHex = "00" + secondKey.getPrivateKeyHexStr();
    server->_brr(secondKey.getPublicKeyAsHash(), 10'000'000'000);

    server->_drainLogic();
  }

  ~FileE2EFixture() {
    if (server) server->stop();
    boost::system::error_code ec;
    fs::remove_all(tempDir, ec);
  }

  std::string cmd(const std::string& args) const {
    std::string full = "cd " + tempDir.string() + " && " +
      ceshCmd(serverPort, fundedWalletHex, ceshBin) +
      " --rpc-port " + std::to_string(rpcPort) + " " + args;
    return full;
  }

  // Build a cmd with a specific wallet (used to test cross-signer flows).
  std::string cmdW(const std::string& wallet,
                   const std::string& args) const {
    std::string full = "cd " + tempDir.string() + " && " +
      ceshCmd(serverPort, wallet, ceshBin) +
      " --rpc-port " + std::to_string(rpcPort) + " " + args;
    return full;
  }

  std::string fundedPubHex() const { return fundedKey.getPublicKeyHexStr(); }
  std::string secondPubHex() const { return secondKey.getPublicKeyHexStr(); }
};

} // namespace

// ============================================================================
// Tests
// ============================================================================

BOOST_FIXTURE_TEST_SUITE(CeshFileE2E, FileE2EFixture)

BOOST_AUTO_TEST_CASE(PutGetRoundTrip) {
  std::string body = "Hello, disk-backed file store!";
  auto local = writeTempFile(tempDir, "src.txt", body);

  auto r = runShell(cmd("file put " + local + " /p/greet.txt"));
  BOOST_REQUIRE_EQUAL(r.exitCode, 0);
  assertContains(r.out, "File Uploaded");

  auto dst = (tempDir / "out.txt").string();
  auto r2 = runShell(cmd("file get /p/greet.txt " + dst));
  BOOST_REQUIRE_EQUAL(r2.exitCode, 0);
  assertContains(r2.out, "File Downloaded");

  BOOST_CHECK_EQUAL(readFileStr(dst), body);
}

// `file put -` uploads what comes on stdin, as `file get <remote> -` writes
// to stdout.
BOOST_AUTO_TEST_CASE(PutFromStdin) {
  std::string body = "function on_l2call(memo, info)\n  return memo\nend\nces.run()\n";
  auto src = writeTempFile(tempDir, "piped.lua", body);

  auto r = runShell(cmd("file put - /p/piped.lua") + " < " + src);
  BOOST_REQUIRE_EQUAL(r.exitCode, 0);
  assertContains(r.out, "File Uploaded");

  auto dst = (tempDir / "piped-out.lua").string();
  auto r2 = runShell(cmd("file get /p/piped.lua " + dst));
  BOOST_REQUIRE_EQUAL(r2.exitCode, 0);
  BOOST_CHECK_EQUAL(readFileStr(dst), body);
}

BOOST_AUTO_TEST_CASE(StatShowsOwnerAndSize) {
  std::string body = "abc";
  auto local = writeTempFile(tempDir, "tiny.txt", body);

  auto r = runShell(cmd("file put " + local + " /p/tiny.txt"));
  BOOST_REQUIRE_EQUAL(r.exitCode, 0);

  auto r2 = runShell(cmd("file stat /p/tiny.txt"));
  BOOST_REQUIRE_EQUAL(r2.exitCode, 0);
  assertContains(r2.out, "File Info");
  BOOST_CHECK_EQUAL(extractField(r2.out, "Size"), "3");
  BOOST_CHECK_EQUAL(extractField(r2.out, "Owner"), fundedPubHex());
}

BOOST_AUTO_TEST_CASE(ReuploadResizesAndReplacesContent) {
  auto local1 = writeTempFile(tempDir, "v1.txt", "versionone");      // 10
  auto local2 = writeTempFile(tempDir, "v2.txt", "v2x");              // 3

  auto r1 = runShell(cmd("file put " + local1 + " /p/reup.txt"));
  BOOST_REQUIRE_EQUAL(r1.exitCode, 0);

  auto r2 = runShell(cmd("file put " + local2 + " /p/reup.txt"));
  BOOST_REQUIRE_EQUAL(r2.exitCode, 0);

  auto dst = (tempDir / "reup.out").string();
  auto r3 = runShell(cmd("file get /p/reup.txt " + dst));
  BOOST_REQUIRE_EQUAL(r3.exitCode, 0);
  BOOST_CHECK_EQUAL(readFileStr(dst), "v2x");
}

BOOST_AUTO_TEST_CASE(DepositAndWithdraw) {
  auto local = writeTempFile(tempDir, "small.txt", "x");
  auto r = runShell(cmd("file put " + local +
                   " /p/money.txt --deposit 100000"));
  BOOST_REQUIRE_EQUAL(r.exitCode, 0);

  auto r2 = runShell(cmd("file deposit /p/money.txt 50000"));
  BOOST_REQUIRE_EQUAL(r2.exitCode, 0);
  assertContains(r2.out, "File Deposit");

  // STAT shows a balance ≥ our initial deposit + top-up, minus a
  // sliver of rent for the ops that happened between (size=1, rent=1,
  // negligible over milliseconds).
  auto r3 = runShell(cmd("file stat /p/money.txt"));
  BOOST_REQUIRE_EQUAL(r3.exitCode, 0);
  auto balStr = extractField(r3.out, "Balance");
  uint64_t bal = std::stoull(balStr);
  BOOST_CHECK_GE(bal, 100000u);

  auto r4 = runShell(cmd("file withdraw /p/money.txt 40000"));
  BOOST_REQUIRE_EQUAL(r4.exitCode, 0);
  assertContains(r4.out, "File Withdraw");
}

BOOST_AUTO_TEST_CASE(SetPriceTogglesReadFee) {
  auto local = writeTempFile(tempDir, "priced.txt", "payme");
  auto r = runShell(cmd("file put " + local + " /p/priced.txt"));
  BOOST_REQUIRE_EQUAL(r.exitCode, 0);

  auto r2 = runShell(cmd("file set-price /p/priced.txt 42"));
  BOOST_REQUIRE_EQUAL(r2.exitCode, 0);

  auto r3 = runShell(cmd("file stat /p/priced.txt"));
  BOOST_REQUIRE_EQUAL(r3.exitCode, 0);
  BOOST_CHECK_EQUAL(extractField(r3.out, "Price/KB"), "42");
}

BOOST_AUTO_TEST_CASE(ReadPriceCreditsFileBalance) {
  // End-to-end read-price flow. Owner A creates a file, sets a
  // non-zero price_per_kb, and deposits enough credits so rent
  // doesn't eat the balance mid-test. Reader B downloads the file;
  // the server should charge B `ceil(size/1024) * price_per_kb` and
  // credit it to file_balance. Owner can later WITHDRAW that income.
  //
  // This exercises the read-payment loop end-to-end, from two
  // separate wallets, through the live server and file handler.

  const std::string body = "This costs credits to read."; // 27 bytes
  const uint64_t pricePerKb = 500'000;
  auto local = writeTempFile(tempDir, "priced.txt", body);

  // A uploads with a generous deposit so the ops fit comfortably.
  auto r = runShell(cmd(
    "file put " + local + " /p/paidread.txt --deposit 5000000"));
  BOOST_REQUIRE_EQUAL(r.exitCode, 0);
  auto r2 = runShell(cmd(
    "file set-price /p/paidread.txt " + std::to_string(pricePerKb)));
  BOOST_REQUIRE_EQUAL(r2.exitCode, 0);

  // Snapshot file_balance before the read.
  auto r3 = runShell(cmd("file stat /p/paidread.txt"));
  BOOST_REQUIRE_EQUAL(r3.exitCode, 0);
  uint64_t balBefore = std::stoull(extractField(r3.out, "Balance"));

  // B (second wallet) downloads. Should pay pricePerKb × ceil(27/1024)
  // = 1 × 500000 to the file, plus feeQuery + feeFileRead*27 burned
  // from B's own account (not checked here).
  auto dst = (tempDir / "paid.out").string();
  auto r4 = runShell(cmdW(secondWalletHex,
    "file get /p/paidread.txt " + dst));
  BOOST_REQUIRE_EQUAL(r4.exitCode, 0);
  BOOST_CHECK_EQUAL(readFileStr(dst), body);

  auto r5 = runShell(cmd("file stat /p/paidread.txt"));
  BOOST_REQUIRE_EQUAL(r5.exitCode, 0);
  uint64_t balAfter = std::stoull(extractField(r5.out, "Balance"));

  const uint64_t kbCount = (body.size() + 1023) / 1024; // ceil
  const uint64_t readPrice = kbCount * pricePerKb;

  // Expected: balAfter == balBefore + readPrice. Rent may tick the
  // balance down by a few credits between the two STATs (fixture
  // rent=1), so accept a small slack on the low end.
  BOOST_CHECK_GE(balAfter, balBefore + readPrice - 100);
  BOOST_CHECK_LE(balAfter, balBefore + readPrice);
}

BOOST_AUTO_TEST_CASE(OwnerReadDoesNotCreditFileBalance) {
  // Owner reading their own file: `price_per_kb` is waived
  // (file_balance is NOT credited). The server-side feeFileRead is
  // still charged and burned, but doesn't feed the file.
  const std::string body = "owner free read";
  auto local = writeTempFile(tempDir, "ownread.txt", body);
  auto r = runShell(cmd(
    "file put " + local + " /p/ownread.txt --deposit 5000000"));
  BOOST_REQUIRE_EQUAL(r.exitCode, 0);
  auto r2 = runShell(cmd("file set-price /p/ownread.txt 1000000"));
  BOOST_REQUIRE_EQUAL(r2.exitCode, 0);

  auto r3 = runShell(cmd("file stat /p/ownread.txt"));
  BOOST_REQUIRE_EQUAL(r3.exitCode, 0);
  uint64_t balBefore = std::stoull(extractField(r3.out, "Balance"));

  auto dst = (tempDir / "ownread.out").string();
  auto r4 = runShell(cmd("file get /p/ownread.txt " + dst));
  BOOST_REQUIRE_EQUAL(r4.exitCode, 0);

  auto r5 = runShell(cmd("file stat /p/ownread.txt"));
  BOOST_REQUIRE_EQUAL(r5.exitCode, 0);
  uint64_t balAfter = std::stoull(extractField(r5.out, "Balance"));

  // Balance must NOT have grown by `pricePerKb`-like income. Rent
  // may have ticked it down slightly; accept `<= before`.
  BOOST_CHECK_LE(balAfter, balBefore);
}

// `file get` shows a price that the reader pays, on stderr. --max-price refuses a
// higher one before anything is paid.
BOOST_AUTO_TEST_CASE(GetShowsThePriceAndTakesALimit) {
  const std::string body = "paid content";
  auto local = writeTempFile(tempDir, "shown.txt", body);
  BOOST_REQUIRE_EQUAL(
    runShell(cmd("file put " + local + " /p/shown.txt --deposit 5000000")).exitCode, 0);
  auto balance = [&] {
    return std::stoull(extractField(runShell(cmd("file stat /p/shown.txt")).out, "Balance"));
  };
  // With no price there is nothing to show, and each limit is high enough.
  BOOST_CHECK_EQUAL(
    runShell(cmdW(secondWalletHex, "file get /p/shown.txt --max-price 0")).out, body);

  BOOST_REQUIRE_EQUAL(runShell(cmd("file set-price /p/shown.txt 500000")).exitCode, 0);
  const uint64_t before = balance();
  const std::string dst = (tempDir / "shown.out").string();
  auto dear = runShell(cmdW(secondWalletHex, "file get /p/shown.txt " + dst + " --max-price 499999"));
  BOOST_CHECK_EQUAL(dear.exitCode, 1);
  assertContains(dear.out, "CES_ERROR_PRICE_TOO_HIGH");
  BOOST_CHECK(!fs::exists(dst));
  BOOST_CHECK_LE(balance(), before);   // a price that is paid goes there

  auto fair = runShell(cmdW(secondWalletHex, "file get /p/shown.txt --max-price 500000") +
                       " 2> shown.err");
  BOOST_CHECK_EQUAL(fair.exitCode, 0);
  BOOST_CHECK_EQUAL(fair.out, body);
  assertContains(readFileStr((tempDir / "shown.err").string()), "500000 raw for each KB");

  // The owner pays no price, and in /s/ nobody does.
  BOOST_CHECK_EQUAL(runShell(cmd("file get /p/shown.txt --max-price 0")).out, body);
  CesFileClient op;
  op.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(op.connect("localhost", rpcPort, server->_serverKeyPair()));
  uint64_t bal = 0, cost = 0;
  CES_REQUIRE_OK(op.create("/s/shown.txt", body.size(), /*pricePerKb=*/500000, 0, bal, cost));
  CES_REQUIRE_OK(op.write("/s/shown.txt", 0, ces::Bytes(body.begin(), body.end()), bal));
  op.disconnect();
  BOOST_CHECK_EQUAL(
    runShell(cmdW(secondWalletHex, "file get /s/shown.txt --max-price 0")).out, body);
}

// The price that `file get` showed holds. When the owner raises it before the next
// read, the download ends and pays nothing more.
BOOST_AUTO_TEST_CASE(TheShownPriceHolds) {
  auto local = writeTempFile(tempDir, "held.txt", "paid content");
  BOOST_REQUIRE_EQUAL(
    runShell(cmd("file put " + local + " /p/held.txt --deposit 5000000")).exitCode, 0);
  BOOST_REQUIRE_EQUAL(runShell(cmd("file set-price /p/held.txt 5")).exitCode, 0);
  auto balance = [&] {
    return std::stoull(extractField(runShell(cmd("file stat /p/held.txt")).out, "Balance"));
  };

  // cesh opens the pipe after it showed the price and before the first read. It
  // waits there until somebody opens the other end.
  const std::string pipe = (tempDir / "held.pipe").string();
  BOOST_REQUIRE_EQUAL(::mkfifo(pipe.c_str(), 0600), 0);
  ChildProcess get("env " + ceshCmd(serverPort, secondWalletHex, ceshBin) + " --rpc-port " +
                     std::to_string(rpcPort) + " file get /p/held.txt " + pipe +
                     " --max-price 900000",
                   (tempDir / "held.log").string());
  auto shown = [&] { return get.output().find("costs 5 raw") != std::string::npos; };
  waitUntil([&] { return shown() || get.ended(); });
  BOOST_REQUIRE_MESSAGE(shown(), get.output());

  BOOST_REQUIRE_EQUAL(runShell(cmd("file set-price /p/held.txt 800000")).exitCode, 0);
  const uint64_t before = balance();
  const int otherEnd = ::open(pipe.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
  BOOST_REQUIRE_GE(otherEnd, 0);
  BOOST_CHECK(waitUntil([&] { return get.ended(); }));
  ::close(otherEnd);
  assertContains(get.output(), "CES_ERROR_PRICE_TOO_HIGH");
  BOOST_CHECK_LE(balance(), before);
}

BOOST_AUTO_TEST_CASE(RmRefundsAndRemoves) {
  auto local = writeTempFile(tempDir, "doomed.txt", "bye");
  auto r = runShell(cmd("file put " + local +
                   " /p/doomed.txt --deposit 500000"));
  BOOST_REQUIRE_EQUAL(r.exitCode, 0);

  auto r2 = runShell(cmd("file rm /p/doomed.txt"));
  BOOST_REQUIRE_EQUAL(r2.exitCode, 0);
  assertContains(r2.out, "File Deleted");

  auto r3 = runShell(cmd("file stat /p/doomed.txt"));
  BOOST_CHECK_NE(r3.exitCode, 0);
  assertContains(r3.out, "CES_ERROR_FILE_NOT_FOUND");
}

BOOST_AUTO_TEST_CASE(PathAutoPrependsHomeDir) {
  // No leading slash → cesh prepends /h/<signer-pubkey>/.
  auto local = writeTempFile(tempDir, "home.txt", "homebody");

  auto r = runShell(cmd("file put " + local + " home.txt"));
  BOOST_REQUIRE_EQUAL(r.exitCode, 0);
  // The "Remote:" field should show the canonicalized /h/<hex>/home.txt.
  auto remote = extractField(r.out, "Remote");
  BOOST_CHECK(remote.find("/h/" + fundedPubHex() + "/home.txt")
              != std::string::npos);

  auto dst = (tempDir / "home.out").string();
  auto r2 = runShell(cmd("file get home.txt " + dst));
  BOOST_REQUIRE_EQUAL(r2.exitCode, 0);
  BOOST_CHECK_EQUAL(readFileStr(dst), "homebody");
}

// The zone of a name has an underscore for each space. A put at the form with the space
// fails, and cesh says what to write.
BOOST_AUTO_TEST_CASE(PutIntoAZoneWithASpace) {
  BOOST_REQUIRE(server->_registerKeyName(fundedKey.getPublicKeyAsHash(), "Ada Lovelace"));
  const std::string put = "file put " + writeTempFile(tempDir, "page.html", "hello");
  auto r = runShell(cmd(put + " '/f/Ada Lovelace/page.html'"));
  BOOST_CHECK_EQUAL(r.exitCode, 1);
  assertContains(r.out, "CES_ERROR_BAD_NAME");
  assertContains(r.out, "write an underscore for each space");

  auto r2 = runShell(cmd(put + " /f/Ada_Lovelace/page.html"));
  BOOST_CHECK_MESSAGE(r2.exitCode == 0, r2.out);
}

BOOST_AUTO_TEST_CASE(ChunkedPutGetAboveOneMB) {
  // Make a 1.5 MB file and round-trip it. Exercises the auto-chunking
  // loop (one 1 MB WRITE/READ, plus one half-MB tail).
  std::string body(1'500'000, 'Z');
  auto local = writeTempFile(tempDir, "big.bin", body);

  auto r = runShell(cmd("file put " + local + " /p/big.bin"));
  BOOST_REQUIRE_EQUAL(r.exitCode, 0);

  auto dst = (tempDir / "big.out").string();
  auto r2 = runShell(cmd("file get /p/big.bin " + dst));
  BOOST_REQUIRE_EQUAL(r2.exitCode, 0);
  BOOST_CHECK_EQUAL(readFileStr(dst), body);
}

BOOST_AUTO_TEST_CASE(SealCasAndTargetDeposit) {
  const std::string body = "shared ownerless public commons payload";
  auto local = writeTempFile(tempDir, "commons.txt", body);

  // Only a seal makes a file in /c/, and only a signed head one in /k/.
  for (const std::string& path : {"/c/" + std::string(64, 'a'), "/k/" + fundedPubHex() + "/site"}) {
    auto bad = runShell(cmd("file put " + local + " " + path));
    BOOST_CHECK_NE(bad.exitCode, 0);
    assertContains(bad.out, "CES_ERROR_BAD_NAME");
  }

  // Stage in home zone and atomically seal into /c/<sha256>.
  auto stagePath = "/h/" + fundedPubHex() + "/stage_commons.bin";
  auto r1 = runShell(cmd("file put " + local + " " + stagePath + " --deposit 5000000"));
  BOOST_REQUIRE_EQUAL(r1.exitCode, 0);
  auto r2 = runShell(cmd("file seal " + stagePath));
  BOOST_REQUIRE_EQUAL(r2.exitCode, 0);
  auto casPath = extractField(r2.out, "Remote");
  BOOST_REQUIRE(casPath.rfind("/c/", 0) == 0);
  BOOST_CHECK_EQUAL(extractField(r2.out, "Deduplicated"), "no");

  // Staging file is removed; CAS file is ownerless (all zeros) and readable.
  auto stStage = runShell(cmd("file stat " + stagePath));
  BOOST_CHECK_NE(stStage.exitCode, 0);
  auto stCas = runShell(cmd("file stat " + casPath));
  BOOST_REQUIRE_EQUAL(stCas.exitCode, 0);
  BOOST_CHECK_EQUAL(extractField(stCas.out, "Owner"), std::string(64, '0'));
  BOOST_CHECK_EQUAL(extractField(stCas.out, "Price/KB"), "0");

  // Original creator can no longer delete or withdraw from ownerless CAS file.
  auto rmBad = runShell(cmd("file rm " + casPath));
  BOOST_CHECK_NE(rmBad.exitCode, 0);
  auto wdBad = runShell(cmd("file withdraw " + casPath + " 1000"));
  BOOST_CHECK_NE(wdBad.exitCode, 0);

  // Third party can deposit up to target balance cleanly without over-filling.
  auto dep1 = runShell(cmdW(secondWalletHex, "file deposit " + casPath + " 10000000 --target 8000000"));
  BOOST_REQUIRE_EQUAL(dep1.exitCode, 0);
  uint64_t bal1 = std::stoull(extractField(dep1.out, "Balance"));
  BOOST_CHECK_GE(bal1, 7900000ULL);
  BOOST_CHECK_LE(bal1, 8000000ULL);

  // Second target deposit at or below current balance deposits 0 extra.
  auto dep2 = runShell(cmdW(secondWalletHex, "file deposit " + casPath + " 10000000 --target 8000000"));
  BOOST_REQUIRE_EQUAL(dep2.exitCode, 0);
  uint64_t bal2 = std::stoull(extractField(dep2.out, "Balance"));
  BOOST_CHECK_LE(bal2, bal1);
}

// The server key pins the bind: with the key of another server, cesh signs
// nothing, and no file is made.
BOOST_AUTO_TEST_CASE(AnotherServerKeyStopsThePut) {
  auto local = writeTempFile(tempDir, "pinned.txt", "for one server only");
  const std::string put = "file put " + local + " /p/pinned.txt --deposit 5000000";

  auto wrong = runShell(cmd("--server-key " + secondPubHex() + " " + put));
  BOOST_CHECK_EQUAL(wrong.exitCode, 1);
  assertContains(wrong.out, "not the one of --server-key");
  auto none = runShell(cmd("file stat /p/pinned.txt"));
  BOOST_CHECK_NE(none.exitCode, 0);
  assertContains(none.out, "CES_ERROR_FILE_NOT_FOUND");

  const std::string right = server->_serverKeyPair().getPublicKeyHexStr();
  BOOST_CHECK_EQUAL(runShell(cmd("--server-key " + right + " " + put)).exitCode, 0);
}

// A put of a new version leaves 15 minutes of rent for the whole file, however
// many times it runs. A file with a balance of 0 goes at its next use.
BOOST_AUTO_TEST_CASE(EachPutLeavesRentForTheWholeFile) {
  auto local = writeTempFile(tempDir, "page.html", std::string(100'000, 'x'));
  const uint64_t quarterHour = 100'000 / 96;   // 1041
  for (int i = 0; i < 6; ++i) {
    auto r = runShell(cmd("file put " + local + " /p/page.html"));
    BOOST_REQUIRE_EQUAL(r.exitCode, 0);
    const uint64_t balance = std::stoull(extractField(r.out, "Balance"));
    BOOST_CHECK_MESSAGE(balance + 1 >= quarterHour, "put " << i << " leaves " << balance);
  }
}

// A directory as the destination fails before any paid read.
BOOST_AUTO_TEST_CASE(GetIntoADirectoryPaysNothing) {
  auto local = writeTempFile(tempDir, "todir.txt", "paid content");
  BOOST_REQUIRE_EQUAL(
    runShell(cmd("file put " + local + " /p/todir.txt --deposit 5000000")).exitCode, 0);
  BOOST_REQUIRE_EQUAL(runShell(cmd("file set-price /p/todir.txt 500000")).exitCode, 0);
  auto balance = [&] {
    return std::stoull(extractField(runShell(cmd("file stat /p/todir.txt")).out, "Balance"));
  };
  const uint64_t before = balance();
  fs::create_directory(tempDir / "sub");

  for (const std::string dst : {".", "sub", "sub/"}) {
    auto r = runShell(cmdW(secondWalletHex, "file get /p/todir.txt " + dst));
    BOOST_CHECK_EQUAL(r.exitCode, 1);
    assertContains(r.out, "is a directory", dst);
  }
  // The price of a read goes to the balance of the file: none came.
  BOOST_CHECK_LE(balance(), before);
}

// A signal ends a put that reads stdin. The part that came so far does not go
// over the old file.
BOOST_AUTO_TEST_CASE(ASignalEndsAPutFromStdin) {
  auto good = writeTempFile(tempDir, "good.txt", "the full old content");
  BOOST_REQUIRE_EQUAL(
    runShell(cmd("file put " + good + " /p/keep.txt --deposit 5000000")).exitCode, 0);

  const std::string input = (tempDir / "input").string();
  BOOST_REQUIRE_EQUAL(::mkfifo(input.c_str(), 0600), 0);
  const int in = ::open(input.c_str(), O_RDWR | O_CLOEXEC);   // so the input has no end
  BOOST_REQUIRE_GE(in, 0);
  BOOST_REQUIRE_EQUAL(::write(in, "part", 4), 4);
  {
    // Not `ceshCmd`: its `timeout -k` also ends a put that ignores the signal.
    ChildProcess put("env CESH_WALLET=" + fundedWalletHex + " CESH_SERVER=localhost:" +
                       std::to_string(serverPort) + " " + ceshBin + " -l fatal --rpc-port " +
                       std::to_string(rpcPort) +
                       " file put - /p/keep.txt --deposit 1000000 < " + input,
                     (tempDir / "put.log").string());
    int unread = 0;
    BOOST_CHECK(waitUntil([&] { return ::ioctl(in, FIONREAD, &unread) == 0 && unread == 0; }));
    BOOST_CHECK(put.stop());
  }
  ::close(in);

  BOOST_CHECK_EQUAL(runShell(cmd("file get /p/keep.txt")).out, "the full old content");
}

// An interrupt ends a download before its next paid read.
BOOST_AUTO_TEST_CASE(AnInterruptEndsADownload) {
  auto local = writeTempFile(tempDir, "stop.txt", "some content");
  BOOST_REQUIRE_EQUAL(runShell(cmd("file put " + local + " /p/stop.txt")).exitCode, 0);
  CesFileClient fc;
  fc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(fc.connect("localhost", rpcPort, fundedKey));
  auto get = [&] {
    return getDiskFile(fc, "/p/stop.txt", 12, [](const ces::Bytes&) { return true; });
  };
  BOOST_CHECK(get().ok());
  ces::internal::g_interrupted = 1;
  const DiskGet stopped = get();
  ces::internal::g_interrupted = 0;
  BOOST_CHECK(!stopped.ok());
  BOOST_CHECK(!stopped.anyRead);
  fc.disconnect();
}

// The server shows nothing of the private zone, to its owner either. A put makes
// a file there all the same, and a second put replaces it.
BOOST_AUTO_TEST_CASE(PutIntoTheOwnPrivateZone) {
  const std::string path = "/m/" + fundedPubHex() + "/chat.txt";
  auto onServer = [&] {
    return readFileStr((fs::path(server->_config().cesFileStoreDir) / path.substr(1)).string());
  };
  for (const std::string body : {"a long first version", "v2", "a longer third version"}) {
    auto local = writeTempFile(tempDir, "private.txt", body);
    auto r = runShell(cmd("file put " + local + " " + path));
    BOOST_CHECK_MESSAGE(r.exitCode == 0, r.out);
    BOOST_CHECK_EQUAL(onServer(), body);
  }

  // The zone of another key stays closed.
  auto local = writeTempFile(tempDir, "private.txt", "x");
  auto foreign = runShell(cmdW(secondWalletHex, "file put " + local + " " + path));
  BOOST_CHECK_NE(foreign.exitCode, 0);
  assertContains(foreign.out, "CES_ERROR_NOT_OWNER");
  BOOST_CHECK_EQUAL(onServer(), "a longer third version");
}

// /dev/full takes no byte, as a full disk. A small file fails only at the flush.
BOOST_AUTO_TEST_CASE(GetToAFullDiskFails) {
  if (!fs::exists("/dev/full")) return;   // not on this system
  auto local = writeTempFile(tempDir, "small.bin", "paid content");
  BOOST_REQUIRE_EQUAL(runShell(cmd("file put " + local + " /p/small.bin")).exitCode, 0);
  auto r = runShell(cmd("file get /p/small.bin") + " > /dev/full");
  BOOST_CHECK_EQUAL(r.exitCode, 1);
  assertContains(r.out, "cannot write the output");
}

// A download goes through a link and into a pipe, and keeps the mode of the old
// file. It does not put a new file in their place.
BOOST_AUTO_TEST_CASE(GetKeepsLinksPipesAndModes) {
  auto local = writeTempFile(tempDir, "src.bin", "new content");
  BOOST_REQUIRE_EQUAL(runShell(cmd("file put " + local + " /p/src.bin")).exitCode, 0);

  const fs::path target = tempDir / "target.txt", link = tempDir / "link.txt";
  writeTempFile(tempDir, "target.txt", "old");
  const auto ownerOnly = fs::perms::owner_read | fs::perms::owner_write;
  fs::permissions(target, ownerOnly);
  fs::create_symlink(target, link);
  BOOST_CHECK_EQUAL(runShell(cmd("file get /p/src.bin link.txt")).exitCode, 0);
  BOOST_CHECK(fs::is_symlink(link));
  BOOST_CHECK_EQUAL(readFileStr(target.string()), "new content");
  BOOST_CHECK(fs::status(target).permissions() == ownerOnly);

  auto r = runShell("cd " + tempDir.string() + " && mkfifo pipe && (timeout 20 cat pipe > got &) && " +
                    cmd("file get /p/src.bin pipe") + " && test -p pipe");
  BOOST_CHECK_MESSAGE(r.exitCode == 0, r.out);
  BOOST_CHECK(ces::waitUntil([&] {
    return readFileStr((tempDir / "got").string()) == "new content";
  }));
}

// A put does not load the file into memory: with 2 GB of address space, a file
// of 3 GB gets as far as the server, which refuses it for its size.
BOOST_AUTO_TEST_CASE(PutOfAFileLargerThanTheMemory, *boost::unit_test::precondition(noAddressSanitizer)) {
  const fs::path big = tempDir / "big.img";
  { std::ofstream create(big.string()); }
  fs::resize_file(big, 3ull * 1024 * 1024 * 1024);
  auto r = runShell("ulimit -v 2000000; " + cmd("file put big.img /p/big.img"));
  BOOST_CHECK_EQUAL(r.exitCode, 1);
  assertContains(r.out, "CES_ERROR_STORE_FULL");
}

// An empty input is an error before any request. The old file keeps its content,
// and gets no deposit.
BOOST_AUTO_TEST_CASE(PutOfAnEmptyInputPaysNothing) {
  auto local = writeTempFile(tempDir, "old.txt", "the old content");
  BOOST_REQUIRE_EQUAL(
    runShell(cmd("file put " + local + " /p/old.txt --deposit 5000000")).exitCode, 0);
  auto balance = [&] {
    return std::stoull(extractField(runShell(cmd("file stat /p/old.txt")).out, "Balance"));
  };
  const uint64_t before = balance();

  auto r = runShell(cmd("file put - /p/old.txt --deposit 1000000") + " < /dev/null");
  BOOST_CHECK_EQUAL(r.exitCode, 1);
  assertContains(r.out, "is empty");
  BOOST_CHECK_LE(balance(), before);
  BOOST_CHECK_EQUAL(runShell(cmd("file get /p/old.txt")).out, "the old content");
}

BOOST_AUTO_TEST_SUITE_END()
