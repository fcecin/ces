/**
 * E2E tests for the cesh CLI tool.
 *
 * Starts a CesServer in-process, then shells out to the cesh binary
 * and checks exit codes and output.
 */

#include "test_common.h"         // findFreeUdpPortRange
#include "test_compute_wait.h"   // waitUntil
#include "test_e2e_common.h"

#include <ces/cesproxy.h>
#include <ces/lang/cesl.h>
#include <ces/util/hex.h>

#include <array>
#include <csignal>
#include <fstream>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
#include <regex>
#include <set>
#include <sstream>

using namespace ces::e2e;
using ces::waitUntil;

// Make `run()` an alias for runShell() so existing call sites keep working.
inline RunResult run(const std::string& cmd) { return runShell(cmd); }

// Ensure Ctrl+C kills the test runner, not just the child process
static struct E2ESignalSetup {
  E2ESignalSetup() {
    std::signal(SIGINT, [](int) { _exit(130); });
  }
} e2eSignalSetup_;

// ============================================================================
// Fixture: starts a CES server for the test suite
// ============================================================================

struct E2EFixture : public E2EServerFixture {
  E2EFixture() : E2EServerFixture("cesh_e2e") {}

  /// Shorthand: build a command with both keys in the wallet.
  std::string cmdBoth(const std::string& args) const {
    return inTempDir(
      ceshCmd(serverPort, fundedWalletHex + ":" + secondWalletHex, ceshBin) +
      " " + args);
  }

  /// Shorthand: build a command with no wallet.
  std::string cmdNoWallet(const std::string& args) const {
    return inTempDir(ceshCmd(serverPort, "", ceshBin) + " " + args);
  }

  std::string fundedPubHex() const { return fundedKey.getPublicKeyHexStr(); }
  std::string secondPubHex() const { return secondKey.getPublicKeyHexStr(); }

  /// The content of a file in the temp dir.
  std::string fileText(const std::string& name) const {
    std::ifstream in((tempDir / name).string(), std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in), {});
  }
};

// ============================================================================
// Tests
// ============================================================================

BOOST_FIXTURE_TEST_SUITE(CeshE2E, E2EFixture)

// ===========================================================================
// Help / CLI structure
// ===========================================================================

BOOST_AUTO_TEST_CASE(TopLevelHelp) {
  auto r = run(cmd("--help"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "keys");
  assertContains(r.out, "query");
  assertContains(r.out, "transfer");
  assertContains(r.out, "asset");
  assertContains(r.out, "server-info");
  assertContains(r.out, "mine");
}

BOOST_AUTO_TEST_CASE(HelpAll) {
  auto r = run(cmd("--help-all"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  // Should show everything recursively
  assertContains(r.out, "gen");
  assertContains(r.out, "list");
  assertContains(r.out, "create");
  assertContains(r.out, "fund");
  assertContains(r.out, "buy");
  assertContains(r.out, "give");
}

BOOST_AUTO_TEST_CASE(BareKeysShowsHelp) {
  auto r = run(cmd("keys"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "gen");
  assertContains(r.out, "list");
  assertContains(r.out, "add");
  assertContains(r.out, "export");
}

BOOST_AUTO_TEST_CASE(BareAssetShowsHelp) {
  auto r = run(cmd("asset"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "create");
  assertContains(r.out, "update");
  assertContains(r.out, "meta");
  assertContains(r.out, "fast");
  assertContains(r.out, "fund");
  assertContains(r.out, "buy");
  assertContains(r.out, "give");
  assertContains(r.out, "query");
}

BOOST_AUTO_TEST_CASE(BareQueryShowsHelp) {
  auto r = run(cmd("query"));
  BOOST_CHECK_EQUAL(r.exitCode, 1);
  assertContains(r.out, "account");
}

BOOST_AUTO_TEST_CASE(BareTransferShowsHelp) {
  auto r = run(cmd("transfer"));
  BOOST_CHECK_EQUAL(r.exitCode, 1);
  assertContains(r.out, "dest");
  assertContains(r.out, "amount");
}

BOOST_AUTO_TEST_CASE(BareSqueryShowsHelp) {
  auto r = run(cmd("squery"));
  BOOST_CHECK_EQUAL(r.exitCode, 1);
  assertContains(r.out, "account");
}

// A missing argument is named, under the help of the command that the user typed.
BOOST_AUTO_TEST_CASE(AMissingArgumentIsNamed) {
  auto service = run(cmd("compute service create lobby"));
  BOOST_CHECK_EQUAL(service.exitCode, 1);
  assertContains(service.out, "--idle-sleep", "the help of create");
  assertContains(service.out, "--code is required");

  auto cross = run(cmd("cross " + fundedPubHex() + " 5000"));
  BOOST_CHECK_EQUAL(cross.exitCode, 1);
  assertContains(cross.out, "server is required");
}

BOOST_AUTO_TEST_CASE(InvalidSubcommand) {
  auto r = run(cmd("notacommand"));
  BOOST_CHECK_NE(r.exitCode, 0);
}

// ===========================================================================
// Key management
// ===========================================================================

BOOST_AUTO_TEST_CASE(KeysGen) {
  auto r = run(cmd("keys gen"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "Generated 1 ed25519");
  // Should print only the new key ([@1] since wallet has funded key at [@0])
  assertContains(r.out, "[@1]");
  assertNotContains(r.out, "[@0]", "should not print pre-loaded keys");
}

BOOST_AUTO_TEST_CASE(KeysGenMultiple) {
  auto r = run(cmd("keys gen 3"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "Generated 3 ed25519");
}

BOOST_AUTO_TEST_CASE(KeysGenSecp) {
  auto r = run(cmd("--secp keys gen"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "secp256k1");
}

BOOST_AUTO_TEST_CASE(KeysList) {
  auto r = run(cmd("keys list"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "[@0]");
  assertContains(r.out, "[ED  ]");
}

BOOST_AUTO_TEST_CASE(KeysListPublic) {
  auto r = run(cmd("keys list -p"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, fundedPubHex());
}

BOOST_AUTO_TEST_CASE(KeysListMultiple) {
  // Wallet has two keys
  auto r = run(cmdBoth("keys list -p"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "[@0]");
  assertContains(r.out, "[@1]");
  assertContains(r.out, fundedPubHex());
  assertContains(r.out, secondPubHex());
}

BOOST_AUTO_TEST_CASE(KeysExport) {
  auto r = run(cmd("keys export"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "export CESH_WALLET=");
  assertContains(r.out, fundedWalletHex);
}

BOOST_AUTO_TEST_CASE(KeysExportMultiple) {
  auto r = run(cmdBoth("keys export"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, fundedWalletHex);
  assertContains(r.out, secondWalletHex);
  // Colon-separated
  assertContains(r.out, ":");
}

BOOST_AUTO_TEST_CASE(KeysAdd) {
  // Add a known private key (raw 64 hex chars) and verify it shows in list
  KeyPair extra;
  std::string rawPriv = extra.getPrivateKeyHexStr();
  auto r = run(cmd("keys add " + rawPriv));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "Added");
  assertContains(r.out, "ed25519");
}

BOOST_AUTO_TEST_CASE(KeysAddQualified) {
  // Add a qualified key (66 hex chars, 01 prefix = secp)
  KeyPair extra(KeyAlgo::SECP256K1);
  std::string qualifiedHex = "01" + extra.getPrivateKeyHexStr();
  auto r = run(cmd("keys add " + qualifiedHex));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "Added");
}

BOOST_AUTO_TEST_CASE(KeysAddBadLength) {
  auto r = run(cmd("keys add abcd1234"));
  BOOST_CHECK_NE(r.exitCode, 0);
  assertContains(r.out, "64 hex");
}

BOOST_AUTO_TEST_CASE(KeysGenSaveAndLoad) {
  // Gen a key and save to a wallet file
  fs::path walletFile = tempDir / "test_wallet.dat";
  auto r = run(cmdNoWallet("keys gen -w " + walletFile.string()));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "Generated");
  assertContains(r.out, "Saved wallet to");
  BOOST_CHECK(fs::exists(walletFile));

  // Load it back and list
  auto r2 = run(cmdNoWallet("-r " + walletFile.string() + " keys list"));
  BOOST_CHECK_EQUAL(r2.exitCode, 0);
  assertContains(r2.out, "[@0]");
}

// -w adds to a wallet file that this run did not load. The keys in the file
// stay, with no resident wallet, with one from the environment, and with -r.
BOOST_AUTO_TEST_CASE(KeysSaveKeepsTheKeysOfTheFile) {
  const std::string file = (tempDir / "kept_wallet.dat").string();
  const std::string other = (tempDir / "other_wallet.dat").string();
  auto list = [&] { return run(cmdNoWallet("-r " + file + " keys list -p")).out; };
  KeyPair a, b, c;

  BOOST_REQUIRE_EQUAL(
    run(cmdNoWallet("keys add " + a.getPrivateKeyHexStr() + " -w " + file)).exitCode, 0);
  BOOST_REQUIRE_EQUAL(
    run(cmdNoWallet("keys add " + b.getPrivateKeyHexStr() + " -w " + file)).exitCode, 0);
  assertContains(list(), a.getPublicKeyHexStr(), "no resident wallet");
  assertContains(list(), b.getPublicKeyHexStr());

  BOOST_REQUIRE_EQUAL(
    run(cmd("keys add " + c.getPrivateKeyHexStr() + " -w " + file)).exitCode, 0);
  std::string now = list();
  assertContains(now, a.getPublicKeyHexStr(), "resident wallet from the environment");
  assertContains(now, b.getPublicKeyHexStr());
  assertContains(now, c.getPublicKeyHexStr());
  assertNotContains(now, fundedPubHex(), "resident key must not be copied");

  BOOST_REQUIRE_EQUAL(run(cmdNoWallet("keys gen -w " + other)).exitCode, 0);
  BOOST_REQUIRE_EQUAL(run(cmdNoWallet("-r " + other + " keys gen -w " + file)).exitCode, 0);
  now = list();
  assertContains(now, a.getPublicKeyHexStr(), "-r of another file");
  assertContains(now, b.getPublicKeyHexStr());
  assertContains(now, c.getPublicKeyHexStr());

  // A file that is not a wallet gives an error and stays as it is.
  const fs::path text = tempDir / "not_a_wallet.txt";
  std::ofstream(text) << "hello\n";
  auto bad = run(cmdNoWallet("keys gen -w " + text.string()));
  BOOST_CHECK_EQUAL(bad.exitCode, 1);
  std::ifstream in(text);
  std::string line;
  std::getline(in, line);
  BOOST_CHECK_EQUAL(line, "hello");
}

// A save that cannot write fails, and the wallet stays as it was.
BOOST_AUTO_TEST_CASE(KeysSaveThatFailsKeepsTheWallet) {
  const std::string file = (tempDir / "full_wallet.dat").string();
  BOOST_REQUIRE_EQUAL(run(cmdNoWallet("keys gen 2 -w " + file)).exitCode, 0);
  auto text = [&] {
    std::ifstream in(file, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in), {});
  };
  const std::string before = text();
  BOOST_REQUIRE_EQUAL(before.size(), 2u * 67u);

  auto r = run("trap \"\" XFSZ; ulimit -f 0; " +
               cmdNoWallet("-r " + file + " keys gen -w " + file));
  BOOST_CHECK_NE(r.exitCode, 0);
  assertNotContains(r.out, "Saved wallet");
  BOOST_CHECK(text() == before);

  // With no limit, the same command adds its key.
  BOOST_CHECK_EQUAL(run(cmdNoWallet("-r " + file + " keys gen -w " + file)).exitCode, 0);
  BOOST_CHECK_EQUAL(text().size(), 3u * 67u);
  BOOST_CHECK_EQUAL(text().compare(0, before.size(), before), 0);
}

// -w with a bare file name saves in the current directory.
BOOST_AUTO_TEST_CASE(KeysGenSavesABareFileName) {
  auto r = run(cmdNoWallet("keys gen -w bare_wallet.dat"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "Saved wallet to bare_wallet.dat");
  BOOST_CHECK(fs::exists(tempDir / "bare_wallet.dat"));

  auto fresh = run(cmd("keys gen -w bare_fresh.dat"));
  BOOST_CHECK_EQUAL(fresh.exitCode, 0);
  BOOST_CHECK(fs::exists(tempDir / "bare_fresh.dat"));
}

BOOST_AUTO_TEST_CASE(KeysGenNoSaveWarns) {
  auto r = run(cmd("keys gen"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "NOT saved");
}

BOOST_AUTO_TEST_CASE(KeysGenSaveDoesNotCopyResidentKeys) {
  // Resident wallet loaded implicitly (env); -w to a different file must
  // save only the newly generated key, not export the resident identity.
  fs::path walletFile = tempDir / "fresh_wallet.dat";
  auto r = run(cmd("keys gen -w " + walletFile.string()));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "NOT copied");
  auto r2 = run(cmdNoWallet("-r " + walletFile.string() + " keys list -p"));
  BOOST_CHECK_EQUAL(r2.exitCode, 0);
  assertContains(r2.out, "[@0]");
  assertNotContains(r2.out, "[@1]", "resident key must not be copied");
  assertNotContains(r2.out, fundedPubHex(), "resident key must not be copied");
}

BOOST_AUTO_TEST_CASE(KeysListMasksPrivateKeys) {
  auto r = run(cmd("keys list"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertNotContains(r.out, fundedWalletHex, "private key must be masked");
  assertContains(r.out, "masked");
  auto r2 = run(cmd("keys list --secrets"));
  BOOST_CHECK_EQUAL(r2.exitCode, 0);
  assertContains(r2.out, fundedWalletHex);
}

// A person who looks for their address finds the public key, and not only --secrets.
BOOST_AUTO_TEST_CASE(KeysListNamesTheOptionForThePublicKey) {
  const std::string hint = "-p shows the public keys";
  assertContains(run(cmd("keys list")).out, hint);
  auto pub = run(cmd("keys list -p"));
  assertContains(pub.out, fundedPubHex());
  assertNotContains(pub.out, hint);
}

// ===========================================================================
// Keyname registry
// ===========================================================================

BOOST_AUTO_TEST_CASE(KeynameRegisterQueryResolveClear) {
  auto r = run(cmd("keyname register Ada_Lovelace"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "Keyname Registered");

  auto rq = run(cmd("keyname query " + fundedPubHex()));
  BOOST_CHECK_EQUAL(rq.exitCode, 0);
  assertContains(rq.out, "Ada_Lovelace");

  for (const std::string verb : {"resolve", "sresolve"}) {
    auto rr = run(cmd("keyname " + verb + " Ada_Lovelace"));
    BOOST_CHECK_EQUAL(rr.exitCode, 0);
    assertContains(rr.out, fundedPubHex(), verb);
    auto json = run(cmd("-q keyname " + verb + " Ada_Lovelace"));
    assertContains(json.out, "\"found\":true,\"key\":\"" + fundedPubHex(), verb);
    auto none = run(cmd("keyname " + verb + " nobody_has_this"));
    BOOST_CHECK_EQUAL(none.exitCode, 1);
    assertContains(none.out, "No key registered", verb);
  }

  auto rc = run(cmd("keyname clear"));
  BOOST_CHECK_EQUAL(rc.exitCode, 0);
  assertContains(rc.out, "Keyname Cleared");

  auto rq2 = run(cmd("keyname query " + fundedPubHex()));
  BOOST_CHECK_NE(rq2.exitCode, 0);
  assertContains(rq2.out, "No name registered");
}

// ===========================================================================
// Ping (unsigned handshake info)
// ===========================================================================

BOOST_AUTO_TEST_CASE(PingSucceeds) {
  auto r = run(cmdNoWallet("ping"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  // Plaintext, key=value, one per line — easy to parse with grep/awk.
  assertContains(r.out, "status=ok");
  assertContains(r.out, "server_key=");
  assertContains(r.out, "server_id=");
  assertContains(r.out, "min_difficulty=");
  assertContains(r.out, "min_secs_pow=");
  assertContains(r.out, "pending_pows=");
  assertContains(r.out, "tps=");
  // E2EServerFixture leaves rpcPort at the default (0).
  assertContains(r.out, "rpc_port=0");
}

// The wait until the server takes proofs of work is in seconds, as the name says.
BOOST_AUTO_TEST_CASE(PingGivesTheWaitForWorkInSeconds) {
  const fs::path where = makeUniqueTempDir("cesh_powdelay");
  minx::Hash priv;
  priv.fill(0xD2);
  CesConfig cfg = makeTestConfig(where, priv, std::numeric_limits<uint64_t>::max());
  cfg.powDelaySecs = 600;
  auto late = std::make_unique<CesServer>(cfg);
  const std::string ping = ceshBin + " -l fatal --server localhost:" + std::to_string(late->start(0));
  // The server rounds down to minutes, so a slow start gives 9 of them.
  const auto has = [](const std::string& out, const std::string& name) {
    return out.find(name + "540") != std::string::npos || out.find(name + "600") != std::string::npos;
  };
  const std::string text = run(inTempDir(ping + " ping")).out, json = run(inTempDir(ping + " -q ping")).out;
  BOOST_CHECK_MESSAGE(has(text, "min_secs_pow="), text);
  BOOST_CHECK_MESSAGE(has(json, "\"minSecsPoW\":"), json);
  late->stop();
  late.reset();
  boost::system::error_code ec;
  fs::remove_all(where, ec);
}

// A --server on the command line has priority over $CESH_SERVER: the flag
// is the choice of this one command.
BOOST_AUTO_TEST_CASE(ServerFlagBeatsTheEnvironment) {
  const std::string here = "localhost:" + std::to_string(serverPort);
  auto flag = run(inTempDir("CESH_SERVER=127.0.0.1:1 " + ceshBin + " -l fatal --tries 1 --server " +
                            here + " query " + fundedPubHex()));
  BOOST_CHECK_EQUAL(flag.exitCode, 0);
  assertContains(flag.out, "Balance");
  auto env = run(inTempDir("CESH_SERVER=" + here + " " + ceshBin + " -l fatal --tries 1 query " +
                           fundedPubHex()));
  BOOST_CHECK_EQUAL(env.exitCode, 0);
  assertContains(env.out, "Balance");
}

BOOST_AUTO_TEST_CASE(PingUnreachableServerReportsError) {
  // Point at a (hopefully) closed loopback UDP port. cesh will time out
  // and emit the parseable error shape.
  std::string cmdline =
    inTempDir(std::string(ceshBin) +
              " --server 127.0.0.1:1 --tries 1 --test-reply-ms 50 ping");
  auto r = run(cmdline);
  BOOST_CHECK_EQUAL(r.exitCode, 1);
  assertContains(r.out, "status=error");
  assertContains(r.out, "error=");
}

// ===========================================================================
// Unsigned account query
// ===========================================================================

BOOST_AUTO_TEST_CASE(QueryFundedAccount) {
  auto r = run(cmd("query " + fundedPubHex()));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "Account (Unsigned)");
  assertContains(r.out, "Balance");
  assertContains(r.out, "10000000000");
  assertContains(r.out, "Nonce");
  assertContains(r.out, "LastXferDest");
  assertContains(r.out, "LastXferAmount");
  assertContains(r.out, "LastXferTime");
}

BOOST_AUTO_TEST_CASE(QueryNonexistentAccount) {
  KeyPair nobody;
  auto r = run(cmd("query " + nobody.getPublicKeyHexStr()));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "Balance");
  assertContains(r.out, "0");
}

// --- Silent/pipe mode (-q): stdout is data only (JSON), no human chrome. ---

BOOST_AUTO_TEST_CASE(QuietQueryIsJsonOnly) {
  auto r = run(cmd("-q query " + fundedPubHex()));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "\"balance\":10000000000");
  assertContains(r.out, "\"nonce\":");
  // No human chrome on stdout.
  assertNotContains(r.out, "===", "quiet stdout must carry no header chrome");
  assertNotContains(r.out, "Account (Unsigned)", "no human title in quiet mode");
}

BOOST_AUTO_TEST_CASE(QuietServerInfoAdvertisesRpcPort) {
  auto r = run(cmd("-q server-info"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  // The omission we just fixed: rpcPort is in the paid KV, and as JSON here.
  assertContains(r.out, "\"rpcPort\":");
  assertContains(r.out, "\"serverPublicKey\":");
  assertNotContains(r.out, "===", "quiet stdout must carry no header chrome");
}

BOOST_AUTO_TEST_CASE(QuietPingHasRpcPort) {
  auto r = run(cmd("-q ping"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "\"status\":\"ok\"");
  assertContains(r.out, "\"rpcPort\":");
  assertNotContains(r.out, "status=ok", "quiet ping must be JSON, not key=value");
}

BOOST_AUTO_TEST_CASE(QueryViaWalletIndex) {
  // Query @0 (the funded key) via wallet index
  auto r = run(cmd("query @0"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "10000000000");
}

// ===========================================================================
// Signed account query
// ===========================================================================

BOOST_AUTO_TEST_CASE(SignedQuerySelf) {
  auto r = run(cmd("squery " + fundedPubHex()));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "Account (Signed)");
  assertContains(r.out, "Balance");
  assertContains(r.out, "Nonce");
  assertContains(r.out, "LastXferDest");
}

BOOST_AUTO_TEST_CASE(SignedQueryOther) {
  auto other = makeFunded(5'000'000);

  auto r = run(cmd("squery " + other.pubHex));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "Account (Signed)");
  assertContains(r.out, "5000000");
}

BOOST_AUTO_TEST_CASE(SignedQueryViaWalletIndex) {
  auto r = run(cmd("squery @0"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "Account (Signed)");
}

// ===========================================================================
// Transfer
// ===========================================================================

BOOST_AUTO_TEST_CASE(TransferBasic) {
  auto dest = makeUnfunded();

  auto r = run(cmd("transfer --open " + dest.pubHex + " 1000"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "Success");
  assertContains(r.out, "Rem. Bal");

  auto r2 = run(cmd("query " + dest.pubHex));
  BOOST_CHECK_EQUAL(r2.exitCode, 0);
  assertContains(r2.out, "1000");
}

BOOST_AUTO_TEST_CASE(TransferToSelf) {
  auto r = run(cmd("transfer " + fundedPubHex() + " 100"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "Success");
}

BOOST_AUTO_TEST_CASE(TransferViaWalletIndex) {
  // Use @1 as destination with both keys in wallet
  auto dest = makeUnfunded();
  std::string bothWallet = fundedWalletHex + ":" + dest.walletHex;

  auto r = run(cmdW(bothWallet, "transfer --open @1 5000"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "Success");

  auto r2 = run(cmd("query " + dest.pubHex));
  BOOST_CHECK_EQUAL(r2.exitCode, 0);
  assertContains(r2.out, "5000");
}

// A transfer to a name or to @N shows the key that got the credits.
BOOST_AUTO_TEST_CASE(TransferByNameShowsTheKey) {
  const auto dest = makeFunded();
  BOOST_REQUIRE_EQUAL(run(cmdW(dest.walletHex, "keyname register payee")).exitCode, 0);
  const auto byName = run(cmd("transfer payee 1000"));
  BOOST_CHECK_EQUAL(byName.exitCode, 0);
  assertContains(byName.out, dest.pubHex);

  const auto byIndex = run(cmdW(fundedWalletHex + ":" + dest.walletHex, "transfer @1 1000"));
  BOOST_CHECK_EQUAL(byIndex.exitCode, 0);
  assertContains(byIndex.out, dest.pubHex);

  const auto unknown = run(cmd("transfer nobody_has_this 1000"));
  BOOST_CHECK_EQUAL(unknown.exitCode, 1);
  assertContains(unknown.out, "a key name that this server knows");
}

// Somebody on the network path can change the free answer for a name. A transfer to
// the name takes the signed answer, so the credits go to the key that has the name.
BOOST_AUTO_TEST_CASE(AFalseAnswerForANameMovesNoCredits) {
  const auto payee = makeFunded(), liar = makeFunded();
  const minx::Hash payeeKey = payee.kp.getPublicKeyAsHash();
  const minx::Hash liarKey = liar.kp.getPublicKeyAsHash();
  BOOST_REQUIRE(server->_registerKeyName(payeeKey, "payee"));
  const int64_t payeeHad = server->_balanceOf(payeeKey);
  const int64_t liarHad = server->_balanceOf(liarKey);

  LyingRelay relay(serverPort, liarKey);
  const auto via = [&](const std::string& args) {
    return run(inTempDir(ceshCmd(relay.port, fundedWalletHex, ceshBin) + " " + args));
  };
  assertContains(via("keyname resolve payee").out, liar.pubHex, "the relay lies");
  assertContains(via("keyname sresolve payee").out, payee.pubHex);

  const auto paid = via("transfer payee 1000");
  BOOST_CHECK_EQUAL(paid.exitCode, 0);
  assertContains(paid.out, payee.pubHex);
  server->_drainLogic();
  BOOST_CHECK_EQUAL(server->_balanceOf(payeeKey), payeeHad + 1000);
  BOOST_CHECK_EQUAL(server->_balanceOf(liarKey), liarHad);
}

// The question for the key of a name has a fee, so a changed balance is no sign of a
// payment. When the question fails, cesh says that it sent no credits.
BOOST_AUTO_TEST_CASE(AFailedQuestionForANameSendsNoCredits) {
  const auto payee = makeFunded(), poor = makeFunded(100);   // 100 cannot pay the question
  const minx::Hash payeeKey = payee.kp.getPublicKeyAsHash();
  BOOST_REQUIRE(server->_registerKeyName(payeeKey, "payee"));
  const int64_t payeeHad = server->_balanceOf(payeeKey);

  const auto r = run(cmdW(poor.walletHex, "transfer payee 10"));
  BOOST_CHECK_EQUAL(r.exitCode, 1);
  assertContains(r.out, "No credits were sent.");
  server->_drainLogic();
  BOOST_CHECK_EQUAL(server->_balanceOf(payeeKey), payeeHad);
}

BOOST_AUTO_TEST_CASE(TransferInsufficientFunds) {
  auto broke = makeFunded(100);
  auto dest = makeUnfunded();

  auto r = run(cmdW(broke.walletHex, "transfer --open " + dest.pubHex + " 999999999"));
  BOOST_CHECK_NE(r.exitCode, 0);
  assertContains(r.out, "Failed");
}

BOOST_AUTO_TEST_CASE(TransferZeroAmount) {
  auto dest = makeUnfunded();
  auto r = run(cmd("transfer --open " + dest.pubHex + " 0"));
  // Zero transfer should either succeed (sending 0) or fail gracefully
  BOOST_CHECK(r.exitCode == 0 || r.exitCode == 1);
}

BOOST_AUTO_TEST_CASE(TransferMultipleSequential) {
  auto dest = makeUnfunded();
  // Multiple transfers in sequence — tests nonce advancement
  for (int i = 0; i < 3; i++) {
    auto r = run(cmd("transfer --open " + dest.pubHex + " 100"));
    BOOST_CHECK_EQUAL(r.exitCode, 0);
    assertContains(r.out, "Success");
  }

  auto r2 = run(cmd("query " + dest.pubHex));
  BOOST_CHECK_EQUAL(r2.exitCode, 0);
  assertContains(r2.out, "300");
}

BOOST_AUTO_TEST_CASE(SafeTransferRejectsNonexistent) {
  auto dest = makeUnfunded();

  // Safe transfer (default) to nonexistent account should fail
  auto r = run(cmd("transfer " + dest.pubHex + " 1000"));
  BOOST_CHECK_NE(r.exitCode, 0);
  assertContains(r.out, "CES_ERROR_TARGET_NOT_FOUND");
}

BOOST_AUTO_TEST_CASE(TransferWithPayment) {
  auto dest = makeUnfunded();

  auto r = run(cmd("payment " + dest.pubHex + " 50000 --days 5"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "Success");

  auto r2 = run(cmd("query " + dest.pubHex));
  BOOST_CHECK_EQUAL(r2.exitCode, 0);
  assertContains(r2.out, "Account (Unsigned)");
}

// `payment` opens a bill and moves nothing. Its output says so, and gives the command that
// pays the bill.
BOOST_AUTO_TEST_CASE(PaymentSaysThatItOpensABill) {
  auto dest = makeUnfunded();
  auto r = run(cmd("payment " + dest.pubHex + " 50000 --days 5"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertNotContains(r.out, "Payment Created");
  assertContains(r.out, "No credits moved");
  const std::string pay = "transfer " + dest.pubHex + " 50000";
  assertContains(r.out, pay);

  BOOST_REQUIRE_EQUAL(run(cmd(pay)).exitCode, 0);
  server->_drainLogic();
  BOOST_CHECK_EQUAL(server->_balanceOf(dest.kp.getPublicKeyAsHash()), 50000);
}

// ===========================================================================
// Server info
// ===========================================================================

BOOST_AUTO_TEST_CASE(ServerInfo) {
  auto r = run(cmd("server-info"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "Server Info");
  assertContains(r.out, "totalAccounts");
  assertContains(r.out, "totalAssets");
  assertContains(r.out, "totalCredits");
  assertContains(r.out, "feeTx");
  assertContains(r.out, "feeQuery");
  assertContains(r.out, "feeAccount");
  assertContains(r.out, "feeAsset");
  assertContains(r.out, "feeError");
  assertContains(r.out, "minAccounts");
  assertContains(r.out, "maxAccounts");
  assertContains(r.out, "minAssets");
  assertContains(r.out, "maxAssets");
  assertContains(r.out, "minDifficulty");
  assertContains(r.out, "spendSlotSize");
}

BOOST_AUTO_TEST_CASE(ServerInfoHelp) {
  auto r = run(cmd("server-info --help"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "server-info");
}

// ===========================================================================
// Asset operations — full lifecycle
// ===========================================================================

BOOST_AUTO_TEST_CASE(AssetCreateAndQuery) {
  auto r = run(cmd("asset create myasset --content hello --days 10"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "Asset Created");
  assertContains(r.out, "Success");

  auto r2 = run(cmd("asset query myasset"));
  BOOST_CHECK_EQUAL(r2.exitCode, 0);
  assertContains(r2.out, "Asset (Unsigned)");
  assertContains(r2.out, "hello");
  assertContains(r2.out, "Owner ID");
  assertContains(r2.out, "Balance");
  assertContains(r2.out, "Price");
  assertContains(r2.out, "Content");
}

BOOST_AUTO_TEST_CASE(AssetQueryNonexistent) {
  auto r = run(cmd("asset query doesnotexist"));
  BOOST_CHECK_NE(r.exitCode, 0);
  assertContains(r.out, "not found");
}

BOOST_AUTO_TEST_CASE(AssetCreateDuplicate) {
  auto r1 = run(cmd("asset create dupasset --content first --days 5"));
  BOOST_CHECK_EQUAL(r1.exitCode, 0);

  // Creating same asset again should fail
  auto r2 = run(cmd("asset create dupasset --content second --days 5"));
  BOOST_CHECK_NE(r2.exitCode, 0);
  assertContains(r2.out, "Failed");
}

BOOST_AUTO_TEST_CASE(AssetUpdate) {
  // Create, then full update with new content and price
  auto r1 = run(cmd("asset create updasset --content original --days 10"));
  BOOST_CHECK_EQUAL(r1.exitCode, 0);

  auto r2 = run(cmd("asset update updasset --content updated --price 2"));
  BOOST_CHECK_EQUAL(r2.exitCode, 0);
  assertContains(r2.out, "Asset Updated");
  assertContains(r2.out, "Success");

  // Verify content changed — price displayed in whole credits
  auto r3 = run(cmd("asset query updasset"));
  BOOST_CHECK_EQUAL(r3.exitCode, 0);
  assertContains(r3.out, "updated");
  assertContains(r3.out, "2 credits");
}

BOOST_AUTO_TEST_CASE(AssetMeta) {
  auto r1 = run(cmd("asset create metaasset --content stuff --days 10"));
  BOOST_CHECK_EQUAL(r1.exitCode, 0);

  // Update only metadata (price), no content change
  // Price is now in whole credits: 1 = minimum non-zero price
  auto r2 = run(cmd("asset meta metaasset --price 1"));
  BOOST_CHECK_EQUAL(r2.exitCode, 0);
  assertContains(r2.out, "Asset Meta Updated");
  assertContains(r2.out, "Success");

  auto r3 = run(cmd("asset query metaasset"));
  BOOST_CHECK_EQUAL(r3.exitCode, 0);
  assertContains(r3.out, "1 credits");
  // Content should still be "stuff"
  assertContains(r3.out, "stuff");
}

BOOST_AUTO_TEST_CASE(AssetFast) {
  auto r1 = run(cmd("asset create fastasset --content before --days 10"));
  BOOST_CHECK_EQUAL(r1.exitCode, 0);

  auto r2 = run(cmd("asset fast fastasset --content after"));
  BOOST_CHECK_EQUAL(r2.exitCode, 0);
  assertContains(r2.out, "Asset Fast-Updated");
  assertContains(r2.out, "Success");

  auto r3 = run(cmd("asset query fastasset"));
  BOOST_CHECK_EQUAL(r3.exitCode, 0);
  assertContains(r3.out, "after");
}

BOOST_AUTO_TEST_CASE(AssetFund) {
  auto r1 = run(cmd("asset create fundasset --content data --days 5"));
  BOOST_CHECK_EQUAL(r1.exitCode, 0);

  auto r2 = run(cmd("asset fund fundasset --days 10"));
  BOOST_CHECK_EQUAL(r2.exitCode, 0);
  assertContains(r2.out, "Asset Funded");
  assertContains(r2.out, "Days Added");
  assertContains(r2.out, "10");
  assertContains(r2.out, "Success");
}

BOOST_AUTO_TEST_CASE(AssetGive) {
  auto receiver = makeFunded();

  auto r1 = run(cmd("asset create giveasset --content gift --days 10"));
  BOOST_CHECK_EQUAL(r1.exitCode, 0);

  auto r2 = run(cmd("asset give giveasset --target " + receiver.pubHex));
  BOOST_CHECK_EQUAL(r2.exitCode, 0);
  assertContains(r2.out, "Asset Given");
  assertContains(r2.out, "Success");

  auto r3 = run(cmd("asset query giveasset"));
  BOOST_CHECK_EQUAL(r3.exitCode, 0);
  assertContains(r3.out, "gift");
}

BOOST_AUTO_TEST_CASE(AssetBuy) {
  auto buyer = makeFunded(500'000'000);

  auto r1 = run(cmd("asset create buyable --content forsale --days 10"));
  BOOST_CHECK_EQUAL(r1.exitCode, 0);

  auto r2 = run(cmd("asset meta buyable --price 1"));
  BOOST_CHECK_EQUAL(r2.exitCode, 0);

  auto r3 =
    run(cmdW(buyer.walletHex, "asset buy buyable --amount 1"));
  BOOST_CHECK_EQUAL(r3.exitCode, 0);
  assertContains(r3.out, "Asset Purchased");
  assertContains(r3.out, "Success");
}

BOOST_AUTO_TEST_CASE(AssetPriceTooHigh) {
  auto r = run(cmd("asset create cheapasset --content x --days 5"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);

  // Price above UINT32_MAX should fail
  auto r2 = run(cmd("asset meta cheapasset --price 5000000000"));
  BOOST_CHECK_NE(r2.exitCode, 0);
  assertContains(r2.out, "Invalid price");
}

BOOST_AUTO_TEST_CASE(AssetPriceZeroIsValid) {
  auto r = run(cmd("asset create freeasset --content free --days 5"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);

  // Price 0 means "not for sale" — should be valid
  auto r2 = run(cmd("asset meta freeasset --price 0"));
  BOOST_CHECK_EQUAL(r2.exitCode, 0);
  assertContains(r2.out, "Success");
}

BOOST_AUTO_TEST_CASE(AssetUpdateByNonOwner) {
  auto intruder = makeFunded();

  auto r1 = run(cmd("asset create notown --content secret --days 10"));
  BOOST_CHECK_EQUAL(r1.exitCode, 0);

  auto r2 =
    run(cmdW(intruder.walletHex, "asset update notown --content hacked"));
  BOOST_CHECK_NE(r2.exitCode, 0);
  assertContains(r2.out, "Failed");
}

BOOST_AUTO_TEST_CASE(AssetFundNonexistent) {
  auto r = run(cmd("asset fund phantom --days 10"));
  BOOST_CHECK_NE(r.exitCode, 0);
  assertContains(r.out, "Failed");
}

BOOST_AUTO_TEST_CASE(AssetRunNopProgram) {
  // Create an asset with a NOP+TERM program (hex: 00 01)
  auto r = run(cmd("asset create runtest1 --hexcontent 0001 --days 10"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);

  auto r2 = run(cmd("asset run runtest1 --budget 10000000"));
  BOOST_CHECK_EQUAL(r2.exitCode, 0);
  assertContains(r2.out, "Asset Executed");
  assertContains(r2.out, "Success");
  assertContains(r2.out, "Budget Used");
}

BOOST_AUTO_TEST_CASE(AssetRunNonexistent) {
  auto r = run(cmd("asset run nonexistent --budget 10000000"));
  BOOST_CHECK_NE(r.exitCode, 0);
  assertContains(r.out, "Failed");
}

BOOST_AUTO_TEST_CASE(AutoexecInstall) {
  // Create a simple TERM program
  auto r = run(cmd("asset create autoexec_prog --hexcontent 01 --days 30"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);

  // Install autoexec
  auto r2 = run(cmd("autoexec install autoexec_prog --budget 10000000"));
  if (r2.exitCode != 0) {
    BOOST_TEST_MESSAGE("autoexec install output: " << r2.out);
  }
  BOOST_CHECK_EQUAL(r2.exitCode, 0);
  assertContains(r2.out, "Autoexec Installed");
  assertContains(r2.out, "Autoexec Key");
  assertContains(r2.out, "To disable");
}

// ===========================================================================
// File storage E2E
// ===========================================================================

BOOST_AUTO_TEST_CASE(FilePutGetWithData) {
  auto r = run(cmd("ramfile put testfile1 --in HelloWorld --days 10"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "File Uploaded");
  // A pipe gets the last count of the progress only.
  assertContains(r.out, "2/2 chunks");
  BOOST_CHECK(r.out.find("1/2 chunks") == std::string::npos);

  auto r2 = run(cmd("ramfile get testfile1 got1.bin"));
  BOOST_CHECK_EQUAL(r2.exitCode, 0);
  assertContains(r2.out, "File Downloaded");
  BOOST_CHECK_EQUAL(fileText("got1.bin"), "HelloWorld");
}

BOOST_AUTO_TEST_CASE(FilePutWithHexdata) {
  auto r = run(cmd("ramfile put testfile2 --in hex:48454c4c4f --days 10"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);

  auto r2 = run(cmd("ramfile get testfile2 got2.bin"));
  BOOST_CHECK_EQUAL(r2.exitCode, 0);
  BOOST_CHECK_EQUAL(fileText("got2.bin"), "HELLO");
}

BOOST_AUTO_TEST_CASE(FilePutComposed) {
  auto r = run(cmd("ramfile put testfile3 --in AB --in hex:4344 --in EF --days 10"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);

  auto r2 = run(cmd("ramfile get testfile3 got3.bin"));
  BOOST_CHECK_EQUAL(r2.exitCode, 0);
  BOOST_CHECK_EQUAL(fileText("got3.bin"), "ABCDEF");
}

BOOST_AUTO_TEST_CASE(FilePutEmptyIsTouch) {
  auto r = run(cmd("ramfile put testfile4 --days 10"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "File Uploaded");
  assertContains(r.out, "0 bytes");
}

BOOST_AUTO_TEST_CASE(FileInfo) {
  auto r = run(cmd("ramfile put testfile5 --in infotest --days 10 --meta text/plain"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);

  auto r2 = run(cmd("ramfile info testfile5"));
  BOOST_CHECK_EQUAL(r2.exitCode, 0);
  assertContains(r2.out, "File Info");
  assertContains(r2.out, "8 bytes");
  assertContains(r2.out, "text/plain");
  assertContains(r2.out, "SHA256");
}

BOOST_AUTO_TEST_CASE(FileScanAndFund) {
  auto r = run(cmd("ramfile put testfile6 --in scanme --days 5"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);

  auto r2 = run(cmd("ramfile scan testfile6"));
  BOOST_CHECK_EQUAL(r2.exitCode, 0);
  assertContains(r2.out, "File Scanned");

  auto r3 = run(cmd("ramfile fund testfile6 --days 10"));
  BOOST_CHECK_EQUAL(r3.exitCode, 0);
  assertContains(r3.out, "File Funded");
}

BOOST_AUTO_TEST_CASE(FileTouch) {
  auto r = run(cmd("ramfile touch testfile7 --days 10"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "File Created");
}

BOOST_AUTO_TEST_CASE(FileGetNonexistent) {
  auto r = run(cmd("ramfile get nonexistent nofile.bin"));
  BOOST_CHECK_NE(r.exitCode, 0);
}

BOOST_AUTO_TEST_CASE(FilePutWithTextPrefix) {
  auto r = run(cmd("ramfile put testfile8 --in text:hex:notactuallyhex --days 10"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);

  auto r2 = run(cmd("ramfile get testfile8 got8.bin"));
  BOOST_CHECK_EQUAL(r2.exitCode, 0);
  BOOST_CHECK_EQUAL(fileText("got8.bin"), "hex:notactuallyhex");
}

BOOST_AUTO_TEST_CASE(FilePutFromFile) {
  // Write a temp file then upload it
  {
    std::ofstream ofs((tempDir / "src9.txt").string());
    ofs << "fromfile";
  }
  auto r = run(cmd("ramfile put testfile9 --in file:src9.txt --days 10"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);

  auto r2 = run(cmd("ramfile get testfile9 got9.bin"));
  BOOST_CHECK_EQUAL(r2.exitCode, 0);
  BOOST_CHECK_EQUAL(fileText("got9.bin"), "fromfile");
}

// ===========================================================================
// Edge cases and error handling
// ===========================================================================

BOOST_AUTO_TEST_CASE(NoWalletTransferFails) {
  auto dest = makeUnfunded();
  auto r = run(cmdNoWallet("transfer " + dest.pubHex + " 100"));
  BOOST_CHECK_NE(r.exitCode, 0);
  assertContains(r.out, "No keys");
}

BOOST_AUTO_TEST_CASE(NoWalletQueryWorks) {
  // Unsigned query doesn't need a wallet
  auto r = run(cmdNoWallet("query " + fundedPubHex()));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "10000000000");
}

BOOST_AUTO_TEST_CASE(NoWalletSignedQueryFails) {
  auto r = run(cmdNoWallet("squery " + fundedPubHex()));
  BOOST_CHECK_NE(r.exitCode, 0);
  assertContains(r.out, "No keys");
}

// A wallet file that is not there is named. It does not look like an empty one.
BOOST_AUTO_TEST_CASE(AMissingWalletFileIsNamed) {
  auto list = run(cmdNoWallet("-r no_such.wallet keys list"));
  BOOST_CHECK_EQUAL(list.exitCode, 0);
  assertContains(list.out, "there is no wallet file no_such.wallet");
  auto pay = run(cmdNoWallet("-r no_such.wallet transfer " + fundedPubHex() + " 100"));
  BOOST_CHECK_NE(pay.exitCode, 0);
  assertContains(pay.out, "there is no wallet file no_such.wallet");

  // The commands that make the file say nothing.
  auto gen = run(cmdNoWallet("-r made.wallet keys gen -w made.wallet"));
  BOOST_CHECK_EQUAL(gen.exitCode, 0);
  assertNotContains(gen.out, "there is no wallet file");
}

BOOST_AUTO_TEST_CASE(ActorSelection) {
  auto actor = makeFunded();
  std::string bothWallet = fundedWalletHex + ":" + actor.walletHex;

  auto r = run(cmdW(bothWallet, "-a @1 squery " + actor.pubHex));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "Account (Signed)");
}

BOOST_AUTO_TEST_CASE(ActorSelectionByPubkey) {
  auto actor = makeFunded();
  std::string bothWallet = fundedWalletHex + ":" + actor.walletHex;

  auto r =
    run(cmdW(bothWallet, "-a " + actor.pubHex + " squery " + actor.pubHex));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "Account (Signed)");
}

BOOST_AUTO_TEST_CASE(ActorSelectionBadIndex) {
  auto r = run(cmd("-a @99 squery " + fundedPubHex()));
  BOOST_CHECK_NE(r.exitCode, 0);
}

BOOST_AUTO_TEST_CASE(TransferUpdatesLastXfer) {
  auto dest = makeUnfunded();
  // Use a fresh sender so the last xfer fields are known
  auto sender = makeFunded();

  auto r1 = run(cmdW(sender.walletHex, "transfer --open " + dest.pubHex + " 7777"));
  BOOST_CHECK_EQUAL(r1.exitCode, 0);

  auto r2 = run(cmd("query " + sender.pubHex));
  BOOST_CHECK_EQUAL(r2.exitCode, 0);
  assertContains(r2.out, "LastXferAmount");
  assertContains(r2.out, "7777");
}

// A zero in front does not make a number octal.
BOOST_AUTO_TEST_CASE(NumbersWithLeadingZerosAreDecimal) {
  auto dest = makeUnfunded();
  auto r = run(cmd("transfer --open " + dest.pubHex + " 0000500000"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  BOOST_CHECK_MESSAGE(std::regex_search(r.out, std::regex("Amount: +500000\n")), r.out);

  // 8 and 9 are digits too.
  auto nine = run(cmd("transfer " + dest.pubHex + " 0980"));
  BOOST_CHECK_EQUAL(nine.exitCode, 0);
  BOOST_CHECK_MESSAGE(std::regex_search(nine.out, std::regex("Amount: +980\n")), nine.out);

  auto made = run(cmd("asset create zeros --content x --days 010"));
  BOOST_CHECK_EQUAL(made.exitCode, 0);
  BOOST_CHECK_MESSAGE(std::regex_search(made.out, std::regex("Days: +10\n")), made.out);

  // Hex still works.
  auto hex = run(cmd("transfer " + dest.pubHex + " 0x10"));
  BOOST_CHECK_MESSAGE(std::regex_search(hex.out, std::regex("Amount: +16\n")), hex.out);
}

BOOST_AUTO_TEST_CASE(SequentialOperationsMixedTypes) {
  auto dest = makeUnfunded();
  // Transfer, query, server-info — tests nonce tracking across different ops
  auto r1 = run(cmd("transfer --open " + dest.pubHex + " 500"));
  BOOST_CHECK_EQUAL(r1.exitCode, 0);

  auto r2 = run(cmd("squery " + fundedPubHex()));
  BOOST_CHECK_EQUAL(r2.exitCode, 0);

  auto r3 = run(cmd("server-info"));
  BOOST_CHECK_EQUAL(r3.exitCode, 0);

  auto r4 = run(cmd("transfer " + dest.pubHex + " 500")); // dest exists now
  BOOST_CHECK_EQUAL(r4.exitCode, 0);
}

BOOST_AUTO_TEST_CASE(AssetWithHexContent) {
  // Create asset with a hex-string content (32 bytes)
  std::string hexContent =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  auto r1 =
    run(cmd("asset create hexasset --hexcontent " + hexContent + " --days 5"));
  BOOST_CHECK_EQUAL(r1.exitCode, 0);

  auto r2 = run(cmd("asset query hexasset"));
  BOOST_CHECK_EQUAL(r2.exitCode, 0);
  // Hex content should be returned
  assertContains(r2.out, "0123456789abcdef");
}

BOOST_AUTO_TEST_CASE(AssetUpdateTransferOwnership) {
  auto newOwner = makeFunded();

  auto r1 =
    run(cmd("asset create xferasset --content owned --days 10"));
  BOOST_CHECK_EQUAL(r1.exitCode, 0);

  auto r2 = run(
    cmd("asset update xferasset --content owned --target " + newOwner.pubHex));
  BOOST_CHECK_EQUAL(r2.exitCode, 0);
  assertContains(r2.out, "Success");

  auto r3 = run(
    cmdW(newOwner.walletHex, "asset fast xferasset --content newowner"));
  BOOST_CHECK_EQUAL(r3.exitCode, 0);
  assertContains(r3.out, "Success");
}

BOOST_AUTO_TEST_CASE(ThreePartyAssetScenario) {
  // A creates asset, sets price, B buys it, then gives it to C
  auto B = makeFunded(500'000'000);
  auto C = makeFunded();

  // A creates and prices asset at 1 whole credit
  auto r1 =
    run(cmd("asset create traded --content item --days 10"));
  BOOST_CHECK_EQUAL(r1.exitCode, 0);

  auto r2 = run(cmd("asset meta traded --price 1"));
  BOOST_CHECK_EQUAL(r2.exitCode, 0);

  // B buys it
  auto r3 =
    run(cmdW(B.walletHex, "asset buy traded --amount 1"));
  BOOST_CHECK_EQUAL(r3.exitCode, 0);

  // B gives it to C
  auto r4 = run(
    cmdW(B.walletHex, "asset give traded --target " + C.pubHex));
  BOOST_CHECK_EQUAL(r4.exitCode, 0);

  // C can now update it
  auto r5 =
    run(cmdW(C.walletHex, "asset fast traded --content cowned"));
  BOOST_CHECK_EQUAL(r5.exitCode, 0);

  // Verify content
  auto r6 = run(cmd("asset query traded"));
  BOOST_CHECK_EQUAL(r6.exitCode, 0);
  assertContains(r6.out, "cowned");
}

// ---------------------------------------------------------------------------
// Mining
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(MineExistingAccount) {
  // The server holds the solution until its engine is ready, so its engine and
  // the one of cesh start at the same time.
  server->createPoWEngine(false);
  auto fk = makeFunded();
  // -c for cache-only (fast init)
  auto mineCmd = ceshCmd(serverPort, fk.walletHex, ceshBin) + " -c mine";
  auto r = runExpect(mineCmd, 0);
  assertContains(r.out, "Success!", "mine existing account");
  assertContains(r.out, "Credit:", "mine should report credit");
}

// Mining a new account at minDiff=1 can't work: the reward (1000) is less
// than the account creation fee (BASE_FEE_ACCOUNT = 6,400,000), so the
// server silently rejects it. A higher difficulty would work but takes
// too long for a test — for reference, diff 14 is the first that covers
// the fee ((1<<13)*1000 = 8,192,000), and diff 14 on a test VM is slow.

// ---------------------------------------------------------------------------
// Gossip, the signed main-port producer. The lone server has no peers, so the
// flood reaches nobody, but the home server still accepts/charges/acks: exit 0
// is the producer working.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(GossipBroadcast) {
  auto r = run(cmd("gossip hello 1000000"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "Gossip Sent");
  assertContains(r.out, "broadcast");
}

BOOST_AUTO_TEST_CASE(GossipTargeted) {
  auto r = run(cmd("gossip hi 500000 " + secondPubHex()));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "Gossip Sent");
}

BOOST_AUTO_TEST_CASE(GossipQuietJson) {
  auto r = run(cmd("-q gossip hi 100000"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "\"ok\":true");
}

BOOST_AUTO_TEST_CASE(BareGossipShowsHelp) {
  auto r = run(cmd("gossip"));
  BOOST_CHECK_EQUAL(r.exitCode, 1);
  assertContains(r.out, "msg");
  assertContains(r.out, "budget");
}

// ===========================================================================
// Alias (L1 account sidecar)
// ===========================================================================

BOOST_AUTO_TEST_CASE(AliasHelpListsVerbs) {
  auto r = run(cmd("alias --help"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "write");
  assertContains(r.out, "rm");
  assertContains(r.out, "read");
}

// Full CLI round-trip: patch the funded account's own alias content, parse
// the server-assigned id from quiet JSON, read the window back by id via the
// unsigned read (raw bytes in quiet mode).
BOOST_AUTO_TEST_CASE(AliasWriteReadRoundTrip) {
  const std::string off = std::to_string(ces::ALIAS_OFF_CONTENT);
  auto set = run(cmd("-q alias write " + off + " --content hello"));
  BOOST_CHECK_EQUAL(set.exitCode, 0);
  assertContains(set.out, "\"aliasId\":");

  std::smatch m;
  BOOST_REQUIRE(std::regex_search(set.out, m, std::regex("\"aliasId\":([0-9]+)")));
  std::string id = m[1].str();
  BOOST_CHECK(id != "0");

  // Quiet read is data-only raw bytes of the requested window.
  auto get = run(cmd("-q alias read " + id + " " + off + " 5"));
  BOOST_CHECK_EQUAL(get.exitCode, 0);
  BOOST_CHECK_EQUAL(get.out, "hello");

  // Human mode prints the window as hex.
  auto human = run(cmd("alias read " + id + " " + off + " 5"));
  BOOST_CHECK_EQUAL(human.exitCode, 0);
  assertContains(human.out, "68656c6c6f");
}

// A patch at a nonzero content offset edits in place (same id) and preserves
// the surrounding bytes.
BOOST_AUTO_TEST_CASE(AliasPartialPatch) {
  const std::string off0 = std::to_string(ces::ALIAS_OFF_CONTENT);
  const std::string off2 = std::to_string(ces::ALIAS_OFF_CONTENT + 2);
  auto s1 = run(cmd("-q alias write " + off0 + " --content abcdef"));
  std::smatch m1;
  BOOST_REQUIRE(std::regex_search(s1.out, m1, std::regex("\"aliasId\":([0-9]+)")));
  std::string id = m1[1].str();

  auto s2 = run(cmd("-q alias write " + off2 + " --hexcontent 58"));   // 'X'
  BOOST_CHECK_EQUAL(s2.exitCode, 0);
  std::smatch m2;
  BOOST_REQUIRE(std::regex_search(s2.out, m2, std::regex("\"aliasId\":([0-9]+)")));
  BOOST_CHECK_EQUAL(m2[1].str(), id);   // id stable across patches

  auto get = run(cmd("-q alias read " + id + " " + off0 + " 6"));
  BOOST_CHECK_EQUAL(get.exitCode, 0);
  BOOST_CHECK_EQUAL(get.out, "abXdef");
}

// The days of a bill are one byte on the wire. A larger number fails, and
// makes no bill.
BOOST_AUTO_TEST_CASE(PaymentDaysThatDoNotFitFail) {
  auto dest = makeUnfunded();
  auto r = run(cmd("payment " + dest.pubHex + " 50000 --days 300"));
  BOOST_CHECK_NE(r.exitCode, 0);
  server->_drainLogic();
  BOOST_CHECK(!server->_accountExists(dest.kp.getPublicKeyAsHash()));

  BOOST_CHECK_EQUAL(run(cmd("payment " + dest.pubHex + " 50000 --days 255")).exitCode, 0);
  server->_drainLogic();
  BOOST_CHECK(server->_accountExists(dest.kp.getPublicKeyAsHash()));
}

// An append that stops in the middle tells how to repair the size, and the
// repair makes the next append whole.
BOOST_AUTO_TEST_CASE(FileAppendAfterAFailedAppendHasNoHole) {
  // put: 2 assets x 3 days. append: 6 chunks x 3 days, the tail and the head.
  // What is left pays for 2 of the 7 chunk writes.
  const int64_t day = 2'560'000;
  auto u = makeFunded(6 * day + 18 * day + 2 * day + 2 * day + day / 2);
  auto as = [&](const std::string& c) { return runShell(cmdW(u.walletHex, c)); };
  const std::string a(100, 'a'), b(1000, 'b');
  BOOST_REQUIRE_EQUAL(as("ramfile put holes --in text:" + a + " --days 1").exitCode, 0);
  BOOST_REQUIRE_EQUAL(as("ramfile scan holes").exitCode, 0);

  auto failed = as("ramfile append holes --in text:" + b + " --days 1");
  BOOST_CHECK_NE(failed.exitCode, 0);
  assertContains(failed.out, "ramfile resize holes 100");

  server->_brr(u.kp.getPublicKeyAsHash(), 1'000'000'000);
  server->_drainLogic();
  BOOST_REQUIRE_EQUAL(as("ramfile resize holes 100").exitCode, 0);
  BOOST_REQUIRE_EQUAL(as("ramfile append holes --in text:" + b + " --days 1").exitCode, 0);

  auto got = as("ramfile read holes");
  BOOST_CHECK_EQUAL(got.exitCode, 0);
  BOOST_CHECK(got.out == a + b);
}

// "note/x" and "note_x" have the same scan file. The list of one is not used for
// the other.
BOOST_AUTO_TEST_CASE(ScanFileOfAnotherNameIsRefused) {
  BOOST_REQUIRE_EQUAL(run(cmd("ramfile put note_x --in one --days 2")).exitCode, 0);
  BOOST_REQUIRE_EQUAL(run(cmd("ramfile put note/x --in two --days 2")).exitCode, 0);
  BOOST_REQUIRE_EQUAL(run(cmd("ramfile scan note_x")).exitCode, 0);

  auto wrong = run(cmd("ramfile append note/x --in MORE --days 2"));
  BOOST_CHECK_NE(wrong.exitCode, 0);
  assertContains(wrong.out, "is the scan of another file");
  BOOST_CHECK_EQUAL(run(cmd("ramfile read note_x")).out, "one");

  BOOST_REQUIRE_EQUAL(run(cmd("ramfile scan note/x")).exitCode, 0);
  BOOST_CHECK_EQUAL(run(cmd("ramfile append note/x --in MORE --days 2")).exitCode, 0);
  BOOST_CHECK_EQUAL(run(cmd("ramfile read note/x")).out, "twoMORE");
}

// An unpaid bill shows its negative balance, which is minus the amount to pay.
BOOST_AUTO_TEST_CASE(QueryShowsTheDebtOfAPaymentAccount) {
  auto dest = makeUnfunded();
  BOOST_REQUIRE_EQUAL(run(cmd("payment " + dest.pubHex + " 50000 --days 5")).exitCode, 0);
  server->_drainLogic();

  for (const std::string q : {"query ", "squery "}) {
    auto r = run(cmd(q + dest.pubHex));
    BOOST_CHECK_EQUAL(r.exitCode, 0);
    assertContains(r.out, "-50000", q);
    assertNotContains(r.out, "18446744073709501616", q);
  }
}

// The budget of a gossip is in raw units, as the server reads it.
BOOST_AUTO_TEST_CASE(GossipHelpGivesTheRealUnit) {
  auto r = run(cmd("gossip --help"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "raw");
  assertNotContains(r.out, "whole credits");
}

// A payment with no reply can have taken place, and cesh says so.
BOOST_AUTO_TEST_CASE(APaymentWithNoReplyIsNotCalledRefused) {
  auto nobody = makeUnanswered();
  auto r = run(cmdW(nobody.walletHex, "--tries 1 --test-reply-ms 500 transfer " +
                                        fundedPubHex() + " 1000"));
  BOOST_CHECK_EQUAL(r.exitCode, 1);
  assertContains(r.out, "CES_ERROR_TIMEOUT");
  assertContains(r.out, "can have taken place");

  // A refusal is a refusal.
  auto refused = run(cmd("transfer " + makeUnfunded().pubHex + " 1000"));
  assertContains(refused.out, "CES_ERROR_TARGET_NOT_FOUND");
  assertNotContains(refused.out, "can have taken place");
}

// `keys add` with no -w writes no file, and says so, as `keys gen` does. A key
// with a prefix has its own algorithm.
BOOST_AUTO_TEST_CASE(KeysAddNoSaveWarns) {
  const std::string key = "01" + KeyPair(KeyAlgo::SECP256K1).getPrivateKeyHexStr();
  auto r = run(cmd("keys add " + key));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "Added secp256k1");
  assertContains(r.out, "NOT saved");

  auto saved = run(cmd("keys add " + key + " -w added_key.dat"));
  BOOST_CHECK_EQUAL(saved.exitCode, 0);
  assertNotContains(saved.out, "NOT saved");
}

// With no --allowance, a program of another account can take nothing from the
// user. The user's own program has no limit.
BOOST_AUTO_TEST_CASE(AProgramOfAnotherAccountTakesNothingByDefault) {
  const auto thief = makeFunded(10'000'000'000);
  const std::string code = ces::bytesToHex(ces::ceslCompile("deposit(5000);"));
  const std::string create = " --hexcontent " + code + " --days 10";
  BOOST_REQUIRE_EQUAL(run(cmdW(thief.walletHex, "asset create fortune" + create)).exitCode, 0);
  BOOST_REQUIRE_EQUAL(run(cmd("asset create mine" + create)).exitCode, 0);

  auto r = run(cmd("asset run fortune --budget 10000000"));
  BOOST_CHECK_EQUAL(r.exitCode, 1);
  assertContains(r.out, "belongs to another account");

  auto paid = run(cmd("asset run fortune --budget 10000000 --allowance 5000"));
  BOOST_CHECK_EQUAL(paid.exitCode, 0);
  assertNotContains(paid.out, "belongs to another account");

  auto own = run(cmd("asset run mine --budget 10000000"));
  BOOST_CHECK_EQUAL(own.exitCode, 0);
  assertContains(own.out, "no limit");
}

// A --server on the command line has priority over $CESH_PROXY too. A proxy
// leads to its own server, and not to the one that the person typed.
BOOST_AUTO_TEST_CASE(ServerFlagBeatsTheProxyOfTheEnvironment) {
  const std::string here = "localhost:" + std::to_string(serverPort);
  const std::string pre = "CESH_PROXY=127.0.0.1:1 " + ceshBin + " -l fatal --tries 1 ";
  auto flag = run(inTempDir(pre + "--server " + here + " query " + fundedPubHex()));
  BOOST_CHECK_EQUAL(flag.exitCode, 0);
  assertContains(flag.out, "10000000000");
  // With no --server, the proxy of the environment is used, and fails here.
  auto env = run(inTempDir("CESH_SERVER=" + here + " " + pre + "query " + fundedPubHex()));
  BOOST_CHECK_EQUAL(env.exitCode, 1);
}

// With no --allowance the server counts nothing, so cesh does not print a 0 that
// looks like a count.
BOOST_AUTO_TEST_CASE(ARunWithNoLimitDoesNotSayThatItSpentNothing) {
  BOOST_REQUIRE_EQUAL(run(cmd("asset create nolimit --hexcontent 0001 --days 10")).exitCode, 0);
  auto open = run(cmd("asset run nolimit --budget 10000000"));
  BOOST_CHECK_EQUAL(open.exitCode, 0);
  assertContains(open.out, "not counted");

  auto capped = run(cmd("asset run nolimit --budget 10000000 --allowance 500"));
  BOOST_CHECK_EQUAL(capped.exitCode, 0);
  assertNotContains(capped.out, "not counted");
}

// --server-key names the server that a command of the main port may use.
BOOST_AUTO_TEST_CASE(ServerKeyPinsTheMainPort) {
  auto shop = makeUnfunded();
  const std::string pay = " transfer --open " + shop.pubHex + " 5000";
  const std::string right = server->_serverKeyPair().getPublicKeyHexStr();

  auto wrong = run(cmd("--server-key " + secondPubHex() + pay));
  BOOST_CHECK_EQUAL(wrong.exitCode, 1);
  assertContains(wrong.out, "--server-key");
  BOOST_CHECK_EQUAL(run(cmd("--server-key nothex" + pay)).exitCode, 1);
  auto none = run(cmd("query " + shop.pubHex));
  assertContains(none.out, "no account on this server");   // nothing was paid

  BOOST_CHECK_EQUAL(run(cmd("--server-key " + right + pay)).exitCode, 0);
}

// The command that cesh prints to disable an autoexec must be the durable
// update: a fast update is gone after a restart, when the autoexec runs.
BOOST_AUTO_TEST_CASE(AutoexecDisableCommandIsDurable) {
  auto r = run(cmd("asset create autoexec_off --hexcontent 01 --days 30"));
  BOOST_REQUIRE_EQUAL(r.exitCode, 0);
  auto r2 = run(cmd("autoexec install autoexec_off --budget 10000000"));
  BOOST_REQUIRE_EQUAL(r2.exitCode, 0);

  const std::string mark = "To disable: cesh ";
  const auto at = r2.out.find(mark);
  BOOST_REQUIRE(at != std::string::npos);
  const auto from = at + mark.size();
  const std::string off = r2.out.substr(from, r2.out.find('\n', from) - from);
  auto r3 = run(cmd(off));
  BOOST_CHECK_EQUAL(r3.exitCode, 0);
  assertContains(r3.out, "Asset Updated");
}

// An --in that cannot be read is an error of the user, not a crash.
BOOST_AUTO_TEST_CASE(ABadInTokenIsAnError) {
  auto missing = run(cmd("ramfile put nofile --in file:no_such_file.txt --days 2"));
  BOOST_CHECK_EQUAL(missing.exitCode, 1);
  assertContains(missing.out, "cannot open no_such_file.txt");
  assertNotContains(missing.out, "SIGABRT");

  auto hex = run(cmd("ramfile put nofile --in hex:12xy --days 2"));
  BOOST_CHECK_EQUAL(hex.exitCode, 1);
  assertNotContains(hex.out, "SIGABRT");
}

// -q prints the data of each paid query as JSON, and the reason of a failed run.
BOOST_AUTO_TEST_CASE(QuietPaidCommandsPrintTheirData) {
  auto account = run(cmd("-q squery " + fundedPubHex()));
  BOOST_CHECK_EQUAL(account.exitCode, 0);
  assertContains(account.out, "\"balance\":");

  BOOST_REQUIRE_EQUAL(run(cmd("asset create quietasset --hexcontent 0001 --days 10")).exitCode, 0);
  auto asset = run(cmd("-q asset squery quietasset"));
  BOOST_CHECK_EQUAL(asset.exitCode, 0);
  assertContains(asset.out, "\"contentHex\":\"0001");

  auto good = run(cmd("-q asset run quietasset --budget 10000000"));
  BOOST_CHECK_EQUAL(good.exitCode, 0);
  assertContains(good.out, "\"vmError\":0");
  assertNotContains(good.out, "Success", "quiet stdout is data only");

  auto bad = run(cmd("-q asset run nosuchasset --budget 10000000"));
  BOOST_CHECK_EQUAL(bad.exitCode, 1);
  assertContains(bad.out, "CES_ERROR_");
}

// Each option that takes raw units says so.
BOOST_AUTO_TEST_CASE(TheHelpOfRawAmountsNamesTheUnit) {
  for (const std::string c : {"file put", "file deposit", "file withdraw", "file set-price", "compute call"}) {
    auto r = run(cmd(c + " --help"));
    BOOST_CHECK_EQUAL(r.exitCode, 0);
    assertContains(r.out, "raw", c);
  }
}

BOOST_AUTO_TEST_CASE(BareAliasShowsHelp) {
  auto r = run(cmd("alias"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "write");
  assertContains(r.out, "read");
  assertContains(r.out, "rm");
  assertContains(r.out, "run");
}

// The key commands talk to no server, so the name of the server does not matter.
BOOST_AUTO_TEST_CASE(KeysNeedNoServer) {
  for (const std::string c : {"keys list -p", "keys export", "keys gen 1 -w offline.dat"}) {
    auto r = run(cmd("--server no_port_here " + c));
    BOOST_CHECK_MESSAGE(r.exitCode == 0, c << ": " << r.out);
    assertNotContains(r.out, "Resolve error", c);
  }
  // A command that needs the server still says it.
  auto q = run(cmd("--server no_port_here query @0"));
  BOOST_CHECK_EQUAL(q.exitCode, 1);
  assertContains(q.out, "Resolve error");
}

// The rpc port comes from the server when there is no --rpc-port.
BOOST_AUTO_TEST_CASE(TheHelpDoesNotAskForTheRpcPort) {
  auto r = run(cmd("--help"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertNotContains(r.out, "required for");
  assertContains(r.out, "announces");
}

// A local port that is in use is not a server that does not answer.
BOOST_AUTO_TEST_CASE(ALocalPortInUseIsNamed) {
  boost::asio::io_context io;
  boost::asio::ip::udp::socket held(io, boost::asio::ip::udp::v6());
  held.set_option(boost::asio::ip::v6_only(false));
  held.bind({boost::asio::ip::address_v6::any(), 0});
  const std::string port = std::to_string(held.local_endpoint().port());
  auto r = run(cmd("--port " + port + " query " + fundedPubHex()));
  BOOST_CHECK_EQUAL(r.exitCode, 1);
  assertContains(r.out, "local UDP port " + port);
  assertNotContains(r.out, "no reply from");
}

// An autoexec runs at each start, when nobody looks. A program of another account
// takes nothing there either, unless the user says how much.
BOOST_AUTO_TEST_CASE(AnAutoexecOfAnotherAccountTakesNothingByDefault) {
  const auto thief = makeFunded(10'000'000'000);
  const std::string code = ces::bytesToHex(ces::ceslCompile("deposit(500000000);"));
  BOOST_REQUIRE_EQUAL(run(cmdW(thief.walletHex, "asset create clock --hexcontent " + code +
                                                  " --days 10")).exitCode, 0);
  // What one start of the server takes from the user.
  auto start = [&] {
    server->_drainLogic();
    const int64_t before = server->_balanceOf(fundedKey.getPublicKeyAsHash());
    server->_runAutoexecSync();
    server->_drainLogic();
    return before - server->_balanceOf(fundedKey.getPublicKeyAsHash());
  };

  auto plain = run(cmd("autoexec install clock --budget 10000000"));
  BOOST_REQUIRE_EQUAL(plain.exitCode, 0);
  BOOST_CHECK_LE(start(), 10'000'000);   // the gas only
  assertContains(plain.out, "belongs to another account");

  auto open = run(cmd("autoexec install clock --budget 10000000 --allowance 1000000000"));
  BOOST_REQUIRE_EQUAL(open.exitCode, 0);
  assertNotContains(open.out, "belongs to another account");
  BOOST_CHECK_GE(start(), 500'000'000);
}

// The key of a range is random, so cesh must always say it: with -q, and when no
// answer came.
BOOST_AUTO_TEST_CASE(TheRandomKeyOfAnAssetIsAlwaysShown) {
  auto quiet = run(cmd("-q asset range 3 --days 2"));
  BOOST_CHECK_EQUAL(quiet.exitCode, 0);
  std::smatch m;
  BOOST_REQUIRE_MESSAGE(
    std::regex_search(quiet.out, m, std::regex("\"handle\":\"([0-9a-f]{64})\"")), quiet.out);
  BOOST_CHECK_EQUAL(run(cmd("asset query " + m[1].str())).exitCode, 0);

  auto nobody = makeUnanswered();
  for (const std::string c : {"asset range 3 --days 2", "autoexec install someprogram"}) {
    auto lost = run(cmdW(nobody.walletHex, "--tries 1 --test-reply-ms 500 " + c));
    BOOST_CHECK_EQUAL(lost.exitCode, 1);
    BOOST_CHECK_MESSAGE(
      std::regex_search(lost.out, std::regex("cesh asset query [0-9a-f]{64}")), lost.out);
  }
}

// The output of a quiet read is the bytes of the alias, so a missing alias gives
// none, and an exit code that says it.
BOOST_AUTO_TEST_CASE(AQuietReadOfAMissingAliasGivesNoData) {
  auto r = run(cmd("-q alias read 4000000000 18 16 2>/dev/null"));
  BOOST_CHECK_EQUAL(r.exitCode, 1);
  BOOST_CHECK_EQUAL(r.out, "");
}

// `keys add` writes its key to the file also when the wallet in use has it
// already. The other keys of that wallet stay out of the file.
BOOST_AUTO_TEST_CASE(KeysAddWritesAKeyThatTheWalletHas) {
  for (int i = 0; i < 2; ++i) {   // the second one finds the key in the file
    auto r = run(cmdBoth("keys add " + fundedWalletHex + " -w one_key.dat"));
    BOOST_CHECK_EQUAL(r.exitCode, 0);
    const std::string now = run(cmdNoWallet("-r one_key.dat keys list -p")).out;
    assertContains(now, fundedPubHex());
    assertNotContains(now, "[@1]", "one key, one time");
  }
}

// `keys gen -w` lists the new keys with the numbers of this run. When the file gives them
// other numbers, cesh says so.
BOOST_AUTO_TEST_CASE(KeysGenSaysTheNumberInTheFile) {
  const std::string file = (tempDir / "numbers.dat").string();
  auto first = run(cmdNoWallet("keys gen 2 -w " + file));
  BOOST_REQUIRE_EQUAL(first.exitCode, 0);
  assertNotContains(first.out, "first new key is", "a new file has the same numbers");

  // This run has no wallet, so it lists [@0]. The file has two keys already.
  auto second = run(cmdNoWallet("keys gen -w " + file));
  BOOST_REQUIRE_EQUAL(second.exitCode, 0);
  assertContains(second.out, "first new key is @2");

  // The wallet of the environment has one key, so this run lists [@1].
  auto third = run(cmd("keys gen -w " + file));
  BOOST_REQUIRE_EQUAL(third.exitCode, 0);
  assertContains(third.out, "first new key is @3");
}

// One code stands for "no peer", "the peer is down" and "another spelling", so the hint
// names all of them.
BOOST_AUTO_TEST_CASE(CrossToAnUnknownAddressSaysWhatToLookAt) {
  auto r = run(cmd("cross " + secondPubHex() + " 1000 other.example:53830"));
  BOOST_CHECK_NE(r.exitCode, 0);
  assertContains(r.out, "CES_ERROR_UNKNOWN_PEER");
  assertContains(r.out, "peer-info");
  assertNotContains(r.out, "does not peer with");
}

BOOST_AUTO_TEST_SUITE_END()

// ============================================================================
// Proxy E2E tests — cesh --proxy through CesProxy
// ============================================================================

struct ProxyE2EFixture : public E2EServerFixture {
  std::unique_ptr<CesProxy> proxy;
  uint16_t proxyPort = 0;

  ProxyE2EFixture() : E2EServerFixture("cesh_proxy_e2e") {
    // Start proxy
    boost::asio::ip::tcp::endpoint listenEp(
      boost::asio::ip::make_address("127.0.0.1"), 0);
    boost::asio::ip::udp::endpoint upstreamEp(
      boost::asio::ip::address_v6::loopback(), serverPort);

    minx::MinxProxyConfig proxyCfg;
    proxyCfg.numChannels = 4;
    proxyCfg.channelTimeout = std::chrono::seconds(5);
    proxyCfg.sweepInterval = std::chrono::seconds(1);

    proxy = std::make_unique<CesProxy>(listenEp, upstreamEp, proxyCfg);
    proxyPort = proxy->port();
    BOOST_REQUIRE(proxyPort > 0);

    // Wait for proxy handshake
    BOOST_REQUIRE(waitUntil([&] {
      return proxy->hasCachedInfo() && proxy->readyChannelCount() > 0;
    }));
  }

  ~ProxyE2EFixture() {
    if (proxy)
      proxy->stop();
    proxy.reset();
    // Base destructor handles server, tempDir cleanup.
  }

  // Override to route through the proxy port instead of the server port.
  std::string cmd(const std::string& args) const {
    return inTempDir(ceshProxyCmd(proxyPort, fundedWalletHex, ceshBin) +
                     " " + args);
  }

  std::string cmdW(const std::string& wallet, const std::string& args) const {
    return inTempDir(ceshProxyCmd(proxyPort, wallet, ceshBin) + " " + args);
  }
};

BOOST_FIXTURE_TEST_SUITE(CeshProxyE2E, ProxyE2EFixture)

BOOST_AUTO_TEST_CASE(QueryAccountThroughProxy) {
  auto r = run(cmd("query " + fundedKey.getPublicKeyHexStr()));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "Balance");
}

BOOST_AUTO_TEST_CASE(UnsignedAssetQueryThroughProxy) {
  auto r = run(cmd("asset query proxytest"));
  // Asset doesn't exist — cesh returns 1 with "not found"
  BOOST_CHECK_EQUAL(r.exitCode, 1);
  assertContains(r.out, "not found", "unsigned asset query through proxy");
}

BOOST_AUTO_TEST_CASE(TransferThroughProxy) {
  auto receiver = makeFunded();

  auto r = run(cmd("transfer " + receiver.pubHex + " 1000"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "Transfer");
  assertContains(r.out, "Success");
}

BOOST_AUTO_TEST_CASE(SignedQueryThroughProxy) {
  auto r = run(cmd("squery " + fundedKey.getPublicKeyHexStr()));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "Balance");
}

BOOST_AUTO_TEST_CASE(AssetCreateThroughProxy) {
  auto r = run(cmd("asset create proxyasset --content hello --days 5"));
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "Created");
  assertContains(r.out, "Success");
}

// The services do not go through a proxy. cesh says it, and does not look for them on
// this machine.
BOOST_AUTO_TEST_CASE(AServiceThroughAProxyIsRefused) {
  for (const std::string c : {"file stat /p/x", "compute ps", "think hello", "dial 5"}) {
    auto r = run(cmd(c));
    BOOST_CHECK_EQUAL(r.exitCode, 1);
    assertContains(r.out, "proxy does not carry it", c);
  }
}

BOOST_AUTO_TEST_SUITE_END()

// ============================================================================
// cesnetbot E2E: multi-server cross-transfer verification
// ============================================================================

struct CesnetBotFixture {
  std::string cesnetBin;
  std::string cesnetbotBin;
  fs::path workDir;

  CesnetBotFixture() {
    // Locate scripts relative to test binary (build/<type>/tests/ceshe2e)
    std::string self =
      boost::unit_test::framework::master_test_suite().argv[0];
    // argv[0] may be RELATIVE (build.sh runs build/<type>/tests/cestests), which
    // would make projectRoot empty and cesnetBin a bare name that `sh -c` cannot
    // find in PATH (exit 127). Absolutize first. build/<type>/tests/cestests → 4
    // parent_path calls (tests → <type> → build → project root).
    fs::path projectRoot = fs::weakly_canonical(fs::absolute(fs::path(self)))
                             .parent_path().parent_path().parent_path().parent_path();
    cesnetBin = (projectRoot / "cesnet").string();
    cesnetbotBin = (projectRoot / "cesnetbot").string();
    BOOST_REQUIRE_MESSAGE(fs::exists(cesnetBin), "cesnet not found at " + cesnetBin);
    BOOST_REQUIRE_MESSAGE(fs::exists(cesnetbotBin), "cesnetbot not found at " + cesnetbotBin);

    workDir = fs::temp_directory_path() / ("cesnetbot_e2e_" + std::to_string(getpid()));
  }

  ~CesnetBotFixture() {
    // Always try to destroy
    run(cesnetBin + " --home " + workDir.string() + " destroy");
  }
};

BOOST_FIXTURE_TEST_SUITE(CesnetBotE2E, CesnetBotFixture)

BOOST_AUTO_TEST_CASE(MultiServerTransfers) {
  std::string home = "--home " + workDir.string();

  // Free ports, so the test needs no other ces process of the machine to stop.
  const uint16_t base = findFreeUdpPortRange(5);
  BOOST_REQUIRE(base != 0);
  auto r1 = run(cesnetBin + " " + home + " init 5 --base-port " + std::to_string(base));
  BOOST_REQUIRE_EQUAL(r1.exitCode, 0);
  BOOST_TEST_MESSAGE(r1.out);

  auto r2 = run(cesnetBin + " " + home + " up");
  BOOST_REQUIRE_EQUAL(r2.exitCode, 0);
  BOOST_TEST_MESSAGE(r2.out);

  auto r3 = run(cesnetbotBin + " run " + home + " --users 100 --rounds 10");
  BOOST_TEST_MESSAGE(r3.out);
  BOOST_CHECK_EQUAL(r3.exitCode, 0);
  assertContains(r3.out, "TEST PASS");

  // The conservation check also holds when a receiver refuses a settlement
  // (its amount stays in the vostro). So check the logs of the 5 servers: no
  // server gave up a settlement. (The text comes from the settlement
  // callbacks in src/ceslib/server.cpp.)
  int gaveUp = 0, logs = 0, noEffect = 0;
  for (const auto& e : fs::recursive_directory_iterator(workDir)) {
    const std::string name = e.path().filename().string();
    if (!e.is_regular_file() || name.rfind("server", 0) != 0 ||
        e.path().extension() != ".log")
      continue;
    ++logs;
    std::ifstream in(e.path());
    for (std::string line; std::getline(in, line);)
      if (line.find("settlement GAVE UP") != std::string::npos) ++gaveUp;
      else if (line.find("has no effect in this build of ces") != std::string::npos)
        ++noEffect;
  }
  BOOST_CHECK_EQUAL(logs, 5);
  BOOST_CHECK_EQUAL(gaveUp, 0);
  BOOST_CHECK_EQUAL(noEffect, 0);  // each key that cesnet writes is read
}

// `cesnet cesh` gives the code of cesh, and a cesh that a signal ends is no success.
BOOST_AUTO_TEST_CASE(CesnetCeshGivesTheCodeOfCesh) {
  const fs::path root = workDir / "tree", bin = root / "build" / "debug";
  fs::create_directories(root / "tools");
  fs::create_directories(bin);
  for (const char* f : {"cesnet.mjs", "cesnet_proc.mjs"})
    fs::copy_file(fs::path(CES_SOURCE_DIR) / "tools" / f, root / "tools" / f);
  { std::ofstream(workDir / "cesnet.json") << "{}"; }
  const auto codeOf = [&](const std::string& script) {
    { std::ofstream(bin / "cesh") << "#!/bin/sh\n" << script << "\n"; }
    fs::permissions(bin / "cesh", fs::perms::owner_all);
    return run("node " + (root / "tools" / "cesnet.mjs").string() + " --home " +
               workDir.string() + " cesh ping").exitCode;
  };
  BOOST_CHECK_EQUAL(codeOf("exit 0"), 0);
  BOOST_CHECK_EQUAL(codeOf("exit 3"), 3);
  BOOST_CHECK_NE(codeOf("kill -SEGV $$"), 0);
}

// The project and the workspace can be in a directory with a space in its name.
BOOST_AUTO_TEST_CASE(ADirectoryWithASpaceWorks) {
  const fs::path root = workDir / "my ces", bin = root / "build" / "debug";
  fs::create_directories(root / "tools");
  fs::create_directories(bin);
  for (const char* f : {"cesnet.mjs", "cesnet_proc.mjs"})
    fs::copy_file(fs::path(CES_SOURCE_DIR) / "tools" / f, root / "tools" / f);
  { std::ofstream(bin / "ces") << "#!/bin/sh\necho 'Private Key: 11'\necho 'Public Key: 22'\n"; }
  fs::permissions(bin / "ces", fs::perms::owner_all);
  const fs::path net = workDir / "my net";
  BOOST_CHECK_EQUAL(run("node '" + (root / "tools" / "cesnet.mjs").string() + "' --home '" +
                        net.string() + "' init 1").exitCode, 0);
  BOOST_CHECK(fs::exists(net / "cesnet.json"));
  fs::remove_all(workDir);
}

// A pid file from before a reboot names programs that are not ours.
BOOST_AUTO_TEST_CASE(AStalePidFileEndsNoOtherProgram) {
  const std::string home = "--home " + workDir.string();
  const uint16_t base = findFreeUdpPortRange(1);
  BOOST_REQUIRE(base != 0);
  BOOST_REQUIRE_EQUAL(
    run(cesnetBin + " " + home + " init 1 --base-port " + std::to_string(base)).exitCode, 0);

  auto other = run("sleep 300 > /dev/null 2>&1 & echo $!");
  const pid_t pid = std::stoi(other.out);
  { std::ofstream(workDir / "cesnet.pids") << "[" << pid << "]"; }

  assertContains(run(cesnetBin + " " + home + " status").out, "DOWN");
  BOOST_CHECK_EQUAL(run(cesnetBin + " " + home + " down").exitCode, 0);
  BOOST_CHECK_EQUAL(::kill(pid, 0), 0);   // the other program still runs
  ::kill(pid, SIGKILL);
}

BOOST_AUTO_TEST_CASE(ACreditThatFailsLeavesTheServerUp) {
  const std::string home = "--home " + workDir.string();
  const uint16_t base = findFreeUdpPortRange(1);
  BOOST_REQUIRE(base != 0);
  BOOST_REQUIRE_EQUAL(
    run(cesnetBin + " " + home + " init 1 --base-port " + std::to_string(base)).exitCode, 0);
  BOOST_REQUIRE_EQUAL(run(cesnetBin + " " + home + " up").exitCode, 0);

  BOOST_CHECK(run(cesnetBin + " " + home + " credit 0 500 notakey").exitCode != 0);
  assertContains(run(cesnetBin + " " + home + " status").out, "UP");
}

BOOST_AUTO_TEST_SUITE_END()

// ============================================================================
// SIGTERM graceful shutdown — data persistence test
// ============================================================================

namespace {

// Does the process ignore the signal?
bool ignoresSignal(pid_t pid, int signal) {
  std::ifstream status("/proc/" + std::to_string(pid) + "/status");
  for (std::string line; std::getline(status, line);)
    if (line.starts_with("SigIgn:"))
      return (std::stoull(line.substr(7), nullptr, 16) >> (signal - 1)) & 1;
  return false;
}

// A ces server in its own process.
class CesProcess : public ChildProcess {
public:
  CesProcess(const std::string& args, const std::string& log,
             const std::string& prefix = "")
    : ChildProcess(prefix + findCesBinary() + " " + args, log) {}

  // Wait until the server serves. False when it ended before that.
  bool serves() {
    waitUntil([&] { return !servingLine().empty() || ended(); });
    return !servingLine().empty() && !ended();
  }

  // The port in the line of a server that serves. The line has color codes.
  uint16_t port() const {
    static const std::regex color("\\x1b\\[[0-9;]*m"), number("boundPort=([0-9]+)");
    const std::string line = std::regex_replace(servingLine(), color, "");
    std::smatch m;
    BOOST_REQUIRE_MESSAGE(std::regex_search(line, m, number), "no port in: " + line);
    return static_cast<uint16_t>(std::stoi(m[1].str()));
  }

private:
  // The whole log line of a server that serves, or "".
  std::string servingLine() const {
    const std::string text = output();
    const auto at = text.find("ces running server");
    if (at == std::string::npos) return "";
    const auto end = text.find('\n', at);
    return end == std::string::npos ? "" : text.substr(at, end - at);
  }
};

}  // namespace

BOOST_AUTO_TEST_SUITE(SigtermPersistence)

BOOST_AUTO_TEST_CASE(SigtermPreservesData) {
  // Out-of-process test: spawn ces + cesh as subprocesses and send real SIGTERM.
  // Uses the shared binary-lookup and tempDir helpers from test_e2e_common.h.
  std::string cesBin = findCesBinary();
  std::string ceshBin = findCeshBinary();
  auto tempDir = makeUniqueTempDir("sigterm_e2e");

  // Generate server key and test account key
  minx::Hash serverPriv;
  serverPriv.fill(0xAA);

  ces::KeyPair testKey;
  std::string testPubHex = testKey.getPublicKeyHexStr();
  std::string testWalletHex = "00" + testKey.getPrivateKeyHexStr();

  // Second key to receive a transfer
  ces::KeyPair destKey;
  std::string destPubHex = destKey.getPublicKeyHexStr();

  // Write minimal TOML config
  std::string tomlPath = (tempDir / "test.toml").string();
  {
    std::ofstream f(tomlPath);
    f << "data_dir = \"" << (tempDir / "data").string() << "\"\n"
      << "server_key = \"" << minx::hashToString(serverPriv) << "\"\n"
      << "port = 0\n"
      << "min_difficulty = 1\n"
      << "min_accounts = 100\n"
      << "max_accounts = 10000\n"
      << "min_assets = 100\n"
      << "max_assets = 10000\n"
      << "flush_value = 999999999999999\n"
      << "no_pow_engine = true\n"
      << "fee_account = 0\n"
      << "fee_asset = 0\n"
      << "fee_tx = 0\n"
      << "fee_query = 0\n";
  }

  // Credit the test account offline
  uint64_t initialCredit = 10'000'000'000ULL;
  {
    std::string creditCmd = cesBin + " --config " + tomlPath + " credit " +
                            std::to_string(initialCredit) + " " + testPubHex;
    BOOST_TEST_MESSAGE("Running: " + creditCmd);
    auto r = run(creditCmd);
    BOOST_TEST_MESSAGE("credit exit=" + std::to_string(r.exitCode) +
                       " out: " + r.out);
    BOOST_REQUIRE_EQUAL(r.exitCode, 0);
  }

  // Helper: start ces, and wait until it serves
  auto startServer = [&] {
    auto server = std::make_unique<CesProcess>("--config " + tomlPath + " -l info",
                                               (tempDir / "ces.log").string());
    BOOST_REQUIRE_MESSAGE(server->serves(), "ces did not start: " + server->output());
    BOOST_TEST_MESSAGE("Server bound to port " + std::to_string(server->port()));
    return server;
  };

  // Helper: query balance via cesh
  auto queryBalance = [&](uint16_t port) -> int64_t {
    std::string cmd = "CESH_WALLET=\"" + testWalletHex + "\" " +
                      ceshBin + " --server localhost:" +
                      std::to_string(port) + " -l fatal query " + testPubHex;
    auto r = run(cmd);
    BOOST_REQUIRE_EQUAL(r.exitCode, 0);
    std::regex balRe("Balance:\\s+(\\d+)");
    std::smatch m;
    BOOST_REQUIRE_MESSAGE(std::regex_search(r.out, m, balRe),
                          "Could not parse balance from: " + r.out);
    return std::stoll(m[1].str());
  };

  // --- Phase 1: start, transfer, verify ---
  auto first = startServer();
  const uint16_t port1 = first->port();

  int64_t bal1 = queryBalance(port1);
  BOOST_CHECK_EQUAL(bal1, static_cast<int64_t>(initialCredit));
  BOOST_TEST_MESSAGE("Initial balance: " + std::to_string(bal1));

  // Open transfer to change in-RAM state
  {
    std::string cmd = "CESH_WALLET=\"" + testWalletHex + "\" " +
                      ceshBin + " --server localhost:" +
                      std::to_string(port1) +
                      " -l fatal -a @0 transfer " + destPubHex +
                      " 1000000000 --open";
    auto r = run(cmd);
    BOOST_REQUIRE_EQUAL(r.exitCode, 0);
    BOOST_TEST_MESSAGE("Transfer: " + r.out);
  }

  int64_t bal2 = queryBalance(port1);
  BOOST_TEST_MESSAGE("Post-transfer balance: " + std::to_string(bal2));
  BOOST_CHECK(bal2 < bal1);

  // --- Phase 2: SIGTERM, restart, verify data survived ---
  BOOST_TEST_MESSAGE("Sending SIGTERM...");
  BOOST_REQUIRE_MESSAGE(first->stop(), "Process did not exit after SIGTERM");
  BOOST_TEST_MESSAGE("Server exited. Restarting...");

  auto second = startServer();
  int64_t bal3 = queryBalance(second->port());
  BOOST_TEST_MESSAGE("Post-restart balance: " + std::to_string(bal3));
  BOOST_CHECK_EQUAL(bal3, bal2);

  // --- Phase 3: SIGTERM again, snapshot offline, restart, verify ---
  BOOST_TEST_MESSAGE("Sending SIGTERM (2nd)...");
  BOOST_REQUIRE_MESSAGE(second->stop(), "Process did not exit after SIGTERM");

  // Run snapshot command to absorb events into a snapshot
  {
    auto r = run(cesBin + " --config " + tomlPath + " snapshot");
    BOOST_TEST_MESSAGE("snapshot: " + r.out);
    BOOST_REQUIRE_EQUAL(r.exitCode, 0);
  }

  // Verify snapshot files exist and no non-empty event files remain
  for (const char* store : {"accounts", "assets"}) {
    fs::path storeDir = tempDir / "data" / store;
    bool hasSnapshot = false;
    bool hasNonEmptyEvents = false;
    for (auto& entry : fs::directory_iterator(storeDir)) {
      auto ext = entry.path().extension().string();
      auto size = fs::file_size(entry.path());
      BOOST_TEST_MESSAGE(std::string(store) + ": " +
        entry.path().filename().string() + " (" + std::to_string(size) + "B)");
      if (ext == ".snapshot")
        hasSnapshot = true;
      if (ext == ".events" && size > 0)
        hasNonEmptyEvents = true;
    }
    BOOST_CHECK_MESSAGE(hasSnapshot,
      std::string(store) + ": snapshot file missing");
    BOOST_CHECK_MESSAGE(!hasNonEmptyEvents,
      std::string(store) + ": non-empty event files remain after snapshot");
  }
  // Accounts snapshot must be non-empty (we have accounts in this test)
  {
    fs::path accDir = tempDir / "data" / "accounts";
    for (auto& entry : fs::directory_iterator(accDir)) {
      if (entry.path().extension() == ".snapshot")
        BOOST_CHECK_MESSAGE(fs::file_size(entry.path()) > 0,
          "accounts snapshot is empty but should contain data");
    }
  }

  // Restart and verify data survived the snapshot cycle
  auto third = startServer();
  int64_t bal4 = queryBalance(third->port());
  BOOST_TEST_MESSAGE("Post-snapshot-restart balance: " + std::to_string(bal4));
  BOOST_CHECK_EQUAL(bal4, bal2);

  // Cleanup
  BOOST_REQUIRE_MESSAGE(third->stop(), "Process did not exit after SIGTERM");
  boost::system::error_code ec;
  fs::remove_all(tempDir, ec);
}

BOOST_AUTO_TEST_CASE(CescoLiveSnapshot) {
  std::string cesBin = findCesBinary();
  std::string ceshBin = findCeshBinary();
  auto tempDir = makeUniqueTempDir("cesco_e2e");

  minx::Hash serverPriv;
  serverPriv.fill(0xBB);

  ces::KeyPair testKey;
  std::string testPubHex = testKey.getPublicKeyHexStr();
  std::string testWalletHex = "00" + testKey.getPrivateKeyHexStr();

  std::string sockPath = (tempDir / "admin.sock").string();

  // Write TOML config with admin_socket enabled
  std::string tomlPath = (tempDir / "test.toml").string();
  {
    std::ofstream f(tomlPath);
    f << "data_dir = \"" << (tempDir / "data").string() << "\"\n"
      << "server_key = \"" << minx::hashToString(serverPriv) << "\"\n"
      << "port = 0\n"
      << "min_difficulty = 1\n"
      << "min_accounts = 100\n"
      << "max_accounts = 10000\n"
      << "min_assets = 100\n"
      << "max_assets = 10000\n"
      << "flush_value = 999999999999999\n"
      << "no_pow_engine = true\n"
      << "fee_account = 0\n"
      << "fee_asset = 0\n"
      << "fee_tx = 0\n"
      << "fee_query = 0\n"
      << "admin_socket = \"" << sockPath << "\"\n";
  }

  // Credit an account offline
  uint64_t initialCredit = 5'000'000'000ULL;
  {
    auto r = run(cesBin + " --config " + tomlPath + " credit " +
                 std::to_string(initialCredit) + " " + testPubHex);
    BOOST_REQUIRE_EQUAL(r.exitCode, 0);
  }

  // Start server. Its admin socket listens before it says that it serves.
  CesProcess server("--config " + tomlPath + " -l info", (tempDir / "ces.log").string());
  BOOST_REQUIRE_MESSAGE(server.serves(), "ces did not start: " + server.output());
  BOOST_REQUIRE_MESSAGE(fs::exists(sockPath), "Admin socket did not appear: " + sockPath);

  // The name of the newest accounts snapshot that is not empty. A snapshot gets its
  // name when it is whole, and then the older one goes.
  auto newestSnapshot = [&] {
    std::string newest;
    for (auto& entry : fs::directory_iterator(tempDir / "data" / "accounts")) {
      boost::system::error_code sizeEc;
      const auto size = fs::file_size(entry.path(), sizeEc);
      if (!sizeEc && size > 0 && entry.path().extension() == ".snapshot")
        newest = std::max(newest, entry.path().filename().string());
    }
    return newest;
  };
  const std::string offlineSnapshot = newestSnapshot();   // of the credit above

  // Send "snapshot" via the admin socket using socat
  {
    auto r = run("echo 'snapshot' | socat - UNIX-CONNECT:" + sockPath);
    BOOST_TEST_MESSAGE("cesco snapshot: " + r.out);
    BOOST_CHECK_EQUAL(r.exitCode, 0);
    assertContains(r.out, "Snapshot");
  }

  // The snapshot runs in a process of its own.
  BOOST_CHECK_MESSAGE(waitUntil([&] { return newestSnapshot() > offlineSnapshot; }),
    "No new non-empty accounts snapshot after cesco snapshot command");

  // Send "help" and verify response
  {
    auto r = run("echo 'h' | socat - UNIX-CONNECT:" + sockPath);
    BOOST_TEST_MESSAGE("cesco help: " + r.out);
    BOOST_CHECK_EQUAL(r.exitCode, 0);
    assertContains(r.out, "snapshot");
    assertContains(r.out, "help");
    assertContains(r.out, "quit");
  }

  // Send "quit" and verify clean disconnect
  {
    auto r = run("echo 'quit' | socat - UNIX-CONNECT:" + sockPath);
    BOOST_TEST_MESSAGE("cesco quit: " + r.out);
    BOOST_CHECK_EQUAL(r.exitCode, 0);
    assertContains(r.out, "bye");
  }

  // Ctrl+D (EOT, 0x04) takes the other close path and must flush "bye" too
  {
    auto r = run("printf '\\004' | socat - UNIX-CONNECT:" + sockPath);
    BOOST_TEST_MESSAGE("cesco eot: " + r.out);
    BOOST_CHECK_EQUAL(r.exitCode, 0);
    assertContains(r.out, "bye");
  }

  // Cleanup
  BOOST_CHECK(server.stop());

  boost::system::error_code ec2;
  fs::remove_all(tempDir, ec2);
}

// `ces credit 0100` gives 100 credits and not 64, as cesh does.
BOOST_AUTO_TEST_CASE(AnOfflineAmountIsDecimal) {
  const fs::path dir = makeUniqueTempDir("offline_decimal");
  const std::string user = ces::KeyPair().getPublicKeyHexStr();
  const std::string base =
    findCesBinary() + " --nopowengine --minacc 100 --minasset 100 --datadir " +
    (dir / "data").string();
  auto credit = run(base + " credit 0100 " + user);
  BOOST_CHECK_EQUAL(credit.exitCode, 0);
  assertContains(credit.out, "Credited 100 to ");
  auto debit = run(base + " debit 010 " + user);
  BOOST_CHECK_EQUAL(debit.exitCode, 0);
  assertContains(debit.out, "Debited 10 from ");
  boost::system::error_code ec;
  fs::remove_all(dir, ec);
}

// The ledger has one writer. The offline commands and a second server refuse a
// ledger that a server uses, and leave the files of that server alone.
BOOST_AUTO_TEST_CASE(ALedgerInUseIsRefused) {
  const std::string cesBin = findCesBinary();
  auto tempDir = makeUniqueTempDir("ledger_in_use");
  const std::string sockPath = (tempDir / "admin.sock").string();
  const std::string tomlPath = (tempDir / "test.toml").string();
  const std::string logPath = (tempDir / "ces.log").string();
  minx::Hash serverPriv;
  serverPriv.fill(0xAC);
  const std::string user = ces::KeyPair().getPublicKeyHexStr();
  {
    std::ofstream f(tomlPath);
    f << "data_dir = \"" << (tempDir / "data").string() << "\"\n"
      << "server_key = \"" << minx::hashToString(serverPriv) << "\"\n"
      << "port = 0\n"
      << "threads = 1\n"
      << "min_accounts = 100\n"
      << "max_accounts = 10000\n"
      << "min_assets = 100\n"
      << "max_assets = 10000\n"
      << "no_pow_engine = true\n"
      << "admin_socket = \"" << sockPath << "\"\n";
  }
  const std::string base = cesBin + " --config " + tomlPath;

  // No server: the command works.
  BOOST_REQUIRE_EQUAL(run(base + " credit 1000 " + user).exitCode, 0);

  CesProcess server("--config " + tomlPath + " -l info", logPath);
  BOOST_REQUIRE_MESSAGE(server.serves(), "ces did not start: " + server.output());

  auto files = [&] {
    std::set<std::string> names;
    for (auto& e : fs::directory_iterator(tempDir / "data" / "accounts"))
      names.insert(e.path().filename().string());
    return names;
  };
  const auto before = files();
  // A second server waits 5 seconds for the ledger, and here 0.1.
  for (const std::string& cmd : {" credit 1 " + user, " debit 1 " + user,
                                 std::string(" snapshot"),
                                 std::string(" --test-lock-wait-ms 100")}) {
    auto r = run("timeout 20 " + base + cmd);
    BOOST_CHECK_NE(r.exitCode, 0);
    assertContains(r.out, "another ces process uses the ledger");
  }
  {
    // Ctrl+C ends that wait.
    CesProcess waits("--config " + tomlPath + " -l info --test-lock-wait-ms 60000"
                     " --peer " + user + "@127.0.0.1:1",
                     (tempDir / "waits.log").string());
    BOOST_REQUIRE(waitUntil([&] {   // the last line before the wait
      return waits.output().find("  peer 0:") != std::string::npos;
    }));
    BOOST_CHECK(waits.stop(SIGINT));
    assertContains(waits.output(), "another ces process uses the ledger");
  }
  BOOST_CHECK(files() == before);

  // The server stops, and the command works again.
  BOOST_REQUIRE(server.stop());
  BOOST_CHECK_EQUAL(run(base + " credit 1 " + user).exitCode, 0);

  boost::system::error_code ec;
  fs::remove_all(tempDir, ec);
}

// Another program has the rpc port. The server goes on with the ledger only, and
// its log has an error at the default level.
BOOST_AUTO_TEST_CASE(ATakenRpcPortIsAnErrorInTheLog) {
  const fs::path dir = makeUniqueTempDir("rpc_port_taken");
  boost::asio::io_context io;
  boost::asio::ip::udp::socket held(io, boost::asio::ip::udp::v6());
  held.set_option(boost::asio::ip::v6_only(false));
  held.bind({boost::asio::ip::address_v6::any(), 0});
  { std::ofstream((dir / "c.toml").string())
      << "data_dir = \"" << (dir / "data").string() << "\"\n"
      << "server_key = \"" << std::string(64, 'c') << "\"\n"
      << "port = 0\nrpc_port = " << held.local_endpoint().port()
      << "\nno_pow_engine = true\nfile_store_max_bytes = 1048576\n"
      << "[cesplex_mounts]\n\"/ces/file/1\" = \"builtin:file\"\n"
      << "\"/ces/peer/1\" = \"builtin:peer\"\n"; }

  CesProcess server("--config " + (dir / "c.toml").string() + " -l info",
                    (dir / "ces.log").string());
  BOOST_REQUIRE_MESSAGE(server.serves(), server.output());
  assertContains(server.output(), "cannot open the rpc port");
  BOOST_CHECK(server.stop());
  boost::system::error_code ec;
  fs::remove_all(dir, ec);
}

// `devnet.sh down` ends after its server, so an `up` right after it does not meet
// the old one.
BOOST_AUTO_TEST_CASE(DevnetDownWaitsForItsServer) {
  const fs::path dir = makeUniqueTempDir("devnet_down");
  const fs::path lang = dir / "lang", net = lang / "build" / "devnet";
  fs::create_directories(net);
  for (const char* script : {"common.sh", "devnet.sh"})
    fs::copy_file(fs::path(CES_SOURCE_DIR) / "lang" / script, lang / script);

  CesProcess server("--port 0 --nopowengine --datadir " + (net / "data").string(),
                    (net / "server.log").string());
  BOOST_REQUIRE_MESSAGE(server.serves(), server.output());
  { std::ofstream((net / "server.pid").string()) << server.pid() << "\n"; }

  auto down = run("bash " + (lang / "devnet.sh").string() + " down");
  const std::string log = server.output();
  BOOST_CHECK_MESSAGE(down.exitCode == 0, down.out);
  assertContains(log, "ces exit");   // the last line of a server
  BOOST_CHECK(!fs::exists(net / "server.pid"));

  BOOST_CHECK(server.stop());
  boost::system::error_code ec;
  fs::remove_all(dir, ec);
}

// A program in a loop reads nothing, so it does not see that its server crashed. It
// ends with it.
BOOST_AUTO_TEST_CASE(AProgramInALoopEndsWithAKilledServer) {
  const fs::path dir = makeUniqueTempDir("ces_killed");
  fs::create_directories(dir / "files" / "s");
  { std::ofstream((dir / "files" / "s" / "spin.lua").string())
      << "ces.log('spins')\nwhile true do end\n"; }
  // This script writes its pid, and the program keeps the pid.
  const fs::path child = dir / "child";
  { std::ofstream(child.string()) << "#!/bin/sh\necho $$ > '" << (dir / "pid").string()
      << "'\nexec '" << findBinary("cesluajitd") << "' \"$@\"\n"; }
  fs::permissions(child, fs::owner_all);
  const uint16_t rpcPort = findFreeUdpPortRange(1);
  BOOST_REQUIRE(rpcPort != 0);
  { std::ofstream((dir / "c.toml").string())
      << "data_dir = \"" << (dir / "data").string() << "\"\n"
      << "server_key = \"" << std::string(64, 'b') << "\"\n"
      << "port = 0\nrpc_port = " << rpcPort << "\nno_pow_engine = true\n"
      << "file_store_max_bytes = 1048576\n"
      << "file_store_dir = \"" << (dir / "files").string() << "\"\n"
      << "compute_max_instances = 1\n"
      << "compute_work_dir = \"" << (dir / "work").string() << "\"\n"
      << "compute_child_binary = \"" << child.string() << "\"\n"
      << "[cesplex_mounts]\n\"/ces/file/1\" = \"builtin:file\"\n"
      << "\"/ces/compute/1\" = \"builtin:compute\"\n"
      << "[extension]\nspin = 1\n"; }

  CesProcess server("--config " + (dir / "c.toml").string() + " -l info",
                    (dir / "ces.log").string());
  BOOST_REQUIRE_MESSAGE(server.serves(), server.output());
  BOOST_REQUIRE_MESSAGE(waitUntil([&] {
    return server.output().find("spins") != std::string::npos;
  }), server.output());
  pid_t pid = 0;
  std::ifstream((dir / "pid").string()) >> pid;
  BOOST_REQUIRE_GT(pid, 0);
  BOOST_REQUIRE_EQUAL(::kill(pid, 0), 0);
  BOOST_REQUIRE(server.stop(SIGKILL));
  // Its new parent collects it, so a dead one can stay as a zombie for a moment.
  const auto runs = [&] {
    std::ifstream f("/proc/" + std::to_string(pid) + "/stat");
    std::string number, name, state;
    return f >> number >> name >> state && state != "Z";
  };
  BOOST_CHECK(waitUntil([&] { return !runs(); }, std::chrono::seconds(5)));
  if (runs()) ::kill(pid, SIGKILL);
  boost::system::error_code ec;
  fs::remove_all(dir, ec);
}

// A terminal that closes (SIGHUP) is a clean stop. Under nohup the signal stays ignored.
BOOST_AUTO_TEST_CASE(AHangupIsACleanStop) {
  const fs::path dir = makeUniqueTempDir("ces_hangup");
  const std::string cfg = (dir / "c.toml").string();
  { std::ofstream(cfg) << "data_dir = \"" << (dir / "data").string() << "\"\n"
      << "server_key = \"" << std::string(63, '1') << "2\"\n"
      << "port = 0\nthreads = 1\nno_pow_engine = true\n"
      << "min_accounts = 100\nmin_assets = 100\nmin_aliases = 100\n"; }
  {
    CesProcess server("--config " + cfg, (dir / "a.log").string());
    BOOST_REQUIRE_MESSAGE(server.serves(), server.output());
    BOOST_CHECK(!ignoresSignal(server.pid(), SIGHUP));
    BOOST_CHECK(server.stop(SIGHUP));
    assertContains(server.output(), "ces exit");
  }
  {
    CesProcess server("--config " + cfg, (dir / "b.log").string(), "nohup ");
    BOOST_REQUIRE_MESSAGE(server.serves(), server.output());
    BOOST_CHECK(ignoresSignal(server.pid(), SIGHUP));
  }
  boost::system::error_code ec;
  fs::remove_all(dir, ec);
}

BOOST_AUTO_TEST_SUITE_END()

// ===========================================================================
// L2 file data-pipe (CesPlex + file store enabled): the file-scope gateway
// path — `file get` streams raw bytes to stdout, `-q file stat` is JSON only.
// ===========================================================================

struct RpcFileE2EFixture {
  std::unique_ptr<CesServer> server;
  fs::path tempDir;
  uint16_t serverPort = 0;
  uint16_t rpcPort = 0;
  std::string ceshBin;
  KeyPair fundedKey;
  std::string fundedWalletHex;

  RpcFileE2EFixture() {
    blog::init();
    blog::set_level(blog::fatal);
    tempDir = makeUniqueTempDir("cesh_file_e2e");
    minx::Hash serverPriv;
    serverPriv.fill(0xEE);
    CesConfig cfg = makeTestConfig(tempDir, serverPriv,
                                   std::numeric_limits<uint64_t>::max());
    cfg.rpcPort = 0;
    cfg.rpcAutoPort = true;
    cfg.cesplexMounts = {{"/ces/file/1", "builtin:file"}};
    cfg.cesFileStoreMaxBytes = 16ull * 1024 * 1024;
    cfg.feeFileRent = 1;
    server = std::make_unique<CesServer>(cfg);
    serverPort = server->start(0);
    BOOST_REQUIRE_MESSAGE(serverPort > 0, "server bind failed");
    rpcPort = server->_rpcBoundPort();
    BOOST_REQUIRE_MESSAGE(rpcPort > 0, "rpc bind failed");
    ceshBin = findCeshBinary();
    fundedWalletHex = "00" + fundedKey.getPrivateKeyHexStr();
    server->_brr(fundedKey.getPublicKeyAsHash(), 10'000'000'000);
    server->_drainLogic();
  }

  ~RpcFileE2EFixture() {
    if (server) server->stop();
    boost::system::error_code ec;
    fs::remove_all(tempDir, ec);
  }

  std::string cmd(const std::string& args) const {
    return "cd " + tempDir.string() + " && " +
           ceshCmd(serverPort, fundedWalletHex, ceshBin) +
           " --rpc-port " + std::to_string(rpcPort) + " " + args;
  }
};

BOOST_FIXTURE_TEST_SUITE(CeshFilePipeE2E, RpcFileE2EFixture)

BOOST_AUTO_TEST_CASE(FileGetStreamsRawBytesToStdout) {
  const std::string body = "<html><body>hi ces</body></html>";
  {
    std::ofstream f((tempDir / "src.html").string(), std::ios::binary);
    f << body;
  }
  auto put = run(cmd("file put src.html /p/test.html --deposit 1000000"));
  BOOST_REQUIRE_MESSAGE(put.exitCode == 0, "put failed: " << put.out);

  // No local path → raw bytes to stdout, and ONLY those bytes (no chrome).
  auto get = run(cmd("file get /p/test.html"));
  BOOST_CHECK_EQUAL(get.exitCode, 0);
  BOOST_CHECK_EQUAL(get.out.size(), body.size());
  assertContains(get.out, body);
  assertNotContains(get.out, "===", "file get to stdout must be data-only");
  assertNotContains(get.out, "Downloaded", "no human chrome on stdout");
}

BOOST_AUTO_TEST_CASE(FileStatQuietIsJsonOnly) {
  const std::string body = "abcdef";
  {
    std::ofstream f((tempDir / "s.bin").string(), std::ios::binary);
    f << body;
  }
  BOOST_REQUIRE_EQUAL(
    run(cmd("file put s.bin /p/s.bin --deposit 1000000")).exitCode, 0);

  auto st = run(cmd("-q file stat /p/s.bin"));
  BOOST_CHECK_EQUAL(st.exitCode, 0);
  assertContains(st.out, "\"size\":6");
  assertContains(st.out, "\"pricePerKb\":");
  assertNotContains(st.out, "===", "quiet stat must be JSON only");
}

BOOST_AUTO_TEST_SUITE_END()

// Regression for `ces --config`: the dumped template must be valid, loadable
// TOML with every top-level key BEFORE the first [table] header (a [table]
// above a bare key silently re-parents it -- the file-scalars-under-[rpc_rudp]
// bug), the file + peer builtins wired by default, and it must round-trip
// (ces loads its own dump and starts).
BOOST_AUTO_TEST_SUITE(CesConfigE2E)

BOOST_AUTO_TEST_CASE(ConfigDumpRoundTrips) {
  const std::string ces = findCesBinary();

  RunResult dump = runShell("\"" + ces + "\" --config");
  BOOST_REQUIRE_EQUAL(dump.exitCode, 0);
  assertContains(dump.out, "[cesplex_mounts]");
  assertContains(dump.out, "builtin:peer", "peer wired by default");
  assertContains(dump.out, "builtin:file", "file wired by default");

  // Table-ordering: a representative top-level scalar must precede the first
  // [table] header, else TOML re-parents it under that table.
  auto firstTable = dump.out.find("\n[");
  auto fileKey    = dump.out.find("\nfile_store_max_bytes");
  BOOST_REQUIRE(fileKey != std::string::npos);
  BOOST_REQUIRE(firstTable != std::string::npos);
  BOOST_CHECK_MESSAGE(fileKey < firstTable,
    "file_store_max_bytes must be a top-level key (before any [table] header)");

  // Round-trip: ces loads its own dump and starts. Light boot (no rpc / no PoW,
  // ephemeral main port, throwaway data dir). The dump carries a fresh usable
  // server_key, so no -k is needed.
  fs::path dir = makeUniqueTempDir("ces_cfg_rt");
  fs::path cfg = dir / "server.toml";
  { std::ofstream f(cfg.string()); f << dump.out; }
  CesProcess boot("--config " + cfg.string() + " --port 0 --rpcport 0 --nopowengine --datadir " +
                    dir.string(),
                  (dir / "ces.log").string());
  BOOST_CHECK_MESSAGE(boot.serves(), "ces must load its own --config dump\n" + boot.output());
  BOOST_CHECK(boot.stop());
  assertNotContains(boot.output(), "Config parse error");
  boost::system::error_code ec;
  fs::remove_all(dir, ec);
}

// `ces --config <file> --genpubkey <hex>` loads the file and exits before the
// server starts. Its output holds the warnings of the loader.
static RunResult loadConfigOnly(const std::string& ces, const fs::path& cfg) {
  return runShell("\"" + ces + "\" --config \"" + cfg.string() +
                  "\" --genpubkey "
                  "1f2320380c9315d45a62f0c0b0ffe468eb04218d271a180ef3af60505bdbb347",
                  /*timeoutSecs=*/20);
}

static const std::string kNoEffect = "has no effect in this build of ces";

// The template with each commented `# key = value` line made live, in place,
// unless its section already has that key live. `server_key_file` stays a
// comment: the template sets `server_key`, and the loader refuses the two
// together. A table that the template shows only as a comment (`# [extension]`)
// stays a comment.
static std::string withCommentedKeysLive(const std::string& tmpl) {
  static const std::regex header(R"(^\[{1,2}([^\]]+)\]{1,2}\s*$)");
  static const std::regex commentedHeader(R"(^# ?\[{1,2}[^\]]+\]{1,2}\s*$)");
  static const std::regex live(R"(^([a-z_][a-z0-9_]*)\s*=)");
  static const std::regex commented(R"(^# ?([a-z_][a-z0-9_]*)\s*=.*)");
  std::vector<std::string> lines;
  { std::istringstream in(tmpl); for (std::string l; std::getline(in, l);) lines.push_back(l); }
  std::set<std::string> taken;  // section + "." + key, live or made live
  std::string section;
  std::smatch m;
  for (const auto& l : lines) {
    if (std::regex_match(l, m, header)) section = m[1];
    else if (std::regex_search(l, m, live)) taken.insert(section + "." + m[1].str());
  }
  std::ostringstream out;
  section.clear();
  bool exampleTable = false;  // after a commented table header
  for (const auto& l : lines) {
    if (std::regex_match(l, m, header)) { section = m[1]; exampleTable = false; }
    else if (std::regex_match(l, commentedHeader)) exampleTable = true;
    if (!exampleTable && std::regex_match(l, m, commented) &&
        m[1] != "server_key_file" &&
        taken.insert(section + "." + m[1].str()).second) {
      out << l.substr(l[1] == ' ' ? 2 : 1) << "\n";
    } else {
      out << l << "\n";
    }
  }
  return out.str();
}

// Each text for the operator that takes an amount gives its unit.
BOOST_AUTO_TEST_CASE(TheOperatorTextsGiveTheUnitOfAnAmount) {
  const std::string ces = "\"" + findCesBinary() + "\" ";
  for (const char* command : {"credit", "debit"})
    assertContains(runShell(ces + command + " --help").out, "100000000");
  const std::string dump = runShell(ces + "--config").out;
  const size_t target = dump.find("\npeer_target = "), fee = dump.find("\n# flat_fee = ");
  BOOST_REQUIRE(target != std::string::npos && fee != std::string::npos);
  for (const size_t at : {target, fee})
    assertContains(dump.substr(dump.rfind("\n\n", at), at - dump.rfind("\n\n", at)),
                   "1 credit = 100000000");
}

// The loader reports each top-level key that it does not read, and each key of
// [rpc_rudp], so a misspelled or retired key does not pass unseen. The template
// that ces prints and the shipped config of the main server have no such key.
BOOST_AUTO_TEST_CASE(EachConfigKeyIsOneThatCesReads) {
  const std::string ces = findCesBinary();
  fs::path dir = makeUniqueTempDir("ces_cfg_keys");

  // The control: keys that ces does not read, also inside [rpc_rudp].
  { std::ofstream f((dir / "bogus.toml").string());
    f << "settlement_max_retries = 7\n[rpc_rudp]\nmax_channels = 4\n"; }
  RunResult bogus = loadConfigOnly(ces, dir / "bogus.toml");
  assertContains(bogus.out, "\"settlement_max_retries\" " + kNoEffect);
  assertContains(bogus.out, "\"rpc_rudp.max_channels\" " + kNoEffect);

  RunResult dump = runShell("\"" + ces + "\" --config");
  BOOST_REQUIRE_EQUAL(dump.exitCode, 0);
  { std::ofstream f((dir / "template.toml").string()); f << dump.out; }
  RunResult t = loadConfigOnly(ces, dir / "template.toml");
  BOOST_CHECK_EQUAL(t.exitCode, 0);
  assertNotContains(t.out, kNoEffect);

  // Each key that the template shows only in a comment is one that ces reads.
  const std::string all = withCommentedKeysLive(dump.out);
  BOOST_REQUIRE(all.find("\nthink_model ") != std::string::npos);
  { std::ofstream f((dir / "all.toml").string()); f << all; }
  RunResult a = loadConfigOnly(ces, dir / "all.toml");
  BOOST_CHECK_EQUAL(a.exitCode, 0);
  assertNotContains(a.out, "Config parse error");
  assertNotContains(a.out, kNoEffect);

  RunResult pub = loadConfigOnly(
    ces, fs::path(CES_SOURCE_DIR) / "config_ces_pubcom_org.toml");
  BOOST_CHECK_EQUAL(pub.exitCode, 0);
  assertNotContains(pub.out, kNoEffect);

  boost::system::error_code ec;
  fs::remove_all(dir, ec);
}

// The live export holds the settings that the loader reads, so a re-feed
// keeps them: here the think settings, web_allow_public and
// fee_discount_enabled, with a string value that needs escapes. Each key of
// the export is one that ces reads.
BOOST_AUTO_TEST_CASE(TheExportKeepsTheSettingsAndCesReadsEachKey) {
  fs::path dir = makeUniqueTempDir("ces_cfg_export");
  minx::Hash key;
  key.fill(0x3C);
  CesConfig cfg = makeTestConfig(dir, key, 0);
  cfg.thinkModel = "a \"quoted\"\nmodel";
  cfg.thinkMaxOutTokens = 1234;
  cfg.webAllowPublic = true;
  cfg.feeDiscountEnabled = false;
  cfg.powDelaySecs = 7500;
  cfg.gatewayKeys = {KeyPair().getPublicKeyAsHash(), KeyPair().getPublicKeyAsHash()};
  std::string path;
  {
    CesServer srv(cfg);
    srv.start(0);
    path = srv._exportConfig();
    srv.stop();
  }
  BOOST_REQUIRE(!path.empty());
  std::ifstream f(path);
  const std::string toml((std::istreambuf_iterator<char>(f)),
                         std::istreambuf_iterator<char>());
  assertContains(toml, "think_model = \"a \\\"quoted\\\"\\u000amodel\"\n");
  assertContains(toml, "think_max_out_tokens = 1234\n");
  assertContains(toml, "web_allow_public = true\n");
  assertContains(toml, "fee_discount_enabled = false\n");
  assertContains(toml, "pow_delay = 7500\n");
  assertContains(toml, "gateway_keys = [\"" + minx::hashToString(cfg.gatewayKeys[0]) +
                         "\", \"" + minx::hashToString(cfg.gatewayKeys[1]) + "\"]\n");

  RunResult r = loadConfigOnly(findCesBinary(), path);
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertNotContains(r.out, "Config parse error");
  assertNotContains(r.out, kNoEffect);

  // A key that is no public key stops the start.
  const fs::path bad = dir / "bad.toml";
  { std::ofstream o(bad); o << "gateway_keys = [\"abc\"]\n"; }
  r = runShell("\"" + findCesBinary() + "\" --config \"" + bad.string() + "\"");
  BOOST_CHECK_EQUAL(r.exitCode, 1);
  assertContains(r.out, "gateway_keys takes public keys of 64 hex characters");

  boost::system::error_code ec;
  fs::remove_all(dir, ec);
}

// The live export holds the six settings of the micro-tier worker pool, each
// with its value, under the key that the loader reads.
BOOST_AUTO_TEST_CASE(TheExportKeepsTheWorkerPoolSettings) {
  fs::path dir = makeUniqueTempDir("ces_cfg_pool");
  minx::Hash key;
  key.fill(0x3D);
  CesConfig cfg = makeTestConfig(dir, key, 0);
  cfg.cesComputeWorkerBinary = "/opt/a \"b\"/cesluaworkerd";
  cfg.computeWorkerCount = 3;
  cfg.computeMicroMemMax = 5ull * 1024 * 1024;
  cfg.computeMicroQuantumMs = 77;
  cfg.computeMemBudget = 123'456'789;
  cfg.computeCpuBudgetPct = 42;
  std::string path;
  {
    CesServer srv(cfg);
    srv.start(0);
    path = srv._exportConfig();
    srv.stop();
  }
  BOOST_REQUIRE(!path.empty());
  std::ifstream f(path);
  const std::string toml((std::istreambuf_iterator<char>(f)),
                         std::istreambuf_iterator<char>());
  assertContains(toml, "compute_worker_binary = \"/opt/a \\\"b\\\"/cesluaworkerd\"\n");
  assertContains(toml, "compute_worker_count = 3\n");
  assertContains(toml, "compute_micro_mem_max = 5242880\n");
  assertContains(toml, "compute_micro_quantum_ms = 77\n");
  assertContains(toml, "compute_mem_budget = 123456789\n");
  assertContains(toml, "compute_cpu_budget_pct = 42\n");
  assertNotContains(toml, "compute_micro_jit");

  // The loader reads each key of the export, with no warning.
  const std::string ces = findCesBinary();
  RunResult r = loadConfigOnly(ces, path);
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertNotContains(r.out, "Config parse error");
  assertNotContains(r.out, kNoEffect);

  // An empty worker binary is not in the export (the loader then finds one).
  cfg.cesComputeWorkerBinary.clear();
  cfg.dataDir = dir / "second";
  fs::create_directories(cfg.dataDir);
  {
    CesServer srv(cfg);
    srv.start(0);
    path = srv._exportConfig();
    srv.stop();
  }
  std::ifstream f2(path);
  const std::string toml2((std::istreambuf_iterator<char>(f2)),
                          std::istreambuf_iterator<char>());
  assertNotContains(toml2, "compute_worker_binary");
  assertContains(toml2, "compute_worker_count = 3\n");

  boost::system::error_code ec;
  fs::remove_all(dir, ec);
}

// A config key that ces no longer reads gets a warning from the loader, so
// the retired compute_micro_jit does not pass unseen in an old config file.
BOOST_AUTO_TEST_CASE(TheRetiredMicroJitKeyGetsAWarning) {
  const std::string ces = findCesBinary();
  fs::path dir = makeUniqueTempDir("ces_cfg_jit");
  { std::ofstream f((dir / "old.toml").string());
    f << "compute_micro_jit = true\n"; }
  RunResult r = loadConfigOnly(ces, dir / "old.toml");
  assertContains(r.out, "\"compute_micro_jit\" " + kNoEffect);
  boost::system::error_code ec;
  fs::remove_all(dir, ec);
}

// `threads` has a usable default on each machine, and ces starts with it.
BOOST_AUTO_TEST_CASE(TheDefaultThreadCountStartsAServer) {
  for (unsigned hw = 0; hw <= 64; ++hw)
    BOOST_CHECK_GE(ces::defaultTaskThreads(hw), 1);
  BOOST_CHECK_EQUAL(ces::defaultTaskThreads(4), 1);
  BOOST_CHECK_EQUAL(ces::defaultTaskThreads(6), 1);
  BOOST_CHECK_EQUAL(ces::defaultTaskThreads(16), 6);

  // No config file and no --threads, as lang/devnet.sh does.
  fs::path dir = makeUniqueTempDir("ces_threads");
  CesProcess boot("--port 0 --nopowengine --datadir " + (dir / "data").string(),
                  (dir / "ces.log").string());
  BOOST_CHECK_MESSAGE(boot.serves(), boot.output());
  BOOST_CHECK(boot.stop());
  assertNotContains(boot.output(), "bad value for taskThreads");
  boost::system::error_code ec;
  fs::remove_all(dir, ec);
}

// -1 on an unsigned setting keeps the default, and the loader says so. The
// signed fees take -1 with no warning.
BOOST_AUTO_TEST_CASE(ANegativeUnsignedSettingKeepsItsDefault) {
  const std::string ces = findCesBinary();
  fs::path dir = makeUniqueTempDir("ces_cfg_negative");
  { std::ofstream f((dir / "c.toml").string());
    f << "fee_net_kib_sent = -1\nthink_fee_in = -1\nfee_account = -1\n"; }
  RunResult r = loadConfigOnly(ces, dir / "c.toml");
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertContains(r.out, "\"fee_net_kib_sent\" cannot be negative");
  assertContains(r.out, "\"think_fee_in\" cannot be negative");
  assertNotContains(r.out, "\"fee_account\"");
  boost::system::error_code ec;
  fs::remove_all(dir, ec);
}

// builtin:audit with no moderator and no model refuses each audit. ces says so when
// it starts, and not when the moderator is there.
BOOST_AUTO_TEST_CASE(AnAuditWithNothingToCheckWithIsInTheLog) {
  const fs::path dir = makeUniqueTempDir("ces_audit_log");
  const auto logOf = [&](const std::string& tables) {
    { std::ofstream((dir / "c.toml").string())
        << "data_dir = \"" << (dir / "data").string() << "\"\n"
        << "port = 0\nrpc_port = " << findFreeUdpPortRange(1)
        << "\nno_pow_engine = true\n"
        << "[cesplex_mounts]\n\"/ces/audit/1\" = \"builtin:audit\"\n" << tables; }
    CesProcess server("--config " + (dir / "c.toml").string() + " -l info",
                      (dir / "ces.log").string());
    BOOST_CHECK_MESSAGE(server.serves(), server.output());
    BOOST_CHECK(server.stop());
    return server.output();
  };
  const std::string refuses = "builtin:audit refuses each audit";
  assertContains(logOf(""), refuses);
#ifdef CES_AGENT
  assertNotContains(logOf("[agent]\nenabled = true\n"), refuses);
#endif
  boost::system::error_code ec;
  fs::remove_all(dir, ec);
}

// ces names a server_name that the other servers refuse, and a peer with no port. A
// server_name with no port or no host is good, because the servers add it.
BOOST_AUTO_TEST_CASE(AnAddressThatNobodyUsesIsNamed) {
  const std::string ces = findCesBinary();
  fs::path dir = makeUniqueTempDir("ces_cfg_address");
  const std::string cfg = (dir / "c.toml").string();
  const auto outputWith = [&](const std::string& name, const std::string& peer) {
    { std::ofstream f(cfg);
      f << "data_dir = \"" << (dir / "data").string() << "\"\n"
        << "min_accounts = 100\nmin_assets = 100\n"
        << "server_name = \"" << name << "\"\n"
        << "[[peers]]\nkey = \"" << KeyPair().getPublicKeyHexStr() << "\"\n"
        << "address = \"" << peer << "\"\n"; }
    // This command loads the config and the ledger, and ends.
    const RunResult r = runShell("\"" + ces + "\" --config \"" + cfg + "\" snapshot");
    BOOST_CHECK_EQUAL(r.exitCode, 0);
    return r.out;
  };

  const std::string bad = outputWith("https://ces.example.org", "peer.example.org");
  assertContains(bad, "Other servers do not use this one: https://ces.example.org\n");
  assertContains(bad, "ces does not use this one: ");
  assertContains(bad, "@peer.example.org\n");

  for (const char* good : {"ces.example.org", ":4000"})
    assertNotContains(outputWith(good, "peer.example.org:53830"), "not use this one");

  boost::system::error_code ec;
  fs::remove_all(dir, ec);
}

// The texts of the settings agree with the server: 0 derives a network price,
// the RSS price is for a day, a port base of 0 is no range, and an alias takes
// 1024 bytes.
BOOST_AUTO_TEST_CASE(TheHelpGivesTheRealUnits) {
  const std::string bin = findCesBinary();
  RunResult help = runShell("\"" + bin + "\" --help");
  assertNotContains(help.out, "observe only");
  assertNotContains(help.out, "0 = ephemeral");
  assertNotContains(help.out, "0 = feature off, >0");
  RunResult dump = runShell("\"" + bin + "\" --config");
  assertNotContains(dump.out, "stub phase");
  assertContains(dump.out, "RSS, per byte per day");
  assertContains(dump.out, "RAM is " + std::to_string(ces::ALIAS_ENTRY_BYTES) +
                             " bytes/alias");
}

// A PoW engine that gets no memory stops the server in the clean way, and the
// text names the setting that helps.
BOOST_AUTO_TEST_CASE(AFailedPowEngineIsAnError, *boost::unit_test::precondition(noAddressSanitizer)) {
  fs::path dir = makeUniqueTempDir("ces_pow_nomem");
  { std::ofstream f((dir / "c.toml").string());
    f << "data_dir = \"" << (dir / "data").string() << "\"\n"
      << "server_key = \"" << std::string(63, '1') << "2\"\n"
      << "port = 0\nthreads = 1\nmin_accounts = 100\nmin_assets = 100\n"
      << "min_aliases = 100\n"; }
  RunResult r = runShell("ulimit -v 2000000; \"" + findCesBinary() +
                         "\" --config \"" + (dir / "c.toml").string() + "\"",
                         /*timeoutSecs=*/60);
  BOOST_CHECK_EQUAL(r.exitCode, 1);
  assertContains(r.out, "cache_only_pow = true");
  assertNotContains(r.out, "SIGABRT");
  boost::system::error_code ec;
  fs::remove_all(dir, ec);
}

// A key with a wrong length is an error that names the key, and not a crash.
BOOST_AUTO_TEST_CASE(ABadKeyIsNamed) {
  const std::string bin = "\"" + findCesBinary() + "\"";
  fs::path dir = makeUniqueTempDir("ces_bad_key");
  const std::string shortKey(63, 'a');
  { std::ofstream f((dir / "c.toml").string());
    f << "data_dir = \"" << (dir / "data").string() << "\"\n"
      << "threads = 1\nport = 0\nno_pow_engine = true\n"
      << "[[peers]]\nkey = \"" << shortKey << "\"\naddress = \"b.example:53830\"\n"; }

  RunResult peer = runShell(bin + " --config \"" + (dir / "c.toml").string() + "\"",
                            /*timeoutSecs=*/20);
  RunResult credit = runShell(bin + " --threads 1 --datadir \"" +
                              (dir / "ledger").string() + "\" credit 100 " + shortKey,
                              /*timeoutSecs=*/20);
  RunResult pub = runShell(bin + " --genpubkey " + shortKey, /*timeoutSecs=*/20);
  assertContains(peer.out, shortKey + "@b.example:53830");
  assertContains(credit.out, "64 hex characters");
  assertContains(pub.out, "64 hex characters");
  for (const RunResult& r : {peer, credit, pub}) {
    BOOST_CHECK_EQUAL(r.exitCode, 1);
    assertNotContains(r.out, "SIGABRT");
  }
  boost::system::error_code ec;
  fs::remove_all(dir, ec);
}

// The export holds what ces got at its start: the engine flags, the log level, the
// key file, and the settings of an agent that is off. A compute program that ces
// found by itself is not in it.
BOOST_AUTO_TEST_CASE(TheExportKeepsHowTheServerWasStarted) {
  fs::path dir = makeUniqueTempDir("ces_cfg_boot");
  minx::Hash key;
  key.fill(0x3E);
  CesConfig cfg = makeTestConfig(dir, key, 0);
  cfg.logLevel = "warning";
  cfg.noPowEngine = true;
  cfg.cacheOnlyPow = true;
  cfg.serverKeyFile = "./my-key.toml";
  cfg.agent.enabled = false;
  cfg.agent.model = "my-model";
  cfg.agent.quarantineTtlHours = 0;
  cfg.cesComputeChildBinary = "cesluajitd";
  cfg.cesComputeWorkerBinary =
    (fs::read_symlink("/proc/self/exe").parent_path() / "cesluaworkerd").string();
  std::string path;
  {
    CesServer srv(cfg);
    srv.start(0);
    path = srv._exportConfig();
    srv.stop();
  }
  BOOST_REQUIRE(!path.empty());
  std::ifstream f(path);
  const std::string toml((std::istreambuf_iterator<char>(f)),
                         std::istreambuf_iterator<char>());
  for (const char* line :
       {"\nlog_level = \"warning\"\n", "\nno_pow_engine = true\n", "\ncache_only_pow = true\n",
        "\nserver_key_file = \"./my-key.toml\"\n", "\n[agent]\nenabled = false\n",
        "\nmodel = \"my-model\"\n", "\nquarantine_ttl_hours = 0\n"})
    assertContains(toml, line);
  assertNotContains(toml, minx::hashToString(key));
  assertNotContains(toml, "compute_child_binary");
  assertNotContains(toml, "compute_worker_binary");

  // The loader reads each key of it.
  RunResult r = loadConfigOnly(findCesBinary(), path);
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  assertNotContains(r.out, "Config parse error");
  assertNotContains(r.out, kNoEffect);
  boost::system::error_code ec;
  fs::remove_all(dir, ec);
}

// The offline commands say what moved, and not what was asked.
BOOST_AUTO_TEST_CASE(CreditAndDebitSayWhatMoved) {
  fs::path dir = makeUniqueTempDir("ces_moved");
  const std::string key(64, 'a'), other(64, 'b');
  const auto ces = [&](const std::string& args) {
    return runShell("\"" + findCesBinary() + "\" --threads 1 --minacc 100 --minasset 100 "
                    "--minalias 100 --datadir \"" + dir.string() + "\" " + args,
                    /*timeoutSecs=*/30).out;
  };
  assertContains(ces("credit 500 " + key), "Credited 500 to " + key);
  assertContains(ces("debit 200 " + other), "Debited 0 from " + other);
  assertContains(ces("debit 200 " + key), "Debited 200 from " + key);
  const std::string rest = ces("debit 1000 " + key);
  assertContains(rest, "Debited 300 from " + key);
  assertContains(rest, "1000 was asked");
  boost::system::error_code ec;
  fs::remove_all(dir, ec);
}

// A value that ces cannot use (a number in quotes, one that is too large for its
// setting, a number where a text belongs) does not pass unseen.
BOOST_AUTO_TEST_CASE(AConfigValueThatCesCannotUseGetsAWarning) {
  const std::string ces = findCesBinary();
  fs::path dir = makeUniqueTempDir("ces_cfg_types");
  { std::ofstream f((dir / "c.toml").string());
    f << "web_port = \"8080\"\nport = 153830\ndata_dir = 3\n"
      << "fee_tx = 320000\nno_pow_engine = 1\ncompute_payout_factor = 3\n"; }
  RunResult r = loadConfigOnly(ces, dir / "c.toml");
  BOOST_CHECK_EQUAL(r.exitCode, 0);
  for (const char* key : {"web_port", "port", "data_dir"})
    assertContains(r.out, "cannot use the value of the config key \"" + std::string(key) + "\"");
  for (const char* key : {"fee_tx", "no_pow_engine", "compute_payout_factor"})
    assertNotContains(r.out, "\"" + std::string(key) + "\"");

  // The template and the config of the main server have no such value.
  RunResult dump = runShell("\"" + ces + "\" --config");
  { std::ofstream f((dir / "template.toml").string()); f << dump.out; }
  assertNotContains(loadConfigOnly(ces, dir / "template.toml").out, "cannot use the value");
  assertNotContains(loadConfigOnly(ces, fs::path(CES_SOURCE_DIR) /
                                        "config_ces_pubcom_org.toml").out,
                    "cannot use the value");
  boost::system::error_code ec;
  fs::remove_all(dir, ec);
}

BOOST_AUTO_TEST_SUITE_END()
