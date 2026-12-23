// The amounts that callers choose in the file verbs: a price, a deposit. A sum
// that does not fit in 64 bits is one that nobody can pay, and no verb makes
// credits that nobody paid.

#define BOOST_TEST_DYN_LINK
#include "test_common.h"
#include "test_rent_age.h"

#include <ces/keys.h>
#include <ces/l2/file_client.h>
#include <ces/l2/file_handler.h>
#include <ces/l2/ledger_txn.h>
#include <ces/server.h>
#include <ces/util/sync_call.h>

#include <boost/test/unit_test.hpp>

#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <atomic>
#include <cstring>
#include <future>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

using namespace ces;

namespace {

// The files that were written to the disk under the name of a new sidecar.
std::mutex g_writtenMu;
std::set<ino_t> g_written;
// Runs on the thread of the server while the first bytes of a sidecar go to the disk.
std::function<void()> g_atSidecar;
// The same for the log of the accounts.
std::function<void()> g_atAccountLog;

}  // namespace

// In place of the one of the C library: notes the file, and does the real call.
extern "C" int sync_file_range(int fd, off64_t at, off64_t bytes, unsigned int flags) {
  char name[4096];
  const ssize_t n = ::readlink(("/proc/self/fd/" + std::to_string(fd)).c_str(), name, sizeof name);
  struct stat st{};
  const std::string_view file(name, n > 0 ? static_cast<size_t>(n) : 0);
  const bool sidecar = file.find("/.sidecar.tmp.") != std::string_view::npos;
  if ((sidecar || file.ends_with(".toml.tmp")) && ::fstat(fd, &st) == 0 &&
      st.st_size > 0) {
    if (sidecar && g_atSidecar) g_atSidecar();
    std::lock_guard lk(g_writtenMu);
    g_written.insert(st.st_ino);
  }
  if (g_atAccountLog && file.find("/accounts/") != std::string_view::npos) g_atAccountLog();
  return static_cast<int>(::syscall(SYS_sync_file_range, fd, at, bytes, flags));
}

namespace {

constexpr uint8_t kWrite    = 0x02;
constexpr uint8_t kRead     = 0x03;
constexpr uint8_t kWithdraw = 0x06;
constexpr uint8_t kDelete   = 0x08;
constexpr uint8_t kAppend   = 0x09;
constexpr uint8_t kResize   = 0x0a;
constexpr uint8_t kKvCreate = 0x0b;
constexpr uint8_t kKvPut    = 0x0c;

constexpr uint64_t kTop = std::numeric_limits<int64_t>::max();

struct FileAmountsFixture {
  fs::path dir;
  std::unique_ptr<CesServer> server;
  uint16_t rpcPort = 0;
  KeyPair owner, other;
  CesFileClient mine, theirs;
  std::string home;

  FileAmountsFixture() {
    blog::init();
    blog::set_level(blog::fatal);
    dir = makeUniqueTempDir("fileamounts");
    minx::Hash priv;
    priv.fill(0xED);
    CesConfig cfg = makeTestConfig(dir, priv, std::numeric_limits<uint64_t>::max());
    cfg.rpcPort = 0;
    cfg.rpcAutoPort = true;
    cfg.cesplexMounts = {{"/ces/file/1", "builtin:file"}};
    cfg.cesFileStoreDir = (dir / "cesfilestore").string();
    cfg.cesFileStoreMaxBytes = 16ull * 1024 * 1024;
    cfg.feeFileRent = 1;
    cfg.feeFileWrite = 1000;
    cfg.feeQuery = 20'000;
    cfg.feeDiscountEnabled = false;
    server = std::make_unique<CesServer>(cfg);
    server->start(0);
    rpcPort = server->_rpcBoundPort();
    server->_brr(owner.getPublicKeyAsHash(), 10'000'000'000);
    server->_brr(other.getPublicKeyAsHash(), 10'000'000'000);
    server->_drainLogic();
    home = "/h/" + owner.getPublicKeyHexStr() + "/";
    for (auto [c, key] : {std::pair{&mine, &owner}, std::pair{&theirs, &other}}) {
      c->setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
      CES_REQUIRE_OK(c->connect("localhost", rpcPort, *key));
    }
  }
  ~FileAmountsFixture() {
    mine.disconnect();
    theirs.disconnect();
    if (server) server->stop();
    boost::system::error_code ec;
    fs::remove_all(dir, ec);
  }

  uint64_t make(const std::string& name) {
    uint64_t balance = 0, cost = 0;
    CES_REQUIRE_OK(mine.create(name, 1, 0, 100'000'000, balance, cost));
    return balance;
  }
  uint64_t balanceOf(const std::string& name) {
    CesFileClient::StatInfo st{};
    CES_REQUIRE_OK(mine.stat(name, st));
    return st.fileBalance;
  }
  // One verb in the server, for a program of `key` or for an account that pays.
  FileExecReq req(uint8_t verb, const std::string& name, const KeyPair& key) {
    FileExecReq r;
    const minx::Hash pk = key.getPublicKeyAsHash();
    std::memcpy(r.ownerPubkey.data(), pk.data(), pk.size());
    r.payerAccount = r.ownerPubkey;
    r.verb = verb;
    r.name = name;
    r.length = 1;
    return r;
  }
  uint8_t exec(const FileExecReq& r) {
    auto pr = std::make_shared<std::promise<uint8_t>>();
    auto fut = pr->get_future();
    boost::asio::post(server->_rpcTaskIOExecutor(), [&, pr] {
      server->fileHandler()->exec(r, [pr](FileExecResp out) { pr->set_value(out.status); },
                                  server->_rpcTaskIOExecutor());
    });
    return fut.get();
  }
};

}  // namespace

BOOST_FIXTURE_TEST_SUITE(FileAmountTests, FileAmountsFixture)

// The name of a file is a text in its sidecar. A name with line breaks and quotes
// stays a text, so it cannot name another owner or the account of a stranger.
BOOST_AUTO_TEST_CASE(ANameCannotWriteTheSidecar) {
  const std::string mineHex = owner.getPublicKeyHexStr();
  const std::string strangerHex = other.getPublicKeyHexStr();
  const std::string name =
      "/p/x'''\nversion=5\nsize=1\nprice_per_kb=0\nowner_pubkey='" + mineHex +
      "'\n#/#\nprogram_pubkey='" + strangerHex + "'\nprogram_privkey='" +
      mineHex + "'\n[z]\nq='''";
  const minx::Hash stranger = other.getPublicKeyAsHash();
  const int64_t before = server->_l2ProgramAccountBalanceSync(stranger);
  uint64_t bal = 0, cost = 0, left = 0;
  CES_REQUIRE_OK(mine.create(name, 1, 0, 100'000'000, bal, cost));
  BOOST_CHECK_LE(balanceOf(name), 100'000'000u);
  BOOST_CHECK_EQUAL(mine.withdraw(name, 5'000'000'000, left),
                    CES_ERROR_INSUFFICIENT_BALANCE);
  BOOST_CHECK_EQUAL(server->_l2ProgramAccountBalanceSync(stranger), before);
}

// A price above all that an account can hold refuses the read, for a reader on
// the wire, for an account in the server (builtin:think) and for a program. The
// file gets nothing. The owner of a file sets its price, so it must not end the
// program that reads it.
BOOST_AUTO_TEST_CASE(APriceNobodyCanPay) {
  const std::string name = home + "priced.txt";
  make(name);
  const std::string source = "/h/" + other.getPublicKeyHexStr() + "/prog.lua";
  uint64_t funds = 0, cost = 0;
  CES_REQUIRE_OK(theirs.create(source, 1, 0, 100'000'000, funds, cost));
  for (uint64_t price : {kTop - 1, kTop, kTop + 1, kTop + 2, 2 * kTop, 2 * kTop + 1, uint64_t(1) << 47}) {
    BOOST_TEST_CONTEXT(price) {
      uint64_t set = 0;
      CES_REQUIRE_OK(mine.setPrice(name, price, set));
      const uint64_t before = balanceOf(name);
      ces::Bytes out;
      minx::Hash h;
      BOOST_CHECK_EQUAL(theirs.read(name, 0, 1, out, h), CES_ERROR_INSUFFICIENT_BALANCE);
      FileExecReq r = req(kRead, name, other);
      r.payByAccount = true;
      BOOST_CHECK_EQUAL(exec(r), CES_ERROR_INSUFFICIENT_BALANCE);
      r.payByAccount = false;
      r.sourceName = source;
      BOOST_CHECK_EQUAL(exec(r), CES_ERROR_INSUFFICIENT_BALANCE);
      BOOST_CHECK_EQUAL(balanceOf(source), funds);
      BOOST_CHECK_LE(balanceOf(name), before);
    }
  }
  // The owner reads at no price.
  ces::Bytes out;
  minx::Hash h;
  CES_CHECK_OK(mine.read(name, 0, 1, out, h));
}

// The price of many KB does not fit either.
BOOST_AUTO_TEST_CASE(APriceThatWrapsOverTheLength) {
  const std::string name = home + "long.txt";
  uint64_t balance = 0, cost = 0, set = 0;
  CES_REQUIRE_OK(mine.create(name, 4096, 0, 100'000'000, balance, cost));
  for (uint64_t price : {uint64_t(1) << 62, uint64_t(1) << 63, (uint64_t(1) << 62) + 1}) {
    BOOST_TEST_CONTEXT(price) {
      CES_REQUIRE_OK(mine.setPrice(name, price, set));
      const uint64_t before = balanceOf(name);
      ces::Bytes out;
      minx::Hash h;
      BOOST_CHECK_EQUAL(theirs.read(name, 0, 4096, out, h), CES_ERROR_INSUFFICIENT_BALANCE);
      BOOST_CHECK_LE(balanceOf(name), before);
    }
  }
}

// A deposit above all that an account can hold makes no file, and adds nothing
// to one.
BOOST_AUTO_TEST_CASE(ADepositNobodyCanPay) {
  const std::string name = home + "a.txt", kv = home + "a.kv";
  make(name);
  FileExecReq r = req(kKvCreate, kv, owner);
  r.sourceName = name;
  CES_REQUIRE_OK(exec(r));
  r = req(kKvPut, kv, owner);
  r.sourceName = name;
  r.key = {'k'};
  r.value = {'v'};
  r.amount = 1000;
  CES_REQUIRE_OK(exec(r));
  const uint64_t all = 2 * kTop + 1;
  const std::string source = home + "prog.lua";
  const uint64_t funds = make(source);
  // all + 1 - fee pays nothing when the sum wraps.
  for (uint64_t amount : {all, all - 999, all - 19'999, all - 20'000, all - 20'999, kTop, kTop + 1}) {
    BOOST_TEST_CONTEXT(amount) {
      uint64_t a = 0, b = 0;
      BOOST_CHECK_EQUAL(mine.create(home + "b.txt", 1, 0, amount, a, b), CES_ERROR_INSUFFICIENT_BALANCE);
      CesFileClient::StatInfo st{};
      BOOST_CHECK_EQUAL(mine.stat(home + "b.txt", st), CES_ERROR_FILE_NOT_FOUND);
      const uint64_t before = balanceOf(name);
      BOOST_CHECK_EQUAL(mine.deposit(name, amount, a), CES_ERROR_INSUFFICIENT_BALANCE);
      BOOST_CHECK_LE(balanceOf(name), before);
      BOOST_CHECK_EQUAL(mine.kvDeposit(kv, {'k'}, amount, a), CES_ERROR_INSUFFICIENT_BALANCE);
      // A program puts a key with that deposit. It keeps its credits.
      FileExecReq put = req(kKvPut, kv, owner);
      put.sourceName = source;
      put.key = {'n'};
      put.value = {'v'};
      put.amount = amount;
      BOOST_CHECK_EQUAL(exec(put), CES_ERROR_INSUFFICIENT_BALANCE);
      BOOST_CHECK_EQUAL(balanceOf(source), funds);
      CES_REQUIRE_OK(mine.kvDeposit(kv, {'k'}, 1, a));
      BOOST_CHECK_LE(a, 2000u);
    }
  }
}

// A program of /s/ pays nothing, so a file that it reads gets no price.
BOOST_AUTO_TEST_CASE(AnUnmeteredReadPaysNobody) {
  const std::string name = home + "priced.txt";
  make(name);
  uint64_t set = 0;
  CES_REQUIRE_OK(mine.setPrice(name, 1'000'000, set));
  const uint64_t before = balanceOf(name);
  FileExecReq r = req(kRead, name, other);
  r.sourceName = "/s/x.lua";
  CES_CHECK_OK(exec(r));
  BOOST_CHECK_LE(balanceOf(name), before);
  ces::Bytes out;
  minx::Hash h;
  CES_CHECK_OK(theirs.read(name, 0, 1, out, h));
  BOOST_CHECK_GT(balanceOf(name), before);   // a paid read pays the price
}

// A program that withdraws from its own source file pays the fee from the same
// account. The verb makes no credits.
BOOST_AUTO_TEST_CASE(AProgramWithdrawsFromItsOwnFile) {
  const std::string source = home + "self.lua";
  make(source);
  FileExecReq r = req(kWithdraw, source, owner);
  r.sourceName = source;
  for (uint64_t keep : {uint64_t(0), uint64_t(1), uint64_t(19'999)}) {
    BOOST_TEST_CONTEXT(keep) {
      const uint64_t before = balanceOf(source);
      r.amount = before - keep;
      BOOST_CHECK_EQUAL(exec(r), CES_ERROR_INSUFFICIENT_BALANCE);
      BOOST_CHECK_LE(balanceOf(source), before);
    }
  }
  // What the account has after the fee can move, and only the fee is gone.
  const uint64_t before = balanceOf(source);
  r.amount = before - 20'000;
  CES_CHECK_OK(exec(r));
  BOOST_CHECK_LE(balanceOf(source), before - 20'000);
}

// The fee and the cost of a change come out of one account when a program
// changes its own source file. An account with less than both changes nothing.
BOOST_AUTO_TEST_CASE(AProgramThatCannotPayItsOwnChange) {
  constexpr uint64_t kCost = 1'000;   // of the write of 1 KB
  for (uint8_t verb : {kWrite, kAppend, kResize}) {
    BOOST_TEST_CONTEXT(int(verb)) {
      const std::string source = home + "self" + std::to_string(verb) + ".lua";
      const uint64_t all = make(source);
      uint64_t left = 0;
      CES_REQUIRE_OK(mine.withdraw(source, all - 20'000 - kCost / 2, left));
      FileExecReq r = req(verb, source, owner);
      r.sourceName = source;
      r.body = {'x'};
      r.size = 2'000'000;   // with an upfront rent of more than the rest
      BOOST_CHECK_EQUAL(exec(r), CES_ERROR_INSUFFICIENT_BALANCE);
      CesFileClient::StatInfo st{};
      CES_REQUIRE_OK(mine.stat(source, st));
      BOOST_CHECK_EQUAL(st.size, 1u);
      ces::Bytes out;
      minx::Hash h;
      CES_REQUIRE_OK(mine.read(source, 0, 1, out, h));
      BOOST_REQUIRE_EQUAL(out.size(), 1u);
      BOOST_CHECK_EQUAL(int(out[0]), 0);
    }
  }
}

// The sidecar of a file has the name of the file and 13 bytes more, so the last
// part of a path has at most 242 bytes. CREATE refuses a longer one before it
// takes credits. The parts before it are directories, and can have 255.
BOOST_AUTO_TEST_CASE(ALongNameTakesNoDeposit) {
  auto credits = [&] {
    return server->_l2ProgramAccountBalanceSync(owner.getPublicKeyAsHash());
  };
  uint64_t a = 0, b = 0;
  for (size_t len : {243u, 255u}) {
    BOOST_TEST_CONTEXT(len) {
      const int64_t before = credits();
      BOOST_CHECK_EQUAL(mine.create(home + std::string(len, 'n'), 1, 0, 1'000'000'000, a, b),
                        CES_ERROR_BAD_NAME);
      BOOST_CHECK_GT(credits(), before - 100'000'000);
    }
  }
  for (size_t len : {229u, 237u, 242u}) {
    BOOST_TEST_CONTEXT(len) {
      const std::string name = home + std::string(len, 'n');
      CES_REQUIRE_OK(mine.create(name, 1, 0, 100'000'000, a, b));
      BOOST_CHECK_LE(balanceOf(name), 100'000'000u);
    }
  }
  CES_CHECK_OK(mine.create(home + std::string(255, 'd') + "/x", 1, 0, 100'000'000, a, b));
}

// The disk work of a CREATE comes after the charge. When it fails, the deposit
// goes back, and the name is free.
BOOST_AUTO_TEST_CASE(ACreateThatFailsOnTheDiskGivesTheDepositBack) {
  const std::string name = home + "full.txt";
  auto credits = [&] {
    return server->_l2ProgramAccountBalanceSync(owner.getPublicKeyAsHash());
  };
  const int64_t before = credits();
  uint64_t a = 0, b = 0;
  uint8_t rc = CES_OK;
  {
    FullDisk full;
    rc = mine.create(name, 1, 0, 1'000'000'000, a, b);
  }
  BOOST_CHECK_EQUAL(rc, CES_ERROR_INTERNAL);
  BOOST_CHECK_GT(credits(), before - 100'000'000);
  make(name);   // the name is free
}

// A /c/ file that an operator banned keeps its ban when its rent runs out.
// Only its bytes go.
BOOST_AUTO_TEST_CASE(TheDailySweepKeepsABan) {
  const std::string stage = home + "stage.bin";
  uint64_t bal = 0, cost = 0;
  CES_REQUIRE_OK(mine.create(stage, 1 << 20, 0, 100'000'000, bal, cost));
  std::string cas;
  minx::Hash sha;
  bool dedup = false;
  CES_REQUIRE_OK(mine.sealCas(stage, cas, sha, bal, dedup));
  FileHandler* fh = server->fileHandler();
  std::array<uint8_t, 32> prog{};
  BOOST_REQUIRE(fh->readProgramPubkey(cas, prog));
  BOOST_REQUIRE(fh->quarantineFile(cas, "policy", "test"));

  // The balance is gone, and 1 MiB owes the rent of a day.
  minx::Hash pk;
  std::memcpy(pk.data(), prog.data(), pk.size());
  BOOST_REQUIRE(server->_l2DebitProgramAccountSync(
      pk, server->_l2ProgramAccountBalanceSync(pk)).ok);
  ageRent(dir / "cesfilestore" / (cas.substr(1) + ".sidecar.toml"), 86'400'000'000);
  fh->sweepQuarantine();

  CesFileClient::StatInfo st{};
  BOOST_CHECK_EQUAL(mine.stat(cas, st), CES_ERROR_QUARANTINED);
  BOOST_CHECK(!fs::exists(dir / "cesfilestore" / cas.substr(1)));
  // The same bytes do not come back.
  CES_REQUIRE_OK(mine.create(stage, 1 << 20, 0, 100'000'000, bal, cost));
  BOOST_CHECK_EQUAL(mine.sealCas(stage, cas, sha, bal, dedup), CES_ERROR_QUARANTINED);
}

// The sidecar is TOML, so a name must be UTF-8. CREATE refuses another one and
// takes no credits, for a flat file and for a kv store. A name in UTF-8 works,
// and STAT finds the file.
BOOST_AUTO_TEST_CASE(ANameThatIsNotUtf8) {
  const std::string source = home + "src.lua";   // pays for the kv store
  make(source);
  auto credits = [&] {
    return server->_l2ProgramAccountBalanceSync(owner.getPublicKeyAsHash());
  };
  uint64_t a = 0, b = 0;
  for (const std::string& bad : {std::string("caf\xE9.txt"), std::string("\xFF"),
                                 std::string("a\xC3"), std::string("\xED\xA0\x80")}) {
    const int64_t before = credits();
    BOOST_CHECK_EQUAL(mine.create(home + bad, 1, 0, 1'000'000'000, a, b), CES_ERROR_BAD_NAME);
    BOOST_CHECK_GT(credits(), before - 100'000'000);
    FileExecReq kv = req(kKvCreate, home + bad + ".kv", owner);
    kv.sourceName = source;
    BOOST_CHECK_EQUAL(exec(kv), CES_ERROR_BAD_NAME);
  }
  const std::string good = home + "caf\xC3\xA9.txt";
  make(good);
  BOOST_CHECK_LE(balanceOf(good), 100'000'000u);
}

// The directory of a kv store belongs to logkv. Nobody makes a file or another
// store in it, so nobody can replace its data.
BOOST_AUTO_TEST_CASE(NobodyMakesAFileInsideAStore) {
  const std::string source = home + "src.lua", kv = "/p/board.kv";
  make(source);
  FileExecReq r = req(kKvCreate, kv, owner);
  r.sourceName = source;
  CES_REQUIRE_OK(exec(r));
  uint64_t a = 0, b = 0;
  for (const char* file : {"/18446744073709551615.snapshot", "/99999999999999999999.snapshot",
                           "/notes.txt", "/deeper/notes.txt"}) {
    BOOST_TEST_CONTEXT(file) {
      CES_CHECK_RC_EQ(theirs.create(kv + file, 1, 0, 1'000'000, a, b), CES_ERROR_PATH_CONFLICT);
    }
  }
  r = req(kKvCreate, kv + "/inner.kv", owner);
  r.sourceName = source;
  CES_CHECK_RC_EQ(exec(r), CES_ERROR_PATH_CONFLICT);
  CES_CHECK_OK(theirs.create("/p/board.kv.txt", 1, 0, 1'000'000, a, b));   // a neighbor is no child
}

// A kv file has no balance that pays rent, so it takes no deposit. The payer
// keeps the credits. A key of the store takes one.
BOOST_AUTO_TEST_CASE(AKvFileTakesNoDeposit) {
  const std::string source = home + "src.lua", kv = home + "a.kv";
  make(source);
  FileExecReq r = req(kKvCreate, kv, owner);
  r.sourceName = source;
  CES_REQUIRE_OK(exec(r));
  r = req(kKvPut, kv, owner);
  r.sourceName = source;
  r.key = {'k'};
  r.value = {'v'};
  r.amount = 1000;
  CES_REQUIRE_OK(exec(r));

  const minx::Hash pk = other.getPublicKeyAsHash();
  const int64_t before = server->_l2ProgramAccountBalanceSync(pk);
  uint64_t bal = 0;
  BOOST_CHECK_EQUAL(theirs.deposit(kv, 500'000'000, bal), CES_ERROR_BAD_INPUT);
  BOOST_CHECK_GT(server->_l2ProgramAccountBalanceSync(pk), before - 100'000'000);
  CES_CHECK_OK(theirs.kvDeposit(kv, {'k'}, 5000, bal));
  BOOST_CHECK_EQUAL(bal, 6000u);
  BOOST_CHECK_EQUAL(theirs.deposit("/s/index.html", 1000, bal), CES_ERROR_BAD_INPUT);
}

// A shrink on a full disk cannot save the new size. The file stays as it was, so
// a read of its full length works.
BOOST_AUTO_TEST_CASE(AShrinkOnAFullDiskChangesNothing) {
  const std::string name = home + "shrink.txt";
  uint64_t bal = 0, cost = 0, size = 0;
  CES_REQUIRE_OK(mine.create(name, 5000, 0, 100'000'000, bal, cost));
  CES_REQUIRE_OK(mine.write(name, 0, ces::Bytes(5000, 'x'), bal));
  uint8_t rc = CES_OK;
  {
    FullDisk full;
    rc = mine.resize(name, 100, size);
  }
  BOOST_CHECK_EQUAL(rc, CES_ERROR_INTERNAL);
  ces::Bytes out;
  minx::Hash h;
  CES_CHECK_OK(mine.read(name, 0, 5000, out, h));
  BOOST_CHECK(out == ces::Bytes(5000, 'x'));

  // With space again the shrink works, and the bytes of a growth are zeros.
  CES_REQUIRE_OK(mine.resize(name, 100, size));
  CES_REQUIRE_OK(mine.resize(name, 200, size));
  CES_REQUIRE_OK(mine.read(name, 100, 100, out, h));
  BOOST_CHECK(out == ces::Bytes(100, 0));
}

// A growth that the disk does not take leaves no bytes behind the end of the file.
// A SEAL and a LAUNCH read them.
BOOST_AUTO_TEST_CASE(AFailedGrowthLeavesNoBytes) {
  const std::string name = home + "stage.bin";
  const fs::path content = dir / "cesfilestore" / name.substr(1);
  const ces::Bytes text(300'000, 'x');
  uint64_t bal = 0, cost = 0, size = 0;
  CES_REQUIRE_OK(mine.create(name, text.size(), 0, 1'000'000'000, bal, cost));
  CES_REQUIRE_OK(mine.write(name, 0, text, bal));
  uint8_t rc = CES_OK;
  {
    FullDisk nearly(500'000);
    rc = mine.append(name, ces::Bytes(400'000, 'y'), bal, size);
  }
  BOOST_CHECK_EQUAL(rc, CES_ERROR_INTERNAL);
  BOOST_CHECK_EQUAL(fs::file_size(content), text.size());

  // This one grows the content, and cannot save the new size.
  const fs::path parent = content.parent_path();
  fs::permissions(parent, fs::owner_read | fs::owner_exe);
  rc = mine.resize(name, 400'000, size);
  fs::permissions(parent, fs::owner_all);
  BOOST_CHECK_EQUAL(rc, CES_ERROR_INTERNAL);
  BOOST_CHECK_EQUAL(fs::file_size(content), text.size());

  std::string path;
  minx::Hash sha;
  bool dedup = false;
  CES_CHECK_OK(mine.sealCas(name, path, sha, bal, dedup));
}

// A new price that the disk cannot save is not set, and the owner learns it.
BOOST_AUTO_TEST_CASE(APriceOnAFullDiskIsNotSet) {
  const std::string name = home + "book.txt";
  make(name);
  uint64_t price = 0;
  CES_REQUIRE_OK(mine.setPrice(name, 7, price));
  uint8_t rc = CES_OK;
  {
    FullDisk full;
    rc = mine.setPrice(name, 1'000'000, price);
  }
  BOOST_CHECK_EQUAL(rc, CES_ERROR_INTERNAL);
  CesFileClient::StatInfo st{};
  CES_REQUIRE_OK(theirs.stat(name, st));
  BOOST_CHECK_EQUAL(st.pricePerKb, 7u);
}

// When the disk saves a rename before the bytes, a power loss leaves an empty
// sidecar, and nobody has the key of the file. So the bytes go to the disk first,
// for the first sidecar of a file and for one that replaces it.
BOOST_AUTO_TEST_CASE(ASidecarIsWrittenBeforeItsRename) {
  const std::string name = home + "order.txt";
  const fs::path sidecar = dir / "cesfilestore" / (name.substr(1) + ".sidecar.toml");
  auto written = [&] {
    struct stat st{};
    BOOST_REQUIRE_EQUAL(::stat(sidecar.c_str(), &st), 0);
    std::lock_guard lk(g_writtenMu);
    const bool there = g_written.contains(st.st_ino);
    g_written.clear();
    return there;
  };
  make(name);
  BOOST_CHECK(written());
  uint64_t price = 0;
  CES_REQUIRE_OK(mine.setPrice(name, 5, price));
  BOOST_CHECK(written());
}

// The key of a new file is in its sidecar only. So the deposit moves after the
// sidecar, and a stop before it loses nothing. The content comes later too, so the
// name is not taken by a file that nobody can use.
BOOST_AUTO_TEST_CASE(ADepositMovesWhenTheKeyIsOnTheDisk) {
  const std::string name = home + "new.txt";
  const fs::path content = dir / "cesfilestore" / name.substr(1);
  const minx::Hash pk = owner.getPublicKeyAsHash();
  const int64_t before = server->_l2ProgramAccountBalanceSync(pk);
  int64_t during = 0;
  bool contentThere = true;
  g_atSidecar = [&] {
    during = server->_l2ProgramAccountBalanceSync(pk);
    contentThere = fs::exists(content);
  };
  uint64_t bal = 0, cost = 0;
  const uint8_t rc = mine.create(name, 1, 0, 1'000'000'000, bal, cost);
  g_atSidecar = nullptr;
  CES_REQUIRE_OK(rc);
  BOOST_CHECK_GT(during, before - 100'000'000);
  BOOST_CHECK(!contentThere);
  BOOST_CHECK(fs::exists(content));
  BOOST_CHECK_LE(server->_l2ProgramAccountBalanceSync(pk), before - 1'000'000'000);
  BOOST_CHECK_GT(bal, 900'000'000u);
}

// The store file has the price of the past. Its bytes go to the disk before its
// rename too, or a power loss makes each file pay the base price.
BOOST_AUTO_TEST_CASE(TheStoreFileIsWrittenBeforeItsRename) {
  make(home + "first.txt");
  {
    std::lock_guard lk(g_writtenMu);
    g_written.clear();
  }
  make(home + "second.txt");   // changes the totals
  struct stat st{};
  BOOST_REQUIRE_EQUAL(::stat((dir / "cesfilestore" / ".store.toml").c_str(), &st), 0);
  std::lock_guard lk(g_writtenMu);
  BOOST_CHECK(g_written.contains(st.st_ino));
}

// So does a saved config, which has the private key of the server.
BOOST_AUTO_TEST_CASE(ASavedConfigIsWrittenBeforeItsRename) {
  const std::string path = server->_exportConfig();
  struct stat st{};
  BOOST_REQUIRE_EQUAL(::stat(path.c_str(), &st), 0);
  std::lock_guard lk(g_writtenMu);
  BOOST_CHECK(g_written.contains(st.st_ino));
}

// /f/<name>/ belongs to the key that holds the name. When another key takes the
// name, the files of the last holder end, and their credits go back.
BOOST_AUTO_TEST_CASE(ANameTakesItsZoneAlong) {
  const minx::Hash first = owner.getPublicKeyAsHash(), second = other.getPublicKeyAsHash();
  const auto moveName = [&](const std::string& name) {
    BOOST_REQUIRE(server->_registerKeyName(first, "moved on"));
    CesFileClient::StatInfo st{};
    CES_CHECK_OK(theirs.stat("/f/" + name + "/keep", st));   // nobody has the name
    BOOST_REQUIRE(server->_registerKeyName(second, name));
  };
  uint64_t a = 0, b = 0;

  // The page of the last holder, and a directory at the place of the page.
  for (const std::string old : {"/f/shop/index.html", "/f/bank/index.html/x"}) {
    BOOST_TEST_CONTEXT(old) {
      const std::string name = old.substr(3, 4), page = "/f/" + name + "/index.html";
      BOOST_REQUIRE(server->_registerKeyName(first, name));
      make("/f/" + name + "/keep");
      make(old);
      moveName(name);
      const int64_t before = server->_l2ProgramAccountBalanceSync(first);
      CES_CHECK_OK(theirs.create(page, 1, 0, 1'000'000, a, b));
      BOOST_CHECK_GT(server->_l2ProgramAccountBalanceSync(first), before + 90'000'000);
      CES_CHECK_RC_EQ(mine.write(page, 0, {'x'}, a), CES_ERROR_NOT_OWNER);
      // A page that the new holder does not know ends when somebody opens it.
      ces::Bytes out;
      minx::Hash hash;
      CES_CHECK_RC_EQ(theirs.read("/f/" + name + "/keep", 0, 1, out, hash),
                      CES_ERROR_FILE_NOT_FOUND);
      // The files of the holder stay.
      CES_CHECK_OK(theirs.create("/f/" + name + "/b", 1, 0, 1'000'000, a, b));
      CES_CHECK_RC_EQ(theirs.create(page + "/x", 1, 0, 1'000'000, a, b),
                      CES_ERROR_PATH_CONFLICT);
    }
  }

  // One file at /f/park closes the zone.
  BOOST_REQUIRE(server->_registerKeyName(first, "park"));
  make("/f/park");
  BOOST_REQUIRE(server->_registerKeyName(first, "moved on"));
  BOOST_REQUIRE(server->_registerKeyName(second, "park"));
  CES_CHECK_OK(theirs.create("/f/park/index.html", 1, 0, 1'000'000, a, b));
}

// A file whose name went to another key ends at its next touch, and its credits go to
// the last holder. So it takes no deposit.
BOOST_AUTO_TEST_CASE(AFileOfALostNameTakesNoDeposit) {
  const minx::Hash first = owner.getPublicKeyAsHash(), second = other.getPublicKeyAsHash();
  const std::string page = "/f/cafe/index.html";
  BOOST_REQUIRE(server->_registerKeyName(first, "cafe"));
  make(page);
  BOOST_REQUIRE(server->_registerKeyName(first, "moved on"));
  uint64_t bal = 0;
  CES_CHECK_OK(theirs.deposit(page, 1000, bal));   // nobody has the name

  BOOST_REQUIRE(server->_registerKeyName(second, "cafe"));
  const int64_t before = server->_l2ProgramAccountBalanceSync(second);
  BOOST_CHECK_EQUAL(theirs.deposit(page, 500'000'000, bal), CES_ERROR_FILE_NOT_FOUND);
  BOOST_CHECK_GT(server->_l2ProgramAccountBalanceSync(second), before - 100'000'000);
}

// A name has one zone, at its form with underscores. The server makes no new file at
// another form, on the wire and for a program. A file that an older one made there stays.
BOOST_AUTO_TEST_CASE(ANameHasOneZone) {
  const std::string source = home + "src.lua";   // pays for the kv store
  make(source);
  BOOST_REQUIRE(server->_registerKeyName(owner.getPublicKeyAsHash(), "Ada Lovelace"));
  const auto makeStore = [&](const std::string& path) {
    FileExecReq r = req(kKvCreate, path, owner);
    r.sourceName = source;
    return exec(r);
  };
  uint64_t a = 0, b = 0;
  for (const std::string zone : {"/f/Ada Lovelace", "/f/_Ada_Lovelace", "/f/Ada_Lovelace_"}) {
    BOOST_TEST_CONTEXT(zone) {
      CES_CHECK_RC_EQ(mine.create(zone + "/page", 1, 0, 1'000'000, a, b), CES_ERROR_BAD_NAME);
      CES_CHECK_RC_EQ(makeStore(zone + "/db"), CES_ERROR_BAD_NAME);
    }
  }
  CES_CHECK_OK(makeStore("/f/Ada_Lovelace/db"));
  make("/f/Ada_Lovelace/page");
  CES_CHECK_RC_EQ(makeStore("/c/" + std::string(64, 'a')), CES_ERROR_BAD_NAME);   // not of a name

  // Move the page to the directory where an older server made it.
  const fs::path right = dir / "cesfilestore/f/Ada_Lovelace";
  const fs::path spaced = dir / "cesfilestore/f/Ada Lovelace";
  fs::create_directory(spaced);
  for (const char* file : {"page", "page.sidecar.toml"}) fs::rename(right / file, spaced / file);
  const std::string old = "/f/Ada Lovelace/page";
  const std::string sidecar = (spaced / "page.sidecar.toml").string();
  toml::table t = toml::parse_file(sidecar);
  t.insert_or_assign("name", old);
  std::ofstream(sidecar, std::ios::trunc) << t << '\n';

  CES_CHECK_OK(mine.write(old, 0, {'x'}, a));
  ces::Bytes out;
  minx::Hash hash;
  CES_CHECK_OK(theirs.read(old, 0, 1, out, hash));
  BOOST_CHECK(out == ces::Bytes(1, 'x'));
  // A create of a file that is there says so, as before.
  CES_CHECK_RC_EQ(mine.create(old, 1, 0, 1'000'000, a, b), CES_ERROR_FILE_EXISTS);
  CES_CHECK_RC_EQ(makeStore(old), CES_ERROR_FILE_EXISTS);
  CES_CHECK_OK(mine.deleteFile(old, a));
}

// A program that deletes its own file has no account after it. The owner gets the
// credits, as with a DELETE on the wire.
BOOST_AUTO_TEST_CASE(AProgramThatDeletesItsFilePaysItsOwner) {
  const std::string name = home + "job.lua";
  const uint64_t balance = make(name);   // about 100'000'000
  const minx::Hash pk = owner.getPublicKeyAsHash();
  const int64_t before = server->_l2ProgramAccountBalanceSync(pk);
  FileExecReq r = req(kDelete, name, owner);
  r.sourceName = name;
  CES_CHECK_OK(exec(r));
  BOOST_CHECK_GT(server->_l2ProgramAccountBalanceSync(pk),
                 before + static_cast<int64_t>(balance / 2));
  CesFileClient::StatInfo st{};
  BOOST_CHECK_EQUAL(mine.stat(name, st), CES_ERROR_FILE_NOT_FOUND);
}

// The end of a think call gives the refund and then takes its hold off the
// list. A debit that fails at that moment must see one of the two.
BOOST_AUTO_TEST_CASE(ADebitAtTheEndOfACallKeepsTheProgram) {
  const std::string source = home + "bot.lua", name = home + "notes.txt";
  make(source);
  make(name);
  FileHandler* fh = server->fileHandler();
  std::array<uint8_t, 32> pk{};
  BOOST_REQUIRE(fh->readProgramPubkey(source, pk));
  minx::Hash prog;
  std::memcpy(prog.data(), pk.data(), pk.size());

  // One call after the other. Each holds all but 10'000, less than one verb.
  std::atomic<bool> stop{false};
  std::thread calls([&] {
    while (!stop.load()) {
      const int64_t bal = server->_l2ProgramAccountBalanceSync(prog);
      if (bal <= 10'000) continue;
      const uint64_t hold = static_cast<uint64_t>(bal) - 10'000;
      server->accountHolds().add(prog, hold);
      bool held = false;
      server->_l2Transact([&](LedgerTxn& t) { held = t.debitAccount(prog, hold); });
      if (held)
        server->_l2Transact([&](LedgerTxn& t) { t.credit(prog, static_cast<int64_t>(hold)); });
      server->accountHolds().remove(prog, hold);
    }
  });
  bool kept = true;
  int round = 0;
  for (; round < 2000 && kept; ++round) {   // about 40'000 a round, of 100'000'000
    FileExecReq r = req(kRead, name, owner);
    r.sourceName = source;
    exec(r);
    runSync(server->_rpcTaskIOExecutor(), [&] { return fh->debitBalance(source, 20'000); });
    kept = fh->readProgramPubkey(source, pk);
  }
  stop = true;
  calls.join();
  BOOST_CHECK_MESSAGE(kept, "the program is gone after round " << round);
}

// A stranger gets one answer for each path in the private zone of a person.
BOOST_AUTO_TEST_CASE(AStrangerLearnsNothingAboutPrivateFiles) {
  const std::string box = "/m/" + owner.getPublicKeyHexStr() + "/";
  uint64_t n = 0, m = 0;
  CES_REQUIRE_OK(mine.create(box + "there", 1, 0, 100'000'000, n, m));
  for (const std::string& name : {box + "there", box + "not-there"}) {
    BOOST_TEST_CONTEXT(name) {
      BOOST_CHECK_EQUAL(theirs.deposit(name, 0, n), CES_ERROR_NOT_OWNER);
      BOOST_CHECK_EQUAL(theirs.write(name, 0, {'x'}, n), CES_ERROR_NOT_OWNER);
      BOOST_CHECK_EQUAL(theirs.append(name, {'x'}, n, m), CES_ERROR_NOT_OWNER);
      BOOST_CHECK_EQUAL(theirs.resize(name, 5, n), CES_ERROR_NOT_OWNER);
      BOOST_CHECK_EQUAL(theirs.withdraw(name, 1, n), CES_ERROR_NOT_OWNER);
      BOOST_CHECK_EQUAL(theirs.setPrice(name, 1, n), CES_ERROR_NOT_OWNER);
      BOOST_CHECK_EQUAL(theirs.deleteFile(name, n), CES_ERROR_NOT_OWNER);
    }
  }
  CES_CHECK_OK(mine.deposit(box + "there", 1000, n));   // the owner can
}

// A deposit into a key writes its value again, so it pays the write fee of a put.
BOOST_AUTO_TEST_CASE(ADepositPaysForItsWrite) {
  const std::string source = home + "prog.lua", kv = home + "big.kv";
  make(source);
  FileExecReq r = req(kKvCreate, kv, owner);
  r.sourceName = source;
  CES_REQUIRE_OK(exec(r));
  r = req(kKvPut, kv, owner);
  r.sourceName = source;
  r.key = {'k'};
  r.value.assign(10 * 1024, 'v');
  r.amount = 1000;
  CES_REQUIRE_OK(exec(r));
  const minx::Hash pk = other.getPublicKeyAsHash();
  const int64_t before = server->_l2ProgramAccountBalanceSync(pk);
  uint64_t cell = 0;
  CES_REQUIRE_OK(theirs.kvDeposit(kv, {'k'}, 1, cell));
  BOOST_CHECK_EQUAL(cell, 1001u);
  BOOST_CHECK_EQUAL(before - server->_l2ProgramAccountBalanceSync(pk), 1 + 10 * 1000);
}

// The sidecar of a file has the only key of its credits. So the credits are on the
// disk in their new place before it goes, in a DELETE and in a SEAL.
BOOST_AUTO_TEST_CASE(TheRefundIsWrittenBeforeTheKeyGoes) {
  const std::string gone = home + "gone.txt", stage = home + "stage.txt";
  make(gone);
  make(stage);
  auto keyOf = [&](const std::string& name) {
    return fs::exists(dir / "cesfilestore" / (name.substr(1) + ".sidecar.toml"));
  };
  std::string file = gone;
  std::vector<bool> keyThere;
  g_atAccountLog = [&] { keyThere.push_back(keyOf(file)); };
  uint64_t n = 0;
  const uint8_t deleted = mine.deleteFile(gone, n);
  file = stage;
  std::string cas;
  minx::Hash sha{};
  bool dedup = false;
  const uint8_t sealed = mine.sealCas(stage, cas, sha, n, dedup);
  g_atAccountLog = nullptr;
  CES_REQUIRE_OK(deleted);
  CES_REQUIRE_OK(sealed);
  BOOST_REQUIRE_EQUAL(keyThere.size(), 2u);
  BOOST_CHECK(keyThere[0]);
  BOOST_CHECK(keyThere[1]);
  BOOST_CHECK(!keyOf(gone));
  BOOST_CHECK(!keyOf(stage));
}

BOOST_AUTO_TEST_SUITE_END()
