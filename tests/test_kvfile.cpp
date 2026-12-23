// ===========================================================================
// kv file type tests — builtin:file managing a logkv key-value store whose
// keys are self-renting cells.
// ===========================================================================
//
// Each kv value is stored as [balance u64][last_charged_us u64][user bytes]:
// a file-service-owned billing header the program never sees (GET strips it).
// A key is funded with a deposit (KV_PUT seed / KV_DEPOSIT top-up) whose credits
// are burned to the server, then it pays its own rent (feeFileRent x (key+value
// bytes) x time) on the daily sweep and is evicted when its balance hits 0. A kv
// file has no program account and no whole-file rent: the per-cell headers are
// the sole balance record. These tests drive FileHandler::exec directly (the
// in-process path builtin:compute uses) and call the sweep directly.

#define BOOST_TEST_DYN_LINK
#include "test_common.h"

#include <ces/cesplex/session.h>
#include <ces/l2/file_handler.h>
#include <ces/util/sync_call.h>
#include <boost/asio/post.hpp>
#include <ces/l2/file_client.h>
#include <ces/server.h>
#include <ces/keys.h>
#include <ces/buffer.h>
#include <ces/ramfilestore.h>   // ces::sha256

#include <boost/asio/io_context.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <toml++/toml.hpp>

#include <sys/resource.h>

#include <chrono>
#include <csignal>
#include <cstring>
#include <fstream>
#include <future>
#include <optional>
#include <string>

using namespace ces;

namespace {

// kv verb codes (mirror file_handler.cpp's anon-namespace constants). Exec-only.
constexpr uint8_t KV_CREATE  = 0x0b;
constexpr uint8_t KV_PUT     = 0x0c;
constexpr uint8_t KV_GET     = 0x0d;
constexpr uint8_t KV_ERASE   = 0x0e;
constexpr uint8_t KV_ITER    = 0x0f;
constexpr uint8_t KV_DEPOSIT = 0x10;
constexpr uint8_t KV_RANGE   = 0x11;
constexpr uint8_t KV_STAT    = 0x12;
constexpr uint8_t FLAT_STAT  = 0x04;
constexpr uint8_t FLAT_DELETE = 0x08;

// Per-cell billing header overhead (matches kKvHeaderLen in file_handler.cpp).
constexpr uint64_t HDR = 16;

constexpr uint64_t kRentFee = 1'000'000'000;   // raw for each byte and day
constexpr uint64_t kDayUs = 86'400'000'000;

std::string toHex(const minx::Hash& h) {
  static const char* d = "0123456789abcdef";
  std::string s; s.reserve(64);
  for (auto b : h) { s += d[(b >> 4) & 0xF]; s += d[b & 0xF]; }
  return s;
}
std::array<uint8_t, 32> toArr(const minx::Hash& h) {
  std::array<uint8_t, 32> a{}; std::memcpy(a.data(), h.data(), 32); return a;
}
ces::Bytes b_(const std::string& s) { return ces::Bytes(s.begin(), s.end()); }
std::string s_(const ces::Bytes& b) { return std::string(b.begin(), b.end()); }

struct KvFixture {
  std::unique_ptr<CesServer> server;
  fs::path tempDir;
  uint16_t rpcPort = 0;
  minx::Hash serverPriv;
  KeyPair serverKey;
  KeyPair ownerKey;

  KvFixture()
      : serverPriv([](){ minx::Hash h; h.fill(0xEE); return h; }()),
        serverKey(serverPriv) {
    blog::init();
    blog::set_level(blog::fatal);
    tempDir = makeUniqueTempDir("kvfile");
    startServer();
    server->_brr(serverKey.getPublicKeyAsHash(), 100'000'000'000ull);
    server->_brr(ownerKey.getPublicKeyAsHash(), 100'000'000'000ull);
    server->_drainLogic();

    // Billing source: a /s/ file (unmetered → deposits mint, write cost waived).
    auto fc = std::make_unique<CesFileClient>();
    fc->setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
    BOOST_REQUIRE_EQUAL((int)fc->connect("localhost", rpcPort, serverKey), (int)CES_OK);
    uint64_t bal = 0, cost = 0;
    BOOST_REQUIRE_EQUAL((int)fc->create("/s/kvsrc.lua", 1, 0, 0, bal, cost), (int)CES_OK);
  }

  CesConfig buildConfig() {
    CesConfig cfg = makeTestConfig(
      tempDir, serverPriv, std::numeric_limits<uint64_t>::max());
    cfg.rpcPort = 0;
    cfg.rpcAutoPort = true;
    cfg.cesplexMounts = { {"/ces/file/1", "builtin:file"} };
    cfg.cesFileStoreMaxBytes = 100 * 1024 * 1024;
    cfg.feeFileRent = static_cast<int64_t>(kRentFee);
    cfg.feeQuery = 20000;
    return cfg;
  }

  void startServer() {
    server = std::make_unique<CesServer>(buildConfig());
    uint16_t port = server->start(0);
    BOOST_REQUIRE_MESSAGE(port > 0, "server port bind failed");
    rpcPort = server->_rpcBoundPort();
    BOOST_REQUIRE_MESSAGE(rpcPort > 0, "rpc port bind failed");
  }

  // Stop and rebuild the server on the SAME store dir. FileHandler::stop()
  // closes the kv-store cache, so a reopened store must reload from the
  // on-disk logkv event log — the real persistence guarantee.
  void restartServer() {
    server->stop();
    startServer();
  }

  ~KvFixture() {
    if (server) server->stop();
    boost::system::error_code ec;
    fs::remove_all(tempDir, ec);
  }

  FileExecResp exec(const FileExecReq& req) {
    boost::asio::io_context io;
    auto work = boost::asio::make_work_guard(io);
    std::optional<FileExecResp> out;
    server->fileHandler()->exec(req,
      [&](FileExecResp r) { out = std::move(r); work.reset(); },
      io.get_executor());
    io.run();
    return std::move(*out);
  }

  // Build a kv request under the owner's home dir, billed to /s/kvsrc.lua.
  FileExecReq req(uint8_t verb, const std::string& name) {
    FileExecReq r;
    r.verb = verb;
    r.name = name;
    r.ownerPubkey = toArr(ownerKey.getPublicKeyAsHash());
    r.sourceName = "/s/kvsrc.lua";
    return r;
  }
  std::string home() { return "/h/" + toHex(ownerKey.getPublicKeyAsHash()) + "/"; }

  // Create an empty kv-store (no deposit — cells are funded per-key).
  void createStore(const std::string& name) {
    auto cr = req(KV_CREATE, name);
    cr.initialDeposit = 0;
    CES_REQUIRE_OK(exec(cr).status);
  }
  // Put a record into a cell, seeding the cell's rent balance with `deposit`.
  uint8_t put(const std::string& name, const std::string& k,
              const std::string& v, uint64_t deposit) {
    auto r = req(KV_PUT, name); r.key = b_(k); r.value = b_(v); r.amount = deposit;
    return exec(r).status;
  }
  // A put pays until the next sweep. So a key that owes more than it has is one from
  // the time before the rent went up. This makes such keys, with a balance of 1.
  void putWhileRentIsFree(const std::vector<std::string>& names, const std::string& k,
                          const std::string& v) {
    BOOST_REQUIRE(server->_setConfigKnob("fee_file_rent", 0));
    for (const auto& name : names) CES_REQUIRE_OK(put(name, k, v, 1));
    BOOST_REQUIRE(server->_setConfigKnob("fee_file_rent", kRentFee));
  }
  FileExecResp kvStat(const std::string& name, const std::string& k) {
    auto r = req(KV_STAT, name); r.key = b_(k);
    auto resp = exec(r);
    CES_REQUIRE_OK(resp.status);
    BOOST_REQUIRE(resp.found);
    return resp;
  }
  int64_t credits() {
    return server->_l2ProgramAccountBalanceSync(ownerKey.getPublicKeyAsHash());
  }
  // What the owner pays for a verb that works.
  int64_t costOf(FileExecReq r) {
    r.payByAccount = true;
    r.payerAccount = toArr(ownerKey.getPublicKeyAsHash());
    const int64_t before = credits();
    CES_CHECK_OK(exec(r).status);
    return before - credits();
  }
  // The bytes of the files of a store.
  uint64_t fileBytes(const std::string& name) {
    uint64_t total = 0;
    for (fs::directory_iterator it(contentPath(name)), end; it != end; ++it)
      total += fs::file_size(it->path());
    return total;
  }
  // The read fee for a load: the files of the store, and 4 KB at least.
  int64_t loadFee(const std::string& name) {
    return static_cast<int64_t>((std::max<uint64_t>(fileBytes(name), 4096) + 1023) / 1024) *
           server->_config().feeFileRead;
  }
  // Close all stores but a new empty one. From now on, one is open at a time.
  void closeStores() {
    server->fileHandler()->_testSetKvMemory(1);
    createStore(home() + "new" + std::to_string(++newStores) + ".kv");
  }
  int newStores = 0;
  // The rent sweep of the next day. A cell with a balance of 1 is dry then.
  void sweepTomorrow() {
    server->fileHandler()->sweepKvRent(getMicrosSinceEpoch() + kDayUs);
  }
  uint64_t statSize(const std::string& name) {
    return exec(req(FLAT_STAT, name)).size;
  }
  fs::path sidecarPath(const std::string& name) {
    return fs::path(server->_config().cesFileStoreDir) /
           (name.substr(1) + ".sidecar.toml");
  }
  fs::path contentPath(const std::string& name) {
    return fs::path(server->_config().cesFileStoreDir) / name.substr(1);
  }
  // The totals of the metered store.
  void totals(uint64_t& files, uint64_t& bytes) {
    BOOST_REQUIRE(server->fileHandler()->storeStats(files, bytes));
  }
  // Make a store look as if its last activity was `secs` ago. `sidecar` moves
  // the times and the rent marks of the sidecar back, for a time at the base
  // price, and `files` moves the write times of the store directory and of its
  // files back.
  void ageStore(const std::string& name, uint64_t secs, bool sidecar, bool files) {
    if (sidecar) {
      const fs::path sp = sidecarPath(name);
      toml::table t = toml::parse_file(sp.string());
      const int64_t us = static_cast<int64_t>(secs) * 1'000'000;
      const int64_t mod = t["modified_us"].value_or<int64_t>(0);
      const int64_t rent = t["last_rent_us"].value_or<int64_t>(0);
      const int64_t index = t["rent_index"].value_or<int64_t>(0);
      t.insert_or_assign("modified_us", mod - us);
      t.insert_or_assign("last_rent_us", rent - us);
      t.insert_or_assign("rent_index", index - us / 1000 * 10000);
      std::ofstream(sp.string(), std::ios::trunc) << t << '\n';
    }
    if (files) {
      const fs::path cp = contentPath(name);
      std::vector<fs::path> all{cp};
      for (fs::directory_iterator it(cp), end; it != end; ++it)
        all.push_back(it->path());
      for (const auto& p : all)
        fs::last_write_time(
            p, fs::last_write_time(p) - static_cast<std::time_t>(secs));
    }
  }
  // The sidecar `size` field read straight off disk (the store's disk-use estimate).
  uint64_t sidecarSize(const std::string& name) {
    fs::path p = fs::path(server->_config().cesFileStoreDir) /
                 (name.substr(1) + ".sidecar.toml");
    std::ifstream f(p.string());
    std::string line;
    while (std::getline(f, line))
      if (line.rfind("size = ", 0) == 0) return std::stoull(line.substr(7));
    return 0;
  }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(KvFileTests, KvFixture)

// The server holds an open store in memory in full. So it closes the stores that
// were idle the longest, and they load again.
BOOST_AUTO_TEST_CASE(TheOpenStoresFitInTheirMemory) {
  FileHandler* fh = server->fileHandler();
  constexpr uint64_t kMemory = 4 * 1024 * 1024;
  fh->_testSetKvMemory(kMemory);
  const std::string big(300 * 1024, 'x');
  const auto name = [&](int i) { return home() + "s" + std::to_string(i) + ".kv"; };
  for (int i = 0; i < 20; ++i) {
    createStore(name(i));
    CES_REQUIRE_OK(put(name(i), "k", big, 1'000'000'000'000ull));
    const size_t open = fh->_testSetKvMemory(kMemory);
    BOOST_CHECK_LE(open, kMemory / big.size());
    BOOST_CHECK_GE(open, std::min(i + 1, 3));
  }
  for (int i = 0; i < 20; ++i) {
    auto r = req(KV_GET, name(i)); r.key = b_("k");
    const auto rp = exec(r);
    CES_REQUIRE_OK(rp.status);
    BOOST_CHECK(rp.found && rp.value.size() == big.size());
  }
}

// A store that needs more than all of that memory would end the server each time
// that somebody opens it.
BOOST_AUTO_TEST_CASE(AStoreLargerThanTheMemoryIsFull) {
  const std::string name = home() + "one.kv";
  createStore(name);
  // Small cells: each takes about 160 bytes of memory for its 21 bytes.
  constexpr uint64_t kMemory = 100 * 1024;
  server->fileHandler()->_testSetKvMemory(kMemory);
  uint8_t rc = CES_OK;
  int cells = 0;
  while (rc == CES_OK && cells < 1000) {
    rc = put(name, std::to_string(1000 + cells), "v", 1);
    if (rc == CES_OK) ++cells;
  }
  CES_CHECK_RC_EQ(rc, CES_ERROR_STORE_FULL);
  BOOST_CHECK_GT(cells, 100);
  BOOST_CHECK_LT(cells, static_cast<int>(kMemory / 160));
  // The store still works, and an erase makes room.
  CES_CHECK_OK(put(name, "1000", "w", 1));
  auto er = req(KV_ERASE, name); er.key = b_("1000");
  CES_CHECK_OK(exec(er).status);
  CES_CHECK_OK(put(name, "9999", "v", 1));
}

// A closed store loads in full, and all other work waits. So each verb that loads one
// pays the read fee for its bytes, also an erase of a key that is not there. Else one
// person stops the server at no cost, with two stores that do not fit into the memory
// together.
BOOST_AUTO_TEST_CASE(ALoadOfAClosedStoreIsPaid) {
  server->_brr(ownerKey.getPublicKeyAsHash(), 100'000'000'000'000ull);
  server->_drainLogic();
  const std::string name = home() + "cold.kv";
  createStore(name);
  CES_REQUIRE_OK(put(name, "k", std::string(20'000, 'x'), 1'000'000'000'000ull));

  for (uint8_t verb : {KV_GET, KV_STAT, KV_ITER, KV_RANGE, KV_PUT, KV_DEPOSIT, KV_ERASE}) {
    BOOST_TEST_CONTEXT(int(verb)) {
      auto r = req(verb, name);
      r.key = b_(verb == KV_ERASE ? "none" : "k");
      r.value = b_(std::string(20'000, 'y'));
      r.amount = 1;
      closeStores();
      const int64_t load = loadFee(name);
      BOOST_CHECK_GE(load, 20 * server->_config().feeFileRead);
      const int64_t cold = costOf(r);
      const int64_t open = costOf(r);
      BOOST_CHECK_EQUAL(cold, open + load);
      if (verb != KV_PUT && verb != KV_DEPOSIT) BOOST_CHECK_EQUAL(open, 0);
    }
  }

  // To open an empty store takes time too. It costs as much as 4 KB.
  const std::string empty = home() + "empty.kv";
  createStore(empty);
  closeStores();
  BOOST_CHECK_EQUAL(costOf(req(KV_ITER, empty)), 4 * server->_config().feeFileRead);

  // Who cannot pay gets no load, so the next reader still pays for it.
  closeStores();
  KeyPair poor;
  server->_brr(poor.getPublicKeyAsHash(), 1000);
  server->_drainLogic();
  auto get = req(KV_GET, name);
  get.key = b_("k");
  auto broke = get;
  broke.payByAccount = true;
  broke.payerAccount = toArr(poor.getPublicKeyAsHash());
  CES_CHECK_RC_EQ(exec(broke).status, CES_ERROR_INSUFFICIENT_BALANCE);
  BOOST_CHECK_EQUAL(server->_l2ProgramAccountBalanceSync(poor.getPublicKeyAsHash()), 1000);
  BOOST_CHECK_EQUAL(costOf(get), loadFee(name));

  // An audit reads the store too, and its signer pays.
  const auto audit = [&](const KeyPair& who) {
    uint64_t size = 0;
    std::string sha, ownerHex;
    return server->fileHandler()->auditStatPublicFile(
        name, who.getPublicKeyHexStr(), size, sha, ownerHex);
  };
  closeStores();
  BOOST_CHECK(!audit(poor));
  int64_t before = credits();
  BOOST_CHECK(audit(ownerKey));
  BOOST_CHECK_EQUAL(before - credits(), loadFee(name));
  before = credits();
  BOOST_CHECK(audit(ownerKey));
  BOOST_CHECK_EQUAL(before - credits(), 0);

  // A program pays from the balance of its file, which also pays its own rent here.
  auto make = req(0x01, home() + "prog.lua");
  make.size = 1;
  make.initialDeposit = 1'000'000'000'000ull;
  CES_REQUIRE_OK(exec(make).status);
  std::array<uint8_t, 32> pk{};
  BOOST_REQUIRE(server->fileHandler()->readProgramPubkey(make.name, pk));
  minx::Hash wallet{};
  std::memcpy(wallet.data(), pk.data(), pk.size());
  closeStores();
  const int64_t load = loadFee(name);
  before = server->_l2ProgramAccountBalanceSync(wallet);
  get.sourceName = make.name;
  CES_CHECK_OK(exec(get).status);
  const int64_t paid = before - server->_l2ProgramAccountBalanceSync(wallet);
  BOOST_CHECK_GE(paid, load);
  BOOST_CHECK_LT(paid, 2 * load);
}

// On the wire, a deposit pays for the load and for itself, and it arrives. A STAT
// loads no store, because a web gateway pays for the STAT of any visitor. The channels
// stay open to the end, so the sums have no bill of the network.
BOOST_AUTO_TEST_CASE(OnTheWireADepositPaysForTheLoadAndAStatLoadsNothing) {
  const minx::Hash owner = ownerKey.getPublicKeyAsHash();
  server->_brr(owner, 100'000'000'000'000ull);
  server->_drainLogic();
  const std::string name = home() + "cold.kv";
  createStore(name);
  constexpr uint64_t kDeposit = 1'000'000'000'000;
  CES_REQUIRE_OK(put(name, "k", std::string(20'000, 'x'), kDeposit));

  CesFileClient fc;
  fc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(fc.connect("localhost", rpcPort, ownerKey));
  CesFileClient::StatInfo info;
  CES_REQUIRE_OK(fc.stat(name, info));
  BOOST_CHECK_EQUAL(info.size, 1 + HDR + 20'000);   // open: its data
  closeStores();
  int64_t before = credits();
  CES_REQUIRE_OK(fc.stat(name, info));
  BOOST_CHECK_EQUAL(before - credits(), static_cast<int64_t>(server->_config().feeQuery));
  BOOST_CHECK_EQUAL(info.size, fileBytes(name));    // closed: its files

  // The write fee of 20 KB, the deposit of 5, and the load.
  const int64_t itself = 20 * server->_config().feeFileWrite + 5;
  uint64_t cell = 0;
  before = credits();
  int64_t load = loadFee(name);
  CES_CHECK_OK(fc.kvDeposit(name, b_("k"), 5, cell));
  BOOST_CHECK_EQUAL(cell, kDeposit + 5);
  BOOST_CHECK_EQUAL(before - credits(), itself + load);

  // A deposit into a missing key made the server load the store too.
  closeStores();
  before = credits();
  load = loadFee(name);
  CES_CHECK_RC_EQ(fc.kvDeposit(name, b_("none"), 5, cell), CES_ERROR_FILE_NOT_FOUND);
  BOOST_CHECK_EQUAL(before - credits(), load);

  // The two charges are one request, with a number and without one. A copy of it pays
  // nothing and gets no OK, when the store is open and when it is closed. The server
  // ends the channel at a second copy, so each request has its own channel.
  for (const auto& [numbered, closed] :
       {std::pair{false, false}, {false, true}, {true, false}, {true, true}}) {
    BOOST_TEST_CONTEXT("numbered " << numbered << ", closed " << closed) {
      CesPlexClient cpc;
      cpc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
      CES_REQUIRE_OK(cpc.connect("localhost", rpcPort, "/ces/file/1", ownerKey));
      closeStores();
      server->_drainLogic();
      ces::Bytes pre, resp;
      ces::Buffer::put<uint32_t>(pre, numbered ? server->_nonceOf(owner) + 1 : CES_NONCELESS);
      ces::Buffer::put<uint64_t>(pre, 5);
      ces::Buffer::put<uint16_t>(pre, 1);
      pre.push_back('k');
      ces::Buffer::put<uint16_t>(pre, static_cast<uint16_t>(name.size()));
      pre.insert(pre.end(), name.begin(), name.end());
      const auto env = cpc.buildEnvelope(KV_DEPOSIT, pre);
      const auto send = [&] {
        return cpc.driveVerb(KV_DEPOSIT, env, /*fixedPre=*/8, nullptr, resp);
      };
      before = credits();
      load = loadFee(name);
      CES_REQUIRE_OK(send());
      cell += 5;
      BOOST_CHECK_EQUAL(ces::Buffer::peek<uint64_t>(resp.data()), cell);
      BOOST_CHECK_EQUAL(before - credits(), itself + load);
      if (closed) closeStores();
      before = credits();
      CES_CHECK_RC_EQ(send(), CES_ERROR_WRONG_NONCE);
      BOOST_CHECK_EQUAL(before - credits(), 0);
    }
  }
}

// A small store loads for almost nothing. So many of them close each other, and not
// the large store of another program, which would pay to load it again.
BOOST_AUTO_TEST_CASE(SmallStoresDoNotCloseALargeOne) {
  constexpr size_t kStores = 8;
  const std::string large = home() + "large.kv";
  createStore(large);
  CES_REQUIRE_OK(put(large, "k", std::string(300 * 1024, 'x'), 1'000'000'000'000ull));
  FileHandler* fh = server->fileHandler();
  fh->_testSetKvMemory(uint64_t(1) << 30, kStores);
  for (int i = 0; i < 20; ++i) createStore(home() + "s" + std::to_string(i) + ".kv");
  BOOST_CHECK_EQUAL(fh->_testSetKvMemory(uint64_t(1) << 30), kStores);
  auto get = req(KV_GET, large);
  get.key = b_("k");
  BOOST_CHECK_EQUAL(costOf(get), 0);   // it is open
}

BOOST_AUTO_TEST_CASE(PutGetEraseIterAndSize) {
  const std::string name = home() + "store.kv";
  createStore(name);
  BOOST_CHECK_EQUAL(statSize(name), 0u);

  // Put k1 -> v1 (size counts key + 16B header + value).
  CES_REQUIRE_OK(put(name, "k1", "v1", 1'000'000'000ull));
  BOOST_CHECK_EQUAL(statSize(name), 2 + HDR + 2);

  // Get k1 — the header is stripped, only "v1" comes back.
  {
    auto r = req(KV_GET, name); r.key = b_("k1");
    auto resp = exec(r);
    CES_REQUIRE_OK(resp.status);
    BOOST_CHECK(resp.found);
    BOOST_CHECK_EQUAL(s_(resp.value), "v1");
  }
  // Missing key.
  {
    auto r = req(KV_GET, name); r.key = b_("nope");
    auto resp = exec(r);
    CES_REQUIRE_OK(resp.status);
    BOOST_CHECK(!resp.found);
  }

  // Second key, then overwrite k1 (deposit 0: funding + content both preserved
  // for the balance, value replaced).
  CES_REQUIRE_OK(put(name, "k2", "vv2", 1'000'000'000ull));   // +(2+16+3)
  BOOST_CHECK_EQUAL(statSize(name), (2 + HDR + 2) + (2 + HDR + 3));
  CES_REQUIRE_OK(put(name, "k1", "V1longer", 0));             // k1 value 2->8
  BOOST_CHECK_EQUAL(statSize(name), (2 + HDR + 8) + (2 + HDR + 3));
  { auto r = req(KV_GET, name); r.key = b_("k1");
    BOOST_CHECK_EQUAL(s_(exec(r).value), "V1longer"); }

  // Iterate keys.
  {
    auto resp = exec(req(KV_ITER, name));
    CES_REQUIRE_OK(resp.status);
    BOOST_REQUIRE_EQUAL(resp.keys.size(), 2u);
    bool sawK1 = false, sawK2 = false;
    for (auto& k : resp.keys) { if (s_(k) == "k1") sawK1 = true; if (s_(k) == "k2") sawK2 = true; }
    BOOST_CHECK(sawK1 && sawK2);
  }

  // Erase k1.
  { auto r = req(KV_ERASE, name); r.key = b_("k1");
    CES_REQUIRE_OK(exec(r).status); }
  BOOST_CHECK_EQUAL(statSize(name), 2 + HDR + 3);             // only k2
  { auto r = req(KV_GET, name); r.key = b_("k1");
    BOOST_CHECK(!exec(r).found); }
}

// GET returns exactly the stored bytes — the 16-byte billing header never leaks.
BOOST_AUTO_TEST_CASE(GetStripsHeader) {
  const std::string name = home() + "strip.kv";
  createStore(name);
  const std::string val = "exactly-these-bytes";
  CES_REQUIRE_OK(put(name, "k", val, 1'000'000'000ull));
  auto r = req(KV_GET, name); r.key = b_("k");
  auto resp = exec(r);
  CES_REQUIRE_OK(resp.status);
  BOOST_REQUIRE(resp.found);
  BOOST_CHECK_EQUAL(resp.value.size(), val.size());   // not val.size()+HDR
  BOOST_CHECK_EQUAL(s_(resp.value), val);
}

// The daily sweep charges each cell its own rent and evicts the one that runs
// dry, leaving the well-funded one alive.
BOOST_AUTO_TEST_CASE(SweepEvictsUnfundedKeepsFunded) {
  const std::string name = home() + "sweep.kv";
  createStore(name);
  CES_REQUIRE_OK(put(name, "poor", "x", 1));                    // tiny balance
  CES_REQUIRE_OK(put(name, "rich", "y", 1'000'000'000'000ull)); // huge balance

  sweepTomorrow();

  { auto r = req(KV_GET, name); r.key = b_("poor");
    BOOST_CHECK(!exec(r).found); }                              // evicted
  { auto r = req(KV_GET, name); r.key = b_("rich");
    auto resp = exec(r);
    CES_REQUIRE_OK(resp.status);
    BOOST_CHECK(resp.found);
    BOOST_CHECK_EQUAL(s_(resp.value), "y"); }                   // survived
  // Only the rich cell's bytes remain.
  BOOST_CHECK_EQUAL(statSize(name), 4 + HDR + 1);               // "rich"(4)+hdr+"y"(1)
}

// A byte in a cell costs what a byte in a file costs: the sweep takes the base
// rent times the multiplier of the store, and the stat counts with it too.
BOOST_AUTO_TEST_CASE(ACellPaysThePriceOfTheStore) {
  const std::string name = home() + "price.kv";
  createStore(name);
  CES_REQUIRE_OK(put(name, "key", "value", 1'000'000'000'000ull));
  const uint64_t day = (3 + HDR + 5) * kRentFee;   // at the base price
  FileHandler* fh = server->fileHandler();
  uint64_t t = getMicrosSinceEpoch() + 1'000'000;
  fh->sweepKvRent(t);

  uint64_t balance = kvStat(name, "key").fileBalance;
  for (const uint16_t bp : {1, 100, 10000}) {
    fh->_testPinRentBp(bp);
    fh->loadRentIndex({0, t, bp}, {0, t, bp});
    BOOST_CHECK_EQUAL(kvStat(name, "key").ttlSecs,
                      balance * 86400 / (day / 10000 * bp));
    fh->sweepKvRent(t += kDayUs);
    const uint64_t now = kvStat(name, "key").fileBalance;
    BOOST_CHECK_EQUAL(balance - now, day / 10000 * bp);
    balance = now;
  }

  // The longest time that a stat gives is not the mark of a cell with no rent.
  fh->_testPinRentBp(1);
  auto r = req(KV_DEPOSIT, name); r.key = b_("key"); r.amount = UINT64_MAX;
  CES_REQUIRE_OK(exec(r).status);
  BOOST_CHECK_LT(kvStat(name, "key").ttlSecs, kKvNoExpiry);
}

// The cells pay the mean multiplier since the last sweep. Else a store that is
// full for a short time before the sweep makes them pay the full price of a day.
BOOST_AUTO_TEST_CASE(AShortPeakDoesNotSetThePriceOfADay) {
  const std::string name = home() + "peak.kv";
  createStore(name);
  CES_REQUIRE_OK(put(name, "key", "value", 1'000'000'000'000ull));
  FileHandler* fh = server->fileHandler();
  const uint64_t t = getMicrosSinceEpoch() + 1'000'000;
  fh->sweepKvRent(t);
  const uint64_t before = kvStat(name, "key").fileBalance;

  // 23 hours at 1 bp, and then the last hour at the full price.
  constexpr uint64_t kHourMs = 3'600'000;
  fh->loadRentIndex({23 * kHourMs, t + 23 * kHourMs * 1000, 10000}, {0, t, 1});
  fh->sweepKvRent(t + kDayUs);
  BOOST_CHECK_EQUAL(before - kvStat(name, "key").fileBalance,
                    rentForIndexSpan(3 + HDR + 5, kRentFee,
                                     23 * kHourMs + kHourMs * 10000));
}

// Rent below one unit for each sweep is not free: it adds up.
BOOST_AUTO_TEST_CASE(SmallRentAddsUp) {
  const std::string name = home() + "small.kv";
  createStore(name);
  CES_REQUIRE_OK(put(name, "key", "value", 1'000'000));
  FileHandler* fh = server->fileHandler();
  uint64_t t = getMicrosSinceEpoch() + 1'000'000;
  fh->sweepKvRent(t);
  const uint64_t before = kvStat(name, "key").fileBalance;

  // 24 bytes at 1 bp cost one unit in 36 ms.
  fh->_testPinRentBp(1);
  for (int i = 0; i < 20; ++i) fh->sweepKvRent(t += 10'000);
  const uint64_t paid = before - kvStat(name, "key").fileBalance;
  BOOST_CHECK_GE(paid, 4u);
  BOOST_CHECK_LE(paid, 5u);
}

// A new price counts for a cell from the moment it is set, as it does for a file.
BOOST_AUTO_TEST_CASE(ANewPriceDoesNotCountForThePast) {
  const std::string name = home() + "fee.kv";
  createStore(name);
  CES_REQUIRE_OK(put(name, "key", "value", 1'000'000'000'000ull));
  FileHandler* fh = server->fileHandler();
  // 30 days pass while rent is free.
  BOOST_REQUIRE(server->_setConfigKnob("fee_file_rent", 0));
  fh->sweepKvRent(getMicrosSinceEpoch() - 30 * kDayUs);
  fh->_testPinRentBp(10000);
  const uint64_t before = kvStat(name, "key").fileBalance;

  BOOST_REQUIRE(server->_setConfigKnob("fee_file_rent", kRentFee));
  fh->sweepKvRent();
  BOOST_CHECK_LT(before - kvStat(name, "key").fileBalance,
                 (3 + HDR + 5) * kRentFee);
}

// The sweep saves its mark with the rent index.
BOOST_AUTO_TEST_CASE(TheMarkOfASweepSurvivesARestart) {
  createStore(home() + "mark.kv");
  server->fileHandler()->sweepKvRent();
  const RentIndex::State mark = server->fileHandler()->kvSweepState();
  restartServer();
  BOOST_CHECK_EQUAL(server->fileHandler()->kvSweepState().index, mark.index);
  BOOST_CHECK_EQUAL(server->fileHandler()->kvSweepState().atUs, mark.atUs);
}

BOOST_AUTO_TEST_CASE(TheDailyPassComesAtNine) {
  constexpr uint64_t kNine = 20'000 * kDayUs + kDayUs / 24 * 9;
  BOOST_CHECK_EQUAL(CesServer::nextMaintenanceUs(kNine - 1), kNine);
  BOOST_CHECK_EQUAL(CesServer::nextMaintenanceUs(kNine), kNine + kDayUs);
  BOOST_CHECK_EQUAL(CesServer::nextMaintenanceUs(kNine + kDayUs - 1), kNine + kDayUs);
}

// The sweep takes nothing from a key that has nothing. So a put pays the rent until the
// next sweep, as far as the balance of the key and the deposit do not cover it. Else a
// value with no deposit is stored for up to a day for nothing.
BOOST_AUTO_TEST_CASE(APutPaysUntilTheNextSweep) {
  server->_brr(ownerKey.getPublicKeyAsHash(), 100'000'000'000'000ull);
  server->_drainLogic();
  const std::string name = home() + "day.kv";
  createStore(name);
  FileHandler* fh = server->fileHandler();
  fh->_testPinRentBp(5000);
  const auto writeFee = static_cast<uint64_t>(server->_config().feeFileWrite);
  // What a put costs on top of the write fee, and the first and the last moment of it.
  struct Paid { uint64_t cost, from, to; };
  const auto run = [&](const std::string& key, uint64_t deposit) {
    auto r = req(KV_PUT, name);
    r.key = b_(key);
    r.value = b_(std::string(1000, 'x'));
    r.amount = deposit;
    Paid p{0, getMicrosSinceEpoch(), 0};
    p.cost = static_cast<uint64_t>(costOf(r)) - writeFee;
    p.to = getMicrosSinceEpoch();
    return p;
  };
  // The rent of such a key from `us` until the sweep, at 5000 bp.
  const auto untilSweep = [](uint64_t us) {
    return rentForIndexSpan(4 + HDR + 1000, kRentFee,
                            (CesServer::nextMaintenanceUs(us) - us) * 5);
  };

  for (const auto& [key, deposit] : {std::pair{"none", 0ull}, {"some", 1000ull}}) {
    BOOST_TEST_CONTEXT(key) {
      const Paid first = run(key, deposit);
      BOOST_CHECK_LE(first.cost, untilSweep(first.from));
      BOOST_CHECK_GE(first.cost, untilSweep(first.to));
      BOOST_CHECK_EQUAL(kvStat(name, key).fileBalance, first.cost);
      BOOST_CHECK_EQUAL(run(key, 0).cost, 0u);   // it paid for this day already
    }
  }
  // Who gives a deposit for more than a day pays no more than it.
  constexpr uint64_t kMuch = 2'000'000'000'000;
  BOOST_CHECK_EQUAL(run("much", kMuch).cost, kMuch);
  BOOST_CHECK_EQUAL(kvStat(name, "much").fileBalance, kMuch);

  // The keys with no deposit for the next day go at the sweep, and not before it.
  const uint64_t sweepUs = CesServer::nextMaintenanceUs(getMicrosSinceEpoch());
  const auto left = [&] { return exec(req(KV_ITER, name)).keys.size(); };
  fh->sweepKvRent();
  BOOST_CHECK_EQUAL(left(), 3u);
  fh->sweepKvRent(sweepUs + 1000);
  BOOST_CHECK_EQUAL(left(), 1u);
}

// A key pays rent for the time that it was stored, also when a program writes it
// again or erases it before the daily sweep. Its own balance pays first.
BOOST_AUTO_TEST_CASE(AKeyPaysItsRentBeforeItGoes) {
  server->_brr(ownerKey.getPublicKeyAsHash(), 100'000'000'000'000ull);
  server->_drainLogic();
  const std::string name = home() + "trick.kv";
  const std::string value(1000, 'x');
  createStore(name);
  server->fileHandler()->_testPinRentBp(10000);
  const minx::Hash payer = ownerKey.getPublicKeyAsHash();
  const uint64_t writeFee = server->_config().feeFileWrite;
  // What the program pays for one verb, and the first and the last moment of it.
  struct Paid { uint64_t cost, from, to; };
  const auto run = [&](uint8_t verb, uint64_t deposit) {
    auto r = req(verb, name);
    r.key = b_("k");
    if (verb == KV_PUT) r.value = b_(value);
    r.amount = deposit;
    r.payByAccount = true;
    r.payerAccount = toArr(payer);
    const int64_t before = server->_l2ProgramAccountBalanceSync(payer);
    Paid p{0, getMicrosSinceEpoch(), 0};
    CES_REQUIRE_OK(exec(r).status);
    p.to = getMicrosSinceEpoch();
    p.cost = static_cast<uint64_t>(before - server->_l2ProgramAccountBalanceSync(payer));
    return p;
  };
  const auto rent = [](uint64_t us) {
    return rentForIndexSpan(1 + HDR + 1000, kRentFee, us * 10);
  };

  // The key owes more than its balance of 1. The program pays the rest, less one unit
  // for the balance and one for the rounding.
  uint64_t from = getMicrosSinceEpoch();
  putWhileRentIsFree({name}, "k", value);
  uint64_t to = getMicrosSinceEpoch();
  const Paid again = run(KV_PUT, 0);
  const uint64_t past = again.cost - writeFee - kvStat(name, "k").fileBalance;
  BOOST_CHECK_GT(past, 0u);
  BOOST_CHECK_GE(past + 2, rent(again.from - to));
  BOOST_CHECK_LE(past, rent(again.to - from));
  BOOST_CHECK_EQUAL(run(KV_ERASE, 0).cost, 0u);   // the put paid for it

  from = getMicrosSinceEpoch();
  putWhileRentIsFree({name}, "k", value);
  to = getMicrosSinceEpoch();
  const Paid gone = run(KV_ERASE, 0);
  BOOST_CHECK_GT(gone.cost, 0u);
  BOOST_CHECK_GE(gone.cost + 2, rent(gone.from - to));
  BOOST_CHECK_LE(gone.cost, rent(gone.to - from));

  // A key that can pay takes nothing from the program.
  constexpr uint64_t kMuch = 2'000'000'000'000;
  const Paid rich = run(KV_PUT, kMuch);
  BOOST_CHECK_EQUAL(rich.cost, writeFee + kMuch);
  const Paid kept = run(KV_PUT, 0);
  BOOST_CHECK_EQUAL(kept.cost, writeFee);
  const uint64_t left = kvStat(name, "k").fileBalance;
  BOOST_CHECK_LT(left, kMuch);
  BOOST_CHECK_GE(left, kMuch - rent(kept.to - rich.from));
  BOOST_CHECK_EQUAL(run(KV_ERASE, 0).cost, 0u);
}

// A store that its owner deletes pays the rent of its keys, as an erase of each key
// does. Else a new store each day keeps the same data for almost nothing.
BOOST_AUTO_TEST_CASE(ADeletedStorePaysTheRentOfItsKeys) {
  const std::string name = home() + "daily.kv";
  server->fileHandler()->_testPinRentBp(10000);
  const minx::Hash payer = ownerKey.getPublicKeyAsHash();
  const uint64_t queryFee = server->_config().feeQuery;
  const std::string value(1000, 'x');
  const auto deleteCost = [&] {
    auto r = req(FLAT_DELETE, name);
    r.payByAccount = true;
    r.payerAccount = toArr(payer);
    const int64_t before = server->_l2ProgramAccountBalanceSync(payer);
    CES_REQUIRE_OK(exec(r).status);
    return static_cast<uint64_t>(before - server->_l2ProgramAccountBalanceSync(payer));
  };
  createStore(name);
  putWhileRentIsFree({name}, "k", value);   // it owes more than it has
  BOOST_CHECK_GT(deleteCost(), queryFee);
  createStore(name);
  CES_REQUIRE_OK(put(name, "k", value, 0));   // the put paid for this day
  BOOST_CHECK_EQUAL(deleteCost(), queryFee);
}

// A deposit tops up a cell's balance so it survives a sweep it would otherwise
// lose — funding from any source keeps an entry alive (reinforcement).
BOOST_AUTO_TEST_CASE(DepositKeepsCellAlive) {
  const std::string name = home() + "fund.kv";
  createStore(name);
  for (const char* k : {"k", "twin"})
    CES_REQUIRE_OK(put(name, k, "v", 1));                       // would evict
  { auto r = req(KV_DEPOSIT, name); r.key = b_("k");
    r.amount = 1'000'000'000'000ull;
    auto resp = exec(r);
    CES_REQUIRE_OK(resp.status);
    BOOST_CHECK_GT(resp.fileBalance, 1'000'000'000'000ull); }   // 1 + deposit

  sweepTomorrow();
  { auto r = req(KV_GET, name); r.key = b_("twin");
    BOOST_CHECK(!exec(r).found); }                              // evicted

  auto r = req(KV_GET, name); r.key = b_("k");
  auto resp = exec(r);
  CES_REQUIRE_OK(resp.status);
  BOOST_CHECK(resp.found);
  BOOST_CHECK_EQUAL(s_(resp.value), "v");
}

// A deposit that does not cover the rent that a key owes would go with the key at the
// next sweep. The server refuses it, and the payer keeps the credits.
BOOST_AUTO_TEST_CASE(ADepositThatCannotSaveTheKeyIsRefused) {
  const std::string name = home() + "late.kv";
  createStore(name);
  server->fileHandler()->_testPinRentBp(10000);
  putWhileRentIsFree({name}, "k", std::string(1000, 'x'));
  const minx::Hash payer = ownerKey.getPublicKeyAsHash();
  const auto deposit = [&](uint64_t amount) {
    auto r = req(KV_DEPOSIT, name);
    r.key = b_("k");
    r.amount = amount;
    r.payByAccount = true;
    r.payerAccount = toArr(payer);
    return exec(r).status;
  };
  // The key owes more than its balance.
  BOOST_REQUIRE(waitUntil([&] { return kvStat(name, "k").ttlSecs == 0; }));
  const int64_t before = server->_l2ProgramAccountBalanceSync(payer);
  CES_CHECK_RC_EQ(deposit(1), CES_ERROR_INSUFFICIENT_BALANCE);
  BOOST_CHECK_EQUAL(server->_l2ProgramAccountBalanceSync(payer), before);

  CES_CHECK_OK(deposit(50'000'000'000ull));   // this one covers the rent
  BOOST_CHECK_GT(kvStat(name, "k").ttlSecs, 0u);
}

// Depositing to a missing key fails (you fund a stored record, not a phantom).
BOOST_AUTO_TEST_CASE(DepositMissingKeyFails) {
  const std::string name = home() + "nokey.kv";
  createStore(name);
  auto r = req(KV_DEPOSIT, name); r.key = b_("ghost"); r.amount = 1000;
  CES_CHECK_RC_EQ(exec(r).status, CES_ERROR_FILE_NOT_FOUND);
}

// A key in /s/ pays no rent. A deposit there would pay for nothing, and would make the
// server write the value for 1 raw.
BOOST_AUTO_TEST_CASE(AKeyOfTheServerZoneTakesNoDeposit) {
  const std::string store = "/s/shelf.kv";
  const auto server32 = toArr(serverKey.getPublicKeyAsHash());
  auto r = req(KV_CREATE, store);
  r.ownerPubkey = server32;
  CES_REQUIRE_OK(exec(r).status);
  r = req(KV_PUT, store);
  r.ownerPubkey = server32;
  r.key = b_("feed");
  r.value = b_("a story");
  CES_REQUIRE_OK(exec(r).status);
  BOOST_CHECK_EQUAL(kvStat(store, "feed").fileBalance, 0u);

  const minx::Hash payer = ownerKey.getPublicKeyAsHash();
  const int64_t before = server->_l2ProgramAccountBalanceSync(payer);
  r = req(KV_DEPOSIT, store);
  r.key = b_("feed");
  r.amount = 1000;
  r.payByAccount = true;
  r.payerAccount = toArr(payer);
  CES_CHECK_RC_EQ(exec(r).status, CES_ERROR_BAD_INPUT);
  BOOST_CHECK_EQUAL(server->_l2ProgramAccountBalanceSync(payer), before);
}

// Only the owner may PUT/ERASE; GET is open to any signer.
BOOST_AUTO_TEST_CASE(NonOwnerCannotMutate) {
  const std::string name = home() + "owned.kv";
  createStore(name);
  CES_REQUIRE_OK(put(name, "k", "v", 1'000'000'000ull));

  KeyPair other;
  auto otherPk = toArr(other.getPublicKeyAsHash());
  { auto r = req(KV_PUT, name); r.ownerPubkey = otherPk;
    r.key = b_("k"); r.value = b_("hijack"); r.amount = 1'000'000'000ull;
    CES_CHECK_RC_EQ(exec(r).status, CES_ERROR_NOT_OWNER); }
  { auto r = req(KV_ERASE, name); r.ownerPubkey = otherPk; r.key = b_("k");
    CES_CHECK_RC_EQ(exec(r).status, CES_ERROR_NOT_OWNER); }
  { auto r = req(KV_GET, name); r.ownerPubkey = otherPk; r.key = b_("k");
    auto resp = exec(r);
    CES_REQUIRE_OK(resp.status);
    BOOST_CHECK(resp.found);
    BOOST_CHECK_EQUAL(s_(resp.value), "v"); }
}

BOOST_AUTO_TEST_CASE(KvVerbOnFlatFileRejected) {
  // /s/kvsrc.lua is a flat file; a kv PUT on it must be rejected.
  auto r = req(KV_PUT, "/s/kvsrc.lua"); r.key = b_("k"); r.value = b_("v");
  r.amount = 1000;
  CES_CHECK_RC_EQ(exec(r).status, CES_ERROR_BAD_INPUT);
}

// Keys/values are opaque bytes (DHT keys are raw sha256). A binary key + value
// round-trips through put/get/iter/erase, header invisible.
BOOST_AUTO_TEST_CASE(BinaryKeyAndValueRoundTrip) {
  const std::string name = home() + "bin.kv";
  createStore(name);
  ces::Bytes key;
  for (int i = 0; i < 32; ++i) key.push_back(uint8_t((i * 7) ^ (i == 3 ? 0 : 0xA5)));
  key[5] = 0x00; key[6] = 0x00; key[7] = 0xFF;
  ces::Bytes val{0x00, 0x01, 0xFF, 0x00, 0x7F, 0x80};

  { auto r = req(KV_PUT, name); r.key = key; r.value = val;
    r.amount = 1'000'000'000ull;
    CES_REQUIRE_OK(exec(r).status); }
  { auto r = req(KV_GET, name); r.key = key;
    auto resp = exec(r);
    CES_REQUIRE_OK(resp.status);
    BOOST_REQUIRE(resp.found);
    BOOST_CHECK(resp.value == val); }
  { auto resp = exec(req(KV_ITER, name));
    CES_REQUIRE_OK(resp.status);
    BOOST_REQUIRE_EQUAL(resp.keys.size(), 1u);
    BOOST_CHECK(resp.keys[0] == key); }
  { auto r = req(KV_ERASE, name); r.key = key;
    CES_REQUIRE_OK(exec(r).status); }
  { auto r = req(KV_GET, name); r.key = key;
    BOOST_CHECK(!exec(r).found); }
}

BOOST_AUTO_TEST_CASE(EmptyValueRejected) {
  const std::string name = home() + "empty.kv";
  createStore(name);
  auto r = req(KV_PUT, name); r.key = b_("k"); r.value = ces::Bytes{};
  r.amount = 1'000'000'000ull;
  CES_CHECK_RC_EQ(exec(r).status, CES_ERROR_BAD_INPUT);
}

// A funded record survives a full server stop/start, reloaded from the on-disk
// logkv event log (the in-RAM store cache is dropped on unbind).
BOOST_AUTO_TEST_CASE(DataReloadsFromDiskAfterServerRestart) {
  const std::string name = home() + "persist.kv";
  createStore(name);
  CES_REQUIRE_OK(put(name, "durable", "on-disk", 1'000'000'000'000ull));

  restartServer();

  auto r = req(KV_GET, name); r.key = b_("durable");
  auto resp = exec(r);
  CES_REQUIRE_OK(resp.status);
  BOOST_REQUIRE(resp.found);
  BOOST_CHECK_EQUAL(s_(resp.value), "on-disk");
}

// Per-op compaction keeps the append-only events log bounded relative to the
// live data, so a heavily-overwritten store does not grow on disk without bound
// even between daily sweeps, and it reloads from the compacted snapshot intact.
BOOST_AUTO_TEST_CASE(EventsLogStaysBoundedAndReloads) {
  auto treeBytes = [](const fs::path& p) -> uint64_t {
    uint64_t total = 0;
    boost::system::error_code ec;
    for (fs::recursive_directory_iterator it(p, ec), end; it != end;
         it.increment(ec)) {
      boost::system::error_code fec;
      if (fs::is_regular_file(it->path(), fec))
        total += static_cast<uint64_t>(fs::file_size(it->path(), fec));
    }
    return total;
  };
  const fs::path storeRoot = server->_config().cesFileStoreDir;

  const std::string name = home() + "compact.kv";
  createStore(name);
  // Hammer ONE key: the live data stays a single ~1KB cell, while an un-compacted
  // log would reach ~500KB over 500 overwrites. Per-op compaction must keep the
  // on-disk footprint bounded WITHOUT any sweep.
  const std::string big(1024, 'x');
  for (int i = 0; i < 500; ++i)
    CES_REQUIRE_OK(put(name, "k", big, 1'000'000'000'000ull));

  const uint64_t bytes = treeBytes(storeRoot);
  BOOST_TEST_MESSAGE("kv store bytes after 500 overwrites, no sweep: " << bytes);
  // Bounded to a few compaction cycles, half of what an un-compacted log would
  // reach.
  BOOST_CHECK_LT(bytes, 256u * 1024);

  // Data intact after all the compactions...
  { auto r2 = req(KV_GET, name); r2.key = b_("k");
    auto rp = exec(r2);
    CES_REQUIRE_OK(rp.status);
    BOOST_REQUIRE(rp.found);
    BOOST_CHECK_EQUAL(s_(rp.value), big); }

  // ...and reloads from the compacted snapshot after a restart.
  restartServer();
  { auto r2 = req(KV_GET, name); r2.key = b_("k");
    auto rp = exec(r2);
    CES_REQUIRE_OK(rp.status);
    BOOST_REQUIRE(rp.found);
    BOOST_CHECK_EQUAL(s_(rp.value), big); }
}

// Each run writes less than a compaction needs, so the count of the log must go on
// over a restart.
BOOST_AUTO_TEST_CASE(EventsLogStaysBoundedOverRestarts) {
  const std::string name = home() + "reopen.kv";
  createStore(name);
  const std::string val(1024, 'x');
  for (int run = 0; run < 3; ++run) {
    for (int i = 0; i < 50; ++i)
      CES_REQUIRE_OK(put(name, "k", val, 1'000'000'000'000ull));
    BOOST_CHECK_GE(sidecarSize(name) + 8u * 1024, fileBytes(name));
    restartServer();
  }
  CES_REQUIRE_OK(put(name, "k", val, 0));
  BOOST_CHECK_LT(fileBytes(name), 80u * 1024);
  auto r = req(KV_GET, name); r.key = b_("k");
  BOOST_CHECK(s_(exec(r).value) == val);
}

// The sidecar `size` is the store's estimated disk use (live data + events on
// disk, floored), updated lazily and decoupled from STAT, which reports the
// live data.
BOOST_AUTO_TEST_CASE(SidecarSizeIsDiskEstimateDecoupledFromStat) {
  const std::string name = home() + "quota.kv";
  createStore(name);
  // Fresh store reserves its base size on disk; STAT reports 0 logical.
  BOOST_CHECK_GE(sidecarSize(name), 4u * 1024);
  BOOST_CHECK_EQUAL(statSize(name), 0u);

  // Grow with distinct keys so live data climbs well past the floor.
  const std::string val(2048, 'x');
  for (int i = 0; i < 60; ++i)
    CES_REQUIRE_OK(put(name, "k" + std::to_string(i), val, 1'000'000'000'000ull));

  const uint64_t logical = statSize(name);     // STAT = live data
  const uint64_t estDisk = sidecarSize(name);  // sidecar = disk (live + events)
  BOOST_TEST_MESSAGE("logical=" << logical << " sidecar-disk=" << estDisk);
  BOOST_CHECK_GT(logical, 100u * 1024);        // real data accounted by STAT
  BOOST_CHECK_GE(estDisk, logical);            // estimate covers the disk
  BOOST_CHECK_GE(estDisk, 4u * 1024);          // never below the floor
}

// Regression: flat ops (STAT et al.) roll whole-file rent via
// chargeRentOrDelete. That used to debit a kv file's program account -- which
// no longer exists -- and delete the store on the first post-gap STAT. kv files
// must accrue NO whole-file rent (only per-cell sweep rent), so a kv file
// survives repeated flat ops under high rent across a time gap.
BOOST_AUTO_TEST_CASE(KvFileImmuneToWholeFileRentOnFlatOps) {
  const std::string name = home() + "rentsafe.kv";
  createStore(name);
  CES_REQUIRE_OK(put(name, "k", "v", 1000));

  // feeFileRent is high (see buildConfig). A whole-file rent roll over this day
  // would owe far more than the file could pay and delete it.
  ageStore(name, 24 * 3600, /*sidecar=*/true, /*files=*/false);

  // Each STAT rolls rent for a flat file; the kv file and its cell must survive.
  for (int i = 0; i < 5; ++i)
    CES_REQUIRE_OK(exec(req(FLAT_STAT, name)).status);   // not FILE_NOT_FOUND
  auto r = req(KV_GET, name); r.key = b_("k");
  auto rp = exec(r);
  CES_REQUIRE_OK(rp.status);
  BOOST_REQUIRE(rp.found);
  BOOST_CHECK_EQUAL(s_(rp.value), "v");
}

// A new store takes one 4 KiB block of the store cap, not the 64 KiB step of
// the events log compaction. The sidecar size follows the disk estimate in
// steps of one block, and the store totals stay equal to the sidecar sizes.
BOOST_AUTO_TEST_CASE(NewStoreTakesOneBlockAndTheTotalsFollow) {
  uint64_t f0 = 0, b0 = 0;
  totals(f0, b0);
  const std::string name = home() + "block.kv";
  createStore(name);
  BOOST_CHECK_EQUAL(sidecarSize(name), 4u * 1024);
  uint64_t f1 = 0, b1 = 0;
  totals(f1, b1);
  BOOST_CHECK_EQUAL(f1, f0 + 1);
  BOOST_CHECK_EQUAL(b1, b0 + 4u * 1024);

  // 40 cells of 1 KiB: the estimate goes far past one block, below the 64 KiB
  // step of the old accounting.
  const std::string val(1024, 'x');
  for (int i = 0; i < 40; ++i)
    CES_REQUIRE_OK(put(name, "k" + std::to_string(i), val, 1'000'000'000'000ull));
  const uint64_t logical = statSize(name);
  const uint64_t est = sidecarSize(name);
  BOOST_CHECK_GT(logical, 40u * 1024);
  BOOST_CHECK_LT(logical, 64u * 1024);
  // The sidecar is at most one block behind the live data.
  BOOST_CHECK_GT(est + 4u * 1024, logical);
  uint64_t f2 = 0, b2 = 0;
  totals(f2, b2);
  BOOST_CHECK_EQUAL(f2, f1);
  BOOST_CHECK_EQUAL(b2, b0 + est);
}

// A kv file owes no whole-file rent, so the JIT GC of a full store does not
// delete it. Only its cells pay rent.
BOOST_AUTO_TEST_CASE(JitGcKeepsAKvFile) {
  const std::string name = home() + "gcsafe.kv";
  createStore(name);
  CES_REQUIRE_OK(put(name, "k", "v", 1'000'000'000'000ull));
  // A flat file that can pay for some hours, and not for a day.
  const std::string broke = home() + "broke.txt";
  auto cr = req(0x01, broke);
  cr.size = 1;
  cr.initialDeposit = kRentFee * (4096 + 1) / 4;
  CES_REQUIRE_OK(exec(cr).status);
  for (const auto& n : {name, broke})
    ageStore(n, 24 * 3600, /*sidecar=*/true, /*files=*/false);

  // A CREATE larger than the cap runs the GC and fails.
  auto big = req(0x01, home() + "toobig");
  big.size = server->_config().cesFileStoreMaxBytes + 1;
  CES_CHECK_RC_EQ(exec(big).status, CES_ERROR_STORE_FULL);
  BOOST_CHECK(!fs::exists(contentPath(broke)));   // the GC ran

  auto r = req(KV_GET, name); r.key = b_("k");
  auto rp = exec(r);
  CES_REQUIRE_OK(rp.status);
  BOOST_REQUIRE(rp.found);
  BOOST_CHECK_EQUAL(s_(rp.value), "v");
}

// A kv file with no cell pays no rent, so the daily sweep removes it when it
// had no activity for a day. A new store, a store with a funded cell, and a
// store with recent activity stay.
BOOST_AUTO_TEST_CASE(SweepRemovesAnEmptyStoreAfterADay) {
  constexpr uint64_t k25h = 25 * 3600;
  const std::string idle = home() + "idle.kv";
  const std::string used = home() + "used.kv";
  const std::string busy = home() + "busy.kv";
  createStore(idle);
  createStore(used);
  createStore(busy);
  CES_REQUIRE_OK(put(used, "rich", "y", 1'000'000'000'000ull));
  uint64_t f0 = 0, b0 = 0;
  totals(f0, b0);

  // New and empty: the sweep keeps all three.
  server->fileHandler()->sweepKvRent();
  CES_REQUIRE_OK(exec(req(FLAT_STAT, idle)).status);
  CES_REQUIRE_OK(exec(req(FLAT_STAT, used)).status);
  CES_REQUIRE_OK(exec(req(FLAT_STAT, busy)).status);

  // 25 hours pass for `idle` and `used`. `busy` has an old sidecar, but its
  // files show activity now.
  ageStore(idle, k25h, /*sidecar=*/true, /*files=*/true);
  ageStore(used, k25h, /*sidecar=*/true, /*files=*/true);
  ageStore(busy, k25h, /*sidecar=*/true, /*files=*/false);
  server->fileHandler()->sweepKvRent();

  CES_CHECK_RC_EQ(exec(req(FLAT_STAT, idle)).status, CES_ERROR_FILE_NOT_FOUND);
  BOOST_CHECK(!fs::exists(sidecarPath(idle)));
  BOOST_CHECK(!fs::exists(contentPath(idle)));
  uint64_t f1 = 0, b1 = 0;
  totals(f1, b1);
  BOOST_CHECK_EQUAL(f1, f0 - 1);
  BOOST_CHECK_EQUAL(b1, b0 - 4u * 1024);

  CES_REQUIRE_OK(exec(req(FLAT_STAT, busy)).status);
  { auto r = req(KV_GET, used); r.key = b_("rich");
    auto rp = exec(r);
    CES_REQUIRE_OK(rp.status);
    BOOST_REQUIRE(rp.found);
    BOOST_CHECK_EQUAL(s_(rp.value), "y"); }

  // The path is free again, and a new store there starts empty.
  createStore(idle);
  BOOST_CHECK_EQUAL(statSize(idle), 0u);
  CES_REQUIRE_OK(put(idle, "k", "v", 1'000'000'000'000ull));
  { auto r = req(KV_GET, idle); r.key = b_("k");
    BOOST_CHECK(exec(r).found); }
}

// The trustless "anyone funds any entry there" path: an external funder binds
// /ces/file/1 and tops up a key's rent balance directly (real account, no owner
// check, no dht2 mediation).
// Range scan: ordered, half-open [lo,hi), and (with a tight byte budget)
// truncated with a resume point that a continuation query stitches back
// together into the full ordered set.
BOOST_AUTO_TEST_CASE(RangeOrderedSubRangeAndContinuation) {
  const std::string name = home() + "range.kv";
  createStore(name);
  // Insert out of order; the store keeps them sorted.
  CES_REQUIRE_OK(put(name, "c", "vc", 1'000'000'000ull));
  CES_REQUIRE_OK(put(name, "a", "va", 1'000'000'000ull));
  CES_REQUIRE_OK(put(name, "e", "ve", 1'000'000'000ull));
  CES_REQUIRE_OK(put(name, "b", "vb", 1'000'000'000ull));
  CES_REQUIRE_OK(put(name, "d", "vd", 1'000'000'000ull));

  // Full scan, generous budget: all five, sorted, with stripped values.
  {
    auto r = req(KV_RANGE, name); r.amount = 1'000'000;  // big budget
    auto resp = exec(r);
    CES_REQUIRE_OK(resp.status);
    BOOST_REQUIRE_EQUAL(resp.keys.size(), 5u);
    BOOST_REQUIRE_EQUAL(resp.values.size(), 5u);
    const char* ek[] = {"a","b","c","d","e"};
    const char* ev[] = {"va","vb","vc","vd","ve"};
    for (int i = 0; i < 5; ++i) {
      BOOST_CHECK_EQUAL(s_(resp.keys[i]), ek[i]);
      BOOST_CHECK_EQUAL(s_(resp.values[i]), ev[i]);
    }
    BOOST_CHECK(resp.rangeEnd.empty());   // complete (asked hi was empty)
  }

  // Half-open sub-range [b, d): b and c only.
  {
    auto r = req(KV_RANGE, name); r.rangeLo = b_("b"); r.rangeHi = b_("d");
    r.amount = 1'000'000;
    auto resp = exec(r);
    CES_REQUIRE_OK(resp.status);
    BOOST_REQUIRE_EQUAL(resp.keys.size(), 2u);
    BOOST_CHECK_EQUAL(s_(resp.keys[0]), "b");
    BOOST_CHECK_EQUAL(s_(resp.keys[1]), "c");
    BOOST_CHECK_EQUAL(s_(resp.rangeEnd), "d");  // complete to hi
  }

  // Tight budget (each entry is key(1)+value(2)=3 bytes; budget 7 fits two):
  // paginate the full set and confirm continuation reassembles a..e in order.
  {
    std::vector<std::string> got;
    ces::Bytes lo;                  // start empty
    for (int guard = 0; guard < 10; ++guard) {
      auto r = req(KV_RANGE, name); r.rangeLo = lo; r.amount = 7;
      auto resp = exec(r);
      CES_REQUIRE_OK(resp.status);
      for (auto& k : resp.keys) got.push_back(s_(k));
      if (resp.rangeEnd.empty()) break;          // hi was empty -> done
      BOOST_REQUIRE(resp.keys.size() >= 1u);     // always progresses
      lo = resp.rangeEnd;                        // resume at next undelivered key
    }
    BOOST_REQUIRE_EQUAL(got.size(), 5u);
    BOOST_CHECK_EQUAL(got[0], "a"); BOOST_CHECK_EQUAL(got[4], "e");
  }
}

// Keys order by UNSIGNED bytes (memcmp), not signed char: a 0x80-prefixed key
// sorts after 0x00/0x7F and before 0xFF. DHT hash keys depend on this.
BOOST_AUTO_TEST_CASE(RangeBinaryKeysUnsignedOrder) {
  const std::string name = home() + "bin_range.kv";
  createStore(name);
  ces::Bytes k00{0x00, 0x01}, k7F{0x7F, 0x01}, k80{0x80, 0x01}, kFF{0xFF, 0x01};
  auto putk = [&](const ces::Bytes& k, const ces::Bytes& v) {
    auto r = req(KV_PUT, name); r.key = k; r.value = v; r.amount = 1'000'000'000ull;
    CES_REQUIRE_OK(exec(r).status);
  };
  putk(kFF, b_("f")); putk(k00, b_("a")); putk(k80, b_("c")); putk(k7F, b_("b"));
  {
    auto r = req(KV_RANGE, name); r.amount = 1'000'000;
    auto resp = exec(r);
    CES_REQUIRE_OK(resp.status);
    BOOST_REQUIRE_EQUAL(resp.keys.size(), 4u);
    BOOST_CHECK(resp.keys[0] == k00);
    BOOST_CHECK(resp.keys[1] == k7F);
    BOOST_CHECK(resp.keys[2] == k80);   // unsigned: after 0x7F, NOT before 0x00
    BOOST_CHECK(resp.keys[3] == kFF);
    BOOST_CHECK_EQUAL(s_(resp.values[0]), "a");
  }
  // Half-open [k7F, kFF): k7F, k80 (kFF excluded).
  {
    auto r = req(KV_RANGE, name); r.rangeLo = k7F; r.rangeHi = kFF; r.amount = 1'000'000;
    auto resp = exec(r);
    CES_REQUIRE_OK(resp.status);
    BOOST_REQUIRE_EQUAL(resp.keys.size(), 2u);
    BOOST_CHECK(resp.keys[0] == k7F);
    BOOST_CHECK(resp.keys[1] == k80);
    BOOST_CHECK(resp.rangeEnd == kFF);  // complete to hi
  }
}

// Empty store, lo between keys, lo past end, and an inverted (hi < lo) range.
BOOST_AUTO_TEST_CASE(RangeEdgeCases) {
  const std::string name = home() + "edge_range.kv";
  createStore(name);
  { auto resp = exec(req(KV_RANGE, name));        // empty store
    CES_REQUIRE_OK(resp.status);
    BOOST_CHECK_EQUAL(resp.keys.size(), 0u);
    BOOST_CHECK(resp.rangeEnd.empty()); }          // complete (hi was empty)

  CES_REQUIRE_OK(put(name, "a", "1", 1'000'000'000ull));
  CES_REQUIRE_OK(put(name, "c", "3", 1'000'000'000ull));
  CES_REQUIRE_OK(put(name, "e", "5", 1'000'000'000ull));

  // lo between keys -> lower_bound to the next key (b -> c).
  { auto r = req(KV_RANGE, name); r.rangeLo = b_("b"); r.amount = 1'000'000;
    auto resp = exec(r);
    CES_REQUIRE_OK(resp.status);
    BOOST_REQUIRE_EQUAL(resp.keys.size(), 2u);
    BOOST_CHECK_EQUAL(s_(resp.keys[0]), "c");
    BOOST_CHECK_EQUAL(s_(resp.keys[1]), "e"); }

  // lo past the last key -> empty, complete.
  { auto r = req(KV_RANGE, name); r.rangeLo = b_("z"); r.amount = 1'000'000;
    auto resp = exec(r);
    CES_REQUIRE_OK(resp.status);
    BOOST_CHECK_EQUAL(resp.keys.size(), 0u);
    BOOST_CHECK(resp.rangeEnd.empty()); }

  // Inverted range (hi < lo) -> empty; effective_hi == hi (nothing to resume).
  { auto r = req(KV_RANGE, name); r.rangeLo = b_("e"); r.rangeHi = b_("b");
    r.amount = 1'000'000;
    auto resp = exec(r);
    CES_REQUIRE_OK(resp.status);
    BOOST_CHECK_EQUAL(resp.keys.size(), 0u);
    BOOST_CHECK_EQUAL(s_(resp.rangeEnd), "b"); }
}

// A value larger than the byte budget still yields one pair, so a paginated
// scan always advances (no stall, no empty-page loop).
BOOST_AUTO_TEST_CASE(RangeAlwaysProgressesOnOversizedValue) {
  const std::string name = home() + "big_range.kv";
  createStore(name);
  CES_REQUIRE_OK(put(name, "big", std::string(500, 'x'), 1'000'000'000ull));
  CES_REQUIRE_OK(put(name, "z", "s", 1'000'000'000ull));
  auto r = req(KV_RANGE, name); r.amount = 10;   // budget << "big"'s value
  auto resp = exec(r);
  CES_REQUIRE_OK(resp.status);
  BOOST_REQUIRE_EQUAL(resp.keys.size(), 1u);      // included despite oversize
  BOOST_CHECK_EQUAL(s_(resp.keys[0]), "big");
  BOOST_CHECK_EQUAL(s_(resp.rangeEnd), "z");      // resume at the next key
}

// The DHT name index, the actual pattern: one row per claimant keyed by
// H(name)‖claimant_pubkey, surveyed by a prefix range [H(name), H(name)+1).
// This is how "many people register the same name" is expressed — each claim
// is its own independently-funded row, and the survey returns them all (sorted,
// no bleed into other names) so the client can pick earliest-first-seen.
BOOST_AUTO_TEST_CASE(NameIndexPrefixSurvey) {
  const std::string name = home() + "names.kv";
  createStore(name);

  auto H = [](const std::string& s) -> ces::Bytes {
    minx::Hash h = ces::sha256(reinterpret_cast<const uint8_t*>(s.data()), s.size());
    return ces::Bytes(h.begin(), h.end());
  };
  // Prefix successor: H(name) as a 256-bit number + 1 (carry); empty if it
  // wrapped (all 0xFF), meaning "to end of store".
  auto succ = [](ces::Bytes p) -> ces::Bytes {
    for (int i = static_cast<int>(p.size()) - 1; i >= 0; --i)
      if (++p[i] != 0) return p;
    return ces::Bytes{};
  };
  // Register claimant `who` for name-hash `hn`: row H(name)‖who -> value.
  auto claim = [&](const ces::Bytes& hn, uint8_t who) {
    ces::Bytes key = hn; key.push_back(who);
    auto r = req(KV_PUT, name); r.key = key; r.value = ces::Bytes{who};
    r.amount = 1'000'000'000ull;
    CES_REQUIRE_OK(exec(r).status);
  };

  const ces::Bytes hA = H("pubcom.org");
  const ces::Bytes hB = H("example.com");
  claim(hA, 0x03); claim(hA, 0x01); claim(hA, 0x02);  // 3 claim "pubcom.org"
  claim(hB, 0x09);                                    // a different name

  // Survey "pubcom.org": prefix range -> exactly its 3 claimants, sorted by
  // pubkey, no bleed from the other name.
  auto r = req(KV_RANGE, name); r.rangeLo = hA; r.rangeHi = succ(hA);
  r.amount = 1'000'000;
  auto resp = exec(r);
  CES_REQUIRE_OK(resp.status);
  BOOST_REQUIRE_EQUAL(resp.keys.size(), 3u);
  BOOST_CHECK_EQUAL(resp.keys[0].back(), 0x01);
  BOOST_CHECK_EQUAL(resp.keys[1].back(), 0x02);
  BOOST_CHECK_EQUAL(resp.keys[2].back(), 0x03);
  for (auto& k : resp.keys) {
    BOOST_REQUIRE_EQUAL(k.size(), hA.size() + 1);
    BOOST_CHECK(ces::Bytes(k.begin(), k.end() - 1) == hA);   // all under H(name A)
  }
  // The whole range was delivered (effective_hi == requested hi).
  BOOST_CHECK(resp.rangeEnd == succ(hA));
}

BOOST_AUTO_TEST_CASE(RangeRejectsFlatAndMissing) {
  { auto r = req(KV_RANGE, "/s/kvsrc.lua"); r.amount = 1000;   // flat file
    CES_CHECK_RC_EQ(exec(r).status, CES_ERROR_BAD_INPUT); }
  { auto r = req(KV_RANGE, home() + "nope.kv"); r.amount = 1000;  // no such store
    CES_CHECK_RC_EQ(exec(r).status, CES_ERROR_FILE_NOT_FOUND); }
}

BOOST_AUTO_TEST_CASE(WireKvDepositFundsCell) {
  const std::string name = home() + "wire.kv";
  createStore(name);
  CES_REQUIRE_OK(put(name, "k", "v", 0));
  const uint64_t had = kvStat(name, "k").fileBalance;

  CesFileClient fc;
  fc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  BOOST_REQUIRE_EQUAL((int)fc.connect("localhost", rpcPort, ownerKey), (int)CES_OK);

  uint64_t cellBal = 0;
  BOOST_REQUIRE_EQUAL((int)fc.kvDeposit(name, b_("k"), 5'000'000ull, cellBal),
                      (int)CES_OK);
  BOOST_CHECK_EQUAL(cellBal, had + 5'000'000ull);

  // Funding a key that doesn't exist fails cleanly.
  uint64_t tmp = 0;
  CES_CHECK_RC_EQ(fc.kvDeposit(name, b_("ghost"), 100, tmp),
                  CES_ERROR_FILE_NOT_FOUND);
  fc.disconnect();
}

// The files of a kv store on the disk are not files of the store: a mail
// attachment cannot name one.
BOOST_AUTO_TEST_CASE(TheFilesOfAStoreAreNoAttachment) {
  const std::string name = home() + "store.kv";
  createStore(name);
  CES_REQUIRE_OK(put(name, "k1", "SECRET", 1'000'000'000ull));
  const std::string log = name + "/00000000000000000000.events";
  BOOST_REQUIRE(fs::exists(contentPath(log)));

  uint64_t size = 0;
  BOOST_CHECK(!server->fileHandler()->attachmentSize(log, size));
  ces::Bytes out;
  CES_CHECK_RC_EQ(server->fileHandler()->readAttachment(log, 1 << 20, out),
                  CES_ERROR_FILE_NOT_FOUND);
  BOOST_CHECK(s_(out).find("SECRET") == std::string::npos);
}

// A compaction that fails loses nothing. The writes go on, and the server lives.
// Here a directory has the name of the snapshot. A full disk does the same.
BOOST_AUTO_TEST_CASE(AFailedCompactionKeepsTheStoreAndTheServer) {
  const std::string name = home() + "fail.kv";
  createStore(name);
  // The first snapshot of a store has the number 1.
  const fs::path block = contentPath(name) / "00000000000000000001.snapshot";
  fs::create_directory(block);
  auto valueIs = [&](const std::string& want) {
    auto r = req(KV_GET, name); r.key = b_("k");
    auto rp = exec(r);
    CES_REQUIRE_OK(rp.status);
    BOOST_REQUIRE(rp.found);
    BOOST_CHECK(s_(rp.value) == want);
  };

  // 64 KiB of log start the compaction, so it fails several times here.
  const std::string big(1024, 'x');
  for (int i = 0; i < 100; ++i)
    CES_REQUIRE_OK(put(name, "k", big + std::to_string(i), 1'000'000'000'000ull));
  sweepTomorrow();
  valueIs(big + "99");

  // The disk is good again, and a restart loads all of it.
  fs::remove(block);
  CES_REQUIRE_OK(put(name, "k", big + "last", 1'000'000'000'000ull));
  restartServer();
  valueIs(big + "last");
}

// A log with a broken end stays until the snapshot that replaces it is on the
// disk. The first save fails here, as on a full disk, and nothing is lost.
BOOST_AUTO_TEST_CASE(ABrokenLogStaysUntilItsSnapshotIsThere) {
  const std::string name = home() + "torn.kv";
  createStore(name);
  CES_REQUIRE_OK(put(name, "k", "v", 1'000'000'000'000ull));
  server->stop();
  // The first two bytes of a frame that needs 34.
  std::ofstream((contentPath(name) / "00000000000000000000.events").string(),
                std::ios::binary | std::ios::app) << "\x1f\x01";
  const fs::path block = contentPath(name) / "00000000000000000001.snapshot";
  fs::create_directory(block);
  restartServer();   // the second stop does nothing

  auto get = [&] { auto r = req(KV_GET, name); r.key = b_("k"); return exec(r); };
  CES_CHECK_RC_EQ(get().status, CES_ERROR_INTERNAL);   // the store does not open
  fs::remove(block);                                   // the disk has space again
  auto rp = get();
  CES_REQUIRE_OK(rp.status);
  BOOST_REQUIRE(rp.found);
  BOOST_CHECK_EQUAL(s_(rp.value), "v");
}

// A disk that gets full can take a part of a write. That PUT fails. The values
// that come after it, when there is space again, are there after a restart.
BOOST_AUTO_TEST_CASE(AFullDiskDoesNotCutTheLaterValues) {
  const std::string name = home() + "torn.kv";
  createStore(name);
  CES_REQUIRE_OK(put(name, "a", "before", 1'000'000'000'000ull));
  const fs::path log = contentPath(name) / "00000000000000000000.events";
  std::signal(SIGXFSZ, SIG_IGN);
  rlimit old{};
  ::getrlimit(RLIMIT_FSIZE, &old);
  rlimit cut = old;
  cut.rlim_cur = fs::file_size(log) + 10;
  ::setrlimit(RLIMIT_FSIZE, &cut);
  const uint8_t rc = put(name, "b", std::string(100, 'x'), 1'000'000'000'000ull);
  ::setrlimit(RLIMIT_FSIZE, &old);
  CES_CHECK_RC_EQ(rc, CES_ERROR_INTERNAL);

  CES_REQUIRE_OK(put(name, "c", "after", 1'000'000'000'000ull));
  restartServer();
  for (const char* k : {"a", "c"}) {
    auto r = req(KV_GET, name); r.key = b_(k);
    BOOST_CHECK_MESSAGE(exec(r).found, k);
  }
}

// The daily pass takes one store at a time, so the other work of the rpc thread
// runs between two stores. In the end all stores are swept.
BOOST_AUTO_TEST_CASE(TheDailyPassLetsOtherWorkRun) {
  server->fileHandler()->_testPinRentBp(10000);
  std::vector<std::string> names;
  for (int i = 0; i < 4; ++i) {
    names.push_back(home() + "turn" + std::to_string(i) + ".kv");
    createStore(names.back());
  }
  putWhileRentIsFree(names, "poor", "x");   // the pass erases them
  auto left = [&] {
    size_t n = 0;
    for (const auto& name : names) {
      auto r = req(KV_GET, name); r.key = b_("poor");
      n += exec(r).found ? 1 : 0;
    }
    return n;
  };
  auto ex = server->_rpcTaskIOExecutor();
  std::promise<size_t> between;
  auto fut = between.get_future();
  boost::asio::post(ex, [&] {
    server->_fireDailyTimer();                                   // posts the pass
    boost::asio::post(ex, [&] { between.set_value(left()); });   // comes after it
  });
  BOOST_CHECK_GT(fut.get(), 0u);
  for (int i = 0; i < 100 && runSync(ex, left) > 0; ++i) {}
  BOOST_CHECK_EQUAL(runSync(ex, left), 0u);
}

// A crash between the rename of the content and the sidecar leaves a file with no
// sidecar. The next boot removes it, so the same name works again.
BOOST_AUTO_TEST_CASE(ACrashInASealOrAHeadLeavesTheNameFree) {
  const std::string body = "sealed bytes";
  const std::string pub = toHex(ownerKey.getPublicKeyAsHash());
  const std::string cas = "/c/" + toHex(ces::sha256(
      reinterpret_cast<const uint8_t*>(body.data()), body.size()));
  const std::string head = "/k/" + pub + "/profile";
  for (const auto& [name, bytes] : {std::pair{cas, body}, std::pair{head, std::string("{}")}}) {
    fs::create_directories(contentPath(name).parent_path());
    std::ofstream(contentPath(name).string(), std::ios::binary) << bytes;
  }
  restartServer();
  server->_brr(ownerKey.getPublicKeyAsHash(), 100'000'000'000ull);
  server->_drainLogic();

  CesFileClient fc;
  fc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(fc.connect("localhost", rpcPort, ownerKey));
  const std::string stage = home() + "stage.bin";
  uint64_t bal = 0, cost = 0;
  CES_REQUIRE_OK(fc.create(stage, body.size(), 0, 20'000'000'000ull, bal, cost));
  CES_REQUIRE_OK(fc.write(stage, 0, b_(body), bal));
  std::string path;
  minx::Hash sha;
  bool dedup = false;
  CES_CHECK_OK(fc.sealCas(stage, path, sha, bal, dedup));
  BOOST_CHECK_EQUAL(path, cas);

  const ces::Bytes payload = b_("{\"v\":1}");
  const uint64_t seq = static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::system_clock::now().time_since_epoch()).count());
  const std::string canon = "CESH1|" + pub + "|profile|" + std::to_string(seq) + "|" +
      toHex(ces::sha256(payload.data(), payload.size()));
  bool updated = false;
  uint64_t gotSeq = 0;
  CES_CHECK_OK(fc.headPut(head, seq, 20'000'000'000ull, 0,
                          ownerKey.signData(canon.data(), canon.size()), payload,
                          updated, gotSeq, bal));
  BOOST_CHECK(updated);
}

// A stop between the content of a file and its sidecar leaves bytes behind the end
// of the file. The next boot cuts them, because a SEAL and a LAUNCH read them. In
// /s/ a longer content is a new version of the operator.
BOOST_AUTO_TEST_CASE(TheStartCutsBytesBehindTheEnd) {
  const std::string name = home() + "bot.lua", ours = "/s/kvsrc.lua";
  server->_brr(ownerKey.getPublicKeyAsHash(), 100'000'000'000'000ull);
  {
    CesFileClient fc;
    fc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
    CES_REQUIRE_OK(fc.connect("localhost", rpcPort, ownerKey));
    uint64_t bal = 0, cost = 0;
    CES_REQUIRE_OK(fc.create(name, 8, 0, 20'000'000'000'000ull, bal, cost));
    CES_REQUIRE_OK(fc.write(name, 0, b_("return 1"), bal));
  }
  server->stop();
  for (const auto& file : {name, ours})
    std::ofstream(contentPath(file).string(), std::ios::binary | std::ios::app) << " + 1";
  const auto ourSize = fs::file_size(contentPath(ours));
  restartServer();
  BOOST_CHECK_EQUAL(fs::file_size(contentPath(name)), 8u);
  BOOST_CHECK_EQUAL(fs::file_size(contentPath(ours)), ourSize);
}

// A crash between the new text of a signed head and its sidecar. The next boot
// takes the new text and gives it a new time, so a cache asks for it.
BOOST_AUTO_TEST_CASE(ARepairedHeadHasANewTime) {
  const std::string pub = toHex(ownerKey.getPublicKeyAsHash());
  const std::string head = "/k/" + pub + "/site";
  uint64_t seq = getMicrosSinceEpoch() / 1000;
  auto client = [&] {
    auto fc = std::make_unique<CesFileClient>();
    fc->setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
    CES_REQUIRE_OK(fc->connect("localhost", rpcPort, ownerKey));
    return fc;
  };
  auto publish = [&](CesFileClient& fc, const std::string& text) {
    const ces::Bytes payload = b_(text);
    const std::string canon = "CESH1|" + pub + "|site|" + std::to_string(++seq) + "|" +
        toHex(ces::sha256(payload.data(), payload.size()));
    bool updated = false;
    uint64_t gotSeq = 0, bal = 0;
    CES_REQUIRE_OK(fc.headPut(head, seq, 20'000'000'000'000ull, 0,
                              ownerKey.signData(canon.data(), canon.size()), payload,
                              updated, gotSeq, bal));
    BOOST_REQUIRE(updated);
  };
  auto text = [&](CesFileClient& fc, CesFileClient::StatInfo& si) {
    ces::Bytes out;
    minx::Hash h;
    CES_REQUIRE_OK(fc.stat(head, si));
    CES_REQUIRE_OK(fc.read(head, 0, static_cast<uint32_t>(si.size), out, h));
    return s_(out);
  };
  server->_brr(ownerKey.getPublicKeyAsHash(), 100'000'000'000'000ull);
  server->_drainLogic();
  const fs::path sidecar = sidecarPath(head), old = tempDir / "old.toml";
  CesFileClient::StatInfo first{}, second{}, now{};
  {
    auto fc = client();
    publish(*fc, "version 1");
    text(*fc, first);
    fs::copy_file(sidecar, old);
    publish(*fc, "version 2");
  }
  auto fc = client();
  const std::string want = text(*fc, second);
  fc.reset();
  server->stop();
  fs::remove(sidecar);
  fs::copy_file(old, sidecar);   // as if the server stopped before it wrote this one
  restartServer();
  fc = client();
  BOOST_CHECK(text(*fc, now) == want);
  BOOST_CHECK_EQUAL(now.size, first.size);
  BOOST_CHECK_GT(now.modifiedUs, first.modifiedUs);
}

// The files of a store in /s/ are its data. The public list does not name them,
// nobody reads them, and none gets an account of its own, before a restart and
// after it. A directory that took the place of a flat file is no store.
BOOST_AUTO_TEST_CASE(TheFilesOfAStoreAreNoFilesOfTheServerZone) {
  const std::string store = "/s/desk.kv";
  auto r = req(KV_CREATE, store);
  r.ownerPubkey = toArr(serverKey.getPublicKeyAsHash());
  CES_REQUIRE_OK(exec(r).status);
  r = req(KV_PUT, store);
  r.ownerPubkey = toArr(serverKey.getPublicKeyAsHash());
  r.key = b_("note");
  r.value = b_("a private note");
  r.amount = 1'000'000'000'000ull;
  CES_REQUIRE_OK(exec(r).status);
  const std::string log = store + "/00000000000000000000.events";
  BOOST_REQUIRE(fs::exists(contentPath(log)));

  auto body = [&](CesFileClient& fc, const std::string& name) {
    CesFileClient::StatInfo si;
    ces::Bytes out;
    minx::Hash h;
    CES_REQUIRE_OK(fc.stat(name, si));
    CES_REQUIRE_OK(fc.read(name, 0, static_cast<uint32_t>(si.size), out, h));
    return s_(out);
  };
  for (const bool restarted : {false, true}) {
    BOOST_TEST_CONTEXT(restarted) {
      if (restarted) {
        fs::create_directory(contentPath("/s/tools"));
        fs::copy_file(sidecarPath("/s/kvsrc.lua"), sidecarPath("/s/tools"));
        std::ofstream(contentPath("/s/tools/a.lua").string()) << "return 1";
        restartServer();
      }
      CesFileClient fc;
      fc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
      CES_REQUIRE_OK(fc.connect("localhost", rpcPort, ownerKey));
      CesFileClient::StatInfo si;
      ces::Bytes out;
      minx::Hash h;
      CES_CHECK_RC_EQ(fc.stat(log, si), CES_ERROR_FILE_NOT_FOUND);
      CES_CHECK_RC_EQ(fc.read(log, 0, 10, out, h), CES_ERROR_FILE_NOT_FOUND);
      BOOST_CHECK(!fs::exists(sidecarPath(log)));
      if (restarted) BOOST_CHECK_EQUAL(body(fc, "/s/tools/a.lua"), "return 1");
      const std::string list = body(fc, "/s/index.html");
      BOOST_CHECK(list.find("desk.kv/") == std::string::npos);
      BOOST_CHECK(list.find("/s/kvsrc.lua") != std::string::npos);
    }
  }
}

// The /m/ zone is private, for a store as for a flat file. A program of another
// owner reads nothing there, and does not learn which stores exist.
BOOST_AUTO_TEST_CASE(AStoreInThePrivateZoneIsPrivate) {
  const std::string name =
      "/m/" + toHex(ownerKey.getPublicKeyAsHash()) + "/box.kv";
  createStore(name);
  CES_REQUIRE_OK(put(name, "k", "secret", 1'000'000'000'000ull));
  auto mine = req(KV_GET, name);
  mine.key = b_("k");
  BOOST_CHECK_EQUAL(s_(exec(mine).value), "secret");   // a program of the owner

  KeyPair other;
  for (uint8_t verb : {KV_GET, KV_ITER, KV_RANGE, KV_STAT, KV_PUT, KV_ERASE}) {
    BOOST_TEST_CONTEXT(int(verb)) {
      auto r = req(verb, name);
      r.ownerPubkey = toArr(other.getPublicKeyAsHash());
      r.key = b_("k");
      r.value = b_("v");
      CES_CHECK_RC_EQ(exec(r).status, CES_ERROR_NOT_OWNER);
      r.name = name + ".none";
      CES_CHECK_RC_EQ(exec(r).status, CES_ERROR_NOT_OWNER);
    }
  }
}

// The list of the keys stops at the budget of the caller, so the server does not
// copy a large store for an answer that does not fit.
BOOST_AUTO_TEST_CASE(IterStopsAtTheBudget) {
  const std::string name = home() + "iter.kv";
  createStore(name);
  for (int i = 0; i < 10; ++i)
    CES_REQUIRE_OK(put(name, "key" + std::to_string(i), "v", 1'000'000'000ull));
  auto count = [&](uint64_t budget) {
    auto r = req(KV_ITER, name);
    r.amount = budget;
    auto rp = exec(r);
    CES_REQUIRE_OK(rp.status);
    return rp.keys.size();
  };
  BOOST_CHECK_EQUAL(count(0), 10u);    // no budget
  BOOST_CHECK_EQUAL(count(60), 10u);   // 6 bytes for each key: all fit
  BOOST_CHECK_EQUAL(count(30), 6u);    // the sixth key is past the budget
}

// A directory that the server cannot open, as the `lost+found` of a volume, does
// not hide the files that come after it.
BOOST_AUTO_TEST_CASE(AClosedDirectoryHidesNoFile) {
  createStore(home() + "a.kv");
  uint64_t files = 0, bytes = 0, files2 = 0, bytes2 = 0;
  totals(files, bytes);
  BOOST_REQUIRE_EQUAL(files, 1u);

  const fs::path root = server->_config().cesFileStoreDir;
  std::vector<fs::path> closed;
  for (int i = 0; i < 50; ++i) {
    closed.push_back(root / ("closed" + std::to_string(i)));
    fs::create_directory(closed.back());
    fs::permissions(closed.back(), fs::no_perms);
  }
  restartServer();
  totals(files2, bytes2);
  for (const auto& p : closed) fs::permissions(p, fs::owner_all);   // for the cleanup
  BOOST_CHECK_EQUAL(files2, files);
  BOOST_CHECK_EQUAL(bytes2, bytes);
}

// An erase adds only some bytes to the log, and the snapshot still has the old
// value. The files of a store follow its data down, when a program erases it and
// when its rent runs out, so the cap counts what is on the disk.
BOOST_AUTO_TEST_CASE(TheFilesOfAStoreFollowItsDataDown) {
  const std::string big(300 * 1024, 'x');
  auto erase = [&](const std::string& name, int i) {
    auto r = req(KV_ERASE, name);
    r.key = b_("k" + std::to_string(i));
    CES_REQUIRE_OK(exec(r).status);
  };
  auto fill = [&](const std::string& name) {
    createStore(name);
    for (int i = 0; i < 10; ++i)
      CES_REQUIRE_OK(put(name, "k" + std::to_string(i), big, 1));
    erase(name, 9);
  };

  const std::string erased = home() + "erased.kv";
  fill(erased);
  for (int i = 0; i < 9; ++i) erase(erased, i);
  CES_REQUIRE_OK(put(erased, "small", "v", 1'000'000'000'000ull));
  BOOST_CHECK_LT(fileBytes(erased), 80u * 1024);
  BOOST_CHECK_GE(sidecarSize(erased) + 4u * 1024, fileBytes(erased));

  const std::string expired = home() + "expired.kv";
  fill(expired);
  sweepTomorrow();
  BOOST_CHECK_LT(fileBytes(expired), 80u * 1024);
  BOOST_CHECK_GE(sidecarSize(expired) + 4u * 1024, fileBytes(expired));

  // The new snapshot has the rest of the data.
  restartServer();
  auto r = req(KV_GET, erased);
  r.key = b_("small");
  BOOST_CHECK_EQUAL(s_(exec(r).value), "v");
}

// A server that dies during the compaction of a store leaves the file of the
// snapshot that it did not finish. The next open removes it and loses nothing.
BOOST_AUTO_TEST_CASE(ACutOffSnapshotGoesAtTheNextOpen) {
  const std::string name = home() + "cut.kv";
  createStore(name);
  CES_REQUIRE_OK(put(name, "k", "v", 1'000'000'000'000ull));
  server->stop();
  const fs::path left = contentPath(name) / "tmp_snapshot_77_1234_00000000000000000001";
  std::ofstream(left.string(), std::ios::binary) << std::string(4096, 'x');
  restartServer();   // the second stop does nothing

  auto r = req(KV_GET, name); r.key = b_("k");
  auto rp = exec(r);
  CES_REQUIRE_OK(rp.status);
  BOOST_REQUIRE(rp.found);
  BOOST_CHECK_EQUAL(s_(rp.value), "v");
  BOOST_CHECK(!fs::exists(left));
}

// A power loss can take the bytes of the last append and leave the new size in the
// sidecar. The next boot takes the length of the content, so the file can be read to
// its end, and the next append goes right behind it.
BOOST_AUTO_TEST_CASE(TheStartTakesTheLengthOfAShorterContent) {
  const std::string name = home() + "book.txt";
  server->_brr(ownerKey.getPublicKeyAsHash(), 100'000'000'000'000ull);
  auto client = [&] {
    auto fc = std::make_unique<CesFileClient>();
    fc->setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
    CES_REQUIRE_OK(fc->connect("localhost", rpcPort, ownerKey));
    return fc;
  };
  uint64_t bal = 0, cost = 0, size = 0;
  {
    auto fc = client();
    CES_REQUIRE_OK(fc->create(name, 5, 0, 20'000'000'000'000ull, bal, cost));
    CES_REQUIRE_OK(fc->write(name, 0, b_("Alice"), bal));
    CES_REQUIRE_OK(fc->append(name, b_(" Bob"), bal, size));
    BOOST_REQUIRE_EQUAL(size, 9u);
  }
  server->stop();
  fs::resize_file(contentPath(name), 5);   // the disk did not save the append
  restartServer();   // the second stop does nothing

  auto fc = client();
  auto text = [&] {
    CesFileClient::StatInfo si{};
    CES_REQUIRE_OK(fc->stat(name, si));
    ces::Bytes out;
    minx::Hash h;
    CES_REQUIRE_OK(fc->read(name, 0, static_cast<uint32_t>(si.size), out, h));
    return s_(out);
  };
  BOOST_CHECK_EQUAL(text(), "Alice");
  CES_REQUIRE_OK(fc->append(name, b_(" Carol"), bal, size));
  BOOST_CHECK_EQUAL(text(), "Alice Carol");
}

// The daily rent pass goes past a directory that does not open too. Else the keys
// behind it pay nothing and never expire.
BOOST_AUTO_TEST_CASE(AClosedDirectoryHidesNoStoreFromTheRent) {
  const std::string name = home() + "a.kv";
  createStore(name);
  CES_REQUIRE_OK(put(name, "poor", "x", 1));
  const fs::path root = server->_config().cesFileStoreDir;
  std::vector<fs::path> closed;
  for (int i = 0; i < 50; ++i) {
    closed.push_back(root / ("closed" + std::to_string(i)));
    fs::create_directory(closed.back());
    fs::permissions(closed.back(), fs::no_perms);
  }
  sweepTomorrow();
  for (const auto& p : closed) fs::permissions(p, fs::owner_all);   // for the cleanup
  auto r = req(KV_GET, name);
  r.key = b_("poor");
  BOOST_CHECK(!exec(r).found);
}

// A store in /s/ belongs to the key that the server has now, as a flat file there
// does. So an extension keeps its data when the operator changes the key.
BOOST_AUTO_TEST_CASE(AStoreOfTheServerFollowsANewServerKey) {
  const std::string name = "/s/ext.kv";
  const auto asServer = [&](uint8_t verb, const std::string& value = "") {
    FileExecReq r = req(verb, name);
    r.ownerPubkey = toArr(server->_serverKeyPair().getPublicKeyAsHash());
    r.key = b_("k");
    r.value = b_(value);
    return r;
  };
  CES_REQUIRE_OK(exec(asServer(KV_CREATE)).status);
  CES_REQUIRE_OK(exec(asServer(KV_PUT, "old")).status);
  const FileExecReq withOldKey = asServer(KV_PUT, "stranger");

  serverPriv.fill(0xEF);
  restartServer();

  const auto kept = exec(asServer(KV_GET));
  CES_CHECK_OK(kept.status);
  BOOST_CHECK_EQUAL(s_(kept.value), "old");
  CES_CHECK_OK(exec(asServer(KV_PUT, "new")).status);
  CES_CHECK_RC_EQ(exec(withOldKey).status, CES_ERROR_NOT_OWNER);
  BOOST_CHECK_EQUAL(s_(exec(asServer(KV_GET)).value), "new");
}

BOOST_AUTO_TEST_SUITE_END()
