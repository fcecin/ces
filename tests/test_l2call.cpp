// SYS_L2_CALL — core mechanism tests
//
// Exercises the VM->L2 paid-call primitive independent of any real built-in:
// a mock CesPlexHandler is registered in the L2 registry, a gateway VM program
// fires SYS_L2_CALL at it, and the tests assert the burn (caller -> self via
// the undo log), the delivery settlement (self -> payee), the failure refund
// (self -> caller), and the synchronous reject paths (nothing burned). The
// caller-drop cross-check (delivered costs exactly `value` more than a refund)
// pins conservation without depending on the run's gas cost.

#define BOOST_TEST_DYN_LINK
#include "test_common.h"

#include <ces/alias.h>
#include <ces/autoexec.h>
#include <ces/buffer.h>
#include <ces/cesplex/mux.h>
#include <ces/cesvm.h>
#include <ces/client.h>
#include <ces/keys.h>
#include <ces/ramfilestore.h>
#include <ces/server.h>
#include <ces/util/sync_call.h>
#include <ces/util/vmprogram.h>

#include <array>
#include <atomic>
#include <cstring>

using namespace ces;

namespace {

// Mock L2 handler: configurable to refuse synchronously, or accept and report
// a given outcome immediately (the report itself hops to the logic strand).
// serve() is unused — SYS_L2_CALL delivery bypasses the channel path.
class MockL2Handler : public CesPlexHandler {
public:
  enum class Mode { SyncRefuse, Deliver, Timeout, Hold };
  Mode mode = Mode::Deliver;
  minx::Hash payee{};                 // credited on Deliver
  std::atomic<int> calls{0};
  std::atomic<uint64_t> lastCallId{0};
  std::vector<L2CallReport> held;     // the calls of Mode::Hold, not answered

  void serve(std::shared_ptr<minx::RudpStream>, BoundChannelContext) override {}

  uint8_t cesplexL2Call(const L2CallRequest& req, L2CallReport report) override {
    lastCallId.store(req.callId);
    calls.fetch_add(1);
    if (mode == Mode::SyncRefuse)
      return CES_ERROR_UNSUPPORTED;   // synchronous refuse -> host refunds
    if (mode == Mode::Hold) {
      held.push_back(std::move(report));
      return CES_OK;
    }
    L2CallOutcome oc = (mode == Mode::Deliver) ? L2CallOutcome::Delivered
                                               : L2CallOutcome::Timeout;
    minx::Hash p = (mode == Mode::Deliver) ? payee : minx::Hash{};
    report(req.callId, oc, p, ces::Bytes{});
    return CES_OK;                     // accepted; reported above
  }
};

// 8-byte discriminator for a mount name (must match _testRegisterL2Handler:
// first 8 bytes of sha256(name)).
std::array<uint8_t, 8> discOf(const std::string& name) {
  minx::Hash h =
    ces::sha256(reinterpret_cast<const uint8_t*>(name.data()), name.size());
  std::array<uint8_t, 8> d{};
  std::memcpy(d.data(), h.data(), 8);
  return d;
}

// Gateway program: writes the 8-byte discriminator into a cell, fires
// SYS_L2_CALL for `value` (fire-and-forget: followup cell points at an
// untouched zero region), and copies the syscall's S return into output[0].
// Uses raw hostv so a nonzero S does not hard-abort the run.
AssetData buildL2CallProgram(const std::array<uint8_t, 8>& disc,
                             uint64_t value) {
  VmProgram pgm;
  const uint64_t DISC_CELL = 32;
  const uint64_t BLOB_CELL = 40;
  const uint64_t FU_CELL   = 48;   // untouched -> 32 zero bytes -> no followup
  pgm.writeBytesToIo(DISC_CELL, disc.data(), 8);
  pgm.hostv(SYS_L2_CALL, {
    Imm(DISC_CELL),   // io[4]  = discriminator cell
    Imm(value),       // io[5]  = value
    Imm(BLOB_CELL),   // io[6]  = blob cell
    Imm(0),           // io[7]  = blob len (none)
    Imm(FU_CELL),     // io[8]  = followup cell (zero region => fire-and-forget)
    Imm(0),           // io[9]  = followup budget
    Imm(0),           // io[10] = followup tag
  });
  pgm.set(Imm(CESVM_IO_OUTPUT_LEN), Imm(1));
  pgm.stb(Imm(CESVM_IO_OUTPUT * 8), Ref(CESVM_CELL_S));
  pgm.term();
  return pgm.buildBootBlock();
}

struct L2CallFixture {
  std::unique_ptr<CesServer> server;
  std::unique_ptr<CesClient> client;
  fs::path tempDir;
  KeyPair clientKey;
  KeyPair payeeKey;
  MockL2Handler mock;
  const std::string handlerName = "builtin:mockl2";

  L2CallFixture() : L2CallFixture(nullptr) {}
  explicit L2CallFixture(std::function<void(CesConfig&)> cfgMod) {
    blog::init();
    blog::set_level(blog::info);
    tempDir = makeUniqueTempDir("ces_l2call_test");
    minx::Hash serverPriv;
    serverPriv.fill(0xEE);
    CesConfig cfg = makeTestConfig(tempDir, serverPriv,
                                   std::numeric_limits<uint64_t>::max());
    cfg.rpcPort = 0;          // OS-allocated; rpcAutoPort spins up rpcTaskIO_
    cfg.rpcAutoPort = true;   // so the async drain runs
    if (cfgMod) cfgMod(cfg);
    server = std::make_unique<CesServer>(cfg);
    uint16_t port = server->start(0);
    BOOST_REQUIRE_MESSAGE(port > 0, "server failed to bind");
    boost::asio::ip::udp::endpoint ep(
      boost::asio::ip::address_v6::loopback(), port);
    client = std::make_unique<CesClient>(ep, false);
    client->start(0);
    client->setKey(clientKey);
    BOOST_REQUIRE(client->connect());
    server->_brr(clientKey.getPublicKeyAsHash(), 10'000'000'000);
    // Seed the payee so it exists (isolates the settle delta from account
    // creation) with a distinctive base.
    server->_brr(payeeKey.getPublicKeyAsHash(), 5'000'000);
    server->_drainLogic();
    server->_testRegisterL2Handler(handlerName, &mock);
  }
  ~L2CallFixture() {
    if (client) client->stop();
    if (server) server->stop();
    boost::system::error_code ec;
    fs::remove_all(tempDir, ec);
  }

  int64_t bal(const minx::Hash& k) {
    return server->_l2ProgramAccountBalanceSync(k);
  }
  minx::Hash me()    { return clientKey.getPublicKeyAsHash(); }
  minx::Hash payee() { return payeeKey.getPublicKeyAsHash(); }

  // Run a program asset and return the synchronous S (output[0]).
  uint8_t run(const minx::Hash& pgmKey) {
    uint64_t vmError = 0, budgetUsed = 0;
    ces::Bytes output;
    uint8_t rc = client->runAsset(pgmKey, 10'000'000, {},
                                  vmError, budgetUsed, output);
    BOOST_REQUIRE_EQUAL(rc, CES_OK);
    BOOST_REQUIRE_EQUAL(vmError, CESVM_OK);
    BOOST_REQUIRE(!output.empty());
    return output[0];
  }

  // Every call of an earlier run is settled: its handler had it on the rpc thread,
  // and then the ledger got the outcome.
  void settleCalls() {
    runSync(server->_rpcTaskIOExecutor(), [] {});
    server->_drainLogic();
  }
};

const uint64_t V = 1'000'000;  // burned value under test

}  // namespace

BOOST_FIXTURE_TEST_SUITE(L2CallTests, L2CallFixture)

// Delivered: the settle mints exactly `value` to the payee.
BOOST_AUTO_TEST_CASE(Delivered_MintsExactlyValue) {
  mock.mode = MockL2Handler::Mode::Deliver;
  mock.payee = payee();
  int64_t payeeBefore = bal(payee());

  minx::Hash pgmKey; pgmKey.fill(0); pgmKey[0] = 0xA0;
  AssetData pgm = buildL2CallProgram(discOf(handlerName), V);
  BOOST_REQUIRE_EQUAL(client->createAsset(pgmKey, pgm, 1), CES_OK);

  uint8_t s = run(pgmKey);
  BOOST_CHECK_EQUAL(s, CES_OK);   // accepted synchronously => burned

  settleCalls();
  BOOST_CHECK_EQUAL(bal(payee()), payeeBefore + (int64_t)V);
}

// Refund + conservation: a refunded call costs the caller exactly `value` less
// than a delivered one (that `value` is what reaches the payee on delivery),
// and a refund credits the payee nothing. Gas cancels since both runs use the
// identical program.
BOOST_AUTO_TEST_CASE(Refund_ReturnsExactlyValue_And_Conserves) {
  minx::Hash pgmKey; pgmKey.fill(0); pgmKey[0] = 0xA1;
  AssetData pgm = buildL2CallProgram(discOf(handlerName), V);
  BOOST_REQUIRE_EQUAL(client->createAsset(pgmKey, pgm, 1), CES_OK);

  // Delivered run.
  mock.mode = MockL2Handler::Mode::Deliver;
  mock.payee = payee();
  int64_t callerB0 = bal(me());
  int64_t payeeB0 = bal(payee());
  BOOST_CHECK_EQUAL(run(pgmKey), CES_OK);
  settleCalls();
  BOOST_REQUIRE_EQUAL(bal(payee()), payeeB0 + (int64_t)V);   // delivered V
  int64_t dropDelivered = callerB0 - bal(me());

  // Refund run (handler times out): payee unchanged, value comes back.
  mock.mode = MockL2Handler::Mode::Timeout;
  int64_t callerB1 = bal(me());
  int64_t payeeB1 = bal(payee());
  BOOST_CHECK_EQUAL(run(pgmKey), CES_OK);   // accepted => burned, then refunded
  settleCalls();
  BOOST_CHECK_EQUAL(callerB1 - bal(me()), dropDelivered - (int64_t)V);   // gas only
  BOOST_CHECK_EQUAL(bal(payee()), payeeB1);   // payee untouched on refund
}

// Unmounted discriminator: synchronous reject, nothing burned, no settle.
BOOST_AUTO_TEST_CASE(UnmountedDiscriminator_RejectsSync) {
  minx::Hash pgmKey; pgmKey.fill(0); pgmKey[0] = 0xA2;
  AssetData pgm = buildL2CallProgram(discOf("builtin:does-not-exist"), V);
  BOOST_REQUIRE_EQUAL(client->createAsset(pgmKey, pgm, 1), CES_OK);

  int64_t payeeBefore = bal(payee());
  BOOST_CHECK_EQUAL(run(pgmKey), CES_ERROR_UNSUPPORTED);
  // No enqueue, so no settle touches the payee.
  settleCalls();
  BOOST_CHECK_EQUAL(bal(payee()), payeeBefore);
  BOOST_CHECK_EQUAL(mock.calls.load(), 0);   // handler never invoked
}

// A gate has no principal, so it cannot start a run for later. Such a run takes
// its budget from the account that has the gate, and nobody signed that.
BOOST_AUTO_TEST_CASE(AForeignGateCannotStartARunForLater) {
  mock.mode = MockL2Handler::Mode::SyncRefuse;
  server->_brr(payee(), 10'000'000'000);
  server->_drainLogic();

  // The program of the later run only uses gas.
  VmProgram b;
  b.set(Imm(CESVM_CELL_GPR0), Imm(20'000));
  VmLabel top = b.label();
  b.place(top);
  b.dec(Imm(CESVM_CELL_GPR0));
  b.jt(Ref(CESVM_CELL_GPR0), top);
  b.term();
  minx::Hash burner;
  burner.fill(0xB1);
  CES_REQUIRE_OK(client->createAsset(burner, b.buildBootBlock(), 5));

  // The immutable gate makes a call that pays 0, with a follow-up.
  const auto disc = discOf(handlerName);
  VmProgram g;
  g.writeBytesToIo(32, disc.data(), disc.size());
  g.writeBytesToIo(48, burner.data(), burner.size());
  g.hostv(SYS_L2_CALL, {Imm(32), Imm(0), Imm(40), Imm(0), Imm(48),
                        Imm(1'000'000'000), Imm(0)});
  g.term();
  minx::Hash gate;
  gate.fill(0xB2);
  CES_REQUIRE_OK(client->createAsset(gate, g.buildBootBlock(), 5,
                                     /*private_=*/false, /*immutable=*/true));

  // The payee installs it: op, trigger key, refill ceiling 0.
  const uint16_t op = ALIAS_OP_HOOK_GATE;
  ces::Bytes patch(sizeof(op) + KEY_SIZE + sizeof(uint64_t), 0);
  std::memcpy(patch.data(), &op, sizeof(op));
  std::memcpy(patch.data() + sizeof(op), gate.data(), KEY_SIZE);
  uint32_t id = 0;
  CES_REQUIRE_OK(server->_onLogic([&] { return server->setAlias(payee(), 0, ALIAS_OFF_OP, patch, 0, id); }));
  server->_drainLogic();

  const int64_t before = bal(payee());
  int64_t left = 0;
  CES_REQUIRE_OK(client->transfer(payee(), V, left));
  // A call would have its answer now, and this tick would take the run.
  settleCalls();
  BOOST_CHECK_EQUAL(server->_testCronTick(getMicrosSinceEpoch()), 0u);
  BOOST_CHECK_EQUAL(mock.calls.load(), 0);
  BOOST_CHECK_EQUAL(bal(payee()), before + static_cast<int64_t>(V));
}

// A program can keep records under the numbers of its calls, so a restart does not
// give an old number again.
BOOST_AUTO_TEST_CASE(ARestartDoesNotRepeatTheNumberOfACall) {
  const auto numberOfACall = [&] {
    BOOST_REQUIRE_EQUAL(
      int(server->enqueueChannelL2Call(&mock, me(), 0, {}, nullptr)), int(CES_OK));
    server->_drainLogic();   // it gets its number there, and goes to the rpc thread
    settleCalls();
    return mock.lastCallId.load();
  };
  const uint64_t first = numberOfACall();
  const uint64_t second = numberOfACall();
  BOOST_CHECK_GT(second, first);

  const CesConfig cfg = server->_config();
  client->stop();
  client.reset();
  server->stop();
  server.reset();
  // The first number of a run is the time in ms.
  BOOST_REQUIRE(waitUntil([&] { return getMicrosSinceEpoch() / 1000 > second; }));
  server = std::make_unique<CesServer>(cfg);
  BOOST_REQUIRE(server->start(0) > 0);
  BOOST_CHECK_GT(numberOfACall(), second);
}

// The followups of a run share what the run left of its allowance. So the run and
// its followups together take no more than the caller signed.
BOOST_AUTO_TEST_CASE(ARunAndItsFollowupsShareOneAllowance) {
  mock.mode = MockL2Handler::Mode::Deliver;
  mock.payee = payee();
  const minx::Hash to = payee();
  const auto disc = discOf(handlerName);

  // The followup takes V when it can.
  VmProgram f;
  f.writeBytesToIo(32, to.data(), to.size());
  f.hostv(SYS_TRANSFER, {Imm(32), Imm(V)});
  f.term();
  minx::Hash followup{};
  followup[0] = 0xB3;
  CES_REQUIRE_OK(client->createAsset(followup, f.buildBootBlock(), 5));

  // Two calls that pay 0, and then the run itself takes V.
  VmProgram r;
  r.writeBytesToIo(32, disc.data(), disc.size());
  r.writeBytesToIo(48, followup.data(), followup.size());
  r.writeBytesToIo(56, to.data(), to.size());
  for (int i = 0; i < 2; ++i)
    r.hostxv(SYS_L2_CALL, {Imm(32), Imm(0), Imm(40), Imm(0), Imm(48),
                           Imm(10'000'000), Imm(0)});
  r.hostxv(SYS_TRANSFER, {Imm(56), Imm(V)});
  r.term();
  minx::Hash program{};
  program[0] = 0xB4;
  CES_REQUIRE_OK(client->createAsset(program, r.buildBootBlock(), 5));

  // The allowance is good for two of the three payments.
  const int64_t before = bal(to);
  uint64_t vmError = 0, budgetUsed = 0;
  ces::Bytes output;
  CES_REQUIRE_OK(client->runAsset(program, 10'000'000, {}, vmError, budgetUsed,
                                  output, /*nonceless=*/false,
                                  /*allowance=*/2 * V));
  BOOST_REQUIRE_EQUAL(vmError, CESVM_OK);
  settleCalls();
  while (server->_testCronTick(getMicrosSinceEpoch()) > 0) {}
  BOOST_CHECK_EQUAL(mock.calls.load(), 2);
  BOOST_CHECK_EQUAL(bal(to), before + static_cast<int64_t>(2 * V));
}

BOOST_AUTO_TEST_SUITE_END()

// Backpressure: with the pending cap at zero, every call is rejected
// synchronously with QUEUE_FULL and nothing is burned.
struct L2CallQueueFullFixture : L2CallFixture {
  L2CallQueueFullFixture()
      : L2CallFixture([](CesConfig& c) { c.l2MaxPending = 0; }) {}
};

BOOST_FIXTURE_TEST_SUITE(L2CallBackpressureTests, L2CallQueueFullFixture)

BOOST_AUTO_TEST_CASE(QueueFull_RejectsSync) {
  mock.mode = MockL2Handler::Mode::Deliver;
  mock.payee = payee();
  minx::Hash pgmKey; pgmKey.fill(0); pgmKey[0] = 0xA3;
  AssetData pgm = buildL2CallProgram(discOf(handlerName), V);
  BOOST_REQUIRE_EQUAL(client->createAsset(pgmKey, pgm, 1), CES_OK);

  int64_t payeeBefore = bal(payee());
  BOOST_CHECK_EQUAL(run(pgmKey), CES_ERROR_QUEUE_FULL);
  settleCalls();
  BOOST_CHECK_EQUAL(bal(payee()), payeeBefore);
  BOOST_CHECK_EQUAL(mock.calls.load(), 0);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(L2CallAtBootTests)

// A program that runs at the start of the server finds the mounted built-ins,
// as it does when a person runs it later.
BOOST_AUTO_TEST_CASE(ABootProgramFindsTheBuiltins) {
  fs::path dir = makeUniqueTempDir("ces_l2call_boot");
  minx::Hash priv;
  priv.fill(0xEE);
  CesConfig cfg = makeTestConfig(dir, priv, 0);
  cfg.rpcAutoPort = true;
  cfg.cesFileStoreMaxBytes = 1 << 20;
  cfg.cesplexMounts["/ces/file/1"] = "builtin:file";

  KeyPair user;
  const minx::Hash uk = user.getPublicKeyAsHash();
  const HashPrefix up = Account::getMapKey(uk);
  minx::Hash progKey, resultKey;
  progKey.fill(0x5A);
  resultKey.fill(0x5B);

  // Call the built-in for 0 credits, and store S in byte 0 of the asset.
  VmProgram pgm;
  const Region content = pgm.allocAt(64, 27);
  const auto disc = discOf("builtin:file");
  pgm.writeBytesToIo(32, disc.data(), disc.size());
  pgm.writeBytesToIo(56, resultKey.data(), resultKey.size());
  pgm.hostv(SYS_L2_CALL, {Imm(32), Imm(0), Imm(40), Imm(0), Imm(48), Imm(0), Imm(0)});
  pgm.stbInCell(content, 0, Ref(CESVM_CELL_S));
  pgm.sysUpdateAsset({.keyPtr = Imm(56), .contentPtr = content});
  pgm.term();

  {
    CesServer srv(cfg);
    BOOST_REQUIRE(srv.start(0) > 0);
    srv._brr(uk, 10'000'000'000);
    srv._drainLogic();
    AssetData unset;
    unset.fill(0xFF);
    CES_REQUIRE_OK(srv._onLogic([&] { return srv.createAsset(uk, up, progKey, pgm.buildBootBlock(), 30, 0); }));
    CES_REQUIRE_OK(srv._onLogic([&] { return srv.createAsset(uk, up, resultKey, unset, 30, 0); }));
    const auto boot = buildAutoexecContent(
      progKey, 100'000'000, {}, user,
      Account::getMapKey(srv._serverKeyPair().getPublicKeyAsHash()));
    BOOST_REQUIRE(boot.has_value());
    CES_REQUIRE_OK(srv._onLogic([&] { return srv.createAsset(uk, up, buildAutoexecKey(up), *boot, 30, 0); }));
    srv.stop();
  }
  {
    CesServer srv(cfg);
    BOOST_REQUIRE(srv.start(0) > 0);
    srv._drainLogic();
    CES_CHECK_RC_EQ(srv._adminQueryAsset(resultKey).content[0], CES_OK);
    srv.stop();
  }
  boost::system::error_code ec;
  fs::remove_all(dir, ec);
}

BOOST_AUTO_TEST_SUITE_END()

// One place for each kind of call.
struct L2CallOnePlaceFixture : L2CallFixture {
  L2CallOnePlaceFixture()
      : L2CallFixture([](CesConfig& c) { c.l2MaxPending = 1; }) {}
};

BOOST_FIXTURE_TEST_SUITE(L2CallPlacesTests, L2CallOnePlaceFixture)

// The calls of VM runs pay nothing while they wait. They do not take the place of
// a call over a connection.
BOOST_AUTO_TEST_CASE(VmCallsDoNotBlockTheCallsOfPeople) {
  mock.mode = MockL2Handler::Mode::Hold;
  minx::Hash pgmKey; pgmKey.fill(0); pgmKey[0] = 0xA4;
  AssetData pgm = buildL2CallProgram(discOf(handlerName), V);
  BOOST_REQUIRE_EQUAL(client->createAsset(pgmKey, pgm, 1), CES_OK);
  BOOST_CHECK_EQUAL(int(run(pgmKey)), int(CES_OK));                 // it waits
  BOOST_CHECK_EQUAL(int(run(pgmKey)), int(CES_ERROR_QUEUE_FULL));   // the VM place is taken

  BOOST_CHECK_EQUAL(
    int(server->enqueueChannelL2Call(&mock, me(), 0, {}, nullptr)), int(CES_OK));
}

// The limit holds inside one run too. A run that fails gives its places back.
BOOST_AUTO_TEST_CASE(OneRunTakesNoMorePlacesThanThereAre) {
  mock.mode = MockL2Handler::Mode::Hold;
  const auto disc = discOf(handlerName);
  // Two calls, with the S of each one in the output.
  const auto twoCalls = [&](bool fails) {
    VmProgram pgm;
    pgm.writeBytesToIo(32, disc.data(), disc.size());
    for (uint64_t i = 0; i < 2; ++i) {
      pgm.hostv(SYS_L2_CALL, {Imm(32), Imm(V), Imm(40), Imm(0), Imm(48), Imm(0), Imm(0)});
      pgm.stb(Imm(CESVM_IO_OUTPUT * 8 + i), Ref(CESVM_CELL_S));
    }
    pgm.set(Imm(CESVM_IO_OUTPUT_LEN), Imm(2));
    if (fails) pgm.abort();
    pgm.term();
    return pgm.buildBootBlock();
  };
  minx::Hash failing; failing.fill(0); failing[0] = 0xA5;
  minx::Hash good; good.fill(0); good[0] = 0xA6;
  CES_REQUIRE_OK(client->createAsset(failing, twoCalls(true), 1));
  CES_REQUIRE_OK(client->createAsset(good, twoCalls(false), 1));

  uint64_t vmError = 0, budgetUsed = 0;
  ces::Bytes output;
  CES_CHECK_RC_EQ(client->runAsset(failing, 10'000'000, {}, vmError, budgetUsed, output),
                  CES_ERROR_VM_FAILED);
  BOOST_REQUIRE_EQUAL(vmError, static_cast<uint64_t>(CESVM_ABORT));

  const int64_t before = bal(me());
  CES_REQUIRE_OK(client->runAsset(good, 10'000'000, {}, vmError, budgetUsed, output));
  BOOST_REQUIRE_EQUAL(output.size(), 2u);
  CES_CHECK_RC_EQ(output[0], CES_OK);
  CES_CHECK_RC_EQ(output[1], CES_ERROR_QUEUE_FULL);
  settleCalls();
  BOOST_CHECK_EQUAL(mock.calls.load(), 1);
  // The refused call took nothing.
  BOOST_CHECK_EQUAL(before - bal(me()), static_cast<int64_t>(V + budgetUsed));
}

BOOST_AUTO_TEST_SUITE_END()
