/**
 * Account hooks (CESVM triggers) - v1: inbound GATE on wire transfers.
 *
 * Exercises the server end to end (setAlias set-time check, transfer fire
 * point, the free-grant hook run, the accept/reject verdict, conservation)
 * via the in-process CesServer test surface.
 */

#include "test_common.h"

#include <ces/alias.h>
#include <ces/buffer.h>
#include <ces/cesvm.h>
#include <ces/lang/bundle.h>
#include <ces/util/vmprogram.h>

#include <array>
#include <future>

using namespace ces;

namespace {

// Write op + content on the signer's own alias as one patch at ALIAS_OFF_OP
// (op is host-endian in the image).
uint8_t setAliasOpContent(CesServer& srv, const minx::Hash& k, uint16_t op,
                          const AliasData& content, uint32_t& outId) {
  ces::Bytes b(sizeof(op) + content.size());
  std::memcpy(b.data(), &op, sizeof(op));
  std::memcpy(b.data() + sizeof(op), content.data(), content.size());
  return srv._onLogic([&] { return srv.setAlias(k, 0, ces::ALIAS_OFF_OP, b, 0, outId); });
}

// A gate program's asset content. buildBootBlock pads to the 210-byte block.
AssetData gateAccept() {
  VmProgram p;
  p.term();                 // clean TERM = accept
  return p.buildBootBlock();
}

AssetData gateReject() {
  VmProgram p;
  p.abort();                // CESVM_ABORT = reject
  return p.buildBootBlock();
}

// Reject only when the invocation kind equals `rejectKind` (reads
// io[INVOKE_KIND]); accept otherwise. Proves one trigger dispatches on how it
// was invoked (inbound vs outbound).
AssetData gateByKind(uint64_t rejectKind) {
  VmProgram p;
  p.eq(Ref(CESVM_IO_INVOKE_KIND), Imm(rejectKind));  // R = (kind == rejectKind)
  VmLabel ok = p.label();
  p.jf(Ref(CESVM_CELL_R), ok);   // R == 0 (no match) -> accept
  p.abort();                     // matched -> reject
  p.place(ok);
  p.term();
  return p.buildBootBlock();
}

// Reject deposits below `threshold`; accept otherwise. Reads the amount from
// the event descriptor at io[INPUT+4] (CESVM_IO_INPUT is the input window).
AssetData gateMinAmount(uint64_t threshold) {
  VmProgram p;
  // R = (amount >= threshold); require aborts if R == 0.
  p.ge(Ref(CESVM_IO_INPUT + 4), Imm(threshold));
  p.require(Ref(CESVM_CELL_R));
  p.term();
  return p.buildBootBlock();
}

// SYS_REFILL for `refillReq`, then burn gas in a loop of `iters` iterations
// (~2 ops each), then TERM (or ABORT if `crash`). The loop deliberately
// exceeds the free grant, so without refill it runs out of gas; with refill it
// completes and the account pays for the excess.
AssetData burnHook(uint64_t iters, uint64_t refillReq, bool crash) {
  VmProgram p;
  p.sysRefill({Imm(refillReq)});
  p.set(Imm(CESVM_CELL_GPR0), Imm(iters));
  VmLabel top = p.label();
  p.place(top);
  p.dec(Imm(CESVM_CELL_GPR0));
  p.jt(Ref(CESVM_CELL_GPR0), top);
  if (crash) p.abort(); else p.term();
  return p.buildBootBlock();
}

struct HookFixture {
  std::unique_ptr<CesServer> server;
  fs::path tempDir;
  KeyPair recv;    // hooked receiver
  KeyPair send;    // sender

  HookFixture() {
    blog::init();
    blog::set_level(blog::fatal);
    tempDir = makeUniqueTempDir("ces_hook_test");
    minx::Hash serverPriv;
    serverPriv.fill(0xEE);
    CesConfig cfg =
      makeTestConfig(tempDir, serverPriv, std::numeric_limits<uint64_t>::max());
    server = std::make_unique<CesServer>(cfg);
    server->start(0);
    server->_brr(recv.getPublicKeyAsHash(), 10'000'000'000);
    server->_brr(send.getPublicKeyAsHash(), 10'000'000'000);
    server->_drainLogic();
  }
  ~HookFixture() {
    if (server) server->stop();
    boost::system::error_code ec;
    fs::remove_all(tempDir, ec);
  }

  int64_t bal(const KeyPair& k) { return server->_balanceOf(k.getPublicKeyAsHash()); }

  // Deploy a trigger asset owned by `owner` (so the set-time check passes), at
  // a deterministic per-owner key, and install it as owner's hook sidecar.
  // `ceiling` goes in sidecar bytes 32..39 (SYS_REFILL cap; 0 = no refill).
  minx::Hash installHookOn(KeyPair& owner, const AssetData& code, uint16_t op,
                           uint64_t ceiling, uint8_t keyByte) {
    minx::Hash triggerKey;
    triggerKey.fill(keyByte);
    HashPrefix pfx = Account::getMapKey(owner.getPublicKeyAsHash());
    uint8_t rc = server->_onLogic([&] { return server->createAsset(owner.getPublicKeyAsHash(), pfx,
                                     triggerKey, code, /*days=*/2, 0); });
    server->_drainLogic();
    BOOST_REQUIRE_EQUAL(rc, static_cast<int>(CES_OK));

    AliasData sidecar{};
    std::memcpy(sidecar.data(), triggerKey.data(), KEY_SIZE);
    ces::Buffer::pokeLE<uint64_t>(sidecar.data() + 32, ceiling);
    uint32_t id = 0;
    uint8_t arc =
      setAliasOpContent(*server, owner.getPublicKeyAsHash(), op, sidecar, id);
    server->_drainLogic();
    BOOST_REQUIRE_EQUAL(arc, static_cast<int>(CES_OK));
    return triggerKey;
  }

  // Install on the receiver (the common case for inbound-hook tests).
  minx::Hash installGate(const AssetData& code, uint16_t op = ALIAS_OP_HOOK_GATE,
                         uint64_t ceiling = 0) {
    return installHookOn(recv, code, op, ceiling, 0x5A);
  }

  uint8_t sendBetween(KeyPair& from, KeyPair& to, uint64_t amount) {
    int64_t ob = 0;
    uint8_t rc = server->_onLogic([&] { return server->transfer(from.getPublicKeyAsHash(),
                                  to.getPublicKeyAsHash(), amount,
                                  CesServer::TransferMode::Safe, 0, 0, ob); });
    server->_drainLogic();
    return rc;
  }

  uint8_t sendToRecv(uint64_t amount) {
    int64_t ob = 0;
    uint8_t rc = server->_onLogic([&] { return server->transfer(send.getPublicKeyAsHash(),
                                  recv.getPublicKeyAsHash(), amount,
                                  CesServer::TransferMode::Safe, 0, 0, ob); });
    server->_drainLogic();
    return rc;
  }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(AccountHookTests, HookFixture)

// Amounts above the inbound dust floor (~36k in this config), so the inbound
// hook actually fires rather than being skipped as dust.
static constexpr uint64_t kAbove = 1'000'000;
static constexpr uint64_t kDust = 5'000;   // below the floor

// A gate that TERMs accepts the deposit: it lands normally.
BOOST_AUTO_TEST_CASE(GateAcceptCreditsNormally) {
  installGate(gateAccept());
  int64_t before = bal(recv);
  uint8_t rc = sendToRecv(kAbove);
  BOOST_CHECK_EQUAL(rc, static_cast<int>(CES_OK));
  BOOST_CHECK_EQUAL(bal(recv), before + static_cast<int64_t>(kAbove));
}

// A gate that ABORTs rejects: the deposit fails, nothing is credited, and the
// sender pays only the error fee (not the amount).
BOOST_AUTO_TEST_CASE(GateRejectBlocksDeposit) {
  installGate(gateReject());
  int64_t recvBefore = bal(recv);
  int64_t sendBefore = bal(send);
  uint8_t rc = sendToRecv(kAbove);
  BOOST_CHECK_EQUAL(rc, static_cast<int>(CES_ERROR_HOOK_REJECTED));
  BOOST_CHECK_EQUAL(bal(recv), recvBefore);           // not credited
  BOOST_CHECK_LT(bal(send), sendBefore);              // charged the error fee
  BOOST_CHECK_GT(bal(send), sendBefore - static_cast<int64_t>(kAbove)); // not amount
}

// The gate sees a signed payment one time. A copy of a refused one takes no fee.
BOOST_AUTO_TEST_CASE(ACopyOfARefusedPaymentRunsNoGate) {
  installGate(gateReject());
  CesTransfer req;
  req.originId = send.getPublicKeyAsHash();
  req.serverId = Account::getMapKey(server->_serverKeyPair().getPublicKeyAsHash());
  req.reqNonce = 1;
  req.destKey = recv.getPublicKeyAsHash();
  req.amount = kAbove;
  const minx::Bytes packet = req.toBytes(send);
  const auto deliver = [&] {
    server->incomingMessage(
      minx::SockAddr(boost::asio::ip::address_v6::loopback(), 40000),
      minx::MinxMessage{0, 0, 0, packet});
    server->_drainLogic();
  };
  const int64_t sendBefore = bal(send), recvBefore = bal(recv);
  deliver();
  const int64_t left = bal(send);
  BOOST_CHECK_LT(left, sendBefore);
  BOOST_CHECK_EQUAL(server->_nonceOf(send.getPublicKeyAsHash()), 1u);
  deliver();
  BOOST_CHECK_EQUAL(bal(send), left);
  BOOST_CHECK_EQUAL(bal(recv), recvBefore);
}

// A deposit below the dust floor fires no inbound hook: even a reject gate is
// skipped and the money just lands ("thanks for the money").
BOOST_AUTO_TEST_CASE(DustBelowFloorSkipsInboundHook) {
  installGate(gateReject());
  int64_t before = bal(recv);
  uint8_t rc = sendToRecv(kDust);
  BOOST_CHECK_EQUAL(rc, static_cast<int>(CES_OK));      // gate skipped, not run
  BOOST_CHECK_EQUAL(bal(recv), before + static_cast<int64_t>(kDust));
}

// The gate sees the real transfer amount in its descriptor: a min-amount gate
// (threshold above the dust floor) rejects mid deposits and accepts large ones.
BOOST_AUTO_TEST_CASE(GateReadsAmountFromDescriptor) {
  installGate(gateMinAmount(2'000'000));
  BOOST_CHECK_EQUAL(sendToRecv(1'000'000),
                    static_cast<int>(CES_ERROR_HOOK_REJECTED));
  int64_t before = bal(recv);
  BOOST_CHECK_EQUAL(sendToRecv(5'000'000), static_cast<int>(CES_OK));
  BOOST_CHECK_EQUAL(bal(recv), before + 5'000'000);
}

// The whole system conserves credit across a gate run: the free grant mints
// nothing. Sum over the two funded accounts only moves by the burned fees.
BOOST_AUTO_TEST_CASE(GateRunConservesCredit) {
  installGate(gateAccept());
  int64_t total0 = bal(recv) + bal(send);
  sendToRecv(123'456);
  int64_t total1 = bal(recv) + bal(send);
  // The transfer moved value between the two and burned feeTx; the gate's free
  // grant added nothing. So the total only drops by the burned fee, never rises.
  BOOST_CHECK_LE(total1, total0);
  BOOST_CHECK_GE(total1, total0 - 1'000'000);  // fee is far below this bound
}

// A rejecting gate on a rent-starved / missing trigger fails closed: even if
// the sidecar points at a now-absent asset, the deposit is rejected, never
// silently accepted.
BOOST_AUTO_TEST_CASE(MissingTriggerFailsClosed) {
  minx::Hash key = installGate(gateReject());
  // Overwrite recv's sidecar to point at a key with no asset.
  minx::Hash ghost;
  ghost.fill(0x77);
  AliasData sidecar{};
  std::memcpy(sidecar.data(), ghost.data(), KEY_SIZE);
  uint32_t id = 0;
  // The ghost asset does not exist, so the set-time check must reject this.
  uint8_t arc = setAliasOpContent(*server, recv.getPublicKeyAsHash(),
                                  ALIAS_OP_HOOK_GATE, sidecar, id);
  server->_drainLogic();
  BOOST_CHECK_EQUAL(arc, static_cast<int>(CES_ERROR_HOOK_TARGET));
  (void)key;
}

// Set-time check: a hook sidecar pointing at a mutable asset owned by someone
// else is rejected; immutable or self-owned is accepted (self-owned covered by
// installGate throughout).
BOOST_AUTO_TEST_CASE(SetTimeRejectsForeignMutableTarget) {
  // An asset owned by `send`, mutable.
  minx::Hash foreign;
  foreign.fill(0x33);
  HashPrefix sendPfx = Account::getMapKey(send.getPublicKeyAsHash());
  uint8_t rc = server->_onLogic([&] { return server->createAsset(send.getPublicKeyAsHash(), sendPfx, foreign,
                                   gateAccept(), 2, 0); });
  server->_drainLogic();
  BOOST_REQUIRE_EQUAL(rc, static_cast<int>(CES_OK));

  AliasData sidecar{};
  std::memcpy(sidecar.data(), foreign.data(), KEY_SIZE);
  uint32_t id = 0;
  uint8_t arc = setAliasOpContent(*server, recv.getPublicKeyAsHash(),
                                  ALIAS_OP_HOOK_GATE, sidecar, id);
  server->_drainLogic();
  BOOST_CHECK_EQUAL(arc, static_cast<int>(CES_ERROR_HOOK_TARGET));
}

// The trigger key and the refill ceiling are content. So the editor of a hook can
// name a program of their own, and the account pays its gas (docs/aliases.md,
// section 9).
BOOST_AUTO_TEST_CASE(AnEditorOfAHookSpendsTheGasOfTheAccount) {
  installGate(gateAccept(), ALIAS_OP_HOOK_WATCH);   // it ends at once, with no refill
  const minx::Hash editor = send.getPublicKeyAsHash();
  const HashPrefix editorPfx = Account::getMapKey(editor);
  uint32_t id = 0;
  CES_REQUIRE_OK(server->_onLogic([&] { return server->setAlias(recv.getPublicKeyAsHash(), 0, ALIAS_OFF_EDITOR,
                                  ces::Bytes(editorPfx.begin(), editorPfx.end()), 0, id); }));

  minx::Hash program;
  program.fill(0x63);
  CES_REQUIRE_OK(server->_onLogic([&] { return server->createAsset(
    editor, editorPfx, program,
    burnHook(/*iters=*/2000, /*refillReq=*/10'000'000, /*crash=*/false), /*days=*/2, 0); }));
  ces::Bytes patch(program.begin(), program.end());
  patch.resize(KEY_SIZE + sizeof(uint64_t));
  ces::Buffer::pokeLE<uint64_t>(patch.data() + KEY_SIZE, 20'000'000);
  uint32_t patched = 0;
  CES_REQUIRE_OK(server->_onLogic([&] { return server->setAlias(editor, id, ALIAS_OFF_CONTENT, patch, 0, patched); }));
  server->_drainLogic();

  const int64_t before = bal(recv);
  BOOST_REQUIRE_EQUAL(sendToRecv(kAbove), static_cast<int>(CES_OK));
  BOOST_CHECK_LT(bal(recv), before + static_cast<int64_t>(kAbove) - 100'000);
}

// A WATCH runs after the credit and never blocks delivery: even a trigger that
// aborts leaves the deposit standing (fail-open).
BOOST_AUTO_TEST_CASE(WatchNeverBlocksDelivery) {
  installGate(gateReject(), ALIAS_OP_HOOK_WATCH);
  int64_t before = bal(recv);
  uint8_t rc = sendToRecv(kAbove);
  BOOST_CHECK_EQUAL(rc, static_cast<int>(CES_OK));
  BOOST_CHECK_EQUAL(bal(recv), before + static_cast<int64_t>(kAbove));
}

// SYS_REFILL lets a hook burn past the free grant, funded by the account.
// A burn loop that exceeds the grant only completes with a refill; the account
// pays for the gas consumed past the grant, so it nets less than the deposit.
BOOST_AUTO_TEST_CASE(RefillChargesReceiverForGasPastGrant) {
  installGate(burnHook(/*iters=*/2000, /*refillReq=*/10'000'000, /*crash=*/false),
              ALIAS_OP_HOOK_WATCH, /*ceiling=*/20'000'000);
  int64_t before = bal(recv);
  BOOST_CHECK_EQUAL(sendToRecv(1'000'000), static_cast<int>(CES_OK));
  int64_t after = bal(recv);
  // Deposit landed but the account paid for the refilled gas (the loop burned
  // well past the free grant), and the charge is bounded by the ceiling.
  BOOST_CHECK_LT(after, before + 1'000'000 - 100'000);
  BOOST_CHECK_GE(after, before + 1'000'000 - 20'000'000);
}

// The refill charge survives a crash: a hook that refills, burns, then ABORTS
// still pays for the strand time it used. Otherwise "refill, compute, crash" is
// free compute.
BOOST_AUTO_TEST_CASE(RefillChargeSurvivesCrash) {
  installGate(burnHook(/*iters=*/2000, /*refillReq=*/10'000'000, /*crash=*/true),
              ALIAS_OP_HOOK_WATCH, /*ceiling=*/20'000'000);
  int64_t before = bal(recv);
  BOOST_CHECK_EQUAL(sendToRecv(1'000'000), static_cast<int>(CES_OK));
  int64_t after = bal(recv);
  BOOST_CHECK_LT(after, before + 1'000'000 - 100'000);  // charged despite abort
}

// A hook pays for the gas that it got with SYS_REFILL, also when it gives all the
// credits of its account away before it uses that gas.
BOOST_AUTO_TEST_CASE(RefilledGasCannotBeGivenAway) {
  const uint64_t kRefill = 3'000'000'000;
  VmProgram p;
  Region key = p.allocHash();
  const minx::Hash to = send.getPublicKeyAsHash();
  p.writeBytesToIo(key.cell, to.data(), 32);
  p.sysRefill({Imm(kRefill)});
  p.hostv(SYS_OWNER_TRANSFER, {key, Ref(CESVM_IO_INPUT + 5)});   // does not abort
  p.set(Imm(CESVM_CELL_GPR0), Imm(1'000'000));                   // 1'000'000'000 units of gas
  VmLabel top = p.label();
  p.place(top);
  p.dec(Imm(CESVM_CELL_GPR0));
  p.jt(Ref(CESVM_CELL_GPR0), top);
  p.term();
  installGate(p.buildBootBlock(), ALIAS_OP_HOOK_WATCH, /*ceiling=*/kRefill);
  const int64_t mine = bal(recv), both = bal(recv) + bal(send);
  BOOST_CHECK_EQUAL(sendToRecv(kAbove), static_cast<int>(CES_OK));
  BOOST_CHECK_LT(bal(recv) + bal(send), both - 1'000'000'000);
  BOOST_CHECK_GT(bal(recv), mine - static_cast<int64_t>(kRefill));
}

// With no refill ceiling (0), the same burn loop runs out of the free grant and
// dies, but the account is charged nothing (the free grant is free).
BOOST_AUTO_TEST_CASE(NoCeilingMeansNoChargeEvenIfHookDies) {
  installGate(burnHook(/*iters=*/2000, /*refillReq=*/10'000'000, /*crash=*/false),
              ALIAS_OP_HOOK_WATCH, /*ceiling=*/0);
  int64_t before = bal(recv);
  BOOST_CHECK_EQUAL(sendToRecv(1'000'000), static_cast<int>(CES_OK));
  // Watch dies out of gas (result ignored), but nothing was refilled, so the
  // account nets the full deposit.
  BOOST_CHECK_EQUAL(bal(recv), before + 1'000'000);
}

// Refill is capped by the sidecar ceiling: a small ceiling bounds the charge
// even when the hook requests far more.
BOOST_AUTO_TEST_CASE(RefillCappedByCeiling) {
  const uint64_t ceiling = 500'000;
  installGate(burnHook(/*iters=*/50000, /*refillReq=*/100'000'000, /*crash=*/false),
              ALIAS_OP_HOOK_WATCH, ceiling);
  int64_t before = bal(recv);
  BOOST_CHECK_EQUAL(sendToRecv(1'000'000), static_cast<int>(CES_OK));
  int64_t after = bal(recv);
  // The charge cannot exceed the ceiling, so the account keeps at least
  // (deposit - ceiling).
  BOOST_CHECK_GE(after, before + 1'000'000 - static_cast<int64_t>(ceiling));
}

// The key of a trigger is free when its rent ends. The hook does not run what
// somebody else puts there later.
BOOST_AUTO_TEST_CASE(AHookDoesNotRunNewCodeAtADeadTrigger) {
  const minx::Hash key = installHookOn(recv, gateAccept(), ALIAS_OP_HOOK_WATCH,
                                       /*ceiling=*/20'000'000, 0x5D);
  for (int i = 0; i < 5; ++i) {   // the trigger has 3 days
    server->_runDailyMaintenance();
    server->_drainLogic();
  }
  BOOST_REQUIRE(!server->_adminQueryAsset(key).exists);

  // `send` makes a program that burns gas at the same key.
  const minx::Hash sendKey = send.getPublicKeyAsHash();
  CES_REQUIRE_OK(server->_onLogic([&] { return server->createAsset(sendKey, Account::getMapKey(sendKey), key,
                                     burnHook(2000, 10'000'000, false), 5, 0); }));
  server->_drainLogic();

  const int64_t before = bal(recv);
  BOOST_CHECK_EQUAL(sendToRecv(kAbove), static_cast<int>(CES_OK));
  BOOST_CHECK_EQUAL(bal(recv), before + static_cast<int64_t>(kAbove));
}

// A gate whose trigger died rejects, also when somebody puts a program there.
BOOST_AUTO_TEST_CASE(AGateWithADeadTriggerRejects) {
  const minx::Hash key = installHookOn(recv, gateReject(), ALIAS_OP_HOOK_GATE, 0, 0x5E);
  for (int i = 0; i < 5; ++i) {
    server->_runDailyMaintenance();
    server->_drainLogic();
  }
  BOOST_REQUIRE(!server->_adminQueryAsset(key).exists);
  const minx::Hash sendKey = send.getPublicKeyAsHash();
  CES_REQUIRE_OK(server->_onLogic([&] { return server->createAsset(sendKey, Account::getMapKey(sendKey), key,
                                     gateAccept(), 5, 0); }));
  server->_drainLogic();
  BOOST_CHECK_EQUAL(sendToRecv(kAbove), static_cast<int>(CES_ERROR_HOOK_REJECTED));
}

// An OUTBOUND gate lets an account veto its own sends. A reject gate on the
// sender fails the transfer; the money stays with the sender.
BOOST_AUTO_TEST_CASE(OutboundGateVetoesOwnSend) {
  installHookOn(send, gateReject(), ALIAS_OP_HOOK_GATE, 0, 0x5B);
  int64_t recvBefore = bal(recv);
  int64_t sendBefore = bal(send);
  uint8_t rc = sendBetween(send, recv, 5000);
  BOOST_CHECK_EQUAL(rc, static_cast<int>(CES_ERROR_HOOK_REJECTED));
  BOOST_CHECK_EQUAL(bal(recv), recvBefore);            // not delivered
  BOOST_CHECK_GT(bal(send), sendBefore - 5000);        // kept the amount
}

// One trigger fires on BOTH directions and dispatches on the invocation kind:
// a gate that rejects only XFER_OUT vetoes the account's sends but lets its
// receipts through.
BOOST_AUTO_TEST_CASE(SameTriggerDispatchesOnInvokeKind) {
  // `recv` gets a gate that rejects only outbound.
  installHookOn(recv, gateByKind(INVOKE_HOOK_XFER_OUT), ALIAS_OP_HOOK_GATE,
                0, 0x5C);
  // Inbound to recv (above the dust floor): kind XFER_IN, not rejected.
  int64_t before = bal(recv);
  BOOST_CHECK_EQUAL(sendBetween(send, recv, kAbove), static_cast<int>(CES_OK));
  BOOST_CHECK_EQUAL(bal(recv), before + static_cast<int64_t>(kAbove));
  // Outbound from recv: kind XFER_OUT, rejected -> vetoed (no outbound floor).
  BOOST_CHECK_EQUAL(sendBetween(recv, send, 5000),
                    static_cast<int>(CES_ERROR_HOOK_REJECTED));
}

// Each payment that a bulk transfer made runs the watches that a single transfer
// runs: the receiver's above the dust floor, and the sender's for any amount.
BOOST_AUTO_TEST_CASE(BulkTransferRunsTheWatches) {
  const AssetData burn =
    burnHook(/*iters=*/2000, /*refillReq=*/10'000'000, /*crash=*/false);
  installHookOn(recv, burn, ALIAS_OP_HOOK_WATCH, /*ceiling=*/20'000'000, 0x5A);
  installHookOn(send, burn, ALIAS_OP_HOOK_WATCH, /*ceiling=*/20'000'000, 0x5B);
  const int64_t above = kAbove, dust = kDust;

  // One payment. The gas that each watch takes from its account is in the numbers.
  int64_t recvBefore = bal(recv), sendBefore = bal(send);
  BOOST_REQUIRE_EQUAL(sendToRecv(kAbove), static_cast<int>(CES_OK));
  const int64_t got = bal(recv) - recvBefore, paid = sendBefore - bal(send);
  BOOST_REQUIRE_LT(got, above);
  BOOST_REQUIRE_GT(paid, above + static_cast<int64_t>(BASE_FEE_TRANSACTION));

  // The sender cannot pay the fourth one, so three are made.
  const minx::Hash to = recv.getPublicKeyAsHash();
  const std::vector<BulkTransferItem> items{
    {to, kAbove}, {to, kDust}, {to, kAbove}, {to, 1'000'000'000'000}, {to, kAbove}};
  recvBefore = bal(recv);
  sendBefore = bal(send);
  int64_t left = 0;
  uint8_t made = 0;
  CES_CHECK_RC_EQ(server->_onLogic([&] { return server->bulkTransfer(send.getPublicKeyAsHash(), items, 0, left, made); }),
                  CES_ERROR_INSUFFICIENT_BALANCE);
  server->_drainLogic();
  BOOST_CHECK_EQUAL(static_cast<int>(made), 3);
  BOOST_CHECK_EQUAL(bal(recv) - recvBefore, 2 * got + dust);
  BOOST_CHECK_EQUAL(sendBefore - bal(send), 3 * paid - above + dust +
                                              static_cast<int64_t>(BASE_FEE_QUERY));
}

// Settlement / open-mode transfers are exempt: a reject gate does NOT block an
// Open-mode transfer (how an incoming cross settlement lands). Gating those
// would break vostro/reserve conservation, since the origin already committed.
BOOST_AUTO_TEST_CASE(OpenModeTransferBypassesGate) {
  installGate(gateReject());  // would reject a Safe transfer
  int64_t before = bal(recv);
  int64_t ob = 0;
  uint8_t rc = server->_onLogic([&] { return server->transfer(send.getPublicKeyAsHash(),
                                recv.getPublicKeyAsHash(), 5000,
                                CesServer::TransferMode::Open, 0, 0, ob); });
  server->_drainLogic();
  BOOST_CHECK_EQUAL(rc, static_cast<int>(CES_OK));   // not rejected
  BOOST_CHECK_EQUAL(bal(recv), before + 5000);       // delivered
}

// An open transfer is a local transfer for its sender, so it runs the watch of
// the sender.
BOOST_AUTO_TEST_CASE(OpenTransferFiresTheWatchOfItsSender) {
  // It burns gas (visible as a charge) for an outgoing local transfer only.
  VmProgram w;
  VmLabel top = w.label(), done = w.label();
  w.eq(Ref(CESVM_IO_INVOKE_KIND), Imm(INVOKE_HOOK_XFER_OUT));
  w.jf(Ref(CESVM_CELL_R), done);
  w.sysRefill({Imm(10'000'000)});
  w.set(Imm(CESVM_CELL_GPR0), Imm(2000));
  w.place(top);
  w.dec(Imm(CESVM_CELL_GPR0));
  w.jt(Ref(CESVM_CELL_GPR0), top);
  w.place(done);
  w.term();
  installHookOn(send, w.buildBootBlock(), ALIAS_OP_HOOK_WATCH,
                /*ceiling=*/20'000'000, 0x5F);

  CesOpenTransfer req;
  req.originId = send.getPublicKeyAsHash();
  req.serverId = Account::getMapKey(server->_serverKeyPair().getPublicKeyAsHash());
  req.reqNonce = server->_nonceOf(req.originId) + 1;
  req.destKey = recv.getPublicKeyAsHash();
  req.amount = kAbove;
  const int64_t mine = bal(send), theirs = bal(recv);
  server->incomingMessage(
    minx::SockAddr(boost::asio::ip::address_v6::loopback(), 40000),
    minx::MinxMessage{0, 0, 0, req.toBytes(send)});
  server->_drainLogic();

  BOOST_CHECK_EQUAL(bal(recv), theirs + static_cast<int64_t>(kAbove));
  const int64_t left = mine - static_cast<int64_t>(kAbove + BASE_FEE_TRANSACTION);
  BOOST_CHECK_LT(bal(send), left - 100'000);      // the gas of the watch
  BOOST_CHECK_GE(bal(send), left - 20'000'000);   // within its ceiling
}

// XFER_VM: a program's SYS_TRANSFER to a hooked account fires the dest's WATCH
// (deferred, after the program run commits). Observed via a refilling watch
// that charges the receiver. Program transfers cannot be gated, only watched.
BOOST_AUTO_TEST_CASE(ProgramTransferFiresWatch) {
  // recv has a WATCH that refills + burns gas (so a fire is visible as a charge).
  installGate(burnHook(/*iters=*/500, /*refillReq=*/5'000'000, /*crash=*/false),
              ALIAS_OP_HOOK_WATCH, /*ceiling=*/10'000'000);

  // A program owned by `send` that transfers 1,000,000 to the dest in input[0].
  minx::Hash progId;
  progId.fill(0x6A);
  HashPrefix sendPfx = Account::getMapKey(send.getPublicKeyAsHash());
  VmProgram pgm;
  Region destReg = pgm.allocHash();
  pgm.copyFromInput(destReg, 0);
  pgm.sysTransfer({destReg, Imm(1'000'000)});
  pgm.term();
  BOOST_REQUIRE_EQUAL(
      server->_onLogic([&] { return server->createAsset(send.getPublicKeyAsHash(), sendPfx, progId,
                          pgm.buildBootBlock(), /*days=*/2, 0); }),
      static_cast<int>(CES_OK));
  server->_drainLogic();

  int64_t before = bal(recv);
  ces::Bytes input(recv.getPublicKeyAsHash().begin(),
                   recv.getPublicKeyAsHash().end());
  bool ok = server->_executeScheduledRunSync(
      sendPfx, progId, 1'000'000'000, std::numeric_limits<uint64_t>::max(),
      input);
  server->_drainLogic();
  BOOST_REQUIRE(ok);

  int64_t after = bal(recv);
  BOOST_CHECK_GT(after, before);              // received the program transfer
  BOOST_CHECK_LT(after, before + 1'000'000);  // XFER_VM watch fired and charged
}

// ces.transfer of a Lua program runs the watches that a transfer of a person runs.
BOOST_AUTO_TEST_CASE(ATransferOfALuaProgramRunsTheWatches) {
  const AssetData burn =
    burnHook(/*iters=*/2000, /*refillReq=*/10'000'000, /*crash=*/false);
  installHookOn(recv, burn, ALIAS_OP_HOOK_WATCH, /*ceiling=*/20'000'000, 0x5A);
  installHookOn(send, burn, ALIAS_OP_HOOK_WATCH, /*ceiling=*/20'000'000, 0x5B);

  // A person pays. The gas that each watch takes from its account is in the numbers.
  int64_t recvBefore = bal(recv), sendBefore = bal(send);
  BOOST_REQUIRE_EQUAL(sendToRecv(kAbove), static_cast<int>(CES_OK));
  const int64_t got = bal(recv) - recvBefore, paid = sendBefore - bal(send);
  BOOST_REQUIRE_LT(got, static_cast<int64_t>(kAbove));
  BOOST_REQUIRE_GT(paid, static_cast<int64_t>(kAbove + BASE_FEE_TRANSACTION));

  // The same payment as a program makes it.
  recvBefore = bal(recv);
  sendBefore = bal(send);
  std::promise<uint8_t> done;
  server->_l2Transfer(send.getPublicKeyAsHash(), recv.getPublicKeyAsHash(), kAbove,
                      [&](uint8_t rc, int64_t) { done.set_value(rc); },
                      server->_taskIOExecutor());
  const uint8_t rc = done.get_future().get();
  server->_drainLogic();
  CES_CHECK_OK(rc);
  BOOST_CHECK_EQUAL(bal(recv) - recvBefore, got);
  BOOST_CHECK_EQUAL(sendBefore - bal(send), paid);
}

// The run of a program pays the free gas of each watch that it starts. An alias
// that is no watch costs nothing.
BOOST_AUTO_TEST_CASE(ProgramPaysTheGrantOfTheWatchesItStarts) {
  const HashPrefix sendPfx = Account::getMapKey(send.getPublicKeyAsHash());
  minx::Hash progId;
  progId.fill(0x6B);
  VmProgram pgm;
  Region dest = pgm.allocHash();
  pgm.copyFromInput(dest, 0);
  for (int i = 0; i < 10; ++i) pgm.sysTransfer({dest, Imm(kAbove)});
  pgm.term();
  BOOST_REQUIRE_EQUAL(
      server->_onLogic([&] { return server->createAsset(send.getPublicKeyAsHash(), sendPfx, progId,
                          pgm.buildBootBlock(), /*days=*/2, 0); }),
      static_cast<int>(CES_OK));
  server->_drainLogic();

  const minx::Hash to = recv.getPublicKeyAsHash();
  auto costOfRun = [&] {
    const int64_t before = bal(send);
    BOOST_REQUIRE(server->_executeScheduledRunSync(
        sendPfx, progId, 1'000'000'000, std::numeric_limits<uint64_t>::max(),
        ces::Bytes(to.begin(), to.end())));
    server->_drainLogic();
    return before - bal(send) - 10 * static_cast<int64_t>(kAbove);
  };
  const int64_t plain = costOfRun();
  installGate(gateAccept(), ALIAS_OP_HOOK_GATE);
  BOOST_CHECK_EQUAL(costOfRun(), plain);
  installHookOn(recv, gateAccept(), ALIAS_OP_HOOK_WATCH, 0, 0x5B);   // it ends at once
  BOOST_CHECK_EQUAL(costOfRun() - plain, 10 * 36'000);   // the grant at the full price
}

// The watch of `recv` sends each payment back to the account that the event names:
// the caller for SYS_TRANSFER, the owner of the program for SYS_OWNER_TRANSFER. So
// the payer has the amount again, and the run costs only its gas.
BOOST_AUTO_TEST_CASE(AProgramPaymentNamesTheAccountThatPaid) {
  VmProgram back;
  back.sysRefill({Imm(100'000)});
  back.sysOwnerTransfer({Imm(CESVM_IO_INPUT), Ref(CESVM_IO_INPUT + 4)});
  back.term();
  installGate(back.buildBootBlock(), ALIAS_OP_HOOK_WATCH, /*ceiling=*/100'000);

  KeyPair runner;
  const minx::Hash runnerKey = runner.getPublicKeyAsHash();
  const minx::Hash owner = send.getPublicKeyAsHash(), to = recv.getPublicKeyAsHash();
  server->_brr(runnerKey, 10'000'000'000);
  server->_drainLogic();

  // `runner` runs a program of `send`, which pays the key in its input.
  const auto payWith = [&](uint64_t syscall, size_t keyBytes, uint8_t progByte) {
    VmProgram p;
    Region dest = p.allocHash();
    p.copyFromInput(dest, 0);
    p.hostxv(syscall, {dest, Imm(kAbove)});
    p.term();
    minx::Hash prog;
    prog.fill(progByte);
    CES_REQUIRE_OK(server->_onLogic([&] { return server->createAsset(owner, Account::getMapKey(owner), prog,
                                       p.buildBootBlock(), /*days=*/2, 0); }));
    const int64_t ownerHad = bal(send), runnerHad = bal(runner);
    BOOST_REQUIRE(server->_executeScheduledRunSync(
      Account::getMapKey(runnerKey), prog, /*budget=*/1'000'000, /*allowance=*/kAbove,
      ces::Bytes(to.begin(), to.begin() + keyBytes)));
    BOOST_CHECK_EQUAL(bal(send), ownerHad);
    BOOST_CHECK_LT(bal(runner), runnerHad);
    BOOST_CHECK_GT(bal(runner), runnerHad - static_cast<int64_t>(kAbove));
  };
  payWith(SYS_TRANSFER, 32, 0x6C);
  payWith(SYS_OWNER_TRANSFER, 32, 0x6D);
  // SYS_READ_ASSET gives only 8 bytes of the owner. A payment to them runs the watch.
  payWith(SYS_TRANSFER, 8, 0x6E);
}

// Only a signed request moves the nonce of an account. The gas of a hook and the
// budget of a scheduled run do not, so a request that is on its way stays good.
BOOST_AUTO_TEST_CASE(HookGasAndScheduledRunKeepTheNonce) {
  const auto nonce = [&](const KeyPair& k) {
    return server->_adminQueryAccount(k.getPublicKeyAsHash()).nonce;
  };
  installGate(burnHook(/*iters=*/2000, /*refillReq=*/10'000'000, /*crash=*/false),
              ALIAS_OP_HOOK_WATCH, /*ceiling=*/20'000'000);
  const uint32_t recvNonce = nonce(recv);
  const int64_t before = bal(recv);
  BOOST_REQUIRE_EQUAL(sendToRecv(kAbove), static_cast<int>(CES_OK));
  BOOST_REQUIRE_LT(bal(recv), before + static_cast<int64_t>(kAbove));   // the hook paid
  BOOST_CHECK_EQUAL(nonce(recv), recvNonce);

  minx::Hash progId;
  progId.fill(0x6B);
  const HashPrefix sendPfx = Account::getMapKey(send.getPublicKeyAsHash());
  BOOST_REQUIRE_EQUAL(server->_onLogic([&] { return server->createAsset(send.getPublicKeyAsHash(), sendPfx, progId,
                                          gateAccept(), /*days=*/2, 0); }),
                      static_cast<int>(CES_OK));
  server->_drainLogic();
  const uint32_t sendNonce = nonce(send);
  BOOST_REQUIRE(server->_executeScheduledRunSync(
    sendPfx, progId, 1'000'000, std::numeric_limits<uint64_t>::max(), {}));
  BOOST_CHECK_EQUAL(nonce(send), sendNonce);
}

// Code of a stranger in a hook has the refill ceiling and nothing else: it cannot
// give away an asset of the account that installed it.
BOOST_AUTO_TEST_CASE(ForeignHookCannotGiveAwayAssets) {
  const minx::Hash recvKey = recv.getPublicKeyAsHash(), sendKey = send.getPublicKeyAsHash();
  const HashPrefix recvPfx = Account::getMapKey(recvKey), sendPfx = Account::getMapKey(sendKey);
  minx::Hash mine;
  mine.fill(0x61);
  BOOST_REQUIRE_EQUAL(server->_onLogic([&] { return server->createAsset(recvKey, recvPfx, mine, AssetData{}, 5, 0); }),
                      static_cast<int>(CES_OK));

  // The immutable program of `send`: it gives `mine` to `send`.
  VmProgram p;
  Region key = p.allocHash();
  Region to = p.allocHashPrefix();
  p.sysRefill({Imm(1'000'000)});
  p.writeBytesToIo(key.cell, mine.data(), 32);
  p.writeBytesToIo(to.cell, sendPfx.data(), 8);
  p.sysGiveAsset({key, to});
  p.term();
  minx::Hash trigger;
  trigger.fill(0x62);
  BOOST_REQUIRE_EQUAL(
    server->_onLogic([&] { return server->createAsset(sendKey, sendPfx, trigger, p.buildBootBlock(),
                        assetBalance(5, false, false, /*immutable=*/true), 0); }),
    static_cast<int>(CES_OK));
  server->_drainLogic();

  AliasData sidecar{};
  std::memcpy(sidecar.data(), trigger.data(), KEY_SIZE);
  ces::Buffer::pokeLE<uint64_t>(sidecar.data() + 32, 2'000'000);
  uint32_t id = 0;
  BOOST_REQUIRE_EQUAL(setAliasOpContent(*server, recvKey, ALIAS_OP_HOOK_WATCH, sidecar, id),
                      static_cast<int>(CES_OK));
  server->_drainLogic();

  BOOST_REQUIRE_EQUAL(sendToRecv(kAbove), static_cast<int>(CES_OK));
  BOOST_CHECK(server->_adminQueryAsset(mine).owner == recvPfx);
}

// The loader of a bundle needs more gas than a hook gets for free, so a bundle
// cannot be a gate. Its body here is a program that accepts all.
BOOST_AUTO_TEST_CASE(ABundleIsNoHook) {
  const CesBundle b = bundleProgram(ces::Bytes(211, OP_NOP));
  const minx::Hash rk = recv.getPublicKeyAsHash();
  const HashPrefix pfx = Account::getMapKey(rk);
  for (size_t i = 0; i < b.chunks.size(); ++i)
    CES_REQUIRE_OK(server->createAsset(rk, pfx, b.chunkKeys[i], b.chunks[i], /*days=*/2, 0));
  for (size_t i = 0; i < b.tables.size(); ++i)
    CES_REQUIRE_OK(server->createAsset(rk, pfx, b.tableKeys[i], b.tables[i], /*days=*/2, 0));
  installGate(b.boot);
  CES_CHECK_RC_EQ(sendToRecv(kAbove), CES_ERROR_HOOK_REJECTED);
}

BOOST_AUTO_TEST_SUITE_END()

// ---------------------------------------------------------------------------
// Settlement hooks (SETTLE_IN / SETTLE_OUT): cross-transfer history. Two peered
// in-process servers; both watch-only.
// ---------------------------------------------------------------------------
namespace {

CesConfig makeSettleConfig(const fs::path& dir, const minx::Hash& priv) {
  CesConfig cfg;
  cfg.dataDir = dir;
  cfg.serverPrivKey = priv;
  cfg.minAcc = 100;
  cfg.maxAcc = 10000;
  cfg.minDiff = 1;
  cfg.spendSlotSize = 10;
  cfg.taskThreads = 2;
  cfg.flushValue = std::numeric_limits<uint64_t>::max();
  cfg.feeAccount = 0;
  cfg.feeTx = 0;
  cfg.feeQuery = 0;
  cfg.feeAsset = 0;
  return cfg;
}

int64_t balOf(CesServer* s, const KeyPair& k) {
  return s->_balanceOf(k.getPublicKeyAsHash());
}

void installWatchOn(CesServer* s, KeyPair& who, const AssetData& code,
                    uint64_t ceiling, uint8_t keyByte) {
  minx::Hash tk;
  tk.fill(keyByte);
  HashPrefix pfx = Account::getMapKey(who.getPublicKeyAsHash());
  BOOST_REQUIRE_EQUAL(
      s->createAsset(who.getPublicKeyAsHash(), pfx, tk, code, 2, 0),
      static_cast<int>(CES_OK));
  s->_drainLogic();
  AliasData sc{};
  std::memcpy(sc.data(), tk.data(), KEY_SIZE);
  ces::Buffer::pokeLE<uint64_t>(sc.data() + 32, ceiling);
  uint32_t id = 0;
  BOOST_REQUIRE_EQUAL(
      setAliasOpContent(*s, who.getPublicKeyAsHash(), ALIAS_OP_HOOK_WATCH, sc,
                        id),
      static_cast<int>(CES_OK));
  s->_drainLogic();
}

} // namespace

BOOST_AUTO_TEST_SUITE(AccountHookSettleTests)

BOOST_AUTO_TEST_CASE(SettlementHooksRecordCrossTransfers) {
  blog::init();
  blog::set_level(blog::fatal);
  fs::path dirA = makeUniqueTempDir("ces_settle_a");
  fs::path dirB = makeUniqueTempDir("ces_settle_b");
  minx::Hash privA;
  privA.fill(0xA1);
  minx::Hash privB;
  privB.fill(0xB1);
  KeyPair kpA(privA), kpB(privB), alice, bob;

  auto srvA = std::make_unique<CesServer>(makeSettleConfig(dirA, privA));
  uint16_t portA = srvA->start(0);
  BOOST_REQUIRE_GT(portA, 0);
  auto srvB = std::make_unique<CesServer>(makeSettleConfig(dirB, privB));
  uint16_t portB = srvB->start(0);
  BOOST_REQUIRE_GT(portB, 0);
  std::string addrA = "127.0.0.1:" + std::to_string(portA);
  std::string addrB = "127.0.0.1:" + std::to_string(portB);

  srvA->_brr(alice.getPublicKeyAsHash(), 200'000'000);
  srvB->_brr(kpA.getPublicKeyAsHash(), 200'000'000);   // A's reserve on B
  srvB->_brr(bob.getPublicKeyAsHash(), 200'000'000);
  srvA->_drainLogic();
  srvB->_drainLogic();

  // Bidirectional peering (real settlement peers are mutual; SETTLE_IN's
  // isConnected discriminator needs A in B's peer table).
  srvA->_markPeerReachable(kpB.getPublicKeyAsHash(), addrB);
  srvB->_markPeerReachable(kpA.getPublicKeyAsHash(), addrA);

  installWatchOn(srvA.get(), alice,
                 burnHook(2000, 10'000'000, false), 20'000'000, 0x71);
  installWatchOn(srvB.get(), bob,
                 burnHook(2000, 10'000'000, false), 20'000'000, 0x72);

  int64_t aliceBefore = balOf(srvA.get(), alice);
  int64_t bobBefore = balOf(srvB.get(), bob);

  {
    boost::asio::ip::udp::endpoint ep(
        boost::asio::ip::address_v6::loopback(), portA);
    CesClient cli(ep, false);
    cli.setKey(alice);
    cli.start(0);
    BOOST_REQUIRE(cli.connect());
    int64_t nb = 0;
    BOOST_REQUIRE_EQUAL(
        cli.crossTransfer(bob.getPublicKeyAsHash(), 5'000'000, addrB, nb),
        static_cast<int>(CES_OK));
    cli.disconnect();
    cli.stop();
  }
  srvA->_drainLogic();

  // SETTLE_OUT fires synchronously in crossTransfer: with feeTx=0, any charge
  // beyond the 5000 sent is Alice's watch refilling.
  int64_t aliceAfter = balOf(srvA.get(), alice);
  BOOST_CHECK_LT(aliceAfter, aliceBefore - 5'000'000);

  // Settlement lands on B and Bob's SETTLE_IN watch charges him.
  BOOST_REQUIRE(waitUntilSettled(std::array{srvA.get(), srvB.get()}));
  srvB->_drainLogic();
  int64_t bobAfter = balOf(srvB.get(), bob);
  BOOST_CHECK_GT(bobAfter, bobBefore);               // net positive: +5M - charge
  BOOST_CHECK_LT(bobAfter, bobBefore + 5'000'000);   // SETTLE_IN watch charged

  srvA->stop();
  srvB->stop();
  boost::system::error_code ec;
  fs::remove_all(dirA, ec);
  fs::remove_all(dirB, ec);
}

BOOST_AUTO_TEST_SUITE_END()
