// ===========================================================================
// HyleSolo end to end: the K,V service over a real blockchain, carried by CES.
// ===========================================================================
//
// A real CesServer runs the shipped /s/hylesolo.lua extension in a real cesluajitd,
// which hosts a real hyle chain. The test is an ordinary user: it binds /ces/lua/1,
// ATTACHes to the instance, and speaks the extension's line protocol.
//
// The test SIGNS ITS OWN OPS: it encodes a hyle EntryOp offline, hands the bytes over,
// and the program relays them without reading them and without ever holding the key.
// That is the whole service:
//
//   publish  K,V      entry put on a name nobody owns yet
//   update   K,V->V2  entry put by the owner
//   give     K,V      entry give
//   delete   K,V      entry del
//   fund     K,V      transfer whose destination is the entry
//
// plus rent, the permissionless cull, and sudo (which is what the faucet is).
//
// Only built with --hyle: without it there is no ces.hyle to drive.

#ifdef CES_HYLE

#include "test_ext_common.h"
#include "test_lua_conn_common.h"
#include "test_compute_wait.h"   // waitUntil

#include <hyle/core/crypto.h>
#include <hyle/services/ops.h>
#include <hyle/services/schema.h>

#include <boost/test/unit_test.hpp>

#include <unistd.h>

#include <cctype>
#include <cstring>
#include <fstream>
#include <future>
#include <iterator>
#include <memory>
#include <string>
#include <vector>

using ces::exttest::ExtNode;
using ces::exttest::startExtNode;
using ces::exttest::stopExt;
using ces::kTestWaitLimit;
using ces::waitUntil;

namespace {

const char* kChain = "hyletest";

std::string hexOf(const uint8_t* p, std::size_t n) {
  static const char* d = "0123456789abcdef";
  std::string s;
  s.reserve(n * 2);
  for (std::size_t i = 0; i < n; i++) {
    s.push_back(d[p[i] >> 4]);
    s.push_back(d[p[i] & 15]);
  }
  return s;
}
std::string hexOf(const hyle::wire::Bytes& b) { return hexOf(b.data(), b.size()); }
std::string hexOf(const hyle::PubKey& k) { return hexOf(k.data(), k.size()); }
std::string hexOf(const std::string& s) {
  return hexOf(reinterpret_cast<const uint8_t*>(s.data()), s.size());
}

hyle::wire::View sv(const std::string& s) {
  return hyle::wire::View(reinterpret_cast<const uint8_t*>(s.data()), s.size());
}

// The invariant the whole design rests on: a CES ed25519 identity IS a hyle identity.
// Both derive the public half from the same 32-byte secret with the same primitive, so
// one key addresses two ledgers and a payment on one can authorize a mint on the other
// with nothing to look up.
hyle::KeyPair hyleKeyOf(const ces::KeyPair& k) {
  const minx::Hash priv = k.getPrivateKey();
  hyle::PrivKey s{};
  std::memcpy(s.data(), priv.data(), 32);
  return hyle::KeyPair::from_secret(s);
}

hyle::wire::Bytes acctDest(const hyle::PubKey& pk) {
  hyle::wire::Bytes b;
  b.push_back(hyle::services::ACCOUNT_PREFIX);
  b.insert(b.end(), pk.begin(), pk.end());
  return b;
}
hyle::wire::Bytes entryDest(const std::string& name) {
  hyle::wire::Bytes b;
  b.push_back(hyle::services::ENTRY_PREFIX);
  b.insert(b.end(), name.begin(), name.end());
  return b;
}

// Encode an op the way a real client does: offline, signed with its own key, opaque to
// everything between here and the chain.
std::string encEntry(const hyle::services::EntryOp& op) {
  hyle::services::Decoded d;
  d.entries.push_back(op);
  return hexOf(hyle::services::encode_ops(d));
}
std::string encTransfer(const hyle::services::TransferOp& op) {
  hyle::services::Decoded d;
  d.transfers.push_back(op);
  return hexOf(hyle::services::encode_ops(d));
}

std::string confFor(uint64_t rentRate, int paceMs) {
  std::ostringstream s;
  s << "chain_id = " << kChain << "\n"
    << "block_pace_ms = " << paceMs << "\n"
    << "autostart = 1\n"
    << "alloc = 1000000000\n"
    << "fee_transfer = 10\n"
    << "fee_entry = 10\n"
    << "rent_rate = " << rentRate << "\n"
    << "rip_bounty = 10\n";
  return s.str();
}

struct HyleFixture {
  ExtNode node;
  ces::KeyPair userKey;  // binds the CES channel AND owns the hyle account: same 32 bytes
  hyle::KeyPair user;
  hyle::KeyPair validator;  // the node key, the key of the program; the only key that may mint
  uint64_t pid = 0;
  std::string chain;  // its name has the time of its start
  std::unique_ptr<PlexLuaPeer> peer;
  std::unique_ptr<PlexLineReader> lines;

  explicit HyleFixture(uint64_t rentRate = 0, int paceMs = 5, const std::string& extraConf = "",
                       const std::string& prelude = "")
      : user(hyleKeyOf(userKey)) {
    const std::string bin = ces::e2e::findBinary("cesluajitd");
    startExtNode(node, 0, bin, "hylesolo", confFor(rentRate, paceMs) + extraConf,
                 /*computePorts=*/0, /*mainPort=*/0, prelude);
    node.server->_brr(userKey.getPublicKeyAsHash(), 10'000'000'000);
    node.server->_drainLogic();

    pid = ces::waitProgramListening(*node.server, "/s/hylesolo.lua");
    BOOST_REQUIRE_MESSAGE(pid != 0, "hylesolo extension never launched");

    peer = std::make_unique<PlexLuaPeer>();
    BOOST_REQUIRE(peer->start() != 0);
    ces::BindDigest bindDigest{};
    BOOST_REQUIRE(peer->bind(node.rpcPort, userKey, bindDigest));
    auto r = peer->attach(userKey, bindDigest, pid);
    CES_REQUIRE_RC_EQ(r.status, CES_OK);
    lines = std::make_unique<PlexLineReader>(*peer);

    // Only the validator can mint; the fixture uses its key to fund test accounts. `nodekey` has
    // its test in CeshClientDrivesTheChain.
    hyle::PrivKey vsec{};
    BOOST_REQUIRE(node.server->fileHandler()->readProgramPrivkey("/s/hylesolo.lua", vsec));
    validator = hyle::KeyPair::from_secret(vsec);

    waitForChain();
  }

  // The chain autostarts. A refused genesis is the likely reason it did not, and the
  // program reports it, so surface that rather than time out on a bare "no chain".
  void waitForChain() {
    std::string last;
    const bool up = waitUntil([&] {
      last = cmd("height");
      return last.rfind("ok ", 0) == 0 && std::stoull(last.substr(3)) >= 1;
    });
    BOOST_REQUIRE_MESSAGE(up, "chain never produced a block: " + last);
    chain = field(cmd("info"), "chain");
  }

  ~HyleFixture() {
    if (peer) peer->stop();
    stopExt(node);
  }

  std::string cmd(const std::string& line) {
    const std::string out = line + "\n";
    const ces::Bytes b(out.begin(), out.end());
    BOOST_REQUIRE(peerWrite(*peer, b));
    return lines->nextLine(std::chrono::seconds(10));
  }

  static std::string field(const std::string& line, const std::string& key) {
    const std::string k = " " + key + "=";
    const auto p = line.find(k);
    if (p == std::string::npos) return "";
    const auto start = p + k.size();
    const auto end = line.find(' ', start);
    return line.substr(start, end == std::string::npos ? std::string::npos : end - start);
  }
  static uint64_t numField(const std::string& line, const std::string& key) {
    const std::string v = field(line, key);
    return v.empty() ? 0 : std::stoull(v);
  }

  uint64_t seqOf(const hyle::PubKey& pk) {
    return numField(cmd("account " + hexOf(pk)), "sequence");
  }
  uint64_t balOf(const hyle::PubKey& pk) {
    return numField(cmd("account " + hexOf(pk)), "balance");
  }

  // What the chain says about a tx when its block is there: "1" applied, "0" rejected.
  std::string verdict(const std::string& txid) {
    std::string t;
    const bool settled = waitUntil([&] {
      t = cmd("txr " + txid);
      return t.rfind("ok ", 0) == 0;
    });
    return settled ? field(t, "applied") : "";
  }

  // Submit signed op bytes and block until the chain says what happened to them.
  bool submitApplied(const std::string& hexOps) {
    const std::string r = cmd("submit " + hexOps);
    return r.rfind("ok ", 0) == 0 && verdict(r.substr(3)) == "1";
  }

  // Mint to the user, signed by the node/validator key: a sudo propose whose act is an unsigned
  // transfer from the mint sentinel. On a one-validator chain the propose is its own quorum.
  bool faucet(uint64_t amount) { return mintTo(user.pub, amount); }

  bool mintTo(const hyle::PubKey& to, uint64_t amount) {
    hyle::services::Decoded inner;
    hyle::services::TransferOp t;
    t.from = hyle::services::MINT_SENTINEL;
    t.to = acctDest(to);
    t.amount = amount;
    inner.transfers.push_back(t);
    const hyle::wire::Bytes ib = hyle::services::encode_ops(inner);
    hyle::services::Decoded d;
    d.sudos.push_back(hyle::services::make_sudo_propose(
        validator, seqOf(validator.pub), hyle::wire::View(ib.data(), ib.size()), sv(chain)));
    return submitApplied(hexOf(hyle::services::encode_ops(d)));
  }
};

}  // namespace

BOOST_AUTO_TEST_SUITE(HyleSoloTests)

// One key, two ledgers. If CES ever mints program or user keys as secp256k1, this is the
// assertion that fails loudly instead of silently addressing a different account.
BOOST_AUTO_TEST_CASE(ACesIdentityIsAHyleIdentity) {
  ces::KeyPair k;
  const hyle::KeyPair h = hyleKeyOf(k);
  const minx::Hash cesPub = k.getPublicKeyAsHash();
  BOOST_TEST(hexOf(h.pub) == hexOf(cesPub.data(), cesPub.size()));
}

BOOST_AUTO_TEST_CASE(TheChainRunsAndReportsItself) {
  HyleFixture f;
  const std::string i = f.cmd("info");
  BOOST_REQUIRE(i.rfind("ok ", 0) == 0);
  BOOST_TEST(HyleFixture::field(i, "chain").rfind(std::string(kChain) + "-", 0) == 0u);
  BOOST_TEST(HyleFixture::numField(i, "height") >= 1u);
  BOOST_TEST(HyleFixture::numField(i, "validators") == 1u);
  BOOST_TEST(HyleFixture::numField(i, "quorum") == 1u);  // one validator IS a supermajority
  BOOST_TEST(HyleFixture::field(i, "self") == f.cmd("self").substr(3));

  const std::string c = f.cmd("config");
  BOOST_REQUIRE(c.rfind("ok ", 0) == 0);
  BOOST_TEST(HyleFixture::numField(c, "fee_entry") == 10u);
  BOOST_TEST(HyleFixture::numField(c, "rip_bounty") == 10u);
}

// Sudo, exercised through the faucet: the program proposes a mint on its own chain, and on
// a one-validator chain its own vote is the supermajority. It mints to conn.pubkey -- the
// key CES authenticated at bind -- which is also, byte for byte, the caller's hyle account.
BOOST_AUTO_TEST_CASE(FaucetSudoMintsToTheBoundCaller) {
  HyleFixture f;
  BOOST_TEST(f.balOf(f.user.pub) == 0u);
  BOOST_TEST(HyleFixture::numField(f.cmd("info"), "sudo_minted") == 0u);

  BOOST_REQUIRE(f.faucet(10000));
  BOOST_TEST(f.balOf(f.user.pub) == 10000u);
  const std::string i2 = f.cmd("info");
  BOOST_TEST(HyleFixture::numField(i2, "sudo_minted") == 10000u);
  BOOST_TEST(HyleFixture::numField(i2, "sudo_pending") == 0u);  // executed, nothing left open

  BOOST_TEST(f.cmd("faucet 999999999").rfind("err", 0) == 0);  // capped
}

// The shipped extension sells hyle for CES: a client pays through the compute CALL
// verb and its hyle account is credited the amount, 1:1, from the validator balance.
BOOST_AUTO_TEST_CASE(PaidCallBuysHyleFromTheExtension) {
  HyleFixture f;
  BOOST_TEST(f.balOf(f.user.pub) == 0u);

  const uint64_t buy = 1234;
  ces::Bytes reply;
  CesComputeClient cc;
  cc.setServerPubkey(f.node.server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(cc.connect("localhost", f.node.rpcPort, f.userKey));
  const ces::Bytes memo{'b', 'u', 'y'};
  const uint8_t rc = cc.call(f.pid, buy, memo, reply);
  cc.disconnect();

  // The call returns the tx id of the sale.
  CES_REQUIRE_RC_EQ(rc, CES_OK);
  BOOST_TEST(std::string(reply.begin(), reply.end()).rfind("ok ", 0) == 0u);

  // The sale is in a block when the reply comes.
  BOOST_TEST(f.balOf(f.user.pub) == buy);
}

// Each buyer pays, so each one gets the hyle, also when a sale waits for its block.
BOOST_AUTO_TEST_CASE(EachSaleInOneBlockTimeIsDelivered) {
  HyleFixture f(/*rentRate=*/0, /*paceMs=*/20);
  std::vector<std::unique_ptr<CesComputeClient>> clients;
  for (int i = 0; i < 3; i++) {
    clients.push_back(std::make_unique<CesComputeClient>());
    clients.back()->setServerPubkey(f.node.server->_serverKeyPair().getPublicKeyAsHash());
    CES_REQUIRE_OK(clients.back()->connect("localhost", f.node.rpcPort, f.userKey));
  }
  // The three calls come at the same moment, so they share a block time.
  std::vector<std::future<std::string>> sales;
  for (auto& cc : clients)
    sales.push_back(std::async(std::launch::async, [&f, &cc] {
      ces::Bytes reply;
      const uint8_t rc = cc->call(f.pid, 1000, ces::Bytes{'b', 'u', 'y'}, reply);
      return rc == CES_OK ? std::string(reply.begin(), reply.end())
                          : "rc " + std::to_string(rc);
    }));
  for (auto& s : sales) {
    const std::string text = s.get();
    BOOST_TEST(text.rfind("ok ", 0) == 0u, text);
  }
  BOOST_TEST(f.balOf(f.user.pub) == 3000u);
}

// A refund that cannot be made does not end the chain.
BOOST_AUTO_TEST_CASE(ARefundThatFailsLeavesTheChainUp) {
  // No transfer works, the tries come quickly, and `height` says when the program gave up.
  HyleFixture f(0, 5, "", R"lua(
do
  local sleep, log, height = ces.sleep, ces.log, ces.hyle.height
  local gaveUp = false
  ces.transfer = function() return nil, 1 end
  ces.sleep = function(ms) return sleep(ms / 100) end
  ces.log = function(...)
    log(...)
    if (select(-1, ...)):find("could not give back", 1, true) then gaveUp = true end
  end
  ces.hyle.height = function() return gaveUp and -1 or height() end
end
)lua");
  // The validator has 1000000000, so 2000000010 of this must go back.
  CesComputeClient cc;
  cc.setServerPubkey(f.node.server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(cc.connect("localhost", f.node.rpcPort, f.userKey));
  ces::Bytes reply;
  CES_REQUIRE_RC_EQ(cc.call(f.pid, 3'000'000'000, ces::Bytes{'b', 'u', 'y'}, reply), CES_OK);
  cc.disconnect();

  BOOST_TEST(waitUntil([&] { return f.cmd("height") == "ok -1"; }));
  BOOST_TEST(f.cmd("info").rfind("ok ", 0) == 0u);
}

// The validator has 1000000000. A buyer of more gets what is there, and the rest comes back.
BOOST_AUTO_TEST_CASE(ASaleOverTheStockGivesTheRestBack) {
  HyleFixture f;
  const minx::Hash key = f.userKey.getPublicKeyAsHash();
  auto call = [&](uint64_t raw) {
    CesComputeClient cc;
    cc.setServerPubkey(f.node.server->_serverKeyPair().getPublicKeyAsHash());
    CES_REQUIRE_OK(cc.connect("localhost", f.node.rpcPort, f.userKey));
    ces::Bytes reply;
    CES_REQUIRE_RC_EQ(cc.call(f.pid, raw, ces::Bytes{'b', 'u', 'y'}, reply), CES_OK);
    cc.disconnect();
    return std::string(reply.begin(), reply.end());
  };
  BOOST_TEST(call(3'000'000'000).rfind("ok ", 0) == 0u);
  BOOST_TEST(waitUntil([&] { return f.balOf(f.user.pub) == 999'999'990u; }));
  // The user had 10000000000. 2000000010 of the 3000000000 come back.
  BOOST_TEST(waitUntil([&] {
    return ces::exttest::balanceOnLedger(f.node.server.get(), key) > 8'900'000'000; }));

  BOOST_TEST(call(1'000'000'000) == "err sold_out");
  BOOST_TEST(waitUntil([&] {
    return ces::exttest::balanceOnLedger(f.node.server.get(), key) > 8'800'000'000; }));
}

// The service: an outside signer publishes K,V. The program relays bytes it cannot read
// and could not have signed.
BOOST_AUTO_TEST_CASE(SignerPublishesAndUpdatesAKeyValue) {
  HyleFixture f;
  BOOST_REQUIRE(f.faucet(10000));

  BOOST_REQUIRE(f.submitApplied(encEntry(hyle::services::make_entry_put(
      f.user, sv("greeting"), f.seqOf(f.user.pub), /*fund=*/500, sv("hello"), sv(f.chain)))));

  std::string e = f.cmd("entry greeting");
  BOOST_REQUIRE(e.rfind("ok ", 0) == 0);
  BOOST_TEST(HyleFixture::field(e, "owner") == hexOf(f.user.pub));
  BOOST_TEST(HyleFixture::field(e, "payload") == hexOf(std::string("hello")));
  BOOST_TEST(HyleFixture::numField(e, "balance") == 500u);

  // update: same name, same owner, new value
  BOOST_REQUIRE(f.submitApplied(encEntry(hyle::services::make_entry_put(
      f.user, sv("greeting"), f.seqOf(f.user.pub), 0, sv("goodbye"), sv(f.chain)))));

  e = f.cmd("entry greeting");
  BOOST_TEST(HyleFixture::field(e, "payload") == hexOf(std::string("goodbye")));
  BOOST_TEST(HyleFixture::field(e, "owner") == hexOf(f.user.pub));
}

BOOST_AUTO_TEST_CASE(AStrangerCannotOverwriteYourKey) {
  HyleFixture f;
  BOOST_REQUIRE(f.faucet(10000));

  BOOST_REQUIRE(f.submitApplied(encEntry(hyle::services::make_entry_put(
      f.user, sv("mine"), f.seqOf(f.user.pub), 0, sv("v1"), sv(f.chain)))));

  // A second, funded identity tries to take the name. It is admitted (well-formed and
  // paid for) but the owner gate rejects it at apply.
  ces::KeyPair otherCes;
  const hyle::KeyPair other = hyleKeyOf(otherCes);
  BOOST_REQUIRE(f.submitApplied(encTransfer(hyle::services::make_transfer(
      f.user, hyle::wire::View(acctDest(other.pub)), 5000, f.seqOf(f.user.pub), sv(f.chain)))));

  const std::string r = f.cmd("submit " + encEntry(hyle::services::make_entry_put(
      other, sv("mine"), f.seqOf(other.pub), 0, sv("stolen"), sv(f.chain))));
  BOOST_REQUIRE(r.rfind("ok ", 0) == 0);
  BOOST_TEST(f.verdict(r.substr(3)) == "0");

  const std::string e = f.cmd("entry mine");
  BOOST_TEST(HyleFixture::field(e, "owner") == hexOf(f.user.pub));
  BOOST_TEST(HyleFixture::field(e, "payload") == hexOf(std::string("v1")));
}

BOOST_AUTO_TEST_CASE(OwnershipIsGivenAwayAndTheNewOwnerDeletes) {
  HyleFixture f;
  BOOST_REQUIRE(f.faucet(10000));

  ces::KeyPair heirCes;
  const hyle::KeyPair heir = hyleKeyOf(heirCes);

  BOOST_REQUIRE(f.submitApplied(encEntry(hyle::services::make_entry_put(
      f.user, sv("estate"), f.seqOf(f.user.pub), /*fund=*/700, sv("deed"), sv(f.chain)))));

  BOOST_REQUIRE(f.submitApplied(encEntry(hyle::services::make_entry_give(
      f.user, sv("estate"), f.seqOf(f.user.pub), heir.pub, sv(f.chain)))));
  BOOST_TEST(HyleFixture::field(f.cmd("entry estate"), "owner") == hexOf(heir.pub));

  // the heir needs credit of its own to pay the entry fee
  BOOST_REQUIRE(f.submitApplied(encTransfer(hyle::services::make_transfer(
      f.user, hyle::wire::View(acctDest(heir.pub)), 100, f.seqOf(f.user.pub), sv(f.chain)))));

  // delete refunds the entry's remaining balance to whoever owns it now
  const uint64_t before = f.balOf(heir.pub);
  BOOST_REQUIRE(f.submitApplied(encEntry(hyle::services::make_entry_del(
      heir, sv("estate"), f.seqOf(heir.pub), sv(f.chain)))));

  BOOST_TEST(f.cmd("entry estate") == "err not_found");
  BOOST_TEST(f.balOf(heir.pub) == before + 700u - 10u);  // refund, less fee_entry
}

// Funding a mapping is a transfer whose destination is the entry itself, so anyone can
// keep someone else's K,V alive without owning it.
BOOST_AUTO_TEST_CASE(AnyoneCanFundSomeoneElsesKey) {
  HyleFixture f;
  BOOST_REQUIRE(f.faucet(10000));

  BOOST_REQUIRE(f.submitApplied(encEntry(hyle::services::make_entry_put(
      f.user, sv("shared"), f.seqOf(f.user.pub), /*fund=*/100, sv("data"), sv(f.chain)))));
  BOOST_TEST(HyleFixture::numField(f.cmd("entry shared"), "balance") == 100u);

  ces::KeyPair patronCes;
  const hyle::KeyPair patron = hyleKeyOf(patronCes);
  BOOST_REQUIRE(f.submitApplied(encTransfer(hyle::services::make_transfer(
      f.user, hyle::wire::View(acctDest(patron.pub)), 5000, f.seqOf(f.user.pub), sv(f.chain)))));

  BOOST_REQUIRE(f.submitApplied(encTransfer(hyle::services::make_transfer(
      patron, hyle::wire::View(entryDest("shared")), 400, f.seqOf(patron.pub), sv(f.chain)))));

  const std::string e = f.cmd("entry shared");
  BOOST_TEST(HyleFixture::numField(e, "balance") == 500u);
  BOOST_TEST(HyleFixture::field(e, "owner") == hexOf(f.user.pub));  // funding buys no control
}

// With rent on, a starved entry can be reaped by anyone, and not before.
BOOST_AUTO_TEST_CASE(RentStarvesAKeyAndAnyoneMayReapIt) {
  HyleFixture f(/*rentRate=*/1);
  BOOST_REQUIRE(f.faucet(50000));

  // footprint = 1 + name + 64 + payload = 72 bytes, so the fund pays for 277 seconds
  BOOST_REQUIRE(f.submitApplied(encEntry(hyle::services::make_entry_put(
      f.user, sv("doomed"), f.seqOf(f.user.pub), /*fund=*/20000, sv("x"), sv(f.chain)))));
  BOOST_TEST(f.cmd("entry doomed").rfind("ok ", 0) == 0);

  // a rip needs no signature, no sequence and no funds: the culler can be a stranger
  ces::KeyPair cullerCes;
  const hyle::KeyPair culler = hyleKeyOf(cullerCes);

  const std::string rip = encEntry(hyle::services::make_entry_rip(sv("doomed"), culler.pub));
  BOOST_TEST(f.cmd("submit " + rip) == "err bad shape");  // the entry has its rent
  BOOST_REQUIRE(ces::skipChainClock(*f.node.server, f.pid, 300));
  BOOST_REQUIRE(f.submitApplied(rip));
  BOOST_TEST(f.cmd("entry doomed") == "err not_found");
  BOOST_TEST(f.balOf(culler.pub) == 10u);  // rip_bounty, paid to a key that never signed
}

BOOST_AUTO_TEST_CASE(AnUnfundedSignerIsRejected) {
  HyleFixture f;
  ces::KeyPair brokeCes;
  const hyle::KeyPair broke = hyleKeyOf(brokeCes);
  const std::string r = f.cmd("submit " + encEntry(hyle::services::make_entry_put(
      broke, sv("nope"), 0, 0, sv("v"), sv(f.chain))));
  BOOST_TEST(r.rfind("err", 0) == 0);
  BOOST_TEST(f.cmd("entry nope") == "err not_found");
}

BOOST_AUTO_TEST_CASE(GarbageIsRejectedNotCrashed) {
  HyleFixture f;
  BOOST_TEST(f.cmd("submit zzzz") == "err bad_hex");
  BOOST_TEST(f.cmd("submit deadbeef").rfind("err", 0) == 0);
  BOOST_TEST(f.cmd("nonsense") == "err unknown_command");
  BOOST_TEST(f.cmd("account 00") == "err bad_pubkey");
  BOOST_TEST(f.cmd("entry never-existed") == "err not_found");
  BOOST_TEST(f.cmd("info").rfind("ok ", 0) == 0);  // still alive
}

// ---------------------------------------------------------------------------
// The rest of the binding: the surface a program uses when it acts on its OWN behalf
// (ces.hyle.op.*) and when it governs (ces.hyle.sudo.*, vote_*). The tests above go
// through hylesolo, which deliberately exposes none of that to the network -- a service
// that let a caller seize funds would not be a service. So this drives it from inside:
// a privileged /s/ program that exercises the surface, checks itself, and reports.
// ---------------------------------------------------------------------------

namespace {

// Before and after a program that checks itself: ok() takes a result, and a dial gets them all.
const char* kCheckHead = R"LUA(
local out = {}
local function ok(name, cond, detail)
  out[#out + 1] = (cond and "PASS " or "FAIL ") .. name ..
                  (detail ~= nil and (" [" .. tostring(detail) .. "]") or "")
end
)LUA";
const char* kCheckTail = R"LUA(
out[#out + 1] = "DONE"

ces.conn.set_listener{
  on_open = function(c) c:write(table.concat(out, "\n") .. "\n") end,
}
ces.run()
)LUA";

const char* kOpsProgram = R"LUA(
local function tick(n)
  for _ = 1, (n or 2) do ces.hyle.solo.tick() end
end

-- The identity invariant, from the program's own side: its CES account key and the chain
-- validator key it derives are the same 32 bytes.
ok("self is program_pubkey", ces.hyle.self() == ces.program_pubkey())

local started, err = ces.hyle.solo.start{
  chain_id = "opstest", alloc = 1000000, fee_transfer = 10, fee_entry = 10,
  rent_rate = 0, rip_bounty = 10,
}
ok("start", started == true, err)
tick(2)

ok("height", ces.hyle.height() >= 1)
ok("chain_id", ces.hyle.chain_id() == "opstest")
ok("running", ces.hyle.running() == true)
ok("quorum is 1", ces.hyle.sudo.quorum() == 1)
ok("config", ces.hyle.config().fee_entry == 10 and ces.hyle.config().rent_rate == 0)

local me = ces.hyle.self()
local vs = ces.hyle.validators()
ok("one validator, me", #vs == 1 and vs[1] == me)
ok("genesis alloc", ces.hyle.account(me).balance == 1000000)

-- Acting as itself: publish, update, fund, give, delete.
local ids, e = ces.hyle.submit(ces.hyle.op.entry_put{ name = "prog", payload = "v1", fund = 500 })
ok("op.entry_put", ids ~= nil, e)
tick(2)
local ent = ces.hyle.entry("prog")
ok("published", ent ~= nil and ent.owner == me and ent.payload == "v1" and ent.balance == 500)
if ids then
  local r = ces.hyle.tx_result(ids[1])
  ok("tx_result", r ~= nil and r.applied == true and r.height >= 1)
end

ok("op.entry_put update", ces.hyle.submit(ces.hyle.op.entry_put{ name = "prog", payload = "v2" }) ~= nil)
tick(2)
ok("updated", ces.hyle.entry("prog").payload == "v2")

ok("op.fund", ces.hyle.submit(ces.hyle.op.fund{ name = "prog", amount = 250 }) ~= nil)
tick(2)
ok("funded", ces.hyle.entry("prog").balance == 750, ces.hyle.entry("prog").balance)

local stranger = ces.random_bytes(32)
ok("op.entry_give", ces.hyle.submit(ces.hyle.op.entry_give{ name = "prog", to = stranger }) ~= nil)
tick(2)
ok("given away", ces.hyle.entry("prog").owner == stranger)

ok("op.entry_put tmp", ces.hyle.submit(ces.hyle.op.entry_put{ name = "tmp", payload = "x" }) ~= nil)
tick(2)
ok("op.entry_del", ces.hyle.submit(ces.hyle.op.entry_del{ name = "tmp" }) ~= nil)
tick(2)
ok("deleted", ces.hyle.entry("tmp") == nil)

-- Sudo. On this one-validator chain the program is the whole quorum, so a propose executes
-- in the next block. Vote accumulation across a larger set is covered by hyle's SudoTests
-- (a chain that needs a second approver cannot be a single running node). sudo.submit is
-- propose; the program ticks to commit it.
ok("nothing pending", ces.hyle.sudo.pending(me) == nil)
ok("sudo.mint", ces.hyle.sudo.submit(ces.hyle.sudo.op.mint{ to = stranger, amount = 4242 }) == true)
tick(2)
ok("minted", ces.hyle.account(stranger).balance == 4242, ces.hyle.account(stranger).balance)
ok("sudo_minted", ces.hyle.info().sudo_minted == 4242)
ok("executed, not left pending", ces.hyle.sudo.pending(me) == nil)

ok("sudo.seize",
   ces.hyle.sudo.submit(ces.hyle.sudo.op.seize{ from = stranger, to = me, amount = 242 }) == true)
tick(2)
ok("seized", ces.hyle.account(stranger).balance == 4000, ces.hyle.account(stranger).balance)
ok("seizing mints nothing", ces.hyle.info().sudo_minted == 4242)

-- Sudo can force an entry onto a key that never signed anything.
local ghost = ces.random_bytes(32)
ok("sudo.entry_put",
   ces.hyle.sudo.submit(ces.hyle.sudo.op.entry_put{ name = "forced", owner = ghost,
                                                    payload = "p", fund = 99 }) == true)
tick(2)
local fe = ces.hyle.entry("forced")
ok("forced onto a stranger", fe ~= nil and fe.owner == ghost and fe.balance == 99)

ok("sudo.entry_give",
   ces.hyle.sudo.submit(ces.hyle.sudo.op.entry_give{ name = "forced", to = stranger }) == true)
tick(2)
ok("forced give", ces.hyle.entry("forced").owner == stranger)

ok("sudo.entry_del", ces.hyle.sudo.submit(ces.hyle.sudo.op.entry_del{ name = "forced" }) == true)
tick(2)
ok("forced delete", ces.hyle.entry("forced") == nil)

-- Sudo refuses to strand an entry on the sentinel, and refuses proof-of-work as governance.
ok("sudo refuses the sentinel as owner",
   ces.hyle.sudo.submit(ces.hyle.sudo.op.entry_put{ name = "orphan", payload = "x" }) == nil)

-- The vote lane exists and is callable. It is NOT exercised further here on purpose:
-- admitting a validator that does not exist raises the quorum to 2 on a chain with one
-- node, and the chain stops producing. Done last for that reason.
ok("vote_add", ces.hyle.vote_add(ces.random_bytes(32)) == true)
)LUA";

// Run a program that checks itself, on a server of its own.
void runChecks(const std::string& program) {
  ExtNode n;
  const std::string bin = ces::e2e::findBinary("cesluajitd");
  startExtNode(n, 1, bin, "", "");  // plain node; we deploy our own /s/ program

  const ces::KeyPair& srv = n.server->_serverKeyPair();
  ces::KeyPair user;
  n.server->_brr(user.getPublicKeyAsHash(), 10'000'000'000);
  n.server->_drainLogic();

  // /s/ is operator-only: the server's own key is the one that may write there.
  const std::string path = "/s/hyleops.lua";
  const std::string src = kCheckHead + program + kCheckTail;
  {
    CesFileClient fc;
    fc.setServerPubkey(srv.getPublicKeyAsHash());
    CES_REQUIRE_OK(fc.connect("localhost", n.rpcPort, srv));
    uint64_t bal = 0, cost = 0;
    CES_REQUIRE_OK(fc.create(path, src.size(), 0, 100'000'000ULL, bal, cost));
    const ces::Bytes content(src.begin(), src.end());
    CES_REQUIRE_OK(fc.write(path, 0, content, bal));
    fc.disconnect();
  }

  uint64_t pid = 0;
  {
    CesComputeClient cc;
    cc.setServerPubkey(srv.getPublicKeyAsHash());
    CES_REQUIRE_OK(cc.connect("localhost", n.rpcPort, srv));
    uint64_t startedAt = 0;
    CES_REQUIRE_OK(cc.launch(path, pid, startedAt));
    cc.disconnect();
  }
  BOOST_REQUIRE(pid > 0);

  // The program runs its whole script before it opens the accept gate.
  BOOST_REQUIRE_MESSAGE(ces::waitInstanceListening(*n.server, pid), "the program never listened");
  PlexLuaPeer peer;
  BOOST_REQUIRE(peer.start() != 0);
  ces::BindDigest bindDigest{};
  BOOST_REQUIRE(peer.bind(n.rpcPort, user, bindDigest));
  CES_REQUIRE_RC_EQ(peer.attach(user, bindDigest, pid).status, CES_OK);

  PlexLineReader lines(peer);
  std::vector<std::string> report;
  for (int i = 0; i < 200; i++) {
    const std::string line = lines.nextLine(std::chrono::seconds(10));
    if (line.empty() || line == "DONE") break;
    report.push_back(line);
  }
  peer.stop();

  BOOST_REQUIRE_MESSAGE(!report.empty(), "the program reported nothing");
  for (const std::string& line : report)
    BOOST_TEST(line.rfind("PASS ", 0) == 0, line);
  BOOST_TEST_MESSAGE("binding surface checks: " << report.size());

  stopExt(n);
}

}  // namespace

BOOST_AUTO_TEST_CASE(TheProgramFacingSurfaceOfTheBinding) {
  runChecks(kOpsProgram);
}

// A hyle-hosting program that sells credits for CES: it autofills its validator
// balance, then on_l2call transfers the paid value to the caller with a max
// transfer and replies with the caller's new hyle balance.
const char* kBuyProgram = R"LUA(
ces.hyle.solo.start{
  chain_id = "buy", alloc = 0,
  credit_autofill_ceiling = 1000000, refill_rate = 100000,
  fee_transfer = 1, fee_entry = 1, rent_rate = 0,
}
ces.hyle.solo.tick()   -- the first block fills the validator, before any call runs
-- Timed block production (the dev net's cadence); handlers never force a tick.
ces.every(5, function() ces.hyle.solo.tick() end)
function on_l2call(memo, ctx)
  if memo == "q" then                       -- value-0 balance query for the caller
    local a = ces.hyle.account(ctx.payer)
    return tostring(a and a.balance or 0)
  end
  -- Submit the sale to the mempool and return; never wait on consensus.
  local ids = ces.hyle.submit(ces.hyle.op.transfer{ to = ctx.payer, amount = ctx.value, max = true })
  return ids and "ok" or "err"
end
ces.run()
)LUA";

// The paid CES -> hyle exchange end to end: a client pays CES through the compute
// CALL verb, the program sells it hyle from its autofilled balance, and the buyer's
// hyle account is credited the amount paid (1:1).
BOOST_AUTO_TEST_CASE(PayCesReceiveHyle) {
  ExtNode n;
  const std::string bin = ces::e2e::findBinary("cesluajitd");
  startExtNode(n, 1, bin, "", "");
  const ces::KeyPair& srv = n.server->_serverKeyPair();
  ces::KeyPair user;
  n.server->_brr(user.getPublicKeyAsHash(), 10'000'000'000);
  n.server->_drainLogic();

  const std::string path = "/s/buy.lua";
  const std::string src = kBuyProgram;
  {
    CesFileClient fc;
    fc.setServerPubkey(srv.getPublicKeyAsHash());
    CES_REQUIRE_OK(fc.connect("localhost", n.rpcPort, srv));
    uint64_t bal = 0, cost = 0;
    CES_REQUIRE_OK(fc.create(path, src.size(), 0, 100'000'000ULL, bal, cost));
    const ces::Bytes content(src.begin(), src.end());
    CES_REQUIRE_OK(fc.write(path, 0, content, bal));
    fc.disconnect();
  }
  uint64_t pid = 0;
  {
    CesComputeClient cc;
    cc.setServerPubkey(srv.getPublicKeyAsHash());
    CES_REQUIRE_OK(cc.connect("localhost", n.rpcPort, srv));
    uint64_t startedAt = 0;
    CES_REQUIRE_OK(cc.launch(path, pid, startedAt));
    cc.disconnect();
  }
  BOOST_REQUIRE(pid > 0);

  const uint64_t buy = 1000;
  CesComputeClient cc;
  cc.setServerPubkey(srv.getPublicKeyAsHash());
  CES_REQUIRE_OK(cc.connect("localhost", n.rpcPort, user));

  // Pay: the sale is submitted to the mempool, the call returns at once.
  ces::Bytes reply;
  CES_REQUIRE_RC_EQ(cc.call(pid, buy, ces::Bytes{'b', 'u', 'y'}, reply), CES_OK);
  BOOST_TEST(std::string(reply.begin(), reply.end()) == "ok");

  // Poll the buyer's hyle balance (a value-0 query call) until the credit lands.
  const bool credited = waitUntil([&] {
    ces::Bytes q;
    return cc.call(pid, 0, ces::Bytes{'q'}, q) == CES_OK &&
           std::string(q.begin(), q.end()) == std::to_string(buy);
  });
  cc.disconnect();
  BOOST_TEST(credited);

  stopExt(n);
}

// The client side, end to end: the real cesh binary's `hyle` verbs against a live hylesolo
// chain. Proves the shell builds + signs ops with hyle_services, speaks the line protocol over
// /ces/lua/1, and that a CES ed25519 identity owns the hyle entry it publishes. cesh links
// hyle_services; the CES client engine (ceslib) does not.
BOOST_FIXTURE_TEST_CASE(CeshClientDrivesTheChain, HyleFixture) {
  namespace e2e = ces::e2e;
  const std::string cesh = e2e::findCeshBinary();
  const std::string wallet = "00" + hexOf(userKey.getPrivateKey().data(), 32);
  const std::string userHex = hexOf(user.pub);
  const std::string srvKey = hexOf(node.server->_serverKeyPair().getPublicKeyAsHash());
  auto conn = [&](const std::string& w, bool q = false) {
    return "CESH_WALLET=\"" + w + "\" " + cesh + (q ? " -q" : "") + " -l fatal --server localhost:" +
           std::to_string(node.mainPort) + " --rpc-port " + std::to_string(node.rpcPort) +
           " --server-key " + srvKey + " hyle ";
  };
  const std::string base = conn(wallet);
  // `list` enumerates instances; every other verb names one by pid on the command line.
  const std::string ph = base + std::to_string(pid) + " ";
  // account / entry pretty-print in human mode; -q gives the raw k=v line to parse.
  const std::string phq = conn(wallet, true) + std::to_string(pid) + " ";

  // Enumerate: list shows the instance and its pid.
  e2e::assertContains(e2e::runExpect(base + "list").out, "pid=" + std::to_string(pid), "list");
  // With no --rpc-port, hyle takes the port that the server announces.
  {
    const std::string plain = "CESH_WALLET=\"" + wallet + "\" " + cesh + " -l fatal --server localhost:" +
                              std::to_string(node.mainPort) + " hyle ";
    e2e::assertContains(e2e::runExpect(plain + "list").out, "pid=" + std::to_string(pid), "list");
    e2e::assertContains(e2e::runExpect(plain + std::to_string(pid) + " info").out, "ok chain=", "info");
  }

  // Reads relay through untouched.
  e2e::assertContains(e2e::runExpect(ph + "info").out, "ok chain=", "info");
  e2e::assertContains(e2e::runExpect(ph + "self").out, "ok ", "self");
  e2e::assertContains(e2e::runExpect(ph + "height").out, "ok ", "height");
  e2e::assertContains(e2e::runExpect(ph + "config").out, "fee_transfer=", "config");
  e2e::assertContains(e2e::runExpect(ph + "config").out, "member_cap=", "config exposes consensus params");
  e2e::assertContains(e2e::runExpect(phq + "account " + userHex).out, "exists=", "account");

  // Money exists only through the validator. The node operator = the extension owner = the
  // server key; it reads the validator private key via the owner-gated `nodekey`, loads it into
  // cesh, and mints as the validator. A non-owner cannot read the node key.
  const ces::KeyPair& srvKp = node.server->_serverKeyPair();
  const std::string srvDec = (srvKp.getAlgorithm() == ces::KeyAlgo::SECP256K1) ? "01" : "00";
  const std::string srvWallet = srvDec + hexOf(srvKp.getPrivateKey().data(), 32);
  e2e::assertContains(e2e::runShell(ph + "nodekey").out, "not_owner", "nodekey is owner-gated");
  const std::string nk = e2e::runExpect(conn(srvWallet) + std::to_string(pid) + " nodekey").out;
  std::string vpriv;
  if (const auto p = nk.find("ok "); p != std::string::npos)
    for (char ch : nk.substr(p + 3)) {
      if (std::isxdigit(static_cast<unsigned char>(ch))) vpriv.push_back(ch);
      else break;
    }
  BOOST_REQUIRE_MESSAGE(vpriv.size() == 64u, "owner reads a 32-byte node key: " + nk);
  const ces::KeyPair vkey(vpriv, ces::KeyAlgo::ED25519);
  node.server->_brr(vkey.getPublicKeyAsHash(), 10'000'000'000);  // fund the operator's channel
  node.server->_drainLogic();
  const std::string opPh = conn("00" + vpriv) + std::to_string(pid) + " ";

  // The operator mints to the user account; the recipient is any key.
  e2e::assertContains(e2e::runExpect(opPh + "mint " + userHex + " 10000000 --wait").out, "applied",
                      "the validator mints");
  e2e::assertContains(e2e::runExpect(phq + "account " + userHex).out, "balance=10000000",
                      "mint credited the recipient");

  // cesh signs for no chain but the one that the person names, and says which one it was.
  const auto other = e2e::runShell(ph + "put greeting hello --chain hylenet");
  BOOST_CHECK_NE(other.exitCode, 0);
  e2e::assertContains(other.out, "Nothing was signed", "a chain with another name");
  e2e::assertContains(e2e::runExpect(ph + "put greeting hello --wait").out, " on chain ",
                      "the name of the chain");

  // Sudo, general form: the operator proposes an arbitrary inner act via --in. Here the act is a
  // mint to a fresh key; on a one-validator chain the propose is its own quorum and executes, so
  // the raw propose path and the specialized `mint` verb converge on the same effect.
  {
    const hyle::KeyPair pro = hyleKeyOf(ces::KeyPair::generate());
    hyle::services::Decoded inner;
    hyle::services::TransferOp t;
    t.from = hyle::services::MINT_SENTINEL;
    t.to = acctDest(pro.pub);
    t.amount = 777;
    inner.transfers.push_back(t);
    const std::string innerHex = hexOf(hyle::services::encode_ops(inner));
    e2e::assertContains(e2e::runExpect(opPh + "propose --in hex:" + innerHex + " --wait").out,
                        "applied", "a general sudo propose executes");
    e2e::assertContains(e2e::runExpect(phq + "account " + hexOf(pro.pub)).out, "balance=777",
                        "the proposed mint credited the recipient");
  }

  // Sudo seize: the operator moves real credit out of an account it does not own. Fund a victim
  // first, then seize part of it to the user; the mint sentinel is not involved, so the money
  // must already exist.
  {
    const hyle::KeyPair vic = hyleKeyOf(ces::KeyPair::generate());
    const std::string vicHex = hexOf(vic.pub);
    e2e::assertContains(e2e::runExpect(opPh + "mint " + vicHex + " 5000 --wait").out, "applied",
                        "fund the victim");
    e2e::assertContains(e2e::runExpect(opPh + "seize " + vicHex + " " + userHex + " 2000 --wait").out,
                        "applied", "seize");
    e2e::assertContains(e2e::runExpect(phq + "account " + vicHex).out, "balance=3000",
                        "seize removed the victim's funds");
  }

  // Sudo approve: on a one-validator chain a propose already reached quorum, so an approve finds no
  // open proposal. The shell must still build a well-formed Approve the chain admits and processes;
  // multi-validator vote accumulation is covered by hyle's own SudoTests.
  {
    hyle::services::Decoded inner;
    hyle::services::TransferOp t;
    t.from = hyle::services::MINT_SENTINEL;
    t.to = acctDest(user.pub);
    t.amount = 1;
    inner.transfers.push_back(t);
    const std::string innerHex = hexOf(hyle::services::encode_ops(inner));
    e2e::assertContains(
        e2e::runShell(opPh + "approve " + hexOf(validator.pub) + " --in hex:" + innerHex + " --wait")
            .out,
        "tx ", "approve builds and submits a valid sudo op");
  }

  // Publish a key with value "hello" (68656c6c6f), owned by the CES identity.
  const auto putR = e2e::runExpect(ph + "put greeting hello --fund 500 --wait");
  e2e::assertContains(putR.out, "applied", "put");
  {
    const auto r = e2e::runExpect(phq + "entry greeting");
    e2e::assertContains(r.out, "payload=68656c6c6f", "entry shows the value as hex");
    e2e::assertContains(r.out, "owner=" + userHex, "owner is the CES identity");
  }
  // get returns the value as raw bytes (no chrome), the content view of an entry.
  BOOST_TEST(e2e::runExpect(ph + "get greeting").out == "hello", "get emits the raw value");

  // A tx id names the applied transaction; txr reads its result back.
  std::string txid;
  if (const auto p = putR.out.find("tx "); p != std::string::npos)
    for (char ch : putR.out.substr(p + 3)) {
      if (std::isxdigit(static_cast<unsigned char>(ch))) txid.push_back(ch);
      else break;
    }
  BOOST_TEST(txid.size() == 64u, "put reports a 32-byte tx id");
  if (txid.size() == 64u)
    e2e::assertContains(e2e::runExpect(ph + "txr " + txid).out, "applied=1", "txr");

  // Owner updates the value to "goodbye" (676f6f64627965).
  e2e::assertContains(e2e::runExpect(ph + "put greeting goodbye --wait").out, "applied", "update");
  BOOST_TEST(e2e::runExpect(ph + "get greeting").out == "goodbye", "get sees the update");

  // Value from hex, read back through the record and through get --out.
  e2e::assertContains(e2e::runExpect(ph + "put hx --in hex:deadbeef --wait").out, "applied",
                      "put hex value");
  e2e::assertContains(e2e::runExpect(phq + "entry hx").out, "payload=deadbeef", "hex stored");

  // Binary name (contains a NUL): hex-encoded on the wire both ways, so it round-trips.
  e2e::assertContains(e2e::runExpect(ph + "put hex:00ff41 --in text:binname --wait").out, "applied",
                      "put a binary-named entry");
  BOOST_TEST(e2e::runExpect(ph + "get hex:00ff41").out == "binname", "binary name reads back");
  // A transfer names an entry as put and get do, so it funds that entry.
  e2e::assertContains(e2e::runExpect(ph + "transfer e:hex:00ff41 700 --wait").out, "applied",
                      "fund a binary-named entry");
  e2e::assertContains(e2e::runExpect(phq + "entry hex:00ff41").out, "balance=700",
                      "the credits are in the entry");

  // Binary value: put every byte 0x00..0xff from a file, read it back to a file, compare.
  {
    const std::string blobPath = "/tmp/ceshyle-blob-" + std::to_string(::getpid());
    const std::string outPath = "/tmp/ceshyle-out-" + std::to_string(::getpid());
    std::string blob;
    for (int b = 0; b < 256; b++) blob.push_back(static_cast<char>(b));
    std::ofstream(blobPath, std::ios::binary).write(blob.data(), blob.size());

    e2e::assertContains(
        e2e::runExpect(ph + "put blob --in file:" + blobPath + " --fund 500 --wait").out,
        "applied", "put binary value from a file");
    e2e::runExpect(ph + "get blob --out " + outPath);
    std::ifstream in(outPath, std::ios::binary);
    const std::string got((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    BOOST_TEST(got == blob, "binary value round-trips through --in file: and get --out");
    ::unlink(blobPath.c_str());
    ::unlink(outPath.c_str());
  }

  // Raw submit: relay an op the client encoded and signed itself, opaque to cesh (carrier path).
  {
    hyle::services::Decoded d;
    d.entries.push_back(hyle::services::make_entry_put(
        user, sv("raw"), seqOf(user.pub), /*fund=*/500, sv("viaraw"), sv(chain)));
    const std::string opsHex = hexOf(hyle::services::encode_ops(d));
    e2e::assertContains(e2e::runExpect(ph + "submit --in hex:" + opsHex + " --wait").out,
                        "applied", "raw submit of a client-signed op");
    BOOST_TEST(e2e::runExpect(ph + "get raw").out == "viaraw", "raw-submitted value is readable");
  }

  // Transfer credit to a fresh account, which the transfer creates.
  const std::string dstHex = hexOf(hyleKeyOf(ces::KeyPair::generate()).pub);
  e2e::assertContains(e2e::runExpect(ph + "transfer " + dstHex + " 1000 --wait").out, "applied",
                      "transfer");
  e2e::assertContains(e2e::runExpect(phq + "account " + dstHex).out, "balance=1000",
                      "transfer credited the destination");

  // Give ownership of a key away; the record's owner changes.
  e2e::assertContains(e2e::runExpect(ph + "give greeting " + dstHex + " --wait").out, "applied",
                      "give");
  e2e::assertContains(e2e::runExpect(phq + "entry greeting").out, "owner=" + dstHex,
                      "ownership transferred");

  // Delete a key the caller still owns; the entry is then gone.
  e2e::assertContains(e2e::runExpect(ph + "del hx --wait").out, "applied", "del");
  e2e::assertContains(e2e::runShell(ph + "entry hx").out, "not_found", "entry gone after delete");

  // Error paths.
  e2e::assertContains(e2e::runShell(base + "info").out, "instance pid", "a verb without a pid");
  e2e::assertContains(e2e::runShell(ph + "put novalue").out, "needs a value", "put without a value");
  // A word too much is not dropped in silence: nothing is published.
  {
    const auto r = e2e::runShell(ph + "put motto hello world --wait");
    BOOST_TEST(r.exitCode == 1);
    e2e::assertContains(r.out, "at most 2 operand", "a value with spaces and no quotes");
    e2e::assertContains(e2e::runShell(ph + "entry motto").out, "not_found", "nothing is there");
  }
  // A value in brackets goes out as the person typed it, also when its number is another
  // word of the command.
  for (const std::string value : {"[10, 20,30]", "[500]"}) {
    e2e::assertContains(
      e2e::runExpect(ph + "put scores '" + value + "' --fund 500 --wait").out, "applied", value);
    BOOST_TEST(e2e::runExpect(ph + "get scores").out == value);
  }
  e2e::assertContains(e2e::runShell(ph + "entry nonesuch").out, "not_found", "read a missing key");
  // An amount is digits only. Text after the first digits does not make a smaller amount.
  const std::string balanceBefore = e2e::runExpect(phq + "account " + dstHex).out;
  for (const std::string amount : {"1e3", "1_000", "1,000"}) {
    e2e::assertContains(e2e::runShell(ph + "transfer " + dstHex + " " + amount + " --wait").out,
                        "decimal digits", amount);
  }
  BOOST_TEST(e2e::runExpect(phq + "account " + dstHex).out == balanceBefore);
  const std::string secpWallet =
      "01" + hexOf(ces::KeyPair::generate(ces::KeyAlgo::SECP256K1).getPrivateKey().data(), 32);
  e2e::assertContains(e2e::runShell(conn(secpWallet) + std::to_string(pid) + " put k v").out,
                      "ed25519", "a secp256k1 key cannot act as a hyle identity");
  // Minting is validator-only: a funded non-validator's sudo is admitted but rejected at apply.
  const std::string refused = e2e::runShell(ph + "mint " + userHex + " 100 --wait").out;
  e2e::assertContains(refused, "rejected", "a non-validator mint is refused by the chain");
  e2e::assertContains(refused, "Error: not a validator", "the chain says why");
}

// The permissionless cull, driven by the shell's `rip` verb: a rent-starved entry is reaped by a
// caller who signs nothing on the chain (a rip carries no signature) and collects the bounty. Rent
// only bites with rent_rate > 0, so this stands up its own high-rent chain.
BOOST_AUTO_TEST_CASE(CeshRipsAStarvedEntry) {
  namespace e2e = ces::e2e;
  HyleFixture f(/*rentRate=*/1);
  const std::string cesh = e2e::findCeshBinary();
  const std::string wallet = "00" + hexOf(f.userKey.getPrivateKey().data(), 32);
  const std::string srvKey = hexOf(f.node.server->_serverKeyPair().getPublicKeyAsHash());
  const std::string ph = "CESH_WALLET=\"" + wallet + "\" " + cesh + " -l fatal --server localhost:" +
                         std::to_string(f.node.mainPort) + " --rpc-port " +
                         std::to_string(f.node.rpcPort) + " --server-key " + srvKey + " hyle " +
                         std::to_string(f.pid) + " ";

  BOOST_REQUIRE(f.faucet(50000));

  // The fund pays the rent of the entry for 277 seconds. It is charged to the owner up front, so
  // capture the balance after the put.
  e2e::assertContains(e2e::runExpect(ph + "put doomed x --fund 20000 --wait").out, "applied",
                      "put a doomed entry");
  e2e::assertContains(e2e::runExpect(ph + "entry doomed").out, "Owner", "the entry exists");
  const uint64_t before = f.balOf(f.user.pub);

  BOOST_REQUIRE(ces::skipChainClock(*f.node.server, f.pid, 300));
  e2e::assertContains(e2e::runExpect(ph + "rip doomed --wait").out, "applied",
                      "the shell's rip verb reaped the starved entry");
  e2e::assertContains(e2e::runShell(ph + "entry doomed").out, "not_found", "the entry is gone");
  // The culler (this wallet's hyle identity) collected the bounty; a rip refunds the owner nothing.
  BOOST_TEST(f.balOf(f.user.pub) == before + 10);
}

// The operator funds many fresh identities from the node key; they then act independently --
// publish their own keys, transfer credit between each other, and gift ownership.
BOOST_FIXTURE_TEST_CASE(OperatorFundsManyIdentitiesWhoInteract, HyleFixture) {
  constexpr int N = 8;
  std::vector<hyle::KeyPair> id;
  for (int i = 0; i < N; i++) id.push_back(hyleKeyOf(ces::KeyPair::generate()));

  for (const auto& k : id) BOOST_REQUIRE(mintTo(k.pub, 1000000));
  for (const auto& k : id) BOOST_TEST(balOf(k.pub) == 1000000u);

  auto put = [&](const hyle::KeyPair& k, const std::string& name, const std::string& val) {
    hyle::services::Decoded d;
    d.entries.push_back(hyle::services::make_entry_put(
        k, sv(name), seqOf(k.pub), 500, sv(val), sv(chain)));
    return submitApplied(hexOf(hyle::services::encode_ops(d)));
  };

  for (int i = 0; i < N; i++) BOOST_REQUIRE(put(id[i], "k" + std::to_string(i), "v"));
  for (int i = 0; i < N; i++)
    BOOST_TEST(field(cmd("entry k" + std::to_string(i)), "owner") == hexOf(id[i].pub));

  // id0 pays id1.
  const uint64_t before = balOf(id[1].pub);
  {
    hyle::services::Decoded d;
    d.transfers.push_back(hyle::services::make_transfer(
        id[0], hyle::wire::View(acctDest(id[1].pub)), 250000, seqOf(id[0].pub), sv(chain)));
    BOOST_REQUIRE(submitApplied(hexOf(hyle::services::encode_ops(d))));
  }
  BOOST_TEST(balOf(id[1].pub) == before + 250000u);

  // id2 gifts its key to id3; ownership moves.
  {
    hyle::services::Decoded d;
    d.entries.push_back(hyle::services::make_entry_give(
        id[2], sv("k2"), seqOf(id[2].pub), id[3].pub, sv(chain)));
    BOOST_REQUIRE(submitApplied(hexOf(hyle::services::encode_ops(d))));
  }
  BOOST_TEST(field(cmd("entry k2"), "owner") == hexOf(id[3].pub));
}

// A line that never ends closes the connection. The chain goes on.
BOOST_AUTO_TEST_CASE(ALineWithNoEndClosesTheConnection) {
  HyleFixture f;
  PlexLuaPeer p;
  BOOST_REQUIRE(p.start() != 0);
  ces::BindDigest digest{};
  BOOST_REQUIRE(p.bind(f.node.rpcPort, f.userKey, digest));
  CES_REQUIRE_RC_EQ(p.attach(f.userKey, digest, f.pid).status, CES_OK);
  PlexLineReader rd(p);
  // The longest honest line has 8392704 bytes.
  peerWrite(p, ces::Bytes(9'000'000, 'x'), kTestWaitLimit);   // fails when the program closes first
  BOOST_TEST(rd.nextLine(std::chrono::seconds(30)) == "err line too long");
  p.stop();
  BOOST_TEST(f.cmd("height").rfind("ok ", 0) == 0u);
}

// What the chain takes, it gives back, also when the answer is longer than one write.
BOOST_AUTO_TEST_CASE(ALargeEntryReadsBack) {
  HyleFixture f;
  BOOST_REQUIRE(f.faucet(10000));
  const std::string blob(600 * 1024, '\xA7');
  BOOST_REQUIRE(f.submitApplied(encEntry(hyle::services::make_entry_put(
      f.user, sv("photo"), f.seqOf(f.user.pub), 0, sv(blob), sv(f.chain)))));
  const std::string e = f.cmd("entry photo");
  BOOST_TEST(e.rfind("ok ", 0) == 0u, e.substr(0, 80));
  BOOST_TEST((HyleFixture::field(e, "payload") == hexOf(blob)));
}

// The chain is in the memory of one process. It takes entries up to max_state_bytes, refuses a new
// one after that, and goes on.
BOOST_AUTO_TEST_CASE(AFullChainRefusesAndGoesOn) {
  HyleFixture f(0, 5, "max_state_bytes = 1000000\n");
  BOOST_TEST(HyleFixture::numField(f.cmd("config"), "max_state_bytes") == 1'000'000u);
  BOOST_REQUIRE(f.faucet(100'000));
  uint64_t seq = f.seqOf(f.user.pub);
  const auto put = [&](const std::string& name, const std::string& value) {
    const bool applied = f.submitApplied(
        encEntry(hyle::services::make_entry_put(f.user, sv(name), seq, 0, sv(value), sv(f.chain))));
    seq += applied;
    return applied;
  };
  const std::string photo(300'000, 'x');
  int held = 0;
  while (held < 12 && put("photo" + std::to_string(held), photo)) ++held;
  BOOST_TEST(held == 4);
  BOOST_TEST(!put("note", "hello"));
  BOOST_TEST(put("photo1", "smaller"));
  BOOST_TEST(f.submitApplied(encEntry(
      hyle::services::make_entry_del(f.user, sv("photo0"), seq++, sv(f.chain)))));
  BOOST_TEST(put("note", "hello"));
}

// The largest entry (4 MB, so a line of 8 MB) goes through many buffers. The process gives them back,
// because its memory limit counts them: a chain at the default limit has 32 MiB of entries and as many
// bytes of blocks in 256 MB.
BOOST_AUTO_TEST_CASE(ALargeEntryLeavesNoFreeMemoryBehind) {
  HyleFixture f(0, 50);
  BOOST_TEST(HyleFixture::numField(f.cmd("config"), "max_state_bytes") == 32u << 20);
  BOOST_REQUIRE(f.faucet(1000));
  BOOST_REQUIRE(f.submitApplied(encEntry(hyle::services::make_entry_put(
      f.user, sv("photo"), f.seqOf(f.user.pub), 0, sv(std::string(3'900'000, 'x')), sv(f.chain)))));
  size_t pages = 0;
  std::ifstream("/proc/" + std::to_string(f.node.server->computeHandler()->testInstanceOsPid(f.pid)) +
                "/statm") >> pages;
  BOOST_TEST(pages * ::sysconf(_SC_PAGESIZE) / 1'000'000 < 110u);
}

// A chain id can have a space, and cesh signs for the full name.
BOOST_AUTO_TEST_CASE(CeshWritesToAChainWithASpaceInItsName) {
  namespace e2e = ces::e2e;
  ExtNode n;
  std::string conf = confFor(0, 5);
  const std::string line = std::string("chain_id = ") + kChain;
  conf.replace(conf.find(line), line.size(), "chain_id = my chain");
  startExtNode(n, 2, e2e::findBinary("cesluajitd"), "hylesolo", conf);
  const ces::KeyPair& srv = n.server->_serverKeyPair();
  const uint64_t pid = ces::waitProgramListening(*n.server, "/s/hylesolo.lua");
  BOOST_REQUIRE(pid != 0);

  auto cesh = [&](const std::string& priv, const std::string& args) {
    return e2e::runShell("CESH_WALLET=\"00" + priv + "\" " + e2e::findCeshBinary() +
                         " -l fatal --server localhost:" + std::to_string(n.mainPort) + " --rpc-port " +
                         std::to_string(n.rpcPort) + " hyle " + std::to_string(pid) + " " + args).out;
  };
  // The owner reads the validator key, and the validator publishes.
  const std::string owner = hexOf(srv.getPrivateKey().data(), 32);
  const std::string nk = cesh(owner, "nodekey");
  BOOST_REQUIRE_MESSAGE(nk.rfind("ok ", 0) == 0, nk);
  const std::string vpriv = nk.substr(3, 64);
  n.server->_brr(ces::KeyPair(vpriv, ces::KeyAlgo::ED25519).getPublicKeyAsHash(), 10'000'000'000);
  n.server->_drainLogic();
  e2e::assertContains(cesh(vpriv, "put site hello --wait"), "applied", "put on 'my chain'");
  stopExt(n);
}

namespace {

// A block copies the state for its hash, so blocks are the measure for the cost of a question.
const char* kInfoProgram = R"LUA(
ces.hyle.solo.start{ chain_id = "info", alloc = 1000000, rent_rate = 0 }
ces.hyle.solo.tick()
for i = 1, 8 do
  ces.hyle.submit(ces.hyle.op.entry_put{ name = "b" .. i, payload = string.rep("x", 256 * 1024) })
  ces.hyle.solo.tick()   -- the block of this tick can be older than the entry
  ces.hyle.solo.tick()
end

local info, cheap
for _ = 1, 3 do   -- a busy machine can stop the program at any moment
  local t0 = ces.now()
  for _ = 1, 20 do ces.hyle.solo.tick() ces.hyle.info() end
  local t1 = ces.now()
  for _ = 1, 1000 do info = ces.hyle.info() end
  cheap = ces.now() - t1 < t1 - t0
  if cheap then break end
end
ok("entries", info.entries == 8, info.entries)
ok("1000 questions at one height cost less than 20 blocks", cheap)
)LUA";

}  // namespace

// `info` counts the state one time for each block, and not for each question.
BOOST_AUTO_TEST_CASE(ManyInfoCallsDoNotStopTheChain) {
  runChecks(kInfoProgram);
}

// Each start is a new chain. An operation that was signed for the last one is refused.
BOOST_AUTO_TEST_CASE(AnOldOperationIsNotGoodAfterARestart) {
  HyleFixture f;
  BOOST_REQUIRE(f.faucet(10000));
  const hyle::KeyPair eve = hyleKeyOf(ces::KeyPair::generate());
  const std::string pay = encTransfer(hyle::services::make_transfer(
      f.user, hyle::wire::View(acctDest(eve.pub)), 5000, 0, sv(f.chain)));
  BOOST_REQUIRE(f.submitApplied(pay));

  std::string out;
  BOOST_REQUIRE(ces::extensionCommand(f.node.server.get(), "hylesolo", "stop", "", out));
  BOOST_REQUIRE(ces::extensionCommand(f.node.server.get(), "hylesolo", "start", "", out));
  f.waitForChain();

  BOOST_REQUIRE(f.faucet(10000));
  BOOST_TEST(f.cmd("submit " + pay) == "err bad signature");
  BOOST_TEST(f.balOf(eve.pub) == 0u);
}

// A put on a taken name is rejected. When the name is free, the same put works, and the chain says so.
BOOST_AUTO_TEST_CASE(TheSamePutWorksWhenTheNameIsFree) {
  HyleFixture f;
  BOOST_REQUIRE(f.faucet(10000));
  ces::KeyPair otherCes;
  const hyle::KeyPair other = hyleKeyOf(otherCes);
  BOOST_REQUIRE(f.mintTo(other.pub, 10000));
  BOOST_REQUIRE(f.submitApplied(encEntry(hyle::services::make_entry_put(
      f.user, sv("site"), f.seqOf(f.user.pub), 0, sv("a"), sv(f.chain)))));

  const std::string put = encEntry(hyle::services::make_entry_put(
      other, sv("site"), f.seqOf(other.pub), 0, sv("b"), sv(f.chain)));
  const std::string sent = f.cmd("submit " + put);
  BOOST_REQUIRE_EQUAL(sent.rfind("ok ", 0), 0u);
  BOOST_TEST(f.verdict(sent.substr(3)) == "0");
  const std::string why = f.cmd("txr " + sent.substr(3));
  BOOST_TEST(why.ends_with(" applied=0 reason=not the owner"), why);
  BOOST_REQUIRE(f.submitApplied(encEntry(hyle::services::make_entry_del(
      f.user, sv("site"), f.seqOf(f.user.pub), sv(f.chain)))));
  BOOST_TEST(f.submitApplied(put));
  BOOST_TEST(HyleFixture::field(f.cmd("entry site"), "owner") == hexOf(other.pub));
}

// The unfinished lines of all dials together have a limit, as each one has.
BOOST_AUTO_TEST_CASE(ManyLinesWithNoEndDoNotFillTheMemory) {
  // The longest line has 24096 bytes here, and four of them have room.
  HyleFixture f(0, 5, "", R"lua(
do
  local config = ces.hyle.config
  ces.hyle.config = function()
    local c = config()
    if c then c.max_value_bytes = 10000 end
    return c
  end
end
)lua");
  std::vector<std::unique_ptr<PlexLuaPeer>> dials;
  std::vector<PlexLineReader> readers;
  for (int i = 0; i < 5; ++i) {
    dials.push_back(std::make_unique<PlexLuaPeer>());
    PlexLuaPeer& p = *dials.back();
    BOOST_REQUIRE(p.start() != 0);
    ces::BindDigest digest{};
    BOOST_REQUIRE(p.bind(f.node.rpcPort, f.userKey, digest));
    CES_REQUIRE_RC_EQ(p.attach(f.userKey, digest, f.pid).status, CES_OK);
    BOOST_REQUIRE(peerWrite(p, ces::Bytes(24'000, 'a')));
    readers.emplace_back(p);
  }
  std::string said;
  BOOST_TEST(waitUntil([&] {
    for (PlexLineReader& r : readers)
      if (said = r.nextLine(std::chrono::milliseconds(0)); !said.empty()) return true;
    return false;
  }));
  BOOST_TEST(said == "err too many long lines, try again");
  BOOST_TEST(f.cmd("height").rfind("ok ", 0) == 0u);
  for (auto& p : dials) p->stop();
}

BOOST_AUTO_TEST_SUITE_END()

#endif  // CES_HYLE
