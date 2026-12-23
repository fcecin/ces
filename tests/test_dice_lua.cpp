// ===========================================================================
// /s/dice.lua — the shipped Lua double-or-nothing program.
// ===========================================================================
//
// Locks down the dice's MONEY MODEL end-to-end against a real cesluajitd,
// over the real /ces/lua/1 channel, the same path that `cesh dial` drives.
// The program is the deposit-and-verify kind: the bet is the player's OWN
// signed transfer to the house (the file's dedicated program account,
// ces.program_pubkey()); the program only READS the player's account to
// confirm the deposit, then pays winnings out of that same program account.
//
// What the dice must do:
//   * `balance` reports CONTRACT state: credits deposited & playable, i.e.
//     a fresh, unconsumed transfer to the house — NOT the CES account.
//   * a single deposit is one bet: balance 0 → deposit N → balance N →
//     play → balance 0 (the deposit is spent, win or lose).
//   * heads pays exactly 2N into the player's CES account, out of the house
//     bankroll; tails pays nothing. The play itself costs the player nothing.
//   * the same deposit can't be replayed (no double-spend of one transfer).
//
// The harness (PlexLuaPeer / LuaConnFixture / line reader) is shared with
// test_lua_conn.cpp via test_lua_conn_common.h.

#define BOOST_TEST_DYN_LINK
#include "cesh_run.h"
#include "test_lua_conn_common.h"

#include <boost/asio/executor_work_guard.hpp>

#include <cctype>
#include <cstdio>
#include <fstream>
#include <future>
#include <sstream>

namespace {

// The bet/deposit used throughout: 100 reads back as "available to play: 100"
// and 0 after a play, and is comfortably above the dice's MIN_BET (1).
constexpr uint64_t kBet = 100;

// Read the actual shipped /s/dice.lua so the test pins the real program, not
// a paraphrase. CES_SOURCE_DIR is the repo root (set by tests/CMakeLists.txt).
std::string readDiceSource() {
  const std::string path =
    std::string(CES_SOURCE_DIR) + "/extensions/dice.lua";
  std::ifstream f(path, std::ios::binary);
  BOOST_REQUIRE_MESSAGE(f.good(), "cannot open dice.lua at " + path);
  std::ostringstream ss;
  ss << f.rdbuf();
  return ss.str();
}

minx::Hash hexToHash(const std::string& hex) {
  BOOST_REQUIRE_EQUAL(hex.size(), 64u);
  minx::Hash h{};
  for (size_t i = 0; i < 32; ++i)
    h[i] = static_cast<uint8_t>(std::stoul(hex.substr(i * 2, 2), nullptr, 16));
  return h;
}

bool sendCmd(PlexLuaPeer& peer, const std::string& s) {
  ces::Bytes b(s.begin(), s.end());
  return peerWrite(peer, b);
}

// `balance` → the integer after "available to play:" (the contract balance).
// A live (playable) deposit also prints a "time left to play: Ns" line; consume
// it so it doesn't desync the next read, and assert it's there.
int64_t readAvailable(PlexLuaPeer& peer, PlexLineReader& rd) {
  BOOST_REQUIRE(sendCmd(peer, "balance\n"));
  const std::string marker = "available to play:";
  std::string line = rd.lineContaining(marker);
  BOOST_REQUIRE_MESSAGE(!line.empty(), "dice did not answer `balance`");
  int64_t n = std::stoll(line.substr(line.find(marker) + marker.size()));
  if (n > 0) {
    std::string tl = rd.lineContaining("time left to play:");
    BOOST_REQUIRE_MESSAGE(!tl.empty(),
                          "dice did not print time-left for a live deposit");
  }
  return n;
}

// `play` → the single result line (heads / tails / rejection reason).
std::string playOnce(PlexLuaPeer& peer, PlexLineReader& rd) {
  BOOST_REQUIRE(sendCmd(peer, "play\n"));
  std::string line = rd.nextLine();
  BOOST_REQUIRE_MESSAGE(!line.empty(), "dice did not answer `play`");
  return line;
}

// Synchronous wrappers around the server's async L2 hooks (deposit + account
// balance read), pumped on a private io_context. The "deposit" here stands in
// for the player's `cesh transfer N <house>` — it sets the player's
// last-transfer receipt, which is exactly what the dice verifies.
struct ServerOps {
  boost::asio::io_context ioc;
  boost::asio::executor_work_guard<boost::asio::io_context::executor_type> wg;
  std::thread th;
  CesServer& srv;

  explicit ServerOps(CesServer& s)
    : wg(boost::asio::make_work_guard(ioc)),
      th([this]() { ioc.run(); }), srv(s) {}
  ~ServerOps() {
    wg.reset();
    ioc.stop();
    if (th.joinable()) th.join();
  }

  uint8_t deposit(const minx::Hash& from, const minx::Hash& to, uint64_t amt) {
    std::promise<uint8_t> p;
    auto fut = p.get_future();
    srv._l2Transfer(from, to, amt,
      [&p](uint8_t rc, int64_t) { p.set_value(rc); }, ioc.get_executor());
    return fut.get();
  }
  int64_t balance(const minx::Hash& acc) {
    std::promise<int64_t> p;
    auto fut = p.get_future();
    srv._l2QueryAccount(acc,
      [&p](int64_t bal, uint32_t, HashPrefix, uint64_t, uint32_t) {
        p.set_value(bal);
      }, ioc.get_executor());
    return fut.get();
  }
};

// The time of the ledger and of the program is the balance of the account `clock`, in
// milliseconds. It moves when the program sleeps, which takes no real time, and when the
// test moves it.
struct DiceFixture : LuaConnFixture {
  const minx::Hash clock = KeyPair().getPublicKeyAsHash();

  uint64_t clockMs() {
    return static_cast<uint64_t>(server->_l2ProgramAccountBalanceSync(clock));
  }
  // Moves the clock on to `ms`.
  void setClock(uint64_t ms) {
    server->_l2CreditProgramAccountSync(clock, static_cast<int64_t>(ms - clockMs()));
  }
  // The lines that give the clock to a program.
  std::string clockLua() const {
    std::string lua = "local CLOCK = '";
    for (uint8_t b : clock) {
      char buf[8];
      std::snprintf(buf, sizeof(buf), "\\%03u", static_cast<unsigned>(b));
      lua += buf;
    }
    lua += "'\n"
      "function ces.now() return ces.account_read(CLOCK).balance * 1000 end\n"
      "function ces.sleep(ms) ces.transfer(CLOCK, ms) end\n";
    return lua;
  }
};

// Upload + launch the real dice.lua at a /h/ path (owner-deployed; the house
// is the per-source program account either way), attach `peer`, read the
// house pubkey out of the greeting, and bankroll the house so heads payouts
// (2N) can clear. Returns the house key.
minx::Hash diceSetup(DiceFixture& fx, PlexLuaPeer& peer,
                     const std::string& source = readDiceSource()) {
  const std::string path =
    "/h/" + fx.ownerKey.getPublicKeyHexStr() + "/dice.lua";
  fx.uploadScript(path, fx.clockLua() + source);
  uint64_t instId = fx.launchScript(path);
  BOOST_REQUIRE(instId > 0);
  BOOST_REQUIRE(waitInstanceListening(*fx.server, instId));
  // The dice's START_S floor: a deposit whose whole-second timestamp == the
  // instance's start second is rejected as "predates this dice instance". The
  // instance started before its gate opened, so the clock starts in the next second.
  fx.setClock((getMicrosSinceEpoch() / 1'000'000 + 1) * 1000);
  fx.server->_testSetXferClock([s = fx.server.get(), clock = fx.clock] {
    return static_cast<uint32_t>(s->_balanceOf(clock) / 1000);
  });

  BOOST_REQUIRE(peer.start() != 0);
  ces::BindDigest st{};
  BOOST_REQUIRE(peer.bind(fx.rpcPort, fx.userKey, st));
  auto ar = peer.attach(fx.userKey, st, instId);
  CES_REQUIRE_RC_EQ(ar.status, CES_OK);

  // The greeting rides the ATTACH accept (dice's set_listener hello), not the
  // post-attach stream, so read the house pubkey out of the accept's opening
  // bytes: "  house pubkey: <64 hex>".
  const std::string marker = "house pubkey:";
  const size_t mpos = ar.hello.find(marker);
  BOOST_REQUIRE_MESSAGE(mpos != std::string::npos, "no house pubkey in dice greeting");
  std::string hex;
  for (char c : ar.hello.substr(mpos + marker.size())) {
    if (std::isxdigit(static_cast<unsigned char>(c))) {
      hex.push_back(c);
      if (hex.size() == 64) break;
    }
  }
  minx::Hash house = hexToHash(hex);

  // Bankroll for heads payouts.
  fx.server->_l2CreditProgramAccountSync(house, 1'000'000'000);
  return house;
}

}  // namespace

BOOST_FIXTURE_TEST_SUITE(DiceLuaTests, DiceFixture)

// The core contract cycle: balance 0 → deposit 100 → balance 100 → play →
// balance 0, plus the payout direction for whichever way the single coin
// lands, plus replay rejection.
BOOST_AUTO_TEST_CASE(DepositBalancePlayCycle) {
  ServerOps ops(*server);
  PlexLuaPeer peer;
  PlexLineReader rd(peer);
  const minx::Hash house = diceSetup(*this, peer);
  const minx::Hash userPub = userKey.getPublicKeyAsHash();

  // Nothing deposited yet → no chips on the table.
  BOOST_CHECK_EQUAL(readAvailable(peer, rd), 0);

  // The bet IS the player's own signed transfer to the house.
  CES_REQUIRE_OK(ops.deposit(userPub, house, kBet));

  // The contract now sees the deposit as playable — this is the line that
  // used to (wrongly) report the player's CES account balance.
  BOOST_CHECK_EQUAL(readAvailable(peer, rd), static_cast<int64_t>(kBet));

  // Play the bet. Snapshot the CES account across just the play; the deposit
  // already happened, so the play itself moves money only on a win.
  const int64_t pre = ops.balance(userPub);
  const std::string result = playOnce(peer, rd);
  const bool heads = result.find("heads") != std::string::npos;
  const bool tails = result.find("tails") != std::string::npos;
  BOOST_REQUIRE_MESSAGE(heads || tails, "unexpected play result: " + result);
  BOOST_CHECK_MESSAGE(result.find("payout failed") == std::string::npos,
                      "house could not pay a win: " + result);
  const int64_t post = ops.balance(userPub);
  if (heads)
    BOOST_CHECK_EQUAL(post - pre, static_cast<int64_t>(2 * kBet));
  else
    BOOST_CHECK_EQUAL(post - pre, 0);

  // The deposit is spent (win or lose) → back to 0 chips on the table.
  BOOST_CHECK_EQUAL(readAvailable(peer, rd), 0);

  // The same deposit can't be replayed.
  const std::string again = playOnce(peer, rd);
  BOOST_CHECK_MESSAGE(again.find("already played") != std::string::npos,
                      "replay of a spent deposit was not rejected: " + again);

  peer.closeStream();
}

// Deterministically exercise the WIN path (house → player payout), the one
// that actually moves the house bankroll. Bet until the first heads (fair
// coin: ~2 rounds expected, 16 is a p<2e-5 ceiling) and assert the exact
// delta every round: heads → +2N into the account, tails → 0.
BOOST_AUTO_TEST_CASE(HeadsPaysTwoNFromHouse) {
  ServerOps ops(*server);
  PlexLuaPeer peer;
  PlexLineReader rd(peer);
  const minx::Hash house = diceSetup(*this, peer);
  const minx::Hash userPub = userKey.getPublicKeyAsHash();

  bool sawHeads = false;
  const int kMaxRounds = 16;
  for (int i = 0; i < kMaxRounds && !sawHeads; ++i) {
    CES_REQUIRE_OK(ops.deposit(userPub, house, kBet));
    BOOST_REQUIRE_EQUAL(readAvailable(peer, rd), static_cast<int64_t>(kBet));

    const int64_t pre = ops.balance(userPub);
    const std::string result = playOnce(peer, rd);
    const int64_t post = ops.balance(userPub);

    if (result.find("heads") != std::string::npos) {
      sawHeads = true;
      BOOST_CHECK_MESSAGE(result.find("payout failed") == std::string::npos,
                          "house could not pay a win: " + result);
      BOOST_CHECK_EQUAL(post - pre, static_cast<int64_t>(2 * kBet));
    } else {
      BOOST_REQUIRE_MESSAGE(result.find("tails") != std::string::npos,
                            "unexpected play result: " + result);
      BOOST_CHECK_EQUAL(post - pre, 0);
    }
    BOOST_REQUIRE_EQUAL(readAvailable(peer, rd), 0);
  }
  BOOST_CHECK_MESSAGE(
    sawHeads, "no heads in 16 fair flips — payout path likely broken");

  peer.closeStream();
}

// The cache must know a played deposit for as long as the deposit is playable. The cache
// here forgets a key at the first moment that the promise of ces.bucket_new allows.
BOOST_AUTO_TEST_CASE(APlayedDepositStaysPlayedForItsWholeWindow) {
  const std::string src = readDiceSource();
  constexpr uint64_t kWindowSecs = 7200;
  BOOST_REQUIRE(src.find("BUCKET_TTL_S = 7200 ") != std::string::npos);
  const std::string forgetful =
    "function ces.bucket_new(ttl_s)\n"
    "  local put_at, value = {}, {}\n"
    "  return {\n"
    "    put = function(_, k, v) put_at[k], value[k] = ces.now(), v return true end,\n"
    "    get = function(_, k)\n"
    "      if put_at[k] and ces.now() - put_at[k] <= ttl_s * 1000000 then\n"
    "        return value[k]\n"
    "      end\n"
    "    end,\n"
    "  }\n"
    "end\n";

  ServerOps ops(*server);
  PlexLuaPeer peer;
  PlexLineReader rd(peer);
  const minx::Hash house = diceSetup(*this, peer, forgetful + src);
  const minx::Hash userPub = userKey.getPublicKeyAsHash();

  const uint64_t depositSec = clockMs() / 1000;
  CES_REQUIRE_OK(ops.deposit(userPub, house, kBet));
  const std::string first = playOnce(peer, rd);
  BOOST_REQUIRE_MESSAGE(first.find("heads") != std::string::npos ||
                        first.find("tails") != std::string::npos, first);

  // The last millisecond of the window, and the first one after it.
  const uint64_t endMs = (depositSec + kWindowSecs + 1) * 1000;
  setClock(endMs - 1);
  const std::string again = playOnce(peer, rd);
  BOOST_CHECK_MESSAGE(again.find("already played") != std::string::npos,
                      "a played deposit was played again: " + again);
  setClock(endMs);
  const std::string late = playOnce(peer, rd);
  BOOST_CHECK_MESSAGE(late.find("too old") != std::string::npos, late);
  peer.closeStream();
}

// A bet that the house cannot pay, with the fee of the payout, goes back to the
// player. The deposit is in the house already, and dice plays only the last
// transfer, so a refusal alone would keep it.
BOOST_AUTO_TEST_CASE(ABetThatTheHouseCannotPayGoesBack) {
  ServerOps ops(*server);
  PlexLuaPeer peer;
  PlexLineReader rd(peer);
  const minx::Hash house = diceSetup(*this, peer);
  const minx::Hash userPub = userKey.getPublicKeyAsHash();

  const int64_t before = ops.balance(userPub);
  const uint64_t bet = static_cast<uint64_t>(ops.balance(house));
  CES_REQUIRE_OK(ops.deposit(userPub, house, bet));

  const std::string result = playOnce(peer, rd);
  BOOST_CHECK_MESSAGE(result.find("went back") != std::string::npos, result);
  // The player paid the fee of the own transfer, and nothing else.
  BOOST_CHECK_EQUAL(before - ops.balance(userPub),
                    static_cast<int64_t>(server->_config().feeTx));
  BOOST_CHECK_EQUAL(readAvailable(peer, rd), 0);   // and not two times
  peer.closeStream();
}

// Also from a house that has nothing but the bet. The fee of that transfer comes out of it.
BOOST_AUTO_TEST_CASE(AnEmptyHouseSendsABetBackLessTheFee) {
  ServerOps ops(*server);
  PlexLuaPeer peer;
  PlexLineReader rd(peer);
  const minx::Hash house = diceSetup(*this, peer);
  const minx::Hash userPub = userKey.getPublicKeyAsHash();
  BOOST_REQUIRE(server->_l2DebitProgramAccountSync(house, ops.balance(house) - 1).ok);

  const int64_t before = ops.balance(userPub);
  CES_REQUIRE_OK(ops.deposit(userPub, house, 1'000'000));
  setClock(clockMs() + 1000);   // a sleep of dice costs the house a transfer here
  const std::string result = playOnce(peer, rd);
  BOOST_CHECK_MESSAGE(result.find("went back") != std::string::npos, result);
  BOOST_CHECK_EQUAL(before - ops.balance(userPub),
                    2 * static_cast<int64_t>(server->_config().feeTx));
  BOOST_CHECK_EQUAL(ops.balance(house), 1);
  peer.closeStream();
}

// A player who bets again as soon as the result is there loses no bet. The ledger
// dates a transfer in whole seconds, so two deposits can have the same time. The clock
// moves only when dice waits, so bets that it plays at once are all in one second.
BOOST_AUTO_TEST_CASE(BetsInTheSameSecondAllPlay) {
  ServerOps ops(*server);
  PlexLuaPeer peer;
  PlexLineReader rd(peer);
  const minx::Hash house = diceSetup(*this, peer);
  const minx::Hash userPub = userKey.getPublicKeyAsHash();

  for (int i = 0; i < 3; ++i) {
    CES_REQUIRE_OK(ops.deposit(userPub, house, kBet));
    const std::string r = playOnce(peer, rd);
    BOOST_CHECK_MESSAGE(r.find("heads") != std::string::npos ||
                        r.find("tails") != std::string::npos,
                        "bet " << i << " was not played: " << r);
  }
  peer.closeStream();
}

// A script sends `play` and `quit` together. The result comes before the end.
BOOST_AUTO_TEST_CASE(TheResultComesBeforeTheQuit) {
  ServerOps ops(*server);
  PlexLuaPeer peer;
  PlexLineReader rd(peer);
  const minx::Hash house = diceSetup(*this, peer);
  CES_REQUIRE_OK(ops.deposit(userKey.getPublicKeyAsHash(), house, kBet));

  BOOST_REQUIRE(sendCmd(peer, "play\nquit\n"));
  const std::string result = rd.nextLine();
  BOOST_CHECK_MESSAGE(result.find("heads") != std::string::npos ||
                      result.find("tails") != std::string::npos,
                      "the first line after play is: " << result);
  BOOST_CHECK_EQUAL(rd.nextLine(), "bye");
  peer.closeStream();
}

// A line that never ends closes the dial. It must not fill the memory of the program.
BOOST_AUTO_TEST_CASE(ALineWithNoEndClosesTheDial) {
  PlexLuaPeer peer;
  PlexLineReader rd(peer);
  diceSetup(*this, peer);
  BOOST_REQUIRE(peerWrite(peer, ces::Bytes(8192, 'x')));
  BOOST_CHECK_EQUAL(rd.nextLine(), "line too long");
  peer.closeStream();
}

// A bet of the full balance cannot be played, because the ledger deletes the account.
// The program says so, and the greeting warns of it.
BOOST_AUTO_TEST_CASE(ABetOfTheFullBalanceIsExplained) {
  BOOST_CHECK(readDiceSource().find("do not bet your full balance") != std::string::npos);

  ServerOps ops(*server);
  PlexLuaPeer peer;
  PlexLineReader rd(peer);
  const minx::Hash house = diceSetup(*this, peer);
  const minx::Hash userPub = userKey.getPublicKeyAsHash();
  // The bill of the dial can move the balance one time in a minute, so read it again
  // when the transfer does not fit.
  const uint64_t fee = server->_config().feeTx;
  uint8_t rc = CES_ERROR_INTERNAL;
  for (int i = 0; i < 5 && rc != CES_OK; ++i)
    rc = ops.deposit(userPub, house, static_cast<uint64_t>(ops.balance(userPub)) - fee);
  CES_REQUIRE_OK(rc);
  BOOST_REQUIRE_EQUAL(ops.balance(userPub), 0);

  const std::string r = playOnce(peer, rd);
  BOOST_CHECK_MESSAGE(r.find("your account has no credits") != std::string::npos, r);
  peer.closeStream();
}

// The command that the greeting shows is one that cesh takes.
BOOST_AUTO_TEST_CASE(TheGreetingShowsACommandThatWorks) {
  const std::string path = "/h/" + ownerKey.getPublicKeyHexStr() + "/dice.lua";
  uploadScript(path, readDiceSource());
  const uint64_t pid = launchScript(path);
  BOOST_REQUIRE(waitInstanceListening(*server, pid));
  PlexLuaPeer peer;
  BOOST_REQUIRE(peer.start() != 0);
  ces::BindDigest digest{};
  BOOST_REQUIRE(peer.bind(rpcPort, userKey, digest));
  const std::string hello = peer.attach(userKey, digest, pid).hello;
  peer.closeStream();

  const size_t at = hello.find("`cesh transfer ");
  BOOST_REQUIRE_MESSAGE(at != std::string::npos, hello);
  std::istringstream words(hello.substr(at + 1, hello.find('`', at + 1) - at - 1));
  std::vector<std::string> args{"--parse-only", "--server", "localhost:1"};
  std::string w;
  words >> w;                                     // "cesh"
  while (words >> w) {
    if (w == "N") w = "100";
    if (w == "<house-pubkey>") w = userKey.getPublicKeyHexStr();
    args.push_back(w);
  }
  const CeshResult r = ceshCapture(args);
  BOOST_CHECK_MESSAGE(r.code == 0, r.out + r.err);
}

// Many bets of one player take one place in the cache that all players need.
BOOST_AUTO_TEST_CASE(ManyBetsOfOnePlayerDoNotFillTheCache) {
  std::string src = readDiceSource();
  const std::string size = "BUCKET_MAX_E = 100000";
  const size_t at = src.find(size);
  BOOST_REQUIRE(at != std::string::npos);
  src.replace(at, size.size(), "BUCKET_MAX_E = 2");

  ServerOps ops(*server);
  PlexLuaPeer peer;
  PlexLineReader rd(peer);
  const minx::Hash house = diceSetup(*this, peer, src);
  const minx::Hash userPub = userKey.getPublicKeyAsHash();
  for (int i = 0; i < 4; ++i) {
    CES_REQUIRE_OK(ops.deposit(userPub, house, kBet));
    const std::string r = playOnce(peer, rd);
    BOOST_CHECK_MESSAGE(r.find("heads") != std::string::npos ||
                        r.find("tails") != std::string::npos,
                        "bet " << i << " was not played: " << r);
    const std::string again = playOnce(peer, rd);
    BOOST_CHECK_MESSAGE(again.find("already played") != std::string::npos, again);
  }
  peer.closeStream();
}

BOOST_AUTO_TEST_SUITE_END()
