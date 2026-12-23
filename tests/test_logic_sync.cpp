// The blocking hops to the logic strand (_l2Transact and the *Sync helpers).
// postLogic catches a throw so the strand keeps serving. A blocking caller
// waits for the result of its task, so a throw in the task must reach the
// caller as an exception. If it does not, the caller waits for ever, and on
// rpcTaskIO that stops every CesPlex verb.
//
// Each call runs on its own thread and the test waits for it with a time
// limit, so a call that never returns fails the test and does not stop it.

#define BOOST_TEST_DYN_LINK
#include "test_common.h"

#include <ces/account.h>
#include <ces/keys.h>
#include <ces/server.h>
#include <ces/l2/ledger_txn.h>

#include <boost/test/unit_test.hpp>

#include <atomic>
#include <chrono>
#include <csignal>
#include <future>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <streambuf>
#include <string>
#include <thread>

#include <sys/wait.h>
#include <unistd.h>

using namespace ces;

namespace {

struct LogicSyncFixture {
  fs::path dir;
  std::unique_ptr<CesServer> server;

  LogicSyncFixture() {
    blog::init();
    blog::set_level(blog::fatal);
    dir = makeUniqueTempDir("logicsync");
    minx::Hash priv;
    priv.fill(0xA7);
    CesConfig cfg = makeTestConfig(dir, priv,
                                   std::numeric_limits<uint64_t>::max());
    server = std::make_unique<CesServer>(cfg);
    server->start(0);
  }
  ~LogicSyncFixture() {
    if (server) server->stop();
    boost::system::error_code ec;
    fs::remove_all(dir, ec);
  }
};

// What a call on another thread did: 0 = still waiting, 1 = threw the
// body's exception, 2 = returned, 3 = threw something else.
struct Outcome {
  std::promise<int> state;
  std::string what;
};

// Run `call` on a detached thread. Wait at most `limit` for it.
template <class F>
int runWithLimit(F call, std::shared_ptr<Outcome> out,
                 std::chrono::milliseconds limit) {
  auto state = out->state.get_future();
  std::thread([call, out]() mutable {
    try {
      call();
      out->state.set_value(2);
    } catch (const std::runtime_error& e) {
      out->what = e.what();
      out->state.set_value(1);
    } catch (...) {
      out->state.set_value(3);
    }
  }).detach();
  return state.wait_for(limit) == std::future_status::ready ? state.get() : 0;
}

}  // namespace

BOOST_FIXTURE_TEST_SUITE(LogicSyncTests, LogicSyncFixture)

// A body that throws gives its exception to the _l2Transact caller.
BOOST_AUTO_TEST_CASE(L2Transact_BodyThrows_CallerGetsTheException) {
  auto out = std::make_shared<Outcome>();
  CesServer* s = server.get();
  const int st = runWithLimit(
      [s]() {
        s->_l2Transact([](LedgerTxn&) {
          throw std::runtime_error("body failed");
        });
      },
      out, std::chrono::seconds(5));
  BOOST_REQUIRE_EQUAL(st, 1);
  BOOST_CHECK_EQUAL(out->what, "body failed");
}

// After a throw the strand still runs tasks, and _l2Transact still works.
BOOST_AUTO_TEST_CASE(L2Transact_StrandServesAfterAThrow) {
  auto first = std::make_shared<Outcome>();
  CesServer* s = server.get();
  BOOST_REQUIRE_EQUAL(
      runWithLimit([s]() {
        s->_l2Transact([](LedgerTxn&) { throw std::runtime_error("x"); });
      }, first, std::chrono::seconds(5)),
      1);
  KeyPair who;
  const minx::Hash pk = who.getPublicKeyAsHash();
  auto second = std::make_shared<Outcome>();
  BOOST_REQUIRE_EQUAL(
      runWithLimit([s, pk]() {
        s->_l2Transact([&](LedgerTxn& t) { t.credit(pk, 1234); });
      }, second, std::chrono::seconds(5)),
      2);
  BOOST_CHECK_EQUAL(s->_l2ProgramAccountBalanceSync(pk), 1234);
}

// A stop ends also when the handlers of the rpc port keep asking the ledger.
BOOST_AUTO_TEST_CASE(AStopEndsWhileRpcHandlersWaitForTheLedger) {
  const fs::path rpcDir = makeUniqueTempDir("logicsync_rpc");
  minx::Hash priv;
  priv.fill(0xA8);
  CesConfig cfg = makeTestConfig(rpcDir, priv,
                                 std::numeric_limits<uint64_t>::max());
  cfg.rpcAutoPort = true;
  auto owned = std::make_unique<CesServer>(cfg);
  BOOST_REQUIRE(owned->start(0) > 0);
  CesServer* s = owned.get();

  struct Verb {
    CesServer* s;
    boost::asio::any_io_executor ex;
    std::shared_ptr<std::atomic<int>> done;
    void operator()() const {
      s->_l2ProgramAccountBalanceSync(minx::Hash{});
      ++*done;
      boost::asio::post(ex, *this);   // the next one is already here
    }
  };
  auto done = std::make_shared<std::atomic<int>>(0);
  auto ex = s->_rpcTaskIOExecutor();
  boost::asio::post(ex, Verb{s, ex, done});
  BOOST_REQUIRE(waitUntil([&] { return done->load() >= 10; }));

  auto out = std::make_shared<Outcome>();
  const int st =
    runWithLimit([s]() { s->stop(); }, out, std::chrono::seconds(20));
  BOOST_CHECK_EQUAL(st, 2);
  if (st == 0) {
    (void)owned.release();   // stop() never returns, so leave the server alone
    return;
  }
  owned.reset();
  boost::system::error_code ec;
  fs::remove_all(rpcDir, ec);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(WaitPointTests)

// notify() ends a wait at once. Two threads hand a turn to each other 400 times. With
// a look each 20 ms that takes 8 s.
BOOST_AUTO_TEST_CASE(ANotifyEndsTheWait) {
  ces::WaitPoint point;
  std::atomic<int> turn{0};
  const auto take = [&](int mine) {
    return point.waitFor(10'000, [&] { return turn == mine; }) == WaitResult::Success;
  };
  const auto give = [&](int next) {
    turn = next;
    point.notify();
  };
  const auto start = std::chrono::steady_clock::now();
  std::thread other([&] {
    for (int i = 1; i < 400 && take(i); i += 2) give(i + 1);
  });
  bool all = true;
  for (int i = 0; i < 400 && all; i += 2) {
    all = take(i);
    give(i + 1);
  }
  other.join();
  BOOST_CHECK(all);
  BOOST_CHECK(std::chrono::steady_clock::now() - start < std::chrono::seconds(3));
}

BOOST_AUTO_TEST_CASE(AWaitWithNoEventEndsAtItsTime) {
  ces::WaitPoint point;
  BOOST_CHECK(point.waitFor(30, [] { return false; }) == WaitResult::Timeout);
  BOOST_CHECK(point.waitFor(0, [] { return true; }) == WaitResult::Success);
}

BOOST_AUTO_TEST_SUITE_END()

#if defined(CES_HAVE_STACKTRACE)
namespace ces { extern "C" void abrt_handler(int); }

namespace {
// A trace that waits for ever, as after a crash inside malloc.
struct StuckTrace : std::streambuf {
  std::streamsize xsputn(const char*, std::streamsize) override {
    if (::alarm(1) == 0) ::_exit(77);   // nobody ends this wait
    for (;;) ::pause();
  }
};
}  // namespace

BOOST_AUTO_TEST_SUITE(CrashHandlerTests)

BOOST_AUTO_TEST_CASE(ACrashEndsTheProcessWhenItsTraceHangs) {
  const pid_t pid = ::fork();
  BOOST_REQUIRE_GE(pid, 0);
  if (pid == 0) {
    StuckTrace stuck;
    std::cerr.rdbuf(&stuck);
    std::signal(SIGABRT, ces::abrt_handler);   // Boost.Test has its own
    std::abort();
  }
  int status = 0;
  const bool ended =
    ces::waitUntil([&] { return ::waitpid(pid, &status, WNOHANG) == pid; });
  if (!ended) {
    ::kill(pid, SIGKILL);
    ::waitpid(pid, &status, 0);
  }
  BOOST_CHECK(ended);
  BOOST_CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGALRM);
}

BOOST_AUTO_TEST_SUITE_END()
#endif
