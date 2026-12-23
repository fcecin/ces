#include "rpc/command.h"

#include "common.h"
#include "platform.h"
#include "rpc/methods.h"
#include "rpc/session.h"

#include <ces/account.h>

#include <boost/json.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cctype>
#include <csignal>
#include <iostream>
#include <memory>
#include <mutex>
#include <string>

#ifndef CES_GIT_HASH
#define CES_GIT_HASH "unknown"
#endif

namespace json = boost::json;
using namespace ces;
using namespace ces::rpc;

namespace {

constexpr size_t kMaxLine = 16 * 1024 * 1024;
// The requests that wait or run. At the limit, the program reads no more lines
// until one ends.
constexpr size_t kMaxOpenRequests = 256;
constexpr size_t kMaxOpenBytes = 4 * kMaxLine;
constexpr uint64_t kMaxTimeoutMs = 3'600'000;

// One reply is one line. The threads of the sessions write here.
class Replies {
public:
  explicit Replies(std::streambuf* to) : out_(to) {}

  void ok(const json::value& id, json::object result) {
    write({{"id", id}, {"ok", true}, {"result", std::move(result)}});
  }
  void error(const json::value& id, const RpcError& e) {
    write({{"id", id}, {"ok", false},
           {"error", {{"code", e.code}, {"pre_exec", e.preExec}, {"message", validUtf8(e.message)}}}});
  }
  // False when nobody reads the replies.
  bool good() const { return good_; }

private:
  void write(const json::object& o) {
    const std::string line = json::serialize(o) + "\n";
    std::lock_guard lk(mutex_);
    out_ << line << std::flush;
    if (!out_) good_ = false;
  }
  std::mutex mutex_;
  std::ostream out_;
  std::atomic<bool> good_{true};
};

// Counts the open requests, so that a caller that sends faster than the servers
// answer does not fill the memory.
class Gate {
public:
  void enter(size_t bytes) {
    std::unique_lock lk(mutex_);
    room_.wait(lk, [&] {
      return count_ == 0 || (count_ < kMaxOpenRequests && bytes_ + bytes <= kMaxOpenBytes);
    });
    ++count_;
    bytes_ += bytes;
  }
  void leave(size_t bytes) {
    {
      std::lock_guard lk(mutex_);
      --count_;
      bytes_ -= bytes;
    }
    room_.notify_all();
  }

private:
  std::mutex mutex_;
  std::condition_variable room_;
  size_t count_ = 0, bytes_ = 0;
};

struct GateLease {
  Gate& gate;
  size_t bytes;
  GateLease(Gate& g, size_t b) : gate(g), bytes(b) { gate.enter(bytes); }
  ~GateLease() { gate.leave(bytes); }
  GateLease(const GateLease&) = delete;
  GateLease& operator=(const GateLease&) = delete;
};

std::string lower(std::string s) {
  for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

enum class Read { Line, TooLong, End };

// Read one line. It drops the rest of a line that is too long, so the next line
// is a request again. The last line can end without a newline.
Read readLine(std::streambuf& in, std::string& line) {
  using T = std::char_traits<char>;
  line.clear();
  bool tooLong = false;
  for (;;) {
    const auto c = in.sbumpc();
    if (T::eq_int_type(c, T::eof())) {
      if (tooLong) return Read::TooLong;
      return line.empty() ? Read::End : Read::Line;
    }
    if (T::to_char_type(c) == '\n') return tooLong ? Read::TooLong : Read::Line;
    if (tooLong) continue;
    if (line.size() >= kMaxLine) {
      tooLong = true;
      std::string().swap(line);
      continue;
    }
    line.push_back(T::to_char_type(c));
  }
}

// Take the fields that select the session out of the params.
SessionKey sessionKey(Params& p, const Method& m, Wallets& wallets, Context& ctx) {
  SessionKey k;
  const std::string server = p.str("server");
  const size_t colon = server.rfind(':');
  uint64_t port = 0;
  if (colon == std::string::npos || colon == 0 || server.size() - colon > 6 ||
      !parseNumericPid(server.substr(colon + 1), port) || port == 0 || port > 0xFFFF)
    throw RpcError("BAD_PARAMS", true, "\"server\" must be host:port");
  k.host = lower(server.substr(0, colon));
  if (k.host.size() > 2 && k.host.front() == '[' && k.host.back() == ']')
    k.host = k.host.substr(1, k.host.size() - 2);
  k.port = static_cast<uint16_t>(port);
  if (std::string_view(m.name) == "mine") {
    k.lane = SessionLane::Mining;
  } else if (std::string_view(m.name) == "lua_http") {
    k.lane = SessionLane::LuaHttp;
  } else {
    k.lane = SessionLane::Main;
  }

  ctx.rpcPort = static_cast<uint16_t>(p.num("rpc_port", 0, 0xFFFF));
  ctx.serverKey = lower(p.str("server_key", ""));
  if (!ctx.serverKey.empty() && !is32ByteHex(ctx.serverKey))
    throw RpcError("BAD_PARAMS", true, "\"server_key\" must be 64 hex characters");
  const std::string wallet = p.str("wallet", ""), account = p.str("account", "");
  if (!wallet.empty()) {
    ctx.signer = wallets.get(wallet, account);
    // Mining sessions are keyed by (host, port) only so signers share one
    // RandomX dataset per server instead of allocating 2 GiB per key.
    if (k.lane != SessionLane::Mining) k.signer = ctx.signer->key.getPublicKeyHexStr();
  } else if (m.signs) {
    throw RpcError("NO_WALLET", true, std::string(m.name) + " signs: give \"wallet\"");
  }
  return k;
}

json::object version(Params& p) {
  p.done();
  json::array names;
  for (const char* n : {"version", "wallet_info", "close_sessions", "shutdown"}) names.push_back(n);
  for (const Method& m : methods()) names.push_back(m.name);
  return {{"version", CES_GIT_HASH}, {"protocol", 1}, {"methods", std::move(names)}};
}

json::object walletInfo(Params& p, Wallets& wallets) {
  const std::string path = p.str("wallet", ""), account = p.str("account", "");
  p.done();
  if (path.empty()) throw RpcError("NO_WALLET", true, "wallet_info: give \"wallet\"");
  const auto s = wallets.get(path, account);
  return {{"pubkey", s->key.getPublicKeyHexStr()},
          {"accountId", hashPrefixToString(Account::getMapKey(s->key.getPublicKeyAsHash()))},
          {"home", "/h/" + s->key.getPublicKeyHexStr() + "/"},
          {"algorithm", s->key.getAlgorithm() == KeyAlgo::SECP256K1 ? "secp256k1" : "ed25519"},
          {"keys", s->wallet.size()}};
}

int serve(std::streambuf& in, Replies& replies) {
  // The gate outlives the sessions, whose jobs leave it.
  Gate gate;
  SessionPool pool;
  Wallets wallets;
  std::string line;
  while (replies.good()) {
    json::value id = nullptr;
    try {
      const Read r = readLine(in, line);
      if (r == Read::End) break;
      if (r == Read::TooLong)
        throw RpcError("LINE_TOO_LONG", true,
                       "a request has at most " + std::to_string(kMaxLine) + " bytes");
      if (line.find_first_not_of(" \t\r") == std::string::npos) continue;

      boost::system::error_code ec;
      json::value v = json::parse(line, ec);
      if (ec) throw RpcError("BAD_JSON", true, "not JSON: " + ec.message());
      const size_t bytes = line.size();
      std::string().swap(line);   // a large request is in `v` now
      json::object* req = v.if_object();
      if (!req) throw RpcError("BAD_REQUEST", true, "a request is a JSON object");
      const json::value* rid = req->if_contains("id");
      if (!rid || !(rid->is_string() || rid->is_int64() || rid->is_uint64()))
        throw RpcError("BAD_REQUEST", true, "\"id\" must be an integer or a string");
      id = *rid;
      const json::value* method = req->if_contains("method");
      if (!method || !method->is_string())
        throw RpcError("BAD_REQUEST", true, "\"method\" must be a string");
      const std::string name = json::value_to<std::string>(*method);
      json::object args;
      if (json::value* a = req->if_contains("params"); a && !a->is_null()) {
        if (!a->is_object()) throw RpcError("BAD_REQUEST", true, "\"params\" must be an object");
        args = std::move(a->get_object());
      }
      auto params = std::make_shared<Params>(std::move(args));

      if (name == "version") { replies.ok(id, version(*params)); continue; }
      if (name == "wallet_info") { replies.ok(id, walletInfo(*params, wallets)); continue; }
      if (name == "close_sessions") {
        params->done();
        replies.ok(id, {{"closed", pool.closeAll()}});
        continue;
      }
      if (name == "_test_quiet") {   // for tests, so `version` does not list it
        params->done();
        pool.testMakeQuiet();
        replies.ok(id, json::object{});
        continue;
      }
      if (name == "shutdown") {
        params->done();
        stopMining = true;
        pool.closeAll();   // the requests before this one get their replies first
        replies.ok(id, json::object{});
        break;
      }
      const Method* m = findMethod(name);
      if (!m) throw RpcError("UNKNOWN_METHOD", true, "no method \"" + name + "\"");
      Context ctx;
      const SessionKey key = sessionKey(*params, *m, wallets, ctx);
      const auto timeout = std::chrono::milliseconds(
        std::max<uint64_t>(1, params->num("timeout_ms", m->timeoutMs, kMaxTimeoutMs)));

      Session& session = pool.get(key);
      auto lease = std::make_shared<GateLease>(gate, bytes);
      session.post([lease = std::move(lease), &replies, id, m, params, timeout, ctx](Session& s) mutable {
        try {
          ctx.deadline = Clock::now() + timeout;
          s.begin(std::move(ctx));
          replies.ok(id, m->run(s, *params));
        } catch (const RpcError& e) {
          replies.error(id, e);
        } catch (const std::exception& e) {
          replies.error(id, RpcError("INTERNAL", false, e.what()));
        } catch (...) {
          replies.error(id, RpcError("INTERNAL", false, "unknown exception"));
        }
      });
    } catch (const RpcError& e) {
      replies.error(id, e);
    } catch (const std::exception& e) {
      replies.error(id, RpcError("INTERNAL", true, e.what()));
    }
  }
  if (!replies.good()) stopMining = true;   // the caller is gone
  pool.closeAll();
  return 0;
}

// Send std::cout to stderr while the program serves. The log goes to std::cout,
// and stdout is for the replies only.
class CoutToStderr {
public:
  CoutToStderr() : old_(std::cout.rdbuf(std::cerr.rdbuf())) {}
  ~CoutToStderr() { std::cout.rdbuf(old_); }
  CoutToStderr(const CoutToStderr&) = delete;
  CoutToStderr& operator=(const CoutToStderr&) = delete;
  std::streambuf* stdoutBuf() const { return old_; }

private:
  std::streambuf* old_;
};

}  // namespace

CLI::App* addRpcCommand(CLI::App& app) {
  auto* cmd = app.add_subcommand("rpc", "Answer JSON requests on stdin, for a program");
  cmd->footer(
    "Each line on stdin is a request, and each line on stdout is a reply:\n"
    "  {\"id\": 1, \"method\": \"ping\", \"params\": {\"server\": \"host:53830\"}}\n"
    "  {\"id\": 1, \"ok\": true, \"result\": {...}}\n"
    "  {\"id\": 1, \"ok\": false, \"error\": {\"code\": \"...\", \"pre_exec\": true, \"message\": \"...\"}}\n"
    "Each request names its server and, to sign, its wallet file. The --server, --wallet and\n"
    "--actor options, $CESH_WALLET and ~/.cesh are not used. The end of stdin ends the program.\n"
    "`cesh man rpc` has all the methods. An interactive stream to a program is `cesh dial`.");
  return cmd;
}

int runRpc() {
  // ceslib's handler only sets a flag, and this program waits in a read.
  std::signal(SIGINT, SIG_DFL);
  std::signal(SIGTERM, SIG_DFL);
#ifdef SIGPIPE
  std::signal(SIGPIPE, SIG_IGN);   // a write fails instead, and the loop ends
#endif
  ces::platform::setStdinBinary();
  ces::platform::setStdoutBinary();
  stopMining = false;
  CoutToStderr guard;
  Replies replies(guard.stdoutBuf());
  return serve(*std::cin.rdbuf(), replies);
}
