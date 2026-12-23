// The sessions of `cesh rpc`.
//
// A session is one signer on one server. It keeps the connections open between
// requests, and one thread runs its requests one at a time, in the order that
// they came. So two signed operations of one key never race for a nonce.
// Requests of different sessions run at the same time.

#pragma once

#include "rpc/lua_http.h"

#include <ces/cesplex/session.h>
#include <ces/l2/compute_client.h>
#include <ces/l2/file_client.h>
#include <ces/l2/mail_client.h>
#include <ces/l2/think_client.h>
#include <ces/util/wallet.h>

#include <boost/json.hpp>

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <exception>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <tuple>
#include <utility>

namespace ces::rpc {

using Clock = std::chrono::steady_clock;

// A request that failed. `preExec` is true when the request changed nothing and
// charged nothing but a query fee, so the caller can send it again. It is false
// when the request took effect, or when the outcome is not known.
struct RpcError : std::exception {
  std::string code;
  bool preExec;
  std::string message;
  RpcError(std::string c, bool pre, std::string m)
    : code(std::move(c)), preExec(pre), message(std::move(m)) {}
  const char* what() const noexcept override { return message.c_str(); }
};

// The name of a CES status without its "CES_ERROR_", as in the Lua `ces.err`.
std::string statusCode(uint8_t rc);

// True when `rc` says that the server refused the operation, or never got it.
bool refused(uint8_t rc);

// A failed operation as an error: `what` and the name of the status.
[[noreturn]] void fail(const std::string& what, uint8_t rc, bool preExec);

// The wallet of a request and the key that signs.
struct Signer {
  Wallet wallet;
  KeyPair key;
};

// The wallets that the requests name. It reads a file again only when the file
// changed. One thread uses it.
class Wallets {
public:
  // `account` is as in `cesh -a`, or "" for the first key. Throws BAD_WALLET.
  std::shared_ptr<const Signer> get(const std::string& path, const std::string& account);

private:
  struct Entry {
    std::filesystem::file_time_type time;
    std::shared_ptr<const Signer> signer;
  };
  std::map<std::pair<std::string, std::string>, Entry> entries_;
};

// Independent session lanes for one (server, signer).
// Main serializes signed L1/L2 ops (no nonce races).
// Mining is shared per (host, port) for the RandomX dataset.
// LuaHttp runs nonceless /ces/lua/1 HTTP-over-stream requests across bounded
// parallel slots so they never head-of-line block Main or each other.
enum class SessionLane : uint8_t {
  Main = 0,
  Mining = 1,
  LuaHttp = 2,
};

// One key on one server, however the request writes the key.
struct SessionKey {
  std::string host;
  uint16_t port = 0;
  std::string signer;       // the public key, or "" = no signer
  SessionLane lane = SessionLane::Main;
  uint8_t slot = 0;         // 0 for Main/Mining; 0..(kMaxLuaHttpSlots-1) for LuaHttp
  bool operator<(const SessionKey& o) const {
    return std::tie(host, port, signer, lane, slot) <
           std::tie(o.host, o.port, o.signer, o.lane, o.slot);
  }
};

// What a request says about its session.
struct Context {
  std::shared_ptr<const Signer> signer;   // null = no wallet
  std::string serverKey;                  // 64 hex that the server must have, or ""
  uint16_t rpcPort = 0;                   // 0 = the one that the server announces
  Clock::time_point deadline{};
};

// Shared TOFU server-key pins across all sessions (Main, Mining, LuaHttp slots)
// in one SessionPool. Protected by mutex; cleared only by SessionPool::closeAll().
class ServerKeyPins {
public:
  std::string get(const std::string& host, uint16_t port) const;
  // Verify `got` against the pinned key for (host, port), or pin it on first
  // contact. Returns empty string on match/pin, or the previously pinned key
  // on mismatch.
  std::string verifyOrPin(const std::string& host, uint16_t port,
                          const std::string& got);
  void clear();

private:
  mutable std::mutex mutex_;
  std::map<std::pair<std::string, uint16_t>, std::string> pins_;
};

class Session {
public:
  using Job = std::function<void(Session&)>;

  Session(SessionKey key, std::shared_ptr<ServerKeyPins> pins);
  ~Session();   // runs the jobs that wait, then closes the connections
  Session(const Session&) = delete;
  Session& operator=(const Session&) = delete;

  void post(Job job);
  bool busy() const;
  size_t pending() const;
  Clock::time_point lastUsed() const;

  // ---- For a job, on the thread of the session ----

  void begin(Context ctx);
  Clock::duration left() const { return ctx_.deadline - Clock::now(); }
  // Test hook: the connections look quiet for so long that their next use checks them.
  void testMakeQuiet() {
    mainUsed_ = file_.used = compute_.used = think_.used = mail_.used = lua_.used = {};
  }

  // The wallet, empty without one.
  const Wallet& wallet() const;
  // The signer. Throws NO_WALLET when the request named no wallet.
  const KeyPair& signer() const;
  std::string signerHex() const { return signer().getPublicKeyHexStr(); }

  // The client of the main port, with a handshake that is new enough for the
  // server to accept its ticket. Throws UNREACHABLE.
  CesClient& main();
  // The same, and always with a new handshake.
  CesClient& handshake();

  // Run one operation that only reads on the main port. A timeout can come from
  // a server that restarted, so it runs again one time after a new handshake.
  template <class Fn>
  uint8_t read(Fn&& fn) {
    const bool reused = main_ != nullptr;
    uint8_t rc = fn(main());
    if (rc == CES_ERROR_TIMEOUT && reused && left() > Clock::duration::zero())
      rc = fn(handshake());
    return rc;
  }

  // Run verbs of one service of the rpc port on its connection. When a kept
  // connection turns out to be dead, `fn` runs again one time on a new one:
  // always when nothing was sent, and with `readOnly` also when the outcome is
  // not known.
  template <class Fn>
  uint8_t file(bool readOnly, Fn&& fn) { return verbs(file_, "/ces/file/1", readOnly, fn); }
  template <class Fn>
  uint8_t compute(bool readOnly, Fn&& fn) { return verbs(compute_, "/ces/compute/1", readOnly, fn); }
  template <class Fn>
  uint8_t think(Fn&& fn) { return verbs(think_, "/ces/think/1", false, fn); }
  template <class Fn>
  uint8_t mail(Fn&& fn) { return verbs(mail_, "/ces/mail/1", false, fn); }

  // Run one /ces/lua/1 HTTP-over-stream request on this session's persistent
  // UDP/RUDP transport.
  LuaHttpResponse luaHttp(const LuaHttpRequest& req);

  // The client that mines. It keeps the RandomX dataset between requests.
  CesClient& miner(bool cacheOnly);

private:
  template <class Client>
  struct Link {
    std::unique_ptr<CesPlexClient> plex;   // the socket and the channel
    std::unique_ptr<Client> client;        // the verbs on that channel
    Clock::time_point used{};
    uint16_t requestedRpcPort = 0;         // ctx_.rpcPort at open (0 = announced)
    uint16_t actualRpcPort = 0;            // bound port used by this link
    std::string serverKey;                 // verified server key of this link
  };

  template <class Client>
  void closeLink(Link<Client>& link) {
    if (link.plex) link.plex->disconnect();
    link.client.reset();
    link.plex.reset();
    link.requestedRpcPort = 0;
    link.actualRpcPort = 0;
    link.serverKey.clear();
  }

  struct LuaLink {
    std::unique_ptr<LuaHttpClient> client;
    Clock::time_point used{};
    uint16_t requestedRpcPort = 0;
    uint16_t actualRpcPort = 0;
    std::string serverKey;
  };

  void closeLua();

  // Connect, or make sure that a connection that was quiet is still good.
  uint8_t open(std::unique_ptr<CesPlexClient>& plex, Clock::time_point used,
               uint16_t& requestedPort, uint16_t& actualPort,
               std::string& linkKey, const char* protocol, bool& reused);
  // A new client of the main port, connected. Throws UNREACHABLE.
  std::unique_ptr<CesClient> dial(bool useDataset);
  void reconnect(std::unique_ptr<CesClient>& cc, bool useDataset);
  // Throws SERVER_KEY_MISMATCH when the key differs from ctx_.serverKey or
  // the session's TOFU-pinned key; pins the key on first contact.
  void checkServerKey(const std::string& got);
  void closeAll();
  void run();

  template <class Client, class Fn>
  uint8_t verbs(Link<Client>& link, const char* protocol, bool readOnly, Fn&& fn) {
    for (bool first = true;; first = false) {
      if (link.plex && link.requestedRpcPort != ctx_.rpcPort) closeLink(link);
      bool reused = false;
      uint8_t rc = open(link.plex, link.used, link.requestedRpcPort,
                        link.actualRpcPort, link.serverKey, protocol, reused);
      if (rc == CES_OK) {
        if (!link.client) {
          link.client = std::make_unique<Client>();
          link.client->attach(*link.plex->channel());
        }
        // A read on a kept connection keeps time for its second try.
        if (first && reused && readOnly) link.plex->channel()->setDeadline(ctx_.deadline, left() / 4);
        else link.plex->channel()->setDeadline(ctx_.deadline);
        rc = fn(*link.client);
        link.used = Clock::now();
        if (rc == CES_ERROR_INTERNAL && link.plex &&
            link.plex->lastBindError() == BindError::WrongServer) {
          const uint16_t port = link.actualRpcPort;
          closeLink(link);
          throw RpcError("SERVER_KEY_MISMATCH", true,
                         key_.host + ":" + std::to_string(port) +
                           " has another key than expected");
        }
      }
      const bool dead = rc == CES_ERROR_UNREACHABLE ||
                        (readOnly && (rc == CES_ERROR_CONNECTION_LOST || rc == CES_ERROR_TIMEOUT));
      if (!first || !reused || !dead || left() <= Clock::duration::zero()) return rc;
      closeAll();   // the server can have a new rpc port too
    }
  }

  const SessionKey key_;
  Context ctx_;                // of the request that runs

  std::unique_ptr<CesClient> main_;
  Clock::time_point mainUsed_{};
  std::unique_ptr<CesClient> miner_;
  bool minerCacheOnly_ = false;
  // Shared TOFU server-key store owned by SessionPool (reset only by
  // SessionPool::closeAll()).
  std::shared_ptr<ServerKeyPins> pins_;
  Link<CesFileClient> file_;
  Link<CesComputeClient> compute_;
  Link<CesThinkClient> think_;
  Link<CesMailClient> mail_;
  LuaLink lua_;

  mutable std::mutex mutex_;   // guards the members below
  std::condition_variable wake_;
  std::deque<Job> jobs_;
  bool running_ = false;
  bool stop_ = false;
  Clock::time_point lastUsed_ = Clock::now();
  std::thread thread_;         // the last member: it uses all the others
};

// All the sessions. One thread uses it.
class SessionPool {
public:
  // The session of `key`, new or kept. At kMaxSessions it closes the idle session
  // that was used least recently, and it waits for one when all are busy.
  Session& get(const SessionKey& key);
  // Wait until the jobs so far are done, then close each session. Returns how
  // many there were.
  size_t closeAll();
  // Test hook: Session::testMakeQuiet in each session, before its next request.
  void testMakeQuiet();

  static constexpr size_t kMaxSessions = 32;
  static constexpr size_t kMaxLuaHttpSessions = 16;
  static constexpr uint8_t kMaxLuaHttpSlots = 8;

private:
  std::shared_ptr<ServerKeyPins> pins_ = std::make_shared<ServerKeyPins>();
  std::map<SessionKey, std::unique_ptr<Session>> sessions_;
};

}  // namespace ces::rpc
