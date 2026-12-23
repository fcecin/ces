#include "rpc/session.h"

#include <ces/types.h>
#include <ces/util/resolver.h>

#include <algorithm>
#include <cstring>

namespace ces::rpc {

namespace {

// After this quiet time the server can have restarted, or it can have closed the
// channel. So the next request makes a new handshake or bind first. It costs one
// or two round trips, and then no operation goes to a dead connection, where its
// outcome would not be known.
constexpr auto kQuiet = std::chrono::seconds(2);

// An idle session closes its sockets and stops their timers after this time. The
// next request opens them again.
constexpr auto kIdleClose = std::chrono::seconds(60);

constexpr int kTries = 3;

// The wait for one datagram. An operation on the main port can take three round
// trips (ticket, nonce, operation) of kTries datagrams each.
int retryMs(Clock::duration left) {
  const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(left).count();
  return static_cast<int>(std::clamp<int64_t>(ms / (3 * kTries), 50, 3000));
}

}  // namespace

std::string statusCode(uint8_t rc) {
  std::string name = errorString(rc);
  for (const std::string prefix : {"CES_", "ERROR_"})
    if (name.rfind(prefix, 0) == 0) name.erase(0, prefix.size());
  return name;
}

bool refused(uint8_t rc) {
  return rc != CES_ERROR_TIMEOUT && rc != CES_ERROR_CONNECTION_LOST && rc != CES_ERROR_INTERNAL;
}

void fail(const std::string& what, uint8_t rc, bool preExec) {
  throw RpcError(statusCode(rc), preExec, what + ": " + errorString(rc));
}

std::shared_ptr<const Signer> Wallets::get(const std::string& path, const std::string& account) {
  namespace fs = std::filesystem;
  std::error_code ec;
  fs::path file(path);
  if (fs::is_directory(file, ec)) file /= "CESH_WALLET";   // as `cesh -r`
  const auto time = fs::last_write_time(file, ec);
  if (ec) throw RpcError("BAD_WALLET", true, "cannot read the wallet " + file.string());
  const auto id = std::make_pair(file.string(), account);
  if (auto it = entries_.find(id); it != entries_.end() && it->second.time == time)
    return it->second.signer;
  try {
    auto s = std::make_shared<Signer>();
    s->wallet.loadFromFile(file);
    s->key = s->wallet.resolveActor(account);
    entries_[id] = {time, s};
    return s;
  } catch (const std::exception& e) {
    throw RpcError("BAD_WALLET", true, e.what());
  }
}

// ---- ServerKeyPins ----

std::string ServerKeyPins::get(const std::string& host, uint16_t port) const {
  std::lock_guard lk(mutex_);
  auto it = pins_.find({host, port});
  return it == pins_.end() ? std::string() : it->second;
}

std::string ServerKeyPins::verifyOrPin(const std::string& host, uint16_t port,
                                       const std::string& got) {
  std::lock_guard lk(mutex_);
  auto [it, inserted] = pins_.emplace(std::make_pair(host, port), got);
  if (inserted || it->second == got) return {};
  return it->second;
}

void ServerKeyPins::clear() {
  std::lock_guard lk(mutex_);
  pins_.clear();
}

// ---- Session: the queue ----

Session::Session(SessionKey key, std::shared_ptr<ServerKeyPins> pins)
  : key_(std::move(key)), pins_(std::move(pins)), thread_([this] { run(); }) {}

Session::~Session() {
  {
    std::lock_guard lk(mutex_);
    stop_ = true;
  }
  wake_.notify_all();
  thread_.join();
}

void Session::post(Job job) {
  {
    std::lock_guard lk(mutex_);
    jobs_.push_back(std::move(job));
    lastUsed_ = Clock::now();
  }
  wake_.notify_all();
}

bool Session::busy() const {
  std::lock_guard lk(mutex_);
  return running_ || !jobs_.empty();
}

size_t Session::pending() const {
  std::lock_guard lk(mutex_);
  return jobs_.size() + (running_ ? 1u : 0u);
}

Clock::time_point Session::lastUsed() const {
  std::lock_guard lk(mutex_);
  return lastUsed_;
}

void Session::run() {
  std::unique_lock lk(mutex_);
  for (;;) {
    auto work = [this] { return stop_ || !jobs_.empty(); };
    if (!wake_.wait_for(lk, kIdleClose, work)) {
      lk.unlock();
      closeAll();
      lk.lock();
      wake_.wait(lk, work);
    }
    if (jobs_.empty()) break;   // stop_
    Job job = std::move(jobs_.front());
    jobs_.pop_front();
    running_ = true;
    lk.unlock();
    job(*this);
    job = nullptr;
    lk.lock();
    running_ = false;
    lastUsed_ = Clock::now();
  }
  lk.unlock();
  closeAll();
}

// ---- Session: the connections ----

void Session::closeLua() {
  if (lua_.client) lua_.client->close();
  lua_.client.reset();
  lua_.requestedRpcPort = 0;
  lua_.actualRpcPort = 0;
  lua_.serverKey.clear();
}

void Session::closeAll() {
  closeLink(file_);
  closeLink(compute_);
  closeLink(think_);
  closeLink(mail_);
  closeLua();
  main_.reset();
  miner_.reset();
}

void Session::begin(Context ctx) {
  ctx_ = std::move(ctx);
}

const Wallet& Session::wallet() const {
  static const Wallet none;
  return ctx_.signer ? ctx_.signer->wallet : none;
}

const KeyPair& Session::signer() const {
  if (!ctx_.signer) throw RpcError("NO_WALLET", true, "this method signs: give \"wallet\"");
  return ctx_.signer->key;
}

void Session::checkServerKey(const std::string& got) {
  if (!ctx_.serverKey.empty() && ctx_.serverKey != got) {
    throw RpcError("SERVER_KEY_MISMATCH", true,
                   key_.host + ":" + std::to_string(key_.port) + " has the key " + got +
                     ", not the \"server_key\" of the request");
  }
  const std::string prev = pins_->verifyOrPin(key_.host, key_.port, got);
  if (!prev.empty()) {
    throw RpcError("SERVER_KEY_MISMATCH", true,
                   key_.host + ":" + std::to_string(key_.port) + " changed its key from " +
                     prev + " to " + got);
  }
}

std::unique_ptr<CesClient> Session::dial(bool useDataset) {
  try {
    auto cc = std::make_unique<CesClient>(Resolver::resolveUdp(key_.host, key_.port), useDataset);
    cc->setTries(kTries);
    cc->setRetryIntervalMs(retryMs(left()));
    if (ctx_.signer) cc->setKey(ctx_.signer->key);
    if (cc->start(0) && cc->connect()) return cc;
  } catch (const std::exception& e) {
    throw RpcError("UNREACHABLE", true, e.what());
  }
  throw RpcError("UNREACHABLE", true,
                 "no reply from " + key_.host + ":" + std::to_string(key_.port));
}

// Make a new handshake on `cc`, or a new client when it does not answer.
void Session::reconnect(std::unique_ptr<CesClient>& cc, bool useDataset) {
  if (cc) {
    cc->setRetryIntervalMs(retryMs(left()));
    if (!cc->connect()) cc.reset();
  }
  if (!cc) cc = dial(useDataset);
  try {
    checkServerKey(minx::hashToString(cc->getServerKey()));
  } catch (...) {
    cc.reset();
    throw;
  }
}

CesClient& Session::main() {
  if (!main_ || Clock::now() - mainUsed_ >= kQuiet) return handshake();
  checkServerKey(minx::hashToString(main_->getServerKey()));
  main_->setRetryIntervalMs(retryMs(left()));
  mainUsed_ = Clock::now();
  return *main_;
}

CesClient& Session::handshake() {
  reconnect(main_, /*useDataset=*/false);   // the dataset is for mining only
  mainUsed_ = Clock::now();
  return *main_;
}

CesClient& Session::miner(bool cacheOnly) {
  const KeyPair& kp = signer();
  if (minerCacheOnly_ != cacheOnly) miner_.reset();
  minerCacheOnly_ = cacheOnly;
  if (miner_) miner_->setKey(kp);
  reconnect(miner_, !cacheOnly);   // a solution can take longer than kQuiet
  return *miner_;
}

uint8_t Session::open(std::unique_ptr<CesPlexClient>& plex, Clock::time_point used,
                      uint16_t& requestedPort, uint16_t& actualPort,
                      std::string& linkKey, const char* protocol, bool& reused) {
  if (plex) {
    checkServerKey(linkKey);
    plex->channel()->setDeadline(ctx_.deadline);
    if (Clock::now() - used >= kQuiet) plex->channel()->markDirty();
    reused = true;
    return CES_OK;
  }
  reused = false;
  const KeyPair& kp = signer();
  uint16_t port = ctx_.rpcPort;
  std::string serverKey = ctx_.serverKey;
  const std::string pinned = pins_->get(key_.host, key_.port);
  if (!serverKey.empty() && !pinned.empty() && serverKey != pinned) {
    throw RpcError("SERVER_KEY_MISMATCH", true,
                   key_.host + ":" + std::to_string(key_.port) + " has the key " +
                     pinned + ", not the \"server_key\" of the request");
  }
  if (serverKey.empty() && !pinned.empty()) {
    serverKey = pinned;
  }
  bool refreshedMain = false;
  if (port == 0 || serverKey.empty()) {
    if (port == 0) port = main().getServerRpcPort();
    // A server that was starting at the last handshake can have one now.
    if (port == 0) {
      port = handshake().getServerRpcPort();
      refreshedMain = true;
    }
    if (serverKey.empty()) serverKey = minx::hashToString(main().getServerKey());
  }
  if (port == 0)
    throw RpcError("DISABLED", true, "the server announces no rpc port, so it has no " +
                                       std::string(protocol));
  auto tryConnect = [&](uint16_t targetPort, std::unique_ptr<CesPlexClient>& outFresh) -> uint8_t {
    minx::Hash expected;
    minx::stringToHash(expected, serverKey);
    auto fresh = std::make_unique<CesPlexClient>();
    fresh->setServerPubkey(expected);
    fresh->setDeadline(ctx_.deadline);
    uint8_t rc = CES_ERROR_UNREACHABLE;
    try {
      rc = fresh->connect(key_.host, targetPort, protocol, kp);
    } catch (const std::exception& e) {   // no free descriptor, as in dial()
      throw RpcError("UNREACHABLE", true, e.what());
    }
    if (rc != CES_OK) {
      const BindError bindErr = fresh->lastBindError();
      fresh->disconnect();
      if (bindErr == BindError::WrongServer) {
        throw RpcError("SERVER_KEY_MISMATCH", true,
                       key_.host + ":" + std::to_string(targetPort) +
                         " has another key than expected");
      }
      return rc;
    }
    outFresh = std::move(fresh);
    return CES_OK;
  };
  std::unique_ptr<CesPlexClient> fresh;
  uint8_t rc = tryConnect(port, fresh);
  // If an announced rpc port came from a cached main handshake and the server
  // restarted on a new rpc port within kQuiet, re-handshake once to get it.
  if (rc == CES_ERROR_UNREACHABLE && ctx_.rpcPort == 0 && !refreshedMain &&
      left() > Clock::duration::zero()) {
    const uint16_t freshPort = handshake().getServerRpcPort();
    if (freshPort != 0 && freshPort != port) {
      port = freshPort;
      rc = tryConnect(port, fresh);
    }
  }
  if (rc != CES_OK) {
    // Nothing was sent, so this is never an unknown outcome.
    if (rc == CES_ERROR_UNREACHABLE) return rc;
    fail(std::string("cannot open ") + protocol, rc, true);
  }
  checkServerKey(serverKey);
  plex = std::move(fresh);
  requestedPort = ctx_.rpcPort;
  actualPort = port;
  linkKey = serverKey;
  return CES_OK;
}

LuaHttpResponse Session::luaHttp(const LuaHttpRequest& req) {
  for (bool first = true;; first = false) {
    if (lua_.client && lua_.requestedRpcPort != ctx_.rpcPort) closeLua();

    uint16_t port = ctx_.rpcPort;
    std::string serverKey = ctx_.serverKey;
    const std::string pinned = pins_->get(key_.host, key_.port);
    if (!serverKey.empty() && !pinned.empty() && serverKey != pinned) {
      throw RpcError("SERVER_KEY_MISMATCH", true,
                     key_.host + ":" + std::to_string(key_.port) + " has the key " +
                       pinned + ", not the \"server_key\" of the request");
    }
    if (serverKey.empty() && !pinned.empty()) {
      serverKey = pinned;
    }

    const bool reused = lua_.client != nullptr && lua_.actualRpcPort != 0 &&
                        !lua_.serverKey.empty() &&
                        (port == 0 || port == lua_.actualRpcPort);
    bool refreshedMain = false;

    if (reused && Clock::now() - lua_.used < kQuiet) {
      checkServerKey(lua_.serverKey);
      port = lua_.actualRpcPort;
      serverKey = lua_.serverKey;
    } else {
      if (port == 0 || serverKey.empty()) {
        if (port == 0) port = main().getServerRpcPort();
        if (port == 0) {
          port = handshake().getServerRpcPort();
          refreshedMain = true;
        }
        if (serverKey.empty()) serverKey = minx::hashToString(main().getServerKey());
      }
      if (port == 0)
        throw RpcError("DISABLED", true,
                       "the server announces no rpc port, so it has no /ces/lua/1");
    }

    if (!lua_.client) lua_.client = std::make_unique<LuaHttpClient>();
    const std::string startErr = lua_.client->ensureStarted(key_.host, port);
    if (!startErr.empty()) {
      closeLua();
      throw RpcError("UNREACHABLE", true, startErr);
    }

    minx::Hash expected;
    minx::stringToHash(expected, serverKey);

    LuaHttpRequest r = req;
    r.deadline = ctx_.deadline;
    const auto now = Clock::now();
    const auto rem = ctx_.deadline > now ? ctx_.deadline - now : Clock::duration::zero();
    if (first && reused && ctx_.rpcPort == 0 && !refreshedMain) {
      const auto step = std::min<Clock::duration>(
          std::max<Clock::duration>(rem / 4, std::chrono::milliseconds(500)),
          std::chrono::seconds(10));
      r.bindDeadline = std::min(ctx_.deadline, now + step);
    } else {
      r.bindDeadline = std::min(ctx_.deadline, now + std::chrono::seconds(10));
    }

    LuaHttpResponse resp = lua_.client->exchange(signer(), expected, r);

    if (resp.bindFailed) {
      lua_.requestedRpcPort = 0;
      lua_.actualRpcPort = 0;
      lua_.serverKey.clear();
      lua_.used = {};
      if (resp.bindError == BindError::WrongServer) {
        closeLua();
        throw RpcError("SERVER_KEY_MISMATCH", true,
                       key_.host + ":" + std::to_string(port) +
                         " has another key than expected");
      }
      if (resp.bindError == BindError::Unreachable &&
          first && ctx_.rpcPort == 0 && !refreshedMain &&
          left() > Clock::duration::zero()) {
        closeAll();
        const uint16_t freshPort = handshake().getServerRpcPort();
        if (freshPort == 0)
          throw RpcError("DISABLED", true,
                         "the server announces no rpc port, so it has no /ces/lua/1");
        continue;
      }
      return resp;
    }

    checkServerKey(serverKey);
    lua_.requestedRpcPort = ctx_.rpcPort;
    lua_.actualRpcPort = port;
    lua_.serverKey = serverKey;
    lua_.used = Clock::now();
    return resp;
  }
}

// ---- SessionPool ----

Session& SessionPool::get(const SessionKey& key) {
  auto findIdleLru = [&](bool luaOnly) {
    auto lru = sessions_.end();
    for (auto it = sessions_.begin(); it != sessions_.end(); ++it) {
      if (luaOnly && it->first.lane != SessionLane::LuaHttp) continue;
      if (!it->second->busy() &&
          (lru == sessions_.end() || it->second->lastUsed() < lru->second->lastUsed()))
        lru = it;
    }
    return lru;
  };
  auto countLuaHttp = [&]() {
    size_t n = 0;
    for (const auto& [k, _] : sessions_)
      if (k.lane == SessionLane::LuaHttp) ++n;
    return n;
  };

  if (key.lane == SessionLane::LuaHttp) {
    Session* leastLoaded = nullptr;
    size_t leastPending = SIZE_MAX;
    uint8_t freeSlot = kMaxLuaHttpSlots;
    for (uint8_t s = 0; s < kMaxLuaHttpSlots; ++s) {
      SessionKey probe = key;
      probe.slot = s;
      auto it = sessions_.find(probe);
      if (it == sessions_.end()) {
        if (freeSlot == kMaxLuaHttpSlots) freeSlot = s;
        continue;
      }
      if (!it->second->busy()) return *it->second;
      const size_t p = it->second->pending();
      if (p < leastPending) {
        leastPending = p;
        leastLoaded = it->second.get();
      }
    }
    if (freeSlot < kMaxLuaHttpSlots) {
      if (leastLoaded != nullptr) {
        // Expanding a secondary LuaHttp slot for parallelism must never evict
        // Main/Mining sessions or block the stdin reader thread.
        if (countLuaHttp() >= kMaxLuaHttpSessions || sessions_.size() >= kMaxSessions) {
          auto lru = findIdleLru(/*luaOnly=*/true);
          if (lru == sessions_.end()) return *leastLoaded;
          sessions_.erase(lru);
        }
      } else {
        // First LuaHttp slot for this (host, port, signer): cap total LuaHttp
        // sessions at kMaxLuaHttpSessions so Main/Mining keep reserved slots.
        while (countLuaHttp() >= kMaxLuaHttpSessions) {
          auto lru = findIdleLru(/*luaOnly=*/true);
          if (lru != sessions_.end()) sessions_.erase(lru);
          else std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        while (sessions_.size() >= kMaxSessions) {
          auto lru = findIdleLru(/*luaOnly=*/true);
          if (lru == sessions_.end()) lru = findIdleLru(/*luaOnly=*/false);
          if (lru != sessions_.end()) sessions_.erase(lru);
          else std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
      }
      SessionKey created = key;
      created.slot = freeSlot;
      return *sessions_.emplace(created, std::make_unique<Session>(created, pins_)).first->second;
    }
    return *leastLoaded;
  }
  if (auto it = sessions_.find(key); it != sessions_.end()) return *it->second;
  while (sessions_.size() >= kMaxSessions) {
    auto lru = findIdleLru(/*luaOnly=*/false);
    if (lru != sessions_.end()) sessions_.erase(lru);
    // Each request has a deadline, so a session gets idle.
    else std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  return *sessions_.emplace(key, std::make_unique<Session>(key, pins_)).first->second;
}

void SessionPool::testMakeQuiet() {
  for (auto& [key, session] : sessions_)
    session->post([](Session& s) { s.testMakeQuiet(); });
}

size_t SessionPool::closeAll() {
  const size_t n = sessions_.size();
  sessions_.clear();
  pins_->clear();
  return n;
}

}  // namespace ces::rpc
