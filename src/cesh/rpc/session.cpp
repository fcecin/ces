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

// ---- Session: the queue ----

Session::Session(SessionKey key) : key_(std::move(key)), thread_([this] { run(); }) {}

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

void Session::closeAll() {
  auto close = [](auto& link) {
    if (link.plex) link.plex->disconnect();
    link.client.reset();
    link.plex.reset();
  };
  close(file_);
  close(compute_);
  close(think_);
  close(mail_);
  linkPort_ = 0;
  main_.reset();
  miner_.reset();
}

void Session::begin(Context ctx) {
  ctx_ = std::move(ctx);
  // The links go to one rpc port. The request can name another one.
  if (linkPort_ != 0 && ctx_.rpcPort != 0 && ctx_.rpcPort != linkPort_) closeAll();
}

const Wallet& Session::wallet() const {
  static const Wallet none;
  return ctx_.signer ? ctx_.signer->wallet : none;
}

const KeyPair& Session::signer() const {
  if (!ctx_.signer) throw RpcError("NO_WALLET", true, "this method signs: give \"wallet\"");
  return ctx_.signer->key;
}

void Session::checkServerKey(const std::string& got) const {
  if (ctx_.serverKey.empty() || ctx_.serverKey == got) return;
  throw RpcError("SERVER_KEY_MISMATCH", true,
                 key_.host + ":" + std::to_string(key_.port) + " has the key " + got +
                   ", not the \"server_key\" of the request");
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
  checkServerKey(minx::hashToString(cc->getServerKey()));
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
  signer();
  if (minerCacheOnly_ != cacheOnly) miner_.reset();
  minerCacheOnly_ = cacheOnly;
  reconnect(miner_, !cacheOnly);   // a solution can take longer than kQuiet
  return *miner_;
}

uint8_t Session::open(std::unique_ptr<CesPlexClient>& plex, Clock::time_point used,
                      const char* protocol) {
  if (plex) {
    checkServerKey(linkServerKey_);
    plex->channel()->setDeadline(ctx_.deadline);
    if (Clock::now() - used >= kQuiet) plex->channel()->markDirty();
    return CES_OK;
  }
  const KeyPair& kp = signer();
  uint16_t port = ctx_.rpcPort;
  std::string serverKey = ctx_.serverKey;
  if (port == 0 || serverKey.empty()) {
    if (port == 0) port = main().getServerRpcPort();
    // A server that was starting at the last handshake can have one now.
    if (port == 0) port = handshake().getServerRpcPort();
    serverKey = minx::hashToString(main().getServerKey());
  }
  if (port == 0)
    throw RpcError("DISABLED", true, "the server announces no rpc port, so it has no " +
                                       std::string(protocol));
  minx::Hash expected;
  minx::stringToHash(expected, serverKey);
  auto fresh = std::make_unique<CesPlexClient>();
  fresh->setServerPubkey(expected);
  fresh->setDeadline(ctx_.deadline);
  const uint8_t rc = fresh->connect(key_.host, port, protocol, kp);
  if (rc != CES_OK) {
    fresh->disconnect();
    // Nothing was sent, so this is never an unknown outcome.
    if (rc == CES_ERROR_UNREACHABLE) return rc;
    fail(std::string("cannot open ") + protocol, rc, true);
  }
  plex = std::move(fresh);
  linkPort_ = port;
  linkServerKey_ = serverKey;
  return CES_OK;
}

// ---- SessionPool ----

Session& SessionPool::get(const SessionKey& key) {
  if (auto it = sessions_.find(key); it != sessions_.end()) return *it->second;
  while (sessions_.size() >= kMaxSessions) {
    auto lru = sessions_.end();
    for (auto it = sessions_.begin(); it != sessions_.end(); ++it)
      if (!it->second->busy() &&
          (lru == sessions_.end() || it->second->lastUsed() < lru->second->lastUsed()))
        lru = it;
    if (lru != sessions_.end()) sessions_.erase(lru);
    // Each request has a deadline, so a session gets idle.
    else std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  return *sessions_.emplace(key, std::make_unique<Session>(key)).first->second;
}

size_t SessionPool::closeAll() {
  const size_t n = sessions_.size();
  sessions_.clear();
  return n;
}

}  // namespace ces::rpc
