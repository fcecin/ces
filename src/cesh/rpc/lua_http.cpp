#include "rpc/lua_http.h"

#include "rpc/session.h"

#include <ces/buffer.h>
#include <ces/cesplex/wire.h>
#include <ces/ramfilestore.h>
#include <ces/util/helpers.h>
#include <ces/util/resolver.h>

#include <minx/blog.h>
#include <minx/minx.h>
#include <minx/rudp/rudp.h>
#include <minx/rudp/rudp_stream.h>
#include <minx/stdext.h>

#include <boost/asio/buffer.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/write.hpp>

#include <array>
#include <cstring>
#include <future>
#include <random>
#include <span>
#include <thread>

LOG_MODULE("cesh");

namespace ces::rpc {

namespace {

constexpr const char* kLuaProto = "/ces/lua/1";
constexpr uint8_t kVerbAttach       = 0x01;
constexpr uint8_t kVerbAttachByName = 0x02;
constexpr uint32_t kMaxGreeting     = 1u << 20;

uint64_t nowMicros() {
  return static_cast<uint64_t>(
    std::chrono::duration_cast<std::chrono::microseconds>(
      std::chrono::system_clock::now().time_since_epoch()).count());
}

class NoopMinxListener : public minx::MinxListener {};

class LuaRudpListener : public minx::Rudp::Listener {
public:
  void setMinx(minx::Minx* m) { minx_ = m; }
  void onSend(const minx::SockAddr& peer,
              const minx::Bytes& bytes) override {
    if (!minx_) return;
    try {
      minx_->sendExtension(peer, bytes);
    } catch (const std::exception&) {
      // Socket closed during teardown.
    }
  }

private:
  minx::Minx* minx_ = nullptr;
};

bool verifyAttachTrailer(uint8_t status, uint8_t verb,
                         std::span<const uint8_t> preamble,
                         uint64_t expectedReqSigHash,
                         const minx::Hash& serverPk,
                         const uint8_t* tail) {
  constexpr size_t kReqSigHashOff = ces::CES_PLEX_TIME_US_SIZE;
  constexpr size_t kDigestOff =
      kReqSigHashOff + ces::CES_PLEX_REQ_SIG_HASH_SIZE;
  constexpr size_t kSigOff = kDigestOff + ces::CES_PLEX_SHA256_SIZE;

  const uint64_t timeUs = ces::Buffer::peek<uint64_t>(tail);
  const uint64_t gotReqSigHash =
      ces::Buffer::peek<uint64_t>(tail + kReqSigHashOff);
  if (gotReqSigHash != expectedReqSigHash) {
    LOGERROR << "lua_http: attach response req_sig_hash mismatch";
    return false;
  }

  std::array<uint8_t, ces::CES_PLEX_SHA256_SIZE> claimedHash{};
  std::memcpy(claimedHash.data(), tail + kDigestOff, claimedHash.size());
  Signature sig{};
  std::memcpy(sig.data(), tail + kSigOff, sig.size());

  ces::Buffer hashIn(ces::CES_PLEX_STATUS_SIZE + ces::CES_PLEX_VERB_SIZE +
                     preamble.size() + ces::CES_PLEX_TIME_US_SIZE +
                     ces::CES_PLEX_REQ_SIG_HASH_SIZE);
  hashIn.put<uint8_t>(status)
        .put<uint8_t>(verb)
        .putBytes(preamble)
        .put<uint64_t>(timeUs)
        .put<uint64_t>(gotReqSigHash);
  minx::Hash computed = ces::sha256(hashIn.data(), hashIn.size());

  if (std::memcmp(computed.data(), claimedHash.data(),
                  claimedHash.size()) != 0) {
    LOGERROR << "lua_http: attach response hash mismatch";
    return false;
  }
  PublicKey pk(serverPk);
  if (!pk.verifySignature(
        std::span<const uint8_t>(computed.data(), computed.size()), sig)) {
    LOGERROR << "lua_http: attach response sig verification FAILED";
    return false;
  }
  return true;
}

struct ExchangeState : std::enable_shared_from_this<ExchangeState> {
  std::shared_ptr<minx::RudpStream> stream;
  std::shared_ptr<boost::asio::steady_timer> timer;
  std::shared_ptr<std::promise<LuaHttpResponse>> promise;

  bool done = false;
  bool bindDone = false;
  bool attachSent = false;
  bool bytesSent = false;
  uint64_t timerGen = 0;

  uint8_t verb = 0;
  ces::Bytes preamble;
  ces::Bytes request;
  uint64_t maxResponseBytes = 0;
  uint64_t reqSigHash = 0;
  minx::Hash serverPk{};
  std::chrono::steady_clock::time_point deadline{};

  ces::Bytes response;
  std::array<uint8_t, 16 * 1024> readBuf{};

  void finish(LuaHttpResponse r) {
    if (done) return;
    done = true;
    if (timer) timer->cancel();
    if (stream) stream->close();
    promise->set_value(std::move(r));
  }

  void fail(uint8_t rc, bool preExec, std::string msg,
            std::string codeOverride = {}) {
    LuaHttpResponse r;
    r.ok = false;
    r.status = rc;
    r.code = std::move(codeOverride);
    r.preExec = preExec;
    r.message = std::move(msg);
    finish(std::move(r));
  }

  void failBind(BindError err) {
    LuaHttpResponse r;
    r.ok = false;
    r.bindFailed = true;
    r.bindError = err;
    r.preExec = true;
    switch (err) {
      case BindError::Unreachable: r.status = CES_ERROR_UNREACHABLE; break;
      case BindError::Rejected:    r.status = CES_ERROR_PROTO_REJECTED; break;
      case BindError::WrongServer:
      case BindError::BadReply:
      default:                     r.status = CES_ERROR_INTERNAL; break;
    }
    r.message = bindErrorText(err);
    finish(std::move(r));
  }

  void armTimer(std::chrono::steady_clock::time_point at) {
    if (!timer || done) return;
    const uint64_t gen = ++timerGen;
    timer->expires_at(at);
    auto self = shared_from_this();
    timer->async_wait([self, gen](const boost::system::error_code& ec) {
      if (ec || self->done || gen != self->timerGen) return;
      if (!self->bindDone) {
        self->failBind(BindError::Unreachable);
        return;
      }
      self->fail(CES_ERROR_TIMEOUT, !self->attachSent, "lua_http: timed out");
    });
  }

  void startReadLoop() {
    if (done || !stream) return;
    auto self = shared_from_this();
    auto strm = stream;
    strm->async_read_some(
        boost::asio::buffer(readBuf),
        [self, strm](const boost::system::error_code& ec, std::size_t n) {
          if (self->done) return;
          if (n > 0) {
            if (n > self->maxResponseBytes - self->response.size()) {
              self->fail(CES_ERROR_BAD_INPUT, false,
                         "lua_http: response exceeded max_response_bytes (" +
                           std::to_string(self->maxResponseBytes) + ")",
                         "TOO_BIG");
              return;
            }
            self->response.insert(self->response.end(),
                                  self->readBuf.data(),
                                  self->readBuf.data() + n);
          }
          if (ec) {
            const bool cleanEof =
                ec == boost::asio::error::eof ||
                strm->getCloseReason() == minx::Rudp::CloseReason::PEER_CLOSED;
            if (cleanEof) {
              LuaHttpResponse r;
              r.ok = true;
              r.status = CES_OK;
              r.body = std::move(self->response);
              self->finish(std::move(r));
              return;
            }
            self->fail(CES_ERROR_CONNECTION_LOST, false,
                       "lua_http read: " + ec.message());
            return;
          }
          self->startReadLoop();
        });
  }

  void startDataExchange() {
    if (done || !stream) return;
    bytesSent = true;
    startReadLoop();
    if (request.empty()) return;
    auto self = shared_from_this();
    auto strm = stream;
    boost::asio::async_write(
        *strm, boost::asio::buffer(request),
        [self, strm](const boost::system::error_code& ec, std::size_t) {
          if (self->done) return;
          if (ec) {
            const bool cleanEof =
                ec == boost::asio::error::eof ||
                strm->getCloseReason() == minx::Rudp::CloseReason::PEER_CLOSED;
            if (!cleanEof) {
              self->fail(CES_ERROR_CONNECTION_LOST, false,
                         "lua_http write: " + ec.message());
            }
          }
        });
  }
};

}  // namespace

class LuaHttpClient::Impl {
public:
  Impl() : listener_(std::make_unique<NoopMinxListener>()),
           rng_(std::random_device{}()) {}
  ~Impl() { close(); }

  std::string ensureStarted(const std::string& host, uint16_t rpcPort) {
    if (minx_ && host_ == host && rpcPort_ == rpcPort) return {};

    boost::asio::ip::udp::endpoint ep;
    try {
      ep = Resolver::resolveUdp(host, rpcPort);
    } catch (const std::exception& e) {
      return std::string("resolve(") + host + "): " + e.what();
    }
    auto addr = ep.address();
    if (addr.is_v4()) {
      addr = boost::asio::ip::make_address_v6(
          boost::asio::ip::v4_mapped, addr.to_v4());
    }
    peer_ = minx::SockAddr(addr, rpcPort);
    host_ = host;
    rpcPort_ = rpcPort;

    if (minx_) return {};

    minx::MinxConfig mc{};
    mc.instanceName = "luahttp";
    mc.randomXVMsToKeep = 0;
    mc.randomXInitThreads = 0;
    mc.trustLoopback = true;
    mc.recvBuffersSize = 1024;
    mc.spamFilterWidth = 1024;
    minx_ = std::make_unique<minx::Minx>(listener_.get(), mc);

    minx::RudpConfig rcfg{};
    rcfg.maxChannelsPerPeer = 8;
    rcfg.baseTickInterval = std::chrono::milliseconds(1);
    rudpListener_.setMinx(minx_.get());
    rudp_ = std::make_unique<minx::Rudp>(&rudpListener_, rcfg);

    {
      minx::MinxStdExtensions stdExt;
      stdExt.registerExtension(
          minx::Rudp::KEY_V0,
          [this](const minx::SockAddr& p, uint64_t key,
                 const minx::Bytes& payload) {
            if (rudp_) rudp_->onPacket(p, key, payload, nowMicros());
          });
      minx_->setExtensionHandler(std::move(stdExt).build());
    }

    boundPort_ = minx_->openSocket(
        boost::asio::ip::address_v6::any(), 0, netIO_, taskIO_);
    if (boundPort_ == 0) {
      rudp_.reset();
      minx_.reset();
      rudpListener_.setMinx(nullptr);
      return "failed to open local UDP socket";
    }

    netGuard_ = std::make_unique<WorkGuard>(netIO_.get_executor());
    taskGuard_ = std::make_unique<WorkGuard>(taskIO_.get_executor());
    netThread_ = std::thread([this]() {
      runGuardedThread([this] { netIO_.run(); }, "luaHttpNetIO");
    });
    taskThread_ = std::thread([this]() {
      runGuardedThread([this] { taskIO_.run(); }, "luaHttpTaskIO");
    });

    boost::asio::post(taskIO_, [this]() {
      tickTimer_ = std::make_shared<boost::asio::steady_timer>(taskIO_);
      scheduleTick();
    });
    return {};
  }

  void flushSends() {
    if (!netThread_.joinable()) return;
    for (int round = 0; round < 2 && !netIO_.stopped(); ++round) {
      auto done = std::make_shared<std::promise<void>>();
      auto fut = done->get_future();
      boost::asio::post(netIO_, [done] { done->set_value(); });
      if (fut.wait_for(std::chrono::seconds(1)) != std::future_status::ready)
        return;
    }
  }

  void close() {
    if (!minx_) return;
    if (taskThread_.joinable() && !taskIO_.stopped()) {
      auto done = std::make_shared<std::promise<void>>();
      auto fut = done->get_future();
      boost::asio::post(taskIO_, [this, done]() {
        if (tickTimer_) {
          tickTimer_->cancel();
          tickTimer_.reset();
        }
        done->set_value();
      });
      fut.wait_for(std::chrono::seconds(1));
    }
    flushSends();
    minx_->closeSocket(false);
    if (netGuard_) netGuard_->reset();
    if (taskGuard_) taskGuard_->reset();
    netIO_.stop();
    taskIO_.stop();
    if (netThread_.joinable()) netThread_.join();
    if (taskThread_.joinable()) taskThread_.join();
    tickTimer_.reset();
    rudp_.reset();
    minx_.reset();
    rudpListener_.setMinx(nullptr);
    netGuard_.reset();
    taskGuard_.reset();
    boundPort_ = 0;
    host_.clear();
    rpcPort_ = 0;
    netIO_.restart();
    taskIO_.restart();
  }

  LuaHttpResponse exchange(const KeyPair& signer,
                           const std::optional<minx::Hash>& expectedServerKey,
                           const LuaHttpRequest& req) {
    if (!minx_ || !rudp_) {
      LuaHttpResponse r;
      r.status = CES_ERROR_INTERNAL;
      r.preExec = true;
      r.message = "lua_http: transport not started";
      return r;
    }
    if (std::chrono::steady_clock::now() >= req.deadline) {
      LuaHttpResponse r;
      r.status = CES_ERROR_TIMEOUT;
      r.preExec = true;
      r.message = "lua_http: deadline expired";
      return r;
    }

    auto state = std::make_shared<ExchangeState>();
    state->promise = std::make_shared<std::promise<LuaHttpResponse>>();
    auto fut = state->promise->get_future();
    state->verb = req.byPid ? kVerbAttach : kVerbAttachByName;
    if (req.byPid) {
      ces::Buffer::put<uint64_t>(state->preamble, req.pid);
    } else {
      ces::Buffer::put<uint16_t>(
          state->preamble, static_cast<uint16_t>(req.target.size()));
      state->preamble.insert(state->preamble.end(),
                             req.target.begin(), req.target.end());
    }
    state->request = req.request;
    state->maxResponseBytes = req.maxResponseBytes;
    state->deadline = req.deadline;

    uint32_t chId = 0;
    while (chId == 0 || chId == lastChannelId_) chId = rng_();
    lastChannelId_ = chId;

    const minx::SockAddr peer = peer_;
    const auto bindAt = req.bindDeadline < req.deadline ? req.bindDeadline
                                                        : req.deadline;

    boost::asio::post(
        taskIO_,
        [this, state, peer, chId, signer, expectedServerKey, bindAt]() {
          rudp_->tick(nowMicros());
          state->timer = std::make_shared<boost::asio::steady_timer>(taskIO_);
          state->armTimer(bindAt);

          state->stream =
              std::make_shared<minx::RudpStream>(taskIO_.get_executor());
          if (!rudp_->registerChannel(peer, chId, state->stream)) {
            state->fail(CES_ERROR_INTERNAL, true,
                        "lua_http: registerChannel failed");
            return;
          }

          asyncClientBind(
              state->stream, kLuaProto, signer, expectedServerKey,
              [state, signer](BindError err, ServerHello hello,
                              BindDigest digest) {
                if (state->done) return;
                if (err != BindError::None) {
                  state->failBind(err);
                  return;
                }
                state->bindDone = true;
                state->serverPk = hello.serverPubkey;
                state->armTimer(state->deadline);

                Signature sig = ces::signPerOp(
                    signer, state->verb,
                    std::span<const uint8_t>(state->preamble.data(),
                                             state->preamble.size()),
                    digest);
                state->reqSigHash = ces::sigDedupHash(sig);

                auto wire = std::make_shared<ces::Bytes>();
                wire->reserve(CES_PLEX_VERB_SIZE + CES_PLEX_PREAMBLE_LEN_SIZE +
                              state->preamble.size() + sig.size());
                ces::Buffer::put<uint8_t>(*wire, state->verb);
                ces::Buffer::put<uint32_t>(
                    *wire, static_cast<uint32_t>(state->preamble.size()));
                wire->insert(wire->end(),
                             state->preamble.begin(), state->preamble.end());
                wire->insert(wire->end(), sig.begin(), sig.end());

                auto strm = state->stream;
                state->attachSent = true;
                boost::asio::async_write(
                    *strm, boost::asio::buffer(*wire),
                    [state, strm, wire](const boost::system::error_code& ec,
                                        std::size_t) {
                      if (state->done) return;
                      if (ec) {
                        state->fail(CES_ERROR_CONNECTION_LOST, false,
                                    "lua_http attach write: " + ec.message());
                        return;
                      }
                      auto stBuf = std::make_shared<std::array<uint8_t, 1>>();
                      boost::asio::async_read(
                          *strm, boost::asio::buffer(*stBuf),
                          [state, strm, stBuf](
                              const boost::system::error_code& ec2,
                              std::size_t) {
                            if (state->done) return;
                            if (ec2) {
                              state->fail(CES_ERROR_CONNECTION_LOST, false,
                                          "lua_http attach read: " +
                                            ec2.message());
                              return;
                            }
                            const uint8_t status = (*stBuf)[0];
                            if (status != CES_OK) {
                              auto tr = std::make_shared<ces::Bytes>(
                                  ces::CES_PLEX_RESP_TRAILER_SIZE);
                              boost::asio::async_read(
                                  *strm, boost::asio::buffer(*tr),
                                  [state, status, tr](
                                      const boost::system::error_code& ec3,
                                      std::size_t) {
                                    if (state->done) return;
                                    if (ec3) {
                                      state->fail(
                                          CES_ERROR_CONNECTION_LOST, false,
                                          "lua_http attach error trailer: " +
                                            ec3.message());
                                      return;
                                    }
                                    if (!verifyAttachTrailer(
                                            status, state->verb, {},
                                            state->reqSigHash, state->serverPk,
                                            tr->data())) {
                                      state->fail(
                                          CES_ERROR_INTERNAL, false,
                                          "lua_http: bad server signature");
                                      return;
                                    }
                                    state->fail(
                                        status, refused(status),
                                        "lua_http: " +
                                          std::string(errorString(status)));
                                  });
                              return;
                            }

                            auto head =
                                std::make_shared<std::array<uint8_t, 12>>();
                            boost::asio::async_read(
                                *strm, boost::asio::buffer(*head),
                                [state, strm, head](
                                    const boost::system::error_code& ec3,
                                    std::size_t) {
                                  if (state->done) return;
                                  if (ec3) {
                                    state->fail(CES_ERROR_CONNECTION_LOST, false,
                                                "lua_http attach head: " +
                                                  ec3.message());
                                    return;
                                  }
                                  const uint32_t greetingLen =
                                      ces::Buffer::peek<uint32_t>(
                                          std::span<const uint8_t>(
                                              head->data(), head->size()),
                                          8);
                                  if (greetingLen > kMaxGreeting) {
                                    state->fail(CES_ERROR_INTERNAL, false,
                                                "lua_http: greeting too large");
                                    return;
                                  }
                                  if (greetingLen > state->maxResponseBytes) {
                                    state->fail(
                                        CES_ERROR_BAD_INPUT, false,
                                        "lua_http: response exceeded "
                                        "max_response_bytes (" +
                                          std::to_string(
                                              state->maxResponseBytes) +
                                          ")",
                                        "TOO_BIG");
                                    return;
                                  }
                                  auto rest = std::make_shared<ces::Bytes>(
                                      static_cast<size_t>(greetingLen) +
                                      ces::CES_PLEX_RESP_TRAILER_SIZE);
                                  boost::asio::async_read(
                                      *strm, boost::asio::buffer(*rest),
                                      [state, head, greetingLen, rest](
                                          const boost::system::error_code& ec4,
                                          std::size_t) {
                                        if (state->done) return;
                                        if (ec4) {
                                          state->fail(
                                              CES_ERROR_CONNECTION_LOST, false,
                                              "lua_http attach trailer: " +
                                                ec4.message());
                                          return;
                                        }
                                        ces::Bytes respPre;
                                        respPre.reserve(head->size() +
                                                        greetingLen);
                                        respPre.insert(respPre.end(),
                                                       head->begin(),
                                                       head->end());
                                        if (greetingLen > 0) {
                                          respPre.insert(
                                              respPre.end(), rest->begin(),
                                              rest->begin() + greetingLen);
                                        }
                                        if (!verifyAttachTrailer(
                                                CES_OK, state->verb, respPre,
                                                state->reqSigHash,
                                                state->serverPk,
                                                rest->data() + greetingLen)) {
                                          state->fail(
                                              CES_ERROR_INTERNAL, false,
                                              "lua_http: bad server signature");
                                          return;
                                        }
                                        if (greetingLen > 0) {
                                          state->response.insert(
                                              state->response.end(),
                                              rest->begin(),
                                              rest->begin() + greetingLen);
                                        }
                                        state->startDataExchange();
                                      });
                                });
                          });
                    });
              });
        });

    return fut.get();
  }

private:
  using WorkGuard =
      boost::asio::executor_work_guard<boost::asio::io_context::executor_type>;

  void scheduleTick() {
    auto t = tickTimer_;
    if (!t || !rudp_) return;
    t->expires_after(std::chrono::milliseconds(10));
    t->async_wait([this, t](const boost::system::error_code& ec) {
      if (ec || !rudp_ || t != tickTimer_) return;
      rudp_->tick(nowMicros());
      scheduleTick();
    });
  }

  std::unique_ptr<NoopMinxListener> listener_;
  LuaRudpListener rudpListener_;
  std::unique_ptr<minx::Minx> minx_;
  std::unique_ptr<minx::Rudp> rudp_;
  boost::asio::io_context netIO_;
  boost::asio::io_context taskIO_;
  std::unique_ptr<WorkGuard> netGuard_;
  std::unique_ptr<WorkGuard> taskGuard_;
  std::thread netThread_;
  std::thread taskThread_;
  std::shared_ptr<boost::asio::steady_timer> tickTimer_;
  uint16_t boundPort_ = 0;

  std::string host_;
  uint16_t rpcPort_ = 0;
  minx::SockAddr peer_;
  std::mt19937 rng_;
  uint32_t lastChannelId_ = 0;
};

LuaHttpClient::LuaHttpClient() : impl_(std::make_unique<Impl>()) {}
LuaHttpClient::~LuaHttpClient() = default;

std::string LuaHttpClient::ensureStarted(const std::string& host,
                                         uint16_t rpcPort) {
  return impl_->ensureStarted(host, rpcPort);
}

void LuaHttpClient::close() { impl_->close(); }

LuaHttpResponse LuaHttpClient::exchange(
    const KeyPair& signer,
    const std::optional<minx::Hash>& expectedServerKey,
    const LuaHttpRequest& req) {
  return impl_->exchange(signer, expectedServerKey, req);
}

}  // namespace ces::rpc
