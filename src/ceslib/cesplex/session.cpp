// session.cpp — the per-op CesPlex layer for handlers and clients (see mux.h).
//
// Two halves: the server-side signed-request loop (cesPlexServe /
// CesPlexRequest) that builtin:file and builtin:compute drive their verb
// streams through, and the client-side CesPlexChannel (the protocol, over an
// injected transport) that CesPlexClient and the compute child's endpoint both
// compose, and that CesFileClient / CesComputeClient are thin verb wrappers
// over.

#include <algorithm>
#include <ces/cesplex/session.h>
#include <ces/cesplex/bind_client.h>
#include <ces/cesplex/mux.h>   // kRudpStreamCloseTimeout, CesPlexHost
#include <ces/buffer.h>
#include <ces/types.h>
#include <ces/util/helpers.h>         // runGuardedThread
#include <ces/util/resolver.h>

#include <minx/blog.h>
#include <minx/minx.h>
#include <minx/rudp/rudp.h>
#include <minx/rudp/rudp_stream.h>
#include <minx/stdext.h>

#include <boost/asio/buffer.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/write.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/udp.hpp>

#include <array>
#include <chrono>
#include <cstring>
#include <future>
#include <memory>
#include <optional>
#include <random>
#include <span>
#include <thread>

LOG_MODULE("plex");

namespace ces {

// ===========================================================================
// Server side — signed-request loop
// ===========================================================================

namespace {

constexpr uint32_t kMaxPreamble = 4096;   // of a request, with its salt

void plexReadVerb(std::shared_ptr<minx::RudpStream> stream,
                  BoundChannelContext bound, CesPlexHost* host,
                  std::shared_ptr<CesPlexProtocol> proto);

// Read [u32 preamble_len][preamble][65 sig], verify, peel reqNonce,
// dispatch. On any wire error the chain just stops (the channel closes
// when its captured stream refs release). A request that no client makes
// ends the channel, because its answer is signed and costs no fee.
void plexReadEnvelope(std::shared_ptr<CesPlexRequest> req) {
  auto self = req;
  auto lenBuf = std::make_shared<std::array<uint8_t, 4>>();
  boost::asio::async_read(
    *req->stream, boost::asio::buffer(*lenBuf),
    [self, lenBuf](const boost::system::error_code& ec, std::size_t) {
      if (ec) return;
      uint32_t preLen = ces::Buffer::peek<uint32_t>(lenBuf->data());
      if (preLen == 0 || preLen > kMaxPreamble) {
        // Envelope length out of bounds — caller wire bug, BAD_INPUT.
        self->errorAndClose(CES_ERROR_BAD_INPUT);
        return;
      }
      auto preBuf = std::make_shared<ces::Bytes>(preLen);
      boost::asio::async_read(
        *self->stream, boost::asio::buffer(*preBuf),
        [self, preBuf](const boost::system::error_code& e2, std::size_t) {
          if (e2) return;
          auto tail =
            std::make_shared<std::array<uint8_t, CES_PLEX_SIG_SIZE>>();
          boost::asio::async_read(
            *self->stream, boost::asio::buffer(*tail),
            [self, preBuf, tail]
            (const boost::system::error_code& e3, std::size_t) {
              if (e3) return;
              std::memcpy(self->sig.data(), tail->data(), CES_PLEX_SIG_SIZE);
              self->reqSigHash = ces::sigDedupHash(self->sig);
              if (!ces::verifyPerOp(
                    self->bound, self->verb,
                    std::span<const uint8_t>(preBuf->data(), preBuf->size()),
                    self->sig)) {
                // Per-op sig didn't verify against the bound pubkey.
                self->errorAndClose(CES_ERROR_BAD_INPUT);
                return;
              }
              // Preamble = [8B per-op salt][4B reqNonce][verb args]. The
              // salt is in the sig, so a repeated op doesn't collide in dedup.
              if (preBuf->size() < sizeof(uint64_t) + sizeof(uint32_t)) {
                self->errorAndClose(CES_ERROR_BAD_INPUT);
                return;
              }
              self->salt = ces::Buffer::peek<uint64_t>(preBuf->data());
              // A refused verb leaves no record of its signature. The body of a copy
              // can be on the way, so the channel ends.
              if (self->bound.refusedSalt && *self->salt <= *self->bound.refusedSalt) {
                self->errorAndClose(CES_ERROR_WRONG_NONCE);
                return;
              }
              self->reqNonce = ces::Buffer::peek<uint32_t>(
                preBuf->data() + sizeof(uint64_t));
              ces::Bytes preRest(
                preBuf->begin() + sizeof(uint64_t) + sizeof(uint32_t),
                preBuf->end());
              self->proto->dispatch(self, std::move(preRest));
            });
        });
    });
}

// Read one verb byte; if the handler accepts it, build a request and
// read its envelope. An unaccepted verb (unknown, or handler unbound —
// accepts() folds in the bound check) ends the channel.
void plexReadVerb(std::shared_ptr<minx::RudpStream> stream,
                  BoundChannelContext bound, CesPlexHost* host,
                  std::shared_ptr<CesPlexProtocol> proto) {
  auto verbBuf = std::make_shared<std::array<uint8_t, 1>>();
  auto sharedStream = stream;
  auto sharedBound = std::make_shared<BoundChannelContext>(std::move(bound));
  boost::asio::async_read(
    *sharedStream, boost::asio::buffer(*verbBuf),
    [verbBuf, sharedStream, host, sharedBound, proto]
    (const boost::system::error_code& ec, std::size_t) {
      if (ec) return;
      uint8_t verb = (*verbBuf)[0];
      if (verb == CES_PLEX_VERB_NOP) {   // a client that waits for an answer
        plexReadVerb(sharedStream, std::move(*sharedBound), host, proto);
        return;
      }
      if (!proto->accepts || !proto->accepts(verb)) {
        LOGDEBUG << "cesplex: unaccepted verb; closing the channel"
                 << VAR(int(verb));
        // The client waits for an answer, so it must see the end.
        sharedStream->shutdown(kRudpStreamCloseTimeout);
        return;
      }
      auto req = std::make_shared<CesPlexRequest>();
      req->stream = sharedStream;
      req->host = host;
      req->verb = verb;
      req->bound = *sharedBound;
      req->proto = proto;
      plexReadEnvelope(req);
    });
}

} // namespace

void cesPlexServe(std::shared_ptr<minx::RudpStream> stream,
                  BoundChannelContext bound, CesPlexHost* host,
                  CesPlexProtocol proto) {
  plexReadVerb(std::move(stream), std::move(bound), host,
               std::make_shared<CesPlexProtocol>(std::move(proto)));
}

void CesPlexRequest::respond(uint8_t status, ces::Bytes preamble,
                             ces::Bytes extraBody) {
  auto str = stream;
  auto bnd = bound;
  if (status != CES_OK && salt) bnd.refusedSalt = salt;
  auto h = host;
  auto prt = proto;
  auto out = std::make_shared<ces::Bytes>(
    buildPerOpResponse(h->cesplexSigningKey(), verb, status,
                       preamble, reqSigHash));
  out->insert(out->end(), extraBody.begin(), extraBody.end());
  boost::asio::async_write(
    *str, boost::asio::buffer(*out),
    [str, out, bnd, h, prt]
    (const boost::system::error_code& ec, std::size_t) mutable {
      if (!ec) plexReadVerb(str, std::move(bnd), h, prt);
    });
}

void CesPlexRequest::errorAfterBody(uint8_t status, uint64_t bodyLen) {
  if (bodyLen == 0) { error(status); return; }
  auto self = shared_from_this();
  // In small steps: a client can promise a body and not send it.
  auto chunk = std::make_shared<ces::Bytes>(
    static_cast<size_t>(std::min<uint64_t>(bodyLen, 4096)));
  boost::asio::async_read(
    *stream, boost::asio::buffer(*chunk),
    [self, chunk, status, bodyLen](const boost::system::error_code& ec,
                                   std::size_t n) {
      if (ec) return;   // stream dead
      self->errorAfterBody(status, bodyLen - n);
    });
}

void CesPlexRequest::respondAndClose(uint8_t status, ces::Bytes preamble) {
  auto str = stream;
  auto env = std::make_shared<ces::Bytes>(
    buildPerOpResponse(host->cesplexSigningKey(), verb, status,
                       preamble, reqSigHash));
  boost::asio::async_write(
    *str, boost::asio::buffer(*env),
    [str, env](const boost::system::error_code&, std::size_t) {
      // Graceful close after the error reply drains into Rudp's sendBuf.
      str->shutdown(kRudpStreamCloseTimeout);
    });
  stream.reset();
}

namespace {

void readBodyStep(std::shared_ptr<CesPlexRequest> req, size_t len,
                  std::shared_ptr<ces::Bytes> body,
                  std::function<void(std::shared_ptr<ces::Bytes>)> done) {
  const size_t have = body->size();
  if (have == len) { done(std::move(body)); return; }
  // The first step is small, and each next one is as large as what came.
  const size_t step = std::min(len - have, std::max<size_t>(have, 4096));
  body->resize(have + step);
  auto& stream = *req->stream;
  const auto into = boost::asio::buffer(body->data() + have, step);
  boost::asio::async_read(
    stream, into,
    [req = std::move(req), len, body = std::move(body), done = std::move(done)]
    (const boost::system::error_code& ec, std::size_t) mutable {
      if (ec) return;   // stream dead
      readBodyStep(std::move(req), len, std::move(body), std::move(done));
    });
}

} // namespace

void CesPlexRequest::readBody(
    size_t len, std::function<void(std::shared_ptr<ces::Bytes>)> done) {
  readBodyStep(shared_from_this(), len, std::make_shared<ces::Bytes>(),
               std::move(done));
}

CesPlexReplyStream::CesPlexReplyStream(std::shared_ptr<CesPlexRequest> req)
  : req_(std::move(req)) {}

void CesPlexReplyStream::write(ces::Bytes chunk) {
  if (chunk.empty()) return;
  Item it;
  ces::Buffer::put<uint32_t>(it.bytes, static_cast<uint32_t>(chunk.size()));
  it.bytes.insert(it.bytes.end(), chunk.begin(), chunk.end());
  enqueue(std::move(it));
}

void CesPlexReplyStream::finish(uint8_t status, ces::Bytes preamble) {
  Item it;
  ces::Buffer::put<uint32_t>(it.bytes, 0);
  it.final = true;
  it.status = status;
  it.preamble = std::move(preamble);
  enqueue(std::move(it));
}

void CesPlexReplyStream::finishAndClose(uint8_t status, ces::Bytes preamble) {
  Item it;
  ces::Buffer::put<uint32_t>(it.bytes, 0);
  it.final = true;
  it.close = true;
  it.status = status;
  it.preamble = std::move(preamble);
  enqueue(std::move(it));
}

void CesPlexReplyStream::keepAlive(std::chrono::milliseconds every) {
  if (every.count() <= 0) return;
  auto self = shared_from_this();
  boost::asio::post(req_->stream->get_executor(), [self, every]() {
    if (self->keepAliveTimer_ || self->finished_ || self->dead_.load()) return;
    self->keepAliveEvery_ = every;
    self->lastWrite_ = std::chrono::steady_clock::now();
    self->keepAliveTimer_ = std::make_shared<boost::asio::steady_timer>(
        self->req_->stream->get_executor());
    self->armKeepAlive();
  });
}

void CesPlexReplyStream::armKeepAlive() {
  auto t = std::static_pointer_cast<boost::asio::steady_timer>(keepAliveTimer_);
  t->expires_at(lastWrite_ + keepAliveEvery_);
  auto self = shared_from_this();
  t->async_wait([self](const boost::system::error_code& ec) {
    if (ec || self->finished_ || self->dead_.load()) return;
    const auto now = std::chrono::steady_clock::now();
    if (now >= self->lastWrite_ + self->keepAliveEvery_ &&
        !self->writing_ && self->queue_.empty()) {
      Item ka;
      ces::Buffer::put<uint32_t>(ka.bytes, kCesPlexKeepAlive);
      self->queue_.push_back(std::move(ka));
      self->pump();
    }
    if (now >= self->lastWrite_ + self->keepAliveEvery_)
      self->lastWrite_ = now;   // a write is in flight or queued
    self->armKeepAlive();
  });
}

void CesPlexReplyStream::enqueue(Item it) {
  auto self = shared_from_this();
  boost::asio::post(req_->stream->get_executor(),
    [self, it = std::move(it)]() mutable {
      if (self->finished_ || self->dead_.load()) return;
      self->queue_.push_back(std::move(it));
      self->pump();
    });
}

void CesPlexReplyStream::pump() {
  if (writing_ || queue_.empty()) return;
  writing_ = true;
  lastWrite_ = std::chrono::steady_clock::now();
  auto self = shared_from_this();
  auto bytes = std::make_shared<ces::Bytes>(std::move(queue_.front().bytes));
  boost::asio::async_write(
    *req_->stream, boost::asio::buffer(*bytes),
    [self, bytes](const boost::system::error_code& ec, std::size_t) {
      self->writing_ = false;
      if (ec) {
        self->dead_ = true;
        self->queue_.clear();
        return;
      }
      Item done = std::move(self->queue_.front());
      self->queue_.pop_front();
      if (done.final) {
        self->finished_ = true;
        self->queue_.clear();
        if (self->keepAliveTimer_)
          std::static_pointer_cast<boost::asio::steady_timer>(
              self->keepAliveTimer_)->cancel();
        if (done.close)
          self->req_->respondAndClose(done.status, std::move(done.preamble));
        else
          self->req_->respond(done.status, std::move(done.preamble));
        return;
      }
      self->pump();
    });
}

// ===========================================================================
// Client side — CesPlexChannel (protocol) + CesPlexClient (owned transport)
// ===========================================================================

namespace {

constexpr auto kVerbTimeout = std::chrono::seconds(60);
// A body is read in pieces of this size, and each piece has the time of one
// step. So a long body on a slow link ends only when its bytes stop.
constexpr size_t kReadPiece = 16 * 1024;
// How often a verb that waits with no limit (untilClosed) sends a byte, and how
// often it looks at cancel(). A server drops an idle channel after 60 s or more, so
// three bytes fit before that.
constexpr auto kNopEvery = std::chrono::seconds(20);
constexpr auto kCancelPoll = std::chrono::milliseconds(100);
constexpr uint32_t kMaxStreamFrame = 1024 * 1024;   // one reply frame
constexpr auto kConnectTimeout = std::chrono::seconds(10);

class NoopMinxListener : public minx::MinxListener {};

// Outbound-only Rudp::Listener: forwards onSend to the local Minx,
// rejects any inbound HS_OPEN.
class PlexClientRudpListener : public minx::Rudp::Listener {
public:
  void setMinx(minx::Minx* m) { minx_ = m; }
  void onSend(const minx::SockAddr& peer,
              const minx::Bytes& bytes) override {
    if (!minx_) return;
    try {
      minx_->sendExtension(peer, bytes);
    } catch (const std::exception&) {
      // Socket already closed during teardown.
    }
  }
private:
  minx::Minx* minx_ = nullptr;
};

} // namespace

// ---------------------------------------------------------------------------
// CesPlexChannel::Impl — the per-channel CesPlex client PROTOCOL over an
// INJECTED transport. Owns no mechanics: it borrows a task io_context (where
// its async stream ops run) and a Rudp (where it opens its channel). The bind
// handshake, per-op envelope signing, and the verb drive loop all live here,
// once — so CesPlexClient (owned Minx/Rudp/threads) and the compute child's
// CesPlex endpoint (an already-running Rudp) share one client codec.
//
// Threading: the borrowed taskIO_ must be run by some OTHER thread; every verb
// posts its async I/O there and blocks the CALLING thread on a future (caller
// thread must differ from the taskIO_ thread, else deadlock).
// ---------------------------------------------------------------------------
class CesPlexChannel::Impl {
public:
  Impl(boost::asio::io_context& taskIO, minx::Rudp* rudp)
    : taskIO_(taskIO), rudp_(rudp) {}

  // Open a fresh channel to `peer` and run the signed bind for `protocol`,
  // signed by `signerKey` (also the per-op signer + billed principal).
  uint8_t select(const minx::SockAddr& peer, const std::string& protocol,
                 const KeyPair& signerKey) {
    peer_ = peer;
    protocol_ = protocol;
    signerKey_ = std::make_unique<KeyPair>(signerKey);
    std::mt19937 rng(std::random_device{}());
    channel_ = 0;
    while (channel_ == 0) channel_ = rng();
    return doSelect();
  }

  void reset() { stream_.reset(); }

  // End the channel: send HS_CLOSE and free its slot in the Rudp, then
  // reset(). A server keeps the channel of a client that goes away without
  // HS_CLOSE until the idle GC, and one address has few slots (rpc_rudp
  // max_channels_per_peer). So a client that opens a channel for each call,
  // from a port that the kernel gives again, runs out of slots.
  void close() {
    if (attempt_) {
      // Close the stream of the last attempt, and only it: never another
      // channel that has the same coordinates. A no-op if it ended.
      auto end = [attempt = attempt_] {
        if (*attempt) (*attempt)->close();
      };
      attempt_.reset();
      channel_ = 0;
      if (taskIO_.get_executor().running_in_this_thread()) {
        end();
      } else if (!taskIO_.stopped()) {
        auto done = std::make_shared<std::promise<void>>();
        auto fut = done->get_future();
        boost::asio::post(taskIO_, [end, done] {
          end();
          done->set_value();
        });
        fut.wait_for(std::chrono::seconds(1));
      }
    }
    reset();
  }

  void setServerPubkey(const minx::Hash& pk) {
    serverPk_ = pk;
    hasServerPk_ = true;
  }

  BindError lastBindError() const { return lastBindErr_; }

  const KeyPair& signerKey() const { return *signerKey_; }

  // Reopen the channel with a fresh channel_id + bind handshake, used after
  // the server closes the channel following an error. The old channel's
  // per-peer slot is freed in doSelect (RST) before the new bind: Rudp owns the
  // channel handler, so resetting our stream does not release it -- the old
  // channel lingers ESTABLISHED and would hit rpcRudpMaxChannelsPerPeer.
  // Closing it is deterministic; waiting on the peer's HS_CLOSE to free the
  // slot is not (its arrival is RTT-bound, unbounded under loss).
  uint8_t reselect() {
    closeBefore_ = attempt_;
    stream_.reset();
    std::mt19937 rng(std::random_device{}());
    channel_ = 0;
    while (channel_ == 0) channel_ = rng();
    return doSelect();
  }

  void markDirty() { streamDirty_ = true; }

  void setOpenedHook(std::function<void(const minx::SockAddr&, uint32_t)> hook) {
    openedHook_ = std::move(hook);
  }

  void cancel() { cancelled_.store(true); }
  void setNopEvery(std::chrono::milliseconds every) { nopEvery_ = every; }
  void setVerbTimeout(std::chrono::milliseconds t) { verbTimeout_ = t; }
  void setConnectTimeout(std::chrono::milliseconds t) { connectTimeout_ = t; }
  void setDeadline(std::chrono::steady_clock::time_point at,
                   std::chrono::steady_clock::duration step) {
    deadline_ = at;
    step_ = step;
  }

  // How long a step can wait: `limit`, or less (setDeadline).
  std::chrono::steady_clock::duration stepLimit(
      std::chrono::steady_clock::duration limit) const {
    limit = std::min(limit, step_);
    if (deadline_ == std::chrono::steady_clock::time_point::max()) return limit;
    const auto left = deadline_ - std::chrono::steady_clock::now();
    return std::max(std::min(left, limit), std::chrono::steady_clock::duration::zero());
  }

  // The time for a request body of `n` bytes to go out, and for the answer to it.
  // The Rudp still sends up to 1.25 MB during the wait for the answer, so both
  // waits grow with the body, by a second for each KB.
  std::chrono::steady_clock::duration bodyLimit(size_t n) const {
    return verbTimeout_ + std::chrono::seconds(n / 1024);
  }

  // Record why a read or write failed, for stepRc.
  bool ioFailed(uint8_t rc) {
    ioRc_ = rc;
    return false;
  }
  // The code of a failed step of a verb: the reason of the failed read or
  // write, else CES_ERROR_INTERNAL (a reply that breaks the protocol).
  uint8_t stepRc() const {
    if (ioRc_ != CES_OK) return ioRc_;
    return CES_ERROR_INTERNAL;
  }

  // A failed reselect leaves the channel dirty, so the next try opens it
  // again and returns why it failed.
  uint8_t ensureClean() {
    if (!streamDirty_) return CES_OK;
    const uint8_t rc = reselect();
    streamDirty_ = rc != CES_OK;
    return rc;
  }

  // Whether the channel ended while no verb used it. Only the thread of taskIO_
  // may touch the stream.
  bool endedAtRest() {
    if (streamDirty_ || !stream_) return false;
    auto run = std::make_shared<std::promise<bool>>();
    auto fut = run->get_future();
    boost::asio::post(taskIO_, [strm = stream_, run] {
      run->set_value(!strm->is_open());
    });
    return fut.wait_for(stepLimit(kVerbTimeout)) == std::future_status::ready && fut.get();
  }

  // The code of a verb whose envelope has no open channel, else CES_OK. An
  // envelope signs the digest of one bind, so only buildEnvelope opens one.
  uint8_t envelopeRc(const minx::Bytes& envelope) const {
    // The server refuses a longer one before it reads the signature, so its
    // answer cannot name the request.
    constexpr size_t kFixed = CES_PLEX_PREAMBLE_LEN_SIZE + CES_PLEX_SIG_SIZE;
    if (envelope.size() < kFixed || envelope.size() > kFixed + kMaxPreamble)
      return CES_ERROR_BAD_INPUT;
    if (!streamDirty_) return CES_OK;
    if (openRc_ != CES_OK) return openRc_;
    return CES_ERROR_CONNECTION_LOST;
  }

  // Read the trailer of an answer and check that the server signed this answer
  // to this request. An answer that fails ends the verb and the channel.
  bool readAndVerifyTail(uint8_t status, uint8_t verb,
                         const ces::Bytes& preamble,
                         const minx::Bytes& envelope) {
    if (!stream_) return ioFailed(CES_ERROR_CONNECTION_LOST);
    // Heap-owned so a late read after a wait_for timeout can't write into
    // a freed stack buffer (the async read isn't cancelled on timeout).
    auto tail =
      std::make_shared<std::array<uint8_t, ces::CES_PLEX_RESP_TRAILER_SIZE>>();
    auto run = std::make_shared<std::promise<bool>>();
    auto fut = run->get_future();
    auto strm = stream_;
    boost::asio::post(taskIO_, [strm, tail, run]() mutable {
      boost::asio::async_read(
        *strm, boost::asio::buffer(*tail),
        [run, tail](const boost::system::error_code& ec, std::size_t) {
          run->set_value(!ec);
        });
    });
    if (fut.wait_for(stepLimit(verbTimeout_)) != std::future_status::ready)
      return ioFailed(CES_ERROR_TIMEOUT);
    if (!fut.get()) return ioFailed(CES_ERROR_CONNECTION_LOST);

    // The signature of the request is the end of its envelope.
    Signature reqSig{};
    std::memcpy(reqSig.data(), envelope.data() + envelope.size() - reqSig.size(),
                reqSig.size());
    if (verifyPerOpResponse(PublicKey(serverPk_), verb, status, preamble,
                            sigDedupHash(reqSig), *tail))
      return true;
    LOGERROR << "cesplexclient: the server did not sign this answer"
             << SVAR(peer_) << VAR(int(verb)) << VAR(int(status));
    close();
    return ioFailed(CES_ERROR_INTERNAL);
  }

  // One write for the verb, its envelope and its body. A second one would wait for
  // the ACK of the first. A server can refuse a request before it has the body, and
  // close. So a channel that ends during the write can have an answer to read.
  bool sendVerb(uint8_t verb, const minx::Bytes& envelope, const ces::Bytes& body) {
    auto out = std::make_shared<ces::Bytes>();
    out->reserve(1 + envelope.size() + body.size());
    out->push_back(verb);
    out->insert(out->end(), envelope.begin(), envelope.end());
    out->insert(out->end(), body.begin(), body.end());
    if (writeAll(std::move(out))) return true;
    if (ioRc_ != CES_ERROR_CONNECTION_LOST) return false;
    ioRc_ = CES_OK;
    return true;
  }

  bool readExact(ces::Bytes& out, size_t n) {
    if (n <= kReadPiece) return readExactFor(out, n, verbTimeout_);
    ces::Bytes all;
    all.reserve(n);
    while (all.size() < n) {
      ces::Bytes piece;
      if (!readExactFor(piece, std::min(kReadPiece, n - all.size()),
                        verbTimeout_))
        return false;
      all.insert(all.end(), piece.begin(), piece.end());
    }
    out = std::move(all);
    return true;
  }

  bool readExactFor(ces::Bytes& out, size_t n,
                    std::chrono::steady_clock::duration timeout) {
    if (!stream_) return ioFailed(CES_ERROR_CONNECTION_LOST);
    // Heap-owned (see readAndVerifyTail): survives a post-timeout late read.
    auto buf = std::make_shared<ces::Bytes>(n);
    auto run = std::make_shared<std::promise<bool>>();
    auto fut = run->get_future();
    auto strm = stream_;
    boost::asio::post(taskIO_,
      [strm, buf, run]() mutable {
        boost::asio::async_read(
          *strm, boost::asio::buffer(*buf),
          [run, buf](const boost::system::error_code& ec, std::size_t) {
            run->set_value(!ec);
          });
      });
    if (fut.wait_for(stepLimit(timeout)) != std::future_status::ready)
      return ioFailed(CES_ERROR_TIMEOUT);
    if (!fut.get()) return ioFailed(CES_ERROR_CONNECTION_LOST);
    out = std::move(*buf);
    return true;
  }

  // Read the first byte of an answer, with no limit (see untilClosed). It returns
  // false when the channel ended, or when cancel() hung up on it.
  bool awaitAnswer(ces::Bytes& out) {
    if (!stream_) return ioFailed(CES_ERROR_CONNECTION_LOST);
    auto buf = std::make_shared<ces::Bytes>(1);
    auto run = std::make_shared<std::promise<bool>>();
    auto fut = run->get_future();
    auto strm = stream_;
    boost::asio::post(taskIO_, [strm, buf, run]() mutable {
      boost::asio::async_read(
        *strm, boost::asio::buffer(*buf),
        [run, buf](const boost::system::error_code& ec, std::size_t) {
          run->set_value(!ec);
        });
    });
    auto nextNop = std::chrono::steady_clock::now() + nopEvery_;
    while (fut.wait_for(kCancelPoll) != std::future_status::ready) {
      if (cancelled_.exchange(false)) {
        close();
        return ioFailed(CES_ERROR_CONNECTION_LOST);
      }
      const auto now = std::chrono::steady_clock::now();
      if (now >= deadline_) {
        close();   // hang up, so the server settles the call now
        return ioFailed(CES_ERROR_TIMEOUT);
      }
      if (now < nextNop) continue;
      if (!writeAll(std::make_shared<ces::Bytes>(1, CES_PLEX_VERB_NOP))) return false;
      nextNop = now + nopEvery_;
    }
    if (!fut.get()) return ioFailed(CES_ERROR_CONNECTION_LOST);
    out = std::move(*buf);
    return true;
  }

  minx::Bytes buildEnvelope(uint8_t verb,
                            std::span<const uint8_t> preamble) {
    // Nothing went out on a channel that ended at rest, so a new one is safe.
    if (endedAtRest()) streamDirty_ = true;
    // The signature covers the bind digest of the channel, so open the new one
    // first when the old one failed. If that fails too, envelopeRc gives the
    // code to the verb.
    openRc_ = ensureClean();
    // Prepend an 8-byte per-op salt so two ops with identical (verb,
    // preamble) still sign differently — otherwise the server's sig-dedup
    // treats a repeated query as a replay and skips its fee. The salt is
    // framework header (the server strips it); monotonic per client is
    // enough, since the sig also covers the per-channel bind digest.
    ces::Bytes signedPre;
    signedPre.reserve(sizeof(uint64_t) + preamble.size());
    ces::Buffer::put<uint64_t>(signedPre, opSalt_++);
    signedPre.insert(signedPre.end(), preamble.begin(), preamble.end());
    std::span<const uint8_t> sp(signedPre.data(), signedPre.size());

    Signature sig = ces::signPerOp(*signerKey_, verb, sp, bindDigest_);
    // [u32 len][salt+preamble][65 sig]
    const size_t total = 4 + signedPre.size() + ces::CES_PLEX_SIG_SIZE;
    // The wire type holds at most one datagram. An envelope that does not fit
    // it is empty, and its verb gives BAD_INPUT.
    if (total > minx::MAX_DATA_SIZE) return {};
    minx::Bytes wire(total);
    minx::Buffer buf(wire);
    buf.put<uint32_t>(static_cast<uint32_t>(signedPre.size()));
    buf.put(sp);
    buf.put(sig);
    return wire;
  }

  uint8_t driveVerb(
      uint8_t verb,
      const minx::Bytes& envelope,
      size_t respFixedPreambleLen,
      const std::function<bool(ces::Bytes&)>& readVariablePreamble,
      const std::function<uint64_t(const ces::Bytes&)>& respBodyLen,
      const ces::Bytes& extraBodyToSend,
      ces::Bytes& outPreamble,
      ces::Bytes& outBody,
      bool untilClosed) {
    if (untilClosed && cancelled_.exchange(false)) return CES_ERROR_CONNECTION_LOST;
    const uint8_t open = envelopeRc(envelope);
    if (open != CES_OK) return open;
    ioRc_ = CES_OK;

    auto fail = [&](uint8_t rc) -> uint8_t {
      if (rc == CES_ERROR_TIMEOUT) close();
      markDirty();
      return rc;
    };

    if (!sendVerb(verb, envelope, extraBodyToSend)) return fail(stepRc());

    ces::Bytes statusBuf;
    if (!(untilClosed ? awaitAnswer(statusBuf)
                      : readExactFor(statusBuf, 1,
                                     bodyLimit(extraBodyToSend.size()))))
      return fail(stepRc());
    uint8_t status = statusBuf[0];

    outPreamble.clear();
    outBody.clear();
    if (status == CES_OK) {
      if (respFixedPreambleLen > 0 &&
          !readExact(outPreamble, respFixedPreambleLen))
        return fail(stepRc());
      if (readVariablePreamble && !readVariablePreamble(outPreamble))
        return fail(stepRc());
    }

    if (!readAndVerifyTail(status, verb, outPreamble, envelope))
      return fail(stepRc());

    if (status != CES_OK) return status;

    if (respBodyLen) {
      uint64_t bodyLen = respBodyLen(outPreamble);
      if (bodyLen > 0 && !readExact(outBody, bodyLen))
        return fail(stepRc());
    }
    return CES_OK;
  }

  uint8_t driveStreamVerb(
      uint8_t verb,
      const minx::Bytes& envelope,
      const ces::Bytes& extraBodyToSend,
      const std::function<bool(const ces::Bytes&)>& onFrame,
      std::chrono::steady_clock::duration frameTimeout,
      std::chrono::steady_clock::duration totalTimeout,
      size_t respFixedPreambleLen,
      const std::function<bool(ces::Bytes&)>& readVariablePreamble,
      ces::Bytes& outPreamble) {
    const uint8_t open = envelopeRc(envelope);
    if (open != CES_OK) return open;
    ioRc_ = CES_OK;
    auto fail = [&](uint8_t rc) -> uint8_t {
      if (rc == CES_ERROR_TIMEOUT) close();
      markDirty();
      return rc;
    };
    if (!sendVerb(verb, envelope, extraBodyToSend)) return fail(stepRc());

    const auto end = std::chrono::steady_clock::now() + totalTimeout;
    auto wait = [&]() {
      const auto left = end - std::chrono::steady_clock::now();
      return std::min<std::chrono::steady_clock::duration>(frameTimeout, left);
    };
    for (;;) {
      if (std::chrono::steady_clock::now() >= end)
        return fail(CES_ERROR_TIMEOUT);
      ces::Bytes lenBuf;
      if (!readExactFor(lenBuf, 4, wait()))
        return fail(stepRc());
      uint32_t len = ces::Buffer::peek<uint32_t>(lenBuf.data());
      if (len == 0) break;
      if (len == kCesPlexKeepAlive) continue;
      if (len > kMaxStreamFrame) return fail(CES_ERROR_INTERNAL);
      ces::Bytes frame;
      if (!readExactFor(frame, len, wait()))
        return fail(stepRc());
      if (onFrame && !onFrame(frame)) return fail(CES_ERROR_INTERNAL);
    }

    ces::Bytes statusBuf;
    if (!readExact(statusBuf, 1)) return fail(stepRc());
    uint8_t status = statusBuf[0];
    outPreamble.clear();
    if (status == CES_OK && respFixedPreambleLen > 0 &&
        !readExact(outPreamble, respFixedPreambleLen))
      return fail(stepRc());
    if (status == CES_OK && readVariablePreamble &&
        !readVariablePreamble(outPreamble))
      return fail(stepRc());
    if (!readAndVerifyTail(status, verb, outPreamble, envelope))
      return fail(stepRc());
    return status;
  }

private:
  // Blocking write posted on taskIO_.
  bool writeAll(std::shared_ptr<ces::Bytes> buf) {
    if (!stream_) return ioFailed(CES_ERROR_CONNECTION_LOST);
    auto run = std::make_shared<std::promise<bool>>();
    auto fut = run->get_future();
    auto strm = stream_;
    boost::asio::post(taskIO_, [strm, buf, run]() mutable {
      boost::asio::async_write(
        *strm, boost::asio::buffer(*buf),
        [run, buf](const boost::system::error_code& ec, std::size_t) {
          run->set_value(!ec);
        });
    });
    if (fut.wait_for(stepLimit(bodyLimit(buf->size()))) != std::future_status::ready)
      return ioFailed(CES_ERROR_TIMEOUT);
    return fut.get() || ioFailed(CES_ERROR_CONNECTION_LOST);
  }

  // What the bind gives back to the calling thread.
  struct SelectResult {
    uint8_t rc = CES_ERROR_UNREACHABLE;
    BindError bindErr = BindError::Unreachable;
    std::shared_ptr<minx::RudpStream> stream;
    ServerHello hello;
    BindDigest bindDigest{};
  };

  static uint8_t selectCode(BindError err) {
    switch (err) {
      case BindError::None:        return CES_OK;
      case BindError::Unreachable: return CES_ERROR_UNREACHABLE;
      case BindError::Rejected:    return CES_ERROR_PROTO_REJECTED;
      case BindError::WrongServer:
      case BindError::BadReply:    return CES_ERROR_INTERNAL;
    }
    return CES_ERROR_INTERNAL;
  }

  // Open the channel and bind it. The posted work and its completions hold
  // only copies and the promise: this object can be gone when they run,
  // after the caller's timeout. Only the calling thread writes the members.
  uint8_t doSelect() {
    stream_.reset();   // the stream of this select, or none if it fails
    lastBindErr_ = BindError::None;
    auto run = std::make_shared<std::promise<SelectResult>>();
    auto fut = run->get_future();
    std::optional<minx::Hash> expected;
    if (hasServerPk_) expected = serverPk_;
    // The stream of this attempt, once registered. A timeout, close() and
    // the next reselect close it, and only it: never another channel that
    // has the same coordinates.
    auto attempt = std::make_shared<std::shared_ptr<minx::RudpStream>>();
    attempt_ = attempt;
    boost::asio::post(taskIO_,
      [rudp = rudp_, exec = taskIO_.get_executor(), peer = peer_,
       ch = channel_, closeBefore = std::move(closeBefore_), protocol = protocol_,
       signer = *signerKey_, expected, run, attempt, opened = openedHook_]() {
        // Free a prior (errored) channel's per-peer slot before binding the
        // new one. RST frees the slot now and tells the peer to drop its
        // side (a no-op if the stream already ended). Skipped on the initial
        // select (no closeBefore).
        if (closeBefore && *closeBefore) (*closeBefore)->close();
        auto stream = std::make_shared<minx::RudpStream>(exec);
        if (!rudp->registerChannel(peer, ch, stream)) {
          // This side has all the channels that it can have to that address
          // (maxChannelsPerPeer). The end of one of them gives a place.
          run->set_value({CES_ERROR_QUEUE_FULL, BindError::Unreachable, nullptr, {}, {}});
          return;
        }
        *attempt = stream;
        if (opened) opened(peer, ch);
        asyncClientBind(stream, protocol, signer, expected,
          [run, stream](BindError err, ServerHello hello, BindDigest digest) {
            if (err == BindError::WrongServer || err == BindError::BadReply) {
              LOGERROR << "cesplexclient: bind failed: " << bindErrorText(err);
            }
            run->set_value({selectCode(err), err,
                            err == BindError::None ? stream : nullptr, hello,
                            digest});
          });
      });
    closeBefore_.reset();
    if (fut.wait_for(stepLimit(connectTimeout_)) != std::future_status::ready) {
      LOGWARNING << "cesplexclient: bind handshake timed out" << SVAR(peer_)
                 << SVAR(protocol_);
      // Close the stream of this attempt: the pending read fails, and a late
      // hello or reply finds no channel. This runs after the posted work
      // above, so `attempt` is set if the channel was registered.
      boost::asio::post(taskIO_, [attempt] {
        if (*attempt) (*attempt)->close();
      });
      lastBindErr_ = BindError::Unreachable;
      return CES_ERROR_UNREACHABLE;
    }
    SelectResult res = fut.get();
    lastBindErr_ = res.bindErr;
    if (res.rc == CES_OK) {
      stream_ = res.stream;
      // TOFU: the first bind pins the key that the server sent.
      if (!hasServerPk_) {
        serverPk_ = res.hello.serverPubkey;
        hasServerPk_ = true;
      }
      bindDigest_ = res.bindDigest;
    } else if (res.rc == CES_ERROR_UNREACHABLE) {
      LOGWARNING << "cesplexclient: the server did not open the channel"
                 << SVAR(peer_) << SVAR(protocol_);
    }
    LOGDEBUG << "cesplexclient: bind complete"
             << VAR(int(res.rc)) << VAR(channel_) << SVAR(protocol_);
    return res.rc;
  }

  boost::asio::io_context& taskIO_;   // borrowed: run by another thread
  minx::Rudp* rudp_;                  // borrowed: where we open our channel

  std::string protocol_;
  minx::SockAddr peer_;
  uint32_t channel_ = 0;
  std::shared_ptr<minx::RudpStream> stream_;

  bool hasServerPk_ = false;
  minx::Hash serverPk_{};

  std::unique_ptr<KeyPair> signerKey_;
  BindDigest bindDigest_{};      // of the bind; per-op sigs sign it
  uint64_t opSalt_ = 1;          // per-op envelope uniquifier (see buildEnvelope)

  bool streamDirty_ = false;
  uint8_t openRc_ = CES_OK;      // of the open in the last buildEnvelope
  // The stream of the last attempt (see doSelect), and the one that the next
  // doSelect closes first (set by reselect).
  std::shared_ptr<std::shared_ptr<minx::RudpStream>> attempt_;
  std::shared_ptr<std::shared_ptr<minx::RudpStream>> closeBefore_;
  std::function<void(const minx::SockAddr&, uint32_t)> openedHook_;
  uint8_t ioRc_ = CES_OK;           // why the last read or write failed
  BindError lastBindErr_ = BindError::None;
  std::atomic<bool> cancelled_{false};
  std::chrono::milliseconds nopEvery_ = kNopEvery;
  std::chrono::milliseconds verbTimeout_ = kVerbTimeout;   // of one step
  std::chrono::milliseconds connectTimeout_ = kConnectTimeout;   // of one bind
  std::chrono::steady_clock::time_point deadline_ =
    std::chrono::steady_clock::time_point::max();
  std::chrono::steady_clock::duration step_ = std::chrono::steady_clock::duration::max();
};

// ---- CesPlexChannel public forwards ----

CesPlexChannel::CesPlexChannel(boost::asio::io_context& taskIO,
                               minx::Rudp* rudp)
  : impl_(std::make_unique<Impl>(taskIO, rudp)) {}
CesPlexChannel::~CesPlexChannel() = default;

uint8_t CesPlexChannel::select(const minx::SockAddr& peer,
                               const std::string& protocol,
                               const KeyPair& signerKey) {
  return impl_->select(peer, protocol, signerKey);
}

void CesPlexChannel::reset() { impl_->reset(); }

void CesPlexChannel::close() { impl_->close(); }

void CesPlexChannel::setServerPubkey(const minx::Hash& pk) {
  impl_->setServerPubkey(pk);
}

BindError CesPlexChannel::lastBindError() const {
  return impl_->lastBindError();
}

minx::Bytes CesPlexChannel::buildEnvelope(
    uint8_t verb, std::span<const uint8_t> preamble) {
  return impl_->buildEnvelope(verb, preamble);
}

uint8_t CesPlexChannel::driveVerb(
    uint8_t verb,
    const minx::Bytes& envelope,
    size_t respFixedPreambleLen,
    const std::function<bool(ces::Bytes&)>& readVariablePreamble,
    const std::function<uint64_t(const ces::Bytes&)>& respBodyLen,
    const ces::Bytes& extraBodyToSend,
    ces::Bytes& outPreamble,
    ces::Bytes& outBody,
    bool untilClosed) {
  return impl_->driveVerb(verb, envelope, respFixedPreambleLen,
                          readVariablePreamble, respBodyLen,
                          extraBodyToSend, outPreamble, outBody, untilClosed);
}

void CesPlexChannel::cancel() { impl_->cancel(); }

void CesPlexChannel::markDirty() { impl_->markDirty(); }

void CesPlexChannel::setOpenedHook(
    std::function<void(const minx::SockAddr&, uint32_t)> hook) {
  impl_->setOpenedHook(std::move(hook));
}

void CesPlexChannel::setDeadline(std::chrono::steady_clock::time_point at,
                                 std::chrono::steady_clock::duration step) {
  impl_->setDeadline(at, step);
}

void CesPlexChannel::_testSetNopEvery(std::chrono::milliseconds every) {
  impl_->setNopEvery(every);
}

void CesPlexChannel::_testSetVerbTimeout(std::chrono::milliseconds t) {
  impl_->setVerbTimeout(t);
}

void CesPlexChannel::_testSetConnectTimeout(std::chrono::milliseconds t) {
  impl_->setConnectTimeout(t);
}

uint8_t CesPlexChannel::driveVerb(
    uint8_t verb,
    const minx::Bytes& envelope,
    size_t respFixedPreambleLen,
    const std::function<bool(ces::Bytes&)>& readVariablePreamble,
    ces::Bytes& outPreamble) {
  ces::Bytes dummyBody;
  return impl_->driveVerb(verb, envelope, respFixedPreambleLen,
                          readVariablePreamble, nullptr, {}, outPreamble,
                          dummyBody, false);
}

bool CesPlexChannel::readExact(ces::Bytes& out, size_t n) {
  return impl_->readExact(out, n);
}

uint8_t CesPlexChannel::driveStreamVerb(
    uint8_t verb,
    const minx::Bytes& envelope,
    const ces::Bytes& extraBodyToSend,
    const std::function<bool(const ces::Bytes&)>& onFrame,
    std::chrono::steady_clock::duration frameTimeout,
    std::chrono::steady_clock::duration totalTimeout,
    size_t respFixedPreambleLen,
    ces::Bytes& outPreamble) {
  return impl_->driveStreamVerb(verb, envelope, extraBodyToSend, onFrame,
                                frameTimeout, totalTimeout,
                                respFixedPreambleLen, nullptr, outPreamble);
}

uint8_t CesPlexChannel::driveStreamVerb(
    uint8_t verb,
    const minx::Bytes& envelope,
    const ces::Bytes& extraBodyToSend,
    const std::function<bool(const ces::Bytes&)>& onFrame,
    std::chrono::steady_clock::duration frameTimeout,
    std::chrono::steady_clock::duration totalTimeout,
    size_t respFixedPreambleLen,
    const std::function<bool(ces::Bytes&)>& readVariablePreamble,
    ces::Bytes& outPreamble) {
  return impl_->driveStreamVerb(verb, envelope, extraBodyToSend, onFrame,
                                frameTimeout, totalTimeout,
                                respFixedPreambleLen, readVariablePreamble,
                                outPreamble);
}

// ---------------------------------------------------------------------------
// CesPlexClient::Impl — owned mechanics (Minx + Rudp + two io threads + tick)
// composing one CesPlexChannel over them. This is cesh's / the tests' client;
// a process that already runs a Rudp builds a CesPlexChannel directly instead.
// ---------------------------------------------------------------------------
class CesPlexClient::Impl {
public:
  Impl() : listener_(std::make_unique<NoopMinxListener>()) {}
  ~Impl() { stop(); }

  uint8_t connect(const std::string& host, uint16_t rpcPort,
                  const std::string& protocol, const KeyPair& signerKey) {
    stop();   // an earlier connect
    netIO_.restart();
    taskIO_.restart();
    boost::system::error_code ec;
    boost::asio::io_context ioc;
    boost::asio::ip::udp::resolver res(ioc);
    boost::asio::ip::address addr;
    auto results = res.resolve(Resolver::unbracket(host), std::to_string(rpcPort), ec);
    if (ec || results.empty()) {
      LOGWARNING << "cesplexclient: resolve failed"
                 << SVAR(host) << SVAR(ec.message());
      return CES_ERROR_UNREACHABLE;
    }
    addr = results.begin()->endpoint().address();
    if (addr.is_v4()) {
      // Normalize v4 to v4-mapped-v6 so the server's v6 SockAddr keys match.
      addr = boost::asio::ip::make_address_v6(
        boost::asio::ip::v4_mapped, addr.to_v4());
    }
    minx::SockAddr peer(addr, rpcPort);

    minx::MinxConfig mc{};
    mc.instanceName = "plexc";
    mc.randomXVMsToKeep = 0;
    mc.randomXInitThreads = 0;
    mc.trustLoopback = true;
    // The Minx defaults are sized for a server (about 45 MB, written up front).
    // This client has one peer, and one 512 KB chunk of a file in flight.
    mc.recvBuffersSize = 1024;
    mc.spamFilterWidth = 1024;
    minx_ = std::make_unique<minx::Minx>(listener_.get(), mc);

    // Margin for reselect() racing an old channel's teardown; tight tick
    // cadence (1 ms) so bulk WRITE/READ aren't throttled by RUDP's pulse.
    minx::RudpConfig rcfg{};
    rcfg.maxChannelsPerPeer = 8;
    rcfg.baseTickInterval = std::chrono::milliseconds(1);
    rcfg.clock = getMonotonicMicros;
    rcfg.handshakeRetryInterval = handshakeRetry_;
    rcfg.handshakeMaxRetries = kRudpOpenRetries;
    rudpListener_.setMinx(minx_.get());
    rudp_ = std::make_unique<minx::Rudp>(&rudpListener_, rcfg);

    {
      minx::MinxStdExtensions stdExt;
      stdExt.registerExtension(
        minx::Rudp::KEY_V0,
        [this](const minx::SockAddr& p, uint64_t key,
               const minx::Bytes& payload) {
          if (rudp_) rudp_->onPacket(p, key, payload, getMonotonicMicros());
        });
      minx_->setExtensionHandler(std::move(stdExt).build());
    }

    boundPort_ = minx_->openSocket(
      boost::asio::ip::address_v6::any(), 0, netIO_, taskIO_);
    if (boundPort_ == 0) {
      LOGERROR << "cesplexclient: failed to open local UDP socket";
      return CES_ERROR_INTERNAL;
    }

    netGuard_ = std::make_unique<WorkGuard>(netIO_.get_executor());
    taskGuard_ = std::make_unique<WorkGuard>(taskIO_.get_executor());
    netThread_ = std::thread(
      [this]() { runGuardedThread([this]{ netIO_.run(); }, "cesplexClientNetIO"); });
    taskThread_ = std::thread(
      [this]() { runGuardedThread([this]{ taskIO_.run(); }, "cesplexClientTaskIO"); });

    tickTimer_ = std::make_shared<boost::asio::steady_timer>(taskIO_);
    boost::asio::post(taskIO_, [this]() { scheduleTick(); });

    // The protocol driver rides our owned transport.
    chan_ = std::make_unique<CesPlexChannel>(taskIO_, rudp_.get());
    if (hasPendingServerPk_) chan_->setServerPubkey(pendingServerPk_);
    setDeadline(deadline_);
    return chan_->select(peer, protocol, signerKey);
  }

  // The end that the owner asks for: close the channel while the threads
  // run, so the HS_CLOSE goes out before the socket closes.
  void disconnect() {
    if (chan_) chan_->close();
    stop();
  }

  // Wait until the net thread has sent the datagrams queued so far.
  // Minx::closeSocket drops a queued send, and a dropped HS_CLOSE leaves the
  // server with the channel until its idle timeout. Two rounds: a send can be
  // re-queued one time behind the first marker by Minx's strand.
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

  void stop() {
    if (!minx_) return;
    flushSends();
    // After a connect that got no thread, nobody else runs the handlers.
    minx_->closeSocket(/*shouldPoll=*/!taskThread_.joinable());
    if (netGuard_) netGuard_->reset();
    if (taskGuard_) taskGuard_->reset();
    netIO_.stop();
    taskIO_.stop();
    if (netThread_.joinable()) netThread_.join();
    if (taskThread_.joinable()) taskThread_.join();
    chan_.reset();
    tickTimer_.reset();   // not before the join: its thread arms it
    rudp_.reset();
    minx_.reset();
    rudpListener_.setMinx(nullptr);
    netGuard_.reset();
    taskGuard_.reset();
    boundPort_ = 0;
  }

  CesPlexChannel* channel() { return chan_.get(); }

  void setServerPubkey(const minx::Hash& pk) {
    // Usually called BEFORE connect() — chan_ isn't built yet. Remember it
    // and pin it onto the channel at connect time, so the bind reply is
    // verified against the caller's expected pubkey instead of TOFU'd.
    pendingServerPk_ = pk;
    hasPendingServerPk_ = true;
    if (chan_) chan_->setServerPubkey(pk);
  }
  void setDeadline(std::chrono::steady_clock::time_point at) {
    deadline_ = at;
    if (chan_) chan_->setDeadline(at);
  }
  void setHandshakeRetry(std::chrono::milliseconds t) { handshakeRetry_ = t; }
  minx::Bytes buildEnvelope(uint8_t verb, std::span<const uint8_t> preamble) {
    return chan_ ? chan_->buildEnvelope(verb, preamble) : minx::Bytes{};
  }
  uint8_t driveVerb(
      uint8_t verb,
      const minx::Bytes& envelope,
      size_t respFixedPreambleLen,
      const std::function<bool(ces::Bytes&)>& readVariablePreamble,
      const std::function<uint64_t(const ces::Bytes&)>& respBodyLen,
      const ces::Bytes& extraBodyToSend,
      ces::Bytes& outPreamble,
      ces::Bytes& outBody) {
    if (!chan_) return CES_ERROR_INTERNAL;
    return chan_->driveVerb(verb, envelope, respFixedPreambleLen,
                            readVariablePreamble, respBodyLen,
                            extraBodyToSend, outPreamble, outBody, false);
  }
  bool readExact(ces::Bytes& out, size_t n) {
    return chan_ && chan_->readExact(out, n);
  }

private:
  using WorkGuard = boost::asio::executor_work_guard<
    boost::asio::io_context::executor_type>;

  void scheduleTick() {
    if (!tickTimer_ || !rudp_) return;
    tickTimer_->expires_after(std::chrono::milliseconds(10));
    tickTimer_->async_wait(
      [this](const boost::system::error_code& ec) {
        if (ec || !rudp_) return;
        rudp_->tick(getMonotonicMicros());
        scheduleTick();
      });
  }

  std::unique_ptr<NoopMinxListener> listener_;
  PlexClientRudpListener rudpListener_;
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
  bool hasPendingServerPk_ = false;
  minx::Hash pendingServerPk_{};
  std::chrono::microseconds handshakeRetry_ = minx::RudpConfig{}.handshakeRetryInterval;
  std::chrono::steady_clock::time_point deadline_ =
    std::chrono::steady_clock::time_point::max();
  // Declared last → destroyed first, before the taskIO_/rudp_ it borrows.
  std::unique_ptr<CesPlexChannel> chan_;
};

// ---- CesPlexClient public forwards ----

CesPlexClient::CesPlexClient() : impl_(std::make_unique<Impl>()) {}
CesPlexClient::~CesPlexClient() = default;

uint8_t CesPlexClient::connect(const std::string& host, uint16_t rpcPort,
                               const std::string& protocol,
                               const KeyPair& signerKey) {
  return impl_->connect(host, rpcPort, protocol, signerKey);
}

void CesPlexClient::disconnect() { impl_->disconnect(); }

void CesPlexClient::setDeadline(std::chrono::steady_clock::time_point at) {
  impl_->setDeadline(at);
}

void CesPlexClient::_testSetHandshakeRetry(std::chrono::milliseconds t) {
  impl_->setHandshakeRetry(t);
}

CesPlexChannel* CesPlexClient::channel() { return impl_->channel(); }

BindError CesPlexClient::lastBindError() const {
  CesPlexChannel* ch = impl_->channel();
  return ch ? ch->lastBindError() : BindError::None;
}

void CesPlexClient::setServerPubkey(const minx::Hash& pk) {
  impl_->setServerPubkey(pk);
}

minx::Bytes CesPlexClient::buildEnvelope(
    uint8_t verb, std::span<const uint8_t> preamble) {
  return impl_->buildEnvelope(verb, preamble);
}

uint8_t CesPlexClient::driveVerb(
    uint8_t verb,
    const minx::Bytes& envelope,
    size_t respFixedPreambleLen,
    const std::function<bool(ces::Bytes&)>& readVariablePreamble,
    const std::function<uint64_t(const ces::Bytes&)>& respBodyLen,
    const ces::Bytes& extraBodyToSend,
    ces::Bytes& outPreamble,
    ces::Bytes& outBody) {
  return impl_->driveVerb(verb, envelope, respFixedPreambleLen,
                          readVariablePreamble, respBodyLen,
                          extraBodyToSend, outPreamble, outBody);
}

uint8_t CesPlexClient::driveVerb(
    uint8_t verb,
    const minx::Bytes& envelope,
    size_t respFixedPreambleLen,
    const std::function<bool(ces::Bytes&)>& readVariablePreamble,
    ces::Bytes& outPreamble) {
  ces::Bytes dummyBody;
  return impl_->driveVerb(verb, envelope, respFixedPreambleLen,
                          readVariablePreamble, nullptr, {}, outPreamble,
                          dummyBody);
}

bool CesPlexClient::readExact(ces::Bytes& out, size_t n) {
  return impl_->readExact(out, n);
}

} // namespace ces
