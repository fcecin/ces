// compute_lua_handler.cpp - builtin:lua handler (per-server object). See header.
//
// Mounts /ces/lua/1. Routes a user's signed-bound RUDP channel to a running
// cesluajitd Lua program by handling a one-shot ATTACH verb and from then on
// shoveling raw bytes both ways via the supervisor's IPC primitives.
//
// One LuaHandler per CesServer; no process-global state. Instance-death
// cascade tears down all that instance's routed connections; explicit Lua
// close, user-side close, billing eviction, and RUDP idle GC each reach the
// same per-connection teardown via the read-loop's error path.

#include <ces/l2/compute_lua_handler.h>
#include <ces/buffer.h>

#include <ces/cesplex/mux.h>
#include <ces/l2/compute_handler.h>
#include <ces/l2/ledger_txn.h>
#include <ces/ramfilestore.h>          // ces::sha256
#include <ces/keys.h>
#include <ces/cesplex/wire.h>
#include <ces/server.h>
#include <ces/types.h>
#include <ces/util/sync_call.h>

#include <minx/blog.h>
#include <minx/rudp/rudp_stream.h>

#include <boost/asio/buffer.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/write.hpp>

#include <algorithm>
#include <array>
#include <cstring>
#include <deque>
#include <memory>
#include <utility>
#include <vector>

LOG_MODULE("lua");

namespace ces {

namespace {

// ATTACH verb codes. Single-verb protocol; once ATTACH / ATTACH_BY_NAME
// succeeds the channel enters raw DATA mode.
constexpr uint8_t kVerbAttach       = 0x01;
constexpr uint8_t kVerbAttachByName = 0x02;
constexpr uint32_t kMaxTargetLen    = 512;
constexpr int kWakeListenTimeoutMs  = 2000;

// While more than this of one connection waits for the program, the server does
// not read it, and RUDP makes the sender wait. Each piece counts some more than
// its bytes, so that many small ones count too.
constexpr std::size_t kMaxWaitingBytes = 64 * 1024;
constexpr std::size_t kPieceOverhead   = 256;
// The same for the answers that the user does not take.
constexpr std::size_t kMaxUnreadBytes  = 1024 * 1024;
// The least that may wait for all users together (see maxUnreadTotal).
constexpr uint64_t    kMinUnreadTotal  = 64ull * 1024 * 1024;

// CONN_CLOSED reason codes pushed to the child. Best-effort; the
// program treats any nonzero value as "unexpected end."
constexpr uint8_t kCloseReasonNormal     = 0x00;  // peer-closed cleanly
constexpr uint8_t kCloseReasonInternal   = 0x01;  // server bookkeeping issue
constexpr uint8_t kCloseReasonInstance   = 0x02;  // instance dying
constexpr uint8_t kCloseReasonProgram    = 0x03;  // Lua called conn:close()

}  // namespace

struct LuaConnCtx : std::enable_shared_from_this<LuaConnCtx> {
  std::shared_ptr<minx::RudpStream> stream;
  BoundChannelContext bound;
  uint64_t pid = 0;
  uint64_t connId = 0;
  bool attached = false;
  bool closed = false;
  std::array<uint8_t, 8 * 1024> readBuf{};
  // Outbound write serialization. RudpStream forbids overlapping
  // async_writes; the child can fire conn:write() bursts that arrive
  // back-to-back. Queue them and kick the next only after the previous
  // async_write completes.
  std::deque<std::shared_ptr<ces::Bytes>> writeQueue;
  bool writing = false;
  bool closeAfterWrites = false;
  bool aborted = false;   // the program did not end it
  std::size_t waiting = 0;   // sent to the program and not taken yet
  std::size_t unread = 0;    // in writeQueue
  std::size_t left = 0;      // in the stream when its user left
  bool readPaused = false;   // no read is armed (see kMaxWaitingBytes)
};

// ---------------------------------------------------------------------------
// LuaHandler
// ---------------------------------------------------------------------------

LuaHandler::LuaHandler(CesServer* server) : server_(server) {}

LuaHandler::~LuaHandler() { stop(); }

// Tear down a connection from the server side. Drops the routing entry,
// sends CONN_CLOSED to the child, asks RUDP for a graceful close. Safe to
// call multiple times -- a second call is a no-op once `closed`.
void LuaHandler::teardownConn(std::shared_ptr<LuaConnCtx> ctx, uint8_t reason,
                              bool notifyChild) {
  if (ctx->closed) return;
  ctx->closed = true;
  dropQueue(*ctx);
  if (ctx->attached && notifyChild && !ctx->closeAfterWrites) {
    if (ComputeHandler* h = server_->computeHandler())
      h->sendConnClosed(ctx->pid, ctx->connId, reason);
  }
  if (ctx->attached) {
    conns_.erase({ctx->pid, ctx->connId});
  }
  // Graceful close so the user's dial sees a clean EOF instead of idle GC.
  if (ctx->stream) {
    ctx->stream->shutdown(kRudpStreamCloseTimeout,
                          ctx->aborted ? minx::Rudp::CloseReason::ABORTED
                                       : minx::Rudp::CloseReason::APPLICATION);
    ctx->stream.reset();
  }
}

// Drain the per-conn writeQueue onto the stream, one async_write at a time.
void LuaHandler::kickConnWrite(std::shared_ptr<LuaConnCtx> ctx) {
  if (ctx->writing || ctx->closed || !ctx->stream) return;
  if (ctx->writeQueue.empty()) {
    if (ctx->closeAfterWrites)
      teardownConn(ctx, kCloseReasonProgram, /*notifyChild=*/false);
    return;
  }
  ctx->writing = true;
  auto head = ctx->writeQueue.front();
  auto stream = ctx->stream;
  boost::asio::async_write(
    *stream, boost::asio::buffer(*head),
    [this, ctx, head](const boost::system::error_code& ec, std::size_t) {
      ctx->writing = false;
      if (!ctx->writeQueue.empty()) {   // dropQueue empties it
        ctx->writeQueue.pop_front();
        ctx->unread -= head->size() + kPieceOverhead;
        unreadTotal_ -= head->size() + kPieceOverhead;
      }
      if (ec) {
        teardownConn(ctx, kCloseReasonInternal, ctx->attached);
        return;
      }
      kickConnWrite(ctx);
      resumeRead(ctx);
    });
}

// Send the ATTACH / ATTACH_BY_NAME reply (signed by server). On OK, hands off
// to DATA mode.
void LuaHandler::sendAttachReply(std::shared_ptr<LuaConnCtx> ctx,
                                 uint8_t verb,
                                 uint8_t status, uint64_t reqSigHash,
                                 const std::vector<uint8_t>& hello) {
  if (ctx->closed || !ctx->stream) return;
  ces::Bytes preamble;   // the greeting has any size, so not a minx::Bytes
  if (status == CES_OK) {
    ces::Buffer::put<uint64_t>(preamble, ctx->connId);
    // Optional server-declared greeting: [u32 len][bytes], inside the signed
    // preamble. len 0 => request-driven (HTTP-style); len > 0 => the program
    // speaks first (a terminal-style service), and these are its opening bytes.
    ces::Buffer::put<uint32_t>(preamble, static_cast<uint32_t>(hello.size()));
    preamble.insert(preamble.end(), hello.begin(), hello.end());
  }
  auto env = std::make_shared<ces::Bytes>(
    buildPerOpResponse(
      server_->_serverKeyPair(), verb, status,
      std::span<const uint8_t>(preamble.data(), preamble.size()),
      reqSigHash));
  auto stream = ctx->stream;
  // ATTACH-reply is always the first write on a fresh ctx -- no other writes
  // can have been queued before it, so wire the OK->dataReadLoop hand-off
  // directly here without competing with the generic kickConnWrite path.
  ctx->writing = true;
  boost::asio::async_write(
    *stream, boost::asio::buffer(*env),
    [this, ctx, env, status](const boost::system::error_code& ec,
                             std::size_t) {
      ctx->writing = false;
      if (ec || status != CES_OK) {
        teardownConn(ctx, kCloseReasonInternal, ctx->attached);
        return;
      }
      kickConnWrite(ctx);   // drain anything the child sent meanwhile
      dataReadLoop(ctx);
    });
}

void LuaHandler::completeAttachToPid(std::shared_ptr<LuaConnCtx> ctx,
                                     uint8_t verb, uint64_t pid,
                                     uint64_t sigHash) {
  if (ctx->closed || !ctx->stream) return;
  ComputeHandler* ch = server_->computeHandler();
  if (!ch || !ch->instanceExists(pid)) {
    sendAttachReply(ctx, verb, CES_ERROR_COMPUTE_INSTANCE_NOT_FOUND, sigHash);
    return;
  }
  if (!ch->instanceAcceptsConnections(pid)) {
    sendAttachReply(ctx, verb, CES_ERROR_NOT_LISTENING, sigHash);
    return;
  }
  std::array<uint8_t, 32> userPk{};
  std::memcpy(userPk.data(), ctx->bound.boundPubkey.getHash().data(), 32);
  uint64_t connId = ch->openConnection(pid, userPk);
  if (connId == 0) {
    sendAttachReply(ctx, verb, CES_ERROR_COMPUTE_INSTANCE_NOT_FOUND, sigHash);
    return;
  }
  ctx->pid = pid;
  ctx->connId = connId;
  ctx->attached = true;
  conns_.emplace(ConnKey{pid, connId}, ctx);
  // The channel feeds the program from now on, so its reports pay the program
  // its compute payout.
  HashPrefix payee = ch->instancePayee(pid);
  if (payee != HashPrefix{})
    server_->_l2SetChannelPayee(ctx->bound.peer, ctx->bound.channelId, payee);
  LOGDEBUG << "builtin:lua attached" << VAR(pid) << VAR(connId);
  sendAttachReply(ctx, verb, CES_OK, sigHash, ch->instanceHello(pid));
}

// Read the per-op envelope for ATTACH (0x01) or ATTACH_BY_NAME (0x02):
//   0x01: [u8 0x01][u32 preLen=8][u64 pid][65 sig]
//   0x02: [u8 0x02][u32 preLen][u16 targetLen][target][65 sig]
void LuaHandler::readAttachVerb(std::shared_ptr<LuaConnCtx> ctx) {
  auto stream = ctx->stream;
  auto verbBuf = std::make_shared<std::array<uint8_t, 1>>();
  boost::asio::async_read(
    *stream, boost::asio::buffer(*verbBuf),
    [this, ctx, verbBuf](const boost::system::error_code& ec, std::size_t) {
      if (ec) { teardownConn(ctx, kCloseReasonInternal, false); return; }
      uint8_t verb = (*verbBuf)[0];
      if (verb != kVerbAttach && verb != kVerbAttachByName) {
        LOGDEBUG << "builtin:lua bad first verb" << VAR(int(verb));
        teardownConn(ctx, kCloseReasonInternal, false);
        return;
      }
      auto lenBuf = std::make_shared<std::array<uint8_t, 4>>();
      boost::asio::async_read(
        *ctx->stream, boost::asio::buffer(*lenBuf),
        [this, ctx, verb, lenBuf](const boost::system::error_code& e2,
                                  std::size_t) {
          if (e2) { teardownConn(ctx, kCloseReasonInternal, false); return; }
          uint32_t preLen = ces::Buffer::peek<uint32_t>(
            std::span<const uint8_t>(*lenBuf), 0);
          if (verb == kVerbAttach && preLen != 8) {
            teardownConn(ctx, kCloseReasonInternal, false);
            return;
          }
          if (verb == kVerbAttachByName &&
              (preLen < 3 || preLen > 2 + kMaxTargetLen)) {
            teardownConn(ctx, kCloseReasonInternal, false);
            return;
          }
          auto preBuf = std::make_shared<ces::Bytes>(preLen);
          boost::asio::async_read(
            *ctx->stream, boost::asio::buffer(*preBuf),
            [this, ctx, verb, preBuf](const boost::system::error_code& e3,
                                      std::size_t) {
              if (e3) { teardownConn(ctx, kCloseReasonInternal, false); return; }
              auto sigBuf = std::make_shared<std::array<uint8_t, 65>>();
              boost::asio::async_read(
                *ctx->stream, boost::asio::buffer(*sigBuf),
                [this, ctx, verb, preBuf, sigBuf]
                (const boost::system::error_code& e4, std::size_t) {
                  if (e4) {
                    teardownConn(ctx, kCloseReasonInternal, false);
                    return;
                  }
                  if (!ces::verifyPerOp(
                        ctx->bound, verb,
                        std::span<const uint8_t>(
                          preBuf->data(), preBuf->size()),
                        *sigBuf)) {
                    LOGDEBUG << "builtin:lua ATTACH sig verify FAILED";
                    teardownConn(ctx, kCloseReasonInternal, false);
                    return;
                  }
                  uint64_t sigHash = ces::sigDedupHash(*sigBuf);
                  ComputeHandler* ch = server_->computeHandler();
                  if (!ch) {
                    sendAttachReply(
                      ctx, verb, CES_ERROR_COMPUTE_INSTANCE_NOT_FOUND, sigHash);
                    return;
                  }

                  if (verb == kVerbAttach) {
                    uint64_t pid = ces::Buffer::peek<uint64_t>(
                      std::span<const uint8_t>(*preBuf), 0);
                    if (!ch->instanceExists(pid)) {
                      sendAttachReply(
                        ctx, verb, CES_ERROR_COMPUTE_INSTANCE_NOT_FOUND, sigHash);
                      return;
                    }
                    if (!ch->instanceAcceptsConnections(pid)) {
                      sendAttachReply(ctx, verb, CES_ERROR_NOT_LISTENING, sigHash);
                      return;
                    }
                    if (server_->_l2ProgramAccountBalanceSync(
                          ctx->bound.boundPubkey.getHash()) <= 0) {
                      sendAttachReply(
                        ctx, verb, CES_ERROR_INSUFFICIENT_BALANCE, sigHash);
                      return;
                    }
                    completeAttachToPid(ctx, verb, pid, sigHash);
                    return;
                  }

                  // kVerbAttachByName: [u16 targetLen][target]
                  uint16_t tlen = ces::Buffer::peek<uint16_t>(
                    std::span<const uint8_t>(*preBuf), 0);
                  if (tlen == 0 || preBuf->size() != 2u + tlen) {
                    sendAttachReply(ctx, verb, CES_ERROR_BAD_INPUT, sigHash);
                    return;
                  }
                  std::string target(
                    reinterpret_cast<const char*>(preBuf->data() + 2), tlen);

                  // Charge/credit check BEFORE waking any hibernated service so
                  // unfunded callers cannot trigger wakeups for free.
                  if (server_->_l2ProgramAccountBalanceSync(
                        ctx->bound.boundPubkey.getHash()) <= 0) {
                    sendAttachReply(
                      ctx, verb, CES_ERROR_INSUFFICIENT_BALANCE, sigHash);
                    return;
                  }

                  ComputeResolveResult info;
                  if (!ch->resolveTarget(target, info) || !info.exists ||
                      !info.redirect.empty()) {
                    sendAttachReply(
                      ctx, verb, CES_ERROR_COMPUTE_INSTANCE_NOT_FOUND, sigHash);
                    return;
                  }
                  if (info.state == static_cast<uint8_t>(ServiceRunState::Online)) {
                    if (ch->instanceAcceptsConnections(info.pid)) {
                      completeAttachToPid(ctx, verb, info.pid, sigHash);
                      return;
                    }
                    uint64_t now = getMicrosSinceEpoch();
                    if (info.isService && info.startedAtUs > 0 &&
                        now >= info.startedAtUs &&
                        (now - info.startedAtUs) < 2'000'000ULL) {
                      uint64_t pid = info.pid;
                      ch->waitForListener(
                        pid, kWakeListenTimeoutMs,
                        [this, ctx, verb, pid, sigHash](uint8_t lrc) {
                          if (lrc != CES_OK) {
                            sendAttachReply(ctx, verb, lrc, sigHash);
                            return;
                          }
                          completeAttachToPid(ctx, verb, pid, sigHash);
                        });
                      return;
                    }
                    sendAttachReply(ctx, verb, CES_ERROR_NOT_LISTENING, sigHash);
                    return;
                  }
                  if (info.state ==
                          static_cast<uint8_t>(ServiceRunState::Hibernated) &&
                      info.isService) {
                    // Charge the caller at least base feeQuery only after all
                    // synchronous wake checks pass inside ensureServiceRunning
                    // (never discounted to 0 on an idle box).
                    const auto& cfg = server_->_config();
                    uint64_t baseQuery = cfg.feeQuery > 0
                        ? static_cast<uint64_t>(cfg.feeQuery) : 0ULL;
                    uint64_t wakeFee = std::max<uint64_t>(
                        server_->discountFee(FeeKind::Query, cfg.feeQuery),
                        baseQuery);
                    int64_t errFee = static_cast<int64_t>(cfg.getFeeError());
                    minx::Hash signerHash = ctx->bound.boundPubkey.getHash();
                    auto charged = std::make_shared<bool>(false);
                    auto chargeWake = [this, wakeFee, errFee, signerHash,
                                       sigHash, charged]() -> uint8_t {
                      if (wakeFee == 0) return CES_OK;
                      uint8_t feeRc = CES_OK;
                      server_->_l2Transact([&](ces::LedgerTxn& t) {
                        // A channel has one ATTACH, so this is not the copy of an
                        // honest one. It must not wake a service for no fee.
                        if (t.isReplay(sigHash)) { feeRc = CES_ERROR_WRONG_NONCE; return; }
                        feeRc = t.signerSpend(signerHash, wakeFee, CES_NONCELESS, errFee);
                        if (feeRc == CES_OK) {
                          t.recordDedup(sigHash);
                          *charged = true;
                        }
                      });
                      return feeRc;
                    };
                    auto refundWake = [this, wakeFee, signerHash, charged]() {
                      if (!*charged || wakeFee == 0) return;
                      *charged = false;
                      server_->_l2Transact([&](ces::LedgerTxn& t) {
                        t.credit(signerHash, static_cast<int64_t>(wakeFee));
                      });
                    };
                    ch->ensureServiceRunning(
                      info.path, /*autoWake=*/true,
                      [this, ctx, verb, sigHash](uint8_t wrc, uint64_t pid) {
                        if (ctx->closed || !ctx->stream) return;
                        if (wrc != CES_OK || pid == 0) {
                          sendAttachReply(
                              ctx, verb,
                              wrc != CES_OK ? wrc : static_cast<uint8_t>(CES_ERROR_INTERNAL),
                              sigHash);
                          return;
                        }
                        ComputeHandler* ch2 = server_->computeHandler();
                        if (!ch2) {
                          sendAttachReply(ctx, verb,
                                          CES_ERROR_COMPUTE_INSTANCE_NOT_FOUND,
                                          sigHash);
                          return;
                        }
                        ch2->waitForListener(
                          pid, kWakeListenTimeoutMs,
                          [this, ctx, verb, pid, sigHash](uint8_t lrc) {
                            if (lrc != CES_OK) {
                              sendAttachReply(ctx, verb, lrc, sigHash);
                              return;
                            }
                            completeAttachToPid(ctx, verb, pid, sigHash);
                          });
                      },
                      std::move(chargeWake), std::move(refundWake));
                    return;
                  }
                  sendAttachReply(
                    ctx, verb, CES_ERROR_COMPUTE_SERVICE_OFFLINE, sigHash);
                });
            });
        });
    });
}

// DATA mode read loop: read bytes from the stream, forward to the child via
// the supervisor's IPC. On error (channel closed by any party), tear down.
void LuaHandler::dataReadLoop(std::shared_ptr<LuaConnCtx> ctx) {
  if (ctx->closed || !ctx->stream) return;
  auto stream = ctx->stream;
  stream->async_read_some(
    boost::asio::buffer(ctx->readBuf),
    [this, ctx](const boost::system::error_code& ec, std::size_t n) {
      if (ec) {
        uint8_t reason = kCloseReasonNormal;
        if (ctx->stream) {
          auto cr = ctx->stream->getCloseReason();
          if (cr && *cr != minx::Rudp::CloseReason::PEER_CLOSED) {
            reason = kCloseReasonInternal;
          }
        }
        teardownConn(ctx, reason, true);
        return;
      }
      if (n > 0) {
        ctx->waiting += n + kPieceOverhead;
        if (ComputeHandler* h = server_->computeHandler())
          h->sendConnDataIn(ctx->pid, ctx->connId, ctx->readBuf.data(), n);
        givenBytes_ += n;
      }
      if (ctx->waiting > kMaxWaitingBytes || ctx->unread > kMaxUnreadBytes) {
        ctx->readPaused = true;
        return;
      }
      dataReadLoop(ctx);
    });
}

void LuaHandler::resumeRead(std::shared_ptr<LuaConnCtx> ctx) {
  if (!ctx->readPaused || ctx->waiting > kMaxWaitingBytes / 2 ||
      ctx->unread > kMaxUnreadBytes)
    return;
  ctx->readPaused = false;
  dataReadLoop(ctx);
}

void LuaHandler::handleConnTaken(uint64_t pid, uint64_t connId, std::size_t len) {
  takenBytes_ += len;
  auto it = conns_.find({pid, connId});
  if (it == conns_.end()) return;
  auto ctx = it->second;
  ctx->waiting -= std::min(ctx->waiting, len + kPieceOverhead);
  resumeRead(ctx);
}

void LuaHandler::channelEnded(const minx::SockAddr& peer, uint32_t channelId) {
  for (auto& [key, ctx] : conns_) {
    if (ctx->left || ctx->bound.channelId != channelId || ctx->bound.peer != peer) continue;
    ctx->left = ctx->stream->available();
    unreadTotal_ += ctx->left;
  }
  while (unreadTotal_ > maxUnreadTotal() && dropSlowestReader()) {}
}

LuaHandler::TestFlow LuaHandler::testFlow() {
  return runSync(server_->_rpcTaskIOExecutor(), [&] {
    TestFlow f{givenBytes_, takenBytes_, 0};
    for (const auto& [key, ctx] : conns_)
      if (ctx->readPaused) ++f.held;
    return f;
  });
}

void LuaHandler::serve(std::shared_ptr<minx::RudpStream> stream,
                       BoundChannelContext bound) {
  auto ctx = std::make_shared<LuaConnCtx>();
  ctx->stream = std::move(stream);
  ctx->bound = std::move(bound);
  readAttachVerb(ctx);
}

void LuaHandler::stop() {
  // Tear down all known conns. We don't notify the children -- the compute
  // supervisor's own teardown does that via onInstanceDying as it kills each.
  for (auto& [_, ctx] : conns_) {
    ctx->closed = true;
    dropQueue(*ctx);
    if (ctx->stream) {
      ctx->stream->shutdown(kRudpStreamCloseTimeout, minx::Rudp::CloseReason::ABORTED);
      ctx->stream.reset();
    }
  }
  conns_.clear();
}

void LuaHandler::handleConnDataOut(uint64_t pid, uint64_t connId,
                                   const uint8_t* data, std::size_t len) {
  auto it = conns_.find({pid, connId});
  if (it == conns_.end()) return;
  auto ctx = it->second;
  if (ctx->closed || ctx->closeAfterWrites || !ctx->stream || len == 0) return;
  ctx->writeQueue.push_back(std::make_shared<ces::Bytes>(data, data + len));
  ctx->unread += len + kPieceOverhead;
  unreadTotal_ += len + kPieceOverhead;
  kickConnWrite(ctx);
  while (unreadTotal_ > maxUnreadTotal() && dropSlowestReader()) {}
}

uint64_t LuaHandler::maxUnreadTotal() const {
  const ComputeHandler* h = server_->computeHandler();
  return std::max(kMinUnreadTotal, h ? h->effectiveMemBudgetBytes() / 8 : 0);
}

void LuaHandler::dropQueue(LuaConnCtx& ctx) {
  unreadTotal_ -= ctx.unread + ctx.left;
  ctx.unread = ctx.left = 0;
  ctx.writeQueue.clear();
}

bool LuaHandler::dropSlowestReader() {
  const auto held = [](const LuaConnCtx& c) { return c.unread + c.left; };
  std::shared_ptr<LuaConnCtx> worst;
  std::size_t worstSum = 0;
  for (auto it = conns_.begin(); it != conns_.end();) {   // the pids are in order
    const uint64_t pid = it->first.first;
    std::shared_ptr<LuaConnCtx> most;
    std::size_t sum = 0;
    for (; it != conns_.end() && it->first.first == pid; ++it) {
      sum += held(*it->second);
      if (!most || held(*it->second) > held(*most)) most = it->second;
    }
    if (sum > worstSum) { worstSum = sum; worst = most; }
  }
  if (!worst) return false;
  LOGDEBUG << "builtin:lua slow reader dropped" << VAR(worst->pid)
           << VAR(worst->connId) << VAR(worst->unread);
  // A graceful close waits for the write in flight, and that one never ends.
  auto stream = worst->stream;
  teardownConn(worst, kCloseReasonInternal, /*notifyChild=*/true);
  if (stream) stream->close(minx::Rudp::CloseReason::ABORTED);
  return true;
}

void LuaHandler::handleConnClose(uint64_t pid, uint64_t connId) {
  auto it = conns_.find({pid, connId});
  if (it == conns_.end()) return;
  // Program asked us to close. Don't echo CONN_CLOSED back to it.
  it->second->closeAfterWrites = true;
  kickConnWrite(it->second);
}

void LuaHandler::onInstanceDying(uint64_t pid, bool clean) {
  // The program is gone, so each connection routed to it ends, after the bytes
  // that the program wrote before. closeAfterWrites keeps the end from the child.
  // kickConnWrite can take a connection out of conns_, so collect them first.
  std::vector<std::shared_ptr<LuaConnCtx>> ending;
  for (const auto& [key, ctx] : conns_)
    if (key.first == pid) ending.push_back(ctx);
  for (const auto& ctx : ending) {
    if (!ctx->closeAfterWrites) ctx->aborted = !clean;
    ctx->closeAfterWrites = true;
    kickConnWrite(ctx);
  }
}

} // namespace ces
