// peer_handler.cpp - builtin:peer handler (per-server object). See the header.
//
// One PeerHandler per CesServer; no process-global state. Owns the link state
// machine, the reconcile pass, and the service-tagged message bus extensions
// ride. The lower-pubkey side dials, the higher accepts.
//
// A link keeps TWO RUDP channels to its peer: a control channel and a bulk
// channel, both bound to /ces/peer/1 and both delivering identical frames to
// the same service router. Outbound frames are split by SIZE -- small ones ride
// control, large ones ride bulk -- so a long download never head-of-line-blocks
// consensus. The two channels are independent RUDP streams, so this is a purely
// local routing choice: the peers need not agree which channel is which. A link
// needs only ONE channel up to work; if the other never opens or dies, every
// frame rides the survivor (a latency/QoS regression, not a lost link) until the
// reconcile pass regenerates it. On establish each channel is marked persistent
// (RudpStream::setPersistent) so RUDP's idle GC never closes it.

#include <ces/l2/peer_handler.h>
#include <ces/buffer.h>

#include <ces/cesplex/bind_client.h>
#include <ces/cesplex/wire.h>
#include <ces/keys.h>
#include <ces/l2/compute_handler.h>
#include <ces/server.h>
#include <ces/types.h>

#include <minx/blog.h>
#include <minx/rudp/rudp.h>
#include <minx/rudp/rudp_stream.h>

#include <boost/asio/buffer.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/write.hpp>

#include <array>
#include <chrono>
#include <cstring>
#include <deque>
#include <future>
#include <random>
#include <span>
#include <vector>

LOG_MODULE("plex");

namespace ces {

namespace {

// Reconcile cadence: dial missing links, regenerate a link's missing channel,
// drop links whose peer left the table.
constexpr int kDefaultReconcileIntervalMs = 15000;
// Keepalive cadence on established channels: send a ping after this much
// inbound silence, and close the channel after kDefaultKeepaliveTimeoutMs with
// no inbound bytes. Empty-service control frames ([u32 3][u16 0][u8 kind])
// carry ping/pong without colliding with extension service names.
constexpr int kDefaultKeepaliveIntervalMs = 15000;
constexpr int kDefaultKeepaliveTimeoutMs  = 45000;
constexpr uint8_t kKeepalivePing = 0x01;
constexpr uint8_t kKeepalivePong = 0x02;
// Bind-handshake deadline; a dial whose peer never replies is torn down and
// retried on the next reconcile.
constexpr int kDialTimeoutSec = 10;
// Max bytes in one mesh-message frame (after the 4-byte length prefix). Large
// enough for a bulk sync piece; a degraded single-channel link carries such a
// piece on the control channel too. Kept well under the RUDP per-channel reorder
// cap (1 MB) so a fully-reordered frame still reassembles. Server-to-server mesh
// only, so a trusted bound.
constexpr uint32_t kMaxPeerFrame = 256 * 1024;
// Frames larger than this take the bulk channel, smaller ones the control channel.
// Set just under a full bulk piece (max_message, 64 KiB) so only max-sized chunker
// pieces leave the control lane; a consensus proposal, even a large one, stays on it.
// Only a QoS choice: both lanes feed one handler and pieces reassemble by offset.
constexpr uint32_t kBulkThreshold = 60 * 1024;
// The bytes that wait for one peer before a message to it is dropped. An extension gives its data
// faster than a link carries it, and a peer can ask for data and never take it. A hyle node gives
// a whole chain state at once, so this is well over one.
constexpr std::size_t kMaxLinkQueueBytes = 128 * 1024 * 1024;

}  // namespace

struct OutFrame {
  std::shared_ptr<ces::Bytes> bytes;
  uint8_t ctrlKind = 0;   // 0 = app frame, kKeepalivePing, or kKeepalivePong
};

// One physical RUDP channel of a link (control or bulk). A link holds two.
struct PeerChannel {
  uint32_t channelId = 0;
  std::shared_ptr<minx::RudpStream> stream;
  bool established = false;
  bool dialing = false;                    // a dial handshake is in flight
  std::array<uint8_t, 8 * 1024> readBuf{};
  ces::Bytes rxBuf;                        // inbound framing accumulator
  std::deque<OutFrame> writeQueue;
  std::size_t queued = 0;                  // the bytes in writeQueue
  bool writing = false;
  bool pingQueued = false;
  bool pongQueued = false;
  std::chrono::steady_clock::time_point lastRx{};
  std::chrono::steady_clock::time_point lastPingSent{};
  std::shared_ptr<boost::asio::steady_timer> dialTimer;   // dial phase

  bool up() const { return established && stream != nullptr; }
};

struct PeerLink : std::enable_shared_from_this<PeerLink> {
  minx::Hash ckey{};                       // remote peer identity
  minx::SockAddr endpoint;                 // remote plex endpoint (dial only)
  bool outbound = false;                   // true = we dialed (we regenerate channels)
  bool closed = false;
  PeerChannel ctrl;                        // small frames
  PeerChannel bulk;                        // large frames
  bool anyUp() const { return ctrl.up() || bulk.up(); }
};

// ---------------------------------------------------------------------------
// Pure reconcile decision (free, stateless)
// ---------------------------------------------------------------------------

PeerLinkActions computePeerLinkActions(
    const std::vector<PeerLinkTarget>& peers,
    const minx::Hash& ourKey,
    const std::set<minx::Hash>& currentLinks) {
  PeerLinkActions out;
  std::set<minx::Hash> peerSet;
  for (const auto& p : peers) peerSet.insert(p.ckey);
  for (const auto& ck : currentLinks) {
    if (!peerSet.count(ck)) out.toDrop.push_back(ck);
  }
  for (const auto& p : peers) {
    if (!p.dialable) continue;
    if (currentLinks.count(p.ckey)) continue;
    if (!(ourKey < p.ckey)) continue;  // higher side waits for inbound
    out.toDial.push_back(p.ckey);
  }
  return out;
}

// ---------------------------------------------------------------------------
// PeerHandler
// ---------------------------------------------------------------------------

PeerHandler::PeerHandler(CesServer* server)
  : server_(server),
    reconcileInterval_(kDefaultReconcileIntervalMs),
    keepaliveInterval_(kDefaultKeepaliveIntervalMs),
    keepaliveTimeout_(kDefaultKeepaliveTimeoutMs) {}

PeerHandler::~PeerHandler() { stop(); }

void PeerHandler::teardownLink(std::shared_ptr<PeerLink> link) {
  if (!link || link->closed) return;
  link->closed = true;
  for (PeerChannel* ch : {&link->ctrl, &link->bulk}) {
    if (ch->dialTimer) {
      ch->dialTimer->cancel();
      ch->dialTimer.reset();
    }
    if (ch->stream) {
      // Close immediately so dead RUDP slots are freed before reconnect.
      ch->stream->close();
      ch->stream.reset();
    }
    ch->established = false;
    ch->dialing = false;
    ch->writing = false;
    ch->pingQueued = false;
    ch->pongQueued = false;
    ch->rxBuf.clear();
    ch->writeQueue.clear();
    ch->queued = 0;
  }
  {
    std::lock_guard<std::mutex> lk(linkMutex_);
    established_.erase(link->ckey);
  }
  auto it = links_.find(link->ckey);
  if (it != links_.end() && it->second == link) links_.erase(it);
}

// Close ONE channel of a link. The link survives on the other channel; only when
// both are down does the link tear down. The dialer regenerates the gap on the
// next reconcile.
void PeerHandler::closeChannel(std::shared_ptr<PeerLink> link, bool bulk) {
  if (!link || link->closed) return;
  PeerChannel& ch = bulk ? link->bulk : link->ctrl;
  if (ch.dialTimer) {
    ch.dialTimer->cancel();
    ch.dialTimer.reset();
  }
  if (ch.stream) {
    ch.stream->close();
    ch.stream.reset();
  }
  ch.established = false;
  ch.dialing = false;
  ch.writing = false;
  ch.pingQueued = false;
  ch.pongQueued = false;
  ch.rxBuf.clear();
  ch.writeQueue.clear();
  ch.queued = 0;
  if (!link->anyUp()) {
    teardownLink(link);
    return;
  }
  LOGDEBUG << "peer " << (bulk ? "bulk" : "control") << " channel down"
           << SVAR(minx::hashToString(link->ckey));
}

void PeerHandler::establishChannel(std::shared_ptr<PeerLink> link, bool bulk) {
  if (link->closed) return;
  PeerChannel& ch = bulk ? link->bulk : link->ctrl;
  const bool wasUp = link->anyUp();
  const auto now = std::chrono::steady_clock::now();
  ch.established = true;
  ch.dialing = false;
  ch.pingQueued = false;
  ch.pongQueued = false;
  ch.lastRx = now;
  ch.lastPingSent = now;
  if (ch.dialTimer) {
    boost::system::error_code ec;
    ch.dialTimer->cancel();
    ch.dialTimer.reset();
  }
  if (ch.stream) ch.stream->setPersistent();
  if (!wasUp) {
    std::lock_guard<std::mutex> lk(linkMutex_);
    established_.insert(link->ckey);
  }
  LOGINFO << (wasUp ? (bulk ? "peer bulk channel up" : "peer control channel up") : "peer-link up")
          << VAR(link->outbound) << SVAR(minx::hashToString(link->ckey));
  channelReadLoop(link, bulk);
}

void PeerHandler::channelReadLoop(std::shared_ptr<PeerLink> link, bool bulk) {
  if (link->closed) return;
  PeerChannel& setup = bulk ? link->bulk : link->ctrl;
  if (!setup.stream) return;
  auto stream = setup.stream;
  stream->async_read_some(
    boost::asio::buffer(setup.readBuf),
    [this, link, bulk, stream](const boost::system::error_code& ec, std::size_t n) {
      if (link->closed) return;
      PeerChannel& ch = bulk ? link->bulk : link->ctrl;
      if (ch.stream != stream) return;
      if (ec) { closeChannel(link, bulk); return; }
      if (n > 0) {
        ch.lastRx = std::chrono::steady_clock::now();
        ch.rxBuf.insert(ch.rxBuf.end(), ch.readBuf.data(), ch.readBuf.data() + n);
      }
      // Frames: [u32 total][u16 service_len][service][payload].
      // service_len == 0 is reserved for link control frames (keepalive ping/pong).
      size_t off = 0;
      while (ch.rxBuf.size() - off >= sizeof(uint32_t)) {
        uint32_t total = ces::Buffer::peek<uint32_t>(ch.rxBuf.data() + off);
        if (total < sizeof(uint16_t) || total > kMaxPeerFrame) {
          closeChannel(link, bulk);
          return;
        }
        if (ch.rxBuf.size() - off < sizeof(uint32_t) + total) break;
        const uint8_t* f = ch.rxBuf.data() + off + sizeof(uint32_t);
        uint16_t slen = ces::Buffer::peek<uint16_t>(f);
        if (sizeof(uint16_t) + static_cast<uint32_t>(slen) > total) {
          closeChannel(link, bulk);
          return;
        }
        const uint8_t* payload = f + sizeof(uint16_t) + slen;
        size_t plen = total - sizeof(uint16_t) - slen;
        if (slen == 0) {
          if (plen == 1 && payload[0] == kKeepalivePing)
            enqueueControlFrame(link, bulk, kKeepalivePong);
        } else {
          std::string service(reinterpret_cast<const char*>(f + sizeof(uint16_t)), slen);
          if (ComputeHandler* h = server_->computeHandler())
            h->routePeerMsg(service, link->ckey, payload, plen);
        }
        if (link->closed || ch.stream != stream) return;
        off += sizeof(uint32_t) + total;
      }
      if (off > 0) {
        ch.rxBuf.erase(ch.rxBuf.begin(), ch.rxBuf.begin() + off);
      }
      channelReadLoop(link, bulk);
    });
}

void PeerHandler::kickWrite(std::shared_ptr<PeerLink> link, bool bulk) {
  PeerChannel& ch = bulk ? link->bulk : link->ctrl;
  if (ch.writing || ch.writeQueue.empty() || link->closed || !ch.stream) return;
  ch.writing = true;
  auto head = ch.writeQueue.front().bytes;
  auto stream = ch.stream;
  boost::asio::async_write(
    *stream, boost::asio::buffer(*head),
    [this, link, bulk, stream, head](const boost::system::error_code& ec, std::size_t) {
      if (link->closed) return;
      PeerChannel& ch = bulk ? link->bulk : link->ctrl;
      if (ch.stream != stream) return;
      ch.writing = false;
      if (!ch.writeQueue.empty()) {
        uint8_t doneKind = ch.writeQueue.front().ctrlKind;
        ch.queued -= ch.writeQueue.front().bytes->size();
        ch.writeQueue.pop_front();
        if (doneKind == kKeepalivePing) ch.pingQueued = false;
        if (doneKind == kKeepalivePong) ch.pongQueued = false;
      }
      if (ec) { closeChannel(link, bulk); return; }
      kickWrite(link, bulk);
    });
}

void PeerHandler::enqueueControlFrame(std::shared_ptr<PeerLink> link,
                                      bool bulk, uint8_t kind) {
  if (!link || link->closed) return;
  PeerChannel& ch = bulk ? link->bulk : link->ctrl;
  if (!ch.up()) return;
  if (kind == kKeepalivePing && ch.pingQueued) return;
  if (kind == kKeepalivePong && ch.pongQueued) return;

  auto frame = std::make_shared<ces::Bytes>();
  frame->reserve(sizeof(uint32_t) + sizeof(uint16_t) + 1);
  ces::Buffer::put<uint32_t>(*frame, static_cast<uint32_t>(sizeof(uint16_t) + 1));
  ces::Buffer::put<uint16_t>(*frame, 0);
  frame->push_back(kind);

  if (kind == kKeepalivePing) ch.pingQueued = true;
  if (kind == kKeepalivePong) ch.pongQueued = true;

  // Place ahead of queued app frames while leaving any in-flight front() intact.
  auto pos = ch.writeQueue.begin();
  if (ch.writing && !ch.writeQueue.empty()) ++pos;
  ch.queued += frame->size();
  ch.writeQueue.insert(pos, OutFrame{std::move(frame), kind});
  kickWrite(link, bulk);
}

void PeerHandler::dialChannel(std::shared_ptr<PeerLink> link, bool bulk) {
  if (link->closed) return;
  PeerChannel& ch = bulk ? link->bulk : link->ctrl;
  if (ch.up() || ch.dialing) return;
  minx::Rudp* rudp = server_->_rpcRudp();
  if (!rudp) return;
  auto exec = server_->_rpcTaskIOExecutor();
  if (!exec) return;

  ch.dialing = true;
  std::random_device rd;
  ch.channelId = static_cast<uint32_t>(rd());
  ch.stream = std::make_shared<minx::RudpStream>(exec);

  rudp->tick(getMonotonicMicros());
  if (!rudp->registerChannel(link->endpoint, ch.channelId, ch.stream)) {
    closeChannel(link, bulk);
    return;
  }

  ch.dialTimer = std::make_shared<boost::asio::steady_timer>(exec);
  ch.dialTimer->expires_after(std::chrono::seconds(kDialTimeoutSec));
  std::weak_ptr<PeerLink> wl = link;
  ch.dialTimer->async_wait([this, wl, bulk](const boost::system::error_code& ec) {
    if (ec) return;
    if (auto l = wl.lock()) {
      PeerChannel& c = bulk ? l->bulk : l->ctrl;
      if (!c.up()) closeChannel(l, bulk);
    }
  });

  // The bind refuses a hello with another key than the peer's: a misroute,
  // or a party in the middle.
  auto stream = ch.stream;
  ces::asyncClientBind(
    stream, CES_PEER_PROTO, server_->_serverKeyPair(), link->ckey,
    [this, link, bulk, stream](ces::BindError err, ces::ServerHello,
                               ces::BindDigest) {
      if (link->closed) return;
      PeerChannel& ch = bulk ? link->bulk : link->ctrl;
      if (ch.stream != stream) return;   // a later dial owns the slot now
      if (err != ces::BindError::None) { closeChannel(link, bulk); return; }
      establishChannel(link, bulk);
      // Once control is up, open the bulk channel for QoS. Bulk failing later is
      // harmless -- reconcile retries and the link runs degraded meanwhile.
      if (!bulk && link->outbound && !link->bulk.up() && !link->bulk.dialing)
        dialChannel(link, /*bulk=*/true);
    });
}

void PeerHandler::dialPeer(const minx::Hash& ckey,
                           const minx::SockAddr& endpoint) {
  if (links_.count(ckey)) return;  // already linked or dialing
  auto link = std::make_shared<PeerLink>();
  link->ckey = ckey;
  link->endpoint = endpoint;
  link->outbound = true;
  links_[ckey] = link;  // reserve so reconcile won't redial
  dialChannel(link, /*bulk=*/false);  // control first; bulk follows on establish
}

void PeerHandler::reconcileOnce() {
  auto peers = server_->_peerLinkTargets();
  const minx::Hash ourKey = server_->_serverKeyPair().getPublicKeyAsHash();
  std::set<minx::Hash> current;
  for (const auto& [k, _] : links_) current.insert(k);

  auto actions = computePeerLinkActions(peers, ourKey, current);
  for (const auto& ck : actions.toDrop) {
    auto it = links_.find(ck);
    if (it != links_.end()) teardownLink(it->second);
  }
  for (const auto& ck : actions.toDial) {
    for (const auto& p : peers) {
      if (p.ckey == ck && p.dialable) { dialPeer(ck, p.endpoint); break; }
    }
  }
  // Regenerate a missing channel on our outbound links (control died, or the
  // bulk channel never opened / dropped). Snapshot first: dialing can teardown.
  std::vector<std::shared_ptr<PeerLink>> outbound;
  for (const auto& [k, link] : links_)
    if (!link->closed && link->outbound) outbound.push_back(link);
  for (const auto& link : outbound) {
    if (link->closed) continue;
    for (const auto& p : peers) {
      if (p.ckey == link->ckey && p.dialable) {
        link->endpoint = p.endpoint;
        break;
      }
    }
    if (!link->ctrl.up() && !link->ctrl.dialing) dialChannel(link, /*bulk=*/false);
    if (link->anyUp() && !link->bulk.up() && !link->bulk.dialing)
      dialChannel(link, /*bulk=*/true);
  }
}

void PeerHandler::scheduleReconcile() {
  if (!reconcileTimer_ || !running_.load()) return;
  reconcileTimer_->expires_after(reconcileInterval_);
  auto t = reconcileTimer_;
  t->async_wait([this, t](const boost::system::error_code& ec) {
    if (ec) return;
    if (!running_.load()) return;
    reconcileOnce();
    scheduleReconcile();
  });
}

std::chrono::milliseconds PeerHandler::keepaliveTickInterval() const {
  auto base = std::min(keepaliveInterval_, keepaliveTimeout_);
  return std::max(base / 3, std::chrono::milliseconds(1));
}

void PeerHandler::keepaliveTick() {
  const auto now = std::chrono::steady_clock::now();
  std::vector<std::shared_ptr<PeerLink>> snap;
  snap.reserve(links_.size());
  for (const auto& [k, link] : links_)
    if (link && !link->closed) snap.push_back(link);

  bool dropped = false;
  for (const auto& link : snap) {
    if (link->closed) continue;
    for (bool bulk : {false, true}) {
      if (link->closed) break;
      PeerChannel& ch = bulk ? link->bulk : link->ctrl;
      if (!ch.up()) continue;
      const auto sinceRx = now - ch.lastRx;
      if (sinceRx >= keepaliveTimeout_) {
        LOGINFO << "peer " << (bulk ? "bulk" : "control")
                << " channel keepalive timeout"
                << SVAR(minx::hashToString(link->ckey));
        closeChannel(link, bulk);
        dropped = true;
      } else if (sinceRx >= keepaliveInterval_ &&
                 (now - ch.lastPingSent) >= keepaliveInterval_) {
        ch.lastPingSent = now;
        enqueueControlFrame(link, bulk, kKeepalivePing);
      }
    }
  }
  if (dropped) reconcileOnce();
}

void PeerHandler::scheduleKeepalive() {
  if (!keepaliveTimer_ || !running_.load()) return;
  keepaliveTimer_->expires_after(keepaliveTickInterval());
  auto t = keepaliveTimer_;
  t->async_wait([this, t](const boost::system::error_code& ec) {
    if (ec) return;
    if (!running_.load()) return;
    keepaliveTick();
    scheduleKeepalive();
  });
}

void PeerHandler::serve(std::shared_ptr<minx::RudpStream> stream,
                        BoundChannelContext bound) {
  minx::Hash ckey = bound.boundPubkey.getHash();
  // Every server speaks /ces/peer/1 (a builtin), so the bind always succeeds;
  // the mesh is peer-only, so a binder not in our peer table is refused HERE.
  if (!server_->_isPeerByKey(ckey)) {
    stream->shutdown(kRudpStreamCloseTimeout);
    return;
  }
  std::shared_ptr<PeerLink> link;
  bool bulk = false;
  auto it = links_.find(ckey);
  if (it != links_.end() && !it->second->closed) {
    link = it->second;
    if (!link->ctrl.up()) {
      bulk = false;             // (re)fill the control slot
    } else if (!link->bulk.up()) {
      bulk = true;              // fill the bulk slot
    } else {
      // Both channels already up: a fresh bind means the peer restarted /
      // re-dialed. Replace the link and take this as its new control channel.
      teardownLink(link);
      link.reset();
    }
  }
  if (!link) {
    link = std::make_shared<PeerLink>();
    link->ckey = ckey;
    link->outbound = false;
    links_[ckey] = link;
    bulk = false;
  }
  PeerChannel& ch = bulk ? link->bulk : link->ctrl;
  if (ch.stream) {  // drop a stale half-open stream in this slot
    ch.stream->close();
    ch.stream.reset();
  }
  ch.stream = std::move(stream);
  ch.channelId = 0;  // inbound; the id is the dialer's, not tracked here
  establishChannel(link, bulk);
}

void PeerHandler::start() {
  running_.store(true);
  auto exec = server_->_rpcTaskIOExecutor();
  if (!exec) return;
  reconcileTimer_ = std::make_shared<boost::asio::steady_timer>(exec);
  keepaliveTimer_ = std::make_shared<boost::asio::steady_timer>(exec);
  boost::asio::post(exec, [this]() {
    if (!running_.load()) return;
    reconcileOnce();
    scheduleReconcile();
    scheduleKeepalive();
  });
}

void PeerHandler::stop() {
  running_.store(false);
  if (reconcileTimer_) {
    boost::system::error_code ec;
    reconcileTimer_->cancel();
    reconcileTimer_.reset();
  }
  if (keepaliveTimer_) {
    boost::system::error_code ec;
    keepaliveTimer_->cancel();
    keepaliveTimer_.reset();
  }
  for (auto& [k, link] : links_) {
    link->closed = true;
    for (PeerChannel* ch : {&link->ctrl, &link->bulk}) {
      if (ch->dialTimer) {
        boost::system::error_code ec;
        ch->dialTimer->cancel();
      }
      if (ch->stream) {
        ch->stream->shutdown(kRudpStreamCloseTimeout);
        // The io thread has stopped. A dial in flight holds its stream
        // through its pending read, so end the pending operations: their
        // completions then hold the last references, and they see
        // link->closed when they run.
        ch->stream->detach();
        ch->stream.reset();
      }
    }
  }
  links_.clear();
  {
    std::lock_guard<std::mutex> lk(linkMutex_);
    established_.clear();
  }
}

bool PeerHandler::isLinked(const minx::Hash& ckey) {
  std::lock_guard<std::mutex> lk(linkMutex_);
  return established_.count(ckey) > 0;
}

bool PeerHandler::hasLink(const minx::Hash& destKey) {
  auto it = links_.find(destKey);
  return it != links_.end() && !it->second->closed && it->second->anyUp();
}

void PeerHandler::reconcileNow() {
  auto exec = server_->_rpcTaskIOExecutor();
  if (!exec) return;
  runSync(exec, [this]() { reconcileOnce(); });
}

std::size_t PeerHandler::_testQueuedBytes(const minx::Hash& ckey) {
  return runSync(server_->_rpcTaskIOExecutor(), [&] {
    std::size_t sum = 0;
    auto it = links_.find(ckey);
    if (it == links_.end()) return sum;
    for (const PeerChannel* ch : {&it->second->ctrl, &it->second->bulk})
      for (const OutFrame& f : ch->writeQueue) sum += f.bytes->size();
    return sum;
  });
}

void PeerHandler::_testSetTimings(std::chrono::milliseconds keepaliveInterval,
                                  std::chrono::milliseconds keepaliveTimeout,
                                  std::chrono::milliseconds reconcileInterval) {
  auto exec = server_->_rpcTaskIOExecutor();
  if (!exec) return;
  runSync(exec, [this, keepaliveInterval, keepaliveTimeout, reconcileInterval]() {
    if (keepaliveInterval.count() > 0) keepaliveInterval_ = keepaliveInterval;
    if (keepaliveTimeout.count() > 0) keepaliveTimeout_ = keepaliveTimeout;
    if (reconcileInterval.count() > 0) reconcileInterval_ = reconcileInterval;
    if (running_.load()) {
      scheduleKeepalive();
      if (reconcileInterval.count() > 0) scheduleReconcile();
    }
  });
}

PeerHandler::LinkAge PeerHandler::_testAgeLink(const minx::Hash& ckey,
                                               std::chrono::milliseconds older) {
  return runSync(server_->_rpcTaskIOExecutor(), [&] {
    LinkAge age;
    auto it = links_.find(ckey);
    if (it == links_.end()) return age;
    const auto now = std::chrono::steady_clock::now();
    for (PeerChannel* ch : {&it->second->ctrl, &it->second->bulk}) {
      if (!ch->up()) continue;
      ch->lastRx -= older;
      ++age.up;
      age.silence = std::max(
        age.silence,
        std::chrono::duration_cast<std::chrono::milliseconds>(now - ch->lastRx));
    }
    return age;
  });
}

void PeerHandler::sendMessage(const minx::Hash& destKey,
                              const std::string& service,
                              const uint8_t* data, std::size_t len) {
  if (service.empty() || service.size() > 0xFFFF) return;
  auto it = links_.find(destKey);
  if (it == links_.end()) return;
  auto link = it->second;
  if (link->closed || !link->anyUp()) return;
  uint32_t total =
    static_cast<uint32_t>(sizeof(uint16_t) + service.size() + len);
  if (total > kMaxPeerFrame) return;
  if (link->ctrl.queued + link->bulk.queued + total > kMaxLinkQueueBytes) return;

  // Prefer the size-appropriate channel; fall back to the survivor when only one
  // is up (degraded latency, still delivered).
  const bool big = total > kBulkThreshold;
  bool bulk;
  if ((big ? link->bulk : link->ctrl).up()) bulk = big;
  else if ((big ? link->ctrl : link->bulk).up()) bulk = !big;
  else return;

  PeerChannel& ch = bulk ? link->bulk : link->ctrl;
  auto frame = std::make_shared<ces::Bytes>();
  frame->reserve(sizeof(uint32_t) + total);
  ces::Buffer::put<uint32_t>(*frame, total);
  ces::Buffer::put<uint16_t>(*frame, static_cast<uint16_t>(service.size()));
  frame->insert(frame->end(), service.begin(), service.end());
  if (len > 0) frame->insert(frame->end(), data, data + len);
  ch.queued += frame->size();
  ch.writeQueue.push_back(OutFrame{std::move(frame), 0});
  ++sentMessages_;
  kickWrite(link, bulk);
}

} // namespace ces
