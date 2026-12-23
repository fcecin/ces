// peer_handler.h - builtin:peer: the per-server server-to-server mesh handler.
//
// Mounts /ces/peer/1 on the plex (rpc) port. A persistent, unmetered,
// bidirectional RUDP channel between two CES servers that are mutual entries
// in each other's peer tables, plus a service-tagged message bus that
// extensions ride (ces.peer.send / ces.peer.listen).
//
// One PeerHandler OBJECT per CesServer (owned by the server, holds a back
// pointer to it). No process-global state: N servers coexist in one process.
// All link bookkeeping runs on the server's rpcTaskIO_ strand.
//
// Lifecycle: the server constructs a PeerHandler(this), mounts it into its
// CesPlex (cesplex->mount(CES_PEER_PROTO, h)), and calls start(); on shutdown
// it calls stop() and drops the object (before CesPlex / rpcRudp_ go away).

#pragma once

#include <ces/cesplex/mux.h>   // CesPlexHandler, BoundChannelContext
#include <ces/keys.h>
#include <minx/types.h>
#include <minx/rudp/rudp_stream.h>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <vector>

#include <boost/asio/steady_timer.hpp>

namespace ces {

class CesServer;

// Protocol name for the server-to-server mesh. Mounted whenever the plex
// port is up (the master switch is rpc_port).
inline constexpr const char* CES_PEER_PROTO = "/ces/peer/1";

// A candidate peer for the mesh, flattened from the peer table for the
// reconcile pass. dialable = we know where to reach its plex port.
struct PeerLinkTarget {
  minx::Hash     ckey{};      // peer identity (account / peer-table key)
  minx::SockAddr endpoint;    // peer's plex (rpc) endpoint, valid iff dialable
  bool           dialable = false;
};

// Pure reconcile decision (no I/O, no state): from the current peer set, our
// identity, and the ckeys we already hold links to, decide which to dial and
// which to drop. Dial only peers we are the lower-pubkey side of (one channel
// per pair) that are dialable and unlinked; drop links whose peer is gone.
// Separately unit-tested.
struct PeerLinkActions {
  std::vector<minx::Hash> toDial;
  std::vector<minx::Hash> toDrop;
};
PeerLinkActions computePeerLinkActions(
    const std::vector<PeerLinkTarget>& peers,
    const minx::Hash& ourKey,
    const std::set<minx::Hash>& currentLinks);

// Per-link state, defined in the .cpp.
struct PeerLink;

class PeerHandler : public CesPlexHandler {
public:
  explicit PeerHandler(CesServer* server);
  ~PeerHandler();

  PeerHandler(const PeerHandler&) = delete;
  PeerHandler& operator=(const PeerHandler&) = delete;

  // CesPlexHandler: an inbound /ces/peer/1 channel handed off after bind.
  void serve(std::shared_ptr<minx::RudpStream> stream,
             BoundChannelContext bound) override;

  // Begin the reconcile pass (dial / drop / hold the mesh). Idempotent-safe
  // to call once at server start, after the rpc threads exist.
  void start();
  // Cancel the reconcile pass and tear down every link. Call before CesPlex /
  // rpcRudp_ are destroyed.
  void stop();

  // Send a service-tagged message to peer `destKey` over its /ces/peer/1 link.
  // Framed [u16 service_len][service][payload]; the far side routes it by
  // service to the extension that registered. No-op if no established link.
  // Runs on rpcTaskIO_ (the compute handler relays a child's ces.peer.send).
  //
  // A link keeps two RUDP channels up: small frames ride the control channel,
  // large ones the bulk channel, so a long download never head-of-line-blocks
  // consensus. If only one channel is up (the other died or never opened)
  // everything rides it -- a latency/QoS regression until reconcile regenerates
  // the missing channel, never a loss of the link. The size split and the
  // two-channel bookkeeping are internal here; a caller just sends a message.
  void sendMessage(const minx::Hash& destKey, const std::string& service,
                   const uint8_t* data, std::size_t len);

  // True if an established link to destKey exists right now. isLinked is
  // thread-safe (mutex-guarded mirror, for the web dashboard / tests);
  // hasLink is rpcTaskIO_-only (the message path).
  bool isLinked(const minx::Hash& ckey);
  bool hasLink(const minx::Hash& destKey);

  // Test hook: run one reconcile pass synchronously (blocks until dispatched
  // on rpcTaskIO_); dials it kicks off finish async, poll isLinked.
  void reconcileNow();

  // Test hook: the messages that went to a link so far. Any thread.
  uint64_t _testSentMessages() const { return sentMessages_.load(); }

  // Test hook: the bytes of the messages that wait for this peer.
  std::size_t _testQueuedBytes(const minx::Hash& ckey);

  // Test hook: override keepalive interval, dead-channel timeout, and optional
  // reconcile interval (0 keeps current) and re-arm timers on rpcTaskIO_.
  void _testSetTimings(
      std::chrono::milliseconds keepaliveInterval,
      std::chrono::milliseconds keepaliveTimeout,
      std::chrono::milliseconds reconcileInterval = std::chrono::milliseconds(0));

  // Test hook: how many channels of the link to `ckey` are up, and the longest time
  // that one of them got no byte, after that time grows by `older` on each one.
  struct LinkAge {
    int up = 0;
    std::chrono::milliseconds silence{0};
  };
  LinkAge _testAgeLink(const minx::Hash& ckey,
                       std::chrono::milliseconds older = std::chrono::milliseconds(0));

private:
  // `bulk` selects which of a link's two channels a per-channel op acts on.
  void teardownLink(std::shared_ptr<PeerLink> link);
  void closeChannel(std::shared_ptr<PeerLink> link, bool bulk);
  void establishChannel(std::shared_ptr<PeerLink> link, bool bulk);
  void channelReadLoop(std::shared_ptr<PeerLink> link, bool bulk);
  void kickWrite(std::shared_ptr<PeerLink> link, bool bulk);
  void enqueueControlFrame(std::shared_ptr<PeerLink> link, bool bulk,
                           uint8_t kind);
  void dialChannel(std::shared_ptr<PeerLink> link, bool bulk);
  void dialPeer(const minx::Hash& ckey, const minx::SockAddr& endpoint);
  void reconcileOnce();
  void scheduleReconcile();
  void keepaliveTick();
  void scheduleKeepalive();
  std::chrono::milliseconds keepaliveTickInterval() const;

  CesServer* server_;
  std::atomic<bool> running_{false};
  std::atomic<uint64_t> sentMessages_{0};
  std::shared_ptr<boost::asio::steady_timer> reconcileTimer_;
  std::shared_ptr<boost::asio::steady_timer> keepaliveTimer_;
  std::chrono::milliseconds reconcileInterval_{15000};
  std::chrono::milliseconds keepaliveInterval_{15000};
  std::chrono::milliseconds keepaliveTimeout_{45000};
  // rpcTaskIO_-only: the live links keyed by peer pubkey.
  std::map<minx::Hash, std::shared_ptr<PeerLink>> links_;
  // Cross-thread mirror of established link keys (web dashboard / tests).
  std::mutex linkMutex_;
  std::set<minx::Hash> established_;
};

} // namespace ces
