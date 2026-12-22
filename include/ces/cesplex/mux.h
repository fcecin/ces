// mux.h — CesPlex, the CES-protocol connection controller / multiplexer
//
// CesPlex is a Layer-1, general-purpose mechanism: it latches onto a MINX
// engine that speaks CES and multiplexes it. It knows the CES protocol and
// nothing about who hosts it (see CesPlexHost — the only host interface:
// sign + rate disclosure + a sink for measured resource usage). CesServer uses
// one on its secondary port; a ledgerless host (the cesluajitd compute
// child) can use one too. The L2 protocols
// (file / compute / lua) are handlers that ride this bus — users of it,
// not part of it.
//
// Every inbound RUDP channel speaks a SIGNED bind handshake, which also
// selects the protocol (see cesplex/wire.h for the wire format), before any
// protocol-specific bytes flow. On bind OK, the handler registered under
// the requested name takes over the channel for its life and the channel
// is metered against its bound payer. On NACK, the channel closes.
//
// Handler shape: statically-linked C++ handler, registered at program
// load via a Meyer-style static init into a process-wide registry.
// CES core ships handlers for "file", "compute", and "lua"; downstream
// binaries can register their own (e.g., a content-server linking
// ceslib to add "rpc"). The protocol name "/ces/rpc/1" is reserved
// but unhandled by CES core itself.
//
// Threading: a CesPlex instance lives on its host's single bus strand
// (the CesServer's rpcTaskIO_). All of acceptInbound / per-channel
// session callbacks / handler.serve invocations run on that strand. A
// handler that wants to do anything long-running should hop off to
// another executor; the framework keeps its own bookkeeping on the strand.
//
// Extensibility: a CesPlex serves only handler objects its host mounts
// via mount(). The host owns the name->class choice (CesServer does it in
// resolveBuiltin). No global registry, no dynamic loading, no plugin API.

#pragma once

#include <ces/buffer.h>
#include <ces/cesplex/wire.h>
#include <ces/keys.h>
#include <ces/types.h>
#include <minx/rudp/rudp.h>
#include <minx/rudp/rudp_stream.h>
#include <minx/types.h>

#include <boost/asio/io_context.hpp>

#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace ces {
class ChannelMeter;
}

namespace ces {

// -----------------------------------------------------------------------
// Per-channel resource usage — what CesPlex measures, what the host prices
// -----------------------------------------------------------------------
//
// CesPlex measures; it does not price. A tick reports each channel's raw
// resource deltas to the host, which decides what they cost in its own
// units. No credits here — just bytes and byte-time.
struct CesPlexUsage {
  uint64_t bytesSent = 0;        // wire bytes sent this tick
  uint64_t bytesReceived = 0;    // wire bytes received this tick
  uint64_t memByteSeconds = 0;   // RUDP buffer residency this tick (byte·s)
  uint64_t ageSeconds = 0;       // wall seconds the channel lived this tick
  bool final = false;            // the channel ended: this is its last report
};

// -----------------------------------------------------------------------
// CesPlexHost — the host interface
// -----------------------------------------------------------------------
//
// CesPlex is a general-purpose connection controller / multiplexer that
// latches onto a MINX engine speaking CES. It is Layer 1: it knows the CES
// protocol and measures its own memory + net resources, and nothing else.
// It does NOT know credits, does NOT price usage, and does NOT decide when
// a connection has "run out" — the host does all accounting and all
// closing. The host supplies an identity (to sign) and a sink for measured
// per-channel usage. CesServer implements this against its ledger; a
// ledgerless host (e.g. the cesluajitd compute child) forwards usage to its
// parent. No CesServer, no ledger, no L2 in here.
struct CesPlexHost {
  virtual ~CesPlexHost() = default;
  // Signs the bind reply and every per-op response on this bus.
  virtual const KeyPair& cesplexSigningKey() const = 0;
  // Report one channel's measured resource usage since its last report. The
  // meter reports at each tick, and once more when the channel closes. The
  // host does ALL the accounting: it prices the usage in its own units,
  // charges `payer`, and — if the payer can't cover it — closes (peer,
  // channelId). A final report (usage.final) closes nothing: the channel is
  // gone, and its id can already name a new channel. `payee` is the account
  // of the program that the channel feeds (ChannelMeter::setPayee), or zero.
  // It runs on the Rudp's thread, and a final report runs inside the Rudp's
  // close, so it must not call into the Rudp (a close goes through a post).
  // Fire-and-forget from CesPlex's side: CesPlex never learns the cost and
  // never closes a channel for non-payment.
  virtual void cesplexReportUsage(const HashPrefix& payer,
                                  const HashPrefix& payee,
                                  const minx::SockAddr& peer,
                                  uint32_t channelId,
                                  const CesPlexUsage& usage) = 0;

  // Whether a bound channel for this protocol participates in metering.
  // Default true; a server-to-server protocol (the peer mesh) opts out,
  // since both ends pay from their own bottomless accounts. (Access control
  // is the handler's job, decided in serve(), not a bind-time gate here.)
  virtual bool cesplexChannelMetered(const std::string& /*proto*/) {
    return true;
  }

  // A bound metered channel ended, for whatever reason (a hang-up, the idle time,
  // no payment). It runs on the Rudp's thread, inside the Rudp's close, so it must
  // not call into the Rudp.
  virtual void cesplexChannelClosed(const minx::SockAddr& /*peer*/,
                                    uint32_t /*channelId*/) {}
};

// Graceful-close timeout for server-initiated channel teardown across
// every CesPlex handler. Plumbed into RudpStream::shutdown(timeout) at
// each handler's "we're done with this channel" site: the in-flight
// reply finishes draining into Rudp's sendBuf, then HS_CLOSE fires (or
// after 3 s in which the peer acks nothing). 0 here would equal
// closeChannel(), an RST, which loses any final bytes the user has not
// ACKed yet. The time starts only when no write waits for the reader, so a
// reader that takes nothing needs close().
inline constexpr auto kRudpStreamCloseTimeout = std::chrono::seconds(3);

// -----------------------------------------------------------------------
// Handler base class
// -----------------------------------------------------------------------
//
// A CesPlexHandler owns an inbound RUDP channel once the bind handshake
// has completed successfully with its registered name. The single
// virtual is `serve`; the handler implements whatever protocol it
// speaks by reading/writing on the stream and closing when done.
//
// Handlers are long-lived SINGLETONS (one instance per protocol,
// registered once at static-init time). `serve` may be called for
// many channels — interleaved on the rpcTaskIO_ strand, not in
// parallel across threads — so handler state must use per-channel
// state captured in its own async continuations. No mutexes are
// needed for the strand-shared bookkeeping; do need them for state
// shared with handler-internal threads (if the handler spawns any).
//
// LIFETIME CONTRACT — every handler MUST obey this:
//
//   The Rudp holds the stream while the channel exists, so the channel
//   stays open when a handler drops its own references. A handler that is
//   done must end the channel on success AND on failure, with
//   shutdown(kRudpStreamCloseTimeout), so that its last bytes go out, or
//   with close(). A channel that nobody ends stays open until the RUDP
//   inactivity time, and its payer pays for it.

// -----------------------------------------------------------------------
// SYS_L2_CALL — VM-to-L2 paid call routing
// -----------------------------------------------------------------------
//
// CesVM's SYS_L2_CALL routes a paid, reliable call into an in-CES (L2)
// built-in by an 8-byte discriminator (sha256 of the built-in mount name,
// first 8 bytes, matched as a flat array). Settlement is delivery-based and
// host-owned: the syscall burns `value` from the caller; on Delivered the
// host mints it to the payee, on a failure it refunds the caller. The
// built-in owns the fine addressing (the opaque `blob`) and the attempt.

// Delivery outcome. Delivered => mint payee; the others => refund payer. The
// numbers are the outcome that a VM followup reads. NoHandler is a permanent,
// immediate refuse (no registered target); Busy is an immediate refuse because
// the target holds too many calls, so the caller can try again;
// Timeout is give-up after the built-in could not hand off to a live target.
enum class L2CallOutcome { Delivered, NoHandler, Timeout, Busy };

// The connection that a caller waits on. It names one incarnation of a channel.
struct L2CallerChannel {
  minx::SockAddr peer{};
  uint32_t channelId = 0;
  uint64_t token = 0;     // the RUDP session token, 0 if the channel ended before the call
};

// A routed L2 call handed to a built-in. The discriminator already selected
// the handler; `blob` is the provider-ABI payload, opaque to core.
struct L2CallRequest {
  uint64_t   callId = 0;   // host-owned, unique; the idempotency / dedup key
  minx::Hash payer;        // the burned account (full key); the refund target
  uint64_t   value = 0;    // credits burned; minted to payee on Delivered
  Bytes      blob;         // provider-ABI payload (target + inner request)
  // Set for a call over a connection. The call has no deadline then, and it ends
  // with the connection. A call from a VM run has none.
  std::optional<L2CallerChannel> caller;
};

// The built-in reports the terminal outcome, possibly later and from another
// thread. On Delivered it names the payee (full 32-byte key, so the host can
// credit or create the account) to mint, and passes the program's reply bytes
// (empty on NoHandler / Timeout, or when on_l2call returned nothing). The host
// truncates the reply to the sink's ceiling. Idempotent by callId.
using L2CallReport =
  std::function<void(uint64_t callId, L2CallOutcome outcome,
                     const minx::Hash& payee, const Bytes& reply)>;

class CesPlexHandler {
public:
  virtual ~CesPlexHandler() = default;
  // Called once per inbound channel after the signed bind handshake
  // succeeded with this handler's name. The stream is pre-constructed
  // and ready for async_read/async_write. The bound context carries
  // the channel's principal identity (pubkey + payerPfx) and
  // anchoring state (bind digest + bind time)
  // — all set once at handoff, immutable for the channel's lifetime.
  // The handler stores the BoundChannelContext on its per-channel
  // state struct and uses it for every per-op verify (verifyPerOp).
  //
  // The handler owns the stream lifetime from here; CesPlex has
  // dropped its strong reference. See the LIFETIME CONTRACT above.
  virtual void serve(std::shared_ptr<minx::RudpStream> stream,
                     BoundChannelContext bound) = 0;

  // SYS_L2_CALL delivery. The discriminator already selected this handler.
  // Return CES_OK to accept (the handler owns the call and MUST invoke
  // `report` exactly once, possibly later and from any thread) or an
  // immediate error to refuse synchronously (the host refunds the caller).
  // The default refuses: a built-in without an L2-call capability is skipped.
  virtual uint8_t cesplexL2Call(const L2CallRequest& /*req*/,
                                L2CallReport /*report*/)
  { return CES_ERROR_UNSUPPORTED; }

  // CES_QUERY_BUILTIN_INFO: add this builtin's own public facts, such as the
  // prices that it charges now, as (key, value) entries. The host adds the
  // facts of the bus (the mounts and the network rates). It runs on the logic
  // strand. The reply is one datagram, so keep it to a few short entries.
  // The default adds none.
  virtual void cesplexInfo(
      std::vector<std::pair<std::string, std::string>>& /*out*/) {}
};

// -----------------------------------------------------------------------
// CesPlex — the multiplexer
// -----------------------------------------------------------------------
//
// One CesPlex instance per host bus. Constructed when the host's CES
// port comes up; destroyed when it goes down. All methods are expected
// to run on the host's single bus strand.

class CesPlex {
public:
  // Constructed with no bindings; the host mounts handler objects after
  // construction via mount(). There is no global registry: a CesPlex serves
  // only what its host explicitly mounts.
  //
  // `rudp` is the Rudp instance on the secondary port. CesPlex
  // installs channel-opened + receive callbacks on it that route
  // inbound channels through the bind handshake. `io` is the
  // io_context those callbacks run on (rpcTaskIO_).
  //
  // `meter` is optional (may be null). When non-null, every
  // inbound channel is registered with it post-bind so the tick can
  // measure its resource deltas and report them to the host.
  //
  // `host` supplies the bind-reply ingredients: cesplexSigningKey() to
  // sign the reply. May be null only for tests that don't exercise the
  // bind handshake.
  CesPlex(boost::asio::io_context& io,
          CesPlexHost* host,
          ChannelMeter* meter = nullptr);

  ~CesPlex();

  CesPlex(const CesPlex&) = delete;
  CesPlex& operator=(const CesPlex&) = delete;

  // Called by the host's Rudp::Listener::onAccept hook for
  // every fresh inbound HS_OPEN. Constructs a per-channel
  // RudpStream + Session, kicks off the bind-handshake read, and
  // returns the stream as the channel handler for Rudp to wire.
  //
  // Returns null (silent rejection) if no bindings were resolved at
  // ctor time, or if a session for these (peer, channelId) coords
  // already exists (duplicate accept). Otherwise always succeeds.
  //
  // After this returns, RUDP routes per-channel events (bytes,
  // close) directly to the returned stream — CesPlex no longer
  // intercepts on the receive path.
  std::shared_ptr<minx::Rudp::ChannelHandler> acceptInbound(
      const minx::SockAddr& peer, uint32_t channelId);

  // True if any bindings resolved at ctor time. If false, the select
  // handshake on every inbound channel will NACK — fine, but the
  // caller may want to skip constructing us entirely.
  bool hasAnyBinding() const { return !bindings_.empty(); }

  // Bind a per-host handler object to a protocol name. This is the ONLY way
  // handlers get bound: the host owns the handler's lifetime and the
  // name->object choice. A null handler unbinds the protocol. Call before the
  // socket opens (host construction), or post onto the bus strand if the
  // endpoint is already live.
  void mount(const std::string& proto, CesPlexHandler* handler);

  // Introspection — test-only. Number of live sessions awaiting bind.
  size_t _pendingSessionCount() const { return sessions_.size(); }

  // Test hook: the time that a new channel has to finish its bind.
  void _testSetBindDeadline(std::chrono::milliseconds t) { bindDeadline_ = t; }

private:
  // Per-channel session state: reads the name, writes the hello, reads the
  // rest of the bind, either
  // hands off to a handler (OK) or closes (NACK).
  struct Session;
  using SessionKey = std::pair<minx::SockAddr, uint32_t>;

  boost::asio::io_context& io_;
  CesPlexHost* host_;           // sends the hello and signs bind replies
  // False once this CesPlex is gone. A session's completion can still be
  // queued in io_ then (a stopped io_context keeps its handlers, and a
  // restart runs them), so each one checks this before it touches its parent
  // or a handler.
  std::shared_ptr<bool> alive_ = std::make_shared<bool>(true);
  ChannelMeter* channelMeter_;  // optional, may be null
  // A channel that did not bind in this time ends: nobody pays for its wait.
  // A client gives up its bind after 10 to 30 s.
  std::chrono::milliseconds bindDeadline_ = std::chrono::seconds(30);

  // Protocol-name → mounted handler object (host-owned). Filled by mount().
  std::map<std::string, CesPlexHandler*> bindings_;

  // In-flight inbound bind handshakes. Keyed by (peer, channelId).
  // Entries are removed once a handler takes over or the channel
  // closes.
  std::map<SessionKey, std::shared_ptr<Session>> sessions_;
  // How many of sessions_ each address block has (minx::getAddressPrefix).
  std::map<boost::asio::ip::address, size_t> sessionsPerBlock_;

  // Take a session out of both maps.
  void endSession(const SessionKey& key);
};

} // namespace ces
