// compute_lua_handler.h - builtin:lua: per-server channel-routing handler.
//
// Mounts /ces/lua/1. Routes a user's signed-bound RUDP channel to a running
// cesluajitd instance via a one-shot ATTACH verb, then shovels raw bytes both
// ways through the compute supervisor's IPC.
//
// One LuaHandler OBJECT per CesServer (owned by the server). No process-global
// state. Lifecycle: the server constructs a LuaHandler(this), mounts it into
// its CesPlex, and drops it (after stop()) on shutdown.

#pragma once

#include <ces/cesplex/mux.h>   // CesPlexHandler, BoundChannelContext
#include <minx/rudp/rudp_stream.h>

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <utility>

namespace ces {

class CesServer;
struct LuaConnCtx;   // per-connection state, defined in the .cpp

class LuaHandler : public CesPlexHandler {
public:
  explicit LuaHandler(CesServer* server);
  ~LuaHandler();

  LuaHandler(const LuaHandler&) = delete;
  LuaHandler& operator=(const LuaHandler&) = delete;

  // CesPlexHandler: a freshly-bound /ces/lua/1 channel. Reads the one-shot
  // ATTACH verb, then enters raw-byte DATA mode into the target instance.
  void serve(std::shared_ptr<minx::RudpStream> stream,
             BoundChannelContext bound) override;

  // Tear down all routed connections. Call on shutdown before CesPlex /
  // rpcRudp_ go away.
  void stop();

  // Cross-handler dispatchers, called by the compute supervisor when a child
  // writes bytes back / closes a conn from the program side, or an instance
  // dies. Reached via server->luaHandler().
  void handleConnDataOut(uint64_t pid, uint64_t connId,
                         const uint8_t* data, std::size_t len);
  void handleConnClose(uint64_t pid, uint64_t connId);
  // The program takes `len` bytes that waited for it.
  void handleConnTaken(uint64_t pid, uint64_t connId, std::size_t len);
  // `clean` is false when the program did not end by itself. Its users then read an
  // error at the end and not eof, because the output can be a part.
  void onInstanceDying(uint64_t pid, bool clean);
  // The channel of a user ended. Nobody pays for what he sent and the program did not
  // take yet, so it counts for maxUnreadTotal.
  void channelEnded(const minx::SockAddr& peer, uint32_t channelId);

  // The bytes of the users that went to their programs so far, the ones that the
  // programs took, and the connections that the server does not read because their
  // program is behind. Any thread.
  struct TestFlow {
    uint64_t given = 0;
    uint64_t taken = 0;
    std::size_t held = 0;
  };
  TestFlow testFlow();

private:
  using ConnKey = std::pair<uint64_t, uint64_t>;   // (pid, conn_id)

  void teardownConn(std::shared_ptr<LuaConnCtx> ctx, uint8_t reason,
                    bool notifyChild);
  void kickConnWrite(std::shared_ptr<LuaConnCtx> ctx);
  void sendAttachReply(std::shared_ptr<LuaConnCtx> ctx, uint8_t verb,
                       uint8_t status, uint64_t reqSigHash,
                       const std::vector<uint8_t>& hello = {});
  void completeAttachToPid(std::shared_ptr<LuaConnCtx> ctx, uint8_t verb,
                           uint64_t pid, uint64_t sigHash);
  void readAttachVerb(std::shared_ptr<LuaConnCtx> ctx);
  void dataReadLoop(std::shared_ptr<LuaConnCtx> ctx);
  // Read the user again when less waits for the program and for the user.
  void resumeRead(std::shared_ptr<LuaConnCtx> ctx);
  // What may wait for all users together: an eighth of the memory budget of the
  // programs. A program writes as fast as it can, and a user can read nothing.
  uint64_t maxUnreadTotal() const;
  void dropQueue(LuaConnCtx& ctx);
  // End the connection with the most waiting bytes, of the program that has the
  // most of them. False when nothing waits.
  bool dropSlowestReader();

  CesServer* server_;
  std::map<ConnKey, std::shared_ptr<LuaConnCtx>> conns_;
  uint64_t unreadTotal_ = 0;   // the sum of LuaConnCtx::unread and ::left
  uint64_t givenBytes_ = 0;    // for testFlow
  uint64_t takenBytes_ = 0;    // for testFlow
};

} // namespace ces
