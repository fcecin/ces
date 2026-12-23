// Waits for compute instance state in tests.

#pragma once

#include "test_wait.h"

#include <ces/server.h>
#include <ces/l2/compute_handler.h>
#include <ces/util/sync_call.h>

#include <string>

namespace ces {

// The child of `pid` has connected its IPC socket, so a deliver to it is no
// longer dropped.
inline bool waitInstanceConnected(CesServer& s, uint64_t pid) {
  return waitUntil([&] {
    return s.computeHandler()->testInstanceConnected(pid);
  });
}

// The program of `pid` called ces.conn.set_listener, so an ATTACH can land.
inline bool waitInstanceListening(CesServer& s, uint64_t pid) {
  return waitUntil([&] {
    return runSync(s._rpcTaskIOExecutor(), [&] {
      return s.computeHandler()->instanceAcceptsConnections(pid);
    });
  });
}

// Lua code of gate(n), which waits until the account `key` on the server has n credits.
// It asks over the network and blocks the whole program, so what the server sends to the
// program meanwhile stays unread. The program needs a compute port.
inline std::string luaGate(uint16_t serverPort, const minx::Hash& key) {
  std::string k;
  for (uint8_t b : key) k += "\\" + std::to_string(static_cast<int>(b));
  return "local function gate(n) coroutine.wrap(function()\n"
         "  while ces.remote_account_read('::1:" + std::to_string(serverPort) +
         "', '" + k + "') ~= n do end\n"
         "end)() end\n";
}

// The instance `pid` is gone from the supervisor.
inline bool waitInstanceGone(CesServer& s, uint64_t pid) {
  return waitUntil([&] {
    return !runSync(s._rpcTaskIOExecutor(), [&] {
      return s.computeHandler()->instanceExists(pid);
    });
  });
}

}  // namespace ces
