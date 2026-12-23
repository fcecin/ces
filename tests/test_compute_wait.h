// Waits for compute instance state in tests.

#pragma once

#include "test_wait.h"

#include <ces/server.h>
#include <ces/l2/compute_handler.h>
#include <ces/util/sync_call.h>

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

// The instance `pid` is gone from the supervisor.
inline bool waitInstanceGone(CesServer& s, uint64_t pid) {
  return waitUntil([&] {
    return !runSync(s._rpcTaskIOExecutor(), [&] {
      return s.computeHandler()->instanceExists(pid);
    });
  });
}

}  // namespace ces
