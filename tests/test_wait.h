// The wait of the tests. A test waits for the event that it needs, not for a
// guessed time: a loaded machine can take any time, and a fixed sleep is too
// long on every other run. The limit only bounds a failure, so it is generous.

#pragma once

#include <algorithm>
#include <chrono>
#include <thread>

namespace ces {

inline constexpr std::chrono::seconds kTestWaitLimit{60};

// Look at `cond` until it is true or `limit` passes. The first looks come
// quickly after each other, and the later ones each `every`. A probe that costs
// more (a process, a connection) looks less often.
template <class F>
bool waitUntil(F&& cond,
               std::chrono::steady_clock::duration limit = kTestWaitLimit,
               std::chrono::steady_clock::duration every =
                   std::chrono::milliseconds(5)) {
  const auto end = std::chrono::steady_clock::now() + limit;
  std::chrono::steady_clock::duration pause = std::chrono::microseconds(100);
  for (;;) {
    if (cond()) return true;
    if (std::chrono::steady_clock::now() >= end) return false;
    std::this_thread::sleep_for(std::min(pause, every));
    if (pause < every) pause += pause / 2;
  }
}

}  // namespace ces
