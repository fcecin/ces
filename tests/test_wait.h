// The wait of the tests. A test waits for the event that it needs, not for a
// guessed time: a loaded machine can take any time, and a fixed sleep is too
// long on every other run. The limit only bounds a failure, so it is generous.

#pragma once

#include <poll.h>
#include <sys/socket.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstddef>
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

// Reads `size` bytes from a blocking socket. False when they do not come in `limit`. A
// read of Boost.Asio does not end at SO_RCVTIMEO, because it waits again after it.
inline bool readWithin(int fd, void* to, std::size_t size,
                       std::chrono::milliseconds limit) {
  auto* at = static_cast<char*>(to);
  const auto end = std::chrono::steady_clock::now() + limit;
  while (size > 0) {
    const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
        end - std::chrono::steady_clock::now());
    if (left.count() <= 0) return false;
    pollfd p{fd, POLLIN, 0};
    const int ready = ::poll(&p, 1, static_cast<int>(left.count()));
    if (ready < 0 && errno == EINTR) continue;
    if (ready <= 0) return false;
    const ssize_t n = ::recv(fd, at, size, 0);
    if (n <= 0) return false;
    at += n;
    size -= static_cast<std::size_t>(n);
  }
  return true;
}

}  // namespace ces
