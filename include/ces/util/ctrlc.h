#pragma once

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <mutex>
#include <thread>

namespace ces {
namespace internal {
extern volatile std::sig_atomic_t g_interrupted;
}
inline bool interrupted() { return internal::g_interrupted != 0; }
inline bool notInterrupted() { return internal::g_interrupted == 0; }
inline int interruptCount() { return internal::g_interrupted; }

enum class WaitResult {
  Success,
  Timeout,
  Interrupted
};

template <typename Predicate>
inline WaitResult waitFor(uint64_t millis, Predicate pred) {
  auto duration = std::chrono::milliseconds(millis);
  auto start = std::chrono::steady_clock::now();
  while (std::chrono::steady_clock::now() - start < duration) {
    if (ces::interrupted())
      return WaitResult::Interrupted;
    if (pred())
      return WaitResult::Success;
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }
  return pred() ? WaitResult::Success : WaitResult::Timeout;
}

inline bool sleep(uint64_t millis) {
  return waitFor(millis, [] { return false; }) == WaitResult::Timeout;
}

// A place where threads wait for a condition that another thread makes true. After
// the change that thread calls notify(), and the wait ends at once.
class WaitPoint {
public:
  void notify() {
    { std::lock_guard<std::mutex> lock(mutex_); }
    cv_.notify_all();
  }

  // Each wait ends as Interrupted, now and later.
  void cancel() {
    {
      std::lock_guard<std::mutex> lock(mutex_);
      cancelled_ = true;
    }
    cv_.notify_all();
  }

  // `pred` runs on the caller's thread.
  template <typename Predicate>
  WaitResult waitFor(uint64_t millis, Predicate pred) {
    using Clock = std::chrono::steady_clock;
    const auto end = Clock::now() + std::chrono::milliseconds(millis);
    std::unique_lock<std::mutex> lock(mutex_);
    for (;;) {
      if (cancelled_ || ces::interrupted())
        return WaitResult::Interrupted;
      if (pred())
        return WaitResult::Success;
      const auto now = Clock::now();
      if (now >= end)
        return WaitResult::Timeout;
      // A signal handler cannot notify, so look at its flag from time to time.
      cv_.wait_until(lock, std::min(end, now + std::chrono::milliseconds(20)));
    }
  }

private:
  std::mutex mutex_;
  std::condition_variable cv_;
  bool cancelled_ = false;
};

} // namespace ces
