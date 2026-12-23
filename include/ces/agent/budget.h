#pragma once

#include <boost/json.hpp>

#include <cstdint>
#include <ctime>
#include <functional>
#include <mutex>
#include <string>

namespace ces::agent {

struct BudgetSnapshot {
  uint64_t used = 0;
  uint64_t limit = 0;
  uint64_t promptTokens = 0;
  uint64_t cachedTokens = 0;
  uint64_t outputTokens = 0;
  std::string dayUtc;

  boost::json::object toJson() const;
};

// Server-enforced daily UTC token budget for the operator agent.
// Persists atomically to disk so restarts never reset daily spend.
class AgentBudgetTracker {
 public:
  AgentBudgetTracker(std::string persistPath, uint64_t dailyLimit);

  void setLimit(uint64_t dailyLimit);
  bool allow() const;
  // False while the tokens of today are ahead of the day. The pace starts with a tenth
  // of the limit at 00:00 UTC and reaches the limit at the end of the day, so a busy
  // hour leaves budget for the files of the evening. A limit of 0 has no pace.
  bool onPace() const;
  BudgetSnapshot record(uint64_t promptTokens, uint64_t cachedTokens,
                        uint64_t outputTokens);
  BudgetSnapshot snapshot() const;

  // Test hook: the clock of the day, in seconds since the epoch.
  void _testSetClock(std::function<std::time_t()> clock);

 private:
  std::time_t nowSecs() const;
  std::string currentUtcDay() const;
  void maybeResetLocked() const;
  void load();
  void saveLocked() const;

  std::string persistPath_;
  mutable std::mutex mu_;
  std::function<std::time_t()> clock_;   // _testSetClock. Before dayUtc_, which reads it.
  uint64_t limit_ = 0;
  mutable std::string dayUtc_;
  mutable uint64_t used_ = 0;
  mutable uint64_t prompt_ = 0;
  mutable uint64_t cached_ = 0;
  mutable uint64_t output_ = 0;
};

}  // namespace ces::agent
