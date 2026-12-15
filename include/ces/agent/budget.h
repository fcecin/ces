#pragma once

#include <boost/json.hpp>

#include <cstdint>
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
  BudgetSnapshot record(uint64_t promptTokens, uint64_t cachedTokens,
                        uint64_t outputTokens);
  BudgetSnapshot snapshot() const;

 private:
  static std::string currentUtcDay();
  void maybeResetLocked() const;
  void load();
  void saveLocked() const;

  std::string persistPath_;
  mutable std::mutex mu_;
  uint64_t limit_ = 0;
  mutable std::string dayUtc_;
  mutable uint64_t used_ = 0;
  mutable uint64_t prompt_ = 0;
  mutable uint64_t cached_ = 0;
  mutable uint64_t output_ = 0;
};

}  // namespace ces::agent
