#include <ces/agent/budget.h>

#include "util.h"

#include <toml++/toml.hpp>

#include <ctime>
#include <iomanip>
#include <sstream>

namespace ces::agent {

namespace json = boost::json;

json::object BudgetSnapshot::toJson() const {
  json::object o;
  o["used"] = used;
  o["limit"] = limit;
  o["remaining"] = (limit > used) ? (limit - used) : 0ULL;
  o["prompt_tokens"] = promptTokens;
  o["cached_tokens"] = cachedTokens;
  o["output_tokens"] = outputTokens;
  o["day_utc"] = dayUtc;
  return o;
}

AgentBudgetTracker::AgentBudgetTracker(std::string persistPath,
                                       uint64_t dailyLimit)
    : persistPath_(std::move(persistPath)),
      limit_(dailyLimit),
      dayUtc_(currentUtcDay()) {
  load();
}

std::time_t AgentBudgetTracker::nowSecs() const {
  return clock_ ? clock_() : std::time(nullptr);
}

void AgentBudgetTracker::_testSetClock(std::function<std::time_t()> clock) {
  std::lock_guard<std::mutex> lk(mu_);
  clock_ = std::move(clock);
}

std::string AgentBudgetTracker::currentUtcDay() const {
  std::time_t now = nowSecs();
  std::tm utc{};
  gmtime_r(&now, &utc);
  std::ostringstream oss;
  oss << std::put_time(&utc, "%Y-%m-%d");
  return oss.str();
}

void AgentBudgetTracker::maybeResetLocked() const {
  const std::string today = currentUtcDay();
  if (dayUtc_ != today) {
    dayUtc_ = today;
    used_ = prompt_ = cached_ = output_ = 0;
  }
}

void AgentBudgetTracker::setLimit(uint64_t dailyLimit) {
  std::lock_guard<std::mutex> lk(mu_);
  limit_ = dailyLimit;
}

bool AgentBudgetTracker::allow() const {
  std::lock_guard<std::mutex> lk(mu_);
  maybeResetLocked();
  return limit_ > 0 && used_ < limit_;
}

bool AgentBudgetTracker::onPace() const {
  std::lock_guard<std::mutex> lk(mu_);
  maybeResetLocked();
  const double partOfDay = static_cast<double>(nowSecs() % 86'400) / 86'400.0;
  return limit_ == 0 || static_cast<double>(used_) <=
                            static_cast<double>(limit_) * (0.1 + 0.9 * partOfDay);
}

BudgetSnapshot AgentBudgetTracker::record(uint64_t promptTokens,
                                          uint64_t cachedTokens,
                                          uint64_t outputTokens) {
  std::lock_guard<std::mutex> lk(mu_);
  maybeResetLocked();
  prompt_ += promptTokens;
  cached_ += cachedTokens;
  output_ += outputTokens;
  used_ += promptTokens + outputTokens;
  saveLocked();
  return BudgetSnapshot{used_, limit_, prompt_, cached_, output_, dayUtc_};
}

BudgetSnapshot AgentBudgetTracker::snapshot() const {
  std::lock_guard<std::mutex> lk(mu_);
  maybeResetLocked();
  return BudgetSnapshot{used_, limit_, prompt_, cached_, output_, dayUtc_};
}

void AgentBudgetTracker::load() {
  if (persistPath_.empty()) return;
  std::error_code ec;
  if (!std::filesystem::exists(persistPath_, ec)) return;
  try {
    toml::table tbl = toml::parse_file(persistPath_);
    const std::string savedDay = tbl["day_utc"].value_or<std::string>("");
    if (savedDay == dayUtc_) {
      used_ = static_cast<uint64_t>(std::max<int64_t>(0, tbl["used"].value_or<int64_t>(0)));
      prompt_ = static_cast<uint64_t>(std::max<int64_t>(0, tbl["prompt_tokens"].value_or<int64_t>(0)));
      cached_ = static_cast<uint64_t>(std::max<int64_t>(0, tbl["cached_tokens"].value_or<int64_t>(0)));
      output_ = static_cast<uint64_t>(std::max<int64_t>(0, tbl["output_tokens"].value_or<int64_t>(0)));
    }
  } catch (...) {
  }
}

void AgentBudgetTracker::saveLocked() const {
  if (persistPath_.empty()) return;
  toml::table tbl;
  tbl.insert_or_assign("day_utc", dayUtc_);
  tbl.insert_or_assign("used", static_cast<int64_t>(used_));
  tbl.insert_or_assign("prompt_tokens", static_cast<int64_t>(prompt_));
  tbl.insert_or_assign("cached_tokens", static_cast<int64_t>(cached_));
  tbl.insert_or_assign("output_tokens", static_cast<int64_t>(output_));
  std::ostringstream oss;
  oss << tbl << '\n';
  detail::writeFileAtomic(persistPath_, oss.str());
}

}  // namespace ces::agent
