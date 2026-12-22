#include <ces/table_log.h>
#include <minx/blog.h>

LOG_MODULE("csv");

namespace ces {

void TableLog::report(const char* error) noexcept {
  const bool failed = error != nullptr;
  if (failed == failing_)
    return;
  failing_ = failed;
  try {
    if (failed)
      LOGERROR << "a ledger log takes no writes, its changes are only in memory"
               << VAL("table", table_) << VAL("error", error);
    else
      LOGINFO << "the ledger log takes writes again" << VAL("table", table_);
  } catch (...) {}
}

} // namespace ces
