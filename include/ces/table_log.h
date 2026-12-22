#pragma once

#include <cstdint>
#include <exception>

namespace ces {

// When a ledger table writes its events to its log file. A log that takes no
// writes (a full disk) stops no operation: the change is in memory already, and
// its event stays in the store until a later write.
class TableLog {
public:
  TableLog(const char* table, uint64_t flushValue)
      : table_(table), flushValue_(flushValue) {}

  void changed(uint64_t credits) { pending_ += credits; }

  template <typename Store> void check(Store& store) {
    if (flushValue_ == 0 || pending_ > flushValue_)
      write(store, false);
  }

  template <typename Store> void write(Store& store, bool sync) {
    pending_ = 0;
    try {
      store.flush(sync);
      report(nullptr);
    } catch (const std::exception& e) {
      report(e.what());
    }
  }

private:
  // Logs the first failed write, and the first good one after it.
  void report(const char* error) noexcept;

  const char* table_;
  uint64_t flushValue_;
  uint64_t pending_ = 0;
  bool failing_ = false;
};

} // namespace ces
