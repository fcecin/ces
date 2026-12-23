#pragma once

#include <ces/account.h>
#include <ces/table_log.h>
#include <ces/types.h>
#include <logkv/store.h>

#include <functional>
#include <string>

#include <boost/unordered/unordered_flat_map.hpp>

namespace ces {

class Accounts {
public:
  using AccountStore =
    logkv::Store<boost::unordered_flat_map, HashPrefix, Account>;

  struct ActiveAccount {
    Accounts& parent;
    HashPrefix id;
    AccountStore::iterator it;

    bool exists() const;
    Account& data();
    const Account& data() const;
    int64_t balance() const;
    uint32_t nonce() const;
    // False for a number that is not the next one. Such a request is a copy of an
    // old one that its signer did not send, so it costs nothing.
    bool takesNonce(uint32_t reqNonce) const;
    uint8_t validateSpend(uint64_t amount, uint64_t fee, uint32_t reqNonce,
                          int64_t errFee);
    void debit(uint64_t totalAmount);
    // Take the gas budget of a run, which can come back in part. Like debit, but
    // the account stays at a balance of 0, so that the refund finds it.
    void reserve(uint64_t amount, bool signedOp = true);
    // A bill that the server makes on its own (a network bill, a program's
    // compute fees, a burn): like debit, but the nonce stays, because only
    // a signed op moves it. A signed op that runs at the same time keeps its
    // nonce.
    void debitBill(uint64_t amount);
    void debitTransfer(uint64_t totalAmount, const HashPrefix& destId,
                       uint64_t xferAmount);
    void credit(uint64_t amount);
    void settlePayment(uint64_t amount);
    void chargeError(int64_t errFee);
    // A refused request uses up its number, so that a copy of it cannot run later.
    void useNonce();
  };

  Accounts(const std::string& dataDir, uint64_t minAcc, uint64_t flushValue,
           size_t bufferSize = 1 << 19);
  AccountStore& getStore() { return store_; }
  AccountStore* operator->() { return &store_; }
  const AccountStore* operator->() const { return &store_; }
  AccountStore& operator*() { return store_; }
  const AccountStore& operator*() const { return store_; }

  ActiveAccount get(const HashPrefix& id);
  ActiveAccount get(const minx::Hash& key);
  ActiveAccount getFirst();
  void createAccount(const HashPrefix& id, const Account& acc);
  static bool checkAddOverflow(uint64_t a, uint64_t b, uint64_t& res);
  // Each change of a balance counts toward flush_value on its own.
  void checkFlush();
  void flushLog(bool sync = false);
  // The file that takes the changes now.
  std::string logPath() const;

  int64_t getTotalCredits() const { return totalCredits_; }
  void adjustTotalCredits(int64_t delta) { totalCredits_ += delta; }

  // Test hook: the clock that dates the transfers, in seconds.
  void _testSetXferClock(std::function<uint32_t()> clock) {
    xferClock_ = std::move(clock);
  }

private:
  friend struct ActiveAccount;

  AccountStore store_;
  TableLog log_;
  int64_t totalCredits_ = 0;
  std::function<uint32_t()> xferClock_;   // _testSetXferClock, else the system clock
};

} // namespace ces