#include <ces/accounts.h>
#include <chrono>
#include <cstdlib>
#include <limits>
#include <minx/blog.h>

LOG_MODULE("acc");

namespace ces {

Accounts::Accounts(const std::string& dataDir, uint64_t minAcc,
                   uint64_t flushValue, size_t bufferSize)
    : store_(dataDir, logkv::StoreFlags::createDir, bufferSize),
      log_("accounts", flushValue) {
  store_.getObjects().reserve(minAcc);
  // Sum positive balances only (negative = payment markers)
  for (const auto& [key, acc] : store_.getObjects()) {
    if (acc.getBalance() > 0)
      totalCredits_ += acc.getBalance();
  }
}

Accounts::ActiveAccount Accounts::get(const HashPrefix& id) {
  return ActiveAccount{*this, id, store_.find(id)};
}

Accounts::ActiveAccount Accounts::get(const minx::Hash& key) {
  return get(Account::getMapKey(key));
}

Accounts::ActiveAccount Accounts::getFirst() {
  auto it = store_.begin();
  if (it != store_.end()) {
    return ActiveAccount{*this, it->first, it};
  }
  return ActiveAccount{*this, HashPrefix{}, it};
}

void Accounts::createAccount(const HashPrefix& id, const Account& acc) {
  {
    Account::SerModeGuard guard(Account::SerMode::Full);
    store_.update(id, acc);
  }
  log_.changed(static_cast<uint64_t>(std::abs(acc.getBalance())));
  if (acc.getBalance() > 0)
    totalCredits_ += acc.getBalance();
  LOGTRACE << "createAccount" << VAR(id) << VAR(acc.getBalance());
}

void Accounts::checkFlush() { log_.check(store_); }

void Accounts::flushLog(bool sync) { log_.write(store_, sync); }

std::string Accounts::logPath() const {
  const std::string time = std::to_string(store_.getTime());   // as logkv names it
  return store_.getDirectory() + "/" + std::string(20 - time.size(), '0') + time +
         ".events";
}

bool Accounts::checkAddOverflow(uint64_t a, uint64_t b, uint64_t& res) {
#if defined(__GNUC__) || defined(__clang__)
  return __builtin_add_overflow(a, b, &res);
#else
  res = a + b;
  return res < a;
#endif
}

bool Accounts::ActiveAccount::exists() const {
  return it != parent.store_.end();
}

Account& Accounts::ActiveAccount::data() { return it->second; }

const Account& Accounts::ActiveAccount::data() const { return it->second; }

int64_t Accounts::ActiveAccount::balance() const {

  return exists() ? it->second.getBalance() : 0;
}

uint32_t Accounts::ActiveAccount::nonce() const {

  return exists() ? it->second.getNonce() : 0;
}

bool Accounts::ActiveAccount::takesNonce(uint32_t reqNonce) const {
  return reqNonce == 0 || reqNonce == CES_NONCELESS || reqNonce == nonce() + 1;
}

uint8_t Accounts::ActiveAccount::validateSpend(uint64_t amount, uint64_t fee,
                                               uint32_t reqNonce,
                                               int64_t errFee) {
  if (!exists()) {
    LOGDEBUG << "validateSpend: origin not found";
    return CES_ERROR_ORIGIN_NOT_FOUND;
  }
  if (!takesNonce(reqNonce)) {
    LOGDEBUG << "validateSpend: wrong nonce" << VAR(id) << VAR(reqNonce)
             << VAR(nonce());
    return CES_ERROR_WRONG_NONCE;
  }

  uint64_t totalDeduction;
  if (Accounts::checkAddOverflow(amount, fee, totalDeduction)) {
    LOGDEBUG << "validateSpend: overflow" << VAR(id) << VAR(amount) << VAR(fee);
    chargeError(errFee);
    return CES_ERROR_INSUFFICIENT_BALANCE;
  }

  int64_t bal = balance();
  if (bal < 0 || static_cast<uint64_t>(bal) < totalDeduction) {
    LOGDEBUG << "validateSpend: insufficient" << VAR(id) << VAR(bal)
             << VAR(totalDeduction);
    chargeError(errFee);
    return CES_ERROR_INSUFFICIENT_BALANCE;
  }

  return CES_OK;
}

void Accounts::ActiveAccount::debit(uint64_t totalAmount) {
  if (!exists())
    return;
  parent.log_.changed(totalAmount);

  int64_t oldBal = balance();
  int64_t newBal = balanceCovers(oldBal, totalAmount)
                     ? oldBal - static_cast<int64_t>(totalAmount)
                     : 0;

  if (newBal <= 0) {
    parent.totalCredits_ -= std::max<int64_t>(0, oldBal);
    parent.store_.erase(it);
    it = parent.store_.end();
    LOGTRACE << "debit: account deleted" << VAR(id) << VAR(oldBal)
             << VAR(totalAmount);
  } else {
    parent.totalCredits_ -= static_cast<int64_t>(totalAmount);
    data().setBalance(newBal);
    data().setNonce(nonce() + 1);
    parent.store_.persist(it);
    LOGTRACE << "debit" << VAR(id) << VAR(newBal);
  }
}

void Accounts::ActiveAccount::reserve(uint64_t amount, bool signedOp) {
  if (!exists() || !balanceCovers(balance(), amount))
    return;
  parent.log_.changed(amount);
  parent.totalCredits_ -= static_cast<int64_t>(amount);
  data().setBalance(balance() - static_cast<int64_t>(amount));
  if (signedOp) data().setNonce(nonce() + 1);
  parent.store_.persist(it);
  LOGTRACE << "reserve" << VAR(id) << VAR(amount);
}

void Accounts::ActiveAccount::debitTransfer(uint64_t totalAmount,
                                              const HashPrefix& destId,
                                              uint64_t xferAmount) {
  if (!exists())
    return;
  parent.log_.changed(totalAmount);

  int64_t oldBal = balance();
  int64_t newBal = balanceCovers(oldBal, totalAmount)
                     ? oldBal - static_cast<int64_t>(totalAmount)
                     : 0;

  if (newBal <= 0) {
    parent.totalCredits_ -= std::max<int64_t>(0, oldBal);
    parent.store_.erase(it);
    it = parent.store_.end();
    LOGTRACE << "debitTransfer: account deleted" << VAR(id) << VAR(oldBal)
             << VAR(totalAmount);
  } else {
    parent.totalCredits_ -= static_cast<int64_t>(totalAmount);
    data().setBalance(newBal);
    data().setNonce(nonce() + 1);
    data().setLastXferDest(destId);
    data().setLastXferAmount(xferAmount);
    data().setLastXferTime(
        parent.xferClock_
          ? parent.xferClock_()
          : static_cast<uint32_t>(
              std::chrono::duration_cast<std::chrono::seconds>(
                  std::chrono::system_clock::now().time_since_epoch())
                  .count()));
    Account::SerModeGuard guard(Account::SerMode::Transfer);
    parent.store_.persist(it);
    LOGTRACE << "debitTransfer" << VAR(id) << VAR(newBal) << VAR(destId)
             << VAR(xferAmount);
  }
}

void Accounts::ActiveAccount::debitBill(uint64_t amount) {
  if (!exists())
    return;
  parent.log_.changed(amount);
  int64_t oldBal = balance();
  int64_t newBal = balanceCovers(oldBal, amount)
                     ? oldBal - static_cast<int64_t>(amount)
                     : 0;
  if (newBal <= 0) {
    parent.totalCredits_ -= std::max<int64_t>(0, oldBal);
    parent.store_.erase(it);
    it = parent.store_.end();
    LOGTRACE << "debitBill: account deleted" << VAR(id) << VAR(oldBal)
             << VAR(amount);
  } else {
    parent.totalCredits_ -= static_cast<int64_t>(amount);
    data().setBalance(newBal);
    parent.store_.persist(it);
    LOGTRACE << "debitBill" << VAR(id) << VAR(newBal);
  }
}

void Accounts::ActiveAccount::credit(uint64_t amount) {
  if (!exists())
    return;
  int64_t current = balance();
  // A credit ends a payment account. A transfer brings its exact amount (creditError).
  // What the server itself owes to the key would vanish in the debt.
  if (current < 0 && amount > 0) {
    settlePayment(std::min<uint64_t>(amount, BALANCE_MAX));
    return;
  }
  parent.log_.changed(amount);

  int64_t newBal;
  if (static_cast<uint64_t>(BALANCE_MAX) -
        static_cast<uint64_t>(current) >=
      amount) {
    newBal = current + static_cast<int64_t>(amount);
  } else {
    newBal = BALANCE_MAX;
  }
  // A balance below 0 is not in the total.
  parent.totalCredits_ += std::max<int64_t>(0, newBal) -
                          std::max<int64_t>(0, current);
  data().setBalance(newBal);
  parent.store_.persist(it);
  LOGTRACE << "credit" << VAR(id) << VAR(amount) << VAR(newBal);
}

void Accounts::ActiveAccount::settlePayment(uint64_t amount) {
  if (!exists())
    return;
  parent.log_.changed(amount);
  parent.totalCredits_ += static_cast<int64_t>(amount);
  data().setBalance(amount);
  data().setNonce(0);
  parent.store_.persist(it);
  LOGTRACE << "settlePayment" << VAR(id) << VAR(amount);
}

void Accounts::ActiveAccount::chargeError(int64_t errFee) {
  if (!exists())
    return;

  int64_t oldBal = balance();
  // Payment accounts (balance < 0) hold no spendable credits. Charging an error
  // fee gives b = oldBal - errFee <= 0, which would erase the account — so any
  // failed signed op from the payee's key (e.g. a signed self-query) would
  // destroy the pending payment. Skip the fee; it settles or expires via daily
  // maintenance. (The negative balance is excluded from totalCredits_.)
  if (oldBal < 0)
    return;
  parent.log_.changed(static_cast<uint64_t>(errFee));

  int64_t b = oldBal - errFee;
  if (b <= 0) {
    parent.totalCredits_ -= std::max<int64_t>(0, oldBal);
    parent.store_.erase(it);
    it = parent.store_.end();
    LOGTRACE << "chargeError: account deleted" << VAR(id) << VAR(oldBal)
             << VAR(errFee);
  } else {
    parent.totalCredits_ -= errFee;
    data().setBalance(b);
    parent.store_.persist(it);
    LOGTRACE << "chargeError" << VAR(id) << VAR(errFee) << VAR(b);
  }
  parent.checkFlush();
}

void Accounts::ActiveAccount::useNonce() {
  if (!exists())
    return;
  data().setNonce(nonce() + 1);
  parent.store_.persist(it);
  parent.checkFlush();
}

} // namespace ces
