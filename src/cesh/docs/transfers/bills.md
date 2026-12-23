---
title: Bills
summary: How to ask for an exact amount with cesh payment, how a bill is paid, and when it ends
order: 4
---

A bill is an account that waits for one transfer of an exact amount. The command
is `cesh payment`. It sends nothing to anybody. To pay somebody, use
[cesh transfer](transfer.md).

Open a bill on a key of your own that has no account yet:

1. `cesh keys gen 1 -w` makes a key and prints its number, here `@1`, and its
   public key.
2. `cesh payment @1 500000000 --days 5` opens a bill of 5 credits.
3. Give the public key and the amount to the payer, who runs
   `cesh transfer <key> 500000000`. Another amount fails with
   `CES_ERROR_WRONG_PAYMENT_AMOUNT`.
4. `cesh query @1` shows a balance below zero while nobody paid. After the
   payment the credits are in the account of `@1`, and that key can send them.

## Rules

- Opening a bill costs the transfer fee, and the account fee for its days and two
  more.
- A bill with `--days 5` ends at the sixth 09:00 UTC, if nobody pays it. The
  default is 1 day.
- A key that has an account gives `CES_ERROR_INVALID_TARGET_ACCOUNT`.
- While a bill is open, its key can get no other transfer. A mined solution for
  the key also ends the bill.
