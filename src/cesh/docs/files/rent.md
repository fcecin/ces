---
title: Rent and the file balance
summary: How a file pays rent from its own balance, the 15-minute upfront rent, and deletion when the balance is gone
order: 2
---

Each file has its own balance (`Balance` in `cesh file stat`). That balance
pays:

- the rent, per byte per day, for as long as the file exists.
- the account fee, one time a day at 09:00 UTC, because the balance is an
  account (see [Accounts](../transfers/accounts.md)).
- the write fee, per KB, for each write or append.
- for a program file, the compute of the program (see [Compute](../compute.md)).

## Rules

- A new file, or a file that grows, must pay 15 minutes of rent in advance.
  With no `--deposit`, `cesh file put` pays that, the write fee, and 15 more
  minutes of rent that stay in the balance. Use `--deposit` to give more. It
  must cover the write fee too.
- The rent counts the bytes of the file plus 4 KB, because each file takes that
  much on the disk of the server.
- The rent price follows how full the server's store is. An empty store
  costs much less than a full one.
- When the operator changes the rent, the new price counts from that moment. The
  time before it costs the old price.
- A key-value store has no balance of its own. Each key has one (see
  [Key-value store](../lua/store.md)).
- When the balance cannot pay the rent that is owed, the server deletes the
  file, at the latest at 09:00 UTC. After that, the path gives
  `CES_ERROR_FILE_NOT_FOUND`.
- Anyone can deposit into any file (`cesh file deposit`), but only its owner
  into a private one (`/m/`). Only the owner can withdraw. Thus keeping a file
  alive is something anyone can do.
- A deposit that does not cover the rent that the file owes already gives
  `CES_ERROR_INSUFFICIENT_BALANCE` and takes nothing.
- A reader pays a read fee per KB, and the owner's price per KB if the
  owner set one (`cesh file set-price`). The owner does not pay its own
  price. `cesh file get` shows the price before it pays (see
  [File commands](commands.md)).
