---
title: Errors
summary: What the common CES_ERROR_* codes mean, and what to do for each one
order: 4
---

A failed command prints a code such as `CES_ERROR_INSUFFICIENT_BALANCE`.
These are the common codes.

## Accounts and credits

| Code | Meaning | What to do |
| --- | --- | --- |
| `CES_ERROR_ORIGIN_NOT_FOUND` | The signing key has no account on this server | Get credits sent to that key, with `--open` |
| `CES_ERROR_INSUFFICIENT_BALANCE` | The payer has too few credits for the amount plus the fee | Send less, or add credits |
| `CES_ERROR_INSUFFICIENT_BALANCE_WITH_CREATE` | The payer cannot pay the amount plus the cost to open the destination | Send less, or add credits |
| `CES_ERROR_INSUFFICIENT_PAYMENT` | The budget of a gossip is below the fee of a transfer, or an asset costs more than the limit that you gave | Give more |
| `CES_ERROR_TARGET_NOT_FOUND` | The destination account does not exist. For `cesh asset buy`, the seller has no account, so nobody could get the price. For `cesh compute call`, no service has that name | Add `--open` to a transfer. The asset can be bought when the seller has an account again. Look a service up with `cesh compute service resolve <name>` |
| `CES_ERROR_WRONG_NONCE` | The replay counter did not match. It costs nothing | Run the command again |
| `CES_ERROR_WRONG_PAYMENT_AMOUNT` | A transfer to a [bill](../transfers/bills.md) must be its exact amount | Send the exact amount |
| `CES_ERROR_BALANCE_OVERFLOW` | The result is too large | Send less |

## Files and programs

| Code | Meaning | What to do |
| --- | --- | --- |
| `CES_ERROR_FILE_NOT_FOUND` | No file at that path, or its rent ran out and the server deleted it | Check the path |
| `CES_ERROR_FILE_EXISTS` | A file is already at that path | Use another path |
| `CES_ERROR_BAD_NAME` | The path is not in a valid zone, it has more than 5 parts, a part starts with a dot, the name in `/f/<name>/` has a space, or the path is in `/c/` or `/k/`, where no command creates a file directly | See [Zones](../files/zones.md). Write an underscore for each space of the name |
| `CES_ERROR_BAD_INPUT` | A value of the command is not valid, or it is too long. A read or a write must end inside the file. The input of a program and the text of a gossip have at most 1024 bytes. The first 8 bytes of an [alias](../names/aliases.md) cannot be written | Correct the value |
| `CES_ERROR_NOT_OWNER` | Only the owner can do this | Sign with the owner key (`-a`) |
| `CES_ERROR_STORE_FULL` | The server's file store has no space, or one key-value store takes a quarter of the server's memory | Try later, or another server. Put the data into more than one key-value store |
| `CES_ERROR_PATH_CONFLICT` | The path collides with a directory or a file | Use another path |
| `CES_ERROR_PRICE_TOO_HIGH` | The file's price per KB is above your limit (`--max-price`, or `max_price_per_kb` in a request), or the owner raised it during the download | Look at the price with `cesh file stat`. Raise the limit, or skip the file |
| `CES_ERROR_COMPUTE_FUND_TOO_LOW` | The source file cannot pay 15 minutes of compute in advance | Deposit into the source file |
| `CES_ERROR_COMPUTE_MAX_INSTANCES` | The server runs all the programs it allows | Try later |
| `CES_ERROR_COMPUTE_INSTANCE_NOT_FOUND` | No running program with that pid. A pid is good for one run only | Check with `cesh compute ps`. A service has a name that lasts (see [Compute](../compute.md)) |
| `CES_ERROR_COMPUTE_DISABLED` | This server has no compute | Use another server |

## Service and network

| Code | Meaning | What to do |
| --- | --- | --- |
| `CES_ERROR_DISABLED` | The server has this service off | Use another server |
| `CES_ERROR_QUEUE_FULL` | The server is busy, a program holds too many calls, a call on the same file is in progress, or the other server of a `cross` restarted a few minutes ago, or has too few credits of this server | Try again later |
| `CES_ERROR_PROTO_REJECTED` | The server does not run that service, for example a file store or compute. Or the clock of your computer is more than 5 minutes wrong: then each server refuses each service | Look at your clock (`date -u`) and set it. If it is right, use a server that runs the service |
| `CES_ERROR_UNREACHABLE` | No server answered at that address | Check the address and the port, then try again |
| `CES_ERROR_CONNECTION_LOST` | The connection to the server closed during the command. The server can have done it | After a command that pays (a deposit, a call), look at the balance first. Else try again |
| `CES_ERROR_TIMEOUT` | No reply in time. The server can have done the command, because the reply can be lost | Look at your balance there with `query`. After a payment, send it again only if the balance did not go down by the amount (a fee alone is no payment). Else try again |
| `CES_ERROR_UNKNOWN_PEER` | This server has no peer at that address that answers now: the other server is no peer, it is down for a moment, or its address is written in another way | Look at the address with `cesh peer-info <id> <server>`, or try later. Else use a server that peers with it |
| `CES_ERROR_KEYNAME_TAKEN` | Another key has that name | Choose another name |
| `CES_ERROR_KEYNAME_NOT_FOUND` | The signing key has no name on this server | Nothing to clear; look with `cesh keyname query <key>` |
| `CES_ERROR_INTERNAL` | A fault in the server, a reply that cesh cannot read, or Ctrl+C during the wait | After a payment, look at the balance first. Else try again; tell the operator if it stays |
