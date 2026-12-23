---
title: Credits
summary: The credit, raw units (1 credit = 100000000 raw), and how to write amounts
order: 1
---

CES counts in credits. Each server keeps the balances of its own
accounts.

## Raw units

The commands take amounts in raw units, not in credits. Asset prices are the exception (see below).

| Credits | Raw units |
| --- | --- |
| 1 | 100000000 |
| 0.5 | 50000000 |
| 10 | 1000000000 |
| 1000 | 100000000000 |

To convert credits to raw units, multiply by 100000000 (eight zeros). Thus
"send 5 credits" is `cesh transfer <dest> 500000000`.

The output of the commands also shows raw units, for example
`Rem. Bal: 60368744132848` is 603687.44 credits.

## Asset prices

The price of an asset is a number of whole credits, in the commands and in their
output:

- `cesh asset meta <id> --price <credits>`: offer the asset. The price 0 takes it
  off sale.
- `cesh asset update <id> --content <text> --price <credits>`: write a new content
  too. With no `--price`, the asset is off sale after it.
- `cesh asset buy <id> --amount <credits>`: the most that you pay. The server takes the
  price of the asset, if it is not above this.

## Where credits come from

- A transfer from another account.
- Mining (`cesh mine`), on servers that accept proof of work.
- The operator of a server can credit an account.

A credit on one server is not a credit on another server. To move credits to
a key on a peer server, see [Cross-server transfers](../transfers/cross.md).
