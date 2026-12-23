---
title: Cross-server transfers
summary: How to send credits from this server to a key on a peer server (cesh cross)
order: 3
---

Each server is a separate ledger. Peer servers keep accounts for each other,
so a transfer can start on one server and end on another.

```
cesh cross <dest> <amount> <server>
```

- `<dest>`: the public key that gets the credits on the other server.
- `<amount>`: in raw units.
- `<server>`: the address `host:port` of the destination server, written as the
  origin server has it. `cesh peer-info 0 <origin server>` shows its first peer,
  `1` the next one, and so on.
- `--server` is the server that you pay from. It must be a peer of the
  destination server, else the transfer fails with `CES_ERROR_UNKNOWN_PEER`.
  A peer that is down for a moment gives the same error.

The origin server takes the credits at once and returns. The other server
credits the destination soon after. To check, run `cesh query <dest>` with
`--server` set to the destination server.

You pay the amount, the transfer fee, and what the other server can take from
the origin server for it: one more transfer fee and three days of the account
fee, in case the key is new there. With the default fees this is about 0.02
credits, and there is no discount on it.

The origin server pays from its own account on the other server. That account
must have the amount and these fees. Else the transfer fails with
`CES_ERROR_QUEUE_FULL`, and you keep the credits. Send less, or try later.
`cesh query <key of the origin server>`, with `--server` set to the
destination server, shows what it has there.

A server that restarted refuses the credits from other servers for about 10
minutes. The origin server learns this within a minute, and then refuses with
`CES_ERROR_QUEUE_FULL` too. In the first minute it can still take the credits,
and they do not arrive.

When the clocks of the two servers are more than 5 minutes apart, the transfer
fails with `CES_ERROR_QUEUE_FULL` too, until the operator of the server with the
wrong clock sets it.
