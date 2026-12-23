---
title: Servers
summary: How to select a server (--server), find its rpc port (--rpc-port, ping), and read its info
order: 3
---

Each command talks to one server. A server has two UDP ports:

- The main port (default 53830) for the ledger: transfers, queries, assets.
- The rpc port for the services: files, compute, think, mail, dial.

## Select a server

- `--server host:port`, else `$CESH_SERVER`. The default is `localhost:53830`.
  `cesh bootstrap` sets `CESH_SERVER` to the public server
  `ces.pubcom.org:53830` in a new shell. A `--server` on the command line
  has priority over `$CESH_SERVER`.
- The rpc port: the server announces it, and `file`, `compute`, `think`,
  `mail` and `dial` use it. Give `--rpc-port N` only to use another port.

`cesh --server host:port ping` shows the server's public key and its rpc
port. The ping is free.

Example for the public server:

```
cesh --server ces.pubcom.org:53830 think hello
```

## Be sure of the server

The first answer of a server gives its key, and that answer has no signature.
So somebody on your network path can answer with another key. cesh then signs
for that other server, and can print `Success.` for a payment that the right
server never got. Your credits on the right server do not move.

When you know the key of the server, give it:

```
cesh --server-key <key> transfer <dest> 500000000
```

If the server has another key, cesh stops and signs nothing. Ask the operator
for the key. `cesh ping` shows the key of the server that answers now, and that
is no proof.

## Server info

- `cesh ping`: free. The handshake, the server key and the rpc port.
- `cesh server-info`: paid. The fees, the counts of accounts and assets,
  the version, and `builtin`, the list of the builtins that the server
  mounts (empty when it has no L2).
- `cesh builtin-info <name>`: paid. The info of one builtin from that list.
  It shows the protocols that the builtin serves and its prices. A metered
  builtin also shows the network rates. For example, `cesh builtin-info file`
  shows the file fees, and `cesh builtin-info compute` shows the instance
  fees and `computePayoutFactor`.
- `cesh peer-info <id> <server>`: free. One slot of the server's peer table. The first `<id>` is 0.

## When a server does not answer

cesh tries `--tries` times (default 3), then prints
`Connect failed: no reply from <address> (UDP, 3 tries)`. Check the address
and the port. A server can also be down.

A server that starts opens its rpc port last. With many files that takes some
seconds. Until then `cesh ping` works, and the commands for the services get no
answer (`CES_ERROR_UNREACHABLE`). Try again.
