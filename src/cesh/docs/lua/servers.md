---
title: Other servers
summary: Files, programs and accounts on other CES servers, as the program's own key, with ces.file_client, ces.compute_client and the remote_* calls
order: 9
---

A program can use other CES servers, and its own server over the network
too. There it acts as its own key, `ces.program_pubkey()`, and its account
on that server pays. That account is not the program's balance here: send
it credit first (see [Credits](credits.md)).

## Find a server

`ces.ping(addr)` asks a server at `host:port` for its facts, free, and
returns `{pubkey, rpc_port, min_difficulty}`, or `nil, error`.

## Accounts

`addr` is the main address of the server, `host:port`, as in the `address`
of `ces.peers()`. It is not the rpc port. When no server answers there, a
call gives `nil` and `ces.err.UNREACHABLE`.

| Call | Returns |
| --- | --- |
| `ces.remote_account_read(addr, key)` | Five values: `balance, nonce, last_dest, last_amount, last_time` of a key on the server at `addr`. Free |
| `ces.remote_transfer(addr, key, raw)` | `true, balance_left`. Pays from the program key's account on that server |
| `ces.remote_cross_transfer(addr, key, raw, server)` | `true, balance_left`. From the program key's account at `addr` to a key on `server`, a peer of `addr` |

## Clients

`rpc_addr` is the rpc port of the server, `host:<rpc_port>`, not its main
port. `ces.ping` gives `rpc_port`.

| Call | Returns |
| --- | --- |
| `ces.file_client(rpc_addr [, server_key])` | A handle on the server's file store |
| `ces.compute_client(rpc_addr [, server_key])` | A handle on the server's programs |
| `ces.think_client(rpc_addr [, server_key])` | A handle on the server's model (see [Language model](think.md)) |

Each returns `nil` and a code of `ces.err` when it cannot open the service:

| Code | Meaning |
| --- | --- |
| `PROTO_REJECTED` | The server does not run that service, or the clocks of the two servers are more than 5 minutes apart |
| `UNREACHABLE` | No server answered there |
| `INTERNAL` | The server has another key than `server_key` |
| `QUEUE_FULL` | The program has 64 handles open there |

An address that does not resolve gives `nil` and a text, and so does a
program that has no rpc port.

Give the `server_key` (from `ces.ping`) so that the program checks that it
talks to that server. A handle does one call at a time: a second call while
one waits fails. A handle that rests opens its connection again at the next
call. End it with `h:close()`, which tells the server. A program can have
64 handles open at one server at a time, and a server can allow fewer.

The bytes of a handle cost on both ends. The program's key pays the other
server, and the program's balance pays its own server.

The file handle has the verbs of `cesh file`, and it returns its values
with no `true` first:

| Call | Returns |
| --- | --- |
| `fc:create(path, size, price_per_kb, deposit)` | `file_balance, cost` |
| `fc:write(path, offset, data)` | `file_balance` |
| `fc:append(path, data)` | `file_balance, new_size` |
| `fc:read(path, offset, length [, max_price_per_kb])` | `data, range_hash` |
| `fc:stat(path)` | A table, as `ces.file_stat` |
| `fc:resize(path, size)`, `fc:deposit(path, raw)`, `fc:withdraw(path, raw)`, `fc:set_price(path, price)`, `fc:delete(path)` | The new size, balance, price or refund |

The files that a program makes this way belong to the program key, so it
writes in `/h/<program key hex>/`.

The compute handle:

| Call | Returns |
| --- | --- |
| `cc:launch(path)` | `pid, started_us`. Starts a program from a file of the program key |
| `cc:kill(pid)` | `true` |
| `cc:stat(pid)` | A table: `pid`, `source_name`, `started_at_us`, `file_balance`, `cpu_basis_points`, `rss_bytes`, `client_port`, `rpc_port`, `program_pubkey` |
| `cc:list()` | An array of the program key's instances, as `stat` |
| `cc:instances(path)` | An array of the instances of a source file, as `stat` with no `file_balance` |
| `cc:call(target, raw [, memo])` | The reply of the program's `on_l2call` (see [Paid calls](calls.md)), as a string. Pays `raw` to the program. `target` is a name or a pid |
| `cc:resolve(target)` | Where a name leads now. A table: `path`, `is_service`, `state` (`"online"`, `"hibernated"` or `"offline"`), `pid` (0 when it does not run), `rpc_port` (its own port, or 0), `plex_port` (the rpc port of the server), and for a service `program_pubkey`. When the name leads to another server, `redirect` has the address. It starts nothing |

In a service, the calls of this page need the tier `dedicated` (see
[Services](services.md)).

## Call another program

`cc:call` calls a program of any owner. The `target` is the name of a service
(`shop@bob`, `@bob/shop` or its path), or the path of a program that runs. A
call starts a service that sleeps.

A pid works too, but it is good for one run only. After a restart of the server
the same pid can name the program of somebody else, and that program keeps
`raw`. So let a program keep names, and not pids.

The program gets `memo`, the caller's program key as `info.payer`, and `raw`
as `info.value`. The caller's account on that server pays `raw`, and a fee that
does not come back. The memo and the reply have at most 64 KB each.

The reply comes when `on_l2call` returns. A call has no time limit. A program
that starts the call and then ends gives an empty reply and keeps `raw`. So an
empty reply is not an answer. Let a program answer a paid call with a text.

`cc:close()` hangs up, also while a call waits. A program that has not started
the call gives `raw` back then, and does not run it. A program that has started
it goes on, and keeps `raw`. The calls of a program run in a few workers (4 by
default), and each waiting call holds one.

A call that fails gives `nil` and a code of `ces.err`:

| Code | Meaning |
| --- | --- |
| `TARGET_NOT_FOUND` | No service on that server has the name, and no program runs with that path. `raw` did not go |
| `COMPUTE_SERVICE_OFFLINE`, `COMPUTE_FUND_TOO_LOW`, `COMPUTE_CODE_MISMATCH`, `FILE_NOT_FOUND`, `COMPUTE_MAX_INSTANCES` | The service does not run and cannot start now: only its owner starts it, its wallet is too low, its code changed or is gone, or the server is full. `raw` did not go |
| `COMPUTE_INSTANCE_NOT_FOUND` | No program runs with that pid. `raw` did not go, or came back |
| `UNSUPPORTED` | The program has no `on_l2call`. `raw` came back |
| `BALANCE_OVERFLOW` | The program's account is full. `raw` came back |
| `INSUFFICIENT_BALANCE`, `ORIGIN_NOT_FOUND` | The caller's account on that server has too few credits, or there is no account |
| `QUEUE_FULL` | Too many calls wait on that server. Try again later |
| `BAD_INPUT` | The memo is too large |
| `TIMEOUT` | The program ended before it started the call, and `raw` came back. A server that stops in the middle of its answer gives the same code, and then `raw` does not come back |
| `CONNECTION_LOST`, `INTERNAL` | No sure result came. The program can have the call and `raw`, and a second call can pay twice |

This program asks a shop program for a price, on any server.

```lua
-- "price <host:port> <shop> <item>" asks the program <shop>, for example shop@bob.
function on_l2call(memo)
  local server, shop, item = memo:match("^price (%S+) (%S+) (.+)$")
  if not server then return "price <host:port> <shop> <item>" end
  local info, err = ces.ping(server)
  if not info then return "no server: " .. err end
  local host = server:match("^(.*):%d+$")
  local cc, why = ces.compute_client(host .. ":" .. info.rpc_port, info.pubkey)
  if not cc then return "no programs there: " .. tostring(why) end
  local reply, code = cc:call(shop, 0, "price " .. item)   -- 0: the call pays only the fee
  cc:close()
  if code == ces.err.TARGET_NOT_FOUND then return "there is no " .. shop end
  if not reply then return "error " .. tostring(code) end
  return reply
end

ces.run()
```

The program key needs credit on that server for the fee, as for a file
there. The next example sends it.

## Example: a file on another server

```lua
local function hex(s)
  return (s:gsub(".", function(c) return string.format("%02x", c:byte()) end))
end
local me = ces.program_pubkey()

-- Credit for the program's own key on another server: memo is its host:port.
local function fund(server, amount)
  local before = ces.remote_account_read(server, me) or 0
  local ok, err = ces.cross_transfer(me, amount, server)
  if not ok then return nil, "cross: error " .. err end
  for _ = 1, 50 do                         -- the other server credits soon after
    local bal = ces.remote_account_read(server, me)
    if bal and bal >= before + amount then return bal end
    ces.sleep(200)
  end
  return nil, "the credit did not arrive in 10 s"
end

function on_l2call(memo)
  local info, gone = ces.ping(memo)
  if not info then return "no server: " .. gone end
  local host = memo:match("^(.*):%d+$")
  local fc, why = ces.file_client(host .. ":" .. info.rpc_port, info.pubkey)
  if not fc then return "no file store there: " .. tostring(why) end
  -- Pay only now: the credits are of no use on a server that keeps no files.
  local bal, err = fund(memo, 200000000)   -- 2 credits
  if not bal then fc:close() return err end
  local path = "/h/" .. hex(me) .. "/hello.txt"
  fc:delete(path)
  local fb, e = fc:create(path, 5, 0, 100000000)   -- the program key pays there
  if not fb then fc:close() return "create: error " .. e end
  fc:write(path, 0, "hello")
  fc:close()
  return "the program key has " .. bal .. " raw there, and " .. path .. " exists"
end

ces.run()
```

The server at `memo` must be a peer of this server, for the cross
transfer.
