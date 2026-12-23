---
title: Services
summary: A program with a name, a wallet and a store of its own, what it loses when it sleeps, and the limits of the micro and dedicated tiers
order: 15
---

A service is a program with a name, a wallet and a key-value store (`ces.kv`,
see [Key-value store](store.md)) of its own. A launched program has a new pid
at each start, and a service keeps its name (see [Compute](../compute.md)).

```
cesh file put board.lua board.lua --deposit 100000000
cesh compute service create board@ana --code @ana/board.lua --deposit 500000000
cesh compute call board@ana 0 --in "text:hello"
cesh dial board@ana
```

`board@ana` is the service `board` of the person with the
[key name](../names/keynames.md) `ana`.

- One instance of a service runs at a time. A call or a dial starts it.
- After you change the file `board.lua`, run `cesh compute service upgrade
  board@ana`. A service that runs then ends, and starts with the new code. One
  that sleeps takes the new code when it wakes.
- The wallet pays while the service runs. Add credits with
  `cesh file deposit board <raw>`. With an empty wallet the service stops. Its
  store stays for 24 hours or more, and then the server deletes the service.
- `ces.self()` gives a table: `path`, `code_path`, `code_sha256`, `pubkey`,
  `owner` and `is_service`.

## A service sleeps

- After 10 minutes with no call and no connection, a service sleeps.
  `--idle-sleep <seconds>` sets another time. A server that is short of memory
  lets it sleep sooner.
- The next call or dial starts the program from its first line. Its variables,
  tasks, timers and buckets are gone then. Keep in `ces.kv` what must last.
- Before the server ends a service, it calls the global function `on_sleep()`,
  which can save what is only in memory (see [Key-value store](store.md)). An
  error or a crash does not call it. So write at once what you cannot lose.
- With `--wake manual` a service does not sleep. It runs from
  `cesh compute service start` to `cesh compute service stop`, and its wallet
  pays for all that time.

## Two tiers

A service is on the `micro` tier when you do not ask for another one. Many
services share one process there, so each one has limits. A `dedicated` service
has a process of its own, and its wallet pays for the memory of that process. A
program that you start with `cesh compute launch` is always `dedicated`.

| What | `micro` | `dedicated` |
| --- | --- | --- |
| Memory | 8 MB | 256 MB |
| CPU time with no wait | 50 ms, and 200 ms for the first lines of the program | No limit |
| Tasks at a time | 512 | No limit |
| Timers of `ces.every` | 64 | No limit |
| Channels | 64 | No limit |
| Connections at a time | 256 | No limit |
| `coroutine` | No. Use `ces.spawn` | Yes |
| `ces.rpc_port()` | 0 | The port of the program |
| `ces.ping`, `ces.peer_info`, `ces.remote_account_read`, `ces.remote_transfer`, `ces.remote_cross_transfer`, `ces.file_client`, `ces.compute_client`, `ces.think_client`, `ces.conn.connect` | No. Each gives `nil` and a text | Yes |

- The operator of a server can set another memory and another CPU time.
- A program that goes over its memory or its CPU time ends, and no error handler
  runs. The next call or dial starts it again. Split long work with
  `ces.sleep(0)`: the other tasks get a turn, and the work gets another 50 ms.
- One task, timer or channel too many gives an error. One connection too many
  ends at once.
- On the `micro` tier, `conn:write` gives `nil, "tx_backpressure"` when 2 MB of
  the program wait to go out. It did not send the bytes. Write them again after a
  short `ces.sleep`.

Choose the tier with `--tier dedicated` when you create the service, or later:

```
cesh compute service policy board@ana --tier dedicated --restart
```
