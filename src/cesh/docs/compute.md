---
title: Compute
summary: How to launch, list, inspect and stop a Lua program, how to give it a name that lasts, what it costs, and the program account
order: 4
---

A program is a Lua file in the file store. A server with compute can run it
as an instance, a sandboxed process with its own pid.

## Run a program from your disk

A program runs from the file store, not from your disk. `compute launch`
takes a path on the server.

1. Upload it with a deposit: `cesh file put hello.lua hello.lua --deposit 5000000000`
   (50 credits). The bare name `hello.lua` is `/h/<your key>/hello.lua`. On a
   server with high prices a small deposit is gone after some seconds.
2. Start it: `cesh compute launch hello.lua`. It prints the pid.
3. Keep it alive: the file balance pays each second. Read the balance with
   `cesh file stat hello.lua` now and again later to see how fast it goes
   down, and add credits with `cesh file deposit hello.lua <raw>`.

## Commands

| Command | What it does | Who |
| --- | --- | --- |
| `cesh compute launch <path>` | Start a new instance of the source file; prints its pid | Owner of the file |
| `cesh compute ps` | List your running instances | Signer |
| `cesh compute stat <pid>` | Uptime, CPU, memory, ports, source path and program key of an instance | Anyone |
| `cesh compute instances <path>` | The pids that run a source file | Anyone |
| `cesh compute kill <pid>` | Stop an instance | Owner |
| `cesh compute call <name or pid> <raw>` | A paid call to a program (see [Paid calls](lua/calls.md)) | Anyone |
| `cesh compute service ...` | Make and run programs with a name that lasts | Owner |

Programs are public: everyone can see the path of a program that runs, and
read its source. Put no password into it.

## Give a program a name that lasts

A pid is good for one run only. After a restart of the server the pids start
at 1 again, and the same pid can name the program of somebody else. That
program keeps what people pay to it. So give people a name, and not a pid.

A service is a program with a name, a wallet and a key-value store of its own.
Its name has your key name in it (see [Key names](names/keynames.md)):

```
cesh keyname register olga
cesh file put tips.lua tips.lua --deposit 100000000
cesh compute service create tips@olga --code @olga/tips.lua --deposit 1000000000
cesh compute call tips@olga 5000 --in "text:tip"
```

- `tips@olga`, `@olga/tips` and the path `/h/<key of olga>/tips` are the same
  service. `cesh compute call` and `cesh dial` take each of them, and so does
  `cc:call` in a program (see [Other servers](lua/servers.md)).
- The key name is yours while your account pays its rent. After that another key
  can take it. The path is always yours.
- A call or a dial starts the service. After 10 minutes with no call and no
  connection it sleeps, and the next call starts it from its first line.
- The deposit is the wallet of the service, which pays for each second that it
  runs. Add credits with `cesh file deposit tips <raw>`.
- `cesh compute service resolve tips@olga` shows where the name leads now.
- A service that uses other servers or calls other programs needs
  `--tier dedicated`.

## What it costs

- The source file's balance pays each second the program runs: a slot fee,
  CPU time and memory.
- `launch` takes 15 minutes of the slot fee from the balance, and `kill` does
  not give them back. With less in the balance, `launch` fails with
  `CES_ERROR_COMPUTE_FUND_TOO_LOW`. Use `cesh file deposit <path> <raw>`.
- The memory costs far more than the slot, and `launch` does not look at it.
  Deposit more than `launch` needs, and look at the balance after a minute.
  `cesh compute ps` shows the memory of a program as `RssBytes`, and
  `cesh builtin-info compute` shows the price of now as `feeComputeRssByteDay`.
  `RssBytes` x `feeComputeRssByteDay` / 86400 is what the memory costs in one
  second, in raw units.
- The source can have at most 2 MiB less 4 KiB.
- When the balance cannot pay the running cost, the server stops the program
  and deletes its file. Keep a copy on your disk. When the source file is
  deleted, its instances stop.
- A restart of the server ends each launched program. The file and its balance
  stay. Launch the program again, or make it a service (see
  `cesh compute service --help`): a service has a permanent name, and it comes
  back after a restart.
- A call that the balance cannot pay fails with
  `CES_ERROR_INSUFFICIENT_BALANCE`, and the program goes on.
- A program ends itself with `ces.exit()`.

## The program account

Each file has a program key. The file's balance is the account of that key,
so credits sent to the program key (`ces.program_pubkey()` in Lua) go to the
file balance. A program pays its own work from that account, and it can sign
its own operations with that key.

## The sandbox

Programs are LuaJIT with `base`, `string`, `table`, `math` and `bit`. There is
no `os`, `io`, `require`, `load` or `debug`. The API is the global `ces`. A
program that serves must end with `ces.run()`. A service sleeps when nobody uses
it, and has small limits by default (see [Services](lua/services.md)).
