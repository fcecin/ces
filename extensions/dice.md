# /s/dice.lua

Fair-coin double-or-nothing, shipped as a CES extension.

The program account of the file is the **house**. It has a key of its
own, and not the key of the server. Bets are placed by
transferring credits to the house, then typing `play` over a dial
session — the bet amount is whatever you just transferred. The
program flips a fair coin via `ces.random_bytes`; on heads it
transfers `2N` back to the player from the house, on
tails it keeps the deposit. 50/50, 0 house edge.

The server fills the house up to `ext_local_budget` (1000 credits)
at each boot and each day. The house refuses a play that it cannot
pay two times.

---

## Operator: enabling dice on a server

`dice` requires the full L2 stack. In your server config:

```toml
rpc_port              = 53831
file_store_max_bytes  = 104857600   # any value > 0
compute_max_instances = 8           # any value > 0

[cesplex_mounts]
"/ces/file/1"    = "builtin:file"
"/ces/compute/1" = "builtin:compute"
"/ces/lua/1"     = "builtin:lua"

[extension]
dice = 1
```

Equivalent CLI flag: `--extension dice` (repeatable).

`cesluajitd` must be on the server's `PATH`, or set
`compute_child_binary = "/abs/path/to/cesluajitd"`.

**Deploy dice.lua to /s/.** /s/ is operator-controlled at the disk
level — copy or unpack the file directly into `<storeDir>/s/`:

```
cp extensions/dice.lua <data_dir>/cesfilestore/s/dice.lua
```

`<storeDir>` is `file_store_dir` if set, otherwise
`<data_dir>/cesfilestore`. At boot the file handler walks `s/`,
sees an /s/dice.lua content file with no sidecar, and auto-generates
one (owner = server pubkey, file_balance = 0). Then the autolaunch
path picks it up.
Look for these lines in the log:

```
builtin:file /s/ sidecar generated   /s/dice.lua  size=...
builtin:compute launched             id=1 ...
extension launched                 dice  /s/dice.lua
```

If `/s/dice.lua` is missing, you'll see
`WRN extension: launch failed dice /s/dice.lua` and the server
keeps running.

The Extensions tab of the web dashboard renders dice's mene panel: house
balance and play counters, a heads/tails composition bar (fairness monitor),
the copyable house pubkey, a live log of recent plays, and a confirmed
counter-reset button. Counters are in-RAM and reset on relaunch.

---

## Player: betting from cesh

Assume `$SRV` = `host:port`, `$RPC` = the rpc port, `$WALLET` = a
local file path.

```bash
# 1. Wallet
cesh -r $WALLET keys gen -w $WALLET 1
# → "[@0] [ED] <priv-hex> (<pub-hex>)"

# 2. Get credits
cesh -r $WALLET --server $SRV mine                   # PoW, or
# operator-side: the Wallet tab of the dashboard, or, with the server stopped:
ces --config server.toml credit <amount> <user-pub>

# 3. Find the dice pid
cesh -r $WALLET --server $SRV --rpc-port $RPC \
  compute instances /s/dice.lua
# → 1

# 4. The house is the program key of dice. cesh dial's greeting
#    prints it, and so does the ProgramKey line of:
cesh -r $WALLET --server $SRV --rpc-port $RPC compute stat 1

# 5. Bet N: transfer N to house, then dial and play
cesh -r $WALLET --server $SRV transfer <house-pub> 100 --open
echo "play" | cesh -r $WALLET --server $SRV --rpc-port $RPC dial 1
# → "heads. you won 200 (+100)"   or   "tails. house keeps 100"
```

Inside the dial, `help`, `balance`, `quit` work as expected.

---

## Bet rules

- **All amounts are raw units.** 100000000 raw units are 1 credit.
  A bet of 5 credits is `transfer <house-pub> 500000000`.
- **One transfer = one bet.** Each deposit can be played exactly
  once. Replay attempts get `that deposit was already played`.
- **Bet amount = your last transfer.** No need to type the amount
  with `play` — the program reads `lastXferAmount` directly. A bet
  that the house cannot pay goes back to your account when you type
  `play`. Only zero-amount transfers (`< 1`) are rejected — those
  would have been just-the-fee donations.
- **Do not bet your full balance.** The program reads the bet from
  your account. The ledger deletes an account that reaches 0, and
  then nobody can play the bet or give it back. Leave 1000000 raw
  units (0.01 credits) for the bill of the dial and the daily fee.
  `dice2` takes the bet with a paid call and has no such limit.
- **Deposit must postdate the dice instance.** Server restart
  resets the freshness floor; pre-restart deposits get
  `your last payment predates this dice instance`.
- **Deposit must be recent.** The replay-protection bucket cache
  guarantees ~2 hours of memory; older deposits get
  `your deposit is too old to verify`.

---

## Wallet flags

- `-r FILE` — load wallet from FILE
- `-w FILE` — save wallet to FILE (only `keys gen` / `keys add`
  honor this — without `-w` they print but don't persist)
- `cesh -r FILE keys export` — print `export CESH_WALLET="..."` to
  inline the keys into your env, no file needed

---

## Files

- `dice.lua` — the program source (operator deploys this to /s/)
- `dice.md` — this manual

Adding a new extension is just two steps: drop `<name>.lua` into
this directory (canonical source-tree home, ships in the repo), and
arrange for the operator to copy it to `<storeDir>/s/<name>.lua` at
deploy time. There's no per-app C++ knob — `[extension] <name> = 1`
in the config triggers `computeHandlerLaunchInternal("/s/<name>.lua")`
at boot, the file handler auto-sidecars the file, and you're live.
