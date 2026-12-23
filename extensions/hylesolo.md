# /s/hylesolo.lua

A hyle blockchain hosted inside a CES server, shipped as an extension.

`hylesolo` boots a hyle chain in the extension's own `cesluajitd` process,
over the `ces.hyle` binding. The extension's own program key is the sole
validator and proposer, so it reaches its own quorum and commits a block
every `block_pace_ms` with no peers and no network. The extension config
IS the hyle genesis and economy.

It implements the WHOLE hyle interface -- ops, entries, governance, sudo --
against a real `hyle::services::Runtime`. A one-validator set only means that a
supermajority is one signature, so a proposal executes in the block that opens
it. Programs and clients written against it move to a real multi-node chain
unchanged. It is the development net.

The full design lives in the cesdk source tree (`apps/hylesolo/`); this
file is the built single-file bundle the operator deploys.

---

## The service

A hyle `entry` is a K,V mapping with an owner and a rent balance, so the
chain already IS the service:

| verb | hyle op |
|---|---|
| signer S publishes K,V | entry put on a name nobody owns |
| signer S updates K,V to V2 | entry put by the owner |
| signer S gives K,V to S2 | entry give |
| signer S deletes K,V | entry del (the balance is refunded) |
| signer S funds K,V | transfer whose destination is the entry |

Plus rent (an entry pays for its own footprint per second) and the cull:
anyone at all may reap an entry whose balance ran out and collect
`rip_bounty` for it.

**The client signs its own ops.** It encodes a hyle op offline and hands
the bytes over; the program relays them without reading them and never
holds a user's key. CES is the carrier, the chain is the authority.

An operation is good on each chain that has the name in it, and the program tells
the client that name. For the chain of a stranger, give `cesh hyle` the name with
`--chain`, or use a key that has nothing on another chain.

---

## Prerequisite: a `--hyle` node

`ces.hyle` only exists when `cesluajitd` was built with the hyle consensus
engine linked in:

```
./build.sh release --hyle
```

That fetches `hyle` (core + services) from GitHub and statically links it
into `cesluajitd`; the first such build is slow (it also pulls Rust /
malachite-cpp). To build against a local hyle checkout instead, use
`--hyle-src <path>`.

A normal build omits it, and then this extension still installs and enables
cleanly but reports:

```
ces.hyle absent -- build the node with --hyle
```

so a non-hyle node degrades gracefully rather than failing.

---

## Operator: enabling hylesolo on a server

`hylesolo` is a local, transportless program: it needs the L2 stack (file +
compute + lua) but no outbound networking and no compute port range. In your
server config:

```toml
rpc_port              = 53831       # > 0: the L2 stack is up
file_store_max_bytes  = 104857600   # any value > 0 (compute needs file)
compute_max_instances = 8           # any value > 0

[cesplex_mounts]
"/ces/file/1"    = "builtin:file"
"/ces/compute/1" = "builtin:compute"
"/ces/lua/1"     = "builtin:lua"

[extension]
hylesolo = 1
```

Equivalent CLI flag: `--extension hylesolo` (repeatable).

The server takes the `cesluajitd` next to its own binary, else the one on its
`PATH`. It must come from a `--hyle` build. Another place needs
`compute_child_binary = "/abs/path/to/cesluajitd"`.

No PoW and no peers are required, so a box that only runs hylesolo can set
`no_pow_engine = true`.

**Deploy hylesolo.lua to /s/.** `/s/` is operator-controlled at the disk
level. Copy the file directly into `<storeDir>/s/`:

```
cp extensions/hylesolo.lua <data_dir>/cesfilestore/s/hylesolo.lua
```

At boot the file handler walks `s/`, generates a sidecar, and the autolaunch
path picks it up:

```
extension launched ... hylesolo ... /s/hylesolo.lua
hylesolo: started 'hylesolo', one block every 1000ms
```

The chain starts on its own (`autostart = 1`). Stop and Start are on the
Extensions tab.

---

## Talking to it

`cesh dial <pid>` (find the pid with `cesh compute instances /s/hylesolo.lua`),
or any program over `ces.conn`. One command per line, one line back, always
starting `ok` or `err`.

```
info                      chain, height, cells, quorum, sudo_pending, sudo_minted
config                    the genesis economy
self                      the validator/program pubkey
height
account <hex32>           balance, sequence
entry <name>              owner, balance, timestamps, payload
txr <hex32>               did this tx apply, at what height, and why not
submit <hex>              admit signed ops; the bytes are opaque
nodekey                   (owner only) the validator private key, to load into cesh
```

`submit` is the service. There are two ways to get credit:

- Buy it. A paid call to the program (`cesh compute call <pid> <raw> --in
  text:buy`) moves that much hyle from the validator to the caller's key, which
  is *also* that caller's hyle account (see Identity). Buy with an ed25519 key:
  the hyle of a secp256k1 key is lost, because no key can sign for that account.
- Mint it, as the validator. `nodekey` gives the owner the validator key. With
  it in the wallet: `cesh hyle <pid> mint <key> <amount> --wait`. CES does not
  encrypt, so ask for `nodekey` on the server itself.

---

## Identity: one key, two ledgers

The chain's sole validator is derived from the program's own 32-byte secret,
and CES and hyle derive ed25519 the same way. So `ces.hyle.self()` is byte
for byte `ces.program_pubkey()`: the program's CES account and its chain
account are the same key.

This generalizes. **Any CES ed25519 identity is already a hyle account at the
same 32 bytes.** That is what lets a payment on one ledger authorize a mint on
the other with no mapping table.

The corollary is a constraint: **signers must be ed25519.** A secp256k1 CES key
(decorator `01`) has no hyle identity. `HyleSoloTests/ACesIdentityIsAHyleIdentity`
pins this, so if CES ever changes how it mints keys, that fails loudly instead of
silently addressing a different account.

---

## Sudo

Governance can run any act with the act's own guards waived -- no signature,
no sequence, no fee, no ownership check. Approval is collected on chain, the
way EOSIO's `eosio.msig` collects it. `ces.hyle.sudo.propose(inner)` opens a
proposal carrying the program's own vote; `ces.hyle.sudo.approve(proposer,
inner)` adds another member's; the vote that reaches quorum executes the act.
`ces.hyle.sudo.pending(proposer)` shows an open proposal (the act, approvals
so far, quorum needed).

On a one-validator chain the program's own vote IS the quorum, so
`propose(inner)` executes on the next block. `ces.hyle.sudo.submit` is an alias
for `propose`. Raise the validator count and a
proposal simply waits, collecting `approve`s from the other members until it
reaches quorum.

The proposal lives in a `g` cell keyed by its proposer, so a member holds at
most one at a time -- that bounds the space to the validator set, which is why
these cells pay no rent. An abandoned proposal is overwritten by the proposer's
next one, or expires after `sudo_ttl_secs`.

Two sudo acts create credit, and `sudo_minted` counts both: a transfer from the
**mint sentinel** (the all-zero key), and an entry put with a `fund`. Every
other sudo has to find the money it moves.

---

## Configuration

Optional. Drop `/s/hylesolo.conf` (a `key = value` file) to override defaults.
The config is read on Start, so Stop and Start after a change. The panel's
config form only saves.

```
chain_id = hylesolo           # chain identity; the time of the start is added
block_pace_ms = 1000          # one committed block per this interval
autostart = 1                 # boot the chain when the extension loads
alloc = 1000000000            # genesis allocation to the program's own account
fee_transfer = 10
fee_entry = 10
fee_sudo = 1                  # per-op fee for a sudo propose/approve
rent_rate = 1                 # per byte-second of entry footprint
rip_bounty = 10               # paid to whoever reaps a starved entry
sudo_ttl_secs = 0             # a pending proposal past this age is dead; 0 = never
max_state_bytes = 33554432    # the most bytes of entries and accounts; 0 = no limit
```

One economic invariant the chain enforces at genesis, and refuses to boot
without:

- with `rent_rate > 0`, `rip_bounty <= min(fee_transfer, fee_entry)` -- a
  bounty worth more than the fee to create a rippable entry is a pump that
  mints money out of the cull.

A refused genesis is reported on the panel and by every protocol command
(`err no_chain <reason>`).

`rent_rate = 0` is legal but hollows the model out: entries become immortal,
funding buys nothing, and nothing can ever be culled.

A chain that holds `max_state_bytes` refuses a new entry, a new account, and an
update that makes an entry larger. All else goes on, and a deleted or culled
entry makes room. The chain is in the memory of one process, and a chain that
runs out of memory stops for good. So for a larger chain, also raise
`compute_process_mem_max` of the server (256 MB, for all programs).

---

## Observability

The Extensions tab renders hylesolo's mene panel: a state badge, live tiles
(height with a sparkline, entries, accounts, ops-in-blocks), the chain detail
rows, the validator pubkey, Start/Stop, and the genesis form.

- `height` -- committed blocks; climbs at `block_pace_ms`.
- `entries` / `accounts` -- cells in the RAM state.
- `txs` -- ops carried in blocks (applied or not; a rejected op is still in
  the block).
- `sudo pending` -- sudo proposals that wait for votes.
- `minted by sudo` -- credit created out of the sentinel.
- `validator balance` -- the program's own account. It is the genesis `alloc`
  and it does NOT climb per block: the services economy has no proposer block
  reward.
- `mempool` -- admitted ops not yet in a block.
- `app hash` -- the composite state hash.

All state is in RAM and is not persisted: stopping the extension, or the
process dying, drops the chain. A later Start boots a fresh one from the
current config. Its name is `chain_id` and the time of the start, for example
`hylesolo-1766412345678`. A client that signs operations itself reads the name
with `info`, as `cesh hyle` does. So an operation that somebody signed for the
last chain is not good on the new one.

---

## Files

- `hylesolo.lua` -- the program (operator deploys this to `/s/`); the built
  single-file bundle, generated from the cesdk `apps/hylesolo` source. Do not
  hand-edit; rebuild it in cesdk and re-ship.
- `hylesolo.md` -- this manual.

Tests: `HyleSoloTests` in `tests/test_hyle.cpp` (a real server, a real
cesluajitd, a real chain, and a client that signs its own ops), and `SudoTests`
in the hyle repo.
