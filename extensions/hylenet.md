# /s/hylenet.lua

A multi-node hyle blockchain over the CES server peer mesh, shipped as an extension.

`hylenet` runs one hyle chain across several CES servers. Its validator identity
is the CES SERVER's key, and consensus rides the CES server peer mesh
(`ces.peer.*`), so the validators are simply the CES servers that are mutual
peers and carry the same genesis. It has no transport of its own: lose CES
peership with a validator and BFT rides on at 2f+1.

It implements the WHOLE hyle interface -- ops, entries, governance, sudo --
against a real `hyle::services::Runtime`, driven by a fine pump tick. The same
`ces.hyle.*` interface as the solo dev net (`hylesolo`), so programs and clients
move between them unchanged; only the lifecycle differs.

The full design lives in the cesdk source tree (`apps/hylenet/`); this file is
the built single-file bundle the operator deploys.

---

## The service

Identical to `hylesolo`: a hyle `entry` is a K,V mapping with an owner and a
rent balance, so the chain already IS the service.

| verb | hyle op |
|---|---|
| signer S publishes K,V | entry put on a name nobody owns |
| signer S updates K,V to V2 | entry put by the owner |
| signer S gives K,V to S2 | entry give |
| signer S deletes K,V | entry del (the balance is refunded) |
| signer S funds K,V | transfer whose destination is the entry |

Plus rent and the permissionless cull (`rip_bounty`). **The client signs its own
ops** and hands the bytes over; the program relays them without reading them.
CES is the carrier, the chain is the authority.

An operation is good on each chain that has the name in it, and the program tells
the client that name. For the chain of a stranger, give `cesh hyle` the name with
`--chain`, or use a key that has nothing on another chain.

---

## Prerequisite: a `--hyle` node on an ed25519 server key

`ces.hyle` only exists when `cesluajitd` was built with the hyle consensus engine
linked in:

```
./build.sh release --hyle
```

To build against a local hyle checkout, use `--hyle-src <path>`. Without hyle the
extension still installs and enables cleanly but reports `ces.hyle.net absent --
build the node with --hyle`.

The validator identity is the server key, which must be **ed25519**. A secp256k1
server key has no hyle identity, and `net.start` refuses it. See Identity.

---

## Operator: running a hylenet chain

A hylenet chain is a set of CES servers that:

1. run a `--hyle` `cesluajitd` (ed25519 server key),
2. mount `builtin:peer` and are MUTUAL peers of each other (the transport), and
3. deploy `/s/hylenet.lua` with an IDENTICAL config -- the same `chain_id`, the
   same `validators` list, and the same economy.

Server config on every validator:

```toml
rpc_port              = 53831       # > 0: the L2 stack + the peer mesh are up
file_store_max_bytes  = 104857600   # any value > 0 (compute needs file)
compute_max_instances = 8           # any value > 0

[cesplex_mounts]
"/ces/file/1"    = "builtin:file"
"/ces/compute/1" = "builtin:compute"
"/ces/lua/1"     = "builtin:lua"
"/ces/peer/1"    = "builtin:peer"    # REQUIRED: hyle consensus rides this mesh

# the other validators as peers (each server lists all the others)
[[peers]]
# ... peer-table entries for the other validators' rpc endpoints ...

[extension]
hylenet = 1
```

The peer mesh links form when the servers are mutual peer-table entries;
`hylenet` sends and receives consensus over those links, addressed by server
pubkey. A validator that is not currently a CES peer simply does not receive
votes; the chain commits as long as 2f+1 of the validators are linked.

**Deploy hylenet.lua to /s/** and drop a `/s/hylenet.conf` carrying the shared
genesis:

```
cp extensions/hylenet.lua <data_dir>/cesfilestore/s/hylenet.lua
```

The chain starts on its own (`autostart = 1`) once the config lands. Stop and
Start are on the Extensions tab.

---

## Talking to it

`cesh dial <pid>` (find the pid with `cesh compute instances /s/hylenet.lua`),
or any program over `ces.conn`. One command per line, one line back, always
starting `ok` or `err`.

```
info                      chain, height, cells, quorum, validators, supply, app_hash
config                    the genesis economy
self                      this node's validator (server) pubkey
height
account <hex32>           balance, sequence
entry <name>              owner, balance, timestamps, payload
txr <hex32>               did this tx apply, at what height, and why not
pending <hex32>           the open sudo proposal of a validator: its votes and its act
submit <hex>              admit signed ops; the bytes are opaque
vote_add <hex32>          (owner only) vote to add a validator, by its server pubkey
vote_remove <hex32>       (owner only) vote to remove a validator
```

The owner is the server: dial with the server's key in the wallet, for example
`cesh dial <pid> --line "vote_add <hex32>"`. Each operator votes on its own
server. The change applies when more than two thirds of the validators voted, and
the new set works two blocks later.

`submit` is the service. There is no `faucet`: on a real chain credit is not a
per-caller devnet handout. Funding is per-block validator autofill (see
Configuration) plus governance sudo out of the mint sentinel.

---

## Identity: one key, two ledgers

A node's validator identity is its OWN CES ed25519 identity. On `hylenet` that is
the SERVER key -- the same key that identifies the server on the peer mesh -- so
there is no second key to manage. CES and hyle derive ed25519 the same way, so
`ces.hyle.self()` is the server's account on both ledgers, byte for byte.

This generalizes: **any CES ed25519 identity is already a hyle account at the same
32 bytes**, which lets a payment on one ledger authorize a mint on the other with
no mapping table. The constraint: **signers must be ed25519.** The server key
included -- `net.start` refuses a secp256k1 server key.

`net.start` uses the server secret IN-PROCESS to build the validator key (host-gated
to a `/s/`-owned-by-server instance); the raw key is never surfaced to the Lua
sandbox, so a program cannot exfiltrate the permanent server identity.

---

## Funding: per-block autofill

There is no alloc and no faucet. The chain itself funds its validators in each block:
every validator gets what the RICHEST one is missing to `credit_autofill_ceiling`, plus
`refill_rate`, up to the ceiling. A funded validator can then transfer to any account,
sell hyle for CES credits (a paid call), or propose a sudo mint. With the ceiling at 0
no validator has a credit, a sudo needs `fee_sudo`, and so nobody on the chain can ever
have one: set it above 0.

**Set `refill_rate` above 0.** A validator that spends gets only `refill_rate` per block
while another one is full. With 0 it gets nothing, and cannot sell or pay the fee of a
sudo any more.

Buy with an ed25519 key. The hyle of a secp256k1 key is lost, because no key can sign
for that account.

```
credit_autofill_ceiling = 1000000000   # 0 = off (the default)
refill_rate             = 10000000     # what a validator that spent gets back per block
```

---

## Sudo

Identical to `hylesolo`: governance runs an act with its guards waived, approval
collected on chain EOSIO-`eosio.msig`-style. `ces.hyle.sudo.propose(inner)` opens
a proposal with this node's own vote; `approve(proposer, inner)` adds another
member's; the vote that reaches quorum executes the act. On a real N-validator
set a proposal WAITS, collecting `approve`s from the other validators until it
reaches 2f+1 -- so governance actually requires the other operators to agree,
unlike the one-validator dev net where a proposal is its own quorum.

With cesh, each operator uses its own server, with the key of this server in the wallet:

```
cesh hyle <pid> mint <key> 1000000 --wait     # the first one proposes
cesh hyle <pid> pending <key of the first>    # each other one looks at the act,
cesh hyle <pid> approve <key of the first> --in hex:<...>   # and approves it with the line shown
```

The vote that completes more than two thirds mints. The same `mint` from two validators makes two
proposals with one vote each.

Autofill, a sudo transfer from the **mint sentinel** (the all-zero key), and a sudo
entry put with a `fund` create credit. Every other act must find the money it moves.

---

## Configuration

Drop `/s/hylenet.conf` (a `key = value` file). Every validator must ship the SAME
`chain_id`, `validators`, and economy -- a mismatch is a different genesis and the
node forks off. The config is read on Start; the panel's config form only saves.

When the chain starts again from nothing, give it a new `chain_id` on every node
(`hylenet-2`, `hylenet-3`). The chain is in RAM, so this is each time that all nodes
were down together. An operation is signed for the name of the chain and a sequence
number. With the old name, everybody who kept the old operations can send them again,
and they move the credits of the accounts that come back. A single node that restarts
keeps the name.

After votes changed the members, write the CURRENT members into `validators` before a
node restarts, and into the config of a new node. A node trusts a snapshot when more
than two thirds of its list signed it, so a list with too many servers that left keeps
it out for ever. The nodes that run do not need the change.

```
chain_id = hylenet
# the validator set: space-separated 64-hex CES server pubkeys, INCLUDING this node's own.
validators = <hex> <hex> <hex> <hex>
block_pace_ms = 1000          # throttles EMPTY-block production; consensus itself is not paced
consensus_timeout_ms = 1000   # a round with NO message activity this long moves on; keep it above
                              # a few inter-validator round-trips or rounds change prematurely
autostart = 1
credit_autofill_ceiling = 0   # per-block validator funding (0 = off)
refill_rate = 0
fee_transfer = 10
fee_entry = 10
fee_sudo = 1
rent_rate = 1
rip_bounty = 10
member_cap = 21               # consensus rule: max validators (all nodes must agree)
member_floor = 1              # consensus rule: min validators
sudo_ttl_secs = 0
max_state_bytes = 33554432    # consensus rule: the most bytes of entries and accounts (0 = no
                              # limit). A full chain refuses new ones and goes on
snapshot_interval = 256       # a snapshot of the state every N blocks. A node that restarts needs
                              # one from its peers. 0 = off: then it can come back only while the
                              # chain has fewer blocks than block_retention
block_retention = 1024        # blocks kept in RAM when snapshot_interval = 0
```

Genesis invariants the chain enforces (and refuses to boot without): with
`rent_rate > 0`, `rip_bounty <= min(fee_transfer, fee_entry)`. A refused genesis
is reported on the panel and by every protocol command (`err no_chain <reason>`).

---

## Observability

The Extensions tab renders the mene panel: state badge, live tiles (height with a
sparkline, entries, accounts, ops-in-blocks), chain detail rows, this node's
validator pubkey, Start/Stop, and the genesis form. `validators` / `quorum` on the
`info` line show the set size and the 2f+1 threshold; `app_hash` is the composite
state hash, identical across honest validators at a given height.

All state is in RAM and is not persisted: stopping the extension, or the process
dying, drops this node's copy; it rejoins by restarting against the same genesis.
Restart one server, wait until its `height` is that of the others, and then restart
the next one. A chain of two or three validators makes no block while one of them is
away. Catch-up is automatic: a restarted or lagging node pulls the blocks it lacks from
its peers (certificate-verified), and a node behind every peer's retained window
adopts a snapshot on an attestation quorum, then replays the tail. A follower not
in the genesis set syncs the same way once voted in.

---

## Files

- `hylenet.lua` -- the program (operator deploys this to `/s/`); the built
  single-file bundle from the cesdk `apps/hylenet` source. Do not hand-edit;
  rebuild it in cesdk and re-ship.
- `hylenet.md` -- this manual.

Tests: `HyleNetTests` in `tests/test_hylenet.cpp` -- four real CES servers, mutual
peers, each running a hylenet validator, committing blocks over the peer mesh and
agreeing on AppHash (both an inline program and the shipped extension).
