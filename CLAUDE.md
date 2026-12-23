# CES

C++20 public token/credit ledger for resource accounting. Clients earn credits via RandomX PoW mining and spend them on transfers, queries, and assets. Each server is a sovereign ledger; servers peer via bilateral vostro/reserve settlement. No blockchain.

CesPlex is the L1 connection multiplexer on `rpc_port`: it runs the signed bind handshake, routes each bound RUDP channel to a named handler, and meters the channel's raw byte/time usage for the host to price. CesPlex knows no credits. The handlers riding it are L2. Shipped in CES core: `builtin:file` (disk file storage), `builtin:compute` (instance lifecycle plus Lua hosting), `builtin:lua` (channel attach into a running program). The protocol name `/ces/rpc/1` is reserved and CES ships the SYS_RPC outbound engine, but CES core mounts no inbound `/ces/rpc/1` handler; inbound RPC is L3 (downstream binaries link ceslib and host their own).

## Coding practices

- Always use `build.sh` to build and run tests. Do not invoke `cmake --build` or `cestests` directly; go through `./build.sh debug --test`. The full run includes the E2E suites (CeshE2E, CesnetBotE2E, ...); filter by suite name to skip them.
- RUN THE FULL SUITE IN A BACKGROUND SHELL, ALWAYS. A foreground tool call dies at the 10-minute limit and takes the run with it; the full `./build.sh debug --test` (E2E included) can exceed that. Background the job, redirect to a file, grep the file when it finishes. Only quick single-suite filtered runs (`./build.sh debug --test CasmTests`) may run in the foreground.
- Always redirect `build.sh` output to a file, then grep/tail it. Do not tail the live pipe: direct pipes lose buffered stdio output, and reading live output races the test harness for ephemeral ports.

  ```bash
  ./build.sh debug --test > /tmp/ces-build.log 2>&1   # background this job
  grep -E 'error:|FAILED|No errors|All Tests passed' /tmp/ces-build.log | tail -5
  ```

- Never reinvent wire serialization. The canonical types and API live in `<ces/buffer.h>`: `ces::Bytes` (a heap `vector<uint8_t>` that holds bytes) and `ces::Buffer` (vector-owning, cursor-tracked, auto-growing, with BE/LE `put`/`get`/`peek`/`poke` plus static raw-pointer helpers); `ces/keys.h` adds a `PublicKey` serializer. Do not hand-roll byte-shift loops, and do not type wire data as a bare `std::vector<uint8_t>`; use `ces::Bytes`. MINX has its own MTU-bounded `minx::Bytes`/`minx::Buffer` for borrowed spans; interop is byte-level. `cesluajitd`'s supervisor-IPC framing keeps its own minimal helpers, documented inline.
- `xxx.h` maps to `xxx.cpp`. Every header `include/ces/.../<name>.h` has a matching `src/ceslib/<name>.cpp` (or wherever its translation unit lives) under the same name. Renaming a header renames its cpp.
- No "Step N" or "Phase A/B" comments. Reference what the code does today, not which iteration of a plan it came from.
- Comments and authored text, including this file, commit messages, and CLI output: terse, factual, no narration or design history, plain ASCII, no em-dashes.
- Do not add environment-variable reads without explicit confirmation, and never use env vars to drive tests or inject test prerequisites. Tests take their input from code and fixtures only, never from the environment or the network. The documented client vars (`CESH_SERVER`, `CESH_WALLET`) are the existing exception, not license for more. An ad hoc check against a live external service (e.g. real SMTP) belongs in a gitignored `local/` tool that takes arguments, not an env-gated suite test.

## Build

```bash
./build.sh debug                    # debug build
./build.sh release                  # optimized
./build.sh debug --test             # build + unit tests
./build.sh debug --test <filter>    # run matching tests only
./build.sh debug --asan             # AddressSanitizer
./build.sh debug --hyle             # + the hyle consensus engine (see "The Hyle layer")
./build.sh debug --hyle-src <path>  # ... against a local hyle checkout
./build.sh debug --think            # + the builtin:think HTTPS backend (OpenSSL)
./build.sh rm                       # delete all build dirs
```

Requires: CMake 3.28+, C++20, Boost 1.83+, CryptoPP, LuaJIT, Qt6 (optional).
CMake fetches: MINX, logkv, secp256k1 v0.4.1, CLI11, tomlplusplus, libbacktrace.

## Project layout

```
include/ces/        CES core (L1): types, account/asset, keys, protocol,
                    server/client, clientasync, cesvm, ramfilestore,
                    autoexec, cesco, cesproxy, feemult, buffer, persisted
include/ces/cesplex/  CesPlex, the L1 connection multiplexer:
                      mux     bus core: bind handshake, channel routing,
                              object mount(), CesPlexHost interface
                      wire    bind contract + per-op envelope wire format
                      session per-op serve loop + CesPlexClient (the L2
                              verb SDK file/compute ride; lua bypasses it)
                      meter   ChannelMeter: per-channel byte/time meter
                              (measures and reports; never prices or closes)
include/ces/l2/     L2 protocols riding CesPlex. Two families:
                      file_*     disk-backed file storage protocol
                      compute_*  instance hosting (compute_handler) +
                                 channel-attach (compute_lua_handler) +
                                 client lib (compute_client)
include/ces/util/   shared helpers: ctrlc, fileperm, hash, hex, log,
                    metrics, resolver, vmprogram, wallet.
                    Each include/ces/<group>/<x>.h has a matching
                    src/ceslib/<group>/<x>.cpp.
include/ces/lang/   CesVM toolchain: casm (textual assembler) and cesl
                    (transaction-script language). Both emit bytecode
                    through util/vmprogram; language references live in
                    the headers.
src/ceslib/         static lib mirroring the include tree: top-level
                    server.cpp (incl. SYS_RPC outbound engine), cesvm.cpp,
                    ramfilestore.cpp, accounts/assets/client/clientasync/
                    cesco; subdirs cesplex/, l2/, util/
src/ces/main.cpp    server CLI: config, key gen, ces credit/debit/snapshot
src/cesc/           cesc CLI: compiles .cesl / assembles .casm into CesVM
                    bytecode (-o out.bin, --hex, --boot pads to 210)
src/cesh/           shell client (main.cpp + dial.cpp/h)
src/cesluajitd/     compute child runtime (LuaJIT-hosted, default)
src/cesluaworkerd/   micro-tier compute worker: many Lua isolates in one
                    process (see "Compute Services")
src/cescompmockd/   no-Lua mock child (regression-test plumbing only)
src/cesproxy/       TCP/UDP proxy with wire-level validation
src/cesbench/       in-process benchmark
src/cesvmbench/     CesVM interpreter benchmark (prog/ops/sys/crypto)
src/cesqt/          Qt6 GUI: 11 tabs + JSON-RPC server (rpcserver.cpp)
lang/               CesVM language playground: example .casm/.cesl
                    programs (simplest first) plus devnet.sh (one-command
                    local no-PoW server + funded wallet), run.sh (compile,
                    deploy as asset, CES_RUN_ASSET), build.sh. Artifacts
                    land in lang/build/ (gitignored).
extensions/         committed catalog of operator-deployable /s/ Lua
                    extensions (dice.lua + dice.md, discovery.lua +
                    discovery.md); the default extensions_dir. Install
                    copies one into a server's /s/. discovery.lua is a
                    built cesdk bundle (source: cesdk apps/discovery).
loadables/          Lua files that programs run with `ces.load(path)`
                    (vs1/vs1.lua). Deployed by hand into
                    <storeDir>/s/loadables/. See loadables/README.md.
tests/              Boost.Test suites compiled into one cestests binary
                    (filter by suite name). test_common.h = CesFixture
                    (in-process server+client, 10B prefunded).
tools/cesnet.mjs    network orchestrator (init/up/down/destroy)
tools/cesnetbot.mjs parallel traffic simulator + conservation check
tools/cesnet_proc.mjs process helpers that both tools share
cesweb/             L3 HTTP/WebSocket gateway (Node) serving the files and
                    services of one CES server; self-contained, own CLAUDE.md
```

## Data model: the ledger tables

CES has four ledger tables: Account, Asset, Alias, and KeyName. Files, programs, namespaces, autoexec, and the market all compose out of the first three; no separate file/program/namespace tables. Scheduled runs are in memory only.

Account (map key = first 8 bytes of the raw pubkey, not a hash of it; a key-tail disambiguates prefix collisions):
- `balance` is sign-overloaded: positive = ordinary account, negative = unsettled payment account.
- `nonce` is the replay counter (`reqNonce == nonce+1`), overloaded on payment accounts as days-until-expiry.
- last-transfer receipt (dest/amount/time) doubles as the signed single-query payment proof.

No type field, no role flags: the sign of balance and the nonce value carry the only state distinction.

Asset (map key = full 32-byte hash):
- `owner` is the account or asset prefix that controls the cell.
- `balance` encodes days-remaining (rent) plus flag bits: immutable, asset-owned, private.
- `price` non-zero means any signer can `CES_BUY_ASSET` for that amount.
- `content` is ~210 bytes of arbitrary user bytes.

The asset is the generative primitive. Files are chains of assets; VM programs are assets (`CES_RUN_ASSET`); autoexec is a key-pattern on assets; `/f/<name>` namespaces are gated SOLELY by who owns the name in `key_names` (one source of truth; no asset gate).

Alias (map key = server-allocated uint32, never reused; full reference: docs/aliases.md):
- a 1024-byte account-bound memory cell: owner(8) | editor(8) | op(2) | content(1002), patch-written (`CES_SET_ALIAS` offset+bytes; owner floor 8, editor floor 18), window-read (`CES_QUERY_ALIAS`), rent paid by the owner account.
- `editor` is a single granted co-writer (content only): the shared-memory/mailbox primitive. One writer per trust domain; untrusted duplex = a pair of cells.
- executable: account hooks (pointer or inline GATE/WATCH fired by transfers) and `ALIAS_OP_INLINE_PROGRAM` cells run via `CES_RUN_ALIAS`/`SYS_SCHEDULE_ALIAS`. VM runs carry three identities: caller (pays gas, allowance-bounded), self (the boot asset; 0 = alias program, `SYS_CREATE_ASSET_MANAGED` disabled), programOwner (the consenting principal: the account the run ACTS AS for alias writes and the allowance-exempt syscalls; derived from the cell or asset that carries the code, never from the invoker; 0 = none, also for an asset whose content its owner did not write: `Asset::principal`). Alias syscalls: SYS_READ/WRITE_ALIAS, SYS_LOAD_CODE_ALIAS, SYS_SCHEDULE_ALIAS.

KeyName (map key = full 32-byte pubkey; `keyname.h`/`keynames.h`, table `keyNames_`):
- a 32-byte name cell keyed BY the pubkey: "the key IS the owner", no owner field. To register/update/delete (`CES_REGISTER_KEYNAME`/`CES_CLEAR_KEYNAME`), the signer must BE that key (crypto-enforced, no impersonation). Free unsigned queries: `CES_QUERY_KEYNAME` (key->name) and `CES_QUERY_KEYNAME_BY_NAME` (name->key). `CES_SIGNED_QUERY_KEYNAME_BY_NAME` is the second one for a query fee, with a signed answer that repeats a random number of the request. A payment to a name must use it (`NameQuery::Signed`), because a party on the path can change a free answer.
- the STORED name is the normalized form: `normalize` maps spaces AND underscores to `_` and strips leading/trailing `_` (a name cannot begin/end with one), so "Ada Lovelace" and "Ada_Lovelace" are ONE name. Unique both ways: a derived reverse index (`byName_`, normalized-name -> key) is REBUILT from the forward store on load, so snapshot == replay. Pretty renderers turn `_` back into space; the underscore form is used verbatim in paths/URLs.
- rent-paid daily from the key's account at a rate DERIVED from `feeAccount` (byte ratio 128/64 = x2; no independent knob); the cell dies if the account cannot pay, and the reverse index is rebuilt after a sweep reclaims. The name IS the `/f/<name>/` file zone: `_l2CheckFZoneOwner` gates that zone SOLELY on key_name ownership (no asset gate, no second source of truth).

Asset day-counter is rent. Daily maintenance decrements every asset's balance by 1; assets at <= 1 die. Keep alive via `CES_FUND_ASSET`.

PRICE_UNIT = 100,000,000 (8 decimal places). Wire prices are user-facing whole credits; multiply by PRICE_UNIT for internal units.

## Cryptography (`keys.h`)

Two algorithms behind a 1-byte decorator: ED25519 (CryptoPP) and secp256k1 (libsecp256k1, RFC 6979); a signature is the tag byte plus 64 bytes. SHA256 over the input unless it is already 32 bytes. The secp256k1 context and CryptoPP PRNG are `thread_local`.

Wallet format: one key per line, `"00" + 64-hex` or `"01" + 64-hex`. Wallets validate keys at insertion.

Private vs public key (easy to get wrong when scripting cesh/ces):
- A wallet line is the decorated PRIVATE key: a leading byte (`00`=ed25519, `01`=secp256k1) that is part of the key, not padding, so `"00"+64-hex` is 66 hex chars total. `keys list` masks private keys by default (`-s/--secrets` prints them; `keys export` always emits full keys) and does NOT print the public key without `-p`.
- The public key is the account identity: what you credit, query, and what the ledger keys accounts by (map key = first 8 bytes of the raw pubkey). It is 64 hex chars, no decorator. `cesh keys gen` shows it in parentheses after the private key; `ces --genkeypair` labels `Private Key:` / `Public Key:`.
- Do NOT `grep -oE '[0-9a-fA-F]{64}'` a `keys list` line to get an account key: that grabs the decorator byte plus the first 31 bytes of the private key (a mangled value). Use `ces --genkeypair`'s `Public Key:` line, or the parenthesized value from `cesh keys gen`.
- Funding the wrong hex is silently self-consistent: `ces credit <wrong>` and `cesh query <wrong>` agree (both key by the same wrong prefix), but every signed/L2 op rejects it as `CES_ERROR_ORIGIN_NOT_FOUND`. If a funded account works for `query` but signed ops say ORIGIN_NOT_FOUND, you funded the wrong key.

## Wire protocol (`protocol.h`, `types.h`)

`CES_INJECT_SIGNED_METHODS` / `CES_INJECT_UNSIGNED_METHODS` macros generate `toBytes`/`fromBytes`/`verifySignature`.

Opcodes (`op_code_t`) ride the primary UDP port: transfers, account/asset queries, asset CRUD, VM run, and the unsigned peer-table read. The application lane (`app_code_t`, 0x80+) carries client/program messages (`CES_APP_COMPUTE_MSG`) over MINX's app path instead of the signed-op path. Result/error codes are `error_code_t`. These enums move; read `types.h`, do not memorize numbers.

Nonce modes: `0` skip (internal); `CES_NONCELESS` (UINT32_MAX) server assigns (settlement pipelining); `N` must equal `nonce + 1`. The client gets `N` with `CES_QUERY_NONCE` (`CesClient::getMyNonce`): free, no signature on the question, and an answer that the server signs with the random `challenge` of the question. So no old answer fits a new request. A refused request uses up its number too (`dispatchSigned`), and a wrong number costs nothing, so a copy of a signed request never runs and never takes a fee. Auto-nonce: signed ops carry a timestamp; the server rejects stale ops and dedups by sig-hash prefix. Retried ops must reuse the same signed payload so dedup returns OK without re-executing. The sig-hash record is in memory, and keeps each entry for at least the window plus the future drift. A server whose ledger has an earlier run refuses `CES_NONCELESS` times before its boot plus `nonceless_delay` (default two future drifts; `noncelessCutoffUs_`), so a restart cannot apply a copy again. Test networks (`tools/cesnet.mjs`, `tools/extnet.mjs`) set `nonceless_delay = 0`. Gossip has the same window and record, but no cutoff.

## CesVM (`cesvm.h`, `cesvm.cpp`)

Harvard architecture; runs on `logicStrand_`; mutations atomic with an undo log. The interpreter is a memoized-predecode fast core (epoch-validated side table, computed-goto dispatch on GCC/Clang) with a byte-identical reference core it replays odd cases through; compile-time switches `CESVM_OPT_*` in cesvm.h, pinned by CesVMTests/DifferentialFastVsReferenceCore, measured in docs/cesvm-perf.md via cesvmbench.

`io[]` (1024 cells x 8 bytes) is the data plane only: registers, program scratch, context, preloaded caller/self keys, and fixed input/output windows. Bytecode lives in a separate `code_` buffer indexed by PC. `vmprogram.h`'s bump allocator (`pgm.allocContent()`) hands out typed scratch `Region`s so build code never types raw cell numbers.

Syscalls (`cesvm.h`) cover account/asset read and mutate, transfers (local and cross), hashing, sig-verify, code load, scheduling, deposit/withdraw, send-to-client, and outbound `SYS_RPC`. `SYS_SEND_UDP` is tombstoned (returns DISABLED).

VmProgram (`vmprogram.h`): C++ fluent API, one method per opcode, label support; emits an asset cell or a byte vector.

Toolchain (`include/ces/lang/`, CLI `cesc`): `casm` is the 1:1 textual assembler; `cesl` is the transaction-script language (single u64 type, checked arithmetic by default with `+% -% *%` wrapping forms, static cell allocation, non-reentrant fns with recursion rejected at compile time, syscall builtins mirroring the CesVM ABI). Both compile through VmProgram. `cesc file.cesl|file.casm` emits bytecode; `--boot` enforces/pads the 210-byte boot block. Manual: docs/cesl.md; short references in the two headers.

Bundler (`lang/bundle.h`, `cesc --bundle <dir> [--salt s]`): packages a program larger than one boot block into deployable assets. The body is compiled with codeBase 210 (VmProgram label relocation; byte length is base-independent) and split into 210-byte chunk assets that SYS_LOAD_CODE reassembles contiguously at 210, 420, ...; instructions may straddle chunk boundaries and all jump targets are link-time constants. Chunk keys live in a chain of key-table assets (5 chunk keys + next-table key each), so one root key in the boot loader covers the full 8 KB. Keys are deterministic (sha256 of tag+salt+index+body); deploy chunks and tables at their listed keys, boot last (`cesh asset deploy-bundle <name> <dir> --days N` does all of it; existing content-keyed blocks are reused). Each run pays feeQuery per table read and chunk load.

Cron / `SYS_SCHEDULE`: enqueues a one-shot VM run at absolute wall time; missed deadlines fire ASAP. Recurrence is a scheduled VM re-calling `SYS_SCHEDULE`. The schedule is in memory only: a restart drops each waiting run, and an autoexec asset can start the recurrence again.

Autoexec (`autoexec.h`): boot-time hook. Asset key pattern `[8 zero][8 AUTOEXEC_KEY_MAGIC BE][8 account_prefix][8 random]`; content is a signed `CesRunAsset`. Server scans on boot and runs each at once (`runAutoexec`), with no place in the schedule. The content is public, so `buildAutoexecContent` signs a time of the day before, which the main port refuses.

## L1 RAM filestore: in-asset file chain (`ramfilestore.h`)

In-ledger files as linked asset chains. The head asset holds size, hash, metadata, and the first chunk-key; each chunk holds its payload and the next chunk-key. Chunks are uploaded in reverse order so each already knows its successor.

API: `ramfilePut`/`ramfileGet`/`ramfileFund`/`ramfileScan` plus random-access `ramfileRead`/`Write`/`Append`/`Resize`/`Rehash`. Header struct `RamfileHeader`. VM-reachable via `SYS_LOAD_CODE`/`SYS_READ_ASSET`. cesh verb: `cesh ramfile`. For host-scale disk files, see the L2 file handler (`cesh file`).

## CesPlex: L1 protocol multiplexer (`cesplex/mux.h`, `cesplex/wire.h`)

Runs on `rpc_port`. Each inbound RUDP channel does a signed bind contract in four messages (`cesplex/wire.h`). The client speaks first, with the protocol name: its channel packet carries the RUDP session token, which proves the address of the open (the MINX ticket rule), and the server sends nothing on a channel before that. The server answers with the server hello: its key and a fresh random 64-bit challenge for this channel. The client signs `(name + client_time + client_pubkey + server_pubkey + challenge)`, and the server checks it against its own key and its own challenge. So a bind is good on one channel of one endpoint, and a copy of it fails everywhere else. The server replies signed, with its key and the challenge. A client that expects a server key refuses a hello with another key and signs nothing. A client with no expected key trusts the key in the hello (TOFU). The client side is in one place, `cesplex/bind_client.h`. No CES signature uses the RUDP session token: RUDP sends it in clear, and the side that accepts a channel can choose it. The bind is identity-only, no prices on the wire. The handler receives `BoundChannelContext` (pubkey, payerPfx, bind digest, the channel's peer and id, bind time). A `ChannelMeter` measures each channel's raw byte/time usage (`CesPlexUsage`) and reports it to the host (`CesPlexHost::cesplexReportUsage`); the host prices it, charges the payer, and closes the channel on non-payment.

Each per-op envelope is verb + preamble + a 65-byte sig over `sha256(verb || preamble || client_sha256)`, with the digest of the bind of the channel (`BoundChannelContext::bindDigest`; `asyncClientBind` gives it to the client). That digest covers the protocol, the client key, the server key and the challenge, so a verb is good on one channel of one server only, also when a dishonest server copies the challenge of another channel into its hello. No per-op pubkey or timestamp (implicit on the bound channel). Body-bearing verbs append bytes hashed against a digest committed in the preamble. Dedup key is the 8 sig bytes after the tag byte (per-channel-incarnation, so no cross-channel collisions).

CesServer mounts each `[cesplex_mounts]` entry as a per-server handler object: `resolveBuiltin` (server.cpp) maps `builtin:<name>` to a concrete class, constructs it once, and calls `CesPlex::mount(proto, obj)`. There is no global registry; an unknown `builtin:<name>` is logged and skipped. Errors close the channel (clients reopen). Most handlers loop on the channel; the exception is `builtin:lua` ATTACH, a one-shot verb that converts the channel into a raw byte stream into the target compute instance.

CES sets `rpcRudpMaxChannelsPerPeer = 64`: a Lua program opens a channel for each visitor that it serves at one time, all from its one port. The endpoint of a program has the same limit.

Handlers shipped (registered in CES core):
- `/ces/file/1` to `builtin:file`: disk-backed file storage. `l2/file_{handler,client}.{h,cpp}`
- `/ces/compute/1` to `builtin:compute`: instance lifecycle (LAUNCH/KILL/LIST/STAT/INSTANCES). `l2/compute_{handler,client}.{h,cpp}`
- `/ces/lua/1` to `builtin:lua`: one-shot ATTACH; converts the channel into a raw byte tunnel into a running compute instance. `l2/compute_lua_handler.{h,cpp}`. No client lib (use `cesh dial`).
- `/ces/peer/1` to `builtin:peer`: the server-to-server mesh. `l2/peer_handler.{h,cpp}`. Mounted only when wired in `[cesplex_mounts]` (like every builtin; nothing auto-mounts). A persistent, unmetered, bidirectional channel between two servers that are mutual peer-table entries. Peer-gated in `PeerHandler::serve` (`_isPeerByKey`: an outbound or verified entry); never metered (`cesplexChannelMetered`). Self-maintains on a reconcile pass each 15 s on rpcTaskIO: dial a peer we should link to but do not, dial again a channel of our own link that is down, drop a link whose peer left the table. Lower-pubkey side dials, higher accepts. A link has two RUDP channels (control for small frames, bulk for large ones) and works with one. The channels are persistent (`RudpStream::setPersistent`), so RUDP's idle GC does not close them. Each established channel runs a keepalive ping/pong (empty-service control frames: ping after 15 s with no inbound bytes, dead-channel close after 45 s with no inbound bytes, then immediate reconcile). When either side restarts while a link is idle, the next keepalive ping gets a reset (RUDP answers a probe for a channel that it does not know with `HS_RESET`), so the peer closes the stale channels, and the dialer reconnects automatically, in any restart order. The dialer rides the server's own `rpcRudp_`; the reconcile decision (`computePeerLinkActions`) is pure and separately tested.
- `/ces/think/1` to `builtin:think`: text in, text out, through an OpenAI-format chat API. `l2/think_{handler,backend,https,client}.{h,cpp}`. See "L2 think" below.

Compute handler pair: `compute_handler` runs the management verbs and the per-instance supervisor (CPU/RSS sampling, slot/rent billing); `compute_lua_handler` runs the channel-attach protocol that pipes user bytes into a chosen instance. They are two CesPlexHandler subclasses; each .cpp includes both .h files because compute exposes APIs the lua handler calls (`computeOpenConnection`, `computeSendConnDataIn`) and lua exposes APIs compute calls (`luaHandlerHandleConnDataOut`, `luaHandlerOnInstanceDying`).

`/ces/rpc/1` protocol name is reserved; CES core ships only the outbound engine. SYS_RPC's outbound side (`RpcSession` plus `queueRpc`/`executeRpc`/`completeRpc`) lives in `src/ceslib/server.cpp`. There is no `builtin:rpc` handler in CES core; the inbound side is L3 (downstream binaries link ceslib and host their own). `MockRpcServer` in `tests/test_sysrpc.cpp` is the test fixture for this shape, not a production handler.

## ChannelMeter (`cesplex/meter.h`)

Every bound channel is tracked. A 60s tick computes per-tick deltas across four measured dimensions (bytes sent, bytes received, memory-byte-seconds of RUDP buffer residency, channel age) and reports them as a `CesPlexUsage` to the host via `cesplexReportUsage`. The meter measures and reports only; it never prices, charges, or evicts. The host (CesServer) prices the usage at its live `feeNet*` rates, posts the debit on `logicStrand_`, and evicts via `Rudp::closeChannel` if the payer cannot cover the tick. Throughput is metered per KiB (`feeNetKiBSent`/`feeNetKiBReceived`), not per byte. A `feeNet*` of 0 is a sentinel, not "free": the CesServer ctor resolves any 0 to a non-zero rate derived from the ledger fee anchors (floored to >= 1), so a live server always meters and evicts. An explicit non-zero is honored as-is.

The meter also reports a channel once more when it closes. minx's `Rudp::setClosedObserver` gives the final metrics of each channel that ends, and the meter bills the use since its last report. So a channel that lives less than a tick (a file op, a website visit) pays too. A final report (`CesPlexUsage::final`) closes nothing, because the id can already name a new channel. A tick report closes the channel only if its RUDP session token is unchanged (here the token only names one incarnation of the channel). `track` and `setPayee` run inline on the meter's thread, so a queued close cannot pass them. The tests `BillsTheLastStretchAtClose`, `TheCloseBillsOnlyTheUseSinceTheTick` and `AFinalReportClosesNothing` cover it.

Compute payout (`compute_payout_factor`, `computePayoutFactorBp`, default 2: the program gets what the network gets). A channel into a compute instance costs its caller the network price times the factor. The server keeps the network price, and the part above it goes to the program's account (`_l2DebitNetworkBill`, one logic task). The payout is never more than the payee can hold, and the payer pays only what the payee gets. A payee that is the payer, that has no account, or that is a payment record gets none. A payer in `gateway_keys` pays none: a web gateway pays for its visitors, and a visitor can own the program. The server clamps the factor to 1x .. 10000x. An ATTACH over `/ces/lua/1` pays it: builtin:lua names the program as the payee of an ATTACHed channel (`ChannelMeter::setPayee`), and the report carries it. An ATTACH needs a payer with credit on the server. A direct `/ces/luarpc/1` channel pays it too: the program's process reports the caller and the usage (`kIpcTagNetUsage`), and the server pays the program (`instancePayee`). Such a dial needs credit too: the process sends the key of each new one (`kIpcTagDirectOpen`), and it ends the dials of a payer that has none, or whose bill fails (`kIpcTagNetUnpaid`). The caller's bind signed that program's key and the challenge of that channel, so nobody can move it to another program. A program in `/s/` gets no payout, and its callers pay the network price only. The server's own bills (network, a program's compute fees, burns) use `debitBill`, which leaves the nonce alone, so a signed op that runs at the same time keeps its nonce. A payer short of a network bill pays what it has, the server's part first.

## L2 file storage: `builtin:file`

Disk-backed, priced per byte/day (rent) and per KB (I/O), namespaced. The verbs are preamble-first: the envelope sig covers the preamble, which has the length and the hash of a body. The server checks the sig before it reads the body, and charges after it read and hashed the body. Every response is server-signed with `req_sig_hash`.

Verbs: CREATE (any) / WRITE (owner) / READ (any signer) / STAT (any signer; metadata only) / DEPOSIT (any) / WITHDRAW (owner) / SET_PRICE (owner) / DELETE (owner) / APPEND (owner) / RESIZE (owner) / KV_DEPOSIT (any; for a service only its owner) / SEAL (owner; moves a file to the ownerless `/p/cas/<sha256>`) / HEAD_PUT (any; a text signed by the key in `/p/key/<pubkey>/<label>`). There is no unsigned path in CesPlex: STAT, like every verb, rides the signed bind and pays `feeQuery`.

File types (sidecar `type`):
- `kFileTypeFlat` (0): bytes on disk plus a program account (`program_pubkey`, the `file_balance`). It pays whole-file rent on its length plus `kStoreBaseBytes` (4 KiB, the block of its sidecar), and takes as much of the store cap (`storeBytesOf`). The sidecar `size` is the length.
- `kFileTypeKv` (1): a logkv directory, with no program account. Each cell has a prepaid rent header that `KV_PUT` and `KV_DEPOSIT` fund (the credits are burned). `sweepKvRent` counts the header down each day and erases a cell at 0. `KV_DEPOSIT` is the one kv verb on the wire: any signer funds any key, so the rows of other users expire on their own and cost the owner nothing. A kv file owes no whole-file rent, and GC does not delete it. The daily sweep removes a kv file that is empty and had no activity for a day (`kvLastActivityUs`: the sidecar's `modified_us` and the write times of the store's files).
- `kFileTypeService` (2): a logkv directory plus a program account, the wallet of a Compute Service (see "L2 compute"). Its cells pay rent as kv cells do. The wallet pays whole-file rent on the 4 KiB base shell only (`kStoreBaseBytes`, `wholeFileRentBytes`), never on the live cell bytes, so no byte pays two times. CREATE needs 15 minutes of that rent upfront, and there is no count limit. `chargeRentOrDelete` and `gcTurn` remove a service that cannot pay it. Only the owner reads or funds service cells (GET / ITER / RANGE / STAT / KV_DEPOSIT); any signer can still fund the service wallet via DEPOSIT.

A new kv-backed store takes `kStoreBaseBytes` (4 KiB) of the store cap. Its sidecar `size` is the disk estimate (the live bytes or the snapshot, whichever is larger, plus the events log), and follows the estimate in 4 KiB steps. A store is compacted when its files hold more dead bytes than live ones, and more than `kKvCompactFloorBytes` (64 KiB). An open store is in memory in full. When all open stores together take more than a quarter of the RAM, `FileKvCache` closes the ones that were idle the longest, and a PUT that makes one store larger than that gets `STORE_FULL`. When only their number is too high, it closes the smallest of the idle half, so that many small stores do not close a large one. The load of a closed store holds up all other verbs, so the kv verb or the audit that causes it first pays `feeFileRead` for the bytes of its files, and for 4 KiB at least (`kvOpenPaidLocked`; free in `/s/`). An open store is read for free. A STAT loads no store: it gives the live bytes of an open store, and the bytes of the files of a closed one. `chargeRentOrDelete` rolls rent and writes the sidecar. Tests: `KvFileTests` (`ALoadOfAClosedStoreIsPaid`), `ComputeServiceTests/ShellRentIsOnFourKiBAndTheCellsPayTheirOwn`.

Five-zone naming (mandatory):
- `/h/<64-hex-pubkey>/...` auto home dir; signer must match the hex.
- `/f/<name>/...` key_name gated: signer must own the name `<name>` in `key_names` (`_l2CheckFZoneOwner`), and that is the ONLY gate (crypto-owned, unsquattable, one source of truth; no asset gate). `<name>` is the normalized underscore form: a CREATE of a new file at another form gets `BAD_NAME` (`createCore`), so a name has one directory. The other verbs take each form, because an older server made files there. Test: `FileAmountTests/ANameHasOneZone`.
- `/p/...` public; first-come-first-served on the exact path.
- `/s/...` server-deployed, unmetered, outside the cap. Only the server's own private key may CREATE/WRITE; reads are operator-donated. The handler keeps a generated `/s/index.html` catalog (`regenerateServerIndex`, on the file strand, never `logicStrand_`). `/s/` is the only enumerable zone, and safely so since it is operator-write-only. No other zone has a LIST verb, but a path is no secret (STAT of a running program shows its path to any signer): files and programs are public, and only `/m/` is private.
- `/m/<64-hex-pubkey>/...` private files of that key, for builtin:mail and builtin:think. Only the key creates there. No READ and no STAT reaches them, on the wire or from a program. A kv store there is for the programs of its owner.

Anything else returns `BAD_NAME`. A file belongs to its sidecar's stamped `owner_pubkey`, and the zone gate runs only at CREATE. But `/f/<name>/` goes with the name: when another key holds the name, a file there ends at its next touch (`chargeRentOrDelete`, `zoneWentToAnother`), and its credits go back to its owner. While nobody holds the name, its files stay. A CREATE touches the files in its way, at its path, above and below it. Tests: `FileAmountTests/ANameTakesItsZoneAlong`.

Three-cost model:
- `feeFileRent`: credits per byte-day; drains `file_balance`. Charged at the store's utilization: `FileHandler::rentBp()` is the used fraction of the metered store (total bytes / `file_store_max_bytes`, floored at 1 bp), so an empty store pays up to 99.99% less and a full one pays the base. `writeStoreMeta` sets the gauge. Rent for past time follows the multiplier over that time: `FileHandler::rentIndex()` (`util/rent_index.h`) is the sum of bp over time (bp x ms), saved in `.store.toml` (`rent_index`, `_us`, `_bp`) and continued after a restart. Each sidecar keeps the index of its last charge (`rent_index`), and owes the index span since then. A sidecar with no index pays the base price since `last_rent_us`. GC finds broke files with the same price (`owedRentOf`). The 15-minute upfront rent uses the multiplier after the request adds its bytes (`rentBpWith`). A new base price counts from the moment it is set, live or by the config of the next start: `settleRent` first charges each file and kv cell the old one (`rent_fee` in `.store.toml`). A kv cell pays the same price. It keeps the time of its last charge and no index, so the daily sweep charges all cells at the mean multiplier since the last sweep (`kvRentRate`, `RentRate`, `kv_sweep_index` and `kv_sweep_us` in `.store.toml`). Thus a store that is full for a short time before the sweep does not set the price of the day. `ttl_s` of a cell is at the multiplier of now. Lua programs get the price from `ces.server_info()` (`fee_file_rent`, `file_rent_bp`). Only rent scales; writes (wear), reads and the GC cap check stay at base. Tests that check base rent pin it with `_testPinRentBp(10000)`; `RentPriceTests`, `RentIndexTests` and `KvFileTests/ACellPaysThePriceOfTheStore` cover it.
- `feeFileWrite`: per KB; drains `file_balance` at WRITE/APPEND.
- `feeFileRead`: per KB; drains the reader's account (burned; even the owner pays). Who loads a closed kv store pays it too.

Plus `feeQuery` from the bound signer on every signed op. READ also pays the owner's `price_per_kb` into `file_balance` (waived for owner reads). A READ can carry a limit for that price, and above it the server answers `PRICE_TOO_HIGH` before any charge. `cesh file get` shows the price on stderr, and sends it as the limit of each READ, or `--max-price` when that is lower. CREATE has no per-byte cost (sparse). `/s/` is exempt and lives outside `cesFileStoreMaxBytes`.

On-disk: paths mirror the filesystem under `cesFileStoreDir`. Each file is content at `<path>` plus a TOML sidecar at `<path>.sidecar.toml` (owner_pubkey, program_pubkey, program_privkey, price_per_kb, size, timestamps, the rent mark; written atomically). The `file_balance` is in the ledger, in the account of `program_pubkey`. The sidecar has the private key of that account, so nobody else may read the store directory. A global `.store.toml` holds `total_files`/`total_bytes`/`last_gc_us`, guarded by one process-wide mutex.

Rent is lazy: every non-DEPOSIT op rolls rent forward (`(size + 4 KiB) x feeFileRent x elapsed`); if `file_balance < owed` the file is deleted mid-op and returns `FILE_NOT_FOUND`. CREATE/APPEND/RESIZE-grow require >= 15 minutes upfront rent on the delta. A CREATE that overflows `cesFileStoreMaxBytes` starts a GC pass, which deletes all files whose balance cannot cover owed rent, at most one each 15 min. The pass works in turns on rpcTaskIO_ (`gcWalk_`, `gcTurn`, `postGcTurn`), so the other work goes on. The first turn (500 ms) is in the request. In a store with many files the request can get `STORE_FULL`, and fit some seconds later. The daily pass runs the same turns (`sweepExpiredInTurns`), because below the cap no CREATE starts them, and the bytes of dead files raise the rent of all.

Cross-handler exec: `fileHandlerExec(req, cb, executor)` is an in-process verb path used by `builtin:compute`. The Lua program acts under owner X's authority but all credits are billed to the source file's `file_balance`, not X's account; refunds land back there. Zone-ownership still applies.

Master switch: `cesFileStoreMaxBytes = 0` disables the feature; `> 0` enables it with that hard cap.

## L2 compute: `builtin:compute`

Hosts user programs. LAUNCH spawns a child process (default `cesluajitd`) with Unix-domain-socket IPC. The supervisor tick (default 60s) samples /proc CPU+RSS and debits the source file's `file_balance` for slot-seconds, cpu-seconds, and rss-byte-days. A bill of 5 credits does not wait for the tick (`endUnpaidPrograms`). The end of an instance bills the time since its last tick (`accrueFees` in `killByPid`). Out of funds means SIGKILL; a deleted source file SIGKILLs all its instances.

The handler keeps a pre-computed public catalog at `/s/instances.html` (`regenerateInstanceCatalog`): one row per live `/s/`-sourced instance (pid, source link, started UTC, relay/direct links built from `server_name`), regenerated at every `/s/` pid-set change (boot via `launchExtensions`, launch commit, kill/death) and served as a plain `/s/` file, so directory readers (cwb's portless `luarpc://`) hit static content, never a query fan-out. Other sources stay unlisted; INSTANCES answers exact-source queries.

Five verbs, keyed three ways: LAUNCH and KILL (owner-gated, they mutate); LIST (by signer; your own instances, incl. `file_balance`); STAT (by pid; public to any signer; pid/uptime/cpu/rss/ports/name); INSTANCES (by source path; public; one record per live instance incl. ports). STAT and INSTANCES expose each instance's leased ports (outbound CES-client and inbound `/ces/luarpc/1` host; 0 = no lease) so anyone can find a running service and reach it, relayed via the server's rpc port (`/ces/lua/1`) or direct to the instance's own port. LAUNCH mints a fresh `pid` (multiple per source up to `computeMaxInstances`) and requires 15 min of upfront slot fee in `file_balance` or fails `COMPUTE_FUND_TOO_LOW`. A pid is good for one run of the server: `nextPid_` starts at 1 again, so the same number can name another program after a restart. The address that lasts is a name (see Compute Services).

Bind prereqs: `computeMaxInstances > 0`, `builtin:file` registered, `computeUser` resolvable.

Compute Services (`kFileTypeService`). Three objects: the Program is a flat Lua file (the code), the Service is the permanent object (path, wallet, KV state, code binding, policy), and the Activation is its one live instance (a pid). A service names its code by `service_code_path`, with an optional SHA-256 pin. The code of another owner is pinned by default. A pin that does not match, or unpinned code that now has another owner, gives `COMPUTE_CODE_MISMATCH`. A service outside `/s/` gets no `/s/` privilege from `/s/` code.
- Verbs 0x07..0x0e: RESOLVE (public), SERVICE_CREATE / UPDATE / START / STOP / LIST / DESTROY (owner), CALL_BY_NAME (any signer). `/ces/lua/1` has ATTACH_BY_NAME (0x02).
- A target is a path, `@user/rel`, `rel@user`, or a key_name of the service's program key. An alias string `service:<target>` redirects one hop. RESOLVE gives the state (offline, hibernated, online), the pid and the ports. `codeSha256` is the pin on disk, and `runningCodeSha256` is the code that runs, zero when nothing runs: they differ after `upgrade --no-restart` until the restart. `canWake` and `lowBalance` (trailing additive fields) report whether a target is online or funded above `serviceComputeReserve()` for its wake/start upfront fee without waking it (`canWake = true`, `lowBalance = false` for live flat targets). `tier` is the tier that runs, or the policy when nothing runs. A flat file resolves only while a LAUNCHed instance of it runs, and then with no keys, so RESOLVE and the by-name verbs do not show that a path exists.
- Names in Lua: `cc:call(target, raw [, memo])` of `ces.compute_client` takes a pid or a target, and `cc:resolve(target)` is RESOLVE. The micro tier has no UDP port, so it has no `ces.compute_client`. `ces.key_of(name)` gives the key of a key_name, and `ces.keyname(key)` the name, on both tiers (host calls `kApiMethodKeyOf` and `kApiMethodKeyName`). Tests: `ComputeServiceTests/AProgramCallsAServiceByItsName`, `AProgramFindsTheKeyOfAName`.
- Wake policy (`ServiceWakePolicy`): `wake_on_call` (the default) or `manual`. Every other value is `BAD_INPUT`. A hibernated `wake_on_call` service starts on CALL_BY_NAME or ATTACH_BY_NAME (60 s of slot fee upfront) and hibernates after `idle_sleep_s` (default 600) with no activity, with an optional Lua `on_sleep()`. A `manual` service runs from SERVICE_START to SERVICE_STOP, also over a restart of the server: after `launchExtensions`, `ComputeHandler::restartManualServices` starts the ones that ran, one after the other, and each one pays its 15 minutes again. The sidecar has `service_started` for that (`FileHandler::setServiceStarted`): true from a good start on, and false when the owner stops or kills the service, when its wallet cannot pay, and when the program ends by itself. A service that lost its worker process keeps it. Tests: `ComputeServiceTests/AManualServiceRunsAgainAfterARestartOfTheServer`, `AStopReachesAServiceThatWaitsForItsStart`. Lua has `ces.self()` (path, code_path, is_service) and `ces.kv` (the service's own store).
- `ces.kv:stat(key)` gives `{exists, size, balance, ttl_s, owner}` with no value bytes, and no charge while the store is open (`{exists = false}` for a missing key, `nil, code` for an error; exec-only verb `kVerbKvStat`). `ces.kv:deposit(key, raw)` is KV_DEPOSIT from the program's wallet: it pays the write fee of the value, as a put does, and the value stays. A service pays it only from the credits above `serviceComputeReserve()`, all or nothing (`execKvDeposit`). Both runtimes build the handle of `ces.store` and `ces.kv` in one function, `push_store_handle`. Tests: `ComputeServiceTests/KvStatAndDepositKeepAKeyAlive`.
- Money: the compute fees and the shell rent come from the service wallet, never from the owner's account. A compute debit leaves 24 hours of shell rent at the base price and one daily account fee in the wallet (`FileHandler::serviceComputeReserve`). A fee that is already due (the bill of the supervisor, the bill of a stop, an outbound network bill) uses `FileHandler::debitBalance` with `collectPartial`: when the wallet cannot pay it above that reserve, the debit takes only the credits above it. Then the Activation ends, and the service stays with its KV state. The bill for a channel that the service opened with its own key to this server or to a program here (`_l2DebitNetworkBill`) leaves the reserve too, also after the end of the Activation (`FileHandler::reserveOf`), and a bill that is short closes the channel. A purchase (the upfront fee of a start or a wake, the budget of `ces.gossip.send`) is all or nothing: a wallet that cannot pay it above the reserve loses no credits. A start or a wake then gets `COMPUTE_FUND_TOO_LOW`. A DEPOSIT, which rolls no rent, starts the service again. With no deposit, the shell rent uses the reserve and then removes the service, at the next touch (RESOLVE is one) or at GC. Tests: `ComputeServiceTests/AnExhaustedServiceStaysUntilItsShellRentIsDue`, `AServiceDebitLeavesTheReserve`, `ANetworkBillLeavesTheReserve`, `AServicePurchaseTakesAllOrNothing`, `AGossipBudgetThatAServiceCannotPayTakesNothing`, `AStopBillLeavesTheReserve`.
- Tiers (`ServiceTier`): `micro` (the default) runs the service as a Lua isolate in a shared `cesluaworkerd` process: a memory ceiling for each isolate (`compute_micro_mem_max`), a CPU slice for each dispatch (`compute_micro_quantum_ms`; an isolate that runs past it ends, alone), the JIT off, and no UDP ports. An isolate holds at most `kMaxL2CallBytes` (512 KiB, or a quarter of a smaller heap) of paid calls, counted from the arrival of a call to the end of its `on_l2call`, because the memo is on the Lua heap until then. The worker refuses a call over it with `L2_CALL_BUSY`: the caller gets `QUEUE_FULL` and its payment back, and a VM followup reads outcome 3. `dedicated` is one `cesluajitd` process, as LAUNCH and the `/s/` extensions use.
- Worker pool: `compute_worker_binary` (unset = `cesluaworkerd` next to `ces`; with no worker binary, micro services run dedicated) and `compute_worker_count` (0 = one more worker for each 32 isolates, up to clamp(cores / 2, 2, 8)).
- Pool budgets: `compute_mem_budget` (0 = half of the host RAM) is the cgroup v2 `memory.max` of all compute processes, with `memory.high` at 85%. Above 85% of it, idle `wake_on_call` services hibernate, and the l2mem fee gauge reads it. `compute_cpu_budget_pct` is the cgroup v2 `cpu.max` in percent of all cores (0 = no ceiling). ces makes a child cgroup for the compute processes, so a systemd unit that does not run as root needs `Delegate=yes` and `DelegateSubgroup=main` (systemd 254 or later). Without them ces logs a WARNING and relies on the ceiling of each isolate, the admission limit of each worker, and `oom_score_adj = 500`.
- Clients: `cesh compute service create|resolve|upgrade|policy|start|stop|list|destroy`, `cesh compute call <target>`, `cesh dial <target>`. cesweb serves `/service/<name>[/path]`.
- Tests: `ComputeServiceTests` (`ResolveGivesTheCodeAndTheTierThatRun`), `ComputeScalePhase2Tests` (1,000 live scripts on one node, `ABurstOfLargeCallsGetsBusyAndTheIsolateStays`).

Per-instance ports: each instance gets a CES client on a statically-allocated UDP port from `[computePortBase, computePortBase + computePortCount - 1]` (TOML `compute_port_base` / `compute_port_count`; flags `--computeportbase` / `--computeportcount`), leased RAII and released on instance death. A fixed source port is what makes P2P work behind a firewall. `computePortBase == 0` means no range: instances launch local-only and their `ces.transfer` / remote verbs error permanently with `networking disabled`. Allocation is best-effort: an exhausted range is not a launch failure; the instance gets port 0 (local-only) and stays reachable via the `/ces/lua/1` relay, so `compute_port_count = 0` is valid. Each instance is leased two ports independently and best-effort (outbound CES-client port, and the instance's own inbound `/ces/luarpc/1` host), so it may get both, one, or neither. The Lua program does not own the socket; the C++ host runs the packet processor and passes the program its reserved port numbers in the bootstrap frame.

cesluajitd: one sandboxed LuaJIT VM per process, with no `os`/`io`/`debug`/`require`/`loadstring`/`ffi`. The supervisor frames IPC over the UDS and hands the child a bootstrap frame with its identity (owner key + program keypair), its reserved ports, and the source. The Lua API surfaces client messaging, the file store (owner-authority, billed to the source's `file_balance`), `ces.transfer` / `account_read` / `random_bytes`, identity and time helpers, capacity-billed `bucket`s, and the unified `ces.conn` raw byte-stream API.

`[extension]` auto-launches named Lua programs from `/s/` at boot. For each enabled name, `launchExtensions` calls `computeHandlerLaunchInternal("/s/<name>.lua")` (no auth/dedup/upfront fee). The source is operator-deployed, not embedded in the binary: the operator drops `<name>.lua` into `<storeDir>/s/` (startup reconcile stamps its sidecar before launch); a missing source logs a WRN and is skipped. The repeatable flag is the generic `--extension <name>`. Shipped in extensions/: `dice` (fair-coin double-or-nothing whose house bankroll is the file's program account, `ces.program_pubkey()`), `discovery` (cesdk bundle; keeps the host's peer table populated and gossips known servers via paid sample exchange), `hylesolo` (cesdk bundle; the hyle development net, needs a `--hyle` build; see "The Hyle layer"), `peerfunder`, `peerclusterer`, and `coalition` (cesdk bundles; peer-liquidity seeding, clique clustering, coalition formation). All six register `ces.extension_admin` with a mene admin panel (see Web admin dashboard).

## L2 think: `builtin:think` (text or chat request in, text out)

Two verbs, THINK and CHAT. With THINK the signer sends one UTF-8 prompt as a hash-committed body (preamble `[u32 len][32 sha256]`). The reply is a stream (`CesPlexReplyStream` in `cesplex/session.h`): frames `[u32 len][text]`, a `[u32 0]` terminator, then the usual signed response. On OK the response preamble is `[u64 charged][32 sha256(reply)]`, so the server signature covers the full reply. On an error the preamble is empty and the frames before it are a partial reply. The client reads it with `CesPlexChannel::driveStreamVerb`; `CesThinkClient` wraps it.

- The server config sets the model and every limit. The client picks nothing. The backend API is stateless, so a conversation is text. An optional conversation file (`[u16 pathLen][path]` after the hash; `ThinkFile`) keeps it in the store: the server sends the backend the file's content plus the new text, returns only the reply, and after a complete reply appends the text and the reply (exact bytes, no separators). The read and the append are ordinary file verbs through `FileHandler::exec` on the rpcTaskIO thread, with their owner checks and fees: the THINK signer is the caller and pays the caller-side fees (`FileExecReq::payByAccount`); `ces.think` acts as the program's owner and bills the source file, as `ces.file_*` does. As with every APPEND, the write fee and the upfront rent come from the conversation file's own balance, so the file must be funded to grow. A caller who does not own the file, or a file that cannot pay the append, gives the reply and an unchanged file. The OK preamble is `[u64 charged][32 hash][u8 appendError]`: `appendError` is the APPEND's status, `CES_OK` when appended or when no file was given (the caller knows which it asked for), else its error (`NOT_OWNER`, `INSUFFICIENT_BALANCE` when the file's balance cannot pay, `FILE_NOT_FOUND`, `STORE_FULL`, ...). One call at a time per path for the file's owner (else QUEUE_FULL). A caller who does not own the file cannot append, so its call takes no lock. A `/m/` path is private: the THINK signer may use its own (`/m/<its key>/...`): the server reads and appends it in-process (`FileExecReq::ownPrivate`, honored by `readCore`/`statCore` only for the path's key), and nobody reads it over the wire, the owner included; any other signer, and any program (`ces.think`), gets NOT_OWNER whether the file exists or not. The backend's prompt cache bills a repeated long prefix at the cached price.
- The report (`ThinkReport`, for a harness that keeps its prompt inside the model's window): a request may carry `[u8 flags]` after the path, and bit 0 asks for it. The server then sets bit 7 of the `appendError` byte (CES status codes are below 0x80) and goes on with `[u8 usageKnown][u64 promptTokens][u64 cachedTokens][u64 outputTokens][u32 maxInputBytes][u32 maxOutTokens][u32 contextTokens]` inside the signed preamble. An older server stops reading after the path and never sets the bit, and an older client never asks, so every pair works; the client reads the rest of the preamble only when the bit is there (`driveStreamVerb` with a `readVariablePreamble`). The window told to callers is the model API's (`ThinkBackend::contextWindow`: the HTTPS backend asks `GET <base>/models` once and reads `context_window` for `think_model`, a DeepSeek field, not a standard; when the API does not answer it asks again after 10 minutes), lowered by the operator's ceiling `think_context_tokens` (default 0, no ceiling), which also stands in when the API states none (`thinkWindow`). `ThinkSink::report` gets the report just before `finish`. `cesh think -v` prints it on stderr (`tokens prompt P cached C output O`, `limits context X tokens, input B bytes, output M tokens`).
- Billing: each THINK pays `fee_query` with replay dedup, as other signed verbs do. A hold (every prompt byte as one token, plus `think_max_out_tokens`) is burned before the call and listed in `CesServer::accountHolds()` while the call runs. The file store does not delete a file for exhaustion while a hold on its program account covers the shortfall: the rent stays owed, `debitBalance` reports `deferred`, and the compute tick waits. When the call ends, the cost of the reported `usage` is kept and the rest is credited back in the same ledger transaction. For `ces.think`, a source file that is gone by then sends the refund to its owner (`ThinkPayer`). No billable work means no charge. When the caller leaves, the backend still reads the stream to its usage report. A call with no usage report is charged an estimate: each prompt byte as one token, and reply plus reasoning bytes / 3. When the stop of the server cut it, it is free. The reply stream sends a keepalive (`[u32 0xFFFFFFFF]`, `kCesPlexKeepAlive`) when it is quiet for min(20 s, idle / 3), so a long silence from the backend does not drop the channel. A reply is complete only with the stream's `[DONE]`. Fees are raw credit units per 1M tokens (`think_fee_in`, `think_fee_cached_in`, `think_fee_out`).
- CHAT (verb 2) sends a chat request: JSON with `messages` (roles system, user, assistant and tool, with tool calls and `reasoning_content` on assistant messages) and `tools`. `thinkChatCheck` checks it and writes it with only its known fields, and the backend gets that form (`ThinkInput::chat`). The preamble is `[u32 len][32 sha256][u8 flags]`, with no conversation file. The reply is THINK's, and on OK the signed preamble goes on, after the report when it was asked for, with `[u32 len][JSON]`: `thinkChatEndJson`, the tool calls, the reasoning and the finish reason (`ThinkChatEnd`, `ThinkSink::chatEnd`). The SSE parser joins tool call deltas by their index. A server older than CHAT drops the channel at the unknown verb, before it charges anything. `CesThinkClient::chat` is the client.
- `ThinkBackend` is the model interface. `ThinkHttpsBackend` (`--think` build, `CES_THINK`, OpenSSL) streams `POST <think_base_url>/chat/completions` (SSE) with certificate and host name checks. The API key comes from `think_api_key_file`, never from the TOML. ceslib uses Boost.JSON header-only, and `src/ceslib/util/boost_json.cpp` is the one unit that compiles its implementation, so a program that compiles its own copy still links ceslib. With no backend, or with a zero input or output fee, THINK answers DISABLED.
- Each call runs on its own worker thread, up to `think_max_concurrent` (then QUEUE_FULL). `ThinkHandler::stop()` stops and joins the calls in flight. `CesServer::stop` calls it first, so refunds and last replies still go out.
- Clients: `cesh think <words> [--file <path>] [-v]` (or `--in`, or stdin) streams the reply to stdout, and only the reply, so it pipes. stderr gets problems only (a file not updated, a failure, a funding hint); `-v` adds the charge. `cesh think --chat` takes a chat request, checks it first (`thinkChatCheck`, with the reason), and prints one JSON object (`thinkChatReplyJson`: content, tool_calls, finish_reason). `cesh chat` sends its conversation as a chat request through `cesh think --chat`, and the model runs commands with its one tool, `cesh`.
- Lua, host call: `ces.think(prompt [, on_piece [, file]])` returns `reply, charged, append_error`, or `nil, rc, partial`. It is `kApiMethodThink` over the instance IPC; the pieces arrive as `TAG_THINK_PIECE` frames under the call's corr_id, and on_piece runs for each one (from the run loop in a coroutine, inside the wait in the main chunk; it cannot yield). The payer is the file's program account, which the server reads from its instance record. For a flat file that account is the file's balance (the owner's deposit, plus credits anyone sends to `ces.program_pubkey()`). On /s/ it is topped up to `ext_local_budget` at boot and daily, which caps what an extension spends. Needs builtin:think mounted, else DISABLED.
- Lua, client: `ces.think_client(addr [, server_pubkey]):think(prompt [, file])` dials any server's `/ces/think/1` as the program account, with the same returns and no streaming to Lua.
- No path lets a program bill another account: every program spend comes from its own program account.
- Subsidy: `HeatSubsidy` (`util/heat_subsidy.h`, `think_subsidy_budget` / `_tau_secs` / `_floor_bp`) is a global discount on the hold and the charge. Its bp is a price multiplier, as in `feemult.h` (10000 = full price). The heat is the subsidy given recently, decaying as `exp(-t/tau)`; the multiplier is `floor_bp + (10000 - floor_bp) * heat/budget`, and a grant never takes the heat past the budget. Off when the budget or tau is 0 or the floor is 10000. So the subsidy over any window T is at most `budget + T * budget / tau`. The heat is saved in `<data_dir>/think_subsidy.state`; with no state file the service starts at rest. `HeatSubsidyTests` and `ThinkSubsidyTests`.
- Tests: `ThinkHelperTests`, `ThinkTests` and related suites (`test_think.cpp`), `ThinkFileTests` (`test_think_file.cpp`), and `ThinkLuaTests` (`test_think_lua.cpp`, real cesluajitd) use a scripted backend, with no network. `local/think/smoke.sh KEYFILE "prompt"` is the gitignored live check.

## L2 lua: `builtin:lua` (channel routing)

A user binds `/ces/lua/1` and sends one ATTACH naming a `pid` (a running instance, discovered via compute STAT/INSTANCES, not a source path). If that instance has its accept gate open (`ces.conn.set_listener` called), the handler allocates a `conn_id`, sends TAG_CONN_OPENED to the child carrying the ATTACHing user's authenticated pubkey, and the RudpStream becomes a raw byte pipe: user-to-program wraps as TAG_CONN_DATA_IN; `conn:write` from Lua routes back as TAG_CONN_DATA_OUT. Either side closing tears down both directions; instance death tears down all routes. Gate closed returns `NOT_LISTENING`; instance missing returns `COMPUTE_INSTANCE_NOT_FOUND`.

`cesh dial <pid>` is the user-side primitive (stdin/channel/stdout, half-close on EOF). It exits with 0 when the program closes the channel or ends by itself (`ces.exit()`, or the end of the main chunk). At each other end it exits with 1 and says so on stderr: an error, a kill or a missing bill ended the program, the payer has no credits, the server is gone, or nothing comes for 60 s after the end of stdin. The server and the program host end such a channel with `Rudp::CloseReason::ABORTED` (`HS_RESET` on the wire), so the stream of the other side gives `operation_aborted` and not eof. Tests: `CeshDialE2E/ALostDialIsNoCleanEnd`, `AFailedProgramIsNoCleanEnd`.

## L2 luarpc: `/ces/luarpc/1` (per-instance byte stream)

Not a CES-core builtin. Each compute instance hosts its own CesPlex on its second leased port via `CesPlexEndpoint` (`cesplex/endpoint.h`), serving `/ces/luarpc/1`. Same semantics as `builtin:lua`: after the signed bind the channel collapses into a raw, opaque byte pipe (no host framing or buffering; any grammar lives in Lua). The difference from `/ces/lua/1` is topology, not framing: `/ces/lua/1` is server-relayed into the instance (always reachable, even a port-0 instance); `/ces/luarpc/1` is dialed directly at the instance's own firewall-punchable port (no relay), but only if the instance got an rpc port. It is also the program-to-program path.

One `ces.conn` API serves both transports. A program does not distinguish relay from direct. listen via `ces.conn.set_listener{on_open,on_data,on_close}` (one call arms the relay accept gate and lazy-opens the direct endpoint; nil closes both). dial out (direct only) via `ces.conn.connect(addr, server_pubkey)`. run via `ces.conn.run()` (= `ces.run()`), the one loop that pumps both. A conn is `{id, source, pubkey, write(bytes), close()}`: `conn.id` is a host-owned uid unique across both transports (safe as a program key); `conn.source` is `0` (relay) or `1` (direct) for origin info only, never routing or identity. Tested in `tests/test_luarpc.cpp` (program-to-program echo plus file/compute clients; needs real Lua) and `tests/test_lua_conn.cpp` (relay).

## L2 async: cesluajitd concurrency model

One Lua thread, cooperative coroutine scheduler in the C++ host (`src/cesluajitd/main.cpp`); no preemption, no parallelism. Blocking-looking host calls (`ces.ping`, `ces.transfer`, `account_read`, file/compute client verbs, `ces.conn.connect`) yield the coroutine when called from one and block inline when called from the host thread, with the same value-return signature either way (`local x = ces.ping(...)`; the next line runs only once `x` is ready). No callbacks, no function coloring.

Coroutine contexts (calls yield; the VM keeps serving others): `ces.spawn(fn)`; conn handlers `on_open`/`on_data`/`on_close` (one live coroutine per conn, later frames queue while it is parked); `ces.every(ms, fn)` ticks (dispatched per fire as a coroutine, skip-if-busy). Host-thread contexts (calls block inline, cannot yield): the program main chunk and `ces.extension_admin` callbacks.

`ces.sleep(ms)` (coroutine only) parks for `ms`; `ces.sleep(0)` is the voluntary yield (return to the run loop, service pending inbound, resume).

`ces.on_error(fn)` sets the error handler. Errors in tasks and in the main chunk go to `fn(message)` in a new task, and the program goes on. With no handler the program ends (`uncaught:` in the log of a /s/ program), and an error in the handler, a compile error or out of memory end it too. Tests: `CeshDialE2E/AHandlerKeepsAProgram`.

`ces.load(path)` runs `/s/loadables/<path>` once per program and returns its value. The child sends `kApiMethodLoad` and blocks for the reply, also in a task. The supervisor checks the path (`l2/loadable.h`) and reads at most `kLoadableMaxBytes` from disk. Tests: `LoadableTests`, `LoadableE2E`, `Vs1E2E`.

`ces.exit()` ends the instance at once, from any context, and does not return. A `pcall` cannot catch it. The process ends its direct connections as `conn:close()` does (`luarpc_end_conns`, at most 3 s), sends the channel usage that it has queued (`flush_net_usage`), gives back the calls that it did not start, and calls `_exit(0)` when the server closes the socket. The server sees the IPC socket close and removes the instance. Files and balances do not change. Without it, `ces.run()` returns only when the IPC socket dies, so a program stops only when its balance is gone or its owner kills it. Tests: `ComputeLuaTests/Exit_*`.

`ces.chan()` is a CSP message channel. `ch:send(v)` enqueues any Lua value, never blocks, returns `false` on a closed channel; `ch:recv([timeout_ms])` returns the next value or `nil,"timeout"` / `nil,"closed"` (default 10000 ms); `ch:close()` wakes parked receivers and drops later sends. It carries whole values, not bytes. Tests: `ChanTests` / `AsyncTests` / `AsyncConnTests` in `tests/test_async.cpp`.

Invariant: every wait has an external backstop (a network `timeout_ms`, the host reply, or process death). No primitive waits on a program-internal event that may never arrive; `recv`'s default timeout keeps channels inside that rule.

A paid call (`cc:call`, the CALL verb) has no time limit. It ends with the answer, the end of the program, or the connection, and `cc:close()` hangs up on it, also while it waits. The server settles a call when its connection ends (`CesPlexHost::cesplexChannelClosed`, `ComputeHandler::callerGone`), and all calls when it stops (`CesServer::endL2Calls`). A `CesPlexClient` that ends sends its queued datagrams before it closes its socket (`flushSends`), so the server gets the HS_CLOSE and does not wait for its idle timeout. A call that its program has not started is refunded. One that its program started pays the program, which goes on with it. When the file of that program is gone, its owner gets the payment. The program asks the server to start a call (`TAG_L2_CALL_RESULT`) and waits for `TAG_L2_CALL_GO`, so it never runs a call that was refunded. A client that waits sends `CES_PLEX_VERB_NOP` so that its channel does not look idle. A call of a VM run has no connection, and keeps its 30 s deadline.

## The Hyle layer (`ces.hyle`, `--hyle`)

An application-system built ON CES, not part of it: CES is the low-level service (carrier, identity, metering), hyle is a BFT chain riding it, and the K,V service rides hyle. Built only with `--hyle` (`--hyle-src <path>` to build against a local hyle checkout); `hyle_services` is statically linked into `cesluajitd`, so `ces.hyle` drives a `hyle::services::Runtime` directly, no IPC. Extension-only (`/s/`). Without `--hyle` the binding is absent and hylesolo says so.

`ces.hyle.*` is the CHAIN INTERFACE and says nothing about how many nodes are behind it: `submit(bytes)`, `sudo.propose/approve/pending/quorum` (+ `sudo.op.*` inner builders), `vote_add`/`vote_remove`, the reads (`info`, `config`, `account`, `entry`, `tx_result`, `validators`, `self`, and `self_secret` on solo only: on net it would be the server key), and `op.*` builders that sign as the node key. `ces.hyle.solo.*` is one implementation's LIFECYCLE (`start`/`tick`/`stop`): a single-validator, transportless chain driven one block per tick. `ces.hyle.net.*` (`start`/`tick`/`stop`) is the second one: several servers over the peer mesh, driven by `extensions/hylenet.lua`. It leaves the interface alone, so a program written against `ces.hyle.*` moves to a real chain unchanged. The node key of a solo chain is the program key, and the node key of `hylenet` is the SERVER key.

**The chain IS the K,V service.** A hyle `entry` is a mapping with an owner and a rent balance, so publish / update / give / delete / fund are `EntryOp{Put,Give,Del}` plus a transfer to `'e'+name`. Rent drains the entry per second of footprint; `Rip` is the permissionless cull (unsigned by construction: anyone reaps a starved entry and takes `rip_bounty`). CES does not invent any of it and does not parse it.

**Carrier principle.** `submit` takes opaque bytes. The client encodes and SIGNS its own op offline; the program relays bytes it cannot read and never holds a user's key. Ops the program signs as itself go through the same `submit` via `op.*` — it is just another client of its own service.

**One key, two ledgers.** CES and hyle both derive ed25519 from a 32-byte secret with CryptoPP, so on a solo chain `ces.hyle.self() == ces.program_pubkey()`, and any CES ed25519 identity is already a hyle account at the same 32 bytes. That is the bridge (a payment on one side can authorize a mint on the other with no mapping table) and the constraint: **signers must be ed25519** — a secp256k1 CES key has no hyle identity. Pinned by `HyleSoloTests/ACesIdentityIsAHyleIdentity`.

**Sudo** (hyle app-level, `hyle::services::SudoOp`) runs one act with the act's own guards waived — no signature, sequence, fee, or ownership check. Approval is collected ON CHAIN, EOSIO-msig-style: `Propose` opens a `'g'` cell (a new key prefix no user op can write, keyed by proposer) carrying the act plus the proposer's own vote; `Approve` adds a member vote bound to `sha256(inner)`; the vote that reaches quorum executes the act and erases the cell. A member holds at most one live proposal — that bounds the `'g'` namespace to the validator set, so the cell pays NO rent (unlike `'e'` entries); a stale proposal is overwritten by the proposer's next, or expires past `sudo_ttl_secs` (0 = never). A sudo transfer from the all-zero **mint sentinel** and a sudo entry put with a fund create credit, and `sudo_minted` counts both; every other sudo must find the money it moves. Sudo is NOT in hyle core: core only hands the app the active validator set + quorum via `ApplyContext` (it never decodes the act); the app owns authorization AND effect. The set is `validators_for(h)` — the `+2`-scheduled consensus set that committed the block, NOT the immediate governance membership `gov_.members()` — so sudo authority equals consensus authority even mid-membership-change; votes are recounted against the current set at execution, and a validator that leaves the set has its `'g'` cell reclaimed via the generic `StateMachine::on_validators_removed` hook (bound: one cell per current validator, zero orphans). A one-validator chain is its own quorum so `Propose` executes at once; the same path waits for `Approve`s on a bigger set; an identical re-`Propose` keeps its accumulated votes. Tests: `SudoTests` (hyle), incl. 4-member accumulation, recount-against-current-set, departed-proposer cell reclaim, re-propose-keeps-votes, non-member rejection, hash-committed votes, and TTL expiry.

`extensions/hylesolo.lua` is the reference implementor: the development net. It hosts the chain, autostarts it, and serves a line protocol over `ces.conn` (`info`/`config`/`self`/`height`/`account`/`entry`/`txr`/`submit`/`nodekey`) reachable via `cesh dial <pid>` or any program. A paid compute call sells hyle from the validator's balance to the caller's key. Genesis invariant the chain enforces: with `rent_rate > 0`, `rip_bounty <= min(fee_transfer, fee_entry)` (else the cull is an inflation pump). Tests: `HyleSoloTests` (`tests/test_hyle.cpp`) — a real server, a real cesluajitd, a real chain, and a client that signs its own ops; `cestests` links `hyle_services` under `CES_HYLE`.

Client: `cesh hyle` (`src/cesh/cesh_hyle.inc`, `--hyle` build only) drives a chain-hosting instance over the `builtin:lua` line protocol, reusing the `cesh dial` bind+ATTACH (`DialLineSession` in `dial.cpp`). `hyle list` enumerates instances; every other verb names one by pid (`cesh hyle <pid> <verb>`), never guessing. Verbs: reads `info`/`config`/`self`/`height`/`nodekey`/`account`/`entry`/`txr` relay through; `get` emits an entry's value as raw bytes (`--out` file, else stdout, binary-safe); `put`/`del`/`give`/`transfer` build + sign an op with `hyle_services` and `submit` it; `rip` removes a starved entry; `mint`, `seize`, `propose` and `approve` are the sudo acts of a validator; `submit` relays pre-signed op bytes (the carrier escape hatch). Value bytes come from `--in text:|hex:|file:` (shared with `cesh file put`). Only `cesh` links `hyle_services`; the CES client engine (`ceslib`) stays hyle-free. The votes for validators are no cesh verb: the owner of a `hylenet` server sends `vote_add` / `vote_remove` over `cesh dial`.

## Payment accounts

Created via `CES_CREATE_PAYMENT`. Cost = `feeTx + (2 + days) * feeAccount`; the creator does not pay the amount. New account: `balance = -amount`, `nonce = 1 + days` (expiry countdown). Daily maintenance decrements the nonce; the account is deleted at nonce <= 1. `settlePayment`: an incoming transfer must match the exact `|balance|`; on match, balance is set to amount and nonce cleared. A mined solution for the key also ends the bill: the account opens with the mined credits less one `feeAccount`, as a new one does, because anybody can open a bill on a key that has no account. Each credit that is no transfer ends it too, and the account opens with the full amount (`ActiveAccount::credit`): a cross-transfer to a peer, the toll of a gossip, a deposit into a file, a refund. The peer miner reads a bill on the key of its server as a reserve of 0, so it mines there.

## Daily maintenance

09:00 UTC daily:
- Payment accounts (balance < 0): decrement nonce; delete if nonce <= 1.
- Regular accounts (balance >= 0): deduct `feeAccount`; delete if balance <= fee.
- Assets: decrement balance by 1; delete if balance <= 1.
- KeyNames: charge each name's key account the derived key_name rent (`feeAccount` x 2); reclaim the cell if the account is gone or cannot pay. A reclaim rebuilds the reverse index.

Logs a per-pass summary and triggers an auto-snapshot. Flat files pay no rent here, because their rent is lazy (every non-DEPOSIT op rolls it forward). This pass only removes the flat files and services that cannot pay it. KV cells (of kv files and of services) pay on this pass: `sweepKvRent` charges each cell its per-byte rent and erases zero-balance keys (between two passes a put on a key and an erase charge the rent of its old value: the balance of the key pays first, then the caller; no other kv verb rolls rent). The same pass removes a kv file that is empty and had no activity for a day. Compute instances are billed on the supervisor tick, not maintenance.

## Inter-server settlement

Each server is a sovereign ledger; no global state, no shared chain. The network is a mesh of sovereign ledgers connected by bilateral correspondent banking: each peer-pair maintains two reciprocal accounts.

- Vostro: an account on our server, keyed by the peer's pubkey; what we owe the peer.
- Reserve: our account on the peer's server; what the peer owes us.

Cross-transfer flow: debit origin, credit vostro, return CES_OK immediately, then async `openTransfer` to the peer via `CesClientAsync`; the peer debits reserve and credits dest. No round-trip required. The peer is the reachable entry of the peer table with that address, and one of the operator goes first (`findSettlementPeer`). An entry is reachable only when the server at its address shows the key of the entry, so a false claim of an address gets no credits. A reserve below the amount and `crossPeerCost` refuses the cross-transfer with `CES_ERROR_QUEUE_FULL` before the debit (`reserveCovers`). The value is the last reading of the peer miner, moved by the settlements since then (`moveReserve`). The sender also pays what the peer can take from the reserve for the settlement: one more `feeTx` and three days of `feeAccount`, at the full price (`crossPeerCost`, in the VM `feePeerCost`). Without it, anybody empties the reserve with many transfers of 1 unit to new keys.

`CesClientAsync` runs multiple channels per peer (each with its own MINX ticket chain); a per-channel state machine drives handshake to request to idle; a sweep timer retries timeouts and gives an op up at its deadline (settlement after the nonceless dedup window, gossip after a short window). Backpressure exposes a `load()` percentage and a hard cap. All settlement uses `CES_NONCELESS`. `cesnetbot` verifies the invariant: across all servers, sum of balances plus vostro/reserve equals total minted.

## CES_GOSSIP (`protocol.h`, `server.cpp`)

A conserved, capped multicast value-disperser on the main UDP port (`CES_GOSSIP` opcode); gossip is one rider, the message is just a payload. Each hop forwards to a random `gossipFanoutDegree` subset (default 6; `0` = every funded peer) of its funded corridors, so the budget divides by a constant degree per hop. Only an outbound or a verified peer is a corridor, as for the peer links: anybody makes the other entries with a proof of work, and chooses their key and address. Re-signed each hop: `originId` is the immediate sender, `msgId` carries unchanged for dedup, `dest` all-zero means broadcast else a targeted route. `authorId` carries unchanged too, but no signature covers it, and nothing uses it. `budget` is the value that flows (raw units). Cycles die via a bounded `BucketCache<HashPrefix, GossipCharge> gossipSeen_`. `handleGossip` runs on `logicStrand_`.

Per-hop economics: a receiver Y of a gossip from sender X with budget b collects `min(b, X-on-Y)` (the budget capped by the sender's reserve held here), skims `feeTx`, fans the remainder across the chosen subset (each peer capped by our cached reserve there and by `maxPeerReserveDisturbance`), and charges only `skim + fanned` from X-on-Y, acking the amount so X mirrors it into Y-on-X. Each leg is a conserved pair, so total credit is conserved. A failed hop fires `paid = 0` (no credit mirrored), so it burns rather than mints. `splitCapped` is a pure, separately-tested function (conservation, caps, maximality).

Sink: when a server hosts the `dest` pubkey it uniquely hosts (a running compute program/extension registered at LAUNCH via `registerSinkTarget`, or itself), it is the sink and ends the flood. It does leg 2 only: drain `min(budget, sender-reserve-here)`, skim `feeTx`, credit the remainder into `dest`'s account here, and reply `paid = skim` so the sender mirrors only the skim. The delivered remainder reaches `dest` with no leg 1 (a leg-1 credit on it would mint). Terminal, no fan-out. Deduped by msgId, so a retransmit re-acks without re-charging. `dest == self` burns the delivered amount into the bottomless self-account.

Producer: `CesClient::gossip(msg, budget, dest)` and `cesh gossip <msg> <budget> [dest]` (no dest = broadcast). `handleGossip` is sender-agnostic, so a client-originated gossip collects from the client's account on its home server.

Consumer (L2 Lua): L1 never interprets the message. On a gossip (received or self-originated) the server calls `deliverGossipLocal`, hops onto `rpcTaskIO_`, and fans a `TAG_GOSSIP_IN` frame to every local compute instance. The child calls the program's global `on_gossip(msg, {sender, msgid, dest})` as a coroutine if defined. `sender` is the last hop, not the writer. A program gets no author, and one that must know the writer checks a signature in the message (`cesh man gossip`). Outbound from a program: `ces.gossip.send(msg, budget [, dest])` (msg <= 1024 B). The program's source `file_balance` is debited the full budget up front. The fee of a transfer comes out of it, as for a client, and what did not fan out comes back (`budget - fee - fanned`). A budget of 0 sends nothing. A program in `/s/` pays nothing. Tests: `test_gossip.cpp` (economics and conservation), `test_luarpc.cpp` (real-Lua delivery and sink credit), `ComputeServiceTests/AGossipNamesItsSenderAndNoAuthor` (both runtimes), `L2ComputeTests/TheGossipExampleOfTheManualTakesOnlyTheShop`.

## SYS_RPC

Requires `rpc_port != 0` (default 0 = disabled, returns `CES_ERROR_DISABLED`). A second MINX instance (`rpcMinx_`) is wired to RUDP via the `stdext` dispatcher.

Three-stage flow: `queueRpc` (logicStrand) reads the request from a ramfile and queues it; `executeRpc` (rpcTaskIO) opens an RUDP channel, binds it on `/ces/rpc/1` with the server key, sends, waits 30s (`rpcSessions_` lives only here); `completeRpc` (logicStrand) writes the response into the same file chain and schedules a follow-up VM run.

The request and the response are `[u32 BE length][body]` on the bound channel. They have no signature, no time and no key of their own. So the target sees the server as the sender of each program's call. The follow-up VM run receives the status and the response file-head key.

The follow-up run has the kind `INVOKE_RPC_RETURN`, which only the server gives. A program tells the end of its call from a scheduled run by it, because who schedules a run chooses its input. The program also compares the file-head key with its own file, one that the caller cannot write, because anybody can make a call with a file that they can write and this program as the follow-up. Tests: `SysRpcTests/AFollowupKnowsTheEndOfItsCall`.

Backpressure: `rpcMaxPending` / `rpcMaxRequestBytes` / `rpcMaxResponseBytes` / `rpcResponseTimeoutMs`. RUDP-level pacing via `rpcRudpBytesPerSecond` / `rpcRudpBurstBytes`.

## Persistence (logkv)

Two stores: `accountStore_`, `assetStore_` (`Store<unordered_flat_map, K, V>`). Both accessed only on `logicStrand_`; no internal locking.

Serialization modes are thread-local, set before each `store.update()`: a `Full` mode (creation/snapshot) plus narrower modes for hot paths (balance+nonce, transfer, content, meta, balance-only) and `None` for deletion. `updateAssetFast` skips the WAL; content survives via snapshot only.

Snapshots: the log grows until `max_log_size_gb`, then `forkSave` (`fork(2)`, child writes `.snapshot` while the parent serves). Graceful shutdown, cesco snapshot, and daily maintenance also fire one. Recovery loads the newest `.snapshot` and replays the WAL suffix. 30s debounce, but not for the daily maintenance: its pass writes no events, so only its snapshot has it.

## Concurrency model

Five thread groups:
1. netIO (1): UDP send/receive.
2. taskIO (N, configurable): MINX dispatch plus `logicStrand_` for all ledger mutations.
3. verifyPoW (1): RandomX verification.
4. settlementIO (1): CesClientAsync async I/O.
5. rpcTaskIO (1): rpc-port Minx + CesPlex sessions + handler `serve` + ChannelMeter tick + compute supervisor tick.

`logicStrand_` is the lock. No ledger mutexes. Cross-handler primitives (e.g. `fileHandlerExec`) hop onto `logicStrand_` internally as needed. A blocking hop uses `logicSync` (or `runSync` for another executor, `util/sync_call.h`): it returns the task's result, or throws the exception the task threw, so a throw never leaves the caller waiting for ever (on rpcTaskIO that stops every CesPlex verb). Do not hand-roll a promise that only the success path sets; `LogicSyncTests` covers it. Replies are retransmitted on a timer to paper over UDP loss.

## Configuration

CLI flags override TOML, which overrides compiled defaults. `ces --config` dumps the default template. `ces --genkeypair` prints a new keypair.

A setting lives in these places, and they must agree: its `DEFAULT_*` constant in `server.h` (the one source of a non-zero default), the `CesConfig` field, the CLI option, the TOML key in the loader (`applyIfDefault` in `src/ces/main.cpp`), the template of `dumpDefaultConfig`, and the live export (`CesServer::_exportConfig`). Keep the setting itself in `CesConfig`, and derive a boot-time value in the server (as `pow_delay` and `nonceless_delay` do). The loader prints a warning for each top-level key, and each key of `[rpc_rudp]`, that it does not read. `CesConfigE2E` checks that the template, `config_ces_pubcom_org.toml` and a live export have no such key, and the cesnetbot test checks the configs that `tools/cesnet.mjs` writes.

All numeric fees are raw uint64 credit values (no decimals; PRICE_UNIT is display-only; `-1` means use the compiled default). Compiled defaults cover account/asset rent, per-tx, per-query, and a VM-gas multiplier.

Load-based fee discount (feemult): every named per-op fee (`feeTx`, `feeQuery`, VM gas, account/asset rent, compute slot/cpu/rss, bucket, net metering) is scaled by a per-FeeKind basis-points multiplier (0..10000) before it is charged. `feeDiscountEnabled` (compiled default true) drives each multiplier from a live load gauge measured against a lifetime throughput watermark: an idle server discounts toward 0 (an op can cost 0 when its gauge reads idle), ramping to full fee as sustained load approaches the busiest the host has seen. A gauge that is undefined (a required cap is 0, e.g. `maxAcc`/`maxAsset`/`netPeakBps`) snaps to full price, never 0. Disabled means all multipliers pinned at 10000 (full price). The anti-spam barrier is separate (MINX PoW tickets), so 0-fee at idle is not a spam hole.

Feature master-switches (full template via `ces --config`): `rpc_port` (0 disables CesPlex and SYS_RPC), `web_port` (0 disables the dashboard; loopback-only, no auth), `file_store_max_bytes` (0 disables the file feature), `compute_max_instances` (0 disables compute, needs file), `compute_port_base`/`_count` (per-instance UDP range), the worker pool and its budgets (`compute_worker_binary`, `compute_worker_count`, `compute_micro_mem_max`, `compute_micro_quantum_ms`, `compute_mem_budget`, `compute_cpu_budget_pct`), `admin_socket` (cesco UDS), `min_difficulty`/`no_pow_engine`/`cache_only_pow` (PoW), plus the `[[peers]]`, `[cesplex_mounts]`, and `[extension]` tables.

## Cesco admin console

Embedded in the server; enabled via `admin_socket`. UDS REPL: `rlwrap socat - UNIX-CONNECT:./admin.sock`.

Commands: `snapshot`, `credit <amt> <pubkey>`, `debit <amt> <pubkey>` (clamped), `netbill` (per-channel snapshot), `help`/`h`, `quit`/`q`/`exit`/Ctrl-C. Same machinery as offline `ces credit`/`ces debit` but with no shutdown required.

## Web admin dashboard (`webadmin.h`/`webadmin.cpp`)

The in-server operator dashboard (class `WebAdmin`), distinct from `cesweb` (the separate Node L2-file gateway). Localhost HTTP admin UI, enabled via `web_port` (0 = disabled). No authentication: binds loopback only (`web_bind`, default `127.0.0.1`); reach it over an SSH tunnel. A 0-or-1-client Boost.Asio HTTP/1.1 server on its own io_context/thread, serving the single-page UI as one embedded string.

- Overview: identity, live stat cards, load gauges, feature flags.
- Peers: add/remove/list peers plus runtime peer target. Shows both directions (outbound us-to-them, inbound their PoW to us).
- Inspect: server-info a remote by address (free handshake to pubkey/min-difficulty/reachability, optional paid KV info); Mine to bootstrap a reserve; Add as outbound peer.
- Wallet (transfer, credit/burn, snapshot), Lookup (account/asset/file), Billing (ChannelMeter), Fees (base-fee editors plus live multipliers), File / Compute (L2 monitoring plus fee/cap editors; Compute shows the worker count, the pool RAM against its budget, the cgroup v2 state, the tier of each instance, and at most 200 instance rows), Logs (live tail), Config (knobs, live fee multipliers, hello-banner editor).

GET endpoints emit hand-rolled JSON; POST actions take form-urlencoded bodies. Ledger reads hop onto `logicStrand_` via a `std::future`; remote inspect/mine run on worker threads joined at `stop()`, never the io thread. The live log tail is a bounded in-memory `LogRing` fed by a Boost.Log sink. Tests: `tests/test_webadmin.cpp` (suite `WebAdminTests`) drives every endpoint over raw TCP against an in-process server.

WebSocket push lane (`GET /ws`, RFC 6455 in-tree, accept key via CryptoPP SHA1): the dashboard's live data rides one socket instead of polling. Frames: browser sends `{type:hello|bye,ext}` (subscribe to an extension panel) and `{type:"event",ext,event}` (widget event; the server extracts the event value with a string-aware balanced scan and the child's full JSON parser validates it); server pushes `{type:"panel",ext,frame}`, `{type:"status",data}` every 1s while any client is connected, `{type:"logs",data}` deltas after a `{type:"logs-on",since}` subscription (Logs tab active, unpaused) and only when new lines exist, and `{type:"view",view,data}` for the peers/billing/compute tab tables after a `{type:"view-on",view}` subscription — built only while someone watches the tab, hash-gated so identical tables are never re-sent. The browser subscribes exactly its visible tab (`wsViewSync`/`wsLogsSync` on tab switch); the HTTP loaders remain as the socket-down fallback. Extension side: a registered panel installs mene's `__mene_host_push` bridge (dispatches auto-push; `panel:push()` for immediacy) and, while watched (`TAG_EXT_UI_WATCH`, re-asserted every 2s so a relaunched child re-arms), the child renders every 500ms and pushes over `TAG_EXT_UI_PUSH` ONLY when the frame's hash changed — so wire traffic is change-driven end to end. Relay: compute_handler -> `CesServer::notifyExtPanelPush` -> `WebAdmin::panelPush` (weak_ptr session registry on the web io thread). The browser is WS-first with auto-reconnect; the HTTP pollers (500ms panel, 2s heartbeat) remain solely as the fallback while the socket is down. Watch counts gate the child tick: nobody watching = zero render work. Tested in `ExtPanelTests/WebSocketPanelPush` (handshake, hello, spontaneous change push, event over socket, status heartbeat).

Extension admin panels (mene): an extension may pass `panel = mene.app{model, view, update}` to `ces.extension_admin{}` (caps bit 0x10). `mene` is the declarative UI library (github.com/fcecin/mene), fetched by CMake at a pinned commit (bump the mene GIT_TAG in CMakeLists.txt to update; local checkout via -DFETCHCONTENT_SOURCE_DIR_MENE) and consumed as its `mene::assets` link target (`<mene/assets.h>`, dependency-free): `::mene::luaModules()` is the Lua declaration library, installed as the global `mene` in every program VM by `install_mene_lib` (api_mene.inc; the header is included at file scope by main.cpp since the .inc lives inside namespace cesluajitd), and `::mene::rendererJs()` / `rendererCssScoped(".menehost")` are the browser renderer, served by webadmin at `/mene.js` + `/mene.css`. The panel rides the existing blocking extension IPC as two request kinds: `EXT_REQ_PANEL_RENDER` returns the current `{"type":"render","tree":...}` frame and `EXT_REQ_PANEL_EVENT` dispatches a browser event (`{"on":...,"value":...}`) through the app's `update` then re-renders; a Lua error inside view/update travels as a `{"type":"toast",...}` frame, never a transport failure. Server side: `extensionPanel`/`extensionPanelEvent` (extension_manager) behind `GET /api/extension_panel` and `POST /api/extension_panel_event`. The Extensions tab mounts the frame with `Mene.mountPanel` (in-place reconciliation; focus/scroll survive), polls it on the 500ms expanded-row cadence, and paints event responses immediately; when the panel cap is present it supersedes the flat status table and command buttons. Config editing is panel-native too: `ces.extension_admin.save_config(text)` (one-way `TAG_EXT_SAVE_CONFIG`, path derived from the instance's own source so an extension can only write its own conf, no on_config echo) lets a panel config `form` apply live and persist `/s/<name>.conf` in one update. The panel supersedes the whole legacy lane in the UI — status table, command buttons, and the raw-textarea Config editor (rendered only for panel-less extensions); the `/api/extension_config*` endpoints stay for scripts. Both mene halves ship in one server binary, so the Lua encoder and JS renderer cannot skew. All six shipped extensions register panels, guarded with `if mene then` so bundles still run on mene-less hosts. Tests: `tests/test_ext_panel.cpp` (suite `ExtPanelTests`).

Hello banner: `<data_dir>/hello.txt` is a UTF-8 string capped at 160 bytes (trimmed on a codepoint boundary), seeded at boot and served in `CES_QUERY_SERVER_INFO` as the `hello` field. The dashboard's Config tab is the only other writer.

## `ces credit` / `ces debit` / `ces snapshot`

Offline ledger ops (no networking). Load stores, mutate, `_save()`, exit. Used by `cesnet` to pre-fund accounts. `ces snapshot` compacts the event log into a fresh `.snapshot`.

## Client tools

cesh: CLI client. Subcommands: `keys`, `query`/`squery`, `transfer`/`payment`/`cross`, `server-info`/`ping`, `builtin-info <name>` (one builtin's prices), `peer-info <id> <server>` (unsigned peer-table slot read), `mine [-t N]` (clamped to `hardware_concurrency`), `asset` (create/update/meta/fast/fund/buy/give/query/squery/run/deploy-bundle), `ramfile` (L1; put/touch/get/info/scan/read/write/append/resize/rehash/fund; `--in text:|hex:|file:`), `file` (L2 disk; put/get/stat/rm/deposit/withdraw/set-price), `compute` (L2; launch/kill/ps/stat/instances/call, and `service` create/resolve/upgrade/policy/start/stop/list/destroy), `dial <pid|target>` (bidirectional bytes over /ces/lua/1; a service target wakes a hibernated service; stdin EOF half-closes; SIGINT/SIGTERM to 130/143; `-v` prints ATTACH-ok), `keyname` (register/clear/sresolve signed, query/resolve unsigned), `gossip`, `autoexec install`, `man`, `chat`, `rpc` (JSON requests on stdin, for a program), `bootstrap`.

cesh is the `ceshcore` library plus a one-line `main` (`src/cesh/cesh_main.cpp`). `ceshRun(argc, argv)` is one cesh command, and `ceshCapture(args, input)` (`cesh_run.h`) runs one in-process with the standard streams captured and put back. The tests link `ceshcore`.

`cesh man` is the manual built into cesh. The pages are markdown files in `src/cesh/docs/` (front matter `title`, `summary`, `order`; a folder is a section with an `index.md`). `src/cesh/man/embed_docs.cmake` compiles them into the binary at build time. `src/cesh/man/` has the tree, lookup, links, search, markdown to HTML, the HTTP server, and the command line (`command.cpp`). `cesh man` lists the pages, `cesh man <page|command>` prints one (a command gives its help, then the page of the same name), `--search WORD` greps, and `--serve PORT [--bind ADDR]` serves self-contained HTML (no script, inline CSS, a strict CSP). The pages are written first for the model of `cesh chat`: short, exact, with command lines and error meanings. `ManualBuiltinTests` fails on a page with no title or summary, or a broken internal link.

`cesh bootstrap` makes a new terminal ready (`bootstrap_command.cpp`). It keeps the wallet that cesh loads, or makes `~/.cesh/CESH_WALLET` with one key on a yes. It connects to `ces.pubcom.org:53830` (only bootstrap knows that server; a `--server` on the command line picks another), shows the signer's balance, and mines at the server's minimum difficulty with live progress until Ctrl+C. Then it `exec`s `$SHELL` with `CESH_SERVER` set, since a program cannot set its parent shell's environment. With no terminal it prints `export CESH_SERVER=...` instead. cesh has no config file: the server comes from `--server`, `$CESH_SERVER` or the default. The hidden `--solutions N` stops the loop (tests). Tests: `CeshBootstrapTests`.

The L2 commands (`file`, `compute`, `think`, `mail`) use the rpc port that the server announces in the handshake when there is no `--rpc-port` (`CeshAnnouncedRpcPortTests`). `dial` uses it too.

`setSecurePermission` (`util/fileperm.h`) gives a file 0600 and a directory 0700 (a directory with no execute bit cannot be entered; `FilePermTests`).

`cesh chat` talks to builtin:think and runs cesh for the user. Everything is in `src/cesh/chat/`: the engine (`chat.cpp`), the command line (`command.cpp`) and the socket protocol (`socket.cpp`). The model runs a command with its one tool, `cesh` (`toolCallsOf`). Nothing that it writes as text runs, and the user sees the text as it is. The chat runs them through `ceshCapture` with the chat's global options, and the results go into the next prompt. A fixed table (`classify`) decides: reads run at once, other commands wait for y/N (an unknown command too), and a plain `dial` (an interactive stream), `bootstrap`, `rpc`, `man --serve` and `chat` never run. `mine` is an action (one solution, then it ends). `dial <pid> --line <text> [--timeout ms]` is one exchange: cesh sends the line and prints the program's one reply line (`DialLineSession`), so the chat and scripts can talk to a program. `--yolo` runs every action without asking; the refusals still hold, and the user still sees each action. The user sees each command (`→ cesh <command>`) and its output; only a `man` page goes to the model alone. A reply of command lines with no words is the answer to an intent: when each command succeeds (`ok_`), the turn ends with no further model call. Once a reply of the turn has words, the turn is a task of steps: each result goes back to the model until it writes a reply with no commands. A failed command, a refused one, a parse error and a `man` page also go back to the model. A user line that starts with `$` or `cesh ` is the user's own command and runs with no model call (`userCommand`). Command output goes to the user raw (`Hooks::output`, no markdown), through `printable`, so the bytes of a remote program (`compute call`) carry no escape sequence to the terminal. Key commands run, but no private key reaches the transcript (`runKeys`): `keys list` gives public keys only (`publicKeysOf`), `keys gen` and `keys add` save to the wallet file (the chat adds `-w`; keys from `$CESH_WALLET` have no file, so they do not run) and report the public keys, `keys add` reads the key from the user with no echo (a key on the line is refused), and `keys export` / `--secrets` go to the user's screen only. Ctrl+C ends the chat (it restores the default SIGINT; ceslib's handler only sets a flag). The prompt has the rules, the manual index, the user's notes (`~/.cesh/memory.md`, `remember <name>: <text>` / `forget <name>`, each confirmed), the session facts (server, `keys list`) and the transcript (it only grows at its end, so the model's prompt cache serves its start; past 70% of the room, the older turns fold into a summary in one step, see below). Up to 10 model calls per user line. Without `--rpc-port`, the chat reads it from `cesh -q ping`. The think call is cesh's own `think --chat -v` with `--in text:<request>` (`chatRequest`). `cesh chat --listen SOCK [--trace]` serves the same chat on a Unix socket for a program (or an AI) that uses it, and `cesh chat --connect SOCK <message>` sends one message (`say <text>`, `yes`, `no`, `secret <text>`, `quit`) and prints the events until the chat waits again (`show`, `run <kind> <command>`, `result`, `cost`, `prompt`/`reply` with --trace, `ask`, `ask-secret`, `done`); the protocol is in `chat/socket.h`. Tests: `CeshChatTests`, `CeshChatE2ETests` (the binary against a scripted backend), `CeshRunTests`, `ManualTests`, `MarkdownTests`, `ManualHttpTests`.

How the chat keeps the model honest and cheap (`chat.cpp`): `partsOf` reads a command line as cesh does, and a line that cesh can read in another way does not run (`unclear`). The chat's own notes in the transcript start with `[chat]`. Each answer's cost (`think -v`) is shown to the user and kept in the transcript. The history is linear: the prompt only grows at its end, so the model's cache serves all of it but the new part. A `man` page or a scratch `read` goes into the conversation in full and stays; the user sees one line, `→ Read man compute (77 lines)`, not the content, and the model goes on from it (the user's own `man` and `read` show the text) (a reply that only reads does not end the turn). The notes at the top are the ones from the start of the chat (or the last fold); a `remember`/`forget` result says the change in the conversation. Before it asks the user, the chat checks an action with the hidden `cesh --parse-only` (parse the command line and stop); a command that does not parse goes back to the model. The question says what the action does (`describeAction`, in credits and short keys). A no ends the turn. `stopped` ends a turn at once (socket `quit`). `remember`/`forget` take the raw line. On a terminal (stdin and stdout both), the chat runs its terminal UI (`chat/tui.{h,cpp}`): the conversation prints into the normal scrollback, and a footer is drawn again at the bottom: the input row between two rules (`❯`), then two status lines with the server, the signer, its balance, the chat's cost and the activity (a spinner and a clock while the model thinks or a command runs). Raw mode with a line editor (`LineEditor`: arrows, Home/End, Ctrl+A/E/B/F/P/N/U/K/W, Ctrl+D deletes on a line and quits on an empty one, word moves with Ctrl or Alt+arrows and Alt+b/f, Ctrl+Delete and Alt+d delete a word to the right, Alt+Backspace a word to the left, history, UTF-8; `keyOfEscape` maps the terminal sequences), Esc clears the line, a paste never submits (bracketed paste; an Enter with more input waiting is a paste too), a question takes y or n, a secret is masked, and Ctrl+C quits at once, also while busy. The UI writes to the terminal fd directly, since `ceshCapture` swaps `std::cout` while a command runs. `renderFooter` and `LineEditor` do no I/O (`CeshTuiTests`). Replies are styled with `markdownToTerminal` (man/markdown.h) and break at spaces to fit the window (`wrapWords`). A command's output is a grey block under its command line, after a `⎿` (`outputBlock`), apart from the model's words. The chat sees one local directory, its scratch (`~/.cesh/scratch`, flat, owner-only): it runs from there, its own `ls`, `read <name>` and `write <name>` (the text is the argument `content` of the tool, confirmed, 256 KB at most, no links, no directories) work there, and `outsideScratch` refuses any cesh command whose local path (a path, `file:`, `--opt=`, `~`, `..`, a symlink) leads outside it; server paths (`/h/ /f/ /p/ /s/ /m/`) pass. So the wallet and the notes are out of reach. The model's window (`Chat::fit`, `compact`): each think call gets the server's report (`ThinkReply::promptTokens`, `cachedTokens`, `contextTokens`, `maxInputBytes`, `maxOutTokens`, parsed from `think -v`). The room for a prompt is the window less the longest reply, and not more than the largest prompt. Tokens of a prompt that has not run yet are estimated with the bytes per token of the last reported prompt (3 when none). Before each call, a prompt past `compactAt` (70%) of the room folds the older turns into the summary with one model call (`kCompactRules`; the user pays it, and sees "(folded N KB …)"); the newest turns stay, up to `keepPercent` (25%) of the room that the start of the prompt leaves, so folds are rare and the cache starts again only at a fold. A fold cuts only where a turn starts: `turns_` records each start as `turn()` writes it (a command's output can hold a line that starts "USER: ", so the starts are never searched for). A fold that fails drops those turns and says so in the summary. One turn too big to fold cuts its own oldest part. The summary sits between the session facts and the conversation. The status bar (and the cost line in plain mode, and the `context` event on the socket) shows `context 15k of 122k (12%) · cache 80%`; the TUI shows "folding the older conversation" while a fold runs.

`cesh rpc` answers JSON requests, one on each line of stdin, so a program (Shimu) keeps one process instead of a cesh for each command. The user manual is `src/cesh/docs/rpc.md`. The code is in `src/cesh/rpc/`: `command.cpp` (lines, control methods, limits), `session.cpp` (connections), `methods.cpp` (the table of methods).
- A session is one signer on one `host:port`, however the request writes the key, and one thread runs its requests in order. So signed operations never race for a nonce. Other sessions run at the same time, and `mine` has a session of its own. At most 32 sessions, and an idle one closes its sockets after 60 s.
- stdout has replies only. The MINX log goes to `std::cout`, so `runRpc` points `std::cout` at stderr.
- The wallet comes from the `wallet` param only. `~/.cesh`, `$CESH_WALLET` and the global options are not used.
- `pre_exec` is true when the operation changed nothing. A refusal by the server is true, and `TIMEOUT`, `CONNECTION_LOST` and `INTERNAL` are false, because their outcome is not known. The exceptions: a paid call has a list of the codes that come before the program runs (`callRefused`), because a payment that fails after the run also gives a code. A `file_put` that already changed the file is false. A create or an update that also starts the service gives one status for two steps, so `checkServiceStep` looks if the first one is done.
- A connection that was quiet for 2 s gets a new handshake or bind before the next operation, so an operation after a restart of the server does not go to a dead connection. A restart in those 2 s can still give an unknown outcome. After a failure on a kept connection, an operation runs again only when nothing was sent, or when it only reads.
- `timeout_ms` reaches the wire through `CesPlexChannel::setDeadline`. A call at its deadline hangs up.
- The command line and `cesh rpc` share `common.cpp` (the `-q` JSON objects, paths, accounts) and `disk_file.cpp` (upload and download). A stream to a program stays `cesh dial`.
- Tests: `CeshRpcE2ETests`.

Related cesh changes: `cesh query` adds "Account: none" for a key with no account (the reply is all zeros); `cesh transfer` hints `--open` on `TARGET_NOT_FOUND`; the L2 commands expand `/h/@N/...` to the home of wallet key @N.

Two output modes: default is human (headers plus aligned fields). Global `-q`/`--quiet` is silent/pipe mode: stdout is data only (raw bytes for content; JSON for structured results), all human chrome suppressed, errors to stderr with a nonzero exit. The server's rpc port is discoverable without `--rpc-port`: free `ces ping` and the paid `server-info` advertise `rpcPort`.

`cesh --help-all` for the full verb list. Server: `--server host:port` or `$CESH_SERVER`. Wallet priority: `--wallet PATH` over `$CESH_WALLET` (inline, colon-separated keys, the format `cesh keys export` emits, NOT a path) over `~/.cesh/CESH_WALLET`. `@N` selects a 0-based key index within the wallet.

cesqt: Qt6 GUI wrapping cesh verbs. 11 tabs (Wallet/Account/Transfer/Mining/Create/Assets/Market/Keys/Servers/Console/About). Localhost JSON-RPC (`rpcserver.cpp`, port 21008) for browser apps with per-origin sandboxed keys. Built when the `CESQT` CMake option is enabled.

cesproxy: TCP/UDP proxy for non-UDP clients. `CesProxy` is a `MinxProxy` subclass plus wire-level validation.

cesbench: in-process benchmark. Server and client in one binary. Tunes `threads`, `flush_value`.

cesvmbench: CesVM interpreter benchmark (sections: prog/ops/sys/crypto; compares fast vs reference core). Run on release builds; numbers in docs/cesvm-perf.md.

cesweb: HTTP and WebSocket gateway (Node) serving the L2 files and Compute Services of one server to browsers, through `cesh rpc` and `cesh dial`. Lives in `cesweb/` with its own CLAUDE.md. Distinct from the in-server `webadmin` dashboard: cesweb is an external Node proxy; webadmin is the embedded loopback operator UI.

cesluajitd / cescompmockd: compute children spawned by the supervisor. Default `cesluajitd` (LuaJIT); `cescompmockd` is a no-Lua plumbing-test stub.

## Logging (`blog.h` from MINX)

```cpp
LOG_MODULE("csv")
LOGINFO  << "started" << VAR(port);
LOGDEBUG << "failed"  << VAR(rc) << SVAR(addr);
LOGTRACE << "packet"  << BVAR(payload);
```

Macros: `LOGTRACE`/`DEBUG`/`INFO`/`WARNING`/`ERROR`/`FATAL`. `VAR(x)` native, `SVAR(x)` string-convertible, `BVAR(x)` bytes-as-hex. `blog::fast_min_level` is a plain int (zero overhead for disabled levels). `blog::enable("module")`, `blog::set_level("module", blog::trace)`. `ces::setupLogger("debug")` is the shared CLI parser (`util/log.h`).

Module names: `csv` server, `ccl` client, `acc` accounts, `ast` assets, `cesvm` VM, `cesco` admin, `ceslib` wallet, `plex` CesPlex core (mux/session/endpoint/meter), `file` builtin:file, `compute` builtin:compute (incl. program `ces.log` output), `lua` builtin:lua, `cfc` CesFileClient, `ccc` CesComputeClient.

Production policy: INFO = lifecycle only. DEBUG = failure conditions. TRACE = per-op firehose (not for production).

## Testing

CesFixture (`tests/test_common.h`): in-process server plus CesClient plus temp dir; client pre-funded 10B; auto-cleaned. All tests compile into one `cestests` binary; filter by suite name.

Hidden options for the tests: `cesh --test-reply-ms N` is the wait for each answer of the main port, and `ces --test-lock-wait-ms N` is the wait of a server for a ledger in use.

```bash
./build.sh debug --test AccountTests
./build.sh debug --test CeshE2E       # E2E only (shells out to cesh + cesnet/cesnetbot)
```

Network simulator:
- `tools/cesnet.mjs`: local multi-server topology. `init N` creates N workspaces; `up`/`down`/`destroy`. Workspaces persist across up/down with a manifest plus PID file.
- `tools/cesnetbot.mjs`: traffic on top of cesnet. K simulated users, parallel local and cross-server transfers, then verifies credit conservation: sum of all accounts plus vostro/reserve equals total minted. Drift is a bug.
- `tools/cesnet_proc.mjs`: the process helpers of both tools. A stop waits until the server ends, and a start waits until the server answers. They do not wait for a guessed time.

```bash
./cesnet init 3 && ./cesnet up
./cesnetbot run --users 10 --rounds 5
./cesnet destroy
```

## Key invariants

- All ledger mutations on `logicStrand_`; never touch stores from other threads.
- Thread-local `SerMode` set before every `store.update()`/`persist()`.
- `updateAssetFast` skips the WAL; only when durability is optional.
- Auto-nonce retries must reuse the same signed payload (dedup matches the sig hash).
- Cross-transfers are fire-and-forget: CES_OK to the user before async delivery to the peer.
- Payment account `nonce` is days-until-expiry, not a replay counter.
- `isConnected() == true` bypasses the spam filter and tickets; only for authenticated peers.
- A ticket of the main port names the address that it goes to (`CesServer::named`). A question with no signature gets an answer only when `ticketIsOf` says so (`sendUnsignedReply` checks it). Without it, a server takes the reply of another server as a query, and the two answer each other for ever.
- `rpc_port = 0` disables SYS_RPC and CesPlex entirely (VM gets `CES_ERROR_DISABLED`; no L2 binds; no ChannelMeter; no peer mesh). With the plex port up, CesPlex is always constructed (even with zero handlers mounted), so inbound channels are accepted at the channel level and rejected at the per-protocol bind gate, not at channel accept.
- `builtin:peer` (`/ces/peer/1`): mounted only when wired in `[cesplex_mounts]` (no auto-mount); admits only peer-table members and is never metered (server-to-server, both ends bottomless). One link per pair (lower pubkey dials), with two persistent channels kept alive by empty-service ping/pong frames (15 s idle ping, 45 s dead timeout, immediate reconcile on timeout), reconciled against the peer table each 15 s on rpcTaskIO. Self-heals automatically after either node restarts in any order. No new thread.
- `cesFileStoreMaxBytes = 0` disables the file handler entirely; compute requires file.
- `computeMaxInstances = 0` disables compute entirely.
- CesPlex per-op verifies use the bind digest (`client_sha256`) of the channel, not a per-op timestamp and not the RUDP session token. Bound pubkey is implicit. Dedup hash is the 8 sig bytes after the tag byte.
- CesPlex carries no prices. The bus measures raw byte/time usage and reports it to the host, which prices at its live `feeNet*` rates and closes on non-payment. A client that wants the prices asks `CES_QUERY_BUILTIN_INFO` (0x20) with a builtin's name. The reply gives the builtin's mounts, the network rates for a metered builtin, and the builtin's own entries (`CesPlexHandler::cesplexInfo`). The rates are the prices that billing charges now, after the live fee multipliers. `CES_QUERY_SERVER_INFO` gives only server-wide facts, and its `builtin` entry lists the mounted builtins. Both replies are one datagram, so keep them short. `kMaxInfoReplyBytes` (1214, the UDP payload of the minimum IPv6 MTU less the 18-byte MINX header) is the limit. A builtin-info reply over it fails with no charge (`ServerInfoFitsOneDatagram`, `AReplyTooBigForADatagramCostsNothing`). The registries that these queries read are installed only when the rpc socket is up.
- Most CesPlex handlers loop on their channel. Exception: `builtin:lua` ATTACH is one-shot.
- File-store bytes need >= 15 min upfront rent at CREATE/APPEND/RESIZE-grow (at CREATE `initial_deposit >= upfront(size + 4 KiB)` or `INSUFFICIENT_BALANCE`). `/s/` exempt.
- File paths must start with `/h/<64-hex>/`, `/m/<64-hex>/`, `/f/<name>/`, `/p/`, or `/s/`; anything else returns `BAD_NAME`.
- `/s/` requires the server's own private key as signer. Only the operator deploys; reads are unmetered. `fileHandlerDebitBalance`/`CreditBalance` no-op on `/s/`.
- Compute fees come out of the source file's `file_balance`, not the launcher's account. Refunds land back there.
- Each stored byte pays rent, one time: a flat file on its length plus 4 KiB, a kv cell from its prepaid header, and a service on its 4 KiB shell (from its wallet) plus its cells (from their headers). A file that cannot pay is removed. No count limit stands in for rent.
- The shell rent and the compute fees of a service come from its own program account. No path bills the owner's account for them.
- The server's own account is uncounted and bottomless. Force-reset to exactly `2^46` every boot (half the `2^47-1` Int48 balance cap, so incoming transfers saturate rather than wrap); excluded from `totalCredits_` and from cesnetbot's conservation sum (server-self cells skipped, vostro/reserve cells on peers still count).

## RandomX (via MINX)

CPU-hard PoW for Sybil-resistance on minting (credits from PoW only; no premine). The default keeps the full dataset in RAM for fast verify; `cache_only_pow = true` trades speed for memory. That setting and `no_pow_engine` are for the verifier only: while the peer miner mines, it always has a full dataset of its own (about 2.5 GB more). Solutions arrive on the main UDP port as unsigned packets; verification runs on its own thread. `min_difficulty` is the per-solution hash floor; higher-difficulty solutions mint more credit. `no_pow_engine = true` for dev/test (no minting).

The engine only checks proofs of work. A main-port ticket needs none: it is a random number that the server gives with each reply and finds again in a table. So with `no_pow_engine = true` (instant boot, no RandomX RAM) the server drops each proof of work (`delegateProveWork`), and every other operation works, the signed ones of the main port too. Its accounts then get credits from transfers, `ces credit` or the admin console. The MINX `GetInfo` (cesh `ping`) and all rpc-port CesPlex/L2 traffic (file/compute binds and verbs) take no ticket. The cesweb file gateway uses `ping` plus `--server-key` plus rpc-port READ, never a signed main-port op.

## Dependencies

```
CES
- MINX (UDP, anti-spam PoW, ticket system, RUDP, MinxProxy)
  - RandomX (CPU PoW, large in-RAM dataset)
- logkv (event-sourced K,V persistence)
- CryptoPP (ED25519)
- secp256k1/Bitcoin Core (ECDSA)
- Boost (asio, log, filesystem, unordered_flat_map)
- LuaJIT (cesluajitd)
- Qt6 (GUI only)
```
