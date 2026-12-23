# CES

__NOTE: This is experimental software.__

A public token system for public computing systems, written in C++.

## Server

There should be a public CES server running at `ces.pubcom.org:53830`:

```
$ ./cesh --server ces.pubcom.org:53830 ping
status=ok
```

If the server isn't working, please file an issue in this repository.

## Rationale

CES implements the simplest resource accounting system that could possibly work in the open internet. It is a public computing service that supplies other public computing services with the basic means to bootstrap their resource accounting.

CES is a client-server system, and each CES server is responsible for maintaining its own token ledger. Anybody can run a CES server, and all CES clients can choose which CES servers to use.

Servers can peer with each other for inter-server token transfers via bilateral settlement.

On top of the token economy, the CES system implements fully-featured compute, storage, and networking services for users and applications. The manual of the client, `cesh man`, describes how to use them.

A definition of public computing, and more on the rationale behind the design of CES can be found at the https://pubcom.org website.

## Components

* `ces` is the server.
* `cesh` is the command-line client.
* `cesqt` is a graphical client (Qt6, Linux).
* `cesproxy` is a TCP-to-UDP proxy for firewalled clients.
* `cesbench` is a benchmark tool.
* `cesnet` / `cesnetbot` are network simulation and testing tools.
* `cesweb` is an HTTP and WebSocket gateway that serves a server's files and Compute Services to ordinary browsers.

## Numbers

### Transactions per second (TPS)

The TPS numbers are obtained with `cesbench`, an end-to-end benchmarking tool that does simple token transfers between the full client and server stack on the same machine.

ThinkPad P16v Gen2 laptop: ~90,000 TPS.

### Memory use

Each account entry consumes 64 bytes of RAM. Each asset entry consumes 256 bytes of RAM. The core data structures use Boost unordered flat map with the default load factor.

## Building

Requires: C++20 compiler, CMake 3.28+, and Boost 1.83+ (`log`, `log_setup`, plus `stacktrace_addr2line` on full Linux builds). All other C++ dependencies are pulled in by CMake.

### Full stack (Linux)

On Ubuntu, install `pkg-config libboost-all-dev libicu-dev libluajit-5.1-dev` (plus `libssl-dev` for `--mail`/`--think`/`--agent`). Qt6 is optional (for `cesqt`).

The full test run also needs `nodejs`, `socat` and `curl`. The network simulator (`./cesnet`, `./cesnetbot`) needs `nodejs`.

```bash
./build.sh debug            # Debug build
./build.sh release          # Optimized build
./build.sh debug --test     # Build and run tests
```

After `git pull`, build clean with `./build.sh release --rm`. A build in an existing `build/` directory keeps the MINX and the logkv of its first build.

### Portable `cesh` CLI & client library (Linux, macOS, FreeBSD/Unix, Windows)

`CES_CLIENT_ONLY=ON` (the default on non-Linux hosts) builds `ceslib`, `cesh`, and the portable `ceshtests` unit suite without LuaJIT, Qt, or server dependencies:

Install Ninja and Boost first, for example `ninja-build libboost-log-dev` on Ubuntu, or `brew install ninja boost` on macOS.

```bash
cmake -S . -B build/client -G Ninja -DCMAKE_BUILD_TYPE=Release -DCES_CLIENT_ONLY=ON
cmake --build build/client --parallel
ctest --test-dir build/client --output-on-failure
```

Useful portable CMake knobs:
- `-DBoost_USE_STATIC_LIBS=OFF` to link against shared Boost libraries (e.g. Alpine, FreeBSD, Fedora).
- `-DCES_MARCH=""` to build generic baseline x86-64 binaries without `-march=x86-64-v3`.
- `-DCES_BUILD_CESH=OFF` if a downstream consumer only wants `ceslib`.

## Running a server

```bash
./run ces --config > server.toml   # dump a ready-to-run config
./run ces --config server.toml     # run with it
```

`ces --config` (no argument) prints the canonical template: it is generated
from the binary, so it always lists every option this build understands at its
real default value, and it mints a fresh `server_key` on each dump — so the
file is unique and runnable as-is, no separate key step needed. Edit it to
taste; CLI flags override file values. (You can still mint a standalone key
with `ces --genkeypair` if you want one outside a config.)

## Using the shell client

```bash
./run cesh bootstrap        # make a wallet, then mine on ces.pubcom.org until Ctrl+C
./run cesh man              # the manual
```

With another server, make a key first. Amounts are in raw units, and 1 credit is 100000000.

```bash
./run cesh keys gen 1 -w    # a new key in ~/.cesh/CESH_WALLET
./run cesh --server myserver:53830 mine
./run cesh --server myserver:53830 query @0
./run cesh --server myserver:53830 transfer <dest> 100000000 --open
```

## Network simulator

```bash
./cesnet init 3         # Create 3 peered servers in ./mynet
./cesnet up             # Launch them
./cesnet cesh --server 127.0.0.1:54000 query @0
./cesnetbot run --users 10 --rounds 5
./cesnet destroy        # Clean up
```

Run `./cesnet` or `./cesnetbot` with no arguments for full usage.

## Portability

The `ces` server is written primarily for and tested on Linux.

The `cesh` command-line client and the client subset of `ceslib` (`-DCES_CLIENT_ONLY=ON`) are portable across Linux (GCC/Clang, glibc/musl), macOS (Apple Silicon / Intel), FreeBSD/Unix, and Windows (MSVC and MSYS2/UCRT64), and are continuously built and tested on all of them in CI.

The graphical client (`cesqt`) is written using Qt. It is part of the full build, so it builds on Linux only. On other systems, use `cesh`.

All portability-related contributions are welcome.

## Versioning

There is no release process. Each commit to the main branch has its own implicit version which is the git commit hash.

## Contributing

This project is fork-friendly. Anyone can fork and do whatever they want with it, e.g. create proper versioning, distros, etc.

All contributions welcome, especially bug fixes, documentation, and other clear improvements. I don't know when I will have the time to evaluate them, but I'll do my best.

## Documentation

`./run cesh man` is the manual for users: credits, keys, files, programs in Lua and errors. `./run cesh man --serve 8000` shows it in a browser.

For developers there's an AI-generated `CLAUDE.md` dump with a good amount of technical details, but accuracy is not guaranteed. Proper documentation for them is pending.

## AI status note

A *lot* of the code at the tail end of the project was generated with assistance from Claude Opus 4.6/4.7 Extended/1M. I haven't caught up with all reviews yet. Once I can afford to actually review everything, I'll update this note.

## License

[Unlicense](https://unlicense.org/) (public domain)
