---
title: Keys and the wallet
summary: Where cesh finds keys, what @0 and -a mean, and how to make, add, list and export keys
order: 2
---

A key pair is an identity. Its public key (64 hex characters) is the account
address on every server. The private key signs operations. cesh never sends a
private key to a server.

To get credits, give your public key to the person who pays.
`cesh keys list -p` shows it in parentheses at the end of the line. The number
before it, which starts with `00` or `01`, is the private key, and cesh shows
only its start and its end.

## The wallet

cesh loads its keys from one place. It takes the first of these:

1. `-r PATH` or `--wallet PATH`, when it is on the command line: a wallet
   file. When the file is not there, cesh says so, and has no keys.
2. `$CESH_WALLET`, when it is set: the keys inline, separated by colons (the
   format that `cesh keys export` prints). It is not a path.
3. The file `~/.cesh/CESH_WALLET`.

## Select a key

- `@0`, `@1`, ...: the keys of the wallet, by index from 0.
- `-a <key>` or `--actor <key>`: the key that signs the command. It takes
  `@N` or a public key in hex. The default actor is `@0`.
- Where a command takes a destination, `@N` means the public key of that
  wallet key.

Example: `cesh -a @1 transfer @0 100000000` sends 1 credit from the second
key of the wallet to the first.

## Commands

| Command | What it does |
| --- | --- |
| `cesh keys list -p` | List the keys of the wallet with their public keys (private keys masked) |
| `cesh keys gen N -w PATH` | Make N new keys and save them to the wallet file |
| `cesh keys add <privkey> -w PATH` | Add an existing private key to the wallet file |
| `cesh keys export` | Print a `CESH_WALLET=...` line with all keys |

Without `-w`, nothing is saved: `keys gen` only prints the new keys, and
`keys add` only checks the key.

## Safety

A private key gives full control of its accounts on every server. Do not put
a private key in a chat, a file on CES, or a command line that others see.
