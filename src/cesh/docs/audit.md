---
title: Audit
summary: cesh audit syntax, capability discovery, opaque-handle Lua decryption DSL, and credit billing
order: 6
---

A server that mounts `builtin:audit` on `/ces/audit/1` lets callers submit
hermetic Lua unpacking scripts to reconstruct encrypted or obfuscated public
files and run them through the server's Stage-0 filter, its Stage-2
self-preservation review, or both.

```
cesh audit caps
cesh audit run <script.lua>
cesh audit run --in 'text:...'
```

- `cesh audit caps` returns JSON describing enabled capabilities (`stage0`,
  `llm`, `vision`, `transforms`), current rates in raw units (`flat_fee`,
  `byte_fee`, `llm_surcharge`, `fee_query`), the raw units of 1 credit
  (`price_unit`), resource limits, and your account balance.
- `cesh audit run` submits a text-only Lua DSL script (file path, `--in`, or
  stdin) and prints the verdict (`clean`, `flagged`, `rejected`, `error`),
  action (`none`, `report`, `quarantine`, `delete`), stage, cache status, the
  charge in raw units, and files acted on. An audit of more than one file gives a
  `report`, and the operator decides what to do with the files. An audit of a
  key-value store gives a `report` too: many people write into one store, so only
  the moderator acts on it, and it erases the bad entry alone.

Stage-0 is the rules of the moderator of the server, and Stage-2 is a model. A
server that has neither answers `CES_ERROR_DISABLED`. It checked nothing and took
no fee. Use another server.

## Opaque-handle DSL

Audit scripts run in a stripped LuaJIT sandbox with no `io`, `os`, `ffi`,
`debug`, `package`, `coroutine`, `bit`, or write/network APIs. There is also no
`print`, `load` or `table` function, and of `string` only `byte`, `char`, `len`,
`lower`, `upper`, `reverse` and `sub`. Fill a list with `parts[i] = h`. A script
gives nothing back but the verdict. File bytes are never exposed to Lua RAM;
`audit.read()` returns an opaque C++ handle that only passes through host
transforms:

- Introspection: `audit.caps()`, `audit.rates()`, `audit.balance()`,
  `audit.stat(path)`, `audit.len(h)`
- Ingestion (public monitored zones only; `/m/` and `/s/` are excluded):
  `audit.read(path [, offset [, len]])`
- Transforms: `slice`, `concat`, `reverse`, `deinterleave`, `rot`,
  `xor_key`, `aes_ctr`, `aes_cbc`, `aes_gcm`, `chacha20`, `chacha20_poly1305`,
  `base64_decode`, `hex_decode`, `gunzip`, `inflate`, `zip_entry`
- Evaluation: `audit.submit(h [, {mode = "auto" | "stage0" | "llm"}])`

Errors and limits:

- `script runtime error`: a Lua error outside of `audit`, most often a function
  that the sandbox does not have. The server does not say more.
- `file not found`, and nil from `audit.stat()`: no such file, a file that is
  hidden or that has a read price, or a file over 64 MiB, also for a part of it.
- A kv file reads as text lines `key: value`, and only its first 1 MiB.
- `insufficient balance`: with the mode `auto` or `llm` the account must hold
  `llm_surcharge` too, also when the model then does not run.

Portable scripts query `audit.caps()` before requesting `mode = "llm"`. Calling
`mode = "llm"` on a server built or configured without an LLM backend raises a
runtime error (`llm capability not available on this box`). On a server that has
only a model, `mode = "stage0"` raises
`stage0 capability not available on this box`.

The model reads text and, when `vision` is true, images. Any other content gives
the verdict `clean` with the detail `stage0_uninspectable_binary`. Of a text over
32 KB the model reads the first 16 KB, 8 KB from the middle and the last 8 KB,
and a clean verdict has the detail `llm_clean_partly_read`. To have all of a long
text read, audit it in pieces, one run for each piece:
`audit.submit(audit.read(path, 0, 32768))`, then offset 32768, and so on.

The model can be wrong, and the caller chooses which part it sees. So before the
server acts on a file for an answer of the model, it asks the model again about
its own blocks of the text: up to 32 KB each, at fixed places around the flagged
part. One bad block is enough, and the action is for the full file. With no bad
block, the action is `report`, with the detail
`llm_flagged_not_confirmed_report_only`. A script can also join several parts of a
file and decode them, or open one part with a key. The server has no block of its own
for such a text, so the action is `report`. The server keeps its answer for a clean
block. The caller does not pay for this question.

## Billing and caching

- Each `cesh audit caps` and each `cesh audit run` costs `fee_query`, also when
  the script submits nothing.
- Each `audit.submit()` burns `flat_fee + byte_fee * artifact_bytes` from the
  signer's account, and `llm_surcharge` too when the model runs. When the server
  uses the model of `cesh think` for it, the surcharge is at least the price of
  `think` for the text. The charge in the reply is this sum, without `fee_query`.
- The server keeps a `clean` or `rejected` verdict in memory for some time. Until
  it forgets it, the same script on the same files costs only `fee_query`. A
  changed script is a new audit, also when only a comment changed.
- The server does not keep a `flagged` or `error` verdict, so the same audit costs
  its price again.
- The verdict is `error` when the model fails. When it fails before it answers, or
  the server stops, you get the charge back. When it breaks off, refuses an image,
  or gives an answer that the server cannot read, the charge stays.
- `audit.stat` and `audit.read` of a key-value store that is closed pay the read
  fee for its bytes, as a program does (see [Key-value store](lua/store.md)).
  Without the credits for it, the store is not found.
