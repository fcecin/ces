---
title: JSON requests
summary: cesh rpc, one process that answers JSON requests on stdin, for a program that uses CES
order: 7
---

`cesh rpc` reads one JSON request from each line of stdin, and writes one JSON
reply on a line of stdout. A program starts it one time and keeps it, so a
request costs no new process and no new connection. stdout has replies only,
and the log goes to stderr.

```
{"id": 1, "method": "file_stat", "params": {"server": "host:53830", "wallet": "/home/me/w", "path": "a.txt"}}
{"id": 1, "ok": true, "result": {"remote": "/h/<key>/a.txt", "size": 5}}
{"id": 1, "ok": false, "error": {"code": "FILE_NOT_FOUND", "pre_exec": true, "message": "..."}}
```

- `id` is an integer or a string, and the reply has the same one. A line that
  is not a request gets a reply with a null `id`.
- `code` is the name of the CES error without `CES_ERROR_` (see
  [Errors](basics/errors.md)), or a code of `cesh rpc` below.
- `pre_exec` is true when the request changed nothing, so you can send it
  again. It is false when the request took effect or when the outcome is not
  known, for example after a timeout. Look at the state before you send such a
  request again.
- The end of stdin, or the method `shutdown`, ends the program with exit code
  0. The requests before it get their replies first.

## Params of each request

| Param | Meaning |
| --- | --- |
| `server` | The server, `host:port`. Necessary |
| `wallet` | The wallet file that signs. Necessary for each method with a *yes* below. `cesh rpc` never reads `~/.cesh` or `$CESH_WALLET` |
| `account` | The key of the wallet, as `@N` or a public key. The default is `@0` |
| `server_key` | The public key that the server must have. Without it, the first reply gives the key |
| `rpc_port` | The rpc port. The default is the port that the server announces |
| `timeout_ms` | The time for the request from its start, at most 3600000. The default is 10 to 30 seconds, 60 for a file, 120 for `mine`, and 180 for `think` |

A param with an unknown name is an error, so a misspelled name has no silent
effect. Amounts are in raw credits.

## Order

The requests of one key on one `server` run one at a time, in the order that you
send them, so signed operations have no nonce race. The requests of another key
or another server run at the same time, and their replies come in any order.
`mine` and `lua_http` run beside the other requests of their key; `lua_http`
runs up to 8 concurrent requests per `(server, key)`. The `mine` requests for
one server run one at a time, also with different keys, because they share one
dataset of 2 GiB.

The program keeps at most 32 sessions. An idle one closes its connections after
a minute, and the next request opens them again. After a restart of the server,
the next request connects again.

`close_sessions` closes all of them. It waits until the requests before it are
done, and until then no later request starts. So a `mine` with a long
`timeout_ms` holds all the others up. `shutdown` ends a running `mine`, and then
waits for the other requests too.

## Methods

| Method | Signs | Params | Result |
| --- | --- | --- | --- |
| `version` | no | none | `version`, `protocol`, `methods` |
| `wallet_info` | no | `wallet`, `account` | `pubkey`, `accountId`, `home`, `algorithm`, `keys` |
| `close_sessions` | no | none | `closed` |
| `shutdown` | no | none | empty |
| `ping` | no | none | as `cesh -q ping`, and `rtt_ms` |
| `peer_info` | no | `index` (the first is 0) | `count`, `found`, `pubkey`, `address` |
| `balance` | no | `key` (the default is the signer) | as `cesh -q query`, and `exists` |
| `keyname_resolve` | no | `name` | `name`, `found`, `key` |
| `alias_get` | no | `id`, or `key` (the default is the signer) | `aliasId`, `found`, `op`, `data_b64`, and `text` for a text alias |
| `server_info` | yes | none | as `cesh -q server-info` |
| `builtin_info` | yes | `name` | as `cesh -q builtin-info` |
| `mine` | yes | `count`, `threads`, `cache_only` | `shares`, `credit`, and `stopped` when it ended early |
| `transfer` | yes | `to`, `amount`, `open` | `to`, `amount`, `balance` |
| `cross_transfer` | yes | `to`, `amount`, `dest_server` | the same, and `dest_server` |
| `keyname_register` | yes | `name` | `name`, `key` |
| `alias_set` | yes | `id`, and `text` or `offset` with `data` or `data_b64` | `aliasId` |
| `file_put` | yes | `path`, `deposit`, and one of `data`, `data_b64` and `file_path` | as `file_stat`; in `/m/` only `remote` and `owner` |
| `file_get` | yes | `path`, `out_path`, `max_bytes`, `max_price_per_kb` | as `file_stat`, and `data_b64` or `out_path` |
| `file_stat` | yes | `path` | as `cesh -q file stat` |
| `file_deposit` | yes | `path`, `amount`, `target_balance` | `remote`, `balance` |
| `file_seal` | yes | `path` | `remote`, `sha256`, `balance`, `deduplicated` |
| `file_head_put` | yes | `path`, `seq_ms`, `sig`, `data` or `data_b64`, `deposit`, `target_balance` | `remote`, `updated`, `seq_ms`, `balance` |
| `file_delete` | yes | `path` | `remote`, `refunded` |
| `service_create` | yes | `path`, `code_path`, `deposit`, `start`, `sha256`, `pin`, `unpin`, `wake_policy`, `idle_sleep_s`, `tier`, `mem_max` | as `cesh -q compute service create` |
| `service_resolve` | yes | `target` | as `cesh -q compute service resolve` |
| `service_list` | yes | none | `services` |
| `service_update` | yes | `target`, `code_path`, `restart`, and the options of `service_create` | `codeSha256`, `pid`, `startedAtUs`, `wakePolicy`, `idleSleepS`, `tier`, `memMax` |
| `service_start` | yes | `target` | `pid`, `startedAtUs` |
| `service_stop` | yes | `target` | `stopped`, `wasRunning` |
| `service_destroy` | yes | `target` | `destroyed`, `refunded` |
| `compute_call` | yes | `target` or `pid`, `memo` or `memo_b64`, and `value` | `reply` (null when it is not text), `reply_b64` |
| `compute_ps` | yes | none | `instances` |
| `compute_stat` | yes | `pid`, of any owner | one instance, as in `instances` |
| `compute_instances` | yes | `path` | `instances`, with no `fileBalance` (`compute_stat` gives it) |
| `compute_spawn` | yes | `path` | `pid`, `startedAtUs` |
| `compute_kill` | yes | `pid` | `pid`, `killed` |
| `lua_http` | yes | `target` or `pid`, `request` or `request_b64`, `max_response_bytes` | `response_b64`, `bytes` |
| `think` | yes | `prompt`, `file` | `text`, `charged`, `usage`, `limits`, and `file_error` with a file |
| `mail_send` | yes | `to` (one address, with no name), `subject`, `body` or `body_b64`, `attach` (a file with a price: its owner only) | `sent` |

- `to` of `transfer` is a public key, `@N` or a key name. For a name you pay one
  query fee more, and the server signs which key has it. The answer of
  `keyname_resolve` is free and has no signature.
- A path is as on the command line. `a.txt` is `/h/<signer>/a.txt`, and
  `/h/@1/a.txt` is in the home of key 1.
- `file_put` and `file_get` take local files with `file_path` and `out_path`. A
  line has at most 16 MiB, so use them for a file of more than 12 MiB.
  `max_price_per_kb` on `file_get` rejects any file whose `pricePerKb` exceeds
  the cap with `PRICE_TOO_HIGH` (`pre_exec: true`) before charging read price.
- `lua_http` opens a `/ces/lua/1` channel (reusing the persistent UDP/RUDP
  transport), runs `ATTACH_BY_NAME` (`target`) or `ATTACH` (`pid`), sends the
  request bytes (at most 8 MiB), and reads response bytes until clean stream
  EOF or `max_response_bytes` (default 8 MiB, cap 12 MiB - 4 KiB so the base64
  JSON line fits within 16 MiB; exceeding fails with `TOO_BIG`,
  `pre_exec: false`). Signed rejection during attach sets `pre_exec: true`;
  failure after sending attach/request bytes sets `pre_exec: false`.
- `service_update` restarts a running service when the code or its pin
  changes, and `restart` overrides this. After an update with no restart,
  `service_resolve` gives the new code in `codeSha256` and the code that runs in
  `runningCodeSha256`.
- `service_create` with `start`, and `service_update` with a restart, do two
  steps. When only the second one fails, `pre_exec` is false, because the first
  one is done.
- `mine` stops at its `timeout_ms` and gives what it mined.

## Codes of cesh rpc

| Code | Meaning |
| --- | --- |
| `BAD_JSON`, `BAD_REQUEST`, `LINE_TOO_LONG` | The line is not a request |
| `UNKNOWN_METHOD`, `BAD_PARAMS` | The method or a param is wrong |
| `NO_WALLET`, `BAD_WALLET` | A method that signs has no `wallet`, or the file or the `account` is wrong |
| `SERVER_KEY_MISMATCH` | The server has another key than `server_key`, or than at the first contact of this process with the address. When the new key is right, `close_sessions` forgets the old one |
| `LOCAL_FILE`, `TOO_BIG` | A local file failed, or the file/response is larger than `max_bytes` / `max_response_bytes` |
| `NOT_VERIFIED`, `UNTIMELY` | The server did not take a mined share. `UNTIMELY` with `pre_exec` true: the server started a short time ago and takes no share yet, so nothing was mined. The `message` says for how many minutes |

Interactive or long-lived streams to a program use `cesh dial`.
