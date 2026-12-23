# cesweb

General-purpose HTTP and WebSocket gateway for a single independent CES server
(strictly 1 cesweb -> 1 CES server). Speaks to CES exclusively through
persistent `cesh rpc` worker processes (control, zero-fork `lua_http`, and bulk
`file_get`) plus `cesh dial` for long-lived WebSockets. Runs behind Caddy on
loopback.

## Architecture

```
src/config.js         Zero-dep TOML parser, defaults, validation, CLI flags
                      (--config, --generate-config, local dev overrides).
src/rpc.js            Persistent `cesh rpc` worker pool (lookup/control,
                      parallel lua_http, dedicated bulk file_get), each capped
                      strictly below cesh rpc's kMaxOpenRequests (256). File
                      lookups wait in a line of their own, so a page with many
                      new files comes up complete.
src/ratelimit.js      Token buckets for the lookups that miss the cache: one for
                      each visitor and one for all. The `visitor_lookup_*` and
                      `total_lookup_*` settings are the limits. 0 is no limit.
src/resolver.js       Single-node resolver (`NodeResolver`) over config.node.
                      Singleflight service/handle/file/PID resolution, split
                      positive/negative LRU caches, and 15s cached nodePulse()
                      for / and /healthz.
src/url.js            Clean URL grammar with zero <host>-<port> parsing.
src/service_proxy.js  Zero-fork Compute Service HTTP proxy: pre-dial truth gate,
                      singleflight wake coalescer, concurrency queues for each service and visitor,
                      64 MiB Cache-Control micro-cache + in-flight GET coalescing,
                      strict 413 body limit, 408 after `max_body_seconds`,
                      Content-Length verification, and browser security header
                      allowlist.
src/open_answers.js   The answers that their visitors did not read yet. Over
                      `max_open_requests` or `max_unread_mb`, the oldest ends.
src/file_cache.js     Instant zero-price static file cache: hard pricePerKb === 0
                      gate (STAT + atomic max_price_per_kb: 0), inline singleflight
                      cold fetches, bounded RAM+disk LRU, ETag/304/Range/If-Range,
                      and static XSS CSP sandbox headers.
src/progws.js         Hardened WebSocket bridge over `cesh dial`: pre-resolve and
                      wake coalescing before spawn, bounded pending queue (16
                      frames / 256 KiB), text+binary frames (all binary for the
                      subprotocol `binary`), SIGTERM->SIGKILL.
src/pages.js          Editorial light/dark HTML5 portal and semantic error pages.
src/mime.js           Extension -> Content-Type table.
src/server.js         HTTP + WS server entrypoint and trusted loopback IP extractor.
```

## URL Grammar

No remote arbitrary-host proxying and no `<host>-<port>` parsing:

- `GET /` - portal with live node status and clickable Compute Service directory
- `GET /healthz` - JSON node health snapshot (zero secrets, keys, or balances)
- `/dev` and `/dev/...` - `410 Gone`
- `/@<user>/<app>[/<subpath>]` - user-owned Compute Service (HTTP + WS, URL stays clean)
- `/@<user>/files/<path>` - free static files from `/h/<pubkey>/<path>`
- `/service/<target>[/<subpath>]` - Compute Service by alias (`blog-2026`, `app@user`) or encoded zone path (`%2Fh%2F...`, `%2Fp%2F...`) (HTTP + WS)
- `<alias>.<service_domain>/...` - optional wildcard subdomain mode when `service_domain` is set
- `/s/<path>`, `/p/<path>`, `/h/<pubkey>/<path>`, `/f/<name>/<path>` - static file zones
- `/c/<sha256>`, `/k/<pubkey>/<label>` - sealed files and signed heads: these forms only, no directories
- `/i/<pid>[/<subpath>]` - legacy PID route when `legacy_pid = true` (default `false`)

## Configuration

Single TOML file (`--config /opt/cesweb/cesweb.toml`). Generate a documented
default file with:

```bash
node src/server.js --generate-config
```

Zero `CESWEB_*` environment variables are read.

## Security Invariants

- Single configured CES server (`node = "127.0.0.1:53830"`): no DNS SSRF or
  open-proxy surface.
- Static files enforce `pricePerKb === 0` both on `file_stat` and atomically on
  `file_get` (`max_price_per_kb: 0`), spending 0 credits on paid files (`402`).
- Starved services (`state === 'hibernated' && !canWake`) return `402` before
  any wake or attach, spending 0 wake fees.
- Singleflight wake coalescing prevents thundering-herd wake fee drain.
- Service responses strip `Set-Cookie`, `Service-Worker-Allowed`,
  `Clear-Site-Data`, `Strict-Transport-Security`, `Access-Control-*`, `Refresh`,
  `X-Powered-By`, and hop-by-hop headers, validate header token/value bytes, and
  enforce `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and
  `X-Frame-Options: SAMEORIGIN`.
- Untrusted static zones (`/@user/files/` and all but `/s/`) emit
  `Content-Security-Policy: sandbox` with the words of `page_sandbox`. By default these
  permit downloads and new tabs. Scripts, forms and the origin of the gateway stay off,
  because all these pages share one address. `image/svg+xml` everywhere emits
  `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; sandbox`.
- Fonts and sealed files (`/c/`) emit `Access-Control-Allow-Origin: *`: a page in the
  sandbox has the origin `null`, and a browser gives it such a file of another origin only
  with this header.

## Development and Tests

```bash
npm install   # runtime dep: ws only
npm test      # unit tests + real-node E2E against ../build/debug/{ces,cesh,cesluaworkerd}
npm run live  # local CES node + sample site + micro-tier Lua service
```
