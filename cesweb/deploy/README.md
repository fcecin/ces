# cesweb v2 deploy

Run cesweb v2 behind Caddy on a Linux host. Each cesweb instance fronts a single
CES server configured in `/opt/cesweb/cesweb.toml` and never touches `/opt/ces`.

## Architecture

```
browser --HTTPS :443--> Caddy --127.0.0.1:8088--> cesweb (Node, user=cesweb)
                                                     |--> cesh rpc (main + lua_http)
                                                     |--> cesh rpc (bulk file_get)
                                                     +--> cesh dial (WebSockets)
                                                            |
                                                        CES server (config.node)
```

- Caddy terminates TLS automatically (HTTP/2, HTTP/3, zstd/gzip, WebSockets).
- cesweb runs as non-root `User=cesweb` with `--config /opt/cesweb/cesweb.toml`.
- Zero `CESWEB_*` environment variables and zero remote arbitrary-host proxying.

## One-time host setup

```bash
ssh $HOST 'apt-get update && apt-get install -y nodejs caddy'
ssh $HOST 'id -u cesweb || useradd --system --home-dir /opt/cesweb --shell /usr/sbin/nologin cesweb'
ssh $HOST 'mkdir -p /opt/cesweb/cache && umask 077 && printf "00%s\n" "<64-hex-ed25519-priv>" > /opt/cesweb/wallet.txt'
ssh $HOST 'chown -R cesweb:cesweb /opt/cesweb && chmod 0600 /opt/cesweb/wallet.txt'
ssh $HOST 'ufw allow 80,443/tcp && ufw allow 443/udp'
```

Put the public key of this wallet into `gateway_keys` in the config of the CES server. The
gateway pays for its visitors, and by default a visited service gets as much as the network
costs. Without the setting, the owner of a service can visit it through the gateway and take
the credits of the wallet.

## Deploy

The script copies `node_modules` from this machine, so install it first.

```bash
( cd .. && npm install --omit=dev )
HOST=root@server DOMAIN=ces.pubcom.org bash deploy.sh
SKIP_BUILD=0 BUILD_FLAGS="--think --agent" HOST=root@server DOMAIN=ces.pubcom.org bash deploy.sh
```

`deploy.sh` preserves an existing `/opt/cesweb/cesweb.toml` and an existing
`/etc/caddy/cesweb.caddy`, and verifies `http://127.0.0.1:8088/healthz` after
restart. It adds one `import` line to `/etc/caddy/Caddyfile`, so other sites of
the host stay.

The limit of an upload is `max_body_bytes` in `/opt/cesweb/cesweb.toml`. If the
`/etc/caddy/cesweb.caddy` of the host has a `max_size`, Caddy refuses each larger
upload before the gateway sees it. Remove that `request_body` block.

## Clear cache

```bash
HOST=root@server bash cache-clear.sh
```
