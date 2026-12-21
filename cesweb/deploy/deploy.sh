#!/usr/bin/env bash
# Deploy cesweb v2 to a host (set HOST=user@server).
# Additive and safe: never touches /opt/ces data, keys, or the running CES nodes.
#
# Usage:
#   HOST=root@server bash deploy.sh              # SKIP_BUILD=1 default (ships JS + Caddyfile + unit)
#   SKIP_BUILD=0 HOST=root@server bash deploy.sh # rebuild release cesh first (pass BUILD_FLAGS="--think --agent")

set -euo pipefail

HOST="${HOST:?set HOST=user@server}"
DOMAIN="${DOMAIN:-ces.pubcom.org}"
SKIP_BUILD="${SKIP_BUILD:-1}"
BUILD_FLAGS="${BUILD_FLAGS:-}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CESWEB="$(cd "$HERE/.." && pwd)"
CES="$(cd "$HERE/../.." && pwd)"

if [ "$SKIP_BUILD" != "1" ]; then
  echo "==> building release cesh ($BUILD_FLAGS)"
  ( cd "$CES" && ./build.sh release $BUILD_FLAGS >/tmp/cesweb-deploy-build.log 2>&1 ) \
    || { echo "build failed; see /tmp/cesweb-deploy-build.log"; exit 1; }
fi

echo "==> preparing /opt/cesweb (non-root user cesweb, /opt/ces untouched)"
ssh -o BatchMode=yes "$HOST" '
  id -u cesweb >/dev/null 2>&1 || useradd --system --home-dir /opt/cesweb --shell /usr/sbin/nologin cesweb
  mkdir -p /opt/cesweb/cache
  chown -R cesweb:cesweb /opt/cesweb/cache
'

if [ -x "$CES/build/release/cesh" ]; then
  echo "==> shipping release cesh + shared libs"
  rsync -avzL \
    "$CES/build/release/cesh" \
    "$CES/build/release/_deps/randomx-build/librandomx.so" \
    "$CES/build/release/_deps/crc32c-build/libcrc32c.so.1" \
    "$HOST:/opt/cesweb/"
fi

echo "==> shipping src/, package.json, node_modules"
rsync -avz --delete "$CESWEB/src" "$CESWEB/package.json" "$HOST:/opt/cesweb/"
rsync -avz --delete "$CESWEB/node_modules" "$HOST:/opt/cesweb/"

echo "==> installing default cesweb.toml (only if missing), systemd unit, and Caddyfile"
ssh -o BatchMode=yes "$HOST" '[ -f /opt/cesweb/cesweb.toml ]' \
  || rsync -avz "$HERE/cesweb.toml" "$HOST:/opt/cesweb/cesweb.toml"

TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
sed "s/ces\.pubcom\.org/$DOMAIN/g" "$HERE/Caddyfile" > "$TMP/Caddyfile"
rsync -avz "$HERE/cesweb.service" "$HOST:/etc/systemd/system/cesweb.service"
rsync -avz "$TMP/Caddyfile"       "$HOST:/etc/caddy/Caddyfile"

echo "==> fixing permissions, restarting cesweb, reloading caddy"
ssh -o BatchMode=yes "$HOST" '
  chown -R cesweb:cesweb /opt/cesweb
  chmod 0600 /opt/cesweb/wallet.txt 2>/dev/null || true
  systemctl daemon-reload
  systemctl enable cesweb
  systemctl restart cesweb
  caddy validate --config /etc/caddy/Caddyfile
  systemctl reload caddy
  sleep 1
  systemctl is-active cesweb caddy
  curl -sf http://127.0.0.1:8088/healthz
'
echo
echo "==> done. https://$DOMAIN/healthz"
