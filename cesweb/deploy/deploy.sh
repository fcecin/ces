#!/usr/bin/env bash
# Deploy cesweb v2 to a host (set HOST=user@server).
# Additive and safe: never touches /opt/ces data, keys, or the running CES server.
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
'

if [ -x "$CES/build/release/cesh" ]; then
  echo "==> shipping release cesh"
  # The build links these libraries into cesh. An old build directory still has them
  # as shared libraries, and its cesh needs them.
  SHIP=("$CES/build/release/cesh")
  for so in "$CES/build/release/_deps/randomx-build/librandomx.so" \
            "$CES/build/release/_deps/crc32c-build/libcrc32c.so.1"; do
    if [ -e "$so" ]; then SHIP+=("$so"); fi
  done
  rsync -avzL "${SHIP[@]}" "$HOST:/opt/cesweb/"
fi

echo "==> shipping src/, package.json, node_modules"
rsync -avz --delete "$CESWEB/src" "$CESWEB/package.json" "$HOST:/opt/cesweb/"
rsync -avz --delete "$CESWEB/node_modules" "$HOST:/opt/cesweb/"

echo "==> rendering config templates (DOMAIN=$DOMAIN), validating Caddyfile before install"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
sed "s/ces\.pubcom\.org/$DOMAIN/g" "$HERE/Caddyfile"   > "$TMP/Caddyfile"
sed "s/ces\.pubcom\.org/$DOMAIN/g" "$HERE/cesweb.toml" > "$TMP/cesweb.toml"

# --ignore-existing keeps the config that the host has.
rsync -avz --ignore-existing "$TMP/cesweb.toml" "$HOST:/opt/cesweb/cesweb.toml"

if ssh -o BatchMode=yes "$HOST" "grep -Eq '^[[:space:]]*nodes[[:space:]]*=' /opt/cesweb/cesweb.toml"; then
  echo 'error: /opt/cesweb/cesweb.toml still uses legacy nodes = [...]; set node = "127.0.0.1:53830"' >&2
  exit 1
fi

rsync -avz "$HERE/cesweb.service" "$HOST:/etc/systemd/system/cesweb.service"
rsync -avz "$TMP/Caddyfile" "$HOST:/etc/caddy/cesweb.caddy.new"

echo "==> hardening permissions, validating Caddyfile, restarting services"
ssh -o BatchMode=yes "$HOST" '
  set -e
  # The Caddyfile can have other sites, and the operator can edit ours. So the gateway
  # has its own file, and an existing one stays.
  cd /etc/caddy
  rm -f Caddyfile.before-cesweb
  [ ! -f Caddyfile ] || cp -p Caddyfile Caddyfile.before-cesweb
  made=
  if [ ! -f cesweb.caddy ]; then
    made=1
    if head -1 Caddyfile 2>/dev/null | grep -q "^# Caddyfile for cesweb"; then
      mv Caddyfile cesweb.caddy   # from an older deploy
    else
      mv cesweb.caddy.new cesweb.caddy
    fi
  fi
  rm -f cesweb.caddy.new
  grep -qsxF "import /etc/caddy/cesweb.caddy" Caddyfile ||
    printf "\nimport /etc/caddy/cesweb.caddy\n" >> Caddyfile
  caddy validate --config /etc/caddy/Caddyfile || {
    mv -f Caddyfile.before-cesweb Caddyfile 2>/dev/null || rm -f Caddyfile
    [ -z "$made" ] || rm -f cesweb.caddy
    exit 1
  }

  chown -R root:root /opt/cesweb
  chmod 0755 /opt/cesweb
  find /opt/cesweb/src /opt/cesweb/node_modules -type d -exec chmod 0755 {} +
  find /opt/cesweb/src /opt/cesweb/node_modules -type f -exec chmod 0644 {} +
  chmod 0644 /opt/cesweb/package.json /opt/cesweb/cesweb.toml
  if [ -f /opt/cesweb/cesh ]; then chmod 0755 /opt/cesweb/cesh; fi
  if [ -f /opt/cesweb/src/server.js ]; then chmod 0755 /opt/cesweb/src/server.js; fi

  if [ -f /opt/cesweb/wallet.txt ]; then
    chown root:cesweb /opt/cesweb/wallet.txt
    chmod 0640 /opt/cesweb/wallet.txt
  fi

  chown -R cesweb:cesweb /opt/cesweb/cache
  chmod 0750 /opt/cesweb/cache

  systemctl daemon-reload
  systemctl enable cesweb
  systemctl restart cesweb
  systemctl reload caddy
  sleep 1
  systemctl is-active cesweb caddy
  curl -sf http://127.0.0.1:8088/healthz
'
echo
echo "==> done. https://$DOMAIN/healthz"
