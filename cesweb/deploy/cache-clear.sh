#!/usr/bin/env bash
# Clear the cesweb v2 static file disk cache on a deployed host.
# Additive and safe: touches only /opt/cesweb/cache, never /opt/ces.
#
# Usage:
#   HOST=root@server bash cache-clear.sh

set -euo pipefail

HOST="${HOST:?set HOST=user@server}"
CACHE_DIR="${CACHE_DIR:-/opt/cesweb/cache}"
SERVICE="${SERVICE:-cesweb}"

case "$CACHE_DIR" in
  ""|/|/opt|/opt/ces|/opt/ces/*|/opt/cesweb|/root|/home|/etc|/var|/usr|/bin|/boot)
    echo "refusing CACHE_DIR='$CACHE_DIR' (unsafe target)" >&2; exit 1;;
esac
[ "${CACHE_DIR#/}" != "$CACHE_DIR" ] || { echo "CACHE_DIR must be absolute: '$CACHE_DIR'" >&2; exit 1; }

echo "==> clearing cesweb cache on $HOST ($CACHE_DIR)"
ssh -o BatchMode=yes "$HOST" -- bash -s -- "$SERVICE" "$CACHE_DIR" <<'EOF'
set -euo pipefail
SERVICE="$1"
CACHE_DIR="$2"
systemctl stop "$SERVICE"
rm -rf -- "$CACHE_DIR"
mkdir -p -- "$CACHE_DIR"
chown -R cesweb:cesweb "$CACHE_DIR"
chmod 0750 "$CACHE_DIR"
systemctl start "$SERVICE"
sleep 1
systemctl is-active "$SERVICE"
curl -sf http://127.0.0.1:8088/healthz
EOF
echo
echo "==> done."
