#!/usr/bin/env bash
# Stand up a local CES node + cesweb v2 gateway with a sample static site and
# micro-tier Lua HTTP Compute Service for local browsing (`npm run live`).

set -euo pipefail

CES_DIR="${CES_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/build/debug}"
CES="$CES_DIR/ces"
CESH="$CES_DIR/cesh"
CESPORT="${CESPORT:-53830}"
RPCPORT="${RPCPORT:-53831}"
WEBPORT="${WEBPORT:-8088}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

[ -x "$CES" ] && [ -x "$CESH" ] || { echo "build CES first (need $CES and $CESH)"; exit 1; }
command -v node >/dev/null || { echo "node not found"; exit 1; }

WORK="$HERE/demo-work"
rm -rf "$WORK"
mkdir -p "$WORK/site" "$WORK/data" "$WORK/cache"
DATADIR="$WORK/data"
WALLET="$WORK/wallet.txt"

SP=""
WP=""
cleanup() {
  echo "stopping..."
  [ -n "$WP" ] && kill "$WP" 2>/dev/null || true
  [ -n "$SP" ] && kill "$SP" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

KP="$("$CES" --genkeypair 2>&1)"
PRIV="$(echo "$KP" | grep -i private | grep -oE '[0-9a-fA-F]{64}')"
PUB="$(echo "$KP" | grep -i public | grep -oE '[0-9a-fA-F]{64}')"
printf '00%s\n' "$PRIV" > "$WALLET"
"$CES" -d "$DATADIR" credit 1000000000000 "$PUB" >/dev/null 2>&1

cat > "$WORK/site/index.html" <<'HTML'
<!doctype html><html lang="en"><meta charset="utf-8">
<title>cesweb v2 local demo</title>
<body>
<h1>Hello from CES static files</h1>
<p>Served via cesweb v2 instant zero-price file cache.</p>
<p><a href="/service/hello@demo/">Try the Lua Compute Service</a> | <a href="/">Portal</a></p>
</body></html>
HTML

cat > "$WORK/hello.lua" <<'LUA'
local bufs = {}
ces.conn.set_listener({
  on_data = function(conn, data)
    local id = conn.id
    local acc = (bufs[id] or "") .. data
    bufs[id] = acc
    if not acc:find("\r\n\r\n", 1, true) then return end
    bufs[id] = nil
    local body = "<h1>Hello from a CES Compute Service</h1><p>20ms cold wake via cesh rpc lua_http.</p>"
    conn:write(
      "HTTP/1.1 200 OK\r\n" ..
      "Content-Type: text/html; charset=utf-8\r\n" ..
      "Cache-Control: public, max-age=10\r\n" ..
      "Content-Length: " .. #body .. "\r\n" ..
      "Connection: close\r\n\r\n" .. body
    )
    conn:close()
  end
})
ces.run()
LUA

echo "booting local CES node on 127.0.0.1:$CESPORT (rpc $RPCPORT)..."
"$CES" -d "$DATADIR" --port "$CESPORT" --rpcport "$RPCPORT" --mindiff 1 \
  --nopowengine --filestoremaxbytes 64000000 \
  --cesplexmount "/ces/file/1=builtin:file" \
  --cesplexmount "/ces/compute/1=builtin:compute" \
  --cesplexmount "/ces/lua/1=builtin:lua" \
  --computemaxinstances 8 --computeuser "" --webport 0 \
  > "$WORK/ces.log" 2>&1 &
SP=$!

for _ in $(seq 1 80); do
  "$CESH" -q --server "127.0.0.1:$CESPORT" ping >/dev/null 2>&1 && break
  sleep 0.2
  kill -0 "$SP" 2>/dev/null || { echo "server died:"; cat "$WORK/ces.log"; exit 1; }
done

"$CESH" --server "127.0.0.1:$CESPORT" -r "$WALLET" keyname register demo >/dev/null
"$CESH" --server "127.0.0.1:$CESPORT" --rpc-port "$RPCPORT" -r "$WALLET" \
  file put "$WORK/site/index.html" "/p/site/index.html" --deposit 5000000 >/dev/null
"$CESH" --server "127.0.0.1:$CESPORT" --rpc-port "$RPCPORT" -r "$WALLET" \
  file put "$WORK/hello.lua" "hello.lua" --deposit 10000000 >/dev/null
"$CESH" --server "127.0.0.1:$CESPORT" --rpc-port "$RPCPORT" -r "$WALLET" \
  compute service create "hello@demo" --code "/h/$PUB/hello.lua" --deposit 20000000 >/dev/null

echo "starting cesweb v2 on 127.0.0.1:$WEBPORT..."
node "$HERE/src/server.js" \
  --listen "127.0.0.1:$WEBPORT" \
  --cesh "$CESH" \
  --wallet "$WALLET" \
  --cache-dir "$WORK/cache" \
  --nodes "127.0.0.1:$CESPORT" \
  > "$WORK/web.log" 2>&1 &
WP=$!
sleep 1

echo
echo "  Portal  : http://127.0.0.1:$WEBPORT/"
echo "  Health  : http://127.0.0.1:$WEBPORT/healthz"
echo "  Service : http://127.0.0.1:$WEBPORT/@demo/hello/"
echo "  Static  : http://127.0.0.1:$WEBPORT/p/site/"
echo
wait "$WP"
