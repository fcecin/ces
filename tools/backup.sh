#!/bin/bash
# Backup CES server snapshot files from Hetzner.
# Copies the latest .snapshot files from each store.
# Safe to run while the server is running — snapshots are
# written atomically (temp file + rename).

set -e

SERVER="root@65.21.135.25"
REMOTE_DATA="/opt/ces/data"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
LOCAL_BACKUP="$SCRIPT_DIR/../local/backups"

mkdir -p "$LOCAL_BACKUP"

TIMESTAMP=$(date -u +%Y%m%d_%H%M%S)
DEST="$LOCAL_BACKUP/$TIMESTAMP"

echo "Backing up CES snapshots to $DEST ..."

# Copy the latest snapshot of each table of the ledger
for store in accounts assets aliases keynames; do
  mkdir -p "$DEST/$store"
  # Find the latest .snapshot file (by name, they're timestamp-ordered)
  LATEST=$(ssh "$SERVER" "ls -1 $REMOTE_DATA/$store/*.snapshot 2>/dev/null | tail -1")
  if [ -z "$LATEST" ]; then
    echo "  $store: no snapshot found, skipping"
    continue
  fi
  echo "  $store: $LATEST"
  rsync -az "$SERVER:$LATEST" "$DEST/$store/"
done

# Also grab the server config. The private key of the server is in another file
# (server_key_file), and it does not come along.
rsync -az "$SERVER:/opt/ces/server.toml" "$DEST/"

echo "Done. Backup at: $DEST"
echo "NOT in this backup: the private key of the server (server_key_file in"
echo "server.toml) and the files of the users (cesfilestore). Keep a copy of the key"
echo "in a safe place: without it, nobody can bring this server back."
ls -lhR "$DEST"
