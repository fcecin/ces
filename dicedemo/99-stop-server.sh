#!/usr/bin/env bash
# Stop the demo server. Workspace is left intact for inspection.
set -euo pipefail
. "$(dirname "$0")/common.sh"

if [ ! -f "${SERVER_PID}" ]; then
  echo "no server.pid — nothing to stop."
  exit 0
fi
PID=$(cat "${SERVER_PID}")
if server_alive; then
  kill "${PID}"
  sleep 1
  if server_alive; then
    kill -9 "${PID}"
  fi
  echo "stopped pid ${PID}"
else
  echo "pid ${PID} not running"
fi
rm -f "${SERVER_PID}"
