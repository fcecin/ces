# Sourced by every dicedemo script. Defines shared paths and ports.
# Hardcoded `..` for the binaries — assumes scripts are run from
# inside dicedemo/ on a project tree that's been built via:
#   ./build.sh debug

DEMO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE="${DEMO_DIR}/workspace"
DATA_DIR="${WORKSPACE}/data"
WALLET="${WORKSPACE}/wallet.txt"
SERVER_LOG="${WORKSPACE}/server.log"
SERVER_PID="${WORKSPACE}/server.pid"
ENV_FILE="${WORKSPACE}/env.sh"

CES_ROOT="$(cd "${DEMO_DIR}/.." && pwd)"
CES_BIN="${CES_ROOT}/build/debug/ces"
CESH_BIN="${CES_ROOT}/build/debug/cesh"
DICE_LUA="${CES_ROOT}/extensions/dice.lua"

CES_PORT=53830
CES_RPC_PORT=53831

# Detach from any ambient cesh wallet — the demo manages its own.
unset CESH_WALLET

# Auto-load SERVER_PRIV / SERVER_PUB once 01-setup.sh has run.
if [ -f "${ENV_FILE}" ]; then
  . "${ENV_FILE}"
fi

# True while our server runs. After a reboot the pid in the file can belong to
# another program, so look at the data directory that the process runs with.
server_alive() {
  [ -f "${SERVER_PID}" ] || return 1
  local pid
  pid="$(cat "${SERVER_PID}")"
  kill -0 "${pid}" 2>/dev/null || return 1
  [ ! -r "/proc/${pid}/cmdline" ] ||
    tr '\0' '\n' < "/proc/${pid}/cmdline" | grep -xF -- "${DATA_DIR}" >/dev/null
}
