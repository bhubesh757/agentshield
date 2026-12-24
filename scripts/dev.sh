#!/usr/bin/env bash
# Local dev without Docker (owner: kenji). Starts three processes and stops them all on Ctrl-C:
#   backend   : backend/run_dev.py (meera; starts pgserver Postgres, migrates, seeds, uvicorn :8000)
#   mock-mcp  : started by run_dev.py itself on 127.0.0.1:$MOCK_PORT (default 9100)
#   dashboard : vite dev server on 127.0.0.1:5173 (proxies /v1, /health, /ready to :8000)
# NOTE: there is NO network isolation in this mode; mock-mcp is reachable on 127.0.0.1:$MOCK_PORT.
# The bypass guarantee only holds in the compose deployment (docs/deployment.md).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VENV="$ROOT/backend/.venv"
PY="$VENV/bin/python"

[[ -x "$PY" ]] || { echo "missing $VENV; create it: python3.11 -m venv backend/.venv && backend/.venv/bin/pip install -e 'backend[dev]'" >&2; exit 1; }
[[ -f "$ROOT/backend/run_dev.py" ]] || { echo "backend/run_dev.py not found (owner: meera)" >&2; exit 1; }
[[ -d "$ROOT/dashboard/node_modules" ]] || (cd "$ROOT/dashboard" && npm ci)

# The repo-root .env is COMPOSE config (service hostnames, APP_ENV=production by default, MCP_UPSTREAMS
# pointing at http://mock-mcp:9100/). It is deliberately NOT sourced here. This script is a local
# development runner, so development mode is explicit, not a silent default (D-032).
# run_dev.py generates a random JWT secret per run when JWT_SECRET is unset (D-032).
export APP_ENV=development
export MOCK_MCP_TOKEN="${MOCK_MCP_TOKEN:-dev-gateway-token}"
# 9100 is taken by an unrelated process on some laptops; use MOCK_PORT=9101 ./scripts/dev.sh then.
MOCK_PORT="${MOCK_PORT:-9100}"
echo "dev.sh: APP_ENV=development (local only, no network isolation)" >&2

pids=()
cleanup() {
  trap - INT TERM EXIT
  echo "stopping: ${pids[*]:-none}"
  for p in "${pids[@]:-}"; do
    [[ -n "$p" ]] || continue
    pkill -TERM -P "$p" 2>/dev/null || true   # e.g. npm -> vite child
    kill "$p" 2>/dev/null || true
  done
  wait 2>/dev/null || true
}
trap cleanup INT TERM EXIT

# run_dev.py serves the mock MCP in-process on MOCK_PORT and points the gateway at it (head fix P2-HEAD-1).
(cd "$ROOT/backend" && exec "$PY" run_dev.py --mock-port "$MOCK_PORT") &
pids+=($!)
(cd "$ROOT/dashboard" && exec npm run dev) &
pids+=($!)

echo "api http://127.0.0.1:8000  dashboard http://127.0.0.1:5173  mock-mcp http://127.0.0.1:$MOCK_PORT (Ctrl-C stops all)"
# Exit (and stop the others) as soon as any one process dies. (Portable: macOS ships bash 3.2, no wait -n.)
while :; do
  for p in "${pids[@]}"; do
    if ! kill -0 "$p" 2>/dev/null; then
      echo "process $p exited; shutting down the rest" >&2
      exit 1
    fi
  done
  sleep 2
done
