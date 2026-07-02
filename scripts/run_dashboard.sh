#!/usr/bin/env bash

set -euo pipefail

HOST="0.0.0.0"
PORT="8000"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --host)
      HOST="${2:?Missing value for --host}"
      shift 2
      ;;
    --port)
      PORT="${2:?Missing value for --port}"
      shift 2
      ;;
    -h|--help)
      cat <<'EOF'
Usage: bash scripts/run_dashboard.sh [--host HOST] [--port PORT]

Launches the Agent Auditor FastAPI dashboard locally.
EOF
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 1
      ;;
  esac
done

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

exec uv run python -m uvicorn app.fast_api_app:app --host "$HOST" --port "$PORT"