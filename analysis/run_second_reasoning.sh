#!/usr/bin/env bash
# Run the second reasoning-enabled model check on D2/D4 and keep a transcript.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${UA_PY_PATH:?set UA_PY_PATH to a browser-headers ua.py}"
LOG_DIR="analysis/transcripts"
mkdir -p "$LOG_DIR"
LOG="$LOG_DIR/${LOG_NAME:-2026-12-26-second-reasoning.log}"

{
  echo "=== SSReFuse second reasoning-enabled model check ==="
  date -u +"timestamp_utc=%FT%TZ"
  echo "commit=$(git rev-parse HEAD 2>/dev/null || echo unknown)"
  echo "command=python -u analysis/second_reasoning_runner.py $*"
  python -u analysis/second_reasoning_runner.py "$@"
  echo
  echo "=== end ==="
} 2>&1 | tee "$LOG"
