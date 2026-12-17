#!/usr/bin/env bash
# Run E1 and E2 offline and keep a transcript under analysis/transcripts/.
set -euo pipefail
cd "$(dirname "$0")/.."
PY="${PYTHON_BIN:-/tmp/ssrefuse-venv/bin/python}"
LOG_DIR="analysis/transcripts"
mkdir -p "$LOG_DIR"
LOG="$LOG_DIR/2026-12-17-e1-e2.log"

{
  echo "=== SSReFuse E1/E2 run ==="
  date -u +"timestamp_utc=%FT%TZ"
  echo "commit=$(git rev-parse HEAD 2>/dev/null || echo unknown)"
  echo "python=$("$PY" --version 2>&1)"
  echo "command=analysis/e1_integrity.py && analysis/compute_metrics.py"
  echo
  "$PY" analysis/e1_integrity.py
  echo
  "$PY" analysis/compute_metrics.py
  echo
  echo "=== end ==="
} 2>&1 | tee "$LOG"
