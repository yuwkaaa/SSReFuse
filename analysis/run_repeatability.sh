#!/usr/bin/env bash
# E4 repeatability run: 3 fresh cache-disabled repeats of two LLM methods on
# the corrected 66-variant paired inventory set, followed by summary/statistics.
set -euo pipefail
cd "$(dirname "$0")/.."
PY="${PYTHON_BIN:-/tmp/ssrefuse-venv/bin/python}"
LOG_DIR="analysis/transcripts"
mkdir -p "$LOG_DIR"
LOG="$LOG_DIR/2026-12-17-e4-repeatability.log"

{
  echo "=== SSReFuse E4 repeatability ==="
  date -u +"timestamp_utc=%FT%TZ"
  echo "commit=$(git rev-parse HEAD 2>/dev/null || echo unknown)"
  echo "command=analysis/repeatability_runner.py --repeats 3 --workers 4 --only both"
  "$PY" analysis/repeatability_runner.py --repeats 3 --workers 4 --only both
  echo
  echo "--- summary ---"
  "$PY" analysis/repeatability_summary.py
  echo
  echo "--- statistics ---"
  "$PY" analysis/statistical_analysis.py
  echo
  echo "=== end ==="
} 2>&1 | tee "$LOG"
