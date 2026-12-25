#!/usr/bin/env bash
# Run the D4 multi-file static detectors and save a transcript.
set -euo pipefail
cd "$(dirname "$0")/.."
LOG_DIR="analysis/transcripts"
mkdir -p "$LOG_DIR"
LOG="$LOG_DIR/2026-12-26-d4-static.log"

{
  echo "=== SSReFuse D4 multi-file static detectors ==="
  date -u +"timestamp_utc=%FT%TZ"
  echo "commit=$(git rev-parse HEAD 2>/dev/null || echo unknown)"
  echo "command=./docker/run.sh python corpus/heldout/run_d4.py static"
  ./docker/run.sh python corpus/heldout/run_d4.py static
  echo
  echo "=== end ==="
} 2>&1 | tee "$LOG"
