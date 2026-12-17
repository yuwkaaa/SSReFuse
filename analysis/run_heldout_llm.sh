#!/usr/bin/env bash
# Run the E3 D2 LLM arms (whole-file baseline + guard-aware judge) and keep a transcript.
set -euo pipefail
cd "$(dirname "$0")/.."
LOG_DIR="analysis/transcripts"
mkdir -p "$LOG_DIR"
LOG="$LOG_DIR/2026-12-17-d2-llm.log"

{
  echo "=== SSReFuse E3 D2 LLM arms ==="
  date -u +"timestamp_utc=%FT%TZ"
  echo "commit=$(git rev-parse HEAD 2>/dev/null || echo unknown)"
  echo "command=./docker/run.sh --network python corpus/heldout/run_heldout.py llm --only both"
  ./docker/run.sh --network python corpus/heldout/run_heldout.py llm --only both
  echo
  echo "=== end ==="
} 2>&1 | tee "$LOG"
