#!/usr/bin/env bash
# Run the D4 multi-file held-out LLM arms and keep a transcript.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${UA_PY_PATH:?set UA_PY_PATH to a browser-headers ua.py}"
LOG_DIR="analysis/transcripts"
mkdir -p "$LOG_DIR"
LOG="$LOG_DIR/${LOG_NAME:-2026-12-26-d4-llm.log}"

{
  echo "=== SSReFuse D4 multi-file LLM arms ==="
  date -u +"timestamp_utc=%FT%TZ"
  echo "commit=$(git rev-parse HEAD 2>/dev/null || echo unknown)"
  echo "command=python analysis/d4_multifile_runner.py $*"
  python -u analysis/d4_multifile_runner.py "$@"
  echo
  echo "=== end ==="
} 2>&1 | tee "$LOG"
