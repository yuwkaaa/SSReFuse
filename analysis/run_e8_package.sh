#!/usr/bin/env bash
# Build E8 anonymous replication package and verify offline reproduction from a
# clean extraction of the tarball. No network or API key is used.
set -euo pipefail
cd "$(dirname "$0")/.."
PY="${PYTHON_BIN:-/tmp/ssrefuse-venv/bin/python}"
LOG_DIR="analysis/transcripts"
mkdir -p "$LOG_DIR"
LOG="$LOG_DIR/2026-12-17-e8-package.log"

{
  echo "=== SSReFuse E8 replication package build and clean-room verification ==="
  date -u +"timestamp_utc=%FT%TZ"
  echo "commit=$(git rev-parse HEAD 2>/dev/null || echo unknown)"
  echo "command=analysis/build_costs.py; analysis/build_replication_package.py; extract + verify_offline.py"
  "$PY" analysis/build_costs.py
  "$PY" analysis/build_replication_package.py
  CLEAN="$(mktemp -d /tmp/ssrefuse-e8-clean.XXXXXX)"
  tar -xzf results/ssrefuse-replication-package.tar.gz -C "$CLEAN"
  "${PY}" "$CLEAN/replication-package/analysis/generate_tables.py" --root "$CLEAN/replication-package"
  "${PY}" "$CLEAN/replication-package/analysis/generate_figures.py" --root "$CLEAN/replication-package"
  "${PY}" "$CLEAN/replication-package/analysis/verify_offline.py" --root "$CLEAN/replication-package"
  echo "clean extraction: $CLEAN/replication-package"
  rm -rf "$CLEAN"
  echo "=== end ==="
} 2>&1 | tee "$LOG"
