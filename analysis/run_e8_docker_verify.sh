#!/usr/bin/env bash
# Run the replication package offline verification inside a fresh networkless
# bench container (no repository mount except the extracted package read-only).
set -euo pipefail
cd "$(dirname "$0")/.."
LOG="analysis/transcripts/2026-12-18-e8-docker-clean.log"
{
  echo "=== SSReFuse E8 clean-container verification ==="
  date -u +"timestamp_utc=%FT%TZ"
  echo "command=extract results/ssrefuse-replication-package.tar.gz into temp dir; docker run --network none ... verify_offline.py"
  CLEAN="$(mktemp -d /tmp/e8-docker.XXXXXX)"
  tar -xzf results/ssrefuse-replication-package.tar.gz -C "$CLEAN"
  docker run --rm --network none --entrypoint sh \
    -v "$CLEAN:/pkg:ro" ssrefuse-bench:local -c \
    'cp -r /pkg/replication-package /tmp/pkg && cd /tmp/pkg && python analysis/generate_tables.py --root . && python analysis/generate_figures.py --root . && python analysis/verify_offline.py --root .'
  rm -rf "$CLEAN"
  echo "=== end ==="
} 2>&1 | tee "$LOG"
