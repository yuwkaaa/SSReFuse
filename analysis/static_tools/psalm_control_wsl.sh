#!/usr/bin/env bash
set -euo pipefail
export LD_LIBRARY_PATH=/tmp/phproot/usr/lib/x86_64-linux-gnu
export PSALM_PHAR=/tmp/phptools/psalm.phar
export PATH=/tmp/phptools/bin:$PATH
ROOT="${SSREFUSE_REPO:-$(cd "$(dirname "$0")/../.." && pwd)}"
bash "$ROOT/analysis/static_tools/run_psalm.sh" \
  "$ROOT/analysis/static_baselines/psalm/control.php" \
  "$ROOT/analysis/static_baselines/psalm/control_raw.json"
