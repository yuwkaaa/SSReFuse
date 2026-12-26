#!/usr/bin/env bash
# Run Psalm 7.51.1 taint analysis over the D4 PHP app (index + helpers) and
# save JSON output. Runs inside WSL with the self-contained PHP tree used for
# the D1/D2 Psalm baselines.
set -euo pipefail
export LD_LIBRARY_PATH=/tmp/phproot/usr/lib/x86_64-linux-gnu
export PSALM_PHAR=/tmp/phptools/psalm.phar
export PATH=/tmp/phptools/bin:$PATH
ROOT="${SSREFUSE_REPO:-$(cd "$(dirname "$0")/../.." && pwd)}"
OUT="$ROOT/analysis/static_baselines/psalm/d4_php_raw.json"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
cp "$ROOT/corpus/heldout/d4/php_dispatcher/index.php" "$WORK/"
cp "$ROOT/corpus/heldout/d4/php_dispatcher/url_policy.php" "$WORK/"
cp "$ROOT/corpus/heldout/d4/php_dispatcher/job_store.php" "$WORK/"
cat > "$WORK/psalm.xml" <<'EOF'
<?xml version="1.0"?>
<psalm errorLevel="1" resolveFromConfigFile="true" findUnusedCode="false" findUnusedVariablesAndParams="false">
  <projectFiles>
    <directory name="." />
  </projectFiles>
</psalm>
EOF
cd "$WORK"
php "$PSALM_PHAR" --taint-analysis --no-cache --output-format=json \
  --config="$WORK/psalm.xml" "$WORK/index.php" "$WORK/url_policy.php" "$WORK/job_store.php" \
  > "$OUT" 2> "$WORK/stderr.txt" || true
cat "$WORK/stderr.txt" >&2
python3 - "$OUT" <<'PY'
import sys
from pathlib import Path
p = Path(sys.argv[1])
text = p.read_text(encoding="utf-8", errors="replace")
idx = text.find("[")
if idx > 0:
    p.write_text(text[idx:], encoding="utf-8")
PY
echo "wrote $OUT"
