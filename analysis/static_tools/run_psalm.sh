#!/usr/bin/env bash
# Run Psalm 7.51.1 taint analysis on one PHP file and save its JSON output.
# Usage: run_psalm.sh <target.php> <out.json>
# Requires: PHP >= 8.1 with dom/simplexml/xml/mbstring/phar and psalm.phar on PATH
# (or PSALM_PHAR=/path/to/psalm.phar).
set -euo pipefail
TARGET="$1"
OUT="$2"
PSALM="${PSALM_PHAR:-psalm.phar}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
cp "$TARGET" "$WORK/target.php"
cat > "$WORK/psalm.xml" <<'EOF'
<?xml version="1.0"?>
<psalm errorLevel="1" resolveFromConfigFile="true" findUnusedCode="false" findUnusedVariablesAndParams="false">
  <projectFiles>
    <directory name="." />
  </projectFiles>
</psalm>
EOF
cd "$WORK"
php "$PSALM" --taint-analysis --no-cache --output-format=json \
  --config="$WORK/psalm.xml" "$WORK/target.php" > "$OUT" 2> "$WORK/stderr.txt" || true
# Psalm prints a PHP startup/preamble warning before the JSON array on some builds.
python3 - "$OUT" <<'PY'
import sys
from pathlib import Path
p = Path(sys.argv[1])
text = p.read_text(encoding="utf-8", errors="replace")
idx = text.find("[")
if idx > 0:
    p.write_text(text[idx:], encoding="utf-8")
PY
