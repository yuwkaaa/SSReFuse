#!/usr/bin/env bash
# Run the pinned upstream semgrep/semgrep-rules SSRF rule pack on D4.
# Runs inside WSL where the pinned rules checkout and semgrep venv live.
set -euo pipefail
ROOT="${SSREFUSE_REPO:-$(cd "$(dirname "$0")/../.." && pwd)}"
RULES="/tmp/semgrep-rules"
BIN="/tmp/ssrefuse-venv/bin/semgrep"
OUT="$ROOT/results/heldout/d4/semgrep-upstream-raw.json"
mkdir -p "$(dirname "$OUT")"
CTRL_OUT="$ROOT/results/heldout/d4/semgrep-upstream-controls.json"
RULES_LIST=(
  "python/flask/security/injection/ssrf-requests.yaml"
  "python/django/security/injection/ssrf/ssrf-injection-requests.yaml"
  "python/django/security/injection/ssrf/ssrf-injection-urllib.yaml"
  "javascript/express/security/audit/express-ssrf.yaml"
  "javascript/apollo/security/apollo-axios-ssrf.yaml"
  "javascript/playwright/security/audit/playwright-goto-injection.yaml"
  "javascript/puppeteer/security/audit/puppeteer-goto-injection.yaml"
  "php/lang/security/php-ssrf.yaml"
  "php/wordpress-plugins/security/audit/wp-ssrf-audit.yaml"
)
ARGS=()
for rel in "${RULES_LIST[@]}"; do
  if [ -f "$RULES/$rel" ]; then
    ARGS+=(--config "$RULES/$rel")
  fi
done
# Match the D1/D2 rule list; the apollo path listed above is not present in
# the pinned checkout, so selected rules are recorded from the actual args.
"$BIN" --json --quiet "${ARGS[@]}" "$ROOT/corpus/heldout/d4" > "$OUT"
echo "rules_commit=$(git -C "$RULES" rev-parse HEAD)"
echo "configs=${#ARGS[@]}"
echo "wrote $OUT"
# Rule-pack positive controls on upstream fixtures, same fixtures as D1/D2.
CONTROLS=(
  "python/flask/security/injection/ssrf-requests.yaml|python/flask/security/injection/ssrf-requests.py"
  "javascript/express/security/audit/express-ssrf.yaml|javascript/express/security/audit/express-ssrf.ts"
  "php/lang/security/php-ssrf.yaml|php/lang/security/php-ssrf.php"
)
echo "[" > "$CTRL_OUT"
first=1
for pair in "${CONTROLS[@]}"; do
  rule="${pair%%|*}"; fixture="${pair##*|}"
  if [ ! -f "$RULES/$rule" ] || [ ! -f "$RULES/$fixture" ]; then
    continue
  fi
  tmp="$(mktemp)"
  "$BIN" --json --quiet --config "$RULES/$rule" "$RULES/$fixture" > "$tmp" || true
  if [ $first -eq 0 ]; then echo "," >> "$CTRL_OUT"; fi
  first=0
  python3 - "$rule" "$tmp" >> "$CTRL_OUT" <<'PY'
import json, sys
rule, path = sys.argv[1], sys.argv[2]
d = json.load(open(path, encoding="utf-8"))
print(json.dumps({"rule": rule, "findings": len(d.get("results", [])),
                  "errors": len(d.get("errors", []))}))
PY
  rm -f "$tmp"
done
echo "]" >> "$CTRL_OUT"
echo "wrote $CTRL_OUT"
