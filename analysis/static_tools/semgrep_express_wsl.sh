#!/usr/bin/env bash
# Run the pinned upstream semgrep/semgrep-rules SSRF pack on the six-route
# Express control app (same rule list used for D1/D2/D4/D5).
set -euo pipefail
ROOT="${SSREFUSE_REPO:-$(cd "$(dirname "$0")/../.." && pwd)}"
RULES="/tmp/semgrep-rules"
BIN="/tmp/ssrefuse-venv/bin/semgrep"
OUT="$ROOT/analysis/static_baselines/express_control/semgrep_upstream_raw.json"
mkdir -p "$(dirname "$OUT")"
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
cd "$ROOT"
"$BIN" --json --quiet "${ARGS[@]}" \
  "analysis/static_baselines/express_control/app.js" > "$OUT"
echo "rules_commit=$(git -c safe.directory="$RULES" -C "$RULES" rev-parse HEAD)"
echo "configs=${#ARGS[@]}"
echo "wrote analysis/static_baselines/express_control/semgrep_upstream_raw.json"
