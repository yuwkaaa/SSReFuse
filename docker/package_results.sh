#!/usr/bin/env bash
# Build the submission artifact under results/ (gitignored on purpose).
# Pass --anonymous to omit the local commit hash and Git metadata for a
# double-anonymous review copy. For the structured anonymous replication
# package use analysis/build_replication_package.py instead.
set -euo pipefail
cd "$(dirname "$0")/.."
ANONYMOUS=0
for arg in "$@"; do
  case "$arg" in
    --anonymous) ANONYMOUS=1 ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done
mkdir -p results

{
  if [[ "$ANONYMOUS" -eq 1 ]]; then
    echo "anonymous package: local commit metadata omitted"
  else
    echo "commit $(git rev-parse HEAD 2>/dev/null || echo unknown)"
  fi
  echo "generated $(date -u +%FT%TZ)"
  image="${SSREFUSE_IMAGE:-ssrefuse-bench:local}"
  if docker image inspect "$image" >/dev/null 2>&1; then
    echo "versions_from $image"
    docker run --rm --entrypoint sh "$image" -c '
      echo "python $(python --version 2>&1)"
      echo "semgrep $(semgrep --version 2>&1)"
      echo "node $(node --version 2>&1)"
      echo "php $(php --version 2>&1 | head -1)"
    '
  else
    echo "versions_from host (bench image not built)"
    echo "python $(python3 --version 2>&1 || true)"
    echo "semgrep $(semgrep --version 2>&1 || echo not-on-path)"
    echo "node $(node --version 2>&1 || echo not-on-path)"
    echo "php $(php --version 2>&1 | head -1 || echo not-on-path)"
  fi
} > results/MANIFEST.txt

tar -czf results/ssrefuse-results.tar.gz \
  results/MANIFEST.txt results/report.md \
  results/probe/result.json results/probe/access.jsonl \
  results/static-runs.json results/sink-inventory.json \
  results/llm-judgements.json results/judge \
  results/leakage.json results/cve-static.json results/extension-results.json \
  results/patch-diff.json results/waf-extension.json \
  corpus/realworld/cve2026/static-results.json \
  corpus/realworld/cve2026/dynamic-results.json \
  corpus/realworld/cve2026/extension-results.json \
  corpus/realworld/cve2026/patch-diff-results.json \
  corpus/realworld/cve2026/rebind-results.json \
  corpus/realworld/cve2026/agent-fallback-results.json \
  corpus/realworld/cve2026/arm-e-results.json \
  corpus/robustness/results.json \
  corpus/extensions/waf/results.json \
  corpus/baselines/README.md \
  corpus/baselines/semgrep-official-results.json \
  corpus/baselines/whole-file-results.json \
  corpus/baselines/whole-file-all-results.json \
  corpus/baselines/keep-comments-results.json \
  corpus/baselines/rounds-1-results.json \
  corpus/baselines/context-ablation-results.json \
  corpus/baselines/arm-e-lab-results.json

sha256sum results/ssrefuse-results.tar.gz | tee results/ssrefuse-results.tar.gz.sha256
tar -tzf results/ssrefuse-results.tar.gz | wc -l
