#!/usr/bin/env bash
# Run the Juice Shop SSRF proof in an internal, networkless Docker lab.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"
mkdir -p logs
: > logs/canary.log
: > logs/poc-result.txt

cleanup() {
  docker compose down -v --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT

# --abort-on-container-exit stops the lab when the PoC exits; --exit-code-from
# makes the script's status the PoC's status. The network is internal, so the
# Juice Shop container cannot reach the internet.
docker compose up --abort-on-container-exit --exit-code-from poc

echo
echo "Proof: $(pwd)/logs/poc-result.txt"
