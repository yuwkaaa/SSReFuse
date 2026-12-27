#!/bin/sh
set -eu
python3 /proof/canary_server.py >/tmp/canary.log 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT
sleep 0.5
php /proof/vvveb_fixed_proof.php
echo "canary_hits:"
cat /tmp/canary_hits.log 2>/dev/null || true
