#!/bin/sh
# Print the versions that decide whether a measurement is allowed, then exec
# the requested command. No secrets are printed here.
set -eu

echo "ssrefuse container"
echo "  python:  $(python --version 2>&1)"
echo "  node:    $(node --version 2>&1)"
echo "  php:     $(php -r 'echo PHP_VERSION;' 2>&1)"
echo "  semgrep: $(semgrep --version 2>&1 | head -n 1)"
echo "  uid:gid: $(id -u):$(id -g)"
echo

exec "$@"
