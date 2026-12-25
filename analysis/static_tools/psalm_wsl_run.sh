#!/usr/bin/env bash
set -euo pipefail
export LD_LIBRARY_PATH=/tmp/phproot/usr/lib/x86_64-linux-gnu
export PSALM_PHAR=/tmp/phptools/psalm.phar
ROOT="${SSREFUSE_REPO:-$(cd "$(dirname "$0")/../.." && pwd)}"
mkdir -p "$ROOT/analysis/static_baselines/psalm"
# Use a wrapper php that includes the extracted extensions' ini without the
# missing openssl.so line.
cat > /tmp/phptools/php.ini <<'EOF'
extension_dir=/tmp/phproot/usr/lib/php/20240924
extension=phar.so
extension=tokenizer.so
extension=ctype.so
extension=fileinfo.so
extension=iconv.so
extension=posix.so
extension=readline.so
extension=sockets.so
extension=xml.so
extension=dom.so
extension=simplexml.so
extension=mbstring.so
extension=curl.so
memory_limit=2G
EOF
mkdir -p /tmp/phptools/bin
cat > /tmp/phptools/bin/php <<'EOF'
#!/usr/bin/env bash
exec /tmp/phproot/usr/bin/php8.4 -c /tmp/phptools/php.ini "$@"
EOF
chmod +x /tmp/phptools/bin/php
export PATH=/tmp/phptools/bin:$PATH
bash "$ROOT/analysis/static_tools/run_psalm.sh" \
  "$ROOT/corpus/labs/php_ssrf/app.php" \
  "$ROOT/analysis/static_baselines/psalm/d1_php_raw.json"
bash "$ROOT/analysis/static_tools/run_psalm.sh" \
  "$ROOT/corpus/heldout/d2/php_importer/index.php" \
  "$ROOT/analysis/static_baselines/psalm/d2_php_raw.json"
ls -l "$ROOT/analysis/static_baselines/psalm/"
