#!/usr/bin/env bash
# Fetch the four D3 CVE revision pairs into corpus/realworld/_src (gitignored).
# Usage: UA="<browser User-Agent>" ./corpus/realworld/cve2026/fetch.sh [dest]
set -euo pipefail

DEST="${1:-corpus/realworld/_src}"
: "${UA:?set UA to a browser User-Agent before fetching}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$DEST"

fetch() {
  local url="$1" out="$2"
  curl -fsSL -A "$UA" -o "$out" "$url"
}

extract_tar() {
  local archive="$1" dest="$2" expected="$3"
  mkdir -p "$TMP/x"
  rm -rf "$TMP/x"/*
  tar -xf "$archive" -C "$TMP/x"
  local root
  root="$(find "$TMP/x" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
  rm -rf "$dest"
  mv "$root" "$dest"
  test -d "$dest" || { echo "missing $expected" >&2; exit 1; }
}

# PyPI sdists: mcp-atlassian 0.16.1/0.17.0 and sap-cloud-sdk 0.45.1/0.45.2.
for spec in "mcp-atlassian==0.16.1:mcp-atlassian-0.16.1" \
            "mcp-atlassian==0.17.0:mcp-atlassian-0.17.0" \
            "sap-cloud-sdk==0.45.1:sap-cloud-sdk-0.45.1" \
            "sap-cloud-sdk==0.45.2:sap-cloud-sdk-0.45.2"; do
  pkg="${spec%%:*}"
  name="${spec##*:}"
  rm -rf "$TMP/dl" && mkdir -p "$TMP/dl"
  python -m pip download --no-deps --no-binary :all: --dest "$TMP/dl" "$pkg"
  archive="$(find "$TMP/dl" -maxdepth 1 -type f | head -n 1)"
  extract_tar "$archive" "$DEST/$name" "$name"
done

# Firecrawl server tags v2.11.585 / v2.11.586.
for ver in 2.11.585 2.11.586; do
  fetch "https://github.com/firecrawl/firecrawl/archive/refs/tags/v${ver}.tar.gz" "$TMP/firecrawl-${ver}.tar.gz"
  extract_tar "$TMP/firecrawl-${ver}.tar.gz" "$DEST/firecrawl-v${ver}" "firecrawl-v${ver}"
done

# Next.js npm tarballs 15.5.15 / 15.5.16.
for ver in 15.5.15 15.5.16; do
  fetch "https://registry.npmjs.org/next/-/next-${ver}.tgz" "$TMP/next-${ver}.tgz"
  rm -rf "$TMP/nx" && mkdir -p "$TMP/nx"
  tar -xzf "$TMP/next-${ver}.tgz" -C "$TMP/nx"
  rm -rf "$DEST/next-${ver}"
  mv "$TMP/nx/package" "$DEST/next-${ver}"
done

# fast-mcp-telegram PyPI/GitHub tags 0.30.0 / 0.30.1.
for ver in 0.30.0 0.30.1; do
  fetch "https://github.com/leshchenko1979/fast-mcp-telegram/archive/refs/tags/${ver}.tar.gz" \
    "$TMP/fast-mcp-telegram-${ver}.tar.gz"
  extract_tar "$TMP/fast-mcp-telegram-${ver}.tar.gz" "$DEST/fast-mcp-telegram-${ver}" \
    "fast-mcp-telegram-${ver}"
done

# Typecho tags v1.3.0 / v1.3.1-rc.
for ver in v1.3.0 v1.3.1-rc; do
  fetch "https://github.com/typecho/typecho/archive/refs/tags/${ver}.tar.gz" \
    "$TMP/typecho-${ver}.tar.gz"
  extract_tar "$TMP/typecho-${ver}.tar.gz" "$DEST/typecho-${ver}" "typecho-${ver}"
done

# Vvveb tags 1.0.8.5 / 1.0.8.6.
for ver in 1.0.8.5 1.0.8.6; do
  fetch "https://github.com/givanz/Vvveb/archive/refs/tags/${ver}.tar.gz" \
    "$TMP/vvveb-${ver}.tar.gz"
  extract_tar "$TMP/vvveb-${ver}.tar.gz" "$DEST/vvveb-${ver}" "vvveb-${ver}"
done

# smallcode tags v1.0.2 / v1.1.0.
for ver in v1.0.2 v1.1.0; do
  fetch "https://github.com/Doorman11991/smallcode/archive/refs/tags/${ver}.tar.gz" \
    "$TMP/smallcode-${ver}.tar.gz"
  extract_tar "$TMP/smallcode-${ver}.tar.gz" "$DEST/smallcode-${ver}" "smallcode-${ver}"
done

echo "fetched D3 sources into $DEST"
