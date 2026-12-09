#!/usr/bin/env bash
set -euo pipefail

version="${1:?usage: render.sh <version> [checksums file] [output file] [template]}"
checksums="${2:-dist/rodelacheck_${version}_checksums.txt}"
output="${3:-packaging/homebrew/rodelacheck.rb}"
template="${4:-packaging/homebrew/rodelacheck.rb.tmpl}"

if [[ ! -f "$checksums" ]]; then
  echo "error: checksums file not found: $checksums" >&2
  exit 1
fi

sha_for() {
  local name="$1"
  awk -v name="$name" '$2 == name { print $1; found=1 } END { exit found ? 0 : 1 }' "$checksums"
}

sha_darwin_amd64="$(sha_for "rodelacheck_${version}_darwin_amd64.tar.gz")"
sha_darwin_arm64="$(sha_for "rodelacheck_${version}_darwin_arm64.tar.gz")"
sha_linux_amd64="$(sha_for "rodelacheck_${version}_linux_amd64.tar.gz")"
sha_linux_arm64="$(sha_for "rodelacheck_${version}_linux_arm64.tar.gz")"

sed \
  -e "s/__VERSION__/${version}/g" \
  -e "s/REPLACE_WITH_SHA256_DARWIN_AMD64/${sha_darwin_amd64}/" \
  -e "s/REPLACE_WITH_SHA256_DARWIN_ARM64/${sha_darwin_arm64}/" \
  -e "s/REPLACE_WITH_SHA256_LINUX_AMD64/${sha_linux_amd64}/" \
  -e "s/REPLACE_WITH_SHA256_LINUX_ARM64/${sha_linux_arm64}/" \
  "$template" > "$output"

echo "rendered $output for rodelacheck ${version}"
