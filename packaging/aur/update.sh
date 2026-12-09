#!/usr/bin/env bash
set -euo pipefail

version="${1:?usage: update.sh <version> [checksums file] [pkgbuild output] [template]}"
checksums="${2:-dist/rodelacheck_${version}_checksums.txt}"
pkgbuild="${3:-packaging/aur/PKGBUILD}"
template="${4:-packaging/aur/PKGBUILD.tmpl}"

if [[ ! -f "$checksums" ]]; then
  echo "error: checksums file not found: $checksums" >&2
  exit 1
fi

sha_for() {
  local name="$1"
  awk -v name="$name" '$2 == name { print $1; found=1 } END { exit found ? 0 : 1 }' "$checksums"
}

sha_amd64="$(sha_for "rodelacheck_${version}_linux_amd64.tar.gz")"
sha_arm64="$(sha_for "rodelacheck_${version}_linux_arm64.tar.gz")"

sed \
  -e "s/__VERSION__/${version}/g" \
  -e "s/REPLACE_WITH_SHA256_X86_64/${sha_amd64}/" \
  -e "s/REPLACE_WITH_SHA256_AARCH64/${sha_arm64}/" \
  "$template" > "$pkgbuild"

if command -v makepkg >/dev/null 2>&1; then
  (cd "$(dirname "$pkgbuild")" && makepkg --printsrcinfo > .SRCINFO)
  echo "generated .SRCINFO"
fi

echo "updated $pkgbuild for rodelacheck ${version}"
