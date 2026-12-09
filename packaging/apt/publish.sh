#!/usr/bin/env bash
set -euo pipefail

dist="${1:-dist}"
repo="${2:-public/apt}"
suite="stable"
component="main"
origin="RODELA.AI"
label="rodelacheck"

if ! command -v apt-ftparchive >/dev/null 2>&1; then
  echo "error: apt-ftparchive is required (install apt-utils)" >&2
  exit 1
fi
if ! command -v dpkg-deb >/dev/null 2>&1; then
  echo "error: dpkg-deb is required (install dpkg)" >&2
  exit 1
fi

if [[ "${APT_REQUIRE_SIGNATURE:-0}" == "1" && -z "${APT_GPG_KEY_ID:-}" ]]; then
  echo "error: APT_REQUIRE_SIGNATURE=1 but APT_GPG_KEY_ID is not set" >&2
  exit 1
fi

shopt -s nullglob
debs=("$dist"/*.deb)
if [[ ${#debs[@]} -eq 0 ]]; then
  echo "error: no .deb files in $dist" >&2
  exit 1
fi

if [[ -d "$repo" ]]; then
  echo "error: $repo already exists; remove it explicitly before publishing" >&2
  exit 1
fi

mkdir -p "$repo/dists/$suite/$component"

for deb in "${debs[@]}"; do
  arch="$(dpkg-deb -f "$deb" Architecture)"
  mkdir -p "$repo/pool/$component/r/rodelacheck/$arch"
  cp "$deb" "$repo/pool/$component/r/rodelacheck/$arch/"
done

for archdir in "$repo"/pool/$component/r/rodelacheck/*; do
  arch="$(basename "$archdir")"
  mkdir -p "$repo/dists/$suite/$component/binary-$arch"
  (
    cd "$repo"
    apt-ftparchive packages "pool/$component/r/rodelacheck/$arch" \
      > "dists/$suite/$component/binary-$arch/Packages"
  )
  gzip -kf "$repo/dists/$suite/$component/binary-$arch/Packages"
done

cat > "$repo/apt-ftparchive.conf" <<EOF
APT::FTPArchive::Release {
  Origin "${origin}";
  Label "${label}";
  Suite "${suite}";
  Codename "${suite}";
  Architectures "amd64 arm64";
  Components "${component}";
  Description "Rodela Check APT repository";
};
EOF

apt-ftparchive -c "$repo/apt-ftparchive.conf" release "$repo/dists/$suite" > "$repo/dists/$suite/Release"
rm -f "$repo/apt-ftparchive.conf"

if [[ -n "${APT_GPG_KEY_ID:-}" ]]; then
  gpg --batch --yes --armor --export "$APT_GPG_KEY_ID" > "$repo/rodelacheck-archive-keyring.gpg"
  test -s "$repo/rodelacheck-archive-keyring.gpg"
  gpg --batch --yes --armor --detach-sign --local-user "$APT_GPG_KEY_ID" \
    -o "$repo/dists/$suite/Release.gpg" "$repo/dists/$suite/Release"
  gpg --batch --yes --clearsign --local-user "$APT_GPG_KEY_ID" \
    -o "$repo/dists/$suite/InRelease" "$repo/dists/$suite/Release"
  echo "signed APT metadata with $APT_GPG_KEY_ID and exported the public key"
else
  echo "warning: APT_GPG_KEY_ID is not set; publishing unsigned metadata" >&2
fi

echo "APT repository ready in $repo"
