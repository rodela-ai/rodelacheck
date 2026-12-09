# Installation

Phase 1 channels:

1. Debian and Ubuntu with `.deb` and the APT repository.
2. Arch Linux with AUR `rodelacheck-bin`.
3. macOS and Linux with Homebrew.
4. Windows with the release zip.

Chocolatey is documented in `docs/chocolatey-phase2.md` and is not published in v0.1.0.

## Debian and Ubuntu

### `.deb` package

```bash
sudo dpkg -i rodelacheck_0.1.0_linux_amd64.deb
sudo apt-get -f install
rodelacheck version
```

The package installs `/usr/bin/rodelacheck`, the licence and documentation under `/usr/share/doc/rodelacheck`. It declares `git` as a dependency and `ca-certificates` as a recommendation.

### APT repository

The repository is published at:

```text
https://rodela-ai.github.io/rodelacheck/apt
```

The public key is published as `rodelacheck-archive-keyring.gpg` after the signing GPG key is configured. Until that key exists, do not use the repository.

```bash
curl -fsSL https://rodela-ai.github.io/rodelacheck/apt/rodelacheck-archive-keyring.gpg \
  | sudo gpg --dearmor -o /usr/share/keyrings/rodelacheck.gpg
echo "deb [signed-by=/usr/share/keyrings/rodelacheck.gpg] https://rodela-ai.github.io/rodelacheck/apt stable main" \
  | sudo tee /etc/apt/sources.list.d/rodelacheck.list
sudo apt update
sudo apt install rodelacheck
```

APT signing is classical. Debian 13 verifies with Sequoia over nettle, without PQC by default; Ubuntu uses OpenSSL. Rodela Check does not claim that this repository uses post-quantum signatures.

### Build from source

```bash
git clone https://github.com/rodela-ai/rodelacheck.git
cd rodelacheck
make build
sudo install -Dm755 bin/rodelacheck /usr/local/bin/rodelacheck
```

Go 1.23.4 or later. The project does not require CGO.

## Arch Linux

```bash
yay -S rodelacheck-bin
# or
paru -S rodelacheck-bin
rodelacheck version
```

The PKGBUILD is in `packaging/aur/PKGBUILD`. It uses the release binaries and verifies their SHA256. Publishing to AUR requires an SSH key registered on the AUR account. Without that key, the package is not published and the goal stops to request it.

## Homebrew

```bash
brew tap rodela-ai/rodelacheck
brew trust --formula rodela-ai/rodelacheck/rodelacheck
brew install rodela-ai/rodelacheck/rodelacheck
rodelacheck version
```

The formula is in `packaging/homebrew/rodelacheck.rb`. It downloads the macOS Intel, macOS Apple Silicon, Linux amd64 and Linux arm64 binaries and verifies each SHA256. `brew trust` is required because Homebrew 6 requires explicit trust for third-party taps.

The formula is rendered with `packaging/homebrew/render.sh` from `checksums.txt`. Automatic tap updates need a token with write access to `rodela-ai/homebrew-rodelacheck`.

## Windows

1. Download `rodelacheck_0.1.0_windows_amd64.zip` from GitHub Releases.
2. Verify the SHA256 with `rodelacheck_0.1.0_checksums.txt`.
3. Unzip it to a stable folder.
4. Add that folder to `PATH`.
5. Run `rodelacheck version`.

Chocolatey is phase 2.

## Release verification

```bash
cosign verify-blob \
  --bundle rodelacheck_0.1.0_checksums.txt.sigstore.json \
  --certificate-identity-regexp 'https://github.com/rodela-ai/rodelacheck/.github/workflows/release.yml@refs/tags/v.*' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  rodelacheck_0.1.0_checksums.txt

gh attestation verify rodelacheck_0.1.0_linux_amd64.tar.gz \
  --repo rodela-ai/rodelacheck
```

The Sigstore bundle covers the checksum file. The SLSA attestation covers the tar.gz archives; `.deb`, the Windows zip and the checksums are verified with SHA256. `gh attestation verify` requires a recent GitHub CLI with the `attestation` command; upgrade `gh` if the subcommand is missing. Sigstore and SLSA do not cover distribution packages after installation.

## Requirements

1. Git 2.25 or later for `--rev` and `--diff`.
2. Linux, macOS or 64-bit Windows.
3. No network dependency during a scan.
4. No root permission to scan a repository.

## Uninstall

```bash
sudo apt remove rodelacheck
sudo dpkg -r rodelacheck
yay -Rns rodelacheck-bin
brew uninstall rodela-ai/rodelacheck/rodelacheck
```

On Windows, remove the folder and the `PATH` entry.

## Installation limits

1. Distribution package signatures are classical.
2. The APT repository is not signed until the GPG key is configured.
3. The Homebrew tap is not published until the repository and the release exist.
4. AUR is not published until the SSH key is registered.
5. Chocolatey is not part of v0.1.0.
