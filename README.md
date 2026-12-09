# Rodela Check

`rodelacheck` is a post-quantum readiness scanner for Git repositories and Linux supply chains. It reads code and configuration, applies explainable rules, and reports findings with evidence, confidence and remediation. It does not execute the scanned code, modify files or issue certifications.

## Why it exists

Hybrid key exchange is already the default in current distributions. The gap is authentication: TLS certificates, SSH host keys, package signing, kernel modules, Secure Boot and trust anchors. Rodela Check prioritises that gap and separates it from transport encryption.

The working date is 2029 for authentication, not 2035. Google, Cloudflare and Sigstore have adopted 2029; NIST keeps 2030 and 2035; the NSA asks for 2027 and 2030 for national security systems. Rodela Check uses those calendars as profiles, not as promises.

## Installation

Phase 1 covers Debian and Ubuntu, Arch Linux, Homebrew on macOS and Linux, and Windows through the release zip.

### Debian and Ubuntu with APT

```bash
curl -fsSL https://rodela-ai.github.io/rodelacheck/apt/rodelacheck-archive-keyring.gpg \
  | sudo gpg --dearmor -o /usr/share/keyrings/rodelacheck.gpg
echo "deb [signed-by=/usr/share/keyrings/rodelacheck.gpg] https://rodela-ai.github.io/rodelacheck/apt stable main" \
  | sudo tee /etc/apt/sources.list.d/rodelacheck.list
sudo apt update
sudo apt install rodelacheck
```

The APT repository is published after the signing GPG key is configured. Until then, use the release `.deb`:

```bash
sudo dpkg -i rodelacheck_0.1.0_linux_amd64.deb
sudo apt-get -f install
```

### Arch Linux with AUR

```bash
yay -S rodelacheck-bin
# or
paru -S rodelacheck-bin
```

The PKGBUILD lives in `packaging/aur/PKGBUILD`. Publishing to AUR requires an SSH key registered on the AUR account; without it, the package is prepared but not published.

### Homebrew on macOS and Linux

```bash
brew tap rodela-ai/rodelacheck
brew trust --formula rodela-ai/rodelacheck/rodelacheck
brew install rodela-ai/rodelacheck/rodelacheck
rodelacheck version
```

The tap is `rodela-ai/homebrew-rodelacheck`. The formula downloads the release binaries and verifies their SHA256. Homebrew 6 requires explicit trust for third-party taps; `brew trust` does that for one formula.

### Windows

Download `rodelacheck_0.1.0_windows_amd64.zip` from GitHub Releases, verify the SHA256 with `checksums.txt`, unzip it and add the folder to `PATH`. Chocolatey is phase 2 and is not published in v0.1.0.

### Verify a release

Each release publishes `rodelacheck_<version>_checksums.txt`, a Sigstore bundle and an SLSA attestation. To verify:

```bash
cosign verify-blob \
  --bundle rodelacheck_0.1.0_checksums.txt.sigstore.json \
  --certificate-identity-regexp 'https://github.com/rodela-ai/rodelacheck/.github/workflows/release.yml@refs/tags/v.*' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  rodelacheck_0.1.0_checksums.txt

gh attestation verify rodelacheck_0.1.0_linux_amd64.tar.gz \
  --repo rodela-ai/rodelacheck
```

The Sigstore bundle covers the checksum file. The SLSA attestation covers the tar.gz archives; `.deb`, the Windows zip and the checksums are verified with SHA256. `gh attestation verify` requires a recent GitHub CLI with the `attestation` command; upgrade `gh` if the subcommand is missing. Package signatures for `.deb`, APT and AUR remain classical. Rodela Check does not claim that those signatures are post-quantum.

## Usage

```bash
# Scan the current repository with the default profile
rodelacheck scan .

# auth-2029 profile and SARIF output for GitHub Code Scanning
rodelacheck scan . --profile auth-2029 --format sarif --output rodelacheck.sarif

# Only files changed in a pull request
rodelacheck scan --diff origin/main...HEAD --format json

# A specific commit or tag, without checkout
rodelacheck scan --rev v0.1.0 --format json

# List and explain checks
rodelacheck checks list
rodelacheck checks explain ssh.hostkey_no_mldsa
```

## Git mode

`rodelacheck scan .` detects the repository and analyses only versioned files. It respects `.gitignore`. `--all` adds untracked files. `--rev` reads a commit, tag or branch directly from Git objects, without checkout. `--diff` analyses only files changed between two revisions.

The backend uses the `git` binary with `ls-files`, `ls-tree` and `cat-file --batch`, `-z` arguments and a sanitised environment. It does not execute hooks, external filters, `fsmonitor` or code from the scanned repository. If Git is unavailable, the scanner falls back to directory mode; `--rev` and `--diff` fail with a clear error.

## Profiles

| Profile | Use | Dates |
| --- | --- | --- |
| `nist` | NIST IR 8547 and OMB M-26-15 | 2030 key establishment, 2031 signatures, 2035 retirement |
| `cnsa2` | NSA CNSA 2.0 | 2027 new systems, 2030 legacy |
| `ai-resilience` | Defence in depth against AI-assisted cryptanalysis | High level, hybrids, diversity and agility |
| `auth-2029` | Google, Cloudflare and Sigstore calendar | 2029 authentication |

`nist`, `cnsa2` and `ai-resilience` share all 30 checks because the rules are cross-cutting; the policy interpretation changes. `auth-2029` excludes the 6 dependency checks and keeps the 24 transport, SSH, PKI and Linux supply chain checks.

## Checks

v0.1.0 has exactly 30 checks in 5 families:

1. `transport`: TLS 1.0/1.1, TLS 1.2 without TLS 1.3, static RSA, groups without `X25519MLKEM768`, old OpenSSL and GnuTLS.
2. `ssh`: OpenSSH older than 10.0, `KexAlgorithms` without ML-KEM, host keys and CA without ML-DSA, `WarnWeakCrypto` disabled, classical SSH keys.
3. `pki`: RSA smaller than 3072 bits, ECDSA, Ed25519, SHA-1 certificates and classical certificates that cross 2030.
4. `deps`: Go, OpenSSL, GnuTLS, NSS, Java and Node.js older than the post-quantum minimum.
5. `linux-supply`: RPM without RPMv6 and ML-DSA, APT with classical signing, PKGBUILD with classical OpenPGP, kernel modules with RSA or ECDSA, `MODULE_SIG_FORCE` disabled, IMA/EVM with SHA-1, Secure Boot without ML-DSA and crypto policies without `:PQ`. Kernel checks only evaluate explicit options; a configuration fragment without the option is not interpreted as a default value.

The 30-rule limit is deliberate. CBOM, DNSSEC, VPN, Sigstore PQC and live host scanning are planned for v0.2.

## Output

- `text`: human-readable, with path, line, severity, ID, message and evidence.
- `json`: stable schema, sorted by path, line and check ID.
- `sarif`: valid SARIF 2.1.0 with rules and results.

All outputs are deterministic. `--fail-on` returns 1 when a finding is at or above the selected severity. `--baseline` hides known findings and `--write-baseline` saves them.

## Configuration

`rodelacheck.yaml` in the project root:

```yaml
profile: auth-2029
fail_on: high
ignore:
  - vendor/**
  - "**/*_test.go"
checks:
  - ssh.kex_no_mlkem
  - pki.cert_sha1
exclude:
  - deps.go_old
severity_overrides:
  pki.cert_expiry_2030: high
```

Unknown fields fail. Check IDs must exist. Profiles select checks by tag; `checks` and `exclude` refine the selection without editing rules.

## Limits

- It is not a certification. It does not claim that a repository is post-quantum.
- It does not auto-fix.
- It does not scan live hosts, firmware, `/etc`, `/boot` or the TPM.
- It does not execute code from the scanned repository.
- It does not detect every cryptographic use inside binaries or dynamic dependencies.
- APT, AUR and Homebrew package signatures remain classical.
- Git mode requires Git 2.25 or later for `--rev` and `--diff`.

## Development

```bash
go test ./...
go vet ./...
go build -o bin/rodelacheck ./cmd/rodelacheck
./bin/rodelacheck scan . --fail-on none
```

To add a check, see `docs/extension-guide.md`. To package, see `docs/install.md` and `packaging/`. The English article is in `article/en.md`; the Spanish version was removed under the all-English project rule.

## License

MIT. Copyright 2026 RODELA.AI.
