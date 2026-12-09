# Rodela Check

Rodela Check is a post-quantum readiness scanner for Git repositories and Linux supply chains. It reads code and configuration, applies explainable checks, and reports what still depends on classical cryptography.

It is a scanner, not a certification. It does not modify the code it reads and it does not claim that a repository is post-quantum.

## Why it exists

Most current Linux distributions already use hybrid post-quantum key exchange for TLS and SSH. That part is moving quickly.

The harder part is authentication. Certificates, SSH host keys, package signing, kernel modules, Secure Boot and trust anchors still depend on RSA, ECDSA or Ed25519. Those signatures are the part a quantum computer can forge. Rodela Check focuses on that gap.

The working date for exposed systems is 2029, not 2035. NIST keeps 2030 and 2035 as the formal deadlines. Google, Cloudflare and Sigstore have adopted 2029 for authentication. The tool uses those calendars as profiles, not as promises.

## What it checks

The scanner has 30 checks in five families:

- `transport`: TLS versions, static RSA, TLS groups and old TLS libraries.
- `ssh`: OpenSSH versions, key exchange, host keys, CA signatures and user keys.
- `pki`: RSA, ECDSA, Ed25519, SHA-1 certificates and long-lived certificates.
- `deps`: Go, OpenSSL, GnuTLS, NSS, Java and Node.js versions.
- `linux-supply`: RPM, APT, AUR, kernel module signing, IMA/EVM, Secure Boot and crypto policies.

Run `rodelacheck checks list` for the exact IDs. Run `rodelacheck checks explain <id>` for the description, evidence and remediation of one check.

## Install

### Homebrew on macOS or Linux

```bash
brew tap rodela-ai/rodelacheck
brew trust --formula rodela-ai/rodelacheck/rodelacheck
brew install rodela-ai/rodelacheck/rodelacheck
rodelacheck version
```

Homebrew 6 asks for explicit trust in third-party taps. `brew trust` only trusts this formula.

### Arch Linux

```bash
yay -S rodelacheck-bin
rodelacheck version
```

The AUR package is `rodelacheck-bin`. It installs the release binary and verifies its SHA256.

### Debian and Ubuntu

Download the `.deb` for your architecture from the [latest release](https://github.com/rodela-ai/rodelacheck/releases/latest), then install it:

```bash
sudo dpkg -i rodelacheck_<version>_linux_amd64.deb
sudo apt-get -f install
rodelacheck version
```

The signed APT repository is not published yet. Use the release `.deb` until it is.

### Windows

Download `rodelacheck_<version>_windows_amd64.zip` from the latest release, verify the SHA256 with `checksums.txt`, unzip it and add the folder to `PATH`.

## Run your first scan

```bash
# Scan the current repository with the default profile
rodelacheck scan .

# Scan another directory
rodelacheck scan path/to/repository

# Only the files changed in a pull request
rodelacheck scan --diff origin/main...HEAD

# A commit, tag or branch without checkout
rodelacheck scan --rev v0.1.1
```

The default output is text. For automation, use JSON or SARIF. For a team report, use Markdown:

```bash
rodelacheck scan . --format json --output report.json
rodelacheck scan . --format sarif --output report.sarif
rodelacheck scan . --format markdown --output report.md
```

The Markdown report groups findings by check and includes evidence, confidence, remediation and references.

## Read the results

Each finding has a path, a line, a severity, a check ID, a message and the evidence that triggered it. The four severity levels are:

- `critical`: a known broken algorithm or immediate exposure.
- `high`: a clear dependency on cryptography that must be replaced.
- `medium`: a configuration or supply-chain risk.
- `low`: hygiene or debt.
- `info`: context without an immediate action.

Confidence describes the quality of the evidence, not the importance of the finding. A high-severity finding with low confidence still deserves a look.

Run `rodelacheck checks explain <id>` to see what the check means and how to fix it. If the team only reads one thing, read the `critical` and `high` findings first.

Use a baseline to stop old findings from hiding new ones:

```bash
rodelacheck scan . --write-baseline baseline.json
rodelacheck scan . --baseline baseline.json --fail-on high
```

`--fail-on high` returns exit code 1 when a high or critical finding is present. That is how the scanner fits into CI.

## Profiles

- `nist`: NIST IR 8547 and OMB M-26-15. Key establishment in 2030, signatures in 2031, retirement in 2035.
- `cnsa2`: NSA CNSA 2.0. New national security systems in 2027, legacy systems in 2030.
- `ai-resilience`: defence in depth against AI-assisted cryptanalysis. Highest practical level, hybrids, diversity and agility.
- `auth-2029`: authentication first. The 2029 calendar used by Google, Cloudflare and Sigstore.

```bash
rodelacheck scan . --profile auth-2029
```

## Configuration

Put a `rodelacheck.yaml` in the project root:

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

Unknown fields fail. Check IDs must exist. `checks` and `exclude` refine the profile without editing rules.

## Git mode

`rodelacheck scan .` detects a Git repository and reads only versioned files. It respects `.gitignore`. `--all` adds untracked files. `--rev` and `--diff` read Git objects directly, without a checkout.

The scanner uses the `git` binary and a sanitised environment. It does not run hooks, external filters, fsmonitor or any code from the scanned repository. If Git is not available, it falls back to directory mode.

## Verify a release

Every release publishes SHA256 checksums, a Sigstore bundle and an SLSA attestation. The commands are in [docs/install.md](docs/install.md#release-verification).

Package signatures for `.deb`, APT and AUR are still classical. The tool does not claim that they are post-quantum.

## Limits

- It is not a certification and does not prove that a repository is post-quantum.
- It does not auto-fix anything.
- It does not scan live hosts, firmware, `/etc`, `/boot` or the TPM.
- It does not execute code from the scanned repository.
- It does not find every cryptographic call inside compiled binaries or dynamic dependencies.
- Git mode needs Git 2.25 or later for `--rev` and `--diff`.

## Development

```bash
go test ./...
go vet ./...
go build -o bin/rodelacheck ./cmd/rodelacheck
./bin/rodelacheck scan . --fail-on none
```

To add a check, read [docs/extension-guide.md](docs/extension-guide.md).

## License

MIT. Copyright 2026 RODELA.AI.
