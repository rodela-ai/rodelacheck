# Rodela Check

Rodela Check is an algorithm-centric post-quantum readiness scanner. It reads source code, configuration, gateway definitions, Git repositories, text, and prompts, and reports which cryptographic algorithms each artifact uses.

It is not a certification. It is not a vulnerability scanner. It does not use dependency versions as evidence of algorithm usage.

Rodela Check is the reference implementation of the Rodela Post-Quantum Security Verification Catalog Standard, RPRS 0.1.

## What it does

- Finds algorithm identifiers in code, configuration, gateway definitions, Git content, text, and prompts.
- Normalizes each occurrence to a versioned algorithm catalog.
- Separates direct evidence from declared evidence and unknown coverage.
- Calculates a readiness level from 0 to 3, or unknown.
- Exports a CycloneDX 1.7 CBOM.
- Reports what was scanned and what was skipped.

## Install

### Homebrew on macOS or Linux

```bash
brew tap rodela-ai/rodelacheck
brew trust --formula rodela-ai/rodelacheck/rodelacheck
brew install rodela-ai/rodelacheck/rodelacheck
rodelacheck version
```

### Arch Linux

```bash
yay -S rodelacheck-bin
rodelacheck version
```

### Debian and Ubuntu

Download the `.deb` for your architecture from the [latest release](https://github.com/rodela-ai/rodelacheck/releases/latest), then install it:

```bash
sudo dpkg -i rodelacheck_0.3.3_linux_amd64.deb
sudo apt-get -f install
rodelacheck version
```

The signed APT repository is not published yet.

### Windows

Download `rodelacheck_0.3.3_windows_amd64.zip` from the latest release, verify the SHA256 with `rodelacheck_0.3.3_checksums.txt`, unzip it, and add the folder to `PATH`.

## First scan

```bash
# Scan the current repository
rodelacheck scan .

# Scan a directory
rodelacheck scan path/to/project

# Scan only the files changed in a pull request
rodelacheck scan --diff origin/main...HEAD

# Scan a commit, tag, or branch without checkout
rodelacheck scan --rev v0.3.3
```

The first scan needs the catalog:

```bash
rodelacheck db update
rodelacheck scan .
```

The default output is text. Findings come first, one after another, with status, severity, algorithm, file, line, commit, condition and evidence. The summary, inventory and coverage form a brief at the end. Text is colorized when stdout is a terminal; use `--color auto`, `--color always` or `--color never` to control it.

For files and automation:

```bash
rodelacheck scan . --format json --output report.json
rodelacheck scan . --format sarif --output report.sarif
rodelacheck scan . --format markdown --output report.md
rodelacheck scan . --format pdf --output report.pdf
rodelacheck scan . --format cbom --output cbom.json
```

`markdown` also accepts `md` as an alias. See [docs/reports.md](docs/reports.md) for the report structure and the reference to the RPRS explanation document.

## Read the result

Every report includes two references to RPRS 0.1:

- the readiness levels and evidence rules: `https://github.com/rodela-ai/rprs-catalog/blob/main/standard/RPRS-0.1.md#7-readiness-levels`
- the status semantics that explain why an algorithm is or is not post-quantum: `https://github.com/rodela-ai/rprs-catalog/blob/main/standard/RPRS-0.1.md#41-status-semantics-and-why-classical-is-not-post-quantum`

The text report uses square-bracket labels such as `[TARGET]`, `[LEVEL GUIDE]` and `[STATUS GUIDE]`. Findings are numbered one per occurrence, with `[STATUS]`, `[SEVERITY]`, `FILE`, `LINE`, `COMMIT`, `CONDITION` and `EVIDENCE`. The summary, inventory and coverage are in the brief at the end.

Each occurrence contains the algorithm, family, status, file path, line and column, the Git commit when the target is a repository, the evidence text, confidence, artifact type, and evidence kind. In a Git scan the header also shows the commit and its subject.

The evidence kinds are:

- `direct`: source code, configuration, gateway, or signature.
- `declared`: text or prompt. It does not raise the readiness level.
- `unknown`: not enough evidence.

The readiness levels are:

- `0`: classical or quantum-broken key establishment, or only classical signatures.
- `1`: at least one hybrid or post-quantum key establishment, with classical signatures. A classical fallback may remain.
- `2`: hybrid or post-quantum key establishment and at least one hybrid or post-quantum signature. A classical fallback may remain.
- `3`: post-quantum key establishment and signatures, with no classical fallback.
- `unknown`: not enough evidence, or only one side of the public-key pair was found.

A protocol, hash, or symmetric algorithm does not establish a public-key level. HQC and FN-DSA are candidates, not final standards.

## Algorithms and statuses

```bash
rodelacheck algorithms list
rodelacheck algorithms explain rsa
rodelacheck algorithms explain ml-kem-768
```

Statuses:

- `pqc`: a final post-quantum standard.
- `hybrid`: a hybrid construction.
- `classical`: a classical algorithm without a post-quantum component.
- `quantum-broken`: broken by a quantum computer.
- `classically-broken`: broken by classical cryptanalysis.
- `deprecated`: obsolete for current use.
- `weakened`: reduced margin, not necessarily broken.
- `acceptable`: no immediate action for this profile.
- `candidate`: selected or in development, not final.
- `unknown`: not enough evidence.

## Fail policy

`--fail-on` accepts:

- `none`;
- `classical`: fail when a classical or worse algorithm is found;
- `hybrid`: fail when a classical or weakened algorithm is found;
- `pqc`: fail when a non-PQC algorithm, including hybrid, is found;
- `unknown`: fail when an unknown occurrence is found;
- `0` to `3`: fail when the readiness level is below that value, or unknown.

The default is `classical`.

```bash
rodelacheck scan . --fail-on classical
```

## Configuration

Put `rodelacheck.yaml` in the project root:

```yaml
profile: nist
fail_on: classical
include_declared: false
ignore:
  - vendor/**
  - "**/*_test.go"
exclude_algorithms:
  - sha-1
```

`profile` is a label on the report. `include_declared` controls text and prompt scanning. `exclude_algorithms` removes specific algorithm IDs from the verdict and the report.

## Data and updates

The algorithm catalog is not embedded in the binary. It lives in the public Rodela catalog and is downloaded explicitly. Detection patterns are part of the tool.

Update the local catalog cache:

```bash
rodelacheck db update
rodelacheck db update --url https://github.com/rodela-ai/rprs-catalog/releases/latest/download/rprs-catalog-data.tar.gz
rodelacheck db info
rodelacheck db verify
```

`db update` downloads the catalog package, verifies `MANIFEST.yaml` and every file checksum, then replaces the cache atomically. Scans never download data. If the cache is absent or invalid, the scan fails with an instruction to update the catalog; there is no embedded catalog fallback. Set `RODELACHECK_CACHE` to choose a different cache directory.

To use a pinned local catalog without the cache:

```bash
rodelacheck scan . --data /path/to/catalog
```

The directory must contain `MANIFEST.yaml`, `VERSION` and `algorithms.yaml`. Detection patterns are embedded in the tool and are not loaded from the catalog package.

## Git mode

`rodelacheck scan .` reads versioned files and respects `.gitignore`. `--all` adds untracked files. `--rev` and `--diff` read Git objects without checkout. In all three cases the report shows the revision and subject in the header, and each finding shows its file, line, and commit. The scanner uses the `git` binary with a sanitized environment. It does not run hooks, filters, fsmonitor, or code from the scanned repository.

## Verify a release

Every release publishes SHA256 checksums, a Sigstore bundle, and a SLSA attestation. The commands are in [docs/install.md](docs/install.md#release-verification).

Package signatures for `.deb`, APT, and AUR are classical. The tool does not claim that they are post-quantum.

## Limits

- It is not a certification and does not prove that a repository is post-quantum.
- It does not auto-fix anything.
- It does not scan live hosts, firmware, `/etc`, `/boot`, or the TPM.
- It does not execute code from the scanned repository.
- It does not analyze compiled binaries or generate a full SBOM in this version.
- It does not use vulnerability feeds or dependency versions as algorithm evidence.
- Text and prompt findings are declared evidence, not runtime proof.

## Development

```bash
go test ./...
go vet ./...
go build -o bin/rodelacheck ./cmd/rodelacheck
./bin/rodelacheck scan . --fail-on none
```

The detection patterns live in `data/`. The algorithm catalog is downloaded from the public Rodela catalog. To add a detector, read [docs/data-format.md](docs/data-format.md). For the algorithm list, read [docs/algorithms.md](docs/algorithms.md).

## License

The `rodelacheck` code is MIT. Copyright 2026 RODELA.AI.

The RPRS catalog and standard downloaded from `rprs-catalog` are proprietary. They are public for reference only and are not covered by the MIT license. Third-party notices are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
