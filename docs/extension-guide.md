# Check extension guide

Rodela Check is modular, but it does not load external plugins. A check is Go code compiled into the binary and, where applicable, a declarative pattern rule. The engine does not change when a new check is added.

## Check contract

A check implements `check.Check`:

```go
type Check interface {
    Meta() Metadata
    Run(ctx context.Context, in Input) ([]Finding, error)
}
```

`Metadata` declares identity and scope:

```go
type Metadata struct {
    ID          string
    Title       string
    Description string
    Severity    Severity
    Confidence  Confidence
    Family      string
    Profiles    []string
    Tags        []string
    Globs       []string
    Remediation string
    References  []string
}
```

Identity rules:

1. `ID` uses `family.short_name`, lowercase and underscores.
2. `Family` matches the ID prefix, except `linux-supply`, which uses the `linux` prefix.
3. `Profiles` cannot be empty. Valid profiles are `nist`, `cnsa2`, `ai-resilience` and `auth-2029`.
4. `Globs` limits the files the check receives. A glob without a slash applies to the base name; a glob with a slash applies to the relative path.
5. `References` points to primary sources, not blogs.
6. `Remediation` says what to do, not only what is wrong.

## Three implementation styles

### Declarative pattern

Use `check.NewPatternCheck` when the check reduces to one or more regular expressions:

```go
common.Pattern(check.Metadata{
    ID:          "transport.tls_legacy",
    Title:       "TLS 1.0/1.1 enabled",
    Description: "The configuration allows versions older than TLS 1.2.",
    Severity:    check.SeverityHigh,
    Confidence:  check.ConfidenceHigh,
    Family:      "transport",
    Profiles:    allProfiles,
    Tags:        []string{"tls", "legacy"},
    Globs:       []string{"*.conf", "*.yml", "Dockerfile"},
    Remediation: "Require TLS 1.3 and remove TLS 1.0 and 1.1.",
    References:  []string{"https://csrc.nist.gov/pubs/ir/8547/final"},
}, []check.Pattern{
    {Regex: `(?i)\bssl_protocols\b[^\n;]*\bTLSv1\b`, Message: "TLS 1.0 enabled."},
})
```

Each pattern can override `Confidence` and `Message`. The engine deduplicates findings by check and line.

### Line with required tokens

Use `check.NewLineTokenCheck` when a directive must contain at least one of several tokens:

```go
common.Line(check.Metadata{
    ID:          "ssh.kex_no_mlkem",
    Title:       "KexAlgorithms without ML-KEM",
    Description: "The explicit list does not include hybrid key exchange.",
    Severity:    check.SeverityHigh,
    Confidence:  check.ConfidenceHigh,
    Family:      "ssh",
    Profiles:    allProfiles,
    Globs:       []string{"sshd_config", "*.conf"},
    Remediation: "Add mlkem768x25519-sha256 at the top of KexAlgorithms.",
    References:  []string{"https://www.openssh.com/pq.html"},
}, `(?i)^\s*KexAlgorithms\b`, []string{"mlkem", "sntrup"}, "Explicit KexAlgorithms without ML-KEM.")
```

The check reports the line when it matches the regex and does not contain any of the tokens, lowercased.

### Custom Go check

Implement `Check` when you need to parse a format, such as X.509 certificates:

```go
type certCheck struct {
    meta check.Metadata
}

func (c *certCheck) Meta() check.Metadata { return c.meta }

func (c *certCheck) Run(ctx context.Context, in check.Input) ([]check.Finding, error) {
    // Parse PEM or DER, evaluate the condition and use check.MakeFinding.
    return nil, nil
}
```

Use `check.MakeFinding` so path, line, column, evidence, confidence and remediation stay consistent with the engine. Do not invent a finding format.

## Where a check lives

1. Create or reuse a package under `internal/checks/<family>/`.
2. Add the `Checks()` function returning `[]check.Check`.
3. Register the family in `internal/checks/all/all.go`.
4. Add the ID to `internal/checks/all/all_test.go` if the count or families change.
5. Add a positive sample in `internal/checks/all/samples_test.go`. The test fails if a check has no sample or produces no finding.
6. Add a negative sample. The test fails if a clean sample produces a finding.

## Minimum tests

Every new check needs:

1. A positive sample that produces at least one finding.
2. A negative sample that produces none.
3. A test for the path and line of the finding, when the format allows it.
4. A test that the glob does not apply to files outside scope.

Run:

```bash
go test ./...
go vet ./...
go build -o bin/rodelacheck ./cmd/rodelacheck
./bin/rodelacheck checks explain <id>
./bin/rodelacheck scan . --fail-on none
```

## Rule budget

v0.1.0 has exactly 30 checks. A new check must replace an existing one or wait for v0.2. The limit avoids duplicates, false positives and a product that promises more than it can maintain.

Before proposing a check, answer:

1. What real error does it detect?
2. What evidence does it leave?
3. What predictable false positive does it have?
4. What primary source supports it?
5. What concrete remediation does it propose?

If one answer is missing, the check does not enter.

## Profiles and severity

A check can belong to several profiles. Severity does not change per profile; use `severity_overrides` in the configuration for that. Confidence expresses how much evidence a finding has, not how much it matters.

Do not use `critical` for everything. The scale is:

1. `critical`: classical breakage or immediate exposure.
2. `high`: clear dependency on vulnerable cryptography with a retirement date.
3. `medium`: configuration or supply chain risk.
4. `low`: hygiene or debt.
5. `info`: context without immediate action.

## What is not accepted

1. Auto-fix.
2. External plugins, WASM or Go plugins.
3. Network calls during a scan.
4. Execution of code from the scanned repository.
5. Certification claims.
6. Rules that only detect one distribution version without explaining the range.
7. Blog references without a primary source.

## Review

Before publishing a new check:

1. Run `go test ./...` and `go vet ./...`.
2. Run the scanner on its own repository.
3. Check that the evidence does not include secrets.
4. Check that the remediation does not depend on a version that does not exist.
5. Ask for an independent review if the check touches package signing, Secure Boot or the kernel.

Independent review is mandatory for changes in `linux-supply` and `pki`. A mistake there can create a false sense of security.
