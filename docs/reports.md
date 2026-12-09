# Reports and output formats

Rodela Check writes a structured report. The report is evidence, not a certification. Every format includes the standard reference that explains how the level and the evidence are calculated.

## Reference

Standard: Rodela Post-Quantum Security Verification Catalog Standard 0.1

Levels and evidence: https://github.com/rodela-ai/rprs-catalog/blob/main/standard/RPRS-0.1.md#7-readiness-levels

Why an algorithm is or is not post-quantum: https://github.com/rodela-ai/rprs-catalog/blob/main/standard/RPRS-0.1.md#41-status-semantics-and-why-classical-is-not-post-quantum

The levels reference and the status reference appear in the text header, the Markdown header, the JSON `standard` object, the PDF header, the SARIF properties, and the CBOM metadata.

## Formats

```bash
rodelacheck scan . --format text
rodelacheck scan . --format json --output report.json
rodelacheck scan . --format markdown --output report.md
rodelacheck scan . --format md --output report.md
rodelacheck scan . --format pdf --output report.pdf
rodelacheck scan . --format sarif --output report.sarif
rodelacheck scan . --format cbom --output cbom.json
```

- `text`: human report for a terminal. It uses ANSI color when the output is a terminal.
- `json`: machine report, schema version 3, with the standard reference, the full inventory, and one object per occurrence.
- `markdown`: findings table for a pull request, a wiki or a release note, followed by the brief.
- `md`: alias for `markdown`.
- `pdf`: paginated report with findings first and a brief at the end.
- `sarif`: SARIF 2.1.0 for GitHub Code Scanning and compatible tools.
- `cbom`: CycloneDX 1.7 Cryptography Bill of Materials, with severity and commit in each evidence occurrence.

## Color

The text report uses color by default only when stdout is a terminal. This keeps JSON, Markdown, SARIF and CI logs free of escape sequences.

```bash
rodelacheck scan . --color auto
rodelacheck scan . --color always
rodelacheck scan . --color never
```

`auto` also respects `NO_COLOR`. `always` is useful when the terminal color is captured by another tool. `never` is the safe choice for logs.

## Structure

The report is a findings list, not a dictionary. The text, Markdown and PDF reports put the findings first and the brief at the end.

1. Header: tool, version, target, profile, Git commit when available, standard reference, levels guide and status guide.
2. Level: readiness level and whether the evidence is known, in brackets.
3. Findings: one finding after another. Each line gives the status, severity, algorithm, file, line, column, commit when available, confidence, evidence kind, condition and evidence. There is no grouping by algorithm.
4. Brief at the end: summary, inventory, coverage, warnings and errors.

The JSON report exposes the same fields, including `severity`, `path`, `line`, `column`, `commit` and `commit_subject` on each occurrence. The Markdown report uses a findings table followed by the brief. The PDF report uses the same order.

For a working-tree scan the commit is the repository HEAD. Uncommitted or untracked content is attributed to that revision; use `--rev` or `--diff` when exact revision provenance is required.

## Finding fields

Each finding is one occurrence. The fields mean:

| Field | Meaning |
| --- | --- |
| Status | Catalog status: `pqc`, `hybrid`, `classical`, `quantum-broken`, `classically-broken`, `deprecated`, `weakened`, `acceptable`, `candidate` or `unknown`. |
| Severity | Report priority derived from the status. It is not a CVSS score. |
| Algorithm | Catalog name, such as RSA, ECDSA, ML-KEM or TLS 1.3. |
| File | Path relative to the scan target. |
| Line | Line and column. |
| Commit | Git revision when the target is a repository. |
| Condition | Why the algorithm has that status and what it means for post-quantum readiness. |
| Evidence | The source line, configuration line, text fragment or signature that produced the occurrence. |
| Confidence | `high`, `medium` or `low`, from the detector. |
| Evidence kind | `direct`, `declared` or `unknown`. |

Severity mapping:

| Severity | Statuses |
| --- | --- |
| `critical` | `quantum-broken`, `classically-broken` |
| `high` | `classical`, `deprecated`, `weakened` |
| `medium` | `hybrid`, `unknown` |
| `low` | `candidate` |
| `info` | `pqc`, `acceptable` |

## Text report

```text
+-------------------------------------------------------------------------------
| RODELA CHECK  0.3.3
| POST-QUANTUM READINESS REPORT
+-------------------------------------------------------------------------------
  [TARGET]       /home/user/project
  [PROFILE]      nist
  [COMMIT]       71cef69f704d switch to ecdsa
  [STANDARD]     Rodela Post-Quantum Security Verification Catalog Standard 0.1
  [LEVEL GUIDE]
      https://github.com/rodela-ai/rprs-catalog/blob/main/standard/RPRS-0.1.md#7-readiness-levels
  [STATUS GUIDE]
      https://github.com/rodela-ai/rprs-catalog/blob/main/standard/RPRS-0.1.md#41-status-semantics-and-why-classical-is-not-post-quantum
+-------------------------------------------------------------------------------
  [ LEVEL 0 ]  [ EVALUATED ]
+-------------------------------------------------------------------------------

  [1] [QUANTUM-BROKEN]      [CRITICAL]  ECDSA
      FILE main.go
      LINE 2:16  high/direct  COMMIT 71cef69f704d
      CONDITION Quantum-broken public-key algorithm. It depends on factoring or discrete logarithms and is expected to fall to Shor.
      EVIDENCE import "crypto/ecdsa"

[ BRIEF ]
+-------------------------------------------------------------------------------
[ SUMMARY ]
+-------------------------------------------------------------------------------
  [FILES]        1 listed, 1 scanned, 0 skipped
  [OCCURRENCES]  1
  [STATUSES]
    [QUANTUM-BROKEN]         1
```

The findings come first. The brief at the end contains the summary, inventory, coverage, warnings and errors.

## Markdown report

```bash
rodelacheck scan . --format markdown --output report.md
```

The Markdown report starts with the findings table:

```markdown
## Findings

| # | Severity | Status | Algorithm | File | Line | Commit | Condition | Evidence | Confidence |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | [CRITICAL] | [QUANTUM-BROKEN] | `ECDSA` | `main.go` | `2:16` | `71cef69f704d` | Quantum-broken public-key algorithm. | `import "crypto/ecdsa"` | high/direct |
```

The summary, inventory and coverage follow under `## Brief`.

## JSON report

```bash
rodelacheck scan . --format json --output report.json
```

Each occurrence includes the location and the evidence:

```json
{
  "commit": "71cef69f704d722929ad4031454bc4fb889c9cd7",
  "occurrences": [
    {
      "algorithm_id": "ecdsa",
      "algorithm_name": "ECDSA",
      "family": "signature",
      "status": "quantum-broken",
      "severity": "critical",
      "pattern_id": "code.ecdsa",
      "path": "main.go",
      "line": 2,
      "column": 16,
      "evidence": "import \"crypto/ecdsa\"",
      "confidence": "high",
      "artifact": "code",
      "context": "code",
      "evidence_kind": "direct",
      "message": "ECDSA usage in source code.",
      "commit": "71cef69f704d722929ad4031454bc4fb889c9cd7",
      "commit_subject": "switch to ecdsa"
    }
  ],
  "standard": {
    "name": "Rodela Post-Quantum Security Verification Catalog Standard",
    "version": "0.1",
    "levels_reference": "https://github.com/rodela-ai/rprs-catalog/blob/main/standard/RPRS-0.1.md#7-readiness-levels",
    "status_reference": "https://github.com/rodela-ai/rprs-catalog/blob/main/standard/RPRS-0.1.md#41-status-semantics-and-why-classical-is-not-post-quantum"
  }
}
```

The fenced fragment omits the inventory, coverage and SARIF fields that are also present in the full document.

## Help

`rodelacheck -h` lists the formats and examples:

```text
Output formats:
  text, json, sarif, markdown (md), pdf, cbom

Examples:
  rodelacheck scan . --format text --color always
  rodelacheck scan . --format json --output report.json
  rodelacheck scan . --format markdown --output report.md
  rodelacheck scan . --format pdf --output report.pdf
```

`rodelacheck scan -h` lists every scan flag, including `-format` and `-output`.

## Output files

`--output -` writes to stdout, which is the default. Any other path creates or truncates that file. The command still returns the usual exit code from `--fail-on`, so a failed scan can still produce a report.

```bash
rodelacheck scan . --format pdf --output artifacts/rodelacheck.pdf
rodelacheck scan . --format json --output artifacts/rodelacheck.json
```

Output files are generated locally. The scanner does not upload reports.
