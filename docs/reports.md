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
- `json`: machine report, schema version 3, with the standard reference and the full inventory.
- `markdown`: report for a pull request, a wiki or a release note.
- `md`: alias for `markdown`.
- `pdf`: paginated report with findings first and a brief at the end.
- `sarif`: SARIF 2.1.0 for GitHub Code Scanning and compatible tools.
- `cbom`: CycloneDX 1.7 Cryptography Bill of Materials.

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

## Output files

`--output -` writes to stdout, which is the default. Any other path creates or truncates that file. The command still returns the usual exit code from `--fail-on`, so a failed scan can still produce a report.

```bash
rodelacheck scan . --format pdf --output artifacts/rodelacheck.pdf
rodelacheck scan . --format json --output artifacts/rodelacheck.json
```

Output files are generated locally. The scanner does not upload reports.
