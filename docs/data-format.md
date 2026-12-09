# Data format

Rodela Check is data-driven. The algorithm catalog and the detection patterns are YAML files embedded in the binary. They can also be loaded with `--data <directory>`.

## Directory layout

```text
data/
  MANIFEST.yaml
  VERSION
  algorithms.yaml
  patterns/
    code.yaml
```

The directory must contain `MANIFEST.yaml`, `VERSION`, `algorithms.yaml` and at least one YAML file under `patterns/`.

`MANIFEST.yaml` records the data version, the catalog version and the SHA256 of every data file. `rodelacheck db update` downloads, verifies and atomically installs a data package; `rodelacheck db verify` checks the active package. If the cache is absent or invalid, the embedded snapshot is used and scanning continues offline.

## Algorithm catalog

Each algorithm has:

```yaml
- id: rsa
  name: RSA
  family: signature
  status: quantum-broken
  aliases: [RSA, rsaEncryption, RS256, ssh-rsa]
  standards: ["PKCS#1"]
  references:
    - https://csrc.nist.gov/pubs/ir/8547/final
  migration:
    deprecated_after: "2030"
    disallowed_after: "2035"
  notes: "Quantum-vulnerable under Shor."
```

The loader rejects duplicate IDs, duplicate aliases, unknown families, unknown statuses, and entries without references. The alias is normalized to lowercase and whitespace is trimmed.

## Patterns

A pattern is a mapping from an artifact to an algorithm. It is not a free-form finding.

```yaml
- id: code.rsa
  artifact: code
  languages: [rust, go, python]
  globs: ["*.rs", "*.go", "*.py"]
  regex: '(?i)\b(RSA|RsaPrivateKey|rsa::)\b'
  algorithm: rsa
  context: code
  confidence: high
  message: "RSA usage in source code."
  source: "RPRS 0.1"
  reviewed: "2026-12-09"
```

Fields:

- `artifact`: `code`, `config`, `gateway`, `text`, or `git`.
- `languages`: optional metadata for the reader; selection uses globs.
- `globs`: file patterns. A glob without a slash applies to the base name; a glob with a slash applies to the relative path.
- `regex`: RE2 regular expression. It must compile.
- `algorithm`: an ID that exists in the catalog.
- `context`: code, config, gateway, signature, or declared.
- `confidence`: high, medium, or low.
- `message`: human-readable description.
- `source`: the source of the detector.
- `reviewed`: the date the detector was reviewed.

The loader rejects invalid regexes, unknown algorithms, duplicate pattern IDs, invalid artifacts, and invalid confidences.

## Evidence

A code, configuration, gateway, or signature occurrence is direct evidence. A text or prompt occurrence is declared evidence. Declared evidence appears in the report but does not raise the readiness level.

If the tool cannot determine an algorithm, it does not invent one. The coverage section records what was skipped or unsupported.

## Conformance

A catalog and pattern set are valid when:

1. the JSON Schema validates;
2. every pattern references an existing algorithm;
3. every algorithm has a primary reference;
4. every new pattern has a positive and negative fixture;
5. the RPRS conformance suite passes for the core cases.

RPRS 0.1 is the normative definition. The seed catalog and the standard live in the `rprs-catalog` repository.
