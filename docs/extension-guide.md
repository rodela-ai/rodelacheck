# Extension guide

Rodela Check is extended with data, not with compiled plugins. The engine is fixed; the algorithm catalog and the detection patterns are versioned YAML.

## Add an algorithm

1. Propose the catalog change to Rodela; the public catalog is read-only and does not accept public pull requests.
2. Include at least one primary reference.
3. Use one of the statuses defined in RPRS 0.1.
4. Run `go test ./...` in this repository.
5. Add or update a fixture that exercises the new alias.

Do not add an algorithm that is not backed by a primary source. HQC and FN-DSA remain `candidate` until their FIPS standards are final.

## Add a detector

1. Add a pattern to `data/patterns/`.
2. Set `artifact` to `code`, `config`, `gateway`, `text`, or `git`.
3. Set `algorithm` to an existing catalog ID.
4. Use a RE2 regular expression. Avoid catastrophic backtracking.
5. Add a positive fixture and a negative fixture.
6. Run `go test ./...`.

The loader rejects invalid regexes, unknown algorithms, duplicate IDs, invalid artifacts, and invalid confidences.

## Evidence rules

- A code, configuration, gateway, or signature occurrence is `direct`.
- A text or prompt occurrence is `declared`.
- A missing language, unsupported file, binary, or skipped path is coverage, not a clean result.
- Do not infer an algorithm from a library version, a runtime version, or a vulnerability feed.

## Tests

```bash
go test ./...
go test -race ./...
go vet ./...
gofmt -l .
```

Every detector needs a positive and a negative fixture. A detector without both is not ready.

## Standard

RPRS 0.1 is the normative definition. The catalog and the standard live in the public `rprs-catalog` repository, which is a read-only reference and does not accept public PRs. The product downloads the catalog; it does not embed it.

## Limits

The engine does not execute repository code, load external plugins, call a language model, or send artifact content over the network by default. A new detector must preserve those limits.
