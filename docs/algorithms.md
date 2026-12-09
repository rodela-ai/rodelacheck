# Algorithms and statuses

Rodela Check does not define cryptographic algorithms. It maps what it finds to a versioned catalog whose references are NIST, IETF, and other primary standards.

## Families

- `kem`: key encapsulation, such as ML-KEM.
- `signature`: digital signatures, such as RSA, ML-DSA, or SLH-DSA.
- `key-exchange`: Diffie-Hellman variants, such as X25519.
- `hash`: MD5, SHA-1, SHA-2, and SHA-3.
- `symmetric`: AES, ChaCha20, 3DES, and RC4.
- `protocol`: TLS versions.

## Statuses

The normative definitions, including why classical public-key algorithms are not post-quantum, are in RPRS 0.1 section 4.1:

`https://github.com/rodela-ai/rprs-catalog/blob/main/standard/RPRS-0.1.md#41-status-semantics-and-why-classical-is-not-post-quantum`

- `pqc`: a final post-quantum standard.
- `hybrid`: a hybrid construction, such as X25519MLKEM768.
- `classical`: a classical algorithm without a post-quantum component.
- `quantum-broken`: broken by Shor's algorithm.
- `classically-broken`: broken by classical cryptanalysis.
- `deprecated`: obsolete for current use.
- `weakened`: reduced security margin, not necessarily broken.
- `acceptable`: no immediate action for this profile.
- `candidate`: selected or in development, not final. HQC and FN-DSA are candidates.
- `unknown`: not enough evidence.

## Levels

The level is for an artifact, not for an organization. The level and its evidence are defined in RPRS 0.1 section 7:

`https://github.com/rodela-ai/rprs-catalog/blob/main/standard/RPRS-0.1.md#7-readiness-levels`

- `0`: classical or quantum-broken key establishment, or only classical signatures.
- `1`: hybrid or post-quantum key establishment with classical signatures.
- `2`: hybrid or post-quantum key establishment and signatures.
- `3`: post-quantum key establishment and signatures, with no classical fallback.
- `unknown`: no direct public-key evidence, or only one side of the public-key pair.

A hash, symmetric algorithm, or protocol version does not establish a public-key level. A candidate does not raise the level.

## Commands

```bash
rodelacheck algorithms list
rodelacheck algorithms explain rsa
rodelacheck algorithms explain ml-kem-768
rodelacheck db info
```
