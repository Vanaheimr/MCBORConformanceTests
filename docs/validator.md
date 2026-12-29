# Validator integration (`MetrologicalCBORValidator`)

[MetrologicalCBORValidator](https://github.com/Vanaheimr/MetrologicalCBORValidator)
is the browser-side validation application built on `@vanaheimr/metrological-cbor`
and `@vanaheimr/cose`. It is pinned as a submodule at
`libs/MetrologicalCBORValidator` and exercised headlessly in Node against the
shared conformance vectors through its worker boundary (`src/worker.ts` /
`handleRequest`) and report exporter (`src/report.ts` / `validationReport`).

## Running

```sh
npm ci --omit=dev --prefix libs/MetrologicalCBORValidator
npm run validator
```

`compare/validator.mjs` runs all supported suites and writes
`results/validator/report.md` and `results/validator/report.json`. Every
exported report is validated against the validator's Draft 2020-12 schema
(`libs/MetrologicalCBORValidator/schemas/validation-report-v1.schema.json`).
`compare/validator.test.mjs` runs the same harness as part of `npm test`.

The validator lockfile selects the published `@vanaheimr/cose` 0.21.0 and
`@vanaheimr/metrological-cbor` 0.16.0 releases from npm. The three malformed
keyUsage certificates in finding 40 are normative. The X.509 worker must refuse
all three and accept the control.

For a separate check of both second-opinion engines install the Rust
`wasm32-unknown-unknown` target and run `npm run validator:wasm`. The command
builds the locked Wasm module and checks the four certificates directly
in TypeScript and Rust at the corpus validation time. The 380 normative checks
cover the worker. They exclude these four additional comparisons.

## Supported operations

| Operation | Validator mode / API | Shared suites exercised | Notes |
| --- | --- | --- | --- |
| Strict & lenient CBOR decoding | `mode: 'decode'` (`handleRequest`) | `values`, `coverage-factors`, `values-invalid`, `cbor-robustness` | Flags non-deterministic CBOR with `verdict.kind === 'warn'` and records byte-level diagnostics and first deterministic diff offset. |
| Tag 44252 reading extraction & canonical formatting | `mode: 'decode'` (`readings[]`) | `values`, `coverage-factors`, `values-invalid` | Normalizes unity coverage factors (`k=1`, `k=1.00`) in text output per `metrological-text.md` §2.5, computes `u = U / k` notes when `k != 1`, and rejects invalid tag-44252 items with `diagnostics`. An untagged CBOR array (such as `values-invalid:untagged-array`) is valid CBOR with zero readings. |
| CBOR → JSON conversion & RFC 8949 diagnostic notation | `mode: 'decode'` (`json`, `diag`) | `documents`, `json-tags`, `json-escapes` (write) | Pretty-prints §3.1 JSON; documents outside §3.1 (e.g. byte strings, non-text map keys, unknown tags) fall back to an explicitly flagged extended JSON rendering (`json.note`) instead of failing silently. |
| JSON → deterministic CBOR conversion | `mode: 'encode'`, `detect: true` / `false` | `json-to-cbor`, `default-readings`, `json-escapes` (read) | Converts reading-like strings to tag 44252 when `detect: true`, preserves all strings verbatim when `detect: false`, and enforces RFC 8259 syntax and duplicate-key rejection. |
| `COSE_Sign1` & `COSE_Sign` signature verification | `mode: 'decode'`, `keyText` (COSE_Key / X.509 DER or PEM) | `cose-sign1-messages`, `validator-nested-record` | Follows nested COSE payloads recursively and verifies RFC 9338 v2 (`label 11`) and RFC 8152 v1 (`label 7`) countersignatures. |
| `COSE_Sign1` X.509 certificate chain validation (`x5chain`, `x5t`) | `mode: 'decode'`, `keyText` (DER/PEM trust anchors) | `cose-x509-messages` | Validates strict DER, RFC 5280 paths, and `x5t` binding against supplied trust anchors at the time in `validationTime`. See [the validation time](#validation-time). Without a supplied anchor, an embedded `x5chain` yields `trust: 'unchecked'` and `verdict.kind === 'warn'` (never trusted). A trusted message whose certificate COSE does not protect gets the warning `WARN_COSE_CERTIFICATE_UNPROTECTED`. The rows with `requireProtectedCertificate` check that it appears exactly where that demand is refused. An abbreviated countersignature (`label 12`) cannot be verified. The message stays trusted, but the verdict is `warn` with `WARN_COSE_SIGNATURE_UNCHECKED` (`a-countersignature0-beside-the-chain`). |
| `COSE_Sign` X.509 certificate chain validation | `mode: 'decode'`, `keyText` (DER/PEM trust anchors) | `cose-x509-signers` | Every signature is judged by its own chain, with the same checks and warnings as `COSE_Sign1`. A chain in the header of the message body is ignored. A `crit` of the signature that names `x5chain` is met with or without a trust anchor. |
| Versioned JSON validation report export | `validationReport(...)` | All 13 suites above | Every generated report (pass, warning, and error cases) is validated against `schemas/validation-report-v1.schema.json` (Draft 2020-12). |

## Validation time

Certificate chains are checked at the `validateAt` time of the
[certificate corpus](../vectors/cose-x509-corpus.json), as in the five library
runners. The result therefore does not depend on the day of the run.

Each chain that is accepted with a trust anchor is checked again as of 2050, when
all certificates of the corpus have expired. It has to fail then. Both times the
exported report has to name the chosen time. These rows end in `:expired`.

The suite does not check what happens without a chosen time, when the validator
uses the current one.

## Unsupported operations (outside scope)

The validator is an inspection and conversion tool, not a signing or decryption endpoint. The following conformance suites are therefore intentionally not exercised against it:

- **COSE signing & critical-header authoring** (`cose-sign`, `cose-crit`): the validator only verifies signatures; it never holds private keys to sign messages (if a private `COSE_Key` is pasted into the key field, only its public half is used).
- **COSE MACs & encryption** (`cose-mac0`, `cose-encrypt`, `cose-ecdh`, `cose-decrypt`, `cose-mac0-verify`): symmetric MAC verification and AEAD/ECDH-ES decryption are out of scope for the browser validator.
- **Revocation**: the validator does not fetch CRLs or ask an OCSP responder.
- **A caller's own certificate limit or algorithm** (`maxCertificates` and `expectedAlgorithm` in `cose-x509-messages`): the validator has neither option, so those rows are skipped.
- **Standalone bare metrological text parsing** (`parse-texts`, `default-encoding`, text-only cases of `values-invalid`): text readings enter the validator wrapped inside JSON strings (`mode: 'encode'`), not as bare text input.

## Not tested here yet

Only the validator's own repository tests these functions:

- **Charging sessions**: the check from the start to the end reading.
- **The second opinion UI** and the comparisons beyond the four certificate cases above.
