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
builds the locked Wasm module. Its 17 tests cover four certificate cases,
eight MAC and encryption cases, four countersignature labels and a
countersigner's certificate at two dates. Each engine must meet the expected
results, including the SHA-256 digest of the decrypted bytes. These tests run
separately from the 601 normative worker checks and 30 survey observations.

## Supported operations

| Operation | Validator mode / API | Shared suites exercised | Notes |
| --- | --- | --- | --- |
| Strict & lenient CBOR decoding | `mode: 'decode'` (`handleRequest`) | `values`, `coverage-factors`, `values-invalid`, `cbor-robustness` | Flags non-deterministic CBOR with `verdict.kind === 'warn'` and records byte-level diagnostics and first deterministic diff offset. |
| Tag 44252 reading extraction & canonical formatting | `mode: 'decode'` (`readings[]`) | `values`, `coverage-factors`, `values-invalid` | Normalizes unity coverage factors (`k=1`, `k=1.00`) in text output per `metrological-text.md` §2.5, computes `u = U / k` notes when `k != 1`, and rejects invalid tag-44252 items with `diagnostics`. An untagged CBOR array (such as `values-invalid:untagged-array`) is valid CBOR with zero readings. |
| CBOR → JSON conversion & RFC 8949 diagnostic notation | `mode: 'decode'` (`json`, `diag`) | `documents`, `json-tags`, `json-escapes` (write) | Pretty-prints §3.1 JSON; documents outside §3.1 (e.g. byte strings, non-text map keys, unknown tags) fall back to an explicitly flagged extended JSON rendering (`json.note`) instead of failing silently. |
| JSON → deterministic CBOR conversion | `mode: 'encode'`, `detect: true` / `false` | `json-to-cbor`, `default-readings`, `json-escapes` (read) | Converts reading-like strings to tag 44252 when `detect: true`, preserves all strings verbatim when `detect: false`, and enforces RFC 8259 syntax and duplicate-key rejection. |
| `COSE_Sign1` and `COSE_Sign` | `keyText` | `cose-sign1-messages`, `validator-nested-record` | Follows nested COSE messages, including a signed reading inside an encrypted payload. |
| `COSE_Mac0` and `COSE_Mac` | `keyText`, `payload`, `externalAad` | `cose-mac0`, `cose-encrypt`, `cose-ecdh` | Checks HMACs with direct, wrapped and derived keys. |
| `COSE_Encrypt0` and `COSE_Encrypt` | `decrypt: true`, `keyText`, `payload`, `externalAad` | `cose-encrypt`, `cose-ecdh` | Tests AES-GCM and ChaCha20/Poly1305. Checks both recipients separately where two keys wrap the same content key. |
| Full and abbreviated countersignatures | `keyText`, `validationTime` | `validator-countersignatures` | RFC 8152 labels 7 and 9 and RFC 9338 labels 11 and 12 on all six message types and individual signers. Also covers a nested countersignature and a countersigner's own `x5chain`. |
| Built-in examples | `buildExamples()`, `handleRequest` | `validator-examples` | Checks all four readings in the MAC and encryption examples and the default with decryption off. |
| `COSE_Sign1` X.509 certificate chain validation (`x5chain`, `x5t`) | `keyText` (DER/PEM trust anchors) | `cose-x509-messages` | Validates strict DER, RFC 5280 paths and `x5t` binding at the [chosen time](#validation-time). Missing anchors leave trust unchecked. Unprotected certificates trigger `WARN_COSE_CERTIFICATE_UNPROTECTED`. In `a-countersignature0-beside-the-chain` the supplied keys lack the algorithm required for label 12, so the primary signature stays trusted and the countersignature remains unchecked. |
| `COSE_Sign` X.509 certificate chain validation | `mode: 'decode'`, `keyText` (DER/PEM trust anchors) | `cose-x509-signers` | Every signature is judged by its own chain, with the same checks and warnings as `COSE_Sign1`. A chain in the header of the message body is ignored. A `crit` of the signature that names `x5chain` is met with or without a trust anchor. |
| Versioned JSON validation report export | `validationReport(...)` | All 18 suites | Every generated report is validated against `schemas/validation-report-v1.schema.json` (Draft 2020-12). |

## COSE inputs and verdicts

The [fixture builder](../compare/validator-fixtures.mjs) uses Node's crypto
module and a small CBOR writer independent of the five libraries. It checks
published authentication tags and wrapped keys and compares complete messages
where reference bytes exist. The ECDH tests use the eleven complete messages
in the shared vectors. Seven further vectors describe sender inputs only.

The [worker checks](../compare/validator-cose.mjs) distinguish a missing key
or detached input (unchecked) from an incorrect one (failed). They check
external data that is required, changed or supplied but outside the authenticated
bytes. With decryption off, the ciphertext can still carry a verifiable
countersignature. No inner reading may appear. With decryption on, the tests
also check plaintext and recursively discovered signatures.

The untagged Mac0 array must trigger the documented `WARN_COSE_UNTAGGED`.
Recognition of an untagged three-item Encrypt0 array is recorded separately as
a survey. The worker sees ordinary CBOR. The library tests for the bytes covered
by authentication remain normative in both cases.

## Validation time

Certificate chains are checked at the `validateAt` time of the
[certificate corpus](../vectors/cose-x509-corpus.json), as in the five library
runners. The result therefore does not depend on the day of the run.

Each chain that is accepted with a trust anchor is checked again as of 2050, when
all certificates of the corpus have expired. It has to fail then. Both times the
exported report has to name the chosen time. These rows end in `:expired`.

The suite does not check what happens without a chosen time, when the validator
uses the current one.

## Outside the worker tests

- The validator verifies messages. The suite leaves signing, MAC creation and
  encryption to the library runners.
- The validator does not fetch CRLs or contact an OCSP responder.
- The worker exposes neither `maxCertificates` nor `expectedAlgorithm`.
  The corresponding rows of `cose-x509-messages` are skipped.
- Text readings enter the validator as JSON strings. The suite exercises
  standalone metrological text parsing in the library runners.

## Not tested here yet

Only the validator's own repository tests these functions:

- **Charging sessions**: the check from the start to the end reading.
- Browser interaction with the second opinion, certificate viewer and downloads.
