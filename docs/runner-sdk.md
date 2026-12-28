# Runner SDK (Protocol v1)

This guide explains how to connect a new Metrological CBOR (or COSE/X.509) implementation to the conformance harness without modifying any vector files.

A working minimal reference adapter is included in [examples/runner-sdk/sample-runner.mjs](../examples/runner-sdk/sample-runner.mjs).

## 1. Command-Line Contract

The harness invokes every runner as a subprocess:

```text
<runner-binary-or-command> --protocol 1 <output-json-path> <vector-file-1> [vector-file-2 ...]
```

- `--protocol 1`: declares the recording schema version (`protocolVersion: 1`). Runners should refuse unknown protocol versions with a non-zero exit code. For compatibility, omitting the version selects v1.
- `<output-json-path>`: absolute path where the runner writes its UTF-8 JSON recording.
- `<vector-file-*>`: one or more vector JSON files (`suite` + `cases`). The order matters: `inputSha256` must contain the lowercase hex SHA-256 digest of each input file in the exact order received.
- When running X.509 suites (`cose-x509`, `cose-x509-messages`, `cose-x509-signers`, `cose-x509-validate`), the shared certificate corpus `cose-x509-corpus.json` sits in the same directory as the vector file.

## 2. Recording Envelope Schema

The output JSON must satisfy `schemas.recording` in [compare/schemas.mjs](../compare/schemas.mjs):

```json
{
  "protocolVersion": 1,
  "inputSha256": ["<64-char lowercase sha256 of input 1>", "..."],
  "runner": "csharp | typescript | python | rust | arbiter",
  "implementation": "MyLibrary",
  "version": "1.0.0+abc1234",
  "runtime": "1.2.3",
  "results": {
    "<suite>:<caseId>": {
      "<checkName>": { "status": "ok", "hex": "..." }
    }
  }
}
```

Rules enforced by `validateRecording` in [compare/validation.mjs](../compare/validation.mjs):
1. Every input case must appear under `results["<suite>:<caseId>"]`.
2. No extra keys are allowed in `results`.
3. `inputSha256` must match the exact length and order of the input vector files.
4. `runner` must match the identifier configured in the harness.

`version` names the library or assembly and `runtime` the interpreter or runtime.
Older v1 recordings may omit `runtime`.

## 3. Check Object Shapes

Each check inside `results["<suite>:<caseId>"]` uses one of three shapes:

| Status | Required fields | Optional fields | Meaning |
| --- | --- | --- | --- |
| `ok` | `status: "ok"` | `hex` (even-length hex), `text`, `json`, `verified` (boolean), `reason`, `certificates` (integer) | Operation succeeded cleanly. |
| `rejected` | `status: "rejected"`, `phase`, `message` | `code` | Input was refused cleanly in phase `decode`, `parse`, `toJson`, `toCbor`, `sign`, `open`, or `agree`. |
| `error` | `status: "error"`, `message` | — | Unexpected internal failure / crash inside the runner (always fails normative verdicts). |

**Important:** A cryptographic verification failure (tampered signature, wrong key, expired X.509 cert) is a clean `ok` result with `verified: false` (and optional `reason`), *not* `status: "error"`.

## 4. Suite Profiles

Implementations may start with readings only (`mcbor` + `json`) and add cryptography (`cose` + `x509`) later:

- **`mcbor`**: `values`, `coverage-factors`, `values-invalid`, `default-encoding`, `cbor-robustness`
- **`json`**: `documents`, `json-to-cbor`, `default-readings`, `json-tags`, `json-escapes`, `json-limits`
- **`cose`**: `cose-limits`, `cose-sign`, `cose-crit`, `cose-mac0`, `cose-encrypt`, `cose-ecdh`, `cose-sign1-messages`
- **`x509`**: `cose-x509`, `cose-x509-messages`, `cose-x509-signers`
- **Phase-2 cross-feeds**: `json-to-cbor`, `parse-texts`, `cose-verify`, `cose-mac0-verify`, `cose-decrypt`, `cose-x509-validate`

For `cose-x509-messages`, pass `maxCertificates` and `expectedAlgorithm` to the
verifier where a case has them, and `requireProtectedCertificate` there and in
`cose-x509-signers`. For `cose-x509-signers`, return one check
`validate:<n>` for each signature, counted from 0 in wire order.

For `json-limits`, decode `cborHex` first and pass `maxOutputLength` to
the compact JSON writer. Return one `toJson` check with the complete `json`
string on success. Translate only the native output-limit exception to
`status: "rejected"`, `phase: "toJson"`, `code: "ERR_JSON_LIMIT_EXCEEDED"`
and a nonempty message. Decoding failures and other errors must fail the case.

The separate [Wycheproof run](wycheproof.md) uses the suite `cose-primitives`, with
one signature or key agreement per case and no COSE message around it. `key` and
`peerKey` are encoded `COSE_Key` maps. Return one check named after `operation`:

- `verify`: `algorithm`, `key`, `message` and `signature`. Return `verified`. An
  unusable key or signature is `verified: false`.
- `sign`: `algorithm`, `key` and `message`. Return the signature as `hex`. ML-DSA
  signs with 32 zero bytes as randomness.
- `agree`: `key` and `peerKey`. Return the shared secret as `hex`, or `rejected`
  with `phase: "agree"`.

## 5. Wiring a New Runner into the Harness

1. Add the build & invocation recipe in [compare/runners.mjs](../compare/runners.mjs).
2. Add the runner ID to `schemas.recording` and `schemas.report` in [compare/schemas.mjs](../compare/schemas.mjs).
3. Record its submodule commit in [compare/metadata.mjs](../compare/metadata.mjs).
4. Invoke it in [compare/run.mjs](../compare/run.mjs) and pass it into [compare/judge.mjs](../compare/judge.mjs) and [compare/report.mjs](../compare/report.mjs).
5. Verify locally:
   ```bash
   node --test compare/*.test.mjs compare/differential/readings.test.mjs
   node compare/run.mjs --offline
   node compare/run.mjs --skip-run --mutations
   ```
