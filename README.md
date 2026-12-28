# Metrological CBOR Conformance Tests

[![CI](https://github.com/Vanaheimr/MCBORConformanceTests/actions/workflows/ci.yml/badge.svg)](https://github.com/Vanaheimr/MCBORConformanceTests/actions/workflows/ci.yml)
[![Nightly](https://github.com/Vanaheimr/MCBORConformanceTests/actions/workflows/nightly.yml/badge.svg)](https://github.com/Vanaheimr/MCBORConformanceTests/actions/workflows/nightly.yml)

The suite checks [MetrologicalCBOR.NET (C#)](https://github.com/Vanaheimr/MetrologicalCBOR.NET),
[TypeScript](https://github.com/Vanaheimr/MetrologicalCBOR.TS),
[Python](https://github.com/Vanaheimr/MetrologicalCBOR.PY) and
[Rust](https://github.com/Vanaheimr/MetrologicalCBOR.RS) against the
[same measurement specification](https://github.com/OpenChargingTechnology/Whitepapers/tree/master/MetrologicalCBOR)
for CBOR tag 44252. It also tests how [COSE.NET](https://github.com/Vanaheimr/COSE.NET),
[COSE.TS](https://github.com/Vanaheimr/COSE.TS),
[COSE.PY](https://github.com/Vanaheimr/COSE.PY) and
[COSE.RS](https://github.com/Vanaheimr/COSE.RS) sign, encrypt, authenticate and
verify each other's messages and X.509 certificate chains.

[Repository map](docs/architecture.md) · [Dependencies](docs/dependencies.md) · [COSE feature matrix](docs/cose-features.md) · [Run locally](#running) · [Profiles](#profiles-and-replay) · [Mutation testing](#mutation-testing) · [Findings](FINDINGS.md) · [Roadmap](ROADMAP.md)

## Results at a glance

The December 28, 2026 local reference run used the pinned C#, TypeScript,
Python and Rust implementations on Windows with Node.js 26.12.1. The
[CI run](https://github.com/Vanaheimr/MCBORConformanceTests/actions/runs/52095567684)
of the previous day passed on Windows, Ubuntu and Debian 13. The badges track
subsequent runs.

| Measure | Result |
|---|---:|
| Normative checks passed | 5,969 / 5,969 |
| Shared observations that differed, all [known](FINDINGS.md#current-decisions) | 8 |
| Active specification sections with evidence | 20 / 20 |
| Selected COSE and X.509 topics including parser limits | 10 / 10 |
| JSON output limit checks included above | 72 / 72 |
| Validator checks (separate run) | 350 / 350 |
| [Wycheproof](docs/wycheproof.md) checks (separate run) | 52,313 / 52,316, the other 3 [known](FINDINGS.md#39-what-wycheproof-found-added-2026-12-28) |
| Curated mutations killed | 28 / 28 (100%) |
| Differential checks in the local run | 2,527 |
| [Nightly differential checks](https://github.com/Vanaheimr/MCBORConformanceTests/actions/runs/52099920550) per platform | 39,007 |

See [current decisions](FINDINGS.md#current-decisions) for the four resolved
coverage-factor differences. Use the [interoperability guide](docs/interop.md)
for details on document conversion, signature algorithms and certificates, and
[docs/validator.md](docs/validator.md) for the headless `MetrologicalCBORValidator`
integration (`npm run validator`).

## Running

Prerequisites: .NET SDK 11, Node.js ≥ 24.11.0, Python ≥ 3.10 (`python` on Windows,
`python3` elsewhere), Rust ≥ 1.89 (`rustc` and `cargo`) and one-time network access for
NuGet restore, Cargo crates and npm dependencies. Install the schema validator at the
repository root before using any driver entry point.

```
git submodule update --init --recursive
npm ci
npm test
```

This runs the conformance driver and the regression tests for all runners
and their verdicts. For the driver alone use `./run-conformance.sh` or
`node compare/run.mjs`. The driver

1. runs the selected adapters over the specification's
   [test-vectors annex](libs/specification/MetrologicalCBOR/test-vectors/) and
   over [`vectors/`](vectors/) — each records what its implementation does with
   **default settings**, without judging;
2. **cross-feeds**: every JSON document and every canonical text produced by
   one implementation is handed to the others to convert back, and every COSE
   message signed by one is handed to the other to verify;
3. judges everything against the vector expectations — `normative` mismatches
   fail, `survey` observations are collected — and compares the readers;
4. writes `results/report.md` and exits non-zero on normative failures.

`node compare/run.mjs --skip-run` re-judges existing recordings without
re-running the implementations. Regenerate older recordings once with
`npm test`. A refusal now records `status: "rejected"` and the operation
that refused the input. A missing result cannot satisfy a negative check.
Unexpected errors fail the run even in survey cases.

The [Draft-07 schemas](compare/schemas.mjs) cover the vector suites,
certificate corpus, generated cross-feeds, recordings and final verdicts.
[Validation](compare/validation.mjs) checks each recording independently
against the expected cases and operations. Missing survey observations
also fail this check. Only TypeScript supplies the extra ASCII spelling.
When adding a suite, define its schema, expected checks, profile and
[judgement rules](compare/suites/) together.

### Profiles and replay

| Profile | Scope | Output directory |
|---|---|---|
| `all` (default) | All four groups | `results/` |
| `mcbor` | Values, coverage factors, invalid values, default encoding and generic CBOR | `results/mcbor/` |
| `json` | Documents, JSON conversion, default readings, tags and escapes | `results/json/` |
| `cose` | Parser limits, signing, critical headers, authentication, encryption and key agreement | `results/cose/` |
| `x509` | Certificate chains, message validation and the independent DER reader | `results/x509/` |

```sh
npm run conformance -- --profile json
npm run report -- --profile json
npm test -- --profile mcbor
```

The [JSON output vectors](vectors/json-limits.json) check a shared library
policy for compact JSON text. The default budget is 67,108,864 UTF-16 code
units. A supplementary character counts as two units. Quotes, escapes,
separators and nested values all consume the same budget.

| Library | Option | Output limit error |
| --- | --- | --- |
| MetrologicalCBOR.NET | `CBORJSONOptions.MaxOutputLength` | `CBORJSONLimitException` |
| MetrologicalCBOR.TS | `maxOutputLength` | `ERR_JSON_LIMIT_EXCEEDED` |
| MetrologicalCBOR.PY | `max_output_length` | `ErrorCode.JSON_LIMIT` |
| MetrologicalCBOR.RS | `ToJsonOptions.max_output_length` | `ErrorCode::JsonLimit` |

Nine exact fits are paired with the same input and one unit less. The
[adapter contract](docs/runner-sdk.md#4-suite-profiles) requires a specific
limit error. Tree APIs in .NET and TypeScript count names and string values
separately from serialization. The validator uses a smaller display budget
of 2,097,152 units.

The [COSE limits vectors](vectors/cose-limits.json) check the same seven
per-call budgets on wire bytes and decoded values. Every boundary has a
passing case and an overrun. Wire size includes chunk heads and each chunk
consumes one item. Decoded trees use their re-encoded size and contain only
the joined string. These limits are shared library policies.

The [two-signer vector](vectors/cose-sign.json) checks `maxVerificationPairs`
on messages exchanged in all twelve directions. The threshold is one so
an early success cannot hide an overrun. Extra keys repeat the first key
and still count towards the budget. A refusal must identify the pair limit.
For detailed verification, each of the four runners records the ordered rows
and key indices, verdicts and failure reasons returned by `verifySignatures`
or `verify_signatures`. The shared judge checks every cell against the supplied
key order, including aliases and empty lists. Failure wording may vary.

A full run generates `results/cose-features.md` from the normative verdicts.
Run `npm run docs:features` to validate and replay those recordings and update
the [published matrix](docs/cose-features.md). CI compares the generated
report with the checked-in page using `npm run docs:check`.

### Implementation coverage

| Profile | .NET | TypeScript | Python | Rust | DER reader |
|---|---|---|---|---|---|
| `mcbor` | MetrologicalCBOR.NET | All cases and ASCII output | All cases | All cases | — |
| `json` | MetrologicalCBOR.NET | All cases | All cases | All cases | — |
| `cose` | COSE.NET | COSE.TS | COSE.PY | COSE.RS | — |
| `x509` | COSE.NET | COSE.TS | COSE.PY | COSE.RS | Certificate framing only |

All four profiles exchange outputs in all twelve directions across C#, TypeScript, Python and Rust.
Shared verdicts compare the four writers directly as well as checking
each one against the vectors. A shared mistake still fails the vector.

[Coverage factors](vectors/coverage-factors.json) exercise the implicit
default, explicit 1, 1.0 and 1.00, a distribution, 2 and 2.00.
Under [Section 2.5](https://github.com/OpenChargingTechnology/Whitepapers/blob/master/MetrologicalCBOR/metrological-text.md#25-uncertainty),
`(5 ±1) V, k=1.00` becomes `(5 ±1) V`. The JSON string and ASCII
output follow the same rule. A factor of 2.00 retains its scale.
For these inputs `hex` is the original CBOR and `textHex` is the expected
encoding after parsing text. All four readers preserve an explicit factor and its
decimal scale in typed CBOR under tag §3.4. Keep the original bytes for signature verification.

### Running an individual profile

Use `conformance` for just the selected suites and `test` to include
the driver and adapter regression tests. The mCBOR and JSON profiles
run the library's development adapter without loading COSE.TS. Only
`x509` and `all` need the certificate corpus and the DER reader.
Use `--offline` on a prepared checkout to skip npm installation and .NET restore.

Each run saves `manifest.json` beside its report. It records the profile,
runner protocol, Git commits and local-change flags, Node and .NET SDK
versions, OS, architecture and SHA-256 digests of the input files, generated
cross-feeds and recordings. A dirty checkout requires the local changes to
reproduce the run. The same metadata is embedded in `verdicts.json`.
Replay uses the original run metadata and current judgement code. It rejects
changed inputs, mismatched feeds and mixed recordings. Regenerate pre-v1
results with a fresh run.

The hashes cover the exact bytes on disk, including line endings. CI sets
`core.autocrlf=input` for Git in both jobs, including submodule checkout.
For a new local checkout that can replay these artifacts on Windows, use
`git -c core.autocrlf=input clone --recurse-submodules <repository-url>`.
Use the same `-c core.autocrlf=input` option on later Git checkout and
submodule update commands. A text editor converting LF to CRLF will also
invalidate the corresponding hash.

### Specification coverage

Every conformance run writes a section matrix to `report.md` and the
GitHub Actions summary. For the full run, open `results/coverage.md` to
trace a row to its vector cases. The section links point to the exact
Whitepapers revision used by that run. `results/coverage.json` includes
each contributing suite, case ID, check, implementation and outcome.
Single profiles write the same files in their profile directory.

The [mapping](compare/sections.mjs) covers numbered sections of the
[tag specification](https://github.com/OpenChargingTechnology/Whitepapers/tree/master/MetrologicalCBOR)
and [text and JSON mapping](https://github.com/OpenChargingTechnology/Whitepapers/blob/master/MetrologicalCBOR/metrological-text.md).
For example, text §2.5 checks formatting and parsing of the coverage factor
and its JSON rendering. Tag §3.4 checks the binary uncertainty instead.
Suite names disambiguate repeated case IDs such as `root-reading`.

| Result | Interpretation |
|---|---|
| pass / FAIL | Number of passing or failing normative checks for this reader |
| obs. | Survey observations, excluded from normative passes |
| gap | A selected mapping lacks evidence for this reader |
| outside | The selected profile did not exercise the mapped suites |
| unmapped | A numbered section has no mapping yet |
| context | Background or reference material listed in the vector index |

A section passes when each reader has normative evidence, all selected
rules have evidence and no mapped check failed. A check can support several
sections. Do not sum the rows or interpret them as percentages of clauses
implemented. For instance, tests for registered unit IDs do not prove
coverage of every private registry. The matrix also maps ten selected COSE and
X.509 topics, nine from RFCs and the parser limits. It requires evidence per case
from all four implementations and, for certificate message framing, the independent DER reader. A dash indicates
an inapplicable reader. These rows cover the tested topics only. Shared
agreement verdicts and generated trials have separate results. The vector
index lists unlinked mCBOR and JSON cases, including generic CBOR robustness.

When adding a rule, choose a suite, check labels and optional explicit
case IDs. A trailing `*` on a label matches its prefix. Renamed or removed
sections and missing explicit IDs in selected suites invalidate the mapping.
New sections appear as unmapped. Replay verifies the hashes of both documents
and the mapping along with the vectors. Run `npm test` once to refresh older
recordings, then use `npm run report` to rebuild the matrix without running
the implementations again.

### Regression policy

The [divergence baseline](compare/expected-divergences.json) lists the
divergences that are known, today the seven EdDSA rows of
[§38](FINDINGS.md#38-one-eddsa-signature-two-verdicts-added-2026-12-27) and the
certificate of [§40](FINDINGS.md#40-unused-bits-in-a-certificate-added-2026-12-28).
Each exception needs the full recorded observation, a reason and a reference.
New or changed observations fail the run. A resolved exception triggers a
review warning on a full run. An exception never cancels a normative failure.
Missing evidence, survey-only coverage and unmapped sections also fail.
A partial profile may leave unrelated sections outside its scope.

Resource probes cover truncated lengths, arrays and maps, UTF-8 and nesting.
Separate processes check the default registry, register private IDs 32768
and 65535, reject duplicate registrations and compare their exact wire bytes.
Registration never changes the default-reader recordings.

### Runner protocol v1

The driver invokes each adapter with
`--protocol 1 <output.json> <vector.json> [more...]`.
Inputs are UTF-8 vector suites. An X.509 suite reads the corpus beside the
input file. A runner rejects unsupported versions with a nonzero exit.
For compatibility, omitting the version selects v1.

The [recording schema](compare/schemas.mjs) requires `protocolVersion: 1`,
an ordered `inputSha256` array of lowercase hex digests of the exact vector
file bytes, the runner id, implementation name, version and a `results` object.
Current runners report the library or assembly in `version` and the interpreter or runtime in `runtime`. Older v1 recordings may omit the runtime.
Every key has the form `suite:id` and maps check names to observations.
An `ok` check carries its output or boolean verification decision.
A `rejected` check gives the failing operation in `phase` and a diagnostic.
An `error` indicates an unexpected failure. The driver validates the version,
input order and completeness before using a recording.

### Four-way differential tests

`npm test` runs the [regression corpus](regressions/) and 128 generated
readings after the conformance suite. CI uses seed 44252. Nightly runs
2,048 generated readings with the GitHub run number as the seed, identical
on Windows and Debian. Re-running a workflow keeps its seed.

```sh
npm run differential -- --seed 44252 --cases 128
npm run differential -- --cases 0
npm run differential -- --replay regressions/explicit-unity.json
```

The [generator](compare/differential/readings.mjs) builds exact signed
integers around CBOR width boundaries and the JavaScript safe integer limit.
It varies decimal scale, A/V/Wh, milli and kilo prefixes, uncertainty magnitude
and scale, coverage factor and distribution. The generator computes reference
bytes and text independently using BigInt. The scope is the shared measurement
and JSON subset. COSE and X.509 have their own conformance profiles.

Each reading produces nineteen comparisons across C#, TypeScript, Python and Rust.
They cover decoding, formatting, parsing canonical and supplied text, binary
re-encoding, JSON array output, JSON round trips, JSON input, truncated CBOR
and invalid uncertainty statements. Additional probes wrap a reading in an
array with true and null under one to four nested maps. They compare JSON
output, round trips and input with independently constructed bytes. Three
malformed CBOR variants and three malformed JSON variants must each fail
in the expected operation. Each reader must satisfy the reference
even if all four agree. The original binary representation of explicit
unity is checked separately from the canonical text. The differential counts
are separate from the normative vector counts.

Use an unsigned 32-bit seed and 0–10,000 generated readings. CLI arguments
override `MCBOR_SEED` and `MCBOR_CASES`. Add `--offline` to use restored
dependencies. The [driver](compare/differential/run.mjs) checks the schema,
case coverage and input hashes of each runner recording.

#### Reproducing a failure

The driver exits nonzero and writes the seed, commits, versions, failing
inputs and observations to `results/differential/run/report.json`. GitHub
Actions uploads this directory with the test results. For up to three
distinct failures the driver tries successively simpler inputs. Each accepted
step must reproduce the same operation, failing readers and outcome types
in isolation. It stops after 24 steps or when no proposed reduction works.
Batch-only failures retain their original seed and inputs. A runner that
cannot execute or produces an invalid recording fails the run directly.

Use the printed replay command for a minimized example. Review the reference
values before adding it to the corpus. Replace FILE with the saved JSON path.

```sh
npm run differential -- --replay FILE
npm run differential -- --promote FILE
npm run differential -- --cases 0
```

Promotion writes a new local fixture under `regressions/` and refuses
duplicates. Commit the reviewed fixture with the fix. Each fixture freezes
the input and expected outputs, so changes to the generator cannot silently
change the expected result. A single replay writes its own report under
`results/differential/replay/`.

The [explicit 1.00 case](regressions/explicit-unity.json) reproduces the
old TypeScript text discrepancy at commit `28a33a8`. The shrinker reduced it
to [zero amperes with explicit unity](regressions/zero-amperes-explicit-unity.json)
in four steps. Both remain in the corpus because a decimal and an integer
exercise different CBOR encodings.

### Mutation testing

After a successful full `npm test`, run `npm run mutation`. CI and Nightly
run both commands. The mutation step first verifies the input and recording
hashes and requires a passing full replay. Refresh stale recordings with
`npm test`.

The [catalogue](compare/mutations.mjs) contains two kinds of deliberate
faults. Twelve edits to the comparison code run in temporary copies with
an unchanged control for each test file. Sixteen changes to recorded results
exercise the judge in memory, including lost decimal scale, invalid UTF-8,
incorrect authentication tags and miscounted certificates. No library
source or stored observation is edited.

Open `results/mutations/summary.md` for the checks that detected each fault
and `results/mutations/report.json` for machine-readable evidence. A failed
assertion kills a source mutant. A changed observation must cause a normative
failure on that case. Survivors fail the job. A crash, timeout, missing
mutation site or invalid control also fails the job and invalidates the score.
The percentage applies only to these selected faults.

To extend the catalogue, add a unique source replacement and its test
module, or a reader, vector, operation and replacement result. For a survivor,
add a regression with a fixed expectation and rerun the same mutation.

### Benchmarks

Run `npm run benchmark` for the common mCBOR and JSON workload. The
untimed setup builds the Release assembly, prepares dependencies and runs
each adapter once. Nine timed rounds rotate the first runner. Each sample
includes process startup, reading the vector files and writing the recording.
Validation and comparison happen after timing. TypeScript uses tsx and
the C# process runs the built DLL. These are end-to-end runner timings.

See `results/benchmarks/full/results.json` for raw samples, median, nearest-rank
p95, throughput, environment and peak resident memory in bytes. Each runner
reports its own process high-water mark including startup, runtime and loaded
libraries. The report lists each sample, the median peak and the maximum.
This measures the runner workload as a whole. Use `npm run benchmark -- --quick` for one
smoke sample in a separate directory. For individual operations, large
documents, memory and bundle measurements, run `npm run benchmark` inside
`libs/MetrologicalCBOR.TS`. Timing differences depend on the machine and
load. Regression tests check the results and statistics without imposing a
wall-clock threshold.

### COSE reference vectors

COSE.TS has golden vectors of its own — RFC 9052, RFC 9338, RFC 6979,
RFC 8032 and the specification's worked signed record — worth running first,
since an implementation that cannot verify a published example has nothing to
say about whether it agrees with the other three:

```
cd libs/COSE.TS && npm ci && npm test
```

The one departure from "default settings" is that all four libraries sign
**deterministically** for the COSE suite, which is the only mode in which
implementations can be compared byte for byte. What that means differs by
family: RFC 6979 for ECDSA, nothing at all for EdDSA — which has no nonce to
draw and is deterministic whether or not anybody asks — the variant of
FIPS 204 whose per-signature randomness is 32 zero bytes for ML-DSA, where
RFC 9964 declines to choose, and a salt of zero bytes for RSASSA-PSS, where
the salt is recovered from the signature rather than compared with anything,
so no verifier can tell. Randomized signing is exercised by the
cross-verification instead, which accepts either — and FINDINGS §28 measures
exactly what that costs: with a different PSS salt on one side the three PS
rows disagree about every byte and every cross-verification still passes.

The second departure is ECDH-ES's ephemeral key, which the vectors give rather
than letting each side draw one, for the same reason: a key drawn per message
would make the bytes incomparable. All four libraries take it from the caller for
that purpose, as they take the nonce and the content key.

## Continuous integration

CI exercises the pinned submodules on Windows with Node.js 24.11.0 and
on Debian 13 with the latest 24.x, both with Python 3.13. Ubuntu uses
Node.js 26 and Python 3.12. All three jobs run on pushes to master and
pull requests targeting master.
Nightly tests the configured branch tips of all top-level submodules on Windows and Debian.
Only Wycheproof stays at its pin.

Nightly runs nine benchmark rounds per reader. Each platform keeps up to
30 observations in the Actions cache and uploads a copy of the history
and its summary under `results/trends/`. The summary shows ten recent runs
and differences from the previous observation. A missing cache starts
a new series. Missing results appear as dashes. Performance deltas help
investigation and have no pass threshold on shared runners.

Dependabot checks git submodules daily and proposes pin changes through
pull requests subject to the same CI. Review the pinned results before
merging. GitHub Actions, tsx and Ajv have weekly update checks.

## Reading the results

- `results/dependencies.md` — source revisions and installed versions from
  `npm run docs:resolved` after a full run. See the [repository map](docs/architecture.md#which-revision-did-i-test).
- `results/report.md` — summary, normative failures, cross-implementation
  divergences, survey observations.
- `results/report.html` — self-contained interactive HTML report with suite,
  implementation, outcome and full-text filtering plus clickable vector details.
- `results/junit.xml` — JUnit XML export for CI clients (normative checks per
  suite; survey observations isolated in a non-failing `surveys` testsuite).
- [FINDINGS.md](FINDINGS.md) — the curated outcome: what interoperates, what
  each specification question was decided as, and what the cross-signing work
  surfaced that no single implementation could have.

## Versioned vector bundles and Runner SDK

- **Versioned test vectors**: `npm run vectors:bundle` packages all specification
  annex vectors and local vectors into `results/vectors-bundle/` with a
  deterministic `manifest.json` (recording specification/conformance commits and
  per-file SHA-256 hashes) and `SHA256SUMS`. Run `npm run vectors:verify` to
  verify bundle integrity.
- **Runner SDK**: see [docs/runner-sdk.md](docs/runner-sdk.md) and the sample
  Protocol v1 adapter in [examples/runner-sdk/sample-runner.mjs](examples/runner-sdk/sample-runner.mjs)
  to connect a new language implementation.
- **Generated mutations**: `npm run mutation:generated` systematically mutates
  operators across `compare/` modules in an isolated copy and reports surviving
  mutants in `results/mutations/generated-summary.md`. Nightly runs
  `npm run mutation:generated -- --limit 40 --min-score 100` and requires
  detection of all 40 mutants in discovery order. This sample currently
  covers verdict handling in `outcomes.mjs` and the first suite checks in
  `validation.mjs`. The unrestricted run reports on all target modules.

## Layout

| Directory | Contents |
|---|---|
| [libs](.gitmodules) | Eleven pinned repositories: specification, `MetrologicalCBOR.{NET,TS,PY,RS}`, `COSE.{NET,TS,PY,RS}`, `MetrologicalCBORValidator` and Wycheproof |
| [vectors](vectors/) | Additional measurement, JSON, robustness, COSE and X.509 cases |
| [regressions](regressions/) | Reproducible differential inputs and expected results |
| [runners](runners/) | C#, TypeScript, Python and Rust adapters |
| [examples](examples/) | Protocol v1 Runner SDK sample adapter |
| [docs](docs/) | Interoperability guide, Runner SDK and historical findings |
| [compare](compare/) | Validation, cross-feeds, comparison, reporting, bundling and mutation tests |
| [tools](tools/) | Certificate, key agreement and EdDSA vector generators and the independent DER reader |
| `results/` | Generated reports (Markdown, HTML, JUnit XML), recordings, vector bundles, benchmarks and mutation evidence |

## Specification status

The [tag specification](https://github.com/OpenChargingTechnology/Whitepapers/tree/master/MetrologicalCBOR)
and its text and JSON mapping define the measurement format. COSE uses
separate RFCs and [local vectors](vectors/). The [archive](FINDINGS.md#historical-investigations)
records the decisions behind the conversion rules and signature checks.

## License

[Apache License 2.0](LICENSE), matching all four mCBOR implementations.
