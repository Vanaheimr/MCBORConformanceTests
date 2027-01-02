# Running the suite

[Overview](../README.md) · [What is checked](coverage.md) · [Test methods](test-methods.md) · [Findings](../FINDINGS.md)

## Setup

Prerequisites: .NET SDK 11, Node.js ≥ 24.11.0, Python ≥ 3.10 (`python` on Windows,
`python3` elsewhere), Rust ≥ 1.89 (`rustc` and `cargo`), Go ≥ 1.26 (`go`) and one-time network access for
NuGet restore, Cargo crates, Go modules and npm dependencies. Install the schema validator at the
repository root before using any driver entry point.

```sh
git submodule update --init --recursive
npm ci
npm ci --omit=dev --prefix libs/MetrologicalCBORValidator
npm run pins:check
npm test
```

This runs the conformance driver and the regression tests for all runners
and their verdicts. For the driver alone use `./run-conformance.sh` or
`node compare/run.mjs`. The driver

1. runs the selected adapters over the specification's
   [test-vectors annex](../libs/specification/MetrologicalCBOR/test-vectors/) and
   over [`vectors/`](../vectors/) — each records what its implementation does with
   **default settings**, without judging;
2. **cross-feeds**: every JSON document and every canonical text produced by
   one implementation is handed to the others to convert back, and every COSE
   message signed by one is handed to the others to verify;
3. judges everything against the vector expectations — `normative` mismatches
   fail, `survey` observations are collected — and compares the readers;
4. writes `results/report.md` and exits non-zero on normative failures.

`node compare/run.mjs --skip-run` re-judges existing recordings without
re-running the implementations. Regenerate older recordings once with
`npm test`. A refusal now records `status: "rejected"` and the operation
that refused the input. A missing result cannot satisfy a negative check.
Unexpected errors fail the run even in survey cases.

The [Draft-07 schemas](../compare/schemas.mjs) cover the vector suites,
certificate corpus, generated cross-feeds, recordings and final verdicts.
[Validation](../compare/validation.mjs) checks each recording independently
against the expected cases and operations. Missing survey observations
also fail this check. Only TypeScript supplies the extra ASCII spelling.
When adding a suite, define its schema, expected checks, profile and
[judgement rules](../compare/suites/) together.

## Profiles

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

Use `conformance` for just the selected suites and `test` to include
the driver and adapter regression tests. The mCBOR and JSON profiles
run the library's development adapter without loading COSE.TS. Only
`x509` and `all` need the certificate corpus and the DER reader.
Use `--offline` on a prepared checkout to skip npm installation and .NET restore.

A full run generates `results/cose-features.md` from the normative verdicts.
Run `npm run docs:features` to validate and replay those recordings and update
the [published matrix](cose-features.md). CI compares the generated
report with the checked-in page using `npm run docs:check`.

## Replay and exact inputs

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

## Reading the results

- `results/dependencies.md` — source revisions and installed versions from
  `npm run docs:resolved` after a full run. See the [repository map](architecture.md#which-revision-did-i-test).
- `results/report.md` — summary, normative failures, cross-implementation
  divergences, survey observations.
- `results/report.html` — self-contained interactive HTML report with suite,
  implementation, outcome and full-text filtering plus clickable vector details.
- `results/junit.xml` — JUnit XML export for CI clients (normative checks per
  suite; survey observations isolated in a non-failing `surveys` testsuite).
- [FINDINGS.md](../FINDINGS.md) — the curated outcome: what interoperates, what
  each specification question was decided as, and what the cross-signing work
  surfaced that no single implementation could have.

## Benchmarks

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
smoke sample in a separate directory. CI runs this check on all three platforms
so a runner that omits its peak memory measurement fails before Nightly.
For individual operations, large
documents, memory and bundle measurements, run `npm run benchmark` inside
`libs/MetrologicalCBOR.TS`. Timing differences depend on the machine and
load. Regression tests check the results and statistics without imposing a
wall-clock threshold.

## Vector bundles

`npm run vectors:bundle` packages all specification
annex vectors and local vectors into `results/vectors-bundle/` with a
deterministic `manifest.json` (recording specification/conformance commits and
per-file SHA-256 hashes) and `SHA256SUMS`. Run `npm run vectors:verify` to
verify bundle integrity.

## Dependency pins

`npm run pins:check` reads the direct MetrologicalCBOR.NET pin from HEAD and
the nested pin from the COSE.NET commit recorded there. It also checks the
three working revisions. This catches disagreement that the project override
in [Directory.Build.props](../Directory.Build.props) can hide from the build.
If it fails, inspect `git submodule status --recursive` before updating any
checkout. When upgrading the codec, update its pin inside COSE.NET first,
then align both top-level pins for the same CI run.

CI checks every pinned checkout. Nightly checks it before switching to branch
tips, where the direct codec may intentionally be newer. The check covers
these Git dependencies only. The validator uses its own npm and Cargo locks.

## Continuous integration

The [public dashboard](dashboard.md) publishes the latest pinned CI and
upstream Nightly evidence from master, including incomplete runs. Select a
platform to open the report and download the verified vector bundle.

CI exercises the pinned submodules on Windows with Node.js 24.11.0 and
on Debian 13 with the latest 24.x, both with Python 3.13. Ubuntu uses
Node.js 26 and Python 3.12. All three jobs run on pushes to master and
pull requests targeting master.
Nightly tests the configured branch tips of all top-level submodules on Windows and Debian.
Only Wycheproof stays at its pin.

Every job runs the [validator mutations](validator.md#second-opinions-and-mutations)
as part of `npm test`. Ubuntu in CI and Debian in Nightly also install
`wasm32-unknown-unknown` and run `npm run validator:wasm`.

Nightly runs nine benchmark rounds per reader. Each platform keeps up to
30 observations in the Actions cache and uploads a copy of the history
and its summary under `results/trends/`. The summary shows ten recent runs
and differences from the previous observation. A missing cache starts
a new series. Missing results appear as dashes. Performance deltas help
investigation and have no pass threshold on shared runners.

Dependabot checks git submodules daily and proposes pin changes through
pull requests subject to the same CI. Review the pinned results before
merging. GitHub Actions, tsx and Ajv have weekly update checks.

## Directories

| Directory | Contents |
|---|---|
| [libs](../.gitmodules) | Thirteen pinned repositories: specification, `MetrologicalCBOR.{NET,TS,PY,RS,GO}`, `COSE.{NET,TS,PY,RS,GO}`, `MetrologicalCBORValidator` and Wycheproof |
| [vectors](../vectors/) | Additional measurement, JSON, robustness, COSE and X.509 cases |
| [regressions](../regressions/) | Reproducible differential inputs and expected results |
| [runners](../runners/) | C#, TypeScript, Python, Rust and Go adapters |
| [examples](../examples/) | Protocol v1 Runner SDK sample adapter |
| [docs](.) | Interoperability guide, Runner SDK and historical findings |
| [compare](../compare/) | Validation, cross-feeds, comparison, reporting, bundling and mutation tests |
| [tools](../tools/) | Certificate, key agreement and EdDSA vector generators and the independent DER reader |
| `results/` | Generated reports (Markdown, HTML, JUnit XML), recordings, vector bundles, benchmarks and mutation evidence |
