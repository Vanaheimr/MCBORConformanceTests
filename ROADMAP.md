# Conformance roadmap

[Current findings](FINDINGS.md) · [Running the tests](README.md#running)

## Next work

| Priority | Proposal | Completion criterion |
|---|---|---|
| P3.5 | Validator integration | Exercise `MetrologicalCBORValidator` against shared examples once implemented upstream and document the operations it supports. |
| P3.6 | Python COSE and X.509 | Add a fourth COSE/X.509 participant (alongside C# Styx, TypeScript `COSE.TS`, and Rust `COSE.RS`) when a suitable Python implementation is available. Keep unsupported checks out of the pass count. |

## Ongoing checks

- Review new [divergences](compare/expected-divergences.json) and retire resolved exceptions.
- Map new specification sections and keep selected RFC topics linked to test evidence.
- Review automated pin proposals against CI and inspect the [Nightly results](https://github.com/Vanaheimr/MCBORConformanceTests/actions/workflows/nightly.yml).
- Turn each newly discovered blind spot into a [mutation](README.md#mutation-testing) and a regression.

## Completed

| Milestone | Evidence |
|---|---|
| P0 | [Explicit coverage factors and byte preservation](FINDINGS.md#current-decisions) |
| P1 | [Divergence and coverage checks, registry and resource limits](README.md#regression-policy) |
| P2 | [Differential tests](README.md#four-way-differential-tests), [benchmarks](README.md#benchmarks), [coverage](README.md#specification-coverage), [runtime and pin checks](README.md#continuous-integration) |
| P3.1 | [Interactive HTML report](README.md#reading-the-results) (`compare/html-report.mjs` -> `results/report.html`) |
| P3.2 | [JUnit XML export](README.md#reading-the-results) (`compare/junit.mjs` -> `results/junit.xml`, surveys isolated from normative failures) |
| P3.3 | [Versioned test vector bundles](README.md#versioned-vector-bundles-and-runner-sdk) (`compare/bundle-vectors.mjs`, SHA-256 manifest + verification) |
| P3.4 | [Runner SDK (Protocol v1)](docs/runner-sdk.md) with reference adapter (`examples/runner-sdk/sample-runner.mjs`) and validation tests |
| P3.7 | [Mutation testing](README.md#mutation-testing) across comparison code and recorded observations |
| P3.8 | [Generated mutation testing](README.md#versioned-vector-bundles-and-runner-sdk) (`compare/generated-mutations.mjs`, scheduled in Nightly) |
