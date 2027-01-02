# Conformance roadmap

[Current findings](FINDINGS.md) · [Running the tests](docs/running.md#setup)

## Current scope

[Completed milestones](#completed) cover five implementations and all
twenty directions of exchange. The [dashboard](https://vanaheimr.github.io/MCBORConformanceTests/)
shows the latest pinned CI and upstream Nightly results. Use the
[history view](https://vanaheimr.github.io/MCBORConformanceTests/?tab=history)
to trace a regression before changing a pin. Compare [published packages](docs/dashboard.md#published-packages)
with Git or [inspect one vector](docs/dashboard.md#vector-explorer) across all five implementations.

The [structure comparison](docs/dashboard.md#comparing-cbor-structures) shows
byte offsets, encoded lengths and COSE fields for two sources in one case.

[Requirement coverage](docs/coverage.md#requirement-coverage) tracks evidence
for each reader and distinguishes accepted inputs, expected refusals and gaps.
The [first assessment](FINDINGS.md#50-requirement-coverage-added-2027-01-02)
records the limits of the current probes.

The [TypeScript pin review](FINDINGS.md#51-typescript-pin-review-added-2027-01-02)
compares the revisions tested in CI #230 and Nightly #163. We adopted both
TypeScript updates and kept the specification pin and test expectations unchanged.

## Proposed

- P3.20 · Reproduce an individual case locally from its suite and ID.

## Deferred

Revisit an optional Charging Tickets profile for all five implementations
when the [draft](libs/specification/ChargingTickets/README.md) stabilizes.
Start with the five reference vectors in §12. The existing
[charging session checks](docs/validator.md#charging-sessions) cover signed
meter readings and session verdicts.

## Ongoing checks

- Review new normative wording, map new probes to exact verdicts and revisit
  known gaps, starting with wire aliases, JSON Pointer selection and numeric limits.
- Review new package names and verify publisher ownership before enabling a first release on NuGet, PyPI or crates.io.
- Investigate package regressions and check the Pages smoke test after each deployment.
- Review new [divergences](compare/expected-divergences.json) and retire resolved exceptions.
- Map new specification sections and keep selected RFC topics linked to test evidence.
- Review automated pin proposals against CI and inspect the [Nightly results](https://github.com/Vanaheimr/MCBORConformanceTests/actions/workflows/nightly.yml).
- Turn each newly discovered blind spot into a [mutation](docs/test-methods.md#mutation-testing) and a regression.
- Keep browser interaction tests in the [validator repository](https://github.com/Vanaheimr/MetrologicalCBORValidator).
  This suite checks the worker, exported reports and both verification engines.

## Completed

| Milestone | Evidence |
|---|---|
| P0 | [Explicit coverage factors and byte preservation](FINDINGS.md#current-decisions) |
| P1 | [Divergence and coverage checks, registry and resource limits](docs/test-methods.md#regression-policy) |
| P2 | [Differential tests](docs/test-methods.md#five-way-differential-tests), [benchmarks](docs/running.md#benchmarks), [coverage](docs/coverage.md#specification-coverage), [runtime and pin checks](docs/running.md#continuous-integration) |
| P3.1 | [Interactive HTML report](docs/running.md#reading-the-results) (`compare/html-report.mjs` -> `results/report.html`) |
| P3.2 | [JUnit XML export](docs/running.md#reading-the-results) (`compare/junit.mjs` -> `results/junit.xml`, surveys isolated from normative failures) |
| P3.3 | [Versioned test vector bundles](docs/running.md#vector-bundles) (`compare/bundle-vectors.mjs`, SHA-256 manifest + verification) |
| P3.4 | [Runner SDK (Protocol v1)](docs/runner-sdk.md) with reference adapter (`examples/runner-sdk/sample-runner.mjs`) and validation tests |
| P3.5 | [Validator integration](docs/validator.md) with 631 required checks across 19 suites and Draft 2020-12 report validation |
| P3.6 | [Python COSE and X.509](docs/coverage.md#libraries-and-profiles) (`libs/COSE.PY`, full 4-way COSE/X.509 cross-verification across C#, TypeScript, Python and Rust) |
| P3.7 | [Mutation testing](docs/test-methods.md#mutation-testing) across comparison code and recorded observations |
| P3.8 | [Generated mutation testing](docs/test-methods.md#generated-mutations) (`compare/generated-mutations.mjs`, scheduled in Nightly) |
| P3.9 | [Wycheproof vectors](docs/wycheproof.md) (`libs/wycheproof`, `compare/wycheproof.mjs`, 13,079 cases for signatures and key agreement in all five languages) |
| P3.10 | [Go MetrologicalCBOR and COSE](FINDINGS.md#44-go-as-the-fifth-implementation-added-2026-12-29) (`libs/MetrologicalCBOR.GO`, `libs/COSE.GO`, full 5-way conformance, differential and Wycheproof coverage across C#, TypeScript, Python, Rust and Go) |
| P3.11 | [Dependency pins](docs/running.md#dependency-pins) check both MetrologicalCBOR.NET gitlinks and their checkouts in CI and before Nightly advances upstream |
| P3.12 | [Validator second opinions and mutations](docs/validator.md#second-opinions-and-mutations) run 17 TypeScript and Rust/Wasm comparisons and detect three simulated worker faults |
| P3.13 | [Charging session conformance](docs/validator.md#charging-sessions) covers 30 cases with signed records, split documents, meter identity, time, exact energy and report checks |
| P3.14 | [Public dashboard](docs/dashboard.md) publishes the HTML report, per-direction case links, revisions and verified vector download for each current platform |
| P3.15 | [Interoperability badges](docs/dashboard.md#badge-rules) evaluate signing, encryption, MACs, countersignatures and X.509 separately and report coverage, validator and Wycheproof totals |
| P3.16 | [Run history](docs/dashboard.md#comparing-runs) compares pinned and upstream results, changes in revisions, vectors, cases, coverage and features, and matched benchmark measurements |
| P3.17 | [Browser checks](docs/dashboard.md#browser-checks) test desktop and mobile layouts, accessibility, badge endpoints, links and downloads before publication and smoke-test the live deployment |
| P3.18 | [Release conformance](docs/dashboard.md#published-packages) compares published library pairs with Git in Ubuntu CI and reports a separate badge for each of five registries |
| P3.19 | [Vector explorer](docs/dashboard.md#vector-explorer) shows the original case, CBOR representations, five recordings and judge decisions, with case links, JSON downloads and validator handoff |
| P3.21 | [CBOR structure comparison](docs/dashboard.md#comparing-cbor-structures) pairs inputs, expected encodings and recorded outputs by wire order, highlights differing bytes and expands COSE headers and embedded CBOR |
| P3.23 | [Requirement coverage](docs/coverage.md#requirement-coverage) maps clauses and selected test topics to positive and negative checks per reader, detects lost evidence and links the dashboard to vectors and sources |
