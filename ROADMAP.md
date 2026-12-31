# Conformance roadmap

[Current findings](FINDINGS.md) · [Running the tests](docs/running.md#setup)

## Next work

The suite covers five implementations and all twenty directions of exchange.
[Milestones through P3.13](#completed) are complete. The following three
milestones are proposals.

### P3.14 Public conformance dashboard

Publish the [HTML report](docs/running.md#reading-the-results) on GitHub Pages
so readers can inspect a result without downloading an Actions artifact.

- Show which implementations produced and consumed each message. Let readers
  trace a result to the test case, platform, workflow run and pinned revisions.
- Show specification coverage, validator results and Wycheproof results
  separately. Keep survey observations distinct from required checks.
- Link the [verified vector bundle](docs/running.md#vector-bundles) and the
  [online validator](https://vanaheimr.github.io/MetrologicalCBORValidator/).

### P3.15 Interoperability badges

Publish Shields.io JSON files alongside the dashboard. Each badge should link
to the cases it summarizes and identify the revision tested.

- Report signing, encryption, MACs, countersignatures and X.509 separately.
  Count a direction as passing only when all required cases for that pair pass.
- Give validator, coverage and Wycheproof checks their own totals. Derive
  every count from the run and show missing or incomplete results explicitly.
- Test that a failure in one area changes its badge and leaves unrelated
  results intact.

### P3.16 Run history and regressions

Build on the [Nightly history](docs/running.md#continuous-integration) and
[trend summaries](compare/trends.mjs). Nightly already retains up to 30
observations per platform.

- Compare pinned CI runs with upstream Nightly runs. Show which revisions,
  vectors and platforms changed between the selected runs.
- Identify newly failing and recovered cases, changes in coverage and changes
  in the [COSE feature matrix](docs/cose-features.md). Mark gaps in the history.
- Compare runtime and peak memory for matching workloads on the same platform.
  Keep performance changes advisory on shared runners.

## Deferred

Revisit an optional Charging Tickets profile for all five implementations
when the [draft](libs/specification/ChargingTickets/README.md) stabilizes.
Start with the five reference vectors in §12. The existing
[charging session checks](docs/validator.md#charging-sessions) cover signed
meter readings and session verdicts.

## Ongoing checks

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
