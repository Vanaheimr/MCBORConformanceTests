# Conformance roadmap

[Current findings](FINDINGS.md) · [Running the tests](README.md#running)

## Next work

| Priority | Proposal | Completion criterion |
|---|---|---|
| P3.1 | Interactive HTML report | Filter by profile, implementation and outcome, then trace a result to the original vector. |
| P3.2 | JUnit export | A CI client can import a failing example and identify the reader, suite, case and check. Surveys stay separate. |
| P3.3 | Versioned test vectors | An independent consumer can verify the archive hashes and identify the pinned specification. |
| P3.4 | Runner SDK | A sample adapter passes the protocol validation and replay checks using the documented interface. |
| P3.5 | Validator integration | Exercise MetrologicalCBORValidator against shared examples and document the operations it supports. |
| P3.6 | Python COSE and X.509 | Add a third participant when a suitable implementation is available. Keep unsupported checks out of the pass count. |
| P3.8 | Generated mutations | The curated set in P3.7 only shows that known blind spots stay closed. A mutation tool such as Stryker generates mutants of `compare/` on a schedule, for example in the Nightly. The runners (`Program.cs`, `runner.ts`, `runner.py`) are mutated too. The score and the surviving mutants are reported, and each survivor that matters becomes a curated mutation and a regression. |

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
| P2 | [Differential tests](README.md#three-way-differential-tests), [benchmarks](README.md#benchmarks), [coverage](README.md#specification-coverage), [runtime and pin checks](README.md#continuous-integration) |
| P3.7 | [Mutation testing](README.md#mutation-testing) across comparison code and recorded observations |
