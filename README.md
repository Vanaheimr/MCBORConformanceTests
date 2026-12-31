# Metrological CBOR Conformance Tests

[![CI](https://github.com/Vanaheimr/MCBORConformanceTests/actions/workflows/ci.yml/badge.svg)](https://github.com/Vanaheimr/MCBORConformanceTests/actions/workflows/ci.yml)
[![Nightly](https://github.com/Vanaheimr/MCBORConformanceTests/actions/workflows/nightly.yml/badge.svg)](https://github.com/Vanaheimr/MCBORConformanceTests/actions/workflows/nightly.yml)

[Metrological CBOR](https://github.com/OpenChargingTechnology/Whitepapers/tree/master/MetrologicalCBOR)
(CBOR tag 44252) stores a measured value with its unit, precision and
uncertainty, for example `(230.00 ±0.12) V, k=2`. COSE signs and encrypts it. A
signature covers bytes, so if two libraries encode the same reading differently,
a signature made with one fails in the other.

This project checks that the libraries below follow the specifications and
understand each other.

## Projects under test

| Language | Measured values | Signatures, encryption and certificates |
|---|---|---|
| C# | [MetrologicalCBOR.NET](https://github.com/Vanaheimr/MetrologicalCBOR.NET) | [COSE.NET](https://github.com/Vanaheimr/COSE.NET) |
| TypeScript | [MetrologicalCBOR.TS](https://github.com/Vanaheimr/MetrologicalCBOR.TS) | [COSE.TS](https://github.com/Vanaheimr/COSE.TS) |
| Python | [MetrologicalCBOR.PY](https://github.com/Vanaheimr/MetrologicalCBOR.PY) | [COSE.PY](https://github.com/Vanaheimr/COSE.PY) |
| Rust | [MetrologicalCBOR.RS](https://github.com/Vanaheimr/MetrologicalCBOR.RS) | [COSE.RS](https://github.com/Vanaheimr/COSE.RS) |
| Go | [MetrologicalCBOR.GO](https://github.com/Vanaheimr/MetrologicalCBOR.GO) | [COSE.GO](https://github.com/Vanaheimr/COSE.GO) |

The suite also [tests](docs/validator.md) the
[MetrologicalCBORValidator](https://github.com/Vanaheimr/MetrologicalCBORValidator),
which uses both TypeScript libraries. [Open the validator](https://vanaheimr.github.io/MetrologicalCBORValidator/).

## Conformance and interoperability

**Conformance** means that each library does what the specification and the RFCs
require. Every library gets the same test vectors. The expected results are fixed
in advance, so a mistake that all five share still fails.

**Interoperability** means that each library can use what the others produce. The
output of each one goes to the other four, in all twenty directions: text and
JSON are converted back to the same bytes, signatures and MACs are verified,
messages are decrypted and certificate chains are validated.

| Question | How it is checked |
|---|---|
| Is every part of the specification covered? | Each section that sets rules needs evidence from all five libraries, or the run fails. [Coverage](docs/coverage.md) |
| Is bad input refused? | Malformed CBOR, forged messages, invalid certificates and exceeded limits must be rejected. [Coverage](docs/coverage.md#size-limits) |
| Do the libraries agree beyond the fixed vectors? | Generated readings are compared in all five, with new ones every night. [Differential tests](docs/test-methods.md#five-way-differential-tests) |
| Does the cryptography withstand known mistakes? | The public Wycheproof vectors run against all five COSE libraries. [Wycheproof](docs/wycheproof.md) |
| Can a difference go unnoticed? | Any difference that is not recorded with a reason fails the run. [Regression policy](docs/test-methods.md#regression-policy) |
| Would the suite notice a fault? | Deliberate faults are built in, and each one must be detected. [Mutation tests](docs/test-methods.md#mutation-testing) |
| Does it stay that way? | CI tests fixed versions on Windows, Ubuntu and Debian. Nightly tests the newest commits. [CI](docs/running.md#continuous-integration) |

## Current state

[CI at `3359570`](https://github.com/Vanaheimr/MCBORConformanceTests/actions/runs/52879881937)
passed on Windows, Ubuntu and Debian 13 on 2026-12-31. The run used the
pinned libraries and [validator `0106aa8`](https://github.com/Vanaheimr/MetrologicalCBORValidator/commit/0106aa8ee3532da2b8b051f74c50879484778bfa).

| Check | Result |
|---|---:|
| [Normative checks](FINDINGS.md#current-decisions), including 739 across implementations | 8,254 / 8,254 |
| Specification and RFC sections with evidence | 30 / 30 |
| [Validator](docs/validator.md), including 30 charging session cases | 631 / 631 |
| Validator second opinions in TypeScript and Rust/Wasm on Ubuntu | 17 / 17 |
| Deliberate validator faults detected | 3 / 3 |
| Wycheproof across five libraries | 65,395 / 65,395 |
| Differential comparisons, seed 44252 | 2,527 / 2,527 |
| Deliberate faults detected in the five-library comparison | 31 / 31 |

The separate [private unit registration tests](FINDINGS.md#45-private-unit-registration-added-2026-12-30)
cover six IDs in each language (30 cases outside the required result count).

[Nightly at `263b231`](https://github.com/Vanaheimr/MCBORConformanceTests/actions/runs/52855617901)
tested upstream revisions on 2026-12-30. Windows and Debian 13 each passed
39,007 differential checks on 2,053 readings (seed 156) and detected all
40 [sampled mutations](docs/test-methods.md#generated-mutations).

The only recorded differences concern
[seven EdDSA survey cases](FINDINGS.md#38-one-eddsa-signature-two-verdicts-added-2026-12-27).
These cases are separate from the normative checks.

## Quick start

You need .NET SDK 11, Node.js 24.11, Python 3.10, Rust 1.89 and Go 1.26, or newer.

```sh
git clone --recurse-submodules https://github.com/Vanaheimr/MCBORConformanceTests.git
cd MCBORConformanceTests
npm ci
npm ci --omit=dev --prefix libs/MetrologicalCBORValidator
npm run pins:check
npm test
```

The report is in `results/report.md` and, with filters, in `results/report.html`.
The [pin check](docs/running.md#dependency-pins) compares the direct and nested
MetrologicalCBOR.NET revisions. See [validator tests](docs/validator.md) for
charging sessions, fault injection and the separate Wasm build.

## Documentation

- [Running the suite](docs/running.md): setup, profiles, results, benchmarks and CI
- [What is checked](docs/coverage.md) and the [COSE feature matrix](docs/cose-features.md)
- [Test methods](docs/test-methods.md): differential, regression and mutation tests
- [Interoperability guide](docs/interop.md): JSON, signatures, encryption and certificates in detail
- [Repository map](docs/architecture.md) and [dependencies](docs/dependencies.md)
- [Findings](FINDINGS.md): what the tests found and what was decided
- [Runner SDK](docs/runner-sdk.md): how to add another implementation
- [Roadmap](ROADMAP.md) and [notes for contributors and coding agents](AGENTS.md)

## License

[Apache License 2.0](LICENSE)
