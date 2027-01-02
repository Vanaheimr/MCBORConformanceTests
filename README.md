# Metrological CBOR Conformance Tests

[![CI](https://github.com/Vanaheimr/MCBORConformanceTests/actions/workflows/ci.yml/badge.svg?branch=master&event=push)](https://github.com/Vanaheimr/MCBORConformanceTests/actions/workflows/ci.yml?query=branch%3Amaster+event%3Apush)
[![Nightly](https://github.com/Vanaheimr/MCBORConformanceTests/actions/workflows/nightly.yml/badge.svg?branch=master)](https://github.com/Vanaheimr/MCBORConformanceTests/actions/workflows/nightly.yml?query=branch%3Amaster)

[Metrological CBOR](https://github.com/OpenChargingTechnology/Whitepapers/tree/master/MetrologicalCBOR)
(CBOR tag 44252) stores a measured value with its unit, precision and
uncertainty, for example `(230.00 ±0.12) V, k=2`. COSE signs and encrypts it. A
signature covers bytes, so if two libraries encode the same reading differently,
a signature made with one fails in the other.

This suite checks five implementations against the same vectors, then passes
each implementation's output to the other four. [See the results](#current-state)
or [run the suite](#quick-start).

[Explore the dashboard](https://vanaheimr.github.io/MCBORConformanceTests/) · [Explore vectors](https://vanaheimr.github.io/MCBORConformanceTests/?tab=vectors) · [Compare runs](https://vanaheimr.github.io/MCBORConformanceTests/?tab=history) · [Tested revisions](https://vanaheimr.github.io/MCBORConformanceTests/?tab=sources)

[![Signing](https://img.shields.io/endpoint?url=https%3A%2F%2Fvanaheimr.github.io%2FMCBORConformanceTests%2Fbadges%2Fsigning.json)](https://vanaheimr.github.io/MCBORConformanceTests/?area=signing)
[![Encryption](https://img.shields.io/endpoint?url=https%3A%2F%2Fvanaheimr.github.io%2FMCBORConformanceTests%2Fbadges%2Fencryption.json)](https://vanaheimr.github.io/MCBORConformanceTests/?area=encryption)
[![MACs](https://img.shields.io/endpoint?url=https%3A%2F%2Fvanaheimr.github.io%2FMCBORConformanceTests%2Fbadges%2Fmacs.json)](https://vanaheimr.github.io/MCBORConformanceTests/?area=macs)
[![Countersignatures](https://img.shields.io/endpoint?url=https%3A%2F%2Fvanaheimr.github.io%2FMCBORConformanceTests%2Fbadges%2Fcountersignatures.json)](https://vanaheimr.github.io/MCBORConformanceTests/?area=countersignatures)
[![X.509](https://img.shields.io/endpoint?url=https%3A%2F%2Fvanaheimr.github.io%2FMCBORConformanceTests%2Fbadges%2Fx509.json)](https://vanaheimr.github.io/MCBORConformanceTests/?area=x509)
[![Coverage](https://img.shields.io/endpoint?url=https%3A%2F%2Fvanaheimr.github.io%2FMCBORConformanceTests%2Fbadges%2Fcoverage.json)](https://vanaheimr.github.io/MCBORConformanceTests/?area=coverage)
[![Validator](https://img.shields.io/endpoint?url=https%3A%2F%2Fvanaheimr.github.io%2FMCBORConformanceTests%2Fbadges%2Fvalidator.json)](https://vanaheimr.github.io/MCBORConformanceTests/?area=validator)
[![Wycheproof](https://img.shields.io/endpoint?url=https%3A%2F%2Fvanaheimr.github.io%2FMCBORConformanceTests%2Fbadges%2Fwycheproof.json)](https://vanaheimr.github.io/MCBORConformanceTests/?area=wycheproof)

## Projects under test

| Language | Measured values | Signatures, encryption and certificates |
|---|---|---|
| C# | [MetrologicalCBOR.NET](https://github.com/Vanaheimr/MetrologicalCBOR.NET) | [COSE.NET](https://github.com/Vanaheimr/COSE.NET) |
| TypeScript | [MetrologicalCBOR.TS](https://github.com/Vanaheimr/MetrologicalCBOR.TS) | [COSE.TS](https://github.com/Vanaheimr/COSE.TS) |
| Python | [MetrologicalCBOR.PY](https://github.com/Vanaheimr/MetrologicalCBOR.PY) | [COSE.PY](https://github.com/Vanaheimr/COSE.PY) |
| Rust | [MetrologicalCBOR.RS](https://github.com/Vanaheimr/MetrologicalCBOR.RS) | [COSE.RS](https://github.com/Vanaheimr/COSE.RS) |
| Go | [MetrologicalCBOR.GO](https://github.com/Vanaheimr/MetrologicalCBOR.GO) | [COSE.GO](https://github.com/Vanaheimr/COSE.GO) |

The [online validator](https://vanaheimr.github.io/MetrologicalCBORValidator/)
uses both TypeScript libraries. See the [validator tests](docs/validator.md)
and [source code](https://github.com/Vanaheimr/MetrologicalCBORValidator).

## Conformance and interoperability

**Conformance** means that each library does what the specification and the RFCs
require. Every library gets the same test vectors. The expected results are fixed
in advance, so a mistake that all five share still fails.

**Interoperability** means that each library can use what the others produce.
The suite checks all twenty directions. Readers convert text and JSON back to
the same bytes, verify signatures and MACs, decrypt messages and validate
certificate chains.

| Question | How it is checked |
|---|---|
| What does the suite cover? | The [requirement matrix](docs/coverage.md#requirement-coverage) separates positive cases, refusals and gaps for each reader. Section counts are reported independently. |
| Is bad input refused? | Malformed CBOR, forged messages, invalid certificates and exceeded limits must be rejected. [Coverage](docs/coverage.md#size-limits) |
| Do the libraries agree beyond the fixed vectors? | Generated readings are compared in all five, with new ones every night. [Differential tests](docs/test-methods.md#five-way-differential-tests) |
| Does the cryptography withstand known mistakes? | The public Wycheproof vectors run against all five COSE libraries. [Wycheproof](docs/wycheproof.md) |
| Can a difference go unnoticed? | Any difference that is not recorded with a reason fails the run. [Regression policy](docs/test-methods.md#regression-policy) |
| Would the suite notice a fault? | Deliberate faults are built in, and each one must be detected. [Mutation tests](docs/test-methods.md#mutation-testing) |
| Does it stay that way? | [CI](docs/running.md#continuous-integration) tests pinned revisions. Nightly follows upstream branches and keeps Wycheproof pinned. |

## Current state

The badges show the latest completed pinned CI run. The figures below document a specific run.

[CI #230 at `921583d`](https://github.com/Vanaheimr/MCBORConformanceTests/actions/runs/53293301008)
passed on Windows, Ubuntu and Debian 13 on 2027-01-02. The run used the
pinned libraries and [validator `61fa6ac`](https://github.com/Vanaheimr/MetrologicalCBORValidator/commit/61fa6ac39b1f84b71d696a5ce25eea70988447e2).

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

[Nightly #163 at `921583d`](https://github.com/Vanaheimr/MCBORConformanceTests/actions/runs/53345668073)
tested upstream revisions on 2027-01-02, including the
[two new TypeScript pins](FINDINGS.md#51-typescript-pin-review-added-2027-01-02).
Windows and Debian 13 each passed 39,007 differential checks on 2,053
readings (seed 163) and detected all
40 [sampled mutations](docs/test-methods.md#generated-mutations).

The only recorded differences concern
[seven EdDSA survey cases](FINDINGS.md#38-one-eddsa-signature-two-verdicts-added-2026-12-27).
These cases are separate from the normative checks.

Select a direction on the [dashboard](https://vanaheimr.github.io/MCBORConformanceTests/) to inspect individual checks. Each interoperability badge combines all pinned CI platforms. See [badge rules and local builds](docs/dashboard.md).

### Requirement coverage

[Explore the matrix](https://vanaheimr.github.io/MCBORConformanceTests/?tab=requirements)
or open `results/coverage.md` after a full run. All three platforms in CI #230
reported **69 passing rows, 8 gaps and 4 survey rows**.
The 81 rows include 71 specification clauses, nine selected RFC exercises and
one parser policy. [Findings §50](FINDINGS.md#50-requirement-coverage-added-2027-01-02)
explains why all 30 section checks can pass while individual probes are missing.

## Published releases

[![npm releases](https://img.shields.io/endpoint?url=https%3A%2F%2Fvanaheimr.github.io%2FMCBORConformanceTests%2Fbadges%2Frelease-npm.json)](https://vanaheimr.github.io/MCBORConformanceTests/?tab=releases)
[![NuGet releases](https://img.shields.io/endpoint?url=https%3A%2F%2Fvanaheimr.github.io%2FMCBORConformanceTests%2Fbadges%2Frelease-nuget.json)](https://vanaheimr.github.io/MCBORConformanceTests/?tab=releases)
[![PyPI releases](https://img.shields.io/endpoint?url=https%3A%2F%2Fvanaheimr.github.io%2FMCBORConformanceTests%2Fbadges%2Frelease-pypi.json)](https://vanaheimr.github.io/MCBORConformanceTests/?tab=releases)
[![crates.io releases](https://img.shields.io/endpoint?url=https%3A%2F%2Fvanaheimr.github.io%2FMCBORConformanceTests%2Fbadges%2Frelease-crates.json)](https://vanaheimr.github.io/MCBORConformanceTests/?tab=releases)
[![Go Modules releases](https://img.shields.io/endpoint?url=https%3A%2F%2Fvanaheimr.github.io%2FMCBORConformanceTests%2Fbadges%2Frelease-go.json)](https://vanaheimr.github.io/MCBORConformanceTests/?tab=releases)

[Release results](https://vanaheimr.github.io/MCBORConformanceTests/?tab=releases) compare one published pair at a time with the pinned Git run on Ubuntu. Grey badges indicate unpublished or untested packages. [Run locally](docs/dashboard.md#published-packages).

## Roadmap

[P3.23](ROADMAP.md#completed) adds requirement coverage alongside the
[P3.21 CBOR structure comparison](docs/dashboard.md#comparing-cbor-structures). [Inspect the symbolic unit](https://vanaheimr.github.io/MCBORConformanceTests/?tab=vectors&suite=values&case=spec5-07-symbolic-unit)
to see where the input and canonical encoding differ, then compare the expected
bytes with any reader. See [ongoing checks](ROADMAP.md#ongoing-checks).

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
- [Notes for contributors and coding agents](AGENTS.md)

## License

[Apache License 2.0](LICENSE)
