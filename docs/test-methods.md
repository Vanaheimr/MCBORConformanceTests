# Test methods

[Overview](../README.md) · [Run the suite](running.md) · [What is checked](coverage.md) · [Wycheproof](wycheproof.md)

Besides the fixed vectors the suite compares generated readings, refuses every
difference nobody has reviewed, and checks that it would notice a fault at all.

## Regression policy

The [divergence baseline](../compare/expected-divergences.json) lists the
divergences that are known, today the seven EdDSA rows of
[§38](../FINDINGS.md#38-one-eddsa-signature-two-verdicts-added-2026-12-27).
Each exception needs the full recorded observation, a reason and a reference.
New or changed observations fail the run. A resolved exception triggers a
review warning on a full run. An exception never cancels a normative failure.
Missing evidence, survey-only coverage and unmapped sections also fail.
A partial profile may leave unrelated sections outside its scope.

Resource probes cover truncated lengths, arrays and maps, UTF-8 and nesting.
Separate processes check the default registry, register private IDs 32768
and 65535, reject duplicate registrations and compare their exact wire bytes.
Registration never changes the default-reader recordings.

## Five-way differential tests

`npm test` runs the [regression corpus](../regressions/) and 128 generated
readings after the conformance suite. CI uses seed 44252. Nightly runs
2,048 generated readings with the GitHub run number as the seed, identical
on Windows and Debian. Re-running a workflow keeps its seed.

```sh
npm run differential -- --seed 44252 --cases 128
npm run differential -- --cases 0
npm run differential -- --replay regressions/explicit-unity.json
```

The [generator](../compare/differential/readings.mjs) builds exact signed
integers around CBOR width boundaries and the JavaScript safe integer limit.
It varies decimal scale, A/V/Wh, milli and kilo prefixes, uncertainty magnitude
and scale, coverage factor and distribution. The generator covers scales 0 through 28 for both value and uncertainty.
A separate adapter regression checks scales 27 through 30 and both sides of
the 96-bit coefficient limit. The generator computes reference
bytes and text independently using BigInt. The scope is the shared measurement
and JSON subset. COSE and X.509 have their own conformance profiles.

Each reading produces nineteen comparisons across C#, TypeScript, Python, Rust and Go.
They cover decoding, formatting, parsing canonical and supplied text, binary
re-encoding, JSON array output, JSON round trips, JSON input, truncated CBOR
and invalid uncertainty statements. Additional probes wrap a reading in an
array with true and null under one to four nested maps. They compare JSON
output, round trips and input with independently constructed bytes. Three
malformed CBOR variants and three malformed JSON variants must each fail
in the expected operation. Each reader must satisfy the reference
even if all five agree. The original binary representation of explicit
unity is checked separately from the canonical text. The differential counts
are separate from the normative vector counts.

Use an unsigned 32-bit seed and 0–10,000 generated readings. CLI arguments
override `MCBOR_SEED` and `MCBOR_CASES`. Add `--offline` to use restored
dependencies. The [driver](../compare/differential/run.mjs) checks the schema,
case coverage and input hashes of each runner recording.

### Reproducing a failure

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

The [explicit 1.00 case](../regressions/explicit-unity.json) reproduces the
old TypeScript text discrepancy at commit `28a33a8`. The shrinker reduced it
to [zero amperes with explicit unity](../regressions/zero-amperes-explicit-unity.json)
in four steps. Both remain in the corpus because a decimal and an integer
exercise different CBOR encodings.

## Mutation testing

After a successful full `npm test`, run `npm run mutation`. CI and Nightly
run both commands. The mutation step first verifies the input and recording
hashes and requires a passing full replay. Refresh stale recordings with
`npm test`.

The [catalogue](../compare/mutations.mjs) contains two kinds of deliberate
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

### Generated mutations

`npm run mutation:generated` systematically mutates
operators across `compare/` modules in an isolated copy and reports surviving
mutants in `results/mutations/generated-summary.md`. Nightly runs
`npm run mutation:generated -- --limit 40 --min-score 100` and requires
detection of all 40 mutants in discovery order. This sample currently
covers verdict handling in `outcomes.mjs` and the first suite checks in
`validation.mjs`. The unrestricted run reports on all target modules.
