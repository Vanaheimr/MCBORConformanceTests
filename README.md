# Metrological CBOR conformance tests

[![CI](https://github.com/Vanaheimr/MCBORConformanceTests/actions/workflows/ci.yml/badge.svg)](https://github.com/Vanaheimr/MCBORConformanceTests/actions/workflows/ci.yml)
[![Nightly](https://github.com/Vanaheimr/MCBORConformanceTests/actions/workflows/nightly.yml/badge.svg)](https://github.com/Vanaheimr/MCBORConformanceTests/actions/workflows/nightly.yml)

Cross-implementation conformance testing for **Metrological CBOR**
(CBOR tag 44252): the C# reference implementation ([Vanaheimr
Styx](https://github.com/Vanaheimr/Styx)) and the TypeScript reference
implementation
([MetrologicalCBOR.TS](https://github.com/Vanaheimr/MetrologicalCBOR.TS)) are
run against the same language-neutral vectors, against **each other**, and
against the specification
([OpenChargingTechnology/Whitepapers → MetrologicalCBOR](https://github.com/OpenChargingTechnology/Whitepapers/tree/master/MetrologicalCBOR)).

The [independent Python implementation](https://github.com/Vanaheimr/MetrologicalCBOR.PY) joins both for
the measurement and JSON suites. It implements the CBOR subset, unit
registry, text grammar and JSON conversion using only the Python standard
library. Each of the three readers consumes each of the other writers'
measurement text and JSON. COSE and X.509 remain C# and TypeScript suites.

The tag is registered: IANA assigned **44252** on 2026-08-19, with that
specification as its
["Description of semantics"](https://www.iana.org/assignments/cbor-tags/cbor-tags.xhtml).

A particular focus is the **CBOR ↔ JSON document conversion**, in which every
metrological value travels as one string in the metrological text format
(`"1.10 kWh"`, `"(230.00 ±0.12) V, k=2"`): the suite verifies that JSON
written by one implementation converts back to the same canonical bytes by
the other.

The second focus is **COSE cross-signing** ([RFC 9052](https://www.rfc-editor.org/rfc/rfc9052)):
each implementation signs, and the other one verifies. That is the sharpest
test of an encoder there is — a reading encodes to a pure function of its
value, unit, prefix and uncertainty, so two implementations disagreeing about
one byte produce signatures that fail at the other, and nothing in either
implementation's own test suite would show it. It runs over ECDSA on seven
curves, EdDSA on Ed25519 and Ed448, the three ML-DSA parameter sets of
RFC 9964 — where a 4627-byte signature over a thirty-byte reading is exactly
why a signed measurement belongs in CBOR rather than in base64 within JSON —
and both RSA families, RSASSA-PSS of RFC 8230 and RSASSA-PKCS1-v1_5 of
RFC 8812 — including a key with three prime factors, the multi-prime form RFC
8230 offers and requires of nobody, which both sides now sign with, to the same
bytes, and which this suite therefore requires of both
([FINDINGS.md](FINDINGS.md) §28).
Classical and post-quantum signatures also meet inside single messages: a
hybrid `COSE_Sign` carrying one of each, and a meter reading signed with the
key the meter was manufactured with and countersigned post-quantum by the
gateway that received it. That is what a fleet emits while it is being
migrated, and neither half of it can be tested by one implementation alone.

A third strand is **message authentication and encryption** — `COSE_Mac0` and
`COSE_Mac` with HMAC, `COSE_Encrypt0` and `COSE_Encrypt` with AES-GCM or
ChaCha20/Poly1305, and the recipient structures that carry a content key by `direct`, by AES key wrap, or
by ECDH-ES with HKDF — agreed with a recipient whose public key is all the
sender knows. These need no arrangement to be compared beyond the vector
supplying the key and the nonce, and for ECDH-ES the sender's ephemeral key:
everything about them is deterministic once those are fixed.

ECDH-ES gets more than agreement, for the reason FINDINGS §12 gives: its
`COSE_KDF_Context` is derived rather than transmitted, so a mistake made on both
sides opens perfectly. Its cases therefore also record the agreed secret, the
context and the derived key; check them against the COSE working group's
published examples, and where no example exists — ECDH-ES delivering a
ChaCha20/Poly1305 key, a recipient named by its certificate — against values
the case generator computes on its own, independently of both implementations;
include a key pair whose shared secret begins with a zero byte, found on
purpose; and carry messages that both implementations must *refuse*, each built
so that it opens for an implementation which skipped the check: three for the
point check, one for a recipient whose `x5t` names another certificate than
the one of the key in hand (EVQI Transport §6.8). The key-agreement keys and
certificates come from `tools/CertificateCorpus`, which owns them; the case
generator reads them rather than writing its own.

They are included for what they make visible rather than for what they protect.
A tag proves nothing to anyone who cannot also produce it; an encrypted message
proves even less about origin; and with more than one recipient the guarantee
stops distinguishing the recipients at all, since they all hold the same content
key. The metrological record therefore stays *signed*, with the symmetric forms
belonging on the link beneath it — eight bytes against sixty-four, or against
4627 post-quantum. The vector descriptions say so case by case, because a
passing row must not be read as more than it is.

The same argument runs a second time for **X.509 certificate chains**
([RFC 9360](https://www.rfc-editor.org/rfc/rfc9360)), where the message carries
the chain and the recipient holds only an anchor: each implementation signs a
reading with a certified key and then validates the *other* one's message,
which is where two DER parsers meet. The certificates come from a corpus minted
by Bouncy Castle rather than by either party being tested — a parser checked
against certificates its own package produced would agree with itself about any
misreading. Those certificates are also *signed* with every algorithm the two
have in common, which is a different question from the keys they certify: the
signature on a certificate is what gets verified, so a chain signed with ECDSA
says nothing about RSA however many RSA keys it carries. Two hierarchies of
four cover the RSA forms — the three identifiers of RFC 4055 Section 5 and the
three RSASSA-PSS parameter sets of its Section 3.1, which are the one place in
X.509 where an algorithm identifier does not say what it is
([FINDINGS.md](FINDINGS.md) §28). That argument holds for COSE.TS, which reads
certificates with a DER reader of its own. It does not hold for Styx, whose parser *is* Bouncy
Castle: for the C# side this corpus is the very self-check the sentence warns
about, and no number of certificates in it can expose the leniency of the
library that minted them. Closing that took the certificates of a third
encoder — `tools/X509Cases` writes certificate DER itself, and the encodings it
writes that are *not* DER are what found the divergence
[FINDINGS.md](FINDINGS.md) §25. A corpus minted by one of the parties
under test is blind in exactly the direction that party is blind.

The same tool now *signs*, which is one step further and was needed for two
questions. A certificate states its signature algorithm twice, and the copy
inside the body is under the signature, so a parameter that is odd
*consistently* — in both copies, with the signature still holding — cannot be
written over a finished certificate: it has to be minted. Nor can a key be
*relabelled*: `id-RSASSA-PSS` in the subject public key info says the key is
for RSASSA-PSS and nothing else, and Bouncy Castle will not write it, deriving
that field from the key rather than from the request. So the third encoder has
RSA of its own, both paddings, from the modular exponentiation up, and
`tools/CertificateCorpus` publishes two issuing keys for it to sign with. The
certificate it mints is the corpus's own leaf with one field written
differently, which the generator proves by minting it again with the field as
the corpus has it and refusing to run unless that comes out byte for byte.
What the two families found is three divergences, all closed since, by Styx
alone or by both, and the one place where a certificate
everybody agrees is correctly encoded is refused all the same
([FINDINGS.md](FINDINGS.md) §28).

Reading those encodings has a third party too: `tools/DerArbiter` answers the
one question they turn on — is this certificate a single DER encoding — with
`System.Formats.Asn1`, which is Microsoft's ASN.1 reader, is neither of the two
under test and is itself under test for nothing. It makes §25's premise a
measurement rather than this repository's claim: a tampering that had quietly
become valid DER would leave eight rows asking nothing, whatever those rows
require ([FINDINGS.md](FINDINGS.md) §27). What the two implementations must do
with such a certificate is required of them since 2026-11-02 rather than
recorded, which is what fails a run in which both go lenient at once — the one
thing recording could never catch, since agreement is all a comparison of the
two can see.

## Layout

| Path | Content |
|---|---|
| `libs/specification` | the specification (git submodule) — including `MetrologicalCBOR/test-vectors/`, the normative vector annex this suite executes |
| `libs/Styx` | the C# implementation (git submodule) |
| `libs/MetrologicalCBOR.TS` | the TypeScript implementation (git submodule) |
| `libs/MetrologicalCBOR.PY` | the Python implementation, protocol adapter and unit tests (git submodule) |
| `libs/COSE.TS` | [COSE.TS](https://github.com/Vanaheimr/COSE.TS) (git submodule) — the TypeScript COSE implementation, the second party the cross-signing tests need |
| `vectors/` | the suites that are not what a metrological value *is*, and so do not belong in the specification's annex: COSE cross-signing, authentication, encryption, `crit` and certificate chains — COSE is how a value is signed — plus `cbor-robustness` (the layer beneath the one the specification describes) `default-encoding` (what each library writes with its own default options, which is the one path every other suite bypasses) `json-escapes` (string escapes, which no JSON-carrying vector had ever contained) and `json-tags` (one case per row of the conversion table that nothing had reached) |
| `tools/CertificateCorpus/` | generates `vectors/cose-x509-corpus.json` — 26 certificates, deterministically, so it can be regenerated and diffed rather than believed. Also the keys: `privateKeys` for the ones that sign messages, each with the COSE algorithm it signs with, and `issuerKeys` for the two authority keys a third encoder mints under |
| `tools/EcdhCases/` | generates `vectors/cose-ecdh.json` from the noble primitives alone, independently of both implementations under test, and refuses to write anything unless it first reproduces a published working-group example byte for byte |
| `tools/X509Cases/` | generates `vectors/cose-x509-messages.json` the same way — signed messages carrying what neither implementation will construct: a thumbprint labelled with an algorithm that is not a hash algorithm (or with one that is and that neither of them computes), a certificate written down in an encoding that is not DER, a certificate source neither of them reads, `x5bag` and `x5u` ([FINDINGS.md](FINDINGS.md) §26), a signature algorithm carrying a parameter RFC 4055 Section 5 does not allow in both of the copies a certificate holds, and a key the certificate restricts to RSASSA-PSS, which is what `id-RSASSA-PSS` in a subject public key info means — the last two take minting, and so take RSA of its own ([FINDINGS.md](FINDINGS.md) §28). Rules both sides enforce on the way out, or header parameters neither of them writes at all, which is why only a third encoder can compare them |
| `tools/DerArbiter/` | a third reader, not a third encoder: for every message of `vectors/cose-x509-messages.json` it says how many certificates it carries and whether each is a single DER encoding, using `System.Formats.Asn1` and referencing nothing else. Normative about the vectors, and about neither implementation ([FINDINGS.md](FINDINGS.md) §27) |
| `runners/csharp/` | console runner referencing `Styx.csproj` (net11.0) |
| `runners/typescript/` | `tsx` runner importing the TS implementation from source |
| `runners/python/` | launcher for the pinned Python implementation |
| `compare/run.mjs` | coordinates [profiles](compare/profiles.mjs), [runners](compare/runners.mjs), [cross-feeds](compare/cross-feed.mjs), [judgement](compare/judge.mjs) and [reporting](compare/report.mjs) |
| `results/` | generated: raw recordings, `report.md`, `verdicts.json` |
| `FINDINGS.md` | the current findings and the open specification decisions |

## Running

Prerequisites: .NET SDK 11, Node.js ≥ 20, Python ≥ 3.10 (`python` on Windows,
`python3` elsewhere) and one-time network access for
NuGet restore and npm dependencies. Install the schema validator at the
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
| `cose` | Signing, critical headers, authentication, encryption and key agreement | `results/cose/` |
| `x509` | Certificate chains, message validation and the independent DER reader | `results/x509/` |

```sh
npm run conformance -- --profile json
npm run report -- --profile json
npm test -- --profile mcbor
```

### Implementation coverage

| Profile | Styx (C#) | TypeScript | Python | DER reader |
|---|---|---|---|---|
| `mcbor` | All cases | All cases and ASCII output | All cases | — |
| `json` | All cases | All cases | All cases | — |
| `cose` | All cases | COSE.TS | — | — |
| `x509` | All cases | COSE.TS | — | Certificate framing only |

The first two profiles exchange text and JSON in all six directions.
Shared verdicts compare the three writers directly as well as checking
each one against the vectors. A shared mistake still fails the vector.

[Coverage factors](vectors/coverage-factors.json) exercise the implicit
default, explicit 1, 1.0 and 1.00, a distribution, 2 and 2.00.
Under [Section 2.5](https://github.com/OpenChargingTechnology/Whitepapers/blob/master/MetrologicalCBOR/metrological-text.md#25-uncertainty),
`(5 ±1) V, k=1.00` becomes `(5 ±1) V`. The JSON string and ASCII
output follow the same rule. A factor of 2.00 retains its scale.
For these inputs `hex` is the original CBOR and `textHex` is the expected
encoding after parsing text. All three readers preserve an explicit factor and its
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
coverage of every private registry. The matrix also maps eight selected RFC topics for COSE
and X.509. It requires evidence per case from C# and TypeScript and, for
certificate message framing, the independent DER reader. A dash indicates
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

The [divergence baseline](compare/expected-divergences.json) starts empty.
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

### Three-way differential tests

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

Each reading produces nineteen comparisons across C#, TypeScript and Python.
They cover decoding, formatting, parsing canonical and supplied text, binary
re-encoding, JSON array output, JSON round trips, JSON input, truncated CBOR
and invalid uncertainty statements. Additional probes wrap a reading in an
array with true and null under one to four nested maps. They compare JSON
output, round trips and input with independently constructed bytes. Three
malformed CBOR variants and three malformed JSON variants must each fail
in the expected operation. Each reader must satisfy the reference
even if all three agree. The original binary representation of explicit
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
to [zero amperes with explicit unity](regressions/34db55681888a5daae80.json)
in four steps. Both remain in the corpus because a decimal and an integer
exercise different CBOR encodings.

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

The COSE package has golden vectors of its own — RFC 9052, RFC 9338, RFC 6979,
RFC 8032 and the specification's worked signed record — worth running first,
since an implementation that cannot verify a published example has nothing to
say about whether it agrees with the C# one:

```
cd libs/COSE.TS && npm install && npm test
```

The one departure from "default settings" is that both sides sign
**deterministically** for the COSE suite, which is the only mode in which two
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
would make the bytes incomparable. Both libraries take it from the caller for
that purpose, as they take the nonce and the content key.

## Continuous integration

CI exercises the five pinned submodules on Windows and Debian 13 with
Node 24 and Python 3.13, plus Ubuntu with Node 22 and Python 3.12. All
three jobs run on pushes to master and pull requests targeting master.
Nightly tests the latest five master branches on Windows and Debian.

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

- `results/report.md` — summary, normative failures, cross-implementation
  divergences, survey observations.
- [FINDINGS.md](FINDINGS.md) — the curated outcome: what interoperates, what
  each specification question was decided as, and what the cross-signing work
  surfaced that no single implementation could have.

## Specification status

The tag specification lives in `libs/specification/MetrologicalCBOR/README.md`.
The text-format and CBOR/JSON-conversion specification (`metrological-text.md`)
was written on the Styx side and was missing from the specification
repository. This project moved it there together with the test vectors.
All three implementations now share the same normative source and test annex.

Every conversion question this suite surfaced has since been decided — see
[FINDINGS.md](FINDINGS.md) §4 for what was decided and why. COSE is
deliberately *not* part of that specification: it is how a metrological value
is signed, not what one is, so the algorithms and the cross-signing vectors
live here instead ([FINDINGS.md](FINDINGS.md) §6 and §7).

## License

[Apache License 2.0](LICENSE), matching all three mCBOR implementations.
