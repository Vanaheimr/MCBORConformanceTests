# Working on MCBORConformanceTests

This repository compares five implementations of Metrological CBOR and COSE, in
C#, TypeScript, Python, Rust and Go. It contains no implementation of its own. Read
[docs/running.md](docs/running.md) for the profiles and commands and
[docs/architecture.md](docs/architecture.md) for the structure. Use English for
code, comments, documentation and commit messages.

## Find the right place

| Area | Where |
| --- | --- |
| Test cases of this suite | `vectors/`, and those of the specification in `libs/specification/MetrologicalCBOR/test-vectors/` |
| Programs that write vectors | `tools/*Cases/`, `tools/CertificateCorpus/` |
| Adapters, one per language | `runners/` |
| Independent DER reader | `tools/DerArbiter/` |
| Driver | `compare/run.mjs` |
| Rules for a verdict | `compare/judge.mjs`, `compare/suites/` |
| Format of vectors and recordings | `compare/schemas.mjs`, [docs/runner-sdk.md](docs/runner-sdk.md) |
| Accepted differences | `compare/expected-divergences.json`, `compare/wycheproof-expected.json` |
| What was found and decided | [FINDINGS.md](FINDINGS.md), `docs/findings/` |
| Libraries, validator, specification and Wycheproof | `libs/`, as submodules |

## Rules to keep

- An adapter records what its library does with default settings. It does not
  judge, repair a result or read the expected values.
- A `normative` case needs a rule in the specification or an RFC. Name it in the
  case. Where the rules leave a choice, use `survey`. Never lower a case to
  `survey` only because a library fails it.
- Do not change an expectation to get a green run. Fix the library, or record the
  difference with its reason and a reference to a section of `FINDINGS.md`.
- Expected bytes come from the specification, an RFC or a program that uses none
  of the five libraries. Agreement of the five is not proof.
- Give a new refusal a control: the same case without the defect, which must be
  accepted.
- Libraries are changed in their own repositories. Here you only move the pin.
  Do that only when asked, one purpose per commit, and name the library's commit
  in the message.
- Several people and tools work in these checkouts. Look at `git status` first,
  also inside `libs/`, and stage files by name.

## Generated files

Change the generator, run it and review the diff. Do not edit these by hand.

| File | Command |
| --- | --- |
| `vectors/cose-x509-corpus.json` | `dotnet run --project tools/CertificateCorpus` |
| `vectors/cose-x509-messages.json`, `vectors/cose-x509-signers.json` | `node tools/X509Cases/generate.mjs` |
| `vectors/cose-ecdh.json` | `node tools/EcdhCases/generate.mjs` |
| EdDSA edge cases in `vectors/cose-sign1-messages.json` | `node tools/EddsaCases/generate.mjs` |
| `docs/cose-features.md` | `npm run docs:features` |
| the project table in `docs/dependencies.md` | `npm run docs:dependencies` |

`tools/X509Cases` and `tools/EcdhCases` need `npm --prefix <folder> ci` once.
`results/` is output and is not committed.

## Set up and test

You need .NET SDK 11, Node.js 24.11.0 or newer, Python 3.10 or newer, Rust
1.89 or newer and Go 1.26 or newer.

```sh
git submodule update --init --recursive
npm ci
npm test
```

| Purpose | Command |
| --- | --- |
| All five libraries, without the tests of the harness | `npm run conformance` |
| One profile | `npm run conformance -- --profile cose` |
| Judge the last recordings again | `npm run report` |
| Check that the harness notices wrong results | `npm run mutation` |
| Generated readings in all five libraries | `npm run differential` |
| The validator | `npm run validator` |
| The Wycheproof vectors | `npm run wycheproof` |
| Vector bundle | `npm run vectors:bundle`, then `npm run vectors:verify` |
| Generated documentation | `npm run docs:check` |

- `npm run mutation`, `npm run report` and `npm run docs:check` read the
  recordings of the last full run. Run the suite first.
- `npm test`, `npm run conformance`, `npm run report` and `npm run docs:features`
  write the same files in `results/`. Run them one after another. After a full
  run the other commands can run side by side.
- `npm run validator` needs the dependencies of the validator. See
  [docs/validator.md](docs/validator.md).
- The report is in `results/report.md`. A run fails on a normative mismatch, on
  a missing observation and on a difference that is not recorded. If a recorded
  difference no longer occurs, the run only warns. Remove the entry then.

## Prepare the change

- For a new case, run the full suite, then break the rule in one place and check
  that the case fails.
- For a new suite, add its schema, expected checks, profile and judgement rules
  together.
- Add a numbered section to `FINDINGS.md` for a new difference or decision. State
  what was measured and what is only assumed. Update the totals in `README.md`.
- Keep `README.md` short. Details belong in `docs/`.
- Do not weaken a test, limit or gate in `compare/` to make a change pass.
- State which checks you ran and which you left out.
