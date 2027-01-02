# Conformance dashboard

[Open the dashboard](https://vanaheimr.github.io/MCBORConformanceTests/) · [Compare runs](https://vanaheimr.github.io/MCBORConformanceTests/?tab=history) · [Publication logs](https://github.com/Vanaheimr/MCBORConformanceTests/actions/workflows/pages.yml)

Choose pinned CI or upstream Nightly and a platform. Each matrix row produces
messages. Each column consumes them. Select a cell and filter by case ID or
operation. Select a case to open the corresponding verdict in the full HTML
report. The report also includes survey observations, which never increase
the required pass count.

**Evidence** lists specification sections, validator cases and Wycheproof
files and readers. **Revisions** lists the tested commits and input hashes.
**Verified vectors** downloads a tar.gz containing the [vector bundle](running.md#vector-bundles).
Extract it and check the directory with
`node compare/bundle-vectors.mjs --verify --out <directory>`.
The publisher verifies the hashes against the run and builds the archive
from the manifest. Missing results stay visible, even for failed runs.

## Requirements

Open the [requirement matrix](https://vanaheimr.github.io/MCBORConformanceTests/?tab=requirements)
and select **Negative** and **gap** to locate missing refusal tests.
Choose a row to inspect the exact rule, reader outcomes and linked vectors.
**Evidence JSON** downloads the selected platform's mapping. The section
badge remains independent. See [coverage rules](coverage.md#requirement-coverage).

## Vector explorer

[Open a reading](https://vanaheimr.github.io/MCBORConformanceTests/?tab=vectors&suite=values&case=spec5-01-int-ampere)
or choose **Inspect** in a matrix. Search by suite, ID or description and
filter by class and result. A case may have both normative and survey checks.
Its status reflects required checks. A survey alone never counts as a pass.
**Case link** follows the suite and ID on the latest run of the selected kind
and platform. A removed case shows as unavailable. For exact reproduction,
keep the run number, revisions and verified bundle.

**Input and expectations** contains the original case. Expand a reader for
its recording, the judge's checks and the details of each decision. **Download
JSON** saves a one-case document. Some inputs reference the separate X.509
corpus included in the bundle. Fixture keys are public test data.

Select an input, expected encoding or recorded output to see hex, Base64 and
CBOR diagnostic notation. Identical bytes retain each source label. Diagnostics use the
npm decoder for display only. Malformed bytes may have no diagnostic and a
refused text input may have no CBOR at all. **Open in validator** puts only the
selected CBOR bytes (up to 32 KiB) in a URL fragment. The validator removes it
on load. Keys, trust anchors and other case fields are not passed separately.

### Comparing CBOR structures

Open [spec5-07-symbolic-unit](https://vanaheimr.github.io/MCBORConformanceTests/?tab=vectors&suite=values&case=spec5-07-symbolic-unit).
Choose **Input** and **C# · reencode**. The first difference is at byte 9.
Now choose **Expected · reencode** on the left and switch between readers
on the right. All five outputs match the expected bytes. The source on the
left also controls Base64, diagnostic notation and **Open in validator**.

- Each node shows its absolute offset from zero, its encoded length including
  the header and up to twelve original bytes. Expand individual branches or
  use **Expand all**. With only one source, a single tree is shown.
- The hex views highlight the span between the common prefix and suffix.
  An empty span is marked ∅. The trees pair children in encoded order.
  A ≠ marks differing encodings, including differences inside a container.
  Moving an unchanged field to another offset does not change its bytes.
  Reordered map entries are compared by position.
- In [a signed document](https://vanaheimr.github.io/MCBORConformanceTests/?tab=vectors&suite=cose-sign&case=sign1-non-canonical-payload),
  expand **Protected** for its header map and **Payload** for embedded CBOR.
  The viewer also recognises tag 24, signers, recipients and countersignatures.
  A payload is interpreted as CBOR only when one complete item consumes the
  byte string. This is a display hint. Signatures, MACs and ciphertext stay opaque.
- The tree uses the npm decoder in permissive mode. Its display limits are
  128 KiB per encoding, 32 levels and 2,048 items. Invalid data or limits can
  prevent expansion. Hex and the original observations remain available.
  Neither tree decoding nor byte highlighting affects a verdict.

## Published packages

After `npm test`, run `npm run releases` with registry access. The Ubuntu
push and manual CI jobs run the same comparison. The [release view](https://vanaheimr.github.io/MCBORConformanceTests/?tab=releases)
always uses this pinned baseline, independent of the platform and Nightly selectors.

The [registry list](../compare/releases/registries.mjs) pairs the codec with
COSE in npm, NuGet, PyPI, crates.io and Go Modules. The comparison uses npm
latest and stable three-part releases in the other registries. Go requires
a version tag. A missing pair is unpublished, one package is incomplete and
an unconfirmed publisher requires review. Verify ownership before enabling
a new name. Lookup errors, installation errors and conformance failures fail CI.
A missing comparison is marked **not tested**.

Each available, approved pair is installed at exact versions in a temporary
directory with a copy of the adapter. The other four readers use their pinned
sources. The same driver runs every suite and exchange, checks the same gates
and writes separate recordings under `results/releases/<registry>/`.
The [summary](https://vanaheimr.github.io/MCBORConformanceTests/releases.json)
compares decisions by suite, case, reader and check after matching input hashes,
revisions and runtimes. Required failures or missing required checks fail the
comparison. Survey changes are listed separately. The comparison does not
require identical diagnostic wording or random signature bytes.

## Browser checks

Run `npx playwright install chromium` once after `npm ci`. Build the dashboard
and run `npm run dashboard:test`. Playwright starts a loopback server and
checks desktop and mobile Chromium, all badge endpoints, downloads, matrix
links, explorer files and accessible names. axe-core checks applicable WCAG
A and AA rules. Manual accessibility review remains useful.

Pages runs these checks before deployment and repeats the browser tests
against the published URL. The live smoke test also compares the index digest
with the build and opens a public example in the validator. Set `DASHBOARD_URL`
to a deployed dashboard URL ending in a slash to run it locally.

## Badge rules

The [README](../README.md) wraps each Shields.io image in a link to the
corresponding evidence. Use the **CI badge JSON** link for the raw endpoint.
The revision in each badge identifies the pinned CI commit. A platform
selector changes the displayed matrix, while the badge always covers all
three pinned CI platforms.

| Endpoint under `badges/` | Required evidence |
|---|---|
| `signing.json` | Sign1 and Sign verification including multi-key pair budgets |
| `encryption.json` | Encrypt0, Encrypt and ECDH opening, including certificate controls |
| `macs.json` | Mac0 and Mac authentication, including ECDH recipients |
| `countersignatures.json` | Countersigned messages in the signing suite |
| `x509.json` | Certificate-chain cross-validation including required refusals |
| `coverage.json` | Active specification and RFC sections |
| `validator.json` | Required validator checks |
| `wycheproof.json` | Selected test cases across all five readers |

Each of twenty ordered pairs needs exactly one pass for every required
probe in its area on **every** platform. The expected probes come from
the run's vectors. A required refusal counts as a pass when the refusal
was observed. An ECDH case rejected before producing a message has no
recipient. Missing or duplicate verdicts give incomplete evidence.

The last three badges show the lowest platform pass count against the
common total. Missing platforms and inconsistent totals are incomplete.
A red badge indicates at least one failure. Grey indicates incomplete data,
orange indicates a partial result such as a known deviation, and green
requires complete passing evidence. A failed workflow can have passing
areas. Its conclusion is shown independently.

## Comparing runs

The history retains up to 30 completed runs of each workflow on master.
Choose two observations, including their platforms. Each observation
uses the actual repository commits, vector hashes, section statuses,
feature matrix and mandatory case results. A case groups the checks for
one reader, suite and case ID. Any failure makes the case fail. A later
pass counts as recovery. Removed evidence is listed separately. Wycheproof
recovery also requires the case to be selected again with no known exception.

Runtime and peak memory are advisory. Changes compare medians only for the
same platform, benchmark profile, input hashes, case count and round count.
Compare CI with CI or Nightly with Nightly for performance. The quick CI
benchmark has one round and Nightly has nine.

## Publishing and previewing

[Pages](../.github/workflows/pages.yml) runs after CI or Nightly on master,
including failures, or by manual dispatch on master. It selects completed
push, scheduled or manual runs from this repository. Pull-request artifacts
are excluded. The build job has read access and renders the HTML from data
using the checked-in template. Only the deployment job has Pages write
permission. Configure GitHub Pages to use GitHub Actions.

A cold cache starts with the latest two completed runs of each workflow.
Missing artifacts are shown as gaps. The cache holds historical observations
and can be evicted. The latest detailed reports and bundles are rebuilt from
Actions artifacts. The existing per-platform [Nightly trends](running.md#continuous-integration)
remain available independently.

After [setup](running.md#setup), run the following from the repository root.
Use results from one checkout and run. The optional GitHub mode needs an
authenticated GitHub CLI and uses the same inputs as Pages.

```sh
npm run vectors:bundle
npm run vectors:verify
npm run validator
npm run wycheproof
npm run benchmark -- --quick
npm run releases
npm run dashboard
python -m http.server 8080 --bind 127.0.0.1 --directory results/pages
```

Open [the local dashboard](http://127.0.0.1:8080/). Use
`npm run dashboard -- --github` instead of `npm run dashboard` to include
CI and Nightly history. Add `--offline` to replay downloaded artifacts.
All output stays in the ignored `results/` directory. Run
`node --test compare/dashboard.test.mjs compare/structure.test.mjs` to check the badge and comparison rules.
