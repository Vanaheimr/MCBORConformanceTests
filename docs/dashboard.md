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
npm run dashboard
python -m http.server 8080 --bind 127.0.0.1 --directory results/pages
```

Open [the local dashboard](http://127.0.0.1:8080/). Use
`npm run dashboard -- --github` instead of `npm run dashboard` to include
CI and Nightly history. Add `--offline` to replay downloaded artifacts.
All output stays in the ignored `results/` directory. Run
`node --test compare/dashboard.test.mjs` to check the badge and comparison rules.
