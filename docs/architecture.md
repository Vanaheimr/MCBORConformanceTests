# COSE and MetrologicalCBOR repository map

Use this map to find **which codec a change reaches**. The five MetrologicalCBOR
libraries encode measurement values (CBOR tag 44252). The COSE libraries sign,
authenticate and encrypt payload bytes. An application can pass a reading from
any implementation to any COSE library. That data exchange creates no build dependency.

## Library and application dependencies

Each arrow points **from a consumer to the code it uses**. The labels describe
standalone builds. The Python arrows include a shared source file. External packages are summarized below.

```mermaid
flowchart TD
    app["MetrologicalCBORValidator"] -->|npm| ts["COSE.TS"]
    app -->|npm| mts["MetrologicalCBOR.TS"]
    ts -->|npm| mts
    net["COSE.NET"] -->|ProjectReference| mnet["MetrologicalCBOR.NET"]
    rs["COSE.RS"] -->|Cargo Git| mrs["MetrologicalCBOR.RS"]
    app -->|WebAssembly| rs
    app -->|WebAssembly| mrs
    py["COSE.PY"] -->|internal module| bridge["cbor_bridge.py"]
    bridge -->|bundled source| core["_cbor_core.py"]
    mpy["MetrologicalCBOR.PY"] -->|source| core
    go["COSE.GO"] -->|Go module| mgo["MetrologicalCBOR.GO"]
```

The Python wheels each ship a private copy of the same standard-library module.
Edit [the source](../libs/MetrologicalCBOR.PY/metrological_cbor/_cbor_core.py) in
MetrologicalCBOR.PY, then run `python tools/sync_python_cbor.py --write` here and
review both submodule diffs. Without `--write` the command only checks for drift.
The [profile tests](../runners/python/cbor_profiles.py) also check this on
`npm test`. The two Python profiles share code, so their agreement alone
cannot establish correct bytes. Keep independent expected bytes in tests.

The common cursor counts items, checks limits, reads headers and handles scalar
values, tags and arrays. The common writer uses preferred heads and floats.
The measurement profile translates failure categories and offsets, handles
decimals and rejects indefinite lengths. COSE reads indefinite chunks,
retains ordered pairs even when Python keys compare equal, and keeps protected
bytes intact. Its deterministic writer rejects duplicate encoded keys.
Both wheels install independently.

| COSE library | How it gets CBOR support | Measurement library |
| --- | --- | --- |
| [COSE.NET](../libs/COSE.NET) uses BouncyCastle.Cryptography | `COSE/COSE.csproj` references the project selected by `MetrologicalCBORProject`, which defaults to a nested Git submodule. | [MetrologicalCBOR.NET](../libs/MetrologicalCBOR.NET) uses Newtonsoft.Json. |
| [COSE.TS](../libs/COSE.TS) uses `@noble` packages | `src/cbor.ts` imports the published npm package `@vanaheimr/metrological-cbor`. | [MetrologicalCBOR.TS](../libs/MetrologicalCBOR.TS) publishes that package with no required runtime dependencies. |
| [COSE.PY](../libs/COSE.PY) uses `cryptography` | `cbor_bridge.py` defines the envelope profile over the bundled `_cbor_core.py`. | [MetrologicalCBOR.PY](../libs/MetrologicalCBOR.PY) uses the standard library. |
| [COSE.RS](../libs/COSE.RS) uses RustCrypto and other crates | Cargo pulls `metrological-cbor` from Git for the value model and deterministic encoder. `src/cbor_bridge.rs` handles wire decoding and order-preserving encoding. | [MetrologicalCBOR.RS](../libs/MetrologicalCBOR.RS) has no third-party dependencies. |
| [COSE.GO](../libs/COSE.GO) uses the Go standard library, `golang.org/x/crypto` and `cloudflare/circl` | Go module dependency on `github.com/Vanaheimr/MetrologicalCBOR.GO`. `cbor_bridge.go` handles wire decoding and order-preserving encoding. | [MetrologicalCBOR.GO](../libs/MetrologicalCBOR.GO) uses only the Go standard library. |

The [MetrologicalCBORValidator application](../libs/MetrologicalCBORValidator) installs both
`@vanaheimr/cose` and `@vanaheimr/metrological-cbor` under its **own** npm lockfile.
Updating either TypeScript submodule leaves these installations unchanged.
Its second opinion page also uses COSE.RS and MetrologicalCBOR.RS from Git, at the
commits in its `rust/second-opinion/Cargo.lock`. The separate `npm run validator:wasm`
check exercises both engines on certificates, MACs, decryption and countersignatures.
The [validator fixtures](../compare/validator-fixtures.mjs) use Node's crypto
module to supply complete COSE messages where the shared vectors give only
the inputs. The [worker checks](../compare/validator-cose.mjs) examine both
the worker response and the exported report.
For the six message types inside COSE.TS, see the
[message architecture](https://github.com/Vanaheimr/COSE.TS/blob/master/docs/architecture.md).

## How the suite connects the repositories

Here the arrows follow **test data**. [MCBORConformanceTests](../README.md)
owns the adapters, comparisons and reports. The
[Whitepapers repository](../libs/specification) supplies the measurement
specification and its `MetrologicalCBOR/test-vectors/` annex.

```mermaid
flowchart TD
    annex["Whitepapers annex"] --> inputs["Selected test vectors"]
    local["Suite vectors"] --> inputs
    inputs --> runners[".NET · TypeScript · Python · Rust · Go"]
    runners --> records["Recordings"]
    records --> peers["Peer checks in the other four languages"]
    records --> verdicts["Suite verdicts"]
    peers --> verdicts
    inputs -->|X.509| der["DER framing check"]
    der --> verdicts
    verdicts --> report["Report and COSE feature matrix"]
    inputs -->|supported cases| worker["Validator worker"]
    worker --> validation["Validator report"]
```

- The [driver](../compare/run.mjs) selects [profiles](../compare/profiles.mjs)
  from the annex and [local vectors](../vectors/). For measurement-only runs
  (`mcbor` or `json`), [runner selection](../compare/runners.mjs) uses
  the TypeScript codec's `scripts/record.ts` and the Rust codec's
  `mcbor-conformance` binary. COSE and X.509 runs use the combined adapters.
- [Cross-feeding](../compare/cross-feed.mjs) turns eligible outputs into inputs
  for the other four languages, giving 20 directed exchanges in a full run.
  For example, a Rust signature can become a Python verification case.
  See [interoperability](interop.md) and the [COSE feature matrix](cose-features.md).
- [DerArbiter](../tools/DerArbiter/) checks DER framing independently using
  `System.Formats.Asn1`. The COSE implementations evaluate the certificate chains.
- The [validator adapter](../compare/validator.mjs) runs the application's
  worker and report code in Node with its installed packages. This
  [separate check](validator.md) covers the application outside the five-way comparison.
- The [Wycheproof adapter](../compare/wycheproof.mjs) passes published vectors from
  [Wycheproof](../libs/wycheproof) to the signature and key agreement functions
  of all five COSE libraries. It is a [separate check](wycheproof.md) as well.

## How each runner resolves its libraries

| Runner | Source used in the suite |
| --- | --- |
| [C#](../runners/csharp/ConformanceRunner/ConformanceRunner.csproj) | References both projects. [Directory.Build.props](../Directory.Build.props) points COSE.NET at the top-level `libs/MetrologicalCBOR.NET`, overriding its nested checkout. |
| [TypeScript](../runners/typescript/runner.ts) | Imports both source trees directly. The measurement tests exercise the checkout, while COSE.TS internally loads the npm codec selected by `libs/COSE.TS/package-lock.json`. |
| [Python](../runners/python/runner.py) | Puts both source roots on the import path and dispatches measurement and COSE cases separately. |
| [Rust](../runners/rust/Cargo.toml) | Uses two path dependencies and patches the Git source so COSE.RS resolves the same local codec as the runner. |
| [Go](../runners/go/go.mod) | Uses `replace` directives pointing at the top-level `libs/MetrologicalCBOR.GO` and `libs/COSE.GO` checkouts. |

## Which revision did I test?

The [generated dependency table](dependencies.md) reads project manifests,
central NuGet properties and npm lockfiles. Run `npm run docs:dependencies`
to refresh it. CI checks the table with `npm run docs:check`.

For the exact versions on one machine, run `npm run docs:resolved` immediately
after the full suite with the validator dependencies installed. CI and Nightly
include `results/dependencies.md` in the run artifacts. This snapshot includes
the restored NuGet packages, the runner's Cargo lockfile, Python packages,
npm versions and checkout revisions. Generation uses Python 3.11+ or Python
3.10 with `tomli`.

[.gitmodules](../.gitmodules) lists repositories and tracking branches.
The parent Git tree records exact commits. [CI](../.github/workflows/ci.yml)
checks out those commits recursively. [Nightly](../.github/workflows/nightly.yml)
then advances each top-level checkout except Wycheproof to its configured branch tip for that run.
Both jobs install npm dependencies from the lockfiles in their respective checkouts.

Run these commands from the suite root after [setup](running.md#setup)
and installing the validator dependencies as described in the [validator guide](validator.md).

```sh
git ls-tree HEAD:libs
git submodule status --recursive
npm ls --prefix libs/COSE.TS @vanaheimr/metrological-cbor
npm ls --prefix libs/MetrologicalCBORValidator @vanaheimr/cose @vanaheimr/metrological-cbor
```

Compare the recorded pins with the working trees and the installed package
versions. For a previous full run, start with `results/manifest.json` for the
Git revisions, local modifications and input hashes. Use the corresponding
lockfiles to identify npm versions.

| Change | What to check |
| --- | --- |
| Measurement specification or annex | Review the `specification` pin and [local vectors](../vectors/). Run the affected measurement and JSON profiles across all languages. |
| .NET, Rust or Go codec | Test the standalone COSE dependency and the suite's top-level codec pin independently. They can select different revisions. |
| TypeScript codec | Test the checkout for measurements. To test a release inside COSE.TS or the validator, check each consumer's installed version separately. |
| Python codec | For shared core edits, sync both copies and test each wheel in isolation. For profile changes, test the affected package and the profile boundaries. |
| COSE behavior | Run the [full suite](running.md#setup) and `npm run docs:check`. For an intentional feature change, regenerate the matrix with `npm run docs:features` and review the diff. Run `npm run validator` for application changes. |
