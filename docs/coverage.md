# What the suite checks

[Overview](../README.md) · [Run the suite](running.md) · [Test methods](test-methods.md) · [COSE feature matrix](cose-features.md)

The [tag specification](https://github.com/OpenChargingTechnology/Whitepapers/tree/master/MetrologicalCBOR)
and its text and JSON mapping define the measurement format. COSE uses
separate RFCs and [local vectors](../vectors/). The [archive](../FINDINGS.md#historical-investigations)
records the decisions behind the conversion rules and signature checks.

## Libraries and profiles

| Profile | .NET | TypeScript | Python | Rust | Go | DER reader |
|---|---|---|---|---|---|---|
| `mcbor` | MetrologicalCBOR.NET | All cases and ASCII output | All cases | All cases | All cases | — |
| `json` | MetrologicalCBOR.NET | All cases | All cases | All cases | All cases | — |
| `cose` | COSE.NET | COSE.TS | COSE.PY | COSE.RS | COSE.GO | — |
| `x509` | COSE.NET | COSE.TS | COSE.PY | COSE.RS | COSE.GO | Certificate framing only |

All four profiles exchange outputs in all twenty directions across C#, TypeScript, Python, Rust and Go.
Shared verdicts compare the five writers directly as well as checking
each one against the vectors. A shared mistake still fails the vector.

## Requirement coverage

[Requirements](https://vanaheimr.github.io/MCBORConformanceTests/?tab=requirements)
shows the selected run and platform. Search by requirement ID, text, section
or vector ID. Filter by level, evidence side and result. Select a row for
the source, positive and negative cases, operations and per-reader outcomes.
The vector link keeps the run and platform. A rule link opens the same row.
Older reports without requirement data show an unavailable message.

The [catalogue](../compare/requirements.mjs) separates explicit MUST,
MUST NOT, SHOULD and MAY clauses from selected prose or grammar rules
(`Rule`), RFC exercises (`Topic`) and implementation limits (`Policy`).
RECOMMENDS is classified as SHOULD. The two ways of selecting JSON strings
are separate rows. Keyword strength describes the source. It never changes
the normative or survey class of a recorded check.

- Positive probes check accepted inputs, output bytes or text. Negative probes
  check required refusals. Each side needs every listed check in all five
  readers. A peer exchange requires all four incoming directions per reader.
- A failure takes precedence over a gap, then survey, then pass. An inapplicable
  negative side is excluded from that denominator. Explicit gaps have reasons.
  A survey includes observations without a normative decision on that side.
- The [coverage evaluator](../compare/requirement-coverage.mjs) matches suite,
  case ID, operation and reader exactly. Unknown vectors, missing or duplicate
  decisions, changed classes and failed requirements fail the run. A recorded
  gap stays visible while the section gate and all existing verdicts still apply.
- Anchors are resolved within numbered sections of the pinned tag and text
  documents. New uppercase obligations, lost anchors and ambiguous references
  require review. The scanner skips fenced examples except the normative ABNF
  uncertainty comment. It excludes two explanations of existing recommendations.
  Unmarked prose and changes in meaning still need human review.
- A profile lists only its mapped requirements. A full run includes all four
  profiles. `coverage.json` contains `requirements.rows`, totals for both sides
  and mapping errors. `coverage.md` contains the matrix and case lists. The
  manifest hashes the catalogue and its evaluator for replay.

## Specification coverage

Every conformance run writes a section matrix to `report.md` and the
GitHub Actions summary. For the full run, open `results/coverage.md` to
trace a row to its vector cases. The section links point to the exact
Whitepapers revision used by that run. `results/coverage.json` includes
each contributing suite, case ID, check, implementation and outcome.
Single profiles write the same files in their profile directory.

The [mapping](../compare/sections.mjs) covers numbered sections of the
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
coverage of every private registry. The matrix also maps ten selected COSE and
X.509 topics, nine from RFCs and the parser limits. It requires evidence per case
from all five implementations and, for certificate message framing, the independent DER reader. A dash indicates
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

## Coverage factors

[Coverage factors](../vectors/coverage-factors.json) exercise the implicit
default, explicit 1, 1.0 and 1.00, a distribution, 2 and 2.00.
Under [Section 2.5](https://github.com/OpenChargingTechnology/Whitepapers/blob/master/MetrologicalCBOR/metrological-text.md#25-uncertainty),
`(5 ±1) V, k=1.00` becomes `(5 ±1) V`. The JSON string and ASCII
output follow the same rule. A factor of 2.00 retains its scale.
For these inputs `hex` is the original CBOR and `textHex` is the expected
encoding after parsing text. All five readers preserve an explicit factor and its
decimal scale in typed CBOR under tag §3.4. Keep the original bytes for signature verification.

## Size limits

The [JSON output vectors](../vectors/json-limits.json) check a shared library
policy for compact JSON text. The default budget is 67,108,864 UTF-16 code
units. A supplementary character counts as two units. Quotes, escapes,
separators and nested values all consume the same budget.

| Library | Option | Output limit error |
| --- | --- | --- |
| MetrologicalCBOR.NET | `CBORJSONOptions.MaxOutputLength` | `CBORJSONLimitException` |
| MetrologicalCBOR.TS | `maxOutputLength` | `ERR_JSON_LIMIT_EXCEEDED` |
| MetrologicalCBOR.PY | `max_output_length` | `ErrorCode.JSON_LIMIT` |
| MetrologicalCBOR.RS | `ToJsonOptions.max_output_length` | `ErrorCode::JsonLimit` |
| MetrologicalCBOR.GO | `ToJSONOptions.MaxOutputLength` | `ErrJSONLimit` |

Nine exact fits are paired with the same input and one unit less. The
[adapter contract](runner-sdk.md#4-suite-profiles) requires a specific
limit error. Tree APIs in .NET and TypeScript count names and string values
separately from serialization. The validator uses a smaller display budget
of 2,097,152 units.

The [COSE limits vectors](../vectors/cose-limits.json) check the same seven
per-call budgets on wire bytes and decoded values. Every boundary has a
passing case and an overrun. Wire size includes chunk heads and each chunk
consumes one item. Decoded trees use their re-encoded size and contain only
the joined string. These limits are shared library policies.

The [two-signer vector](../vectors/cose-sign.json) checks `maxVerificationPairs`
on messages exchanged in all twenty directions. The threshold is one so
an early success cannot hide an overrun. Extra keys repeat the first key
and still count towards the budget. A refusal must identify the pair limit.
For detailed verification, each of the five runners records the ordered rows
and key indices, verdicts and failure reasons returned by `verifySignatures`
or `verify_signatures`. The shared judge checks every cell against the supplied
key order, including aliases and empty lists. Failure wording may vary.

## COSE reference vectors

COSE.TS has golden vectors of its own — RFC 9052, RFC 9338, RFC 6979,
RFC 8032 and the specification's worked signed record — worth running first,
since an implementation that cannot verify a published example has nothing to
say about whether it agrees with the other four:

```
cd libs/COSE.TS && npm ci && npm test
```

The one departure from "default settings" is that all five libraries sign
**deterministically** for the COSE suite, which is the only mode in which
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
would make the bytes incomparable. All five libraries take it from the caller for
that purpose, as they take the nonce and the content key.
