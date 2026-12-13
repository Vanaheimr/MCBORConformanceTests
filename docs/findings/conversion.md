# Reader defaults and JSON conversion

[Current findings](../../FINDINGS.md) · [Archive index](../../FINDINGS.md#historical-investigations)

## 13. Symmetry audit of the two implementations (added 2026-08-19)

The last three documented asymmetries were closed this week, but the feature
surfaces have grown in both repositories since. This is a systematic
comparison rather than an impression: the registries were extracted from both
codebases and diffed mechanically, and the option surfaces were read off the
declarations rather than off the documentation.

### COSE is symmetric, and now that is a measured statement

| | C# (Styx) | TypeScript (COSE.TS) |
|---|---|---|
| algorithms | 32 | 32 — **identical list**, identifiers and names |
| curves | 12 | 12 — identical |
| header parameter labels | 13 | 13 — identical (1–7, 11, 12, 32–35) |
| message types | 6 + recipient | 6 + recipient |
| understood labels for `crit` | {1, 2, 3, 4} | {1, 2, 3, 4} |

**The first row of that table expired, and nothing noticed for ten weeks.**
Re-measured the same way on 2026-11-03: 44 algorithms in Styx against 38 in
COSE.TS, the six being RSA, which Styx signs and COSE.TS does not know. The
other four rows still hold — 21 header parameter labels each now, identical.
§28 has the measurement and what it leaves open; what matters here is that a
hand audit is a photograph, and this one was taken before both libraries grew.

The features match as well — detached payloads, external additional
authenticated data, `crit`, RFC 9338 countersignatures, `x5chain`/`x5t`,
several signers, recipients by `direct` and key wrap — and so do the
deliberate omissions: `COSE_Countersignature0`, `x5bag`, `x5u`, AES-CBC-MAC
(§10), AES-CCM, ChaCha20/Poly1305, ECDH with the HKDF derivations (§12).
*(ECDH-ES and ChaCha20/Poly1305 have since been built on both sides,
identically; see §11 and §12.)*

One candidate finding did not survive checking. `CoseEncrypt0` and
`CoseEncrypt` share a source file in the TypeScript implementation, so a
naive extraction of its members attributed the headers-taking variant to
both; it exists on the bare form only, on both sides. Recorded because the
correction is the interesting part: an audit that reports its first
impression is worse than no audit.

What remains are idiom differences a C#/TypeScript pair is entitled to:
`CoseKey.withAlgorithm` exists only in TypeScript, and C# enumerates all
eight IANA key types where TypeScript exports the four it implements.

### The CBOR side: what "default settings" means differs

The one real asymmetry, and it is about testing rather than about behaviour:

```
Styx  CBORWriterOptions.Default   → Deterministic = false   (insertion order)
TS    EncodeOptions               → mapKeys: 'sorted'       (deterministic)
```

That much is a design choice. What makes it a finding is that **every**
golden-vector comparison on the C# side passes `CBORWriterOptions.Canonical`
explicitly — the conformance runner and Styx's own specification-vector tests
alike — while the TypeScript side gets deterministic encoding by default and
therefore exercises its normal path. A caller who writes a metrological value
with Styx's default writer options is on a code path no vector covers.

This is the writer-side counterpart of the reader-side divergence §4.11
records, and §4.11 names only the reader side. Not established: whether the
bytes actually differ — that depends on the order in which the encoder builds
the uncertainty map, which is very likely ascending anyway. The distinction
worth keeping is between *correct* and *correct by accident*.

C# also exposes two knobs TypeScript does not — `DuplicateKeyPolicy.TakeFirst`
and `UTF8Validation` — both defaulting to the strict behaviour TypeScript
hardcodes. Same shape as §4.11: C# configurable towards lenient, TypeScript
strict and fixed.

### Three gaps the audit found, and the vectors that close them

Of 141 specification vector cases, **none** touched text-string validity or
nesting depth; `crit` had exactly one case, inside the certificate-chain
suite, and it exercised only the honoured path. Both implementations claimed
the same behaviour in all three areas and nothing compared them.

**`vectors/cbor-robustness.json`, 16 cases** — the CBOR layer beneath the
metrological one, read with each library's *default* reader options. Seven
invalid UTF-8 strings that must be refused (a lone continuation byte, two
truncations, an overlong solidus, a lone surrogate, 0xFE and 0xFF), three
valid ones that must be read, and nesting at depths 1, 32 and 200. Where both
accept, the report compares what they *read*: two decoders can accept one
string and disagree about what it says.

Three survey cases sit at the bound — depths 63, 64 and 65 — because where a
depth count starts is documented by neither library. They now record the
answer: both accept 64 and refuse 65. That agreement was previously an
assumption; it is now a measurement, and it is what a maintainer needs before
changing the number.

**`vectors/cose-crit.json`, 7 cases** — every way a `crit` demand can fail,
with the expected verdict taken from RFC 9052 §3.1 rather than from either
implementation: a label nobody understands, a label listed but absent from the
protected bucket (*"this is a fatal error in processing the message"*), a
mixture where one of two labels is unknown, a `crit` travelling in the
unprotected bucket where an attacker could strip it, and the empty array the
RFC forbids outright. Two honoured cases guard the other direction, so that a
verifier which simply refuses anything carrying `crit` fails too.

Refusing to *build* a forbidden message counts as refusing it, and the report
says which answer each implementation gave. In the event both build all seven
and both refuse at verification, byte-identically.

### Falsified, twice, with a prediction the second time

Disabling UTF-8 validation in the TypeScript reader — one `{ fatal: true }` —
turns exactly the seven UTF-8 rejection rows red on that side, leaves C#
untouched and moves the divergence count from 3 to 10.

The second was a prediction made before the run: making the TypeScript
`isUnderstood` accept every integer label should fail exactly two crit cases,
because the other three rejections are structural rather than vocabulary
questions. It failed exactly `crit-unknown-label` and `crit-mixed-one-unknown`,
and the byte-agreement rows stayed green — the messages were still identical,
only the verdicts differed. A harness that discriminates at that granularity
is one whose green can be believed.

### The default writer path, measured

The finding above needed a suite of its own, because it could not be closed by
adding a case to an existing one: every path there passes `Canonical` on the C#
side by construction. `vectors/default-encoding.json` is that suite — five
cases, each **parsed from its text form** rather than decoded from bytes, so
that the map order comes from the encoder and not from something it read, and
each encoded with the library's *default* writer options. The expected bytes are
the specification annex's own, cited per case and checked against it
programmatically rather than retyped.

Specification §6 is what makes the cases normative rather than a survey: the
encoding of a metrological value *"is a function of its value, scale, unit,
prefix and uncertainty alone"*, so an encoder producing anything but the
canonical bytes has violated it whatever its options say.

**The answer is that Styx's default writer options do produce the canonical
bytes — and not for the reason one would hope.** The writer sorts map keys only
in deterministic mode; `CBORWriterOptions.Default` writes them in insertion
order. What saves it is that `MetrologicalValue.ToCBORUncertainty` appends keys
1 to 5 in ascending order by construction, so insertion order happens to equal
sorted order. The behaviour was correct; the guarantee was incidental. It is now
pinned by a test, which is the difference this entry was about.

**Falsified, with the prediction stated first.** Reversing those appends —
`entries.Reverse()`, one line — should turn exactly the three map-carrying cases
red on the C# side and leave the two map-free controls green. It did, and the
part worth reading is what *stayed* green: every other suite in the project,
all 479 other normative rows, despite the encoder now building the map the wrong
way round. They pass `Canonical`, which sorts it back. Nothing but this suite
could have seen it.

The suite now stands at **479 (C#) / 443 (TypeScript) normative passes, 240
cross-implementation agreements, zero failures**, with the three by-design
decoder-profile divergences of §4.11 unchanged. Nothing from this audit remains
open.


## 14. String escapes in the JSON profile (added 2026-08-20)

Found by coverage rather than by reading APIs, which is why §13 missed it.
`src/json/text.ts` in the TypeScript implementation stood at **74.19 % of
statements and 60.51 % of branches** where every other module in that library
was above 97 %. The uncovered part was not error handling: it was the entire
hand-written string unescaper, and the tag paths beside it.

**Why a hand-written unescaper exists at all.** JavaScript's own `JSON.parse`
rounds 2^53+1 to 2^53 before any library sees a digit, so the exact JSON text
path — `mcborToJsonText` and `jsonTextToMcbor`, which the specification's §3
conversion requires and which the TypeScript conformance runner uses for every
JSON suite — carries its own reader. Its own reader means its own unescaper:
sixty lines of `switch` that no test had ever executed, on the critical path of
this project.

**And nothing compared it.** Of the 37 JSON-carrying vector cases in this
project, **not one contained a backslash.**

`vectors/json-escapes.json`, 23 cases, closes both halves:

- **Reading is normative.** RFC 8259 §7 says exactly what each escape denotes,
  so the same text has to become the same bytes on both sides: all eight
  two-character escapes, unicode escapes in either digit case, a three-byte
  character, a surrogate pair that must join into one character rather than two
  sequences, an escaped NUL that is a character and not a terminator, the
  optional `\/`, and an escape in a map *name* rather than a value. Five more
  are refusals — a truncated escape, a non-hexadecimal one, an escape JSON does
  not define, an unterminated string and a raw control character.
- **Writing is recorded, not judged.** JSON permits several spellings of one
  string, so insisting the two agree would invent a requirement RFC 8259 does
  not make. What is held normative is that each implementation reads its own
  output back to the bytes it started from — and phase two's cross-feed makes
  each read the *other's*, which is the guarantee that actually matters. All
  eight written cases cross-fed in both directions; none refused.

### Two things the comparison found on its first run

**A legitimate spelling difference.** For U+1F600, C# writes the escaped
surrogate pair `"\uD83D\uDE00"` and TypeScript writes the character. Both are
correct JSON, each reads the other's, and the suite says so rather than picking
a winner. Recorded because a passing row should not be mistaken for byte
agreement that does not exist.

**A real divergence, and the more interesting one.** Given an unpaired
surrogate `"\uD800"`:

| | |
|---|---|
| **C#** | refuses — *"Cannot read incomplete UTF-16 JSON text as string with missing low surrogate"* |
| **TypeScript** | accepts, and substitutes U+FFFD (`63EFBFBD`) |

RFC 8259 §8.2 leaves unpaired surrogates to the implementation and UTF-8 cannot
carry one at all, so the case is classed **survey**: there is no requirement to
hold either side to, and the suite records the answers rather than failing
somebody. That is also why the case existed — it was written knowing the answer
was open.

**Decided, and the case is now normative.** A substitution silently changes
content, so the same document meant different things to the two of them; and
refusing what cannot be represented is the habit this library follows
everywhere else. TypeScript now refuses too, and the vector says `reject` for
both.

The change went into the **CBOR writer** rather than into the JSON reader, which
is the part worth recording. `TextEncoder` substitutes U+FFFD instead of
failing, so the writer was the one place in that library which silently changed
what it was given — while its reader has always refused a text string that is
not valid UTF-8. That asymmetry was the actual defect: the JSON path was only
where it happened to show. Putting the check at the writer means every path that
writes text inherits it, and `ERR_CBOR_UNENCODABLE` already existed for exactly
this ("a value cannot be encoded"), so no error taxonomy had to grow.

The vector is normative rather than survey now, and the classification is
honest about why: RFC 8259 §8.2 declines to decide, so the row records **this
project's** decision, in the same way §4 records the specification's. A third
implementation that substitutes is not violating the RFC; it is disagreeing
with us, and the suite should say so.

### Still uncovered, and deliberately out of this scope

The tag paths of the same module — UUID, URI, base64url, base64, MIME and
self-described CBOR, plus the `onUnknownTag` hook. Closing the escape gap took
`src/json/text.ts` from 74.19/60.51 to **85.88/69.74**, and the library as a
whole from 95.58/93.21 to **97.46/94.71**. Those tags are one-way conversions
rather than a hand-written parser, so they are worth less per test than the
unescaper was; they remain the largest single gap left in that library.

The suite now stands at **502 (C#) / 466 (TypeScript) normative passes, 249
cross-implementation agreements, zero failures**, with **four** divergences:
the three by-design decoder profiles of §4.11, and the astral spelling
difference above. The unpaired surrogate is no longer among them.


## 15. The conversion table, and what it says about RFC 8949 (added 2026-08-20)

§14 closed the escape gap and left the tag rows of the JSON profile open. Closing
those turned up something larger than a coverage number, from a question that
sounds like it has an obvious answer: *is there not already a specification for
converting CBOR to JSON?*

There is. **RFC 8949 §6.1** for CBOR to JSON and **§6.2** for the reverse, and
`metrological-text.md` §3 names the first of them: *"The base is [RFC 8949]
Section 6.1, extended by one rule: tag 44252 becomes one JSON string."*

That sentence understates what the table beneath it does.

### Where §3.1 departs from the advice it cites

§6.1 is explicitly **non-normative advice**, and it is written for *lossy
display*: its opening promise is to deal with what JSON cannot carry "by
converting them to a single substitute value, such as a JSON null". A
metrological record needs the opposite. So the table departs, and every
departure is right:

| Row | RFC 8949 §6.1 advises | `metrological-text.md` §3.1 |
|---|---|---|
| bignum (tag 2/3) | base64url **string**, with `~` prefixed for a negative | **number, exactly** |
| decimal fraction (tag 4) | ignore the tag, represent the content — the array `[exponent, mantissa]` | **number, with its scale** |
| tag 1 | ignore the tag, represent the content — a **number** | **ISO 8601 instant** |
| tag 37 | ignore the tag, represent the content — a byte string, hence base64url | **UUID string** |
| any other tag | **ignore the tag number**, represent the content | **error** |
| byte string | base64url, unpadded | base64url *(default)*, base64, hex — the default agrees |

The last row of that table is the sharpest: §6.1 would take an unregistered tag,
throw the number away and hand back the content. A reading that arrived wrapped
in a tag nobody registered would become a plain number, and nothing downstream
could tell that anything had been dropped. §3.1 refuses instead, which is the
same reject-don't-guess stance the tag specification takes everywhere else.

So the base is not "§6.1 extended by one rule". It is §6.1's *shape* — the same
item-by-item mapping — with five of its rules replaced because they trade
exactness for displayability, and one row added for tag 44252.

### And §3.2 cites nothing at all

The reverse direction has an RFC 8949 section too, and §3.2 does not mention it.
§6.2's suggested conversion says numbers with fractional parts *"are represented
as floating-point values"* through binary64 — precisely what §3.2 forbids in its
first sentence: *"Numbers never become binary floats."*

That looks like the largest contradiction in the document until the last
sentence of §6.2, which reads:

> Decimal representation should only be used on the CBOR side if that is
> specified in a protocol.

**This is that protocol.** §3.2 is not departing from §6.2; it is taking the
exemption §6.2 provides, and the same is true of the integer range, which §6.2
explicitly leaves to the protocol to widen. Saying so would make the document
stronger, not weaker: an implementer who reads §6.2 and finds no acknowledgement
of it in §3.2 has to guess whether the omission was considered.

### Applied to the specification, and pushed upstream

Done in `metrological-text.md` at `ce4765b`. Three corrections, **none of them a
rule change** — both implementations already did what the table said, and what
was wrong was the prose describing it:

- **§3's opening** is now a table naming the five replaced rules, with the
  reason in front of it: §6.1 is non-normative advice and says what it is for.
- **§3.2** cites §6.2 and its protocol sentence, which removes the appearance of
  a contradiction and tells an implementer that the omission was considered.
- **§3.3's** list of what does not round-trip was three rows short: tags 32, 33,
  34 and 36 keep the string and lose the tag that said what kind of string it
  was, and tag 55799 says something a JSON document has no way of saying.

The reason it was worth doing is what a third implementer sees. Reading "the
base is §6.1" and implementing §6.1 faithfully produced base64url where this
profile produces a UUID, a bare number where it produces a timestamp, and a
silently discarded tag where it refuses. The document now says which rows those
are, so the disagreement is visible before it is shipped rather than after.

### The vectors, and the coverage behind them

`vectors/json-tags.json`, 11 cases — one per row of §3.1 that no vector had
reached: tags 0, 1, 32, 33, 34, 36, 37 and 55799, a document-level decimal
fraction with a non-negative exponent (inside a reading §3.1 forbids one, so
only a document-level tag 4 can reach that branch), and the refusal of an
unregistered tag. **Six of those rows appeared in no vector at all**, in either
directory — a normative table with rows nothing verified on either side.

They are one-way conversions, so there is no round trip to hold them to; what
holds them is that the specification prescribes the text. **All eleven agree
across the two implementations**, including the four that depart from §6.1.

The library-side gap closed with them, and the distinction is worth keeping
straight: conformance vectors drive the *runners*, not the library's own tests,
so the first pass moved nothing. `src/json/text.ts` went from 85.88/69.74 to
**93.95/86.15** and the library from 97.46/94.71 to **98.73/97.27**, with
**function coverage reaching 100 %** for the first time. What is left there is
sixteen error paths and one defensive branch for a bignum a conforming reader
never hands over.

The suite now stands at **513 (C#) / 477 (TypeScript) normative passes, 259
cross-implementation agreements, zero failures**, with the same four divergences
as §14.


## 16. The last open flake was under the implementation, not in it (added 2026-08-20)

MetrologicalCBOR.TS carried one open fault: a property that had failed twice
under load with a shrunk counterexample that passed on replay, and that two
million further executions could not reproduce. It was written down as *"the
property is not a function of its input, cause unknown"*.

It is closed. The property **is** a function of its input. What is not is the
platform beneath it. V8 caches an object's property keys against the keys of
the object it parsed before, and a key ending in an **escaped backslash**
poisons that cache:

```js
JSON.parse('{"h":[],"\\\\":0}');                  // poison
Object.keys(JSON.parse('{"h":1,"\\"":2}'))[1];    // '"' comes back as '\'
```

It was **already reported** — [nodejs/node#63785](https://github.com/nodejs/node/issues/63785),
open since 2026-06-07, forwarded to V8 the next day as
[issue 521080746](https://issues.chromium.org/issues/521080746) — which is
worth knowing before anyone files anything. This project is the third
independent sighting; what it added upstream is the narrowing, and the rest of
the detail lives where the fix does not: MetrologicalCBOR.TS `WORKPLAN.md`, WP8,
and `scripts/v8-json-key-repro.mjs`. Three things belong here instead.

### Why a conformance suite has a stake in this

This suite's whole method is to run two independent implementations over the
same vectors and report where they disagree. That reasoning has a premise
nobody states: **that the ground under each implementation holds**. Where it
does not, a disagreement is still recorded faithfully and still attributed
wrongly — the report would say *TypeScript disagrees*, and every subsequent
hour would go into TypeScript.

So the first question to ask of a divergence that appears in one implementation
only, in a suite that has been green, is not "what changed in that
implementation" but "what is underneath it". Nothing here has ever needed that
question. It is written down now because the cost of not asking it was measured:
two days, on the wrong suspect, in a library that was correct.

### Why this suite is not exposed, and why that is worth checking rather than assuming

`runners/typescript/runner.ts` and `compare/run.mjs` both read their inputs with
`JSON.parse`. Two things keep them clear of it:

- **The keys never need escaping.** Vector files and result files are keyed by
  field names and case identifiers — `id`, `expect`, `hex`, `json-tags:tag-37`.
  The fault only reaches a key whose **last** character comes from an escape,
  and it only fires at all once some earlier object has left a key ending in
  `\\` in the cache. Neither happens here.
- **Values are not affected.** That is measured on the reduced trigger rather
  than assumed: the same escape that corrupts a key is read correctly in a
  value. Our files carry escapes in quantity, all of them in values.
- **The version this suite runs on is one of the clean ones.** Both CI legs put
  the TypeScript runner on Node 22, and the trigger reads every key back
  correctly there. Measured, not assumed — MetrologicalCBOR.TS sweeps four
  versions nightly, `ubuntu-latest` x64, a fresh process each:

  | Node | V8 | result |
  |---|---|---|
  | v20.20.2 | 11.3.244.8 | reads every key back correctly |
  | v22.23.2 | 12.4.254.21 | reads every key back correctly |
  | v24.19.0 | 13.6.233.17 | **loses 5 of 36 keys** |
  | v26.7.0 | 14.6.202.34 | **loses 5 of 36 keys** |

  The break falls between V8 12.4 and 13.6 — the 22 → 24 jump — and it is not
  fixed on the current line. Moving these runners to Node 24 or later would put
  them on an affected platform. The two bullets above say why that would still
  be safe; this one says it would stop being safe *by construction* and start
  being safe *by argument*, which is a different thing to rely on.

The earlier reading of this — *"the processes here are short, and the fault
needs a long-lived one"* — was wrong, and is left here because the error is
instructive. Process length was never a requirement; it was a proxy for how
long a fuzzer takes to stumble on a poisoning key followed by a matching one.
Given the two lines above, a cold process shows it immediately.

### What actually made it findable

Nothing about the search was cleverer than what had already been tried — two
million executions had been. What was missing was the ability to look twice:

- **A pinned seed.** `fc.assert` defaults to a clock-derived seed, so the
  original failure's inputs left with the process. Since MetrologicalCBOR.TS
  `4cd12dc` the properties run from a fixed seed and the nightly explores from
  its own run number.
- **A scale.** `MCBOR_PROPERTY_RUNS` multiplies a run for a campaign, so a
  search can be a hundred times larger than any push should pay for.
- **The one question already being asked.** `assertStable` had been added to
  distinguish a counterexample from a flake, and it answered *repeats
  identically* — which had been written down as meaning *the input is the
  cause*. It does not. A process that has fallen into a fault stays in it and
  repeats just as faithfully, and the difference between those two readings is
  a fresh process.

With those, `MCBOR_PROPERTY_SEED=83 MCBOR_PROPERTY_RUNS=5` fails at case 78 602
on demand. The campaign that produced it: **21 failures in 99 million property
executions** in long processes, against **1 in 43 million** in short ones — the
rate is a rate per process, not per case, which is the other reason the earlier
search came back empty.

The same campaign against the tree as it stood when the fault first appeared
reproduces it with the identical signature, so nothing committed since
introduced it, and nothing committed since would have fixed it.

### And one description written here was wrong

Worth recording, because the shape of the error is the kind this suite exists to
avoid. Every corruption observed looked like *the raw characters of the key, cut
to the length it would have had unescaped*: `\"` gave `\`, `*\"` gave `*\`. It
fits every case seen, it sounds mechanical, and it is a coincidence — the
poisoning key and the key it replaces differ only in the final escaped
character, so a substitution is indistinguishable from a truncation until you
try a key with something *after* the escape. `"ab\"cd"` reads back intact, which
refutes it in one line, and nobody thought to write that line until the reduced
trigger made the mechanism obvious.

A description that fits every observation is not thereby the mechanism. Finding
the case that would tell two explanations apart is the work; collecting more
cases that fit both is not.

### The ending, ten weeks later (added 2026-11-01)

V8 fixed it on main on 2026-09-17 —
[93cd21e](https://chromium.googlesource.com/v8/v8/+/93cd21e8254b65c15ff131b2dcadf19beadb559d),
*"skip fast transition path for escaped keys"*, crbug 521080746 — and
[nodejs/node#63785](https://github.com/nodejs/node/issues/63785) closed as
completed on 2026-10-26.

A fix on main is not a fix anybody has, and the nightly `platform` job was
built for exactly that gap: **v24.22.1 with V8 13.6.233.17 now reads every
escaped key back**, where on 2026-08-22 the same V8 line lost five of
thirty-six. Node 20, 22 and latest are clean as well. The backport has landed
and the hazard is gone from every supported Node.

Two things worth taking from how that was learned. The job **reports rather
than fails**, which is why it could be left running for ten weeks across four
Node versions without anybody tending it — a check that fails on somebody
else's defect gets disabled, and a check that reports gets read. And it was
written to answer *"which versions carry it, and when does it go away"*, a
question nobody could answer from one machine; it answered the second half on
its own, without anybody asking upstream.

The job stays, with its reason changed: it watched a live defect and is now a
regression guard.


## 17. A divergence this suite could not have found (added 2026-08-21)

The two implementations disagreed about an input for as long as both have
existed, and this suite reported zero failures throughout. Not a bug in the
suite — a limit of the method, and one worth writing down.

**What it was.** An uncertainty written as a map that states only its
magnitude, `44252([5, 4, 0, {1: 2}])`. The coverage factor defaults to 1, so
the map says exactly what the bare number `2` says. TypeScript refused it;
C# accepted it. Measured, not read:

| | `A10102` as an uncertainty |
|---|---|
| TypeScript, strict (its default) | `ERR_UNCERTAINTY_REDUNDANT_MAP` |
| TypeScript, lenient | accepted, re-encodes to `D9ACDC8405040002` |
| C# (Styx), default reader | accepted, re-encodes to `D9ACDC8405040002` |

Note the second and third rows: both implementations agree on what the map
*means*, and normalise it to the identical bare form. That is why nothing
downstream ever complained — the bytes that came out were right. What differed
was only whether the input was taken at all, which matters exactly once: a
signed document read and written back changed its bytes on one side.

**Why the suite was blind to it.** This suite finds disagreements the vectors
ask about, and the vectors can only ask what the specification says. §3.4
described the two forms an uncertainty may take and never said which one a
decoder must refuse, so there was no rule to write a vector against, so there
was no vector, so there was nothing to disagree in. **The suite's blind spot
is the specification's silence** — and silence is not visible in a report of
zero failures.

§6 made the silence checkable in hindsight: it collects the value-level
uniqueness rules as "one spelling per reading (§3.1), per exponent and per
unit (§3.2), per prefix (§3.3)". Four subsections state such a rule and the
list names three. The gap was in the sentence the whole time.

**What surfaced it** was not a test. It was writing down, in
MetrologicalCBOR.TS `WORKPLAN.md` §10.4, that four of the five strict-mode
refusals now rested on an explicit *decoders MUST reject* **and the fifth did
not**. Naming the residue instead of rounding it up to "closed" is what made
somebody go and measure the fifth.

**The closure**, in the order it had to happen: §3.4 gained the sentence in
the words its siblings use; §6's list gained §3.4; the annex gained
`uncertainty-map-only-magnitude`; and Styx was brought to it, since the
specification decides and both implementations follow. TypeScript needed no
change — its default already refused.

Falsified rather than assumed: removing the two lines from the Styx reader
turns exactly two tests red, the new unit assertion and the specification
vector, and nothing else. The suite now stands at **514 (C#) / 478
(TypeScript) normative passes**, one more per side, **259 cross-implementation
agreements, zero failures**, and the same four by-design divergences.

**What to take from it.** A conformance suite audits implementations against
a document. Nothing in it audits the document for the questions it forgets to
answer, and those are the questions where two honest implementations quietly
part company. The four subsections of §3 were readable as a checklist —
*does each rule that forbids a second spelling say what a decoder does with
it?* — and that check took an afternoon once someone thought to run it.
