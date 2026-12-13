# Signatures and test methodology

[Current findings](../../FINDINGS.md) · [Archive index](../../FINDINGS.md#historical-investigations)

## 18. The signature covered a spelling, not a record (added 2026-08-22)

**Asked for**, in two sentences: make the C# side strict as well, and give
signing a parameter for whether the payload is canonicalized first — with the
default on, *because in e-mobility a record is typically received, parsed and
forwarded, so parsing and re-serializing has to be deterministic.*

Both are done. Between them they closed the last decoder-profile divergence
this suite had, and they turned up something about the specification's own
worked example.

### Strict, but at the layer the rule belongs to

The obvious reading — flip `CBORReaderOptions.Default.RequireDeterministic`
to `true` — was measured first, and it is wrong. Twelve call sites of
`CBORValue.TryParse` / `Parse` exist in Styx outside its tests and **not one
of them passes options**, so they all ride on that default; eight of the
twelve are COSE parsers. Flipping it turns **18 of 619** Styx tests red, in
two groups that both matter:

- `AppendixA_indefinite_length_vectors_normalize_to_their_definite_counterparts`
  fails with *"Indefinite-length arrays are not allowed within deterministic
  CBOR encoding (position 1)!"* — those are **RFC 8949 Appendix A's own
  vectors**. A strict-by-default generic reader is not a conforming CBOR
  reader.
- `The_whole_record_verifies_from_the_published_bytes_alone` fails with *"The
  CBOR map keys are not sorted in bytewise lexicographic order at position
  36!"* — the specification's own 713-byte worked record. More generally,
  **RFC 9052 does not require a received COSE message to be deterministically
  encoded**: a verifier hashes the bytes that arrived, and what the sender
  wrote is not its decision.

So the profile does not belong to the CBOR reader, which serves COSE. It
belongs to the tag, which is where it was put:

```csharp
MetrologicalValue.TryParse(bytes, out var value, out var error);           // strict
MetrologicalValue.TryParse(bytes, out …, CBORReaderOptions.Default);       // lenient
```

Strict by default, matching TypeScript's `decode()`. The `CBORValue` overload
deliberately grew **no** options parameter: by the time a caller holds a
`CBORValue`, the byte-level evidence has been read away, and an option there
would be a promise the layer cannot keep. `MetrologicalValue.ToByteArray()`
is the other half — deterministic by default, because §6 makes the encoding a
function of the value and the writer options do not get a vote.

The C# conformance runner now reads readings through that entry point, which
is what makes the two columns comparable at all; the deliberately-lenient
`cbor-robustness` cases still ask the generic reader directly, which is where
*"what does a caller who asked for nothing in particular get"* belongs.

**Cross-implementation divergences: 4 → 2.**

### Preferred bignums: the rule that was left over

What remained was `values-invalid:value-non-preferred-bignum` — `5` written
as a tag-2 bignum. §6 lists *"shortest integer heads, definite lengths,
sorted map keys, preferred bignums"* as the byte level, and C# implemented
the first three: `RequireDeterministic` is documented as RFC 8949 §4.2.1,
and preferred bignums live in §4.2.2. So the flag was right and the profile
was short one rule.

`CBORReaderOptions.RequirePreferredBignums` closes it, kept as its own
property for the reason the divergence existed — RFC 8949 keeps the two
sections apart, and so should the options. `CBORReaderOptions.Canonical` sets
both. The check needed two homes, because a bignum is a tag followed by a
byte string and neither of the reader's two calls knows it is looking at one.

**Cross-implementation divergences: 2 → 1**, and the one left is the astral
escape of §14, where both spellings are correct JSON.

### Signing the deterministic encoding

`COSESign1.Sign(…, CanonicalizePayload: true)` — and the same on
`COSESign.Sign` and on `CoseSign1.sign` / `CoseSign.sign` in COSE.TS.
`COSEPayload` / `payload.ts` hold the three operations: `Canonicalize`,
`IsCanonical`, `TryCanonicalize`.

Three decisions worth writing down:

- **A payload that is not CBOR is signed as it is.** RFC 9052 says nothing
  about what a payload contains, and every published COSE example carries
  `"This is the content."`. Refusing those would make the default useless for
  the format's own vectors.
- **`IsCanonical` is the round trip, not a strict decode.** What a forwarding
  receiver does is decode and re-encode; the question worth answering is
  whether *that* changes anything, not whether a list of rules is satisfied.
- **A detached payload that canonicalization would change is refused.** The
  message does not carry it, so the verifier is handed the caller's own
  bytes: signing a different spelling of them produces a message that can
  never verify, whoever holds it. The exception names the fix.

The conformance suite grew `sign1-non-canonical-payload`, a COSE_Sign1 over
`{"meter": …, "time": …}` written in reading order. Both implementations sign
the sorted 49 bytes and produce **byte-identical** messages — which is the
only way to know they agree about *which* of the two spellings a signature
covers. The two runners also stopped recording `toBeSigned` over the payload
they handed in rather than over the one the message carries; on every earlier
vector those are the same bytes, which is why nothing had caught it.

### What that found: the published worked example does not survive forwarding

Every map in the specification's worked record is in **reading order** —
`chargingStation`, `transaction`, `readings` — which is what a person wants
and not what RFC 8949 §4.2.1 asks for. So:

- `COSEPayload.IsCanonical(released.Payload)` is `false`, and so is every one
  of the two inner meter readings.
- A receiver that decodes the bundle and encodes it again — a backend, a
  roaming hub, anything that keeps a record as a model rather than as bytes —
  passes on a record whose signature no longer holds, **having altered
  nothing**. The forwarded payload is even the same length: sorting a map
  moves bytes without adding any.

That is exactly the failure the new default exists to prevent, and the
document that demonstrates the format demonstrated the failure. It was
recorded rather than repaired here, because regenerating a published example
rewrites a published document and its three signatures — a maintainer's
decision and not this project's. **It was taken the same day: see §19.**

### Falsification

- Flipping `CanonicalizePayload` back to `false`: exactly two tests red —
  `Signing_canonicalizes_by_default_so_forwarding_survives` (the payload the
  message carries equals the one handed in) and
  `A_detached_payload_that_canonicalization_would_change_is_refused` (no
  exception thrown). Nothing else moves.
- Each profile step was measured by the divergence count alone, and each time
  the rows that vanished were the predicted ones: the two byte-level rows for
  the strict entry point, the bignum row for §4.2.2.

The suite now stands at **515 (C#) / 479 (TypeScript) normative passes, 263
cross-implementation agreements, zero failures, one by-design divergence**;
Styx at **626** tests, COSE.TS at **224**.

**What to take from it.** A default that only ever changes bytes nobody
compares is invisible until somebody compares them — and a forwarder does,
every time, on behalf of a party who never chose. The specification's own
example had been through four implementations and a publication without
anyone asking whether *re-encoding it* preserved it, because every check it
had ever been given handed it the same bytes twice.


## 19. Four decisions, taken (added 2026-08-22)

§18 closed with four things **recorded rather than decided**, in this
project's habit of leaving to a maintainer what belongs to one. All four were
taken the same day, and three of them changed code.

### The worked example was regenerated

The published record is now written the way §18 says a signed document has to
be: every map in it, at both layers, is the deterministic encoding of itself.
`COSEPayload.IsCanonical` says yes of the bundle and of both meter readings,
and `The_published_record_survives_being_forwarded()` is the test that until
that morning was named for the opposite.

What did **not** change is the part worth reading. The record is the same
**713 bytes**; the bundle payload the same 511; the signed readings the same
221 and 219; the unsigned reading the same 134; the metrological value inside
it the same 31, byte for byte, because it was already canonical. The key
identifiers, the three protected buckets and the whole size table of the
document survived untouched. Sorting a map moves bytes without adding any —
which is exactly why the old spelling was so easy to publish without noticing.

The record is quoted in **seven places across four repositories**: Styx's
test, COSE.TS's, MetrologicalCBOR.TS's vectors and two of its examples, the
fetched `spec/` copy, and the published document. Every one was rewritten from
a single regeneration, wrapping preserved per file, rather than by hand —
hand-authored hex is what produced this project's only vector bugs.

Two tests had pinned the old spelling as a **property** rather than as data,
and both were turned around rather than adjusted: one asserted that the
payload was *not* in lexicographic order and that strict mode said so; the
other pinned the diagnostic notation in reading order. A test that says "and
this is fine" about a thing that is not fine is the most expensive kind to
leave lying around.

### Section 6 gained a sentence about the carrier

§6 made the encoding of a **value** a function of that value. The hazard §18
found lives one layer up — in the map that carries readings — and the section
said nothing about it. It does now: a document that will be signed SHOULD be
written in the deterministic encoding of RFC 8949 §4.2.1 throughout, because a
receiver that decodes it and encodes it again produces that encoding, and a
signature over another spelling of the same data fails in a way
indistinguishable from tampering. SHOULD and not MUST, because this
specification cannot bind a format it does not define.

### `readings` defaults to `'none'`

WORKPLAN §10.3 had carried *"taken by default, not decided"* since day one.
The decision went to `'none'`: nothing is guessed, a string stays a string
until the caller names which strings are readings. The argument for the old
default was that the round trip then worked without configuration; the
argument against it is that this put the risk on the party who had not chosen,
and the failure it risks is the invisible kind — a prose field holding
`"1 h"` becomes a perfectly well-formed reading of something nobody measured.

What it cost was measured before it was done, and the measurement moved the
question:

- **27 tests across five files** go red on the flip alone.
- Among them the **specification's own document vectors** — `meter-reading-sorted`,
  `transaction-record-sorted`, `nested-reading`, all marked `roundtrip: true`.
  The specification asserts that `"1.10 kWh"` converts back to tag 44252, so a
  default that declines is a default that does not perform the conversion the
  document specifies.
- And the **conformance runner** called `jsonTextToMcbor(jsonText)` bare, so
  the flip would have compared C#'s conversion against this library declining
  to perform one — a divergence in the whole JSON column that says nothing
  about either implementation.

That reframes the change from "a safer default" to "the conversion is
something a caller asks for, and asking is visible in the source". Every
caller that means the specified conversion now says `readings: 'auto'` — the
round-trip properties, the spec-vector tests, the runner, each with the reason
beside it. The suite is unchanged afterwards: **515 / 479 normative, 263
cross-implementation agreements, one divergence**, exactly as before.

It is a breaking change to published behaviour, made deliberately: at this
stage of the project a clean API outranks backwards compatibility, which the
maintainer said in as many words.

### The four unreachable branches are marked as unreachable

They had been annotated with the argument for their unreachability and left
uncovered on purpose, so that a reader would meet the argument rather than a
suppression. They now carry `/* v8 ignore */` hints **beside** those arguments
— the prose stays, because the prose is what a reader has. Coverage reads
**100% of statements, branches, functions and lines** (1570/1570, 1240/1240,
263/263, 1520/1520) instead of 99.9% with four exceptions one had to go and
look up.

Two things worth writing down from doing it:

- `/* v8 ignore next 3 */` in front of an `else` clause does **not** cover the
  clause. `/* v8 ignore start */` … `/* v8 ignore stop */` around it does. This
  was found by measuring, after the first attempt left the same line uncovered.
- Two of the four sites are the else-arm of a **conditional expression**, and
  v8 has no branch-level hint for one. The line hint therefore also stops
  reporting the arm that *is* taken. That is a real loss of signal, it is named
  in the comment at both sites, and it is the reason the argument in prose was
  not replaced by the hint but joined by it.

### What to take from it

Three of these four had been sitting in a document as "the maintainer's call"
— which is the right place for them, and also a place where a decision can
quietly become a non-decision. What moved them was not new information about
the code. It was someone reading the list and saying *do them*. The value of
writing an open question down is only realised when something makes the list
get read.


## 20. Two asymmetries, closed the same day they were named (added 2026-08-22)

§19 changed two defaults, and both changes stopped halfway across the project
without anyone intending them to. Naming them in an inventory is what made
them visible; both are now closed.

### C# was still guessing which strings are readings

`readings: 'none'` landed in MetrologicalCBOR.TS and Styx kept guessing:
`CBORJSONOptions.Metrology` defaulted to `Text` with no
`DetectMetrologicalValues` predicate, which means every string in a foreign
document was tried against the reading grammar. That is exactly the `'auto'`
TypeScript had just abandoned, and the argument for abandoning it — *a caller
who passes nothing should not get a guess* — says nothing about which language
the caller is writing in.

The conformance suite could not see it. Both runners now opt in explicitly, so
both columns compare the conversion metrological-text.md §3 describes rather
than two defaults; a divergence in defaults is invisible to a suite that
overrides them. **That is worth remembering about this suite in general: it
compares what it asks for.**

Styx gained `CBORJSONReadings { None, Auto }` with `Readings` defaulting to
`None`, and the existing per-path predicate keeps precedence where it is
given — the same three-way shape as `'none' | 'auto' | predicate`. Measured
rather than assumed: **13 of 627 tests** go red on the flip, the same shape as
the TypeScript 27 — the specification's document vectors, the JSON round
trips, and the detector test whose whole point was that the caller decides.

### `CanonicalizePayload` existed only on the two signing types

A COSE authentication tag covers bytes exactly as a signature does, so a
forwarder that decodes a payload and encodes it again destroys a MAC in
precisely the way §18 measured for a signature — and the party who loses is,
again, never the party who chose. The default was on `COSESign1` and
`COSESign` and not on `COSEMac0` or `COSEMac`, because the request had said
*signing* and that was taken literally.

Both MAC types now carry it, in both implementations, with the same three
decisions: a payload that is not CBOR is authenticated as it is; a detached
payload that canonicalizing would change is refused; and the test pair is the
same pair — the same record, forwarded the same way, survives with the default
and breaks without it.

`COSEEncrypt0` and `COSEEncrypt` deliberately did **not** get it. Their
ciphertext travels opaque and no forwarder re-encodes it without holding the
key, at which point it is composing a new message rather than passing one on.

### Falsification

Flipping the MAC default back turns **exactly one** test red per
implementation — the new pair — and nothing else. The suite is unchanged
throughout: **515 / 479 normative, 263 cross-implementation agreements, one
divergence**; Styx 628, COSE.TS 379.

### What to take from it

Both of these were consequences of decisions taken hours earlier, in the same
session, by the person who took them. Neither was caught by a test, because
each half of the project was internally consistent — and neither was caught by
the conformance suite, because the suite had been taught to ask for the
behaviour it wanted to compare. What caught them was writing an inventory and
reading it out loud.


## 21. A suite that asks for nothing (added 2026-08-22)

§20 ended on the limit of this method: **the suite compares what it asks
for.** Both runners pass `readings: 'auto'` where they mean the conversion
metrological-text.md §3.2 describes, which is right — and it is why a
day-long disagreement about the *default* passed through 263 green
cross-implementation rows without a mark.

There was already a precedent for closing exactly this kind of hole.
`default-encoding` exists because every other comparison hands the C# writer
`CBORWriterOptions.Canonical`, leaving the default writer on a path no vector
took. `default-readings` is the same idea one direction over: five documents
converted with **no options at all**, on both sides.

The five are chosen so that passing them means something: a reading at the
document root, a reading under a member called `energy` (a suggestive name is
still not an instruction), `"1 h"` — the prose that is also a measurement —
a document mixing a convertible string with one that never could be, and a
control that holds a *number*, so the suite cannot be satisfied by a converter
that has simply stopped converting.

**Falsified, and this is the part that matters.** Putting the TypeScript
default back to `'auto'` — the exact state of yesterday morning — turns **four
TypeScript rows and four cross-implementation rows red** and takes the
divergence count from 1 to 5. The same edit, before this suite existed, moved
nothing at all. The fifth row stays green in both states, because it is the
number: a control that went red would mean the suite was measuring something
other than what it claims.

The specification followed the same reasoning in the other direction. §3.2
described try-parsing as what the conversion does, with the caller narrowing
it per JSON Pointer path; both implementations now do the opposite, and a
document that describes a different default than every implementation of it
is the §17 failure mode exactly. §3.2 now says which strings are examined is
the caller's to name and that a converter SHOULD examine none until told, with
both ways of naming — every string, or per path — spelled out. §3.3's
byte-for-byte round trip gained the condition it always had and never stated:
*given a caller that named the strings to examine.*

The suite now stands at **520 (C#) / 484 (TypeScript) normative passes, 268
cross-implementation agreements, zero failures, one by-design divergence**.


## 22. "Both are valid" is a reason to stop comparing — and a reason nobody looks (added 2026-08-22)

The last divergence in this suite was `json-escapes:write-astral`: C# wrote
`"\uD83D\uDE00"`, TypeScript wrote `"😀"`, both are correct JSON for U+1F600
under RFC 8259 §7, and both read back to the identical `64F09F9880`. It had
been recorded as by design for two days, and everything in that sentence was
true.

It was also beside the point, and what surfaced that was not a test but a
throwaway remark that the TypeScript spelling looked nicer. Measuring before
answering turned it into something else entirely:

```
astral U+1F600   writer="\uD83D\uDE00"   tree="😀"
BMP    U+00E4    writer="ä"                tree="ä"
BMP    U+20AC    writer="€"                tree="€"
```

Three facts fell out of that, none of which anybody had.

**Styx was not choosing to escape.** Its UTF-8 writer is configured with
`JavaScriptEncoder.UnsafeRelaxedJsonEscaping` — "escape as little as
possible" — and for the whole Basic Multilingual Plane it obeys. Only above
U+FFFF does `Utf8JsonWriter` escape anyway.

**No built-in encoder can do otherwise.** `Default`,
`Create(UnicodeRanges.All)` and `UnsafeRelaxedJsonEscaping` all escape
U+1F600, measured on .NET 10. The reason is structural rather than a policy:
`JavaScriptEncoder.Create` takes `UnicodeRange`s, and a `UnicodeRange` is
built from `char`s, so `UnicodeRanges.All` means *all of the BMP*. Every
`System.Text.Json` producer in the world therefore escapes astral characters,
which is why this reads as a C#-versus-JavaScript difference and is really a
`System.Text.Json`-versus-everything-else one.

**Styx's own two paths disagreed with each other.** The Newtonsoft tree wrote
`"😀"` and the UTF-8 writer wrote the pair — for the same input, in the same
library. `CBORJSONTests.BothPathsAgree` exists precisely to catch that, and
was green, because not one vector in it carried a character above U+FFFF.

### The fix, and what it cost

`CBORJSONTextEncoder` escapes what RFC 8259 §7 requires — the quotation mark,
the reverse solidus, the controls below U+0020 — and nothing else. It has to
be a custom `JavaScriptEncoder`, and the two `TextEncoder` members a subclass
must override are abstract **and** `unsafe`, so Styx gained
`<AllowUnsafeBlocks>` for this one class. That is a real cost on a
general-purpose library and it is named in the csproj beside the flag: nothing
else in Styx uses pointers.

The conformance vector did not change here. The write direction of
`json-escapes` was deliberately built as **survey** — "a character above ASCII
may be escaped or not, and insisting on agreement there would invent a
requirement RFC 8259 does not make" — and that reasoning still stands; the row
simply agreed once the defect was gone. What it did not yet do was say what
the *right* spelling is, which §23 takes up.

**Falsified:** putting the old encoder back turns exactly one test red, the
new one, and nothing else.

### What to take from it

The row had a correct explanation attached to it, and the explanation is what
stopped anyone from looking. *Both spellings are valid* answers the question
"is this a conformance failure?" — it does not answer "why does each side
write what it writes?", and nobody had asked. Two days of a defect sitting
under a true sentence.

Worth carrying into the next by-design row: an explanation of why a
difference is *allowed* is not an explanation of why it *exists*.

**The suite now stands at 520 (C#) / 484 (TypeScript) normative passes, 268
cross-implementation agreements, zero failures and — for the first time —
zero divergences.**


## 23. RECOMMENDED, and what a suite does with one (added 2026-08-22)

§22 fixed a writer and left a gap that a one-line remark found: *you could
phrase it as highly recommended.* The suite had two verdicts, **normative** and
**survey**, and the escaping question fitted neither. Insisting on a spelling
would invent a requirement RFC 8259 §7 does not make; recording the spelling
without an opinion says nothing about which one to write.

RFC 2119 has the word for the middle, and the specification now uses it.
metrological-text.md §3.1 says a converter SHOULD escape only what §7 requires
— the quotation mark, the reverse solidus, the characters below U+0020 —
preferring the two-character forms where §7 defines one, and write every other
character as itself.

**Why it is worth saying at all**, given that both spellings are correct: it
makes the JSON text a *function of the CBOR document*. §3.1 already buys that
property for tag 1, by prescribing `YYYY-MM-DDThh:mm:ss.fffZ` down to the
millisecond, and for the same reason — a text two implementations derive
independently can be compared, and one that is a matter of taste cannot. The
escaping was the last place in the CBOR-to-JSON direction where the output was
not determined by the input.

### What that looks like in the harness

Eight write-direction vectors gained an `expectedJson`, and each is judged
against it **at survey class**, per implementation. That is the encoding of a
SHOULD: a deviation is recorded, legible and attributed —

```
| write-astral | wrote the recommended spelling | csharp | §3.1 recommends "😀", got "\uD83D\uDE00" |
```

— and the run stays green, because an implementation that escapes differently
is not failing the specification. The pairwise *"wrote the same spelling"* row
stays beside it, because the two catch different things: the pairwise row sees
the implementations drift apart, and the new rows see them **drift together**
away from the document. Nothing before could see the second.

Deriving the eight was the check worth having. Each expected spelling was
computed from the rule rather than copied from what the implementations
produce, and all eight matched what both already write — so the recommendation
names behaviour that agreed before it was written down, which is the cheapest
possible moment to write a rule.

**Falsified** by putting the old encoder back: the C# row for `write-astral`
reports `§3.1 recommends "😀", got "\uD83D\uDE00"` while the TypeScript row
beside it matches, the divergence count goes 0 → 1, and the normative counts
do not move at all.

Survey observations per implementation: 30 → **38**.
