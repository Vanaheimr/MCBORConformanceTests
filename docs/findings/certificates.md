# X.509 certificates and DER

[Current findings](../../FINDINGS.md) · [Archive index](../../FINDINGS.md#historical-investigations)

## 24. A rule both implementations enforced, and neither could be asked to break (added 2026-11-01)

COSE.TS 0.12.0 reads one thing more strictly than 0.11.0 did: a certificate
thumbprint whose algorithm names a signature or a MAC instead of a hash is
refused (`aec9823`). Styx enforces the same rule, with the same predicate —
`COSECertificateHash.IsHashAlgorithm`, which asks for `Family == None` *and* a
digest, and refuses both when reading the structure and when matching it
against a certificate.

Two implementations, one rule, agreed upon. And nothing in this suite measured
it. Each side checked it against itself: COSE.TS in
`tests/der-refusals.test.ts` and `tests/x509.test.ts`, whose own case title
reads *"refuses a signature algorithm in place of a hash, as Styx does"* — the
claim about the other implementation was in the test name, not in a row that
could fail.

### Why the suite could not reach it

`vectors/cose-x509.json` is generative: the runner builds each message through
the implementation under test and then reads it back. That is the right shape
for almost everything, and it cannot reach this rule at all. A rule enforced on
the way out cannot be violated on the way in by the same library —
`CoseCertificateHash.from` and `COSECertificateHash.From` both refuse to
construct the header, correctly, so there is no way to ask either side to write
the message that the other side must refuse.

So the message has to come from somewhere else. `tools/X509Cases` assembles it
from the noble primitives alone: the CBOR, the `COSE_Sign1`, the
`Sig_structure` and the `x5t` header are written out by hand, and the signature
is brainpool ECDSA over the bytes the generator built. It writes
`vectors/cose-x509-messages.json`, whose cases travel the reading path the
cross-feed already used (`cose-x509-validate`), so each runner needed one
dispatch line and no new code.

### Four messages that differ in one integer

Three label the thumbprint with an algorithm that is not a hash algorithm — a
signature one (`ES256`), a MAC one (`HMAC 256/256`) and a key-derivation one
(`ECDH-ES + HKDF-256`) — and one labels it `SHA-256`.

**The digest is correct in all four.** That is the whole construction. A
refusal is only measurable if the message verifies for an implementation that
skips the check, and here it does: all three wrong labels name SHA-256 for
their own purposes, so an implementation that reads the digest and hashes the
certificate without looking at the label finds a match and verifies the
message. Had the digest been wrong as well, both branches would have ended in
"does not verify" and the rows would have been green either way.

**Three, not one**, for the same reason the predicate has two halves. An
implementation that asked *"does this algorithm name a digest"* would accept
all three, because all three do; one that refused only signature algorithms
would pass the first row and fail the next two. The three rows separate those
from the question RFC 9054 actually registers, which is whether the algorithm
*is* a hash algorithm.

**The fourth row is the control**, and it is not the generator's word for what
a sound message looks like: its bytes are byte for byte the message both
implementations already produce and agree on for
`cose-x509:thumbprint-names-the-certificate`, and the generator refuses to
write the file unless it reproduces them — curve parameters, RFC 6979 nonce,
every CBOR head. The three refusals are therefore anchored in two independent
implementations rather than in a third party's say-so, and without the control
they would prove nothing: a message that verifies for nobody is refused by
everybody, whatever they check.

### Falsification

Each side alone, with the family check removed from its predicate and nothing
else touched:

| | normative | divergences | the three rows report |
|---|---|---|---|
| COSE.TS, `hashAlgorithmOf` | TS 555 → **552, 3 fail**; C# unchanged | 0 → **3** | `must refuse (…): verified` |
| Styx, `IsHashAlgorithm` | C# 591 → **588, 3 fail**; TS unchanged | 0 → **3** | `must refuse (…): verified` |

Exactly three rows per side, the same three, and the control stays green both
times. The word in the report is *verified*, not *error*: the mislabelled
message really does open for whoever skips the check, which is what the rows
were built to measure.

Both implementations, unpatched, refuse all three and name the algorithm while
doing it — Styx *"The certificate thumbprint of this COSE_Sign1 message is
invalid: The COSE algorithm 'ES256' of the COSE_CertHash is not a hash
algorithm!"*, COSE.TS the same sentence without the outer clause. The wording
is recorded and not judged; refusing is the measurement.

Suite: 587 / 551 normative and 356 agreements → **591 (C#) / 555 (TypeScript)
normative, 360 cross-implementation agreements**, zero failures, zero
divergences. Survey observations unchanged at 46.

### What to take from it

A rule two implementations agree on is the easiest kind to leave unmeasured,
because nothing goes wrong while they both hold it. The generative form of a
suite makes that worse rather than better: the better the implementations get
at refusing to write something, the less reachable the rule becomes from
inside, until the only party that can state the question is a third one. The
suite had such a third party for key agreement already, for a different reason
(§12: a derived structure nobody transmits). It needed a second one here for
the opposite reason — a structure that is transmitted, and that neither sender
will produce.

### A fifth message, and a sentence that is not true (added 2026-11-03)

The count of §28 found SHA-1 (−14) named by both implementations and computed
by neither, and that turns this family's question into a different one: not
whether an implementation checks that the label names a hash algorithm, but
what it does with a hash algorithm it does not have.
`thumbprint-labelled-with-sha-1` asks it. The same chain, an `x5t` naming
SHA-1, and beside it the correct **SHA-1** of the end-entity certificate rather
than the SHA-256 the other four carry — a digest neither implementation can
compute, so the third encoder computes it. RFC 9054 Section 3.1 registers
SHA-1 for exactly this field and recommends it "Filter Only", which the
registry defines as not for purposes that require collision resistance.

Both refuse, and both said the same thing: Styx *"The certificate thumbprint of
this COSE_Sign1 message is invalid: The COSE algorithm 'SHA-1' of the
COSE_CertHash is not a hash algorithm!"* and COSE.TS the same sentence without
the outer clause.

**That sentence was false.** SHA-1 is a hash algorithm, and RFC 9054 registers
it as one. What is true is that neither library computes it, because both
predicates ask for a digest they *have* rather than for a hash algorithm:
`Family == None` with a non-null `HashAlgorithmName` on one side,
`family === 'none'` with a non-null `hash` on the other — and both failures
came out as the one sentence. The verdict was defensible, since a verifier that
cannot perform a check it was asked to perform has little else to do, and the
reason it gave was wrong. By this family's own rule no error text is judged, so
the row recorded the verdict and this section recorded the wording.

It is fixed in both, the same day and the same way: COSE.TS `87264c2` and Styx
`59211b99` split the predicate's two failures into two sentences at all three
sites — computing a thumbprint, reading a `COSE_CertHash`, and matching one
against a certificate. An algorithm that is no hash algorithm at all keeps the
wording it had, so the three rows above read exactly as before; a hash
algorithm the implementation does not compute is now told that it is one and
that this implementation does not compute it. No verdict moved anywhere, and
each library's own test now asserts the sentence rather than the verdict, which
is the only way a wording stops regressing quietly. Styx lost a fourth wording
in the exchange: `Matches` had said *"not a hash algorithm this implementation
computes"*, which was true of SHA-1 and misleading about `ES256` — the same
mistake mirrored.

What produced all of it is a message neither implementation under test will
write. Neither can construct a SHA-1 thumbprint, which is the whole point, so
without a third encoder there is nothing to hand either of them — and the
sentence would have stayed wrong because nothing would ever have printed it.

`survey`, because the premise is a reading rather than a rule. RFC 9054 keeps
SHA-1 registered for the situations that still need it, naming historic HSMs
where only SHA-1 exists and filtering, where collision resistance is not
needed. An implementation that computed SHA-1 and took an `x5t` for a filter
would be within the specification verifying this message. Whether a thumbprint
beside a sound chain is a filter or a binding check is the question underneath,
and it is the specification's to settle rather than this suite's.

**Falsified** by giving COSE.TS a SHA-1 to compute — `DigestAlgorithm`,
`HASHES` and the `hash` field of the −14 entry, which is what an implementation
in one of those HSM situations would have: COSE.TS then **verifies** the
message and names `CN=Meter 1ISA0000000042`, Styx still refuses, and the run
reports one cross-implementation divergence, zero failures and exit **0**. That
is the survey class doing exactly what §26 says it does: the flip is visible as
a divergence and in one emphasised table cell, and in no number that fails
anything.

Suite with the fifth row: **616 (C#) / 580 (TypeScript) / 38 (the third reader)
normative, 413 agreements**, zero failures, zero divergences, 52 survey
observations each and 16 on the agreement rows.

## 25. The DER readers diverge four ways, and the corpus cannot see it (filed 2026-11-01, closed 2026-11-02)

Filed open, with nothing in `vectors/` deciding it: a normative row would say
which implementation is right, and that was the maintainer's call and probably
an upstream change rather than a line in this repository. It was put to him
with the measurements below and three ways to carry it here. He took the
correction, and the second of the three ways: the rows record what each side
does with an encoding that is not DER, and require it of neither.

### What was measured

COSE.TS reads certificate DER with a reader of its own (`src/asn1.ts`), and
reads it strictly — its test file says why in its own heading, *"DER is read
strictly, because that is where differentials live"*. Styx has no DER reader:
it parses certificates with `Org.BouncyCastle.X509.X509Certificate`
(BouncyCastle.Cryptography 2.7.0).

Four encodings were put to both, each tampered **outside** the
`TBSCertificate` so that the issuer's signature over the TBS bytes still
holds — which is what makes the question sharp: a lenient parser accepts the
certificate and walks the chain to the anchor, exactly as if nothing had
happened.

| the leaf certificate's encoding | Styx (Bouncy Castle) | COSE.TS |
|---|---|---|
| the outer SEQUENCE length as `83 00 01 4E` — three bytes where two suffice | verifies | refuses |
| the outer SEQUENCE with a BER indefinite length, `30 80` … `00 00` | verifies | refuses |
| one byte appended after the certificate, inside the `x5chain` byte string | verifies | refuses |
| the `signatureAlgorithm` SEQUENCE length as `81 0A` instead of `0A` | verifies | refuses |

Four to nothing, and the untampered control verifies on both sides, so the
construction is sound. COSE.TS refuses each at the reader: *"The certificate
at position 0 of the COSE_X509 could not be read"*.

### The second order, which matters more

`x5t` is the hash of a certificate's DER encoding [RFC 9360, Section 2]. So
when a parser accepts an encoding that is not DER, which bytes does it hash —
the ones that travelled, or its own re-encoding? Measured with the
BER-encoded leaf and two thumbprints over the same certificate:

| what `x5t` hashes | Styx | COSE.TS |
|---|---|---|
| the bytes that travelled | **refuses**: *"The certificate thumbprint does not belong to the given certificate!"* | refuses |
| the canonical DER, which did **not** travel | **verifies** | refuses |

Bouncy Castle re-encodes and hashes its own output. Under Styx the thumbprint
therefore covers a byte string the sender never sent — and the sense of it is
inverted: the honest sender, who hashes what it transmits, is the one refused.
COSE.TS answers the same way to both because it never gets that far, which is
why it never had to decide the question at all.

### Why this suite was never going to find it

The README states the principle and gets the instance wrong:

> The certificates come from a corpus minted by Bouncy Castle rather than by
> either party being tested — a parser checked against certificates its own
> package produced would agree with itself about any misreading.

The argument holds for COSE.TS, which reads certificates another package
wrote. It does not hold for Styx, because Bouncy Castle *is* Styx's parser:
for the C# side the corpus is precisely the self-check the sentence warns
about, and no amount of certificates in it can expose the leniency of the
library that minted them. It took a third encoder — `tools/X509Cases`, built
for §24 — to ask the question at all.

That is the general shape, and it is worth keeping: a corpus minted by one of
the parties under test is blind in exactly the direction that party is blind.

### Where it sits in the code

Both stages are two lines apart, and neither is an oversight that reading the
code would catch — each is the obvious way to use the library:

- `Styx/Illias/COSE/COSECertificateChain.cs` parses with
  `parser.ReadCertificate(certificate)` and keeps the certificate object. The
  bytes it was handed are not compared with anything afterwards, so an encoding
  Bouncy Castle tolerates is an encoding Styx accepts.
- `Styx/Illias/COSE/COSECertificateHash.cs` hashes
  `Certificate.GetEncoded()` — at the construction site and again where a
  thumbprint is matched. `GetEncoded()` is Bouncy Castle's own DER output, not
  the input, which is the second stage above.

### What was decided

RFC 5280 §4.1 requires DER, and RFC 9360 defines `x5t` over the DER encoding,
so the specifications pointed one way. The consequence did not follow from this
repository: it was either a strictness check in Styx ahead of Bouncy Castle, or
a decision that reading BER is acceptable and `x5t` is understood over the
parsed form. Three ways to carry it were offered:

1. nothing in `vectors/`, and this section is the record;
2. `survey` rows that record both verdicts side by side every run and fail
   nothing, which keeps the finding measured while the question is open;
3. `normative` rows once one behaviour is decided to be the right one — which
   turns the other side red until it changes.

The correction first, which is upstream and not a line here: after
`ReadCertificate`, `GetEncoded()` must equal the input byte for byte or the
certificate is refused. Bouncy Castle encodes DER canonically, so bytes that
survive that comparison *were* DER — and `GetEncoded()` is then exactly what
travelled, which makes the thumbprint cover the right string without a second
change.

Styx `f1057ea8` is that check, at every position of the chain rather than only
the first, refusing with *"The certificate at position {n} of the COSE_X509 is
not a single DER-encoded certificate!"*. Its own
`Only_a_certificate_in_DER_is_read` builds the four forgeries, each alone and
each behind a sound certificate, and fails on the first of them without the
check. The README of `Styx/Illias/COSE` now states the rule, which is also
what makes its sentence about *"the x5t thumbprint against the certificate that
actually travelled"* true.

And then option 2 rather than option 3 for this repository. The two readers now
agree, but what a reader *must* do with an encoding that is not DER is for the
specification to say and not for this suite to decide by turning a row red: RFC
5280 §4.1 is where the requirement lives, and this suite executes the
metrological specification's annex. So the rows record both verdicts every run
and require nothing of either side — which is a weaker claim than the
measurements above support, deliberately, and the next subsection but one says
exactly what it costs.

### The rows that record it

Eight `survey` rows in `vectors/cose-x509-messages.json`, beside §24's four
normative ones and built by the same generator, because neither implementation
will send a certificate its own library did not encode. One verifies, seven
refuse:

| row | what is in the message |
|---|---|
| `the-certificate-as-it-was-minted` | the chain as the corpus minted it — **verifies** |
| `a-leading-zero-in-the-outer-length` | the leaf's outer length as `83 00 01 4E` |
| `an-indefinite-outer-length` | the leaf wrapped in `30 80` … `00 00` |
| `one-byte-after-the-certificate` | one octet after the leaf, inside the `x5chain` entry |
| `a-long-form-length-inside-the-certificate` | the leaf's `signatureAlgorithm` length as `81 0A` |
| `one-byte-after-the-second-certificate` | the same octet, after the certification authority at position 1 |
| `not-der-with-a-thumbprint-over-what-travelled` | the leading-zero leaf, `x5t` over the bytes in the message |
| `not-der-with-a-thumbprint-over-the-re-encoding` | the leading-zero leaf, `x5t` over its canonical DER |

The control is not this generator's word for a sound message: its bytes are
byte for byte the message both implementations produce for
`cose-x509:chain-to-trusted-root`, and the generator stops rather than write
the file if it cannot reproduce them — the same anchoring §24's control has in
`thumbprint-names-the-certificate`. So the seven refusals are refusals of a
message that is sound but for one certificate's spelling.

Three of the rows earn their place against the other four. The one at position
1, because a check that runs only on the certificate a message is *about*
leaves the rest of the chain unread. The long-form length inside the
certificate, because a reader that validates the record it was handed is not
yet a reader that validates every record in it. And the last two are the second
order, which takes both of them: a lenient reader hashes either what it
received or what it re-encoded, so each of those two designs verifies exactly
one of the two rows — both green therefore means the certificate itself was
refused, which is established without matching any error text.

### Both falsifications, and they are mirror images

Each side's check was removed in turn and the suite re-run:

| the check that was removed | which rows come back *verified* |
|---|---|
| Styx: the `GetEncoded().SequenceEqual` comparison, leaving `8410073a`'s code | all five encodings **and** `…over-the-re-encoding` — six, and six divergences |
| COSE.TS: the leading-zero, minimal-form and `expectEnd` checks of `src/asn1.ts` | four encodings **and** `…over-what-travelled` — five, and five divergences |

The word that comes back is *verified*, not an error: the messages do open for
an implementation that does not check, which is what keeps `reject` from
meaning *nobody could read this anyway*. And the two sets are not the same set,
which is the part worth keeping:

- `an-indefinite-outer-length` stays green on a mutilated COSE.TS, because
  reading BER is not a check it could leave out — it would have to implement
  the end-of-contents marker. That this row opens is measured on a shipped
  implementation instead: Styx verified this message before `f1057ea8`.
- `…over-what-travelled` opens for the lenient COSE.TS, which hashes the record
  as it appeared, and stays refused by the lenient Styx with *"The certificate
  thumbprint does not belong to the given certificate!"* — the inversion the
  second table above measured, the honest sender refused.
- `…over-the-re-encoding` opens for the lenient Styx and stays refused by the
  lenient COSE.TS: *"The certificate thumbprint of this message does not name
  the certificate … that travelled with it!"*

So each implementation's leniency opens the row the other's cannot, and the
pair closes under both designs rather than under the one that happened to be
measured.

### What `survey` costs, measured rather than argued

The falsifications above were first run while these rows were `normative`, and
then they moved the counts: 599 → 593 with six failures, 563 → 558 with five.
As `survey` they move no count at all. The Styx falsification was re-run after
the change:

```
csharp       normative: 591 pass, 0 fail; survey: 54
typescript   normative: 555 pass, 0 fail; survey: 54
cross-implementation divergences: 6
npm test exit code: 0
```

Zero failures, and the run passes. What is lost is the gate; what remains is
the record, in three places at once — the family's own table prints
**verifies** against an `expected` of `reject`, the survey table prints *"must
refuse (…): verified"* beside the other side's refusal and its reason, and the
divergence pass lists the row, because that pass compares the two
implementations' records for every key whatever a row's class is.

So a regression on *one* side stays loud, in a report nobody has to be told to
read. What survey cannot catch is both sides going lenient together: the
verdicts would agree, the divergence count would stay at zero, and only the
`expected` beside the printed verdict would say anything is wrong. Turning that
into a gate again is one word per case in `tools/X509Cases/generate.mjs`, and
these rows were measured as a gate before they were made a record — which is
why that is a decision and not a risk.

Both sides green: 591 (C#) / 555 (TypeScript) normative, 360 agreements, 54
survey observations each and 18 on the agreement rows. §25 is no longer a
divergence.

### Required, not recorded (decided 2026-11-02)

The eight rows are `normative` since the same day §27 was measured. What
changed is not the measurement but what was left of the objection to a
normative row.

"What was decided" above is that objection: such a row would have said which
implementation was right, and that was the maintainer's call. It is no longer a
choice between two answers. Styx `f1057ea8` refuses all four encodings, COSE.TS
refused them from the start, and the third reader of §27 — Microsoft's ASN.1
reader, which has no stake in this repository — calls those four not DER and
the certificates of the other eleven messages DER. A normative row therefore
pins behaviour both sides already have, on a point a third party agrees with.
It declares no winner.

What it buys is what `survey` could not. Both falsifications, measured under
both classes:

| the falsification | as `survey` | as `normative` |
|---|---|---|
| Styx without its comparison of `GetEncoded()` against the bytes that arrived — Styx as it shipped before `f1057ea8` | 0 failures, 6 divergences, `npm test` exit **0** | 6 C# failures and 6 on the agreement rows, exit **1** |
| both implementations lenient at once, COSE.TS without its leading-zero check as well | 0 failures, 6 divergences, 8 disagreements with the third reader, exit **0** | 6 C# and 2 TypeScript failures, 6 agreement failures, exit **1** |

And the row the second one turns on, which is what this whole section was
about:

| | C# | TS | divergence | agreement row | normative failures |
|---|---|---|---|---|---|
| `a-leading-zero-in-the-outer-length` | verifies | verifies | none | **passes** | **two** |

Both implementations verified a message whose certificate is not DER, they
agreed with each other about it, their agreement row passed — and the run is
red, because the rows no longer ask what the two of them do and then write it
down. That the agreement row passes is the point rather than a flaw: agreement
was never what was wrong.

Two of §26's six label rows stay `survey`, for the reason this section first
gave for these eight: their premise is that a label has no reader, which is a
property of these two implementations rather than a rule anybody must follow.
The other two, the pair whose sender marked the label critical, were promoted
the same day on a premise that is a rule — RFC 9052, Section 3.1 — and §26 ends
with that decision. Sixteen of the eighteen cases in the file are normative
now, and two are not.

Green on both sides after the change: 601 (C#) / 565 (TypeScript) / 36 (the
third reader) normative, 370 agreements, zero failures, zero divergences, 50
survey observations each and 14 on the agreement rows.

## 26. Two header parameters both implementations can name and neither can read (added 2026-11-02)

RFC 9360 registers four X.509 header parameters for COSE, and both
implementations carry all four *names* while reading two of them: `x5chain`
(label 33) and `x5t` (34) are implemented, `x5bag` (32) and `x5u` (35) are not.
Not one vector in this suite mentioned either of the two until now, so nothing
held anybody to what they do with a certificate source they do not read — and
"ignore it" is not one answer but three, each of them a verdict rather than an
error message: whether the heap is walked like a path, whether a header nobody
reads may cost a sound message its verification, and whether the sender's
`crit` still binds when it names a label the verifier can name too.

### What is there, and what reads it

| | `x5bag`, label 32 | `x5u`, label 35 |
|---|---|---|
| COSE.TS | `src/labels.ts` gives it a name, `src/x5chain.ts` says why it has no reader | the same file, the same sentence |
| Styx | `COSEHeaderLabel.X5Bag`, a constant nothing else in the library reads | `COSEHeaderLabel.X5U`, likewise |

COSE.TS writes the decision down beside the two parameters it does read:
*"`x5bag` and `x5u` are not — a bag is an unordered heap with no path to
follow, and a URI is a fetch, which a signature library has no business
performing."* Styx states nothing and does the same thing.

### Six messages, three questions, twice

`tools/X509Cases` builds them as it builds §24's and §25's: from the noble
primitives alone, with the chain and the signing key out of
`cose-x509-corpus.json`. This family needs no control of its own — two of its
rows *are* §25's control with one header added, and the generator refuses to
write the file unless the chain in them is still the one the corpus minted.

| row | class | expected | what both implementations answer |
|---|---|---|---|
| `a-bag-instead-of-a-chain` | survey | reject | refuse: *"This COSE_Sign1 message carries no certificate chain!"* |
| `a-bag-that-contradicts-the-chain` | normative | accept | verify, naming `CN=Meter 1ISA0000000042` |
| `a-bag-the-sender-made-critical` | normative | reject | refuse: *"The "crit" header parameter demands that 'x5bag' be understood, which this implementation does not!"* |
| `a-uri-instead-of-a-chain` | survey | reject | refuse: *"This COSE_Sign1 message carries no certificate chain!"* |
| `a-uri-beside-the-chain` | normative | accept | verify, naming the same meter |
| `a-uri-the-sender-made-critical` | normative | reject | refuse, the same sentence with `'x5u'` in it |

Six for six, and the two implementations' texts are identical character for
character — which no row judges, and which is worth noting all the same.

The first row's bag holds the two certificates of the chain, in order, so a
reader that takes label 32 for label 33 walks them to the anchor and verifies.
The second and third hold a path that is *not* the signer's: `strangerMeter`
under the same authority, valid, leading to the same trusted root, certifying
a key that did not sign this message — the certificate
`cose-x509:chain-certifies-another-key` is built from. An implementation that
prefers the bag, or merges it into the chain and starts at the first entry it
finds, therefore does not stumble over nonsense: it validates a chain
beautifully, reaches the anchor, and then holds the wrong key. The two URI rows
point at `https://example.invalid/metrology/meter.der`, and `.invalid` resolves
for nobody [RFC 2606, Section 2], so no run of this suite reaches anything
whatever a verifier decides to do with the header.

### Falsification

| what was changed, and where | what flipped |
|---|---|
| `x5bag` read as a chain, before `x5chain` — COSE.TS `sign1.ts`, `certificateChain` | `a-bag-instead-of-a-chain` **verifies**, naming the right meter; `a-bag-that-contradicts-the-chain` **refuses**: *"The signature is not valid for this payload and this key!"* |
| the same change in the other implementation — Styx `COSESign1.cs`, `CertificateChain` | the same two rows with the columns swapped: C# verifies the first and refuses the second, *"The signature is invalid!"* |
| `x5bag` and `x5u` counted among the labels the call understands — COSE.TS `sign1.ts`, `verifyWithCertificateChain` | both `crit` rows **verify** |
| an `x5u` fetched and the failure taken for an error — COSE.TS `sign1.ts` | `a-uri-beside-the-chain` **refuses** |

Five of the six rows have a measured opening. `a-uri-instead-of-a-chain` has
none, and says so in its own description: a verifier that fetched would fail at
`.invalid` too, so the row cannot separate declining to fetch from trying and
not arriving. What it pins is the verdict, which is still worth pinning — an
implementation that began verifying that message would show up here — while the
abstention rests on the code and not on this row.

One claim in the table above was argued when this section was written and has
been measured since: that `a-bag-the-sender-made-critical` is refused for its
`crit` and for nothing else. No row in the suite is that exact message minus
the crit entry — the row beside it carries a whole stranger path in the bag
rather than the single certificate — so the message was rebuilt with the entry
left out and the signature recomputed over the shorter bucket, the rebuild
reproducing the suite's row byte for byte when the entry is put back. Both
implementations verify it and name `CN=Meter 1ISA0000000042`. The bag beside a
sound chain costs nothing, as the normative row of this family says; the
refusal belongs to the `crit`. The `x5u` pair needs no such probe:
`a-uri-beside-the-chain` is `a-uri-the-sender-made-critical` minus its crit,
header for header.

What a flip *costs* is the second measurement, and it is §25's lesson again.
The two accept rows fail the run: one normative failure plus the agreement row
beside it. The third falsification flipped the two `crit` rows, and what that
cost depended on their class — nothing at all until the decision at the end of
this section, where both halves of it are measured. The two rows that remain
`survey` fail nothing whatever happens to them: a flip there shows up only as a
cross-implementation divergence and as an emphasised cell in the report,
because `process.exit` reads the failure count and a divergence is not a
failure.

### Why two of the six are survey

The two accept rows are normative because their rule holds whoever implements
what: a header parameter that is neither critical nor understood is ignored
[RFC 9052, Section 3], and a bag beside a chain is extra evidence, never a
substitute for it. Those two stay right the day either implementation grows a
reader for label 32 or 35.

`a-bag-instead-of-a-chain` and `a-uri-instead-of-a-chain` rest on a premise
that is a property of these two implementations rather than a rule: that the
label has no reader. RFC 9360 Section 2 constrains a verifier that does read it
hardly at all — it describes building a path from a bag rather than requiring
it, in words that are not BCP 14 keywords; it gives no rule for which
certificate in a bag signed; and it does not require an `x5t` beside a bag,
mentioning one only as an example of the one thing it does require, that the
end-entity certificate be integrity protected by COSE. These messages satisfy
that: the bag is in the protected bucket, so neither row can be refused on that
ground. On `x5u` the same section says nothing whatever about what a verifier
does when the resource cannot be retrieved — fetching is permitted, TLS, DTLS
or OSCORE SHOULD be used for it, and a retrieved certificate that does not
chain to an existing trust anchor MUST NOT be trusted, and that is the whole of
it. So an implementation that read label 32 would be within the specification
walking the bag of the first row, and one that fetched would be within it
trying the second. The two rows record both verdicts and require nothing of
either side — §25's second option, applied without having to be asked for
again.

The other two refusals, the pair whose sender marked the label critical, stood
in that paragraph until the decision at the end of this section. What they rest
on is not a property of these two implementations but RFC 9052, Section 3.1.

### Where it leaves the suite

Eighteen cases in `vectors/cose-x509-messages.json` across three families, and
both sides green: 593 (C#) / 557 (TypeScript) normative, 362 agreements, zero
failures, zero divergences, 58 survey observations each and 22 on the agreement
rows — as this section was written, and before the decision at the end of §25
and the one below moved ten of those rows from `survey` to `normative`. The
counts at the end of the next subsection are the ones that hold. The two RFC
9360 header parameters that had no vector anywhere now have six, and `x5bag`
and `x5u` are no longer labels this suite is silent about.

### Required, not recorded: the two `crit` rows (decided 2026-11-02)

`a-bag-the-sender-made-critical` and `a-uri-the-sender-made-critical` are
`normative` since the day this section was written. Not one byte of either
message moved and no verdict changed; what changed is where their premise comes
from.

RFC 9052, Section 3.1 makes three structural demands of a `crit`, and these two
messages meet all three: the array holds at least one value, the `crit` is in
the protected bucket, and so is every label it lists. `cose-crit.json` has a
normative row for each of those three ways to get it wrong, so what is refused
here is not a malformed `crit`. What is left of Section 3.1 is its demand — a
label listed in `crit` must be *processed* — and neither implementation
processes label 32 or label 35. For a verifier that does not, refusing is what
the section prescribes and not what it prefers. That is the difference from the
two rows above: a rule rather than a property.

What puts these two on that side of the rule is still a published decision, and
the rows say so. COSE.TS writes it down beside the two parameters it does read;
Styx writes nothing and has no reader. An implementation that grew one would
understand the label and would be right to accept — which makes these rows ones
to read again on that day, out loud rather than in silence.

What the class buys, with both falsifications measured under both classes:

| the falsification | as `survey` | as `normative` |
|---|---|---|
| `x5bag` and `x5u` counted among the labels the call understands — COSE.TS `sign1.ts`, `verifyWithCertificateChain` | 0 failures, 2 divergences, `npm test` exit **0** | 2 TypeScript failures and 2 on the agreement rows, 2 divergences, exit **1** |
| the same change in both implementations at once — Styx `COSESign1.cs` as well | 0 failures, **0 divergences**, the summary identical to the green run, exit **0** | 2 C# and 2 TypeScript failures, the agreement rows **passing**, exit **1** |

The second line is why the decision was taken, and it is §25's lesson in this
family rather than in that one. Both implementations verified a message whose
`crit` demands a label neither of them processes; they agreed with each other
about it; the divergence pass had nothing to report, because there was no
divergence; and the summary `npm test` printed was the green one, number for
number — 601 and 565 normative, 370 agreements, zero failures, zero
divergences. The only trace anywhere was four emphasised cells in one table of
`results/report.md`. As `normative` the same run is red.

`cose-crit.json` would not have caught it either, though it looks like it
should. Its seven normative rows include `crit-unknown-label` with label 32767,
which nobody can ever understand, so a verifier that stopped honouring `crit`
fails there. What these two rows add is the accident that leaves that one
green: a *registered* label both implementations have a name for, counted as a
label they understand.

Green on both sides after the change: 603 (C#) / 567 (TypeScript) / 36 (the
third reader) normative, 372 agreements, zero failures, zero divergences, zero
messages verified against what the third reader refuses, 48 survey observations
each and 12 on the agreement rows. Sixteen of the eighteen cases in the file
are normative now, and the two that are not are the two RFC 9360 Section 2 does
not speak to.

## 27. The gap §25 left, and a third reader that is not allowed to close all of it (added 2026-11-02)

§25 ends with what its own rows cannot do. The eight DER rows are `survey`:
both verdicts recorded every run, nothing required of either implementation,
because what a reader must do with an encoding that is not DER was the
maintainer's call and not this suite's. That catches the two of them
disagreeing — the divergence pass does, whatever class a row carries — and it
does not catch them going lenient together. Two readers that agree with each
other agree whatever they do.

`tools/DerArbiter` asks the same question of a third one.

### Which third

Not a third encoder: `tools/X509Cases` already holds that place, it writes the
bytes that are not DER, and the README says why a corpus minted by a party
under test is blind in exactly the direction that party is blind. This is a
third **reader**, and it answers one question about the certificates of
`vectors/cose-x509-messages.json` — is each of them a single DER encoding of
something — with `System.Formats.Asn1`, Microsoft's ASN.1 reader. It is neither
of the two under test, it belongs to neither project, and the project that uses
it references nothing at all: no Styx, no Bouncy Castle, no COSE.TS.

`AsnEncodingRules.DER` refuses an indefinite length and a length not written in
the fewest octets that hold it. That a record must be one TLV with nothing
after it is asked in the tool's own loop — the same question COSE.TS's
`DerReader.expectEnd` asks, with different code answering it. Nothing else is
checked: not the signature, not the validity dates, not the chain, not whether
the structure is an X.509 certificate at all. A reader that judged those would
be a third implementation of this suite rather than a third opinion about an
encoding.

The CBOR walk that finds the certificates in a message is the tool's own and
deliberately minimal. It is held to it: every case states how many certificates
it carries, and the count is one of the two things judged.

### What it answered

| the certificate's encoding | COSE.TS | Styx | System.Formats.Asn1 |
|---|---|---|---|
| as `tools/CertificateCorpus` minted it | reads | reads | DER |
| the outer length as `83 00 01 4E` | refuses | refuses | *"The encoded length is not valid under the requested encoding rules, the value may be valid under the BER encoding."* |
| the outer length indefinite, `30 80` … `00 00` | refuses | refuses | the same sentence |
| one byte appended after the certificate | refuses | refuses | *"1 octets follow the structure"* |
| the `signatureAlgorithm` length as `81 0A` | refuses | refuses | the length sentence again |

Three for three on all four, and the eleven other messages in the file carry
certificates it calls DER, with the counts the cases claim — 2, 3, 4 and, for
`a-uri-instead-of-a-chain`, none. So §25's premise stops being this
repository's own claim: that those four encodings are not DER is now measured
every run by a reader with no stake in the answer, and measured
**normatively** — 36 checks, two per case — because a tampering that quietly
became valid DER would leave eight rows asking nothing at all.

### The gap, reproduced and then caught

Both implementations were made lenient at the same time: COSE.TS with the
leading-zero check removed from `src/asn1.ts`, Styx with the comparison of
`GetEncoded()` against the bytes that arrived removed from
`COSECertificateChain.cs` — which is Styx as it shipped before `f1057ea8`.

    csharp       normative: 593 pass, 0 fail; survey: 58
    typescript   normative: 557 pass, 0 fail; survey: 58
    csharp↔typescript normative: 362 pass, 0 fail; survey: 22
    arbiter      normative: 36 pass, 0 fail; survey: 0
    cross-implementation divergences: 6
    messages verified against what a third reader refuses: 8

Zero normative failures, as §25 said: a survey row that flips fails nothing.
Six of the seven rows diverged, because the two leniencies are not symmetric —
and one did not:

| | C# | TS | divergence | third reader |
|---|---|---|---|---|
| `a-leading-zero-in-the-outer-length` | verifies | verifies | **none** | refuses the certificate |

That row is the gap. Both implementations verified a message whose certificate
is not DER, they agreed with each other about it, and before this section the
whole suite would have said so in one bold table cell and in no number
anywhere. It now accounts for two of the eight counted disagreements, naming
both implementations — and, since the decision at the end of §25, for two
normative failures as well.

### What it does not do, and what became of the lever

It does not fail the run on an implementation's behalf. "The third reader
refuses this certificate, therefore an implementation must refuse this message"
would be a normative row about Styx and COSE.TS inferred from a reader neither
of them chose, and that is not how a row in this file gets its class. The
arbiter's rows require something of the vectors, and nothing of either
implementation. What `npm test` gains from them is a number that goes non-zero
— printed, reported, written to `results/verdicts.json` — where previously
there was nothing to read.

The lever this section named was the other one: making §25's eight rows
`normative`. It was pulled the same day, on the measurement above — the
decision, and what it is worth measured both ways, are at the end of §25. So
the two halves stand side by side now: those eight rows require both
implementations to refuse a certificate that is not DER, and the arbiter
requires of the vectors that such a certificate really is not DER. Neither
makes the other redundant. A tampering that had quietly become valid DER would
leave eight normative rows asking nothing at all, and the arbiter is what
notices; two implementations lenient at once would agree with each other, and
the class is what fails. The counted line keeps its job for whatever stays on
`survey` — §26's two remaining rows today, and any row a later decision does
not promote.

### Falsification

| what was changed | what happened |
|---|---|
| both implementations lenient at once | the run above: zero failures, six divergences, eight disagreements, and `a-leading-zero-in-the-outer-length` verified by both with no divergence at all |
| the arbiter's recursive walk removed, outer header only | `a-long-form-length-inside-the-certificate` reported as DER, and its normative row fails — the one row that needs the recursion, failing without it |
| the arbiter asking `AsnEncodingRules.BER` instead of DER | five of the seven rows reported as DER; the two trailing-byte rows still refused, because "one TLV and nothing after it" is the tool's own loop and not the library's rules |

The second and third are the tool measuring itself: the recursion is not
decoration, and the verdicts come from the DER rules rather than from a reader
that would refuse anything.

### Where it leaves the suite

593 (C#) / 557 (TypeScript) / 36 (the third reader) normative, 362 agreements,
zero failures, zero divergences, zero messages verified against what the third
reader refuses, 58 survey observations each and 22 on the agreement rows — as
this section was written, and before the decision at the end of §25 moved eight
of those rows from `survey` to `normative`. The counts there are the ones that
hold.
