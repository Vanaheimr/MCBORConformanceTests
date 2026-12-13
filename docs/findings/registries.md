# Algorithm and header registries

[Current findings](../../FINDINGS.md) · [Archive index](../../FINDINGS.md#historical-investigations)

## 28. Counted against the registries, and the nineteen rows that count produced (added 2026-11-03)

§15 found its vectors by asking which row of a conversion table no vector
reached. This section asks the same question of COSE, and not the one that
sounds like it: not which features are implemented, but which *registry rows*
both implementations implement and no vector names. The answer was ten
algorithms, three header parameters, and one asymmetry nobody had written down.

### How it was counted

The IANA registries are the row list, and RFC 9052 Section 13 is why: an
algorithm identifier is whatever that registry says it is, which is what Styx's
own table says in the comment above it. Three files: COSE Algorithms, 86
assigned rows; COSE Header Parameters, 45; COSE Header Algorithm Parameters,
16. Both implementations' tables were extracted from source — the C# registry
literal and the TypeScript `algorithm(...)` calls — and diffed against every
algorithm name and every header label that appears anywhere in the thirteen
files of `vectors/` or in the specification's annex. By script, not by reading.

| | |
|---|---|
| algorithms both implement | 38 — 28 with a vector, **10 without** |
| algorithms only one implements | **6** when this was counted, all of them Styx's: PS256/384/512 [RFC 8230] and RS256/384/512 [RFC 8812] — **none since the same day**, and the last subsections here are why |
| algorithms neither implements | 42, of which the registry recommends 28 |
| header parameters both name | 13 of 45 — 10 with a vector, **3 without** |
| header algorithm parameters both name | 8 of 16 — 6 with a vector, 2 without |

The 42 fall into the families COSE.TS's scope block excludes with a reason:
AES-CCM (8 rows), AES-MAC (4), direct+HKDF (4), ECDH-SS (5), and then
RSAES-OAEP, HSS-LMS, the SHAKEs and SHA-512/256. So that block is complete for
RFC 9053 — with the one exception the asymmetry below is about.

### The ten, which all have a vector now

| row | registry | the vector |
|---|---|---|
| ESP384 (−51), ESP512 (−52) | Recommended | `cose-sign:sign1-esp384-fully-specified`, `…-esp512-…` |
| ESB384 (−267), ESB512 (−268) | — | `cose-sign:sign1-esb384-brainpool`, `…-esb512-…` |
| A192KW (−4) | Recommended | `cose-encrypt:encrypt-key-wrap-a192kw` |
| ECDH-ES + A192KW (−30) | Recommended | `cose-ecdh:ecdh-key-wrap-a192kw` |
| SHA-384 (−43), SHA-512 (−44) | Recommended | `cose-x509:thumbprint-with-sha-384`, `…-512` |
| EdDSA (−8) | Deprecated | `cose-sign:sign1-eddsa-ed25519`, `…-ed448` |
| SHA-1 (−14) | Filter Only | `cose-x509-messages:thumbprint-labelled-with-sha-1` |

Each of the four signature rows reuses the key of the deprecated algorithm
beside it where there is one, so ESP384 and ESP512 sign with the same key and
the same hash as ES384 and ES512 and still produce a different signature — the
alg label is in the protected bucket the Sig_structure covers. The two
brainpool rows carry fixed scalars of this suite's own, because no published
example covers those curves; both were checked against the curve before being
written down. The two thumbprint rows are the first in this suite to name a
hash for `x5t` other than the default, which is the whole point: §24 pins that
the label must *be* a hash algorithm, with three that are not, and nothing
until now held either side to *reading* it rather than assuming SHA-256.

The deprecated **EdDSA (−8)** is the tenth, and it is a pair rather than a row.
ES256, ES384 and ES512 are three deprecated identifiers for three curves, each
fixing its own hash; −8 is one identifier for *both* EdDSA curves, so a
verifier has nowhere to read the curve from but the key — which is what RFC
9864 deprecates it for, and what COSE.TS says in the comment above the entry.
One case carries it over the Ed25519 key of `sign1-ed25519` and one over the
Ed448 key of `sign1-ed448`, each with that case's key identifier and payload,
so each is its fully-specified neighbour with one label changed and nothing
else. The messages come out 98 and 148 bytes against 98 and 149, because `-8`
is a one-byte head where `-53` needs two. Deprecating an identifier does not
retire the messages that carry it.

**SHA-1 (−14)** was the one row this section first left out, with the argument
that a vector would ask nothing of anybody: both name it and neither computes
it, COSE.TS's entry carrying no hash function and Styx's a null
`HashAlgorithmName`. The argument was wrong, and the row that proves it is in
§24. What a message with a SHA-1 thumbprint asks is not whether the label names
a hash algorithm — SHA-1 does, RFC 9054 Section 3.1 registers it for this very
field — but what a verifier does with a hash algorithm it does not have. Both
refuse, both give the same false reason for refusing, and an implementation in
one of the situations RFC 9054 keeps SHA-1 registered for would be within the
specification verifying it. The whole of it is at the end of §24.

### What the new rows needed from the runners

The thumbprint cases needed a `thumbprintAlgorithm` field, because the hash was
the runner's default on both sides and no vector could name another; both
libraries' APIs already took one. The Partial IV cases needed the encrypt0 path
to compose both header buckets itself, which both libraries offer
(`encryptWithHeaders`, and the `COSEHeaders` overload of `Encrypt`), and one new
expectation in the driver: a case may now say that the message it describes has
to be *refused* by whoever opens it rather than opened, with the two cross-open
rows inverted and the byte agreements unchanged. Everything else in this
section is vector data.

### Label 6, which both can name and neither reads

RFC 9052 Section 3.1 defines a Partial IV as the part of the IV that changes
per message, the rest coming from a Context IV that travels with the key — and
says the two MUST NOT "both be present in the same security layer". Neither
implementation reads label 6, and neither can be handed a Base IV either: that
is a COSE *key* parameter, and neither reads it.

Two cases, differing by one header entry:

| row | class | expected | what both do |
|---|---|---|---|
| `encrypt0-partial-iv-beside-the-iv` | normative, `survey` until 2026-11-03 | reject | refuse, for the combination — and **open it**, by its IV, until both libraries grew the check |
| `encrypt0-partial-iv-the-sender-made-critical` | normative | reject | refuse, for a `crit` that names a label the protected bucket does not hold |

Both implementations build both messages byte for byte identically, and the
first one is `D08343A10101A2054C02D1F7E6F26C43D4868D87CE064261A75824…` — an
unprotected bucket holding label 5 and label 6 at once.

The second row is green, and was read when it was written as resting on the
sentence §26's two `crit` rows rest on: a label listed in `crit` must be
processed, and neither of these processes label 6. It does not rest on that
sentence at all — it rests on §3.1's other `crit` rule, which the second
subsection below is about. The first row recorded a message RFC 9052 forbids
and both implementations accepted. It was `survey` for a textual reason rather
than a lenient one: that sentence binds whoever *builds* the message, and no
sentence was found in RFC 9052 binding a recipient to police it. Where the
document wanted both sides bound it said both halves — Section 9, on a label
used twice as a key in one map, forbids generating such a message and forbids
parsing and processing one. Section 3.1 forbids only the first. So requiring
the refusal was a decision about published behaviour rather than a reading of
the specification, which is §25's question again and was the maintainer's to
answer. It was answered the same day, and the subsection below is what the
answer cost.

Two things this family does not have. RFC 9052 Appendix C.4.2 publishes a
Partial IV example and this suite cannot use it: it encrypts with
AES-CCM-16-64-128, one of the 42 algorithms neither implementation offers. Its
Partial IV value is the one both cases carry. And the third row label 6 would
want — a Partial IV and no IV at all — is absent because an encryptor needs a
real IV to encrypt with, so that message has to come from a third encoder the
way §24 to §26's do; what its refusal would measure is the absence of a Context
IV rather than a rule.

### Required, not recorded: the Partial IV row (decided 2026-11-03)

The subsection above argued itself into `survey` and left the promotion to the
maintainer, who took it. It is the first row in this suite whose promotion
neither library could already satisfy, so what it cost is worth the space.

**The flip alone turns the suite red.** 616 pass and **one fail** on the C#
side, 580 and one on the TypeScript side, exit 1, and the two failing rows name
a verdict rather than a byte: *typescript opening the message produced by
csharp: verified*, and the mirror of it. Zero divergences throughout, because
both sides were lenient in the same way — §25's lesson in one line, and the
reason a two-way comparison cannot be the judge of this.

**Then both libraries grew the check**: COSE.TS `1c93510`, Styx `9ef6e2dd`. One
function each, `verifyInitializationVectors` and
`COSEHeaders.VerifyInitializationVectors`, consulted by the decryption half
that `COSE_Encrypt0` and `COSE_Encrypt` share, and consulted *after* the `crit`
check, which the next subsection is about. Both answer with the same sentence,
word for word:

> The "IV" and "Partial IV" header parameters must not both be present within
> the same security layer!

Encrypting was not touched, and the half of §3.1 that binds a sender holds by
construction rather than by a check: neither library's ordinary encrypt call
can be asked for a Partial IV at all. Only the overload that takes both header
buckets from its caller can build such a message — which is how this suite
builds it, and therefore the half no row here can require. A vector family that
needs both libraries to produce its bytes cannot also demand that they refuse
to. That is not a gap in this increment but a limit of the shape, and it is
written down rather than left to be found.

### The sentence the critical row is refused for, which is not the one claimed

The critical row was described — by me, hours earlier the same day — as a
message that *meets* both of §3.1's `crit` rules and is therefore refused for
the demand itself. It does not, and both implementations had been saying so all
along:

> The "crit" header parameter lists 'Partial IV', which is not present within
> the protected header bucket!

§3.1 states a second rule about `crit`, and that is the one firing: *if the
"crit" value list includes a label for which the header parameter is not in the
protected-header-parameters bucket, this is a fatal error in processing the
message*. The Partial IV of that message sits in the unprotected bucket beside
the IV, so the `crit` naming it is malformed and the demand is never reached.
The row stays green, stays normative and still holds both sides to a refusal —
of a different sentence than its description claimed. Both descriptions say
what is measured now.

What caught it was a library test written to assert the sentence instead of the
verdict, which is §24's lesson one layer further in: there the suite caught a
false sentence in two libraries, here a library test caught a false claim in
the suite. Both libraries now carry a test that builds the message with the
Partial IV in each bucket and asserts both sentences — unprotected, the fatal
error; protected, the demand neither of them can meet.

That is also where the `crit` rule now lives, because this pair of rows has
stopped isolating it. Either check alone refuses the critical message, so a
library that dropped its `crit` handling altogether would keep that row green.
§26's two `crit` rows carry the rule instead, with x5bag and x5u, and they are
well formed: the label in the protected bucket, and a `crit` beside it naming
that label. Nothing is left unmeasured — it is measured somewhere else, which
is worth knowing before reading this row as evidence about `crit`.

One more sentence of §3.1 belongs here, because it binds the sender rather than
the recipient: integer labels in the range 0 to 7 SHOULD be omitted from
`crit`, and label 6 is one of them. The critical row is therefore a message the
specification advises against building and prescribes a fatal error for, which
is exactly the kind of message a conformance suite has to build itself.

### Falsification of the promotion

| what was changed | what happened |
|---|---|
| the new check disabled in COSE.TS alone | `encrypt0-partial-iv-beside-the-iv`: **one failure**, the row where TypeScript opens what C# produced, while C# refusing TypeScript's message keeps its own row green. **Zero divergences** — the divergence pass compares status and bytes, never verdicts, so a one-sided refusal is a failure here and never a divergence |
| the two checks swapped in COSE.TS alone, the IV check before the `crit` check | **nothing**: 617 / 581 / 416 / 38, zero failures, zero divergences — while the two implementations give different reasons for the same message, C# the fatal error and TypeScript the combination |

The second is a falsification that fails to fail, like the A192KW `keySize`
below, and it is here for the same reason: the order of the two reasons is held
by each library's own tests and by nothing at all in `vectors/`.

### The asymmetry the count turned up

§13 measured 32 algorithms against 32, an identical list, on 2026-08-19. Today
it is 44 against 38, and the six are RSA: PS256, PS384, PS512 [RFC 8230] and
RS256, RS384, RS512 [RFC 8812], Styx-only. They are not name-only entries —
`IsSupportedForSigning` is true for all six, and `COSERSATests.cs` has seven
tests of its own that sign real `COSE_Sign1` messages with them, verify them,
and detect tampering. COSE.TS knows none of the six, its scope block gives a
reason for every other omission and does not mention RSA, and neither README
does either. Three of the six the registry recommends.

No vector named them and none could: a cross-implementation vector compares
what both sides can do, so this was not a gap a row closes. It was a decision —
COSE.TS grows RSA, or the six are written down as a deliberate asymmetry, or a
`survey` row records that one side signs what the other cannot read — and it
was taken the same day, which the next subsection is about. §13's first row is
dated in place as well, because the interesting part is not the drift but that
a hand audit is a photograph: it was taken before both libraries grew, and
nothing in `npm test` was ever going to notice it ageing.

### Decided: COSE.TS grew RSA (2026-11-03)

The maintainer took the first of those three options, so the count's one
asymmetry is closed rather than written down. COSE.TS `c7a51f2` has
`src/rsa.ts`, key type RSA (3) and the six algorithms; `cose-sign` has six new
rows, `sign1-ps256-rsa` to `sign1-rs512-rsa`, one per registry row and all
`normative`. The count that found the gap now reads **44 against 44,
identical**, and its "only one implements" section is empty.

What had to be written rather than installed is the arithmetic. The `@noble`
family has no RSA at all, and WebCrypto — the other candidate — is
asynchronous end to end, which would put an `await` into every signature of
that API and is why COSE.TS touches neither it nor `node:crypto` anywhere in
`src/`. So EMSA-PSS, EMSA-PKCS1-v1_5 and MGF1 are that package's own, from
RFC 8017, over noble's modular exponentiation. Three decisions inside are
worth recording, because each is a place where a different choice would have
been defensible:

- **Signing goes through the CRT and then verifies its own output.** A CRT
  exponentiation that goes wrong in one of its two halves hands whoever
  receives the signature the factorization of the modulus (Boneh, DeMillo and
  Lipton, 1997). One exponentiation with 65537 turns that into an error.
- **The PSS salt defaults to zeroes**, and a caller may pass one instead. That
  keeps the package free of randomness, as ECDSA (RFC 6979) and ML-DSA (the
  deterministic variant of FIPS 204) already had it, and it is what makes
  these rows comparable byte for byte at all — the first falsification below
  is about exactly that. A fixed PSS salt costs nothing: the salt is recovered
  from the signature and never compared with anything, so no verifier can tell
  [RFC 8017, Section 9.1.2], which is the opposite of a repeated ECDSA nonce.
  Styx had already made the same choice for its deterministic mode, which is
  why no second decision was needed on that side.
- **Neither the exponentiation nor the padding is constant time**, and a
  pure-JavaScript RSA cannot be: `BigInt` offers no constant-time multiply,
  and any square-and-multiply follows the exponent. For a verifier that is no
  concern, since the public exponent is public; for a signer it is the concern
  every JavaScript RSA has. It is said in the module, in the README and in the
  changelog rather than left to be found.

Three implementations check it rather than two. COSE.TS's own tests hand the
same eight key parameters to `node:crypto`, which is OpenSSL — the only use of
`node:crypto` in that repository, and `tests/bundle.test.ts` is what keeps it
out of `src/` — and require that each verifies the other's signatures and that
RSASSA-PKCS1-v1_5, which has no randomness at all, comes out of both as the
same bytes. Styx checks its own RSA that way against the RSA of .NET. Only
then does this suite compare the two, and it finds **all four checks of all
six rows agreeing**, the RFC 9679 thumbprint over key type, modulus and public
exponent included — a code path neither library had ever had anything to
compare against.

### Falsification of the six rows

| what was changed | what happened |
|---|---|
| COSE.TS's default PSS salt filled with `0x01` instead of zeroes | the three PS rows: `signature` and `message` disagree — 6 agreement failures, 6 divergences — while **every cross-verification still passes**, because PSS verification recovers whatever salt it finds. That is the deterministic arrangement earning its place: without it these rows could only ask whether each side accepts the other's bytes |
| one byte of COSE.TS's SHA-256 `DigestInfo` prefix: the last byte of the hash OID, `01` → `02` | `sign1-rs256-rsa` alone fails four ways — the signature and the message disagree, *and* both cross-verifications fail, because the other side is handed a block whose ASN.1 says SHA-384 over a 32-byte digest. RS384 and RS512 stay green, which is what localizes it to one constant |

Both are one-sided changes and both have the shape a real bug has here: the
first is a mode nobody notices until two implementations meet, and the second
a typo in a 19-byte constant that no single implementation can catch, because
it signs and verifies with the same constant.

### What the six rows do not reach, and one asymmetry they uncovered

The multi-prime form of RFC 8230 — labels −9 to −12, `other`, `r_i`, `d_i`,
`t_i` — is read by neither implementation: both keep those parameters as
unknown ones for the round trip and sign with the two primes they do read.
COSE.TS at least cannot do that quietly, because it checks that p·q is the
modulus before it signs. No vector asks, because what this section counts is
registry rows of the algorithm registry and not shapes of keys. (When it was
measured, the second half of the first sentence turned out wrong for both:
neither signed with two primes. See *Decided: the key with three primes*
below.)

The other one is new, and it is an asymmetry rather than a boundary:
**Styx validates an RSA-signed certificate chain and COSE.TS refuses to parse
one.** Styx verifies a certificate with Bouncy Castle's
`Certificate.Verify(publicKey)`, which handles `sha256WithRSAEncryption` like
anything else; COSE.TS reads certificates itself and its OID table has no RSA,
so it answers *"was signed with '1.2.840.113549.1.1.11', which is not a
signature algorithm this implementation knows"*. Nothing changed there in this
increment — the gap predates it, and it is in the other registry, X.509's OIDs
rather than COSE's algorithms, which is why the count above never looked at it.
It was also not measurable when this was written: `tools/CertificateCorpus`
minted EC, EdDSA and ML-DSA certificates and no RSA one, so no row could ask.
Closing it is three things — the `rsaEncryption` and `sha*WithRSAEncryption`
OIDs with the `RSAPublicKey` SPKI beside them, an RSA certificate in the
corpus, and the rows — plus the PSS certificate form, which carries parameters
in the `AlgorithmIdentifier` and is its own small specification. The
subsection below is what happened next.

### Decided: the RSA certificates (2026-11-03)

The asymmetry above is closed the same day it was written down, and it took the
three things that subsection listed plus the one it called its own small
specification. COSE.TS `687c3c4`; `cose-x509` has four new rows and the corpus
eight new certificates. Styx needed nothing at all: Bouncy Castle reads both
forms, which is how the asymmetry arose in the first place.

**Two of the three were small.** The `rsaEncryption` key type, whose bit string
holds a structure of two integers rather than a value — and which says nothing
about what the key is *for*, an RSA key being as usable for PSS as for PKCS #1
v1.5, so no algorithm is attached to it and the certificate's own signature
algorithm is what a verification goes by. And the three
`sha*WithRSAEncryption` identifiers of RFC 4055 Section 5, which are three
lines in the table every other algorithm here is read from.

**The third is RSASSA-PSS, and it is the one identifier in a certificate that
does not say what it is.** "PSS" is the identifier; the digest, the mask
generation function, the length of the salt and the trailer field are written
in the parameters beside it [RFC 4055, Section 3.1], which "MUST be present
when used in the algorithm identifier associated with a signature value" and
whose defaults are SHA-1 throughout. So a parameter set has to be read, and
what is accepted is the shape RFC 8230 Section 2 fixes for the COSE PS*
algorithms: MGF1 over the same hash, a salt as long as that hash, the trailer
field that must be 1. That is arithmetic rather than strictness — COSE.TS takes
the salt length from the hash rather than from the signature, so a certificate
stating any other width is one it could not verify however leniently it read
the parameters.

**And it costs a check nothing else in a certificate needs.** A certificate
states its signature algorithm twice, once within the body it signed and once
beside it, and the existing agreement check compared the object identifiers.
For every other algorithm that is the whole statement, the parameters being
absent or a NULL. For RSASSA-PSS the statement *is* the parameters, so two
parameter sets that differ are two algorithms wearing one identifier — and they
are compared as the bytes they are now. Styx had that check already, through
Bouncy Castle, which the last subsection below is the measurement of.

**One ordering is the way it is because of a test.** A minted parameter set
leaves the trailer field to its default, so the only way to put a wrong one
there without re-encoding the certificate's lengths is to relabel the salt —
which leaves no salt, and a default salt length of 20 would then be refused
first, for something the certificate does not say. The trailer field is
therefore checked before the salt length, which is also the order the two
belong in: RFC 4055 requires that value outright, where the width of the salt
is fixed only by the COSE algorithm the identifier has to map onto.

**The corpus: two hierarchies of four, one per scheme.** The hash varies by
level rather than by hierarchy — each authority signed with the middle one and
the two meters beneath it with the outer two — so that walking one chain
verifies two of the three forms and the two hierarchies cover all six. The
roots sign themselves, which nothing verifies, so no form is left to a
self-signature. 3072 bits at each root and 2048 beneath it, because the width
of an RSA signature is the width of the signer's modulus: whoever checks an
authority's certificate takes 384 octets from the root's key and 256 from the
keys below it, and an implementation assuming one width would pass every other
certificate in this corpus. The keys are generated from a seeded stream rather
than written into the generator, which 1155 octets of parameters apiece makes
the obvious choice — what made this corpus reproducible was never that the keys
are printed in the file but that the primes are searched for deterministically.
Not one byte of the eighteen certificates already there changed, which was
checked rather than assumed, and a second run is byte for byte the first.

**The two rows that cross on purpose.** `rsa-chain-signed-with-sha-512` is a
PKCS #1 v1.5 certificate over a message signed with PSS, and
`rsassa-pss-chain-signed-with-sha-512` is the mirror. A certificate certifies a
key and says nothing about what that key will be asked to do, and an
implementation that read the message's algorithm off the certificate it arrived
with — or the certificate's off the message — would still pass the two plain
rows, where the two happen to agree.

### Falsification of the four rows

| what was changed | what happened |
|---|---|
| `sha512WithRSAEncryption` dropped from COSE.TS's identifier table | `rsa-chain-signed-with-sha-512` alone fails, in four places and one of them easy to miss: TypeScript cannot *mint* that row either, the signer's own certificate being the one it cannot read, so both byte agreements are "not recorded", its own verdict is missing, and the message C# produced is refused with the sentence naming the identifier. **Zero divergences** — a side that produced nothing has nothing to disagree with. The other three rows stay green |
| the RSASSA-PSS SHA-384 parameter set resolved to PS512 in COSE.TS | **the bytes still agree.** A parameter set is read to verify a certificate and not to write one, so both messages are identical to the octet; what fails is every verdict TypeScript gives on a PSS chain — 4 failures, 2 divergences, both PSS rows refused with *"The certificate 'CN=RSA-PSS Meter Manufacturer CA' was not signed by 'CN=RSA-PSS Root CA'!"*, the authority being the certificate that parameter set signed. The two PKCS #1 rows stay green, and C# still accepts what TypeScript produced |

The second is the shape of a bug no byte comparison can find on its own: two
implementations that agree about every octet and disagree about what one of
them means. It is caught here because the chain rows ask for a verdict as well
as for bytes, which §25 is the reason for.

### What the four rows do not reach

`id-RSASSA-PSS` as a *key* type [RFC 4055, Section 3.1] restricts a key to one
scheme where `rsaEncryption` leaves it open. COSE.TS refused it as a key type
it did not know. Nothing in the corpus mints one, and nothing would: the
subject public key info comes from the key rather than from the signature, so
Bouncy Castle writes `rsaEncryption` in both hierarchies. Once `tools/X509Cases`
could mint and sign, that stopped being a reason; the subsection after the next
is what it measured.

A parameter where RFC 4055 allows a NULL or nothing at all is what COSE.TS
refuses, and what nothing here could ask about — and the reason turned out to
be worth more than the row would have been. This subsection first recorded it as
a leniency Bouncy Castle would show, on the strength of its reading that field
for nothing. A probe against Bouncy Castle 2.7.0 says that was never measured
and could not have been. The `tbsCertificate` carries one of the two copies of
the signature algorithm, so patching that one breaks the signature over it, and
Bouncy Castle then answers *"Public key presented not for certificate
signature"* — which is the very sentence it gives for a plainly wrong key, and
is how the probe found out it was measuring nothing. Patching the copy beside
the body is the one change that leaves the signed bytes alone, and it is refused
as *"signature algorithm in TBS cert not same as outer cert"*: Bouncy Castle
compares the parameters of the two copies and not only their object
identifiers. So the agreement check COSE.TS gained for RSASSA-PSS in this
increment is one Styx has had all along, through the library it reads
certificates with.

What a patch cannot produce is a certificate whose odd parameter is consistent
throughout: that one has to be minted, by an encoder that writes a
`tbsCertificate` of its own and signs it, and `tools/X509Cases` is the only
candidate here. It was built the same day; the next subsection is what it
measured.

The multi-prime form of RFC 8230 is where the subsection above left it: read by
neither implementation, and asked by nothing. It is the last subsection of this
section that changes that.

### Decided: the parameter that had to be minted (2026-11-03)

The subsection above named what the row would cost and then did not pay it. It
is paid here. `tools/X509Cases` has a fourth family and RSA of its own — the
modular exponentiation, the EMSA-PKCS1-v1_5 encoding and the DigestInfo of RFC
8017, because the noble packages carry no RSA — and `tools/CertificateCorpus`
publishes one issuing key, in an `issuerKeys` object beside `privateKeys`
rather than in it: a key that signs messages carries the COSE algorithm it
signs with, and an authority's key signs certificates and has none, so
recording it beside the others with one invented would be a claim this corpus
cannot back.

**What was measured**, with `sha256WithRSAEncryption` as `rsaMeter` is signed
and the parameters beside it the only thing that varies:

| the parameters | Styx | COSE.TS | the third reader |
|---|---|---|---|
| a NULL, which is what the corpus writes | verified | verified | DER |
| a zero-length OCTET STRING | **verified** | **refused** | **DER** |
| absent | verified | verified | DER |

So the leniency this document asserted in the morning and withdrew in the
afternoon is there after all — and the withdrawal was still right, because what
was asserted was that Bouncy Castle "does not look at the field at all", and
that is false. It looks: it compares the two copies, which is what the previous
probe established. What it does not do is ask what the agreed value *is*. Those
two sentences are the whole of it, and only the second one is a leniency.
Bouncy Castle reads this certificate, reports its parameters as `04 00`,
verifies the signature, and Styx walks the chain to `rsaRoot` and verifies the
message; COSE.TS refuses at the parse, with the identifier in the sentence.
That is the one cross-implementation divergence in the suite, and
`a-parameter-rfc-4055-does-not-allow` is `survey` for the reason §25 gives:
RFC 4055 §5 says the parameters MUST be NULL, so nothing here is a valid
certificate and refusing it is right, and nothing asks a reader to police a
field it does not interpret, which is what a certificate library does for every
algorithm whose parameters it has no use for. Which of the two a verifier
should be is for the specification to settle rather than for this suite.
(Styx refuses it as well since `82af43fd`: see *Decided: Styx refuses what RFC
4055 does not allow* below.)

**The third reader is what makes this family different from §25's.** A
zero-length OCTET STRING is a correct DER encoding of a correct ASN.1 value;
what forbids it is one layer up. `tools/DerArbiter` says so of all three rows,
so this is the first family here where a refusal is the refusal of a
certificate that is written down properly — §25's four were refusals of writing.

**Why it had to be minted, demonstrated rather than argued.** A certificate
states its signature algorithm twice and the copy within the `tbsCertificate`
is under the signature, so a patcher can reach an inconsistent certificate and
nothing else. Minting the family that way — the parameter beside the body only,
as the probe did — leaves the suite with *nothing to say*: the divergence
disappears, nothing fails, and the two implementations refuse that row for two
different reasons, neither of which is the parameter. Styx answers *"The
certificate 'CN=Meter 1ISA0000000047' was not signed by 'CN=RSA Meter
Manufacturer CA': signature algorithm in TBS cert not same as outer cert"*,
which is about the inconsistency; COSE.TS reaches its parameter check first and
answers about the parameter. One sentence of the two is an accident of the
order the checks run in. And the absent row keeps verifying on both sides even
then, because RFC 4055 §2 makes a NULL and an absent field equivalent and both
libraries treat them so — so the half-patched certificate does not even
separate the two encodings.

**The two pins the family rests on**, both of which stop the generator rather
than quietly anchoring the rows in bytes nobody else produces. Its control is
byte for byte the message both implementations produce for
`cose-x509:chain-signed-with-rsa`, so the 256 octets this generator computes
are the 256 octets two independent implementations compute; and minting the
certificate with the parameter the corpus has gives the corpus certificate
back, octet for octet, so the surgery and the signing are not what the two rows
beside it measure. The issuing key is checked against the authority's
certificate as well: its modulus has to be the 256 octets `rsaManufacturerCA`
carries in its subject public key info.

**`no-parameters-at-all` is `normative`, and on a sentence rather than a
reading.** RFC 4055 §5 puts the rule on the reader in its own words —
"Implementations MUST accept the parameters being absent as well as present" —
and §2 calls the absent form "the correct encoding", the NULL being an artefact
of a defect report. Both accept. It is also the row that gives the one beside
it its meaning: without it a refusal there could be a reader that simply
demands the NULL, where the pair shows where each side draws its line.

### Falsification of the three rows

| what was changed | what happened |
|---|---|
| COSE.TS's parameter check made a no-op | the divergence goes from 1 to 0 and **nothing fails**, because the row that moves is `survey`: both sides verify and the suite records that they do. A survey row cannot fail a run, and its whole output is the pair of verdicts and the divergence line — which is what §25 says of recording and what this falsification shows the shape of |
| COSE.TS made to require the NULL, refusing an absent field | `no-parameters-at-all` fails, in both of the places a verdict is asked for: its own `validate` and the agreement check of the cross pass — 2 failures, 2 divergences. So the normative row of the family is load-bearing on exactly the sentence it cites, and the survey row beside it is untouched |
| the generator minting the parameter into the copy beside the body only | the family measures nothing, as described above: 0 divergences, 0 failures, and §28's reason for not building this row in the first place, reproduced |

### Decided: the key type that says what a key is for (2026-11-03)

The subsection above mints a certificate and signs it, and once that existed
the last recorded gap closed with it. COSE.TS `e3cb696` reads `id-RSASSA-PSS`
as a key type; `cose-x509-messages` has six rows for it. The pin moved to
v0.13.0 first, as released, so that the suite ran green against the published
version before anything new went on top of it.

**What the identifier says.** An `rsaEncryption` key is two integers and no
opinion — the same key serves RSASSA-PSS and PKCS #1 v1.5 — while the same two
integers under `id-RSASSA-PSS` are a key its owner has restricted: that
identifier is written into the subject public key info "when the RSA private
key owner wishes to limit the use of the public key exclusively to RSASSA-PSS",
and its parameters "may be either absent or present when used as subject public
key information" [RFC 4055, Section 3.1], which is the one place in a
certificate where this identifier may stand without them. Where they are
present they name the hash, and a scheme with a hash is exactly one COSE
algorithm — so COSE.TS attaches that algorithm to the key, and `resolveAlgorithm`
holds the message to it exactly as it holds an Ed25519 or an ML-DSA message to
its own. The restriction cost the reading and no new mechanism.

**What was measured**, with `rsaMeter`'s own key and `rsaMeter`'s own
certificate reminted around it:

| what the certificate says the key is for | the message | Styx | COSE.TS |
|---|---|---|---|
| RSASSA-PSS with SHA-256 | PS256 | verified | verified |
| RSASSA-PSS with SHA-256 | **RS256** | **verified** | **refused** |
| RSASSA-PSS with SHA-384 | **PS256** | **verified** | **refused** |
| RSASSA-PSS with SHA-256, salt 20 | PS256 | verified | verified |
| RSASSA-PSS, no hash named | PS256 | verified | verified |
| RSASSA-PSS, no hash named | RS256 | verified | verified |

Two more divergences, both of them Styx accepting what COSE.TS refuses, and
both of them one sentence: *"This COSE_Sign1 message was signed with the
algorithm 'RS256', but the algorithm 'PS256' was expected!"* and the same with
PS256 for PS384. Bouncy Castle reads all three forms — measured in a probe
before any row existed — and hands Styx an `RsaKeyParameters` that is
indistinguishable from an `rsaEncryption` key's, keeping the identifier on the
certificate structure and not on the key. So the restriction never reaches the
verification, and Styx verifies whatever the header asks for.

**The two rows are `survey`, and not for the same reason.** Both are the
situation §25 describes — the two disagree, and a normative row would declare
one of them wrong, which is the maintainer's call — but the sentences behind
them differ in force. The scheme restriction is stated as what the key owner
*wishes*, and nothing in RFC 4055 or RFC 9360 turns that wish into a verifier's
duty. The hash is a MUST: scenario 3 of Section 3.3 says "all parameters in
the signature structure algorithm identifier MUST match the parameters in the
key structure algorithm identifier except the saltLength field", and a PS256
message under a SHA-384 key does not match. So of the two rows the second has
the firmer ground, and the record says so rather than averaging them. (Styx
honours the MUST since `2041ccbc`: see *Decided: Styx honours the hash a key is
restricted to* below.)

**The salt is the one field a key and a signature are read differently for**,
and it has its own row because nothing else in this suite would notice. "The
saltLength field in the signature parameters MUST be greater or equal to that
in the key parameters field" — a key states a floor, where a signature states
the width it used. Every parameter set Bouncy Castle writes asks for exactly
the hash's width, so an implementation reading a key's parameters the way it
reads a signature's would pass every other row here and refuse a certificate
the specification allows. That row is Bouncy Castle's own SHA-256 parameter set
with one octet lowered, from 32 to the 20 that is also Section 3.1's DEFAULT.

**And one row records a leniency both sides share**, which is the shape §25
warns about: an `id-RSASSA-PSS` key with no parameters, carrying a message
signed with PKCS #1 v1.5. Both verify it. Styx for the reason above; COSE.TS
for a different one, which is that the restriction there is to a *scheme* and
not to an algorithm, and the COSE algorithms bundle a scheme with a hash — so
"RSASSA-PSS with whichever hash" is not a name it can attach to a key, and a
key would have to carry a family instead. Recorded in that package's changelog
as a limitation rather than fixed, because the fix is a change to a key model
and the specification asks for it only as a wish. Together with the row above
it, the pair says where the enforcement comes from: from the parameters naming
a hash, and not from the identifier.

**What anchors the family.** The certificate is pinned the way the fourth
family's is: reminting it with the identifier the corpus has gives `rsaMeter`
back, octet for octet, or the generator refuses to write the file. The
signature cannot be pinned that way — an RSASSA-PSS signature is salted, and
Bouncy Castle draws its salt from a random this generator cannot reproduce, so
no row in this suite carries PSS bytes to compare against. What says the PSS
written here is right is that both implementations verify the control, measured
rather than pinned; OpenSSL verified it too, through Node, in a probe. The salt
is fixed, which costs nothing: verification recovers the salt from the
signature, so what a random salt buys is a property of the signer, and a random
one would make this file different on every run.

### Falsification of the six rows

| what was changed | what happened |
|---|---|
| the key type made unknown again in COSE.TS, as it was before `e3cb696` | all three `normative` accept rows fail, each in both of the places a verdict is asked for — 6 failures — and the divergences go from 3 to 7, because every row of the family now has one. So the reading is what the three accept rows hold, and the three `survey` rows record the rest |
| an absent parameter set defaulting to PS256 in COSE.TS | nothing fails and the divergences go from 3 to 4. The new one is `a-restriction-that-names-no-hash-with-the-other-scheme`, which is the row that exists to record the shared leniency — so it is also the row that notices an implementation inventing a hash the certificate does not name. RFC 4055's own default is SHA-1, which no PS* is, and PS256 would be a guess |
| a key's salt length read as a width rather than a floor | `a-key-whose-salt-is-a-floor-and-not-a-width` fails in both places — 2 failures, 4 divergences — and every other row stays green, which is the whole reason that row is there. This is the mistake the row was written against, and it was a real one: the first draft of the reader required equality for keys as well |

### Decided: the key with three primes (2026-11-03)

The last gap this section recorded. RFC 8230 Section 4 "also provides support
for the so-called 'multi-prime' RSA keys, in which the modulus may have more
than two prime factors": the eight parameters as before, and the primes after
the second as an array at label −9, each a map of r_i, d_i and t_i at −10,
−11 and −12. COSE.TS `20a1a64` reads the form; `cose-sign` has one row for it.

**What was measured first, before either side changed.** The sentence above
that said both implementations "sign with the two primes they do read" was a
prediction, and it was wrong for both:

| a key with three primes | Styx | COSE.TS before `20a1a64` |
|---|---|---|
| parsed, and the array kept for the round trip | yes, 1245 bytes back as they came | yes, as a parameter it did not know |
| signed with | **refused**: *"Multi-prime RSA keys are not supported by this implementation!"* | **refused**: *"The prime factors of this RSA private key do not multiply to its modulus!"* |
| its public half | n and e, the array dropped | n and e **and the array** |
| its RFC 9679 thumbprint | `0DE18439…` | `0DE18439…` |

Styx's position is a decision, documented in its source and held by a test of
its own; COSE.TS's was an accident with two defects in it. The refusal blamed
the key for a form the package did not read. And the public half kept the
array, which is a factor of the modulus handed out under a name promising the
opposite — RFC 8230 says of a public key that "all other fields defined in the
following table below MUST be absent", and −9 is in that table. Nothing COSE.TS
constructed could reach that; a key it parsed could.

**What COSE.TS does now.** RSASP1 runs the steps RFC 8017 Section 5.1.2 adds for
the form — one more exponentiation per further prime, then the two-prime join
repeated with R the product of the primes already joined — and a two-prime key
runs exactly the code it ran before. The fault check that verifies every
signature before it is returned covers the new steps as well. The public half
drops the array with the rest. An array that names no prime is refused, because
for a two-prime key the field "MUST be absent", and so is a prime missing one
of its three fields. The key is OpenSSL's (`genrsa -primes 3 2048`, three
primes of 683, 683 and 682 bits), because nothing else in reach generates one,
and COSE.TS's tests hold the arithmetic to OpenSSL's: RS256, RS384 and RS512
byte for byte, PS256 both ways, and the CRT result equal to m^d mod n.

**What the row measured**, `sign1-rs256-rsa-three-primes`:

| check | Styx | COSE.TS |
|---|---|---|
| the RFC 9679 thumbprint | `0DE1843997C89C29…` | the same |
| the signature and the message | refused, in the sentence above | signed |
| verifying the other's message | **verified COSE.TS's** | — (Styx produced none) |

So Styx verifies what it will not sign, which is what one would expect and
still worth having measured: verifying takes the modulus and the public
exponent and nothing else, and a key with three primes has one of each.

**Why the row is `survey`.** RFC 8230 offers the form and requires it of
nobody, so a side that declines it is not wrong, and the refusal is a reasoned
one. The row records the asymmetry rather than judging it. The cost is that its
thumbprint agreement is a survey observation too: the class is per case, and the
one claim on this row that *is* a requirement — RFC 9679 takes kty, n and e,
so the further primes must not reach the identity — cannot fail a run from
here. What catches a regression there is the divergence pass, as the second
falsification below shows. RS256 rather than PS256 because RSASSA-PKCS1-v1_5 has
no randomness at all, so if both ever sign with this key the bytes are directly
comparable.

**Styx: measured, not changed.** Its refusal is a decision with a test behind
it, and reversing it is the maintainer's call. What it would take was measured
rather than guessed: Bouncy Castle has no multi-prime key class, but it signs
with `new RsaKeyParameters(true, n, d)` — the first form of RSASP1, no CRT — and
that signature verifies under n and e. And the mistake that refusal guards
against is caught there too: the two-prime CRT class handed this key's eight
parameters throws *"RSA engine faulty decryption/signing detected"*, the blinded
engine's own check of its output. So neither library would have sent the wrong
signature quietly. (Reversed the same day: see *Decided: Styx signs with the
three primes as well* below.)

**And the instrument needed one change.** The divergence pass compared only the
checks both sides recorded, so a side that stopped before the first of them left
nothing to compare, and the case read as agreement on its thumbprint: the first
run of this row reported three divergences, not four. It now counts a case
exactly one side could not run — a `runner` error on one side and none on the
other — as a divergence about the whole case. Before the change, this row was
the only such case in the suite, so nothing else moved. It is also the blind
spot behind *"5 failures, no divergence, because a side that produced nothing
has nothing to disagree with"* in the falsification table below; that row was
`normative` and failed regardless, and a `survey` row would not have.

### Falsification of the one row

| what was changed | what happened |
|---|---|
| COSE.TS reading the form no longer: the further primes ignored in RSASP1 | nothing fails and the divergences go from 4 to 3 — both sides now stop, so the case has no asymmetry left to show, and the agreement row loses its three observations of the signature, the message and the structure. The row is what tells the suite which side reads the form |
| COSE.TS putting the further primes into the thumbprint | nothing fails, and the divergences go from 4 to 5: the new one is the thumbprint of this row, `0DE18439…` against `311E6D77…`. So the identity claim is held — by the divergence pass, not by a failure, which is the cost of `survey` named above |
| the public half keeping the array | nothing in the suite: no row reads a public COSE key's bytes. That claim is held by COSE.TS's own test, which fails on it alone, and by Styx's, which already asserted it |

### Decided: Styx signs with the three primes as well (2026-11-03)

The refusal recorded above was the maintainer's to reverse, and it is reversed:
Styx `244aa8c3` signs with a key of more than two primes. Not by the route
measured above, `RsaKeyParameters(true, n, d)`, which works but gives up two
things the two-prime path has — Bouncy Castle blinds the private operation of a
CRT key only, and checks the result of a CRT key only. Instead by two classes of
Styx's own:

- `RSAMultiPrimePrivateKeyParameters` extends Bouncy Castle's two-prime CRT
  key on purpose. Its blinded engine therefore blinds this key as well, which a
  test asserts rather than assumes: a recording core sees m·r^e, never m, and
  another r every time. And an engine that knows two primes computes modulo p
  and q alone, and its check refuses to release that result — the measurement
  above, *"RSA engine faulty decryption/signing detected"*, is a test now.
- `RSAMultiPrimeCore` is the `IRsa` that computes with all of the primes: the
  second form of RSASP1 of RFC 8017 Section 5.1.2, inside the same blinded
  engine and the same PKCS #1 v1.5 and PSS encodings, with its own result
  checked against e and n before it is released.

`COSEKey` reads the array when parsing, with the refusals COSE.TS has (no
array, no prime, an entry that is no map, a field missing) and a leading zero
besides, and checks each d_i and t_i against d and the primes before it. Styx's
tests hold its bytes to the first form of RSASP1, m^d mod n, which needs no
prime at all, and let the RSA of .NET verify them under n and e. COSE.TS's tests
hold its bytes to OpenSSL's. So what agrees on this row now are two
implementations that each agree with a third computation already.

What the row measures now:

| check | Styx | COSE.TS |
|---|---|---|
| the RFC 9679 thumbprint | `0DE1843997C89C29…` | the same |
| the structure that was signed, the signature, the message | signed: `0831BDB33843FF41…`, 256 bytes | the same bytes |
| verifying the other's message | verified | verified |

4/4 on the agreement row, both cross-verifications, and the divergences go from
four to three: the one this row was built to show has nothing left to show.

**The row stays `survey`.** RFC 8230 still offers the form to whoever wants it,
and a third implementation that declines it would not be wrong — promoting the
row would make it wrong in this suite. Both implementations read the form now,
and a `normative` row would hold them to it; whether that is worth more than
the specification's own latitude is the maintainer's call, so it is offered
here and not made. (Made the next day: see *Decided: the row is normative*
below.)

**Falsified.** In Styx, seven changes, each failing only what it should:

| what was changed in Styx | Styx tests failing |
|---|---|
| R in step v not grown by the prime before | 3 — the signatures against the first form, the `COSE_Sign1`, and the blinded computation |
| no check of the result in `RSAMultiPrimeCore` | 1 — the faulty result that must be withheld |
| the signer ignoring `RSAMultiPrimeCore` | 3 — Bouncy Castle's own engine refuses every signature |
| `COSEKey.From` dropping the array | 1 — the round trip |
| t_i not checked | 1 — the further primes that do not belong to the key |
| the array not read when parsing | 1 — the malformed arrays |
| the public half keeping the array | 2 — the one in the two-prime tests and the new one |

In the suite, the third of them — Styx signing through Bouncy Castle's own
engine — fails nothing and moves the divergences from three back to four. The
runner error the C# side records is Bouncy Castle's sentence, *"RSA engine
faulty decryption/signing detected"*, and the cross-verification of COSE.TS's
message still succeeds. So a regression to two primes is seen, and is seen as
the safe failure it would be.

### Decided: the row is normative (2026-11-04)

The maintainer took the promotion offered above. `sign1-rs256-rsa-three-primes`
is `normative`: both implementations must sign with the key, to the same bytes,
and each must verify the other's message. RFC 8230 has not changed its mind —
the form is still offered and required of nobody — so this is a requirement of
this suite and not of the specification, and the row's description says so: a
third implementation that declines the form would fail here without being wrong
about RFC 8230. What the promotion buys is the half the divergence pass cannot
see. A survey row that one side stops reading shows up as a divergence and
fails nothing; now it fails the run.

It moved six checks across, and nothing else moved:

| | before | now |
|---|---|---|
| csharp | 636 normative, 60 survey | 637, 59 — verifying TypeScript's message |
| typescript | 600, 60 | 601, 59 — verifying C#'s message |
| csharp↔typescript | 453, 21 | 457, 17 — toBeSigned, signature, message, thumbprint |
| divergences | 3 | 3 |

**Falsified.** The C# runner made to ignore the further primes, so that Styx is
handed a two-prime key whose p and q do not multiply to n: the run exits 1 with
four normative failures, all on this row — the three byte agreements and
TypeScript's cross-verification, C# having produced no message to verify — and
four divergences. The thumbprint stays agreed, as it must: it reads n and e, and
those were never in question. Before the promotion the same change failed
nothing.

### The two party fields no row set (2026-11-04)

The count above left two header algorithm parameters without a row: `PartyU
other` (−23) and `PartyV nonce` (−25). `ecdh-direct-salt-and-parties` sets the
other four. `ecdh-direct-the-other-party-fields` sets these two and nothing
else. It uses the same keys and the same salt, so the secret is the same and
only the context differs. The nonce is a byte string where the older row's is an
integer, the other form RFC 9053 Section 5.2 allows. Neither party has an
identity, so four of the six fields enter `COSE_KDF_Context` as nil, never
omitted, and are absent from the headers.

A row that only compared the two implementations would have measured less than
it seems, and §12 says why: the context is derived and not transmitted, so a
field both sides build wrongly still opens. So both party rows now carry
expected values from `tools/EcdhCases`: the secret, the context, the derived key
and the message. The generator computes them from the noble primitives through
its own hand-written CBOR, which must first reproduce `p256-hkdf-256-01`. The
older row had held the two sides only to each other since it existed. Its new
expected values are the bytes both implementations had already recorded for it,
recomputed by a third party.

| | before | now |
|---|---|---|
| csharp | 637 normative | 646 — four computed values on each party row, and opening TypeScript's message on the new one |
| typescript | 601 | 610 — the same |
| csharp↔typescript | 457 | 464 — the seven agreements of the new row |
| divergences | 3 | 3 |

**Falsified**, twice:

| what was changed | what happened |
|---|---|
| both implementations writing nil for a byte-string nonce in the context, `ecdh.ts` and `COSEKeyAgreement.cs` together | the new row fails six times: the context, the key and the message computed by the generator, on each side. No agreement fails, no divergence appears, and each side still opens the other's message. With the computed values removed from the row, the same recordings fail nothing at all. That is the mistake §12 describes, and only a third party sees it |
| COSE.TS alone dropping `other` from its context | 18 failures, all on the two party rows, and 8 more divergences. Every agreement on those rows fails and both cross-openings fail. The computed values fail on the TypeScript side only, so they also say which side is wrong, which an agreement cannot |

### Decided: Styx honours the hash a key is restricted to (2026-11-04)

Of the two divergences that an `id-RSASSA-PSS` key raised, the maintainer had
Styx take up the one with a MUST behind it. `a-key-restricted-to-another-hash`
is a key restricted to RSASSA-PSS with SHA-384, carrying a PS256 message.
Scenario 3 of RFC 4055 Section 3.3 forbids that: "all parameters in the
signature structure algorithm identifier MUST match the parameters in the key
structure algorithm identifier except the saltLength field". Styx used to
verify it, because Bouncy Castle hands over an `RsaKeyParameters` that cannot
be told apart from an `rsaEncryption` key's and keeps the identifier on the
certificate. Since Styx `2041ccbc` the certificate is asked directly:
`COSECertificateChain.PermitsAlgorithm` reads the end-entity certificate's
subject public key info, and `VerifyWithCertificateChain` calls it after the
chain has validated and before the signature is checked.

For an RSASSA-PSS message under such a key with parameters, those parameters
have to be what a COSE PS* is [RFC 8230, Section 2]: its hash, MGF1 over the
same hash, trailer field 1, and a salt floor the hash reaches. These are the
same rules COSE.TS applies when it reads the key, reached by another route.
COSE.TS turns the parameters into the one algorithm the key carries. Styx
compares them with the message's algorithm when it verifies.

What it deliberately leaves alone is the scheme. An RSASSA-PKCS1-v1_5 message
under an `id-RSASSA-PSS` key still verifies in Styx, and
`a-key-restricted-to-the-other-rsa-scheme` is still a divergence. RFC 4055
states that restriction as what the owner wishes, and no MUST stands behind
it, so it remains open and was not part of this decision. Styx's tests pin the
leniency, so a change to it will be a decision and not an accident. (Decided
on 2026-11-05: see *Decided: both honour the scheme* and *Decided: the scheme
rows are normative* below.)

| row | Styx before | Styx now | COSE.TS |
|---|---|---|---|
| `a-key-restricted-to-another-hash` | verified | refused, *"restricts its key to RSASSA-PSS with SHA-384, and this message is signed with 'PS256', which hashes with SHA-256"* | refused |
| `a-key-restricted-to-the-other-rsa-scheme` | verified | verified | refused |
| the four rows that must verify | verified | verified | verified |

The divergences go from three to two, and nothing else moves: 646 / 610 / 464
/ 56, zero failures.

**The row stays `survey`.** Both sides refuse now, and a `normative` row would
hold them to it. Unlike the multi-prime row, a third implementation that
verified this message would be breaking a MUST rather than declining an
option, so the case for promoting it is stronger. Promoting it is still the
maintainer's call, so it is offered here and not made. (Made the same day: see
*Decided: the hash row is normative* below.)

**Falsified.** In Styx, seven changes, each failing only what it should:

| what was changed in Styx | Styx tests failing |
|---|---|
| the restriction never asked | 8: the four hash mismatches, the salt floor, MGF1 over another hash, another trailer field, and the defaults |
| the hash not compared | 5: the four hash mismatches and the defaults, which name SHA-1 |
| the salt read as a width | 1: the floor |
| the salt not compared | 1: the floor |
| the MGF1 hash not compared | 1 |
| the trailer field not compared | 1 |
| absent parameters read as their defaults | 1: the key without parameters, which takes any PS* |

In the suite, the first of them fails nothing and moves the divergences from
two back to three. That is the limit of a `survey` row. The divergence pass
sees the regression and the run stays green, which is what the promotion
offered above would change.

### Decided: the hash row is normative (2026-11-04)

The maintainer took that promotion as well. `a-key-restricted-to-another-hash`
is `normative`, and an implementation that verifies a PS256 message under a key
restricted to SHA-384 now fails the run. Unlike the multi-prime row, this is
not a requirement of this suite alone: RFC 4055 Section 3.3 states it as a MUST,
so a third implementation that fails the row is wrong about RFC 4055 and has not
merely declined an option. The description, written in `tools/X509Cases` and
regenerated, says so. Every message in the file is byte for byte what it was.

It moved three checks across, and nothing else moved:

| | before | now |
|---|---|---|
| csharp | 646 normative, 59 survey | 647, 58: its verdict on the row |
| typescript | 610, 59 | 611, 58: the same |
| csharp↔typescript | 464, 17 | 465, 16: the agreement of the two verdicts |
| divergences | 2 | 2 |

**Falsified** with the same change as above, Styx never asking
`PermitsAlgorithm`. Before the promotion it failed nothing. Now the run exits 1
with two normative failures, both on this row: C#'s verdict, and the agreement
of the two verdicts. The divergences go to three. The scheme row beside it is
untouched and still `survey`, as nothing was decided about it.

### Decided: Styx refuses what RFC 4055 does not allow (2026-11-04)

The maintainer had Styx take up the first divergence of the RSA certificates
as well. `a-parameter-rfc-4055-does-not-allow` is a certificate with a
zero-length OCTET STRING beside `sha256WithRSAEncryption`, consistent in both
copies and under a valid signature. Styx verified it, because Bouncy Castle
compares the two copies and accepts whatever parameters both share. Since Styx
`82af43fd`, `COSECertificateChain.TryParse` refuses it, next to the DER check
and at the same point. It checks every certificate of the `COSE_X509` and both
copies of the signature algorithm, for md5, sha1, sha224, sha256, sha384 and
sha512WithRSAEncryption. A NULL and nothing at all are read as before, and
every other signature algorithm is untouched. That is the line COSE.TS draws
with `expectNoParameters`.

| row | Styx before | Styx now | COSE.TS |
|---|---|---|---|
| `a-parameter-rfc-4055-does-not-allow` | verified | refused, *"says it was signed with '1.2.840.113549.1.1.11' and carries parameters beside it, where RFC 4055 Section 5 allows a NULL or nothing at all"* | refused |
| `the-parameter-rfc-4055-asks-for`, a NULL | verified | verified | verified |
| `no-parameters-at-all` | verified | verified | verified |

The divergences go from two to one, and nothing else moves: 647 / 611 / 465 /
56, zero failures.

**The row stays `survey`.** This time the reason is weaker than for the hash
row. RFC 4055 §5 makes the certificate invalid, but nothing in it or in RFC
9360 is addressed to a verifier of COSE messages. A third implementation that
verified the message would be lenient about a field it does not interpret, and
would not be breaking a rule addressed to it. Both sides refuse now, so a
`normative` row would hold them to it. Promoting it is the maintainer's call,
offered here and not made. (Made the same day: see *Decided: the NULL row is
normative* below.)

**Falsified.** In Styx, four changes, each failing only what it should:

| what was changed in Styx | Styx tests failing |
|---|---|
| the parameters never asked | 7: three odd parameter sets, three more PKCS #1 v1.5 hashes, and an issuing certificate at position 1 |
| a NULL refused as well | 19: every test whose certificates Bouncy Castle signs with RSA, since it writes a NULL |
| absent parameters refused | 1 |
| `sha1WithRSAEncryption` left out | 1 |

The Styx tests mint their certificates through a signature factory that signs
as Bouncy Castle does and names the algorithm with whatever parameters a test
asks for. So the odd parameters are consistent in both copies and the signature
verifies, which a test asserts before it expects the refusal. In the suite, the
first change fails nothing and moves the divergences from one back to two, the
limit of a `survey` row once again.

### Decided: the NULL row is normative (2026-11-04)

The maintainer took this promotion too. `a-parameter-rfc-4055-does-not-allow`
is `normative`, and an implementation that verifies a message whose
certificate carries anything other than a NULL, or nothing at all, beside
`sha256WithRSAEncryption` now fails the run. Of the three promotions of the
day it rests on the narrowest ground, and the description says so. RFC 4055 §5
makes the certificate invalid, but nothing in it or in RFC 9360 is addressed to
a verifier of COSE messages. So, as with the multi-prime row, this is a
requirement of this suite. A third implementation that verified the message
would fail here for being lenient about a field it does not interpret, not for
breaking a rule addressed to it. The description was written in
`tools/X509Cases` and the file regenerated. Every message in it is byte for
byte what it was.

It moved three checks across, and nothing else moved:

| | before | now |
|---|---|---|
| csharp | 647 normative, 58 survey | 648, 57: its verdict on the row |
| typescript | 611, 58 | 612, 57: the same |
| csharp↔typescript | 465, 16 | 466, 15: the agreement of the two verdicts |
| divergences | 1 | 1 |

**Falsified** with the same change as above: Styx never asks whether the
certificate has the parameters a PKCS #1 v1.5 signature allows. Before the
promotion that failed nothing. Now the run exits 1 with two normative
failures, both on this row: C#'s verdict and the agreement of the two
verdicts. The divergences go to two.

### The countersignature nobody reads (2026-11-04)

Label 12 was the last of the header parameters both implementations can name
with no row: `Countersignature0 version 2` [RFC 9338], a bare signature over
the body's signature whose algorithm and key "are provided by the same
context" rather than by the message. Neither side reads it. COSE.TS states why
in its scope block, and in Styx `COSEHeaderLabel.CounterSignature0V2` is a
constant nothing else reads. That is §26's shape, but only one of §26's three
questions can be asked of it:

- **"Instead of a chain"** means nothing for a header that is no certificate
  source.
- **`crit: [12]`** cannot be built so that it asks anything. `crit` names
  protected header parameters [RFC 9052, Section 3.1], and this one "is then
  encoded as an unprotected header parameter" [RFC 9338, Section 3.2]. A
  `crit` naming it is refused for listing a label absent from the protected
  bucket, which `cose-crit:crit-label-absent` already asks, before anybody gets
  to whether label 12 is understood.
- **Whether a header nobody reads may cost a sound message its verification**
  is the one that remains, and it has an answer.

`a-countersignature0-beside-the-chain` is §25's control message with a
`Countersignature0 version 2` in its unprotected bucket. The countersignature is
a real one: ESB256 over the Countersign_structure of RFC 9338 Section 3.3, made
with the key of the corpus's `strangerMeter`, a second party under the same
authority. Its context is "CounterSignature0V2", followed by the body's
protected bucket, no external data and the payload, with the body's signature
as the one element of `other_fields`. `tools/X509Cases` verifies it against
that structure, rebuilt from the bytes of the finished message, before it
writes anything. An implementation that took the algorithm and the key from its
context, as RFC 9338 says, would therefore verify the message too, and the row
holds whoever implements what. It is `normative` on the RFC 9052 §3 sentence
that the bag and URI rows of §26 stand on.

| | before | now |
|---|---|---|
| csharp | 648 normative | 649: its verdict |
| typescript | 612 | 613: the same |
| csharp↔typescript | 466 | 467: the agreement of the two verdicts |
| the third reader | 56 | 58: its count of the certificates, two, and that they are DER |
| divergences | 1 | 1 |

Both verify and name `CN=Meter 1ISA0000000042`.

**Falsified**, twice:

| what was changed | what happened |
|---|---|
| Styx refusing any message that carries label 12 unprotected, in `VerifyWithCertificateChain` | the run exits 1 with two normative failures, both on this row: C#'s verdict and the agreement of the two verdicts. The divergences go to two |
| the generator countersigning a signature other than the body's | the generator refuses to write the file: *"a-countersignature0-beside-the-chain carries a countersignature that does not verify"*. So the row cannot quietly come to carry a countersignature that a reader of label 12 would be right to refuse |

### The counter signature RFC 9052 says must be understood (2026-11-04)

Label 7 is the `counter signature` of RFC 8152. Its value is a COSE_Signature,
or an array of them, in the unprotected bucket, signed over the Sig_structure
with the context "CounterSignature": the body's protected bucket, its own, the
external data and the payload. The body's signature is not among them, which is
why RFC 9338 replaced it with label 11. Both implementations say so, in nearly
the same words, beside their label-11 code: it covered the payload but not the
signature. Both carry the name, and both read label 11 and nothing at label 7.

`a-counter-signature-of-rfc-8152-beside-the-chain` is the label-12 row's
question for this label: §25's control message with an RFC 8152 countersignature
unprotected. Its protected bucket names ESB256, it is made with the same
`strangerMeter` key, and `tools/X509Cases` verifies it against the Sig_structure
rebuilt from the finished message before it writes anything. Both implementations
verify it and name the meter. It is `normative` on the same sentence of RFC 9052
§3. There is no `crit` row, for the reason given for label 12, and besides, RFC
9052 §3.1 says that labels 0 to 7 "SHOULD be omitted" from `crit`.

| | before | now |
|---|---|---|
| csharp | 649 normative | 650: its verdict |
| typescript | 613 | 614: the same |
| csharp↔typescript | 467 | 468: the agreement of the two verdicts |
| the third reader | 58 | 60: its count of the certificates, two, and that they are DER |
| divergences | 1 | 1 |

**Falsified**, twice:

| what was changed | what happened |
|---|---|
| COSE.TS refusing any message that carries label 7 unprotected, in `verifyWithCertificateChain` | the run exits 1 with two normative failures, both on this row: TypeScript's verdict and the agreement of the two verdicts. The divergences go to two. This is the other implementation from the label-12 falsification, so each side has been shown to be caught |
| the generator countersigning a payload other than the message's | the generator refuses to write the file: *"a-counter-signature-of-rfc-8152-beside-the-chain carries a countersignature that does not verify"* |

**What the row does not settle.** RFC 9052 §3.1 says more than this row can
ask: "the header parameter "counter signature" (label 7) defined by [RFC8152]
must be understood by new implementations, to remain compatible with senders
that adhere to that document and assume all implementations will understand
it." Neither implementation understands it. Neither can verify or even hand
out an RFC 8152 countersignature, and neither counts label 7 as understood. A
verdict on the body cannot show this, because a countersignature does not
change whether the body verifies. The "must" is lowercase rather than a
BCP 14 MUST, and the label it protects is the one RFC 9338 deprecated for
attesting to less than it appears to. Whether Styx and COSE.TS should read
it anyway, as the compatibility sentence asks, or record that they do not, is
the maintainer's call. It is recorded here and not decided. (Decided for Styx
the same day: see *Decided: Styx reads label 7* below.)

### Decided: Styx reads label 7 (2026-11-04)

The maintainer had Styx meet the compatibility sentence. Since Styx `fb3314be`:

- `COSESign1.RFC8152Countersignatures` reads label 7. Its value is a
  COSE_Signature or an array of them, the two shapes label 11 has, and one
  reader now serves both getters.
- `VerifyRFC8152Countersignature` verifies one over the Sig_structure of
  RFC 8152 Section 4.4, which `ToBeRFC8152Countersigned` builds. The checks
  on the countersignature itself, its `crit` and the algorithm it states or
  the caller expects, are shared with version 2 rather than copied.
- Nothing writes one. `AddCountersignature` writes version 2, as before.
- The doc comments say what a valid one does not attest: its signer signed
  this payload under this protected bucket, and that is all.

The tests are held to the COSE working group's own examples,
`countersign/signed1-01` and `signed1-02` of cose-wg/Examples:

- One EdDSA countersignature written bare, and an EdDSA and an ES256 one in an
  array.
- The working group publishes what each countersigner signed. Styx's
  Sig_structure is compared with it byte for byte, and the EdDSA
  countersignature is deterministic besides.
- Label 7 is not read as label 11, and neither structure verifies the other's
  countersignature.
- Replacing the body signature leaves an RFC 8152 countersignature valid. That
  is the flaw itself, stated as a test.
- Changing the payload or the protected bucket breaks the countersignature.
- A label 7 that holds no countersignature is refused.

**Falsified.** In Styx, six changes, each failing only what it should:

| what was changed in Styx | Styx tests failing |
|---|---|
| the context string of version 2 | 3: the published examples, and the test with the body signature replaced |
| label 11 read for label 7 | 6 |
| label 7 read for label 11 | 7: the version 2 tests |
| the body's protected bucket left out of the structure | 3 |
| the payload left out | 3 |
| verifying over the version 2 structure | 3 |

**In the suite nothing moves**, and that is honest rather than missing: 650 /
614 / 468 / 60, one divergence. The label-7 row asks what a verdict on the body
can ask, and a countersignature, read or not, does not change that verdict. The
row's description, written in `tools/X509Cases` and regenerated, now says Styx
reads it. Every message in the file is byte for byte what it was.

What the suite does not see is the new asymmetry. Styx reads label 7 and
COSE.TS does not, and no row records either side's verdict on a
countersignature. One could: the row's countersignature is the generator's own,
made with the corpus's `strangerMeter` key, so a check per implementation of
whether it verifies would hold Styx to a computation that is not its own, and
would record COSE.TS's "not read" beside it as a `survey` divergence. Whether
that is wanted, and whether COSE.TS should read label 7 as well, is the
maintainer's call. It is offered here and not done. (The first was done the
same day: see the next subsection.)

### Decided: the countersignature is asked of each side (2026-11-04)

The maintainer wanted the asymmetry seen. The label-7 row now asks two
questions, each with its own class:

- **The verdict on the body**, `normative`, as before. It does not move.
- **The verdict on the countersignature**, `survey`. The row's new field
  `countersignature` names the label, 7, and whose key the countersignature
  must verify under: the corpus certificate `strangerMeter`. Each
  implementation answers in a check of that name. The class is `survey`
  because the "must" of RFC 9052 §3.1 is lowercase and the label deprecated.

Each side answers as follows:

- The C# runner takes the key out of the corpus certificate and asks Styx's
  `RFC8152Countersignatures` and `VerifyRFC8152Countersignature`.
- The TypeScript runner records an error, *"COSE.TS reads no countersignature
  at label 7"*. COSE.TS has no reader to ask, and an error is how a side that
  cannot answer says so, rather than with a verdict it never reached. The day
  COSE.TS reads label 7, that function is where the reading goes.

The countersignature is the generator's own, made with noble and checked by it
before the file is written. So Styx is held to a computation that is not its
own, and to the same structure the working group's examples hold it to in its
unit tests. Before anything is written, the generator also checks that the
certificate `strangerMeter` carries the key it countersigns with: the row
names a certificate, and a certificate with another key would make it ask
nothing.

| | before | now |
|---|---|---|
| csharp | 650 normative, 57 survey | 650, 58: its verdict on the countersignature, *verified* |
| typescript | 614, 57 | 614, 58: *error: COSE.TS reads no countersignature at label 7* |
| csharp↔typescript | 468, 15 | 468, 16: the two verdicts disagree |
| the third reader | 60 | 60 |
| divergences | 1 | 2: the new one is this check |

**One gap had to be closed for the check to be worth having.** The divergence
pass compared what each side recorded by status, bytes, text and JSON, but not
by verdict. A verification that carries no text, as a countersignature's does,
read the same verified or refused. So had COSE.TS one day read label 7 and
refused it wrongly, the divergence would have *disappeared*: both records
would have said `ok`. The pass now compares `verified` too, but not the reason a
refusal gives, which is each implementation's own wording. Measured on the
whole suite, that change moves nothing else: 2 divergences before and after.

**Falsified**, six times. Each runner change was measured on a fresh run of
that runner, judged against the other side's clean results:

| what was changed | what happened |
|---|---|
| the C# runner verifying under the key of `meter` instead of the named one | Styx refuses, *"The signature is invalid!"*. The C# survey row turns false. Both sides now refuse, so the agreement row reads true: two refusals agree, which is why the per-side rows are there |
| Styx's RFC 8152 context string replaced by version 2's | the same: Styx refuses its own label-7 reading |
| COSE.TS made to read label 7 and refuse it | the TypeScript row stays false and the agreement row false. The divergence stays at 2 |
| the same, with `verified` taken out of the divergence pass again | the divergences drop to **1**: the gap above, measured |
| COSE.TS made to read label 7 and verify it | both rows true, the agreement true, the divergences down to 1. This is what the check will show the day COSE.TS catches up |
| the generator looking for the countersigner's key in `meter`'s certificate instead | the generator refuses to write the file: *"the certificate strangerMeter does not carry the key this generator countersigns with"* |

Still the maintainer's call: whether COSE.TS reads label 7, and whether the
second question becomes `normative`. Promoting it as things stand would fail
every run on the TypeScript side. (The first was decided the same day: see the
next subsection.)

### Decided: COSE.TS reads label 7 (2026-11-04)

The maintainer had COSE.TS meet the compatibility sentence as well. Since
COSE.TS `a42bffa`, it mirrors Styx `fb3314be` feature for feature:

- `CoseSign1.rfc8152Countersignatures` reads label 7, through the reader that
  `countersignatures` now shares.
- `verifyRfc8152Countersignature` verifies one over the Sig_structure that the
  static `toBeRfc8152Countersigned` builds, with the context
  `RFC8152_COUNTERSIGNATURE_CONTEXT`. The `crit` and algorithm checks are the
  ones version 2 runs.
- Nothing writes one.

Its six new tests are held to the same two examples of cose-wg/Examples as
Styx's, the Sig_structure byte for byte. They were falsified the same six ways
Styx's were, and failed the same counts: 3 / 6 / 11 / 3 / 3 / 3. The 11 are
the version 2 tests when label 7 is read for label 11. `npm run verify`: 677
passed.

The TypeScript runner now asks COSE.TS rather than recording that it cannot:

| | before | now |
|---|---|---|
| csharp | 650 normative, 58 survey | unchanged, still *verified* |
| typescript | 614, 58: *error: COSE.TS reads no countersignature at label 7* | 614, 58: *verified* |
| csharp↔typescript | 468, 16: the verdicts disagree | 468, 16: they agree |
| divergences | 2 | **1** |

**Falsified** twice in COSE.TS, each measured on a fresh TypeScript run:

| what was changed in COSE.TS | what happened |
|---|---|
| the RFC 8152 context string replaced by version 2's | TypeScript refuses, *"The signature is not valid for this payload and this key!"*. Its survey row and the agreement row turn false, and the divergences go to 2. Both records say `ok` here, so it is the verdict comparison added the same morning that counts this one. Without it, this divergence would not have been seen |
| label 11 read for label 7 | TypeScript finds no countersignature to verify and records an error. The same rows turn false, and the divergences go to 2 |

The second question can now be promoted without failing a run, since both sides
answer it rightly. Whether it is, given a lowercase "must" and a deprecated
label, is the maintainer's call. It is offered here and not done. (Done the
next day: see the next subsection.)

### Decided: the countersignature question is normative (2026-11-05)

The maintainer promoted the second question of the label-7 row. The `class`
inside its `countersignature` field is `normative` now, and the verdict on the
body was already. The "must" of RFC 9052 §3.1 is still lowercase and the label
still deprecated, and the row says so. What decided it is what the class buys:

- A `survey` row catches one side falling back only through the divergence
  pass.
- It cannot catch both falling back together, because two refusals agree.

That is §25's argument, and the measurement below is §26's table again.

| | before | now |
|---|---|---|
| csharp | 650 normative, 58 survey | 651, 57 |
| typescript | 614, 58 | 615, 57 |
| csharp↔typescript | 468, 16 | 469, 15 |
| the third reader | 60 | 60 |
| divergences | 1 | 1 |

**Falsified**, each on a fresh run of both sides:

| what was changed | as `survey` | as `normative` |
|---|---|---|
| COSE.TS alone: the RFC 8152 context string replaced by version 2's | 0 failures, 2 divergences, exit 0 (measured the day before) | 2 failures, TypeScript's verdict and the agreement of the two; 2 divergences; `npm test` exit **1** |
| the same change in Styx and COSE.TS at once | 0 failures, **1 divergence**, the summary identical to the green run of the day before, exit **0** | 2 failures, C#'s verdict and TypeScript's, the agreement row **passing**; 1 divergence; exit **1** |

The second line is the reason. Two implementations that stop reading label 7
together refuse together, and before the promotion nothing in the run said so.

### Decided: both honour the scheme (2026-11-05)

The maintainer settled the last open question of this section: both
implementations honour the restriction of an `id-RSASSA-PSS` key to its scheme.
RFC 4055 §3.1 states that restriction as what the key owner "wishes". Neither
it nor RFC 9360 makes it a verifier's duty in so many words. It is honoured all
the same: the owner said what the key is for, and a verifier that accepts
another scheme gains nothing a legitimate signer needs.

- **Styx `70e1eac1`.** `COSECertificateChain.PermitsAlgorithm` refuses any
  message under such a key that is not RSASSA-PSS, with or without
  parameters, before it looks at the hash. Its test
  `The_scheme_itself_is_not_enforced`, which pinned the leniency so that
  changing it would be a decision, is replaced by `The_scheme_is_enforced` and
  `A_key_without_parameters_still_restricts_the_scheme`. 934 passed. Falsified
  three times:
  - the scheme check removed: 4 tests fail;
  - the check only where the key has parameters: 1 fails;
  - every key restricted, `rsaEncryption` too: 6 fail.
- **COSE.TS `2cf2699`.** Its own reason for the leniency was that "RSASSA-PSS
  with whichever hash" is not a COSE algorithm a key could carry. The
  restriction is kept on the certificate instead, as
  `X509Certificate.restrictedToRsassaPss`, and
  `CoseSign1.verifyWithCertificateChain` asks it before it verifies. The
  scheme comes before the hash here too, so both sides now refuse the
  parameterised row for its scheme rather than one of them for its hash. 681
  passed. Falsified four times:
  - the scheme check removed: 1 test fails;
  - the restriction never kept: 2 fail;
  - `rsaEncryption` restricted too: 2 fail;
  - RSASSA-PSS refused instead: 2 fail.

Both say it in nearly the same words: *"... restricts its key to RSASSA-PSS,
and this message is signed with 'RS256', which is not RSASSA-PSS [RFC 4055,
Section 3.1]!"*

| row | Styx before | COSE.TS before | both now |
|---|---|---|---|
| `a-key-restricted-to-the-other-rsa-scheme` | verified | refused, for its hash | refused, for its scheme |
| `a-restriction-that-names-no-hash-with-the-other-scheme` | verified | verified | refused |

**The suite has no divergences**, for the first time since §25. The gates are
unmoved at 651 / 615 / 469 / 60, because both rows are `survey`. Their four
verdicts and two agreements pass now instead of failing.

**Falsified** in the suite, each on a fresh run of both sides, by taking the
scheme check back out:

| what was taken out | what the run shows |
|---|---|
| Styx's | both rows diverge again, C#'s verdicts and both agreements false. Exit 0 |
| COSE.TS's | the row without parameters diverges, TypeScript's verdict and the agreement false. The other row holds, because COSE.TS still refuses it for its hash. Exit 0 |
| both at once | the state of the day before: one divergence, and the row without parameters with both verdicts false and the agreement **true**, because two lenient readers agree. Exit 0 |

Every line exits 0, and the last one shows no new divergence at all. That is
§25's case once more: two implementations lenient at once, which only a
required row catches. Whether the two rows become `normative`, now that both
sides answer them, is the maintainer's call. It would hold both implementations
to a restriction RFC 4055 states as a wish. It is offered here and not done.
(Done the same day: see the next subsection.)

### Decided: the scheme rows are normative (2026-11-05)

The maintainer promoted both rows:

- `a-key-restricted-to-the-other-rsa-scheme`
- `a-restriction-that-names-no-hash-with-the-other-scheme`

RFC 4055 still states the restriction as a wish, and both rows still say so.
What decided it is what decided label 7: only a required row catches two
implementations going lenient at once. The second row was that case, measured
on the day before this decision.

| | before | now |
|---|---|---|
| csharp | 651 normative, 57 survey | 653, 55 |
| typescript | 615, 57 | 617, 55 |
| csharp↔typescript | 469, 15 | 471, 13 |
| the third reader | 60 | 60 |
| divergences | 0 | 0 |

**Falsified** again on fresh runs of both sides, by taking the scheme check back
out. The divergences are the same as in the table above. Only the exit codes
change:

| what was taken out | as `survey` | as `normative` |
|---|---|---|
| Styx's | 2 divergences, exit 0 | 4 failures: C#'s two verdicts and both agreements. Exit **1** |
| COSE.TS's | 1 divergence, exit 0 | 2 failures: TypeScript's verdict on the row without parameters, and its agreement. Exit **1** |
| both at once | 1 divergence, exit 0, and the shared leniency counted as agreement | 4 failures: both sides' verdicts on the row without parameters, C#'s on the other row and that row's agreement. The agreement on the row without parameters **passes**, because two lenient readers agree. Exit **1** |

### An authority's key is restricted too (2026-11-05)

Styx `70e1eac1` and COSE.TS `2cf2699` enforced RFC 4055 §3.1 on one key only:
the one that signed the message. The restriction belongs to the key, though,
and an authority's key signs certificates. Both implementations accepted two
certificates they should not have:

- a certificate signed with sha256WithRSAEncryption by an authority whose key
  is `id-RSASSA-PSS`;
- with the authority's parameters naming SHA-256, a certificate signed with
  RSASSA-PSS over SHA-384.

The maintainer decided to close this in both. Since Styx `7642de3d`
(`IsIssuedBy`) and COSE.TS `d1c7c54` (`verifySignedBy`), an `id-RSASSA-PSS`
issuer key has to be honoured in two ways:

- **The scheme, with or without parameters.** The issuer may have signed with
  RSASSA-PSS and nothing else [RFC 4055 §3.1].
- **Scenario 3 of §3.3, where it names parameters.** The hash, the MGF and the
  MGF's hash must be the key's, and the salt must reach the key's floor.

A trust anchor is held to the same rules, because the last certificate is
checked against it by the same method. The session that made both changes
asked for the rows. This section adds them.

**A seventh family in `tools/X509Cases`.**

- **The authority, issued again.** It is `rsaManufacturerCA`, issued again by
  `rsaRoot` with only its key type changed. That needs the root's key, so
  `tools/CertificateCorpus` now publishes it beside the authority's own in
  `issuerKeys`. The corpus is deterministic: regenerated, every certificate
  and every other key is byte for byte what it was.
- **The meter certificate, issued again.** It is `rsaMeter`, issued again by
  the authority with only its signature changed. The generator's RSA signs over
  SHA-384 as well now, for the one certificate that needs it.
- **The surgery is checked.** A new `reissue` does both, and the generator
  refuses to run unless both certificates, issued again unchanged, come out as
  the corpus's own bytes. PKCS #1 v1.5 is deterministic, so that check says
  three things: the surgery is right, the SHA-384 signature is right, and the
  root's key is the one Bouncy Castle used.
- **The message.** It is signed RS256 with `rsaMeter`'s own key, which is
  `rsaEncryption` throughout, so only the chain is under test.

| row | authority's key | meter certificate signed with | expected |
|---|---|---|---|
| `an-authority-open-to-either-rsa-scheme` | `rsaEncryption` | sha256WithRSA | accept: the corpus's own chain |
| `an-authority-restricted-to-the-other-rsa-scheme` | `id-RSASSA-PSS`, no parameters | sha256WithRSA | **reject** |
| `an-authority-restricted-to-rsassa-pss-signing-with-it` | `id-RSASSA-PSS`, no parameters | PSS over SHA-256 | accept |
| `an-authority-restricted-to-another-hash` | `id-RSASSA-PSS`, SHA-256 | PSS over SHA-384 | **reject** |
| `an-authority-restricted-to-the-hash-it-signs-with` | `id-RSASSA-PSS`, SHA-256 | PSS over SHA-256 | accept |
| `an-authority-restricted-to-sha-384-signing-with-it` | `id-RSASSA-PSS`, SHA-384 | PSS over SHA-384 | accept: proves the SHA-384 signature, so the reject row above is not refused for a broken one |
| `an-authority-whose-salt-is-a-floor` | `id-RSASSA-PSS`, salt floor 20 | PSS over SHA-256, salt 32 | accept |
| `an-anchor-restricted-to-the-other-rsa-scheme` | the anchor: `id-RSASSA-PSS`, no parameters | sha256WithRSA | **reject** |
| `an-anchor-open-to-either-rsa-scheme` | the anchor: `rsaEncryption` | sha256WithRSA | accept |

**The two anchor rows carry their anchor in the row.** The anchor certificate
is not in the corpus, so the row carries it in a new field,
`anchorCertificates`, as DER in hex. Both runners add those to the anchors
they look up by name. The control carries its anchor the same way, and it is
byte for byte the corpus's `rsaManufacturerCA`. So the new path is measured
with a certificate both sides already trust.

All nine rows are `normative`:

- The scheme rows stand on the maintainer's decision of the same day, which
  honours §3.1's wish.
- The hash row stands on a MUST.
- The accept rows stand on what both must not refuse.

| | before | now |
|---|---|---|
| csharp | 653 normative | 662 |
| typescript | 617 | 626 |
| csharp↔typescript | 471 | 480 |
| the third reader | 60 | 78: two per row, the count of certificates and that they are DER |
| divergences | 0 | 0 |

**Falsified**, every time on fresh runs of both sides:

| what was changed | what happened |
|---|---|
| the old pins, Styx `70e1eac1` and COSE.TS `2cf2699` | the three reject rows fail on both sides, 6 failures, exit 1. Every accept row passes, the SHA-384 control included. **0 divergences**: both were lenient the same way, which only the per-side verdicts show |
| Styx's `IssuerKeyPermits` call removed from `IsIssuedBy` | 6 failures, C#'s verdict and the agreement on each reject row; 3 divergences; exit 1 |
| COSE.TS's `if (issuer.restrictedToRsassaPss)` made `if (false)` in `x509.ts` | the same 6 on the TypeScript side; 3 divergences; exit 1 |
| both at once | 6 failures, both sides' verdicts, the agreements **passing**; 0 divergences; exit 1 |

The copy of the corpus in COSE.TS (`tests/certificate-corpus.json`, which
`tools/CertificateCorpus` writes as well) was left as it was. COSE.TS's tests
read no `issuerKeys`, so the copy lacks only the root's key and nothing they
use. The next regeneration made from within COSE.TS will bring the two copies
level.

### Falsification

| what was changed | what happened |
|---|---|
| ESP384 resolved to SHA-256 — COSE.TS `algorithm.ts` | `sign1-esp384-fully-specified`: the signature and the message disagree and both cross-verifications fail — 4 failures, 2 divergences |
| the `x5t` thumbprint computed with SHA-256 whatever the label says — COSE.TS `x5chain.ts`, `CoseCertificateHash.from` | both new thumbprint rows: thumbprint and message disagree, TypeScript refuses its own message and C# refuses TypeScript's — 8 failures, 6 divergences |
| a 24-byte key-encryption key labelled A128KW — COSE.TS `recipient.ts`, `keyWrapAlgorithmFor` — and the ECDH-ES + A192KW entry sized for 16 bytes | both A192KW rows: the message, the first recipient structure and the `COSE_KDF_Context` disagree, and neither side opens the other's — 7 failures, 4 divergences |
| the `crit` entry taken out of the critical Partial IV row | that *is* the row beside it, which both implementations opened when this was written and both refuse since 2026-11-03 — so the change no longer separates the two rows, which is a finding of its own above |
| EdDSA (−8) given a fixed Ed25519 curve — COSE.TS `algorithm.ts` | `sign1-eddsa-ed448` alone: the TypeScript side produces no message at all, so its three agreements fail and both cross-verifications with it — 5 failures, no divergence, because a side that produced nothing has nothing to disagree with. `sign1-eddsa-ed25519` stays green, which is the whole reason the row is a pair |

One falsification caught nothing, and it belongs here for that reason. Changing
A192KW's `keySize` in the algorithm table from 24 to 16 changes nothing
whatsoever: the key-wrap algorithm is read off the key-encryption key's length
by `keyWrapAlgorithmFor`, and the field is consulted for content encryption
only. That was the first attempt at the third row above, and it looked exactly
like a suite passing over a broken library. A falsification that does not fail
has falsified nothing — including itself.

### Where it leaves the suite

Forty-five cases: four signatures, the EdDSA pair, two key wraps, two
thumbprints, two Partial IV, the SHA-1 thumbprint of §24, the six RSA rows that
the count produced, the four certificate rows that the asymmetry it turned up
produced, the three parameter rows that had to be minted, the six key-type rows
that minting made possible, the key with three primes, the two party fields no
row set, the two countersignatures (one that nobody reads, and one that both
have read since 2026-11-04), and the nine rows about an authority's key.
662 (C#) / 626 (TypeScript) / 78 (the third reader) normative, 480 agreements,
zero failures, zero messages verified
against what the third reader refuses, 55 survey observations each and 13 on
the agreement rows.

And no cross-implementation divergence, for the first time since §25. Five
have been closed. The
first was a key form RFC 8230 offers and one side declined, until Styx
`244aa8c3` read it too. The second was the hash such a key is restricted to, a
MUST of Section 3.3, until Styx `2041ccbc` honoured it too. The third was a
parameter RFC 4055 does not allow, until Styx `82af43fd` refused it too. The
fourth was the countersignature of label 7, which Styx verified and COSE.TS did
not read, until COSE.TS `a42bffa` read it too. The fifth was the restriction of
a key to RSASSA-PSS as a scheme, which RFC 4055 states as a wish, until Styx
`70e1eac1` and COSE.TS `2cf2699` both honoured it. Honouring it also closed the
one leniency the two shared.
Divergences are the first thing a reader of the report meets, and they are the point. A divergence is what this suite is for, and `survey` is
how one is written down while which side is right remains the specification's
question and not this suite's.

The promotion of 2026-11-03 moved five rows across: the two cross-open
verdicts, one per opening implementation, and the three byte agreements of the
case. The promotions of 2026-11-04 moved twelve: the four agreements and the
two cross-verifications of the key with three primes, the two verdicts and
their agreement on the hash a key is restricted to, and the same three on the
parameter RFC 4055 does not allow. The promotion of 2026-11-05 moved three: the
two verdicts on the label-7 countersignature and their agreement. A second
promotion that day moved six: the two verdicts and their agreement on each of
the two rows that ask about the scheme.

Of the 44 algorithms both implement, all 44 now have a vector. Of the 13 header
parameters both name, all 13 do since 2026-11-04. The last two were
`Countersignature0 version 2` of label 12 and the deprecated counter signature
of label 7, both §26's shape: a registered label both can name and neither
reads. The second comes with a sentence of RFC 9052 that neither side met
then. Both meet it since 2026-11-04, and the row has required it of them since
2026-11-05, as recorded above.
Of
the 8 header algorithm parameters both name, all 8 do since 2026-11-04: `PartyU
other` (−23) and `PartyV nonce` (−25) were the two the one party row left out,
and the row beside it sets them.
