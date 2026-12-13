# COSE signing, authentication and encryption

[Current findings](../../FINDINGS.md) · [Archive index](../../FINDINGS.md#historical-investigations)

## 6. COSE cross-signing (added 2026-08-18)

Signing is what turns a metrological value into something a third party can
check, and it is also the sharpest possible conformance test of the encoders:
the encoding of a reading is a pure function of its value, scale, unit, prefix
and uncertainty, so two implementations that disagree about **one byte** of one
reading produce signatures that fail at the other. Nothing about that failure
is visible in either implementation's own test suite.

Styx has carried a full COSE implementation (`Styx/Illias/COSE`) since before
this project; MetrologicalCBOR.TS deliberately has none and never will — a data
format that also carried a crypto stack would be unusable as the leaf of
somebody else's schema. There was therefore nothing to cross-sign against. This
project adds the missing half as [`libs/COSE.TS`](../../libs/COSE.TS/README.md), a separate
TypeScript package with its own dependency (`@noble/curves`), leaving the mCBOR
library's dependency tree empty exactly as Styx keeps `Illias/COSE` beside
`Illias/CBOR` rather than inside it.

**Result: 23 cases, 110 byte-level agreements, 46 cross-verifications, zero
failures.** Both implementations produce *identical bytes* for the
Sig_structure, the signature, the complete message and the RFC 9679 key
thumbprint, and each verifies everything the other signed — across `ES256`,
`ES384`, `ES512`, `ESP256`, `ESB256` (brainpoolP256r1), `ESB320`
(brainpoolP320r1), `ES256K` (secp256k1), `Ed25519`, `Ed448` and all three
ML-DSA parameter sets, tagged and untagged messages, detached
payloads, external additional authenticated data, the empty-protected-bucket
application-algorithm form, `COSE_Sign` with two signers, and RFC 9338 version 2
countersignatures — the last two both with the signers drawn from one family
and from two (§8). One case signs a tag-44252 reading directly, which is the
claim the whole suite exists to make.

Byte-for-byte comparison is possible at all only because both sides sign
**deterministically** for this suite — RFC 6979 for ECDSA, and see §7 for what
the same word means in the other two families. That is the one place where
the runners depart from "the implementation's default settings" — Styx's
default is a randomized nonce — and it is recorded in the vector file. The
randomized mode is still exercised, by the cross-verification, which accepts
either form.

Three things this surfaced that a single implementation could not have:

- **Low-S normalization is an interoperability trap, not a detail.**
  `@noble/curves` normalizes `s` to its low form by default; COSE does not, and
  RFC 6979 publishes the un-normalized values. With the default left alone, the
  TypeScript side produced signatures that verified everywhere and were
  nevertheless *different bytes* from the C# ones for the same key and message.
  Signing now passes `lowS: false`, and verification passes it too, so a meter
  that signs without normalizing is not refused.
- **The RFC 9052 examples are themselves deterministic.** Signing Appendix
  C.2.1's payload with its published key reproduces the published signature
  byte for byte, which is a considerably stronger check on the Sig_structure
  than verifying it, and the suite now takes it.
- **brainpoolP320r1 had to be defined by hand**, because the TypeScript curve
  library ships the other three brainpool curves and not that one. It is now
  written out in `libs/COSE.TS/src/ecdsa.ts` from RFC 5639 §3.4, and the cross-signing
  case is what proves the transcription: a curve with one wrong hex digit in
  `p`, `a`, `b`, `n`, `Gx` or `Gy` works perfectly, signs and verifies against
  itself, and produces different bytes from everybody else. Byte agreement with
  Bouncy Castle's own brainpoolP320r1 settles all six constants at once, and
  incidentally confirms that both sides derive the RFC 6979 nonce with SHA-384
  there — the digest RFC 9864 pairs with a 320-bit curve, which looks like a
  mistake and is not. There is now **no asymmetry left**: every EC2 curve in
  the COSE registry is computable on both sides.

The COSE vectors live in [`vectors/cose-sign.json`](../../vectors/cose-sign.json)
rather than in the specification's annex, because COSE is how a metrological
value is signed and not what one is. The new package is additionally pinned
against RFC 9052 C.2.1/C.1.1/C.1.2, RFC 9338 A.2.1, RFC 6979 A.2.5 and the
specification's own 713-byte worked signed record — whose station signature,
both meter signatures and operator countersignature it verifies, and three of
whose four signatures it reproduces byte for byte.

## 7. EdDSA and post-quantum signatures (added 2026-08-19)

Both implementations now sign with **EdDSA** (Ed25519 = −19, Ed448 = −53,
RFC 9864) and with **ML-DSA** (−48/−49/−50, RFC 9964 over FIPS 204), and every
one of them cross-signs byte for byte.

The change that made both possible is one change. ECDSA signs a *digest* of the
Sig_structure, chosen by the algorithm; EdDSA and ML-DSA are **pure** and sign
the Sig_structure itself. Both implementations assumed the ECDSA shape
throughout — TypeScript threw on a null hash, Styx threw "does not define a
separate message digest" — so both gained an algorithm *family* and a signing
path that hands the structure over whole. Getting that backwards is the failure
with no symptom: a signature over the digest verifies perfectly against an
implementation making the same mistake, and against nothing else.

Two new key types came with them, and one of the two is a genuine trap:

- **OKP** for EdDSA, where the public key is the whole of `x` and there is no
  `y`. Styx's COSEKey was explicitly EC2-only ("Only COSE keys of key type EC2
  are supported"); it now reads all three.
- **AKP** for ML-DSA [RFC 9964] — and there the labels shift underfoot. On an
  EC2 or OKP key, `−1` is the curve and `−2` the x coordinate; on an AKP key
  they are the public and the private key. A parser that switches on the label
  alone reads a 1312-byte ML-DSA public key as a curve identifier and reports
  nothing wrong at all. Both implementations therefore establish the key type
  in a pass of its own before reading anything else, and both have a test that
  fails if that ordering is lost.

Two further RFC 9964 particulars are pinned by tests on both sides: `priv` is
the **32-byte seed** rather than the expanded secret key — which keeps a
private ML-DSA-87 key at 32 bytes instead of 4896 — and the thumbprint covers
**`alg`**, unlike every other key type, because an ML-DSA public key does not
say which parameter set produced it and two strengths must not be able to share
an identity.

**On determinism**, the two families sit at opposite ends. EdDSA is
deterministic by construction: RFC 8032 derives the nonce from the key and the
message and offers no alternative, so the published vectors are not merely
verifiable but *recomputable* — both implementations reproduce RFC 8032 §7.1
and §7.4 byte for byte, which is a stronger check than any ECDSA vector allows.
ML-DSA is randomized by default and RFC 9964 declines to choose; FIPS 204 also
defines a deterministic variant in which the per-signature randomness is 32
zero bytes. That variant is what both sides use here — `MLDsaSigner(…, true)`
in Bouncy Castle, `extraEntropy: false` in `@noble/post-quantum` — and the open
question of whether those two mean the same thing is now answered empirically:
**they produce identical bytes**.

The Styx COSE signing API was widened rather than overloaded, since nothing
outside this project uses it yet: `ECPrivateKeyParameters` and
`ECPublicKeyParameters` became `AsymmetricKeyParameter` across `COSESign1`,
`COSESign`, `COSEAlgorithm` and `COSEKey`. Not one call site needed changing —
an elliptic curve key *is* an `AsymmetricKeyParameter` — and the certificate
chain check dropped its EC-only gate, because whether a certified key can
verify is the algorithm's question rather than the chain's.

One methodological note, because it cost real time: the RFC 8032 vectors
fetched through a summarising web tool came back **corrupted** — one signature
had 129 hex characters, an odd number, and one public key had a duplicated
octet. Long hex constants must be taken from the raw document and verified
mechanically, which is how the ones in both test suites were finally obtained.

## 8. Mixed-family messages (added 2026-08-19)

EdDSA and ML-DSA arrived in the `COSE_Sign1` shape only, which is the shape
that exercises the least: one signer, one Sig_structure, one signature. The two
shapes that carry a second signer — `COSE_Sign` and the RFC 9338
countersignature — were still tested with ECDSA on both sides, so nothing in
the suite had ever put a classical and a post-quantum signature in the same
message. That is the one arrangement the transition guarantees, and four cases
now cover it.

- **`sign-hybrid-classical-and-postquantum`** — `ES256` and `ML-DSA-65` as the
  two signers of one `COSE_Sign`. A verifier that knows only ECDSA and a
  verifier that already requires ML-DSA are then satisfied by the same bytes,
  which is how a fleet is migrated without a flag day.
- **`sign-two-pure-schemes`** — `Ed25519` and `ML-DSA-44`: two pure schemes side
  by side, and two key types whose label `−1` means different things within one
  message.
- **`countersign-postquantum-over-classical`** — a meter signs its tag-44252
  reading with the brainpoolP256r1 key it was manufactured with, and the
  gateway countersigns with `ML-DSA-87`. The meter cannot be replaced; the
  archive can be protected against an adversary the meter's own signature is
  not. The whole message is 4760 bytes, for a 31-byte reading.
- **`countersign-classical-over-postquantum`** — the reverse, which tests a
  structure rather than a scenario.

All four agree byte for byte across the Sig_structures, both signatures, the
complete message and both thumbprints, and cross-verify in both directions.

Two things are worth recording.

**Neither runner needed a line of change.** Both had already been widened to
choose a key by algorithm family rather than by shape, so a second signer of a
different family was simply a second key. Going further — three or more signers
— was considered and left out: `COSE_Sign` iterates its signature array, and a
third entry would exercise no path in either implementation that the second
does not.

**The last case is the one worth having written.** RFC 9338's version-2
structure ends in `other_fields`, an array holding the body signature, and every
countersignature in this suite until now put 64 or 96 bytes there — comfortably
inside CBOR's one-byte length form, `81 58 40`. An ML-DSA-87 body signature is
4627 bytes and crosses into the two-byte form, `81 59 1213`. Both
implementations emit exactly that, and the two countersignature cases now sit on
either side of that boundary on purpose.

## 9. X.509 certificate chains (added 2026-08-19)

Styx validated certificate chains and COSE.TS carried them without looking:
both READMEs said so, and a `crit` demanding `x5chain` was consequently
refused on the TypeScript side. That asymmetry is now gone. `x5chain` and
`x5t` are read, walked to a trust anchor and bound to the key that signed on
both sides, and fourteen cases check that the two reach the same verdict —
first each on its own message, then each on the message the other produced.

**The library question decided the design.** The obvious TypeScript X.509
libraries verify certificate signatures through WebCrypto, which supports
neither the brainpool curves nor ML-DSA. A meter certificate on
brainpoolP256r1 — the one this whole project turns on — is exactly the
certificate they cannot check, so adopting one would have moved the asymmetry
rather than removed it. The DER is therefore read in
`libs/COSE.TS/src/asn1.ts` and `src/x509.ts`, and verification goes through
the same path as every other signature the package verifies: whatever COSE can
verify, a certificate can be signed with. The precedent is brainpoolP320r1,
written out by hand for the same reason.

**The certificates are minted by neither party.** `tools/CertificateCorpus`
issues them with Bouncy Castle: fifteen certificates, fixed scalars, fixed
serial numbers, fixed validity periods and a seeded random, so re-running the
generator changes nothing and the corpus can be diffed rather than believed. A
DER parser checked against certificates its own package produced would agree
with itself about any misreading whatsoever, which is the one thing a corpus
must not allow.

Three things this surfaced:

- **A named curve is not the same as its parameters.** The first corpus was
  rejected wholesale by the TypeScript parser, and the parser was right: Bouncy
  Castle, handed plain `ECDomainParameters`, writes the curve out
  *explicitly* — p, a, b, G, n and h, some 200 octets — where every real
  certificate carries an object identifier. `ECNamedDomainParameters` is what
  produces the shape RFC 5480 asks for. The failure was in the generator and
  looked exactly like a failure in the parser.
- **The chain changes curve halfway down**, on purpose: the root is on P-256
  and the manufacturer authority beneath it on brainpoolP256r1. An
  implementation taking the curve from the certificate being checked rather
  than from the key doing the checking passes every same-curve test and fails
  this one.
- **A valid chain is not an answer.** One case signs with the meter's key and
  attaches a chain certifying somebody else. The chain validates — the test
  asserts that separately — and the message is still refused, because the key
  it ends in is not the key that signed. An implementation reporting the
  chain's subject as the signer here would name the wrong meter with every
  certificate in order.

What is deliberately not checked, on both sides and identically, so that a pass
means the same thing: revocation, name constraints, certificate policies, and
path length beyond the CA flag. `x5bag` and `x5u` remain unimplemented in
both — a bag is an unordered heap with no path to follow, and a URI is a fetch.

The suite now stands at **429 (C#) / 393 (TypeScript) normative passes, 138
cross-implementation agreements, zero failures**.

## 10. Message authentication (added 2026-08-19)

Both implementations now carry `COSE_Mac0` [RFC 9052 §6.2] with the four HMAC
algorithms of RFC 9053 §3.1, and ten cases check that they authenticate alike.
This is the plainest cross-check in the suite: a MAC is deterministic by
construction, so nothing had to be arranged for the bytes to be comparable —
where an ECDSA comparison needs RFC 6979 and an ML-DSA one needs the
zero-randomness variant of FIPS 204, a tag is simply a function of the key and
the message.

**Why it is here at all, given that the record is signed.** A MAC and a
signature answer different questions, and the difference is not one of strength.
A signature says *the holder of that private key produced this*, to anybody who
cares to check. A tag says *someone holding the shared key produced this*, and
says it only to someone who holds that key too — because verifying one requires
the very key that creates one. Between two parties that is still useful: each
knows the other made it, having not made it themselves. Towards a third party it
is worth nothing, and a party who later denies having sent a reading cannot be
contradicted with a tag.

So the metrological record stays signed: the customer, the operator and the
regulator all have to be able to check it, and none of them may be able to
manufacture one. What a MAC is *for* is the link beneath — two ends that already
share a secret and want cheap tamper detection. The suite prices that out on the
same reading it signs elsewhere: **59 bytes** under an eight-byte tag, against
118 for the smallest signed form and 4675 post-quantum. COSE nests, so the
honest arrangement is both.

**Why HMAC and not AES-CBC-MAC.** RFC 9053 §3.2 registers the latter too, and it
is deliberately absent from both implementations. Raw CBC-MAC is secure only for
messages of a *fixed* length: given the tag `T` of a one-block message `M`, the
two-block message `M ‖ (T ⊕ M)` carries the very same tag — a forgery built
without the key. §3.2.1 says so itself and names what rescues it inside COSE,
*"a specific encoding structure that includes lengths"*. Its safety there is a
property of the `MAC_structure` rather than of the primitive, and HMAC needs no
such argument.

That section also settles a contradiction between the two RFCs, which cost some
reading: RFC 9052 Appendix C.6.1 describes algorithm 15 as *"AES-CMAC"*, while
RFC 9053 §3.2 states outright that AES-CBC-MAC **is not** AES-CMAC [RFC 4493] —
a different construction, which fixes exactly the length problem above. The
identifier is CBC-MAC; the prose of the other RFC is wrong.

**Three things the vectors pin that a single implementation would not have.**

- **Truncation is on the output.** `HMAC 256/64` is the leftmost eight bytes of
  the full HMAC-SHA-256, never a shortened key. An implementation doing it the
  other way verifies its own tags perfectly, which is why this needs two
  parties to catch — and it is what the falsification below actually broke.
- **A short key must be accepted.** RFC 9053 says a key SHOULD be as wide as
  the hash output, and SHOULD is not MUST: RFC 2104 accepts any width, and the
  published vectors of RFC 4231 depend on a four-byte key. A case exists so
  that neither side quietly tightens that into a refusal.
- **A key longer than the block size must be folded.** The 131-byte case
  crosses SHA-256's 64-byte boundary, where the primitive has to hash the key
  down first. It is the one step a hand-written HMAC gets wrong, and it is
  invisible below the boundary.

**No published vector pins both halves.** RFC 9052's only `COSE_Mac0` example,
Appendix C.6.1, uses AES-CBC-MAC. Both implementations therefore pin the
*structure* against it anyway — its 37 bytes are parsed, checked field by field,
re-encoded identically, and the `MAC_structure` built from its inputs asserted —
and the *primitive* against RFC 4231. The gap between the two is exactly what
the cross-implementation agreement closes.

**Falsified before being believed.** Reversing the truncation direction in the
TypeScript implementation alone — keeping the rightmost bytes instead of the
leftmost, a change that leaves it verifying its own messages perfectly — turns
the suite red on precisely the two truncated cases, in both directions, and
nowhere else. The full-width cases are unaffected, which is the correct
behaviour and the check that the harness is measuring what it claims.

Key type **Symmetric** (4) came with it, and label `−1` now means a third thing:
the curve on an EC2 or OKP key, the public key on an algorithm key pair, the
shared secret here. Both implementations already established the key type in a
pass of its own, so nothing had to change for that. `ToPublicCOSEKey()` /
`publicKey()` now throw on a symmetric key rather than returning it unchanged —
RFC 9053 §7.3 says the structure has no public form, and stripping the private
fields would hand a caller the secret under a name promising the opposite.

The suite now stands at **439 (C#) / 403 (TypeScript) normative passes, 178
cross-implementation agreements, zero failures**.

## 11. Recipient structures and encryption (added 2026-08-19)

`COSE_Mac` (tag 97), `COSE_Encrypt0` (tag 16) and `COSE_Encrypt` (tag 96) are
now implemented on both sides, with AES-GCM in all three key widths, AES key
wrap and the `direct` recipient algorithm. Thirteen cases check that the two
implementations produce the same bytes and can open each other's messages.

**What a recipient structure is for.** `COSE_Mac0` and `COSE_Encrypt0` assume
both parties already hold the key. The enveloped forms solve the distribution
problem *inside the message*: one content key protects the body, and one
recipient structure per party delivers that key by a route only that party can
walk. `direct` transports nothing — the recipient's key *is* the content key —
which makes a one-`direct`-recipient `COSE_Mac` a `COSE_Mac0` with ceremony,
and is precisely why the bare forms exist. AES key wrap carries the content key
encrypted under a key-encryption key.

**What it costs, which is the part worth writing down.** Every recipient holds
the same content key afterwards, so with more than one of them the tag stops
distinguishing them at all: any recipient can produce a message the others will
accept as coming from the sender. A `COSE_Mac0` between two parties at least
tells each of them that the other made it, on the grounds that they did not
make it themselves; a `COSE_Mac` to three parties tells nobody that. RFC 9052
§8.2 is blunt — a MAC *"cannot be used to prove the identity of the sender to a
third party"* — and §8.3 says the same of content encryption: *"either no or
very limited data origination"*. Two vector cases carry two recipients each,
and their descriptions say this out loud, because a passing row in the report
must not be read as more than it is.

**Three things about the encrypted structures that catch people out**, all of
them checked separately rather than only through the final bytes:

- **The `Enc_structure` has three elements, not four.** It is
  `[context, protected, external_aad]` — no payload. The payload is what gets
  *encrypted*; the `Enc_structure` is what gets *authenticated* alongside, as
  the AEAD's additional data. The suite compares it as its own check, because a
  message that comes out right by way of a wrong AAD stops coming out right the
  moment anything changes — which is exactly what the falsification below did.
- **The authentication tag is not a field.** AES-GCM's 16 bytes are appended to
  the ciphertext inside the same byte string.
- **The nonce is public and must never repeat.** Both implementations refuse to
  invent one: it is a required argument with no default, because a nonce reused
  under one key breaks GCM outright — two messages under one nonce leak the XOR
  of their plaintexts *and* the authentication subkey — and neither library can
  know which nonces a caller has spent. The vectors supply it, which is also
  what makes these bytes comparable at all.

**The strongest vectors this project has consumed so far.** RFC 9052 Appendix
C.5.4 is a `COSE_Mac` whose second recipient wraps the content key under a
published 256-bit key. Unwrapping it with A256KW, building the `MAC_structure`
with the `"MAC"` context and recomputing the tag reproduces the RFC's published
value byte for byte — one chain covering key wrap, the recipient structure, the
context string and HMAC at once, and both implementations reproduce the
published wrapped key as well. The COSE working group's AES-GCM examples add
whole messages *together with their intermediates* (the `Enc_structure` as hex,
the content key, the nonce), and all of those are checked rather than only the
output.

**Falsified.** Changing `COSE_Encrypt`'s context string from `"Encrypt"` to
`"Encrypt0"` in the TypeScript implementation alone — a mistake that leaves it
perfectly self-consistent — turns the suite red on exactly the three enveloped
encryption cases, nine agreement checks and both cross-open directions, and
nowhere else. The `recipient0` check keeps passing, which is correct: the
recipient structure does not depend on the body's context.

**Deliberately not implemented, identically on both sides**, so that a pass
means the same thing: AES-CBC-MAC (see §10), AES-CCM, ChaCha20/Poly1305, and
ECDH key agreement with the HKDF-based key derivations. The last of those is
filed with its reasons in §12, because it is the one omission here that is a
decision rather than a gap. *(Since 2026-11-01 two of these are built on both
sides, identically: ECDH-ES, whose conditions §12 records as met, and
ChaCha20/Poly1305, built the same day at the maintainer's decision and held to
the COSE working group's two examples by `encrypt0-chacha20poly1305` and
`encrypt-chacha20poly1305-direct`, whole message included.)*

The suite now stands at **454 (C#) / 418 (TypeScript) normative passes, 223
cross-implementation agreements, zero failures**.


## 12. ECDH-ES and the HKDF derivations: filed 2026-08-19, built 2026-11-01

Filed on 2026-08-19 as not built, deliberately, with the conditions that would
change that. Built on 2026-11-01, on both sides at once: ECDH-ES + HKDF-256
and + HKDF-512 (the agreed key *is* the content key), ECDH-ES + A128KW,
+ A192KW and + A256KW (the agreed key wraps it), on every EC2 curve both
implementations compute with and on X25519 and X448 — in COSE.TS (`f561b5f`)
and in Styx's `Illias/COSE` (`d438b6ee`), pinned here since `cc0361a`. Below,
the reasoning of the original entry stands where it still holds, and each of
its conditions is answered separately: the vectors by this repository, the
use case by the maintainer.

### The structure is derived, not transmitted

Every other structure in COSE is rebuilt from what the message carries.
`Sig_structure`, `MAC_structure` and `Enc_structure` are assembled out of the
protected bucket and the payload, so an implementation that builds one wrongly
produces bytes unlike everybody else's and fails loudly, at the layer where the
mistake lives.

`COSE_KDF_Context` [RFC 9053 §5.2] is not like that. It is assembled out of
what each side *believes*: which algorithm the derived key is about to serve,
how many bits it should be, who is PartyU and who is PartyV. None of it
travels. Both sides construct it independently, and the derivation succeeds
when they happen to construct the same thing.

**A mistake is self-consistent.** Sender and recipient run the same code, so a
wrong field is wrong on both sides and the message opens perfectly. Vectors
generated from the same lineage do not catch it, because they carry the same
mistake. The only instrument that finds it is an independent party — which is
why agreement between the two implementations here was never going to be
enough on its own, and is not what the cases rest on.

**A mistake is silent.** A wrong KDF context reports "AEAD tag mismatch": two
layers from the cause, and indistinguishable from a corrupted message, a wrong
key or a flipped bit on the wire. The cases therefore record the context, the
agreed secret and the derived key as values of their own, not only the message
they end in.

### The fields that go wrong

RFC 9052 Appendix C.3.1 — `ECDH-ES+HKDF-256` delivering a key for `A128GCM`,
recipient protected bucket `h'a1013818'` — has an eighteen-byte context, and
every plausible misreading is a different eighteen bytes:

| | encoded `COSE_KDF_Context` |
|---|---|
| correct | `840183f6f6f683f6f6f682188044a1013818` |
| `AlgorithmID` = −25 rather than 1 | `84`**`3818`**`83f6f6f683f6f6f6…` |
| absent `PartyInfo` fields omitted rather than `nil` | `8401`**`8080`**`82188044a1013818` |
| empty protected bucket written as `h'a0'` | `…83f6f6f6821880`**`41a0`** |
| `keyDataLength` counted in bytes | `…83f6f6f682`**`10`**`44a1013818` |

- **`AlgorithmID` names the algorithm the derived key will be used *for*, not
  the recipient algorithm that derived it**: `1` when ECDH-ES + HKDF-256
  agrees an A128GCM key, `-3` when ECDH-ES + A128KW agrees a key-encryption
  key. `-25` belongs only inside the protected bytes further down.
- **`PartyInfo` is a group of three fields that are always present** and may be
  `nil`.
- **`protected` is `empty_or_serialized_map`**, the recipient's protected
  bucket as it travels.
- **`keyDataLength` counts bits.**

The case `ecdh-direct-p256-cose-wg` pins the first row of that table as
`expectedContext` — the working group's example uses the very context C.3.1
prints — and the other two anchored cases pin theirs, including the `-3`-style
AlgorithmID of key wrap (`A256KW`, `0x24`). Both implementations reproduce all
three. What a recorded context establishes, and what it does not: it is
encoded by each library's own encoder from the fields the RFC names, so it
pins the encoder; that each library's *derivation* puts the same fields into
it is pinned by the derived key and the message, both checked against the
published values.

### The key agreement has edges of its own

- **The shared secret is the x-coordinate alone, through I2OSP, left-padded to
  the field size.** An implementation taking it from a big-integer library that
  strips leading zeros is wrong roughly once in 256 messages on P-256 and
  P-384, and roughly every second message on P-521. *Now covered:* two key
  pairs found by searching — `ecdh-direct-p256-zero-leading-secret` and
  `ecdh-key-wrap-p521-zero-leading-secret` — whose secrets begin with `00`, and
  a check that each implementation's secret keeps that byte at full width
  (32 and 66 bytes). Both do.
- **Static-Static derives the same secret every time**, so RFC 9053 §6.3.1
  makes `salt` or a PartyU nonce a MUST for it. *Moot here:* ECDH-SS is
  implemented on neither side. What it would add is that the recipient learns
  who sent the message, and a signature inside the envelope says that to
  everybody. Salt and party information *are* supported for ECDH-ES and
  covered by `ecdh-direct-salt-and-parties` and, since 2026-11-04 for the two
  fields that row leaves out, `ecdh-direct-the-other-party-fields` (§28).
- **Invalid-curve attacks.** The recipient key is static; without validating
  the received ephemeral point, the agreement runs on a curve the attacker
  chose, and whether decryption succeeds is the oracle. RFC 9053 §6.3.1.1
  names a check without making it a MUST, and for OKP has none; RFC 7748 §6.1's
  check of the output for all zeroes is the substitute. *Now covered:* three
  messages both implementations must refuse, each built by
  `tools/EcdhCases` so that it **opens** for an implementation that skipped
  the check — an ephemeral point of order two on a curve sharing P-256's `a`
  but not its `b`, encrypted under the key its secret `x0` derives; and the
  X25519 points u = 0 and u = 1, encrypted under the key the all-zero secret
  derives. The second of those is the one an *input* check for zero lets
  through and the *output* check catches. Both implementations refuse all
  three, and refuse them at the key agreement — "none of the recipients
  yielded a content key" — not at the AEAD tag.
- **HKDF-AES-MAC cannot be combined with ECDH at all.** Not implemented on
  either side, and not needed by anything implemented.

### The two conditions, one at a time

The original entry named two things that would change the decision, and said
the effort was not one of them.

**Vectors that can actually falsify it — answered.** Required were published
third-party vectors, a zero-byte x-coordinate chosen on purpose, and
point-validation cases that must be *rejected* rather than merely disagreed
about. All three are in `vectors/cose-ecdh.json`, and the third-party part
runs twice over: both libraries' own test suites carry all 31
ephemeral-static ECDH examples of the COSE working group, checked at every
intermediate they publish; here three of them are anchored with their
published secret, context, key and message. The generator of the cases depends
on neither implementation — only on the noble primitives, with the CBOR, the
KDF context, the COSE structures and the attack points written out by hand —
and refuses to write anything unless it first reproduces the working group's
`p256-hkdf-256-01` byte for byte. Beyond the published examples the two
implementations meet on X448, brainpool, P-384, secp256k1, salt and party
information and two recipients, and write identical bytes throughout.

### A use case was named

The original entry closed on a sentence no amount of building could answer:
"ECDH earns its keep when a content key must reach a party with whom nothing
was shared in advance — a situation this system does not currently have."
Whether the system has such a party is a decision about the system rather than
about the implementations, and this repository left it to the maintainer.

Achim Friedland took it on 2026-11-01: *"Ende-zu-Ende durch den Local
Controller und andere Use Cases sind wichtig"* — end to end through the Local
Controller, and other use cases besides. The specification records it the same
day in EVQI Transport §7.2, under "Delivering the key by ECDH-ES"
(`libs/specification` at `fd92f60`, pinned here since `300b416`), which names
the parties: CSMS and station, with a Local Controller between them that
relays the message and cannot read it; and beyond that a CSMS forwarding data
to a third party, data addressed to a contract holder, a station's log for its
manufacturer.

No case changed because of it — the decision says what ECDH-ES is for, not
what it does — so the position the original entry ended on is superseded
rather than revised: implemented, tested on both sides identically, and
called for.

The suite now stands at **577 (C#) / 541 (TypeScript) normative passes, 348
cross-implementation agreements, zero failures, zero divergences**; the
fourteen ECDH-ES cases account for 31 of each side's passes and 73 of the
agreements. The fourteenth, `ecdh-direct-x25519-chacha20poly1305`, is the one
no published example covers, so its secret, context, key and message are
checked against values `tools/EcdhCases` computes itself — independent of both
implementations, and labelled *computed* rather than *published* wherever the
suite reports them.

### A recipient named by its certificate (added 2026-11-01)

EVQI Transport §6.8, decided the same day, addresses an ECDH-ES recipient by
the SHA-256 thumbprint of its key-agreement certificate (`x5t`, RFC 9360)
rather than by a `kid`, because a station renewing its key holds the old and
the new one at once. Both libraries gained it together — COSE.TS `3b19e5b`,
Styx `9e0633a7`, pinned since `bc1d899` — and two cases hold them to it.

**The key and the certificate have one owner.** `tools/CertificateCorpus`
mints an operator authority on P-256 and two generations of one station's
key-agreement certificate, shaped as §6.8 has them: `keyUsage: keyAgreement`
and nothing else, critical, 90 days each, overlapping. `tools/EcdhCases` reads
key and DER from the corpus rather than writing its own, so two generators in
two languages never have to agree on a constant. Appended after everything
else, the new certificates leave every earlier byte of the corpus as it was.

`ecdh-direct-p256-x5t` is addressed to the renewed key and names it. Beyond the
agreements and the values the generator computes — thumbprint included — each
side must confirm that the certificate certifies the key the case agrees with,
so that the pairing is a row rather than a comment; open the other's message
given the certificate; and open it **without** one, because naming a
certificate is the opener's choice and a caller who names none must see no
change.

`ecdh-refuses-recipient-naming-another-certificate` is the station still
holding the old key and the old certificate, handed a recipient that names the
renewed one. §6.8 says the recipient "refuses a thumbprint that matches none of
its certificates instead of trying its keys in turn" — stated, not recommended,
so by this project's rule (§23) the case is normative. The first design of it
measured nothing, and it was the suite's own session that saw why: with the
message encrypted for the renewed key, an implementation that ignores `x5t`
tries the old key, derives another content key and fails at the AEAD tag —
refusing as well, for the wrong reason. The message is therefore encrypted for
the **old** key and names the renewed certificate anyway. Anybody can write
that, since nothing authenticates a recipient's unprotected bucket: the
`Enc_structure` covers the body's protected bucket, `COSE_KDF_Context` the
recipient's protected one. Ignoring the thumbprint now opens the message, which
makes opening the one wrong answer, and no error text is judged. Beside it
stands the control: the same message, same key, no certificate, must open —
without it a refusal would prove nothing, since a message that opens for nobody
is refused by everybody. The control is the second correction to the first
design: a "positive half" with the renewed key cannot exist, because the
message is not encrypted for it.

**Falsified, on both sides.** Making `isFor` answer yes to every certificate —
COSE.TS and Styx in turn, each alone — turns exactly one row red: `refuses`, on
the side that was changed. The control, the positive case and everything else
stay green.

`x5t` is a selector, not a protected statement. A matching thumbprint proves
nothing; it says which key to use. Whoever reads it as evidence of anything has
a vulnerability, and the description of both cases says so.

The suite now stands at **587 (C#) / 551 (TypeScript) normative passes, 356
cross-implementation agreements, zero failures, zero divergences**.

### What a recipient's unprotected bucket proves: nothing (added 2026-11-01)

The same principle has now come up three times in this section, so it is
stated once here, with the three cases under it. **Nothing in a recipient's
unprotected bucket is authenticated.** The `Enc_structure` covers the body's
protected bucket, and `COSE_KDF_Context` covers the recipient's *protected*
one. The ephemeral key, `kid`, `x5t` and the party information all travel
uncovered, and anybody who relays the message can rewrite them.

- **`x5t` is a selector.** It says which key to try and proves nothing about
  the certificate it names. `ecdh-refuses-recipient-naming-another-certificate`
  exists because of this: the message names the renewed certificate and is
  encrypted for the old key, which anybody can arrange.
- **Party information in the headers binds nothing.** PartyU and PartyV enter
  the derivation, but a recipient that reads them from the message's own
  headers derives whatever the message says. EVQI Transport first claimed that
  naming the CSMS and the station there would bind a possession challenge to
  the station (`ce3915d`), and withdrew the claim the same day (`7d569fb`).
  Party information binds only what each side supplies from its own context,
  and neither implementation reads it from anywhere but the message.
- **The ephemeral key is whatever the sender says it is.** That is why three
  of this section's refusals are built from ephemeral keys chosen by an
  attacker, and why the point checks matter.

What does authenticate a message lies elsewhere: a signature inside the
envelope, or, for a protocol, a request identifier together with the signature
on the answer.

### The possession challenge: filed, with reasons (added 2026-11-01)

EVQI Transport §6.8 has an X25519 key prove possession by decrypting a
challenge: a `COSE_Encrypt` by `ECDH-ES + HKDF-256` to the requested key, named
by `kid` = SHA-256 of its `SubjectPublicKeyInfo`, carrying a 32-byte nonce.
A case for it was proposed and **not built**, at the maintainer's decision of
2026-11-01, for three reasons:

- **The wire format is already covered.** `ecdh-direct-x25519-chacha20poly1305`
  has the same shape: X25519, ChaCha20/Poly1305, a `kid`, no `x5t`, no party
  information, generator-computed values, cross-opened. A challenge would
  differ in the *value* of the `kid` and the *content* of the payload, and
  COSE treats neither as behaviour. A `kid` is an opaque byte string, and a
  nonce is a payload like any other.
- **The derivation worth pinning is computed by nobody here.** `kid =
  SHA-256(SPKI)` is the kind of rule §12 was written against. It is derived
  rather than transmitted, and if both sides got it wrong in the same way,
  nothing would show, because the `kid` selects nothing. Hashing the bare
  32-byte key instead of the RFC 8410 structure would interoperate with
  exactly one implementation. But neither implementation computes the hash,
  neither exports a parser for an OKP `SubjectPublicKeyInfo`, and the runners
  copy the `kid` from the vector. A row judging it would compare the input
  with itself. Such a row cannot fail, which is worse than having no row,
  because it looks like coverage.
- **The refusals the flow needs are not COSE behaviour.** A wrong, late or
  reused nonce, a `requestId` that does not match, an unsigned answer: all of
  that is the CSMS's protocol logic. It belongs to the tests of work package
  D6 in WWCP, not to a suite of the COSE libraries. The one COSE-level
  refusal, a wrong `kid`, cannot be built so that it opens for whoever
  ignores it. Both implementations try every recipient regardless of `kid`,
  and such a message fails at the AEAD tag whichever way the check goes.

A case here would start to measure something under either of two conditions:
an implementation derives `kid = SHA-256(SPKI)` itself, and the derivation is
then pinned; or a refusal can be built that opens for an implementation which
skips the check.
