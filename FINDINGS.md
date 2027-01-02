# Conformance findings

[Run the suite](docs/running.md#setup) · [Roadmap](ROADMAP.md) · [Historical investigations](#historical-investigations)

## Current decisions

On 2027-01-02, [CI #230 at `921583d`](https://github.com/Vanaheimr/MCBORConformanceTests/actions/runs/53293301008)
passed all **8,254 normative checks** on Windows, Ubuntu and Debian 13.
The total comprises 7,385 checks on individual implementations, 739 checks
across implementations and 130 checks by the independent DER reader.

The five implementations agree on every shared mCBOR and JSON check. The
only recorded differences are the seven EdDSA survey cases in
[§38](#38-one-eddsa-signature-two-verdicts-added-2026-12-27). The maintainer
has kept them on the [exception list](compare/expected-divergences.json).

The four former coverage-factor differences are resolved. All five
implementations follow these rules.

| Input | Typed CBOR round trip | Canonical text and JSON strings |
|---|---|---|
| No coverage factor | Keep key 2 absent | Omit `k` |
| Explicit `1`, `1.0` or `1.00` | Keep key 2 and its decimal scale | Omit `k` |
| Explicit `1.00` with a normal distribution | Keep both fields | Keep `dist=normal` |
| Explicit `2.00` | Keep key 2 and its decimal scale | Keep `k=2.00` |

### What the checks establish

- C#, TypeScript, Python, Rust and Go exchange text and JSON in all twenty
  directions. Vector expectations also catch shared errors.
- All five verify each other's COSE signatures and MACs, decrypt messages
  and validate X.509 certificate chains. The independent DER reader checks
  certificate counts and framing. It does not decide trust.
- The [coverage matrix](docs/coverage.md#specification-coverage) links verdicts to
  20 active specification sections and ten selected COSE and X.509 topics. [§50](#50-requirement-coverage-added-2027-01-02)
  identifies gaps within those sections.
- A [mutation experiment](docs/test-methods.md#mutation-testing) found a missing
  reference byte check for the integer `-1`. The current regression checks
  require `20` and cover the transitions at `-24/-25` and `-256/-257`.

## 32. Explicit coverage factors in three implementations

The three readers now preserve the presence and decimal scale of key 2
in a typed CBOR round trip (tag §3.4). Previously Styx dropped explicit
unity in four cases. Canonical text and its JSON string omit numerical
unity (text §2.5), so a round trip through text can lose this distinction.
The decoder retains an absent key even if a distribution requires a map.
See [coverage factors](vectors/coverage-factors.json) and the regression
[corpus](regressions/). Shared checks now agree without exceptions. The Rust
reader was added later and passes the same rows.

## 33. Certificates that restrict the path (added 2026-12-13)

COSE.TS 0.17.0 checks what a certificate on the path says about the path:
the pathLenConstraint, name constraints, extendedKeyUsage, and critical
extensions it does not recognise. Styx 0376ca90 adds the same checks
and was written against the same tests. The eighth family of
[tools/X509Cases](tools/X509Cases/generate.mjs) asks both about it in
twelve rows of [cose-x509-messages](vectors/cose-x509-messages.json).
Each row issues the corpus's RSA chain again with one extension added or
changed, and has a control beside it that differs in that one extension.
Before it writes anything, the generator checks that the corpus's root,
authority and meter come out byte for byte when issued again with their
extensions written out.

| Row | Expected | All four | OpenSSL 4.1 |
|---|---|---|---|
| pathLenConstraint 0 on the authority, over the meter | accept | accept | accept |
| pathLenConstraint 0 on the authority, over a second authority | reject | reject | reject |
| No pathLenConstraint, over a second authority | accept | accept | accept |
| pathLenConstraint 0 on the trust anchor | accept | **reject** | **reject** |
| Name constraints exclude the meter's subject | reject | reject | reject |
| Name constraints permit another name only | reject | reject | reject |
| Name constraints permit the meter's subject | accept | accept | accept |
| extendedKeyUsage id-kp-clientAuth on the meter | reject | reject | **accept** |
| extendedKeyUsage anyExtendedKeyUsage on the meter | accept | accept | accept |
| Unknown critical extension on the meter | reject | reject | reject |
| The same extension, not critical | accept | accept | accept |
| Unknown critical extension on the authority | reject | reject | reject |

All four implementations refuse for the reason each row is about, with the
same message but for the spelling of an option. The DER arbiter counts and
frames all twelve. Against the previous Styx pin, seven rows diverged: Styx
accepted everything COSE.TS refused. OpenSSL is not part of the suite. It was
asked separately, as another opinion, with `openssl verify -attime` and no
`-purpose`.

By the maintainer's decision of 2026-12-22 ten rows are `normative`. They follow
from RFC 5280: the unknown critical extension is a MUST in §4.2, and the path
length and name constraint rows follow §6.1 directly. Two rows stay `survey`,
because a verifier may answer them either way:

- **The trust anchor's own constraints.** RFC 5280 does not process the
  trust anchor. The path starts below it, and max_path_length starts at the
  length of the path (§6.1.2). So as RFC 5280 reads, that row verifies.
  The four libraries include the anchor in the path and apply its
  pathLenConstraint and name constraints, and so does OpenSSL. RFC 5937
  permits that. `expected` states RFC 5280's answer.
- **An extendedKeyUsage when the caller asks for no purpose.** RFC 5280
  §4.2.1.12 says a certificate with the extension "MUST only be used for one
  of the purposes indicated". The four libraries refuse unless the caller
  names a purpose. OpenSSL checks a purpose only when asked for one.

## 34. How long a certificate chain may be (added 2026-12-22)

All four COSE libraries accept at most 16 certificates in an `x5chain`
unless the caller sets another limit. A longer chain is refused before any
certificate is parsed. Without the limit, a short message can make a
verifier check thousands of signatures.

RFC 5280 sets no such limit. The three rows are `normative` because the four
libraries document the same default and the same option, like the parser
budgets in [cose-limits](vectors/cose-limits.json). They are the ninth
family of [tools/X509Cases](tools/X509Cases/generate.mjs), in
[cose-x509-messages](vectors/cose-x509-messages.json).

| Certificates in the message | Limit | Expected | All four |
|---|---|---|---|
| 16 | default | accept | accept |
| 17 | default | reject | reject |
| 17, the same message | `maxCertificates` 17 | accept | accept |

The trust anchor is not in the message and does not count. All four name the
limit as the reason for the refusal. OpenSSL 4.1 and COSE.TS 0.17.0, which had
no limit yet, accept all three chains, so only the length separates the rows.
Both were asked once and are not part of the suite.

The [validator](docs/validator.md) refuses 17 certificates as well since it uses
`@vanaheimr/cose` 0.20.0. It has no option for another limit.

## 35. A restricted key and a message without an algorithm (added 2026-12-22)

A certificate can restrict its key to RSASSA-PSS (§28). The rows so far
compared that restriction with the algorithm in the message. If the message
names none, the caller has to supply it, and the restriction has to hold
there as well. Four `normative` rows of
[cose-x509-messages](vectors/cose-x509-messages.json) ask this, with
`expectedAlgorithm` as the caller's choice.

| Key in the certificate | Signed with, and expected | Expected | All four | COSE.NET 11a01c1 |
|---|---|---|---|---|
| `rsaEncryption` | RS256 | accept | accept | accept |
| id-RSASSA-PSS, SHA-256 | PS256 | accept | accept | accept |
| id-RSASSA-PSS, SHA-256 | RS256 | reject | reject | **accept** |
| id-RSASSA-PSS, no parameters | RS256 | reject | reject | **accept** |

COSE.NET refuses both since ea6f821. The last column comes from one run of
the C# runner against the older library and is not part of the suite.

## 36. Certificate chains of several signers (added 2026-12-22)

In a COSE_Sign every signature can carry an `x5chain` of its own. All four
libraries now verify one signature against its own chain. The first eleven rows
of [cose-x509-signers](vectors/cose-x509-signers.json) give each signature a
verdict of its own. Ten are `normative`, and all four implementations pass
them. The eleventh is a `survey` row.

| What the message carries | Expected |
|---|---|
| Two signatures, each with its own chain | accept, accept |
| The same message, with one of the two roots trusted | accept, reject |
| The chain unprotected in the signature, its thumbprint protected | accept |
| The chain unprotected in the signature, and no thumbprint | reject (`survey`) |
| The chain in the body only | reject |
| Another party's chain in the body, the signer's own in the signature | accept |
| Another party's chain in the signature | reject |
| Another party's chain protected, the signer's own unprotected | reject |
| The signer's chain with the thumbprint of another certificate | reject |
| A `crit` in the signature that names its chain | accept |
| A `crit` in the body that names the chain of the body | reject |

Every certificate is the corpus's and every signature is sound, which
[tools/X509Cases](tools/X509Cases/generate.mjs) checks before it writes the
file. So a refusal is about the certificates. The rows were tried once against
ten faulty copies of COSE.TS, nine of them faulty for COSE_Sign and one for
§35. Each fault failed at least the row written for it.

In the `survey` row nothing protects the certificate, and all four libraries
accept it. §37 records the decision about that.

A chain in the body names no signer: RFC 9360 §2 defines the parameter for
COSE_Signature and COSE_Sign1. The [validator](docs/validator.md) checks the
chain of each signer since b9dfaf3 and gives the same verdicts on the rows above.

## 37. A certificate that COSE has to protect (added 2026-12-22)

RFC 9360 §2 says that the end-entity certificate "MUST be integrity protected
by COSE", by the protected header, a protected thumbprint or the external data.
If nothing protects it, whoever carries the message can exchange it for another
certificate over the same key. The RFC does not say that a verifier has to
refuse, and a library cannot see whether the external data covers the
certificate.

By the maintainer's decision the default stays as it was, and a caller can
demand the protection. COSE.TS a198b0c, COSE.NET a2f36c9, COSE.PY 1c6f883 and
COSE.RS a14cb1f add the option. Nine `normative` rows set it with
`requireProtectedCertificate`: four in
[cose-x509-messages](vectors/cose-x509-messages.json) for COSE_Sign1 and five in
[cose-x509-signers](vectors/cose-x509-signers.json) for COSE_Sign. All four
libraries pass them.

| `x5chain` | `x5t` | COSE_Sign1 | COSE_Sign |
|---|---|---|---|
| protected | absent | accept | accept |
| unprotected | protected | accept | accept |
| unprotected | absent | reject | reject |
| unprotected | unprotected | reject | reject |
| unprotected, and protected in the body | protected in the body only | — | reject |

Two of the COSE_Sign rows carry the messages of §36 byte for byte, so the option
is the only difference. With the option on, a message that protects its
certificate by the external data is refused as well.

The [validator](docs/validator.md) has no such option. It trusts all nine
messages and warns about the five that the option refuses.

The rows were tried once against six faulty copies of COSE.TS. Five failed at
least the row written for them. The sixth, which always makes the demand, fails
no `normative` row: the default shows only in the `survey` row of §36, which
such a library would refuse.

## 38. One EdDSA signature, two verdicts (added 2026-12-27)

RFC 8032 §5.1.7 and §5.2.7 verify with the equation `[h][S]B = [h]R + [h][k]A`,
where h is the cofactor, 8 on Ed25519 and 4 on Ed448. They call the same equation
without h sufficient, but not required. The two differ when R or the public key
A holds a component of small order. No signer makes such a value, but the owner
of a key can.

Fifteen `survey` rows in
[cose-sign1-messages](vectors/cose-sign1-messages.json) ask all five libraries.
[tools/EddsaCases](tools/EddsaCases/generate.mjs) generates them without using
any of the libraries. The libraries disagree on seven rows:

| Row | C# | TypeScript | Python | Rust | Go |
|---|---|---|---|---|---|
| Ed25519, small-order component in R | verifies | verifies | refuses | refuses | refuses |
| Ed25519, small-order component in the key | verifies | verifies | refuses | refuses | refuses |
| Ed25519, R is the neutral element | verifies | verifies | verifies | refuses | refuses |
| Ed448, small-order component in R | verifies | verifies | refuses | refuses | refuses |
| Ed448, small-order component in the key | verifies | verifies | refuses | refuses | verifies |
| Ed448, the same key, component cancelled | verifies | verifies | verifies | refuses | verifies |
| Ed448, R is the neutral element | verifies | verifies | verifies | refuses | verifies |

C# and TypeScript verify with the cofactor, Python and Rust without. On
Ed25519, Go (`crypto/ed25519` plus COSE.GO's weak-point checks) matches Rust:
it verifies without the cofactor and refuses a small-order R. On Ed448, Go
(`cloudflare/circl/sign/ed448`) refuses a small-order component in R and
accepts a small-order component in the key as well as a neutral R. In the
third, sixth and seventh row both equations hold. Rust refuses them because of
an R of small order, or on Ed448 a key with a small-order component. RFC 8032
does not ask for either check.

All five agree on the other eight rows. They verify the ordinary Ed448 signature
and the Ed25519 key whose component cancels. They refuse a key that is the
neutral element, one written with y = p + 1 or with the sign bit set, and an S
that is not smaller than the group order.

The [validator](docs/validator.md) uses COSE.TS and gives its verdicts on all
fifteen rows.

Nobody can forge a signature this way. The owner of a key can sign a message
that one receiver accepts and another refuses, which matters where several
parties have to agree about one record.

By the maintainer's decision of 2026-12-27 the libraries stay as they are for
now. The seven observations are in the
[exception list](compare/expected-divergences.json), so any change in them fails
the run.

## 39. What Wycheproof found (added 2026-12-28)

The [Wycheproof run](docs/wycheproof.md) puts 13,079 cases for signatures and key
agreement to all four libraries. C# and Python passed all of them from the
start. There were two deviations. Neither lets anybody forge a signature or learn a key.

**Rust: unused bits in an Ed448 signature (fixed).** The last octet of R has seven
unused bits. RFC 8032 §5.2.3 decodes them as part of the y coordinate, so a
signature that sets one of them is invalid. COSE.RS previously ignored them
(three cases: `ed448.63`, `ed448.64`, `ed448.65`). The hash covers R as it was
sent, so only the holder of the private key could make such a signature. Setting
these bits in a finished signature breaks it, which 119 changed signatures
confirmed. COSE.RS enforces canonical Ed448 point encodings (`y < p`, rejecting
non-zero unused bits 448..454 in `A` and `R`) since c9f1810, so all four
libraries now pass all 13,079 Wycheproof cases (52,316 / 52,316) with zero
known deviations.

**TypeScript: the wrong kind of error (fixed).** A `COSE_Key` can give y as a sign
bit. If no point on the curve has that x, COSE.TS raised a `RangeError` of its
elliptic curve library instead of a `CoseError` (47 cases). The error came from
`CoseKey.parse`, so it reached every caller that reads such a key from somebody
else and catches only `CoseError`. The key itself was always refused. The
revision pinned since 2026-12-28 raises a `CoseError`.

The [reviewed results](compare/wycheproof-expected.json) now list no known
deviations. Any deviation fails the run.

Where Wycheproof leaves the choice, all four libraries now agree on every
group. Previously C# (Bouncy Castle's `RsaDigestSigner`) accepted an
RSASSA-PKCS1-v1_5 signature whose `DigestInfo` lacked the ASN.1 `NULL`
parameter (ten Wycheproof groups), while TypeScript, Python and Rust refused
it. COSE.NET now verifies RSASSA-PKCS1-v1_5 by exact RFC 8017 §9.2 comparison
requiring the `NULL` parameter as well. All four also refuse an X25519 or X448
public key that leads to an all-zero secret.

## 40. Unused bits in a certificate (added 2026-12-28)

A DER BIT STRING states how many bits of its last octet are unused, and X.690
§11.2.1 requires these bits to be zero. A keyUsage of `03 02 07 A0` sets one of
them. Read without that rule, it means the same as `03 02 07 80`, so one value
has several encodings.

A `normative` row in [cose-x509-messages](vectors/cose-x509-messages.json) carries
such a meter certificate, signed by its issuer as it stands. All four libraries
refuse it. Python and Rust already did, TypeScript does since COSE.TS f899445 and
C# since COSE.NET d543565.

COSE.NET accepted it when the row was added. It reads the value with Bouncy
Castle, which ignores the unused bits. It compares the encoding of the whole
certificate with the bytes it received (§25), but the value of an extension is
wrapped in an OCTET STRING, which that comparison does not look into. The DER
arbiter does not look into it either and calls the certificate DER.

The bits have no meaning and the issuer signed them, so nobody gains a right
or a certificate by them. The [validator](docs/validator.md) still accepts the
certificate, because it installs COSE.TS 0.20.0 from npm. Its verdict is recorded
and not required.

X.690 §11.2.2 also requires that a list of named bits, such as `keyUsage`, ends
with its last set bit (omitting all trailing zero bits, or encoding an all-zero
value as `03 01 00`). Previously all four libraries accepted `03 02 06 80` and
`03 03 00 80 00`. Two `normative` rows in
[cose-x509-messages](vectors/cose-x509-messages.json) now carry meter
certificates with those two `keyUsage` encodings (with the corpus's `03 02 07 80`
as control). All four libraries refuse both: COSE.NET since e89c8c3, COSE.TS
since 53d8c9d, COSE.PY since a23ad14 and COSE.RS since f52474b. The
[validator](docs/validator.md) still accepts all three certificates because it
installs COSE.TS 0.20.0 from npm; its verdicts are recorded as `survey` until
it moves to a release that includes both fixes.

## 41. Exact decimal boundaries and object input (added 2026-12-29)

At MetrologicalCBOR.NET 02d0f14 the text parser accepted 1e-29 A as zero
at scale 28. An uncertainty of the same size also became zero. The CBOR
decoder refused 1e-29, but reduced scale 29 for zero and a coefficient
of ten. The JObject API read both "1,25" and "1,2,5" as 125. The latter
API is specific to .NET. It is separate from the text mapping in JSON.

Tag §3.1 and text §2.2 require the scale to survive. The fixed .NET parser
refuses values outside its exact Decimal range, including explicit trailing
zeros. Automatic JSON reading detection preserves an unrecognized string.
A bare JSON number still uses the general CBOR number converter. The other
four readers (TypeScript, Python, Rust and Go) represented the tested values
exactly. The adapter regressions exercise both outcomes, independently specified
bytes and the controls. These extra cases run outside the common normative checks.

## 42. Validator certificate checks (added 2026-12-29)

The validator with the npm release 0.20.0 accepted the three certificates
in §40. A private package built from COSE.TS 53d8c9d refused them. The
validator now takes the classification from the original vectors. All 380
normative checks pass. Both second-opinion engines reported an unreadable
certificate in these three cases and confirmed the control. The Rust build
used COSE.RS f52474b and MetrologicalCBOR.RS 30f9c8f.

## 43. One Python wire core and two profiles (added 2026-12-29)

The Python packages now share the RFC 8949 primitives described in the
[repository map](docs/architecture.md). A local comparison against
MetrologicalCBOR.PY 42d5c9e and COSE.PY a23ad14 exercised 96,481 inputs in
three modes. These included every input of length zero, one and two bytes,
seeded samples and byte substitutions. All 289,443 comparisons matched on
decoded representations and re-encoding or rejection class, including
measurement error codes and offsets. COSE diagnostic wording was excluded.
This is a compatibility sample. Independent vectors still determine conformance.

## 44. Go as the fifth implementation (added 2026-12-29)

[MetrologicalCBOR.GO](libs/MetrologicalCBOR.GO) (`4b957fa`) and
[COSE.GO](libs/COSE.GO) (`64b9601`) joined the suite as the fifth language
through [runners/go](runners/go/main.go). The first five-language conformance
run found three real bugs in COSE.GO, all fixed in `64b9601`:

- **Composite `ML-DSA-44-Ed25519` domain label:** COSE.GO originally encoded
  the DER OID instead of the RFC 10073 §7 label `COMPSIG-MLDSA44-Ed25519-SHA512`.
  After the fix its composite signatures match C#, TypeScript, Python and Rust
  byte for byte.
- **Explicit zero pair budget (`MaxVerificationPairs = 0`):** Using a plain
  `int` fell back to the default `4096` when callers passed `0`. Switching the
  option to `*int` enforces explicit zero limits on `COSE_Sign`.
- **Strict RFC 8032 EdDSA point checks:** Go's `crypto/ed25519` accepted the
  non-canonical neutral element with `x = 0` and the sign bit set
  (`01 00..00 80`, RFC 8032 §5.1.3), and `circl/sign/ed448` accepted the
  neutral element as a public key. COSE.GO now rejects both.

With those fixes measured across the full suite (CI run `52590326091`):
Go passes all 1,486 normative checks (71 survey observations), all 20 directed
cross-feeds pass (`8,254 / 8,254` total normative checks across all five
languages, 30/30 active sections), curated mutations score `31 / 31` (`100.0%`),
differential testing passes `2,527 / 2,527` properties across five readers, and
Wycheproof passes `13,079 / 13,079` (`65,395 / 65,395` across all five COSE
libraries) with zero known deviations and identical counts on every `acceptable`
group. Go introduces no new entries in
[expected-divergences.json](compare/expected-divergences.json) beyond the seven
EdDSA rows already documented in §38.

## 45. Private unit registration (added 2026-12-30)

[Tag 44252 §4](libs/specification/MetrologicalCBOR/README.md#4-unit-registry)
reserves zero on the wire, assigns IDs 1..32767 to the specification and
leaves IDs 32768..65535 for private use. At MetrologicalCBOR.NET `9ba4418`,
the default registry refused `D9ACDC820500` (a reading of 5 with unit ID 0).
After `TryRegister("pulse", "pulse", 0, out _)` the same bytes decoded as
`5 pulse`. Registration also succeeded for 40 and 32767. The earlier tests
checked unregistered IDs and the two valid private endpoints separately.

The .NET fix separates built-in definitions from public registration and
rejects zero when reading a numeric unit. The [adapter regression](compare/outcomes.test.mjs)
tries each ID in a fresh process, since a previous registration of the same
symbol could otherwise hide a range error. All five readers now refuse to
register 0, 4, 40 and 32767. ID 4 still decodes as `5 A`. Only the two
private controls, 32768 and 65535, become readable as `5 pulse`.
These six samples per language do not exhaust the registry.

## 46. Validator MACs, decryption and countersignatures (added 2026-12-30)

At [validator revision b693123](https://github.com/Vanaheimr/MetrologicalCBORValidator/commit/b6931235c521b8c7eb34872290dfc5b12999e0d0),
the [worker tests](compare/validator-cose.mjs) distinguish the verdict on a
document from the result of each COSE operation. All seven complete positive
ECDH examples authenticate or decrypt successfully, even though their map
order triggers a CBOR warning. The four negative messages produce decryption
errors as well. A warning alone cannot satisfy either check.

With decryption off, the worker verifies countersignatures on the ciphertext
of both Encrypt0 and Encrypt without exposing the inner reading. With
decryption on, it finds and verifies a Sign1 inside Encrypt0. Changing just
the countersignature leaves the primary check intact. A countersigner's
unprotected certificate triggers a warning even with a trusted path.

The worker warns about an untagged Mac0 but treats the three elements of an
untagged Encrypt0 as ordinary CBOR. RFC 9052 does not require the application
to infer the type from an arbitrary array. We record that detection as a
survey. These [checks](docs/validator.md) exercise the worker, reports and
selected second-opinion results. They do not establish browser UI behaviour.

## 47. Two codec pins and one build (added 2026-12-30)

The direct MetrologicalCBOR.NET pin had reached `90f892f` while COSE.NET
still recorded `9ba4418`. [Directory.Build.props](Directory.Build.props)
selects the direct project in this checkout, so passing the C# runner could
not establish what standalone COSE.NET would build. COSE.NET `11b7a8c`
aligned the pins. The [pin check](compare/pins.mjs) reads both committed
gitlinks and compares them with the three working revisions before CI tests
them. Nightly deliberately moves to upstream tips after this check.

## 48. Charging session and document verdicts (added 2026-12-30)

At validator `b693123` a correctly signed reading can belong to a session
that fails. In the [session cases](compare/validator-sessions.mjs), changing
the meter and signing the end reading again produces a session error and
`WARN_CHARGING_SESSION` on the first document. Changing only the signing key
leaves the session unconfirmed. Corrupting the first signature produces a
document error. We compare these outcomes separately. They test the validator's
documented policy and do not impose new acceptance rules on the five codecs.

## 49. Comparing input and canonical bytes (added 2027-01-02)

In [spec5-07-symbolic-unit](https://vanaheimr.github.io/MCBORConformanceTests/?tab=vectors&suite=values&case=spec5-07-symbolic-unit)
the specification supplies both the input and the canonical encoding of
`5.0 mA`. The [recordings at bde0b13](https://github.com/Vanaheimr/MCBORConformanceTests/actions/runs/53244409801)
show that all five implementations re-encoded the value as expected.

| Source | Bytes from offset 9 | Unit | Offset of the final exponent |
|---|---|---|---:|
| Input | `61 41 22` | Text `"A"` | 11 |
| Expected and all five re-encodings | `04 22` | Integer `4` | 10 |

The final byte `22` still represents −3. The unit takes one byte less, so
the exponent moves. A difference from the input can therefore be required.
The [structure view](docs/dashboard.md#comparing-cbor-structures) shows
differences in the selected bytes. The judge continues to use the vector's
expectation. Comparing two readers alone cannot establish conformance.

On each of the three CI platforms the explorer found at least two labelled
sources in 241 of the 502 cases. Identical bytes can have several sources.
Another 240 cases had one source and 21 had no CBOR bytes to display.
The display decoder could expand at least one tree in 460 cases. The other
21 cases with bytes include duplicate keys, invalid UTF-8 and inputs that
exceed the display limits. These counts describe the recording and viewer.
The normative totals are independent of them.

## 50. Requirement coverage (added 2027-01-02)

We applied the [P3.23 catalogue](compare/requirements.mjs) locally to the five
readers' verdicts with the same pins as [CI at `44d92b0`](https://github.com/Vanaheimr/MCBORConformanceTests/actions/runs/53252784860).
All 30 active section rows passed. A single section can contain many obligations.
The catalogue has 219 references to checks across 159 distinct test cases.
Several rules share a control, so those references do not increase the count of
normative checks.

| Scope | Rows | Pass | Gap | Survey | Fail |
|---|---:|---:|---:|---:|---:|
| Tag specification | 44 | 35 | 7 | 2 | 0 |
| Text and JSON mapping | 27 | 24 | 1 | 2 | 0 |
| Selected RFC exercises | 9 | 9 | 0 | 0 | 0 |
| Parser limit policy | 1 | 1 | 0 | 0 | 0 |
| Total | 81 | 69 | 8 | 4 | 0 |

Positive evidence passed for 71 of 81 rows. Of 45 rows with a negative side,
43 had passing rejection evidence in every reader. For example, the five
readers accept a decimal control and reject a binary float in the value slot.
For numeric resource limits we have large exact values, but no matching
refusal beyond a documented reconstruction limit.

The other seven gaps concern absolute and affine temperatures, registry ID
stability across revisions, aliases in binary unit fields, re-encoding after
lenient acceptance, deterministic bytes at the signing boundary and JSON
Pointer selection. Some require application behaviour or other revisions.
A gap makes no claim that a library violates the rule.

The strict and lenient decoder profiles and two JSON escaping recommendations
have survey evidence. We keep those observations separate from normative
passes. The [matrix](docs/coverage.md#requirement-coverage) counts selected
checks. It cannot certify every input, every prose clause or an entire RFC.

## 51. TypeScript pin review (added 2027-01-02)

The two TypeScript checkouts moved one commit each after
[CI #230](https://github.com/Vanaheimr/MCBORConformanceTests/actions/runs/53293301008).

| Library | Previous pin | New pin | Published version tested in CI #230 |
|---|---|---|---|
| [MetrologicalCBOR.TS](https://github.com/Vanaheimr/MetrologicalCBOR.TS/compare/c78e765...2c92c03) | `c78e765` | [`2c92c03`](https://github.com/Vanaheimr/MetrologicalCBOR.TS/commit/2c92c03f66895b0958a1ed60bd5de8f30dc2ee67) | `0.16.0` |
| [COSE.TS](https://github.com/Vanaheimr/COSE.TS/compare/8063918...b1a535b) | `8063918` | [`b1a535b`](https://github.com/Vanaheimr/COSE.TS/commit/b1a535bb39a318136889dff2df29f58f5df690b1) | `0.21.0` |

Both diffs only change copyright notices to 2026–2027. Package manifests,
lockfiles and executable code are unchanged. CI #230 found no verdict changes
when it substituted the published npm pair for the previous Git revisions.
The [TypeScript runner](docs/architecture.md#how-each-runner-resolves-its-libraries)
loads the two source trees directly. COSE.TS also uses its locked npm codec
internally.

[Nightly #163](https://github.com/Vanaheimr/MCBORConformanceTests/actions/runs/53345668073)
started from `921583d` and selected both new TypeScript revisions. It also
advanced the specification from `e61a5da` to `5ecd45a`. The
[only change](https://github.com/OpenChargingTechnology/Whitepapers/compare/e61a5da...5ecd45a)
concerns OCPI over WebSocket and SSH. We kept the specification at `e61a5da`
and reran the suite locally with only the two TypeScript pins changed.
All 8,254 normative checks passed. The seven EdDSA survey differences and
the [requirement counts](#50-requirement-coverage-added-2027-01-02) stayed
the same.

## Historical investigations

The archive keeps the original section numbers, observations and dates.
Counts and open questions describe the revisions under test at the time.

### [Measurement values and specification decisions](docs/findings/measurements.md)

- <a id="1-the-good-news"></a>[1. The good news](docs/findings/measurements.md#1-the-good-news)
- <a id="2-interoperability-breaks--all-resolved-2026-08-18"></a>[2. Interoperability breaks — all resolved (2026-08-18)](docs/findings/measurements.md#2-interoperability-breaks--all-resolved-2026-08-18)
- <a id="3-normative-failures-against-the-current-specification-texts"></a>[3. Normative failures against the current specification texts](docs/findings/measurements.md#3-normative-failures-against-the-current-specification-texts)
- <a id="4-divergences-the-specification-decided-2026-08-18"></a>[4. Divergences the specification decided (2026-08-18)](docs/findings/measurements.md#4-divergences-the-specification-decided-2026-08-18)
- <a id="5-specification-housekeeping-applied-by-this-project-upstream-since-2026-08-18"></a>[5. Specification housekeeping (applied by this project, upstream since 2026-08-18)](docs/findings/measurements.md#5-specification-housekeeping-applied-by-this-project-upstream-since-2026-08-18)

### [COSE signing, authentication and encryption](docs/findings/cose.md)

- <a id="6-cose-cross-signing-added-2026-08-18"></a>[6. COSE cross-signing (added 2026-08-18)](docs/findings/cose.md#6-cose-cross-signing-added-2026-08-18)
- <a id="7-eddsa-and-post-quantum-signatures-added-2026-08-19"></a>[7. EdDSA and post-quantum signatures (added 2026-08-19)](docs/findings/cose.md#7-eddsa-and-post-quantum-signatures-added-2026-08-19)
- <a id="8-mixed-family-messages-added-2026-08-19"></a>[8. Mixed-family messages (added 2026-08-19)](docs/findings/cose.md#8-mixed-family-messages-added-2026-08-19)
- <a id="9-x509-certificate-chains-added-2026-08-19"></a>[9. X.509 certificate chains (added 2026-08-19)](docs/findings/cose.md#9-x509-certificate-chains-added-2026-08-19)
- <a id="10-message-authentication-added-2026-08-19"></a>[10. Message authentication (added 2026-08-19)](docs/findings/cose.md#10-message-authentication-added-2026-08-19)
- <a id="11-recipient-structures-and-encryption-added-2026-08-19"></a>[11. Recipient structures and encryption (added 2026-08-19)](docs/findings/cose.md#11-recipient-structures-and-encryption-added-2026-08-19)
- <a id="12-ecdh-es-and-the-hkdf-derivations-filed-2026-08-19-built-2026-11-01"></a>[12. ECDH-ES and the HKDF derivations: filed 2026-08-19, built 2026-11-01](docs/findings/cose.md#12-ecdh-es-and-the-hkdf-derivations-filed-2026-08-19-built-2026-11-01)

### [Reader defaults and JSON conversion](docs/findings/conversion.md)

- <a id="13-symmetry-audit-of-the-two-implementations-added-2026-08-19"></a>[13. Symmetry audit of the two implementations (added 2026-08-19)](docs/findings/conversion.md#13-symmetry-audit-of-the-two-implementations-added-2026-08-19)
- <a id="14-string-escapes-in-the-json-profile-added-2026-08-20"></a>[14. String escapes in the JSON profile (added 2026-08-20)](docs/findings/conversion.md#14-string-escapes-in-the-json-profile-added-2026-08-20)
- <a id="15-the-conversion-table-and-what-it-says-about-rfc-8949-added-2026-08-20"></a>[15. The conversion table, and what it says about RFC 8949 (added 2026-08-20)](docs/findings/conversion.md#15-the-conversion-table-and-what-it-says-about-rfc-8949-added-2026-08-20)
- <a id="16-the-last-open-flake-was-under-the-implementation-not-in-it-added-2026-08-20"></a>[16. The last open flake was under the implementation, not in it (added 2026-08-20)](docs/findings/conversion.md#16-the-last-open-flake-was-under-the-implementation-not-in-it-added-2026-08-20)
- <a id="17-a-divergence-this-suite-could-not-have-found-added-2026-08-21"></a>[17. A divergence this suite could not have found (added 2026-08-21)](docs/findings/conversion.md#17-a-divergence-this-suite-could-not-have-found-added-2026-08-21)

### [Signatures and test methodology](docs/findings/method.md)

- <a id="18-the-signature-covered-a-spelling-not-a-record-added-2026-08-22"></a>[18. The signature covered a spelling, not a record (added 2026-08-22)](docs/findings/method.md#18-the-signature-covered-a-spelling-not-a-record-added-2026-08-22)
- <a id="19-four-decisions-taken-added-2026-08-22"></a>[19. Four decisions, taken (added 2026-08-22)](docs/findings/method.md#19-four-decisions-taken-added-2026-08-22)
- <a id="20-two-asymmetries-closed-the-same-day-they-were-named-added-2026-08-22"></a>[20. Two asymmetries, closed the same day they were named (added 2026-08-22)](docs/findings/method.md#20-two-asymmetries-closed-the-same-day-they-were-named-added-2026-08-22)
- <a id="21-a-suite-that-asks-for-nothing-added-2026-08-22"></a>[21. A suite that asks for nothing (added 2026-08-22)](docs/findings/method.md#21-a-suite-that-asks-for-nothing-added-2026-08-22)
- <a id="22-both-are-valid-is-a-reason-to-stop-comparing--and-a-reason-nobody-looks-added-2026-08-22"></a>[22. "Both are valid" is a reason to stop comparing — and a reason nobody looks (added 2026-08-22)](docs/findings/method.md#22-both-are-valid-is-a-reason-to-stop-comparing--and-a-reason-nobody-looks-added-2026-08-22)
- <a id="23-recommended-and-what-a-suite-does-with-one-added-2026-08-22"></a>[23. RECOMMENDED, and what a suite does with one (added 2026-08-22)](docs/findings/method.md#23-recommended-and-what-a-suite-does-with-one-added-2026-08-22)

### [X.509 certificates and DER](docs/findings/certificates.md)

- <a id="24-a-rule-both-implementations-enforced-and-neither-could-be-asked-to-break-added-2026-11-01"></a>[24. A rule both implementations enforced, and neither could be asked to break (added 2026-11-01)](docs/findings/certificates.md#24-a-rule-both-implementations-enforced-and-neither-could-be-asked-to-break-added-2026-11-01)
- <a id="25-the-der-readers-diverge-four-ways-and-the-corpus-cannot-see-it-filed-2026-11-01-closed-2026-11-02"></a>[25. The DER readers diverge four ways, and the corpus cannot see it (filed 2026-11-01, closed 2026-11-02)](docs/findings/certificates.md#25-the-der-readers-diverge-four-ways-and-the-corpus-cannot-see-it-filed-2026-11-01-closed-2026-11-02)
- <a id="26-two-header-parameters-both-implementations-can-name-and-neither-can-read-added-2026-11-02"></a>[26. Two header parameters both implementations can name and neither can read (added 2026-11-02)](docs/findings/certificates.md#26-two-header-parameters-both-implementations-can-name-and-neither-can-read-added-2026-11-02)
- <a id="27-the-gap-25-left-and-a-third-reader-that-is-not-allowed-to-close-all-of-it-added-2026-11-02"></a>[27. The gap §25 left, and a third reader that is not allowed to close all of it (added 2026-11-02)](docs/findings/certificates.md#27-the-gap-25-left-and-a-third-reader-that-is-not-allowed-to-close-all-of-it-added-2026-11-02)

### [Algorithm and header registries](docs/findings/registries.md)

- <a id="28-counted-against-the-registries-and-the-nineteen-rows-that-count-produced-added-2026-11-03"></a>[28. Counted against the registries, and the nineteen rows that count produced (added 2026-11-03)](docs/findings/registries.md#28-counted-against-the-registries-and-the-nineteen-rows-that-count-produced-added-2026-11-03)

### [Decimal conversion in .NET 11](docs/findings/numerics.md)

- <a id="29-net-11-converts-a-double-to-a-decimal-differently-added-2026-11-19"></a>[29. .NET 11 converts a double to a decimal differently (added 2026-11-19)](docs/findings/numerics.md#29-net-11-converts-a-double-to-a-decimal-differently-added-2026-11-19)

### [Composite signatures and Ed25519](docs/findings/signatures.md)

- <a id="30-the-composite-of-ml-dsa-44-and-ed25519-added-2026-12-09"></a>[30. The composite of ML-DSA-44 and Ed25519 (added 2026-12-09)](docs/findings/signatures.md#30-the-composite-of-ml-dsa-44-and-ed25519-added-2026-12-09)
- <a id="31-ed25519-verified-as-rfc-8032-says-and-a-signature-nobody-made-added-2026-12-09"></a>[31. Ed25519 verified as RFC 8032 says, and a signature nobody made (added 2026-12-09)](docs/findings/signatures.md#31-ed25519-verified-as-rfc-8032-says-and-a-signature-nobody-made-added-2026-12-09)
