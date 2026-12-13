# Composite signatures and Ed25519

[Current findings](../../FINDINGS.md) · [Archive index](../../FINDINGS.md#historical-investigations)

## 30. The composite of ML-DSA-44 and Ed25519 (added 2026-12-09)

Styx `a6be9f36` (2026-12-06) implements the composite signature of RFC 10073,
id-MLDSA44-Ed25519-SHA512. COSE.TS had no such algorithm, and the suite
cross-checks only algorithms both sides implement, so it got no row. At the
maintainer's request the session that keeps COSE.TS was given the task, with
Styx as the reference. COSE.TS `4289cfa` (unreleased) implements it, held to
the same golden vectors as Styx: those of the RFC and the COSE example of
draft-ietf-jose-pq-composite-sigs.

How the composite works:

- Both halves sign one message representative,
  `M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)`.
- The ML-DSA half takes the label as its FIPS 204 context.
- The signature, 2484 bytes, is valid only where both halves are.
- The key is of key type AKP. The private key is 64 bytes, the ML-DSA seed
  followed by the Ed25519 key. The public key is 1344 bytes.

`cose-sign:sign1-mldsa44-ed25519` is the row. It uses the seed of
`sign1-mldsa44` and the Ed25519 key of `sign1-eddsa-ed25519` (RFC 8032 §7.1,
test 1), and it is signed deterministically on both sides: ML-DSA in the
zero-randomness variant, Ed25519 by construction.

Both sides agree on every byte: the Sig_structure, the 2484-byte signature,
the message and the RFC 9679 thumbprint. Each verifies the other's message.
Each runner gained one branch, the composite's 64-byte private key.

The row is `normative`, and one thing about it is provisional: the COSE
algorithm −58 is the value the draft asks for, and IANA has not registered it.
Both implementations write it. Should the registry assign another value, this
row moves with it, as would both libraries.

| | before | now |
|---|---|---|
| csharp | 662 normative | 663 |
| typescript | 626 | 627 |
| csharp↔typescript | 480 | 484 |
| divergences | 0 | 0 |

**Falsified**, each on a fresh run of both sides:

| what was changed | what happened |
|---|---|
| COSE.TS signing the ML-DSA half without its context (`composite.ts`) | the signature and the message diverge, and C# refuses TypeScript's message. 3 failures, exit 1 |
| Styx's label `COMPSIG-X…` instead of `COMPSIG-…` (`CompositeMLDsa.cs`) | the same two divergences, and neither side verifies the other's message. 4 failures, exit 1 |

What the row cannot catch is the same mistake made on both sides, because two
implementations that agree verify each other. Each library's own golden
vectors from the RFC cover that.

Of the algorithms both implement, 45 now have a vector. The count of §28 said
44, before COSE.TS took this one.

The session that wrote COSE.TS's half raised one more question, which is not
decided here:

- COSE.TS verifies plain Ed25519 (−8, −19) with noble's default, which is
  ZIP-215: lenient towards a non-canonical encoding of R or A.
- Bouncy Castle in Styx verifies strictly, as RFC 8032 says.
- A row with such an encoding would show the difference.

## 31. Ed25519 verified as RFC 8032 says, and a signature nobody made (added 2026-12-09)

§30 left one question open. COSE.TS verified Ed25519 under the rules of
ZIP-215, noble's default, while Bouncy Castle in Styx verifies as RFC 8032
says. The maintainer decided for RFC 8032. COSE.TS `6d9a9e6` passes
`zip215: false`, so it now refuses two things:

- a non-canonical encoding of the public key or of R, that is a y that is not
  smaller than p;
- a public key of small order.

That change shipped in 0.16.0, and 0.16.1 is what the suite pins.

The suite had no place to ask this. Every COSE signature it compared was one
an implementation had made, and no signer makes these. So a new suite,
`vectors/cose-sign1-messages.json`, holds COSE_Sign1 messages written by hand
and verifies each under the raw public key beside it. It is judged as
`cose-x509-messages` is: a verdict per implementation and their agreement.
Each runner gained one handler. The C# runner records a key that Bouncy
Castle will not even build as a verdict, "The public key is refused: …".
Refusing the key and refusing the signature are the same answer, and the
divergence pass should see them as one.

| row | class | expected | Styx | COSE.TS before `6d9a9e6` | COSE.TS since |
|---|---|---|---|---|---|
| `ed25519-as-the-working-group-signed-it`: the body of cose-wg/Examples `countersign/signed1-01`, the working group's own signature | normative | accept | verified | verified | verified |
| `ed25519-the-neutral-element-written-as-p-plus-one`: public key and R as y = p + 1, S = 0 | normative | reject | refuses the key | **verified**, and so for every message | refuses |
| `ed25519-the-neutral-element`: the same written canonically, y = 1 | survey | reject | refuses the key | **verified**, and so for every message | refuses |

The second row is `normative` on RFC 8032 §5.1.3, which refuses to decode a
y that is not smaller than p. COSE takes Ed25519 from RFC 8032 as it stands
(RFC 9053 §2.2).

The third row is `survey`, because RFC 8032 does not require its answer. Its
point decodes, and its equation holds for every message, so §5.1.7 read to the
letter verifies it. Both implementations refuse it anyway, because a key of
small order binds nobody. The row records that, and requires nothing.

| | before | now |
|---|---|---|
| csharp | 663 normative, 55 survey | 665, 56 |
| typescript | 627, 55 | 629, 56 |
| csharp↔typescript | 484, 13 | 486, 14 |
| divergences | 0 | 0 |

**Falsified**, on fresh runs of both sides:

| what was changed | what happened |
|---|---|
| COSE.TS at `4289cfa`, before the change | TypeScript verifies both refusal rows: 2 normative failures, its verdict and the agreement on the second row, and 2 divergences. The control passes |
| COSE.TS `6d9a9e6` with `zip215: false` made `true` in `eddsa.ts` | the same, exit 1 |

No change was made on the Styx side, because Bouncy Castle has no lenient
mode to switch to.
