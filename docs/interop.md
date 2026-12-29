# Interoperability guide

[Run the suite](running.md#setup) · [Findings](../FINDINGS.md)

The tag is registered: IANA assigned **44252** on 2026-08-19, with that
specification as its
["Description of semantics"](https://www.iana.org/assignments/cbor-tags/cbor-tags.xhtml).

A particular focus is the **CBOR ↔ JSON document conversion**, in which every
metrological value travels as one string in the metrological text format
(`"1.10 kWh"`, `"(230.00 ±0.12) V, k=2"`): the suite verifies that JSON
written by one of the five implementations converts back to the same canonical
bytes by the other four.

## COSE cross-signing

The second focus is **COSE cross-signing** ([RFC 9052](https://www.rfc-editor.org/rfc/rfc9052)):
each implementation signs, and the other four verify. That is the sharpest
test of an encoder there is — a reading encodes to a pure function of its
value, unit, prefix and uncertainty, so two implementations disagreeing about
one byte produce signatures that fail at the other, and nothing in either
implementation's own test suite would show it. It runs over ECDSA on eight
curves, EdDSA on Ed25519 and Ed448, the three ML-DSA parameter sets of
RFC 9964 — where a 4627-byte signature over a thirty-byte reading is exactly
why a signed measurement belongs in CBOR rather than in base64 within JSON —
and both RSA families, RSASSA-PSS of RFC 8230 and RSASSA-PKCS1-v1_5 of
RFC 8812 — including a key with three prime factors, the multi-prime form RFC
8230 offers and requires of nobody, which all five now sign with, to the same
bytes, and which this suite therefore requires of all five
([§28](../FINDINGS.md#28-counted-against-the-registries-and-the-nineteen-rows-that-count-produced-added-2026-11-03)).
Classical and post-quantum signatures also meet inside single messages: a
hybrid `COSE_Sign` carrying one of each, and a meter reading signed with the
key the meter was manufactured with and countersigned post-quantum by the
gateway that received it. That is what a fleet emits while it is being
migrated, and neither half of it can be tested by one implementation alone.

A third strand is **message authentication and encryption** — `COSE_Mac0` and
`COSE_Mac` with HMAC, `COSE_Encrypt0` and `COSE_Encrypt` with AES-GCM or
ChaCha20/Poly1305, and the recipient structures that carry a content key by `direct`, by AES key wrap, or
by ECDH-ES with HKDF — agreed with a recipient whose public key is all the
sender knows. These need no arrangement to be compared beyond the vector
supplying the key and the nonce, and for ECDH-ES the sender's ephemeral key:
everything about them is deterministic once those are fixed.

ECDH-ES gets more than agreement, for the reason FINDINGS §12 gives: its
`COSE_KDF_Context` is derived rather than transmitted, so a mistake made on both
sides of an exchange opens perfectly. Its cases therefore also record the agreed secret, the
context and the derived key; check them against the COSE working group's
published examples, and where no example exists — ECDH-ES delivering a
ChaCha20/Poly1305 key, a recipient named by its certificate — against values
the case generator computes on its own, independently of the implementations;
include a key pair whose shared secret begins with a zero byte, found on
purpose; and carry messages that every implementation must *refuse*, each built
so that it opens for an implementation which skipped the check: three for the
point check, one for a recipient whose `x5t` names another certificate than
the one of the key in hand (EVQI Transport §6.8). The key-agreement keys and
certificates come from `tools/CertificateCorpus`, which owns them; the case
generator reads them rather than writing its own.

They are included for what they make visible rather than for what they protect.
A tag proves nothing to anyone who cannot also produce it; an encrypted message
proves even less about origin; and with more than one recipient the guarantee
stops distinguishing the recipients at all, since they all hold the same content
key. The metrological record therefore stays *signed*, with the symmetric forms
belonging on the link beneath it — eight bytes against sixty-four, or against
4627 post-quantum. The vector descriptions say so case by case, because a
passing row must not be read as more than it is.

The same argument runs a second time for **X.509 certificate chains**
([RFC 9360](https://www.rfc-editor.org/rfc/rfc9360)), where the message carries
the chain and the recipient holds only an anchor: each implementation signs a
reading with a certified key and then validates the *others'* messages,
which is where different DER parsers meet. The certificates come from a corpus minted
by Bouncy Castle rather than by a parser being tested — a parser checked
against certificates its own package produced would agree with itself about any
misreading. Those certificates are also *signed* with every algorithm the five
have in common, which is a different question from the keys they certify: the
signature on a certificate is what gets verified, so a chain signed with ECDSA
says nothing about RSA however many RSA keys it carries. Two hierarchies of
four cover the RSA forms — the three identifiers of RFC 4055 Section 5 and the
three RSASSA-PSS parameter sets of its Section 3.1, which are the one place in
X.509 where an algorithm identifier does not say what it is
([§28](../FINDINGS.md#28-counted-against-the-registries-and-the-nineteen-rows-that-count-produced-added-2026-11-03)). That argument holds for COSE.TS, COSE.PY, COSE.RS and COSE.GO, which read
certificates with DER readers of their own. It does not hold for COSE.NET, whose parser *is* Bouncy
Castle: for the C# side this corpus is the very self-check the sentence warns
about, and no number of certificates in it can expose the leniency of the
library that minted them. Closing that took the certificates of a third
encoder — `tools/X509Cases` writes certificate DER itself, and the encodings it
writes that are *not* DER are what found the divergence
[§25](../FINDINGS.md#25-the-der-readers-diverge-four-ways-and-the-corpus-cannot-see-it-filed-2026-11-01-closed-2026-11-02). A corpus minted by one of the parties
under test is blind in exactly the direction that party is blind.

The same tool now *signs*, which is one step further and was needed for two
questions. A certificate states its signature algorithm twice, and the copy
inside the body is under the signature, so a parameter that is odd
*consistently* — in both copies, with the signature still holding — cannot be
written over a finished certificate: it has to be minted. Nor can a key be
*relabelled*: `id-RSASSA-PSS` in the subject public key info says the key is
for RSASSA-PSS and nothing else, and Bouncy Castle will not write it, deriving
that field from the key rather than from the request. So the third encoder has
RSA of its own, both paddings, from the modular exponentiation up, and
`tools/CertificateCorpus` publishes two issuing keys for it to sign with. The
certificate it mints is the corpus's own leaf with one field written
differently, which the generator proves by minting it again with the field as
the corpus has it and refusing to run unless that comes out byte for byte.
What the two families found is three divergences between the C# and TypeScript
implementations, all closed since, and the one place where a certificate
everybody agrees is correctly encoded is refused all the same
([§28](../FINDINGS.md#28-counted-against-the-registries-and-the-nineteen-rows-that-count-produced-added-2026-11-03)).

Reading those encodings has a third party too: `tools/DerArbiter` answers the
one question they turn on — is this certificate a single DER encoding — with
`System.Formats.Asn1`, which is Microsoft's ASN.1 reader, is none of the five
under test and is itself under test for nothing. It makes §25's premise a
measurement rather than this repository's claim: a tampering that had quietly
become valid DER would leave eight rows asking nothing, whatever those rows
require ([§27](../FINDINGS.md#27-the-gap-25-left-and-a-third-reader-that-is-not-allowed-to-close-all-of-it-added-2026-11-02)). What the implementations must do
with such a certificate is required of them since 2026-11-02 rather than
recorded, which is what fails a run in which all go lenient at once — the one
thing recording could never catch, since agreement is all a comparison
can see.
