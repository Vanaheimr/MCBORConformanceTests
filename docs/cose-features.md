# COSE feature matrix

Generated from the full conformance run for the four [pinned libraries](../libs).
Each cell counts passing normative checks attributed to that implementation.
Expected refusals count as passes. **Fail** indicates a wrong result, **Gap** missing evidence,
and **—** no shared test for that API. Surveys and group comparisons are excluded.
Rows overlap. An algorithm appears only when a test vector exercises it.

Run `npm test` followed by `npm run docs:features` to refresh this page.
See `results/verdicts.json` for the individual checks and `results/manifest.json` for revisions.

## Messages and verification

| Feature | COSE.NET | COSE.TS | COSE.PY | COSE.RS | Vectors |
| --- | ---: | ---: | ---: | ---: | --- |
| COSE_Sign1 | Pass · 93 | Pass · 93 | Pass · 93 | Pass · 93 | [sign](../vectors/cose-sign.json) |
| COSE_Sign | Pass · 9 | Pass · 9 | Pass · 9 | Pass · 9 | [sign](../vectors/cose-sign.json) |
| COSE_Mac0 | Pass · 30 | Pass · 30 | Pass · 30 | Pass · 30 | [mac0](../vectors/cose-mac0.json) |
| COSE_Mac | Pass · 20 | Pass · 20 | Pass · 20 | Pass · 20 | [ecdh](../vectors/cose-ecdh.json), [encrypt](../vectors/cose-encrypt.json) |
| COSE_Encrypt0 | Pass · 31 | Pass · 31 | Pass · 31 | Pass · 31 | [encrypt](../vectors/cose-encrypt.json) |
| COSE_Encrypt | Pass · 88 | Pass · 88 | Pass · 88 | Pass · 88 | [ecdh](../vectors/cose-ecdh.json), [encrypt](../vectors/cose-encrypt.json) |
| Countersignatures | Pass · 9 | Pass · 9 | Pass · 9 | Pass · 9 | [sign](../vectors/cose-sign.json) |
| Application-selected algorithm | Pass · 3 | Pass · 3 | Pass · 3 | Pass · 3 | [sign](../vectors/cose-sign.json) |
| Detached content | Pass · 9 | Pass · 9 | Pass · 9 | Pass · 9 | [encrypt](../vectors/cose-encrypt.json), [mac0](../vectors/cose-mac0.json), [sign](../vectors/cose-sign.json) |
| External AAD | Pass · 9 | Pass · 9 | Pass · 9 | Pass · 9 | [encrypt](../vectors/cose-encrypt.json), [mac0](../vectors/cose-mac0.json), [sign](../vectors/cose-sign.json) |
| Critical headers | Pass · 7 | Pass · 7 | Pass · 7 | Pass · 7 | [crit](../vectors/cose-crit.json) |
| X.509 chain validation | Pass · 80 | Pass · 80 | Pass · 80 | Pass · 80 | [x509](../vectors/cose-x509.json) |
| X.509 message validation | Pass · 48 | Pass · 48 | Pass · 48 | Pass · 48 | [x509-messages](../vectors/cose-x509-messages.json) |
| X.509 chains of COSE_Sign signers | Pass · 17 | Pass · 17 | Pass · 17 | Pass · 17 | [x509-signers](../vectors/cose-x509-signers.json) |

## Multi-key verification

| Feature | COSE.NET | COSE.TS | COSE.PY | COSE.RS | Vectors |
| --- | ---: | ---: | ---: | ---: | --- |
| All signers | Pass · 6 | Pass · 6 | Pass · 6 | Pass · 6 | [sign](../vectors/cose-sign.json) |
| Threshold | Pass · 24 | Pass · 24 | Pass · 24 | Pass · 24 | [sign](../vectors/cose-sign.json) |
| Per-signature and per-key results | Pass · 18 | Pass · 18 | Pass · 18 | Pass · 18 | [sign](../vectors/cose-sign.json) |

All three rows exercise `maxVerificationPairs`. Each verifier receives messages
from the other three libraries. The threshold cases include duplicate keys,
the default budget of 4,096 pairs and an explicit increase.
Detail checks compare both indices, each verdict and the presence of a failure
reason, including reordered, repeated and empty key lists.

## Parser limits

| Feature | COSE.NET | COSE.TS | COSE.PY | COSE.RS | Vectors |
| --- | ---: | ---: | ---: | ---: | --- |
| `maxDepth` | Pass · 8 | Pass · 8 | Pass · 8 | Pass · 8 | [limits](../vectors/cose-limits.json) |
| `maxItems` | Pass · 8 | Pass · 8 | Pass · 8 | Pass · 8 | [limits](../vectors/cose-limits.json) |
| `maxMessageBytes` | Pass · 8 | Pass · 8 | Pass · 8 | Pass · 8 | [limits](../vectors/cose-limits.json) |
| `maxRecipientDepth` | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | [limits](../vectors/cose-limits.json) |
| `maxRecipients` | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | [limits](../vectors/cose-limits.json) |
| `maxSignatures` | Pass · 12 | Pass · 12 | Pass · 12 | Pass · 12 | [limits](../vectors/cose-limits.json) |
| `maxStringBytes` | Pass · 24 | Pass · 24 | Pass · 24 | Pass · 24 | [limits](../vectors/cose-limits.json) |

## Signatures

| Feature | COSE.NET | COSE.TS | COSE.PY | COSE.RS | Vectors |
| --- | ---: | ---: | ---: | ---: | --- |
| `ES256` | Pass · 27 | Pass · 27 | Pass · 27 | Pass · 27 | [sign](../vectors/cose-sign.json) |
| `ES256K` | Pass · 3 | Pass · 3 | Pass · 3 | Pass · 3 | [sign](../vectors/cose-sign.json) |
| `ES384` | Pass · 9 | Pass · 9 | Pass · 9 | Pass · 9 | [sign](../vectors/cose-sign.json) |
| `ES512` | Pass · 6 | Pass · 6 | Pass · 6 | Pass · 6 | [sign](../vectors/cose-sign.json) |
| `ESB256` | Pass · 9 | Pass · 9 | Pass · 9 | Pass · 9 | [sign](../vectors/cose-sign.json) |
| `ESB320` | Pass · 3 | Pass · 3 | Pass · 3 | Pass · 3 | [sign](../vectors/cose-sign.json) |
| `ESB384` | Pass · 3 | Pass · 3 | Pass · 3 | Pass · 3 | [sign](../vectors/cose-sign.json) |
| `ESB512` | Pass · 3 | Pass · 3 | Pass · 3 | Pass · 3 | [sign](../vectors/cose-sign.json) |
| `ESP256` | Pass · 3 | Pass · 3 | Pass · 3 | Pass · 3 | [sign](../vectors/cose-sign.json) |
| `ESP384` | Pass · 3 | Pass · 3 | Pass · 3 | Pass · 3 | [sign](../vectors/cose-sign.json) |
| `ESP512` | Pass · 3 | Pass · 3 | Pass · 3 | Pass · 3 | [sign](../vectors/cose-sign.json) |
| `Ed25519` | Pass · 6 | Pass · 6 | Pass · 6 | Pass · 6 | [sign](../vectors/cose-sign.json) |
| `Ed448` | Pass · 3 | Pass · 3 | Pass · 3 | Pass · 3 | [sign](../vectors/cose-sign.json) |
| `EdDSA` | Pass · 6 | Pass · 6 | Pass · 6 | Pass · 6 | [sign](../vectors/cose-sign.json) |
| `ML-DSA-44` | Pass · 6 | Pass · 6 | Pass · 6 | Pass · 6 | [sign](../vectors/cose-sign.json) |
| `ML-DSA-44-Ed25519` | Pass · 3 | Pass · 3 | Pass · 3 | Pass · 3 | [sign](../vectors/cose-sign.json) |
| `ML-DSA-65` | Pass · 6 | Pass · 6 | Pass · 6 | Pass · 6 | [sign](../vectors/cose-sign.json) |
| `ML-DSA-87` | Pass · 9 | Pass · 9 | Pass · 9 | Pass · 9 | [sign](../vectors/cose-sign.json) |
| `PS256` | Pass · 3 | Pass · 3 | Pass · 3 | Pass · 3 | [sign](../vectors/cose-sign.json) |
| `PS384` | Pass · 3 | Pass · 3 | Pass · 3 | Pass · 3 | [sign](../vectors/cose-sign.json) |
| `PS512` | Pass · 3 | Pass · 3 | Pass · 3 | Pass · 3 | [sign](../vectors/cose-sign.json) |
| `RS256` | Pass · 6 | Pass · 6 | Pass · 6 | Pass · 6 | [sign](../vectors/cose-sign.json) |
| `RS384` | Pass · 3 | Pass · 3 | Pass · 3 | Pass · 3 | [sign](../vectors/cose-sign.json) |
| `RS512` | Pass · 3 | Pass · 3 | Pass · 3 | Pass · 3 | [sign](../vectors/cose-sign.json) |

## Authentication and encryption

| Feature | COSE.NET | COSE.TS | COSE.PY | COSE.RS | Vectors |
| --- | ---: | ---: | ---: | ---: | --- |
| `A128GCM` | Pass · 65 | Pass · 65 | Pass · 65 | Pass · 65 | [ecdh](../vectors/cose-ecdh.json), [encrypt](../vectors/cose-encrypt.json) |
| `A192GCM` | Pass · 6 | Pass · 6 | Pass · 6 | Pass · 6 | [ecdh](../vectors/cose-ecdh.json), [encrypt](../vectors/cose-encrypt.json) |
| `A256GCM` | Pass · 22 | Pass · 22 | Pass · 22 | Pass · 22 | [ecdh](../vectors/cose-ecdh.json), [encrypt](../vectors/cose-encrypt.json) |
| `ChaCha20/Poly1305` | Pass · 15 | Pass · 15 | Pass · 15 | Pass · 15 | [ecdh](../vectors/cose-ecdh.json), [encrypt](../vectors/cose-encrypt.json) |
| `HMAC 256/256` | Pass · 26 | Pass · 26 | Pass · 26 | Pass · 26 | [encrypt](../vectors/cose-encrypt.json), [mac0](../vectors/cose-mac0.json) |
| `HMAC 256/64` | Pass · 9 | Pass · 9 | Pass · 9 | Pass · 9 | [encrypt](../vectors/cose-encrypt.json), [mac0](../vectors/cose-mac0.json) |
| `HMAC 384/384` | Pass · 6 | Pass · 6 | Pass · 6 | Pass · 6 | [ecdh](../vectors/cose-ecdh.json), [mac0](../vectors/cose-mac0.json) |
| `HMAC 512/512` | Pass · 9 | Pass · 9 | Pass · 9 | Pass · 9 | [ecdh](../vectors/cose-ecdh.json), [mac0](../vectors/cose-mac0.json) |

## Recipient algorithms

| Feature | COSE.NET | COSE.TS | COSE.PY | COSE.RS | Vectors |
| --- | ---: | ---: | ---: | ---: | --- |
| `A128KW` | Pass · 6 | Pass · 6 | Pass · 6 | Pass · 6 | [encrypt](../vectors/cose-encrypt.json) |
| `A192KW` | Pass · 3 | Pass · 3 | Pass · 3 | Pass · 3 | [encrypt](../vectors/cose-encrypt.json) |
| `A256KW` | Pass · 14 | Pass · 14 | Pass · 14 | Pass · 14 | [encrypt](../vectors/cose-encrypt.json) |
| `ECDH-ES + A128KW` | Pass · 10 | Pass · 10 | Pass · 10 | Pass · 10 | [ecdh](../vectors/cose-ecdh.json) |
| `ECDH-ES + A192KW` | Pass · 3 | Pass · 3 | Pass · 3 | Pass · 3 | [ecdh](../vectors/cose-ecdh.json) |
| `ECDH-ES + A256KW` | Pass · 9 | Pass · 9 | Pass · 9 | Pass · 9 | [ecdh](../vectors/cose-ecdh.json) |
| `ECDH-ES + HKDF-256` | Pass · 54 | Pass · 54 | Pass · 54 | Pass · 54 | [ecdh](../vectors/cose-ecdh.json) |
| `ECDH-ES + HKDF-512` | Pass · 3 | Pass · 3 | Pass · 3 | Pass · 3 | [ecdh](../vectors/cose-ecdh.json) |
| `direct` | Pass · 10 | Pass · 10 | Pass · 10 | Pass · 10 | [encrypt](../vectors/cose-encrypt.json) |
