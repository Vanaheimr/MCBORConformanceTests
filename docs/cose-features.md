# COSE feature matrix

Generated from the full conformance run for the five [pinned libraries](../libs).
Each cell counts passing normative checks attributed to that implementation.
Expected refusals count as passes. **Fail** indicates a wrong result, **Gap** missing evidence,
and **—** no shared test for that API. Surveys and group comparisons are excluded.
Rows overlap. An algorithm appears only when a test vector exercises it.

Run `npm test` followed by `npm run docs:features` to refresh this page.
See `results/verdicts.json` for the individual checks and `results/manifest.json` for revisions.

## Messages and verification

| Feature | COSE.NET | COSE.TS | COSE.PY | COSE.RS | COSE.GO | Vectors |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| COSE_Sign1 | Pass · 124 | Pass · 124 | Pass · 124 | Pass · 124 | Pass · 124 | [sign](../vectors/cose-sign.json) |
| COSE_Sign | Pass · 12 | Pass · 12 | Pass · 12 | Pass · 12 | Pass · 12 | [sign](../vectors/cose-sign.json) |
| COSE_Mac0 | Pass · 40 | Pass · 40 | Pass · 40 | Pass · 40 | Pass · 40 | [mac0](../vectors/cose-mac0.json) |
| COSE_Mac | Pass · 25 | Pass · 25 | Pass · 25 | Pass · 25 | Pass · 25 | [ecdh](../vectors/cose-ecdh.json), [encrypt](../vectors/cose-encrypt.json) |
| COSE_Encrypt0 | Pass · 41 | Pass · 41 | Pass · 41 | Pass · 41 | Pass · 41 | [encrypt](../vectors/cose-encrypt.json) |
| COSE_Encrypt | Pass · 106 | Pass · 106 | Pass · 106 | Pass · 106 | Pass · 106 | [ecdh](../vectors/cose-ecdh.json), [encrypt](../vectors/cose-encrypt.json) |
| Countersignatures | Pass · 12 | Pass · 12 | Pass · 12 | Pass · 12 | Pass · 12 | [sign](../vectors/cose-sign.json) |
| Application-selected algorithm | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | [sign](../vectors/cose-sign.json) |
| Detached content | Pass · 12 | Pass · 12 | Pass · 12 | Pass · 12 | Pass · 12 | [encrypt](../vectors/cose-encrypt.json), [mac0](../vectors/cose-mac0.json), [sign](../vectors/cose-sign.json) |
| External AAD | Pass · 12 | Pass · 12 | Pass · 12 | Pass · 12 | Pass · 12 | [encrypt](../vectors/cose-encrypt.json), [mac0](../vectors/cose-mac0.json), [sign](../vectors/cose-sign.json) |
| Critical headers | Pass · 7 | Pass · 7 | Pass · 7 | Pass · 7 | Pass · 7 | [crit](../vectors/cose-crit.json) |
| X.509 chain validation | Pass · 100 | Pass · 100 | Pass · 100 | Pass · 100 | Pass · 100 | [x509](../vectors/cose-x509.json) |
| X.509 message validation | Pass · 61 | Pass · 61 | Pass · 61 | Pass · 61 | Pass · 61 | [x509-messages](../vectors/cose-x509-messages.json) |
| X.509 chains of COSE_Sign signers | Pass · 17 | Pass · 17 | Pass · 17 | Pass · 17 | Pass · 17 | [x509-signers](../vectors/cose-x509-signers.json) |

## Multi-key verification

| Feature | COSE.NET | COSE.TS | COSE.PY | COSE.RS | COSE.GO | Vectors |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| All signers | Pass · 8 | Pass · 8 | Pass · 8 | Pass · 8 | Pass · 8 | [sign](../vectors/cose-sign.json) |
| Threshold | Pass · 32 | Pass · 32 | Pass · 32 | Pass · 32 | Pass · 32 | [sign](../vectors/cose-sign.json) |
| Per-signature and per-key results | Pass · 24 | Pass · 24 | Pass · 24 | Pass · 24 | Pass · 24 | [sign](../vectors/cose-sign.json) |

All three rows exercise `maxVerificationPairs`. Each verifier receives messages
from the other four libraries. The threshold cases include duplicate keys,
the default budget of 4,096 pairs and an explicit increase.
Detail checks compare both indices, each verdict and the presence of a failure
reason, including reordered, repeated and empty key lists.

## Parser limits

| Feature | COSE.NET | COSE.TS | COSE.PY | COSE.RS | COSE.GO | Vectors |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `maxDepth` | Pass · 8 | Pass · 8 | Pass · 8 | Pass · 8 | Pass · 8 | [limits](../vectors/cose-limits.json) |
| `maxItems` | Pass · 8 | Pass · 8 | Pass · 8 | Pass · 8 | Pass · 8 | [limits](../vectors/cose-limits.json) |
| `maxMessageBytes` | Pass · 8 | Pass · 8 | Pass · 8 | Pass · 8 | Pass · 8 | [limits](../vectors/cose-limits.json) |
| `maxRecipientDepth` | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | [limits](../vectors/cose-limits.json) |
| `maxRecipients` | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | [limits](../vectors/cose-limits.json) |
| `maxSignatures` | Pass · 12 | Pass · 12 | Pass · 12 | Pass · 12 | Pass · 12 | [limits](../vectors/cose-limits.json) |
| `maxStringBytes` | Pass · 24 | Pass · 24 | Pass · 24 | Pass · 24 | Pass · 24 | [limits](../vectors/cose-limits.json) |

## Signatures

| Feature | COSE.NET | COSE.TS | COSE.PY | COSE.RS | COSE.GO | Vectors |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `ES256` | Pass · 36 | Pass · 36 | Pass · 36 | Pass · 36 | Pass · 36 | [sign](../vectors/cose-sign.json) |
| `ES256K` | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | [sign](../vectors/cose-sign.json) |
| `ES384` | Pass · 12 | Pass · 12 | Pass · 12 | Pass · 12 | Pass · 12 | [sign](../vectors/cose-sign.json) |
| `ES512` | Pass · 8 | Pass · 8 | Pass · 8 | Pass · 8 | Pass · 8 | [sign](../vectors/cose-sign.json) |
| `ESB256` | Pass · 12 | Pass · 12 | Pass · 12 | Pass · 12 | Pass · 12 | [sign](../vectors/cose-sign.json) |
| `ESB320` | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | [sign](../vectors/cose-sign.json) |
| `ESB384` | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | [sign](../vectors/cose-sign.json) |
| `ESB512` | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | [sign](../vectors/cose-sign.json) |
| `ESP256` | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | [sign](../vectors/cose-sign.json) |
| `ESP384` | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | [sign](../vectors/cose-sign.json) |
| `ESP512` | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | [sign](../vectors/cose-sign.json) |
| `Ed25519` | Pass · 8 | Pass · 8 | Pass · 8 | Pass · 8 | Pass · 8 | [sign](../vectors/cose-sign.json) |
| `Ed448` | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | [sign](../vectors/cose-sign.json) |
| `EdDSA` | Pass · 8 | Pass · 8 | Pass · 8 | Pass · 8 | Pass · 8 | [sign](../vectors/cose-sign.json) |
| `ML-DSA-44` | Pass · 8 | Pass · 8 | Pass · 8 | Pass · 8 | Pass · 8 | [sign](../vectors/cose-sign.json) |
| `ML-DSA-44-Ed25519` | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | [sign](../vectors/cose-sign.json) |
| `ML-DSA-65` | Pass · 8 | Pass · 8 | Pass · 8 | Pass · 8 | Pass · 8 | [sign](../vectors/cose-sign.json) |
| `ML-DSA-87` | Pass · 12 | Pass · 12 | Pass · 12 | Pass · 12 | Pass · 12 | [sign](../vectors/cose-sign.json) |
| `PS256` | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | [sign](../vectors/cose-sign.json) |
| `PS384` | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | [sign](../vectors/cose-sign.json) |
| `PS512` | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | [sign](../vectors/cose-sign.json) |
| `RS256` | Pass · 8 | Pass · 8 | Pass · 8 | Pass · 8 | Pass · 8 | [sign](../vectors/cose-sign.json) |
| `RS384` | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | [sign](../vectors/cose-sign.json) |
| `RS512` | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | [sign](../vectors/cose-sign.json) |

## Authentication and encryption

| Feature | COSE.NET | COSE.TS | COSE.PY | COSE.RS | COSE.GO | Vectors |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `A128GCM` | Pass · 79 | Pass · 79 | Pass · 79 | Pass · 79 | Pass · 79 | [ecdh](../vectors/cose-ecdh.json), [encrypt](../vectors/cose-encrypt.json) |
| `A192GCM` | Pass · 8 | Pass · 8 | Pass · 8 | Pass · 8 | Pass · 8 | [ecdh](../vectors/cose-ecdh.json), [encrypt](../vectors/cose-encrypt.json) |
| `A256GCM` | Pass · 29 | Pass · 29 | Pass · 29 | Pass · 29 | Pass · 29 | [ecdh](../vectors/cose-ecdh.json), [encrypt](../vectors/cose-encrypt.json) |
| `ChaCha20/Poly1305` | Pass · 18 | Pass · 18 | Pass · 18 | Pass · 18 | Pass · 18 | [ecdh](../vectors/cose-ecdh.json), [encrypt](../vectors/cose-encrypt.json) |
| `HMAC 256/256` | Pass · 34 | Pass · 34 | Pass · 34 | Pass · 34 | Pass · 34 | [encrypt](../vectors/cose-encrypt.json), [mac0](../vectors/cose-mac0.json) |
| `HMAC 256/64` | Pass · 12 | Pass · 12 | Pass · 12 | Pass · 12 | Pass · 12 | [encrypt](../vectors/cose-encrypt.json), [mac0](../vectors/cose-mac0.json) |
| `HMAC 384/384` | Pass · 8 | Pass · 8 | Pass · 8 | Pass · 8 | Pass · 8 | [ecdh](../vectors/cose-ecdh.json), [mac0](../vectors/cose-mac0.json) |
| `HMAC 512/512` | Pass · 11 | Pass · 11 | Pass · 11 | Pass · 11 | Pass · 11 | [ecdh](../vectors/cose-ecdh.json), [mac0](../vectors/cose-mac0.json) |

## Recipient algorithms

| Feature | COSE.NET | COSE.TS | COSE.PY | COSE.RS | COSE.GO | Vectors |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `A128KW` | Pass · 8 | Pass · 8 | Pass · 8 | Pass · 8 | Pass · 8 | [encrypt](../vectors/cose-encrypt.json) |
| `A192KW` | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | [encrypt](../vectors/cose-encrypt.json) |
| `A256KW` | Pass · 18 | Pass · 18 | Pass · 18 | Pass · 18 | Pass · 18 | [encrypt](../vectors/cose-encrypt.json) |
| `ECDH-ES + A128KW` | Pass · 13 | Pass · 13 | Pass · 13 | Pass · 13 | Pass · 13 | [ecdh](../vectors/cose-ecdh.json) |
| `ECDH-ES + A192KW` | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | [ecdh](../vectors/cose-ecdh.json) |
| `ECDH-ES + A256KW` | Pass · 11 | Pass · 11 | Pass · 11 | Pass · 11 | Pass · 11 | [ecdh](../vectors/cose-ecdh.json) |
| `ECDH-ES + HKDF-256` | Pass · 63 | Pass · 63 | Pass · 63 | Pass · 63 | Pass · 63 | [ecdh](../vectors/cose-ecdh.json) |
| `ECDH-ES + HKDF-512` | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | Pass · 4 | [ecdh](../vectors/cose-ecdh.json) |
| `direct` | Pass · 13 | Pass · 13 | Pass · 13 | Pass · 13 | Pass · 13 | [encrypt](../vectors/cose-encrypt.json) |
