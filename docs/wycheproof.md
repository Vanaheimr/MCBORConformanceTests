# Wycheproof vectors

[Wycheproof](https://github.com/C2SP/wycheproof) collects test vectors for known
mistakes in cryptographic code: edge cases of the arithmetic, wrong lengths,
invalid encodings and points that are not on the curve. It is pinned as the
submodule `libs/wycheproof`, and its files stay unchanged.

## Running

```sh
npm ci --prefix libs/COSE.TS
npm run wycheproof
```

Local runs on 16 processor threads took between two and four minutes, including
the build of the runners. The run is separate from `npm test`. CI runs both. The results are in
`results/wycheproof/report.md` and `report.json`.

## What is tested

| Operation | Algorithms |
| --- | --- |
| Verify | ECDSA on P-256, P-384, P-521, secp256k1 and the four brainpool curves of RFC 9864, Ed25519, Ed448, RSASSA-PKCS1-v1_5 and RSASSA-PSS from 2048 bits, ML-DSA-44, -65 and -87 |
| Sign | RSASSA-PKCS1-v1_5, and ML-DSA with 32 zero bytes as randomness. The signature has to match byte for byte. |
| Key agreement | ECDH on the same eight curves, X25519 and X448. The secret has to match byte for byte. |

The vectors sign bare messages. A COSE signature covers a `Sig_structure`, so
they cannot be turned into COSE messages without the private keys. The runners
therefore call the signature and key agreement functions of each library. Every
key is passed as an encoded `COSE_Key`, so reading it is tested too.

Not tested here: AES-GCM, AES key wrap, ChaCha20-Poly1305, HMAC and HKDF.

## Verdicts

| Wycheproof | Pass |
| --- | --- |
| `valid` | The library accepts, or produces the expected bytes. |
| `invalid` | The library refuses. |
| `acceptable` | Either. Wrong bytes still fail. |

An internal error never passes, not even for an `invalid` case.

[wycheproof-expected.json](../compare/wycheproof-expected.json) holds three things.
The run fails if the last two change:

- `known`: deviations with their reader, cases, observation and reason. Any
  other deviation fails the run. An entry that no longer applies is reported.
  See [finding 39](../FINDINGS.md#39-what-wycheproof-found-added-2026-12-28).
- `choices`: how many `acceptable` cases each library accepts.
- `selection`: how many cases of each file are used, and why others are skipped.

After reviewing a change, write the last two with:

```sh
node compare/wycheproof.mjs --skip-run --write
```

Cases are skipped if COSE has no counterpart for them, such as an ML-DSA context
or unusual ASN.1 encodings of a public key, or if an earlier case has the same input.
