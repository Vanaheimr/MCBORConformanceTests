# COSE and MetrologicalCBOR dependencies

Source versions, direct runtime requirements and pinned npm versions. NuGet versions come from central package properties. Rust and Python ranges describe the manifests. The [repository map](architecture.md) explains runner overrides.

| Project | Version | Target | Direct dependencies |
| --- | --- | --- | --- |
| MCBORConformanceTests | private | Node.js `>=24.11.0` | `@axe-core/playwright` `^4.14.1` → `4.14.1`<br>`@playwright/test` `^1.66.1` → `1.66.1`<br>`@vanaheimr/metrological-cbor` `^0.16.0` → `0.16.0`<br>`ajv` `^8.21.0` → `8.21.0` |
| TypeScript runner | private | Node.js `>=24.11.0` | `tsx` `^4.20.3` → `4.23.18` |
| [COSE.GO](../libs/COSE.GO) | 0.1.0 | Go `>=1.26.0` | `github.com/Vanaheimr/MetrologicalCBOR.GO` `v0.0.0-20270101222401-da471d69720c`<br>`github.com/cloudflare/circl` `v1.6.5`<br>`golang.org/x/crypto` `v0.62.0` |
| [COSE.NET](../libs/COSE.NET) | 0.1.0 | `net11.0` | `BouncyCastle.Cryptography` `2.7.0`<br>`org.GraphDefined.Vanaheimr.MetrologicalCBOR` `0.1.0` (when `'$(UseMetrologicalCBORPackage)' == 'true'`)<br>`MetrologicalCBOR.NET` |
| [COSE.PY](../libs/COSE.PY) | 0.1.0 | Python `>=3.10` | `cryptography>=51.0` |
| [COSE.RS](../libs/COSE.RS) | 0.1.0 | Rust `1.89` | `metrological-cbor` `MetrologicalCBOR.RS (master)`<br>`sha2` `0.11`<br>`hmac` `0.13`<br>`hkdf` `0.13`<br>`aes-gcm` `0.11`<br>`aes-kw` `0.3`<br>`chacha20poly1305` `0.11`<br>`ed25519-dalek` `3`<br>`x25519-dalek` `3`<br>`ed448-goldilocks-plus` `0.18`<br>`fips204` `0.5`<br>`ecdsa` `0.17.1`<br>`elliptic-curve` `0.14`<br>`rfc6979` `0.6`<br>`p256` `0.14`<br>`p384` `0.14`<br>`p521` `0.14.1`<br>`k256` `0.14`<br>`bp256` `0.14`<br>`bp384` `0.14`<br>`num-bigint` `0.5`<br>`num-traits` `0.2`<br>`subtle` `2`<br>`zeroize` `1` |
| [COSE.TS](../libs/COSE.TS) | 0.21.0 | Node.js `>=24.11.0` | `@noble/ciphers` `^2.4.0` → `2.5.0`<br>`@noble/curves` `^2.4.0` → `2.5.2`<br>`@noble/hashes` `^2.4.0` → `2.5.1`<br>`@noble/post-quantum` `^0.8.0` → `0.8.2`<br>`@vanaheimr/metrological-cbor` `^0.16.0` → `0.16.0` |
| [MetrologicalCBOR.GO](../libs/MetrologicalCBOR.GO) | 0.1.0 | Go `>=1.24` | — |
| [MetrologicalCBOR.NET](../libs/MetrologicalCBOR.NET) | 0.1.0 | `net11.0` | `Newtonsoft.Json` `13.0.4` |
| [MetrologicalCBOR.PY](../libs/MetrologicalCBOR.PY) | 0.1.0 | Python `>=3.10` | — |
| [MetrologicalCBOR.RS](../libs/MetrologicalCBOR.RS) | 0.1.0 | Rust `1.75` | — |
| [MetrologicalCBOR.TS](../libs/MetrologicalCBOR.TS) | 0.16.0 | Node.js `>=24.11.0` | — |
| [MetrologicalCBORValidator](../libs/MetrologicalCBORValidator) | 1.0.0 | Node.js `>=24.11.0` | `@vanaheimr/cose` `^0.21.0` → `0.21.0`<br>`@vanaheimr/metrological-cbor` `^0.16.0` → `0.16.0` |
| [specification](../libs/specification) | Whitepapers | Test input | — |
| [wycheproof](../libs/wycheproof) | Wycheproof | Test input | — |

Regenerate the project table with `npm run docs:dependencies`. Run `npm run docs:resolved` after a full build for the installed versions in `results/dependencies.md`.
