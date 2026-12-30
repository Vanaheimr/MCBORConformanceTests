//! Protocol v1 conformance runner for MetrologicalCBOR.RS + COSE.RS.
//!
//! No expected output fields are read here.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;

use metrological_cbor::cbor::{
    decode as mcbor_decode, decode_with_options as mcbor_decode_with_options, encode as mcbor_encode,
    from_hex, to_hex_upper, CborValue, DecodeLimits,
};
use metrological_cbor::json::{
    from_json, from_json_with_options, to_json, to_json_with_options, ReadingMode, ToJsonOptions,
};
use metrological_cbor::model::canonical;
use metrological_cbor::registry::UnitRegistry;
use metrological_cbor::sha256::sha256_hex;
use metrological_cbor::text::{parse_tag, render_tag};
use metrological_cbor::BigInt;

use serde_json::{json, Map, Value};

use vanaheimr_cose::algorithm::{sign_with, verify_with};
use vanaheimr_cose::{
    decode_lenient, CoseParseLimits,
    ecdh_shared_secret, encode_preserve, header_label, int_label, kdf_context,
    key_wrap_algorithm_for, AlgorithmFamily, CertificateChainVerification, ChainValidationOptions,
    CoseAlgorithm, CoseCertificateChain, CoseCertificateHash, CoseCurve, CoseEncrypt, CoseEncrypt0,
    CoseError, CoseHeaders, CoseKey, CoseKeyParts, CoseMac, CoseMac0, CoseRecipient, CoseSign,
    CoseSign1, DecryptOptions, DigestAlgorithm, EcdhRecipientOptions, EncryptOptions,
    KdfContextParts, Mac0Options, Mac0VerifyOptions, MacOptions, MacVerifyOptions, PartyInfo,
    PartyNonce, RecipientOptions, RsaOtherPrime, RsaPrivateKey, Sign1Options, UtcTimestamp,
    Verification, VerifyOptions, X509Certificate,
};

fn ok_empty() -> Value {
    json!({ "status": "ok" })
}

fn ok_hex(bytes: &[u8]) -> Value {
    json!({ "status": "ok", "hex": to_hex_upper(bytes) })
}

fn ok_text(text: impl Into<String>) -> Value {
    json!({ "status": "ok", "text": text.into() })
}

fn ok_json(json_str: impl Into<String>) -> Value {
    json!({ "status": "ok", "json": json_str.into() })
}

fn ok_verification(v: &Verification) -> Value {
    match v {
        Verification::Verified => json!({ "status": "ok", "verified": true }),
        Verification::NotVerified { reason } => {
            json!({ "status": "ok", "verified": false, "reason": reason })
        }
    }
}

fn ok_chain_verification(v: &CertificateChainVerification) -> Value {
    match v {
        CertificateChainVerification::Verified { signer } => {
            json!({ "status": "ok", "verified": true, "text": signer.subject.format_dn() })
        }
        CertificateChainVerification::NotVerified { reason } => {
            json!({ "status": "ok", "verified": false, "reason": reason })
        }
    }
}

fn rejected(phase: &str, message: impl Into<String>) -> Value {
    json!({ "status": "rejected", "phase": phase, "message": message.into() })
}

fn error_val(message: impl Into<String>) -> Value {
    json!({ "status": "error", "message": message.into() })
}

fn capture<F>(phase: Option<&str>, f: F) -> Value
where
    F: FnOnce() -> Result<Value, CoseError>,
{
    match f() {
        Ok(v) => v,
        Err(e) => match phase {
            Some(p) => rejected(p, e.message()),
            None => error_val(e.message()),
        },
    }
}

fn hex_bytes(s: &str) -> Result<Vec<u8>, CoseError> {
    from_hex(s).map_err(|e| CoseError::new(format!("invalid hex: {e}")))
}

fn opt_bytes(case: &Map<String, Value>, field: &str) -> Result<Option<Vec<u8>>, CoseError> {
    match case.get(field).and_then(Value::as_str) {
        Some(h) => Ok(Some(hex_bytes(h)?)),
        None => Ok(None),
    }
}

fn req_str<'a>(case: &'a Map<String, Value>, field: &str) -> Result<&'a str, CoseError> {
    case.get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| CoseError::new(format!("missing string field '{field}'")))
}

// ------------------------------------------------------------------ Corpus --

struct Corpus {
    validate_at: UtcTimestamp,
    certificates: BTreeMap<String, String>,
    private_keys: BTreeMap<String, Value>,
}

impl Corpus {
    fn load(dir: &Path) -> Result<Self, CoseError> {
        let path = dir.join("cose-x509-corpus.json");
        let raw = fs::read_to_string(&path).map_err(|e| {
            CoseError::new(format!("failed to read corpus {}: {e}", path.display()))
        })?;
        let doc: Value = serde_json::from_str(&raw)
            .map_err(|e| CoseError::new(format!("invalid corpus JSON: {e}")))?;
        let obj = doc
            .as_object()
            .ok_or_else(|| CoseError::new("corpus must be an object"))?;
        let validate_at = UtcTimestamp::parse_iso8601(req_str(obj, "validateAt")?)?;
        let mut certificates = BTreeMap::new();
        if let Some(certs) = obj.get("certificates").and_then(Value::as_object) {
            for (k, v) in certs {
                if let Some(s) = v.as_str() {
                    certificates.insert(k.clone(), s.to_string());
                }
            }
        }
        let mut private_keys = BTreeMap::new();
        if let Some(pks) = obj.get("privateKeys").and_then(Value::as_object) {
            for (k, v) in pks {
                private_keys.insert(k.clone(), v.clone());
            }
        }
        Ok(Self {
            validate_at,
            certificates,
            private_keys,
        })
    }

    fn certificate(&self, name: &str) -> Result<X509Certificate, CoseError> {
        let hex = self.certificates.get(name).ok_or_else(|| {
            CoseError::new(format!("The certificate corpus holds no certificate '{name}'!"))
        })?;
        X509Certificate::parse(&hex_bytes(hex)?)
    }

    fn private_key(&self, name: &str) -> Result<CoseKey, CoseError> {
        let entry = self
            .private_keys
            .get(name)
            .and_then(Value::as_object)
            .ok_or_else(|| {
                CoseError::new(format!(
                    "The certificate corpus holds no private key for '{name}'!"
                ))
            })?;
        let alg_name = req_str(entry, "algorithm")?;
        if let Some(rsa_val) = entry.get("keyRsa").and_then(Value::as_object) {
            rsa_key_of(rsa_val, alg_name, None)
        } else {
            let curve_name = entry.get("curve").and_then(Value::as_str);
            let d_hex = req_str(entry, "keyD")?;
            key_of(curve_name, d_hex, alg_name, None)
        }
    }
}

// ------------------------------------------------------------------ Key builders --

fn key_of(
    curve_name: Option<&str>,
    d_hex: &str,
    algorithm_name: &str,
    kid_hex: Option<&str>,
) -> Result<CoseKey, CoseError> {
    let algorithm = CoseAlgorithm::from_name(algorithm_name)
        .ok_or_else(|| CoseError::new(format!("unknown algorithm '{algorithm_name}'")))?;
    let parts = CoseKeyParts {
        algorithm: Some(algorithm),
        key_identifier: match kid_hex {
            Some(h) => Some(hex_bytes(h)?),
            None => None,
        },
        ..Default::default()
    };
    if matches!(
        algorithm.family(),
        AlgorithmFamily::Mldsa | AlgorithmFamily::Composite
    ) {
        return CoseKey::from_akp_seed(algorithm, &hex_bytes(d_hex)?, parts);
    }
    let cname = curve_name.ok_or_else(|| {
        CoseError::new(format!("the algorithm '{algorithm_name}' needs a curve"))
    })?;
    let curve = CoseCurve::from_name(cname)
        .ok_or_else(|| CoseError::new(format!("unknown curve '{cname}'")))?;
    CoseKey::from_private_scalar(curve, &hex_bytes(d_hex)?, parts)
}

fn rsa_key_of(
    obj: &Map<String, Value>,
    algorithm_name: &str,
    kid_hex: Option<&str>,
) -> Result<CoseKey, CoseError> {
    let algorithm = CoseAlgorithm::from_name(algorithm_name)
        .ok_or_else(|| CoseError::new(format!("unknown algorithm '{algorithm_name}'")))?;
    let mut other = Vec::new();
    if let Some(arr) = obj.get("other").and_then(Value::as_array) {
        for item in arr {
            let m = item
                .as_object()
                .ok_or_else(|| CoseError::new("RSA other prime entry must be an object"))?;
            other.push(RsaOtherPrime {
                r: hex_bytes(req_str(m, "r_i")?)?,
                d: hex_bytes(req_str(m, "d_i")?)?,
                t: hex_bytes(req_str(m, "t_i")?)?,
            });
        }
    }
    let rsa = RsaPrivateKey {
        n: hex_bytes(req_str(obj, "n")?)?,
        e: hex_bytes(req_str(obj, "e")?)?,
        d: hex_bytes(req_str(obj, "d")?)?,
        p: hex_bytes(req_str(obj, "p")?)?,
        q: hex_bytes(req_str(obj, "q")?)?,
        dp: hex_bytes(req_str(obj, "dP")?)?,
        dq: hex_bytes(req_str(obj, "dQ")?)?,
        q_inv: hex_bytes(req_str(obj, "qInv")?)?,
        other,
    };
    CoseKey::from_rsa_private_key(
        &rsa,
        CoseKeyParts {
            algorithm: Some(algorithm),
            key_identifier: match kid_hex {
                Some(h) => Some(hex_bytes(h)?),
                None => None,
            },
            ..Default::default()
        },
    )
}

fn primary_key(case: &Map<String, Value>) -> Result<CoseKey, CoseError> {
    let alg = req_str(case, "algorithm")?;
    let kid = case.get("keyIdentifier").and_then(Value::as_str);
    if let Some(rsa) = case.get("keyRsa").and_then(Value::as_object) {
        rsa_key_of(rsa, alg, kid)
    } else {
        key_of(
            case.get("curve").and_then(Value::as_str),
            req_str(case, "keyD")?,
            alg,
            kid,
        )
    }
}

fn secondary_key(case: &Map<String, Value>) -> Result<CoseKey, CoseError> {
    let alg = req_str(case, "algorithm2")?;
    let kid = case.get("keyIdentifier2").and_then(Value::as_str);
    key_of(
        case.get("curve2").and_then(Value::as_str),
        req_str(case, "keyD2")?,
        alg,
        kid,
    )
}

fn symmetric_key_of(
    key_hex: &str,
    alg_name: Option<&str>,
    kid_hex: Option<&str>,
) -> Result<CoseKey, CoseError> {
    let algorithm = match alg_name {
        Some(name) => Some(
            CoseAlgorithm::from_name(name)
                .ok_or_else(|| CoseError::new(format!("Unknown algorithm '{name}'")))?,
        ),
        None => None,
    };
    CoseKey::from_symmetric_key(
        &hex_bytes(key_hex)?,
        CoseKeyParts {
            algorithm,
            key_identifier: match kid_hex {
                Some(h) => Some(hex_bytes(h)?),
                None => None,
            },
            ..Default::default()
        },
    )
}

fn ecdh_key_of(
    curve_name: &str,
    key_hex: &str,
    kid_hex: Option<&str>,
) -> Result<CoseKey, CoseError> {
    let curve = CoseCurve::from_name(curve_name)
        .ok_or_else(|| CoseError::new(format!("Unknown curve '{curve_name}'")))?;
    CoseKey::from_private_scalar(
        curve,
        &hex_bytes(key_hex)?,
        CoseKeyParts {
            key_identifier: match kid_hex {
                Some(h) => Some(hex_bytes(h)?),
                None => None,
            },
            ..Default::default()
        },
    )
}

fn parse_party(val: Option<&Value>) -> Result<Option<PartyInfo>, CoseError> {
    let Some(obj) = val.and_then(Value::as_object) else {
        return Ok(None);
    };
    let identity = opt_bytes(obj, "identity")?;
    let nonce = match obj.get("nonce") {
        None | Some(Value::Null) => None,
        Some(Value::Number(n)) => Some(PartyNonce::Int(
            n.as_i64()
                .ok_or_else(|| CoseError::new("Party nonce integer out of range"))?,
        )),
        Some(Value::String(s)) => Some(PartyNonce::Bytes(hex_bytes(s)?)),
        _ => return Err(CoseError::new("Invalid party nonce type")),
    };
    let other = opt_bytes(obj, "other")?;
    Ok(Some(PartyInfo {
        identity,
        nonce,
        other,
    }))
}

fn is_ecdh_entry(entry: &Map<String, Value>) -> bool {
    entry
        .get("algorithm")
        .and_then(Value::as_str)
        .is_some_and(|a| a.starts_with("ECDH-ES"))
}

fn cert_of_entry(entry: Option<&Map<String, Value>>) -> Result<Option<X509Certificate>, CoseError> {
    let Some(e) = entry else {
        return Ok(None);
    };
    match e.get("certificate").and_then(Value::as_str) {
        Some(h) => Ok(Some(X509Certificate::parse(&hex_bytes(h)?)?)),
        None => Ok(None),
    }
}

fn ecdh_parties(entry: &Map<String, Value>) -> Result<(CoseKey, CoseKey), CoseError> {
    let curve = req_str(entry, "curve")?;
    let recipient = ecdh_key_of(
        curve,
        req_str(entry, "key")?,
        entry.get("keyIdentifier").and_then(Value::as_str),
    )?
    .public_key()?;
    let ephemeral = ecdh_key_of(curve, req_str(entry, "ephemeral")?, None)?;
    Ok((recipient, ephemeral))
}

fn opening_key_of(entry: &Map<String, Value>) -> Result<CoseKey, CoseError> {
    if is_ecdh_entry(entry) {
        ecdh_key_of(
            req_str(entry, "curve")?,
            req_str(entry, "key")?,
            entry.get("keyIdentifier").and_then(Value::as_str),
        )
    } else {
        symmetric_key_of(req_str(entry, "key")?, None, None)
    }
}

// ------------------------------------------------------------------ MCBOR suites --

fn parse_text_check(text: &str) -> Value {
    let reg = UnitRegistry::standard();
    match parse_tag(text, reg) {
        Ok(val) => match mcbor_encode(&val) {
            Ok(bytes) => ok_hex(&bytes),
            Err(e) => error_val(e.to_string()),
        },
        Err(e) => rejected("parse", e.to_string()),
    }
}

fn convert_json_check(text: &str, mode: ReadingMode) -> Value {
    let reg = UnitRegistry::standard();
    match from_json_with_options(text, mode, &DecodeLimits::DEFAULT, reg) {
        Ok(bytes) => ok_hex(&bytes),
        Err(e) => rejected("toCbor", e.to_string()),
    }
}

fn run_mcbor_suite(suite: &str, case: &Map<String, Value>, checks: &mut Map<String, Value>) {
    let reg = UnitRegistry::standard();
    match suite {
        "values" | "coverage-factors" => {
            let res: Result<(), String> = (|| {
                let hex = case.get("hex").and_then(Value::as_str).ok_or("missing hex")?;
                let data = from_hex(hex)?;
                let decoded = mcbor_decode_with_options(&data, &DecodeLimits::DEFAULT, true)
                    .map_err(|e| e.to_string())?;
                let reading = canonical(&decoded, reg).map_err(|e| e.to_string())?;
                let reencoded = mcbor_encode(&reading).map_err(|e| e.to_string())?;
                let formatted = render_tag(&reading, reg).map_err(|e| e.to_string())?;
                checks.insert("decode".to_string(), ok_empty());
                checks.insert("reencode".to_string(), ok_hex(&reencoded));
                checks.insert("format".to_string(), ok_text(formatted));
                if let Some(text) = case.get("text").and_then(Value::as_str) {
                    checks.insert("parse".to_string(), parse_text_check(text));
                }
                if let Some(arr) = case.get("parseTexts").and_then(Value::as_array) {
                    for (i, entry) in arr.iter().enumerate() {
                        let text = entry
                            .as_object()
                            .and_then(|o| o.get("text"))
                            .and_then(Value::as_str)
                            .ok_or("missing parseTexts text")?;
                        checks.insert(format!("parse:{i}"), parse_text_check(text));
                    }
                }
                Ok(())
            })();
            if let Err(e) = res {
                checks.insert("runner".to_string(), error_val(e));
            }
        }
        "values-invalid" => {
            if let Some(hex) = case.get("hex").and_then(Value::as_str) {
                let obs = match from_hex(hex) {
                    Ok(data) => match mcbor_decode_with_options(&data, &DecodeLimits::DEFAULT, true)
                        .and_then(|d| canonical(&d, reg))
                    {
                        Ok(_) => ok_empty(),
                        Err(e) => rejected("decode", e.to_string()),
                    },
                    Err(e) => error_val(e),
                };
                checks.insert("decode".to_string(), obs);
            }
            if let Some(text) = case.get("text").and_then(Value::as_str) {
                checks.insert("parse".to_string(), parse_text_check(text));
            }
        }
        "parse-texts" => {
            if let Some(text) = case.get("text").and_then(Value::as_str) {
                checks.insert("parse".to_string(), parse_text_check(text));
            } else {
                checks.insert("parse".to_string(), error_val("missing text"));
            }
        }
        "default-encoding" => {
            let obs = match case.get("text").and_then(Value::as_str) {
                Some(text) => match parse_tag(text, reg).and_then(|t| mcbor_encode(&t)) {
                    Ok(bytes) => ok_hex(&bytes),
                    Err(e) => error_val(e.to_string()),
                },
                None => error_val("missing text"),
            };
            checks.insert("defaultEncoding".to_string(), obs);
        }
        "cbor-robustness" => {
            let obs = match case.get("hex").and_then(Value::as_str) {
                Some(hex) => match from_hex(hex) {
                    Ok(data) => match mcbor_decode(&data) {
                        Ok(item) => match mcbor_encode(&item) {
                            Ok(bytes) => ok_hex(&bytes),
                            Err(e) => error_val(e.to_string()),
                        },
                        Err(e) => rejected("decode", e.to_string()),
                    },
                    Err(e) => error_val(e),
                },
                None => error_val("missing hex"),
            };
            checks.insert("decode".to_string(), obs);
        }
        "default-readings" => {
            let obs = match case.get("json").and_then(Value::as_str) {
                Some(j) => match from_json(j) {
                    Ok(bytes) => ok_hex(&bytes),
                    Err(e) => error_val(e.to_string()),
                },
                None => error_val("missing json"),
            };
            checks.insert("defaultReadings".to_string(), obs);
        }
        "json-to-cbor" => {
            if let Some(j) = case.get("json").and_then(Value::as_str) {
                checks.insert("toCbor".to_string(), convert_json_check(j, ReadingMode::Auto));
            } else {
                checks.insert("toCbor".to_string(), error_val("missing json"));
            }
        }
        "json-limits" => {
            let result = (|| -> Result<Value, String> {
                let hex = case.get("cborHex").and_then(Value::as_str).ok_or("missing cborHex")?;
                let item = mcbor_decode(&from_hex(hex)?).map_err(|e| e.to_string())?;
                let options = ToJsonOptions {
                    max_output_length: case.get("maxOutputLength").and_then(Value::as_u64)
                        .and_then(|n| usize::try_from(n).ok()).ok_or("invalid maxOutputLength")?,
                    ..Default::default()
                };
                match to_json_with_options(&item, &options, reg) {
                    Ok(text) => Ok(ok_json(text)),
                    Err(e) if e.code == metrological_cbor::ErrorCode::JsonLimit => {
                        let mut result = rejected("toJson", e.to_string());
                        result["code"] = Value::from("ERR_JSON_LIMIT_EXCEEDED");
                        Ok(result)
                    }
                    Err(e) => Err(e.to_string()),
                }
            })();
            checks.insert("toJson".to_string(), result.unwrap_or_else(error_val));
        }
        "documents" | "json-tags" | "json-escapes" => {
            if suite == "json-escapes"
                && case.get("direction").and_then(Value::as_str) == Some("read")
            {
                if let Some(j) = case.get("json").and_then(Value::as_str) {
                    checks.insert("toCbor".to_string(), convert_json_check(j, ReadingMode::Auto));
                } else {
                    checks.insert("toCbor".to_string(), error_val("missing json"));
                }
            } else if let Some(hex) = case.get("cborHex").and_then(Value::as_str) {
                match from_hex(hex) {
                    Ok(data) => match mcbor_decode(&data).and_then(|item| to_json(&item)) {
                        Ok(json_text) => {
                            checks.insert("toJson".to_string(), ok_json(json_text.clone()));
                            checks.insert(
                                "roundtrip".to_string(),
                                convert_json_check(&json_text, ReadingMode::Auto),
                            );
                        }
                        Err(e) => {
                            checks.insert("toJson".to_string(), rejected("toJson", e.to_string()));
                        }
                    },
                    Err(e) => {
                        checks.insert("toJson".to_string(), error_val(e));
                    }
                }
            } else {
                checks.insert("toJson".to_string(), error_val("missing cborHex"));
            }
        }
        other => {
            checks.insert("runner".to_string(), error_val(format!("unsupported suite {other}")));
        }
    }
}

// ------------------------------------------------------------------ COSE suites --

fn run_cose_sign(case: &Map<String, Value>, checks: &mut Map<String, Value>) {
    let key = match primary_key(case) {
        Ok(k) => k,
        Err(e) => {
            checks.insert("message".to_string(), error_val(e.message()));
            return;
        }
    };
    let payload = match req_str(case, "payload").and_then(hex_bytes) {
        Ok(p) => p,
        Err(e) => {
            checks.insert("message".to_string(), error_val(e.message()));
            return;
        }
    };
    let external_aad = match opt_bytes(case, "externalAad") {
        Ok(a) => a,
        Err(e) => {
            checks.insert("message".to_string(), error_val(e.message()));
            return;
        }
    };
    let detach_payload = case.get("detached").and_then(Value::as_bool) == Some(true);
    let tagged = case.get("tagged").and_then(Value::as_bool) != Some(false);
    let options = Sign1Options {
        external_aad: external_aad.as_deref(),
        detach_payload,
        tagged,
        ..Default::default()
    };

    checks.insert(
        "thumbprint".to_string(),
        capture(None, || Ok(ok_hex(&key.thumbprint(DigestAlgorithm::Sha256)?))),
    );

    let shape = case.get("shape").and_then(Value::as_str).unwrap_or("");
    match shape {
        "sign1" | "sign1-app-algorithm" => {
            let msg = if shape == "sign1" {
                CoseSign1::sign(&payload, &key, &options)
            } else {
                CoseSign1::sign_with_application_algorithm(&payload, &key, &options)
            };
            match msg {
                Ok(message) => {
                    let effective_payload = message.payload.as_deref().unwrap_or(&payload);
                    checks.insert(
                        "toBeSigned".to_string(),
                        capture(None, || {
                            Ok(ok_hex(&CoseSign1::to_be_signed_bytes(
                                &message.protected_header_bytes,
                                effective_payload,
                                external_aad.as_deref(),
                            )?))
                        }),
                    );
                    checks.insert("signature".to_string(), ok_hex(&message.signature));
                    checks.insert(
                        "message".to_string(),
                        capture(None, || Ok(ok_hex(&message.to_bytes()?))),
                    );
                }
                Err(e) => {
                    checks.insert("message".to_string(), error_val(e.message()));
                }
            }
        }
        "sign" => {
            let res: Result<(), CoseError> = (|| {
                let second = secondary_key(case)?;
                let message = CoseSign::sign(&payload, &key, &options)?.add_signature(
                    &second,
                    &options,
                    if detach_payload { Some(&payload) } else { None },
                )?;
                let det = if detach_payload { Some(payload.as_slice()) } else { None };
                checks.insert(
                    "toBeSigned".to_string(),
                    capture(None, || {
                        Ok(ok_hex(&message.to_be_signed(
                            &message.signatures[0],
                            external_aad.as_deref(),
                            det,
                        )?))
                    }),
                );
                checks.insert(
                    "toBeSigned2".to_string(),
                    capture(None, || {
                        Ok(ok_hex(&message.to_be_signed(
                            &message.signatures[1],
                            external_aad.as_deref(),
                            det,
                        )?))
                    }),
                );
                checks.insert(
                    "signature".to_string(),
                    ok_hex(&message.signatures[0].signature),
                );
                checks.insert(
                    "signature2".to_string(),
                    ok_hex(&message.signatures[1].signature),
                );
                checks.insert(
                    "message".to_string(),
                    capture(None, || Ok(ok_hex(&message.to_bytes()?))),
                );
                checks.insert(
                    "thumbprint2".to_string(),
                    capture(None, || Ok(ok_hex(&second.thumbprint(DigestAlgorithm::Sha256)?))),
                );
                Ok(())
            })();
            if let Err(e) = res {
                checks.insert("message".to_string(), error_val(e.message()));
            }
        }
        "countersign" => {
            let res: Result<(), CoseError> = (|| {
                let second = secondary_key(case)?;
                let signed = CoseSign1::sign(&payload, &key, &options)?;
                let det = if detach_payload { Some(payload.as_slice()) } else { None };
                let message = signed.add_countersignature(&second, &options, det)?;
                let cs = message.countersignatures()?;
                let effective_payload = signed.payload.as_deref().unwrap_or(&payload);
                checks.insert(
                    "toBeSigned".to_string(),
                    capture(None, || {
                        Ok(ok_hex(&CoseSign1::to_be_signed_bytes(
                            &signed.protected_header_bytes,
                            effective_payload,
                            external_aad.as_deref(),
                        )?))
                    }),
                );
                checks.insert(
                    "toBeSigned2".to_string(),
                    capture(None, || {
                        Ok(ok_hex(&message.to_be_countersigned(
                            &cs[0],
                            external_aad.as_deref(),
                            det,
                        )?))
                    }),
                );
                checks.insert("signature".to_string(), ok_hex(&message.signature));
                checks.insert("signature2".to_string(), ok_hex(&cs[0].signature));
                checks.insert(
                    "message".to_string(),
                    capture(None, || Ok(ok_hex(&message.to_bytes()?))),
                );
                checks.insert(
                    "thumbprint2".to_string(),
                    capture(None, || Ok(ok_hex(&second.thumbprint(DigestAlgorithm::Sha256)?))),
                );
                Ok(())
            })();
            if let Err(e) = res {
                checks.insert("message".to_string(), error_val(e.message()));
            }
        }
        other => {
            checks.insert("message".to_string(), error_val(format!("unknown COSE shape '{other}'")));
        }
    }
}

fn run_cose_verify(case: &Map<String, Value>, checks: &mut Map<String, Value>) {
    let v = capture(None, || {
        let key = primary_key(case)?.public_key()?;
        let external_aad = opt_bytes(case, "externalAad")?;
        let detached = if case.get("detached").and_then(Value::as_bool) == Some(true) {
            Some(hex_bytes(req_str(case, "payload")?)?)
        } else {
            None
        };
        let options = VerifyOptions {
            external_aad: external_aad.as_deref(),
            detached_payload: detached.as_deref(),
            ..Default::default()
        };
        let message = hex_bytes(req_str(case, "message")?)?;
        let shape = req_str(case, "shape")?;

        match shape {
            "sign1" | "sign1-app-algorithm" => {
                let parsed = CoseSign1::parse_bytes(&message)?;
                Ok(ok_verification(&parsed.verify(&key, &options)))
            }
            "sign" => {
                let parsed = CoseSign::parse_bytes(&message)?;
                let second = secondary_key(case)?.public_key()?;
                if parsed.signatures.len() != 2 {
                    return Ok(json!({
                        "status": "ok",
                        "verified": false,
                        "reason": format!("expected 2 signatures, found {}", parsed.signatures.len())
                    }));
                }
                if let Some(probes) = case.get("pairBudgets").and_then(Value::as_array) {
                    for probe in probes {
                        let probe = probe
                            .as_object()
                            .ok_or_else(|| CoseError::new("invalid pair budget"))?;
                        let method = req_str(probe, "method")?;
                        let name = format!("pairs:{}", req_str(probe, "id")?);
                        let mut budget = options.clone();
                        if let Some(maximum) = probe.get("maximum") {
                            budget.max_verification_pairs = maximum
                                .as_u64()
                                .and_then(|n| usize::try_from(n).ok())
                                .ok_or_else(|| CoseError::new("invalid pair limit"))?;
                        }
                        if method == "details" {
                            let order = probe
                                .get("keyOrder")
                                .and_then(Value::as_array)
                                .ok_or_else(|| CoseError::new("missing key order"))?;
                            let mut keys = Vec::with_capacity(order.len());
                            for index in order {
                                keys.push(match index.as_u64() {
                                    Some(0) => key.clone(),
                                    Some(1) => second.clone(),
                                    _ => return Err(CoseError::new("invalid candidate index")),
                                });
                            }
                            let observation = match parsed.verify_signatures(&keys, &budget) {
                                Ok(rows) => {
                                    let matrix: Vec<_> = rows
                                        .iter()
                                        .map(|row| {
                                            let cells: Vec<_> = row
                                                .results
                                                .iter()
                                                .map(|cell| {
                                                    json!({
                                                        "keyIndex": cell.key_index, "verified": cell.verified,
                                                        "reason": cell.reason,
                                                    })
                                                })
                                                .collect();
                                            json!({ "signatureIndex": row.signature_index, "results": cells })
                                        })
                                        .collect();
                                    json!({ "status": "ok", "matrix": matrix })
                                }
                                Err(e) => json!({ "status": "ok", "verified": false, "reason": e.message() }),
                            };
                            checks.insert(name, observation);
                            continue;
                        }
                        let count = probe
                            .get("keys")
                            .and_then(Value::as_u64)
                            .filter(|n| (1..=2049).contains(n))
                            .ok_or_else(|| CoseError::new("invalid key count"))?;
                        let mut keys = vec![key.clone(); count as usize];
                        if keys.len() > 1 {
                            keys[1] = second.clone();
                        }
                        let result = match method {
                            "all" => parsed.verify_all(&keys, &budget),
                            "threshold" => parsed.verify_threshold(&keys, 1, &budget),
                            _ => return Err(CoseError::new("invalid verification method")),
                        };
                        checks.insert(name, ok_verification(&result));
                    }
                }
                let first = parsed.verify(&parsed.signatures[0], &key, &options);
                let other = parsed.verify(&parsed.signatures[1], &second, &options);
                if first.is_verified() && other.is_verified() {
                    Ok(json!({ "status": "ok", "verified": true }))
                } else {
                    let reasons: Vec<&str> = [first.reason(), other.reason()]
                        .into_iter()
                        .flatten()
                        .collect();
                    Ok(json!({
                        "status": "ok",
                        "verified": false,
                        "reason": reasons.join("; ")
                    }))
                }
            }
            "countersign" => {
                let parsed = CoseSign1::parse_bytes(&message)?;
                let second = secondary_key(case)?.public_key()?;
                let cs = parsed.countersignatures()?;
                if cs.len() != 1 {
                    return Ok(json!({
                        "status": "ok",
                        "verified": false,
                        "reason": format!("expected 1 countersignature, found {}", cs.len())
                    }));
                }
                let body = parsed.verify(&key, &options);
                let vouched = parsed.verify_countersignature(&cs[0], &second, &options);
                if body.is_verified() && vouched.is_verified() {
                    Ok(json!({ "status": "ok", "verified": true }))
                } else {
                    let reasons: Vec<&str> = [body.reason(), vouched.reason()]
                        .into_iter()
                        .flatten()
                        .collect();
                    Ok(json!({
                        "status": "ok",
                        "verified": false,
                        "reason": reasons.join("; ")
                    }))
                }
            }
            other => Err(CoseError::new(format!("unknown COSE shape '{other}'"))),
        }
    });
    checks.insert("verify".to_string(), v);
}

fn run_cose_limits(
    case: &Map<String, Value>,
    checks: &mut Map<String, Value>,
) -> Result<(), CoseError> {
    let wire = hex_bytes(req_str(case, "message")?)?;
    let decoded = decode_lenient(&wire, &CoseParseLimits::DEFAULT)?;
    let parser = req_str(case, "parser")?;
    let maximum = case
        .get("maximum")
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(|| CoseError::new("invalid COSE maximum"))?;
    let mut limits = CoseParseLimits::default();
    match req_str(case, "limit")? {
        "maxMessageBytes" => limits.max_message_bytes = maximum,
        "maxStringBytes" => limits.max_string_bytes = maximum,
        "maxDepth" => limits.max_depth = maximum,
        "maxItems" => limits.max_items = maximum,
        "maxSignatures" => limits.max_signatures = maximum,
        "maxRecipients" => limits.max_recipients = maximum,
        "maxRecipientDepth" => limits.max_recipient_depth = maximum,
        _ => return Err(CoseError::new("unknown COSE limit")),
    }
    if !matches!(parser, "sign1" | "sign" | "encrypt") {
        return Err(CoseError::new("unknown COSE parser"));
    }
    for raw in [true, false] {
        let path = if raw { "parse:wire" } else { "parse:decoded" };
        let result = capture(Some("parse"), || {
            match (parser, raw) {
                ("sign1", true) => {
                    CoseSign1::parse_bytes_with_limits(&wire, &limits).map(|_| ())?
                }
                ("sign1", false) => CoseSign1::parse_cbor(&decoded, &limits).map(|_| ())?,
                ("sign", true) => CoseSign::parse_bytes_with_limits(&wire, &limits).map(|_| ())?,
                ("sign", false) => CoseSign::parse_cbor(&decoded, &limits).map(|_| ())?,
                ("encrypt", true) => {
                    CoseEncrypt::parse_bytes_with_limits(&wire, &limits).map(|_| ())?
                }
                ("encrypt", false) => CoseEncrypt::parse_cbor(&decoded, &limits).map(|_| ())?,
                _ => unreachable!("unknown COSE parser"),
            }
            Ok(ok_empty())
        });
        checks.insert(path.to_string(), result);
    }
    Ok(())
}

fn run_cose_crit(case: &Map<String, Value>, checks: &mut Map<String, Value>) {
    let key = match primary_key(case) {
        Ok(k) => k,
        Err(e) => {
            checks.insert("message".to_string(), error_val(e.message()));
            return;
        }
    };
    let payload = match req_str(case, "payload").and_then(hex_bytes) {
        Ok(p) => p,
        Err(e) => {
            checks.insert("message".to_string(), error_val(e.message()));
            return;
        }
    };

    let mut built: Option<CoseSign1> = None;
    let msg_obs = capture(Some("sign"), || {
        let mut protected = CoseHeaders::create(key.algorithm, None);
        if let Some(extras) = case.get("protectedExtra").and_then(Value::as_array) {
            for pair in extras {
                let arr = pair
                    .as_array()
                    .ok_or_else(|| CoseError::new("protectedExtra entry must be array"))?;
                let k = arr[0].as_i64().ok_or_else(|| CoseError::new("extra key int"))?;
                let v = arr[1].as_i64().ok_or_else(|| CoseError::new("extra val int"))?;
                protected = protected.set(int_label(k), CborValue::Int(BigInt::from_i64(v)))?;
            }
        }
        let crit_items: Vec<CborValue> = case
            .get("crit")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_i64)
                    .map(int_label)
                    .collect()
            })
            .unwrap_or_default();
        let crit = CborValue::Array(crit_items);

        let unprotected = if case.get("critUnprotected").and_then(Value::as_bool) == Some(true) {
            Some(CoseHeaders::new(vec![(
                int_label(header_label::CRITICAL),
                crit,
            )])?)
        } else {
            protected = protected.set(int_label(header_label::CRITICAL), crit)?;
            None
        };

        let msg = CoseSign1::sign_with_headers(
            &payload,
            &key,
            &protected,
            unprotected.as_ref(),
            &Sign1Options::default(),
            None,
        )?;
        let bytes = msg.to_bytes()?;
        built = Some(msg);
        Ok(ok_hex(&bytes))
    });
    checks.insert("message".to_string(), msg_obs);

    if let Some(msg) = built {
        checks.insert(
            "verify".to_string(),
            capture(None, || Ok(ok_verification(&msg.verify(&key, &VerifyOptions::default())))),
        );
    }
}

fn run_cose_sign1_message(case: &Map<String, Value>, checks: &mut Map<String, Value>) {
    let v = capture(None, || {
        let alg = CoseAlgorithm::from_name(req_str(case, "algorithm")?)
            .ok_or_else(|| CoseError::new("unknown algorithm"))?;
        let curve = CoseCurve::from_name(req_str(case, "curve")?)
            .ok_or_else(|| CoseError::new("unknown curve"))?;
        let pk = hex_bytes(req_str(case, "publicKey")?)?;
        let key = CoseKey::from_okp_public_key(
            curve,
            &pk,
            CoseKeyParts {
                algorithm: Some(alg),
                ..Default::default()
            },
        )?;
        let parsed = CoseSign1::parse_bytes(&hex_bytes(req_str(case, "message")?)?)?;
        Ok(ok_verification(&parsed.verify(&key, &VerifyOptions::default())))
    });
    checks.insert("verify".to_string(), v);
}

/// One signature or key agreement without a COSE message around it.
fn run_cose_primitive(case: &Map<String, Value>, checks: &mut Map<String, Value>) {
    let field = |name: &str| hex_bytes(req_str(case, name)?);
    let key_of = |name: &str| CoseKey::parse_bytes(&field(name)?);
    let algorithm = || {
        CoseAlgorithm::from_name(req_str(case, "algorithm")?)
            .ok_or_else(|| CoseError::new("unknown algorithm"))
    };
    match case.get("operation").and_then(Value::as_str) {
        Some("verify") => {
            let v = capture(None, || {
                let (alg, message, signature) = (algorithm()?, field("message")?, field("signature")?);
                let valid = key_of("key").and_then(|key| {
                    let material = key.check_verification_key(alg)?;
                    verify_with(alg, key.curve(), &message, &signature, material.as_borrowed())
                });
                Ok(match valid {
                    Ok(verified) => json!({ "status": "ok", "verified": verified }),
                    Err(e) => json!({ "status": "ok", "verified": false, "reason": e.message() }),
                })
            });
            checks.insert("verify".to_string(), v);
        }
        Some("sign") => {
            let v = capture(Some("sign"), || {
                let (alg, key) = (algorithm()?, key_of("key")?);
                let material = key.check_signing_key(alg)?;
                Ok(ok_hex(&sign_with(alg, key.curve(), &field("message")?, material.as_borrowed(), None)?))
            });
            checks.insert("sign".to_string(), v);
        }
        Some("agree") => {
            let v = capture(Some("agree"), || {
                let (key, peer) = (key_of("key")?, key_of("peerKey")?);
                if key.curve() != peer.curve() {
                    return Err(CoseError::new("The two keys are on different curves!"));
                }
                let secret = ecdh_shared_secret(
                    key.require_curve()?,
                    &key.private_key_bytes()?,
                    &peer.public_key_bytes()?,
                )?;
                Ok(ok_hex(&secret))
            });
            checks.insert("agree".to_string(), v);
        }
        _ => {
            checks.insert("runner".to_string(), error_val("unknown operation"));
        }
    }
}

fn run_cose_mac0(case: &Map<String, Value>, checks: &mut Map<String, Value>) {
    let res: Result<(), CoseError> = (|| {
        let alg_name = req_str(case, "algorithm")?;
        let alg = CoseAlgorithm::from_name(alg_name)
            .ok_or_else(|| CoseError::new(format!("Unknown algorithm '{alg_name}'")))?;
        let key = CoseKey::from_symmetric_key(
            &hex_bytes(req_str(case, "key")?)?,
            CoseKeyParts {
                algorithm: Some(alg),
                key_identifier: opt_bytes(case, "keyIdentifier")?,
                ..Default::default()
            },
        )?;
        let payload = hex_bytes(req_str(case, "payload")?)?;
        let external_aad = opt_bytes(case, "externalAad")?;
        let options = Mac0Options {
            external_aad: external_aad.as_deref(),
            detach_payload: case.get("detached").and_then(Value::as_bool) == Some(true),
            tagged: case.get("tagged").and_then(Value::as_bool) != Some(false),
            ..Default::default()
        };
        let message = CoseMac0::create(&payload, &key, &options)?;
        checks.insert(
            "toBeMaced".to_string(),
            capture(None, || {
                Ok(ok_hex(&CoseMac0::to_be_maced_bytes(
                    &message.protected_header_bytes,
                    &payload,
                    external_aad.as_deref(),
                )?))
            }),
        );
        checks.insert("tag".to_string(), ok_hex(&message.tag));
        checks.insert(
            "message".to_string(),
            capture(None, || Ok(ok_hex(&message.to_bytes()?))),
        );
        checks.insert(
            "thumbprint".to_string(),
            capture(None, || Ok(ok_hex(&key.thumbprint(DigestAlgorithm::Sha256)?))),
        );
        Ok(())
    })();
    if let Err(e) = res {
        checks.insert("message".to_string(), error_val(e.message()));
    }
}

fn run_cose_mac0_verify(case: &Map<String, Value>, checks: &mut Map<String, Value>) {
    let v = capture(None, || {
        let alg_name = req_str(case, "algorithm")?;
        let alg = CoseAlgorithm::from_name(alg_name)
            .ok_or_else(|| CoseError::new(format!("Unknown algorithm '{alg_name}'")))?;
        let key = CoseKey::from_symmetric_key(
            &hex_bytes(req_str(case, "key")?)?,
            CoseKeyParts {
                algorithm: Some(alg),
                ..Default::default()
            },
        )?;
        let external_aad = opt_bytes(case, "externalAad")?;
        let detached = if case.get("detached").and_then(Value::as_bool) == Some(true) {
            Some(hex_bytes(req_str(case, "payload")?)?)
        } else {
            None
        };
        let parsed = CoseMac0::parse_bytes(&hex_bytes(req_str(case, "message")?)?)?;
        let opts = Mac0VerifyOptions {
            external_aad: external_aad.as_deref(),
            detached_payload: detached.as_deref(),
            ..Default::default()
        };
        Ok(ok_verification(&parsed.verify(&key, &opts)))
    });
    checks.insert("verify".to_string(), v);
}

fn build_ecdh_recipient_options<'a>(
    entry: &Map<String, Value>,
    salt_buf: &'a mut Option<Vec<u8>>,
) -> Result<EcdhRecipientOptions<'a>, CoseError> {
    *salt_buf = opt_bytes(entry, "salt")?;
    let cert = cert_of_entry(Some(entry))?;
    let thumbprint = match cert {
        Some(c) => Some(CoseCertificateHash::from_certificate(&c, CoseAlgorithm::Sha256)?),
        None => None,
    };
    Ok(EcdhRecipientOptions {
        salt: salt_buf.as_deref(),
        party_u: parse_party(entry.get("partyU"))?,
        party_v: parse_party(entry.get("partyV"))?,
        certificate_thumbprint: thumbprint,
        ..Default::default()
    })
}

fn content_key_and_recipients(
    case: &Map<String, Value>,
) -> Result<(CoseKey, Vec<CoseRecipient>), CoseError> {
    let rec_arr = case
        .get("recipients")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    if let Some(first_obj) = rec_arr.first().and_then(Value::as_object) {
        if is_ecdh_entry(first_obj) {
            let first_alg = CoseAlgorithm::from_name(req_str(first_obj, "algorithm")?)
                .ok_or_else(|| CoseError::new("Unknown recipient algorithm"))?;
            if first_alg.family() == AlgorithmFamily::EcdhDirect {
                let content_alg = CoseAlgorithm::from_name(req_str(case, "algorithm")?)
                    .ok_or_else(|| CoseError::new("Unknown content algorithm"))?;
                let (recipient, ephemeral) = ecdh_parties(first_obj)?;
                let mut salt_buf = None;
                let opts = build_ecdh_recipient_options(first_obj, &mut salt_buf)?;
                let agreed =
                    CoseRecipient::ecdh_direct(&recipient, &ephemeral, content_alg, first_alg, &opts)?;
                return Ok((agreed.content_key, vec![agreed.recipient]));
            }
        }
    }

    let content_key = symmetric_key_of(
        req_str(case, "key")?,
        case.get("algorithm").and_then(Value::as_str),
        case.get("keyIdentifier").and_then(Value::as_str),
    )?;
    let cek_bytes = content_key.private_key_bytes()?;

    let mut recipients = Vec::with_capacity(rec_arr.len());
    for item in rec_arr {
        let entry = item
            .as_object()
            .ok_or_else(|| CoseError::new("recipient entry must be an object"))?;
        if is_ecdh_entry(entry) {
            let alg = CoseAlgorithm::from_name(req_str(entry, "algorithm")?)
                .ok_or_else(|| CoseError::new("Unknown ECDH algorithm"))?;
            let (recipient, ephemeral) = ecdh_parties(entry)?;
            let mut salt_buf = None;
            let opts = build_ecdh_recipient_options(entry, &mut salt_buf)?;
            recipients.push(CoseRecipient::ecdh_key_wrap(
                &cek_bytes, &recipient, &ephemeral, alg, &opts,
            )?);
        } else {
            let k = symmetric_key_of(
                req_str(entry, "key")?,
                None,
                entry.get("keyIdentifier").and_then(Value::as_str),
            )?;
            let r = if req_str(entry, "algorithm")? == "direct" {
                CoseRecipient::direct(&k, &RecipientOptions::default())?
            } else {
                CoseRecipient::key_wrap(&cek_bytes, &k, &RecipientOptions::default())?
            };
            recipients.push(r);
        }
    }
    Ok((content_key, recipients))
}

fn record_ecdh(
    case: &Map<String, Value>,
    content_key: &CoseKey,
    recipients: &[CoseRecipient],
    checks: &mut Map<String, Value>,
) -> Result<(), CoseError> {
    let Some(first) = case
        .get("recipients")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(Value::as_object)
    else {
        return Ok(());
    };
    if !is_ecdh_entry(first) {
        return Ok(());
    }

    let alg = CoseAlgorithm::from_name(req_str(first, "algorithm")?).unwrap();
    let is_direct = alg.family() == AlgorithmFamily::EcdhDirect;
    let (recipient, ephemeral) = ecdh_parties(first)?;

    checks.insert(
        "secret".to_string(),
        capture(None, || {
            let s = ecdh_shared_secret(
                recipient.require_curve()?,
                &ephemeral.private_key_bytes()?,
                &recipient.public_key_bytes()?,
            )?;
            Ok(ok_hex(&s))
        }),
    );

    let party_u = parse_party(first.get("partyU"))?;
    let party_v = parse_party(first.get("partyV"))?;
    checks.insert(
        "kdfContext".to_string(),
        capture(None, || {
            let (algorithm_id, key_length) = if is_direct {
                let ca = CoseAlgorithm::from_name(req_str(case, "algorithm")?).unwrap();
                (ca.id(), content_key.private_key_bytes()?.len())
            } else {
                let ks = alg.key_size().unwrap();
                (key_wrap_algorithm_for(ks)?.id(), ks)
            };
            let ctx = kdf_context(&KdfContextParts {
                algorithm_id,
                key_length,
                protected_bytes: &recipients[0].protected_header_bytes,
                party_u: party_u.as_ref(),
                party_v: party_v.as_ref(),
            })?;
            Ok(ok_hex(&ctx))
        }),
    );

    if is_direct {
        checks.insert(
            "agreedKey".to_string(),
            capture(None, || Ok(ok_hex(&content_key.private_key_bytes()?))),
        );
    }

    if let Some(cert) = cert_of_entry(Some(first))? {
        checks.insert(
            "thumbprint".to_string(),
            capture(None, || {
                let written = recipients[0]
                    .unprotected_header
                    .get_int(header_label::X5_T)
                    .ok_or_else(|| CoseError::new("the recipient carries no x5t"))?;
                Ok(ok_hex(&encode_preserve(written)?))
            }),
        );
        checks.insert(
            "certificateKey".to_string(),
            capture(None, || {
                let matches = cert.public_key.public_key_bytes()? == recipient.public_key_bytes()?;
                if matches {
                    Ok(json!({ "status": "ok", "verified": true }))
                } else {
                    Ok(json!({
                        "status": "ok",
                        "verified": false,
                        "reason": "the certificate certifies another key"
                    }))
                }
            }),
        );
    }

    Ok(())
}

fn run_cose_encrypt(case: &Map<String, Value>, checks: &mut Map<String, Value>) {
    let res: Result<(), CoseError> = (|| {
        let payload = hex_bytes(req_str(case, "payload")?)?;
        let external = opt_bytes(case, "externalAad")?;
        let detached = case.get("detached").and_then(Value::as_bool) == Some(true);
        let tagged = case.get("tagged").and_then(Value::as_bool) != Some(false);
        let shape = req_str(case, "shape")?;

        match shape {
            "encrypt0" => {
                let content_key = symmetric_key_of(
                    req_str(case, "key")?,
                    case.get("algorithm").and_then(Value::as_str),
                    case.get("keyIdentifier").and_then(Value::as_str),
                )?;
                let iv = hex_bytes(req_str(case, "iv")?)?;
                let opts = EncryptOptions {
                    iv: &iv,
                    key_identifier: None,
                    external_aad: external.as_deref(),
                    detach_payload: detached,
                    tagged,
                };
                let partial_iv = opt_bytes(case, "partialIv")?;
                let crit = case.get("crit").and_then(Value::as_array);

                let message = if partial_iv.is_none() && crit.is_none() {
                    CoseEncrypt0::encrypt(&payload, &content_key, &opts)?
                } else {
                    let mut protected = CoseHeaders::create(content_key.algorithm, None);
                    if let Some(c_arr) = crit {
                        let items: Vec<CborValue> =
                            c_arr.iter().filter_map(Value::as_i64).map(int_label).collect();
                        protected =
                            protected.set(int_label(header_label::CRITICAL), CborValue::Array(items))?;
                    }
                    let mut unp_entries =
                        vec![(int_label(header_label::IV), CborValue::Bytes(iv.clone()))];
                    if let Some(piv) = partial_iv {
                        unp_entries.push((
                            int_label(header_label::PARTIAL_IV),
                            CborValue::Bytes(piv),
                        ));
                    }
                    let unprotected = CoseHeaders::new(unp_entries)?;
                    CoseEncrypt0::encrypt_with_headers(
                        &payload,
                        &content_key,
                        &protected,
                        Some(&unprotected),
                        &opts,
                    )?
                };

                checks.insert(
                    "toBeEncrypted".to_string(),
                    capture(None, || Ok(ok_hex(&message.to_be_encrypted(external.as_deref())?))),
                );
                let ct_bytes = match &message.ciphertext {
                    Some(ct) => ct.clone(),
                    None => {
                        let full_opts = EncryptOptions {
                            iv: &iv,
                            key_identifier: None,
                            external_aad: external.as_deref(),
                            detach_payload: false,
                            tagged: true,
                        };
                        CoseEncrypt0::encrypt(&payload, &content_key, &full_opts)?
                            .ciphertext
                            .unwrap()
                    }
                };
                checks.insert("ciphertext".to_string(), ok_hex(&ct_bytes));
                checks.insert(
                    "message".to_string(),
                    capture(None, || Ok(ok_hex(&message.to_bytes()?))),
                );
            }
            "encrypt" => {
                let (content_key, recipients) = content_key_and_recipients(case)?;
                record_ecdh(case, &content_key, &recipients, checks)?;
                let iv = hex_bytes(req_str(case, "iv")?)?;
                let opts = EncryptOptions {
                    iv: &iv,
                    key_identifier: None,
                    external_aad: external.as_deref(),
                    detach_payload: detached,
                    tagged,
                };
                let rec0_ct = recipients[0].ciphertext.clone();
                let message = CoseEncrypt::encrypt(&payload, &content_key, recipients, &opts)?;
                checks.insert(
                    "toBeEncrypted".to_string(),
                    capture(None, || Ok(ok_hex(&message.to_be_encrypted(external.as_deref())?))),
                );
                checks.insert(
                    "ciphertext".to_string(),
                    ok_hex(message.ciphertext.as_deref().unwrap_or(&[])),
                );
                checks.insert(
                    "message".to_string(),
                    capture(None, || Ok(ok_hex(&message.to_bytes()?))),
                );
                checks.insert("recipient0".to_string(), ok_hex(&rec0_ct));
            }
            "mac" => {
                let (content_key, recipients) = content_key_and_recipients(case)?;
                record_ecdh(case, &content_key, &recipients, checks)?;
                let opts = MacOptions {
                    external_aad: external.as_deref(),
                    detach_payload: detached,
                    tagged,
                    ..Default::default()
                };
                let rec0_ct = recipients[0].ciphertext.clone();
                let message = CoseMac::create(&payload, &content_key, recipients, &opts)?;
                checks.insert(
                    "toBeEncrypted".to_string(),
                    capture(None, || {
                        Ok(ok_hex(&CoseMac::to_be_maced_bytes(
                            &message.protected_header_bytes,
                            &payload,
                            external.as_deref(),
                        )?))
                    }),
                );
                checks.insert("ciphertext".to_string(), ok_hex(&message.tag));
                checks.insert(
                    "message".to_string(),
                    capture(None, || Ok(ok_hex(&message.to_bytes()?))),
                );
                checks.insert("recipient0".to_string(), ok_hex(&rec0_ct));
            }
            other => {
                checks.insert("message".to_string(), error_val(format!("unknown COSE shape '{other}'")));
            }
        }
        Ok(())
    })();
    if let Err(e) = res {
        checks.insert("message".to_string(), error_val(e.message()));
    }
}

fn open_cose_message(
    case: &Map<String, Value>,
    recipient_cert: Option<&X509Certificate>,
) -> Result<Value, CoseError> {
    let external = opt_bytes(case, "externalAad")?;
    let bytes = hex_bytes(req_str(case, "message")?)?;
    let payload = hex_bytes(req_str(case, "payload")?)?;
    let shape = req_str(case, "shape")?;

    let key = if let Some(first_rec) = case
        .get("recipients")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(Value::as_object)
    {
        opening_key_of(first_rec)?
    } else {
        symmetric_key_of(
            req_str(case, "key")?,
            case.get("algorithm").and_then(Value::as_str),
            None,
        )?
    };

    if shape == "mac" {
        let parsed = CoseMac::parse_bytes(&bytes)?;
        let v = parsed.verify(
            &key,
            &MacVerifyOptions {
                external_aad: external.as_deref(),
                recipient_certificate: recipient_cert,
                ..Default::default()
            },
        );
        return Ok(ok_verification(&v));
    }

    let detached = if case.get("detached").and_then(Value::as_bool) == Some(true) {
        Some(hex_bytes(req_str(case, "detachedCiphertext")?)?)
    } else {
        None
    };

    let dec = if shape == "encrypt0" {
        let ek = symmetric_key_of(
            req_str(case, "key")?,
            case.get("algorithm").and_then(Value::as_str),
            None,
        )?;
        CoseEncrypt0::parse_bytes(&bytes)?.decrypt(
            &ek,
            &DecryptOptions {
                external_aad: external.as_deref(),
                detached_ciphertext: detached.as_deref(),
                ..Default::default()
            },
        )
    } else {
        CoseEncrypt::parse_bytes(&bytes)?.decrypt(
            &key,
            &DecryptOptions {
                external_aad: external.as_deref(),
                detached_ciphertext: detached.as_deref(),
                recipient_certificate: recipient_cert,
                ..Default::default()
            },
        )
    };

    match dec.plaintext() {
        None => Ok(json!({
            "status": "ok",
            "verified": false,
            "reason": dec.reason().unwrap_or("decryption failed")
        })),
        Some(pt) if pt == payload.as_slice() => Ok(json!({ "status": "ok", "verified": true })),
        Some(pt) => Ok(json!({
            "status": "ok",
            "verified": false,
            "reason": format!("decrypted to {} rather than expected payload", to_hex_upper(pt))
        })),
    }
}

fn run_cose_decrypt(case: &Map<String, Value>, checks: &mut Map<String, Value>) {
    let first_rec = case
        .get("recipients")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(Value::as_object);
    let cert = match cert_of_entry(first_rec) {
        Ok(c) => c,
        Err(e) => {
            checks.insert("open".to_string(), rejected("open", e.message()));
            return;
        }
    };
    checks.insert(
        "open".to_string(),
        capture(Some("open"), || open_cose_message(case, cert.as_ref())),
    );
    if cert.is_some() {
        checks.insert(
            "openWithoutCertificate".to_string(),
            capture(None, || open_cose_message(case, None)),
        );
    }
}

// ------------------------------------------------------------------ X.509 suites --

fn run_cose_x509(case: &Map<String, Value>, corpus: &Corpus, checks: &mut Map<String, Value>) {
    let res: Result<(), CoseError> = (|| {
        let key = corpus.private_key(req_str(case, "signer")?)?;
        let chain_names = case
            .get("chain")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let mut chain = Vec::with_capacity(chain_names.len());
        for name in chain_names {
            chain.push(corpus.certificate(
                name.as_str()
                    .ok_or_else(|| CoseError::new("chain entry must be string"))?,
            )?);
        }
        let anchor_names = case
            .get("trustAnchors")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let mut anchors = Vec::with_capacity(anchor_names.len());
        for name in anchor_names {
            anchors.push(corpus.certificate(
                name.as_str()
                    .ok_or_else(|| CoseError::new("trustAnchor entry must be string"))?,
            )?);
        }
        let payload = hex_bytes(req_str(case, "payload")?)?;

        let mut params = vec![(
            int_label(header_label::ALGORITHM),
            key.algorithm
                .ok_or_else(|| CoseError::new("corpus key missing algorithm"))?
                .to_cbor(),
        )];
        if case.get("critical").and_then(Value::as_bool) == Some(true) {
            params.push((
                int_label(header_label::CRITICAL),
                CborValue::Array(vec![int_label(header_label::X5_CHAIN)]),
            ));
        }
        let cose_chain = CoseCertificateChain::new(chain.clone())?;
        params.push((int_label(header_label::X5_CHAIN), cose_chain.to_cbor()));

        let tp_alg = match case.get("thumbprintAlgorithm").and_then(Value::as_i64) {
            Some(id) => CoseAlgorithm::from_id(id).unwrap_or(CoseAlgorithm::Sha256),
            None => CoseAlgorithm::Sha256,
        };
        if let Some(tp_name) = case.get("thumbprintOf").and_then(Value::as_str) {
            let cert = corpus.certificate(tp_name)?;
            let hash = CoseCertificateHash::from_certificate(&cert, tp_alg)?;
            params.push((int_label(header_label::X5_T), hash.to_cbor()));
        }

        let protected = CoseHeaders::new(params)?;
        let message = CoseSign1::sign_with_headers(
            &payload,
            &key,
            &protected,
            None,
            &Sign1Options::default(),
            None,
        )?;
        let wire = message.to_bytes()?;

        checks.insert("message".to_string(), ok_hex(&wire));
        checks.insert(
            "thumbprint".to_string(),
            capture(None, || {
                Ok(ok_hex(
                    &CoseCertificateHash::from_certificate(&chain[0], tp_alg)?.value,
                ))
            }),
        );
        checks.insert("subject".to_string(), ok_text(chain[0].subject.format_dn()));
        checks.insert(
            "validate".to_string(),
            capture(None, || {
                let parsed = CoseSign1::parse_bytes(&wire)?;
                let v = parsed.verify_with_certificate_chain(
                    &anchors,
                    &VerifyOptions::default(),
                    &ChainValidationOptions {
                        at: Some(corpus.validate_at),
                        ..Default::default()
                    },
                );
                Ok(ok_chain_verification(&v))
            }),
        );
        Ok(())
    })();
    if let Err(e) = res {
        checks.insert("message".to_string(), error_val(e.message()));
    }
}

fn run_cose_x509_validate(
    case: &Map<String, Value>,
    corpus: &Corpus,
    checks: &mut Map<String, Value>,
) {
    checks.insert(
        "validate".to_string(),
        capture(None, || {
            let mut anchors = Vec::new();
            if let Some(arr) = case.get("trustAnchors").and_then(Value::as_array) {
                for name in arr {
                    anchors.push(corpus.certificate(
                        name.as_str()
                            .ok_or_else(|| CoseError::new("trustAnchor name must be string"))?,
                    )?);
                }
            }
            if let Some(arr) = case.get("anchorCertificates").and_then(Value::as_array) {
                for hex in arr {
                    let h = hex
                        .as_str()
                        .ok_or_else(|| CoseError::new("anchorCertificate must be hex string"))?;
                    anchors.push(X509Certificate::parse(&hex_bytes(h)?)?);
                }
            }
            let parsed = CoseSign1::parse_bytes(&hex_bytes(req_str(case, "message")?)?)?;
            let mut options = ChainValidationOptions {
                at: Some(corpus.validate_at),
                ..Default::default()
            };
            if let Some(maximum) = case.get("maxCertificates") {
                options.max_certificates =
                    maximum
                        .as_u64()
                        .and_then(|n| usize::try_from(n).ok())
                        .ok_or_else(|| CoseError::new("maxCertificates must be a count"))?;
            }
            options.require_protected_certificate = protection_demanded(case)?;
            let mut verify_options = VerifyOptions::default();
            if case.contains_key("expectedAlgorithm") {
                let name = req_str(case, "expectedAlgorithm")?;
                verify_options.expected_algorithm = Some(
                    CoseAlgorithm::from_name(name)
                        .ok_or_else(|| CoseError::new(format!("Unknown algorithm '{name}'")))?,
                );
            }
            let v = parsed.verify_with_certificate_chain(&anchors, &verify_options, &options);
            Ok(ok_chain_verification(&v))
        }),
    );

    if let Some(cs_obj) = case.get("countersignature").and_then(Value::as_object) {
        checks.insert(
            "countersignature".to_string(),
            capture(None, || {
                let label = cs_obj
                    .get("label")
                    .and_then(Value::as_i64)
                    .ok_or_else(|| CoseError::new("countersignature missing label"))?;
                if label != 7 {
                    return Err(CoseError::new(format!(
                        "This runner reads no countersignature at label {label}!"
                    )));
                }
                let signer_name = req_str(cs_obj, "signer")?;
                let pub_key = corpus.certificate(signer_name)?.public_key;
                let parsed = CoseSign1::parse_bytes(&hex_bytes(req_str(case, "message")?)?)?;
                let cs_list = parsed.rfc8152_countersignatures()?;
                if cs_list.len() != 1 {
                    return Err(CoseError::new(format!(
                        "The message carries {} RFC 8152 countersignatures, not one!",
                        cs_list.len()
                    )));
                }
                Ok(ok_verification(&parsed.verify_rfc8152_countersignature(
                    &cs_list[0],
                    &pub_key,
                    &VerifyOptions::default(),
                )))
            }),
        );
    }
}

/// Whether the caller demands that COSE protect the end-entity certificate.
fn protection_demanded(case: &Map<String, Value>) -> Result<bool, CoseError> {
    match case.get("requireProtectedCertificate") {
        None => Ok(false),
        Some(demand) => demand
            .as_bool()
            .ok_or_else(|| CoseError::new("requireProtectedCertificate must be a boolean")),
    }
}

/// Verify every signature of a COSE_Sign message against the chain it carries.
fn run_cose_x509_signers(
    case: &Map<String, Value>,
    corpus: &Corpus,
    checks: &mut Map<String, Value>,
) {
    let count = case
        .get("verdicts")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    for index in 0..count {
        checks.insert(
            format!("validate:{index}"),
            capture(None, || {
                let mut anchors = Vec::new();
                for name in case
                    .get("trustAnchors")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    anchors.push(corpus.certificate(
                        name.as_str()
                            .ok_or_else(|| CoseError::new("trustAnchor name must be string"))?,
                    )?);
                }
                let parsed = CoseSign::parse_bytes(&hex_bytes(req_str(case, "message")?)?)?;
                if parsed.signatures.len() != count {
                    return Err(CoseError::new(format!(
                        "The message carries {} signatures, not {count}!",
                        parsed.signatures.len()
                    )));
                }
                let v = parsed.verify_with_certificate_chain(
                    &parsed.signatures[index],
                    &anchors,
                    &VerifyOptions::default(),
                    &ChainValidationOptions {
                        at: Some(corpus.validate_at),
                        require_protected_certificate: protection_demanded(case)?,
                        ..Default::default()
                    },
                );
                Ok(ok_chain_verification(&v))
            }),
        );
    }
}

// ------------------------------------------------------------------ Main --

fn run_conformance(output: PathBuf, inputs: Vec<PathBuf>) -> Result<(), String> {
    let mut hashes: Vec<String> = Vec::with_capacity(inputs.len());
    let mut results = Map::new();
    let mut seen_keys: BTreeSet<String> = BTreeSet::new();
    let mut loaded_corpus: Option<(PathBuf, Corpus)> = None;

    for path in &inputs {
        let raw = fs::read(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        hashes.push(sha256_hex(&raw));
        let doc: Value = serde_json::from_slice(&raw)
            .map_err(|e| format!("failed to parse JSON {}: {e}", path.display()))?;
        let obj = doc
            .as_object()
            .ok_or_else(|| format!("expected JSON object in {}", path.display()))?;
        let suite = obj
            .get("suite")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("missing suite in {}", path.display()))?;
        let cases = obj
            .get("cases")
            .and_then(Value::as_array)
            .ok_or_else(|| format!("missing cases in {}", path.display()))?;

        let dir = path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();

        if suite.starts_with("cose-x509") {
            let need_load = loaded_corpus
                .as_ref()
                .map(|(d, _)| d != &dir)
                .unwrap_or(true);
            if need_load {
                let c = Corpus::load(&dir).map_err(|e| e.to_string())?;
                loaded_corpus = Some((dir.clone(), c));
            }
        }

        for case_val in cases {
            let case = case_val
                .as_object()
                .ok_or_else(|| "case must be JSON object".to_string())?;
            let id = case
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing case id".to_string())?;
            let key = format!("{suite}:{id}");
            if !seen_keys.insert(key.clone()) {
                return Err(format!("duplicate {key}"));
            }
            let mut checks = Map::new();
            match suite {
                "cose-sign" => run_cose_sign(case, &mut checks),
                "cose-verify" => run_cose_verify(case, &mut checks),
                "cose-limits" => run_cose_limits(case, &mut checks).map_err(|e| e.to_string())?,
                "cose-crit" => run_cose_crit(case, &mut checks),
                "cose-sign1-messages" => run_cose_sign1_message(case, &mut checks),
                "cose-primitives" => run_cose_primitive(case, &mut checks),
                "cose-mac0" => run_cose_mac0(case, &mut checks),
                "cose-mac0-verify" => run_cose_mac0_verify(case, &mut checks),
                "cose-encrypt" => run_cose_encrypt(case, &mut checks),
                "cose-ecdh" => {
                    if case.get("expected").and_then(Value::as_str) == Some("reject") {
                        run_cose_decrypt(case, &mut checks);
                    } else {
                        run_cose_encrypt(case, &mut checks);
                    }
                }
                "cose-decrypt" => run_cose_decrypt(case, &mut checks),
                "cose-x509" => {
                    let (_, corpus) = loaded_corpus.as_ref().expect("corpus loaded");
                    run_cose_x509(case, corpus, &mut checks);
                }
                "cose-x509-validate" | "cose-x509-messages" => {
                    let (_, corpus) = loaded_corpus.as_ref().expect("corpus loaded");
                    run_cose_x509_validate(case, corpus, &mut checks);
                }
                "cose-x509-signers" => {
                    let (_, corpus) = loaded_corpus.as_ref().expect("corpus loaded");
                    run_cose_x509_signers(case, corpus, &mut checks);
                }
                _ => run_mcbor_suite(suite, case, &mut checks),
            }
            results.insert(key, Value::Object(checks));
        }
    }

    let recording = json!({
        "protocolVersion": 1,
        "runner": "rust",
        "implementation": "Rust mCBOR + COSE",
        "version": vanaheimr_cose::VERSION,
        "runtime": env!("COSE_RUNNER_RUSTC"),
        "inputSha256": hashes,
        "results": Value::Object(results),
    });

    let serialized = serde_json::to_string_pretty(&recording)
        .map_err(|e| format!("failed to serialize recording: {e}"))?;
    fs::write(&output, format!("{serialized}\n"))
        .map_err(|e| format!("failed to write {}: {e}", output.display()))?;
    Ok(())
}

fn probe_unit(id: u16, wire: &[u8]) -> Value {
    let standard = UnitRegistry::standard();
    let read = |registry: &UnitRegistry| {
        metrological_cbor::Measurement::from_cbor_with_options(
            wire, &DecodeLimits::DEFAULT, true, registry,
        )
        .ok()
        .map(|reading| reading.to_text())
    };
    let before = read(&standard);
    let extended = standard.register(id, "pulse", &[]);
    json!({
        "before": before,
        "registered": extended.is_ok(),
        "after": read(extended.as_ref().unwrap_or(&standard)),
    })
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if let [flag, id, wire] = args.as_slice() {
        if flag == "--probe-unit" {
            let id = id.parse().expect("invalid probe unit ID");
            let bytes = from_hex(wire).expect("invalid probe bytes");
            println!("{}", probe_unit(id, &bytes));
            return;
        }
    }
    let mut i = 0;
    let mut protocol: Option<String> = None;
    let mut positional: Vec<String> = Vec::new();
    while i < args.len() {
        if args[i] == "--protocol" {
            i += 1;
            if i >= args.len() {
                eprintln!("missing --protocol argument");
                process::exit(2);
            }
            protocol = Some(args[i].clone());
        } else {
            positional.push(args[i].clone());
        }
        i += 1;
    }
    if let Some(p) = protocol {
        if p != "1" {
            eprintln!("unsupported protocol version {p}");
            process::exit(2);
        }
    }
    if positional.len() < 2 {
        eprintln!("usage: cose-conformance [--protocol 1] <output.json> <vector.json>...");
        process::exit(2);
    }
    let output = PathBuf::from(&positional[0]);
    let inputs: Vec<PathBuf> = positional[1..].iter().map(PathBuf::from).collect();
    if let Err(err) = run_conformance(output, inputs) {
        eprintln!("error: {err}");
        process::exit(1);
    }
}
