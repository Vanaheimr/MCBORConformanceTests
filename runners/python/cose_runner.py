# Copyright (c) 2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of MCBORConformanceTests <https://github.com/Vanaheimr/MCBORConformanceTests>
# SPDX-License-Identifier: Apache-2.0

"""Protocol v1 COSE & X.509 adapter backed by libs/COSE.PY.

No expected output fields are read here.
"""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any, Callable

from vanaheimr_cose import (
    AlgorithmFamily,
    CertificateChainVerification,
    ChainValidationOptions,
    CoseAlgorithm,
    CoseCertificateChain,
    CoseCertificateHash,
    CoseCurve,
    CoseEncrypt,
    CoseEncrypt0,
    CoseError,
    CoseHeaders,
    CoseKey,
    CoseMac,
    CoseMac0,
    CoseParseLimits,
    CoseRecipient,
    CoseSign,
    decode_lenient,
    CoseSign1,
    DecryptOptions,
    DigestAlgorithm,
    EcdhRecipientOptions,
    EncryptOptions,
    HeaderLabel,
    KdfContextParts,
    Mac0Options,
    Mac0VerifyOptions,
    MacOptions,
    MacVerifyOptions,
    PartyInfo,
    RecipientOptions,
    RsaOtherPrime,
    RsaPrivateKey,
    Sign1Options,
    UtcTimestamp,
    Verification,
    VerifyOptions,
    X509Certificate,
    ecdh_shared_secret,
    encode_preserve,
    kdf_context,
    key_wrap_algorithm_for,
)
from vanaheimr_cose.algorithm import sign_with, verify_with


def _ok_hex(data: bytes) -> dict[str, Any]:
    return {"status": "ok", "hex": data.hex().upper()}


def _ok_text(text: str) -> dict[str, Any]:
    return {"status": "ok", "text": text}


def _ok_verification(v: Verification) -> dict[str, Any]:
    if v.verified:
        return {"status": "ok", "verified": True}
    return {"status": "ok", "verified": False, "reason": v.reason or ""}


def _ok_chain_verification(v: CertificateChainVerification) -> dict[str, Any]:
    if v.verified and v.signer is not None:
        return {"status": "ok", "verified": True, "text": v.signer.subject.format_dn()}
    return {"status": "ok", "verified": False, "reason": v.reason or ""}


def _rejected(phase: str, message: str) -> dict[str, Any]:
    return {"status": "rejected", "phase": phase, "message": message}


def _error(message: str) -> dict[str, Any]:
    return {"status": "error", "message": message}


def _capture(phase: str | None, fn: Callable[[], dict[str, Any]]) -> dict[str, Any]:
    try:
        return fn()
    except CoseError as exc:
        return _rejected(phase, exc.message) if phase is not None else _error(exc.message)
    except Exception as exc:
        return _error(f"{type(exc).__name__}: {exc}")


def _hex(s: str) -> bytes:
    try:
        return bytes.fromhex(s)
    except ValueError as exc:
        raise CoseError(f"invalid hex: {exc}") from exc


def _opt_bytes(case: dict[str, Any], field: str) -> bytes | None:
    val = case.get(field)
    return _hex(val) if isinstance(val, str) else None


def _req_str(case: dict[str, Any], field: str) -> str:
    val = case.get(field)
    if not isinstance(val, str):
        raise CoseError(f"missing string field '{field}'")
    return val


class Corpus:
    def __init__(self, directory: Path) -> None:
        path = directory / "cose-x509-corpus.json"
        doc = json.loads(path.read_text(encoding="utf-8"))
        self.validate_at = UtcTimestamp.parse_iso8601(_req_str(doc, "validateAt"))
        self.certificates: dict[str, str] = doc.get("certificates", {})
        self.private_keys: dict[str, dict[str, Any]] = doc.get("privateKeys", {})

    def certificate(self, name: str) -> X509Certificate:
        hex_str = self.certificates.get(name)
        if hex_str is None:
            raise CoseError(f"The certificate corpus holds no certificate '{name}'!")
        return X509Certificate.parse(_hex(hex_str))

    def private_key(self, name: str) -> CoseKey:
        entry = self.private_keys.get(name)
        if entry is None:
            raise CoseError(f"The certificate corpus holds no private key for '{name}'!")
        alg_name = _req_str(entry, "algorithm")
        if isinstance(entry.get("keyRsa"), dict):
            return _rsa_key_of(entry["keyRsa"], alg_name, None)
        return _key_of(entry.get("curve"), _req_str(entry, "keyD"), alg_name, None)


def _key_of(
    curve_name: str | None,
    d_hex: str,
    algorithm_name: str,
    kid_hex: str | None,
) -> CoseKey:
    alg = CoseAlgorithm.from_name(algorithm_name)
    if alg is None:
        raise CoseError(f"unknown algorithm '{algorithm_name}'")
    kid = _hex(kid_hex) if kid_hex is not None else None
    if alg.family in (AlgorithmFamily.MLDSA, AlgorithmFamily.COMPOSITE):
        return CoseKey.from_akp_seed(alg, _hex(d_hex), key_identifier=kid)
    if curve_name is None:
        raise CoseError(f"the algorithm '{algorithm_name}' needs a curve")
    curve = CoseCurve.from_name(curve_name)
    if curve is None:
        raise CoseError(f"unknown curve '{curve_name}'")
    return CoseKey.from_private_scalar(curve, _hex(d_hex), algorithm=alg, key_identifier=kid)


def _rsa_key_of(obj: dict[str, Any], algorithm_name: str, kid_hex: str | None) -> CoseKey:
    alg = CoseAlgorithm.from_name(algorithm_name)
    if alg is None:
        raise CoseError(f"unknown algorithm '{algorithm_name}'")
    other = tuple(
        RsaOtherPrime(_hex(_req_str(m, "r_i")), _hex(_req_str(m, "d_i")), _hex(_req_str(m, "t_i")))
        for m in obj.get("other", [])
    )
    rsa = RsaPrivateKey(
        n=_hex(_req_str(obj, "n")),
        e=_hex(_req_str(obj, "e")),
        d=_hex(_req_str(obj, "d")),
        p=_hex(_req_str(obj, "p")),
        q=_hex(_req_str(obj, "q")),
        dp=_hex(_req_str(obj, "dP")),
        dq=_hex(_req_str(obj, "dQ")),
        q_inv=_hex(_req_str(obj, "qInv")),
        other=other,
    )
    kid = _hex(kid_hex) if kid_hex is not None else None
    return CoseKey.from_rsa_private_key(rsa, algorithm=alg, key_identifier=kid)


def _primary_key(case: dict[str, Any]) -> CoseKey:
    alg = _req_str(case, "algorithm")
    kid = case.get("keyIdentifier") if isinstance(case.get("keyIdentifier"), str) else None
    if isinstance(case.get("keyRsa"), dict):
        return _rsa_key_of(case["keyRsa"], alg, kid)
    return _key_of(case.get("curve"), _req_str(case, "keyD"), alg, kid)


def _secondary_key(case: dict[str, Any]) -> CoseKey:
    alg = _req_str(case, "algorithm2")
    kid = case.get("keyIdentifier2") if isinstance(case.get("keyIdentifier2"), str) else None
    return _key_of(case.get("curve2"), _req_str(case, "keyD2"), alg, kid)


def _symmetric_key_of(
    key_hex: str,
    alg_name: str | None = None,
    kid_hex: str | None = None,
) -> CoseKey:
    alg: CoseAlgorithm | None = None
    if alg_name is not None:
        alg = CoseAlgorithm.from_name(alg_name)
        if alg is None:
            raise CoseError(f"Unknown algorithm '{alg_name}'")
    kid = _hex(kid_hex) if kid_hex is not None else None
    return CoseKey.from_symmetric_key(_hex(key_hex), algorithm=alg, key_identifier=kid)


def _ecdh_key_of(curve_name: str, key_hex: str, kid_hex: str | None = None) -> CoseKey:
    curve = CoseCurve.from_name(curve_name)
    if curve is None:
        raise CoseError(f"Unknown curve '{curve_name}'")
    kid = _hex(kid_hex) if kid_hex is not None else None
    return CoseKey.from_private_scalar(curve, _hex(key_hex), key_identifier=kid)


def _parse_party(val: Any) -> PartyInfo | None:
    if not isinstance(val, dict):
        return None
    identity = _opt_bytes(val, "identity")
    raw_nonce = val.get("nonce")
    nonce: bytes | int | None
    if raw_nonce is None:
        nonce = None
    elif type(raw_nonce) is int:
        nonce = raw_nonce
    elif isinstance(raw_nonce, str):
        nonce = _hex(raw_nonce)
    else:
        raise CoseError("Invalid party nonce type")
    other = _opt_bytes(val, "other")
    return PartyInfo(identity=identity, nonce=nonce, other=other)


def _is_ecdh_entry(entry: dict[str, Any]) -> bool:
    alg = entry.get("algorithm")
    return isinstance(alg, str) and alg.startswith("ECDH-ES")


def _cert_of_entry(entry: dict[str, Any] | None) -> X509Certificate | None:
    if entry is None:
        return None
    val = entry.get("certificate")
    return X509Certificate.parse(_hex(val)) if isinstance(val, str) else None


def _ecdh_parties(entry: dict[str, Any]) -> tuple[CoseKey, CoseKey]:
    curve = _req_str(entry, "curve")
    kid = entry.get("keyIdentifier") if isinstance(entry.get("keyIdentifier"), str) else None
    recipient = _ecdh_key_of(curve, _req_str(entry, "key"), kid).public_key()
    ephemeral = _ecdh_key_of(curve, _req_str(entry, "ephemeral"), None)
    return (recipient, ephemeral)


def _opening_key_of(entry: dict[str, Any]) -> CoseKey:
    if _is_ecdh_entry(entry):
        kid = entry.get("keyIdentifier") if isinstance(entry.get("keyIdentifier"), str) else None
        return _ecdh_key_of(_req_str(entry, "curve"), _req_str(entry, "key"), kid)
    return _symmetric_key_of(_req_str(entry, "key"))


def _build_ecdh_opts(entry: dict[str, Any]) -> EcdhRecipientOptions:
    cert = _cert_of_entry(entry)
    tp = CoseCertificateHash.from_certificate(cert, CoseAlgorithm.SHA256) if cert is not None else None
    return EcdhRecipientOptions(
        salt=_opt_bytes(entry, "salt"),
        party_u=_parse_party(entry.get("partyU")),
        party_v=_parse_party(entry.get("partyV")),
        certificate_thumbprint=tp,
    )


def _content_key_and_recipients(case: dict[str, Any]) -> tuple[CoseKey, list[CoseRecipient]]:
    rec_arr = case.get("recipients") or []
    if rec_arr and isinstance(rec_arr[0], dict) and _is_ecdh_entry(rec_arr[0]):
        first = rec_arr[0]
        first_alg = CoseAlgorithm.from_name(_req_str(first, "algorithm"))
        if first_alg is None:
            raise CoseError("Unknown recipient algorithm")
        if first_alg.family is AlgorithmFamily.ECDH_DIRECT:
            content_alg = CoseAlgorithm.from_name(_req_str(case, "algorithm"))
            if content_alg is None:
                raise CoseError("Unknown content algorithm")
            recipient, ephemeral = _ecdh_parties(first)
            agreed = CoseRecipient.ecdh_direct(
                recipient, ephemeral, content_alg, first_alg, _build_ecdh_opts(first)
            )
            return (agreed.content_key, [agreed.recipient])

    content_key = _symmetric_key_of(
        _req_str(case, "key"),
        case.get("algorithm") if isinstance(case.get("algorithm"), str) else None,
        case.get("keyIdentifier") if isinstance(case.get("keyIdentifier"), str) else None,
    )
    cek_bytes = content_key.private_key_bytes()
    recipients: list[CoseRecipient] = []
    for entry in rec_arr:
        if _is_ecdh_entry(entry):
            alg = CoseAlgorithm.from_name(_req_str(entry, "algorithm"))
            if alg is None:
                raise CoseError("Unknown ECDH algorithm")
            recipient, ephemeral = _ecdh_parties(entry)
            recipients.append(
                CoseRecipient.ecdh_key_wrap(
                    cek_bytes, recipient, ephemeral, alg, _build_ecdh_opts(entry)
                )
            )
        else:
            k = _symmetric_key_of(
                _req_str(entry, "key"),
                None,
                entry.get("keyIdentifier") if isinstance(entry.get("keyIdentifier"), str) else None,
            )
            if _req_str(entry, "algorithm") == "direct":
                recipients.append(CoseRecipient.direct(k, RecipientOptions()))
            else:
                recipients.append(CoseRecipient.key_wrap(cek_bytes, k, RecipientOptions()))
    return (content_key, recipients)


def _record_ecdh(
    case: dict[str, Any],
    content_key: CoseKey,
    recipients: list[CoseRecipient],
    checks: dict[str, Any],
) -> None:
    rec_arr = case.get("recipients") or []
    if not rec_arr or not isinstance(rec_arr[0], dict) or not _is_ecdh_entry(rec_arr[0]):
        return
    first = rec_arr[0]
    alg = CoseAlgorithm.from_name(_req_str(first, "algorithm"))
    assert alg is not None
    is_direct = alg.family is AlgorithmFamily.ECDH_DIRECT
    recipient, ephemeral = _ecdh_parties(first)

    checks["secret"] = _capture(
        None,
        lambda: _ok_hex(
            ecdh_shared_secret(
                recipient.require_curve(),
                ephemeral.private_key_bytes(),
                recipient.public_key_bytes(),
            )
        ),
    )

    party_u = _parse_party(first.get("partyU"))
    party_v = _parse_party(first.get("partyV"))

    def _build_ctx() -> dict[str, Any]:
        if is_direct:
            ca = CoseAlgorithm.from_name(_req_str(case, "algorithm"))
            assert ca is not None
            alg_id = ca.id
            key_len = len(content_key.private_key_bytes())
        else:
            assert alg.key_size is not None
            alg_id = key_wrap_algorithm_for(alg.key_size).id
            key_len = alg.key_size
        return _ok_hex(
            kdf_context(
                KdfContextParts(
                    algorithm_id=alg_id,
                    key_length=key_len,
                    protected_bytes=recipients[0].protected_header_bytes,
                    party_u=party_u,
                    party_v=party_v,
                )
            )
        )

    checks["kdfContext"] = _capture(None, _build_ctx)
    if is_direct:
        checks["agreedKey"] = _capture(None, lambda: _ok_hex(content_key.private_key_bytes()))

    cert = _cert_of_entry(first)
    if cert is not None:
        def _tp() -> dict[str, Any]:
            written = recipients[0].unprotected_header.get(HeaderLabel.X5_T)
            if written is None:
                raise CoseError("the recipient carries no x5t")
            return _ok_hex(encode_preserve(written))

        checks["thumbprint"] = _capture(None, _tp)

        def _cert_key() -> dict[str, Any]:
            if cert.public_key.public_key_bytes() == recipient.public_key_bytes():
                return {"status": "ok", "verified": True}
            return {
                "status": "ok",
                "verified": False,
                "reason": "the certificate certifies another key",
            }

        checks["certificateKey"] = _capture(None, _cert_key)


# ------------------------------------------------------------------ Suites --


def _run_cose_sign(case: dict[str, Any]) -> dict[str, Any]:
    checks: dict[str, Any] = {}
    try:
        key = _primary_key(case)
        payload = _hex(_req_str(case, "payload"))
        external_aad = _opt_bytes(case, "externalAad")
    except CoseError as exc:
        return {"message": _error(exc.message)}

    detach = case.get("detached") is True
    tagged = case.get("tagged") is not False
    options = Sign1Options(
        external_aad=external_aad, detach_payload=detach, tagged=tagged, deterministic=True
    )
    checks["thumbprint"] = _capture(None, lambda: _ok_hex(key.thumbprint(DigestAlgorithm.SHA256)))

    shape = case.get("shape", "")
    if shape in ("sign1", "sign1-app-algorithm"):
        try:
            msg = (
                CoseSign1.sign(payload, key, options)
                if shape == "sign1"
                else CoseSign1.sign_with_application_algorithm(payload, key, options)
            )
        except CoseError as exc:
            checks["message"] = _error(exc.message)
            return checks
        eff_payload = msg.payload if msg.payload is not None else payload
        checks["toBeSigned"] = _capture(
            None,
            lambda: _ok_hex(
                CoseSign1.to_be_signed_bytes(msg.protected_header_bytes, eff_payload, external_aad)
            ),
        )
        checks["signature"] = _ok_hex(msg.signature)
        checks["message"] = _capture(None, lambda: _ok_hex(msg.to_bytes()))
    elif shape == "sign":
        try:
            second = _secondary_key(case)
            det = payload if detach else None
            msg2 = CoseSign.sign(payload, key, options).add_signature(second, options, det)
            checks["toBeSigned"] = _capture(
                None, lambda: _ok_hex(msg2.to_be_signed(msg2.signatures[0], external_aad, det))
            )
            checks["toBeSigned2"] = _capture(
                None, lambda: _ok_hex(msg2.to_be_signed(msg2.signatures[1], external_aad, det))
            )
            checks["signature"] = _ok_hex(msg2.signatures[0].signature)
            checks["signature2"] = _ok_hex(msg2.signatures[1].signature)
            checks["message"] = _capture(None, lambda: _ok_hex(msg2.to_bytes()))
            checks["thumbprint2"] = _capture(
                None, lambda: _ok_hex(second.thumbprint(DigestAlgorithm.SHA256))
            )
        except CoseError as exc:
            checks["message"] = _error(exc.message)
    elif shape == "countersign":
        try:
            second = _secondary_key(case)
            signed = CoseSign1.sign(payload, key, options)
            det = payload if detach else None
            msg3 = signed.add_countersignature(second, options, det)
            cs = msg3.countersignatures()
            eff_payload = signed.payload if signed.payload is not None else payload
            checks["toBeSigned"] = _capture(
                None,
                lambda: _ok_hex(
                    CoseSign1.to_be_signed_bytes(
                        signed.protected_header_bytes, eff_payload, external_aad
                    )
                ),
            )
            checks["toBeSigned2"] = _capture(
                None, lambda: _ok_hex(msg3.to_be_countersigned(cs[0], external_aad, det))
            )
            checks["signature"] = _ok_hex(msg3.signature)
            checks["signature2"] = _ok_hex(cs[0].signature)
            checks["message"] = _capture(None, lambda: _ok_hex(msg3.to_bytes()))
            checks["thumbprint2"] = _capture(
                None, lambda: _ok_hex(second.thumbprint(DigestAlgorithm.SHA256))
            )
        except CoseError as exc:
            checks["message"] = _error(exc.message)
    else:
        checks["message"] = _error(f"unknown COSE shape '{shape}'")
    return checks


def _run_cose_verify(case: dict[str, Any]) -> dict[str, Any]:
    checks: dict[str, Any] = {}

    def _work() -> dict[str, Any]:
        key = _primary_key(case).public_key()
        external_aad = _opt_bytes(case, "externalAad")
        detached = _hex(_req_str(case, "payload")) if case.get("detached") is True else None
        opts = VerifyOptions(external_aad=external_aad, detached_payload=detached)
        wire = _hex(_req_str(case, "message"))
        shape = _req_str(case, "shape")
        if shape in ("sign1", "sign1-app-algorithm"):
            return _ok_verification(CoseSign1.parse_bytes(wire).verify(key, opts))
        if shape == "sign":
            parsed = CoseSign.parse_bytes(wire)
            second = _secondary_key(case).public_key()
            if len(parsed.signatures) != 2:
                return {
                    "status": "ok",
                    "verified": False,
                    "reason": f"expected 2 signatures, found {len(parsed.signatures)}",
                }
            for probe in case.get("pairBudgets", []):
                budget = replace(opts, max_verification_pairs=probe["maximum"]) if "maximum" in probe else opts
                if probe["method"] == "details":
                    name = "pairs:" + probe["id"]
                    candidates = [(key, second)[i] for i in probe["keyOrder"]]
                    try:
                        rows = parsed.verify_signatures(candidates, budget)
                    except CoseError as exc:
                        checks[name] = {"status": "ok", "verified": False, "reason": exc.message}
                    else:
                        checks[name] = {"status": "ok", "matrix": [
                            {"signatureIndex": row.signature_index, "results": [
                                {"keyIndex": cell.key_index, "verified": cell.verified, "reason": cell.reason}
                                for cell in row.results
                            ]} for row in rows
                        ]}
                    continue
                keys = [second if i == 1 else key for i in range(probe["keys"])]
                result = (parsed.verify_all(keys, budget) if probe["method"] == "all"
                          else parsed.verify_threshold(keys, 1, budget))
                checks["pairs:" + probe["id"]] = _ok_verification(result)
            first = parsed.verify(parsed.signatures[0], key, opts)
            other = parsed.verify(parsed.signatures[1], second, opts)
            if first.verified and other.verified:
                return {"status": "ok", "verified": True}
            reasons = [r for r in (first.reason, other.reason) if r]
            return {"status": "ok", "verified": False, "reason": "; ".join(reasons)}
        if shape == "countersign":
            parsed1 = CoseSign1.parse_bytes(wire)
            second = _secondary_key(case).public_key()
            cs = parsed1.countersignatures()
            if len(cs) != 1:
                return {
                    "status": "ok",
                    "verified": False,
                    "reason": f"expected 1 countersignature, found {len(cs)}",
                }
            body = parsed1.verify(key, opts)
            vouched = parsed1.verify_countersignature(cs[0], second, opts)
            if body.verified and vouched.verified:
                return {"status": "ok", "verified": True}
            reasons = [r for r in (body.reason, vouched.reason) if r]
            return {"status": "ok", "verified": False, "reason": "; ".join(reasons)}
        raise CoseError(f"unknown COSE shape '{shape}'")

    checks["verify"] = _capture(None, _work)
    return checks


def _run_cose_limits(case: dict[str, Any]) -> dict[str, Any]:
    fields = {
        "maxMessageBytes": "max_message_bytes",
        "maxStringBytes": "max_string_bytes",
        "maxDepth": "max_depth",
        "maxItems": "max_items",
        "maxSignatures": "max_signatures",
        "maxRecipients": "max_recipients",
        "maxRecipientDepth": "max_recipient_depth",
    }
    limits = CoseParseLimits(**{fields[case["limit"]]: case["maximum"]})
    wire = _hex(case["message"])
    decoded = decode_lenient(wire)
    parsers: dict[str, type[CoseSign1] | type[CoseSign] | type[CoseEncrypt]] = {
        "sign1": CoseSign1, "sign": CoseSign, "encrypt": CoseEncrypt,
    }
    parser = parsers[case["parser"]]

    def read(parse: Callable[..., Any], value: Any) -> dict[str, Any]:
        parse(value, limits)
        return {"status": "ok"}

    return {
        "parse:wire": _capture("parse", lambda: read(parser.parse_bytes, wire)),
        "parse:decoded": _capture("parse", lambda: read(parser.parse_cbor, decoded)),
    }


def _run_cose_crit(case: dict[str, Any]) -> dict[str, Any]:
    checks: dict[str, Any] = {}
    try:
        key = _primary_key(case)
        payload = _hex(_req_str(case, "payload"))
    except CoseError as exc:
        return {"message": _error(exc.message)}

    built: list[CoseSign1] = []

    def _build() -> dict[str, Any]:
        protected = CoseHeaders.create(algorithm=key.algorithm)
        for pair in case.get("protectedExtra") or []:
            protected = protected.with_param(pair[0], pair[1])
        crit = list(case.get("crit") or [])
        if case.get("critUnprotected") is True:
            unprotected: CoseHeaders | None = CoseHeaders(((HeaderLabel.CRITICAL, crit),))
        else:
            protected = protected.with_param(HeaderLabel.CRITICAL, crit)
            unprotected = None
        msg = CoseSign1.sign_with_headers(payload, key, protected, unprotected, Sign1Options(deterministic=True))
        wire = msg.to_bytes()
        built.append(msg)
        return _ok_hex(wire)

    checks["message"] = _capture("sign", _build)
    if built:
        checks["verify"] = _capture(None, lambda: _ok_verification(built[0].verify(key)))
    return checks


def _run_cose_sign1_message(case: dict[str, Any]) -> dict[str, Any]:
    def _work() -> dict[str, Any]:
        alg = CoseAlgorithm.from_name(_req_str(case, "algorithm"))
        if alg is None:
            raise CoseError("unknown algorithm")
        curve = CoseCurve.from_name(_req_str(case, "curve"))
        if curve is None:
            raise CoseError("unknown curve")
        pk = _hex(_req_str(case, "publicKey"))
        key = CoseKey.from_okp_public_key(curve, pk, algorithm=alg)
        parsed = CoseSign1.parse_bytes(_hex(_req_str(case, "message")))
        return _ok_verification(parsed.verify(key))

    return {"verify": _capture(None, _work)}


def _run_cose_primitive(case: dict[str, Any]) -> dict[str, Any]:
    """One signature or key agreement without a COSE message around it."""
    operation = _req_str(case, "operation")

    def _algorithm() -> CoseAlgorithm:
        alg = CoseAlgorithm.from_name(_req_str(case, "algorithm"))
        if alg is None:
            raise ValueError("unknown algorithm " + _req_str(case, "algorithm"))
        return alg

    def _verify() -> dict[str, Any]:
        alg = _algorithm()
        try:
            key = CoseKey.parse_bytes(_hex(_req_str(case, "key")))
            valid = verify_with(
                alg,
                key.curve,
                _hex(_req_str(case, "message")),
                _hex(_req_str(case, "signature")),
                key.check_verification_key(alg),
            )
        except CoseError as exc:
            return {"status": "ok", "verified": False, "reason": exc.message}
        return {"status": "ok", "verified": valid}

    def _sign() -> dict[str, Any]:
        alg = _algorithm()
        key = CoseKey.parse_bytes(_hex(_req_str(case, "key")))
        return _ok_hex(
            sign_with(
                alg,
                key.curve,
                _hex(_req_str(case, "message")),
                key.check_signing_key(alg),
                deterministic=True,
            )
        )

    def _agree() -> dict[str, Any]:
        private = CoseKey.parse_bytes(_hex(_req_str(case, "key")))
        public = CoseKey.parse_bytes(_hex(_req_str(case, "peerKey")))
        if private.curve is not public.curve:
            raise CoseError("The two keys are on different curves!")
        return _ok_hex(
            ecdh_shared_secret(
                private.require_curve(), private.private_key_bytes(), public.public_key_bytes()
            )
        )

    if operation == "verify":
        return {"verify": _capture(None, _verify)}
    if operation == "sign":
        return {"sign": _capture("sign", _sign)}
    if operation == "agree":
        return {"agree": _capture("agree", _agree)}
    raise ValueError("unknown operation " + operation)


def _run_cose_mac0(case: dict[str, Any]) -> dict[str, Any]:
    checks: dict[str, Any] = {}
    try:
        alg_name = _req_str(case, "algorithm")
        alg = CoseAlgorithm.from_name(alg_name)
        if alg is None:
            raise CoseError(f"Unknown algorithm '{alg_name}'")
        key = CoseKey.from_symmetric_key(
            _hex(_req_str(case, "key")),
            algorithm=alg,
            key_identifier=_opt_bytes(case, "keyIdentifier"),
        )
        payload = _hex(_req_str(case, "payload"))
        external_aad = _opt_bytes(case, "externalAad")
        opts = Mac0Options(
            external_aad=external_aad,
            detach_payload=case.get("detached") is True,
            tagged=case.get("tagged") is not False,
        )
        msg = CoseMac0.create(payload, key, opts)
        checks["toBeMaced"] = _capture(
            None,
            lambda: _ok_hex(
                CoseMac0.to_be_maced_bytes(msg.protected_header_bytes, payload, external_aad)
            ),
        )
        checks["tag"] = _ok_hex(msg.tag)
        checks["message"] = _capture(None, lambda: _ok_hex(msg.to_bytes()))
        checks["thumbprint"] = _capture(
            None, lambda: _ok_hex(key.thumbprint(DigestAlgorithm.SHA256))
        )
    except CoseError as exc:
        checks["message"] = _error(exc.message)
    return checks


def _run_cose_mac0_verify(case: dict[str, Any]) -> dict[str, Any]:
    def _work() -> dict[str, Any]:
        alg_name = _req_str(case, "algorithm")
        alg = CoseAlgorithm.from_name(alg_name)
        if alg is None:
            raise CoseError(f"Unknown algorithm '{alg_name}'")
        key = CoseKey.from_symmetric_key(_hex(_req_str(case, "key")), algorithm=alg)
        external_aad = _opt_bytes(case, "externalAad")
        detached = _hex(_req_str(case, "payload")) if case.get("detached") is True else None
        parsed = CoseMac0.parse_bytes(_hex(_req_str(case, "message")))
        opts = Mac0VerifyOptions(external_aad=external_aad, detached_payload=detached)
        return _ok_verification(parsed.verify(key, opts))

    return {"verify": _capture(None, _work)}


def _run_cose_encrypt(case: dict[str, Any]) -> dict[str, Any]:
    checks: dict[str, Any] = {}
    try:
        payload = _hex(_req_str(case, "payload"))
        external = _opt_bytes(case, "externalAad")
        detached = case.get("detached") is True
        tagged = case.get("tagged") is not False
        shape = _req_str(case, "shape")

        if shape == "encrypt0":
            content_key = _symmetric_key_of(
                _req_str(case, "key"),
                case.get("algorithm") if isinstance(case.get("algorithm"), str) else None,
                case.get("keyIdentifier") if isinstance(case.get("keyIdentifier"), str) else None,
            )
            iv = _hex(_req_str(case, "iv"))
            opts = EncryptOptions(iv=iv, external_aad=external, detach_payload=detached, tagged=tagged)
            partial_iv = _opt_bytes(case, "partialIv")
            crit = case.get("crit")
            if partial_iv is None and crit is None:
                msg = CoseEncrypt0.encrypt(payload, content_key, opts)
            else:
                protected = CoseHeaders.create(algorithm=content_key.algorithm)
                if isinstance(crit, list):
                    protected = protected.with_param(HeaderLabel.CRITICAL, list(crit))
                unp_entries: list[tuple[Any, Any]] = [(HeaderLabel.IV, iv)]
                if partial_iv is not None:
                    unp_entries.append((HeaderLabel.PARTIAL_IV, partial_iv))
                msg = CoseEncrypt0.encrypt_with_headers(
                    payload, content_key, protected, CoseHeaders(unp_entries), opts
                )
            checks["toBeEncrypted"] = _capture(
                None, lambda: _ok_hex(msg.to_be_encrypted(external))
            )
            if msg.ciphertext is not None:
                ct_bytes = msg.ciphertext
            else:
                full = CoseEncrypt0.encrypt(
                    payload, content_key, EncryptOptions(iv=iv, external_aad=external)
                )
                assert full.ciphertext is not None
                ct_bytes = full.ciphertext
            checks["ciphertext"] = _ok_hex(ct_bytes)
            checks["message"] = _capture(None, lambda: _ok_hex(msg.to_bytes()))
        elif shape == "encrypt":
            content_key, recipients = _content_key_and_recipients(case)
            _record_ecdh(case, content_key, recipients, checks)
            iv = _hex(_req_str(case, "iv"))
            opts = EncryptOptions(iv=iv, external_aad=external, detach_payload=detached, tagged=tagged)
            rec0_ct = recipients[0].ciphertext
            msg_e = CoseEncrypt.encrypt(payload, content_key, recipients, opts)
            checks["toBeEncrypted"] = _capture(
                None, lambda: _ok_hex(msg_e.to_be_encrypted(external))
            )
            checks["ciphertext"] = _ok_hex(msg_e.ciphertext if msg_e.ciphertext is not None else b"")
            checks["message"] = _capture(None, lambda: _ok_hex(msg_e.to_bytes()))
            checks["recipient0"] = _ok_hex(rec0_ct)
        elif shape == "mac":
            content_key, recipients = _content_key_and_recipients(case)
            _record_ecdh(case, content_key, recipients, checks)
            mopts = MacOptions(external_aad=external, detach_payload=detached, tagged=tagged)
            rec0_ct = recipients[0].ciphertext
            msg_m = CoseMac.create(payload, content_key, recipients, mopts)
            checks["toBeEncrypted"] = _capture(
                None,
                lambda: _ok_hex(
                    CoseMac.to_be_maced_bytes(msg_m.protected_header_bytes, payload, external)
                ),
            )
            checks["ciphertext"] = _ok_hex(msg_m.tag)
            checks["message"] = _capture(None, lambda: _ok_hex(msg_m.to_bytes()))
            checks["recipient0"] = _ok_hex(rec0_ct)
        else:
            checks["message"] = _error(f"unknown COSE shape '{shape}'")
    except CoseError as exc:
        checks["message"] = _error(exc.message)
    return checks


def _open_cose_message(
    case: dict[str, Any],
    recipient_cert: X509Certificate | None,
) -> dict[str, Any]:
    external = _opt_bytes(case, "externalAad")
    wire = _hex(_req_str(case, "message"))
    payload = _hex(_req_str(case, "payload"))
    shape = _req_str(case, "shape")

    rec_arr = case.get("recipients") or []
    if rec_arr and isinstance(rec_arr[0], dict):
        key = _opening_key_of(rec_arr[0])
    else:
        key = _symmetric_key_of(
            _req_str(case, "key"),
            case.get("algorithm") if isinstance(case.get("algorithm"), str) else None,
        )

    if shape == "mac":
        parsed_m = CoseMac.parse_bytes(wire)
        v = parsed_m.verify(
            key, MacVerifyOptions(external_aad=external, recipient_certificate=recipient_cert)
        )
        return _ok_verification(v)

    detached = (
        _hex(_req_str(case, "detachedCiphertext")) if case.get("detached") is True else None
    )
    if shape == "encrypt0":
        ek = _symmetric_key_of(
            _req_str(case, "key"),
            case.get("algorithm") if isinstance(case.get("algorithm"), str) else None,
        )
        dec = CoseEncrypt0.parse_bytes(wire).decrypt(
            ek, DecryptOptions(external_aad=external, detached_ciphertext=detached)
        )
    else:
        dec = CoseEncrypt.parse_bytes(wire).decrypt(
            key,
            DecryptOptions(
                external_aad=external,
                detached_ciphertext=detached,
                recipient_certificate=recipient_cert,
            ),
        )
    if not dec.decrypted or dec.plaintext is None:
        return {"status": "ok", "verified": False, "reason": dec.reason or "decryption failed"}
    if dec.plaintext == payload:
        return {"status": "ok", "verified": True}
    return {
        "status": "ok",
        "verified": False,
        "reason": f"decrypted to {dec.plaintext.hex().upper()} rather than expected payload",
    }


def _run_cose_decrypt(case: dict[str, Any]) -> dict[str, Any]:
    checks: dict[str, Any] = {}
    rec_arr = case.get("recipients") or []
    first_rec = rec_arr[0] if (rec_arr and isinstance(rec_arr[0], dict)) else None
    try:
        cert = _cert_of_entry(first_rec)
    except CoseError as exc:
        return {"open": _rejected("open", exc.message)}
    checks["open"] = _capture("open", lambda: _open_cose_message(case, cert))
    if cert is not None:
        checks["openWithoutCertificate"] = _capture(None, lambda: _open_cose_message(case, None))
    return checks


def _run_cose_x509(case: dict[str, Any], corpus: Corpus) -> dict[str, Any]:
    checks: dict[str, Any] = {}
    try:
        key = corpus.private_key(_req_str(case, "signer"))
        chain = [corpus.certificate(name) for name in (case.get("chain") or [])]
        anchors = [corpus.certificate(name) for name in (case.get("trustAnchors") or [])]
        payload = _hex(_req_str(case, "payload"))
        if key.algorithm is None:
            raise CoseError("corpus key missing algorithm")
        params: list[tuple[Any, Any]] = [(HeaderLabel.ALGORITHM, key.algorithm.id)]
        if case.get("critical") is True:
            params.append((HeaderLabel.CRITICAL, [HeaderLabel.X5_CHAIN]))
        cose_chain = CoseCertificateChain(chain)
        params.append((HeaderLabel.X5_CHAIN, cose_chain.to_cbor()))

        tp_alg_id = case.get("thumbprintAlgorithm")
        tp_alg = (
            CoseAlgorithm.from_id(tp_alg_id) or CoseAlgorithm.SHA256
            if type(tp_alg_id) is int
            else CoseAlgorithm.SHA256
        )
        tp_name = case.get("thumbprintOf")
        if isinstance(tp_name, str):
            cert = corpus.certificate(tp_name)
            params.append((HeaderLabel.X5_T, CoseCertificateHash.from_certificate(cert, tp_alg).to_cbor()))

        protected = CoseHeaders(params)
        message = CoseSign1.sign_with_headers(
            payload, key, protected, options=Sign1Options(deterministic=True)
        )
        wire = message.to_bytes()
        checks["message"] = _ok_hex(wire)
        checks["thumbprint"] = _capture(
            None, lambda: _ok_hex(CoseCertificateHash.from_certificate(chain[0], tp_alg).value)
        )
        checks["subject"] = _ok_text(chain[0].subject.format_dn())
        checks["validate"] = _capture(
            None,
            lambda: _ok_chain_verification(
                CoseSign1.parse_bytes(wire).verify_with_certificate_chain(
                    anchors,
                    VerifyOptions(),
                    ChainValidationOptions(at=corpus.validate_at),
                )
            ),
        )
    except CoseError as exc:
        checks["message"] = _error(exc.message)
    return checks


def _protection(case: dict[str, Any]) -> dict[str, bool]:
    """The caller's demand that COSE protect the end-entity certificate, if a case makes it."""
    if "requireProtectedCertificate" not in case:
        return {}
    return {"require_protected_certificate": case["requireProtectedCertificate"]}


def _run_cose_x509_validate(case: dict[str, Any], corpus: Corpus) -> dict[str, Any]:
    checks: dict[str, Any] = {}

    def _val() -> dict[str, Any]:
        anchors = [corpus.certificate(name) for name in (case.get("trustAnchors") or [])]
        for hex_str in case.get("anchorCertificates") or []:
            anchors.append(X509Certificate.parse(_hex(hex_str)))
        parsed = CoseSign1.parse_bytes(_hex(_req_str(case, "message")))
        limit = {"max_certificates": case["maxCertificates"]} if "maxCertificates" in case else {}
        options = VerifyOptions()
        if "expectedAlgorithm" in case:
            options = VerifyOptions(
                expected_algorithm=CoseAlgorithm.from_name(case["expectedAlgorithm"])
            )
            if options.expected_algorithm is None:
                raise CoseError(f"Unknown algorithm '{case['expectedAlgorithm']}'")
        return _ok_chain_verification(
            parsed.verify_with_certificate_chain(
                anchors,
                options,
                ChainValidationOptions(at=corpus.validate_at, **limit),
                **_protection(case),
            )
        )

    checks["validate"] = _capture(None, _val)

    cs_obj = case.get("countersignature")
    if isinstance(cs_obj, dict):
        def _cs() -> dict[str, Any]:
            label = cs_obj.get("label")
            if label != 7:
                raise CoseError(f"This runner reads no countersignature at label {label}!")
            pub_key = corpus.certificate(_req_str(cs_obj, "signer")).public_key
            parsed = CoseSign1.parse_bytes(_hex(_req_str(case, "message")))
            cs_list = parsed.rfc8152_countersignatures()
            if len(cs_list) != 1:
                raise CoseError(
                    f"The message carries {len(cs_list)} RFC 8152 countersignatures, not one!"
                )
            return _ok_verification(parsed.verify_rfc8152_countersignature(cs_list[0], pub_key))

        checks["countersignature"] = _capture(None, _cs)
    return checks


def _run_cose_x509_signers(case: dict[str, Any], corpus: Corpus) -> dict[str, Any]:
    """Verify every signature of a COSE_Sign message against the chain it carries."""
    count = len(case["verdicts"])

    def _signature(index: int) -> dict[str, Any]:
        anchors = [corpus.certificate(name) for name in case["trustAnchors"]]
        parsed = CoseSign.parse_bytes(_hex(_req_str(case, "message")))
        if len(parsed.signatures) != count:
            raise CoseError(f"The message carries {len(parsed.signatures)} signatures, not {count}!")
        return _ok_chain_verification(
            parsed.verify_with_certificate_chain(
                parsed.signatures[index],
                anchors,
                VerifyOptions(),
                ChainValidationOptions(at=corpus.validate_at),
                **_protection(case),
            )
        )

    return {f"validate:{i}": _capture(None, lambda i=i: _signature(i)) for i in range(count)}


def observe_cose(suite: str, case: dict[str, Any], corpus: Corpus | None) -> dict[str, Any]:
    if suite == "cose-sign":
        return _run_cose_sign(case)
    if suite == "cose-verify":
        return _run_cose_verify(case)
    if suite == "cose-limits":
        return _run_cose_limits(case)
    if suite == "cose-crit":
        return _run_cose_crit(case)
    if suite == "cose-sign1-messages":
        return _run_cose_sign1_message(case)
    if suite == "cose-primitives":
        return _run_cose_primitive(case)
    if suite == "cose-mac0":
        return _run_cose_mac0(case)
    if suite == "cose-mac0-verify":
        return _run_cose_mac0_verify(case)
    if suite == "cose-encrypt":
        return _run_cose_encrypt(case)
    if suite == "cose-ecdh":
        if case.get("expected") == "reject":
            return _run_cose_decrypt(case)
        return _run_cose_encrypt(case)
    if suite == "cose-decrypt":
        return _run_cose_decrypt(case)
    if suite == "cose-x509":
        assert corpus is not None
        return _run_cose_x509(case, corpus)
    if suite in ("cose-x509-validate", "cose-x509-messages"):
        assert corpus is not None
        return _run_cose_x509_validate(case, corpus)
    if suite == "cose-x509-signers":
        assert corpus is not None
        return _run_cose_x509_signers(case, corpus)
    raise ValueError(f"unsupported COSE suite {suite}")
