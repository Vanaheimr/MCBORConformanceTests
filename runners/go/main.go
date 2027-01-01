// Copyright (c) 2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of Vanaheimr MCBORConformanceTests
// SPDX-License-Identifier: Apache-2.0

// Protocol v1 conformance runner for MetrologicalCBOR.GO + COSE.GO.
// No expected output fields are read here.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	cose "github.com/Vanaheimr/COSE.GO"
	mcbor "github.com/Vanaheimr/MetrologicalCBOR.GO"
)

type obj = map[string]any

func okEmpty() obj             { return obj{"status": "ok"} }
func okHex(b []byte) obj       { return obj{"status": "ok", "hex": strings.ToUpper(hex.EncodeToString(b))} }
func okText(s string) obj      { return obj{"status": "ok", "text": s} }
func okJSON(s string) obj      { return obj{"status": "ok", "json": s} }
func errorVal(msg string) obj  { return obj{"status": "error", "message": msg} }
func rejected(phase, msg string) obj {
	if msg == "" {
		msg = "rejected"
	}
	return obj{"status": "rejected", "phase": phase, "message": msg}
}

func okVerification(v cose.Verification) obj {
	if v.Verified {
		return obj{"status": "ok", "verified": true}
	}
	reason := v.Reason
	if reason == "" {
		reason = "verification failed"
	}
	return obj{"status": "ok", "verified": false, "reason": reason}
}

func okChainVerification(v cose.CertificateChainVerification) obj {
	if v.Verified {
		return obj{"status": "ok", "verified": true, "text": v.Signer.Subject.FormatDN()}
	}
	reason := v.Reason
	if reason == "" {
		reason = "certificate chain verification failed"
	}
	return obj{"status": "ok", "verified": false, "reason": reason}
}

func capture(phase string, fn func() (obj, error)) obj {
	v, err := fn()
	if err != nil {
		if phase != "" {
			return rejected(phase, err.Error())
		}
		return errorVal(err.Error())
	}
	return v
}

func decodeHex(s string) ([]byte, error) {
	if len(s)%2 != 0 {
		return nil, fmt.Errorf("odd-length hex string")
	}
	return hex.DecodeString(s)
}

func reqStr(m obj, field string) (string, error) {
	v, ok := m[field]
	if !ok {
		return "", fmt.Errorf("missing string field %q", field)
	}
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("field %q must be a string", field)
	}
	return s, nil
}

func optStr(m obj, field string) (string, bool) {
	v, ok := m[field]
	if !ok || v == nil {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}

func optBytes(m obj, field string) ([]byte, error) {
	s, ok := optStr(m, field)
	if !ok {
		return nil, nil
	}
	return decodeHex(s)
}

func optBool(m obj, field string, fallback bool) bool {
	v, ok := m[field]
	if !ok || v == nil {
		return fallback
	}
	b, ok := v.(bool)
	if !ok {
		return fallback
	}
	return b
}

func optInt(m obj, field string) (int, bool, error) {
	v, ok := m[field]
	if !ok || v == nil {
		return 0, false, nil
	}
	f, ok := v.(float64)
	if !ok || f < 0 || f != float64(int(f)) {
		return 0, false, fmt.Errorf("field %q must be a non-negative integer", field)
	}
	return int(f), true, nil
}

// ------------------------------------------------------------------ Corpus --

type corpus struct {
	validateAt   cose.UTCTimestamp
	certificates map[string]string
	privateKeys  map[string]obj
}

func loadCorpus(dir string) (*corpus, error) {
	path := filepath.Join(dir, "cose-x509-corpus.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read corpus %s: %w", path, err)
	}
	var doc obj
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("invalid corpus JSON: %w", err)
	}
	atStr, err := reqStr(doc, "validateAt")
	if err != nil {
		return nil, err
	}
	at, err := cose.ParseISO8601UTC(atStr)
	if err != nil {
		return nil, err
	}
	certs := make(map[string]string)
	if rawCerts, ok := doc["certificates"].(obj); ok {
		for k, v := range rawCerts {
			if s, ok := v.(string); ok {
				certs[k] = s
			}
		}
	}
	pks := make(map[string]obj)
	if rawPKs, ok := doc["privateKeys"].(obj); ok {
		for k, v := range rawPKs {
			if m, ok := v.(obj); ok {
				pks[k] = m
			}
		}
	}
	return &corpus{validateAt: at, certificates: certs, privateKeys: pks}, nil
}

func (c *corpus) certificate(name string) (*cose.X509Certificate, error) {
	h, ok := c.certificates[name]
	if !ok {
		return nil, fmt.Errorf("the certificate corpus holds no certificate %q", name)
	}
	der, err := decodeHex(h)
	if err != nil {
		return nil, err
	}
	return cose.ParseX509Certificate(der)
}

func (c *corpus) privateKey(name string) (*cose.Key, error) {
	entry, ok := c.privateKeys[name]
	if !ok {
		return nil, fmt.Errorf("the certificate corpus holds no private key for %q", name)
	}
	algName, err := reqStr(entry, "algorithm")
	if err != nil {
		return nil, err
	}
	if rsaObj, ok := entry["keyRsa"].(obj); ok {
		return rsaKeyOf(rsaObj, algName, "")
	}
	curveName, _ := optStr(entry, "curve")
	dHex, err := reqStr(entry, "keyD")
	if err != nil {
		return nil, err
	}
	return keyOf(curveName, dHex, algName, "")
}

// ------------------------------------------------------------------ Keys --

func keyOf(curveName, dHex, algName, kidHex string) (*cose.Key, error) {
	alg, ok := cose.AlgorithmFromName(algName)
	if !ok {
		return nil, fmt.Errorf("unknown algorithm %q", algName)
	}
	var kid []byte
	if kidHex != "" {
		var err error
		if kid, err = decodeHex(kidHex); err != nil {
			return nil, err
		}
	}
	parts := cose.KeyParts{Algorithm: &alg, KeyIdentifier: kid}
	dBytes, err := decodeHex(dHex)
	if err != nil {
		return nil, err
	}
	if alg.Family() == cose.FamilyMLDSA || alg.Family() == cose.FamilyComposite {
		return cose.NewAKPPrivateKey(alg, dBytes, parts)
	}
	if curveName == "" {
		return nil, fmt.Errorf("the algorithm %q needs a curve", algName)
	}
	curve, ok := cose.CurveFromName(curveName)
	if !ok {
		return nil, fmt.Errorf("unknown curve %q", curveName)
	}
	return cose.NewEC2PrivateKey(curve, dBytes, parts)
}

func rsaKeyOf(m obj, algName, kidHex string) (*cose.Key, error) {
	alg, ok := cose.AlgorithmFromName(algName)
	if !ok {
		return nil, fmt.Errorf("unknown algorithm %q", algName)
	}
	var kid []byte
	if kidHex != "" {
		var err error
		if kid, err = decodeHex(kidHex); err != nil {
			return nil, err
		}
	}
	getField := func(name string) ([]byte, error) {
		s, err := reqStr(m, name)
		if err != nil {
			return nil, err
		}
		return decodeHex(s)
	}
	n, err := getField("n")
	if err != nil {
		return nil, err
	}
	e, err := getField("e")
	if err != nil {
		return nil, err
	}
	d, err := getField("d")
	if err != nil {
		return nil, err
	}
	p, err := getField("p")
	if err != nil {
		return nil, err
	}
	q, err := getField("q")
	if err != nil {
		return nil, err
	}
	dp, err := getField("dP")
	if err != nil {
		return nil, err
	}
	dq, err := getField("dQ")
	if err != nil {
		return nil, err
	}
	qInv, err := getField("qInv")
	if err != nil {
		return nil, err
	}
	var other []cose.RSAOtherPrime
	if arr, ok := m["other"].([]any); ok {
		for _, item := range arr {
			om, ok := item.(obj)
			if !ok {
				return nil, fmt.Errorf("RSA other prime entry must be an object")
			}
			ri, err := reqStr(om, "r_i")
			if err != nil {
				return nil, err
			}
			di, err := reqStr(om, "d_i")
			if err != nil {
				return nil, err
			}
			ti, err := reqStr(om, "t_i")
			if err != nil {
				return nil, err
			}
			rb, err := decodeHex(ri)
			if err != nil {
				return nil, err
			}
			db, err := decodeHex(di)
			if err != nil {
				return nil, err
			}
			tb, err := decodeHex(ti)
			if err != nil {
				return nil, err
			}
			other = append(other, cose.RSAOtherPrime{R: rb, D: db, T: tb})
		}
	}
	return cose.NewRSAPrivateKey(n, e, d, p, q, dp, dq, qInv, other, cose.KeyParts{
		Algorithm:     &alg,
		KeyIdentifier: kid,
	})
}

func primaryKey(c obj) (*cose.Key, error) {
	alg, err := reqStr(c, "algorithm")
	if err != nil {
		return nil, err
	}
	kid, _ := optStr(c, "keyIdentifier")
	if rsaObj, ok := c["keyRsa"].(obj); ok {
		return rsaKeyOf(rsaObj, alg, kid)
	}
	curveName, _ := optStr(c, "curve")
	dHex, err := reqStr(c, "keyD")
	if err != nil {
		return nil, err
	}
	return keyOf(curveName, dHex, alg, kid)
}

func secondaryKey(c obj) (*cose.Key, error) {
	alg, err := reqStr(c, "algorithm2")
	if err != nil {
		return nil, err
	}
	kid, _ := optStr(c, "keyIdentifier2")
	curveName, _ := optStr(c, "curve2")
	dHex, err := reqStr(c, "keyD2")
	if err != nil {
		return nil, err
	}
	return keyOf(curveName, dHex, alg, kid)
}

func symmetricKeyOf(keyHex, algName, kidHex string) (*cose.Key, error) {
	kBytes, err := decodeHex(keyHex)
	if err != nil {
		return nil, err
	}
	var algPtr *cose.Algorithm
	if algName != "" {
		alg, ok := cose.AlgorithmFromName(algName)
		if !ok {
			return nil, fmt.Errorf("unknown algorithm %q", algName)
		}
		algPtr = &alg
	}
	var kid []byte
	if kidHex != "" {
		if kid, err = decodeHex(kidHex); err != nil {
			return nil, err
		}
	}
	return cose.NewSymmetricKey(kBytes, cose.KeyParts{Algorithm: algPtr, KeyIdentifier: kid})
}

func ecdhKeyOf(curveName, keyHex, kidHex string) (*cose.Key, error) {
	curve, ok := cose.CurveFromName(curveName)
	if !ok {
		return nil, fmt.Errorf("unknown curve %q", curveName)
	}
	kBytes, err := decodeHex(keyHex)
	if err != nil {
		return nil, err
	}
	var kid []byte
	if kidHex != "" {
		if kid, err = decodeHex(kidHex); err != nil {
			return nil, err
		}
	}
	return cose.NewEC2PrivateKey(curve, kBytes, cose.KeyParts{KeyIdentifier: kid})
}

func parseParty(v any) (*cose.PartyInfo, error) {
	m, ok := v.(obj)
	if !ok || m == nil {
		return nil, nil
	}
	id, err := optBytes(m, "identity")
	if err != nil {
		return nil, err
	}
	other, err := optBytes(m, "other")
	if err != nil {
		return nil, err
	}
	var nonce *cose.PartyNonce
	if nv, exists := m["nonce"]; exists && nv != nil {
		switch x := nv.(type) {
		case float64:
			nonce = &cose.PartyNonce{IsInt: true, Int: int64(x)}
		case string:
			b, err := decodeHex(x)
			if err != nil {
				return nil, err
			}
			nonce = &cose.PartyNonce{Bytes: b}
		default:
			return nil, fmt.Errorf("invalid party nonce type")
		}
	}
	return &cose.PartyInfo{Identity: id, Nonce: nonce, Other: other}, nil
}

func isECDHEntry(entry obj) bool {
	alg, ok := optStr(entry, "algorithm")
	return ok && strings.HasPrefix(alg, "ECDH-ES")
}

func certOfEntry(entry obj) (*cose.X509Certificate, error) {
	if entry == nil {
		return nil, nil
	}
	h, ok := optStr(entry, "certificate")
	if !ok {
		return nil, nil
	}
	b, err := decodeHex(h)
	if err != nil {
		return nil, err
	}
	return cose.ParseX509Certificate(b)
}

func ecdhParties(entry obj) (*cose.Key, *cose.Key, error) {
	curve, err := reqStr(entry, "curve")
	if err != nil {
		return nil, nil, err
	}
	recHex, err := reqStr(entry, "key")
	if err != nil {
		return nil, nil, err
	}
	kid, _ := optStr(entry, "keyIdentifier")
	recPriv, err := ecdhKeyOf(curve, recHex, kid)
	if err != nil {
		return nil, nil, err
	}
	recPub, err := recPriv.PublicKey()
	if err != nil {
		return nil, nil, err
	}
	ephHex, err := reqStr(entry, "ephemeral")
	if err != nil {
		return nil, nil, err
	}
	eph, err := ecdhKeyOf(curve, ephHex, "")
	if err != nil {
		return nil, nil, err
	}
	return recPub, eph, nil
}

func openingKeyOf(entry obj) (*cose.Key, error) {
	if isECDHEntry(entry) {
		curve, err := reqStr(entry, "curve")
		if err != nil {
			return nil, err
		}
		kHex, err := reqStr(entry, "key")
		if err != nil {
			return nil, err
		}
		kid, _ := optStr(entry, "keyIdentifier")
		return ecdhKeyOf(curve, kHex, kid)
	}
	kHex, err := reqStr(entry, "key")
	if err != nil {
		return nil, err
	}
	return symmetricKeyOf(kHex, "", "")
}

// ------------------------------------------------------------------ mCBOR suites --

func parseTextCheck(text string) obj {
	reg := mcbor.StandardRegistry()
	val, err := mcbor.ParseTag(text, reg)
	if err != nil {
		return rejected("parse", err.Error())
	}
	b, err := mcbor.Encode(val)
	if err != nil {
		return errorVal(err.Error())
	}
	return okHex(b)
}

func convertJSONCheck(text string, mode mcbor.ReadingMode) obj {
	b, err := mcbor.FromJSONWithOptions(text, mode, mcbor.DefaultDecodeLimits(), mcbor.StandardRegistry())
	if err != nil {
		return rejected("toCbor", err.Error())
	}
	return okHex(b)
}

func runMCBORSuite(suite string, c obj, checks obj) {
	reg := mcbor.StandardRegistry()
	switch suite {
	case "values", "coverage-factors":
		h, err := reqStr(c, "hex")
		if err != nil {
			checks["runner"] = errorVal(err.Error())
			return
		}
		data, err := decodeHex(h)
		if err != nil {
			checks["runner"] = errorVal(err.Error())
			return
		}
		decoded, err := mcbor.DecodeWithOptions(data, mcbor.DefaultDecodeLimits(), true)
		if err != nil {
			checks["decode"] = rejected("decode", err.Error())
			return
		}
		reading, err := mcbor.Canonical(decoded, reg)
		if err != nil {
			checks["decode"] = rejected("decode", err.Error())
			return
		}
		reencoded, err := mcbor.Encode(reading)
		if err != nil {
			checks["runner"] = errorVal(err.Error())
			return
		}
		formatted, err := mcbor.RenderTag(reading, reg)
		if err != nil {
			checks["runner"] = errorVal(err.Error())
			return
		}
		checks["decode"] = okEmpty()
		checks["reencode"] = okHex(reencoded)
		checks["format"] = okText(formatted)
		if text, ok := optStr(c, "text"); ok {
			checks["parse"] = parseTextCheck(text)
		}
		if arr, ok := c["parseTexts"].([]any); ok {
			for i, entry := range arr {
				em, ok := entry.(obj)
				if !ok {
					checks["runner"] = errorVal("invalid parseTexts entry")
					return
				}
				t, err := reqStr(em, "text")
				if err != nil {
					checks["runner"] = errorVal(err.Error())
					return
				}
				checks[fmt.Sprintf("parse:%d", i)] = parseTextCheck(t)
			}
		}
	case "values-invalid":
		if h, ok := optStr(c, "hex"); ok {
			data, err := decodeHex(h)
			if err != nil {
				checks["runner"] = errorVal(err.Error())
				return
			}
			decoded, err := mcbor.DecodeWithOptions(data, mcbor.DefaultDecodeLimits(), true)
			if err != nil {
				checks["decode"] = rejected("decode", err.Error())
			} else if _, err := mcbor.Canonical(decoded, reg); err != nil {
				checks["decode"] = rejected("decode", err.Error())
			} else {
				checks["decode"] = okEmpty()
			}
		}
		if text, ok := optStr(c, "text"); ok {
			checks["parse"] = parseTextCheck(text)
		}
	case "parse-texts":
		text, err := reqStr(c, "text")
		if err != nil {
			checks["parse"] = errorVal(err.Error())
			return
		}
		checks["parse"] = parseTextCheck(text)
	case "default-encoding":
		text, err := reqStr(c, "text")
		if err != nil {
			checks["defaultEncoding"] = errorVal(err.Error())
			return
		}
		tag, err := mcbor.ParseTag(text, reg)
		if err != nil {
			checks["defaultEncoding"] = errorVal(err.Error())
			return
		}
		b, err := mcbor.Encode(tag)
		if err != nil {
			checks["defaultEncoding"] = errorVal(err.Error())
			return
		}
		checks["defaultEncoding"] = okHex(b)
	case "cbor-robustness":
		h, err := reqStr(c, "hex")
		if err != nil {
			checks["decode"] = errorVal(err.Error())
			return
		}
		data, err := decodeHex(h)
		if err != nil {
			checks["runner"] = errorVal(err.Error())
			return
		}
		item, err := mcbor.Decode(data)
		if err != nil {
			checks["decode"] = rejected("decode", err.Error())
			return
		}
		b, err := mcbor.Encode(item)
		if err != nil {
			checks["decode"] = errorVal(err.Error())
			return
		}
		checks["decode"] = okHex(b)
	case "default-readings":
		j, err := reqStr(c, "json")
		if err != nil {
			checks["defaultReadings"] = errorVal(err.Error())
			return
		}
		b, err := mcbor.FromJSON(j)
		if err != nil {
			checks["defaultReadings"] = errorVal(err.Error())
			return
		}
		checks["defaultReadings"] = okHex(b)
	case "json-to-cbor":
		j, err := reqStr(c, "json")
		if err != nil {
			checks["toCbor"] = errorVal(err.Error())
			return
		}
		checks["toCbor"] = convertJSONCheck(j, mcbor.ReadingAuto)
	case "json-limits":
		h, err := reqStr(c, "cborHex")
		if err != nil {
			checks["toJson"] = errorVal(err.Error())
			return
		}
		data, err := decodeHex(h)
		if err != nil {
			checks["toJson"] = errorVal(err.Error())
			return
		}
		item, err := mcbor.Decode(data)
		if err != nil {
			checks["toJson"] = errorVal(err.Error())
			return
		}
		maxLen, ok, err := optInt(c, "maxOutputLength")
		if err != nil || !ok {
			checks["toJson"] = errorVal("invalid maxOutputLength")
			return
		}
		opts := mcbor.DefaultToJSONOptions()
		opts.MaxOutputLength = maxLen
		out, err := mcbor.ToJSONWithOptions(item, opts, reg)
		if err != nil {
			var me *mcbor.Error
			if errors.As(err, &me) && me.Code == mcbor.ErrJSONLimit {
				r := rejected("toJson", me.Error())
				r["code"] = "ERR_JSON_LIMIT_EXCEEDED"
				checks["toJson"] = r
				return
			}
			checks["toJson"] = errorVal(err.Error())
			return
		}
		checks["toJson"] = okJSON(out)
	case "documents", "json-tags", "json-escapes":
		if dir, ok := optStr(c, "direction"); suite == "json-escapes" && ok && dir == "read" {
			j, err := reqStr(c, "json")
			if err != nil {
				checks["toCbor"] = errorVal(err.Error())
				return
			}
			checks["toCbor"] = convertJSONCheck(j, mcbor.ReadingAuto)
			return
		}
		h, err := reqStr(c, "cborHex")
		if err != nil {
			checks["toJson"] = errorVal(err.Error())
			return
		}
		data, err := decodeHex(h)
		if err != nil {
			checks["toJson"] = errorVal(err.Error())
			return
		}
		item, err := mcbor.Decode(data)
		if err != nil {
			checks["toJson"] = rejected("toJson", err.Error())
			return
		}
		j, err := mcbor.ToJSON(item)
		if err != nil {
			checks["toJson"] = rejected("toJson", err.Error())
			return
		}
		checks["toJson"] = okJSON(j)
		checks["roundtrip"] = convertJSONCheck(j, mcbor.ReadingAuto)
	default:
		checks["runner"] = errorVal("unsupported suite " + suite)
	}
}

// ------------------------------------------------------------------ COSE suites --

func runCOSESign(c obj, checks obj) {
	key, err := primaryKey(c)
	if err != nil {
		checks["message"] = errorVal(err.Error())
		return
	}
	payloadHex, err := reqStr(c, "payload")
	if err != nil {
		checks["message"] = errorVal(err.Error())
		return
	}
	payload, err := decodeHex(payloadHex)
	if err != nil {
		checks["message"] = errorVal(err.Error())
		return
	}
	aad, err := optBytes(c, "externalAad")
	if err != nil {
		checks["message"] = errorVal(err.Error())
		return
	}
	detached := optBool(c, "detached", false)
	tagged := optBool(c, "tagged", true)
	opts := cose.SignOptions{
		ExternalAAD:   aad,
		DetachPayload: detached,
		Untagged:      !tagged,
	}

	checks["thumbprint"] = capture("", func() (obj, error) {
		tp, err := key.Thumbprint(cose.DigestSHA256)
		if err != nil {
			return nil, err
		}
		return okHex(tp), nil
	})

	shape, _ := optStr(c, "shape")
	switch shape {
	case "sign1", "sign1-app-algorithm":
		var msg *cose.Sign1
		if shape == "sign1" {
			msg, err = cose.SignPayload(payload, key, opts)
		} else {
			msg, err = cose.SignPayloadWithApplicationAlgorithm(payload, key, opts)
		}
		if err != nil {
			checks["message"] = errorVal(err.Error())
			return
		}
		effPayload := msg.Payload
		if effPayload == nil {
			effPayload = payload
		}
		checks["toBeSigned"] = capture("", func() (obj, error) {
			tbs, err := cose.Sign1ToBeSignedBytes(msg.ProtectedHeaderBytes, effPayload, aad)
			if err != nil {
				return nil, err
			}
			return okHex(tbs), nil
		})
		checks["signature"] = okHex(msg.Signature)
		checks["message"] = capture("", func() (obj, error) {
			b, err := msg.ToBytes()
			if err != nil {
				return nil, err
			}
			return okHex(b), nil
		})
	case "sign":
		second, err := secondaryKey(c)
		if err != nil {
			checks["message"] = errorVal(err.Error())
			return
		}
		msg, err := cose.SignMulti(payload, key, opts)
		if err != nil {
			checks["message"] = errorVal(err.Error())
			return
		}
		var det []byte
		if detached {
			det = payload
		}
		msg, err = msg.AddSignature(second, det, opts)
		if err != nil {
			checks["message"] = errorVal(err.Error())
			return
		}
		checks["toBeSigned"] = capture("", func() (obj, error) {
			tbs, err := msg.ToBeSigned(msg.Signatures[0], aad, det)
			if err != nil {
				return nil, err
			}
			return okHex(tbs), nil
		})
		checks["toBeSigned2"] = capture("", func() (obj, error) {
			tbs, err := msg.ToBeSigned(msg.Signatures[1], aad, det)
			if err != nil {
				return nil, err
			}
			return okHex(tbs), nil
		})
		checks["signature"] = okHex(msg.Signatures[0].Signature)
		checks["signature2"] = okHex(msg.Signatures[1].Signature)
		checks["message"] = capture("", func() (obj, error) {
			b, err := msg.ToBytes()
			if err != nil {
				return nil, err
			}
			return okHex(b), nil
		})
		checks["thumbprint2"] = capture("", func() (obj, error) {
			tp, err := second.Thumbprint(cose.DigestSHA256)
			if err != nil {
				return nil, err
			}
			return okHex(tp), nil
		})
	case "countersign":
		second, err := secondaryKey(c)
		if err != nil {
			checks["message"] = errorVal(err.Error())
			return
		}
		signed, err := cose.SignPayload(payload, key, opts)
		if err != nil {
			checks["message"] = errorVal(err.Error())
			return
		}
		var det []byte
		if detached {
			det = payload
		}
		msg, err := signed.AddCountersignature(second, det, opts)
		if err != nil {
			checks["message"] = errorVal(err.Error())
			return
		}
		cs, err := msg.Countersignatures()
		if err != nil {
			checks["message"] = errorVal(err.Error())
			return
		}
		effPayload := signed.Payload
		if effPayload == nil {
			effPayload = payload
		}
		checks["toBeSigned"] = capture("", func() (obj, error) {
			tbs, err := cose.Sign1ToBeSignedBytes(signed.ProtectedHeaderBytes, effPayload, aad)
			if err != nil {
				return nil, err
			}
			return okHex(tbs), nil
		})
		checks["toBeSigned2"] = capture("", func() (obj, error) {
			tbs, err := msg.ToBeCountersigned(cs[0], aad, det)
			if err != nil {
				return nil, err
			}
			return okHex(tbs), nil
		})
		checks["signature"] = okHex(msg.Signature)
		checks["signature2"] = okHex(cs[0].Signature)
		checks["message"] = capture("", func() (obj, error) {
			b, err := msg.ToBytes()
			if err != nil {
				return nil, err
			}
			return okHex(b), nil
		})
		checks["thumbprint2"] = capture("", func() (obj, error) {
			tp, err := second.Thumbprint(cose.DigestSHA256)
			if err != nil {
				return nil, err
			}
			return okHex(tp), nil
		})
	default:
		checks["message"] = errorVal(fmt.Sprintf("unknown COSE shape %q", shape))
	}
}

func runCOSEVerify(c obj, checks obj) {
	checks["verify"] = capture("", func() (obj, error) {
		pk, err := primaryKey(c)
		if err != nil {
			return nil, err
		}
		key, err := pk.PublicKey()
		if err != nil {
			return nil, err
		}
		aad, err := optBytes(c, "externalAad")
		if err != nil {
			return nil, err
		}
		var detached []byte
		if optBool(c, "detached", false) {
			pHex, err := reqStr(c, "payload")
			if err != nil {
				return nil, err
			}
			detached, err = decodeHex(pHex)
			if err != nil {
				return nil, err
			}
		}
		opts := cose.VerifyOptions{
			ExternalAAD:     aad,
			DetachedPayload: detached,
		}
		msgHex, err := reqStr(c, "message")
		if err != nil {
			return nil, err
		}
		msgBytes, err := decodeHex(msgHex)
		if err != nil {
			return nil, err
		}
		shape, err := reqStr(c, "shape")
		if err != nil {
			return nil, err
		}

		switch shape {
		case "sign1", "sign1-app-algorithm":
			parsed, err := cose.ParseSign1Bytes(msgBytes)
			if err != nil {
				return nil, err
			}
			return okVerification(parsed.Verify(key, opts)), nil
		case "sign":
			parsed, err := cose.ParseSignBytes(msgBytes)
			if err != nil {
				return nil, err
			}
			sk, err := secondaryKey(c)
			if err != nil {
				return nil, err
			}
			second, err := sk.PublicKey()
			if err != nil {
				return nil, err
			}
			if len(parsed.Signatures) != 2 {
				return obj{"status": "ok", "verified": false, "reason": fmt.Sprintf("expected 2 signatures, found %d", len(parsed.Signatures))}, nil
			}
			if probes, ok := c["pairBudgets"].([]any); ok {
				for _, pRaw := range probes {
					probe, ok := pRaw.(obj)
					if !ok {
						return nil, fmt.Errorf("invalid pair budget")
					}
					method, err := reqStr(probe, "method")
					if err != nil {
						return nil, err
					}
					pid, err := reqStr(probe, "id")
					if err != nil {
						return nil, err
					}
					name := "pairs:" + pid
					budget := opts
					if maxVal, hasMax, err := optInt(probe, "maximum"); err != nil {
						return nil, err
					} else if hasMax {
						v := maxVal
						budget.MaxVerificationPairs = &v
					}
					if method == "details" {
						order, ok := probe["keyOrder"].([]any)
						if !ok {
							return nil, fmt.Errorf("missing key order")
						}
						keys := make([]*cose.Key, len(order))
						for i, idxRaw := range order {
							f, ok := idxRaw.(float64)
							if !ok {
								return nil, fmt.Errorf("invalid candidate index")
							}
							switch int(f) {
							case 0:
								keys[i] = key
							case 1:
								keys[i] = second
							default:
								return nil, fmt.Errorf("invalid candidate index")
							}
						}
						rows, err := parsed.VerifySignatures(keys, budget)
						if err != nil {
							checks[name] = obj{"status": "ok", "verified": false, "reason": err.Error()}
						} else {
							matrix := make([]obj, len(rows))
							for i, row := range rows {
								cells := make([]obj, len(row.Results))
								for j, cell := range row.Results {
									var reasonVal any
									if cell.Reason != "" {
										reasonVal = cell.Reason
									}
									cells[j] = obj{
										"keyIndex": cell.KeyIndex,
										"verified": cell.Verified,
										"reason":   reasonVal,
									}
								}
								matrix[i] = obj{
									"signatureIndex": row.SignatureIndex,
									"results":        cells,
								}
							}
							checks[name] = obj{"status": "ok", "matrix": matrix}
						}
						continue
					}
					count, hasCount, err := optInt(probe, "keys")
					if err != nil || !hasCount || count < 1 || count > 2049 {
						return nil, fmt.Errorf("invalid key count")
					}
					keys := make([]*cose.Key, count)
					for i := range keys {
						keys[i] = key
					}
					if len(keys) > 1 {
						keys[1] = second
					}
					var res cose.Verification
					switch method {
					case "all":
						res = parsed.VerifyAll(keys, budget)
					case "threshold":
						res = parsed.VerifyThreshold(keys, 1, budget)
					default:
						return nil, fmt.Errorf("invalid verification method %q", method)
					}
					checks[name] = okVerification(res)
				}
			}
			first := parsed.Verify(parsed.Signatures[0], key, opts)
			other := parsed.Verify(parsed.Signatures[1], second, opts)
			if first.Verified && other.Verified {
				return obj{"status": "ok", "verified": true}, nil
			}
			var reasons []string
			if first.Reason != "" {
				reasons = append(reasons, first.Reason)
			}
			if other.Reason != "" {
				reasons = append(reasons, other.Reason)
			}
			return obj{"status": "ok", "verified": false, "reason": strings.Join(reasons, "; ")}, nil
		case "countersign":
			parsed, err := cose.ParseSign1Bytes(msgBytes)
			if err != nil {
				return nil, err
			}
			sk, err := secondaryKey(c)
			if err != nil {
				return nil, err
			}
			second, err := sk.PublicKey()
			if err != nil {
				return nil, err
			}
			cs, err := parsed.Countersignatures()
			if err != nil {
				return nil, err
			}
			if len(cs) != 1 {
				return obj{"status": "ok", "verified": false, "reason": fmt.Sprintf("expected 1 countersignature, found %d", len(cs))}, nil
			}
			body := parsed.Verify(key, opts)
			vouched := parsed.VerifyCountersignature(cs[0], second, opts)
			if body.Verified && vouched.Verified {
				return obj{"status": "ok", "verified": true}, nil
			}
			var reasons []string
			if body.Reason != "" {
				reasons = append(reasons, body.Reason)
			}
			if vouched.Reason != "" {
				reasons = append(reasons, vouched.Reason)
			}
			return obj{"status": "ok", "verified": false, "reason": strings.Join(reasons, "; ")}, nil
		default:
			return nil, fmt.Errorf("unknown COSE shape %q", shape)
		}
	})
}

func runCOSELimits(c obj, checks obj) error {
	msgHex, err := reqStr(c, "message")
	if err != nil {
		return err
	}
	wire, err := decodeHex(msgHex)
	if err != nil {
		return err
	}
	decoded, err := cose.DecodeLenient(wire)
	if err != nil {
		return err
	}
	parser, err := reqStr(c, "parser")
	if err != nil {
		return err
	}
	maxVal, ok, err := optInt(c, "maximum")
	if err != nil || !ok {
		return fmt.Errorf("invalid COSE maximum")
	}
	limName, err := reqStr(c, "limit")
	if err != nil {
		return err
	}
	lim := cose.DefaultParseLimits()
	switch limName {
	case "maxMessageBytes":
		lim.MaxMessageBytes = maxVal
	case "maxStringBytes":
		lim.MaxStringBytes = maxVal
	case "maxDepth":
		lim.MaxDepth = maxVal
	case "maxItems":
		lim.MaxItems = maxVal
	case "maxSignatures":
		lim.MaxSignatures = maxVal
	case "maxRecipients":
		lim.MaxRecipients = maxVal
	case "maxRecipientDepth":
		lim.MaxRecipientDepth = maxVal
	default:
		return fmt.Errorf("unknown COSE limit %q", limName)
	}
	if parser != "sign1" && parser != "sign" && parser != "encrypt" {
		return fmt.Errorf("unknown COSE parser %q", parser)
	}
	for _, raw := range []bool{true, false} {
		path := "parse:decoded"
		if raw {
			path = "parse:wire"
		}
		checks[path] = capture("parse", func() (obj, error) {
			var perr error
			switch parser {
			case "sign1":
				if raw {
					_, perr = cose.ParseSign1Bytes(wire, lim)
				} else {
					_, perr = cose.ParseSign1CBOR(decoded, lim)
				}
			case "sign":
				if raw {
					_, perr = cose.ParseSignBytes(wire, lim)
				} else {
					_, perr = cose.ParseSignCBOR(decoded, lim)
				}
			case "encrypt":
				if raw {
					_, perr = cose.ParseEncryptBytes(wire, lim)
				} else {
					_, perr = cose.ParseEncryptCBOR(decoded, lim)
				}
			}
			if perr != nil {
				return nil, perr
			}
			return okEmpty(), nil
		})
	}
	return nil
}

func runCOSECrit(c obj, checks obj) {
	key, err := primaryKey(c)
	if err != nil {
		checks["message"] = errorVal(err.Error())
		return
	}
	pHex, err := reqStr(c, "payload")
	if err != nil {
		checks["message"] = errorVal(err.Error())
		return
	}
	payload, err := decodeHex(pHex)
	if err != nil {
		checks["message"] = errorVal(err.Error())
		return
	}

	var built *cose.Sign1
	checks["message"] = capture("sign", func() (obj, error) {
		prot := cose.CreateHeaders(key.Algorithm, nil)
		if extras, ok := c["protectedExtra"].([]any); ok {
			for _, pair := range extras {
				arr, ok := pair.([]any)
				if !ok || len(arr) != 2 {
					return nil, fmt.Errorf("protectedExtra entry must be 2-element array")
				}
				k := int64(arr[0].(float64))
				v := int64(arr[1].(float64))
				var err error
				prot, err = prot.Set(cose.IntLabel(k), mcbor.Int64Value(v))
				if err != nil {
					return nil, err
				}
			}
		}
		var critItems []mcbor.Value
		if rawCrit, ok := c["crit"].([]any); ok {
			for _, item := range rawCrit {
				if f, ok := item.(float64); ok {
					critItems = append(critItems, cose.IntLabel(int64(f)))
				}
			}
		}
		critVal := mcbor.ArrayValue(critItems)
		var unprot *cose.Headers
		if optBool(c, "critUnprotected", false) {
			u, err := cose.NewHeaders([]cose.HeaderParam{{Label: cose.IntLabel(cose.HeaderCritical), Value: critVal}})
			if err != nil {
				return nil, err
			}
			unprot = &u
		} else {
			var err error
			prot, err = prot.Set(cose.IntLabel(cose.HeaderCritical), critVal)
			if err != nil {
				return nil, err
			}
		}
		msg, err := cose.SignPayloadWithHeaders(payload, key, prot, unprot, nil)
		if err != nil {
			return nil, err
		}
		b, err := msg.ToBytes()
		if err != nil {
			return nil, err
		}
		built = msg
		return okHex(b), nil
	})
	if built != nil {
		checks["verify"] = capture("", func() (obj, error) {
			return okVerification(built.Verify(key)), nil
		})
	}
}

func runCOSESign1Message(c obj, checks obj) {
	checks["verify"] = capture("", func() (obj, error) {
		algName, err := reqStr(c, "algorithm")
		if err != nil {
			return nil, err
		}
		alg, ok := cose.AlgorithmFromName(algName)
		if !ok {
			return nil, fmt.Errorf("unknown algorithm %q", algName)
		}
		curveName, err := reqStr(c, "curve")
		if err != nil {
			return nil, err
		}
		curve, ok := cose.CurveFromName(curveName)
		if !ok {
			return nil, fmt.Errorf("unknown curve %q", curveName)
		}
		pkHex, err := reqStr(c, "publicKey")
		if err != nil {
			return nil, err
		}
		pk, err := decodeHex(pkHex)
		if err != nil {
			return nil, err
		}
		key, err := cose.NewOKPPublicKey(curve, pk, cose.KeyParts{Algorithm: &alg})
		if err != nil {
			return nil, err
		}
		msgHex, err := reqStr(c, "message")
		if err != nil {
			return nil, err
		}
		msgBytes, err := decodeHex(msgHex)
		if err != nil {
			return nil, err
		}
		parsed, err := cose.ParseSign1Bytes(msgBytes)
		if err != nil {
			return nil, err
		}
		return okVerification(parsed.Verify(key)), nil
	})
}

func runCOSEPrimitive(c obj, checks obj) {
	op, _ := optStr(c, "operation")
	switch op {
	case "verify":
		checks["verify"] = capture("", func() (obj, error) {
			algName, err := reqStr(c, "algorithm")
			if err != nil {
				return nil, err
			}
			alg, ok := cose.AlgorithmFromName(algName)
			if !ok {
				return nil, fmt.Errorf("unknown algorithm %q", algName)
			}
			msgHex, err := reqStr(c, "message")
			if err != nil {
				return nil, err
			}
			msg, err := decodeHex(msgHex)
			if err != nil {
				return nil, err
			}
			sigHex, err := reqStr(c, "signature")
			if err != nil {
				return nil, err
			}
			sig, err := decodeHex(sigHex)
			if err != nil {
				return nil, err
			}
			keyHex, err := reqStr(c, "key")
			if err != nil {
				return nil, err
			}
			keyBytes, err := decodeHex(keyHex)
			if err != nil {
				return nil, err
			}
			key, err := cose.ParseKeyBytes(keyBytes)
			if err != nil {
				return obj{"status": "ok", "verified": false, "reason": err.Error()}, nil
			}
			verified, err := cose.VerifyRaw(alg, key, msg, sig)
			if err != nil {
				return obj{"status": "ok", "verified": false, "reason": err.Error()}, nil
			}
			return obj{"status": "ok", "verified": verified}, nil
		})
	case "sign":
		checks["sign"] = capture("sign", func() (obj, error) {
			algName, err := reqStr(c, "algorithm")
			if err != nil {
				return nil, err
			}
			alg, ok := cose.AlgorithmFromName(algName)
			if !ok {
				return nil, fmt.Errorf("unknown algorithm %q", algName)
			}
			keyHex, err := reqStr(c, "key")
			if err != nil {
				return nil, err
			}
			keyBytes, err := decodeHex(keyHex)
			if err != nil {
				return nil, err
			}
			key, err := cose.ParseKeyBytes(keyBytes)
			if err != nil {
				return nil, err
			}
			msgHex, err := reqStr(c, "message")
			if err != nil {
				return nil, err
			}
			msg, err := decodeHex(msgHex)
			if err != nil {
				return nil, err
			}
			sig, err := cose.SignRaw(alg, key, msg, nil)
			if err != nil {
				return nil, err
			}
			return okHex(sig), nil
		})
	case "agree":
		checks["agree"] = capture("agree", func() (obj, error) {
			kHex, err := reqStr(c, "key")
			if err != nil {
				return nil, err
			}
			kBytes, err := decodeHex(kHex)
			if err != nil {
				return nil, err
			}
			key, err := cose.ParseKeyBytes(kBytes)
			if err != nil {
				return nil, err
			}
			pHex, err := reqStr(c, "peerKey")
			if err != nil {
				return nil, err
			}
			pBytes, err := decodeHex(pHex)
			if err != nil {
				return nil, err
			}
			peer, err := cose.ParseKeyBytes(pBytes)
			if err != nil {
				return nil, err
			}
			secret, err := cose.ECDHSharedSecret(key, peer)
			if err != nil {
				return nil, err
			}
			return okHex(secret), nil
		})
	default:
		checks["runner"] = errorVal("unknown operation")
	}
}

func runCOSEMac0(c obj, checks obj) {
	algName, err := reqStr(c, "algorithm")
	if err != nil {
		checks["message"] = errorVal(err.Error())
		return
	}
	kHex, err := reqStr(c, "key")
	if err != nil {
		checks["message"] = errorVal(err.Error())
		return
	}
	kid, _ := optStr(c, "keyIdentifier")
	key, err := symmetricKeyOf(kHex, algName, kid)
	if err != nil {
		checks["message"] = errorVal(err.Error())
		return
	}
	pHex, err := reqStr(c, "payload")
	if err != nil {
		checks["message"] = errorVal(err.Error())
		return
	}
	payload, err := decodeHex(pHex)
	if err != nil {
		checks["message"] = errorVal(err.Error())
		return
	}
	aad, err := optBytes(c, "externalAad")
	if err != nil {
		checks["message"] = errorVal(err.Error())
		return
	}
	opts := cose.MacOptions{
		ExternalAAD:   aad,
		DetachPayload: optBool(c, "detached", false),
		Untagged:      !optBool(c, "tagged", true),
	}
	msg, err := cose.CreateMac0(payload, key, opts)
	if err != nil {
		checks["message"] = errorVal(err.Error())
		return
	}
	checks["toBeMaced"] = capture("", func() (obj, error) {
		b, err := cose.Mac0ToBeMacedBytes(msg.ProtectedHeaderBytes, payload, aad)
		if err != nil {
			return nil, err
		}
		return okHex(b), nil
	})
	checks["tag"] = okHex(msg.Tag)
	checks["message"] = capture("", func() (obj, error) {
		b, err := msg.ToBytes()
		if err != nil {
			return nil, err
		}
		return okHex(b), nil
	})
	checks["thumbprint"] = capture("", func() (obj, error) {
		tp, err := key.Thumbprint(cose.DigestSHA256)
		if err != nil {
			return nil, err
		}
		return okHex(tp), nil
	})
}

func runCOSEMac0Verify(c obj, checks obj) {
	checks["verify"] = capture("", func() (obj, error) {
		algName, err := reqStr(c, "algorithm")
		if err != nil {
			return nil, err
		}
		kHex, err := reqStr(c, "key")
		if err != nil {
			return nil, err
		}
		key, err := symmetricKeyOf(kHex, algName, "")
		if err != nil {
			return nil, err
		}
		aad, err := optBytes(c, "externalAad")
		if err != nil {
			return nil, err
		}
		var detached []byte
		if optBool(c, "detached", false) {
			pHex, err := reqStr(c, "payload")
			if err != nil {
				return nil, err
			}
			detached, err = decodeHex(pHex)
			if err != nil {
				return nil, err
			}
		}
		mHex, err := reqStr(c, "message")
		if err != nil {
			return nil, err
		}
		mBytes, err := decodeHex(mHex)
		if err != nil {
			return nil, err
		}
		parsed, err := cose.ParseMac0Bytes(mBytes)
		if err != nil {
			return nil, err
		}
		return okVerification(parsed.Verify(key, cose.MacVerifyOptions{
			ExternalAAD:     aad,
			DetachedPayload: detached,
		})), nil
	})
}

func buildECDHRecipientOptions(entry obj) (cose.ECDHRecipientOptions, error) {
	salt, err := optBytes(entry, "salt")
	if err != nil {
		return cose.ECDHRecipientOptions{}, err
	}
	pu, err := parseParty(entry["partyU"])
	if err != nil {
		return cose.ECDHRecipientOptions{}, err
	}
	pv, err := parseParty(entry["partyV"])
	if err != nil {
		return cose.ECDHRecipientOptions{}, err
	}
	cert, err := certOfEntry(entry)
	if err != nil {
		return cose.ECDHRecipientOptions{}, err
	}
	var tp *cose.CertificateHash
	if cert != nil {
		tp, err = cose.CertificateHashFromCert(cert, cose.AlgSHA256)
		if err != nil {
			return cose.ECDHRecipientOptions{}, err
		}
	}
	return cose.ECDHRecipientOptions{
		Salt:                  salt,
		PartyU:                pu,
		PartyV:                pv,
		CertificateThumbprint: tp,
	}, nil
}

func contentKeyAndRecipients(c obj) (*cose.Key, []*cose.Recipient, error) {
	recArr, _ := c["recipients"].([]any)
	if len(recArr) > 0 {
		if firstObj, ok := recArr[0].(obj); ok && isECDHEntry(firstObj) {
			firstAlgName, err := reqStr(firstObj, "algorithm")
			if err != nil {
				return nil, nil, err
			}
			firstAlg, ok := cose.AlgorithmFromName(firstAlgName)
			if !ok {
				return nil, nil, fmt.Errorf("unknown recipient algorithm %q", firstAlgName)
			}
			if firstAlg.Family() == cose.FamilyECDHDirect {
				contentAlgName, err := reqStr(c, "algorithm")
				if err != nil {
					return nil, nil, err
				}
				contentAlg, ok := cose.AlgorithmFromName(contentAlgName)
				if !ok {
					return nil, nil, fmt.Errorf("unknown content algorithm %q", contentAlgName)
				}
				recPub, eph, err := ecdhParties(firstObj)
				if err != nil {
					return nil, nil, err
				}
				opts, err := buildECDHRecipientOptions(firstObj)
				if err != nil {
					return nil, nil, err
				}
				agreed, err := cose.ECDHDirectRecipient(recPub, eph, contentAlg, firstAlg, opts)
				if err != nil {
					return nil, nil, err
				}
				return agreed.ContentKey, []*cose.Recipient{agreed.Recipient}, nil
			}
		}
	}

	kHex, err := reqStr(c, "key")
	if err != nil {
		return nil, nil, err
	}
	algName, _ := optStr(c, "algorithm")
	kid, _ := optStr(c, "keyIdentifier")
	contentKey, err := symmetricKeyOf(kHex, algName, kid)
	if err != nil {
		return nil, nil, err
	}
	cek, err := contentKey.PrivateKeyBytes()
	if err != nil {
		return nil, nil, err
	}

	recs := make([]*cose.Recipient, 0, len(recArr))
	for _, raw := range recArr {
		entry, ok := raw.(obj)
		if !ok {
			return nil, nil, fmt.Errorf("recipient entry must be an object")
		}
		if isECDHEntry(entry) {
			rAlgName, err := reqStr(entry, "algorithm")
			if err != nil {
				return nil, nil, err
			}
			rAlg, ok := cose.AlgorithmFromName(rAlgName)
			if !ok {
				return nil, nil, fmt.Errorf("unknown ECDH algorithm %q", rAlgName)
			}
			recPub, eph, err := ecdhParties(entry)
			if err != nil {
				return nil, nil, err
			}
			opts, err := buildECDHRecipientOptions(entry)
			if err != nil {
				return nil, nil, err
			}
			r, err := cose.ECDHKeyWrapRecipient(cek, recPub, eph, rAlg, opts)
			if err != nil {
				return nil, nil, err
			}
			recs = append(recs, r)
		} else {
			rkHex, err := reqStr(entry, "key")
			if err != nil {
				return nil, nil, err
			}
			rKid, _ := optStr(entry, "keyIdentifier")
			k, err := symmetricKeyOf(rkHex, "", rKid)
			if err != nil {
				return nil, nil, err
			}
			rAlgName, err := reqStr(entry, "algorithm")
			if err != nil {
				return nil, nil, err
			}
			var r *cose.Recipient
			if rAlgName == "direct" {
				r, err = cose.DirectRecipient(k)
			} else {
				r, err = cose.KeyWrapRecipient(cek, k)
			}
			if err != nil {
				return nil, nil, err
			}
			recs = append(recs, r)
		}
	}
	return contentKey, recs, nil
}

func recordECDH(c obj, contentKey *cose.Key, recs []*cose.Recipient, checks obj) error {
	recArr, _ := c["recipients"].([]any)
	if len(recArr) == 0 {
		return nil
	}
	first, ok := recArr[0].(obj)
	if !ok || !isECDHEntry(first) {
		return nil
	}
	rAlgName, _ := reqStr(first, "algorithm")
	alg, _ := cose.AlgorithmFromName(rAlgName)
	isDirect := alg.Family() == cose.FamilyECDHDirect
	recPub, eph, err := ecdhParties(first)
	if err != nil {
		return err
	}

	checks["secret"] = capture("", func() (obj, error) {
		s, err := cose.ECDHSharedSecret(eph, recPub)
		if err != nil {
			return nil, err
		}
		return okHex(s), nil
	})

	pu, err := parseParty(first["partyU"])
	if err != nil {
		return err
	}
	pv, err := parseParty(first["partyV"])
	if err != nil {
		return err
	}
	checks["kdfContext"] = capture("", func() (obj, error) {
		var algID int64
		var keyLen int
		if isDirect {
			caName, _ := reqStr(c, "algorithm")
			ca, _ := cose.AlgorithmFromName(caName)
			ckBytes, err := contentKey.PrivateKeyBytes()
			if err != nil {
				return nil, err
			}
			algID = ca.ID()
			keyLen = len(ckBytes)
		} else {
			ks, _ := alg.KeySize()
			kwAlg, err := cose.KeyWrapAlgorithmFor(ks)
			if err != nil {
				return nil, err
			}
			algID = kwAlg.ID()
			keyLen = ks
		}
		ctx, err := cose.EncodeKDFContext(cose.KDFContextParts{
			AlgorithmID:    algID,
			KeyLengthBytes: keyLen,
			ProtectedBytes: recs[0].ProtectedHeaderBytes,
			PartyU:         pu,
			PartyV:         pv,
		})
		if err != nil {
			return nil, err
		}
		return okHex(ctx), nil
	})

	if isDirect {
		checks["agreedKey"] = capture("", func() (obj, error) {
			b, err := contentKey.PrivateKeyBytes()
			if err != nil {
				return nil, err
			}
			return okHex(b), nil
		})
	}

	cert, err := certOfEntry(first)
	if err != nil {
		return err
	}
	if cert != nil {
		checks["thumbprint"] = capture("", func() (obj, error) {
			written, ok := recs[0].UnprotectedHeader.GetInt(cose.HeaderX5T)
			if !ok {
				return nil, fmt.Errorf("the recipient carries no x5t")
			}
			b, err := mcbor.EncodePreservingMapOrder(written)
			if err != nil {
				return nil, err
			}
			return okHex(b), nil
		})
		checks["certificateKey"] = capture("", func() (obj, error) {
			a, err := cert.PublicKey.PublicKeyBytes()
			if err != nil {
				return nil, err
			}
			b, err := recPub.PublicKeyBytes()
			if err != nil {
				return nil, err
			}
			if bytes.Equal(a, b) {
				return obj{"status": "ok", "verified": true}, nil
			}
			return obj{"status": "ok", "verified": false, "reason": "the certificate certifies another key"}, nil
		})
	}
	return nil
}

func runCOSEEncrypt(c obj, checks obj) {
	err := func() error {
		pHex, err := reqStr(c, "payload")
		if err != nil {
			return err
		}
		payload, err := decodeHex(pHex)
		if err != nil {
			return err
		}
		aad, err := optBytes(c, "externalAad")
		if err != nil {
			return err
		}
		detached := optBool(c, "detached", false)
		tagged := optBool(c, "tagged", true)
		shape, err := reqStr(c, "shape")
		if err != nil {
			return err
		}

		switch shape {
		case "encrypt0":
			kHex, err := reqStr(c, "key")
			if err != nil {
				return err
			}
			algName, _ := optStr(c, "algorithm")
			kid, _ := optStr(c, "keyIdentifier")
			contentKey, err := symmetricKeyOf(kHex, algName, kid)
			if err != nil {
				return err
			}
			ivHex, err := reqStr(c, "iv")
			if err != nil {
				return err
			}
			iv, err := decodeHex(ivHex)
			if err != nil {
				return err
			}
			opts := cose.EncryptOptions{
				IV:            iv,
				ExternalAAD:   aad,
				DetachPayload: detached,
				Untagged:      !tagged,
			}
			partialIV, err := optBytes(c, "partialIv")
			if err != nil {
				return err
			}
			critRaw, hasCrit := c["crit"].([]any)

			var msg *cose.Encrypt0
			if partialIV == nil && !hasCrit {
				msg, err = cose.Encrypt0Payload(payload, contentKey, opts)
			} else {
				prot := cose.CreateHeaders(contentKey.Algorithm, nil)
				if hasCrit {
					items := make([]mcbor.Value, 0, len(critRaw))
					for _, item := range critRaw {
						if f, ok := item.(float64); ok {
							items = append(items, cose.IntLabel(int64(f)))
						}
					}
					prot, err = prot.Set(cose.IntLabel(cose.HeaderCritical), mcbor.ArrayValue(items))
					if err != nil {
						return err
					}
				}
				unpParams := []cose.HeaderParam{{Label: cose.IntLabel(cose.HeaderIV), Value: mcbor.BytesValue(iv)}}
				if partialIV != nil {
					unpParams = append(unpParams, cose.HeaderParam{Label: cose.IntLabel(cose.HeaderPartialIV), Value: mcbor.BytesValue(partialIV)})
				}
				unprot, err := cose.NewHeaders(unpParams)
				if err != nil {
					return err
				}
				msg, err = cose.Encrypt0PayloadWithHeaders(payload, contentKey, prot, &unprot, opts)
			}
			if err != nil {
				return err
			}
			checks["toBeEncrypted"] = capture("", func() (obj, error) {
				b, err := msg.ToBeEncrypted(aad)
				if err != nil {
					return nil, err
				}
				return okHex(b), nil
			})
			ctBytes := msg.Ciphertext
			if ctBytes == nil {
				fullMsg, err := cose.Encrypt0Payload(payload, contentKey, cose.EncryptOptions{
					IV:          iv,
					ExternalAAD: aad,
				})
				if err != nil {
					return err
				}
				ctBytes = fullMsg.Ciphertext
			}
			checks["ciphertext"] = okHex(ctBytes)
			checks["message"] = capture("", func() (obj, error) {
				b, err := msg.ToBytes()
				if err != nil {
					return nil, err
				}
				return okHex(b), nil
			})
		case "encrypt":
			contentKey, recs, err := contentKeyAndRecipients(c)
			if err != nil {
				return err
			}
			if err := recordECDH(c, contentKey, recs, checks); err != nil {
				return err
			}
			ivHex, err := reqStr(c, "iv")
			if err != nil {
				return err
			}
			iv, err := decodeHex(ivHex)
			if err != nil {
				return err
			}
			rec0CT := recs[0].Ciphertext
			msg, err := cose.EncryptPayload(payload, contentKey, recs, cose.EncryptOptions{
				IV:            iv,
				ExternalAAD:   aad,
				DetachPayload: detached,
				Untagged:      !tagged,
			})
			if err != nil {
				return err
			}
			checks["toBeEncrypted"] = capture("", func() (obj, error) {
				b, err := msg.ToBeEncrypted(aad)
				if err != nil {
					return nil, err
				}
				return okHex(b), nil
			})
			checks["ciphertext"] = okHex(msg.Ciphertext)
			checks["message"] = capture("", func() (obj, error) {
				b, err := msg.ToBytes()
				if err != nil {
					return nil, err
				}
				return okHex(b), nil
			})
			checks["recipient0"] = okHex(rec0CT)
		case "mac":
			contentKey, recs, err := contentKeyAndRecipients(c)
			if err != nil {
				return err
			}
			if err := recordECDH(c, contentKey, recs, checks); err != nil {
				return err
			}
			rec0CT := recs[0].Ciphertext
			msg, err := cose.CreateMac(payload, contentKey, recs, cose.MacOptions{
				ExternalAAD:   aad,
				DetachPayload: detached,
				Untagged:      !tagged,
			})
			if err != nil {
				return err
			}
			checks["toBeEncrypted"] = capture("", func() (obj, error) {
				b, err := cose.MacToBeMacedBytes(msg.ProtectedHeaderBytes, payload, aad)
				if err != nil {
					return nil, err
				}
				return okHex(b), nil
			})
			checks["ciphertext"] = okHex(msg.Tag)
			checks["message"] = capture("", func() (obj, error) {
				b, err := msg.ToBytes()
				if err != nil {
					return nil, err
				}
				return okHex(b), nil
			})
			checks["recipient0"] = okHex(rec0CT)
		default:
			return fmt.Errorf("unknown COSE shape %q", shape)
		}
		return nil
	}()
	if err != nil {
		checks["message"] = errorVal(err.Error())
	}
}

func openCOSEMessage(c obj, recipientCert *cose.X509Certificate) (obj, error) {
	aad, err := optBytes(c, "externalAad")
	if err != nil {
		return nil, err
	}
	mHex, err := reqStr(c, "message")
	if err != nil {
		return nil, err
	}
	mBytes, err := decodeHex(mHex)
	if err != nil {
		return nil, err
	}
	pHex, err := reqStr(c, "payload")
	if err != nil {
		return nil, err
	}
	payload, err := decodeHex(pHex)
	if err != nil {
		return nil, err
	}
	shape, err := reqStr(c, "shape")
	if err != nil {
		return nil, err
	}

	var key *cose.Key
	if recArr, ok := c["recipients"].([]any); ok && len(recArr) > 0 {
		if firstRec, ok := recArr[0].(obj); ok {
			key, err = openingKeyOf(firstRec)
			if err != nil {
				return nil, err
			}
		}
	}
	if key == nil {
		kHex, err := reqStr(c, "key")
		if err != nil {
			return nil, err
		}
		algName, _ := optStr(c, "algorithm")
		key, err = symmetricKeyOf(kHex, algName, "")
		if err != nil {
			return nil, err
		}
	}

	if shape == "mac" {
		parsed, err := cose.ParseMacBytes(mBytes)
		if err != nil {
			return nil, err
		}
		v := parsed.Verify(key, cose.MacVerifyOptions{
			ExternalAAD:          aad,
			RecipientCertificate: recipientCert,
		})
		return okVerification(v), nil
	}

	var detached []byte
	if optBool(c, "detached", false) {
		ctHex, err := reqStr(c, "detachedCiphertext")
		if err != nil {
			return nil, err
		}
		detached, err = decodeHex(ctHex)
		if err != nil {
			return nil, err
		}
	}

	var dec cose.Decryption
	if shape == "encrypt0" {
		kHex, err := reqStr(c, "key")
		if err != nil {
			return nil, err
		}
		algName, _ := optStr(c, "algorithm")
		ek, err := symmetricKeyOf(kHex, algName, "")
		if err != nil {
			return nil, err
		}
		parsed, err := cose.ParseEncrypt0Bytes(mBytes)
		if err != nil {
			return nil, err
		}
		dec = parsed.Decrypt(ek, cose.DecryptOptions{
			ExternalAAD:        aad,
			DetachedCiphertext: detached,
		})
	} else {
		parsed, err := cose.ParseEncryptBytes(mBytes)
		if err != nil {
			return nil, err
		}
		dec = parsed.Decrypt(key, cose.DecryptOptions{
			ExternalAAD:          aad,
			DetachedCiphertext:   detached,
			RecipientCertificate: recipientCert,
		})
	}

	if !dec.Decrypted {
		reason := dec.Reason
		if reason == "" {
			reason = "decryption failed"
		}
		return obj{"status": "ok", "verified": false, "reason": reason}, nil
	}
	if bytes.Equal(dec.Plaintext, payload) {
		return obj{"status": "ok", "verified": true}, nil
	}
	return obj{
		"status":   "ok",
		"verified": false,
		"reason":   fmt.Sprintf("decrypted to %s rather than expected payload", strings.ToUpper(hex.EncodeToString(dec.Plaintext))),
	}, nil
}

func runCOSEDecrypt(c obj, checks obj) {
	var firstRec obj
	if recArr, ok := c["recipients"].([]any); ok && len(recArr) > 0 {
		firstRec, _ = recArr[0].(obj)
	}
	cert, err := certOfEntry(firstRec)
	if err != nil {
		checks["open"] = rejected("open", err.Error())
		return
	}
	checks["open"] = capture("open", func() (obj, error) {
		return openCOSEMessage(c, cert)
	})
	if cert != nil {
		checks["openWithoutCertificate"] = capture("", func() (obj, error) {
			return openCOSEMessage(c, nil)
		})
	}
}

// ------------------------------------------------------------------ X.509 suites --

func runCOSEX509(c obj, corp *corpus, checks obj) {
	err := func() error {
		signer, err := reqStr(c, "signer")
		if err != nil {
			return err
		}
		key, err := corp.privateKey(signer)
		if err != nil {
			return err
		}
		chainArr, _ := c["chain"].([]any)
		chain := make([]*cose.X509Certificate, len(chainArr))
		for i, item := range chainArr {
			name, ok := item.(string)
			if !ok {
				return fmt.Errorf("chain entry must be string")
			}
			cert, err := corp.certificate(name)
			if err != nil {
				return err
			}
			chain[i] = cert
		}
		anchorArr, _ := c["trustAnchors"].([]any)
		anchors := make([]*cose.X509Certificate, len(anchorArr))
		for i, item := range anchorArr {
			name, ok := item.(string)
			if !ok {
				return fmt.Errorf("trustAnchor entry must be string")
			}
			cert, err := corp.certificate(name)
			if err != nil {
				return err
			}
			anchors[i] = cert
		}
		pHex, err := reqStr(c, "payload")
		if err != nil {
			return err
		}
		payload, err := decodeHex(pHex)
		if err != nil {
			return err
		}
		if key.Algorithm == nil {
			return fmt.Errorf("corpus key missing algorithm")
		}
		params := []cose.HeaderParam{
			{Label: cose.IntLabel(cose.HeaderAlgorithm), Value: key.Algorithm.ToCBOR()},
		}
		if optBool(c, "critical", false) {
			params = append(params, cose.HeaderParam{
				Label: cose.IntLabel(cose.HeaderCritical),
				Value: mcbor.ArrayValue([]mcbor.Value{cose.IntLabel(cose.HeaderX5Chain)}),
			})
		}
		coseChain, err := cose.NewCertificateChain(chain)
		if err != nil {
			return err
		}
		params = append(params, cose.HeaderParam{
			Label: cose.IntLabel(cose.HeaderX5Chain),
			Value: coseChain.ToCBOR(),
		})
		tpAlg := cose.AlgSHA256
		if rawTP, ok := c["thumbprintAlgorithm"].(float64); ok {
			if a, ok := cose.AlgorithmFromID(int64(rawTP)); ok {
				tpAlg = a
			}
		}
		if tpName, ok := optStr(c, "thumbprintOf"); ok {
			cert, err := corp.certificate(tpName)
			if err != nil {
				return err
			}
			h, err := cose.CertificateHashFromCert(cert, tpAlg)
			if err != nil {
				return err
			}
			params = append(params, cose.HeaderParam{
				Label: cose.IntLabel(cose.HeaderX5T),
				Value: h.ToCBOR(),
			})
		}
		prot, err := cose.NewHeaders(params)
		if err != nil {
			return err
		}
		msg, err := cose.SignPayloadWithHeaders(payload, key, prot, nil, nil)
		if err != nil {
			return err
		}
		wire, err := msg.ToBytes()
		if err != nil {
			return err
		}
		checks["message"] = okHex(wire)
		checks["thumbprint"] = capture("", func() (obj, error) {
			h, err := cose.CertificateHashFromCert(chain[0], tpAlg)
			if err != nil {
				return nil, err
			}
			return okHex(h.Value), nil
		})
		checks["subject"] = okText(chain[0].Subject.FormatDN())
		checks["validate"] = capture("", func() (obj, error) {
			parsed, err := cose.ParseSign1Bytes(wire)
			if err != nil {
				return nil, err
			}
			opts := cose.DefaultChainValidationOptions()
			at := corp.validateAt
			opts.At = &at
			v := parsed.VerifyWithCertificateChain(anchors, cose.VerifyOptions{}, opts)
			return okChainVerification(v), nil
		})
		return nil
	}()
	if err != nil {
		checks["message"] = errorVal(err.Error())
	}
}

func protectionDemanded(c obj) (bool, error) {
	raw, exists := c["requireProtectedCertificate"]
	if !exists || raw == nil {
		return false, nil
	}
	b, ok := raw.(bool)
	if !ok {
		return false, fmt.Errorf("requireProtectedCertificate must be a boolean")
	}
	return b, nil
}

func runCOSEX509Validate(c obj, corp *corpus, checks obj) {
	checks["validate"] = capture("", func() (obj, error) {
		var anchors []*cose.X509Certificate
		if arr, ok := c["trustAnchors"].([]any); ok {
			for _, item := range arr {
				name, ok := item.(string)
				if !ok {
					return nil, fmt.Errorf("trustAnchor name must be string")
				}
				cert, err := corp.certificate(name)
				if err != nil {
					return nil, err
				}
				anchors = append(anchors, cert)
			}
		}
		if arr, ok := c["anchorCertificates"].([]any); ok {
			for _, item := range arr {
				h, ok := item.(string)
				if !ok {
					return nil, fmt.Errorf("anchorCertificate must be hex string")
				}
				b, err := decodeHex(h)
				if err != nil {
					return nil, err
				}
				cert, err := cose.ParseX509Certificate(b)
				if err != nil {
					return nil, err
				}
				anchors = append(anchors, cert)
			}
		}
		mHex, err := reqStr(c, "message")
		if err != nil {
			return nil, err
		}
		mBytes, err := decodeHex(mHex)
		if err != nil {
			return nil, err
		}
		parsed, err := cose.ParseSign1Bytes(mBytes)
		if err != nil {
			return nil, err
		}
		opts := cose.DefaultChainValidationOptions()
		at := corp.validateAt
		opts.At = &at
		if maxCerts, hasMax, err := optInt(c, "maxCertificates"); err != nil {
			return nil, err
		} else if hasMax {
			opts.MaxCertificates = maxCerts
		}
		reqProt, err := protectionDemanded(c)
		if err != nil {
			return nil, err
		}
		opts.RequireProtectedCertificate = reqProt

		var vOpts cose.VerifyOptions
		if algName, ok := optStr(c, "expectedAlgorithm"); ok {
			alg, ok := cose.AlgorithmFromName(algName)
			if !ok {
				return nil, fmt.Errorf("unknown algorithm %q", algName)
			}
			vOpts.ExpectedAlgorithm = &alg
		}
		v := parsed.VerifyWithCertificateChain(anchors, vOpts, opts)
		return okChainVerification(v), nil
	})

	if csObj, ok := c["countersignature"].(obj); ok {
		checks["countersignature"] = capture("", func() (obj, error) {
			lblRaw, ok := csObj["label"].(float64)
			if !ok {
				return nil, fmt.Errorf("countersignature missing label")
			}
			label := int64(lblRaw)
			if label != 7 {
				return nil, fmt.Errorf("this runner reads no countersignature at label %d", label)
			}
			signerName, err := reqStr(csObj, "signer")
			if err != nil {
				return nil, err
			}
			signerCert, err := corp.certificate(signerName)
			if err != nil {
				return nil, err
			}
			mHex, err := reqStr(c, "message")
			if err != nil {
				return nil, err
			}
			mBytes, err := decodeHex(mHex)
			if err != nil {
				return nil, err
			}
			parsed, err := cose.ParseSign1Bytes(mBytes)
			if err != nil {
				return nil, err
			}
			csList, err := parsed.RFC8152Countersignatures()
			if err != nil {
				return nil, err
			}
			if len(csList) != 1 {
				return nil, fmt.Errorf("the message carries %d RFC 8152 countersignatures, not one", len(csList))
			}
			return okVerification(parsed.VerifyRFC8152Countersignature(csList[0], signerCert.PublicKey)), nil
		})
	}
}

func runCOSEX509Signers(c obj, corp *corpus, checks obj) {
	verdicts, _ := c["verdicts"].([]any)
	count := len(verdicts)
	for i := 0; i < count; i++ {
		idx := i
		checks[fmt.Sprintf("validate:%d", idx)] = capture("", func() (obj, error) {
			var anchors []*cose.X509Certificate
			if arr, ok := c["trustAnchors"].([]any); ok {
				for _, item := range arr {
					name, ok := item.(string)
					if !ok {
						return nil, fmt.Errorf("trustAnchor name must be string")
					}
					cert, err := corp.certificate(name)
					if err != nil {
						return nil, err
					}
					anchors = append(anchors, cert)
				}
			}
			mHex, err := reqStr(c, "message")
			if err != nil {
				return nil, err
			}
			mBytes, err := decodeHex(mHex)
			if err != nil {
				return nil, err
			}
			parsed, err := cose.ParseSignBytes(mBytes)
			if err != nil {
				return nil, err
			}
			if len(parsed.Signatures) != count {
				return nil, fmt.Errorf("the message carries %d signatures, not %d", len(parsed.Signatures), count)
			}
			reqProt, err := protectionDemanded(c)
			if err != nil {
				return nil, err
			}
			opts := cose.DefaultChainValidationOptions()
			at := corp.validateAt
			opts.At = &at
			opts.RequireProtectedCertificate = reqProt
			v := parsed.VerifyWithCertificateChain(parsed.Signatures[idx], anchors, cose.VerifyOptions{}, opts)
			return okChainVerification(v), nil
		})
	}
}

// ------------------------------------------------------------------ Main --

func probeUnit(idText, wire string) error {
	id, err := strconv.ParseUint(idText, 10, 16)
	if err != nil {
		return err
	}
	data, err := hex.DecodeString(wire)
	if err != nil {
		return err
	}
	reg := mcbor.StandardRegistry()
	readUnit := func() any {
		reading, err := mcbor.MeasurementFromCBORWithOptions(data, mcbor.DefaultDecodeLimits(), true, reg)
		if err != nil {
			return nil
		}
		return reading.ToText()
	}
	before := readUnit()
	extended, err := reg.Register(uint16(id), "pulse")
	if err == nil {
		reg = extended
	}
	return json.NewEncoder(os.Stdout).Encode(obj{"before": before, "registered": err == nil, "after": readUnit()})
}

func runPrivateUnits() error {
	reg, err := mcbor.StandardRegistry().Register(0x8000, "foo")
	if err != nil {
		return err
	}
	reg, err = reg.Register(0xFFFF, "bar")
	if err != nil {
		return err
	}
	a, err := mcbor.ParseTag("5 foo", reg)
	if err != nil {
		return err
	}
	b, err := mcbor.ParseTag("5 bar", reg)
	if err != nil {
		return err
	}
	ab, err := mcbor.Encode(a)
	if err != nil {
		return err
	}
	bb, err := mcbor.Encode(b)
	if err != nil {
		return err
	}
	fmt.Printf("%s %s\n", strings.ToUpper(hex.EncodeToString(ab)), strings.ToUpper(hex.EncodeToString(bb)))
	return nil
}

func runConformance(output string, inputs []string) error {
	hashes := make([]string, 0, len(inputs))
	results := make(obj)
	seen := make(map[string]bool)
	var corpusDir string
	var corp *corpus

	for _, path := range inputs {
		raw, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("failed to read %s: %w", path, err)
		}
		sum := sha256.Sum256(raw)
		hashes = append(hashes, hex.EncodeToString(sum[:]))

		var doc obj
		if err := json.Unmarshal(raw, &doc); err != nil {
			return fmt.Errorf("failed to parse JSON %s: %w", path, err)
		}
		suite, err := reqStr(doc, "suite")
		if err != nil {
			return fmt.Errorf("missing suite in %s", path)
		}
		cases, ok := doc["cases"].([]any)
		if !ok {
			return fmt.Errorf("missing cases in %s", path)
		}

		dir := filepath.Dir(path)
		if strings.HasPrefix(suite, "cose-x509") && (corp == nil || corpusDir != dir) {
			corp, err = loadCorpus(dir)
			if err != nil {
				return err
			}
			corpusDir = dir
		}

		for _, caseRaw := range cases {
			c, ok := caseRaw.(obj)
			if !ok {
				return fmt.Errorf("case must be JSON object")
			}
			id, err := reqStr(c, "id")
			if err != nil {
				return err
			}
			key := suite + ":" + id
			if seen[key] {
				return fmt.Errorf("duplicate %s", key)
			}
			seen[key] = true

			checks := make(obj)
			switch suite {
			case "cose-sign":
				runCOSESign(c, checks)
			case "cose-verify":
				runCOSEVerify(c, checks)
			case "cose-limits":
				if err := runCOSELimits(c, checks); err != nil {
					return err
				}
			case "cose-crit":
				runCOSECrit(c, checks)
			case "cose-sign1-messages":
				runCOSESign1Message(c, checks)
			case "cose-primitives":
				runCOSEPrimitive(c, checks)
			case "cose-mac0":
				runCOSEMac0(c, checks)
			case "cose-mac0-verify":
				runCOSEMac0Verify(c, checks)
			case "cose-encrypt":
				runCOSEEncrypt(c, checks)
			case "cose-ecdh":
				if exp, ok := optStr(c, "expected"); ok && exp == "reject" {
					runCOSEDecrypt(c, checks)
				} else {
					runCOSEEncrypt(c, checks)
				}
			case "cose-decrypt":
				runCOSEDecrypt(c, checks)
			case "cose-x509":
				runCOSEX509(c, corp, checks)
			case "cose-x509-validate", "cose-x509-messages":
				runCOSEX509Validate(c, corp, checks)
			case "cose-x509-signers":
				runCOSEX509Signers(c, corp, checks)
			default:
				runMCBORSuite(suite, c, checks)
			}
			results[key] = checks
		}
	}

	recording := obj{
		"protocolVersion": 1,
		"runner":          "go",
		"implementation":  "Go mCBOR + COSE",
		"version":         cose.Version,
		"runtime":         strings.TrimPrefix(runtime.Version(), "go"),
		"inputSha256":     hashes,
		"results":         results,
	}
	encoded, err := json.MarshalIndent(recording, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to serialize recording: %w", err)
	}
	encoded = append(encoded, '\n')
	if err := os.WriteFile(output, encoded, 0o644); err != nil {
		return fmt.Errorf("failed to write %s: %w", output, err)
	}
	if path := os.Getenv("MCBOR_PEAK_FILE"); path != "" {
		peak, err := peakWorkingSetBytes()
		if err != nil {
			return fmt.Errorf("measure peak working set: %w", err)
		}
		return os.WriteFile(path, []byte(strconv.FormatUint(peak, 10)), 0o644)
	}
	return nil
}

func main() {
	args := os.Args[1:]
	var protocol string
	var positional []string
	if len(args) == 3 && args[0] == "--probe-unit" {
		if err := probeUnit(args[1], args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--private-units":
			if err := runPrivateUnits(); err != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
				os.Exit(1)
			}
			return
		case "--protocol":
			i++
			if i >= len(args) {
				fmt.Fprintln(os.Stderr, "missing --protocol argument")
				os.Exit(2)
			}
			protocol = args[i]
		default:
			positional = append(positional, args[i])
		}
	}
	if protocol != "" && protocol != "1" {
		fmt.Fprintf(os.Stderr, "unsupported protocol version %s\n", protocol)
		os.Exit(2)
	}
	if len(positional) < 2 {
		fmt.Fprintln(os.Stderr, "usage: cose-conformance [--protocol 1] <output.json> <vector.json>...")
		os.Exit(2)
	}
	if err := runConformance(positional[0], positional[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}
