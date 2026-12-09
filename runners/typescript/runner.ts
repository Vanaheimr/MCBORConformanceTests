/*
 * Metrological CBOR conformance runner for the TypeScript reference
 * implementation (MetrologicalCBOR.TS, imported from source). Reads the
 * shared vector files, executes every check with the implementation's DEFAULT
 * settings, and writes the observed behaviour as JSON. All judging happens in
 * the comparison driver — this program only records what the implementation
 * does.
 *
 * JSON conversion goes through the library's exact text path
 * (mcborToJsonText / jsonTextToMcbor), which reads and writes the digits as
 * written — the tree path through JSON.parse cannot, and is not under test.
 *
 * Usage: tsx runner.ts <output.json> <vectorFileOrDir> [more...]
 */

import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join }                                      from 'node:path';

import {
    decodeMetrologicalValue,
    encodeMetrologicalValue,
    formatMetrologicalValue,
    parseMetrologicalValue,
    mcborToJsonText,
    jsonTextToMcbor,
    decodeHex,
    encodeToHex,
    bytesToHex,
    hexToBytes,
    type MetrologicalValue,
} from '../../libs/MetrologicalCBOR.TS/src/index.ts';

import {
    algorithmById,
    algorithmByName,
    cbor,
    CoseCertificateChain,
    CoseCertificateHash,
    CoseHeaders,
    CoseEncrypt,
    CoseEncrypt0,
    CoseKey,
    CoseMac,
    CoseMac0,
    CoseRecipient,
    CoseSign,
    CoseSign1,
    curveByName,
    ecdhSharedSecret,
    HeaderLabel,
    kdfContext,
    keyWrapAlgorithmFor,
    label,
    PRESERVE,
    X509Certificate,
} from '../../libs/COSE.TS/src/index.ts';
import type { CborEntry, CoseSignature, PartyInfo, Verification } from '../../libs/COSE.TS/src/index.ts';


type Check = Record<string, unknown>;

const ok      = (): Check                    => ({ status: 'ok' });
const okHex   = (hex: string): Check         => ({ status: 'ok', hex });
const okText  = (text: string): Check        => ({ status: 'ok', text });
const okJson  = (json: string): Check        => ({ status: 'ok', json });

function error(cause: unknown): Check {
    if (cause instanceof Error) {
        const code = (cause as { code?: unknown }).code;
        return { status: 'error', message: typeof code === 'string' ? `${code}: ${cause.message}` : cause.message };
    }
    return { status: 'error', message: String(cause) };
}

function capture(action: () => Check): Check {
    try {
        return action();
    }
    catch (cause) {
        return error(cause);
    }
}


// ------------------------------------------------------------- primitives --

function encodeCanonical(value: MetrologicalValue): string {
    return bytesToHex(encodeMetrologicalValue(value));
}

function parseTextToHex(text: string): Check {
    return capture(() => okHex(encodeCanonical(parseMetrologicalValue(text))));
}

function jsonToCborHex(jsonText: string): Check {
    // `readings: 'auto'` explicitly, because that is what is being compared:
    // metrological-text.md Section 3 says a string that reads as a reading
    // converts back to one, and this library guesses nothing unless asked.
    // Leaving the default here would compare C#'s conversion against this
    // library declining to perform one.
    return capture(() => okHex(bytesToHex(jsonTextToMcbor(jsonText, { readings: 'auto' }))));
}


// ------------------------------------------------------------------ suites --

interface VectorCase {
    id:           string;
    hex?:         string;
    text?:        string;
    parseTexts?:  { text: string }[];
    cborHex?:     string;
    json?:        string;

    // cose-sign / cose-verify
    shape?:            string;
    algorithm?:        string;
    curve?:            string;
    keyD?:             string;
    keyRsa?:           RsaKeyHex;
    keyIdentifier?:    string;
    algorithm2?:       string;
    curve2?:           string;
    keyD2?:            string;
    keyIdentifier2?:   string;
    payload?:          string;
    externalAad?:      string;
    detached?:         boolean;
    tagged?:           boolean;
    message?:          string;

    // cose-crit
    crit?:             number[];
    protectedExtra?:   [number, number][];
    critUnprotected?:  boolean;

    // cose-mac0 / cose-mac0-verify
    key?:              string;

    // cose-encrypt / cose-decrypt
    iv?:               string;
    recipients?:       RecipientEntry[];
    expectedTag?:      string;
    expectedWrapped?:  string;
    detachedCiphertext?: string;

    // cose-x509 / cose-x509-validate
    signer?:           string;
    chain?:            string[];
    trustAnchors?:     string[];
    thumbprintOf?:     string;
    thumbprintAlgorithm?: number;
    partialIv?:        string;
    critical?:         boolean;
    expected?:         string;

    // cose-sign1-messages: the raw public key a message is verified under
    publicKey?:        string;

    // cose-x509-messages: trust anchors the corpus does not hold, as DER in hex
    anchorCertificates?: string[];

    // cose-x509-messages: a countersignature to verify under a corpus certificate
    countersignature?: { label: number; signer: string; expected: string; class: string };
}


/**
 * The eight parameters of an RSA private key [RFC 8230, Section 4], as a case
 * prints them: unsigned big-endian hex, in the fewest octets — and for a key
 * with more than two primes the further ones, each with its own d_i and t_i.
 *
 * A case carries the whole key rather than naming one, the way every other
 * case here carries its own, and that is what lets the cross-feed hand a
 * message to the other implementation together with the key that signed it.
 */
interface RsaKeyHex {
    n:      string;
    e:      string;
    d:      string;
    p:      string;
    q:      string;
    dP:     string;
    dQ:     string;
    qInv:   string;
    other?: { r_i: string; d_i: string; t_i: string }[];
}


/**
 * The certificate corpus, minted by Bouncy Castle and read back here.
 *
 * It is loaded from beside the vector file rather than compiled in, because
 * the cross-feed suites are written to a directory of their own and have to
 * find the very same certificates there.
 */
interface Corpus {
    validateAt:   string;
    certificates: Record<string, string>;
    privateKeys:  Record<string, { algorithm: string; curve?: string; keyD?: string; keyRsa?: RsaKeyHex }>;
}

let corpus: Corpus | null = null;

function corpusOrThrow(): Corpus {

    if (corpus === null)
        throw new Error('No certificate corpus was found beside the vector file!');

    return corpus;

}

function certificateOf(name: string): X509Certificate {

    const encoded = corpusOrThrow().certificates[name];

    if (encoded === undefined)
        throw new Error(`The certificate corpus holds no certificate '${name}'!`);

    return X509Certificate.parse(hexToBytes(encoded));

}

function corpusKeyOf(name: string): CoseKey {

    const entry = corpusOrThrow().privateKeys[name];

    if (entry === undefined)
        throw new Error(`The certificate corpus holds no private key for '${name}'!`);

    // An RSA key is eight numbers rather than one, which is why the corpus
    // prints an object for it and a scalar for everything else.
    return entry.keyRsa !== undefined
               ? rsaKeyOf(entry.keyRsa, entry.algorithm)
               : keyOf(entry.curve, entry.keyD!, entry.algorithm);

}

function runValues(testCase: VectorCase, checks: Record<string, Check>): void {

    let value: MetrologicalValue | undefined;

    checks['decode'] = capture(() => {
        value = decodeMetrologicalValue(hexToBytes(testCase.hex!));
        return ok();
    });

    if (value !== undefined) {
        const decoded = value;
        checks['reencode']    = capture(() => okHex(encodeCanonical(decoded)));
        checks['format']      = capture(() => okText(formatMetrologicalValue(decoded)));
        checks['formatAscii'] = capture(() => okText(formatMetrologicalValue(decoded, { ascii: true })));
    }

    if (testCase.text !== undefined)
        checks['parse'] = parseTextToHex(testCase.text);

    testCase.parseTexts?.forEach((entry, index) => {
        checks[`parse:${index}`] = parseTextToHex(entry.text);
    });

}

function runValuesInvalid(testCase: VectorCase, checks: Record<string, Check>): void {

    if (testCase.hex !== undefined)
        checks['decode'] = capture(() => {
            const value = decodeMetrologicalValue(hexToBytes(testCase.hex!));
            return okHex(encodeCanonical(value));
        });

    if (testCase.text !== undefined)
        checks['parse'] = parseTextToHex(testCase.text);

}

/**
 * Hand raw CBOR to the generic reader and record what happened.
 *
 * Everything else in this file goes through a metrological entry point, which
 * means the layer beneath - the CBOR reader itself - is only ever exercised on
 * bytes that were already going to be a reading. These cases exercise it
 * directly: a text string that is not UTF-8 and a document nested past any
 * sensible bound are refused by the reader, not by anything above it.
 *
 * The re-encoded bytes are recorded for the accepted cases as well, so that
 * "both accepted it" is not mistaken for "both read the same thing".
 */
function runCborRobustness(testCase: VectorCase, checks: Record<string, Check>): void {

    checks['decode'] = capture(() => okHex(encodeToHex(decodeHex(testCase.hex!))));

}

/**
 * Encode a value with this library's DEFAULT writer options.
 *
 * There is nothing to choose here: `encodeMetrologicalValue` writes through
 * `encode`, whose default is `mapKeys: 'sorted'`, and no option makes it write
 * otherwise. That is the whole reason this suite exists — the other side *does*
 * have a choice, its default is the non-deterministic one, and every other
 * comparison in this project hands it `Canonical` explicitly. This records what
 * a caller who asked for nothing in particular gets, on both sides.
 */
function runDefaultEncoding(testCase: VectorCase, checks: Record<string, Check>): void {

    checks['defaultEncoding'] = capture(() =>
        okHex(bytesToHex(encodeMetrologicalValue(parseMetrologicalValue(testCase.text!)))));

}

/**
 * Convert a JSON document with this library's DEFAULT options.
 *
 * Deliberately *not* the `readings: 'auto'` that `jsonToCborHex` passes, and
 * that is the entire point of the suite. Every other JSON comparison in this
 * project asks for the conversion `metrological-text.md` Section 3.2
 * describes, so a suite that overrides the default can never see a divergence
 * in it — which is not hypothetical: the two implementations disagreed about
 * this exact default for a day and nothing here noticed.
 */
function runDefaultReadings(testCase: VectorCase, checks: Record<string, Check>): void {

    checks['defaultReadings'] = capture(() => okHex(bytesToHex(jsonTextToMcbor(testCase.json!))));

}

function runDocuments(testCase: VectorCase, checks: Record<string, Check>): void {

    let json: string | undefined;

    checks['toJson'] = capture(() => {
        json = mcborToJsonText(hexToBytes(testCase.cborHex!));
        return okJson(json);
    });

    if (json !== undefined)
        checks['roundtrip'] = jsonToCborHex(json);

}

/**
 * String escapes, in whichever direction the case names.
 *
 * The reading direction is the one that matters: this implementation carries
 * its own JSON reader, and therefore its own unescaper, which no vector in this
 * project had ever reached - not one of the JSON-carrying cases contained a
 * backslash. The writing direction records what each side produces without
 * insisting they agree, because JSON permits several spellings of one string;
 * what has to hold is that each reads its own output back.
 */
function runJsonEscapes(testCase: VectorCase, checks: Record<string, Check>): void {

    if (testCase.json !== undefined)
        checks['toCbor'] = jsonToCborHex(testCase.json);

    if (testCase.cborHex !== undefined) {

        let json: string | undefined;

        checks['toJson'] = capture(() => {
            json = mcborToJsonText(hexToBytes(testCase.cborHex!));
            return okJson(json);
        });

        if (json !== undefined)
            checks['roundtrip'] = jsonToCborHex(json);

    }

}

function runJsonToCbor(testCase: VectorCase, checks: Record<string, Check>): void {
    checks['toCbor'] = jsonToCborHex(testCase.json!);
}

function runParseTexts(testCase: VectorCase, checks: Record<string, Check>): void {
    checks['parse'] = parseTextToHex(testCase.text!);
}


// -------------------------------------------------------------------- COSE --

/**
 * The key a case signs or verifies with. Both halves are derived from the
 * private scalar, so a verifier and a signer can never disagree about which
 * public key belongs to which private one.
 */
function keyOf(curveName: string | undefined, dHex: string,
               algorithmName: string, keyIdentifier?: string): CoseKey {

    const algorithm = algorithmByName(algorithmName);

    if (algorithm === null)
        throw new Error(`unknown algorithm '${algorithmName}'`);

    const parts = {
        algorithm,
        keyIdentifier: keyIdentifier !== undefined ? hexToBytes(keyIdentifier) : null,
    };

    // An algorithm key pair has no curve to name: its parameter set comes
    // from the algorithm, and its private key is the seed - for the composite
    // of RFC 10073 the ML-DSA seed followed by the Ed25519 key.
    if (algorithm.family === 'mldsa' || algorithm.family === 'composite')
        return CoseKey.fromAkpSeed(algorithm, hexToBytes(dHex), parts);

    if (curveName === undefined)
        throw new Error(`the algorithm '${algorithmName}' needs a curve`);

    const curve = curveByName(curveName);

    if (curve === null)
        throw new Error(`unknown curve '${curveName}'`);

    // fromPrivateScalar routes an OKP curve onward by itself, so EdDSA needs
    // no case of its own here.
    return CoseKey.fromPrivateScalar(curve, hexToBytes(dHex), parts);

}

/**
 * The RSA key a case prints, which is eight numbers rather than one: an RSA
 * signature needs the modulus and the CRT parameters beside the private
 * exponent, so there is no scalar to derive the rest from.
 */
function rsaKeyOf(parts: RsaKeyHex, algorithmName: string, keyIdentifier?: string): CoseKey {

    const algorithm = algorithmByName(algorithmName);

    if (algorithm === null)
        throw new Error(`unknown algorithm '${algorithmName}'`);

    return CoseKey.fromRsaPrivateKey(
               {
                   n:     hexToBytes(parts.n),
                   e:     hexToBytes(parts.e),
                   d:     hexToBytes(parts.d),
                   p:     hexToBytes(parts.p),
                   q:     hexToBytes(parts.q),
                   dP:    hexToBytes(parts.dP),
                   dQ:    hexToBytes(parts.dQ),
                   qInv:  hexToBytes(parts.qInv),
                   other: parts.other?.map(prime => ({
                              r:  hexToBytes(prime.r_i),
                              d:  hexToBytes(prime.d_i),
                              t:  hexToBytes(prime.t_i),
                          })),
               },
               {
                   algorithm,
                   keyIdentifier: keyIdentifier !== undefined ? hexToBytes(keyIdentifier) : null,
               });

}

const optionalBytes = (hex?: string): Uint8Array | null =>
    hex !== undefined ? hexToBytes(hex) : null;

const primaryKey   = (testCase: VectorCase): CoseKey =>
    testCase.keyRsa !== undefined
        ? rsaKeyOf(testCase.keyRsa, testCase.algorithm!, testCase.keyIdentifier)
        : keyOf(testCase.curve, testCase.keyD!, testCase.algorithm!, testCase.keyIdentifier);

const secondaryKey = (testCase: VectorCase): CoseKey =>
    keyOf(testCase.curve2, testCase.keyD2!, testCase.algorithm2!, testCase.keyIdentifier2);


/**
 * Sign one case, recording what a second implementation has to agree with:
 * the structure that was signed, the signature bytes, the whole message, and
 * the key thumbprints.
 *
 * Signing is deterministic (RFC 6979), which is what makes the signature bytes
 * comparable at all — a randomized signature is a different 64 bytes every
 * time and says nothing about whether two implementations agree.
 */
/**
 * Sign a message whose protected bucket carries a `crit` demand, then verify it.
 *
 * Both halves matter and for different reasons. Signing has to succeed for the
 * message to exist at all — except in the one case where the demand itself is
 * malformed, where refusing to build it is a perfectly good answer and the
 * suite says so. Verifying is where the demand is either honoured or ignored,
 * and a verifier that ignores `crit` passes every other suite in this project.
 *
 * The message is verified with the same key that signed it, so a false verdict
 * can only come from the crit processing: the signature is over bytes this
 * implementation produced one line earlier.
 */
function runCoseCrit(testCase: VectorCase, checks: Record<string, Check>): void {

    const key     = primaryKey(testCase);
    const payload = hexToBytes(testCase.payload!);

    let message: CoseSign1 | undefined;

    checks['message'] = capture(() => {

        let protectedHeader = CoseHeaders.create(key.algorithm);

        for (const [extra, value] of testCase.protectedExtra ?? [])
            protectedHeader = protectedHeader.set(label(extra), cbor.int(value));

        const crit = cbor.array((testCase.crit ?? []).map(each => label(each)));

        // Moving the demand to the unprotected bucket is the point of one case:
        // there it is outside the signature, so anyone in the middle can strip
        // it, which is why RFC 9052 Section 3.1 requires it to be protected.
        let unprotectedHeader: CoseHeaders | null = null;

        if (testCase.critUnprotected === true)
            unprotectedHeader = new CoseHeaders([[label(HeaderLabel.critical), crit]]);
        else
            protectedHeader = protectedHeader.set(label(HeaderLabel.critical), crit);

        message = CoseSign1.signWithHeaders(payload, key, protectedHeader, unprotectedHeader);

        return okHex(bytesToHex(message.toBytes()));

    });

    checks['verify'] = message === undefined
                           ? { status: 'error', message: 'the message could not be built' }
                           : capture(() => verification(message!.verify(key)));

}


/**
 * Verify a COSE_Sign1 message written down byte for byte, under the raw public
 * key beside it: signatures that are chosen rather than made, which no signer
 * would produce. A key or a message that cannot even be read is recorded as
 * an error, which the comparison counts as a refusal.
 */
function runCoseSign1Message(testCase: VectorCase, checks: Record<string, Check>): void {

    checks['verify'] = capture(() => {

        const algorithm = algorithmByName(testCase.algorithm!);
        const curve     = curveByName(testCase.curve!);

        if (algorithm === null || curve === null)
            throw new Error(`unknown algorithm '${String(testCase.algorithm)}' or curve '${String(testCase.curve)}'`);

        const key = CoseKey.fromOkpPublicKey(curve, hexToBytes(testCase.publicKey!), { algorithm });

        return verification(CoseSign1.parse(hexToBytes(testCase.message!)).verify(key));

    });

}


function runCoseSign(testCase: VectorCase, checks: Record<string, Check>): void {

    const key         = primaryKey(testCase);
    const payload     = hexToBytes(testCase.payload!);
    const externalAad = optionalBytes(testCase.externalAad);

    const options = {
        externalAad,
        detachPayload: testCase.detached === true,
        tagged:        testCase.tagged !== false,
    };

    checks['thumbprint'] = capture(() => okHex(bytesToHex(key.thumbprint())));

    switch (testCase.shape) {

        case 'sign1':
        case 'sign1-app-algorithm': {

            const message = testCase.shape === 'sign1'
                                ? CoseSign1.sign(payload, key, options)
                                : CoseSign1.signWithApplicationAlgorithm(payload, key, options);

            checks['toBeSigned'] = capture(() => okHex(bytesToHex(
                CoseSign1.toBeSigned(message.protectedHeaderBytes, message.payload ?? payload, externalAad))));
            checks['signature']  = capture(() => okHex(bytesToHex(message.signature)));
            checks['message']    = capture(() => okHex(bytesToHex(message.toBytes())));

            break;

        }

        case 'sign': {

            const second  = secondaryKey(testCase);
            const message = CoseSign.sign(payload, key, options).addSignature(second, options);

            checks['toBeSigned']  = capture(() => okHex(bytesToHex(
                message.toBeSigned(message.signatures[0]!, { externalAad }))));
            checks['toBeSigned2'] = capture(() => okHex(bytesToHex(
                message.toBeSigned(message.signatures[1]!, { externalAad }))));
            checks['signature']   = capture(() => okHex(bytesToHex(message.signatures[0]!.signature)));
            checks['signature2']  = capture(() => okHex(bytesToHex(message.signatures[1]!.signature)));
            checks['message']     = capture(() => okHex(bytesToHex(message.toBytes())));
            checks['thumbprint2'] = capture(() => okHex(bytesToHex(second.thumbprint())));

            break;

        }

        case 'countersign': {

            const second  = secondaryKey(testCase);
            const signed  = CoseSign1.sign(payload, key, options);
            const message = signed.addCountersignature(second, options);

            checks['toBeSigned']  = capture(() => okHex(bytesToHex(
                CoseSign1.toBeSigned(signed.protectedHeaderBytes, signed.payload ?? payload, externalAad))));
            checks['toBeSigned2'] = capture(() => okHex(bytesToHex(
                message.toBeCountersigned(message.countersignatures[0]!, { externalAad }))));
            checks['signature']   = capture(() => okHex(bytesToHex(message.signature)));
            checks['signature2']  = capture(() => okHex(bytesToHex(message.countersignatures[0]!.signature)));
            checks['message']     = capture(() => okHex(bytesToHex(message.toBytes())));
            checks['thumbprint2'] = capture(() => okHex(bytesToHex(second.thumbprint())));

            break;

        }

        default:
            checks['message'] = error(`unknown COSE shape '${String(testCase.shape)}'`);

    }

}


/**
 * Sign a message carrying a certificate chain, and record what the other
 * implementation has to agree with: the message, the end-entity certificate's
 * thumbprint and subject, and the verdict on the chain.
 *
 * The chain goes into the *protected* bucket. That is not a formality: an
 * unprotected one can be swapped for another without disturbing the signature,
 * and a verifier that then reported the new subject as the signer would have
 * been told who signed by somebody who did not.
 */
function runCoseX509(testCase: VectorCase, checks: Record<string, Check>): void {

    const at       = new Date(corpusOrThrow().validateAt);
    const key      = corpusKeyOf(testCase.signer!);
    const chain    = (testCase.chain ?? []).map(certificateOf);
    const anchors  = (testCase.trustAnchors ?? []).map(certificateOf);
    const payload  = hexToBytes(testCase.payload!);

    const parameters: CborEntry[] = [
        [label(HeaderLabel.algorithm), cbor.int(key.algorithm!.id)],
    ];

    if (testCase.critical === true)
        parameters.push([label(HeaderLabel.critical), cbor.array([label(HeaderLabel.x5Chain)])]);

    parameters.push([label(HeaderLabel.x5Chain), new CoseCertificateChain(chain).toCbor()]);

    // The hash the thumbprint is taken with, where the case names one. RFC 9360
    // leaves the choice to the sender, so a reader that assumes SHA-256 computes
    // a digest of the wrong width and refuses a sound message - which is what
    // the SHA-384 and SHA-512 cases measure.
    const thumbprintAlgorithm = testCase.thumbprintAlgorithm !== undefined
                                    ? algorithmById(testCase.thumbprintAlgorithm) ?? undefined
                                    : undefined;

    if (testCase.thumbprintOf !== undefined)
        parameters.push([label(HeaderLabel.x5T),
                         CoseCertificateHash.from(certificateOf(testCase.thumbprintOf),
                                                  thumbprintAlgorithm).toCbor()]);

    const message = CoseSign1.signWithHeaders(payload, key, new CoseHeaders(parameters));

    checks['message']    = capture(() => okHex (bytesToHex(message.toBytes())));
    checks['thumbprint'] = capture(() => okHex (bytesToHex(
                                       CoseCertificateHash.from(chain[0]!, thumbprintAlgorithm).value)));
    checks['subject']    = capture(() => okText(chain[0]!.subject.toString()));

    checks['validate']   = capture(() => {

        const result = CoseSign1.parse(message.toBytes())
                           .verifyWithCertificateChain(anchors, { at });

        return result.verified
                   ? { status: 'ok', verified: true, text: result.signer.subject.toString() }
                   : { status: 'ok', verified: false, reason: result.reason };

    });

}


/** Validate a chained message the *other* implementation produced. */
function runCoseX509Validate(testCase: VectorCase, checks: Record<string, Check>): void {

    checks['validate'] = capture(() => {

        const at      = new Date(corpusOrThrow().validateAt);
        // The corpus's anchors by name, and those a row carries itself: an
        // anchor the corpus does not hold, written down as DER in hex.
        const anchors = [...(testCase.trustAnchors ?? []).map(certificateOf),
                         ...(testCase.anchorCertificates ?? []).map(each => X509Certificate.parse(hexToBytes(each)))];

        const result  = CoseSign1.parse(hexToBytes(testCase.message!))
                            .verifyWithCertificateChain(anchors, { at });

        return result.verified
                   ? { status: 'ok', verified: true, text: result.signer.subject.toString() }
                   : { status: 'ok', verified: false, reason: result.reason };

    });

    // A second question some rows ask: whether the countersignature the
    // message carries verifies, under the key of the corpus certificate the
    // row names. The body's verdict above does not depend on it.
    if (testCase.countersignature !== undefined)
        checks['countersignature'] = capture(() => countersignatureOf(hexToBytes(testCase.message!),
                                                                      testCase.countersignature!.label,
                                                                      certificateOf(testCase.countersignature!.signer).publicKey));

}


/**
 * Verify the one countersignature at the given label of a COSE_Sign1 message.
 * Label 7 is the countersignature of RFC 8152, which COSE.TS reads since
 * a42bffa. A label this runner has no reader for is an exception, and so
 * recorded as an error rather than as a verdict.
 */
function countersignatureOf(message: Uint8Array, label: number, publicKey: CoseKey): Check {

    if (label !== 7)
        throw new Error(`This runner reads no countersignature at label ${String(label)}!`);

    const parsed            = CoseSign1.parse(message);
    const countersignatures = parsed.rfc8152Countersignatures;

    if (countersignatures.length !== 1)
        throw new Error(`The message carries ${String(countersignatures.length)} RFC 8152 countersignatures, not one!`);

    return verification(parsed.verifyRfc8152Countersignature(countersignatures[0]!, publicKey));

}


/**
 * Authenticate one case, recording what the other implementation has to agree
 * with: the MAC_structure, the tag, the whole message and the key thumbprint.
 *
 * Nothing has to be arranged for the bytes to be comparable. A MAC is
 * deterministic by construction — there is no nonce to draw and nothing to
 * derive — so a tag that differs means the two implementations disagree about
 * the structure, the truncation or the primitive, and about nothing else.
 */
function runCoseMac0(testCase: VectorCase, checks: Record<string, Check>): void {

    const algorithm = algorithmByName(testCase.algorithm!);

    if (algorithm === null)
        throw new Error(`Unknown algorithm '${String(testCase.algorithm)}'`);

    const key = CoseKey.fromSymmetricKey(hexToBytes(testCase.key!), {
                    algorithm,
                    keyIdentifier: testCase.keyIdentifier !== undefined
                                       ? hexToBytes(testCase.keyIdentifier)
                                       : null,
                });

    const payload     = hexToBytes(testCase.payload!);
    const externalAad = optionalBytes(testCase.externalAad);

    const message = CoseMac0.create(payload, key, {
                        externalAad,
                        detachPayload: testCase.detached === true,
                        tagged:        testCase.tagged !== false,
                    });

    checks['toBeMaced']  = capture(() => okHex(bytesToHex(
        CoseMac0.toBeMaced(message.protectedHeaderBytes, payload, externalAad))));
    checks['tag']        = capture(() => okHex(bytesToHex(message.tag)));
    checks['message']    = capture(() => okHex(bytesToHex(message.toBytes())));

    // The thumbprint of a symmetric key covers kty and k and nothing else
    // [RFC 9679, Section 4.4] — notably not the algorithm, unlike an
    // algorithm key pair.
    checks['thumbprint'] = capture(() => okHex(bytesToHex(key.thumbprint())));

}


/** Verify a COSE_Mac0 message the *other* implementation produced. */
function runCoseMac0Verify(testCase: VectorCase, checks: Record<string, Check>): void {

    checks['verify'] = capture(() => {

        const algorithm = algorithmByName(testCase.algorithm!);

        if (algorithm === null)
            throw new Error(`Unknown algorithm '${String(testCase.algorithm)}'`);

        const key      = CoseKey.fromSymmetricKey(hexToBytes(testCase.key!), { algorithm });
        const detached = testCase.detached === true ? hexToBytes(testCase.payload!) : null;

        return verification(CoseMac0.parse(hexToBytes(testCase.message!)).verify(key, {
                   externalAad:     optionalBytes(testCase.externalAad),
                   detachedPayload: detached,
               }));

    });

}


/** A symmetric key from a vector entry. */
function symmetricKeyOf(keyHex: string, algorithmName?: string, keyIdentifier?: string): CoseKey {

    const algorithm = algorithmName !== undefined ? algorithmByName(algorithmName) : null;

    if (algorithmName !== undefined && algorithm === null)
        throw new Error(`Unknown algorithm '${algorithmName}'`);

    return CoseKey.fromSymmetricKey(hexToBytes(keyHex), {
               algorithm,
               keyIdentifier: keyIdentifier !== undefined ? hexToBytes(keyIdentifier) : null,
           });

}


/**
 * One recipient as a vector describes it. For "direct" and key wrap the key is
 * the symmetric key the recipient holds; for ECDH-ES it is the recipient's
 * private key on the named curve, and `ephemeral` the sender's private key
 * made for the one message, given rather than drawn so that the bytes stay
 * comparable.
 */
interface RecipientEntry {
    algorithm:       string;
    key:             string;
    keyIdentifier?:  string;
    curve?:          string;
    ephemeral?:      string;
    salt?:           string;
    partyU?:         { identity?: string; nonce?: string | number; other?: string };
    partyV?:         { identity?: string; nonce?: string | number; other?: string };
    certificate?:    string;
}

/**
 * The certificate an ECDH-ES recipient is named by, as DER: written into the
 * recipient as x5t, and handed to whoever opens the message (EVQI Transport
 * §6.8). Null when the entry names none.
 */
function certificateOfEntry(entry: RecipientEntry | undefined): X509Certificate | null {
    return entry?.certificate !== undefined ? X509Certificate.parse(hexToBytes(entry.certificate)) : null;
}

const isEcdh = (entry: RecipientEntry | undefined): boolean =>
    entry?.algorithm.startsWith('ECDH-ES') === true;

/** A private key on the curve a vector names, from its raw private key. */
function ecdhKeyOf(curveName: string, keyHex: string, keyIdentifier?: string): CoseKey {

    const curve = curveByName(curveName);

    if (curve === null)
        throw new Error(`Unknown curve '${curveName}'`);

    return CoseKey.fromPrivateScalar(curve, hexToBytes(keyHex),
                                     keyIdentifier !== undefined ? { keyIdentifier: hexToBytes(keyIdentifier) } : {});

}

function partyOf(party: RecipientEntry['partyU']): PartyInfo | undefined {

    if (party === undefined)
        return undefined;

    return {
        identity:  party.identity !== undefined ? hexToBytes(party.identity) : null,
        nonce:     typeof party.nonce === 'number' ? party.nonce
                 : party.nonce !== undefined       ? hexToBytes(party.nonce)
                 :                                   null,
        other:     party.other !== undefined ? hexToBytes(party.other) : null,
    };

}

function ecdhOptionsOf(entry: RecipientEntry) {
    const certificate = certificateOfEntry(entry);
    return {
        ...(certificate  !== null      ? { certificateThumbprint: CoseCertificateHash.from(certificate) } : {}),
        ...(entry.salt   !== undefined ? { salt:   hexToBytes(entry.salt) } : {}),
        ...(entry.partyU !== undefined ? { partyU: partyOf(entry.partyU)! } : {}),
        ...(entry.partyV !== undefined ? { partyV: partyOf(entry.partyV)! } : {}),
    };
}

/** The recipient's public key and the sender's ephemeral private key of an ECDH-ES entry. */
function ecdhPartiesOf(entry: RecipientEntry): { recipient: CoseKey; ephemeral: CoseKey } {
    return {
        recipient:  ecdhKeyOf(entry.curve!, entry.key, entry.keyIdentifier).publicKey(),
        ephemeral:  ecdhKeyOf(entry.curve!, entry.ephemeral!),
    };
}

/** The key a party opening the message holds for a recipient entry. */
function openingKeyOf(entry: RecipientEntry): CoseKey {
    return isEcdh(entry)
               ? ecdhKeyOf(entry.curve!, entry.key, entry.keyIdentifier)
               : symmetricKeyOf(entry.key);
}

/** The recipient structures a case describes. */
function recipientsOf(testCase: VectorCase, contentKey: Uint8Array): CoseRecipient[] {

    return (testCase.recipients ?? []).map(entry => {

        if (isEcdh(entry)) {

            const algorithm = algorithmByName(entry.algorithm);

            if (algorithm === null)
                throw new Error(`Unknown algorithm '${entry.algorithm}'`);

            const { recipient, ephemeral } = ecdhPartiesOf(entry);

            return CoseRecipient.ecdhKeyWrap(contentKey, recipient, ephemeral, algorithm, ecdhOptionsOf(entry));

        }

        const key = symmetricKeyOf(entry.key, undefined, entry.keyIdentifier);

        return entry.algorithm === 'direct'
                   ? CoseRecipient.direct(key)
                   : CoseRecipient.keyWrap(contentKey, key);

    });

}

/**
 * The content key and the recipients of an enveloped case. With a direct
 * ECDH-ES recipient the content key is not given but agreed, so it comes out
 * of the recipient rather than going into it.
 */
function contentKeyAndRecipientsOf(testCase: VectorCase): { contentKey: CoseKey; recipients: CoseRecipient[] } {

    const first = testCase.recipients?.[0];

    if (first !== undefined && isEcdh(first) && algorithmByName(first.algorithm)?.family === 'ecdh-direct') {

        const content = algorithmByName(testCase.algorithm!);

        if (content === null)
            throw new Error(`Unknown algorithm '${testCase.algorithm!}'`);

        const { recipient, ephemeral } = ecdhPartiesOf(first);
        const agreed = CoseRecipient.ecdhDirect(recipient, ephemeral, content,
                                                { ...ecdhOptionsOf(first), algorithm: algorithmByName(first.algorithm)! });

        return { contentKey: agreed.contentKey, recipients: [agreed.recipient] };

    }

    const contentKey = symmetricKeyOf(testCase.key!, testCase.algorithm, testCase.keyIdentifier);

    return { contentKey, recipients: recipientsOf(testCase, contentKey.privateKeyBytes()) };

}

/**
 * What an ECDH-ES recipient adds to the record: the raw secret, the encoded
 * COSE_KDF_Context and — for direct agreement — the derived content key.
 *
 * The message bytes alone cannot isolate these. COSE_KDF_Context is derived
 * rather than transmitted, so a field built wrongly on both sides opens
 * perfectly, and where it does break it reports an AEAD failure two layers
 * from the cause (FINDINGS §12). The context is encoded by the library's own
 * encoder from what the RFC says goes into it; that the library's derivation
 * puts the same into it is what the derived key and the published bytes
 * establish.
 */
function recordEcdh(testCase: VectorCase, contentKey: CoseKey, recipients: CoseRecipient[],
                    checks: Record<string, Check>): void {

    const first = testCase.recipients?.[0];

    if (first === undefined || !isEcdh(first))
        return;

    const algorithm = algorithmByName(first.algorithm)!;
    const direct    = algorithm.family === 'ecdh-direct';
    const { recipient, ephemeral } = ecdhPartiesOf(first);

    checks['secret']     = capture(() => okHex(bytesToHex(
        ecdhSharedSecret(recipient.curve!, ephemeral.privateKeyBytes(), recipient.publicKeyBytes()))));

    checks['kdfContext'] = capture(() => okHex(bytesToHex(kdfContext({
        algorithmId:     direct ? algorithmByName(testCase.algorithm!)!.id : keyWrapAlgorithmFor(algorithm.keySize!).id,
        keyLength:       direct ? contentKey.privateKeyBytes().length : algorithm.keySize!,
        protectedBytes:  recipients[0]!.protectedHeaderBytes,
        ...(first.partyU !== undefined ? { partyU: partyOf(first.partyU)! } : {}),
        ...(first.partyV !== undefined ? { partyV: partyOf(first.partyV)! } : {}),
    }))));

    if (direct)
        checks['agreedKey'] = capture(() => okHex(bytesToHex(contentKey.privateKeyBytes())));

    const certificate = certificateOfEntry(first);

    if (certificate !== null) {

        // The thumbprint as it went into the message, not as computed beside it.
        checks['thumbprint'] = capture(() => {
            const written = recipients[0]!.unprotectedHeader.get(label(HeaderLabel.x5T));
            if (written === null)
                throw new Error('the recipient carries no x5t');
            return okHex(bytesToHex(cbor.encode(written, PRESERVE)));
        });

        // That the certificate certifies the key the case agrees with: the
        // pairing is a row of its own rather than a comment that might stop
        // being true.
        checks['certificateKey'] = capture(() =>
            bytesToHex(certificate.publicKey.publicKeyBytes()) === bytesToHex(recipient.publicKeyBytes())
                ? { status: 'ok', verified: true }
                : { status: 'ok', verified: false, reason: 'the certificate certifies another key' });

    }

}


/**
 * Encrypt or authenticate one case, recording what the other implementation
 * has to agree with: the structure that was authenticated, the ciphertext or
 * tag, and the whole message.
 *
 * Everything is deterministic once the content key and the nonce are given,
 * and the vector gives both — which is the same departure from "default
 * settings" the signing suite makes, and for the same reason.
 */
function runCoseEncrypt(testCase: VectorCase, checks: Record<string, Check>): void {

    const payload    = hexToBytes(testCase.payload!);
    const external   = optionalBytes(testCase.externalAad);
    const detached   = testCase.detached === true;
    const tagged     = testCase.tagged !== false;

    switch (testCase.shape) {

        case 'encrypt0': {

            const contentKey = symmetricKeyOf(testCase.key!, testCase.algorithm, testCase.keyIdentifier);
            const iv         = hexToBytes(testCase.iv!);
            const options    = { iv, externalAad: external, detachPayload: detached, tagged };

            // A case that names a Partial IV or a crit composes both buckets
            // itself, because the encrypt call writes neither: label 6 is one
            // this library can name and does not read, and crit belongs in the
            // protected bucket beside the algorithm. Every other case takes the
            // ordinary path, so its bytes are the ones it always produced.
            const message = testCase.partialIv === undefined && testCase.crit === undefined
                                ? CoseEncrypt0.encrypt(payload, contentKey, options)
                                : CoseEncrypt0.encryptWithHeaders(
                                      payload, contentKey,
                                      testCase.crit === undefined
                                          ? CoseHeaders.create(contentKey.algorithm)
                                          : CoseHeaders.create(contentKey.algorithm)
                                                .set(label(HeaderLabel.critical),
                                                     cbor.array(testCase.crit.map(each => label(each)))),
                                      testCase.partialIv === undefined
                                          ? new CoseHeaders([[label(HeaderLabel.iv), cbor.bytes(iv)]])
                                          : new CoseHeaders([[label(HeaderLabel.iv), cbor.bytes(iv)],
                                                             [label(HeaderLabel.partialIv),
                                                              cbor.bytes(hexToBytes(testCase.partialIv))]]),
                                      options);

            checks['toBeEncrypted'] = capture(() => okHex(bytesToHex(message.toBeEncrypted(external))));
            checks['ciphertext']    = capture(() => okHex(bytesToHex(
                message.ciphertext ?? CoseEncrypt0.encrypt(payload, contentKey,
                    { iv: hexToBytes(testCase.iv!), externalAad: external }).ciphertext!)));
            checks['message']       = capture(() => okHex(bytesToHex(message.toBytes())));

            break;

        }

        case 'encrypt': {

            const { contentKey, recipients } = contentKeyAndRecipientsOf(testCase);

            recordEcdh(testCase, contentKey, recipients, checks);

            const message = CoseEncrypt.encrypt(payload, contentKey, recipients, {
                                iv:            hexToBytes(testCase.iv!),
                                externalAad:   external,
                                detachPayload: detached,
                                tagged,
                            });

            checks['toBeEncrypted'] = capture(() => okHex(bytesToHex(message.toBeEncrypted(external))));
            checks['ciphertext']    = capture(() => okHex(bytesToHex(message.ciphertext!)));
            checks['message']       = capture(() => okHex(bytesToHex(message.toBytes())));
            checks['recipient0']    = capture(() => okHex(bytesToHex(recipients[0]!.ciphertext)));

            break;

        }

        case 'mac': {

            const { contentKey, recipients } = contentKeyAndRecipientsOf(testCase);

            recordEcdh(testCase, contentKey, recipients, checks);

            const message = CoseMac.create(payload, contentKey, recipients, {
                                externalAad:   external,
                                detachPayload: detached,
                                tagged,
                            });

            checks['toBeEncrypted'] = capture(() => okHex(bytesToHex(
                CoseMac.toBeMaced(message.protectedHeaderBytes, payload, external))));
            checks['ciphertext']    = capture(() => okHex(bytesToHex(message.tag)));
            checks['message']       = capture(() => okHex(bytesToHex(message.toBytes())));
            checks['recipient0']    = capture(() => okHex(bytesToHex(recipients[0]!.ciphertext)));

            break;

        }

        default:
            checks['message'] = error(`unknown COSE shape '${String(testCase.shape)}'`);

    }

}


/**
 * Open a message the *other* implementation produced.
 *
 * Where the recipient is named by a certificate, the message is opened twice:
 * once given that certificate, which lets the library pass over recipients
 * naming another (EVQI Transport §6.8), and once without, which must change
 * nothing for a caller who names none.
 */
function runCoseDecrypt(testCase: VectorCase, checks: Record<string, Check>): void {

    const certificate = certificateOfEntry(testCase.recipients?.[0]);

    checks['open'] = capture(() => openCoseMessage(testCase, certificate));

    if (certificate !== null)
        checks['openWithoutCertificate'] = capture(() => openCoseMessage(testCase, null));

}


function openCoseMessage(testCase: VectorCase, recipientCertificate: X509Certificate | null): Check {

    const external = optionalBytes(testCase.externalAad);
    const bytes    = hexToBytes(testCase.message!);
    const payload  = hexToBytes(testCase.payload!);

    // Whoever opens the message holds a recipient key, or — for the bare
    // form — the content key itself.
    const key = testCase.recipients !== undefined && testCase.recipients.length > 0
                    ? openingKeyOf(testCase.recipients[0]!)
                    : symmetricKeyOf(testCase.key!, testCase.algorithm);

    if (testCase.shape === 'mac')
        return verification(CoseMac.parse(bytes).verify(key, { externalAad: external, recipientCertificate }));

    const detached = testCase.detached === true
                         ? hexToBytes(testCase.detachedCiphertext!)
                         : null;

    const result = testCase.shape === 'encrypt0'
                       ? CoseEncrypt0.parse(bytes).decrypt(symmetricKeyOf(testCase.key!, testCase.algorithm),
                                                           { externalAad: external, detachedCiphertext: detached })
                       : CoseEncrypt.parse(bytes).decrypt(key,
                                                          { externalAad: external, detachedCiphertext: detached,
                                                            recipientCertificate });

    if (!result.decrypted)
        return { status: 'ok', verified: false, reason: result.reason };

    // Decrypting is only half of it: the plaintext has to be the payload
    // the vector names, or the two implementations agree about nothing.
    return bytesToHex(result.plaintext) === bytesToHex(payload)
               ? { status: 'ok', verified: true }
               : { status: 'ok', verified: false,
                   reason: `decrypted to ${bytesToHex(result.plaintext)} rather than to the expected payload` };

}


/** A verification, recorded rather than judged. */
function verification(result: Verification): Check {
    return result.verified
               ? { status: 'ok', verified: true }
               : { status: 'ok', verified: false, reason: result.reason };
}


/**
 * Verify a message the *other* implementation produced.
 *
 * Everything a case carries has to verify, not merely something: a COSE_Sign
 * verifies only when every one of its signatures does, and a countersigned
 * message only when the body and the vouching both do.
 */
function runCoseVerify(testCase: VectorCase, checks: Record<string, Check>): void {

    checks['verify'] = capture(() => {

        const key         = primaryKey(testCase).publicKey();
        const externalAad = optionalBytes(testCase.externalAad);
        const detached    = testCase.detached === true ? hexToBytes(testCase.payload!) : null;
        const options     = { externalAad, detachedPayload: detached };
        const message     = hexToBytes(testCase.message!);

        switch (testCase.shape) {

            case 'sign1':
            case 'sign1-app-algorithm':
                return verification(CoseSign1.parse(message).verify(key, options));

            case 'sign': {

                const parsed = CoseSign.parse(message);
                const second = secondaryKey(testCase).publicKey();

                if (parsed.signatures.length !== 2)
                    return { status: 'ok', verified: false, reason: `expected 2 signatures, found ${String(parsed.signatures.length)}` };

                const first  = parsed.verify(parsed.signatures[0] as CoseSignature, key,    options);
                const other  = parsed.verify(parsed.signatures[1] as CoseSignature, second, options);

                return first.verified && other.verified
                           ? { status: 'ok', verified: true }
                           : { status: 'ok', verified: false,
                               reason: [first, other].filter(each => !each.verified)
                                                     .map(each => each.verified ? '' : each.reason).join('; ') };

            }

            case 'countersign': {

                const parsed = CoseSign1.parse(message);
                const second = secondaryKey(testCase).publicKey();

                if (parsed.countersignatures.length !== 1)
                    return { status: 'ok', verified: false, reason: `expected 1 countersignature, found ${String(parsed.countersignatures.length)}` };

                const body    = parsed.verify(key, options);
                const vouched = parsed.verifyCountersignature(parsed.countersignatures[0] as CoseSignature, second, options);

                return body.verified && vouched.verified
                           ? { status: 'ok', verified: true }
                           : { status: 'ok', verified: false,
                               reason: [body, vouched].filter(each => !each.verified)
                                                      .map(each => each.verified ? '' : each.reason).join('; ') };

            }

            default:
                return error(`unknown COSE shape '${String(testCase.shape)}'`);

        }

    });

}


// -------------------------------------------------------------------- main --

const [outputFile, ...inputs] = process.argv.slice(2);

if (outputFile === undefined || inputs.length === 0) {
    console.error('Usage: tsx runner.ts <output.json> <vectorFileOrDir> [more...]');
    process.exit(2);
}

const vectorFiles: string[] = [];

for (const input of inputs) {
    if (statSync(input).isDirectory())
        vectorFiles.push(...readdirSync(input).filter(name => name.endsWith('.json')).sort().map(name => join(input, name)));
    else
        vectorFiles.push(input);
}

const results: Record<string, Record<string, Check>> = {};

for (const vectorFile of vectorFiles) {

    const root = JSON.parse(readFileSync(vectorFile, 'utf8')) as { suite?: string; cases?: VectorCase[] };

    if (root.suite === undefined || root.cases === undefined)
        continue;

    if (root.suite.startsWith('cose-x509')) {
        corpus = JSON.parse(readFileSync(join(dirname(vectorFile), 'cose-x509-corpus.json'), 'utf8')) as Corpus;
    }

    for (const testCase of root.cases) {

        const checks: Record<string, Check> = {};

        try {
            switch (root.suite) {
                case 'values':         runValues       (testCase, checks); break;
                case 'values-invalid': runValuesInvalid(testCase, checks); break;
                case 'cbor-robustness': runCborRobustness(testCase, checks); break;
                case 'default-encoding': runDefaultEncoding(testCase, checks); break;
                case 'default-readings': runDefaultReadings(testCase, checks); break;
                case 'documents':      runDocuments    (testCase, checks); break;
                case 'json-to-cbor':   runJsonToCbor   (testCase, checks); break;
                case 'json-escapes':   runJsonEscapes  (testCase, checks); break;
                // One-way tag conversions: the same two checks a document
                // needs, judged against the text the specification prescribes.
                case 'json-tags':      runDocuments    (testCase, checks); break;
                case 'parse-texts':    runParseTexts   (testCase, checks); break;
                case 'cose-sign':      runCoseSign     (testCase, checks); break;
                case 'cose-crit':      runCoseCrit     (testCase, checks); break;
                case 'cose-sign1-messages': runCoseSign1Message(testCase, checks); break;
                case 'cose-verify':    runCoseVerify   (testCase, checks); break;
                case 'cose-encrypt':   runCoseEncrypt  (testCase, checks); break;
                // ECDH-ES runs through the same machinery; a case that has to
                // be refused carries the message and is only ever opened.
                case 'cose-ecdh':
                    if (testCase.expected === 'reject') runCoseDecrypt(testCase, checks);
                    else                                runCoseEncrypt(testCase, checks);
                    break;
                case 'cose-decrypt':   runCoseDecrypt  (testCase, checks); break;
                case 'cose-mac0':      runCoseMac0     (testCase, checks); break;
                case 'cose-mac0-verify': runCoseMac0Verify(testCase, checks); break;
                case 'cose-x509':      runCoseX509     (testCase, checks); break;
                case 'cose-x509-validate': runCoseX509Validate(testCase, checks); break;
                // Messages a third party assembled, because neither side will
                // write them: the same reading path as the cross-feed above.
                case 'cose-x509-messages': runCoseX509Validate(testCase, checks); break;
            }
        }
        catch (cause) {
            checks['runner'] = error(cause);
        }

        results[`${root.suite}:${testCase.id}`] = checks;

    }

}

const packageJson = JSON.parse(
    readFileSync(new URL('../../libs/MetrologicalCBOR.TS/package.json', import.meta.url), 'utf8')
) as { version?: string };

writeFileSync(outputFile, JSON.stringify({
    runner:         'typescript',
    implementation: 'MetrologicalCBOR.TS',
    version:        packageJson.version ?? 'unknown',
    results,
}, null, 2), 'utf8');

console.log(`typescript runner: ${Object.keys(results).length} cases -> ${outputFile}`);
