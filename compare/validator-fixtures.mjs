// Independent inputs for the validator worker. No implementation under test
// supplies the MAC, ciphertext or countersignature that it has to verify.
import { createCipheriv, createHmac, createPrivateKey, createPublicKey, sign } from 'node:crypto';
import assert from 'node:assert/strict';

const bytes = hex => Buffer.from(hex, 'hex');
const hex = data => data.toString('hex').toUpperCase();
const empty = Buffer.alloc(0);
export function changed(data) {
    const copy = Buffer.from(data);
    copy[copy.length - 1] ^= 1;
    return copy;
}

// RFC 8949 preferred heads for the small, definite-length COSE structures below.
function head(major, n) {
    if (n < 24) return Buffer.from([major << 5 | n]);
    if (n < 256) return Buffer.from([major << 5 | 24, n]);
    if (n <= 65535) return Buffer.from([major << 5 | 25, n >> 8, n & 255]);
    throw new RangeError('Fixture exceeds the supported CBOR size');
}

export const tagged = (tag, value) => ({ tag, value });

export function encode(item) {
    if (item === null) return Buffer.from([0xf6]);
    if (Number.isInteger(item)) return item < 0 ? head(1, -1 - item) : head(0, item);
    if (Buffer.isBuffer(item)) return Buffer.concat([head(2, item.length), item]);
    if (typeof item === 'string') return Buffer.concat([head(3, Buffer.byteLength(item)), Buffer.from(item)]);
    if (Array.isArray(item)) return Buffer.concat([head(4, item.length), ...item.map(encode)]);
    if (item instanceof Map) return Buffer.concat([head(5, item.size), ...[...item].flat().map(encode)]);
    if (item && Number.isInteger(item.tag)) return Buffer.concat([head(6, item.tag), encode(item.value)]);
    throw new TypeError('Unsupported fixture value');
}

export function message(envelope, headers = envelope.headers) {
    const data = encode([envelope.protectedBytes, headers, ...envelope.body]);
    return envelope.tag === null ? data : Buffer.concat([head(6, envelope.tag), data]);
}

const algorithms = {
    'HMAC 256/64': 4, 'HMAC 256/256': 5, 'HMAC 384/384': 6, 'HMAC 512/512': 7,
    A128GCM: 1, A192GCM: 2, A256GCM: 3, 'ChaCha20/Poly1305': 24,
    direct: -6, A128KW: -3, A192KW: -4, A256KW: -5,
};

function symmetricKey(key, algorithm, kid) {
    const fields = new Map([[1, 4]]);
    if (kid) fields.set(2, bytes(kid));
    fields.set(3, algorithms[algorithm]);
    fields.set(-1, key);
    return hex(encode(fields));
}

// RFC 9052 §§5–6 and RFC 9053 §§3–6. Anchor the construction in the
// published MAC/key-wrap and independently generated ChaCha20 vectors.
export function envelope(c) {
    const mac = c.shape.startsWith('mac');
    const tag = { mac0: 17, mac: 97, encrypt0: 16, encrypt: 96 }[c.shape];
    const key = bytes(c.key);
    const payload = bytes(c.payload);
    const aad = bytes(c.externalAad ?? '');
    const prot = new Map([[1, algorithms[c.algorithm]]]);
    if (c.crit) prot.set(2, c.crit);
    const protectedBytes = encode(prot);
    const headers = new Map();
    if (c.keyIdentifier) headers.set(4, bytes(c.keyIdentifier));
    const keys = [];
    const recipients = c.recipients?.map(r => {
        const kek = bytes(r.key);
        const direct = r.algorithm === 'direct';
        const keyAlg = direct ? c.algorithm : r.algorithm;
        const make = k => symmetricKey(k, keyAlg, r.keyIdentifier);
        keys.push({ correct: make(kek), wrong: make(changed(kek)) });
        let wrapped = empty;
        if (!direct) {
            const cipher = createCipheriv(`aes-${kek.length * 8}-wrap`, kek, Buffer.alloc(8, 0xa6));
            wrapped = Buffer.concat([cipher.update(key), cipher.final()]);
            if (c.expectedWrapped) assert.equal(hex(wrapped), c.expectedWrapped, c.id);
        }
        return [empty, new Map([[1, algorithms[r.algorithm]], [4, bytes(r.keyIdentifier)]]), wrapped];
    });
    if (!recipients) {
        const make = k => symmetricKey(k, c.algorithm, c.keyIdentifier);
        keys.push({ correct: make(key), wrong: make(changed(key)) });
    }

    const result = { tag: c.tagged === false ? null : tag, protectedBytes, headers, keys, payload };
    if (mac) {
        const input = encode([recipients ? 'MAC' : 'MAC0', protectedBytes, aad, payload]);
        const [, digest, bits] = /^HMAC (\d+)\/(\d+)$/.exec(c.algorithm);
        const auth = createHmac('sha' + digest, key).update(input).digest().subarray(0, Number(bits) / 8);
        if (c.expectedTag) assert.equal(hex(auth), c.expectedTag, c.id);
        result.body = [c.detached ? null : payload, auth];
        result.other = auth;
    } else {
        const iv = bytes(c.iv);
        headers.set(5, iv);
        if (c.partialIv) headers.set(6, bytes(c.partialIv));
        const algorithm = c.algorithm === 'ChaCha20/Poly1305' ? 'chacha20-poly1305' : `aes-${key.length * 8}-gcm`;
        const cipher = createCipheriv(algorithm, key, iv, { authTagLength: 16 });
        cipher.setAAD(encode([recipients ? 'Encrypt' : 'Encrypt0', protectedBytes, aad]));
        result.payload = Buffer.concat([cipher.update(payload), cipher.final(), cipher.getAuthTag()]);
        result.body = [c.detached ? null : result.payload];
    }
    if (recipients) result.body.push(recipients);
    if (c.expectedMessage) assert.equal(hex(message(result)), c.expectedMessage, c.id);
    return result;
}

// Deterministic Ed25519 fixture keys. Only the countersigner states an
// algorithm in its public key, so an abbreviated signature has one candidate.
function signer(seed, kid, algorithm) {
    const key = createPrivateKey({
        key: Buffer.concat([bytes('302E020100300506032B657004220420'), seed]),
        format: 'der', type: 'pkcs8',
    });
    const x = createPublicKey(key).export({ format: 'der', type: 'spki' }).subarray(-32);
    const fields = new Map([[1, 1], [2, kid]]);
    if (algorithm) fields.set(3, -8);
    fields.set(-1, 6);
    fields.set(-2, x);
    return { publicKey: hex(encode(fields)), kid, sign: items => sign(null, encode(items), key) };
}

const author = signer(Buffer.alloc(32, 1), Buffer.from('author'), false);
const counter = signer(Buffer.alloc(32, 2), Buffer.from('counter'), true);
const eddsa = encode(new Map([[1, -8]]));
export const counterKey = counter.publicKey;
export const authorKey = author.publicKey;

// RFC 9360 §2.2. The countersigner carries its own x5chain.
export function withCounterCertificate(target, corpus, protect = true) {
    const meter = signer(bytes(corpus.privateKeys.edwardsMeter.keyD), empty, true);
    const protectedHeaders = new Map([[1, -19]]);
    const unprotected = new Map();
    (protect ? protectedHeaders : unprotected).set(33, bytes(corpus.certificates.edwardsMeter));
    const protectedBytes = encode(protectedHeaders);
    const signature = meter.sign(['CounterSignatureV2', target.protectedBytes, protectedBytes,
        empty, target.payload, [target.other]]);
    const headers = new Map(target.headers);
    headers.set(11, [protectedBytes, unprotected, signature]);
    return message(target, headers);
}

export function signed(payload, multi = false, signer = author) {
    const headers = new Map([[4, signer.kid]]);
    if (multi) {
        const signature = signer.sign(['Signature', empty, eddsa, empty, payload]);
        return { tag: 98, protectedBytes: empty, headers: new Map(), payload,
            body: [payload, [[eddsa, headers, signature]]] };
    }
    const signature = signer.sign(['Signature1', eddsa, empty, payload]);
    return { tag: 18, protectedBytes: eddsa, headers, payload, body: [payload, signature], other: signature };
}

export function signedByAnotherKey(payload) {
    return signed(payload, false, counter);
}

// RFC 9338 §3.3 and RFC 8152 §4.4. Only v2 countersignatures on Sign1,
// Mac0 and Mac include the original signature or authentication tag.
export function countersigned(target, label, { corrupt = false, nested = false, signer = false } = {}) {
    const fields = signer ? target.body[1][0] : null;
    const input = signer ? { protectedBytes: fields[0], payload: fields[2] } : target;
    const abbreviated = label === 9 || label === 12;
    const other = label >= 11 && input.other;
    const context = 'CounterSignature' + (abbreviated ? '0' : '') + (other ? 'V2' : '');
    const signature = counter.sign([context, input.protectedBytes, ...(abbreviated ? [] : [eddsa]),
        empty, input.payload, ...(other ? [[other]] : [])]);
    const unprotected = new Map([[4, counter.kid]]);
    if (nested) {
        const inner = counter.sign(['CounterSignature', eddsa, eddsa, empty, signature]);
        unprotected.set(11, [eddsa, new Map([[4, counter.kid]]), corrupt ? changed(inner) : inner]);
    }
    const data = corrupt && !nested ? changed(signature) : signature;
    const entry = abbreviated ? data : [eddsa, unprotected, data];
    const headers = new Map(signer ? fields[1] : target.headers);
    headers.set(label, entry);
    if (signer) return message({ ...target, body: [target.payload, [[fields[0], headers, fields[2]]]] });
    return message(target, headers);
}
