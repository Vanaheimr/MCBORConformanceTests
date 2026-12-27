/*
 * Generates the EdDSA edge cases in vectors/cose-sign1-messages.json, so that
 * they can be regenerated and diffed rather than believed:
 *
 *     node tools/EddsaCases/generate.mjs
 *
 * It keeps the rows it did not write. It needs no package and uses none of the
 * implementations under test: the curves are written out here, for these public
 * test keys only and not in constant time. Before it writes
 * anything it
 *
 *   - signs the message with the RFC 8032 keys and compares the bytes with
 *     what node:crypto signs,
 *   - evaluates both equations of RFC 8032 (5.1.7 and 5.2.7) for each row, with
 *     and without the cofactor, and stops unless they answer as the row says.
 *
 * Only the owner of the private key can make the rows with an honest key. They
 * forge nothing. They show where verifiers disagree about one signature.
 */

import { createHash, createPrivateKey, sign } from 'node:crypto';
import { readFileSync, writeFileSync }        from 'node:fs';
import { dirname, join }                      from 'node:path';
import { fileURLToPath }                      from 'node:url';

const file = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'vectors', 'cose-sign1-messages.json');

const hex   = bytes => Buffer.from(bytes).toString('hex').toUpperCase();
const unhex = text  => Buffer.from(text, 'hex');
const mod   = (a, m) => ((a % m) + m) % m;

function power(base, exponent, m) {
    let result = 1n;
    for (base = mod(base, m); exponent > 0n; exponent >>= 1n, base = base * base % m)
        if (exponent & 1n) result = result * base % m;
    return result;
}

function read(bytes) {
    return BigInt('0x' + hex(Uint8Array.from(bytes).reverse()));
}

function write(value, length) {
    return Buffer.from(value.toString(16).padStart(2 * length, '0'), 'hex').reverse();
}

// ----------------------------------------------------------------- Curves ---
// a*x^2 + y^2 = 1 + d*x^2*y^2 over F_p [RFC 8032, 5.1 and 5.2]

function curve({ name, p, L, a, d, base, size, cofactor, hash, clamp, seed, pkcs8 }) {

    const inverse = value => power(value, p - 2n, p);

    // Projective inside, so that only the result needs an inversion.
    const sum = ([x1, y1, z1], [x2, y2, z2]) => {
        const z = z1 * z2 % p, xx = x1 * x2 % p, yy = y1 * y2 % p, t = d * xx % p * yy % p;
        const f = z * z - t, g = z * z + t;
        return [mod(z * f % p * ((x1 + y1) * (x2 + y2) - xx - yy), p),
                mod(z * g % p * (yy - a * xx), p),
                mod(f * g, p)];
    };
    const affine = ([x, y, z]) => { const i = inverse(z); return [x * i % p, y * i % p]; };

    const add = (one, other) => affine(sum([...one, 1n], [...other, 1n]));

    const multiply = (k, point) => {
        let result = [0n, 1n, 1n];
        for (let each = [...point, 1n]; k > 0n; k >>= 1n, each = sum(each, each))
            if (k & 1n) result = sum(result, each);
        return affine(result);
    };

    const encode = ([x, y]) => write(y | (x & 1n) << BigInt(8 * size - 1), size);
    const equal  = (one, other) => one[0] === other[0] && one[1] === other[1];

    // The square root of x^2 = (1 - y^2) / (a - d*y^2), or null.
    const lift = y => {
        const x2 = mod((1n - y * y) * inverse(a - d * y * y), p);
        const candidates = p % 8n === 5n
            ? [power(x2, (p + 3n) / 8n, p), power(x2, (p + 3n) / 8n, p) * power(2n, (p - 1n) / 4n, p) % p]
            : [power(x2, (p + 1n) / 4n, p)];
        const x = candidates.find(each => each * each % p === x2);
        return x === undefined ? null : [x, y];
    };

    // A point whose order is the whole cofactor.
    const torsion = (() => {
        for (let y = 2n; ; y++) {
            const point = lift(y);
            if (point === null) continue;
            const candidate = multiply(L, point);
            if (!equal(multiply(BigInt(cofactor / 2), candidate), [0n, 1n])) return candidate;
        }
    })();

    const digest    = (...parts) => hash(Buffer.concat(parts));
    const challenge = (R, A, message) => read(digest(R, A, message)) % L;

    const expanded = hash(unhex(seed), true);
    const secret   = clamp(expanded.subarray(0, size));
    const nonce    = message => read(digest(expanded.subarray(size), message)) % L;

    return {
        name, p, L, size, cofactor, torsion, add, multiply, encode, equal, challenge, secret, nonce,
        neutral: [0n, 1n], base,
        signWithNode: message => sign(null, message, createPrivateKey({
            key: Buffer.concat([unhex(pkcs8), unhex(seed)]), format: 'der', type: 'pkcs8',
        })),
    };

}

const sha512 = data => createHash('sha512').update(data).digest();
const shake  = data => createHash('shake256', { outputLength: 114 }).update(data).digest();

const p25519 = (1n << 255n) - 19n;
const p448   = (1n << 448n) - (1n << 224n) - 1n;

const Ed25519 = curve({
    name: 'Ed25519', size: 32, cofactor: 8, p: p25519, a: -1n,
    L: (1n << 252n) + 27742317777372353535851937790883648493n,
    d: mod(-121665n * power(121666n, p25519 - 2n, p25519), p25519),
    base: [15112221349535400772501151409588531511454012693041857206046113283949847762202n,
           46316835694926478169428394003475163141307993866256225615783033603165251855960n],
    hash: sha512,
    clamp: bytes => (read(bytes) & ~7n & ((1n << 254n) - 1n)) | 1n << 254n,
    seed: '9D61B19DEFFD5A60BA844AF492EC2CC44449C5697B326919703BAC031CAE7F60',        // RFC 8032, 7.1, test 1
    pkcs8: '302E020100300506032B657004220420',
});

const Ed448 = curve({
    name: 'Ed448', size: 57, cofactor: 4, p: p448, a: 1n,
    L: (1n << 446n) - 0x8335DC163BB124B65129C96FDE933D8D723A70AADC873D6D54A7BB0Dn,
    d: mod(-39081n, p448),
    base: [224580040295924300187604334099896036246789641632564134246125461686950415467406032909029192869357953282578032075146446173674602635247710n,
           298819210078481492676017930443930673437544040154080242095928241372331506189835876003536878655418784733982303233503462500531545062832660n],
    hash: (data, bare) => shake(bare ? data : Buffer.concat([Buffer.from('SigEd448\0\0'), data])),
    clamp: bytes => (read(bytes.subarray(0, 56)) & ~3n) | 1n << 447n,
    seed: '6C82A562CB808D10D632BE89C8513EBF6C929F34DDFA8C9F63C9960EF6E348A3528C8A3FCC2F044E39A3FC5B94492F8F032E7549A20098F95B', // 7.4, blank
    pkcs8: '3047020100300506032B6571043B0439',
});

// ---------------------------------------------------------------- Message ---

const protectedHeader = unhex('A201270300');                                         // {1: -8, 3: 0}
const payload         = Buffer.from('This is the content.');
const bstr = bytes => Buffer.concat([
    bytes.length < 24 ? Buffer.of(0x40 | bytes.length) : Buffer.of(0x58, bytes.length), bytes]);
const toBeSigned = Buffer.concat([
    unhex('84'), Buffer.of(0x6A), Buffer.from('Signature1'), bstr(protectedHeader), bstr(Buffer.alloc(0)), bstr(payload)]);
const messageOf = signature => hex(Buffer.concat([
    unhex('D284'), bstr(protectedHeader), unhex('A0'), bstr(payload), bstr(signature)]));

// A signature by the owner of the key, with a multiple of the small-order
// point added to the key and to R. `accept` picks the nonce by its challenge.
function make(c, { inKey = 0n, inR = 0n, nonce = c.nonce(toBeSigned), accept = () => true }) {
    const A = c.encode(c.add(c.multiply(c.secret, c.base), c.multiply(inKey, c.torsion)));
    for (let r = nonce; ; r++) {
        const R = c.encode(c.add(c.multiply(r, c.base), c.multiply(inR, c.torsion)));
        const k = c.challenge(R, A, toBeSigned);
        if (accept(k)) return { A, R, S: (r + k * c.secret) % c.L, k,
                                keyPoint: c.add(c.multiply(c.secret, c.base), c.multiply(inKey, c.torsion)),
                                rPoint:   c.add(c.multiply(r, c.base), c.multiply(inR, c.torsion)) };
    }
}

// [S]B = R + [k]A, and the same multiplied by the cofactor.
function equations(c, { keyPoint, rPoint, S, k }) {
    const left  = c.multiply(S, c.base);
    const right = c.add(rPoint, c.multiply(k, keyPoint));
    const h     = BigInt(c.cofactor);
    return [c.equal(left, right), c.equal(c.multiply(h, left), c.multiply(h, right))].map(each => each ? 'holds' : 'fails').join('/');
}

const rows = [];

function row(c, id, expected, equation, made, reason, description) {
    const found = equations(c, made);
    if (found !== equation) throw new Error(`${c.name} ${id}: the equations are ${found}, not ${equation}`);
    rows.push({
        id: `${c.name.toLowerCase()}-${id}`, class: 'survey',
        message: messageOf(Buffer.concat([made.R, write(made.S, c.size)])),
        algorithm: 'EdDSA', curve: c.name, publicKey: hex(made.A), expected,
        ...(expected === 'reject' ? { reason } : {}), description,
    });
}

for (const c of [Ed25519, Ed448]) {

    const section = c === Ed25519 ? '5.1' : '5.2';
    const h       = BigInt(c.cofactor);
    const honest  = make(c, {});

    if (!c.signWithNode(toBeSigned).equals(Buffer.concat([honest.R, write(honest.S, c.size)])))
        throw new Error(`${c.name}: node:crypto signs other bytes`);

    // The neutral element as the key, and R = [r]B with S = r: the equation
    // holds for every message, whatever the bytes of the key hash to.
    const neutralKey = A => {
        const r = c.nonce(toBeSigned), rPoint = c.multiply(r, c.base), R = c.encode(rPoint);
        return { A, R, S: r, k: c.challenge(R, A, toBeSigned), keyPoint: c.neutral, rPoint };
    };

    if (c === Ed448)
        row(c, 'signed-as-rfc-8032-says', 'accept', 'holds/holds', honest, null,
            'The control for the Ed448 rows: the message of this file, signed with the first key of RFC 8032 Section 7.4 as Section 5.2.6 says. Every reader has to verify it, or the rows below say nothing.');

    row(c, 'a-small-order-component-in-r', 'accept', 'fails/holds', make(c, { inR: 1n }), null,
        `The owner of the key added a point of order ${h} to R before hashing it. [S]B = R + [k]A fails, and the same equation multiplied by the cofactor ${h} holds. RFC 8032 Section ${section}.7 states the multiplied equation and calls the other one sufficient but not required, so it allows both verdicts and this row requires neither. \`accept\` is the answer of the equation it states.`);

    row(c, 'a-small-order-component-in-the-key', 'accept', 'fails/holds', make(c, { inKey: 1n, accept: k => k % h !== 0n }), null,
        `The public key is the honest one plus a point of order ${h}, so it is not of small order itself. The challenge k is no multiple of ${h}: [S]B = R + [k]A fails, and the equation multiplied by the cofactor holds. As in the row before, RFC 8032 allows both verdicts.`);

    row(c, 'a-small-order-component-in-the-key-cancelled', 'accept', 'holds/holds', make(c, { inKey: 1n, accept: k => k % h === 0n }), null,
        `The same public key, with a nonce for which the challenge k is a multiple of ${h}. The added point disappears and both equations of RFC 8032 Section ${section}.7 hold. A reader that refuses this row refuses the key, which the RFC does not ask for.`);

    row(c, 'r-is-the-neutral-element', 'accept', 'holds/holds', make(c, { nonce: 0n }), null,
        `An honest key and the nonce zero, so R is the neutral element, written canonically, and S = k * a. Both equations hold and RFC 8032 Section ${section}.7 has no rule against it. Such a signature gives the private key away, so only its owner could make it. A reader that refuses it refuses R for being of small order.`);

    if (c === Ed448) {
        row(c, 'the-neutral-element', 'reject', 'holds/holds', neutralKey(c.encode(c.neutral)),
            'the public key is of small order, so the signature says nothing about who signed',
            'The public key is the neutral element, y = 1, written canonically, and S is the nonce of R. Both equations hold for every message. As with the Ed25519 row on this key, RFC 8032 does not state the check that refuses it.');
        row(c, 'the-neutral-element-written-as-p-plus-one', 'reject', 'holds/holds', neutralKey(write(c.p + 1n, c.size)),
            'the public key is written with y = p + 1, which RFC 8032 Section 5.2.3 says to refuse',
            'The row before with y = p + 1 for the public key. RFC 8032 Section 5.2.3 refuses to decode a y that is not smaller than p.');
    }

    row(c, 'the-neutral-element-with-the-sign-bit-set', 'reject', 'holds/holds',
        neutralKey(write(1n | 1n << BigInt(8 * c.size - 1), c.size)),
        `the public key has x = 0 and the sign bit set, which RFC 8032 Section ${section}.3 says to refuse`,
        `The public key is the neutral element with the sign bit of x set, although x is 0. RFC 8032 Section ${section}.3 says that decoding fails then. A reader that ignores the bit gets a key of small order.`);

    const larger = { ...honest, S: honest.S + c.L };
    row(c, 's-plus-the-group-order', 'reject', 'holds/holds', larger,
        `S is not smaller than L, which RFC 8032 Section ${section}.7 says to refuse`,
        `The honest signature with the group order L added to S. The equation still holds, so without the range check anybody could turn one valid signature into another. RFC 8032 Section ${section}.7 says that decoding S fails when it is not smaller than L.`);

}

const suite = JSON.parse(readFileSync(file, 'utf8'));
const ours  = new Set(rows.map(each => each.id));
suite.cases = [...suite.cases.filter(each => !ours.has(each.id)), ...rows];
writeFileSync(file, JSON.stringify(suite, null, 4) + '\n');

console.log(`${rows.length} EdDSA cases -> vectors/cose-sign1-messages.json`);
