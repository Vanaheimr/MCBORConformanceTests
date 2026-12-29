import { isDeepStrictEqual } from 'node:util';
import { validate } from '../validation.mjs';

// Keep generated values inside the common decimal range of all four models.
const units = { 2: 'Wh', 4: 'A', 5: 'V' };
const prefixes = { '-3': 'm', 0: '', 3: 'k' };
const factors = ['', '1', '1.0', '1.00', '2', '2.00'];
const properties = {
    coefficient: { type: 'string', pattern: '^(0|-?[1-9][0-9]{0,19})$' },
    scale: { type: 'integer', minimum: 0, maximum: 28 },
    unit: { enum: [4, 5, 2] },
    prefix: { enum: [0, -3, 3] },
    uncertainty: { type: ['integer', 'null'], minimum: 0, maximum: 1000 },
    uncertaintyScale: { type: 'integer', minimum: 0, maximum: 28 },
    factor: { enum: factors },
    normal: { type: 'boolean' },
};
const schema = { type: 'object', additionalProperties: false, properties, required: Object.keys(properties) };

export function generate(seed, count) {
    // Mulberry32. No reliance on Math.random or a platform's floating point parser.
    let state = seed;
    function next() {
        state = (state + 0x6D2B79F5) >>> 0;
        let n = Math.imul(state ^ state >>> 15, state | 1);
        n ^= n + Math.imul(n ^ n >>> 7, n | 61);
        return (n ^ n >>> 14) >>> 0;
    }
    const pick = items => items[next() % items.length];
    const boundaries = [0n, 1n, 24n, 256n, 65536n, 1n << 32n, 1n << 53n, 1n << 63n, 1n << 64n];
    return Array.from({ length: count }, () => {
        const magnitude = next() % 2 ? pick(boundaries) + pick([-1n, 0n, 1n]) : BigInt(next() % 1_000_000);
        // Negative CBOR integers store -1-n. Include both ends of the 64-bit range.
        const n = BigInt.asUintN(64, magnitude);
        const uncertainty = next() % 3 ? next() % 1001 : null;
        return {
            coefficient: String(next() % 2 ? n : -1n - n),
            scale: next() % 29, unit: pick(properties.unit.enum), prefix: pick(properties.prefix.enum),
            uncertainty, uncertaintyScale: uncertainty === null ? 0 : next() % 29,
            factor: uncertainty === null ? '' : pick(factors),
            normal: uncertainty !== null && next() % 3 === 0,
        };
    });
}

// Independent preferred CBOR encodings for the small grammar above.
function integer(value) {
    const n = BigInt(value);
    const major = n < 0n ? 32 : 0;
    const unsigned = n < 0n ? -1n - n : n;
    if (unsigned < 24n) return (major + Number(unsigned)).toString(16).padStart(2, '0');
    for (const [index, width] of [1, 2, 4, 8].entries())
        if (unsigned < 1n << BigInt(8 * width))
            return (major + 24 + index).toString(16) + unsigned.toString(16).padStart(width * 2, '0');
    throw new RangeError('Outside the common CBOR integer range');
}
function number(n, scale) {
    return (scale ? 'C482' + integer(-scale) : '') + integer(n);
}

function decimal(coefficient, scale) {
    const digits = coefficient.replace('-', '').padStart(scale + 1, '0');
    return (coefficient.startsWith('-') ? '-' : '') +
        (scale ? digits.slice(0, -scale) + '.' + digits.slice(-scale) : digits);
}

export function oracle(input) {
    validate(schema, input, 'reading');
    const { coefficient, scale, unit, prefix, uncertainty, uncertaintyScale, factor, normal } = input;
    const stated = uncertainty !== null;
    if (!stated && (factor || normal || uncertaintyScale)) throw new Error('Statement without uncertainty');
    const value = decimal(coefficient, scale);
    const magnitude = stated ? '(' + value + ' ±' + decimal(String(uncertainty), uncertaintyScale) + ')' : value;
    const head = magnitude + ' ' + prefixes[prefix] + units[unit];
    const spelling = k => head + (k ? ', k=' + k : '') + (normal ? ', dist=normal' : '');
    function wire(k) {
        let bytes = 'D9ACDC' + (stated ? '84' : prefix ? '83' : '82') +
            number(coefficient, scale) + integer(unit) + (prefix || stated ? integer(prefix) : '');
        if (stated) {
            if (k || normal) bytes += (k && normal ? 'A3' : 'A2') + '01';
            bytes += number(uncertainty, uncertaintyScale);
            if (k) bytes += '02' + number(k.replace('.', ''), k.split('.')[1]?.length ?? 0);
            if (normal) bytes += '0401';
        }
        return bytes.toUpperCase();
    }
    const canonical = factor.startsWith('1') ? '' : factor;
    return { hex: wire(factor), text: spelling(canonical), inputText: spelling(factor), textHex: wire(canonical) };
}

export function fixture(input) {
    return { version: 1, input, expected: oracle(input) };
}

export function checkFixture(data) {
    if (!isDeepStrictEqual(data, fixture(data.input))) throw new Error('Regression fixture version or expectation changed');
    return data.input;
}

// Every candidate decreases at least one field. Keep scales distinct from
// coefficient digits, so a bug involving e.g. 1.00 can keep that resolution.
export function reductions(input) {
    const changes = [];
    function change(patch) { changes.push({ ...input, ...patch }); }
    if (input.uncertainty !== null) {
        change({ uncertainty: null, uncertaintyScale: 0, factor: '', normal: false });
        for (let scale = 0; scale < input.uncertaintyScale; scale++) change({ uncertaintyScale: scale });
        if (input.normal) change({ normal: false });
        for (const factor of factors.slice(0, factors.indexOf(input.factor))) change({ factor });
        if (input.uncertainty > 0) change({ uncertainty: 0 });
        if (input.uncertainty > 1) change({ uncertainty: 1 });
        if (input.uncertainty > 3) change({ uncertainty: Math.floor(input.uncertainty / 2) });
    }
    if (input.prefix) change({ prefix: 0 });
    if (input.unit !== 4) change({ unit: 4 });
    for (let scale = 0; scale < input.scale; scale++) change({ scale });
    const n = BigInt(input.coefficient);
    const magnitude = n < 0n ? -n : n;
    const smaller = new Set([0n, 1n, 23n, 24n, 255n, 256n, 65535n, 65536n, 1n << 32n, 1n << 53n, 1n << 63n]);
    for (let m = magnitude / 2n; m; m /= 2n) smaller.add(m);
    for (const m of [...smaller].filter(m => m < magnitude).sort((a, b) => Number(a - b)))
        change({ coefficient: String(n < 0n ? -m : m) });
    if (n < 0n && magnitude < (1n << 64n)) change({ coefficient: String(magnitude) });
    return changes;
}
