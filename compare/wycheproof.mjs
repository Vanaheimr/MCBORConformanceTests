// Run the Wycheproof vectors for the algorithms COSE uses through all four
// implementations. The vectors sign bare messages rather than COSE structures,
// so the runners call the signature and key agreement functions directly.
// Every key travels as an encoded COSE_Key.
import { createECDH, createPrivateKey, createPublicKey } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { availableParallelism } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isMainThread, Worker, workerData } from 'node:worker_threads';
import { fileHash } from './metadata.mjs';
import { load } from './profiles.mjs';
import { execute } from './runners.mjs';
import { validateRecording, validateSuite } from './validation.mjs';

export const suite = 'cose-primitives';
export const readers = ['csharp', 'typescript', 'python', 'rust', 'go'];
// Each runner works through the cases in this many processes.
const parts = 4;

// Wycheproof file: COSE algorithm for signatures, COSE curve for key agreement.
export const files = {
    ecdsa_secp256r1_sha256_p1363: 'ES256',
    ecdsa_secp256r1_sha512_p1363: 'ES512',
    ecdsa_secp384r1_sha384_p1363: 'ES384',
    ecdsa_secp384r1_sha512_p1363: 'ES512',
    ecdsa_secp521r1_sha512_p1363: 'ES512',
    ecdsa_secp256k1_sha256_p1363: 'ES256K',
    ecdsa_brainpoolP256r1_sha256_p1363: 'ESB256',
    ecdsa_brainpoolP320r1_sha384_p1363: 'ESB320',
    ecdsa_brainpoolP384r1_sha384_p1363: 'ESB384',
    ecdsa_brainpoolP512r1_sha512_p1363: 'ESB512',
    ed25519: 'Ed25519',
    ed448: 'Ed448',
    rsa_signature_2048_sha256: 'RS256',
    rsa_signature_2048_sha384: 'RS384',
    rsa_signature_2048_sha512: 'RS512',
    rsa_signature_3072_sha256: 'RS256',
    rsa_signature_3072_sha384: 'RS384',
    rsa_signature_3072_sha512: 'RS512',
    rsa_signature_4096_sha256: 'RS256',
    rsa_signature_4096_sha384: 'RS384',
    rsa_signature_4096_sha512: 'RS512',
    rsa_signature_8192_sha256: 'RS256',
    rsa_pss_2048_sha256_mgf1_32: 'PS256',
    rsa_pss_2048_sha384_mgf1_48: 'PS384',
    rsa_pss_3072_sha256_mgf1_32: 'PS256',
    rsa_pss_4096_sha256_mgf1_32: 'PS256',
    rsa_pss_4096_sha384_mgf1_48: 'PS384',
    rsa_pss_4096_sha512_mgf1_64: 'PS512',
    rsa_pss_misc: 'PS',
    rsa_pkcs1_2048_sig_gen: 'RS',
    rsa_pkcs1_3072_sig_gen: 'RS',
    rsa_pkcs1_4096_sig_gen: 'RS',
    mldsa_44_verify: 'ML-DSA-44',
    mldsa_65_verify: 'ML-DSA-65',
    mldsa_87_verify: 'ML-DSA-87',
    mldsa_44_sign_seed: 'ML-DSA-44',
    mldsa_65_sign_seed: 'ML-DSA-65',
    mldsa_87_sign_seed: 'ML-DSA-87',
    ecdh_secp256r1_webcrypto: 'P-256',
    ecdh_secp384r1_webcrypto: 'P-384',
    ecdh_secp521r1_webcrypto: 'P-521',
    ecdh_secp256k1_webcrypto: 'secp256k1',
    ecdh_secp256r1_ecpoint: 'P-256',
    ecdh_secp384r1_ecpoint: 'P-384',
    ecdh_secp521r1_ecpoint: 'P-521',
    ecdh_brainpoolP256r1: 'brainpoolP256r1',
    ecdh_brainpoolP320r1: 'brainpoolP320r1',
    ecdh_brainpoolP384r1: 'brainpoolP384r1',
    ecdh_brainpoolP512r1: 'brainpoolP512r1',
    x25519: 'X25519',
    x448: 'X448',
};

// IANA "COSE Elliptic Curves", and the curve names Wycheproof and OpenSSL use.
const curves = {
    'P-256':         { id: 1,   size: 32, openssl: 'prime256v1', aliases: ['secp256r1'] },
    'P-384':         { id: 2,   size: 48, openssl: 'secp384r1', aliases: ['secp384r1'] },
    'P-521':         { id: 3,   size: 66, openssl: 'secp521r1', aliases: ['secp521r1'] },
    X25519:          { id: 4,   size: 32, pkcs8: '302e020100300506032b656e04220420' },
    X448:            { id: 5,   size: 56, pkcs8: '3046020100300506032b656f043a0438' },
    Ed25519:         { id: 6,   size: 32, aliases: ['edwards25519'] },
    Ed448:           { id: 7,   size: 57, aliases: ['edwards448'] },
    secp256k1:       { id: 8,   size: 32, openssl: 'secp256k1', aliases: ['P-256K'] },
    brainpoolP256r1: { id: 256, size: 32, openssl: 'brainpoolP256r1', oid: '2b2403030208010107' },
    brainpoolP320r1: { id: 257, size: 40, openssl: 'brainpoolP320r1', oid: '2b2403030208010109' },
    brainpoolP384r1: { id: 258, size: 48, openssl: 'brainpoolP384r1', oid: '2b240303020801010b' },
    brainpoolP512r1: { id: 259, size: 64, openssl: 'brainpoolP512r1', oid: '2b240303020801010d' },
};
const curveOf = name => {
    const found = Object.entries(curves).find(([key, curve]) => key === name || curve.aliases?.includes(name));
    if (!found) throw new Error('Unknown curve ' + name);
    return found[1];
};

// IANA "COSE Algorithms", for the "alg" of a key pair of an algorithm.
const mldsa = { 'ML-DSA-44': -48, 'ML-DSA-65': -49, 'ML-DSA-87': -50 };

const hex = bytes => Buffer.from(bytes).toString('hex').toUpperCase();
const bytes = text => Buffer.from(text, 'hex');
const base64url = text => Buffer.from(text, 'base64url');
const unsigned = value => { let i = 0; while (i < value.length - 1 && value[i] === 0) i++; return value.subarray(i); };

function head(major, value) {
    if (value < 24) return Buffer.from([major << 5 | value]);
    if (value < 256) return Buffer.from([major << 5 | 24, value]);
    return Buffer.from([major << 5 | 25, value >> 8, value & 255]);
}

/** A deterministic COSE_Key from [label, integer | boolean | bytes] entries. */
export function coseKey(entries) {
    const item = value => typeof value === 'boolean' ? Buffer.from([value ? 0xf5 : 0xf4])
        : typeof value === 'number' ? (value < 0 ? head(1, -1 - value) : head(0, value))
        : Buffer.concat([head(2, value.length), value]);
    const present = entries.filter(([, value]) => value !== undefined);
    return hex(Buffer.concat([head(5, present.length), ...present.flatMap(([label, value]) => [item(label), item(value)])]));
}

const ec2 = (curve, x, y, d) => coseKey([[1, 2], [-1, curve.id], [-2, x], [-3, y], [-4, d]]);
const okp = (curve, x, d) => coseKey([[1, 1], [-1, curve.id], [-2, x], [-4, d]]);
const akp = (name, pub, seed) => coseKey([[1, 7], [3, mldsa[name]], [-1, pub], [-2, seed]]);
const rsaPublic = key => coseKey([[1, 3], [-1, unsigned(bytes(key.modulus))], [-2, unsigned(bytes(key.publicExponent))]]);

/** An uncompressed or compressed point as the x and y of a COSE_Key, or null. */
function coordinates(point, size) {
    if (point[0] === 4 && point.length === 1 + 2 * size)
        return [point.subarray(1, 1 + size), point.subarray(1 + size)];
    if ((point[0] === 2 || point[0] === 3) && point.length === 1 + size)
        return [point.subarray(1), point[0] === 3];
    return null;
}

/** The point in a SubjectPublicKeyInfo that names its curve and nothing else. */
function namedPoint(der, curve) {
    for (const length of [1 + 2 * curve.size, 1 + curve.size]) {
        const tlv = (tag, content) => Buffer.concat([Buffer.from([tag]),
            Buffer.from(content.length < 128 ? [content.length] : [0x81, content.length]), content]);
        const algorithm = tlv(0x30, Buffer.concat([bytes('06072a8648ce3d0201'), tlv(6, bytes(curve.oid))]));
        const point = der.subarray(der.length - length);
        if (der.equals(tlv(0x30, Buffer.concat([algorithm, tlv(3, Buffer.concat([Buffer.from([0]), point]))]))))
            return coordinates(point, curve.size);
    }
    return null;
}

function ecPrivate(curve, value) {
    const d = unsigned(bytes(value));
    const padded = Buffer.concat([Buffer.alloc(Math.max(0, curve.size - d.length)), d]);
    const ecdh = createECDH(curve.openssl);
    ecdh.setPrivateKey(padded);
    return ec2(curve, ...coordinates(ecdh.getPublicKey(), curve.size), padded);
}

function montgomeryPrivate(curve, value) {
    const key = createPrivateKey({ key: Buffer.concat([bytes(curve.pkcs8), bytes(value)]), format: 'der', type: 'pkcs8' });
    return okp(curve, base64url(createPublicKey(key).export({ format: 'jwk' }).x), bytes(value));
}

function rsaPrivate(pkcs8) {
    const jwk = createPrivateKey({ key: bytes(pkcs8), format: 'der', type: 'pkcs8' }).export({ format: 'jwk' });
    return coseKey([[1, 3], ...['n', 'e', 'd', 'p', 'q', 'dp', 'dq', 'qi'].map((name, i) => [-1 - i, base64url(jwk[name])])]);
}

const hashBits = { 'SHA-256': 256, 'SHA-384': 384, 'SHA-512': 512 };

// Each builder returns the runner's input and the expected bytes, or a reason
// why COSE has no counterpart for the case.
const builders = {
    EcdsaP1363Verify(group, test, algorithm) {
        const { curve, wx, wy } = group.publicKey;
        const { size } = curveOf(curve);
        const width = value => { const v = unsigned(bytes(value)); return Buffer.concat([Buffer.alloc(size - v.length), v]); };
        return { operation: 'verify', algorithm, key: ec2(curveOf(curve), width(wx), width(wy)), message: test.msg, signature: test.sig };
    },
    EddsaVerify: (group, test, algorithm) =>
        ({ operation: 'verify', algorithm, key: okp(curveOf(group.publicKey.curve), bytes(group.publicKey.pk)), message: test.msg, signature: test.sig }),
    RsassaPkcs1Verify: (group, test, algorithm) =>
        ({ operation: 'verify', algorithm, key: rsaPublic(group.publicKey), message: test.msg, signature: test.sig }),
    RsassaPssVerify(group, test, algorithm) {
        const bits = hashBits[group.sha];
        if (!bits || group.mgfSha !== group.sha || group.sLen * 8 !== bits) return 'other RSASSA-PSS parameters';
        return { operation: 'verify', algorithm: algorithm === 'PS' ? 'PS' + bits : algorithm,
                 key: rsaPublic(group.publicKey), message: test.msg, signature: test.sig };
    },
    RsassaPkcs1Generate(group, test, algorithm) {
        const bits = hashBits[group.sha];
        if (!bits) return 'hash algorithm without a COSE algorithm';
        return { operation: 'sign', algorithm: algorithm + bits, key: rsaPrivate(group.privateKeyPkcs8), message: test.msg, expected: test.sig };
    },
    MlDsaVerify(group, test, algorithm) {
        if (test.ctx) return 'ML-DSA context, which COSE leaves empty';
        return { operation: 'verify', algorithm, key: akp(algorithm, bytes(group.publicKey)), message: test.msg, signature: test.sig };
    },
    MlDsaSign(group, test, algorithm) {
        if (test.ctx) return 'ML-DSA context, which COSE leaves empty';
        if (test.msg === undefined) return 'ML-DSA message representative without a message';
        if (test.rnd) return 'randomized ML-DSA signature';
        return { operation: 'sign', algorithm, key: akp(algorithm, bytes(group.publicKey ?? ''), bytes(group.privateSeed)),
                 message: test.msg, expected: test.sig };
    },
    EcdhWebcryptoTest(group, test, name) {
        const { x, y, d } = test.private;
        return { operation: 'agree', key: ec2(curveOf(name), base64url(x), base64url(y), base64url(d)),
                 peerKey: ec2(curveOf(test.public.crv), base64url(test.public.x), base64url(test.public.y)), expected: test.shared };
    },
    EcdhEcpointTest(group, test, name) {
        const point = coordinates(bytes(test.public), curveOf(name).size);
        if (!point) return 'point encoding without a COSE_Key form';
        return { operation: 'agree', key: ecPrivate(curveOf(name), test.private), peerKey: ec2(curveOf(name), ...point), expected: test.shared };
    },
    EcdhTest(group, test, name) {
        const point = namedPoint(bytes(test.public), curveOf(name));
        if (!point) return 'ASN.1 encoding without a COSE_Key form';
        return { operation: 'agree', key: ecPrivate(curveOf(name), test.private), peerKey: ec2(curveOf(name), ...point), expected: test.shared };
    },
    XdhComp: (group, test, name) =>
        ({ operation: 'agree', key: montgomeryPrivate(curveOf(name), test.private), peerKey: okp(curveOf(name), bytes(test.public)), expected: test.shared }),
};

/** All usable cases, their expected results, and the number of skipped ones by reason. */
export function readVectors(directory) {
    const cases = [], expectations = new Map(), selection = {};
    const seen = new Set();
    for (const [file, target] of Object.entries(files)) {
        const document = JSON.parse(readFileSync(join(directory, file + '_test.json'), 'utf8'));
        const counts = selection[file] = { cases: 0, skipped: {} };
        for (const group of document.testGroups) {
            const build = builders[group.type];
            if (!build) throw new Error(file + ': unknown test group ' + group.type);
            for (const test of group.tests) {
                const built = build(group, test, target);
                const { expected, ...input } = typeof built === 'string' ? {} : built;
                const identity = JSON.stringify(input);
                const reason = typeof built === 'string' ? built : seen.has(identity) ? 'same input as an earlier case' : undefined;
                if (reason) {
                    counts.skipped[reason] = (counts.skipped[reason] ?? 0) + 1;
                    continue;
                }
                seen.add(identity);
                counts.cases++;
                const id = file + '.' + test.tcId;
                for (const name of ['message', 'signature']) if (input[name] !== undefined) input[name] = input[name].toUpperCase();
                cases.push({ id, ...input });
                expectations.set(id, { file, operation: input.operation, result: test.result, expected: expected?.toUpperCase(),
                                       flags: test.flags, comment: test.comment });
            }
        }
    }
    return { cases, expectations, selection };
}

/** What a runner did: accepts, refuses, differs (wrong bytes) or fails (an internal error). */
export function observe(expectation, check) {
    if (check?.status === 'rejected') return 'refuses';
    if (check?.status !== 'ok') return 'fails';
    if (expectation.operation === 'verify') return check.verified === true ? 'accepts' : check.verified === false ? 'refuses' : 'fails';
    return check.hex === expectation.expected ? 'accepts' : 'differs';
}

/** "acceptable" leaves the decision to the implementation, but not the bytes. */
export function passes(expectation, observation) {
    switch (expectation.result) {
        case 'valid': return observation === 'accepts';
        case 'invalid': return observation === 'refuses';
        case 'acceptable': return observation === 'accepts' || observation === 'refuses';
        default: throw new Error('Unknown Wycheproof result ' + expectation.result);
    }
}

/**
 * Compare all recordings with Wycheproof. A known deviation names its reader,
 * cases, observation and reason. It counts separately, and only while the
 * reader still shows exactly this observation.
 */
export function judge(expectations, recordings, known = []) {
    const totals = Object.fromEntries(readers.map(name => [name, { pass: 0, known: 0, fail: 0 }]));
    const failures = [], choices = {}, pending = new Map();
    for (const { reader, cases, observed, reason } of known) {
        if (!readers.includes(reader) || !reason?.trim() || !cases?.length) throw new Error('Invalid known deviation');
        for (const id of cases) {
            if (pending.has(reader + ' ' + id)) throw new Error('Duplicate known deviation ' + reader + ' ' + id);
            pending.set(reader + ' ' + id, observed);
        }
    }
    for (const [id, expectation] of expectations) {
        const seen = readers.map(name => observe(expectation, recordings[name].results[suite + ':' + id]?.[expectation.operation]));
        readers.forEach((name, i) => {
            const key = name + ' ' + id;
            if (passes(expectation, seen[i])) totals[name].pass++;
            else if (pending.get(key) === seen[i]) {
                totals[name].known++;
                pending.delete(key);
            } else {
                totals[name].fail++;
                failures.push({ id, reader: name, expected: expectation.result, observed: seen[i],
                                flags: expectation.flags, comment: expectation.comment });
            }
        });
        if (expectation.result === 'acceptable') {
            const row = choices[expectation.file] ??= { cases: 0, accepts: Object.fromEntries(readers.map(name => [name, 0])) };
            row.cases++;
            readers.forEach((name, i) => { if (seen[i] === 'accepts') row.accepts[name]++; });
        }
    }
    return { totals, failures, choices, resolved: [...pending.keys()] };
}

function render({ commit, totals, selection, failures, choices, known }) {
    const sum = values => values.reduce((a, b) => a + b, 0);
    const cases = sum(Object.values(selection).map(s => s.cases));
    const skipped = {};
    for (const { skipped: reasons } of Object.values(selection))
        for (const [reason, count] of Object.entries(reasons)) skipped[reason] = (skipped[reason] ?? 0) + count;
    const lines = [
        '## Wycheproof', '',
        `${cases} cases from ${Object.keys(selection).length} files at [${commit.slice(0, 7)}](https://github.com/C2SP/wycheproof/tree/${commit}), ` +
        `${sum(Object.values(skipped))} skipped.`, '',
        '| Reader | Pass | Known deviations | Fail |', '|---|---:|---:|---:|',
        ...readers.map(name => `| ${name} | ${totals[name].pass} | ${totals[name].known} | ${totals[name].fail} |`), '',
        ...known.flatMap(({ reader, cases, reason }) => [`- ${reader}, ${cases.length} cases: ${reason}`]), '',
        '### Accepted where Wycheproof leaves the choice', '',
        '| File | Cases | ' + readers.join(' | ') + ' |', '|---|---:|' + readers.map(() => '---:|').join(''),
        ...Object.entries(choices).map(([file, row]) => `| ${file} | ${row.cases} | ${readers.map(name => row.accepts[name]).join(' | ')} |`), '',
        '### Skipped cases', '', '| Reason | Cases |', '|---|---:|',
        ...Object.entries(skipped).map(([reason, count]) => `| ${reason} | ${count} |`), '',
    ];
    if (failures.length) {
        lines.push('### Failures', '', '| Reader | Case | Expected | Observed | Comment |', '|---|---|---|---|---|');
        for (const f of failures)
            lines.push(`| ${f.reader} | ${f.id} | ${f.expected} | ${f.observed} | ${[f.comment, f.flags.join(', ')].filter(Boolean).join('. ').replaceAll('|', '\\|')} |`);
        lines.push('');
    }
    return lines.join('\n');
}

const part = (cases, index) => {
    // Whole files, so that consecutive cases keep sharing their keys.
    const names = Object.keys(files);
    return cases.filter(c => names.indexOf(c.id.split('.')[0]) % parts === index);
};

// The runners are separate programs, so workers only wait for them.
const record = (root, reader, output, input, prepared) => new Promise((resolve, reject) => {
    const worker = new Worker(fileURLToPath(import.meta.url), { workerData: { root, reader, output, input, prepared } });
    worker.once('error', reject);
    worker.once('exit', code => code ? reject(new Error(reader + ': exit code ' + code)) : resolve());
});

async function inParallel(jobs, limit) {
    const queue = [...jobs];
    await Promise.all(Array.from({ length: limit }, async () => {
        while (queue.length) await queue.shift()();
    }));
}

async function main(root) {
    const { execFileSync } = await import('node:child_process');
    const { isDeepStrictEqual } = await import('node:util');
    const source = join(root, 'libs', 'wycheproof');
    const { cases, expectations, selection } = readVectors(join(source, 'testvectors_v1'));
    validateSuite(suite, { suite, cases }, undefined, true);

    const directory = join(root, 'results', 'wycheproof');
    mkdirSync(directory, { recursive: true });
    const file = (name, index) => join(directory, name + '-' + index + '.json');
    const indexes = Array.from({ length: parts }, (_, index) => index);
    if (!process.argv.includes('--skip-run')) {
        for (const index of indexes) writeFileSync(file('input', index), JSON.stringify({ suite, cases: part(cases, index) }));
        // One case first: this builds the runners, which must not happen twice at a time.
        writeFileSync(file('input', 'build'), JSON.stringify({ suite, cases: cases.slice(0, 1) }));
        await Promise.all(readers.map(reader => record(root, reader, file(reader, 'build'), file('input', 'build'), false)));
        await inParallel(indexes.flatMap(index => readers.map(reader => () =>
            record(root, reader, file(reader, index), file('input', index), true))), Math.min(8, availableParallelism()));
    }
    const recordings = Object.fromEntries(readers.map(reader => [reader, { results: Object.assign({}, ...indexes.map(index =>
        validateRecording(reader, { [suite]: part(cases, index) }, load(file(reader, index)), [fileHash(file('input', index))]).results)) }]));

    const commit = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: source, encoding: 'utf8' }).trim();
    const baseline = join(root, 'compare', 'wycheproof-expected.json');
    const { known, ...reviewed } = load(baseline);
    const result = { commit, selection, known, ...judge(expectations, recordings, known) };
    const observed = { choices: result.choices, selection };
    if (process.argv.includes('--write')) writeFileSync(baseline, JSON.stringify({ known, ...observed }, null, 4) + '\n');
    writeFileSync(join(directory, 'report.md'), render(result));
    writeFileSync(join(directory, 'report.json'), JSON.stringify(result, null, 2));

    for (const reader of readers) {
        const { pass, known: deviations, fail } = result.totals[reader];
        console.log(`${reader}: ${pass} pass, ${deviations} known deviations, ${fail} fail`);
    }
    for (const f of result.failures) console.error(`FAIL ${f.reader} ${f.id}: expected ${f.expected}, ${f.observed} (${f.comment || f.flags.join(', ')})`);
    for (const entry of result.resolved) console.log('Known deviation resolved, review entry ' + entry);
    const changed = !process.argv.includes('--write') && !isDeepStrictEqual(reviewed, observed);
    if (changed) console.error('The selected cases or the choices differ from compare/wycheproof-expected.json. Review them, then run again with --skip-run --write.');
    console.log('report: ' + join(directory, 'report.md'));
    process.exitCode = result.failures.length || changed ? 1 : 0;
}

if (!isMainThread && workerData?.reader)
    execute(workerData.root, workerData.reader, workerData.output, [workerData.input], { profiles: ['cose'], benchmark: workerData.prepared });
else if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1])
    await main(fileURLToPath(new URL('../', import.meta.url)));
