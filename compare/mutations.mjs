import { spawnSync } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { evaluate } from './judge.mjs';
import { validate } from './validation.mjs';
import { recording } from './schemas.mjs';

const sourceCases = [
    // id, module, exact original, replacement, test module
    ['truthy-pass', 'outcomes', "pass === true ? 'pass'", "pass ? 'pass'", 'validation'],
    ['survey-as-failure', 'outcomes', "klass === 'survey' ? 'info'", "klass === 'survey' ? 'fail'", 'validation'],
    ['ignore-hex', 'outcomes', "'verified', 'hex', 'text'", "'verified', 'text'", 'validation'],
    ['allow-extra-case', 'validation', 'for (const key of extra)', 'for (const key of [])', 'validation'],
    ['ignore-phase', 'validation', 'check.phase !== phase', 'false', 'validation'],
    ['ignore-input-order', 'validation', 'recording.inputSha256[i] !== hash', '!recording.inputSha256.includes(hash)', 'profiles'],
    ['allow-mixed-replay', 'metadata', '!isDeepStrictEqual(metadata.recordings, recordings)', 'false', 'profiles'],
    ['normalize-wire-unity', 'observations', 'vector.canonicalHex ?? vector.hex', 'vector.textHex ?? vector.canonicalHex ?? vector.hex', 'profiles'],
    ['truncate-median', 'performance', 'ordered[Math.floor((ordered.length - 1) / 2)]', 'ordered[0]', 'profiles'],
    ['negative-off-by-one', 'differential/readings', 'n < 0n ? 32 : 0', 'n < -1n ? 32 : 0', 'differential/readings'],
    ['short-head-boundary', 'differential/readings', 'unsigned < 24n', 'unsigned <= 24n', 'differential/readings'],
    ['skip-nested-roundtrip', 'differential/properties', "'roundtrip', 'hex', nested.roundtripHex", "'roundtrip', 'hex', nested.roundtripHex, () => true", 'differential/readings'],
];

export function replaceOnce(text, from, to) {
    if (!from || from === to || text.split(from).length !== 2)
        throw new Error('Expected exactly one mutation site for ' + from);
    return text.replace(from, () => to);
}

export function classify(child, baseline) {
    if (child.error || child.signal || ![0, 1].includes(child.status))
        throw new Error(String(child.error ?? child.signal ?? child.status));
    const events = child.stdout.trim().split('\n').map(line => JSON.parse(line));
    const names = events.map(e => e.name);
    if (!names.length || names.some(n => !n) || (baseline && JSON.stringify(names) !== JSON.stringify(baseline)))
        throw new Error('Test inventory changed');
    const error = events.find(e => !['pass', 'assertion'].includes(e.result));
    if (error) throw new Error(error.name + ' ' + error.detail);
    const failed = events.filter(e => e.result === 'assertion').map(e => e.name);
    if (child.status !== Number(failed.length > 0) || (!baseline && failed.length))
        throw new Error('Unclean control or inconsistent test exit ' + child.stderr);
    return { names, failed };
}

function sourceMutations(root, dir, attempt) {
    const work = mkdtempSync(join(dir, '.isolated-'));
    try {
        for (const folder of ['compare', 'regressions']) cpSync(join(root, folder), join(work, folder), { recursive: true });
        const run = (test, baseline) => classify(spawnSync(process.execPath, [
            '--test-reporter=./compare/mutation-reporter.mjs', 'compare/' + test + '.test.mjs',
        ], { cwd: work, timeout: 30000, encoding: 'utf8' }), baseline);
        const controls = new Map();
        for (const [id, file, from, to, test] of sourceCases) {
            attempt('source', id, file + '.mjs', () => {
                if (!controls.has(test)) controls.set(test, run(test).names);
                const path = join(work, 'compare', file + '.mjs');
                const original = readFileSync(path, 'utf8');
                const changed = replaceOnce(original, from, to);
                try {
                    writeFileSync(path, changed);
                    return run(test, controls.get(test)).failed;
                } finally {
                    writeFileSync(path, original);
                }
            });
        }
    } finally {
        rmSync(work, { recursive: true, force: true });
    }
}

// Inject one schema-valid observation at the boundary between the runners
// and the judge. A kill requires a normative failure for that particular case.
const observations = [
    ['drop-unity', 'csharp', 'coverage-factors:factor-one-scale2', 'reencode', { hex: 'D9ACDC8405050001' }],
    ['print-unity', 'ts', 'coverage-factors:factor-one', 'format', { text: '(5 ±1) V, k=1' }],
    ['accept-float', 'python', 'values-invalid:value-float', 'decode', { status: 'ok' }],
    ['rust-drop-scale', 'rust', 'values:spec5-04-decimal-kilowatthour', 'reencode', { hex: 'D9ACDC83C482200B0203' }],
    ['go-drop-scale', 'go', 'values:spec5-04-decimal-kilowatthour', 'reencode', { hex: 'D9ACDC83C482200B0203' }],
    ['accept-bad-utf8', 'ts', 'cbor-robustness:utf8-lone-continuation', 'decode', { status: 'ok', hex: '6180' }],
    ['round-json-integer', 'python', 'json-to-cbor:integer', 'toCbor', { hex: 'A1617806' }],
    ['lose-document', 'csharp', 'documents:meter-reading-sorted', 'toJson', { json: '{}' }],
    ['incorrect-mac', 'ts', 'cose-mac0:mac0-hmac256-256', 'tag', { hex: '00' }],
    ['incorrect-ciphertext', 'csharp', 'cose-encrypt:encrypt0-a128gcm', 'ciphertext', { hex: '00' }],
    ['accept-invalid-signature', 'ts', 'cose-sign1-messages:ed25519-the-neutral-element-written-as-p-plus-one', 'verify', { verified: true }],
    ['python-accept-invalid-signature', 'python', 'cose-sign1-messages:ed25519-the-neutral-element-written-as-p-plus-one', 'verify', { verified: true }],
    ['rust-accept-invalid-signature', 'rust', 'cose-sign1-messages:ed25519-the-neutral-element-written-as-p-plus-one', 'verify', { verified: true }],
    ['go-accept-invalid-signature', 'go', 'cose-sign1-messages:ed25519-the-neutral-element-written-as-p-plus-one', 'verify', { verified: true }],
    ['accept-invalid-chain', 'csharp', 'cose-x509-messages:thumbprint-labelled-with-a-signature-algorithm', 'validate', { verified: true }],
    ['python-accept-invalid-chain', 'python', 'cose-x509-messages:thumbprint-labelled-with-a-signature-algorithm', 'validate', { verified: true }],
    ['rust-accept-invalid-chain', 'rust', 'cose-x509-messages:thumbprint-labelled-with-a-signature-algorithm', 'validate', { verified: true }],
    ['go-accept-invalid-chain', 'go', 'cose-x509-messages:thumbprint-labelled-with-a-signature-algorithm', 'validate', { verified: true }],
    ['wrong-der-count', 'arbiter', 'cose-x509-messages:thumbprint-labelled-with-sha-256', 'der', { certificates: 3 }],
];

export function inject(context, reader, key, check, change) {
    const copy = structuredClone(context);
    const record = copy[reader];
    const row = record.results[key];
    const old = row?.[check];
    if (!old || Object.entries(change).every(([k, v]) => old[k] === v))
        throw new Error('Missing or unchanged mutation target ' + key + '/' + check);
    row[check] = change.status ? change : { ...old, ...change };
    validate(recording, record, reader);
    const [suite, caseId] = key.split(':');
    return evaluate(copy).verdicts.filter(v => v.suite === suite && v.caseId === caseId && v.outcome === 'fail')
        .map(v => v.impl + ' ' + v.check);
}

export function score(rows) {
    const killed = rows.filter(r => r.status === 'killed').length;
    const survived = rows.filter(r => r.status === 'survived').length;
    const errors = rows.length - killed - survived;
    return { killed, survived, errors, percent: errors || !rows.length ? null : 100 * killed / rows.length };
}

export function mutations(root, dir, context, metadata) {
    mkdirSync(dir, { recursive: true });
    const rows = [];
    function attempt(kind, id, target, test) {
        try {
            const evidence = test();
            rows.push({ kind, id, target, status: evidence.length ? 'killed' : 'survived', evidence });
        } catch (error) {
            rows.push({ kind, id, target, status: 'error', evidence: [String(error.message)] });
        }
    }
    sourceMutations(root, dir, attempt);
    for (const [id, reader, key, check, change] of observations)
        attempt('observation', id, reader + ' ' + key + '/' + check, () => inject(context, reader, key, check, change));
    const totals = score(rows);
    const lines = ['## Mutation testing', '',
        'Detected ' + totals.killed + ' of ' + rows.length + ' curated mutations. Survivors ' + totals.survived +
        ', errors ' + totals.errors + ', score ' + (totals.percent === null ? 'invalid' : totals.percent.toFixed(1) + '%') + '.', '',
        '| Kind | Mutation | Result | Evidence |', '|---|---|---|---|'];
    for (const row of rows)
        lines.push('| ' + [row.kind, row.id, row.status, row.evidence.join(', ') || 'No failing check']
            .map(s => s.replaceAll('|', '\\|').replace(/[\r\n]/g, ' ')).join(' | ') + ' |');
    writeFileSync(join(dir, 'report.json'), JSON.stringify({ metadata, totals, rows }, null, 2));
    writeFileSync(join(dir, 'summary.md'), lines.join('\n') + '\n');
    console.log(lines[2]);
    for (const r of rows.filter(r => r.status !== 'killed')) console.error(r.id, r.status, r.evidence);
    return totals.percent === 100;
}
