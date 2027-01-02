import test from 'node:test';
import assert from 'node:assert/strict';
import { badge, compare, directions, evidence, exchanges, labels, readers } from './dashboard/model.mjs';
import { historyEntry } from './dashboard/collect.mjs';
import { selectRuns } from './dashboard/build.mjs';

const item = (id, shape, fields = {}) => ({ id, shape, class: 'normative', ...fields });
const vectors = {
    'cose-sign': [item('s', 'sign', { pairBudgets: [{ id: 'budget' }] }), item('counter', 'countersign'),
        item('survey', 'sign', { class: 'survey' })],
    'cose-mac0': [item('mac', 'mac0')],
    'cose-encrypt': [item('wrap', 'mac'), item('bad', 'encrypt', { expected: 'reject' })],
    'cose-ecdh': [item('ec', 'encrypt', { recipients: [{ certificate: 'test' }] }),
        item('refuse', 'encrypt', { expected: 'reject' })],
    'cose-x509': [item('chain', 'sign1')],
};
const verdicts = directions.flatMap(pair => [
    ['cose-sign', 's', 'cross-verify ' + pair], ['cose-sign', 's', 'pairs:budget ' + pair],
    ['cose-sign', 'counter', 'cross-verify ' + pair],
    ['cose-mac0', 'mac', 'cross-verify ' + pair], ['cose-encrypt', 'wrap', 'cross-open ' + pair],
    ['cose-encrypt', 'bad', 'cross-open ' + pair + ' (must refuse)'],
    ['cose-ecdh', 'ec', 'cross-open ' + pair], ['cose-ecdh', 'ec', 'cross-open ' + pair + ' without the certificate'],
    ['cose-x509', 'chain', 'cross-validate ' + pair],
].map(([suite, caseId, check]) => ({ suite, caseId, check, impl: pair.split('→')[1], klass: 'normative', outcome: 'pass' })));
const sample = rows => ({ metrics: exchanges(vectors, rows) });
const good = sample(verdicts);
const endpoint = (id, ...samples) => badge(id, samples, '1234567890');

test('each of the twenty directions requires all probes, including controls and pair budgets', () => {
    assert.equal(new Set(directions).size, 20);
    assert.deepEqual(Object.values(good.metrics).map(m => m.cases.length), [2, 3, 2, 1, 1]);
    for (const id of Object.keys(good.metrics)) {
        assert.deepEqual(endpoint(id, good), {
            schemaVersion: 1, label: labels[id], message: '20/20 · 1234567', color: 'brightgreen',
        });
    }
});

test('one failed check invalidates only its area and direction across platforms', () => {
    for (const [i, id] of ['signing', 'signing', 'countersignatures', 'macs', 'macs',
        'encryption', 'encryption', 'encryption', 'x509'].entries()) {
        const bad = sample(verdicts.with(i, { ...verdicts[i], outcome: 'fail' }));
        for (const area of Object.keys(good.metrics)) {
            const result = endpoint(area, good, bad, good);
            if (area !== id) assert.deepEqual(result, endpoint(area, good));
            else {
                assert.equal(result.color, 'red');
                assert.match(result.message, /^19\/20/);
                assert.equal(bad.metrics[area].states[0], 'fail');
            }
        }
    }
});

test('missing, misattributed and duplicate checks cannot be hidden by surveys or other platforms', () => {
    for (const rows of [verdicts.slice(1), verdicts.filter(r => !r.check.startsWith('pairs:')),
        verdicts.with(0, { ...verdicts[0], klass: 'survey' }),
        verdicts.with(0, { ...verdicts[0], impl: 'go' }), [...verdicts, verdicts[0]]]) {
        assert.match(endpoint('signing', good, sample(rows)).message, /incomplete/);
    }
    assert.equal(endpoint('macs', good, null).color, 'lightgrey');
    assert.match(endpoint('macs', { metrics: exchanges({}, verdicts) }).message, /incomplete/);
});

const coverage = { totals: { active: 1 }, rows: [{ document: 'tag', number: 1, status: 'pass' }, { status: 'context' }] };
const validator = { totals: { pass: 1, fail: 0, info: 1 }, checks: [
    { klass: 'normative', outcome: 'pass', suite: 'document', caseId: 'v' }, { klass: 'survey', outcome: 'info' },
] };
const wycheproof = { selection: { file: { cases: 2 } }, totals: Object.fromEntries(
    Object.keys(readers).map(n => [n, { pass: 2, fail: 0, known: 0 }])) };
const observed = evidence(coverage, validator, wycheproof);

test('coverage, validator and Wycheproof use independent totals and expose absent evidence', () => {
    assert.deepEqual(Object.values(observed).map(v => v.pass), [1, 1, 10]);
    for (const id of Object.keys(observed)) {
        assert.equal(endpoint(id, { metrics: observed }).color, 'brightgreen');
        assert.equal(endpoint(id, { metrics: evidence() }).color, 'lightgrey');
    }
    const incomplete = evidence({ ...coverage, rows: [] }, { ...validator, checks: [] },
        { ...wycheproof, totals: { csharp: wycheproof.totals.csharp } });
    assert.ok(Object.values(incomplete).every(m => m.missing));
    const failed = evidence(coverage, { totals: { pass: 0, fail: 1 }, checks: [{ klass: 'normative', outcome: 'fail' }] }, wycheproof);
    assert.equal(endpoint('validator', { metrics: failed }).color, 'red');
    assert.deepEqual(failed.coverage, observed.coverage);
    assert.deepEqual(failed.wycheproof, observed.wycheproof);
});

test('history distinguishes regressions, recoveries, removals and changed features and pins', () => {
    const a = { cases: { a: 'pass', b: 'fail', c: 'fail' }, revisions: { lib: '123' }, vectors: { v: 'aaa' },
        coverage: { section: 'pass' }, features: { signatures: 'Pass' } };
    const b = { cases: { a: 'fail', b: 'pass' }, revisions: { lib: 'abc' }, vectors: { w: 'abc' },
        coverage: { section: 'gap' }, features: { signatures: 'Gap' } };
    const d = compare(a, b);
    assert.deepEqual(d.failing, [['a', 'pass', 'fail']]);
    assert.deepEqual(d.recovered, [['b', 'fail', 'pass']]);
    assert.deepEqual(d.lost, [['c', 'fail', undefined]]);
    assert.equal(d.vectors.length, 2);
    for (const field of ['revisions', 'coverage', 'features']) assert.equal(d[field].length, 1);
});

test('a removed Wycheproof case or accepted exception cannot be reported as a recovery', () => {
    const a = { cases: { 'Wycheproof / go / file.42': 'fail' } };
    const b = { cases: {}, selected: { file: [42] }, known: [] };
    assert.equal(compare(a, b).recovered.length, 1);
    assert.equal(compare(a, { ...b, known: ['go/file.42'] }).recovered.length, 0);
    assert.equal(compare(a, { ...b, selected: {} }).recovered.length, 0);
});

test('runtime and memory require matching rounds, platform and benchmark input hashes', () => {
    const record = (platform, ms, rounds = 1, hash = 'abc') => historyEntry({ key: 'id' }, platform,
        { verdicts, metadata: { inputs: {} }, divergences: [] }, observed, '', null, {
            cases: 3, metadata: { inputs: { file: hash } },
            rows: [{ name: 'go', medianMs: ms, medianPeakBytes: ms * 1048576, samplesMs: Array(rounds).fill(ms) }],
        });
    const first = record('windows', 8);
    assert.deepEqual(compare(first, record('windows', 10)).performance, [{ name: 'go', ms: 2, mib: 2 }]);
    for (const other of [record('linux', 10), record('windows', 10, 9), record('windows', 10, 1, 'def')])
        assert.deepEqual(compare(first, other).performance, []);
});

test('only trusted event types are selected, failed runs are retained and history is bounded', () => {
    const row = { databaseId: 12, attempt: 2, event: 'push', conclusion: 'failure' };
    const events = ['pull_request', 'pull_request_target', 'push', 'schedule', 'workflow_dispatch'];
    const rows = events.map(event => ({ ...row, event }));
    assert.equal(selectRuns('ci', rows).length, 2);
    assert.equal(selectRuns('nightly', rows).length, 2);
    assert.equal(selectRuns('ci', [row])[0].status, 'failure');
    assert.equal(selectRuns('ci', [row])[0].key, '12-2');
    assert.equal(selectRuns('nightly', Array(33).fill({ ...row, event: 'schedule' })).length, 30);
});
