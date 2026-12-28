import assert from 'node:assert/strict';
import { test } from 'node:test';
import { load } from './profiles.mjs';
import { coseKey, files, judge, observe, passes, readers, readVectors, suite } from './wycheproof.mjs';

const { cases, expectations, selection } = readVectors('libs/wycheproof/testvectors_v1');
const baseline = load('compare/wycheproof-expected.json');

// Recordings in which every library does what `answer` says.
const recordings = answer => Object.fromEntries(readers.map(reader => [reader, { results: Object.fromEntries(
    [...expectations].map(([id, e]) => [suite + ':' + id, { [e.operation]: answer(e, reader, id) }])) }]));
const accept = e => e.operation === 'verify' ? { status: 'ok', verified: true } : { status: 'ok', hex: e.expected };
const refuse = e => e.operation === 'verify' ? { status: 'ok', verified: false, reason: 'no' }
    : { status: 'rejected', phase: e.operation, message: 'no' };
const right = e => e.result === 'invalid' ? refuse(e) : accept(e);
const count = result => [...expectations.values()].filter(e => e.result === result).length;
const failures = (answer, known) => judge(expectations, recordings(answer), known).failures;

test('the reviewed selection covers every listed file', () => {
    assert.deepEqual(selection, baseline.selection);
    assert.deepEqual(Object.keys(selection), Object.keys(files));
    for (const [file, { cases: used }] of Object.entries(selection)) assert.ok(used > 0, file);
    assert.equal(cases.length, expectations.size);
    for (const result of ['valid', 'invalid', 'acceptable']) assert.ok(count(result) > 0, result);
});

test('keys are deterministic COSE_Key maps', () => {
    assert.equal(coseKey([[1, 2], [-1, 257], [-2, Buffer.from('0102', 'hex')], [-3, true], [-4, undefined]]), 'A401022019010121420102' + '22F5');
    assert.equal(coseKey([[1, 7], [3, -48], [-1, Buffer.alloc(300)]]).slice(0, 18), 'A3010703382F205901');
});

test('expected answers pass, and constant or wrong ones do not', () => {
    assert.equal(failures(right).length, 0);
    assert.equal(failures(accept).length, readers.length * count('invalid'));
    assert.equal(failures(refuse).length, readers.length * count('valid'));
    assert.equal(failures(() => ({ status: 'error', message: 'crash' })).length, readers.length * expectations.size);
    assert.equal(failures(() => undefined).length, readers.length * expectations.size);
    const wrong = [...expectations.values()].filter(e => e.operation !== 'verify').length;
    assert.equal(failures(e => e.operation === 'verify' ? right(e) : { status: 'ok', hex: '00' }).length, readers.length * wrong);
});

test('an acceptable case may be refused but not answered wrongly', () => {
    const e = { operation: 'agree', result: 'acceptable', expected: 'AB' };
    assert.ok(passes(e, observe(e, refuse(e))));
    assert.ok(passes(e, observe(e, accept(e))));
    assert.ok(!passes(e, observe(e, { status: 'ok', hex: 'AC' })));
});

test('a known deviation excuses only its reader, case and observation', () => {
    const id = [...expectations].find(([, e]) => e.result === 'invalid' && e.operation === 'verify')[0];
    const known = [{ reader: 'rust', cases: [id], observed: 'accepts', reason: 'test' }];
    const deviating = (reader, answer) => (e, r, i) => r === reader && i === id ? answer(e) : right(e);
    assert.equal(failures(deviating('rust', accept), known).length, 0);
    assert.equal(failures(deviating('python', accept), known).length, 1);
    assert.equal(failures(deviating('rust', () => ({ status: 'error', message: 'crash' })), known).length, 1);
    assert.deepEqual(judge(expectations, recordings(right), known).resolved, ['rust ' + id]);
    assert.throws(() => judge(expectations, recordings(right), [{ ...known[0], reason: ' ' }]));
});
