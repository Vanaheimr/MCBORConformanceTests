import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
    agreeOnVerdict, makeVerdict, refusedCriticalHeader, refusedOpening, rejected, sameObservation, verdictOf,
} from './outcomes.mjs';
import { report } from './schemas.mjs';
import { validate, validateRecording, validateSuite } from './validation.mjs';

const digest = '0'.repeat(64);
const metadata = {
    protocolVersion: 1, profile: 'mcbor', repositories: {}, inputs: {}, recordings: {},
    runtime: { node: 'test', dotnet: 'test', platform: 'test', arch: 'test' },
};
const vector = { id: 'five', hex: 'D9ACDC820504', text: '5 A', parseTexts: [{ text: '+5 A', expect: 'accept' }] };
const inputs = { values: [vector] };
const encoded = { status: 'ok', hex: vector.hex };
const formatted = { status: 'ok', text: vector.text };
const checks = { decode: { status: 'ok' }, reencode: encoded, format: formatted, parse: encoded, 'parse:0': encoded };
function recording(runner, results) {
    return { protocolVersion: 1, inputSha256: [digest], runner, implementation: 'fixture', version: '1', results };
}

test('accepted conversions require the expected output for their direction', () => {
    const check = fields => validateSuite('json-escapes', {
        suite: 'json-escapes', cases: [{ id: 'tab', class: 'normative', expect: 'accept', ...fields }],
    });
    const read = { direction: 'read', json: '"\\t"' };
    const write = { direction: 'write', cborHex: '6109' };
    check({ ...read, expected: write.cborHex });
    check({ ...write, expectedJson: read.json });
    assert.throws(() => check(read), /missing expected conversion/);
    assert.throws(() => check(write), /missing expected conversion/);
    check({ direction: 'read', json: '"\t"', expect: 'reject' });
});

test('COSE pair budgets require Sign and a key order matching each detail probe', () => {
    const check = (probe, shape = 'sign') => validateSuite('cose-sign', {
        suite: 'cose-sign', cases: [{
            id: 'pair', class: 'normative', shape, algorithm: 'ES256', payload: '00', keyD: '01',
            algorithm2: 'ES256', keyD2: '02', pairBudgets: [probe],
        }],
    });
    const details = { id: 'order', method: 'details', keys: 2, keyOrder: [1, 0], expected: 'matrix' };
    check(details);
    check({ id: 'both', method: 'all', keys: 2, expected: 'verified' });
    assert.throws(() => check(details, 'sign1'), /pair budgets require COSE_Sign/);
    assert.throws(() => check({ ...details, keyOrder: [0] }), /invalid detail probe order/);
    assert.throws(() => check({ ...details, expected: 'verified' }), /invalid detail probe order/);
});

test('JSON output limits count UTF-16 units and require the conversion phase', () => {
    const suite = 'json-limits';
    const item = { id: 'face', class: 'normative', cborHex: '64f09f9880', maxOutputLength: 4, expect: 'accept', expectedJson: '"😀"' };
    const validateCase = fields => validateSuite(suite, { suite, cases: [{ ...item, ...fields }] });
    validateCase({});
    const overBudget = { maxOutputLength: 3, expect: 'reject' };
    validateCase({ ...overBudget, expectedJson: undefined });
    assert.throws(() => validateCase(overBudget), /exact UTF-16 budget/);
    for (const maxOutputLength of [-1, 0.5, 3, 6, 2147483648])
        assert.throws(() => validateCase({ maxOutputLength }));
    const check = toJson => validateRecording('rust', { [suite]: [item] },
        recording('rust', { 'json-limits:face': { toJson } }), [digest]);
    assert.throws(() => check({ status: 'ok' }), /missing/);
    assert.throws(() => check({ status: 'rejected', phase: 'decode', message: 'bad input' }), /wrong rejection phase/);
});

test('COSE budgets require both parser paths and explicit parse refusals', () => {
    const suite = { 'cose-limits': [{ id: 'payload' }] };
    const refusal = { status: 'rejected', phase: 'parse', message: 'over budget' };
    const check = paths => validateRecording('rust', suite,
        recording('rust', { 'cose-limits:payload': paths }), [digest]);
    check({ 'parse:wire': refusal, 'parse:decoded': { status: 'ok' } });
    assert.throws(() => check({ 'parse:wire': refusal }), /missing check/);
    assert.throws(() => check({
        'parse:wire': { ...refusal, phase: 'decode' }, 'parse:decoded': refusal,
    }), /wrong rejection phase/);
});

test('normative checks require explicit success and surveys remain informational', () => {
    const verdict = (klass, pass) => makeVerdict('five', 'parse', 'csharp', klass, pass, 'fixture');
    assert.equal(verdict('normative', true).outcome, 'pass');
    assert.equal(verdict('survey', true).pass, true);
    for (const result of [false, undefined, 'true', 1]) {
        assert.equal(verdict('normative', result).pass, false);
        assert.equal(verdict('normative', result).outcome, 'fail');
        assert.equal(verdict('survey', result).outcome, 'info');
    }
    assert.throws(() => verdict('survye', false), /class/);
    const data = { metadata, verdicts: [verdict('survey', false)], divergences: [], arbiterDisagreements: [] };
    validate(report, data, 'report');
    data.verdicts[0].outcome = 'ignored';
    assert.throws(() => validate(report, data, 'report'), /outcome/);
});

test('only explicit boolean decisions can agree, including two refusals', () => {
    const yes = { status: 'ok', verified: true };
    const no = { status: 'ok', verified: false };
    assert.equal(verdictOf(yes), 'verifies');
    assert.equal(verdictOf(no), 'refuses');
    assert.equal(agreeOnVerdict(yes, { ...yes }), true);
    assert.equal(agreeOnVerdict(no, { ...no }), true);
    assert.equal(agreeOnVerdict(yes, no), false);
    for (const missing of [undefined, { status: 'ok' }, { status: 'ok', verified: 'false' },
        { status: 'error', verified: false }]) {
        assert.equal(verdictOf(missing), 'inconclusive');
        assert.equal(agreeOnVerdict(missing, missing), false);
        assert.equal(agreeOnVerdict(no, missing), false);
    }
});

test('opening requires rejection during open or an explicit negative decision', () => {
    const refusal = { status: 'rejected', phase: 'open' };
    assert.equal(rejected(refusal, 'open'), true);
    assert.equal(refusedOpening(refusal), true);
    assert.equal(refusedOpening({ status: 'ok', verified: false }), true);
    for (const other of [undefined, { status: 'error', phase: 'open' },
        { status: 'rejected', phase: 'parse' }, { status: 'ok', verified: true }])
        assert.equal(refusedOpening(other), false);
});

test('critical headers must be refused at signing or after successful construction', () => {
    const refusal = { status: 'ok', verified: false };
    assert.equal(refusedCriticalHeader({ status: 'rejected', phase: 'sign' }, undefined), true);
    assert.equal(refusedCriticalHeader(encoded, refusal), true);
    assert.equal(refusedCriticalHeader(encoded, { status: 'ok', verified: true }), false);
    assert.equal(refusedCriticalHeader(encoded, undefined), false);
    assert.equal(refusedCriticalHeader({ status: 'error' }, refusal), false);
    assert.equal(refusedCriticalHeader({ status: 'rejected', phase: 'parse' }, refusal), false);
});

test('comparison detects byte, spelling, JSON, phase and verification differences', () => {
    for (const field of ['hex', 'text', 'json', 'phase', 'status', 'verified'])
        assert.ok(!sameObservation({ [field]: 'a' }, { [field]: 'b' }));
    assert.ok(!sameObservation(undefined, undefined));
    assert.ok(sameObservation({ status: 'rejected', message: 'a' }, { status: 'rejected', message: 'b' }));
});

test('vectors enforce suite, unique ids, syntax, enum fields and exactly one invalid input', () => {
    const run = (...cases) => validateSuite('values', { suite: 'values', cases });
    run(vector);
    assert.throws(() => run(vector, vector), /Duplicate/);
    for (const change of [{ hex: '001' }, { hex: 'zz' }, { canonicalHexClas: 'survey' },
                          { textClass: 'normativ' }, { parseTexts: [{ text: 'x', expect: 'ignore' }] }])
        assert.throws(() => run({ ...vector, ...change }), /values/);
    assert.throws(() => validateSuite('values', { suite: 'documents', cases: [vector] }), /suite/);
    assert.throws(() => validateSuite('values-invalid', {
        suite: 'values-invalid', cases: [{ id: 'x', reason: 'ambiguous', hex: '01', text: '1' }],
    }), /oneOf/);
});

test('unresolved certificate references and malformed cross-feeds fail before execution', () => {
    const suite = 'cose-x509-messages';
    const item = { id: 'x', class: 'normative', message: '01', expected: 'reject',
                   trustAnchors: ['missing'], certificates: 1, der: true };
    assert.throws(() => validateSuite(suite, { suite, cases: [item] }, { certificates: {} }), /unknown certificate/);
    const feed = { suite: 'parse-texts', cases: [{ id: 'x', text: 1 }] };
    assert.throws(() => validateSuite(feed.suite, feed, {}, true), /text/);
});

test('all four implementations must independently supply all shared checks and cases', () => {
    for (const impl of ['csharp', 'typescript', 'python', 'rust']) {
        const required = impl === 'typescript' ? { ...checks, formatAscii: formatted } : checks;
        const run = results => validateRecording(impl, inputs, recording(impl, results), [digest]);
        run({ 'values:five': required });
        assert.throws(() => run({}), /missing case/);
        assert.throws(() => run({ 'values:five': required, stale: {} }), /unexpected case/);
        for (const name of Object.keys(required)) {
            const partial = { ...required };
            delete partial[name];
            assert.throws(() => run({ 'values:five': partial }), /missing check/);
        }
        assert.throws(() => run({ 'values:five': { ...required, reencode: { status: 'ok' } } }), /reencode.hex/);
        assert.throws(() => run({ 'values:five': { ...required, parse: { status: 'rejected', message: 'bad' } } }), /phase/);
        assert.throws(() => run({ 'values:five': { ...required, parse: {
            status: 'rejected', phase: 'decode', message: 'bad',
        } } }), /wrong rejection phase/);
    }
});

test('survey, cross-feed and DER records cannot disappear silently', () => {
    const empty = recording('typescript', {});
    assert.throws(() => validateRecording('typescript', { 'values-invalid': [{ id: 'x', expect: 'survey', text: '' }] }, empty, [digest]), /missing case/);
    assert.throws(() => validateRecording('typescript', { 'parse-texts': [{ id: 'x' }] }, empty, [digest]), /missing case/);
    assert.throws(() => validateRecording('arbiter', { 'cose-x509-messages': [{ id: 'x' }] },
        recording('arbiter', { 'cose-x509-messages:x': { der: { status: 'ok', verified: true } } }), [digest]), /certificates/);
});
