import { test } from 'node:test';
import assert from 'node:assert/strict';
import { featureMatrix } from './features.mjs';
import { matchesBudget, pairBudgets } from './pair-budgets.mjs';
import { validateRecording, validateSuite } from './validation.mjs';
import { load } from './profiles.mjs';

const suite = load(new URL('../vectors/cose-sign.json', import.meta.url));
const signer = suite.cases.find(c => c.id === 'sign-two-signers');
const probes = signer.pairBudgets;

test('two-signer budgets cover both sides of the default and custom boundaries', () => {
    assert.ok(probes.some(p => p.keys === 2048 && p.maximum === undefined));
    assert.ok(probes.some(p => p.keys === 2049 && p.maximum === undefined));
    assert.ok(probes.some(p => p.maximum === 0));
    assert.ok(probes.some(p => p.maximum > 4096));
    for (const p of probes)
        assert.equal(p.expected, p.keys * 2 > (p.maximum ?? 4096) ? 'limit' : 'verified', p.id);
    for (const method of ['all', 'threshold', 'details'])
        for (const expected of ['verified', 'limit'])
            assert.ok(probes.some(p => p.method === method && p.expected === expected));
    const duplicate = { ...signer, pairBudgets: [probes[0], probes[0]] };
    assert.throws(() => validateSuite(suite.suite, { ...suite, cases: [duplicate] }), /duplicate pair budget/);
});

test('a verification failure only counts as a budget refusal for the named limit', () => {
    const over = { expected: 'limit' };
    const refusal = { status: 'ok', verified: false, reason: 'max_verification_pairs' };
    assert.ok(matchesBudget(over, refusal));
    assert.ok(matchesBudget(over, { ...refusal, reason: 'MaxVerificationPairs exceeded!' }));
    for (const wrong of [undefined, { ...refusal, reason: 'invalid signature' },
                         { ...refusal, verified: true }, { ...refusal, status: 'error' }])
        assert.equal(matchesBudget(over, wrong), false);
});

test('recordings require every applicable probe, including per-key results', () => {
    const digest = '0'.repeat(64);
    for (const runner of ['typescript', 'csharp', 'python', 'rust']) {
        const checks = { verify: { status: 'ok', verified: true } };
        const record = { protocolVersion: 1, inputSha256: [digest], runner, implementation: 'fixture',
                         version: '1', results: { ['cose-verify:' + signer.id]: checks } };
        const validate = () => validateRecording(runner, { 'cose-verify': [signer] }, record, [digest]);
        assert.throws(validate, /missing check/);
        for (const probe of pairBudgets(signer, runner)) checks['pairs:' + probe.id] = checks.verify;
        validate();
        assert.equal(Object.hasOwn(checks, 'pairs:details-exact'), ['typescript', 'csharp'].includes(runner));
    }
});

test('feature rows separate missing evidence, failures, passes and untested APIs', () => {
    const vectors = { 'cose-sign': [signer] };
    const check = { impl: 'rust', suite: 'cose-sign', caseId: signer.id, klass: 'normative',
                    check: 'cross-verify csharp→rust', outcome: 'pass' };
    const page = featureMatrix(vectors, [check, { ...check, impl: 'python', outcome: 'fail' },
                                        { ...check, impl: 'typescript', klass: 'survey' }]);
    assert.ok(page.includes('| COSE_Sign | Gap | Gap | Fail | Pass · 1 |'));
    assert.ok(page.includes('| Per-signature and per-key results | Gap | Gap | — | — |'));
});
