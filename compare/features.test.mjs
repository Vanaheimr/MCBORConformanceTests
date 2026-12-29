import { test } from 'node:test';
import assert from 'node:assert/strict';
import { featureMatrix } from './features.mjs';
import { matchesBudget } from './pair-budgets.mjs';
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
    for (const p of probes) {
        const success = p.method === 'details' ? 'matrix' : 'verified';
        assert.equal(p.expected, p.keys * 2 > (p.maximum ?? 4096) ? 'limit' : success, p.id);
    }
    for (const method of ['all', 'threshold', 'details'])
        for (const expected of [method === 'details' ? 'matrix' : 'verified', 'limit'])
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

function observation(probe) {
    if (probe.expected === 'limit') return { status: 'ok', verified: false, reason: 'maxVerificationPairs' };
    if (probe.method !== 'details') return { status: 'ok', verified: true };
    return { status: 'ok', matrix: [0, 1].map(signatureIndex => ({
        signatureIndex,
        results: probe.keyOrder.map((signerIndex, keyIndex) => ({
            keyIndex, verified: signerIndex === signatureIndex,
            reason: signerIndex === signatureIndex ? null : 'signature mismatch',
        })),
    })) };
}

test('the judge checks every position and failure reason, including aliases and empty rows', () => {
    const probe = probes.find(p => p.id === 'details-aliases');
    const empty = probes.find(p => p.id === 'details-empty');
    assert.ok(matchesBudget(empty, observation(empty)));
    assert.ok(matchesBudget(probe, observation(probe)));
    assert.equal(matchesBudget(empty, { status: 'ok', matrix: [] }), false);
    assert.equal(matchesBudget(probe, { status: 'ok', verified: true }), false);
    for (const damage of [
        rows => rows.reverse(),
        rows => rows[0].results.pop(),
        rows => rows[1].results[2].keyIndex = 0,
        rows => rows[1].results[0].verified = false,
        rows => rows[0].results[0].reason = ' ',
        rows => rows[0].results[1].reason = 'unexpected failure',
    ]) {
        const result = observation(probe);
        damage(result.matrix);
        assert.equal(matchesBudget(probe, result), false);
    }
    const invalid = { ...signer, pairBudgets: [{ ...probe, keyOrder: [0] }] };
    assert.throws(() => validateSuite(suite.suite, { ...suite, cases: [invalid] }), /invalid detail probe/);
});

test('recordings require every applicable probe, including per-key results', () => {
    const digest = '0'.repeat(64);
    for (const runner of ['typescript', 'csharp', 'python', 'rust', 'go']) {
        const checks = { verify: { status: 'ok', verified: true } };
        const record = { protocolVersion: 1, inputSha256: [digest], runner, implementation: 'fixture',
                         version: '1', results: { ['cose-verify:' + signer.id]: checks } };
        const validate = () => validateRecording(runner, { 'cose-verify': [signer] }, record, [digest]);
        assert.throws(validate, /missing check/);
        for (const probe of probes) checks['pairs:' + probe.id] = observation(probe);
        validate();
        delete checks['pairs:details-exact'];
        assert.throws(validate, /missing check.*details-exact/);
    }
});

test('feature rows require detailed evidence from all five libraries', () => {
    const vectors = { 'cose-sign': [signer] };
    const check = { impl: 'rust', suite: 'cose-sign', caseId: signer.id, klass: 'normative',
                    check: 'cross-verify csharp→rust', outcome: 'pass' };
    const page = featureMatrix(vectors, [check, { ...check, impl: 'python', outcome: 'fail' },
                                        { ...check, impl: 'typescript', klass: 'survey' }]);
    assert.ok(page.includes('| COSE_Sign | Gap | Gap | Fail | Pass · 1 | Gap |'));
    assert.ok(page.includes('| Per-signature and per-key results | Gap | Gap | Gap | Gap | Gap |'));
});
