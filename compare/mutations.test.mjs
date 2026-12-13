import { test } from 'node:test';
import assert from 'node:assert/strict';
import { classify, replaceOnce, score, inject } from './mutations.mjs';
import { options } from './profiles.mjs';

test('mutation sites must be unambiguous and change the source', () => {
    assert.equal(replaceOnce('abc', 'b', 'X'), 'aXc');
    for (const [from, to] of [['z', 'x'], ['a', 'a'], ['a', 'z']])
        assert.throws(() => replaceOnce('aba', from, to));
    assert.throws(() => options(['--mutations']));
    assert.throws(() => options(['--skip-run', '--mutations', '--profile', 'json']));
});

test('only assertions in a complete test run kill source mutants', () => {
    const child = result => ({ status: Number(result !== 'pass'), stdout: JSON.stringify({ name: 'check', result }) });
    const baseline = classify(child('pass')).names;
    assert.deepEqual(classify(child('pass'), baseline).failed, []);
    assert.deepEqual(classify(child('assertion'), baseline).failed, ['check']);
    assert.throws(() => classify(child('assertion')));
    assert.throws(() => classify(child('assertion'), ['missing']));
    for (const broken of [child('error'), { ...child('pass'), status: 1 }, { signal: 'SIGTERM' },
                          { error: new Error('timeout') }, { status: 0, stdout: '' }])
        assert.throws(() => classify(broken, baseline));
});

test('scores expose survivors and are invalid on errors or no data', () => {
    const killed = { status: 'killed' };
    assert.deepEqual(score([killed, { status: 'survived' }]), { killed: 1, survived: 1, errors: 0, percent: 50 });
    assert.equal(score([killed, { status: 'error' }]).percent, null);
    assert.equal(score([]).percent, null);
    assert.equal(score([killed]).percent, 100);
});

test('an unchanged observation never earns a kill', () => {
    const context = { ts: { results: { example: { decode: { status: 'ok' } } } } };
    assert.throws(() => inject(context, 'ts', 'example', 'decode', { status: 'ok' }), /unchanged/);
    assert.throws(() => inject(context, 'ts', 'example', 'missing', { status: 'ok' }), /Missing/);
});
