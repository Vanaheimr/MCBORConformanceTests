import test from 'node:test';
import assert from 'node:assert/strict';
import { availability, registries, releaseBadge, version } from './releases/registries.mjs';
import { compareRelease } from './releases/compare.mjs';
import { prepare } from './releases/prepare.mjs';
import { examples } from './dashboard/vectors.mjs';

test('stable registry releases, unpublished pairs, review and network errors stay distinct', async () => {
    const mock = data => async () => Response.json(data);
    assert.equal(await version('npm', 'example', mock({ version: '1.2.3' })), '1.2.3');
    assert.equal(await version('nuget', 'x', mock({ versions: ['2.0.0-rc', '1.9.0', '1.10.0'] })), '1.10.0');
    assert.equal(await version('crates', 'x', mock({ crate: { max_stable_version: null } })), null);
    assert.equal(await version('pypi', 'x', mock({ info: { version: '1.2.3' } })), '1.2.3');
    assert.equal(await version('go', 'Org/M', async url => {
        assert.match(url, /!org\/!m\/@v\/list$/);
        return new Response('v1.0.1\nv2.0.0-beta\nv1.0.2');
    }), 'v1.0.2');
    assert.equal(await version('npm', 'x', async () => new Response(null, { status: 404 })), null);
    await assert.rejects(version('npm', 'x', async () => new Response(null, { status: 503 })), /503/);
    const both = ['1.0.0', '1.0.0'];
    assert.equal(availability(registries.npm, both), 'ready');
    assert.equal(availability(registries.pypi, both), 'review');
    assert.equal(availability(registries.go, [null, null]), 'unpublished');
    assert.equal(availability(registries.go, [null, 'v1.0.0']), 'incomplete');
    assert.throws(() => prepare('.', 'npm:latest:0.1.0'), /Unapproved/);
    assert.throws(() => prepare('.', 'pypi:0.1.0:0.1.0'), /Unapproved/);
    assert.equal(releaseBadge('go', undefined, 'abc').color, 'lightgrey');
    assert.equal(releaseBadge('npm', { status: 'error' }, 'abc').color, 'red');
});

test('release comparisons require the same inputs and every required decision', () => {
    const required = { suite: 's', caseId: 'v', impl: 'go', check: 'a', pass: true, outcome: 'pass', klass: 'normative' };
    const survey = { ...required, check: 'b', klass: 'survey', outcome: 'info' };
    const git = { metadata: { inputs: { a: '123' } }, verdicts: [required, survey] };
    const compare = (...verdicts) => compareRelease(git, { ...git, verdicts });
    assert.equal(compare(survey, required).status, 'pass');
    assert.equal(compare(survey).status, 'fail');
    assert.equal(compare({ ...required, pass: false, outcome: 'fail' }, survey).status, 'fail');
    assert.equal(compare({ ...required, klass: 'survey' }, survey).status, 'fail');
    assert.throws(() => compare(required, required), /Duplicate/);
    assert.throws(() => compareRelease(git, { ...git, metadata: {} }), /inputs/);
    const row = compare(required, { ...survey, pass: false });
    assert.equal(row.status, 'pass');
    assert.equal(row.changes.length, 1);
});

test('the explorer selects CBOR fields only and retains malformed bytes without a diagnostic', () => {
    const record = { typescript: { secret: { hex: 'AA' }, message: { hex: '01' } } };
    const result = examples('cose-sign', { key: 'BB', keyD: 'CC' }, record);
    assert.deepEqual(result.map(e => e.hex), ['01']);
    assert.equal(result[0].base64, 'AQ==');
    assert.equal(examples('values-invalid', { hex: 'FF' }, {})[0].notation, null);
    assert.equal(examples('values', { hex: 'D9ACDC820504' }, {})[0].notation, '44252([5, 4])');
});
