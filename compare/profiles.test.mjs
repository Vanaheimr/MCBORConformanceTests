import assert from 'node:assert/strict';
import { test } from 'node:test';
import { groups, options, resultsDirectory } from './profiles.mjs';
import { crossVectorsFrom } from './cross-feed.mjs';
import { evaluate } from './judge.mjs';
import { renderReport } from './report.mjs';
import { sha256, verifyReplay } from './metadata.mjs';
import * as schemas from './schemas.mjs';
import { validateRecording } from './validation.mjs';
import { sampleOrder, statistics, verifySample } from './performance.mjs';

const inputs = { 'vectors/input.json': sha256('vector') };
const recordings = { 'typescript.json': sha256('results') };
const metadata = {
    protocolVersion: 1, profile: 'mcbor', inputs, recordings, repositories: {},
    runtime: { node: 'v20', dotnet: '11', platform: 'linux', arch: 'x64' },
};

test('profiles partition all registered suites and isolate their output', () => {
    const { profiles, profile } = options([]);
    assert.equal(profile, 'all');
    assert.deepEqual(profiles.flatMap(p => groups[p]).sort(), Object.keys(schemas.vectors).sort());
    const dirs = new Set([resultsDirectory('.', profile)]);
    for (const p of profiles) {
        assert.deepEqual(options(['--profile', p]).profiles, [p]);
        assert.deepEqual(options(['--profile=' + p]).profiles, [p]);
        dirs.add(resultsDirectory('.', p));
    }
    assert.equal(dirs.size, 5);
    for (const p of ['unknown', '../', 'constructor', ''])
        assert.throws(() => options(['--profile', p]));
});

test('protocol version and input order must match before a recording can be judged', () => {
    const inputSha256 = [sha256('a'), sha256('b')];
    const recording = { protocolVersion: 1, inputSha256, results: {}, implementation: 'fixture', version: '1', runner: 'csharp' };
    const check = value => validateRecording('csharp', {}, value, inputSha256);
    check(recording);
    for (const protocolVersion of [undefined, '1', 2])
        assert.throws(() => check({ ...recording, protocolVersion }), /protocolVersion/);
    assert.throws(() => check({ ...recording, inputSha256: [...inputSha256].reverse() }), /hash mismatch/);
    assert.throws(() => check({ ...recording, inputSha256: ['bad'] }), /inputSha256/);
});

test('replay rejects changed vectors, mixed recordings, profiles and protocols', () => {
    verifyReplay(metadata, 'mcbor', inputs, recordings);
    for (const change of [{ profile: 'json' }, { protocolVersion: 2 }, { inputs: {} },
                          { recordings: { 'typescript.json': sha256('other') } }])
        assert.throws(() => verifyReplay({ ...metadata, ...change }, 'mcbor', inputs, recordings), /mismatch/);
});

test('cross-feeds include only the selected outputs and preserve the ASCII capability', () => {
    const source = { results: {
        'values:a': { format: { status: 'ok', text: '1 A' }, formatAscii: { status: 'ok', text: '1 A' } },
        'documents:d': { toJson: { status: 'ok', json: '1' } },
    } };
    const text = crossVectorsFrom({ values: [{ id: 'a' }] }, source);
    assert.deepEqual(text.map(x => x.suite), ['parse-texts']);
    assert.deepEqual(text[0].cases.map(c => c.id), ['xtext-a', 'xtext-ascii-a']);
    const json = crossVectorsFrom({ documents: [{ id: 'd' }] }, source);
    assert.deepEqual(json.map(x => x.suite), ['json-to-cbor']);
    assert.deepEqual(crossVectorsFrom({}, source), []);
});

test('isolated evaluation and report retain failures and omit unrelated sections', () => {
    const vectors = Object.fromEntries(groups.mcbor.map(name => [name, []]));
    vectors['values-invalid'].push({ id: 'bad', text: 'wrong', reason: 'syntax' });
    const data = parse => ({ version: 'test', results: { 'values-invalid:bad': { parse } } });
    const context = {
        profiles: ['mcbor'], vectors, csharp: data({ status: 'rejected', phase: 'parse' }),
        ts: data({ status: 'ok', hex: '00' }), csharpCross: { results: {} }, tsCross: { results: {} },
    };
    const report = evaluate(context);
    assert.equal(report.divergences.length, 1);
    const { markdown, failures } = renderReport(context, { ...report, metadata });
    assert.equal(failures.length, 1);
    assert.equal(failures[0].impl, 'typescript');
    assert.match(markdown, /Normative failures/);
    assert.doesNotMatch(markdown, /## COSE|## X.509|Third reader|## String escapes/);
});

test('a third implementation disagreeing alone fails a shared check and appears in the report', () => {
    const vectors = Object.fromEntries(groups.mcbor.map(name => [name, []]));
    vectors['default-encoding'].push({ id: 'five', text: '5 A', expected: 'D9ACDC820504', source: 'fixture' });
    const result = hex => ({ version: 'test', results: {
        'default-encoding:five': { defaultEncoding: { status: 'ok', hex } },
    } });
    const context = {
        profiles: ['mcbor'], vectors, csharp: result('D9ACDC820504'), ts: result('D9ACDC820504'),
        python: result('D9ACDC820604'), csharpCross: { results: {} }, tsCross: { results: {} },
    };
    const report = evaluate(context);
    assert.equal(report.divergences.length, 1);
    assert.match(report.divergences[0].python, /820604/);
    const { failures, markdown } = renderReport(context, { ...report, metadata });
    assert.deepEqual(failures.map(v => v.impl), ['python', 'csharp↔typescript↔python']);
    assert.match(markdown, /Python implementation/);
});

test('runner benchmarks rotate starts, retain samples and reject incorrect outputs', () => {
    const runners = ['csharp', 'typescript', 'python'];
    assert.deepEqual([0, 1, 2].map(n => sampleOrder(runners, n)[0]), runners);
    const times = [2, 1, 3];
    assert.deepEqual(statistics(times, 4), { medianMs: 2, p95Ms: 3, casesPerSecond: 2000, samplesMs: [2, 1, 3] });
    assert.throws(() => statistics([NaN], 1), RangeError);
    const result = hex => ({ results: { x: { parse: { status: 'ok', hex } } } });
    verifySample(result('00'), result('00'));
    assert.throws(() => verifySample(result('01'), result('00')), /differs/);
    assert.throws(() => verifySample({ results: { x: { runner: { status: 'error' } } } }, result('00')), /differs/);
});
