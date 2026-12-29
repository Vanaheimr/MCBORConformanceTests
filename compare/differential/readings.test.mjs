import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { checkFixture, fixture, generate, oracle, reductions } from './readings.mjs';
import { compare, readers, shrink, vectorsFor } from './properties.mjs';

const sample = JSON.parse(readFileSync(new URL('../../regressions/explicit-unity.json', import.meta.url)));
const base = { ...sample.input, unit: 4, factor: '', uncertainty: null };

test('seeds reproduce a stable prefix and exercise exact widths, scales and optional statements', () => {
    const inputs = generate(123, 512);
    assert.deepEqual(inputs.slice(0, 100), generate(123, 100));
    assert.notDeepEqual(inputs, generate(124, 512));
    assert.equal(new Set(inputs.map(v => v.factor)).size, 6);
    assert.equal(new Set(inputs.map(v => v.scale)).size, 29);
    assert.equal(new Set(inputs.map(v => v.uncertaintyScale)).size, 29);
    assert.equal(oracle({ ...base, coefficient: '1', scale: 28 }).hex, 'D9ACDC82C482381B0104');
    for (const input of inputs) oracle(input);
    for (const [coefficient, encoded] of [
        ['-1', '20'], ['0', '00'], ['-24', '37'], ['-256', '38FF'], ['-257', '390100'],
        ['23', '17'], ['24', '1818'], ['-25', '3818'], ['256', '190100'],
        ['65536', '1A00010000'], ['4294967296', '1B0000000100000000'],
        ['-18446744073709551616', '3BFFFFFFFFFFFFFFFF'],
    ]) assert.equal(oracle({ ...base, coefficient }).hex, 'D9ACDC82' + encoded + '04');
    assert.equal(oracle({ ...base, coefficient: '-1', scale: 4 }).text, '-0.0001 A');
});

test('the corpus freezes expectations and rejects ambiguous or invalid inputs', () => {
    assert.deepEqual(checkFixture(sample), sample.input);
    assert.throws(() => checkFixture({ ...sample, expected: { ...sample.expected, text: 'wrong' } }));
    assert.throws(() => checkFixture({ ...sample, version: 2 }));
    for (const change of [{ factor: '1' }, { coefficient: '18446744073709551616' },
                          { coefficient: '01' }, { scale: -1 }, { extra: true }])
        assert.throws(() => oracle({ ...base, ...change }));
});

function simulate(inputs, mutate) {
    const suites = vectorsFor(inputs);
    const ok = data => ({ status: 'ok', ...data });
    const recordings = {};
    for (const reader of readers) {
        const results = {};
        suites.values.forEach(({ id, hex, text, parseTexts }, i) => {
            const h = parseTexts[0].hex;
            results['values:' + id] = {
                decode: ok(), parse: ok({ hex: h }), 'parse:0': ok({ hex: h }),
                format: ok({ text }), reencode: ok({ hex }),
            };
            results['documents:' + id] = { toJson: ok({ json: JSON.stringify([text]) }), roundtrip: ok({ hex: '81' + h }) };
            results['json-to-cbor:' + id] = { toCbor: ok({ hex: '81' + h }) };
            results['values-invalid:' + id + '-short'] = { decode: { status: 'rejected', phase: 'decode' } };
            results['values-invalid:' + id + '-duplicate'] = { parse: { status: 'rejected', phase: 'parse' } };
            const nested = suites.documents[2 * i + 1];
            results['documents:' + nested.id] = { toJson: ok({ json: nested.json }), roundtrip: ok({ hex: nested.roundtripHex }) };
            results['json-to-cbor:' + nested.id] = { toCbor: ok({ hex: nested.roundtripHex }) };
            for (const [suite, phase] of [['json-escapes', 'toCbor'], ['cbor-robustness', 'decode']])
                for (const c of suites[suite].slice(3 * i, 3 * i + 3))
                    results[suite + ':' + c.id] = { [phase]: { status: 'rejected', phase } };
            mutate(reader, results, id, inputs[i]);
        });
        recordings[reader] = { results };
    }
    const report = compare(suites, recordings);
    assert.equal(report.checks, inputs.length * 19);
    return report.failures;
}

test('a shared mistake, wrong rejection phase and adapter crash all fail distinctly', () => {
    assert.deepEqual(simulate([sample.input], () => {}), []);
    const errors = simulate([sample.input], (reader, rows) => {
        rows['values:r0'].format.text = 'same wrong output';
        if (reader === 'python') rows['values-invalid:r0-short'].decode.phase = 'parse';
        if (reader === 'csharp') rows['json-to-cbor:r0'] = { runner: { status: 'error' } };
    });
    assert.deepEqual(errors.map(e => e.signature), [
        'values/format/csharp:ok/typescript:ok/python:ok/rust:ok/go:ok',
        'json-to-cbor/toCbor/csharp:runner-error',
        'values-invalid-short/decode/python:rejected',
    ]);
});

test('shrink the old k=1.00 bug, retain the responsible reader and replay the saved fixture', () => {
    const input = { ...sample.input, coefficient: '-12345678', scale: 4, normal: true, prefix: 3 };
    const run = batch => simulate(batch, (reader, rows, id, v) => {
        if (v.factor === '1.00' && reader === 'typescript') rows['values:' + id].format.text += ', k=1.00';
        if (v.factor === '' && reader === 'python') rows['values:' + id].format.text = 'other bug';
    });
    const signature = run([input])[0].signature;
    const reduced = shrink(input, signature, run);
    assert.equal(reduced.exhausted, false);
    assert.deepEqual(reduced.input, { ...base, coefficient: '0', factor: '1.00', uncertainty: 0 });
    const saved = JSON.parse(JSON.stringify(fixture(reduced.input)));
    assert.equal(run([checkFixture(saved)])[0].signature, signature);
    assert.ok(!run(reductions(reduced.input)).some(f => f.signature === signature));
    assert.equal(shrink(input, signature, run, 1).exhausted, true);
    assert.equal(shrink(input, signature, () => []).isolated, false);
});

test('nested and malformed cases reproduce independently of their batch position', () => {
    const input = { ...base, scale: 3 };
    const generated = vectorsFor([input]);
    assert.deepEqual(JSON.parse(generated.documents[1].json).v.v.v.v, [true, null, oracle(input).text]);
    for (const row of generated['json-escapes']) assert.throws(() => JSON.parse(row.json));
    const broken = (reader, rows, id) => {
        rows['documents:' + id + '-nested'].roundtrip.hex = '00';
        rows['json-escapes:' + id + '-comma'].toCbor.status = 'ok';
        rows['cbor-robustness:' + id + '-short'].decode.phase = 'encode';
    };
    const isolated = simulate([input], broken);
    assert.equal(isolated.length, 3);
    assert.deepEqual(simulate([base, input], broken).slice(3).map(f => f.signature), isolated.map(f => f.signature));
});
