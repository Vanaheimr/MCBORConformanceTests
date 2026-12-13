import { rejected } from '../outcomes.mjs';
import { validWire } from '../observations.mjs';
import { oracle, reductions } from './readings.mjs';

export const readers = ['csharp', 'typescript', 'python'];

export function vectorsFor(inputs) {
    const suites = { values: [], documents: [], 'json-to-cbor': [], 'values-invalid': [] };
    inputs.forEach((input, i) => {
        const id = 'r' + i;
        const { hex, text, inputText, textHex } = oracle(input);
        suites.values.push({ id, hex, text, parseTexts: [{ text: inputText, expect: 'accept', hex: textHex }] });
        suites.documents.push({ id, cborHex: '81' + hex, json: JSON.stringify([text]),
                                roundtrip: hex === textHex, roundtripHex: '81' + textHex });
        suites['json-to-cbor'].push({ id, json: JSON.stringify([inputText]), cborHex: '81' + textHex });
        suites['values-invalid'].push(
            { id: id + '-short', hex: hex.slice(0, -2), reason: 'missing last byte' },
            { id: id + '-duplicate', text: inputText + ', k=2, k=3', reason: 'invalid repeated statement' });
    });
    return suites;
}

// Compare each shared operation across all readers and against the independent
// expectation. A unanimous error still fails. Keep all peers in the diagnostic.
export function compare(suites, recordings) {
    const failures = [];
    let checks = 0;
    function check(index, key, operation, field, expected, accepts) {
        checks++;
        const observations = {};
        const offenders = [];
        for (const name of readers) {
            const row = recordings[name].results[key];
            const observed = row.runner ?? row[operation];
            observations[name] = observed;
            const ok = accepts ? accepts(observed) : observed?.status === 'ok' && observed[field] === expected;
            if (!ok) offenders.push(name + ':' + (row.runner ? 'runner-error' : observed?.status ?? 'missing'));
        }
        if (offenders.length) {
            const signature = [key.split(':')[0], operation, ...offenders].join('/');
            failures.push({ index, signature, key, operation, expected, observations });
        }
    }
    suites.values.forEach(({ id, hex, text, parseTexts }, i) => {
        const textHex = parseTexts[0].hex;
        const key = 'values:' + id;
        check(i, key, 'decode', 'status', 'ok');
        check(i, key, 'format', 'text', text);
        check(i, key, 'parse', 'hex', textHex);
        check(i, key, 'parse:0', 'hex', textHex);
        check(i, key, 'reencode', 'hex', [...new Set([hex, textHex])],
              r => r?.status === 'ok' && validWire({ hex, textHex }, r.hex));
        check(i, 'documents:' + id, 'toJson', 'json', suites.documents[i].json);
        check(i, 'documents:' + id, 'roundtrip', 'hex', '81' + textHex);
        check(i, 'json-to-cbor:' + id, 'toCbor', 'hex', '81' + textHex);
        for (const [suffix, phase] of [['short', 'decode'], ['duplicate', 'parse']])
            check(i, 'values-invalid:' + id + '-' + suffix, phase, 'status', 'rejected during ' + phase,
                  r => rejected(r, phase));
    });
    return { checks, failures };
}

// The original batch may contain interacting cases. Confirm in isolation
// before shrinking and never trade a discrepancy for a runner exception.
export function shrink(input, signature, run, budget = 24) {
    const match = rows => rows.find(f => f.signature === signature);
    let failure = match(run([input]));
    if (!failure) return { isolated: false, input, steps: 0 };
    for (let steps = 0; steps < budget; steps++) {
        const candidates = reductions(input);
        const next = candidates.length && match(run(candidates));
        if (!next) return { isolated: true, input, steps, failure, exhausted: false };
        const single = match(run([candidates[next.index]]));
        if (!single) return { isolated: true, input, steps, failure, batchDependent: true };
        input = candidates[next.index];
        failure = single;
    }
    return { isolated: true, input, steps: budget, failure, exhausted: true };
}
