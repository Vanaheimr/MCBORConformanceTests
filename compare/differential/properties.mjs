import { rejected } from '../outcomes.mjs';
import { oracle, reductions } from './readings.mjs';

export const readers = ['csharp', 'typescript', 'python', 'rust', 'go'];

export function vectorsFor(inputs) {
    const suites = { values: [], documents: [], 'json-to-cbor': [], 'values-invalid': [], 'json-escapes': [], 'cbor-robustness': [] };
    inputs.forEach((input, i) => {
        const id = 'r' + i;
        const { hex, text, inputText, textHex } = oracle(input);
        suites.values.push({ id, hex, text, parseTexts: [{ text: inputText, expect: 'accept', hex: textHex }] });
        suites.documents.push({ id, cborHex: '81' + hex, json: JSON.stringify([text]),
                                roundtrip: hex === textHex, roundtripHex: '81' + textHex });
        suites['json-to-cbor'].push({ id, json: JSON.stringify([inputText]), cborHex: '81' + textHex });
        // Derive shape from the reading itself so replay and shrinking need no RNG.
        const depth = 1 + input.scale % 4;
        const wrap = h => 'A16176'.repeat(depth) + '83F5F6' + h;
        const nest = value => {
            let tree = [true, null, value];
            for (let level = 0; level < depth; level++) tree = { v: tree };
            return JSON.stringify(tree);
        };
        suites.documents.push({ id: id + '-nested', cborHex: wrap(hex), json: nest(text),
                                roundtrip: hex === textHex, roundtripHex: wrap(textHex) });
        suites['json-to-cbor'].push({ id: id + '-nested', json: nest(inputText), cborHex: wrap(textHex) });
        const invalid = { class: 'normative', expect: 'reject' };
        const json = nest(inputText);
        for (const [kind, broken] of [['short', json.slice(0, -1)], ['comma', json.replace(']', ',]')],
                                      ['escape', json.replace('v', '\\q')]])
            suites['json-escapes'].push({ ...invalid, direction: 'read', id: id + '-' + kind, json: broken });
        for (const [kind, broken] of [['short', wrap(hex).slice(0, -2)], ['arity', '82' + wrap(hex)],
                                      ['break', '81FF' + hex]])
            suites['cbor-robustness'].push({ ...invalid, id: id + '-' + kind, hex: broken });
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
            const family = key.replace(/:r\d+/, '');
            const signature = [family, operation, ...offenders].join('/');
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
        check(i, key, 'reencode', 'hex', hex);
        check(i, 'documents:' + id, 'toJson', 'json', suites.documents[i * 2].json);
        check(i, 'documents:' + id, 'roundtrip', 'hex', '81' + textHex);
        check(i, 'json-to-cbor:' + id, 'toCbor', 'hex', '81' + textHex);
        const nested = suites.documents[i * 2 + 1];
        check(i, 'documents:' + nested.id, 'toJson', 'json', nested.json);
        check(i, 'documents:' + nested.id, 'roundtrip', 'hex', nested.roundtripHex);
        check(i, 'json-to-cbor:' + nested.id, 'toCbor', 'hex', nested.roundtripHex);
        for (const [suite, phase] of [['json-escapes', 'toCbor'], ['cbor-robustness', 'decode']])
            for (const row of suites[suite].slice(3 * i, 3 * i + 3))
                check(i, suite + ':' + row.id, phase, 'status', 'rejected during ' + phase, r => rejected(r, phase));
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
