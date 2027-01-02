import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { decode, diagnostic, hexToBytes } from '@vanaheimr/metrological-cbor';
import { structure } from './structure.mjs';
import { readers } from './model.mjs';

// Display only. The decoder has no influence on the judge or its expectations.
export function examples(suite, vector, observations) {
    const choices = [];
    // An untagged COSE array only has a known layout within its suite.
    const parser = suite === 'cose-limits' ? vector.parser : suite.startsWith('cose-') ? vector.shape : undefined;
    function add(label, hex) {
        if (typeof hex !== 'string' || !/^(?:[\da-f]{2})+$/i.test(hex)) return;
        hex = hex.toUpperCase();
        const previous = choices.find(item => item.hex === hex);
        if (previous) {
            previous.labels.push(label);
            return;
        }
        const bytes = hexToBytes(hex);
        let notation = null;
        try { notation = diagnostic(decode(bytes)); } catch { /* malformed input */ }
        choices.push({ labels: [label], hex, base64: Buffer.from(bytes).toString('base64'), notation,
            ...structure(bytes, parser) });
    }
    add('Input', vector.hex ?? vector.message);
    add(suite === 'json-to-cbor' ? 'Expected' : 'Input', vector.cborHex);
    if (suite === 'values' || suite === 'coverage-factors') {
        add('Expected · reencode', vector.canonicalHex ?? vector.hex);
        add('Expected · parse', vector.textHex ?? vector.canonicalHex ?? vector.hex);
    }
    if (suite === 'documents')
        add('Expected · roundtrip', vector.roundtripHex ?? (vector.roundtrip === true ? vector.cborHex : undefined));
    add('Expected message', vector.expectedMessage);
    if (['default-encoding', 'default-readings', 'json-escapes', 'json-tags', 'json-limits'].includes(suite))
        add('Expected', vector.expected);
    for (const [id, name] of Object.entries(readers)) {
        const obs = observations[id];
        for (const field of ['message', 'toCbor', 'defaultEncoding', 'defaultReadings', 'reencode', 'roundtrip', 'parse'])
            add(name + ' · ' + field, obs?.[field]?.hex);
    }
    return choices;
}

export function publishVectors(output, context, verdicts) {
    const groups = new Map();
    for (const row of verdicts) {
        const key = row.suite + ':' + row.caseId;
        if (!groups.has(key)) groups.set(key, []);
        groups.get(key).push(row);
    }
    const index = [];
    mkdirSync(join(output, 'cases'), { recursive: true });
    for (const [suite, cases] of Object.entries(context.vectors)) {
        for (const vector of cases) {
            const key = suite + ':' + vector.id;
            const checks = groups.get(key) ?? [];
            const observations = Object.fromEntries(Object.keys(readers).map(id =>
                [id, context[id === 'typescript' ? 'ts' : id]?.results[key] ?? null]));
            const required = checks.filter(c => c.klass === 'normative');
            const missing = !checks.length || Object.values(observations).includes(null);
            const status = required.some(c => !c.pass) ? 'fail' : missing ? 'missing' : required.length ? 'pass' : 'survey';
            const item = { suite, id: vector.id, description: vector.description, status,
                classes: [...new Set(checks.map(c => c.klass))], number: index.length };
            index.push(item);
            writeFileSync(join(output, 'cases', item.number + '.json'), JSON.stringify({
                suite, vector, observations, checks, examples: examples(suite, vector, observations),
            }));
        }
    }
    writeFileSync(join(output, 'vectors.json'), JSON.stringify(index));
}
