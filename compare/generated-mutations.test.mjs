import test from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { applyMutant, discoverMutants, runGeneratedMutations } from './generated-mutations.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));

test('discoverMutants skips comments, string literals, and arrow functions', () => {
    const sample = [
        '// a === b && c < d',
        'const msg = "x !== y || z >= 1";',
        'const fn = (a, b) => a === b && a < 10;',
    ].join('\n');
    const mutants = discoverMutants(sample, 'sample.mjs');
    assert.equal(mutants.length, 3);
    assert.deepEqual(mutants.map(m => m.operator), ['eq-to-neq', 'and-to-or', 'lt-to-lte']);
    assert.equal(applyMutant(sample, mutants[0]).includes('a !== b && a < 10'), true);
});

test('runGeneratedMutations kills mutants in outcomes.mjs', () => {
    const result = runGeneratedMutations(root, {
        targets: [{ file: 'outcomes.mjs', test: 'validation' }],
        limit: 6,
    });
    assert.equal(result.rows.length, 6);
    assert.ok(result.totals.killed >= 5, `expected at least 5/6 kills, got ${result.totals.killed}`);
    assert.equal(result.totals.errors, 0);
});
