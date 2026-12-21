import { test } from 'node:test';
import assert from 'node:assert/strict';
import { memoryStatistics } from './performance.mjs';
import { snapshot, trends } from './trends.mjs';
import { readFileSync } from 'node:fs';

test('peak working set samples must be positive bytes', () => {
    for (const invalid of [[], [0], [1.5], [NaN]]) assert.throws(() => memoryStatistics(invalid));
    assert.deepEqual(memoryStatistics([5, 1, 2]), { peakSamplesBytes: [5, 1, 2], medianPeakBytes: 2, maxPeakBytes: 5 });
});

test('history handles first runs, missing data, changed workload and regressions', () => {
    const run = (id, failed, ms, cases = 5) => snapshot(id, {
        metadata: {}, verdicts: [{ outcome: failed ? 'fail' : 'pass' }, { outcome: 'info' }], divergences: [],
    }, { totals: { pass: 28 } }, { checks: 19, failures: [] },
    { cases, rows: [{ name: 'python', medianMs: ms, medianPeakBytes: 1048576 }] }, failed ? 'failure' : 'success');
    const start = trends([], run('1', false, 8));
    assert.match(start.markdown, /First available/);
    const next = trends(start.history, run('2', true, 12));
    assert.match(next.markdown, /failed \| 1 \| \+1/);
    assert.match(next.markdown, /python \| 12 \| \+4/);
    assert.match(trends(next.history, run('3', false, 14, 6)).markdown, /python \| 14 \| —/);
    assert.equal(trends(next.history, run('2', true, 12)).history.length, 2);
    const interrupted = snapshot('4', null, null, null, null, 'failure');
    assert.equal(interrupted.failed, null);
    assert.equal(trends(Array(35).fill(start.history[0]), interrupted).history.length, 30);
});

test('the suite, its tools and CI agree on the minimum Node.js version', () => {
    const read = path => JSON.parse(readFileSync(new URL('../' + path, import.meta.url), 'utf8'));
    const minimum = read('package.json').engines.node;
    assert.match(minimum, /^>=\d+\.\d+\.\d+$/);
    for (const dir of ['', 'runners/typescript/', 'tools/EcdhCases/', 'tools/X509Cases/']) {
        assert.equal(read(dir + 'package.json').engines.node, minimum, dir + 'package.json');
        assert.equal(read(dir + 'package-lock.json').packages[''].engines.node, minimum, dir + 'package-lock.json');
    }
    const ci = readFileSync(new URL('../.github/workflows/ci.yml', import.meta.url), 'utf8');
    assert.ok(ci.includes("node: '" + minimum.slice(2) + "'"));
});

test('submodule proposals and pushes run the pinned matrix, nightly tracks upstream', () => {
    const config = file => readFileSync(new URL('../.github/' + file + '.yml', import.meta.url), 'utf8');
    assert.match(config('dependabot'), /package-ecosystem: gitsubmodule\s+directory: \/\s+schedule:\s+interval: daily/);
    const ci = config('workflows/ci');
    assert.match(ci, /pull_request:\s+branches: \[master\]/);
    assert.match(ci, /submodules: recursive/);
    assert.doesNotMatch(ci, /git checkout FETCH_HEAD/);
    assert.match(ci, /node: '26'\s+python: '3.12'/);
    const nightly = config('workflows/nightly');
    assert.match(nightly, /git checkout FETCH_HEAD/);
    assert.match(nightly, /npm run benchmark[\s\S]+cache\/restore[\s\S]+compare\/trends.mjs[\s\S]+cache\/save/);
});
