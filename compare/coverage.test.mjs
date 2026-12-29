import assert from 'node:assert/strict';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { headings, matrix, renderCoverage, buildCoverage } from './coverage.mjs';
import { evaluateGates } from './gates.mjs';
import { evaluate } from './judge.mjs';
import { groups, loadVectors } from './profiles.mjs';

const metadata = { profile: 'all', repositories: { specification: { commit: 'a'.repeat(40) } } };
const sources = { tag: '## 1. Introduction\n## 3. Tag\n### 3.4 Uncertainty\n## 6a. Scope', text: '## 2. Text' };
const rule = { suite: 'values', ids: ['same'], checks: ['decode'] };
const mapping = {
    tag: { 1: 'Background', 3: [rule], '3.4': [{ ...rule, checks: ['parse *'] }] },
    text: { 2: [{ ...rule, suite: 'documents' }] },
};
const vectors = { values: [{ id: 'same' }], 'default-encoding': [{ id: 'same' }] };
const readers = ['csharp', 'typescript', 'python', 'rust', 'go'];
const passes = readers.map(impl => ({ impl, suite: 'values', caseId: 'same', check: 'decode', outcome: 'pass' }));
const run = verdicts => matrix({ verdicts, vectors, metadata, sources, mapping });

test('headings track source lines, skip fenced examples and reject ambiguous references', () => {
    const index = headings('## 1. Intro\r\n~~~\r\n## 8. Example\r\n~~~\r\n### 6a. Scope');
    assert.deepEqual([...index.keys()], ['1', '6a']);
    assert.equal(index.get('6a').line, 5);
    assert.throws(() => headings('## 3. Tag\n### 3. Copy'), /Duplicate/);
    const changed = tag => matrix({ verdicts: [], sources, vectors, metadata, mapping: { ...mapping, tag } });
    assert.throws(() => changed({ 7: [] }), /Missing specification section/);
    assert.throws(() => changed({ 3: [{ ...rule, ids: ['gone'] }] }), /unknown vector/);
    assert.throws(() => changed({ 3: [{ ...rule, suite: 'gone' }] }), /unknown suite/);
});

test('match actual per-reader evidence by suite, case and operation', () => {
    const data = run([...passes, ...passes.map(v => ({ ...v, check: 'parse "+5 A"', outcome: 'info' })),
                      { ...passes[0], suite: 'default-encoding', outcome: 'fail' },
                      { ...passes[0], impl: 'csharp↔typescript↔python↔rust↔go', outcome: 'fail' }]);
    assert.deepEqual(data.rows.map(row => row.status), ['context', 'pass', 'survey', 'unmapped', 'outside']);
    assert.equal(data.totals.active, 2);
    assert.equal(data.rows[1].evidence.length, 5);
    assert.deepEqual(data.unlinkedVectors, ['default-encoding:same']);
    const { summary, markdown } = renderCoverage(data);
    assert.ok(summary.includes(metadata.repositories.specification.commit + '/MetrologicalCBOR/README.md#L2'));
    assert.match(markdown, /values:same/);
    assert.equal(run(passes.slice(0, 4)).rows[1].status, 'gap');
    assert.equal(run([...passes, { ...passes[4], outcome: 'fail' }]).rows[1].status, 'fail');
    assert.equal(run(passes).rows[2].status, 'gap');
});

test('real judgement keeps colliding IDs separate and maps the canonical unity check', () => {
    const root = fileURLToPath(new URL('../', import.meta.url));
    const { vectors } = loadVectors(root, ['mcbor', 'json']);
    const input = { profiles: ['mcbor'], vectors: Object.fromEntries(groups.mcbor.map(s => [s, []])) };
    for (const suite of ['values', 'default-encoding'])
        input.vectors[suite] = vectors[suite].filter(c => c.id === 'uncertainty-full-map');
    input.vectors['coverage-factors'] = vectors['coverage-factors'].filter(c => c.id === 'factor-one-scale2');
    const empty = { results: {} };
    const { verdicts } = evaluate({ ...input, csharp: empty, python: empty, rust: empty, go: empty, ts: empty, tsCross: empty, csharpCross: empty });
    const ids = verdicts.filter(v => v.caseId === 'uncertainty-full-map');
    assert.deepEqual(new Set(ids.map(v => v.suite)), new Set(['values', 'default-encoding']));
    const data = buildCoverage(root, vectors, { verdicts, metadata });
    const row = data.rows.find(r => r.document === 'text' && r.number === '2.5');
    assert.equal(row.cells.python.status, 'fail');
    assert.equal(row.cells.rust.status, 'fail');
    assert.equal(row.cells.go.status, 'fail');
    assert.ok(row.evidence.some(v => v.caseId === 'factor-one-scale2' && v.check === 'parse'));
    assert.ok(!row.evidence.some(v => v.suite === 'default-encoding'));
});

test('gate rejects lost evidence, unknown sections and new or changed observations', () => {
    const d = { key: 'values:a', check: 'decode', csharp: 'ok', python: 'rejected' };
    const accepted = [{ observation: d, reason: 'different defaults', reference: '§3' }];
    const full = { profile: 'all', rows: [] };
    assert.equal(evaluateGates([d], full, []).errors.length, 1);
    assert.deepEqual(evaluateGates([d], full, accepted).errors, []);
    assert.equal(evaluateGates([{ ...d, python: 'missing' }], full, accepted).errors.length, 1);
    assert.equal(evaluateGates([], full, accepted).warnings.length, 1);
    assert.throws(() => evaluateGates([], full, [...accepted, ...accepted]));
    assert.equal(evaluateGates([], run([]), []).errors.length, 4);
    const partial = { profile: 'json', rows: [{ status: 'outside' }] };
    assert.deepEqual(evaluateGates([], partial, accepted), { errors: [], warnings: [] });
});

test('certificate evidence requires all crypto libraries and a separate DER verdict for every message', () => {
    const suite = 'cose-x509-messages';
    const rows = verdicts => matrix({ verdicts, vectors: { [suite]: [{ id: 'm' }] }, metadata, sources, mapping }).rows.at(-1);
    const v = ['csharp', 'typescript', 'python', 'rust', 'go', 'arbiter'].map(impl => ({ impl, suite, caseId: 'm', outcome: 'pass', check: 'ok' }));
    assert.equal(rows(v).status, 'pass');
    assert.equal(rows(v.slice(0, 5)).status, 'gap');
    assert.equal(rows([...v, { ...v[1], outcome: 'fail' }]).status, 'fail');
    assert.equal(rows(v.map(x => ({ ...x, outcome: 'info' }))).status, 'survey');
});
