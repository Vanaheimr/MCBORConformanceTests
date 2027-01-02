import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { groups, loadVectors } from './profiles.mjs';
import { buildCoverage, renderCoverage } from './coverage.mjs';
import { evaluateGates } from './gates.mjs';
import { requirementCoverage } from './requirement-coverage.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const readers = ['csharp', 'typescript', 'python', 'rust', 'go'];
const probe = { suite: 'values', caseId: 'item', check: 'decode', klass: 'normative' };
const rule = { document: 'tag', number: '3', profile: 'mcbor', id: 'value.forms', title: 'Test',
    level: 'MUST', anchor: 'MUST accept', positive: [probe], negative: [{ ...probe, caseId: 'invalid' }] };
const verdicts = readers.flatMap(impl => [probe, ...rule.negative].map(p => ({ ...p, impl, outcome: 'pass' })));
const sources = { tag: '## 3. Tag\nReaders MUST accept this.' };
const input = { sources, sections: [{ document: 'tag', number: '3', line: 1, url: 'https://example.org/#L1' }],
    catalogue: [rule], readers, profile: 'all', vectors: { values: [{ id: 'item' }, { id: 'invalid' }] }, verdicts };
const run = changes => requirementCoverage({ ...input, ...changes });
const gate = requirements => evaluateGates([], { profile: 'all', rows: [], requirements }, []);

test('all mapped vectors exist, anchors resolve and profiles partition the catalogue', () => {
    const build = profile => {
        const { vectors } = loadVectors(root, profile === 'all' ? Object.keys(groups) : [profile]);
        return buildCoverage(root, vectors, { verdicts: [],
            metadata: { profile, repositories: { specification: { commit: 'a'.repeat(40) } } } });
    };
    const full = build('all');
    const req = full.requirements;
    assert.deepEqual(req.errors.filter(e => !e.includes('missing, duplicate or reclassified')), []);
    assert.deepEqual(new Set(req.rows.map(r => r.level)),
        new Set(['MUST', 'MUST NOT', 'SHOULD', 'MAY', 'Rule', 'Topic', 'Policy']));
    assert.match(req.rows.find(r => r.id === 'text.sign').url, /metrological-text.md#L\d+/);
    assert.deepEqual(Object.keys(groups).flatMap(p => build(p).requirements.rows.map(r => r.id)).sort(),
        req.rows.map(r => r.id).sort());
    assert.match(renderCoverage(full).markdown, /values-invalid:arity-one/);
});

test('missing, duplicated, misattributed and downgraded negative evidence fails the gate', () => {
    const baseline = run();
    assert.equal(baseline.totals.pass, 1);
    assert.equal(baseline.negative.pass, 1);
    assert.deepEqual(gate(baseline).errors, []);
    const last = verdicts.at(-1);
    for (const extra of [[], [last, last], [{ ...last, suite: 'documents' }], [{ ...last, check: 'format' }],
        [{ ...last, klass: 'survey', outcome: 'info' }], [{ ...last, impl: readers.join('↔') }]]) {
        const data = run({ verdicts: [...verdicts.slice(0, -1), ...extra] });
        assert.equal(data.positive.pass, 1);
        assert.equal(data.negative.gap, 1);
        assert.equal(data.rows[0].cells.go.negative, 'gap');
        assert.equal(data.rows[0].cells.rust.negative, 'pass');
        assert.match(gate(data).errors[0], /invalid.*go/);
    }
    const failed = run({ verdicts: [...verdicts.slice(0, -1), { ...last, outcome: 'fail' }] });
    assert.equal(failed.totals.fail, 1);
    assert.equal(failed.negative.fail, 1);
    assert.match(gate(failed).errors[0], /Failed requirement/);
});

test('known gaps, inapplicable refusals and survey decisions remain distinct', () => {
    const gap = run({ catalogue: [{ ...rule, negative: 'No probe yet' }] });
    assert.equal(gap.negative.gap, 1);
    assert.deepEqual(gate(gap).errors, []);
    const survey = run({ catalogue: [{ ...rule, positive: [{ ...probe, klass: 'survey' }], negative: null }],
        verdicts: verdicts.map(v => ({ ...v, klass: 'survey', outcome: 'info' })) });
    assert.equal(survey.negative.na, 1);
    assert.equal(survey.totals.survey, 1);
    assert.equal(survey.totals.pass, 0);
    assert.equal(run({ profile: 'json' }).totals.total, 0);
    assert.throws(() => run({ catalogue: [rule, rule] }), /Invalid requirement/);
    assert.throws(() => run({ catalogue: [{ ...rule, positive: [] }] }), /empty/);
});

test('new keywords under known headings and moved or ambiguous anchors require review', () => {
    const change = tag => run({ sources: { tag } });
    assert.equal(change('## 3. Tag\n\nReaders MUST accept this.').rows[0].url, 'https://example.org/#L3');
    assert.match(change(sources.tag + ' They MUST NOT guess.').errors[0], /Unreviewed keyword/);
    assert.match(change(sources.tag.replace('MUST', 'MAY')).errors[0], /source anchor/);
    assert.match(change(sources.tag + '\nMUST accept').errors[0], /ambiguous/);
    assert.deepEqual(change(sources.tag + '\n~~~\nMUST NOT\n~~~').errors, []);
});

test('cross-implementation evidence needs each of the four other producers', () => {
    const catalogue = [{ ...rule, positive: [{ ...probe, check: 'cross {pair}' }], negative: null }];
    const rows = readers.flatMap(impl => readers.filter(other => other !== impl)
        .map(other => ({ ...probe, impl, check: 'cross ' + other + '→' + impl, outcome: 'pass' })));
    assert.equal(run({ catalogue, verdicts: rows }).totals.pass, 1);
    assert.equal(run({ catalogue, verdicts: rows.slice(1) }).totals.gap, 1);
});
