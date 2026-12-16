import test from 'node:test';
import assert from 'node:assert/strict';
import { renderHtmlReport } from './html-report.mjs';
import { renderJunitXml, escapeXml } from './junit.mjs';

const sampleContext = {
    profiles: ['mcbor', 'cose'],
    vectors: {
        values: [{ id: 'v1', class: 'normative', description: 'Decimal value <script>alert(1)</script>' }],
        'cbor-robustness': [{ id: 's1', class: 'survey', description: 'Informational survey case' }],
    },
    csharp: { implementation: 'Styx', version: '1.0', runtime: '11.0' },
    ts: { implementation: 'MetrologicalCBOR.TS', version: '1.0', runtime: '26.0' },
    rust: { implementation: 'MetrologicalCBOR.RS', version: '0.1.0', runtime: '1.98.1' },
};

const sampleReport = {
    metadata: {
        profile: 'all',
        timestamp: '2026-12-16T12:00:00Z',
        repositories: { specification: { commit: 'abc1234' } },
    },
    verdicts: [
        { suite: 'values', caseId: 'v1', impl: 'csharp', check: 'decode', klass: 'normative', outcome: 'pass', pass: true, detail: 'ok' },
        { suite: 'values', caseId: 'v1', impl: 'rust', check: 'reencode', klass: 'normative', outcome: 'fail', pass: false, detail: 'expected A & B < C' },
        { suite: 'cbor-robustness', caseId: 's1', impl: 'typescript', check: 'reads', klass: 'survey', outcome: 'info', pass: false, detail: 'refused\u0007control' },
    ],
    divergences: [],
    arbiterDisagreements: [],
};

const sampleCoverage = {
    totals: { covered: 1, normative: 1 },
    rows: [
        { document: 'tag', number: '4', title: 'Structure', status: 'pass', pass: 1, fail: 0, info: 0 },
    ],
};

test('renderJunitXml isolates surveys from normative failures and escapes XML', () => {
    const xml = renderJunitXml(sampleReport);
    assert.match(xml, /^<\?xml version="1\.0" encoding="UTF-8"\?>/);
    assert.match(xml, /tests="3" failures="1" errors="0" skipped="1"/);
    assert.match(xml, /<testsuite name="values" tests="2" failures="1" errors="0" skipped="0"/);
    assert.match(xml, /expected A &amp; B &lt; C/);
    assert.match(xml, /<testsuite name="surveys" tests="1" failures="0" errors="0" skipped="1"/);
    assert.match(xml, /<skipped type="survey" message="refusedcontrol" \/>/);
    assert.equal(escapeXml('a&b<c>"\''), 'a&amp;b&lt;c&gt;&quot;&apos;');
});

test('renderHtmlReport produces self-contained HTML with safe JSON embedding', () => {
    const html = renderHtmlReport(sampleContext, sampleReport, sampleCoverage);
    assert.match(html, /^<!DOCTYPE html>/);
    assert.ok(!html.includes('https://cdn.'), 'must not depend on external CDNs');
    assert.ok(!html.includes('<script>alert(1)</script>'), 'must escape embedded script tags');
    assert.match(html, /1 NORMATIVE FAILURE/);
    assert.match(html, /id="f-suite"/);
    assert.match(html, /id="f-impl"/);
    assert.match(html, /id="f-outcome"/);
    assert.match(html, /id="f-search"/);
});
