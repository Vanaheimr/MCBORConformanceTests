// JUnit XML exporter for CI test reporting.
// Normative checks are emitted per suite; survey observations are isolated in
// a dedicated non-failing testsuite with <skipped type="survey"/> entries so CI
// systems never mistake informational surveys for regressions.

function stripInvalidXmlChars(value) {
    // XML 1.0 forbids control characters below 0x20 except TAB (0x09), LF (0x0A), CR (0x0D).
    return String(value ?? '').replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\uFFFE\uFFFF]/gu, '');
}

export function escapeXml(value) {
    return stripInvalidXmlChars(value)
        .replaceAll('&', '&amp;')
        .replaceAll('<', '&lt;')
        .replaceAll('>', '&gt;')
        .replaceAll('"', '&quot;')
        .replaceAll("'", '&apos;');
}

export function renderJunitXml(report) {
    const verdicts = report?.verdicts ?? [];
    const metadata = report?.metadata ?? {};
    const profile = metadata.profile ?? 'all';
    const timestamp = metadata.timestamp ?? '';

    const normativeBySuite = new Map();
    const surveys = [];

    for (const v of verdicts) {
        if (v.klass === 'survey' || v.outcome === 'info') {
            surveys.push(v);
            continue;
        }
        const suite = v.suite ?? 'conformance';
        if (!normativeBySuite.has(suite)) normativeBySuite.set(suite, []);
        normativeBySuite.get(suite).push(v);
    }

    let totalTests = 0;
    let totalFailures = 0;
    let totalSkipped = 0;
    const suiteBlocks = [];

    for (const [suite, items] of [...normativeBySuite.entries()].sort(([a], [b]) => a.localeCompare(b))) {
        const failures = items.filter(v => v.outcome === 'fail').length;
        totalTests += items.length;
        totalFailures += failures;
        const lines = [];
        lines.push(
            `  <testsuite name="${escapeXml(suite)}" tests="${items.length}" failures="${failures}" errors="0" skipped="0"${timestamp ? ` timestamp="${escapeXml(timestamp)}"` : ''}>`
        );
        for (const v of items) {
            const classname = `${v.impl}.${suite}`;
            const name = `${v.caseId} — ${v.check}`;
            if (v.outcome === 'fail') {
                lines.push(`    <testcase classname="${escapeXml(classname)}" name="${escapeXml(name)}">`);
                lines.push(`      <failure type="ConformanceFailure" message="${escapeXml(v.detail || v.check)}">${escapeXml(v.detail || v.check)}</failure>`);
                lines.push('    </testcase>');
            } else {
                lines.push(`    <testcase classname="${escapeXml(classname)}" name="${escapeXml(name)}" />`);
            }
        }
        lines.push('  </testsuite>');
        suiteBlocks.push(lines.join('\n'));
    }

    if (surveys.length > 0) {
        totalTests += surveys.length;
        totalSkipped += surveys.length;
        const lines = [];
        lines.push(
            `  <testsuite name="surveys" tests="${surveys.length}" failures="0" errors="0" skipped="${surveys.length}"${timestamp ? ` timestamp="${escapeXml(timestamp)}"` : ''}>`
        );
        for (const v of surveys) {
            const suite = v.suite ?? 'survey';
            const classname = `survey.${v.impl}.${suite}`;
            const name = `${v.caseId} — ${v.check}`;
            lines.push(`    <testcase classname="${escapeXml(classname)}" name="${escapeXml(name)}">`);
            lines.push(`      <skipped type="survey" message="${escapeXml(v.detail || 'informational survey observation')}" />`);
            lines.push('    </testcase>');
        }
        lines.push('  </testsuite>');
        suiteBlocks.push(lines.join('\n'));
    }

    const header = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        `<testsuites name="Metrological CBOR Conformance (${escapeXml(profile)})" tests="${totalTests}" failures="${totalFailures}" errors="0" skipped="${totalSkipped}">`,
    ];
    return [...header, ...suiteBlocks, '</testsuites>', ''].join('\n');
}
