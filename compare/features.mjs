const readers = { csharp: 'COSE.NET', typescript: 'COSE.TS', python: 'COSE.PY', rust: 'COSE.RS', go: 'COSE.GO' };
const names = Object.keys(readers);
const distinct = values => [...new Set(values.filter(Boolean))].sort();
const key = (suite, id) => suite + ':' + id;

// Keep the matrix tied to runner observations. Group comparisons have no
// individual owner and are reported separately in the main report.
export function featureMatrix(vectors, verdicts) {
    const cases = Object.entries(vectors).filter(([suite]) => suite.startsWith('cose-'))
        .flatMap(([suite, entries]) => entries.filter(c => c.class === 'normative')
            .map(c => ({ ...c, suite, key: key(suite, c.id) })));
    const evidence = new Map();
    for (const v of verdicts) {
        if (v.klass !== 'normative' || !names.includes(v.impl)) continue;
        const id = key(v.suite, v.caseId) + ':' + v.impl;
        if (!evidence.has(id)) evidence.set(id, []);
        evidence.get(id).push(v);
    }

    const lines = [
        '# COSE feature matrix',
        '',
        'Generated from the full conformance run for the five [pinned libraries](../libs).',
        'Each cell counts passing normative checks attributed to that implementation.',
        'Expected refusals count as passes. **Fail** indicates a wrong result, **Gap** missing evidence,',
        'and **—** no shared test for that API. Surveys and group comparisons are excluded.',
        'Rows overlap. An algorithm appears only when a test vector exercises it.',
        '',
        'Run `npm test` followed by `npm run docs:features` to refresh this page.',
        'See `results/verdicts.json` for the individual checks and `results/manifest.json` for revisions.',
    ];
    function section(title) {
        lines.push('', '## ' + title, '', '| Feature | ' + Object.values(readers).join(' | ') + ' | Vectors |',
                   '| --- | ' + names.map(() => '---:').join(' | ') + ' | --- |');
    }
    function row(label, entries, method) {
        const cells = names.map(impl => {
            let passed = 0;
            let gap = !entries.length;
            for (const entry of entries) {
                const results = evidence.get(entry.key + ':' + impl) ?? [];
                if (method) {
                    const probes = entry.pairBudgets.filter(p => p.method === method);
                    for (const probe of probes) {
                        for (const source of names.filter(n => n !== impl)) {
                            const check = results.find(v => v.check === `pairs:${probe.id} ${source}→${impl}`);
                            if (!check) gap = true;
                            else if (check.outcome !== 'pass') return 'Fail';
                            else passed++;
                        }
                    }
                } else {
                    const checks = results.filter(v => !v.check.startsWith('pairs:'));
                    if (checks.some(v => v.outcome !== 'pass')) return 'Fail';
                    if (!checks.length) gap = true;
                    passed += checks.length;
                }
            }
            return gap ? 'Gap' : passed ? 'Pass · ' + passed : '—';
        });
        const links = distinct(entries.map(c => c.suite)).map(s => `[${s.slice(5)}](../vectors/${s}.json)`);
        lines.push('| ' + [label, ...cells, links.join(', ')].join(' | ') + ' |');
    }

    section('Messages and verification');
    for (const [shape, name] of Object.entries({
        sign1: 'COSE_Sign1', sign: 'COSE_Sign', mac0: 'COSE_Mac0', mac: 'COSE_Mac',
        encrypt0: 'COSE_Encrypt0', encrypt: 'COSE_Encrypt', countersign: 'Countersignatures',
        'sign1-app-algorithm': 'Application-selected algorithm',
    })) row(name, cases.filter(c => c.shape === shape));
    row('Detached content', cases.filter(c => c.detached));
    row('External AAD', cases.filter(c => c.externalAad));
    row('Critical headers', cases.filter(c => c.suite === 'cose-crit'));
    row('X.509 chain validation', cases.filter(c => c.suite === 'cose-x509'));
    row('X.509 message validation', cases.filter(c => c.suite === 'cose-x509-messages'));
    row('X.509 chains of COSE_Sign signers', cases.filter(c => c.suite === 'cose-x509-signers'));

    section('Multi-key verification');
    for (const [method, name] of Object.entries({
        all: 'All signers', threshold: 'Threshold', details: 'Per-signature and per-key results',
    })) row(name, cases.filter(c => c.pairBudgets?.some(p => p.method === method)), method);
    lines.push('', 'All three rows exercise `maxVerificationPairs`. Each verifier receives messages',
               'from the other four libraries. The threshold cases include duplicate keys,',
               'the default budget of 4,096 pairs and an explicit increase.',
               'Detail checks compare both indices, each verdict and the presence of a failure',
               'reason, including reordered, repeated and empty key lists.');

    section('Parser limits');
    for (const limit of distinct(cases.map(c => c.limit)))
        row('`' + limit + '`', cases.filter(c => c.limit === limit));

    for (const [title, algorithms] of [
        ['Signatures', c => c.suite === 'cose-sign' ? [c.algorithm, c.algorithm2] : []],
        ['Authentication and encryption', c => ['cose-mac0', 'cose-encrypt', 'cose-ecdh'].includes(c.suite) ? [c.algorithm] : []],
        ['Recipient algorithms', c => c.recipients?.map(r => r.algorithm) ?? []],
    ]) {
        section(title);
        const accepted = cases.filter(c => c.expected !== 'reject');
        for (const algorithm of distinct(accepted.flatMap(algorithms)))
            row('`' + algorithm + '`', accepted.filter(c => algorithms(c).includes(algorithm)));
    }
    return lines.join('\n') + '\n';
}
