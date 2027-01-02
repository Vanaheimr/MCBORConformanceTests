// Shared by the static publisher and the browser. The vectors determine the
// denominator, independently of how many verdicts the readers returned.
export const readers = { csharp: 'C#', typescript: 'TypeScript', python: 'Python', rust: 'Rust', go: 'Go' };
export const areas = {
    signing: 'Signing', encryption: 'Encryption', macs: 'MACs',
    countersignatures: 'Countersignatures', x509: 'X.509',
};
export const labels = { ...areas, coverage: 'Coverage', validator: 'Validator', wycheproof: 'Wycheproof' };
export const platforms = {
    'debian-13-container': 'Debian 13', 'windows-latest': 'Windows', 'ubuntu-node26-python312': 'Ubuntu',
};
const names = Object.keys(readers);
export const directions = names.flatMap(a => names.filter(b => b !== a).map(b => a + '→' + b));
const suites = ['cose-sign', 'cose-mac0', 'cose-encrypt', 'cose-ecdh', 'cose-x509'];

function probes(suite, c) {
    if (suite === 'cose-sign') return ['cross-verify', ...(c.pairBudgets ?? []).map(p => 'pairs:' + p.id)];
    if (suite === 'cose-mac0') return ['cross-verify'];
    if (suite === 'cose-x509') return ['cross-validate'];
    if (suite === 'cose-encrypt') return [c.expected === 'reject' ? 'cross-open (must refuse)' : 'cross-open'];
    // ECDH refusals produce no message. A certificate-bearing recipient also
    // exercises the separate openWithoutCertificate control.
    if (c.expected === 'reject') return [];
    return c.recipients?.[0]?.certificate === undefined
        ? ['cross-open'] : ['cross-open', 'cross-open without the certificate'];
}

function area(suite, c) {
    if (suite === 'cose-x509') return 'x509';
    if (c.shape === 'countersign') return 'countersignatures';
    if (c.shape === 'mac' || c.shape === 'mac0') return 'macs';
    return suite === 'cose-sign' ? 'signing' : 'encryption';
}

export function exchanges(vectors, verdicts) {
    const seen = new Map();
    for (const v of verdicts) {
        if (v.klass !== 'normative' || !suites.includes(v.suite)) continue;
        const key = [v.suite, v.caseId, v.impl, v.check].join('/');
        seen.set(key, seen.has(key) ? 'duplicate' : v.outcome);
    }
    const result = {};
    for (const id of Object.keys(areas)) {
        const cases = [];
        for (const suite of suites) {
            for (const c of vectors[suite] ?? []) {
                if (c.class !== 'normative' || area(suite, c) !== id) continue;
                for (const probe of probes(suite, c)) {
                    const outcomes = directions.map(pair => {
                        const check = probe.replace(/^\S+/, op => op + ' ' + pair);
                        const outcome = seen.get([suite, c.id, pair.split('→')[1], check].join('/'));
                        return outcome === 'pass' ? 'P' : outcome === 'fail' ? 'F' : '?';
                    }).join('');
                    cases.push({ suite, id: c.id, probe, outcomes });
                }
            }
        }
        // A missing suite makes the affected areas incomplete even when the
        // remaining suites contain valid checks for that area.
        const required = { signing: [0], countersignatures: [0], macs: [1, 2, 3], encryption: [2, 3], x509: [4] };
        const complete = required[id].every(i => vectors[suites[i]]?.length);
        const states = directions.map((_, i) => cases.some(c => c.outcomes[i] === 'F') ? 'fail'
            : complete && cases.length && cases.every(c => c.outcomes[i] === 'P') ? 'pass' : 'missing');
        result[id] = { cases, states, pass: states.filter(s => s === 'pass').length, total: directions.length,
            fail: states.filter(s => s === 'fail').length,
            missing: !complete || !cases.length || cases.some(c => c.outcomes.includes('?')) };
    }
    return result;
}

const count = (rows, field, value) => rows.filter(r => r[field] === value).length;

export function evidence(coverage, validator, wycheproof) {
    const sections = (coverage?.rows ?? []).filter(r => !['context', 'outside'].includes(r.status))
        .map(({ document, number, title, status, url }) => ({ id: document + ' §' + number, title, status, url }));
    const checks = (validator?.checks ?? []).filter(c => c.klass === 'normative')
        .map(({ suite, caseId, outcome }) => ({ suite, id: caseId, status: outcome }));
    const files = Object.entries(wycheproof?.selection ?? {}).map(([id, s]) => ({ id, cases: s.cases }));
    const expected = files.reduce((total, f) => total + f.cases, 0);
    const rows = names.map(name => ({ name, ...wycheproof?.totals?.[name] }));
    const sum = key => rows.reduce((n, r) => n + (r[key] ?? 0), 0);
    return {
        coverage: {
            sections, pass: count(sections, 'status', 'pass'), fail: count(sections, 'status', 'fail'),
            total: coverage?.totals.active ?? 0,
            missing: !sections.length || coverage.totals.active !== sections.length ||
                sections.some(r => !['pass', 'fail'].includes(r.status)),
        },
        validator: {
            checks, pass: count(checks, 'status', 'pass'), fail: count(checks, 'status', 'fail'),
            total: validator ? validator.totals.pass + validator.totals.fail : 0,
            survey: validator?.totals.info,
            missing: !checks.length || ['pass', 'fail'].some(s => count(checks, 'status', s) !== validator.totals[s]),
        },
        wycheproof: {
            rows, files, failures: (wycheproof?.failures ?? []).map(({ id, reader }) => ({ id, reader })),
            pass: sum('pass'), total: expected * names.length, fail: sum('fail'), known: sum('known'),
            missing: !expected || rows.some(r => r.pass + r.fail + r.known !== expected),
        },
    };
}

// A pinned badge is the intersection of platforms. Never add duplicate checks
// from different OSes or let one green platform hide another's failure.
export function badge(id, samples, revision) {
    const values = samples.map(s => s?.metrics?.[id]);
    const first = values.find(Boolean);
    const total = first?.total ?? 0;
    const pass = first?.states
        ? directions.filter((_, i) => values.every(v => v?.states[i] === 'pass')).length
        : Math.min(...values.map(v => v?.pass ?? 0));
    const failed = values.some(v => v?.fail);
    const missing = !total || values.some(v => !v || v.missing || v.total !== total);
    const state = missing ? 'incomplete' : pass !== total && !failed ? 'partial' : '';
    const message = [total ? pass + '/' + total : '', state, revision?.slice(0, 7)].filter(Boolean).join(' · ');
    return { schemaVersion: 1, label: labels[id], message,
        color: failed ? 'red' : missing ? 'lightgrey' : state ? 'orange' : 'brightgreen' };
}

export function changes(before = {}, after = {}) {
    return [...new Set([...Object.keys(before), ...Object.keys(after)])].sort()
        .filter(k => before[k] !== after[k]).map(k => [k, before[k], after[k]]);
}

export function compare(a, b) {
    const comparable = a.platform === b.platform && a.workload && a.workload === b.workload;
    const performance = [];
    if (comparable) for (const row of b.samples) {
        const old = a.samples.find(s => s.name === row.name);
        if (old) performance.push({ name: row.name, ms: row.medianMs - old.medianMs,
            mib: (row.medianPeakBytes - old.medianPeakBytes) / 1048576 });
    }
    const cases = changes(a.cases, b.cases);
    for (const row of cases) {
        const [type, reader, id] = row[0].split(' / ');
        if (type !== 'Wycheproof' || row[2] !== undefined || !b.selected) continue;
        const dot = id.lastIndexOf('.');
        if (b.selected[id.slice(0, dot)]?.includes(Number(id.slice(dot + 1))) &&
            !b.known.includes(reader + '/' + id)) row[2] = 'pass';
    }
    return {
        failing: cases.filter(([, , now]) => now === 'fail'),
        recovered: cases.filter(([, old, now]) => old === 'fail' && now === 'pass'),
        lost: cases.filter(([, , now]) => now === undefined),
        revisions: changes(a.revisions, b.revisions), vectors: changes(a.vectors, b.vectors),
        coverage: changes(a.coverage, b.coverage), features: changes(a.features, b.features), performance,
    };
}
