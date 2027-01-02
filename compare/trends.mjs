import { existsSync, readFileSync, writeFileSync, mkdirSync, appendFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export function snapshot(run, report, coverage, trials, benchmark, status) {
    const count = outcome => report?.verdicts.filter(v => v.outcome === outcome).length ?? null;
    return {
        run, status, date: new Date().toISOString(), repositories: report?.metadata.repositories,
        passed: count('pass'), failed: count('fail'), divergences: report?.divergences.length ?? null,
        sections: coverage?.totals.pass ?? null, seed: trials?.seed, checks: trials?.checks ?? null,
        trialFailures: trials?.failures.length ?? null,
        cases: benchmark?.cases,
        samples: benchmark?.rows.map(({ name, medianMs, medianPeakBytes }) =>
            ({ name, medianMs, medianPeakBytes })) ?? [],
    };
}

export function trends(previous, current) {
    const history = [...previous.filter(p => p.run !== current.run), current].slice(-30);
    const last = history.at(-2);
    const diff = (value, base) => {
        if (value == null || base == null) return '—';
        const delta = value - base;
        return (delta > 0 ? '+' : '') + delta;
    };
    const lines = ['## Nightly trends', '',
        last ? 'Changes since run ' + last.run + '.' : 'First available observation for this platform.', '',
        '| Metric | Current | Change |', '|---|---:|---:|'];
    for (const field of ['passed', 'failed', 'divergences', 'sections', 'checks', 'trialFailures'])
        lines.push('| ' + field + ' | ' + (current[field] ?? '—') + ' | ' + diff(current[field], last?.[field]) + ' |');
    lines.push('', '| Runner | Median ms | Change | Median peak MiB | Change |', '|---|---:|---:|---:|---:|');
    const mib = s => s && Math.round(s.medianPeakBytes / 1048576);
    for (const s of current.samples) {
        const old = last?.cases === current.cases && last?.samples.find(o => o.name === s.name);
        lines.push('| ' + s.name + ' | ' + Math.round(s.medianMs) + ' | ' +
            diff(Math.round(s.medianMs), old ? Math.round(old.medianMs) : null) +
            ' | ' + mib(s) + ' | ' + diff(mib(s), old ? mib(old) : null) + ' |');
    }
    lines.push('', '### Recent runs', '', '| Run | Suite | Passed | Failed | Divergences | Trial failures |',
               '|---|---|---:|---:|---:|---:|');
    for (const h of history.slice(-10).reverse())
        lines.push('| ' + [h.run, h.status, h.passed, h.failed, h.divergences, h.trialFailures]
            .map(x => x ?? '—').join(' | ') + ' |');
    return { history, markdown: lines.join('\n') + '\n' };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
    const read = file => existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : null;
    const path = 'results/trends/history.json';
    const run = process.env.GITHUB_RUN_ID
        ? process.env.GITHUB_RUN_ID + '.' + process.env.GITHUB_RUN_ATTEMPT : 'local-' + Date.now();
    const current = snapshot(run,
        read('results/verdicts.json'), read('results/coverage.json'), read('results/differential/run/report.json'),
        read('results/benchmarks/full/results.json'), process.env.SUITE_STATUS ?? 'local');
    const { history, markdown } = trends(read(path) ?? [], current);
    mkdirSync('results/trends', { recursive: true });
    writeFileSync(path, JSON.stringify(history, null, 2));
    writeFileSync('results/trends/summary.md', markdown);
    if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, markdown);
}
