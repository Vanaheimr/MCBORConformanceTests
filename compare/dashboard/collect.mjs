import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { verifyVectorBundle } from '../bundle-vectors.mjs';
import { renderHtmlReport } from '../html-report.mjs';
import { publishVectors } from './vectors.mjs';
import { snapshot } from '../trends.mjs';
import { exchanges, evidence, readers } from './model.mjs';

function featureCells(markdown) {
    const cells = {};
    let section;
    for (const line of markdown.split(/\r?\n/)) {
        if (line.startsWith('## ')) section = line.slice(3);
        if (!line.startsWith('| ') || /^\| (Feature |---)/.test(line)) continue;
        const [name, ...values] = line.split('|').slice(1, -1).map(v => v.trim());
        for (const [i, impl] of Object.values(readers).entries())
            cells[[section, name.replaceAll('\x60', ''), impl].join(' / ')] = values[i];
    }
    return cells;
}

// Keep this part small enough to retain thirty observations per platform.
// Only an observed pass can clear a previous failure.
export function historyEntry(run, platform, report, metrics, matrix, trials, benchmark) {
    const observation = snapshot(run.key, report, null, trials, benchmark, run.status);
    const cases = {};
    function record(key, outcome) {
        if (outcome === 'fail' || (outcome === 'pass' && !cases[key])) cases[key] = outcome;
    }
    for (const v of report?.verdicts ?? [])
        if (v.klass === 'normative') record([v.suite, v.caseId, v.impl].join(' / '), v.outcome);
    for (const v of metrics.validator.checks) record(['validator', v.suite, v.id].join(' / '), v.status);
    for (const v of metrics.wycheproof.failures) record(['Wycheproof', v.reader, v.id].join(' / '), 'fail');
    const revisions = Object.fromEntries(Object.entries(observation.repositories ?? {})
        .map(([k, v]) => [k, v.commit]));
    revisions.conformance ??= run.sha;
    const vectors = Object.fromEntries(Object.entries(report?.metadata.inputs ?? {})
        .filter(([file]) => file.includes('vectors/') && file.endsWith('.json')));
    const rounds = benchmark?.rows[0]?.samplesMs?.length;
    const inputs = Object.entries(benchmark?.metadata.inputs ?? {}).sort();
    const workload = rounds && inputs.length && benchmark.rows.every(r => r.samplesMs.length === rounds &&
        Number.isFinite(r.medianMs) && Number.isFinite(r.medianPeakBytes))
        ? JSON.stringify([benchmark.metadata.profile, benchmark.cases, rounds, inputs]) : null;
    return {
        platform, revisions, vectors, cases, features: featureCells(matrix),
        coverage: Object.fromEntries(metrics.coverage.sections.map(s => [s.id, s.status])),
        samples: observation.samples, workload, rounds, checks: observation.checks,
        passed: observation.passed, failed: observation.failed, divergences: observation.divergences,
        survey: report?.verdicts.filter(v => v.klass === 'survey').length,
        missing: ['verdicts', 'coverage', 'validator', 'wycheproof', 'features', 'benchmark']
            .filter((_, i) => [!report, metrics.coverage.missing, metrics.validator.missing,
                metrics.wycheproof.missing, !matrix, !workload][i]),
    };
}

function bundle(dir, metadata, output) {
    const base = join(dir, 'vectors-bundle');
    if (!existsSync(join(base, 'manifest.json'))) return {};
    const manifest = JSON.parse(readFileSync(join(base, 'manifest.json')));
    for (const { path, suite } of manifest.files) {
        if (!/^[a-z0-9-]+$/.test(suite) || !['annex/', 'vectors/'].some(p => path === p + suite + '.json'))
            throw new Error('Invalid vector path ' + path);
    }
    verifyVectorBundle(base);
    const hashes = new Map(manifest.files.map(f =>
        [f.path.replace(/^annex\//, 'libs/specification/MetrologicalCBOR/test-vectors/'), f.sha256]));
    if (metadata) {
        const inputs = Object.entries(metadata.inputs).filter(([file]) => file.includes('vectors/') && file.endsWith('.json'));
        if (inputs.length !== hashes.size || inputs.some(([file, hash]) => hashes.get(file) !== hash) ||
            manifest.specificationCommit !== metadata.repositories.specification.commit ||
            (manifest.conformanceCommit && manifest.conformanceCommit !== metadata.repositories.conformance.commit))
            throw new Error('Bundle does not match the recorded run');
    }
    if (output) execFileSync('tar', ['-czf', join(output, 'vectors.tar.gz'), '-C', base,
        'manifest.json', 'SHA256SUMS', ...manifest.files.map(f => f.path)]);
    return Object.fromEntries(manifest.files.filter(f => f.suite !== 'cose-x509-corpus')
        .map(f => [f.suite, JSON.parse(readFileSync(join(base, f.path))).cases]));
}

export function collect(dir, run, platform, output) {
    const read = file => existsSync(join(dir, file)) ? readFileSync(join(dir, file), 'utf8') : '';
    const json = name => JSON.parse(read(name + '.json') || 'null');
    const report = json('verdicts');
    const coverage = json('coverage');
    const validator = json('validator/report');
    const wycheproof = json('wycheproof/report');
    const benchmark = json('benchmarks/' + (run.kind === 'ci' ? 'quick' : 'full') + '/results');
    const meta = report?.metadata;
    const revision = meta?.repositories.conformance.commit;
    if (report && (meta.profile !== 'all' || (revision && revision !== run.sha)))
        throw new Error('Report revision or profile mismatch');
    if (meta && !revision) meta.repositories.conformance.commit = run.sha;
    if (output) mkdirSync(output, { recursive: true });
    const vectors = bundle(dir, meta, output);
    const metrics = { ...exchanges(vectors, report?.verdicts ?? []), ...evidence(coverage, validator, wycheproof) };
    const entry = historyEntry(run, platform, report, metrics, read('cose-features.md'),
        json('differential/run/report'), benchmark);
    // Retain selected IDs. Missing Wycheproof failures alone do not prove recovery.
    if (wycheproof && !metrics.wycheproof.missing) {
        const selected = {};
        for (let i = 0; ; i++) {
            const batch = json('wycheproof/input-' + i);
            if (!batch) break;
            for (const { id } of batch.cases) {
                const dot = id.lastIndexOf('.');
                (selected[id.slice(0, dot)] ??= []).push(Number(id.slice(dot + 1)));
            }
        }
        entry.selected = selected;
        entry.known = wycheproof.known.flatMap(k => k.cases.map(id => k.reader + '/' + id));
    }
    if (!Object.keys(vectors).length) entry.missing.push('vectors');
    if (output) {
        // Never publish artifact HTML or a raw results directory. Render with
        // the trusted template and only expose the selected public fields.
        if (report) {
            const context = { vectors, profiles: ['all'] };
            for (const name of [...Object.keys(readers), 'arbiter'])
                context[name === 'typescript' ? 'ts' : name] = json(name);
            publishVectors(output, context, report.verdicts);
            writeFileSync(join(output, 'report.html'), renderHtmlReport(context, report, coverage));
        }
        if (coverage?.requirements) {
            metrics.coverage.requirements = coverage.requirements.totals;
            writeFileSync(join(output, 'requirements.json'), JSON.stringify(coverage.requirements));
        }
        writeFileSync(join(output, 'metrics.json'), JSON.stringify(metrics));
    }
    return { entry, metrics };
}
