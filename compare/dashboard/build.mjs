import { execFileSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { badge, labels, platforms } from './model.mjs';
import { registries, releaseBadge } from '../releases/registries.mjs';
import { collect } from './collect.mjs';

const repository = 'Vanaheimr/MCBORConformanceTests';
const root = fileURLToPath(new URL('../../', import.meta.url));
const results = join(root, 'results');
const input = join(results, 'pages-input');
const cache = join(results, 'pages-history');
const site = join(results, 'pages');
const read = file => JSON.parse(readFileSync(file, 'utf8'));
const write = (file, data) => writeFileSync(file, JSON.stringify(data));
const gh = (...args) => execFileSync('gh', [...args, '--repo', repository], { encoding: 'utf8' });
const legs = Object.keys(platforms);

export function selectRuns(kind, rows) {
    return rows.filter(r => ['workflow_dispatch', kind === 'ci' ? 'push' : 'schedule'].includes(r.event))
        .slice(0, 30).map(r => ({
            kind, key: r.databaseId + '-' + r.attempt, id: r.databaseId, attempt: r.attempt,
            number: r.number, date: r.createdAt, sha: r.headSha, status: r.conclusion,
            platforms: kind === 'ci' ? legs : legs.slice(0, 2),
        }));
}

function list(kind, offline) {
    const file = join(input, kind + '.json');
    if (!offline) write(file, JSON.parse(gh('run', 'list', '--workflow', kind + '.yml',
        '--branch', 'master', '--status', 'completed', '--limit', '80', '--json',
        'databaseId,attempt,number,createdAt,headSha,event,conclusion')));
    return selectRuns(kind, read(file));
}

function download(run, offline) {
    if (!/^\d+-\d+$/.test(run.key)) throw new Error('Invalid run key');
    const dir = join(input, run.key);
    if (!offline && !existsSync(dir)) {
        const { artifacts } = JSON.parse(execFileSync('gh', ['api',
            'repos/' + repository + '/actions/runs/' + run.id + '/artifacts?per_page=100'], { encoding: 'utf8' }));
        // A missing platform must not borrow a passing report from a different run.
        const names = run.platforms.map(p => artifact(run, p))
            .filter(name => artifacts.some(a => a.name === name && !a.expired));
        if (names.length) gh('run', 'download', String(run.id), '--dir', dir, '--pattern', 'test-results-*');
    }
    return dir;
}

function artifact(run, platform) {
    return 'test-results-' + (run.kind === 'nightly' ? 'latest-' : '') + platform;
}

function build(github, offline) {
    mkdirSync(input, { recursive: true });
    mkdirSync(cache, { recursive: true });
    const archive = join(cache, 'history.json');
    const previous = github && existsSync(archive) ? read(archive) : {};
    const history = {};
    const index = [];
    const current = {};
    let releases;
    const rows = github ? [...list('ci', offline), ...list('nightly', offline)] : [{
        kind: 'local', key: 'local', number: 0, date: new Date().toISOString(),
        sha: read(join(results, 'manifest.json')).repositories.conformance.commit,
        status: 'local', platforms: ['local'],
    }];
    if (!rows.length) throw new Error('No completed master runs');
    // Only replace the generated site. Never copy a downloaded directory to Pages.
    rmSync(site, { recursive: true, force: true });
    for (const dir of ['badges', 'history']) mkdirSync(join(site, dir), { recursive: true });
    for (const file of ['index.html', 'style.css', 'app.mjs', 'model.mjs', 'inspection.mjs'])
        copyFileSync(new URL(file, import.meta.url), join(site, file));

    for (const run of rows) {
        const latest = !current[run.kind];
        const entries = {};
        const metrics = [];
        const available = [];
        // Seed two observations on a cold cache. Keep explicit holes for
        // unavailable runs between the oldest cached observation and now.
        const series = rows.filter(r => r.kind === run.kind);
        const position = series.indexOf(run);
        if (position >= 2 && !series.slice(position).some(r => previous[r.key])) continue;
        history[run.key] = entries;
        const fetch = latest || (!previous[run.key] && position < 2);
        const dir = fetch && github ? download(run, offline) : null;
        for (const platform of run.platforms) {
            const source = github ? dir && join(dir, artifact(run, platform)) : results;
            let entry = previous[run.key]?.[platform];
            if (fetch) {
                entry = null;
                if (source && existsSync(source)) {
                    const data = collect(source, run, platform, latest ? join(site, run.kind, platform) : null);
                    const file = join(source, 'releases', 'report.json');
                    if (latest && run.kind !== 'nightly' && existsSync(file)) {
                        const report = read(file);
                        if (report.sha !== run.sha) throw new Error('Release report revision mismatch');
                        releases = { ...report, platform };
                    }
                    entry = data.entry;
                    metrics.push(data);
                } else metrics.push(null);
            }
            if (!entry) continue;
            entries[platform] = entry;
            available.push(platform);
            write(join(site, 'history', run.key + '-' + platform + '.json'), entry);
        }
        const focus = {};
        if (latest) for (const id of Object.keys(labels)) {
            const failed = metrics.findIndex(d => d?.metrics[id].fail);
            const gap = metrics.findIndex(d => !d || d.metrics[id].missing);
            focus[id] = run.platforms[failed < 0 ? gap : failed];
        }
        index.push({ ...run, latest, available, focus });
        if (latest) current[run.kind] = { run, metrics };
    }
    const pinned = current.ci ?? current.local;
    for (const id of Object.keys(labels)) write(join(site, 'badges', id + '.json'),
        badge(id, pinned?.metrics ?? [null], pinned?.run.sha));
    const packages = Object.entries(registries).map(([id, registry]) => {
        const row = releases?.rows[id];
        write(join(site, 'badges', 'release-' + id + '.json'), releaseBadge(id, row, pinned?.run.sha));
        return { id, title: registry.title, packages: registry.packages, status: 'not tested', ...row };
    });
    write(join(site, 'releases.json'), { sha: pinned?.run.sha, platform: releases?.platform, packages });
    write(join(site, 'index.json'), index);
    if (github) write(archive, history);
    console.log('Dashboard written to results/pages for ' + index.length + ' runs');
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url))
    build(process.argv.includes('--github'), process.argv.includes('--offline'));
