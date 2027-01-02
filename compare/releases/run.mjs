import { spawnSync } from 'node:child_process';
import { mkdirSync, rmSync, writeFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { load } from '../profiles.mjs';
import { availability, registries, version } from './registries.mjs';
import { compareRelease } from './compare.mjs';

const dir = 'results/releases';
mkdirSync(dir, { recursive: true });
const git = load('results/verdicts.json');
const sha = git.metadata.repositories.conformance.commit;
if (!sha || git.metadata.profile !== 'all') throw new Error('Run npm test first');
const rows = {};
for (const [id, registry] of Object.entries(registries)) {
    const versions = [];
    const row = rows[id] = { versions };
    try {
        for (const name of registry.packages) {
            if (id === 'crates') await delay(1100);
            try { versions.push(await version(id, name)); }
            catch { await delay(2000); versions.push(await version(id, name)); }
        }
        row.status = availability(registry, versions);
        if (row.status === 'ready') {
            const file = join(dir, id, 'verdicts.json');
            rmSync(file, { force: true });
            const child = spawnSync(process.execPath, ['compare/run.mjs', '--release', [id, ...versions].join(':')],
                { stdio: 'inherit' });
            if (child.error) throw child.error;
            if (!existsSync(file)) throw new Error('Package installation or runner failed');
            Object.assign(row, compareRelease(git, load(file)));
            if (child.status !== 0) row.status = 'fail';
        }
    } catch (error) {
        console.error(id, error.message);
        row.status = 'error';
    }
    if (['fail', 'error'].includes(row.status)) process.exitCode = 1;
    console.log(id, versions, row.status, row.changes?.length ?? 0, 'changes');
    writeFileSync(join(dir, 'report.json'), JSON.stringify({ sha, rows }, null, 2));
}
