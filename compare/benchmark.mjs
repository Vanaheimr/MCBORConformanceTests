import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { cpus } from 'node:os';
import { parseArgs } from 'node:util';
import { performance } from 'node:perf_hooks';
import { loadVectors, load } from './profiles.mjs';
import { captureMetadata, hashes, fileHash } from './metadata.mjs';
import { execute } from './runners.mjs';
import { validateRecording } from './validation.mjs';
import { memoryStatistics, sampleOrder, statistics, verifySample } from './performance.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const { values } = parseArgs({ options: { quick: { type: 'boolean' }, offline: { type: 'boolean' } } });
const dir = join(root, 'results', 'benchmarks', values.quick ? 'quick' : 'full');
mkdirSync(dir, { recursive: true });
const profiles = ['mcbor', 'json'];
const { files, vectors, inputs } = loadVectors(root, profiles);
const paths = Object.values(files);
const expected = paths.map(fileHash);
const metadata = captureMetadata(root, 'mcbor+json', hashes(root, inputs));
const cases = Object.values(vectors).flat().length;
const names = ['csharp', 'typescript', 'python', 'rust', 'go'];
const samples = Object.fromEntries(names.map(name => [name, []]));
const peaks = Object.fromEntries(names.map(name => [name, []]));
const versions = {};
const outputs = names.map(name => join(dir, name + '.json'));
let reference;
const rounds = values.quick ? 1 : 9;

// Untimed setup builds the Release assembly and installs missing dependencies.
// Timed samples include process startup, vector IO and recording serialization.
for (let round = -1; round < rounds; round++) {
    for (const name of sampleOrder(names, Math.max(0, round))) {
        const path = outputs[names.indexOf(name)];
        const peakFile = round >= 0 ? join(dir, name + '-' + round + '.peak') : undefined;
        if (peakFile) writeFileSync(peakFile, '');
        const start = performance.now();
        execute(root, name, path, paths, { profiles, offline: values.offline, benchmark: round >= 0, peakFile });
        const elapsed = performance.now() - start;
        const actual = validateRecording(name, vectors, load(path), expected);
        reference ??= actual;
        verifySample(actual, reference, vectors['coverage-factors']);
        versions[name] = { version: actual.version, runtime: actual.runtime };
        if (peakFile) peaks[name].push(load(peakFile));
        if (round >= 0) samples[name].push(elapsed);
    }
}
metadata.recordings = hashes(dir, outputs);
const rows = names.map(name => ({ name, ...versions[name], ...statistics(samples[name], cases), ...memoryStatistics(peaks[name]) }));
console.table(rows.map(({ name, medianMs, p95Ms, casesPerSecond, medianPeakBytes }) => ({ name, medianMs, p95Ms, casesPerSecond, medianPeakBytes })));
const path = join(dir, 'results.json');
writeFileSync(path, JSON.stringify({ metadata, cpu: cpus()[0]?.model, cases, rows }, null, 2));
console.log(path);
