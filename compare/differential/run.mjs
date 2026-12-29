import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { captureMetadata, fileHash, sha256 } from '../metadata.mjs';
import { execute } from '../runners.mjs';
import { validateRecording, validateSuite } from '../validation.mjs';
import { checkFixture, fixture, generate } from './readings.mjs';
import { compare, readers, shrink, vectorsFor } from './properties.mjs';

const root = fileURLToPath(new URL('../../', import.meta.url));
const corpus = join(root, 'regressions');
const results = join(root, 'results', 'differential');
const read = path => JSON.parse(readFileSync(path, 'utf8'));
const serialize = data => JSON.stringify(data, null, 2) + '\n';
const { values } = parseArgs({ options: {
    seed: { type: 'string' }, cases: { type: 'string' }, replay: { type: 'string' },
    promote: { type: 'string' }, offline: { type: 'boolean' },
} });
function unsigned(value, max) {
    if (!/^(0|[1-9]\d*)$/.test(value) || Number(value) > max) throw new RangeError('Expected 0..' + max);
    return Number(value);
}
if (values.replay === '' || values.promote === '') throw new Error('Expected a fixture path');
if ((values.replay || values.promote) && (values.seed !== undefined || values.cases !== undefined ||
    (values.replay && values.promote))) throw new Error('Use either replay, promotion or generation');
const seed = unsigned(values.seed ?? process.env.MCBOR_SEED ?? '44252', 0xffffffff);
const count = unsigned(values.cases ?? process.env.MCBOR_CASES ?? '128', 10000);

const files = readdirSync(corpus).filter(f => f.endsWith('.json')).sort();
if (!files.length) throw new Error('Empty differential corpus');
const stored = files.map(file => checkFixture(read(join(corpus, file))));
const identities = new Set(stored.map(input => JSON.stringify(fixture(input).expected)));
if (identities.size !== files.length) throw new Error('Duplicate regression input');

if (values.promote) {
    const data = fixture(checkFixture(read(values.promote)));
    const key = JSON.stringify(data.expected);
    if (identities.has(key)) throw new Error('Already in the regression corpus');
    const path = join(corpus, sha256(key).slice(0, 20) + '.json');
    writeFileSync(path, serialize(data), { flag: 'wx' });
    console.log('Review and commit ' + path);
} else {
    const inputs = values.replay ? [checkFixture(read(values.replay))] : [...stored, ...generate(seed, count)];
    const mode = values.replay ? 'replay' : 'run';
    const dir = join(results, mode);
    mkdirSync(dir, { recursive: true });
    const temp = mkdtempSync(join(dir, '.batch-'));
    const report = {
        seed, generated: values.replay ? 0 : count, corpus: values.replay ? [] : files,
        replay: values.replay ? fixture(inputs[0]) : undefined,
        readings: inputs.length, checks: 0, readers: {}, failures: [], examples: [],
        repositories: captureMetadata(root, 'differential', {}).repositories,
    };
    console.log('Differential test: ' + inputs.length + ' readings, seed ' + seed);
    function run(batch, first = false) {
        const vectors = vectorsFor(batch);
        const paths = Object.entries(vectors).map(([suite, cases]) => {
            const doc = { suite, cases };
            validateSuite(suite, doc);
            const path = join(temp, suite + '.json');
            writeFileSync(path, JSON.stringify(doc));
            return path;
        });
        const hashes = paths.map(fileHash);
        const recordings = {};
        for (const impl of readers) {
            const output = join(temp, impl + '.json');
            if (existsSync(output)) rmSync(output);
            execute(root, impl, output, paths, {
                profiles: ['mcbor', 'json'], offline: values.offline, benchmark: !first,
            });
            const record = validateRecording(impl, vectors, read(output), hashes);
            recordings[impl] = record;
            if (first) report.readers[impl] = { version: record.version, runtime: record.runtime };
        }
        const { checks, failures } = compare(vectors, recordings);
        if (first) report.checks = checks;
        return failures;
    }
    try {
        report.failures = run(inputs, true);
        report.failedInputs = Object.fromEntries(report.failures.map(f => [f.index, inputs[f.index]]));
        const seen = new Set();
        const saved = new Set();
        for (const failure of report.failures) {
            if (seen.has(failure.signature)) continue;
            seen.add(failure.signature);
            const original = inputs[failure.index];
            const reduced = shrink(original, failure.signature, run);
            const example = { signature: failure.signature, original, ...reduced };
            if (reduced.isolated) {
                const data = fixture(reduced.input);
                example.file = sha256(JSON.stringify(data.expected)).slice(0, 20) + '.json';
                if (!saved.has(example.file)) {
                    saved.add(example.file);
                    writeFileSync(join(dir, example.file), serialize(data));
                    console.error('Reproduce: npm run differential -- --replay results/differential/' + mode + '/' + example.file);
                }
            }
            report.examples.push(example);
            if (seen.size === 3) break;
        }
        if (report.failures.length) process.exitCode = 1;
        console.log(report.checks + ' properties across five readers, ' + report.failures.length + ' failures');
    } catch (error) {
        report.error = String(error);
        throw error;
    } finally {
        writeFileSync(join(dir, 'report.json'), serialize(report));
        const status = report.error ? 'runner error' : report.failures.length + ' failures';
        writeFileSync(join(dir, 'summary.md'), [
            '## Five-way differential tests', '',
            values.replay ? 'Replayed one saved reading.' :
                report.corpus.length + ' regressions, ' + report.generated + ' generated readings, seed ' + seed + '.',
            report.checks + ' shared checks across C#, TypeScript, Python, Rust and Go, ' + status + '.',
            ...report.examples.map(e => '- ' + e.signature + ' — ' + (e.file ?? 'batch only')),
            '',
        ].join('\n'));
        rmSync(temp, { recursive: true, force: true });
    }
}
