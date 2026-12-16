// Run selected suites, exchange their outputs, then judge the recordings.
import { copyFileSync, mkdirSync, writeFileSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { options, resultsDirectory, loadVectors, load, corpusName } from './profiles.mjs';
import { captureMetadata, fileHash, hashes, verifyReplay } from './metadata.mjs';
import { execute } from './runners.mjs';
import { crossVectorsFrom } from './cross-feed.mjs';
import { validate, validateRecording, validateSuite } from './validation.mjs';
import * as schemas from './schemas.mjs';
import { evaluate } from './judge.mjs';
import { evaluateGates } from './gates.mjs';
import { renderReport } from './report.mjs';
import { renderHtmlReport } from './html-report.mjs';
import { renderJunitXml } from './junit.mjs';
import { buildCoverage, coverageInputs, renderCoverage } from './coverage.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const config = options(process.argv.slice(2));
const { profile, profiles, skipRun } = config;
if (config.help) {
    console.log('node compare/run.mjs [--profile all|mcbor|json|cose|x509] [--skip-run] [--mutations] [--offline]');
    process.exit(0);
}

const dir = resultsDirectory(root, profile);
const { files, inputs, corpus, vectors } = loadVectors(root, profiles);
const baseline = join(root, 'compare', 'expected-divergences.json');
const inputHashes = hashes(root, [...inputs, ...coverageInputs(root), baseline]);
const manifestFile = join(dir, 'manifest.json');
if (!skipRun) mkdirSync(dir, { recursive: true });
const metadata = skipRun ? load(manifestFile) : captureMetadata(root, profile, inputHashes);
validate(schemas.manifest, metadata, 'manifest');
const recordings = [];

function run(impl, suites, paths, suffix = '') {
    const output = join(dir, impl + suffix + '.json');
    const expectedHashes = paths.map(fileHash);
    if (!skipRun) execute(root, impl, output, paths, config);
    recordings.push(output);
    return validateRecording(impl, suites, load(output), expectedHashes);
}

const csharp = run('csharp', vectors, Object.values(files));
const ts = run('typescript', vectors, Object.values(files));
const rust = run('rust', vectors, Object.values(files));
const readingNames = Object.keys(vectors).filter(name => !name.startsWith('cose-'));
const readings = Object.fromEntries(readingNames.map(name => [name, vectors[name]]));
const python = readingNames.length ? run('python', readings, readingNames.map(name => files[name])) : undefined;
const arbiterSuite = 'cose-x509-messages';
let arbiter;
if (profiles.includes('x509')) {
    arbiter = run('arbiter', { [arbiterSuite]: vectors[arbiterSuite] }, [files[arbiterSuite]]);
    const copy = join(dir, corpusName);
    if (!skipRun) copyFileSync(join(root, 'vectors', corpusName), copy);
    recordings.push(copy);
}

const suffixes = {
    'json-to-cbor': 'json', 'parse-texts': 'text', 'cose-verify': 'cose',
    'cose-mac0-verify': 'mac0', 'cose-decrypt': 'enc', 'cose-x509-validate': 'x509',
};
const feedFiles = new Map();

function cross(impl, source, selected = vectors, suffix = '-cross') {
    const suites = {};
    const paths = [];
    for (const feed of crossVectorsFrom(selected, source)) {
        const name = feed.suite;
        suites[name] = validateSuite(name, feed, corpus, true);
        const path = join(dir, 'cross-from-' + source.runner + '-' + suffixes[name] + '.json');
        const text = JSON.stringify(feed, null, 2);
        // All recipients of a given feed must receive the same bytes.
        if (!feedFiles.has(path)) {
            if (!skipRun) writeFileSync(path, text);
            feedFiles.set(path, readFileSync(path, 'utf8'));
            recordings.push(path);
        }
        if (feedFiles.get(path) !== text)
            throw new Error('Stored cross-feed disagrees with source recording: ' + path);
        paths.push(path);
    }
    if (!paths.length) return { results: {} };
    return run(impl, suites, paths, suffix);
}

const csharpCross = cross('csharp', ts);
const tsCross = cross('typescript', csharp);
const extraExchanges = [];
const allReaders = [csharp, ts, python, rust].filter(Boolean);
for (const source of allReaders) {
    for (const target of allReaders) {
        if (source === target) continue;
        if ((source === csharp && target === ts) || (source === ts && target === csharp)) continue;
        const selected = (source === python || target === python) ? readings : vectors;
        const result = cross(target.runner, source, selected, '-from-' + source.runner);
        extraExchanges.push([source.runner, source, target.runner, result]);
    }
}
const recordingHashes = hashes(dir, recordings);
if (skipRun) verifyReplay(metadata, profile, inputHashes, recordingHashes);
else metadata.recordings = recordingHashes;

const context = { profiles, vectors, csharp, ts, python, rust, extraExchanges, csharpCross, tsCross, arbiter };
const report = { metadata, ...evaluate(context) };
validate(schemas.report, report, 'verdicts');
const coverage = buildCoverage(root, vectors, report);
const matrix = renderCoverage(coverage);
const { errors, warnings } = evaluateGates(report.divergences, coverage, load(baseline));
for (const issue of [...errors, ...warnings]) console.log(issue);
matrix.summary += [...errors, ...warnings].map(issue => '- ' + issue + '\n').join('');
const { markdown, perImpl, failures } = renderReport(context, report, matrix.summary);
writeFileSync(join(dir, 'coverage.md'), matrix.markdown);
writeFileSync(join(dir, 'coverage.json'), JSON.stringify(coverage, null, 2));
console.log('Specification coverage:', coverage.totals);
if (!skipRun) writeFileSync(manifestFile, JSON.stringify(metadata, null, 2));
writeFileSync(join(dir, 'report.md'), markdown);
writeFileSync(join(dir, 'report.html'), renderHtmlReport(context, report, coverage));
writeFileSync(join(dir, 'junit.xml'), renderJunitXml(report));
writeFileSync(join(dir, 'verdicts.json'), JSON.stringify(report, null, 2));

for (const [impl, counts] of Object.entries(perImpl))
    console.log(impl + ' normative: ' + counts.pass + ' pass, ' + counts.fail + ' fail; survey: ' + counts.info);
console.log('cross-implementation divergences: ' + report.divergences.length);
if (arbiter) console.log('messages verified against what a third reader refuses: ' + report.arbiterDisagreements.length);
console.log('report: ' + join(dir, 'report.md'));
console.log('html:   ' + join(dir, 'report.html'));
console.log('junit:  ' + join(dir, 'junit.xml'));
process.exitCode = failures.length || errors.length ? 1 : 0;

if (config.mutations && process.exitCode === 0) {
    const { mutations } = await import('./mutations.mjs');
    if (!mutations(root, join(dir, 'mutations'), context, metadata)) process.exitCode = 1;
}
