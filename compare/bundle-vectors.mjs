// Produce and verify a deterministic, versioned bundle of all conformance test vectors
// (both specification annex vectors and repository vectors, with SHA-256 manifest).
import { createHash } from 'node:crypto';
import { copyFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { basename, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { execFileSync } from 'node:child_process';
import { corpusName, groups, loadVectors } from './profiles.mjs';
import { fileHash } from './metadata.mjs';

function gitCommit(cwd) {
    try {
        return execFileSync('git', ['rev-parse', 'HEAD'], { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
    } catch {
        return null;
    }
}

export function computeBundleDigest(entries) {
    const canonical = [...entries]
        .sort((a, b) => a.path.localeCompare(b.path))
        .map(e => `${e.sha256}  ${e.path}\n`)
        .join('');
    return {
        checksumText: canonical,
        bundleSha256: createHash('sha256').update(canonical, 'utf8').digest('hex'),
    };
}

export function createVectorBundle(root, outDir) {
    const allProfiles = Object.keys(groups);
    const { files, vectors, corpus } = loadVectors(root, allProfiles);
    const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));

    rmSync(outDir, { recursive: true, force: true });
    mkdirSync(join(outDir, 'annex'), { recursive: true });
    mkdirSync(join(outDir, 'vectors'), { recursive: true });

    const entries = [];
    for (const [suite, srcPath] of Object.entries(files).sort(([a], [b]) => a.localeCompare(b))) {
        const relFromRoot = relative(root, srcPath).replaceAll('\\', '/');
        const isAnnex = relFromRoot.startsWith('libs/specification/');
        const destRel = (isAnnex ? 'annex/' : 'vectors/') + basename(srcPath);
        const destAbs = join(outDir, destRel);
        copyFileSync(srcPath, destAbs);
        const raw = readFileSync(destAbs);
        entries.push({
            path: destRel,
            suite,
            source: isAnnex ? 'specification-annex' : 'conformance-suite',
            cases: vectors[suite].length,
            bytes: raw.length,
            sha256: fileHash(destAbs),
        });
    }

    if (corpus) {
        const corpusSrc = join(root, 'vectors', corpusName);
        const destRel = 'vectors/' + corpusName;
        const destAbs = join(outDir, destRel);
        copyFileSync(corpusSrc, destAbs);
        const raw = readFileSync(destAbs);
        entries.push({
            path: destRel,
            suite: 'cose-x509-corpus',
            source: 'conformance-suite',
            cases: Object.keys(corpus.certificates ?? {}).length,
            bytes: raw.length,
            sha256: fileHash(destAbs),
        });
    }

    entries.sort((a, b) => a.path.localeCompare(b.path));
    const { checksumText, bundleSha256 } = computeBundleDigest(entries);

    const manifest = {
        bundleVersion: 1,
        name: pkg.name ?? 'mcbor-conformance-tests',
        version: pkg.version ?? '0.0.0',
        conformanceCommit: gitCommit(root),
        specificationCommit: gitCommit(join(root, 'libs', 'specification')),
        profiles: groups,
        totals: {
            files: entries.length,
            suites: Object.keys(files).length,
            cases: Object.values(vectors).reduce((sum, list) => sum + list.length, 0),
        },
        bundleSha256,
        files: entries,
    };

    writeFileSync(join(outDir, 'SHA256SUMS'), checksumText, 'utf8');
    writeFileSync(join(outDir, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n', 'utf8');
    return manifest;
}

export function verifyVectorBundle(bundleDir) {
    const manifestPath = join(bundleDir, 'manifest.json');
    if (!existsSync(manifestPath)) throw new Error('Missing bundle manifest: ' + manifestPath);
    const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
    if (manifest.bundleVersion !== 1 || !Array.isArray(manifest.files) || !manifest.files.length)
        throw new Error('Invalid bundle manifest format');

    for (const entry of manifest.files) {
        const abs = join(bundleDir, entry.path);
        if (!existsSync(abs)) throw new Error('Missing bundled file: ' + entry.path);
        const actual = fileHash(abs);
        if (actual !== entry.sha256)
            throw new Error(`SHA-256 mismatch for ${entry.path}: expected ${entry.sha256}, got ${actual}`);
    }

    const { checksumText, bundleSha256 } = computeBundleDigest(manifest.files);
    if (bundleSha256 !== manifest.bundleSha256)
        throw new Error(`Bundle digest mismatch: expected ${manifest.bundleSha256}, got ${bundleSha256}`);

    const sumsPath = join(bundleDir, 'SHA256SUMS');
    if (existsSync(sumsPath) && readFileSync(sumsPath, 'utf8') !== checksumText)
        throw new Error('SHA256SUMS does not match manifest entries');

    return manifest;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
    const root = fileURLToPath(new URL('../', import.meta.url));
    const { values } = parseArgs({
        args: process.argv.slice(2),
        options: {
            out: { type: 'string', default: join(root, 'results', 'vectors-bundle') },
            verify: { type: 'boolean', default: false },
            help: { type: 'boolean', short: 'h' },
        },
    });
    if (values.help) {
        console.log('node compare/bundle-vectors.mjs [--out <dir>] [--verify]');
        process.exit(0);
    }
    if (values.verify) {
        const manifest = verifyVectorBundle(values.out);
        console.log(`Verified vector bundle (${manifest.totals.files} files, ${manifest.totals.cases} cases, sha256=${manifest.bundleSha256.slice(0, 16)}...)`);
    } else {
        const manifest = createVectorBundle(root, values.out);
        console.log(`Created vector bundle in ${values.out} (${manifest.totals.files} files, ${manifest.totals.cases} cases, sha256=${manifest.bundleSha256.slice(0, 16)}...)`);
    }
}
