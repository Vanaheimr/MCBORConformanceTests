import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { protocolVersion } from './schemas.mjs';

export const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
export const fileHash = file => sha256(readFileSync(file));
export const hashes = (root, files) => Object.fromEntries(files.map(file =>
    [relative(root, file).split(sep).join('/'), fileHash(file)]));

function repository(cwd) {
    const git = (...args) => execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
    try {
        const commit = git('rev-parse', 'HEAD');
        const dirty = git('status', '--porcelain', '--ignore-submodules=dirty') !== '';
        return { commit, dirty };
    }
    catch {
        return { commit: null, dirty: null };
    }
}

export function captureMetadata(root, profile, inputs) {
    const repositories = { conformance: repository(root) };
    for (const name of ['specification', 'MetrologicalCBOR.NET', 'MetrologicalCBOR.TS', 'MetrologicalCBOR.PY', 'MetrologicalCBOR.RS', 'MetrologicalCBOR.GO', 'COSE.NET', 'COSE.TS', 'COSE.PY', 'COSE.RS', 'COSE.GO', 'MetrologicalCBORValidator', 'wycheproof'])
        repositories[name] = repository(join(root, 'libs', name));
    return {
        protocolVersion, profile, repositories, inputs,
        runtime: {
            node: process.version, dotnet: execFileSync('dotnet', ['--version'], { cwd: root, encoding: 'utf8' }).trim(),
            platform: process.platform, arch: process.arch,
        },
        recordings: {},
    };
}

export function verifyReplay(metadata, profile, inputs, recordings) {
    if (metadata.protocolVersion !== protocolVersion || metadata.profile !== profile ||
        !isDeepStrictEqual(metadata.inputs, inputs) || !isDeepStrictEqual(metadata.recordings, recordings))
        throw new Error('Profile, protocol, input or recording mismatch. Run the profile again without --skip-run.');
}

export function metadataLines(metadata) {
    const { node, dotnet, platform, arch } = metadata.runtime;
    return [
        '- Profile: ' + metadata.profile + ' (runner protocol v' + metadata.protocolVersion + ')',
        '- Runtime: Node ' + node + ', .NET SDK ' + dotnet + ', ' + platform + '/' + arch,
        ...Object.entries(metadata.repositories).map(([name, repo]) =>
            '- ' + name + ': ' + (repo.commit ?? 'unavailable') + (repo.dirty ? ' (local changes)' : '')),
        '- SHA-256 digests of inputs and recordings: [manifest.json](manifest.json)',
    ];
}
