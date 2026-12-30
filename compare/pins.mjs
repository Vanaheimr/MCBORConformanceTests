import { execFileSync } from 'node:child_process';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const codec = 'libs/MetrologicalCBOR.NET';
const cose = 'libs/COSE.NET';

function git(directory, ...args) {
    // Container checkouts can be owned by the runner. Trust only this repository
    // for the duration of this read, without changing global Git configuration.
    const cwd = join(root, directory);
    return execFileSync('git', ['-c', 'safe.directory=' + cwd.replaceAll('\\', '/'), ...args],
        { cwd, encoding: 'utf8' }).trim();
}

function pin(directory, revision, path) {
    const row = git(directory, 'ls-tree', revision, '--', path);
    const match = /^160000 commit ([a-f0-9]+)\t/.exec(row);
    if (!match) throw new Error(`Missing gitlink ${directory}/${path} at ${revision}`);
    return match[1];
}

// Directory.Build.props selects the top-level codec. Standalone COSE.NET
// selects its own gitlink. Read that link at the *recorded* COSE.NET commit.
export function checkPins(readPin = pin, checkout = directory => git(directory, 'rev-parse', 'HEAD')) {
    const direct = readPin('.', 'HEAD', codec);
    const parent = readPin('.', 'HEAD', cose);
    const nested = readPin(cose, parent, codec);
    if (direct !== nested)
        throw new Error(`${codec} pins ${direct}, but ${cose} at ${parent} pins ${nested}. Update both pins together.`);
    for (const [path, expected] of [[cose, parent], [codec, direct], [cose + '/' + codec, nested]]) {
        const actual = checkout(path);
        if (actual !== expected)
            throw new Error(`${path} is at ${actual}, expected ${expected}. Check git submodule status --recursive.`);
    }
    return direct;
}

if (process.argv[1] === fileURLToPath(import.meta.url))
    console.log('Both MetrologicalCBOR.NET pins and checkouts agree at ' + checkPins());
