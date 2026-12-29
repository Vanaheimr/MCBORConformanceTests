import { execFileSync } from 'node:child_process';
import { existsSync, readdirSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { protocolVersion } from './schemas.mjs';

export const pythonCommand = process.platform === 'win32' ? 'python' : 'python3';

export function rustBinary(root) {
    return join(root, 'libs', 'MetrologicalCBOR.RS', 'target', 'release',
                process.platform === 'win32' ? 'mcbor-conformance.exe' : 'mcbor-conformance');
}

export function rustCoseBinary(root) {
    return join(root, 'runners', 'rust', 'target', 'release',
                process.platform === 'win32' ? 'cose-conformance.exe' : 'cose-conformance');
}

let rustBuilt = false;
export function ensureRustBinary(root, offline = false) {
    if (rustBuilt && existsSync(rustBinary(root))) return;
    execFileSync('cargo', ['build', '--release', '--manifest-path', 'libs/MetrologicalCBOR.RS/Cargo.toml',
                           ...(offline ? ['--offline'] : [])], { cwd: root, stdio: 'inherit' });
    rustBuilt = true;
}

let rustCoseBuilt = false;
export function ensureRustCoseBinary(root, offline = false) {
    if (rustCoseBuilt && existsSync(rustCoseBinary(root))) return;
    execFileSync('cargo', ['build', '--release', '--manifest-path', 'runners/rust/Cargo.toml',
                           ...(offline ? ['--offline'] : [])], { cwd: root, stdio: 'inherit' });
    rustCoseBuilt = true;
}

export function goBinary(root) {
    return join(root, 'runners', 'go', 'bin',
                process.platform === 'win32' ? 'cose-conformance.exe' : 'cose-conformance');
}

function hasNativeGo() {
    try {
        execFileSync('go', ['version'], { stdio: 'ignore' });
        return true;
    } catch {
        return false;
    }
}

function toWslPath(winPath) {
    const normalized = winPath.replaceAll('\\', '/');
    const match = /^([A-Za-z]):\/(.*)$/.exec(normalized);
    return match ? `/mnt/${match[1].toLowerCase()}/${match[2]}` : normalized;
}

function latestGoSourceMtime(dir) {
    let newest = 0;
    if (!existsSync(dir)) return newest;
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
        if (entry.name.startsWith('.') || entry.name === 'bin') continue;
        const full = join(dir, entry.name);
        if (entry.isDirectory()) {
            const sub = latestGoSourceMtime(full);
            if (sub > newest) newest = sub;
        } else if (entry.name.endsWith('.go') || entry.name === 'go.mod' || entry.name === 'go.sum') {
            const mt = statSync(full).mtimeMs;
            if (mt > newest) newest = mt;
        }
    }
    return newest;
}

let goBuilt = false;
export function ensureGoBinary(root) {
    const absRoot = resolve(root);
    const bin = goBinary(absRoot);
    if (existsSync(bin)) {
        if (goBuilt) return;
        const binMtime = statSync(bin).mtimeMs;
        const newest = Math.max(
            latestGoSourceMtime(join(absRoot, 'runners', 'go')),
            latestGoSourceMtime(join(absRoot, 'libs', 'MetrologicalCBOR.GO')),
            latestGoSourceMtime(join(absRoot, 'libs', 'COSE.GO')),
        );
        if (binMtime >= newest) {
            goBuilt = true;
            return;
        }
    }
    const goDir = join(absRoot, 'runners', 'go');
    if (hasNativeGo()) {
        execFileSync('go', ['build', '-buildvcs=false', '-o', bin, '.'], { cwd: goDir, stdio: 'inherit' });
    } else if (process.platform === 'win32') {
        const wslDir = toWslPath(goDir);
        execFileSync('wsl', ['-e', 'sh', '-c',
            `cd '${wslDir}' && mkdir -p bin && GOOS=windows GOARCH=amd64 go build -buildvcs=false -o bin/cose-conformance.exe .`],
            { cwd: absRoot, stdio: 'inherit' });
    } else {
        throw new Error('Go toolchain not found on PATH');
    }
    goBuilt = true;
}

export function runGoTests(root, relDir) {
    const absDir = resolve(root, relDir);
    if (hasNativeGo()) {
        execFileSync('go', ['test', './...'], { cwd: absDir, stdio: 'inherit' });
    } else if (process.platform === 'win32') {
        const wslDir = toWslPath(absDir);
        execFileSync('wsl', ['-e', 'sh', '-c', `cd '${wslDir}' && go test ./...`], { cwd: resolve(root), stdio: 'inherit' });
    } else {
        throw new Error('Go toolchain not found on PATH');
    }
}

export function execute(root, impl, output, files, { profiles, offline, benchmark = false, peakFile }) {
    const env = peakFile ? { ...process.env, MCBOR_PEAK_FILE: peakFile } : process.env;
    const args = ['--protocol', String(protocolVersion), output, ...files];
    const stdio = benchmark ? ['ignore', 'ignore', 'inherit'] : 'inherit';
    if (!benchmark) console.log(impl + ': ' + files.length + ' suites -> ' + output);
    if (impl === 'python') {
        execFileSync(pythonCommand, ['-B', 'runners/python/runner.py', ...args], { cwd: root, stdio, env });
        return;
    }
    if (impl === 'rust') {
        const crypto = profiles.includes('cose') || profiles.includes('x509');
        const bin = crypto ? rustCoseBinary(root) : rustBinary(root);
        if (!benchmark || !existsSync(bin)) {
            if (crypto) ensureRustCoseBinary(root, offline);
            else ensureRustBinary(root, offline);
        }
        execFileSync(bin, args, { cwd: root, stdio, env });
        return;
    }
    if (impl === 'go') {
        const bin = goBinary(root);
        if (!benchmark || !existsSync(bin)) ensureGoBinary(root);
        execFileSync(bin, args, { cwd: root, stdio, env });
        return;
    }
    if (impl !== 'typescript') {
        const project = impl === 'arbiter' ? 'tools/DerArbiter' : 'runners/csharp/ConformanceRunner';
        if (benchmark && impl === 'csharp') {
            execFileSync('dotnet', [join(project, 'bin/Release/net11.0/ConformanceRunner.dll'), ...args], { cwd: root, stdio, env });
            return;
        }
        execFileSync('dotnet', ['run', '--project', project, '-c', 'Release',
                     ...(offline ? ['--no-restore'] : []), '--', ...args], { cwd: root, stdio: 'inherit' });
        return;
    }
    const runner = join(root, 'runners', 'typescript');
    const crypto = profiles.includes('cose') || profiles.includes('x509');
    function ensure(cwd, dependency) {
        if (existsSync(join(cwd, 'node_modules', dependency))) return;
        if (offline) throw new Error('Missing offline dependency ' + dependency + ' in ' + cwd);
        execFileSync('npm', ['ci', '--no-audit', '--no-fund'], { cwd, stdio: 'inherit', shell: process.platform === 'win32' });
    }
    ensure(runner, 'tsx');
    if (crypto) ensure(join(root, 'libs', 'COSE.TS'), '@noble/curves');
    const entry = crypto ? 'runner.ts' : join(root, 'libs', 'MetrologicalCBOR.TS', 'scripts', 'record.ts');
    execFileSync(process.execPath, ['--import', 'tsx', ...(peakFile ? ['--import', '../../compare/peak.mjs'] : []), entry, ...args], { cwd: runner, stdio, env });
}
