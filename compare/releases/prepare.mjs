import { execFileSync } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { protocolVersion } from '../schemas.mjs';
import { registries } from './registries.mjs';

// Copy only adapter code. Package resolution must not fall through to libs/.
export function prepare(root, selection) {
    const [id, ...versions] = selection.split(':');
    const registry = registries[id];
    if (!registry?.trusted || versions.length !== 2 ||
        versions.some(v => !(id === 'go' ? /^v\d+\.\d+\.\d+$/ : /^\d+\.\d+\.\d+$/).test(v)))
        throw new Error('Unapproved package source or invalid release versions');
    const { impl, packages } = registry;
    const cwd = mkdtempSync(join(tmpdir(), 'mcbor-release-'));
    process.on('exit', () => rmSync(cwd, { force: true, recursive: true, maxRetries: 3 }));
    const src = join(root, 'runners', impl);
    const read = file => readFileSync(join(src, file), 'utf8');
    const write = (file, value) => writeFileSync(join(cwd, file), value);
    const copy = file => cpSync(join(src, file), join(cwd, file), { recursive: true });
    const run = (cmd, ...args) => execFileSync(cmd, args, { cwd, stdio: 'inherit' });
    const win = process.platform === 'win32';
    const [codec, cose] = packages;
    const exact = separator => packages.map((name, i) => name + separator + versions[i]);
    let command;
    if (id === 'npm') {
        write('package.json', JSON.stringify({ private: true, type: 'module', version: versions[0],
            dependencies: Object.fromEntries(packages.map((name, i) => [name, versions[i]])) }));
        const npm = (...args) => process.env.npm_execpath
            ? run(process.execPath, process.env.npm_execpath, ...args)
            : run('npm', ...args);
        npm('install', '--ignore-scripts', '--no-fund', '--no-audit');
        npm('ls', '--all', ...packages);
        const lock = JSON.parse(readFileSync(join(cwd, 'package-lock.json'))).packages;
        for (const [i, name] of packages.entries()) {
            const matches = Object.keys(lock).filter(k => k.endsWith('node_modules/' + name));
            if (matches.length !== 1 || lock[matches[0]].version !== versions[i])
                throw new Error('Unexpected dependency resolution for ' + name);
        }
        mkdirSync(join(cwd, 'scripts'));
        write('scripts/conformance.ts', readFileSync(join(root, 'libs/MetrologicalCBOR.TS/scripts/conformance.ts'), 'utf8')
            .replace('../src/index.js', codec));
        write('runner.ts', read('runner.ts').replace('../../libs/MetrologicalCBOR.TS/src/index.ts', codec)
            .replace('../../libs/MetrologicalCBOR.TS/scripts/conformance.ts', './scripts/conformance.ts')
            .replaceAll('../../libs/COSE.TS/src/index.ts', cose));
        const tsx = createRequire(join(src, 'package.json')).resolve('tsx');
        command = [process.execPath, '--import', pathToFileURL(tsx).href, 'runner.ts'];
    } else if (id === 'go') {
        for (const file of ['main.go', 'peak_windows.go', 'peak_unix.go', 'peak_other.go']) copy(file);
        let mod = read('go.mod').split('replace (')[0];
        packages.forEach((name, i) => { mod = mod.replace(name + ' v0.0.0', name + ' ' + versions[i]); });
        write('go.mod', mod);
        run('go', 'mod', 'tidy');
        for (const [i, name] of packages.entries()) {
            const resolved = execFileSync('go', ['list', '-m', name], { cwd, encoding: 'utf8' }).trim();
            if (resolved !== name + ' ' + versions[i]) throw new Error('Unexpected module ' + resolved);
        }
        command = [join(cwd, win ? 'runner.exe' : 'runner')];
        run('go', 'build', '-buildvcs=false', '-o', ...command, '.');
    } else if (id === 'nuget') {
        write('Program.cs', read('ConformanceRunner/Program.cs'));
        write('ConformanceRunner.csproj', read('ConformanceRunner/ConformanceRunner.csproj')
            .replace(/<ProjectReference[^]*?<\/ItemGroup>/, packages.map((name, i) =>
                '<PackageReference Include="' + name + '" Version="[' + versions[i] + ']" />').join('\n') + '</ItemGroup>'));
        run('dotnet', 'build', '-c', 'Release', '-o', 'out');
        command = ['dotnet', 'out/ConformanceRunner.dll'];
    } else if (id === 'pypi') {
        run(win ? 'python' : 'python3', '-m', 'venv', 'env');
        const python = join(cwd, win ? 'env/Scripts/python.exe' : 'env/bin/python');
        run(python, '-Im', 'pip', 'install', '--only-binary=:all:', ...exact('=='));
        copy('cose_runner.py');
        write('runner.py', read('runner.py').replace(/    root = Path[^]*?    cli = argparse/,
            '    sys.path.insert(0, str(Path(__file__).resolve().parent))\n    cli = argparse'));
        command = [python, '-I', 'runner.py'];
    } else if (id === 'crates') {
        copy('src');
        copy('build.rs');
        let i = 0;
        write('Cargo.toml', read('Cargo.toml').split('[patch.')[0]
            .replace(/\{ path = [^}]+\}/g, () => '"=' + versions[i++] + '"'));
        run('cargo', 'build', '--release', '--target-dir', 'target');
        command = [join(cwd, 'target/release/cose-conformance' + (win ? '.exe' : ''))];
    }
    return { id, impl, execute: (output, paths) =>
        run(...command, '--protocol', String(protocolVersion), output, ...paths) };
}
