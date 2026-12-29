import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileHash } from './metadata.mjs';
import { ensureGoBinary, ensureRustBinary, goBinary, pythonCommand, rustBinary } from './runners.mjs';
import { agreeOnVerdict, refusedCriticalHeader, refusedOpening, rejected, verdictOf } from './outcomes.mjs';

const refused = { status: 'ok', verified: false };
const accepted = { status: 'ok', verified: true };

test('only rejection in the requested operation satisfies a negative vector', () => {
    for (const phase of ['decode', 'parse', 'toCbor', 'toJson']) {
        assert.ok(rejected({ status: 'rejected', phase }, phase));
        assert.ok(!rejected({ status: 'rejected', phase: 'encode' }, phase));
        assert.ok(!rejected({ status: 'error', phase, message: 'TypeError' }, phase));
        assert.ok(!rejected({ status: 'ok' }, phase));
        assert.ok(!rejected(undefined, phase));
    }
});

test('missing or broken verifiers can neither refuse nor agree', () => {
    for (const check of [undefined, { status: 'ok' }, { status: 'ok', verified: 0 },
                         { status: 'error', verified: false }, { status: 'rejected', phase: 'encode' }]) {
        assert.equal(verdictOf(check), 'inconclusive');
        assert.ok(!agreeOnVerdict(check, check));
        assert.ok(!refusedOpening(check));
        assert.ok(!refusedCriticalHeader({ status: 'ok' }, check));
    }
    assert.ok(!refusedCriticalHeader({ status: 'error' }, refused));
    assert.ok(!refusedOpening(accepted));
    assert.ok(agreeOnVerdict(refused, refused));
    assert.ok(refusedOpening(refused));
    assert.ok(refusedOpening({ status: 'rejected', phase: 'open' }));
    assert.ok(refusedCriticalHeader({ status: 'rejected', phase: 'sign' }, undefined));
    assert.ok(refusedCriticalHeader({ status: 'ok' }, refused));
});

// Generate independent reference bytes around the JavaScript safe integer
// and signed 64-bit boundaries. All magnitudes here fit CBOR's 8-byte form.
function generatedReadings() {
    const cases = [];
    for (const bits of [53n, 63n]) {
        for (const offset of [-1n, 0n, 1n]) {
            for (const sign of [-1n, 1n]) {
                const n = sign * ((1n << bits) + offset);
                const magnitude = n < 0n ? -1n - n : n;
                const integer = (n < 0n ? '3B' : '1B') + magnitude.toString(16).padStart(16, '0').toUpperCase();
                for (const scale of [0, 1, 3, 6]) {
                    const digits = n.toString();
                    const text = scale ? digits.slice(0, -scale) + '.' + digits.slice(-scale) : digits;
                    const tag = scale ? 'C482' + (0x20 + scale - 1).toString(16) : '';
                    cases.push({ id: 'generated-' + cases.length, text: text + ' A', hex: 'D9ACDC82' + tag + integer + '04' });
                }
            }
        }
    }
    return { suite: 'values', cases };
}

// Exercise the real adapters with deliberately mislabelled and malformed
// fixtures. Keep these out of the published conformance vectors and counts.
for (const runner of ['csharp', 'typescript', 'python', 'rust', 'go']) {
    test(`${runner} distinguishes vector errors, refusals and accepted input`, t => {
        const dir = mkdtempSync(join(tmpdir(), 'mcbor-check-'));
        t.after(() => rmSync(dir, { recursive: true, force: true }));
        const input = join(dir, 'input.json');
        const readings = generatedReadings();
        const generated = join(dir, 'readings.json');
        writeFileSync(generated, JSON.stringify(readings));
        const output = join(dir, 'output.json');
        writeFileSync(input, JSON.stringify({
            suite: 'values-invalid',
            cases: [
                ...['7FFF', '8000', 'FFFF'].map(id => ({ id, hex: 'D9ACDC820519' + id })),
                { id: 'bad-hex', hex: 'GG' },
                { id: 'bad-value', hex: '00' },
                { id: 'bad-text', text: 'not a reading' },
                { id: 'valid', hex: 'D9ACDC820504', text: '5 A' },
            ],
        }));
        if (runner === 'csharp')
            execFileSync('dotnet', ['run', '--project', 'runners/csharp/ConformanceRunner',
                                    '-c', 'Release', '--', output, input, generated]);
        else if (runner === 'python')
            execFileSync(pythonCommand, ['-B', 'runners/python/runner.py', output, input, generated]);
        else if (runner === 'rust') {
            ensureRustBinary('.');
            execFileSync(rustBinary('.'), [output, input, generated]);
        }
        else if (runner === 'go') {
            ensureGoBinary('.');
            execFileSync(goBinary('.'), [output, input, generated]);
        }
        else
            execFileSync(process.execPath, ['--import', 'tsx', '../../libs/MetrologicalCBOR.TS/scripts/record.ts', output, input, generated],
                         { cwd: 'runners/typescript' });

        const { results, protocolVersion, inputSha256, version, runtime } = JSON.parse(readFileSync(output, 'utf8'));
        assert.equal(protocolVersion, 1);
        assert.match(version, /^\d+\.\d+\.\d+/);
        assert.match(runtime, /^v?\d+\.\d+\.\d+/);
        assert.deepEqual(inputSha256, [fileHash(input), fileHash(generated)]);
        const at = id => results[`values-invalid:${id}`];
        for (const id of ['7FFF', '8000', 'FFFF']) assert.ok(rejected(at(id).decode, 'decode'));
        assert.equal(at('bad-hex').runner.status, 'error');
        assert.ok(!rejected(at('bad-hex').decode, 'decode'));
        assert.ok(rejected(at('bad-value').decode, 'decode'));
        assert.ok(rejected(at('bad-text').parse, 'parse'));
        assert.deepEqual(at('valid').decode, { status: 'ok' });
        assert.equal(at('valid').parse.hex, 'D9ACDC820504');
        for (const { id, hex, text } of readings.cases) {
            const result = results['values:' + id];
            assert.equal(result.parse.hex, hex, text);
            assert.equal(result.reencode.hex, hex, text);
            assert.equal(result.format.text, text, hex);
        }
    });
}

test('independent Python unit tests', () => {
    execFileSync(pythonCommand, ['-B', '-m', 'unittest', 'discover', '-s', 'tests'],
                 { cwd: 'libs/MetrologicalCBOR.PY', stdio: 'inherit' });
});

test('independent Rust unit tests', () => {
    execFileSync('cargo', ['test', '--manifest-path', 'libs/MetrologicalCBOR.RS/Cargo.toml'],
                 { stdio: 'inherit' });
});

test('TypeScript and Python agree on generated readings beyond the annex', () => {
    execFileSync(process.execPath, ['--import', 'tsx', '../../libs/MetrologicalCBOR.TS/scripts/interop.ts',
                                   '../python/runner.py'], { cwd: 'runners/typescript', stdio: 'inherit' });
});

test('private registry endpoints round trip identically in isolated processes', () => {
    ensureRustBinary('.');
    ensureGoBinary('.');
    const commands = [
        ['dotnet', ['runners/csharp/ConformanceRunner/bin/Release/net11.0/ConformanceRunner.dll', '--private-units']],
        [process.execPath, ['--import', 'tsx', 'private-units.ts'], 'runners/typescript'],
        [pythonCommand, ['-B', 'runners/python/private_units.py']],
        [rustBinary('.'), ['--private-units']],
        [goBinary('.'), ['--private-units']],
    ];
    for (const [command, args, cwd] of commands)
        assert.deepEqual(execFileSync(command, args, { cwd, encoding: 'utf8' }).trim().split(/\s+/),
                         ['D9ACDC8205198000', 'D9ACDC820519FFFF']);
});
