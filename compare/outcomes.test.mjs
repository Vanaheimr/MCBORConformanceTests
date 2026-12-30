import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileHash } from './metadata.mjs';
import { ensureGoBinary, ensureRustBinary, ensureRustCoseBinary, goBinary, pythonCommand, runGoTests,
         rustBinary, rustCoseBinary } from './runners.mjs';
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

// Tag §3.1 and text §2.2 require the original scale, including zeros.
// Encode the small set of boundary cases independently of every reader.
function decimalBoundaries() {
    const cases = [];
    for (const scale of [27, 28, 29, 30]) {
        const fraction = 'C48238' + (scale - 1).toString(16).toUpperCase();
        const digits = '0.' + '0'.repeat(scale - 1);
        for (const [kind, text, body] of [
            ['positive', digits + '1 A', '82' + fraction + '0104'],
            ['negative', '-' + digits + '9 A', '82' + fraction + '2804'],
            ['zero', digits + '0 A', '82' + fraction + '0004'],
            ['trailing', digits.slice(0, -1) + '10 A', '82' + fraction + '0A04'],
            ['uncertainty', '(5 ±' + digits + '1) A', '84050400' + fraction + '01'],
            ['factor', '(5 ±1) A, k=' + digits + '1', '84050400A2010102' + fraction + '01'],
        ]) cases.push({ id: kind + scale, text, hex: 'D9ACDC' + body, outside: scale > 28 });
    }
    // Preferred positive bignums (RFC 8949 §3.4.3), one unit apart.
    cases.push({ id: 'maximum', text: '79228162514264337593543950335 A',
                 hex: 'D9ACDC82C24CFFFFFFFFFFFFFFFFFFFFFFFF04', outside: false },
               { id: 'overflow', text: '79228162514264337593543950336 A',
                 hex: 'D9ACDC82C24D0100000000000000000000000004', outside: true });
    return cases;
}

function checkBoundaries(runner, results, boundaries) {
    for (const { id, text, hex, outside } of boundaries) {
        const row = results['values:' + id];
        const fromJson = results['json-to-cbor:' + id].toCbor;
        if (outside && runner === 'csharp') {
            assert.ok(rejected(row.decode, 'decode'), id + ' decode');
            assert.ok(rejected(row.parse, 'parse'), id + ' parse');
            // Automatic recognition leaves unrepresentable strings intact.
            const utf8 = Buffer.from(text);
            const head = utf8.length < 24 ? [96 + utf8.length] : [120, utf8.length];
            assert.equal(fromJson.hex, Buffer.concat([Buffer.from(head), utf8]).toString('hex').toUpperCase(), id);
        } else {
            assert.equal(row.parse.hex, hex, id + ' parse');
            assert.equal(row.reencode.hex, hex, id + ' reencode');
            assert.equal(row.format.text, text, id + ' format');
            assert.equal(fromJson.hex, hex, id + ' JSON');
        }
    }
    assert.equal(results['json-to-cbor:bare'].toCbor.hex, 'C482381C01');
    for (const id of ['comma', 'grouped']) assert.ok(rejected(results['values-invalid:' + id].parse, 'parse'), id);
}

// Exercise the real adapters with deliberately mislabelled and malformed
// fixtures. Keep these out of the published conformance vectors and counts.
for (const runner of ['csharp', 'typescript', 'python', 'rust', 'go']) {
    test(`${runner} distinguishes vector errors, refusals and accepted input`, t => {
        const dir = mkdtempSync(join(tmpdir(), 'mcbor-check-'));
        t.after(() => rmSync(dir, { recursive: true, force: true }));
        const input = join(dir, 'input.json');
        const readings = generatedReadings();
        const boundaries = decimalBoundaries();
        readings.cases.push(...boundaries.map(({ id, hex, text }) => ({ id, hex, text })));
        const json = join(dir, 'json.json');
        writeFileSync(json, JSON.stringify({
            suite: 'json-to-cbor',
            cases: [...boundaries.map(({ id, text }) => ({ id, json: JSON.stringify(text) })),
                    { id: 'bare', json: '1e-29' }],
        }));
        const generated = join(dir, 'readings.json');
        writeFileSync(generated, JSON.stringify(readings));
        const output = join(dir, 'output.json');
        writeFileSync(input, JSON.stringify({
            suite: 'values-invalid',
            cases: [
                ...['7FFF', '8000', 'FFFF'].map(id => ({ id, hex: 'D9ACDC820519' + id })),
                { id: 'comma', text: '1,25 A' },
                { id: 'grouped', text: '1,2,5 A' },
                { id: 'bad-hex', hex: 'GG' },
                { id: 'bad-value', hex: '00' },
                { id: 'bad-text', text: 'not a reading' },
                { id: 'valid', hex: 'D9ACDC820504', text: '5 A' },
            ],
        }));
        if (runner === 'csharp')
            execFileSync('dotnet', ['run', '--project', 'runners/csharp/ConformanceRunner',
                                    '-c', 'Release', '--', output, input, generated, json]);
        else if (runner === 'python')
            execFileSync(pythonCommand, ['-B', 'runners/python/runner.py', output, input, generated, json]);
        else if (runner === 'rust') {
            ensureRustBinary('.');
            execFileSync(rustBinary('.'), [output, input, generated, json]);
        }
        else if (runner === 'go') {
            ensureGoBinary('.');
            execFileSync(goBinary('.'), [output, input, generated, json]);
        }
        else
            execFileSync(process.execPath, ['--import', 'tsx', '../../libs/MetrologicalCBOR.TS/scripts/record.ts', output, input, generated, json],
                         { cwd: 'runners/typescript' });

        const { results, protocolVersion, inputSha256, version, runtime } = JSON.parse(readFileSync(output, 'utf8'));
        assert.equal(protocolVersion, 1);
        assert.match(version, /^\d+\.\d+\.\d+/);
        assert.match(runtime, /^v?\d+\.\d+\.\d+/);
        assert.deepEqual(inputSha256, [fileHash(input), fileHash(generated), fileHash(json)]);
        const at = id => results[`values-invalid:${id}`];
        for (const id of ['7FFF', '8000', 'FFFF']) assert.ok(rejected(at(id).decode, 'decode'));
        assert.equal(at('bad-hex').runner.status, 'error');
        assert.ok(!rejected(at('bad-hex').decode, 'decode'));
        assert.ok(rejected(at('bad-value').decode, 'decode'));
        assert.ok(rejected(at('bad-text').parse, 'parse'));
        assert.deepEqual(at('valid').decode, { status: 'ok' });
        assert.equal(at('valid').parse.hex, 'D9ACDC820504');
        checkBoundaries(runner, results, boundaries);
        for (const { id, hex, text } of generatedReadings().cases) {
            const result = results['values:' + id];
            assert.equal(result.parse.hex, hex, text);
            assert.equal(result.reencode.hex, hex, text);
            assert.equal(result.format.text, text, hex);
        }
    });
}

test('Python CBOR profiles agree on the shared subset and preserve COSE header order', () => {
    execFileSync(pythonCommand, ['-B', 'runners/python/cbor_profiles.py'], { stdio: 'inherit' });
});

test('independent Python unit tests', () => {
    execFileSync(pythonCommand, ['-B', '-m', 'unittest', 'discover', '-s', 'tests'],
                 { cwd: 'libs/MetrologicalCBOR.PY', stdio: 'inherit' });
});

test('independent Rust unit tests', () => {
    execFileSync('cargo', ['test', '--manifest-path', 'libs/MetrologicalCBOR.RS/Cargo.toml'],
                 { stdio: 'inherit' });
});

test('independent Go unit tests', () => {
    runGoTests('.', 'libs/MetrologicalCBOR.GO');
});

test('TypeScript and Python agree on generated readings beyond the annex', () => {
    execFileSync(process.execPath, ['--import', 'tsx', '../../libs/MetrologicalCBOR.TS/scripts/interop.ts',
                                   '../python/runner.py'], { cwd: 'runners/typescript', stdio: 'inherit' });
});

// Tag 44252 §§3.2 and 4. Each wire value is 44252([5, id]) with a preferred
// unsigned integer. Only the ID changes. A failed registration must leave
// unknown IDs unreadable and the existing ampere definition intact.
const registrationCases = [
    [    0, 'D9ACDC820500',     null,  false, null],
    [    4, 'D9ACDC820504',     '5 A', false, '5 A'],
    [   40, 'D9ACDC82051828',   null,  false, null],
    [32767, 'D9ACDC8205197FFF', null,  false, null],
    [32768, 'D9ACDC8205198000', null,  true,  '5 pulse'],
    [65535, 'D9ACDC820519FFFF', null,  true,  '5 pulse'],
];

for (const [reader, command, args, cwd] of [
    ['csharp', 'dotnet', ['runners/csharp/ConformanceRunner/bin/Release/net11.0/ConformanceRunner.dll', '--probe-unit']],
    ['typescript', process.execPath, ['--import', 'tsx', 'probe-unit.ts'], 'runners/typescript'],
    ['python', pythonCommand, ['-B', 'runners/python/probe_unit.py']],
    ['rust', rustCoseBinary('.'), ['--probe-unit']],
    ['go', goBinary('.'), ['--probe-unit']],
]) {
    test(`${reader} restricts private registration to IDs 32768..65535`, () => {
        if (reader === 'rust') ensureRustCoseBinary('.');
        if (reader === 'go') ensureGoBinary('.');
        // A fresh process per ID prevents a previous registration of "pulse"
        // from hiding an out-of-range registration in a global registry.
        for (const [id, hex, before, registered, after] of registrationCases) {
            const output = execFileSync(command, [...args, String(id), hex], { cwd, encoding: 'utf8' });
            assert.deepEqual(JSON.parse(output), { before, registered, after }, `${reader} unit ${id} (${hex})`);
        }
    });
}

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
