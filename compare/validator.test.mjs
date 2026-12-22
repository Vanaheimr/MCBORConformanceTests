import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));

test('MetrologicalCBORValidator passes shared conformance suites and report schema checks', () => {
    const stdout = execFileSync(
        process.execPath,
        ['--experimental-strip-types', 'compare/validator.mjs', '--json', '--no-write'],
        { cwd: root, encoding: 'utf8' }
    );
    const report = JSON.parse(stdout);
    assert.equal(report.totals.fail, 0, 'Expected zero validator conformance failures');
    assert.ok(report.totals.pass >= 250, `Expected broad vector coverage, got ${report.totals.pass}`);
    for (const suite of [
        'values',
        'coverage-factors',
        'values-invalid',
        'cbor-robustness',
        'documents',
        'json-tags',
        'json-escapes',
        'json-to-cbor',
        'default-readings',
        'cose-sign1-messages',
        'cose-x509-messages',
        'cose-x509-signers',
        'validator-nested-record',
    ]) {
        assert.ok(report.suites[suite], `Missing validator suite ${suite}`);
        assert.equal(report.suites[suite].fail, 0, `Validator suite ${suite} had failures`);
    }
});
