import assert from 'node:assert/strict';
import { runValidatorConformance } from './validator.mjs';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));

test('MetrologicalCBORValidator passes shared conformance suites and report schema checks', async () => {
    const report = await runValidatorConformance(root, { writeReports: false });
    // X.690 §§11.2.1–2. A survey result must never satisfy these checks.
    for (const id of [
        'thumbprint-labelled-with-sha-256',
        'a-meter-whose-key-usage-sets-an-unused-bit',
        'a-meter-whose-key-usage-has-a-trailing-zero-bit',
        'a-meter-whose-key-usage-has-a-trailing-zero-octet',
    ]) {
        const check = report.checks.find(c => c.suite === 'cose-x509-messages' && c.caseId === id);
        assert.equal(check?.klass, 'normative', id);
        assert.equal(check.outcome, 'pass', check.detail);
    }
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
