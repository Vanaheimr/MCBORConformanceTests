import assert from 'node:assert/strict';
import { runValidatorConformance } from './validator.mjs';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));

test('MetrologicalCBORValidator passes shared conformance suites and report schema checks', async () => {
    const report = await runValidatorConformance(root, { writeReports: false });
    const required = (suite, id) => {
        const check = report.checks.find(c => c.suite === suite && c.caseId === id);
        assert.equal(check?.klass, 'normative', suite + ':' + id);
        assert.equal(check.outcome, 'pass', id + ' — ' + check.detail);
    };
    // X.690 §§11.2.1–2. A survey result must never satisfy these checks.
    for (const id of [
        'thumbprint-labelled-with-sha-256',
        'a-meter-whose-key-usage-sets-an-unused-bit',
        'a-meter-whose-key-usage-has-a-trailing-zero-bit',
        'a-meter-whose-key-usage-has-a-trailing-zero-octet',
    ]) {
        required('cose-x509-messages', id);
    }
    for (const shape of ['mac0', 'mac', 'encrypt0', 'encrypt', 'sign1', 'sign', 'sign-signer']) {
        for (const label of [7, 9, 11, 12]) {
            if (shape.startsWith('encrypt')) required('validator-countersignatures', shape + '-' + label + ':disabled');
            for (const suffix of ['', ':tampered', ':no-key'])
                required('validator-countersignatures', shape + '-' + label + suffix);
        }
    }
    for (const id of ['sign1-nested-11:tampered', 'x5chain:trusted', 'x5chain:no-anchor', 'x5chain:expired', 'x5chain:unprotected'])
        required('validator-countersignatures', id);
    for (const id of ['mac0-detached:missing-detached', 'mac0-external-aad:changed-aad', 'mac0-metrological-reading:tampered'])
        required('cose-mac0', id);
    for (const id of ['encrypt0-detached:changed-detached', 'encrypt0-metrological-reading:disabled',
                      'encrypt0-external-aad:changed-aad', 'mac-two-recipients:recipient-2', 'encrypt-two-recipients:recipient-2'])
        required('cose-encrypt', id);
    required('validator-nested-record', 'encrypted-sign1');
    required('validator-nested-record', 'encrypted-sign1:disabled');
    for (const id of ['signed-example', 'two-documents', 'end-first', 'station-transaction', 'invalid-second',
                      'changed-start-signature', 'changed-end-signature', 'mac-as-signature', 'changed-key',
                      'different-meter', 'different-transaction', 'earlier-across-offset', 'one-watt-hour',
                      'decreasing-energy', 'different-energy-units'])
        required('validator-charging-sessions', id);
    for (const [suite, minimum] of Object.entries({
        'cose-mac0': 34, 'cose-encrypt': 73, 'cose-ecdh': 11,
        'validator-countersignatures': 98, 'validator-examples': 3, 'validator-nested-record': 4,
        'validator-charging-sessions': 30,
    })) {
        assert.ok(report.suites[suite]?.pass >= minimum, 'Missing normative coverage for ' + suite);
    }
    assert.equal(report.totals.fail, 0, 'Expected zero validator conformance failures');
    assert.ok(report.totals.pass >= 631, `Expected broad vector coverage, got ${report.totals.pass}`);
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
    ]) {
        assert.ok(report.suites[suite], `Missing validator suite ${suite}`);
        assert.equal(report.suites[suite].fail, 0, `Validator suite ${suite} had failures`);
    }
});
