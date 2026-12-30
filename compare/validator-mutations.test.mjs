import assert from 'node:assert/strict';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { handleRequest } from '../libs/MetrologicalCBORValidator/src/worker.ts';
import { runValidatorConformance } from './validator.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));

// Substitute a genuine success for each corrupted message. This keeps the
// response schema valid and exercises the normal verdict and report checks.
const mutations = [
    ['accept a tampered MAC', 'cose-mac0', 'mac0-metrological-reading', ':tampered'],
    ['decrypt without permission', 'validator-nested-record', 'encrypted-sign1', ':disabled'],
    ['accept a tampered countersignature', 'validator-countersignatures', 'sign1-11', ':tampered'],
];

for (const [name, suite, control, suffix] of mutations) {
    test('validator detects a worker that would ' + name, async () => {
        const target = control + suffix;
        let valid;
        let hits = 0;
        function coseWorker(request, group, id) {
            if (group === suite && id === control) valid = request;
            if (group !== suite || id !== target) return handleRequest(request);
            hits++;
            if (suffix === ':disabled') {
                assert.ok(!request.decrypt);
                return handleRequest({ ...request, decrypt: true });
            }
            assert.ok(valid);
            assert.notEqual(request.text, valid.text);
            return handleRequest({ ...request, text: valid.text });
        }
        const { checks } = await runValidatorConformance(root, { writeReports: false, coseWorker });
        assert.equal(hits, 1);
        assert.equal(checks.find(c => c.suite === suite && c.caseId === control)?.outcome, 'pass');
        const failures = checks.filter(c => c.outcome === 'fail');
        assert.deepEqual(failures.map(c => [c.suite, c.caseId]), [[suite, target]]);
        assert.match(failures[0].detail, /worker checks/);
    });
}
