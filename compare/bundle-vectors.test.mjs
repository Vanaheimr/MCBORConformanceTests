import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createVectorBundle, verifyVectorBundle } from './bundle-vectors.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));

test('createVectorBundle produces a deterministic verifiable bundle and detects tampering', () => {
    const work = mkdtempSync(join(tmpdir(), 'mcbor-vectors-bundle-'));
    try {
        const dirA = join(work, 'a');
        const dirB = join(work, 'b');
        const m1 = createVectorBundle(root, dirA);
        const m2 = createVectorBundle(root, dirB);

        assert.equal(m1.bundleSha256, m2.bundleSha256, 'bundle digest must be deterministic');
        assert.ok(m1.totals.suites >= 18, 'must include all registered suites');
        assert.ok(m1.totals.cases > 100, 'must include all test cases');

        const verified = verifyVectorBundle(dirA);
        assert.equal(verified.bundleSha256, m1.bundleSha256);

        // Tamper one bundled vector file and verify detection
        const victim = join(dirA, m1.files[0].path);
        const original = readFileSync(victim, 'utf8');
        writeFileSync(victim, original + ' ', 'utf8');
        assert.throws(() => verifyVectorBundle(dirA), /SHA-256 mismatch/);
    } finally {
        rmSync(work, { recursive: true, force: true });
    }
});
