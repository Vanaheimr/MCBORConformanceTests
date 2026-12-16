import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { fileHash } from './metadata.mjs';
import { validateRecording, validateSuite } from './validation.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const sampleRunner = join(root, 'examples', 'runner-sdk', 'sample-runner.mjs');

test('Runner SDK sample adapter produces a valid Protocol v1 recording', () => {
    const work = mkdtempSync(join(tmpdir(), 'mcbor-runner-sdk-'));
    try {
        const vectorFile = join(work, 'cbor-robustness.json');
        const outputFile = join(work, 'recording.json');
        const envelope = {
            suite: 'cbor-robustness',
            description: 'SDK smoke test',
            cases: [
                { id: 'simple-int', class: 'normative', hex: '01', expect: 'accept' },
            ],
        };
        writeFileSync(vectorFile, JSON.stringify(envelope, null, 2));

        execFileSync(process.execPath, [sampleRunner, '--protocol', '1', outputFile, vectorFile], {
            stdio: 'pipe',
        });

        const recording = JSON.parse(readFileSync(outputFile, 'utf8'));
        const validatedSuite = validateSuite('cbor-robustness', envelope);
        const validated = validateRecording(
            'typescript',
            { 'cbor-robustness': validatedSuite },
            recording,
            [fileHash(vectorFile)],
        );
        assert.equal(validated.protocolVersion, 1);
        assert.equal(validated.results['cbor-robustness:simple-int'].decode.status, 'ok');
    } finally {
        rmSync(work, { recursive: true, force: true });
    }
});
