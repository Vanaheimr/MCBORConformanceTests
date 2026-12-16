// Minimal Protocol v1 conformance runner reference adapter.
// Demonstrates the exact CLI contract, SHA-256 input hashing, and recording shape
// required by compare/validation.mjs and compare/schemas.mjs.
//
// Usage:
//   node examples/runner-sdk/sample-runner.mjs --protocol 1 <output.json> <vector-file...>

import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

function sha256File(path) {
    return createHash('sha256').update(readFileSync(path)).digest('hex');
}

function handleCase(suite, item) {
    switch (suite) {
        case 'cbor-robustness': {
            // Illustrative stub: real runners call their library's default CBOR decoder.
            const bytes = Buffer.from(item.hex, 'hex');
            if (bytes.length === 0) {
                return { decode: { status: 'rejected', phase: 'decode', message: 'Empty CBOR input' } };
            }
            return { decode: { status: 'ok', hex: item.hex.toUpperCase() } };
        }
        default:
            return {
                decode: {
                    status: 'rejected',
                    phase: 'decode',
                    message: `Sample runner does not implement suite '${suite}'`,
                },
            };
    }
}

function main(argv) {
    if (argv.length < 4 || argv[0] !== '--protocol' || argv[1] !== '1') {
        console.error('Usage: sample-runner.mjs --protocol 1 <output.json> <vector-file...>');
        process.exit(2);
    }

    const outputPath = argv[2];
    const vectorPaths = argv.slice(3);
    const inputSha256 = vectorPaths.map(sha256File);
    const results = {};

    for (const filePath of vectorPaths) {
        const envelope = JSON.parse(readFileSync(filePath, 'utf8'));
        for (const testCase of envelope.cases) {
            results[`${envelope.suite}:${testCase.id}`] = handleCase(envelope.suite, testCase);
        }
    }

    const recording = {
        protocolVersion: 1,
        inputSha256,
        runner: 'typescript',
        implementation: 'SampleRunnerSDK',
        version: '0.1.0',
        runtime: process.version.replace(/^v/, ''),
        results,
    };

    writeFileSync(outputPath, JSON.stringify(recording, null, 2) + '\n', 'utf8');
}

main(process.argv.slice(2));
