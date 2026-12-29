import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { askRust, askTypeScript } from '../libs/MetrologicalCBORValidator/src/opinion.ts';
import { readVerificationKey } from '../libs/MetrologicalCBORValidator/src/signatures.ts';

const load = path => readFileSync(new URL(path, import.meta.url));
const wasm = new WebAssembly.Module(load('../libs/MetrologicalCBORValidator/rust/second-opinion/target/second-opinion/second-opinion.wasm'));
const corpus = JSON.parse(load('../vectors/cose-x509-corpus.json'));
const { cases } = JSON.parse(load('../vectors/cose-x509-messages.json'));

const ids = [
    'thumbprint-labelled-with-sha-256',
    'a-meter-whose-key-usage-sets-an-unused-bit',
    'a-meter-whose-key-usage-has-a-trailing-zero-bit',
    'a-meter-whose-key-usage-has-a-trailing-zero-octet',
];

for (const id of ids) {
    const row = cases.find(c => c.id === id);
    assert.ok(row, id);
    test(row.id, () => {
        const question = {
            document: new Uint8Array(Buffer.from(row.message, 'hex')),
            payload: null,
            keys: readVerificationKey(row.trustAnchors.map(id => corpus.certificates[id]).join('\n\n')).keys,
            at: new Date(corpus.validateAt),
            maxDepth: 64,
        };
        for (const result of [askTypeScript(question), askRust(wasm, question)]) {
            assert.equal(result.error, undefined);
            const [signature] = result.signatures;
            assert.equal(signature.state, 'checked');
            assert.equal(signature.certificate, row.expected === 'accept' ? 'confirmed' : 'unreadable');
            assert.equal(signature.trust, row.expected === 'accept' ? 'trusted' : 'none');
        }
    });
}
