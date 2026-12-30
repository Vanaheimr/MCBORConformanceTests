import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { askRust, askTypeScript } from '../libs/MetrologicalCBORValidator/src/opinion.ts';
import { readVerificationKey } from '../libs/MetrologicalCBORValidator/src/signatures.ts';
import { authorKey, counterKey, countersigned, envelope, message, signed, withCounterCertificate } from './validator-fixtures.mjs';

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

function answers(document, keyText, options) {
    const question = {
        document: Uint8Array.from(document), payload: null, keys: readVerificationKey(keyText).keys,
        at: new Date(corpus.validateAt), maxDepth: 64, ...options,
    };
    return [askTypeScript(question), askRust(wasm, question)];
}

const inputs = ['cose-mac0', 'cose-encrypt'].flatMap(s => JSON.parse(load(`../vectors/${s}.json`)).cases);
const reading = '(1234.567 ±12.3) kWh, k=2, p=0.95, dist=normal';
for (const id of ['mac0-metrological-reading', 'mac0-external-aad', 'mac0-detached', 'mac-key-wrap-rfc9052-c541',
                  'encrypt0-metrological-reading', 'encrypt0-external-aad', 'encrypt0-detached', 'encrypt-key-wrap']) {
    test(id + ' checks both engines against the vector', () => {
        const c = inputs.find(c => c.id === id);
        const env = envelope(c);
        const wire = message(env);
        const encrypted = c.shape.startsWith('encrypt');
        const plaintext = Buffer.from(c.payload, 'hex');
        const digest = createHash('sha256').update(plaintext).digest('hex');
        const options = {
            payload: c.detached ? Uint8Array.from(env.payload) : null,
            externalAad: c.externalAad ? Uint8Array.from(Buffer.from(c.externalAad, 'hex')) : null,
        };
        for (const correct of [true, false]) {
            const key = correct ? env.keys[0].correct : env.keys[0].wrong;
            for (const result of answers(wire, key, { ...options, decrypt: true })) {
                assert.equal(result.error, undefined);
                assert.equal(result.signatures.length, 1);
                const [operation] = result.signatures;
                assert.equal(operation.state, 'checked');
                assert.deepEqual(operation.keys, [correct]);
                assert.equal(operation.aad, correct && c.externalAad ? true : null);
                assert.equal(operation.plaintext ?? null, encrypted && correct ? digest : null);
                assert.deepEqual(result.readings, id.endsWith('reading') && (!encrypted || correct) ? [reading] : []);
            }
        }
        if (encrypted) for (const result of answers(wire, env.keys[0].correct, options)) {
            assert.deepEqual(result.signatures.map(s => s.state), ['not-decrypted']);
            assert.equal(result.signatures[0].plaintext ?? null, null);
            assert.deepEqual(result.readings, []);
        }
    });
}

const payload = inputs.find(c => c.id === 'mac0-metrological-reading').payload;
const target = signed(Buffer.from(payload, 'hex'));
for (const label of [7, 9, 11, 12]) {
    test(`countersignature label ${label} is checked separately by both engines`, () => {
        for (const corrupt of [false, true]) {
            const wire = countersigned(target, label, { corrupt });
            for (const result of answers(wire, authorKey + '\n\n' + counterKey)) {
                assert.equal(result.error, undefined);
                assert.deepEqual(result.signatures.map(s => s.state), ['checked', 'checked']);
                assert.deepEqual(result.signatures.map(s => s.keys), [[true, false], [false, !corrupt]]);
                assert.deepEqual(result.readings, [reading]);
            }
        }
    });
}

test('both engines distinguish the countersignature from trust in its certificate', () => {
    const keyText = authorKey + '\n\n' + corpus.certificates.edwardsRoot;
    for (const protect of [true, false]) {
        const wire = withCounterCertificate(target, corpus, protect);
        for (const [time, trust] of [[corpus.validateAt, 'trusted'], ['2050-01-01T00:00:00Z', 'untrusted']]) {
            for (const result of answers(wire, keyText, { at: new Date(time) })) {
                assert.equal(result.error, undefined);
                assert.deepEqual(result.signatures.map(s => s.state), ['checked', 'checked']);
                const [primary, counter] = result.signatures;
                assert.deepEqual(primary.keys, [true, false]);
                assert.equal(counter.certificate, 'confirmed');
                assert.equal(counter.trust, trust);
            }
        }
    }
});
