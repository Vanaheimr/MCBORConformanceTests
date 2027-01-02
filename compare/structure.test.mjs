import { test } from 'node:test';
import assert from 'node:assert/strict';
import { structure } from './dashboard/structure.mjs';
import { difference, inspection, sources } from './dashboard/inspection.mjs';
import { examples } from './dashboard/vectors.mjs';
import { readers } from './dashboard/model.mjs';

const tree = (hex, parser) => structure(Buffer.from(hex, 'hex'), parser);
const spans = node => node.children.map(c => [c.start, c.length]);
const roles = node => node.children.map(c => c.role);

test('the symbolic unit and the canonical unit keep their original byte offsets', () => {
    const input = 'D9ACDC83C482201832614122';
    const canonical = 'D9ACDC83C4822018320422';
    assert.deepEqual(spans(tree(input).root.children[0]), [[4, 5], [9, 2], [11, 1]]);
    assert.deepEqual(spans(tree(canonical).root.children[0]), [[4, 5], [9, 1], [10, 1]]);
    assert.deepEqual(difference(input, canonical), { offset: 9, left: 2, right: 1 });
    assert.equal(difference(input, input), null);
    assert.deepEqual(difference('00AB', '00'), { offset: 1, left: 1, right: 0 });
    assert.deepEqual(difference('00AB', '00FFAB'), { offset: 1, left: 0, right: 1 });
});

test('one encoding can represent an explicit expectation and five separate observations', () => {
    const record = Object.fromEntries(Object.keys(readers).map(id => [id, { reencode: { hex: '01' } }]));
    const items = examples('values', { hex: '1801', canonicalHex: '01', textHex: '00' }, record);
    assert.equal(items.length, 3);
    const choices = sources(items);
    assert.deepEqual(choices.slice(0, 3).map(item => item.label), ['Input', 'Expected · reencode', 'Expected · parse']);
    for (const name of Object.values(readers))
        assert.equal(choices.find(item => item.label === name + ' · reencode').example, choices[1].example);
    const document = examples('documents', { cborHex: '01', roundtripHex: '02' }, {});
    assert.deepEqual(document[1].labels, ['Expected · roundtrip']);
});

test('indefinite containers, chunks, bignums and wider integers preserve wire lengths', () => {
    const { root } = tree('9F18175F41014102FFC241FFFF');
    assert.deepEqual(spans(root), [[1, 2], [3, 6], [9, 3]]);
    assert.deepEqual(spans(root.children[1]), [[4, 2], [6, 2]]);
    assert.deepEqual(spans(root.children[2]), [[10, 2]]);
    assert.equal(root.length, 13);
    assert.deepEqual(spans(tree('BF02010102FF').root), [[1, 1], [2, 1], [3, 1], [4, 1]]);
});

test('COSE headers and embedded CBOR use absolute offsets, signatures and ciphertext stay opaque', () => {
    const { root } = tree('D28443A10126A04281014101');
    const envelope = root.children[0];
    assert.deepEqual(roles(envelope), ['Protected', 'Unprotected', 'Payload', 'Signature']);
    assert.equal(envelope.children[0].children[0].children[1].role, 'Algorithm');
    assert.deepEqual(spans(envelope.children[0].children[0]), [[4, 1], [5, 1]]);
    assert.deepEqual(spans(envelope.children[2]), [[8, 2]]);
    assert.deepEqual(spans(envelope.children[3]), []);
    assert.deepEqual(spans(tree('D08340A04101').root.children[0].children[2]), []);
    assert.deepEqual(spans(tree('D818428101').root.children[0]), [[3, 2]]);
    assert.deepEqual(spans(tree('8440A042010240', 'sign1').root.children[2]), []);
    const [untagged] = examples('cose-mac0', { shape: 'mac0', message: '8440A04040' }, {});
    assert.deepEqual(roles(untagged.root), ['Protected', 'Unprotected', 'Payload', 'MAC']);
    const counter = tree('D28440A10B8340A0404040').root.children[0].children[1].children[1];
    assert.deepEqual(roles(counter), ['Protected', 'Unprotected', 'Signature']);
    assert.deepEqual(roles(tree('D8628440A040818340A040').root.children[0].children[3].children[0]),
        ['Protected', 'Unprotected', 'Signature']);
    assert.deepEqual(roles(tree('D8608440A040818340A040').root.children[0].children[3].children[0]),
        ['Protected', 'Unprotected', 'Ciphertext']);
});

test('incomplete or oversized encodings keep a bounded fallback and cannot inject markup', () => {
    assert.match(tree('6180').error, /INVALID_UTF8.*byte 1/);
    assert.match(tree('8201').error, /UNEXPECTED_END/);
    assert.match(tree('0102').error, /Trailing data at byte 1/);
    assert.match(tree('81'.repeat(50) + '01').error, /LIMIT/);
    assert.match(structure(new Uint8Array(131073)).error, /display limit/);
    const [left, right] = sources(examples('documents', { cborHex: '633C783E', roundtripHex: 'FF' }, {}));
    const html = inspection(left, right, value => String(value).replaceAll('<', '&lt;'));
    assert.doesNotMatch(html, /<x>/);
    assert.match(html, /Structure unavailable/);
    assert.match(html, /&lt;x>/);
});
