// Draft-07 schemas. Keep the shared fields in one place for the phase-one
// suites and the cross-feed suites, which carry the same cryptographic data.
const string = { type: 'string' };
const name = { type: 'string', minLength: 1 };
const id = { type: 'string', pattern: '^[A-Za-z0-9._-]+$' };
const bool = { type: 'boolean' };
const integer = { type: 'integer' };
const count = { type: 'integer', minimum: 0 };
const hex = { type: 'string', pattern: '^(?:[0-9A-Fa-f]{2})+$' };
const bytes = { ...hex, pattern: '^(?:[0-9A-Fa-f]{2})*$' };
const klass = { enum: ['normative', 'survey'] };
const expected = { enum: ['accept', 'reject'] };
const list = (items, minItems = 0) => ({ type: 'array', items, minItems });
const map = additionalProperties => ({ type: 'object', additionalProperties });
const object = (required, properties) => ({
    type: 'object', additionalProperties: false, properties,
    required: required.split(' ').filter(Boolean),
});
const rsa = object('n e d p q dP dQ qInv', {
    n: hex, e: hex, d: hex, p: hex, q: hex, dP: hex, dQ: hex, qInv: hex,
    other: list(object('r_i d_i t_i', { r_i: hex, d_i: hex, t_i: hex })),
});
const party = object('', { identity: bytes, nonce: { anyOf: [integer, bytes] }, other: bytes });
const recipient = object('algorithm key', {
    algorithm: name, curve: name, key: hex, ephemeral: hex, keyIdentifier: bytes,
    certificate: hex, salt: bytes, partyU: party, partyV: party,
});
const messageFields = {
    algorithm: name, keyIdentifier: bytes,
    payload: bytes, tagged: bool, detached: bool, externalAad: bytes,
};
const mac = { ...messageFields, shape: { const: 'mac0' }, key: hex };
const pairBudget = object('id method keys expected', {
    id, method: { enum: ['all', 'threshold', 'details'] },
    keys: { ...count, maximum: 2049 },
    keyOrder: { ...list({ enum: [0, 1] }), maxItems: 2049 },
    maximum: { ...count, maximum: 2147483647 },
    expected: { enum: ['verified', 'matrix', 'limit'] },
});
const sign = {
    pairBudgets: list(pairBudget, 1),
    ...messageFields, shape: { enum: ['sign1', 'sign1-app-algorithm', 'sign', 'countersign'] },
    curve: name, keyD: hex, keyRsa: rsa, algorithm2: name, curve2: name,
    keyD2: hex, keyIdentifier2: bytes,
};
const encryption = {
    shape: { enum: ['encrypt', 'encrypt0', 'mac'] }, algorithm: name, key: hex, iv: hex,
    payload: bytes, expectedMessage: hex, externalAad: bytes, detached: bool,
    tagged: bool, partialIv: hex, expected, crit: list(integer),
    recipients: list(recipient, 1), expectedTag: hex, expectedWrapped: hex,
};
const ecdh = {
    ...encryption, expectedSecret: hex, expectedContext: hex, expectedKey: hex,
    secretLength: count, secretLeadsWithZero: bool, computedBy: name,
    expectedThumbprint: hex, message: hex,
};
const chain = {
    signer: id, chain: list(id), trustAnchors: list(id), payload: bytes, expected,
    thumbprintOf: id, thumbprintAlgorithm: integer, critical: bool,
};
const common = { id, description: string, reason: string, source: string, class: klass };
const vector = (required, fields) => object('id ' + required, { ...common, ...fields });
const signed = (cross = false) => ({
    ...vector('class shape algorithm payload' + (cross ? ' message' : ''), cross ? { ...sign, message: hex } : sign),
    oneOf: [{ required: ['keyD'] }, { required: ['keyRsa'] }],
});
const suites = {
    'coverage-factors': vector('hex text', {
        hex, text: string, textHex: hex,
        parseTexts: list(object('text expect', { text: string, expect: { const: 'accept' } })),
    }),
    values: vector('hex text', {
        hex, text: string, canonicalHex: hex, canonicalHexClass: klass, textClass: klass,
        parseTexts: list(object('text expect', { text: string, expect: { enum: ['accept', 'reject', 'survey'] }, hex })),
    }),
    'values-invalid': {
        ...vector('reason', { hex, text: string, expect: { enum: ['reject', 'survey'] } }),
        oneOf: [{ required: ['hex'] }, { required: ['text'] }],
    },
    documents: { oneOf: [
        vector('cborHex json roundtrip', {
            cborHex: hex, json: string, jsonClass: klass, roundtrip: bool, roundtripHex: hex,
        }),
        vector('cborHex expectToJsonError', { cborHex: hex, expectToJsonError: { const: true } }),
    ] },
    'json-to-cbor': vector('json cborHex', { json: string, cborHex: hex }),
    'cbor-robustness': vector('class hex expect', { hex, expect: expected }),
    'default-encoding': vector('text expected', { text: string, expected: hex }),
    'default-readings': vector('class json expected', { json: string, expected: hex }),
    'json-limits': vector('class cborHex maxOutputLength expect', {
        class: { const: 'normative' }, cborHex: hex, maxOutputLength: { ...count, maximum: 2147483647 },
        expect: expected, expectedJson: string,
    }),
    'json-tags': vector('class direction expect cborHex', {
        direction: { const: 'write' }, expect: expected, cborHex: hex, expectedJson: string,
    }),
    'json-escapes': { oneOf: [
        vector('class direction expect json', { direction: { const: 'read' }, expect: expected, json: string, expected: hex }),
        vector('class direction expect cborHex', {
            direction: { const: 'write' }, expect: { const: 'accept' }, cborHex: hex, expectedJson: string,
        }),
    ] },
    'cose-limits': vector('class parser message limit maximum expected', {
        parser: { enum: ['sign1', 'sign', 'encrypt'] }, message: hex,
        limit: { enum: ['maxMessageBytes', 'maxStringBytes', 'maxDepth', 'maxItems', 'maxSignatures', 'maxRecipients', 'maxRecipientDepth'] },
        maximum: { ...count, maximum: 2147483647 }, expected, decodedExpected: expected,
    }),
    'cose-sign': signed(),
    'cose-crit': vector('class algorithm curve keyD payload crit expected', {
        algorithm: name, curve: name, keyD: hex, payload: bytes, crit: list(integer), expected,
        protectedExtra: list({ ...list(integer, 2), maxItems: 2 }), critUnprotected: bool,
    }),
    'cose-mac0': vector('class shape algorithm key payload', mac),
    'cose-encrypt': vector('class shape algorithm key payload', encryption),
    'cose-ecdh': vector('class shape algorithm payload recipients', ecdh),
    'cose-sign1-messages': vector('class message algorithm curve publicKey expected', {
        message: hex, algorithm: name, curve: name, publicKey: hex, expected,
    }),
    'cose-x509': vector('class signer chain trustAnchors payload expected', chain),
    'cose-x509-messages': vector('class message trustAnchors expected certificates der', {
        message: hex, trustAnchors: list(id), expected, certificates: count, der: bool,
        thumbprintAlgorithm: string, computedBy: name, encoding: string, thumbprintOver: string,
        headers: string, parameters: string, keyType: string, authority: string, constraint: string,
        chainLength: string, maxCertificates: { ...count, maximum: 2147483647 }, expectedAlgorithm: name,
        requireProtectedCertificate: bool,
        anchorCertificates: list(hex),
        countersignature: object('label signer expected class', {
            label: integer, signer: id, expected: { enum: ['verifies', 'refuses'] }, class: klass,
        }),
    }),
    'cose-x509-signers': vector('class message trustAnchors verdicts carries', {
        message: hex, trustAnchors: list(id), verdicts: list(expected, 1), carries: name, computedBy: name,
        requireProtectedCertificate: bool,
    }),
};
const cross = {
    'json-to-cbor': vector('json', { json: string }),
    'parse-texts': vector('text', { text: string }),
    'cose-verify': signed(true),
    // Generated by wycheproof.mjs from published vectors.
    'cose-primitives': { oneOf: [
        vector('operation algorithm key message signature', { operation: { const: 'verify' }, algorithm: name, key: hex, message: bytes, signature: bytes }),
        vector('operation algorithm key message', { operation: { const: 'sign' }, algorithm: name, key: hex, message: bytes }),
        vector('operation key peerKey', { operation: { const: 'agree' }, key: hex, peerKey: hex }),
    ] },
    'cose-mac0-verify': vector('class shape algorithm key payload message', { ...mac, message: hex }),
    'cose-decrypt': vector('class shape algorithm payload message detachedCiphertext', {
        ...ecdh, detachedCiphertext: bytes,
    }),
    'cose-x509-validate': vector('class signer chain trustAnchors payload expected message', { ...chain, message: hex }),
};

function envelopes(definitions, minimum) {
    return Object.fromEntries(Object.entries(definitions).map(([suite, item]) => [
        suite, object('suite cases', { suite: { const: suite }, description: string, cases: list(item, minimum) }),
    ]));
}
export const vectors = envelopes(suites, 1);
export const feeds = envelopes(cross, 0);
export const corpus = object('certificates privateKeys issuerKeys validateAt', {
    description: string, validateAt: name, certificates: map(hex),
    privateKeys: map(object('algorithm', { algorithm: name, curve: name, keyD: hex, keyRsa: rsa })),
    issuerKeys: map(object('keyRsa', { keyRsa: rsa })),
});

const signatureRow = object('signatureIndex results', {
    signatureIndex: count,
    results: list(object('keyIndex verified reason', {
        keyIndex: count, verified: bool, reason: { anyOf: [name, { type: 'null' }] },
    })),
});
const check = { oneOf: [
    object('status matrix', { status: { const: 'ok' }, matrix: list(signatureRow) }),
    object('status', {
        status: { const: 'ok' }, hex: bytes, text: string, json: string, verified: bool, reason: string, certificates: count,
    }),
    object('status phase message', {
        status: { const: 'rejected' }, phase: { enum: ['decode', 'parse', 'toJson', 'toCbor', 'sign', 'open', 'agree'] },
        message: string, code: name,
    }),
    object('status message', { status: { const: 'error' }, message: string }),
] };
export const protocolVersion = 1;
const sha256 = { type: 'string', pattern: '^[a-f0-9]{64}$' };
export const recording = object('protocolVersion inputSha256 runner implementation version results', {
    protocolVersion: { const: protocolVersion }, inputSha256: list(sha256, 1),
    runner: { enum: ['csharp', 'typescript', 'python', 'rust', 'go', 'arbiter'] }, implementation: name, version: name, runtime: name, results: map(map(check)),
});
const impl = { enum: [
    'csharp', 'typescript', 'python', 'rust', 'go', 'arbiter',
    'csharp↔typescript', 'csharp↔typescript↔rust', 'csharp↔typescript↔python', 'csharp↔typescript↔go',
    'csharp↔typescript↔python↔rust', 'csharp↔typescript↔python↔rust↔go',
] };
export const manifest = object('protocolVersion profile repositories runtime inputs recordings', {
    protocolVersion: { const: protocolVersion }, profile: { enum: ['all', 'mcbor', 'json', 'cose', 'x509'] },
    repositories: map(object('commit dirty', {
        commit: { anyOf: [{ type: 'null' }, { type: 'string', pattern: '^[a-f0-9]{40,64}$' }] },
        dirty: { anyOf: [bool, { type: 'null' }] },
    })),
    runtime: object('node dotnet platform arch', { node: name, dotnet: name, platform: name, arch: name }),
    inputs: map(sha256), recordings: map(sha256),
});
export const report = object('metadata verdicts divergences arbiterDisagreements', {
    metadata: manifest,
    verdicts: list(object('caseId check impl klass outcome pass detail', {
        caseId: name, suite: name, check: name, impl, klass, outcome: { enum: ['pass', 'fail', 'info'] }, pass: bool, detail: string,
    }), 1),
    divergences: list(object('key check csharp typescript', {
        key: name, check: name, csharp: string, typescript: string, python: string, rust: string, go: string, tsAscii: string,
    })),
    arbiterDisagreements: list(object('key impl detail', { key: name, impl, detail: string })),
});
