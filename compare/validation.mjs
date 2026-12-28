import Ajv from 'ajv';
import * as schemas from './schemas.mjs';

const ajv = new Ajv({ strict: true, strictRequired: false });

export function validate(schema, input, label) {
    if (!ajv.validate(schema, input))
        throw new Error(label + ': ' + ajv.errorsText(ajv.errors, { dataVar: label }));
}

export function validateSuite(name, input, corpus, cross = false) {
    const schemasByName = cross ? schemas.feeds : schemas.vectors;
    if (!Object.hasOwn(schemasByName, name))
        throw new Error('Unknown suite ' + name);
    validate(schemasByName[name], input, name);

    const ids = new Set();
    for (const c of input.cases) {
        const key = name + ':' + c.id;
        if (ids.has(c.id)) throw new Error('Duplicate case ' + key);
        ids.add(c.id);

        for (const ref of [...(c.chain ?? []), ...(c.trustAnchors ?? []), c.thumbprintOf, c.signer, c.countersignature?.signer]) {
            if (ref !== undefined && !Object.hasOwn(corpus.certificates, ref))
                throw new Error(key + ': unknown certificate ' + ref);
        }
        if (c.signer && !Object.hasOwn(corpus.privateKeys, c.signer))
            throw new Error(key + ': missing signing key ' + c.signer);
        if (c.direction && c.expect === 'accept' && (c.direction === 'read' ? c.expected : c.expectedJson) === undefined)
            throw new Error(key + ': missing expected conversion');
        if (name === 'json-limits' && (c.expect === 'accept'
            ? c.expectedJson?.length !== c.maxOutputLength : c.expectedJson !== undefined))
            throw new Error(key + ': expected JSON must match the exact UTF-16 budget for accepted cases only');
        if (c.pairBudgets) {
            if (c.shape !== 'sign') throw new Error(key + ': pair budgets require COSE_Sign');
            const probes = new Set();
            for (const probe of c.pairBudgets) {
                if (probes.has(probe.id)) throw new Error(key + ': duplicate pair budget ' + probe.id);
                probes.add(probe.id);
                if (probe.method === 'details') {
                    if (probe.keyOrder?.length !== probe.keys || probe.expected === 'verified')
                        throw new Error(key + ': invalid detail probe ' + probe.id);
                } else if (probe.keyOrder || probe.expected === 'matrix' || !probe.keys ||
                           (probe.method === 'all' && probe.keys !== 2)) {
                    throw new Error(key + ': invalid verification probe ' + probe.id);
                }
            }
        }
        if (['sign', 'countersign'].includes(c.shape) && (!c.algorithm2 || !c.keyD2))
            throw new Error(key + ': missing second signer');
        if (['encrypt', 'mac'].includes(c.shape) && !c.recipients)
            throw new Error(key + ': missing recipients');
        if (name === 'cose-ecdh' && c.expected === 'reject' && !c.message)
            throw new Error(key + ': missing rejection input');
    }
    return input.cases;
}

// Requirements come from the input, including a runner's deliberate extra
// capabilities. A shared omission would be invisible in a pairwise diff.
function requiredChecks(suite, c, impl, checks) {
    if (impl === 'arbiter') return ['der'];
    const certificate = c.recipients?.[0]?.certificate;
    switch (suite) {
        case 'coverage-factors':
        case 'values':
            return ['decode', 'reencode', 'format',
                    ...(impl === 'typescript' ? ['formatAscii'] : []),
                    ...(c.text === undefined ? [] : ['parse']),
                    ...(c.parseTexts ?? []).map((_, i) => 'parse:' + i)];
        case 'values-invalid': return [c.hex === undefined ? 'parse' : 'decode'];
        case 'cbor-robustness': return ['decode'];
        case 'default-encoding': return ['defaultEncoding'];
        case 'default-readings': return ['defaultReadings'];
        case 'parse-texts': return ['parse'];
        case 'json-limits': return ['toJson'];
        case 'json-to-cbor': return ['toCbor'];
        case 'documents':
        case 'json-tags':
        case 'json-escapes':
            if (c.direction === 'read') return ['toCbor'];
            return checks.toJson?.status === 'ok' ? ['toJson', 'roundtrip'] : ['toJson'];
        case 'cose-limits': return ['parse:wire', 'parse:decoded'];
        case 'cose-sign':
            return ['message', 'thumbprint', 'signature', 'toBeSigned',
                    ...(['sign', 'countersign'].includes(c.shape) ? ['thumbprint2', 'signature2', 'toBeSigned2'] : [])];
        case 'cose-crit': return checks.message?.status === 'ok' ? ['message', 'verify'] : ['message'];
        case 'cose-mac0': return ['toBeMaced', 'tag', 'message', 'thumbprint'];
        case 'cose-decrypt': return certificate ? ['open', 'openWithoutCertificate'] : ['open'];
        case 'cose-encrypt': return ['toBeEncrypted', 'ciphertext', 'message', ...(c.recipients ? ['recipient0'] : [])];
        case 'cose-ecdh':
            if (c.expected === 'reject') return certificate ? ['open', 'openWithoutCertificate'] : ['open'];
            return ['secret', 'kdfContext', 'toBeEncrypted', 'ciphertext', 'message', 'recipient0',
                    ...(c.recipients[0].algorithm.includes('HKDF') ? ['agreedKey'] : []),
                    ...(certificate ? ['thumbprint', 'certificateKey'] : [])];
        case 'cose-x509': return ['message', 'thumbprint', 'subject', 'validate'];
        case 'cose-x509-messages': return c.countersignature ? ['validate', 'countersignature'] : ['validate'];
        case 'cose-x509-validate': return ['validate'];
        case 'cose-x509-signers': return c.verdicts.map((_, i) => 'validate:' + i);
        case 'cose-verify': return ['verify', ...(c.pairBudgets ?? []).map(p => 'pairs:' + p.id)];
        case 'cose-primitives': return [c.operation];
        case 'cose-sign1-messages':
        case 'cose-mac0-verify': return ['verify'];
        default: throw new Error('No check definitions for ' + suite);
    }
}

function requiredFields(suite, check, result) {
    if (check.startsWith('pairs:')) return result.matrix ? ['matrix'] : ['verified'];
    if (suite === 'cose-limits') return [];
    if (check === 'decode' && suite !== 'cbor-robustness') return [];
    if (check === 'der') return ['verified', 'certificates'];
    if (check.startsWith('validate:')) return ['verified'];
    if (['verify', 'validate', 'certificateKey', 'open', 'openWithoutCertificate', 'countersignature'].includes(check))
        return ['verified'];
    if (check === 'toJson') return ['json'];
    if (['format', 'formatAscii', 'subject'].includes(check)) return ['text'];
    return ['hex'];
}

export function validateRecording(impl, suites, recording, expectedHashes) {
    validate(schemas.recording, recording, impl);
    if (recording.runner !== impl) throw new Error('Expected runner ' + impl);
    if (recording.inputSha256.length !== expectedHashes.length ||
        expectedHashes.some((hash, i) => recording.inputSha256[i] !== hash))
        throw new Error(impl + ': runner input hash mismatch');
    const extra = new Set(Object.keys(recording.results));
    const issues = [];
    for (const [suite, cases] of Object.entries(suites)) {
        for (const c of cases) {
            const key = suite + ':' + c.id;
            const checks = recording.results[key];
            if (!extra.delete(key)) {
                issues.push('missing case ' + key);
                continue;
            }
            // A stopped adapter is an explicit normative failure in the report.
            if (checks.runner?.status === 'error') continue;
            const names = requiredChecks(suite, c, impl, checks);
            for (const name of names) {
                const check = checks[name];
                if (!check) issues.push('missing check ' + key + '/' + name);
                else if (check.status === 'rejected') {
                    const phase = name.startsWith('parse:') ? 'parse'
                                : name === 'roundtrip' ? 'toCbor'
                                : name === 'message' && suite === 'cose-crit' ? 'sign'
                                : name;
                    if (check.phase !== phase) issues.push('wrong rejection phase ' + key + '/' + name);
                }
                else if (check.status === 'ok') {
                    for (const field of requiredFields(suite, name, check))
                        if (!Object.hasOwn(check, field)) issues.push('missing ' + key + '/' + name + '.' + field);
                }
            }
            for (const name of Object.keys(checks))
                if (!names.includes(name)) issues.push('unexpected check ' + key + '/' + name);
        }
    }
    for (const key of extra) issues.push('unexpected case ' + key);
    if (issues.length) throw new Error(impl + ': ' + issues.join('\n'));
    return recording;
}
