import { parseArgs } from 'node:util';
import { join } from 'node:path';
import { readFileSync, readdirSync } from 'node:fs';
import * as schemas from './schemas.mjs';
import { validate, validateSuite } from './validation.mjs';

export const groups = {
    mcbor: ['values', 'coverage-factors', 'values-invalid', 'default-encoding', 'cbor-robustness'],
    json: ['documents', 'json-to-cbor', 'default-readings', 'json-tags', 'json-escapes', 'json-limits'],
    cose: ['cose-limits', 'cose-sign', 'cose-crit', 'cose-mac0', 'cose-encrypt', 'cose-ecdh', 'cose-sign1-messages'],
    x509: ['cose-x509', 'cose-x509-messages', 'cose-x509-signers'],
};

export function options(args) {
    const { values } = parseArgs({ args, options: {
        profile: { type: 'string', default: 'all' },
        release: { type: 'string' },
        mutations: { type: 'boolean' },
        'skip-run': { type: 'boolean' },
        offline: { type: 'boolean' },
        help: { type: 'boolean', short: 'h' },
    } });
    const profile = values.profile;
    if (profile !== 'all' && !Object.hasOwn(groups, profile))
        throw new Error('Unknown profile ' + profile + '. Choose all, mcbor, json, cose or x509.');
    if (values.mutations && (profile !== 'all' || !values['skip-run']))
        throw new Error('Mutation testing requires a full --skip-run replay');
    const profiles = profile === 'all' ? Object.keys(groups) : [profile];
    if (values.release !== undefined && (!values.release || profile !== 'all' || values['skip-run'] || values.offline))
        throw new Error('A release requires a fresh full run with registry access');
    return { profile, profiles, release: values.release, mutations: values.mutations, skipRun: values['skip-run'], offline: values.offline, help: values.help };
}

export function resultsDirectory(root, profile) {
    return profile === 'all' ? join(root, 'results') : join(root, 'results', profile);
}

const annex = new Set(['values', 'values-invalid', 'documents', 'json-to-cbor']);
export const corpusName = 'cose-x509-corpus.json';
export const load = path => JSON.parse(readFileSync(path, 'utf8'));

export function loadVectors(root, profiles) {
    const spec = join(root, 'libs', 'specification', 'MetrologicalCBOR', 'test-vectors');
    const local = join(root, 'vectors');
    const names = profiles.flatMap(profile => groups[profile]);
    const files = Object.fromEntries(names.map(name => [name, join(annex.has(name) ? spec : local, name + '.json')]));
    const inputs = Object.values(files);
    let corpus;
    if (profiles.includes('x509')) {
        const path = join(local, corpusName);
        inputs.push(path);
        corpus = load(path);
        validate(schemas.corpus, corpus, corpusName);
    }
    // A full run also checks for new suites without a profile or schema.
    if (profiles.length === Object.keys(groups).length) {
        for (const dir of [spec, local])
            for (const file of readdirSync(dir))
                if (/\.json$/i.test(file) && !inputs.includes(join(dir, file)))
                    throw new Error('Unregistered vector file ' + file);
    }
    const vectors = {};
    for (const [suite, path] of Object.entries(files))
        vectors[suite] = validateSuite(suite, load(path), corpus);
    return { files, inputs, corpus, vectors };
}
