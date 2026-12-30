import { X509Certificate } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import { CoseKey, curveByName } from '../libs/MetrologicalCBORValidator/node_modules/@vanaheimr/cose/dist/index.js';
import { handleRequest } from '../libs/MetrologicalCBORValidator/src/worker.ts';
import { buildExamples } from '../libs/MetrologicalCBORValidator/src/examples.ts';
import { signatureStatus } from '../libs/MetrologicalCBORValidator/src/report.ts';
import { authorKey, changed, counterKey, countersigned, envelope, message, signed,
         withCounterCertificate } from './validator-fixtures.mjs';

const reading = '(1234.567 ±12.3) kWh, k=2, p=0.95, dist=normal';
const unchecked = 'WARN_COSE_SIGNATURE_UNCHECKED';
const failure = role => role === 'encrypt' ? 'ERR_COSE_DECRYPT' : 'ERR_COSE_SIGNATURE';
const roleOf = c => c.shape.startsWith('mac') ? 'mac' : 'encrypt';
const entry = (role, status = 'verified', path = '$', trust = null) => ({ role, status, path, trust });
const signature = (path, status, trust) => entry('signature', status, path, trust);

export function checkValidatorCose({ vectors, corpus, baseRequest, record, checkReportSchema }) {
    // A worker exception, missing check or wrong diagnostic cannot stand in for
    // authentication failure. Check both the worker and the public export.
    function check(suite, id, request, entries, {
        kind = 'ok', code, path = '$', detached = false, coversAad, readings = [], preview,
        unsorted = false, certificate, klass = 'normative',
    } = {}) {
        const res = handleRequest({ ...baseRequest, ...request });
        const detachedBytes = request.payload?.length ?? null;
        const aadBytes = request.externalAad?.length ?? null;
        const report = checkReportSchema(suite, id, 'decode', res, detachedBytes, aadBytes);
        const doc = report.document;
        if ('error' in res || !doc) {
            record(suite, id, false, 'Worker did not return a decoded document');
            return;
        }
        const observed = res.signatures.map(s => entry(s.role ?? 'signature', signatureStatus(s), s.path, s.trust));
        const diagnostics = res.diagnostics.map(d => [d.code, d.path]);
        const expected = code ? [[code, path]] : [];
        if (unsorted) expected.push(['ERR_CBOR_UNSORTED_KEYS', null]);
        const problems = [];
        if (res.verdict.kind !== kind || report.verdict.kind !== kind) problems.push('verdict');
        if (!isDeepStrictEqual(observed, entries)) problems.push('worker checks');
        if (!isDeepStrictEqual(diagnostics, expected) || !isDeepStrictEqual(report.diagnostics, res.diagnostics))
            problems.push('diagnostics');
        if (doc.signatures.length !== entries.length || entries.some((e, i) => {
            const s = doc.signatures[i];
            return s.path !== e.path || s.status !== e.status || s.trust !== e.trust ||
                s.detached !== detached || Boolean(res.signatures[i]?.detached) !== detached;
        })) problems.push('exported checks');
        if (doc.keyError !== null || doc.detachedPayloadBytes !== detachedBytes || doc.externalAadBytes !== aadBytes ||
            res.signatures[0]?.coversAad !== coversAad) problems.push('key, detached data or external AAD');
        if (![res.readings, doc.readings].every(list => list.length === readings.length &&
            list.every((r, i) => r.ok && r.text === readings[i]))) problems.push('readings');
        if (preview && !doc.signatures[0]?.checks.some(line => line.text.includes('"' + preview + '"')))
            problems.push('decrypted text');
        if (certificate) {
            const chain = res.signatures[1]?.certificates;
            const time = doc.certificateTime;
            // An unanchored certificate is inspected, but no path validation took place.
            const timeOk = entries[1].trust === 'unchecked' ? time === null
                : time?.source === 'chosen' && Date.parse(time.at) === request.validationTime;
            const validAtCheck = Date.parse(certificate.validFrom) <= request.validationTime &&
                request.validationTime <= Date.parse(certificate.validTo);
            if (chain?.length !== 1 || chain[0].fingerprintSha256 !== certificate.fingerprint256 ||
                chain[0].validAtCheck !== validAtCheck || !timeOk ||
                JSON.stringify(doc).includes('BEGIN CERTIFICATE')) problems.push('certificate inspection');
        }
        const detail = [res.verdict.kind, ...observed.map(s => `${s.path} ${s.role} ${s.status}`),
            ...diagnostics.map(([code]) => code)].join(' · ');
        record(suite, id, problems.length === 0, problems.length ? problems.join(', ') + ' — ' + detail : detail, klass);
    }

    // RFC 9052 §§5–6. Supply one recipient at a time, including the second
    // key-wrap recipient. Disabled decryption must never disclose inner readings.
    const targets = new Map();
    for (const suite of ['cose-mac0', 'cose-encrypt']) {
        for (const c of vectors[suite]) {
            const role = roleOf(c);
            const decrypt = role === 'encrypt';
            const env = envelope(c);
            const input = {
                text: message(env).toString('hex'), keyText: env.keys[0].correct,
                payload: c.detached ? env.payload : null,
                externalAad: c.externalAad ? Buffer.from(c.externalAad, 'hex') : null,
            };
            const run = (suffix, options, status, extra = {}) => check(suite, c.id + suffix,
                { ...input, decrypt, ...options }, status ? [entry(role, status)] : [],
                { detached: !!c.detached, ...extra });
            if (c.tagged === false) {
                // Only four-item arrays are identified by the validator's untagged heuristic.
                run(':detection', {}, null, decrypt ? { klass: 'survey' } : { kind: 'warn', code: 'WARN_COSE_UNTAGGED' });
                continue;
            }
            const refused = { kind: 'error', code: failure(role) };
            if (c.expected === 'reject') {
                run('', {}, 'failed', refused);
                continue;
            }
            const measured = c.id.endsWith('-metrological-reading');
            const success = {
                coversAad: c.externalAad ? true : undefined,
                readings: measured ? [reading] : [],
                preview: decrypt && !measured ? Buffer.from(c.payload, 'hex').toString() : undefined,
            };
            for (const [i, key] of env.keys.entries()) {
                const suffix = i ? `:recipient-${i + 1}` : '';
                run(suffix, { keyText: key.correct }, 'verified', success);
                run(suffix + ':wrong-key', { keyText: key.wrong }, 'failed',
                    { ...refused, readings: decrypt ? [] : success.readings });
            }
            run(':no-key', { keyText: '' }, 'unchecked',
                { kind: 'warn', code: unchecked, readings: decrypt ? [] : success.readings });
            if (decrypt) check(suite, c.id + ':disabled', input, [entry(role, 'unchecked')],
                { kind: 'warn', code: 'WARN_COSE_NOT_CHECKED', detached: !!c.detached });
            if (c.detached) {
                run(':missing-detached', { payload: null }, 'unchecked', { kind: 'warn', code: unchecked });
                run(':changed-detached', { payload: changed(input.payload) }, 'failed', refused);
            }
            if (c.externalAad) {
                run(':missing-aad', { externalAad: null }, 'failed', refused);
                run(':changed-aad', { externalAad: changed(input.externalAad) }, 'failed', refused);
            }
            if (measured || c.id === 'mac-direct-recipient' || c.id === 'encrypt-direct-recipient') {
                const body = [...env.body];
                const index = decrypt ? 0 : 1;
                body[index] = changed(body[index]);
                run(':tampered', { text: message({ ...env, body }).toString('hex') }, 'failed',
                    { ...refused, readings: decrypt ? [] : success.readings });
                run(':uncovered-aad', { externalAad: Buffer.from([1]) }, 'verified',
                    { ...success, coversAad: false, kind: 'warn', code: 'WARN_COSE_EXTERNAL_AAD_NOT_COVERED' });
                targets.set(c.shape, { env, role, key: input.keyText, readings: success.readings });
            }
        }
    }

    // RFC 9053 §6.3. Use only complete, independently specified input bytes.
    // The supplied examples have non-deterministic map order even when valid.
    for (const c of vectors['cose-ecdh']) {
        const text = c.expectedMessage ?? c.message;
        if (!text) continue;
        const r = c.recipients[0];
        const key = CoseKey.fromPrivateScalar(curveByName(r.curve), Buffer.from(r.key, 'hex'),
            r.keyIdentifier ? { keyIdentifier: Buffer.from(r.keyIdentifier, 'hex') } : {});
        const keyText = [Buffer.from(key.toBytes()).toString('hex'), r.certificate].filter(Boolean).join('\n\n');
        const role = roleOf(c);
        const reject = c.expected === 'reject';
        check('cose-ecdh', c.id, { text, keyText, decrypt: true }, [entry(role, reject ? 'failed' : 'verified')], {
            kind: reject ? 'error' : 'warn', code: reject ? failure(role) : undefined, unsorted: true,
            preview: !reject && role === 'encrypt' ? Buffer.from(c.payload, 'hex').toString() : undefined,
        });
    }

    // RFC 8152 §4.4 and RFC 9338 §3.3. Alter only the countersignature.
    // The primary operation and any enclosing countersignature must stay valid.
    const payload = targets.get('mac0').env.payload;
    targets.set('sign1', { env: signed(payload), key: authorKey, role: 'signature', readings: [reading] });
    targets.set('sign', { env: signed(payload, true), key: authorKey, role: 'signature', readings: [reading] });
    const suite = 'validator-countersignatures';
    function exercise(name, label, options = {}) {
        const { env, role, key, readings } = targets.get(name);
        const primary = name === 'sign' ? '$.signatures[0]' : '$';
        const header = (options.signer ? primary : '$') + `[1][${label}]`;
        const path = options.nested ? header + '[1][11]' : header;
        const id = name + (options.signer ? '-signer' : options.nested ? '-nested' : '') + '-' + label;
        const outer = [entry(role, 'verified', primary)];
        if (options.nested) outer.push(signature(header, 'verified'));
        const request = { text: countersigned(env, label, options).toString('hex'), decrypt: true,
            keyText: key + '\n\n' + counterKey };
        check(suite, id, request, [...outer, signature(path, 'verified')], { readings });
        // A countersignature covers the ciphertext. No decryption key is needed.
        if (role === 'encrypt') check(suite, id + ':disabled', { text: request.text, keyText: counterKey },
            [entry(role, 'unchecked'), signature(path, 'verified')], { kind: 'warn', code: 'WARN_COSE_NOT_CHECKED' });
        const broken = countersigned(env, label, { ...options, corrupt: true });
        check(suite, id + ':tampered', { ...request, text: broken.toString('hex') },
            [...outer, signature(path, 'failed')], { readings, kind: 'error', code: 'ERR_COSE_SIGNATURE', path });
        if (!options.nested) check(suite, id + ':no-key', { ...request, keyText: key },
            [...outer, signature(path, 'unchecked')], { readings, kind: 'warn', code: unchecked, path });
    }
    for (const label of [7, 9, 11, 12]) {
        for (const name of targets.keys()) exercise(name, label);
        exercise('sign', label, { signer: true });
    }
    exercise('sign1', 11, { nested: true });

    const certificate = new X509Certificate(Buffer.from(corpus.certificates.edwardsMeter, 'hex'));
    for (const [id, status, trust, kind, code] of [
        ['trusted', 'verified', 'trusted', 'ok'],
        ['unprotected', 'verified', 'trusted', 'warn', 'WARN_COSE_CERTIFICATE_UNPROTECTED'],
        ['no-anchor', 'untrusted', 'unchecked', 'warn', 'WARN_COSE_TRUST_UNCHECKED'],
        ['expired', 'failed', 'failed', 'error', 'ERR_COSE_TRUST'],
    ]) {
        const path = '$[1][11]';
        const text = withCounterCertificate(targets.get('sign1').env, corpus, id !== 'unprotected').toString('hex');
        const keyText = id === 'no-anchor' ? authorKey : authorKey + '\n\n' + corpus.certificates.edwardsRoot;
        const validationTime = Date.parse(id === 'expired' ? '2050-01-01T00:00:00Z' : corpus.validateAt);
        check(suite, 'x5chain:' + id, { text, keyText, validationTime },
            [signature('$', 'verified'), signature(path, status, trust)], { kind, code, path, certificate, readings: [reading] });
    }

    // An encrypted signed reading becomes visible only after explicit opt-in.
    const wrapped = envelope({ ...vectors['cose-encrypt'].find(c => c.id === 'encrypt0-a128gcm'),
        iv: '000102030405060708090A0B', payload: message(targets.get('sign1').env).toString('hex') });
    const nested = { text: message(wrapped).toString('hex'), keyText: wrapped.keys[0].correct + '\n\n' + authorKey };
    check('validator-nested-record', 'encrypted-sign1:disabled', nested, [entry('encrypt', 'unchecked')],
        { kind: 'warn', code: 'WARN_COSE_NOT_CHECKED' });
    check('validator-nested-record', 'encrypted-sign1', { ...nested, decrypt: true },
        [entry('encrypt'), signature('$ » payload', 'verified')], { readings: [reading] });

    // Load the same lazy examples as the browser and verify their four displayed readings.
    const examples = buildExamples().decode;
    for (const [label, role] of [['COSE MAC', 'mac'], ['COSE encrypted', 'encrypt']]) {
        const example = examples.find(e => e.label.en === label);
        const request = { text: example.value, keyText: example.key };
        if (role === 'encrypt') check('validator-examples', 'encrypt:disabled', request,
            [entry(role, 'unchecked')], { kind: 'warn', code: 'WARN_COSE_NOT_CHECKED' });
        check('validator-examples', role, { ...request, decrypt: role === 'encrypt' }, [entry(role)],
            { readings: [reading, '16 A', '230.0 V', '21.5 °C'] });
    }
}
