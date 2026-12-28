// Exercise MetrologicalCBORValidator against the shared conformance vectors
// and validate its exported version 1 JSON reports against its Draft 2020-12 schema.
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import Ajv2020 from 'ajv/dist/2020.js';
import { loadVectors, load, corpusName } from './profiles.mjs';
import { CoseKey, algorithmByName, curveByName } from '../libs/MetrologicalCBORValidator/node_modules/@vanaheimr/cose/dist/index.js';
import { bytesToHex, hexToBytes } from '../libs/MetrologicalCBORValidator/node_modules/@vanaheimr/metrological-cbor/dist/index.js';
import { handleRequest } from '../libs/MetrologicalCBORValidator/src/worker.ts';
import { isFailed, isVerified, validationReport } from '../libs/MetrologicalCBORValidator/src/report.ts';

const ISO_DATE_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;

function buildReportValidator(root) {
    const schemaPath = join(root, 'libs', 'MetrologicalCBORValidator', 'schemas', 'validation-report-v1.schema.json');
    const schema = JSON.parse(readFileSync(schemaPath, 'utf8'));
    const ajv = new Ajv2020({ allErrors: true, strict: false });
    ajv.addFormat('date-time', value => ISO_DATE_TIME.test(value) && !Number.isNaN(Date.parse(value)));
    return ajv.compile(schema);
}

function validatorVersions(root) {
    const pkg = JSON.parse(readFileSync(join(root, 'libs', 'MetrologicalCBORValidator', 'package.json'), 'utf8'));
    const mcborPkg = JSON.parse(readFileSync(join(root, 'libs', 'MetrologicalCBORValidator', 'node_modules', '@vanaheimr', 'metrological-cbor', 'package.json'), 'utf8'));
    const cosePkg = JSON.parse(readFileSync(join(root, 'libs', 'MetrologicalCBORValidator', 'node_modules', '@vanaheimr', 'cose', 'package.json'), 'utf8'));
    return {
        version: pkg.version,
        codec: mcborPkg.version,
        cose: cosePkg.version,
    };
}

const baseRequest = {
    mode: 'decode',
    text: '',
    keyText: '',
    binary: null,
    payload: null,
    detect: true,
    maxDepth: 64,
    maxKiB: 512,
};

function coseKeyHexFromPublicKey(algorithmName, curveName, publicKeyHex) {
    const algorithm = algorithmByName(algorithmName);
    const curve = curveByName(curveName);
    if (!algorithm || !curve) throw new Error(`Unknown algorithm '${algorithmName}' or curve '${curveName}'`);
    const bytes = hexToBytes(publicKeyHex);
    if (curve.name === 'Ed25519' || curve.name === 'Ed448') {
        const key = CoseKey.fromOkpPublicKey(curve, bytes, { algorithm });
        return bytesToHex(key.toBytes());
    }
    throw new Error(`Unsupported validator test public key curve: ${curveName}`);
}

export async function runValidatorConformance(root, { writeReports = true } = {}) {
    const { vectors } = loadVectors(root, ['mcbor', 'json', 'cose', 'x509']);
    const corpus = load(join(root, 'vectors', corpusName));
    const versions = validatorVersions(root);
    const validateReport = buildReportValidator(root);

    // Check certificate chains at the same instant as the four library runners, and
    // once more after every certificate of the corpus has expired.
    const validateAt = Date.parse(corpus.validateAt);
    const afterExpiry = Date.parse('2050-01-01T00:00:00Z');

    const checks = [];
    const suiteStats = {};

    function record(suite, caseId, pass, detail, klass = 'normative') {
        suiteStats[suite] ??= { pass: 0, fail: 0, info: 0 };
        const outcome = klass === 'survey' ? 'info' : (pass ? 'pass' : 'fail');
        suiteStats[suite][outcome]++;
        checks.push({ suite, caseId, klass, outcome, pass: Boolean(pass), detail });
    }

    function checkReportSchema(suite, caseId, mode, response, detachedBytes = null) {
        const rep = validationReport({ ...versions, mode, detachedBytes }, response);
        const valid = validateReport(rep);
        if (!valid) {
            const msg = (validateReport.errors ?? []).map(e => `${e.instancePath || '/'} ${e.message}`).join('; ');
            record(suite, `${caseId}:report-schema`, false, `Report failed Draft 2020-12 schema: ${msg}`);
        }
        return rep;
    }

    // The report has to name the chosen time wherever a chain was validated.
    function namesTime(report, at) {
        const time = report.document?.certificateTime;
        return time?.source === 'chosen' && Date.parse(time.at) === at;
    }

    // A chain accepted at validateAt has to be refused once its certificates have
    // expired. Without this, a validator that ignores the chosen time would pass.
    function recordExpired(suite, c, keyText, klass) {
        const res = handleRequest({ ...baseRequest, mode: 'decode', text: c.message, keyText, validationTime: afterExpiry });
        const report = checkReportSchema(suite, `${c.id}:expired`, 'decode', res);
        const ok = !('error' in res) && res.verdict.kind === 'error' && res.signatures.length >= 1 &&
            res.signatures.every(s => s.trust === undefined || s.trust === 'failed') &&
            res.signatures.some(s => s.trust === 'failed') && namesTime(report, afterExpiry);
        record(suite, `${c.id}:expired`, ok,
            'error' in res ? `error: ${res.error}` : `${res.verdict.kind}: ${res.verdict.message.en}`, klass);
    }

    // 1. values (CBOR decode + tag 44252 reading formatting + deterministic check + report schema)
    for (const c of vectors.values) {
        const res = handleRequest({ ...baseRequest, mode: 'decode', text: c.hex });
        checkReportSchema('values', c.id, 'decode', res);
        const ok = !('error' in res) && res.verdict.kind === 'ok' && res.strict === true &&
            res.comparison.identical === true && res.readings.length === 1 && res.readings[0].ok === true;
        record('values', c.id, ok,
            ok ? `ok: ${res.readings[0].text}` : `unexpected: ${'error' in res ? res.error : res.verdict.message.en}`);
        if (ok && (c.textClass ?? 'normative') === 'normative') {
            const textMatches = res.readings[0].text === c.text;
            record('values', `${c.id}:text`, textMatches,
                textMatches ? res.readings[0].text : `got "${res.readings[0].text}", expected "${c.text}"`);
        }
    }

    // 2. coverage-factors (decode preserves CBOR, formats canonical text with unity k=1 omitted, notes u=U/k)
    for (const c of vectors['coverage-factors']) {
        const res = handleRequest({ ...baseRequest, mode: 'decode', text: c.hex });
        checkReportSchema('coverage-factors', c.id, 'decode', res);
        const ok = !('error' in res) && res.verdict.kind === 'ok' &&
            res.readings.length === 1 && res.readings[0].ok === true && res.readings[0].text === c.text;
        record('coverage-factors', c.id, ok,
            ok ? `ok: ${res.readings[0].text}${res.readings[0].note ? ' (' + res.readings[0].note + ')' : ''}`
               : `got "${'error' in res ? res.error : res.readings[0]?.text}", expected "${c.text}"`);
    }

    // 3. values-invalid (CBOR-carrying cases must not produce a valid tag-44252 reading)
    for (const c of vectors['values-invalid']) {
        if (!c.hex) continue; // Standalone text-only inputs are outside the validator's CBOR/JSON UI
        const klass = c.expect === 'survey' ? 'survey' : (c.class ?? 'normative');
        const res = handleRequest({ ...baseRequest, mode: 'decode', text: c.hex });
        checkReportSchema('values-invalid', c.id, 'decode', res);
        const rejected = ('error' in res) ||
            (res.verdict.kind !== 'ok' && res.diagnostics.length > 0) ||
            (c.id === 'untagged-array' && res.readings.length === 0);
        record('values-invalid', c.id, rejected,
            'error' in res ? `error: ${res.error}` : `${res.verdict.kind} (readings=${res.readings.length}): ${res.verdict.message.en}`, klass);
    }

    // 4. cbor-robustness (CBOR decode handling of malformed and non-deterministic encodings)
    for (const c of vectors['cbor-robustness']) {
        const klass = c.class ?? 'normative';
        const res = handleRequest({ ...baseRequest, mode: 'decode', text: c.hex });
        checkReportSchema('cbor-robustness', c.id, 'decode', res);
        const pass = c.expect === 'reject'
            ? ('error' in res || res.verdict.kind === 'error' || res.strict === false)
            : !('error' in res);
        record('cbor-robustness', c.id, pass,
            'error' in res ? `rejected: ${res.error}` : `decoded (strict=${res.strict}, verdict=${res.verdict.kind})`, klass);
    }

    // 5. documents (CBOR -> JSON rendering, including extended rendering fallback)
    for (const c of vectors.documents) {
        const res = handleRequest({ ...baseRequest, mode: 'decode', text: c.cborHex });
        checkReportSchema('documents', c.id, 'decode', res);
        if (c.expectToJsonError) {
            // Validator either refuses malformed CBOR (e.g. duplicate map keys) or flags extended JSON rendering.
            const ok = ('error' in res) || Boolean(res.json?.note || res.json?.error);
            record('documents', c.id, ok,
                ok ? ('error' in res ? `rejected CBOR: ${res.error}` : `extended/flagged JSON: ${res.json.note || res.json.error}`)
                   : 'missing error or extended JSON notice');
            continue;
        }
        const klass = c.jsonClass ?? c.class ?? 'normative';
        const same = !('error' in res) && res.json && !res.json.error &&
            JSON.stringify(JSON.parse(res.json.plain)) === JSON.stringify(JSON.parse(c.json));
        record('documents', c.id, same,
            same ? 'JSON matches' : `got ${'error' in res ? res.error : res.json?.plain}`);
        if (klass === 'survey' && !same) {
            // Downgrade survey JSON mismatch to info
            const last = checks.at(-1);
            suiteStats.documents.fail--;
            suiteStats.documents.info++;
            last.klass = 'survey';
            last.outcome = 'info';
        }
    }

    // 6. json-tags (CBOR -> JSON tag conversion table)
    for (const c of vectors['json-tags']) {
        const klass = c.class ?? 'normative';
        const res = handleRequest({ ...baseRequest, mode: 'decode', text: c.cborHex });
        checkReportSchema('json-tags', c.id, 'decode', res);
        if (c.expect === 'accept') {
            const ok = !('error' in res) && res.json && !res.json.error &&
                JSON.stringify(JSON.parse(res.json.plain)) === JSON.stringify(JSON.parse(c.expectedJson));
            record('json-tags', c.id, ok,
                ok ? c.expectedJson : `got ${'error' in res ? res.error : res.json?.plain}, expected ${c.expectedJson}`, klass);
        } else {
            const ok = ('error' in res) || Boolean(res.json?.note || res.json?.error);
            record('json-tags', c.id, ok,
                ok ? `flagged non-§3.1 tag: ${'error' in res ? res.error : (res.json.note || res.json.error)}`
                   : `unexpected plain JSON: ${res.json?.plain}`, klass);
        }
    }

    // 7. json-escapes (both read JSON -> CBOR and write CBOR -> JSON directions)
    for (const c of vectors['json-escapes']) {
        const klass = c.class ?? 'normative';
        if (c.direction === 'read') {
            const res = handleRequest({ ...baseRequest, mode: 'encode', text: c.json, detect: true });
            checkReportSchema('json-escapes', c.id, 'encode', res);
            const ok = c.expect === 'reject'
                ? 'error' in res
                : (!('error' in res) && res.verdict.kind === 'ok' && res.hex === c.expected);
            record('json-escapes', c.id, ok,
                'error' in res ? `error: ${res.error}` : `hex=${res.hex}`, klass);
        } else {
            const res = handleRequest({ ...baseRequest, mode: 'decode', text: c.cborHex });
            checkReportSchema('json-escapes', c.id, 'decode', res);
            const ok = !('error' in res) && res.json && !res.json.error &&
                JSON.stringify(JSON.parse(res.json.plain)) === JSON.stringify(JSON.parse(c.expectedJson));
            record('json-escapes', c.id, ok,
                ok ? res.json.plain : `got ${'error' in res ? res.error : res.json?.plain}`, klass);
        }
    }

    // 8. json-to-cbor (JSON -> deterministic CBOR with reading detection on)
    for (const c of vectors['json-to-cbor']) {
        const res = handleRequest({ ...baseRequest, mode: 'encode', text: c.json, detect: true });
        checkReportSchema('json-to-cbor', c.id, 'encode', res);
        const ok = !('error' in res) && res.verdict.kind === 'ok' && res.hex === c.cborHex;
        record('json-to-cbor', c.id, ok,
            ok ? res.hex : `got ${'error' in res ? res.error : res.hex}, expected ${c.cborHex}`);
    }

    // 9. default-readings (JSON -> CBOR with reading detection off leaves reading-like strings intact)
    for (const c of vectors['default-readings']) {
        const klass = c.class ?? 'normative';
        const res = handleRequest({ ...baseRequest, mode: 'encode', text: c.json, detect: false });
        checkReportSchema('default-readings', c.id, 'encode', res);
        const ok = !('error' in res) && res.verdict.kind === 'ok' && res.hex === c.expected;
        record('default-readings', c.id, ok,
            ok ? res.hex : `got ${'error' in res ? res.error : res.hex}, expected ${c.expected}`, klass);
    }

    // 10. cose-sign1-messages (COSE_Sign1 verification with supplied COSE_Key)
    for (const c of vectors['cose-sign1-messages']) {
        const klass = c.class ?? 'normative';
        const keyHex = coseKeyHexFromPublicKey(c.algorithm, c.curve, c.publicKey);
        const res = handleRequest({ ...baseRequest, mode: 'decode', text: c.message, keyText: keyHex });
        checkReportSchema('cose-sign1-messages', c.id, 'decode', res);
        const verified = !('error' in res) && res.verdict.kind === 'ok' &&
            res.signatures.length === 1 && isVerified(res.signatures[0]);
        const refused = ('error' in res) || res.verdict.kind === 'error' ||
            (res.signatures.length > 0 && isFailed(res.signatures[0]));
        const ok = c.expected === 'accept' ? verified : refused;
        record('cose-sign1-messages', c.id, ok,
            'error' in res ? `error: ${res.error}` : `${res.verdict.kind}: ${res.verdict.message.en}`, klass);
    }

    // 11. cose-x509-messages (COSE_Sign1 x5chain/x5t validation with supplied DER trust anchors)
    for (const c of vectors['cose-x509-messages']) {
        // The validator has neither of these options.
        if ([c.maxCertificates, c.expectedAlgorithm].some(o => o !== undefined)) continue;
        // COSE.TS up to 0.20.0, which the validator installs, accepts these certificates
        // (FINDINGS.md, section 40). Require the refusals once it uses a later one.
        const pendingValidatorKeyUsageDer = new Set([
            'a-meter-whose-key-usage-sets-an-unused-bit',
            'a-meter-whose-key-usage-has-a-trailing-zero-bit',
            'a-meter-whose-key-usage-has-a-trailing-zero-octet',
        ]);
        const klass = pendingValidatorKeyUsageDer.has(c.id) ? 'survey' : c.class ?? 'normative';
        const anchorHexes = [
            ...(c.trustAnchors ?? []).map(name => corpus.certificates[name]),
            ...(c.anchorCertificates ?? []),
            ...(c.countersignature?.signer ? [corpus.certificates[c.countersignature.signer]] : []),
        ].filter(Boolean);
        const keyText = anchorHexes.join('\n\n');
        const res = handleRequest({ ...baseRequest, mode: 'decode', text: c.message, keyText, validationTime: validateAt });
        const report = checkReportSchema('cose-x509-messages', c.id, 'decode', res);

        // The validator does not refuse a certificate that COSE does not protect. It
        // trusts the message and warns, exactly where a caller who demands the
        // protection is refused (FINDINGS.md, section 37).
        if (c.requireProtectedCertificate) {
            const trusted = !('error' in res) && res.signatures.length === 1 &&
                res.signatures[0].trust === 'trusted' && isVerified(res.signatures[0]);
            const codes = (report.diagnostics ?? []).map(d => d.code);
            const ok = trusted && (c.expected === 'accept'
                ? res.verdict.kind === 'ok' && codes.length === 0
                : res.verdict.kind === 'warn' && codes.join() === 'WARN_COSE_CERTIFICATE_UNPROTECTED');
            record('cose-x509-messages', c.id, ok,
                'error' in res ? `error: ${res.error}`
                               : `${res.verdict.kind}: ${res.verdict.message.en} [${codes.join() || 'no diagnostics'}]`, klass);
            continue;
        }

        if (c.expected === 'accept') {
            // The validator cannot verify an abbreviated countersignature (label 12). It
            // trusts the message all the same, but warns and lists what it left unchecked.
            const abbreviated = c.id === 'a-countersignature0-beside-the-chain';
            const codes = (report.diagnostics ?? []).map(d => d.code).join();
            const unchecked = res.signatures?.find(s => s.path.endsWith('[12]'));
            const ok = !('error' in res) &&
                res.signatures.length >= 1 && res.signatures[0].trust === 'trusted' && isVerified(res.signatures[0]) &&
                (abbreviated
                    ? res.verdict.kind === 'warn' && codes === 'WARN_COSE_SIGNATURE_UNCHECKED' &&
                      Boolean(unchecked) && !isVerified(unchecked) && !isFailed(unchecked)
                    : res.verdict.kind === 'ok' && !unchecked) &&
                namesTime(report, validateAt);
            record('cose-x509-messages', c.id, ok,
                ok ? `trusted via supplied anchor${abbreviated ? ', countersignature not checked (warn)' : ''}` : `unexpected: ${'error' in res ? res.error : res.verdict.message.en}`, klass);

            if (c.countersignature) {
                const csEntry = res.signatures.find(s => s.path.endsWith(`[${c.countersignature.label}]`));
                const csOk = c.countersignature.expected === 'verifies'
                    ? Boolean(csEntry && isVerified(csEntry))
                    : Boolean(!csEntry || isFailed(csEntry));
                record('cose-x509-messages', `${c.id}:countersignature`, csOk,
                    csEntry ? `${csEntry.title.en} (${isVerified(csEntry) ? 'verified' : 'failed'})` : 'not found',
                    c.countersignature.class ?? klass);
            }

            recordExpired('cose-x509-messages', c, keyText, klass);

            // Without a trust anchor, embedded x5chain must warn and remain unchecked (never trusted).
            const noAnchor = handleRequest({ ...baseRequest, mode: 'decode', text: c.message, keyText: '' });
            checkReportSchema('cose-x509-messages', `${c.id}:no-anchor`, 'decode', noAnchor);
            const warnOk = !('error' in noAnchor) && noAnchor.verdict.kind === 'warn' &&
                noAnchor.signatures.length >= 1 && noAnchor.signatures[0].trust === 'unchecked' &&
                !isVerified(noAnchor.signatures[0]);
            record('cose-x509-messages', `${c.id}:no-anchor`, warnOk,
                warnOk ? 'unchecked without trust anchor (warn)' : `unexpected no-anchor verdict`);
        } else {
            const refused = ('error' in res) || res.verdict.kind === 'error' ||
                (res.signatures.length > 0 && (isFailed(res.signatures[0]) || res.signatures[0].trust !== 'trusted'));
            record('cose-x509-messages', c.id, refused,
                'error' in res ? `error: ${res.error}` : `${res.verdict.kind}: ${res.verdict.message.en}`, klass);
        }
    }

    // 12. cose-x509-signers (COSE_Sign, one verdict for each signature)
    for (const c of vectors['cose-x509-signers']) {
        const klass = c.class ?? 'normative';
        const keyText = c.trustAnchors.map(name => corpus.certificates[name]).join('\n\n');
        const res = handleRequest({ ...baseRequest, mode: 'decode', text: c.message, keyText, validationTime: validateAt });
        const report = checkReportSchema('cose-x509-signers', c.id, 'decode', res);
        const entries = 'error' in res ? [] : res.signatures;
        const diagnostics = (report.diagnostics ?? []).map(d => `${d.code} ${d.path}`);
        const detail = 'error' in res ? `error: ${res.error}`
            : `${res.verdict.kind}: ${entries.map(s => s.trust ?? 'no chain').join(', ')} [${diagnostics.join('; ') || 'no diagnostics'}]`;
        const trusted = s => s.trust === 'trusted' && isVerified(s);

        // As for COSE_Sign1 above: trusted, with a warning at exactly the signatures
        // that a caller who demands the protection is refused.
        if (c.requireProtectedCertificate) {
            const warnings = c.verdicts.flatMap((verdict, i) =>
                verdict === 'reject' ? [`WARN_COSE_CERTIFICATE_UNPROTECTED $.signatures[${i}]`] : []);
            const ok = entries.length === c.verdicts.length && entries.every(trusted) &&
                res.verdict.kind === (warnings.length ? 'warn' : 'ok') &&
                diagnostics.join() === warnings.join();
            record('cose-x509-signers', c.id, ok, detail, klass);
            continue;
        }

        // A refused signature has a chain that failed, or none at all: a chain in the
        // body must not be shown as the signer's, although trust would fail anyway.
        const refusedTrust = c.id === 'a-chain-in-the-body-only' ? undefined : 'failed';
        const accepted = c.verdicts.every(verdict => verdict === 'accept');
        const ok = entries.length === c.verdicts.length &&
            entries.every((s, i) => c.verdicts[i] === 'accept' ? trusted(s) : isFailed(s) && s.trust === refusedTrust) &&
            res.verdict.kind === (accepted ? 'ok' : 'error') &&
            (!accepted || namesTime(report, validateAt));
        record('cose-x509-signers', c.id, ok, detail, klass);
        if (!accepted) continue;
        recordExpired('cose-x509-signers', c, keyText, klass);

        // Without a trust anchor every chain stays unchecked, also where a crit names it.
        const noAnchor = handleRequest({ ...baseRequest, mode: 'decode', text: c.message });
        checkReportSchema('cose-x509-signers', `${c.id}:no-anchor`, 'decode', noAnchor);
        const unchecked = !('error' in noAnchor) && noAnchor.verdict.kind === 'warn' &&
            noAnchor.signatures.length === c.verdicts.length &&
            noAnchor.signatures.every(s => s.trust === 'unchecked' && !isVerified(s) && !isFailed(s));
        record('cose-x509-signers', `${c.id}:no-anchor`, unchecked,
            'error' in noAnchor ? `error: ${noAnchor.error}`
                                : `${noAnchor.verdict.kind}: ${noAnchor.verdict.message.en}`, klass);
    }

    // 13. Worked nested signed metrological record (nested COSE_Sign1 + RFC 9338 v2 countersignature + 2 readings)
    const fixtureUrl = pathToFileURL(join(root, 'libs', 'MetrologicalCBORValidator', 'tests', 'fixtures', 'signed-record.mjs')).href;
    const { signedRecord, publicKeys } = await import(fixtureUrl);
    const keyBundle = Object.values(publicKeys).join('\n\n');

    const nestedOk = handleRequest({ ...baseRequest, mode: 'decode', text: signedRecord, keyText: keyBundle });
    checkReportSchema('validator-nested-record', 'worked-signed-record', 'decode', nestedOk);
    const all4Verified = !('error' in nestedOk) && nestedOk.verdict.kind === 'ok' &&
        nestedOk.signatures.length === 4 && nestedOk.signatures.every(isVerified) &&
        nestedOk.readings.length === 2 && nestedOk.readings.every(r => r.ok);
    record('validator-nested-record', 'worked-signed-record', all4Verified,
        all4Verified
            ? `4 signatures verified, 2 nested readings: ${nestedOk.readings.map(r => r.text).join(' | ')}`
            : `unexpected: ${'error' in nestedOk ? nestedOk.error : nestedOk.verdict.message.en}`);

    const tampered = signedRecord.replace('D9ACDC84C482221A0012D6870203', 'D9ACDC84C482221A0012D6870003');
    const nestedBad = handleRequest({ ...baseRequest, mode: 'decode', text: tampered, keyText: keyBundle });
    checkReportSchema('validator-nested-record', 'tampered-nested-reading', 'decode', nestedBad);
    const tamperCaught = !('error' in nestedBad) && nestedBad.verdict.kind === 'error' &&
        nestedBad.diagnostics.some(d => d.source === 'reading' && d.byteOffset === 226) &&
        nestedBad.diagnostics.filter(d => d.source === 'signature').length === 3;
    record('validator-nested-record', 'tampered-nested-reading', tamperCaught,
        tamperCaught
            ? `caught tampered reading at byte 226 + 3 broken signatures`
            : `diagnostics: ${JSON.stringify(nestedBad.diagnostics)}`);

    const totals = {
        pass: checks.filter(c => c.outcome === 'pass').length,
        fail: checks.filter(c => c.outcome === 'fail').length,
        info: checks.filter(c => c.outcome === 'info').length,
    };

    if (writeReports) {
        const outDir = join(root, 'results', 'validator');
        mkdirSync(outDir, { recursive: true });
        const summary = { validator: versions, totals, suites: suiteStats, failures: checks.filter(c => c.outcome === 'fail') };
        writeFileSync(join(outDir, 'report.json'), JSON.stringify({ ...summary, checks }, null, 2));

        const lines = [
            '## Validator integration (`MetrologicalCBORValidator`)',
            '',
            `Validator ${versions.version} (\`@vanaheimr/metrological-cbor\` ${versions.codec}, \`@vanaheimr/cose\` ${versions.cose}). ` +
            `**${totals.pass} pass**, **${totals.fail} fail**, ${totals.info} survey observations across ${Object.keys(suiteStats).length} suites (all exported reports validated against Draft 2020-12 \`validation-report-v1.schema.json\`).`,
            '',
            '| Suite | Normative pass | Normative fail | Survey |',
            '|---|---:|---:|---:|',
            ...Object.entries(suiteStats).map(([s, st]) => `| ${s} | ${st.pass} | ${st.fail} | ${st.info} |`),
            '',
        ];
        if (summary.failures.length) {
            lines.push('### Failures', '', '| Suite | Case | Detail |', '|---|---|---|');
            for (const f of summary.failures)
                lines.push(`| ${f.suite} | ${f.caseId} | ${f.detail.replaceAll('|', '\\|')} |`);
            lines.push('');
        }
        writeFileSync(join(outDir, 'report.md'), lines.join('\n'));
    }

    return { validator: versions, totals, suites: suiteStats, checks };
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
    const root = fileURLToPath(new URL('../', import.meta.url));
    const report = await runValidatorConformance(root, { writeReports: !process.argv.includes('--no-write') });
    if (process.argv.includes('--json')) {
        console.log(JSON.stringify({ validator: report.validator, totals: report.totals, suites: report.suites }, null, 2));
    } else {
        console.log(`MetrologicalCBORValidator ${report.validator.version} (mCBOR ${report.validator.codec}, COSE ${report.validator.cose})`);
        console.log(`Validator conformance: ${report.totals.pass} pass, ${report.totals.fail} fail, ${report.totals.info} survey`);
        for (const f of report.checks.filter(c => c.outcome === 'fail'))
            console.error(`FAIL ${f.suite}:${f.caseId} — ${f.detail}`);
    }
    process.exitCode = report.totals.fail ? 1 : 0;
}
