import { isDeepStrictEqual } from 'node:util';
import { handleRequest } from '../libs/MetrologicalCBORValidator/src/worker.ts';
import { authorKey, changed, counterKey, encode, envelope, message, signed, signedByAnotherKey,
         tagged } from './validator-fixtures.mjs';

// Tag 44252 signed example §§1–3, RFC 3339 §5.6 and the validator's
// "Checking a charging session" contract. Session policy belongs to this
// application. A well-formed signed document may still describe a bad session.
const suite = 'validator-charging-sessions';
const hex = data => data.toString('hex');
const energy = (value, unit = 2, prefix = 3) => tagged(44252, prefix ? [value, unit, prefix] : [value, unit]);
const begin = { time: '2026-08-15T08:14:00Z', energy: energy(tagged(4, [-2, 1025])) };
const end = { time: '2026-08-15T11:02:00+02:00', energy: energy(tagged(4, [-3, 12375])) };
const amount = '2.125 kWh';

// RFC 8949 §4.2.1 key order. Sign each changed record afresh so that a
// signature failure cannot masquerade as a failed meter or energy check.
function reading(which, changes = {}) {
    const fields = { meter: 'M1', transaction: 'T1', ...which, ...changes };
    return new Map([
        ['time', tagged(0, fields.time)], ['meter', fields.meter], ['energy', fields.energy],
        ['context', which === begin ? 'Transaction.Begin' : 'Transaction.End'],
        ['transaction', fields.transaction],
    ].filter(([, value]) => value !== null));
}
const sign = data => message(signed(encode(data)));
const start = sign(reading(begin));
const finish = sign(reading(end));
const bundle = transaction => sign(new Map([
    ['readings', [reading(begin), reading(end)]], ['transaction', transaction], ['chargingStation', 'EVSE-1'],
]));

export function checkValidatorSessions({ baseRequest, record, checkReportSchema, signedRecord, keyBundle, vectors }) {
    // The six checks, in panel order, are the two signatures, meter,
    // transaction, time and energy. Require the precise failing check.
    const ok = ['ok', 'ok', 'ok', 'ok', 'ok', 'ok'];
    function check(id, first, second, {
        keyText = authorKey, kind = 'ok', expected = amount, checks = ok, station = null,
        sources = [false, true], incomplete = true, verdict = kind === 'error' ? 'warn' : 'ok',
        codes = kind === 'error' ? ['WARN_CHARGING_SESSION'] : [], bounds, reverse = false,
    } = {}) {
        const request = { ...baseRequest, text: hex(first), second: second ? hex(second) : null, keyText };
        const result = handleRequest(request);
        const report = checkReportSchema(suite, id, 'decode', result);
        if ('error' in result || !result.session || !report.document) {
            record(suite, id, false, 'Expected a decoded document with a charging session');
            return;
        }
        const session = result.session;
        const actual = {
            kind: session.kind, amount: session.amount, checks: session.checks.map(c => c.kind),
            station: session.station, incomplete: session.incomplete,
            sources: [session.begin?.second ?? null, session.end?.second ?? null],
            verdict: result.verdict.kind, codes: result.diagnostics.map(d => d.code),
        };
        const wanted = { kind, amount: expected, checks, station, incomplete, sources, verdict, codes };
        const problems = [];
        if (!isDeepStrictEqual(actual, wanted)) problems.push('expected ' + JSON.stringify(wanted));
        if (bounds && !session.checks.some(c => c.kind === 'idle' && c.text.en.includes(bounds)))
            problems.push('wrong uncertainty bounds');
        if (reverse && (session.begin?.energy !== '10.25 kWh' || session.end?.energy !== '12.375 kWh'))
            problems.push('start and end must follow the context');
        const exported = JSON.stringify(report);
        if (report.verdict.kind !== verdict || !isDeepStrictEqual(report.diagnostics, result.diagnostics) ||
            'session' in report.document || 'amount' in report.document ||
            (session.amount && exported.includes(session.amount)) ||
            (request.second && exported.toLowerCase().includes(request.second)))
            problems.push('exported verdict, diagnostics or session data');
        record(suite, id, !problems.length, [...problems, JSON.stringify(actual)].join(' — '));
    }

    // Published signed record. 1259.869 − 1234.567 kWh, with k=2 for both
    // uncertainties. The two bounds are |12.6 − 12.3|/2 and (12.6 + 12.3)/2.
    check('signed-example', Buffer.from(signedRecord, 'hex'), null, {
        keyText: keyBundle, station: 'DE*GEF*E12345678*1', expected: '25.302 kWh',
        bounds: '0.15 kWh and 12.45 kWh', checks: [...ok, 'idle'], sources: [false, false], incomplete: false,
    });
    check('two-documents', start, finish);
    check('end-first', finish, start, { sources: [true, false], reverse: true });
    const bundled = { station: 'EVSE-1', sources: [false, false], incomplete: false };
    check('station', bundle('T1'), null, bundled);
    check('station-transaction', bundle('T2'), null, { ...bundled, kind: 'error', checks: ok.with(3, 'error') });
    check('start-only', start, null, { kind: 'idle', expected: null, sources: [false, null], checks: [] });
    check('end-only', finish, null, { kind: 'idle', expected: null, sources: [null, false], checks: [] });
    check('duplicate-start', start, start, { kind: 'warn', expected: null, sources: [null, null], checks: ['warn'] });
    for (const [id, second] of [['invalid-second', finish.subarray(0, -1)], ['unrelated-second', sign('unrelated')]])
        check(id, start, second, { kind: 'error', expected: null, sources: [false, null], checks: ['error'] });

    check('changed-start-signature', changed(start), finish, {
        kind: 'error', verdict: 'error', codes: ['ERR_COSE_SIGNATURE'], checks: ok.with(0, 'error'),
    });
    check('changed-end-signature', start, changed(finish), {
        kind: 'error', checks: [...ok.with(1, 'error'), 'error'],
    });
    check('missing-key', start, finish, {
        keyText: '', kind: 'warn', verdict: 'warn', codes: ['WARN_COSE_SIGNATURE_UNCHECKED'],
        checks: ['warn', 'warn', ...ok.slice(2), 'warn'],
    });
    check('changed-key', start, message(signedByAnotherKey(encode(reading(end)))), {
        keyText: authorKey + '\n\n' + counterKey, kind: 'warn', checks: ok.with(2, 'warn'),
    });
    check('unsigned-end', start, encode(reading(end)), { kind: 'warn', checks: ok.with(1, 'warn') });
    // RFC 9052 §8.2. A verified shared-key MAC does not identify a meter.
    const mac = envelope({ ...vectors['cose-mac0'].find(c => c.id === 'mac0-metrological-reading'),
        payload: hex(encode(reading(begin))) });
    check('mac-as-signature', message(mac), finish, {
        keyText: authorKey + '\n\n' + mac.keys[0].correct, kind: 'warn', checks: ok.with(0, 'warn'),
    });

    function changeEnd(id, fields, index, kind, expected = amount) {
        check(id, start, sign(reading(end, fields)), { kind, expected, checks: ok.with(index, kind) });
    }
    changeEnd('different-meter', { meter: 'M2' }, 2, 'error');
    changeEnd('missing-meter', { meter: null }, 2, 'warn');
    changeEnd('different-transaction', { transaction: 'T2' }, 3, 'error');
    changeEnd('missing-transaction', { transaction: null }, 3, 'warn');
    changeEnd('earlier-across-offset', { time: '2026-08-15T10:13:59+02:00' }, 4, 'error');
    changeEnd('same-instant', { time: '2026-08-15T10:14:00+02:00' }, 4, 'warn');
    changeEnd('missing-offset', { time: '2026-08-15T11:02:00' }, 4, 'warn');
    changeEnd('different-prefix', { energy: energy(12375, 2, 0) }, 5, 'ok');
    changeEnd('one-watt-hour', { energy: energy(10251, 2, 0) }, 5, 'ok', '0.001 kWh');
    changeEnd('zero-consumption', { energy: begin.energy }, 5, 'ok', '0.00 kWh');
    changeEnd('decreasing-energy', { energy: energy(10) }, 5, 'error', '-0.25 kWh');
    changeEnd('different-energy-units', { energy: energy(12, 20, 0) }, 5, 'warn', null);
    changeEnd('current-as-energy', { energy: energy(12, 4, 0) }, 5, 'error', null);
    changeEnd('untagged-energy', { energy: 12 }, 5, 'warn', null);
}
