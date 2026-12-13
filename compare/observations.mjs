export function validWire(vector, hex) {
    return hex === (vector.canonicalHex ?? vector.hex) ||
           (vector.textHex !== undefined && hex === vector.textHex);
}

export function checkOf(results, key, check) {
    return results.results[key]?.[check];
}

export function agreement(impls, judge, id, label, klass, key, check, field) {
    const observations = impls.map(([, result]) => checkOf(result, key, check));
    const pass = observations.every(item => item?.status === 'ok' && item[field] !== undefined &&
                                            item[field] === observations[0][field]);
    judge(id, label, impls.map(([name]) => name).join('↔'), klass, pass,
          observations.map((item, index) => impls[index][0] + ': ' + describe(item)).join(' / '));
}

export function describe(recorded) {
    if (recorded === undefined)            return 'not recorded';
    if (recorded.status === 'error')       return `error: ${recorded.message}`;
    if (recorded.status === 'rejected')    return `rejected during ${recorded.phase}: ${recorded.message}`;
    if (recorded.verified === true)        return 'verified';
    if (recorded.verified === false)       return `NOT verified: ${recorded.reason}`;
    if (recorded.hex  !== undefined)       return `ok: ${recorded.hex}`;
    if (recorded.text !== undefined)       return `ok: ${JSON.stringify(recorded.text)}`;
    if (recorded.json !== undefined)       return `ok: ${recorded.json}`;
    return 'ok';
}
