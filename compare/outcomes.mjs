// Diagnostics may differ across implementations, but the operation, output
// and verification decision must match.
export function sameObservation(a, b) {
    return !!a && !!b && ['status', 'phase', 'verified', 'hex', 'text', 'json'].every(field => a[field] === b[field]);
}

export function makeVerdict(caseId, check, impl, klass, pass, detail) {
    if (klass !== 'normative' && klass !== 'survey')
        throw new Error('Unknown verdict class ' + klass);
    const outcome = klass === 'survey' ? 'info' : pass === true ? 'pass' : 'fail';
    return { caseId, check, impl, klass, outcome, pass: pass === true, detail };
}

// A runner failure, a missing check and a refusal are three different outcomes.
export function rejected(check, phase) {
    return check?.status === 'rejected' && check.phase === phase;
}

export function verdictOf(check) {
    if (check?.status !== 'ok' || typeof check.verified !== 'boolean')
        return 'inconclusive';
    return check.verified ? 'verifies' : 'refuses';
}

export function agreeOnVerdict(a, b) {
    return verdictOf(a) !== 'inconclusive' && verdictOf(a) === verdictOf(b);
}

export function refusedOpening(check) {
    return rejected(check, 'open') || verdictOf(check) === 'refuses';
}

export function refusedCriticalHeader(built, verified) {
    return rejected(built, 'sign') ||
           (built?.status === 'ok' && verdictOf(verified) === 'refuses');
}
