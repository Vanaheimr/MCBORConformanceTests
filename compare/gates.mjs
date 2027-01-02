import { isDeepStrictEqual } from 'node:util';

// Match the complete observation. A change to a previously accepted result
// must go through review again, even if its case ID did not change.
export function evaluateGates(divergences, coverage, expected) {
    const errors = [], warnings = [];
    const key = d => d.key + '/' + d.check;
    const pending = new Map();
    for (const { observation, reason, reference } of expected) {
        if (!reason?.trim() || !reference?.trim() || !observation?.key || !observation.check ||
            pending.has(key(observation))) throw new Error('Invalid or duplicate divergence record');
        pending.set(key(observation), observation);
    }
    for (const d of divergences) {
        const id = key(d);
        if (!isDeepStrictEqual(pending.get(id), JSON.parse(JSON.stringify(d))))
            errors.push('Unexpected divergence ' + id);
        else warnings.push('Expected divergence ' + id);
        pending.delete(id);
    }
    if (coverage.profile === 'all')
        for (const id of pending.keys()) warnings.push('Divergence resolved, review entry ' + id);
    for (const error of coverage.requirements?.errors ?? []) errors.push('Requirement coverage · ' + error);
    for (const row of coverage.requirements?.rows ?? [])
        if (row.status === 'fail') errors.push('Failed requirement ' + row.id);
    for (const row of coverage.rows) {
        if (['pass', 'context'].includes(row.status)) continue;
        if (row.status === 'outside' && coverage.profile !== 'all') continue;
        errors.push(row.document + ' ' + row.number + ' coverage ' + row.status);
    }
    return { errors, warnings };
}
