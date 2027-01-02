import { isDeepStrictEqual } from 'node:util';

// Judge decisions, not diagnostic strings or randomized signatures.
export function compareRelease(git, release) {
    for (const field of ['profile', 'protocolVersion', 'inputs', 'runtime', 'repositories'])
        if (!isDeepStrictEqual(git.metadata[field], release.metadata[field]))
            throw new Error('Different ' + field + ' in Git and release runs');
    const index = rows => {
        const map = new Map();
        for (const row of rows) {
            const key = JSON.stringify([row.suite, row.caseId, row.impl, row.check]);
            if (map.has(key)) throw new Error('Duplicate check ' + key);
            map.set(key, row);
        }
        return map;
    };
    const before = index(git.verdicts);
    const after = index(release.verdicts);
    const changes = [];
    let pass = 0, total = 0;
    for (const key of new Set([...before.keys(), ...after.keys()])) {
        const a = before.get(key), b = after.get(key);
        const required = a?.klass === 'normative' || b?.klass === 'normative';
        const same = a && b && a.klass === b.klass && a.pass === b.pass && a.outcome === b.outcome;
        if (required) {
            total++;
            if (same && b.outcome === 'pass') pass++;
        }
        if (!same || (required && b.outcome !== 'pass'))
            changes.push({ key: JSON.parse(key), required, git: a?.pass ?? null, release: b?.pass ?? null });
    }
    if (!total) throw new Error('No normative checks');
    return { total, pass, changes, status: pass === total ? 'pass' : 'fail' };
}
