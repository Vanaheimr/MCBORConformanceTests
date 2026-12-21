// The per-signature result matrix is currently exposed by TS and .NET.
export function pairBudgets(vector, impl) {
    return (vector.pairBudgets ?? []).filter(probe =>
        probe.method !== 'details' || impl === 'typescript' || impl === 'csharp');
}

export function matchesBudget(probe, result) {
    if (result?.status !== 'ok') return false;
    if (probe.expected === 'verified') return result.verified === true;
    // A bad signature or unrelated failure must not satisfy a budget test.
    return result.verified === false && /max_?verification_?pairs/i.test(result.reason ?? '');
}
