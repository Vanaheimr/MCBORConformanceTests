// The two signers in the shared fixture have distinct keys. keyOrder maps
// candidate positions to signer indices, including repeated candidates.
export function matchesBudget(probe, result) {
    if (result?.status !== 'ok') return false;
    if (probe.expected === 'matrix') {
        return result.matrix?.length === 2 && result.matrix.every((row, i) =>
            row.signatureIndex === i && row.results.length === probe.keys &&
            row.results.every((cell, j) =>
                cell.keyIndex === j && cell.verified === (probe.keyOrder[j] === i) &&
                (cell.verified ? cell.reason === null : Boolean(cell.reason?.trim()))));
    }
    if (probe.expected === 'verified') return result.verified === true;
    // A bad signature or unrelated failure must not satisfy a budget test.
    return result.verified === false && /max_?verification_?pairs/i.test(result.reason ?? '');
}
