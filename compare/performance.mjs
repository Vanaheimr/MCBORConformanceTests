import { sameObservation } from './outcomes.mjs';

// Rotate the first process each round to distribute cold-cache effects.
export function sampleOrder(names, round) {
    const start = round % names.length;
    return names.slice(start).concat(names.slice(0, start));
}

export function statistics(samplesMs, cases) {
    if (!samplesMs.length || samplesMs.some(ms => !Number.isFinite(ms) || ms <= 0))
        throw new RangeError('Expected positive sample durations');
    const ordered = [...samplesMs].sort((a, b) => a - b);
    const medianMs = (ordered[Math.floor((ordered.length - 1) / 2)] + ordered[Math.floor(ordered.length / 2)]) / 2;
    const p95Ms = ordered[Math.ceil(ordered.length * 0.95) - 1];
    return { medianMs, p95Ms, casesPerSecond: Math.round(1000 * cases / medianMs), samplesMs };
}

// Shape and completeness have already been checked against the vector suites.
// Compare semantic outputs, ignoring implementation-specific error wording.
export function verifySample(actual, reference) {
    for (const [key, checks] of Object.entries(actual.results)) {
        for (const [name, result] of Object.entries(checks)) {
            if (result.status === 'error' ||
                (name !== 'formatAscii' && !sameObservation(result, reference.results[key]?.[name])))
                throw new Error('Benchmark output differs: ' + actual.runner + ' ' + key + '/' + name);
        }
    }
}
