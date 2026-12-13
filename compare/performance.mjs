import { validWire } from './observations.mjs';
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
export function verifySample(actual, reference, factors = []) {
    for (const [key, checks] of Object.entries(actual.results)) {
        for (const [name, result] of Object.entries(checks)) {
            if (name === 'reencode' && key.startsWith('coverage-factors:')) {
                const vector = factors.find(v => key === 'coverage-factors:' + v.id);
                const other = reference.results[key]?.reencode;
                if (vector && result.status === 'ok' && other?.status === 'ok' &&
                    validWire(vector, result.hex) && validWire(vector, other.hex)) continue;
                throw new Error('Benchmark output differs: ' + actual.runner + ' ' + key + '/' + name);
            }
            if (result.status === 'error' ||
                (name !== 'formatAscii' && !sameObservation(result, reference.results[key]?.[name])))
                throw new Error('Benchmark output differs: ' + actual.runner + ' ' + key + '/' + name);
        }
    }
}

export function memoryStatistics(samples) {
    if (!samples.length || samples.some(n => !Number.isSafeInteger(n) || n <= 0))
        throw new RangeError('Invalid peak working set');
    const ordered = [...samples].sort((a, b) => a - b);
    const mid = Math.floor(samples.length / 2);
    return { peakSamplesBytes: samples, medianPeakBytes: (ordered[mid] + ordered[samples.length - 1 - mid]) / 2,
             maxPeakBytes: ordered.at(-1) };
}
