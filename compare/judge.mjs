import { mcbor } from './suites/mcbor.mjs';
import { json } from './suites/json.mjs';
import { cose } from './suites/cose.mjs';
import { x509 } from './suites/x509.mjs';
import { makeVerdict, sameObservation } from './outcomes.mjs';
import { describe } from './observations.mjs';

export function evaluate(inputs) {
    const { csharp, ts, csharpCross, tsCross, arbiter, profiles } = inputs;
    /** @type {{caseId: string, check: string, impl: string, klass: 'normative'|'survey', outcome: 'pass'|'fail'|'info', detail: string}[]} */
    const verdicts = [];

    function judge(caseId, check, impl, klass, pass, detail, suite) {
        const verdict = makeVerdict(caseId, check, impl, klass, pass, detail);
        if (suite) verdict.suite = suite;
        verdicts.push(verdict);
    }

    // The same case id can occur in multiple suites with different inputs.
    const judgeFor = key => (...args) => judge(...args, key.split(':')[0]);

    const impls = [['csharp', csharp], ['typescript', ts]];
    const cryptoImpls = [
        ...impls,
        ...(inputs.python ? [['python', inputs.python]] : []),
        ...(inputs.rust ? [['rust', inputs.rust]] : []),
        ...(inputs.go ? [['go', inputs.go]] : []),
    ];
    const readers = [
        ...impls,
        ...(inputs.python ? [['python', inputs.python]] : []),
        ...(inputs.rust ? [['rust', inputs.rust]] : []),
        ...(inputs.go ? [['go', inputs.go]] : []),
    ];
    const exchanges = [
        ['csharp', csharp, 'typescript', tsCross],
        ['typescript', ts, 'csharp', csharpCross],
        ...(inputs.extraExchanges ?? []),
    ];

    // Surveys may disagree about input. A broken runner is always a failure.
    for (const [impl, recording] of [...readers, ...exchanges.map(([, , target, result]) => [target, result]), ['arbiter', arbiter]]) {
        if (!recording) continue;
        for (const [key, checks] of Object.entries(recording.results)) {
            for (const [name, check] of Object.entries(checks)) {
                if (check?.status === 'error')
                    judge(key, name, impl, 'normative', false, describe(check));
            }
        }
    }

    const arbiterDisagreements = [];
    const suites = { mcbor, json, cose, x509 };
    for (const name of profiles)
        suites[name]({ ...inputs, impls: name === 'mcbor' || name === 'json' ? readers : cryptoImpls,
                      exchanges, judge, judgeFor, arbiterDisagreements });

    // --- cross-implementation agreement on every shared check ---

    const divergences = [];

    for (const key of Object.keys(csharp.results)) {
        const relevant = key.startsWith('cose-') ? cryptoImpls : readers;
        const cases = relevant.map(([, result]) => result.results[key]);
        const names = new Set(cases.flatMap(item => Object.keys(item ?? {})));
        for (const check of names) {
            if (check === 'formatAscii') continue;
            const items = cases.map(item => item?.[check]);
            if (items.every(item => sameObservation(item, items[0]))) continue;
            const entry = { key, check };
            relevant.forEach(([name], index) => { entry[name] = describe(items[index]); });
            if (check === 'format') entry.tsAscii = describe(cases[1]?.formatAscii);
            divergences.push(entry);
        }
    }
    return { verdicts, divergences, arbiterDisagreements };
}
