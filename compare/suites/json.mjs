import { agreement, checkOf, describe } from '../observations.mjs';
import { rejected } from '../outcomes.mjs';

export function json({ vectors, exchanges, impls, judgeFor }) {
    for (const c of vectors['json-limits'] ?? []) {
        const key = 'json-limits:' + c.id;
        for (const [impl, results] of impls) {
            const result = checkOf(results, key, 'toJson');
            const pass = c.expect === 'accept'
                ? result?.status === 'ok' && result.json === c.expectedJson
                : rejected(result, 'toJson') && result.code === 'ERR_JSON_LIMIT_EXCEEDED';
            judgeFor(key)(c.id, 'JSON output limit', impl, c.class, pass,
                          `maxOutputLength=${c.maxOutputLength}, expected ${c.expectedJson ?? 'output limit error'}, got ${describe(result)}`);
        }
    }

    // --- suite: json-tags, the rows of the table nothing had checked ---

    /**
     * One case per row of the conversion table in metrological-text.md §3.1.
     *
     * These are **one-way** conversions - a UUID becomes a string and comes back a
     * string - so there is no round trip to hold them to. What holds them instead
     * is that the specification prescribes the text itself, which makes the JSON
     * output normative in a way the escape suite's output deliberately is not.
     *
     * Worth knowing while reading a failure here: RFC 8949 §6.1, which the
     * specification names as its base, is non-normative advice aimed at lossy
     * display. It would ignore every tag number and represent the content, so an
     * implementation following it faithfully disagrees with both of ours on tag 1,
     * tag 37, tag 4 and every unregistered tag. The vector descriptions say which
     * rows those are.
     */
    for (const testCase of vectors['json-tags']) {

        const key    = `json-tags:${testCase.id}`;
        const judge = judgeFor(key);
        const klass  = testCase.class ?? 'normative';
        const reject = testCase.expect === 'reject';

        for (const [impl, results] of impls) {

            const produced = checkOf(results, key, 'toJson');

            judge(testCase.id, reject ? 'refuses' : 'converts', impl, klass,
                  reject ? rejected(produced, 'toJson')
                         : produced?.status === 'ok' && produced.json === testCase.expectedJson,
                  reject ? `must refuse (${testCase.reason}), got ${describe(produced)}` : `expected ${testCase.expectedJson}, got ${describe(produced)}`);

        }

        if (!reject) {
            agreement(impls, judge, testCase.id, 'agree on the JSON', klass, key, 'toJson', 'json');
        }

    }


    // --- suite: json-escapes, the reader nobody had reached ---

    /**
     * Reading is judged, writing is recorded.
     *
     * RFC 8259 Section 7 says exactly what each escape denotes, so the same JSON
     * text has to become the same CBOR on both sides, and a disagreement is a
     * defect in one of the two readers. What each side *writes* is a different
     * matter: a quote may be written one way or another, a character above ASCII
     * may be escaped or not, and a solidus may be escaped for reasons that are
     * entirely historical. Insisting on agreement there would invent a requirement
     * RFC 8259 does not make.
     *
     * So the writing direction is held to what does matter - that each reads its
     * own output back to the bytes it started from - and the cross-feed of phase
     * two makes each read the other's.
     */
    for (const testCase of vectors['json-escapes']) {

        const key   = `json-escapes:${testCase.id}`;
        const judge = judgeFor(key);
        const klass = testCase.class ?? 'normative';

        if (testCase.direction === 'read') {

            const reject = testCase.expect === 'reject';

            for (const [impl, results] of impls) {

                const recorded = checkOf(results, key, 'toCbor');

                judge(testCase.id, reject ? 'refuses' : 'reads', impl, klass,
                      reject
                          ? rejected(recorded, 'toCbor')
                          : recorded?.status === 'ok' &&
                            (testCase.expected === undefined || recorded.hex === testCase.expected),
                      reject ? `must refuse (${testCase.reason}), got ${describe(recorded)}` : `expected ${testCase.expected}, got ${describe(recorded)}`);

            }

            if (!reject) {
                agreement(impls, judge, testCase.id, 'agree on the bytes', klass, key, 'toCbor', 'hex');
            }

        }

        else {

            // Normative: each reads its own writing back.
            for (const [impl, results] of impls) {
                const back = checkOf(results, key, 'roundtrip');
                judge(testCase.id, 'reads its own writing back', impl, klass,
                      back?.status === 'ok' && back.hex === testCase.cborHex,
                      `must read its own JSON back to ${testCase.cborHex}, got ${describe(back)}`);
            }

            for (const [source, , target, result] of exchanges) {
                const back = checkOf(result, 'json-to-cbor:xesc-' + testCase.id, 'toCbor');
                judge(testCase.id, 'cross-escape ' + source + '→' + target, target, klass,
                      back?.status === 'ok' && back.hex === testCase.cborHex,
                      'expected ' + testCase.cborHex + ', got ' + describe(back));
            }

            // Survey: whether each wrote the spelling metrological-text.md §3.1
            // RECOMMENDS — escape what RFC 8259 §7 requires and nothing else.
            //
            // Survey and not normative, because RECOMMENDED is not MUST: §7
            // permits escaping the solidus and permits \uXXXX for anything, and a
            // converter that chooses otherwise is not wrong. What this row catches
            // is the one thing the pairwise comparison below cannot — both
            // implementations agreeing on a spelling the specification does not
            // recommend, which is agreement about nothing.
            if (testCase.expectedJson !== undefined) {
                for (const [impl, results] of impls) {
                    const wrote = checkOf(results, key, 'toJson');
                    judge(testCase.id, 'wrote the recommended spelling', impl, 'survey',
                          wrote?.status === 'ok' && wrote.json === testCase.expectedJson,
                          `§3.1 recommends ${testCase.expectedJson}, got ${wrote?.json ?? describe(wrote)}`);
                }
            }

            // Survey: whether they chose the same spelling. Recorded, never failed.
            agreement(impls, judge, testCase.id, 'wrote the same spelling', 'survey', key, 'toJson', 'json');

        }

    }

    // --- suite: default-readings, the other path no other suite takes ---

    /**
     * What a caller who asked for nothing gets on the way *in*.
     *
     * Every other JSON comparison here passes `readings: 'auto'` (TypeScript) or
     * `Readings = Auto` (C#), because what they compare is the conversion
     * metrological-text.md Section 3.2 describes. That is right, and it has a
     * cost: a suite that overrides a default cannot see a divergence in it. The
     * two implementations disagreed about this exact default for a day - one
     * examined every string, the other none - and every row here stayed green.
     *
     * Section 3.2 is what makes these normative rather than a survey: which
     * strings are examined is the caller's to name, and a converter SHOULD
     * examine none until told.
     */
    for (const testCase of vectors['default-readings']) {

        const key   = `default-readings:${testCase.id}`;
        const judge = judgeFor(key);
        const klass = testCase.class ?? 'normative';

        for (const [impl, results] of impls) {
            const recorded = checkOf(results, key, 'defaultReadings');
            judge(testCase.id, 'a caller who asked for nothing gets no readings', impl, klass,
                  recorded?.status === 'ok' && recorded.hex === testCase.expected,
                  `expected ${testCase.expected}, got ${describe(recorded)}`);
        }

        agreement(impls, judge, testCase.id, 'agree on what the default does', klass, key, 'defaultReadings', 'hex');

    }

    // --- suite: documents ---

    for (const testCase of vectors['documents']) {

        const key       = `documents:${testCase.id}`;
        const judge = judgeFor(key);
        const jsonClass = testCase.jsonClass ?? (testCase.json !== undefined ? 'normative' : 'survey');

        for (const [impl, results] of impls) {

            const toJson = checkOf(results, key, 'toJson');

            if (testCase.expectToJsonError === true) {
                judge(testCase.id, 'toJson', impl, 'normative',
                      rejected(toJson, 'toJson'),
                      `must refuse, got ${describe(toJson)}`);
                continue;
            }

            if (testCase.json !== undefined)
                judge(testCase.id, 'toJson', impl, jsonClass,
                      toJson?.status === 'ok' && toJson.json === testCase.json,
                      `expected ${testCase.json}, got ${describe(toJson)}`);
            else
                judge(testCase.id, 'toJson', impl, 'survey', toJson?.status === 'ok', describe(toJson));

            const roundtrip = checkOf(results, key, 'roundtrip');

            if (testCase.roundtripHex !== undefined)
                judge(testCase.id, 'roundtrip', impl, 'normative',
                      roundtrip?.status === 'ok' && roundtrip.hex === testCase.roundtripHex,
                      `expected ${testCase.roundtripHex}, got ${describe(roundtrip)}`);
            else if (testCase.roundtrip === true)
                judge(testCase.id, 'roundtrip', impl, 'normative',
                      roundtrip?.status === 'ok' && roundtrip.hex === testCase.cborHex,
                      `expected ${testCase.cborHex}, got ${describe(roundtrip)}`);
            else
                judge(testCase.id, 'roundtrip', impl, 'survey',
                      roundtrip?.status === 'ok',
                      describe(roundtrip));

        }

        if (testCase.json !== undefined)
            agreement(impls, judge, testCase.id, 'document JSON', jsonClass, key, 'toJson', 'json');
        if (testCase.roundtripHex !== undefined || testCase.roundtrip === true)
            agreement(impls, judge, testCase.id, 'document round trip', 'normative', key, 'roundtrip', 'hex');

        // cross-feed: my JSON, converted back by the other implementation
        if (testCase.expectToJsonError === true)
            continue;

        for (const [impl, own, otherName, otherCross] of exchanges) {

            const toJson = checkOf(own, key, 'toJson');
            if (toJson?.status !== 'ok')
                continue;

            const back  = checkOf(otherCross, `json-to-cbor:xdoc-${testCase.id}`, 'toCbor');
            const expected = testCase.roundtripHex ?? (testCase.roundtrip === true ? testCase.cborHex : undefined);
            const klass = expected !== undefined ? 'normative' : 'survey';
            judge(testCase.id, `cross-json ${impl}→${otherName}`, otherName, klass,
                  expected !== undefined
                      ? back?.status === 'ok' && back.hex === expected
                      : back?.status === 'ok',
                  `${otherName} converting the JSON written by ${impl}: ` +
                  (expected !== undefined ? `expected ${expected}, got ${describe(back)}` : describe(back)));

        }

    }

    // --- suite: json-to-cbor ---

    for (const testCase of vectors['json-to-cbor']) {

        const key   = `json-to-cbor:${testCase.id}`;
        const judge = judgeFor(key);
        const klass = testCase.class ?? (testCase.cborHex !== undefined ? 'normative' : 'survey');

        if (testCase.cborHex !== undefined)
            agreement(impls, judge, testCase.id, 'JSON to bytes', klass, key, 'toCbor', 'hex');
        for (const [impl, results] of impls) {
            const toCbor = checkOf(results, key, 'toCbor');
            if (testCase.cborHex !== undefined && klass === 'normative')
                judge(testCase.id, 'toCbor', impl, 'normative',
                      toCbor?.status === 'ok' && toCbor.hex === testCase.cborHex,
                      `expected ${testCase.cborHex}, got ${describe(toCbor)}`);
            else
                judge(testCase.id, 'toCbor', impl, 'survey', toCbor?.status === 'ok', describe(toCbor));
        }

    }
}
