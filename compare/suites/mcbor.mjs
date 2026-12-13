import { agreement, checkOf, describe, validWire } from '../observations.mjs';
import { measurementCases } from '../cross-feed.mjs';
import { rejected } from '../outcomes.mjs';

export function mcbor({ vectors, exchanges, impls, judgeFor }) {
    for (const [key, testCase] of measurementCases(vectors)) {
        const judge = judgeFor(key);
        const canonicalHex = testCase.canonicalHex ?? testCase.hex;
        const textHex      = testCase.textHex ?? canonicalHex;
        const hexClass     = testCase.canonicalHexClass ?? 'normative';
        const textClass    = testCase.textClass ?? 'normative';

        for (const [impl, results] of impls) {

            const decode = checkOf(results, key, 'decode');
            judge(testCase.id, 'decode', impl, 'normative',
                  decode?.status === 'ok', describe(decode));

            // Explicit unity can survive binary decoding or be normalized.
            // Neither permits a change to any other part of the reading.
            const reencode = checkOf(results, key, 'reencode');
            if (decode?.status === 'ok')
                judge(testCase.id, 'reencode', impl, hexClass,
                      reencode?.status === 'ok' && validWire(testCase, reencode.hex),
                      'expected ' + [...new Set([canonicalHex, textHex])].join(' or ') + ', got ' + describe(reencode));

            const format = checkOf(results, key, 'format');
            if (decode?.status === 'ok' && testCase.text !== undefined)
                judge(testCase.id, 'format', impl, textClass,
                      format?.status === 'ok' && format.text === testCase.text,
                      `expected ${JSON.stringify(testCase.text)}, got ${describe(format)}`);
            else if (decode?.status === 'ok')
                judge(testCase.id, 'format', impl, 'survey', true, describe(format));

            if (testCase.text !== undefined) {
                const parse = checkOf(results, key, 'parse');
                judge(testCase.id, 'parse', impl, textClass,
                      parse?.status === 'ok' && parse.hex === textHex,
                      `parsing the canonical text: expected ${textHex}, got ${describe(parse)}`);
            }

            (testCase.parseTexts ?? []).forEach((entry, index) => {
                const parse    = checkOf(results, key, `parse:${index}`);
                const expected = entry.hex ?? textHex;
                const klass    = entry.expect === 'survey' ? 'survey' : 'normative';
                const pass     = entry.expect === 'reject'
                                     ? rejected(parse, 'parse')
                                     : parse?.status === 'ok' && parse.hex === expected;
                judge(testCase.id, `parse ${JSON.stringify(entry.text)}`, impl, klass, pass,
                      entry.expect === 'reject'
                          ? `must reject, got ${describe(parse)}`
                          : `expected ${expected}, got ${describe(parse)}`);
            });

        }

        agreement(impls, judge, testCase.id, 'canonical text', textClass, key, 'format', 'text');
        agreement(impls, judge, testCase.id, 'canonical text to bytes', textClass, key, 'parse', 'hex');
        if (testCase.textHex === undefined)
            agreement(impls, judge, testCase.id, 're-encoded bytes', hexClass, key, 'reencode', 'hex');

        // cross-feed: my canonical text, parsed by the other implementation
        for (const [impl, own, otherName, otherCross] of exchanges) {

            const format = checkOf(own, key, 'format');
            if (format?.status !== 'ok')
                continue;

            const parsed = checkOf(otherCross, `parse-texts:xtext-${testCase.id}`, 'parse');
            const klass  = hexClass === 'normative' && textClass === 'normative' ? 'normative' : 'survey';
            judge(testCase.id, `cross-text ${impl}→${otherName}`, otherName, klass,
                  parsed?.status === 'ok' && parsed.hex === textHex,
                  `${otherName} parsing ${JSON.stringify(format.text)} (written by ${impl}): expected ${textHex}, got ${describe(parsed)}`);

        }

        for (const [source, own, target, result] of exchanges) {
            const ascii = checkOf(own, key, 'formatAscii');
            if (ascii?.status !== 'ok') continue;
            const parsed = checkOf(result, 'parse-texts:xtext-ascii-' + testCase.id, 'parse');
            const klass = hexClass === 'normative' && textClass === 'normative' ? 'normative' : 'survey';
            judge(testCase.id, 'cross-text-ascii ' + source + '→' + target, target, klass,
                  parsed?.status === 'ok' && parsed.hex === textHex,
                  'ASCII ' + ascii.text + ': expected ' + textHex + ', got ' + describe(parsed));
        }
    }

    // --- suite: values-invalid ---

    for (const testCase of vectors['values-invalid']) {

        const key    = `values-invalid:${testCase.id}`;
        const judge = judgeFor(key);
        const klass  = (testCase.expect ?? 'reject') === 'survey' ? 'survey' : 'normative';
        const check  = testCase.hex !== undefined ? 'decode' : 'parse';

        for (const [impl, results] of impls) {
            const recorded = checkOf(results, key, check);
            judge(testCase.id, check, impl, klass,
                  rejected(recorded, check),
                  klass === 'normative'
                      ? `must reject (${testCase.reason}), got ${describe(recorded)}`
                      : describe(recorded));
        }

    }

    // --- suite: default-encoding, the path no other suite takes ---

    /**
     * The one question here is whether "default settings" is enough.
     *
     * Every other comparison in this project passes CBORWriterOptions.Canonical on
     * the C# side, so the non-deterministic default writer - the one a caller who
     * asked for nothing gets - was covered by no vector. Specification Section 6
     * makes this normative rather than a matter of taste: the encoding of a given
     * metrological value is a function of the value alone, so an encoder that
     * writes anything else has violated it whatever its options say.
     *
     * The expected bytes are the specification annex's own, cited per case.
     */
    for (const testCase of vectors['default-encoding']) {

        const key   = `default-encoding:${testCase.id}`;
        const judge = judgeFor(key);
        const klass = testCase.class ?? 'normative';

        for (const [impl, results] of impls) {
            const recorded = checkOf(results, key, 'defaultEncoding');
            judge(testCase.id, 'default options still produce the canonical bytes', impl, klass,
                  recorded?.status === 'ok' && recorded.hex === testCase.expected,
                  `expected ${testCase.expected} (annex case '${testCase.source}'), got ${describe(recorded)}`);
        }

        agreement(impls, judge, testCase.id, 'agree on the default encoding', klass, key, 'defaultEncoding', 'hex');

    }

    // --- suite: cbor-robustness, the layer beneath ---

    /**
     * Two questions per case, and the second is the one that is easy to forget.
     *
     * Did each library accept or refuse the bytes, as the case demands? And, where
     * both accepted, did they read the *same* value out of them? "Both accepted it"
     * is not agreement: two decoders can accept one byte string and disagree about
     * what it says, which is precisely the failure a UTF-8 case is looking for.
     *
     * The survey cases at the nesting bound are recorded rather than judged. Where
     * exactly a depth count starts is documented by neither library, and an
     * off-by-one in a resource guard is not a conformance failure - but it is worth
     * writing down, because it is what a maintainer needs before changing 64.
     */
    for (const testCase of vectors['cbor-robustness']) {

        const key    = `cbor-robustness:${testCase.id}`;
        const judge = judgeFor(key);
        const klass  = testCase.class ?? 'normative';
        const reject = testCase.expect === 'reject';

        for (const [impl, results] of impls) {

            const recorded = checkOf(results, key, 'decode');

            judge(testCase.id, reject ? 'refuses' : 'reads', impl, klass,
                  reject ? rejected(recorded, 'decode')
                         : recorded?.status === 'ok',
                  reject ? `must refuse (${testCase.reason}), got ${describe(recorded)}`
                         : `must read, got ${describe(recorded)}`);

        }

        // Accepting the same bytes is only half of it: the two have to have read
        // the same thing out of them.
        if (!reject) {

            agreement(impls, judge, testCase.id, 'agree on what it says', klass, key, 'decode', 'hex');

        }

    }
}
