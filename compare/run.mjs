/*
 * Conformance comparison driver.
 *
 * Phase 1: run the C# and the TypeScript runner over the shared vectors.
 * Phase 2: cross-feed — each implementation's document JSON and each
 *          implementation's canonical text is handed to the *other*
 *          implementation to convert back.
 * Then every recorded behaviour is judged against the vector expectations
 * (normative vs survey) and against the other implementation, and the whole
 * picture is written to results/report.md.
 *
 * Usage: node compare/run.mjs [--skip-run] [--offline]
 *   --skip-run  reuse results/*.json from a previous run (judge + report only)
 */

import { execFileSync }                                       from 'node:child_process';
import { existsSync, copyFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve }                             from 'node:path';
import { fileURLToPath }                                      from 'node:url';

const root       = resolve(dirname(fileURLToPath(import.meta.url)), '..');

// The vectors are the normative annex of the specification and live with it;
// this repository contributes the runners, the cross-feed and the judgement.
const vectorsDir = join(root, 'libs', 'specification', 'MetrologicalCBOR', 'test-vectors');

// COSE is not part of the tag specification — it is how a metrological value
// is signed, not what one is — so its vectors belong to this repository.
const coseDir    = join(root, 'vectors');

const resultsDir = join(root, 'results');
const skipRun    = process.argv.includes('--skip-run');

mkdirSync(resultsDir, { recursive: true });

// ----------------------------------------------------------------- running --

function sh(command, args, options = {}) {
    console.log(`> ${command} ${args.join(' ')}`);
    execFileSync(command, args, { stdio: 'inherit', shell: process.platform === 'win32', ...options });
}

const tsRunnerDir = join(root, 'runners', 'typescript');

function runCSharp(outputFile, ...inputs) {
    sh('dotnet', ['run', '--project', join('runners', 'csharp', 'ConformanceRunner'), '-c', 'Release', '--',
        outputFile, ...inputs], { cwd: root });
}

const coseDirTS = join(root, 'libs', 'COSE.TS');

function runTypeScript(outputFile, ...inputs) {
    if (!existsSync(join(tsRunnerDir, 'node_modules', 'tsx')))
        sh('npm', ['install', '--no-audit', '--no-fund'], { cwd: tsRunnerDir });
    // The COSE package carries the one cryptography dependency of this suite;
    // the runner imports it from source, as it does the mCBOR implementation.
    if (!existsSync(join(coseDirTS, 'node_modules', '@noble', 'curves')))
        sh('npm', ['install', '--no-audit', '--no-fund'], { cwd: coseDirTS });
    sh('npx', ['tsx', 'runner.ts', outputFile, ...inputs], { cwd: tsRunnerDir });
}

/**
 * The third reader of FINDINGS.md §27.
 *
 * It answers one question about the certificates of cose-x509-messages — is
 * each of them a single DER encoding — with System.Formats.Asn1, which is
 * neither of the two readers under test and belongs to neither project. It
 * references nothing: see tools/DerArbiter for why that is the whole point.
 */
function runArbiter(outputFile, ...inputs) {
    sh('dotnet', ['run', '--project', join('tools', 'DerArbiter'), '-c', 'Release', '--',
        outputFile, ...inputs], { cwd: root });
}

const phase1CSharp  = join(resultsDir, 'csharp.json');
const phase1TS      = join(resultsDir, 'typescript.json');
const phase1Arbiter = join(resultsDir, 'arbiter.json');

if (!skipRun) {
    runCSharp(phase1CSharp, vectorsDir, coseDir);
    runTypeScript(phase1TS, vectorsDir, coseDir);
    runArbiter(phase1Arbiter, join(coseDir, 'cose-x509-messages.json'));
}

const loadResults = file => JSON.parse(readFileSync(file, 'utf8'));

let csharp = loadResults(phase1CSharp);
let ts     = loadResults(phase1TS);

const arbiter = loadResults(phase1Arbiter);

// ------------------------------------------------------------- cross-feeds --

const vectors = {};
for (const name of ['values.json', 'values-invalid.json', 'documents.json', 'json-to-cbor.json']) {
    const suite = JSON.parse(readFileSync(join(vectorsDir, name), 'utf8'));
    vectors[suite.suite] = suite.cases;
}
// The suites that live here rather than in the specification's annex, because
// they are not what a metrological value *is*: COSE is how one is signed, and
// cbor-robustness is the layer beneath the one the specification describes.
for (const name of ['cose-sign.json', 'cose-crit.json', 'cose-mac0.json', 'cose-encrypt.json',
                    'cose-ecdh.json', 'cose-sign1-messages.json',
                    'cose-x509.json', 'cose-x509-messages.json',
                    'cbor-robustness.json', 'default-encoding.json',
                    'default-readings.json', 'json-escapes.json', 'json-tags.json']) {
    const suite = JSON.parse(readFileSync(join(coseDir, name), 'utf8'));
    vectors[suite.suite] = suite.cases;
}

function crossVectorsFrom(sourceResults) {

    const jsonCases = [];
    const textCases = [];
    const coseCases = [];
    const mac0Cases = [];
    const encCases  = [];
    const x509Cases = [];

    for (const testCase of vectors['documents']) {
        const recorded = sourceResults.results[`documents:${testCase.id}`];
        if (recorded?.toJson?.status === 'ok')
            jsonCases.push({ id: `xdoc-${testCase.id}`, json: recorded.toJson.json });
    }

    // The escape cases matter here more than anywhere: JSON permits several
    // spellings of one string, so the two implementations are *allowed* to
    // write different text - and are not allowed to fail on each other's.
    for (const testCase of vectors['json-escapes']) {
        const recorded = sourceResults.results[`json-escapes:${testCase.id}`];
        if (recorded?.toJson?.status === 'ok')
            jsonCases.push({ id: `xesc-${testCase.id}`, json: recorded.toJson.json });
    }

    for (const testCase of vectors['values']) {

        const recorded = sourceResults.results[`values:${testCase.id}`];

        if (recorded?.format?.status === 'ok')
            textCases.push({ id: `xtext-${testCase.id}`, text: recorded.format.text });

        // The ASCII rendering is a second spelling of the same reading and
        // must cross-parse just like the canonical one. Only the TypeScript
        // runner records it; the C# implementation has one canonical output.
        if (recorded?.formatAscii?.status === 'ok')
            textCases.push({ id: `xtext-ascii-${testCase.id}`, text: recorded.formatAscii.text });

    }

    // Every signed message one implementation produced, for the other one to
    // verify. The case travels with it, because a verifier needs to know which
    // key, which algorithm and whether the payload was detached — none of
    // which is guessable from the bytes alone.
    for (const testCase of vectors['cose-sign']) {
        const recorded = sourceResults.results[`cose-sign:${testCase.id}`];
        if (recorded?.message?.status === 'ok')
            coseCases.push({ ...testCase, id: `xcose-${testCase.id}`, message: recorded.message.hex });
    }

    // Every authenticated message one implementation produced, for the other
    // one to check. A MAC needs no arrangement to be comparable, so this is
    // the plainest cross-feed in the suite.
    for (const testCase of vectors['cose-mac0']) {
        const recorded = sourceResults.results[`cose-mac0:${testCase.id}`];
        if (recorded?.message?.status === 'ok')
            mac0Cases.push({ ...testCase, id: `xmac0-${testCase.id}`, message: recorded.message.hex });
    }

    // Every encrypted or enveloped message one implementation produced, for
    // the other one to open. A detached ciphertext travels alongside, since
    // the message deliberately does not carry it.
    for (const testCase of vectors['cose-encrypt']) {
        const recorded = sourceResults.results[`cose-encrypt:${testCase.id}`];
        if (recorded?.message?.status === 'ok')
            encCases.push({ ...testCase,
                            id: `xenc-${testCase.id}`,
                            message: recorded.message.hex,
                            detachedCiphertext: recorded.ciphertext?.hex });
    }

    // ECDH-ES rides the same cross-feed: its ids carry an ecdh- prefix, so
    // they cannot meet the cose-encrypt ones. A case that has to be refused
    // was never produced by anybody and has nothing to hand over.
    for (const testCase of vectors['cose-ecdh']) {
        if (testCase.expected === 'reject')
            continue;
        const recorded = sourceResults.results[`cose-ecdh:${testCase.id}`];
        if (recorded?.message?.status === 'ok')
            encCases.push({ ...testCase,
                            id: `xenc-${testCase.id}`,
                            message: recorded.message.hex,
                            detachedCiphertext: recorded.ciphertext?.hex });
    }

    // Every chained message one implementation produced, for the other one to
    // walk to an anchor. This is where two DER parsers meet: the chain travels
    // inside the message, so the receiving side has to read certificates it did
    // not itself encode.
    for (const testCase of vectors['cose-x509']) {
        const recorded = sourceResults.results[`cose-x509:${testCase.id}`];
        if (recorded?.message?.status === 'ok')
            x509Cases.push({ ...testCase, id: `xx509-${testCase.id}`, message: recorded.message.hex });
    }

    return [
        { suite: 'json-to-cbor',       description: 'cross-feed', cases: jsonCases },
        { suite: 'parse-texts',        description: 'cross-feed', cases: textCases },
        { suite: 'cose-verify',        description: 'cross-feed', cases: coseCases },
        { suite: 'cose-mac0-verify',   description: 'cross-feed', cases: mac0Cases },
        { suite: 'cose-decrypt',       description: 'cross-feed', cases: encCases },
        { suite: 'cose-x509-validate', description: 'cross-feed', cases: x509Cases },
    ];
}

const crossForTS     = join(resultsDir, 'cross-from-csharp');
const crossForCSharp = join(resultsDir, 'cross-from-typescript');

if (!skipRun) {

    for (const [prefix, source] of [[crossForTS, csharp], [crossForCSharp, ts]]) {
        const [jsonSuite, textSuite, coseSuite, mac0Suite, encSuite, x509Suite] = crossVectorsFrom(source);
        writeFileSync(`${prefix}-json.json`, JSON.stringify(jsonSuite, null, 2));
        writeFileSync(`${prefix}-text.json`, JSON.stringify(textSuite, null, 2));
        writeFileSync(`${prefix}-cose.json`, JSON.stringify(coseSuite, null, 2));
        writeFileSync(`${prefix}-mac0.json`, JSON.stringify(mac0Suite, null, 2));
        writeFileSync(`${prefix}-enc.json`,  JSON.stringify(encSuite,  null, 2));
        writeFileSync(`${prefix}-x509.json`, JSON.stringify(x509Suite, null, 2));
    }

    // The chained cases name their certificates rather than carrying them, so
    // the corpus has to travel to wherever the cross-feed files are read from.
    copyFileSync(join(coseDir, 'cose-x509-corpus.json'), join(resultsDir, 'cose-x509-corpus.json'));

    runCSharp(join(resultsDir, 'csharp-cross.json'),
              `${crossForCSharp}-json.json`, `${crossForCSharp}-text.json`,
              `${crossForCSharp}-cose.json`, `${crossForCSharp}-mac0.json`,
              `${crossForCSharp}-enc.json`,  `${crossForCSharp}-x509.json`);

    runTypeScript(join(resultsDir, 'typescript-cross.json'),
                  `${crossForTS}-json.json`, `${crossForTS}-text.json`,
                  `${crossForTS}-cose.json`, `${crossForTS}-mac0.json`,
                  `${crossForTS}-enc.json`,  `${crossForTS}-x509.json`);

}

const csharpCross = loadResults(join(resultsDir, 'csharp-cross.json'));
const tsCross     = loadResults(join(resultsDir, 'typescript-cross.json'));

// ---------------------------------------------------------------- judging --

/** @type {{caseId: string, check: string, impl: string, klass: 'normative'|'survey', outcome: 'pass'|'fail'|'info', detail: string}[]} */
const verdicts = [];

function judge(caseId, check, impl, klass, pass, detail) {
    verdicts.push({
        caseId, check, impl, klass,
        outcome: klass === 'normative' ? (pass ? 'pass' : 'fail') : 'info',
        pass, detail,
    });
}

const impls = [['csharp', csharp], ['typescript', ts]];

function checkOf(results, key, check) {
    return results.results[key]?.[check];
}

function describe(recorded) {
    if (recorded === undefined)            return 'not recorded';
    if (recorded.status === 'error')       return `error: ${recorded.message}`;
    if (recorded.verified === true)        return 'verified';
    if (recorded.verified === false)       return `NOT verified: ${recorded.reason}`;
    if (recorded.hex  !== undefined)       return `ok: ${recorded.hex}`;
    if (recorded.text !== undefined)       return `ok: ${JSON.stringify(recorded.text)}`;
    if (recorded.json !== undefined)       return `ok: ${recorded.json}`;
    return 'ok';
}

// --- suite: values ---

for (const testCase of vectors['values']) {

    const key          = `values:${testCase.id}`;
    const canonicalHex = testCase.canonicalHex ?? testCase.hex;
    const hexClass     = testCase.canonicalHexClass ?? 'normative';
    const textClass    = testCase.textClass ?? 'normative';

    for (const [impl, results] of impls) {

        const decode = checkOf(results, key, 'decode');
        judge(testCase.id, 'decode', impl, 'normative',
              decode?.status === 'ok', describe(decode));

        const reencode = checkOf(results, key, 'reencode');
        if (decode?.status === 'ok')
            judge(testCase.id, 'reencode', impl, hexClass,
                  reencode?.status === 'ok' && reencode.hex === canonicalHex,
                  `expected ${canonicalHex}, got ${describe(reencode)}`);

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
                  parse?.status === 'ok' && parse.hex === canonicalHex,
                  `parsing the canonical text: expected ${canonicalHex}, got ${describe(parse)}`);
        }

        (testCase.parseTexts ?? []).forEach((entry, index) => {
            const parse    = checkOf(results, key, `parse:${index}`);
            const expected = entry.hex ?? canonicalHex;
            const klass    = entry.expect === 'survey' ? 'survey' : 'normative';
            const pass     = entry.expect === 'reject'
                                 ? parse?.status === 'error'
                                 : parse?.status === 'ok' && parse.hex === expected;
            judge(testCase.id, `parse ${JSON.stringify(entry.text)}`, impl, klass, pass,
                  entry.expect === 'reject'
                      ? `must reject, got ${describe(parse)}`
                      : `expected ${expected}, got ${describe(parse)}`);
        });

    }

    // cross-feed: my canonical text, parsed by the other implementation
    for (const [impl, own, otherName, otherCross] of [
             ['csharp', csharp, 'typescript', tsCross],
             ['typescript', ts, 'csharp', csharpCross]]) {

        const format = checkOf(own, key, 'format');
        if (format?.status !== 'ok')
            continue;

        const parsed = checkOf(otherCross, `parse-texts:xtext-${testCase.id}`, 'parse');
        const klass  = hexClass === 'normative' && textClass === 'normative' ? 'normative' : 'survey';
        judge(testCase.id, `cross-text ${impl}→${otherName}`, otherName, klass,
              parsed?.status === 'ok' && parsed.hex === canonicalHex,
              `${otherName} parsing ${JSON.stringify(format.text)} (written by ${impl}): expected ${canonicalHex}, got ${describe(parsed)}`);

    }

    // cross-feed: the TypeScript ASCII rendering, parsed by C#. A second
    // spelling of the same reading, held to the same expectation.
    {

        const ascii = checkOf(ts, key, 'formatAscii');

        if (ascii?.status === 'ok') {

            const parsed = checkOf(csharpCross, `parse-texts:xtext-ascii-${testCase.id}`, 'parse');
            const klass  = hexClass === 'normative' && textClass === 'normative' ? 'normative' : 'survey';
            judge(testCase.id, 'cross-text-ascii typescript→csharp', 'csharp', klass,
                  parsed?.status === 'ok' && parsed.hex === canonicalHex,
                  `csharp parsing the ASCII form ${JSON.stringify(ascii.text)} (written by typescript): expected ${canonicalHex}, got ${describe(parsed)}`);

        }

    }

}

// --- suite: values-invalid ---

for (const testCase of vectors['values-invalid']) {

    const key    = `values-invalid:${testCase.id}`;
    const klass  = (testCase.expect ?? 'reject') === 'survey' ? 'survey' : 'normative';
    const check  = testCase.hex !== undefined ? 'decode' : 'parse';

    for (const [impl, results] of impls) {
        const recorded = checkOf(results, key, check);
        judge(testCase.id, check, impl, klass,
              recorded?.status === 'error',
              klass === 'normative'
                  ? `must reject (${testCase.reason}), got ${describe(recorded)}`
                  : describe(recorded));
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
    const klass  = testCase.class ?? 'normative';
    const reject = testCase.expect === 'reject';

    for (const [impl, results] of impls) {

        const produced = checkOf(results, key, 'toJson');

        judge(testCase.id, reject ? 'refuses' : 'converts', impl, klass,
              reject ? produced?.status === 'error'
                     : produced?.status === 'ok' && produced.json === testCase.expectedJson,
              reject ? `must refuse (${testCase.reason}), got ${describe(produced)}` : `expected ${testCase.expectedJson}, got ${describe(produced)}`);

    }

    if (!reject) {
        const mine  = checkOf(csharp, key, 'toJson');
        const yours = checkOf(ts,     key, 'toJson');
        judge(testCase.id, 'agree on the JSON', 'csharp↔typescript', klass,
              mine?.status === 'ok' && mine.json !== undefined && mine.json === yours?.json,
              `C#: ${mine?.json ?? describe(mine)} / TS: ${yours?.json ?? describe(yours)}`);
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
    const klass = testCase.class ?? 'normative';

    if (testCase.direction === 'read') {

        const reject = testCase.expect === 'reject';

        for (const [impl, results] of impls) {

            const recorded = checkOf(results, key, 'toCbor');

            judge(testCase.id, reject ? 'refuses' : 'reads', impl, klass,
                  reject
                      ? recorded?.status === 'error'
                      : recorded?.status === 'ok' &&
                        (testCase.expected === undefined || recorded.hex === testCase.expected),
                  reject ? `must refuse (${testCase.reason}), got ${describe(recorded)}` : `expected ${testCase.expected}, got ${describe(recorded)}`);

        }

        if (!reject) {
            const mine  = checkOf(csharp, key, 'toCbor');
            const yours = checkOf(ts,     key, 'toCbor');
            judge(testCase.id, 'agree on the bytes', 'csharp↔typescript', klass,
                  mine?.status === 'ok' && mine.hex !== undefined && mine.hex === yours?.hex,
                  `C#: ${describe(mine)} / TS: ${describe(yours)}`);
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
        const mine  = checkOf(csharp, key, 'toJson');
        const yours = checkOf(ts,     key, 'toJson');
        judge(testCase.id, 'wrote the same spelling', 'csharp↔typescript', 'survey',
              mine?.status === 'ok' && mine.json !== undefined && mine.json === yours?.json,
              `C#: ${mine?.json ?? describe(mine)} / TS: ${yours?.json ?? describe(yours)}`);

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
    const klass = testCase.class ?? 'normative';

    for (const [impl, results] of impls) {
        const recorded = checkOf(results, key, 'defaultEncoding');
        judge(testCase.id, 'default options still produce the canonical bytes', impl, klass,
              recorded?.status === 'ok' && recorded.hex === testCase.expected,
              `expected ${testCase.expected} (annex case '${testCase.source}'), got ${describe(recorded)}`);
    }

    const mine  = checkOf(csharp, key, 'defaultEncoding');
    const yours = checkOf(ts,     key, 'defaultEncoding');

    judge(testCase.id, 'agree on the default encoding', 'csharp↔typescript', klass,
          mine?.status === 'ok' && mine.hex !== undefined && mine.hex === yours?.hex,
          `C#: ${describe(mine)} / TS: ${describe(yours)}`);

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
    const klass = testCase.class ?? 'normative';

    for (const [impl, results] of impls) {
        const recorded = checkOf(results, key, 'defaultReadings');
        judge(testCase.id, 'a caller who asked for nothing gets no readings', impl, klass,
              recorded?.status === 'ok' && recorded.hex === testCase.expected,
              `expected ${testCase.expected}, got ${describe(recorded)}`);
    }

    const mine  = checkOf(csharp, key, 'defaultReadings');
    const yours = checkOf(ts,     key, 'defaultReadings');

    judge(testCase.id, 'agree on what the default does', 'csharp↔typescript', klass,
          mine?.status === 'ok' && mine.hex !== undefined && mine.hex === yours?.hex,
          `C#: ${describe(mine)} / TS: ${describe(yours)}`);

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
    const klass  = testCase.class ?? 'normative';
    const reject = testCase.expect === 'reject';

    for (const [impl, results] of impls) {

        const recorded = checkOf(results, key, 'decode');

        judge(testCase.id, reject ? 'refuses' : 'reads', impl, klass,
              reject ? recorded?.status === 'error'
                     : recorded?.status === 'ok',
              reject ? `must refuse (${testCase.reason}), got ${describe(recorded)}`
                     : `must read, got ${describe(recorded)}`);

    }

    // Accepting the same bytes is only half of it: the two have to have read
    // the same thing out of them.
    if (!reject) {

        const mine  = checkOf(csharp, key, 'decode');
        const yours = checkOf(ts,     key, 'decode');

        judge(testCase.id, 'agree on what it says', 'csharp↔typescript', klass,
              mine?.status === 'ok' && mine.hex !== undefined && mine.hex === yours?.hex,
              `C#: ${describe(mine)} / TS: ${describe(yours)}`);

    }

}


// --- suite: documents ---

for (const testCase of vectors['documents']) {

    const key       = `documents:${testCase.id}`;
    const jsonClass = testCase.jsonClass ?? (testCase.json !== undefined ? 'normative' : 'survey');

    for (const [impl, results] of impls) {

        const toJson = checkOf(results, key, 'toJson');

        if (testCase.expectToJsonError === true) {
            judge(testCase.id, 'toJson', impl, 'normative',
                  toJson?.status === 'error',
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

    // cross-feed: my JSON, converted back by the other implementation
    if (testCase.expectToJsonError === true)
        continue;

    for (const [impl, own, otherName, otherCross] of [
             ['csharp', csharp, 'typescript', tsCross],
             ['typescript', ts, 'csharp', csharpCross]]) {

        const toJson = checkOf(own, key, 'toJson');
        if (toJson?.status !== 'ok')
            continue;

        const back  = checkOf(otherCross, `json-to-cbor:xdoc-${testCase.id}`, 'toCbor');
        const klass = testCase.roundtrip === true ? 'normative' : 'survey';
        const expected = testCase.roundtrip === true ? testCase.cborHex : undefined;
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
    const klass = testCase.class ?? (testCase.cborHex !== undefined ? 'normative' : 'survey');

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

// --- suite: cose-sign, and the cross-signing that is the point of it ---

/**
 * What a second implementation has to agree with, and why each one matters.
 *
 * `toBeSigned` is the structure claim: two implementations that disagree here
 * disagree about what a signature *means*, and no amount of correct
 * cryptography further down would help. `signature` is the arithmetic claim,
 * available only because both sides sign deterministically. `message` is the
 * serialization claim, and `thumbprint` the identity one.
 */
const COSE_AGREEMENTS = [
    ['toBeSigned',  'the structure that was signed'],
    ['toBeSigned2', 'the structure the second party signed'],
    ['signature',   'the signature bytes'],
    ['signature2',  'the second signature bytes'],
    ['message',     'the complete signed message'],
    ['thumbprint',  'the RFC 9679 key thumbprint'],
    ['thumbprint2', 'the second key thumbprint'],
];

for (const testCase of vectors['cose-sign']) {

    const key   = `cose-sign:${testCase.id}`;
    const klass = testCase.class ?? 'normative';

    for (const [check, what] of COSE_AGREEMENTS) {

        const a = checkOf(csharp, key, check);
        const b = checkOf(ts,     key, check);

        // Only the two-party shapes record a second signature.
        if (a === undefined && b === undefined)
            continue;

        judge(testCase.id, `agree ${check}`, 'csharp↔typescript', klass,
              a?.status === 'ok' && b?.status === 'ok' && a.hex === b.hex,
              `${what}: csharp ${describe(a)}, typescript ${describe(b)}`);

    }

    // The cross-signing itself: each implementation verifying what the other
    // one signed. This is the claim that a signed metrological record made by
    // one of them is checkable by the other.
    for (const [impl, own, otherName, otherCross] of [
             ['csharp', csharp, 'typescript', tsCross],
             ['typescript', ts, 'csharp', csharpCross]]) {

        const message = checkOf(own, key, 'message');

        if (message?.status !== 'ok') {
            judge(testCase.id, `cross-verify ${impl}→${otherName}`, otherName, klass, false,
                  `${impl} produced no message to verify: ${describe(message)}`);
            continue;
        }

        const verified = checkOf(otherCross, `cose-verify:xcose-${testCase.id}`, 'verify');

        judge(testCase.id, `cross-verify ${impl}→${otherName}`, otherName, klass,
              verified?.status === 'ok' && verified.verified === true,
              `${otherName} verifying the message signed by ${impl}: ${describe(verified)}`);

    }

}

// --- suite: cose-crit, the one demand a sender can make of a verifier ---

/**
 * A crit case passes when the implementation reaches the verdict RFC 9052
 * Section 3.1 prescribes — and there are two honourable ways to refuse.
 *
 * A library may decline to *build* a message the RFC forbids, and a library may
 * build it and then refuse to verify it. Both are correct; only accepting it is
 * wrong. The suite therefore treats "the signer refused" as a pass on a reject
 * case, and records which of the two answers each implementation gave, because
 * the difference is worth knowing even though neither is a failure.
 *
 * Where both built the message the bytes are compared as well: these are
 * deterministic signatures over a protected bucket the vector fully describes,
 * so a difference there is a difference about how a crit array is encoded.
 */
for (const testCase of vectors['cose-crit']) {

    const key    = `cose-crit:${testCase.id}`;
    const klass  = testCase.class ?? 'normative';
    const reject = testCase.expected === 'reject';

    for (const [impl, results] of impls) {

        const built    = checkOf(results, key, 'message');
        const verified = checkOf(results, key, 'verify');

        if (reject)
            judge(testCase.id, 'refuses', impl, klass,
                  built?.status === 'error' ||
                  (verified?.status === 'ok' && verified.verified === false),
                  `must refuse (${testCase.reason}); signing: ${describe(built)}, verifying: ${describe(verified)}`);

        else
            judge(testCase.id, 'honours', impl, klass,
                  built?.status === 'ok' &&
                  verified?.status === 'ok' && verified.verified === true,
                  `must sign and verify; signing: ${describe(built)}, verifying: ${describe(verified)}`);

    }

    // Deterministic signatures over a bucket the vector fully describes: where
    // both produced a message, the bytes have to be the same ones.
    const mine  = checkOf(csharp, key, 'message');
    const yours = checkOf(ts,     key, 'message');

    if (mine?.status === 'ok' && yours?.status === 'ok')
        judge(testCase.id, 'agree on the message', 'csharp↔typescript', klass,
              mine.hex !== undefined && mine.hex === yours.hex,
              `C#: ${describe(mine)} / TS: ${describe(yours)}`);

}


// --- suite: cose-mac0, the authenticated messages ---

/**
 * What both implementations have to say the same thing about.
 *
 * All four are byte comparisons, and none of them needed arranging: a MAC has
 * no nonce, so a differing tag means a genuine disagreement about the
 * MAC_structure, the truncation or the primitive.
 */
const MAC0_AGREEMENTS = [
    ['toBeMaced',  'the MAC_structure'],
    ['tag',        'the authentication tag'],
    ['message',    'the complete message'],
    ['thumbprint', 'the RFC 9679 thumbprint of the symmetric key'],
];

for (const testCase of vectors['cose-mac0']) {

    const key   = `cose-mac0:${testCase.id}`;
    const klass = testCase.class ?? 'normative';

    for (const [check, what] of MAC0_AGREEMENTS) {

        const mine  = checkOf(csharp, key, check);
        const yours = checkOf(ts,     key, check);

        judge(testCase.id, `agree on ${what}`, 'csharp↔typescript', klass,
              mine?.status === 'ok' && mine.hex !== undefined && mine.hex === yours?.hex,
              `C#: ${describe(mine)} / TS: ${describe(yours)}`);

    }

    // ...and each has to accept what the other authenticated.
    for (const [impl, own, otherName, otherCross] of [
             ['csharp', csharp, 'typescript', tsCross],
             ['typescript', ts, 'csharp', csharpCross]]) {

        const message = checkOf(own, key, 'message');

        if (message?.status !== 'ok') {
            judge(testCase.id, `cross-verify ${impl}→${otherName}`, otherName, klass, false,
                  `${impl} produced no message to verify: ${describe(message)}`);
            continue;
        }

        const verified = checkOf(otherCross, `cose-mac0-verify:xmac0-${testCase.id}`, 'verify');

        judge(testCase.id, `cross-verify ${impl}→${otherName}`, otherName, klass,
              verified?.status === 'ok' && verified.verified === true,
              `${otherName} verifying the message authenticated by ${impl}: ${describe(verified)}`);

    }

}


// --- suite: cose-encrypt, the encrypted and enveloped structures ---

/**
 * What both implementations have to say the same thing about.
 *
 * `toBeEncrypted` is the structure claim — the Enc_structure for the encrypted
 * shapes, the MAC_structure for the enveloped MAC — and it is the one worth
 * checking separately: a message that comes out right by way of a wrong
 * additional-data structure stops coming out right the moment anything about
 * it changes.
 */
const ENCRYPT_AGREEMENTS = [
    ['toBeEncrypted', 'the structure that was authenticated'],
    ['ciphertext',    'the ciphertext or authentication tag'],
    ['message',       'the complete message'],
    ['recipient0',    'the first recipient structure'],
];

/**
 * What somebody else published, which no agreement can supply: two
 * implementations that make the same mistake agree perfectly. The complete
 * message pins more than the cryptography — recipient order, and the key
 * order of every unprotected bucket — so a red row there may mean a spelling
 * changed; the structure and ciphertext checks above it say which.
 */
const ENCRYPT_PUBLISHED = [
    ['expectedTag',     'ciphertext', 'the tag published by RFC 9052 C.5.4'],
    ['expectedWrapped', 'recipient0', 'the wrapped key published by RFC 9052 C.5.4'],
    ['expectedMessage', 'message',    'the message the working group published'],
];

for (const testCase of vectors['cose-encrypt']) {

    const key   = `cose-encrypt:${testCase.id}`;
    const klass = testCase.class ?? 'normative';

    // A case may say that the message it describes has to be refused by
    // whoever opens it rather than accepted. Both implementations still have
    // to build it, and byte-identically — what is inverted is only the verdict
    // the cross-open rows below expect.
    const mustRefuse = testCase.expected === 'reject';

    for (const [check, what] of ENCRYPT_AGREEMENTS) {

        const mine  = checkOf(csharp, key, check);
        const yours = checkOf(ts,     key, check);

        // Not every shape records every check: only the enveloped ones have a
        // recipient structure.
        if (mine === undefined && yours === undefined)
            continue;

        judge(testCase.id, `agree on ${what}`, 'csharp↔typescript', klass,
              mine?.status === 'ok' && mine.hex !== undefined && mine.hex === yours?.hex,
              `C#: ${describe(mine)} / TS: ${describe(yours)}`);

    }

    // The values RFC 9052 Appendix C.5.4 and the working group print, where a
    // case names them.
    for (const [field, check, what] of ENCRYPT_PUBLISHED) {
        if (testCase[field] === undefined)
            continue;
        for (const [impl, results] of impls) {
            const recorded = checkOf(results, key, check);
            judge(testCase.id, what, impl, klass,
                  recorded?.status === 'ok' && recorded.hex === testCase[field], describe(recorded));
        }
    }

    // ...and each has to open what the other produced - or, where the case says
    // the message has to be refused, to refuse it.
    for (const [impl, own, otherName, otherCross] of [
             ['csharp', csharp, 'typescript', tsCross],
             ['typescript', ts, 'csharp', csharpCross]]) {

        const message = checkOf(own, key, 'message');

        if (message?.status !== 'ok') {
            judge(testCase.id, `cross-open ${impl}→${otherName}`, otherName, klass, false,
                  `${impl} produced no message to open: ${describe(message)}`);
            continue;
        }

        const opened = checkOf(otherCross, `cose-decrypt:xenc-${testCase.id}`, 'open');
        const did    = opened?.status === 'ok' && opened.verified === true;

        judge(testCase.id,
              mustRefuse ? `cross-open ${impl}→${otherName} (must refuse)`
                         : `cross-open ${impl}→${otherName}`,
              otherName, klass,
              mustRefuse ? !did : did,
              `${otherName} opening the message produced by ${impl}: ${describe(opened)}`);

    }

}


// --- suite: cose-ecdh, a content key agreed rather than shared ---

/**
 * What the ECDH-ES cases add to the agreements of cose-encrypt: the raw
 * secret, the encoded COSE_KDF_Context and, for direct agreement, the derived
 * content key. FINDINGS §12 is why: the context is derived rather than
 * transmitted, so a field built wrongly on both sides still opens, and the
 * message bytes cannot tell the two causes apart.
 */
const ECDH_AGREEMENTS = [
    ['secret',     'the agreed ECDH secret'],
    ['kdfContext', 'the derived key-derivation context'],
    ['agreedKey',  'the directly agreed content key'],
    ['thumbprint', 'the x5t naming the recipient\'s certificate'],
];

/** Whether a case names its recipient by a certificate (x5t, EVQI Transport §6.8). */
const namesCertificate = testCase => testCase.recipients?.[0]?.certificate !== undefined;

/**
 * What a third party computed, which no agreement can supply: the COSE
 * working group where it published an example, otherwise the generator named
 * in `computedBy` — independent of both implementations, but nobody's
 * publication, and the row says so.
 */
const ECDH_PUBLISHED = [
    ['expectedSecret',  'secret',     'the secret'],
    ['expectedContext', 'kdfContext', 'the COSE_KDF_Context'],
    ['expectedKey',     'agreedKey',  'the content key'],
    ['expectedThumbprint', 'thumbprint', 'the x5t'],
    ['expectedMessage', 'message',    'the message'],
];

for (const testCase of vectors['cose-ecdh']) {

    const key   = `cose-ecdh:${testCase.id}`;
    const klass = testCase.class ?? 'normative';

    // A message built so that it opens for whoever skipped a check: each
    // implementation has to refuse it on its own. Failing to read it counts as
    // refusing; opening it is the one wrong answer.
    if (testCase.expected === 'reject') {
        for (const [impl, results] of impls) {
            const opened = checkOf(results, key, 'open');
            judge(testCase.id, 'refuses', impl, klass,
                  opened?.status === 'error' || (opened?.status === 'ok' && opened.verified === false),
                  `must refuse (${testCase.reason}): ${describe(opened)}`);
        }
        // Where the refusal rests on a certificate the opener names, the same
        // message opened without it is the control: it has to open, or the
        // refusal above would prove nothing — a message that opens for nobody
        // is refused by everybody, whatever they check.
        if (namesCertificate(testCase)) {
            for (const [impl, results] of impls) {
                const control = checkOf(results, key, 'openWithoutCertificate');
                judge(testCase.id, 'opens without the certificate (control)', impl, klass,
                      control?.status === 'ok' && control.verified === true, describe(control));
            }
        }
        continue;
    }

    for (const [check, what] of [...ENCRYPT_AGREEMENTS, ...ECDH_AGREEMENTS]) {

        const mine  = checkOf(csharp, key, check);
        const yours = checkOf(ts,     key, check);

        if (mine === undefined && yours === undefined)
            continue;

        judge(testCase.id, `agree on ${what}`, 'csharp↔typescript', klass,
              mine?.status === 'ok' && mine.hex !== undefined && mine.hex === yours?.hex,
              `C#: ${describe(mine)} / TS: ${describe(yours)}`);

    }

    for (const [field, check, thing] of ECDH_PUBLISHED) {
        if (testCase[field] === undefined)
            continue;
        const what = testCase.computedBy !== undefined ? `${thing} computed by ${testCase.computedBy}`
                                                       : `${thing} the working group published`;
        for (const [impl, results] of impls) {
            const recorded = checkOf(results, key, check);
            judge(testCase.id, what, impl, klass,
                  recorded?.status === 'ok' && recorded.hex === testCase[field], describe(recorded));
        }
    }

    // The I2OSP padding trap: a secret that begins with a zero byte has to keep
    // it. This is a property of the bytes and needs nobody's published value.
    if (testCase.secretLeadsWithZero === true) {
        for (const [impl, results] of impls) {
            const secret = checkOf(results, key, 'secret');
            judge(testCase.id, 'keeps the leading zero byte of the secret', impl, klass,
                  secret?.status === 'ok' && secret.hex.length === testCase.secretLength * 2 && secret.hex.startsWith('00'),
                  describe(secret));
        }
    }

    // A recipient named by its certificate: the certificate has to certify the
    // key the case agrees with, so the pairing is a row rather than a comment.
    if (namesCertificate(testCase)) {
        for (const [impl, results] of impls) {
            const certified = checkOf(results, key, 'certificateKey');
            judge(testCase.id, 'the certificate certifies the recipient key', impl, klass,
                  certified?.status === 'ok' && certified.verified === true, describe(certified));
        }
    }

    for (const [impl, own, otherName, otherCross] of [
             ['csharp', csharp, 'typescript', tsCross],
             ['typescript', ts, 'csharp', csharpCross]]) {

        const message = checkOf(own, key, 'message');

        if (message?.status !== 'ok') {
            judge(testCase.id, `cross-open ${impl}→${otherName}`, otherName, klass, false,
                  `${impl} produced no message to open: ${describe(message)}`);
            continue;
        }

        const opened = checkOf(otherCross, `cose-decrypt:xenc-${testCase.id}`, 'open');

        judge(testCase.id, `cross-open ${impl}→${otherName}`, otherName, klass,
              opened?.status === 'ok' && opened.verified === true,
              `${otherName} opening the message produced by ${impl}: ${describe(opened)}`);

        // Naming the certificate is the opener's choice, not its duty: the
        // same message has to open for a caller who names none.
        if (namesCertificate(testCase)) {
            const bare = checkOf(otherCross, `cose-decrypt:xenc-${testCase.id}`, 'openWithoutCertificate');
            judge(testCase.id, `cross-open ${impl}→${otherName} without the certificate`, otherName, klass,
                  bare?.status === 'ok' && bare.verified === true,
                  `${otherName} opening the message produced by ${impl}, naming no certificate: ${describe(bare)}`);
        }

    }

}


// --- suite: cose-x509, the certificate chains ---

/**
 * What both implementations have to say the same thing about.
 *
 * `message` is the serialization claim and `thumbprint` the reading one: a
 * thumbprint is the hash of the DER encoding, so two implementations that
 * agree on it agree about where the certificate begins and ends. The subject
 * is surveyed rather than judged — that two X.509 name renderers print the
 * same string is a nicety, not an interoperability property.
 */
const X509_AGREEMENTS = [
    ['message',    'the complete signed message'],
    ['thumbprint', 'the thumbprint of the end-entity certificate'],
];

for (const testCase of vectors['cose-x509']) {

    const key    = `cose-x509:${testCase.id}`;
    const klass  = testCase.class ?? 'normative';
    const accept = testCase.expected === 'accept';

    for (const [check, what] of X509_AGREEMENTS) {

        const mine  = checkOf(csharp, key, check);
        const yours = checkOf(ts,     key, check);

        judge(testCase.id, `agree on ${what}`, 'csharp↔typescript', klass,
              mine?.status === 'ok' && mine.hex !== undefined && mine.hex === yours?.hex,
              `C#: ${describe(mine)} / TS: ${describe(yours)}`);

    }

    // Both must reach the verdict the vector states, on their own message...
    for (const [impl, results] of impls) {

        const validate = checkOf(results, key, 'validate');

        judge(testCase.id, `validate (${testCase.expected})`, impl, klass,
              validate?.status === 'ok' && validate.verified === accept,
              describe(validate));

    }

    // ...and on the other implementation's, which is the whole point.
    for (const [impl, cross] of [['csharp', csharpCross], ['typescript', tsCross]]) {

        const otherName = impl === 'csharp' ? 'typescript' : 'csharp';
        const validate  = checkOf(cross, `cose-x509-validate:xx509-${testCase.id}`, 'validate');

        judge(testCase.id, `cross-validate ${otherName}→${impl}`, impl, klass,
              validate?.status === 'ok' && validate.verified === accept,
              describe(validate));

    }

    // The subject as each side renders it, recorded and not judged.
    for (const [impl, results] of impls) {

        const subject = checkOf(results, key, 'subject');

        judge(testCase.id, 'the subject of the end-entity certificate', impl, 'survey',
              true, describe(subject));

    }

}

// --- suite: cose-x509-messages, a header neither side will write ---

/**
 * Messages a third party assembled, because the implementations under test
 * refuse to assemble them: a certificate thumbprint labelled with an algorithm
 * that is not a hash algorithm - or with one that is and that neither of them
 * computes (§24) - a certificate written down in an encoding
 * that is not DER (§25), and a certificate source neither side reads — x5bag
 * and x5u (§26). The first two are rules both sides enforce when they write,
 * each in its own unit tests, and until this suite existed nothing compared the
 * two; the third is a pair of headers neither of them writes at all.
 *
 * There is nothing to agree on byte for byte — neither side wrote the bytes —
 * so what is judged is the verdict. A refusal counts whether it comes back as a
 * verdict or as a failure to read the message at all, and no error text is
 * judged: verifying the message is the one wrong answer, and it is an answer an
 * implementation really can give. Every refusal row was measured opening on an
 * implementation with the relevant check removed, which is what keeps `reject`
 * from meaning `nobody could read this anyway` — with one exception the row
 * itself states, `a-uri-instead-of-a-chain`, which a suite without a network
 * cannot open.
 *
 * The class is per case and each case carries its own. `normative` where the
 * rule holds whoever implements what: x5t carries a hash algorithm and nothing
 * else [RFC 9360, Section 2]; a header that is neither critical nor understood
 * is ignored rather than fatal [RFC 9052, Section 3]; a label listed in `crit`
 * is processed or the message is refused [RFC 9052, Section 3.1]; and a
 * certificate that is not DER is refused. The last two of those are required
 * rather than recorded since 2026-11-02, for the reasons §25 and §26 set out.
 * `survey` where it does not hold whoever implements what — §26's two remaining
 * rows, whose premise is that a label has no reader rather than a rule anybody
 * must follow.
 *
 * A survey row is recorded and fails nothing, so what still catches a
 * regression there is the divergence pass below, which compares the two
 * implementations' records for every key regardless of class - and what it
 * cannot catch is both sides becoming lenient together, two readers that agree
 * with each other being agreed whatever they do. That is why §25's rows stopped
 * relying on it.
 */
const verdictOf = check => check?.status === 'ok' && check.verified === true ? 'verifies' : 'refuses';

for (const testCase of vectors['cose-x509-messages']) {

    const key    = `cose-x509-messages:${testCase.id}`;
    const klass  = testCase.class ?? 'normative';
    const accept = testCase.expected === 'accept';

    for (const [impl, results] of impls) {

        const validate = checkOf(results, key, 'validate');

        judge(testCase.id, `validate (${testCase.expected})`, impl, klass,
              accept ? validate?.status === 'ok' && validate.verified === true
                     : verdictOf(validate) === 'refuses',
              accept ? describe(validate)
                     : `must refuse (${testCase.reason}): ${describe(validate)}`);

    }

    // And the two verdicts against each other. The rows above can say that one
    // side answered wrongly; this one says that the two disagreed, which for a
    // rule both of them claim to enforce is the more interesting failure.
    const mine  = checkOf(csharp, key, 'validate');
    const yours = checkOf(ts,     key, 'validate');

    judge(testCase.id, 'agree on the verdict', 'csharp↔typescript', klass,
          verdictOf(mine) === verdictOf(yours),
          `C#: ${describe(mine)} / TS: ${describe(yours)}`);

    // A second question a row may ask, with its own class: whether the
    // countersignature the message carries verifies under the key of the
    // corpus certificate it names. The verdict on the body cannot show this,
    // because a countersignature does not change whether the body verifies.
    // An implementation that reads no such label records an error, which is
    // a refusal here and a divergence below.
    const countersignature = testCase.countersignature;

    if (countersignature !== undefined) {

        const label = `countersignature at label ${countersignature.label} (${countersignature.expected})`;

        for (const [impl, results] of impls) {

            const recorded = checkOf(results, key, 'countersignature');

            judge(testCase.id, label, impl, countersignature.class,
                  (verdictOf(recorded) === 'verifies') === (countersignature.expected === 'verifies'),
                  `under the key of ${countersignature.signer}: ${describe(recorded)}`);

        }

        const mineToo  = checkOf(csharp, key, 'countersignature');
        const yoursToo = checkOf(ts,     key, 'countersignature');

        judge(testCase.id, 'agree on the countersignature', 'csharp↔typescript', countersignature.class,
              verdictOf(mineToo) === verdictOf(yoursToo),
              `C#: ${describe(mineToo)} / TS: ${describe(yoursToo)}`);

    }

}

// --- suite: cose-sign1-messages, signatures chosen rather than made ---

/**
 * COSE_Sign1 messages written down byte for byte, verified under the raw
 * public key beside them. Judged as the messages above are: the verdict per
 * implementation and their agreement, a refusal counting whether it comes back
 * as a verdict or as a failure to read the key or the message.
 */
for (const testCase of vectors['cose-sign1-messages']) {

    const key    = `cose-sign1-messages:${testCase.id}`;
    const klass  = testCase.class ?? 'normative';
    const accept = testCase.expected === 'accept';

    for (const [impl, results] of impls) {

        const verify = checkOf(results, key, 'verify');

        judge(testCase.id, `verify (${testCase.expected})`, impl, klass,
              accept ? verdictOf(verify) === 'verifies'
                     : verdictOf(verify) === 'refuses',
              accept ? describe(verify)
                     : `must refuse (${testCase.reason}): ${describe(verify)}`);

    }

    const mine  = checkOf(csharp, key, 'verify');
    const yours = checkOf(ts,     key, 'verify');

    judge(testCase.id, 'agree on the verdict', 'csharp↔typescript', klass,
          verdictOf(mine) === verdictOf(yours),
          `C#: ${describe(mine)} / TS: ${describe(yours)}`);

}

// --- suite: cose-x509-messages, a reader outside both implementations ---

/**
 * The gap §25 left, and the two halves it took to close.
 *
 * §25's eight rows were `survey` while which implementation was right about an
 * encoding that is not DER was still the maintainer's call: both verdicts
 * recorded, nothing required of either side. The divergence pass below catches
 * the two of them disagreeing about such a certificate. It cannot catch them
 * going lenient together — two readers that agree with each other agree
 * whatever they do.
 *
 * Two things answer that now, and they answer different halves of it.
 *
 * 1. Those rows are `normative` since 2026-11-02, so both implementations
 *    verifying a message whose certificate is not DER fails the run. That half
 *    needed a decision, and it was taken after the measurement — see §25.
 *
 * 2. tools/DerArbiter asks the same question of System.Formats.Asn1, which is
 *    neither of them. That half nobody can decide: whether those four encodings
 *    really are not DER, and whether every other certificate in the file really
 *    is. It is measured every run, normatively, by a reader with no stake in the
 *    answer — because a tampering that had quietly become valid DER would leave
 *    eight rows asking nothing at all, and their class would not help in the
 *    slightest.
 *
 * So the arbiter's rows require something of the vectors, §25's rows require
 * something of the implementations, and the count below says how often an
 * implementation verified a message whose certificate the third reader refuses.
 * For those eight rows that is a failure as well now; for any row a decision
 * leaves on `survey`, it is still the only signal there is.
 */
const arbiterDisagreements = [];

for (const testCase of vectors['cose-x509-messages']) {

    const key      = `cose-x509-messages:${testCase.id}`;
    const recorded = checkOf(arbiter, key, 'der');

    judge(testCase.id, `a third reader counts the certificates (${testCase.certificates})`,
          'arbiter', 'normative',
          recorded?.status === 'ok' && recorded.certificates === testCase.certificates,
          recorded === undefined
              ? 'not recorded'
              : `${String(recorded.certificates)} certificates in the message`);

    judge(testCase.id, `a third reader on their encoding (DER: ${String(testCase.der)})`,
          'arbiter', 'normative',
          recorded?.status === 'ok' && recorded.verified === testCase.der,
          recorded === undefined     ? 'not recorded'
              : recorded.verified    ? 'every certificate is a single DER encoding'
              :                        recorded.reason);

    if (recorded?.status !== 'ok' || recorded.verified !== false)
        continue;

    for (const [impl, results] of impls)
        if (verdictOf(checkOf(results, key, 'validate')) === 'verifies')
            arbiterDisagreements.push({
                key,
                impl,
                detail: `${impl} verified this message; the third reader refuses the ` +
                        `certificate in it — ${recorded.reason}`,
            });

}

// --- cross-implementation agreement on every shared check ---

const divergences = [];

for (const key of Object.keys(csharp.results)) {

    const tsCase = ts.results[key];
    if (tsCase === undefined)
        continue;

    for (const check of Object.keys(csharp.results[key])) {

        if (check === 'formatAscii')
            continue;

        const a = csharp.results[key][check];
        const b = tsCase[check];
        if (a === undefined || b === undefined)
            continue;

        // The verdict is compared too, and not only the bytes and texts
        // beside it: a record of a verification that carries no text, as a
        // countersignature's does, would otherwise read the same verified
        // and refused. The reason a refusal gives is not compared, being
        // each implementation's own words.
        const same =
            a.status === b.status &&
            (a.verified ?? null) === (b.verified ?? null) &&
            (a.hex ?? null)  === (b.hex ?? null) &&
            (a.text ?? null) === (b.text ?? null) &&
            (a.json ?? null) === (b.json ?? null);

        if (!same)
            divergences.push({
                key, check,
                csharp:     describe(a),
                typescript: describe(b),
                tsAscii:    check === 'format' ? describe(tsCase['formatAscii']) : undefined,
            });

    }

    // A case one side could not run at all. The comparison above sees only
    // the checks both sides recorded, so an implementation that stops before
    // the first of them leaves nothing for it to compare, and the case would
    // read as agreement on whatever was recorded before the stop. The runner
    // error is what says it stopped, and only one side having one is a
    // divergence about the whole case rather than about any check of it.
    const stopped = csharp.results[key]['runner'];
    const tsStop  = tsCase['runner'];

    if ((stopped === undefined) !== (tsStop === undefined))
        divergences.push({
            key, check: 'runner',
            csharp:     stopped === undefined ? 'ran the case' : describe(stopped),
            typescript: tsStop  === undefined ? 'ran the case' : describe(tsStop),
        });

}

// ---------------------------------------------------------------- report --

const failures = verdicts.filter(v => v.outcome === 'fail');
const passes   = verdicts.filter(v => v.outcome === 'pass');
const surveys  = verdicts.filter(v => v.outcome === 'info');

const perImpl = {};
for (const v of verdicts) {
    perImpl[v.impl] ??= { pass: 0, fail: 0, info: 0 };
    perImpl[v.impl][v.outcome === 'pass' ? 'pass' : v.outcome === 'fail' ? 'fail' : 'info']++;
}

const lines = [];
lines.push('# Metrological CBOR conformance report');
lines.push('');
lines.push(`- C# implementation: Vanaheimr Styx (assembly ${csharp.version})`);
lines.push(`- TypeScript implementation: MetrologicalCBOR.TS ${ts.version}`);
lines.push(`- Third reader for certificate DER, under test for nothing: ${arbiter.implementation} ${arbiter.version} (tools/DerArbiter)`);
lines.push(`- Vector suites: values (${vectors['values'].length}), values-invalid (${vectors['values-invalid'].length}), documents (${vectors['documents'].length}), json-to-cbor (${vectors['json-to-cbor'].length}), cose-sign (${vectors['cose-sign'].length}), cose-crit (${vectors['cose-crit'].length}), cose-mac0 (${vectors['cose-mac0'].length}), cose-encrypt (${vectors['cose-encrypt'].length}), cose-ecdh (${vectors['cose-ecdh'].length}), cose-sign1-messages (${vectors['cose-sign1-messages'].length}), cose-x509 (${vectors['cose-x509'].length}), cose-x509-messages (${vectors['cose-x509-messages'].length}), cbor-robustness (${vectors['cbor-robustness'].length}), default-encoding (${vectors['default-encoding'].length}), default-readings (${vectors['default-readings'].length}), json-escapes (${vectors['json-escapes'].length}), json-tags (${vectors['json-tags'].length})`);
lines.push('');
lines.push('## Summary');
lines.push('');
lines.push('| Implementation | normative pass | normative fail | survey observations |');
lines.push('|---|---:|---:|---:|');
for (const [impl, counts] of Object.entries(perImpl))
    lines.push(`| ${impl} | ${counts.pass} | ${counts.fail} | ${counts.info} |`);
lines.push('');
lines.push(`Cross-implementation divergences on shared checks: **${divergences.length}**`);
lines.push('');

if (failures.length > 0) {
    lines.push('## Normative failures');
    lines.push('');
    lines.push('| Case | Check | Implementation | Detail |');
    lines.push('|---|---|---|---|');
    for (const v of failures)
        lines.push(`| ${v.caseId} | ${v.check} | ${v.impl} | ${v.detail.replace(/\|/g, '\\|')} |`);
    lines.push('');
}

if (divergences.length > 0) {
    lines.push('## Cross-implementation divergences');
    lines.push('');
    lines.push('Checks where the two implementations, run with their defaults, behave differently.');
    lines.push('');
    lines.push('| Case | Check | C# | TypeScript |');
    lines.push('|---|---|---|---|');
    for (const d of divergences) {
        const tsText = d.tsAscii !== undefined && d.tsAscii !== 'not recorded'
                           ? `${d.typescript} (ascii: ${d.tsAscii})`
                           : d.typescript;
        lines.push(`| ${d.key} | ${d.check} | ${d.csharp.replace(/\|/g, '\\|')} | ${tsText.replace(/\|/g, '\\|')} |`);
    }
    lines.push('');
}

// --- JSON tag conversions ---

lines.push('## The conversion table, row by row');
lines.push('');
lines.push('One case per row of the CBOR-to-JSON table in metrological-text.md §3.1 that no');
lines.push('vector reached before: tags 0, 1, 32, 33, 34, 36, 37 and 55799, and a');
lines.push('document-level decimal fraction with a non-negative exponent. Six of those rows');
lines.push('appeared in no vector at all, so a normative table had rows nothing verified on');
lines.push('either side.');
lines.push('');
lines.push('These are **one-way** conversions, so the JSON text itself is what is judged —');
lines.push('which the specification makes possible by prescribing it. RFC 8949 §6.1, named');
lines.push('as the base, is non-normative advice that would ignore every tag number; the');
lines.push('vector descriptions say which rows depart from it.');
lines.push('');
lines.push('| Case | C# | TS | Agree |');
lines.push('|---|---|---|---|');

for (const testCase of vectors['json-tags']) {
    const own  = verdicts.filter(v => v.caseId === testCase.id &&
                                      (v.check === 'converts' || v.check === 'refuses'));
    const cs   = own.find(v => v.impl === 'csharp');
    const tsv  = own.find(v => v.impl === 'typescript');
    const agr  = verdicts.find(v => v.caseId === testCase.id && v.check === 'agree on the JSON');
    const mark = v => v === undefined ? '—' : v.pass ? 'yes' : '**NO**';
    lines.push(`| ${testCase.id} | ${mark(cs)} | ${mark(tsv)} | ${mark(agr)} |`);
}

lines.push('');

// --- JSON string escapes ---

lines.push('## String escapes in the JSON profile');
lines.push('');
lines.push('Until these cases existed, not one JSON-carrying vector in this project');
lines.push('contained a backslash — and the TypeScript side carries its own JSON reader,');
lines.push('and therefore its own unescaper, which no test had ever executed.');
lines.push('');
lines.push('**Reading is judged**: RFC 8259 §7 says exactly what each escape denotes, so the');
lines.push('same text has to become the same bytes on both sides. **Writing is recorded**:');
lines.push('JSON permits several spellings of one string, so what has to hold is that each');
lines.push('implementation reads its own output back — and that each reads the *other* one,');
lines.push('which is what the cross-feed of phase two establishes.');
lines.push('');
lines.push('| Case | Direction | C# | TS | Agree |');
lines.push('|---|---|---|---|---|');

for (const testCase of vectors['json-escapes']) {

    const own  = verdicts.filter(v => v.caseId === testCase.id &&
                                      ['refuses', 'reads', 'reads its own writing back'].includes(v.check));
    const cs   = own.find(v => v.impl === 'csharp');
    const tsv  = own.find(v => v.impl === 'typescript');
    const agr  = verdicts.find(v => v.caseId === testCase.id &&
                                    (v.check === 'agree on the bytes' || v.check === 'wrote the same spelling'));
    // A survey case has no wrong answer, so it is shown as what happened
    // rather than as a verdict: refusing an unpaired surrogate and
    // substituting one are both defensible, and calling either "NO" would
    // read as a defect where the specification deliberately says nothing.
    const mark = v => v === undefined      ? '—'
                    : testCase.class === 'survey' ? (v.pass ? '*reads it*' : '*refuses it*')
                    : v.pass               ? 'yes'
                                           : '**NO**';

    // A spelling difference is not a failure either.
    const agreed = agr === undefined              ? '—'
                 : agr.pass                       ? 'yes'
                 : testCase.class === 'survey'    ? '*differ*'
                 : testCase.direction === 'write' ? '*spelling differs*'
                                                  : '**NO**';

    const what = testCase.direction === 'read'
                     ? (testCase.expect === 'reject' ? 'read, refuse' : 'read')
                     : 'write';

    lines.push(`| ${testCase.id}${testCase.class === "survey" ? " *(survey)*" : ""} | ${what} | ${mark(cs)} | ${mark(tsv)} | ${agreed} |`);

}

lines.push('');

// --- default writer options ---

lines.push('## What "default settings" produces');
lines.push('');
lines.push('Every other comparison in this report hands the C# writer');
lines.push('CBORWriterOptions.Canonical. This one deliberately does not: it asks what a');
lines.push('caller who configured nothing gets. CBORWriterOptions.Default has');
lines.push('Deterministic = false and writes map entries in insertion order; the TypeScript');
lines.push('encoder is deterministic with no option to be otherwise.');
lines.push('');
lines.push('Specification section 6 makes these rows normative rather than informational —');
lines.push('the encoding of a value *is* a function of the value — so a difference here would');
lines.push('be a defect, not a preference.');
lines.push('');
lines.push('| Case | Annex case | C# | TS | Agree |');
lines.push('|---|---|---|---|---|');

for (const testCase of vectors['default-encoding']) {
    const own  = verdicts.filter(v => v.caseId === testCase.id &&
                                      v.check === 'default options still produce the canonical bytes');
    const cs   = own.find(v => v.impl === 'csharp');
    const tsv  = own.find(v => v.impl === 'typescript');
    const agr  = verdicts.find(v => v.caseId === testCase.id && v.check === 'agree on the default encoding');
    const mark = v => v === undefined ? '—' : v.pass ? 'yes' : '**NO**';
    lines.push(`| ${testCase.id} | ${testCase.source} | ${mark(cs)} | ${mark(tsv)} | ${mark(agr)} |`);
}

lines.push('');

// --- CBOR robustness ---

lines.push('## The CBOR layer beneath');
lines.push('');
lines.push('Bytes handed straight to each generic CBOR reader, with **each library\'s default');
lines.push('reader options** rather than a strict preset — what a caller who asked for nothing');
lines.push('in particular gets. Everything else in this report reaches the reader through a');
lines.push('metrological entry point, so it is only ever asked about bytes that were already');
lines.push('going to be a reading.');
lines.push('');
lines.push('Where both read the bytes, the report also compares *what they read*: two decoders');
lines.push('can accept one string and disagree about what it says.');
lines.push('');
lines.push('| Case | Expected | C# | TS | Agree |');
lines.push('|---|---|---|---|---|');

for (const testCase of vectors['cbor-robustness']) {

    const own    = verdicts.filter(v => v.caseId === testCase.id &&
                                        (v.check === 'refuses' || v.check === 'reads' ||
                                         v.check === 'agree on what it says'));
    const cs     = own.find(v => v.impl === 'csharp');
    const tsv    = own.find(v => v.impl === 'typescript');
    const agreed = own.find(v => v.impl === 'csharp↔typescript');
    const mark   = v => v === undefined ? '—' : v.pass ? 'yes' : '**NO**';
    const label  = testCase.class === 'survey' ? `${testCase.id} *(survey)*` : testCase.id;

    lines.push(`| ${label} | ${testCase.expect} | ${mark(cs)} | ${mark(tsv)} | ${mark(agreed)} |`);

}

lines.push('');

// --- COSE cross-signing ---

const coseVerdicts = verdicts.filter(v => vectors['cose-sign'].some(each => each.id === v.caseId));

lines.push('## COSE cross-signing');
lines.push('');
lines.push('Each case is signed by both implementations and then handed to the other one to');
lines.push('verify. Both sides sign deterministically, which is the only mode in which two');
lines.push('implementations can be compared byte for byte at all — [RFC 6979](https://www.rfc-editor.org/rfc/rfc6979)');
lines.push('for ECDSA, nothing at all to arrange for EdDSA, and the zero-randomness variant of');
lines.push('FIPS 204 for ML-DSA.');
lines.push('');
lines.push('| Case | Shape | Algorithm | Bytes agree | C#→TS | TS→C# |');
lines.push('|---|---|---|---|---|---|');

for (const testCase of vectors['cose-sign']) {

    const own       = coseVerdicts.filter(v => v.caseId === testCase.id);
    const agreed    = own.filter(v => v.check.startsWith('agree'));
    const toTS      = own.find(v => v.check === 'cross-verify csharp→typescript');
    const toCSharp  = own.find(v => v.check === 'cross-verify typescript→csharp');
    const mark      = v => v === undefined ? '—' : v.pass ? 'yes' : '**NO**';
    const algorithm = testCase.algorithm2 !== undefined
                          ? `${testCase.algorithm} + ${testCase.algorithm2}`
                          : testCase.algorithm;

    lines.push(`| ${testCase.id} | ${testCase.shape} | ${algorithm} | ` +
               `${agreed.filter(v => v.pass).length}/${agreed.length} | ${mark(toTS)} | ${mark(toCSharp)} |`);

}

lines.push('');

// --- COSE_Mac0 ---

lines.push('## Message authentication (COSE_Mac0)');
lines.push('');
lines.push('HMAC over the same structures the signatures use — [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052)');
lines.push('Section 6.2, tag 17, and a MAC_structure differing from the Sig_structure in one');
lines.push('string. Nothing had to be arranged for these bytes to be comparable: a MAC is');
lines.push('deterministic by construction, so a differing tag is a genuine disagreement.');
lines.push('');
lines.push('A passing row says the two implementations authenticate alike. It does *not* say');
lines.push('a tag is evidence: whoever can verify one can produce one, which is why the');
lines.push('metrological record is signed and a MAC belongs on the link beneath it.');
lines.push('');
lines.push('| Case | Algorithm | Tag | Bytes agree | C#→TS | TS→C# |');
lines.push('|---|---|---|---|---|---|');

for (const testCase of vectors['cose-mac0']) {

    const own      = verdicts.filter(v => v.caseId === testCase.id && v.klass === 'normative');
    const agreed   = own.filter(v => v.check.startsWith('agree'));
    const toTS     = own.find(v => v.check === 'cross-verify csharp→typescript');
    const toCSharp = own.find(v => v.check === 'cross-verify typescript→csharp');
    const mark     = v => v === undefined ? '—' : v.pass ? 'yes' : '**NO**';
    const tag      = csharp.results[`cose-mac0:${testCase.id}`]?.tag?.hex;

    lines.push(`| ${testCase.id} | ${testCase.algorithm} | ` +
               `${tag === undefined ? '—' : `${String(tag.length / 2)} bytes`} | ` +
               `${agreed.filter(v => v.pass).length}/${agreed.length} | ${mark(toTS)} | ${mark(toCSharp)} |`);

}

lines.push('');

// --- COSE_Encrypt / COSE_Mac ---

lines.push('## Encrypted and enveloped structures');
lines.push('');
lines.push('`COSE_Encrypt0` (tag 16), `COSE_Encrypt` (tag 96) and `COSE_Mac` (tag 97), with');
lines.push('AES-GCM or ChaCha20/Poly1305, AES key wrap and the `direct` recipient algorithm.');
lines.push('Each is produced by both implementations and then handed to the other one to');
lines.push('open. *Published* counts the values printed by RFC 9052 or the COSE working');
lines.push('group that both reproduced. Where that is the whole message it pins recipient');
lines.push('order and header key order too, so a red cell can mean a spelling changed');
lines.push('rather than a cipher broke.');
lines.push('');
lines.push('A passing row says the two agree. It does *not* say the message proves who sent');
lines.push('it: with several recipients they all hold the same content key, so any of them');
lines.push('could have produced it. That is why the metrological record is signed, and why a');
lines.push('signed payload inside an encrypted envelope is how one gets both.');
lines.push('');
lines.push('| Case | Shape | Algorithm | Recipients | Published | Bytes agree | C#→TS | TS→C# |');
lines.push('|---|---|---|---|---|---|---|---|');

const encryptPublished = new Set(ENCRYPT_PUBLISHED.map(([, , what]) => what));

for (const testCase of vectors['cose-encrypt']) {

    const own       = verdicts.filter(v => v.caseId === testCase.id && v.klass === 'normative');
    const agreed    = own.filter(v => v.check.startsWith('agree'));
    const published = own.filter(v => encryptPublished.has(v.check));
    const toTS    = own.find(v => v.check === 'cross-open csharp→typescript');
    const toCS    = own.find(v => v.check === 'cross-open typescript→csharp');
    const mark    = v => v === undefined ? '—' : v.pass ? 'yes' : '**NO**';

    const recipients = (testCase.recipients ?? []).map(each => each.algorithm).join(' + ') || '—';

    lines.push(`| ${testCase.id} | ${testCase.shape} | ${testCase.algorithm} | ${recipients} | ` +
               `${published.length === 0 ? '—' : `${published.filter(v => v.pass).length}/${published.length}`} | ` +
               `${agreed.filter(v => v.pass).length}/${agreed.length} | ${mark(toTS)} | ${mark(toCS)} |`);

}

lines.push('');

// --- COSE ECDH-ES ---

lines.push('## A content key agreed rather than shared: ECDH-ES');
lines.push('');
lines.push('ECDH-ES with HKDF (RFC 9053 §6.3): the content key reaches a party whose public');
lines.push('key is all the sender knows. Beyond the agreements above, each case records the');
lines.push('agreed secret, the encoded `COSE_KDF_Context` and the derived key, because the');
lines.push('context is derived rather than transmitted and a field built wrongly on both sides');
lines.push('still opens (FINDINGS §12). *Published* counts the values of the COSE working');
lines.push('group\'s examples both implementations reproduced — or, marked *computed*, the');
lines.push('values tools/EcdhCases computed where no example exists: independent of both');
lines.push('implementations, but nobody\'s publication. *Refused* means each');
lines.push('implementation declined, on its own, a message built to open for one that skipped');
lines.push('the check.');
lines.push('');
lines.push('| Case | Shape | Algorithm | Recipients | Published | Bytes agree | C#→TS | TS→C# |');
lines.push('|---|---|---|---|---|---|---|---|');

for (const testCase of vectors['cose-ecdh']) {

    const own        = verdicts.filter(v => v.caseId === testCase.id && v.klass === 'normative');
    const mark       = v => v === undefined ? '—' : v.pass ? 'yes' : '**NO**';
    const recipients = (testCase.recipients ?? []).map(each => `${each.algorithm} (${each.curve})`).join(' + ');

    if (testCase.expected === 'reject') {
        const refused = own.filter(v => v.check === 'refuses');
        lines.push(`| ${testCase.id} | must refuse | ${testCase.algorithm} | ${recipients} | — | — | ` +
                   `refused by ${refused.filter(v => v.pass).length}/${refused.length} | |`);
        continue;
    }

    const agreed    = own.filter(v => v.check.startsWith('agree'));
    const published = own.filter(v => v.check.includes('working group published') || v.check.includes(' computed by '));
    const computed  = testCase.computedBy !== undefined ? ' computed' : '';
    const toTS      = own.find(v => v.check === 'cross-open csharp→typescript');
    const toCS      = own.find(v => v.check === 'cross-open typescript→csharp');

    lines.push(`| ${testCase.id} | ${testCase.shape} | ${testCase.algorithm} | ${recipients} | ` +
               `${published.length === 0 ? '—' : `${published.filter(v => v.pass).length}/${published.length}${computed}`} | ` +
               `${agreed.filter(v => v.pass).length}/${agreed.length} | ${mark(toTS)} | ${mark(toCS)} |`);

}

lines.push('');

// --- COSE crit ---

lines.push('## What a sender can demand');
lines.push('');
lines.push('`crit` (RFC 9052 §3.1) is the one mechanism by which a sender makes a verifier');
lines.push('refuse a message it would otherwise accept. Every case is signed and then verified');
lines.push('by both implementations, and the expected verdict comes from the RFC rather than');
lines.push('from either of them.');
lines.push('');
lines.push('Refusing to *build* a message the RFC forbids counts as refusing it: the column');
lines.push('says which answer each implementation gave, because the difference is worth');
lines.push('knowing even though neither is wrong.');
lines.push('');
lines.push('| Case | Expected | C# | TS | Bytes agree |');
lines.push('|---|---|---|---|---|');

for (const testCase of vectors['cose-crit']) {

    const own    = verdicts.filter(v => v.caseId === testCase.id &&
                                        (v.check === 'refuses' || v.check === 'honours'));
    const cs     = own.find(v => v.impl === 'csharp');
    const tsv    = own.find(v => v.impl === 'typescript');
    const agreed = verdicts.find(v => v.caseId === testCase.id && v.check === 'agree on the message');
    const mark   = v => v === undefined ? '—' : v.pass ? 'yes' : '**NO**';

    const how = implName => {
        const built = checkOf(implName === 'csharp' ? csharp : ts, `cose-crit:${testCase.id}`, 'message');
        return built?.status === 'error' ? ' *(signer)*' : '';
    };

    lines.push(`| ${testCase.id} | ${testCase.expected} | ${mark(cs)}${how('csharp')} | ` +
               `${mark(tsv)}${how('typescript')} | ${mark(agreed)} |`);

}

lines.push('');

// --- COSE certificate chains ---

lines.push('## X.509 certificate chains');
lines.push('');
lines.push('Each case signs a meter reading, puts a certificate chain in the protected header');
lines.push('bucket, and asks both implementations to trace it to a trust anchor — first on');
lines.push('their own message, then on the message the other one produced. The');
lines.push('certificates come from a corpus minted by Bouncy Castle rather than by either');
lines.push('party being tested, because a DER parser checked against certificates its own');
lines.push('package produced would agree with itself about any misreading. That holds for');
lines.push('COSE.TS and not for Styx, whose parser *is* Bouncy Castle, which is why the');
lines.push('encodings that are not DER are in cose-x509-messages below, written by a third');
lines.push('encoder (tools/X509Cases) rather than by this corpus.');
lines.push('');
lines.push('| Case | Expected | Bytes agree | C# | TS | C#→TS | TS→C# |');
lines.push('|---|---|---|---|---|---|---|');

for (const testCase of vectors['cose-x509']) {

    const own      = verdicts.filter(v => v.caseId === testCase.id && v.klass === 'normative');
    const agreed   = own.filter(v => v.check.startsWith('agree'));
    const mark     = v => v === undefined ? '—' : v.pass ? 'yes' : '**NO**';
    const validate = impl => own.find(v => v.impl === impl && v.check.startsWith('validate'));
    const cross    = to   => own.find(v => v.check === `cross-validate ${to === 'csharp' ? 'typescript' : 'csharp'}→${to}`);

    lines.push(`| ${testCase.id} | ${testCase.expected} | ` +
               `${agreed.filter(v => v.pass).length}/${agreed.length} | ` +
               `${mark(validate('csharp'))} | ${mark(validate('typescript'))} | ` +
               `${mark(cross('typescript'))} | ${mark(cross('csharp'))} |`);

}

lines.push('');

// --- what neither implementation will write ---

lines.push('## What neither implementation will write');
lines.push('');
lines.push('Messages tools/X509Cases assembled from the noble primitives, because each of');
lines.push('them breaks a rule both implementations enforce when they write a message, or');
lines.push('carries a header neither of them writes at all. Three families: a certificate');
lines.push('thumbprint labelled with an algorithm that is not a hash algorithm or with one');
lines.push('that is and that neither of them computes, a certificate written down in an');
lines.push('encoding that is not DER, and a certificate source neither side reads - x5bag');
lines.push('(label 32) and x5u (label 35), whose names both of them carry and whose readers');
lines.push('neither has. The first two families open with a control that is byte for byte');
lines.push('a message both implementations produce above, and the generator refuses to');
lines.push('write the file unless it reproduces them; the third needs none, because two of');
lines.push('its rows are that control with one header added and have to verify all the');
lines.push('same.');
lines.push('');
lines.push('There is nothing to agree on byte for byte, since neither side wrote the bytes,');
lines.push('so what is recorded is the verdict: a refusal counts whether it comes back as a');
lines.push('verdict or as a failure to read the message at all, and no error text is judged.');
lines.push('The class is per row and the table names it. Normative where the rule holds');
lines.push('whoever implements what: x5t carries a hash algorithm and nothing else (RFC');
lines.push('9360 §2), a header that is neither critical nor understood is ignored rather');
lines.push('than fatal (RFC 9052 §3), a label listed in crit is processed or the message is');
lines.push('refused (RFC 9052 §3.1), and a certificate that is not DER is refused. The last');
lines.push('two of those are required rather than recorded since 2026-11-02: the DER rows');
lines.push('because the two implementations no longer disagree and a third reader agrees');
lines.push('with both, the crit rows because what they rest on turned out to be a rule and');
lines.push('not a property of these two (FINDINGS.md §25, §26). Survey where the premise is');
lines.push('a property of them rather than a rule: a message whose only certificate source');
lines.push('is a label neither of them reads, which a verifier that read it would be right');
lines.push('to answer differently about. A verdict against its own expectation is');
lines.push('emphasised below whichever class it belongs to; for a survey row that is the');
lines.push('only place it shows, since it fails nothing.');
lines.push('');
lines.push('| Case | Class | Expected | What it carries | Third reader | C# | TS | Verdicts |');
lines.push('|---|---|---|---|---|---|---|---|');

for (const testCase of vectors['cose-x509-messages']) {

    const key      = `cose-x509-messages:${testCase.id}`;
    const own      = verdicts.filter(v => v.caseId === testCase.id);
    const agreed   = own.find(v => v.check.startsWith('agree'));
    const mark     = (word, pass) => pass ? word : `**${word}**`;
    const cell     = (impl, results) => {
        const v = own.find(x => x.impl === impl && x.check.startsWith('validate'));
        return v === undefined ? '—' : mark(verdictOf(checkOf(results, key, 'validate')), v.pass);
    };
    const carries  = testCase.thumbprintAlgorithm !== undefined
                         ? `x5t ${testCase.thumbprintAlgorithm}`
                         : testCase.headers ??
                           testCase.encoding +
                           (testCase.thumbprintOver !== undefined
                                ? `, x5t over ${testCase.thumbprintOver}`
                                : '');

    // The third reader's own column, emphasised when it contradicts what the
    // case claims rather than when it says `not DER` - for eight of these rows
    // `not DER` is the claim.
    const onDer    = checkOf(arbiter, key, 'der');
    const third    = onDer === undefined || onDer.status !== 'ok'
                         ? '—'
                         : mark(onDer.verified ? 'DER' : 'not DER', onDer.verified === testCase.der);

    lines.push(`| ${testCase.id} | ${testCase.class ?? 'normative'} | ${testCase.expected} | ` +
               `${carries} | ${third} | ${cell('csharp', csharp)} | ${cell('typescript', ts)} | ` +
               `${agreed === undefined ? '—' : mark(agreed.pass ? 'agree' : 'differ', agreed.pass)} |`);

}

lines.push('');

lines.push('## A reader outside both implementations');
lines.push('');
lines.push('§25\'s rows require both implementations to refuse a certificate that is not');
lines.push('DER, which is what catches the two of them going lenient together - recording');
lines.push('alone never could, since agreement is all the divergence pass above can see.');
lines.push('What no decision can settle is whether a certificate in this file is DER in the');
lines.push('first place, and that is what tools/DerArbiter answers, with System.Formats.Asn1:');
lines.push('neither of the two under test, under test for nothing itself. Its answers below');
lines.push('are normative about the *vectors* - that a tampering really is not DER, and that');
lines.push('every other certificate in the file really is - because a tampering that had');
lines.push('quietly become valid DER would leave eight rows asking nothing, whatever their');
lines.push('class. They require nothing of either implementation; §25\'s rows do that now.');
lines.push('');
lines.push('| Case | Third reader | Why |');
lines.push('|---|---|---|');

for (const testCase of vectors['cose-x509-messages']) {

    const onDer = checkOf(arbiter, `cose-x509-messages:${testCase.id}`, 'der');

    if (onDer === undefined || onDer.status !== 'ok' || onDer.verified)
        continue;

    lines.push(`| ${testCase.id} | not DER | ${onDer.reason.replace(/\|/g, '\\|')} |`);

}

lines.push('');
lines.push(`Messages an implementation verified whose certificate the third reader refuses: ` +
           `**${arbiterDisagreements.length}**`);
lines.push('');

if (arbiterDisagreements.length > 0) {
    for (const each of arbiterDisagreements)
        lines.push(`- ${each.detail}`);
    lines.push('');
}

lines.push('## Survey observations');
lines.push('');
lines.push('Behaviour on points the specification does not (yet) decide. These feed the specification work.');
lines.push('');
lines.push('| Case | Check | Implementation | Observed |');
lines.push('|---|---|---|---|');
for (const v of surveys)
    lines.push(`| ${v.caseId} | ${v.check} | ${v.impl} | ${v.detail.replace(/\|/g, '\\|')} |`);
lines.push('');

writeFileSync(join(resultsDir, 'report.md'), lines.join('\n'), 'utf8');
writeFileSync(join(resultsDir, 'verdicts.json'),
              JSON.stringify({ verdicts, divergences, arbiterDisagreements }, null, 2), 'utf8');

console.log('');
console.log('==============================================================');
for (const [impl, counts] of Object.entries(perImpl))
    console.log(`${impl.padEnd(12)} normative: ${counts.pass} pass, ${counts.fail} fail; survey: ${counts.info}`);
console.log(`cross-implementation divergences: ${divergences.length}`);
console.log(`messages verified against what a third reader refuses: ${arbiterDisagreements.length}`);
console.log(`report: ${join(resultsDir, 'report.md')}`);
console.log('==============================================================');

process.exit(failures.length > 0 ? 1 : 0);
