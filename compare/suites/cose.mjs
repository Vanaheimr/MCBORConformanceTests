import { pairBudgets, matchesBudget } from '../pair-budgets.mjs';
import { checkOf, describe } from '../observations.mjs';
import { agreeOnVerdict, refusedCriticalHeader, refusedOpening, verdictOf } from '../outcomes.mjs';

/**
 * What somebody else published, which no agreement can supply: two
 * implementations that make the same mistake agree perfectly. The complete
 * message pins more than the cryptography — recipient order, and the key
 * order of every unprotected bucket — so a red row there may mean a spelling
 * changed; the structure and ciphertext checks above it say which.
 */
export const ENCRYPT_PUBLISHED = [
    ['expectedTag',     'ciphertext', 'the tag published by RFC 9052 C.5.4'],
    ['expectedWrapped', 'recipient0', 'the wrapped key published by RFC 9052 C.5.4'],
    ['expectedMessage', 'message',    'the message the working group published'],
];

export function cose({ vectors, impls, exchanges, judgeFor }) {
    const names = new Set(impls.map(([name]) => name));
    const pairLabel = impls.map(([name]) => name).join('↔');
    const cryptoExchanges = exchanges.filter(([from, , to]) => names.has(from) && names.has(to));

    const describeAll = items =>
        impls.map(([name], i) => `${name}: ${describe(items[i])}`).join(' / ');

    const allAgreeHex = items =>
        items.every(item => item?.status === 'ok' && item.hex !== undefined && item.hex === items[0].hex);

    const allAgreeVerdict = items =>
        items.every(item => agreeOnVerdict(items[0], item));

    // --- suite: cose-sign, and the cross-signing that is the point of it ---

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
        const judge = judgeFor(key);
        const klass = testCase.class ?? 'normative';

        for (const [check, what] of COSE_AGREEMENTS) {

            const items = impls.map(([, results]) => checkOf(results, key, check));

            // Only the two-party shapes record a second signature.
            if (items.every(item => item === undefined))
                continue;

            judge(testCase.id, `agree ${check}`, pairLabel, klass,
                  allAgreeHex(items),
                  `${what}: ${describeAll(items)}`);

        }

        // Cross-signing: each implementation verifying what every other signed.
        for (const [impl, own, otherName, otherCross] of cryptoExchanges) {

            const message = checkOf(own, key, 'message');

            if (message?.status !== 'ok') {
                judge(testCase.id, `cross-verify ${impl}→${otherName}`, otherName, klass, false,
                      `${impl} produced no message to verify: ${describe(message)}`);
                continue;
            }

            const feedKey = `cose-verify:xcose-${testCase.id}`;
            for (const probe of pairBudgets(testCase, otherName)) {
                const result = checkOf(otherCross, feedKey, 'pairs:' + probe.id);
                judge(testCase.id, `pairs:${probe.id} ${impl}→${otherName}`, otherName, klass,
                      matchesBudget(probe, result),
                      `${probe.method}, 2 × ${probe.keys} keys, maximum ${probe.maximum ?? 'default'}, expected ${probe.expected}: ${describe(result)}`);
            }
            const verified = checkOf(otherCross, feedKey, 'verify');

            judge(testCase.id, `cross-verify ${impl}→${otherName}`, otherName, klass,
                  verified?.status === 'ok' && verified.verified === true,
                  `${otherName} verifying the message signed by ${impl}: ${describe(verified)}`);

        }

    }

    // These are common library defaults and overrides, not RFC requirements.
    for (const testCase of vectors['cose-limits']) {
        const key = `cose-limits:${testCase.id}`;
        const judge = judgeFor(key);
        for (const path of ['wire', 'decoded']) {
            const expected = path === 'decoded' ? testCase.decodedExpected ?? testCase.expected : testCase.expected;
            for (const [impl, results] of impls) {
                const result = checkOf(results, key, 'parse:' + path);
                const pass = expected === 'accept' ? result?.status === 'ok'
                    : result?.status === 'rejected' && result.phase === 'parse';
                judge(testCase.id, `${path} ${testCase.limit}=${testCase.maximum} (${expected})`,
                      impl, testCase.class, pass, describe(result));
            }
        }
    }

    // --- suite: cose-crit, the one demand a sender can make of a verifier ---

    for (const testCase of vectors['cose-crit']) {

        const key    = `cose-crit:${testCase.id}`;
        const judge  = judgeFor(key);
        const klass  = testCase.class ?? 'normative';
        const reject = testCase.expected === 'reject';

        for (const [impl, results] of impls) {

            const built    = checkOf(results, key, 'message');
            const verified = checkOf(results, key, 'verify');

            if (reject)
                judge(testCase.id, 'refuses', impl, klass,
                      refusedCriticalHeader(built, verified),
                      `must refuse (${testCase.reason}); signing: ${describe(built)}, verifying: ${describe(verified)}`);

            else
                judge(testCase.id, 'honours', impl, klass,
                      built?.status === 'ok' &&
                      verified?.status === 'ok' && verified.verified === true,
                      `must sign and verify; signing: ${describe(built)}, verifying: ${describe(verified)}`);

        }

        const builtItems = impls.map(([, results]) => checkOf(results, key, 'message'));

        if (builtItems.every(item => item?.status === 'ok'))
            judge(testCase.id, 'agree on the message', pairLabel, klass,
                  allAgreeHex(builtItems),
                  describeAll(builtItems));

    }

    // --- suite: cose-mac0, the authenticated messages ---

    const MAC0_AGREEMENTS = [
        ['toBeMaced',  'the MAC_structure'],
        ['tag',        'the authentication tag'],
        ['message',    'the complete message'],
        ['thumbprint', 'the RFC 9679 thumbprint of the symmetric key'],
    ];

    for (const testCase of vectors['cose-mac0']) {

        const key   = `cose-mac0:${testCase.id}`;
        const judge = judgeFor(key);
        const klass = testCase.class ?? 'normative';

        for (const [check, what] of MAC0_AGREEMENTS) {

            const items = impls.map(([, results]) => checkOf(results, key, check));

            judge(testCase.id, `agree on ${what}`, pairLabel, klass,
                  allAgreeHex(items),
                  describeAll(items));

        }

        for (const [impl, own, otherName, otherCross] of cryptoExchanges) {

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

    const ENCRYPT_AGREEMENTS = [
        ['toBeEncrypted', 'the structure that was authenticated'],
        ['ciphertext',    'the ciphertext or authentication tag'],
        ['message',       'the complete message'],
        ['recipient0',    'the first recipient structure'],
    ];

    for (const testCase of vectors['cose-encrypt']) {

        const key   = `cose-encrypt:${testCase.id}`;
        const judge = judgeFor(key);
        const klass = testCase.class ?? 'normative';

        const mustRefuse = testCase.expected === 'reject';

        for (const [check, what] of ENCRYPT_AGREEMENTS) {

            const items = impls.map(([, results]) => checkOf(results, key, check));

            if (items.every(item => item === undefined))
                continue;

            judge(testCase.id, `agree on ${what}`, pairLabel, klass,
                  allAgreeHex(items),
                  describeAll(items));

        }

        for (const [field, check, what] of ENCRYPT_PUBLISHED) {
            if (testCase[field] === undefined)
                continue;
            for (const [impl, results] of impls) {
                const recorded = checkOf(results, key, check);
                judge(testCase.id, what, impl, klass,
                      recorded?.status === 'ok' && recorded.hex === testCase[field], describe(recorded));
            }
        }

        for (const [impl, own, otherName, otherCross] of cryptoExchanges) {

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
                  mustRefuse ? refusedOpening(opened) : did,
                  `${otherName} opening the message produced by ${impl}: ${describe(opened)}`);

        }

    }

    // --- suite: cose-ecdh, a content key agreed rather than shared ---

    const ECDH_AGREEMENTS = [
        ['secret',     'the agreed ECDH secret'],
        ['kdfContext', 'the derived key-derivation context'],
        ['agreedKey',  'the directly agreed content key'],
        ['thumbprint', 'the x5t naming the recipient\'s certificate'],
    ];

    const namesCertificate = testCase => testCase.recipients?.[0]?.certificate !== undefined;

    const ECDH_PUBLISHED = [
        ['expectedSecret',     'secret',     'the secret'],
        ['expectedContext',    'kdfContext', 'the COSE_KDF_Context'],
        ['expectedKey',        'agreedKey',  'the content key'],
        ['expectedThumbprint', 'thumbprint', 'the x5t'],
        ['expectedMessage',    'message',    'the message'],
    ];

    for (const testCase of vectors['cose-ecdh']) {

        const key   = `cose-ecdh:${testCase.id}`;
        const judge = judgeFor(key);
        const klass = testCase.class ?? 'normative';

        if (testCase.expected === 'reject') {
            for (const [impl, results] of impls) {
                const opened = checkOf(results, key, 'open');
                judge(testCase.id, 'refuses', impl, klass,
                      refusedOpening(opened),
                      `must refuse (${testCase.reason}): ${describe(opened)}`);
            }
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

            const items = impls.map(([, results]) => checkOf(results, key, check));

            if (items.every(item => item === undefined))
                continue;

            judge(testCase.id, `agree on ${what}`, pairLabel, klass,
                  allAgreeHex(items),
                  describeAll(items));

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

        if (testCase.secretLeadsWithZero === true) {
            for (const [impl, results] of impls) {
                const secret = checkOf(results, key, 'secret');
                judge(testCase.id, 'keeps the leading zero byte of the secret', impl, klass,
                      secret?.status === 'ok' && secret.hex.length === testCase.secretLength * 2 && secret.hex.startsWith('00'),
                      describe(secret));
            }
        }

        if (namesCertificate(testCase)) {
            for (const [impl, results] of impls) {
                const certified = checkOf(results, key, 'certificateKey');
                judge(testCase.id, 'the certificate certifies the recipient key', impl, klass,
                      certified?.status === 'ok' && certified.verified === true, describe(certified));
            }
        }

        for (const [impl, own, otherName, otherCross] of cryptoExchanges) {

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

            if (namesCertificate(testCase)) {
                const bare = checkOf(otherCross, `cose-decrypt:xenc-${testCase.id}`, 'openWithoutCertificate');
                judge(testCase.id, `cross-open ${impl}→${otherName} without the certificate`, otherName, klass,
                      bare?.status === 'ok' && bare.verified === true,
                      `${otherName} opening the message produced by ${impl}, naming no certificate: ${describe(bare)}`);
            }

        }

    }

    // --- suite: cose-sign1-messages, signatures chosen rather than made ---

    for (const testCase of vectors['cose-sign1-messages']) {

        const key    = `cose-sign1-messages:${testCase.id}`;
        const judge  = judgeFor(key);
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

        const items = impls.map(([, results]) => checkOf(results, key, 'verify'));

        judge(testCase.id, 'agree on the verdict', pairLabel, klass,
              allAgreeVerdict(items),
              describeAll(items));

    }
}
