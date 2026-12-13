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

export function cose({ vectors, csharp, ts, csharpCross, tsCross, impls, judgeFor }) {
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
        const judge = judgeFor(key);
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
        const judge = judgeFor(key);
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
        const judge = judgeFor(key);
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


    for (const testCase of vectors['cose-encrypt']) {

        const key   = `cose-encrypt:${testCase.id}`;
        const judge = judgeFor(key);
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
                  mustRefuse ? refusedOpening(opened) : did,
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
        const judge = judgeFor(key);
        const klass = testCase.class ?? 'normative';

        // A message built so that it opens for whoever skipped a check: each
        // implementation has to refuse it on its own. Failing to read it counts as
        // refusing; opening it is the one wrong answer.
        if (testCase.expected === 'reject') {
            for (const [impl, results] of impls) {
                const opened = checkOf(results, key, 'open');
                judge(testCase.id, 'refuses', impl, klass,
                      refusedOpening(opened),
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

    // --- suite: cose-sign1-messages, signatures chosen rather than made ---

    /**
     * COSE_Sign1 messages written down byte for byte, verified under the raw
     * public key beside them. Judged as the messages above are: the verdict per
     * implementation and their agreement, a refusal counting whether it comes back
     * as a verdict or as a failure to read the key or the message.
     */
    for (const testCase of vectors['cose-sign1-messages']) {

        const key    = `cose-sign1-messages:${testCase.id}`;
        const judge = judgeFor(key);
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
              agreeOnVerdict(mine, yours),
              `C#: ${describe(mine)} / TS: ${describe(yours)}`);

    }
}
