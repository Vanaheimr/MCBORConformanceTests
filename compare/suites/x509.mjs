import { checkOf, describe } from '../observations.mjs';
import { agreeOnVerdict, verdictOf } from '../outcomes.mjs';

export function x509({ vectors, csharp, ts, csharpCross, tsCross, impls, judgeFor, arbiter, arbiterDisagreements }) {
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
        const judge = judgeFor(key);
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

    for (const testCase of vectors['cose-x509-messages']) {

        const key    = `cose-x509-messages:${testCase.id}`;
        const judge = judgeFor(key);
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
              agreeOnVerdict(mine, yours),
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
                      verdictOf(recorded) === countersignature.expected,
                      `under the key of ${countersignature.signer}: ${describe(recorded)}`);

            }

            const mineToo  = checkOf(csharp, key, 'countersignature');
            const yoursToo = checkOf(ts,     key, 'countersignature');

            judge(testCase.id, 'agree on the countersignature', 'csharp↔typescript', countersignature.class,
                  agreeOnVerdict(mineToo, yoursToo),
                  `C#: ${describe(mineToo)} / TS: ${describe(yoursToo)}`);

        }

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

    for (const testCase of vectors['cose-x509-messages']) {

        const key      = `cose-x509-messages:${testCase.id}`;
        const judge = judgeFor(key);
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
}
