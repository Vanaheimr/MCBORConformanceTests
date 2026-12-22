import { checkOf, describe } from '../observations.mjs';
import { agreeOnVerdict, verdictOf } from '../outcomes.mjs';

export function x509({ vectors, impls, exchanges, judgeFor, arbiter, arbiterDisagreements }) {
    const names = new Set(impls.map(([name]) => name));
    const pairLabel = impls.map(([name]) => name).join('↔');
    const cryptoExchanges = exchanges.filter(([from, , to]) => names.has(from) && names.has(to));

    const describeAll = items =>
        impls.map(([name], i) => `${name}: ${describe(items[i])}`).join(' / ');

    const allAgreeHex = items =>
        items.every(item => item?.status === 'ok' && item.hex !== undefined && item.hex === items[0].hex);

    const allAgreeVerdict = items =>
        items.every(item => agreeOnVerdict(items[0], item));

    // --- suite: cose-x509, the certificate chains ---

    const X509_AGREEMENTS = [
        ['message',    'the complete signed message'],
        ['thumbprint', 'the thumbprint of the end-entity certificate'],
    ];

    for (const testCase of vectors['cose-x509']) {

        const key    = `cose-x509:${testCase.id}`;
        const judge  = judgeFor(key);
        const klass  = testCase.class ?? 'normative';
        const accept = testCase.expected === 'accept';

        for (const [check, what] of X509_AGREEMENTS) {

            const items = impls.map(([, results]) => checkOf(results, key, check));

            judge(testCase.id, `agree on ${what}`, pairLabel, klass,
                  allAgreeHex(items),
                  describeAll(items));

        }

        for (const [impl, results] of impls) {

            const validate = checkOf(results, key, 'validate');

            judge(testCase.id, `validate (${testCase.expected})`, impl, klass,
                  validate?.status === 'ok' && validate.verified === accept,
                  describe(validate));

        }

        for (const [from, , to, cross] of cryptoExchanges) {

            const validate = checkOf(cross, `cose-x509-validate:xx509-${testCase.id}`, 'validate');

            judge(testCase.id, `cross-validate ${from}→${to}`, to, klass,
                  validate?.status === 'ok' && validate.verified === accept,
                  describe(validate));

        }

        for (const [impl, results] of impls) {

            const subject = checkOf(results, key, 'subject');

            judge(testCase.id, 'the subject of the end-entity certificate', impl, 'survey',
                  true, describe(subject));

        }

    }

    // --- suite: cose-x509-messages, a header neither side will write ---

    for (const testCase of vectors['cose-x509-messages']) {

        const key    = `cose-x509-messages:${testCase.id}`;
        const judge  = judgeFor(key);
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

        const items = impls.map(([, results]) => checkOf(results, key, 'validate'));

        judge(testCase.id, 'agree on the verdict', pairLabel, klass,
              allAgreeVerdict(items),
              describeAll(items));

        const countersignature = testCase.countersignature;

        if (countersignature !== undefined) {

            const label = `countersignature at label ${countersignature.label} (${countersignature.expected})`;

            for (const [impl, results] of impls) {

                const recorded = checkOf(results, key, 'countersignature');

                judge(testCase.id, label, impl, countersignature.class,
                      verdictOf(recorded) === countersignature.expected,
                      `under the key of ${countersignature.signer}: ${describe(recorded)}`);

            }

            const csItems = impls.map(([, results]) => checkOf(results, key, 'countersignature'));

            judge(testCase.id, 'agree on the countersignature', pairLabel, countersignature.class,
                  allAgreeVerdict(csItems),
                  describeAll(csItems));

        }

    }

    // --- suite: cose-x509-signers, one verdict for each signature ---

    for (const testCase of vectors['cose-x509-signers']) {

        const key   = `cose-x509-signers:${testCase.id}`;
        const judge = judgeFor(key);

        testCase.verdicts.forEach((expected, index) => {

            const items = impls.map(([, results]) => checkOf(results, key, `validate:${index}`));

            impls.forEach(([impl], at) => {
                judge(testCase.id, `validate signature ${index} (${expected})`, impl, testCase.class,
                      verdictOf(items[at]) === (expected === 'accept' ? 'verifies' : 'refuses'),
                      expected === 'accept' ? describe(items[at])
                                            : `must refuse (${testCase.reason}): ${describe(items[at])}`);
            });

            judge(testCase.id, `agree on signature ${index}`, pairLabel, testCase.class,
                  allAgreeVerdict(items), describeAll(items));

        });

    }

    // --- suite: cose-x509-messages, a reader outside all implementations ---

    for (const testCase of vectors['cose-x509-messages']) {

        const key      = `cose-x509-messages:${testCase.id}`;
        const judge    = judgeFor(key);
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
