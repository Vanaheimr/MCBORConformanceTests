import { checkOf } from './observations.mjs';
import { rejected, verdictOf } from './outcomes.mjs';
import { ENCRYPT_PUBLISHED } from './suites/cose.mjs';
import { metadataLines } from './metadata.mjs';

export function renderReport({ profiles, vectors, csharp, ts, python, rust, go, arbiter }, { verdicts, divergences, arbiterDisagreements, metadata }, coverage) {
    const failures = verdicts.filter(v => v.outcome === 'fail');
    const surveys  = verdicts.filter(v => v.outcome === 'info');

    const perImpl = {};
    for (const v of verdicts) {
        perImpl[v.impl] ??= { pass: 0, fail: 0, info: 0 };
        perImpl[v.impl][v.outcome === 'pass' ? 'pass' : v.outcome === 'fail' ? 'fail' : 'info']++;
    }

    const lines = [];
    lines.push('# Metrological CBOR conformance report');
    lines.push('');
    const implementation = (label, recording, runtime) => {
        if (!recording) return;
        const suffix = recording.runtime ? ' (' + runtime + ' ' + recording.runtime + ')' : '';
        lines.push('- ' + label + ': ' + recording.implementation + ' ' + recording.version + suffix);
    };
    implementation('C# implementation', csharp, '.NET');
    implementation('TypeScript implementation', ts, 'Node');
    implementation('Python implementation', python, 'Python');
    implementation('Rust implementation', rust, 'rustc');
    implementation('Go implementation', go, 'Go');
    implementation('Third reader for certificate DER', arbiter, '.NET');
    lines.push('- Vector suites: ' + Object.entries(vectors).map(([name, cases]) => name + ' (' + cases.length + ')').join(', '));
    lines.push(...metadataLines(metadata));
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

    if (coverage) lines.push(coverage);

    if (divergences.length > 0) {
        lines.push('## Cross-implementation divergences');
        lines.push('');
        lines.push('Checks where the implementations, run with their defaults, behave differently.');
        lines.push('');
        lines.push('| Case | Check | C# | TypeScript | Python | Rust | Go |');
        lines.push('|---|---|---|---|---|---|---|');
        for (const d of divergences) {
            const tsText = d.tsAscii !== undefined && d.tsAscii !== 'not recorded'
                               ? `${d.typescript} (ascii: ${d.tsAscii})`
                               : d.typescript;
            lines.push(`| ${d.key} | ${d.check} | ${d.csharp.replace(/\|/g, '\\|')} | ${tsText.replace(/\|/g, '\\|')} | ${(d.python ?? '—').replaceAll('|', '\\|')} | ${(d.rust ?? '—').replaceAll('|', '\\|')} | ${(d.go ?? '—').replaceAll('|', '\\|')} |`);
        }
        lines.push('');
    }

    if (profiles.includes('json')) {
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
        lines.push('| Case | C# | TS | Python | Rust | Go | Agree |');
        lines.push('|---|---|---|---|---|---|---|');

        for (const testCase of vectors['json-tags']) {
            const own  = verdicts.filter(v => v.caseId === testCase.id &&
                                              (v.check === 'converts' || v.check === 'refuses'));
            const cs   = own.find(v => v.impl === 'csharp');
            const tsv  = own.find(v => v.impl === 'typescript');
            const agr  = verdicts.find(v => v.caseId === testCase.id && v.check === 'agree on the JSON');
            const mark = v => v === undefined ? '—' : v.pass ? 'yes' : '**NO**';
            lines.push(`| ${testCase.id} | ${mark(cs)} | ${mark(tsv)} | ${mark(own.find(v => v.impl === 'python'))} | ${mark(own.find(v => v.impl === 'rust'))} | ${mark(own.find(v => v.impl === 'go'))} | ${mark(agr)} |`);
        }

        lines.push('');

        if (vectors['json-limits']?.length) {
            lines.push('## JSON output limits', '',
                       'Budgets count UTF-16 code units across the complete compact JSON text.', '',
                       '| Case | Limit | Expected | C# | TS | Python | Rust | Go |',
                       '|---|---:|---|---|---|---|---|---|');
            for (const c of vectors['json-limits']) {
                const row = verdicts.filter(v => v.suite === 'json-limits' && v.caseId === c.id);
                const cells = ['csharp', 'typescript', 'python', 'rust', 'go'].map(impl =>
                    row.find(v => v.impl === impl)?.pass ? 'pass' : '**FAIL**');
                lines.push(`| ${c.id} | ${c.maxOutputLength} | ${c.expect} | ${cells.join(' | ')} |`);
            }
            lines.push('');
        }

        // --- JSON string escapes ---

        lines.push('## String escapes in the JSON profile');
        lines.push('');
        lines.push('Until these cases existed, not one JSON-carrying vector in this project');
        lines.push('contained a backslash — and the TypeScript side carries its own JSON reader,');
        lines.push('and therefore its own unescaper, which no test had ever executed.');
        lines.push('');
        lines.push('**Reading is judged**: RFC 8259 §7 says exactly what each escape denotes, so the');
        lines.push('same text has to become the same bytes in all readers. **Writing is recorded**:');
        lines.push('JSON permits several spellings of one string, so what has to hold is that each');
        lines.push('implementation reads its own output back and reads the other writers’ output,');
        lines.push('which is what the cross-feed of phase two establishes.');
        lines.push('');
        lines.push('| Case | Direction | C# | TS | Python | Rust | Go | Agree |');
        lines.push('|---|---|---|---|---|---|---|---|');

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

            lines.push(`| ${testCase.id}${testCase.class === "survey" ? " *(survey)*" : ""} | ${what} | ${mark(cs)} | ${mark(tsv)} | ${mark(own.find(v => v.impl === 'python'))} | ${mark(own.find(v => v.impl === 'rust'))} | ${mark(own.find(v => v.impl === 'go'))} | ${agreed} |`);

        }

        lines.push('');
    }

    if (profiles.includes('mcbor')) {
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
        lines.push('| Case | Annex case | C# | TS | Python | Rust | Go | Agree |');
        lines.push('|---|---|---|---|---|---|---|---|');

        for (const testCase of vectors['default-encoding']) {
            const own  = verdicts.filter(v => v.caseId === testCase.id &&
                                              v.check === 'default options still produce the canonical bytes');
            const cs   = own.find(v => v.impl === 'csharp');
            const tsv  = own.find(v => v.impl === 'typescript');
            const agr  = verdicts.find(v => v.caseId === testCase.id && v.check === 'agree on the default encoding');
            const mark = v => v === undefined ? '—' : v.pass ? 'yes' : '**NO**';
            lines.push(`| ${testCase.id} | ${testCase.source} | ${mark(cs)} | ${mark(tsv)} | ${mark(own.find(v => v.impl === 'python'))} | ${mark(own.find(v => v.impl === 'rust'))} | ${mark(own.find(v => v.impl === 'go'))} | ${mark(agr)} |`);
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
        lines.push('| Case | Expected | C# | TS | Python | Rust | Go | Agree |');
        lines.push('|---|---|---|---|---|---|---|---|');

        for (const testCase of vectors['cbor-robustness']) {

            const own    = verdicts.filter(v => v.caseId === testCase.id &&
                                                (v.check === 'refuses' || v.check === 'reads' ||
                                                 v.check === 'agree on what it says'));
            const cs     = own.find(v => v.impl === 'csharp');
            const tsv    = own.find(v => v.impl === 'typescript');
            const agreed = own.find(v => v.impl.includes('↔'));
            const mark   = v => v === undefined ? '—' : v.pass ? 'yes' : '**NO**';
            const label  = testCase.class === 'survey' ? `${testCase.id} *(survey)*` : testCase.id;

            lines.push(`| ${label} | ${testCase.expect} | ${mark(cs)} | ${mark(tsv)} | ${mark(own.find(v => v.impl === 'python'))} | ${mark(own.find(v => v.impl === 'rust'))} | ${mark(own.find(v => v.impl === 'go'))} | ${mark(agreed)} |`);

        }

        lines.push('');
    }

    if (profiles.includes('cose')) {
        // --- COSE cross-signing ---

        const coseVerdicts = verdicts.filter(v => vectors['cose-sign'].some(each => each.id === v.caseId));

        lines.push('## COSE cross-signing');
        lines.push('');
        lines.push('Each case is signed by all four implementations and then handed to the others to');
        lines.push('verify. All of them sign deterministically, which is the only mode in which');
        lines.push('implementations can be compared byte for byte at all — [RFC 6979](https://www.rfc-editor.org/rfc/rfc6979)');
        lines.push('for ECDSA, nothing at all to arrange for EdDSA, and the zero-randomness variant of');
        lines.push('FIPS 204 for ML-DSA.');
        lines.push('');
        lines.push('| Case | Shape | Algorithm | Bytes agree | Cross-verify |');
        lines.push('|---|---|---|---|---|');

        for (const testCase of vectors['cose-sign']) {

            const own       = coseVerdicts.filter(v => v.caseId === testCase.id);
            const agreed    = own.filter(v => v.check.startsWith('agree'));
            const cross     = own.filter(v => v.check.startsWith('cross-verify'));
            const algorithm = testCase.algorithm2 !== undefined
                                  ? `${testCase.algorithm} + ${testCase.algorithm2}`
                                  : testCase.algorithm;

            lines.push(`| ${testCase.id} | ${testCase.shape} | ${algorithm} | ` +
                       `${agreed.filter(v => v.pass).length}/${agreed.length} | ` +
                       `${cross.filter(v => v.pass).length}/${cross.length} |`);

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
        lines.push('A passing row says the four implementations authenticate alike. It does *not* say');
        lines.push('a tag is evidence: whoever can verify one can produce one, which is why the');
        lines.push('metrological record is signed and a MAC belongs on the link beneath it.');
        lines.push('');
        lines.push('| Case | Algorithm | Tag | Bytes agree | Cross-verify |');
        lines.push('|---|---|---|---|---|');

        for (const testCase of vectors['cose-mac0']) {

            const own      = verdicts.filter(v => v.caseId === testCase.id && v.klass === 'normative');
            const agreed   = own.filter(v => v.check.startsWith('agree'));
            const cross    = own.filter(v => v.check.startsWith('cross-verify'));
            const tag      = csharp.results[`cose-mac0:${testCase.id}`]?.tag?.hex;

            lines.push(`| ${testCase.id} | ${testCase.algorithm} | ` +
                       `${tag === undefined ? '—' : `${String(tag.length / 2)} bytes`} | ` +
                       `${agreed.filter(v => v.pass).length}/${agreed.length} | ` +
                       `${cross.filter(v => v.pass).length}/${cross.length} |`);

        }

        lines.push('');

        // --- COSE_Encrypt / COSE_Mac ---

        lines.push('## Encrypted and enveloped structures');
        lines.push('');
        lines.push('`COSE_Encrypt0` (tag 16), `COSE_Encrypt` (tag 96) and `COSE_Mac` (tag 97), with');
        lines.push('AES-GCM or ChaCha20/Poly1305, AES key wrap and the `direct` recipient algorithm.');
        lines.push('Each is produced by all four implementations and then handed to the others to');
        lines.push('open. *Published* counts the values printed by RFC 9052 or the COSE working');
        lines.push('group that all four reproduced. Where that is the whole message it pins recipient');
        lines.push('order and header key order too, so a red cell can mean a spelling changed');
        lines.push('rather than a cipher broke.');
        lines.push('');
        lines.push('A passing row says the four agree. It does *not* say the message proves who sent');
        lines.push('it: with several recipients they all hold the same content key, so any of them');
        lines.push('could have produced it. That is why the metrological record is signed, and why a');
        lines.push('signed payload inside an encrypted envelope is how one gets both.');
        lines.push('');
        lines.push('| Case | Shape | Algorithm | Recipients | Published | Bytes agree | Cross-open |');
        lines.push('|---|---|---|---|---|---|---|');

        const encryptPublished = new Set(ENCRYPT_PUBLISHED.map(([, , what]) => what));

        for (const testCase of vectors['cose-encrypt']) {

            const own       = verdicts.filter(v => v.caseId === testCase.id && v.klass === 'normative');
            const agreed    = own.filter(v => v.check.startsWith('agree'));
            const published = own.filter(v => encryptPublished.has(v.check));
            const cross     = own.filter(v => v.check.startsWith('cross-open'));

            const recipients = (testCase.recipients ?? []).map(each => each.algorithm).join(' + ') || '—';

            lines.push(`| ${testCase.id} | ${testCase.shape} | ${testCase.algorithm} | ${recipients} | ` +
                       `${published.length === 0 ? '—' : `${published.filter(v => v.pass).length}/${published.length}`} | ` +
                       `${agreed.filter(v => v.pass).length}/${agreed.length} | ` +
                       `${cross.filter(v => v.pass).length}/${cross.length} |`);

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
        lines.push('group\'s examples all four implementations reproduced — or, marked *computed*, the');
        lines.push('values tools/EcdhCases computed where no example exists: independent of the');
        lines.push('implementations, but nobody\'s publication. *Refused* means each');
        lines.push('implementation declined, on its own, a message built to open for one that skipped');
        lines.push('the check.');
        lines.push('');
        lines.push('| Case | Shape | Algorithm | Recipients | Published | Bytes agree | Cross-open |');
        lines.push('|---|---|---|---|---|---|---|');

        for (const testCase of vectors['cose-ecdh']) {

            const own        = verdicts.filter(v => v.caseId === testCase.id && v.klass === 'normative');
            const recipients = (testCase.recipients ?? []).map(each => `${each.algorithm} (${each.curve})`).join(' + ');

            if (testCase.expected === 'reject') {
                const refused = own.filter(v => v.check === 'refuses');
                lines.push(`| ${testCase.id} | must refuse | ${testCase.algorithm} | ${recipients} | — | — | ` +
                           `refused by ${refused.filter(v => v.pass).length}/${refused.length} |`);
                continue;
            }

            const agreed    = own.filter(v => v.check.startsWith('agree'));
            const published = own.filter(v => v.check.includes('working group published') || v.check.includes(' computed by '));
            const computed  = testCase.computedBy !== undefined ? ' computed' : '';
            const cross     = own.filter(v => v.check.startsWith('cross-open'));

            lines.push(`| ${testCase.id} | ${testCase.shape} | ${testCase.algorithm} | ${recipients} | ` +
                       `${published.length === 0 ? '—' : `${published.filter(v => v.pass).length}/${published.length}${computed}`} | ` +
                       `${agreed.filter(v => v.pass).length}/${agreed.length} | ` +
                       `${cross.filter(v => v.pass).length}/${cross.length} |`);

        }

        lines.push('');

        // --- COSE crit ---

        lines.push('## What a sender can demand');
        lines.push('');
        lines.push('`crit` (RFC 9052 §3.1) is the one mechanism by which a sender makes a verifier');
        lines.push('refuse a message it would otherwise accept. Every case is signed and then verified');
        lines.push('by all four implementations, and the expected verdict comes from the RFC rather than');
        lines.push('from any of them.');
        lines.push('');
        lines.push('Refusing to *build* a message the RFC forbids counts as refusing it: the column');
        lines.push('says which answer each implementation gave, because the difference is worth');
        lines.push('knowing even though none is wrong.');
        lines.push('');
        lines.push('| Case | Expected | C# | TS | Python | Rust | Go | Bytes agree |');
        lines.push('|---|---|---|---|---|---|---|---|');

        for (const testCase of vectors['cose-crit']) {

            const own    = verdicts.filter(v => v.caseId === testCase.id &&
                                                (v.check === 'refuses' || v.check === 'honours'));
            const cs     = own.find(v => v.impl === 'csharp');
            const tsv    = own.find(v => v.impl === 'typescript');
            const pyv    = own.find(v => v.impl === 'python');
            const rsv    = own.find(v => v.impl === 'rust');
            const gov    = own.find(v => v.impl === 'go');
            const agreed = verdicts.find(v => v.caseId === testCase.id && v.check === 'agree on the message');
            const mark   = v => v === undefined ? '—' : v.pass ? 'yes' : '**NO**';

            const how = (recording) => {
                if (!recording) return '';
                const built = checkOf(recording, `cose-crit:${testCase.id}`, 'message');
                return rejected(built, 'sign') ? ' *(signer)*' : '';
            };

            lines.push(`| ${testCase.id} | ${testCase.expected} | ${mark(cs)}${how(csharp)} | ` +
                       `${mark(tsv)}${how(ts)} | ${mark(pyv)}${how(python)} | ${mark(rsv)}${how(rust)} | ${mark(gov)}${how(go)} | ${mark(agreed)} |`);

        }

        lines.push('');
    }

    if (profiles.includes('x509')) {
        // --- COSE certificate chains ---

        lines.push('## X.509 certificate chains');
        lines.push('');
        lines.push('Each case signs a meter reading, puts a certificate chain in the protected header');
        lines.push('bucket, and asks all four implementations to trace it to a trust anchor — first on');
        lines.push('their own message, then on the messages the others produced. The');
        lines.push('certificates come from a corpus minted by Bouncy Castle rather than by a');
        lines.push('parser being tested, because a DER parser checked against certificates its own');
        lines.push('package produced would agree with itself about any misreading. That holds for');
        lines.push('COSE.TS, COSE.PY and COSE.RS and not for COSE.NET, whose parser *is* Bouncy Castle, which is why the');
        lines.push('encodings that are not DER are in cose-x509-messages below, written by a third');
        lines.push('encoder (tools/X509Cases) rather than by this corpus.');
        lines.push('');
        lines.push('| Case | Expected | Bytes agree | C# | TS | Python | Rust | Go | Cross-validate |');
        lines.push('|---|---|---|---|---|---|---|---|---|');

        for (const testCase of vectors['cose-x509']) {

            const own      = verdicts.filter(v => v.caseId === testCase.id && v.klass === 'normative');
            const agreed   = own.filter(v => v.check.startsWith('agree'));
            const cross    = own.filter(v => v.check.startsWith('cross-validate'));
            const mark     = v => v === undefined ? '—' : v.pass ? 'yes' : '**NO**';
            const validate = impl => own.find(v => v.impl === impl && v.check.startsWith('validate'));

            lines.push(`| ${testCase.id} | ${testCase.expected} | ` +
                       `${agreed.filter(v => v.pass).length}/${agreed.length} | ` +
                       `${mark(validate('csharp'))} | ${mark(validate('typescript'))} | ${mark(validate('python'))} | ${mark(validate('rust'))} | ${mark(validate('go'))} | ` +
                       `${cross.filter(v => v.pass).length}/${cross.length} |`);

        }

        lines.push('');

        // --- what no implementation will write ---

        lines.push('## What no implementation will write');
        lines.push('');
        lines.push('Messages tools/X509Cases assembled from the noble primitives, because each of');
        lines.push('them breaks a rule the implementations enforce when they write a message, or');
        lines.push('carries a header none of them writes at all. Three families: a certificate');
        lines.push('thumbprint labelled with an algorithm that is not a hash algorithm or with one');
        lines.push('that is and that none of them computes, a certificate written down in an');
        lines.push('encoding that is not DER, and a certificate source no side reads - x5bag');
        lines.push('(label 32) and x5u (label 35), whose names all of them carry and whose readers');
        lines.push('none has. The first two families open with a control that is byte for byte');
        lines.push('a message all four implementations produce above, and the generator refuses to');
        lines.push('write the file unless it reproduces them; the third needs none, because two of');
        lines.push('its rows are that control with one header added and have to verify all the');
        lines.push('same.');
        lines.push('');
        lines.push('There is nothing to agree on byte for byte, since no side wrote the bytes,');
        lines.push('so what is recorded is the verdict: a refusal counts whether it comes back as a');
        lines.push('verdict or as a failure to read the message at all, and no error text is judged.');
        lines.push('The class is per row and the table names it. Normative where the rule holds');
        lines.push('whoever implements what: x5t carries a hash algorithm and nothing else (RFC');
        lines.push('9360 §2), a header that is neither critical nor understood is ignored rather');
        lines.push('than fatal (RFC 9052 §3), a label listed in crit is processed or the message is');
        lines.push('refused (RFC 9052 §3.1), and a certificate that is not DER is refused. The last');
        lines.push('two of those are required rather than recorded since 2026-11-02: the DER rows');
        lines.push('because the implementations no longer disagree and an independent reader agrees');
        lines.push('with them, the crit rows because what they rest on turned out to be a rule and');
        lines.push('not a property of these four (FINDINGS.md §25, §26). Survey where the premise is');
        lines.push('a property of them rather than a rule: a message whose only certificate source');
        lines.push('is a label none of them reads, which a verifier that read it would be right');
        lines.push('to answer differently about. A verdict against its own expectation is');
        lines.push('emphasised below whichever class it belongs to; for a survey row that is the');
        lines.push('only place it shows, since it fails nothing.');
        lines.push('');
        lines.push('| Case | Class | Expected | What it carries | Third reader | C# | TS | Python | Rust | Go | Verdicts |');
        lines.push('|---|---|---|---|---|---|---|---|---|---|---|');

        for (const testCase of vectors['cose-x509-messages']) {

            const key      = `cose-x509-messages:${testCase.id}`;
            const own      = verdicts.filter(v => v.caseId === testCase.id);
            const agreed   = own.find(v => v.check.startsWith('agree'));
            const mark     = (word, pass) => pass ? word : `**${word}**`;
            const cell     = (impl, results) => {
                if (!results) return '—';
                const v = own.find(x => x.impl === impl && x.check.startsWith('validate'));
                return v === undefined ? '—' : mark(verdictOf(checkOf(results, key, 'validate')), v.pass);
            };
            const carries  = testCase.thumbprintAlgorithm !== undefined
                                 ? `x5t ${testCase.thumbprintAlgorithm}`
                                 : testCase.headers ?? testCase.parameters ?? testCase.keyType ??
                                   testCase.authority ?? testCase.constraint ?? testCase.chainLength ??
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
                       `${carries} | ${third} | ${cell('csharp', csharp)} | ${cell('typescript', ts)} | ${cell('python', python)} | ${cell('rust', rust)} | ${cell('go', go)} | ` +
                       `${agreed === undefined ? '—' : mark(agreed.pass ? 'agree' : 'differ', agreed.pass)} |`);

        }

        lines.push('');

        lines.push('## Certificate chains of several signers');
        lines.push('');
        lines.push('COSE_Sign messages in which every signature is verified against the chain it');
        lines.push('carries. Every signature is sound, so a refusal is about the certificates.');
        lines.push('');
        lines.push('| Case | Class | Signature | Expected | What it carries | C# | TS | Python | Rust | Go |');
        lines.push('|---|---|---|---|---|---|---|---|---|---|');

        for (const testCase of vectors['cose-x509-signers']) {
            testCase.verdicts.forEach((expected, index) => {
                const cells = [csharp, ts, python, rust, go].map(results => {
                    if (!results) return '—';
                    const word = verdictOf(checkOf(results, `cose-x509-signers:${testCase.id}`, `validate:${index}`));
                    return word === (expected === 'accept' ? 'verifies' : 'refuses') ? word : `**${word}**`;
                });
                lines.push(`| ${testCase.id} | ${testCase.class} | ${index} | ${expected} | ${testCase.carries} | ${cells.join(' | ')} |`);
            });
        }

        lines.push('');

        lines.push('## A reader outside the implementations');
        lines.push('');
        lines.push('§25\'s rows require all four implementations to refuse a certificate that is not');
        lines.push('DER, which is what catches them going lenient together - recording');
        lines.push('alone never could, since agreement is all the divergence pass above can see.');
        lines.push('What no decision can settle is whether a certificate in this file is DER in the');
        lines.push('first place, and that is what tools/DerArbiter answers, with System.Formats.Asn1:');
        lines.push('none of the four under test, under test for nothing itself. Its answers below');
        lines.push('are normative about the *vectors* - that a tampering really is not DER, and that');
        lines.push('every other certificate in the file really is - because a tampering that had');
        lines.push('quietly become valid DER would leave eight rows asking nothing, whatever their');
        lines.push('class. They require nothing of the implementations; §25\'s rows do that now.');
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
    return { markdown: lines.join('\n'), perImpl, failures };
}
