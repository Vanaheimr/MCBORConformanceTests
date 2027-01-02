// One auditable obligation per row. Anchors are unique within a numbered
// section. A string instead of probes records a coverage gap, never a pass.
// The negative side is null for a rule with no refusal to exercise.
const requirements = [];
function section(document, number, profile) {
    return (id, level, anchor, title, positive, negative = null) =>
        requirements.push({ id, document, number, profile, level, anchor, title, positive, negative });
}

const probes = (suite, ids, check, klass = 'normative') =>
    ids.split(' ').map(caseId => ({ suite, caseId, check, klass }));
const reading = (ids, check = 'decode') => probes('values', ids, check);
const invalid = ids => probes('values-invalid', ids, 'decode');
const parseError = ids => probes('values-invalid', ids, 'parse');
const factor = (ids, check = 'reencode') => probes('coverage-factors', ids, check);
const doc = (ids, check = 'toJson') => probes('documents', ids, check);
const json = ids => probes('json-to-cbor', ids, 'toCbor');
const integer = 'spec5-01-int-ampere';
const decimal = 'spec5-03-decimal-milliamp';
const uncertain = 'spec5-06-uncertainty-integer';
const rational = 'spec5-10-rational-exponent';
const product = 'spec5-08-compound-unit';
const map = 'uncertainty-full-map';
const tag = n => section('tag', n, 'mcbor');
const text = n => section('text', n, 'mcbor');
const mapping = n => section('text', n, 'json');

tag('3')('tag.wrapper', 'Rule', 'metrological-value = #6.44252', 'Use tag 44252 exactly once',
    reading(integer), invalid('untagged-array double-tagged'));
tag('3')('tag.array', 'MUST', 'MUST be an array', 'Carry two, three or four array items',
    reading([integer, decimal, uncertain].join(' ')), invalid('arity-one arity-five tag-content-integer tag-content-map'));

const value = tag('3.1');
value('value.forms', 'MUST', 'MUST be either', 'Read integer, bignum and decimal values with integral mantissas',
    reading(integer + ' negative-integer bignum-integer-value ' + decimal + ' bignum-mantissa'),
    invalid('decfrac-arity decfrac-float-mantissa'));
value('value.float', 'MUST NOT', 'MUST NOT be a binary', 'Exclude binary floats', reading(decimal), invalid('value-float'));
value('value.bigfloat', 'MUST NOT', 'MUST NOT be a bigfloat', 'Exclude tag 5 bigfloats', reading(decimal), invalid('value-bigfloat'));
value('value.preferred', 'MUST NOT', 'MUST NOT be written as', 'Encode small integers without bignum tags',
    reading(integer + ' negative-integer', 'reencode'));
value('value.exponent', 'MUST', 'MUST be negative', 'Use negative decimal exponents',
    reading(decimal), invalid('decfrac-exponent-zero decfrac-positive-exponent'));
value('value.scale', 'MUST', 'both MUST', 'Preserve the distinction between integers and scaled decimals',
    reading(integer + ' ' + decimal + ' spec5-04-decimal-kilowatthour', 'reencode'));

const unit = tag('3.2');
unit('unit.numeric', 'SHOULD', 'SHOULD use the numeric', 'Prefer numeric IDs when encoding named units',
    reading('spec5-07-symbolic-unit', 'reencode'));
unit('unit.forms', 'MUST', 'MUST accept both', 'Decode numeric and symbolic named units',
    reading(integer + ' spec5-07-symbolic-unit'), invalid('unit-float unit-id-above-65535 unit-symbol-unknown'));
unit('unit.product', 'Rule', 'A **product of powers**', 'Read nonempty products of unit and exponent pairs',
    reading(product), invalid('unit-empty-product unit-factor-arity'));
unit('unit.nonzero', 'MUST NOT', 'MUST NOT be zero', 'Reject zero integer and rational powers',
    reading(product + ' ' + rational), invalid('integer-exponent-zero rational-numerator-zero'));
unit('unit.reduced', 'MUST', 'MUST be in', 'Write rational powers in lowest terms', reading(rational, 'reencode'));
unit('unit.denominator', 'MUST', 'MUST be greater than one', 'Use denominators greater than one',
    reading(rational), invalid('rational-denominator-zero rational-denominator-negative rational-denominator-one'));
unit('unit.reject', 'MUST', 'and decoders MUST', 'Reject redundant rational powers instead of reducing them',
    reading(rational), invalid('non-reduced-rational rational-denominator-one'));
unit('unit.single', 'MUST', 'MUST be written in the named', 'Encode a single named unit directly', reading(integer, 'reencode'));
unit('unit.singleton', 'MUST', 'MUST reject', 'Reject a singleton product with exponent one',
    reading(integer), invalid('single-unit-as-product'));

const prefix = tag('3.3');
prefix('prefix.si', 'Rule', 'Only the 25 canonical', 'Accept only SI prefix exponents',
    reading(decimal + ' centiday-scale'), invalid('prefix-four prefix-minus-four prefix-thirtyone prefix-float'));
prefix('prefix.absolute', 'SHOULD', 'SHOULD write', 'Write absolute temperatures with zero prefix',
    'The vector carries no indication of absolute temperature versus a temperature difference.');
prefix('prefix.affine', 'MUST NOT', 'MUST NOT convert', 'Avoid scale-only conversion of prefixed affine readings',
    'Physical unit conversion is outside the recording protocol.');
prefix('prefix.explicit', 'MUST', 'MUST be written explicitly', 'Write the prefix even at zero before uncertainty',
    reading(uncertain, 'reencode'));
prefix('prefix.omit', 'MUST', 'MUST be omitted', 'Omit zero prefix without uncertainty', reading(integer, 'reencode'));
prefix('prefix.redundant', 'MUST', 'decoders MUST reject', 'Reject a redundant zero prefix',
    reading(integer), invalid('redundant-prefix-zero'));

const uncertainty = tag('3.4');
uncertainty('uncertainty.sign', 'MUST NOT', 'MUST NOT be negative', 'Require nonnegative bare and mapped uncertainty',
    reading(uncertain + ' ' + map), invalid('uncertainty-negative uncertainty-map-negative-magnitude'));
uncertainty('uncertainty.magnitude', 'Rule', 'magnitude, as reported (required)', 'Require the magnitude in a map',
    reading(map), invalid('uncertainty-map-missing-magnitude'));
uncertainty('uncertainty.probability', 'Rule', 'coverage probability, a fraction', 'Keep probability above zero and at most one',
    reading(map), invalid('probability-zero probability-above-one'));
uncertainty('uncertainty.dof', 'Rule', 'effective degrees of freedom (positive)', 'Require positive degrees of freedom',
    reading(map), invalid('dof-zero dof-negative'));
uncertainty('factor.positive', 'MUST', 'MUST therefore be positive', 'Require a positive coverage factor',
    reading('spec5-09-coverage-factor'), invalid('coverage-factor-zero'));
uncertainty('factor.presence', 'MUST', 'MUST preserve whether', 'Retain the presence of key 2 even at unity',
    factor('factor-implicit factor-one factor-one-normal'));
uncertainty('factor.scale', 'MUST', 'MUST preserve the decimal', 'Preserve the decimal scale of key 2',
    factor('factor-one-scale1 factor-one-scale2 factor-one-scale3 factor-two-scaled'));
uncertainty('factor.absent', 'MUST', 'MUST stay absent', 'Leave key 2 absent when other fields require a map',
    factor('factor-absent-normal'));
uncertainty('uncertainty.compact', 'MUST NOT', 'MUST NOT be written', 'Encode a magnitude alone as a bare number',
    factor('factor-implicit'));
uncertainty('uncertainty.redundant', 'MUST', 'decoders MUST reject', 'Reject a magnitude-only map',
    reading(uncertain), invalid('uncertainty-map-only-magnitude'));
uncertainty('distribution.omit', 'MUST', 'MUST be omitted', 'Omit the unstated distribution code',
    factor('factor-two'), invalid('distribution-zero'));
uncertainty('uncertainty.keys', 'MUST', 'MUST be rejected', 'Reject unknown uncertainty keys',
    reading(map), invalid('uncertainty-map-unknown-key'));

const registry = tag('4');
registry('registry.stable', 'MUST NOT', 'MUST NOT be renumbered', 'Keep numeric IDs stable across registry revisions',
    'This run checks a single registry revision.');
registry('registry.aliases', 'MUST', 'MUST accept them', 'Accept registry aliases on the wire',
    'Text parser aliases do not exercise a CBOR named unit containing an alias.');
registry('registry.symbol', 'SHOULD', 'SHOULD emit the symbol', 'Emit preferred registry symbols',
    reading('celsius ohm', 'format'));

const deterministic = tag('6');
const alternatives = probes('values-invalid',
    'nondeterministic-integer-head indefinite-length-array value-non-preferred-bignum', 'decode', 'survey');
deterministic('encoding.strict', 'SHOULD', 'RECOMMENDS', 'Prefer strict deterministic decoding',
    reading(integer), alternatives);
deterministic('encoding.lenient', 'MAY', 'MAY accept', 'Allow lenient handling of nondeterministic inputs', alternatives);
deterministic('encoding.rewrite', 'MUST NOT', 'MUST NOT reproduce', 'Never reproduce nondeterministic bytes after lenient decoding',
    'The survey records decoder acceptance without a subsequent re-encoding.');
section('tag', '6', 'json')('encoding.document', 'SHOULD', 'SHOULD be written', 'Encode the whole document deterministically before signing',
    'A JSON round trip does not check the exact signed payload.');
tag('7')('security.units', 'MUST', 'MUST reject', 'Reject unregistered unit IDs',
    reading(integer), invalid('unit-id-zero unit-id-unregistered'));
tag('7')('security.limits', 'MUST', 'MUST bound', 'Bound reconstruction and reject unrepresentable numbers without rounding',
    reading('bignum-integer-value bignum-mantissa', 'reencode'),
    'No rejection probe exceeds a documented numeric reconstruction bound.');

const grammar = text('2.1');
grammar('text.anchored', 'Rule', 'entire string', 'Parse only complete measurements with units',
    reading(integer, 'parse'), parseError('text-bare-number text-empty text-prose-prefix text-prose-suffix text-trailing-content'));
grammar('text.sign', 'MUST NOT', 'MUST NOT be negative', 'Reject negative uncertainty in text',
    reading(uncertain, 'parse'), parseError('text-negative-uncertainty'));
grammar('text.number', 'Rule', 'number             =', 'Require digits on each side of a decimal point',
    reading(decimal, 'parse'), parseError('text-decimal-comma text-leading-point text-trailing-point'));
text('2.2')('text.scale', 'Rule', 'digits are data', 'Preserve trailing decimal zeros in both directions',
    [...reading('spec5-04-decimal-kilowatthour', 'parse'), ...reading('spec5-04-decimal-kilowatthour', 'format')]);
text('2.2')('text.scientific', 'Rule', 'accepted but never written', 'Accept scientific input and format the exact number',
    [...reading(integer, 'parse "5e0 A"'), ...reading('sci-notation-value', 'format')]);
text('2.3')('text.fold', 'Rule', 'fold only what reads back', 'Use explicit scales where a prefix is ambiguous',
    reading('centiday-scale squaremeter-scale leading-exponent-scale', 'format'));
text('2.4')('text.power', 'MUST', 'MUST reject', 'Reject ambiguous prefixes on powered units',
    reading('squaremeter-scale', 'parse'), reading('squaremeter-scale', 'parse "5 km²"'));
text('2.4')('text.symbol', 'Rule', 'whole token is looked up first', 'Resolve known symbols and prefixes',
    reading('kilogram minute', 'parse'), parseError('text-unknown-unit'));
text('2.5')('text.factor', 'Rule', 'written only when it is not 1', 'Omit numerical unity in canonical text',
    factor('factor-one factor-one-scale2 factor-one-normal factor-two-scaled', 'format'));
text('2.5')('text.statements', 'Rule', 'statement without an uncertainty', 'Require known, unique statements attached to an uncertainty',
    reading(map, 'parse'), parseError('text-statement-without-uncertainty text-duplicate-statement text-unknown-statement'));
text('2.6')('text.separator', 'Rule', 'bare space', 'Use multiplication signs instead of spaces between factors',
    reading(product, 'parse "9.81 m*s^-2"'), reading(product, 'parse "9.81 m s^-2"'));
text('2.6')('text.case', 'Rule', 'Case is **never**', 'Respect case in unit symbols',
    reading(integer, 'parse'), parseError('text-lowercase-symbol'));
text('2.6')('text.aliases', 'Rule', 'both code points', 'Recognise alternative micro and ohm spellings',
    [...reading('microampere', 'parse "5 μA"'), ...reading('ohm', 'parse "230 Ω"')]);

const output = mapping('3.1');
output('json.reading', 'Rule', 'string in the metrological', 'Represent readings as canonical text strings',
    doc('root-reading nested-reading'));
output('json.exact', 'Rule', 'Integers beyond', 'Write large integers as exact numbers',
    doc('above-safe-integer uint64-in-document bignum-in-document'));
output('json.keys', 'Rule', 'a non-text key', 'Require text keys for default JSON objects',
    doc('meter-reading-sorted'), doc('int-keys-error'));
output('json.tags', 'Rule', 'anything else | error', 'Convert supported tags and reject unknown tags by default',
    probes('json-tags', 'tag-37-uuid tag-32-uri tag-55799-self-described', 'converts'),
    probes('json-tags', 'tag-999-unknown', 'refuses'));
output('json.time.round', 'Rule', 'rounded to the nearest microsecond', 'Round epoch fractions before truncating to milliseconds',
    doc('tag1-epoch-float-written-millisecond tag1-epoch-float-truncated tag1-epoch-float-before-epoch'));
output('json.time.finite', 'MUST', 'a converter MUST refuse it.', 'Refuse nonfinite tag 1 instants',
    doc('tag1-epoch tag1-epoch-half-float'), doc('tag1-epoch-nan tag1-epoch-infinity'));
output('json.time.range', 'MUST', 'MUST refuse it rather', 'Keep tag 1 instants in years 0001 through 9999',
    doc('tag1-epoch-first-instant tag1-epoch-last-second tag1-epoch-float-last-millisecond'),
    doc('tag1-epoch-after-9999 tag1-epoch-before-0001 tag1-epoch-float-after-9999 tag1-epoch-float-before-0001'));
const spelling = ids => probes('json-escapes', ids, 'wrote the recommended spelling', 'survey');
output('json.escape', 'SHOULD', 'SHOULD escape only', 'Prefer short escapes for required characters',
    spelling('write-quote write-line-feed write-control-u0001 write-nul'));
output('json.literal', 'SHOULD', 'SHOULD be written', 'Leave other characters literal',
    spelling('write-solidus write-non-ascii write-astral'));

const input = mapping('3.2');
input('json.default', 'SHOULD', 'SHOULD examine none', 'Keep reading-like strings as strings by default',
    probes('default-readings', 'root-reading reading-in-a-member the-prose-hazard mixed-document',
        'a caller who asked for nothing gets no readings'));
input('json.all', 'SHOULD', 'SHOULD offer', 'Offer detection in every string',
    json('root-reading-string reading-string prose-string bare-number-string'));
input('json.pointer', 'SHOULD', 'SHOULD offer', 'Offer detection at selected JSON Pointer paths',
    'The adapters do not exercise path selection.');
input('json.number', 'Rule', 'Numbers never become binary floats', 'Read integer and decimal digits exactly',
    json('integer fractional-number scale-preserving-number exponent-number unsafe-integer huge-exponent'));
mapping('3.3')('json.return', 'Rule', '**Byte for byte**', 'Restore deterministic documents with reading detection enabled',
    doc('meter-reading-sorted nested-reading root-reading scalar-array above-safe-integer', 'roundtrip'));

// Selected exercises for the existing RFC topics. These are local test
// descriptions, not an inventory of RFC keywords. Parser limits are policy.
const topic = (suite, title, positive, negative = null) =>
    requirements.push({ id: suite, suite, level: suite === 'cose-limits' ? 'Policy' : 'Topic',
        profile: suite.startsWith('cose-x509') ? 'x509' : 'cose', title, positive, negative });
const exchange = (suite, id, operation) => probes(suite, id, operation + ' {pair}');
topic('cose-sign', 'Verify Sign1 messages from each other producer',
    exchange('cose-sign', 'sign1-es256-p256', 'cross-verify'));
topic('cose-sign1-messages', 'Check the published Ed25519 message and reject the noncanonical encoding',
    probes('cose-sign1-messages', 'ed25519-as-the-working-group-signed-it', 'verify (accept)'),
    probes('cose-sign1-messages', 'ed25519-the-neutral-element-written-as-p-plus-one', 'verify (reject)'));
topic('cose-crit', 'Require understood and present critical labels in protected headers',
    probes('cose-crit', 'crit-content-type-present', 'honours'),
    probes('cose-crit', 'crit-unknown-label crit-label-absent crit-in-unprotected-bucket crit-empty-array', 'refuses'));
topic('cose-mac0', 'Verify Mac0 messages from each other producer',
    exchange('cose-mac0', 'mac0-hmac256-256', 'cross-verify'));
topic('cose-encrypt', 'Open Encrypt0 and reject simultaneous IV and Partial IV',
    exchange('cose-encrypt', 'encrypt0-a128gcm', 'cross-open'),
    probes('cose-encrypt', 'encrypt0-partial-iv-beside-the-iv', 'cross-open {pair} (must refuse)'));
topic('cose-ecdh', 'Match the published message and refuse invalid recipient inputs',
    probes('cose-ecdh', 'ecdh-direct-p256-cose-wg', 'the message the working group published'),
    probes('cose-ecdh', 'ecdh-refuses-invalid-curve-point ecdh-refuses-x25519-zero-point', 'refuses'));
topic('cose-x509', 'Check trust anchor and certificate validity',
    probes('cose-x509', 'chain-to-trusted-root', 'validate (accept)'),
    probes('cose-x509', 'unknown-root expired-certificate not-yet-valid-certificate', 'validate (reject)'));
topic('cose-x509-messages', 'Require a hash algorithm for certificate thumbprints',
    probes('cose-x509-messages', 'thumbprint-labelled-with-sha-256', 'validate (accept)'),
    probes('cose-x509-messages', 'thumbprint-labelled-with-a-signature-algorithm', 'validate (reject)'));
topic('cose-x509-signers', 'Check each signer against the trust anchor independently',
    probes('cose-x509-signers', 'one-of-two-signers-under-a-trusted-anchor', 'validate signature 0 (accept)'),
    probes('cose-x509-signers', 'one-of-two-signers-under-a-trusted-anchor', 'validate signature 1 (reject)'));
topic('cose-limits', 'Enforce the configured byte string limit on wire input',
    probes('cose-limits', 'bytes-exact', 'wire maxStringBytes=4 (accept)'),
    probes('cose-limits', 'bytes-over', 'wire maxStringBytes=3 (reject)'));

export { requirements };
