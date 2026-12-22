// Audited links from numbered sections to operations, not just file names.
// A literal ID must exist. '*' selects a whole suite. Only a trailing '*'
// on a check matches a family of labels (e.g. generated cross-feed names).
const rule = (suite, checks, ids = '*') => ({ suite, checks, ids: ids === '*' ? ids : ids.split(/\s+/) });
const binary = ['decode', 'reencode'];
const text = ['format', 'parse', 'parse "*', 'cross-text*'];
const invalid = ids => rule('values-invalid', ['decode', 'parse'], ids);
const readings = (checks, ids) => rule('values', checks, ids);
const examples = 'spec5-01-int-ampere spec5-02-int-volt spec5-03-decimal-milliamp spec5-04-decimal-kilowatthour ' +
    'spec5-05-uncertainty-decimal spec5-06-uncertainty-integer spec5-07-symbolic-unit spec5-08-compound-unit ' +
    'spec5-09-coverage-factor spec5-10-rational-exponent';
const uncertainty = 'spec5-05-uncertainty-decimal spec5-06-uncertainty-integer spec5-09-coverage-factor uncertainty-full-map uncertainty-student-t';
const numbers = 'spec5-03-decimal-milliamp spec5-04-decimal-kilowatthour negative-integer negative-decimal tonne-decimal ' +
    'hour-fraction bignum-mantissa bignum-integer-value sci-notation-value dimensionless-zero';
const prefix = 'spec5-03-decimal-milliamp spec5-04-decimal-kilowatthour spec5-10-rational-exponent ' +
    'centiday-scale squaremeter-scale leading-exponent-scale microampere megabit-per-second millikelvin kilojoule deci-byte';
const jsonInput = ['toCbor'];
const doc = (checks, ids) => rule('documents', checks, ids);

export const sections = {
    tag: {
        '1': 'Introduction', '2': 'Notation',
        '3': [
            readings(['decode']),
            invalid('arity-one arity-five tag-content-integer tag-content-map untagged-array double-tagged'),
        ],
        '3.1': [
            readings(binary, numbers),
            invalid('value-float value-bigfloat value-non-preferred-bignum decfrac-exponent-zero decfrac-positive-exponent decfrac-arity decfrac-float-mantissa'),
        ],
        '3.2': [
            readings(binary, 'spec5-07-symbolic-unit spec5-08-compound-unit spec5-10-rational-exponent squaremeter-scale megabit-per-second'),
            invalid('unit-id-zero unit-id-above-65535 unit-id-unregistered unit-symbol-unknown unit-float unit-empty-product unit-factor-arity ' +
                    'rational-denominator-zero rational-denominator-negative rational-numerator-zero integer-exponent-zero non-reduced-rational rational-denominator-one single-unit-as-product'),
        ],
        '3.3': [readings(binary, prefix), invalid('prefix-four prefix-minus-four prefix-thirtyone prefix-float redundant-prefix-zero')],
        '3.4': [
            readings(binary, uncertainty), rule('coverage-factors', binary),
            invalid('uncertainty-negative uncertainty-text uncertainty-map-missing-magnitude uncertainty-map-negative-magnitude ' +
                    'uncertainty-map-duplicate-key distribution-zero distribution-unknown probability-zero probability-above-one dof-negative dof-zero ' +
                    'coverage-factor-zero uncertainty-map-unknown-key uncertainty-map-only-magnitude decfrac-exponent-zero-uncertainty'),
        ],
        '4': [readings(binary), invalid('unit-id-zero unit-id-unregistered unit-id-above-65535')],
        '5': [readings(binary, examples)],
        '6': [
            readings(['reencode']), rule('default-encoding', ['default options still produce the canonical bytes']),
            invalid('nondeterministic-integer-head indefinite-length-array value-non-preferred-bignum'),
        ],
        '6a': 'Scope and metadata outside the tag',
        '7': [invalid('unit-id-unregistered unit-symbol-unknown'), readings(binary, 'bignum-integer-value bignum-mantissa')],
        '8': 'Registry administration', '9': 'References',
    },
    text: {
        '1': 'Rationale', '2': 'Overview',
        '2.1': [
            readings(text),
            invalid('text-bare-number text-prose-prefix text-prose-suffix text-trailing-content text-empty text-parenthesis-without-uncertainty'),
        ],
        '2.2': [readings(text, numbers), invalid('text-decimal-comma text-leading-point text-trailing-point')],
        '2.3': [readings(text, prefix)],
        '2.4': [readings(text), invalid('text-unknown-unit text-lowercase-symbol')],
        '2.5': [
            readings(text, uncertainty), rule('coverage-factors', text),
            invalid('text-negative-uncertainty text-statement-without-uncertainty text-duplicate-statement text-unknown-statement'),
            rule('json-tags', ['converts'], 'json-factor-implicit json-factor-one json-factor-one-scale1 json-factor-one-scale2 json-factor-one-normal json-factor-two json-factor-two-scaled'),
        ],
        '2.6': [readings(['parse "*', 'cross-text-ascii *']), rule('json-to-cbor', jsonInput, 'ascii-reading-string superscript-compound-reading')],
        '2.7': [readings(['format', 'parse'], examples)],
        '3': [doc(['toJson'], 'meter-reading-sorted transaction-record-sorted nested-reading root-reading scalar-array')],
        '3.1': [doc(['toJson']), rule('json-limits', ['JSON output limit']), rule('json-tags', ['converts', 'refuses']), rule('json-escapes', ['wrote the recommended spelling'])],
        '3.2': [rule('json-to-cbor', jsonInput), rule('json-escapes', ['reads', 'refuses']),
                rule('default-readings', ['a caller who asked for nothing gets no readings'])],
        '3.3': [doc(['roundtrip', 'cross-json *']), rule('json-escapes', ['reads its own writing back', 'cross-escape *'])],
        '4': 'References',
    },
};

// These are the RFC topics exercised by our vectors, not whole-RFC claims.
export const cryptoTopics = {
    'cose-limits': [null, 'COSE', 'Parser limits'],
    'cose-sign': [9052, '4', 'Signing objects'],
    'cose-sign1-messages': [9052, '4.2', 'Single signer messages'],
    'cose-crit': [9052, '3.1', 'Critical headers'],
    'cose-mac0': [9052, '6.2', 'Single recipient MAC'],
    'cose-encrypt': [9052, '5', 'Encryption objects'],
    'cose-ecdh': [9053, '6.3', 'Direct key agreement'],
    'cose-x509': [5280, '6', 'Certificate path validation'],
    'cose-x509-messages': [9360, '2', 'Certificate headers and DER framing'],
    'cose-x509-signers': [9052, '4.1', 'Certificate chains of several signers'],
};
