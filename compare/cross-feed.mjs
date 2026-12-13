export function* measurementCases(vectors) {
    for (const suite of ['values', 'coverage-factors'])
        for (const item of vectors[suite] ?? [])
            yield [suite + ':' + item.id, item];
}

export function crossVectorsFrom(vectors, sourceResults) {

    const jsonCases = [];
    const textCases = [];
    const coseCases = [];
    const mac0Cases = [];
    const encCases  = [];
    const x509Cases = [];

    for (const testCase of vectors['documents'] ?? []) {
        const recorded = sourceResults.results[`documents:${testCase.id}`];
        if (recorded?.toJson?.status === 'ok')
            jsonCases.push({ id: `xdoc-${testCase.id}`, json: recorded.toJson.json });
    }

    // The escape cases matter here more than anywhere: JSON permits several
    // spellings of one string, so the two implementations are *allowed* to
    // write different text - and are not allowed to fail on each other's.
    for (const testCase of vectors['json-escapes'] ?? []) {
        const recorded = sourceResults.results[`json-escapes:${testCase.id}`];
        if (recorded?.toJson?.status === 'ok')
            jsonCases.push({ id: `xesc-${testCase.id}`, json: recorded.toJson.json });
    }

    for (const [key, testCase] of measurementCases(vectors)) {

        const recorded = sourceResults.results[key];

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
    for (const testCase of vectors['cose-sign'] ?? []) {
        const recorded = sourceResults.results[`cose-sign:${testCase.id}`];
        if (recorded?.message?.status === 'ok')
            coseCases.push({ ...testCase, id: `xcose-${testCase.id}`, message: recorded.message.hex });
    }

    // Every authenticated message one implementation produced, for the other
    // one to check. A MAC needs no arrangement to be comparable, so this is
    // the plainest cross-feed in the suite.
    for (const testCase of vectors['cose-mac0'] ?? []) {
        const recorded = sourceResults.results[`cose-mac0:${testCase.id}`];
        if (recorded?.message?.status === 'ok')
            mac0Cases.push({ ...testCase, id: `xmac0-${testCase.id}`, message: recorded.message.hex });
    }

    // Every encrypted or enveloped message one implementation produced, for
    // the other one to open. A detached ciphertext travels alongside, since
    // the message deliberately does not carry it.
    for (const testCase of vectors['cose-encrypt'] ?? []) {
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
    for (const testCase of vectors['cose-ecdh'] ?? []) {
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
    for (const testCase of vectors['cose-x509'] ?? []) {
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
    ].filter(suite => suite.cases.length > 0);
}
