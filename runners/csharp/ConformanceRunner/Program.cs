/*
 * Metrological CBOR conformance runner for the C# reference implementation
 * (Vanaheimr Styx). Reads the shared vector files, executes every check with
 * the implementation's DEFAULT settings, and writes the observed behaviour as
 * JSON. All judging happens in the comparison driver — this program only
 * records what the implementation does.
 *
 * Usage: ConformanceRunner <output.json> <vectorFileOrDir> [more...]
 */

using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.X509;

using org.GraphDefined.Vanaheimr.MetrologicalCBOR;
using org.GraphDefined.Vanaheimr.COSE;

// Keep process-wide private registrations out of default-registry recordings.
if (args is ["--probe-unit", var idText, var hex])
{
    var bytes = Convert.FromHexString(hex);
    String? ReadUnit()
        => MetrologicalValue.TryParse(bytes, out var value, out _) ? value.ToString() : null;

    var before     = ReadUnit();
    var registered = UnitOfMeasure.TryRegister("pulse", "pulse", UInt16.Parse(idText), out _);
    Console.WriteLine(JsonSerializer.Serialize(new { before, registered, after = ReadUnit() }));
    return 0;
}

if (args is ["--private-units"])
{
    foreach (var (id, symbol) in new (UInt16, String)[] { (32768, "pulse"), (65535, "tick") })
    {
        if (UnitOfMeasure.TryParse(id, out _) ||
            !UnitOfMeasure.TryRegister(symbol, symbol, id, out _) ||
            UnitOfMeasure.TryRegister(symbol, symbol, id, out _))
            return 1;
        var wire = $"D9ACDC820519{id:X4}";
        if (!MetrologicalValue.TryParse(CBORValue.Parse(Convert.FromHexString(wire)), out var reading, out _) ||
            EncodeCanonical(reading) != wire || reading.ToString() != $"5 {symbol}")
            return 1;
        Console.WriteLine(wire);
    }
    return 0;
}

const int protocolVersion = 1;
if (args.FirstOrDefault() == "--protocol")
{
    if (args.ElementAtOrDefault(1) != protocolVersion.ToString())
    {
        Console.Error.WriteLine("Unsupported runner protocol");
        return 2;
    }
    args = args[2..];
}

if (args.Length < 2)
{
    Console.Error.WriteLine("Usage: ConformanceRunner <output.json> <vectorFileOrDir> [more...]");
    return 2;
}

var outputFile   = args[0];
var vectorFiles  = new List<String>();

foreach (var argument in args.Skip(1))
{
    if (Directory.Exists(argument))
        vectorFiles.AddRange(Directory.GetFiles(argument, "*.json").Order());
    else
        vectorFiles.Add(argument);
}

var results = new JsonObject();
var inputHashes = new JsonArray();

// The certificate corpus, minted by Bouncy Castle and read back by both
// implementations. It is loaded from beside the vector file rather than
// compiled in, because the cross-feed suites live in a directory of their own
// and have to find the very same certificates there.
JsonObject? corpus = null;

foreach (var vectorFile in vectorFiles)
{

    var bytes = File.ReadAllBytes(vectorFile);
    var root = JsonNode.Parse(bytes)!.AsObject();

    if (root["suite"] is null || root["cases"] is null)
        continue;

    inputHashes.Add(Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(bytes)));
    var suite = root["suite"]!.GetValue<String>();

    if (suite.StartsWith("cose-x509"))
        corpus = JsonNode.Parse(
                     File.ReadAllText(
                         Path.Combine(Path.GetDirectoryName(Path.GetFullPath(vectorFile))!,
                                      "cose-x509-corpus.json"),
                         Encoding.UTF8
                     )
                 )!.AsObject();

    foreach (var caseNode in root["cases"]!.AsArray())
    {

        var testCase  = caseNode!.AsObject();
        var id        = testCase["id"]!.GetValue<String>();
        var checks    = new JsonObject();

        try
        {
            switch (suite)
            {
                case "coverage-factors":
                case "values":         RunValues       (testCase, checks); break;
                case "values-invalid": RunValuesInvalid(testCase, checks); break;
                case "cbor-robustness": RunCBORRobustness(testCase, checks); break;
                case "default-encoding": RunDefaultEncoding(testCase, checks); break;
                case "default-readings": RunDefaultReadings(testCase, checks); break;
                case "documents":      RunDocuments    (testCase, checks); break;
                case "json-to-cbor":   RunJsonToCbor   (testCase, checks); break;
                case "json-escapes":   RunJSONEscapes  (testCase, checks); break;
                // One-way tag conversions: the same two checks a document
                // needs, judged against the text the specification prescribes.
                case "json-limits":    RunJSONLimits   (testCase, checks); break;
                case "json-tags":      RunDocuments    (testCase, checks); break;
                case "parse-texts":    RunParseTexts   (testCase, checks); break;
                case "cose-sign":      RunCoseSign     (testCase, checks); break;
                case "cose-limits":    RunCOSELimits   (testCase, checks); break;
                case "cose-crit":      RunCOSECrit     (testCase, checks); break;
                case "cose-sign1-messages": RunCOSESign1Message(testCase, checks); break;
                case "cose-primitives": RunCosePrimitive(testCase, checks); break;
                case "cose-verify":    RunCoseVerify   (testCase, checks); break;

                case "cose-encrypt":     RunCoseEncrypt   (testCase, checks); break;

                // ECDH-ES runs through the same machinery; a case that has to
                // be refused carries the message and is only ever opened.
                case "cose-ecdh":
                    if (testCase["expected"]?.GetValue<String>() == "reject") RunCoseDecrypt(testCase, checks);
                    else                                                      RunCoseEncrypt(testCase, checks);
                    break;
                case "cose-decrypt":     RunCoseDecrypt   (testCase, checks); break;
                case "cose-mac0":        RunCoseMac0      (testCase, checks); break;
                case "cose-mac0-verify": RunCoseMac0Verify(testCase, checks); break;

                case "cose-x509":
                    RunCoseX509(testCase, checks,
                                corpus ?? throw new Exception("No certificate corpus was found beside the vector file!"));
                    break;

                case "cose-x509-validate":
                // Messages a third party assembled, because neither side will
                // write them: the same reading path as the cross-feed above.
                case "cose-x509-messages":
                    RunCoseX509Validate(testCase, checks,
                                        corpus ?? throw new Exception("No certificate corpus was found beside the vector file!"));
                    break;

                case "cose-x509-signers":
                    RunCoseX509Signers(testCase, checks,
                                       corpus ?? throw new Exception("No certificate corpus was found beside the vector file!"));
                    break;
            }
        }
        catch (Exception e)
        {
            checks["runner"] = Error($"Unhandled runner exception: {e.Message}");
        }

        results.Add($"{suite}:{id}", checks);

    }

}

var document = new JsonObject {
    ["protocolVersion"] = protocolVersion,
    ["inputSha256"]     = inputHashes,
    ["runner"]         = "csharp",
    ["implementation"] = "Vanaheimr MetrologicalCBOR.NET + COSE.NET",
    ["runtime"]        = Environment.Version.ToString(),
    ["version"]        = typeof(CBORValue).Assembly.GetName().Version?.ToString() ?? "unknown",
    ["results"]        = results
};

File.WriteAllText(
    outputFile,
    document.ToJsonString(new JsonSerializerOptions {
        WriteIndented = true,
        Encoder       = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    }),
    new UTF8Encoding(false)
);

Console.WriteLine($"csharp runner: {results.Count} cases -> {outputFile}");
if (Environment.GetEnvironmentVariable("MCBOR_PEAK_FILE") is String peakFile)
{
    using var current = System.Diagnostics.Process.GetCurrentProcess();
    File.WriteAllText(peakFile, current.PeakWorkingSet64.ToString(System.Globalization.CultureInfo.InvariantCulture));
}
return 0;


// ------------------------------------------------------------------ suites --

static void RunValues(JsonObject TestCase, JsonObject Checks)
{

    var hex = TestCase["hex"]!.GetValue<String>();

    var accepted = TryDecodeValue(hex, out var value, out var decodeError);
    Checks["decode"] = accepted ? Ok() : Rejected("decode", decodeError!);

    if (accepted)
    {
        Checks["reencode"] = Capture(() => OkHex(EncodeCanonical(value)));
        Checks["format"]   = Capture(() => OkText(value.ToString()));
    }

    if (TestCase["text"] is not null)
        Checks["parse"] = ParseTextToHex(TestCase["text"]!.GetValue<String>());

    if (TestCase["parseTexts"] is JsonArray parseTexts)
    {
        var index = 0;
        foreach (var entry in parseTexts)
        {
            Checks[$"parse:{index}"] = ParseTextToHex(entry!["text"]!.GetValue<String>());
            index++;
        }
    }

}


static void RunValuesInvalid(JsonObject TestCase, JsonObject Checks)
{

    if (TestCase["hex"] is not null)
    {
        var hex = TestCase["hex"]!.GetValue<String>();
        Checks["decode"] = TryDecodeValue(hex, out _, out var decodeError)
                               ? Ok()
                               : Rejected("decode", decodeError!);
    }

    if (TestCase["text"] is not null)
        Checks["parse"] = ParseTextToHex(TestCase["text"]!.GetValue<String>());

}


/// <summary>
/// Hand raw CBOR to the generic reader and record what happened.
///
/// Everything else in this file goes through a metrological entry point, which
/// means the layer beneath - the CBOR reader itself - is only ever exercised on
/// bytes that were already going to be a reading. These cases exercise it
/// directly: a text string that is not UTF-8 and a document nested past any
/// sensible bound are refused by the reader, not by anything above it.
///
/// Deliberately parsed with the DEFAULT reader options rather than a strict
/// preset, because what is being compared is what each library does to a caller
/// who asked for nothing in particular.
///
/// The re-encoded bytes are recorded for the accepted cases as well, so that
/// "both accepted it" is not mistaken for "both read the same thing". Canonical
/// writer options are used for that, since the question here is what was read
/// rather than how it is written back.
/// </summary>
static void RunCBORRobustness(JsonObject TestCase, JsonObject Checks)
{

    Checks["decode"] = Capture(() => {

        var bytes = Convert.FromHexString(TestCase["hex"]!.GetValue<String>());

        return CBORValue.TryParse(bytes, out var cbor, out var errorResponse)
                   ? OkHex(Convert.ToHexString(cbor.ToByteArray(CBORWriterOptions.Canonical)))
                   : Rejected("decode", errorResponse!);

    });

}


/// <summary>
/// Encode a value with this library's DEFAULT writer options.
///
/// Deliberately NOT CBORWriterOptions.Canonical, which is what every other
/// comparison in this project passes - the conformance runner above and Styx's
/// own specification-vector tests alike. CBORWriterOptions.Default has
/// Deterministic = false, so map entries are written in insertion order rather
/// than sorted, and until this suite existed that path was covered by no
/// vector at all.
///
/// Specification Section 6 is what makes this normative: the encoding of a
/// given metrological value is a function of the value alone, so producing
/// anything but the canonical bytes is a violation whatever the options say.
/// </summary>
static void RunDefaultEncoding(JsonObject TestCase, JsonObject Checks)
{

    Checks["defaultEncoding"] = Capture(() => {

        if (!MetrologicalValue.TryParse(TestCase["text"]!.GetValue<String>(),
                                        out var value,
                                        out var errorResponse))
            return Error(errorResponse);

        return OkHex(Convert.ToHexString(value.ToCBOR().ToByteArray()));

    });

}


/// <summary>
/// Convert a JSON document with this library's DEFAULT options.
///
/// Deliberately NOT the Readings = Auto that JsonToCborHex passes, and that
/// is the entire point of the suite. Every other JSON comparison in this
/// project asks for the conversion metrological-text.md Section 3.2
/// describes, so a suite that overrides the default can never see a
/// divergence in it - which is not hypothetical: the two implementations
/// disagreed about this exact default for a day and nothing here noticed.
///
/// The writer options ARE canonical, because what is under test is the
/// reading decision and not the writing one.
/// </summary>
static void RunDefaultReadings(JsonObject TestCase, JsonObject Checks)
{

    Checks["defaultReadings"] = Capture(() =>
        OkHex(
            Convert.ToHexString(
                CBORJSON.ToCBOR(TestCase["json"]!.GetValue<String>()).
                         ToByteArray(CBORWriterOptions.Canonical)
            )
        ));

}


static void RunJSONLimits(JsonObject TestCase, JsonObject Checks)
{
    var item = CBORValue.Parse(Convert.FromHexString(TestCase["cborHex"]!.GetValue<String>()));
    var options = new CBORJSONOptions { MaxOutputLength = TestCase["maxOutputLength"]!.GetValue<Int32>() };
    try
    {
        Checks["toJson"] = new JsonObject { ["status"] = "ok", ["json"] = CBORJSON.ToJSONText(item, options) };
    }
    catch (CBORJSONLimitException e)
    {
        var rejection = Rejected("toJson", e.Message);
        rejection["code"] = "ERR_JSON_LIMIT_EXCEEDED";
        Checks["toJson"] = rejection;
    }
}


static void RunDocuments(JsonObject TestCase, JsonObject Checks)
{

    var cborHex = TestCase["cborHex"]!.GetValue<String>();
    var bytes = Convert.FromHexString(cborHex);
    String json;
    try
    {
        json = CBORJSON.ToJSONText(bytes);
    }
    catch (CBORException e)
    {
        Checks["toJson"] = Rejected("toJson", e.Message);
        return;
    }
    Checks["toJson"] = new JsonObject { ["status"] = "ok", ["json"] = json };
    Checks["roundtrip"] = JsonToCborHex(json);

}


/// <summary>
/// String escapes, in whichever direction the case names.
///
/// The reading direction is the one that matters: the TypeScript side carries
/// its own JSON reader, and therefore its own unescaper, which no vector in
/// this project had ever reached - not one of the JSON-carrying cases contained
/// a backslash. The writing direction records what each side produces without
/// insisting they agree, because JSON permits several spellings of one string;
/// what has to hold is that each reads its own output back.
/// </summary>
static void RunJSONEscapes(JsonObject TestCase, JsonObject Checks)
{

    if (TestCase["json"] is not null)
        Checks["toCbor"] = JsonToCborHex(TestCase["json"]!.GetValue<String>());

    if (TestCase["cborHex"] is not null)
        RunDocuments(TestCase, Checks);

}


static void RunJsonToCbor(JsonObject TestCase, JsonObject Checks)
{
    Checks["toCbor"] = JsonToCborHex(TestCase["json"]!.GetValue<String>());
}


static void RunParseTexts(JsonObject TestCase, JsonObject Checks)
{
    Checks["parse"] = ParseTextToHex(TestCase["text"]!.GetValue<String>());
}


// -------------------------------------------------------------------- COSE --

/// <summary>
/// The key a case signs or verifies with. Both halves are derived from the
/// private scalar, so a signer and a verifier can never disagree about which
/// public key belongs to which private one.
///
/// The private half may be absent, with the implementation's own sentence for
/// why in its place: a key this implementation will verify with and not sign
/// with is a measurement rather than a broken case, and the public half has to
/// stay usable for the cross-verification. <see cref="SigningKey"/> is where
/// the sentence surfaces, which is the one place that asks for the private half.
/// </summary>
static (AsymmetricKeyParameter? PrivateKey,
        AsymmetricKeyParameter  PublicKey,
        COSEAlgorithm           Algorithm,
        Byte[]?                 KeyIdentifier,
        COSEKey                 Key,
        String?                 Refusal) CoseKeyOf(JsonObject TestCase, Boolean Secondary)
{

    var suffix         = Secondary ? "2" : "";
    var algorithmName  = TestCase[$"algorithm{suffix}"]!.GetValue<String>();
    var rsaParameters  = TestCase[$"keyRsa{suffix}"]?.AsObject();
    var d              = TestCase[$"keyD{suffix}"]?.GetValue<String>();

    if (!COSEAlgorithm.TryParse(algorithmName, out var algorithm))
        throw new Exception($"Unknown COSE algorithm '{algorithmName}'!");

    var keyIdentifier  = TestCase[$"keyIdentifier{suffix}"] is null
                             ? null
                             : Convert.FromHexString(TestCase[$"keyIdentifier{suffix}"]!.GetValue<String>());

    AsymmetricKeyParameter privateKey;

    if (algorithm.Family == COSEAlgorithmFamily.MLDSA)
    {
        // An algorithm key pair has no curve to name, and its private key is
        // the 32-byte seed rather than the expanded secret key [RFC 9964].
        privateKey = MLDsaPrivateKeyParameters.FromSeed(
                         algorithm.MLDsaParameterSet!,
                         Convert.FromHexString(d ?? throw new Exception($"The COSE algorithm '{algorithmName}' needs a private key!"))
                     );
    }

    // The composite of RFC 10073: an algorithm key pair as well, whose private
    // key is the 32-byte ML-DSA seed followed by the 32-byte Ed25519 key.
    else if (algorithm.Family == COSEAlgorithmFamily.CompositeMLDSA)
    {
        privateKey = CompositeMLDsaPrivateKeyParameters.FromEncoding(
                         algorithm.CompositeParameters!,
                         Convert.FromHexString(d ?? throw new Exception($"The COSE algorithm '{algorithmName}' needs a private key!"))
                     );
    }

    // An RSA key is eight numbers rather than one, and the case prints all
    // eight, because a COSE key carries all eight [RFC 8230, Section 4].
    else if (algorithm.Family is COSEAlgorithmFamily.RSAPSS or
                                 COSEAlgorithmFamily.RSAPKCS1)
    {

        var rsa = rsaParameters
                      ?? throw new Exception($"The COSE algorithm '{algorithmName}' needs an RSA key!");

        // A key with more than two primes [RFC 8230, Section 4] has no Bouncy
        // Castle class to be built as: the private key class there is the
        // two-prime CRT one, and handing it three primes' worth of parameters
        // describes a key whose p and q do not multiply to its modulus. So
        // the key is assembled as a COSE key and asked through Styx's own
        // reader, which is the component that has an opinion about the form -
        // and whatever it answers is what this suite records.
        if (rsa["other"] is JsonArray others)
        {

            var multiPrime = new COSEKey(COSEKeyType.RSA,
                                         D:                     RSAOctets(rsa, "d"),
                                         KeyIdentifier:         keyIdentifier,
                                         Algorithm:             algorithm,
                                         AdditionalParameters:  [ new (COSEKey.OtherPrimesLabel,
                                                                       CBORValue.FromArray(others.Select(OtherPrimeOf))) ],
                                         N:                     RSAOctets(rsa, "n"),
                                         E:                     RSAOctets(rsa, "e"),
                                         P:                     RSAOctets(rsa, "p"),
                                         Q:                     RSAOctets(rsa, "q"),
                                         DP:                    RSAOctets(rsa, "dP"),
                                         DQ:                    RSAOctets(rsa, "dQ"),
                                         QInv:                  RSAOctets(rsa, "qInv"));

            return (multiPrime.TryToPrivateKey(out var signing, out var refusal) ? signing : null,
                    multiPrime.ToPublicCOSEKey().ToPublicKey(),
                    algorithm,
                    keyIdentifier,
                    multiPrime,
                    refusal);

        }

        privateKey = new RsaPrivateCrtKeyParameters(RSAInteger(rsa, "n"),
                                                    RSAInteger(rsa, "e"),
                                                    RSAInteger(rsa, "d"),
                                                    RSAInteger(rsa, "p"),
                                                    RSAInteger(rsa, "q"),
                                                    RSAInteger(rsa, "dP"),
                                                    RSAInteger(rsa, "dQ"),
                                                    RSAInteger(rsa, "qInv"));

    }

    else
    {

        var curveName = TestCase[$"curve{suffix}"]?.GetValue<String>()
                            ?? throw new Exception($"The COSE algorithm '{algorithmName}' needs a curve!");

        var scalar    = d
                            ?? throw new Exception($"The COSE algorithm '{algorithmName}' needs a private key!");

        if (!COSECurve.TryParse(curveName, out var curve))
            throw new Exception($"Unknown COSE curve '{curveName}'!");

        privateKey = algorithm.Family switch {

            // EdDSA keys are fixed-width octet strings rather than scalars.
            COSEAlgorithmFamily.EdDSA when curve == COSECurve.Ed448
                => new Ed448PrivateKeyParameters  (Convert.FromHexString(scalar), 0),

            COSEAlgorithmFamily.EdDSA
                => new Ed25519PrivateKeyParameters(Convert.FromHexString(scalar), 0),

            _   => new ECPrivateKeyParameters(
                       new BigInteger(scalar, 16),
                       curve.DomainParameters
                           ?? throw new Exception($"The COSE curve '{curveName}' has no domain parameters!")
                   )

        };

    }

    var key = COSEKey.From(privateKey, keyIdentifier, algorithm);

    return (privateKey,
            key.ToPublicCOSEKey().ToPublicKey(),
            algorithm,
            keyIdentifier,
            key,
            null);

}


/// <summary>
/// The private half of a case's key, or the implementation's own sentence for
/// not having one.
/// </summary>
static AsymmetricKeyParameter SigningKey(AsymmetricKeyParameter? PrivateKey, String? Refusal)

    => PrivateKey ?? throw new Exception(Refusal ?? "This case has no private key to sign with!");


/// <summary>
/// One parameter of an RSA key as the octets it travels as.
/// </summary>
static Byte[] RSAOctets(JsonObject Parameters, String Name)

    => Convert.FromHexString(Parameters[Name]?.GetValue<String>()
                                 ?? throw new Exception($"The RSA key of this case carries no {Name}!"));


/// <summary>
/// One prime after the second, as the map of RFC 8230 Section 4 that carries
/// it: r_i, d_i and t_i at labels -10, -11 and -12.
/// </summary>
static CBORValue OtherPrimeOf(JsonNode? Prime)
{

    var prime = Prime?.AsObject()
                    ?? throw new Exception("A further prime of this RSA key is not an object!");

    return CBORValue.FromMap([
               new (CBORValue.FromInt64(-10), CBORValue.FromBytes(RSAOctets(prime, "r_i"))),
               new (CBORValue.FromInt64(-11), CBORValue.FromBytes(RSAOctets(prime, "d_i"))),
               new (CBORValue.FromInt64(-12), CBORValue.FromBytes(RSAOctets(prime, "t_i")))
           ]);

}


/// <summary>
/// One parameter of an RSA key as a case prints it: unsigned big-endian hex in
/// the fewest octets [RFC 8230, Section 4]. Bouncy Castle wants integers, the
/// vector carries octets, and the first nibble is never zero, so the reading
/// is unambiguous in both directions.
/// </summary>
static BigInteger RSAInteger(JsonObject Parameters, String Name)

    => new (Parameters[Name]?.GetValue<String>()
                ?? throw new Exception($"The RSA key of this case carries no {Name}!"),
            16);


/// <summary>
/// Sign one case, recording what a second implementation has to agree with:
/// the structure that was signed, the signature bytes, the whole message and
/// the key thumbprints.
///
/// Signing is deterministic (RFC 6979) rather than randomized, which is the
/// one departure of this suite from "the implementation's default settings" —
/// and it is the only mode in which the signature bytes of two implementations
/// can be compared at all. Randomized signing is exercised by the
/// cross-verification instead, which accepts either.
/// </summary>
/// <summary>
/// Sign a message whose protected bucket carries a "crit" demand, then verify it.
///
/// Both halves matter and for different reasons. Signing has to succeed for the
/// message to exist at all - except in the one case where the demand itself is
/// malformed, where refusing to build it is a perfectly good answer and the
/// suite says so. Verifying is where the demand is either honoured or ignored,
/// and a verifier that ignores "crit" passes every other suite in this project.
///
/// The message is verified with the same key that signed it, so a false verdict
/// can only come from the crit processing: the signature is over bytes this
/// implementation produced one line earlier.
/// </summary>
/// <summary>
/// Verify a COSE_Sign1 message written down byte for byte, under the raw
/// public key beside it: signatures that are chosen rather than made, which no
/// signer would produce. A key or a message that cannot even be read is
/// recorded as an error, which the comparison counts as a refusal.
/// </summary>
static void RunCOSESign1Message(JsonObject TestCase, JsonObject Checks)
{

    Checks["verify"] = Capture(() => {

        var curveName = TestCase["curve"]!.GetValue<String>();

        if (!COSECurve.TryParse(curveName, out var curve))
            throw new Exception($"Unknown COSE curve '{curveName}'!");

        if (!COSESign1.TryParse(Convert.FromHexString(TestCase["message"]!.GetValue<String>()), out var parsed, out var parseError))
            return Error($"The COSE_Sign1 message could not be read: {parseError}");

        // A key Bouncy Castle will not even build - a point it cannot decode,
        // or one of small order - is a refusal to verify under it, recorded as
        // the verdict it is, so that it compares with a library that builds
        // the key and refuses the signature instead.
        var publicKeyBytes = Convert.FromHexString(TestCase["publicKey"]!.GetValue<String>());
        AsymmetricKeyParameter publicKey;

        try
        {
            publicKey = new COSEKey(COSEKeyType.OKP,
                                    curve,
                                    publicKeyBytes).ToPublicKey();
        }
        catch (Exception e) when (e is ArgumentException or COSEException)
        {
            return Verified(false, $"The public key is refused: {e.Message}");
        }

        return Verified(parsed.Verify(publicKey, out var errorResponse), errorResponse);

    });

}


static void RunCOSECrit(JsonObject TestCase, JsonObject Checks)
{

    var payload  = Convert.FromHexString(TestCase["payload"]!.GetValue<String>());
    var primary  = CoseKeyOf(TestCase, false);

    COSESign1? message = null;

    Checks["message"] = Capture(() => {

        var protectedHeader = COSEHeaders.Create(primary.Algorithm, primary.KeyIdentifier);

        if (TestCase["protectedExtra"] is not null)
        {
            foreach (var entry in TestCase["protectedExtra"]!.AsArray())
            {
                var pair = entry!.AsArray();
                protectedHeader = protectedHeader.Set(CBORValue.FromInt64(pair[0]!.GetValue<Int64>()),
                                                      CBORValue.FromInt64(pair[1]!.GetValue<Int64>()));
            }
        }

        var critical = CBORValue.FromArray(
                           (TestCase["crit"]?.AsArray() ?? [])
                               .Select(each => CBORValue.FromInt64(each!.GetValue<Int64>()))
                       );

        // Moving the demand to the unprotected bucket is the point of one case:
        // there it is outside the signature, so anyone in the middle can strip
        // it, which is why RFC 9052 Section 3.1 requires it to be protected.
        COSEHeaders? unprotectedHeader = null;

        if (TestCase["critUnprotected"]?.GetValue<Boolean>() == true)
            unprotectedHeader = COSEHeaders.Create().Set(COSEHeaderLabel.Critical, critical);
        else
            protectedHeader = protectedHeader.Set(COSEHeaderLabel.Critical, critical);

        message = COSESign1.Sign(payload, SigningKey(primary.PrivateKey, primary.Refusal), protectedHeader, unprotectedHeader,
                                 null, false, true, null, null, true);

        return OkHex(Convert.ToHexString(message.ToByteArray()));

    }, "sign");

    if (message is not null)
        Checks["verify"] = Capture(() => Verified(message.Verify(primary.Key, out var error), error));

}


static void RunCoseSign(JsonObject TestCase, JsonObject Checks)
{

    var shape        = TestCase["shape"]!.GetValue<String>();
    var payload      = Convert.FromHexString(TestCase["payload"]!.GetValue<String>());
    var externalAAD  = TestCase["externalAad"] is null
                           ? null
                           : Convert.FromHexString(TestCase["externalAad"]!.GetValue<String>());
    var detached     = TestCase["detached"]?.GetValue<Boolean>() ?? false;
    var tagged       = TestCase["tagged"]?.GetValue<Boolean>()   ?? true;

    var primary      = CoseKeyOf(TestCase, false);

    Checks["thumbprint"] = Capture(() => OkHex(Convert.ToHexString(primary.Key.Thumbprint())));

    switch (shape)
    {

        case "sign1":
        case "sign1-app-algorithm":
        {

            var message = shape == "sign1"
                              ? COSESign1.Sign(payload, SigningKey(primary.PrivateKey, primary.Refusal), primary.Algorithm,
                                               primary.KeyIdentifier, externalAAD, detached, tagged, null, true)
                              : COSESign1.SignWithApplicationAlgorithm(payload, SigningKey(primary.PrivateKey, primary.Refusal), primary.Algorithm,
                                               primary.KeyIdentifier, externalAAD, detached, tagged, null, true);

            Checks["toBeSigned"] = Capture(() => OkHex(Convert.ToHexString(
                                       COSESign1.ToBeSigned(message.ProtectedHeaderBytes, message.Payload ?? payload, externalAAD))));
            Checks["signature"]  = Capture(() => OkHex(Convert.ToHexString(message.Signature)));
            Checks["message"]    = Capture(() => OkHex(Convert.ToHexString(message.ToByteArray())));

            break;

        }

        case "sign":
        {

            var second   = CoseKeyOf(TestCase, true);

            var message  = COSESign.Sign(payload, SigningKey(primary.PrivateKey, primary.Refusal), primary.Algorithm,
                                         primary.KeyIdentifier, externalAAD, detached, tagged, null, true).
                                    AddSignature(SigningKey(second.PrivateKey, second.Refusal), second.Algorithm,
                                                 second.KeyIdentifier, externalAAD,
                                                 detached ? payload : null, null, true);

            var signatures = message.Signatures.ToArray();

            Checks["toBeSigned"]  = Capture(() => OkHex(Convert.ToHexString(
                                        message.ToBeSigned(signatures[0], externalAAD, detached ? payload : null))));
            Checks["toBeSigned2"] = Capture(() => OkHex(Convert.ToHexString(
                                        message.ToBeSigned(signatures[1], externalAAD, detached ? payload : null))));
            Checks["signature"]   = Capture(() => OkHex(Convert.ToHexString(signatures[0].Signature)));
            Checks["signature2"]  = Capture(() => OkHex(Convert.ToHexString(signatures[1].Signature)));
            Checks["message"]     = Capture(() => OkHex(Convert.ToHexString(message.ToByteArray())));
            Checks["thumbprint2"] = Capture(() => OkHex(Convert.ToHexString(second.Key.Thumbprint())));

            break;

        }

        case "countersign":
        {

            var second   = CoseKeyOf(TestCase, true);

            var signed   = COSESign1.Sign(payload, SigningKey(primary.PrivateKey, primary.Refusal), primary.Algorithm,
                                          primary.KeyIdentifier, externalAAD, detached, tagged, null, true);

            var message  = signed.AddCountersignature(SigningKey(second.PrivateKey, second.Refusal), second.Algorithm,
                                                      second.KeyIdentifier, externalAAD,
                                                      detached ? payload : null, null, true);

            var countersignature = message.Countersignatures.First();

            Checks["toBeSigned"]  = Capture(() => OkHex(Convert.ToHexString(
                                        COSESign1.ToBeSigned(signed.ProtectedHeaderBytes, signed.Payload ?? payload, externalAAD))));
            Checks["toBeSigned2"] = Capture(() => OkHex(Convert.ToHexString(
                                        message.ToBeCountersigned(countersignature, externalAAD, detached ? payload : null))));
            Checks["signature"]   = Capture(() => OkHex(Convert.ToHexString(message.Signature)));
            Checks["signature2"]  = Capture(() => OkHex(Convert.ToHexString(countersignature.Signature)));
            Checks["message"]     = Capture(() => OkHex(Convert.ToHexString(message.ToByteArray())));
            Checks["thumbprint2"] = Capture(() => OkHex(Convert.ToHexString(second.Key.Thumbprint())));

            break;

        }

        default:
            Checks["message"] = Error($"Unknown COSE shape '{shape}'!");
            break;

    }

}


/// <summary>
/// Verify a message the OTHER implementation produced.
///
/// Everything a case carries has to verify, not merely something: a COSE_Sign
/// verifies only when every one of its signatures does, and a countersigned
/// message only when the body and the vouching both do.
/// </summary>
static void RunCoseVerify(JsonObject TestCase, JsonObject Checks)
{

    Checks["verify"] = Capture(() => {

        var shape            = TestCase["shape"]!.GetValue<String>();
        var payload          = Convert.FromHexString(TestCase["payload"]!.GetValue<String>());
        var externalAAD      = TestCase["externalAad"] is null
                                   ? null
                                   : Convert.FromHexString(TestCase["externalAad"]!.GetValue<String>());
        var detachedPayload  = (TestCase["detached"]?.GetValue<Boolean>() ?? false) ? payload : null;
        var messageBytes     = Convert.FromHexString(TestCase["message"]!.GetValue<String>());

        var primary          = CoseKeyOf(TestCase, false);

        switch (shape)
        {

            case "sign1":
            case "sign1-app-algorithm":
            {
                var parsed = COSESign1.Parse(messageBytes);
                return Verified(parsed.Verify(primary.PublicKey, out var errorResponse,
                                              externalAAD, detachedPayload, primary.Algorithm),
                                errorResponse);
            }

            case "sign":
            {

                var second      = CoseKeyOf(TestCase, true);
                var parsed      = COSESign.Parse(messageBytes);
                var signatures  = parsed.Signatures.ToArray();

                if (signatures.Length != 2)
                    return Verified(false, $"Expected 2 signatures, found {signatures.Length}!");

                if (TestCase["pairBudgets"] is JsonArray probes)
                {
                    foreach (var probe in probes.OfType<JsonObject>())
                    {
                        Checks["pairs:" + probe["id"]!.GetValue<String>()] = Capture(() => {
                            var candidates = new[] { primary.Key.ToPublicCOSEKey(), second.Key.ToPublicCOSEKey() };
                            var keys = probe["keyOrder"] is JsonArray order
                                           ? order.Select(i => candidates[i!.GetValue<Int32>()]).ToArray()
                                           : Enumerable.Range(0, probe["keys"]!.GetValue<Int32>())
                                                       .Select(i => candidates[i == 1 ? 1 : 0]).ToArray();

                            var maximum = probe["maximum"]?.GetValue<Int64>() ?? COSESign.DefaultMaxVerificationPairs;
                            switch (probe["method"]!.GetValue<String>())
                            {
                                case "all":
                                    return Verified(parsed.VerifyAll(keys, out var allError, externalAAD,
                                                    DetachedPayload: detachedPayload, MaxVerificationPairs: maximum), allError);
                                case "threshold":
                                    return Verified(parsed.VerifyThreshold(keys, 1, out var thresholdError, externalAAD,
                                                    DetachedPayload: detachedPayload, MaxVerificationPairs: maximum), thresholdError);
                                case "details":
                                    try
                                    {
                                        var rows = parsed.VerifySignatures(keys, externalAAD,
                                                       DetachedPayload: detachedPayload, MaxVerificationPairs: maximum);
                                        var matrix = new JsonArray();
                                        foreach (var row in rows)
                                        {
                                            var cells = new JsonArray();
                                            foreach (var cell in row.Results)
                                                cells.Add(new JsonObject {
                                                    ["keyIndex"] = cell.KeyIndex,
                                                    ["verified"] = cell.Verified,
                                                    ["reason"]   = cell.ErrorResponse
                                                });
                                            matrix.Add(new JsonObject { ["signatureIndex"] = row.SignatureIndex, ["results"] = cells });
                                        }
                                        return new JsonObject { ["status"] = "ok", ["matrix"] = matrix };
                                    }
                                    catch (COSEException e)
                                    {
                                        return Verified(false, e.Message);
                                    }
                                default: throw new ArgumentException("Unknown verification method");
                            }
                        });
                    }
                }

                var first  = parsed.Verify(signatures[0], primary.PublicKey, out var firstError,
                                           externalAAD, detachedPayload, primary.Algorithm);
                var other  = parsed.Verify(signatures[1], second.PublicKey,  out var otherError,
                                           externalAAD, detachedPayload, second.Algorithm);

                return Verified(first && other,
                                String.Join("; ", new[] { firstError, otherError }.Where(each => each is not null)));

            }

            case "countersign":
            {

                var second            = CoseKeyOf(TestCase, true);
                var parsed            = COSESign1.Parse(messageBytes);
                var countersignatures = parsed.Countersignatures.ToArray();

                if (countersignatures.Length != 1)
                    return Verified(false, $"Expected 1 countersignature, found {countersignatures.Length}!");

                var body     = parsed.Verify(primary.PublicKey, out var bodyError,
                                             externalAAD, detachedPayload, primary.Algorithm);
                var vouched  = parsed.VerifyCountersignature(countersignatures[0], second.PublicKey, out var vouchedError,
                                                             externalAAD, detachedPayload, second.Algorithm);

                return Verified(body && vouched,
                                String.Join("; ", new[] { bodyError, vouchedError }.Where(each => each is not null)));

            }

            default:
                return Error($"Unknown COSE shape '{shape}'!");

        }

    });

}


// ----------------------------- Encrypted and enveloped [RFC 9052 5, 6] --

static COSEKey SymmetricKeyOf(String KeyHex, String? AlgorithmName = null, String? KeyIdentifier = null)
{

    COSEAlgorithm? algorithm = null;

    if (AlgorithmName is not null)
    {

        if (!COSEAlgorithm.TryParse(AlgorithmName, out var parsed))
            throw new Exception($"Unknown COSE algorithm '{AlgorithmName}'!");

        algorithm = parsed;

    }

    return COSEKey.FromSymmetricKey(
               Convert.FromHexString(KeyHex),
               KeyIdentifier is not null ? Convert.FromHexString(KeyIdentifier) : null,
               algorithm
           );

}


// One recipient as a vector describes it. For "direct" and key wrap the key is
// the symmetric key the recipient holds; for ECDH-ES it is the recipient's
// private key on the named curve, and "ephemeral" the sender's private key made
// for the one message, given rather than drawn so that the bytes stay
// comparable.

static Boolean IsECDH(JsonNode? Entry)

    => Entry?["algorithm"]?.GetValue<String>().StartsWith("ECDH-ES") == true;

/// <summary>
/// A private key on the curve a vector names, from its raw private key.
/// </summary>
static COSEKey ECDHKeyOf(String CurveName, String KeyHex, String? KeyIdentifier = null)
{

    var curve = COSECurve.Parse(CurveName);
    var d     = Convert.FromHexString(KeyHex);
    var kid   = KeyIdentifier is not null ? Convert.FromHexString(KeyIdentifier) : null;

    return curve == COSECurve.X25519 ? COSEKey.From(new X25519PrivateKeyParameters(d, 0), kid)
         : curve == COSECurve.X448   ? COSEKey.From(new X448PrivateKeyParameters  (d, 0), kid)
         :                             COSEKey.From(new ECPrivateKeyParameters("ECDH", new BigInteger(1, d), curve.DomainParameters!), kid);

}

static COSEPartyInfo? PartyOf(JsonNode? Party)
{

    if (Party is null)
        return null;

    var nonce = Party["nonce"];

    return new COSEPartyInfo(
               Party["identity"] is not null ? Convert.FromHexString(Party["identity"]!.GetValue<String>()) : null,
               nonce is null                                    ? (CBORValue?) null
             : nonce.GetValueKind() == JsonValueKind.Number     ? CBORValue.FromInt64(nonce.GetValue<Int64>())
             :                                                    CBORValue.FromBytes(Convert.FromHexString(nonce.GetValue<String>())),
               Party["other"]    is not null ? Convert.FromHexString(Party["other"]!.GetValue<String>())    : null
           );

}

static Byte[]? SaltOf(JsonNode Entry)

    => Entry["salt"] is not null ? Convert.FromHexString(Entry["salt"]!.GetValue<String>()) : null;

/// <summary>
/// The certificate an ECDH-ES recipient is named by, as DER: written into the
/// recipient as x5t, and handed to whoever opens the message (EVQI Transport
/// section 6.8). Null when the entry names none.
/// </summary>
static X509Certificate? CertificateOfEntry(JsonNode? Entry)

    => Entry?["certificate"] is not null
           ? new X509CertificateParser().ReadCertificate(Convert.FromHexString(Entry["certificate"]!.GetValue<String>()))
           : null;

static COSECertificateHash? ThumbprintOf(JsonNode Entry)

    => CertificateOfEntry(Entry) is X509Certificate certificate
           ? COSECertificateHash.From(certificate)
           : null;

/// <summary>
/// The recipient's public key and the sender's ephemeral private key of an
/// ECDH-ES entry.
/// </summary>
static (COSEKey Recipient, COSEKey Ephemeral) ECDHPartiesOf(JsonNode Entry)
{

    var recipient = ECDHKeyOf(Entry["curve"]!.GetValue<String>(),
                              Entry["key"]!.GetValue<String>(),
                              Entry["keyIdentifier"]?.GetValue<String>());

    return (COSEKey.From(recipient.ToPublicKey(), recipient.KeyIdentifier),
            ECDHKeyOf(Entry["curve"]!.GetValue<String>(), Entry["ephemeral"]!.GetValue<String>()));

}

/// <summary>
/// The key a party opening the message holds for a recipient entry.
/// </summary>
static COSEKey OpeningKeyOf(JsonNode Entry)

    => IsECDH(Entry)
           ? ECDHKeyOf(Entry["curve"]!.GetValue<String>(), Entry["key"]!.GetValue<String>(), Entry["keyIdentifier"]?.GetValue<String>())
           : SymmetricKeyOf(Entry["key"]!.GetValue<String>());

/// <summary>
/// The content key and the recipients of an enveloped case. With a direct
/// ECDH-ES recipient the content key is not given but agreed, so it comes out
/// of the recipient rather than going into it.
/// </summary>
static (COSEKey ContentKey, List<COSERecipient> Recipients) ContentKeyAndRecipientsOf(JsonObject TestCase)
{

    var first = TestCase["recipients"]?.AsArray().FirstOrDefault();

    if (IsECDH(first) &&
        COSEAlgorithm.Parse(first!["algorithm"]!.GetValue<String>()).Family == COSEAlgorithmFamily.ECDHDirect)
    {

        var (recipient, ephemeral) = ECDHPartiesOf(first);

        var (structure, agreedKey) = COSERecipient.ECDHDirect(recipient,
                                                              ephemeral,
                                                              COSEAlgorithm.Parse(TestCase["algorithm"]!.GetValue<String>()),
                                                              COSEAlgorithm.Parse(first["algorithm"]!.GetValue<String>()),
                                                              SaltOf(first),
                                                              PartyOf(first["partyU"]),
                                                              PartyOf(first["partyV"]),
                                                              CertificateThumbprint: ThumbprintOf(first));

        return (agreedKey, [structure]);

    }

    var contentKey = SymmetricKeyOf(TestCase["key"]!.GetValue<String>(),
                                    TestCase["algorithm"]!.GetValue<String>(),
                                    TestCase["keyIdentifier"]?.GetValue<String>());

    return (contentKey, RecipientsOf(TestCase, contentKey.K!));

}

/// <summary>
/// What an ECDH-ES recipient adds to the record: the raw secret, the encoded
/// COSE_KDF_Context and - for direct agreement - the derived content key.
///
/// The message bytes alone cannot isolate these. COSE_KDF_Context is derived
/// rather than transmitted, so a field built wrongly on both sides opens
/// perfectly, and where it does break it reports an AEAD failure two layers
/// from the cause (FINDINGS §12). The context is encoded by the library's own
/// encoder from what the RFC says goes into it; that the library's derivation
/// puts the same into it is what the derived key and the published bytes
/// establish.
/// </summary>
static void RecordECDH(JsonObject TestCase, COSEKey ContentKey, List<COSERecipient> Recipients, JsonObject Checks)
{

    var first = TestCase["recipients"]?.AsArray().FirstOrDefault();

    if (!IsECDH(first))
        return;

    var algorithm              = COSEAlgorithm.Parse(first!["algorithm"]!.GetValue<String>());
    var direct                 = algorithm.Family == COSEAlgorithmFamily.ECDHDirect;
    var (recipient, ephemeral) = ECDHPartiesOf(first);

    Checks["secret"]     = Capture(() => OkHex(Convert.ToHexString(COSEKeyAgreement.SharedSecret(ephemeral, recipient))));

    Checks["kdfContext"] = Capture(() => OkHex(Convert.ToHexString(COSEKeyAgreement.KDFContext(
                               direct ? COSEAlgorithm.Parse(TestCase["algorithm"]!.GetValue<String>())
                                      : COSEAlgorithm.ForKeyWrap(algorithm.KeySizeInBytes!.Value),
                               direct ? ContentKey.K!.Length : algorithm.KeySizeInBytes!.Value,
                               Recipients[0].ProtectedHeaderBytes,
                               PartyOf(first["partyU"]),
                               PartyOf(first["partyV"])))));

    if (direct)
        Checks["agreedKey"] = Capture(() => OkHex(Convert.ToHexString(ContentKey.K!)));

    if (CertificateOfEntry(first) is X509Certificate certificate)
    {

        // The thumbprint as it went into the message, not as computed beside it.
        Checks["thumbprint"] = Capture(() =>
            Recipients[0].UnprotectedHeader.TryGet(COSEHeaderLabel.X5T, out var written)
                ? OkHex(Convert.ToHexString(written.ToByteArray()))
                : Error("The recipient carries no x5t!"));

        // That the certificate certifies the key the case agrees with: the
        // pairing is a row of its own rather than a comment that might stop
        // being true.
        Checks["certificateKey"] = Capture(() =>
            certificate.GetPublicKey() is ECPublicKeyParameters certified &&
            recipient.ToPublicKey()    is ECPublicKeyParameters agreed    &&
            certified.Q.Equals(agreed.Q)
                ? Verified(true,  null)
                : Verified(false, "The certificate certifies another key!"));

    }

}

static List<COSERecipient> RecipientsOf(JsonObject TestCase, Byte[] ContentKey)
{

    var recipients = new List<COSERecipient>();

    if (TestCase["recipients"] is null)
        return recipients;

    foreach (var entry in TestCase["recipients"]!.AsArray())
    {

        var recipient  = entry!.AsObject();
        var algorithm  = recipient["algorithm"]!.GetValue<String>();

        if (IsECDH(recipient))
        {

            var (theirs, ephemeral) = ECDHPartiesOf(recipient);

            recipients.Add(COSERecipient.ECDHKeyWrap(ContentKey, theirs, ephemeral, COSEAlgorithm.Parse(algorithm),
                                                     SaltOf(recipient), PartyOf(recipient["partyU"]), PartyOf(recipient["partyV"]),
                                                     CertificateThumbprint: ThumbprintOf(recipient)));

            continue;

        }

        var key = SymmetricKeyOf(recipient["key"]!.GetValue<String>(),
                                 null,
                                 recipient["keyIdentifier"]?.GetValue<String>());

        recipients.Add(algorithm == "direct"
                           ? COSERecipient.Direct(key)
                           : COSERecipient.KeyWrap(ContentKey, key));

    }

    return recipients;

}


/// <summary>
/// Encrypt or authenticate one case, recording what the other implementation
/// has to agree with: the structure that was authenticated, the ciphertext or
/// tag, and the whole message.
///
/// Everything is deterministic once the content key and the nonce are given,
/// and the vector gives both - which is the same departure from "default
/// settings" the signing suite makes, and for the same reason.
/// </summary>
static void RunCoseEncrypt(JsonObject TestCase, JsonObject Checks)
{

    var shape        = TestCase["shape"]!.GetValue<String>();
    var payload      = Convert.FromHexString(TestCase["payload"]!.GetValue<String>());
    var externalAAD  = TestCase["externalAad"] is null
                           ? null
                           : Convert.FromHexString(TestCase["externalAad"]!.GetValue<String>());
    var detached     = TestCase["detached"]?.GetValue<Boolean>() ?? false;
    var tagged       = TestCase["tagged"]?.GetValue<Boolean>()   ?? true;

    switch (shape)
    {

        case "encrypt0":
        {

            var contentKey = SymmetricKeyOf(TestCase["key"]!.GetValue<String>(),
                                            TestCase["algorithm"]!.GetValue<String>(),
                                            TestCase["keyIdentifier"]?.GetValue<String>());
            var iv       = Convert.FromHexString(TestCase["iv"]!.GetValue<String>());

            // A case that names a Partial IV or a crit composes both buckets
            // itself, because the encrypt call writes neither: label 6 is one
            // this library can name and does not read, and crit belongs in the
            // protected bucket beside the algorithm. Every other case takes the
            // ordinary path, so its bytes are the ones it always produced.
            var protectedHeader = COSEHeaders.Create(contentKey.Algorithm);

            if (TestCase["crit"] is not null)
                protectedHeader = protectedHeader.Set(
                                      COSEHeaderLabel.Critical,
                                      CBORValue.FromArray(TestCase["crit"]!.AsArray()
                                          .Select(each => CBORValue.FromInt64(each!.GetValue<Int64>()))));

            var unprotectedHeader = new COSEHeaders((COSEHeaderLabel.IV, CBORValue.FromBytes(iv)));

            if (TestCase["partialIv"] is not null)
                unprotectedHeader = unprotectedHeader.Set(
                                        COSEHeaderLabel.PartialIV,
                                        CBORValue.FromBytes(Convert.FromHexString(TestCase["partialIv"]!.GetValue<String>())));

            var message  = TestCase["partialIv"] is null && TestCase["crit"] is null
                               ? COSEEncrypt0.Encrypt(payload, contentKey, iv, externalAAD, detached, tagged)
                               : COSEEncrypt0.Encrypt(payload, contentKey, protectedHeader, unprotectedHeader,
                                                      iv, externalAAD, detached, tagged);

            Checks["toBeEncrypted"] = Capture(() => OkHex(Convert.ToHexString(message.ToBeEncrypted(externalAAD))));
            Checks["ciphertext"]    = Capture(() => OkHex(Convert.ToHexString(
                                          message.Ciphertext
                                              ?? COSEEncrypt0.Encrypt(payload, contentKey, iv, externalAAD).Ciphertext!)));
            Checks["message"]       = Capture(() => OkHex(Convert.ToHexString(message.ToByteArray())));

            break;

        }

        case "encrypt":
        {

            var iv                       = Convert.FromHexString(TestCase["iv"]!.GetValue<String>());
            var (contentKey, recipients) = ContentKeyAndRecipientsOf(TestCase);

            RecordECDH(TestCase, contentKey, recipients, Checks);

            var message     = COSEEncrypt.Encrypt(payload, contentKey, recipients, iv, externalAAD, detached, tagged);

            Checks["toBeEncrypted"] = Capture(() => OkHex(Convert.ToHexString(message.ToBeEncrypted(externalAAD))));
            Checks["ciphertext"]    = Capture(() => OkHex(Convert.ToHexString(message.Ciphertext!)));
            Checks["message"]       = Capture(() => OkHex(Convert.ToHexString(message.ToByteArray())));
            Checks["recipient0"]    = Capture(() => OkHex(Convert.ToHexString(recipients[0].Ciphertext)));

            break;

        }

        case "mac":
        {

            var (contentKey, recipients) = ContentKeyAndRecipientsOf(TestCase);

            RecordECDH(TestCase, contentKey, recipients, Checks);

            var message     = COSEMac.Create(payload, contentKey, recipients, externalAAD, detached, tagged);

            Checks["toBeEncrypted"] = Capture(() => OkHex(Convert.ToHexString(
                                          COSEMac.ToBeMACed(message.ProtectedHeaderBytes, payload, externalAAD))));
            Checks["ciphertext"]    = Capture(() => OkHex(Convert.ToHexString(message.Tag)));
            Checks["message"]       = Capture(() => OkHex(Convert.ToHexString(message.ToByteArray())));
            Checks["recipient0"]    = Capture(() => OkHex(Convert.ToHexString(recipients[0].Ciphertext)));

            break;

        }

        default:
            Checks["message"] = Error($"Unknown COSE shape '{shape}'!");
            break;

    }

}


/// <summary>
/// Open a message the OTHER implementation produced.
///
/// Where the recipient is named by a certificate, the message is opened
/// twice: once given that certificate, which lets the library pass over
/// recipients naming another (EVQI Transport section 6.8), and once without,
/// which must change nothing for a caller who names none.
/// </summary>
static void RunCoseDecrypt(JsonObject TestCase, JsonObject Checks)
{

    var certificate = CertificateOfEntry(TestCase["recipients"]?.AsArray().FirstOrDefault());

    Checks["open"] = Capture(() => OpenCoseMessage(TestCase, certificate), "open");

    if (certificate is not null)
        Checks["openWithoutCertificate"] = Capture(() => OpenCoseMessage(TestCase, null));

}

static JsonObject OpenCoseMessage(JsonObject TestCase, X509Certificate? RecipientCertificate)
{

    var shape        = TestCase["shape"]!.GetValue<String>();
    var bytes        = Convert.FromHexString(TestCase["message"]!.GetValue<String>());
    var payload      = Convert.FromHexString(TestCase["payload"]!.GetValue<String>());
    var externalAAD  = TestCase["externalAad"] is null
                           ? null
                           : Convert.FromHexString(TestCase["externalAad"]!.GetValue<String>());

    var detachedCiphertext = (TestCase["detached"]?.GetValue<Boolean>() ?? false)
                                 ? Convert.FromHexString(TestCase["detachedCiphertext"]!.GetValue<String>())
                                 : null;

    // Whoever opens the message holds a recipient key, or - for the bare
    // form - the content key itself.
    var recipientKey = TestCase["recipients"] is not null && TestCase["recipients"]!.AsArray().Count > 0
                           ? OpeningKeyOf(TestCase["recipients"]![0]!)
                           : SymmetricKeyOf(TestCase["key"]!.GetValue<String>(), TestCase["algorithm"]!.GetValue<String>());

    if (shape == "mac")
    {

        if (!COSEMac.TryParse(bytes, out var mac, out var macParseError))
            return Error($"The COSE_Mac message could not be read: {macParseError}");

        return Verified(mac.Verify(recipientKey, out var macError, externalAAD,
                                   RecipientCertificate: RecipientCertificate), macError);

    }

    Byte[]? plaintext;
    String? errorResponse;

    if (shape == "encrypt0")
    {

        if (!COSEEncrypt0.TryParse(bytes, out var encrypt0, out var parseError))
            return Error($"The COSE_Encrypt0 message could not be read: {parseError}");

        var key = SymmetricKeyOf(TestCase["key"]!.GetValue<String>(), TestCase["algorithm"]!.GetValue<String>());

        encrypt0.Decrypt(key, out plaintext, out errorResponse, externalAAD, detachedCiphertext);

    }

    else
    {

        if (!COSEEncrypt.TryParse(bytes, out var encrypt, out var parseError))
            return Error($"The COSE_Encrypt message could not be read: {parseError}");

        encrypt.Decrypt(recipientKey, out plaintext, out errorResponse, externalAAD, detachedCiphertext,
                        RecipientCertificate: RecipientCertificate);

    }

    if (plaintext is null)
        return Verified(false, errorResponse);

    // Decrypting is only half of it: the plaintext has to be the payload
    // the vector names, or the two implementations agree about nothing.
    return plaintext.SequenceEqual(payload)
               ? Verified(true, null)
               : Verified(false, $"decrypted to {Convert.ToHexString(plaintext)} rather than to the expected payload");

}


// ------------------------------------------- COSE_Mac0 [RFC 9052 6.2] --

static COSEKey Mac0KeyOf(JsonObject TestCase)
{

    var algorithmName = TestCase["algorithm"]!.GetValue<String>();

    if (!COSEAlgorithm.TryParse(algorithmName, out var algorithm))
        throw new Exception($"Unknown COSE algorithm '{algorithmName}'!");

    return COSEKey.FromSymmetricKey(
               Convert.FromHexString(TestCase["key"]!.GetValue<String>()),
               TestCase["keyIdentifier"] is null
                   ? null
                   : Convert.FromHexString(TestCase["keyIdentifier"]!.GetValue<String>()),
               algorithm
           );

}


/// <summary>
/// Authenticate one case, recording what the other implementation has to
/// agree with: the MAC_structure, the tag, the whole message and the key
/// thumbprint.
///
/// Nothing has to be arranged for the bytes to be comparable. A MAC is
/// deterministic by construction - there is no nonce to draw and nothing to
/// derive - so a tag that differs means the two implementations disagree
/// about the structure, the truncation or the primitive, and nothing else.
/// </summary>
static void RunCoseMac0(JsonObject TestCase, JsonObject Checks)
{

    var key          = Mac0KeyOf(TestCase);
    var payload      = Convert.FromHexString(TestCase["payload"]!.GetValue<String>());
    var externalAAD  = TestCase["externalAad"] is null
                           ? null
                           : Convert.FromHexString(TestCase["externalAad"]!.GetValue<String>());
    var detached     = TestCase["detached"]?.GetValue<Boolean>() ?? false;
    var tagged       = TestCase["tagged"]?.GetValue<Boolean>()   ?? true;

    var message      = COSEMac0.Create(payload, key, externalAAD, detached, tagged);

    Checks["toBeMaced"]  = Capture(() => OkHex(Convert.ToHexString(
                               COSEMac0.ToBeMACed(message.ProtectedHeaderBytes, payload, externalAAD))));
    Checks["tag"]        = Capture(() => OkHex(Convert.ToHexString(message.Tag)));
    Checks["message"]    = Capture(() => OkHex(Convert.ToHexString(message.ToByteArray())));

    // The thumbprint of a symmetric key covers kty and k and nothing else
    // [RFC 9679, Section 4.4] - notably not the algorithm, unlike an
    // algorithm key pair.
    Checks["thumbprint"] = Capture(() => OkHex(Convert.ToHexString(key.Thumbprint())));

}


/// <summary>
/// Verify a COSE_Mac0 message the OTHER implementation produced.
/// </summary>
static void RunCoseMac0Verify(JsonObject TestCase, JsonObject Checks)
{

    Checks["verify"] = Capture(() => {

        var key          = Mac0KeyOf(TestCase);
        var externalAAD  = TestCase["externalAad"] is null
                               ? null
                               : Convert.FromHexString(TestCase["externalAad"]!.GetValue<String>());

        var detached     = (TestCase["detached"]?.GetValue<Boolean>() ?? false)
                               ? Convert.FromHexString(TestCase["payload"]!.GetValue<String>())
                               : null;

        if (!COSEMac0.TryParse(Convert.FromHexString(TestCase["message"]!.GetValue<String>()),
                               out var parsed, out var parseError))
            return Error($"The COSE_Mac0 message could not be read: {parseError}");

        return Verified(parsed.Verify(key, out var errorResponse, externalAAD, detached),
                        errorResponse);

    });

}


// --------------------------------------------------- X.509 [RFC 9360] --

static X509Certificate CertificateOf(JsonObject Corpus, String Name)
{

    var encoded = Corpus["certificates"]?[Name]?.GetValue<String>()
                      ?? throw new Exception($"The certificate corpus holds no certificate '{Name}'!");

    return new X509CertificateParser().ReadCertificate(Convert.FromHexString(encoded));

}


static (AsymmetricKeyParameter PrivateKey, COSEAlgorithm Algorithm) CorpusKeyOf(JsonObject Corpus, String Name)
{

    var entry = Corpus["privateKeys"]?[Name]?.AsObject()
                    ?? throw new Exception($"The certificate corpus holds no private key for '{Name}'!");

    // The same shape the cose-sign vectors use, so that one helper reads both.
    var wrapped = new JsonObject {
                      ["algorithm"] = entry["algorithm"]!.GetValue<String>()
                  };

    if (entry["keyD"] is not null)
        wrapped["keyD"]   = entry["keyD"]!.GetValue<String>();

    if (entry["curve"] is not null)
        wrapped["curve"]  = entry["curve"]!.GetValue<String>();

    // An RSA key is eight numbers with no scalar to derive them from, so the
    // corpus prints an object where it prints a string for everything else.
    // Cloned rather than handed over, because a JSON node has one parent.
    if (entry["keyRsa"] is not null)
        wrapped["keyRsa"] = entry["keyRsa"]!.DeepClone();

    var key = CoseKeyOf(wrapped, false);

    return (SigningKey(key.PrivateKey, key.Refusal), key.Algorithm);

}


static DateTimeOffset ValidateAt(JsonObject Corpus)

    => DateTimeOffset.Parse(Corpus["validateAt"]!.GetValue<String>(),
                            null,
                            System.Globalization.DateTimeStyles.AdjustToUniversal |
                            System.Globalization.DateTimeStyles.AssumeUniversal);


/// <summary>
/// Sign a message carrying a certificate chain, and record what the other
/// implementation has to agree with: the message, the end-entity
/// certificate's thumbprint and subject, and the verdict on the chain.
///
/// The chain goes into the PROTECTED bucket, which is not a formality: an
/// unprotected one can be swapped for another without disturbing the
/// signature, and a verifier that then reported the new subject as the signer
/// would have been told who signed by somebody who did not.
/// </summary>
static void RunCoseX509(JsonObject TestCase, JsonObject Checks, JsonObject Corpus)
{

    var at        = ValidateAt(Corpus);
    var signer    = CorpusKeyOf(Corpus, TestCase["signer"]!.GetValue<String>());
    var payload   = Convert.FromHexString(TestCase["payload"]!.GetValue<String>());

    var chain     = new COSECertificateChain(
                        TestCase["chain"]!.AsArray().
                            Select(each => CertificateOf(Corpus, each!.GetValue<String>()))
                    );

    var anchors   = TestCase["trustAnchors"]!.AsArray().
                        Select(each => CertificateOf(Corpus, each!.GetValue<String>())).
                        ToArray();

    var parameters = new List<(CBORValue, CBORValue)> {
                         (COSEHeaderLabel.Algorithm, signer.Algorithm.ToCBOR())
                     };

    if (TestCase["critical"]?.GetValue<Boolean>() == true)
        parameters.Add((COSEHeaderLabel.Critical, CBORValue.FromArray(COSEHeaderLabel.X5Chain)));

    parameters.Add((COSEHeaderLabel.X5Chain, chain.ToCBOR()));

    // The hash the thumbprint is taken with, where the case names one. RFC 9360
    // leaves the choice to the sender, so a reader that assumes SHA-256 computes
    // a digest of the wrong width and refuses a sound message - which is what
    // the SHA-384 and SHA-512 cases measure.
    var thumbprintAlgorithm = TestCase["thumbprintAlgorithm"] is not null
                                  ? new COSEAlgorithm(TestCase["thumbprintAlgorithm"]!.GetValue<Int32>())
                                  : (COSEAlgorithm?) null;

    if (TestCase["thumbprintOf"] is not null)
        parameters.Add((COSEHeaderLabel.X5T,
                        COSECertificateHash.From(CertificateOf(Corpus, TestCase["thumbprintOf"]!.GetValue<String>()),
                                                 thumbprintAlgorithm).ToCBOR()));

    var message = COSESign1.Sign(payload,
                                 signer.PrivateKey,
                                 new COSEHeaders([.. parameters]),
                                 null, null, false, true, null, null, true);

    Checks["message"]    = Capture(() => OkHex (Convert.ToHexString(message.ToByteArray())));
    Checks["thumbprint"] = Capture(() => OkHex (Convert.ToHexString(COSECertificateHash.From(chain.EndEntity, thumbprintAlgorithm).Value)));
    Checks["subject"]    = Capture(() => OkText(chain.EndEntity.SubjectDN.ToString()));

    Checks["validate"]   = Capture(() => ValidateChain(message.ToByteArray(), anchors, at));

}


/// <summary>
/// Validate a chained message the OTHER implementation produced.
/// </summary>
static void RunCoseX509Validate(JsonObject TestCase, JsonObject Checks, JsonObject Corpus)
{

    Checks["validate"] = Capture(() => {

        // The corpus's anchors by name, and those a row carries itself: an
        // anchor the corpus does not hold, written down as DER in hex.
        var carried = TestCase["anchorCertificates"] is JsonArray certificates
                          ? certificates.Select(each => new X509CertificateParser().
                                                            ReadCertificate(Convert.FromHexString(each!.GetValue<String>())))
                          : [];

        var anchors = TestCase["trustAnchors"]!.AsArray().
                          Select(each => CertificateOf(Corpus, each!.GetValue<String>())).
                          Concat(carried).
                          ToArray();

        return ValidateChain(Convert.FromHexString(TestCase["message"]!.GetValue<String>()),
                             anchors,
                             ValidateAt(Corpus),
                             TestCase["maxCertificates"]?.GetValue<Int32>(),
                             TestCase["expectedAlgorithm"] is JsonNode expected
                                 ? COSEAlgorithm.Parse(expected.GetValue<String>())
                                 : null,
                             TestCase["requireProtectedCertificate"]?.GetValue<Boolean>() ?? false);

    });

    // A second question some rows ask: whether the countersignature the
    // message carries verifies, under the key of the corpus certificate the
    // row names. The body's verdict above does not depend on it.
    if (TestCase["countersignature"] is JsonObject countersignature)
        Checks["countersignature"] = Capture(() =>
            VerifyCountersignatureOf(Convert.FromHexString(TestCase["message"]!.GetValue<String>()),
                                     countersignature["label"]!.GetValue<Int32>(),
                                     CertificateOf(Corpus, countersignature["signer"]!.GetValue<String>()).GetPublicKey()));

}


/// <summary>
/// Verify every signature of a COSE_Sign message against the certificate chain
/// that signature carries.
/// </summary>
static void RunCoseX509Signers(JsonObject TestCase, JsonObject Checks, JsonObject Corpus)
{

    var count = TestCase["verdicts"]!.AsArray().Count;

    for (var i = 0; i < count; i++)
    {

        var index = i;

        Checks[$"validate:{index}"] = Capture(() => {

            var anchors     = TestCase["trustAnchors"]!.AsArray().
                                  Select(each => CertificateOf(Corpus, each!.GetValue<String>())).
                                  ToArray();
            var parsed      = COSESign.Parse(Convert.FromHexString(TestCase["message"]!.GetValue<String>()));
            var signatures  = parsed.Signatures.ToArray();

            if (signatures.Length != count)
                throw new Exception($"The message carries {signatures.Length} signatures, not {count}!");

            return parsed.VerifyWithCertificateChain(signatures[index],
                                                     anchors,
                                                     out var signer,
                                                     out var errorResponse,
                                                     At: ValidateAt(Corpus),
                                                     RequireProtectedCertificate: TestCase["requireProtectedCertificate"]?.GetValue<Boolean>() ?? false)

                       ? new JsonObject { ["status"] = "ok", ["verified"] = true,
                                          ["text"] = signer.SubjectDN.ToString() }

                       : new JsonObject { ["status"] = "ok", ["verified"] = false,
                                          ["reason"] = errorResponse };

        });

    }

}


/// <summary>
/// Verify the one countersignature at the given label of a COSE_Sign1 message.
/// Label 7 is the countersignature of RFC 8152, which Styx reads since
/// fb3314be. A label this runner has no reader for is an exception, and so
/// recorded as an error rather than as a verdict.
/// </summary>
static JsonObject VerifyCountersignatureOf(Byte[] Message, Int32 Label, AsymmetricKeyParameter PublicKey)
{

    if (!COSESign1.TryParse(Message, out var parsed, out var parseError))
        return Error($"The COSE_Sign1 message could not be read: {parseError}");

    if (Label != 7)
        throw new Exception($"This runner reads no countersignature at label {Label}!");

    var countersignatures = parsed.RFC8152Countersignatures;

    if (countersignatures.Count != 1)
        return Error($"The message carries {countersignatures.Count} RFC 8152 countersignatures, not one!");

    return Verified(parsed.VerifyRFC8152Countersignature(countersignatures[0], PublicKey, out var errorResponse),
                    errorResponse);

}


static JsonObject ValidateChain(Byte[] Message, X509Certificate[] TrustAnchors, DateTimeOffset At,
                                Int32? MaxCertificates = null, COSEAlgorithm? ExpectedAlgorithm = null,
                                Boolean RequireProtectedCertificate = false)
{

    if (!COSESign1.TryParse(Message, out var parsed, out var parseError))
        return Error($"The COSE_Sign1 message could not be read: {parseError}");

    return parsed.VerifyWithCertificateChain(TrustAnchors,
                                             out var signer,
                                             out var errorResponse,
                                             null,
                                             null,
                                             ExpectedAlgorithm,
                                             At,
                                             MaxCertificates: MaxCertificates ?? COSECertificateChain.DefaultMaxCertificates,
                                             RequireProtectedCertificate: RequireProtectedCertificate)

               ? new JsonObject { ["status"] = "ok", ["verified"] = true,
                                  ["text"] = signer.SubjectDN.ToString() }

               : new JsonObject { ["status"] = "ok", ["verified"] = false,
                                  ["reason"] = errorResponse ?? "" };

}


static void RunCOSELimits(JsonObject TestCase, JsonObject Checks)
{
    var wire = Convert.FromHexString(TestCase["message"]!.GetValue<String>());
    var decoded = CBORValue.Parse(wire);
    var maximum = TestCase["maximum"]!.GetValue<Int32>();
    var limits = TestCase["limit"]!.GetValue<String>() switch
    {
        "maxMessageBytes" => new COSEParseLimits { MaxMessageBytes = maximum },
        "maxStringBytes" => new COSEParseLimits { MaxStringBytes = maximum },
        "maxDepth" => new COSEParseLimits { MaxDepth = maximum },
        "maxItems" => new COSEParseLimits { MaxItems = maximum },
        "maxSignatures" => new COSEParseLimits { MaxSignatures = maximum },
        "maxRecipients" => new COSEParseLimits { MaxRecipients = maximum },
        "maxRecipientDepth" => new COSEParseLimits { MaxRecipientDepth = maximum },
        _ => throw new ArgumentException("Unknown COSE limit")
    };

    foreach (var raw in new[] { true, false })
    {
        Checks[raw ? "parse:wire" : "parse:decoded"] = Capture(() => {
            switch (TestCase["parser"]!.GetValue<String>())
            {
                case "sign1":
                    if (raw) COSESign1.Parse(wire, limits);
                    else     COSESign1.Parse(decoded, limits);
                    break;
                case "sign":
                    if (raw) COSESign.Parse(wire, limits);
                    else     COSESign.Parse(decoded, limits);
                    break;
                case "encrypt":
                    if (raw) COSEEncrypt.Parse(wire, limits);
                    else     COSEEncrypt.Parse(decoded, limits);
                    break;
                default: throw new ArgumentException("Unknown COSE parser");
            }
            return Ok();
        }, "parse");
    }
}

/// <summary>
/// One signature or key agreement without a COSE message around it.
/// </summary>
static void RunCosePrimitive(JsonObject TestCase, JsonObject Checks)
{

    Byte[] Bytes(String Name) => Convert.FromHexString(TestCase[Name]!.GetValue<String>());

    COSEAlgorithm AlgorithmOfCase() => COSEAlgorithm.Parse(TestCase["algorithm"]!.GetValue<String>());

    var operation = TestCase["operation"]!.GetValue<String>();

    switch (operation)
    {

        case "verify":
            Checks["verify"] = Capture(() => {

                var algorithm = AlgorithmOfCase();

                if (!COSEKey.TryParse(Bytes("key"), out var key, out var reason))
                    return Verified(false, reason);

                try
                {
                    key.RequireOperation(COSEKeyOperation.Verify);
                    key.RequireAlgorithm(algorithm);
                }
                catch (COSEException e)
                {
                    return Verified(false, e.Message);
                }

                // Bouncy Castle tests an RSA modulus whenever it builds a key, which takes
                // more than a second for 8192 bits. Consecutive cases mostly share a key.
                var encoded = TestCase["key"]!.GetValue<String>();
                if (LastKey.Encoded != encoded)
                {
                    LastKey.PublicKey = key.TryToPublicKey(out var built, out reason) ? built : null;
                    LastKey.Reason    = reason;
                    LastKey.Encoded   = encoded;
                }

                if (LastKey.PublicKey is not AsymmetricKeyParameter publicKey)
                    return Verified(false, LastKey.Reason);

                return Verified(algorithm.Verify(Bytes("message"), Bytes("signature"), publicKey, out reason), reason);

            });
            break;

        case "sign":
            Checks["sign"] = Capture(() => {

                var algorithm = AlgorithmOfCase();
                var key       = COSEKey.Parse(Bytes("key"));

                key.RequireAlgorithm(algorithm);

                if (!key.TryToPrivateKey(out var privateKey, out var reason))
                    return Rejected("sign", reason);

                return OkHex(Convert.ToHexString(algorithm.Sign(Bytes("message"), privateKey, Deterministic: true)));

            }, "sign");
            break;

        case "agree":
            Checks["agree"] = Capture(() => OkHex(Convert.ToHexString(
                COSEKeyAgreement.SharedSecret(COSEKey.Parse(Bytes("key")), COSEKey.Parse(Bytes("peerKey"))))), "agree");
            break;

        default:
            throw new ArgumentException($"Unknown operation '{operation}'!");

    }

}

static JsonObject Verified(Boolean Ok, String? Reason)

    => Ok
           ? new JsonObject { ["status"] = "ok", ["verified"] = true  }
           : new JsonObject { ["status"] = "ok", ["verified"] = false, ["reason"] = Reason ?? "" };


// ------------------------------------------------------------- primitives --

/// <summary>
/// Read a metrological value from its encoded bytes.
///
/// Through MetrologicalValue.TryParse(bytes, ...), which reads the STRICT
/// decoder profile of specification Section 6 by default - the same profile
/// the TypeScript decode() reads by default, which is what makes the two
/// columns of this suite comparable at all. Going through CBORValue.TryParse
/// first, as this did until the profile existed, reads leniently: the
/// byte-level facts are normalized away before the metrological layer is
/// asked anything, and the two implementations then disagree about inputs
/// neither of them is wrong about.
///
/// The lenient profile is not untested by that. RunCBORRobustness above asks
/// the generic reader directly and deliberately with default options, which
/// is where "what does a caller who asked for nothing in particular get"
/// belongs.
/// </summary>
static Boolean TryDecodeValue(String Hex, out MetrologicalValue Value, out String? ErrorResponse)
    => MetrologicalValue.TryParse(Convert.FromHexString(Hex), out Value, out ErrorResponse);

static String EncodeCanonical(MetrologicalValue Value)

    => Convert.ToHexString(
           Value.ToCBOR().ToByteArray(CBORWriterOptions.Canonical)
       );


static JsonObject ParseTextToHex(String Text)
{
    if (!MetrologicalValue.TryParse(Text, out var value, out var errorResponse))
        return Rejected("parse", errorResponse);

    return Capture(() => OkHex(EncodeCanonical(value)));
}


/// <summary>
/// Convert a JSON document back into CBOR.
///
/// `Readings = Auto` explicitly, because that is what is being compared:
/// metrological-text.md Section 3 says a string that reads as a reading
/// converts back into one, and neither library guesses that unless asked.
/// Leaving the default here would compare one implementation declining to
/// perform the conversion against the other declining to perform it, which
/// is agreement about nothing.
/// </summary>
static JsonObject JsonToCborHex(String JsonText)
{
    CBORValue value;
    try
    {
        value = CBORJSON.ToCBOR(JsonText, new CBORJSONOptions { Readings = CBORJSONReadings.Auto });
    }
    // Utf8JsonReader.GetString also rejects incomplete UTF-16 surrogate pairs.
    catch (Exception e) when (e is CBORException or JsonException ||
                              e is InvalidOperationException && HasInvalidJsonString(JsonText))
    {
        return Rejected("toCbor", e.Message);
    }
    return Capture(() => OkHex(Convert.ToHexString(value.ToByteArray(CBORWriterOptions.Canonical))));
}

// Confirm the string failure independently. InvalidOperationException alone
// could just as well mean an internal bug in the converter.
static Boolean HasInvalidJsonString(String JsonText)
{
    var reader = new Utf8JsonReader(Encoding.UTF8.GetBytes(JsonText));
    while (reader.Read())
    {
        if (reader.TokenType is JsonTokenType.String or JsonTokenType.PropertyName)
        {
            try
            {
                reader.GetString();
            }
            catch (InvalidOperationException)
            {
                return true;
            }
        }
    }
    return false;
}


// ---------------------------------------------------------------- helpers --

static JsonObject Ok()
    => new () { ["status"] = "ok" };

static JsonObject OkHex(String Hex)
    => new () { ["status"] = "ok", ["hex"] = Hex };

static JsonObject OkText(String Text)
    => new () { ["status"] = "ok", ["text"] = Text };

static JsonObject Error(String Message)
    => new () { ["status"] = "error", ["message"] = Message };

static JsonObject Rejected(String Phase, String Message)
    => new () { ["status"] = "rejected", ["phase"] = Phase, ["message"] = Message };

static JsonObject Capture(Func<JsonObject> Action, String? Phase = null)
{
    try
    {
        return Action();
    }
    catch (COSEException e) when (Phase is not null)
    {
        return Rejected(Phase, e.Message);
    }
    catch (Exception e)
    {
        return Error(e.Message);
    }
}

/// <summary>
/// The public key of the previous signature to verify.
/// </summary>
static class LastKey
{
    public static String?                  Encoded;
    public static AsymmetricKeyParameter?  PublicKey;
    public static String?                  Reason;
}
