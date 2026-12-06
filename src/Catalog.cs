using System.Text.RegularExpressions;

namespace PqcScan;

/// <summary>
/// Everything the scanner knows: algorithm families, the .NET and third-party APIs that use them,
/// JOSE algorithm names, and how to read key sizes and parameter sets from code.
/// </summary>
public static partial class Catalog
{
    private const string KeyAgreementAdvice =
        "ML-KEM (FIPS 203); hybrid X25519MLKEM768 for TLS. Exposed to harvest-now-decrypt-later today.";

    // ---- Quantum-vulnerable (NIST IR 8547: deprecated after 2030, disallowed after 2035) ----

    public static readonly AlgorithmFamily Rsa = new("RSA", "PQC001", "RSA", QuantumStatus.Vulnerable, "signature",
        "Signatures: ML-DSA (FIPS 204). Encryption / key transport: ML-KEM (FIPS 203).", "1.2.840.113549.1.1.1");

    public static readonly AlgorithmFamily Ecdsa = new("ECDSA", "PQC002", "ECDSA", QuantumStatus.Vulnerable, "signature",
        "ML-DSA (FIPS 204); Composite ML-DSA while both sides migrate.", "1.2.840.10045.2.1");

    public static readonly AlgorithmFamily Ecdh = new("ECDH", "PQC003", "ECDH", QuantumStatus.Vulnerable, "key-agree", KeyAgreementAdvice);
    public static readonly AlgorithmFamily Dh = new("DH", "PQC003", "DH", QuantumStatus.Vulnerable, "key-agree", KeyAgreementAdvice);
    public static readonly AlgorithmFamily X25519 = new("X25519", "PQC003", "X25519", QuantumStatus.Vulnerable, "key-agree", KeyAgreementAdvice);

    public static readonly AlgorithmFamily Dsa = new("DSA", "PQC004", "DSA", QuantumStatus.Vulnerable, "signature",
        "DSA signing is already gone from FIPS 186-5. Replace with ML-DSA (FIPS 204).");

    public static readonly AlgorithmFamily EdDsa = new("EdDSA", "PQC005", "EdDSA", QuantumStatus.Vulnerable, "signature",
        "ML-DSA (FIPS 204).");

    public static readonly AlgorithmFamily Jose = new("JOSE", "PQC010", "JOSE alg", QuantumStatus.Vulnerable, "signature",
        "ML-DSA-44/65/87 JOSE algorithms; check token size against cookie (~4 KB) and header limits.");

    // ---- Quantum-safe inventory ----

    public static readonly AlgorithmFamily MlKem = new("ML-KEM", "PQC100", "ML-KEM", QuantumStatus.Safe, "kem",
        "Quantum-safe (FIPS 203).");

    public static readonly AlgorithmFamily MlDsa = new("ML-DSA", "PQC101", "ML-DSA", QuantumStatus.Safe, "signature",
        "Quantum-safe (FIPS 204).");

    public static readonly AlgorithmFamily SlhDsa = new("SLH-DSA", "PQC102", "SLH-DSA", QuantumStatus.Safe, "signature",
        "Quantum-safe (FIPS 205).");

    public static readonly AlgorithmFamily CompositeMlDsa = new("Composite ML-DSA", "PQC103", "Composite ML-DSA", QuantumStatus.Hybrid, "signature",
        "Hybrid: stays secure while either the classical or the ML-DSA part holds.");

    public static IReadOnlyList<AlgorithmFamily> All { get; } =
        [Rsa, Ecdsa, Ecdh, Dh, X25519, Dsa, EdDsa, Jose, MlKem, MlDsa, SlhDsa, CompositeMlDsa];

    // ---- System.Security.Cryptography types (matched on the type or any base type) ----

    public static readonly IReadOnlyDictionary<string, AlgorithmFamily> BclTypes = new Dictionary<string, AlgorithmFamily>
    {
        ["RSA"] = Rsa,
        ["RSAPKCS1SignatureFormatter"] = Rsa,
        ["RSAPKCS1SignatureDeformatter"] = Rsa,
        ["RSAOAEPKeyExchangeFormatter"] = Rsa,
        ["RSAOAEPKeyExchangeDeformatter"] = Rsa,
        ["RSAPKCS1KeyExchangeFormatter"] = Rsa,
        ["RSAPKCS1KeyExchangeDeformatter"] = Rsa,
        ["ECDsa"] = Ecdsa,
        ["ECDiffieHellman"] = Ecdh,
        ["DSA"] = Dsa,
        ["DSASignatureFormatter"] = Dsa,
        ["DSASignatureDeformatter"] = Dsa,
        ["MLKem"] = MlKem,
        ["MLDsa"] = MlDsa,
        ["SlhDsa"] = SlhDsa,
        ["CompositeMLDsa"] = CompositeMlDsa,
    };

    // ---- Third-party types, matched by name when their assembly is not referenced ----
    // Microsoft.IdentityModel, BouncyCastle.

    public static readonly IReadOnlyDictionary<string, (AlgorithmFamily Family, string Function)> ThirdPartyTypes =
        new Dictionary<string, (AlgorithmFamily, string)>
        {
            ["RsaSecurityKey"] = (Rsa, "other"),
            ["ECDsaSecurityKey"] = (Ecdsa, "other"),
            ["RsaKeyPairGenerator"] = (Rsa, "keygen"),
            ["RsaEngine"] = (Rsa, "encrypt"),
            ["OaepEncoding"] = (Rsa, "encrypt"),
            ["Pkcs1Encoding"] = (Rsa, "encrypt"),
            ["RsaDigestSigner"] = (Rsa, "sign"),
            ["PssSigner"] = (Rsa, "sign"),
            ["ECDsaSigner"] = (Ecdsa, "sign"),
            ["ECKeyPairGenerator"] = (Ecdsa, "keygen"),
            ["ECDHBasicAgreement"] = (Ecdh, "keyderive"),
            ["ECDHCBasicAgreement"] = (Ecdh, "keyderive"),
            ["DHBasicAgreement"] = (Dh, "keyderive"),
            ["DHKeyPairGenerator"] = (Dh, "keygen"),
            ["DsaSigner"] = (Dsa, "sign"),
            ["Ed25519Signer"] = (EdDsa, "sign"),
            ["Ed448Signer"] = (EdDsa, "sign"),
            ["Ed25519KeyPairGenerator"] = (EdDsa, "keygen"),
            ["X25519Agreement"] = (X25519, "keyderive"),
            ["X448Agreement"] = (X25519, "keyderive"),
            ["X25519KeyPairGenerator"] = (X25519, "keygen"),
        };

    // ---- Static members: Microsoft.IdentityModel SecurityAlgorithms, NSec algorithms ----

    public static readonly IReadOnlyDictionary<string, (AlgorithmFamily Family, string Parameter, string Function)> SecurityAlgorithmsMembers =
        new Dictionary<string, (AlgorithmFamily, string, string)>
        {
            ["RsaSha256"] = (Jose, "RS256", "sign"),
            ["RsaSha384"] = (Jose, "RS384", "sign"),
            ["RsaSha512"] = (Jose, "RS512", "sign"),
            ["RsaSha256Signature"] = (Jose, "RS256", "sign"),
            ["RsaSha384Signature"] = (Jose, "RS384", "sign"),
            ["RsaSha512Signature"] = (Jose, "RS512", "sign"),
            ["RsaSsaPssSha256"] = (Jose, "PS256", "sign"),
            ["RsaSsaPssSha384"] = (Jose, "PS384", "sign"),
            ["RsaSsaPssSha512"] = (Jose, "PS512", "sign"),
            ["RsaSsaPssSha256Signature"] = (Jose, "PS256", "sign"),
            ["RsaSsaPssSha384Signature"] = (Jose, "PS384", "sign"),
            ["RsaSsaPssSha512Signature"] = (Jose, "PS512", "sign"),
            ["EcdsaSha256"] = (Jose, "ES256", "sign"),
            ["EcdsaSha384"] = (Jose, "ES384", "sign"),
            ["EcdsaSha512"] = (Jose, "ES512", "sign"),
            ["EcdsaSha256Signature"] = (Jose, "ES256", "sign"),
            ["EcdsaSha384Signature"] = (Jose, "ES384", "sign"),
            ["EcdsaSha512Signature"] = (Jose, "ES512", "sign"),
            ["RsaOAEP"] = (Jose, "RSA-OAEP", "encrypt"),
            ["RsaOaepKeyWrap"] = (Jose, "RSA-OAEP", "encrypt"),
            ["RsaPKCS1"] = (Jose, "RSA1_5", "encrypt"),
            ["EcdhEs"] = (Jose, "ECDH-ES", "keyderive"),
            ["EcdhEsA128kw"] = (Jose, "ECDH-ES+A128KW", "keyderive"),
            ["EcdhEsA192kw"] = (Jose, "ECDH-ES+A192KW", "keyderive"),
            ["EcdhEsA256kw"] = (Jose, "ECDH-ES+A256KW", "keyderive"),
            ["MlDsa44"] = (MlDsa, "ML-DSA-44", "sign"),
            ["MlDsa65"] = (MlDsa, "ML-DSA-65", "sign"),
            ["MlDsa87"] = (MlDsa, "ML-DSA-87", "sign"),
        };

    public static readonly IReadOnlyDictionary<string, (AlgorithmFamily Family, string Parameter, string Function)> NSecMembers =
        new Dictionary<string, (AlgorithmFamily, string, string)>
        {
            ["SignatureAlgorithm.Ed25519"] = (EdDsa, "Ed25519", "sign"),
            ["SignatureAlgorithm.Ed448"] = (EdDsa, "Ed448", "sign"),
            ["KeyAgreementAlgorithm.X25519"] = (X25519, "X25519", "keyderive"),
            ["KeyAgreementAlgorithm.X448"] = (X25519, "X448", "keyderive"),
        };

    // ---- JOSE "alg" values in string literals and JSON config ----

    public static readonly IReadOnlyDictionary<string, (AlgorithmFamily Family, string Function)> JoseAlgs =
        new Dictionary<string, (AlgorithmFamily, string)>(StringComparer.Ordinal)
        {
            ["RS256"] = (Jose, "sign"), ["RS384"] = (Jose, "sign"), ["RS512"] = (Jose, "sign"),
            ["PS256"] = (Jose, "sign"), ["PS384"] = (Jose, "sign"), ["PS512"] = (Jose, "sign"),
            ["ES256"] = (Jose, "sign"), ["ES384"] = (Jose, "sign"), ["ES512"] = (Jose, "sign"),
            ["ES256K"] = (Jose, "sign"), ["EdDSA"] = (Jose, "sign"),
            ["RSA-OAEP"] = (Jose, "encrypt"), ["RSA-OAEP-256"] = (Jose, "encrypt"), ["RSA1_5"] = (Jose, "encrypt"),
            ["ECDH-ES"] = (Jose, "keyderive"), ["ECDH-ES+A128KW"] = (Jose, "keyderive"),
            ["ECDH-ES+A192KW"] = (Jose, "keyderive"), ["ECDH-ES+A256KW"] = (Jose, "keyderive"),
            ["ML-DSA-44"] = (MlDsa, "sign"), ["ML-DSA-65"] = (MlDsa, "sign"), ["ML-DSA-87"] = (MlDsa, "sign"),
            ["ML-KEM-512"] = (MlKem, "encapsulate"), ["ML-KEM-768"] = (MlKem, "encapsulate"), ["ML-KEM-1024"] = (MlKem, "encapsulate"),
        };

    [GeneratedRegex("\"(?<alg>RS256|RS384|RS512|PS256|PS384|PS512|ES256K|ES256|ES384|ES512|EdDSA|RSA-OAEP-256|RSA-OAEP|RSA1_5|ECDH-ES(?:\\+A(?:128|192|256)KW)?|ML-DSA-(?:44|65|87)|ML-KEM-(?:512|768|1024))\"")]
    public static partial Regex JsonAlgRegex();

    // ---- Reading parameters from code ----

    [GeneratedRegex("^MLKem(?<n>512|768|1024)$")] private static partial Regex MlKemName();
    [GeneratedRegex("^MLDsa(?<n>44|65|87)$")] private static partial Regex MlDsaName();
    [GeneratedRegex("^MLDsa(?<n>44|65|87)With(?<c>.+)$")] private static partial Regex CompositeName();
    [GeneratedRegex("^SlhDsa(?<h>Sha2|Shake)_?(?<n>128|192|256)(?<v>[sf])$")] private static partial Regex SlhDsaName();

    /// <summary>Parameter set from an identifier such as nistP256, MLKem768, MLDsa65, SlhDsaSha2_128s.</summary>
    public static string? ParameterFromName(string name)
    {
        switch (name)
        {
            case "nistP256": return "P-256";
            case "nistP384": return "P-384";
            case "nistP521": return "P-521";
        }
        if (name.StartsWith("brainpoolP", StringComparison.Ordinal)) return name;

        var m = MlKemName().Match(name);
        if (m.Success) return $"ML-KEM-{m.Groups["n"].Value}";
        m = CompositeName().Match(name);
        if (m.Success) return $"ML-DSA-{m.Groups["n"].Value} + {m.Groups["c"].Value}";
        m = MlDsaName().Match(name);
        if (m.Success) return $"ML-DSA-{m.Groups["n"].Value}";
        m = SlhDsaName().Match(name);
        if (m.Success) return $"SLH-DSA-{m.Groups["h"].Value.ToUpperInvariant()}-{m.Groups["n"].Value}{m.Groups["v"].Value}";
        return null;
    }

    /// <summary>CycloneDX cryptoFunction from a method name.</summary>
    public static string FunctionFromMethod(string name)
    {
        if (name is "Create" or "GenerateKey" or "GenerateKeyPair" or "Generate") return "keygen";
        if (name.StartsWith("Sign", StringComparison.Ordinal) || name == "CreateSignature") return "sign";
        if (name.StartsWith("Verify", StringComparison.Ordinal) || name == "VerifySignature") return "verify";
        if (name.StartsWith("Encrypt", StringComparison.Ordinal) || name == "CreateKeyExchange") return "encrypt";
        if (name.StartsWith("Decrypt", StringComparison.Ordinal) || name == "DecryptKeyExchange") return "decrypt";
        if (name.StartsWith("Encapsulate", StringComparison.Ordinal)) return "encapsulate";
        if (name.StartsWith("Decapsulate", StringComparison.Ordinal)) return "decapsulate";
        if (name.StartsWith("Derive", StringComparison.Ordinal)) return "keyderive";
        return "other";
    }

    /// <summary>CycloneDX cryptoFunction for a constructor of a BCL type.</summary>
    public static string FunctionFromType(string typeName)
    {
        if (typeName.EndsWith("SignatureFormatter", StringComparison.Ordinal)) return "sign";
        if (typeName.EndsWith("SignatureDeformatter", StringComparison.Ordinal)) return "verify";
        if (typeName.EndsWith("KeyExchangeFormatter", StringComparison.Ordinal)) return "encrypt";
        if (typeName.EndsWith("KeyExchangeDeformatter", StringComparison.Ordinal)) return "decrypt";
        return "keygen";
    }

    /// <summary>
    /// Critical: key agreement and encryption (harvest-now-decrypt-later applies today).
    /// High: signatures (forgeable once a quantum computer exists; deprecated after 2030).
    /// </summary>
    public static Severity SeverityFor(AlgorithmFamily family, string function)
    {
        if (family.Status != QuantumStatus.Vulnerable) return Severity.Info;
        if (family.Primitive == "key-agree" || family == Dsa) return Severity.Critical;
        if (function is "encrypt" or "decrypt" or "keyderive") return Severity.Critical;
        return Severity.High;
    }

    public static string AssetName(AlgorithmFamily family, string? parameter)
    {
        if (parameter is null) return family.Title;
        if (family == Jose) return $"{parameter} (JOSE)";
        if (parameter.StartsWith(family.Title, StringComparison.Ordinal)) return parameter;
        if (family == CompositeMlDsa || family == EdDsa || family == X25519) return parameter;
        return parameter.All(char.IsDigit) ? $"{family.Title}-{parameter}" : $"{family.Title} {parameter}";
    }

    /// <summary>NIST PQC security category (1-5) for quantum-safe parameter sets; 0 for vulnerable algorithms.</summary>
    public static int? NistQuantumLevel(AlgorithmFamily family, string? parameter)
    {
        if (family.Status == QuantumStatus.Vulnerable) return 0;
        if (parameter is null) return null;
        if (parameter.Contains("512") && family == MlKem) return 1;
        if (parameter.Contains("768")) return 3;
        if (parameter.Contains("1024")) return 5;
        if (parameter.StartsWith("ML-DSA-44")) return 2;
        if (parameter.StartsWith("ML-DSA-65")) return 3;
        if (parameter.StartsWith("ML-DSA-87")) return 5;
        if (family == SlhDsa)
        {
            if (parameter.Contains("-128")) return 1;
            if (parameter.Contains("-192")) return 3;
            if (parameter.Contains("-256")) return 5;
        }
        return null;
    }

    /// <summary>Classical security strength in bits (NIST SP 800-57) where the parameter tells us.</summary>
    public static int? ClassicalLevel(AlgorithmFamily family, string? parameter) => (family.Key, parameter) switch
    {
        ("RSA" or "DSA", "1024") => 80,
        ("RSA" or "DSA", "2048") => 112,
        ("RSA" or "DSA", "3072") => 128,
        ("RSA", "7680") => 192,
        ("RSA", "15360") => 256,
        ("ECDSA" or "ECDH", "P-256") => 128,
        ("ECDSA" or "ECDH", "P-384") => 192,
        ("ECDSA" or "ECDH", "P-521") => 256,
        _ => null,
    };

    public static string? OidFor(AlgorithmFamily family, string? parameter) => parameter switch
    {
        "ML-DSA-44" => "2.16.840.1.101.3.4.3.17",
        "ML-DSA-65" => "2.16.840.1.101.3.4.3.18",
        "ML-DSA-87" => "2.16.840.1.101.3.4.3.19",
        "ML-KEM-512" => "2.16.840.1.101.3.4.4.1",
        "ML-KEM-768" => "2.16.840.1.101.3.4.4.2",
        "ML-KEM-1024" => "2.16.840.1.101.3.4.4.3",
        _ => family.Oid,
    };
}
