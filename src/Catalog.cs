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

    // ---- Symmetric and hash algorithms: not quantum-vulnerable, reported only by the cnsa2 profile ----
    // Only where the key size or algorithm is explicit in code (aes.KeySize = 128, SHA256.HashData, HashAlgorithmName.SHA256).

    public static readonly AlgorithmFamily Aes = new("AES", "PQC050", "AES", QuantumStatus.Safe, "block-cipher",
        "CNSA 2.0 requires AES-256 for all classification levels.", OnlyIn: Profile.Cnsa2);

    public static readonly AlgorithmFamily Sha = new("SHA", "PQC051", "SHA", QuantumStatus.Safe, "hash",
        "CNSA 2.0 requires SHA-384 or SHA-512 (HMAC-SHA384/512 for MACs).", OnlyIn: Profile.Cnsa2);

    public static readonly AlgorithmFamily Hmac = new("HMAC", "PQC051", "HMAC", QuantumStatus.Safe, "mac",
        "CNSA 2.0 requires SHA-384 or SHA-512 (HMAC-SHA384/512 for MACs).", OnlyIn: Profile.Cnsa2);

    public static IReadOnlyList<AlgorithmFamily> All { get; } =
        [Rsa, Ecdsa, Ecdh, Dh, X25519, Dsa, EdDsa, Jose, MlKem, MlDsa, SlhDsa, CompositeMlDsa, Aes, Sha, Hmac];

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

    /// <summary>System.Security.Cryptography hash and HMAC types; the type itself names the parameter.</summary>
    public static readonly IReadOnlyDictionary<string, (AlgorithmFamily Family, string Parameter)> HashTypes =
        new Dictionary<string, (AlgorithmFamily, string)>
        {
            ["SHA1"] = (Sha, "SHA-1"),
            ["SHA256"] = (Sha, "SHA-256"),
            ["HMACSHA1"] = (Hmac, "HMAC-SHA1"),
            ["HMACSHA256"] = (Hmac, "HMAC-SHA256"),
        };

    /// <summary>HashAlgorithmName members, e.g. HashAlgorithmName.SHA256 passed to SignData.</summary>
    public static readonly IReadOnlyDictionary<string, (AlgorithmFamily Family, string Parameter)> HashAlgorithmNames =
        new Dictionary<string, (AlgorithmFamily, string)>
        {
            ["SHA1"] = (Sha, "SHA-1"),
            ["SHA256"] = (Sha, "SHA-256"),
        };

    /// <summary>Types whose KeySize is the AES key length (Rijndael with its default 128-bit block is AES).</summary>
    public static readonly IReadOnlySet<string> AesTypes = new HashSet<string>(StringComparer.Ordinal) { "Aes", "Rijndael" };

    /// <summary>A System.Security.Cryptography type name: its family, and the parameter when the type fixes it (SHA256).</summary>
    public static (AlgorithmFamily Family, string? Parameter)? BclType(string name)
    {
        if (BclTypes.TryGetValue(name, out var family)) return (family, null);
        if (HashTypes.TryGetValue(name, out var hash)) return (hash.Family, hash.Parameter);
        return null;
    }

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

    // ---- Rules that report a use of an algorithm rather than the algorithm itself ----

    public static readonly Rule DataProtectionKeys = new("PQC020", "Data Protection",
        "The key ring is encrypted with an RSA key (certificate: PKCS#1 v1.5; Azure Key Vault: RSA-OAEP), so a stolen copy " +
        "can be decrypted later. Lock down the key store; plan an IXmlEncryptor with AES-256 key wrap (HSM/KMS) or ML-KEM.",
        Cnsa2Recommendation:
        "The key ring is encrypted with an RSA key, and the Azure Key Vault encryptor's content key is AES-128. " +
        "CNSA 2.0: ML-KEM-1024 or AES-256 key wrap in a custom IXmlEncryptor; lock down the key store now.");

    public static readonly IReadOnlyDictionary<string, Rule> Rules = new Dictionary<string, Rule>(StringComparer.Ordinal)
    {
        [DataProtectionKeys.Id] = DataProtectionKeys,
    };

    // ---- ASP.NET Core Data Protection: key ring encryption at rest (PQC020) ----
    // Both extension classes live in this namespace: DataProtectionBuilderExtensions (ASP.NET Core shared framework)
    // and AzureDataProtectionKeyVaultKeyBuilderExtensions (package Azure.Extensions.AspNetCore.DataProtection.Keys).

    public const string DataProtectionNamespace = "Microsoft.AspNetCore.DataProtection";

    /// <summary>Methods that make the key ring RSA-encrypted; matched by name when they do not resolve.</summary>
    public static readonly IReadOnlyDictionary<string, (AlgorithmFamily Family, string Function, Rule Rule)> KeyRingProtection =
        new Dictionary<string, (AlgorithmFamily, string, Rule)>(StringComparer.Ordinal)
        {
            ["ProtectKeysWithCertificate"] = (Rsa, "encrypt", DataProtectionKeys),    // EncryptedXml: RSA certificates only
            ["ProtectKeysWithAzureKeyVault"] = (Rsa, "encrypt", DataProtectionKeys),  // fixed KeyWrapAlgorithm.RsaOaep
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

    /// <summary>CycloneDX cryptoFunction for a method of a family's type: hashes digest and MACs tag, whatever the method.</summary>
    public static string FunctionFor(AlgorithmFamily family, string methodName) => family.Primitive switch
    {
        "hash" => "digest",
        "mac" => "tag",
        _ => FunctionFromMethod(methodName),
    };

    /// <summary>CycloneDX cryptoFunction for a constructor of a family's type.</summary>
    public static string FunctionForType(AlgorithmFamily family, string typeName) => family.Primitive switch
    {
        "hash" => "digest",
        "mac" => "tag",
        _ => FunctionFromType(typeName),
    };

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
        // NIST categories are defined by AES-128 (1), SHA-256 collisions (2), AES-192 (3), SHA-384 (4), AES-256 (5).
        if (family == Aes) return parameter switch { "128" => 1, "192" => 3, "256" => 5, _ => null };
        if (family == Sha) return parameter == "SHA-256" ? 2 : null;
        if (family == Hmac) return null;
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
        ("AES", "128") => 128,
        ("AES", "192") => 192,
        _ => null,
    };

    public static string? OidFor(AlgorithmFamily family, string? parameter) => parameter switch
    {
        "SHA-1" => "1.3.14.3.2.26",
        "SHA-256" => "2.16.840.1.101.3.4.2.1",
        "HMAC-SHA1" => "1.2.840.113549.2.7",
        "HMAC-SHA256" => "1.2.840.113549.2.9",
        "ML-DSA-44" => "2.16.840.1.101.3.4.3.17",
        "ML-DSA-65" => "2.16.840.1.101.3.4.3.18",
        "ML-DSA-87" => "2.16.840.1.101.3.4.3.19",
        "ML-KEM-512" => "2.16.840.1.101.3.4.4.1",
        "ML-KEM-768" => "2.16.840.1.101.3.4.4.2",
        "ML-KEM-1024" => "2.16.840.1.101.3.4.4.3",
        _ => family.Oid,
    };

    // ---- CNSA 2.0 profile ----
    // Algorithms: CNSSP 15 (March 2025) as tabulated in NSA CSA PP-26-4956 (December 2026), Table I.
    // Inventory checks ("elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA"): PP-26-4956, action 1.
    // CNSA 1.0 minimums (RSA/DH 3072-bit, P-384): PP-26-4956, Table II.

    /// <summary>The only curves CNSA allows for ECDH and ECDSA while classical algorithms remain in use.</summary>
    public static readonly IReadOnlySet<string> CnsaCurves = new HashSet<string>(StringComparer.Ordinal) { "P-384", "P-521" };

    /// <summary>CNSA 1.0 minimum modulus for RSA and Diffie-Hellman.</summary>
    public const int CnsaMinimumModulusBits = 3072;

    /// <summary>Quantum-safe parameter sets outside CNSA 2.0: Medium in the cnsa2 profile.</summary>
    public static readonly IReadOnlyDictionary<string, string> Cnsa2ParameterSets = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["ML-KEM-512"] = "CNSA 2.0 requires ML-KEM-1024",
        ["ML-KEM-768"] = "CNSA 2.0 requires ML-KEM-1024",
        ["ML-DSA-44"] = "CNSA 2.0 requires ML-DSA-87",
        ["ML-DSA-65"] = "CNSA 2.0 requires ML-DSA-87",
    };

    /// <summary>ML-KEM / ML-DSA whose parameter set could not be read from code: Medium in the cnsa2 profile.</summary>
    public static readonly IReadOnlyDictionary<AlgorithmFamily, string> Cnsa2UnknownParameter = new Dictionary<AlgorithmFamily, string>
    {
        [MlKem] = "verify the parameter set: CNSA 2.0 requires ML-KEM-1024",
        [MlDsa] = "verify the parameter set: CNSA 2.0 requires ML-DSA-87",
    };

    /// <summary>
    /// Families outside CNSA 1.0 and 2.0 altogether, with the note shown in the cnsa2 profile.
    /// Quantum-safe and symmetric families become Medium; quantum-vulnerable ones keep their severity.
    /// </summary>
    public static readonly IReadOnlyDictionary<AlgorithmFamily, string> Cnsa2FamilyNotes = new Dictionary<AlgorithmFamily, string>
    {
        [SlhDsa] = "not in CNSA 2.0: use ML-DSA-87, or LMS/XMSS for firmware signing",
        [Dsa] = "not CNSA-approved: DSA is in neither CNSA 1.0 nor CNSA 2.0",
        [EdDsa] = "not CNSA-approved: EdDSA is in neither CNSA 1.0 nor CNSA 2.0",
        [X25519] = "not CNSA-approved: X25519/X448 are in neither CNSA 1.0 nor CNSA 2.0",
        [Aes] = "CNSA 2.0 requires AES-256",
        [Sha] = "CNSA 2.0 requires SHA-384 or SHA-512",
        [Hmac] = "CNSA 2.0 requires SHA-384 or SHA-512",
    };

    /// <summary>The algorithm behind a JOSE name, so "ES256" gets the same CNSA checks as ECDSA P-256.</summary>
    public static readonly IReadOnlyDictionary<string, (AlgorithmFamily Family, string? Parameter)> JoseUnderlying =
        new Dictionary<string, (AlgorithmFamily, string?)>(StringComparer.Ordinal)
        {
            ["ES256"] = (Ecdsa, "P-256"),
            ["ES384"] = (Ecdsa, "P-384"),
            ["ES512"] = (Ecdsa, "P-521"),
            ["ES256K"] = (Ecdsa, "secp256k1"),
            ["EdDSA"] = (EdDsa, null),
            ["ECDH-ES"] = (Ecdh, null),
            ["ECDH-ES+A128KW"] = (Ecdh, null),
            ["ECDH-ES+A192KW"] = (Ecdh, null),
            ["ECDH-ES+A256KW"] = (Ecdh, null),
        };

    /// <summary>The underlying algorithm and parameter of a finding (JOSE names resolved), for CNSA checks.</summary>
    public static (AlgorithmFamily Family, string? Parameter) Underlying(AlgorithmFamily family, string? parameter) =>
        family == Jose && parameter is not null && JoseUnderlying.TryGetValue(parameter, out var underlying)
            ? underlying
            : (family, parameter);

    /// <summary>"What to do" advice in the cnsa2 profile, where it differs from the family's general advice.</summary>
    public static readonly IReadOnlyDictionary<AlgorithmFamily, string> Cnsa2Recommendations = new Dictionary<AlgorithmFamily, string>
    {
        [Rsa] = "Signatures: ML-DSA-87. Encryption / key transport: ML-KEM-1024 (CNSA 2.0).",
        [Ecdsa] = "ML-DSA-87 (CNSA 2.0); until then only P-384 or P-521.",
        [Ecdh] = "ML-KEM-1024 (CNSA 2.0). Exposed to harvest-now-decrypt-later today.",
        [Dh] = "ML-KEM-1024 (CNSA 2.0). Exposed to harvest-now-decrypt-later today.",
        [X25519] = "ML-KEM-1024 (CNSA 2.0). Exposed to harvest-now-decrypt-later today.",
        [Dsa] = "ML-DSA-87 (CNSA 2.0). DSA is not CNSA-approved.",
        [EdDsa] = "ML-DSA-87 (CNSA 2.0). EdDSA is not CNSA-approved.",
        [Jose] = "ML-DSA-87 JOSE algorithm (CNSA 2.0); check token size against cookie (~4 KB) and header limits.",
        [MlKem] = "ML-KEM-1024 for all classification levels (CNSA 2.0).",
        [MlDsa] = "ML-DSA-87 (CNSA 2.0); LMS/XMSS for firmware and software signing.",
        [SlhDsa] = "Not in CNSA 2.0: ML-DSA-87, or LMS/XMSS for firmware and software signing.",
    };

    /// <summary>Rows of the "CNSA 2.0 readiness" summary: category and what CNSA 2.0 requires there.</summary>
    public static readonly IReadOnlyList<(string Category, string Requirement)> Cnsa2Readiness =
    [
        ("Key establishment", "ML-KEM-1024"),
        ("Signatures", "ML-DSA-87; LMS/XMSS for firmware"),
        ("Symmetric", "AES-256"),
        ("Hashing", "SHA-384 / SHA-512"),
    ];

    /// <summary>Verified in the NSA CNSA 2.0 FAQ v2.2 (October 2026), "Timeframe".</summary>
    public const string Cnsa2Deadline = "CNSSP 15: CNSA 2.0 is required in all new NSS acquisitions from January 1, 2027.";
}
