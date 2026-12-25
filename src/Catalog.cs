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

    // ---- Protocols and signature formats (PQC030-PQC032) ----

    public static readonly AlgorithmFamily Tls = new("TLS", "PQC030", "TLS", QuantumStatus.Vulnerable, "other",
        "Allow TLS 1.3 (SslProtocols.Tls12 | SslProtocols.Tls13, or SslProtocols.None to let the OS choose) so a hybrid " +
        "ML-KEM key exchange (X25519MLKEM768) can be negotiated where the TLS stack supports it; remove SSL 3.0, TLS 1.0 and TLS 1.1.");

    public static readonly AlgorithmFamily Ssh = new("SSH", "PQC031", "SSH key", QuantumStatus.Vulnerable, "signature",
        "Quantum-vulnerable SSH key type. Protect sessions now with the hybrid mlkem768x25519-sha256 key exchange " +
        "(OpenSSH 9.9+, the default from 10.0); plan ML-DSA keys as SSH implementations add them. OpenSSH 10.0 removed DSA.");

    public static readonly AlgorithmFamily Cms = new("CMS", "PQC032", "CMS signature", QuantumStatus.Vulnerable, "signature",
        "Code/document signing with RSA or ECDSA keys. Sign with ML-DSA (FIPS 204; .NET 10 CmsSigner accepts an MLDsa key); " +
        "for firmware and software signing, LMS or XMSS (NIST SP 800-208).",
        Usage: "code/document signing");

    // ---- TLS key exchange groups in server configuration (PQC034, PQC104) ----

    public static readonly AlgorithmFamily TlsKeyExchange = new("TLS-KEX", "PQC034", "TLS groups", QuantumStatus.Vulnerable, "key-agree",
        "Turn on TLS 1.3 and put X25519MLKEM768 first, in a tuple of its own: ssl_ecdh_curve X25519MLKEM768/X25519:prime256v1 " +
        "(needs OpenSSL 3.5 or later). Set the list in the configuration rather than leaving it to the OpenSSL build.");

    public static readonly AlgorithmFamily TlsHybridKeyExchange = new("TLS-KEX-Hybrid", "PQC104", "TLS groups", QuantumStatus.Hybrid, "key-agree",
        "Hybrid: stays secure while either the classical or the ML-KEM part holds.");

    // ---- Key material in the repository (PQC041): Critical unless the key's algorithm is known to be quantum-safe ----

    public static readonly AlgorithmFamily PrivateKeyMaterial = new("PrivateKey", "PQC041", "Private key", QuantumStatus.Vulnerable, "other",
        "Private key committed to the repository: anyone with a copy can sign or decrypt as its owner. " +
        "Remove it from the history, rotate the key, and load keys from a secret store or HSM.");

    // ---- Signing and build scripts (PQC033) and plain-text PFX passwords (PQC042) ----

    /// <summary>A code-signing step in a script: the algorithm comes from the certificate, so the parameter stays unknown.</summary>
    public static readonly AlgorithmFamily CodeSigning = new("CodeSigning", "PQC033", "Code signing", QuantumStatus.Vulnerable, "signature",
        "Signing scripts use certificates with RSA or ECDSA keys today. Inventory the certificates they load, " +
        "and plan ML-DSA (FIPS 204) or LMS/XMSS (NIST SP 800-208) signing as your CA and the signing tools support it.",
        Usage: "code signing");

    /// <summary>Not a quantum finding: a secret-handling one. Vulnerable so that profiles keep its severity.</summary>
    public static readonly AlgorithmFamily PfxPassword = new("PfxPassword", "PQC042", "PFX password", QuantumStatus.Vulnerable, "other",
        "A certificate password written in plain text: anyone who can read the script can use the signing key. " +
        "Move it to a secret store or pipeline secret, and rotate the certificate if the script was ever shared.");

    public static IReadOnlyList<AlgorithmFamily> All { get; } =
        [Rsa, Ecdsa, Ecdh, Dh, X25519, Dsa, EdDsa, Jose, MlKem, MlDsa, SlhDsa, CompositeMlDsa, Aes, Sha, Hmac, PrivateKeyMaterial, Tls, Ssh, Cms, CodeSigning, PfxPassword, TlsKeyExchange, TlsHybridKeyExchange];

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

    public static readonly Rule Certificates = new("PQC040", "Certificates",
        "Reissue with ML-DSA (FIPS 204) or Composite ML-DSA certificates as CAs and peers support them; " +
        "replace anything valid past 2030 first (NIST IR 8547).",
        Cnsa2Recommendation:
        "Reissue with ML-DSA-87 certificates (CNSA 2.0). Until then roots on RSA-3072 or P-384 (NSA PP-26-4956).");

    public static readonly Rule SigningScripts = new("PQC033", "Signing scripts",
        "Signing and build scripts sign with, load or create certificates whose keys are RSA or ECDSA today. " +
        "Inventory those certificates (PQC040) and plan ML-DSA (FIPS 204) or LMS/XMSS (NIST SP 800-208) signing as your " +
        "CA and the signing tools support it. The timestamp authority signs with RSA/ECDSA too.",
        Cnsa2Recommendation:
        "CNSA 2.0 puts software and firmware signing first: LMS/XMSS (NIST SP 800-208) or ML-DSA-87, as your CA and " +
        "the signing tools support it. Use SHA-384 or SHA-512 digests.");

    public static readonly Rule PlainTextPasswords = new("PQC042", "PFX password", PfxPassword.Recommendation);

    public static readonly IReadOnlyDictionary<string, Rule> Rules = new Dictionary<string, Rule>(StringComparer.Ordinal)
    {
        [DataProtectionKeys.Id] = DataProtectionKeys,
        [SigningScripts.Id] = SigningScripts,
        [Certificates.Id] = Certificates,
        [PlainTextPasswords.Id] = PlainTextPasswords,
    };

    // ---- Rule descriptions for SARIF (shortDescription, fullDescription, precision) ----
    // Precision "medium" where findings come from matching names in strings, which can be unrelated text.

    public static readonly IReadOnlyDictionary<string, (string Short, string Full, string Precision)> RuleDescriptions =
        new Dictionary<string, (string, string, string)>(StringComparer.Ordinal)
        {
            ["PQC001"] = ("Quantum-vulnerable RSA",
                "RSA key generation, signatures or encryption. A quantum computer can break RSA; NIST IR 8547 deprecates it after 2030 and disallows it after 2035.", "high"),
            ["PQC002"] = ("Quantum-vulnerable ECDSA",
                "ECDSA signatures. A quantum computer can break ECDSA; NIST IR 8547 deprecates it after 2030 and disallows it after 2035.", "high"),
            ["PQC003"] = ("Quantum-vulnerable key agreement",
                "ECDH, finite-field Diffie-Hellman or X25519/X448 key agreement. Traffic recorded today can be decrypted once a quantum computer exists (harvest now, decrypt later).", "high"),
            ["PQC004"] = ("Quantum-vulnerable DSA",
                "DSA keys or signatures. DSA is quantum-vulnerable, and FIPS 186-5 no longer approves it for signing.", "high"),
            ["PQC005"] = ("Quantum-vulnerable EdDSA",
                "Ed25519 or Ed448 signatures, which a quantum computer can forge.", "high"),
            ["PQC010"] = ("Quantum-vulnerable JOSE algorithm",
                "A JOSE/JWT algorithm based on RSA or elliptic curves, in code or JSON configuration.", "medium"),
            ["PQC020"] = ("Data Protection key ring encrypted with RSA",
                "The ASP.NET Core Data Protection key ring is encrypted at rest with an RSA key (ProtectKeysWithCertificate, ProtectKeysWithAzureKeyVault); a copied key store can be decrypted once RSA falls.", "high"),
            ["PQC030"] = ("TLS version without hybrid key exchange",
                "TLS versions pinned in code, in Kestrel JSON configuration or in nginx configuration: SSL 3.0, TLS 1.0 or TLS 1.1, or TLS 1.2 without TLS 1.3, which cannot negotiate a hybrid ML-KEM key exchange.", "high"),
            ["PQC031"] = ("Quantum-vulnerable SSH key type",
                "An SSH key type based on RSA, DSA, ECDSA or EdDSA, in a string literal or JSON value.", "medium"),
            ["PQC032"] = ("CMS/PKCS#7 signing",
                "CMS (PKCS#7) signing or signature verification, used for code and document signing. RSA and ECDSA signer keys are quantum-vulnerable.", "high"),
            ["PQC033"] = ("Code signing in scripts",
                "Signing and build scripts (PowerShell, YAML pipelines, MSBuild, batch files) that sign code, load or create certificates, or encrypt with Protect-CmsMessage. Matched by name in script text.", "medium"),
            ["PQC034"] = ("TLS key exchange without a hybrid group",
                "The key exchange groups of a TLS server in nginx configuration (ssl_ecdh_curve, ssl_conf_command Groups) are classical, leave browser-like clients on a classical group although a hybrid one is on, or are not known from the configuration. Traffic recorded today can be decrypted once a quantum computer exists (harvest now, decrypt later).", "high"),
            ["PQC040"] = ("Certificate with a quantum-vulnerable key",
                "An X.509 certificate file (PEM or DER) whose public key is RSA, ECDSA, EdDSA or DSA. The report names its purpose from Extended Key Usage, Key Usage and Basic Constraints.", "high"),
            ["PQC041"] = ("Private key in the repository",
                "Private key material committed to the repository: a PEM private key block, a DER PKCS#8 key in a .key file, an OpenSSH private key or a PKCS#12 file.", "high"),
            ["PQC042"] = ("PFX password in plain text",
                "A certificate password written as a literal in a signing script (signtool /p, ConvertTo-SecureString -AsPlainText, nuget sign --certificate-password). A secret-handling finding, not a quantum one. The value is never printed.", "medium"),
            ["PQC050"] = ("AES key below 256 bits",
                "An explicit AES key size below 256 bits. Not quantum-vulnerable, but CNSA 2.0 requires AES-256.", "high"),
            ["PQC051"] = ("SHA-1 or SHA-256",
                "SHA-1 or SHA-256 hashing or HMAC. Not quantum-vulnerable, but CNSA 2.0 requires SHA-384 or SHA-512.", "high"),
            ["PQC100"] = ("ML-KEM parameter set",
                "ML-KEM (FIPS 203) key encapsulation: quantum-safe, reported when the parameter set is outside the profile or unknown.", "high"),
            ["PQC101"] = ("ML-DSA parameter set",
                "ML-DSA (FIPS 204) signatures: quantum-safe, reported when the parameter set is outside the profile or unknown.", "high"),
            ["PQC102"] = ("SLH-DSA",
                "SLH-DSA (FIPS 205) signatures: quantum-safe, but not part of CNSA 2.0.", "high"),
            ["PQC103"] = ("Composite ML-DSA",
                "Composite ML-DSA hybrid signatures, reported when outside the profile.", "high"),
            ["PQC104"] = ("Hybrid TLS key exchange",
                "A TLS server in nginx configuration whose groups give browser-like clients a hybrid ML-KEM key exchange.", "high"),
        };

    // ---- Certificate and key files (PQC040, PQC041) ----

    /// <summary>Files read as X.509 certificates (PEM or DER) and searched for PEM private key blocks.</summary>
    public static readonly IReadOnlySet<string> CertificateExtensions =
        new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ".pem", ".crt", ".cer", ".der" };

    /// <summary>PKCS#12 containers: reported as present, never opened (no password is tried).</summary>
    public static readonly IReadOnlySet<string> Pkcs12Extensions =
        new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ".pfx", ".p12" };

    // ---- Certificate purpose (PQC040): Extended Key Usage, Key Usage and Basic Constraints ----

    public const string CodeSigningEku = "1.3.6.1.5.5.7.3.3";
    public const string LifetimeSigningEku = "1.3.6.1.4.1.311.10.3.13";

    /// <summary>Display names of Extended Key Usage OIDs; an OID not listed here is shown as the OID itself.</summary>
    public static readonly IReadOnlyDictionary<string, string> EkuNames = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        [CodeSigningEku] = "Code signing",
        ["1.3.6.1.5.5.7.3.1"] = "TLS server",
        ["1.3.6.1.5.5.7.3.2"] = "TLS client",
        ["1.3.6.1.5.5.7.3.4"] = "Email",
        ["1.3.6.1.5.5.7.3.8"] = "Time stamping",
        ["1.3.6.1.5.5.7.3.9"] = "OCSP signing",
        ["1.3.6.1.4.1.311.10.3.12"] = "Microsoft document signing",
        [LifetimeSigningEku] = "Microsoft lifetime signing",
        ["1.3.6.1.4.1.311.80.1"] = "Document encryption",
        ["2.5.29.37.0"] = "Any purpose",
    };

    public const string CaPurpose = "CA";

    /// <summary>RFC 5280 4.2.1.12: without an EKU extension the key is not restricted to any purpose.</summary>
    public const string NoEkuPurpose = "any purpose (no EKU)";

    public const string LifetimeSigningNote =
        "lifetime signing EKU: signatures become invalid when the certificate expires, even if timestamped";

    public const string KeyEnciphermentNote =
        "keyEncipherment: the RSA key can encrypt keys (key transport), so recorded traffic or files are exposed to harvest-now-decrypt-later";

    /// <summary>Advice for code-signing certificates, by profile. Makes no claim that any CA, Windows or Authenticode support exists.</summary>
    public const string CodeSigningAdvice =
        "Signed binaries are verified for years. Plan the move to ML-DSA (FIPS 204) or LMS/XMSS (NIST SP 800-208) " +
        "at renewal, once your CA and Windows/Authenticode support it.";

    public const string CodeSigningAdviceCnsa2 =
        "Signed binaries are verified for years. CNSA 2.0 puts software and firmware signing first: " +
        "LMS/XMSS (NIST SP 800-208) or ML-DSA-87. Move at renewal once your CA and Windows/Authenticode support it.";

    /// <summary>
    /// Advice for one certificate finding: code signing with a quantum-vulnerable key has its own. Other purposes keep the
    /// PQC040 rule's advice, and an ML-DSA certificate needs no advice to move to ML-DSA.
    /// </summary>
    public static string? CertificateAdvice(Finding finding, Profile profile) =>
        finding is { Certificate.CodeSigning: true, Family.Status: QuantumStatus.Vulnerable }
            ? profile == Profile.Cnsa2 ? CodeSigningAdviceCnsa2 : CodeSigningAdvice
            : null;

    /// <summary>PEM labels of X.509 certificates.</summary>
    public static readonly IReadOnlySet<string> CertificatePemLabels =
        new HashSet<string>(StringComparer.Ordinal) { "CERTIFICATE", "X509 CERTIFICATE" };

    /// <summary>
    /// PEM labels of private keys: the format each one names and, where the label itself says so, the algorithm.
    /// "PRIVATE KEY" (PKCS#8) and "OPENSSH PRIVATE KEY" name their algorithm inside; "ENCRYPTED PRIVATE KEY" hides it.
    /// Any other "... PRIVATE KEY" label counts too.
    /// </summary>
    public static readonly IReadOnlyDictionary<string, (string Format, AlgorithmFamily? Family)> PrivateKeyPemLabels =
        new Dictionary<string, (string, AlgorithmFamily?)>(StringComparer.Ordinal)
        {
            ["PRIVATE KEY"] = ("PKCS#8", null),
            ["ENCRYPTED PRIVATE KEY"] = ("encrypted PKCS#8", null),
            ["RSA PRIVATE KEY"] = ("RSA PKCS#1", Rsa),
            ["EC PRIVATE KEY"] = ("EC SEC1", Ecdsa),
            ["DSA PRIVATE KEY"] = ("DSA", Dsa),
            ["OPENSSH PRIVATE KEY"] = ("OpenSSH", null),
        };

    public const string Pkcs8Label = "PRIVATE KEY";
    public const string OpenSshLabel = "OPENSSH PRIVATE KEY";

    [GeneratedRegex("^-----BEGIN (?<label>[A-Z0-9 ]*PRIVATE KEY)-----", RegexOptions.Multiline)]
    public static partial Regex PrivateKeyPemRegex();

    /// <summary>
    /// Files that hold a private key and nothing else: *.key, and OpenSSH's default private key names. A .key file
    /// is reported only if it has a PEM private key label or parses as DER PKCS#8 (it may be a Keynote file).
    /// </summary>
    public static readonly IReadOnlySet<string> KeyFileExtensions =
        new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ".key" };

    public static readonly IReadOnlySet<string> SshPrivateKeyFileNames =
        new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519" };

    /// <summary>The start of an openssh-key-v1 private key (OpenSSH PROTOCOL.key): "openssh-key-v1" and a NUL byte.</summary>
    public static ReadOnlySpan<byte> OpenSshKeyMagic => "openssh-key-v1\0"u8;

    /// <summary>A committed private key is Critical unless its algorithm is known to be quantum-safe (then inventory, like PQC100-103).</summary>
    public static Severity PrivateKeySeverity(KeyAlgorithm? algorithm) =>
        algorithm is { Family.Status: not QuantumStatus.Vulnerable } ? Severity.Info : Severity.Critical;

    /// <summary>
    /// SubjectPublicKeyInfo and PKCS#8 AlgorithmIdentifier OIDs. EC keys take their curve from the parameters (see CurveOids).
    /// </summary>
    public static readonly IReadOnlyDictionary<string, (AlgorithmFamily Family, string? Parameter)> PublicKeyOids =
        new Dictionary<string, (AlgorithmFamily, string?)>(StringComparer.Ordinal)
        {
            ["1.2.840.113549.1.1.1"] = (Rsa, null),       // rsaEncryption
            ["1.2.840.113549.1.1.10"] = (Rsa, null),      // RSASSA-PSS
            ["1.2.840.10045.2.1"] = (Ecdsa, null),        // id-ecPublicKey
            ["1.2.840.10040.4.1"] = (Dsa, null),          // id-dsa
            ["1.3.101.110"] = (X25519, "X25519"),
            ["1.3.101.111"] = (X25519, "X448"),
            ["1.3.101.112"] = (EdDsa, "Ed25519"),
            ["1.3.101.113"] = (EdDsa, "Ed448"),
            ["2.16.840.1.101.3.4.3.17"] = (MlDsa, "ML-DSA-44"),
            ["2.16.840.1.101.3.4.3.18"] = (MlDsa, "ML-DSA-65"),
            ["2.16.840.1.101.3.4.3.19"] = (MlDsa, "ML-DSA-87"),
            ["2.16.840.1.101.3.4.4.1"] = (MlKem, "ML-KEM-512"),
            ["2.16.840.1.101.3.4.4.2"] = (MlKem, "ML-KEM-768"),
            ["2.16.840.1.101.3.4.4.3"] = (MlKem, "ML-KEM-1024"),
        };

    /// <summary>Named curve OIDs, named as ParameterFromName names them in code.</summary>
    public static readonly IReadOnlyDictionary<string, string> CurveOids = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["1.2.840.10045.3.1.7"] = "P-256",
        ["1.3.132.0.34"] = "P-384",
        ["1.3.132.0.35"] = "P-521",
        ["1.3.132.0.10"] = "secp256k1",
        ["1.3.36.3.3.2.8.1.1.7"] = "brainpoolP256r1",
        ["1.3.36.3.3.2.8.1.1.11"] = "brainpoolP384r1",
        ["1.3.36.3.3.2.8.1.1.13"] = "brainpoolP512r1",
    };

    /// <summary>Certificate signature algorithm OIDs: the name used in the CBOM and the family behind it.</summary>
    public static readonly IReadOnlyDictionary<string, (string Name, AlgorithmFamily Family)> SignatureAlgorithmOids =
        new Dictionary<string, (string, AlgorithmFamily)>(StringComparer.Ordinal)
        {
            ["1.2.840.113549.1.1.5"] = ("sha1WithRSAEncryption", Rsa),
            ["1.2.840.113549.1.1.11"] = ("sha256WithRSAEncryption", Rsa),
            ["1.2.840.113549.1.1.12"] = ("sha384WithRSAEncryption", Rsa),
            ["1.2.840.113549.1.1.13"] = ("sha512WithRSAEncryption", Rsa),
            ["1.2.840.113549.1.1.10"] = ("RSASSA-PSS", Rsa),
            ["1.2.840.10045.4.1"] = ("ecdsa-with-SHA1", Ecdsa),
            ["1.2.840.10045.4.3.2"] = ("ecdsa-with-SHA256", Ecdsa),
            ["1.2.840.10045.4.3.3"] = ("ecdsa-with-SHA384", Ecdsa),
            ["1.2.840.10045.4.3.4"] = ("ecdsa-with-SHA512", Ecdsa),
            ["1.2.840.10040.4.3"] = ("dsa-with-sha1", Dsa),
            ["2.16.840.1.101.3.4.3.2"] = ("dsa-with-sha256", Dsa),
            ["1.3.101.112"] = ("Ed25519", EdDsa),
            ["1.3.101.113"] = ("Ed448", EdDsa),
            ["2.16.840.1.101.3.4.3.17"] = ("ML-DSA-44", MlDsa),
            ["2.16.840.1.101.3.4.3.18"] = ("ML-DSA-65", MlDsa),
            ["2.16.840.1.101.3.4.3.19"] = ("ML-DSA-87", MlDsa),
        };

    /// <summary>NIST IR 8547 deprecates RSA, ECDSA and EdDSA after 2030.</summary>
    public static readonly DateTimeOffset NistDeprecation = new(2030, 12, 31, 23, 59, 59, TimeSpan.Zero);

    public const string OutlivesDeprecationNote = "outlives the NIST IR 8547 deprecation date (2030)";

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

    // ---- TLS protocol versions (PQC030) ----

    /// <summary>Properties that set the enabled TLS versions, by declaring type. SocketsHttpHandler.SslOptions is an SslClientAuthenticationOptions.</summary>
    public static readonly IReadOnlyDictionary<string, string> TlsProtocolSettings = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["System.Net.Security.SslServerAuthenticationOptions"] = "EnabledSslProtocols",
        ["System.Net.Security.SslClientAuthenticationOptions"] = "EnabledSslProtocols",
        ["System.Net.Http.HttpClientHandler"] = "SslProtocols",
        ["Microsoft.AspNetCore.Server.Kestrel.Https.HttpsConnectionAdapterOptions"] = "SslProtocols",
        ["System.Net.ServicePointManager"] = "SecurityProtocol",
    };

    /// <summary>Notes on what a TLS setting applies to, by declaring type.</summary>
    public static readonly IReadOnlyDictionary<string, string> TlsSettingNotes = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        // .NET Framework: HttpWebRequest (and so WebClient and HttpClientHandler) and FtpWebRequest read it.
        // .NET Core / .NET 5+: HttpWebRequest passes it to its HttpClient, FtpWebRequest to its SslStream;
        // SocketsHttpHandler, HttpClient and SslStream do not read it (SYSLIB0014).
        ["System.Net.ServicePointManager"] =
            "on .NET Framework it sets TLS for HttpWebRequest, WebClient, FtpWebRequest and HttpClient; " +
            "on .NET Core and later only for HttpWebRequest, WebClient and FtpWebRequest",
    };

    /// <summary>
    /// The enums that list TLS versions, decoded from their constant values: SslProtocols, and SecurityProtocolType for
    /// ServicePointManager. Both name the versions alike (Ssl3, Tls, Tls11, Tls12, Tls13).
    /// </summary>
    public static readonly IReadOnlySet<string> TlsProtocolTypes = new HashSet<string>(StringComparer.Ordinal)
    {
        "System.Security.Authentication.SslProtocols",
        "System.Net.SecurityProtocolType",
    };

    /// <summary>The same enums by their names, for code that does not resolve.</summary>
    public static readonly IReadOnlySet<string> TlsProtocolTypeNames = new HashSet<string>(StringComparer.Ordinal)
    {
        "SslProtocols",
        "SecurityProtocolType",
    };

    /// <summary>
    /// SslProtocols members PQC030 reports. TLS 1.2 is reported only when TLS 1.3 is not also enabled:
    /// hybrid ML-KEM key exchange exists only in TLS 1.3.
    /// </summary>
    public static readonly IReadOnlyDictionary<string, TlsVersion> TlsVersions = new Dictionary<string, TlsVersion>(StringComparer.Ordinal)
    {
        ["Ssl2"] = new("SSL 2.0", "other", "2.0", Severity.High, "prohibited by RFC 6176"),
        ["Ssl3"] = new("SSL 3.0", "other", "3.0", Severity.High, "prohibited by RFC 7568"),
        ["Tls"] = new("TLS 1.0", "tls", "1.0", Severity.High, "deprecated by RFC 8996"),
        ["Tls11"] = new("TLS 1.1", "tls", "1.1", Severity.High, "deprecated by RFC 8996"),
        ["Tls12"] = new("TLS 1.2", "tls", "1.2", Severity.Medium, "TLS 1.2 cannot negotiate hybrid ML-KEM key exchange (X25519MLKEM768)"),
    };

    public const string TlsVersionWithoutPqc = "Tls12";
    public const string TlsVersionWithPqc = "Tls13";

    /// <summary>Combined SslProtocols members, for when the value cannot be computed (SslProtocols.Default = Ssl3 | Tls).</summary>
    public static readonly IReadOnlyDictionary<string, string[]> TlsCombinedNames = new Dictionary<string, string[]>(StringComparer.Ordinal)
    {
        ["Default"] = ["Ssl3", "Tls"],
    };

    /// <summary>
    /// The TLS versions PQC030 reports for the SslProtocols members a setting enables, in TlsVersions order.
    /// TLS 1.2 only when TLS 1.3 is not enabled too, and never when the versions are added to unknown defaults (|=).
    /// </summary>
    public static IEnumerable<(string Name, TlsVersion Version)> ReportedTlsVersions(IReadOnlySet<string> enabled, bool addsToDefaults)
    {
        foreach (var (name, version) in TlsVersions)
        {
            if (!enabled.Contains(name)) continue;
            if (name == TlsVersionWithoutPqc && (addsToDefaults || enabled.Contains(TlsVersionWithPqc))) continue;
            yield return (name, version);
        }
    }

    /// <summary>SslProtocols member names as configuration may spell them (Kestrel parses them case-insensitively).</summary>
    public static readonly IReadOnlyDictionary<string, string> SslProtocolsNames =
        new[] { "None", "Ssl2", "Ssl3", "Tls", "Tls11", "Tls12", "Tls13", "Default" }
            .ToDictionary(n => n, n => n, StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Configuration paths Kestrel reads SslProtocols from ("*" is an endpoint or SNI host name), matched
    /// case-insensitively like configuration keys. Kestrel reads only array elements there; a string is ignored.
    /// Verified in aspnetcore src/Servers/Kestrel/Core/src/Internal/ConfigurationReader.cs (ParseSslProcotols).
    /// </summary>
    public static readonly IReadOnlyList<string[]> KestrelSslProtocolsPaths =
    [
        ["Kestrel", "EndpointDefaults", "SslProtocols"],
        ["Kestrel", "Endpoints", "*", "SslProtocols"],
        ["Kestrel", "Endpoints", "*", "Sni", "*", "SslProtocols"],
    ];

    // ---- nginx (PQC030, PQC034, PQC104) ----

    /// <summary>ssl_protocols parameters and the SslProtocols member each one stands for; nginx compares them case-insensitively.</summary>
    public static readonly IReadOnlyDictionary<string, string> NginxSslProtocols = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["SSLv2"] = "Ssl2",
        ["SSLv3"] = "Ssl3",
        ["TLSv1"] = "Tls",
        ["TLSv1.1"] = "Tls11",
        ["TLSv1.2"] = "Tls12",
        ["TLSv1.3"] = "Tls13",
    };

    /// <summary>ssl_conf_command names that set the groups (SSL_CONF_cmd(3): Curves is a synonym for Groups).</summary>
    public static readonly IReadOnlySet<string> OpenSslGroupCommands = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "Groups", "Curves" };

    /// <summary>ssl_conf_command names that limit the TLS versions.</summary>
    public static readonly IReadOnlySet<string> OpenSslVersionCommands =
        new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "Protocol", "MinProtocol", "MaxProtocol" };

    // ---- TLS key exchange groups (PQC034, PQC104) ----

    /// <summary>
    /// Group names as OpenSSL accepts them (case-insensitively since 3.5), with their IANA codes. Checked against
    /// registry/groups.json of the PQC TLS Key-Exchange Regression Dataset v2.0.0 (https://zenodo.org/records/24992265);
    /// ffdhe and brainpool, which it does not list, against include/internal/tlsgroups.h of OpenSSL 3.5.7, and the SM2 groups
    /// against that of 4.1.1.
    /// Hybrid and pure ML-KEM groups exist only in TLS 1.3.
    /// </summary>
    public static readonly IReadOnlyDictionary<string, TlsGroup> TlsGroupNames = new (TlsGroup Group, string[] Aliases)[]
    {
        (new("secp256r1", 23, QuantumStatus.Vulnerable), ["prime256v1", "P-256"]),
        (new("secp384r1", 24, QuantumStatus.Vulnerable), ["P-384"]),
        (new("secp521r1", 25, QuantumStatus.Vulnerable), ["P-521"]),
        (new("X25519", 29, QuantumStatus.Vulnerable), []),
        (new("X448", 30, QuantumStatus.Vulnerable), []),
        (new("brainpoolP256r1", 26, QuantumStatus.Vulnerable, Tls13: false), []),
        (new("brainpoolP384r1", 27, QuantumStatus.Vulnerable, Tls13: false), []),
        (new("brainpoolP512r1", 28, QuantumStatus.Vulnerable, Tls13: false), []),
        (new("brainpoolP256r1tls13", 31, QuantumStatus.Vulnerable, Tls12: false), []),
        (new("brainpoolP384r1tls13", 32, QuantumStatus.Vulnerable, Tls12: false), []),
        (new("brainpoolP512r1tls13", 33, QuantumStatus.Vulnerable, Tls12: false), []),
        (new("ffdhe2048", 256, QuantumStatus.Vulnerable, Tls12: false), []),
        (new("ffdhe3072", 257, QuantumStatus.Vulnerable, Tls12: false), []),
        (new("ffdhe4096", 258, QuantumStatus.Vulnerable, Tls12: false), []),
        (new("ffdhe6144", 259, QuantumStatus.Vulnerable, Tls12: false), []),
        (new("ffdhe8192", 260, QuantumStatus.Vulnerable, Tls12: false), []),
        (new("curveSM2", 41, QuantumStatus.Vulnerable, Tls12: false), []),
        (new("MLKEM512", 512, QuantumStatus.Safe, Tls12: false), []),
        (new("MLKEM768", 513, QuantumStatus.Safe, Tls12: false), []),
        (new("MLKEM1024", 514, QuantumStatus.Safe, Tls12: false), []),
        (new("SecP256r1MLKEM768", 4587, QuantumStatus.Hybrid, Tls12: false), []),
        (new("X25519MLKEM768", 4588, QuantumStatus.Hybrid, Tls12: false), []),
        (new("SecP384r1MLKEM1024", 4589, QuantumStatus.Hybrid, Tls12: false), []),
        (new("curveSM2MLKEM768", 4590, QuantumStatus.Hybrid, Tls12: false), []),
    }
    .SelectMany(g => g.Aliases.Prepend(g.Group.Name).Select(name => (Name: name, g.Group)))
    .ToDictionary(g => g.Name, g => g.Group, StringComparer.OrdinalIgnoreCase);

    // supported_groups_default in ssl/t1_lib.c, tags openssl-3.0.0 and openssl-3.0.22 to openssl-3.4.0 and openssl-3.4.8 (the
    // first and last of each series). Its GOST groups (34 to 40) are left out: they need a provider OpenSSL does not come with.
    private const string OpenSsl30Groups = "X25519:secp256r1:X448:secp521r1:secp384r1:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192";

    // TLS_DEFAULT_GROUP_LIST in ssl/t1_lib.c, the same in every tag from openssl-3.5.0 to 3.5.10 and openssl-3.6.0 to 3.6.5.
    private const string OpenSsl35Groups = "?*X25519MLKEM768 / ?*X25519:?secp256r1 / ?X448:?secp384r1:?secp521r1 / ?ffdhe2048:?ffdhe3072";

    // The same in every tag from openssl-4.0.0 to 4.0.4, and openssl-4.1.0 and 4.1.1.
    private const string OpenSsl40Groups = "?*X25519MLKEM768:?SecP256r1MLKEM768:?curveSM2MLKEM768 / ?*X25519:?secp256r1 / " +
        "?X448:?secp384r1:?secp521r1 / ?curveSM2 / ?ffdhe2048:?ffdhe3072";

    /// <summary>
    /// The default groups by OpenSSL version (--openssl). The fix of CVE-2026-2673 (tuple_cb in ssl/t1_lib.c) is in
    /// openssl-3.5.6, openssl-3.6.2 and openssl-4.0.0.
    /// </summary>
    public static readonly IReadOnlyList<OpenSslSeries> OpenSslVersions =
    [
        new("3.0", OpenSsl30Groups, HasDefaultKeyword: false),
        new("3.1", OpenSsl30Groups, HasDefaultKeyword: false),
        new("3.2", OpenSsl30Groups, HasDefaultKeyword: false),
        new("3.3", OpenSsl30Groups, HasDefaultKeyword: false),
        new("3.4", OpenSsl30Groups, HasDefaultKeyword: false),
        new("3.5", OpenSsl35Groups, HasDefaultKeyword: true, TupleFixPatch: 6),
        new("3.6", OpenSsl35Groups, HasDefaultKeyword: true, TupleFixPatch: 2),
        new("4.0", OpenSsl40Groups, HasDefaultKeyword: true),
        new("4.1", OpenSsl40Groups, HasDefaultKeyword: true),
    ];

    /// <summary>Note on TLS groups in the cnsa2 profile, so that inventory is not read as approval.</summary>
    public const string TlsGroupsNotJudged = "not judged against CNSA 2.0 yet";

    // ---- SSH key types (PQC031): string literals and JSON values equal to the type, or a public key line ----

    /// <summary>SSH public key and signature algorithm names, with the algorithm behind them.</summary>
    public static readonly IReadOnlyDictionary<string, (AlgorithmFamily Family, string? Parameter)> SshKeyTypes =
        new Dictionary<string, (AlgorithmFamily, string?)>(StringComparer.Ordinal)
        {
            ["ssh-rsa"] = (Rsa, null),
            ["rsa-sha2-256"] = (Rsa, null),
            ["rsa-sha2-512"] = (Rsa, null),
            ["ssh-dss"] = (Dsa, null),
            ["ecdsa-sha2-nistp256"] = (Ecdsa, "P-256"),
            ["ecdsa-sha2-nistp384"] = (Ecdsa, "P-384"),
            ["ecdsa-sha2-nistp521"] = (Ecdsa, "P-521"),
            ["sk-ecdsa-sha2-nistp256@openssh.com"] = (Ecdsa, "P-256"),
            ["ssh-ed25519"] = (EdDsa, "Ed25519"),
            ["ssh-ed448"] = (EdDsa, "Ed448"),
            ["sk-ssh-ed25519@openssh.com"] = (EdDsa, "Ed25519"),
            ["ssh-rsa-cert-v01@openssh.com"] = (Rsa, null),
            ["ssh-dss-cert-v01@openssh.com"] = (Dsa, null),
            ["ecdsa-sha2-nistp256-cert-v01@openssh.com"] = (Ecdsa, "P-256"),
            ["ecdsa-sha2-nistp384-cert-v01@openssh.com"] = (Ecdsa, "P-384"),
            ["ecdsa-sha2-nistp521-cert-v01@openssh.com"] = (Ecdsa, "P-521"),
            ["sk-ecdsa-sha2-nistp256-cert-v01@openssh.com"] = (Ecdsa, "P-256"),
            ["ssh-ed25519-cert-v01@openssh.com"] = (EdDsa, "Ed25519"),
            ["sk-ssh-ed25519-cert-v01@openssh.com"] = (EdDsa, "Ed25519"),
        };

    /// <summary>
    /// The key blob of a public key line ("ssh-ed25519 AAAAC3Nz... user@host") starts with a 4-byte length
    /// whose high bytes are zero, so its base64 starts with "AAAA". Prose such as "ssh-rsa keys" does not match.
    /// </summary>
    private const string SshKeyBlobStart = " AAAA";

    /// <summary>The SSH key type a string names: the whole value, or the type of a public key line.</summary>
    public static string? SshKeyType(string value)
    {
        int space = value.IndexOf(' ');
        if (space < 0) return SshKeyTypes.ContainsKey(value) ? value : null;
        string first = value[..space];
        return SshKeyTypes.ContainsKey(first) && value.AsSpan(space).StartsWith(SshKeyBlobStart, StringComparison.Ordinal) ? first : null;
    }

    /// <summary>A JSON string value that is an SSH key type or a public key line.</summary>
    public static Regex JsonSshKeyTypeRegex { get; } = new(
        "\"(?<type>" + string.Join("|", SshKeyTypes.Keys.OrderByDescending(k => k.Length).Select(Regex.Escape)) + ")(?:" + SshKeyBlobStart + "[^\"]*)?\"",
        RegexOptions.CultureInvariant);

    // ---- CMS / PKCS#7 signing (PQC032), System.Security.Cryptography.Pkcs ----

    public const string PkcsNamespace = "System.Security.Cryptography.Pkcs";

    /// <summary>Types whose construction picks a signing key: CmsSigner. A signer built with an MLDsa, SlhDsa or CompositeMLDsa key is quantum-safe inventory.</summary>
    public static readonly IReadOnlyDictionary<string, string> CmsCreations = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["CmsSigner"] = "sign",
    };

    /// <summary>Calls that verify CMS signatures, as Type.Method.</summary>
    public static readonly IReadOnlyDictionary<string, string> CmsCalls = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["SignedCms.CheckSignature"] = "verify",
        ["SignerInfo.CheckSignature"] = "verify",
    };

    // ---- Signing and build scripts (PQC033, PQC042): line-based, case-insensitive ----

    /// <summary>Script files and how their comments and line continuations are written.</summary>
    public static readonly IReadOnlyDictionary<string, ScriptLanguage> ScriptExtensions =
        new Dictionary<string, ScriptLanguage>(StringComparer.OrdinalIgnoreCase)
        {
            [".ps1"] = ScriptLanguage.PowerShell,
            [".psm1"] = ScriptLanguage.PowerShell,
            [".psd1"] = ScriptLanguage.PowerShell,
            [".yml"] = ScriptLanguage.Yaml,
            [".yaml"] = ScriptLanguage.Yaml,
            [".props"] = ScriptLanguage.MsBuild,
            [".targets"] = ScriptLanguage.MsBuild,
            [".cmd"] = ScriptLanguage.Batch,
            [".bat"] = ScriptLanguage.Batch,
        };

    private const RegexOptions ScriptRegex = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;

    /// <summary>
    /// The end of a program name: ".exe", and the closing quote of a quoted path: " or ', escaped (\" or `") or as an
    /// XML entity (&amp;quot;), e.g. &amp; 'C:\Kits\signtool.exe' sign.
    /// </summary>
    private const string ProgramEnd = @"(?:\.exe)?(?:[\\`]?[""']|&quot;|&apos;)?";

    /// <summary>Commands that sign code or packages. The algorithm comes from the certificate, so it stays unknown.</summary>
    public static readonly IReadOnlyList<(string Symbol, Regex Pattern)> SigningCommands =
    [
        ("Set-AuthenticodeSignature", new Regex(@"\bSet-AuthenticodeSignature\b", ScriptRegex)),
        ("signtool sign", new Regex($@"\bsigntool{ProgramEnd}\s+sign\b", ScriptRegex)),
        ("AzureSignTool sign", new Regex($@"\bAzureSignTool{ProgramEnd}\s+sign\b", ScriptRegex)),
        ("dotnet nuget sign", new Regex($@"\bdotnet{ProgramEnd}\s+nuget\s+sign\b", ScriptRegex)),
        ("nuget sign", new Regex($@"(?<!\bdotnet{ProgramEnd}\s+)\bnuget{ProgramEnd}\s+sign\b", ScriptRegex)),
        // .NET Foundation Sign CLI, also as ./sign: only with a subcommand, so a step named "Sign code" is not a match.
        ("sign code", new Regex($@"{SignCli}\s+(?:azure-key-vault|certificate-store|trusted-signing|artifact-signing)\b", ScriptRegex)),
    ];

    private const string SignCli = $@"(?<=^|[\s;&|""'/\\])sign{ProgramEnd}\s+code";

    public const string SigningAlgorithmNote = "the algorithm comes from the signing certificate and is not known here";

    private const string X509Certificate2Type = @"(?:System\.)?(?:Security\.)?(?:Cryptography\.)?(?:X509Certificates\.)?X509Certificate2";

    /// <summary>Loads of a certificate with its private key: not signing by themselves.</summary>
    public static readonly IReadOnlyList<(string Symbol, Regex Pattern)> CertificateLoads =
    [
        ("X509Certificate2", new Regex(
            $@"\[{X509Certificate2Type}\]::new\s*\(|\bNew-Object\s+(?:-TypeName\s+)?{X509Certificate2Type}\b", ScriptRegex)),
        ("Get-PfxCertificate", new Regex(@"\bGet-PfxCertificate\b", ScriptRegex)),
        ("Import-PfxCertificate", new Regex(@"\bImport-PfxCertificate\b", ScriptRegex)),
        // Key-holding stores (My) and -CodeSigningCert. Trust stores (Root, CA, AuthRoot, TrustedPublisher) hold public certificates only.
        // -CertStoreLocation, also as a hashtable key ('CertStoreLocation' = ..., $p['CertStoreLocation'] = ...), is where
        // New-SelfSignedCertificate and Import-PfxCertificate put a certificate, not a load.
        ("Cert:\\ store", new Regex(
            @"\bCert:(?<!CertStoreLocation(?:['""]?\s*(?:\]\s*)?[=:]\s*|\s+)?['""]?Cert:)(?<!\bImport-PfxCertificate\b[^;|]*Cert:)[\\/]+(?:CurrentUser|LocalMachine)[\\/]+My\b|-CodeSigningCert\b", ScriptRegex)),
    ];

    /// <summary>CMS EnvelopedData with an RSA document-encryption certificate.</summary>
    public static readonly IReadOnlyList<(string Symbol, string Function, Regex Pattern)> CmsEncryption =
    [
        ("Protect-CmsMessage", "encrypt", new Regex(@"\bProtect-CmsMessage\b", ScriptRegex)),
        ("Unprotect-CmsMessage", "decrypt", new Regex(@"\bUnprotect-CmsMessage\b", ScriptRegex)),
    ];

    public const string CmsEncryptionNote = "CMS EnvelopedData: RSA key transport, exposed to harvest-now-decrypt-later";

    /// <summary>Timestamp options. The second value says the option is signtool's legacy /t.</summary>
    public static readonly Regex TimestampOption = new(
        @"(?:^|\s)(?:/tr|-tr|/t(?<legacy>)|--timestamper|-Timestamper|-TimestampServer)(?=[\s:]|$)", ScriptRegex);

    public const string TimestampNote = "the timestamp authority signs with RSA/ECDSA too";
    public const string LegacyTimestampNote = "signtool /t is the legacy Authenticode timestamp: prefer /tr with /td";

    /// <summary>signtool and AzureSignTool file (/fd) and timestamp (/td) digests; nuget --hash-algorithm.</summary>
    public static readonly Regex DigestOption = new(
        @"(?:^|\s)(?<option>[/-]fd|[/-]td|--hash-algorithm|-HashAlgorithm)\s+[""']?(?<digest>sha-?(?:1|256|384|512))\b", ScriptRegex);

    public const string WeakDigestNote = "SHA-1 is weak today: collisions are practical";

    public static readonly Regex NewSelfSignedCertificate = new(@"\bNew-SelfSignedCertificate\b", ScriptRegex);

    /// <summary>New-SelfSignedCertificate -Type values and the purpose labels of PQC040.</summary>
    public static readonly IReadOnlyDictionary<string, string> SelfSignedCertificateTypes =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["CodeSigningCert"] = "Code signing",
            ["SSLServerAuthentication"] = "TLS server",
            ["DocumentEncryptionCert"] = "Document encryption",
            ["DocumentEncryptionCertLegacyCsp"] = "Document encryption",
        };

    /// <summary>The cmdlet's key when neither -KeyAlgorithm nor -KeyLength is given (and no -CloneCert).</summary>
    public const string SelfSignedDefaultRsaBits = "2048";

    /// <summary>
    /// Where a PFX password stands in a script: each pattern ends right before the value, which ScriptScanner reads as one
    /// argument. A literal is PQC042; a variable ($env:X, $(X), ${{ secrets.X }}, %X%, %1) is not. An option such as /p
    /// means a password only after its Command, up to CommandEnd.
    /// </summary>
    public static readonly IReadOnlyList<(string Symbol, Regex? Command, Regex Before)> PasswordOptions =
    [
        ("signtool /p", new Regex($@"\bsigntool{ProgramEnd}\s+sign\b", ScriptRegex), new Regex(@"(?<=\s)[/-]p\s+", ScriptRegex)),
        ("--certificate-password", null, new Regex(@"(?:--certificate-password|-CertificatePassword)(?:\s*[=:]\s*|\s+)", ScriptRegex)),
        ("sign code --password", new Regex($@"{SignCli}\s+certificate-store\b", ScriptRegex),
            new Regex(@"(?<=\s)(?:--password|-p)(?:\s*[=:]\s*|\s+)", ScriptRegex)),
        // ConvertTo-SecureString 'x' -AsPlainText, with the switches and -String in any order.
        ("ConvertTo-SecureString -AsPlainText", null, new Regex(
            @"\bConvertTo-SecureString\b(?=.*\s-AsP)(?:\s+-(?:AsP|Fo)\w*(?::\$true)?(?=\s))*\s+(?:-St\w*(?:\s*:\s*|\s+))?(?!-)", ScriptRegex)),
        // 'x' | ConvertTo-SecureString -AsPlainText
        ("ConvertTo-SecureString -AsPlainText", null, new Regex(
            @"(?=(?:""(?:[^""]|"""")*""|'(?:[^']|'')*')\s*\|\s*ConvertTo-SecureString\b.*\s-AsP)", ScriptRegex)),
        // The second constructor argument: X509Certificate2(path, password).
        ("X509Certificate2 password", null, new Regex(
            $@"(?:\[{X509Certificate2Type}\]::new\s*\(|\bNew-Object\s+(?:-TypeName\s+)?{X509Certificate2Type}\b\s*(?:-Arg\w*\s+)?(?:@?\()?)" +
            @"(?>(?:""[^""]*""|'[^']*'|\((?>[^()]|\((?>[^()]|\([^()]*\))*\))*\)|[^,()""'])*),\s*", ScriptRegex)),
    ];

    /// <summary>Where the next command on the line starts.</summary>
    public static readonly Regex CommandEnd = new("&&|&amp;&amp;", ScriptRegex);

    /// <summary>
    /// Options with any other secret, e.g. AzureSignTool -kvs or --api-key: no finding of their own, but the value is not
    /// shown in the source line of another finding. Like PasswordOptions, the pattern ends right before the value.
    /// </summary>
    public static readonly Regex SecretOption = new(
        $@"(?<![\w-])(?:--?|/)(?:[\w-]*{SecretName}[\w-]*|kvs|kva|pw|pass(?:in|out)?)(?:\s*[=:]\s*|\s+)", ScriptRegex);

    /// <summary>A value assigned to a variable, key or attribute named like a secret: $password = 'x', set PFX_PASSWORD=x.</summary>
    public static readonly Regex SecretAssignment = new(
        $@"(?<![\w.-])(?:[\w.]*{SecretName}\w*|pw|pass)[""']?\s*[=:]\s*", ScriptRegex);

    private const string SecretName = "(?:password|passwd|passphrase|pwd|secret|token|api-?key)";

    private const string CommonVariables = @"\$\{\{.*?\}\}|\{\{.*?\}\}|\$\((?:[^()]|\([^()]*\))*\)|\$env:\w+|%[^%\s]+%";
    private const string ShellVariables = CommonVariables + @"|\$\{[^}]*\}|\$\w+(?:[.:]\w+(?:\(\))?)*";

    /// <summary>References to variables inside a value, by script language: what is left without them is literal text.</summary>
    public static readonly IReadOnlyDictionary<ScriptLanguage, Regex> ScriptVariables = new Dictionary<ScriptLanguage, Regex>
    {
        [ScriptLanguage.PowerShell] = new(ShellVariables, ScriptRegex),
        [ScriptLanguage.Yaml] = new(ShellVariables, ScriptRegex),
        [ScriptLanguage.MsBuild] = new(CommonVariables + @"|[%@]\([^)]*\)", ScriptRegex),
        [ScriptLanguage.Batch] = new(CommonVariables + @"|%~[a-z]*\d|%\d|%\*|%%~?[a-z]+", ScriptRegex),
    };

    /// <summary>
    /// Whole values that may be a variable or a literal, depending on settings or on the shell a pipeline step uses:
    /// !X! (delayed expansion in batch), $X and ${X} in YAML.
    /// </summary>
    public static readonly Regex AmbiguousVariable = new(@"^(?:!\w+!|\$\w+|\$\{\w+\})$", ScriptRegex);

    public const string SecretMask = "***";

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

    /// <summary>
    /// Names and OIDs of the NIST curves as ECCurve.CreateFromFriendlyName, CreateFromValue and CreateFromOid accept
    /// them (Windows CNG, SEC 2 and ANSI X9.62 names), case-insensitively.
    /// </summary>
    public static readonly IReadOnlyDictionary<string, string> CurveAliases = new (string Curve, string[] Names)[]
    {
        ("P-256", ["nistP256", "ECDSA_P256", "ECDH_P256", "secp256r1", "prime256v1", "1.2.840.10045.3.1.7"]),
        ("P-384", ["nistP384", "ECDSA_P384", "ECDH_P384", "secp384r1", "1.3.132.0.34"]),
        ("P-521", ["nistP521", "ECDSA_P521", "ECDH_P521", "secp521r1", "1.3.132.0.35"]),
    }
    .SelectMany(c => c.Names.Select(name => (Name: name, c.Curve)))
    .ToDictionary(a => a.Name, a => a.Curve, StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// The curve a name or OID string selects: a NIST curve by any of its aliases, another curve with a known OID by
    /// its name (brainpoolP384r1), any other curve by the string as written; null for an empty string.
    /// </summary>
    public static string? CurveFromName(string name)
    {
        name = name.Trim();
        if (name.Length == 0) return null;
        return CurveAliases.GetValueOrDefault(name) ?? CurveOids.GetValueOrDefault(name) ?? name;
    }

    /// <summary>ECDsa / ECDiffieHellman KeySize values and the NIST curve each one selects.</summary>
    public static readonly IReadOnlyDictionary<int, string> EcKeySizeCurves = new Dictionary<int, string>
    {
        [256] = "P-256",
        [384] = "P-384",
        [521] = "P-521",
    };

    /// <summary>The parameter a KeySize value sets: the modulus for RSA and DSA, the curve for ECDSA and ECDH; null otherwise.</summary>
    public static string? ParameterFromKeySize(AlgorithmFamily family, int bits)
    {
        if (family == Rsa || family == Dsa) return bits >= 512 ? bits.ToString(System.Globalization.CultureInfo.InvariantCulture) : null;
        if (HasCurve(family)) return EcKeySizeCurves.GetValueOrDefault(bits);
        return null;
    }

    /// <summary>Families whose keys are on an elliptic curve given as an ECCurve.</summary>
    public static bool HasCurve(AlgorithmFamily family) => family == Ecdsa || family == Ecdh;

    /// <summary>Families whose key size or curve can be set through KeySize after the key is created.</summary>
    public static bool HasKeySize(AlgorithmFamily family) => family == Rsa || family == Dsa || HasCurve(family);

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
        if (family == PrivateKeyMaterial) return $"{family.Title} ({parameter})";
        if (family == Ssh) return $"{parameter} (SSH)";
        if (family == Tls) return parameter;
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
        ["TLS 1.2"] = "CNSA 2.0: TLS 1.3 with ML-KEM-1024 (X25519MLKEM768 uses ML-KEM-768)",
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

    /// <summary>The underlying algorithm and parameter of a finding (JOSE and SSH names resolved), for CNSA checks.</summary>
    public static (AlgorithmFamily Family, string? Parameter) Underlying(AlgorithmFamily family, string? parameter)
    {
        if (parameter is null) return (family, parameter);
        if (family == Jose && JoseUnderlying.TryGetValue(parameter, out var jose)) return jose;
        if (family == Ssh && SshKeyTypes.TryGetValue(parameter, out var ssh)) return ssh;
        return (family, parameter);
    }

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
        [Tls] = "TLS 1.3 with ML-KEM-1024 key exchange (CNSA 2.0); X25519MLKEM768 uses ML-KEM-768. Remove SSL 3.0, TLS 1.0 and TLS 1.1.",
        [Ssh] = "ML-KEM-1024 key exchange and ML-DSA-87 keys as your SSH implementation adds them (CNSA 2.0); " +
                "until then ecdsa-sha2-nistp384 keys (CNSA 1.0).",
        [Cms] = "ML-DSA-87 signers (CNSA 2.0); LMS or XMSS for firmware and software signing (NIST SP 800-208).",
        [CodeSigning] = "CNSA 2.0 puts software and firmware signing first: LMS/XMSS (NIST SP 800-208) or ML-DSA-87, as your CA and the signing tools support it.",
    };

    /// <summary>Rows of the "CNSA 2.0 readiness" summary: category and what CNSA 2.0 requires there.</summary>
    public static readonly IReadOnlyList<(string Category, string Requirement)> Cnsa2Readiness =
    [
        ("Key establishment", "ML-KEM-1024"),
        ("Signatures", "ML-DSA-87; LMS/XMSS for firmware"),
        ("Symmetric", "AES-256"),
        ("Hashing", "SHA-384 / SHA-512"),
        ("Certificates", "ML-DSA-87 certificates"),
    ];

    /// <summary>Verified in the NSA CNSA 2.0 FAQ v2.2 (October 2026), "Timeframe".</summary>
    public const string Cnsa2Deadline = "CNSSP 15: CNSA 2.0 is required in all new NSS acquisitions from January 1, 2027.";
}
