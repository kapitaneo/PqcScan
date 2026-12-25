namespace PqcScan;

/// <summary>
/// Info: quantum-safe inventory. Medium: not CNSA 2.0 compliant (or blocks the PQC migration),
/// but not quantum-vulnerable. High: signatures. Critical: key agreement and encryption.
/// </summary>
public enum Severity { Info = 0, Medium = 1, High = 2, Critical = 3 }

public enum QuantumStatus { Vulnerable, Safe, Hybrid }

/// <summary>Which requirements findings are judged against.</summary>
public enum Profile
{
    /// <summary>NIST IR 8547: quantum-vulnerable public-key cryptography.</summary>
    Nist,

    /// <summary>NSA CNSA 2.0 (CNSSP 15): also flags parameter sets, curves, symmetric and hash algorithms outside CNSA 2.0.</summary>
    Cnsa2,
}

/// <summary>An algorithm family the scanner knows about, with its rule and advice.</summary>
public sealed record AlgorithmFamily(
    string Key,             // stable id, e.g. "RSA"
    string RuleId,          // e.g. "PQC001"
    string Title,           // display name
    QuantumStatus Status,
    string Primitive,       // CycloneDX primitive: signature, pke, key-agree, kem, block-cipher, hash, mac
    string Recommendation,
    string? Oid = null,
    Profile? OnlyIn = null,  // reported only in this profile, e.g. AES-128 only matters for CNSA 2.0
    string? Usage = null);   // what the algorithm is used for when the API says so, e.g. "code/document signing"

/// <summary>
/// A rule that reports a use of an algorithm rather than the algorithm itself, e.g. PQC020: RSA protecting
/// the ASP.NET Core Data Protection key ring. Rules tied to one algorithm family take their text from the family.
/// </summary>
public sealed record Rule(string Id, string Title, string Recommendation, string? Cnsa2Recommendation = null);

/// <summary>How a script file writes comments and line continuations (PQC033, PQC042).</summary>
public enum ScriptLanguage { PowerShell, Yaml, MsBuild, Batch }

/// <summary>What a finding is about; decides how the CBOM records it.</summary>
public enum AssetKind
{
    /// <summary>An algorithm used in code or config.</summary>
    Algorithm,

    /// <summary>An X.509 certificate file (PQC040); Family and Parameter describe its public key.</summary>
    Certificate,

    /// <summary>Private key material in the repository (PQC041).</summary>
    PrivateKey,

    /// <summary>A protocol version enabled in code (PQC030); Parameter is the version, e.g. "TLS 1.2".</summary>
    Protocol,

    /// <summary>A secret written in plain text, e.g. a PFX password in a signing script (PQC042). The value is never kept.</summary>
    Secret,

    /// <summary>The key exchange groups of TLS servers (PQC034, PQC104); Parameter is the configured list.</summary>
    TlsKeyExchange,
}

/// <summary>
/// A System.Security.Authentication.SslProtocols member PQC030 reports: display name, CycloneDX
/// protocolProperties type and version, severity, and an optional note.
/// </summary>
public sealed record TlsVersion(string Name, string ProtocolType, string Version, Severity Severity, string? Note = null);

/// <summary>
/// A TLS key exchange group: its name in the IANA registry, its code there, and the TLS versions it can be used in
/// (OpenSSL 3.5 providers/common/capabilities.c): only 1.3, only up to 1.2, or both.
/// </summary>
public sealed record TlsGroup(string Name, int Code, QuantumStatus Status, bool Tls12 = true, bool Tls13 = true);

/// <summary>An OpenSSL release series, "3.5", and what its source says about default groups.</summary>
/// <param name="TupleFixPatch">The first patch release with the fix of CVE-2026-2673, when earlier ones of the series lack it.</param>
public sealed record OpenSslSeries(string Name, string DefaultGroups, bool HasDefaultKeyword, int? TupleFixPatch = null);

/// <summary>What PqcScan reads from an X.509 certificate. Times are UTC.</summary>
public sealed record CertificateInfo(
    string Subject,
    string Issuer,
    DateTimeOffset NotBefore,
    DateTimeOffset NotAfter,
    string SignatureAlgorithm,      // e.g. "sha256WithRSAEncryption"
    string SignatureAlgorithmOid,
    AlgorithmFamily? SignatureFamily,
    int? KeySize,                   // public key size in bits, where the algorithm has one
    string Format,                  // CycloneDX certificateFormat: "X.509"
    string Extension,               // CycloneDX certificateExtension: "crt", "pem", "cer", "der"
    string Purpose = "",            // from EKU, Key Usage and Basic Constraints, e.g. "Code signing", "CA"
    bool CodeSigning = false);      // the EKU includes code signing (1.3.6.1.5.5.7.3.3)

/// <summary>
/// The algorithm of a private key found in the repository (PQC041), from its PEM label, its PKCS#8
/// AlgorithmIdentifier or its OpenSSH public key; never from the key itself.
/// </summary>
public sealed record KeyAlgorithm(AlgorithmFamily Family, string? Parameter)
{
    /// <summary>e.g. "RSA", "ECDSA P-256", "Ed25519", "ML-DSA-65".</summary>
    public string Name => Catalog.AssetName(Family, Parameter);
}

/// <summary>One place in the code where a cryptographic algorithm is used.</summary>
public sealed record Finding(
    AlgorithmFamily Family,
    string? Parameter,      // key size, curve or parameter set: "2048", "P-256", "ML-DSA-65", "RS256"
    string Function,        // CycloneDX cryptoFunction: keygen, sign, verify, encrypt, decrypt, keyderive, ...
    Severity Severity,
    string File,            // path relative to the scan root, forward slashes
    int Line,               // 1-based
    int Column,             // 1-based
    string Symbol,          // what matched, e.g. "RSA.Create"
    string Snippet)         // the source line, trimmed
{
    /// <summary>The rule that reported this finding: the family's rule unless a rule such as PQC020 sets its own.</summary>
    public string RuleId { get; init; } = Family.RuleId;

    /// <summary>Extra context printed under the finding, e.g. a CNSA 2.0 note.</summary>
    public IReadOnlyList<string> Notes { get; init; } = [];

    public AssetKind Kind { get; init; } = AssetKind.Algorithm;

    /// <summary>End of the matched text, 1-based, column exclusive (SARIF region); 0 when unknown.</summary>
    public int EndLine { get; init; }

    public int EndColumn { get; init; }

    /// <summary>Set for AssetKind.Certificate.</summary>
    public CertificateInfo? Certificate { get; init; }

    /// <summary>Set for AssetKind.PrivateKey when the key's algorithm is known.</summary>
    public KeyAlgorithm? KeyAlgorithm { get; init; }

    /// <summary>
    /// The scanned files do not decide this: neither quantum-vulnerable nor quantum-safe can be claimed. Reported apart
    /// from both.
    /// </summary>
    public bool Undetermined { get; init; }

    /// <summary>The TLS endpoints a finding in server configuration applies to; empty for code.</summary>
    public IReadOnlyList<TlsEndpoint> Endpoints { get; init; } = [];

    /// <summary>What the report shows next to the asset: the function, or what was found ("certificate", "in repository", "enabled").</summary>
    public string What => Kind switch
    {
        AssetKind.Certificate => "certificate",
        AssetKind.PrivateKey => "in repository",
        AssetKind.Protocol => "enabled",
        AssetKind.Secret => "in plain text",
        AssetKind.TlsKeyExchange => "key exchange",
        _ => Function,
    };

    /// <summary>Name of the cryptographic asset, e.g. "RSA-2048", "ECDSA P-256", "RS256 (JOSE)", "Private key (RSA, PKCS#8)".</summary>
    public string AssetName => KeyAlgorithm is { } key && Parameter is not null
        ? $"{Family.Title} ({key.Name}, {Parameter})"
        : Catalog.AssetName(Family, Parameter);
}

public sealed record ScanResult(
    string Root,
    int CSharpFiles,
    int JsonFiles,
    IReadOnlyList<Finding> Findings,
    Profile Profile = Profile.Nist,
    int CertificateFiles = 0,
    int ScriptFiles = 0,
    int NginxFiles = 0);
