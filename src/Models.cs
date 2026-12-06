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
    Profile? OnlyIn = null); // reported only in this profile, e.g. AES-128 only matters for CNSA 2.0

/// <summary>
/// A rule that reports a use of an algorithm rather than the algorithm itself, e.g. PQC020: RSA protecting
/// the ASP.NET Core Data Protection key ring. Rules tied to one algorithm family take their text from the family.
/// </summary>
public sealed record Rule(string Id, string Title, string Recommendation, string? Cnsa2Recommendation = null);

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

    /// <summary>Name of the cryptographic asset, e.g. "RSA-2048", "ECDSA P-256", "RS256 (JOSE)".</summary>
    public string AssetName => Catalog.AssetName(Family, Parameter);
}

public sealed record ScanResult(
    string Root,
    int CSharpFiles,
    int JsonFiles,
    IReadOnlyList<Finding> Findings,
    Profile Profile = Profile.Nist);
