namespace PqcScan;

public enum Severity { Info = 0, High = 1, Critical = 2 }

public enum QuantumStatus { Vulnerable, Safe, Hybrid }

/// <summary>An algorithm family the scanner knows about, with its rule and advice.</summary>
public sealed record AlgorithmFamily(
    string Key,             // stable id, e.g. "RSA"
    string RuleId,          // e.g. "PQC001"
    string Title,           // display name
    QuantumStatus Status,
    string Primitive,       // CycloneDX primitive: signature, pke, key-agree, kem
    string Recommendation,
    string? Oid = null);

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
    /// <summary>Name of the cryptographic asset, e.g. "RSA-2048", "ECDSA P-256", "RS256 (JOSE)".</summary>
    public string AssetName => Catalog.AssetName(Family, Parameter);
}

public sealed record ScanResult(
    string Root,
    int CSharpFiles,
    int JsonFiles,
    IReadOnlyList<Finding> Findings);
