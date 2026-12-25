namespace PqcScan;

/// <summary>
/// Applies a profile to the scanner's findings. The scanner itself does not know about profiles:
/// nist keeps today's findings and drops the cnsa2-only ones (AES/SHA); cnsa2 adds CNSA 2.0 notes
/// and makes quantum-safe or symmetric algorithms outside CNSA 2.0 Medium. The data lives in Catalog.
/// </summary>
public static class Profiles
{
    public static IEnumerable<Finding> Apply(IEnumerable<Finding> findings, Profile profile)
    {
        foreach (var finding in findings)
        {
            if (finding.Family.OnlyIn is Profile only && only != profile) continue;
            var applied = profile == Profile.Cnsa2 ? ApplyCnsa2(finding) : finding;

            // Certificate advice that depends on the purpose and the profile, e.g. code signing.
            if (Catalog.CertificateAdvice(applied, profile) is { } advice)
                applied = applied with { Notes = [.. applied.Notes, advice] };
            yield return applied;
        }
    }

    private static Finding ApplyCnsa2(Finding finding)
    {
        if (finding.Kind == AssetKind.TlsKeyExchange) return finding with { Notes = [.. finding.Notes, Catalog.TlsGroupsNotJudged] };

        var notes = Cnsa2Notes(finding).ToList();
        if (notes.Count == 0) return finding;

        // Quantum-vulnerable findings keep High/Critical; everything else outside CNSA 2.0 is Medium.
        var severity = Algorithm(finding).Family.Status == QuantumStatus.Vulnerable
            ? finding.Severity
            : (Severity)Math.Max((int)finding.Severity, (int)Severity.Medium);
        return finding with { Severity = severity, Notes = [.. finding.Notes, .. notes] };
    }

    /// <summary>The algorithm a finding is judged by: a private key's own algorithm; JOSE and SSH names resolved.</summary>
    private static (AlgorithmFamily Family, string? Parameter) Algorithm(Finding finding) =>
        finding is { Kind: AssetKind.PrivateKey, KeyAlgorithm: { } key }
            ? (key.Family, key.Parameter)
            : Catalog.Underlying(finding.Family, finding.Parameter);

    /// <summary>Why a finding falls outside CNSA, as notes; empty when CNSA has nothing to add.</summary>
    public static IEnumerable<string> Cnsa2Notes(Finding finding)
    {
        var (family, parameter) = Algorithm(finding);

        if (Catalog.Cnsa2FamilyNotes.TryGetValue(family, out string? familyNote))
        {
            yield return familyNote;
        }
        else if (family == Catalog.Ecdh || family == Catalog.Ecdsa)
        {
            if (parameter is null)
                yield return "CNSA: curve unknown; only P-384 or P-521 are approved for ECDH/ECDSA";
            else if (!Catalog.CnsaCurves.Contains(parameter))
                yield return $"not CNSA-approved: curve {parameter} (only P-384 or P-521 for ECDH/ECDSA)";
        }
        else if ((family == Catalog.Rsa || family == Catalog.Dh)
                 && int.TryParse(parameter, out int bits) && bits < Catalog.CnsaMinimumModulusBits)
        {
            yield return $"not CNSA-approved: below the CNSA 1.0 minimum of {Catalog.CnsaMinimumModulusBits} bits";
        }
        else if (parameter is not null && Catalog.Cnsa2ParameterSets.TryGetValue(parameter, out string? parameterNote))
        {
            yield return parameterNote;
        }
        else if (parameter is null && Catalog.Cnsa2UnknownParameter.TryGetValue(family, out string? unknownNote))
        {
            yield return unknownNote;
        }
    }

    /// <summary>
    /// The "CNSA 2.0 readiness" row a finding belongs to (see Catalog.Cnsa2Readiness); null for private keys
    /// in the repository, which are a secrets problem whatever the algorithm, and for TLS groups, which this profile does
    /// not judge yet.
    /// </summary>
    public static string? Cnsa2Category(Finding finding)
    {
        if (finding.Kind is AssetKind.PrivateKey or AssetKind.Secret or AssetKind.TlsKeyExchange) return null;
        if (finding.Kind == AssetKind.Certificate) return "Certificates";
        if (finding.Kind == AssetKind.Protocol) return "Key establishment"; // TLS versions decide the key exchange
        var (family, _) = Catalog.Underlying(finding.Family, finding.Parameter);
        if (family.Primitive == "block-cipher") return "Symmetric";
        if (family.Primitive is "hash" or "mac") return "Hashing";
        if (family.Primitive is "key-agree" or "kem" or "pke"
            || finding.Function is "encrypt" or "decrypt" or "keyderive" or "encapsulate" or "decapsulate")
        {
            return "Key establishment";
        }
        return "Signatures";
    }

    /// <summary>"What to do" advice for a family under a profile.</summary>
    public static string Recommendation(AlgorithmFamily family, Profile profile) =>
        profile == Profile.Cnsa2 && Catalog.Cnsa2Recommendations.TryGetValue(family, out string? advice)
            ? advice
            : family.Recommendation;

    /// <summary>Title and advice for one rule's findings: from Catalog.Rules, else from the families it covers.</summary>
    public static (string Title, string Advice) Describe(string ruleId, IReadOnlyList<AlgorithmFamily> families, Profile profile)
    {
        if (Catalog.Rules.TryGetValue(ruleId, out var rule))
        {
            string advice = profile == Profile.Cnsa2 && rule.Cnsa2Recommendation is { } cnsa2 ? cnsa2 : rule.Recommendation;
            return (rule.Title, advice);
        }
        // A rule's own families name it; others only borrowed it (an ML-DSA CmsSigner reported under PQC032).
        var own = families.Where(f => f.RuleId == ruleId).ToList();
        if (own.Count > 0) families = own;
        return (string.Join("/", families.Select(f => f.Title)), Recommendation(families[0], profile));
    }
}
