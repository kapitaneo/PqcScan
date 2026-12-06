using System.Text.Json;
using System.Text.Json.Nodes;

namespace PqcScan;

/// <summary>
/// Writes a CycloneDX 1.6 Cryptography Bill of Materials (CBOM): one cryptographic-asset
/// component per algorithm and parameter set, with every place it occurs as evidence.
/// </summary>
public static class CbomWriter
{
    public static string Create(ScanResult result)
    {
        var components = new JsonArray();

        foreach (var asset in result.Findings.GroupBy(f => (f.Family, f.Parameter)).OrderBy(g => g.First().AssetName))
        {
            var family = asset.Key.Family;
            string? parameter = asset.Key.Parameter;
            var functions = asset.Select(f => f.Function).Distinct().OrderBy(f => f).ToList();

            var algorithm = new JsonObject
            {
                ["primitive"] = PrimitiveFor(family, functions),
                ["executionEnvironment"] = "software-plain-ram",
                ["implementationPlatform"] = "generic",
                ["cryptoFunctions"] = new JsonArray(functions.Select(f => (JsonNode)f).ToArray()),
            };
            if (parameter is not null) algorithm["parameterSetIdentifier"] = parameter;
            if (Catalog.ClassicalLevel(family, parameter) is int classical) algorithm["classicalSecurityLevel"] = classical;
            if (Catalog.NistQuantumLevel(family, parameter) is int quantum) algorithm["nistQuantumSecurityLevel"] = quantum;

            var cryptoProperties = new JsonObject
            {
                ["assetType"] = "algorithm",
                ["algorithmProperties"] = algorithm,
            };
            if (Catalog.OidFor(family, parameter) is string oid) cryptoProperties["oid"] = oid;

            var occurrences = new JsonArray(asset.Select(f => (JsonNode)new JsonObject
            {
                ["location"] = f.File,
                ["line"] = f.Line,
                ["offset"] = f.Column,
                ["symbol"] = f.Symbol,
                ["additionalContext"] = $"{f.Family.RuleId} {f.Severity.ToString().ToLowerInvariant()} {f.Function}",
            }).ToArray());

            components.Add(new JsonObject
            {
                ["type"] = "cryptographic-asset",
                ["bom-ref"] = $"crypto/{Slug(asset.First().AssetName)}",
                ["name"] = asset.First().AssetName,
                ["cryptoProperties"] = cryptoProperties,
                ["evidence"] = new JsonObject { ["occurrences"] = occurrences },
                ["properties"] = new JsonArray(
                    Property("pqcscan:rule", family.RuleId),
                    Property("pqcscan:quantumStatus", family.Status.ToString().ToLowerInvariant()),
                    Property("pqcscan:recommendation", family.Recommendation)),
            });
        }

        var bom = new JsonObject
        {
            ["bomFormat"] = "CycloneDX",
            ["specVersion"] = "1.6",
            ["serialNumber"] = $"urn:uuid:{Guid.NewGuid()}",
            ["version"] = 1,
            ["metadata"] = new JsonObject
            {
                ["timestamp"] = DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ"),
                ["tools"] = new JsonObject
                {
                    ["components"] = new JsonArray(new JsonObject
                    {
                        ["type"] = "application",
                        ["name"] = "PqcScan",
                        ["version"] = Cli.Version,
                    }),
                },
                ["component"] = new JsonObject
                {
                    ["type"] = "application",
                    ["bom-ref"] = "scanned-root",
                    ["name"] = Path.GetFileName(result.Root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)),
                },
            },
            ["components"] = components,
        };

        return bom.ToJsonString(new JsonSerializerOptions { WriteIndented = true });
    }

    /// <summary>RSA used only to encrypt/decrypt is public-key encryption, otherwise a signature scheme.</summary>
    private static string PrimitiveFor(AlgorithmFamily family, IReadOnlyCollection<string> functions)
    {
        bool encryption = functions.Any(f => f is "encrypt" or "decrypt");
        bool signing = functions.Any(f => f is "sign" or "verify");
        if ((family == Catalog.Rsa || family == Catalog.Jose) && encryption && !signing) return "pke";
        if (family == Catalog.Jose && functions.Contains("keyderive")) return "key-agree";
        return family.Primitive;
    }

    private static JsonObject Property(string name, string value) => new() { ["name"] = name, ["value"] = value };

    private static string Slug(string text) =>
        new string(text.ToLowerInvariant().Select(c => char.IsLetterOrDigit(c) ? c : '-').ToArray()).Trim('-');
}
