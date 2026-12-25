using System.Text.Json;
using System.Text.Json.Nodes;

namespace PqcScan;

/// <summary>
/// Writes SARIF 2.1.0 for GitHub code scanning (github/codeql-action/upload-sarif): one rule per rule id,
/// with the profile's recommendation as help text, and one result per Critical (error), High (warning)
/// or Medium (note) finding. Quantum-safe inventory (Info) belongs in the CBOM and is left out.
/// URIs are relative to the git repository root when the scanned path is inside one, which is how
/// GitHub resolves them; otherwise relative to the scanned folder, with that folder as %SRCROOT%.
/// partialFingerprints are not written: upload-sarif computes them from the source files.
/// </summary>
public static class SarifWriter
{
    public const string SchemaUri = "https://json.schemastore.org/sarif-2.1.0.json";
    public const string InformationUri = "https://github.com/kapitaneo/PqcScan";
    private const string SourceRoot = "%SRCROOT%";

    private static readonly string[] Tags = ["security", "cryptography", "post-quantum"];

    public static string Create(ScanResult result) => Create(result, RepositoryRoot(ScanDirectory(result)));

    /// <summary>With the repository root given (null: not in a repository), so tests do not depend on where the checkout is.</summary>
    internal static string Create(ScanResult result, string? repository)
    {
        string scanDir = ScanDirectory(result);

        var reported = result.Findings.Where(f => Level(f.Severity) is not null).ToList();
        var ruleIds = reported.Select(f => f.RuleId).Distinct().Order(StringComparer.Ordinal).ToList();

        var rules = new JsonArray();
        foreach (string id in ruleIds)
        {
            var families = reported.Where(f => f.RuleId == id).Select(f => f.Family).Distinct().ToList();
            rules.Add(Rule(id, families, result.Profile));
        }

        var results = new JsonArray();
        foreach (var f in reported)
        {
            var artifact = new JsonObject
            {
                ["uri"] = RelativeUri(repository ?? scanDir, Path.Combine(scanDir, f.File)),
            };
            if (repository is null) artifact["uriBaseId"] = SourceRoot;

            results.Add(new JsonObject
            {
                ["ruleId"] = f.RuleId,
                ["ruleIndex"] = ruleIds.IndexOf(f.RuleId),
                ["level"] = Level(f.Severity),
                ["message"] = new JsonObject { ["text"] = Message(f) },
                ["locations"] = new JsonArray(new JsonObject
                {
                    ["physicalLocation"] = new JsonObject
                    {
                        ["artifactLocation"] = artifact,
                        ["region"] = new JsonObject
                        {
                            ["startLine"] = f.Line,
                            ["startColumn"] = f.Column,
                            ["endLine"] = f.EndLine > 0 ? f.EndLine : f.Line,
                            ["endColumn"] = f.EndColumn > 0 ? f.EndColumn : f.Column + 1, // exclusive; one character when unknown
                        },
                    },
                }),
            });
        }

        var run = new JsonObject
        {
            ["tool"] = new JsonObject
            {
                ["driver"] = new JsonObject
                {
                    ["name"] = "PqcScan",
                    ["version"] = Cli.Version,
                    ["semanticVersion"] = Cli.Version,
                    ["informationUri"] = InformationUri,
                    ["rules"] = rules,
                },
            },
        };
        if (repository is null)
        {
            run["originalUriBaseIds"] = new JsonObject
            {
                [SourceRoot] = new JsonObject { ["uri"] = new Uri(Path.TrimEndingDirectorySeparator(scanDir) + Path.DirectorySeparatorChar).AbsoluteUri },
            };
        }
        run["columnKind"] = "utf16CodeUnits"; // Roslyn columns count UTF-16 code units
        run["results"] = results;
        run["properties"] = new JsonObject { ["profile"] = result.Profile.ToString().ToLowerInvariant() };

        var sarif = new JsonObject
        {
            ["$schema"] = SchemaUri,
            ["version"] = "2.1.0",
            ["runs"] = new JsonArray(run),
        };
        return sarif.ToJsonString(new JsonSerializerOptions { WriteIndented = true });
    }

    private static string ScanDirectory(ScanResult result) =>
        File.Exists(result.Root) ? Path.GetDirectoryName(result.Root)! : result.Root;

    /// <summary>Critical → error, High → warning, Medium → note; null for quantum-safe inventory.</summary>
    public static string? Level(Severity severity) => severity switch
    {
        Severity.Critical => "error",
        Severity.High => "warning",
        Severity.Medium => "note",
        _ => null,
    };

    private static JsonObject Rule(string id, IReadOnlyList<AlgorithmFamily> families, Profile profile)
    {
        var (title, advice) = Profiles.Describe(id, families, profile);
        var (shortText, fullText, precision) = Catalog.RuleDescriptions.TryGetValue(id, out var description)
            ? description
            : (title, title, "high");

        return new JsonObject
        {
            ["id"] = id,
            ["name"] = PascalCase(shortText),
            ["shortDescription"] = new JsonObject { ["text"] = shortText },
            ["fullDescription"] = new JsonObject { ["text"] = fullText },
            ["help"] = new JsonObject { ["text"] = advice },
            ["properties"] = new JsonObject
            {
                ["tags"] = new JsonArray(Tags.Select(t => (JsonNode)t).ToArray()),
                ["precision"] = precision,
            },
        };
    }

    /// <summary>What was found and where; never key material (a private key is named by its format only).</summary>
    private static string Message(Finding f)
    {
        string text = f.Kind switch
        {
            AssetKind.Certificate when f.Certificate is { } c =>
                $"{f.AssetName} certificate {c.Subject}, purpose: {c.Purpose}, valid until {c.NotAfter:yyyy-MM-dd}",
            AssetKind.PrivateKey => $"{f.AssetName} in the repository",
            AssetKind.Secret => $"{f.AssetName} written in plain text ({f.Symbol}); the value is not shown",
            AssetKind.Protocol => $"{f.AssetName} enabled ({f.Symbol})",
            AssetKind.TlsKeyExchange => $"{f.AssetName} ({f.Symbol})",
            _ => $"{f.AssetName} · {f.Function} ({f.Symbol})",
        };
        return f.Notes.Count == 0 ? text : $"{text}: {string.Join("; ", f.Notes)}";
    }

    /// <summary>The folder holding .git (a directory, or a file in worktrees and submodules) at or above the path.</summary>
    public static string? RepositoryRoot(string path)
    {
        for (var dir = new DirectoryInfo(path); dir is not null; dir = dir.Parent)
        {
            string git = Path.Combine(dir.FullName, ".git");
            if (Directory.Exists(git) || File.Exists(git)) return dir.FullName;
        }
        return null;
    }

    /// <summary>A relative URI reference with forward slashes, each segment percent-encoded where needed.</summary>
    private static string RelativeUri(string baseDir, string file) =>
        string.Join('/', Path.GetRelativePath(baseDir, file)
            .Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
            .Select(Uri.EscapeDataString));

    private static string PascalCase(string text) => string.Concat(text
        .Split([' ', '-', '/', '#', '(', ')', '.'], StringSplitOptions.RemoveEmptyEntries)
        .Select(w => char.ToUpperInvariant(w[0]) + w[1..]));
}
