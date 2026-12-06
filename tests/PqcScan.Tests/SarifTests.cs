using System.Text.Json.Nodes;
using static PqcScan.Tests.TestSupport;

namespace PqcScan.Tests;

/// <summary>--sarif: SARIF 2.1.0 for GitHub code scanning.</summary>
public class SarifTests
{
    private const string Code = """
        using System.Security.Cryptography;

        class C
        {
            byte[] Encrypt(RSA rsa, byte[] d) => rsa.Encrypt(d, RSAEncryptionPadding.OaepSHA256);
            byte[] Sign(RSA rsa, byte[] d) => rsa.SignData(d, HashAlgorithmName.SHA384, RSASignaturePadding.Pss);
            void Kem() { using var a = MLKem.GenerateKey(MLKemAlgorithm.MLKem768); using var b = MLKem.GenerateKey(MLKemAlgorithm.MLKem1024); }
        }
        """;

    private static JsonObject Run(string sarif) => JsonNode.Parse(sarif)!["runs"]![0]!.AsObject();

    private static JsonObject Sarif(TempDir dir, Profile profile = Profile.Nist, string? repository = null) =>
        Run(SarifWriter.Create(Scan(dir.Path, profile), repository));

    [Fact]
    public void Levels_follow_severity_and_quantum_safe_findings_are_left_out()
    {
        using var dir = new TempDir();
        dir.Write("Crypto.cs", Code);

        var results = Sarif(dir, Profile.Cnsa2)["results"]!.AsArray();
        // RSA encrypt: Critical; RSA sign: High; ML-KEM-768: Medium in cnsa2; ML-KEM-1024: Info, left out.
        Assert.Equal(
            [("PQC001", "error", 5), ("PQC001", "warning", 6), ("PQC100", "note", 7)],
            results.Select(r => ((string)r!["ruleId"]!, (string)r["level"]!, (int)r["locations"]![0]!["physicalLocation"]!["region"]!["startLine"]!)));
    }

    [Fact]
    public void One_rule_per_rule_id_with_the_fields_github_requires()
    {
        using var dir = new TempDir();
        dir.Write("Crypto.cs", Code);

        var run = Sarif(dir, Profile.Cnsa2);
        var rules = run["tool"]!["driver"]!["rules"]!.AsArray();
        Assert.Equal(["PQC001", "PQC100"], rules.Select(r => (string)r!["id"]!));
        Assert.All(rules, r =>
        {
            Assert.False(string.IsNullOrWhiteSpace((string?)r!["shortDescription"]?["text"]));
            Assert.False(string.IsNullOrWhiteSpace((string?)r["fullDescription"]?["text"]));
            Assert.Contains("security", r["properties"]!["tags"]!.AsArray().Select(t => (string)t!));
        });
        // help.text is the profile's recommendation.
        Assert.Equal(Profiles.Recommendation(Catalog.Rsa, Profile.Cnsa2), (string)rules[0]!["help"]!["text"]!);

        foreach (var result in run["results"]!.AsArray())
        {
            int index = (int)result!["ruleIndex"]!;
            Assert.Equal((string)result["ruleId"]!, (string)rules[index]!["id"]!);
            Assert.False(string.IsNullOrWhiteSpace((string?)result["message"]?["text"]));
        }
    }

    [Fact]
    public void Regions_have_start_and_end()
    {
        using var dir = new TempDir();
        dir.Write("Crypto.cs", Code);
        dir.Write("jwt.json", """{ "alg": "RS256" }""");

        var regions = Sarif(dir)["results"]!.AsArray()
            .Select(r => r!["locations"]![0]!["physicalLocation"]!["region"]!)
            .ToList();
        Assert.All(regions, region =>
        {
            int startLine = (int)region["startLine"]!, endLine = (int)region["endLine"]!;
            int startColumn = (int)region["startColumn"]!, endColumn = (int)region["endColumn"]!;
            Assert.True(endLine > startLine || endColumn > startColumn);
        });
        // "RS256" with its quotes: columns 10 to 17, end exclusive.
        var json = regions.Last();
        Assert.Equal((1, 10, 1, 17), ((int)json["startLine"]!, (int)json["startColumn"]!, (int)json["endLine"]!, (int)json["endColumn"]!));
    }

    [Fact]
    public void Uris_are_relative_to_the_repository_root()
    {
        using var dir = new TempDir();
        Directory.CreateDirectory(Path.Combine(dir.Path, ".git"));
        dir.Write("src/My App/Crypto.cs", Code);

        string scanned = Path.Combine(dir.Path, "src");
        Assert.Equal(dir.Path, SarifWriter.RepositoryRoot(scanned));

        var run = Run(SarifWriter.Create(Scan(scanned)));
        var artifact = run["results"]![0]!["locations"]![0]!["physicalLocation"]!["artifactLocation"]!.AsObject();
        Assert.Equal("src/My%20App/Crypto.cs", (string)artifact["uri"]!);
        Assert.False(artifact.ContainsKey("uriBaseId"));
        Assert.False(run.ContainsKey("originalUriBaseIds"));
    }

    [Fact]
    public void Outside_a_repository_uris_are_relative_to_the_scanned_folder()
    {
        using var dir = new TempDir();
        dir.Write("src/Crypto.cs", Code);

        var run = Sarif(dir, repository: null);
        var artifact = run["results"]![0]!["locations"]![0]!["physicalLocation"]!["artifactLocation"]!;
        Assert.Equal(("src/Crypto.cs", "%SRCROOT%"), ((string)artifact["uri"]!, (string)artifact["uriBaseId"]!));
        string root = (string)run["originalUriBaseIds"]!["%SRCROOT%"]!["uri"]!;
        Assert.StartsWith("file:///", root);
        Assert.EndsWith("/", root);
    }

    [Fact]
    public void Cli_writes_the_sarif_file()
    {
        using var dir = new TempDir();
        dir.Write("Crypto.cs", Code);
        string output = Path.Combine(dir.Path, "out", "pqcscan.sarif");
        Directory.CreateDirectory(Path.GetDirectoryName(output)!);

        Assert.Equal(0, Cli.Run([dir.Path, "--no-color", "--sarif", output]));
        var sarif = JsonNode.Parse(File.ReadAllText(output))!;
        Assert.Equal(("2.1.0", SarifWriter.SchemaUri), ((string)sarif["version"]!, (string)sarif["$schema"]!));
        Assert.Equal("PqcScan", (string)sarif["runs"]![0]!["tool"]!["driver"]!["name"]!);
        Assert.Equal(2, Cli.Run([dir.Path, "--sarif"]));
    }
}
