using System.Text.RegularExpressions;

namespace PqcScan.Tests;

/// <summary>A folder under the system temp directory, deleted on dispose.</summary>
internal sealed class TempDir : IDisposable
{
    public string Path { get; } = Directory.CreateTempSubdirectory("pqcscan-tests-").FullName;

    public string Write(string relativePath, string content)
    {
        string full = System.IO.Path.Combine(Path, relativePath);
        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(full)!);
        File.WriteAllText(full, content);
        return full;
    }

    public string Write(string relativePath, byte[] content)
    {
        string full = System.IO.Path.Combine(Path, relativePath);
        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(full)!);
        File.WriteAllBytes(full, content);
        return full;
    }

    public void Dispose()
    {
        try { Directory.Delete(Path, recursive: true); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }
}

internal static partial class TestSupport
{
    /// <summary>The repository root: the folder holding src/ and samples/.</summary>
    public static string RepoRoot { get; } = FindRepoRoot();

    public static string DemoPath => Path.Combine(RepoRoot, "samples", "Demo");

    public static string SnapshotDir => Path.Combine(RepoRoot, "tests", "PqcScan.Tests", "Snapshots");

    private static string FindRepoRoot()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            if (Directory.Exists(Path.Combine(dir.FullName, "src")) && Directory.Exists(Path.Combine(dir.FullName, "samples")))
                return dir.FullName;
        }
        throw new InvalidOperationException("Repository root (with src/ and samples/) not found above " + AppContext.BaseDirectory);
    }

    public static ScanResult Scan(string path, Profile profile = Profile.Nist) =>
        new Scanner(new ScanOptions(path, [], profile)).Scan();

    /// <summary>Scans one C# file with the given source.</summary>
    public static IReadOnlyList<Finding> ScanCode(string code, Profile profile = Profile.Nist, string fileName = "Code.cs")
    {
        using var dir = new TempDir();
        dir.Write(fileName, code);
        return Scan(dir.Path, profile).Findings;
    }

    public static string ConsoleText(ScanResult result)
    {
        var writer = new StringWriter();
        ConsoleReport.Write(result, writer, color: false);
        return writer.ToString().Replace(result.Root, "<root>");
    }

    /// <summary>CBOM with the per-run values (serial number, timestamp) replaced.</summary>
    public static string Cbom(ScanResult result)
    {
        string json = CbomWriter.Create(result);
        json = SerialNumber().Replace(json, "\"serialNumber\": \"urn:uuid:<serial>\"");
        return Timestamp().Replace(json, "\"timestamp\": \"<timestamp>\"");
    }

    /// <summary>Every string value and property name in a JSON document, decoded: escapes such as + for "+" are resolved.</summary>
    public static string JsonText(string json)
    {
        var parts = new List<string>();
        void Walk(System.Text.Json.Nodes.JsonNode? node)
        {
            switch (node)
            {
                case System.Text.Json.Nodes.JsonObject o:
                    foreach (var (key, value) in o) { parts.Add(key); Walk(value); }
                    break;
                case System.Text.Json.Nodes.JsonArray a:
                    foreach (var item in a) Walk(item);
                    break;
                case System.Text.Json.Nodes.JsonValue v when v.TryGetValue(out string? text):
                    parts.Add(text);
                    break;
            }
        }
        Walk(System.Text.Json.Nodes.JsonNode.Parse(json));
        return string.Join("\n", parts);
    }

    [GeneratedRegex("\"serialNumber\": \"urn:uuid:[0-9a-f-]+\"")] private static partial Regex SerialNumber();
    [GeneratedRegex("\"timestamp\": \"[^\"]+\"")] private static partial Regex Timestamp();

    /// <summary>
    /// Compares with tests/PqcScan.Tests/Snapshots/{name}. Set PQCSCAN_UPDATE_SNAPSHOTS=1 to rewrite;
    /// a missing snapshot is written and the test fails so it gets reviewed.
    /// </summary>
    public static void MatchesSnapshot(string actual, string name)
    {
        actual = actual.ReplaceLineEndings("\n");
        string path = Path.Combine(SnapshotDir, name);
        bool update = Environment.GetEnvironmentVariable("PQCSCAN_UPDATE_SNAPSHOTS") == "1";
        if (update || !File.Exists(path))
        {
            Directory.CreateDirectory(SnapshotDir);
            File.WriteAllText(path, actual);
            if (!update) Assert.Fail($"Snapshot {name} did not exist and has been written: review it.");
            return;
        }
        Assert.Equal(File.ReadAllText(path).ReplaceLineEndings("\n"), actual);
    }
}
