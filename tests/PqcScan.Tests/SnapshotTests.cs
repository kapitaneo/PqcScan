using static PqcScan.Tests.TestSupport;

namespace PqcScan.Tests;

/// <summary>
/// samples/Demo in both profiles. The nist snapshot started as the 0.1.0 output: changes to it should
/// come only from new rules and new sample files.
/// </summary>
public class SnapshotTests
{
    [Theory]
    [InlineData(Profile.Nist)]
    [InlineData(Profile.Cnsa2)]
    public void Demo_console(Profile profile) =>
        MatchesSnapshot(ConsoleText(Scan(DemoPath, profile)), $"demo-{profile.ToString().ToLowerInvariant()}.txt");

    [Theory]
    [InlineData(Profile.Nist)]
    [InlineData(Profile.Cnsa2)]
    public void Demo_cbom(Profile profile) =>
        MatchesSnapshot(Cbom(Scan(DemoPath, profile)), $"demo-{profile.ToString().ToLowerInvariant()}.cbom.json");

    [Theory]
    [InlineData(Profile.Nist)]
    [InlineData(Profile.Cnsa2)]
    public void Demo_sarif(Profile profile) =>
        MatchesSnapshot(SarifWriter.Create(Scan(DemoPath, profile), RepoRoot), $"demo-{profile.ToString().ToLowerInvariant()}.sarif.json");
}
