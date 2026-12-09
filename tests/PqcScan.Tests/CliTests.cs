using System.Xml.Linq;
using static PqcScan.Tests.TestSupport;

namespace PqcScan.Tests;

/// <summary>The version printed by --version and written to the console report, the CBOM and the SARIF.</summary>
public class CliTests
{
    [Fact]
    public void Version_comes_from_the_project_file_without_a_commit_suffix()
    {
        var project = XDocument.Load(Path.Combine(RepoRoot, "src", "PqcScan.csproj"));
        string expected = project.Descendants("Version").Single().Value;

        Assert.Equal(expected, Cli.Version);
        Assert.DoesNotContain('+', Cli.Version);
    }
}
