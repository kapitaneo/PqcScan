using System.Diagnostics;
using System.Text;
using System.Xml.Linq;
using static PqcScan.Tests.TestSupport;

namespace PqcScan.Tests;

/// <summary>The command line: the version it prints, and how its output is written.</summary>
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

    [Fact]
    public void Redirected_output_is_utf8_without_a_byte_order_mark()
    {
        using var dir = new TempDir();
        dir.Write("Keys.cs", """
            using System.Security.Cryptography;
            using System.Security.Authentication;
            class C
            {
                RSA M() => RSA.Create(1024);
                System.Net.Http.HttpClientHandler H() => new() { SslProtocols = SslProtocols.Tls11 };
            }
            """);

        var (exitCode, stdout, stderr) = RunCli(dir.Path, "--no-color");

        Assert.True(exitCode == 0, stderr);
        Assert.False(stdout.AsSpan().StartsWith(Encoding.UTF8.Preamble), "no byte order mark");
        string text = new UTF8Encoding(false, throwOnInvalidBytes: true).GetString(stdout);
        Assert.Contains("RSA-1024 · keygen", text);
        Assert.Contains("↳ deprecated by RFC 8996", text);
        Assert.Contains("RSA-1024 ×1", text);
        Assert.Contains("→ Signatures: ML-DSA", text);
    }

    [Fact]
    public void Redirected_errors_are_utf8()
    {
        using var dir = new TempDir();
        string missing = Path.Combine(dir.Path, "Ключі"); // not in any OEM code page

        var (exitCode, _, stderr) = RunCli(missing);

        Assert.Equal(2, exitCode);
        Assert.Contains(missing, stderr);
    }

    /// <summary>Runs PqcScan in its own process, as a shell or CI step would, with stdout and stderr redirected.</summary>
    private static (int ExitCode, byte[] Stdout, string Stderr) RunCli(params string[] args)
    {
        var start = new ProcessStartInfo(Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true, // a console of its own (hidden), with the system code page, as in a shell
            StandardErrorEncoding = new UTF8Encoding(false),
        };
        start.ArgumentList.Add(typeof(Cli).Assembly.Location);
        foreach (string arg in args) start.ArgumentList.Add(arg);

        using var process = Process.Start(start)!;
        var stderr = process.StandardError.ReadToEndAsync();
        using var stdout = new MemoryStream();
        process.StandardOutput.BaseStream.CopyTo(stdout);
        process.WaitForExit();
        return (process.ExitCode, stdout.ToArray(), stderr.Result);
    }
}
