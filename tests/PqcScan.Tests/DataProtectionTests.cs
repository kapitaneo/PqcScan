using static PqcScan.Tests.TestSupport;

namespace PqcScan.Tests;

/// <summary>PQC020: ASP.NET Core Data Protection key ring encrypted with an RSA key.</summary>
public class DataProtectionTests
{
    private const string Setup = """
        using System.Security.Cryptography.X509Certificates;
        using Microsoft.AspNetCore.DataProtection;
        using Microsoft.Extensions.DependencyInjection;

        static class Setup
        {
            static void M(IServiceCollection services, X509Certificate2 cert, Uri keyId, object credential)
            {
                services.AddDataProtection().ProtectKeysWithCertificate(cert);
                services.AddDataProtection().ProtectKeysWithCertificate("0123456789ABCDEF0123456789ABCDEF01234567");
                services.AddDataProtection().ProtectKeysWithAzureKeyVault(keyId, credential);
            }
        }
        """;

    [Theory]
    [InlineData(Profile.Nist)]
    [InlineData(Profile.Cnsa2)]
    public void Pqc020_key_ring_protection_is_critical_in_both_profiles(Profile profile)
    {
        var findings = ScanCode(Setup, profile).Where(f => f.RuleId == "PQC020").ToList();

        Assert.Equal(3, findings.Count);
        Assert.All(findings, f =>
        {
            Assert.Equal(Severity.Critical, f.Severity);
            Assert.Equal(Catalog.Rsa, f.Family);
            Assert.Equal("encrypt", f.Function);
        });
        Assert.Equal(
            ["IDataProtectionBuilder.ProtectKeysWithCertificate", "IDataProtectionBuilder.ProtectKeysWithCertificate", "IDataProtectionBuilder.ProtectKeysWithAzureKeyVault"],
            findings.Select(f => f.Symbol));
    }

    [Fact]
    public void Pqc020_points_at_the_method_name_in_a_fluent_chain()
    {
        var f = Assert.Single(ScanCode("""
            class C
            {
                void M(dynamic services, object cert) =>
                    services.AddDataProtection()
                        .ProtectKeysWithCertificate(cert);
            }
            """), f => f.RuleId == "PQC020");
        Assert.Equal((5, 14), (f.Line, f.Column));
    }

    [Fact]
    public void Pqc020_ignores_a_resolved_method_with_the_same_name_elsewhere()
    {
        var findings = ScanCode("""
            namespace MyApp
            {
                class Vault { public Vault ProtectKeysWithAzureKeyVault(string id) => this; }
                class C { void M(Vault v) => v.ProtectKeysWithAzureKeyVault("id"); }
            }
            """);
        Assert.DoesNotContain(findings, f => f.RuleId == "PQC020");
    }

    [Fact]
    public void Aspnetcore_shared_framework_is_referenced_when_installed()
    {
        string runtimeDir = Path.GetDirectoryName(typeof(object).Assembly.Location)!;
        string shared = Path.GetFullPath(Path.Combine(runtimeDir, "..", ".."));
        bool installed = Directory.Exists(Path.Combine(shared, "Microsoft.AspNetCore.App"));
        Assert.SkipUnless(installed, "ASP.NET Core shared framework not installed: name matching is used instead.");

        var names = Scanner.ReferencePaths.Value.Select(Path.GetFileName).ToList();
        Assert.Contains("Microsoft.AspNetCore.DataProtection.dll", names);
        Assert.Contains("System.Security.Cryptography.Pkcs.dll", names);
        Assert.Equal(names.Count, names.Distinct(StringComparer.OrdinalIgnoreCase).Count());
    }

    [Fact]
    public void Pqc020_has_its_own_advice()
    {
        var result = Scan(DemoPath);
        string report = ConsoleText(result);
        Assert.Contains("PQC020  Data Protection → The key ring is encrypted with an RSA key", report);
    }
}
