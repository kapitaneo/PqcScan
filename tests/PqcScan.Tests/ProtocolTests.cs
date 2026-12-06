using System.Text.Json.Nodes;
using static PqcScan.Tests.TestSupport;

namespace PqcScan.Tests;

/// <summary>PQC030 (TLS versions), PQC031 (SSH key types) and PQC032 (CMS signing).</summary>
public class ProtocolTests
{
    private const string TlsUsings = """
        using System.Net.Http;
        using System.Net.Security;
        using System.Security.Authentication;

        """;

    private static List<Finding> Rule(IEnumerable<Finding> findings, string ruleId) =>
        findings.Where(f => f.RuleId == ruleId).ToList();

    // ---- PQC030: TLS ----

    [Fact]
    public void Pqc030_legacy_tls_versions_are_high()
    {
        var findings = Rule(ScanCode(TlsUsings + """
            class C
            {
                SslServerAuthenticationOptions M() => new()
                {
                    EnabledSslProtocols = SslProtocols.Tls | SslProtocols.Tls11 | SslProtocols.Tls13,
                };
                void Old(SslClientAuthenticationOptions o) => o.EnabledSslProtocols = SslProtocols.Default;
            }
            """), "PQC030");

        Assert.Equal(["TLS 1.0", "TLS 1.1", "SSL 3.0", "TLS 1.0"], findings.Select(f => f.AssetName));
        Assert.All(findings, f => Assert.Equal((Severity.High, AssetKind.Protocol), (f.Severity, f.Kind)));
        Assert.Equal(["deprecated by RFC 8996"], findings[0].Notes);
        Assert.Equal("SslServerAuthenticationOptions.EnabledSslProtocols", findings[0].Symbol);
        Assert.Equal("SslClientAuthenticationOptions.EnabledSslProtocols", findings[3].Symbol);
    }

    [Theory]
    [InlineData(Profile.Nist)]
    [InlineData(Profile.Cnsa2)]
    public void Pqc030_tls12_without_tls13_is_medium_in_both_profiles(Profile profile)
    {
        var f = Assert.Single(Rule(ScanCode(TlsUsings + """
            class C { HttpClientHandler M() => new() { SslProtocols = SslProtocols.Tls12 }; }
            """, profile), "PQC030"));

        Assert.Equal(("TLS 1.2", Severity.Medium, "HttpClientHandler.SslProtocols"), (f.AssetName, f.Severity, f.Symbol));
        Assert.Equal("TLS 1.2 cannot negotiate hybrid ML-KEM key exchange (X25519MLKEM768)", f.Notes[0]);
        if (profile == Profile.Cnsa2)
            Assert.Equal("CNSA 2.0: TLS 1.3 with ML-KEM-1024 (X25519MLKEM768 uses ML-KEM-768)", f.Notes[1]);
        else
            Assert.Single(f.Notes);
    }

    [Fact]
    public void Pqc030_ignores_tls13_none_and_other_properties()
    {
        var findings = Rule(ScanCode(TlsUsings + """
            class MyOptions { public SslProtocols SslProtocols { get; set; } }
            class C
            {
                void M(HttpClientHandler h, SslClientAuthenticationOptions o, MyOptions mine)
                {
                    h.SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;
                    o.EnabledSslProtocols = SslProtocols.None;
                    o.EnabledSslProtocols |= SslProtocols.Tls12; // other versions unknown
                    mine.SslProtocols = SslProtocols.Tls11;     // not a TLS setting
                }
            }
            """), "PQC030");
        Assert.Empty(findings);
    }

    [Fact]
    public void Pqc030_sockets_http_handler_ssl_options_and_or_assignment()
    {
        var findings = Rule(ScanCode(TlsUsings + """
            class C
            {
                SocketsHttpHandler A() => new() { SslOptions = { EnabledSslProtocols = SslProtocols.Tls12 } };
                void B(SocketsHttpHandler h) => h.SslOptions.EnabledSslProtocols |= SslProtocols.Tls11;
            }
            """), "PQC030");

        Assert.Equal([("TLS 1.2", 6), ("TLS 1.1", 7)], findings.Select(f => (f.AssetName, f.Line)));
        Assert.All(findings, f => Assert.Equal("SslClientAuthenticationOptions.EnabledSslProtocols", f.Symbol));
    }

    [Fact]
    public void Pqc030_kestrel_https_options_resolve_with_the_shared_framework()
    {
        var f = Assert.Single(Rule(ScanCode("""
            using System.Security.Authentication;
            using Microsoft.AspNetCore.Server.Kestrel.Core;

            class C
            {
                void M(KestrelServerOptions kestrel) =>
                    kestrel.ConfigureHttpsDefaults(https => https.SslProtocols = SslProtocols.Tls12);
            }
            """), "PQC030"));

        Assert.Equal("TLS 1.2", f.AssetName);
        bool resolved = Scanner.ReferencePaths.Value.Any(p => p.EndsWith("Microsoft.AspNetCore.Server.Kestrel.Core.dll", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(resolved ? "HttpsConnectionAdapterOptions.SslProtocols" : "SslProtocols", f.Symbol);
    }

    [Fact]
    public void Pqc030_matches_by_name_when_nothing_resolves()
    {
        // No using for System.Security.Authentication, and a dynamic receiver: names only.
        var findings = Rule(ScanCode("""
            class C { void M(dynamic options) { options.SslProtocols = SslProtocols.Tls11 | SslProtocols.Tls12; } }
            """), "PQC030");

        Assert.Equal([("TLS 1.1", Severity.High), ("TLS 1.2", Severity.Medium)], findings.Select(f => (f.AssetName, f.Severity)));
        Assert.All(findings, f => Assert.Equal("SslProtocols", f.Symbol));
    }

    [Fact]
    public void Pqc030_cbom_has_protocol_components()
    {
        using var dir = new TempDir();
        dir.Write("Tls.cs", TlsUsings + "class C { HttpClientHandler M() => new() { SslProtocols = SslProtocols.Tls11 | SslProtocols.Tls12 }; }");

        var components = JsonNode.Parse(Cbom(Scan(dir.Path)))!["components"]!.AsArray();
        var protocols = components.Where(c => (string)c!["cryptoProperties"]!["assetType"]! == "protocol").ToList();
        Assert.Equal(["crypto/protocol/tls-1-1", "crypto/protocol/tls-1-2"], protocols.Select(c => (string)c!["bom-ref"]!));
        var properties = protocols[1]!["cryptoProperties"]!["protocolProperties"]!;
        Assert.Equal(("tls", "1.2"), ((string)properties["type"]!, (string)properties["version"]!));
        Assert.DoesNotContain(components, c => (string)c!["cryptoProperties"]!["assetType"]! == "algorithm");
    }

    // ---- PQC031: SSH key types ----

    [Theory]
    [InlineData("ssh-rsa", "ssh-rsa (SSH)", Severity.High)]
    [InlineData("ssh-dss", "ssh-dss (SSH)", Severity.Critical)]
    [InlineData("ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256 (SSH)", Severity.High)]
    [InlineData("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyForTests deploy@host", "ssh-ed25519 (SSH)", Severity.High)]
    [InlineData("sk-ssh-ed25519@openssh.com", "sk-ssh-ed25519@openssh.com (SSH)", Severity.High)]
    public void Pqc031_ssh_key_types_in_csharp_literals(string literal, string asset, Severity severity)
    {
        var f = Assert.Single(ScanCode($$"""class C { string K = "{{literal}}"; }"""));
        Assert.Equal(("PQC031", asset, severity), (f.RuleId, f.AssetName, f.Severity));
        Assert.Equal((1, 22), (f.Line, f.Column));
    }

    [Theory]
    [InlineData("ssh-rsakey")]
    [InlineData("use ssh-rsa")]
    [InlineData("SSH-RSA")]
    [InlineData("ssh-rsa keys are gone")]
    public void Pqc031_ignores_strings_that_only_contain_a_key_type(string literal) =>
        Assert.Empty(ScanCode($$"""class C { string K = "{{literal}}"; }"""));

    [Fact]
    public void Pqc031_ssh_key_types_in_json()
    {
        using var dir = new TempDir();
        dir.Write("deploy.json", """
            {
              "HostKey": "ecdsa-sha2-nistp384",
              "Authorized": [ "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyForTests ci@host", "ssh-dss" ],
              "Note": "ssh-rsa keys are gone"
            }
            """);

        var findings = Scan(dir.Path, Profile.Cnsa2).Findings;
        Assert.Equal(
            [("ecdsa-sha2-nistp384 (SSH)", 2, 14), ("ssh-ed25519 (SSH)", 3, 19), ("ssh-dss (SSH)", 3, 83)],
            findings.Select(f => (f.AssetName, f.Line, f.Column)));
        Assert.Empty(findings[0].Notes); // P-384 is CNSA 1.0
        Assert.Equal(["not CNSA-approved: EdDSA is in neither CNSA 1.0 nor CNSA 2.0"], findings[1].Notes);
        Assert.Equal(Severity.Critical, findings[2].Severity);
    }

    [Fact]
    public void Pqc031_cnsa2_notes_the_curve()
    {
        var f = Assert.Single(ScanCode("""class C { string K = "ecdsa-sha2-nistp256"; }""", Profile.Cnsa2));
        Assert.Equal(["not CNSA-approved: curve P-256 (only P-384 or P-521 for ECDH/ECDSA)"], f.Notes);
    }

    // ---- PQC032: CMS signing ----

    private const string CmsCode = """
        using System.Security.Cryptography;
        using System.Security.Cryptography.Pkcs;
        using System.Security.Cryptography.X509Certificates;

        class C
        {
            void Sign(SignedCms cms, X509Certificate2 cert) => cms.ComputeSignature(new CmsSigner(cert));
            void Verify(SignedCms cms) => cms.CheckSignature(true);
            void PostQuantum(SignedCms cms, X509Certificate2 cert)
            {
                using var key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
                cms.ComputeSignature(new CmsSigner(SubjectIdentifierType.SubjectKeyIdentifier, cert, key));
            }
        }
        """;

    [Fact]
    public void Pqc032_cms_signers_and_verification_are_high()
    {
        var findings = Rule(ScanCode(CmsCode), "PQC032");

        Assert.Equal(
            [("CMS signature", "sign", Severity.High, "new CmsSigner"),
             ("CMS signature", "verify", Severity.High, "SignedCms.CheckSignature"),
             ("ML-DSA-87", "sign", Severity.Info, "new CmsSigner")],
            findings.Select(f => (f.AssetName, f.Function, f.Severity, f.Symbol)));
    }

    [Fact]
    public void Pqc032_ml_dsa_87_signer_passes_cnsa2()
    {
        var f = Assert.Single(ScanCode(CmsCode, Profile.Cnsa2), f => f.RuleId == "PQC032" && f.Family == Catalog.MlDsa);
        Assert.Equal(Severity.Info, f.Severity);
        Assert.Empty(f.Notes);
    }

    [Fact]
    public void Pqc032_matches_by_type_name_when_pkcs_does_not_resolve()
    {
        // No using for System.Security.Cryptography.Pkcs: SignedCms and CmsSigner stay unresolved.
        var findings = Rule(ScanCode("""
            class C
            {
                void M(SignedCms cms, object cert)
                {
                    cms.ComputeSignature(new CmsSigner(cert));
                    cms.CheckSignature(true);
                }
            }
            """), "PQC032");
        Assert.Equal(["new CmsSigner", "SignedCms.CheckSignature"], findings.Select(f => f.Symbol));
    }

    [Fact]
    public void Pqc032_ignores_resolved_types_with_the_same_name()
    {
        var findings = ScanCode("""
            namespace MyApp
            {
                class CmsSigner { }
                class SignedCms { public void CheckSignature(bool b) { } }
                class C { void M(SignedCms s) { var signer = new CmsSigner(); s.CheckSignature(true); } }
            }
            """);
        Assert.Empty(findings);
    }

    [Fact]
    public void Pqc032_is_inventoried_as_code_and_document_signing()
    {
        using var dir = new TempDir();
        dir.Write("Sign.cs", CmsCode);
        var components = JsonNode.Parse(Cbom(Scan(dir.Path)))!["components"]!.AsArray();
        var cms = Assert.Single(components, c => (string)c!["bom-ref"]! == "crypto/cms-signature")!;
        Assert.Contains(cms["properties"]!.AsArray(), p => (string)p!["name"]! == "pqcscan:usage" && (string)p["value"]! == "code/document signing");
    }

    [Fact]
    public void New_rules_have_their_own_advice_in_both_profiles()
    {
        foreach (var profile in new[] { Profile.Nist, Profile.Cnsa2 })
        {
            string report = ConsoleText(Scan(DemoPath, profile));
            Assert.Contains("PQC030  TLS            →", report);
            Assert.Contains("PQC031  SSH key        →", report);
            Assert.Contains("PQC032  CMS signature  →", report);
        }
    }
}
