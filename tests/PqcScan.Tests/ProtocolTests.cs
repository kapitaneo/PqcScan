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

    // ---- PQC030: Kestrel SslProtocols in JSON configuration ----

    /// <summary>Line and 1-based column of the first occurrence of text in a file's content.</summary>
    private static (int Line, int Column) Position(string content, string text)
    {
        var lines = content.ReplaceLineEndings("\n").Split('\n');
        int index = Array.FindIndex(lines, l => l.Contains(text, StringComparison.Ordinal));
        return (index + 1, lines[index].IndexOf(text, StringComparison.Ordinal) + 1);
    }

    private const string KestrelSettings = """
        {
          // Comments and trailing commas, as appsettings files often have.
          "Logging": { "LogLevel": { "Default": "Information" } },
          "kestrel": {
            "EndpointDefaults": {
              "Protocols": "Http1AndHttp2",
              "SslProtocols": [ "Tls12" ],
            },
            "Endpoints": {
              "Https": {
                "Url": "https://*:5001",
                "sslProtocols": [
                  "tls11",
                  "Tls12",
                  "Tls13",
                ],
              },
            },
          },
        }
        """;

    // ---- PQC030: ServicePointManager.SecurityProtocol ----

    private const string ServicePointManagerNote =
        "on .NET Framework it sets TLS for HttpWebRequest, WebClient, FtpWebRequest and HttpClient; " +
        "on .NET Core and later only for HttpWebRequest, WebClient and FtpWebRequest";

    [Theory]
    [InlineData(Profile.Nist)]
    [InlineData(Profile.Cnsa2)]
    public void Pqc030_service_point_manager_security_protocol(Profile profile)
    {
        var findings = Rule(ScanCode("""
            using System.Net;
            class C
            {
                static void Init()
                {
                    ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls | SecurityProtocolType.Tls12;
                    ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072;
                }
            }
            """, profile), "PQC030");

        Assert.Equal([("TLS 1.0", Severity.High, 6), ("TLS 1.2", Severity.Medium, 6), ("TLS 1.2", Severity.Medium, 7)],
            findings.Select(f => (f.AssetName, f.Severity, f.Line)));
        Assert.All(findings, f => Assert.Equal(("ServicePointManager.SecurityProtocol", AssetKind.Protocol), (f.Symbol, f.Kind)));
        Assert.Equal(["deprecated by RFC 8996", ServicePointManagerNote], findings[0].Notes);
        Assert.Equal(ServicePointManagerNote, findings[1].Notes[1]);
        Assert.Equal(profile == Profile.Cnsa2 ? 3 : 2, findings[1].Notes.Count);
    }

    [Fact]
    public void Pqc030_service_point_manager_or_assignment_tls13_and_other_types()
    {
        var findings = Rule(ScanCode("""
            using System.Net;
            class MyClient { public SecurityProtocolType SecurityProtocol { get; set; } }
            class C
            {
                void M(MyClient mine)
                {
                    ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls11 | SecurityProtocolType.Tls12;
                    ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;   // adds to unknown defaults
                    ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12 | SecurityProtocolType.Tls13;
                    ServicePointManager.SecurityProtocol = SecurityProtocolType.SystemDefault;
                    ServicePointManager.SecurityProtocol &= ~SecurityProtocolType.Ssl3;   // removes a version
                    mine.SecurityProtocol = SecurityProtocolType.Tls;                     // not a TLS setting
                }
            }
            """), "PQC030");

        var f = Assert.Single(findings);
        Assert.Equal(("TLS 1.1", Severity.High, 7), (f.AssetName, f.Severity, f.Line));
    }

    [Fact]
    public void Pqc030_service_point_manager_by_name_when_nothing_resolves()
    {
        // No using for System.Net: ServicePointManager and SecurityProtocolType are matched by name.
        var findings = Rule(ScanCode("""
            class C { void M() { ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls11 | SecurityProtocolType.Tls12; } }
            """), "PQC030");

        Assert.Equal([("TLS 1.1", Severity.High), ("TLS 1.2", Severity.Medium)], findings.Select(f => (f.AssetName, f.Severity)));
        Assert.All(findings, f => Assert.Equal("SecurityProtocol", f.Symbol));
        Assert.All(findings, f => Assert.Equal(ServicePointManagerNote, f.Notes[^1]));
    }

    [Fact]
    public void Pqc030_kestrel_config_endpoint_defaults_and_endpoints()
    {
        using var dir = new TempDir();
        dir.Write("appsettings.json", KestrelSettings);

        var findings = Rule(Scan(dir.Path).Findings, "PQC030");
        Assert.Equal(
            [("TLS 1.2", Severity.Medium, "kestrel:EndpointDefaults:SslProtocols"),
             ("TLS 1.1", Severity.High, "kestrel:Endpoints:Https:sslProtocols")],
            findings.Select(f => (f.AssetName, f.Severity, f.Symbol)));
        Assert.All(findings, f => Assert.Equal((AssetKind.Protocol, "appsettings.json"), (f.Kind, f.File)));

        // Each version points at the array element that names it; the array spans several lines.
        var (line, column) = Position(KestrelSettings, "\"Tls12\" ]");
        Assert.Equal((line, column, line, column + 7), (findings[0].Line, findings[0].Column, findings[0].EndLine, findings[0].EndColumn));
        Assert.Equal(Position(KestrelSettings, "\"tls11\""), (findings[1].Line, findings[1].Column));
        Assert.Equal("\"tls11\",", findings[1].Snippet);
        Assert.Equal(["TLS 1.2 cannot negotiate hybrid ML-KEM key exchange (X25519MLKEM768)"], findings[0].Notes);
        Assert.Equal(["deprecated by RFC 8996"], findings[1].Notes);
    }

    [Fact]
    public void Pqc030_kestrel_config_sni_and_default()
    {
        using var dir = new TempDir();
        dir.Write("appsettings.Production.json", """
            {
              "Kestrel": {
                "Endpoints": {
                  "MySni": {
                    "Url": "https://*:5003",
                    "Sni": {
                      "a.example.org": { "SslProtocols": [ "Tls", "Tls13" ] },
                      "b.example.org": { "SslProtocols": [ "Default" ] }
                    }
                  }
                }
              }
            }
            """);

        var findings = Rule(Scan(dir.Path).Findings, "PQC030");
        Assert.Equal(
            [("TLS 1.0", 7, "Kestrel:Endpoints:MySni:Sni:a.example.org:SslProtocols"),
             ("SSL 3.0", 8, "Kestrel:Endpoints:MySni:Sni:b.example.org:SslProtocols"),
             ("TLS 1.0", 8, "Kestrel:Endpoints:MySni:Sni:b.example.org:SslProtocols")],
            findings.Select(f => (f.AssetName, f.Line, f.Symbol)));
        Assert.All(findings, f => Assert.Equal(Severity.High, f.Severity));
    }

    [Fact]
    public void Pqc030_kestrel_config_ignores_http_protocols_other_paths_and_strings()
    {
        using var dir = new TempDir();
        dir.Write("appsettings.json", """
            {
              "SslProtocols": [ "Ssl3" ],
              "MyApp": { "SslProtocols": [ "Tls11" ] },
              "Kestrel": {
                "Endpoints": { "Http": { "Url": "http://*:5000", "Protocols": "Http1AndHttp2" } },
                "EndpointDefaults": { "SslProtocols": "Tls11, Tls12" },
                "Certificates": { "Default": { "SslProtocols": [ "Tls11" ] } }
              },
              "Other": { "Kestrel": { "EndpointDefaults": { "SslProtocols": [ "Tls11" ] } } }
            }
            """);
        dir.Write("none.json", """{ "Kestrel": { "EndpointDefaults": { "SslProtocols": [ "None" ] } } }""");

        // A string is not read by Kestrel (only array elements are), so it enables nothing.
        Assert.Empty(Rule(Scan(dir.Path).Findings, "PQC030"));
    }

    [Fact]
    public void Pqc030_kestrel_config_with_byte_order_mark_and_malformed_json()
    {
        using var dir = new TempDir();
        const string settings = """{ "Kestrel": { "EndpointDefaults": { "SslProtocols": [ "Tls11" ] } } }""";
        dir.Write("appsettings.json", [0xEF, 0xBB, 0xBF, .. System.Text.Encoding.UTF8.GetBytes(settings)]);
        dir.Write("broken.json", """
            {
              "Kestrel": { "EndpointDefaults": { "SslProtocols": [ "Tls11" ] } },
              "Jwt": { "Algorithm": "RS256" }
            """);

        var findings = Scan(dir.Path).Findings;
        var tls = Assert.Single(Rule(findings, "PQC030"));
        Assert.Equal("appsettings.json", tls.File);
        Assert.Equal(Position(settings, "\"Tls11\""), (tls.Line, tls.Column)); // the byte order mark is not a column

        // The malformed file is skipped by this pass; the line-based search still reads it.
        var jose = Assert.Single(Rule(findings, "PQC010"));
        Assert.Equal(("broken.json", 3), (jose.File, jose.Line));
    }

    [Fact]
    public void Pqc030_kestrel_config_gets_the_cnsa2_note_and_a_protocol_component()
    {
        using var dir = new TempDir();
        dir.Write("appsettings.json", """{ "Kestrel": { "EndpointDefaults": { "SslProtocols": [ "Tls12" ] } } }""");

        var f = Assert.Single(Rule(Scan(dir.Path, Profile.Cnsa2).Findings, "PQC030"));
        Assert.Equal(
            ["TLS 1.2 cannot negotiate hybrid ML-KEM key exchange (X25519MLKEM768)", "CNSA 2.0: TLS 1.3 with ML-KEM-1024 (X25519MLKEM768 uses ML-KEM-768)"],
            f.Notes);

        var components = JsonNode.Parse(Cbom(Scan(dir.Path)))!["components"]!.AsArray();
        var protocol = Assert.Single(components, c => (string)c!["cryptoProperties"]!["assetType"]! == "protocol")!;
        Assert.Equal("crypto/protocol/tls-1-2", (string)protocol["bom-ref"]!);
        var occurrence = protocol["evidence"]!["occurrences"]![0]!;
        Assert.Equal(("appsettings.json", "Kestrel:EndpointDefaults:SslProtocols"), ((string)occurrence["location"]!, (string)occurrence["symbol"]!));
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
