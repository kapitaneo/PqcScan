using System.Text.Json.Nodes;
using static PqcScan.Tests.TestSupport;

namespace PqcScan.Tests;

/// <summary>
/// PQC034, PQC104 and PQC030 in nginx configuration. The group lists named KX-*, RT-* and CAL-* are from "PQC TLS
/// Key-Exchange Regression Dataset" v2.0.0 by Georgios Feretzakis and Alexandros Papaspyridis, CC BY 4.0,
/// https://zenodo.org/records/24992265; the configurations around them are written for these tests.
/// </summary>
public class NginxTests
{
    private const string BothVersions = "TLSv1.2 TLSv1.3";

    private static string Config(string? groups, string? protocols = BothVersions, string extra = "") => $$"""
        http {
            server {
                listen 443 ssl;
                server_name app.example.test;
                {{(protocols is null ? "" : $"ssl_protocols {protocols};")}}
                {{(groups is null ? "" : $"ssl_ecdh_curve {groups};")}}
                {{extra}}
            }
        }
        """;

    private static ScanResult ScanConfig(string text, Profile profile = Profile.Nist, string name = "nginx.conf")
    {
        using var dir = new TempDir();
        dir.Write(name, text);
        return Scan(dir.Path, profile);
    }

    /// <summary>The one key exchange finding of a configuration with one server.</summary>
    private static Finding KeyExchange(string? groups, string? protocols = BothVersions, string extra = "") =>
        Assert.Single(ScanConfig(Config(groups, protocols, extra)).Findings, f => f.Kind == AssetKind.TlsKeyExchange);

    private static string Notes(Finding f) => string.Join("\n", f.Notes);

    // ---- key exchange findings ----

    [Theory]
    [InlineData("X25519:prime256v1", BothVersions)]    // KX-01
    [InlineData("prime256v1", "TLSv1.2")]              // CAL-04
    [InlineData("X25519MLKEM768", "TLSv1.2")]          // TLS 1.2 cannot use the hybrid
    [InlineData("DEFAULT", "TLSv1.2")]                 // whatever the build's list holds
    [InlineData(null, "TLSv1.2")]
    [InlineData("X25519", null)]                       // whatever versions are on
    [InlineData("X25519:ffdhe2048:brainpoolP256r1tls13", BothVersions)]
    public void Classical_key_exchange_is_critical(string? groups, string? protocols)
    {
        var f = KeyExchange(groups, protocols);
        Assert.Equal(("PQC034", Severity.Critical, false), (f.RuleId, f.Severity, f.Undetermined));
        Assert.Contains("harvest-now-decrypt-later applies", Notes(f));
    }

    [Theory]
    [InlineData("X25519MLKEM768:X25519:prime256v1", BothVersions)] // KX-02
    [InlineData("X25519MLKEM768/X25519:prime256v1", "TLSv1.3")]    // RT-01
    [InlineData("X25519:X25519MLKEM768:prime256v1", BothVersions)] // KX-03a
    [InlineData("X25519MLKEM768", BothVersions)]                   // KX-04
    public void Hybrid_for_browser_like_clients_is_inventory(string groups, string protocols)
    {
        var f = KeyExchange(groups, protocols);
        Assert.Equal(("PQC104", Severity.Info), (f.RuleId, f.Severity));
        Assert.Equal(groups, f.Parameter);
    }

    [Theory]
    // An earlier tuple decides before the hybrid is looked at, whatever the client prefers.
    [InlineData("X25519/X25519MLKEM768:prime256v1", "X25519", "only clients that do not offer X25519 can get X25519MLKEM768")]              // KX-03
    [InlineData("prime256v1/X25519MLKEM768:X25519", "secp256r1", "only clients that do not offer secp256r1 can get X25519MLKEM768")]        // RT-02
    [InlineData("X25519:P-256/P-384/MLKEM768", "X25519", "only clients that do not offer X25519, secp256r1 or secp384r1 can get MLKEM768")]
    // In the same tuple the client's preference and key shares decide.
    [InlineData("MLKEM768:X25519:prime256v1", "X25519", "clients that prefer MLKEM768 and send a key share for it do get it")]              // KX-05
    [InlineData("SecP256r1MLKEM768:X25519:prime256v1", "X25519", "clients that prefer SecP256r1MLKEM768 and send a key share for it do get it")] // KX-13
    [InlineData("SecP384r1MLKEM1024:X25519:prime256v1", "X25519", "clients that prefer SecP384r1MLKEM1024 and send a key share for it do get it")] // KX-14
    [InlineData("MLKEM1024:X25519:prime256v1", "X25519", "clients that prefer MLKEM1024 and send a key share for it do get it")]            // KX-15
    [InlineData("MLKEM1024:MLKEM768:X25519", "X25519", "clients that prefer MLKEM1024 or MLKEM768 and send a key share for it do get it")]
    // In a tuple of its own the server asks for it.
    [InlineData("MLKEM1024/X25519", "X25519", "clients that offer MLKEM1024 do get it")]
    public void Classical_for_browser_like_clients_is_critical(string groups, string classical, string whoGetsIt)
    {
        var f = KeyExchange(groups, "TLSv1.3");
        Assert.Equal(("PQC034", Severity.Critical, false), (f.RuleId, f.Severity, f.Undetermined));
        Assert.Contains($"still gets the classical {classical}", Notes(f));
        Assert.Contains(whoGetsIt, f.Notes);
        Assert.Contains("harvest-now-decrypt-later applies", Notes(f));
    }

    [Theory]
    [InlineData("MLKEM1024", "TLSv1.3")]             // KX-17
    [InlineData("SecP384r1MLKEM1024", BothVersions)] // KX-16
    public void No_group_in_common_with_browser_like_clients_is_medium(string groups, string protocols)
    {
        var f = KeyExchange(groups, protocols);
        Assert.Equal(("PQC034", Severity.Medium, false), (f.RuleId, f.Severity, f.Undetermined));
        Assert.Contains("has no group in common", Notes(f));
        Assert.DoesNotContain("harvest", Notes(f));
    }

    [Fact]
    public void Classical_outcome_is_listed_as_quantum_vulnerable()
    {
        string report = ConsoleText(ScanConfig(Config("X25519/X25519MLKEM768"))).ReplaceLineEndings("\n");
        Assert.Contains("Quantum-vulnerable cryptography\n  nginx.conf", report);
        Assert.DoesNotContain("Blocks the PQC migration", report);
    }

    [Fact]
    public void Tuples_decide_whether_a_classical_key_share_is_accepted()
    {
        const string note = "a client that sends only an X25519 key share gets classical X25519";
        Assert.Contains(note, Notes(KeyExchange("X25519MLKEM768:X25519:prime256v1")));       // KX-02
        Assert.DoesNotContain(note, Notes(KeyExchange("X25519MLKEM768/X25519:prime256v1"))); // RT-01
    }

    [Fact]
    public void Server_cipher_preference_changes_the_outcome()
    {
        // KX-03a: the classical group comes first in the tuple.
        var f = KeyExchange("X25519:X25519MLKEM768:prime256v1", extra: "ssl_prefer_server_ciphers on;");
        Assert.Equal(("PQC034", Severity.Critical), (f.RuleId, f.Severity));
        Assert.Contains("ssl_prefer_server_ciphers", Notes(f));
        Assert.Contains("clients that send a key share for X25519MLKEM768 and none for X25519 do get it", f.Notes);
        // KX-05: the server's own order already prefers ML-KEM.
        f = KeyExchange("MLKEM768:X25519:prime256v1", extra: "ssl_prefer_server_ciphers on;");
        Assert.Contains("clients that send a key share for MLKEM768 do get it", f.Notes);
    }

    /// <summary>The notes on who gets the hybrid, checked with the selection algorithm.</summary>
    [Theory]
    [InlineData("X25519/X25519MLKEM768:prime256v1", new[] { 4588, 29 }, new[] { 4588 }, false, 29)] // prefers the hybrid, still classical
    [InlineData("X25519/X25519MLKEM768:prime256v1", new[] { 4588, 23 }, new[] { 4588 }, false, 4588)]
    [InlineData("MLKEM768:X25519:prime256v1", new[] { 513, 29 }, new[] { 513, 29 }, false, 513)]
    [InlineData("MLKEM768:X25519:prime256v1", new[] { 513, 29 }, new[] { 29 }, false, 29)]
    [InlineData("MLKEM1024/X25519", new[] { 29, 514 }, new[] { 29 }, false, 514)]
    [InlineData("X25519:X25519MLKEM768", new[] { 4588, 29 }, new[] { 4588, 29 }, true, 29)]
    [InlineData("X25519:X25519MLKEM768", new[] { 4588, 29 }, new[] { 4588 }, true, 4588)]
    [InlineData("MLKEM768:X25519", new[] { 29, 513 }, new[] { 29, 513 }, true, 513)]
    public void Notes_on_who_gets_the_hybrid_hold(string groups, int[] offered, int[] shares, bool serverPreference, int code) =>
        Assert.Equal(code, TlsGroupList.Parse(groups).Negotiate(new TlsClient(offered, shares), serverPreference).Group?.Code);

    [Theory]
    [InlineData("DEFAULT")]
    [InlineData("auto")]
    [InlineData(null)]
    public void Groups_from_the_openssl_build_are_neither_safe_nor_classical(string? groups)
    {
        var result = ScanConfig(Config(groups));
        var f = Assert.Single(result.Findings);
        Assert.Equal(("PQC034", Severity.Medium, true), (f.RuleId, f.Severity, f.Undetermined));
        Assert.Equal("TLS groups set by the OpenSSL build", f.AssetName);
        Assert.DoesNotContain("harvest", Notes(f));

        string report = ConsoleText(result);
        Assert.Contains("UNKNOWN   PQC034", report);
        Assert.Contains("Quantum-vulnerable cryptography\n  none found", report.ReplaceLineEndings("\n"));
        Assert.DoesNotContain("SAFE      PQC034", report);
        Assert.DoesNotContain("Blocks the PQC migration", report);
    }

    [Fact]
    public void Unknown_names_leave_a_classical_list_undetermined()
    {
        var f = KeyExchange("X25519:X25519Kyber768Draft00");
        Assert.Equal((Severity.Medium, true), (f.Severity, f.Undetermined));
        Assert.Contains("group not recognised: X25519Kyber768Draft00", Notes(f));
        Assert.Equal("PQC104", KeyExchange("X25519MLKEM768:notAGroup").RuleId); // the browser's group is known
    }

    [Fact]
    public void Groups_that_may_be_set_elsewhere_are_not_blamed_on_the_build()
    {
        var f = Assert.Single(ScanConfig("server { listen 443 ssl; server_name a.test; ssl_protocols TLSv1.3; }", name: "app.conf").Findings);
        Assert.True(f.Undetermined);
        Assert.Equal("TLS groups not known", f.AssetName);
        Assert.Contains("http block", Notes(f));

        f = KeyExchange(null, extra: "include /etc/nginx/tls.conf;");
        Assert.Equal("TLS groups not known", f.AssetName);
        Assert.Contains("include not read: /etc/nginx/tls.conf", Notes(f));
    }

    [Fact]
    public void Tls12_without_a_classical_group_is_noted() // KX-04: the dataset's TLS 1.2 handshake fails
    {
        string notes = Notes(KeyExchange("X25519MLKEM768"));
        Assert.Contains("TLS 1.2 is on, but the list has no group for it: it could only use a key exchange without ECDHE", notes);
        Assert.Contains("with an ECDSA certificate it cannot complete", notes);
        Assert.Contains("TLS 1.1 and TLS 1.2 are on, but the list has no group for them", Notes(KeyExchange("X25519MLKEM768", "TLSv1.1 TLSv1.2 TLSv1.3")));
        Assert.Contains("TLS 1.2 is on, but", Notes(KeyExchange("X25519MLKEM768", "TLSv1.2")));
        Assert.DoesNotContain("TLS 1.2 is on", Notes(KeyExchange("X25519MLKEM768", "TLSv1.3")));
        Assert.DoesNotContain("TLS 1.2 is on", Notes(KeyExchange("X25519MLKEM768:notAGroup"))); // may be a group for TLS 1.2
    }

    [Fact]
    public void Missing_ssl_protocols_is_noted_and_not_guessed()
    {
        var result = ScanConfig(Config("X25519MLKEM768", protocols: null));
        var f = Assert.Single(result.Findings); // no PQC030
        Assert.Contains("ssl_protocols is not set: TLS 1.3 is on by default only since nginx 1.23.4", Notes(f));
    }

    [Fact]
    public void Another_default_server_s_groups_are_noted()
    {
        var findings = ScanConfig("""
            http {
                ssl_protocols TLSv1.3;
                server { listen 443 ssl; server_name first.test; ssl_ecdh_curve X25519; }
                server { listen 443 ssl; server_name second.test; ssl_ecdh_curve X25519MLKEM768; }
            }
            """).Findings;
        const string note = "OpenSSL may use the group list of the default server (first.test: X25519)";
        Assert.Equal([false, true], findings.Select(f => Notes(f).Contains(note)));
    }

    [Fact]
    public void Servers_that_share_a_directive_and_a_verdict_are_one_finding()
    {
        var findings = ScanConfig("""
            http {
                ssl_ecdh_curve X25519;
                ssl_protocols TLSv1.1 TLSv1.2;
                server { listen 443 ssl; listen [::]:443 ssl; server_name a.test b.test; }
                server { listen 8443 ssl; server_name c.test; }
                server { listen 9443 ssl; server_name d.test; ssl_protocols TLSv1.3; }
            }
            """).Findings;
        // d.test differs: TLS 1.3 only. Its finding is on the same line and must not be lost.
        var exchange = findings.Where(f => f.RuleId == "PQC034").ToList();
        Assert.Equal([["a.test:443", "b.test:443", "c.test:8443"], ["d.test:9443"]], exchange.Select(f => f.Endpoints.Select(e => e.Name).ToArray()));
        Assert.All(exchange, f => Assert.Equal((2, 5), (f.Line, f.Column)));
        Assert.Contains("endpoints: a.test:443, b.test:443, c.test:8443", Notes(exchange[0]));

        var versions = findings.Where(f => f.RuleId == "PQC030").ToList();
        Assert.Equal([("TLS 1.1", Severity.High, 19), ("TLS 1.2", Severity.Medium, 27)], versions.Select(f => (f.AssetName, f.Severity, f.Column)));
    }

    [Fact]
    public void Tls13_together_with_tls12_is_no_pqc030() =>
        Assert.DoesNotContain(ScanConfig(Config("X25519")).Findings, f => f.RuleId == "PQC030");

    [Fact]
    public void Other_conf_files_have_no_findings_and_are_not_counted()
    {
        var result = ScanConfig("[tls]\nssl_ecdh_curve = X25519\nserver = a.test:443\nssl_protocols = TLSv1.2\n", name: "app.conf");
        Assert.Empty(result.Findings);
        Assert.Equal(0, result.NginxFiles);
        Assert.DoesNotContain("nginx", ConsoleText(result));
        Assert.Equal(1, ScanConfig(Config("X25519")).NginxFiles);
        Assert.Contains("(0 C# files, 0 JSON files, 1 nginx config file)", ConsoleText(ScanConfig(Config("X25519"))));
    }

    [Fact]
    public void Report_shows_only_the_directive()
    {
        var result = ScanConfig("http { server { listen 443 ssl; proxy_set_header Authorization \"Basic c2VjcmV0\"; ssl_ecdh_curve X25519; } }");
        Assert.DoesNotContain("c2VjcmV0", ConsoleText(result) + JsonText(CbomWriter.Create(result)) + JsonText(SarifWriter.Create(result)));
        Assert.Contains("ssl_ecdh_curve X25519;", ConsoleText(result));
    }

    // ---- profiles ----

    [Fact]
    public void Cnsa2_does_not_judge_the_groups_yet()
    {
        var result = ScanConfig(Config("X25519MLKEM768/X25519"), Profile.Cnsa2);
        var f = Assert.Single(result.Findings);
        Assert.Equal(Severity.Info, f.Severity);
        Assert.Contains("not judged against CNSA 2.0 yet", Notes(f));
        // Not "ready": X25519MLKEM768 uses ML-KEM-768.
        Assert.Matches(@"Key establishment +ML-KEM-1024 +none found", ConsoleText(result));
    }

    // ---- SARIF ----

    [Fact]
    public void Sarif_names_the_endpoints_and_leaves_out_the_inventory()
    {
        var run = JsonNode.Parse(SarifWriter.Create(ScanConfig(Config("X25519")), null))!["runs"]![0]!;
        var result = Assert.Single(run["results"]!.AsArray())!;
        Assert.Equal(("PQC034", "error"), ((string)result["ruleId"]!, (string)result["level"]!));
        Assert.StartsWith("TLS groups X25519 (ssl_ecdh_curve): ", (string)result["message"]!["text"]!);
        Assert.Contains("app.example.test:443", (string)result["message"]!["text"]!);
        var region = result["locations"]![0]!["physicalLocation"]!["region"]!;
        Assert.Equal((6, 9, 6, 30), ((int)region["startLine"]!, (int)region["startColumn"]!, (int)region["endLine"]!, (int)region["endColumn"]!));

        run = JsonNode.Parse(SarifWriter.Create(ScanConfig(Config("X25519MLKEM768")), null))!["runs"]![0]!;
        Assert.Empty(run["results"]!.AsArray());
    }
}
