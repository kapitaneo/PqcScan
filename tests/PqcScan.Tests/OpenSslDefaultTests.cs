using System.Text.Json.Nodes;
using static PqcScan.Tests.TestSupport;

namespace PqcScan.Tests;

/// <summary>
/// --openssl: the default group list of an OpenSSL version, for servers that leave it to the build. RT-03 is from "PQC TLS
/// Key-Exchange Regression Dataset" v2.0.0 by Georgios Feretzakis and Alexandros Papaspyridis, CC BY 4.0,
/// https://zenodo.org/records/24992265: DEFAULT on OpenSSL 3.5.5 (before the fix of CVE-2026-2673) and 3.5.7.
/// </summary>
public class OpenSslDefaultTests
{
    private const string Default35 = "?*X25519MLKEM768 / ?*X25519:?secp256r1 / ?X448:?secp384r1:?secp521r1 / ?ffdhe2048:?ffdhe3072";

    private static ScanResult ScanServer(string directives, string? openSsl, string protocols = "ssl_protocols TLSv1.2 TLSv1.3;")
    {
        using var dir = new TempDir();
        dir.Write("nginx.conf", $"http {{ server {{ listen 443 ssl; server_name a.test; {protocols} {directives} }} }}");
        return new Scanner(new ScanOptions(dir.Path, [], OpenSsl: openSsl is null ? null : OpenSslRelease.Parse(openSsl))).Scan();
    }

    private static Finding KeyExchange(string directives, string? openSsl) =>
        Assert.Single(ScanServer(directives, openSsl).Findings, f => f.Kind == AssetKind.TlsKeyExchange);

    private static List<JsonNode> Components(ScanResult result) =>
        JsonNode.Parse(CbomWriter.Create(result))!["components"]!.AsArray().Select(c => c!).ToList();

    private static string[] Values(JsonNode component, string property) => component["properties"]!.AsArray()
        .Where(p => (string)p!["name"]! == property).Select(p => (string)p!["value"]!).ToArray();

    [Theory]
    [InlineData("ssl_ecdh_curve DEFAULT;", "3.5")] // RT-03
    [InlineData("ssl_ecdh_curve auto;", "3.5")]
    [InlineData("", "3.5")]
    [InlineData("", "3.6")]
    [InlineData("", "3.5.7")]
    [InlineData("", "4.0")]
    [InlineData("", "4.1.1")]
    public void Default_with_a_hybrid_is_inventory(string directives, string version)
    {
        var f = KeyExchange(directives, version);
        Assert.Equal(("PQC104", Severity.Info, false), (f.RuleId, f.Severity, f.Undetermined));
        Assert.Equal($"TLS groups OpenSSL {version} default", f.AssetName);
        Assert.Contains(f.Notes, n => n.StartsWith($"OpenSSL {version} default: ?*X25519MLKEM768", StringComparison.Ordinal));
        Assert.DoesNotContain(f.Notes, n => n.Contains("depends on the OpenSSL build") || n.Contains("not recognised"));
    }

    [Theory]
    [InlineData("3.0")]
    [InlineData("3.4.8")]
    public void Default_before_35_is_classical(string version)
    {
        var result = ScanServer("", version);
        Assert.Equal(("PQC034", Severity.Critical, false), result.Findings.Select(f => (f.RuleId, f.Severity, f.Undetermined)).Single());
        var components = Components(result);
        Assert.Equal(["29", "23", "30", "25", "24"], Values(components[0], "pqc:tls:group"));
        Assert.Equal(["29", "23", "30", "25", "24", "256", "257", "258", "259", "260"], Values(components[1], "pqc:tls:group"));
    }

    [Fact]
    public void Default_keyword_is_not_known_before_35()
    {
        var f = KeyExchange("ssl_ecdh_curve DEFAULT;", "3.4");
        Assert.True(f.Undetermined);
        Assert.Contains("OpenSSL 3.4 does not know the DEFAULT keyword (new in 3.5)", f.Notes);
    }

    [Fact]
    public void Cbom_names_the_version_the_groups_come_from()
    {
        var components = Components(ScanServer("ssl_ecdh_curve DEFAULT;", "3.5"));
        Assert.Equal(["29", "23", "30", "24", "25"], Values(components[0], "pqc:tls:group")); // TLS 1.2
        Assert.Equal(["4588", "29", "23", "30", "24", "25", "256", "257"], Values(components[1], "pqc:tls:group"));
        Assert.Equal(["openssl-default:3.5"], Values(components[1], "pqcscan:tls:groupSource"));
        Assert.Equal(["DEFAULT"], Values(components[1], "pqcscan:tls:groupList")); // as written
        Assert.Equal([Default35], Values(components[1], "pqcscan:tls:opensslDefaultGroupList"));

        components = Components(ScanServer("", "3.5.7"));
        Assert.Empty(Values(components[1], "pqcscan:tls:groupsComplete")); // known now
        Assert.Empty(Values(components[1], "pqcscan:tls:groupList"));
        Assert.Equal(["openssl-default:3.5.7"], Values(components[1], "pqcscan:tls:groupSource"));

        components = Components(ScanServer("", "4.0"));
        Assert.Equal(["4588", "4587", "4590", "29", "23", "30", "24", "25", "41", "256", "257"], Values(components[1], "pqc:tls:group"));
    }

    [Fact]
    public void Written_lists_are_not_touched()
    {
        var component = Components(ScanServer("ssl_ecdh_curve X25519;", "3.5"))[1];
        Assert.Equal(["29"], Values(component, "pqc:tls:group"));
        Assert.Equal(["configuration"], Values(component, "pqcscan:tls:groupSource"));
        Assert.Empty(Values(component, "pqcscan:tls:opensslDefaultGroupList"));
    }

    [Fact]
    public void A_list_that_may_be_set_elsewhere_stays_unknown()
    {
        var f = KeyExchange("include /etc/nginx/tls.conf;", "3.5");
        Assert.True(f.Undetermined);
        Assert.Equal("TLS groups not known", f.AssetName);
    }

    [Theory]
    [InlineData("X25519:DEFAULT", new[] { "X25519,X25519MLKEM768", "secp256r1", "X448,secp384r1,secp521r1", "ffdhe2048,ffdhe3072" })]
    [InlineData("P-521/DEFAULT:-X448:brainpoolP256r1tls13", new[] { "P-521", "X25519MLKEM768", "X25519,secp256r1", "secp384r1", "ffdhe2048,ffdhe3072,brainpoolP256r1tls13" })]
    public void Default_inside_a_list_is_expanded_as_openssl_does(string raw, string[] tuples)
    {
        // Its first tuple joins the current one, and what follows joins its last (gid_cb and tuple_cb in ssl/t1_lib.c).
        var list = TlsGroupList.Parse(raw, Default35);
        Assert.Equal(tuples, list.Tuples.Select(t => string.Join(',', t.Select(e => e.Name))));
        Assert.Equal(raw, list.Raw);
        Assert.True(list.IsComplete);
    }

    [Fact]
    public void Default_with_other_groups_keeps_the_written_list_as_its_name()
    {
        var f = KeyExchange("ssl_ecdh_curve secp521r1:DEFAULT;", "3.5");
        Assert.Equal("secp521r1:DEFAULT", f.Parameter);
        Assert.Contains($"OpenSSL 3.5 default: {Default35}", f.Notes);
    }

    [Theory] // CVE-2026-2673: DEFAULT lost its tuples before 3.5.6 and 3.6.2
    [InlineData("ssl_ecdh_curve DEFAULT;", "3.5.5", true, "this release")] // RT-03 on 3.5.5: accepts the X25519 share
    [InlineData("ssl_ecdh_curve DEFAULT;", "3.6.1", true, "this release")]
    [InlineData("ssl_ecdh_curve DEFAULT;", "3.5.7", false, null)]          // RT-03 on 3.5.7: retries to the hybrid
    [InlineData("ssl_ecdh_curve DEFAULT;", "3.6.2", false, null)]
    [InlineData("ssl_ecdh_curve DEFAULT;", "3.5", false, "releases before 3.5.6")]
    [InlineData("ssl_ecdh_curve DEFAULT;", "4.0", false, null)]
    [InlineData("", "3.5.5", false, null)]                                // only the keyword is affected
    public void Default_keyword_without_tuples_is_noted(string directives, string version, bool acceptsX25519Share, string? note)
    {
        var f = KeyExchange(directives, version);
        Assert.Equal("PQC104", f.RuleId);
        Assert.Equal(acceptsX25519Share, f.Notes.Any(n => n.StartsWith("a client that sends only an X25519 key share", StringComparison.Ordinal)));
        var cve = f.Notes.Where(n => n.Contains("CVE-2026-2673")).ToList();
        if (note is null) Assert.Empty(cve); else Assert.Contains(note, Assert.Single(cve));
    }

    [Fact]
    public void Default_without_a_directive_can_be_changed_by_openssl_cnf()
    {
        const string note = "openssl.cnf or a distribution's patch can change this default";
        Assert.Contains(note, KeyExchange("", "3.5").Notes);
        Assert.Contains(note, KeyExchange("ssl_ecdh_curve auto;", "3.5").Notes);
        Assert.DoesNotContain(note, KeyExchange("ssl_ecdh_curve DEFAULT;", "3.5").Notes);
    }

    [Theory]
    [InlineData("3.0")] [InlineData("3.4")] [InlineData("3.5")] [InlineData("3.6.1")] [InlineData("4.0")] [InlineData("4.1")]
    public void Every_default_list_is_fully_known(string version)
    {
        var release = OpenSslRelease.Parse(version)!;
        var list = TlsGroupList.Parse(release.DefaultGroups);
        Assert.True(list.IsComplete);
        Assert.Equal(version, release.Version);
    }

    [Theory]
    [InlineData("")] [InlineData("3")] [InlineData("1.1.1w")] [InlineData("2.0")] [InlineData("3.7")] [InlineData("3.5.x")] [InlineData("v3.5")] [InlineData("3.5\n")]
    public void Other_versions_are_rejected(string version)
    {
        Assert.Null(OpenSslRelease.Parse(version));
        using var dir = new TempDir();
        Assert.Equal(2, Cli.Run([dir.Path, "--openssl", version]));
    }

    [Fact]
    public void Option_reaches_the_scan()
    {
        using var dir = new TempDir();
        dir.Write("nginx.conf", "http { server { listen 443 ssl; server_name a.test; ssl_protocols TLSv1.3; } }");
        Assert.Equal(1, Cli.Run([dir.Path, "--no-color", "--openssl", "3.0", "--fail-on", "critical"]));
        Assert.Equal(0, Cli.Run([dir.Path, "--no-color", "--openssl", "3.5", "--fail-on", "medium"]));
        Assert.Equal(1, Cli.Run([dir.Path, "--no-color", "--fail-on", "medium"])); // UNKNOWN
        Assert.Equal(2, Cli.Run([dir.Path, "--openssl"]));
    }
}
