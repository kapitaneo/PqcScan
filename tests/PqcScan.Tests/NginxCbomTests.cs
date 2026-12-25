using System.Text.Json.Nodes;
using static PqcScan.Tests.TestSupport;

namespace PqcScan.Tests;

/// <summary>
/// TLS endpoints in the CBOM. The component shape (name "host:port", protocolProperties type and version, one pqc:tls:group
/// property per group with its decimal code) follows the reference CBOMs of "PQC TLS Key-Exchange Regression Dataset"
/// v2.0.0 by Georgios Feretzakis and Alexandros Papaspyridis, CC BY 4.0, https://zenodo.org/records/24992265,
/// as do the group lists named KX-*.
/// </summary>
public class NginxCbomTests
{
    private static List<JsonNode> Protocols(string servers, params (string Path, string Text)[] more)
    {
        using var dir = new TempDir();
        dir.Write("nginx.conf", $"http {{\n{servers}\n}}");
        foreach (var (path, text) in more) dir.Write(path, text);
        var components = JsonNode.Parse(CbomWriter.Create(Scan(dir.Path)))!["components"]!.AsArray();
        Assert.Equal(components.Count, components.Select(c => (string)c!["bom-ref"]!).Distinct().Count());
        Assert.All(components, c => Assert.Equal("protocol", (string)c!["cryptoProperties"]!["assetType"]!));
        return components.Select(c => c!).ToList();
    }

    private static string Server(string name, string directives) => $"server {{ listen 443 ssl; server_name {name}; {directives} }}";

    private static string? Version(JsonNode component) => (string?)component["cryptoProperties"]!["protocolProperties"]!["version"];

    private static string[] Values(JsonNode component, string property) => component["properties"]!.AsArray()
        .Where(p => (string)p!["name"]! == property).Select(p => (string)p!["value"]!).ToArray();

    [Fact]
    public void One_component_per_endpoint_and_version_with_decimal_group_codes() // KX-02
    {
        var components = Protocols(Server("kx02.test", "ssl_protocols TLSv1.2 TLSv1.3; ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;"));
        Assert.Equal(["kx02.test:443", "kx02.test:443"], components.Select(c => (string)c["name"]!));
        Assert.All(components, c => Assert.Equal("tls", (string)c["cryptoProperties"]!["protocolProperties"]!["type"]!));
        Assert.Equal(["1.2", "1.3"], components.Select(Version));
        Assert.Equal(["29", "23"], Values(components[0], "pqc:tls:group")); // hybrid groups exist only in TLS 1.3
        Assert.Equal(["4588", "29", "23"], Values(components[1], "pqc:tls:group"));
        Assert.Equal("crypto/protocol/kx02.test:443/tls/1.3", (string)components[1]["bom-ref"]!);
    }

    [Fact]
    public void Raw_list_keeps_order_and_tuples() // KX-03
    {
        var component = Assert.Single(Protocols(Server("kx03.test", "ssl_protocols TLSv1.3; ssl_ecdh_curve X25519/X25519MLKEM768:prime256v1;")));
        Assert.Equal(["X25519/X25519MLKEM768:prime256v1"], Values(component, "pqcscan:tls:groupList"));
        Assert.Equal(["PQC034"], Values(component, "pqcscan:rule"));
    }

    [Theory]
    [InlineData("X25519", "TLSv1.2 TLSv1.3")]
    [InlineData("X25519MLKEM768", "TLSv1.3")]
    [InlineData("DEFAULT", "TLSv1.3")]
    public void Absence_is_never_claimed_as_observed(string groups, string protocols) =>
        Assert.All(Protocols(Server("a.test", $"ssl_protocols {protocols}; ssl_ecdh_curve {groups};")),
            c => Assert.DoesNotContain("observed-absent", c.ToJsonString()));

    [Theory]
    [InlineData("ssl_ecdh_curve DEFAULT;", "DEFAULT")]
    [InlineData("ssl_ecdh_curve auto;", null)]
    [InlineData("", null)]
    public void Openssl_build_list_is_not_invented(string directive, string? raw)
    {
        var component = Assert.Single(Protocols(Server("a.test", "ssl_protocols TLSv1.3; " + directive)));
        Assert.Empty(Values(component, "pqc:tls:group"));
        Assert.Equal(["openssl-build"], Values(component, "pqcscan:tls:groupSource"));
        Assert.Equal(raw is null ? [] : [raw], Values(component, "pqcscan:tls:groupList"));
        Assert.Empty(Values(component, "pqcscan:quantumStatus"));
    }

    [Fact]
    public void Unknown_names_have_no_group_property()
    {
        var component = Assert.Single(Protocols(Server("a.test", "ssl_protocols TLSv1.3; ssl_ecdh_curve X25519:notAGroup;")));
        Assert.Equal(["29"], Values(component, "pqc:tls:group"));
        Assert.Equal(["notAGroup"], Values(component, "pqcscan:tls:unrecognisedGroup"));
    }

    [Theory]
    [InlineData("ssl_ecdh_curve X25519:notAGroup;", true)] // or it reads as a complete classical list
    [InlineData("ssl_ecdh_curve X25519:DEFAULT;", true)]
    [InlineData("ssl_ecdh_curve DEFAULT;", true)]
    [InlineData("", true)]
    [InlineData("include /etc/nginx/tls.conf;", true)]
    [InlineData("ssl_ecdh_curve X25519:prime256v1;", false)]
    public void Group_lists_that_are_not_fully_known_are_marked(string directive, bool marked) =>
        Assert.All(Protocols(Server("a.test", "ssl_protocols TLSv1.2 TLSv1.3; " + directive)),
            c => Assert.Equal(marked ? ["false"] : [], Values(c, "pqcscan:tls:groupsComplete")));

    [Fact]
    public void Versions_that_are_not_set_are_left_out()
    {
        var component = Assert.Single(Protocols(Server("a.test", "ssl_ecdh_curve X25519;")));
        Assert.False(component["cryptoProperties"]!["protocolProperties"]!.AsObject().ContainsKey("version"));
        Assert.Equal("crypto/protocol/a.test:443/tls", (string)component["bom-ref"]!);
    }

    [Fact]
    public void Old_versions_are_reported_on_the_endpoint_only()
    {
        var components = Protocols(Server("a.test", "ssl_protocols SSLv3 TLSv1.1 TLSv1.3; ssl_ecdh_curve X25519;"));
        Assert.All(components, c => Assert.Equal("a.test:443", (string)c["name"]!)); // no separate "TLS 1.1" component
        Assert.Equal(["3.0", "1.1", "1.3"], components.Select(Version));
        Assert.Equal("other", (string)components[0]["cryptoProperties"]!["protocolProperties"]!["type"]!); // as for SslProtocols.Ssl3
        Assert.Equal([["PQC030"], ["PQC030"], ["PQC034"]], components.Select(c => Values(c, "pqcscan:rule")));
        var occurrence = components[1]["evidence"]!["occurrences"]![0]!;
        Assert.Equal(("nginx.conf", 2, "ssl_protocols"), ((string)occurrence["location"]!, (int)occurrence["line"]!, (string)occurrence["symbol"]!));
    }

    [Fact]
    public void Versions_the_list_has_no_group_for_are_not_listed_as_enabled() // KX-04, KX-16: the TLS 1.2 handshake fails
    {
        var component = Assert.Single(Protocols(Server("a.test", "ssl_protocols TLSv1.1 TLSv1.2 TLSv1.3; ssl_ecdh_curve X25519MLKEM768;")));
        Assert.Equal("1.3", Version(component));
        Assert.StartsWith("TLS 1.1 and TLS 1.2 are on, but the list has no group for them", Assert.Single(Values(component, "pqcscan:tls:note")));
    }

    [Fact]
    public void An_endpoint_without_a_usable_version_stays_in_the_inventory()
    {
        var component = Assert.Single(Protocols(Server("a.test", "ssl_protocols TLSv1.2; ssl_ecdh_curve X25519MLKEM768;")));
        Assert.Null(Version(component));
        Assert.Empty(Values(component, "pqc:tls:group"));
        Assert.Equal(["X25519MLKEM768"], Values(component, "pqcscan:tls:groupList"));
        Assert.Equal(["PQC030", "PQC034"], Values(component, "pqcscan:rule"));
        Assert.Single(Values(component, "pqcscan:tls:note"));
    }

    [Theory]
    [InlineData("ssl_ecdh_curve X25519MLKEM768:notAGroup;")] // it may be a group for TLS 1.2
    [InlineData("ssl_ecdh_curve DEFAULT;")]
    [InlineData("")]
    public void Tls12_stays_when_the_list_is_not_fully_known(string groups)
    {
        var components = Protocols(Server("a.test", "ssl_protocols TLSv1.2 TLSv1.3; " + groups));
        Assert.Equal(["1.2", "1.3"], components.Select(Version));
        Assert.All(components, c => Assert.Empty(Values(c, "pqcscan:tls:note")));
    }

    [Fact]
    public void Versions_from_code_keep_their_own_component()
    {
        using var dir = new TempDir();
        dir.Write("nginx.conf", $"http {{ {Server("a.test", "ssl_protocols TLSv1.2; ssl_ecdh_curve X25519;")} }}");
        dir.Write("appsettings.json", """{ "Kestrel": { "EndpointDefaults": { "SslProtocols": [ "Tls12" ] } } }""");
        var names = JsonNode.Parse(CbomWriter.Create(Scan(dir.Path)))!["components"]!.AsArray().Select(c => (string)c!["name"]!);
        Assert.Equal(["TLS 1.2", "a.test:443"], names);
    }

    [Fact]
    public void The_same_endpoint_in_two_configurations_gets_two_refs() // e.g. staging and production files; refs checked in Protocols
    {
        var components = Protocols(Server("a.test", "ssl_protocols TLSv1.3; ssl_ecdh_curve X25519;"),
            ("staging/nginx.conf", $"http {{ {Server("a.test", "ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768;")} }}"));
        Assert.Equal([["29"], ["4588"]], components.Select(c => Values(c, "pqc:tls:group")));
    }
}
