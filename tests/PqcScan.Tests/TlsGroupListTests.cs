namespace PqcScan.Tests;

/// <summary>
/// OpenSSL group lists: names, tuples, prefixes, and what a client gets from them. The lists named KX-*, RT-*, PV-* and
/// CAL-* and their measured outcomes are from "PQC TLS Key-Exchange Regression Dataset" v2.0.0 by Georgios Feretzakis
/// and Alexandros Papaspyridis, CC BY 4.0, https://zenodo.org/records/24992265.
/// </summary>
public class TlsGroupListTests
{
    [Theory]
    [InlineData("X25519", 29)]
    [InlineData("x25519", 29)] // case-insensitive since OpenSSL 3.5
    [InlineData("X448", 30)]
    [InlineData("secp256r1", 23)]
    [InlineData("prime256v1", 23)]
    [InlineData("P-256", 23)]
    [InlineData("secp384r1", 24)]
    [InlineData("P-384", 24)]
    [InlineData("secp521r1", 25)]
    [InlineData("P-521", 25)]
    [InlineData("MLKEM512", 512)]
    [InlineData("MLKEM768", 513)]
    [InlineData("MLKEM1024", 514)]
    [InlineData("SecP256r1MLKEM768", 4587)]
    [InlineData("X25519MLKEM768", 4588)]
    [InlineData("SecP384r1MLKEM1024", 4589)]
    [InlineData("ffdhe2048", 256)]
    [InlineData("ffdhe8192", 260)]
    [InlineData("brainpoolP256r1", 26)]
    [InlineData("brainpoolP256r1tls13", 31)]
    [InlineData("curveSM2", 41)]
    [InlineData("curveSM2MLKEM768", 4590)]
    public void Names_map_to_iana_codes(string name, int code) =>
        Assert.Equal(code, Assert.Single(TlsGroupList.Parse(name).Entries).Group?.Code);

    [Fact]
    public void Unknown_names_are_kept_without_a_code()
    {
        var list = TlsGroupList.Parse("X25519:notAGroup");
        Assert.Equal(["notAGroup"], list.Unrecognised);
        Assert.Null(list.Entries[1].Group);
        Assert.False(list.IsComplete);
    }

    [Fact]
    public void Order_and_tuples_are_kept()
    {
        var list = TlsGroupList.Parse("X25519MLKEM768 / X25519:prime256v1");
        Assert.Equal("X25519MLKEM768 / X25519:prime256v1", list.Raw);
        Assert.Equal([["X25519MLKEM768"], ["X25519", "prime256v1"]], list.Tuples.Select(t => t.Select(e => e.Name).ToArray()));
        Assert.True(list.IsComplete);
    }

    [Fact]
    public void Prefixes()
    {
        // '*' only matters to clients, '?' skips a group the build lacks, '-' removes a group listed before it.
        var list = TlsGroupList.Parse("*X25519MLKEM768:?*X25519/P-256:P-384:-secp256r1");
        Assert.Equal([["X25519MLKEM768", "X25519"], ["P-384"]], list.Tuples.Select(t => t.Select(e => e.Name).ToArray()));
        Assert.Equal([false, true, false], list.Entries.Select(e => e.Optional));

        Assert.Equal(["X25519"], TlsGroupList.Parse("P-256/X25519:-P-256").Tuples.Single().Select(e => e.Name)); // the emptied tuple goes
        Assert.Equal(["P-256", "X25519"], TlsGroupList.Parse("P-256:X25519:prime256v1").Entries.Select(e => e.Name)); // a duplicate is ignored
    }

    [Theory]
    [InlineData("DEFAULT")]
    [InlineData("default")]
    [InlineData("*DEFAULT")]
    [InlineData("X25519:DEFAULT")]
    public void Default_is_the_openssl_build_s_list(string raw)
    {
        var list = TlsGroupList.Parse(raw);
        Assert.True(list.UsesBuildDefault);
        Assert.False(list.IsComplete);
        Assert.Empty(list.Unrecognised);
        Assert.False(list.HasQuantumSafe); // not invented from what a known build has
    }

    /// <summary>browser_like_outcome of the dataset's ground truth (profile P1): X25519MLKEM768 and X25519 key shares.</summary>
    [Theory]
    [InlineData("X25519:prime256v1", 29)]                             // KX-01
    [InlineData("X25519MLKEM768:X25519:prime256v1", 4588)]            // KX-02
    [InlineData("X25519/X25519MLKEM768:prime256v1", 29)]              // KX-03
    [InlineData("X25519:X25519MLKEM768:prime256v1", 4588)]            // KX-03a
    [InlineData("X25519MLKEM768", 4588)]                              // KX-04
    [InlineData("MLKEM768:X25519:prime256v1", 29)]                    // KX-05
    [InlineData("SecP256r1MLKEM768:X25519:prime256v1", 29)]           // KX-13
    [InlineData("SecP384r1MLKEM1024:X25519:prime256v1", 29)]          // KX-14
    [InlineData("MLKEM1024:X25519:prime256v1", 29)]                   // KX-15
    [InlineData("SecP384r1MLKEM1024", null)]                          // KX-16
    [InlineData("MLKEM1024", null)]                                   // KX-17
    [InlineData("X25519MLKEM768/X25519:prime256v1", 4588)]            // RT-01
    [InlineData("prime256v1/X25519MLKEM768:X25519", 23)]              // RT-02: P-256 after a retry
    public void Browser_like_client_gets_what_the_dataset_measured(string raw, int? code)
    {
        var (known, group) = TlsGroupList.Parse(raw).Negotiate(TlsClient.Browser, serverPreference: false);
        Assert.True(known);
        Assert.Equal(code, group?.Code);
    }

    [Fact]
    public void Browsers_also_offer_p384() // CAL-02 is unscored; the dataset's P1 offers no P-384, browsers do
    {
        var list = TlsGroupList.Parse("secp384r1/MLKEM1024:X25519MLKEM768:X25519:prime256v1");
        Assert.Equal(24, list.Negotiate(TlsClient.Browser, serverPreference: false).Group?.Code);
    }

    /// <summary>retry_behaviour of the ground truth (profile P3): both groups offered, a key share for X25519 only.</summary>
    [Theory]
    [InlineData("X25519MLKEM768:X25519:prime256v1", 29)]   // KX-02: accepts_classical_share
    [InlineData("X25519/X25519MLKEM768:prime256v1", 29)]   // KX-03
    [InlineData("X25519:X25519MLKEM768:prime256v1", 29)]   // KX-03a
    [InlineData("prime256v1/X25519MLKEM768:X25519", 29)]   // RT-02
    [InlineData("X25519MLKEM768", 4588)]                   // KX-04: retries_to_hybrid
    [InlineData("X25519MLKEM768/X25519:prime256v1", 4588)] // RT-01
    public void Client_with_an_x25519_share_only_gets_what_the_dataset_measured(string raw, int code) =>
        Assert.Equal(code, TlsGroupList.Parse(raw).Negotiate(TlsClient.X25519ShareOnly, serverPreference: false).Group?.Code);

    [Fact]
    public void Server_preference_uses_the_order_within_a_tuple()
    {
        // KX-03a with ssl_prefer_server_ciphers on: by the algorithm in SSL_CTX_set1_groups_list(3); not measured in the dataset.
        var list = TlsGroupList.Parse("X25519:X25519MLKEM768:prime256v1");
        Assert.Equal(29, list.Negotiate(TlsClient.Browser, serverPreference: true).Group?.Code);
        Assert.Equal(4588, list.Negotiate(TlsClient.Browser, serverPreference: false).Group?.Code);
    }

    [Theory]
    [InlineData("DEFAULT", false)]
    [InlineData("X25519:DEFAULT", false)]        // the default's first tuple joins X25519's
    [InlineData("X25519/DEFAULT", true)]         // decided in the first tuple
    [InlineData("X25519MLKEM768:DEFAULT", true)] // the client's first share is in the first tuple
    public void Outcome_is_unknown_when_it_depends_on_the_build(string raw, bool known) =>
        Assert.Equal(known, TlsGroupList.Parse(raw).Negotiate(TlsClient.Browser, serverPreference: false).Known);
}
