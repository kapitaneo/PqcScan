using static PqcScan.Tests.TestSupport;

namespace PqcScan.Tests;

/// <summary>Key sizes and curves read from code: KeySize set after the key is created, and ECCurve.CreateFrom* curves.</summary>
public class ParameterTests
{
    private const string Usings = "using System.Security.Cryptography;\n";

    private static List<(string Asset, int Line)> Assets(IEnumerable<Finding> findings) =>
        findings.Select(f => (f.AssetName, f.Line)).ToList();

    // ---- KeySize set after Create (PQC001-PQC004) ----

    [Fact]
    public void KeySize_assigned_to_a_local_sizes_the_create_call_and_later_calls()
    {
        var findings = ScanCode(Usings + """
            class C
            {
                byte[] Sign(byte[] data)
                {
                    using RSA rsa = RSA.Create();
                    rsa.KeySize = 1024;
                    return rsa.SignData(data, HashAlgorithmName.SHA384, RSASignaturePadding.Pss);
                }
            }
            """);
        Assert.Equal([("RSA-1024", 6), ("RSA-1024", 8)], Assets(findings));
    }

    [Fact]
    public void KeySize_set_in_a_constructor_sizes_fields_and_properties_used_elsewhere()
    {
        var findings = ScanCode(Usings + """
            class Signer
            {
                private readonly RSA _rsa = RSA.Create();
                private DSA Dsa { get; } = DSA.Create();
                public Signer()
                {
                    _rsa.KeySize = 3072;
                    this.Dsa.KeySize = 2048;
                }
                public byte[] Sign(byte[] d) => _rsa.SignData(d, HashAlgorithmName.SHA384, RSASignaturePadding.Pss);
                public byte[] SignDsa(byte[] d) => Dsa.SignData(d, HashAlgorithmName.SHA384);
            }
            """);
        Assert.Equal([("RSA-3072", 4), ("DSA-2048", 5), ("RSA-3072", 11), ("DSA-2048", 12)], Assets(findings));
    }

    [Fact]
    public void KeySize_set_in_another_file_of_a_partial_class()
    {
        using var dir = new TempDir();
        dir.Write("Keys.cs", Usings + """
            partial class Keys
            {
                private readonly ECDsa _ecdsa = ECDsa.Create();
                public byte[] Sign(byte[] d) => _ecdsa.SignData(d, HashAlgorithmName.SHA384);
            }
            """);
        dir.Write("Keys.Init.cs", """
            partial class Keys
            {
                public void Init() => _ecdsa.KeySize = 384;
            }
            """);

        Assert.Equal([("ECDSA P-384", 4), ("ECDSA P-384", 5)], Assets(Scan(dir.Path).Findings));
    }

    [Theory]
    [InlineData("new RSACng { KeySize = 1024 }", "RSA-1024")]
    [InlineData("new RSACryptoServiceProvider { KeySize = 2048 }", "RSA-2048")]
    [InlineData("new DSACryptoServiceProvider { KeySize = 1024 }", "DSA-1024")]
    [InlineData("new ECDsaCng { KeySize = 521 }", "ECDSA P-521")]
    [InlineData("new ECDiffieHellmanCng { KeySize = 256 }", "ECDH P-256")]
    public void KeySize_in_an_object_initializer(string creation, string asset)
    {
        var f = Assert.Single(ScanCode(Usings + $"class C {{ object M() => {creation}; }}"));
        Assert.Equal(asset, f.AssetName);
    }

    [Fact]
    public void KeySize_in_an_object_initializer_sizes_calls_through_the_variable()
    {
        var findings = ScanCode(Usings + """
            class C
            {
                byte[] M(byte[] d)
                {
                    var rsa = new RSACryptoServiceProvider { KeySize = 1024 };
                    return rsa.Encrypt(d, RSAEncryptionPadding.OaepSHA256);
                }
            }
            """);
        Assert.Equal([("RSA-1024", 6), ("RSA-1024", 7)], Assets(findings));
    }

    [Fact]
    public void KeySize_in_top_level_statements()
    {
        var findings = ScanCode(Usings + """
            using RSA rsa = RSA.Create();
            rsa.KeySize = 1024;
            var signature = rsa.SignData([1, 2, 3], HashAlgorithmName.SHA384, RSASignaturePadding.Pss);
            """);
        Assert.Equal([("RSA-1024", 2), ("RSA-1024", 4)], Assets(findings));
    }

    [Fact]
    public void KeySize_stays_unknown_when_ambiguous_or_not_a_constant()
    {
        var findings = ScanCode(Usings + """
            class C
            {
                void M(int bits)
                {
                    using var a = RSA.Create();
                    a.KeySize = 2048;
                    a.KeySize = 4096;         // two different sizes: not guessed
                    using var b = RSA.Create();
                    b.KeySize = bits;         // not a constant
                    using var c = RSA.Create();
                    using var d = RSA.Create();
                    d.KeySize = 1024;         // d's size, not c's
                    using var e = ECDsa.Create();
                    e.KeySize = 255;          // not a curve size
                    using var f = RSA.Create();
                    f.KeySize = 3072;
                    f.KeySize = 3072;         // the same size twice is still one size
                }
            }
            """);
        Assert.Equal(["RSA", "RSA", "RSA", "RSA-1024", "ECDSA", "RSA-3072"], findings.Select(f => f.AssetName));
    }

    // ---- Curves from ECCurve.CreateFrom* (PQC002, PQC003) ----

    [Theory]
    [InlineData("""ECCurve.CreateFromFriendlyName("nistP384")""", "ECDSA P-384")]
    [InlineData("""ECCurve.CreateFromFriendlyName("ECDSA_P384")""", "ECDSA P-384")]
    [InlineData("""ECCurve.CreateFromFriendlyName("secp384r1")""", "ECDSA P-384")]
    [InlineData("""ECCurve.CreateFromFriendlyName("SECP521R1")""", "ECDSA P-521")]
    [InlineData("""ECCurve.CreateFromFriendlyName("prime256v1")""", "ECDSA P-256")]
    [InlineData("""ECCurve.CreateFromFriendlyName("ECDH_P256")""", "ECDSA P-256")]
    [InlineData("""ECCurve.CreateFromValue("1.2.840.10045.3.1.7")""", "ECDSA P-256")]
    [InlineData("""ECCurve.CreateFromOid(new Oid("1.3.132.0.35"))""", "ECDSA P-521")]
    [InlineData("""ECCurve.CreateFromOid(new Oid("secp256r1"))""", "ECDSA P-256")]
    [InlineData("""ECCurve.CreateFromOid(Oid.FromFriendlyName("ECDSA_P256", OidGroup.All))""", "ECDSA P-256")]
    [InlineData("""ECCurve.CreateFromOid(Oid.FromOidValue("1.3.132.0.34", OidGroup.PublicKeyAlgorithm))""", "ECDSA P-384")]
    [InlineData("""ECCurve.CreateFromFriendlyName("brainpoolP256r1")""", "ECDSA brainpoolP256r1")]
    [InlineData("""ECCurve.CreateFromValue("1.3.36.3.3.2.8.1.1.11")""", "ECDSA brainpoolP384r1")]
    public void Curve_from_ECCurve_CreateFrom(string curve, string asset)
    {
        var f = Assert.Single(ScanCode(Usings + $"class C {{ ECDsa M() => ECDsa.Create({curve}); }}"));
        Assert.Equal(asset, f.AssetName);
    }

    [Fact]
    public void Curve_through_a_variable_or_constant_and_for_ecdh()
    {
        var findings = ScanCode(Usings + """
            class C
            {
                byte[] M(ECDiffieHellmanPublicKey peer)
                {
                    var curve = ECCurve.CreateFromFriendlyName("ECDH_P384");
                    using var ecdh = ECDiffieHellman.Create(curve);
                    return ecdh.DeriveKeyMaterial(peer);
                }
                ECDsa N() { ECCurve c = ECCurve.CreateFromValue("1.3.132.0.35"); return new ECDsaCng(c); }
                const string Name = "secp256r1";
                ECDsa O() => ECDsa.Create(ECCurve.CreateFromFriendlyName(Name));
            }
            """);
        Assert.Equal([("ECDH P-384", 7), ("ECDH P-384", 8), ("ECDSA P-521", 10), ("ECDSA P-256", 12)], Assets(findings));
    }

    [Fact]
    public void Curve_by_name_when_the_crypto_namespace_does_not_resolve()
    {
        var f = Assert.Single(ScanCode("""class C { object M() => ECDsa.Create(ECCurve.CreateFromFriendlyName("secp384r1")); }"""));
        Assert.Equal("ECDSA P-384", f.AssetName);
    }

    [Fact]
    public void Curve_name_that_is_not_a_constant_stays_unknown()
    {
        var findings = ScanCode(Usings + """
            namespace MyApp
            {
                static class ECCurveNames { public static ECCurve CreateFromFriendlyName(string name) => ECCurve.NamedCurves.nistP256; }
                class C
                {
                    string CurveName { get; set; } = "nistP384";       // from configuration: not a constant
                    ECDsa M(string name) => ECDsa.Create(ECCurve.CreateFromFriendlyName(name));
                    ECDsa N() => ECDsa.Create(ECCurve.CreateFromFriendlyName(CurveName));
                    ECDsa O() => ECDsa.Create(ECCurve.CreateFromOid(new Oid(CurveName)));
                    ECDsa P() => ECDsa.Create(ECCurveNames.CreateFromFriendlyName("nistP384")); // not ECCurve
                }
            }
            """);
        Assert.Equal(["ECDSA", "ECDSA", "ECDSA", "ECDSA"], findings.Select(f => f.AssetName));
    }
}
