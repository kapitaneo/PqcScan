using static PqcScan.Tests.TestSupport;

namespace PqcScan.Tests;

/// <summary>--profile nist|cnsa2, the Medium severity, PQC050 (AES) and PQC051 (SHA/HMAC).</summary>
public class ProfileTests
{
    private const string Usings = "using System.Security.Cryptography;\n";

    private static Finding Single(IEnumerable<Finding> findings, string asset) =>
        Assert.Single(findings, f => f.AssetName == asset);

    // ---- nist: unchanged behaviour ----

    [Fact]
    public void Nist_keeps_quantum_safe_parameter_sets_as_info()
    {
        var findings = ScanCode(Usings + "class C { void M() { using var k = MLKem.GenerateKey(MLKemAlgorithm.MLKem768); } }");
        var f = Single(findings, "ML-KEM-768");
        Assert.Equal(Severity.Info, f.Severity);
        Assert.Empty(f.Notes);
    }

    [Fact]
    public void Nist_drops_symmetric_and_hash_findings()
    {
        var findings = ScanCode(Usings + """
            class C
            {
                byte[] M(byte[] d) { var aes = Aes.Create(); aes.KeySize = 128; return SHA256.HashData(d); }
            }
            """);
        Assert.Empty(findings);
    }

    [Fact]
    public void Nist_adds_no_cnsa_notes()
    {
        var findings = ScanCode(Usings + "class C { void M() { using var e = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256); } }");
        Assert.All(findings, f => Assert.Empty(f.Notes));
    }

    // ---- cnsa2: quantum-safe parameter sets ----

    [Theory]
    [InlineData("MLKem512", "ML-KEM-512", "CNSA 2.0 requires ML-KEM-1024")]
    [InlineData("MLKem768", "ML-KEM-768", "CNSA 2.0 requires ML-KEM-1024")]
    public void Cnsa2_ml_kem_below_1024_is_medium(string member, string asset, string note)
    {
        var f = Single(ScanCode(Usings + $"class C {{ void M() {{ using var k = MLKem.GenerateKey(MLKemAlgorithm.{member}); }} }}", Profile.Cnsa2), asset);
        Assert.Equal(Severity.Medium, f.Severity);
        Assert.Equal([note], f.Notes);
    }

    [Theory]
    [InlineData("MLDsa44", "ML-DSA-44")]
    [InlineData("MLDsa65", "ML-DSA-65")]
    public void Cnsa2_ml_dsa_below_87_is_medium(string member, string asset)
    {
        var f = Single(ScanCode(Usings + $"class C {{ void M() {{ using var k = MLDsa.GenerateKey(MLDsaAlgorithm.{member}); }} }}", Profile.Cnsa2), asset);
        Assert.Equal(Severity.Medium, f.Severity);
        Assert.Equal(["CNSA 2.0 requires ML-DSA-87"], f.Notes);
    }

    [Fact]
    public void Cnsa2_ml_kem_1024_and_ml_dsa_87_stay_info()
    {
        var findings = ScanCode(Usings + """
            class C
            {
                void M()
                {
                    using var k = MLKem.GenerateKey(MLKemAlgorithm.MLKem1024);
                    using var s = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
                }
            }
            """, Profile.Cnsa2);
        Assert.Equal(2, findings.Count);
        Assert.All(findings, f => { Assert.Equal(Severity.Info, f.Severity); Assert.Empty(f.Notes); });
    }

    [Fact]
    public void Cnsa2_slh_dsa_is_medium()
    {
        var f = Assert.Single(ScanCode(Usings + "class C { void M() { using var k = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128s); } }", Profile.Cnsa2));
        Assert.Equal(Severity.Medium, f.Severity);
        Assert.Equal(["not in CNSA 2.0: use ML-DSA-87, or LMS/XMSS for firmware signing"], f.Notes);
    }

    [Theory]
    [InlineData("MLKem.GenerateKey(MLKemAlgorithm a)", "ML-KEM", "verify the parameter set: CNSA 2.0 requires ML-KEM-1024")]
    [InlineData("MLDsa.GenerateKey(MLDsaAlgorithm a)", "ML-DSA", "verify the parameter set: CNSA 2.0 requires ML-DSA-87")]
    public void Cnsa2_unknown_parameter_set_is_medium(string signature, string asset, string note)
    {
        // The parameter set arrives as a method parameter, so it cannot be read from code.
        string call = signature.Replace("MLKemAlgorithm a", "a").Replace("MLDsaAlgorithm a", "a");
        string parameterType = signature.Contains("MLKem") ? "MLKemAlgorithm" : "MLDsaAlgorithm";
        var f = Single(ScanCode(Usings + $"class C {{ void M({parameterType} a) {{ using var k = {call}; }} }}", Profile.Cnsa2), asset);
        Assert.Equal(Severity.Medium, f.Severity);
        Assert.Equal([note], f.Notes);
    }

    // ---- cnsa2: notes on quantum-vulnerable algorithms (severity unchanged) ----

    [Fact]
    public void Cnsa2_notes_curves_other_than_p384_and_p521()
    {
        var findings = ScanCode(Usings + """
            class C
            {
                void M()
                {
                    using var a = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
                    using var b = ECDsa.Create(ECCurve.NamedCurves.nistP384);
                    using var c = ECDsa.Create(ECCurve.NamedCurves.nistP521);
                    using var d = ECDiffieHellman.Create();
                }
            }
            """, Profile.Cnsa2);

        var p256 = Single(findings, "ECDH P-256");
        Assert.Equal(Severity.Critical, p256.Severity);
        Assert.Equal(["not CNSA-approved: curve P-256 (only P-384 or P-521 for ECDH/ECDSA)"], p256.Notes);
        Assert.Empty(Single(findings, "ECDSA P-384").Notes);
        Assert.Empty(Single(findings, "ECDSA P-521").Notes);
        Assert.Equal(["CNSA: curve unknown; only P-384 or P-521 are approved for ECDH/ECDSA"], Single(findings, "ECDH").Notes);
    }

    [Fact]
    public void Cnsa2_notes_jose_curves_and_eddsa()
    {
        var findings = ScanCode("""
            class C
            {
                string[] Algs = ["ES256", "ES384", "EdDSA"];
            }
            """, Profile.Cnsa2);

        Assert.Equal(["not CNSA-approved: curve P-256 (only P-384 or P-521 for ECDH/ECDSA)"], Single(findings, "ES256 (JOSE)").Notes);
        Assert.Empty(Single(findings, "ES384 (JOSE)").Notes);
        Assert.Equal(["not CNSA-approved: EdDSA is in neither CNSA 1.0 nor CNSA 2.0"], Single(findings, "EdDSA (JOSE)").Notes);
    }

    [Fact]
    public void Cnsa2_notes_rsa_below_3072()
    {
        var findings = ScanCode(Usings + """
            class C
            {
                void M()
                {
                    using var a = RSA.Create(2048);
                    using var b = RSA.Create(3072);
                }
            }
            """, Profile.Cnsa2);

        var rsa2048 = Single(findings, "RSA-2048");
        Assert.Equal(Severity.High, rsa2048.Severity);
        Assert.Equal(["not CNSA-approved: below the CNSA 1.0 minimum of 3072 bits"], rsa2048.Notes);
        Assert.Empty(Single(findings, "RSA-3072").Notes);
    }

    // ---- PQC050: AES key size ----

    [Theory]
    [InlineData("var a = Aes.Create(); a.KeySize = 128;", "AES-128")]
    [InlineData("var a = new AesCryptoServiceProvider { KeySize = 192 };", "AES-192")]
    public void Pqc050_aes_key_below_256_is_medium_in_cnsa2(string statement, string asset)
    {
        var f = Assert.Single(ScanCode(Usings + $"class C {{ void M() {{ {statement} }} }}", Profile.Cnsa2));
        Assert.Equal("PQC050", f.RuleId);
        Assert.Equal(asset, f.AssetName);
        Assert.Equal(Severity.Medium, f.Severity);
        Assert.Equal(["CNSA 2.0 requires AES-256"], f.Notes);
    }

    [Fact]
    public void Pqc050_aes_256_and_implicit_sizes_are_not_reported()
    {
        var findings = ScanCode(Usings + """
            class C
            {
                void M(byte[] key)
                {
                    var a = Aes.Create();
                    a.KeySize = 256;
                    var b = Aes.Create();
                    b.Key = key;
                }
            }
            """, Profile.Cnsa2);
        Assert.Empty(findings);
    }

    // ---- PQC051: SHA-1, SHA-256 and their HMACs ----

    [Fact]
    public void Pqc051_sha1_and_sha256_are_medium_in_cnsa2()
    {
        var findings = ScanCode(Usings + """
            class C
            {
                void M(byte[] d, byte[] key, RSA rsa)
                {
                    SHA1.HashData(d);
                    using var h = SHA256.Create();
                    rsa.SignData(d, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
                    using var mac = new HMACSHA256(key);
                    HMACSHA1.HashData(key, d);
                }
            }
            """, Profile.Cnsa2).Where(f => f.RuleId == "PQC051").ToList();

        Assert.Equal(["SHA-1", "SHA-256", "SHA-256", "HMAC-SHA256", "HMAC-SHA1"], findings.Select(f => f.AssetName));
        Assert.All(findings, f => Assert.Equal(Severity.Medium, f.Severity));
        Assert.Equal(["digest", "digest", "digest", "tag", "tag"], findings.Select(f => f.Function));
    }

    [Fact]
    public void Pqc051_sha384_and_sha512_are_not_reported()
    {
        var findings = ScanCode(Usings + """
            class C
            {
                void M(byte[] d, byte[] key)
                {
                    SHA384.HashData(d);
                    SHA512.HashData(d);
                    var name = HashAlgorithmName.SHA384;
                    using var mac = new HMACSHA512(key);
                }
            }
            """, Profile.Cnsa2);
        Assert.Empty(findings);
    }

    // ---- --profile and --fail-on medium ----

    [Fact]
    public void Fail_on_medium_counts_only_in_the_profile_that_reports_medium()
    {
        using var dir = new TempDir();
        dir.Write("Kem.cs", Usings + "class C { void M() { using var k = MLKem.GenerateKey(MLKemAlgorithm.MLKem768); } }");

        Assert.Equal(1, Cli.Run([dir.Path, "--no-color", "--profile", "cnsa2", "--fail-on", "medium"]));
        Assert.Equal(0, Cli.Run([dir.Path, "--no-color", "--profile", "nist", "--fail-on", "medium"]));
        Assert.Equal(0, Cli.Run([dir.Path, "--no-color", "--profile", "cnsa2", "--fail-on", "high"]));
    }

    [Fact]
    public void Unknown_profile_is_an_argument_error() =>
        Assert.Equal(2, Cli.Run([".", "--profile", "fips"]));
}
