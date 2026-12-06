using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using static PqcScan.Tests.TestSupport;

namespace PqcScan.Tests;

/// <summary>
/// PQC040 (certificates) and PQC041 (private keys). Certificates and keys are generated here, at test time,
/// in a temp folder: the repository holds only the public demo certificate.
/// </summary>
public class CertificateTests
{
    private static readonly DateTimeOffset NotBefore = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset Year2032 = new(2032, 6, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset Year2029 = new(2029, 6, 1, 0, 0, 0, TimeSpan.Zero);

    private static X509Certificate2 RsaCertificate(string subject, DateTimeOffset notAfter, int bits = 2048)
    {
        using var rsa = RSA.Create(bits);
        var request = new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return request.CreateSelfSigned(NotBefore, notAfter);
    }

    private static X509Certificate2 EcCertificate(string subject, ECCurve curve, DateTimeOffset notAfter)
    {
        using var ec = ECDsa.Create(curve);
        var request = new CertificateRequest(subject, ec, HashAlgorithmName.SHA384);
        return request.CreateSelfSigned(NotBefore, notAfter);
    }

    private static IReadOnlyList<Finding> ScanDir(TempDir dir, Profile profile = Profile.Nist) => Scan(dir.Path, profile).Findings;

    // ---- PQC040: certificates ----

    [Fact]
    public void Pqc040_rsa_certificate_in_pem_is_high_and_notes_the_2030_deprecation()
    {
        using var dir = new TempDir();
        using var cert = RsaCertificate("CN=api.example.test", Year2032);
        dir.Write("certs/api.crt", "# issued for tests\n\n" + cert.ExportCertificatePem() + "\n");

        var f = Assert.Single(ScanDir(dir));
        Assert.Equal(("PQC040", Severity.High, AssetKind.Certificate), (f.RuleId, f.Severity, f.Kind));
        Assert.Equal("RSA-2048", f.AssetName);
        Assert.Equal(("certs/api.crt", 3, 1), (f.File, f.Line, f.Column)); // the BEGIN line
        Assert.Equal([Catalog.OutlivesDeprecationNote], f.Notes);
        Assert.Equal("sha256WithRSAEncryption", f.Certificate!.SignatureAlgorithm);
        Assert.Equal(2048, f.Certificate.KeySize);
        Assert.Equal(new DateTimeOffset(2032, 6, 1, 0, 0, 0, TimeSpan.Zero), f.Certificate.NotAfter);
        Assert.Contains("CN=api.example.test", f.Snippet);
    }

    [Theory]
    [InlineData("device.der")]
    [InlineData("device.cer")]
    public void Pqc040_der_ecdsa_certificate_valid_until_2029_has_no_deprecation_note(string fileName)
    {
        using var dir = new TempDir();
        using var cert = EcCertificate("CN=device", ECCurve.NamedCurves.nistP256, Year2029);
        dir.Write(fileName, cert.RawData);

        var f = Assert.Single(ScanDir(dir));
        Assert.Equal(("PQC040", Severity.High), (f.RuleId, f.Severity));
        Assert.Equal("ECDSA P-256", f.AssetName);
        Assert.Equal("ecdsa-with-SHA384", f.Certificate!.SignatureAlgorithm);
        Assert.Equal(Path.GetExtension(fileName).TrimStart('.'), f.Certificate.Extension);
        Assert.Empty(f.Notes);
    }

    [Fact]
    public void Pqc040_cnsa2_notes_a_curve_outside_p384_and_p521()
    {
        using var dir = new TempDir();
        using var p256 = EcCertificate("CN=p256", ECCurve.NamedCurves.nistP256, Year2029);
        using var p384 = EcCertificate("CN=p384", ECCurve.NamedCurves.nistP384, Year2029);
        dir.Write("p256.pem", p256.ExportCertificatePem());
        dir.Write("p384.pem", p384.ExportCertificatePem());

        var findings = ScanDir(dir, Profile.Cnsa2);
        var f256 = Assert.Single(findings, f => f.File == "p256.pem");
        var f384 = Assert.Single(findings, f => f.File == "p384.pem");
        Assert.Equal(["not CNSA-approved: curve P-256 (only P-384 or P-521 for ECDH/ECDSA)"], f256.Notes);
        Assert.Empty(f384.Notes);
        Assert.All(findings, f => Assert.Equal(Severity.High, f.Severity)); // still quantum-vulnerable
    }

    [Fact]
    public void Pqc040_reads_every_certificate_in_a_bundle_and_skips_other_pem_blocks()
    {
        using var dir = new TempDir();
        using var first = RsaCertificate("CN=leaf", Year2029);
        using var second = EcCertificate("CN=intermediate", ECCurve.NamedCurves.nistP384, Year2032);
        using var rsa = RSA.Create(2048);
        string csr = new CertificateRequest("CN=csr", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).CreateSigningRequestPem();
        string publicKey = rsa.ExportSubjectPublicKeyInfoPem();

        string bundle = string.Join("\n", csr, publicKey, first.ExportCertificatePem(), second.ExportCertificatePem()) + "\n";
        dir.Write("chain.pem", bundle);

        var findings = ScanDir(dir);
        Assert.Equal(["RSA-2048", "ECDSA P-384"], findings.Select(f => f.AssetName));
        var lines = bundle.Split('\n');
        Assert.All(findings, f => Assert.Equal("-----BEGIN CERTIFICATE-----", lines[f.Line - 1]));
        Assert.Empty(findings[0].Notes);
        Assert.Equal([Catalog.OutlivesDeprecationNote], findings[1].Notes);
    }

    [Fact]
    public void Pqc040_ignores_files_that_are_not_certificates()
    {
        using var dir = new TempDir();
        dir.Write("random.der", RandomNumberGenerator.GetBytes(300));
        dir.Write("notes.cer", "not a certificate");
        dir.Write("broken.pem", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");

        var result = Scan(dir.Path);
        Assert.Empty(result.Findings);
        Assert.Equal(3, result.CertificateFiles);
    }

    [Fact]
    public void Pqc040_ml_dsa_certificate_is_quantum_safe_inventory()
    {
        Assert.SkipUnless(MLDsa.IsSupported, "ML-DSA is not supported on this platform.");
        using var dir = new TempDir();
        using var key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
#pragma warning disable SYSLIB5006 // ML-DSA certificate requests are marked experimental in .NET 10
        using var cert = new CertificateRequest("CN=pqc", key).CreateSelfSigned(NotBefore, Year2032);
#pragma warning restore SYSLIB5006
        dir.Write("pqc.crt", cert.ExportCertificatePem());

        var nist = Assert.Single(ScanDir(dir));
        Assert.Equal(("ML-DSA-65", Severity.Info), (nist.AssetName, nist.Severity));
        Assert.Empty(nist.Notes);

        var cnsa2 = Assert.Single(ScanDir(dir, Profile.Cnsa2));
        Assert.Equal(Severity.Medium, cnsa2.Severity);
        Assert.Equal(["CNSA 2.0 requires ML-DSA-87"], cnsa2.Notes);
    }

    // ---- PQC041: private keys ----

    [Fact]
    public void Pqc041_private_keys_are_critical_and_their_contents_never_printed()
    {
        using var dir = new TempDir();
        using var rsa = RSA.Create(2048);
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pbe = new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 100_000);
        string openSsh = "-----BEGIN OPENSSH PRIVATE KEY-----\n"
            + Convert.ToBase64String(RandomNumberGenerator.GetBytes(48)) + "\n-----END OPENSSH PRIVATE KEY-----\n";
        // Legacy OpenSSL encryption: RFC 1421 headers inside the block.
        string legacy = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00112233445566778899AABBCCDDEEFF\n\n"
            + Convert.ToBase64String(RandomNumberGenerator.GetBytes(48)) + "\n-----END RSA PRIVATE KEY-----\n";

        var files = new Dictionary<string, string>
        {
            ["keys/pkcs8.pem"] = rsa.ExportPkcs8PrivateKeyPem(),
            ["keys/rsa.pem"] = rsa.ExportRSAPrivateKeyPem(),
            ["keys/ec.pem"] = ec.ExportECPrivateKeyPem(),
            ["keys/encrypted.pem"] = rsa.ExportEncryptedPkcs8PrivateKeyPem("test-only", pbe),
            ["keys/id_ed25519.pem"] = openSsh,
            ["keys/legacy.pem"] = legacy,
        };
        foreach (var (name, content) in files) dir.Write(name, content);

        var result = Scan(dir.Path);
        Assert.Equal(
            ["EC SEC1", "encrypted PKCS#8", "OpenSSH", "RSA PKCS#1", "PKCS#8", "RSA PKCS#1"],
            result.Findings.Select(f => f.Parameter));
        Assert.All(result.Findings, f =>
        {
            Assert.Equal(("PQC041", Severity.Critical, AssetKind.PrivateKey), (f.RuleId, f.Severity, f.Kind));
            Assert.Equal((1, 1), (f.Line, f.Column));
            Assert.Matches("^-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----$", f.Snippet);
        });

        // No line of key material, base64 body or header, appears in any report.
        string console = ConsoleText(result);
        string cbom = JsonText(Cbom(result));
        string sarif = JsonText(SarifWriter.Create(result, null));
        var secretLines = files.Values.SelectMany(c => c.Split('\n'))
            .Select(l => l.Trim())
            .Where(l => l.Length > 0 && !l.StartsWith("-----", StringComparison.Ordinal));
        Assert.All(secretLines, line =>
        {
            Assert.DoesNotContain(line, console);
            Assert.DoesNotContain(line, cbom);
            Assert.DoesNotContain(line, sarif);
        });
    }

    [Fact]
    public void Pqc041_pkcs12_files_are_reported_without_being_opened()
    {
        using var dir = new TempDir();
        using var cert = RsaCertificate("CN=pfx", Year2029);
        dir.Write("server.pfx", cert.Export(X509ContentType.Pkcs12, "test-only"));
        dir.Write("client.p12", RandomNumberGenerator.GetBytes(64)); // not even PKCS#12: never parsed

        var findings = ScanDir(dir);
        Assert.Equal(["client.p12", "server.pfx"], findings.Select(f => f.File));
        Assert.All(findings, f =>
        {
            Assert.Equal(("PQC041", Severity.Critical, "PKCS#12"), (f.RuleId, f.Severity, f.Parameter));
            Assert.Equal("PKCS#12 container (not opened)", f.Snippet);
        });
    }

    [Fact]
    public void Pqc041_and_pqc040_both_report_a_pem_with_certificate_and_key()
    {
        using var dir = new TempDir();
        using var rsa = RSA.Create(2048);
        using var cert = new CertificateRequest("CN=both", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(NotBefore, Year2029);
        dir.Write("both.pem", cert.ExportCertificatePem() + "\n" + rsa.ExportPkcs8PrivateKeyPem() + "\n");

        var findings = ScanDir(dir);
        Assert.Equal(["PQC040", "PQC041"], findings.Select(f => f.RuleId));
        Assert.Equal(1, findings[0].Line);
        Assert.True(findings[1].Line > findings[0].Line);
    }

    // ---- CBOM ----

    [Fact]
    public void Cbom_links_certificate_public_key_signature_and_private_key_components()
    {
        using var dir = new TempDir();
        using var rsa = RSA.Create(3072);
        using var cert = new CertificateRequest("CN=cbom", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(NotBefore, Year2032);
        dir.Write("site.crt", cert.ExportCertificatePem());
        dir.Write("site.key.pem", rsa.ExportPkcs8PrivateKeyPem());

        var bom = JsonNode.Parse(Cbom(Scan(dir.Path)))!;
        var components = bom["components"]!.AsArray().Select(c => c!.AsObject()).ToList();
        var refs = components.Select(c => (string)c["bom-ref"]!).ToList();
        Assert.Equal(refs.Count, refs.Distinct().Count());

        JsonObject ByType(string assetType) =>
            Assert.Single(components, c => (string)c["cryptoProperties"]!["assetType"]! == assetType
                && (assetType != "related-crypto-material" || c["cryptoProperties"]!["relatedCryptoMaterialProperties"]!["type"]!.ToString() == "public-key"));

        var certificate = ByType("certificate")["cryptoProperties"]!["certificateProperties"]!.AsObject();
        Assert.Equal(
            ["subjectName", "issuerName", "notValidBefore", "notValidAfter", "signatureAlgorithmRef", "subjectPublicKeyRef", "certificateFormat", "certificateExtension"],
            certificate.Select(p => p.Key));
        Assert.Equal("2032-06-01T00:00:00Z", (string)certificate["notValidAfter"]!);
        Assert.Equal("X.509", (string)certificate["certificateFormat"]!);

        var signature = Assert.Single(components, c => (string)c["bom-ref"]! == (string)certificate["signatureAlgorithmRef"]!);
        Assert.Equal("sha256WithRSAEncryption", (string)signature["name"]!);
        Assert.Equal("1.2.840.113549.1.1.11", (string)signature["cryptoProperties"]!["oid"]!);

        var publicKey = Assert.Single(components, c => (string)c["bom-ref"]! == (string)certificate["subjectPublicKeyRef"]!);
        var material = publicKey["cryptoProperties"]!["relatedCryptoMaterialProperties"]!;
        Assert.Equal(3072, (int)material["size"]!);
        var algorithm = Assert.Single(components, c => (string)c["bom-ref"]! == (string)material["algorithmRef"]!);
        Assert.Equal("RSA-3072", (string)algorithm["name"]!);

        var privateKey = Assert.Single(components, c => c["cryptoProperties"]!["relatedCryptoMaterialProperties"]?["type"]?.ToString() == "private-key");
        var privateMaterial = privateKey["cryptoProperties"]!["relatedCryptoMaterialProperties"]!.AsObject();
        Assert.Equal(["type", "format"], privateMaterial.Select(p => p.Key)); // never a value
        Assert.Equal("PKCS#8", (string)privateMaterial["format"]!);
    }

    [Fact]
    public void Cnsa2_readiness_has_a_certificates_row()
    {
        using var dir = new TempDir();
        using var cert = EcCertificate("CN=p384", ECCurve.NamedCurves.nistP384, Year2029);
        dir.Write("p384.crt", cert.ExportCertificatePem());

        string report = ConsoleText(Scan(dir.Path, Profile.Cnsa2));
        Assert.Matches(@"Certificates\s+ML-DSA-87 certificates\s+not ready\s+ECDSA P-384 ×1", report);
    }
}
