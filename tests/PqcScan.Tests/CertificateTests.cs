using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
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

    // ---- PQC040: certificate purpose (EKU, Key Usage, Basic Constraints) ----

    private static X509Certificate2 CertificateWith(params X509Extension[] extensions)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=purpose.example.test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        foreach (var extension in extensions) request.CertificateExtensions.Add(extension);
        return request.CreateSelfSigned(NotBefore, Year2029);
    }

    private static X509EnhancedKeyUsageExtension Eku(params string[] oids)
    {
        var collection = new OidCollection();
        foreach (string oid in oids) collection.Add(new Oid(oid));
        return new X509EnhancedKeyUsageExtension(collection, critical: false);
    }

    private static Finding ScanCertificate(X509Certificate2 cert, Profile profile = Profile.Nist)
    {
        using var dir = new TempDir();
        dir.Write("cert.crt", cert.ExportCertificatePem());
        return Assert.Single(ScanDir(dir, profile));
    }

    [Fact]
    public void Pqc040_code_signing_certificate_shows_its_purpose_and_code_signing_advice()
    {
        using var cert = CertificateWith(Eku("1.3.6.1.5.5.7.3.3"));

        var nist = ScanCertificate(cert);
        Assert.Equal("Code signing", nist.Certificate!.Purpose);
        Assert.True(nist.Certificate.CodeSigning);
        Assert.StartsWith("Code signing · CN=purpose.example.test", nist.Snippet);
        Assert.Equal([Catalog.CodeSigningAdvice], nist.Notes);

        var cnsa2 = ScanCertificate(cert, Profile.Cnsa2);
        Assert.Contains(Catalog.CodeSigningAdviceCnsa2, cnsa2.Notes);
        Assert.DoesNotContain(Catalog.CodeSigningAdvice, cnsa2.Notes);
    }

    [Theory]
    [InlineData(Profile.Nist)]
    [InlineData(Profile.Cnsa2)]
    public void Pqc040_ml_dsa_code_signing_certificate_gets_no_advice_to_move(Profile profile)
    {
        Assert.SkipUnless(MLDsa.IsSupported, "ML-DSA is not supported on this platform.");
        using var key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
#pragma warning disable SYSLIB5006 // ML-DSA certificate requests are marked experimental in .NET 10
        var request = new CertificateRequest("CN=pqc.example.test", key);
        request.CertificateExtensions.Add(Eku("1.3.6.1.5.5.7.3.3"));
        using var cert = request.CreateSelfSigned(NotBefore, Year2029);
#pragma warning restore SYSLIB5006

        var f = ScanCertificate(cert, profile);
        Assert.Equal(("ML-DSA-87", "Code signing"), (f.AssetName, f.Certificate!.Purpose));
        Assert.Empty(f.Notes);
    }

    [Fact]
    public void Pqc040_several_ekus_are_listed_in_certificate_order()
    {
        using var cert = CertificateWith(Eku("1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.2", "1.2.3.4.5"));
        var f = ScanCertificate(cert);
        Assert.Equal("TLS server, TLS client, 1.2.3.4.5", f.Certificate!.Purpose);
        Assert.False(f.Certificate.CodeSigning);
        Assert.Empty(f.Notes);
    }

    [Fact]
    public void Pqc040_ca_from_basic_constraints_or_key_cert_sign()
    {
        using var byConstraints = CertificateWith(new X509BasicConstraintsExtension(true, false, 0, true));
        Assert.Equal("CA", ScanCertificate(byConstraints).Certificate!.Purpose);

        using var byKeyUsage = CertificateWith(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        Assert.Equal("CA", ScanCertificate(byKeyUsage).Certificate!.Purpose);

        using var caWithEku = CertificateWith(new X509BasicConstraintsExtension(true, false, 0, true), Eku("1.3.6.1.5.5.7.3.3"));
        Assert.Equal("CA, Code signing", ScanCertificate(caWithEku).Certificate!.Purpose);
    }

    [Fact]
    public void Pqc040_no_eku_means_any_purpose()
    {
        using var cert = CertificateWith(new X509BasicConstraintsExtension(false, false, 0, true));
        Assert.Equal("any purpose (no EKU)", ScanCertificate(cert).Certificate!.Purpose);
    }

    [Fact]
    public void Pqc040_lifetime_signing_and_rsa_key_encipherment_get_notes()
    {
        using var cert = CertificateWith(
            Eku("1.3.6.1.5.5.7.3.3", "1.3.6.1.4.1.311.10.3.13"),
            new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
        var f = ScanCertificate(cert);
        Assert.Equal("Code signing, Microsoft lifetime signing", f.Certificate!.Purpose);
        Assert.Equal([Catalog.LifetimeSigningNote, Catalog.KeyEnciphermentNote, Catalog.CodeSigningAdvice], f.Notes);
        Assert.Equal(Severity.High, f.Severity); // keyEncipherment does not change the severity
    }

    [Fact]
    public void Pqc040_ecdsa_key_encipherment_is_not_noted()
    {
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=ec.example.test", ec, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyEncipherment, true));
        using var cert = request.CreateSelfSigned(NotBefore, Year2029);
        Assert.DoesNotContain(Catalog.KeyEnciphermentNote, ScanCertificate(cert).Notes);
    }

    [Fact]
    public void Pqc040_purpose_is_in_cbom_and_sarif()
    {
        using var dir = new TempDir();
        using var cert = CertificateWith(Eku("1.3.6.1.5.5.7.3.3"));
        dir.Write("sign.crt", cert.ExportCertificatePem());
        var result = Scan(dir.Path);

        var component = JsonNode.Parse(Cbom(result))!["components"]!.AsArray()
            .Single(c => (string?)c!["cryptoProperties"]!["assetType"] == "certificate")!;
        var properties = component["properties"]!.AsArray().ToDictionary(p => (string)p!["name"]!, p => (string)p!["value"]!);
        Assert.Equal("Code signing", properties["pqcscan:certificateUsage"]);
        Assert.Equal(Catalog.CodeSigningAdvice, properties["pqcscan:recommendation"]);

        Assert.Contains("purpose: Code signing,", JsonText(SarifWriter.Create(result, null)));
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

    // ---- PQC041: key files (*.key, id_rsa, id_ed25519, ...) ----

    /// <summary>
    /// An openssh-key-v1 file (OpenSSH PROTOCOL.key) with one key of the given type. Only the header and the
    /// public key blob are real; the public key data and the private section are random bytes.
    /// </summary>
    private static string OpenSshPrivateKey(string keyType, string cipher = "none")
    {
        static byte[] SshString(byte[] value)
        {
            var result = new byte[4 + value.Length];
            BinaryPrimitives.WriteUInt32BigEndian(result, (uint)value.Length);
            value.CopyTo(result, 4);
            return result;
        }
        static byte[] Text(string value) => SshString(Encoding.ASCII.GetBytes(value));

        bool encrypted = cipher != "none";
        byte[] publicKey = [.. Text(keyType), .. SshString(RandomNumberGenerator.GetBytes(32))];
        byte[] keyCount = [0, 0, 0, 1];
        byte[] blob =
        [
            .. "openssh-key-v1\0"u8,
            .. Text(cipher),
            .. Text(encrypted ? "bcrypt" : "none"),
            .. SshString(encrypted ? RandomNumberGenerator.GetBytes(24) : []),
            .. keyCount,
            .. SshString(publicKey),
            .. SshString(RandomNumberGenerator.GetBytes(64)),
        ];
        return PemEncoding.WriteString("OPENSSH PRIVATE KEY", blob) + "\n";
    }

    [Fact]
    public void Pqc041_pkcs8_pem_in_a_key_file_names_the_algorithm()
    {
        using var dir = new TempDir();
        using var rsa = RSA.Create(2048);
        dir.Write("certs/server.key", rsa.ExportPkcs8PrivateKeyPem());

        var f = Assert.Single(ScanDir(dir));
        Assert.Equal(("PQC041", Severity.Critical, AssetKind.PrivateKey), (f.RuleId, f.Severity, f.Kind));
        Assert.Equal(("PKCS#8", Catalog.Rsa), (f.Parameter, f.KeyAlgorithm?.Family));
        Assert.Equal("Private key (RSA, PKCS#8)", f.AssetName);
        Assert.Equal(("certs/server.key", 1, 1, "-----BEGIN PRIVATE KEY-----"), (f.File, f.Line, f.Column, f.Snippet));
    }

    [Fact]
    public void Pqc041_der_pkcs8_in_a_key_file_names_the_algorithm_and_curve()
    {
        using var dir = new TempDir();
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        dir.Write("device.key", ec.ExportPkcs8PrivateKey());

        var f = Assert.Single(ScanDir(dir));
        Assert.Equal(("PQC041", Severity.Critical, AssetKind.PrivateKey), (f.RuleId, f.Severity, f.Kind));
        Assert.Equal("Private key (ECDSA P-256, PKCS#8)", f.AssetName);
        Assert.Equal(("device.key", 1, 1), (f.File, f.Line, f.Column));
    }

    [Fact]
    public void Pqc041_encrypted_pkcs8_key_file_is_reported_without_an_algorithm()
    {
        using var dir = new TempDir();
        using var rsa = RSA.Create(2048);
        var pbe = new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 100_000);
        dir.Write("app.key", rsa.ExportEncryptedPkcs8PrivateKeyPem("test-only", pbe));

        var f = Assert.Single(ScanDir(dir));
        Assert.Equal(("PQC041", Severity.Critical, "encrypted PKCS#8"), (f.RuleId, f.Severity, f.Parameter));
        Assert.Null(f.KeyAlgorithm);
        Assert.Equal("Private key (encrypted PKCS#8)", f.AssetName);
    }

    [Theory]
    [InlineData("id_ed25519", "ssh-ed25519", "none", "Ed25519")]
    [InlineData("id_rsa", "ssh-rsa", "aes256-ctr", "RSA")]
    [InlineData("id_ecdsa", "ecdsa-sha2-nistp384", "none", "ECDSA P-384")]
    [InlineData("id_dsa", "ssh-dss", "none", "DSA")]
    [InlineData("deploy.key", "ssh-ed25519", "aes256-ctr", "Ed25519")]
    public void Pqc041_openssh_key_type_comes_from_the_public_key_blob(string fileName, string keyType, string cipher, string algorithm)
    {
        using var dir = new TempDir();
        dir.Write($".ssh/{fileName}", OpenSshPrivateKey(keyType, cipher));

        var f = Assert.Single(ScanDir(dir));
        Assert.Equal(("PQC041", Severity.Critical, "OpenSSH"), (f.RuleId, f.Severity, f.Parameter));
        Assert.Equal(algorithm, f.KeyAlgorithm?.Name);
        Assert.Equal($".ssh/{fileName}", f.File);
    }

    [Fact]
    public void Pqc041_quantum_safe_private_key_is_inventory()
    {
        Assert.SkipUnless(MLDsa.IsSupported, "ML-DSA is not supported on this platform.");
        using var dir = new TempDir();
        using var key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
#pragma warning disable SYSLIB5006 // ML-DSA PKCS#8 export is marked experimental in .NET 10
        dir.Write("signing.key", key.ExportPkcs8PrivateKeyPem());
#pragma warning restore SYSLIB5006

        var nist = Assert.Single(ScanDir(dir));
        Assert.Equal(("PQC041", Severity.Info, "Private key (ML-DSA-65, PKCS#8)"), (nist.RuleId, nist.Severity, nist.AssetName));
        Assert.Empty(nist.Notes);

        var cnsa2 = Assert.Single(ScanDir(dir, Profile.Cnsa2));
        Assert.Equal(Severity.Medium, cnsa2.Severity);
        Assert.Equal(["CNSA 2.0 requires ML-DSA-87"], cnsa2.Notes);
    }

    [Fact]
    public void Pqc041_key_files_without_a_private_key_are_skipped_silently()
    {
        using var dir = new TempDir();
        using var rsa = RSA.Create(2048);
        using var cert = RsaCertificate("CN=cert-only", Year2029);
        dir.Write("random.key", RandomNumberGenerator.GetBytes(512));
        dir.Write("slides.key", [(byte)'P', (byte)'K', 3, 4, .. RandomNumberGenerator.GetBytes(256)]); // Keynote: a zip archive
        dir.Write("license.key", "ABCD-EFGH-IJKL-MNOP\n");
        dir.Write("public.key", rsa.ExportSubjectPublicKeyInfoPem());
        dir.Write("cert-only.key", cert.ExportCertificatePem());
        dir.Write("id_rsa.pub", "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ test@host\n"); // a public key, not a key file

        var result = Scan(dir.Path);
        Assert.Empty(result.Findings);
        Assert.Equal(5, result.CertificateFiles); // the .key files are read, then skipped
    }

    [Fact]
    public void Pqc041_key_file_contents_never_reach_console_cbom_or_sarif()
    {
        using var dir = new TempDir();
        using var rsa = RSA.Create(2048);
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string pem = rsa.ExportPkcs8PrivateKeyPem();
        byte[] der = ec.ExportPkcs8PrivateKey();
        string openSsh = OpenSshPrivateKey("ssh-ed25519");
        dir.Write("tls.key", pem);
        dir.Write("device.key", der);
        dir.Write("id_ed25519", openSsh);

        var result = Scan(dir.Path);
        Assert.Equal(3, result.Findings.Count);

        byte[] scalar = ec.ExportParameters(includePrivateParameters: true).D!;
        var secrets = new[] { pem, openSsh }
            .SelectMany(c => c.Split('\n'))
            .Select(l => l.Trim())
            .Where(l => l.Length > 0 && !l.StartsWith("-----", StringComparison.Ordinal))
            .Concat([Convert.ToBase64String(der), Convert.ToHexString(der), Convert.ToBase64String(scalar), Convert.ToHexString(scalar)])
            .ToList();
        string[] reports = [ConsoleText(result), JsonText(Cbom(result)), JsonText(SarifWriter.Create(result, null))];
        Assert.All(reports, report => Assert.All(secrets, secret =>
            Assert.DoesNotContain(secret, report, StringComparison.OrdinalIgnoreCase))); // hex in either case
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
        Assert.Equal(["type", "algorithmRef", "format"], privateMaterial.Select(p => p.Key)); // never a value
        Assert.Equal("PKCS#8", (string)privateMaterial["format"]!);
        var privateAlgorithm = Assert.Single(components, c => (string)c["bom-ref"]! == (string)privateMaterial["algorithmRef"]!);
        Assert.Equal("RSA", (string)privateAlgorithm["name"]!); // PKCS#8 names the algorithm, not the key size
    }

    [Fact]
    public void Cbom_private_key_in_a_key_file_points_at_its_algorithm()
    {
        using var dir = new TempDir();
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        dir.Write("device.key", ec.ExportPkcs8PrivateKey());

        var components = JsonNode.Parse(Cbom(Scan(dir.Path)))!["components"]!.AsArray().Select(c => c!.AsObject()).ToList();
        var privateKey = Assert.Single(components, c => (string)c["cryptoProperties"]!["assetType"]! == "related-crypto-material");
        var material = privateKey["cryptoProperties"]!["relatedCryptoMaterialProperties"]!.AsObject();
        Assert.Equal(["type", "algorithmRef", "format"], material.Select(p => p.Key));
        Assert.Equal(("private-key", "PKCS#8"), ((string)material["type"]!, (string)material["format"]!));
        Assert.Equal("Private key (ECDSA P-256, PKCS#8)", (string)privateKey["name"]!);

        var algorithm = Assert.Single(components, c => (string)c["bom-ref"]! == (string)material["algorithmRef"]!);
        Assert.Equal(("ECDSA P-256", "algorithm"), ((string)algorithm["name"]!, (string)algorithm["cryptoProperties"]!["assetType"]!));
        Assert.Equal("device.key", (string)algorithm["evidence"]!["occurrences"]![0]!["location"]!);
        Assert.Contains(algorithm["properties"]!.AsArray(), p => (string)p!["name"]! == "pqcscan:rule" && (string)p["value"]! == "PQC041");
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
