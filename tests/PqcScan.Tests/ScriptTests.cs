using System.Text.Json.Nodes;
using static PqcScan.Tests.TestSupport;

namespace PqcScan.Tests;

/// <summary>PQC033 (signing and build scripts) and PQC042 (PFX passwords in plain text).</summary>
public class ScriptTests
{
    private static IReadOnlyList<Finding> ScanScript(string text, string fileName = "sign.ps1", Profile profile = Profile.Nist) =>
        ScanCode(text, profile, fileName);

    // ---- PQC033: signing commands ----

    [Theory]
    [InlineData("sign.ps1", "Set-AuthenticodeSignature -FilePath app.exe -Certificate $cert", "Set-AuthenticodeSignature")]
    [InlineData("sign.cmd", "signtool sign /a /fd sha256 app.exe", "signtool sign")]
    [InlineData("sign.bat", "\"C:\\Tools\\signtool.exe\" sign /a app.exe", "signtool sign")]
    [InlineData("ci.yml", "  - run: AzureSignTool sign -kvu $(VaultUrl) app.exe", "AzureSignTool sign")]
    [InlineData("ci.yaml", "  - script: dotnet nuget sign out/*.nupkg --certificate-path cert.pfx", "dotnet nuget sign")]
    [InlineData("sign.ps1", "nuget.exe sign app.nupkg -CertificatePath cert.pfx", "nuget sign")]
    [InlineData("ci.yml", "  - run: sign code azure-key-vault app.dll --azure-key-vault-url $(Url)", "sign code")]
    [InlineData("Sign.targets", "<Exec Command=\"signtool sign /a $(TargetPath)\" />", "signtool sign")]
    public void Pqc033_signing_command_is_high_with_unknown_algorithm(string fileName, string line, string symbol)
    {
        var f = Assert.Single(ScanScript(line + "\n", fileName));
        Assert.Equal(("PQC033", Severity.High, "sign", symbol), (f.RuleId, f.Severity, f.Function, f.Symbol));
        Assert.Equal(Catalog.CodeSigning, f.Family);
        Assert.Null(f.Parameter);
        Assert.Contains(Catalog.SigningAlgorithmNote, f.Notes);
    }

    [Theory]
    [InlineData("sign.ps1", "# signtool sign /a app.exe")]
    [InlineData("sign.ps1", "<#\nSet-AuthenticodeSignature -FilePath app.exe\n#>")]
    [InlineData("sign.cmd", "REM signtool sign /a app.exe")]
    [InlineData("sign.cmd", "@rem signtool sign /a app.exe")]
    [InlineData("sign.cmd", ":: signtool sign /a app.exe")]
    [InlineData("ci.yml", "  # - run: signtool sign /a app.exe")]
    [InlineData("Sign.props", "<!-- <Exec Command=\"signtool sign /a\" />\n-->")]
    [InlineData("ci.yml", "    displayName: Sign code")]
    [InlineData("ci.yml", "    displayName: Please sign the release notes")]
    [InlineData("readme.ps1", "Write-Host 'Remember to sign in to Azure'")]
    public void Pqc033_comments_and_unrelated_text_are_not_findings(string fileName, string text) =>
        Assert.Empty(ScanScript(text + "\n", fileName));

    [Fact]
    public void Pqc033_dotnet_nuget_sign_is_one_finding_not_two()
    {
        var f = Assert.Single(ScanScript("dotnet nuget sign app.nupkg\n", "ci.yml"));
        Assert.Equal("dotnet nuget sign", f.Symbol);
    }

    [Fact]
    public void Pqc033_timestamp_and_digest_notes()
    {
        var f = Assert.Single(ScanScript("signtool sign /a /fd sha1 /t http://ts.example.test app.exe\n", "sign.cmd"));
        Assert.Contains(Catalog.TimestampNote, f.Notes);
        Assert.Contains(Catalog.LegacyTimestampNote, f.Notes);
        Assert.Contains("file digest: SHA-1", f.Notes);
        Assert.Contains(Catalog.WeakDigestNote, f.Notes);

        var rfc3161 = Assert.Single(ScanScript("signtool sign /a /fd sha384 /tr http://ts.example.test /td sha384 app.exe\n", "sign.cmd"));
        Assert.Contains(Catalog.TimestampNote, rfc3161.Notes);
        Assert.DoesNotContain(Catalog.LegacyTimestampNote, rfc3161.Notes);
        Assert.Contains("timestamp digest: SHA-384", rfc3161.Notes);
        Assert.DoesNotContain(Catalog.WeakDigestNote, rfc3161.Notes);
    }

    [Fact]
    public void Pqc033_sha256_digest_is_pqc051_in_cnsa2_only()
    {
        const string line = "signtool sign /a /fd sha256 /td sha384 /tr http://ts.example.test app.exe\n";
        Assert.DoesNotContain(ScanScript(line, "sign.cmd"), f => f.RuleId == "PQC051");

        var digest = Assert.Single(ScanScript(line, "sign.cmd", Profile.Cnsa2), f => f.RuleId == "PQC051");
        Assert.Equal(("SHA-256", "digest", Severity.Medium), (digest.Parameter, digest.Function, digest.Severity));
    }

    [Fact]
    public void Pqc033_backtick_continuation_keeps_the_first_line_number()
    {
        var f = Assert.Single(ScanScript("\n\nSet-AuthenticodeSignature -FilePath app.exe `\n    -Certificate $cert `\n    -TimestampServer http://ts.example.test\n"));
        Assert.Equal((3, 1), (f.Line, f.Column));
        Assert.Contains(Catalog.TimestampNote, f.Notes);
        Assert.DoesNotContain("`", f.Snippet);
    }

    [Fact]
    public void Pqc033_splatted_timestamp_server_is_noted()
    {
        var f = Assert.Single(ScanScript("$sig = @{\n  FilePath = 'app.exe'\n  TimestampServer = 'http://ts.example.test'\n}\nSet-AuthenticodeSignature @sig -Certificate $cert\n"),
            f => f.Function == "sign");
        Assert.Equal(5, f.Line);
        Assert.Contains(Catalog.TimestampNote, f.Notes);
    }

    // ---- PQC033: certificate loads (not signing) ----

    [Theory]
    [InlineData("$c = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($path, $pw)", "X509Certificate2")]
    [InlineData("$c = [Security.Cryptography.X509Certificates.X509Certificate2]::new($path)", "X509Certificate2")]
    [InlineData("$c = [X509Certificate2]::new($path)", "X509Certificate2")]
    [InlineData("$c = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($path, $pw)", "X509Certificate2")]
    [InlineData("$c = New-Object -TypeName X509Certificate2 -ArgumentList $path", "X509Certificate2")]
    [InlineData("$c = Get-PfxCertificate -FilePath cert.pfx", "Get-PfxCertificate")]
    [InlineData("$c = Get-ChildItem Cert:\\CurrentUser\\My | Select-Object -First 1", "Cert:\\ store")]
    [InlineData("$c = Get-ChildItem Cert:\\LocalMachine\\My -CodeSigningCert", "Cert:\\ store")]
    public void Pqc033_certificate_load_is_high_function_other(string line, string symbol)
    {
        var f = Assert.Single(ScanScript(line + "\n"));
        Assert.Equal(("PQC033", Severity.High, "other", symbol), (f.RuleId, f.Severity, f.Function, f.Symbol));
    }

    [Theory]
    [InlineData("Get-ChildItem Cert:\\LocalMachine\\Root")]
    [InlineData("Get-ChildItem Cert:\\CurrentUser\\CA")]
    [InlineData("Get-ChildItem Cert:\\LocalMachine\\AuthRoot")]
    [InlineData("Get-ChildItem Cert:\\LocalMachine\\TrustedPublisher")]
    [InlineData("param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate)")]
    public void Pqc033_trust_stores_and_type_constraints_are_not_loads(string line) =>
        Assert.Empty(ScanScript(line + "\n"));

    // ---- PQC033: CMS encryption and New-SelfSignedCertificate ----

    [Fact]
    public void Pqc033_protect_cms_message_is_critical_rsa_encryption()
    {
        var f = Assert.Single(ScanScript("Protect-CmsMessage -To 'CN=Ops' -Content $secret\n"));
        Assert.Equal(("PQC033", Severity.Critical, "encrypt"), (f.RuleId, f.Severity, f.Function));
        Assert.Equal(Catalog.Rsa, f.Family);
        Assert.Equal([Catalog.CmsEncryptionNote], f.Notes);
    }

    [Theory]
    [InlineData("New-SelfSignedCertificate -Subject 'CN=x' -Type CodeSigningCert", "RSA-2048", "Code signing")]
    [InlineData("New-SelfSignedCertificate -Subject 'CN=x' -KeyAlgorithm RSA -KeyLength 4096", "RSA-4096", null)]
    [InlineData("New-SelfSignedCertificate -KeyAlgorithm ECDSA_nistP384 -Type SSLServerAuthentication", "ECDSA P-384", "TLS server")]
    [InlineData("New-SelfSignedCertificate -KeyAlgorithm ECDSA_nistP256", "ECDSA P-256", null)]
    [InlineData("New-SelfSignedCertificate -KeyLength 3072 -Type DocumentEncryptionCert", "RSA-3072", "Document encryption")]
    public void Pqc033_new_self_signed_certificate_reads_the_key(string line, string asset, string? purpose)
    {
        var f = Assert.Single(ScanScript(line + "\n"));
        Assert.Equal(("PQC033", "keygen", asset), (f.RuleId, f.Function, f.AssetName));
        if (purpose is null) Assert.DoesNotContain(f.Notes, n => n.StartsWith("certificate purpose", StringComparison.Ordinal));
        else Assert.Contains($"certificate purpose: {purpose}", f.Notes);
    }

    [Fact]
    public void Pqc033_new_self_signed_certificate_follows_splatting_and_skips_the_store_location()
    {
        var findings = ScanScript("""
            $params = @{
                Subject           = 'CN=Demo'
                Type              = 'CodeSigningCert'
                KeyAlgorithm      = 'RSA'
                KeyLength         = 3072
                CertStoreLocation = 'Cert:\CurrentUser\My'
            }
            New-SelfSignedCertificate @params

            """);
        var f = Assert.Single(findings);
        Assert.Equal(("RSA-3072", 8, "keygen"), (f.AssetName, f.Line, f.Function));
        Assert.Contains("certificate purpose: Code signing", f.Notes);
    }

    [Fact]
    public void Pqc033_new_self_signed_certificate_with_clone_cert_has_no_algorithm()
    {
        var f = Assert.Single(ScanScript("New-SelfSignedCertificate -CloneCert $old\n"));
        Assert.Equal((Catalog.CodeSigning, (string?)null), (f.Family, f.Parameter));
    }

    // ---- PQC042: PFX passwords in plain text ----

    [Theory]
    [InlineData("sign.cmd", "signtool sign /f cert.pfx /p NotARealPassword app.exe", "signtool /p")]
    [InlineData("sign.ps1", "& signtool sign /f cert.pfx /p \"NotARealPassword\" app.exe", "signtool /p")]
    [InlineData("sign.ps1", "$pw = ConvertTo-SecureString 'NotARealPassword' -AsPlainText -Force", "ConvertTo-SecureString -AsPlainText")]
    [InlineData("sign.ps1", "$pw = ConvertTo-SecureString -String \"NotARealPassword\" -AsPlainText -Force", "ConvertTo-SecureString -AsPlainText")]
    [InlineData("sign.ps1", "$pw = ConvertTo-SecureString -AsPlainText -Force -String 'NotARealPassword'", "ConvertTo-SecureString -AsPlainText")]
    [InlineData("ci.yml", "  - script: dotnet nuget sign a.nupkg --certificate-password NotARealPassword", "--certificate-password")]
    [InlineData("sign.ps1", "nuget sign a.nupkg -CertificatePassword 'NotARealPassword'", "--certificate-password")]
    public void Pqc042_password_literal_is_critical_and_masked(string fileName, string line, string symbol)
    {
        var findings = ScanScript(line + "\n", fileName);
        var secret = Assert.Single(findings, f => f.RuleId == "PQC042");
        Assert.Equal((Severity.Critical, AssetKind.Secret, symbol), (secret.Severity, secret.Kind, secret.Symbol));
        Assert.All(findings, f => Assert.DoesNotContain("NotARealPassword", f.Snippet));
        Assert.Contains(Catalog.SecretMask, secret.Snippet);
    }

    [Theory]
    [InlineData("sign.ps1", "& signtool sign /f cert.pfx /p $env:PFX_PASSWORD app.exe")]
    [InlineData("sign.ps1", "& signtool sign /f cert.pfx /p \"$password\" app.exe")]
    [InlineData("sign.cmd", "signtool sign /f cert.pfx /p %PFX_PASSWORD% app.exe")]
    [InlineData("ci.yml", "  - script: signtool sign /f cert.pfx /p $(PfxPassword) app.exe")]
    [InlineData("ci.yml", "  - run: dotnet nuget sign a.nupkg --certificate-password ${{ secrets.PFX_PASSWORD }}")]
    [InlineData("Sign.targets", "<Exec Command=\"signtool sign /f cert.pfx /p $(PfxPassword) $(TargetPath)\" />")]
    [InlineData("sign.ps1", "$pw = ConvertTo-SecureString $env:PFX_PASSWORD -AsPlainText -Force")]
    [InlineData("sign.ps1", "$pw = ConvertTo-SecureString \"$($secret.Value)\" -AsPlainText -Force")]
    [InlineData("sign.ps1", "$pw = Read-Host -AsSecureString")]
    [InlineData("sign.ps1", "# signtool sign /f cert.pfx /p NotARealPassword app.exe")]
    public void Pqc042_variables_and_comments_are_not_flagged(string fileName, string line) =>
        Assert.DoesNotContain(ScanScript(line + "\n", fileName), f => f.RuleId == "PQC042");

    [Theory]
    [InlineData(Profile.Nist)]
    [InlineData(Profile.Cnsa2)]
    public void Pqc042_password_appears_in_no_report(Profile profile)
    {
        var result = Scan(DemoPath, profile);
        Assert.Contains(result.Findings, f => f.RuleId == "PQC042");
        string[] reports = [ConsoleText(result), Cbom(result), SarifWriter.Create(result, RepoRoot), JsonText(Cbom(result)), JsonText(SarifWriter.Create(result, RepoRoot))];
        Assert.All(reports, report => Assert.DoesNotContain("NotARealPassword", report));
        Assert.All(reports, report => Assert.DoesNotContain("CommentedOut", report));
    }

    [Fact]
    public void Pqc042_cbom_password_component_has_no_value()
    {
        using var dir = new TempDir();
        dir.Write("sign.cmd", "signtool sign /f cert.pfx /p NotARealPassword app.exe\n");
        var component = JsonNode.Parse(Cbom(Scan(dir.Path)))!["components"]!.AsArray()
            .Single(c => (string?)c!["cryptoProperties"]!["relatedCryptoMaterialProperties"]?["type"] == "password")!;
        var material = component["cryptoProperties"]!["relatedCryptoMaterialProperties"]!.AsObject();
        Assert.Equal(["type"], material.Select(p => p.Key));
        Assert.Equal("PQC042", (string?)component["properties"]![0]!["value"]);
    }

    [Fact]
    public void Pqc042_is_not_in_the_cnsa2_readiness_table()
    {
        var f = Assert.Single(ScanScript("$pw = ConvertTo-SecureString 'x1' -AsPlainText -Force\n", profile: Profile.Cnsa2));
        Assert.Null(Profiles.Cnsa2Category(f));
        Assert.Equal(Severity.Critical, f.Severity);
    }

    [Fact]
    public void Script_files_are_counted_in_the_header()
    {
        using var dir = new TempDir();
        dir.Write("build/sign.ps1", "Write-Host 'nothing to sign'\n");
        dir.Write("ci.yml", "steps: []\n");
        var result = Scan(dir.Path);
        Assert.Equal(2, result.ScriptFiles);
        Assert.Contains("2 script files", ConsoleText(result));
    }
}
