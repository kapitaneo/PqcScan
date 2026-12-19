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
    [InlineData("sign.ps1", "& 'C:\\Program Files (x86)\\Windows Kits\\10\\bin\\signtool.exe' sign /a app.exe", "signtool sign")]
    [InlineData("Sign.targets", "<Exec Command=\"&quot;$(Kits)signtool.exe&quot; sign /a app.exe\" />", "signtool sign")]
    [InlineData("sign.ps1", "& \"$tools\\nuget.exe\" sign app.nupkg", "nuget sign")]
    [InlineData("ci.yml", "  - run: ./sign code azure-key-vault \"**/*.nupkg\"", "sign code")]
    [InlineData("ci.yml", "  - run: .\\sign.exe code certificate-store app.dll", "sign code")]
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
    [InlineData("Import-PfxCertificate -FilePath cert.pfx -CertStoreLocation Cert:\\CurrentUser\\My -Password $pw", "Import-PfxCertificate")]
    [InlineData("Import-PfxCertificate cert.pfx Cert:\\CurrentUser\\My", "Import-PfxCertificate")]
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

    [Fact]
    public void Pqc033_a_reused_splat_variable_holds_what_was_assigned_last_before_the_command()
    {
        var findings = ScanScript("""
            function New-A {
                $params = @{ Subject = 'CN=A'; KeyAlgorithm = 'RSA'; KeyLength = 4096 }
                New-SelfSignedCertificate @params
            }
            function New-B {
                $params = @{ Subject = 'CN=B'; KeyAlgorithm = 'ECDSA_nistP256' }
                New-SelfSignedCertificate @params
            }
            $params = @{ Uri = 'https://example.test' }
            Invoke-RestMethod @params

            """);
        Assert.Equal([("RSA-4096", 3), ("ECDSA P-256", 7)], findings.Select(f => (f.AssetName, f.Line)));
    }

    [Fact]
    public void Pqc033_keys_added_to_a_splat_variable_are_followed()
    {
        var f = Assert.Single(ScanScript("""
            $params = [ordered]@{ Subject = 'CN=A' }
            $params.KeyLength = 4096
            $params['KeyAlgorithm'] = 'RSA'
            $params += @{ Type = 'CodeSigningCert' }
            New-SelfSignedCertificate @params

            """));
        Assert.Equal("RSA-4096", f.AssetName);
        Assert.Contains("certificate purpose: Code signing", f.Notes);
    }

    [Theory]
    [InlineData("function New-Cert { param($KeyLength) New-SelfSignedCertificate @PSBoundParameters }")]
    [InlineData("$params = @{ KeyLength = 4096 }; $params = Get-Params; New-SelfSignedCertificate @params")]
    [InlineData("New-SelfSignedCertificate @params\n$params = @{ KeyLength = 4096 }")]
    public void Pqc033_an_unknown_splat_does_not_claim_the_default_key(string text)
    {
        var f = Assert.Single(ScanScript(text + "\n"));
        Assert.Equal((Catalog.CodeSigning, (string?)null, "keygen"), (f.Family, f.Parameter, f.Function));
        Assert.Contains(f.Notes, n => n.Contains("the key algorithm is not known here"));
    }

    [Theory]
    [InlineData("@{ 'KeyAlgorithm' = 'RSA'; 'KeyLength' = 4096 }", "RSA-4096")]
    [InlineData("@{ \"KeyAlgorithm\" = \"ECDSA_nistP384\" }", "ECDSA P-384")]
    [InlineData("@{ \"KeyAlgorithm\" = 'RSA'; KeyLength = \"3072\" }", "RSA-3072")]
    [InlineData("@{'KeyAlgorithm'='ECDSA_nistP384';\"Subject\"='CN=A'}", "ECDSA P-384")]
    [InlineData("[ordered]@{\n  'Subject' = 'CN=A'\n  KeyAlgorithm = \"RSA\"\n  \"KeyLength\" = 4096\n}", "RSA-4096")]
    [InlineData("@{}\n$params.'KeyAlgorithm' = 'RSA'\n$params.\"KeyLength\" = 4096", "RSA-4096")]
    [InlineData("@{ 'Subject' = 'CN=A' }\n$params += @{ 'KeyAlgorithm' = 'ECDSA_nistP256' }", "ECDSA P-256")]
    // Text that looks like a key or a brace, inside a string, and a key of a nested hashtable.
    [InlineData("@{ 'Subject' = 'CN=A; KeyLength = 1024 }'; 'KeyLength' = 4096 }", "RSA-4096")]
    [InlineData("@{ Subject = 'CN=A }'; KeyAlgorithm = 'ECDSA_nistP384' }", "ECDSA P-384")]
    [InlineData("@{ 'Extra' = @{ 'KeyLength' = 1024 }; 'KeyLength' = 4096 }", "RSA-4096")]
    [InlineData("@{ KeyLength = 4096; Extra = @{ KeyLength = 1024 } }", "RSA-4096")]
    [InlineData("@{\n  Subject = @'\nCN=It's A; KeyLength = 1024 }\n'@\n  'KeyAlgorithm' = 'ECDSA_nistP256'\n}", "ECDSA P-256")]
    public void Pqc033_quoted_hashtable_keys_are_followed(string table, string asset)
    {
        var f = Assert.Single(ScanScript($"$params = {table}\nNew-SelfSignedCertificate @params\n"));
        Assert.Equal(("PQC033", "keygen", asset), (f.RuleId, f.Function, f.AssetName));
        Assert.DoesNotContain(f.Notes, n => n.Contains("default RSA-2048"));
    }

    /// <summary>From bitwarden/server, dev/create_certificates_windows.ps1.</summary>
    [Fact]
    public void Pqc033_quoted_keys_with_a_store_location_are_one_finding()
    {
        var f = Assert.Single(ScanScript("""
            $params = @{
                'KeyAlgorithm' = 'RSA';
                'KeyLength' = 4096;
                'NotAfter' = (Get-Date).AddDays(3650);
                'CertStoreLocation' = 'Cert:\CurrentUser\My';
            };

            $params['Subject'] = 'CN=Demo';
            New-SelfSignedCertificate @params;

            """));
        Assert.Equal(("RSA-4096", 9, "keygen"), (f.AssetName, f.Line, f.Function));
        Assert.Empty(f.Notes);
    }

    [Theory]
    [InlineData("'Type' = 'CodeSigningCert'")]
    [InlineData("\"Type\" = \"CodeSigningCert\"")]
    public void Pqc033_quoted_type_key_gives_the_purpose(string entry)
    {
        var f = Assert.Single(ScanScript($"$params = @{{ {entry} }}\nNew-SelfSignedCertificate @params\n"));
        Assert.Contains("certificate purpose: Code signing", f.Notes);
    }

    [Theory]
    [InlineData("'TimestampServer' = 'http://ts.example.test'")]
    [InlineData("\"TimestampServer\" = \"http://ts.example.test\"")]
    public void Pqc033_quoted_timestamp_server_key_is_noted(string entry)
    {
        var f = Assert.Single(ScanScript($"$sig = @{{ 'FilePath' = 'app.exe'; {entry} }}\nSet-AuthenticodeSignature @sig -Certificate $cert\n"));
        Assert.Contains(Catalog.TimestampNote, f.Notes);
    }

    [Theory]
    [InlineData("$params = @{ 'CertStoreLocation' = 'Cert:\\CurrentUser\\My' }")]
    [InlineData("$params = @{ \"CertStoreLocation\" = \"Cert:\\LocalMachine\\My\" }")]
    [InlineData("$params = @{'CertStoreLocation'='Cert:\\CurrentUser\\My'}")]
    [InlineData("$params = @{}\n$params['CertStoreLocation'] = 'Cert:\\CurrentUser\\My'")]
    [InlineData("$params = @{}\n$params[ \"CertStoreLocation\" ] = \"Cert:\\CurrentUser\\My\"")]
    [InlineData("$params = @{}\n$params.CertStoreLocation = 'Cert:\\CurrentUser\\My'")]
    [InlineData("$params = @{}\n$params.'CertStoreLocation' = 'Cert:\\CurrentUser\\My'")]
    public void Pqc033_a_store_location_key_is_not_a_certificate_load(string text)
    {
        var f = Assert.Single(ScanScript(text + "\nNew-SelfSignedCertificate @params\n"));
        Assert.Equal("keygen", f.Function);
    }

    /// <summary>-Signer and -CloneCert name a certificate that exists already: still a load.</summary>
    [Theory]
    [InlineData("Signer")]
    [InlineData("'Signer'")]
    [InlineData("'CloneCert'")]
    public void Pqc033_a_splatted_signer_or_cloned_certificate_is_a_load(string key)
    {
        var findings = ScanScript($"$params = @{{ {key} = 'Cert:\\LocalMachine\\My\\0123' }}\nNew-SelfSignedCertificate @params\n");
        Assert.Equal([("other", 1), ("keygen", 2)], findings.Select(f => (f.Function, f.Line)));
    }

    [Theory]
    [InlineData("$params = @{ $name = 'ECDSA_nistP256' }")]
    [InlineData("$params = @{ \"$name\" = 'ECDSA_nistP256' }")]
    [InlineData("$params = @{ ('Key' + 'Algorithm') = 'ECDSA_nistP256' }")]
    [InlineData("$params = @{ 'Subject' = 'CN=A' } + $extra")]
    [InlineData("$params = @{ Subject = 'CN=A' }\n$params[$name] = 'ECDSA_nistP256'")]
    [InlineData("$params = @{ Subject = 'CN=A' }\n$params.$name = 'ECDSA_nistP256'")]
    [InlineData("$params = @{ Subject = 'CN=A' }\n$params.Add('KeyAlgorithm', 'ECDSA_nistP256')")]
    [InlineData("$params = @{ Subject = 'CN=A' }\n$params += @{ $name = 'ECDSA_nistP256' }")]
    public void Pqc033_hashtable_keys_that_cannot_be_read_do_not_claim_the_default_key(string text)
    {
        var f = Assert.Single(ScanScript(text + "\nNew-SelfSignedCertificate @params\n"));
        Assert.Equal((Catalog.CodeSigning, (string?)null, "keygen"), (f.Family, f.Parameter, f.Function));
        Assert.Contains(f.Notes, n => n.Contains("the key algorithm is not known here"));
    }

    [Fact]
    public void Pqc033_a_known_algorithm_with_unread_keys_has_no_default_size()
    {
        var f = Assert.Single(ScanScript("$params = @{ 'KeyAlgorithm' = 'RSA'; $name = 4096 }\nNew-SelfSignedCertificate @params\n"));
        Assert.Equal((Catalog.Rsa, (string?)null), (f.Family, f.Parameter));
    }

    /// <summary>Every key was read and none sets the key: the cmdlet's default applies.</summary>
    [Theory]
    [InlineData("@{}")]
    [InlineData("@{ 'Subject' = 'CN=A'; \"DnsName\" = 'a.test' }")]
    [InlineData("@{\n  DnsName = 'a.test',\n    'b.test'\n  'NotAfter' = (Get-Date).AddYears(1)\n  TextExtension = @(\n    '2.5.29.37={text}1.3.6.1.5.5.7.3.3'\n  )\n  FriendlyName =\n    \"It's $($x.Name) \"\"A\"\"\"\n}")]
    [InlineData("@{ Subject = 'CN=A'; Extra = @{ KeyLength = 1024 } }")]
    public void Pqc033_a_hashtable_without_key_settings_keeps_the_default_key(string table)
    {
        var f = Assert.Single(ScanScript($"$params = {table}\nNew-SelfSignedCertificate @params\n"));
        Assert.Equal("RSA-2048", f.AssetName);
    }

    // ---- files ----

    [Fact]
    public void Script_in_a_hidden_dot_folder_is_scanned()
    {
        using var dir = new TempDir();
        dir.Write(".github/workflows/release.yml", "  - run: signtool sign /a app.exe\n");
        dir.Write(".git/hooks/sign.ps1", "signtool sign /a app.exe\n");
        // Linux and macOS count every dot-folder as hidden; Windows needs the attribute.
        if (OperatingSystem.IsWindows())
            File.SetAttributes(Path.Combine(dir.Path, ".github"), FileAttributes.Directory | FileAttributes.Hidden);

        Assert.Equal(".github/workflows/release.yml", Assert.Single(Scan(dir.Path).Findings).File);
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

    /// <summary>Every way to quote a password: found, and no part of it in the line that reports show.</summary>
    [Theory]
    [InlineData("sign.cmd", "signtool sign -f cert.pfx -p Not@Real app.exe")]
    [InlineData("sign.cmd", "signtool sign /f cert.pfx /p \"Not$Real\" app.exe")]
    [InlineData("sign.cmd", "signtool sign /f cert.pfx /p Not^&Real app.exe")]
    [InlineData("sign.cmd", "signtool sign /f cert.pfx ^\n  /p NotReal app.exe")]
    [InlineData("sign.ps1", "& signtool sign /f cert.pfx /p 'Not''Real' app.exe")]
    [InlineData("sign.ps1", "& signtool sign /f cert.pfx /p \"Not\"\"Real\" app.exe")]
    [InlineData("sign.ps1", "& signtool sign /f cert.pfx /p Not\"And Real\" app.exe")]
    [InlineData("sign.ps1", "& signtool sign /f cert.pfx /p ('Not' + 'Real') app.exe")]
    [InlineData("sign.ps1", "& signtool sign /f cert.pfx /p '$Real' app.exe")]
    [InlineData("sign.ps1", "cmd /c \"signtool sign /f cert.pfx /p `\"NotReal`\" app.exe\"")]
    [InlineData("ci.yml", "  - script: \"signtool sign /f cert.pfx /p \\\"NotReal\\\" app.exe\"")]
    [InlineData("ci.yml", "  - script: 'signtool sign /f cert.pfx /p ''NotReal'' app.exe'")]
    [InlineData("ci.yml", "  - run: dotnet nuget sign a.nupkg --certificate-password=NotReal")]
    [InlineData("ci.yml", "  - run: ./sign code certificate-store a.dll -cf cert.pfx -p NotReal")]
    [InlineData("ci.yml", "  - run: sign code certificate-store a.dll --password NotReal")]
    [InlineData("Sign.targets", "<Exec Command=\"signtool sign /f cert.pfx /p &quot;NotReal&quot; app.exe\" />")]
    [InlineData("Sign.targets", "<Exec Command=\"signtool sign /f cert.pfx /p NotReal\" Condition=\"'$(Sign)' == 'true'\" />")]
    [InlineData("sign.ps1", "$c = [X509Certificate2]::new(\"cert.pfx\", \"NotReal\")")]
    [InlineData("sign.ps1", "$c = [X509Certificate2]::new((Join-Path $dir 'cert.pfx'), [string]'NotReal', 'Exportable')")]
    [InlineData("sign.ps1", "$c = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(\"cert.pfx\", \"NotReal\")")]
    [InlineData("sign.ps1", "$c = New-Object X509Certificate2 -ArgumentList @(\"cert.pfx\", \"NotReal\")")]
    [InlineData("sign.ps1", "$pw = \"NotReal\" | ConvertTo-SecureString -AsPlainText -Force")]
    [InlineData("sign.ps1", "$pw = ConvertTo-SecureString -AsPlainText \"NotReal\" -Force")]
    [InlineData("sign.ps1", "$pw = ConvertTo-SecureString NotReal -AsPlainText -Force")]
    public void Pqc042_password_is_found_and_masked_however_it_is_quoted(string fileName, string line)
    {
        var findings = ScanScript(line + "\n", fileName);
        Assert.Single(findings, f => f.RuleId == "PQC042");
        Assert.All(findings, f => Assert.DoesNotContain("Real", f.Snippet));
    }

    /// <summary>Secrets that are not a PFX password, or may be a variable: no PQC042, and not shown either.</summary>
    [Theory]
    [InlineData("ci.yml", "  - run: AzureSignTool sign -kvu $(Url) -kvs NotReal app.exe")]
    [InlineData("ci.yml", "  - run: AzureSignTool sign --azure-key-vault-accesstoken=NotReal app.exe")]
    [InlineData("ci.yml", "  - run: dotnet nuget sign a.nupkg && dotnet nuget push a.nupkg --api-key NotReal")]
    [InlineData("ci.yml", "  - run: dotnet nuget sign a.nupkg --certificate-password $NotReal")]
    [InlineData("sign.cmd", "set PFX_PASSWORD=NotReal&& signtool sign /f cert.pfx /p %PFX_PASSWORD% app.exe")]
    [InlineData("sign.cmd", "signtool sign /f cert.pfx /p !NotReal! app.exe")]
    [InlineData("sign.ps1", "$password = 'NotReal'; & signtool sign /f cert.pfx /p $password app.exe")]
    [InlineData("sign.ps1", "& signtool sign /f cert.pfx /p \"Not$$Real\" app.exe")]
    [InlineData("sign.ps1", "Import-PfxCertificate cert.pfx -Password ([Net.NetworkCredential]::new('', 'NotReal').SecurePassword)")]
    public void Pqc042_other_secrets_are_masked_without_a_finding(string fileName, string line)
    {
        var f = Assert.Single(ScanScript(line + "\n", fileName));
        Assert.Equal("PQC033", f.RuleId);
        Assert.DoesNotContain("Real", f.Snippet);
        Assert.Contains(Catalog.SecretMask, f.Snippet);
    }

    [Fact]
    public void Pqc042_does_not_move_the_columns_after_it_or_tell_the_length()
    {
        const string line = "signtool sign /f cert.pfx /p \"NotARealPassword\" /fd sha256 app.exe";
        var findings = ScanScript(line + "\n", "sign.cmd", Profile.Cnsa2);

        var digest = Assert.Single(findings, f => f.RuleId == "PQC051");
        Assert.Equal("sha256", line[(digest.Column - 1)..(digest.EndColumn - 1)]);

        var secret = Assert.Single(findings, f => f.RuleId == "PQC042");
        Assert.Equal((line.IndexOf("NotARealPassword", StringComparison.Ordinal) + 1, 1), (secret.Column, secret.EndColumn - secret.Column));
    }

    [Fact]
    public void Pqc042_options_count_only_after_their_command_and_up_to_the_next_one()
    {
        const string line = "copy /p a.txt && signtool sign /f c.pfx /p NotReal1 a.exe && find /p x && signtool sign /f d.pfx /p NotReal2 b.exe";
        var symbols = ScriptSecrets.Passwords(line, ScriptLanguage.Batch).Select(p => line[p.Start..p.End]);
        Assert.Equal(["NotReal1", "NotReal2"], symbols);
    }

    [Fact]
    public void Very_long_lines_are_not_read_as_commands()
    {
        string options = string.Concat(Enumerable.Repeat("/p x ", 60_000));
        var f = Assert.Single(ScanScript($"signtool sign {options}\nsigntool sign /a app.exe\n", "sign.cmd"));
        Assert.Equal(2, f.Line);
    }

    [Fact]
    public void Pqc042_two_passwords_on_a_line_are_one_cbom_component()
    {
        using var dir = new TempDir();
        dir.Write("sign.cmd", "signtool sign /f c.pfx /p NotReal1 a.exe && nuget sign a.nupkg -CertificatePassword NotReal2\n");
        var result = Scan(dir.Path);
        Assert.Equal(2, result.Findings.Count(f => f.RuleId == "PQC042"));

        var components = JsonNode.Parse(Cbom(result))!["components"]!.AsArray();
        var refs = components.Select(c => (string)c!["bom-ref"]!).ToList();
        Assert.Equal(refs.Distinct(), refs);
        var password = components.Single(c => ((string)c!["bom-ref"]!).StartsWith("crypto/password/", StringComparison.Ordinal));
        Assert.Equal(2, password!["evidence"]!["occurrences"]!.AsArray().Count);
    }

    [Theory]
    [InlineData("sign.cmd", "signtool sign /f %1 /p %2 app.exe")]
    [InlineData("sign.cmd", "signtool sign /f cert.pfx /p \"%~2\" app.exe")]
    [InlineData("sign.cmd", "for %%a in (*.exe) do signtool sign /f cert.pfx /p %%a app.exe")]
    [InlineData("sign.cmd", "signtool sign /f cert.pfx /p !PFX_PASSWORD! app.exe")]
    [InlineData("sign.ps1", "nuget sign a.nupkg -CertificatePassword (Get-Content pw.txt)")]
    [InlineData("sign.ps1", "nuget sign a.nupkg -CertificatePassword ${env:PFX_PASSWORD}")]
    [InlineData("sign.ps1", "$c = New-Object X509Certificate2 $path, $credential.GetNetworkCredential().Password")]
    [InlineData("sign.ps1", "$c = [X509Certificate2]::new($bytes, [string]$null, 'Exportable')")]
    [InlineData("sign.ps1", "$c = [X509Certificate2]::new('cert.pfx', '')")]
    [InlineData("sign.ps1", "$pw = $env:PFX_PASSWORD | ConvertTo-SecureString -AsPlainText -Force")]
    [InlineData("sign.ps1", "$pw = ConvertTo-SecureString -AsPlainText -Force -String (Get-Content $file)")]
    [InlineData("sign.ps1", "signtool sign /a app.exe && msbuild -p Version=1")]
    [InlineData("ci.yml", "  - run: signtool sign /f cert.pfx /p \"${{ secrets.PFX_PASSWORD }}\" app.exe")]
    [InlineData("ci.yml", "  - run: dotnet nuget sign a.nupkg --certificate-password \"$PFX_PASSWORD\"")]
    [InlineData("Sign.targets", "<Exec Command=\"signtool sign /f cert.pfx /p %(Certificate.Password) app.exe\" />")]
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
