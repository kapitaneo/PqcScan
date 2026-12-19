# Demo signing module for PqcScan. Nothing here is a real certificate or password.

function New-DemoSigningCertificate {
    # Splatted parameters, as in Microsoft's own examples.
    $params = @{
        Subject           = 'CN=PqcScan Demo Code Signing'
        Type              = 'CodeSigningCert'
        KeyAlgorithm      = 'RSA'
        KeyLength         = 3072
        CertStoreLocation = 'Cert:\CurrentUser\My'
    }
    New-SelfSignedCertificate @params
}

function Invoke-DemoSigning {
    param([string]$Path, [string]$PfxPath)

    $certificate = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($PfxPath, $env:PFX_PASSWORD)

    Set-AuthenticodeSignature -FilePath $Path -Certificate $certificate `
        -TimestampServer 'http://timestamp.example.test' -HashAlgorithm SHA256

    # Do not do this: a password written in the script.
    & signtool sign /f $PfxPath /p "NotARealPassword" /fd sha256 /tr http://timestamp.example.test /td sha256 $Path

    # signtool sign /f old.pfx /p "CommentedOut" $Path
}

function Protect-DemoSecret {
    param([string]$Text)
    Protect-CmsMessage -To 'CN=PqcScan Demo Encryption' -Content $Text
}
