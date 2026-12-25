# Changelog

All notable changes to PqcScan are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- PQC034 and PQC104: TLS key exchange groups in nginx configuration (`ssl_ecdh_curve`, `ssl_conf_command Groups`).
  - Files are recognized by content. Values are inherited from `http`, `include` is followed inside the scanned folder.
  - Critical when browser-like clients get a classical group, also when a hybrid is on, with a note on which clients do get
    it; inventory (PQC104) when they get the hybrid; Medium when they have no group in common with the server. Decided with
    the group selection algorithm documented for OpenSSL 3.5.
  - Groups left to the OpenSSL build, or not known, are `UNKNOWN` in a report section of their own; Medium for
    `--fail-on` and SARIF.
  - The `cnsa2` profile does not judge the groups yet and says so.
- `--openssl <version>` (3.0 to 3.6, 4.0, 4.1): the default TLS groups of that OpenSSL version, for nginx servers that use
  `DEFAULT`, `auto` or no group directive. Notes the releases in which `DEFAULT` loses its tuples (CVE-2026-2673). In the
  CBOM, `pqcscan:tls:groupSource` is then `openssl-default:<version>`.
- PQC030 also reads `ssl_protocols` in nginx configuration, with the severities used for code.
- CBOM: a protocol component per nginx TLS endpoint and version, with `pqc:tls:group` properties. Versions up to TLS 1.2
  without a classical group in the list are left out, with a note. `pqcscan:tls:groupsComplete` is `false` when some groups
  are not known; unknown names are in `pqcscan:tls:unrecognisedGroup`.
- `samples/Demo/nginx/nginx.conf`.

### Changed

- The console header counts nginx config files, when there are any, and writes "1 C# file", not "1 C# files".

## [0.4.0] - 2026-12-23

### Added

- PQC040: the certificate's purpose, from Extended Key Usage, Key Usage and Basic Constraints.
  - Every EKU in certificate order (code signing, TLS server and client, email, time stamping,
    OCSP signing, Microsoft document signing and lifetime signing, document encryption, any
    purpose); unknown EKUs as their OID. `CA` for CA:TRUE or keyCertSign. Without an EKU and not a
    CA: `any purpose (no EKU)`, as RFC 5280 does not restrict such a key.
  - Console: first in the detail column. CBOM: property `pqcscan:certificateUsage` on the
    certificate component. SARIF: in the result message.
  - Code-signing certificates get their own advice, by profile, as a note and as the certificate
    component's `pqcscan:recommendation`.
  - Notes for the Microsoft lifetime signing EKU and for RSA keys with `keyEncipherment`.
- `samples/Demo/certs/demo-codesign-rsa3072.crt`: a public code-signing certificate (no key).
- PQC033: signing and build scripts: `*.ps1`, `*.psm1`, `*.psd1`, `*.yml`, `*.yaml`, `*.props`, `*.targets`,
  `*.cmd`, `*.bat`, matched line by line, case-insensitively.
  - Signing commands (High, `sign`): `Set-AuthenticodeSignature`, `signtool sign`, `AzureSignTool sign`,
    `dotnet nuget sign`, `nuget sign`, `sign code` (.NET Foundation Sign CLI). The algorithm comes from the
    certificate, so it stays unknown.
  - Certificate loads (High, `other`): `X509Certificate2` (`::new`, `New-Object`), `Get-PfxCertificate`,
    `Import-PfxCertificate`, `Cert:\` paths to `My` stores and `-CodeSigningCert`. Trust stores are skipped.
  - `New-SelfSignedCertificate`: the key from `-KeyAlgorithm` and `-KeyLength` (RSA-2048 when neither is
    given), the purpose from `-Type`.
  - `Protect-CmsMessage` / `Unprotect-CmsMessage`: Critical, RSA key transport.
  - Notes for timestamp servers (the timestamp authority signs with RSA/ECDSA too), signtool's legacy `/t`,
    and `/fd` / `/td` digests, with SHA-1 noted as weak. In `--profile cnsa2`, SHA-1 and SHA-256 digests are
    PQC051, as in C#.
  - Comments are skipped. PowerShell backtick and batch caret continuations are joined, keeping the first
    line's number. Splatted hashtables are followed, with bare or quoted keys and with what the variable holds at
    that line; when that is not known, or a key cannot be read, `New-SelfSignedCertificate` is reported without a key
    algorithm.
- PQC042: PFX passwords written in plain text (Critical): `signtool /p`, `ConvertTo-SecureString -AsPlainText`,
  `nuget sign --certificate-password`, `sign code certificate-store --password`, the second argument of
  `X509Certificate2`. Variables are not flagged. A secret-handling finding, not a quantum one.
  The value is shown as `***`, as are the values of other options and variables named like a secret on the same line.
- CBOM: a related-crypto-material component of type `password`, without a value, for each line with a PQC042 finding.
- `samples/Demo/build/`: a signing module and a pipeline.

### Changed

- The console header counts script files.

### Fixed

- Files in hidden folders are scanned. On Linux and macOS every dot-folder counts as hidden, so `.github/workflows`
  and `.ssh` were skipped there but not on Windows.
- Excluded folders such as `.git` and `node_modules` are no longer read before being left out.

## [0.3.0] - 2026-12-09

### Added

- PQC041: private keys in `.key` files and in OpenSSH key files (`id_rsa`, `id_dsa`, `id_ecdsa`,
  `id_ed25519`).
  - A file is reported only if it has a PEM private-key label or parses as DER PKCS#8. Other files
    with these names are skipped silently.
  - The key's algorithm comes from the PKCS#8 OID, with the EC curve from its parameters. For
    OpenSSH keys it comes from the public key blob, which is readable even when the key is
    encrypted. Encrypted PKCS#8 keys are reported without an algorithm.
  - Quantum-safe keys (ML-DSA, ML-KEM, SLH-DSA) are inventory (Info).
  - In the CBOM, the private-key component points at its algorithm (`algorithmRef`).
- PQC030: Kestrel `SslProtocols` in JSON configuration: `Kestrel:EndpointDefaults`,
  `Kestrel:Endpoints:<name>` and their `Sni:<host>` overrides.
  - Keys and protocol names match case-insensitively. Comments and trailing commas are allowed.
  - The finding's symbol is the configuration path.
  - Same severities and notes as TLS versions set in code, and a CBOM protocol component.
- PQC030: `ServicePointManager.SecurityProtocol`. `SecurityProtocolType` values are decoded like
  `SslProtocols`. A note says that on .NET Core and later it affects only `HttpWebRequest`,
  `WebClient` and `FtpWebRequest`.
- PQC001-PQC004: key size set after the key is created.
  - The `KeySize` property: `rsa.KeySize = 1024` in the same method, or `_rsa.KeySize = 3072`
    anywhere in the class, partial classes included.
  - An object initializer: `new RSACng { KeySize = 1024 }`,
    `new DSACryptoServiceProvider { KeySize = 1024 }`.
  - For ECDSA and ECDH, `KeySize` 256, 384 or 521 means P-256, P-384 or P-521.
  - A key given several different sizes keeps an unknown size.
- PQC002/PQC003: curves from `ECCurve.CreateFromFriendlyName`, `CreateFromValue` and
  `CreateFromOid` (`new Oid(...)`, `Oid.FromFriendlyName`, `Oid.FromOidValue`), with constant
  strings, directly or through a curve variable.
  - The names and OIDs of the NIST curves (`nistP384`, `ECDSA_P384`, `secp384r1`,
    `1.3.132.0.34`, …) map to P-256, P-384 or P-521, in any case. Other curves keep their name.

### Changed

- The version shown by `--version`, the console report, the CBOM and the SARIF comes from
  `<Version>` in `PqcScan.csproj`. It is no longer a second copy in code.
- The PQC030 rule description mentions Kestrel JSON configuration.

### Fixed

- Output redirected to a file, a pipe or a CI log is UTF-8, without a byte order mark. On Windows
  it used the console's code page, which turned `↳` and `→` into `?`, `×` into `x`, and lost
  paths in other scripts. Output to the console itself was not affected.

## [0.2.0] - 2026-12-06

### Added

- `--profile nist|cnsa2` (default `nist`).
  - `cnsa2` also reports what CNSA 2.0 does not allow: ECDH/ECDSA on curves other than P-384 or
    P-521, ML-KEM-512/768, ML-DSA-44/65, SLH-DSA, explicit AES below 256 bits, SHA-1 and SHA-256.
  - The `cnsa2` report ends with a CNSA 2.0 readiness block.
- Medium severity: not quantum-vulnerable, but not CNSA 2.0 compliant or blocking the PQC
  migration. `--fail-on medium`.
- PQC020: ASP.NET Core Data Protection key ring encrypted with RSA (`ProtectKeysWithCertificate`,
  `ProtectKeysWithAzureKeyVault`).
- PQC030: TLS versions set in code: `SslServerAuthenticationOptions`,
  `SslClientAuthenticationOptions` (also `SocketsHttpHandler.SslOptions`), `HttpClientHandler` and
  Kestrel `HttpsConnectionAdapterOptions`. SSL 3.0 and TLS 1.0/1.1 are High; TLS 1.2 without
  TLS 1.3 is Medium.
- PQC031: SSH key types in C# literals and JSON.
- PQC032: CMS signing and verification (`SignedCms`, `CmsSigner`).
- PQC040: certificates in `.pem`, `.crt`, `.cer` and `.der` files, with a note when one is valid
  past 2030 (NIST IR 8547).
- PQC041: private key material in PEM files. `.pfx` and `.p12` files are reported as present and
  never opened.
- CBOM: certificates are CycloneDX 1.6 `certificate` components, linked to their signature,
  public-key and private-key `related-crypto-material` components. TLS versions are `protocol`
  components.
- `--sarif <file>`: SARIF 2.1.0 for GitHub code scanning.
- Test project, with snapshots of the `samples/Demo` output in both profiles.

### Changed

- Sources moved to `src/`. README, samples and license added.

[Unreleased]: https://github.com/kapitaneo/PqcScan/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/kapitaneo/PqcScan/releases/tag/v0.4.0
[0.3.0]: https://github.com/kapitaneo/PqcScan/releases/tag/v0.3.0
[0.2.0]: https://github.com/kapitaneo/PqcScan/pull/1
