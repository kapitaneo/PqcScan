# PqcScan

Finds quantum-vulnerable cryptography in .NET repositories: RSA, ECDSA, ECDH, DSA and EdDSA in C#,
JOSE algorithms, TLS versions, SSH key types, CMS signing, the ASP.NET Core Data Protection key ring,
certificates, committed private keys, and code signing in PowerShell, YAML, MSBuild and batch scripts.
It writes a **CycloneDX 1.6 CBOM** (Cryptography Bill of Materials) and **SARIF** for GitHub code
scanning, and checks against NIST IR 8547 or, with `--profile cnsa2`, NSA's CNSA 2.0.

NIST IR 8547 (final, October 2026) deprecates RSA, ECDSA and EdDSA after 2030 at every key size and
disallows them after 2035. The first step of any migration is knowing where that crypto lives. PqcScan
answers that for a .NET codebase in seconds.

```
Quantum-vulnerable cryptography
  KeyExchange.cs
    9:26    CRITICAL  PQC003  ECDH P-256 · keygen            using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
    10:16   CRITICAL  PQC003  ECDH P-256 · keyderive         return ecdh.DeriveKeyMaterial(peer);
    14:9    CRITICAL  PQC001  RSA · encrypt                  recipient.Encrypt(key, RSAEncryptionPadding.OaepSHA256);
  TokenService.cs
    11:33   HIGH      PQC001  RSA-2048 · keygen              private readonly RSA _rsa = RSA.Create(2048);
    14:32   HIGH      PQC001  RSA-2048 · other               new SigningCredentials(new RsaSecurityKey(_rsa), SecurityAlgorithms.RsaSha256);
    14:58   HIGH      PQC010  RS256 (JOSE) · sign            new SigningCredentials(new RsaSecurityKey(_rsa), SecurityAlgorithms.RsaSha256);
  appsettings.json
    4:18    HIGH      PQC010  RS256 (JOSE) · sign            "Algorithm": "RS256"

Quantum-safe and hybrid (inventory)
  PostQuantum.cs
    9:27    SAFE      PQC100  ML-KEM-768 · keygen            using MLKem kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
    12:30   SAFE      PQC101  ML-DSA-65 · keygen             using MLDsa signer = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
```

(Output for [`samples/Demo`](samples/Demo), shortened.)

## Run it

Requires the .NET 10 SDK.

```bash
# straight from the repo
dotnet run --project src -- path/to/your/solution

# or install as a global tool from a local build
dotnet pack src -c Release -o nupkg
dotnet tool install -g PqcScan --add-source ./nupkg
pqcscan path/to/your/solution --cbom cbom.json --sarif pqcscan.sarif
```

## Options

| Option | What it does |
| --- | --- |
| `[path]` | Folder or file to scan. Default: current folder |
| `--profile nist\|cnsa2` | `nist` (default): quantum-vulnerable cryptography (NIST IR 8547). `cnsa2`: also what CNSA 2.0 does not allow, see [Profiles](#profiles) |
| `--cbom <file>` | Also write a CycloneDX 1.6 CBOM (JSON) |
| `--sarif <file>` | Also write SARIF 2.1.0 for GitHub code scanning (Critical, High and Medium findings) |
| `--fail-on none\|medium\|high\|critical` | Exit code 1 if findings reach this level (for CI). Default: `none` |
| `--openssl <version>` | The OpenSSL version nginx runs on (`3.0` to `3.6`, `4.0`, `4.1`, also with a patch number: `3.5.7`): its default TLS groups are used where the nginx configuration leaves them to OpenSSL |
| `--exclude <dir>` | Skip folders with this name, repeatable. `bin`, `obj`, `.git`, `node_modules` are always skipped |
| `--no-color` | Plain output (also when `NO_COLOR` is set or output is redirected) |
| `--version` | Print the version |

Exit codes: `0` done, `1` findings at or above `--fail-on`, `2` bad arguments or scan error.

Output redirected to a file, a pipe or a CI log is UTF-8, without a byte order mark.
PowerShell reads the output of native commands in the console's code page, so before capturing it
in a variable, or in Windows PowerShell 5.1 before `>`, run:

```powershell
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
```

## What it finds

| Rule | Algorithm | Severity | Detected in |
| --- | --- | --- | --- |
| PQC001 | RSA | High (signatures), Critical (encrypt / key transport) | `RSA`, `RSACng`, `RSACryptoServiceProvider`, RSA formatters, `GetRSAPrivateKey()`, IdentityModel `RsaSecurityKey`, BouncyCastle RSA |
| PQC002 | ECDSA | High | `ECDsa*`, `GetECDsaPrivateKey()`, IdentityModel `ECDsaSecurityKey`, BouncyCastle `ECDsaSigner` |
| PQC003 | ECDH, DH, X25519 | Critical | `ECDiffieHellman*`, BouncyCastle agreements, NSec `KeyAgreementAlgorithm.X25519` |
| PQC004 | DSA | Critical | `DSA*`, BouncyCastle `DsaSigner` |
| PQC005 | EdDSA | High | BouncyCastle `Ed25519Signer`, NSec `SignatureAlgorithm.Ed25519` |
| PQC010 | JOSE algorithms | High / Critical | `"RS256"`, `"ES256"`, `"PS256"`, `"RSA-OAEP"`, `"ECDH-ES"`... in C# strings, `SecurityAlgorithms.*` and `*.json` config |
| PQC020 | RSA (Data Protection) | Critical | `ProtectKeysWithCertificate`, `ProtectKeysWithAzureKeyVault`: the ASP.NET Core Data Protection key ring is encrypted at rest with an RSA key |
| PQC030 | TLS versions | High (SSL 2.0/3.0, TLS 1.0/1.1), Medium (TLS 1.2 without TLS 1.3) | `EnabledSslProtocols` on `SslServerAuthenticationOptions` / `SslClientAuthenticationOptions` (also `SocketsHttpHandler.SslOptions`), `HttpClientHandler.SslProtocols`, Kestrel `HttpsConnectionAdapterOptions.SslProtocols`, `ServicePointManager.SecurityProtocol` (with a note: on .NET Core and later it affects only `HttpWebRequest`, `WebClient` and `FtpWebRequest`); in JSON config, `Kestrel:EndpointDefaults:SslProtocols`, `Kestrel:Endpoints:<name>:SslProtocols` and their `Sni:<host>` overrides; in nginx configuration, `ssl_protocols` |
| PQC031 | SSH key types | High; Critical for `ssh-dss` | `"ssh-rsa"`, `"ecdsa-sha2-nistp256"`, `"ssh-ed25519"`, `"ssh-dss"`... and public key lines (`"ssh-ed25519 AAAA..."`) in C# strings and JSON |
| PQC032 | CMS / PKCS#7 signing | High | `CmsSigner`, `SignedCms.CheckSignature`: code and document signing. A `CmsSigner` given an `MLDsa` key is inventory |
| PQC033 | Code signing in scripts | High (signing, certificate loads, certificate creation); Critical (`Protect-CmsMessage`) | `*.ps1`, `*.psm1`, `*.psd1`, `*.yml`, `*.yaml`, `*.props`, `*.targets`, `*.cmd`, `*.bat`: `Set-AuthenticodeSignature`, `signtool sign`, `AzureSignTool sign`, `dotnet nuget sign`, `nuget sign`, `sign code` (.NET Foundation Sign CLI); certificate loads (`X509Certificate2` `::new` / `New-Object`, `Get-PfxCertificate`, `Import-PfxCertificate`, `Cert:\...\My`, `-CodeSigningCert`; trust stores are skipped); `New-SelfSignedCertificate` with its key algorithm and size (RSA-2048 when neither is given); `Protect-CmsMessage` / `Unprotect-CmsMessage` (RSA key transport). Notes timestamp servers and signtool `/fd` / `/td` digests. Comments are skipped, PowerShell backtick continuations and splatting are followed |
| PQC034 | TLS key exchange groups | Critical (browser-like clients get a classical group, also when a hybrid is on; or no TLS 1.3); Medium (no group in common with them); `UNKNOWN` (left to the OpenSSL build or not known), Medium for `--fail-on` | nginx `*.conf` files with TLS server blocks: `ssl_ecdh_curve`, `ssl_conf_command Groups` |
| PQC040 | Certificates | High (RSA, ECDSA, EdDSA keys), Critical (DSA) | `*.pem`, `*.crt`, `*.cer`, `*.der`, PEM bundles or DER. Shows each certificate's purpose from Extended Key Usage, Key Usage and Basic Constraints (`Code signing`, `TLS server`, `CA`, `any purpose (no EKU)`...), with its own advice for code signing. Notes certificates valid past 2030, the Microsoft lifetime signing EKU and RSA keys allowed to encrypt keys (`keyEncipherment`) |
| PQC041 | Private keys | Critical; inventory if the key is ML-DSA, ML-KEM or SLH-DSA | PEM private key blocks in those files and in `*.key`, DER PKCS#8 in `*.key`, OpenSSH keys (`id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519`). The algorithm comes from the PEM label, the PKCS#8 AlgorithmIdentifier or the OpenSSH public key. `*.pfx` / `*.p12` are reported as present and never opened. Key contents are never printed |
| PQC042 | PFX password in plain text | Critical | A certificate password written as a literal: `signtool /p "..."`, `ConvertTo-SecureString "..." -AsPlainText` (also with the value piped in), `nuget sign --certificate-password` / `-CertificatePassword`, `sign code certificate-store --password`, the second argument of `X509Certificate2`. Variables (`$env:X`, `$(X)`, `${{ secrets.X }}`, `%X%`, `%1`) are not flagged. **A secret-handling finding, not a quantum one.** These values are shown as `***`, and so are the values of other options and variables named like a secret (`-kvs`, `--api-key`, `$password = '...'`) in the source line of any script finding |
| PQC050 | AES below 256 bits | Medium, `cnsa2` only | `aes.KeySize = 128`, `new AesCng { KeySize = 192 }` |
| PQC051 | SHA-1, SHA-256 | Medium, `cnsa2` only | `SHA256.HashData`, `SHA1.Create()`, `HashAlgorithmName.SHA256`, `HMACSHA256` |
| PQC100–103 | ML-KEM, ML-DSA, SLH-DSA, Composite ML-DSA | Safe; Medium in `cnsa2` outside CNSA 2.0 | .NET 10 `System.Security.Cryptography` PQC types, JOSE `"ML-DSA-65"` |
| PQC104 | Hybrid TLS key exchange | Safe; not judged by `cnsa2` yet | nginx servers whose groups give browser-like clients a hybrid (X25519MLKEM768) |

**Critical** means key agreement or encryption: data captured today can be decrypted later
("harvest now, decrypt later"). **High** means signatures: forgeable once a large quantum
computer exists, deprecated after 2030. **Medium** means not quantum-vulnerable but in the way:
TLS 1.2 without TLS 1.3 cannot negotiate a hybrid ML-KEM key exchange, and in the `cnsa2` profile,
anything outside CNSA 2.0.

Key sizes, curves and parameter sets are read from code where possible: `RSA.Create(2048)` → RSA-2048,
`ECCurve.NamedCurves.nistP256` → P-256, `MLKemAlgorithm.MLKem768` → ML-KEM-768. For calls such as
`_rsa.SignData(...)` PqcScan follows `_rsa` back to where it was created, and to a `KeySize` set
afterwards: `rsa.KeySize = 1024` in the same method, `_rsa.KeySize = 3072` in a constructor or any
member of the class, or `new RSACng { KeySize = 1024 }`. For ECDSA and ECDH, `KeySize` 256, 384 or
521 means P-256, P-384 or P-521. If a key is given several different sizes, its size stays unknown.
Curves given by name or OID are read too, when the string is a constant:
`ECCurve.CreateFromFriendlyName("secp384r1")`, `ECCurve.CreateFromValue("1.3.132.0.34")`, or
`ECCurve.CreateFromOid(...)` with `new Oid(...)`, `Oid.FromFriendlyName(...)` or `Oid.FromOidValue(...)`.
The CNG, SEC 2 and X9.62 names and the OIDs of the NIST curves (`ECDSA_P384`, `secp384r1`,
`prime256v1`, …) all map to P-256, P-384 or P-521, in any case; other curves keep their name.

### TLS key exchange in nginx

.NET apps often run behind nginx, and the TLS key exchange is set there. PqcScan reads the servers in `*.conf` files
that are nginx configuration by content: values inherited from `http`, `include` (relative to the main
configuration, inside the scanned folder), each `server_name` with each TLS port.

- Whether a client gets the hybrid depends on order and tuples, not only on which groups are listed. PqcScan applies
  the selection algorithm documented for OpenSSL 3.5 to a browser-like client (key shares for X25519MLKEM768 and X25519):
  `X25519MLKEM768/X25519` gives it the hybrid, `X25519/X25519MLKEM768` and `MLKEM1024:X25519` give it X25519.
  `ssl_prefer_server_ciphers on` is taken into account. A classical outcome is Critical even when a hybrid is listed; a
  note says which clients do get the hybrid.
- `DEFAULT`, `auto` or no directive: the list comes from the OpenSSL build and is reported as such, neither safe nor classical.
  With `--openssl 3.5` PqcScan uses the default list in the source of that version (from 3.5 on it starts with
  X25519MLKEM768; before, it is classical). `openssl.cnf` and distribution patches can change it. The option does not
  change how lists written in the configuration are read.
- A group name PqcScan does not know is kept and noted.

The codes and the expected results were checked against the
[PQC TLS Key-Exchange Regression Dataset](https://zenodo.org/records/24992265) v2.0.0 by Georgios Feretzakis and
Alexandros Papaspyridis (CC BY 4.0).

## Profiles

`--profile nist` (the default) reports quantum-vulnerable cryptography per NIST IR 8547 and lists
quantum-safe algorithms as inventory.

`--profile cnsa2` checks the same code against NSA's CNSA 2.0 suite:

- ML-KEM-512/768, ML-DSA-44/65, SLH-DSA, and ML-KEM or ML-DSA whose parameter set cannot be read
  become **Medium**: CNSA 2.0 requires ML-KEM-1024 and ML-DSA-87.
- AES below 256 bits (PQC050) and SHA-1 or SHA-256 (PQC051) are reported as **Medium** where the
  code names them explicitly.
- Quantum-vulnerable findings keep their severity and get notes: ECDH/ECDSA curves other than P-384
  and P-521 (or an unknown curve), RSA and DH below 3072 bits, and DSA, EdDSA and X25519, which are
  in neither CNSA 1.0 nor CNSA 2.0. JOSE and SSH names are checked as the algorithm behind them.
- TLS 1.2 without TLS 1.3 also notes that CNSA 2.0 needs TLS 1.3 with ML-KEM-1024
  (X25519MLKEM768 uses ML-KEM-768).
- A readiness block sums it up:

```
CNSA 2.0 readiness
  Key establishment  ML-KEM-1024                        not ready  RSA ×3, ECDH P-256 ×2, ML-KEM-768 ×2, TLS 1.2 ×2, TLS 1.1 ×1
  Symmetric          AES-256                            not ready  AES-128 ×1
  Hashing            SHA-384 / SHA-512                  not ready  SHA-256 ×2
  Certificates       ML-DSA-87 certificates             not ready  RSA-2048 ×1
  CNSSP 15: CNSA 2.0 is required in all new NSS acquisitions from January 1, 2027.
```

(Shortened, from `samples/Demo`.) The January 1, 2027 date for new National Security Systems
acquisitions comes from CNSSP 15 as quoted in NSA's
[CNSA 2.0 FAQ v2.2](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_v2.2.PDF).
The interim CNSA 1.0 minimums used in the notes (RSA-3072, P-384) follow NSA's advisory
[Immediate Actions to Push Toward Post-Quantum (PP-26-4956)](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF).

## CBOM

`--cbom cbom.json` writes one `cryptographic-asset` component per algorithm and parameter set, with:

- `cryptoProperties.algorithmProperties`: `primitive`, `parameterSetIdentifier`, `cryptoFunctions`,
  `classicalSecurityLevel`, `nistQuantumSecurityLevel` (0 for quantum-vulnerable)
- `evidence.occurrences`: every file, line, column and symbol where it is used
- `properties`: the PqcScan rule, quantum status and recommendation

Beyond algorithms:

- **Certificates**: a `certificate` component (`certificateProperties`: subject, issuer, validity,
  format, extension) whose `signatureAlgorithmRef` points at the signature algorithm and whose
  `subjectPublicKeyRef` points at a `related-crypto-material` public key, which in turn names its
  algorithm (`algorithmRef`).
- **Private keys**: a `related-crypto-material` component of type `private-key` with its format, its
  location and, when the key file names it, its algorithm (`algorithmRef`). The key itself is never
  written.
- **TLS versions**: `protocol` components with `protocolProperties.type` and `version`.
- **TLS endpoints** (nginx): a `protocol` component per `host:port` and version, with one `pqc:tls:group` property (the
  IANA code) for each configured group usable in that version, the list as written in `pqcscan:tls:groupList`, and
  where it comes from in `pqcscan:tls:groupSource` (`configuration`, `openssl-build`, `openssl-default:<version>` with
  `--openssl`, `not-known`). This is what is configured, not what was observed on the wire.
  When some or all groups are not known, `pqcscan:tls:groupsComplete` is `false`, and names PqcScan does not know are in
  `pqcscan:tls:unrecognisedGroup`: the `pqc:tls:group` properties are then not the whole list.
  Without `--openssl`, an endpoint whose groups come from the OpenSSL build has no `pqc:tls:group`: a CBOM reader that treats
  an inventory as complete will read the empty group list as "no groups".
- With `--profile cnsa2`, the profile is recorded in `metadata.properties`.

Any tool that reads CycloneDX 1.6 can load it.

## SARIF (GitHub code scanning)

`--sarif pqcscan.sarif` writes SARIF 2.1.0 with one rule per PqcScan rule (the recommendation is the
rule's help text) and one result per finding: Critical → `error`, High → `warning`, Medium → `note`.
Quantum-safe inventory stays in the console report and the CBOM.

Paths are relative to the git repository root, which is how GitHub resolves them; outside a
repository they are relative to the scanned folder (`%SRCROOT%`). `upload-sarif` adds the
fingerprints GitHub uses to track alerts between runs. To upload both profiles, run the scan twice
and give each upload its own `category`.

## In CI (GitHub Actions)

```yaml
name: pqc-scan
on: [push, pull_request]

jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # upload-sarif creates code scanning alerts
      actions: read            # needed by upload-sarif in private repositories
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-dotnet@v6
        with:
          dotnet-version: '10.0.x'
      - name: Install PqcScan
        run: |
          git clone --depth 1 https://github.com/kapitaneo/PqcScan /tmp/pqcscan
          dotnet pack /tmp/pqcscan/src -c Release -o /tmp/nupkg
          dotnet tool install -g PqcScan --add-source /tmp/nupkg
      - name: Scan
        run: pqcscan . --cbom cbom.json --sarif pqcscan.sarif --fail-on critical
      # Upload even when --fail-on failed the scan step, as long as the files were written.
      - name: Upload to code scanning
        if: ${{ !cancelled() && hashFiles('pqcscan.sarif') != '' }}
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: pqcscan.sarif
          category: pqcscan
      - uses: actions/upload-artifact@v7
        if: ${{ !cancelled() && hashFiles('cbom.json') != '' }}
        with:
          name: cbom
          path: cbom.json
```

Alerts appear under **Security → Code scanning**.

## How it works

- All `.cs` files go into one Roslyn compilation that references the running .NET 10 runtime, so
  calls into `System.Security.Cryptography` resolve semantically, including inheritance
  (`RSACng` is RSA) and methods that return keys (`GetRSAPrivateKey()`).
- When the ASP.NET Core shared framework is installed next to the runtime (it comes with the .NET
  SDK), it is referenced too, so Data Protection, Kestrel options and
  `System.Security.Cryptography.Pkcs` resolve. Without it those APIs are matched by name, with the
  same findings.
- Third-party libraries (Microsoft.IdentityModel, BouncyCastle, NSec) are not referenced, so their
  types are matched by name.
- JSON files are searched for JOSE `alg` values and SSH key types, and read as JSON (comments and
  trailing commas allowed) for the `SslProtocols` arrays Kestrel reads. Configuration keys and
  protocol names match case-insensitively, as Kestrel matches them; a single string is ignored by
  Kestrel and so by PqcScan.
- Certificate files are parsed with `X509CertificateLoader`. Private keys are recognized by their
  PEM label, or in `*.key` files as DER PKCS#8. Their algorithm is read from the label, the PKCS#8
  AlgorithmIdentifier or the OpenSSH public key, never from the private key fields. A `*.key` file
  that holds neither (a Keynote file, say) is skipped silently. PKCS#12 files are never opened, so
  no password is ever tried.

## Limitations

- C#, JSON, certificate/key files, signing/build scripts (PowerShell, YAML, MSBuild `.props`/`.targets`, batch) and nginx configuration only:
  no VB.NET, F#, Razor, `.csproj` or other XML config.
- Scripts are matched line by line: values built at run time (variables, string concatenation, a signtool path in a
  variable), lines over 32,767 characters, multi-line YAML block scalars and PowerShell parameters spread over lines without a backtick are missed.
  The signing algorithm comes from the certificate, so a signing step is reported without one.
- The console report shows the source line of a finding. In scripts, passwords are masked where PqcScan can tell that a
  value is one (see PQC042); a secret passed in another way, such as an option of a tool it does not know, is shown as written.
- nginx: `stream` and `mail` servers and `proxy_ssl_*` (nginx as a client) are not read, nor are files with other names than
  `*.conf` unless included. TLS versions limited through `ssl_conf_command` are noted, not evaluated. When several servers
  share a port, OpenSSL may use the default server's group list for all of them: each server's own list is reported, with a
  note where they differ. A TLS version up to 1.2 that is on, but has no classical group in the list, is left out of the
  CBOM and noted (`pqcscan:tls:note`): it could only use a key exchange without ECDHE (RSA key transport or DHE, which need
  an RSA certificate and such suites), and cannot complete with an ECDSA certificate. PqcScan reads neither the certificate
  type nor the suites for this.
- No full data-flow analysis: a key created in one method and passed around may show without a size.
- Name-based matches can produce false positives, for example an unrelated string `"ES256"`.
- TLS versions left to the OS are not known, and only JSON files are read for Kestrel's
  `SslProtocols`: environment variables, command-line arguments and other configuration sources are
  not.
- Binary private keys are recognized only as PKCS#8 in `.key` files: DER PKCS#1 or SEC1 keys, and
  DER keys under other extensions, are not. RSA key sizes of private keys are not read.
- SSH algorithm lists in one string (`"ssh-ed25519,rsa-sha2-512"`) are not split.
- A `CmsSigner` built from a certificate alone is reported as High even if its key is ML-DSA; only a
  signer given an `MLDsa`, `SlhDsa` or `CompositeMLDsa` key directly counts as quantum-safe.
- Certificates and keys in HSMs, Key Vault or certificate stores are outside its view.

## Roadmap

- Roslyn analyzer package: the same rules as warnings in the IDE
- `.csproj` / solution loading for exact project references

## License

MIT
