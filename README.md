# PqcScan

Finds quantum-vulnerable cryptography in .NET code (RSA, ECDSA, ECDH, DSA, EdDSA, JOSE algorithms)
and writes a **CycloneDX 1.6 CBOM** (Cryptography Bill of Materials).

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
pqcscan path/to/your/solution --cbom cbom.json
```

## Options

| Option | What it does |
| --- | --- |
| `[path]` | Folder or file to scan. Default: current folder |
| `--cbom <file>` | Also write a CycloneDX 1.6 CBOM (JSON) |
| `--sarif <file>` | Also write SARIF 2.1.0 for GitHub code scanning (Critical, High and Medium findings) |
| `--fail-on none\|high\|critical` | Exit code 1 if findings reach this level (for CI). Default: `none` |
| `--exclude <dir>` | Skip folders with this name, repeatable. `bin`, `obj`, `.git`, `node_modules` are always skipped |
| `--no-color` | Plain output (also when `NO_COLOR` is set or output is redirected) |

Exit codes: `0` done, `1` findings at or above `--fail-on`, `2` bad arguments or scan error.

## What it finds

| Rule | Algorithm | Severity | Detected in |
| --- | --- | --- | --- |
| PQC001 | RSA | High (signatures), Critical (encrypt / key transport) | `RSA`, `RSACng`, `RSACryptoServiceProvider`, RSA formatters, `GetRSAPrivateKey()`, IdentityModel `RsaSecurityKey`, BouncyCastle RSA |
| PQC002 | ECDSA | High | `ECDsa*`, `GetECDsaPrivateKey()`, IdentityModel `ECDsaSecurityKey`, BouncyCastle `ECDsaSigner` |
| PQC003 | ECDH, DH, X25519 | Critical | `ECDiffieHellman*`, BouncyCastle agreements, NSec `KeyAgreementAlgorithm.X25519` |
| PQC004 | DSA | Critical | `DSA*`, BouncyCastle `DsaSigner` |
| PQC005 | EdDSA | High | BouncyCastle `Ed25519Signer`, NSec `SignatureAlgorithm.Ed25519` |
| PQC010 | JOSE algorithms | High / Critical | `"RS256"`, `"ES256"`, `"PS256"`, `"RSA-OAEP"`, `"ECDH-ES"`... in C# strings, `SecurityAlgorithms.*` and `*.json` config |
| PQC100–103 | ML-KEM, ML-DSA, SLH-DSA, Composite ML-DSA | Safe | .NET 10 `System.Security.Cryptography` PQC types, JOSE `"ML-DSA-65"` |

**Critical** means key agreement or encryption: data captured today can be decrypted later
("harvest now, decrypt later"). **High** means signatures: forgeable once a large quantum
computer exists, deprecated after 2030.

Key sizes, curves and parameter sets are read from code where possible: `RSA.Create(2048)` → RSA-2048,
`ECCurve.NamedCurves.nistP256` → P-256, `MLKemAlgorithm.MLKem768` → ML-KEM-768. For calls such as
`_rsa.SignData(...)` PqcScan follows `_rsa` back to where it was created.

## CBOM

`--cbom cbom.json` writes one `cryptographic-asset` component per algorithm and parameter set, with:

- `cryptoProperties.algorithmProperties`: `primitive`, `parameterSetIdentifier`, `cryptoFunctions`,
  `classicalSecurityLevel`, `nistQuantumSecurityLevel` (0 for quantum-vulnerable)
- `evidence.occurrences`: every file, line, column and symbol where it is used
- `properties`: the PqcScan rule, quantum status and recommendation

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
- Third-party libraries (Microsoft.IdentityModel, BouncyCastle, NSec) are not referenced, so their
  types are matched by name.
- JSON files are searched for JOSE `alg` values.

## Limitations

- C# and JSON only: no VB.NET, F#, Razor, XML config or certificate stores yet.
- No full data-flow analysis: a key created in one method and passed around may show without a size.
- Name-based matches can produce false positives, for example an unrelated string `"ES256"`.
- TLS settings, certificates and keys in HSMs or Key Vault are outside its view.

## Roadmap

- Roslyn analyzer package: the same rules as warnings in the IDE
- `.csproj` / solution loading for exact project references
- Certificate and key file scanning (PEM, PFX)

## License

MIT
