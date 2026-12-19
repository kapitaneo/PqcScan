using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;

namespace PqcScan;

/// <summary>
/// Reads certificate and key files: X.509 certificates in PEM or DER (PQC040), PEM private key blocks,
/// DER PKCS#8 keys in .key files and PKCS#12 containers (PQC041). Key material is never printed or written
/// anywhere: a private key is reported by its format, algorithm and line. The algorithm comes from the PEM
/// label, the PKCS#8 AlgorithmIdentifier or the OpenSSH public key; the private key fields are never read.
/// A PKCS#12 file is reported by its name only.
/// </summary>
internal static class CertificateScanner
{
    private const long MaxFileBytes = 4 * 1024 * 1024;

    public static bool IsCertificateOrKeyFile(string file)
    {
        string extension = Path.GetExtension(file);
        return Catalog.CertificateExtensions.Contains(extension) || Catalog.Pkcs12Extensions.Contains(extension) || IsKeyFile(file);
    }

    /// <summary>*.key, id_rsa, id_ed25519, ...: only private keys are looked for, anything else is skipped silently.</summary>
    private static bool IsKeyFile(string file) =>
        Catalog.KeyFileExtensions.Contains(Path.GetExtension(file)) || Catalog.SshPrivateKeyFileNames.Contains(Path.GetFileName(file));

    public static IEnumerable<Finding> Scan(IEnumerable<string> files, Func<string, string> relative)
    {
        var findings = new List<Finding>();
        foreach (string file in files)
        {
            string path = relative(file);
            string extension = Path.GetExtension(file);

            if (Catalog.Pkcs12Extensions.Contains(extension))
            {
                // Presence only: opening it would mean trying passwords.
                findings.Add(PrivateKey(path, 1, "PKCS#12", "PKCS#12 file", "PKCS#12 container (not opened)"));
                continue;
            }

            byte[] bytes;
            try
            {
                if (new FileInfo(file).Length > MaxFileBytes) continue;
                bytes = File.ReadAllBytes(file);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                continue;
            }

            bool keyFile = IsKeyFile(file);
            if (bytes.AsSpan().IndexOf("-----BEGIN "u8) >= 0)
            {
                findings.AddRange(ScanPem(path, extension, Encoding.UTF8.GetString(bytes), certificates: !keyFile));
            }
            else if (keyFile)
            {
                // Binary: a DER PKCS#8 key, or something else that happens to be called .key (Keynote).
                if (TryReadPkcs8(bytes, out var algorithm))
                    findings.Add(PrivateKey(path, 1, Catalog.PrivateKeyPemLabels[Catalog.Pkcs8Label].Format, "DER private key", "PKCS#8 private key (DER)", algorithm));
            }
            else if (Certificate(path, extension, 1, bytes) is { } certificate)
            {
                findings.Add(certificate);
            }
        }
        return findings;
    }

    private static List<Finding> ScanPem(string path, string extension, string text, bool certificates)
    {
        var findings = new List<Finding>();

        // Private keys by label. A regex, not PemEncoding: legacy encrypted keys carry
        // Proc-Type/DEK-Info headers that RFC 7468 parsing rejects.
        foreach (Match match in Catalog.PrivateKeyPemRegex().Matches(text))
        {
            string label = match.Groups["label"].Value;
            var (format, family) = Catalog.PrivateKeyPemLabels.GetValueOrDefault(label, (label, null));
            var algorithm = label switch
            {
                Catalog.Pkcs8Label => PemBody(text, match.Index) is { } der && TryReadPkcs8(der, out var pkcs8) ? pkcs8 : null,
                Catalog.OpenSshLabel => PemBody(text, match.Index) is { } blob ? OpenSshKeyAlgorithm(blob) : null,
                _ => family is not null ? new KeyAlgorithm(family, null) : null,
            };
            findings.Add(PrivateKey(path, LineOf(text, match.Index), format, "PEM private key", $"-----BEGIN {label}-----", algorithm)
                with { EndColumn = match.Length + 1 });
        }

        // Key files (*.key, id_rsa) are for private keys; a certificate in one is not looked for.
        if (!certificates) return findings;

        // Certificates: every CERTIFICATE block, in order.
        int offset = 0;
        while (offset < text.Length && PemEncoding.TryFind(text.AsSpan(offset), out PemFields fields))
        {
            var span = text.AsSpan(offset);
            string label = span[fields.Label].ToString();
            int start = offset + fields.Location.Start.GetOffset(span.Length);
            if (Catalog.CertificatePemLabels.Contains(label))
            {
                byte[] der = Convert.FromBase64String(span[fields.Base64Data].ToString());
                if (Certificate(path, extension, LineOf(text, start), der) is { } certificate)
                    findings.Add(certificate with { EndColumn = LineLength(text, start) + 1 });
            }
            offset += fields.Location.End.GetOffset(span.Length);
        }
        return findings;
    }

    private static Finding? Certificate(string path, string extension, int line, byte[] der)
    {
        X509Certificate2 cert;
        try
        {
            cert = X509CertificateLoader.LoadCertificate(der);
        }
        catch (CryptographicException)
        {
            return null; // not a certificate, e.g. a DER-encoded key
        }

        using (cert)
        {
            if (!Catalog.PublicKeyOids.TryGetValue(cert.PublicKey.Oid.Value ?? "", out var key))
                return null; // unknown key algorithm: nothing to say about its quantum safety

            var family = key.Family;
            string? parameter = key.Parameter;
            int? keySize = null;
            if (family == Catalog.Rsa)
            {
                keySize = KeySize(() => cert.GetRSAPublicKey());
                parameter = keySize?.ToString();
            }
            else if (family == Catalog.Dsa)
            {
                keySize = KeySize(() => cert.GetDSAPublicKey());
                parameter = keySize?.ToString();
            }
            else if (family == Catalog.Ecdsa)
            {
                parameter = CurveOf(cert.PublicKey);
                keySize = KeySize(() => cert.GetECDsaPublicKey());
            }

            string signatureOid = cert.SignatureAlgorithm.Value ?? "";
            var (signatureName, signatureFamily) = Catalog.SignatureAlgorithmOids.TryGetValue(signatureOid, out var signature)
                ? (signature.Name, (AlgorithmFamily?)signature.Family)
                : (cert.SignatureAlgorithm.FriendlyName ?? signatureOid, null);

            var info = new CertificateInfo(
                cert.Subject,
                cert.Issuer,
                new DateTimeOffset(cert.NotBefore.ToUniversalTime()),
                new DateTimeOffset(cert.NotAfter.ToUniversalTime()),
                signatureName,
                signatureOid,
                signatureFamily,
                keySize,
                "X.509",
                extension.TrimStart('.').ToLowerInvariant());

            var notes = new List<string>();
            if (family.Status == QuantumStatus.Vulnerable && info.NotAfter > Catalog.NistDeprecation)
                notes.Add(Catalog.OutlivesDeprecationNote);

            var purpose = Purpose(cert);
            info = info with { Purpose = purpose.Label, CodeSigning = purpose.CodeSigning };
            if (purpose.LifetimeSigning) notes.Add(Catalog.LifetimeSigningNote);
            if (family == Catalog.Rsa && purpose.KeyEncipherment) notes.Add(Catalog.KeyEnciphermentNote);

            string issuer = info.Issuer == info.Subject ? "self-signed" : $"issuer {info.Issuer}";
            string snippet = Scanner.Trim($"{info.Purpose} · {info.Subject} · {issuer} · expires {info.NotAfter:yyyy-MM-dd}");

            return new Finding(family, parameter, "verify", Catalog.SeverityFor(family, "verify"),
                path, line, 1, "X.509 certificate", snippet)
            {
                EndLine = line,
                RuleId = Catalog.Certificates.Id,
                Kind = AssetKind.Certificate,
                Certificate = info,
                Notes = notes,
            };
        }
    }

    /// <summary>
    /// What the certificate is for: every EKU in certificate order (unknown ones as their OID), with "CA" first when
    /// Basic Constraints says CA:TRUE or Key Usage has keyCertSign. Without an EKU and not a CA the key is not restricted
    /// (RFC 5280 4.2.1.12).
    /// </summary>
    private static (string Label, bool CodeSigning, bool LifetimeSigning, bool KeyEncipherment) Purpose(X509Certificate2 cert)
    {
        var basic = cert.Extensions.OfType<X509BasicConstraintsExtension>().FirstOrDefault();
        var usage = cert.Extensions.OfType<X509KeyUsageExtension>().FirstOrDefault();
        var eku = cert.Extensions.OfType<X509EnhancedKeyUsageExtension>().FirstOrDefault();

        var ekuOids = eku is null ? [] : eku.EnhancedKeyUsages.Cast<Oid>().Select(o => o.Value ?? "").Where(v => v.Length > 0).ToList();
        bool ca = basic?.CertificateAuthority == true
                  || (usage is not null && usage.KeyUsages.HasFlag(X509KeyUsageFlags.KeyCertSign));

        var labels = new List<string>();
        if (ca) labels.Add(Catalog.CaPurpose);
        labels.AddRange(ekuOids.Select(oid => Catalog.EkuNames.GetValueOrDefault(oid, oid)));
        if (labels.Count == 0) labels.Add(Catalog.NoEkuPurpose);

        return (string.Join(", ", labels),
            ekuOids.Contains(Catalog.CodeSigningEku),
            ekuOids.Contains(Catalog.LifetimeSigningEku),
            usage is not null && usage.KeyUsages.HasFlag(X509KeyUsageFlags.KeyEncipherment));
    }

    private static Finding PrivateKey(string path, int line, string format, string symbol, string snippet, KeyAlgorithm? algorithm = null) =>
        new(Catalog.PrivateKeyMaterial, format, "other", Catalog.PrivateKeySeverity(algorithm), path, line, 1, symbol, snippet)
        {
            Kind = AssetKind.PrivateKey,
            EndLine = line,
            KeyAlgorithm = algorithm,
        };

    /// <summary>The DER inside the RFC 7468 PEM block that starts at index; null if the block is not plain PEM.</summary>
    private static byte[]? PemBody(string text, int index)
    {
        var span = text.AsSpan(index);
        if (!PemEncoding.TryFind(span, out PemFields fields) || fields.Location.Start.GetOffset(span.Length) != 0)
            return null;
        try
        {
            return Convert.FromBase64String(span[fields.Base64Data].ToString());
        }
        catch (FormatException)
        {
            return null;
        }
    }

    /// <summary>
    /// Reads the AlgorithmIdentifier of a PKCS#8 PrivateKeyInfo / OneAsymmetricKey (RFC 5958), and nothing after it:
    /// SEQUENCE { version INTEGER (0 or 1), SEQUENCE { algorithm OID, parameters }, privateKey OCTET STRING, ... }.
    /// The privateKey field is checked to be there but never read. False if the bytes are not PKCS#8; true with a
    /// null algorithm for PKCS#8 with an algorithm PqcScan does not know.
    /// </summary>
    private static bool TryReadPkcs8(byte[] der, out KeyAlgorithm? algorithm)
    {
        algorithm = null;
        try
        {
            var reader = new AsnReader(der, AsnEncodingRules.DER);
            var privateKeyInfo = reader.ReadSequence();
            if (reader.HasData) return false; // one structure, nothing after it

            if (!privateKeyInfo.TryReadInt32(out int version) || version is not (0 or 1)) return false;
            var identifier = privateKeyInfo.ReadSequence();
            string oid = identifier.ReadObjectIdentifier();
            if (!privateKeyInfo.HasData || privateKeyInfo.PeekTag() != Asn1Tag.PrimitiveOctetString) return false;

            if (Catalog.PublicKeyOids.TryGetValue(oid, out var key))
            {
                // EC keys: the named curve is in the AlgorithmIdentifier parameters, not in the key.
                string? parameter = key.Parameter;
                if (key.Family == Catalog.Ecdsa && identifier.HasData && identifier.PeekTag() == Asn1Tag.ObjectIdentifier)
                {
                    string curve = identifier.ReadObjectIdentifier();
                    parameter = Catalog.CurveOids.GetValueOrDefault(curve, curve);
                }
                algorithm = new KeyAlgorithm(key.Family, parameter);
            }
            return true;
        }
        catch (AsnContentException)
        {
            return false;
        }
    }

    /// <summary>
    /// The key type of an openssh-key-v1 private key (OpenSSH PROTOCOL.key), read from its first public key, which is
    /// stored in the clear even when the private keys are encrypted: "openssh-key-v1\0", string ciphername,
    /// string kdfname, string kdfoptions, uint32 number of keys, string publickey1, ... The first field of the public
    /// key blob is its type, e.g. "ssh-ed25519". The encrypted private section is never read.
    /// </summary>
    private static KeyAlgorithm? OpenSshKeyAlgorithm(byte[] blob)
    {
        if (!blob.AsSpan().StartsWith(Catalog.OpenSshKeyMagic)) return null;
        int offset = Catalog.OpenSshKeyMagic.Length;

        for (int i = 0; i < 3; i++) // ciphername, kdfname, kdfoptions
        {
            if (SshString(blob, ref offset, blob.Length) is null) return null;
        }
        if (blob.Length - offset < 4 || BinaryPrimitives.ReadUInt32BigEndian(blob.AsSpan(offset)) == 0) return null;
        offset += 4;

        if (SshString(blob, ref offset, blob.Length) is not { } publicKey) return null;
        int typeOffset = publicKey.Start;
        if (SshString(blob, ref typeOffset, publicKey.Start + publicKey.Length) is not { } type) return null;

        string keyType = Encoding.ASCII.GetString(blob, type.Start, type.Length);
        return Catalog.SshKeyTypes.TryGetValue(keyType, out var key) ? new KeyAlgorithm(key.Family, key.Parameter) : null;
    }

    /// <summary>An SSH wire-format string (uint32 length, then the bytes) at offset; null if it runs past end.</summary>
    private static (int Start, int Length)? SshString(byte[] data, ref int offset, int end)
    {
        if (end - offset < 4) return null;
        uint length = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(offset));
        if (length > (uint)(end - offset - 4)) return null;
        var value = (offset + 4, (int)length);
        offset += 4 + (int)length;
        return value;
    }

    /// <summary>The named curve OID in an EC SubjectPublicKeyInfo's parameters.</summary>
    private static string? CurveOf(PublicKey key)
    {
        if (key.EncodedParameters?.RawData is not { } parameters) return null;
        try
        {
            string oid = new AsnReader(parameters, AsnEncodingRules.DER).ReadObjectIdentifier();
            return Catalog.CurveOids.GetValueOrDefault(oid, oid);
        }
        catch (AsnContentException)
        {
            return null; // explicit curve parameters
        }
    }

    private static int? KeySize(Func<AsymmetricAlgorithm?> load)
    {
        try
        {
            using var key = load();
            return key?.KeySize;
        }
        catch (Exception ex) when (ex is CryptographicException or PlatformNotSupportedException)
        {
            return null;
        }
    }

    /// <summary>Length of the line starting at index, without the line break.</summary>
    private static int LineLength(string text, int index)
    {
        int end = text.IndexOf('\n', index);
        if (end < 0) end = text.Length;
        if (end > index && text[end - 1] == '\r') end--;
        return end - index;
    }

    private static int LineOf(string text, int index)
    {
        int line = 1;
        for (int i = 0; i < index; i++)
        {
            if (text[i] == '\n') line++;
        }
        return line;
    }
}
