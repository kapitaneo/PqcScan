using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;

namespace PqcScan;

/// <summary>
/// Reads certificate and key files: X.509 certificates in PEM or DER (PQC040), PEM private key blocks
/// and PKCS#12 containers (PQC041). Key material is never decoded, printed or written anywhere:
/// a private key is reported by its PEM label and line, a PKCS#12 file by its name only.
/// </summary>
internal static class CertificateScanner
{
    private const long MaxFileBytes = 4 * 1024 * 1024;

    public static bool IsCertificateOrKeyFile(string file)
    {
        string extension = Path.GetExtension(file);
        return Catalog.CertificateExtensions.Contains(extension) || Catalog.Pkcs12Extensions.Contains(extension);
    }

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

            if (bytes.AsSpan().IndexOf("-----BEGIN "u8) >= 0)
                findings.AddRange(ScanPem(path, extension, Encoding.UTF8.GetString(bytes)));
            else if (Certificate(path, extension, 1, bytes) is { } certificate)
                findings.Add(certificate);
        }
        return findings;
    }

    private static List<Finding> ScanPem(string path, string extension, string text)
    {
        var findings = new List<Finding>();

        // Private keys by label only. A regex, not PemEncoding: legacy encrypted keys carry
        // Proc-Type/DEK-Info headers that RFC 7468 parsing rejects.
        foreach (Match match in Catalog.PrivateKeyPemRegex().Matches(text))
        {
            string label = match.Groups["label"].Value;
            string format = Catalog.PrivateKeyPemLabels.GetValueOrDefault(label, label);
            findings.Add(PrivateKey(path, LineOf(text, match.Index), format, "PEM private key", $"-----BEGIN {label}-----")
                with { EndColumn = match.Length + 1 });
        }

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

            string issuer = info.Issuer == info.Subject ? "self-signed" : $"issuer {info.Issuer}";
            string snippet = Scanner.Trim($"{info.Subject} · {issuer} · expires {info.NotAfter:yyyy-MM-dd}");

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

    private static Finding PrivateKey(string path, int line, string format, string symbol, string snippet) =>
        new(Catalog.PrivateKeyMaterial, format, "other", Severity.Critical, path, line, 1, symbol, snippet)
        {
            Kind = AssetKind.PrivateKey,
            EndLine = line,
        };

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
