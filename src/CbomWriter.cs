using System.Text.Json;
using System.Text.Json.Nodes;

namespace PqcScan;

/// <summary>
/// Writes a CycloneDX 1.6 Cryptography Bill of Materials (CBOM): one cryptographic-asset
/// component per algorithm and parameter set, with every place it occurs as evidence.
/// Certificate files add a certificate component, its subject public key (related-crypto-material
/// pointing at the algorithm) and its signature algorithm; private keys add a related-crypto-material
/// component without a value, as do passwords written in plain text; TLS versions enabled in code add protocol components,
/// and so does each TLS endpoint of a server configuration, one per version, with its key exchange groups.
/// </summary>
public static class CbomWriter
{
    public static string Create(ScanResult result)
    {
        var components = new JsonArray();

        // Algorithms used in code and config, certificates' public key algorithms, and the algorithms of private keys
        // found in the repository (which the private-key component points at).
        var uses = result.Findings
            .Where(f => f.Kind is AssetKind.Algorithm or AssetKind.Certificate)
            .Select(f => (Algorithm: (f.Family, f.Parameter), Finding: f))
            .Concat(result.Findings
                .Where(f => f is { Kind: AssetKind.PrivateKey, KeyAlgorithm: not null })
                .Select(f => (Algorithm: (f.KeyAlgorithm!.Family, f.KeyAlgorithm.Parameter), Finding: f)));
        foreach (var use in uses.GroupBy(u => u.Algorithm).OrderBy(g => Catalog.AssetName(g.Key.Family, g.Key.Parameter)))
        {
            var (family, parameter) = use.Key;
            var asset = use.Select(u => u.Finding).ToList();
            string name = Catalog.AssetName(family, parameter);
            var functions = asset.Select(f => f.Function).Distinct().OrderBy(f => f).ToList();

            var algorithm = new JsonObject
            {
                ["primitive"] = PrimitiveFor(family, functions),
                ["executionEnvironment"] = "software-plain-ram",
                ["implementationPlatform"] = "generic",
                ["cryptoFunctions"] = new JsonArray(functions.Select(f => (JsonNode)f).ToArray()),
            };
            if (parameter is not null) algorithm["parameterSetIdentifier"] = parameter;
            if (Catalog.ClassicalLevel(family, parameter) is int classical) algorithm["classicalSecurityLevel"] = classical;
            if (Catalog.NistQuantumLevel(family, parameter) is int quantum) algorithm["nistQuantumSecurityLevel"] = quantum;

            var cryptoProperties = new JsonObject
            {
                ["assetType"] = "algorithm",
                ["algorithmProperties"] = algorithm,
            };
            if (Catalog.OidFor(family, parameter) is string oid) cryptoProperties["oid"] = oid;

            // CycloneDX properties allow repeated names: one pqcscan:rule per rule that reported this asset.
            var properties = new JsonArray();
            foreach (string rule in asset.Select(f => f.RuleId).Distinct().Order(StringComparer.Ordinal))
            {
                properties.Add(Property("pqcscan:rule", rule));
            }
            properties.Add(Property("pqcscan:quantumStatus", family.Status.ToString().ToLowerInvariant()));
            if (family.Usage is { } usage) properties.Add(Property("pqcscan:usage", usage));
            properties.Add(Property("pqcscan:recommendation", Profiles.Recommendation(family, result.Profile)));

            components.Add(new JsonObject
            {
                ["type"] = "cryptographic-asset",
                ["bom-ref"] = AlgorithmRef(name),
                ["name"] = name,
                ["cryptoProperties"] = cryptoProperties,
                ["evidence"] = Evidence(asset),
                ["properties"] = properties,
            });
        }

        // Findings with endpoints (server configuration) are recorded on the endpoint components below.
        var protocols = result.Findings.Where(f => f is { Kind: AssetKind.Protocol, Endpoints.Count: 0 });
        foreach (var protocol in protocols.GroupBy(f => (f.Family, f.Parameter)).OrderBy(g => g.First().AssetName, StringComparer.Ordinal))
        {
            components.Add(Protocol(protocol.ToList(), result.Profile));
        }
        foreach (var component in Endpoints(result)) components.Add(component);

        var certificates = result.Findings.Where(f => f is { Kind: AssetKind.Certificate, Certificate: not null }).ToList();
        foreach (var signature in certificates.GroupBy(f => f.Certificate!.SignatureAlgorithmOid).OrderBy(g => g.First().Certificate!.SignatureAlgorithm, StringComparer.Ordinal))
        {
            components.Add(SignatureAlgorithm(signature.First().Certificate!, signature));
        }
        foreach (var f in certificates)
        {
            components.Add(Certificate(f, result.Profile));
            components.Add(PublicKey(f));
        }
        foreach (var f in result.Findings.Where(f => f.Kind == AssetKind.PrivateKey))
        {
            components.Add(PrivateKey(f, result.Profile));
        }
        foreach (var line in result.Findings.Where(f => f.Kind == AssetKind.Secret).GroupBy(FileRef))
        {
            components.Add(Password(line.ToList(), result.Profile));
        }

        var metadata = new JsonObject
        {
            ["timestamp"] = DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ"),
            ["tools"] = new JsonObject
            {
                ["components"] = new JsonArray(new JsonObject
                {
                    ["type"] = "application",
                    ["name"] = "PqcScan",
                    ["version"] = Cli.Version,
                }),
            },
            ["component"] = new JsonObject
            {
                ["type"] = "application",
                ["bom-ref"] = "scanned-root",
                ["name"] = Path.GetFileName(result.Root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)),
            },
        };
        if (result.Profile != Profile.Nist)
        {
            metadata["properties"] = new JsonArray(Property("pqcscan:profile", result.Profile.ToString().ToLowerInvariant()));
        }

        var bom = new JsonObject
        {
            ["bomFormat"] = "CycloneDX",
            ["specVersion"] = "1.6",
            ["serialNumber"] = $"urn:uuid:{Guid.NewGuid()}",
            ["version"] = 1,
            ["metadata"] = metadata,
            ["components"] = components,
        };

        return bom.ToJsonString(new JsonSerializerOptions { WriteIndented = true });
    }

    // ---------------- protocols ----------------

    /// <summary>A protocol version enabled in code, e.g. TLS 1.2: protocolProperties type and version.</summary>
    private static JsonObject Protocol(IReadOnlyList<Finding> findings, Profile profile)
    {
        var first = findings[0];
        var version = Catalog.TlsVersions.Values.FirstOrDefault(v => v.Name == first.Parameter);
        var protocolProperties = new JsonObject { ["type"] = version?.ProtocolType ?? "unknown" };
        if (version is not null) protocolProperties["version"] = version.Version;

        var properties = new JsonArray();
        foreach (string rule in findings.Select(f => f.RuleId).Distinct().Order(StringComparer.Ordinal))
        {
            properties.Add(Property("pqcscan:rule", rule));
        }
        properties.Add(Property("pqcscan:recommendation", Profiles.Recommendation(first.Family, profile)));

        return new JsonObject
        {
            ["type"] = "cryptographic-asset",
            ["bom-ref"] = $"crypto/protocol/{Slug(first.AssetName)}",
            ["name"] = first.AssetName,
            ["cryptoProperties"] = new JsonObject
            {
                ["assetType"] = "protocol",
                ["protocolProperties"] = protocolProperties,
            },
            ["evidence"] = Evidence(findings),
            ["properties"] = properties,
        };
    }

    // ---------------- TLS endpoints ----------------

    /// <summary>
    /// One protocol component per endpoint and TLS version, named "host:port", with a pqc:tls:group property (the IANA code)
    /// for each configured group usable in that version. The property is a convention of the PQC TLS Key-Exchange Regression
    /// Dataset (https://zenodo.org/records/24992265). Its pqc:tls:observed-absent-group is never written: a group that is
    /// missing from a configuration was not observed to be absent.
    /// </summary>
    private static IEnumerable<JsonObject> Endpoints(ScanResult result)
    {
        var refs = new HashSet<string>(StringComparer.Ordinal);
        var endpoints = result.Findings.SelectMany(f => f.Endpoints.Select(e => (Endpoint: e, Finding: f))).GroupBy(x => x.Endpoint, x => x.Finding)
            .OrderBy(g => g.Key.Name, StringComparer.Ordinal).ThenBy(g => g.Key.File, StringComparer.Ordinal).ThenBy(g => g.Key.Line).ThenBy(g => g.Key.Column);
        foreach (var group in endpoints)
        {
            var endpoint = group.Key;
            foreach (var version in endpoint.Versions)
            {
                // The key exchange verdict is about the newest version; an older one has its own rule, if any.
                var findings = group.Where(f => f.Kind == AssetKind.TlsKeyExchange ? version == endpoint.Versions[^1]
                    : version.Name is null || f.Parameter == version.Name).ToList();

                string protocol = version.ProtocolType == "tls" ? "tls" : "ssl";
                string reference = $"crypto/protocol/{endpoint.Name}/{protocol}{(version.Version is null ? "" : $"/{version.Version}")}";
                if (!refs.Add(reference)) // the same endpoint in another file or server block
                {
                    string unique = reference += $"@{Slug(endpoint.File)}-{endpoint.Line}";
                    for (int i = 2; !refs.Add(reference); i++) reference = $"{unique}-{i}";
                }
                yield return Endpoint(endpoint, version, findings, reference, result.Profile);
            }
        }
    }

    private static JsonObject Endpoint(TlsEndpoint endpoint, TlsEndpointVersion version, IReadOnlyList<Finding> findings, string reference, Profile profile)
    {
        var protocolProperties = new JsonObject { ["type"] = version.ProtocolType };
        if (version.Version is not null) protocolProperties["version"] = version.Version;

        var properties = new JsonArray();
        foreach (var group in version.Groups)
        {
            properties.Add(Property("pqc:tls:group", group.Code.ToString(System.Globalization.CultureInfo.InvariantCulture)));
        }
        if (endpoint.WrittenGroups is { } written) properties.Add(Property("pqcscan:tls:groupList", written));
        properties.Add(Property("pqcscan:tls:groupSource", endpoint.GroupSource));
        if (endpoint.DefaultGroups is { } defaults) properties.Add(Property("pqcscan:tls:opensslDefaultGroupList", defaults));
        foreach (string name in endpoint.Groups?.Unrecognised ?? []) properties.Add(Property("pqcscan:tls:unrecognisedGroup", name));
        if (endpoint.Groups is not { IsComplete: true }) properties.Add(Property("pqcscan:tls:groupsComplete", "false"));
        if (endpoint.VersionNote is { } note) properties.Add(Property("pqcscan:tls:note", note));
        foreach (string rule in findings.Select(f => f.RuleId).Distinct().Order(StringComparer.Ordinal))
        {
            properties.Add(Property("pqcscan:rule", rule));
        }
        foreach (string recommendation in findings.Select(f => Profiles.Recommendation(f.Family, profile)).Distinct())
        {
            properties.Add(Property("pqcscan:recommendation", recommendation));
        }

        return new JsonObject
        {
            ["type"] = "cryptographic-asset",
            ["bom-ref"] = reference,
            ["name"] = endpoint.Name,
            ["cryptoProperties"] = new JsonObject
            {
                ["assetType"] = "protocol",
                ["protocolProperties"] = protocolProperties,
            },
            ["evidence"] = findings.Count > 0 ? Evidence(findings) : new JsonObject
            {
                ["occurrences"] = new JsonArray(new JsonObject
                {
                    ["location"] = endpoint.File,
                    ["line"] = endpoint.Line,
                    ["offset"] = endpoint.Column,
                    ["symbol"] = endpoint.Symbol,
                }),
            },
            ["properties"] = properties,
        };
    }

    // ---------------- certificates and keys ----------------

    /// <summary>A certificate's signature algorithm, e.g. sha256WithRSAEncryption; certificateProperties.signatureAlgorithmRef points here.</summary>
    private static JsonObject SignatureAlgorithm(CertificateInfo info, IEnumerable<Finding> certificates)
    {
        var algorithm = new JsonObject
        {
            ["primitive"] = "signature",
            ["cryptoFunctions"] = new JsonArray("verify"),
        };
        if (info.SignatureFamily is { } family && Catalog.NistQuantumLevel(family, info.SignatureAlgorithm) is int quantum)
        {
            algorithm["nistQuantumSecurityLevel"] = quantum;
        }

        var cryptoProperties = new JsonObject
        {
            ["assetType"] = "algorithm",
            ["algorithmProperties"] = algorithm,
        };
        if (info.SignatureAlgorithmOid.Length > 0) cryptoProperties["oid"] = info.SignatureAlgorithmOid;

        var component = new JsonObject
        {
            ["type"] = "cryptographic-asset",
            ["bom-ref"] = SignatureRef(info),
            ["name"] = info.SignatureAlgorithm,
            ["cryptoProperties"] = cryptoProperties,
            ["evidence"] = Evidence(certificates),
        };
        if (info.SignatureFamily is { } signatureFamily)
        {
            component["properties"] = new JsonArray(Property("pqcscan:quantumStatus", signatureFamily.Status.ToString().ToLowerInvariant()));
        }
        return component;
    }

    private static JsonObject Certificate(Finding f, Profile profile)
    {
        var info = f.Certificate!;
        return new JsonObject
        {
            ["type"] = "cryptographic-asset",
            ["bom-ref"] = $"crypto/certificate/{FileRef(f)}",
            ["name"] = info.Subject.Length > 0 ? info.Subject : f.File,
            ["cryptoProperties"] = new JsonObject
            {
                ["assetType"] = "certificate",
                ["certificateProperties"] = new JsonObject
                {
                    ["subjectName"] = info.Subject,
                    ["issuerName"] = info.Issuer,
                    ["notValidBefore"] = Timestamp(info.NotBefore),
                    ["notValidAfter"] = Timestamp(info.NotAfter),
                    ["signatureAlgorithmRef"] = SignatureRef(info),
                    ["subjectPublicKeyRef"] = $"crypto/public-key/{FileRef(f)}",
                    ["certificateFormat"] = info.Format,
                    ["certificateExtension"] = info.Extension,
                },
            },
            ["evidence"] = Evidence([f]),
            ["properties"] = new JsonArray(
                Property("pqcscan:rule", f.RuleId),
                Property("pqcscan:quantumStatus", f.Family.Status.ToString().ToLowerInvariant()),
                Property("pqcscan:certificateUsage", info.Purpose),
                Property("pqcscan:recommendation", Catalog.CertificateAdvice(f, profile) ?? Profiles.Describe(f.RuleId, [f.Family], profile).Advice)),
        };
    }

    /// <summary>The certificate's subject public key; algorithmRef points at the algorithm component.</summary>
    private static JsonObject PublicKey(Finding f)
    {
        var material = new JsonObject
        {
            ["type"] = "public-key",
            ["algorithmRef"] = AlgorithmRef(f.AssetName),
        };
        if (f.Certificate!.KeySize is int size) material["size"] = size;

        return new JsonObject
        {
            ["type"] = "cryptographic-asset",
            ["bom-ref"] = $"crypto/public-key/{FileRef(f)}",
            ["name"] = $"{f.AssetName} public key",
            ["cryptoProperties"] = new JsonObject
            {
                ["assetType"] = "related-crypto-material",
                ["relatedCryptoMaterialProperties"] = material,
            },
        };
    }

    /// <summary>
    /// A private key found in the repository. Never carries the key itself: no value, only where, in what format,
    /// and which algorithm (algorithmRef) when the key file names it.
    /// </summary>
    private static JsonObject PrivateKey(Finding f, Profile profile)
    {
        var material = new JsonObject { ["type"] = "private-key" };
        if (f.KeyAlgorithm is { } algorithm) material["algorithmRef"] = AlgorithmRef(algorithm.Name);
        if (f.Parameter is not null) material["format"] = f.Parameter;

        return new JsonObject
        {
            ["type"] = "cryptographic-asset",
            ["bom-ref"] = $"crypto/private-key/{FileRef(f)}",
            ["name"] = f.AssetName,
            ["cryptoProperties"] = new JsonObject
            {
                ["assetType"] = "related-crypto-material",
                ["relatedCryptoMaterialProperties"] = material,
            },
            ["evidence"] = Evidence([f]),
            ["properties"] = new JsonArray(
                Property("pqcscan:rule", f.RuleId),
                Property("pqcscan:recommendation", Profiles.Recommendation(f.Family, profile))),
        };
    }

    /// <summary>The passwords written in plain text on one line (PQC042): where they are, never their values.</summary>
    private static JsonObject Password(IReadOnlyList<Finding> findings, Profile profile) => new()
    {
        ["type"] = "cryptographic-asset",
        ["bom-ref"] = $"crypto/password/{FileRef(findings[0])}",
        ["name"] = findings[0].AssetName,
        ["cryptoProperties"] = new JsonObject
        {
            ["assetType"] = "related-crypto-material",
            ["relatedCryptoMaterialProperties"] = new JsonObject { ["type"] = "password" },
        },
        ["evidence"] = Evidence(findings),
        ["properties"] = new JsonArray(
            Property("pqcscan:rule", findings[0].RuleId),
            Property("pqcscan:recommendation", Profiles.Recommendation(findings[0].Family, profile))),
    };

    // ---------------- helpers ----------------

    private static string AlgorithmRef(string assetName) => $"crypto/{Slug(assetName)}";

    private static string SignatureRef(CertificateInfo info) => $"crypto/signature/{Slug(info.SignatureAlgorithm)}";

    /// <summary>File and line, so that several certificates or keys in one PEM file get their own refs.</summary>
    private static string FileRef(Finding f) => $"{Slug(f.File)}-{f.Line}";

    private static string Timestamp(DateTimeOffset time) => time.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ");

    private static JsonObject Evidence(IEnumerable<Finding> findings) => new()
    {
        ["occurrences"] = new JsonArray(findings.Select(f => (JsonNode)new JsonObject
        {
            ["location"] = f.File,
            ["line"] = f.Line,
            ["offset"] = f.Column,
            ["symbol"] = f.Symbol,
            ["additionalContext"] = AdditionalContext(f),
        }).ToArray()),
    };

    /// <summary>"PQC001 high sign", followed by any notes: "PQC100 medium keygen; CNSA 2.0 requires ML-KEM-1024".</summary>
    private static string AdditionalContext(Finding f)
    {
        string context = $"{f.RuleId} {f.Severity.ToString().ToLowerInvariant()} {f.What}";
        return f.Notes.Count == 0 ? context : $"{context}; {string.Join("; ", f.Notes)}";
    }

    /// <summary>RSA used only to encrypt/decrypt is public-key encryption, otherwise a signature scheme.</summary>
    private static string PrimitiveFor(AlgorithmFamily family, IReadOnlyCollection<string> functions)
    {
        bool encryption = functions.Any(f => f is "encrypt" or "decrypt");
        bool signing = functions.Any(f => f is "sign" or "verify");
        if ((family == Catalog.Rsa || family == Catalog.Jose) && encryption && !signing) return "pke";
        if (family == Catalog.Jose && functions.Contains("keyderive")) return "key-agree";
        return family.Primitive;
    }

    private static JsonObject Property(string name, string value) => new() { ["name"] = name, ["value"] = value };

    private static string Slug(string text) =>
        new string(text.ToLowerInvariant().Select(c => char.IsLetterOrDigit(c) ? c : '-').ToArray()).Trim('-');
}
