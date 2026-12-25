namespace PqcScan;

/// <summary>A TLS version of an endpoint, and the groups of the configured list that can be used in it.</summary>
/// <param name="Name">The display name, e.g. "TLS 1.3"; null when the configuration does not say which versions are on.</param>
public sealed record TlsEndpointVersion(string? Name, string ProtocolType, string? Version, IReadOnlyList<TlsGroup> Groups);

/// <summary>A TLS server endpoint read from configuration: "host:port", its versions and its key exchange groups.</summary>
public sealed class TlsEndpoint
{
    internal TlsEndpoint(string host, string port, IReadOnlyList<string>? versions, TlsGroupList? groups, string groupSource, NginxDirective protocols)
    {
        Name = $"{host}:{port}";
        Groups = groups;
        GroupSource = groupSource;
        Symbol = protocols.Name;
        (File, Line, Column) = (protocols.File, protocols.Line, protocols.Column);

        var known = groups?.Entries.Select(e => e.Group).OfType<TlsGroup>().ToList() ?? [];
        Versions = versions is null
            ? [new TlsEndpointVersion(null, "tls", null, known)]
            : versions.Order(StringComparer.Ordinal).Select(v => v == Catalog.TlsVersionWithPqc
                ? new TlsEndpointVersion("TLS 1.3", "tls", "1.3", known.Where(g => g.Tls13).ToList())
                : new TlsEndpointVersion(Catalog.TlsVersions[v].Name, Catalog.TlsVersions[v].ProtocolType, Catalog.TlsVersions[v].Version,
                    known.Where(g => g.Tls12).ToList())).ToList();
    }

    /// <summary>"host:port"; "*" for a server without a name.</summary>
    public string Name { get; }

    /// <summary>Oldest first. One entry without a version when the configuration does not say.</summary>
    public IReadOnlyList<TlsEndpointVersion> Versions { get; }

    /// <summary>The configured list; null when there is none.</summary>
    public TlsGroupList? Groups { get; }

    /// <summary>"configuration"; "openssl-build" (DEFAULT, auto or no directive); "not-known".</summary>
    public string GroupSource { get; }

    /// <summary>Where the TLS versions are set, else the listen directive.</summary>
    public string File { get; }
    public int Line { get; }
    public int Column { get; }
    public string Symbol { get; }
}
