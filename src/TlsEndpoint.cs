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
        if (versions is null)
        {
            Versions = [new TlsEndpointVersion(null, "tls", null, known)];
            return;
        }

        var enabled = versions.Order(StringComparer.Ordinal).Select(v => v == Catalog.TlsVersionWithPqc
            ? new TlsEndpointVersion("TLS 1.3", "tls", "1.3", known.Where(g => g.Tls13).ToList())
            : new TlsEndpointVersion(Catalog.TlsVersions[v].Name, Catalog.TlsVersions[v].ProtocolType, Catalog.TlsVersions[v].Version,
                known.Where(g => g.Tls12).ToList())).ToList();

        // Up to TLS 1.2 a list without a classical group rules out ECDHE, which nearly every handshake uses.
        var withoutGroup = groups is { IsComplete: true } ? enabled.Where(v => v is { Version: not "1.3", Groups.Count: 0 }).ToList() : [];
        var usable = enabled.Except(withoutGroup).ToList();
        Versions = usable.Count > 0 ? usable : [new TlsEndpointVersion(null, "tls", null, [])];
        if (withoutGroup.Count > 0)
        {
            var (are, them, they) = withoutGroup.Count == 1 ? ("is", "it", "it") : ("are", "them", "they");
            VersionNote = $"{string.Join(" and ", withoutGroup.Select(v => v.Name))} {are} on, but the list has no group for {them}: {they} could only use " +
                          "a key exchange without ECDHE (RSA key transport or DHE, which need an RSA certificate and such suites); " +
                          $"with an ECDSA certificate {they} cannot complete";
        }
    }

    /// <summary>"host:port"; "*" for a server without a name.</summary>
    public string Name { get; }

    /// <summary>
    /// Oldest first, without those the group list has no group for (see VersionNote). One entry without a version when the
    /// configuration does not say, or when none is left.
    /// </summary>
    public IReadOnlyList<TlsEndpointVersion> Versions { get; }

    /// <summary>The versions that are on but have no group in the list; null when there are none.</summary>
    public string? VersionNote { get; }

    /// <summary>The groups in use, as far as they are known; null when nothing is.</summary>
    public TlsGroupList? Groups { get; }

    /// <summary>The list as written in the configuration; null when there is none.</summary>
    public string? WrittenGroups { get; init; }

    /// <summary>The default list of the OpenSSL version given with --openssl, when the groups come from it.</summary>
    public string? DefaultGroups { get; init; }

    /// <summary>"configuration"; "openssl-build" (DEFAULT, auto or no directive); "openssl-default:3.5" (with --openssl 3.5); "not-known".</summary>
    public string GroupSource { get; }

    /// <summary>Where the TLS versions are set, else the listen directive.</summary>
    public string File { get; }
    public int Line { get; }
    public int Column { get; }
    public string Symbol { get; }
}
