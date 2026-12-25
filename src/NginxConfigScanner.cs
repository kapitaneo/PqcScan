namespace PqcScan;

/// <summary>
/// TLS servers in nginx configuration: the key exchange groups (PQC034; PQC104 when browser-like clients get a hybrid)
/// and the TLS versions (PQC030, as in code). One finding per directive and verdict, naming the endpoints it applies to.
/// </summary>
internal static class NginxConfigScanner
{
    private const int EndpointsInNote = 10;

    public static bool IsConfigFile(string file) => file.EndsWith(".conf", StringComparison.OrdinalIgnoreCase);

    public static (IReadOnlyList<Finding> Findings, int Files) Scan(string root, IReadOnlyList<string> files, Func<string, string> relative, OpenSslRelease? openSsl)
    {
        var (servers, count) = NginxConfig.Load(root, files, relative);
        foreach (var server in servers) server.OpenSsl = openSsl;
        var findings = servers.Select(KeyExchange).Concat(servers.SelectMany(Versions))
            .GroupBy(f => (f.File, f.Line, f.Column, f.RuleId, f.Severity, f.Parameter, f.Undetermined, Notes: string.Join('\n', f.Notes)))
            .Select(g => WithEndpoints(g.First(), g.SelectMany(f => f.Endpoints).ToList()))
            .ToList();
        return (findings, count);
    }

    private static Finding WithEndpoints(Finding finding, IReadOnlyList<TlsEndpoint> endpoints)
    {
        var names = endpoints.Select(e => e.Name).Distinct().ToList();
        string more = names.Count > EndpointsInNote ? $" and {names.Count - EndpointsInNote} more" : "";
        return finding with
        {
            Endpoints = endpoints,
            Notes = [.. finding.Notes, $"endpoints: {string.Join(", ", names.Take(EndpointsInNote))}{more}"],
        };
    }

    // ---------------- key exchange ----------------

    private static Finding KeyExchange(NginxServer server)
    {
        var list = server.GroupList;
        var versions = server.VersionsFor(server.Listens);
        bool tls13 = versions?.Contains(Catalog.TlsVersionWithPqc) != false; // also when the versions are not known
        var notes = new List<string>();

        var family = Catalog.TlsKeyExchange;
        var severity = Severity.Medium;
        bool undetermined = false;

        if (!tls13)
        {
            severity = Severity.Critical;
            notes.Add("TLS 1.3 is not on, and hybrid and ML-KEM groups exist only there: key exchange is classical, harvest-now-decrypt-later applies");
        }
        else if (list is { IsComplete: true, HasQuantumSafe: false })
        {
            severity = Severity.Critical;
            notes.Add("no hybrid or ML-KEM group: key exchange is classical, harvest-now-decrypt-later applies");
        }
        else if (list is { HasQuantumSafe: true })
        {
            var (known, group) = list.Negotiate(TlsClient.Browser, server.PrefersServerOrder);
            if (!known)
            {
                undetermined = true;
            }
            else if (group is { Status: not QuantumStatus.Vulnerable })
            {
                (family, severity) = (Catalog.TlsHybridKeyExchange, Severity.Info);
                if (list.Negotiate(TlsClient.X25519ShareOnly, server.PrefersServerOrder) is { Group: { Status: QuantumStatus.Vulnerable } guessed })
                {
                    notes.Add($"a client that sends only an X25519 key share gets classical {guessed.Name}: " +
                              "a tuple of its own (X25519MLKEM768/...) makes the server ask for the hybrid");
                }
            }
            else if (group is not null)
            {
                severity = Severity.Critical;
                string preference = server.PrefersServerOrder ? " (with ssl_prefer_server_ciphers on)" : "";
                notes.Add($"a hybrid or ML-KEM group is on, but a browser-like client that offers X25519MLKEM768 and X25519 still gets the classical {group.Name}{preference}: " +
                          "harvest-now-decrypt-later applies");
                notes.Add(WhoGetsQuantumSafe(list, server.PrefersServerOrder));
            }
            else
            {
                notes.Add("a browser-like client that offers X25519MLKEM768 and X25519 has no group in common with this list in TLS 1.3");
            }
        }
        else
        {
            undetermined = true;
        }

        if (server.DefaultGroups is { } defaults)
        {
            notes.Add($"OpenSSL {server.OpenSsl!.Version} default: {defaults}");
            if (server.Groups.Source == NginxValueSource.OpenSslBuild) notes.Add("openssl.cnf or a distribution's patch can change this default");
            else if (tls13 && server.OpenSsl.DefaultKeywordNote is { } keywordNote) notes.Add(keywordNote);
        }
        if (tls13)
        {
            if (undetermined) notes.AddRange(Unknown(server));
            if (list?.Unrecognised is { Count: > 0 } names) notes.Add($"group not recognised: {string.Join(", ", names)}");
            var optional = server.WrittenList?.Entries.Where(e => e is { Optional: true, Group.Status: not QuantumStatus.Vulnerable }).Select(e => e.Name).ToList();
            if (optional is { Count: > 0 }) notes.Add($"skipped if the OpenSSL build does not have it: {string.Join(", ", optional)}");
        }
        if (server.Endpoints.Select(e => e.VersionNote).FirstOrDefault(n => n is not null) is { } versionNote) notes.Add(versionNote);
        if (versions is null)
        {
            notes.Add(server.Protocols.Source == NginxValueSource.OpenSslBuild
                ? "ssl_protocols is not set: TLS 1.3 is on by default only since nginx 1.23.4"
                : "the TLS versions are not known");
        }
        if (server.VersionCommands.Count > 0) notes.Add($"ssl_conf_command {string.Join(", ", server.VersionCommands)} also limits the TLS versions and is not evaluated");
        if (server.MissingIncludes.Count > 0) notes.Add($"include not read: {string.Join(", ", server.MissingIncludes)}");
        if (server.DefaultServerWithOtherGroups is { } other)
            notes.Add($"OpenSSL may use the group list of the default server ({other.Names[0]}: {other.Groups.Value ?? Description(other)}) for this name");

        // Where to fix it: the groups, else the versions when those are the problem, else the server's listener.
        var directive = server.Groups.Directive ?? (tls13 ? null : server.Protocols.Directive) ?? server.Listens[0].Directive;
        return At(new Finding(family, server.WrittenList is not { } written || written.Entries.All(e => e.Opaque) ? Description(server) : written.Raw, "keyderive", severity,
            directive.File, directive.Line, directive.Column, directive.Name, Scanner.Trim(directive.Text))
        {
            Kind = AssetKind.TlsKeyExchange,
            Undetermined = undetermined,
            Notes = notes,
            Endpoints = server.Endpoints,
        }, directive.Last);
    }

    /// <summary>
    /// Which clients get the first hybrid or ML-KEM group of a list that gives browser-like clients a classical one. A tuple
    /// is used up before the next is looked at, so a classical group in an earlier one wins whatever the client prefers.
    /// </summary>
    private static string WhoGetsQuantumSafe(TlsGroupList list, bool serverPreference)
    {
        static bool IsQuantumSafe(TlsGroupEntry e) => e.Group is { Status: not QuantumStatus.Vulnerable };
        static string Or(IEnumerable<TlsGroupEntry> entries)
        {
            var names = entries.Select(e => e.Group?.Name ?? e.Name).ToList();
            return names.Count == 1 ? names[0] : $"{string.Join(", ", names.SkipLast(1))} or {names[^1]}";
        }

        var earlier = list.Tuples.TakeWhile(t => !t.Any(IsQuantumSafe)).SelectMany(t => t).ToList();
        var tuple = list.Tuples.First(t => t.Any(IsQuantumSafe));
        string groups = Or(tuple.Where(IsQuantumSafe));
        if (earlier.Count > 0) return $"only clients that do not offer {Or(earlier)} can get {groups}";
        if (tuple.All(IsQuantumSafe)) return $"clients that offer {groups} do get it";
        if (!serverPreference) return $"clients that prefer {groups} and send a key share for it do get it";
        var ahead = tuple.TakeWhile(e => !IsQuantumSafe(e)).ToList();
        return $"clients that send a key share for {groups}{(ahead.Count > 0 ? $" and none for {Or(ahead)}" : "")} do get it";
    }

    private static string Description(NginxServer server) => server.Groups.Source switch
    {
        _ when server.DefaultGroups is not null => $"OpenSSL {server.OpenSsl!.Version} default",
        NginxValueSource.OpenSslBuild => "set by the OpenSSL build",
        NginxValueSource.Config when server.GroupList!.UsesBuildDefault => "set by the OpenSSL build",
        _ => "not known",
    };

    private static IEnumerable<string> Unknown(NginxServer server)
    {
        if (server is { OpenSsl.HasDefaultKeyword: false, GroupList.UsesBuildDefault: true })
            yield return $"OpenSSL {server.OpenSsl.Version} does not know the DEFAULT keyword (new in 3.5)";
        else if (server.Groups.Source == NginxValueSource.OpenSslBuild || server.GroupList is { UsesBuildDefault: true })
            yield return "the group list depends on the OpenSSL build nginx uses; whether it has a hybrid group is not known here";
        else if (server.Groups.Source == NginxValueSource.NotKnown)
            yield return server.IsFragment && server.MissingIncludes.Count == 0
                ? "no group list in this file: it may come from the http block that includes it, else from the OpenSSL build"
                : "no group list in the files read: it may be in an include that was not, else it comes from the OpenSSL build";
    }

    // ---------------- versions (PQC030) ----------------

    /// <summary>PQC030 for the versions of ssl_protocols, with the severities used for code, each at the parameter that turns it on.</summary>
    private static IEnumerable<Finding> Versions(NginxServer server)
    {
        if (server.VersionsFor(server.Listens) is not { } versions || server.Protocols.Directive is not { } directive) yield break;
        foreach (var (name, version) in Catalog.ReportedTlsVersions(versions.ToHashSet(StringComparer.Ordinal), addsToDefaults: false))
        {
            var word = directive.Args.First(a => Catalog.NginxSslProtocols.GetValueOrDefault(a.Value) == name);
            yield return At(new Finding(Catalog.Tls, version.Name, "other", version.Severity,
                directive.File, word.Line, word.Column, directive.Name, Scanner.Trim(directive.Text))
            {
                Kind = AssetKind.Protocol,
                Notes = version.Note is { } note ? [note] : [],
                Endpoints = server.Endpoints,
            }, word);
        }
    }

    private static Finding At(Finding finding, NginxWord end) => finding with { EndLine = end.EndLine, EndColumn = end.EndColumn };
}
