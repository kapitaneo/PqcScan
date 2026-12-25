using System.IO.Enumeration;
using System.Text.RegularExpressions;

namespace PqcScan;

internal enum NginxValueSource
{
    /// <summary>Written in the configuration.</summary>
    Config,

    /// <summary>No directive, or "auto": the group list built into the OpenSSL library nginx uses.</summary>
    OpenSslBuild,

    /// <summary>Not written in the files read, but it may be set in an include, or an http block, that was not.</summary>
    NotKnown,
}

/// <summary>A setting that applies to a server: its value (Config only) and the directive that sets it, if any.</summary>
internal sealed record NginxSetting(NginxValueSource Source, NginxDirective? Directive = null, string? Value = null);

/// <summary>A listen directive that takes TLS connections. Address identifies the socket: "*:443", "[::]:443", "192.0.2.1:443".</summary>
internal sealed record NginxListen(NginxDirective Directive, string Address, string Port, bool Quic, bool IsDefault);

/// <summary>An http server block with a TLS listener, and the TLS settings that apply to it.</summary>
internal sealed class NginxServer
{
    public required IReadOnlyList<NginxListen> Listens { get; init; }
    public required IReadOnlyList<string> Names { get; init; }

    /// <summary>The key exchange groups: ssl_conf_command Groups, else ssl_ecdh_curve.</summary>
    public required NginxSetting Groups { get; init; }

    public required NginxSetting Protocols { get; init; }

    /// <summary>The TLS versions as SslProtocols member names ("Tls13"); null when ssl_protocols is not set or not known.</summary>
    public required IReadOnlyList<string>? Versions { get; init; }

    public required bool PrefersServerOrder { get; init; }

    /// <summary>ssl_reject_handshake on: the server completes no handshake.</summary>
    public required bool RejectsHandshakes { get; init; }

    /// <summary>ssl_conf_command names that also limit the TLS versions and are not evaluated: MinProtocol, MaxProtocol, Protocol.</summary>
    public required IReadOnlyList<string> VersionCommands { get; init; }

    /// <summary>Includes in the server block (or, for a value that is not set, in the http block) that were not read.</summary>
    public required IReadOnlyList<string> MissingIncludes { get; init; }

    /// <summary>The server block is in a file of its own, and the http block that includes it was not found.</summary>
    public required bool IsFragment { get; init; }

    /// <summary>The default server of one of its sockets, when its groups differ from this server's.</summary>
    public NginxServer? DefaultServerWithOtherGroups { get; set; }

    /// <summary>The OpenSSL version nginx uses, when given: it decides the groups the configuration leaves to the build.</summary>
    public OpenSslRelease? OpenSsl { get; set; }

    /// <summary>The list as written, with DEFAULT not resolved; null when there is none.</summary>
    public TlsGroupList? WrittenList => Groups.Value is { } value ? _writtenList ??= TlsGroupList.Parse(value) : null;
    private TlsGroupList? _writtenList;

    /// <summary>The default list of the given OpenSSL version, when these groups use it.</summary>
    public string? DefaultGroups => OpenSsl is not null
        && (Groups.Source == NginxValueSource.OpenSslBuild || (WrittenList is { UsesBuildDefault: true } && OpenSsl.HasDefaultKeyword))
            ? OpenSsl.DefaultGroups : null;

    /// <summary>The groups in use, as far as they are known: the written list, with the defaults of the given OpenSSL version.</summary>
    public TlsGroupList? GroupList => _groupList ??= DefaultGroups is null ? WrittenList
        : TlsGroupList.Parse(Groups.Value ?? DefaultGroups, OpenSsl!.DefaultKeywordGroups);
    private TlsGroupList? _groupList;

    /// <summary>Each server name × each TLS port; IPv4 and IPv6 listeners on one port are one endpoint.</summary>
    public IReadOnlyList<TlsEndpoint> Endpoints => _endpoints ??=
        (from name in Names
         from port in Listens.GroupBy(l => l.Port)
         select new TlsEndpoint(name, port.Key, VersionsFor(port), GroupList, Groups.Source switch
         {
             _ when DefaultGroups is not null => $"openssl-default:{OpenSsl!.Version}",
             NginxValueSource.Config when GroupList!.UsesBuildDefault => "openssl-build",
             NginxValueSource.Config => "configuration",
             NginxValueSource.OpenSslBuild => "openssl-build",
             _ => "not-known",
         }, Protocols.Directive ?? Listens[0].Directive) { WrittenGroups = Groups.Value, DefaultGroups = DefaultGroups }).ToList();
    private IReadOnlyList<TlsEndpoint>? _endpoints;

    /// <summary>The versions a set of listeners takes: QUIC always uses TLS 1.3.</summary>
    public IReadOnlyList<string>? VersionsFor(IEnumerable<NginxListen> listens) =>
        listens.All(l => l.Quic) && Versions?.Contains(Catalog.TlsVersionWithPqc) != false ? [Catalog.TlsVersionWithPqc] : Versions;
}

/// <summary>
/// Finds TLS servers in nginx configuration files. A file counts by what it holds: nginx syntax with an http server block
/// that listens with TLS and has ssl_* directives in force. Includes are read relative to the folder of the main
/// configuration, as nginx does, and only inside the scanned folder. stream and mail servers are not read.
/// </summary>
internal sealed class NginxConfig
{
    private const long MaxFileBytes = 4 * 1024 * 1024;
    private const int MaxIncludeDepth = 16;

    private readonly string _root;
    private readonly Func<string, string> _relative;
    private readonly Dictionary<string, IReadOnlyList<NginxDirective>?> _parsed = new(PathComparer);
    private readonly HashSet<string> _included = new(PathComparer);

    private static StringComparer PathComparer => OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;

    private NginxConfig(string root, Func<string, string> relative) => (_root, _relative) = (root, relative);

    /// <summary>The TLS servers of every configuration among the files, and how many files they were read from.</summary>
    public static (IReadOnlyList<NginxServer> Servers, int Files) Load(string root, IReadOnlyList<string> files, Func<string, string> relative)
    {
        string directory = Path.GetFullPath(File.Exists(root) ? Path.GetDirectoryName(Path.GetFullPath(root))! : root);
        var config = new NginxConfig(directory, relative);

        // First every file as if it were a main configuration, to learn which ones others include; those are not read on their own.
        var candidates = files.Select(Path.GetFullPath).Order(StringComparer.Ordinal).ToList();
        var loaded = candidates.Select(file => (File: file, Read: config.LoadMain(file))).ToList();

        var servers = new List<NginxServer>();
        var used = new HashSet<string>(PathComparer);
        foreach (var (file, (found, includes)) in loaded)
        {
            if (found.Count == 0 || config._included.Contains(file)) continue;
            servers.AddRange(found);
            used.Add(file);
            used.UnionWith(includes);
        }
        return (servers, used.Count);
    }

    /// <summary>The directives of one configuration level with its includes expanded, and the includes that were not read.</summary>
    private sealed class Level
    {
        public List<NginxDirective> Directives { get; } = [];
        public List<string> Missing { get; } = [];

        public NginxDirective? Find(string name) => Directives.LastOrDefault(d => d.Name == name && d.Args.Count > 0);
        public IEnumerable<NginxDirective> All(string name) => Directives.Where(d => d.Name == name);
    }

    private (IReadOnlyList<NginxServer> Servers, IReadOnlySet<string> Includes) LoadMain(string file)
    {
        var includes = new HashSet<string>(PathComparer);
        if (Read(file) is not { } directives) return ([], includes);

        string prefix = Path.GetDirectoryName(file)!;
        Level Expand(IReadOnlyList<NginxDirective> block)
        {
            var level = new Level();
            Add(level, block, prefix, [file], includes);
            return level;
        }

        var main = Expand(directives);
        var servers = new List<NginxServer>();
        foreach (var http in main.All("http").Where(h => h.Block is not null))
        {
            servers.AddRange(Servers(Expand(http.Block!), isFragment: false, Expand));
        }
        servers.AddRange(Servers(main, isFragment: true, Expand)); // server blocks outside http: a file for an http block to include
        return (servers, includes);
    }

    private IReadOnlyList<NginxDirective>? Read(string file)
    {
        if (_parsed.TryGetValue(file, out var known)) return known;
        IReadOnlyList<NginxDirective>? directives = null;
        try
        {
            if (new FileInfo(file).Length <= MaxFileBytes) directives = NginxParser.Parse(File.ReadAllText(file), _relative(file));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Unreadable files are skipped, as everywhere in the scanner; for an include it is reported as not read.
        }
        return _parsed[file] = directives;
    }

    private void Add(Level level, IReadOnlyList<NginxDirective> directives, string prefix, IReadOnlyList<string> stack, HashSet<string> includes)
    {
        foreach (var directive in directives)
        {
            if (directive is not { Name: "include", Args: [var target, ..] })
            {
                level.Directives.Add(directive);
                continue;
            }

            var files = Resolve(prefix, target.Value);
            if (files is null) level.Missing.Add(target.Value);
            foreach (string file in files ?? [])
            {
                if (stack.Contains(file, PathComparer)) continue; // a cycle, which nginx rejects
                if (stack.Count > MaxIncludeDepth || Read(file) is not { } content)
                {
                    level.Missing.Add(target.Value);
                    continue;
                }
                _included.Add(file);
                includes.Add(file);
                Add(level, content, prefix, [.. stack, file], includes);
            }
        }
    }

    /// <summary>The files an include names, in order; null when it points outside the scanned folder or at a file that is not there.</summary>
    private List<string>? Resolve(string prefix, string target)
    {
        if (target.Contains('$') || target.Contains('\0')) return null;
        string full = Path.GetFullPath(Path.Combine(prefix, target));
        string relative = Path.GetRelativePath(_root, full);
        if (Path.IsPathRooted(relative) || relative == ".." || relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal)) return null;
        if (target.IndexOfAny(['*', '?', '[']) < 0) return File.Exists(full) ? [full] : null;

        // A mask that matches nothing is fine for nginx. Masks may be in folder names too: sites/*/tls.conf.
        string[] parts = relative.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        IEnumerable<string> folders = [_root];
        foreach (string part in parts[..^1])
        {
            folders = folders.SelectMany(f => Entries(f, part, Directory.EnumerateDirectories)).ToList();
        }
        return folders.SelectMany(f => Entries(f, parts[^1], Directory.EnumerateFiles)).Order(StringComparer.Ordinal).ToList();
    }

    private static IEnumerable<string> Entries(string folder, string mask, Func<string, IEnumerable<string>> enumerate)
    {
        if (!Directory.Exists(folder)) return [];
        if (mask == "..") return [Path.GetDirectoryName(folder)!];
        try
        {
            return enumerate(folder)
                .Where(f => FileSystemName.MatchesSimpleExpression(mask, Path.GetFileName(f), ignoreCase: OperatingSystem.IsWindows()))
                .ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return [];
        }
    }

    // ---------------- servers ----------------

    private static List<NginxServer> Servers(Level http, bool isFragment, Func<IReadOnlyList<NginxDirective>, Level> expand)
    {
        var servers = http.All("server").Where(s => s is { Block: not null, Args.Count: 0 })
            .Select(s => Server(http, expand(s.Block!), isFragment)).OfType<NginxServer>().ToList();

        // Connections start in the socket's default server: the one marked default_server, else the first.
        var defaults = servers.SelectMany(s => s.Listens.Select(l => (Server: s, Listen: l))).GroupBy(x => x.Listen.Address)
            .ToDictionary(g => g.Key, g => g.OrderByDescending(x => x.Listen.IsDefault).First().Server);
        foreach (var server in servers)
        {
            server.DefaultServerWithOtherGroups = server.Listens.Select(l => defaults[l.Address])
                .FirstOrDefault(d => d != server && (d.Groups.Value, d.Groups.Source) != (server.Groups.Value, server.Groups.Source));
        }
        return servers.Where(s => !s.RejectsHandshakes).ToList();
    }

    /// <summary>The server with its settings; null when it takes no TLS connections or nothing about TLS is configured.</summary>
    private static NginxServer? Server(Level http, Level server, bool isFragment)
    {
        NginxDirective? Find(string name) => server.Find(name) ?? http.Find(name);
        bool IsOn(string name) => Find(name) is { } d && d.Args[0].Value.Equals("on", StringComparison.OrdinalIgnoreCase);

        var listens = server.All("listen").Where(l => l.Args.Count > 0)
            .Select(l => Listen(l, sslOn: IsOn("ssl"))).OfType<NginxListen>().ToList();
        if (listens.Count == 0) return null;
        if (server.Missing.Count == 0
            && !server.Directives.Concat(http.Directives).Any(d => d.Name.StartsWith("ssl_", StringComparison.Ordinal))) return null;

        // mime.types is in nearly every configuration and sets no TLS.
        var httpMissing = http.Missing.Where(m => Path.GetFileName(m) != "mime.types").ToList();
        bool mayInheritMore = isFragment || httpMissing.Count > 0;

        // A directive in the server block wins. Without one, an include there that was not read may hold it; then the
        // http value; then what the http block may get from elsewhere.
        NginxSetting Setting(string name)
        {
            if (server.Find(name) is { } own) return new(NginxValueSource.Config, own, own.Args[0].Value);
            if (server.Missing.Count > 0) return new(NginxValueSource.NotKnown);
            if (http.Find(name) is { } inherited) return new(NginxValueSource.Config, inherited, inherited.Args[0].Value);
            return new(mayInheritMore ? NginxValueSource.NotKnown : NginxValueSource.OpenSslBuild);
        }

        // ssl_conf_command is inherited only when the server has none of its own; nginx applies it after ssl_ecdh_curve.
        var ownCommands = server.All("ssl_conf_command").Where(c => c.Args.Count >= 2).ToList();
        var commands = ownCommands.Count > 0 ? ownCommands : http.All("ssl_conf_command").Where(c => c.Args.Count >= 2).ToList();
        var groups = Setting("ssl_ecdh_curve");
        if (commands.LastOrDefault(c => Catalog.OpenSslGroupCommands.Contains(c.Args[0].Value)) is { } command
            && (ownCommands.Count > 0 || server.Missing.Count == 0))
        {
            groups = new(NginxValueSource.Config, command, command.Args[1].Value);
        }
        else if (groups.Value == "auto")
        {
            groups = new(NginxValueSource.OpenSslBuild, groups.Directive);
        }

        var protocols = Setting("ssl_protocols");
        var versions = protocols.Directive?.Args.Select(a => Catalog.NginxSslProtocols.GetValueOrDefault(a.Value)).ToList();
        if (versions?.Contains(null) == true) versions = null; // e.g. a template placeholder

        var names = server.All("server_name").SelectMany(d => d.Args).Select(a => a.Value is "" or "_" ? "*" : a.Value)
            .Distinct(StringComparer.OrdinalIgnoreCase).ToList();

        return new NginxServer
        {
            Listens = listens,
            Names = names.Count > 0 ? names : ["*"],
            Groups = groups,
            Protocols = protocols,
            Versions = versions?.OfType<string>().Distinct().ToList(),
            PrefersServerOrder = IsOn("ssl_prefer_server_ciphers"),
            RejectsHandshakes = IsOn("ssl_reject_handshake"),
            VersionCommands = commands.Select(c => c.Args[0].Value).Where(Catalog.OpenSslVersionCommands.Contains).Distinct().ToList(),
            MissingIncludes = server.Missing.Concat(groups.Directive is null ? httpMissing : []).Distinct().ToList(),
            IsFragment = isFragment,
        };
    }

    private static readonly Regex PortOnly = new(@"^\d+(-\d+)?$", RegexOptions.CultureInvariant);
    private static readonly Regex AddressAndPort = new(@"^(?<host>\[[^\]]*\]|[^:\[\]]+)(?::(?<port>\d+(?:-\d+)?))?$", RegexOptions.CultureInvariant);

    /// <summary>Reads "443 ssl", "*:443 ssl", "[::]:443 ssl", "192.0.2.1 ssl" (port 80), "unix:/path ssl"; null without TLS.</summary>
    private static NginxListen? Listen(NginxDirective listen, bool sslOn)
    {
        var options = listen.Args.Skip(1).Select(a => a.Value).ToList();
        bool quic = options.Contains("quic");
        if (!quic && !sslOn && !options.Contains("ssl")) return null;

        string value = listen.Args[0].Value;
        string host = "*", port = "80";
        if (PortOnly.IsMatch(value))
        {
            port = value;
        }
        else if (AddressAndPort.Match(value) is { Success: true } match)
        {
            host = match.Groups["host"].Value is "0.0.0.0" ? "*" : match.Groups["host"].Value;
            if (match.Groups["port"].Success) port = match.Groups["port"].Value;
        }
        else
        {
            port = value; // unix:/path, or a template placeholder: as written
        }
        return new NginxListen(listen, $"{host}:{port}{(quic ? "/udp" : "")}", port, quic, options.Any(o => o is "default_server" or "default"));
    }
}
