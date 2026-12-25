namespace PqcScan;

/// <summary>
/// One element of a group list. Group is null for a name the catalog does not know. Optional: written with "?", so an
/// OpenSSL build without the group skips it. Opaque: DEFAULT, "auto" or a template placeholder, which stand for groups
/// that are not written in the list.
/// </summary>
public sealed record TlsGroupEntry(string Name, TlsGroup? Group, bool Optional = false, bool Opaque = false);

/// <summary>What a TLS 1.3 client offers: its groups in preference order, and those it sends key shares for.</summary>
public sealed record TlsClient(IReadOnlyList<int> Groups, IReadOnlyList<int> KeyShares)
{
    /// <summary>Browser-like: X25519MLKEM768 and X25519 key shares, P-256 and P-384 also supported.</summary>
    public static TlsClient Browser { get; } = new([4588, 29, 23, 24], [4588, 29]);

    /// <summary>Supports X25519MLKEM768 but guesses X25519: gets the hybrid only from a server that asks it to retry.</summary>
    public static TlsClient X25519ShareOnly { get; } = new([4588, 29], [29]);
}

/// <summary>
/// A list of TLS key exchange groups as OpenSSL reads it (SSL_CTX_set1_groups_list(3), OpenSSL 3.5): ":" between groups,
/// "/" between tuples of comparable security, and the prefixes "*" (client key share, ignored by servers), "?" (skip when
/// not implemented) and "-" (remove a group listed before). Raw is the list exactly as written.
/// </summary>
public sealed class TlsGroupList
{
    private const string BuildDefault = "DEFAULT";

    private TlsGroupList(string raw, IReadOnlyList<IReadOnlyList<TlsGroupEntry>> tuples)
    {
        Raw = raw;
        Tuples = tuples;
        Entries = tuples.SelectMany(t => t).ToList();
    }

    public string Raw { get; }

    public IReadOnlyList<IReadOnlyList<TlsGroupEntry>> Tuples { get; }

    /// <summary>The groups of all tuples in order, without duplicates.</summary>
    public IReadOnlyList<TlsGroupEntry> Entries { get; }

    /// <summary>The list names DEFAULT: some or all groups come from the OpenSSL build.</summary>
    public bool UsesBuildDefault => Entries.Any(e => e.Opaque && e.Name.Equals(BuildDefault, StringComparison.OrdinalIgnoreCase));

    /// <summary>Names the catalog has no group for, as written.</summary>
    public IReadOnlyList<string> Unrecognised => Entries
        .Where(e => e.Group is null && !e.Name.Equals(BuildDefault, StringComparison.OrdinalIgnoreCase)).Select(e => e.Name).ToList();

    /// <summary>Every group in the list is known, so a group that is not in it is not enabled.</summary>
    public bool IsComplete => Entries.All(e => e.Group is not null);

    /// <summary>The list names a hybrid or pure ML-KEM group.</summary>
    public bool HasQuantumSafe => Entries.Any(e => e.Group is { Status: not QuantumStatus.Vulnerable });

    /// <param name="defaultGroups">The groups DEFAULT stands for, when the OpenSSL version is known.</param>
    public static TlsGroupList Parse(string raw, string? defaultGroups = null)
    {
        var tuples = new List<List<TlsGroupEntry>>();
        foreach (string tuple in raw.Split('/'))
        {
            tuples.Add([]);
            AddTuple(tuple);
        }
        return new TlsGroupList(raw, tuples.Where(t => t.Count > 0).ToList());

        void AddTuple(string tuple)
        {
            foreach (string element in tuple.Split(':', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
            {
                string name = element.TrimStart('*', '?', '-');
                string prefixes = element[..^name.Length];
                if (name.Length == 0) continue;

                if (prefixes.Contains('-'))
                {
                    foreach (var listed in tuples) listed.RemoveAll(e => IsSame(e, name));
                }
                else if (defaultGroups is not null && name.Equals(BuildDefault, StringComparison.OrdinalIgnoreCase))
                {
                    // Its first tuple joins the current one, and what follows DEFAULT joins its last.
                    string[] parts = defaultGroups.Split('/');
                    AddTuple(parts[0]);
                    foreach (string part in parts.Skip(1))
                    {
                        tuples.Add([]);
                        AddTuple(part);
                    }
                }
                else if (!tuples.Any(listed => listed.Any(e => IsSame(e, name))))
                {
                    bool opaque = name.Equals(BuildDefault, StringComparison.OrdinalIgnoreCase) || name.IndexOfAny(['$', '{', '@', '%', '<']) >= 0;
                    tuples[^1].Add(new TlsGroupEntry(name, Catalog.TlsGroupNames.GetValueOrDefault(name), prefixes.Contains('?'), opaque));
                }
            }
        }
    }

    /// <summary>The same group, also under another of its names.</summary>
    private static bool IsSame(TlsGroupEntry entry, string name) =>
        entry.Name.Equals(name, StringComparison.OrdinalIgnoreCase)
        || (entry.Group is { } group && Catalog.TlsGroupNames.GetValueOrDefault(name) == group);

    /// <summary>
    /// The group an OpenSSL 3.5 TLS 1.3 server with this list picks for a client, by the algorithm documented in
    /// SSL_CTX_set1_groups_list(3): tuple by tuple, first a group the client sent a key share for, then one it only supports
    /// (after a HelloRetryRequest). Within a tuple the client's order decides, or the list's with serverPreference
    /// (SSL_OP_CIPHER_SERVER_PREFERENCE, nginx ssl_prefer_server_ciphers). Group is null when there is none in common;
    /// Known is false when the answer depends on groups that are not written in the list.
    /// </summary>
    public (bool Known, TlsGroup? Group) Negotiate(TlsClient client, bool serverPreference)
    {
        foreach (var tuple in Tuples)
        {
            foreach (var offered in new[] { client.KeyShares, client.Groups })
            {
                if (serverPreference)
                {
                    foreach (var entry in tuple)
                    {
                        if (entry.Opaque) return (false, null);
                        if (entry.Group is { } group && offered.Contains(group.Code)) return (true, group);
                    }
                }
                else
                {
                    foreach (int code in offered)
                    {
                        if (tuple.FirstOrDefault(e => e.Group?.Code == code) is { } entry) return (true, entry.Group);
                        if (tuple.Any(e => e.Opaque)) return (false, null);
                    }
                }
            }
        }
        return (true, null);
    }
}
