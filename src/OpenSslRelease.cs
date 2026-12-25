using System.Globalization;
using System.Text.RegularExpressions;

namespace PqcScan;

/// <summary>An OpenSSL version given with --openssl, and the default group list its source has.</summary>
public sealed class OpenSslRelease
{
    private static readonly Regex Pattern = new(@"\A(?<series>\d+\.\d+)(?:\.(?<patch>\d{1,4}))?\z", RegexOptions.CultureInvariant);

    private readonly OpenSslSeries _series;
    private readonly int? _patch;

    private OpenSslRelease(string version, OpenSslSeries series, int? patch) => (Version, _series, _patch) = (version, series, patch);

    /// <summary>As given: "3.5" or "3.5.7".</summary>
    public string Version { get; }

    public string DefaultGroups => _series.DefaultGroups;

    /// <summary>The pseudo-name DEFAULT can be used in a group list.</summary>
    public bool HasDefaultKeyword => _series.HasDefaultKeyword;

    /// <summary>
    /// The list the keyword DEFAULT stands for. Before the fix of CVE-2026-2673 it lost its tuples: all its groups were in one.
    /// Written without a patch number, the version is taken to have the fix (see DefaultKeywordNote).
    /// </summary>
    public string DefaultKeywordGroups => LosesTuples ? DefaultGroups.Replace('/', ':') : DefaultGroups;

    /// <summary>What CVE-2026-2673 means for a list with DEFAULT; null for a release without it.</summary>
    public string? DefaultKeywordNote => _series.TupleFixPatch is not { } fix || _patch >= fix ? null
        : (LosesTuples ? "DEFAULT loses its tuples in this release" : $"in releases before {_series.Name}.{fix} DEFAULT loses its tuples")
          + $" (CVE-2026-2673, fixed in {_series.Name}.{fix}): a client that sends only an X25519 key share can stay classical";

    private bool LosesTuples => _patch < _series.TupleFixPatch;

    /// <summary>Null for a version whose default list the catalog does not have.</summary>
    public static OpenSslRelease? Parse(string version)
    {
        if (Pattern.Match(version) is not { Success: true } match
            || Catalog.OpenSslVersions.FirstOrDefault(s => s.Name == match.Groups["series"].Value) is not { } series) return null;
        int? patch = match.Groups["patch"].Success ? int.Parse(match.Groups["patch"].Value, CultureInfo.InvariantCulture) : null;
        return new OpenSslRelease(version, series, patch);
    }
}
