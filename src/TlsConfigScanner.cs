using System.Text;
using System.Text.Json;

namespace PqcScan;

/// <summary>
/// PQC030 in JSON configuration: the TLS versions Kestrel reads from Kestrel:EndpointDefaults:SslProtocols,
/// Kestrel:Endpoints:&lt;name&gt;:SslProtocols and Kestrel:Endpoints:&lt;name&gt;:Sni:&lt;host&gt;:SslProtocols
/// (Catalog.KestrelSslProtocolsPaths). Kestrel reads the value as an array of SslProtocols names, case-insensitively;
/// a single string has no array elements and is ignored by Kestrel, so it is not reported either. Configuration keys
/// are case-insensitive. Comments and trailing commas are allowed, as appsettings files often have them.
/// A file that is not valid JSON is skipped by this pass.
/// </summary>
internal static class TlsConfigScanner
{
    private static ReadOnlySpan<byte> Utf8Bom => [0xEF, 0xBB, 0xBF];

    /// <summary>An open object or array: its configuration key (null for the root), and for arrays the next element's index.</summary>
    private sealed class Container(string? key, bool isArray)
    {
        public string? Key { get; } = key;
        public bool IsArray { get; } = isArray;
        public int NextIndex { get; set; }
    }

    /// <summary>A string element of an SslProtocols array: its value and where the token starts and ends (byte offsets).</summary>
    private sealed record Element(string Value, int Start, int End);

    public static IReadOnlyList<Finding> Scan(string path, byte[] bytes)
    {
        // Utf8JsonReader does not skip a byte order mark; offsets below are relative to what follows it.
        ReadOnlySpan<byte> json = bytes.AsSpan().StartsWith(Utf8Bom) ? bytes.AsSpan(Utf8Bom.Length) : bytes;
        var reader = new Utf8JsonReader(json, new JsonReaderOptions
        {
            CommentHandling = JsonCommentHandling.Skip,
            AllowTrailingCommas = true,
        });

        var stack = new List<Container>();
        string? property = null;
        List<Element>? elements = null; // the SslProtocols array being read, if any
        int elementsDepth = 0;
        string setting = "";
        var findings = new List<Finding>();

        try
        {
            while (reader.Read())
            {
                switch (reader.TokenType)
                {
                    case JsonTokenType.PropertyName:
                        property = reader.GetString();
                        break;

                    case JsonTokenType.StartObject or JsonTokenType.StartArray:
                        bool isArray = reader.TokenType == JsonTokenType.StartArray;
                        stack.Add(new Container(NextKey(stack, ref property), isArray));
                        if (isArray && elements is null && IsSslProtocolsPath(stack))
                        {
                            elements = [];
                            elementsDepth = stack.Count;
                            setting = string.Join(':', stack.Skip(1).Select(c => c.Key));
                        }
                        break;

                    case JsonTokenType.EndObject or JsonTokenType.EndArray:
                        if (elements is not null && stack.Count == elementsDepth)
                        {
                            findings.AddRange(Report(path, json, setting, elements));
                            elements = null;
                        }
                        stack.RemoveAt(stack.Count - 1);
                        break;

                    case JsonTokenType.String when elements is not null && stack.Count == elementsDepth:
                        NextKey(stack, ref property);
                        elements.Add(new Element(reader.GetString()!, (int)reader.TokenStartIndex, (int)reader.BytesConsumed));
                        break;

                    default: // any other value
                        NextKey(stack, ref property);
                        break;
                }
            }
        }
        catch (JsonException)
        {
            return []; // not valid JSON: skipped, as the scanner skips unreadable files
        }
        return findings;
    }

    /// <summary>The configuration key of the value that starts now: the property name in an object, the index in an array.</summary>
    private static string? NextKey(List<Container> stack, ref string? property)
    {
        if (stack.Count == 0) return null;
        var parent = stack[^1];
        if (parent.IsArray) return (parent.NextIndex++).ToString(System.Globalization.CultureInfo.InvariantCulture);
        string? key = property;
        property = null;
        return key;
    }

    private static bool IsSslProtocolsPath(List<Container> stack)
    {
        var keys = stack.Skip(1).Select(c => c.Key ?? "").ToList(); // the root container has no key
        return Catalog.KestrelSslProtocolsPaths.Any(pattern =>
            pattern.Length == keys.Count
            && pattern.Zip(keys).All(p => p.First == "*" || string.Equals(p.First, p.Second, StringComparison.OrdinalIgnoreCase)));
    }

    /// <summary>
    /// The PQC030 findings for one SslProtocols array, each at the element that enables the version. An element may
    /// itself list several names ("Tls11, Tls12"), which Kestrel's Enum.TryParse accepts; an element with a name that
    /// is not an SslProtocols member is skipped, as Kestrel skips it.
    /// </summary>
    private static List<Finding> Report(string path, ReadOnlySpan<byte> json, string setting, List<Element> elements)
    {
        var enabledBy = new Dictionary<string, Element>(StringComparer.Ordinal);
        foreach (var element in elements)
        {
            string[] parts = element.Value.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length == 0 || !parts.All(Catalog.SslProtocolsNames.ContainsKey)) continue;
            foreach (string part in parts)
            {
                string name = Catalog.SslProtocolsNames[part];
                foreach (string member in Catalog.TlsCombinedNames.GetValueOrDefault(name, [name]))
                {
                    enabledBy.TryAdd(member, element);
                }
            }
        }

        var findings = new List<Finding>();
        foreach (var (name, version) in Catalog.ReportedTlsVersions(enabledBy.Keys.ToHashSet(StringComparer.Ordinal), addsToDefaults: false))
        {
            var element = enabledBy[name];
            var (line, column, text) = Locate(json, element.Start);
            findings.Add(new Finding(Catalog.Tls, version.Name, "other", version.Severity, path, line, column, setting, Scanner.Trim(text))
            {
                Kind = AssetKind.Protocol,
                Notes = version.Note is { } note ? [note] : [],
                EndLine = line,
                EndColumn = Locate(json, element.End).Column,
            });
        }
        return findings;
    }

    /// <summary>1-based line and UTF-16 column of a byte offset, and the text of its line.</summary>
    private static (int Line, int Column, string Text) Locate(ReadOnlySpan<byte> json, int offset)
    {
        var before = json[..offset];
        int line = before.Count((byte)'\n') + 1;
        int lineStart = before.LastIndexOf((byte)'\n') + 1;
        int lineLength = json[lineStart..].IndexOf((byte)'\n');
        int lineEnd = lineLength < 0 ? json.Length : lineStart + lineLength;
        int column = Encoding.UTF8.GetCharCount(json[lineStart..offset]) + 1;
        return (line, column, Encoding.UTF8.GetString(json[lineStart..lineEnd]));
    }
}
