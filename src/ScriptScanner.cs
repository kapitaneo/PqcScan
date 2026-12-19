using System.Text;
using System.Text.RegularExpressions;

namespace PqcScan;

/// <summary>
/// Signing and build scripts (PQC033) and PFX passwords written in plain text (PQC042): PowerShell, YAML pipelines,
/// MSBuild .props/.targets and batch files, matched line by line, case-insensitively, with the patterns in Catalog.
/// Comments are skipped. PowerShell backtick (and batch caret) continuations are joined into one logical line that
/// keeps the first line's number. PowerShell splatting is followed: "$params = @{ ... }" then "Cmd @params".
/// A password literal is replaced with *** before any finding is made, so it never reaches a report.
/// </summary>
internal static class ScriptScanner
{
    private const long MaxFileBytes = 4 * 1024 * 1024;

    private static readonly Regex SplatDefinition = new(@"\$(?<name>\w+)\s*=\s*@\{", RegexOptions.CultureInvariant);
    private static readonly Regex SplatUse = new(@"(?<![\w$])@(?<name>\w+)\b(?![\{\(])", RegexOptions.CultureInvariant);
    private static readonly Regex HashtableEntry = new(@"(?:^|[;{\s])(?<key>\w+)\s*=\s*(?<value>'[^']*'|""[^""]*""|[^;\s}]+)", RegexOptions.CultureInvariant);

    /// <summary>A line of script after comments are removed and continuations joined.</summary>
    private sealed record LogicalLine(int Number, string Text, int FirstLineLength);

    public static bool IsScriptFile(string file) => Catalog.ScriptExtensions.ContainsKey(Path.GetExtension(file));

    public static IEnumerable<Finding> Scan(IEnumerable<string> files, Func<string, string> relative)
    {
        var findings = new List<Finding>();
        foreach (string file in files)
        {
            string[] lines;
            try
            {
                if (new FileInfo(file).Length > MaxFileBytes) continue;
                lines = File.ReadAllLines(file);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                continue;
            }

            var language = Catalog.ScriptExtensions[Path.GetExtension(file)];
            findings.AddRange(ScanText(relative(file), language, lines));
        }
        return findings;
    }

    internal static List<Finding> ScanText(string path, ScriptLanguage language, IReadOnlyList<string> physicalLines)
    {
        var logical = LogicalLines(StripComments(physicalLines, language), language);

        // Secrets first: every later finding sees the masked text.
        var findings = new List<Finding>();
        var masked = new List<LogicalLine>(logical.Count);
        foreach (var line in logical)
        {
            var (text, secrets) = MaskPasswords(line.Text);
            var maskedLine = line with { Text = text };
            masked.Add(maskedLine);
            foreach (var (symbol, index) in secrets)
            {
                findings.Add(Make(path, maskedLine, Catalog.PfxPassword, null, "other", Severity.Critical, index, Catalog.SecretMask.Length, symbol)
                    with { Kind = AssetKind.Secret });
            }
        }

        var splats = language == ScriptLanguage.PowerShell ? Splats(masked) : new Dictionary<string, Dictionary<string, string>>();

        foreach (var line in masked)
        {
            var parameters = SplattedParameters(line.Text, splats);
            findings.AddRange(SigningCommands(path, line, parameters));
            findings.AddRange(CertificateLoads(path, line));
            findings.AddRange(CmsEncryption(path, line));
            if (SelfSignedCertificate(path, line, parameters) is { } created) findings.Add(created);
        }
        return findings;
    }

    // ---------------- comments and continuations ----------------

    /// <summary>The lines with comments blanked out (replaced by spaces, so columns stay where they were).</summary>
    private static List<string> StripComments(IReadOnlyList<string> lines, ScriptLanguage language)
    {
        var result = new List<string>(lines.Count);
        bool inBlock = false; // PowerShell <# #>, MSBuild <!-- -->
        foreach (string line in lines)
        {
            switch (language)
            {
                case ScriptLanguage.Batch:
                    string trimmed = line.TrimStart().TrimStart('@');
                    bool comment = trimmed.StartsWith("::", StringComparison.Ordinal)
                                   || Regex.IsMatch(trimmed, @"^rem(?:\s|$)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
                    result.Add(comment ? "" : line);
                    break;
                case ScriptLanguage.MsBuild:
                    result.Add(BlankBlocks(line, "<!--", "-->", ref inBlock));
                    break;
                case ScriptLanguage.PowerShell:
                    result.Add(BlankHashComment(BlankBlocks(line, "<#", "#>", ref inBlock)));
                    break;
                default: // YAML
                    result.Add(BlankHashComment(line));
                    break;
            }
        }
        return result;
    }

    private static string BlankBlocks(string line, string open, string close, ref bool inBlock)
    {
        var text = new StringBuilder(line);
        int i = 0;
        while (i < line.Length)
        {
            if (inBlock)
            {
                int end = line.IndexOf(close, i, StringComparison.Ordinal);
                int stop = end < 0 ? line.Length : end + close.Length;
                for (int j = i; j < stop; j++) text[j] = ' ';
                if (end < 0) break;
                inBlock = false;
                i = stop;
            }
            else
            {
                int start = line.IndexOf(open, i, StringComparison.Ordinal);
                if (start < 0) break;
                inBlock = true;
                i = start;
            }
        }
        return text.ToString();
    }

    /// <summary>A # that starts the line or follows whitespace, outside quotes, starts a comment.</summary>
    private static string BlankHashComment(string line)
    {
        char quote = '\0';
        for (int i = 0; i < line.Length; i++)
        {
            char c = line[i];
            if (quote != '\0')
            {
                if (c == quote) quote = '\0';
            }
            else if (c is '"' or '\'')
            {
                quote = c;
            }
            else if (c == '#' && (i == 0 || char.IsWhiteSpace(line[i - 1])))
            {
                return line[..i] + new string(' ', line.Length - i);
            }
        }
        return line;
    }

    /// <summary>Joins PowerShell/YAML lines ending with a backtick and batch lines ending with a caret.</summary>
    private static List<LogicalLine> LogicalLines(List<string> lines, ScriptLanguage language)
    {
        char? continuation = language switch
        {
            ScriptLanguage.PowerShell or ScriptLanguage.Yaml => '`',
            ScriptLanguage.Batch => '^',
            _ => null,
        };

        var result = new List<LogicalLine>();
        for (int i = 0; i < lines.Count; i++)
        {
            int number = i + 1;
            string first = lines[i];
            string text = first;
            while (continuation is char c && text.TrimEnd().EndsWith(c) && i + 1 < lines.Count)
            {
                text = text.TrimEnd()[..^1].TrimEnd() + " " + lines[++i].TrimStart();
            }
            result.Add(new LogicalLine(number, text, first.Length));
        }
        return result;
    }

    // ---------------- PQC042: passwords ----------------

    /// <summary>The line with every password literal replaced by ***, and where each one was.</summary>
    private static (string Text, List<(string Symbol, int Index)> Secrets) MaskPasswords(string text)
    {
        var secrets = new List<(string, int)>();
        foreach (var (symbol, pattern) in Catalog.PasswordLiterals)
        {
            while (true)
            {
                var value = pattern.Matches(text).Select(m => m.Groups["value"])
                    .FirstOrDefault(g => g.Success && g.Value != Catalog.SecretMask && IsLiteral(text, g));
                if (value is null) break;
                text = text[..value.Index] + Catalog.SecretMask + text[(value.Index + value.Length)..];
                secrets.Add((symbol, value.Index));
            }
        }
        return (text, secrets);
    }

    /// <summary>A literal, not a variable: $env:X, $(X), ${{ secrets.X }}, %X%, $X, or a double-quoted string that expands $.</summary>
    private static bool IsLiteral(string text, Group value)
    {
        if (value.Length == 0) return false;
        bool doubleQuoted = value.Index > 0 && text[value.Index - 1] == '"';
        if (doubleQuoted && value.Value.Contains('$')) return false;
        return !Catalog.PasswordVariable.IsMatch(value.Value);
    }

    // ---------------- PQC033: signing, certificate loads, CMS encryption, New-SelfSignedCertificate ----------------

    private static IEnumerable<Finding> SigningCommands(string path, LogicalLine line, IReadOnlyDictionary<string, string> splatted)
    {
        foreach (var (symbol, pattern) in Catalog.SigningCommands)
        {
            var match = pattern.Match(line.Text);
            if (!match.Success) continue;

            int start = match.Index + match.Value.Length - match.Value.TrimStart(' ', '\t', ';', '&', '|', '"', '\'').Length;
            var notes = new List<string> { Catalog.SigningAlgorithmNote };

            var timestamps = Catalog.TimestampOption.Matches(line.Text);
            if (timestamps.Count > 0 || splatted.ContainsKey("TimestampServer")) notes.Add(Catalog.TimestampNote);
            if (timestamps.Any(t => t.Groups["legacy"].Success)) notes.Add(Catalog.LegacyTimestampNote);

            var digests = Catalog.DigestOption.Matches(line.Text).ToList();
            foreach (var digest in digests)
            {
                string name = DigestName(digest.Groups["digest"].Value);
                string kind = digest.Groups["option"].Value.EndsWith("td", StringComparison.OrdinalIgnoreCase) ? "timestamp digest" : "file digest";
                notes.Add($"{kind}: {name}");
            }
            if (digests.Any(d => DigestName(d.Groups["digest"].Value) == "SHA-1")) notes.Add(Catalog.WeakDigestNote);

            yield return Make(path, line, Catalog.CodeSigning, null, "sign", Severity.High, start, match.Length - (start - match.Index), symbol)
                with { Notes = notes };

            // cnsa2: digests outside CNSA 2.0 are PQC051, as in C#. The Sha family is dropped by the nist profile.
            foreach (var digest in digests)
            {
                string name = DigestName(digest.Groups["digest"].Value);
                if (name is not ("SHA-1" or "SHA-256")) continue;
                var group = digest.Groups["digest"];
                yield return Make(path, line, Catalog.Sha, name, "digest", Severity.Info, group.Index, group.Length, $"{symbol} {digest.Groups["option"].Value}");
            }
        }
    }

    private static IEnumerable<Finding> CertificateLoads(string path, LogicalLine line)
    {
        foreach (var (symbol, pattern) in Catalog.CertificateLoads)
        {
            if (pattern.Match(line.Text) is { Success: true } match)
                yield return Make(path, line, Catalog.CodeSigning, null, "other", Severity.High, match.Index, match.Length, symbol)
                    with { Notes = ["certificate load: not signing by itself"] };
        }
    }

    private static IEnumerable<Finding> CmsEncryption(string path, LogicalLine line)
    {
        foreach (var (symbol, function, pattern) in Catalog.CmsEncryption)
        {
            if (pattern.Match(line.Text) is { Success: true } match)
                yield return Make(path, line, Catalog.Rsa, null, function, Catalog.SeverityFor(Catalog.Rsa, function), match.Index, match.Length, symbol)
                    with { RuleId = Catalog.SigningScripts.Id, Notes = [Catalog.CmsEncryptionNote] };
        }
    }

    /// <summary>New-SelfSignedCertificate: the key from -KeyAlgorithm and -KeyLength (directly or splatted), the purpose from -Type.</summary>
    private static Finding? SelfSignedCertificate(string path, LogicalLine line, IReadOnlyDictionary<string, string> splatted)
    {
        var match = Catalog.NewSelfSignedCertificate.Match(line.Text);
        if (!match.Success) return null;

        string? algorithm = Parameter(line.Text, splatted, "KeyAlgorithm");
        string? length = Parameter(line.Text, splatted, "KeyLength");
        string? type = Parameter(line.Text, splatted, "Type");
        bool clone = Parameter(line.Text, splatted, "CloneCert") is not null
                     || Regex.IsMatch(line.Text, @"-CloneCert\b", RegexOptions.IgnoreCase);

        var notes = new List<string>();
        if (type is not null && Catalog.SelfSignedCertificateTypes.TryGetValue(type, out string? purpose))
            notes.Add($"certificate purpose: {purpose}");

        AlgorithmFamily family;
        string? parameter;
        if (algorithm is null || algorithm.Equals("RSA", StringComparison.OrdinalIgnoreCase))
        {
            if (algorithm is null && length is null && clone)
            {
                // The key comes from the cloned certificate.
                return Make(path, line, Catalog.CodeSigning, null, "keygen", Severity.High, match.Index, match.Length, "New-SelfSignedCertificate")
                    with { Notes = [.. notes, "-CloneCert: the key algorithm comes from the cloned certificate"] };
            }
            family = Catalog.Rsa;
            parameter = length is not null && length.All(char.IsDigit) ? length : length is null ? Catalog.SelfSignedDefaultRsaBits : null;
            if (algorithm is null && length is null) notes.Add("no -KeyAlgorithm or -KeyLength: the cmdlet's default RSA-2048");
        }
        else if (Regex.Match(algorithm, @"^(?<kind>ECDSA|ECDH)_(?<curve>.+)$", RegexOptions.IgnoreCase) is { Success: true } ec)
        {
            family = ec.Groups["kind"].Value.Equals("ECDH", StringComparison.OrdinalIgnoreCase) ? Catalog.Ecdh : Catalog.Ecdsa;
            parameter = Catalog.CurveFromName(ec.Groups["curve"].Value);
        }
        else
        {
            return Make(path, line, Catalog.CodeSigning, null, "keygen", Severity.High, match.Index, match.Length, "New-SelfSignedCertificate")
                with { Notes = [.. notes, $"key algorithm {algorithm}"] };
        }

        return Make(path, line, family, parameter, "keygen", Catalog.SeverityFor(family, "keygen"), match.Index, match.Length, "New-SelfSignedCertificate")
            with { RuleId = Catalog.SigningScripts.Id, Notes = notes };
    }

    /// <summary>-Name value on the line, else the splatted hashtable's Name key; quotes removed.</summary>
    private static string? Parameter(string text, IReadOnlyDictionary<string, string> splatted, string name)
    {
        var direct = Regex.Match(text, $@"(?:^|\s)-{name}(?::|\s+)(?:'(?<v>[^']*)'|""(?<v>[^""]*)""|(?<v>[^\s`]+))", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        if (direct.Success) return direct.Groups["v"].Value;
        return splatted.TryGetValue(name, out string? value) ? value : null;
    }

    // ---------------- splatting ----------------

    /// <summary>Every "$name = @{ ... }" hashtable in the file, by variable name; keys case-insensitive.</summary>
    private static Dictionary<string, Dictionary<string, string>> Splats(List<LogicalLine> lines)
    {
        var tables = new Dictionary<string, Dictionary<string, string>>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < lines.Count; i++)
        {
            var definition = SplatDefinition.Match(lines[i].Text);
            if (!definition.Success) continue;

            var body = new StringBuilder();
            int depth = 0;
            for (int j = i, k = definition.Index + definition.Length - 1; j < lines.Count; j++, k = 0)
            {
                string text = lines[j].Text;
                for (; k < text.Length; k++)
                {
                    if (text[k] == '{') depth++;
                    else if (text[k] == '}' && --depth == 0) break;
                    body.Append(text[k]);
                }
                body.Append('\n');
                if (depth == 0) break;
            }

            var entries = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (Match entry in HashtableEntry.Matches(body.ToString()))
            {
                entries[entry.Groups["key"].Value] = entry.Groups["value"].Value.Trim('\'', '"');
            }
            tables[definition.Groups["name"].Value] = entries;
        }
        return tables;
    }

    private static IReadOnlyDictionary<string, string> SplattedParameters(string text, Dictionary<string, Dictionary<string, string>> splats)
    {
        var merged = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (Match use in SplatUse.Matches(text))
        {
            if (!splats.TryGetValue(use.Groups["name"].Value, out var table)) continue;
            foreach (var (key, value) in table) merged.TryAdd(key, value);
        }
        return merged;
    }

    // ---------------- helpers ----------------

    private static string DigestName(string digest) => "SHA-" + Regex.Match(digest, @"\d+").Value;

    /// <summary>A finding at an index of the logical line; past the first physical line the column falls back to 1.</summary>
    private static Finding Make(string path, LogicalLine line, AlgorithmFamily family, string? parameter, string function,
        Severity severity, int index, int length, string symbol)
    {
        bool onFirstLine = index + length <= line.FirstLineLength;
        int column = onFirstLine ? index + 1 : 1;
        return new Finding(family, parameter, function, severity, path, line.Number, column, symbol, Scanner.Trim(line.Text))
        {
            EndLine = line.Number,
            EndColumn = onFirstLine ? index + length + 1 : 0,
        };
    }
}
