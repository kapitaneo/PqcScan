using System.Text;
using System.Text.RegularExpressions;

namespace PqcScan;

/// <summary>
/// Signing and build scripts (PQC033) and PFX passwords written in plain text (PQC042): PowerShell, YAML pipelines,
/// MSBuild .props/.targets and batch files, matched line by line, case-insensitively, with the patterns in Catalog.
/// Comments are skipped. PowerShell backtick (and batch caret) continuations are joined into one logical line that
/// keeps the first line's number. PowerShell splatting is followed: "$params = @{ ... }" then "Cmd @params".
/// Passwords are blanked before any other pattern runs, and the line shown in reports has them as *** (ScriptSecrets).
/// </summary>
internal static class ScriptScanner
{
    private const long MaxFileBytes = 4 * 1024 * 1024;

    // The longest command line Windows accepts: a longer line is data, e.g. Base64, not a command.
    private const int MaxLineLength = 32767;

    // $name = @{ ... }, $name += @{ ... }, $name.Key = value, $name.'Key' = value, $name['Key'] = value, $name = anything else.
    // Unread: a key that is not written as text, $name[$key] = value or $name.$key = value.
    private static readonly Regex VariableAssignment = new(
        @"\$(?<name>\w+)(?:\.['""]?(?<key>\w+)['""]?|\[\s*['""](?<key>\w+)['""]\s*\]|(?<unread>\.(?:\$\w+|\([^()]*\)|""[^""]*""|'[^']*')|\[(?:[^\[\]]|\[[^\[\]]*\])*\]))?"
        + @"\s*(?<add>\+)?=(?!=)\s*(?:(?<table>(?:\[\w+\]\s*)?@\{)|(?<value>'[^']*'|""[^""]*""|[^;\s}]+))?",
        RegexOptions.CultureInvariant);
    private static readonly Regex HashtableMethod = new(
        @"\$(?<name>\w+)\.(?:Add|Remove|Clear|set_Item)\s*\(", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly Regex SplatUse = new(@"(?<![\w$])@(?<name>\w+)\b(?![\{\(])", RegexOptions.CultureInvariant);
    private static readonly Regex HashtableKey = new(@"\G(?:(?<key>\w+)|'(?<key>[^']*)'|""(?<key>[^""$`]*)"")\s*=(?!=)\s*", RegexOptions.CultureInvariant);
    private static readonly Regex HereString = new(@"\G@['""][^\S\n]*\n", RegexOptions.CultureInvariant);
    private static readonly Regex HashtableValue = new(@"\G(?:'[^']*'|""[^""]*""|[^;\s}]+)", RegexOptions.CultureInvariant);

    /// <summary>
    /// A line of script after comments are removed and continuations joined. Text has the passwords blanked at the same
    /// length, so an index in it is a column of the file. FirstLineLength: how much of it is on line Number.
    /// </summary>
    private sealed record LogicalLine(int Number, string Source, int FirstLineLength, ScriptLanguage Language)
    {
        public IReadOnlyList<ScriptSecrets.Password> Passwords { get; } = ScriptSecrets.Passwords(Source, Language);

        public string Text => _text ??= ScriptSecrets.Blank(Source, Passwords);
        private string? _text;

        /// <summary>The line as reports show it, without passwords and other secrets.</summary>
        public string Snippet => _snippet ??= Scanner.Trim(ScriptSecrets.Redact(Source, Passwords, Language));
        private string? _snippet;
    }

    /// <summary>
    /// An assignment to a variable or to one of its keys; Entries is null when it is not a hashtable. Complete: every key
    /// it sets is in Entries.
    /// </summary>
    private sealed record Assignment(string Name, int Line, int Index, bool Adds, Dictionary<string, string>? Entries, bool Complete);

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
        var lines = LogicalLines(StripComments(physicalLines, language), language);
        var assignments = language == ScriptLanguage.PowerShell ? Assignments(lines) : [];

        var findings = new List<Finding>();
        for (int i = 0; i < lines.Count; i++)
        {
            var line = lines[i];
            foreach (var password in line.Passwords.Where(p => p.Literal))
            {
                // One character: the region must not tell how long the password is.
                findings.Add(Make(path, line, Catalog.PfxPassword, null, "other", Severity.Critical, password.Start, 1, password.Symbol)
                    with { Kind = AssetKind.Secret });
            }

            var splats = SplattedTables(line.Text, i, assignments);
            findings.AddRange(SigningCommands(path, line, Merge(splats)));
            findings.AddRange(CertificateLoads(path, line));
            findings.AddRange(CmsEncryption(path, line));
            if (SelfSignedCertificate(path, line, splats) is { } created) findings.Add(created);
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
            int firstLineLength = first.Length;
            while (continuation is char c && text.TrimEnd().EndsWith(c) && i + 1 < lines.Count)
            {
                text = text.TrimEnd()[..^1].TrimEnd();
                firstLineLength = Math.Min(firstLineLength, text.Length);
                text += " " + lines[++i].TrimStart();
            }
            if (text.Length <= MaxLineLength) result.Add(new LogicalLine(number, text, firstLineLength, language));
        }
        return result;
    }

    // ---------------- PQC033: signing, certificate loads, CMS encryption, New-SelfSignedCertificate ----------------

    private static IEnumerable<Finding> SigningCommands(string path, LogicalLine line, IReadOnlyDictionary<string, string> splatted)
    {
        foreach (var (symbol, pattern) in Catalog.SigningCommands)
        {
            var match = pattern.Match(line.Text);
            if (!match.Success) continue;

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

            yield return Make(path, line, Catalog.CodeSigning, null, "sign", Severity.High, match.Index, match.Length, symbol)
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
    private static Finding? SelfSignedCertificate(string path, LogicalLine line, IReadOnlyList<SplattedTable> splats)
    {
        var match = Catalog.NewSelfSignedCertificate.Match(line.Text);
        if (!match.Success) return null;

        var splatted = Merge(splats);
        var unknown = splats.FirstOrDefault(s => !s.Complete && s.Index > match.Index);
        string? algorithm = Parameter(line.Text, splatted, "KeyAlgorithm");
        string? length = Parameter(line.Text, splatted, "KeyLength");
        string? type = Parameter(line.Text, splatted, "Type");
        bool clone = Parameter(line.Text, splatted, "CloneCert") is not null
                     || Regex.IsMatch(line.Text, @"-CloneCert\b", RegexOptions.IgnoreCase);

        var notes = new List<string>();
        if (type is not null && Catalog.SelfSignedCertificateTypes.TryGetValue(type, out string? purpose))
            notes.Add($"certificate purpose: {purpose}");

        if (algorithm is null && unknown is not null)
        {
            string why = unknown.Entries is null ? "is not a hashtable in this file before this line" : "has keys that could not be read";
            return Make(path, line, Catalog.CodeSigning, null, "keygen", Severity.High, match.Index, match.Length, "New-SelfSignedCertificate")
                with { Notes = [.. notes, $"@{unknown.Name} {why}: the key algorithm is not known here"] };
        }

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
            parameter = length is null ? (unknown is null ? Catalog.SelfSignedDefaultRsaBits : null) : length.All(char.IsDigit) ? length : null;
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

    /// <summary>
    /// A hashtable splatted as @Name at an index of a line; Entries is null when its contents are not known. Complete:
    /// it has no other keys than those in Entries.
    /// </summary>
    private sealed record SplattedTable(string Name, int Index, IReadOnlyDictionary<string, string>? Entries, bool Complete);

    /// <summary>Every assignment to a variable in the file, in order: a name can hold different hashtables in turn.</summary>
    private static List<Assignment> Assignments(List<LogicalLine> lines)
    {
        var assignments = new List<Assignment>();
        string script = string.Join('\n', lines.Select(l => l.Text));
        for (int i = 0, offset = 0; i < lines.Count; offset += lines[i].Text.Length + 1, i++)
        {
            int first = assignments.Count;
            foreach (Match match in VariableAssignment.Matches(lines[i].Text))
            {
                Dictionary<string, string>? entries = null;
                bool key = match.Groups["key"].Success;
                bool unread = match.Groups["unread"].Success;
                bool complete = key;
                if (key)
                    entries = new(StringComparer.OrdinalIgnoreCase) { [match.Groups["key"].Value] = Unquote(match.Groups["value"].Value) };
                else if (unread)
                    entries = [];
                else if (match.Groups["table"].Success)
                    (entries, complete) = ReadHashtable(script, offset + match.Index + match.Length - 1);
                bool adds = key || unread || match.Groups["add"].Success;
                assignments.Add(new Assignment(match.Groups["name"].Value, i, match.Index, adds, entries, complete));
            }

            // $name.Add('Key', value) and the like change the hashtable: its keys are not known for certain after that.
            foreach (Match match in HashtableMethod.Matches(lines[i].Text))
            {
                assignments.Add(new Assignment(match.Groups["name"].Value, i, match.Index, Adds: true, [], Complete: false));
            }
            assignments.Sort(first, assignments.Count - first, Comparer<Assignment>.Create((a, b) => a.Index.CompareTo(b.Index)));
        }
        return assignments;
    }

    /// <summary>
    /// The entries of the hashtable whose "{" is at an index, read key by key up to its "}". Keys are bare words, 'x' or
    /// "x". Not complete: a key is written another way, e.g. $name or ('a' + 'b'), or the hashtable is part of a larger
    /// expression, e.g. @{ ... } + $more, or never ends.
    /// </summary>
    private static (Dictionary<string, string> Entries, bool Complete) ReadHashtable(string script, int brace)
    {
        var entries = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        bool complete = true;
        int i = brace + 1;
        while (true)
        {
            while (i < script.Length && (char.IsWhiteSpace(script[i]) || script[i] == ';')) i++;
            if (i >= script.Length) return (entries, false);
            if (script[i] == '}') break;

            if (HashtableKey.Match(script, i) is { Success: true } key)
            {
                i += key.Length;
                entries[key.Groups["key"].Value] = Unquote(HashtableValue.Match(script, i).Value);
            }
            else
            {
                complete = false;
            }
            i = StatementEnd(script, i);
        }

        do i++; while (i < script.Length && script[i] != '\n' && char.IsWhiteSpace(script[i]));
        return (entries, complete && (i >= script.Length || script[i] is '\n' or ';' or '}' or ')'));
    }

    /// <summary>
    /// Where the PowerShell statement at an index ends: at a ";", a "}" or the end of a line, outside strings and
    /// brackets. A line that ends with a comma, "|" or "+" goes on.
    /// </summary>
    private static int StatementEnd(string script, int start)
    {
        var closing = new Stack<char>(); // of the brackets and "..." strings that are open
        char last = '\0';
        for (int i = start; i < script.Length; i++)
        {
            char c = script[i];
            char next = i + 1 < script.Length ? script[i + 1] : '\0';
            char close = closing.Count > 0 ? closing.Peek() : '\0';
            if (c == '`')
            {
                i++;
            }
            else if (close != '\0' && c == close)
            {
                if (c == '"' && next == '"') i++; // "" is a quote inside "..."
                else closing.Pop();
            }
            else if (close == '"')
            {
                if (c != '$' || next != '(') continue;
                closing.Push(')');
                i++;
            }
            else if (c == '@' && next is '\'' or '"' && HereString.Match(script, i) is { Success: true } open)
            {
                int end = script.IndexOf($"\n{next}@", i + open.Length - 1, StringComparison.Ordinal);
                if (end < 0) return script.Length;
                i = end + 2;
            }
            else if (c == '\'')
            {
                i = script.IndexOf('\'', i + 1); // 'a''b' is read as two strings
                if (i < 0) return script.Length;
            }
            else if (c is '"' or '(' or '[' or '{')
            {
                closing.Push(c switch { '(' => ')', '[' => ']', '{' => '}', _ => c });
            }
            else if (closing.Count == 0 && (c is ';' or '}' || c == '\n' && last is not (',' or '|' or '+')))
            {
                return i;
            }
            if (!char.IsWhiteSpace(c)) last = c;
        }
        return script.Length;
    }

    /// <summary>The hashtables a line splats, each with what its variable holds there: the last assignment before it counts.</summary>
    private static List<SplattedTable> SplattedTables(string text, int line, List<Assignment> assignments)
    {
        var tables = new List<SplattedTable>();
        foreach (Match use in SplatUse.Matches(text))
        {
            string name = use.Groups["name"].Value;
            Dictionary<string, string>? current = null;
            bool complete = false;
            foreach (var assignment in assignments)
            {
                if (assignment.Line > line || (assignment.Line == line && assignment.Index > use.Index)) break;
                if (!assignment.Name.Equals(name, StringComparison.OrdinalIgnoreCase)) continue;
                if (!assignment.Adds)
                    current = assignment.Entries is null ? null : new(assignment.Entries, StringComparer.OrdinalIgnoreCase);
                else if (assignment.Entries is null)
                    current = null;
                else if (current is not null)
                    foreach (var (key, value) in assignment.Entries) current[key] = value;
                complete = current is not null && assignment.Complete && (complete || !assignment.Adds);
            }
            tables.Add(new SplattedTable(name, use.Index, current, complete));
        }
        return tables;
    }

    private static IReadOnlyDictionary<string, string> Merge(IEnumerable<SplattedTable> tables)
    {
        var merged = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var table in tables)
        {
            if (table.Entries is null) continue;
            foreach (var (key, value) in table.Entries) merged.TryAdd(key, value);
        }
        return merged;
    }

    private static string Unquote(string value) => value.Trim('\'', '"');

    // ---------------- helpers ----------------

    private static string DigestName(string digest) => "SHA-" + Regex.Match(digest, @"\d+").Value;

    /// <summary>A finding at an index of the logical line; past the first physical line the column falls back to 1.</summary>
    private static Finding Make(string path, LogicalLine line, AlgorithmFamily family, string? parameter, string function,
        Severity severity, int index, int length, string symbol)
    {
        bool onFirstLine = index + length <= line.FirstLineLength;
        int column = onFirstLine ? index + 1 : 1;
        return new Finding(family, parameter, function, severity, path, line.Number, column, symbol, line.Snippet)
        {
            EndLine = line.Number,
            EndColumn = onFirstLine ? index + length + 1 : 0,
        };
    }
}
