using System.Text;
using System.Text.RegularExpressions;

namespace PqcScan;

/// <summary>
/// Passwords in script lines (PQC042). Catalog says which options take one; the value after it is read here as one
/// argument, with the quoting of the script: 'x''y', "x""y", \"x\", `"x`", &amp;quot;x&amp;quot;, casts and parentheses.
/// The line shown in reports has every password, and every other value that may be a secret, replaced with ***.
/// </summary>
internal static class ScriptSecrets
{
    /// <summary>A password option's value that is not a plain variable. Literal: certainly written in the script, so PQC042.</summary>
    internal readonly record struct Password(string Symbol, int Start, int End, bool Literal);

    /// <summary>One argument: the text between its quotes, or the whole word when it has none (Quote is '\0').</summary>
    private readonly record struct Value(int Start, int End, char Quote);

    private enum Content { Variable, Unclear, Literal }

    private static readonly string[] EscapedQuotes = ["\\\"", "`\"", "^\"", "&quot;", "\\'", "&apos;", "''", "\"\""];

    private static readonly Regex CastOrParenthesis = new(@"\G(?:\[[\w.]+\]\s*|\(\s*)+(?=[""'])", RegexOptions.CultureInvariant);
    private static readonly Regex Concatenation = new(@"\G\s*\+\s*(?=[""'])", RegexOptions.CultureInvariant);

    /// <summary>Every value of a password option that is, or may be, a literal.</summary>
    public static List<Password> Passwords(string text, ScriptLanguage language)
    {
        var passwords = new List<Password>();
        var starts = new HashSet<int>();
        var doubleQuoted = new Lazy<bool[]>(() => DoubleQuoted(text));
        foreach (var (symbol, command, before) in Catalog.PasswordOptions)
        {
            foreach (int start in ValueStarts(text, command, before))
            {
                var value = Read(text, start, language);
                var content = Classify(text, value, language, doubleQuoted);
                if (content == Content.Variable || !starts.Add(value.Start)) continue;
                passwords.Add(new Password(symbol, value.Start, value.End, content == Content.Literal));
            }
        }
        return passwords;
    }

    /// <summary>Where the values of an option start: anywhere in the line, or only after its command.</summary>
    private static IEnumerable<int> ValueStarts(string text, Regex? command, Regex before)
    {
        int position = 0;
        while (position <= text.Length)
        {
            int end = text.Length;
            if (command is not null)
            {
                var start = command.Match(text, position);
                if (!start.Success) yield break;
                position = start.Index + start.Length;
                if (Catalog.CommandEnd.Match(text, position) is { Success: true } next) end = next.Index;
            }
            for (var match = before.Match(text, position); match.Success && match.Index < end; match = match.NextMatch())
            {
                yield return match.Index + match.Length;
            }
            position = end + 1;
        }
    }

    /// <summary>The line with the passwords overwritten, at the same length: what follows keeps its column.</summary>
    public static string Blank(string text, IReadOnlyList<Password> passwords)
    {
        if (passwords.Count == 0) return text;
        var blanked = new StringBuilder(text);
        foreach (var password in passwords)
        {
            for (int i = password.Start; i < password.End; i++) blanked[i] = '*';
        }
        return blanked.ToString();
    }

    /// <summary>The line as reports show it: passwords and values of secret-named options and variables become ***.</summary>
    public static string Redact(string text, IReadOnlyList<Password> passwords, ScriptLanguage language)
    {
        var spans = passwords.Select(p => (p.Start, p.End)).ToList();
        var doubleQuoted = new Lazy<bool[]>(() => DoubleQuoted(text));
        foreach (Match match in Catalog.SecretOption.Matches(text)) Add(match, assignment: false);
        foreach (Match match in Catalog.SecretAssignment.Matches(text)) Add(match, assignment: true);

        var redacted = new StringBuilder();
        int position = 0;
        foreach (var (start, end) in spans.OrderBy(s => s.Start).ThenByDescending(s => s.End))
        {
            if (start >= position) redacted.Append(text, position, start - position).Append(Catalog.SecretMask);
            position = Math.Max(position, end);
        }
        return redacted.Append(text, position, text.Length - position).ToString();

        void Add(Match match, bool assignment)
        {
            var value = Read(text, match.Index + match.Length, language);
            // "$password = Get-Secret x" in PowerShell is a command, not a value.
            if (assignment && language == ScriptLanguage.PowerShell && value.Quote == '\0') return;
            if (Classify(text, value, language, doubleQuoted) != Content.Variable) spans.Add((value.Start, value.End));
        }
    }

    // ---------------- reading one argument ----------------

    private static bool IsShell(ScriptLanguage language) => language is ScriptLanguage.PowerShell or ScriptLanguage.Yaml;

    private static bool IsQuote(char c) => c is '"' or '\'';

    private static Value Read(string text, int start, ScriptLanguage language)
    {
        if (IsShell(language)) start += CastOrParenthesis.Match(text, start).Length;
        if (start >= text.Length) return new Value(text.Length, text.Length, '\0');

        // Quotes escaped for an outer string: \"x\" in a YAML or JSON string, `"x`" in PowerShell, ''x'' inside '...'.
        foreach (string quote in EscapedQuotes)
        {
            int inner = start + quote.Length;
            if (string.CompareOrdinal(text, start, quote, 0, quote.Length) != 0) continue;
            if (quote is "''" or "\"\"" && (IsEnd(text, inner) || text[inner] == quote[0])) continue; // an empty string
            int close = text.IndexOf(quote, inner, StringComparison.Ordinal);
            if (close >= 0) return new Value(inner, close, quote.Contains('\'') || quote == "&apos;" ? '\'' : '"');
        }

        if (IsQuote(text[start]))
        {
            int close = ClosingQuote(text, start);
            while (close >= 0 && IsShell(language) && Concatenation.Match(text, close + 1) is { Success: true } plus
                   && ClosingQuote(text, close + 1 + plus.Length) is >= 0 and var next)
            {
                close = next; // 'x' + 'y'
            }
            if (close >= 0 && IsEnd(text, close + 1)) return new Value(start + 1, close, text[start]);
        }
        return new Value(start, WordEnd(text, start, language), '\0');
    }

    /// <summary>The quote that closes the string opened at an index; doubled quotes and \" are part of the string.</summary>
    private static int ClosingQuote(string text, int open)
    {
        char quote = text[open];
        for (int i = open + 1; i < text.Length; i++)
        {
            if (quote == '"' && text[i] is '\\' or '`' && i + 1 < text.Length && text[i + 1] == quote && text.IndexOf(quote, i + 2) >= 0)
            {
                i++;
            }
            else if (text[i] == quote)
            {
                if (i + 1 >= text.Length || text[i + 1] != quote) return i;
                i++;
            }
        }
        return text.IndexOf(quote, open + 1);
    }

    /// <summary>The end of a word without quotes around it; quoted parts inside it and $(...) or ${{ ... }} belong to it.</summary>
    private static int WordEnd(string text, int start, ScriptLanguage language)
    {
        char? escape = language switch
        {
            ScriptLanguage.Batch => '^',
            ScriptLanguage.PowerShell => '`',
            ScriptLanguage.Yaml => '\\',
            _ => null,
        };

        int i = start;
        while (i < text.Length)
        {
            char c = text[i];
            if (char.IsWhiteSpace(c) || "&|<>".Contains(c)) break;
            if (ExpressionEnd(text, i, first: i == start && IsShell(language)) is > 0 and var end)
            {
                i = end;
            }
            else if (language == ScriptLanguage.PowerShell && ";),}".Contains(c))
            {
                break;
            }
            else if (c == escape && i + 1 < text.Length)
            {
                if (i > start && IsEnd(text, i)) break; // closes an escaped string around the word
                i += 2;
            }
            else if (IsQuote(c))
            {
                if (i > start && IsEnd(text, i)) break; // closes a string around the word
                int close = ClosingQuote(text, i);
                i = close < 0 ? i + 1 : close + 1;
            }
            else
            {
                i++;
            }
        }
        return i;
    }

    /// <summary>The end of ${{ ... }}, {{ ... }}, $(...), %(...), @(...), or (...) as the first thing in a value; 0 if none starts here.</summary>
    private static int ExpressionEnd(string text, int i, bool first)
    {
        if (string.CompareOrdinal(text, i, "${{", 0, 3) == 0 || string.CompareOrdinal(text, i, "{{", 0, 2) == 0)
        {
            int close = text.IndexOf("}}", i, StringComparison.Ordinal);
            return close < 0 ? 0 : close + 2;
        }

        int open = text[i] is '$' or '%' or '@' ? i + 1 : first ? i : text.Length;
        if (open >= text.Length || text[open] != '(') return 0;
        int depth = 0;
        for (int j = open; j < text.Length; j++)
        {
            if (text[j] == '(') depth++;
            else if (text[j] == ')' && --depth == 0) return j + 1;
        }
        return 0;
    }

    /// <summary>Whether an argument can end at an index: nothing glued to it, only delimiters or the end of an outer string.</summary>
    private static bool IsEnd(string text, int i)
    {
        while (i < text.Length)
        {
            if (char.IsWhiteSpace(text[i]) || ",;)]}|&<>/".Contains(text[i])) return true;
            if (text[i] is '\\' or '`' && i + 1 < text.Length && IsQuote(text[i + 1])) i++;
            if (!IsQuote(text[i])) return false;
            i++;
        }
        return true;
    }

    // ---------------- literal or variable ----------------

    private static Content Classify(string text, Value value, ScriptLanguage language, Lazy<bool[]> doubleQuoted)
    {
        string content = text[value.Start..value.End];
        if (content.All(c => c == '*')) return Content.Variable; // empty, or masked already

        if (value.Quote == '\0' && (IsShell(language) && content[0] == '('
                                    || language == ScriptLanguage.PowerShell && content[0] is '$' or '[' or '@'))
        {
            // An expression; a string inside it may still be the password.
            return content.Any(IsQuote) ? Content.Unclear : Content.Variable;
        }

        // PowerShell expands nothing in '...', unless that is part of a "..." string.
        if (value.Quote == '\'' && language == ScriptLanguage.PowerShell && !doubleQuoted.Value[value.Start - 1])
            return Content.Literal;

        if (Catalog.AmbiguousVariable.IsMatch(content) && language != ScriptLanguage.PowerShell)
            return content[0] == '$' && language != ScriptLanguage.Yaml ? Content.Literal : Content.Unclear;

        string literal = Catalog.ScriptVariables[language].Replace(content, "");
        return literal.Length == content.Length ? Content.Literal
            : string.IsNullOrWhiteSpace(literal) ? Content.Variable
            : Content.Unclear;
    }

    /// <summary>For each character, whether it is inside a PowerShell "..." string.</summary>
    private static bool[] DoubleQuoted(string text)
    {
        var inside = new bool[text.Length];
        char quote = '\0';
        for (int i = 0; i < text.Length; i++)
        {
            inside[i] = quote == '"';
            if (text[i] == '`' && i + 1 < text.Length) inside[++i] = quote == '"';
            else if (quote == '\0' && IsQuote(text[i])) quote = text[i];
            else if (text[i] == quote) quote = '\0';
        }
        return inside;
    }
}
