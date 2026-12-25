using System.Text;

namespace PqcScan;

/// <summary>A word of nginx configuration, unquoted, with its position: 1-based, end column exclusive.</summary>
internal sealed record NginxWord(string Value, int Line, int Column, int EndLine, int EndColumn);

/// <summary>A directive with its arguments and, for "name ... { }", what the block holds. File is the path reports show.</summary>
internal sealed record NginxDirective(NginxWord Word, IReadOnlyList<NginxWord> Args, IReadOnlyList<NginxDirective>? Block, string File)
{
    public string Name => Word.Value;
    public int Line => Word.Line;
    public int Column => Word.Column;
    public NginxWord Last => Args.Count > 0 ? Args[^1] : Word;

    /// <summary>
    /// The directive as reports show it. Not the source line: with several directives on one line that could show
    /// another one's value, e.g. an Authorization header.
    /// </summary>
    public string Text => $"{string.Join(' ', Args.Select(a => a.Value.Any(char.IsWhiteSpace) ? $"\"{a.Value}\"" : a.Value).Prepend(Name))};";
}

/// <summary>
/// Reads nginx configuration syntax the way ngx_conf_read_token does: words end at white space, ";" or "{"; quotes count
/// only at the start of a word; "#" starts a comment only there too; "${" belongs to a word. Lua blocks of OpenResty
/// (*_by_lua_block) are skipped. Text that is not nginx syntax gives null.
/// </summary>
internal sealed class NginxParser
{
    private const int MaxDepth = 64;

    private readonly string _text;
    private readonly string _file;
    private int _index;
    private int _line = 1;
    private int _lineStart;

    private NginxParser(string text, string file) => (_text, _file) = (text, file);

    public static IReadOnlyList<NginxDirective>? Parse(string text, string file) => new NginxParser(text, file).ReadBlock(0);

    private int Column => _index - _lineStart + 1;

    private char Next()
    {
        char c = _text[_index++];
        if (c == '\n')
        {
            _line++;
            _lineStart = _index;
        }
        return c;
    }

    private void SkipSpaceAndComments()
    {
        while (_index < _text.Length)
        {
            if (_text[_index] == '#')
            {
                while (_index < _text.Length && _text[_index] != '\n') _index++;
            }
            else if (char.IsWhiteSpace(_text[_index]) || _text[_index] == '\uFEFF')
            {
                Next();
            }
            else
            {
                return;
            }
        }
    }

    /// <summary>Directives up to the end of the block (depth above 0) or of the file; null for a syntax error.</summary>
    private List<NginxDirective>? ReadBlock(int depth)
    {
        if (depth > MaxDepth) return null;
        var directives = new List<NginxDirective>();
        var words = new List<NginxWord>();
        while (true)
        {
            SkipSpaceAndComments();
            if (_index == _text.Length) return depth == 0 && words.Count == 0 ? directives : null;

            switch (_text[_index])
            {
                case '}':
                    if (depth == 0 || words.Count > 0) return null;
                    Next();
                    return directives;

                case ';':
                    if (words.Count == 0) return null;
                    Next();
                    directives.Add(new NginxDirective(words[0], words[1..], null, _file));
                    words = [];
                    break;

                case '{':
                    if (words.Count == 0) return null;
                    Next();
                    var block = words[0].Value.EndsWith("_by_lua_block", StringComparison.Ordinal) ? SkipLua() : ReadBlock(depth + 1);
                    if (block is null) return null;
                    directives.Add(new NginxDirective(words[0], words[1..], block, _file));
                    words = [];
                    break;

                default:
                    if (ReadWord() is not { } word) return null;
                    words.Add(word);
                    break;
            }
        }
    }

    private NginxWord? ReadWord()
    {
        int line = _line, column = Column;
        var value = new StringBuilder();
        char quote = _text[_index] is '"' or '\'' ? Next() : '\0';
        while (true)
        {
            if (_index == _text.Length) return null; // a word is always followed by something
            char c = _text[_index];
            if (quote != '\0' ? c == quote : char.IsWhiteSpace(c) || c == ';' || (c == '{' && !(value.Length > 0 && value[^1] == '$'))) break;
            Next();
            if (c == '\\' && _index < _text.Length)
            {
                char escaped = Next();
                if (escaped is not ('"' or '\'' or '\\')) value.Append(c);
                value.Append(escaped);
            }
            else
            {
                value.Append(c);
            }
        }
        if (quote != '\0') Next();
        return new NginxWord(value.ToString(), line, column, _line, Column);
    }

    /// <summary>Skips Lua code up to the brace that closes the block, minding braces in short strings and line comments.</summary>
    private List<NginxDirective>? SkipLua()
    {
        int open = 1;
        while (_index < _text.Length)
        {
            char c = Next();
            if (c is '"' or '\'')
            {
                while (_index < _text.Length && _text[_index] != c && _text[_index] != '\n')
                {
                    if (Next() == '\\' && _index < _text.Length) Next();
                }
                if (_index < _text.Length) Next();
            }
            else if (c == '-' && _index < _text.Length && _text[_index] == '-')
            {
                while (_index < _text.Length && _text[_index] != '\n') _index++;
            }
            else if (c == '{')
            {
                open++;
            }
            else if (c == '}' && --open == 0)
            {
                return [];
            }
        }
        return null;
    }
}
