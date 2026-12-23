using System.Text;
using Devolutions.IronWmi.Wmio;

namespace Devolutions.IronWmi.Proxy;

/// <summary>
/// Reads the classes that a WQL query names, as the lexer of WMI splits it. What it cannot read is an error, so that a policy
/// refuses it.
/// </summary>
internal static class QueryReader
{
    private enum Kind
    {
        Word,

        /// <summary>A quoted string, without its quotes and escapes.</summary>
        Text,

        /// <summary>The path between braces.</summary>
        Path,
        Symbol,
    }

    /// <summary>
    /// The classes after <c>FROM</c> and <c>ISA</c>, that of the object of <c>ASSOCIATORS OF</c> and <c>REFERENCES OF</c>,
    /// those of <c>AssocClass</c> and <c>ResultClass</c>, and those that <c>__CLASS</c>, <c>__SUPERCLASS</c> and
    /// <c>__DYNASTY</c> are compared with. Null when the query cannot be read.
    /// </summary>
    public static List<string>? Classes(string query)
    {
        if (Tokenize(query) is not { } tokens)
        {
            return null;
        }

        var classes = new List<string>();
        var hasTarget = false;
        for (var i = 0; i < tokens.Count; i++)
        {
            var (kind, text) = tokens[i];
            if (kind != Kind.Word)
            {
                continue;
            }

            (Kind Kind, string Text)? next = i + 1 < tokens.Count ? tokens[i + 1] : null;
            var isFrom = Is(text, "FROM");
            if (isFrom || Is(text, "ISA"))
            {
                if (next is not { Kind: Kind.Word or Kind.Text } name)
                {
                    return null;
                }

                classes.Add(name.Text);
                hasTarget |= isFrom;
            }
            else if (Is(text, "OF"))
            {
                if (next is not { Kind: Kind.Path } path || ObjectPath.PathClass(path.Text) is not { } name)
                {
                    return null;
                }

                classes.Add(name);
                hasTarget = true;
            }
            else if (Is(text, "AssocClass") || Is(text, "ResultClass"))
            {
                if (next is { Kind: Kind.Symbol, Text: "=" })
                {
                    if (i + 2 >= tokens.Count || tokens[i + 2].Kind is not (Kind.Word or Kind.Text))
                    {
                        return null;
                    }

                    classes.Add(tokens[i + 2].Text);
                }
            }
            else if (IsClassProperty(text))
            {
                AddOperands(tokens, i, classes);
            }
        }

        return hasTarget ? classes : null;
    }

    /// <summary>Whether a text can be the name of a class; another one may be read otherwise by the server.</summary>
    public static bool IsClassName(string text) =>
        text.Length > 0 && text.All(c => char.IsAsciiLetterOrDigit(c) || c == '_' || (c > '\u009F' && !char.IsWhiteSpace(c)));

    private static bool Is(string text, string keyword) => text.Equals(keyword, StringComparison.OrdinalIgnoreCase);

    private static bool IsClassProperty(string text)
    {
        var name = text[(text.LastIndexOf('.') + 1)..];
        return Is(name, "__CLASS") || Is(name, "__SUPERCLASS") || Is(name, "__DYNASTY");
    }

    /// <summary>Adds the strings that the property at <paramref name="index"/> is compared with, on either side.</summary>
    private static void AddOperands(List<(Kind Kind, string Text)> tokens, int index, List<string> classes)
    {
        foreach (var step in new[] { 1, -1 })
        {
            var at = index + step;
            while (at >= 0 && at < tokens.Count
                && (tokens[at] is { Kind: Kind.Symbol, Text: "=" or "<" or ">" or "!" }
                    || (tokens[at].Kind == Kind.Word && (Is(tokens[at].Text, "LIKE") || Is(tokens[at].Text, "NOT")))))
            {
                at += step;
            }

            if (at != index + step && at >= 0 && at < tokens.Count && tokens[at].Kind == Kind.Text)
            {
                classes.Add(tokens[at].Text);
            }
        }
    }

    /// <summary>The tokens; null for a string or a path without its end, or a control character.</summary>
    private static List<(Kind Kind, string Text)>? Tokenize(string query)
    {
        var tokens = new List<(Kind Kind, string Text)>();
        var i = 0;
        while (i < query.Length)
        {
            var c = query[i];
            if (char.IsWhiteSpace(c))
            {
                i++;
            }
            else if (char.IsControl(c))
            {
                return null;
            }
            else if (c is '\'' or '"')
            {
                if (ReadString(query, ref i) is not { } text)
                {
                    return null;
                }

                tokens.Add((Kind.Text, text));
            }
            else if (c == '{')
            {
                var start = ++i;
                while (i < query.Length && query[i] != '}')
                {
                    if (query[i] is not ('\'' or '"'))
                    {
                        i++;
                    }
                    else if (ReadString(query, ref i) is null)
                    {
                        return null;
                    }
                }

                if (i == query.Length)
                {
                    return null;
                }

                tokens.Add((Kind.Path, query[start..i++]));
            }
            else if (IsSymbol(c))
            {
                tokens.Add((Kind.Symbol, c.ToString()));
                i++;
            }
            else
            {
                var start = i;
                while (i < query.Length
                    && !char.IsWhiteSpace(query[i])
                    && !char.IsControl(query[i])
                    && query[i] is not ('\'' or '"' or '{')
                    && !IsSymbol(query[i]))
                {
                    i++;
                }

                tokens.Add((Kind.Word, query[start..i]));
            }
        }

        return tokens;
    }

    private static bool IsSymbol(char c) => c is '=' or '*' or ',' or '(' or ')' or '<' or '>' or '!' or '}';

    /// <summary>The string that starts at a position, which moves past it; null when it does not end.</summary>
    private static string? ReadString(string query, ref int position)
    {
        var quote = query[position++];
        var text = new StringBuilder();
        for (; position < query.Length; position++)
        {
            var c = query[position];
            if (c == quote)
            {
                position++;
                return text.ToString();
            }

            if (c == '\\' && ++position == query.Length)
            {
                break;
            }

            text.Append(query[position]);
        }

        return null;
    }
}
