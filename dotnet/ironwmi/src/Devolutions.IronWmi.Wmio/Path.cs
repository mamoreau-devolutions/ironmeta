using System.Globalization;
using System.Text;

namespace Devolutions.IronWmi.Wmio;

/// <summary>
/// A relative WMI object path ([MS-WMI] 2.2.25, the <c>__RELPATH</c> form), built key by key: <c>Class</c>,
/// <c>Class=@</c> (a singleton) or <c>Class.Key1="value",Key2=2</c>.
/// </summary>
public sealed class ObjectPath : IEquatable<ObjectPath>
{
    /// <summary>The path of a class, or of an instance once keys are added.</summary>
    public ObjectPath(string className)
    {
        Class = className;
    }

    public string Class { get; set; }

    public List<KeyValuePair<string, CimValue>> Keys { get; } = [];

    /// <summary><c>Class=@</c>: the instance of a singleton class.</summary>
    public bool IsSingleton { get; set; }

    /// <summary>The path of the instance of a singleton class.</summary>
    public static ObjectPath Singleton(string className) => new(className) { IsSingleton = true };

    /// <summary>Adds a key and returns this path.</summary>
    public ObjectPath Key(string name, CimValue value)
    {
        Keys.Add(new(name, value));
        return this;
    }

    /// <summary>The path as text; <c>null</c> if a key value cannot be written in a path (an object or an array).</summary>
    public string? ToPath()
    {
        var path = new StringBuilder(Class);
        if (IsSingleton)
        {
            return path.Append("=@").ToString();
        }

        for (var i = 0; i < Keys.Count; i++)
        {
            var value = KeyValue(Keys[i].Value);
            if (value is null)
            {
                return null;
            }

            path.Append(i == 0 ? '.' : ',').Append(Keys[i].Key).Append('=').Append(value);
        }

        return path.ToString();
    }

    /// <summary>The path as text, or the class name alone if a key value cannot be written in a path.</summary>
    public override string ToString() => ToPath() ?? Class;

    public bool Equals(ObjectPath? other) =>
        other is not null && Class == other.Class && IsSingleton == other.IsSingleton
        && Wire.SequenceEqual(Keys, other.Keys);

    public override bool Equals(object? obj) => Equals(obj as ObjectPath);

    public override int GetHashCode() => HashCode.Combine(Class, IsSingleton, Keys.Count);

    /// <summary>
    /// The class of an object path: <c>Win32_Process</c> for <c>Win32_Process.Handle="4"</c>, <c>Win32_OS=@</c>,
    /// <c>\\server\root\cimv2:Win32_Process.Handle="4"</c> or the class path <c>Win32_Process</c>; <c>null</c> for an
    /// empty path.
    /// </summary>
    public static string? PathClass(string path)
    {
        path = path.Trim();
        // Key values follow the first `=`; a namespace path (whose server may be `.`) ends at the last colon before them.
        var equals = path.IndexOf('=', StringComparison.Ordinal);
        var head = equals < 0 ? path : path[..equals];
        var colon = head.LastIndexOf(':');
        if (colon >= 0)
        {
            head = head[(colon + 1)..];
        }

        var dot = head.IndexOf('.', StringComparison.Ordinal);
        var className = (dot < 0 ? head : head[..dot]).Trim();
        return className.Length == 0 ? null : className;
    }

    /// <summary>
    /// The classes a WQL query names, for a filter to decide on: the class after <c>FROM</c>, the class of the object of
    /// <c>ASSOCIATORS OF {path}</c> / <c>REFERENCES OF {path}</c> with its <c>AssocClass</c> and <c>ResultClass</c>, the
    /// classes after <c>ISA</c> (as in <c>TargetInstance ISA 'Win32_Process'</c>), and the strings compared with
    /// <c>__CLASS</c>, <c>__SUPERCLASS</c> and <c>__DYNASTY</c>. In the order of the query, without duplicates (compared
    /// without case). Of a query that cannot be read, those that were found.
    /// </summary>
    public static IReadOnlyList<string> QueryClasses(string query)
    {
        var tokens = WqlTokens(query);
        var classes = new List<string>();
        void Push(string? name)
        {
            if (!string.IsNullOrEmpty(name) && !classes.Exists(c => Wire.AsciiEqualsIgnoreCase(c, name)))
            {
                classes.Add(name);
            }
        }

        // The word or string at an index.
        string? Name(int index) =>
            index < tokens.Count && tokens[index].Kind is (WqlTokenKind.Word or WqlTokenKind.Text) ? tokens[index].Text : null;

        for (var i = 0; i < tokens.Count; i++)
        {
            var (kind, word) = tokens[i];
            if (kind != WqlTokenKind.Word)
            {
                continue;
            }

            if (Wire.AsciiEqualsIgnoreCase(word, "FROM") || Wire.AsciiEqualsIgnoreCase(word, "ISA"))
            {
                Push(Name(i + 1));
            }
            else if (Wire.AsciiEqualsIgnoreCase(word, "OF"))
            {
                if (i + 1 < tokens.Count && tokens[i + 1] is { Kind: WqlTokenKind.Path, Text: var path })
                {
                    Push(PathClass(path));
                }
            }
            else if (Wire.AsciiEqualsIgnoreCase(word, "AssocClass") || Wire.AsciiEqualsIgnoreCase(word, "ResultClass"))
            {
                if (i + 1 < tokens.Count && tokens[i + 1] is { Kind: WqlTokenKind.Symbol, Text: "=" })
                {
                    Push(Name(i + 2));
                }
            }
            else if (IsClassProperty(word))
            {
                Push(ComparedText(tokens, i, 1));
                Push(ComparedText(tokens, i, -1));
            }
        }

        return classes;
    }

    private enum WqlTokenKind
    {
        Word,

        /// <summary>A quoted string, without its quotes and escapes.</summary>
        Text,

        /// <summary>The path between braces.</summary>
        Path,
        Symbol,
    }

    /// <summary>Whether a word is a system property that holds the name of a class, of an object or of one embedded in it.</summary>
    private static bool IsClassProperty(string word)
    {
        var name = word[(word.LastIndexOf('.') + 1)..];
        return Wire.AsciiEqualsIgnoreCase(name, "__CLASS")
            || Wire.AsciiEqualsIgnoreCase(name, "__SUPERCLASS")
            || Wire.AsciiEqualsIgnoreCase(name, "__DYNASTY");
    }

    /// <summary>The string that the word at an index is compared with, after it (1) or before it (-1).</summary>
    private static string? ComparedText(List<(WqlTokenKind Kind, string Text)> tokens, int index, int step)
    {
        var isCompared = false;
        for (var i = index + step; i >= 0 && i < tokens.Count; i += step)
        {
            var (kind, text) = tokens[i];
            if ((kind == WqlTokenKind.Symbol && text is ("=" or "<" or ">" or "!"))
                || (kind == WqlTokenKind.Word
                    && (Wire.AsciiEqualsIgnoreCase(text, "LIKE") || Wire.AsciiEqualsIgnoreCase(text, "NOT"))))
            {
                isCompared = true;
            }
            else
            {
                return isCompared && kind == WqlTokenKind.Text ? text : null;
            }
        }

        return null;
    }

    /// <summary>
    /// The tokens of a WQL query, as WMI's lexer splits it. A string or a path without its end goes to that of the query, and
    /// a control character ends a word, as a server that takes the query for a C string may stop there.
    /// </summary>
    private static List<(WqlTokenKind Kind, string Text)> WqlTokens(string query)
    {
        var tokens = new List<(WqlTokenKind Kind, string Text)>();
        var i = 0;
        while (i < query.Length)
        {
            var c = query[i];
            var start = i++;
            if (char.IsWhiteSpace(c) || char.IsControl(c))
            {
                continue;
            }

            if (c is '\'' or '"')
            {
                var text = new StringBuilder();
                for (; i < query.Length && query[i] != c; i++)
                {
                    // `\` escapes the next character (`"a\""`).
                    if (query[i] == '\\' && ++i == query.Length)
                    {
                        break;
                    }

                    text.Append(query[i]);
                }

                i++;
                tokens.Add((WqlTokenKind.Text, text.ToString()));
            }
            else if (c == '{')
            {
                char? quote = null;
                for (; i < query.Length && (quote is not null || query[i] != '}'); i++)
                {
                    if (quote is null)
                    {
                        quote = query[i] is '\'' or '"' ? query[i] : null;
                    }
                    else if (query[i] == '\\')
                    {
                        i++;
                    }
                    else if (query[i] == quote)
                    {
                        quote = null;
                    }
                }

                tokens.Add((WqlTokenKind.Path, query[(start + 1)..Math.Min(i, query.Length)]));
                i++;
            }
            else if (IsWqlSymbol(c))
            {
                tokens.Add((WqlTokenKind.Symbol, c.ToString()));
            }
            else
            {
                while (i < query.Length
                    && !char.IsWhiteSpace(query[i])
                    && !char.IsControl(query[i])
                    && query[i] is not ('\'' or '"' or '{')
                    && !IsWqlSymbol(query[i]))
                {
                    i++;
                }

                tokens.Add((WqlTokenKind.Word, query[start..i]));
            }
        }

        return tokens;
    }

    /// <summary>
    /// The characters that end a word and are tokens of their own: <c>SELECT*FROM X</c> and <c>SELECT Name)FROM X</c> name X.
    /// </summary>
    private static bool IsWqlSymbol(char c) => c is '=' or '*' or ',' or '(' or ')' or '<' or '>' or '!' or '}';

    /// <summary>A key value as written in a path: strings, date-times and references quoted with <c>\</c> and <c>"</c> escaped.</summary>
    private static string? KeyValue(CimValue value) => value switch
    {
        CimValue.String s => Quote(s.Value),
        CimValue.DateTime s => Quote(s.Value),
        CimValue.Reference s => Quote(s.Value),
        CimValue.Char16 c => char.IsSurrogate((char)c.Value) ? null : Quote(((char)c.Value).ToString()),
        CimValue.Boolean b => b.Value ? "TRUE" : "FALSE",
        CimValue.Real32 v => FormatFloat(v.Value, single: true),
        CimValue.Real64 v => FormatFloat(v.Value, single: false),
        CimValue.Object or CimValue.Array or CimValue.Null => null,
        _ => value.AsInt64()?.ToString(CultureInfo.InvariantCulture)
            ?? value.AsUInt64()?.ToString(CultureInfo.InvariantCulture),
    };

    private static string Quote(string s)
    {
        var quoted = new StringBuilder(s.Length + 2).Append('"');
        foreach (var c in s)
        {
            if (c is '"' or '\\')
            {
                quoted.Append('\\');
            }

            quoted.Append(c);
        }

        return quoted.Append('"').ToString();
    }

    /// <summary>Formats a real as Rust's <c>Display</c> does: the shortest round-trip digits, never an exponent.</summary>
    private static string FormatFloat(double value, bool single)
    {
        if (double.IsNaN(value))
        {
            return "NaN";
        }

        if (double.IsInfinity(value))
        {
            return value > 0 ? "inf" : "-inf";
        }

        var text = single
            ? ((float)value).ToString("R", CultureInfo.InvariantCulture)
            : value.ToString("R", CultureInfo.InvariantCulture);
        var e = text.IndexOf('E', StringComparison.Ordinal);
        if (e < 0)
        {
            return text;
        }

        var exponent = int.Parse(text.AsSpan(e + 1), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture);
        var mantissa = text[..e];
        var negative = mantissa.StartsWith('-');
        if (negative)
        {
            mantissa = mantissa[1..];
        }

        var point = mantissa.IndexOf('.', StringComparison.Ordinal);
        var digits = point < 0 ? mantissa : mantissa.Remove(point, 1);
        var integerDigits = (point < 0 ? mantissa.Length : point) + exponent;
        string result;
        if (integerDigits <= 0)
        {
            result = "0." + new string('0', -integerDigits) + digits;
        }
        else if (integerDigits >= digits.Length)
        {
            result = digits + new string('0', integerDigits - digits.Length);
        }
        else
        {
            result = digits[..integerDigits] + "." + digits[integerDigits..];
        }

        return negative ? "-" + result : result;
    }
}

public sealed partial class InstanceType
{
    /// <summary>
    /// The relative path of the instance (its <c>__RELPATH</c>), from the properties with a <c>key</c> qualifier, in
    /// property order; <c>Class=@</c> for a keyless instance of a <c>singleton</c> class. <c>null</c> without keys or
    /// with a NULL key.
    /// </summary>
    public string? RelativePath()
    {
        static bool IsKey(List<Qualifier> qualifiers) =>
            Qualifier.Find(qualifiers, "key") is { } q && !q.Value.Equals(new CimValue.Boolean(false));

        var path = new ObjectPath(ClassName);
        foreach (var property in Class.Properties.Where(p => IsKey(p.Qualifiers)))
        {
            if (Get(property.Name) is not { } value)
            {
                return null;
            }

            path.Key(property.Name, value);
        }

        if (path.Keys.Count == 0)
        {
            if (Qualifier.Find(Class.Qualifiers, "singleton") is null)
            {
                return null;
            }

            path.IsSingleton = true;
        }

        return path.ToPath();
    }
}
