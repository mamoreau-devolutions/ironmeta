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
    /// <c>ASSOCIATORS OF {path}</c> / <c>REFERENCES OF {path}</c> with its <c>AssocClass</c> and <c>ResultClass</c>, and
    /// the classes after <c>ISA</c> (as in <c>TargetInstance ISA 'Win32_Process'</c>). In the order of the query,
    /// without duplicates (compared without case).
    /// </summary>
    public static IReadOnlyList<string> QueryClasses(string query)
    {
        var tokens = WqlTokens(query);
        var classes = new List<string>();
        void Push(string name)
        {
            name = name.Trim('\'', '"', ',', '(', ')');
            if (name.Length != 0 && !classes.Exists(c => Wire.AsciiEqualsIgnoreCase(c, name)))
            {
                classes.Add(name);
            }
        }

        for (var i = 0; i < tokens.Count; i++)
        {
            var token = tokens[i];
            var next = i + 1 < tokens.Count ? tokens[i + 1] : null;
            if (Wire.AsciiEqualsIgnoreCase(token, "FROM") || Wire.AsciiEqualsIgnoreCase(token, "ISA"))
            {
                if (next is not null)
                {
                    Push(next);
                }
            }
            else if (Wire.AsciiEqualsIgnoreCase(token, "OF"))
            {
                if (next is { Length: >= 2 } && next[0] == '{' && next[^1] == '}'
                    && PathClass(next[1..^1]) is { } name)
                {
                    Push(name);
                }
            }
            else if (Wire.AsciiEqualsIgnoreCase(token, "AssocClass") || Wire.AsciiEqualsIgnoreCase(token, "ResultClass"))
            {
                if (next == "=" && i + 2 < tokens.Count)
                {
                    Push(tokens[i + 2]);
                }
            }
            else if (token.IndexOf('=', StringComparison.Ordinal) is var equals and >= 0)
            {
                var name = token[..equals];
                if (Wire.AsciiEqualsIgnoreCase(name, "AssocClass") || Wire.AsciiEqualsIgnoreCase(name, "ResultClass"))
                {
                    Push(token[(equals + 1)..]);
                }
            }
        }

        return classes;
    }

    /// <summary>Words of a WQL query, with <c>{...}</c> paths and quoted strings kept whole, and operators on their own.</summary>
    private static List<string> WqlTokens(string query)
    {
        var tokens = new List<string>();
        var current = new StringBuilder();
        void Flush()
        {
            if (current.Length != 0)
            {
                tokens.Add(current.ToString());
                current.Clear();
            }
        }

        var i = 0;
        while (i < query.Length)
        {
            var c = query[i++];
            switch (c)
            {
                // A path is a token of its own, even against a word (`OF{...}WHERE`), as WMI reads it.
                case '{':
                    {
                        Flush();
                        current.Append(c);
                        char? quote = null;
                        while (i < query.Length)
                        {
                            var inner = query[i++];
                            current.Append(inner);
                            if (quote is { } q)
                            {
                                if (inner == '\\')
                                {
                                    if (i < query.Length)
                                    {
                                        current.Append(query[i++]);
                                    }
                                }
                                else if (inner == q)
                                {
                                    quote = null;
                                }
                            }
                            else if (inner is '\'' or '"')
                            {
                                quote = inner;
                            }
                            else if (inner == '}')
                            {
                                break;
                            }
                        }

                        tokens.Add(current.ToString());
                        current.Clear();
                        break;
                    }

                // A string, in which `\` escapes the next character (`"a\""`); a token of its own, as against a keyword
                // (`ISA'Win32_Process'`).
                case '\'' or '"':
                    Flush();
                    current.Append(c);
                    while (i < query.Length)
                    {
                        var inner = query[i++];
                        current.Append(inner);
                        if (inner == '\\')
                        {
                            if (i < query.Length)
                            {
                                current.Append(query[i++]);
                            }
                        }
                        else if (inner == c)
                        {
                            break;
                        }
                    }

                    break;

                // Operators end a word and are tokens of their own, as WMI's lexer reads them: `SELECT*FROM X` and
                // `SELECT Name)FROM X` name X.
                case '=' or '*' or ',' or '(' or ')' or '<' or '>' or '!':
                    Flush();
                    tokens.Add(c.ToString());
                    break;

                default:
                    if (char.IsWhiteSpace(c))
                    {
                        Flush();
                    }
                    else
                    {
                        current.Append(c);
                    }

                    break;
            }
        }

        Flush();
        return tokens;
    }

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
        CimValue.Object or CimValue.Array => null,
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
