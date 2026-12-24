using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Text;

namespace Devolutions.IronWmi.Wmio;

/// <content>The instance as CIM-XML text.</content>
public sealed partial class InstanceType
{
    /// <summary>
    /// The instance as an <c>INSTANCE</c> element of the DMTF's CIM DTD 2.0, which some providers take as a parameter: the
    /// settings of a virtual machine, for instance. It is as the text of <c>ManagementBaseObject.GetText</c>, without what the
    /// DTD makes optional: qualifiers, class origins and the system properties (<c>__PATH</c> and others).
    /// </summary>
    /// <exception cref="EncodeException">
    /// A value has no text in XML: a control character, half of a surrogate pair, a number that is infinite or not one, a
    /// reference that is no path, or an embedded class.
    /// </exception>
    public string ToCimXml()
    {
        var text = new StringBuilder();
        CimXmlText.Write(text, this, 0);
        return text.ToString();
    }
}

/// <summary>Instances as CIM-XML text, for those that are no <see cref="InstanceType"/>.</summary>
public static class CimXmlText
{
    private const string Context = "CimXml";

    /// <summary>
    /// An <c>INSTANCE</c> element, as <see cref="InstanceType.ToCimXml"/>, with some properties of a class. WMI gives the others
    /// the values that the class has for them.
    /// </summary>
    /// <param name="className">The class.</param>
    /// <param name="properties">The name, the type and the value of each, or null for none.</param>
    /// <exception cref="EncodeException">As <see cref="InstanceType.ToCimXml"/>.</exception>
    public static string Instance(string className, IEnumerable<(string Name, CimType Type, CimValue? Value)> properties)
    {
        ArgumentNullException.ThrowIfNull(className);
        ArgumentNullException.ThrowIfNull(properties);
        var text = new StringBuilder();
        Write(text, className, properties, 0);
        return text.ToString();
    }

    internal static void Write(StringBuilder text, InstanceType instance, int depth) => Write(
        text,
        instance.ClassName,
        instance.Class.Properties.Zip(instance.Properties(), (p, v) => (p.Name, p.CimType, v.Value)),
        depth);

    private static void Write(
        StringBuilder text,
        string className,
        IEnumerable<(string Name, CimType Type, CimValue? Value)> properties,
        int depth)
    {
        if (depth > ObjectBlock.MaxDepth)
        {
            throw new EncodeException(Context, "Object", "too many levels");
        }

        Open(text, "INSTANCE", ("CLASSNAME", className));
        foreach (var (name, type, value) in properties)
        {
            var kind = type.Base switch
            {
                CimBaseType.Reference => "REF",
                CimBaseType.Object => "OBJECT",
                _ => "",
            };
            var element = (kind, type.IsArray) switch
            {
                ("", false) => "PROPERTY",
                ("REF", false) => "PROPERTY.REFERENCE",
                (_, false) => $"PROPERTY.{kind}",
                (_, true) => $"PROPERTY.{kind}ARRAY",
            };
            if (kind.Length == 0)
            {
                Open(text, element, ("NAME", name), ("TYPE", TypeName(type.Base)));
            }
            else
            {
                Open(text, element, ("NAME", name));
            }

            if (value is CimValue.Array array)
            {
                Open(text, $"VALUE.{kind}ARRAY");
                foreach (var item in array.Items)
                {
                    WriteValue(text, item, depth);
                }

                Close(text, $"VALUE.{kind}ARRAY");
            }
            else if (value is not null)
            {
                WriteValue(text, value, depth);
            }

            Close(text, element);
        }

        Close(text, "INSTANCE");
    }

    private static string TypeName(CimBaseType type) => type switch
    {
        CimBaseType.Sint8 => "sint8",
        CimBaseType.Uint8 => "uint8",
        CimBaseType.Sint16 => "sint16",
        CimBaseType.Uint16 => "uint16",
        CimBaseType.Sint32 => "sint32",
        CimBaseType.Uint32 => "uint32",
        CimBaseType.Sint64 => "sint64",
        CimBaseType.Uint64 => "uint64",
        CimBaseType.Real32 => "real32",
        CimBaseType.Real64 => "real64",
        CimBaseType.Boolean => "boolean",
        CimBaseType.String => "string",
        CimBaseType.DateTime => "datetime",
        CimBaseType.Char16 => "char16",
        _ => throw new EncodeException(Context, "Type", $"{type}"),
    };

    private static void WriteValue(StringBuilder text, CimValue value, int depth)
    {
        switch (value)
        {
            case CimValue.Null:
                text.Append("<VALUE.NULL/>");
                break;
            case CimValue.Reference reference:
                text.Append("<VALUE.REFERENCE>");
                WritePath(text, reference.Value);
                text.Append("</VALUE.REFERENCE>");
                break;
            case CimValue.Object value1:
                text.Append("<VALUE.OBJECT>");
                Write(
                    text,
                    value1.Value.AsInstance() ?? throw new EncodeException(Context, "Object", "an embedded class"),
                    depth + 1);
                text.Append("</VALUE.OBJECT>");
                break;
            default:
                text.Append("<VALUE>");
                Escape(text, Plain(value));
                text.Append("</VALUE>");
                break;
        }
    }

    private static string Plain(CimValue value) => value switch
    {
        CimValue.Sint8 n => Number(n.Value),
        CimValue.Uint8 n => Number(n.Value),
        CimValue.Sint16 n => Number(n.Value),
        CimValue.Uint16 n => Number(n.Value),
        CimValue.Sint32 n => Number(n.Value),
        CimValue.Uint32 n => Number(n.Value),
        CimValue.Sint64 n => Number(n.Value),
        CimValue.Uint64 n => Number(n.Value),
        CimValue.Real32 { Value: var n } when float.IsFinite(n) => Real(n),
        CimValue.Real64 { Value: var n } when double.IsFinite(n) => Real(n),
        CimValue.Boolean b => b.Value ? "TRUE" : "FALSE",
        CimValue.Char16 c => ((char)c.Value).ToString(),
        CimValue.String s => s.Value,
        CimValue.DateTime d => d.Value,
        CimValue.Real32 or CimValue.Real64 => throw new EncodeException(Context, "Real", "not a finite number"),
        _ => throw new EncodeException(Context, "Array", "an array in an array"),
    };

    private static string Number(IFormattable number) => number.ToString(null, CultureInfo.InvariantCulture);

    /// <summary><c>1E300</c> and <c>1E-7</c>, as Rust writes them, for .NET's <c>1E+300</c> and <c>1E-07</c>.</summary>
    private static string Real(IFormattable number) => Number(number)
        .Replace("E+", "E", StringComparison.Ordinal)
        .Replace("E-0", "E-", StringComparison.Ordinal);

    private static bool IsName(string text) => text.Length > 0
        && text.All(c => char.IsAsciiLetterOrDigit(c) || c == '_' || (c > '\u009f' && !char.IsWhiteSpace(c)));

    private static void WritePath(StringBuilder text, string value)
    {
        if (!TryParse(value, out var path))
        {
            throw new EncodeException(Context, "Reference", "not an object path");
        }

        var around = (path.Namespace, path.Host, path.Keys) switch
        {
            (null, _, _) => null,
            (_, null, null) => "LOCALCLASSPATH",
            (_, null, _) => "LOCALINSTANCEPATH",
            (_, _, null) => "CLASSPATH",
            _ => "INSTANCEPATH",
        };
        if (around is not null)
        {
            Open(text, around);
            if (path.Host is not null)
            {
                text.Append("<NAMESPACEPATH><HOST>");
                Escape(text, path.Host);
                text.Append("</HOST>");
            }

            text.Append("<LOCALNAMESPACEPATH>");
            foreach (var name in path.Namespace!.Split(['\\', '/'], StringSplitOptions.RemoveEmptyEntries))
            {
                Open(text, "NAMESPACE", ("NAME", name));
                Close(text, "NAMESPACE");
            }

            text.Append("</LOCALNAMESPACEPATH>");
            if (path.Host is not null)
            {
                text.Append("</NAMESPACEPATH>");
            }
        }

        if (path.Keys is null)
        {
            Open(text, "CLASSNAME", ("NAME", path.Class));
            Close(text, "CLASSNAME");
        }
        else
        {
            Open(text, "INSTANCENAME", ("CLASSNAME", path.Class));
            foreach (var (name, type, key) in path.Keys)
            {
                if (name is not null)
                {
                    Open(text, "KEYBINDING", ("NAME", name));
                }

                Open(text, "KEYVALUE", ("VALUETYPE", type));
                Escape(text, key);
                Close(text, "KEYVALUE");
                if (name is not null)
                {
                    Close(text, "KEYBINDING");
                }
            }

            Close(text, "INSTANCENAME");
        }

        if (around is not null)
        {
            Close(text, around);
        }
    }

    /// <summary><c>\\host\namespace:Class.Key="value",Other=1</c>: everything but the class is optional.</summary>
    private static bool TryParse(string path, [MaybeNullWhen(false)] out PathParts parts)
    {
        parts = null;
        string? host = null;
        string? ns = null;
        var rest = path;
        if (path.StartsWith(@"\\", StringComparison.Ordinal) || path.StartsWith("//", StringComparison.Ordinal))
        {
            var end = path.IndexOfAny(['\\', '/'], 2);
            if (end <= 2)
            {
                return false;
            }

            host = path[2..end];
            rest = path[end..];
        }

        // What is quoted can have any character.
        var quote = rest.IndexOfAny(['"', '\'']);
        var colon = (quote < 0 ? rest : rest[..quote]).IndexOf(':', StringComparison.Ordinal);
        if (colon >= 0)
        {
            ns = rest[..colon];
            rest = rest[(colon + 1)..];
        }
        else if (host is not null)
        {
            return false;
        }

        var dot = rest.IndexOfAny(['.', '=']);
        var className = dot < 0 ? rest : rest[..dot];
        if (!IsName(className))
        {
            return false;
        }

        List<(string? Name, string Type, string Value)>? keys = null;
        if (dot >= 0)
        {
            keys = [];
            var isNamed = rest[dot] == '.';
            rest = rest[(dot + 1)..];
            while (isNamed || rest != "@")
            {
                string? name = null;
                if (isNamed)
                {
                    var equals = rest.IndexOf('=', StringComparison.Ordinal);
                    if (equals < 0 || !IsName(name = rest[..equals].Trim()))
                    {
                        return false;
                    }

                    rest = rest[(equals + 1)..];
                }

                if (!TryKeyValue(ref rest, out var type, out var value))
                {
                    return false;
                }

                keys.Add((name, type, value));
                if (rest.Length == 0)
                {
                    break;
                }

                if (!isNamed || rest[0] != ',')
                {
                    return false;
                }

                rest = rest[1..];
            }
        }

        parts = new PathParts(host, ns, className, keys);
        return true;
    }

    /// <summary>The value of a key and its <c>VALUETYPE</c>; <paramref name="text"/> is then what follows.</summary>
    private static bool TryKeyValue(ref string text, out string type, out string value)
    {
        text = text.TrimStart();
        type = "string";
        value = "";
        if (text.Length > 0 && text[0] is '"' or '\'')
        {
            var content = new StringBuilder();
            for (var i = 1; i < text.Length; i++)
            {
                if (text[i] == text[0])
                {
                    value = content.ToString();
                    text = text[(i + 1)..].TrimStart();
                    return true;
                }

                if (text[i] == '\\' && ++i == text.Length)
                {
                    return false;
                }

                content.Append(text[i]);
            }

            return false;
        }

        var comma = text.IndexOf(',', StringComparison.Ordinal);
        value = (comma < 0 ? text : text[..comma]).Trim();
        text = comma < 0 ? "" : text[comma..];
        if (bool.TryParse(value, out _))
        {
            type = "boolean";
            return true;
        }

        type = "numeric";
        return Int128.TryParse(value, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out _);
    }

    private static void Open(StringBuilder text, string element, params ReadOnlySpan<(string Name, string Value)> attributes)
    {
        text.Append('<').Append(element);
        foreach (var (name, value) in attributes)
        {
            text.Append(' ').Append(name).Append("=\"");
            Escape(text, value);
            text.Append('"');
        }

        text.Append('>');
    }

    private static void Close(StringBuilder text, string element) => text.Append("</").Append(element).Append('>');

    private static void Escape(StringBuilder text, string value)
    {
        for (var i = 0; i < value.Length; i++)
        {
            var c = value[i];
            switch (c)
            {
                case '&':
                    text.Append("&amp;");
                    break;
                case '<':
                    text.Append("&lt;");
                    break;
                case '>':
                    text.Append("&gt;");
                    break;
                case '"':
                    text.Append("&quot;");
                    break;

                // A reader makes a line feed of a carriage return, and a space of any of these in an attribute.
                case '\r' or '\n' or '\t':
                    text.Append(CultureInfo.InvariantCulture, $"&#{(int)c};");
                    break;
                case < ' ' or '\uFFFE' or '\uFFFF':
                    throw new EncodeException(Context, "Value", $"U+{(int)c:X4} cannot be in XML");
                case var _ when char.IsHighSurrogate(c) && i + 1 < value.Length && char.IsLowSurrogate(value[i + 1]):
                    text.Append(c).Append(value[++i]);
                    break;
                case var _ when char.IsSurrogate(c):
                    throw new EncodeException(Context, "Value", "half of a surrogate pair");
                default:
                    text.Append(c);
                    break;
            }
        }
    }

    /// <param name="Host">The server.</param>
    /// <param name="Namespace">The namespace.</param>
    /// <param name="Class">The class.</param>
    /// <param name="Keys">Null for a class. The name of the only key can be left out.</param>
    private sealed record PathParts(
        string? Host, string? Namespace, string Class, List<(string? Name, string Type, string Value)>? Keys);
}
