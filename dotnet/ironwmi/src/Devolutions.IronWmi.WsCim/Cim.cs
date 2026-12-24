using System.Globalization;
using System.Text;
using Devolutions.IronWmi.Wmio;
using Devolutions.IronWmi.WsMan;

namespace Devolutions.IronWmi.WsCim;

/// <summary>A property value as WS-Management carries it: text, with no type unless the schema is known.</summary>
public abstract partial record Value
{
    private protected Value()
    {
    }

    /// <summary>The NULL value.</summary>
    public static NullValue Null { get; } = new();

    /// <summary>The NULL value (<c>xsi:nil="true"</c>).</summary>
    public sealed record NullValue : Value;

    /// <summary>The text of a scalar of any type but date-time and reference.</summary>
    /// <param name="Content">The text.</param>
    public sealed record TextValue(string Content) : Value;

    /// <summary>An <c>xs:dateTime</c> (<c>cim:Datetime</c>), such as <c>2026-12-20T08:45:29.557429-05:00</c>.</summary>
    /// <param name="Content">The text.</param>
    public sealed record DateTimeValue(string Content) : Value;

    /// <summary>An <c>xs:duration</c> (<c>cim:Interval</c>), such as <c>P1DT2H</c>.</summary>
    /// <param name="Content">The text.</param>
    public sealed record IntervalValue(string Content) : Value;

    /// <summary>An embedded instance.</summary>
    /// <param name="Instance">The instance.</param>
    public sealed record InstanceValue(Instance Instance) : Value;

    /// <summary>An endpoint reference to an instance.</summary>
    /// <param name="Reference">The reference.</param>
    public sealed record ReferenceValue(Reference Reference) : Value;

    /// <summary>The elements of an array (repeated property elements).</summary>
    /// <param name="Items">The elements.</param>
    public sealed record ArrayValue(List<Value> Items) : Value
    {
        /// <inheritdoc />
        public bool Equals(ArrayValue? other) => other is not null && Items.SequenceEqual(other.Items);

        /// <inheritdoc />
        public override int GetHashCode() => Items.Count;
    }

    /// <summary>A text value.</summary>
    public static TextValue Text(string content) => new(content);

    internal static Value FromElement(Element element)
    {
        if (element.IsNil)
        {
            return Null;
        }

        // The type of an embedded instance is `<class>_Type`. Its properties can have any name, those of the elements of dates and
        // references too (`Interval` of MSFT_TaskRepetitionPattern).
        var type = element.Attribute("type");
        var isText = element.Children.Count == 0 && !string.IsNullOrWhiteSpace(element.Text);
        if (!isText && type?.EndsWith("_Type", StringComparison.Ordinal) == true)
        {
            return Embedded(element, type);
        }

        if (element.Child("Datetime") is { } datetime)
        {
            return new DateTimeValue(datetime.Text.Trim());
        }

        if (element.Child("Interval") is { } interval)
        {
            return new IntervalValue(interval.Text.Trim());
        }

        if (Reference.FromElement(element) is { } reference)
        {
            return new ReferenceValue(reference);
        }

        if (element.Children.Count == 0)
        {
            return new TextValue(element.Text);
        }

        return Embedded(element, type);
    }

    private static InstanceValue Embedded(Element element, string? type)
    {
        var instance = Instance.FromElement(element);
        instance.ClassName = type is null ? null : TypeClass(type);
        return new InstanceValue(instance);
    }

    /// <summary>The class of an <c>xsi:type</c>: <c>p:Win32_Thing_Type</c> gives <c>Win32_Thing</c>.</summary>
    private static string TypeClass(string type)
    {
        var colon = type.LastIndexOf(':');
        var name = type.AsSpan(colon + 1);
        while (name.EndsWith("_Type", StringComparison.Ordinal))
        {
            name = name[..^"_Type".Length];
        }

        return name.ToString();
    }
}

/// <summary>A CIM instance: its class name, when the element tells it, and its properties in document order.</summary>
public sealed record Instance
{
    /// <summary>The class name; null for a <c>w:XmlFragment</c> (a WQL query that selects properties).</summary>
    public string? ClassName { get; set; }

    /// <summary>The properties, in document order.</summary>
    public List<(string Name, Value Value)> Properties { get; set; } = [];

    /// <summary>The resource URI of the class, which names the XML namespace of an embedded instance sent to the server;
    /// null in parsed responses.</summary>
    public string? ResourceUri { get; set; }

    /// <summary>The endpoint reference of the instance, when the server gives it (an enumeration in
    /// <c>EnumerateObjectAndEPR</c> mode): its object path.</summary>
    public Reference? Reference { get; set; }

    /// <summary>An empty instance of <paramref name="className"/>, whose resource URI is <paramref name="resourceUri"/>
    /// (see <see cref="WmiRequest.WmiResourceUri"/>), to fill with <see cref="With"/> and send as an embedded
    /// instance.</summary>
    public static Instance New(string className, string resourceUri) =>
        new() { ClassName = className, ResourceUri = resourceUri };

    /// <summary>The instance of <paramref name="element"/>, the child of <c>s:Body</c> or of <c>w:Items</c>.</summary>
    public static Instance FromElement(Element element)
    {
        var properties = new List<(string Name, Value Value)>();
        var index = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var child in element.Children)
        {
            var value = Value.FromElement(child);
            if (index.TryGetValue(child.Name, out var at))
            {
                var existing = properties[at].Value;
                if (existing is Value.ArrayValue array)
                {
                    array.Items.Add(value);
                }
                else
                {
                    properties[at] = (child.Name, new Value.ArrayValue([existing, value]));
                }
            }
            else
            {
                index[child.Name] = properties.Count;
                properties.Add((child.Name, value));
            }
        }

        return new Instance
        {
            ClassName = element.Name == "XmlFragment" ? null : element.Name,
            Properties = properties,
        };
    }

    /// <summary>Adds the property <paramref name="name"/>.</summary>
    public Instance With(string name, Value value)
    {
        Properties.Add((name, value));
        return this;
    }

    /// <summary>The value of the property <paramref name="name"/> (ASCII case-insensitive); null if absent.</summary>
    public Value? Get(string name)
    {
        foreach (var (n, v) in Properties)
        {
            if (AsciiCase.Equals(n, name))
            {
                return v;
            }
        }

        return null;
    }

    /// <summary>The text of the scalar property <paramref name="name"/>.</summary>
    public string? Text(string name) => Get(name) switch
    {
        Value.TextValue t => t.Content,
        Value.DateTimeValue d => d.Content,
        Value.IntervalValue i => i.Content,
        _ => null,
    };

    /// <inheritdoc />
    public bool Equals(Instance? other) =>
        other is not null
        && ClassName == other.ClassName
        && ResourceUri == other.ResourceUri
        && Equals(Reference, other.Reference)
        && Properties.SequenceEqual(other.Properties);

    /// <inheritdoc />
    public override int GetHashCode() => HashCode.Combine(ClassName, Properties.Count);
}

/// <summary>An endpoint reference (<c>a:EndpointReference</c> content): the address, the resource URI and the
/// selectors.</summary>
public sealed record Reference
{
    /// <summary>The WS-Addressing anonymous address, used when a reference names no endpoint.</summary>
    public const string Anonymous = "http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous";

    /// <summary>The <c>a:Address</c>.</summary>
    public string Address { get; set; } = "";

    /// <summary>The <c>w:ResourceURI</c>.</summary>
    public string ResourceUri { get; set; } = "";

    /// <summary>The <c>w:SelectorSet</c>, by name.</summary>
    public List<(string Name, string Value)> Selectors { get; set; } = [];

    /// <summary>The class name: the last segment of the resource URI.</summary>
    public string ClassName => ResourceUri[(ResourceUri.LastIndexOf('/') + 1)..];

    /// <summary>The namespace of a WMI resource URI, such as <c>root\cimv2</c>; null for another URI.</summary>
    public string? Namespace => WmiRequest.NamespaceOf(ResourceUri);

    /// <summary>A reference to the instance of <paramref name="className"/> in the WMI namespace <paramref name="ns"/>
    /// with the key values <paramref name="selectors"/>.</summary>
    public static Reference New(string ns, string className, IReadOnlyList<(string Name, string Value)>? selectors = null) =>
        new()
        {
            Address = Anonymous,
            ResourceUri = WmiRequest.WmiResourceUri(ns, className),
            Selectors = selectors is null ? [] : [.. selectors],
        };

    /// <summary>A reference to the instance at <paramref name="resourceUri"/> (see <see cref="WmiInspect.StandardResourceUri"/>)
    /// with the key values <paramref name="selectors"/>, on the server that receives it.</summary>
    public static Reference At(string resourceUri, IReadOnlyList<(string Name, string Value)>? selectors = null) =>
        new()
        {
            Address = Anonymous,
            ResourceUri = resourceUri,
            Selectors = selectors is null ? [] : [.. selectors],
        };

    /// <summary>The reference to the instance at <paramref name="path"/>, in the namespace <paramref name="ns"/> when the path
    /// names none. Null for the path of a class, and for one that leaves out the name of the key.</summary>
    public static Reference? FromPath(string path, string ns)
    {
        if (PathParts.Parse(path) is not { } parts
            || (parts.Keys.Count == 0 && !path.TrimEnd().EndsWith("=@", StringComparison.Ordinal))
            || parts.Keys.Any(k => k.Name.Length == 0))
        {
            return null;
        }

        return New(parts.Namespace ?? ns, parts.Class, parts.Keys);
    }

    /// <summary>Reads an endpoint reference: the element that holds <c>a:Address</c> and
    /// <c>a:ReferenceParameters</c>.</summary>
    public static Reference? FromElement(Element element) => FromElement(element, 0);

    private static Reference? FromElement(Element element, int depth)
    {
        var parameters = element.Child("ReferenceParameters");
        var resourceUri = parameters?.Child("ResourceURI");
        if (parameters is null || resourceUri is null)
        {
            return null;
        }

        var uri = resourceUri.Text.Trim();
        return new Reference
        {
            Address = element.Child("Address")?.Text.Trim() ?? "",
            ResourceUri = uri,
            Selectors = ReadSelectors(parameters.Child("SelectorSet"), uri, depth),
        };
    }

    /// <summary>
    /// How deep references are read within references, as paths within paths: the key of an association can refer to another one.
    /// Each level doubles the escapes of the levels below.
    /// </summary>
    private const int MaxNesting = 4;

    /// <summary>The longest path of a reference within a reference, in characters.</summary>
    private const int MaxNestedPath = 1024 * 1024;

    /// <summary>The selectors of a <c>w:SelectorSet</c>: a reference-valued key holds an endpoint reference (DSP0226
    /// 5.1.2.2), kept as the object path of the instance it refers to. In an endpoint reference, that path has its namespace
    /// when it is another.</summary>
    /// <exception cref="WsManException">References are nested too deep, or too long.</exception>
    internal static List<(string Name, string Value)> ReadSelectors(Element? set) => ReadSelectors(set, null, 0);

    private static List<(string Name, string Value)> ReadSelectors(Element? set, string? resourceUri, int depth)
    {
        if (set is null)
        {
            return [];
        }

        return set.ChildrenNamed("Selector")
            .Select(s =>
            {
                var name = s.Attribute("Name") ?? "";
                if (s.Child("EndpointReference") is not { } epr)
                {
                    return (name, s.Text);
                }

                if (depth >= MaxNesting)
                {
                    throw WsManException.Protocol($"references nested deeper than {MaxNesting}");
                }

                var path = FromElement(epr, depth + 1)?.ToPathFrom(resourceUri);
                return path?.Length > MaxNestedPath
                    ? throw WsManException.Protocol($"a nested reference longer than {MaxNestedPath} characters")
                    : (name, path ?? s.Text);
            })
            .ToList();
    }

    /// <summary>The content of an <c>a:EndpointReference</c> for the reference: <c>a:Address</c> and
    /// <c>a:ReferenceParameters</c>.</summary>
    public string EprXml()
    {
        var address = Address.Length == 0 ? Anonymous : Address;
        var x = new StringBuilder();
        x.Append("<a:Address>").Append(Xml.Escape(address))
            .Append("</a:Address><a:ReferenceParameters><w:ResourceURI>").Append(Xml.Escape(ResourceUri))
            .Append("</w:ResourceURI><w:SelectorSet>");
        foreach (var (key, value) in Selectors)
        {
            x.Append("<w:Selector Name=\"").Append(Xml.Escape(key)).Append("\">").Append(Xml.Escape(value))
                .Append("</w:Selector>");
        }

        x.Append("</w:SelectorSet></a:ReferenceParameters>");
        return x.ToString();
    }

    /// <summary>A WMI object path for the reference: <c>Class.Key="value",...</c>, or <c>Class=@</c> for a singleton (no
    /// selectors).</summary>
    public string ToPath()
    {
        var path = new StringBuilder(ClassName);
        if (Selectors.Count == 0)
        {
            return path.Append("=@").ToString();
        }

        for (var i = 0; i < Selectors.Count; i++)
        {
            var (name, value) = Selectors[i];
            path.Append(i == 0 ? '.' : ',').Append(name).Append("=\"")
                .Append(value.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("\"", "\\\"", StringComparison.Ordinal))
                .Append('"');
        }

        return path.ToString();
    }

    /// <summary>The path, with the namespace when it is not that of <paramref name="resourceUri"/>.</summary>
    private string ToPathFrom(string? resourceUri) =>
        Namespace is { } own
        && resourceUri is not null
        && WmiRequest.NamespaceOf(resourceUri) is { } other
        && !own.Equals(other, StringComparison.OrdinalIgnoreCase)
            ? $"{own}:{ToPath()}"
            : ToPath();

    /// <inheritdoc />
    public bool Equals(Reference? other) =>
        other is not null
        && Address == other.Address
        && ResourceUri == other.ResourceUri
        && Selectors.SequenceEqual(other.Selectors);

    /// <inheritdoc />
    public override int GetHashCode() => HashCode.Combine(Address, ResourceUri);
}

/// <summary>CIM instances as WS-Management XML ([MS-WSMV] 2.2.4.13, DSP0230).</summary>
public static partial class CimXml
{
    /// <summary>The namespace of <c>cim:Datetime</c> and <c>cim:Interval</c>.</summary>
    public const string CimCommon = "http://schemas.dmtf.org/wbem/wscim/1/common";

    private static void WriteValue(StringBuilder x, string prefix, int depth, string name, Value value)
    {
        switch (value)
        {
            case Value.NullValue:
                x.Append('<').Append(prefix).Append(':').Append(name).Append(" xsi:nil=\"true\"/>");
                break;
            case Value.TextValue text:
                x.Append('<').Append(prefix).Append(':').Append(name).Append('>').Append(Xml.Escape(text.Content))
                    .Append("</").Append(prefix).Append(':').Append(name).Append('>');
                break;
            case Value.DateTimeValue datetime:
                x.Append('<').Append(prefix).Append(':').Append(name).Append("><cim:Datetime xmlns:cim=\"")
                    .Append(CimCommon).Append("\">").Append(Xml.Escape(datetime.Content)).Append("</cim:Datetime></")
                    .Append(prefix).Append(':').Append(name).Append('>');
                break;
            case Value.IntervalValue interval:
                x.Append('<').Append(prefix).Append(':').Append(name).Append("><cim:Interval xmlns:cim=\"")
                    .Append(CimCommon).Append("\">").Append(Xml.Escape(interval.Content)).Append("</cim:Interval></")
                    .Append(prefix).Append(':').Append(name).Append('>');
                break;
            case Value.ArrayValue array:
                foreach (var item in array.Items)
                {
                    WriteValue(x, prefix, depth, name, item);
                }

                break;
            case Value.ReferenceValue reference:
                x.Append('<').Append(prefix).Append(':').Append(name).Append('>').Append(reference.Reference.EprXml())
                    .Append("</").Append(prefix).Append(':').Append(name).Append('>');
                break;
            case Value.InstanceValue embedded:
                {
                    var instance = embedded.Instance;
                    var className = instance.ClassName ?? name;

                    // DSP0230: the properties of an embedded instance are in the namespace of its class.
                    string inner;
                    if (instance.ResourceUri is { } uri)
                    {
                        inner = string.Create(CultureInfo.InvariantCulture, $"e{depth}");
                        x.Append('<').Append(prefix).Append(':').Append(name).Append(" xmlns:").Append(inner).Append("=\"")
                            .Append(Xml.Escape(uri)).Append("\" xsi:type=\"").Append(inner).Append(':').Append(Xml.Escape(className))
                            .Append("_Type\">");
                    }
                    else
                    {
                        x.Append('<').Append(prefix).Append(':').Append(name).Append(" xsi:type=\"").Append(Xml.Escape(className))
                            .Append("_Type\">");
                        inner = prefix;
                    }

                    foreach (var (property, propertyValue) in instance.Properties)
                    {
                        WriteValue(x, inner, depth + 1, property, propertyValue);
                    }

                    x.Append("</").Append(prefix).Append(':').Append(name).Append('>');
                    break;
                }

            default:
                break;
        }
    }

    /// <summary>An element <paramref name="element"/> in the namespace <paramref name="resourceUri"/> holding
    /// <paramref name="properties"/>: the body of a <c>Put</c>, a <c>Create</c> (with the class name as element) or a
    /// method call (<c>Method_INPUT</c>).</summary>
    public static string PropertiesXml(
        string element,
        string resourceUri,
        IReadOnlyList<(string Name, Value Value)> properties)
    {
        var x = new StringBuilder();
        x.Append("<p:").Append(element).Append(" xmlns:p=\"").Append(Xml.Escape(resourceUri)).Append("\">");
        foreach (var (name, value) in properties)
        {
            WriteValue(x, "p", 0, name, value);
        }

        x.Append("</p:").Append(element).Append('>');
        return x.ToString();
    }

    /// <summary>The body of a <c>Put</c> or <c>Create</c> of an instance of <paramref name="className"/>.</summary>
    public static string InstanceXml(
        string className,
        string resourceUri,
        IReadOnlyList<(string Name, Value Value)> properties) =>
        PropertiesXml(className, resourceUri, properties);

    private static bool IsDigits(string s)
    {
        foreach (var c in s)
        {
            if (c is < '0' or > '9')
            {
                return false;
            }
        }

        return true;
    }

    private static int? ParseDigits(string s) =>
        IsDigits(s) && int.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out var n) ? n : null;

    /// <summary><c>2026-12-20T08:45:29.557429-05:00</c> to <c>20261220084529.557429-300</c>.</summary>
    public static string? DatetimeToDmtf(string s)
    {
        var t = s.IndexOf('T', StringComparison.Ordinal);
        if (t < 0)
        {
            return null;
        }

        var date = s[..t];
        var time = s[(t + 1)..];
        var dateParts = date.Split('-');
        if (dateParts.Length < 3)
        {
            return null;
        }

        var (y, mo, d) = (dateParts[0], dateParts[1], dateParts[2]);
        string clock;
        int offsetMinutes;
        if (time.EndsWith('Z'))
        {
            clock = time[..^1];
            offsetMinutes = 0;
        }
        else
        {
            var at = time.LastIndexOfAny(['+', '-']);
            if (at < 8)
            {
                return null;
            }

            clock = time[..at];
            var zone = time[at..];
            var colon = zone.IndexOf(':', 1);
            if (colon < 0 || ParseDigits(zone[1..colon]) is not { } h || ParseDigits(zone[(colon + 1)..]) is not { } m)
            {
                return null;
            }

            int minutes;
            try
            {
                minutes = checked((h * 60) + m);
            }
            catch (OverflowException)
            {
                return null;
            }

            // The DMTF UTC offset is three digits of minutes.
            if (minutes > 999)
            {
                return null;
            }

            offsetMinutes = zone[0] == '-' ? -minutes : minutes;
        }

        var dot = clock.IndexOf('.', StringComparison.Ordinal);
        var hms = dot < 0 ? clock : clock[..dot];
        var fraction = dot < 0 ? "" : clock[(dot + 1)..];
        var hmsParts = hms.Split(':');
        if (hmsParts.Length < 3 || !IsDigits(fraction))
        {
            return null;
        }

        var (hh, mi, sec) = (hmsParts[0], hmsParts[1], hmsParts[2]);
        var micro = fraction.Length > 6 ? fraction[..6] : fraction.PadRight(6, '0');
        foreach (var (part, length) in new[] { (y, 4), (mo, 2), (d, 2), (hh, 2), (mi, 2), (sec, 2) })
        {
            if (!IsDigits(part) || part.Length != length)
            {
                return null;
            }
        }

        var sign = offsetMinutes < 0 ? '-' : '+';
        return string.Create(
            CultureInfo.InvariantCulture,
            $"{y}{mo}{d}{hh}{mi}{sec}.{micro}{sign}{Math.Abs(offsetMinutes):D3}");
    }

    /// <summary><c>20261220084529.557429-300</c> to <c>2026-12-20T08:45:29.557429-05:00</c>; null for an interval or
    /// wildcards.</summary>
    public static string? DmtfToDatetime(string s)
    {
        if (s.Length != 25 || s[14] != '.')
        {
            return null;
        }

        string? Field(int start, int end)
        {
            var field = s[start..end];
            return IsDigits(field) ? field : null;
        }

        if (Field(0, 4) is not { } y
            || Field(4, 6) is not { } mo
            || Field(6, 8) is not { } d
            || Field(8, 10) is not { } h
            || Field(10, 12) is not { } mi
            || Field(12, 14) is not { } sec
            || Field(15, 21) is not { } micro)
        {
            return null;
        }

        var sign = s[21];
        if (sign is not ('+' or '-') || Field(22, 25) is not { } offset)
        {
            return null;
        }

        var minutes = int.Parse(offset, NumberStyles.None, CultureInfo.InvariantCulture);
        return string.Create(
            CultureInfo.InvariantCulture,
            $"{y}-{mo}-{d}T{h}:{mi}:{sec}.{micro}{sign}{minutes / 60:D2}:{minutes % 60:D2}");
    }
}

/// <summary>The mapping of <see cref="Value"/> to <see cref="CimValue"/>.</summary>
public abstract partial record Value
{
    /// <summary>
    /// The value as a <see cref="CimValue"/> of type <paramref name="type"/>: text parsed by type, date-times converted
    /// to the DMTF form (<c>yyyymmddHHMMSS.mmmmmmsUUU</c>). Null for a NULL, or for text that does not parse as
    /// <paramref name="type"/>; an element of an array that is NULL is <see cref="CimValue.Null"/>. Embedded instances have no <see cref="CimValue"/> form without their class, and give
    /// null.
    /// </summary>
    public CimValue? ToCim(CimType type)
    {
        if (type.IsArray)
        {
            var scalar = type with { IsArray = false };
            switch (this)
            {
                case NullValue:
                    return null;
                case ArrayValue array:
                    {
                        var items = new List<CimValue>(array.Items.Count);
                        foreach (var item in array.Items)
                        {
                            if ((item is NullValue ? CimValue.Null.Instance : item.ToCim(scalar)) is not { } converted)
                            {
                                return null;
                            }

                            items.Add(converted);
                        }

                        return new CimValue.Array(items) { ElementType = type.Base };
                    }

                default:
                    return ToCim(scalar) is { } single ? new CimValue.Array([single]) { ElementType = type.Base } : null;
            }
        }

        string text;
        switch (this)
        {
            case DateTimeValue datetime:
                return CimXml.DatetimeToDmtf(datetime.Content) is { } dmtf ? new CimValue.DateTime(dmtf) : null;
            case IntervalValue interval:
                return new CimValue.DateTime(interval.Content);
            case ReferenceValue reference:
                return new CimValue.Reference(reference.Reference.ToPath());
            case TextValue t:
                text = t.Content;
                break;
            default:
                return null;
        }

        var trimmed = text.Trim();
        return type.Base switch
        {
            CimBaseType.Sint8 => CimText.Signed(trimmed, sbyte.MinValue, sbyte.MaxValue) is { } n ? new CimValue.Sint8((sbyte)n) : null,
            CimBaseType.Uint8 => CimText.Unsigned(trimmed, byte.MaxValue) is { } n ? new CimValue.Uint8((byte)n) : null,
            CimBaseType.Sint16 => CimText.Signed(trimmed, short.MinValue, short.MaxValue) is { } n ? new CimValue.Sint16((short)n) : null,
            CimBaseType.Uint16 => CimText.Unsigned(trimmed, ushort.MaxValue) is { } n ? new CimValue.Uint16((ushort)n) : null,
            CimBaseType.Sint32 => CimText.Signed(trimmed, int.MinValue, int.MaxValue) is { } n ? new CimValue.Sint32((int)n) : null,
            CimBaseType.Uint32 => CimText.Unsigned(trimmed, uint.MaxValue) is { } n ? new CimValue.Uint32((uint)n) : null,
            CimBaseType.Sint64 => CimText.Signed(trimmed, long.MinValue, long.MaxValue) is { } n ? new CimValue.Sint64(n) : null,
            CimBaseType.Uint64 => CimText.Unsigned(trimmed, ulong.MaxValue) is { } n ? new CimValue.Uint64(n) : null,
            CimBaseType.Real32 => CimText.Real(trimmed) is { } r ? new CimValue.Real32(float.Parse(r, NumberStyles.Float, CultureInfo.InvariantCulture)) : null,
            CimBaseType.Real64 => CimText.Real(trimmed) is { } r ? new CimValue.Real64(double.Parse(r, NumberStyles.Float, CultureInfo.InvariantCulture)) : null,
            CimBaseType.Boolean => trimmed switch
            {
                "true" or "1" or "TRUE" or "True" => new CimValue.Boolean(true),
                "false" or "0" or "FALSE" or "False" => new CimValue.Boolean(false),
                _ => null,
            },
            CimBaseType.Char16 => CimText.Char16(trimmed) is { } c ? new CimValue.Char16(c) : null,
            CimBaseType.DateTime => new CimValue.DateTime(CimXml.DatetimeToDmtf(trimmed) ?? trimmed),
            CimBaseType.Reference => new CimValue.Reference(text),
            CimBaseType.String => new CimValue.String(text),
            _ => null,
        };
    }

    /// <summary>The value as a <see cref="CimValue"/> without a schema: text as strings, date-times in the DMTF
    /// form.</summary>
    public CimValue? ToCimUntyped()
    {
        switch (this)
        {
            case ArrayValue array:
                {
                    var items = new List<CimValue>(array.Items.Count);
                    foreach (var item in array.Items)
                    {
                        if ((item is NullValue ? CimValue.Null.Instance : item.ToCimUntyped()) is not { } converted)
                        {
                            return null;
                        }

                        items.Add(converted);
                    }

                    return new CimValue.Array(items);
                }

            case DateTimeValue:
                return ToCim(CimBaseType.DateTime);
            default:
                return ToCim(CimBaseType.String);
        }
    }

    /// <summary>The WS-Management form of a <see cref="CimValue"/> (for input parameters and <c>Put</c> /
    /// <c>Create</c>). Embedded objects give null: use <see cref="FromCimIn"/>.</summary>
    public static Value? FromCim(CimValue value) => Convert(value, null);

    /// <summary>As <see cref="FromCim"/>, with embedded instances converted too, their classes taken in the WMI namespace
    /// <paramref name="ns"/> (<c>root\cimv2</c>), and the path of an instance as a <see cref="ReferenceValue"/>, in that
    /// namespace when it names none. Embedded classes give null.</summary>
    public static Value? FromCimIn(CimValue value, string ns) => Convert(value, ns);

    private static Value? Convert(CimValue value, string? ns)
    {
        // Recursion bounded by the nesting of the CimValue, which a decoder bounds.
        switch (value)
        {
            case CimValue.Null:
                return Null;
            case CimValue.Array array:
                {
                    var items = new List<Value>(array.Items.Count);
                    foreach (var item in array.Items)
                    {
                        if (Convert(item, ns) is not { } converted)
                        {
                            return null;
                        }

                        items.Add(converted);
                    }

                    return new ArrayValue(items);
                }

            case CimValue.Object obj:
                {
                    if (obj.Value.AsInstance() is not { } instance || ns is null)
                    {
                        return null;
                    }

                    var className = instance.ClassName;
                    var embedded = Instance.New(className, WmiRequest.WmiResourceUri(ns, className));
                    foreach (var (name, propertyValue) in instance.Properties())
                    {
                        if (propertyValue is null)
                        {
                            continue;
                        }

                        if (Convert(propertyValue, ns) is not { } converted)
                        {
                            return null;
                        }

                        embedded.Properties.Add((name, converted));
                    }

                    return new InstanceValue(embedded);
                }

            case CimValue.DateTime datetime:
                return CimXml.DmtfToDatetime(datetime.Value) is { } text
                    ? new DateTimeValue(text)
                    : new TextValue(datetime.Value);
            case CimValue.Boolean b:
                return new TextValue(b.Value ? "true" : "false");
            case CimValue.Char16 c:
                return char.IsSurrogate((char)c.Value) ? null : new TextValue(((char)c.Value).ToString());
            case CimValue.Real32 r:
                return new TextValue(CimText.RustFloat(r.Value.ToString("R", CultureInfo.InvariantCulture)));
            case CimValue.Real64 r:
                return new TextValue(CimText.RustFloat(r.Value.ToString("R", CultureInfo.InvariantCulture)));
            case CimValue.String s:
                return new TextValue(s.Value);
            case CimValue.Reference r:
                return ns is not null && Reference.FromPath(r.Value, ns) is { } reference
                    ? new ReferenceValue(reference)
                    : new TextValue(r.Value);
            default:
                if (value.AsInt64() is { } signed)
                {
                    return new TextValue(signed.ToString(CultureInfo.InvariantCulture));
                }

                return value.AsUInt64() is { } unsigned
                    ? new TextValue(unsigned.ToString(CultureInfo.InvariantCulture))
                    : null;
        }
    }
}

/// <summary>Text forms of numbers as Rust reads and writes them.</summary>
internal static class CimText
{
    /// <summary>An integer as Rust's <c>from_str</c> reads it: an optional sign, then decimal digits.</summary>
    public static long? Signed(string text, long min, long max)
    {
        var digits = text.Length > 0 && text[0] is '+' or '-' ? text[1..] : text;
        if (digits.Length == 0 || !IsDigits(digits)
            || !long.TryParse(text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var value))
        {
            return null;
        }

        return value >= min && value <= max ? value : null;
    }

    /// <summary>An unsigned integer as Rust's <c>from_str</c> reads it: an optional <c>+</c>, then decimal digits.</summary>
    public static ulong? Unsigned(string text, ulong max)
    {
        var digits = text.StartsWith('+') ? text[1..] : text;
        if (digits.Length == 0 || !IsDigits(digits)
            || !ulong.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out var value))
        {
            return null;
        }

        return value <= max ? value : null;
    }

    /// <summary>
    /// A floating-point number as Rust's <c>from_str</c> reads it (an optional sign, digits with an optional point and
    /// exponent, or <c>inf</c>, <c>infinity</c> and <c>nan</c> in any case), in the form .NET parses; null otherwise.
    /// </summary>
    public static string? Real(string text)
    {
        var sign = text.Length > 0 && text[0] is '+' or '-' ? text[..1] : "";
        var body = text[sign.Length..];
        if (AsciiCase.Equals(body, "inf")
            || AsciiCase.Equals(body, "infinity"))
        {
            return sign + "Infinity";
        }

        if (AsciiCase.Equals(body, "nan"))
        {
            return "NaN";
        }

        // Digits, an optional point, digits (at least one digit in all), then an optional exponent with digits.
        var i = 0;
        var mantissaDigits = 0;
        while (i < body.Length && body[i] is >= '0' and <= '9')
        {
            i++;
            mantissaDigits++;
        }

        if (i < body.Length && body[i] == '.')
        {
            i++;
            while (i < body.Length && body[i] is >= '0' and <= '9')
            {
                i++;
                mantissaDigits++;
            }
        }

        if (mantissaDigits == 0)
        {
            return null;
        }

        if (i < body.Length && body[i] is 'e' or 'E')
        {
            i++;
            if (i < body.Length && body[i] is '+' or '-')
            {
                i++;
            }

            var exponentDigits = 0;
            while (i < body.Length && body[i] is >= '0' and <= '9')
            {
                i++;
                exponentDigits++;
            }

            if (exponentDigits == 0)
            {
                return null;
            }
        }

        return i == body.Length ? text : null;
    }

    /// <summary>The first character of <paramref name="text"/> as a <c>char16</c>; null when empty or outside the
    /// BMP.</summary>
    public static ushort? Char16(string text)
    {
        if (text.Length == 0)
        {
            return null;
        }

        if (char.IsHighSurrogate(text[0]) && text.Length > 1 && char.IsLowSurrogate(text[1]))
        {
            return null;
        }

        return text[0];
    }

    /// <summary>
    /// Rust's <c>Display</c> of a float from its shortest round-trip form in .NET (<c>1E+20</c>, <c>1.5E-07</c>,
    /// <c>Infinity</c>): positional digits, never an exponent, <c>inf</c> and <c>NaN</c>.
    /// </summary>
    public static string RustFloat(string shortest)
    {
        switch (shortest)
        {
            case "NaN":
                return "NaN";
            case "Infinity" or "∞":
                return "inf";
            case "-Infinity" or "-∞":
                return "-inf";
            default:
                break;
        }

        var negative = shortest.StartsWith('-');
        var text = negative ? shortest[1..] : shortest;
        var e = text.IndexOfAny(['E', 'e']);
        var exponent = e < 0 ? 0 : int.Parse(text[(e + 1)..], NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture);
        var mantissa = e < 0 ? text : text[..e];
        var dot = mantissa.IndexOf('.', StringComparison.Ordinal);
        var intPart = dot < 0 ? mantissa : mantissa[..dot];
        var fracPart = dot < 0 ? "" : mantissa[(dot + 1)..];
        var digits = intPart + fracPart;

        // The position of the decimal point in `digits`.
        var point = intPart.Length + exponent;
        string result;
        if (point <= 0)
        {
            result = "0." + new string('0', -point) + digits;
        }
        else if (point >= digits.Length)
        {
            result = digits + new string('0', point - digits.Length);
        }
        else
        {
            result = digits[..point] + "." + digits[point..];
        }

        // Leading zeros of the integer part, and trailing zeros of the fraction, are not written.
        if (result.Contains('.', StringComparison.Ordinal))
        {
            result = result.TrimEnd('0').TrimEnd('.');
        }

        var firstNonZero = 0;
        while (firstNonZero < result.Length - 1 && result[firstNonZero] == '0' && result[firstNonZero + 1] != '.')
        {
            firstNonZero++;
        }

        result = result[firstNonZero..];
        if (result.Length == 0)
        {
            result = "0";
        }

        return negative ? "-" + result : result;
    }

    private static bool IsDigits(string s)
    {
        foreach (var c in s)
        {
            if (c is < '0' or > '9')
            {
                return false;
            }
        }

        return true;
    }
}
