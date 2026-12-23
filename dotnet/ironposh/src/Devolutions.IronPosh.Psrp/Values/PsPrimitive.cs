using System.Globalization;
using System.Xml;

namespace Devolutions.IronPosh.Psrp;

/// <summary>The kinds of <see cref="PsPrimitive"/>, one for each element of MS-PSRP 2.2.5.1.</summary>
public enum PsPrimitiveKind
{
    /// <summary><c>Nil</c>.</summary>
    Null,

    /// <summary><c>S</c>.</summary>
    String,

    /// <summary><c>C</c>: one UTF-16 code unit.</summary>
    Char,

    /// <summary><c>B</c>.</summary>
    Boolean,

    /// <summary><c>DT</c>.</summary>
    DateTime,

    /// <summary><c>TS</c>.</summary>
    TimeSpan,

    /// <summary><c>By</c>.</summary>
    Byte,

    /// <summary><c>SB</c>.</summary>
    SByte,

    /// <summary><c>U16</c>.</summary>
    UInt16,

    /// <summary><c>I16</c>.</summary>
    Int16,

    /// <summary><c>U32</c>.</summary>
    UInt32,

    /// <summary><c>I32</c>.</summary>
    Int32,

    /// <summary><c>U64</c>.</summary>
    UInt64,

    /// <summary><c>I64</c>.</summary>
    Int64,

    /// <summary><c>Sg</c>.</summary>
    Single,

    /// <summary><c>Db</c>.</summary>
    Double,

    /// <summary><c>D</c>.</summary>
    Decimal,

    /// <summary><c>BA</c>.</summary>
    Bytes,

    /// <summary><c>G</c>.</summary>
    Guid,

    /// <summary><c>URI</c>.</summary>
    Uri,

    /// <summary><c>Version</c>.</summary>
    Version,

    /// <summary><c>XD</c>.</summary>
    Xml,

    /// <summary><c>SBK</c>: the source of a script block. The peer receives text.</summary>
    ScriptBlock,
}

/// <summary>A primitive value. Immutable, except for the array of <see cref="PsPrimitiveKind.Bytes"/>.</summary>
/// <remarks>
/// Dates, durations, fractional numbers, GUIDs, URIs and versions keep the text they came with, so that they are sent back
/// unchanged; <see cref="Value"/> parses it.
/// </remarks>
public sealed class PsPrimitive : PsValue, IEquatable<PsPrimitive>
{
    private readonly object? _value;

    internal PsPrimitive(PsPrimitiveKind kind, object? value)
    {
        Kind = kind;
        _value = value;
    }

    public PsPrimitiveKind Kind { get; }

    /// <summary>The string, or the text that the kind is written with; null for the other kinds.</summary>
    public string? Text => _value as string;

    /// <summary>
    /// The value as a .NET object: null, <see cref="string"/>, <see cref="char"/>, <see cref="bool"/>, the number types,
    /// <see cref="System.DateTime"/>, <see cref="System.TimeSpan"/>, <see cref="System.Guid"/>, <see cref="System.Uri"/>,
    /// <see cref="System.Version"/> or a byte array. A text that .NET cannot represent, such as a duration of a thousand
    /// years, is returned as it is.
    /// </summary>
    public object? Value => _value is string text ? Parse(Kind, text) ?? text : _value;

    /// <summary>A script block, from its source.</summary>
    public static PsPrimitive ScriptBlock(string source) => new(PsPrimitiveKind.ScriptBlock, source);

    /// <summary>An XML document, from its text.</summary>
    public static PsPrimitive Xml(string document) => new(PsPrimitiveKind.Xml, document);

    /// <summary>A version, from its text.</summary>
    public static PsPrimitive Version(string version) => new(PsPrimitiveKind.Version, version);

    internal static PsPrimitive Lexical(PsPrimitiveKind kind, object value) => new(kind, value switch
    {
        float v => XmlConvert.ToString(v),
        double v => XmlConvert.ToString(v),
        decimal v => XmlConvert.ToString(v),
        DateTime v => XmlConvert.ToString(v, XmlDateTimeSerializationMode.RoundtripKind),
        DateTimeOffset v => XmlConvert.ToString(v),
        TimeSpan v => XmlConvert.ToString(v),
        Guid v => v.ToString("D"),
        Uri v => v.OriginalString,
        _ => Convert.ToString(value, CultureInfo.InvariantCulture),
    });

    /// <summary>What the text means in .NET, or null when .NET cannot tell.</summary>
    private static object? Parse(PsPrimitiveKind kind, string text)
    {
        try
        {
            return kind switch
            {
                PsPrimitiveKind.DateTime => XmlConvert.ToDateTime(text, XmlDateTimeSerializationMode.RoundtripKind),
                PsPrimitiveKind.TimeSpan => XmlConvert.ToTimeSpan(text),
                PsPrimitiveKind.Single => XmlConvert.ToSingle(text),
                PsPrimitiveKind.Double => XmlConvert.ToDouble(text),
                PsPrimitiveKind.Decimal => XmlConvert.ToDecimal(text),
                PsPrimitiveKind.Guid => System.Guid.TryParse(text, out var guid) ? guid : null,
                PsPrimitiveKind.Uri => System.Uri.TryCreate(text, UriKind.RelativeOrAbsolute, out var uri) ? uri : null,
                PsPrimitiveKind.Version => System.Version.TryParse(text, out var version) ? version : null,
                _ => null,
            };
        }
        catch (Exception e) when (e is FormatException or OverflowException or ArgumentException)
        {
            return null;
        }
    }

    public bool Equals(PsPrimitive? other) =>
        other is not null && Kind == other.Kind
        && (_value is byte[] left && other._value is byte[] right
            ? left.AsSpan().SequenceEqual(right)
            : Equals(_value, other._value));

    public override bool Equals(object? obj) => Equals(obj as PsPrimitive);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(Kind);
        if (_value is byte[] bytes)
        {
            // Of the content: a peer could make a dictionary of keys that only differ by it, and each would be compared to all.
            hash.AddBytes(bytes);
        }
        else
        {
            hash.Add(_value);
        }

        return hash.ToHashCode();
    }

    /// <summary>The text PowerShell shows for the value, in the invariant culture: nothing for <c>$null</c>.</summary>
    public override string ToString() => _value switch
    {
        null => "",
        bool v => v ? "True" : "False",
        byte[] => "System.Byte[]",
        string v when Kind is PsPrimitiveKind.DateTime or PsPrimitiveKind.TimeSpan =>
            Convert.ToString(Value, CultureInfo.InvariantCulture) ?? v,
        _ => Convert.ToString(_value, CultureInfo.InvariantCulture) ?? "",
    };
}
