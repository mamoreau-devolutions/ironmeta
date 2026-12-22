using System.Collections;
using System.Net;
using System.Security;

namespace Devolutions.IronPosh.Psrp;

/// <summary>
/// A PowerShell value as it travels in CLIXML (MS-PSRP 2.2.5): a <see cref="PsPrimitive"/>, a
/// <see cref="PsSecureString"/>, or a <see cref="PsObject"/> with its two containers, <see cref="PsCollection"/> and
/// <see cref="PsDictionary"/>.
/// </summary>
/// <remarks>
/// Values are data: a type name is only a name, and nothing here creates .NET objects from it. Primitives compare by
/// value and objects by reference; <see cref="DeepEquals"/> compares contents.
/// </remarks>
public abstract class PsValue
{
    private protected PsValue()
    {
    }

    /// <summary><c>$null</c>.</summary>
    public static PsValue Null { get; } = new PsPrimitive(PsPrimitiveKind.Null, null);

    /// <summary>Whether this is <c>$null</c>.</summary>
    public bool IsNull => this is PsPrimitive { Kind: PsPrimitiveKind.Null };

    /// <summary>
    /// The property <paramref name="name"/> of an object, in any case, or the entry of a dictionary; null when it has
    /// none, and on a primitive.
    /// </summary>
    public virtual PsValue? this[string name] => null;

    /// <summary>
    /// The value as a string, when it is one: a string, a character, or an object that wraps one. Null otherwise;
    /// <see cref="object.ToString"/> gives a text for every value.
    /// </summary>
    public string? AsString() => Unwrap() switch
    {
        PsPrimitive { Kind: PsPrimitiveKind.String or PsPrimitiveKind.ScriptBlock or PsPrimitiveKind.Uri } p => p.Text,
        PsPrimitive { Kind: PsPrimitiveKind.Char } p => p.ToString(),
        _ => null,
    };

    /// <summary>The value as an integer, when it is one that fits, or an enumeration's value. Null otherwise.</summary>
    public long? AsInt64() => (Unwrap() as PsPrimitive)?.Value switch
    {
        byte v => v,
        sbyte v => v,
        short v => v,
        ushort v => v,
        int v => v,
        uint v => v,
        long v => v,
        ulong v when v <= long.MaxValue => (long)v,
        _ => null,
    };

    /// <inheritdoc cref="AsInt64"/>
    public int? AsInt32() => AsInt64() is { } v and >= int.MinValue and <= int.MaxValue ? (int)v : null;

    /// <summary>The value as a Boolean, when it is one. Null otherwise.</summary>
    public bool? AsBoolean() => (Unwrap() as PsPrimitive)?.Value as bool?;

    /// <summary>The primitive or secure string that an object wraps, or the value itself.</summary>
    public PsValue Unwrap() => this is PsObject { BaseValue: { } value } ? value : this;

    /// <summary>
    /// The value as the .NET object closest to it: null, a primitive (see <see cref="PsPrimitive.Value"/>), a
    /// <see cref="PsSecureString"/>, or the <see cref="PsObject"/> itself.
    /// </summary>
    public object? ToClrValue() => Unwrap() is PsPrimitive primitive ? primitive.Value : Unwrap();

    /// <summary>
    /// The value of a .NET object of a known kind: null, primitives, dates, <see cref="Guid"/>, <see cref="Uri"/>,
    /// <see cref="Version"/>, byte arrays, <see cref="SecureString"/>, <see cref="NetworkCredential"/>, enumerations,
    /// dictionaries, sequences, and <see cref="PsValue"/> itself. Nothing is found by reflection.
    /// </summary>
    /// <exception cref="NotSupportedException">The object is of another type.</exception>
    public static PsValue From(object? value) => value switch
    {
        null => Null,
        PsValue v => v,
        string v => v,
        bool v => v,
        char v => v,
        int v => v,
        long v => v,
        byte v => v,
        sbyte v => v,
        short v => v,
        ushort v => v,
        uint v => v,
        ulong v => v,
        double v => v,
        float v => v,
        decimal v => v,
        DateTime v => v,
        DateTimeOffset v => v,
        TimeSpan v => v,
        Guid v => v,
        Uri v => v,
        Version v => v,
        byte[] v => v,
        SecureString v => PsSecureString.From(v),
        NetworkCredential v => PsCredential.From(v).ToValue(),
        Enum v => Convert.ToInt32(v, System.Globalization.CultureInfo.InvariantCulture),
        IDictionary v => PsDictionary.From(v),
        IEnumerable v => PsCollection.From(v),
        _ => throw new NotSupportedException($"a {value.GetType()} has no CLIXML form: make a PsObject of it"),
    };

    /// <summary>
    /// Whether two values have the same content, whatever the order of the properties and of the dictionary entries. It
    /// takes shared and cyclic references. Null equals only null.
    /// </summary>
    public static bool DeepEquals(PsValue? left, PsValue? right) =>
        DeepComparer.Equals(left, right, new HashSet<(PsObject, PsObject)>());

    public static implicit operator PsValue(string? value) =>
        value is null ? Null : new PsPrimitive(PsPrimitiveKind.String, value);

    public static implicit operator PsValue(bool value) => new PsPrimitive(PsPrimitiveKind.Boolean, value);

    public static implicit operator PsValue(char value) => new PsPrimitive(PsPrimitiveKind.Char, value);

    public static implicit operator PsValue(byte value) => new PsPrimitive(PsPrimitiveKind.Byte, value);

    public static implicit operator PsValue(sbyte value) => new PsPrimitive(PsPrimitiveKind.SByte, value);

    public static implicit operator PsValue(short value) => new PsPrimitive(PsPrimitiveKind.Int16, value);

    public static implicit operator PsValue(ushort value) => new PsPrimitive(PsPrimitiveKind.UInt16, value);

    public static implicit operator PsValue(int value) => new PsPrimitive(PsPrimitiveKind.Int32, value);

    public static implicit operator PsValue(uint value) => new PsPrimitive(PsPrimitiveKind.UInt32, value);

    public static implicit operator PsValue(long value) => new PsPrimitive(PsPrimitiveKind.Int64, value);

    public static implicit operator PsValue(ulong value) => new PsPrimitive(PsPrimitiveKind.UInt64, value);

    public static implicit operator PsValue(float value) => PsPrimitive.Lexical(PsPrimitiveKind.Single, value);

    public static implicit operator PsValue(double value) => PsPrimitive.Lexical(PsPrimitiveKind.Double, value);

    public static implicit operator PsValue(decimal value) => PsPrimitive.Lexical(PsPrimitiveKind.Decimal, value);

    public static implicit operator PsValue(DateTime value) => PsPrimitive.Lexical(PsPrimitiveKind.DateTime, value);

    public static implicit operator PsValue(DateTimeOffset value) =>
        PsPrimitive.Lexical(PsPrimitiveKind.DateTime, value);

    public static implicit operator PsValue(TimeSpan value) => PsPrimitive.Lexical(PsPrimitiveKind.TimeSpan, value);

    public static implicit operator PsValue(Guid value) => PsPrimitive.Lexical(PsPrimitiveKind.Guid, value);

    public static implicit operator PsValue(Uri value) => PsPrimitive.Lexical(PsPrimitiveKind.Uri, value);

    public static implicit operator PsValue(Version value) => PsPrimitive.Lexical(PsPrimitiveKind.Version, value);

    public static implicit operator PsValue(byte[] value) => new PsPrimitive(PsPrimitiveKind.Bytes, value);
}
