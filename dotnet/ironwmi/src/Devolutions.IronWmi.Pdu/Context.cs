using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Dcom;

namespace Devolutions.IronWmi.Pdu;

/// <summary>
/// The value of a context property: a <c>VARIANT</c> of one of the types that [MS-WMI] 2.2.13.2 allows. <c>VT_UNKNOWN</c>, an
/// embedded object, is not supported.
/// </summary>
public abstract record ContextValue
{
    private const ushort VtNull = 1;
    private const ushort VtI2 = 2;
    private const ushort VtI4 = 3;
    private const ushort VtR4 = 4;
    private const ushort VtR8 = 5;
    private const ushort VtBstr = 8;
    private const ushort VtBool = 11;
    private const ushort VtI1 = 16;
    private const ushort VtUI1 = 17;
    private const ushort VtUI2 = 18;
    private const ushort VtUI4 = 19;
    private const ushort VtArray = 0x2000;

    private ContextValue()
    {
    }

    public sealed record Null : ContextValue;

    public sealed record I1(sbyte Value) : ContextValue;

    public sealed record UI1(byte Value) : ContextValue;

    public sealed record I2(short Value) : ContextValue;

    public sealed record UI2(ushort Value) : ContextValue;

    public sealed record Bool(bool Value) : ContextValue;

    public sealed record I4(int Value) : ContextValue;

    public sealed record UI4(uint Value) : ContextValue;

    public sealed record R4(float Value) : ContextValue;

    public sealed record R8(double Value) : ContextValue;

    public sealed record Bstr(string Value) : ContextValue;

    /// <summary>An array of values of one type, neither empty nor nested.</summary>
    public sealed record Array(IReadOnlyList<ContextValue> Items) : ContextValue
    {
        public bool Equals(Array? other) => other is not null && Items.SequenceEqual(other.Items);

        public override int GetHashCode() => Items.Count;
    }

    /// <summary>An array of strings, such as the <c>LocalPort</c> of a new <c>MSFT_NetFirewallRule</c>.</summary>
    public static ContextValue Strings(params IEnumerable<string> values) =>
        new Array([.. values.Select(value => new Bstr(value))]);

    /// <summary>The value as text, an array as its items between commas; empty for <see cref="Null"/>.</summary>
    public string ToText() => this switch
    {
        I1 v => v.Value.ToString(System.Globalization.CultureInfo.InvariantCulture),
        UI1 v => v.Value.ToString(System.Globalization.CultureInfo.InvariantCulture),
        I2 v => v.Value.ToString(System.Globalization.CultureInfo.InvariantCulture),
        UI2 v => v.Value.ToString(System.Globalization.CultureInfo.InvariantCulture),
        Bool v => v.Value ? "true" : "false",
        I4 v => v.Value.ToString(System.Globalization.CultureInfo.InvariantCulture),
        UI4 v => v.Value.ToString(System.Globalization.CultureInfo.InvariantCulture),
        R4 v => v.Value.ToString(System.Globalization.CultureInfo.InvariantCulture),
        R8 v => v.Value.ToString(System.Globalization.CultureInfo.InvariantCulture),
        Bstr v => v.Value,
        Array v => string.Join(',', v.Items.Select(item => item.ToText())),
        _ => "",
    };

    internal void Encode(WireWriter dst)
    {
        var type = VariantType();
        dst.WriteUInt16LittleEndian(type);
        if (this is Array array)
        {
            dst.WriteUInt32LittleEndian((uint)array.Items.Count);
            dst.WriteUInt32LittleEndian((uint)ElementSize((ushort)(type & ~VtArray)));
            foreach (var item in array.Items)
            {
                item.EncodeScalar(dst, isPacked: true);
            }
        }
        else
        {
            EncodeScalar(dst, isPacked: false);
        }
    }

    internal static ContextValue Decode(ref WireReader src)
    {
        var type = src.ReadUInt16LittleEndian();
        if ((type & VtArray) == 0)
        {
            return DecodeScalar(type, ref src, isPacked: false);
        }

        var count = src.ReadUInt32LittleEndian();
        _ = src.ReadUInt32LittleEndian();

        // Every element takes bytes (a string at least its length), so what is left bounds the count. An array of VT_NULL, which
        // would take none, is refused.
        var element = (ushort)(type & ~VtArray);
        var size = ElementSize(element);
        if (size == 0 || (ulong)count * (ulong)size > (ulong)src.Remaining)
        {
            throw new WireFormatException(
                $"IWbemContextBuffer: {count} elements of type 0x{element:x4} do not fit in the buffer");
        }

        var items = new ContextValue[count];
        for (var i = 0; i < items.Length; i++)
        {
            items[i] = DecodeScalar(element, ref src, isPacked: true);
        }

        return new Array(items);
    }

    private ushort VariantType() => this switch
    {
        Null => VtNull,
        I1 => VtI1,
        UI1 => VtUI1,
        I2 => VtI2,
        UI2 => VtUI2,
        Bool => VtBool,
        I4 => VtI4,
        UI4 => VtUI4,
        R4 => VtR4,
        R8 => VtR8,
        Bstr => VtBstr,
        Array array => ArrayType(array),
        _ => throw new InvalidOperationException(),
    };

    private static ushort ArrayType(Array array)
    {
        var type = array.Items is [var first, ..]
            ? first.VariantType()
            : throw new ArgumentException("an array of a WMI context cannot be empty");
        if (type == VtNull || (type & VtArray) != 0 || array.Items.Any(item => item.VariantType() != type))
        {
            throw new ArgumentException("an array of a WMI context holds values of one type, not null nor nested");
        }

        return (ushort)(type | VtArray);
    }

    private static int ElementSize(ushort type) => type switch
    {
        VtNull => 0,
        VtI1 or VtUI1 => 1,
        VtI2 or VtUI2 or VtBool => 2,
        VtI4 or VtUI4 or VtBstr => 4,
        _ => 8,
    };

    /// <summary>Writes the value in 8 bytes; packed, in those of its type, except for <c>VT_R4</c>.</summary>
    private void EncodeScalar(WireWriter dst, bool isPacked)
    {
        var start = dst.Length;
        switch (this)
        {
            case Null:
                return;
            case Bstr v:
                WbemContext.WriteString(dst, v.Value);
                return;
            case I1 v:
                dst.WriteByte((byte)v.Value);
                break;
            case UI1 v:
                dst.WriteByte(v.Value);
                break;
            case I2 v:
                dst.WriteInt16LittleEndian(v.Value);
                break;
            case UI2 v:
                dst.WriteUInt16LittleEndian(v.Value);
                break;
            case Bool v:
                dst.WriteUInt16LittleEndian(v.Value ? (ushort)0xFFFF : (ushort)0);
                break;
            case I4 v:
                dst.WriteInt32LittleEndian(v.Value);
                break;
            case UI4 v:
                dst.WriteUInt32LittleEndian(v.Value);
                break;
            case R4 v:
                dst.WriteUInt32LittleEndian(BitConverter.SingleToUInt32Bits(v.Value));
                break;
            case R8 v:
                dst.WriteUInt64LittleEndian(BitConverter.DoubleToUInt64Bits(v.Value));
                break;
        }

        if (!isPacked || this is R4)
        {
            dst.WriteZeros(8 - (dst.Length - start));
        }
    }

    private static ContextValue DecodeScalar(ushort type, ref WireReader src, bool isPacked)
    {
        switch (type)
        {
            case VtNull:
                return new Null();
            case VtBstr:
                return new Bstr(WbemContext.ReadString(ref src));
        }

        var value = new WireReader(src.ReadBytes(isPacked ? ElementSize(type) : 8));
        return type switch
        {
            VtI1 => new I1((sbyte)value.ReadByte()),
            VtUI1 => new UI1(value.ReadByte()),
            VtI2 => new I2(value.ReadInt16LittleEndian()),
            VtUI2 => new UI2(value.ReadUInt16LittleEndian()),
            VtBool => new Bool(value.ReadUInt16LittleEndian() != 0),
            VtI4 => new I4(value.ReadInt32LittleEndian()),
            VtUI4 => new UI4(value.ReadUInt32LittleEndian()),
            VtR4 => new R4(BitConverter.UInt32BitsToSingle(value.ReadUInt32LittleEndian())),
            VtR8 => new R8(BitConverter.UInt64BitsToDouble(value.ReadUInt64LittleEndian())),
            _ => throw new WireFormatException($"IWbemContextBuffer: unsupported property type 0x{type:x4}"),
        };
    }
}

/// <summary>
/// An <c>IWbemContext</c>: named properties sent with a call, such as <c>__ProviderArchitecture</c>
/// (<see cref="ContextValue.I4"/> 32 or 64) and <c>__RequiredArchitecture</c> (<see cref="ContextValue.Bool"/>), or those of
/// a provider. It is custom-marshaled as an IWbemContextBuffer ([MS-WMI] 2.2.13).
/// </summary>
public sealed class WbemContext
{
    private static readonly UnicodeEncoding Utf16 = new(bigEndian: false, byteOrderMark: false, throwOnInvalidBytes: true);

    private readonly List<(string Name, ContextValue Value)> _properties = [];

    public WbemContext()
        : this(Guid.NewGuid())
    {
    }

    /// <param name="id">The GUID of the buffer.</param>
    public WbemContext(Guid id) => Id = id;

    public Guid Id { get; }

    /// <summary>The properties, in the order in which they are sent.</summary>
    public IReadOnlyList<(string Name, ContextValue Value)> Properties => _properties;

    /// <summary>
    /// A context that asks for the 32-bit or 64-bit providers of a 64-bit server, for the 32-bit view of the registry, say.
    /// </summary>
    /// <param name="bits">32 or 64.</param>
    /// <param name="isRequired">Whether the call fails when there is no such provider, instead of using the other one.</param>
    public static WbemContext ForArchitecture(int bits, bool isRequired = true)
    {
        if (bits is not (32 or 64))
        {
            throw new ArgumentOutOfRangeException(nameof(bits), bits, "32 or 64");
        }

        return new WbemContext()
            .Set("__ProviderArchitecture", new ContextValue.I4(bits))
            .Set("__RequiredArchitecture", new ContextValue.Bool(isRequired));
    }

    /// <summary>Adds or replaces a property (names are compared without case) and returns this context.</summary>
    public WbemContext Set(string name, ContextValue value)
    {
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(value);
        var index = IndexOf(name);
        if (index < 0)
        {
            _properties.Add((name, value));
        }
        else
        {
            _properties[index] = (_properties[index].Name, value);
        }

        return this;
    }

    /// <summary>The value of a property (names are compared without case); null when there is none.</summary>
    public ContextValue? Get(string name) => IndexOf(name) is >= 0 and var index ? _properties[index].Value : null;

    /// <summary>The IWbemContextBuffer.</summary>
    /// <exception cref="ArgumentException">An array is empty, nested, or of several types.</exception>
    public byte[] Encode()
    {
        var dst = new WireWriter();
        dst.WriteUInt32LittleEndian(1);
        dst.WriteGuid(Id);
        dst.WriteUInt32LittleEndian((uint)_properties.Count);
        foreach (var (name, value) in _properties)
        {
            WriteString(dst, name);
            dst.WriteUInt32LittleEndian(0);
            value.Encode(dst);
        }

        return dst.ToArray();
    }

    public static WbemContext Decode(ReadOnlySpan<byte> buffer)
    {
        var src = new WireReader(buffer);
        var guids = src.ReadUInt32LittleEndian();
        if (guids != 1)
        {
            throw new WireFormatException($"IWbemContextBuffer: {guids} GUIDs instead of 1");
        }

        var context = new WbemContext(src.ReadGuid());
        for (var count = src.ReadUInt32LittleEndian(); count > 0; count--)
        {
            var name = ReadString(ref src);
            _ = src.ReadUInt32LittleEndian();
            context._properties.Add((name, ContextValue.Decode(ref src)));
        }

        return context;
    }

    /// <summary>The context as a call carries it: a custom-marshaled <c>IWbemContext</c> reference.</summary>
    public MInterfacePointer ToInterface() =>
        new(new ObjRef.Custom(WmiId.IidWbemContext, WmiId.ClsidWbemContextUnmarshaler, Encode()));

    /// <summary>Decodes a custom-marshaled <c>IWbemContext</c> reference.</summary>
    public static WbemContext FromInterface(MInterfacePointer pointer)
    {
        ArgumentNullException.ThrowIfNull(pointer);
        return pointer.ToObjRef() is ObjRef.Custom custom
            ? Decode(custom.Data)
            : throw new WireFormatException("the IWbemContext is not custom-marshaled");
    }

    /// <summary>The names only: the values may be secrets of a provider.</summary>
    public override string ToString() => $"WbemContext {{ {string.Join(", ", _properties.Select(p => p.Name))} }}";

    internal static void WriteString(WireWriter dst, string value)
    {
        dst.WriteUInt32LittleEndian((uint)value.Length);
        foreach (var c in value)
        {
            dst.WriteUInt16LittleEndian(c);
        }
    }

    internal static string ReadString(ref WireReader src)
    {
        var length = src.ReadUInt32LittleEndian();
        if (length > (uint)src.Remaining / 2)
        {
            throw new WireFormatException($"IWbemContextString: {length} characters do not fit in the buffer");
        }

        try
        {
            return Utf16.GetString(src.ReadBytes((int)length * 2));
        }
        catch (DecoderFallbackException e)
        {
            throw new WireFormatException("IWbemContextString: invalid UTF-16", e);
        }
    }

    private int IndexOf(string name) =>
        _properties.FindIndex(p => string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase));
}
