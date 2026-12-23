using Devolutions.IronMeta.Core;

namespace Devolutions.IronWmi.Wmio;

/// <summary>The base type of a CIM value ([MS-WMIO] 2.2.82, <c>CimBaseType</c>).</summary>
public enum CimBaseType : byte
{
    Sint8 = 16,
    Uint8 = 17,
    Sint16 = 2,
    Uint16 = 18,
    Sint32 = 3,
    Uint32 = 19,
    Sint64 = 20,
    Uint64 = 21,
    Real32 = 4,
    Real64 = 5,
    Boolean = 11,
    String = 8,
    DateTime = 101,
    Reference = 102,
    Char16 = 103,
    Object = 13,
}

/// <summary>Operations on <see cref="CimBaseType"/>.</summary>
public static class CimBaseTypes
{
    /// <summary>Returns the base type of the given low octet of a <c>CimType</c>, if known.</summary>
    public static CimBaseType? FromByte(byte value) => value switch
    {
        16 or 17 or 2 or 18 or 3 or 19 or 20 or 21 or 4 or 5 or 11 or 8 or 101 or 102 or 103 or 13 => (CimBaseType)value,
        _ => null,
    };

    /// <summary>
    /// Size, in octets, of a value of this type in a ValueTable, a qualifier or an Encoded-Array. Strings, date-times,
    /// references and objects are stored as a 32-bit <c>HeapRef</c>.
    /// </summary>
    public static int InlineSize(this CimBaseType type) => type switch
    {
        CimBaseType.Sint8 or CimBaseType.Uint8 => 1,
        CimBaseType.Sint16 or CimBaseType.Uint16 or CimBaseType.Boolean or CimBaseType.Char16 => 2,
        CimBaseType.Sint64 or CimBaseType.Uint64 or CimBaseType.Real64 => 8,
        _ => 4,
    };
}

/// <summary>A CIM type: a base type, optionally an array of it ([MS-WMIO] 2.2.82).</summary>
/// <param name="Base">The base type.</param>
/// <param name="IsArray">Whether this is an array of <paramref name="Base"/>.</param>
public readonly record struct CimType(CimBaseType Base, bool IsArray)
{
    /// <summary><c>CimArrayFlag</c> (0x2000).</summary>
    public const uint ArrayFlag = 0x2000;

    /// <summary>The <c>Inherited</c> bit of a <c>PropertyType</c> (0x4000, [MS-WMIO] 2.2.32).</summary>
    public const uint InheritedFlag = 0x4000;

    public static CimType Scalar(CimBaseType type) => new(type, false);

    public static CimType ArrayOf(CimBaseType type) => new(type, true);

    public static implicit operator CimType(CimBaseType type) => Scalar(type);

    /// <summary>Decodes a 32-bit <c>CimType</c>; the <c>Inherited</c> bit and the upper 16 bits are ignored.</summary>
    /// <exception cref="DecodeException">The base type is unknown.</exception>
    public static CimType FromUInt32(string context, uint value)
    {
        var type = CimBaseTypes.FromByte((byte)value)
            ?? throw DecodeException.InvalidField(context, "CimType", $"unknown CIM type 0x{value:x}");
        return new(type, (value & ArrayFlag) != 0);
    }

    /// <summary>The 32-bit wire value.</summary>
    public uint ToUInt32() => (uint)Base | (IsArray ? ArrayFlag : 0);

    /// <summary>Size, in octets, of a value of this type in a ValueTable or a qualifier (4 for arrays).</summary>
    public int InlineSize => IsArray ? 4 : Base.InlineSize();

    /// <summary>Whether the value of this type is stored in a heap and referenced by a <c>HeapRef</c>.</summary>
    public bool IsHeapRef =>
        IsArray || Base is CimBaseType.String or CimBaseType.DateTime or CimBaseType.Reference or CimBaseType.Object;
}

/// <summary>
/// A CIM value. Date-times and references are strings with their own variants, so that the <see cref="CimType"/> of a
/// value is implied; date-time strings use the DMTF format ([MS-WMIO] 2.3.1) and references are object paths
/// ([MS-WMIO] 2.3.2).
/// </summary>
public abstract record CimValue
{
    private CimValue()
    {
    }

    public sealed record Sint8(sbyte Value) : CimValue;

    public sealed record Uint8(byte Value) : CimValue;

    public sealed record Sint16(short Value) : CimValue;

    public sealed record Uint16(ushort Value) : CimValue;

    public sealed record Sint32(int Value) : CimValue;

    public sealed record Uint32(uint Value) : CimValue;

    public sealed record Sint64(long Value) : CimValue;

    public sealed record Uint64(ulong Value) : CimValue;

    public sealed record Real32(float Value) : CimValue;

    public sealed record Real64(double Value) : CimValue;

    public sealed record Boolean(bool Value) : CimValue;

    public sealed record String(string Value) : CimValue;

    public sealed record DateTime(string Value) : CimValue;

    public sealed record Reference(string Value) : CimValue;

    public sealed record Char16(ushort Value) : CimValue;

    /// <summary>An embedded class or instance.</summary>
    public sealed record Object(ObjectBlock Value) : CimValue;

    /// <summary>
    /// An element without value of an array of strings, date-times, references or objects: the other types have none. A
    /// property without value is a null reference instead. Windows refuses an object with one: its own clients send an empty
    /// string instead.
    /// </summary>
    public sealed record Null : CimValue
    {
        private Null()
        {
        }

        public static Null Instance { get; } = new();
    }

    /// <summary>
    /// An array; every element has the base type of the array type, or is <see cref="Null"/>. Equality compares the elements.
    /// </summary>
    public sealed record Array(IReadOnlyList<CimValue> Items) : CimValue
    {
        /// <summary>
        /// The type of the elements, when the definition of the property or of the parameter told it: that of an array that is
        /// empty. Not compared.
        /// </summary>
        public CimBaseType? ElementType { get; init; }

        public bool Equals(Array? other) =>
            other is not null && Wire.SequenceEqual(Items, other.Items);

        public override int GetHashCode() => Items.Count;
    }

    /// <summary>The base type of a scalar value; <c>null</c> for an array or a <see cref="Null"/>.</summary>
    public CimBaseType? BaseType => this switch
    {
        Sint8 => CimBaseType.Sint8,
        Uint8 => CimBaseType.Uint8,
        Sint16 => CimBaseType.Sint16,
        Uint16 => CimBaseType.Uint16,
        Sint32 => CimBaseType.Sint32,
        Uint32 => CimBaseType.Uint32,
        Sint64 => CimBaseType.Sint64,
        Uint64 => CimBaseType.Uint64,
        Real32 => CimBaseType.Real32,
        Real64 => CimBaseType.Real64,
        Boolean => CimBaseType.Boolean,
        String => CimBaseType.String,
        DateTime => CimBaseType.DateTime,
        Reference => CimBaseType.Reference,
        Char16 => CimBaseType.Char16,
        Object => CimBaseType.Object,
        _ => null,
    };

    /// <summary>
    /// Converts the value to <paramref name="type"/>: a <c>String</c> to a date-time or reference, an integer to another
    /// integer type that holds it, element by element for arrays. On mismatch, returns <c>false</c> and the value
    /// unchanged.
    /// </summary>
    public bool TryConform(CimType type, out CimValue conformed)
    {
        conformed = this;
        if (type.IsArray)
        {
            if (this is not Array array)
            {
                return false;
            }

            var converted = new List<CimValue>(array.Items.Count);
            foreach (var item in array.Items)
            {
                if (item is Null && CimType.Scalar(type.Base).IsHeapRef)
                {
                    converted.Add(item);
                    continue;
                }

                if (!item.TryConform(CimType.Scalar(type.Base), out var element))
                {
                    return false;
                }

                converted.Add(element);
            }

            conformed = new Array(converted) { ElementType = type.Base };
            return true;
        }

        if (BaseType == type.Base)
        {
            return true;
        }

        switch (this, type.Base)
        {
            case (String s, CimBaseType.DateTime):
                conformed = new DateTime(s.Value);
                return true;
            case (String s, CimBaseType.Reference):
                conformed = new Reference(s.Value);
                return true;
        }

        var integer = AsInt128();
        if (integer is { } n && ConvertInteger(n, type.Base) is { } value)
        {
            conformed = value;
            return true;
        }

        return false;
    }

    private Int128? AsInt128() => this switch
    {
        Sint8 v => v.Value,
        Uint8 v => v.Value,
        Sint16 v => v.Value,
        Uint16 v => v.Value,
        Sint32 v => v.Value,
        Uint32 v => v.Value,
        Sint64 v => v.Value,
        Uint64 v => v.Value,
        _ => null,
    };

    /// <summary>Returns the value of an integer of any width, if it fits in a <c>long</c>.</summary>
    public long? AsInt64() =>
        AsInt128() is { } n && n >= long.MinValue && n <= long.MaxValue ? (long)n : null;

    /// <summary>Returns the value of an integer of any width, if it fits in a <c>ulong</c>.</summary>
    public ulong? AsUInt64() =>
        AsInt128() is { } n && n >= 0 && n <= ulong.MaxValue ? (ulong)n : null;

    /// <summary>Returns the string of a <c>String</c>, <c>DateTime</c> or <c>Reference</c> value.</summary>
    public string? AsString() => this switch
    {
        String s => s.Value,
        DateTime s => s.Value,
        Reference s => s.Value,
        _ => null,
    };

    private static CimValue? ConvertInteger(Int128 n, CimBaseType type) => type switch
    {
        CimBaseType.Sint8 when n >= sbyte.MinValue && n <= sbyte.MaxValue => new Sint8((sbyte)n),
        CimBaseType.Uint8 when n >= byte.MinValue && n <= byte.MaxValue => new Uint8((byte)n),
        CimBaseType.Sint16 when n >= short.MinValue && n <= short.MaxValue => new Sint16((short)n),
        CimBaseType.Uint16 when n >= ushort.MinValue && n <= ushort.MaxValue => new Uint16((ushort)n),
        CimBaseType.Sint32 when n >= int.MinValue && n <= int.MaxValue => new Sint32((int)n),
        CimBaseType.Uint32 when n >= uint.MinValue && n <= uint.MaxValue => new Uint32((uint)n),
        CimBaseType.Sint64 when n >= long.MinValue && n <= long.MaxValue => new Sint64((long)n),
        CimBaseType.Uint64 when n >= ulong.MinValue && n <= ulong.MaxValue => new Uint64((ulong)n),
        _ => null,
    };

    /// <summary>A deep copy: embedded objects are cloned.</summary>
    public CimValue DeepClone() => this switch
    {
        Object o => new Object(o.Value.Clone()),
        Array a => a with { Items = a.Items.Select(item => item.DeepClone()).ToList() },
        _ => this,
    };
}

/// <summary>Decoding and encoding of EncodedValue ([MS-WMIO] 2.2.71) and Encoded-Array ([MS-WMIO] 2.2.79).</summary>
internal static class Cim
{
    private const string Ctx = "EncodedValue";

    /// <summary>
    /// Decodes the EncodedValue of type <paramref name="type"/> at <paramref name="src"/>, resolving heap references in
    /// <paramref name="heap"/>. Returns <c>null</c> for a heap-referenced type whose <c>HeapRef</c> is NULL.
    /// </summary>
    public static CimValue? DecodeValue(CimType type, ref ReadCursor src, scoped HeapReader heap, int depth)
    {
        if (type.IsArray)
        {
            var heapRef = src.ReadUInt32();
            if (heapRef == Heap.NullRef)
            {
                return null;
            }

            var items = heap.CursorAt(Ctx, heapRef);
            long count = items.ReadUInt32();
            var elementSize = type.Base.InlineSize();
            if (count * elementSize > items.Length)
            {
                throw DecodeException.InvalidField(Ctx, "ArrayCount", $"{count} elements do not fit in the heap");
            }

            // References can share one array: count each.
            heap.Budget.Spend(Ctx, count * Math.Max(elementSize, 4));
            var values = new List<CimValue>((int)count);
            for (var i = 0L; i < count; i++)
            {
                var value = DecodeValue(CimType.Scalar(type.Base), ref items, heap, depth)
                    ?? CimValue.Null.Instance;
                values.Add(value);
            }

            return new CimValue.Array(values) { ElementType = type.Base };
        }

        switch (type.Base)
        {
            case CimBaseType.Sint8: return new CimValue.Sint8(src.ReadSByte());
            case CimBaseType.Uint8: return new CimValue.Uint8(src.ReadByte());
            case CimBaseType.Sint16: return new CimValue.Sint16(src.ReadInt16());
            case CimBaseType.Uint16: return new CimValue.Uint16(src.ReadUInt16());
            case CimBaseType.Sint32: return new CimValue.Sint32(src.ReadInt32());
            case CimBaseType.Uint32: return new CimValue.Uint32(src.ReadUInt32());
            case CimBaseType.Sint64: return new CimValue.Sint64(src.ReadInt64());
            case CimBaseType.Uint64: return new CimValue.Uint64(src.ReadUInt64());
            case CimBaseType.Real32: return new CimValue.Real32(src.ReadSingle());
            case CimBaseType.Real64: return new CimValue.Real64(src.ReadDouble());
            case CimBaseType.Boolean: return new CimValue.Boolean(src.ReadUInt16() != 0);
            case CimBaseType.Char16: return new CimValue.Char16(src.ReadUInt16());
            case CimBaseType.String or CimBaseType.DateTime or CimBaseType.Reference:
                var s = heap.String(Ctx, src.ReadUInt32());
                return s is null
                    ? null
                    : type.Base switch
                    {
                        CimBaseType.String => new CimValue.String(s),
                        CimBaseType.DateTime => new CimValue.DateTime(s),
                        _ => new CimValue.Reference(s),
                    };
            default:
                var objectRef = src.ReadUInt32();
                if (objectRef == Heap.NullRef)
                {
                    return null;
                }

                var cursor = heap.CursorAt(Ctx, objectRef);
                return new CimValue.Object(ObjectBlock.DecodeEmbedded(ref cursor, depth, heap.Budget));
        }
    }

    /// <summary>
    /// Writes the inline part of <paramref name="value"/> (of type <paramref name="type"/>) to <paramref name="dst"/>,
    /// and its heap part to <paramref name="heap"/>.
    /// </summary>
    public static void EncodeValue(CimType type, CimValue value, HeapBuilder heap, WireWriter dst)
    {
        if (type.IsArray)
        {
            if (value is not CimValue.Array array)
            {
                throw Mismatch(type, value);
            }

            var element = CimType.Scalar(type.Base);
            var size = 4 + ((long)array.Items.Count * type.Base.InlineSize());
            var offset = heap.Reserve(size);
            var block = new WireWriter((int)size);
            block.WriteUInt32LittleEndian(Wire.U32Field(Ctx, "ArrayCount", array.Items.Count));
            foreach (var item in array.Items)
            {
                if (item is CimValue.Null && element.IsHeapRef)
                {
                    block.WriteUInt32LittleEndian(Heap.NullRef);
                }
                else
                {
                    EncodeValue(element, item, heap, block);
                }
            }

            heap.Patch(offset, block.WrittenSpan);
            dst.WriteUInt32LittleEndian(offset);
            return;
        }

        switch (type.Base, value)
        {
            case (CimBaseType.Sint8, CimValue.Sint8 v): dst.WriteByte((byte)v.Value); break;
            case (CimBaseType.Uint8, CimValue.Uint8 v): dst.WriteByte(v.Value); break;
            case (CimBaseType.Sint16, CimValue.Sint16 v): dst.WriteInt16LittleEndian(v.Value); break;
            case (CimBaseType.Uint16, CimValue.Uint16 v): dst.WriteUInt16LittleEndian(v.Value); break;
            case (CimBaseType.Char16, CimValue.Char16 v): dst.WriteUInt16LittleEndian(v.Value); break;
            case (CimBaseType.Sint32, CimValue.Sint32 v): dst.WriteInt32LittleEndian(v.Value); break;
            case (CimBaseType.Uint32, CimValue.Uint32 v): dst.WriteUInt32LittleEndian(v.Value); break;
            case (CimBaseType.Sint64, CimValue.Sint64 v): dst.WriteInt64LittleEndian(v.Value); break;
            case (CimBaseType.Uint64, CimValue.Uint64 v): dst.WriteUInt64LittleEndian(v.Value); break;
            case (CimBaseType.Real32, CimValue.Real32 v): Wire.WriteSingle(dst, v.Value); break;
            case (CimBaseType.Real64, CimValue.Real64 v): Wire.WriteDouble(dst, v.Value); break;
            case (CimBaseType.Boolean, CimValue.Boolean v): dst.WriteUInt16LittleEndian(v.Value ? (ushort)0xFFFF : (ushort)0); break;
            case (CimBaseType.String, CimValue.String s): dst.WriteUInt32LittleEndian(heap.PushPlainString(s.Value)); break;
            case (CimBaseType.DateTime, CimValue.DateTime s): dst.WriteUInt32LittleEndian(heap.PushPlainString(s.Value)); break;
            case (CimBaseType.Reference, CimValue.Reference s): dst.WriteUInt32LittleEndian(heap.PushPlainString(s.Value)); break;
            case (CimBaseType.Object, CimValue.Object o):
                var bytes = o.Value.Encode();
                var block = new WireWriter(4 + bytes.Length);
                block.WriteUInt32LittleEndian(Wire.U32Field(Ctx, "ObjectEncodingLength", bytes.Length));
                block.WriteBytes(bytes);
                dst.WriteUInt32LittleEndian(heap.Push(block.WrittenSpan));
                break;
            default:
                throw Mismatch(type, value);
        }
    }

    private static EncodeException Mismatch(CimType type, CimValue value) =>
        new(Ctx, "value", $"value {value} does not match the CIM type 0x{type.ToUInt32():x}");

    /// <summary>Writes <see cref="CimType.InlineSize"/> octets of <paramref name="fill"/>: <c>NoValue</c> (0xFF) or zeroes.</summary>
    public static void EncodeAbsent(CimType type, byte fill, WireWriter dst)
    {
        for (var i = 0; i < type.InlineSize; i++)
        {
            dst.WriteByte(fill);
        }
    }
}
