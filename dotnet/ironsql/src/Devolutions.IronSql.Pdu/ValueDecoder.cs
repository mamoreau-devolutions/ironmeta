using System.Buffers.Binary;
using System.Text;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSql.Pdu;

/// <summary>Reads values (TYPE_VARBYTE, [MS-TDS] 2.2.5.2.3).</summary>
public static class ValueDecoder
{
    internal const ulong PlpNull = ulong.MaxValue;
    internal const ulong PlpUnknownLength = ulong.MaxValue - 1;
    internal const byte VectorLayoutFormat = 0xA9;
    internal const byte VectorLayoutVersion = 0x01;

    private const string Name = "TYPE_VARBYTE";

    /// <summary>
    /// Reads a value of type <paramref name="info"/>. In rows, text, ntext and image values carry a
    /// <paramref name="textPointer"/>; in RETURNVALUE tokens and RPC parameters they do not.
    /// </summary>
    public static SqlValue Decode(ref TdsReader reader, TypeInfo info, bool textPointer)
    {
        switch (info.Length.Kind)
        {
            case LengthKind.Fixed:
                return DecodeRaw(info, reader.ReadBytes(info.Length.Value));
            case LengthKind.Byte or LengthKind.Scaled:
                int byteLength = reader.ReadByte();
                return byteLength == 0 ? SqlValue.Null : DecodeRaw(info, reader.ReadBytes(byteLength));
            case LengthKind.UShort:
                int shortLength = reader.ReadUInt16();
                return shortLength == 0xFFFF ? SqlValue.Null : DecodeRaw(info, reader.ReadBytes(shortLength));
            case LengthKind.Long when info.Type == DataType.SsVariant:
                var variantLength = reader.ReadUInt32();
                return variantLength == 0 ? SqlValue.Null : DecodeVariant(reader.ReadBytes(variantLength));
            case LengthKind.Long:
                if (textPointer)
                {
                    int pointerLength = reader.ReadByte();
                    if (pointerLength == 0)
                    {
                        return SqlValue.Null;
                    }

                    // The text pointer, then an 8-byte timestamp.
                    reader.Skip(pointerLength + 8);
                }

                var length = reader.ReadUInt32();
                return length == uint.MaxValue ? SqlValue.Null : DecodeRaw(info, reader.ReadBytes(length));
            default:
                return DecodePlp(ref reader, info);
        }
    }

    /// <summary>Reads a <c>PLP_BODY</c>; null for <c>PLP_NULL</c>.</summary>
    public static byte[]? ReadPlp(ref TdsReader reader)
    {
        var total = reader.ReadUInt64();
        if (total == PlpNull)
        {
            return null;
        }

        // Adds the chunks up before allocating anything: the total is only what the peer says.
        var chunks = reader;
        long size = 0;
        while (chunks.ReadUInt32() is not 0 and var chunk)
        {
            chunks.ReadBytes(chunk);
            size += chunk;
        }

        var value = new byte[size];
        var position = 0;
        while (reader.ReadUInt32() is not 0 and var chunk)
        {
            reader.ReadBytes(chunk).CopyTo(value.AsSpan(position));
            position += (int)chunk;
        }

        return value;
    }

    /// <summary>The value of the bytes of a non-null value, without a length or PLP chunks.</summary>
    public static SqlValue DecodeRaw(TypeInfo info, ReadOnlySpan<byte> data)
    {
        var length = data.Length;
        switch (info.Type)
        {
            case DataType.Null:
                return SqlValue.Null;
            case DataType.Bit or DataType.BitN:
                Expect(info, length, 1);
                return SqlValue.Bit(data[0] != 0);
            case DataType.Int1:
                Expect(info, length, 1);
                return SqlValue.TinyInt(data[0]);
            case DataType.Int2 or DataType.Int4 or DataType.Int8 or DataType.IntN:
                return length switch
                {
                    1 => SqlValue.TinyInt(data[0]),
                    2 => SqlValue.SmallInt(BinaryPrimitives.ReadInt16LittleEndian(data)),
                    4 => SqlValue.Int(BinaryPrimitives.ReadInt32LittleEndian(data)),
                    8 => SqlValue.BigInt(BinaryPrimitives.ReadInt64LittleEndian(data)),
                    _ => throw InvalidLength(info.Type, length),
                };
            case DataType.Flt4 or DataType.Flt8 or DataType.FltN:
                return length switch
                {
                    4 => SqlValue.Real(BinaryPrimitives.ReadSingleLittleEndian(data)),
                    8 => SqlValue.Float(BinaryPrimitives.ReadDoubleLittleEndian(data)),
                    _ => throw InvalidLength(info.Type, length),
                };
            case DataType.Money or DataType.Money4 or DataType.MoneyN:
                return length switch
                {
                    4 => SqlValue.SmallMoney(new TdsMoney(BinaryPrimitives.ReadInt32LittleEndian(data))),
                    8 => SqlValue.Money(new TdsMoney(ReadMoney(data))),
                    _ => throw InvalidLength(info.Type, length),
                };
            case DataType.DateTime or DataType.DateTim4 or DataType.DateTimN:
                return length switch
                {
                    4 => SqlValue.SmallDateTime(new TdsSmallDateTime(
                        BinaryPrimitives.ReadUInt16LittleEndian(data),
                        BinaryPrimitives.ReadUInt16LittleEndian(data[2..]))),
                    8 => SqlValue.DateTime(new TdsDateTime(
                        BinaryPrimitives.ReadInt32LittleEndian(data),
                        BinaryPrimitives.ReadUInt32LittleEndian(data[4..]))),
                    _ => throw InvalidLength(info.Type, length),
                };
            case DataType.Guid:
                Expect(info, length, 16);
                return SqlValue.Guid(new Guid(data));
            case DataType.Decimal or DataType.Numeric or DataType.DecimalN or DataType.NumericN:
                return SqlValue.Decimal(DecodeDecimal(info, data));
            case DataType.DateN:
                Expect(info, length, 3);
                return SqlValue.Date(DecodeDate(data));
            case DataType.TimeN:
                Expect(info, length, TdsTime.WireSize(info.Scale));
                return SqlValue.Time(DecodeTime(data, info.Scale));
            case DataType.DateTime2N:
                return SqlValue.DateTime2(DecodeDateTime2(data, info.Scale));
            case DataType.DateTimeOffsetN when length >= 2:
                return SqlValue.DateTimeOffset(new TdsDateTimeOffset(
                    DecodeDateTime2(data[..^2], info.Scale),
                    BinaryPrimitives.ReadInt16LittleEndian(data[^2..])));
            case DataType.Char or DataType.VarChar or DataType.BigChar or DataType.BigVarChar or DataType.Text:
                return SqlValue.String((info.Collation ?? Collation.Default).DecodeText(data));
            case DataType.NChar or DataType.NVarChar or DataType.NText:
                return SqlValue.String(TdsStrings.DecodeUtf16(data));
            case DataType.Binary or DataType.VarBinary or DataType.BigBinary or DataType.BigVarBinary or DataType.Image:
                return SqlValue.Binary(data.ToArray());
            case DataType.Xml:
                return SqlValue.Xml(TdsStrings.DecodeUtf16(data));
            case DataType.Json:
                return SqlValue.Json(Encoding.UTF8.GetString(data));
            case DataType.Udt:
                return SqlValue.Udt(data.ToArray());
            case DataType.SsVariant:
                return DecodeVariant(data);
            case DataType.Vector:
                return SqlValue.Vector(DecodeVector(data));
            default:
                throw InvalidLength(info.Type, length);
        }
    }

    /// <summary>
    /// Finds the end of a value without decoding it. Returns false when it is beyond <paramref name="data"/>;
    /// <paramref name="position"/> is then how much data is needed to go further.
    /// </summary>
    internal static bool TrySkip(ReadOnlySpan<byte> data, ref long position, TypeInfo info)
    {
        switch (info.Length.Kind)
        {
            case LengthKind.Fixed:
                return Advance(data, ref position, info.Length.Value);
            case LengthKind.Byte or LengthKind.Scaled:
                return TryTake(data, ref position, 1, out var start) && Advance(data, ref position, data[start]);
            case LengthKind.UShort:
                if (!TryTake(data, ref position, 2, out start))
                {
                    return false;
                }

                int shortLength = BinaryPrimitives.ReadUInt16LittleEndian(data[start..]);
                return shortLength == 0xFFFF || Advance(data, ref position, shortLength);
            case LengthKind.Long:
                if (info.Type != DataType.SsVariant)
                {
                    if (!TryTake(data, ref position, 1, out start))
                    {
                        return false;
                    }

                    if (data[start] == 0)
                    {
                        return true;
                    }

                    if (!Advance(data, ref position, data[start] + 8))
                    {
                        return false;
                    }
                }

                if (!TryTake(data, ref position, 4, out start))
                {
                    return false;
                }

                var length = BinaryPrimitives.ReadUInt32LittleEndian(data[start..]);
                return length == uint.MaxValue || Advance(data, ref position, length);
            default:
                if (!TryTake(data, ref position, 8, out start))
                {
                    return false;
                }

                if (BinaryPrimitives.ReadUInt64LittleEndian(data[start..]) == PlpNull)
                {
                    return true;
                }

                while (true)
                {
                    if (!TryTake(data, ref position, 4, out start))
                    {
                        return false;
                    }

                    var chunk = BinaryPrimitives.ReadUInt32LittleEndian(data[start..]);
                    if (chunk == 0)
                    {
                        return true;
                    }

                    if (!Advance(data, ref position, chunk))
                    {
                        return false;
                    }
                }
        }
    }

    internal static bool Advance(ReadOnlySpan<byte> data, ref long position, long count)
    {
        position += count;
        return position <= data.Length;
    }

    internal static long ReadMoney(ReadOnlySpan<byte> data) =>
        ((long)BinaryPrimitives.ReadInt32LittleEndian(data) << 32) | BinaryPrimitives.ReadUInt32LittleEndian(data[4..]);

    internal static TdsDateTime2 DecodeDateTime2(ReadOnlySpan<byte> data, byte scale)
    {
        var timeSize = TdsTime.WireSize(scale);
        return data.Length >= timeSize + 3
            ? new TdsDateTime2(DecodeDate(data[timeSize..]), DecodeTime(data[..timeSize], scale))
            : throw InvalidLength(DataType.DateTime2N, data.Length);
    }

    private static bool TryTake(ReadOnlySpan<byte> data, ref long position, int count, out int start)
    {
        start = (int)position;
        return Advance(data, ref position, count);
    }

    private static SqlValue DecodePlp(ref TdsReader reader, TypeInfo info)
    {
        // The usual case of one chunk needs no copy.
        var ahead = reader;
        if (ahead.ReadUInt64() is not PlpNull
            && ahead.ReadUInt32() is not 0 and var chunk
            && ahead.ReadBytes(chunk) is var data
            && ahead.ReadUInt32() == 0)
        {
            reader = ahead;
            return DecodeRaw(info, data);
        }

        return ReadPlp(ref reader) is { } value ? DecodeRaw(info, value) : SqlValue.Null;
    }

    private static TdsDecimal DecodeDecimal(TypeInfo info, ReadOnlySpan<byte> data)
    {
        if (data.Length is < 1 or > 17)
        {
            throw InvalidLength(info.Type, data.Length);
        }

        Span<byte> bytes = stackalloc byte[16];
        bytes.Clear();
        data[1..].CopyTo(bytes);
        var magnitude = BinaryPrimitives.ReadUInt128LittleEndian(bytes);

        // 38 digits fit in 127 bits: a larger magnitude is not a decimal.
        if (magnitude > (UInt128)Int128.MaxValue)
        {
            throw new WireFormatException($"{Name}: a decimal of more than 38 digits");
        }

        var value = (Int128)magnitude;
        return new TdsDecimal(data[0] == 0 ? -value : value, info.Precision, info.Scale);
    }

    private static TdsTime DecodeTime(ReadOnlySpan<byte> data, byte scale)
    {
        ulong increments = 0;
        for (var i = data.Length - 1; i >= 0; i--)
        {
            increments = (increments << 8) | data[i];
        }

        return TdsTime.Create(increments, scale) ?? throw new WireFormatException($"{Name}: time out of range");
    }

    private static TdsDate DecodeDate(ReadOnlySpan<byte> data) =>
        TdsDate.FromDays(data[0] | (data[1] << 8) | (data[2] << 16))
        ?? throw new WireFormatException($"{Name}: date out of range");

    /// <summary>Reads a <c>SSVARIANT_INSTANCE</c> ([MS-TDS] 2.2.5.5.4).</summary>
    private static SqlValue DecodeVariant(ReadOnlySpan<byte> data)
    {
        var reader = new TdsReader(data).Split(data.Length);
        var type = (DataType)reader.ReadByte();
        var properties = reader.Split(reader.ReadByte());

        // Neither a variant nor a large type can be in a variant: no recursion.
        if (!Enum.IsDefined(type)
            || type is DataType.SsVariant or DataType.Tvp or DataType.Null or DataType.Udt or DataType.Xml
                or DataType.Json or DataType.Text or DataType.NText or DataType.Image)
        {
            throw new WireFormatException($"sql_variant: it cannot hold the type 0x{(byte)type:x2}");
        }

        var info = new TypeInfo(type, TypeLength.Fixed(0));
        switch (type)
        {
            case DataType.TimeN or DataType.DateTime2N or DataType.DateTimeOffsetN:
                info = info with { Scale = properties.ReadByte() };
                break;
            case DataType.DecimalN or DataType.NumericN:
                info = info with { Precision = properties.ReadByte(), Scale = properties.ReadByte() };
                TypeInfo.CheckDecimal(info.Precision, info.Scale);
                break;
            case DataType.BigVarChar or DataType.BigChar or DataType.NVarChar or DataType.NChar:
                info = info with { Collation = Collation.Decode(ref properties) };
                break;
        }

        return SqlValue.Variant(DecodeRaw(info, reader.RemainingSpan));
    }

    private static TdsVector DecodeVector(ReadOnlySpan<byte> data)
    {
        var reader = new TdsReader(data).Split(data.Length);
        var format = reader.ReadByte();
        var version = reader.ReadByte();
        if (format != VectorLayoutFormat || version != VectorLayoutVersion)
        {
            throw new WireFormatException($"vector: unknown layout 0x{format:x2} version {version}");
        }

        int dimensions = reader.ReadUInt16();
        var type = (VectorElementType)reader.ReadByte();
        if (!Enum.IsDefined(type))
        {
            throw new WireFormatException($"vector: unknown element type {(byte)type}");
        }

        reader.Skip(3);
        var values = new float[dimensions];
        foreach (ref var value in values.AsSpan())
        {
            value = type == VectorElementType.Float16
                ? (float)BitConverter.UInt16BitsToHalf(reader.ReadUInt16())
                : BitConverter.UInt32BitsToSingle(reader.ReadUInt32());
        }

        return new TdsVector(type, values);
    }

    private static void Expect(TypeInfo info, int length, int expected)
    {
        if (length != expected)
        {
            throw InvalidLength(info.Type, length);
        }
    }

    private static WireFormatException InvalidLength(DataType type, int length) =>
        new($"{Name}: {length} bytes for a {type} value");
}
