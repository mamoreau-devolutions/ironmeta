using System.Buffers.Binary;
using System.Text;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSql.Pdu;

/// <summary>Writes values (TYPE_VARBYTE, [MS-TDS] 2.2.5.2.3), converting them to the type of the column.</summary>
public static class ValueEncoder
{
    private const string Name = "TYPE_VARBYTE";

    /// <summary>
    /// The most bytes a <c>sql_variant</c> holds ([MS-TDS] 2.2.5.5.4); the server ends the connection beyond.
    /// </summary>
    private const int MaxVariantSize = 8000;

    private static readonly TypeInfo ShortText =
        new(DataType.NVarChar, TypeLength.UShort(8000)) { Collation = Collation.Default };

    private static readonly TypeInfo LongText =
        new(DataType.NVarChar, TypeLength.Plp) { Collation = Collation.Default };

    private static readonly TypeInfo ShortBinary = new(DataType.BigVarBinary, TypeLength.UShort(8000));

    private static readonly TypeInfo LongBinary = new(DataType.BigVarBinary, TypeLength.Plp);

    /// <summary>
    /// Writes a value converted to <paramref name="info"/>. <paramref name="inRow"/> is the form of ROW tokens and bulk
    /// loads: a text pointer before text, ntext and image values, and no total length before PLP ones.
    /// </summary>
    public static void Encode(WireWriter writer, TypeInfo info, SqlValue value, bool inRow)
    {
        if (value.IsNull)
        {
            EncodeNull(writer, info, inRow);
            return;
        }

        var start = writer.Length;
        switch (info.Length.Kind)
        {
            case LengthKind.Fixed:
                EncodeRaw(writer, info, value);
                if (writer.Length - start != info.Length.Value)
                {
                    throw TooLong();
                }

                break;
            case LengthKind.Byte or LengthKind.Scaled:
                writer.WriteByte(0);
                EncodeRaw(writer, info, value);
                var byteLength = writer.Length - start - 1;
                writer.Patch(start, 1)[0] = byteLength <= byte.MaxValue ? (byte)byteLength : throw TooLong();
                break;
            case LengthKind.UShort:
                writer.WriteUInt16LittleEndian(0);
                EncodeRaw(writer, info, value);
                var shortLength = writer.Length - start - 2;
                if (shortLength > info.Length.Value)
                {
                    throw TooLong();
                }

                BinaryPrimitives.WriteUInt16LittleEndian(writer.Patch(start, 2), (ushort)shortLength);
                break;
            case LengthKind.Long:
                if (inRow && info.Type != DataType.SsVariant)
                {
                    // A dummy text pointer of 16 bytes, and an 8-byte timestamp.
                    writer.WriteByte(16);
                    writer.WriteZeros(16 + 8);
                    start = writer.Length;
                }

                writer.WriteUInt32LittleEndian(0);
                EncodeRaw(writer, info, value);
                writer.Patch32(start, writer.Length - start - 4);
                break;
            default:
                writer.WriteUInt64LittleEndian(0);
                writer.WriteUInt32LittleEndian(0);
                EncodeRaw(writer, info, value);
                var length = writer.Length - start - 12;
                BinaryPrimitives.WriteUInt64LittleEndian(
                    writer.Patch(start, 8),
                    inRow ? ValueDecoder.PlpUnknownLength : (ulong)length);
                writer.Patch32(start + 8, length);
                if (length > 0)
                {
                    // The chunk of an empty value is the terminator already.
                    writer.WriteUInt32LittleEndian(0);
                }

                break;
        }
    }

    /// <summary>The bytes of a non-null value as <paramref name="info"/>, without a length or PLP chunks.</summary>
    public static byte[] EncodeRaw(TypeInfo info, SqlValue value)
    {
        var writer = new WireWriter(64);
        EncodeRaw(writer, info, value);
        var bytes = writer.ToArray();
        writer.Clear();
        return bytes;
    }

    /// <summary>Writes the TYPE_INFO <see cref="InferType"/> gives, then the value.</summary>
    public static TypeInfo EncodeTyped(WireWriter writer, SqlValue value)
    {
        var info = InferType(value);
        info.Encode(writer);
        Encode(writer, info, value, inRow: false);
        return info;
    }

    /// <summary>The type to send a value as in an RPC, when the caller gives none.</summary>
    public static TypeInfo InferType(SqlValue value)
    {
        static TypeInfo Sized(DataType type, byte size) => new(type, TypeLength.Byte(size));

        static TypeInfo Timed(DataType type, byte scale) => new(type, TypeLength.Scaled) { Scale = scale };

        static TypeInfo Text(string text) => text.Length <= 4000 ? ShortText : LongText;

        static TypeInfo Bytes(byte[] bytes) => bytes.Length <= 8000 ? ShortBinary : LongBinary;

        return value.Kind switch
        {
            SqlValueKind.Null => ShortText,
            SqlValueKind.Bit => Sized(DataType.BitN, 1),
            SqlValueKind.TinyInt => Sized(DataType.IntN, 1),
            SqlValueKind.SmallInt => Sized(DataType.IntN, 2),
            SqlValueKind.Int => Sized(DataType.IntN, 4),
            SqlValueKind.BigInt => Sized(DataType.IntN, 8),
            SqlValueKind.Real => Sized(DataType.FltN, 4),
            SqlValueKind.Float => Sized(DataType.FltN, 8),
            SqlValueKind.Money => Sized(DataType.MoneyN, 8),
            SqlValueKind.SmallMoney => Sized(DataType.MoneyN, 4),
            SqlValueKind.Decimal => new TypeInfo(DataType.DecimalN, TypeLength.Byte(17))
            {
                Precision = TdsDecimal.MaxPrecision,
                Scale = value.AsDecimal().Scale,
            },
            SqlValueKind.Guid => Sized(DataType.Guid, 16),
            SqlValueKind.String => Text(value.AsString()),
            SqlValueKind.Json => LongText,
            SqlValueKind.Binary or SqlValueKind.Udt => Bytes(value.AsBinary()),
            SqlValueKind.Date => new TypeInfo(DataType.DateN, TypeLength.Scaled),
            SqlValueKind.Time => Timed(DataType.TimeN, value.AsTime().Scale),
            SqlValueKind.DateTime2 => Timed(DataType.DateTime2N, value.AsDateTime2().Time.Scale),
            SqlValueKind.DateTimeOffset => Timed(DataType.DateTimeOffsetN, value.AsDateTimeOffset().Utc.Time.Scale),
            SqlValueKind.DateTime => Sized(DataType.DateTimN, 8),
            SqlValueKind.SmallDateTime => Sized(DataType.DateTimN, 4),
            SqlValueKind.Xml => new TypeInfo(DataType.Xml, TypeLength.Plp),
            SqlValueKind.Variant => new TypeInfo(DataType.SsVariant, TypeLength.Long(8009)),
            _ => InferVector(value.AsVector()),
        };
    }

    private static TypeInfo InferVector(TdsVector vector)
    {
        var size = 8L + ((long)vector.Values.Length * vector.ElementSize);
        return new TypeInfo(DataType.Vector, TypeLength.UShort((ushort)Math.Min(size, ushort.MaxValue)))
        {
            Scale = (byte)vector.ElementType,
        };
    }

    private static void EncodeNull(WireWriter writer, TypeInfo info, bool inRow)
    {
        switch (info.Length.Kind)
        {
            case LengthKind.Fixed:
                throw EncodeException.Field(Name, "value", "NULL for a fixed-length type");
            case LengthKind.Byte or LengthKind.Scaled:
                writer.WriteByte(0);
                break;
            case LengthKind.UShort:
                writer.WriteUInt16LittleEndian(0xFFFF);
                break;
            case LengthKind.Long when info.Type == DataType.SsVariant:
                writer.WriteUInt32LittleEndian(0);
                break;
            case LengthKind.Long when inRow:
                writer.WriteByte(0);
                break;
            case LengthKind.Long:
                writer.WriteUInt32LittleEndian(uint.MaxValue);
                break;
            default:
                writer.WriteUInt64LittleEndian(ValueDecoder.PlpNull);
                break;
        }
    }

    private static void EncodeRaw(WireWriter writer, TypeInfo info, SqlValue value)
    {
        value = value.Unwrapped;
        var size = info.Length.Kind is LengthKind.Fixed or LengthKind.Byte ? info.Length.Value : 0;
        switch (info.Type)
        {
            case DataType.Null:
                break;
            case DataType.Bit or DataType.BitN:
                writer.WriteByte(ToInt64(info, value) != 0 ? (byte)1 : (byte)0);
                break;
            case DataType.Int1 or DataType.Int2 or DataType.Int4 or DataType.Int8 or DataType.IntN:
                EncodeInteger(writer, ToInt64(info, value), size);
                break;
            case DataType.Flt4 or DataType.Flt8 or DataType.FltN:
                var number = ToDouble(info, value);
                if (size == 4)
                {
                    writer.WriteUInt32LittleEndian(BitConverter.SingleToUInt32Bits((float)number));
                }
                else
                {
                    writer.WriteUInt64LittleEndian(BitConverter.DoubleToUInt64Bits(number));
                }

                break;
            case DataType.Money or DataType.Money4 or DataType.MoneyN:
                EncodeMoney(writer, info, value, size);
                break;
            case DataType.DateTime or DataType.DateTim4 or DataType.DateTimN when size == 4:
                var small = value.Kind == SqlValueKind.SmallDateTime
                    ? value.AsSmallDateTime()
                    : TdsSmallDateTime.FromDateTime2(ToDateTime2(info, value)) ?? throw Mismatch(info, value);
                writer.WriteUInt16LittleEndian(small.Days);
                writer.WriteUInt16LittleEndian(small.Minutes);
                break;
            case DataType.DateTime or DataType.DateTim4 or DataType.DateTimN:
                var legacy = value.Kind == SqlValueKind.DateTime
                    ? value.AsDateTime()
                    : TdsDateTime.FromDateTime2(ToDateTime2(info, value)) ?? throw Mismatch(info, value);
                writer.WriteInt32LittleEndian(legacy.Days);
                writer.WriteUInt32LittleEndian(legacy.Ticks);
                break;
            case DataType.Guid:
                writer.WriteGuid(ToGuid(info, value));
                break;
            case DataType.Decimal or DataType.Numeric or DataType.DecimalN or DataType.NumericN:
                EncodeDecimal(writer, info, value);
                break;
            case DataType.DateN:
                EncodeDate(writer, value.Kind == SqlValueKind.Date ? value.AsDate() : ToDateTime2(info, value).Date);
                break;
            case DataType.TimeN:
                EncodeTime(
                    writer,
                    value.Kind == SqlValueKind.Time ? value.AsTime() : ToDateTime2(info, value).Time,
                    info.Scale);
                break;
            case DataType.DateTime2N:
                var dateTime = ToDateTime2(info, value);
                EncodeTime(writer, dateTime.Time, info.Scale);
                EncodeDate(writer, dateTime.Date);
                break;
            case DataType.DateTimeOffsetN:
                var offset = value.Kind == SqlValueKind.DateTimeOffset
                    ? value.AsDateTimeOffset()
                    : new TdsDateTimeOffset(ToDateTime2(info, value), 0);
                EncodeTime(writer, offset.Utc.Time, info.Scale);
                EncodeDate(writer, offset.Utc.Date);
                writer.WriteInt16LittleEndian(offset.OffsetMinutes);
                break;
            case DataType.Char or DataType.VarChar or DataType.BigChar or DataType.BigVarChar or DataType.Text:
                var collation = info.Collation ?? Collation.Default;
                writer.WriteBytes(collation.EncodeText(ToText(info, value)) ?? throw EncodeException.Field(
                    Name,
                    "value",
                    $"the string has characters that are not in the code page of the column ({collation.CodePage})"));
                break;
            case DataType.NChar or DataType.NVarChar or DataType.NText or DataType.Xml:
                writer.WriteUtf16(ToText(info, value));
                break;
            case DataType.Json:
                Encoding.UTF8.GetBytes(ToText(info, value), writer);
                break;
            case DataType.Binary or DataType.VarBinary or DataType.BigBinary or DataType.BigVarBinary or DataType.Image
                or DataType.Udt:
                if (value.Kind == SqlValueKind.Guid)
                {
                    writer.WriteGuid(value.AsGuid());
                }
                else
                {
                    writer.WriteBytes(
                        value.Kind is SqlValueKind.Binary or SqlValueKind.Udt
                            ? value.AsBinary()
                            : throw Mismatch(info, value));
                }

                break;
            case DataType.SsVariant:
                EncodeVariant(writer, value);
                break;
            case DataType.Vector when value.Kind == SqlValueKind.Vector:
                EncodeVector(writer, value.AsVector());
                break;
            default:
                throw Mismatch(info, value);
        }
    }

    private static void EncodeInteger(WireWriter writer, long value, uint size)
    {
        var fits = size switch
        {
            1 => value is >= byte.MinValue and <= byte.MaxValue,
            2 => value is >= short.MinValue and <= short.MaxValue,
            4 => value is >= int.MinValue and <= int.MaxValue,
            8 => true,
            _ => false,
        };
        if (!fits)
        {
            throw EncodeException.Field(Name, "value", "integer out of the range of the column");
        }

        Span<byte> bytes = stackalloc byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(bytes, value);
        writer.WriteBytes(bytes[..(int)size]);
    }

    private static void EncodeMoney(WireWriter writer, TypeInfo info, SqlValue value, uint size)
    {
        var amount = ToDecimal(info, value).Round(4).Rescale(4)?.Value ?? throw Mismatch(info, value);
        if (size == 4)
        {
            writer.WriteInt32LittleEndian(
                amount >= int.MinValue && amount <= int.MaxValue ? (int)amount : throw Mismatch(info, value));
            return;
        }

        var units = amount >= long.MinValue && amount <= long.MaxValue ? (long)amount : throw Mismatch(info, value);
        writer.WriteInt32LittleEndian((int)(units >> 32));
        writer.WriteUInt32LittleEndian((uint)units);
    }

    private static void EncodeDecimal(WireWriter writer, TypeInfo info, SqlValue value)
    {
        var number = ToDecimal(info, value).Round(info.Scale).Rescale(info.Scale) ?? throw Mismatch(info, value);

        // By digits, not by the size of the magnitude: nobody checks an encrypted value after this.
        if (!number.Fits(info.Precision))
        {
            throw EncodeException.Field(Name, "value", "decimal value beyond the precision of the column");
        }

        Span<byte> bytes = stackalloc byte[16];
        BinaryPrimitives.WriteUInt128LittleEndian(bytes, TdsDecimal.Magnitude(number.Value));
        writer.WriteByte(number.Value < Int128.Zero ? (byte)0 : (byte)1);
        writer.WriteBytes(bytes[..TdsDecimal.MagnitudeSize(info.Precision)]);
    }

    private static void EncodeDate(WireWriter writer, TdsDate date)
    {
        writer.WriteUInt16LittleEndian((ushort)date.Days);
        writer.WriteByte((byte)(date.Days >> 16));
    }

    private static void EncodeTime(WireWriter writer, TdsTime time, byte scale)
    {
        Span<byte> bytes = stackalloc byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(bytes, time.Rescale(scale).Increments);
        writer.WriteBytes(bytes[..TdsTime.WireSize(scale)]);
    }

    private static void EncodeVector(WireWriter writer, TdsVector vector)
    {
        writer.WriteByte(ValueDecoder.VectorLayoutFormat);
        writer.WriteByte(ValueDecoder.VectorLayoutVersion);
        writer.WriteUInt16LittleEndian(TdsStrings.ToUInt16(vector.Values.Length, "vector", "dimensions"));
        writer.WriteByte((byte)vector.ElementType);
        writer.WriteZeros(3);
        foreach (var value in vector.Values)
        {
            if (vector.ElementType == VectorElementType.Float16)
            {
                // To nearest, ties to even, as IEEE 754 says.
                writer.WriteUInt16LittleEndian(BitConverter.HalfToUInt16Bits((Half)value));
            }
            else
            {
                writer.WriteUInt32LittleEndian(BitConverter.SingleToUInt32Bits(value));
            }
        }
    }

    /// <summary>Writes a <c>SSVARIANT_INSTANCE</c>.</summary>
    private static void EncodeVariant(WireWriter writer, SqlValue value)
    {
        var info = InferType(value);
        var type = value.Kind switch
        {
            SqlValueKind.Bit => DataType.Bit,
            SqlValueKind.TinyInt => DataType.Int1,
            SqlValueKind.SmallInt => DataType.Int2,
            SqlValueKind.Int => DataType.Int4,
            SqlValueKind.BigInt => DataType.Int8,
            SqlValueKind.Real => DataType.Flt4,
            SqlValueKind.Float => DataType.Flt8,
            SqlValueKind.Money => DataType.Money,
            SqlValueKind.SmallMoney => DataType.Money4,
            SqlValueKind.Guid => DataType.Guid,
            SqlValueKind.Date => DataType.DateN,
            SqlValueKind.DateTime => DataType.DateTime,
            SqlValueKind.SmallDateTime => DataType.DateTim4,
            SqlValueKind.Decimal => DataType.NumericN,
            SqlValueKind.Time => DataType.TimeN,
            SqlValueKind.DateTime2 => DataType.DateTime2N,
            SqlValueKind.DateTimeOffset => DataType.DateTimeOffsetN,
            SqlValueKind.String => DataType.NVarChar,
            SqlValueKind.Binary => DataType.BigVarBinary,
            _ => throw EncodeException.Field("sql_variant", "value", $"it cannot hold a {value.Kind} value"),
        };
        writer.WriteByte((byte)type);
        switch (type)
        {
            case DataType.NumericN:
                writer.WriteByte(2);
                writer.WriteByte(info.Precision);
                writer.WriteByte(info.Scale);
                break;
            case DataType.TimeN or DataType.DateTime2N or DataType.DateTimeOffsetN:
                writer.WriteByte(1);
                writer.WriteByte(info.Scale);
                break;
            case DataType.NVarChar:
                writer.WriteByte(Collation.Size + 2);
                Collation.Default.Encode(writer);
                writer.WriteUInt16LittleEndian(MaxVariantSize);
                break;
            case DataType.BigVarBinary:
                writer.WriteByte(2);
                writer.WriteUInt16LittleEndian(MaxVariantSize);
                break;
            default:
                writer.WriteByte(0);
                break;
        }

        var start = writer.Length;
        EncodeRaw(writer, info with { Type = type }, value);
        if (writer.Length - start > MaxVariantSize)
        {
            throw EncodeException.Field("sql_variant", "value", "it holds at most 8000 bytes (4000 characters)");
        }
    }

    private static long? TryToInt64(SqlValue value) => value.Kind switch
    {
        SqlValueKind.Bit => value.AsBit() ? 1 : 0,
        SqlValueKind.TinyInt => value.AsTinyInt(),
        SqlValueKind.SmallInt => value.AsSmallInt(),
        SqlValueKind.Int => value.AsInt(),
        SqlValueKind.BigInt => value.AsBigInt(),
        SqlValueKind.Decimal when value.AsDecimal() is { Scale: 0, Value: var number }
            && number >= long.MinValue && number <= long.MaxValue => (long)number,
        _ => null,
    };

    private static long ToInt64(TypeInfo info, SqlValue value) => TryToInt64(value) ?? throw Mismatch(info, value);

    private static double ToDouble(TypeInfo info, SqlValue value) => value.Kind switch
    {
        SqlValueKind.Real => value.AsReal(),
        SqlValueKind.Float => value.AsFloat(),
        SqlValueKind.Decimal => value.AsDecimal().ToDouble(),
        SqlValueKind.Money or SqlValueKind.SmallMoney => value.AsMoney().ToTdsDecimal().ToDouble(),
        _ => ToInt64(info, value),
    };

    private static TdsDecimal ToDecimal(TypeInfo info, SqlValue value) => value.Kind switch
    {
        SqlValueKind.Decimal => value.AsDecimal(),
        SqlValueKind.Money or SqlValueKind.SmallMoney => value.AsMoney().ToTdsDecimal(),
        SqlValueKind.String => TdsDecimal.TryParse(value.AsString(), out var parsed)
            ? parsed
            : throw Mismatch(info, value),
        _ => TdsDecimal.Create(ToInt64(info, value), 0),
    };

    private static TdsDateTime2 ToDateTime2(TypeInfo info, SqlValue value) => value.Kind switch
    {
        SqlValueKind.DateTime2 => value.AsDateTime2(),
        SqlValueKind.Date => new TdsDateTime2(value.AsDate(), TdsTime.FromTicks(0)!.Value),
        SqlValueKind.DateTime => value.AsDateTime().ToDateTime2(),
        SqlValueKind.SmallDateTime => value.AsSmallDateTime().ToDateTime2(),

        // Its local time, as SQL Server converts a datetimeoffset.
        SqlValueKind.DateTimeOffset => value.AsDateTimeOffset().ToLocal(),
        _ => throw Mismatch(info, value),
    };

    private static Guid ToGuid(TypeInfo info, SqlValue value) => value.Kind switch
    {
        SqlValueKind.Guid => value.AsGuid(),
        SqlValueKind.String when Guid.TryParse(value.AsString(), out var guid) => guid,
        SqlValueKind.Binary when value.AsBinary() is { Length: 16 } bytes => new Guid(bytes),
        _ => throw Mismatch(info, value),
    };

    private static string ToText(TypeInfo info, SqlValue value) =>
        value.Kind is SqlValueKind.Binary or SqlValueKind.Udt or SqlValueKind.Null
            ? throw Mismatch(info, value)
            : value.ToString();

    private static EncodeException Mismatch(TypeInfo info, SqlValue value) =>
        EncodeException.Field(Name, "value", $"cannot convert {value.Kind} to {info.SqlTypeName()}");

    private static EncodeException TooLong() => EncodeException.Field(Name, "value", "too long for the type");
}
