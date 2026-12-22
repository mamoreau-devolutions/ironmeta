using System.Buffers.Binary;
using Devolutions.IronMeta.Core;
using Devolutions.IronSql.Pdu;
using Xunit;

namespace Devolutions.IronSql.Tests.Pdu;

public class ValueTests
{
    private static readonly TypeInfo Variant = new(DataType.SsVariant, TypeLength.Long(8009));

    public static IEnumerable<SqlValue> Samples()
    {
        var date = TdsDate.FromYmd(2024, 5, 17)!.Value;
        return
        [
            true,
            (byte)200,
            (short)-2,
            int.MinValue,
            long.MaxValue,
            1.5f,
            -2.25,
            SqlValue.Money(new TdsMoney(-123_456_789_012)),
            SqlValue.SmallMoney(new TdsMoney(12345)),
            SqlValue.Decimal(new TdsDecimal(
                Int128.Parse("-12345678901234567890123", System.Globalization.CultureInfo.InvariantCulture),
                38,
                5)),
            Guid.Parse("6F9619FF-8B86-D011-B42D-00C04FC964FF"),
            "héllo wörld",
            "\uD800 alone",
            "",
            new string('x', 5000),
            new byte[] { 1, 2, 3 },
            Array.Empty<byte>(),
            new byte[9000],
            SqlValue.Date(date),
            SqlValue.Time(TdsTime.FromTicks(TimeSpan.TicksPerDay - 1)!.Value),
            SqlValue.DateTime2(new TdsDateTime2(TdsDate.FromDays(0)!.Value, TdsTime.Create(12_345, 3)!.Value)),
            SqlValue.DateTimeOffset(new TdsDateTimeOffset(new TdsDateTime2(date, TdsTime.FromTicks(1)!.Value), -840)),
            SqlValue.DateTime(new TdsDateTime(-53_690, 1)),
            SqlValue.SmallDateTime(new TdsSmallDateTime(10, 1439)),
            SqlValue.Xml("<a>b</a>"),
            SqlValue.Variant(42),
            SqlValue.Variant("v"),
            SqlValue.Variant(new string('a', 4000)),
            SqlValue.Variant(new byte[8000]),
            SqlValue.Vector(new TdsVector(VectorElementType.Float32, [1.0f, -2.5f, 3.25f])),
            SqlValue.Vector(new TdsVector(VectorElementType.Float16, [1.0f, -2.5f, 0.000_061_035_156f])),
        ];
    }

    [Fact]
    public void ValuesRoundTrip()
    {
        foreach (var value in Samples())
        {
            var writer = new WireWriter();
            var type = ValueEncoder.EncodeTyped(writer, value);
            var reader = new TdsReader(writer.WrittenSpan);
            var decodedType = TypeInfo.Decode(ref reader);
            Assert.Equal(type, decodedType);
            Assert.Equal(value, ValueDecoder.Decode(ref reader, decodedType, textPointer: false));
            Assert.True(reader.IsEmpty, $"{value.Kind}: bytes left");
        }
    }

    [Fact]
    public void Nulls()
    {
        SqlValue[] samples = [0, "", new byte[9000], SqlValue.Date(default), SqlValue.Variant(1)];
        foreach (var type in samples.Select(ValueEncoder.InferType))
        {
            var writer = new WireWriter();
            ValueEncoder.Encode(writer, type, SqlValue.Null, inRow: false);
            var reader = new TdsReader(writer.WrittenSpan);
            Assert.True(ValueDecoder.Decode(ref reader, type, textPointer: false).IsNull);
            Assert.True(reader.IsEmpty);
        }

        Assert.Throws<EncodeException>(() => ValueEncoder.Encode(
            new WireWriter(),
            new TypeInfo(DataType.Int4, TypeLength.Fixed(4)),
            SqlValue.Null,
            inRow: false));
    }

    [Fact]
    public void ReadingAValueAsAnotherKindThrows()
    {
        Assert.Throws<InvalidCastException>(() => SqlValue.Int(1).AsString());
        Assert.Throws<InvalidCastException>(() => SqlValue.Null.AsInt());
        Assert.Equal("NULL", SqlValue.Null.ToString());
        Assert.Equal("0x0102", SqlValue.Binary([1, 2]).ToString());
    }

    /// <summary>A datetimeoffset in a column without an offset keeps its local time, as in SQL Server.</summary>
    [Fact]
    public void DateTimeOffsetsConvertToLocalTime()
    {
        SqlValue value = new DateTimeOffset(2024, 1, 1, 0, 30, 0, TimeSpan.FromHours(2));
        var type = new TypeInfo(DataType.DateTime2N, TypeLength.Scaled) { Scale = 7 };
        Assert.Equal(
            "2024-01-01 00:30:00.0000000",
            ValueDecoder.DecodeRaw(type, ValueEncoder.EncodeRaw(type, value)).ToString());
    }

    /// <summary>To half precision, ties go to the even neighbour (IEEE 754).</summary>
    [Fact]
    public void HalfPrecisionRounding()
    {
        static ushort Encode(float value)
        {
            var type = new TypeInfo(DataType.Vector, TypeLength.UShort(10)) { Scale = 1 };
            var vector = new TdsVector(VectorElementType.Float16, [value]);
            return BinaryPrimitives.ReadUInt16LittleEndian(ValueEncoder.EncodeRaw(type, SqlValue.Vector(vector))[8..]);
        }

        Assert.Equal(0x3C00, Encode(1f));
        Assert.Equal(0x3C00, Encode(1f + (1f / 2048)));
        Assert.Equal(0x3C02, Encode(1f + (3f / 2048)));
        Assert.Equal(0x3C01, Encode(MathF.BitIncrement(1f + (1f / 2048))));
        Assert.Equal(0xBC00, Encode(-(1f + (1f / 2048))));
        Assert.Equal(0, Encode(MathF.Pow(2, -25)));
        Assert.Equal(1, Encode(MathF.Pow(2, -25) * 1.5f));
        Assert.Equal(2, Encode(MathF.Pow(2, -24) * 1.5f));
        Assert.Equal(0x7BFF, Encode(65519f));
        Assert.Equal(0x7C00, Encode(65520f));
    }

    [Fact]
    public void VarcharUsesTheCodePage()
    {
        var type = new TypeInfo(DataType.BigVarChar, TypeLength.UShort(100)) { Collation = Collation.Default };
        var writer = new WireWriter();
        ValueEncoder.Encode(writer, type, "café", inRow: false);
        Assert.Equal([4, 0, (byte)'c', (byte)'a', (byte)'f', 0xE9], writer.ToArray());
        var reader = new TdsReader(writer.WrittenSpan);
        Assert.Equal("café", ValueDecoder.Decode(ref reader, type, textPointer: true));
        Assert.Throws<EncodeException>(() => ValueEncoder.Encode(new WireWriter(), type, "日本", inRow: false));
        Assert.Throws<EncodeException>(() =>
            ValueEncoder.Encode(new WireWriter(), type, new string('a', 101), inRow: false));
    }

    [Theory]
    [InlineData("decimal(4,2)", "99.99", true)]
    [InlineData("decimal(4,2)", "-99.99", true)]
    [InlineData("decimal(4,2)", "100", false)] // It fits in the 4 bytes of the type, not in its 4 digits.
    [InlineData("decimal(4,2)", "-123.45", false)]
    [InlineData("decimal(19,0)", "9999999999999999999", true)]
    [InlineData("decimal(19,0)", "10000000000000000000", false)]
    public void DecimalsBeyondThePrecisionAreRefused(string declaration, string text, bool fits)
    {
        Assert.True(TdsDecimal.TryParse(text, out var value));
        var type = TypeInfo.FromSqlType(declaration)!;
        var error = Record.Exception(() =>
            ValueEncoder.Encode(new WireWriter(), type, SqlValue.Decimal(value), inRow: false));
        Assert.Equal(fits, error is null);
        Assert.True(error is null or EncodeException);
    }

    [Fact]
    public void ADecimalOf39DigitsIsRefused()
    {
        var digits = Int128.Parse("1" + new string('0', 38), System.Globalization.CultureInfo.InvariantCulture);
        Assert.Throws<EncodeException>(() =>
            ValueEncoder.EncodeTyped(new WireWriter(), SqlValue.Decimal(TdsDecimal.Create(digits, 0))));

        // A magnitude of 2^127.
        var type = new TypeInfo(DataType.DecimalN, TypeLength.Byte(17)) { Precision = 38 };
        foreach (byte sign in new byte[] { 0, 1 })
        {
            Assert.Throws<WireFormatException>(() =>
            {
                var reader = new TdsReader([17, sign, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80]);
                ValueDecoder.Decode(ref reader, type, textPointer: false);
            });
        }
    }

    [Fact]
    public void NestedVariantsAreRefused()
    {
        var data = new byte[400_003];
        for (var i = 0; i < 200_000; i++)
        {
            data[i * 2] = (byte)DataType.SsVariant;
        }

        data[^3] = (byte)DataType.Int1;
        data[^1] = 7;
        Assert.Throws<WireFormatException>(() => ValueDecoder.DecodeRaw(Variant, data));
    }

    /// <summary>A sql_variant cannot hold a max type: longer values are refused before they are sent.</summary>
    [Fact]
    public void LongVariantsAreRefused()
    {
        Assert.Throws<EncodeException>(() =>
            ValueEncoder.EncodeTyped(new WireWriter(), SqlValue.Variant(new string('a', 4001))));
        Assert.Throws<EncodeException>(() =>
            ValueEncoder.EncodeTyped(new WireWriter(), SqlValue.Variant(new byte[8001])));
    }

    [Fact]
    public void TheScaleOfADecimalInAVariantIsChecked() => Assert.Throws<WireFormatException>(() =>
        ValueDecoder.DecodeRaw(Variant, [(byte)DataType.DecimalN, 2, 38, 200, 1, 1, 0, 0, 0]));

    [Fact]
    public void PlpChunksAreJoined()
    {
        var type = new TypeInfo(DataType.BigVarBinary, TypeLength.Plp);
        var writer = new WireWriter();
        writer.WriteUInt64LittleEndian(ulong.MaxValue - 1); // An unknown length.
        writer.WriteLVarByte([1, 2]);
        writer.WriteLVarByte([3]);
        writer.WriteUInt32LittleEndian(0);
        var reader = new TdsReader(writer.WrittenSpan);
        Assert.Equal(new byte[] { 1, 2, 3 }, ValueDecoder.Decode(ref reader, type, textPointer: true));
        Assert.True(reader.IsEmpty);

        // The length says terabytes: nothing is allocated for it.
        Assert.Throws<IncompleteDataException>(() =>
        {
            var short_ = new TdsReader([0, 0, 0, 0, 0, 1, 0, 0, 0xFF, 0xFF, 0xFF, 0x7F, 0]);
            ValueDecoder.Decode(ref short_, type, textPointer: true);
        });
    }

    [Fact]
    public void Conversions()
    {
        Assert.Equal(5L, SqlConvert.To<long>(5));
        Assert.Throws<OverflowException>(() => SqlConvert.To<byte>(300));
        Assert.Null(SqlConvert.To<int?>(SqlValue.Null));
        Assert.Equal(7, SqlConvert.To<int?>(7));
        Assert.Null(SqlConvert.To<string?>(SqlValue.Null));
        Assert.Throws<InvalidCastException>(() => SqlConvert.To<int>(SqlValue.Null));
        Assert.Throws<InvalidCastException>(() => SqlConvert.To<int>("1"));
        Assert.Equal("x", SqlConvert.To<string>(SqlValue.Variant("x")));
        Assert.Equal(12.5m, SqlConvert.To<decimal>(12.5m));
        Assert.Equal(12.5, SqlConvert.To<double>(12.5m));
        var now = new DateTime(2024, 2, 3, 4, 5, 6, 789);
        Assert.Equal(now, SqlConvert.To<DateTime>(now));
        var offset = new DateTimeOffset(now, TimeSpan.FromHours(-5));
        Assert.Equal(offset, SqlConvert.To<DateTimeOffset>(offset));
        Assert.Equal(offset.Offset, SqlConvert.To<DateTimeOffset>(offset).Offset);
        Assert.Equal(new DateOnly(2024, 2, 3), SqlConvert.To<DateOnly>(new DateOnly(2024, 2, 3)));
    }

    [Fact]
    public void RowsFindColumnsByName()
    {
        var type = ValueEncoder.InferType(0);
        var row = new SqlRow([new ColumnMetadata("ID", type), new ColumnMetadata("id", type)], [1, 2]);
        Assert.Equal(2, row.Get<int>("id"));
        Assert.Equal(1, row.Get<int>("Id"));
        Assert.Throws<ArgumentException>(() => row["other"]);
    }

    [Fact]
    public void NormalizedIntegersAreEightBytes()
    {
        AssertNormalized(-2, "int", [0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
        AssertNormalized((byte)200, "tinyint", [200, 0, 0, 0, 0, 0, 0, 0]);
        AssertNormalized(true, "bit", [1, 0, 0, 0, 0, 0, 0, 0]);
    }

    [Fact]
    public void NormalizedMoneyDecimalsAndStrings()
    {
        // The high part of a negative value comes first.
        AssertNormalized(
            SqlValue.SmallMoney(new TdsMoney(-12_345)),
            "smallmoney",
            [0xFF, 0xFF, 0xFF, 0xFF, 0xC7, 0xCF, 0xFF, 0xFF]);
        AssertNormalized(
            SqlValue.Decimal(new TdsDecimal(-1_234_567, 38, 2)),
            "decimal(38,2)",
            [0, 0x87, 0xD6, 0x12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        AssertNormalized(
            SqlValue.Decimal(new TdsDecimal(5, 5, 0)),
            "decimal(5,0)",
            [1, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        AssertNormalized("ab", "nvarchar(11)", [(byte)'a', 0, (byte)'b', 0]);

        // Fixed-length types are not padded when encrypted, but are when read.
        var type = TypeInfo.FromSqlType("char(5)")!;
        Assert.Equal("ab"u8.ToArray(), ValueNormalization.Normalize("ab", type));
        Assert.Equal("ab   ", ValueNormalization.Denormalize("ab"u8, type));
        Assert.Equal("ab   ", ValueNormalization.Denormalize([97, 0, 98, 0], TypeInfo.FromSqlType("nchar(5)")!));
        Assert.Equal(
            new byte[] { 1, 0, 0 },
            ValueNormalization.Denormalize([1], TypeInfo.FromSqlType("binary(3)")!));
    }

    [Fact]
    public void NormalizedTimesAreInUnitsOf100Nanoseconds()
    {
        var date = TdsDate.FromDays(738_000)!.Value;
        var type = TypeInfo.FromSqlType("datetime2(3)")!;
        SqlValue value = SqlValue.DateTime2(new TdsDateTime2(date, TdsTime.Create(123_456, 3)!.Value));
        var normalized = ValueNormalization.Normalize(value, type);
        Assert.Equal(8, normalized.Length);
        Assert.Equal(123_456 * 10_000, BinaryPrimitives.ReadInt32LittleEndian(normalized));
        Assert.Equal(value, ValueNormalization.Denormalize(normalized, type));

        type = TypeInfo.FromSqlType("datetimeoffset(7)")!;
        value = SqlValue.DateTimeOffset(
            new TdsDateTimeOffset(new TdsDateTime2(date, TdsTime.FromTicks(9)!.Value), -300));
        normalized = ValueNormalization.Normalize(value, type);
        Assert.Equal(10, normalized.Length);
        Assert.Equal(value, ValueNormalization.Denormalize(normalized, type));
    }

    [Fact]
    public void WrongPlaintextLengthsAreRefused()
    {
        foreach (var type in new[] { "int", "money", "decimal(5,0)", "time(7)", "datetime2(7)", "datetimeoffset(7)", "bit" })
        {
            Assert.Throws<WireFormatException>(() =>
                ValueNormalization.Denormalize([1, 2, 3], TypeInfo.FromSqlType(type)!));
        }
    }

    private static void AssertNormalized(SqlValue value, string type, byte[] expected)
    {
        var info = TypeInfo.FromSqlType(type)!;
        Assert.Equal(expected, ValueNormalization.Normalize(value, info));
        Assert.Equal(value, ValueNormalization.Denormalize(expected, info) switch
        {
            { Kind: SqlValueKind.Decimal } number when value.Kind == SqlValueKind.Decimal =>
                SqlValue.Decimal(number.AsDecimal() with { Precision = value.AsDecimal().Precision }),
            var other => other,
        });
    }
}
