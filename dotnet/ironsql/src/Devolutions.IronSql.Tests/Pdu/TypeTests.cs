using Devolutions.IronMeta.Core;
using Devolutions.IronSql.Pdu;
using Xunit;

namespace Devolutions.IronSql.Tests.Pdu;

public class TypeTests
{
    [Fact]
    public void TypeInfoRoundTrips()
    {
        TypeInfo[] types =
        [
            new(DataType.Int4, TypeLength.Fixed(4)),
            new(DataType.IntN, TypeLength.Byte(8)),
            new(DataType.DecimalN, TypeLength.Byte(17)) { Precision = 38, Scale = 4 },
            new(DataType.NVarChar, TypeLength.UShort(100)) { Collation = Collation.Default },
            new(DataType.NVarChar, TypeLength.Plp) { Collation = Collation.Default },
            new(DataType.DateTime2N, TypeLength.Scaled) { Scale = 7 },
            new(DataType.DateN, TypeLength.Scaled),
            new(DataType.Xml, TypeLength.Plp) { XmlSchema = new XmlSchema("db", "dbo", "schemas") },
            new(DataType.Xml, TypeLength.Plp),
            new(DataType.Udt, TypeLength.Plp) { Udt = new UdtInfo("db", "sys", "hierarchyid", 892, "Types, Version=1") },
            new(DataType.Vector, TypeLength.UShort(20)) { Scale = 0 },
        ];
        foreach (var type in types)
        {
            var writer = new WireWriter();
            type.Encode(writer);
            var reader = new TdsReader(writer.WrittenSpan);
            Assert.Equal(type, TypeInfo.Decode(ref reader));
            Assert.True(reader.IsEmpty);
        }

        Assert.Equal("nvarchar(50)", types[3].SqlTypeName());
        Assert.Equal("decimal(38,4)", types[2].SqlTypeName());
    }

    [Theory]
    [InlineData(38, 200, false)]
    [InlineData(0, 0, false)]
    [InlineData(10, 12, false)]
    [InlineData(39, 0, false)]
    [InlineData(38, 38, true)]
    public void DecimalPrecisionAndScaleAreChecked(byte precision, byte scale, bool valid)
    {
        var error = Record.Exception(() =>
        {
            var reader = new TdsReader([(byte)DataType.DecimalN, 17, precision, scale]);
            TypeInfo.Decode(ref reader);
        });
        Assert.Equal(valid, error is null);
        Assert.True(error is null or WireFormatException);
    }

    [Theory]
    [InlineData("bit")]
    [InlineData("tinyint")]
    [InlineData("int")]
    [InlineData("bigint")]
    [InlineData("real")]
    [InlineData("float")]
    [InlineData("money")]
    [InlineData("smallmoney")]
    [InlineData("uniqueidentifier")]
    [InlineData("date")]
    [InlineData("time(3)")]
    [InlineData("datetime2(7)")]
    [InlineData("datetimeoffset(0)")]
    [InlineData("datetime")]
    [InlineData("smalldatetime")]
    [InlineData("decimal(10,2)")]
    [InlineData("numeric(38,0)")]
    [InlineData("char(10)")]
    [InlineData("varchar(max)")]
    [InlineData("nchar(5)")]
    [InlineData("nvarchar(4000)")]
    [InlineData("nvarchar(max)")]
    [InlineData("binary(16)")]
    [InlineData("varbinary(max)")]
    public void SqlTypesParse(string declaration) =>
        Assert.Equal(declaration, TypeInfo.FromSqlType(declaration)?.SqlTypeName());

    [Fact]
    public void SqlTypesParseLoosely() =>
        Assert.Equal("decimal(10,2)", TypeInfo.FromSqlType(" Decimal (10, 2) ")?.SqlTypeName());

    [Theory]
    [InlineData("nvarchar(4001)")]
    [InlineData("nchar(max)")]
    [InlineData("decimal(39,0)")]
    [InlineData("decimal(1,2,3)")]
    [InlineData("time(8)")]
    [InlineData("int(4)")]
    [InlineData("geography")]
    [InlineData("varchar(x")]
    [InlineData("varchar(x)")]
    [InlineData("varchar(0)")]
    public void InvalidSqlTypesDoNot(string declaration) => Assert.Null(TypeInfo.FromSqlType(declaration));

    [Fact]
    public void DecimalsParseAndPrint()
    {
        Assert.True(TdsDecimal.TryParse("-123.4500", out var value));
        Assert.Equal(new TdsDecimal(-1_234_500, 7, 4), value);
        Assert.Equal("-123.4500", value.ToString());
        Assert.True(TdsDecimal.TryParse("0.001", out value));
        Assert.Equal("0.001", value.ToString());

        // 38 digits, not 39, though 39 may fit in 128 bits.
        Assert.True(TdsDecimal.TryParse(new string('9', 38), out _));
        Assert.False(TdsDecimal.TryParse("-1" + new string('0', 38), out _));
        Assert.False(TdsDecimal.TryParse("1." + new string('0', 38), out _));
        Assert.False(TdsDecimal.TryParse("", out _));
        Assert.False(TdsDecimal.TryParse(".", out _));
        Assert.False(TdsDecimal.TryParse("1.2.3", out _));
    }

    [Fact]
    public void DecimalScalesFarApart()
    {
        static string Round(string text, byte scale) =>
            TdsDecimal.TryParse(text, out var number) ? number.Round(scale).ToString() : "";
        Assert.Equal("2.00", Round("1.995", 2));
        Assert.Equal("1.99", Round("1.994", 2));
        Assert.Equal("-1", Round("-0.5", 0));
        Assert.Equal("0", Round("0.4", 0));
        Assert.Equal("1.5", Round("1.5", 3));

        static Int128? Rescale(Int128 value, byte from, byte to) => TdsDecimal.Create(value, from).Rescale(to)?.Value;

        Assert.Equal((Int128)123, Rescale(12_345, 3, 1));
        Assert.Equal((Int128)0, Rescale(5, 38, 0));
        Assert.Equal((Int128)0, Rescale(5, 39, 0));
        Assert.Equal((Int128)0, Rescale(-Int128.MaxValue, byte.MaxValue, 0));
        Assert.Equal((Int128)0, Rescale(0, 0, 39));
        Assert.Null(Rescale(1, 0, 39));
        Assert.Null(Rescale(Int128.MaxValue, 0, 1));
        Assert.Equal($"-0.{new string('0', 39)}5", TdsDecimal.Create(-5, 40).ToString());
    }

    [Theory]
    [InlineData("0")]
    [InlineData("-79228162514264337593543950335")]
    [InlineData("0.0000000000000000000000000001")]
    [InlineData("-123.4500")]
    public void SystemDecimalsConvert(string text)
    {
        var value = decimal.Parse(text, System.Globalization.CultureInfo.InvariantCulture);
        var converted = TdsDecimal.FromDecimal(value);
        Assert.Equal(text, converted.ToString());
        Assert.Equal(value, converted.ToDecimal());
    }

    [Fact]
    public void DecimalsThatSystemDecimalCannotHold()
    {
        Assert.True(TdsDecimal.TryParse(new string('9', 38), out var value));
        Assert.Null(value.ToDecimal());

        // decimal(38, 30): too many zeros, but not too many digits.
        Assert.True(TdsDecimal.TryParse("12.5" + new string('0', 29), out value));
        Assert.Equal(12.5m, value.ToDecimal());
    }

    [Fact]
    public void Dates()
    {
        Assert.Equal(0, TdsDate.FromYmd(1, 1, 1)!.Value.Days);
        Assert.Equal(TdsDate.MaxDays, TdsDate.FromYmd(9999, 12, 31)!.Value.Days);
        Assert.Equal("2024-02-29", TdsDate.FromYmd(2024, 2, 29).ToString());
        Assert.Null(TdsDate.FromYmd(2023, 2, 29));
        Assert.Equal(693_595, TdsDate.FromYmd(1900, 1, 1)!.Value.Days);
        Assert.Null(TdsDate.FromDays(TdsDate.MaxDays + 1));
    }

    [Fact]
    public void Times()
    {
        var time = Time(13, 14, 15, 1_234_567);
        Assert.Equal("13:14:15.1234567", time.ToString());
        Assert.Equal("13:14:15.123", time.Rescale(3).ToString());
        Assert.Equal("13:14:15", time.Rescale(0).ToString());
        Assert.Null(TdsTime.Create(86_400, 0));
        Assert.Null(TdsTime.Create(0, 8));
        Assert.Null(TdsTime.Create(ulong.MaxValue, 7));
    }

    [Fact]
    public void LegacyDateTime()
    {
        var value = new TdsDateTime(36_524, 300);
        Assert.Equal("2000-01-01 00:00:01.000", value.ToString());
        Assert.Equal(value, TdsDateTime.FromDateTime2(value.ToDateTime2()));

        // Ticks of 1/300 s show as they do with CONVERT(varchar, d, 121).
        foreach (var (ticks, shown) in new[] { (0u, "000"), (1u, "003"), (2u, "007"), (3u, "010"), (299u, "997") })
        {
            Assert.Equal($"1900-01-01 00:00:00.{shown}", new TdsDateTime(0, ticks).ToString());
        }
    }

    /// <summary>Rounding goes to the next day, as in SQL Server; dates the types cannot hold are refused.</summary>
    [Fact]
    public void LegacyRoundingAndRange()
    {
        static TdsDateTime2 At(int year, int month, int day, TdsTime time) =>
            new(TdsDate.FromYmd(year, month, day)!.Value, time);

        var last = Time(23, 59, 59, 9_990_000);
        static string? DateTime(TdsDateTime2 value) => TdsDateTime.FromDateTime2(value)?.ToString();
        Assert.Equal("2024-01-02 00:00:00.000", DateTime(At(2024, 1, 1, last)));
        Assert.Equal("2024-01-01 23:59:59.997", DateTime(At(2024, 1, 1, Time(23, 59, 59, 9_970_000))));
        Assert.Null(DateTime(At(9999, 12, 31, last)));
        Assert.Equal("1753-01-01 00:00:00.000", DateTime(At(1753, 1, 1, default)));
        Assert.Null(DateTime(At(1752, 12, 31, Time(12, 0, 0, 0))));

        static string? Small(TdsDateTime2 value) => TdsSmallDateTime.FromDateTime2(value)?.ToString();
        Assert.Equal("2024-01-02 00:00:00", Small(At(2024, 1, 1, Time(23, 59, 45, 0))));
        Assert.Equal("2024-01-01 23:59:00", Small(At(2024, 1, 1, Time(23, 59, 29, 0))));
        Assert.Null(Small(At(2079, 6, 6, Time(23, 59, 45, 0))));
        Assert.Null(Small(At(1899, 12, 31, Time(12, 0, 0, 0))));
    }

    [Fact]
    public void OffsetsShowLocalTime()
    {
        var utc = new TdsDateTime2(TdsDate.FromYmd(2024, 1, 1)!.Value, Time(1, 0, 0, 0));
        Assert.Equal("2023-12-31 20:00:00.0000000 -05:00", new TdsDateTimeOffset(utc, -300).ToString());

        // Before the first day there is: the UTC time stands.
        var first = new TdsDateTime2(TdsDate.FromDays(0)!.Value, Time(1, 0, 0, 0));
        Assert.Equal("0001-01-01 01:00:00.0000000 -05:00", new TdsDateTimeOffset(first, -300).ToString());
    }

    [Fact]
    public void DefaultCollation()
    {
        Assert.Equal([0x09, 0x04, 0xD0, 0x00, 0x34], Collation.Default.ToBytes());
        Assert.Equal(1252, Collation.Default.CodePage);
        Assert.True(Collation.Default.IgnoreCase);
    }

    [Theory]
    [InlineData(0x00D0_0411, 932)] // Japanese_CI_AS
    [InlineData(0x24D0_0409, 65001)] // Latin1_General_100_CI_AS_SC_UTF8
    [InlineData(0x20D0_0442, 1250)] // Turkmen
    [InlineData(0x20D0_042E, 1252)] // Upper Sorbian
    public void WindowsCollations(uint info, int codePage) => Assert.Equal(codePage, new Collation(info, 0).CodePage);

    /// <summary>Bytes of varchar data and their text, from SQL Server 2022.</summary>
    [Fact]
    public void OemCodePages()
    {
        var cp437 = new Collation(0x00D0_0409, 32);
        var cp850 = new Collation(0x00D0_0409, 42);
        byte[] bytes = [(byte)'A', 0x82, 0x9B, 0x9E, 0xB5, 0xD5, 0xE0, 0xEE, 0xFD, 0xFE, 0xFF];
        Assert.Equal("Aé¢₧╡╒αε²■\u00A0", cp437.DecodeText(bytes));
        Assert.Equal("Aéø×ÁıÓ¯²■\u00A0", cp850.DecodeText(bytes));
        var all = Enumerable.Range(0, 256).Select(b => (byte)b).ToArray();
        foreach (var collation in new[] { cp437, cp850 })
        {
            Assert.Equal(all, collation.EncodeText(collation.DecodeText(all)));
            Assert.Null(collation.EncodeText("€")); // It came after both.
        }
    }

    [Fact]
    public void EveryCodePageIsThere()
    {
        for (var sortId = 0; sortId <= byte.MaxValue; sortId++)
        {
            Assert.Equal("a", new Collation(0x00D0_0409, (byte)sortId).DecodeText("a"u8));
        }

        for (uint lcid = 0; lcid <= ushort.MaxValue; lcid++)
        {
            Assert.Equal("a", new Collation(lcid, 0).DecodeText("a"u8));
        }
    }

    private static TdsTime Time(int hours, int minutes, int seconds, int ticks) =>
        TdsTime.FromTicks(new TimeSpan(hours, minutes, seconds).Ticks + ticks)!.Value;
}
