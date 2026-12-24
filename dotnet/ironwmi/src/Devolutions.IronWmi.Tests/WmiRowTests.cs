using Devolutions.IronWmi.Wmio;
using Devolutions.IronWmi.WsCim;
using Xunit;

namespace Devolutions.IronWmi.Tests;

public class WmiRowTests
{
    private static WmiRow Row(params (string, CimValue?)[] properties) =>
        WmiRow.From(new TypedInstance { ClassName = "Test", Properties = [.. properties] });

    [Fact]
    public void Dates()
    {
        Assert.Equal(
            new DateTimeOffset(2026, 12, 20, 8, 45, 29, TimeSpan.FromMinutes(-300)).AddMicroseconds(557429),
            WmiRow.ParseDate("20261220084529.557429-300"));
        Assert.Equal(new TimeSpan(1, 2, 3, 4, 0, 5), WmiRow.ParseDate("00000001020304.000005:000"));
        Assert.Equal(new DateTimeOffset(2024, 2, 29, 0, 0, 0, TimeSpan.Zero), WmiRow.ParseDate("20240229000000.000000+000"));
    }

    [Theory]
    [InlineData("")]
    [InlineData("20261220******.******+***")]
    [InlineData("20261320084529.557429-300")]
    [InlineData("20250229000000.000000+000")]
    [InlineData("20261220084529.557429-999")]
    [InlineData("20261220084529.557429 300")]
    [InlineData("20261220084529,557429-300")]
    [InlineData("20261220246060.000000+000")]
    [InlineData("99999999000000.000000:000")]
    [InlineData("00010101000000.000000+840")]
    [InlineData("99991231235959.000000-840")]
    public void NoDates(string value) => Assert.Null(WmiRow.ParseDate(value));

    [Theory]
    [InlineData("", "")]
    [InlineData("A", "A")]
    [InlineData("A=@", "A=@")]
    [InlineData("\\\\HOST\\root\\cimv2:A.K=\"v\"", "A.K=\"v\"")]
    [InlineData("//./ROOT/CIMV2:A.K=\"C:\"", "A.K=\"C:\"")]
    [InlineData("\\\\HOST\\root\\other:A.K=1", "root\\other:A.K=\"1\"")]
    [InlineData("root\\cimv2:A=5", "A=\"5\"")]
    [InlineData("\\\\HOST:A.K=\"v\"", "A.K=\"v\"")]
    [InlineData("A.I=1,J=TRUE,K=\"a=b,c\\\"=d\\\\\",L=-2", "A.I=\"1\",J=\"TRUE\",K=\"a=b,c\\\"=d\\\\\",L=\"-2\"")]
    [InlineData("A.K=\"open\\", "A.K=\"open\\")]
    [InlineData("A.K=", "A.K=")]
    [InlineData("A.K=,L=2", "A.K=\"\",L=\"2\"")]
    public void Paths(string path, string expected) => Assert.Equal(expected, WmiRow.RelativePath(path, "root\\cimv2"));

    [Fact]
    public void Values()
    {
        var row = Row(
            ("Name", new CimValue.String("x")),
            ("Size", new CimValue.Uint64(ulong.MaxValue)),
            ("Count", new CimValue.Uint32(3)),
            ("Boot", new CimValue.DateTime("20261220084529.557429-300")),
            ("Partial", new CimValue.DateTime("20261220******.******+***")),
            ("Nothing", null),
            ("Addresses", new CimValue.Array([new CimValue.String("a"), new CimValue.String("b")])),
            ("Empty", new CimValue.Array([])),
            ("name", new CimValue.String("twice")));
        Assert.Equal(["Name", "Size", "Count", "Boot", "Partial", "Nothing", "Addresses", "Empty"], row.Keys);
        Assert.Equal("x", row["NAME"]);
        Assert.Equal(3u, row["Count"]);
        Assert.Equal(3, row.GetValue<int>("count"));
        Assert.Equal(3.0, row.GetValue<double>("count"));
        Assert.Equal("3", row.GetString("Count"));
        Assert.Throws<OverflowException>(() => row.GetValue<long>("Size"));
        Assert.Throws<InvalidCastException>(() => row.GetValue<int>("Name"));
        Assert.Throws<InvalidCastException>(() => row.GetValue<DateTimeOffset>("Partial"));
        Assert.Equal(2026, row.GetValue<DateTimeOffset>("Boot")!.Value.Year);
        Assert.Null(row["Nothing"]);
        Assert.Null(row.GetValue<int>("Nothing"));
        Assert.Null(row.GetValue<int>("Missing"));
        Assert.Throws<KeyNotFoundException>(() => row["Missing"]);
        Assert.Equal(["a", "b"], (string[])row["Addresses"]!);
        Assert.Equal(["a", "b"], row.GetArray<string>("Addresses"));
        Assert.Empty(row.GetArray<string>("Empty"));
        Assert.Empty(row.GetArray<string>("Missing"));
        Assert.Throws<InvalidCastException>(() => row.GetArray<int>("Addresses"));
    }

    /// <summary>An application casts them as it does others: the definition of the class tells the type, not the items.</summary>
    [Theory]
    [InlineData(CimBaseType.Uint8, typeof(byte))]
    [InlineData(CimBaseType.Sint16, typeof(short))]
    [InlineData(CimBaseType.Uint32, typeof(uint))]
    [InlineData(CimBaseType.Real64, typeof(double))]
    [InlineData(CimBaseType.Boolean, typeof(bool))]
    [InlineData(CimBaseType.Char16, typeof(char))]
    [InlineData(CimBaseType.String, typeof(string))]
    [InlineData(CimBaseType.Reference, typeof(string))]
    [InlineData(CimBaseType.DateTime, typeof(DateTimeOffset))]
    [InlineData(CimBaseType.Object, typeof(WmiRow))]
    public void ArraysWithoutItemsHaveTheirType(CimBaseType type, Type expected)
    {
        var instance = InstanceType.OfClass(new ClassPart
        {
            Name = "A",
            Properties = [new Property("Items", CimType.ArrayOf(type), 0, 0)],
        });
        instance.Set("Items", new CimValue.Array([]));
        var decoded = ObjectBlock.DecodeExact(ObjectBlock.Instance(instance).Encode()).AsInstance()!;
        var items = Assert.IsAssignableFrom<Array>(WmiRow.From(decoded)["Items"]);
        Assert.Equal((expected, 0), (items.GetType().GetElementType(), items.Length));
        Assert.Equal(expected, WmiRow.From(instance)["Items"]!.GetType().GetElementType());
        if (type is CimBaseType.String or CimBaseType.Reference)
        {
            instance.Set("Items", new CimValue.Array([CimValue.Null.Instance]));
            decoded = ObjectBlock.DecodeExact(ObjectBlock.Instance(instance).Encode()).AsInstance()!;
            Assert.Null(Assert.Single((string?[])WmiRow.From(decoded)["Items"]!));
        }
    }
}
