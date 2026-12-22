using Devolutions.IronWmi.Wmio;
using Devolutions.IronWmi.WsMan;
using Xunit;
using Cim = Devolutions.IronWmi.WsMan.Cim;

namespace Devolutions.IronWmi.Tests.WsMan;

public class CimValueTests
{
    /// <summary>The typed half of the Rust <c>instance_values</c> test.</summary>
    [Fact]
    public void InstanceValuesAsCimValues()
    {
        var element = Xml.Parse(
            """
            <p:Win32_Thing xmlns:p="u" xmlns:cim="c" xmlns:xsi="x" xsi:type="p:Win32_Thing_Type">
            <p:Count>42</p:Count><p:Tags>x</p:Tags><p:Tags>y</p:Tags>
            <p:When><cim:Datetime>2026-12-20T08:45:29.557429-05:00</cim:Datetime></p:When></p:Win32_Thing>
            """);
        var instance = Instance.FromElement(element);
        Assert.Equal(new CimValue.Uint32(42), instance.Get("Count")!.ToCim(CimBaseType.Uint32));
        Assert.Equal(
            new CimValue.Array([new CimValue.String("x"), new CimValue.String("y")]),
            instance.Get("Tags")!.ToCimUntyped());
        Assert.Equal(new CimValue.DateTime("20261220084529.557429-300"), instance.Get("When")!.ToCimUntyped());
    }

    [Fact]
    public void PropertiesRoundtrip()
    {
        var x = Cim.PropertiesXml(
            "Create_INPUT",
            "http://r/Win32_Process",
            [
                ("CommandLine", Value.FromCim(new CimValue.String("a<b"))!),
                ("Flags", Value.FromCim(new CimValue.Uint32(3))!),
                ("Nothing", Value.Null),
            ]);
        var wrapped = $"<r xmlns:xsi=\"x\">{x}</r>";
        var instance = Instance.FromElement(Xml.Parse(wrapped).Children[0]);
        Assert.Equal("a<b", instance.Text("CommandLine"));
        Assert.Equal("3", instance.Text("Flags"));
        Assert.Equal(Value.Null, instance.Get("Nothing"));
    }

    [Fact]
    public void TextIsParsedByType()
    {
        static CimValue? To(string text, CimType type) => Value.Text(text).ToCim(type);

        Assert.Equal(new CimValue.Sint8(-128), To(" -128 ", CimBaseType.Sint8));
        Assert.Null(To("128", CimBaseType.Sint8));
        Assert.Equal(new CimValue.Uint8(255), To("+255", CimBaseType.Uint8));
        Assert.Null(To("-0", CimBaseType.Uint8));
        Assert.Null(To("256", CimBaseType.Uint8));
        Assert.Equal(new CimValue.Sint16(-5), To("-5", CimBaseType.Sint16));
        Assert.Equal(new CimValue.Uint16(65535), To("65535", CimBaseType.Uint16));
        Assert.Equal(new CimValue.Sint32(int.MinValue), To("-2147483648", CimBaseType.Sint32));
        Assert.Equal(new CimValue.Sint64(long.MaxValue), To("9223372036854775807", CimBaseType.Sint64));
        Assert.Equal(new CimValue.Uint64(ulong.MaxValue), To("18446744073709551615", CimBaseType.Uint64));
        Assert.Null(To("18446744073709551616", CimBaseType.Uint64));
        Assert.Null(To("1 2", CimBaseType.Uint32));
        Assert.Null(To("0x10", CimBaseType.Uint32));
        Assert.Null(To("1_000", CimBaseType.Uint32));
        Assert.Null(To("", CimBaseType.Uint32));
        Assert.Null(To("+", CimBaseType.Sint32));
        Assert.Equal(new CimValue.Real64(1.5), To("1.5", CimBaseType.Real64));
        Assert.Equal(new CimValue.Real64(1e-3), To("1E-3", CimBaseType.Real64));
        Assert.Equal(new CimValue.Real64(0.5), To(".5", CimBaseType.Real64));
        Assert.Equal(new CimValue.Real64(5), To("5.", CimBaseType.Real64));
        Assert.Equal(new CimValue.Real32(float.NegativeInfinity), To("-inf", CimBaseType.Real32));
        Assert.Equal(new CimValue.Real64(double.PositiveInfinity), To("Infinity", CimBaseType.Real64));
        Assert.True(To("NaN", CimBaseType.Real64) is CimValue.Real64 nan && double.IsNaN(nan.Value));
        Assert.Null(To(".", CimBaseType.Real64));
        Assert.Null(To("1e", CimBaseType.Real64));
        Assert.Null(To("1,5", CimBaseType.Real64));
        Assert.Equal(new CimValue.Boolean(true), To("TRUE", CimBaseType.Boolean));
        Assert.Equal(new CimValue.Boolean(false), To("0", CimBaseType.Boolean));
        Assert.Null(To("yes", CimBaseType.Boolean));
        Assert.Equal(new CimValue.Char16('A'), To("AB", CimBaseType.Char16));
        Assert.Null(To("\U0001F600", CimBaseType.Char16));
        Assert.Null(To("", CimBaseType.Char16));
        Assert.Equal(new CimValue.DateTime("not a date"), To(" not a date ", CimBaseType.DateTime));
        Assert.Equal(new CimValue.String(" a "), To(" a ", CimBaseType.String));
        Assert.Equal(new CimValue.Reference(" r "), To(" r ", CimBaseType.Reference));
        Assert.Null(To("x", CimBaseType.Object));
        Assert.Null(Value.Null.ToCim(CimBaseType.String));
        Assert.Null(Value.Null.ToCim(CimType.ArrayOf(CimBaseType.String)));
        Assert.Equal(new CimValue.Array([new CimValue.Uint8(1)]), To("1", CimType.ArrayOf(CimBaseType.Uint8)));
        Assert.Null(new Value.ArrayValue([Value.Text("1"), Value.Text("x")]).ToCim(CimType.ArrayOf(CimBaseType.Uint8)));
        Assert.Null(new Value.ArrayValue([Value.Text("1")]).ToCim(CimBaseType.Uint8));
        Assert.Null(new Value.InstanceValue(new Instance()).ToCim(CimBaseType.String));
        Assert.Equal(new CimValue.DateTime("P1D"), new Value.IntervalValue("P1D").ToCim(CimBaseType.Uint8));
        Assert.Null(new Value.DateTimeValue("bad").ToCim(CimBaseType.DateTime));
        Assert.Equal(
            new CimValue.Reference("C.K=\"1\""),
            new Value.ReferenceValue(new Reference { ResourceUri = "http://r/C", Selectors = [("K", "1")] }).ToCim(CimBaseType.String));
    }

    [Fact]
    public void CimValuesAsText()
    {
        static string? Text(CimValue value) => (Value.FromCim(value) as Value.TextValue)?.Content;

        Assert.Equal("true", Text(new CimValue.Boolean(true)));
        Assert.Equal("A", Text(new CimValue.Char16('A')));
        Assert.Null(Value.FromCim(new CimValue.Char16(0xD800)));
        Assert.Equal("-12", Text(new CimValue.Sint8(-12)));
        Assert.Equal("18446744073709551615", Text(new CimValue.Uint64(ulong.MaxValue)));
        Assert.Equal("1.5", Text(new CimValue.Real64(1.5)));
        Assert.Equal("1", Text(new CimValue.Real64(1)));
        Assert.Equal("-0", Text(new CimValue.Real64(-0.0)));
        Assert.Equal("100000000000000000000", Text(new CimValue.Real64(1e20)));
        Assert.Equal("0.00000015", Text(new CimValue.Real64(1.5e-7)));
        Assert.Equal("0.1", Text(new CimValue.Real32(0.1f)));
        Assert.Equal("16777216", Text(new CimValue.Real32(16777216f)));
        Assert.Equal("inf", Text(new CimValue.Real64(double.PositiveInfinity)));
        Assert.Equal("-inf", Text(new CimValue.Real32(float.NegativeInfinity)));
        Assert.Equal("NaN", Text(new CimValue.Real64(double.NaN)));
        Assert.Equal("r", Text(new CimValue.Reference("r")));
        Assert.Equal("x", Text(new CimValue.DateTime("x")));
        Assert.Equal(
            new Value.DateTimeValue("2026-12-20T08:45:29.557429-05:00"),
            Value.FromCim(new CimValue.DateTime("20261220084529.557429-300")));
        Assert.Equal(
            new Value.ArrayValue([Value.Text("1"), Value.Text("2")]),
            Value.FromCim(new CimValue.Array([new CimValue.Uint16(1), new CimValue.Uint16(2)])));
    }

    [Fact]
    public void EmbeddedObjectsNeedANamespace()
    {
        var classPart = new ClassPart
        {
            Name = "Win32_ProcessStartup",
            Properties =
            [
                new Property("PriorityClass", CimBaseType.Uint32, 0, 0),
                new Property("Title", CimBaseType.String, 1, 0),
            ],
        };
        var startup = InstanceType.OfClass(classPart);
        startup.Set("PriorityClass", new CimValue.Uint32(16384));
        var value = new CimValue.Object(ObjectBlock.Instance(startup));

        Assert.Null(Value.FromCim(value));
        var embedded = Assert.IsType<Value.InstanceValue>(Value.FromCimIn(value, "root\\cimv2")).Instance;
        Assert.Equal("Win32_ProcessStartup", embedded.ClassName);
        Assert.Equal(
            "http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_ProcessStartup",
            embedded.ResourceUri);

        // NULL properties are left out.
        Assert.Equal([("PriorityClass", (Value)Value.Text("16384"))], embedded.Properties);

        var classValue = new CimValue.Object(ObjectBlock.Class(new ClassType()));
        Assert.Null(Value.FromCimIn(classValue, "root\\cimv2"));
    }
}
