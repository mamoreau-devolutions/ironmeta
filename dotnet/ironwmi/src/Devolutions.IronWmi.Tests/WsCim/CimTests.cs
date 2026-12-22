using Devolutions.IronWmi.WsCim;
using Devolutions.IronWmi.WsMan;
using Xunit;

namespace Devolutions.IronWmi.Tests.WsCim;

public partial class CimTests
{
    [Fact]
    public void AnOutOfRangeUtcOffsetIsRefused()
    {
        Assert.Null(CimXml.DatetimeToDmtf("2026-01-01T00:00:00+99999999:00"));
        Assert.Null(CimXml.DatetimeToDmtf("2026-01-01T00:00:00+17:00"));
        Assert.Equal("20260101000000.000000-300", CimXml.DatetimeToDmtf("2026-01-01T00:00:00-05:00"));
    }

    [Fact]
    public void Datetimes()
    {
        Assert.Equal("20261220084529.557429-300", CimXml.DatetimeToDmtf("2026-12-20T08:45:29.557429-05:00"));
        Assert.Equal("20261220084529.000000+000", CimXml.DatetimeToDmtf("2026-12-20T08:45:29Z"));
        Assert.Equal("20261220084529.500000+330", CimXml.DatetimeToDmtf("2026-12-20T08:45:29.5+05:30"));
        Assert.Equal("2026-12-20T08:45:29.557429-05:00", CimXml.DmtfToDatetime("20261220084529.557429-300"));
        Assert.Null(CimXml.DmtfToDatetime("00000001000000.000000:000"));
    }

    [Theory]
    [InlineData("")]
    [InlineData("2026-12-20")]
    [InlineData("2026-12T08:45:29Z")]
    [InlineData("2026-12-20T08:45Z")]
    [InlineData("2026-12-20T08:45:29.x Z")]
    [InlineData("2026-12-20T08:45:29+05")]
    [InlineData("2026-12-20T08:45:29+:30")]
    [InlineData("2026-12-20T8:45:29Z")]
    [InlineData("26-12-20T08:45:29Z")]
    [InlineData("2026-12-20T-5:00")]
    [InlineData("2026-12-20T08:45:29+0x:30")]
    public void MalformedDatetimesAreRefused(string text)
    {
        Assert.Null(CimXml.DatetimeToDmtf(text));
    }

    [Theory]
    [InlineData("")]
    [InlineData("20261220084529.557429-30")]
    [InlineData("20261220084529,557429-300")]
    [InlineData("2026122008452a.557429-300")]
    [InlineData("20261220084529.557429*300")]
    [InlineData("20261220084529.******+000")]
    public void MalformedDmtfDatetimesAreRefused(string text)
    {
        Assert.Null(CimXml.DmtfToDatetime(text));
    }

    [Fact]
    public void DatetimeEdges()
    {
        // Seven fraction digits are truncated; extra parts after the third are ignored, as in Rust.
        Assert.Equal("20261220084529.123456+000", CimXml.DatetimeToDmtf("2026-12-20T08:45:29.1234567Z"));
        Assert.Equal("20261220084529.000000+000", CimXml.DatetimeToDmtf("2026-12-20-x-y-zT08:45:29:99Z"));
        Assert.Equal("20261220084529.000000+000", CimXml.DatetimeToDmtf("2026-12-20T08:45:29-00:00"));
        Assert.Equal("20261220084529.000000+999", CimXml.DatetimeToDmtf("2026-12-20T08:45:29+16:39"));
        Assert.Equal("2026-12-20T08:45:29.000000+16:39", CimXml.DmtfToDatetime("20261220084529.000000+999"));
    }

    [Fact]
    public void InstanceValues()
    {
        var element = Xml.Parse(
            """
            <p:Win32_Thing xmlns:p="u" xmlns:cim="c" xmlns:xsi="x" xsi:type="p:Win32_Thing_Type">
            <p:Name>a &amp; b</p:Name><p:Count>42</p:Count><p:Tags>x</p:Tags><p:Tags>y</p:Tags>
            <p:Empty xsi:nil="true"/><p:When><cim:Datetime>2026-12-20T08:45:29.557429-05:00</cim:Datetime></p:When>
            <p:Ref><a:Address>http://x</a:Address><a:ReferenceParameters><w:ResourceURI>http://r/Win32_Service</w:ResourceURI>
            <w:SelectorSet><w:Selector Name="Name">Winmgmt</w:Selector></w:SelectorSet></a:ReferenceParameters></p:Ref>
            <p:Inner xsi:type="p:Inner_Type"><p:V>1</p:V></p:Inner></p:Win32_Thing>
            """);
        var instance = Instance.FromElement(element);
        Assert.Equal("Win32_Thing", instance.ClassName);
        Assert.Equal("a & b", instance.Text("name"));
        Assert.Equal(new Value.TextValue("42"), instance.Get("Count"));
        Assert.Equal(
            new Value.ArrayValue([Value.Text("x"), Value.Text("y")]),
            instance.Get("Tags"));
        Assert.Equal(Value.Null, instance.Get("Empty"));
        Assert.Equal(new Value.DateTimeValue("2026-12-20T08:45:29.557429-05:00"), instance.Get("When"));
        var reference = Assert.IsType<Value.ReferenceValue>(instance.Get("Ref")).Reference;
        Assert.Equal("Win32_Service.Name=\"Winmgmt\"", reference.ToPath());
        var inner = Assert.IsType<Value.InstanceValue>(instance.Get("Inner")).Instance;
        Assert.Equal("Inner", inner.ClassName);
        Assert.Equal("1", inner.Text("V"));
        Assert.Null(instance.Get("Missing"));
    }

    [Fact]
    public void IntervalsAndUntypedEmbeddedInstances()
    {
        var element = Xml.Parse(
            "<p:C><p:I><cim:Interval> P1DT2H </cim:Interval></p:I><p:E><p:V>1</p:V></p:E><p:T xsi:type=\"a:b:X_Type_Type\"><p:V/></p:T></p:C>");
        var instance = Instance.FromElement(element);
        Assert.Equal("P1DT2H", instance.Text("I"));
        var embedded = Assert.IsType<Value.InstanceValue>(instance.Get("E")).Instance;
        Assert.Null(embedded.ClassName);
        Assert.Equal("X", Assert.IsType<Value.InstanceValue>(instance.Get("T")).Instance.ClassName);
    }

    [Fact]
    public void PropertiesRoundtrip()
    {
        var x = CimXml.PropertiesXml(
            "Create_INPUT",
            "http://r/Win32_Process",
            [
                ("CommandLine", Value.Text("a<b")),
                ("Flags", Value.Text("3")),
                ("Nothing", Value.Null),
            ]);
        var wrapped = $"<r xmlns:xsi=\"x\">{x}</r>";
        var instance = Instance.FromElement(Xml.Parse(wrapped).Children[0]);
        Assert.Equal("a<b", instance.Text("CommandLine"));
        Assert.Equal("3", instance.Text("Flags"));
        Assert.Equal(Value.Null, instance.Get("Nothing"));
    }

    [Fact]
    public void EmbeddedInstanceInItsNamespace()
    {
        var startup = Instance.New("Win32_ProcessStartup", "http://r/Win32_ProcessStartup")
            .With("PriorityClass", Value.Text("16384"));
        var x = CimXml.PropertiesXml(
            "Create_INPUT",
            "http://r/Win32_Process",
            [("ProcessStartupInformation", new Value.InstanceValue(startup))]);
        Assert.Contains(
            "<p:ProcessStartupInformation xmlns:e0=\"http://r/Win32_ProcessStartup\" xsi:type=\"e0:Win32_ProcessStartup_Type\"><e0:PriorityClass>16384</e0:PriorityClass></p:ProcessStartupInformation>",
            x);
    }

    [Fact]
    public void ValuesAsXml()
    {
        var reference = Reference.New("root\\cimv2", "Win32_Service", [("Name", "a\"b")]);
        var nested = new Instance { ClassName = "N" }.With("V", Value.Text("1"));
        var x = CimXml.PropertiesXml(
            "M_INPUT",
            "u",
            [
                ("D", new Value.DateTimeValue("2026-12-20T08:45:29Z")),
                ("I", new Value.IntervalValue("P1D")),
                ("A", new Value.ArrayValue([Value.Text("1"), Value.Null])),
                ("R", new Value.ReferenceValue(reference)),
                ("E", new Value.InstanceValue(nested)),
            ]);
        Assert.Equal(
            "<p:M_INPUT xmlns:p=\"u\">"
            + "<p:D><cim:Datetime xmlns:cim=\"http://schemas.dmtf.org/wbem/wscim/1/common\">2026-12-20T08:45:29Z</cim:Datetime></p:D>"
            + "<p:I><cim:Interval xmlns:cim=\"http://schemas.dmtf.org/wbem/wscim/1/common\">P1D</cim:Interval></p:I>"
            + "<p:A>1</p:A><p:A xsi:nil=\"true\"/>"
            + "<p:R><a:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address><a:ReferenceParameters>"
            + "<w:ResourceURI>http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Service</w:ResourceURI>"
            + "<w:SelectorSet><w:Selector Name=\"Name\">a&quot;b</w:Selector></w:SelectorSet></a:ReferenceParameters></p:R>"
            + "<p:E xsi:type=\"N_Type\"><p:V>1</p:V></p:E>"
            + "</p:M_INPUT>",
            x);
        Assert.Equal("Win32_Service.Name=\"a\\\"b\"", reference.ToPath());
        Assert.Equal("Win32_Service", reference.ClassName);
        Assert.Equal("", new Reference().ClassName);
    }
}
