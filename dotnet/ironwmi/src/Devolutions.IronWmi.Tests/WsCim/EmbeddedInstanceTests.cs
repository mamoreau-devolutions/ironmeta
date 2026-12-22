using Devolutions.IronWmi.WsCim;
using Devolutions.IronWmi.WsMan;
using Xunit;

namespace Devolutions.IronWmi.Tests.WsCim;

public class EmbeddedInstanceTests
{
    private static Instance Read(string properties) => WmiResponse.Instance(
        $"<s:Envelope xmlns:s=\"{Ns.Soap}\" xmlns:xsi=\"{Ns.Xsi}\"><s:Body><p:A>{properties}</p:A></s:Body></s:Envelope>");

    /// <summary><c>MSFT_TaskRepetitionPattern</c>, in the triggers of scheduled tasks, has an <c>Interval</c>.</summary>
    [Fact]
    public void PropertiesNamedLikeDates()
    {
        var instance = Read("<p:Repetition xsi:type=\"p1:MSFT_TaskRepetitionPattern_Type\"><p1:Duration>P1D</p1:Duration>"
            + "<p1:Interval>PT5M</p1:Interval></p:Repetition><p:Other xsi:type=\"p1:B_Type\"><p1:Datetime>1</p1:Datetime></p:Other>");
        var repetition = Assert.IsType<Value.InstanceValue>(instance.Get("Repetition")).Instance;
        Assert.Equal("MSFT_TaskRepetitionPattern", repetition.ClassName);
        Assert.Equal(("P1D", "PT5M"), (repetition.Text("Duration"), repetition.Text("Interval")));
        Assert.Equal("1", Assert.IsType<Value.InstanceValue>(instance.Get("Other")).Instance.Text("Datetime"));

        // The dates and intervals themselves, with or without a type.
        instance = Read("<p:T><cim:Interval>PT1S</cim:Interval></p:T>"
            + "<p:U xsi:type=\"cim:cimDateTime\"><cim:Datetime>2026-12-20T08:45:29Z</cim:Datetime></p:U>");
        Assert.Equal(new Value.IntervalValue("PT1S"), instance.Get("T"));
        Assert.Equal(new Value.DateTimeValue("2026-12-20T08:45:29Z"), instance.Get("U"));
    }

    /// <summary>A row is the same with both clients: WinRM writes intervals as <c>xs:duration</c>.</summary>
    [Theory]
    [InlineData("P1DT2H3M4.000005S", "1.02:03:04.0000050")]
    [InlineData("PT0S", "00:00:00")]
    [InlineData("P400D", "400.00:00:00")]
    [InlineData("00000001020304.000005:000", "1.02:03:04.0000050")]
    [InlineData("P1Y", null)]
    [InlineData("P2M", null)]
    [InlineData("P99999999999999D", null)]
    [InlineData("P", null)]
    public void Intervals(string text, string? expected)
    {
        var schema = new ClassSchema { Name = "A", Properties = [new PropertySchema { Name = "T", Type = Devolutions.IronWmi.Wmio.CimBaseType.DateTime }] };
        var row = WmiRow.From(TypedInstance.New(schema, Read($"<p:T><cim:Interval>{text}</cim:Interval></p:T>")));
        Assert.Equal(expected is null ? text : TimeSpan.Parse(expected, System.Globalization.CultureInfo.InvariantCulture), row["T"]);
    }
}
