using Devolutions.HvManager.Core;
using Xunit;

namespace Devolutions.HvManager.Tests;

public sealed class ClientTests
{
    [Fact]
    public void ExtractsGuidFromWmiObjectPaths()
    {
        const string path =
            @"\\HOST\root\virtualization\v2:Msvm_VirtualEthernetSwitch.CreationClassName=""Msvm_VirtualEthernetSwitch"",Name=""85979597-74BD-4676-B928-96489C6C6AC2""";
        Assert.Equal("85979597-74BD-4676-B928-96489C6C6AC2", HyperVClient.ExtractGuid(path));
        Assert.Null(HyperVClient.ExtractGuid("no-guid-here"));
    }

    [Fact]
    public void ParsesCimXmlVhdProperties()
    {
        const string xml = """
            <INSTANCE CLASSNAME="Msvm_VirtualHardDiskSettingData">
                <PROPERTY NAME="Path" TYPE="string"><VALUE>C:\VMs\disk &amp; 1.vhdx</VALUE></PROPERTY>
                <PROPERTY NAME="Format" TYPE="uint16"><VALUE>3</VALUE></PROPERTY>
                <PROPERTY NAME="MaxInternalSize" TYPE="uint64"><VALUE>136365211648</VALUE></PROPERTY>
            </INSTANCE>
            """;
        Assert.Equal(@"C:\VMs\disk & 1.vhdx", HyperVClient.ExtractCimXmlProp(xml, "Path"));
        Assert.Equal(3UL, HyperVClient.ExtractCimXmlU64(xml, "Format"));
        Assert.Equal(136_365_211_648UL, HyperVClient.ExtractCimXmlU64(xml, "MaxInternalSize"));
    }

    [Fact]
    public void APropertyWithoutValueDoesNotTakeTheNextOne()
    {
        const string xml =
            """<INSTANCE CLASSNAME="X"><PROPERTY NAME="A" TYPE="string"></PROPERTY><PROPERTY NAME="B" TYPE="string"/><PROPERTY NAME="C" TYPE="string"><VALUE>&amp;lt;</VALUE></PROPERTY></INSTANCE>""";
        Assert.Null(HyperVClient.ExtractCimXmlProp(xml, "A"));
        Assert.Null(HyperVClient.ExtractCimXmlProp(xml, "B"));
        Assert.Equal("&lt;", HyperVClient.ExtractCimXmlProp(xml, "C"));
    }

    [Fact]
    public void RelativePathsKeepTheColonsOfKeys()
    {
        const string relative = @"Msvm_X.InstanceID=""Microsoft:1""";
        Assert.Equal(relative, HyperVClient.RelativeObjectPath($@"root\virtualization\v2:{relative}"));
        Assert.Equal(relative, HyperVClient.RelativeObjectPath(relative));
    }

    [Fact]
    public void DatesOfRowsReadAsTheirDmtfText()
    {
        var date = new DateTimeOffset(2026, 12, 30, 14, 30, 25, TimeSpan.FromHours(-5));
        Assert.Equal("20261230143025.000000-300", RowExtensions.AsText(date));
        Assert.Equal("2026-12-30 19:30:25", Format.ShowDateTime(Format.ParseDateTime(RowExtensions.AsText(date)!)!.Value, TimeSpan.Zero));
        var interval = RowExtensions.AsText(TimeSpan.FromSeconds(3725))!;
        Assert.Equal("00000000010205.000000:000", interval);
        Assert.Equal(3725U, Format.ParseWmiIntervalSeconds(interval));
    }
}
