using Devolutions.HvManager.Core;
using Xunit;

namespace Devolutions.HvManager.Tests;

public sealed class NetworkTests
{
    private static VirtualSwitch Switch(string id, VirtualSwitchType switchType, string adapter) => new()
    {
        Id = id,
        Path = "path",
        Name = id,
        SwitchType = switchType,
        Adapter = adapter,
        IsShared = true,
    };

    private static SwitchSettings Settings(List<VirtualSwitch> switches) => new()
    {
        Switches = switches,
        MinMacAddress = "00-15-5D-00-00-00",
        MaxMacAddress = "00-15-5D-00-00-FF",
    };

    private static SwitchExtension Extension(string id, SwitchExtensionKind kind, string parent) =>
        new() { Id = id, Kind = kind, Parent = parent };

    [Fact]
    public void SwitchesNeedANameAndTheirOwnAdapter()
    {
        var wanted = Settings([
            Switch("a", VirtualSwitchType.External, "nic"),
            Switch("b", VirtualSwitchType.External, "nic"),
        ]);
        Assert.Equal("b", Assert.IsType<SwitchProblem.Switch>(wanted.Problem()).Id);
        wanted.Switches[1].Adapter = "";
        Assert.Equal("b", Assert.IsType<SwitchProblem.Switch>(wanted.Problem()).Id);
        wanted.Switches[1].SwitchType = VirtualSwitchType.Private;
        Assert.Null(wanted.Problem());
        wanted.Switches[0].Name = " ";
        Assert.Equal("a", Assert.IsType<SwitchProblem.Switch>(wanted.Problem()).Id);
    }

    [Fact]
    public void AddressRangesAreChecked()
    {
        var wanted = Settings([]);
        Assert.Null(wanted.Problem());
        wanted.MaxMacAddress = "00155CFFFFFF";
        Assert.IsType<SwitchProblem.MacAddresses>(wanted.Problem());
        wanted.MaxMacAddress = "00-15-5D-00-FF";
        Assert.IsType<SwitchProblem.MacAddresses>(wanted.Problem());
    }

    [Fact]
    public void OnlyExternalSwitchesDisturbTheNetwork()
    {
        var old = Settings([
            Switch("a", VirtualSwitchType.External, "nic"),
            Switch("b", VirtualSwitchType.Internal, ""),
        ]);
        Assert.Null(old.Disruption(old));
        var changed = old.Copy();
        changed.Switches.RemoveAt(1);
        changed.Switches[0].Notes = "changed";
        Assert.Null(old.Disruption(changed));
        changed.Switches[0].IsShared = false;
        Assert.Equal(NetworkDisruption.Disconnects, old.Disruption(changed));
        changed.Switches[0].SwitchType = VirtualSwitchType.Private;
        Assert.Equal(NetworkDisruption.Interrupts, old.Disruption(changed));
        Assert.Equal(NetworkDisruption.Interrupts, Settings([]).Disruption(old));
    }

    [Fact]
    public void ExtensionsMoveWithTheirPartsWithinTheirKind()
    {
        var virtualSwitch = new VirtualSwitch
        {
            Extensions =
            [
                Extension("capture", SwitchExtensionKind.Capture, ""),
                Extension("f1", SwitchExtensionKind.Filter, ""),
                Extension("f1-part", SwitchExtensionKind.Filter, "f1"),
                Extension("f2", SwitchExtensionKind.Filter, ""),
                Extension("forward", SwitchExtensionKind.Forwarding, ""),
            ],
        };
        Assert.False(virtualSwitch.CanMoveExtension("f1", true));
        Assert.False(virtualSwitch.CanMoveExtension("f2", false));
        Assert.False(virtualSwitch.CanMoveExtension("forward", true));
        virtualSwitch.MoveExtension("f2", true);
        Assert.Equal(["capture", "f2", "f1", "f1-part", "forward"], virtualSwitch.Extensions.Select(e => e.Id));
    }

    [Fact]
    public void ASwitchHasOneForwardingExtension()
    {
        var virtualSwitch = new VirtualSwitch
        {
            Extensions =
            [
                Extension("one", SwitchExtensionKind.Forwarding, ""),
                Extension("two", SwitchExtensionKind.Forwarding, ""),
            ],
        };
        Assert.Null(virtualSwitch.BlockingExtension("two"));
        virtualSwitch.Extensions[0] = virtualSwitch.Extensions[0] with { IsEnabled = true };
        Assert.Equal("one", virtualSwitch.BlockingExtension("two")?.Id);
        Assert.Null(virtualSwitch.BlockingExtension("one"));
    }

    [Fact]
    public void SanNamesAreUnique()
    {
        static VirtualSan San(string id, string name) => new() { Id = id, Name = name };
        var wanted = new SanSettings
        {
            Sans = [San("1", "Production"), San("2", "production")],
            NodeName = "C003FF0000FFFF00",
            MinPortName = "C003FF1234560000",
            MaxPortName = "C003FF123456FFFF",
        };
        Assert.Equal("2", Assert.IsType<SanProblem.San>(wanted.Problem()).Id);
        wanted.Sans[1].Name = "Test";
        Assert.Null(wanted.Problem());
        wanted.NodeName = wanted.NodeName[..^1];
        Assert.IsType<SanProblem.WorldWideNames>(wanted.Problem());
        wanted.AssignPort("2", "port", true);
        Assert.Equal("2", wanted.Owner("port")?.Id);
        wanted.AssignPort("2", "port", false);
        Assert.Null(wanted.Owner("port"));
    }
}
