using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.Dialogs;
using Xunit;

namespace Devolutions.HvManager.Tests;

// The tests of dialogs/host_settings.rs, switch_manager.rs and san_manager.rs.
public sealed class HostDialogsTests
{
    [Fact]
    public void NetworksAreAddressesOrCidr()
    {
        Assert.Equal(("10.0.10.0", (byte)24, (string?)null), HostSettingsDialog.ParseNetwork(" 10.0.10.0/24 "));
        Assert.Equal(("10.0.10.5", (byte)32, (string?)null), HostSettingsDialog.ParseNetwork("10.0.10.5"));
        Assert.Equal(("2001:db8::", (byte)64, (string?)null), HostSettingsDialog.ParseNetwork("2001:db8::/64"));
        foreach (var wrong in new[] { "", "host", "10.0.0.0/33", "10.0.0.0/x", "127.0.0.1", "169.254.1.1", "fe80::1" })
        {
            Assert.NotNull(HostSettingsDialog.ParseNetwork(wrong).Problem);
        }
    }

    private static SwitchDraft SwitchDraft()
    {
        static PhysicalNetworkAdapter Adapter(string id, bool isEnabled) => new() { Id = id, IsEnabled = isEnabled };
        var settings = new SwitchSettings
        {
            Switches =
            [
                new VirtualSwitch
                {
                    Id = "lan",
                    Path = "path",
                    Name = "LAN",
                    SwitchType = VirtualSwitchType.External,
                    Adapter = "one",
                    IsShared = true,
                    VlanId = 9,
                },
            ],
            MinMacAddress = "00-15-5D-00-00-00",
            MaxMacAddress = "00-15-5D-00-00-FF",
        };
        return new SwitchDraft
        {
            Saved = settings,
            Wanted = settings.Copy(),
            Host = new SwitchHost { Adapters = [Adapter("off", false), Adapter("one", true), Adapter("two", true)] },
        };
    }

    [Fact]
    public void NewExternalSwitchesGetAFreeAdapter()
    {
        var draft = SwitchDraft();
        var id = draft.AddSwitch();
        var created = draft.Wanted.Switch(id);
        Assert.NotNull(created);
        Assert.Equal("two", created.Adapter);
        Assert.True(created.IsShared);
        Assert.Null(draft.Wanted.Problem());
    }

    [Fact]
    public void GoingBackToTheTypeOfASwitchRestoresItsConnection()
    {
        var draft = SwitchDraft();
        draft.SetType("lan", VirtualSwitchType.Private);
        var changed = draft.Wanted.Switch("lan");
        Assert.NotNull(changed);
        Assert.Equal(("", (ushort?)null), (changed.Adapter, changed.VlanId));
        draft.SetType("lan", VirtualSwitchType.External);
        Assert.Equal(draft.Saved, draft.Wanted);
    }

    [Fact]
    public void NewSansHaveTheirOwnName()
    {
        var draft = new SanDraft { Saved = new SanSettings(), Wanted = new SanSettings(), Ports = [] };
        draft.AddSan();
        draft.AddSan();
        Assert.Equal([SanManager.NewName, "New Fibre Channel SAN (2)"], draft.Wanted.Sans.Select(san => san.Name));
    }
}
