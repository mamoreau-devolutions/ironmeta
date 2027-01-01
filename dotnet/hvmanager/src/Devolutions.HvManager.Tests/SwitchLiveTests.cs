using Devolutions.HvManager.Core;
using Xunit;

namespace Devolutions.HvManager.Tests;

/// <summary>
/// Opt-in tests of the virtual switch manager, on disposable switches of the local host (<c>HVMANAGER_LIVE_CRUD=1</c>). They
/// are never external: the network of the host stays as it is.
/// </summary>
public sealed class SwitchLiveTests
{
    /// <summary>What Hyper-V answers for a resource that the host does not have.</summary>
    private const uint NotSupported = 32776;
    private const string Name = "hvmanager-live-switch";
    private const string Renamed = "hvmanager-live-switch-2";

    private static bool IsSet(string variable) => Environment.GetEnvironmentVariable(variable) == "1";

    private static VirtualSwitch Ours(SwitchSettings settings) =>
        settings.Switches.First(s => s.Name is Name or Renamed).Copy();

    /// <summary>Save a change of the disposable switch and read the switches again.</summary>
    private static async Task<SwitchSettings> ChangeAsync(HyperVClient client, SwitchSettings old, Action<VirtualSwitch> edit)
    {
        var wanted = old.Copy();
        edit(wanted.Switch(Ours(old).Id) ?? throw new InvalidOperationException("switch"));
        await client.SaveSwitchSettingsAsync(old, wanted);
        var (settings, _) = await client.SwitchSettingsAsync();
        return settings;
    }

    [Fact]
    public async Task SwitchesAreRead()
    {
        if (!IsSet("HVMANAGER_LIVE_LOCAL"))
        {
            return;
        }

        await using var client = await HyperVClient.ConnectAsync(ServerConnectionConfig.Local());
        var (settings, _) = await client.SwitchSettingsAsync();
        Assert.Equal(settings.Switches.Count, (await client.ListSwitchesAsync()).Count);
    }

    [Fact]
    public async Task SwitchesAreEdited()
    {
        if (!IsSet("HVMANAGER_LIVE_CRUD"))
        {
            return;
        }

        await using var client = await HyperVClient.ConnectAsync(ServerConnectionConfig.Local());
        var (original, host) = await client.SwitchSettingsAsync();
        Assert.NotEmpty(host.Adapters);
        Assert.Contains(original.Switches, s => s.IsDefaultSwitch);

        var wanted = original.Copy();
        wanted.Switches.Add(new VirtualSwitch
        {
            Id = "new",
            Name = Name,
            Notes = "Disposable",
            SwitchType = VirtualSwitchType.Internal,
            VlanId = 7,
        });
        await client.SaveSwitchSettingsAsync(original, wanted);
        string? result;
        try
        {
            result = await EditDisposableSwitchAsync(client);
        }
        catch (HvException e)
        {
            result = e.Message;
        }

        // Whatever was seen above, the host ends as it was.
        var (before, _) = await client.SwitchSettingsAsync();
        await client.SaveSwitchSettingsAsync(before, original.Copy());
        var (after, _) = await client.SwitchSettingsAsync();
        Assert.Equal(original, after);
        Assert.Null(result);
    }

    /// <summary>The first check that fails, or null.</summary>
    private static async Task<string?> EditDisposableSwitchAsync(HyperVClient client)
    {
        var (settings, _) = await client.SwitchSettingsAsync();
        var virtualSwitch = Ours(settings);
        if (virtualSwitch.SwitchType != VirtualSwitchType.Internal)
        {
            return "internal";
        }

        if (virtualSwitch.VlanId != 7)
        {
            return "the virtual LAN is set";
        }

        if (virtualSwitch.Notes != "Disposable")
        {
            return "the notes are kept";
        }

        settings = await ChangeAsync(client, settings, s =>
        {
            s.Name = Renamed;
            s.VlanId = 8;
        });
        virtualSwitch = Ours(settings);
        if (virtualSwitch.Name != Renamed)
        {
            return "renamed";
        }

        if (virtualSwitch.VlanId != 8)
        {
            return "the virtual LAN is changed";
        }

        settings = await ChangeAsync(client, settings, s =>
        {
            s.SwitchType = VirtualSwitchType.Private;
            s.VlanId = null;
        });
        if (Ours(settings).HostPorts != 0)
        {
            return "private";
        }

        settings = await ChangeAsync(client, settings, s => s.SwitchType = VirtualSwitchType.Internal);
        virtualSwitch = Ours(settings);
        if (virtualSwitch.HostPorts != 1 || virtualSwitch.VlanId is not null)
        {
            return "internal again";
        }

        // Turn an extension off, or on, and swap two filters if the host has them.
        static SwitchExtension? Monitoring(VirtualSwitch s) =>
            s.Extensions.FirstOrDefault(e => e.Kind == SwitchExtensionKind.Monitoring);
        if (Monitoring(virtualSwitch) is not { } old)
        {
            return "no monitoring extension";
        }

        settings = await ChangeAsync(client, settings, s =>
        {
            var index = s.Extensions.FindIndex(e => e.Id == old.Id);
            s.Extensions[index] = s.Extensions[index] with { IsEnabled = !old.IsEnabled };
        });
        virtualSwitch = Ours(settings);
        if (Monitoring(virtualSwitch) is not { } toggled)
        {
            return "no monitoring extension";
        }

        if (toggled.IsEnabled == old.IsEnabled)
        {
            return "the extension is toggled";
        }

        if (virtualSwitch.Extensions.FirstOrDefault(e => virtualSwitch.CanMoveExtension(e.Id, true)) is not { } second)
        {
            return null;
        }

        var id = second.Id;
        var moved = virtualSwitch.Copy();
        moved.MoveExtension(id, true);
        settings = await ChangeAsync(client, settings, s => s.MoveExtension(id, true));
        return Ours(settings).Extensions.SequenceEqual(moved.Extensions) ? null : "the extensions are in another order";
    }

    [Fact]
    public async Task SansAreRead()
    {
        if (!IsSet("HVMANAGER_LIVE_LOCAL"))
        {
            return;
        }

        await using var client = await HyperVClient.ConnectAsync(ServerConnectionConfig.Local());
        var (settings, _) = await client.SanSettingsAsync();
        Assert.Null(settings.Problem());
    }

    /// <summary>A host without Fibre Channel adapter can have virtual SANs without ports.</summary>
    [Fact]
    public async Task SansAreEdited()
    {
        if (!IsSet("HVMANAGER_LIVE_CRUD"))
        {
            return;
        }

        await using var client = await HyperVClient.ConnectAsync(ServerConnectionConfig.Local());
        var (original, _) = await client.SanSettingsAsync();
        var wanted = original.Copy();
        wanted.Sans.Add(new VirtualSan { Id = "new", Name = "hvmanager-live-san", Notes = "Disposable" });
        try
        {
            await client.SaveSanSettingsAsync(original, wanted);
        }
        catch (HvException e) when (e.Kind == HvErrorKind.OperationFailed && e.Code == NotSupported)
        {
            // Windows clients have no virtual Fibre Channel.
            return;
        }

        var (created, _) = await client.SanSettingsAsync();
        wanted = created.Copy();
        var san = wanted.San("hvmanager-live-san") ?? throw new InvalidOperationException("the disposable SAN");
        san.Name = "hvmanager-live-san-2";
        san.Notes = "Changed";
        HvException? renameError = null;
        try
        {
            await client.SaveSanSettingsAsync(created, wanted);
        }
        catch (HvException e)
        {
            renameError = e;
        }

        var (before, _) = await client.SanSettingsAsync();
        await client.SaveSanSettingsAsync(before, original.Copy());
        Assert.Null(renameError);
        Assert.Equal("Disposable", created.San("hvmanager-live-san")?.Notes);
        Assert.Equal("Changed", before.San("hvmanager-live-san-2")?.Notes);
        var (after, _) = await client.SanSettingsAsync();
        Assert.Equal(original, after);
    }
}
