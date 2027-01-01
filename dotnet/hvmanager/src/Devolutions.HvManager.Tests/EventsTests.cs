using Devolutions.HvManager.Core;
using Xunit;

namespace Devolutions.HvManager.Tests;

public sealed class EventsTests
{
    [Fact]
    public void OnlyTheChannelsOfHyperVForAdministrators()
    {
        Assert.True(HyperVClient.IsHyperVChannel("Microsoft-Windows-Hyper-V-VMMS-Admin"));
        Assert.True(HyperVClient.IsHyperVChannel("Microsoft-Windows-Hyper-V-Worker-Operational"));
        Assert.True(HyperVClient.IsHyperVChannel("Microsoft-Windows-Hyper-V-Guest-Drivers/Admin"));
        Assert.False(HyperVClient.IsHyperVChannel("Microsoft-Windows-Hyper-V-VMMS-Storage"));
        Assert.False(HyperVClient.IsHyperVChannel("Microsoft-Windows-Hyper-V-Worker-Analytic"));
        Assert.False(HyperVClient.IsHyperVChannel("System"));
        Assert.False(HyperVClient.IsHyperVChannel("Microsoft-Windows-Kernel-Power/Admin"));
    }
}

/// <summary>Opt-in read of the events of the local host (<c>HVMANAGER_LIVE_LOCAL=1</c>).</summary>
public sealed class EventsLiveTests
{
    [Fact]
    public async Task LiveLocalHyperVEventsHaveTheirMessages()
    {
        if (Environment.GetEnvironmentVariable("HVMANAGER_LIVE_LOCAL") != "1")
        {
            return;
        }

        var client = await HyperVClient.ConnectAsync(ServerConnectionConfig.Local());
        await using (client)
        {
            var events = await client.ListHyperVEventsAsync(50);
            Assert.Null(events.ClassicReason);
            Assert.NotEmpty(events.Events);
            Assert.All(events.Events, e => Assert.StartsWith("Microsoft-Windows-Hyper-V", e.LogFile, StringComparison.Ordinal));
            Assert.Contains(events.Events, e => e.Message.Length != 0);
        }
    }
}
