using Devolutions.HvManager.Core;
using Xunit;

namespace Devolutions.HvManager.Tests;

public sealed class MachinesTests
{
    [Fact]
    public void VersionsCompareByTheirNumbers()
    {
        Assert.True(HyperVClient.IsOlder("9.3", "12.0"));
        Assert.True(HyperVClient.IsOlder("11.1", "11.2"));
        Assert.False(HyperVClient.IsOlder("12.0", "12.0"));
        Assert.False(HyperVClient.IsOlder("", "12.0"));
    }

    [Fact]
    public void TheStatusTellsTheMostSpecificProblem()
    {
        Assert.Equal("No storage", HyperVClient.StatusText([16, 32795], ["Critical", "No storage"]));
        Assert.Equal("Critical", HyperVClient.StatusText([16], ["Critical"]));
        Assert.Equal("Degraded", HyperVClient.StatusText([3], []));
    }

    /// <summary>Opt-in reads of the virtual machines of the local host (<c>HVMANAGER_LIVE_LOCAL=1</c>).</summary>
    [Fact]
    public async Task LiveLocalMachinesReadOnly()
    {
        if (Environment.GetEnvironmentVariable("HVMANAGER_LIVE_LOCAL") != "1")
        {
            return;
        }

        var client = await HyperVClient.ConnectAsync(ServerConnectionConfig.Local());
        await using (client)
        {
            var vms = await client.ListVmsAsync();
            Assert.NotEmpty(vms);
            foreach (var vm in vms)
            {
                Assert.True(vm.Name.Length != 0 && Guid.TryParse(vm.Id, out _), vm.Id);
                var checkpoints = await client.ListCheckpointsAsync(vm.Id);
                Assert.Equal(vm.CheckpointCount, checkpoints.Count);
                var facts = await client.ConsoleFactsAsync(vm.Id);
                Assert.NotEqual(0, facts.Port);
                _ = await client.ConsoleMediaAsync(vm.Id);
                Assert.Null(await client.MovedToAsync(vm.Id, vm.Name));
            }
        }
    }
}
