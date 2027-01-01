using Devolutions.HvManager.Core;
using Devolutions.IronWmi;
using Xunit;

namespace Devolutions.HvManager.Tests;

/// <summary>Opt-in test of the power actions and of checkpoints, on a disposable virtual machine (<c>HVMANAGER_LIVE_CRUD=1</c>).</summary>
public sealed class PowerLiveTests
{
    private const string Name = "hvmanager-live-power";

    private static async Task<VmSummary> SummaryAsync(HyperVClient client, string id) =>
        (await client.ListVmsAsync()).Single(vm => vm.Id.Equals(id, StringComparison.OrdinalIgnoreCase));

    internal static async Task RemoveAsync(HyperVClient client, string name)
    {
        foreach (var vm in await client.ListVmsAsync())
        {
            if (vm.Name == name)
            {
                try
                {
                    await client.VmPowerActionAsync(vm.Id, VirtualMachineAction.TurnOff);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    // It may be off already.
                }

                await client.VmDeleteAsync(vm.Id);
            }
        }
    }

    internal static async Task<(string Id, string Disk)> CreateAsync(HyperVClient client, string name, byte generation)
    {
        await RemoveAsync(client, name);
        var folder = (await client.HostSettingsAsync()).DefaultVhdPath;
        var disk = $@"{folder.TrimEnd('\\')}\{name}.vhdx";
        File.Delete(disk);
        var id = await client.CreateVmAsync(new NewVmSpec
        {
            Name = name,
            Generation = generation,
            StartupMemoryMb = 512,
            Disk = NewVmDisk.New(disk, 1),
            Installation = InstallSource.Later,
        });
        return (id, disk);
    }

    [Fact]
    public async Task LivePowerAndCheckpoints()
    {
        if (Environment.GetEnvironmentVariable("HVMANAGER_LIVE_CRUD") != "1")
        {
            return;
        }

        var client = await HyperVClient.ConnectAsync(ServerConnectionConfig.Local());
        await using (client)
        {
            var (id, disk) = await CreateAsync(client, Name, 2);
            try
            {
                await CheckAsync(client, id);
            }
            finally
            {
                await RemoveAsync(client, Name);
                File.Delete(disk);
            }
        }
    }

    private static async Task CheckAsync(HyperVClient client, string id)
    {
        var (saved, _) = await client.VmSettingsAsync(id, null);
        var wanted = saved.Copy();
        wanted.HasAutomaticCheckpoints = true;
        await client.SaveVmSettingsAsync(saved, wanted);

        var vm = await SummaryAsync(client, id);
        Assert.Equal(VmState.Off, vm.State);
        Assert.True(vm.HasAutomaticCheckpoints && vm.CurrentCheckpoint is null && !vm.IsUpgradable);
        Assert.True(vm.CanMakeProductionCheckpoint && vm.Status.Length == 0);
        Assert.True(vm.Allows(VmAction.Start) && !vm.Allows(VmAction.Revert));

        // A start takes a checkpoint, which disappears once the machine is off.
        await client.VmStartAsync(id, false);
        vm = await SummaryAsync(client, id);
        Assert.Equal(VmState.Running, vm.State);
        Assert.True(vm.CurrentCheckpoint?.IsAutomatic);
        var details = await client.VmDetailsAsync(id);
        Assert.Equal(512ul, details.Devices.Memory.StartupMb);
        Assert.Single(details.Devices.Adapters);
        Assert.Equal(AdapterConnection.Disconnected, details.Devices.Adapters[0].Connection);
        Assert.True(details.Devices.Adapters[0].Status is null && !details.IsClustered);

        // The screen is there some time after the start.
        await Task.Delay(TimeSpan.FromSeconds(4));
        Assert.NotNull(await client.VmThumbnailAsync(id));
        Assert.False(details.Checkpoints[0].HasChildren);

        // No guest answers.
        var error = await Assert.ThrowsAnyAsync<Exception>(() => client.VmShutDownAsync(id, false, "test"));
        Assert.False(error.IsGuestLocked(), error.Message);
        await client.VmTurnOffAsync(id);
        Assert.Equal(0, (await SummaryAsync(client, id)).CheckpointCount);

        // It can go back to the one of the last start, here after the host lost its power.
        await client.VmStartAsync(id, false);
        await client.VmPowerActionAsync(id, VirtualMachineAction.TurnOff);
        var first = (await SummaryAsync(client, id)).CurrentCheckpoint!.Id;
        await client.VmStartAsync(id, true);
        Assert.Equal(first, (await SummaryAsync(client, id)).CurrentCheckpoint!.Id);
        await client.VmPowerActionAsync(id, VirtualMachineAction.TurnOff);
        await client.VmStartAsync(id, false);
        var second = (await SummaryAsync(client, id)).CurrentCheckpoint!.Id;
        Assert.NotEqual(first, second);
        Assert.Equal(1, (await SummaryAsync(client, id)).CheckpointCount);

        // To revert to it turns the machine off, and deletes it.
        await client.RevertToCurrentCheckpointAsync(id);
        vm = await SummaryAsync(client, id);
        Assert.Equal((VmState.Off, 0), (vm.State, vm.CheckpointCount));

        // The user's own checkpoint of a machine that runs: applying it brings the machine back.
        var (checkpoint, taken) = await client.CreateCheckpointAsync(id, "off");
        Assert.Equal(CheckpointTaken.Normal, taken);
        await client.VmStartAsync(id, false);
        Assert.Equal(1, (await SummaryAsync(client, id)).CheckpointCount);
        var (running, _) = await client.CreateCheckpointAsync(id, "running");
        await client.ApplyCheckpointAsync(id, running.Id, false);
        Assert.Equal(VmState.Running, (await SummaryAsync(client, id)).State);
        await client.ApplyCheckpointAsync(id, checkpoint.Id, true);
        vm = await SummaryAsync(client, id);
        Assert.Equal((VmState.Off, 3), (vm.State, vm.CheckpointCount));
        Assert.True(vm.HasSavedState);

        var nodes = await client.ListCheckpointsAsync(id);
        Assert.True(nodes[0].HasChildren && nodes[0].IsCurrent && !nodes[2].HasChildren);
        Assert.True(vm.AllowsFor(nodes[0], CheckpointAction.DeleteSubtree));
        Assert.False(vm.AllowsFor(nodes[2], CheckpointAction.DeleteSubtree));
        var checkpointDetails = await client.CheckpointDetailsAsync(id, running.Id);
        Assert.Equal(512ul, checkpointDetails.Devices.Memory.StartupMb);
        Assert.Single(checkpointDetails.Devices.Adapters);

        await client.RenameCheckpointAsync(id, checkpoint.Id, " renamed ");
        Assert.Equal("renamed", (await client.ListCheckpointsAsync(id))[0].Name);
        await client.DeleteCheckpointAsync(id, checkpoint.Id, true);
        Assert.Equal(0, (await SummaryAsync(client, id)).CheckpointCount);
    }
}

/// <summary>Opt-in test of what the console asks of the host, on a disposable virtual machine (<c>HVMANAGER_LIVE_CRUD=1</c>).</summary>
public sealed class ConsoleLiveTests
{
    private const string Name = "hvmanager-live-console";

    [Fact]
    public async Task LiveConsoleOfAMachine()
    {
        if (Environment.GetEnvironmentVariable("HVMANAGER_LIVE_CRUD") != "1")
        {
            return;
        }

        var client = await HyperVClient.ConnectAsync(ServerConnectionConfig.Local());
        await using (client)
        {
            var (id, disk) = await PowerLiveTests.CreateAsync(client, Name, 1);
            try
            {
                await CheckAsync(client, id);
            }
            finally
            {
                await PowerLiveTests.RemoveAsync(client, Name);
                File.Delete(disk);
            }
        }
    }

    private static async Task WhileResettingAsync(Func<Task> action)
    {
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                await action();
                return;
            }
            catch (HvException) when (attempt < 20)
            {
                await Task.Delay(TimeSpan.FromMilliseconds(500));
            }
        }
    }

    private static async Task CheckAsync(HyperVClient client, string id)
    {
        var facts = await client.ConsoleFactsAsync(id);
        Assert.True(facts.Port != 0 && !facts.IsClustered && !facts.UsesHyperVSocket);
        var media = await client.ConsoleMediaAsync(id);
        Assert.Single(media.DvdDrives);
        Assert.Equal("", media.Floppy);
        Assert.Null(await client.MovedToAsync(id, Name));

        await Assert.ThrowsAnyAsync<Exception>(() => client.TypeCtrlAltDeleteAsync(id));
        await client.VmStartAsync(id, false);

        // The keyboard is there some time after the start.
        await Task.Delay(TimeSpan.FromSeconds(5));
        var vm = (await client.ListVmsAsync()).Single(vm => vm.Id.Equals(id, StringComparison.OrdinalIgnoreCase));
        Assert.Equal(EnhancedSession.NotReady, vm.EnhancedSession);
        Assert.False(vm.IsShielded);
        Assert.False(await client.IsConsoleInUseAsync(id));
        await client.TypeCtrlAltDeleteAsync(id);
        // Ctrl+Alt+Delete resets the guest, whose keyboard is gone for a moment.
        await WhileResettingAsync(() => client.TypeTextAsync(id, "Hello, 1!\r\n"));
        await WhileResettingAsync(() => client.TypeTextAsync(id, string.Concat(Enumerable.Repeat("long ", 500))));

        // While it runs.
        var folder = Directory.CreateTempSubdirectory("hvmanager-live-console");
        try
        {
            var file = Path.Join(folder.FullName, "shared.vmcz");
            await client.ShareVmAsync(id, file, new Follower(Console.WriteLine));
            Assert.True(new FileInfo(file).Length > 1000);
            Assert.Single(folder.GetFileSystemInfos());
        }
        finally
        {
            folder.Delete(true);
        }
    }
}
