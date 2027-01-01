using Devolutions.HvManager.Core;
using Xunit;

namespace Devolutions.HvManager.Tests;

/// <summary>
/// Opt-in test of exports, imports and moves, on disposable virtual machines of the local host
/// (<c>HVMANAGER_LIVE_CRUD=1</c>).
/// </summary>
public sealed class ImportLiveTests
{
    private const string Name = "hvmanager-live-import";
    private const string Switch = "hvmanager-live-import-switch";

    private sealed class Lab(HyperVClient client, string folder)
    {
        public HyperVClient Client { get; } = client;

        public string Folder { get; } = folder;

        public string At(string name) => Path.Combine(Folder, name);

        /// <summary>Delete what an earlier run or this one made.</summary>
        public async Task CleanAsync()
        {
            foreach (var (id, _) in await MachinesAsync())
            {
                await Client.VmDeleteAsync(id);
            }

            await RemoveSwitchAsync();
            if (Directory.Exists(Folder))
            {
                Directory.Delete(Folder, true);
            }
        }

        public async Task RemoveSwitchAsync()
        {
            var switches = await Client.ListSwitchesAsync();
            if (switches.FirstOrDefault(s => s.Name == Switch) is { } found)
            {
                await Client.DeleteSwitchAsync(found.Path);
            }
        }

        /// <summary>The virtual machines of this test, with the files of their disks.</summary>
        public async Task<List<(string Id, IReadOnlyList<string> Disks)>> MachinesAsync()
        {
            var found = new List<(string, IReadOnlyList<string>)>();
            foreach (var vm in await Client.ListVmsAsync())
            {
                if (vm.Name == Name)
                {
                    found.Add((vm.Id, await Client.ListVmHardDiskPathsAsync(vm.Id)));
                }
            }

            return found;
        }

        public Task<PlannedVm> PlanAsync(string definition, ImportKind kind) => Client.PlanImportAsync(definition, kind);

        public Task<DiskPlan> DisksAsync(string id, string source, string? destination) =>
            Client.PlanDisksAsync(id, source, destination, destination is not null);

        /// <summary>Move all the files to one folder, then the disk alone, and the paging file alone.</summary>
        public async Task MoveFilesAsync(string id)
        {
            var source = await Client.MoveSourceAsync(id);
            Assert.Equal(
                [MoveItemKind.Disk, MoveItemKind.Configuration, MoveItemKind.Checkpoints, MoveItemKind.SmartPaging],
                source.Items.Select(item => item.Kind));
            Assert.Equal("disk.vhdx", source.Items[0].Name);
            Assert.True(source.Items[0].SizeBytes > 0 && source.Items[1].SizeBytes > 0);
            var steps = new List<string>();
            var follower = new Follower(text =>
            {
                lock (steps)
                {
                    steps.Add(text);
                }
            });

            var together = At("together");
            var spec = new MoveSpec { Source = source, Files = MoveFiles.OneFolder(together) };
            Assert.Equal(MoveOutcome.Moved, await Client.MoveVmAsync(spec, [], follower));
            Assert.NotEmpty(steps);
            source = await Client.MoveSourceAsync(id);
            Assert.All(source.Items, item => Assert.StartsWith(together, item.Path, StringComparison.Ordinal));

            var apart = At("apart");
            ItemMove ToApart(int index) => new(source.Items[index], apart, "");
            spec = new MoveSpec { Source = source, Files = MoveFiles.Items([ToApart(0), ToApart(3)]) };
            Assert.Equal(MoveOutcome.Moved, await Client.MoveVmAsync(spec, [], follower));
            source = await Client.MoveSourceAsync(id);
            Assert.Equal([true, false, false, true], source.Items.Select(item => item.Folder() == apart));
            var (settings, _) = await Client.VmSettingsAsync(id, null);
            Assert.True(settings.HasCheckpoints);
        }

        /// <summary>Leave the adapters without network. Nothing else may be wrong.</summary>
        public async Task DisconnectAsync(string id, int count)
        {
            var (problems, host) = await Client.CheckPlannedVmAsync(id);
            Assert.All(problems, problem => Assert.IsType<Fix.Network>(problem.Fix));
            Assert.All(problems, problem => Assert.Null(problem.Problem(host)));
            Assert.Equal(count, problems.Count);
            await Client.FixPlannedVmAsync(id, problems);
            (problems, _) = await Client.CheckPlannedVmAsync(id);
            Assert.Empty(problems);
        }
    }

    [Fact]
    public async Task MachinesAreExportedAndImported()
    {
        if (Environment.GetEnvironmentVariable("HVMANAGER_LIVE_CRUD") != "1")
        {
            return;
        }

        await using var client = await HyperVClient.ConnectAsync(ServerConnectionConfig.Local());
        var lab = new Lab(client, Path.Combine((await client.HostSettingsAsync()).DefaultVhdPath, Name));
        await lab.CleanAsync();
        Directory.CreateDirectory(lab.Folder);
        var follower = new Follower(Console.WriteLine);

        // A machine with a checkpoint, on a switch that will not be there any more.
        var (old, _) = await client.SwitchSettingsAsync();
        var wanted = old.Copy();
        wanted.Switches.Add(new VirtualSwitch { Id = "new", Name = Switch, SwitchType = VirtualSwitchType.Private });
        await client.SaveSwitchSettingsAsync(old, wanted);
        var created = (await client.ListSwitchesAsync()).FirstOrDefault(s => s.Name == Switch);
        var spec = new NewVmSpec
        {
            Name = Name,
            StorePath = lab.At("machines"),
            Generation = 2,
            StartupMemoryMb = 512,
            SwitchId = created?.Id,
            Disk = NewVmDisk.New(lab.At("disk.vhdx"), 1),
        };
        var id = await client.CreateVmAsync(spec);
        var checkpoint = (await client.CreateCheckpointAsync(id, "before")).Checkpoint.Id;

        await lab.MoveFilesAsync(id);

        var (all, one) = (lab.At("all"), lab.At("one"));
        await client.ExportVmAsync(new ExportSpec(id, all, ExportContent.Everything), follower);
        await client.ExportVmAsync(new ExportSpec(id, one, ExportContent.Checkpoint(checkpoint)), follower);
        await lab.RemoveSwitchAsync();

        // The export of a checkpoint is a machine with the name of the checkpoint, and none itself.
        one = ExportSpec.ResultFolder(one, Name);
        var found = await client.FindVmDefinitionsAsync(one);
        Assert.Single(found);
        Assert.Equal("before", found[0].Name);
        var planned = await lab.PlanAsync(found[0].Path, ImportKind.Copy);
        Assert.NotEqual(id, planned.Id);
        Assert.Empty(planned.MissingCheckpoints);
        Assert.True(planned.HasDisks);
        await client.DiscardPlannedVmAsync(planned.Id);
        await Assert.ThrowsAsync<HvException>(() => client.PlannedVmAsync(planned.Id));

        // A copy with a new identifier, next to the original.
        all = ExportSpec.ResultFolder(all, Name);
        found = await client.FindVmDefinitionsAsync(all);
        Assert.Single(found);
        var definition = found[0].Path;
        planned = await lab.PlanAsync(definition, ImportKind.Copy);
        var disks = $@"{all}\Virtual Hard Disks";
        var copies = lab.At("copies");
        var plan = await lab.DisksAsync(planned.Id, disks, copies);
        Assert.Empty(plan.Missing);
        Assert.Equal((2, 2), (plan.Links.Count, plan.Copies.Count));
        Assert.Equal(plan.Copies[0].Destination, plan.Copies[1].Parent);
        await client.LinkDisksAsync(plan, false);
        await lab.DisconnectAsync(planned.Id, 2);

        var cancelled = new Follower();
        cancelled.Cancel();
        var stopped = await Assert.ThrowsAsync<HvException>(() => client.RealizeImportAsync(planned.Id, plan, cancelled));
        Assert.Equal(HvErrorKind.Cancelled, stopped.Kind);
        Assert.Equal(0, Directory.Exists(copies) ? Directory.EnumerateFileSystemEntries(copies).Count() : 0);

        await client.RealizeImportAsync(planned.Id, plan, follower);
        var machines = await lab.MachinesAsync();
        Assert.Equal(2, machines.Count);
        var copy = machines.First(m => m.Id == planned.Id).Disks;
        Assert.All(copy, disk => Assert.StartsWith(copies, disk, StringComparison.Ordinal));
        var info = await client.InspectVhdAsync(copy[0]);
        Assert.Null(info.ChainProblem);
        Assert.StartsWith(copies, info.ParentPath, StringComparison.Ordinal);
        var existing = await Assert.ThrowsAsync<HvException>(() => client.RealizeImportAsync(id, plan, follower));
        Assert.Equal(HvErrorKind.InvalidInput, existing.Kind);

        // In place, once its checkpoint is found again.
        foreach (var (machine, _) in machines)
        {
            await client.VmDeleteAsync(machine);
        }

        var moved = lab.At("Snapshots");
        Directory.Move($@"{all}\Snapshots", moved);
        planned = await lab.PlanAsync(definition, ImportKind.InPlace);
        Assert.Equal(id, planned.Id);
        Assert.Single(planned.MissingCheckpoints);
        Assert.Equal(all, planned.Folders.Configuration, ignoreCase: true);
        await client.ImportCheckpointsAsync(id, moved);
        planned = await client.PlannedVmAsync(id);
        Assert.Empty(planned.MissingCheckpoints);

        // Again, without the checkpoint this time.
        planned = await lab.PlanAsync(definition, ImportKind.InPlace);
        Assert.Single(planned.MissingCheckpoints);
        await client.RemoveMissingCheckpointsAsync(id);
        plan = await lab.DisksAsync(id, disks, null);
        Assert.Equal((1, 0), (plan.Links.Count, plan.Copies.Count));
        await client.LinkDisksAsync(plan, false);
        await lab.DisconnectAsync(id, 1);
        await client.RealizeImportAsync(id, plan, follower);
        machines = await lab.MachinesAsync();
        Assert.Single(machines);
        Assert.StartsWith(disks, machines[0].Disks[0], StringComparison.Ordinal);

        // Restored without its disk.
        var bare = lab.At("bare");
        await client.ExportVmAsync(new ExportSpec(id, bare, ExportContent.Everything), follower);
        await client.VmDeleteAsync(id);
        bare = ExportSpec.ResultFolder(bare, Name);
        foreach (var folder in new[] { $@"{bare}\Virtual Hard Disks", disks })
        {
            Directory.Delete(folder, true);
        }

        found = await client.FindVmDefinitionsAsync(bare);
        planned = await lab.PlanAsync(found[0].Path, ImportKind.Restore);
        Assert.Equal(id, planned.Id);
        await client.SetPlannedFoldersAsync(id, VmFolders.InOne(lab.At("restored")));
        plan = await lab.DisksAsync(id, lab.At("nowhere"), null);
        Assert.Single(plan.Missing);
        var (problems, _) = await client.CheckPlannedVmAsync(id);
        var answers = problems
            .Select(problem => problem.Fix is Fix.Disk disk ? problem with { Fix = disk with { Removes = true } } : problem)
            .ToList();
        await client.FixPlannedVmAsync(id, answers);
        await lab.DisconnectAsync(id, 0);
        await client.RealizeImportAsync(id, new DiskPlan(), follower);
        machines = await lab.MachinesAsync();
        Assert.Equal(id, Assert.Single(machines).Id);
        Assert.Empty(machines[0].Disks);
        await lab.CleanAsync();
        Assert.False(Directory.Exists(lab.Folder));
    }
}
