using Devolutions.HvManager.Core;
using Devolutions.IronWmi;
using Xunit;

namespace Devolutions.HvManager.Tests;

/// <summary>
/// Opt-in tests of the settings and details of virtual machines against the local host: reads with <c>HVMANAGER_LIVE_LOCAL=1</c>,
/// changes of disposable virtual machines with <c>HVMANAGER_LIVE_CRUD=1</c>.
/// </summary>
public sealed class SettingsLiveTests
{
    private const string SettingsVm = "hvmanager-e2e-settings-vm";

    /// <summary>The settings of every virtual machine and checkpoint can be read, and are accepted as they are.</summary>
    [Fact]
    public async Task LiveLocalSettingsAndDetailsReadOnly()
    {
        if (Environment.GetEnvironmentVariable("HVMANAGER_LIVE_LOCAL") != "1")
        {
            return;
        }

        var ct = CancellationToken.None;
        var client = await HyperVClient.ConnectAsync(ServerConnectionConfig.Local(), ct);
        await using (client)
        {
            var vms = await client.ListVmsAsync(ct);
            Assert.NotEmpty(vms);
            foreach (var vm in vms)
            {
                var (settings, host) = await client.VmSettingsAsync(vm.Id, null, ct);
                Assert.Equal(vm.Name, settings.Name);
                Assert.Equal(vm.ProcessorCount, settings.Processor.Count);
                Assert.All(settings.Drives, drive => Assert.NotNull(settings.Controller(drive.Controller)));
                Assert.True(settings.Problem(settings, host) is null, vm.Name);

                var details = await client.VmDetailsAsync(vm.Id, ct);
                Assert.Equal(settings.NetworkAdapters.Count, details.Devices.Adapters.Count);
                Assert.Equal(settings.Memory.StartupMb, details.Devices.Memory.StartupMb);

                // A virtual machine that runs has a screen.
                Assert.True(details.Thumbnail is not null == vm.State.IsRunning(), vm.Name);
                foreach (var checkpoint in details.Checkpoints)
                {
                    var (checkpointSettings, _) = await client.VmSettingsAsync(vm.Id, checkpoint.Id, ct);
                    Assert.True(checkpointSettings.IsCheckpoint);
                    Assert.Equal(checkpoint.Name, checkpointSettings.Name);
                    Assert.NotEmpty(checkpointSettings.Drives);
                    _ = await client.CheckpointDetailsAsync(vm.Id, checkpoint.Id, ct);
                }
            }
        }
    }

    [Fact]
    public async Task SettingsOfBothGenerationsAreSaved()
    {
        if (Environment.GetEnvironmentVariable("HVMANAGER_LIVE_CRUD") != "1")
        {
            return;
        }

        var ct = CancellationToken.None;
        var client = await HyperVClient.ConnectAsync(ServerConnectionConfig.Local(), ct);
        await using (client)
        {
            foreach (var vm in await client.ListVmsAsync(ct))
            {
                if (vm.Name.StartsWith(SettingsVm, StringComparison.Ordinal))
                {
                    await client.VmDeleteAsync(vm.Id, ct);
                }
            }

            var folder = (await client.HostSettingsAsync(ct)).DefaultVhdPath;
            string File(string name)
            {
                var path = Path.Combine(folder, name);
                System.IO.File.Delete(path);
                return path;
            }

            var disk = File("hvmanager-e2e-settings-2.vhdx");
            await SecondGenerationAsync(client, disk, ct);
            System.IO.File.Delete(disk);

            disk = File("hvmanager-e2e-settings-1.vhdx");
            var floppy = File("hvmanager-e2e-settings.vfd");
            await FirstGenerationAsync(client, disk, floppy, ct);
            System.IO.File.Delete(disk);
            System.IO.File.Delete(floppy);
        }
    }

    /// <summary>The settings without what only the host chooses, to compare what was asked with what it has.</summary>
    private static VmSettings Comparable(VmSettings original)
    {
        var settings = original.Copy();

        // The host gives its controllers in an order of its own: tell them by what is on them.
        string Place(string id) => string.Join(',', settings.DrivesOf(id).Select(drive => drive.Location));
        var places = settings.Drives.Select(drive => Place(drive.Controller)).ToList();
        foreach (var (drive, place) in settings.Drives.Zip(places))
        {
            drive.Controller = place;
            drive.Id = "";
            drive.Path = "";
            drive.MediaPath = "";
        }

        settings.Drives = [.. settings.Drives.OrderBy(drive => drive.Controller, StringComparer.Ordinal).ThenBy(drive => drive.Location)];
        foreach (var controller in settings.Controllers)
        {
            controller.Id = "";
            controller.Path = "";
        }

        foreach (var adapter in settings.NetworkAdapters)
        {
            adapter.Id = "";
            adapter.Path = "";
            adapter.ConnectionPath = "";
            if (!adapter.HasStaticMac)
            {
                adapter.MacAddress = "";
            }
        }

        settings.NetworkAdapters = [.. settings.NetworkAdapters.OrderBy(adapter => adapter.IsLegacy).ThenBy(adapter => adapter.VlanId)];
        settings.Controllers = [.. settings.Controllers.OrderBy(controller => controller.Kind)];
        settings.BootOrder = [];
        return settings;
    }

    /// <summary>Save the settings, and check that the host has them.</summary>
    private static async Task<VmSettings> SaveAndCheckAsync(HyperVClient client, VmSettings saved, VmSettings wanted, CancellationToken ct)
    {
        await client.SaveVmSettingsAsync(saved, wanted, ct);
        Assert.Equal(Comparable(wanted), Comparable(saved));
        var (read, host) = await client.VmSettingsAsync(wanted.VmId, null, ct);
        Assert.Equal(Comparable(wanted), Comparable(read));
        Assert.Null(read.Problem(read, host));
        return read;
    }

    private static async Task<VmSettings> NewVmAsync(HyperVClient client, byte generation, string disk, CancellationToken ct)
    {
        var vmId = await client.CreateVmAsync(
            new NewVmSpec
            {
                Name = SettingsVm,
                Generation = generation,
                StartupMemoryMb = 512,
                Disk = NewVmDisk.New(disk, 1),
            },
            ct);
        return (await client.VmSettingsAsync(vmId, null, ct)).Settings;
    }

    private static async Task SecondGenerationAsync(HyperVClient client, string disk, CancellationToken ct)
    {
        var @switch = (await client.ListSwitchesAsync(ct))[0].Id;
        var saved = await NewVmAsync(client, 2, disk, ct);
        var wanted = saved.Copy();
        wanted.Name = $"{SettingsVm} 2";
        wanted.Notes = "First line\nSecond <line> & \"more\"";
        wanted.Memory.IsDynamic = true;
        wanted.Memory.StartupMb = 1024;
        wanted.Memory.MinimumMb = 512;
        wanted.Memory.MaximumMb = 4096;
        wanted.Memory.BufferPercent = 30;
        wanted.Memory.Weight = 6000;
        wanted.Processor.Count = 2;
        wanted.Processor.ReservePercent = 1;
        wanted.Processor.LimitPercent = 90;
        wanted.Processor.Weight = 200;
        wanted.Processor.IsCompatible = true;
        wanted.Security.SecureBootTemplate = "272E7447-90A4-4563-A4B9-8E4AB00526CE";
        wanted.Security.HasTpm = true;
        wanted.Security.EncryptsState = true;
        var service = wanted.IntegrationServices[^1];
        wanted.IntegrationServices[^1] = service with { Enabled = !service.Enabled };
        wanted.CheckpointPolicy = CheckpointPolicy.Standard;
        wanted.HasAutomaticCheckpoints = false;
        wanted.StartAction = AutoStartAction.AlwaysStart;
        wanted.StartDelaySecs = 90;
        wanted.StopAction = AutoStopAction.ShutDown;
        var first = wanted.Controllers[0].Id;
        var moved = wanted.Drive(wanted.Drives[0].Id)!;
        moved.Location = 5;
        moved.MinIops = 100;
        moved.MaxIops = 500;
        Assert.NotNull(wanted.AddDrive(first, DiskDriveKind.Dvd));
        var second = wanted.AddScsiController();
        Assert.NotNull(wanted.AddDrive(second, DiskDriveKind.HardDisk));
        var adapter = wanted.NetworkAdapter(wanted.AddNetworkAdapter(false))!;
        adapter.Switch = @switch;
        adapter.VlanId = 42;
        adapter.HasStaticMac = true;
        adapter.MacAddress = "00-15-5D-02-EE-01";
        adapter.AllowsMacSpoofing = true;
        adapter.HasDhcpGuard = true;
        adapter.Mirroring = PortMirroring.Source;
        adapter.HasDeviceNaming = true;
        adapter.IsProtected = true;
        adapter.IpsecAssociations = 256;
        adapter.HasVmq = false;
        adapter.LimitsBandwidth = true;
        adapter.MaxMbps = 100;
        saved = await SaveAndCheckAsync(client, saved, wanted, ct);
        Assert.Equal(2, saved.Controllers.Count);

        // The host only starts a machine with a TPM when it can open its key.
        await client.VmPowerActionAsync(saved.VmId, VirtualMachineAction.Start, ct);
        await client.VmPowerActionAsync(saved.VmId, VirtualMachineAction.TurnOff, ct);
        saved = (await client.VmSettingsAsync(saved.VmId, null, ct)).Settings;

        // Undo and reorder.
        wanted = saved.Copy();
        wanted.Notes = "";
        wanted.Memory.IsDynamic = false;
        wanted.Security.EncryptsState = false;
        wanted.Security.HasTpm = false;
        wanted.Security.HasSecureBoot = false;
        foreach (var network in wanted.NetworkAdapters)
        {
            if (network.VlanId is not null)
            {
                network.VlanId = null;
                network.HasStaticMac = false;
                network.AllowsMacSpoofing = false;
                network.LimitsBandwidth = false;
                network.MaxMbps = 0;
                network.ToggleIpsec(false);
                network.Switch = "";
            }
        }

        Assert.True(wanted.BootOrder.Count >= 3);
        wanted.BootOrder.Reverse();
        static List<string> Order(VmSettings settings) => [.. settings.BootOrder.Select(entry => entry.InstanceId)];
        var wantedOrder = Order(wanted);
        saved = await SaveAndCheckAsync(client, saved, wanted, ct);
        Assert.Equal(wantedOrder, Order(saved));

        // Remove devices.
        wanted = saved.Copy();
        wanted.RemoveDevice(wanted.Controllers[1].Id);
        wanted.RemoveDevice(wanted.NetworkAdapters[0].Id);
        saved = await SaveAndCheckAsync(client, saved, wanted, ct);
        Assert.Single(saved.Controllers);
        await CheckpointSettingsAsync(client, saved.VmId, ct);
        await client.VmDeleteAsync(saved.VmId, ct);
    }

    /// <summary>A checkpoint has its own settings, of which only the name and the notes change.</summary>
    private static async Task CheckpointSettingsAsync(HyperVClient client, string vmId, CancellationToken ct)
    {
        var (checkpoint, _) = await client.CreateCheckpointAsync(vmId, "e2e", ct);
        var (saved, _) = await client.VmSettingsAsync(vmId, checkpoint.Id, ct);
        var wanted = saved.Copy();
        wanted.Name = "e2e renamed";
        wanted.Notes = "note";
        await client.SaveVmSettingsAsync(saved, wanted, ct);
        (saved, _) = await client.VmSettingsAsync(vmId, checkpoint.Id, ct);
        Assert.Equal(("e2e renamed", "note"), (saved.Name, saved.Notes));
        await client.DeleteCheckpointAsync(vmId, checkpoint.Id, false, ct);
    }

    private static async Task FirstGenerationAsync(HyperVClient client, string disk, string floppy, CancellationToken ct)
    {
        await client.CreateVirtualFloppyDiskAsync(floppy, ct);
        var saved = await NewVmAsync(client, 1, disk, ct);
        var wanted = saved.Copy();
        wanted.HasNumLock = !wanted.HasNumLock;
        wanted.BiosBootOrder.Reverse();
        wanted.Floppy = floppy;
        wanted.ComPorts[0].Pipe = @"\\.\pipe\hvmanager-e2e";
        wanted.Processor.LimitsCpuid = true;
        var ide = wanted.Controllers.Last(controller => controller.Kind == ControllerKind.Ide).Id;
        Assert.NotNull(wanted.AddDrive(ide, DiskDriveKind.KeyStorage));
        wanted.Security.EncryptsState = true;
        var legacy = wanted.AddNetworkAdapter(true);
        wanted.NetworkAdapter(legacy)!.VlanId = 7;
        saved = await SaveAndCheckAsync(client, saved, wanted, ct);

        wanted = saved.Copy();
        wanted.Floppy = "";
        wanted.ComPorts[0].Pipe = "";
        wanted.Security.EncryptsState = false;
        foreach (var drive in wanted.Drives.Where(drive => drive.Kind == DiskDriveKind.HardDisk))
        {
            drive.Media = DriveMedia.None;
        }

        saved = await SaveAndCheckAsync(client, saved, wanted, ct);
        await client.VmDeleteAsync(saved.VmId, ct);
    }
}
