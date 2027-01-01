using Devolutions.HvManager.Core;
using Xunit;

namespace Devolutions.HvManager.Tests;

public sealed class SettingsTests
{
    private static VmSettingsHost Host() => new() { LogicalProcessors = 8, MemoryRangeMb = (32, 65_536) };

    private static VmSettings Settings() => new()
    {
        Name = "vm",
        Generation = 2,
        Version = "12.0",
        State = VmState.Off,
        Memory = new MemorySettings { StartupMb = 1024, MinimumMb = 512, MaximumMb = 2048 },
        Processor = new ProcessorSettings { Count = 2, LimitPercent = 100 },
    };

    private static SettingsPage? ProblemPage(VmSettings settings) => settings.Problem(Settings(), Host())?.Page;

    [Fact]
    public void CheckpointsOnlyTakeAName()
    {
        var settings = Settings();
        settings.IsCheckpoint = true;
        Assert.True(settings.Allows(Edit.Name));
        Assert.False(settings.Allows(Edit.StartAction));
        settings.Memory.StartupMb = 1;
        Assert.Null(ProblemPage(settings));
    }

    [Fact]
    public void RunningMachinesRefuseHardware()
    {
        var settings = Settings();
        settings.State = VmState.Running;
        Assert.False(settings.Allows(Edit.Processor));
        Assert.True(settings.Allows(Edit.ScsiDrive));
        Assert.True(settings.Allows(Edit.NetworkAdapter));
        Assert.False(settings.Allows(Edit.StopAction));
        settings.Generation = 1;
        Assert.False(settings.Allows(Edit.NetworkAdapter));
        settings.State = VmState.Saved;
        Assert.True(settings.Allows(Edit.DvdMedia));
        Assert.False(settings.Allows(Edit.ScsiDrive));
    }

    [Fact]
    public void MemoryIsCheckedWithItsBounds()
    {
        var settings = Settings();
        Assert.Null(ProblemPage(settings));
        settings.Memory.StartupMb = 1023;
        Assert.Equal(SettingsPage.Memory, ProblemPage(settings));
        settings.Memory.StartupMb = 4096;
        Assert.Null(ProblemPage(settings));
        settings.Memory.IsDynamic = true;
        Assert.Equal(SettingsPage.Memory, ProblemPage(settings));
        settings.Memory.MaximumMb = 4096;
        Assert.Null(ProblemPage(settings));
        settings.State = VmState.Running;
        settings.Memory.MinimumMb = 514;
        Assert.Equal(SettingsPage.Memory, ProblemPage(settings));
    }

    [Fact]
    public void DrivesTakeFreeLocations()
    {
        var settings = Settings();
        var controller = settings.AddScsiController();
        var first = settings.AddDrive(controller, DiskDriveKind.HardDisk);
        var second = settings.AddDrive(controller, DiskDriveKind.Dvd);
        Assert.NotNull(first);
        Assert.NotNull(second);
        Assert.NotEqual(first, second);
        Assert.Equal(1u, settings.Drive(second)!.Location);
        Assert.Null(ProblemPage(settings));
        settings.Drive(second)!.Location = 0;
        Assert.Equal(SettingsPage.Drive(first), ProblemPage(settings));
        settings.RemoveDevice(first);
        Assert.Null(ProblemPage(settings));
        settings.RemoveDevice(controller);
        Assert.Empty(settings.Drives);
    }

    [Fact]
    public void NetworkAdaptersAreChecked()
    {
        var settings = Settings();
        var id = settings.AddNetworkAdapter(false);
        Assert.Null(ProblemPage(settings));
        var adapter = settings.NetworkAdapter(id)!;
        adapter.VlanId = 4095;
        Assert.Equal(SettingsPage.Network(id), ProblemPage(settings));
        adapter.VlanId = 4094;
        adapter.HasStaticMac = true;
        adapter.MacAddress = "00-15-5D-02-DC";
        Assert.Equal(SettingsPage.NetworkAdvanced(id), ProblemPage(settings));
        adapter.MacAddress = "00-15-5D-02-DC-01";
        adapter.FailoverIpv4 = new FailoverAddress { IsUsed = true, Address = "10.0.0.4", Subnet = "255.0.255.0" };
        Assert.Equal(SettingsPage.NetworkFailover(id), ProblemPage(settings));
        adapter.FailoverIpv4.Subnet = "255.255.255.0";
        Assert.Null(ProblemPage(settings));
    }

    [Fact]
    public void NumaNodesFollowProcessorsAndMemory()
    {
        var settings = Settings();
        settings.Numa = new NumaSettings { MaxProcessorsPerNode = 1, MaxMemoryMbPerNode = 512, MaxNodesPerSocket = 1, ThreadsPerCore = 0 };
        Assert.Equal((2ul, 2ul), settings.NumaTopology());
        settings.Memory.StartupMb = 1536;
        settings.Numa = settings.Numa with { MaxNodesPerSocket = 2 };
        Assert.Equal((3ul, 2ul), settings.NumaTopology());
        settings.Memory.IsDynamic = true;
        Assert.Equal((1ul, 1ul), settings.NumaTopology());
    }

    [Fact]
    public void BootFilesAreReadFromDevicePaths()
    {
        var entry = new BootEntry { Kind = BootEntryKind.File, FirmwarePath = @"HD(1,GPT,34C98AC4,0x800)/\EFI\Microsoft\Boot\bootmgfw.efi" };
        Assert.Equal(@"\EFI\Microsoft\Boot\bootmgfw.efi", entry.File());
        entry.Kind = BootEntryKind.Drive;
        Assert.Null(entry.File());
    }

    [Fact]
    public void HexadecimalDigitsIgnoreSeparators()
    {
        Assert.Equal("00155D", HyperVClient.HexDigits(" 00:15-5d "));
        Assert.Equal("", HyperVClient.HexDigits("00x5"));
    }

    [Fact]
    public void InstanceIdsAreReadFromPaths()
    {
        const string path = @"\\HOST\root\virtualization\v2:Msvm_X.InstanceID=""Microsoft:AB\\CD\\0""";
        Assert.Equal(@"Microsoft:AB\CD\0", HyperVClient.InstanceId(path));
        Assert.Equal("", HyperVClient.InstanceId("nothing"));
    }

    [Fact]
    public void DisksMatchWithKeysInAnotherOrder()
    {
        var host = new VmSettingsHost
        {
            Disks =
            [
                new HostDevice
                {
                    Id = @"\\H\root\virtualization\v2:Msvm_DiskDrive.CreationClassName=""A"",DeviceID=""Microsoft:1\\2""",
                    Name = "Disk 1",
                },
            ],
        };
        var known = HyperVClient.KnownDisk(
            host, @"\\h\root\virtualization\v2:Msvm_DiskDrive.DeviceID=""Microsoft:1\\2"",CreationClassName=""A""");
        Assert.Equal(host.Disks[0].Id, known);
        Assert.Single(host.Disks);
        const string other = @"\\H\root\virtualization\v2:Msvm_DiskDrive.DeviceID=""Microsoft:9""";
        Assert.Equal(other, HyperVClient.KnownDisk(host, other));
        Assert.Equal(2, host.Disks.Count);
    }

    [Fact]
    public void FailoverAddressesOfBothVersionsAreWrittenTogether()
    {
        var adapter = new NetworkAdapter
        {
            FailoverIpv4 = new FailoverAddress { IsUsed = true, Address = "10.0.0.4", Subnet = "255.255.255.0", PreferredDns = "10.0.0.1" },
            FailoverIpv6 = new FailoverAddress { IsUsed = true, Address = "fd00::4", Subnet = "64", Gateway = "fd00::1" },
        };
        var changes = HyperVClient.FailoverChanges(adapter);
        object? Value(string name) => changes.Find(change => change.Name == name).Value;
        Assert.Equal((ushort)4098, Value("ProtocolIFType"));
        Assert.Equal(["10.0.0.4", "fd00::4"], Assert.IsType<string[]>(Value("IPAddresses")));
        Assert.Equal(["255.255.255.0", "64"], Assert.IsType<string[]>(Value("Subnets")));
        Assert.Equal(["fd00::1"], Assert.IsType<string[]>(Value("DefaultGateways")));
    }
}
