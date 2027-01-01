using Devolutions.HvManager.Core;
using Xunit;

namespace Devolutions.HvManager.Tests;

public sealed class CreateTests
{
    private static VmSettings NewSettings(byte generation)
    {
        static Controller Ide(string id) => new() { Id = id, Path = id, Kind = ControllerKind.Ide };
        return new VmSettings
        {
            Generation = generation,
            Controllers = generation == 1 ? [Ide("ide0"), Ide("ide1")] : [],
            BiosBootOrder = [BiosBootDevice.Cd, BiosBootDevice.HardDrive, BiosBootDevice.Network, BiosBootDevice.Floppy],
        };
    }

    [Fact]
    public void NamesBecomeValidFileNames()
    {
        Assert.Equal("a_b_c", VmFileNames.FileNameOf(" a:b?c. "));
        Assert.Equal("Web 1.2", VmFileNames.FileNameOf("Web 1.2"));
    }

    [Fact]
    public void TheFirstGenerationInstallsOverALegacyAdapter()
    {
        var spec = new NewVmSpec
        {
            Generation = 1,
            Installation = InstallSource.Network,
            Disk = NewVmDisk.Existing(@"C:\a.vhdx"),
        };
        var settings = NewSettings(1);
        HyperVClient.ApplyNewVm(spec, settings, new VmSettingsHost());
        Assert.True(settings.NetworkAdapters[0].IsLegacy);
        Assert.Equal(BiosBootDevice.Network, settings.BiosBootOrder[0]);
        Assert.Equal(BiosBootDevice.Cd, settings.BiosBootOrder[1]);
        Assert.Single(settings.DrivesOf("ide0"));
        Assert.True(settings.DrivesOf("ide1")[0].IsDvd);
        Assert.Equal(1u, settings.Processor.Count);
    }

    [Fact]
    public void TheSecondGenerationHasEverythingOnOneController()
    {
        var spec = new NewVmSpec
        {
            Generation = 2,
            Installation = InstallSource.Image(@"C:\setup.iso"),
            Disk = NewVmDisk.New(@"C:\a.vhdx", 1),
        };
        var settings = NewSettings(2);
        HyperVClient.ApplyNewVm(spec, settings, new VmSettingsHost());
        Assert.Single(settings.Controllers);
        Assert.Equal([(false, 0u), (true, 1u)], settings.Drives.Select(drive => (drive.IsDvd, drive.Location)));

        // As the firmware lists them afterwards.
        settings.BootOrder = [.. settings.Drives.Select(drive => new BootEntry { InstanceId = $@"{drive.Id}\B", Kind = BootEntryKind.Drive })];
        HyperVClient.StartFrom(spec, settings);
        Assert.Equal(settings.Drives[1].Id, settings.BootOrder[0].DeviceId);
    }

    [Fact]
    public void AFloppyNeedsTheFirstGeneration()
    {
        var spec = new NewVmSpec { Name = "a", Generation = 2, Installation = InstallSource.Floppy(@"C:\a.vfd") };
        var error = Assert.Throws<HvException>(() => HyperVClient.CheckNewVm(spec));
        Assert.Equal(HvErrorKind.InvalidInput, error.Kind);
    }
}
