using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.Dialogs;
using Xunit;

namespace Devolutions.HvManager.Tests;

// The tests of the Rust new_vm_wizard.rs, quick_create.rs, new_vhd_wizard.rs and edit_vhd_wizard.rs.
public sealed class WizardsTests
{
    private const ulong Gb = 1024 * 1024 * 1024;

    private static NewVmDraft NewVm() =>
        new(
            new VmSettingsHost { MemoryRangeMb = (32, 1024) },
            new HostSettings { DefaultVhdPath = @"D:\VHD", DefaultVmPath = @"D:\VM" });

    [Fact]
    public void TheDiskFollowsTheVirtualMachineUntilItIsEdited()
    {
        var draft = NewVm();
        draft.Name = "a:b";
        Assert.Equal("a_b.vhdx", draft.DiskName());
        Assert.Equal(@"D:\VHD", draft.DiskFolder());
        draft.HasOwnFolder = true;
        Assert.Equal(@"D:\VM\a_b\Virtual Hard Disks", draft.DiskFolder());
        draft.OwnDiskName = "mine.vhdx";
        draft.Name = "c";
        Assert.Equal("mine.vhdx", draft.DiskName());
        Assert.Equal(1024UL, draft.MemoryMb);
    }

    [Fact]
    public void AnInstallationThatIsNoLongerPossibleIsDropped()
    {
        var draft = NewVm();
        draft.ChosenInstall = InstallChoice.Floppy;
        Assert.Equal(InstallChoice.Floppy, draft.Install());
        draft.Generation = 2;
        Assert.Equal(InstallSource.Later, draft.Spec().Installation);
        draft.ChosenInstall = InstallChoice.Network;
        Assert.Equal(InstallChoice.Later, draft.Install());
        draft.Switch = "a";
        Assert.Equal(InstallSource.Network, draft.Spec().Installation);
        draft.Disk = DiskChoice.Later;
        Assert.Equal(InstallSource.Later, draft.Spec().Installation);
    }

    [Fact]
    public void TheSecondGenerationRefusesOldDisks()
    {
        var draft = NewVm();
        draft.Disk = DiskChoice.Existing;
        draft.ExistingDisk = @"C:\a.vhd";
        Assert.Null(NewVmWizard.DiskProblem(draft));
        draft.Generation = 2;
        Assert.NotNull(NewVmWizard.DiskProblem(draft));
    }

    [Fact]
    public void TheDefaultSwitchIsChosenFirst()
    {
        static VirtualSwitchInfo Switch(string id, VirtualSwitchType type) => new() { Id = id, SwitchType = type };
        var host = new VmSettingsHost
        {
            MemoryRangeMb = (32, 65536),
            Switches = [Switch("a", VirtualSwitchType.Internal), Switch("b", VirtualSwitchType.External)],
        };
        Assert.Equal("b", new QuickDraft(host, false).Switch);
        var lower = NetworkConstants.DefaultSwitch.ToLowerInvariant();
        host.Switches.Add(Switch(lower, VirtualSwitchType.Internal));
        Assert.Equal(lower, new QuickDraft(host, false).Switch);
    }

    [Fact]
    public void TheGalleryNeedsAnImage()
    {
        var draft = new QuickDraft(new VmSettingsHost { MemoryRangeMb = (32, 65536) }, true);
        Assert.NotNull(QuickCreate.Problem(draft));
        draft.Gallery = new GalleryState.ReadyGallery(new Gallery { Images = [new GalleryImage()] });
        Assert.True(QuickCreate.Problem(draft) is null && draft.GalleryImage() is not null);
        draft.Origin = QuickOrigin.File;
        Assert.True(QuickCreate.Problem(draft) is null && draft.GalleryImage() is null);
    }

    [Fact]
    public void TheExtensionFollowsTheFormat()
    {
        Assert.Equal("disk.vhdx", NewVhdWizard.WithExtension("disk", VhdFormat.Vhdx));
        Assert.Equal("disk.vhd", NewVhdWizard.WithExtension("disk.VHDX", VhdFormat.Vhd));
        Assert.Equal("disk.v2.vhds", NewVhdWizard.WithExtension("disk.v2", VhdFormat.Vhds));
        Assert.Equal("", NewVhdWizard.WithExtension(" ", VhdFormat.Vhd));
        Assert.Null(NewVhdWizard.ExtensionProblem(@"C:\a.vhdx", VhdFormat.Vhdx));
        Assert.NotNull(NewVhdWizard.ExtensionProblem(@"C:\a.vhdx", VhdFormat.Vhd));
    }

    private static EditVhdDraft EditVhd(VirtualHardDiskInfo info)
    {
        var draft = new EditVhdDraft();
        draft.SetInfo(info);
        return draft;
    }

    [Fact]
    public void AMergeGoesToTheParentOrToADiskThatStandsAlone()
    {
        var info = new VirtualHardDiskInfo
        {
            Path = @"C:\child.vhdx",
            ParentPath = @"C:\parent.vhdx",
            DiskType = VhdType.Differencing,
            MaxInternalSizeBytes = Gb,
        };
        var draft = EditVhd(info);
        draft.SetAction(VhdAction.Merge, info);
        Assert.IsType<EditVhdOperation.MergeToParent>(draft.Operation());
        draft.MergesToNew = true;
        draft.Destination = @"C:\merged.vhd";
        Assert.Null(EditVhdWizard.OptionsProblem(draft));
        var convert = Assert.IsType<EditVhdOperation.Convert>(draft.Operation());
        Assert.Equal(VhdType.Dynamic, convert.DiskType);
    }

    [Fact]
    public void AnotherPathNeedsToBeReadAgain()
    {
        var draft = EditVhd(new VirtualHardDiskInfo { Path = @"C:\a.vhdx" });
        Assert.NotNull(draft.Info());
        draft.Path = @"C:\b.vhdx";
        Assert.Null(draft.Info());
        Assert.Null(draft.Operation());
        Assert.NotNull(EditVhdWizard.ActionProblem(draft));
    }
}
