using Devolutions.HvManager.Core;
using Xunit;

namespace Devolutions.HvManager.Tests;

public sealed class MigrationTests
{
    private static MoveSource Source()
    {
        static MoveItem Item(MoveItemKind kind, string path) => new() { Kind = kind, Path = path };
        return new MoveSource
        {
            Items =
            [
                Item(MoveItemKind.Disk, @"C:\VMs\Virtual Hard Disks\web_1.avhdx"),
                Item(MoveItemKind.ParentDisk, @"D:\Base\base.vhdx"),
                Item(MoveItemKind.Configuration, @"C:\VMs"),
                Item(MoveItemKind.Checkpoints, @"C:\Checkpoints"),
                Item(MoveItemKind.SmartPaging, @"C:\Paging"),
            ],
            IsPaging = true,
        };
    }

    [Fact]
    public void OneFolderOnlyMovesWhatIsElsewhere()
    {
        var spec = new MoveSpec { Source = Source(), Files = MoveFiles.OneFolder(@"c:\vms\") };
        static MoveItemKind[] Moved(MoveSpec spec) => [.. spec.Moves().Select(moved => moved.Item.Kind)];
        Assert.Equal([MoveItemKind.Checkpoints], Moved(spec));
        Assert.Null(spec.Problem());
        spec = spec with { Source = spec.Source with { IsPaging = false } };
        Assert.Equal([MoveItemKind.Checkpoints, MoveItemKind.SmartPaging], Moved(spec));

        // All is to be made on another host.
        spec = spec with { Destination = new MoveDestination() };
        Assert.Equal(4, Moved(spec).Length);
        Assert.Equal(@"c:\vms\Virtual Hard Disks", spec.Moves()[0].Folder);
    }

    [Fact]
    public void AMoveToTheSamePlaceIsRefused()
    {
        var source = Source();
        var moved = new ItemMove(source.Items[0], @"C:\VMs\Virtual Hard Disks\", "");
        var spec = new MoveSpec { Source = source, Files = MoveFiles.Items([moved]) };
        Assert.NotNull(spec.Problem());
        spec = spec with { Files = MoveFiles.Items([moved with { Folder = "" }]) };
        Assert.NotNull(spec.Problem());
        spec = spec with { Files = MoveFiles.Items([moved with { Pool = "fast" }]) };
        Assert.Null(spec.Problem());
    }

    [Fact]
    public void OnlyNamesAreOtherHosts()
    {
        Assert.True(HyperVClient.IsIpAddress("10.0.0.1"));
        Assert.True(HyperVClient.IsIpAddress("fe80::1"));
        Assert.False(HyperVClient.IsIpAddress("1"));
        Assert.False(HyperVClient.IsIpAddress("hv2"));
        Assert.False(HyperVClient.IsIpAddress("hv2.contoso.com"));
    }
}
