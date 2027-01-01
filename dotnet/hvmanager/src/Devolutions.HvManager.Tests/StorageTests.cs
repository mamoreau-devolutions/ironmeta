using Devolutions.HvManager.Core;
using Xunit;

namespace Devolutions.HvManager.Tests;

public sealed class StorageTests
{
    private const ulong Gb = 1024 * 1024 * 1024;

    private static VirtualHardDiskInfo Disk() => new() { MaxInternalSizeBytes = 10 * Gb, MinInternalSizeBytes = (3 * Gb) + 1 };

    [Fact]
    public void SizesStayWithinTheContentAndTheFormat()
    {
        Assert.Equal((4UL, 9UL), Disk().ShrinkRangeGb());
        Assert.Equal((11UL, 65536UL), Disk().ExpandRangeGb());
        var full = Disk() with { MinInternalSizeBytes = 10 * Gb };
        Assert.Null(full.ShrinkRangeGb());
        var fraction = full with { MaxInternalSizeBytes = (10 * Gb) + 1 };
        Assert.Equal((10UL, 10UL), fraction.ShrinkRangeGb());
    }

    [Fact]
    public void ActionsDependOnTheDisk()
    {
        Assert.Equal([VhdAction.Compact, VhdAction.Convert, VhdAction.Expand, VhdAction.Shrink], Disk().Actions());
        var used = Disk() with { InUse = true };
        Assert.Equal([VhdAction.Expand, VhdAction.Shrink], used.Actions());
        var old = Disk() with { Format = VhdFormat.Vhd, DiskType = VhdType.Differencing };
        Assert.Equal([VhdAction.Compact, VhdAction.Convert, VhdAction.Merge], old.Actions());
        var broken = old with { ChainProblem = "missing" };
        Assert.Equal([VhdAction.Reconnect], broken.Actions());
    }
}
