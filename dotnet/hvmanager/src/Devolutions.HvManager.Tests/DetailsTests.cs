using Devolutions.HvManager.Core;
using Xunit;

namespace Devolutions.HvManager.Tests;

public sealed class DetailsTests
{
    [Fact]
    public void MemoryStatusFollowsTheBuffer()
    {
        static MemoryStatus? Dynamic(VmState state, int? buffer, bool isPaging = false) =>
            MemoryStatuses.Read(state, true, buffer, isPaging, false);
        Assert.Null(Dynamic(VmState.Off, 100));
        Assert.Null(Dynamic(VmState.Running, null));
        Assert.Equal(MemoryStatus.Enough, Dynamic(VmState.Running, 81));
        Assert.Equal(MemoryStatus.Low, Dynamic(VmState.Running, 80));
        Assert.Equal(MemoryStatus.TooLow, Dynamic(VmState.Paused, -1));
        Assert.Equal(MemoryStatus.Paging, Dynamic(VmState.Running, 100, isPaging: true));
        Assert.Null(MemoryStatuses.Read(VmState.Running, false, 100, false, false));
        Assert.Equal(MemoryStatus.SpansNumaNodes, MemoryStatuses.Read(VmState.Running, false, 100, false, true));
    }

    [Fact]
    public void VlansAreLabelled()
    {
        Assert.Null(Vlan.None.Label());
        Assert.Equal("VLAN 7", Vlan.Access(7).Label());
        Assert.Equal("VLAN trunk, native 1, allowed 10, 20", Vlan.Trunk(1, [10, 20]).Label());
    }

    [Fact]
    public void AdapterHealthIsReadFromBothCodes()
    {
        Assert.Equal(AdapterHealth.Good, AdapterHealths.FromCodes([2, 32775]));
        Assert.Equal(AdapterHealth.OtherVersion, AdapterHealths.FromCodes([3, 32775]));
        Assert.Equal(AdapterHealth.Degraded, AdapterHealths.FromCodes([3]));
        Assert.Equal(AdapterHealth.NoContact, AdapterHealths.FromCodes([]));
    }
}
