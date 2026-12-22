using Devolutions.IronSmb.Server;

namespace Devolutions.IronSmb.Tests.Server;

/// <summary>The byte-range locks of a file, without a server.</summary>
public class LockTests
{
    private readonly RangeLocks _locks = new();
    private readonly object _a = new();
    private readonly object _b = new();

    [Fact]
    public void ExclusiveAndShared()
    {
        Assert.True(_locks.TryLock(_a, Exclusive(0, 100)));
        Assert.False(_locks.TryLock(_b, Shared(50, 10)));
        Assert.False(_locks.TryLock(_a, Exclusive(99, 1)), "same open, overlapping exclusive");
        Assert.True(_locks.TryLock(_b, Shared(100, 10)));
        Assert.True(_locks.TryLock(_a, Shared(105, 10)), "shared over shared");
        Assert.True(_locks.TryLock(_b, Exclusive(0, 0)), "an empty range at 0 overlaps nothing");

        Assert.True(_locks.Forbid(_b, 10, 1, write: false));
        Assert.False(_locks.Forbid(_a, 10, 1, write: false));
        Assert.False(_locks.Forbid(_a, 10, 1, write: true));
        Assert.True(_locks.Forbid(_a, 100, 1, write: true), "shared locks forbid writes");
        Assert.False(_locks.Forbid(_b, 100, 1, write: false));

        Assert.False(_locks.Unlock(_b, 0, 100));
        Assert.True(_locks.Unlock(_a, 0, 100));
        Assert.True(_locks.TryLock(_b, Shared(50, 10)));
    }

    // [MS-FSA] 2.1.4.10: exclusive locks are for the others.
    [Fact]
    public void AnOpenSharesWhatItLocked()
    {
        Assert.True(_locks.TryLock(_a, Exclusive(0, 100)));
        Assert.True(_locks.TryLock(_a, Shared(10, 5)));
        Assert.False(_locks.TryLock(_a, Exclusive(20, 5)));
        Assert.False(_locks.TryLock(_b, Shared(10, 5)));
    }

    // [MS-FSA] 2.1.4.10: an empty range conflicts inside a locked one.
    [Fact]
    public void EmptyRangesConflictInsideOthers()
    {
        Assert.True(_locks.TryLock(_a, Exclusive(10, 10)));
        foreach (var (offset, free) in new[] { (0UL, true), (10UL, true), (11UL, false), (19UL, false), (20UL, true) })
        {
            Assert.True(free == _locks.TryLock(_b, Exclusive(offset, 0)), $"at {offset}");
        }

        Assert.False(_locks.TryLock(_b, Shared(15, 0)));
    }

    [Fact]
    public void AllOrNothingAndRelease()
    {
        Assert.True(_locks.TryLock(_a, Exclusive(10, 10)));
        Assert.False(_locks.TryLock(_b, Exclusive(0, 5), Exclusive(15, 1)));
        Assert.True(_locks.TryLock(_a, Exclusive(0, 5)), "the first range was rolled back");
        Assert.True(_locks.Release(_a));
        Assert.True(_locks.TryLock(_b, Exclusive(0, 100)));
        Assert.True(_locks.Release(_b));
        Assert.False(_locks.Release(_b));
        Assert.False(_locks.Forbid(_a, 0, 100, write: true));
        Assert.True(_locks.IsEmpty);
    }

    [Fact]
    public void OverlapAtTheEndOfTheFileRange()
    {
        Assert.True(RangeLocks.Overlap(ulong.MaxValue - 1, 10, ulong.MaxValue - 1, 1));
        Assert.False(RangeLocks.Overlap(0, 10, 10, 10));
    }

    private static LockRange Exclusive(ulong offset, ulong length) => new(offset, length, true);

    private static LockRange Shared(ulong offset, ulong length) => new(offset, length, false);
}
