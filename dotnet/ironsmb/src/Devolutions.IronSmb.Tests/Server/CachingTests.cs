using Devolutions.IronMeta.Security;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Server;

namespace Devolutions.IronSmb.Tests.Server;

/// <summary>The oplocks and leases of a file, without a server.</summary>
public class CachingTests
{
    private static readonly TimeSpan s_timeout = TimeSpan.FromMinutes(1);
    private static readonly Guid s_clientA = new("AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA");
    private static readonly Guid s_clientB = new("BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB");

    /// <summary>Somebody whose connection waits for no acknowledgment.</summary>
    private static readonly Requester s_requester = new(s_clientB, null);

    private readonly ServerFile _file = new("f");

    /// <summary>Holds what is sent, since it does not run.</summary>
    private readonly ServerConnection _connection = new(
        new ServerState(new SmbServerOptions { SecurityContextFactory = SspiSecurityContextFactory.Instance }),
        Stream.Null,
        null,
        false,
        default);

    [Fact]
    public void OplocksBreakToLevelII()
    {
        var open = NewOpen(s_clientA);
        Assert.Equal(OplockLevel.Batch, _file.Grant(open, OplockLevel.Batch, null).Level);

        Assert.NotNull(_file.BreakForOpen(s_requester, s_timeout, true));
        Assert.Equal(OplockLevel.LevelII, open.OplockBreak?.To);
        Assert.Equal(NtStatus.InvalidOplockProtocol, Refused(
            () => ServerFile.AcknowledgeOplock(open, OplockLevel.Batch))); // More than offered.
        Assert.Null(_file.BreakForOpen(s_requester, s_timeout, true));
        Assert.Equal(OplockLevel.LevelII, _file.Grant(NewOpen(s_clientB), OplockLevel.Batch, null).Level);
    }

    [Fact]
    public void LeasesLoseWriteCachingAndShareKeys()
    {
        var (first, second, other) = (NewOpen(s_clientA), NewOpen(s_clientA), NewOpen(s_clientB));
        Assert.Equal(LeaseState.ReadWriteHandle, Lease(first, 1, LeaseState.ReadWriteHandle));

        // A second open with the same key shares the lease without breaking it.
        Assert.Null(_file.BreakForOpen(new Requester(s_clientA, Key(1)), s_timeout, true));
        Assert.Equal(LeaseState.ReadWriteHandle, Lease(second, 1, LeaseState.ReadWriteHandle));

        Assert.NotNull(_file.BreakForOpen(new Requester(s_clientB, Key(2)), s_timeout, true));
        Assert.Equal(NtStatus.RequestNotAccepted, Refused(
            () => _file.AcknowledgeLease(s_clientA, Key(1), LeaseState.ReadWrite)));
        Assert.Equal(LeaseState.ReadHandle, _file.AcknowledgeLease(s_clientA, Key(1), LeaseState.ReadHandle));
        Assert.Equal(LeaseState.ReadHandle, Lease(other, 2, LeaseState.ReadWriteHandle));

        _file.BreakReads(other.Requester, other);
        Assert.Equal(LeaseState.ReadHandle, _file.StateOf(Key(1))); // Until it is acknowledged.
        Assert.Equal(LeaseState.None, _file.AcknowledgeLease(s_clientA, Key(1), LeaseState.None));

        // The lease goes with its last open.
        _file.Close(first, false);
        Assert.NotNull(_file.StateOf(Key(1)));
        _file.Close(second, false);
        Assert.Null(_file.StateOf(Key(1)));
    }

    // What a lease goes on reading after a break must be what there is: a write during the break takes it too.
    [Fact]
    public void AWriteDuringABreakBreaksAgain()
    {
        var writer = NewOpen(s_clientB);
        Lease(NewOpen(s_clientA), 1, LeaseState.ReadHandle);
        _file.Grant(writer, OplockLevel.None, null);
        WriteDuringBreak();
        Assert.Equal(LeaseState.ReadHandle, _file.StateOf(Key(1)));
        Assert.Equal(LeaseState.Read, _file.AcknowledgeLease(s_clientA, Key(1), LeaseState.Read));
        Assert.Equal(LeaseState.None, _file.StateOf(Key(1)));

        // It is over: the next one is like the first.
        Assert.Equal(LeaseState.ReadHandle, Lease(NewOpen(s_clientA), 1, LeaseState.ReadHandle));
        Assert.NotNull(_file.BreakHandles(s_requester, s_timeout));
        Assert.Equal(LeaseState.Read, _file.AcknowledgeLease(s_clientA, Key(1), LeaseState.Read));
        Assert.Equal(LeaseState.Read, _file.StateOf(Key(1)));

        Assert.Equal(LeaseState.ReadHandle, Lease(NewOpen(s_clientA), 1, LeaseState.ReadHandle));
        _file.Expire(WriteDuringBreak());
        Assert.Equal(LeaseState.None, _file.StateOf(Key(1)));

        TimeSpan WriteDuringBreak()
        {
            var deadline = Assert.NotNull(_file.BreakHandles(s_requester, s_timeout));
            _file.BreakReads(writer.Requester, writer);
            return deadline;
        }
    }

    // [MS-SMB2] 3.3.5.9.11: a request that lacks some of what the lease has does not promote it.
    [Fact]
    public void LeasesArePromotedBySupersetsOnly()
    {
        Assert.Equal(LeaseState.ReadWrite, Lease(NewOpen(s_clientA), 1, LeaseState.ReadWrite));
        Assert.Equal(LeaseState.ReadWrite, Lease(NewOpen(s_clientA), 1, LeaseState.ReadHandle));
        Assert.Equal(LeaseState.ReadWriteHandle, Lease(NewOpen(s_clientA), 1, LeaseState.ReadWriteHandle));
    }

    [Fact]
    public void BesideAnotherOpenALeaseIsPromotedToWhatItCanHave()
    {
        Lease(NewOpen(s_clientA), 3, LeaseState.Read);
        Lease(NewOpen(s_clientB), 2, LeaseState.Read);
        Assert.Equal(LeaseState.ReadHandle, Lease(NewOpen(s_clientA), 3, LeaseState.ReadWriteHandle));
    }

    // [MS-SMB2] 3.3.5.9.11: the epoch goes on from the one the client asks with.
    [Fact]
    public void LeaseEpochsStartAtTheClients()
    {
        var request = new LeaseContext { Key = Key(1), State = LeaseState.ReadWriteHandle, IsV2 = true, Epoch = 41 };
        Assert.Equal((ushort)42, _file.Grant(NewOpen(s_clientA), OplockLevel.Lease, request).Lease?.Epoch);
    }

    [Fact]
    public void ExpiredBreaksDowngrade()
    {
        var open = NewOpen(s_clientA);
        _file.Grant(open, OplockLevel.Exclusive, null);
        var deadline = Assert.NotNull(_file.BreakForOpen(s_requester, TimeSpan.Zero, true));
        _file.Expire(deadline);
        Assert.Equal(OplockLevel.LevelII, open.Oplock);
        Assert.Null(_file.BreakForOpen(s_requester, TimeSpan.Zero, true));
    }

    [Fact]
    public void DisconnectedHoldersLoseCachingAtOnce()
    {
        var open = NewOpen(s_clientA);
        open.Durable = new DurableInfo { User = "alice" };
        _file.Grant(open, OplockLevel.Batch, null);
        Assert.True(open.StaysDurable);

        // The connection goes; the open stays, as durable opens do.
        open.Connection = null;
        Assert.True(open.StaysDurable, "nothing broke yet");
        Assert.Null(_file.BreakForOpen(s_requester, s_timeout, true));
        Assert.False(open.StaysDurable, "level II is not enough");
    }

    private static NtStatus Refused(Action action) => Assert.Throws<StatusException>(action).Status;

    private static Guid Key(byte number) => new([.. Enumerable.Repeat(number, 16)]);

    private Open NewOpen(Guid clientGuid) => new()
    {
        File = _file,
        ClientGuid = clientGuid,
        Connection = _connection,
        Access = AccessMask.FileReadData,
        ShareAccess = ShareAccess.Read | ShareAccess.Write | ShareAccess.Delete,
    };

    private LeaseState? Lease(Open open, byte key, LeaseState state) =>
        _file.Grant(open, OplockLevel.Lease, new LeaseContext { Key = Key(key), State = state }).Lease?.State;
}
