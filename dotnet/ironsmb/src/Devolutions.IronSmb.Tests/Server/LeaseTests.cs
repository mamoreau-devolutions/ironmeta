using System.Buffers.Binary;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Tests.Client;
using static Devolutions.IronSmb.Tests.Client.FileTests;
using static Devolutions.IronSmb.Tests.Client.SessionTests;

namespace Devolutions.IronSmb.Tests.Server;

/// <summary>What breaks the oplocks and leases of others, and what does not.</summary>
public abstract class LeaseTests
{
    /// <summary>Against the server of this library.</summary>
    public class Local : LeaseTests
    {
        private protected override Task<TestServer> StartAsync(ServerSetup? setup = null) =>
            Task.FromResult<TestServer>(LocalServer.Start(setup));

        [Fact]
        public async Task NoDirectoryLeasesFromAServerWithoutThem()
        {
            await using var server = LocalServer.Start(customize: options => options with { DirectoryLeasing = false });
            await NoDirectoryLeaseAsync(await server.ConnectTreeAsync());
        }
    }

    /// <summary>Against the Rust server.</summary>
    public class Rust : LeaseTests
    {
        private protected override async Task<TestServer> StartAsync(ServerSetup? setup = null) =>
            await RustServer.StartAsync(setup);
    }

    private protected abstract Task<TestServer> StartAsync(ServerSetup? setup = null);

    // The server encrypts the session, not the share: it refuses an acknowledgment in clear.
    [SkippableFact]
    public async Task AcknowledgmentsFollowTheEncryptionOfTheSession()
    {
        await using var server = await StartAsync(new() { EncryptSessions = true });
        var (holder, other) = await ConnectTwoAsync(server);
        Assert.True(holder.IsEncrypted);
        using var breaks = new BreakReader(holder);
        await using var cached = await holder.OpenAsync("leased.txt", Leased(LeaseState.ReadWriteHandle));
        await using var reader = await other.OpenAsync("leased.txt", ReadWrite).WaitAsync(Acknowledged);
        Assert.Equal((LeaseState.ReadWriteHandle, LeaseState.ReadHandle), await breaks.NextLeaseAsync());
    }

    [SkippableFact]
    public async Task OpensWithOneLeaseKeyShareIt()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        using var breaks = new BreakReader(tree);
        var options = Leased(LeaseState.ReadWriteHandle);
        await using var first = await tree.OpenAsync("shared.txt", options);
        await using var second = await tree.OpenAsync("shared.txt", options);
        Assert.Equal(LeaseState.ReadWriteHandle, first.Caching.GrantedState);
        Assert.Equal(LeaseState.ReadWriteHandle, second.Caching.GrantedState);
        await second.WriteAsync(0, new byte[1]);
        await breaks.ExpectNoneAsync();

        // A different key on the same client is another owner.
        await using var third = await tree.OpenAsync("shared.txt", Leased(LeaseState.ReadWriteHandle));
        Assert.Equal(LeaseState.ReadHandle, third.Caching.GrantedState);
        Assert.Equal((LeaseState.ReadWriteHandle, LeaseState.ReadHandle), await breaks.NextLeaseAsync());
        Assert.Equal(LeaseState.ReadHandle, first.Caching.GrantedState);
        Assert.Equal(LeaseState.ReadHandle, second.Caching.GrantedState);
    }

    [SkippableFact]
    public async Task ClosingTheHolderReleasesAWaitingOpen()
    {
        await using var server = await StartAsync();
        var (holder, other) = await ConnectTwoAsync(server);
        var cached = await holder.OpenAsync("closed.txt", ReadWrite with { Oplock = OplockLevel.Exclusive });
        var opening = other.OpenAsync("closed.txt", ReadWrite);
        await cached.CloseAsync();
        await using var opened = await opening.WaitAsync(Acknowledged);
    }

    [SkippableFact]
    public async Task LeasesFallBackToOplocks()
    {
        await using (var server = await StartAsync())
        {
            var tree = await server.ConnectTreeAsync(o => o.WithDialectRange(Dialect.Smb202, Dialect.Smb202));
            await using var file = await tree.OpenAsync(
                "old.txt", Leased(LeaseState.ReadWriteHandle) with { Oplock = OplockLevel.Exclusive });
            Assert.Equal(new Caching(OplockLevel.Exclusive), file.Caching);
        }

        await using (var server = await StartAsync(new() { Leasing = false }))
        {
            var tree = await server.ConnectTreeAsync();
            await using var file = await tree.OpenAsync("plain.txt", Leased(LeaseState.ReadWriteHandle));
            Assert.Equal(default, file.Caching);
        }
    }

    // [MS-SMB2] 3.3.5.9.11, [MS-FSA] 2.1.4.12: read and handle caching on a directory, whose read caching goes when
    // another client changes its entries, but not when the holder does through opens that name it as their parent.
    [SkippableFact]
    public async Task DirectoryLeasesBreakOnChangesByOthers()
    {
        await using var server = await StartAsync();
        var (holder, other) = await ConnectTwoAsync(server);
        Assert.True(holder.Session.Client.ConnectionInfo.SupportsDirectoryLeasing);
        await holder.CreateDirectoryAsync("cached");
        using var breaks = new BreakReader(holder);
        Task<SmbFile> OpenDirectoryAsync(LeaseState state) => holder.OpenAsync(
            "cached", SmbOpenOptions.ListDirectory with { Lease = LeaseRequest.New(state) });

        // No write caching on a directory.
        await using var directory = await OpenDirectoryAsync(LeaseState.ReadWriteHandle);
        Assert.Equal(LeaseState.ReadHandle, directory.Caching.GrantedState);

        // The holder's own changes, through leased opens below the directory, keep it.
        await using (var own = await holder.OpenAsync("cached/own.txt", Leased(LeaseState.ReadWriteHandle)))
        {
            await own.WriteAsync(0, new byte[4]);
            await own.SetLengthAsync(2);
        }

        await breaks.ExpectNoneAsync();
        Assert.Equal(LeaseState.ReadHandle, directory.Caching.GrantedState);

        // Another client adds an entry: read caching goes, handle caching stays.
        await other.WriteAllBytesAsync("cached/theirs.txt", new byte[6]);
        Assert.Equal((LeaseState.ReadHandle, LeaseState.Handle), await breaks.NextLeaseAsync());
        Assert.Equal(LeaseState.Handle, directory.Caching.GrantedState);

        // A new lease on the directory breaks on the other changes too.
        await BreaksAsync(() => other.DeleteFileAsync("cached/theirs.txt"));
        await BreaksAsync(() => other.RenameAsync("cached/own.txt", "cached/renamed.txt"));
        await BreaksAsync(async () =>
        {
            await using var file = await other.OpenAsync("cached/renamed.txt", ReadWrite);
            await file.SetLengthAsync(0);
        });
        async Task BreaksAsync(Func<Task> change)
        {
            await using var again = await OpenDirectoryAsync(LeaseState.ReadWriteHandle);
            Assert.Equal(LeaseState.ReadHandle, again.Caching.GrantedState);
            await change();
            Assert.Equal((LeaseState.ReadHandle, LeaseState.Handle), await breaks.NextLeaseAsync());
        }

        // A read-only lease breaks to nothing, without an acknowledgment.
        await using var reading = await OpenDirectoryAsync(LeaseState.Read);
        Assert.Equal(LeaseState.Read, reading.Caching.GrantedState);
        await other.WriteAllBytesAsync("cached/more.txt", new byte[4]);
        Assert.Equal((LeaseState.Read, LeaseState.None), await breaks.NextLeaseAsync());
    }

    // SMB 2.1 has file leases only.
    [SkippableFact]
    public async Task NoDirectoryLeasesOnSmb21()
    {
        await using var server = await StartAsync();
        await NoDirectoryLeaseAsync(
            await server.ConnectTreeAsync(o => o.WithDialectRange(Dialect.Smb21, Dialect.Smb21)));
    }

    // [MS-FSA] 2.1.5.1.2.1: opening with OVERWRITE_IF truncates the file, so that what others cached is stale.
    [SkippableFact]
    public async Task OverwritingOpensBreakReadCaching()
    {
        await using var server = await StartAsync();
        var (holder, other) = await ConnectTwoAsync(server);
        using var breaks = new BreakReader(holder);
        await using var cached = await holder.OpenAsync("cached.txt", Leased(LeaseState.Read));
        await using var truncated = await other.OpenAsync(
            "cached.txt", SmbOpenOptions.Create(FileMode.Create, FileAccess.ReadWrite));
        Assert.Equal((LeaseState.Read, LeaseState.None), await breaks.NextLeaseAsync());
        Assert.Equal(LeaseState.None, cached.Caching.GrantedState);
    }

    // [MS-FSA] 2.1.4.12, 2.1.5.1.2: an open for attributes only, or one that fails anyway.
    [SkippableFact]
    public async Task OpensThatTouchNoDataBreakNothing()
    {
        await using var server = await StartAsync();
        var (holder, other) = await ConnectTwoAsync(server);
        using var breaks = new BreakReader(holder);
        foreach (var options in WriteCaching())
        {
            await using var cached = await holder.OpenAsync("quiet.txt", options);
            var granted = cached.Caching;
            Assert.Equal(LeaseState.ReadWriteHandle, granted.LeaseState);
            Assert.True(await other.ExistsAsync("quiet.txt"));
            await breaks.ExpectNoneAsync();
            await FailsAsync(NtStatus.ObjectNameCollision, () => other.OpenAsync(
                "quiet.txt", SmbOpenOptions.Create(FileMode.CreateNew, FileAccess.ReadWrite)));
            await breaks.ExpectNoneAsync();
            Assert.Equal(granted, cached.Caching);
        }
    }

    // [MS-FSA] 2.1.5.8: the others could read the locked range from their cache.
    [SkippableFact]
    public async Task LocksBreakReadCaching()
    {
        await using var server = await StartAsync();
        var (holder, other) = await ConnectTwoAsync(server);
        using var breaks = new BreakReader(holder);
        await using var cached = await holder.OpenAsync("locked.txt", Leased(LeaseState.Read));
        await using var locker = await other.OpenAsync("locked.txt", ReadWrite);
        await breaks.ExpectNoneAsync();
        await locker.LockAsync(0, 1, exclusive: true);
        Assert.Equal((LeaseState.Read, LeaseState.None), await breaks.NextLeaseAsync());
        Assert.Equal(LeaseState.None, cached.Caching.GrantedState);
    }

    // [MS-FSA] 2.1.5.1.2: the holder may close the handle that is in the way, if it only kept it to use it again.
    [SkippableFact]
    public async Task SharingViolationsBreakHandleCaching()
    {
        await using var server = await StartAsync();
        var (holder, other) = await ConnectTwoAsync(server);
        using var breaks = new BreakReader(holder);
        await using var cached = await holder.OpenAsync(
            "exclusive.txt", Leased(LeaseState.ReadHandle) with { Share = ShareAccess.None });
        await FailsAsync(
            NtStatus.SharingViolation, () => other.OpenAsync("exclusive.txt", ReadWrite).WaitAsync(Acknowledged));
        Assert.Equal((LeaseState.ReadHandle, LeaseState.Read), await breaks.NextLeaseAsync());
        Assert.Equal(LeaseState.Read, cached.Caching.GrantedState);
    }

    // [MS-SMB2] 3.3.5.9.8.
    [SkippableFact]
    public async Task ALeaseKeyIsForOneFile()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        var options = Leased(LeaseState.ReadWriteHandle);
        await using (await tree.OpenAsync("one.txt", options))
        {
            await FailsAsync(NtStatus.InvalidParameter, () => tree.OpenAsync("other.txt", options));
            Assert.False(File.Exists(server.PathOf("other.txt")));
        }

        await using var other = await tree.OpenAsync("other.txt", options);
    }

    // An open for attributes only leaves write caching alone, and gets no caching beside it.
    [SkippableFact]
    public async Task NobodyCachesBesideAWriteCache()
    {
        await using var server = await StartAsync();
        var (holder, other) = await ConnectTwoAsync(server);
        var attributes = new SmbOpenOptions { Access = AccessMask.FileReadAttributes };
        foreach (var options in WriteCaching())
        {
            await using var cached = await holder.OpenAsync("alone.txt", options);
            await using var leased = await other.OpenAsync(
                "alone.txt", attributes with { Lease = LeaseRequest.New(LeaseState.ReadHandle) });
            Assert.Equal(LeaseState.None, leased.Caching.LeaseState);
            await using var second = await other.OpenAsync(
                "alone.txt", attributes with { Oplock = OplockLevel.LevelII });
            Assert.Equal(default, second.Caching);
            Assert.Equal(LeaseState.ReadWriteHandle, cached.Caching.LeaseState);
        }
    }

    // [MS-FSA] 2.1.4.12.
    [SkippableTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RenamesAndDeletionsBreakHandleCaching(bool delete)
    {
        await using var server = await StartAsync();
        var (holder, other) = await ConnectTwoAsync(server);
        using var breaks = new BreakReader(holder);
        await using var cached = await holder.OpenAsync("moving.txt", Leased(LeaseState.ReadHandle));
        await using var mover = await other.OpenAsync(
            "moving.txt", new SmbOpenOptions { Access = AccessMask.Delete | AccessMask.FileReadAttributes });
        await breaks.ExpectNoneAsync();
        await (delete ? mover.SetDeleteOnCloseAsync(true) : other.RenameAsync("moving.txt", "moved.txt"))
            .WaitAsync(Acknowledged);
        Assert.Equal((LeaseState.ReadHandle, LeaseState.Read), await breaks.NextLeaseAsync());
    }

    // [MS-SMB2] 3.2.5.7.5: the opens of one lease share its state, whichever got it.
    [SkippableTheory]
    [InlineData(Dialect.Smb21)]
    [InlineData(Dialect.Smb311)]
    public async Task APromotedLeaseIsSeenByAllItsOpens(Dialect dialect)
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync(o => o.WithDialectRange(dialect, dialect));
        var lease = LeaseRequest.New(LeaseState.Read);
        await using var first = await tree.OpenAsync("promoted.txt", ReadWrite with { Lease = lease });
        Assert.Equal(LeaseState.Read, first.Caching.GrantedState);
        await using var second = await tree.OpenAsync(
            "promoted.txt", ReadWrite with { Lease = lease with { State = LeaseState.ReadWriteHandle } });
        Assert.Equal(LeaseState.ReadWriteHandle, second.Caching.GrantedState);
        Assert.Equal(LeaseState.ReadWriteHandle, first.Caching.GrantedState);
    }

    // [MS-SMB2] 3.2.5.19.2: a lease break whose epoch is not newer than the lease's changes nothing.
    [SkippableFact]
    public async Task LateLeaseBreaksAreIgnored()
    {
        await using var server = await StartAsync();
        var relay = new RelayConnector();
        var holder = await server.ConnectTreeAsync(o => o with { Connector = relay });
        var other = await server.ConnectTreeAsync();
        await using var cached = await holder.OpenAsync("late.txt", Leased(LeaseState.Read));
        using var breaks = new BreakReader(holder);
        var late = 0;
        relay.OnResponse = frame =>
        {
            // A lease break notification ([MS-SMB2] 2.2.23.2) gets the epoch that the lease was granted with.
            if (Header.Decode(frame).Command == Command.OplockBreak && frame[Header.Size] == 44)
            {
                BinaryPrimitives.WriteUInt16LittleEndian(frame.AsSpan(Header.Size + 2), 1);
                Interlocked.Increment(ref late);
            }

            return frame;
        };
        await using var writer = await other.OpenAsync("late.txt", ReadWrite);
        await writer.WriteAsync(0, new byte[1]);
        await breaks.ExpectNoneAsync();
        Assert.Equal(1, Volatile.Read(ref late));
        Assert.Equal(LeaseState.Read, cached.Caching.GrantedState);
    }

    /// <summary>Two connections to the share.</summary>
    private static async Task<(SmbTree Holder, SmbTree Other)> ConnectTwoAsync(TestServer server) =>
        (await server.ConnectTreeAsync(), await server.ConnectTreeAsync());

    /// <summary>To read and write, creating the file, with a lease of its own.</summary>
    /// <summary>
    /// [MS-SMB2] 3.3.6.1: a break that is not acknowledged in time is taken as if it were. The holder does not know the
    /// lease it hears of, and so says nothing.
    /// </summary>
    [SkippableFact]
    public async Task AnUnacknowledgedBreakExpires()
    {
        await using var server = await StartAsync(new() { BreakTimeout = TimeSpan.FromMilliseconds(300) });
        var breaks = 0;
        var relay = new RelayConnector
        {
            OnResponse = frame =>
            {
                if (FrameKinds.Detect(frame) == FrameKind.Smb2 && Header.Decode(frame).Command == Command.OplockBreak)
                {
                    breaks++;
                    frame[Header.Size + 8] ^= 0xFF; // LeaseKey
                }

                return frame;
            },
        };
        var holder = await server.ConnectTreeAsync(o => o with { Connector = relay });
        await using var held = await holder.OpenAsync("silent.txt", Leased(LeaseState.ReadWriteHandle));
        Assert.Equal(LeaseState.ReadWriteHandle, held.Caching.GrantedState);
        var other = await server.ConnectTreeAsync();
        await using var second = await other.OpenAsync("silent.txt", ReadWrite).WaitAsync(Acknowledged);
        Assert.Equal(1, breaks);
    }

    private static SmbOpenOptions Leased(LeaseState state) => ReadWrite with { Lease = LeaseRequest.New(state) };

    /// <summary>The two ways to cache everything.</summary>
    private static SmbOpenOptions[] WriteCaching() =>
        [Leased(LeaseState.ReadWriteHandle), ReadWrite with { Oplock = OplockLevel.Batch }];

    private static async Task NoDirectoryLeaseAsync(SmbTree tree)
    {
        Assert.False(tree.Session.Client.ConnectionInfo.SupportsDirectoryLeasing);
        await tree.CreateDirectoryAsync("plain");
        await using var directory = await tree.OpenAsync(
            "plain", SmbOpenOptions.ListDirectory with { Lease = LeaseRequest.New(LeaseState.ReadWriteHandle) });
        Assert.Equal(default, directory.Caching);
    }
}
