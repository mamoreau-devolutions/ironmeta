using System.Diagnostics;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Tests.Client;
using static Devolutions.IronSmb.Tests.Client.FileTests;
using static Devolutions.IronSmb.Tests.Client.SessionTests;

namespace Devolutions.IronSmb.Tests.Server;

/// <summary>
/// Opens that outlive a lost connection ([MS-SMB2] 3.3.5.9.6, 3.3.5.9.7, 3.3.5.9.10, 3.3.5.9.12). The tests reclaim
/// them by hand, on another connection of the same client.
/// </summary>
public abstract class DurableTests
{
    /// <summary>Against the server of this library.</summary>
    public class Local : DurableTests
    {
        private protected override Task<TestServer> StartAsync(ServerSetup? setup = null) =>
            Task.FromResult<TestServer>(LocalServer.Start(setup));

        [Fact]
        public async Task AServerWithoutDurableHandles()
        {
            await using var server = LocalServer.Start(customize: options => options with { DurableHandles = false });
            var tree = await server.ConnectTreeAsync();
            await using var file = await tree.OpenAsync("off.txt", Leased);
            Assert.Null(file.DurableHandle);
        }

        [Fact]
        public async Task AServerWithoutPersistentHandles()
        {
            await using var server = LocalServer.Start(
                ContinuouslyAvailable, options => options with { PersistentHandles = false });
            var tree = await server.ConnectTreeAsync();
            Assert.False(tree.Session.Client.ConnectionInfo.SupportsPersistentHandles);
            await using var file = await tree.OpenAsync("plain.txt", ReadWrite with { Persistent = true });
            Assert.Null(file.DurableHandle);
        }

        [Theory]
        [InlineData(Dialect.Smb21)]
        [InlineData(Dialect.Smb311)]
        public async Task UnclaimedHandlesExpire(Dialect dialect)
        {
            await using var server = LocalServer.Start(
                customize: options => options with { DurableHandleTimeout = TimeSpan.FromMilliseconds(50) });
            var client = new LossyClient(server, o => o.WithDialectRange(dialect, dialect));
            var handle = (await (await client.ConnectAsync()).OpenAsync("expiring.txt", Leased)).DurableHandle!;
            Assert.Equal(dialect.IsSmb3(), handle.Timeout is not null); // Only version 2 says.
            client.Lose();

            // Expired means closed: a new open gets the whole lease. Until then, no write caching.
            var tree = await client.ConnectAsync();
            var waited = Stopwatch.StartNew();
            var granted = LeaseState.None;
            while (granted != LeaseState.ReadWriteHandle)
            {
                Assert.True(waited.Elapsed < TestServer.Patience, "the handle does not expire");
                await Task.Delay(20);
                await using var file = await tree.OpenAsync("expiring.txt", Leased);
                granted = file.Caching.GrantedState;
            }

            await FailsAsync(NtStatus.ObjectNameNotFound, () => tree.ReconnectAsync(handle));
        }

        // [MS-FSA] 2.1.5.15.11: a handle only kept to be used again does not keep its file from being replaced.
        [Fact]
        public async Task ADisconnectedHandleDoesNotKeepItsFile()
        {
            // The handle does not expire during the test.
            await using var server = LocalServer.Start(
                customize: options => options with { DurableHandleTimeout = TimeSpan.FromHours(1) });
            var client = new LossyClient(server);
            var handle = (await (await client.ConnectAsync()).OpenAsync("replaced.txt", Leased)).DurableHandle!;
            client.Lose();
            var other = await server.ConnectTreeAsync();
            await other.WriteAllBytesAsync("new.txt", "new"u8.ToArray());

            // Until the server notices the lost connection, the file is open.
            await RetryAsync(NtStatus.AccessDenied, async () =>
            {
                await other.RenameAsync("new.txt", "replaced.txt", replaceIfExists: true);
                return true;
            });
            Assert.Equal("new"u8.ToArray(), await other.ReadAllBytesAsync("replaced.txt"));
            await FailsAsync(NtStatus.ObjectNameNotFound, () => other.ReconnectAsync(handle));
        }
    }

    /// <summary>Against the Rust server.</summary>
    public class Rust : DurableTests
    {
        private protected override async Task<TestServer> StartAsync(ServerSetup? setup = null) =>
            await RustServer.StartAsync(setup);
    }

    private protected abstract Task<TestServer> StartAsync(ServerSetup? setup = null);

    private static SmbOpenOptions Leased => LeasedWith(LeaseState.ReadWriteHandle);

    private static SmbOpenOptions Batch { get; } = ReadWrite with { Oplock = OplockLevel.Batch, Durable = true };

    private static ServerSetup ContinuouslyAvailable { get; } = new()
    {
        Shares = [new(TestServer.Share) { ContinuouslyAvailable = true }],
    };

    [SkippableTheory]
    [InlineData(Dialect.Smb202, false, EncryptionMode.Disabled)]
    [InlineData(Dialect.Smb21, true, EncryptionMode.Disabled)]
    [InlineData(Dialect.Smb21, false, EncryptionMode.Disabled)]
    [InlineData(Dialect.Smb30, true, EncryptionMode.Disabled)]
    [InlineData(Dialect.Smb311, true, EncryptionMode.Required)]
    [InlineData(Dialect.Smb311, false, EncryptionMode.Disabled)]
    public async Task ReclaimedWithItsCaching(Dialect dialect, bool lease, EncryptionMode encryption)
    {
        await using var server = await StartAsync();
        var client = new LossyClient(
            server, o => o.WithDialectRange(dialect, dialect) with { Encryption = encryption });
        var file = await (await client.ConnectAsync()).OpenAsync("durable.txt", lease ? Leased : Batch);
        var caching = file.Caching;
        Assert.Equal(LeaseState.ReadWriteHandle, caching.LeaseState);
        var handle = Assert.IsType<DurableHandle>(file.DurableHandle);
        Assert.Equal(dialect.IsSmb3(), handle.CreateGuid is not null);
        await file.WriteAsync(0, "before "u8.ToArray());
        client.Lose();

        await using var again = await ReclaimAsync(await client.ConnectAsync(), handle);
        Assert.Equal(caching, again.Caching);
        await again.WriteAsync(7, "after"u8.ToArray());
        Assert.Equal("before after"u8.ToArray(), await again.ReadToEndAsync());
        Assert.NotNull(again.DurableHandle); // It can be reclaimed in turn.
    }

    [SkippableTheory]
    [InlineData(Dialect.Smb21)]
    [InlineData(Dialect.Smb311)]
    public async Task ABatchOplockOrHandleCachingIsNeeded(Dialect dialect)
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync(o => o.WithDialectRange(dialect, dialect));
        foreach (var options in new[]
        {
            ReadWrite with { Durable = true },
            ReadWrite with { Durable = true, Oplock = OplockLevel.LevelII },
            ReadWrite with { Durable = true, Oplock = OplockLevel.Exclusive },
            LeasedWith(LeaseState.ReadWrite),
        })
        {
            await using var file = await tree.OpenAsync("plain.txt", options);
            Assert.Null(file.DurableHandle);
        }

        await using var durable = await tree.OpenAsync("plain.txt", LeasedWith(LeaseState.ReadHandle));
        Assert.NotNull(durable.DurableHandle);
    }

    [SkippableFact]
    public async Task OnlyTheSameUserReclaimsAHandle()
    {
        await using var server = await StartAsync(new()
        {
            Users = [(TestServer.User, TestServer.Password), ("bob", "Builder-2026")],
        });
        var client = new LossyClient(server);
        var handle = (await (await client.ConnectAsync()).OpenAsync("mine.txt", Leased)).DurableHandle!;
        client.Lose();
        var bob = await client.ConnectAsync(TestServer.CredentialOf("bob", "Builder-2026"));
        await FailsAsync(NtStatus.AccessDenied, () => ReclaimAsync(bob, handle));

        // Another client (another ClientGuid) does not get the lease back either.
        var stranger = await server.ConnectTreeAsync();
        await FailsAsync(NtStatus.ObjectNameNotFound, () => stranger.ReconnectAsync(handle));

        // The failures left the open waiting for its owner.
        var tree = await client.ConnectAsync();
        await (await tree.ReconnectAsync(handle)).CloseAsync();
        await FailsAsync(NtStatus.ObjectNameNotFound, () => tree.ReconnectAsync(handle));
    }

    // Accounts of two domains may have the same name.
    [SkippableFact]
    public async Task UsersOfTwoDomainsAreNotTheSame()
    {
        await using var server = await StartAsync(new()
        {
            Users = [(@"NORTH\bob", "Builder-2026"), (@"SOUTH\bob", "Mason-2026")],
        });
        var client = new LossyClient(server);
        var north = await client.ConnectAsync(TestServer.CredentialOf(@"NORTH\bob", "Builder-2026"));
        var handle = (await north.OpenAsync("mine.txt", Leased)).DurableHandle!;
        client.Lose();
        var south = await client.ConnectAsync(TestServer.CredentialOf(@"SOUTH\bob", "Mason-2026"));
        await FailsAsync(NtStatus.AccessDenied, () => ReclaimAsync(south, handle));
        north = await client.ConnectAsync(TestServer.CredentialOf(@"north\BOB", "Builder-2026"));
        await using var again = await north.ReconnectAsync(handle);
    }

    // A batch oplock breaks to level II, which is not enough to stay durable.
    [SkippableTheory]
    [InlineData(Dialect.Smb202)]
    [InlineData(Dialect.Smb311)]
    public async Task AnOpenByAnotherClosesAHandleWithABatchOplock(Dialect dialect)
    {
        await using var server = await StartAsync();
        var client = new LossyClient(server, o => o.WithDialectRange(dialect, dialect));
        var handle = (await (await client.ConnectAsync()).OpenAsync("batch.txt", Batch)).DurableHandle!;
        client.Lose();
        var other = await server.ConnectTreeAsync();

        // No wait for a lost connection.
        await using var second = await other.OpenAsync("batch.txt", ReadWrite).WaitAsync(Acknowledged);
        var tree = await client.ConnectAsync();
        await FailsAsync(NtStatus.ObjectNameNotFound, () => tree.ReconnectAsync(handle));
    }

    [SkippableFact]
    public async Task ALeaseLosesOnlyWhatOthersBreak()
    {
        await using var server = await StartAsync();
        var client = new LossyClient(server);
        var handle = (await (await client.ConnectAsync()).OpenAsync("leased.txt", Leased)).DurableHandle!;
        client.Lose();
        var other = await server.ConnectTreeAsync();
        await using var second = await other.OpenAsync("leased.txt", ReadWrite).WaitAsync(Acknowledged);
        var again = await ReclaimAsync(await client.ConnectAsync(), handle);
        Assert.Equal(LeaseState.ReadHandle, again.Caching.GrantedState);
        handle = Assert.IsType<DurableHandle>(again.DurableHandle);
        client.Lose();

        // Writing breaks the rest of the lease: the open closes, now or once the server sees the connection gone.
        await second.WriteAsync(0, new byte[1]);
        var tree = await client.ConnectAsync();
        await FailsAsync(NtStatus.ObjectNameNotFound, () => tree.ReconnectAsync(handle));
    }

    // [MS-SMB2] 3.3.4.7: the holder is gone, and its sharing mode with it, whatever the case of the name they use.
    [SkippableFact]
    public async Task AnExclusiveHandleGivesWayOnceDisconnected()
    {
        await using var server = await StartAsync();
        var client = new LossyClient(server);
        var tree = await client.ConnectAsync();
        var handle = (await tree.OpenAsync("exclusive.txt", Leased with { Share = ShareAccess.None })).DurableHandle!;
        client.Lose();
        var other = await server.ConnectTreeAsync();
        var name = OperatingSystem.IsWindows() ? "EXCLUSIVE.txt" : "exclusive.txt";
        await using var opened = await other.OpenAsync(name, ReadWrite).WaitAsync(Acknowledged);
        await FailsAsync(NtStatus.ObjectNameNotFound, () => other.ReconnectAsync(handle));
    }

    // [MS-SMB2] 3.3.7.1 keeps the open, and so its locks.
    [SkippableFact]
    public async Task AHandleKeepsItsLocks()
    {
        await using var server = await StartAsync();
        var client = new LossyClient(server);
        var file = await (await client.ConnectAsync()).OpenAsync("locked.txt", Leased);
        Assert.True(await file.TryLockAsync(0, 10, exclusive: true));
        var handle = file.DurableHandle!;
        client.Lose();
        await using var again = await ReclaimAsync(await client.ConnectAsync(), handle);
        await again.UnlockAsync(0, 10); // Only the lock it still holds can be released.
    }

    // [MS-SMB2] 3.2.4.3.5, 3.3.5.9.10: durable without an oplock or a lease, whatever other clients do meanwhile.
    [SkippableFact]
    public async Task APersistentHandleNeedsNoCaching()
    {
        await using var server = await StartAsync(ContinuouslyAvailable);
        var client = new LossyClient(server);
        var tree = await client.ConnectAsync();
        Assert.True(tree.Session.Client.ConnectionInfo.SupportsPersistentHandles);
        var file = await tree.OpenAsync("persistent.txt", ReadWrite with { Persistent = true });
        Assert.Equal(default, file.Caching);
        var handle = Assert.IsType<DurableHandle>(file.DurableHandle);
        Assert.True(handle.IsPersistent);
        await file.WriteAsync(0, "kept "u8.ToArray());
        client.Lose();

        var other = await server.ConnectTreeAsync();
        await using (var theirs = await other.OpenAsync("persistent.txt", ReadWrite))
        {
            await theirs.WriteAsync(5, "while away "u8.ToArray());
        }

        await using var again = await ReclaimAsync(await client.ConnectAsync(), handle);
        Assert.True(again.DurableHandle?.IsPersistent);
        await again.WriteAsync(16, "back"u8.ToArray());
        Assert.Equal("kept while away back"u8.ToArray(), await again.ReadToEndAsync());
    }

    [SkippableFact]
    public async Task NoPersistentHandlesWithoutContinuousAvailability()
    {
        var persistent = ReadWrite with { Persistent = true };
        await using (var server = await StartAsync())
        {
            // A plain durable handle, which needs caching.
            var tree = await server.ConnectTreeAsync();
            Assert.False(tree.IsContinuouslyAvailable);
            await using var plain = await tree.OpenAsync("plain.txt", persistent);
            Assert.Null(plain.DurableHandle);
            await using var leased = await tree.OpenAsync(
                "leased.txt", persistent with { Lease = LeaseRequest.New(LeaseState.ReadWriteHandle) });
            Assert.False(Assert.IsType<DurableHandle>(leased.DurableHandle).IsPersistent);
        }

        await using (var server = await StartAsync(ContinuouslyAvailable))
        {
            // SMB 3.0 has them; 2.1 has no continuous availability.
            var tree = await server.ConnectTreeAsync(o => o.WithDialectRange(Dialect.Smb30, Dialect.Smb30));
            await using var file = await tree.OpenAsync("v30.txt", persistent);
            Assert.True(file.DurableHandle?.IsPersistent);
            tree = await server.ConnectTreeAsync(o => o.WithDialectRange(Dialect.Smb21, Dialect.Smb21));
            Assert.False(tree.IsContinuouslyAvailable);
        }
    }

    // [MS-SMB2] 3.3.5.9.10: a CREATE sent again with the same CreateGuid gets the first open back when it is marked as
    // a replay.
    [SkippableTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AReplayedCreateReturnsTheSameOpen(bool persistent)
    {
        await using var server = await StartAsync(ContinuouslyAvailable);
        var tree = await server.ConnectTreeAsync();
        var request = CreateWithGuid(persistent);
        var first = await CreateAsync(tree, request);
        var again = await tree.Session.RequestRawAsync(request, tree.TreeId);
        Assert.Equal(NtStatus.DuplicateObjectid, again.Header.Status);
        Assert.Equal(first, await CreateAsync(tree, request, HeaderFlags.ReplayOperation));
    }

    // [MS-SMB2] 3.3.5.11 to 3.3.5.22: a client that uses an open got the answer to its CREATE.
    [SkippableFact]
    public async Task AUsedOpenIsNotReplayed()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        var request = CreateWithGuid(persistent: false);
        var first = await CreateAsync(tree, request);
        var flushed = await tree.Session.RequestRawAsync(new FlushRequest { FileId = first }, tree.TreeId);
        Assert.Equal(NtStatus.Success, flushed.Header.Status);
        Assert.NotEqual(first, await CreateAsync(tree, request, HeaderFlags.ReplayOperation));
    }

    private static SmbOpenOptions LeasedWith(LeaseState state) =>
        ReadWrite with { Lease = LeaseRequest.New(state), Durable = true };

    private static CreateRequest CreateWithGuid(bool persistent) => new()
    {
        DesiredAccess = AccessMask.FileReadData | AccessMask.FileWriteData,
        ShareAccess = ShareAccess.Read | ShareAccess.Write,
        CreateDisposition = CreateDisposition.OpenIf,
        Name = "replayed.txt",
        Contexts =
        [
            new CreateContext(
                CreateContext.DurableHandleRequestV2,
                new DurableRequestV2 { CreateGuid = Guid.NewGuid(), Persistent = persistent }.Encode()),
        ],
    };

    private static async Task<FileId> CreateAsync(
        SmbTree tree, CreateRequest request, HeaderFlags flags = HeaderFlags.None)
    {
        var response = await tree.Session.RequestRawAsync(request, tree.TreeId, flags: flags);
        return Assert.IsType<CreateResponse>(response.Body).FileId;
    }

    /// <summary>
    /// Reclaims a handle once the server noticed the lost connection: until then it does not find it.
    /// </summary>
    private static Task<SmbFile> ReclaimAsync(SmbTree tree, DurableHandle handle) =>
        RetryAsync(NtStatus.ObjectNameNotFound, () => tree.ReconnectAsync(handle));

    private static async Task<T> RetryAsync<T>(NtStatus status, Func<Task<T>> action)
    {
        var waited = Stopwatch.StartNew();
        while (true)
        {
            try
            {
                return await action();
            }
            catch (SmbStatusException e) when (e.Status == status && waited.Elapsed < TestServer.Patience)
            {
                await Task.Delay(20);
            }
        }
    }

    /// <summary>A client, with its ClientGuid, that loses its connections.</summary>
    private sealed class LossyClient
    {
        private readonly TestServer _server;
        private readonly SeverableConnector _network = new();
        private readonly SmbClientOptions _options;

        public LossyClient(TestServer server, Func<SmbClientOptions, SmbClientOptions>? customize = null)
        {
            _server = server;
            _options = (customize?.Invoke(server.Options) ?? server.Options) with { Connector = _network };
        }

        public async Task<SmbTree> ConnectAsync(SmbCredential? credential = null)
        {
            var client = await _server.ConnectAsync(_ => _options);
            return await (await client.AuthenticateAsync(credential ?? TestServer.Credential))
                .ConnectTreeAsync(TestServer.Share);
        }

        public void Lose() => _network.Sever();
    }
}
