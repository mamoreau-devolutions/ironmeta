using System.Text;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Pdu.Compression;
using Devolutions.IronSmb.Tests.Server;
using static Devolutions.IronSmb.Tests.Client.FileTests;

namespace Devolutions.IronSmb.Tests.Client;

/// <summary>
/// Named pipes, locks, leases, durable handles, change notifications, reauthentication and multichannel.
/// </summary>
public abstract class SessionTests
{
    /// <summary>Against the server of this library.</summary>
    public class Local : SessionTests
    {
        private protected override Task<TestServer> StartAsync(ServerSetup? setup = null) =>
            Task.FromResult<TestServer>(LocalServer.Start(setup));
    }

    /// <summary>Against the Rust server.</summary>
    public class Rust : SessionTests
    {
        private protected override async Task<TestServer> StartAsync(ServerSetup? setup = null) =>
            await RustServer.StartAsync(setup);
    }

    private protected abstract Task<TestServer> StartAsync(ServerSetup? setup = null);

    private const CompletionFilter Names = CompletionFilter.FileName | CompletionFilter.DirName;

    /// <summary>
    /// Well under the server's oplock break timeout (35 s): an open that waited for an unanswered break took at least
    /// that long, one whose break was acknowledged takes far less, even on a loaded machine.
    /// </summary>
    internal static readonly TimeSpan Acknowledged = TimeSpan.FromSeconds(20);

    private static readonly TimeSpan Moment = TimeSpan.FromMilliseconds(100);

    internal static SmbOpenOptions ReadWrite { get; } =
        SmbOpenOptions.Create(FileMode.OpenOrCreate, FileAccess.ReadWrite);

    public static TheoryData<EncryptionMode> Protections => [EncryptionMode.Disabled, EncryptionMode.Required];

    [SkippableFact]
    public async Task ListsShares()
    {
        var many = Enumerable.Range(0, 300).Select(i => new ShareSetup($"share-with-a-long-name-{i:D3}"));
        await using var server = await StartAsync(new() { Shares = [new(TestServer.Share), .. many] });
        foreach (var dialect in Dialects.All)
        {
            var session = await server.AuthenticateAsync(o => o.WithDialectRange(dialect, dialect));
            var shares = await session.ListSharesAsync();
            Assert.Equal(302, shares.Count);
            Assert.Contains(shares, s => s.Name == "share-with-a-long-name-299");
            var ipc = Assert.Single(shares, s => s.Name == "IPC$");
            Assert.Equal("Remote IPC", ipc.Remark);
            Assert.All(shares, s => Assert.Equal((s != ipc, s == ipc), (s.IsDisk, s.IsSpecial)));
            await session.DisposeAsync();
        }
    }

    [SkippableFact]
    public async Task UnknownPipe()
    {
        await using var server = await StartAsync();
        var ipc = await server.ConnectTreeAsync(share: "IPC$");
        Assert.Equal(ShareType.Pipe, ipc.ShareType);
        await FailsAsync(NtStatus.ObjectNameNotFound, () => ipc.OpenAsync("lsarpc", SmbOpenOptions.Pipe));
    }

    /// <summary>
    /// A READ on a pipe with no message yet waits for one ([MS-SMB2] 3.3.5.12): an RPC client that reads while it
    /// writes gets the answer of its next write. CANCEL ends the wait.
    /// </summary>
    [SkippableTheory]
    [MemberData(nameof(Protections))]
    public async Task PipeReadWaitsForAMessage(EncryptionMode encryption)
    {
        await using var server = await StartAsync();
        var ipc = await server.ConnectTreeAsync(o => o with { Encryption = encryption }, "IPC$");
        await using var pipe = (await ipc.OpenAsync("echo", SmbOpenOptions.Pipe)).AsStream();
        Assert.False(pipe.CanSeek);
        Assert.Throws<NotSupportedException>(() => pipe.Position);
        var answer = new byte[7];
        var reading = pipe.ReadExactlyAsync(answer).AsTask();
        await Task.Delay(Moment);
        Assert.False(reading.IsCompleted, "the read did not wait");
        await pipe.WriteAsync("request"u8.ToArray());
        await reading.WaitAsync(TestServer.Patience);
        Assert.Equal("request", Encoding.UTF8.GetString(answer));

        // A waiting read that is given up is cancelled; the pipe goes on.
        using var limit = new CancellationTokenSource(Moment);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => pipe.ReadExactlyAsync(answer, limit.Token).AsTask());
        await pipe.WriteAsync("another"u8.ToArray());
        await pipe.ReadExactlyAsync(answer);
        Assert.Equal("another", Encoding.UTF8.GetString(answer));
        var reply = await pipe.File.TransceiveAsync("transceive"u8.ToArray(), 4096);
        Assert.Equal("transceive", Encoding.UTF8.GetString(reply.Span));
    }

    /// <summary>The timeout of requests is not for those that wait for others than the server.</summary>
    [SkippableFact]
    public async Task LocksPipesAndWatchesHaveNoTimeout()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        var ipc = await tree.Session.ConnectTreeAsync("IPC$");
        await using var pipe = await ipc.OpenAsync("echo", SmbOpenOptions.Pipe);
        await using var holder = await tree.OpenAsync("locked.bin", ReadWrite);
        await using var other = await tree.OpenAsync("locked.bin", ReadWrite);
        await using var watcher = await tree.WatchAsync("", CompletionFilter.FileName, recursive: false);
        await holder.LockAsync(0, 10, exclusive: true);

        var timeout = TimeSpan.FromSeconds(1);
        tree.Session.Client.RequestTimeout = timeout;
        var reading = pipe.ReadBlockAsync(0, 100);
        var locking = other.LockAsync(0, 10, exclusive: true);
        var watching = watcher.ReadAsync();
        await Task.Delay(timeout * 2);
        Assert.False(reading.IsCompleted || locking.IsCompleted || watching.IsCompleted);

        tree.Session.Client.RequestTimeout = TestServer.Patience;
        await pipe.WriteAsync(0, "late"u8.ToArray());
        await holder.UnlockAsync(0, 10);
        await tree.WriteAllBytesAsync("new.txt", new byte[1]);
        Assert.Equal("late", Encoding.UTF8.GetString((await reading).Span));
        await locking;
        Assert.Equal("new.txt", (await watching).Changes[0].FileName);
    }

    /// <summary>A message longer than the read gives the rest to the next one.</summary>
    [SkippableFact]
    public async Task LongPipeMessages()
    {
        await using var server = await StartAsync();
        var ipc = await server.ConnectTreeAsync(share: "IPC$");
        await using var pipe = await ipc.OpenAsync("echo", SmbOpenOptions.Pipe);
        var message = TestData.Pattern(20_000, 1);
        var first = await pipe.TransceiveAsync(message, 4280);
        var all = new List<byte>(first.ToArray());
        while (all.Count < message.Length)
        {
            all.AddRange((await pipe.ReadBlockAsync(0, 4280)).ToArray());
        }

        Same(message, [.. all]);
    }

    [SkippableTheory]
    [MemberData(nameof(Protections))]
    public async Task Locks(EncryptionMode encryption)
    {
        await using var server = await StartAsync();
        var first = await server.ConnectTreeAsync(o => o with { Encryption = encryption });
        var second = await server.ConnectTreeAsync(o => o with { Encryption = encryption });
        await using var a = await first.OpenAsync("locked.bin", ReadWrite);
        await using var b = await second.OpenAsync("locked.bin", ReadWrite);
        await a.LockAsync(0, 10, exclusive: true);
        Assert.False(await b.TryLockAsync(5, 10, exclusive: false));
        await FailsAsync(NtStatus.FileLockConflict, () => b.WriteAsync(0, new byte[10]));

        // Given up: the CANCEL goes out before the next request, so the lock is not granted later.
        using (var limit = new CancellationTokenSource(Moment))
        {
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => b.LockAsync(0, 10, true, limit.Token));
        }

        await second.GetMetadataAsync("locked.bin");
        await a.UnlockAsync(0, 10);
        await Task.Delay(Moment);
        Assert.True(await a.TryLockAsync(0, 10, exclusive: true), "the cancelled lock was granted");

        // Granted once it is free.
        var waiting = b.LockAsync(0, 10, exclusive: true);
        await Task.Delay(Moment);
        Assert.False(waiting.IsCompleted);
        await a.UnlockAsync(0, 10);
        await waiting.WaitAsync(TestServer.Patience);
    }

    public static TheoryData<Dialect, EncryptionMode> LeaseDialects => new()
    {
        { Dialect.Smb21, EncryptionMode.Disabled },
        { Dialect.Smb30, EncryptionMode.Disabled },
        { Dialect.Smb30, EncryptionMode.Required },
        { Dialect.Smb302, EncryptionMode.Disabled },
        { Dialect.Smb302, EncryptionMode.Required },
        { Dialect.Smb311, EncryptionMode.Disabled },
        { Dialect.Smb311, EncryptionMode.Required },
    };

    [SkippableTheory]
    [MemberData(nameof(LeaseDialects))]
    public async Task LeaseBreaks(Dialect dialect, EncryptionMode encryption)
    {
        await using var server = await StartAsync();
        SmbClientOptions Customize(SmbClientOptions options) =>
            options.WithDialectRange(dialect, dialect) with { Encryption = encryption };
        var holder = await server.ConnectTreeAsync(Customize);
        var other = await server.ConnectTreeAsync(Customize);
        using var breaks = holder.Session.Client.SubscribeBreaks();
        var lease = LeaseRequest.New(LeaseState.ReadWriteHandle);
        await using var cached = await holder.OpenAsync("leased.txt", ReadWrite with { Lease = lease });
        Assert.Equal(LeaseState.ReadWriteHandle, cached.Caching.LeaseState);
        Assert.Equal(lease.Key, cached.Caching.LeaseKey);
        await using var shared = await holder.OpenAsync("leased.txt", ReadWrite with { Lease = lease });

        // Another client's open waits until the lease loses write caching; the client acknowledges it.
        await using var reader = await other.OpenAsync("leased.txt", ReadWrite).WaitAsync(Acknowledged);
        Assert.Equal(
            new CachingBreak.Lease(lease.Key, LeaseState.ReadWriteHandle, LeaseState.ReadHandle),
            await NextAsync(breaks));
        Assert.Equal(LeaseState.ReadHandle, cached.Caching.LeaseState);
        Assert.Equal(LeaseState.ReadHandle, shared.Caching.LeaseState);

        // A write through the other open breaks read caching.
        await reader.WriteAsync(0, "changed"u8.ToArray());
        Assert.Equal(LeaseState.None, Assert.IsType<CachingBreak.Lease>(await NextAsync(breaks)).NewState);
        Assert.Equal(LeaseState.None, cached.Caching.LeaseState);
    }

    [SkippableTheory]
    [InlineData(Dialect.Smb202)]
    [InlineData(Dialect.Smb311)]
    public async Task OplockBreaks(Dialect dialect)
    {
        await using var server = await StartAsync();
        var holder = await server.ConnectTreeAsync(o => o.WithDialectRange(dialect, dialect));
        var other = await server.ConnectTreeAsync(o => o.WithDialectRange(dialect, dialect));
        using var breaks = holder.Session.Client.SubscribeBreaks();
        var options = ReadWrite with { Oplock = OplockLevel.Batch };
        await using var cached = await holder.OpenAsync("oplocked.txt", options);
        Assert.Equal(new Caching(OplockLevel.Batch), cached.Caching);
        await using var second = await other.OpenAsync("oplocked.txt", options).WaitAsync(Acknowledged);
        Assert.Equal(OplockLevel.LevelII, second.Caching.Level);
        Assert.Equal(new CachingBreak.Oplock(cached.FileId, OplockLevel.LevelII), await NextAsync(breaks));
        Assert.Equal(OplockLevel.LevelII, cached.Caching.Level);

        // A write breaks level II to none, without acknowledgment.
        await second.WriteAsync(0, new byte[1]);
        Assert.Equal(new CachingBreak.Oplock(cached.FileId, OplockLevel.None), await NextAsync(breaks));
        Assert.Equal(default, cached.Caching);
    }

    /// <summary>What a client does itself does not break its lease on the directory.</summary>
    [SkippableFact]
    public async Task DirectoryLeases()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        var other = await server.ConnectTreeAsync();
        await tree.CreateDirectoryAsync("dir");
        using var breaks = tree.Session.Client.SubscribeBreaks();
        await using var directory = await tree.OpenAsync(
            "dir", SmbOpenOptions.ListDirectory with { Lease = LeaseRequest.New(LeaseState.ReadHandle) });
        Assert.Equal(LeaseState.ReadHandle, directory.Caching.LeaseState);
        await using (await tree.OpenAsync(
            "dir/own.txt", ReadWrite with { Lease = LeaseRequest.New(LeaseState.ReadHandle) }))
        {
        }

        Assert.Equal(LeaseState.ReadHandle, directory.Caching.LeaseState);
        await other.WriteAllBytesAsync("dir/other.txt", new byte[1]);
        Assert.Equal(
            directory.Caching.LeaseKey, Assert.IsType<CachingBreak.Lease>(await NextAsync(breaks)).Key);
    }

    [SkippableTheory]
    [InlineData(Dialect.Smb21, false)]
    [InlineData(Dialect.Smb311, false)]
    [InlineData(Dialect.Smb21, true)]
    [InlineData(Dialect.Smb311, true)]
    public async Task DurableHandlesAreReclaimed(Dialect dialect, bool halfOpen)
    {
        await using var server = await StartAsync();
        var network = new SeverableConnector();
        var tree = await server.ConnectTreeAsync(
            o => o.WithDialectRange(dialect, dialect) with { Connector = network });
        await using var leased = await tree.OpenAsync(
            "leased.bin",
            ReadWrite with { Lease = LeaseRequest.New(LeaseState.ReadWriteHandle), Durable = true });
        await using var batch = await tree.OpenAsync(
            "batch.bin", ReadWrite with { Oplock = OplockLevel.Batch, Durable = true });
        await using var plain = await tree.OpenAsync("plain.bin", ReadWrite);
        Assert.NotNull(leased.DurableHandle);
        Assert.Null(plain.DurableHandle);
        await leased.WriteAsync(0, "before"u8.ToArray());
        await batch.WriteAsync(0, "batch"u8.ToArray());
        var old = leased.FileId;

        // The next requests find the connection gone and go again on a new one.
        network.Sever(halfOpen: halfOpen);
        await leased.WriteAsync(6, " and after"u8.ToArray()).WaitAsync(Acknowledged);
        Assert.Equal("before and after", Encoding.UTF8.GetString(await leased.ReadToEndAsync()));
        Assert.Equal("batch", Encoding.UTF8.GetString(await batch.ReadToEndAsync()));
        Assert.NotEqual(old, leased.FileId);
        Assert.True(leased.Caching.IsLease);
        await Assert.ThrowsAsync<SmbConnectionClosedException>(() => plain.ReadToEndAsync());

        // And once more.
        network.Sever();
        Assert.Equal("before and after", Encoding.UTF8.GetString(await leased.ReadToEndAsync()));
        await leased.CloseAsync();
    }

    /// <summary>An application reclaims a handle itself, on a client it made over a stream.</summary>
    [SkippableFact]
    public async Task DurableHandleOnAnotherConnection()
    {
        await using var server = await StartAsync();
        var network = new SeverableConnector();

        // The same ClientGuid, or the lease is another client's.
        var options = server.Options with { Connector = null };
        async Task<SmbTree> ConnectAsync()
        {
            var connected = await network.ConnectAsync(server.Address.Address.ToString(), server.Address.Port);
            var client = await SmbClient.ConnectAsync(connected.Stream, "localhost", options);
            Assert.False(client.CanReconnect);
            var session = await client.AuthenticateAsync(TestServer.Credential);
            return await session.ConnectTreeAsync(TestServer.Share);
        }

        var tree = await ConnectAsync();
        var file = await tree.OpenAsync(
            "kept.bin", ReadWrite with { Lease = LeaseRequest.New(LeaseState.ReadWriteHandle), Durable = true });
        await file.WriteAsync(0, "kept"u8.ToArray());
        await file.LockAsync(0, 1, exclusive: true);
        network.Sever();
        await Assert.ThrowsAsync<SmbConnectionClosedException>(() => file.ReadToEndAsync());
        await file.DisposeAsync();

        var other = await server.ConnectTreeAsync();
        SmbFile? again = null;
        for (var attempt = 0; again is null; attempt++)
        {
            try
            {
                again = await (await ConnectAsync()).ReconnectAsync(file.DurableHandle!);
            }
            catch (SmbStatusException) when (attempt < 100)
            {
                // The server has not noticed the loss yet.
                await Task.Delay(50);
            }
        }

        Assert.Equal("kept", Encoding.UTF8.GetString(await again.ReadToEndAsync()));
        await again.CloseAsync();
        Assert.Equal("kept", Encoding.UTF8.GetString(await other.ReadAllBytesAsync("kept.bin")));
    }

    [SkippableFact]
    public async Task PersistentHandles()
    {
        await using var server = await StartAsync(new()
        {
            Shares = [new(TestServer.Share) { ContinuouslyAvailable = true }],
        });
        var network = new SeverableConnector();
        var tree = await server.ConnectTreeAsync(o => o with { Connector = network });
        Assert.True(tree.IsContinuouslyAvailable);
        await using var file = await tree.OpenAsync("persistent.bin", ReadWrite with { Persistent = true });
        Assert.True(file.DurableHandle?.IsPersistent);
        await file.WriteAsync(0, "x"u8.ToArray());
        network.Sever();
        Assert.Single(await file.ReadToEndAsync());
    }

    /// <summary>A watch begins once the server says that it has the request: anyone's changes count from then
    /// on.</summary>
    [SkippableFact]
    public async Task WatchesOnceTheServerDoes()
    {
        await using var server = await StartAsync();
        var isWatched = false;
        var network = new RelayConnector
        {
            OnResponse = frame =>
            {
                // CHANGE_NOTIFY and STATUS_PENDING.
                isWatched |= frame[12] == 15 && BitConverter.ToUInt32(frame, 8) == 0x103;
                return frame;
            },
        };
        var tree = await server.ConnectTreeAsync(options => options with { Connector = network });
        await using var watcher = await tree.WatchAsync("", CompletionFilter.FileName, recursive: false);
        Assert.True(isWatched);
    }

    [SkippableFact]
    public async Task ChangeNotifications()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        var other = await server.ConnectTreeAsync();
        await tree.CreateDirectoriesAsync("watched/deep");
        await using var watcher = await tree.WatchAsync("watched", Names | CompletionFilter.Size, recursive: true);

        // What happens before the first read is not missed.
        await tree.CreateDirectoryAsync("watched/early");
        var early = Assert.Single((await watcher.ReadAsync()).Changes);
        Assert.Equal((FileAction.Added, "early"), (early.Action, early.FileName));

        // Nothing yet; the request stays on the server.
        using (var limit = new CancellationTokenSource(Moment))
        {
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => watcher.ReadAsync(limit.Token));
        }

        await other.WriteAllBytesAsync("watched/a.txt", "hello"u8.ToArray());
        Assert.Equal([(FileAction.Added, "a.txt"), (FileAction.Modified, "a.txt")], await CollectAsync(watcher, 2));
        await other.RenameAsync("watched/a.txt", "watched/b.txt");
        await other.CreateDirectoryAsync("watched/deep/sub");
        await other.DeleteFileAsync("watched/b.txt");
        Assert.Equal(
            [
                (FileAction.RenamedOldName, "a.txt"),
                (FileAction.RenamedNewName, "b.txt"),
                (FileAction.Added, @"deep\sub"),
                (FileAction.Removed, "b.txt"),
            ],
            await CollectAsync(watcher, 4));
    }

    /// <summary>A wait given up at about the moment the change comes loses nothing.</summary>
    [SkippableFact]
    public async Task AWaitGivenUpLosesNoChange()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        var other = await server.ConnectTreeAsync();
        await using var watcher = await tree.WatchAsync("", CompletionFilter.FileName, recursive: false);
        for (var round = 0; round < 20; round++)
        {
            var name = $"race-{round}.txt";
            using var limit = new CancellationTokenSource(5);
            var waiting = watcher.ReadAsync(limit.Token);
            await Task.Delay(5);
            await other.WriteAllBytesAsync(name, new byte[1]);
            var seen = new List<string>();
            try
            {
                seen.AddRange((await waiting).Changes.Select(c => c.FileName));
            }
            catch (OperationCanceledException)
            {
                // Given up.
            }

            while (!seen.Contains(name))
            {
                seen.AddRange((await CollectAsync(watcher, 1)).Select(c => c.Name));
            }

            Assert.Single(seen);
        }
    }

    [SkippableFact]
    public async Task ExpiredSessionsReauthenticate()
    {
        await using var server = await StartAsync();
        foreach (var dialect in Dialects.All)
        {
            var encryption = dialect.IsSmb3() ? EncryptionMode.Required : EncryptionMode.Disabled;
            var tree = await server.ConnectTreeAsync(
                o => o.WithDialectRange(dialect, dialect) with { Encryption = encryption });
            var name = $"file-{dialect}.bin";
            var data = TestData.Pattern(100_000, 3);
            await tree.WriteAllBytesAsync(name, data);
            await using var watcher = await tree.WatchAsync("", CompletionFilter.FileName, recursive: false);
            var waiting = watcher.ReadAsync();
            await Task.Delay(Moment);

            // Once for all the requests, and without waiting for the notification.
            await server.ExpireSessionsAsync();
            var reads = Enumerable.Range(0, 16).Select(_ => tree.ReadAllBytesAsync(name));
            Assert.All(await Task.WhenAll(reads).WaitAsync(TestServer.Patience), read => Same(data, read));
            Assert.Equal(1, tree.Session.Reauthentications);
            Assert.False(waiting.IsCompleted);
            await tree.Session.ReauthenticateAsync();
            Assert.Equal(2, tree.Session.Reauthentications);
            await tree.WriteAllBytesAsync($"new-{dialect}.bin", new byte[1]);
            Assert.NotEmpty((await waiting.WaitAsync(TestServer.Patience)).Changes);
        }
    }

    [SkippableTheory]
    [InlineData(Dialect.Smb30)]
    [InlineData(Dialect.Smb302)]
    [InlineData(Dialect.Smb311)]
    public async Task ReauthenticationKeepsEncryptionAndSigning(Dialect dialect)
    {
        await using var server = await StartAsync(new() { RequireSigning = true });
        var tree = await server.ConnectTreeAsync(
            o => o.WithDialectRange(dialect, dialect) with { Encryption = EncryptionMode.Required });
        Assert.True(tree.Session.IsEncrypted);
        await tree.WriteAllBytesAsync("secret.txt", "classified"u8.ToArray());
        await tree.Session.ReauthenticateAsync();
        Assert.Equal(1, tree.Session.Reauthentications);
        await server.ExpireSessionsAsync();
        Assert.Equal("classified"u8.ToArray(), await tree.ReadAllBytesAsync("secret.txt"));
        Assert.Equal(2, tree.Session.Reauthentications);
    }

    /// <summary>
    /// CLOSE goes on with an expired session ([MS-SMB2] 3.3.5.2.9): it is not reauthenticated for that.
    /// </summary>
    [SkippableFact]
    public async Task ExpiredSessionsStillCloseHandles()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        var file = await tree.OpenAsync("open.txt", ReadWrite);
        await server.ExpireSessionsAsync();
        await file.CloseAsync();
        Assert.Equal(0, tree.Session.Reauthentications);
        await tree.GetMetadataAsync("open.txt");
        Assert.Equal(1, tree.Session.Reauthentications);
    }

    [SkippableFact]
    public async Task SessionsExpireAfterTheirLifetime()
    {
        // Long enough that one request does not see the session expire twice, which fails it, on a loaded machine.
        var lifetime = TimeSpan.FromSeconds(1);
        await using var server = await StartAsync(new() { SessionLifetime = lifetime });
        var tree = await server.ConnectTreeAsync();
        await Task.Delay(1.2 * lifetime);
        await tree.WriteAllBytesAsync("aging.txt", "old"u8.ToArray());
        Assert.InRange(tree.Session.Reauthentications, 1, long.MaxValue);
    }

    /// <summary>
    /// Nothing is sent in a session once its logoff is: a server ends a connection with an encrypted message for a
    /// session it does not know, and the other sessions go on.
    /// </summary>
    [SkippableFact]
    public async Task NothingGoesAfterTheLogoff()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync(o => o with { Encryption = EncryptionMode.Required });
        await using var held = await tree.OpenAsync("held.bin", ReadWrite);
        await held.LockAsync(0, 1, exclusive: true);
        var ending = await tree.Session.Client.AuthenticateAsync(TestServer.Credential);
        var other = await ending.ConnectTreeAsync(TestServer.Share);
        var file = await other.OpenAsync("held.bin", ReadWrite);
        using var givenUp = new CancellationTokenSource();
        var locking = file.LockAsync(0, 1, exclusive: true, cancellationToken: givenUp.Token);
        await Task.Delay(100);
        await ending.LogoffAsync();
        await givenUp.CancelAsync();
        await Assert.ThrowsAnyAsync<Exception>(() => locking.WaitAsync(TestServer.Patience));
        await FailsAsync(NtStatus.UserSessionDeleted, () => file.ReadBlockAsync(0, 1));
        await file.DisposeAsync();
        await Task.Delay(100);
        await held.WriteAsync(0, "still here"u8.ToArray());
    }

    /// <summary>
    /// The server answers nothing more in a session that ended: what waits there (a watch, a lock) ends with it.
    /// </summary>
    [SkippableTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task WaitingRequestsEndWithTheirSession(bool fails)
    {
        await using var server = await StartAsync();
        await using var holder = await (await server.ConnectTreeAsync()).OpenAsync("locked.bin", ReadWrite);
        await holder.LockAsync(0, 1, exclusive: true);
        var tree = await server.ConnectTreeAsync();
        var watcher = await tree.WatchAsync("", CompletionFilter.FileName, recursive: false);
        var file = await tree.OpenAsync("locked.bin", ReadWrite);
        var watching = watcher.ReadAsync();
        var locking = file.LockAsync(0, 1, exclusive: true);
        await Task.Delay(100);
        if (fails)
        {
            await FailsAsync(
                NtStatus.LogonFailure,
                () => tree.Session.ReauthenticateAsync(TestServer.CredentialOf(TestServer.User, "not the password")));
        }
        else
        {
            await tree.Session.LogoffAsync();
        }

        var patience = TestServer.Patience / 3;
        await FailsAsync(NtStatus.UserSessionDeleted, () => watching.WaitAsync(patience));
        await FailsAsync(NtStatus.UserSessionDeleted, () => locking.WaitAsync(patience));
    }

    [SkippableFact]
    public async Task ReauthenticationWithOtherCredentials()
    {
        await using var server = await StartAsync(new()
        {
            Users = [(TestServer.User, TestServer.Password), ("bob", "Builder-2026")],
        });
        var tree = await server.ConnectTreeAsync();
        await FailsAsync(
            NtStatus.LogonFailure,
            () => tree.Session.ReauthenticateAsync(TestServer.CredentialOf(TestServer.User, "not the password")));
        await FailsAsync(NtStatus.UserSessionDeleted, () => tree.ReadAllBytesAsync("anything"));

        tree = await server.ConnectTreeAsync();
        await FailsAsync(
            NtStatus.AccessDenied,
            () => tree.Session.ReauthenticateAsync(TestServer.CredentialOf("bob", "Builder-2026")));
        tree = await server.ConnectTreeAsync();
        await tree.Session.ReauthenticateAsync(TestServer.Credential);
        await tree.WriteAllBytesAsync("ok.txt", new byte[1]);
    }

    public static TheoryData<Dialect, EncryptionMode> ChannelDialects => new()
    {
        { Dialect.Smb30, EncryptionMode.Disabled },
        { Dialect.Smb302, EncryptionMode.Disabled },
        { Dialect.Smb311, EncryptionMode.Disabled },
        { Dialect.Smb311, EncryptionMode.Required },
    };

    [SkippableTheory]
    [MemberData(nameof(ChannelDialects))]
    public async Task ChannelsCarryTheRequestsOfASession(Dialect dialect, EncryptionMode encryption)
    {
        await using var server = await StartAsync();
        var network = new SeverableConnector();
        var tree = await server.ConnectTreeAsync(o => o.WithDialectRange(dialect, dialect) with
        {
            Encryption = encryption,
            Connector = network,
        });
        var session = tree.Session;
        var found = Assert.Single(await session.GetNetworkInterfacesAsync());
        Assert.Equal(server.Address, found.Address);
        await session.AddChannelAsync(found.Address);
        Assert.Equal(2, session.ChannelCount);
        using var breaks = session.Client.SubscribeBreaks();
        var held = new List<SmbFile>();
        for (var i = 0; i < 4; i++)
        {
            var file = await tree.OpenAsync(
                $"held{i}.txt", ReadWrite with { Lease = LeaseRequest.New(LeaseState.ReadWriteHandle) });
            await file.WriteAsync(0, "0123456789"u8.ToArray());
            await file.LockAsync(0, 4, exclusive: true);
            held.Add(file);
        }

        // The first connection goes, with writes in flight on both.
        const int Block = 4096;
        var data = TestData.Pattern(256 * Block, 3);
        await using var target = await tree.OpenAsync("replayed.bin", ReadWrite);
        var writes = Enumerable.Range(0, 256).Select(async i =>
        {
            if (i == 64)
            {
                network.Sever(1);
            }

            await target.WriteAsync((ulong)(i * Block), data.AsMemory(i * Block, Block));
        }).ToArray();
        await Task.WhenAll(writes).WaitAsync(TestServer.Patience);
        Same(data, await target.ReadToEndAsync());
        Assert.Equal(1, session.ChannelCount);
        Assert.Equal(1, session.ChannelSequence);

        // The opens, their leases and their locks are still there, on the other channel.
        var other = await server.ConnectTreeAsync();
        foreach (var file in held)
        {
            var name = $"held{held.IndexOf(file)}.txt";
            await using var probe = await other.OpenAsync(name, ReadWrite).WaitAsync(Acknowledged);
            await NextAsync(breaks);
            Assert.Equal(LeaseState.ReadHandle, file.Caching.LeaseState);
            Assert.False(await probe.TryLockAsync(0, 4, exclusive: true));
            await file.WriteAsync(4, "XY"u8.ToArray());
            await file.CloseAsync();
        }
    }

    [SkippableFact]
    public async Task BindingRules()
    {
        await using (var single = await StartAsync(new() { Multichannel = false }))
        {
            var alone = await single.AuthenticateAsync();
            await Assert.ThrowsAsync<NotSupportedException>(() => alone.AddChannelAsync(single.Address));
            await FailsAsync(NtStatus.InvalidDeviceRequest, () => alone.GetNetworkInterfacesAsync());
        }

        await using var server = await StartAsync();
        var old = await server.AuthenticateAsync(o => o.WithDialectRange(Dialect.Smb21, Dialect.Smb21));
        await Assert.ThrowsAsync<NotSupportedException>(() => old.AddChannelAsync(server.Address));

        // Another ClientGuid does not do.
        var options = server.Options;
        var session = await server.AuthenticateAsync(_ => options);
        var stranger = await server.ConnectAsync();
        await Assert.ThrowsAsync<ArgumentException>(() => session.BindAsync(stranger));

        // A connection binds once.
        var channel = await server.ConnectAsync(_ => options);
        await session.BindAsync(channel);
        await FailsAsync(NtStatus.RequestNotAccepted, () => session.BindAsync(channel));
        Assert.Equal(2, session.ChannelCount);

        // Logging off on one channel ends the session on all of them.
        var tree = await session.ConnectTreeAsync(TestServer.Share);
        await session.LogoffAsync();
        await FailsAsync(NtStatus.UserSessionDeleted, () => tree.ExistsAsync("x"));
        await channel.EchoAsync();
    }

    [SkippableFact]
    public async Task ServerSideCopy()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        await tree.WriteAllBytesAsync("from.bin", new byte[10]);
        try
        {
            await tree.CopyFileAsync("from.bin", "to.bin");
            Assert.Equal(10u, (await tree.GetMetadataAsync("to.bin")).Length);
        }
        catch (SmbStatusException e)
        {
            // The test server has no such control code.
            Assert.Contains(e.Status, new[] { NtStatus.InvalidDeviceRequest, NtStatus.NotSupported });
        }
    }

    [SkippableTheory]
    [MemberData(nameof(Protections))]
    public async Task CompressedShare(EncryptionMode encryption)
    {
        await using var server = await StartAsync(
            new() { Shares = [new(TestServer.Share) { Compress = true }] });
        foreach (var algorithm in CompressionAlgorithms.Supported)
        {
            var tree = await server.ConnectTreeAsync(
                o => o with { Encryption = encryption, Compression = [algorithm] });
            Assert.True(tree.CompressesData);
            var data = TestData.Words(3_000_000, 5);
            await tree.WriteAllBytesAsync("words.txt", data);
            Same(data, await File.ReadAllBytesAsync(server.PathOf("words.txt")));
            Same(data, await tree.ReadAllBytesAsync("words.txt"));
        }
    }

    private static Task<CachingBreak> NextAsync(BreakSubscription breaks) =>
        breaks.ReadAsync().AsTask().WaitAsync(TestServer.Patience);

    internal static async Task<List<(FileAction Action, string Name)>> CollectAsync(
        DirectoryWatcher watcher, int count)
    {
        var all = new List<(FileAction, string)>();
        while (all.Count < count)
        {
            var changes = await watcher.ReadAsync().WaitAsync(TestServer.Patience);
            Assert.False(changes.Overflow);
            all.AddRange(changes.Changes.Select(c => (c.Action, c.FileName)));
        }

        return all;
    }
}
