using System.Net;
using System.Runtime.CompilerServices;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;
using static Devolutions.IronSmb.Tests.Client.SessionTests;

namespace Devolutions.IronSmb.Tests.Client;

/// <summary>
/// Things that happen at the same time, in an order that the test imposes: it holds what the server answers, or what
/// the client writes.
/// </summary>
public class ConcurrencyTests
{
    private static readonly TimeSpan Moment = TimeSpan.FromMilliseconds(300);

    /// <summary>
    /// A client disposed again while it closes, by a <c>using</c> after a call of its own say, still gives the server
    /// what was written before, and the second call waits for it too.
    /// </summary>
    [Fact]
    public async Task DisposingAgainDoesNotCutTheEndingShort()
    {
        await using var server = LocalServer.Start();
        var network = new HeldConnector();
        var tree = await server.ConnectTreeAsync(o => o with { Connector = network });
        var file = await tree.OpenAsync("a.txt", ReadWrite);
        var stream = network.Streams[0];
        var release = stream.HoldWrites();
        var closing = file.CloseAsync();
        await stream.WriteStarted.WaitAsync(TestServer.Patience);

        tree.Session.Client.Dispose();
        var again = tree.Session.Client.DisposeAsync().AsTask();
        await Task.WhenAny(again, Task.Delay(Moment));
        Assert.False(stream.IsDisposed);
        Assert.False(again.IsCompleted);
        release();
        await again.WaitAsync(TestServer.Patience);
        Assert.True(stream.IsDisposed);
        await Assert.ThrowsAsync<SmbConnectionClosedException>(() => closing);
    }

    /// <summary>
    /// A break that crossed the CLOSE of the last open of its lease is not one of an open that takes the key again.
    /// </summary>
    [Fact]
    public async Task ABreakOfAClosedLeaseIsNotForTheNextOpen()
    {
        await using var server = LocalServer.Start();
        var tree = await server.ConnectTreeAsync();
        var registry = tree.Session.Client.Connection.Breaks;
        var options = ReadWrite with { Lease = LeaseRequest.New(LeaseState.ReadWriteHandle) };
        var file = await tree.OpenAsync("a.txt", options);
        var lease = file.Caching;
        await file.CloseAsync();
        Assert.Null(registry.Handle(new LeaseBreakNotification
        {
            LeaseKey = lease.LeaseKey,
            NewEpoch = (ushort)(lease.Epoch + 1),
            CurrentState = LeaseState.ReadWriteHandle,
            NewState = LeaseState.None,
            AckRequired = true,
        }));

        using var breaks = tree.Session.Client.SubscribeBreaks();
        var reading = breaks.ReadAsync().AsTask();
        await using var next = await tree.OpenAsync("a.txt", options);
        Assert.Equal(LeaseState.ReadWriteHandle, next.Caching.LeaseState);
        await tree.Session.Client.EchoAsync();
        Assert.Equal(LeaseState.ReadWriteHandle, next.Caching.LeaseState);
        Assert.False(reading.IsCompleted);
    }

    /// <summary>
    /// The server may give the id of a file that it just closed to the next one, before the caller of the CLOSE runs.
    /// </summary>
    [Fact]
    public void ALateCloseLeavesTheNextOpenOfTheSameId()
    {
        var registry = new BreakRegistry();
        var id = new FileId(1, 2);
        var closed = new OpenRecord(id, 1, 1, false, new Caching(OplockLevel.Batch));
        var next = new OpenRecord(id, 1, 1, false, new Caching(OplockLevel.Batch));
        registry.Register(closed);
        registry.Register(next);
        registry.Unregister(closed);
        Assert.Same(next, registry.Handle(new OplockBreakResponse(OplockLevel.LevelII, id))?.Record);
        registry.Unregister(next);
        Assert.Equal(0, registry.OpenCount);
    }

    /// <summary>
    /// A channel whose address the server no longer reports is dropped with a read on it: the session goes on over the
    /// others, and so does the read.
    /// </summary>
    [Fact]
    public async Task ARequestOnADroppedChannelGoesOnOverAnother()
    {
        await using var server = LocalServer.Start();
        var network = new HeldConnector();
        var tree = await server.ConnectTreeAsync(o => o with { Connector = network });
        await tree.WriteAllBytesAsync("a.txt", "content"u8.ToArray());
        await using var file = await tree.OpenAsync("a.txt", ReadWrite);
        network.Peer = new IPEndPoint(IPAddress.Parse("127.0.0.9"), 1);
        await tree.Session.AddChannelAsync(server.Address);
        network.Streams[1].HoldReads();

        // Idle channels take turns.
        Task<byte[]>? held = null;
        for (var i = 0; i < 4 && held is null; i++)
        {
            var reading = file.ReadToEndAsync();
            held = await Task.WhenAny(reading, Task.Delay(Moment)) == reading ? null : reading;
        }

        Assert.NotNull(held);
        var refresh = await tree.Session.RefreshChannelsAsync(1).WaitAsync(TestServer.Patience);
        Assert.Equal(1, refresh.Removed);
        Assert.Equal("content", Encoding.UTF8.GetString(await held.WaitAsync(TestServer.Patience)));
    }

    /// <summary>A reauthentication, a close or a recovery that fails once its caller left fails for nobody.</summary>
    [Fact]
    public async Task WhatFailsAfterItsCallerLeftIsObserved()
    {
        await using var server = LocalServer.Start();
        var unobserved = 0;
        void Count(object? sender, UnobservedTaskExceptionEventArgs e)
        {
            if (e.Exception.InnerExceptions.Any(inner => inner is SmbStatusException
                {
                    Status: NtStatus.LogonFailure or NtStatus.FileClosed
                }))
            {
                Interlocked.Increment(ref unobserved);
            }
        }

        TaskScheduler.UnobservedTaskException += Count;
        try
        {
            await LeaveAsync(server, tree => tree.Session, static (session, token) =>
                session.ReauthenticateAsync(TestServer.CredentialOf(TestServer.User, "not the password"), token));
            await LeaveAsync(
                server,
                tree =>
                {
                    var file = tree.OpenAsync("a.txt", ReadWrite).GetAwaiter().GetResult();
                    var close = new CloseRequest { FileId = file.FileId };
                    tree.SendAsync(close).GetAwaiter().GetResult();
                    return file;
                },
                static (file, token) => file.CloseAsync(token));
            for (var i = 0; i < 3; i++)
            {
                GC.Collect();
                GC.WaitForPendingFinalizers();
            }
        }
        finally
        {
            TaskScheduler.UnobservedTaskException -= Count;
        }

        Assert.Equal(0, unobserved);
    }

    /// <summary>
    /// <c>Dispose</c> closes the file in the background; <c>DisposeAsync</c> after it, as an <c>await using</c> around
    /// a <see cref="StreamReader"/> does, waits until it is closed.
    /// </summary>
    [Fact]
    public async Task DisposeAsyncWaitsForACloseUnderWay()
    {
        await using var server = LocalServer.Start();
        var network = new HeldConnector();
        var tree = await server.ConnectTreeAsync(o => o with { Connector = network });
        var stream = await tree.OpenStreamAsync("a.txt", FileMode.Create, FileAccess.ReadWrite);
        var release = network.Streams[0].HoldReads();
        stream.Dispose();
        var disposing = stream.DisposeAsync().AsTask();
        var closing = stream.File.CloseAsync();
        await Task.Delay(Moment);
        Assert.False(disposing.IsCompleted);
        Assert.False(closing.IsCompleted);
        release();
        await disposing.WaitAsync(TestServer.Patience);
        await closing.WaitAsync(TestServer.Patience);
    }

    /// <summary>
    /// A durable file recovers on a connection of its own; the resolver, which then finds the old one lost, makes
    /// another and leaves the file's alone.
    /// </summary>
    [Fact]
    public async Task AResolverThatConnectsAgainLeavesRecoveredFiles()
    {
        await using var server = LocalServer.Start();
        var network = new SeverableConnector();
        await using var resolver = new DfsResolver(
            TestServer.Credential, server.Options with { Host = null, Connector = network });
        var path = $"smb://127.0.0.1:{server.Address.Port}/data/a.txt";
        var resolved = await resolver.ResolveAsync(path);
        await using var file = await resolved.Tree.OpenAsync(
            resolved.Path, ReadWrite with { Oplock = OplockLevel.Batch, Durable = true });
        await file.WriteAsync(0, "kept"u8.ToArray());
        network.Sever();
        Assert.Equal("kept", Encoding.UTF8.GetString(await file.ReadToEndAsync()));
        var recovered = file.FileId;

        Assert.NotSame(resolved.Tree.Session, (await resolver.ResolveAsync(path)).Tree.Session);
        Assert.Equal("kept", Encoding.UTF8.GetString(await file.ReadToEndAsync()));
        Assert.Equal(recovered, file.FileId);
    }

    /// <summary>
    /// A caller that leaves while its request waits for the connection does not leave the tree, or the session with
    /// all that is open in it, on the server for as long as the connection lasts.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AClosingWhoseCallerLeavesIsMade(bool isLogoff)
    {
        await using var server = LocalServer.Start();
        var network = new HeldConnector();
        var tree = await server.ConnectTreeAsync(o => o with { Connector = network });
        var alone = ReadWrite with { Share = ShareAccess.None };
        await tree.OpenAsync("a.txt", alone);
        var release = network.Streams[0].HoldWrites();
        var echo = tree.Session.Client.EchoAsync();
        await network.Streams[0].WriteStarted.WaitAsync(TestServer.Patience);
        using var left = new CancellationTokenSource();
        var closing = isLogoff ? tree.Session.LogoffAsync(left.Token) : tree.DisconnectAsync(left.Token);
        await left.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => closing);
        release();
        await echo.WaitAsync(TestServer.Patience);

        // The file was closed with it.
        var other = await server.ConnectTreeAsync();
        using var limit = new CancellationTokenSource(TestServer.Patience);
        while (await IsOpenElsewhereAsync())
        {
            await Task.Delay(20, limit.Token);
        }

        async Task<bool> IsOpenElsewhereAsync()
        {
            try
            {
                await (await other.OpenAsync("a.txt", alone)).CloseAsync();
                return false;
            }
            catch (SmbStatusException e) when (e.Status == NtStatus.SharingViolation)
            {
                return true;
            }
        }
    }

    /// <summary>Starts something, leaves before the server answers it, then lets it answer.</summary>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static async Task LeaveAsync<T>(
        TestServer server, Func<SmbTree, T> prepare, Func<T, CancellationToken, Task> start)
    {
        var network = new HeldConnector();
        var tree = await server.ConnectTreeAsync(o => o with { Connector = network });
        var target = await Task.Run(() => prepare(tree));
        var release = network.Streams[0].HoldReads();
        using var left = new CancellationTokenSource();
        var task = start(target, left.Token);
        await left.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => task);
        release();

        // Answered after it.
        await tree.Session.Client.EchoAsync();
        await Task.Delay(Moment);
    }

    /// <summary>Opens connections whose reads and writes the test can hold.</summary>
    internal sealed class HeldConnector : IStreamConnector
    {
        public List<HeldStream> Streams { get; } = [];

        /// <summary>The address that the next connections say they have.</summary>
        public IPEndPoint? Peer { get; set; }

        public async ValueTask<ConnectedStream> ConnectAsync(
            string host, int port, CancellationToken cancellationToken = default)
        {
            var connected = await TestNetwork.Instance.ConnectAsync(host, port, cancellationToken);
            var stream = new HeldStream(connected.Stream)
            {
                Peer = Peer ?? (connected.Stream as IPeerStream)?.Peer,
            };
            Streams.Add(stream);
            return new ConnectedStream(stream);
        }
    }

    internal sealed class HeldStream(Stream inner) : TestStream, IPeerStream
    {
        private readonly TaskCompletionSource _disposed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _writeStarted = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private volatile Task _reads = Task.CompletedTask;
        private volatile Task _writes = Task.CompletedTask;

        public IPEndPoint? Peer { get; init; }

        public bool IsDisposed => _disposed.Task.IsCompleted;

        /// <summary>Completed when a held write waits.</summary>
        public Task WriteStarted => _writeStarted.Task;

        /// <summary>What the server sends from now on is not seen; returns what ends that.</summary>
        public Action HoldReads()
        {
            var held = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            _reads = held.Task;
            return held.SetResult;
        }

        public Action HoldWrites()
        {
            var held = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            _writes = held.Task;
            return held.SetResult;
        }

        public override async ValueTask<int> ReadAsync(
            Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            var read = await inner.ReadAsync(buffer, cancellationToken);
            await Task.WhenAny(_reads, _disposed.Task).WaitAsync(cancellationToken);
            return read;
        }

        public override async ValueTask WriteAsync(
            ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (!_writes.IsCompleted)
            {
                _writeStarted.TrySetResult();
                await Task.WhenAny(_writes, _disposed.Task).WaitAsync(cancellationToken);
            }

            await inner.WriteAsync(buffer, cancellationToken);
        }

        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

        protected override void Dispose(bool disposing)
        {
            _disposed.TrySetResult();
            inner.Dispose();
            base.Dispose(disposing);
        }
    }
}
