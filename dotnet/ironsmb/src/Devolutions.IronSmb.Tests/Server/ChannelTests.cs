using System.Net;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Tests.Client;
using static Devolutions.IronSmb.Tests.Client.FileTests;
using static Devolutions.IronSmb.Tests.Client.SessionTests;

namespace Devolutions.IronSmb.Tests.Server;

/// <summary>Sessions over several connections ([MS-SMB2] 3.2.4.1.7, 3.3.5.2.10).</summary>
public abstract class ChannelTests
{
    /// <summary>Against the server of this library.</summary>
    public class Local : ChannelTests
    {
        private protected override Task<TestServer> StartAsync(ServerSetup? setup = null) =>
            Task.FromResult<TestServer>(LocalServer.Start(setup));

        [Fact]
        public async Task ChannelsUseTheReachableInterfaces()
        {
            // The faster one is tried first, but nothing listens there.
            await using var server = StartWith(Interface(1, "127.0.0.1", 10), Interface(2, "127.0.0.2", 40));
            var session = await server.AuthenticateAsync();
            Assert.Equal(2, (await session.ConnectInterfacesAsync(3)).Count);
            Assert.Equal(3, session.ChannelCount);
            Assert.Empty(await session.ConnectInterfacesAsync(3));
            await ExerciseAsync(session);
        }

        // Only the connection has a short limit: a server that is slow to authenticate is still reachable.
        [Fact]
        public async Task ASlowAuthenticationStillMakesAChannel()
        {
            await using var server = StartWith(Interface(1, "127.0.0.1", 10));
            var factory = new SlowFactory();
            var session = await server.AuthenticateAsync(options => options with { SecurityContextFactory = factory });
            factory.Delay = TimeSpan.FromSeconds(5.5);
            Assert.Single(await session.ConnectInterfacesAsync(2));
            Assert.Equal(2, session.ChannelCount);
        }

        // [MS-SMB2] 3.2.6.3: the channels on an address that the server stops reporting go, and come back with it.
        [Fact]
        public async Task ChannelsFollowTheInterfacesOfTheServer()
        {
            var (here, elsewhere) = (Interface(1, "127.0.0.1", 10), Interface(1, "127.0.0.2", 10));
            await using var server = StartWith(here);

            // Over TCP: a connection in memory has no address to compare with those of the server. With NTLM alone, no
            // channel waits for the DNS, where Negotiate looks for a KDC.
            var client = await server.ConnectAsync(options => options with { Connector = null });
            var session = await client.AuthenticateAsync(
                TestServer.Credential with { Package = SecurityPackage.Ntlm });
            Assert.Equal(2, (await session.ConnectInterfacesAsync(3)).Count);

            server.Server.SetNetworkInterfaces([elsewhere]);
            var refresh = await session.RefreshChannelsAsync(3);
            Assert.Equal((0, 2), (refresh.Added.Count, refresh.Removed));
            Assert.Equal(1, session.ChannelCount);

            server.Server.SetNetworkInterfaces([here]);
            refresh = await session.RefreshChannelsAsync(3);
            Assert.Equal((2, 0), (refresh.Added.Count, refresh.Removed));
            Assert.Equal(3, session.ChannelCount);
            await ExerciseAsync(session);

            // The same, on its own.
            using var stop = new CancellationTokenSource();
            var watching = session.WatchInterfacesAsync(3, TimeSpan.FromMilliseconds(20), stop.Token);
            server.Server.SetNetworkInterfaces([elsewhere]);
            await UntilAsync(() => session.ChannelCount == 1);
            server.Server.SetNetworkInterfaces([here]);
            await UntilAsync(() => session.ChannelCount == 3);
            await stop.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => watching);
            await ExerciseAsync(session);
        }

        private static LocalServer StartWith(params NetworkInterfaceInfo[] interfaces) =>
            LocalServer.Start(customize: options => options with { NetworkInterfaces = interfaces });

        private static NetworkInterfaceInfo Interface(uint index, string address, ulong gigabits) => new()
        {
            InterfaceIndex = index,
            Capability = InterfaceCapability.RssCapable,
            LinkSpeed = gigabits * 1_000_000_000,
            Address = new IPEndPoint(IPAddress.Parse(address), 0),
        };

        private sealed class SlowFactory : ISecurityContextFactory
        {
            public TimeSpan Delay { get; set; }

            public ISecurityContext CreateClient(ClientSecurityOptions options)
            {
                Thread.Sleep(Delay);
                return SspiSecurityContextFactory.Instance.CreateClient(options);
            }

            public ISecurityContext CreateServer(ServerSecurityOptions options) => throw new NotSupportedException();
        }
    }

    /// <summary>Against the Rust server.</summary>
    public class Rust : ChannelTests
    {
        private protected override async Task<TestServer> StartAsync(ServerSetup? setup = null) =>
            await RustServer.StartAsync(setup);
    }

    private protected abstract Task<TestServer> StartAsync(ServerSetup? setup = null);

    [SkippableFact]
    public async Task ParallelRequestsSpreadOverChannels()
    {
        await using var server = await StartAsync();
        var session = await server.AuthenticateAsync();
        for (var i = 0; i < 3; i++)
        {
            await session.AddChannelAsync(server.Address);
        }

        Assert.Equal(4, session.ChannelCount);
        await ExerciseAsync(session);
    }

    /// <summary>
    /// The session goes on over the channel left: it reauthenticates there, and a durable handle is not reclaimed with
    /// a new session, which would end this one.
    /// </summary>
    [SkippableFact]
    public async Task TheSessionOutlivesItsFirstChannel()
    {
        await using var server = await StartAsync();
        var network = new SeverableConnector();
        var session = await server.AuthenticateAsync(o => o with { Connector = network });
        await session.AddChannelAsync(server.Address);
        var tree = await session.ConnectTreeAsync(TestServer.Share);
        await using var file = await tree.OpenAsync(
            "kept.bin", ReadWrite with { Lease = LeaseRequest.New(LeaseState.ReadWriteHandle), Durable = true });
        network.Sever(1);
        await UntilAsync(() => session.ChannelCount == 1);

        Assert.Same(tree, await tree.RecoverAsync());
        await server.ExpireSessionsAsync();
        await file.WriteAsync(0, "goes on"u8.ToArray());
        Assert.Equal(1, session.Reauthentications);
        Assert.Same(session, file.Tree.Session);
    }

    // [MS-SMB2] 3.2.7.1: the session goes on over its other channels, also when the lost one was reauthenticating it.
    [SkippableFact]
    public async Task AChannelLostWhileReauthenticating()
    {
        await using var server = await StartAsync();
        var toLose = 0;
        var network = new RelayConnector { OnRequest = _ => Interlocked.Exchange(ref toLose, 0) == 0 };
        var session = await server.AuthenticateAsync(options => options with { Connector = network });
        await session.AddChannelAsync(server.Address);
        var tree = await session.ConnectTreeAsync(TestServer.Share);
        await server.ExpireSessionsAsync();
        toLose = 1;
        await session.ReauthenticateAsync();
        Assert.Equal(1, session.ChannelCount);
        await tree.WriteAllBytesAsync("after.txt", new byte[1]);
    }

    /// <summary>Nothing fails with it, but the server counts the losses too.</summary>
    [SkippableFact]
    public async Task AnIdleChannelThatIsLostIsCounted()
    {
        await using var server = await StartAsync();
        var network = new SeverableConnector();
        var session = await server.AuthenticateAsync(o => o with { Connector = network });
        await session.AddChannelAsync(server.Address);
        var tree = await session.ConnectTreeAsync(TestServer.Share);
        network.Sever(1);
        await UntilAsync(() => session.ChannelCount == 1);
        await tree.CreateDirectoriesAsync("later");
        Assert.Equal(1, session.ChannelSequence);
    }

    [SkippableFact]
    public async Task BreaksReachTheSessionOnAnyChannel()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        var channel = await tree.Session.AddChannelAsync(server.Address);
        using var breaks = channel.SubscribeBreaks();
        var other = await server.ConnectTreeAsync();

        // CREATEs alternate between the channels: each open breaks, wherever it was made.
        for (var i = 0; i < 4; i++)
        {
            await using var file = await tree.OpenAsync(
                $"cached{i}.txt", ReadWrite with { Lease = LeaseRequest.New(LeaseState.ReadWriteHandle) });
            await using var second = await other.OpenAsync($"cached{i}.txt", ReadWrite).WaitAsync(Acknowledged);
            await breaks.ReadAsync().AsTask().WaitAsync(TestServer.Patience);
            Assert.Equal(LeaseState.ReadHandle, file.Caching.GrantedState);
        }
    }

    // [MS-SMB2] 3.3.5.2.10: while a request with an older ChannelSequence is pending on an open, it may be the original
    // of a replayed one, which has to wait.
    [SkippableFact]
    public async Task ReplaysWaitForTheRequestsOfTheOlderSequence()
    {
        await using var server = await StartAsync();
        await using var holder = await (await server.ConnectTreeAsync()).OpenAsync("contended.bin", ReadWrite);
        await holder.LockAsync(0, 4, exclusive: true);
        var network = new SeverableConnector();
        var tree = await server.ConnectTreeAsync(o => o with { Connector = network });
        var session = tree.Session;
        var (file, watcher, waiting) = await LockOnTheSecondChannelAsync(server, tree, "contended.bin");

        // The first channel is lost: the session's sequence moves on, the pending LOCK keeps the old one.
        network.Sever(1);
        await UntilAsync(() => session.ChannelCount == 1 && session.ChannelSequence == 1);

        // The notification went again on the second channel, where it waits.
        await watcher.DisposeAsync();
        async Task<NtStatus> WriteAsync(HeaderFlags flags) => (await session.RequestRawAsync(
            new WriteRequest { Offset = 100, FileId = file.FileId, Data = "replayed"u8.ToArray() },
            tree.TreeId,
            flags: flags)).Header.Status;
        Assert.Equal(NtStatus.FileNotAvailable, await WriteAsync(HeaderFlags.ReplayOperation));
        Assert.Equal(NtStatus.Success, await WriteAsync(HeaderFlags.None));

        await holder.UnlockAsync(0, 4);
        await waiting.WaitAsync(TestServer.Patience);
        Assert.Equal(NtStatus.Success, await WriteAsync(HeaderFlags.ReplayOperation));
    }

    // The client sends a lost write again until the requests from before the loss are over: the server refuses it
    // meanwhile, as Samba does while it still writes what came on another channel.
    [SkippableFact]
    public async Task RefusedReplaysGoAgain()
    {
        await using var server = await StartAsync();
        await using var holder = await (await server.ConnectTreeAsync()).OpenAsync("refused.bin", ReadWrite);
        await holder.LockAsync(0, 4, exclusive: true);

        // The first WRITE is lost, with its connection.
        var writes = 0;
        var refused = 0;
        var relay = new RelayConnector
        {
            OnRequest = frame =>
                Header.Decode(frame).Command != Command.Write || Interlocked.Increment(ref writes) != 1,
            OnResponse = frame =>
            {
                if (Header.Decode(frame) is { Command: Command.Write, Status: NtStatus.FileNotAvailable })
                {
                    Interlocked.Increment(ref refused);
                }

                return frame;
            },
        };
        var tree = await server.ConnectTreeAsync(o => o with { Connector = relay });
        var (file, watcher, waiting) = await LockOnTheSecondChannelAsync(server, tree, "refused.bin");

        // Now the first channel is the idle one: the write goes there.
        await watcher.DisposeAsync();
        var writing = file.WriteAsync(100, new byte[16 * 1024]);
        await UntilAsync(() => Volatile.Read(ref refused) >= 2);
        Assert.Equal(1, tree.Session.ChannelSequence);
        Assert.False(waiting.IsCompleted);
        await holder.UnlockAsync(0, 4);
        await writing.WaitAsync(TestServer.Patience);
        await waiting.WaitAsync(TestServer.Patience);
    }

    /// <summary>
    /// Opens a file and adds a channel on which a LOCK waits: the watch keeps the first one busy, so that what follows
    /// goes on the second.
    /// </summary>
    private static async Task<(SmbFile File, DirectoryWatcher Watcher, Task Locking)> LockOnTheSecondChannelAsync(
        TestServer server, SmbTree tree, string name)
    {
        var watcher = await tree.WatchAsync("", CompletionFilter.FileName, recursive: false);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => watcher.ReadAsync(new CancellationToken(canceled: true)));
        var channel = await tree.Session.AddChannelAsync(server.Address);
        var file = await tree.OpenAsync(name, ReadWrite);
        var locking = file.LockAsync(0, 4, exclusive: true);
        await channel.EchoAsync();
        Assert.False(locking.IsCompleted);
        return (file, watcher, locking);
    }

    /// <summary>Writes and reads many files at once.</summary>
    private static async Task ExerciseAsync(SmbSession session)
    {
        await using var tree = await session.ConnectTreeAsync(TestServer.Share);
        await Task.WhenAll(Enumerable.Range(0, 32).Select(async i =>
        {
            var data = TestData.Pattern(200_000, (byte)i);
            await tree.WriteAllBytesAsync($"parallel{i}.bin", data);
            Same(data, await tree.ReadAllBytesAsync($"parallel{i}.bin"));
        }));
    }

    private static async Task UntilAsync(Func<bool> condition)
    {
        using var limit = new CancellationTokenSource(TestServer.Patience);
        while (!condition())
        {
            await Task.Delay(10, limit.Token);
        }
    }
}
