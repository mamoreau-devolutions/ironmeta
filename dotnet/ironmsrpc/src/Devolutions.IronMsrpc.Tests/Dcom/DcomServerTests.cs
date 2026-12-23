using System.Collections.Concurrent;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronMsrpc.Tests.Server;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Tests.Dcom;

/// <summary>The DCOM client against the DCOM server.</summary>
public class DcomServerTests
{
    private const ushort OpnumAdd = 3;
    private const ushort OpnumLogin = 3;
    private const ushort OpnumNext = 3;
    private const int ResolverPort = 135;
    private const int ExporterPort = 5000;

    private static readonly Guid ClsidAdder = new("add00001-0000-0000-c000-000000000046");
    private static readonly Guid IidAdder = new("add00002-0000-0000-c000-000000000046");
    private static readonly Guid ClsidLogin = new("10610001-0000-0000-c000-000000000046");
    private static readonly Guid IidLogin = new("10610002-0000-0000-c000-000000000046");

    /// <summary>An interface that only exported objects implement.</summary>
    private static readonly Guid IidCounter = new("10610003-0000-0000-c000-000000000046");
    private static readonly Guid Missing = new("00000bad-0000-0000-0000-000000000000");
    private static readonly TimeSpan PingPeriod = TimeSpan.FromMilliseconds(50);

    [Fact]
    public async Task Objects()
    {
        var server = CreateAdders();
        await using var dcom = Connect(new Network(server, true), PingPeriod);
        await using var adder = await dcom.ActivateAsync(ClsidAdder, IidAdder);
        Assert.Equal(42u, await AddAsync(adder, 40, 2));
        await using var unknown = await adder.QueryInterfaceAsync(DcomId.IidUnknown);
        Assert.Equal(adder.Oid, unknown.Oid);

        // The pinger runs on its own: a ComplexPing with the OID, then SimplePings. The client counts a ping once its answer is
        // back, after the server counted it: wait for both.
        await UntilAsync(() => server.Statistics.SimplePings >= 2 && dcom.Pings >= 3);
        Assert.Equal(1, server.Statistics.ComplexPings);
        Assert.Equal([adder.Oid], server.PingedOids);

        // An object from its OBJREF: its exporter is connected already, so the connection is shared.
        await using (var other = await dcom.UnmarshalAsync(server.Export(new Adder(), [IidAdder], IidAdder)))
        {
            Assert.Equal(3u, await AddAsync(other, 1, 2));
            Assert.Equal((1, 2), (dcom.ExporterConnections, server.LiveObjects));
        }

        await FailsAsync(HResult.ClassNotRegistered, dcom.ActivateAsync(Missing, DcomId.IidUnknown));
        await FailsAsync(HResult.NoInterface, dcom.ActivateAsync(ClsidAdder, Missing));
        await FailsAsync(HResult.NoInterface, adder.QueryInterfaceAsync(Missing));
        Assert.Equal(1, server.LiveObjects);

        await unknown.ReleaseAsync();
        await adder.ReleaseAsync();
        Assert.Equal((0, 2), (server.LiveObjects, server.Statistics.Destroyed));

        // The next ComplexPing takes the OID out of the set.
        await UntilAsync(() => server.PingedOids.Count == 0);
    }

    /// <summary>
    /// Objects whose client stops pinging are reclaimed after the ping time-out (MS-DCOM 3.1.2.6); those still pinged live on.
    /// </summary>
    [Fact]
    public async Task UnpingedObjectsAreReclaimed()
    {
        var clock = new ManualClock();
        var server = CreateAdders(clock);
        var network = new Network(server);
        await using var pinging = Connect(network, PingPeriod);
        await using var silent = Connect(network, TimeSpan.FromHours(1));
        var kept = await pinging.ActivateAsync(ClsidAdder, IidAdder);
        await UntilAsync(() => server.PingedOids.Contains(kept.Oid));
        var lost = await silent.ActivateAsync(ClsidAdder, IidAdder);
        Assert.Equal(2u, await AddAsync(lost, 1, 1));

        // Never longer than the time-out between two pings, but twice that in all.
        for (var i = 0; i < 4; i++)
        {
            clock.Advance(DcomServer.DefaultPingTimeout / 2);
            var pings = server.Statistics.SimplePings;
            await UntilAsync(() => server.Statistics.SimplePings > pings + 1);
            Assert.Equal(i == 0 ? 0 : 1, server.Statistics.Reclaimed);
        }

        Assert.Equal(1, server.LiveObjects);
        await FailsAsync(HResult.InvalidObject, AddAsync(lost, 1, 1));
        Assert.Equal(42u, await AddAsync(kept, 40, 2));
        Assert.Equal([kept.Oid], server.PingedOids);
        await kept.ReleaseAsync();
        Assert.Equal(0, server.LiveObjects);
    }

    /// <summary>
    /// A ping set that the server dropped: the client makes another one at once, with the objects that are left.
    /// </summary>
    [Fact]
    public async Task ADroppedPingSetIsReplaced()
    {
        var clock = new ManualClock();
        var server = CreateAdders(clock);
        await using var dcom = Connect(new Network(server), PingPeriod);
        await using var first = await dcom.ActivateAsync(ClsidAdder, IidAdder);
        await UntilAsync(() => server.PingedOids.Contains(first.Oid));

        // The set expires; the object was reclaimed with it. A ping that comes in between keeps it: then once more.
        do
        {
            clock.Advance(DcomServer.DefaultPingTimeout);
            server.CollectUnpinged();
        }
        while (server.PingedOids.Contains(first.Oid));

        await using var second = await dcom.ActivateAsync(ClsidAdder, IidAdder);
        await UntilAsync(() => server.PingedOids.Contains(second.Oid));
        Assert.Equal([second.Oid], server.PingedOids);
    }

    /// <summary>The end of the client waited for a call on an object resolver that never answers, for ever.</summary>
    [Fact]
    public async Task EndsWithoutTheObjectResolver()
    {
        var dcom = new DcomClient("server", new RpcConnectionOptions { Connector = new SilentNetwork() });
        var activation = dcom.ActivateAsync(ClsidAdder, IidAdder);
        await dcom.DisposeAsync().AsTask().WaitAsync(EchoService.Limit);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => activation.WaitAsync(EchoService.Limit));
    }

    [Fact]
    public async Task ObjectsThatReturnObjects()
    {
        var server = CreateLogins();
        await using var dcom = Connect(new Network(server, true));
        await using var login = await dcom.ActivateAsync(ClsidLogin, IidLogin);
        await using var first = await LoginAsync(login, 10);
        await using var second = await LoginAsync(login, 100);
        Assert.Equal(IidCounter, first!.Iid);
        Assert.NotEqual(login.Oid, first.Oid);
        Assert.Equal((2, 3), (server.Statistics.Exports, server.LiveObjects));

        // Each object has its own state.
        Assert.Equal(10u, await NextAsync(first));
        Assert.Equal(11u, await NextAsync(first));
        Assert.Equal(100u, await NextAsync(second!));

        // QueryInterface follows the interfaces of the exported object, not of a class.
        await using var adder = await first.QueryInterfaceAsync(IidAdder);
        Assert.Equal(5u, await AddAsync(adder, 2, 3));
        await FailsAsync(HResult.NoInterface, first.QueryInterfaceAsync(IidLogin));

        // A refused login returns a null pointer and the HRESULT.
        await FailsAsync(HResult.AccessDenied, LoginAsync(login, 0));

        await adder.ReleaseAsync();
        await first.ReleaseAsync();
        await second!.ReleaseAsync();
        Assert.Equal(1, server.LiveObjects);
        await login.ReleaseAsync();
        Assert.Equal(0, server.LiveObjects);
    }

    /// <summary>A server that does not authenticate, and a client that does not either, with or without a credential.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Unauthenticated(bool hasCredential)
    {
        var server = CreateLogins();
        var options = new RpcConnectionOptions
        {
            Connector = new Network(server),
            Credential = hasCredential ? EchoService.Alice : null,
            Bind = new BindConfig { AuthLevel = AuthLevel.None },
        };
        await using var dcom = new DcomClient("server", options);
        await using var login = await dcom.ActivateAsync(ClsidLogin, IidLogin);
        await using var counter = await LoginAsync(login, 7);
        Assert.Equal(7u, await NextAsync(counter!));
    }

    /// <summary>
    /// Objects share the connection of their exporter for as long as one of them lives; then the next one opens a new one.
    /// </summary>
    [Fact]
    public async Task ConnectionsAreShared()
    {
        var server = CreateAdders();
        var network = new Network(server, true);
        await using var dcom = Connect(network);
        var adders = new List<ComObject>();
        for (var i = 0u; i < 4; i++)
        {
            adders.Add(await dcom.ActivateAsync(ClsidAdder, IidAdder));
            Assert.Equal(i + 1, await AddAsync(adders[^1], i, 1));
        }

        Assert.Equal(4, server.Statistics.Activations);
        Assert.Equal((1, 1, 1), (dcom.ExporterConnections, network.Count(ResolverPort), network.Count(ExporterPort)));
        foreach (var adder in adders)
        {
            await adder.ReleaseAsync();
        }

        Assert.Equal(0, dcom.ExporterConnections);
        await using var next = await dcom.ActivateAsync(ClsidAdder, IidAdder);
        Assert.Equal((1, 2), (dcom.ExporterConnections, network.Count(ExporterPort)));
    }

    /// <summary>
    /// An object of an exporter whose connection failed gets a new one, though older objects still hold the failed one.
    /// </summary>
    [Fact]
    public async Task AFailedExporterConnectionIsNotReused()
    {
        var server = CreateAdders();
        var network = new Network(server);
        await using var dcom = Connect(network);
        var old = await dcom.ActivateAsync(ClsidAdder, IidAdder);
        Assert.Equal(2u, await AddAsync(old, 1, 1));
        await network.CutAsync(ExporterPort);
        await Assert.ThrowsAnyAsync<Exception>(() => AddAsync(old, 1, 1));
        await using var next = await dcom.ActivateAsync(ClsidAdder, IidAdder);
        Assert.Equal(3u, await AddAsync(next, 1, 2));
    }

    /// <summary>
    /// The object resolver closes a connection that is idle: the next activation opens another one, instead of failing.
    /// </summary>
    [Fact]
    public async Task AResolverConnectionClosedWhileIdle()
    {
        var server = CreateAdders();
        var network = new Network(server);
        await using var dcom = Connect(network);
        await using var first = await dcom.ActivateAsync(ClsidAdder, IidAdder);
        await network.CutAsync(ResolverPort);
        await Task.Delay(100);
        await using var second = await dcom.ActivateAsync(ClsidAdder, IidAdder);
        Assert.Equal(2, network.Count(ResolverPort));
    }

    /// <summary>
    /// Two activations at the same time each connect to the exporter: the end of the client left the first connection open.
    /// </summary>
    [Fact]
    public async Task EveryExporterConnectionEndsWithTheClient()
    {
        var server = CreateAdders();
        var network = new Network(server) { ExporterConnections = new Barrier(2) };
        var dcom = Connect(network);
        var adders = await Task.WhenAll(
            Task.Run(() => dcom.ActivateAsync(ClsidAdder, IidAdder)), Task.Run(() => dcom.ActivateAsync(ClsidAdder, IidAdder)));
        foreach (var adder in adders)
        {
            Assert.Equal(3u, await AddAsync(adder, 1, 2));
        }

        await dcom.DisposeAsync();
        await UntilAsync(() => network.IsOver);
        Assert.Equal(0, dcom.ExporterConnections);
    }

    /// <summary>
    /// The last object of an exporter is released while another interface of it is asked for: the connection closed under the
    /// new object.
    /// </summary>
    [Fact]
    public async Task AnObjectReleasedWhileAnotherIsMadeFromIt()
    {
        var server = CreateAdders();
        var network = new Network(server);
        await using var dcom = Connect(network);
        var adder = await dcom.ActivateAsync(ClsidAdder, IidAdder);
        Assert.Equal(3u, await AddAsync(adder, 1, 2));
        var resume = network.HoldAnswers();
        var asking = adder.QueryInterfaceAsync(IidAdder);

        // It lets go of the connection at once.
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => adder.ReleaseAsync(new CancellationToken(true)));
        resume.SetResult();
        await using var other = await asking.WaitAsync(EchoService.Limit);
        Assert.Equal(7u, await AddAsync(other, 3, 4));
        await other.ReleaseAsync();
        Assert.Equal(0, dcom.ExporterConnections);
    }

    [Fact]
    public async Task CallsOnNoObject()
    {
        var server = CreateAdders();
        await using var rpc = await TestServer.ConnectAsync(
            new RpcServer(server.CreateServices()),
            new Binder(new BindConfig(DcomId.RemUnknown, DcomId.Interface(IidAdder)) { Ndr64 = false }));
        foreach (var syntax in new[] { DcomId.RemUnknown, DcomId.Interface(IidAdder) })
        {
            foreach (var ipid in new Guid?[] { null, Missing })
            {
                await FailsAsync(
                    HResult.InvalidObject,
                    rpc.CallAsync(syntax, OpnumAdd, Orpc.EncodeRequest(new OrpcThis(), _ => { }), ipid));
            }
        }
    }

    private static DcomServer CreateAdders(ManualClock? clock = null)
    {
        var server = new DcomServer { Clock = clock ?? TimeProvider.System };
        server.SetEndpoint("testserver", ExporterPort);
        return server.Add(new DcomClass(ClsidAdder, [IidAdder], () => new Adder()));
    }

    /// <summary>Only exported counters implement two of the interfaces: the server must be told, to bind them.</summary>
    private static DcomServer CreateLogins()
    {
        var server = new DcomServer();
        server.SetEndpoint("testserver", ExporterPort);
        return server.Add(new DcomClass(ClsidLogin, [IidLogin], () => new Login(server)))
            .AddInterfaces(IidCounter, IidAdder);
    }

    private static DcomClient Connect(Network network, TimeSpan? pingPeriod = null) => new(
        "server",
        new RpcConnectionOptions
        {
            Connector = network,
            Credential = network.IsAuthenticating ? EchoService.Alice : null,
            Package = SecurityPackage.Ntlm,
        },
        ResolverPort,
        pingPeriod);

    private static async Task<uint> AddAsync(ComObject adder, uint a, uint b)
    {
        var (sum, hresult) = await adder.CallAsync(
            OpnumAdd,
            e =>
            {
                e.WriteValue(U32, a);
                e.WriteValue(U32, b);
            },
            d => (d.ReadValue(U32), d.ReadValue(U32)));
        Assert.Equal(HResult.Ok, hresult);
        return sum;
    }

    private static async Task<uint> NextAsync(ComObject counter)
    {
        var (value, hresult) = await counter.CallAsync(
            OpnumNext, _ => { }, d => (d.ReadValue(U32), d.ReadValue(U32)));
        Assert.Equal(HResult.Ok, hresult);
        return value;
    }

    private static async Task<ComObject?> LoginAsync(ComObject login, uint start)
    {
        var (pointer, hresult) = await login.CallAsync(
            OpnumLogin,
            e => e.WriteValue(U32, start),
            d => (d.ReadValue(Unique(MInterfacePointer.Ndr)), d.ReadValue(U32)));
        Assert.Equal(hresult != 0, pointer is null);
        HResult.ThrowIfFailed("Login", hresult);
        return await login.UnmarshalAsync(pointer!.ToObjRef());
    }

    private static async Task FailsAsync(uint status, Task task) =>
        Assert.Equal(status, (await Assert.ThrowsAsync<RpcException>(() => task)).Status);

    private static async Task UntilAsync(Func<bool> condition)
    {
        using var timeout = new CancellationTokenSource(EchoService.Limit);
        while (!condition())
        {
            await Task.Delay(10, timeout.Token);
        }
    }

    private sealed class Adder : IDcomObject
    {
        public ValueTask CallAsync(
            RpcCall call, NdrDecoder parameters, NdrEncoder results, CancellationToken cancellationToken)
        {
            if (call.Opnum != OpnumAdd)
            {
                throw RpcException.Fault("IAdder", RpcStatus.NcaSOpRngError);
            }

            results.WriteValue(U32, parameters.ReadValue(U32) + parameters.ReadValue(U32));
            results.WriteValue(U32, HResult.Ok);
            return ValueTask.CompletedTask;
        }
    }

    /// <summary>Like <c>IWbemLevel1Login</c>: logging in returns a new object.</summary>
    private sealed class Login(DcomServer server) : IDcomObject
    {
        public ValueTask CallAsync(
            RpcCall call, NdrDecoder parameters, NdrEncoder results, CancellationToken cancellationToken)
        {
            var start = parameters.ReadValue(U32);
            results.WriteValue(
                Unique(MInterfacePointer.Ndr),
                start == 0
                    ? null
                    : new MInterfacePointer(server.Export(new Counter(start), [IidCounter, IidAdder], IidCounter)));
            results.WriteValue(U32, start == 0 ? HResult.AccessDenied : HResult.Ok);
            return ValueTask.CompletedTask;
        }
    }

    /// <summary>A counter that also adds.</summary>
    private sealed class Counter(uint start) : IDcomObject
    {
        private uint _next = start;

        public ValueTask CallAsync(
            RpcCall call, NdrDecoder parameters, NdrEncoder results, CancellationToken cancellationToken)
        {
            if (call.Interface.Uuid == IidAdder)
            {
                return new Adder().CallAsync(call, parameters, results, cancellationToken);
            }

            results.WriteValue(U32, _next++);
            results.WriteValue(U32, HResult.Ok);
            return ValueTask.CompletedTask;
        }
    }

    /// <summary>A server that takes connections, and says nothing.</summary>
    private sealed class SilentNetwork : IStreamConnector
    {
        public ValueTask<ConnectedStream> ConnectAsync(
            string host, int port, CancellationToken cancellationToken = default) =>
            new(new ConnectedStream(DuplexStream.Create().Client));
    }

    /// <summary>Connections in memory to a server, which the test can cut.</summary>
    private sealed class Network(DcomServer server, bool isAuthenticating = false) : IStreamConnector
    {
        private readonly ConcurrentQueue<(int Port, Stream Stream)> _connections = new();
        private readonly RpcServer _server = new(
            server.CreateServices(),
            new RpcServerOptions
            {
                Accounts = isAuthenticating ? [EchoService.Alice] : null,
                SecurityContextFactory = SspiSecurityContextFactory.Instance,
            });

        private int _served;
        private volatile Task _held = Task.CompletedTask;

        public bool IsAuthenticating => isAuthenticating;

        /// <summary>Where the connections to the exporter wait for each other.</summary>
        public Barrier? ExporterConnections { get; init; }

        /// <summary>Whether every connection ended.</summary>
        public bool IsOver => Volatile.Read(ref _served) == _connections.Count;

        /// <summary>Keeps what the server sends from the client, until the result is set.</summary>
        public TaskCompletionSource HoldAnswers()
        {
            var resume = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            _held = resume.Task;
            return resume;
        }

        public int Count(int port) => _connections.Count(c => c.Port == port);

        /// <summary>Ends the connections to a port.</summary>
        public async Task CutAsync(int port)
        {
            foreach (var (_, stream) in _connections.Where(c => c.Port == port))
            {
                await stream.DisposeAsync();
            }
        }

        public ValueTask<ConnectedStream> ConnectAsync(
            string host, int port, CancellationToken cancellationToken = default)
        {
            if (port == ExporterPort)
            {
                ExporterConnections?.SignalAndWait(EchoService.Limit, cancellationToken);
            }

            var (client, other) = DuplexStream.Create();
            _connections.Enqueue((port, other));
            _ = ServeAsync(new HeldTransport(new StreamTransport(other), () => _held));
            return new(new ConnectedStream(client));
        }

        private async Task ServeAsync(IRpcTransport transport)
        {
            try
            {
                await _server.ServeAsync(transport, CancellationToken.None);
            }
            catch (Exception)
            {
                // The client sees it.
            }

            Interlocked.Increment(ref _served);
        }

        /// <summary>The server's end of a connection, whose answers may be held.</summary>
        private sealed class HeldTransport(StreamTransport inner, Func<Task> held) : IRpcTransport
        {
            public ValueTask<byte[]?> ReceiveAsync(CancellationToken cancellationToken = default) =>
                inner.ReceiveAsync(cancellationToken);

            public async ValueTask SendAsync(ReadOnlyMemory<byte> pdu, CancellationToken cancellationToken = default)
            {
                await held().WaitAsync(cancellationToken);
                await inner.SendAsync(pdu, cancellationToken);
            }

            public ValueTask DisposeAsync() => inner.DisposeAsync();
        }
    }
}
