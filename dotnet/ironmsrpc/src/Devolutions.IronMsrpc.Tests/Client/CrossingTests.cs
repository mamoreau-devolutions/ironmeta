using System.Runtime.CompilerServices;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronMsrpc.Tests.Server;

namespace Devolutions.IronMsrpc.Tests.Client;

/// <summary>What happens to a connection at the same time, in an order that the test forces.</summary>
public class CrossingTests
{
    private static readonly SyntaxId InterfaceA = new("12345678-1234-abcd-ef00-0123456789ab", 1, 0);
    private static readonly SyntaxId InterfaceB = new("87654321-4321-dcba-1032-547698badcfe", 2, 1);
    private static readonly TimeSpan Soon = TimeSpan.FromSeconds(10);

    /// <summary>
    /// The last fragment of a streamed response waits for room when the call is given up: the connection waited with it for
    /// ever, and every other call with the connection.
    /// </summary>
    [Fact]
    public async Task ACallGivenUpWhileItsLastFragmentWaits()
    {
        var (client, server) = await ScriptedServer.ConnectAsync(new BindConfig(InterfaceA));
        await using var closingClient = client;
        await using var closingServer = server;
        var streaming = await AnsweredAsync(client, server);
        await streaming.DisposeAsync();

        var next = client.CallAsync(InterfaceA, 1, default);
        var (callId, _) = await server.ReceiveRequestAsync();
        await server.RespondAsync(callId, [7]);
        Assert.Equal([7], await next.WaitAsync(Soon));
    }

    /// <summary>A response larger than the client takes failed the whole connection, with its other calls.</summary>
    [Fact]
    public async Task AResponseThatIsTooLargeFailsItsCallOnly()
    {
        var (client, server) = await ScriptedServer.ConnectAsync(new BindConfig(InterfaceA));
        await using var closingClient = client;
        await using var closingServer = server;
        var large = client.CallAsync(InterfaceA, 1, default);
        var other = client.CallAsync(InterfaceA, 1, default);
        var (largeId, _) = await server.ReceiveRequestAsync();
        var (otherId, _) = await server.ReceiveRequestAsync();
        var part = new byte[60_000];
        var flags = PfcFlags.FirstFragment;
        for (var sent = 0; sent <= Association.MaxStubSize; sent += part.Length)
        {
            await server.RespondAsync(largeId, part, flags);
            flags = PfcFlags.None;
        }

        // The client tells the server to stop, which had more on its way.
        var failure = await Assert.ThrowsAsync<RpcException>(() => large.WaitAsync(Soon));
        Assert.Equal(RpcStatus.NcaSOutArgsTooBig, failure.Status);
        var orphaned = await server.ReceiveAsync();
        Assert.Equal((largeId, PacketType.Orphaned), (orphaned.CallId, orphaned.PacketType));
        await server.RespondAsync(largeId, part, flags);
        await server.RespondAsync(largeId, part, PfcFlags.LastFragment);
        await server.RespondAsync(otherId, [7]);
        Assert.Equal([7], await other.WaitAsync(Soon));
    }

    /// <summary>The same when the client is closed: whoever read the response waited for ever.</summary>
    [Fact]
    public async Task AClientClosedWhileALastFragmentWaits()
    {
        var (client, server) = await ScriptedServer.ConnectAsync(new BindConfig(InterfaceA));
        await using var closingServer = server;
        var streaming = await AnsweredAsync(client, server);
        await client.DisposeAsync();
        var error = await Assert.ThrowsAsync<RpcException>(() => streaming.ReadToEndAsync().WaitAsync(Soon));
        Assert.Equal(RpcError.ConnectionClosed, error.Error);
    }

    /// <summary>
    /// Calls that wait for their turn behind the request of a streaming call when the connection ends: they waited for ever.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TheConnectionEndsWhileCallsWaitForTheirTurn(bool isDisposed)
    {
        var (client, server) = await ScriptedServer.ConnectAsync(new BindConfig(InterfaceA));
        await using var closingClient = client;
        await using var closingServer = server;
        await using var streaming = await client.StartCallAsync(InterfaceA, 3);
        Task[] waiting =
        [
            client.CallAsync(InterfaceA, 1, default),
            client.StartCallAsync(InterfaceA, 3),
            client.AlterContextAsync(InterfaceB),
            client.AlterContextAsync(InterfaceB),
        ];
        Assert.All(waiting, call => Assert.False(call.IsCompleted));
        await (isDisposed ? client.DisposeAsync() : server.DisposeAsync());
        foreach (var call in waiting)
        {
            var error = await Assert.ThrowsAsync<RpcException>(() => call.WaitAsync(Soon));
            Assert.Equal(RpcError.ConnectionClosed, error.Error);
        }
    }

    /// <summary>The server ends its side while it no longer reads: the call that is being sent holds up the next one.</summary>
    [Fact]
    public async Task TheConnectionEndsWhileARequestIsStuck()
    {
        var (stream, other) = DuplexStream.Create();
        await using var server = new StreamTransport(other);
        var transport = new HalfClosedTransport(stream);
        var binding = RpcClient.BindAsync(transport, new Binder(new BindConfig(InterfaceA) { Ndr64 = false }));
        var bind = RpcPdu.Decode((await server.ReceiveAsync())!);
        var results = ((Bind)bind.Body).Contexts.Select(
            c => c.TransferSyntaxes[0].BindTimeFeatures is { } features
                ? ContextResult.NegotiateAck(features)
                : ContextResult.Accepted(c.TransferSyntaxes[0]));
        await server.SendAsync(
            new RpcPdu(bind.CallId, new BindAck(PacketType.BindAck) { Results = [.. results] }).Encode());
        await using var client = await binding.WaitAsync(Soon);

        var stuck = client.CallAsync(InterfaceA, 1, new byte[1 << 20]);
        var next = client.CallAsync(InterfaceA, 1, default);
        transport.End();
        foreach (var call in new[] { stuck, next })
        {
            var error = await Assert.ThrowsAsync<RpcException>(() => call.WaitAsync(Soon));
            Assert.Equal(RpcError.ConnectionClosed, error.Error);
        }
    }

    /// <summary>
    /// The context of an interface is replaced by one with another transfer syntax while a request is encoded: it went out in
    /// the first syntax on the second context.
    /// </summary>
    [Fact]
    public async Task AContextReplacedWhileARequestIsEncoded()
    {
        await using var client = await TestServer.ConnectAsync(new EchoService(EchoService.First));
        using var encoding = new ManualResetEventSlim();
        using var replaced = new ManualResetEventSlim();
        var call = Task.Run(() => client.CallAsync(
            EchoService.First,
            EchoService.Describe,
            encoder =>
            {
                encoding.Set();
                replaced.Wait(Soon);
            },
            decoder => (decoder.Syntax, decoder.ReadValue(NdrType.U8))));
        Assert.True(await Task.Run(() => encoding.Wait(Soon)));
        await client.AlterContextAsync(EchoService.First, ndr64: false).WaitAsync(Soon);
        replaced.Set();
        Assert.Equal((NdrSyntax.Ndr64, (byte)1), await call.WaitAsync(Soon));
    }

    /// <summary>
    /// The failure of the connection was left in the tasks of the calls that nobody waited for any more, and reported as an
    /// exception that nobody observed.
    /// </summary>
    [Fact]
    public async Task NoFailureGoesUnobserved()
    {
        Assert.Empty(await UnobservedAsync(FailAsync));
    }

    /// <summary>The same in the server, for a streaming call whose client is cut off.</summary>
    [Fact]
    public async Task NoFailureOfTheServerGoesUnobserved() => Assert.Empty(await UnobservedAsync(CutOffAsync));

    /// <summary>The exceptions that nobody observed and that hold the reason given to <paramref name="run"/>.</summary>
    private static async Task<List<string>> UnobservedAsync(Func<string, Task> run)
    {
        var reason = $"the reason {Guid.NewGuid()}";
        var unobserved = new List<string>();
        void OnUnobserved(object? sender, UnobservedTaskExceptionEventArgs e)
        {
            if (e.Exception.ToString().Contains(reason, StringComparison.Ordinal))
            {
                lock (unobserved)
                {
                    unobserved.Add(e.Exception.ToString());
                }
            }
        }

        TaskScheduler.UnobservedTaskException += OnUnobserved;
        try
        {
            await run(reason);
            for (var i = 0; i < 5; i++)
            {
                GC.Collect();
                GC.WaitForPendingFinalizers();
                await Task.Delay(10);
            }
        }
        finally
        {
            TaskScheduler.UnobservedTaskException -= OnUnobserved;
        }

        return unobserved;
    }

    /// <summary>Both halves of the connection fail while the response is sent.</summary>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static async Task CutOffAsync(string reason)
    {
        var bind = new Bind { Contexts = [new ContextElement(0, EchoService.First, SyntaxId.Ndr20)] };
        var request = new Request { Opnum = EchoService.Endless };
        var transport = new CutTransport(
            new IOException(reason), new RpcPdu(1, bind).Encode(), new RpcPdu(2, request).Encode());
        await Assert.ThrowsAsync<IOException>(
            () => new RpcServer([new EchoService(EchoService.First)]).ServeAsync(transport).WaitAsync(Soon));
    }

    /// <summary>An alter_context that its caller gave up, and a streaming call that nobody reads, when the connection fails.</summary>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static async Task FailAsync(string reason)
    {
        var (stream, other) = DuplexStream.Create();
        await using var server = new StreamTransport(other);
        var transport = new HalfClosedTransport(stream);
        var binding = RpcClient.BindAsync(transport, new Binder(new BindConfig(InterfaceA) { Ndr64 = false }));
        var bind = RpcPdu.Decode((await server.ReceiveAsync())!);
        var results = ((Bind)bind.Body).Contexts.Select(
            c => c.TransferSyntaxes[0].BindTimeFeatures is { } features
                ? ContextResult.NegotiateAck(features)
                : ContextResult.Accepted(c.TransferSyntaxes[0]));
        await server.SendAsync(
            new RpcPdu(bind.CallId, new BindAck(PacketType.BindAck) { Results = [.. results] }).Encode());
        await using var client = await binding.WaitAsync(Soon);
        using var cancellation = new CancellationTokenSource();
        var altering = client.AlterContextAsync(InterfaceB, cancellationToken: cancellation.Token);
        await server.ReceiveAsync().AsTask().WaitAsync(Soon);
        await cancellation.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => altering);
        var streaming = await client.StartCallAsync(InterfaceA, 3);
        await streaming.FinishAsync();
        transport.End(new IOException(reason));
        var error = await Assert.ThrowsAsync<RpcException>(() => client.CallAsync(InterfaceA, 1, default).WaitAsync(Soon));
        Assert.Equal(RpcError.ConnectionClosed, error.Error);
    }

    /// <summary>
    /// A streaming call whose response is there but for its last fragment, which waits for the call to read one of the others.
    /// </summary>
    private static async Task<StreamingCall> AnsweredAsync(RpcClient client, ScriptedServer server)
    {
        var call = await client.StartCallAsync(InterfaceA, 3);
        await call.FinishAsync();
        var (callId, _) = await server.ReceiveRequestAsync();
        await server.RespondAsync(callId, [0], PfcFlags.FirstFragment);
        for (var i = 1; i < 8; i++)
        {
            await server.RespondAsync(callId, [1], PfcFlags.None);
        }

        await server.RespondAsync(callId, [2], PfcFlags.LastFragment);

        // The call is no longer outstanding once its last fragment came.
        var limit = DateTime.UtcNow + Soon;
        while (client.OutstandingCalls != 0)
        {
            Assert.True(DateTime.UtcNow < limit);
            await Task.Delay(1);
        }

        return call;
    }

    /// <summary>A connection whose receiving half ends when told, and whose sending half does not.</summary>
    private sealed class HalfClosedTransport(Stream stream) : IRpcTransport
    {
        private readonly StreamTransport _inner = new(stream);
        private readonly TaskCompletionSource<byte[]?> _end = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public void End() => _end.SetResult(null);

        public void End(Exception reason) => _end.SetException(reason);

        public async ValueTask<byte[]?> ReceiveAsync(CancellationToken cancellationToken = default) =>
            await await Task.WhenAny(_inner.ReceiveAsync(cancellationToken).AsTask(), _end.Task);

        public ValueTask SendAsync(ReadOnlyMemory<byte> pdu, CancellationToken cancellationToken = default) =>
            _inner.SendAsync(pdu, cancellationToken);

        public ValueTask DisposeAsync() => _inner.DisposeAsync();
    }

    /// <summary>Two PDUs come, one is answered, and the connection fails during the next answer.</summary>
    private sealed class CutTransport(IOException reason, params byte[][] pdus) : IRpcTransport
    {
        private readonly TaskCompletionSource<byte[]?> _cut = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _received;
        private int _sent;

        public ValueTask<byte[]?> ReceiveAsync(CancellationToken cancellationToken = default) =>
            _received < pdus.Length ? new(pdus[_received++]) : new(_cut.Task);

        public async ValueTask SendAsync(ReadOnlyMemory<byte> pdu, CancellationToken cancellationToken = default)
        {
            if (_sent++ > 0)
            {
                _cut.TrySetException(reason);

                // The reader learns it first.
                await Task.Delay(100, CancellationToken.None);
                throw new IOException("the connection is reset");
            }
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
