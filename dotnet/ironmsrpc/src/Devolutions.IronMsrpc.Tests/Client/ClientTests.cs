using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Tests.Client;

public class ClientTests
{
    private static readonly SyntaxId InterfaceA = new("12345678-1234-abcd-ef00-0123456789ab", 1, 0);
    private static readonly SyntaxId InterfaceB = new("87654321-4321-dcba-1032-547698badcfe", 2, 1);
    private static readonly TimeSpan Soon = TimeSpan.FromSeconds(10);

    [Fact]
    public async Task StreamFraming()
    {
        var (client, server) = DuplexStream.Create();
        await using var transport = new StreamTransport(client);
        byte[] a = Pdu(24, 0xAA), b = Pdu(40, 0xBB);

        // Two PDUs, written in pieces that do not match them.
        foreach (var chunk in a.Concat(b).Chunk(7))
        {
            await server.WriteAsync(chunk);
        }

        Assert.Equal(a, await transport.ReceiveAsync());
        Assert.Equal(b, await transport.ReceiveAsync());
        await server.DisposeAsync();
        Assert.Null(await transport.ReceiveAsync());
    }

    [Fact]
    public async Task ShortFragmentLength()
    {
        await using var transport = new StreamTransport(new MemoryStream(Pdu(16, 0, 8)));
        await Assert.ThrowsAsync<WireFormatException>(async () => await transport.ReceiveAsync());
        await using var cut = new StreamTransport(new MemoryStream(Pdu(16, 0, 40)));
        await Assert.ThrowsAsync<EndOfStreamException>(async () => await cut.ReceiveAsync());
        await using var cutHeader = new StreamTransport(new MemoryStream(Pdu(16, 0)[..9]));
        await Assert.ThrowsAsync<EndOfStreamException>(async () => await cutHeader.ReceiveAsync());
    }

    /// <summary>
    /// Each PDU reaches the peer when sent, even over a buffering stream (TLS, a gateway's WebSocket): nothing else is
    /// written after it, so an unflushed PDU would never arrive.
    /// </summary>
    [Fact]
    public async Task SentPdusAreFlushed()
    {
        var (client, server) = DuplexStream.Create();
        await using var transport = new StreamTransport(new BufferedStream(client, 1 << 16));
        await using var peer = new StreamTransport(server);
        foreach (var length in new ushort[] { 24, 40 })
        {
            var sent = Pdu(length, 0x5A);
            await transport.SendAsync(sent);
            Assert.Equal(sent, await peer.ReceiveAsync().AsTask().WaitAsync(Soon));
        }
    }

    [Fact]
    public async Task ConcurrentCallsAnsweredOutOfOrder()
    {
        var (client, server) = await ScriptedServer.ConnectAsync(
            new BindConfig(InterfaceA) { MaxTransmitFragment = 1432 });
        await using var closingClient = client;
        await using var closingServer = server;
        var stubs = Enumerable.Range(0, 20).Select(i => Enumerable.Repeat((byte)i, 1 + i * 500).ToArray()).ToArray();
        var calls = stubs.Select(stub => client.CallAsync(InterfaceA, 1, stub)).ToArray();
        var requests = new List<(uint CallId, byte[] Stub)>();
        for (var i = 0; i < stubs.Length; i++)
        {
            // Never interleaved: ReceiveRequestAsync would mix them up.
            var request = await server.ReceiveRequestAsync();
            Assert.Single(request.Stub.Distinct());
            requests.Add(request);
        }

        requests.Reverse();
        foreach (var (callId, stub) in requests)
        {
            await server.RespondAsync(callId, [stub[0], 0xFF]);
        }

        for (var i = 0; i < stubs.Length; i++)
        {
            Assert.Equal([(byte)i, 0xFF], await calls[i].WaitAsync(Soon));
        }

        Assert.Equal(0, client.OutstandingCalls);
    }

    [Fact]
    public async Task Faults()
    {
        var (client, server) = await ScriptedServer.ConnectAsync(new BindConfig(InterfaceA));
        await using var closingClient = client;
        await using var closingServer = server;
        var call = client.CallAsync(InterfaceA, 7, default);
        var (callId, _) = await server.ReceiveRequestAsync();
        await server.SendAsync(new RpcPdu(callId, new Fault { Status = RpcStatus.NcaSOpRngError }));
        var error = await Assert.ThrowsAsync<RpcException>(() => call);
        Assert.Equal((RpcError.Fault, RpcStatus.NcaSOpRngError), (error.Error, error.Status));
        Assert.Contains("opnum 7", error.Message, StringComparison.Ordinal);
        Assert.False(client.IsClosed);
        error = await Assert.ThrowsAsync<RpcException>(() => client.CallAsync(InterfaceB, 7, default));
        Assert.Equal(RpcError.InterfaceNotBound, error.Error);
    }

    /// <summary>
    /// A canceled call is sent whole and abandoned with an orphaned PDU; its late answer is discarded, and the next call gets
    /// its own.
    /// </summary>
    [Fact]
    public async Task CanceledCalls()
    {
        var (client, server) = await ScriptedServer.ConnectAsync(
            new BindConfig(InterfaceA) { MaxTransmitFragment = 1432 });
        await using var closingClient = client;
        await using var closingServer = server;
        for (var round = 0; round < 5; round++)
        {
            using var cancellation = new CancellationTokenSource();
            var canceled = client.CallAsync(InterfaceA, 1, new byte[5000], null, cancellation.Token);
            await cancellation.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => canceled);
            var (callId, stub) = await server.ReceiveRequestAsync();
            Assert.Equal(5000, stub.Length);
            var orphaned = await server.ReceiveAsync();
            Assert.Equal((callId, PacketType.Orphaned), (orphaned.CallId, orphaned.PacketType));

            var next = client.CallAsync(InterfaceA, 1, default);
            await server.RespondAsync(callId, [1, 2, 3]);
            var (nextId, _) = await server.ReceiveRequestAsync();
            await server.RespondAsync(nextId, [4]);
            Assert.Equal([4], await next.WaitAsync(Soon));
        }

        Assert.Equal(0, client.OutstandingCalls);

        // A call canceled before its turn is not sent at all.
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => client.CallAsync(InterfaceA, 1, default, null, new CancellationToken(true)));
        Assert.Equal(0, client.OutstandingCalls);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AClosedConnectionFailsEveryCall(bool withShutdown)
    {
        var (client, server) = await ScriptedServer.ConnectAsync(new BindConfig(InterfaceA));
        await using var closingClient = client;
        var first = client.CallAsync(InterfaceA, 1, default);
        await server.ReceiveRequestAsync();
        await using var streaming = await client.StartCallAsync(InterfaceA, 2);
        await streaming.FinishAsync();
        await server.ReceiveRequestAsync();
        if (withShutdown)
        {
            await server.SendAsync(new RpcPdu(0, new EmptyBody(PacketType.Shutdown)));
        }
        else
        {
            await server.DisposeAsync();
        }

        Assert.Equal(RpcError.ConnectionClosed, (await Assert.ThrowsAsync<RpcException>(() => first)).Error);
        Assert.Equal(
            RpcError.ConnectionClosed, (await Assert.ThrowsAsync<RpcException>(() => streaming.ReadAsync())).Error);
        Assert.True(client.IsClosed);
        var error = await Assert.ThrowsAsync<RpcException>(() => client.CallAsync(InterfaceA, 1, default));
        Assert.Equal(RpcError.ConnectionClosed, error.Error);
        await server.DisposeAsync();
    }

    /// <summary>What broke the protocol is the cause of the failure of the calls.</summary>
    [Fact]
    public async Task AServerThatBreaksTheProtocol()
    {
        var (client, server) = await ScriptedServer.ConnectAsync(new BindConfig(InterfaceA));
        await using var closingClient = client;
        await using var closingServer = server;
        var call = client.CallAsync(InterfaceA, 1, default);
        await server.ReceiveRequestAsync();
        await server.RespondAsync(999, []);
        var error = await Assert.ThrowsAsync<RpcException>(() => call);
        Assert.Equal(RpcError.ConnectionClosed, error.Error);
        Assert.IsType<WireFormatException>(error.InnerException);
    }

    [Fact]
    public async Task DisposingFailsTheCallsInProgress()
    {
        var (client, server) = await ScriptedServer.ConnectAsync(new BindConfig(InterfaceA));
        await using var closingServer = server;
        var call = client.CallAsync(InterfaceA, 1, default);
        await server.ReceiveRequestAsync();
        await client.DisposeAsync();
        Assert.Equal(RpcError.ConnectionClosed, (await Assert.ThrowsAsync<RpcException>(() => call)).Error);
        await client.DisposeAsync();
    }

    [Fact]
    public async Task AlterContext()
    {
        var (client, server) = await ScriptedServer.ConnectAsync(new BindConfig(InterfaceA));
        await using var closingClient = client;
        await using var closingServer = server;
        var altering = client.AlterContextAsync(InterfaceB);
        await server.AcceptAsync();
        Assert.Equal(4, (await altering.WaitAsync(Soon)).ContextId);
        Assert.True(client.IsBound(InterfaceB));

        // Canceled: the next one waits for its answer.
        using var cancellation = new CancellationTokenSource();
        var other = InterfaceB with { Version = 9 };
        var canceled = client.AlterContextAsync(other, cancellationToken: cancellation.Token);
        var pdu = await server.ReceiveAsync();
        await cancellation.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => canceled);
        var rejected = client.AlterContextAsync(other);
        var rejection = ContextResult.Rejected(ProviderReason.AbstractSyntaxNotSupported);
        await server.SendAsync(new RpcPdu(
            pdu.CallId, new BindAck(PacketType.AlterContextResponse) { Results = [rejection, rejection] }));
        pdu = await server.ReceiveAsync();
        await server.SendAsync(new RpcPdu(
            pdu.CallId, new BindAck(PacketType.AlterContextResponse) { Results = [rejection, rejection] }));
        var error = await Assert.ThrowsAsync<RpcException>(() => rejected.WaitAsync(Soon));
        Assert.Equal(RpcError.InterfaceNotBound, error.Error);

        // A fault answers one too.
        var faulty = client.AlterContextAsync(other);
        pdu = await server.ReceiveAsync();
        await server.SendAsync(new RpcPdu(pdu.CallId, new Fault { Status = 5 }));
        error = await Assert.ThrowsAsync<RpcException>(() => faulty.WaitAsync(Soon));
        Assert.Equal((RpcError.Fault, 5u), (error.Error, error.Status));
        altering = client.AlterContextAsync(other);
        await server.AcceptAsync();
        await altering.WaitAsync(Soon);
    }

    /// <summary>A server that stopped reading: the end of the call waited for it, for ever.</summary>
    [Fact]
    public async Task AStreamingCallEndsWithoutTheServer()
    {
        var (client, server) = await ScriptedServer.ConnectAsync(new BindConfig(InterfaceA));
        await using var closingServer = server;
        var call = await client.StartCallAsync(InterfaceA, 3);
        using var canceled = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => call.SendAsync(new byte[1 << 20], canceled.Token));
        await call.DisposeAsync().AsTask().WaitAsync(Soon);
        await client.DisposeAsync().AsTask().WaitAsync(Soon);
    }

    [Fact]
    public async Task StreamingCalls()
    {
        var (client, server) = await ScriptedServer.ConnectAsync(
            new BindConfig(InterfaceA) { MaxTransmitFragment = 1432 });
        await using var closingClient = client;
        await using var closingServer = server;
        var stub = Enumerable.Range(0, 10_000).Select(i => (byte)i).ToArray();
        await using (var call = await client.StartCallAsync(InterfaceA, 3))
        {
            // Another call waits for the end of this request.
            var other = client.CallAsync(InterfaceA, 4, new byte[] { 9 });
            foreach (var piece in stub.Chunk(333))
            {
                await call.SendAsync(piece);
            }

            await call.FinishAsync();
            await Assert.ThrowsAsync<InvalidOperationException>(() => call.SendAsync(stub));
            var request = await server.ReceiveRequestAsync();
            Assert.Equal(stub, request.Stub);
            var otherRequest = await server.ReceiveRequestAsync();
            Assert.Equal([9], otherRequest.Stub);

            // More fragments than the client buffers, then the other call's answer.
            const int count = 30;
            var responding = Task.Run(async () =>
            {
                for (var i = 0; i < count; i++)
                {
                    var flags = i == 0 ? PfcFlags.FirstFragment
                        : i == count - 1 ? PfcFlags.LastFragment
                        : PfcFlags.None;
                    await server.RespondAsync(request.CallId, [(byte)i], flags);
                }

                await server.RespondAsync(otherRequest.CallId, [7]);
            });
            Assert.Equal([0], await call.ReadAsync());
            Assert.False(other.IsCompleted);
            Assert.Equal(Enumerable.Range(1, count - 1).Select(i => (byte)i), await call.ReadToEndAsync());
            Assert.Null(await call.ReadAsync());
            Assert.Equal([7], await other.WaitAsync(Soon));
            await responding;
        }

        // Disposed before the end of its request: the request ends and the call is abandoned.
        var dropped = await client.StartCallAsync(InterfaceA, 3);
        await dropped.SendAsync(new byte[2000]);
        await dropped.DisposeAsync();
        var (callId, sent) = await server.ReceiveRequestAsync();
        Assert.Equal(2000, sent.Length);
        Assert.Equal((callId, PacketType.Orphaned), await PacketAsync());

        // Disposed before the end of its response, with the connection waiting for it to read.
        dropped = await client.StartCallAsync(InterfaceA, 3);
        await dropped.FinishAsync();
        (callId, _) = await server.ReceiveRequestAsync();
        for (var i = 0; i < 20; i++)
        {
            await server.RespondAsync(callId, [1], i == 0 ? PfcFlags.FirstFragment : PfcFlags.None);
        }

        await dropped.ReadAsync();
        await dropped.DisposeAsync();
        Assert.Equal((callId, PacketType.Orphaned), await PacketAsync());
        var last = client.CallAsync(InterfaceA, 4, default);
        (callId, _) = await server.ReceiveRequestAsync();
        await server.RespondAsync(callId, [8]);
        Assert.Equal([8], await last.WaitAsync(Soon));

        async Task<(uint, PacketType)> PacketAsync()
        {
            var pdu = await server.ReceiveAsync();
            return (pdu.CallId, pdu.PacketType);
        }
    }

    private static byte[] Pdu(int length, byte fill, ushort? announced = null)
    {
        var pdu = new byte[length];
        Array.Fill(pdu, fill);
        new byte[] { 5, 0, 0, 3, 0x10, 0, 0, 0 }.CopyTo(pdu, 0);
        BitConverter.TryWriteBytes(pdu.AsSpan(8), announced ?? (ushort)length);
        return pdu;
    }
}
