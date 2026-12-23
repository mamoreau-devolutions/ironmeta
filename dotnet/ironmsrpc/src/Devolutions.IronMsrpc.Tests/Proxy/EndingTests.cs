using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Proxy;
using Devolutions.IronMsrpc.Server;

namespace Devolutions.IronMsrpc.Tests.Proxy;

/// <summary>
/// What a side wrote last gets to a peer that is behind. These tests are about sockets: one that is closed before it read
/// everything, or that gets something afterwards, resets the connection, and drops what is still on its way.
/// </summary>
public sealed class EndingTests
{
    /// <summary>Far more than a test takes, on a loaded machine too.</summary>
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(180);

    /// <summary>A PDU that a client may send at any time, and which needs no answer.</summary>
    private static readonly byte[] Orphaned = new RpcPdu(7, new EmptyBody(PacketType.Orphaned)).Encode();

    /// <summary>One that a server may: the answer of a call that the relay does not know.</summary>
    private static readonly byte[] Answer = new RpcPdu(7, new Response { StubData = new byte[4000] }).Encode();

    /// <summary>
    /// One side writes 900,000 bytes, and leaves as a program that ends does. Its peer, behind a relay, goes on sending and reads
    /// late.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ThePeerOfASideThatLeavesGetsAllOfIt(bool isClient)
    {
        var (client, near) = await ConnectAsync();
        var (far, server) = await ConnectAsync();
        var relaying = RpcProxy.RelayAsync(new StreamTransport(near), new StreamTransport(far), new Relay(new RpcFilter()));
        var (leaving, staying) = isClient ? (client, server) : (server, client);
        var (last, noise) = isClient ? (Orphaned, Answer) : (Answer, Orphaned);
        await using var ofLeaving = leaving;
        await using var ofStaying = staying;
        using var stop = new CancellationTokenSource();
        var talking = TalkAsync(staying, noise, stop.Token);
        var reading = ReadLateAsync(staying);
        var count = 900_000 / last.Length;
        await leaving.WriteAsync(Enumerable.Repeat(last, count).SelectMany(pdu => pdu).ToArray());
        leaving.Socket.Shutdown(SocketShutdown.Send);
        var draining = DrainAsync(leaving);
        Assert.Equal(count * last.Length, await reading.WaitAsync(Limit));
        await stop.CancelAsync();
        await staying.DisposeAsync();
        await talking;
        await draining.WaitAsync(Limit);
        await relaying.WaitAsync(Limit).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing | ConfigureAwaitOptions.ContinueOnCapturedContext);
    }

    /// <summary>A client that ends its sending half still gets what the server answers.</summary>
    [Fact]
    public async Task TheAnswersToAClientThatSendsNothingMore()
    {
        var (client, near) = await ConnectAsync();
        var (far, server) = await ConnectAsync();
        await using var ofClient = client;
        var relaying = RpcProxy.RelayAsync(new StreamTransport(near), new StreamTransport(far), new Relay(new RpcFilter()));
        await client.WriteAsync(Orphaned);
        client.Socket.Shutdown(SocketShutdown.Send);
        Assert.Equal(Orphaned, await ReadToEndAsync(server));
        await server.WriteAsync(Answer);
        await server.DisposeAsync();
        Assert.Equal(Answer, await ReadToEndAsync(client));
        await client.DisposeAsync();
        await relaying.WaitAsync(Limit);
    }

    /// <summary>A side that does not close, and goes on sending, does not hold the relay.</summary>
    [Fact]
    public async Task ASideThatStaysIsGivenUp()
    {
        var (client, near) = await ConnectAsync();
        var (far, server) = await ConnectAsync();
        await using var ofClient = client;
        using var stop = new CancellationTokenSource();
        var start = Stopwatch.GetTimestamp();
        var relaying = RpcProxy.RelayAsync(new StreamTransport(near), new StreamTransport(far), new Relay(new RpcFilter()));
        var talking = TalkAsync(client, Orphaned, stop.Token);
        await server.DisposeAsync();
        await relaying.WaitAsync(Limit).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing | ConfigureAwaitOptions.ContinueOnCapturedContext);
        Assert.True(relaying.IsCompleted);
        Assert.InRange(Stopwatch.GetElapsedTime(start).TotalSeconds, 0, 40);
        await stop.CancelAsync();
        await talking;
    }

    /// <summary>The refusal of a server or of a terminating proxy, to a client that has sent more meanwhile.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AClientGetsTheRefusalOfItsBind(bool isProxy)
    {
        var bind = new RpcPdu(1, new Bind { MaxTransmitFragment = 100, MaxReceiveFragment = 100 }).Encode();
        byte[] request = [.. bind, .. Enumerable.Repeat(Orphaned, 2000).SelectMany(pdu => pdu)];
        for (var i = 0; i < 20; i++)
        {
            var (client, server) = await ConnectAsync();
            await using var ofClient = client;

            // All of it is there before the server reads.
            await client.WriteAsync(request);
            var serving = isProxy
                ? RpcProxy.TerminateAsync(
                    new StreamTransport(server),
                    (_, _, _) => throw new UnreachableException("it made no call"),
                    new RpcServerOptions(),
                    new RpcFilter())
                : new RpcServer([]).ServeAsync(new StreamTransport(server));
            await Task.Delay(20);
            var answer = RpcPdu.Decode(await ReadToEndAsync(client));
            Assert.IsType<BindNak>(answer.Body);
            await client.DisposeAsync();
            await serving.WaitAsync(Limit);
        }
    }

    private static async Task<(NetworkStream Client, NetworkStream Server)> ConnectAsync()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var client = new Socket(SocketType.Stream, ProtocolType.Tcp);
        await client.ConnectAsync(listener.LocalEndpoint);
        return (new NetworkStream(client, ownsSocket: true),
            new NetworkStream(await listener.AcceptSocketAsync(), ownsSocket: true));
    }

    private static async Task TalkAsync(Stream stream, byte[] pdu, CancellationToken cancellationToken)
    {
        await Task.Yield();
        try
        {
            while (true)
            {
                await stream.WriteAsync(pdu, cancellationToken);
                await Task.Delay(1, cancellationToken);
            }
        }
        catch (Exception e) when (e is IOException or OperationCanceledException or ObjectDisposedException)
        {
            // The connection ended, or the test.
        }
    }

    /// <summary>How much comes until the end of the connection, or its reset.</summary>
    private static async Task<int> ReadLateAsync(Stream stream)
    {
        var buffer = new byte[16 * 1024];
        var total = 0;
        try
        {
            while (true)
            {
                // Behind, but never for long: the relay gives up a side that takes nothing.
                await Task.Delay(20);
                if (await stream.ReadAsync(buffer) is not (> 0 and var read))
                {
                    return total;
                }

                total += read;
            }
        }
        catch (IOException)
        {
            return total;
        }
    }

    private static async Task DrainAsync(Stream stream)
    {
        try
        {
            await stream.CopyToAsync(Stream.Null);
        }
        catch (IOException)
        {
            // Reset by the relay, which had given it up.
        }
    }

    private static async Task<byte[]> ReadToEndAsync(Stream stream)
    {
        using var all = new MemoryStream();
        await stream.CopyToAsync(all).WaitAsync(Limit);
        return all.ToArray();
    }
}
