using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using Devolutions.IronMeta.Core;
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

    /// <summary>A side that does not close does not hold the relay.</summary>
    [Fact]
    public async Task ASideThatStaysIsGivenUp()
    {
        var (client, near) = await ConnectAsync();
        var (far, server) = await ConnectAsync();
        await using var ofClient = client;
        var start = Stopwatch.GetTimestamp();
        var relaying = RpcProxy.RelayAsync(new StreamTransport(near), new StreamTransport(far), new Relay(new RpcFilter()));
        await server.DisposeAsync();
        await relaying.WaitAsync(Limit).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing | ConfigureAwaitOptions.ContinueOnCapturedContext);
        Assert.True(relaying.IsCompleted);
        Assert.InRange(Stopwatch.GetElapsedTime(start).TotalSeconds, 0, 20);
    }

    /// <summary>
    /// What a server or a terminating proxy answered last, before it ends the connection of a client that goes on sending and reads
    /// late: the refusal of a bind, or the answer to one before the client broke the protocol.
    /// </summary>
    [Theory]
    [InlineData(true, true)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(false, false)]
    public async Task AClientGetsTheLastAnswer(bool isRefused, bool isProxy)
    {
        var bind = BindPdu(isRefused);
        var (client, server) = await ConnectAsync();
        await using var ofClient = client;
        var serving = isProxy
            ? RpcProxy.TerminateAsync(
                new StreamTransport(server),
                (_, _, _) => throw new UnreachableException("it made no call"),
                new RpcServerOptions(),
                new RpcFilter())
            : new RpcServer([]).ServeAsync(new StreamTransport(server));

        // The second bind of a connection is an error.
        await client.WriteAsync(isRefused ? bind : [.. bind, .. bind]);
        using var stop = new CancellationTokenSource();
        var talking = TalkAsync(client, Orphaned, stop.Token);
        await Task.Delay(500);
        var answer = RpcPdu.Decode(await ReadToEndAsync(client));
        Assert.Equal(isRefused, answer.Body is BindNak);
        await stop.CancelAsync();
        await talking;
        await client.DisposeAsync();
        await ((Task)serving.WaitAsync(Limit)).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing | ConfigureAwaitOptions.ContinueOnCapturedContext);
        Assert.True(serving.IsCompleted);
    }

    /// <summary>The same over HTTP, where a client goes on acknowledging what it received, on the channel of the answers.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AClientGetsTheLastAnswerOverHttp(bool isRefused)
    {
        var channels = new HttpChannels();
        var connector = new SocketConnector();
        var connecting = HttpTransport.ConnectDirectAsync("server", 593, connector);
        var offers = new List<Task<IRpcTransport?>>
        {
            channels.OfferAsync(await connector.Accepted.Reader.ReadAsync()),
            channels.OfferAsync(await connector.Accepted.Reader.ReadAsync()),
        };
        await using var client = await connecting.WaitAsync(Limit);
        var transport = Assert.Single((await Task.WhenAll(offers)).OfType<IRpcTransport>());
        var serving = new RpcServer([]).ServeAsync(transport);
        var bind = BindPdu(isRefused);
        await client.SendAsync(bind);
        if (!isRefused)
        {
            await client.SendAsync(bind);
        }

        using var stop = new CancellationTokenSource();
        var talking = TalkAsync(connector.Connected[0], new RtsPdu(RtsFlags.Ping).Encode(), stop.Token);
        await Task.Delay(500);
        var answer = await client.ReceiveAsync().AsTask().WaitAsync(Limit);
        Assert.NotNull(answer);
        Assert.Equal(isRefused, RpcPdu.Decode(answer).Body is BindNak);
        Assert.Null(await client.ReceiveAsync().AsTask().WaitAsync(Limit));
        await stop.CancelAsync();
        await talking;
        await client.DisposeAsync();
        await ((Task)serving.WaitAsync(Limit)).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing | ConfigureAwaitOptions.ContinueOnCapturedContext);
        Assert.True(serving.IsCompleted);
    }

    private static byte[] BindPdu(bool isRefused)
    {
        var size = isRefused ? (ushort)100 : Bind.DefaultMaxFragment;
        return new RpcPdu(1, new Bind { MaxTransmitFragment = size, MaxReceiveFragment = size }).Encode();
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

    /// <summary>Real sockets, whose other ends the test takes.</summary>
    private sealed class SocketConnector : IStreamConnector
    {
        public List<NetworkStream> Connected { get; } = [];

        public Channel<NetworkStream> Accepted { get; } = Channel.CreateUnbounded<NetworkStream>();

        public async ValueTask<ConnectedStream> ConnectAsync(
            string host, int port, CancellationToken cancellationToken = default)
        {
            var (client, server) = await EndingTests.ConnectAsync();
            Connected.Add(client);
            Accepted.Writer.TryWrite(server);
            return new ConnectedStream(client);
        }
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
