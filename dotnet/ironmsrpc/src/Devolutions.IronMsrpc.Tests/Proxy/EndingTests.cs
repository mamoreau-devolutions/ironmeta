using System.Diagnostics;
using System.Net.Security;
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
    [InlineData(true, false)]
    [InlineData(false, false)]
    [InlineData(true, true)]
    [InlineData(false, true)]
    public async Task ThePeerOfASideThatLeavesGetsAllOfIt(bool isClient, bool isTls)
    {
        var (client, near) = await TestTls.ConnectSocketsAsync(isTls);
        var (far, server) = await TestTls.ConnectSocketsAsync(isTls);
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

        // Its read goes on meanwhile, as in a program that talks both ways.
        var draining = LastWrites.CloseAsync(leaving, null, null, CancellationToken.None);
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
        var (client, near) = await TestTls.ConnectSocketsAsync(isTls: false);
        var (far, server) = await TestTls.ConnectSocketsAsync(isTls: false);
        await using var ofClient = client;
        var relaying = RpcProxy.RelayAsync(new StreamTransport(near), new StreamTransport(far), new Relay(new RpcFilter()));
        await client.WriteAsync(Orphaned);
        Assert.True(await LastWrites.EndWritingAsync(client, CancellationToken.None));
        Assert.Equal(Orphaned, await ReadToEndAsync(server));
        await server.WriteAsync(Answer);
        await server.DisposeAsync();
        Assert.Equal(Answer, await ReadToEndAsync(client));
        await client.DisposeAsync();
        await relaying.WaitAsync(Limit);
    }

    /// <summary>
    /// TLS to the server may decrypt nothing more once the relay ended its writing: that waits for the answer to the last call,
    /// and not for more.
    /// </summary>
    [Fact]
    public async Task TheAnswerOfATlsServerToAClientThatSendsNothingMore()
    {
        var (client, near) = await TestTls.ConnectSocketsAsync(isTls: false);
        var (far, server) = await TestTls.ConnectSocketsAsync(isTls: true);
        await using var ofClient = client;
        await using var ofServer = server;
        var relaying = RpcProxy.RelayAsync(new StreamTransport(near), new StreamTransport(far), new Relay(new RpcFilter()));
        var request = new RpcPdu(7, new Request { StubData = new byte[24] }).Encode();
        await client.WriteAsync(request);
        Assert.True(await LastWrites.EndWritingAsync(client, CancellationToken.None));
        var received = new byte[request.Length];
        await server.ReadExactlyAsync(received).AsTask().WaitAsync(Limit);
        Assert.Equal(request, received);
        await Task.Delay(500);
        await server.WriteAsync(Answer);
        Assert.Empty(await ReadToEndAsync(server));
        await server.DisposeAsync();
        Assert.Equal(Answer, await ReadToEndAsync(client));
        await client.DisposeAsync();
        await relaying.WaitAsync(Limit);
    }

    /// <summary>A mere <see cref="SslStream"/> is not told anything, but loses nothing, and holds nobody for long.</summary>
    [Fact]
    public async Task AnSslStreamThatACallerPassed()
    {
        var (client, near) = await TestTls.ConnectSocketsAsync(isTls: false);
        await using var ofClient = client;
        await using var tls = new SslStream(near);
        var connecting = TestTls.ConnectAsync(client);
        await tls.AuthenticateAsServerAsync(TestTls.Certificate);
        await using var ofTls = await connecting;
        var serving = new RpcServer([]).ServeAsync(new StreamTransport(tls));
        await ofTls.WriteAsync(BindPdu(isRefused: true));
        var answer = await new StreamTransport(ofTls).ReceiveAsync().AsTask().WaitAsync(Limit);
        Assert.IsType<BindNak>(RpcPdu.Decode(answer!).Body);
        Assert.False(serving.IsCompleted);
        await ofTls.DisposeAsync();
        await ((Task)serving.WaitAsync(Limit)).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing | ConfigureAwaitOptions.ContinueOnCapturedContext);
        Assert.True(serving.IsCompleted);
    }

    /// <summary>A side that does not close does not hold the relay.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ASideThatStaysIsGivenUp(bool isTls)
    {
        var (client, near) = await TestTls.ConnectSocketsAsync(isTls);
        var (far, server) = await TestTls.ConnectSocketsAsync(isTls);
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
    [InlineData(true, true, false)]
    [InlineData(true, false, false)]
    [InlineData(false, true, false)]
    [InlineData(false, false, false)]
    [InlineData(true, true, true)]
    [InlineData(true, false, true)]
    [InlineData(false, true, true)]
    [InlineData(false, false, true)]
    public async Task AClientGetsTheLastAnswer(bool isRefused, bool isProxy, bool isTls)
    {
        var bind = BindPdu(isRefused);
        var (client, server) = await TestTls.ConnectSocketsAsync(isTls);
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
    [InlineData(true, false)]
    [InlineData(false, false)]
    [InlineData(true, true)]
    [InlineData(false, true)]
    public async Task AClientGetsTheLastAnswerOverHttp(bool isRefused, bool isTls)
    {
        var channels = new HttpChannels();
        var connector = new SocketConnector(isTls);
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

    /// <summary>
    /// The same through an RPC proxy over HTTPS, which relays to a server over TLS, or serves the client itself. A relay would
    /// refuse the second bind by itself.
    /// </summary>
    [Theory]
    [InlineData(true, true)]
    [InlineData(true, false)]
    [InlineData(false, false)]
    public async Task AClientOfAnHttpsProxyGetsTheLastAnswer(bool isRefused, bool isRelayed)
    {
        var channels = new HttpProxyChannels();
        var connector = new SocketConnector(isTls: false);
        var connecting = HttpTransport.ConnectProxyAsync(new HttpProxyOptions
        {
            Proxy = new Uri("https://proxy.example.com"),
            Server = "server",
            Connector = connector,
            CertificateValidationCallback = TestTls.IsTrusted,
        });
        var offers = new List<Task<ProxiedConnection?>>();
        for (var i = 0; i < 2; i++)
        {
            var accepted = await connector.Accepted.Reader.ReadAsync();
            offers.Add(Task.Run(async () => await channels.OfferAsync(await TestTls.AcceptAsync(accepted))));
        }

        await using var client = await connecting.WaitAsync(Limit);
        var proxied = Assert.Single((await Task.WhenAll(offers)).OfType<ProxiedConnection>());
        var tasks = new List<Task>();
        if (isRelayed)
        {
            var (far, behind) = await TestTls.ConnectSocketsAsync(isTls: true);
            tasks.Add(new RpcServer([]).ServeAsync(new StreamTransport(behind)));
            tasks.Add(RpcProxy.RelayAsync(proxied.Transport, new StreamTransport(far), new Relay(new RpcFilter())));
        }
        else
        {
            tasks.Add(new RpcServer([]).ServeAsync(proxied.Transport));
        }

        var bind = BindPdu(isRefused);
        await client.SendAsync(bind);
        if (!isRefused)
        {
            await client.SendAsync(bind);
        }

        using var stop = new CancellationTokenSource();
        var talking = TalkAsync(token => client.SendAsync(Orphaned, token), stop.Token);
        await Task.Delay(500);
        var answer = await client.ReceiveAsync().AsTask().WaitAsync(Limit);
        Assert.NotNull(answer);
        Assert.Equal(isRefused, RpcPdu.Decode(answer).Body is BindNak);
        Assert.Null(await client.ReceiveAsync().AsTask().WaitAsync(Limit));
        await stop.CancelAsync();
        await talking;
        await client.DisposeAsync();
        foreach (var task in tasks)
        {
            await ((Task)task.WaitAsync(Limit)).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing | ConfigureAwaitOptions.ContinueOnCapturedContext);
            Assert.True(task.IsCompleted);
        }
    }

    private static byte[] BindPdu(bool isRefused)
    {
        var size = isRefused ? (ushort)100 : Bind.DefaultMaxFragment;
        return new RpcPdu(1, new Bind { MaxTransmitFragment = size, MaxReceiveFragment = size }).Encode();
    }

    /// <summary>Real sockets, whose other ends the test takes.</summary>
    private sealed class SocketConnector(bool isTls) : IStreamConnector
    {
        public List<Stream> Connected { get; } = [];

        public Channel<Stream> Accepted { get; } = Channel.CreateUnbounded<Stream>();

        public async ValueTask<ConnectedStream> ConnectAsync(
            string host, int port, CancellationToken cancellationToken = default)
        {
            var (client, server) = await TestTls.ConnectSocketsAsync(isTls);
            Connected.Add(client);
            Accepted.Writer.TryWrite(server);
            return new ConnectedStream(client);
        }
    }

    private static Task TalkAsync(Stream stream, byte[] pdu, CancellationToken cancellationToken) =>
        TalkAsync(token => stream.WriteAsync(pdu, token), cancellationToken);

    private static async Task TalkAsync(Func<CancellationToken, ValueTask> send, CancellationToken cancellationToken)
    {
        await Task.Yield();
        try
        {
            while (true)
            {
                await send(cancellationToken);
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

    private static async Task<byte[]> ReadToEndAsync(Stream stream)
    {
        using var all = new MemoryStream();
        await stream.CopyToAsync(all).WaitAsync(Limit);
        return all.ToArray();
    }
}
