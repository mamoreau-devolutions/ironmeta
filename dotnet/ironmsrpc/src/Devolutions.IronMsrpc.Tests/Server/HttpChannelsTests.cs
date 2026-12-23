using System.Net;
using System.Text;
using System.Threading.Channels;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Server;

namespace Devolutions.IronMsrpc.Tests.Server;

public class HttpChannelsTests
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(10);

    private static readonly NetworkCredential Alice = new("alice", "a password", "CONTOSO");

    [Fact]
    public async Task DirectVirtualConnection()
    {
        var channels = new HttpChannels();
        var connector = new ServerConnector<IRpcTransport>(channels.OfferAsync);
        await using var client = await HttpTransport.ConnectDirectAsync("server", 593, connector).WaitAsync(Limit);
        await using var server = await connector.NextAsync();

        // Several windows each way.
        await ExchangeAsync(client, server, 100, 5000);
        await client.DisposeAsync();
        Assert.Null(await server.ReceiveAsync().AsTask().WaitAsync(Limit));
    }

    [Fact]
    public async Task Version1()
    {
        var connector = new ServerConnector<StreamTransport>(async (s, c) => await HttpChannels.AcceptV1Async(s, c));
        await using var client = await HttpTransport.ConnectV1Async("server", 593, connector).WaitAsync(Limit);
        await ExchangeAsync(client, await connector.NextAsync(), 10, 100);
    }

    [Fact]
    public async Task TheFirstPduOfAChannelIsChecked()
    {
        var channels = new HttpChannels();
        foreach (var first in new[] { DataPdu(24), new RtsPdu(RtsFlags.Ping).Encode() })
        {
            var (client, server) = DuplexStream.Create();
            var offering = channels.OfferAsync(server);
            await client.WriteAsync(first);
            await Assert.ThrowsAsync<WireFormatException>(() => offering.WaitAsync(Limit));
        }
    }

    [Theory]
    [InlineData(HttpChannelRecycling.SameProxy)]
    [InlineData(HttpChannelRecycling.OtherProxy)]
    public async Task ThroughAProxyThatRecycles(HttpChannelRecycling recycling)
    {
        var channels = new HttpProxyChannels(new HttpProxyChannelsOptions
        {
            OutChannelLifetime = 100_000,
            Recycling = recycling,
        });
        var connector = new ServerConnector<ProxiedConnection>(channels.OfferAsync);
        await using var client = await HttpTransport
            .ConnectProxyAsync(Options(connector) with { ChannelLifetime = 128 * 1024 }).WaitAsync(Limit);
        var connection = await connector.NextAsync();
        Assert.Equal(("server", 593, null), (connection.Server, connection.Port, connection.User));
        await ExchangeAsync(client, connection.Transport, 100, 5000);

        // 500 kB each way.
        await TestServer.RecycledAsync(channels, 3, 4);
        Assert.InRange(channels.Recycled.In, 3, 6);
        Assert.InRange(channels.Recycled.Out, 4, 7);
        await connection.Transport.DisposeAsync();
        Assert.Null(await client.ReceiveAsync().AsTask().WaitAsync(Limit));
    }

    /// <summary>
    /// Over HTTPS, with a login that must be bound to the certificate, on every channel that is recycled too.
    /// </summary>
    [Theory]
    [InlineData(HttpProxyAuthentication.Ntlm)]
    [InlineData(HttpProxyAuthentication.Negotiate)]
    [InlineData(HttpProxyAuthentication.Basic)]
    public async Task ThroughAProxyOverHttps(HttpProxyAuthentication authentication)
    {
        var isBasic = authentication == HttpProxyAuthentication.Basic;
        var channels = new HttpProxyChannels(new HttpProxyChannelsOptions
        {
            // The proxy takes no passwords: it lets the client in without a look at them.
            Accounts = isBasic ? null : [Alice],
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            ServerCertificate = TestTls.Certificate.RawData,
            ChannelBinding = HttpChannelBinding.Required,
            OutChannelLifetime = 100_000,
        });
        var connector = new ServerConnector<ProxiedConnection>(async (stream, token) =>
            await channels.OfferAsync(await TestTls.AcceptAsync(stream), token));
        await using var client = await HttpTransport.ConnectProxyAsync(Options(connector) with
        {
            Proxy = new Uri("https://proxy.example.com"),
            CertificateValidationCallback = TestTls.IsTrusted,
            Credential = Alice,
            Authentication = authentication,
            KdcUrl = TestServer.AbsentKdc,
            ChannelLifetime = 128 * 1024,
        }).WaitAsync(Limit);
        var connection = await connector.NextAsync();
        await using var server = connection.Transport;
        Assert.Equal(isBasic ? null : @"CONTOSO\alice", connection.User, ignoreCase: true);
        await ExchangeAsync(client, server, 100, 5000);
        await TestServer.RecycledAsync(channels, 3, 4);
    }

    /// <summary>Over HTTPS, the proxy ends its sending while it receives, and the client still sends.</summary>
    [Fact]
    public async Task AnHttpsProxyEndsItsSendingWhileItReceives()
    {
        var channels = new HttpProxyChannels();
        var connector = new ServerConnector<ProxiedConnection>(async (stream, token) =>
            await channels.OfferAsync(await TestTls.AcceptAsync(stream), token));
        await using var client = await HttpTransport.ConnectProxyAsync(Options(connector) with
        {
            Proxy = new Uri("https://proxy.example.com"),
            CertificateValidationCallback = TestTls.IsTrusted,
        }).WaitAsync(Limit);
        await using var server = (await connector.NextAsync()).Transport;
        await server.SendAsync(DataPdu(5000));
        var receiving = server.ReceiveAsync().AsTask();
        Assert.True(await server.EndSendingAsync());
        await client.SendAsync(DataPdu(5000)).AsTask().WaitAsync(Limit);
        Assert.Equal(5000, (await receiving.WaitAsync(Limit))!.Length);
        Assert.Equal(5000, (await client.ReceiveAsync().AsTask().WaitAsync(Limit))!.Length);
        Assert.Null(await client.ReceiveAsync().AsTask().WaitAsync(Limit));
        await client.DisposeAsync();
        await server.DropAsync(() => { }).WaitAsync(Limit);
    }

    /// <summary>
    /// The acknowledgments of a client that only receives use its IN channel up: it is recycled without anything to send.
    /// </summary>
    [Fact]
    public async Task AReceiverRecyclesItsInChannel()
    {
        var channels = new HttpProxyChannels();
        var connector = new ServerConnector<ProxiedConnection>(channels.OfferAsync);
        await using var client = await HttpTransport
            .ConnectProxyAsync(Options(connector) with { ChannelLifetime = 128 * 1024 }).WaitAsync(Limit);
        var server = (await connector.NextAsync()).Transport;
        await using var closing = server;

        // An acknowledgment of 56 bytes for each window half: more than 128 KiB of them.
        const int Count = 2400;
        var sending = Task.Run(async () =>
        {
            for (var i = 0; i < Count; i++)
            {
                await server.SendAsync(DataPdu(65_000));
            }
        });
        for (var i = 0; i < Count; i++)
        {
            Assert.Equal(65_000, (await client.ReceiveAsync().AsTask().WaitAsync(Limit))!.Length);
        }

        await sending.WaitAsync(Limit);
        await TestServer.RecycledAsync(channels, 1, 0);
        Assert.Equal(1, channels.Recycled.In);
    }

    [Theory]
    [InlineData(HttpProxyAuthentication.Ntlm, "a password", true)]
    [InlineData(HttpProxyAuthentication.Negotiate, "a password", true)]
    [InlineData(HttpProxyAuthentication.Ntlm, "another", false)]
    public async Task Authentication(HttpProxyAuthentication authentication, string password, bool isAccepted)
    {
        var channels = new HttpProxyChannels(new HttpProxyChannelsOptions
        {
            Accounts = [Alice],
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
        });
        var connector = new ServerConnector<ProxiedConnection>(channels.OfferAsync);
        var connecting = HttpTransport.ConnectProxyAsync(Options(connector) with
        {
            Credential = new NetworkCredential("alice", password, "CONTOSO"),
            Authentication = authentication,
            KdcUrl = TestServer.AbsentKdc,
        });
        if (!isAccepted)
        {
            var error = await Assert.ThrowsAsync<HttpRequestException>(() => connecting.WaitAsync(Limit));
            Assert.Equal(HttpStatusCode.Unauthorized, error.StatusCode);
            await Assert.ThrowsAsync<UnauthorizedAccessException>(() => connector.NextAsync());
            return;
        }

        await using var client = await connecting.WaitAsync(Limit);
        var connection = await connector.NextAsync();
        await using var server = connection.Transport;
        Assert.Equal(@"CONTOSO\alice", connection.User, ignoreCase: true);
        await ExchangeAsync(client, server, 3, 100);
    }

    /// <summary>A request for a channel without authentication, and one that is not of RPC over HTTP.</summary>
    [Theory]
    [InlineData("RPC_IN_DATA /rpc/rpcproxy.dll?server:593 HTTP/1.1\r\nContent-Length: 200000\r\n\r\n", 401)]
    [InlineData("RPC_IN_DATA /?server:593 HTTP/1.1\r\nContent-Length: 200000\r\nAuthorization: Basic YTpi\r\n\r\n", 401)]
    [InlineData("GET / HTTP/1.1\r\n\r\n", 405)]
    public async Task RefusedRequests(string request, int status)
    {
        var channels = new HttpProxyChannels(new HttpProxyChannelsOptions
        {
            Accounts = [Alice],
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
        });
        var (client, proxy) = DuplexStream.Create();
        var offering = channels.OfferAsync(proxy);
        await client.WriteAsync(Encoding.ASCII.GetBytes(request));
        Assert.Equal(status, (await HttpHead.ReadAsync(client, default).AsTask().WaitAsync(Limit))!.Status);
        await client.DisposeAsync();
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => offering.WaitAsync(Limit));
    }

    /// <summary>A client that keeps sending requests, or none, does not hold the proxy.</summary>
    [Fact]
    public async Task ClientsThatOpenNothing()
    {
        var clock = new ManualClock();
        var options = new HttpProxyChannelsOptions { Clock = clock };
        var channels = new HttpProxyChannels(options);
        var (_, silent) = DuplexStream.Create();
        var offering = channels.OfferAsync(silent);
        await clock.AdvanceUntilAsync(offering, options.RequestTimeout);
        await Assert.ThrowsAsync<TimeoutException>(() => offering);

        var (client, proxy) = DuplexStream.Create();
        offering = channels.OfferAsync(proxy);
        var echo = "RPC_IN_DATA /rpc/rpcproxy.dll?server:593 HTTP/1.1\r\nContent-Length: 4\r\n\r\necho"u8.ToArray();
        for (var i = 0; i < 16; i++)
        {
            await client.WriteAsync(echo);
        }

        await Assert.ThrowsAsync<WireFormatException>(() => offering.WaitAsync(Limit));

        // A channel whose other half never comes is closed.
        (client, proxy) = DuplexStream.Create();
        offering = channels.OfferAsync(proxy);
        await client.WriteAsync(
            Request("RPC_OUT_DATA", RtsPdu.ConnA1(Guid.NewGuid(), Guid.NewGuid(), 0x1_0000)));
        Assert.Null(await offering.WaitAsync(Limit));
        clock.Advance(options.RequestTimeout);
        Assert.Equal(0, await client.ReadAsync(new byte[1]).AsTask().WaitAsync(Limit));
    }

    /// <summary>An expired entry does not take the one that came later under the same cookie with it.</summary>
    [Fact]
    public void AnExpiryOnlyClosesItsOwnChannel()
    {
        var clock = new ManualClock();
        var pending = new PendingChannels<StreamTransport>(TimeSpan.FromSeconds(30), clock);
        var connection = Guid.NewGuid();
        StreamTransport first = new(new MemoryStream()), second = new(new MemoryStream());
        Assert.Null(pending.Pair(connection, first));
        Assert.Same(first, pending.Pair(connection, second));
        clock.Advance(TimeSpan.FromSeconds(15));
        Assert.Null(pending.Pair(connection, second));
        clock.Advance(TimeSpan.FromSeconds(29));
        Assert.Equal(1, pending.Count);
        clock.Advance(TimeSpan.FromSeconds(1));
        Assert.Equal(0, pending.Count);
    }

    /// <summary>
    /// A client that goes on sending while the proxy does not receive is cut off, instead of growing the queue without limit.
    /// </summary>
    [Fact]
    public async Task TheQueueOfTheInChannelIsBounded()
    {
        var (inClient, _, server) = await OpenRawAsync(new HttpProxyChannels());
        await using var closing = server;
        await Assert.ThrowsAsync<IOException>(async () =>
        {
            for (var i = 0; i < 1000; i++)
            {
                await inClient.WriteAsync(DataPdu(4096)).AsTask().WaitAsync(Limit);
            }

            await server.DisposeAsync();
            await inClient.WriteAsync(DataPdu(4096));
        }).WaitAsync(Limit);
    }

    /// <summary>The client closes its OUT channel only: that ends the virtual connection.</summary>
    [Fact]
    public async Task TheEndOfTheOutChannelEndsTheVirtualConnection()
    {
        var (_, outClient, server) = await OpenRawAsync(new HttpProxyChannels());
        await using var closing = server;
        await outClient.DisposeAsync();
        Assert.Null(await server.ReceiveAsync().AsTask().WaitAsync(Limit));
        await Assert.ThrowsAsync<IOException>(() => server.SendAsync(DataPdu(24)).AsTask());
    }

    /// <summary>
    /// The client closes the predecessor of the OUT channel as soon as it may, while the proxy still answers on the
    /// successor: the virtual connection goes on.
    /// </summary>
    [Theory]
    [InlineData(HttpChannelRecycling.SameProxy)]
    [InlineData(HttpChannelRecycling.OtherProxy)]
    public async Task APredecessorClosedEarly(HttpChannelRecycling recycling)
    {
        var channels = new HttpProxyChannels(
            new HttpProxyChannelsOptions { OutChannelLifetime = 1000, Recycling = recycling });
        var connection = Guid.NewGuid();
        var outCookie = Guid.NewGuid();
        var (inClient, outClient, server) = await OpenRawAsync(channels, connection, outCookie);
        await using var closing = server;
        await server.SendAsync(DataPdu(600));
        var sending = server.SendAsync(DataPdu(600)).AsTask();
        await ReadToAsync(outClient, RtsPdu.OutR1A2());
        var (client, proxy) = DuplexStream.Create();
        var offering = channels.OfferAsync(proxy);
        await client.WriteAsync(
            Request("RPC_OUT_DATA", RtsPdu.OutR1A3(connection, outCookie, Guid.NewGuid(), 0x1_0000)));
        Assert.Null(await offering.WaitAsync(Limit));
        if (recycling == HttpChannelRecycling.SameProxy)
        {
            await ReadToAsync(outClient, RtsPdu.OutR2A6());
            await client.WriteAsync(RtsPdu.OutR2C1().Encode());
            await ReadToAsync(outClient, RtsPdu.OutR2B3());
        }
        else
        {
            await ReadToAsync(outClient, RtsPdu.OutR1A10());
            await outClient.DisposeAsync();
            await Task.Delay(100);
            await client.WriteAsync(RtsPdu.OutR1A10().Encode());
        }

        await outClient.DisposeAsync();
        await sending.WaitAsync(Limit);
        Assert.Equal(200, (await HttpHead.ReadAsync(client, default))!.Status);
        Assert.Equal(DataPdu(600), await StreamTransport.ReadPduAsync(client, default));
        await inClient.WriteAsync(DataPdu(100));
        Assert.Equal(DataPdu(100), await server.ReceiveAsync().AsTask().WaitAsync(Limit));
    }

    /// <summary>A client that does not follow a recycling loses the connection.</summary>
    [Fact]
    public async Task ARecyclingThatStopsFails()
    {
        var channels = new HttpProxyChannels(new HttpProxyChannelsOptions
        {
            OutChannelLifetime = 100,
            RecycleTimeout = TimeSpan.FromMilliseconds(100),
        });
        var (_, outClient, server) = await OpenRawAsync(channels);
        await using var closing = server;
        await Assert.ThrowsAsync<TimeoutException>(() => server.SendAsync(DataPdu(600)).AsTask().WaitAsync(Limit));
        Assert.Null(await server.ReceiveAsync().AsTask().WaitAsync(Limit));
        await ReadToAsync(outClient, RtsPdu.OutR1A2());
        Assert.Equal(0, await outClient.ReadAsync(new byte[1]).AsTask().WaitAsync(Limit));
    }

    [Fact]
    public void RequestLines()
    {
        Assert.Equal(
            (false, "server.example.com", 593),
            HttpProxyChannels.ParseRequestLine("RPC_IN_DATA /rpc/rpcproxy.dll?server.example.com:593 HTTP/1.1"));
        Assert.Equal(
            (true, "[::1]", 6001),
            HttpProxyChannels.ParseRequestLine("RPC_OUT_DATA /rpc/rpcproxy.dll?[::1]:6001 HTTP/1.1"));
        Assert.Null(HttpProxyChannels.ParseRequestLine("GET / HTTP/1.1"));
        Assert.Null(HttpProxyChannels.ParseRequestLine("RPC_IN_DATA /rpc/rpcproxy.dll HTTP/1.1"));
        Assert.Null(HttpProxyChannels.ParseRequestLine("RPC_IN_DATA /rpc/rpcproxy.dll?server HTTP/1.1"));
        Assert.Null(HttpProxyChannels.ParseRequestLine("RPC_IN_DATA /rpc/rpcproxy.dll?:593 HTTP/1.1"));
        Assert.Null(HttpProxyChannels.ParseRequestLine(""));
    }

    private static HttpProxyOptions Options(IStreamConnector connector) =>
        new() { Proxy = new Uri("http://proxy.example.com"), Server = "server", Connector = connector };

    private static byte[] DataPdu(int length)
    {
        var pdu = new byte[length];
        new byte[] { 5, 0, 2, 3, 0x10 }.CopyTo(pdu, 0);
        BitConverter.GetBytes((ushort)length).CopyTo(pdu, 8);
        return pdu;
    }

    private static byte[] Request(string method, RtsPdu first) =>
    [
        .. Encoding.ASCII.GetBytes($"{method} /rpc/rpcproxy.dll?server:593 HTTP/1.1\r\nContent-Length: 1000000\r\n\r\n"),
        .. first.Encode(),
    ];

    private static async Task ReadToAsync(Stream stream, RtsPdu wanted)
    {
        while (!(await StreamTransport.ReadPduAsync(stream, default).AsTask().WaitAsync(Limit))!
            .AsSpan().SequenceEqual(wanted.Encode()))
        {
        }
    }

    /// <summary>A virtual connection whose client the test plays, up to the RTS PDUs that open it.</summary>
    private static async Task<(Stream In, Stream Out, IRpcTransport Server)> OpenRawAsync(
        HttpProxyChannels channels, Guid? connection = null, Guid? outCookie = null)
    {
        var id = connection ?? Guid.NewGuid();
        var (inClient, inProxy) = DuplexStream.Create();
        var (outClient, outProxy) = DuplexStream.Create();
        await inClient.WriteAsync(Request("RPC_IN_DATA", RtsPdu.ConnB1(id, Guid.NewGuid(), 1_000_000, 0, Guid.NewGuid())));
        await outClient.WriteAsync(
            Request("RPC_OUT_DATA", RtsPdu.ConnA1(id, outCookie ?? Guid.NewGuid(), 0x1_0000)));
        var offered = await Task.WhenAll(channels.OfferAsync(inProxy), channels.OfferAsync(outProxy)).WaitAsync(Limit);
        Assert.Equal(200, (await HttpHead.ReadAsync(outClient, default))!.Status);
        return (inClient, outClient, Assert.Single(offered, o => o is not null)!.Transport);
    }

    /// <summary>
    /// Sends PDUs both ways at the same time, and checks that they all come. The server ends with a short one: a client has to
    /// receive for as long as it sends, since the proxy answers for its IN channel on the OUT channel.
    /// </summary>
    private static async Task ExchangeAsync(IRpcTransport client, IRpcTransport server, int count, int length)
    {
        // The first failure, instead of a timeout of the others.
        List<Task> tasks = [SendAsync(client), ServeAsync(), ReceiveAsync(client, 1)];
        while (tasks.Count > 0)
        {
            var done = await Task.WhenAny(tasks).WaitAsync(Limit);
            await done;
            tasks.Remove(done);
        }

        async Task ServeAsync()
        {
            await Task.WhenAll(SendAsync(server), ReceiveAsync(server, 0));
            await server.SendAsync(DataPdu(24));
        }

        async Task SendAsync(IRpcTransport transport)
        {
            await Task.Yield();
            for (var i = 0; i < count; i++)
            {
                await transport.SendAsync(DataPdu(length));
            }
        }

        async Task ReceiveAsync(IRpcTransport transport, int last)
        {
            await Task.Yield();
            for (var i = 0; i < count + last; i++)
            {
                Assert.Equal(DataPdu(i < count ? length : 24), await transport.ReceiveAsync());
            }
        }
    }

    /// <summary>Connections in memory that a server takes, each on a task of its own.</summary>
    internal sealed class ServerConnector<T>(Func<Stream, CancellationToken, Task<T?>> offer) : IStreamConnector
        where T : class
    {
        private readonly Channel<Task<T?>> _offered = Channel.CreateUnbounded<Task<T?>>();

        public ValueTask<ConnectedStream> ConnectAsync(
            string host, int port, CancellationToken cancellationToken = default)
        {
            var (client, server) = DuplexStream.Create();
            _offered.Writer.TryWrite(Task.Run(() => offer(server, default)));
            return new(new ConnectedStream(client));
        }

        /// <summary>The next connection that the server opened, or the failure of one.</summary>
        public async Task<T> NextAsync()
        {
            while (true)
            {
                var offered = await _offered.Reader.ReadAsync().AsTask().WaitAsync(Limit);
                if (await offered.WaitAsync(Limit) is { } connection)
                {
                    return connection;
                }
            }
        }
    }
}
