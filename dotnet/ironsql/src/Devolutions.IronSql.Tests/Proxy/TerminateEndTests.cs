using System.Net;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;
using Devolutions.IronSql.Proxy;
using Devolutions.IronSql.Server;
using Devolutions.IronSql.Tests.Server;
using Xunit;
using static Devolutions.IronSql.Tests.Proxy.ProxyFixture;

namespace Devolutions.IronSql.Tests.Proxy;

/// <summary>How the connections of a terminating proxy end when something goes wrong.</summary>
public class TerminateEndTests
{
    /// <summary>[MS-TDS] 2.2.6.4: a LOGIN7 has at most 128K-1 bytes. A client that sends more is not buffered.</summary>
    [Fact]
    public async Task Refuses_an_oversized_login()
    {
        await using var server = new EchoServer();
        await using var proxy = Terminate(server.Address);
        await using var stream = MemoryNetwork.Instance.Connect(proxy.Address);
        var preLogin = new PreLogin { Encryption = PreLoginEncryption.NotSupported }.Encode();
        await stream.WriteAsync(new TdsMessage(PacketType.PreLogin, preLogin).ToPackets(Packet.DefaultSize));
        Assert.True(await stream.ReadAsync(new byte[Packet.DefaultSize]) > 0);

        var packet = new byte[Packet.MaxSize];
        new byte[] { (byte)PacketType.Login7, 0, 0x7F, 0xFF, 0, 0, 1, 0 }.CopyTo(packet, 0);
        Assert.True(await EndsAsync(SendAsync()));

        async Task SendAsync()
        {
            for (var i = 0; i < 8; i++)
            {
                await stream.WriteAsync(packet);
            }

            Assert.Equal(0, await stream.ReadAsync(new byte[1]));
        }
    }

    /// <summary>
    /// A client that leaves while the proxy logs in to the server: the login is abandoned at once, even without a connect
    /// timeout.
    /// </summary>
    [Theory]
    [InlineData(EncryptionMode.NotSupported)]
    [InlineData(EncryptionMode.Off)]
    [InlineData(EncryptionMode.On)]
    public async Task Notices_a_client_that_leaves_during_the_login_to_the_server(EncryptionMode mode)
    {
        // A server that accepts connections and never answers.
        var accepted = new TaskCompletionSource<Stream>();
        await using var mute = new Listener((stream, stop) =>
        {
            accepted.SetResult(stream);
            return Task.Delay(Timeout.Infinite, stop);
        });
        await using var proxy = Terminate(new SqlProxyOptions
        {
            Upstream = UpstreamConfig(mute.Address) with { ConnectTimeout = TimeSpan.Zero },
        });
        using var leave = new CancellationTokenSource();
        var connecting = Client.ConnectAsync(ClientConfig(proxy.Address, mode), TrustAnyCertificate, leave.Token);
        await using var upstream = await accepted.Task.WaitAsync(Limit);
        await leave.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => connecting);
        Assert.True(await EndsAsync(proxy.Connections.Single()));
        Assert.True(await EndsAsync(upstream.CopyToAsync(Stream.Null)));
    }

    /// <summary>
    /// A server that accepts the connection and never answers: the client learns it once the connect timeout is over.
    /// </summary>
    [Fact]
    public async Task Gives_up_on_a_server_that_does_not_answer()
    {
        await using var mute = new Listener((_, stop) => Task.Delay(Timeout.Infinite, stop));
        await using var proxy = Terminate(new SqlProxyOptions
        {
            Upstream = UpstreamConfig(mute.Address) with { ConnectTimeout = TimeSpan.FromMilliseconds(300) },
        });
        await Assert.ThrowsAsync<SqlException>(
            () => Client.ConnectAsync(ClientConfig(proxy.Address, EncryptionMode.On), TrustAnyCertificate).WaitAsync(Limit));
        Assert.True(await EndsAsync(proxy.Connections.Single()));
    }

    /// <summary>
    /// A client that sends nothing, part of PRELOGIN, no TLS after it or part of a ClientHello does not keep its connection.
    /// </summary>
    [Fact]
    public async Task Gives_up_on_a_client_that_does_not_log_in()
    {
        await using var server = new EchoServer();
        using var proxy = new SqlProxy(new SqlProxyOptions
        {
            Upstream = UpstreamConfig(server.Address),
            Certificate = TestTdsClient.Certificate,
            LoginTimeout = TimeSpan.FromMilliseconds(300),
        });
        var preLogin = new TdsMessage(PacketType.PreLogin, new PreLogin().Encode()).ToPackets(Packet.DefaultSize);
        foreach (var sent in new[] { [], preLogin[..10], preLogin, [0x16, 3, 1] })
        {
            var (accepted, client) = MemoryListener.CreatePair();
            await client.WriteAsync(sent);
            using var authenticator = new LoginAuthenticator(Accounts);
            await Assert.ThrowsAsync<TimeoutException>(() => proxy.TerminateAsync(accepted, authenticator).WaitAsync(Limit));
            await client.DisposeAsync();
        }
    }

    /// <summary>The time that the server takes is not held against the client, whose own part takes next to none here.</summary>
    [Fact]
    public async Task The_login_to_the_server_does_not_count()
    {
        await using var server = new EchoServer();
        await using var target = new MemoryListener(server.Server.ServeAsync);
        var terminator = new SqlProxy(new SqlProxyOptions
        {
            Upstream = UpstreamConfig(server.Address, EncryptionMode.NotSupported) with { ConnectTimeout = TimeSpan.Zero },
            LoginTimeout = TimeSpan.FromSeconds(5),
            Client = new ClientOptions { StreamConnector = new SlowConnector(TimeSpan.FromSeconds(6), target) },
        });
        await using var proxy = new MemoryListener(async (near, token) =>
        {
            using var authenticator = new LoginAuthenticator(Accounts);
            await terminator.TerminateAsync(near, authenticator, null, token);
        });
        var config = ClientConfig(server.Address, EncryptionMode.NotSupported) with { ConnectTimeout = TimeSpan.Zero };
        await using var client = await Client.ConnectAsync(config, new() { StreamConnector = proxy }).WaitAsync(Limit);
        Assert.Equal("SELECT 1", await ScalarAsync(client, "SELECT 1"));
    }

    [Fact]
    public async Task Stops_when_cancelled()
    {
        await using var server = new EchoServer();
        using var stop = new CancellationTokenSource();
        using var proxy = new SqlProxy(new SqlProxyOptions { Upstream = UpstreamConfig(server.Address), Client = TrustAnyCertificate });
        await using var listener = new Listener(async (stream, _) =>
        {
            using var authenticator = new LoginAuthenticator(Accounts);
            await proxy.TerminateAsync(stream, authenticator, null, stop.Token);
        });
        await using var client = await ConnectAsync(ClientConfig(listener.Address, EncryptionMode.NotSupported));
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => listener.Connections.Single().WaitAsync(Limit));
        await ErrorAsync(() => ScalarAsync(client, "SELECT 1"));
    }

    /// <summary>
    /// The connection of either side cut anywhere, in the login, a request, a response or a transaction: the proxy ends, and
    /// so does the client, with no time limit to help.
    /// </summary>
    [Theory]
    [InlineData(EncryptionMode.NotSupported)]
    [InlineData(EncryptionMode.Off)]
    [InlineData(EncryptionMode.On)]
    [InlineData(EncryptionMode.Strict)]
    public async Task Ends_when_either_side_is_cut(EncryptionMode mode)
    {
        const int Cuts = 8;
        await using var server = new EchoServer();
        foreach (var clientSide in new[] { true, false })
        {
            foreach (var requests in new[] { true, false })
            {
                var (total, complete) = await ExchangeAsync(server, mode, clientSide, requests, int.MaxValue);
                Assert.True(complete);
                for (var point = 0; point < Cuts; point++)
                {
                    var limit = 1 + ((total - 2) * point / Cuts);
                    (_, complete) = await ExchangeAsync(server, mode, clientSide, requests, limit);
                    Assert.False(complete, $"client side: {clientSide}, requests: {requests}, limit: {limit}");
                }
            }
        }
    }

    /// <summary>A whole exchange: how many bytes passed the cut, and whether the client got to the end.</summary>
    private static async Task<(int Passed, bool Complete)> ExchangeAsync(
        EchoServer server,
        EncryptionMode mode,
        bool clientSide,
        bool requests,
        int limit)
    {
        var passed = 0;
        await using var target = new MemoryListener(server.Server.ServeAsync);
        await using var upstreamCut = CutAfter(target);
        var terminator = new SqlProxy(new SqlProxyOptions
        {
            Upstream = UpstreamConfig(server.Address, mode) with { ConnectTimeout = TimeSpan.Zero },
            LoginTimeout = TimeSpan.Zero,
            Certificate = TestTdsClient.Certificate,
            Client = TrustAnyCertificate with { StreamConnector = clientSide ? target : upstreamCut },
        });
        await using var proxy = new MemoryListener(async (near, token) =>
        {
            using var authenticator = new LoginAuthenticator(Accounts);
            await terminator.TerminateAsync(near, authenticator, null, token);
        });
        await using var clientCut = CutAfter(proxy);
        var config = ClientConfig(server.Address, mode) with { ConnectTimeout = TimeSpan.Zero };
        var options = TrustAnyCertificate with { StreamConnector = clientSide ? clientCut : proxy };
        bool complete;
        try
        {
            await using var client = await Client.ConnectAsync(config, options).WaitAsync(Limit);
            await ScalarAsync(client, new string('x', 9_000)); // Several packets each way.
            await CallAsync(client, new RpcCall("dbo.p"));
            await client.BeginTransactionAsync(TdsIsolationLevel.ReadCommitted).WaitAsync(Limit);
            await client.CommitAsync().WaitAsync(Limit);
            complete = true;
        }
        catch (SqlException)
        {
            complete = false;
        }

        // A cut may come before the proxy is reached.
        foreach (var connection in proxy.Connections)
        {
            Assert.True(await EndsAsync(connection), $"the proxy hangs: client side {clientSide}, requests {requests}, limit {limit}");
        }

        return (Volatile.Read(ref passed), complete);

        MemoryListener CutAfter(MemoryListener destination) => new(async (near, token) =>
        {
            await using var far = destination.Connect();
            await using (near)
            {
                await Task.WhenAny(CopyAsync(near, far, requests, token), CopyAsync(far, near, !requests, token));
            }
        });

        async Task CopyAsync(Stream source, Stream destination, bool counts, CancellationToken token)
        {
            var buffer = new byte[16 * 1024];
            while (await source.ReadAsync(buffer, token) is var length and > 0)
            {
                length = counts ? Math.Min(length, limit - passed) : length;
                await destination.WriteAsync(buffer.AsMemory(0, length), token);
                if (counts && Interlocked.Add(ref passed, length) == limit)
                {
                    return;
                }
            }
        }
    }

    /// <summary>Whether <paramref name="task"/> ends in time, with an error or not.</summary>
    private static async Task<bool> EndsAsync(Task task) => await Task.WhenAny(task, Task.Delay(Limit)) == task;

    private sealed class SlowConnector(TimeSpan delay, Devolutions.IronMeta.Core.IStreamConnector next)
        : Devolutions.IronMeta.Core.IStreamConnector
    {
        public async ValueTask<Devolutions.IronMeta.Core.ConnectedStream> ConnectAsync(
            string host,
            int port,
            CancellationToken cancellationToken)
        {
            await Task.Delay(delay, cancellationToken);
            return await next.ConnectAsync(host, port, cancellationToken);
        }
    }
}
