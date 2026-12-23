using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Proxy;
using Devolutions.IronLdap.Server;
using Devolutions.IronLdap.Tests.Client;
using Devolutions.IronLdap.Tests.Server;
using Devolutions.IronMeta.Core;
using Xunit;

namespace Devolutions.IronLdap.Tests.Proxy;

/// <summary>
/// What a side writes last, on real sockets, to a peer that is behind and still sends: a socket closed then resets the
/// connection, and the system drops what is on its way.
/// </summary>
public sealed class LastWritesTests : IDisposable
{
    /// <summary>With messages of 1 KB, more than the buffers of the connections hold.</summary>
    private const int Count = 1500;

    private static readonly string s_dn = $"CN={new string('x', 1000)}";
    private static readonly DelRequest s_request = new(s_dn);
    private static readonly SearchResultEntry s_entry = new(s_dn, []);
    private static readonly LdapResult s_refusal = new(ResultCode.UnwillingToPerform, new string('x', 1000));

    private readonly Certificates _certificates = new();

    /// <summary>The longest time, in milliseconds, in which a side that reads got nothing.</summary>
    private long _longestStall;

    public void Dispose() => _certificates.Dispose();

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task OfAClient(bool isTls) => UnlessStalledAsync(() => CheckOfAClientAsync(isTls));

    private async Task CheckOfAClientAsync(bool isTls)
    {
        var (near, far) = await ConnectAsync();
        var serving = ServeAsync(far, isTls, s_entry);
        var client = await LdapClient.ConnectAsync(new ConnectedStream(near), Options(isTls));
        var deletes = Enumerable.Range(0, Count).Select(_ => client.DeleteAsync(s_dn)).ToList();
        await client.DisposeAsync();
        await Assert.ThrowsAsync<LdapConnectionClosedException>(() => Task.WhenAll(deletes));
        var received = await serving;
        Assert.Equal(Count, received.Count(message => message.ProtocolOp is DelRequest));
        Assert.IsType<UnbindRequest>(received[^1].ProtocolOp);
    }

    /// <summary>The client leaves after its last request.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task OfAClientThroughARelay(bool isTls) => UnlessStalledAsync(() => CheckOfAClientThroughARelayAsync(isTls));

    private async Task CheckOfAClientThroughARelayAsync(bool isTls)
    {
        var (client, clientEnd) = await ConnectAsync();
        var (serverEnd, server) = await ConnectAsync();
        var serving = ServeAsync(server, isTls, s_entry);
        var proxy = new LdapProxy(new LdapProxyOptions { Upstream = Options(isTls) });
        var relaying = proxy.RelayAsync(clientEnd, new ConnectedStream(serverEnd));
        var reading = client.CopyToAsync(Stream.Null);
        for (var id = 1; id <= Count; id++)
        {
            await client.WriteAsync(new LdapMessage(id, s_request).Encode());
        }

        client.Socket.Shutdown(SocketShutdown.Send);
        var received = await serving;
        Assert.Equal(Count, received.Count);
        await relaying.WaitAsync(ScriptedServer.Patience);
        await reading.WaitAsync(ScriptedServer.Patience);
        await client.DisposeAsync();
    }

    /// <summary>The server leaves after its last response.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task OfAServerThroughARelay(bool isTls) => UnlessStalledAsync(() => CheckOfAServerThroughARelayAsync(isTls));

    private async Task CheckOfAServerThroughARelayAsync(bool isTls)
    {
        var (clientEnd, client) = await ConnectAsync();
        var (server, serverEnd) = await ConnectAsync();
        var proxy = new LdapProxy(ProxyOptions());
        var relaying = proxy.RelayAsync(clientEnd, new ConnectedStream(serverEnd), null, isTls);
        var asking = AskAsync(client, isTls, s_request);
        var reading = server.CopyToAsync(Stream.Null);
        for (var i = 0; i < Count; i++)
        {
            await server.WriteAsync(new LdapMessage(1, s_entry).Encode());
        }

        server.Socket.Shutdown(SocketShutdown.Send);
        Assert.Equal(Count, (await asking).Count);
        await relaying.WaitAsync(ScriptedServer.Patience);
        await reading.WaitAsync(ScriptedServer.Patience);
        await server.DisposeAsync();
    }

    /// <summary>The filter ends the connection after answers of the proxy.</summary>
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public Task OfAProxy(bool terminates, bool isTls) => UnlessStalledAsync(() => CheckOfAProxyAsync(terminates, isTls));

    private async Task CheckOfAProxyAsync(bool terminates, bool isTls)
    {
        var (clientEnd, client) = await ConnectAsync();
        var (server, serverEnd) = await ConnectAsync();
        var serving = ServeAsync(server, false, null);
        var proxy = new LdapProxy(ProxyOptions());
        var filter = new Refusing(Count);
        var upstream = new ConnectedStream(serverEnd);
        var running = terminates
            ? proxy.TerminateAsync(clientEnd, upstream, new Authenticator(), filter, isTls)
            : proxy.RelayAsync(clientEnd, upstream, filter, isTls);
        Assert.Equal(Count, (await AskAsync(client, isTls, s_request)).Count);
        await running.WaitAsync(ScriptedServer.Patience);
        await serving;
    }

    /// <summary>The server says why it ends the connection.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task OfAServer(bool isTls) => UnlessStalledAsync(() => CheckOfAServerAsync(isTls));

    private async Task CheckOfAServerAsync(bool isTls)
    {
        var (serverEnd, client) = await ConnectAsync();
        var server = new LdapServer(
            TestServer.Directory(), new LdapServerOptions { Certificate = _certificates.IssueServer() });
        var serving = server.ServeAsync(serverEnd, isTls);
        var received = await AskAsync(client, isTls, null, write: async stream =>
        {
            var search = new SearchRequest("", SearchScope.BaseObject, Filter.Parse("(objectClass=*)"));
            for (var id = 1; id <= Count; id++)
            {
                await stream.WriteAsync(new LdapMessage(id, search).Encode());
            }

            // A message with an ID and an operation that does not exist; then more than anyone reads.
            await stream.WriteAsync((byte[])[0x30, 5, 2, 1, 1, 0x7E, 0]);
            await stream.WriteAsync(new byte[4 << 20]);
        });
        Assert.Equal(Count, received.Count(message => message.ProtocolOp is SearchResultDone));
        Assert.True(received[^1].ProtocolOp is ExtendedResponse { IsNoticeOfDisconnection: true });
        await serving.WaitAsync(ScriptedServer.Patience);
    }

    /// <summary>A request that is too large is refused before it is read.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task OfAKdcProxy(bool isTls)
    {
        var (serverEnd, client) = await ConnectAsync();
        var proxy = new KdcProxy("127.0.0.1", 1, isTls ? _certificates.IssueServer() : null);
        var serving = proxy.ServeAsync(serverEnd, CancellationToken.None);
        await using var stream = await SecureAsync(client, isTls);
        var writing = WriteAsync();
        await Task.Delay(300);
        using var response = new MemoryStream();
        await stream.CopyToAsync(response).WaitAsync(ScriptedServer.Patience);
        Assert.StartsWith("HTTP/1.1 400 ", Encoding.ASCII.GetString(response.ToArray()), StringComparison.Ordinal);
        await stream.DisposeAsync();
        await serving.WaitAsync(ScriptedServer.Patience);
        await writing.WaitAsync(ScriptedServer.Patience);

        async Task WriteAsync()
        {
            await stream.WriteAsync("POST /KdcProxy HTTP/1.1\r\nContent-Length: 4000000\r\n\r\n"u8.ToArray());
            await stream.WriteAsync(new byte[4_000_000]).AsTask()
                .ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }

    /// <summary>A connection, whose second end has a small buffer for what it receives.</summary>
    private static async Task<(NetworkStream First, NetworkStream Second)> ConnectAsync()
    {
        using var listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        listener.ReceiveBufferSize = 8 * 1024;
        listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        listener.Listen(1);
        var first = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        var connecting = first.ConnectAsync(listener.LocalEndPoint!);
        var second = await listener.AcceptAsync();
        await connecting;
        second.ReceiveBufferSize = 8 * 1024;
        return (new NetworkStream(first, ownsSocket: true), new NetworkStream(second, ownsSocket: true));
    }

    /// <summary>
    /// Checks again when the machine, or its loopback, stood still so long that a side was right to give the other up.
    /// </summary>
    private async Task UnlessStalledAsync(Func<Task> check)
    {
        for (var attempt = 1; ; attempt++)
        {
            Volatile.Write(ref _longestStall, 0);
            try
            {
                await check();
                return;
            }
            catch (Exception) when (attempt < 3
                && Volatile.Read(ref _longestStall) > LastWrites.Patience.TotalMilliseconds * 0.8)
            {
            }
        }
    }

    /// <summary>What a stream receives until its end, or until it fails: read late, and slowly.</summary>
    private async Task<List<LdapMessage>> ReadSlowlyAsync(Stream stream)
    {
        var (received, buffer) = (new ReceiveBuffer(), new byte[32 * 1024]);

        // For a side that hangs. One that is only slow is not to end the connection before the other does.
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        var last = Stopwatch.GetTimestamp();
        await Task.Delay(300);
        try
        {
            while (await stream.ReadAsync(buffer, timeout.Token) is > 0 and var count)
            {
                received.Append(buffer.AsSpan(0, count));
                Moved();
                await Task.Delay(1);
            }
        }
        catch (IOException)
        {
            // The connection was reset: the count tells.
        }

        Moved();

        var messages = new List<LdapMessage>();
        while (LdapMessage.TryGetLength(received.Span, out var length) && received.Count >= length)
        {
            messages.Add(LdapMessage.Decode(received.Span[..(int)length]));
            received.Consume((int)length);
        }

        return messages;

        void Moved()
        {
            var stall = (long)Stopwatch.GetElapsedTime(last).TotalMilliseconds;
            last = Stopwatch.GetTimestamp();
            InterlockedMax(ref _longestStall, stall);
        }
    }

    private static void InterlockedMax(ref long location, long value)
    {
        for (var now = Volatile.Read(ref location); value > now;)
        {
            var before = Interlocked.CompareExchange(ref location, value, now);
            if (before == now)
            {
                return;
            }

            now = before;
        }
    }

    private static async Task<Stream> SecureAsync(Stream stream, bool isTls)
    {
        if (!isTls)
        {
            return stream;
        }

        var tls = new SslStream(stream, false, (_, _, _, _) => true);
        await tls.AuthenticateAsClientAsync("localhost");
        return tls;
    }

    /// <summary>A client that sends a request again and again, until the connection ends. Returns what it got.</summary>
    private async Task<List<LdapMessage>> AskAsync(
        Stream connection, bool isTls, ProtocolOp? request, Func<Stream, Task>? write = null)
    {
        await using var stream = await SecureAsync(connection, isTls);
        var writing = (write ?? (to => SendAsync(to, request!)))(stream);
        var received = await ReadSlowlyAsync(stream);
        await stream.DisposeAsync();
        await writing.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        return received;
    }

    private static async Task SendAsync(Stream stream, ProtocolOp operation)
    {
        for (var id = 1; ; id++)
        {
            await stream.WriteAsync(new LdapMessage(id, operation).Encode());
            if (id % 64 == 0)
            {
                await Task.Delay(1);
            }
        }
    }

    private static LdapClientOptions Options(bool isTls) => new()
    {
        ServerName = "localhost",
        Tls = isTls ? LdapTlsMode.Ldaps : LdapTlsMode.None,
        TlsOptions = new LdapTlsOptions { TrustServerCertificate = true },
    };

    private LdapProxyOptions ProxyOptions() => new()
    {
        Upstream = Options(false),
        Certificate = _certificates.IssueServer(),
    };

    /// <summary>A server that sends this again and again, if anything, whatever it reads. Returns what it got.</summary>
    private async Task<List<LdapMessage>> ServeAsync(Stream connection, bool isTls, ProtocolOp? response)
    {
        if (isTls)
        {
            var tls = new SslStream(connection);
            await tls.AuthenticateAsServerAsync(
                new SslServerAuthenticationOptions { ServerCertificateContext = _certificates.IssueServer() });
            connection = tls;
        }

        await using (connection)
        {
            var writing = response is null ? Task.CompletedTask : SendAsync(connection, response);
            var received = await ReadSlowlyAsync(connection);
            await connection.DisposeAsync();
            await writing.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            return received;
        }
    }

    /// <summary>Refuses so many requests, then ends the connection.</summary>
    private sealed class Refusing(int count) : IMessageFilter
    {
        private int _left = count;

        public Verdict Filter(Direction direction, LdapMessage message) => message.ProtocolOp is not DelRequest
            ? Verdict.Forward
            : _left-- > 0 ? new Verdict.Deny(s_refusal) : Verdict.Disconnect;
    }
}
