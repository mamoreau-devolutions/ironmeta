using System.Net.Security;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Proxy;
using Devolutions.IronLdap.Server;
using Devolutions.IronLdap.Tests.Client;
using Devolutions.IronLdap.Tests.Server;
using Devolutions.IronMeta.Core;
using Xunit;
using static Devolutions.IronLdap.Tests.Server.TestServer;

namespace Devolutions.IronLdap.Tests.Proxy;

/// <summary>The proxy that relays the client's binds to the server.</summary>
public class RelayTests
{
    [Fact]
    public async Task FiltersMessages()
    {
        await using var server = Start(null, TestProxy.Directory());
        var filter = new RecordingFilter();
        await using var proxy = TestProxy.Relay(new LdapProxyOptions { Upstream = server.Options() }, filter);
        var options = server.Options(Simple) with { Port = proxy.Port };
        await using var client = await LdapClient.ConnectAsync(options);
        await filter.CheckAsync(client);

        // The delete never reached the server.
        Assert.NotNull(server.Entry($"CN=Public,{Base}"));

        // Without a certificate, no StartTLS.
        await LdapClient.ConnectAsync(options with { Tls = LdapTlsMode.StartTls })
            .AssertFailsAsync(ResultCode.Unavailable);
    }

    /// <summary>
    /// StartTLS forwarded to a plain server; answered by the proxy in front of a server reached over TLS; and LDAPS.
    /// </summary>
    [Fact]
    public async Task TlsAtTheProxy()
    {
        using var certificates = new Certificates();
        await using var server = Start(
            new LdapServerOptions { Certificate = certificates.IssueServer() },
            TestProxy.Directory());
        var ldaps = server.Listen(isLdaps: true);
        var tlsOptions = new LdapTlsOptions { CertificateAuthorities = [certificates.Authority] };
        foreach (var (upstream, port, tls) in new[]
        {
            (LdapTlsMode.None, server.Port, LdapTlsMode.StartTls),
            (LdapTlsMode.Ldaps, ldaps, LdapTlsMode.StartTls),
            (LdapTlsMode.StartTls, server.Port, LdapTlsMode.StartTls),
            (LdapTlsMode.StartTls, server.Port, LdapTlsMode.Ldaps),
        })
        {
            var to = server.Options() with
            {
                ServerName = "localhost",
                Host = "127.0.0.1",
                Port = port,
                Tls = upstream,
                TlsOptions = tlsOptions,
            };
            var filter = new RecordingFilter();
            await using var proxy = TestProxy.Relay(
                new LdapProxyOptions { Upstream = to, Certificate = certificates.IssueServer() },
                filter);
            await using var client = await LdapClient.ConnectAsync(to with
            {
                Port = tls == LdapTlsMode.Ldaps ? proxy.Listen(isLdaps: true) : proxy.Port,
                Tls = tls,
                Authentication = Simple,
            });
            Assert.True(client.IsTls);
            await filter.CheckAsync(client);
        }
    }

    /// <summary>The one test of the client, the proxy and the server on real sockets.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task OverTcp(bool terminates)
    {
        using var certificates = new Certificates();
        await using var server = Start(
            new LdapServerOptions { Certificate = certificates.IssueServer() },
            TestProxy.Directory());
        var to = server.Options() with
        {
            ServerName = "localhost",
            Host = "127.0.0.1",
            Tls = LdapTlsMode.StartTls,
            TlsOptions = new LdapTlsOptions { CertificateAuthorities = [certificates.Authority] },
            Connector = TcpStreamConnector.Instance,
        };
        var options = new LdapProxyOptions
        {
            Upstream = to with { Authentication = terminates ? Simple : null },
            Certificate = certificates.IssueServer(),
        };
        var filter = new RecordingFilter();
        await using var proxy = terminates ? TestProxy.Terminate(options, filter) : TestProxy.Relay(options, filter);
        await using var client = await LdapClient.ConnectAsync(to with
        {
            Port = proxy.Port,
            Authentication = terminates ? TestProxy.Token() : Simple,
        });
        await filter.CheckAsync(client);
    }

    [Fact]
    public async Task SaslLayerHidesTheMessages()
    {
        await using var server = Start();
        foreach (var authentication in new[] { Ntlm(), LdapAuthentication.Sicily(Credentials()) })
        {
            var filter = new RecordingFilter();
            await using var proxy = TestProxy.Relay(new LdapProxyOptions { Upstream = server.Options() }, filter);
            await using var client = await LdapClient.ConnectAsync(
                server.Options(authentication) with { Port = proxy.Port });
            Assert.True(client.HasSaslLayer);
            Assert.Equal($"dn:{Admin}", await client.WhoAmIAsync());

            // It saw the bind, then nothing.
            Assert.Equal("BindResponse", filter.Seen[^1]);
            Assert.DoesNotContain("ExtendedRequest", filter.Seen);
        }

        await using var strict = TestProxy.Relay(
            new LdapProxyOptions { Upstream = server.Options(), AllowSaslLayer = false });
        await using var refused = await LdapClient.ConnectAsync(
            server.Options(Ntlm()) with { Port = strict.Port });
        await Assert.ThrowsAsync<LdapConnectionClosedException>(() => refused.WhoAmIAsync());
    }

    /// <summary>
    /// A client on TLS binds to the proxy's certificate: a server that checks channel bindings refuses it, unless it
    /// leaves the binding out.
    /// </summary>
    [Fact]
    public async Task ChannelBindingsEndAtTheProxy()
    {
        using var certificates = new Certificates();
        await using var server = Start(new LdapServerOptions { Certificate = certificates.IssueServer() });
        var upstream = server.Options() with
        {
            ServerName = "localhost",
            Host = "127.0.0.1",
            Tls = LdapTlsMode.StartTls,
            TlsOptions = new LdapTlsOptions { CertificateAuthorities = [certificates.Authority] },
        };
        await using var proxy = TestProxy.Relay(
            new LdapProxyOptions { Upstream = upstream, Certificate = certificates.IssueServer() });
        foreach (var authentication in new[] { Ntlm(), LdapAuthentication.Sicily(Credentials()) })
        {
            var options = upstream with { Port = proxy.Port, Authentication = authentication };
            var error = await Assert.ThrowsAsync<LdapResultException>(() => LdapClient.ConnectAsync(options));
            Assert.Contains("data 80090346", error.Result.DiagnosticMessage, StringComparison.Ordinal);
            await using var client = await LdapClient.ConnectAsync(options with { ChannelBinding = false });
            Assert.Equal($"dn:{Admin}", await client.WhoAmIAsync());
        }
    }

    /// <summary>
    /// A server that reads no more requests until its responses are taken, and a client that sends many before it
    /// reads: the proxy takes the responses while the requests wait.
    /// </summary>
    [Fact]
    public async Task LargeRequestsAndResponsesCross()
    {
        var (client, clientEnd) = Duplex.Create(4096);
        var (serverEnd, server) = Duplex.Create(4096);
        var proxy = new LdapProxy(new LdapProxyOptions { Upstream = new() { ServerName = "dc.example.com" } })
            .RelayAsync(clientEnd, new ConnectedStream(serverEnd));
        var value = new byte[8 * 1024 * 1024];
        var request = new AddRequest(Base, [new PartialAttribute("jpegPhoto", [value])]);
        var response = new AddResponse(new LdapResult(ResultCode.Success, new string('x', value.Length)));
        var (up, down) = (new ScriptedServer(client), new ScriptedServer(server));
        var receiving = up.ReceiveAsync();
        await Task.WhenAll(up.SendAsync(1, request).AsTask(), down.SendAsync(1, response).AsTask())
            .WaitAsync(ScriptedServer.Patience * 2);
        Assert.IsType<AddRequest>((await down.ReceiveAsync()).ProtocolOp);
        Assert.IsType<AddResponse>((await receiving).ProtocolOp);
        await client.DisposeAsync();
        await proxy.WaitAsync(ScriptedServer.Patience);
    }

    /// <summary>
    /// A client that sends requests the proxy refuses, and does not read the refusals, is read no more: the proxy does
    /// not hold any number of them.
    /// </summary>
    [Fact]
    public async Task RefusalsNotRead()
    {
        var (client, clientEnd) = Duplex.Create(4096);
        var (serverEnd, server) = Duplex.Create(4096);
        var proxy = new LdapProxy(new LdapProxyOptions { Upstream = new() { ServerName = "dc.example.com" } })
            .RelayAsync(clientEnd, new ConnectedStream(serverEnd), new RecordingFilter());
        var request = new ScriptedServer(client).Encode(1, new DelRequest("CN=x"));
        byte[] many = [.. Enumerable.Repeat(request, 1000).SelectMany(bytes => bytes)];
        var sent = 0;
        var sending = Task.Run(async () =>
        {
            for (; sent < 200; Interlocked.Increment(ref sent))
            {
                await client.WriteAsync(many);
            }
        });
        for (var before = -1; before != Volatile.Read(ref sent);)
        {
            before = Volatile.Read(ref sent);
            await Task.Delay(500);
        }

        Assert.InRange(sent, 1, 100);

        // It goes on once the client reads.
        var peer = new ScriptedServer(client);
        for (var i = 0; i < 200 * 1000; i++)
        {
            Assert.IsType<DelResponse>((await peer.ReceiveAsync()).ProtocolOp);
        }

        await sending.WaitAsync(ScriptedServer.Patience);
        await server.DisposeAsync();
        await proxy.WaitAsync(ScriptedServer.Patience);
    }

    /// <summary>One side closes its connection, and the other does not take what is left for it: the relay ends.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task EndsWithAPeerThatDoesNotRead(bool isServer)
    {
        var (client, clientEnd) = Duplex.Create(4096);
        var (serverEnd, server) = Duplex.Create(4096);
        var proxy = new LdapProxy(new LdapProxyOptions { Upstream = new() { ServerName = "dc.example.com" } })
            .RelayAsync(clientEnd, new ConnectedStream(serverEnd));
        var value = new PartialAttribute("jpegPhoto", [new byte[64 * 1024]]);
        if (isServer)
        {
            await new ScriptedServer(client).SendAsync(1, new AddRequest(Base, [value]));
            await client.DisposeAsync();
        }
        else
        {
            await new ScriptedServer(server).SendAsync(1, new SearchResultEntry(Base, [value]));
            await server.DisposeAsync();
        }

        await Assert.ThrowsAsync<TimeoutException>(() => proxy.WaitAsync(ScriptedServer.Patience));
        Assert.True(proxy.IsCompleted, "the relay goes on");
    }

    /// <summary>
    /// What came before a message that the relay cannot read still gets to the other side, also from the same read.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SendsWhatCameBeforeAnUnreadableMessage(bool isServer)
    {
        var (client, clientEnd) = Duplex.Create();
        var (serverEnd, server) = Duplex.Create();
        var proxy = new LdapProxy(new LdapProxyOptions { Upstream = new() { ServerName = "dc.example.com" } })
            .RelayAsync(clientEnd, new ConnectedStream(serverEnd));
        var (from, to) = isServer ? (server, client) : (client, server);
        await from.WriteAsync((byte[])[.. new LdapMessage(1, new DelRequest(Base)).Encode(), 4, 0]);
        Assert.Equal(1, await new ScriptedServer(to).ReceiveAsync<DelRequest>());
        await to.DisposeAsync();
        await from.DisposeAsync();
        await Assert.ThrowsAsync<LdapFormatException>(() => proxy.WaitAsync(ScriptedServer.Patience));
    }

    /// <summary>
    /// A side that leaves is found out by a write to it: what it sent last still gets to the other, however slowly that
    /// one reads.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SendsWhatCameBeforeAFailedWrite(bool isServer)
    {
        const int Count = 100;
        var (near, nearEnd) = Duplex.Create(4096);
        var (farEnd, far) = Duplex.Create(1024 * 1024);
        var value = new PartialAttribute("jpegPhoto", [new byte[4000]]);
        for (var id = 1; id <= Count; id++)
        {
            await new ScriptedServer(far).SendAsync(id, new AddRequest(Base, [value]));
        }

        await far.DisposeAsync();
        var receiver = new ScriptedServer(near);
        await receiver.SendAsync(200, new DelRequest(Base));
        var deaf = new Deaf(farEnd);
        var proxy = new LdapProxy(new LdapProxyOptions { Upstream = new() { ServerName = "dc.example.com" } })
            .RelayAsync(isServer ? nearEnd : deaf, new ConnectedStream(isServer ? deaf : nearEnd));
        for (var id = 1; id <= Count; id++)
        {
            Assert.Equal(id, await receiver.ReceiveAsync<AddRequest>());
        }

        await near.DisposeAsync();
        await Assert.ThrowsAsync<IOException>(() => proxy.WaitAsync(ScriptedServer.Patience));
    }

    /// <summary>What a side sent before its connection was reset still reaches the other, however slowly it reads.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SendsWhatCameBeforeAReset(bool isServer)
    {
        var (client, clientEnd) = Duplex.Create(4096, endsWithAReset: true);
        var (serverEnd, server) = Duplex.Create(4096, endsWithAReset: true);
        var proxy = new LdapProxy(new LdapProxyOptions { Upstream = new() { ServerName = "dc.example.com" } })
            .RelayAsync(clientEnd, new ConnectedStream(serverEnd));
        var value = new PartialAttribute("jpegPhoto", [new byte[64 * 1024]]);
        var (from, to) = isServer ? (server, client) : (client, server);
        await new ScriptedServer(from).SendAsync(1, new AddRequest(Base, [value]));
        await from.DisposeAsync();

        // The relay has seen the reset by then.
        await Task.Delay(200);
        Assert.Equal(1, await new ScriptedServer(to).ReceiveAsync<AddRequest>());
        await Assert.ThrowsAsync<IOException>(() => proxy.WaitAsync(ScriptedServer.Patience));
    }

    /// <summary>The TLS handshake must end in time.</summary>
    [Fact]
    public async Task HandshakeTimeout()
    {
        using var certificates = new Certificates();
        var options = new LdapProxyOptions
        {
            Upstream = new() { ServerName = "localhost" },
            Certificate = certificates.IssueServer(),
            InitialReceiveTimeout = TimeSpan.FromMilliseconds(300),
        };
        foreach (var terminates in new[] { false, true })
        {
            var (client, end) = Duplex.Create();
            var proxy = new LdapProxy(options);
            var serving = terminates
                ? proxy.TerminateAsync(end, new Authenticator(), null, isLdaps: true)
                : proxy.RelayAsync(end, null, isLdaps: true);
            await Assert.ThrowsAsync<TimeoutException>(() => serving.WaitAsync(ScriptedServer.Patience));
            await client.DisposeAsync();
        }
    }

    /// <summary>
    /// What a client sends in clear behind its StartTLS request does not pass for something TLS carried.
    /// </summary>
    [Fact]
    public async Task ClearRequestsAfterStartTls()
    {
        using var certificates = new Certificates();
        await using var server = Start(new LdapServerOptions { Certificate = certificates.IssueServer() });
        foreach (var terminates in new[] { false, true })
        {
            var proxy = new LdapProxy(
                new LdapProxyOptions { Upstream = server.Options(), Certificate = certificates.IssueServer() });
            var (client, end) = Duplex.Create();
            var peer = new ScriptedServer(client);
            await client.WriteAsync(
                (byte[])[.. peer.Encode(1, ExtendedRequest.StartTls()), .. peer.Encode(2, ExtendedRequest.WhoAmI())]);
            var serving = terminates
                ? proxy.TerminateAsync(end, new Authenticator())
                : proxy.RelayAsync(end);
            await Assert.ThrowsAsync<LdapProtocolException>(() => serving.WaitAsync(ScriptedServer.Patience));
        }
    }

    /// <summary>A connection that takes nothing more.</summary>
    private sealed class Deaf(Stream inner) : DelegatingStream(inner)
    {
        public override ValueTask WriteAsync(
            ReadOnlyMemory<byte> buffer,
            CancellationToken cancellationToken = default) => throw new IOException("broken pipe");
    }
}
