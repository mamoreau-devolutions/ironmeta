using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Proxy;
using Devolutions.IronLdap.Server;
using Devolutions.IronLdap.Tests.Client;
using Devolutions.IronLdap.Tests.Server;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Xunit;
using static Devolutions.IronLdap.Tests.Proxy.TestProxy;
using static Devolutions.IronLdap.Tests.Server.TestServer;

namespace Devolutions.IronLdap.Tests.Proxy;

/// <summary>The proxy that ends the client's binds, and binds to the server with other credentials.</summary>
public sealed class TerminateTests : IDisposable
{
    private static readonly NetworkCredential[] Accounts =
    [
        .. new[] { "operator", "viewer", "intruder", "barred" }
            .Select(name => new NetworkCredential(name, $"{name}-secret", "GATEWAY")),
    ];

    private readonly Certificates _certificates = new();

    public void Dispose() => _certificates.Dispose();

    [Fact]
    public void AccountsNeedAContextFactory() => Assert.Throws<ArgumentException>(() => new LdapProxy(
        new LdapProxyOptions { Upstream = new() { ServerName = "none" }, ClientAccounts = Accounts }));

    [Fact]
    public async Task CredentialInjection()
    {
        await using var server = Start(null, TestProxy.Directory());
        var filter = new RecordingFilter();
        await using var proxy = Terminate(Options(server, Ntlm()), filter);
        foreach (var tls in new[] { LdapTlsMode.None, LdapTlsMode.StartTls })
        {
            await using var client = await ConnectAsync(proxy.Port, tls, Token());
            Assert.False(client.HasSaslLayer);

            // The server sees the proxy's identity, and the filter every message, sealed further on or not.
            await filter.CheckAsync(client);
        }

        await ConnectAsync(proxy.Port, LdapTlsMode.None, Token("wrong"))
            .AssertFailsAsync(ResultCode.InvalidCredentials);
        await ConnectAsync(proxy.Port, LdapTlsMode.None, Ntlm()).AssertFailsAsync(ResultCode.AuthMethodNotSupported);

        // Before a bind, only the rootDSE.
        await using var anonymous = await ConnectAsync(proxy.Port, LdapTlsMode.None, null);
        await anonymous.ReadRootDseAsync();
        await anonymous.FindAsync(Base, SearchScope.WholeSubtree, "(objectClass=*)")
            .AssertFailsAsync(ResultCode.OperationsError);
    }

    /// <summary>Over connections that the caller opened on both sides, as a gateway does.</summary>
    [Fact]
    public async Task GivenStreams()
    {
        await using var server = Start(
            new LdapServerOptions { Certificate = _certificates.IssueServer() },
            TestProxy.Directory());
        var ldaps = server.Listen(isLdaps: true);
        foreach (var (port, tls) in new[]
        {
            (server.Port, LdapTlsMode.None),
            (server.Port, LdapTlsMode.StartTls),
            (ldaps, LdapTlsMode.Ldaps),
        })
        {
            var filter = new RecordingFilter();
            var (client, serving) = await StartAsync(port, tls, filter);
            await using (var bound = await LdapClient.ConnectAsync(client, Options(0, LdapTlsMode.None, Token())))
            {
                await filter.CheckAsync(bound);
            }

            await serving.WaitAsync(ScriptedServer.Patience);
        }

        var (refused, _) = await StartAsync(server.Port, LdapTlsMode.None, null);
        await LdapClient.ConnectAsync(refused, Options(0, LdapTlsMode.None, Token("wrong")))
            .AssertFailsAsync(ResultCode.InvalidCredentials);

        async Task<(ConnectedStream Client, Task Serving)> StartAsync(int port, LdapTlsMode tls, IMessageFilter? filter)
        {
            var proxy = new LdapProxy(new LdapProxyOptions { Upstream = Options(port, tls, Ntlm()) });
            var upstream = await TcpStreamConnector.Instance.ConnectAsync("127.0.0.1", port);
            var (client, end) = Duplex.Create(16 * 1024);
            return (new ConnectedStream(client), proxy.TerminateAsync(end, upstream, new Authenticator(), filter));
        }
    }

    /// <summary>Clients that bind to the proxy with NTLM, and seal their connection to it.</summary>
    [Fact]
    public async Task ClientNtlm()
    {
        await using var server = Start(null, TestProxy.Directory());
        var filter = new RecordingFilter();
        await using var proxy = Terminate(
            WithAccounts(Options(server, Ntlm())),
            filter);
        foreach (var authenticate in new[] { LdapAuthentication.Sasl, LdapAuthentication.Sicily })
        {
            await using var client = await ConnectAsync(
                proxy.Port,
                LdapTlsMode.None,
                authenticate(Account("operator")));
            Assert.True(client.HasSaslLayer);
            await filter.CheckAsync(client);
            await ConnectAsync(proxy.Port, LdapTlsMode.None, authenticate(Account("operator", "wrong")))
                .AssertFailsAsync(ResultCode.InvalidCredentials);
        }
    }

    /// <summary>
    /// A simple bind without a password authenticates nobody (RFC 4513 section 5.1.2), whatever the authenticator says.
    /// </summary>
    [Fact]
    public async Task BindsWithoutPassword()
    {
        await using var server = Start();
        await using var proxy = Terminate(Options(server, Simple), null, new Everyone());
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, proxy.Port);
        var peer = new ScriptedServer(tcp.GetStream());
        foreach (var (name, password, code, identity) in new[]
        {
            ("", "", ResultCode.Success, null),
            (Gateway, "", ResultCode.UnwillingToPerform, null),
            (Gateway, "x", ResultCode.Success, $"dn:{Admin}"),
            ("", "", ResultCode.Success, null),
        })
        {
            await peer.SendAsync(1, BindRequest.Simple(name, password));
            Assert.Equal(code, ((BindResponse)(await peer.ReceiveAsync()).ProtocolOp).Result.ResultCode);
            await peer.SendAsync(2, ExtendedRequest.WhoAmI());
            var response = (ExtendedResponse)(await peer.ReceiveAsync()).ProtocolOp;
            Assert.Equal(
                identity is null ? ResultCode.OperationsError : ResultCode.Success,
                response.Result.ResultCode);
            Assert.True(identity is null || response.DecodeWhoAmI() == identity);
        }
    }

    /// <summary>
    /// A client that sends no first request, or stays idle, is closed, not before the limit; one that works stays.
    /// </summary>
    [Fact]
    public async Task Timeouts()
    {
        await using var server = Start();
        var (first, idle) = (TimeSpan.FromSeconds(0.7), TimeSpan.FromSeconds(3));
        await using var proxy = Terminate(Options(server, Simple) with
        {
            InitialReceiveTimeout = first,
            MaxIdleTime = idle,
        });
        var clock = System.Diagnostics.Stopwatch.StartNew();
        using var silent = new TcpClient();
        await silent.ConnectAsync(IPAddress.Loopback, proxy.Port);
        Assert.Equal(0, await silent.GetStream().ReadAsync(new byte[1]).AsTask().WaitAsync(ScriptedServer.Patience));
        Assert.True(clock.Elapsed >= first - TimeSpan.FromMilliseconds(100), $"closed after {clock.Elapsed}");

        await using var client = await ConnectAsync(proxy.Port, LdapTlsMode.None, Token());
        for (var i = 0; i < 6; i++)
        {
            await Task.Delay(600);
            await client.WhoAmIAsync();
        }

        clock.Restart();
        while (!client.IsClosed)
        {
            Assert.True(clock.Elapsed < ScriptedServer.Patience, "an idle client stays connected");
            await Task.Delay(20);
        }

        Assert.True(clock.Elapsed >= idle - TimeSpan.FromMilliseconds(100), $"closed after {clock.Elapsed}");
    }

    [Fact]
    public async Task ConnectsOnFirstNeed()
    {
        await using var server = Start();
        await using var forwarder = new Forwarder(server.Port);
        var options = Options(server, Simple);
        await using var proxy = Terminate(
            options with { Upstream = options.Upstream with { Port = forwarder.Port } });
        await ConnectAsync(proxy.Port, LdapTlsMode.None, Token("wrong"))
            .AssertFailsAsync(ResultCode.InvalidCredentials);
        Assert.Equal(0, forwarder.Connections);

        // For the rootDSE, then bound by the client's bind.
        await using var client = await ConnectAsync(proxy.Port, LdapTlsMode.None, null);
        await client.ReadRootDseAsync();
        Assert.Equal(1, forwarder.Connections);
        await client.BindAsync(Token());
        Assert.Equal($"dn:{Admin}", await client.WhoAmIAsync());
        Assert.Equal(1, forwarder.Connections);

        // Bound from the start.
        await using var other = await ConnectAsync(proxy.Port, LdapTlsMode.None, Token());
        Assert.Equal(2, forwarder.Connections);
        Assert.Equal($"dn:{Admin}", await other.WhoAmIAsync());

        // A server out of reach.
        using var closed = new TcpListener(IPAddress.Loopback, 0);
        closed.Start();
        var port = ((IPEndPoint)closed.LocalEndpoint).Port;
        closed.Stop();
        await using var unreachable = Terminate(options with { Upstream = options.Upstream with { Port = port } });
        await ConnectAsync(unreachable.Port, LdapTlsMode.None, Token()).AssertFailsAsync(ResultCode.Unavailable);
    }

    /// <summary>
    /// Servers close idle connections: the proxy opens another for the next request, or bind. When the caller gave the
    /// connection, there is no other.
    /// </summary>
    [Fact]
    public async Task AfterTheServerClosed()
    {
        await using var server = Start();
        var connector = new CuttingConnector(server);
        await using (var client = await ConnectAsync(connector, Token()))
        {
            for (var i = 0; i < 2; i++)
            {
                Assert.Equal($"dn:{Admin}", await client.WhoAmIAsync());
                await connector.CutAsync();
            }

            await client.BindAsync(Token());
            Assert.Equal(3, connector.Connections);
            Assert.Equal($"dn:{Admin}", await client.WhoAmIAsync());
            Assert.Equal(3, connector.Connections);
        }

        await using var given = await ConnectAsync(connector, Token(), isGiven: true);
        Assert.Equal($"dn:{Admin}", await given.WhoAmIAsync());
        await connector.CutAsync();
        await given.WhoAmIAsync().AssertFailsAsync(ResultCode.Unavailable);
        await given.BindAsync(Token()).AssertFailsAsync(ResultCode.Unavailable);
        Assert.Equal(4, connector.Connections);
    }

    /// <summary>
    /// The proxy learns that the server closed the connection only as it uses it. A bind of its own goes to a new one; a
    /// request fails, once, since the server may have run it.
    /// </summary>
    [Fact]
    public async Task BeforeTheProxyKnowsThatTheServerClosed()
    {
        await using var server = Start();
        var connector = new CuttingConnector(server);
        await using var client = await ConnectAsync(connector, null);
        await client.ReadRootDseAsync();
        connector.CutUnnoticed();
        await client.BindAsync(Token());
        Assert.Equal(2, connector.Connections);
        Assert.Equal($"dn:{Admin}", await client.WhoAmIAsync());

        connector.CutUnnoticed();
        await client.WhoAmIAsync().AssertFailsAsync(ResultCode.Unavailable);
        Assert.Equal(2, connector.Connections);
        Assert.Equal($"dn:{Admin}", await client.WhoAmIAsync());
        Assert.Equal(3, connector.Connections);

        // There is no other connection than the given one.
        await using var given = await ConnectAsync(connector, null, isGiven: true);
        await given.ReadRootDseAsync();
        connector.CutUnnoticed();
        await given.BindAsync(Token()).AssertFailsAsync(ResultCode.Unavailable);
        Assert.Equal(4, connector.Connections);
    }

    /// <summary>
    /// The server closes the connection as a request comes: it fails when it may have reached the server, and never
    /// because the proxy found the connection closed too late.
    /// </summary>
    [Fact]
    public async Task AsTheServerCloses()
    {
        await using var server = Start();
        var connector = new CuttingConnector(server);
        var failures = new ConcurrentQueue<Exception>();
        await using var client = await ConnectAsync(connector, Token(), onFailure: failures.Enqueue);
        for (var i = 0; i < 5000; i++)
        {
            // On a new connection, which must work.
            Assert.Equal($"dn:{Admin}", await client.WhoAmIAsync());
            var spins = i % 100 * 20;
            var cutting = Task.Run(() =>
            {
                Thread.SpinWait(spins);
                return connector.CutAsync();
            });
            Assert.True(await client.WhoAmIAsync().CodeAsync() is var code
                && (code == ResultCode.Success || code == ResultCode.Unavailable));
            await cutting;
        }

        Assert.Empty(failures);
    }

    /// <summary>A client of a proxy whose connections to the server are those of the connector, all in memory.</summary>
    private async Task<LdapClient> ConnectAsync(
        CuttingConnector connector,
        LdapAuthentication? authentication,
        bool isGiven = false,
        Action<Exception>? onFailure = null)
    {
        var proxy = new LdapProxy(new LdapProxyOptions
        {
            Upstream = Options(0, LdapTlsMode.None, Simple) with { Connector = connector },
            OnFailure = onFailure,
        });
        var (stream, end) = Duplex.Create();
        _ = isGiven
            ? proxy.TerminateAsync(end, await connector.ConnectAsync("", 0), new Authenticator())
            : proxy.TerminateAsync(end, new Authenticator());
        return await LdapClient.ConnectAsync(
            new ConnectedStream(stream),
            Options(0, LdapTlsMode.None, authentication));
    }

    /// <summary>Requests past the limit wait their turn, and an abandon makes room.</summary>
    [Fact]
    public async Task RequestsInFlight()
    {
        await using var server = Start();
        await using var proxy = Terminate(Options(server, Simple) with { MaxRequestsInFlight = 2 });
        await using var client = await ConnectAsync(proxy.Port, LdapTlsMode.None, Token());
        var first = Watch(client);
        using var second = Watch(client);
        using var waiting = client.Send(ExtendedRequest.WhoAmI());
        waiting.Timeout = TimeSpan.FromMilliseconds(300);
        await Assert.ThrowsAsync<TimeoutException>(async () => await waiting.ReadAsync());

        // One that waits is dropped with its abandon.
        client.Send(ExtendedRequest.WhoAmI()).Dispose();
        first.Dispose();
        waiting.Timeout = ScriptedServer.Patience;
        Assert.IsType<ExtendedResponse>((await waiting.ReadAsync())!.ProtocolOp);
        for (var i = 0; i < 3; i++)
        {
            Assert.Equal($"dn:{Admin}", await client.WhoAmIAsync());
        }
    }

    /// <summary>
    /// A client is idle from the end of its last request: a bind that waits for the proxy's own connection for longer
    /// than the limit leaves it connected.
    /// </summary>
    [Fact]
    public async Task IdleAfterASlowBind()
    {
        await using var server = Start();
        await using var forwarder = new Forwarder(server.Port, TimeSpan.FromSeconds(2.5));
        var options = Options(server, Simple);
        await using var proxy = Terminate(options with
        {
            Upstream = options.Upstream with { Port = forwarder.Port },
            MaxIdleTime = TimeSpan.FromSeconds(1.5),
        });
        await using var client = await ConnectAsync(proxy.Port, LdapTlsMode.None, Token());
        Assert.Equal($"dn:{Admin}", await client.WhoAmIAsync());
    }

    /// <summary>
    /// The authenticator picks the credentials for the server by the client's identity, and the proxy binds again when
    /// the client binds as someone else.
    /// </summary>
    [Fact]
    public async Task ByIdentity()
    {
        await using var server = Start(null, TestProxy.Directory());
        var authenticator = new Authenticator();
        await using var proxy = Terminate(
            WithAccounts(Options(server, Simple)),
            null,
            authenticator);
        var ldaps = proxy.Listen(isLdaps: true);
        foreach (var (port, tls) in new[]
        {
            (proxy.Port, LdapTlsMode.None),
            (proxy.Port, LdapTlsMode.StartTls),
            (ldaps, LdapTlsMode.Ldaps),
        })
        {
            await using var client = await ConnectAsync(port, tls, LdapAuthentication.Sasl(Account("operator")));
            Assert.Equal(tls == LdapTlsMode.None, client.HasSaslLayer);
            Assert.Equal($"dn:{Admin}", await client.WhoAmIAsync());
            await client.BindAsync(LdapAuthentication.Sasl(Account("viewer")));
            Assert.Equal($"dn:{Reader}", await client.WhoAmIAsync());
            await client.BindAsync(Token());
            Assert.False(client.HasSaslLayer);
            Assert.Equal($"dn:{Admin}", await client.WhoAmIAsync());
        }

        // The same name and password in another domain is another account.
        var elsewhere = Account("operator", null, "OTHER");
        foreach (var (authentication, code) in new[]
        {
            (LdapAuthentication.Sasl(elsewhere), ResultCode.InvalidCredentials),
            (LdapAuthentication.Sicily(elsewhere), ResultCode.InvalidCredentials),
            (LdapAuthentication.Sasl(Account("barred")), ResultCode.UnwillingToPerform),
            (LdapAuthentication.Sasl(Account("intruder")), ResultCode.InsufficientAccessRights),
        })
        {
            await ConnectAsync(proxy.Port, LdapTlsMode.None, authentication).AssertFailsAsync(code);
        }

        ClientIdentity[] round = [Identity("operator"), Identity("viewer"), new(default, Gateway)];
        Assert.Equal([.. round, .. round, .. round, Identity("intruder")], authenticator.Identities);

        static ClientIdentity Identity(string name) => new(ClientAuthenticationMethod.Ntlm, name, "GATEWAY");
    }

    /// <summary>The authenticator, not only the password, tells the domains apart.</summary>
    [Fact]
    public async Task AccountsWithoutDomain()
    {
        await using var server = Start();
        await using var proxy = Terminate(Options(server, Simple) with
        {
            ClientAccounts = [new NetworkCredential("operator", "operator-secret")],
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
        });
        await (await ConnectAsync(proxy.Port, LdapTlsMode.None, LdapAuthentication.Sasl(Account("operator"))))
            .DisposeAsync();
        await ConnectAsync(proxy.Port, LdapTlsMode.None, LdapAuthentication.Sasl(Account("operator", null, "OTHER")))
            .AssertFailsAsync(ResultCode.InvalidCredentials);
    }

    /// <summary>
    /// A binding for another certificate is refused, a missing one only when bindings are required, and nothing is
    /// checked without TLS.
    /// </summary>
    [Theory]
    [InlineData(LdapTlsMode.StartTls)]
    [InlineData(LdapTlsMode.Ldaps)]
    public async Task ChannelBindings(LdapTlsMode tls)
    {
        await using var server = Start();
        using var other = _certificates.Issue("other");
        foreach (var (check, certificate, withBinding, withoutBinding) in new[]
        {
            (ChannelBindingCheck.Always, null, true, false),
            (ChannelBindingCheck.WhenSupported, null, true, true),
            (ChannelBindingCheck.WhenSupported, other, false, true),
            (ChannelBindingCheck.Never, other, true, true),
        })
        {
            await using var proxy = Terminate(Options(server, Simple) with
            {
                ClientAccounts = Accounts,
                SecurityContextFactory = SspiSecurityContextFactory.Instance,
                ClientChannelBinding = check,
                ClientTlsCertificate = certificate,
            });
            var port = tls == LdapTlsMode.Ldaps ? proxy.Listen(isLdaps: true) : proxy.Port;
            await CheckBindingAsync(port, tls, true, withBinding);
            await CheckBindingAsync(port, tls, false, withoutBinding);
            await CheckBindingAsync(proxy.Port, LdapTlsMode.None, false, true);
        }
    }

    /// <summary>
    /// A client whose TLS the caller ended: its binds are checked against the certificate it saw, and StartTLS is
    /// refused. When that certificate is not known, required bindings fail.
    /// </summary>
    [Fact]
    public async Task BehindTheCallersTls()
    {
        await using var server = Start();
        var certificate = _certificates.IssueServer();
        foreach (var (check, isKnown, withBinding, withoutBinding) in new[]
        {
            (ChannelBindingCheck.Always, true, true, false),
            (ChannelBindingCheck.Always, false, false, false),
            (ChannelBindingCheck.WhenSupported, false, true, true),
        })
        {
            var proxy = new LdapProxy(Options(server, Simple) with
            {
                ClientAccounts = Accounts,
                SecurityContextFactory = SspiSecurityContextFactory.Instance,
                ClientChannelBinding = check,
                ClientTransportIsTls = true,
                ClientTlsCertificate = isKnown ? certificate.TargetCertificate : null,
            });
            using var stop = new CancellationTokenSource();
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var serving = proxy.ListenAsync(listener, ServeAsync, stop.Token);
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;
            await CheckBindingAsync(port, LdapTlsMode.Ldaps, true, withBinding);
            await CheckBindingAsync(port, LdapTlsMode.Ldaps, false, withoutBinding);

            using var tcp = new TcpClient();
            await tcp.ConnectAsync(IPAddress.Loopback, port);
            await using var tls = new SslStream(tcp.GetStream(), false, (_, _, _, _) => true);
            await tls.AuthenticateAsClientAsync("localhost");
            var peer = new ScriptedServer(tls);
            await peer.SendAsync(1, ExtendedRequest.StartTls());
            var response = (ExtendedResponse)(await peer.ReceiveAsync()).ProtocolOp;
            Assert.Equal(ResultCode.OperationsError, response.Result.ResultCode);
            await stop.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => serving);

            async Task ServeAsync(Stream stream, CancellationToken token)
            {
                await using var tls = new SslStream(stream);
                await tls.AuthenticateAsServerAsync(
                    new SslServerAuthenticationOptions { ServerCertificateContext = certificate },
                    token);

                // The proxy sees a plain stream.
                var (end, proxied) = Duplex.Create();
                await using (end)
                {
                    var copying = Task.WhenAny(tls.CopyToAsync(end, token), end.CopyToAsync(tls, token));
                    var running = proxy.TerminateAsync(proxied, new Everyone(), cancellationToken: token);
                    await Task.WhenAny(copying, running);
                }
            }
        }
    }

    [Theory]
    [InlineData(LdapTlsMode.StartTls)]
    [InlineData(LdapTlsMode.Ldaps)]
    public async Task ByCertificate(LdapTlsMode tls)
    {
        using var clients = new Certificates();
        using var certificate = clients.Issue("client");
        using var untrusted = _certificates.Issue("client");
        await using var server = Start(null, TestProxy.Directory());
        var authenticator = new Authenticator();
        await using var proxy = Terminate(
            Options(server, Simple) with { ClientCertificateAuthorities = [clients.Authority] },
            null,
            authenticator);
        var port = tls == LdapTlsMode.Ldaps ? proxy.Listen(isLdaps: true) : proxy.Port;
        foreach (var (id, user) in new[] { (null, Admin), ("u:viewer", Reader) })
        {
            await using var client = await BindAsync(id, certificate);
            Assert.Equal($"dn:{user}", await client.WhoAmIAsync());
        }

        await BindAsync("u:root", certificate).AssertFailsAsync(ResultCode.InsufficientAccessRights);
        Assert.Contains(
            new ClientIdentity(ClientAuthenticationMethod.Certificate, "viewer"),
            authenticator.Identities);

        // From an authority that the proxy does not trust.
        await Assert.ThrowsAnyAsync<Exception>(() => BindAsync(null, untrusted));

        // Without one, which the client would refuse itself.
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, proxy.Port);
        var peer = new ScriptedServer(tcp.GetStream());
        await peer.SendAsync(1, BindRequest.Sasl(MechanismNames.External, null));
        Assert.Equal(
            ResultCode.InappropriateAuthentication,
            ((BindResponse)(await peer.ReceiveAsync()).ProtocolOp).Result.ResultCode);

        Task<LdapClient> BindAsync(string? id, X509Certificate2 with)
        {
            var options = Options(port, tls, LdapAuthentication.External(id));
            return LdapClient.ConnectAsync(
                options with { TlsOptions = options.TlsOptions with { ClientCertificate = with } });
        }
    }

    /// <summary>
    /// An NTLM exchange started by Sicily is not finished by another mechanism, and a wrong password is refused however
    /// the last step is sent.
    /// </summary>
    [Fact]
    public async Task BindStepsStayInTheirMechanism()
    {
        await using var server = Start();
        await using var proxy = Terminate(WithAccounts(Options(server, Simple)));
        foreach (var mechanism in new[] { MechanismNames.GssSpnego, MechanismNames.Gssapi })
        {
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(IPAddress.Loopback, proxy.Port);
            var peer = new ScriptedServer(tcp.GetStream());
            using var bind = Bind.Sicily(
                Account("operator", "wrong"),
                "localhost",
                new SaslOptions { SecurityLayer = SecurityLayer.None });
            await peer.SendAsync(1, await bind.StartAsync());
            var step = await bind.HandleResponseAsync((BindResponse)(await peer.ReceiveAsync()).ProtocolOp);
            var last = Assert.IsType<BindAuthentication.SicilyResponse>(
                Assert.IsType<BindStep.Send>(step).Request.Authentication);
            await peer.SendAsync(2, BindRequest.Sasl(mechanism, last.Token));
            Assert.False(((BindResponse)(await peer.ReceiveAsync()).ProtocolOp).Result.IsSuccess);
            await peer.SendAsync(3, ExtendedRequest.WhoAmI());
            var response = (ExtendedResponse)(await peer.ReceiveAsync()).ProtocolOp;
            Assert.Equal("bind to the proxy first", response.Result.DiagnosticMessage);
        }
    }

    /// <summary>TLS does not start between the steps of a bind, whose channel binding is that of the start.</summary>
    [Fact]
    public async Task StartTlsWithinABind()
    {
        await using var server = Start();
        var options = WithAccounts(Options(server, Simple)) with { Certificate = _certificates.IssueServer() };
        var (client, end) = Duplex.Create();
        _ = new LdapProxy(options).TerminateAsync(end, new Everyone());
        await using var closing = client;
        var peer = new ScriptedServer(client);
        using var bind = Bind.Sasl(Account("operator"), "localhost", new SaslOptions());
        await peer.SendAsync(1, await bind.StartAsync());
        var step = await bind.HandleResponseAsync((BindResponse)(await peer.ReceiveAsync()).ProtocolOp);
        await peer.SendAsync(2, ExtendedRequest.StartTls());
        var response = (ExtendedResponse)(await peer.ReceiveAsync()).ProtocolOp;
        Assert.Equal(ResultCode.OperationsError, response.Result.ResultCode);
        await peer.SendAsync(3, Assert.IsType<BindStep.Send>(step).Request);
        Assert.True(((BindResponse)(await peer.ReceiveAsync()).ProtocolOp).Result.IsSuccess);
    }

    /// <summary>A message over 256 KiB before a bind closes the connection: its header is enough.</summary>
    [Fact]
    public async Task LargeRequestBeforeTheBind()
    {
        await using var server = Start();
        var (client, end) = Duplex.Create();
        var serving = new LdapProxy(Options(server, Simple)).TerminateAsync(end, new Everyone());
        await client.WriteAsync((byte[])[0x30, 0x83, 0x04, 0x93, 0xE0, 0x02, 0x01, 0x01]);
        await Assert.ThrowsAsync<LdapProtocolException>(() => serving.WaitAsync(ScriptedServer.Patience));
    }

    /// <summary>
    /// A request in clear that waits behind StartTLS does not run as if TLS had carried it, and a message ID is not
    /// used again while its request is in progress.
    /// </summary>
    [Fact]
    public async Task ClearRequestsBehindStartTlsAndReusedIds()
    {
        await using var server = Start();
        var watch = new SearchRequest(Base, SearchScope.BaseObject, Filter.MatchAll);
        var notification = Control.Create(new Notification(), true);
        foreach (var isReused in new[] { false, true })
        {
            var proxy = new LdapProxy(Options(server, Simple) with { MaxRequestsInFlight = isReused ? 20 : 1 });
            var (client, end) = Duplex.Create();
            var serving = proxy.TerminateAsync(end, new Everyone());
            var peer = new ScriptedServer(client);
            await peer.SendAsync(1, BindRequest.Simple(Gateway, "token"));
            await peer.ReceiveAsync<BindResponse>();
            var first = peer.Encode(2, watch, notification);
            await client.WriteAsync(isReused
                ? (byte[])[.. first, .. first]
                :
                [
                    .. first,
                    .. peer.Encode(3, ExtendedRequest.StartTls()),
                    .. peer.Encode(5, watch, notification),
                    .. peer.Encode(4, new AbandonRequest(2)),
                ]);
            await Assert.ThrowsAsync<LdapProtocolException>(() => serving.WaitAsync(ScriptedServer.Patience));
        }
    }

    /// <summary>
    /// A change notification search stays open past the operation timeout of the proxy's own client, and a new bind
    /// ends it.
    /// </summary>
    [Fact]
    public async Task LongSearches()
    {
        await using var server = Start();
        var options = Options(server, Simple);
        await using var proxy = Terminate(options with
        {
            Upstream = options.Upstream with { OperationTimeout = TimeSpan.FromSeconds(3) },
        });
        await using var client = await ConnectAsync(proxy.Port, LdapTlsMode.None, Token());
        using var watch = Watch(client);
        watch.Timeout = TimeSpan.FromSeconds(4);
        await Assert.ThrowsAsync<TimeoutException>(async () => await watch.ReadAsync());
        server.Server.Access(directory => directory.Modify(User(1), [Change.Replace("description", "a")]));
        watch.Timeout = ScriptedServer.Patience;
        Assert.IsType<SearchResultEntry>((await watch.ReadAsync())!.ProtocolOp);

        await client.BindAsync(Token());
        server.Server.Access(directory => directory.Modify(User(1), [Change.Replace("description", "b")]));
        watch.Timeout = TimeSpan.FromMilliseconds(500);
        await Assert.ThrowsAsync<TimeoutException>(async () => await watch.ReadAsync());
    }

    /// <summary>
    /// A client that asks for a large result and does not read it makes the server wait, not the proxy hold it.
    /// </summary>
    [Fact]
    public async Task LargeResultsNotRead()
    {
        const int MiB = 1024 * 1024;
        var (serverSide, serverEnd) = Duplex.Create();
        var (clientSide, clientEnd) = Duplex.Create();
        var serving = new LdapProxy(new LdapProxyOptions
        {
            Upstream = Options(0, LdapTlsMode.None, Simple),
        }).TerminateAsync(clientEnd, new ConnectedStream(serverSide), new Everyone());
        var (client, server) = (new ScriptedServer(clientSide), new ScriptedServer(serverEnd));
        await client.SendAsync(1, BindRequest.Simple(Gateway, "token"));
        await server.SendAsync(await server.ReceiveAsync<BindRequest>(), new BindResponse(LdapResult.Success));
        await client.ReceiveAsync<BindResponse>();
        await client.SendAsync(2, new SearchRequest(Base, SearchScope.BaseObject, Filter.MatchAll));
        var id = await server.ReceiveAsync<SearchRequest>();
        var entry = new SearchResultEntry(Base, [new PartialAttribute("description", [new byte[MiB]])]);
        var sent = 0;
        var sending = Task.Run(async () =>
        {
            for (; sent < 64; Interlocked.Increment(ref sent))
            {
                await server.SendAsync(id, entry);
            }
        });
        for (var before = -1; before != Volatile.Read(ref sent);)
        {
            before = Volatile.Read(ref sent);
            await Task.Delay(500);
        }

        Assert.InRange(sent, 1, 32);
        await clientSide.DisposeAsync();
        await sending.WaitAsync(ScriptedServer.Patience);
        await serving.WaitAsync(ScriptedServer.Patience);
    }

    /// <summary>A client that takes nothing of its responses for the idle time is closed, as an idle one is.</summary>
    [Fact]
    public async Task ResponsesNotRead()
    {
        var (serverSide, serverEnd) = Duplex.Create();
        var (clientSide, clientEnd) = Duplex.Create();
        var serving = new LdapProxy(new LdapProxyOptions
        {
            Upstream = Options(0, LdapTlsMode.None, Simple),
            MaxIdleTime = TimeSpan.FromSeconds(1),
        }).TerminateAsync(clientEnd, new ConnectedStream(serverSide), new Everyone());
        var (client, server) = (new ScriptedServer(clientSide), new ScriptedServer(serverEnd));
        await client.SendAsync(1, BindRequest.Simple(Gateway, "token"));
        await server.SendAsync(await server.ReceiveAsync<BindRequest>(), new BindResponse(LdapResult.Success));
        await client.ReceiveAsync<BindResponse>();
        await client.SendAsync(2, new SearchRequest(Base, SearchScope.BaseObject, Filter.MatchAll));
        var id = await server.ReceiveAsync<SearchRequest>();
        await server.SendAsync(
            id,
            new SearchResultEntry(Base, [new PartialAttribute("description", [new byte[1024 * 1024]])]));
        await Assert.ThrowsAsync<TimeoutException>(() => serving.WaitAsync(ScriptedServer.Patience));
        Assert.True(serving.IsCompleted, "the client stays connected");
    }

    /// <summary>
    /// After a bind with a security layer, a request in clear is not from the client: the proxy closes the connection
    /// instead of running it. A client that asked for no layer goes on in clear.
    /// </summary>
    [Theory]
    [InlineData(SecurityLayer.Seal, true)]
    [InlineData(SecurityLayer.Seal, false)]
    [InlineData(SecurityLayer.None, false)]
    public async Task RequestsInClearAfterASealedBind(SecurityLayer layer, bool isPipelined)
    {
        await using var server = Start();
        var proxy = new LdapProxy(WithAccounts(Options(server, Simple)));
        var (client, end) = Duplex.Create();
        var serving = proxy.TerminateAsync(end, new Everyone());
        var peer = new ScriptedServer(client);
        var injected = peer.Encode(99, ExtendedRequest.WhoAmI());
        using var bind = Bind.Sasl(Account("operator"), "localhost", new SaslOptions { SecurityLayer = layer });
        await peer.SendAsync(1, await bind.StartAsync());
        var step = await bind.HandleResponseAsync((BindResponse)(await peer.ReceiveAsync()).ProtocolOp);
        var last = peer.Encode(2, Assert.IsType<BindStep.Send>(step).Request);
        await client.WriteAsync(isPipelined ? [.. last, .. injected] : last);
        Assert.True(((BindResponse)(await peer.ReceiveAsync()).ProtocolOp).Result.IsSuccess);
        if (!isPipelined)
        {
            await client.WriteAsync(injected);
        }

        if (layer == SecurityLayer.None)
        {
            await peer.ReceiveAsync<ExtendedResponse>();
            await client.DisposeAsync();
            await serving.WaitAsync(ScriptedServer.Patience);
        }
        else
        {
            await Assert.ThrowsAnyAsync<WireFormatException>(() => serving.WaitAsync(ScriptedServer.Patience));
        }
    }

    private static LdapProxyOptions WithAccounts(LdapProxyOptions options) => options with
    {
        ClientAccounts = Accounts,
        SecurityContextFactory = SspiSecurityContextFactory.Instance,
    };

    private static LdapExchange Watch(LdapClient client) => client.Send(
        new SearchRequest(Users, SearchScope.SingleLevel, Filter.MatchAll),
        [Control.Create(new Notification(), true)]);

    private LdapProxyOptions Options(TestServer server, LdapAuthentication authentication) => new()
    {
        Upstream = server.Options(authentication),
        Certificate = _certificates.IssueServer(),
    };

    private LdapClientOptions Options(int port, LdapTlsMode tls, LdapAuthentication? authentication) => new()
    {
        ServerName = "localhost",
        Host = "127.0.0.1",
        Port = port,
        Tls = tls,
        TlsOptions = new LdapTlsOptions { CertificateAuthorities = [_certificates.Authority] },
        Authentication = authentication,
        AllowCleartextPassword = true,
        ConnectTimeout = ScriptedServer.Patience,
        Connector = TestListener.Connector,
    };

    private Task<LdapClient> ConnectAsync(int port, LdapTlsMode tls, LdapAuthentication? authentication) =>
        LdapClient.ConnectAsync(Options(port, tls, authentication));

    private async Task CheckBindingAsync(int port, LdapTlsMode tls, bool hasBinding, bool passes)
    {
        foreach (var authenticate in new[] { LdapAuthentication.Sasl, LdapAuthentication.Sicily })
        {
            var connecting = LdapClient.ConnectAsync(
                Options(port, tls, authenticate(Account("operator"))) with { ChannelBinding = hasBinding });
            if (passes)
            {
                await using var client = await connecting;
                Assert.Equal($"dn:{Admin}", await client.WhoAmIAsync());
            }
            else
            {
                await connecting.AssertFailsAsync(ResultCode.InvalidCredentials);
            }
        }
    }

    /// <summary>Accepts every bind, with the default credentials for the server.</summary>
    private sealed class Everyone : LdapProxyAuthenticator
    {
        public override ValueTask AuthenticateAsync(
            string name,
            ReadOnlyMemory<byte> password,
            CancellationToken cancellationToken) => default;
    }
}
