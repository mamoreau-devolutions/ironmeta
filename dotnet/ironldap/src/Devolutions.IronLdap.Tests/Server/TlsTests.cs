using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Server;
using Devolutions.IronLdap.Tests.Client;
using Devolutions.IronMeta.Security;
using Xunit;
using static Devolutions.IronLdap.Tests.Server.TestServer;

namespace Devolutions.IronLdap.Tests.Server;

/// <summary>StartTLS and LDAPS, with channel bindings and client certificates.</summary>
public sealed class TlsTests : IDisposable
{
    private readonly Certificates _certificates = new();
    private readonly X509Certificate2 _client;

    public TlsTests() => _client = _certificates.Issue("Admin");

    public void Dispose()
    {
        _client.Dispose();
        _certificates.Dispose();
    }

    [Theory]
    [InlineData(LdapTlsMode.StartTls)]
    [InlineData(LdapTlsMode.Ldaps)]
    public async Task Binds(LdapTlsMode mode)
    {
        await using var server = StartTls(ChannelBindingCheck.Always);
        var port = mode == LdapTlsMode.Ldaps ? server.Listen(isLdaps: true) : server.Port;
        foreach (var authentication in new[] { Simple, Ntlm(), LdapAuthentication.Sicily(Credentials()) })
        {
            await using var client = await LdapClient.ConnectAsync(Options(mode, port, authentication));

            // TLS protects the connection.
            Assert.True(client.IsTls && !client.HasSaslLayer);
            Assert.Equal($"dn:{Admin}", await client.WhoAmIAsync());
        }

        // The server's certificate must chain to a trusted CA.
        using var other = new Certificates();
        var untrusting = Options(mode, port, Simple) with
        {
            TlsOptions = new LdapTlsOptions { CertificateAuthorities = [other.Authority] },
        };
        await Assert.ThrowsAsync<AuthenticationException>(() => LdapClient.ConnectAsync(untrusting));
    }

    /// <summary>
    /// A bind without a channel binding passes where one is optional, a wrong one nowhere it is checked.
    /// </summary>
    [Fact]
    public async Task ChannelBindings()
    {
        foreach (var (check, passes) in new[]
        {
            (ChannelBindingCheck.Never, true),
            (ChannelBindingCheck.WhenSupported, true),
            (ChannelBindingCheck.Always, false),
        })
        {
            await using var server = StartTls(check);
            var options = Options(LdapTlsMode.StartTls, server.Port, Ntlm()) with { ChannelBinding = false };
            var connecting = LdapClient.ConnectAsync(options);
            if (passes)
            {
                await (await connecting).DisposeAsync();
            }
            else
            {
                var error = await Assert.ThrowsAsync<LdapResultException>(() => connecting);
                Assert.Equal(ResultCode.InvalidCredentials, error.ResultCode);
                Assert.StartsWith("80090346", error.Result.DiagnosticMessage, StringComparison.Ordinal);
            }

            // The binding of another certificate.
            using var bind = Bind.Sasl(
                Credentials(),
                "localhost",
                new SaslOptions
                {
                    SecurityLayer = SecurityLayer.None,
                    ChannelBinding = TlsChannelBinding.ServerEndPoint(_client),
                });
            Assert.Equal(
                check == ChannelBindingCheck.Never ? ResultCode.Success : ResultCode.InvalidCredentials,
                await BindOverTlsAsync(server, bind));
        }
    }

    [Fact]
    public async Task ExternalBinds()
    {
        await using var server = StartTls(ChannelBindingCheck.WhenSupported);
        var ldaps = server.Listen(isLdaps: true);
        foreach (var (mode, port) in new[] { (LdapTlsMode.StartTls, server.Port), (LdapTlsMode.Ldaps, ldaps) })
        {
            foreach (var identity in new[] { null, $"dn:{Admin}" })
            {
                await using var client = await ConnectAsync(mode, port, identity);
                Assert.Equal($"dn:{Admin}", await client.WhoAmIAsync());
            }
        }

        await ConnectAsync(LdapTlsMode.Ldaps, ldaps, "dn:CN=Other")
            .AssertFailsAsync(ResultCode.InsufficientAccessRights);

        // Without a certificate.
        Assert.Equal(
            ResultCode.InappropriateAuthentication,
            await BindOverTlsAsync(server, Bind.External()));

        Task<LdapClient> ConnectAsync(LdapTlsMode mode, int port, string? identity)
        {
            var options = Options(mode, port, LdapAuthentication.External(identity));
            return LdapClient.ConnectAsync(
                options with { TlsOptions = options.TlsOptions with { ClientCertificate = _client } });
        }
    }

    /// <summary>
    /// Servers of one process with the same certificate, which ask for certificates of a client, for others, or for none. What one
    /// learned of a client is not what another knows, although Windows would resume the TLS session of one with the other.
    /// </summary>
    [Theory]
    [InlineData("client", "none")]
    [InlineData("none", "client")]
    [InlineData("client", "other")]
    [InlineData("other", "client")]
    [InlineData("none", "other")]
    [InlineData("other", "none")]
    public async Task ServersOfOneProcess(string first, string second)
    {
        using var others = new Certificates();
        var certificate = _certificates.IssueServer();
        List<string> outcomes = [];
        List<string> expected = [];
        foreach (var asked in (string[])[first, second, first])
        {
            await using var server = StartTls(
                ChannelBindingCheck.WhenSupported,
                certificate,
                asked switch
                {
                    "client" => [_certificates.Authority],
                    "other" => [others.Authority],
                    _ => null,
                });
            var ldaps = server.Listen(isLdaps: true);
            foreach (var hasCertificate in (bool[])[false, true, false, true])
            {
                foreach (var authentication in (LdapAuthentication[])[Simple, LdapAuthentication.External(null)])
                {
                    var options = Options(LdapTlsMode.Ldaps, ldaps, authentication);
                    if (hasCertificate)
                    {
                        options = options with
                        {
                            TlsOptions = options.TlsOptions with { ClientCertificate = _client },
                        };
                    }

                    var isRefused = hasCertificate && asked == "other";
                    var passes = !isRefused && (authentication == Simple || (hasCertificate && asked == "client"));
                    var name = $"{asked} {hasCertificate} {authentication == Simple}: ";
                    expected.Add(name + passes);
                    var exception = await Record.ExceptionAsync(async () =>
                    {
                        await using var client = await LdapClient.ConnectAsync(options);
                        Assert.Equal($"dn:{Admin}", await client.WhoAmIAsync());
                    });
                    outcomes.Add(name + (exception is null) + (passes ? exception?.Message : ""));
                }
            }
        }

        Assert.Equal(string.Join('\n', expected), string.Join('\n', outcomes));
    }

    /// <summary>StartTLS twice, without a certificate, or with a security layer in effect is an error.</summary>
    [Fact]
    public async Task StartTlsRefusals()
    {
        await using var server = StartTls(ChannelBindingCheck.WhenSupported);
        await using var plain = Start();
        await using var overTls = await TestListener.OpenAsync(server.Listen(isLdaps: true));
        await using var tls = new SslStream(overTls, false, (_, _, _, _) => true);
        await tls.AuthenticateAsClientAsync("localhost");
        await using var overLayer = await TestListener.OpenAsync(server.Port);
        var sealedPeer = new ScriptedServer(overLayer);
        using var bind = Bind.Sasl(Credentials(), "localhost", new SaslOptions());
        await sealedPeer.SendAsync(1, await bind.StartAsync());
        while (sealedPeer.Layer is null)
        {
            switch (await bind.HandleResponseAsync((BindResponse)(await sealedPeer.ReceiveAsync()).ProtocolOp))
            {
                case BindStep.Send { Request: var next }:
                    await sealedPeer.SendAsync(2, next);
                    break;
                case BindStep.Done { SecurityLayer: var layer }:
                    sealedPeer.Layer = Assert.IsType<SaslLayer>(layer);
                    break;
            }
        }

        await using var clear = await TestListener.OpenAsync(plain.Port);
        foreach (var peer in new[] { new ScriptedServer(tls), sealedPeer, new ScriptedServer(clear) })
        {
            // The connection goes on after a refusal.
            for (var i = 3; i < 5; i++)
            {
                await peer.SendAsync(i, ExtendedRequest.StartTls());
                var response = (ExtendedResponse)(await peer.ReceiveAsync()).ProtocolOp;
                Assert.Equal(ResultCode.OperationsError, response.Result.ResultCode);
                Assert.Equal(ExtendedOids.StartTls, response.ResponseName);
            }
        }
    }

    /// <summary>
    /// RFC 4511 section 4.14.1: nor does TLS start while a request is in progress, or between the steps of a bind.
    /// </summary>
    [Fact]
    public async Task StartTlsWithOperationsInProgress()
    {
        var server = new LdapServer(Directory(), new LdapServerOptions
        {
            Certificate = _certificates.IssueServer(),
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
        });
        var (client, end) = Duplex.Create();
        var serving = server.ServeAsync(end);
        var peer = new ScriptedServer(client);
        await peer.SendAsync(1, BindRequest.Simple(Admin, Password));
        await peer.ReceiveAsync<BindResponse>();
        await peer.SendAsync(
            2,
            new SearchRequest(Base, SearchScope.WholeSubtree, Filter.MatchAll),
            Control.Create(new Notification(), true));
        await RefusedAsync(3);

        // The bind ends the search, and goes on after the refusal.
        using var bind = Bind.Sasl(Credentials(), "localhost", new SaslOptions());
        await peer.SendAsync(4, await bind.StartAsync());
        var step = await bind.HandleResponseAsync((BindResponse)(await peer.ReceiveAsync()).ProtocolOp);
        await RefusedAsync(5);
        await peer.SendAsync(6, Assert.IsType<BindStep.Send>(step).Request);
        Assert.True(((BindResponse)(await peer.ReceiveAsync()).ProtocolOp).Result.IsSuccess);
        await client.DisposeAsync();
        await serving.WaitAsync(ScriptedServer.Patience);

        async Task RefusedAsync(int id)
        {
            await peer.SendAsync(id, ExtendedRequest.StartTls());
            var response = (ExtendedResponse)(await peer.ReceiveAsync()).ProtocolOp;
            Assert.Equal(ResultCode.OperationsError, response.Result.ResultCode);
        }
    }

    /// <summary>The certificate of the server a referral leads to must be for the host in the URL.</summary>
    [Fact]
    public async Task ReferralConnectionsAreCheckedByName()
    {
        await using var server = StartTls(ChannelBindingCheck.WhenSupported);
        var ldaps = server.Listen(isLdaps: true);
        await using var follower = new ReferralFollower(Options(LdapTlsMode.Ldaps, ldaps, Simple))
        {
            AddressMap = (_, _) => ("127.0.0.1", ldaps),
        };
        await (await follower.ConnectAsync(LdapUrl.Parse($"ldaps://localhost/{Base}"))).DisposeAsync();
        await Assert.ThrowsAsync<AuthenticationException>(
            () => follower.ConnectAsync(LdapUrl.Parse($"ldaps://other.example.com/{Base}")));
    }

    private TestServer StartTls(ChannelBindingCheck check) =>
        StartTls(check, _certificates.IssueServer(), [_certificates.Authority]);

    private TestServer StartTls(
        ChannelBindingCheck check,
        SslStreamCertificateContext certificate,
        X509Certificate2Collection? clientAuthorities) => Start(
        new LdapServerOptions
        {
            Certificate = certificate,
            ClientCertificateAuthorities = clientAuthorities,
            ChannelBinding = check,
        },
        Directory().Put(
            Admin,
            new("objectClass", "user"),
            new("sAMAccountName", "admin"),
            new("userPassword", Password),
            new("userCertificate", [_client.RawData])));

    private LdapClientOptions Options(LdapTlsMode mode, int port, LdapAuthentication? authentication) => new()
    {
        ServerName = "localhost",
        Host = "127.0.0.1",
        Port = port,
        Tls = mode,
        TlsOptions = new LdapTlsOptions { CertificateAuthorities = [_certificates.Authority] },
        Authentication = authentication,
        ConnectTimeout = TimeSpan.FromSeconds(20),
        Connector = TestListener.Connector,
    };

    /// <summary>Runs a bind that the client would not make, over LDAPS.</summary>
    private static async Task<ResultCode> BindOverTlsAsync(TestServer server, Bind bind)
    {
        await using var tcp = await TestListener.OpenAsync(server.Listen(isLdaps: true));
        await using var tls = new SslStream(tcp, false, (_, _, _, _) => true);
        await tls.AuthenticateAsClientAsync("localhost");
        var peer = new ScriptedServer(tls);
        var request = await bind.StartAsync();
        while (true)
        {
            await peer.SendAsync(1, request);
            var response = (BindResponse)(await peer.ReceiveAsync()).ProtocolOp;
            if (response.Result.ResultCode != ResultCode.SaslBindInProgress)
            {
                return response.Result.ResultCode;
            }

            request = Assert.IsType<BindStep.Send>(await bind.HandleResponseAsync(response)).Request;
        }
    }
}
