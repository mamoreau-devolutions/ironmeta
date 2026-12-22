using System.Net;
using System.Text;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronMeta.Security;
using Xunit;

namespace Devolutions.IronLdap.Tests.Connector;

public class BindTests
{
    private static readonly byte[] Binding = TlsChannelBinding.ServerEndPoint([1, 2, 3]);

    private static LdapCredentials Credentials(
        string password = "password",
        SecurityPackage package = SecurityPackage.Negotiate,
        Func<ClientSecurityOptions, ISecurityContext>? factory = null) => new()
        {
            Credential = new NetworkCredential("alice", password, "CONTOSO"),
            Package = package,
            SecurityContextFactory = new ScriptedFactory(factory),
        };

    private static ServerSecurityOptions Server(byte[]? binding = null, bool required = false) => new()
    {
        Accounts = [new NetworkCredential("alice", "password")],
        ChannelBinding = binding,
        RequireChannelBinding = required,
    };

    private static BindResponse Response(ResultCode code, byte[]? creds = null) => new(new LdapResult(code), creds);

    /// <summary>Runs a bind against an acceptor, up to its end on both sides.</summary>
    private static async Task<(BindStep.Done Done, AcceptedClient Client)> RunAsync(Bind bind, Acceptor acceptor)
    {
        var request = await bind.StartAsync();
        while (true)
        {
            var (token, isSicily) = request.Authentication switch
            {
                BindAuthentication.Sasl sasl => (sasl.Credentials ?? [], false),
                BindAuthentication.SicilyNegotiate negotiate => (negotiate.Token, true),
                BindAuthentication.SicilyResponse answer => (answer.Token, true),
                _ => throw new InvalidOperationException(),
            };
            var accepted = await acceptor.StepAsync(token);
            var code = accepted.Client is null && !isSicily ? ResultCode.SaslBindInProgress : ResultCode.Success;
            var step = await bind.HandleResponseAsync(Response(code, accepted.Token));
            if (step is BindStep.Done done)
            {
                return (done, accepted.Client!);
            }

            request = Assert.IsType<BindStep.Send>(step).Request;
        }
    }

    private static void ExchangeMessages(SaslLayer client, SaslLayer server)
    {
        for (var i = 0; i < 3; i++)
        {
            var text = Encoding.UTF8.GetBytes($"message {i}");
            var wrapped = client.Wrap(text);
            Assert.Equal(-1, wrapped.AsSpan().IndexOf(text));
            Assert.Equal(text, server.Unwrap(wrapped));
            Assert.Equal(text, client.Unwrap(server.Wrap(text)));
        }
    }

    [Fact]
    public async Task SimpleBind()
    {
        using var bind = Bind.Simple("cn=admin,dc=example,dc=com", "secret");
        var request = await bind.StartAsync();
        Assert.Equal("secret"u8.ToArray(), Assert.IsType<BindAuthentication.Simple>(request.Authentication).Password);
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await bind.StartAsync());
        var done = Assert.IsType<BindStep.Done>(await bind.HandleResponseAsync(Response(ResultCode.Success)));
        Assert.Null(done.SecurityLayer);
        await Assert.ThrowsAsync<InvalidOperationException>(
            async () => await bind.HandleResponseAsync(Response(ResultCode.Success)));

        // Servers would take it as anonymous.
        Assert.Throws<ArgumentException>(() => Bind.Simple("cn=admin", ""));
    }

    [Fact]
    public async Task RefusedBind()
    {
        using var bind = Bind.Anonymous();
        Assert.Equal(
            new LdapMessage(1, BindRequest.Anonymous()).Encode(),
            new LdapMessage(1, await bind.StartAsync()).Encode());
        var error = await Assert.ThrowsAsync<LdapResultException>(
            async () => await bind.HandleResponseAsync(Response(ResultCode.InvalidCredentials)));
        Assert.Equal(ResultCode.InvalidCredentials, error.ResultCode);
        Assert.Contains("invalidCredentials", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ExternalBind()
    {
        using var bind = Bind.External("dn:CN=a");
        var sasl = Assert.IsType<BindAuthentication.Sasl>((await bind.StartAsync()).Authentication);
        Assert.Equal(("EXTERNAL", "dn:CN=a"), (sasl.Mechanism, Encoding.UTF8.GetString(sasl.Credentials!)));
    }

    [Theory]
    [InlineData(SaslMechanism.GssSpnego)]
    [InlineData(SaslMechanism.Gssapi)]
    public async Task SaslBindWithASecurityLayer(SaslMechanism mechanism)
    {
        using var bind = Bind.Sasl(Credentials(), "dc.contoso.com", new SaslOptions { Mechanism = mechanism });
        using var acceptor = mechanism == SaslMechanism.Gssapi
            ? Acceptor.Gssapi(Server(), ScriptedFactory.Instance)
            : Acceptor.Spnego(Server(), ScriptedFactory.Instance);
        var (done, client) = await RunAsync(bind, acceptor);
        Assert.Equal(("alice", "CONTOSO"), (client.Account, client.Domain));
        Assert.True(acceptor.IsProtected);
        using var clientLayer = done.SecurityLayer!;
        using var serverLayer = acceptor.TakeLayer();
        ExchangeMessages(clientLayer, serverLayer);
    }

    [Theory]
    [InlineData(SaslMechanism.GssSpnego)]
    [InlineData(SaslMechanism.Gssapi)]
    public async Task SaslBindOnTls(SaslMechanism mechanism)
    {
        ClientSecurityOptions? asked = null;
        var credentials = Credentials(factory: options => ScriptedSecurityContext.Client(asked = options));
        var options = SaslOptions.Tls([1, 2, 3]) with { Mechanism = mechanism };
        using var bind = Bind.Sasl(credentials, "dc.contoso.com", options);
        using var acceptor = mechanism == SaslMechanism.Gssapi
            ? Acceptor.Gssapi(Server(Binding, true), ScriptedFactory.Instance)
            : Acceptor.Spnego(Server(Binding, true), ScriptedFactory.Instance);
        var (done, _) = await RunAsync(bind, acceptor);
        Assert.Null(done.SecurityLayer);
        Assert.False(acceptor.IsProtected);
        Assert.Equal("ldap/dc.contoso.com", asked!.TargetName);
        Assert.Equal(Binding, asked.ChannelBinding);

        // GSSAPI wraps its negotiation whatever layer it chooses; otherwise Active Directory would expect a layer.
        Assert.Equal(mechanism == SaslMechanism.Gssapi, asked.Encrypt);
        Assert.Equal(asked.Encrypt, asked.Sign);
    }

    [Fact]
    public async Task SicilyBind()
    {
        using var bind = Bind.Sicily(Credentials(), "dc.contoso.com", new SaslOptions());
        using var acceptor = Acceptor.Ntlm(Server(), ScriptedFactory.Instance);
        var (done, client) = await RunAsync(bind, acceptor);
        Assert.Equal("NTLM", client.PackageName);
        ExchangeMessages(done.SecurityLayer!, acceptor.TakeLayer());
    }

    /// <summary>The success that carries a Sicily challenge does not end the bind, nor the layer in effect.</summary>
    [Fact]
    public async Task ASicilyChallengeIsNotTheEnd()
    {
        using var sicily = Bind.Sicily(Credentials(), "server", new SaslOptions());
        await sicily.StartAsync();
        Assert.False(sicily.IsFinalResponse(Response(ResultCode.Success)));
        Assert.True(sicily.IsFinalResponse(Response(ResultCode.InvalidCredentials)));
        using var anonymous = Bind.Anonymous();
        Assert.True(anonymous.IsFinalResponse(Response(ResultCode.Success)));
        Assert.False(anonymous.IsFinalResponse(Response(ResultCode.SaslBindInProgress)));
    }

    [Fact]
    public async Task AcceptorRefusals()
    {
        async Task<SecurityError> Refusal(
            LdapCredentials credentials,
            SaslOptions options,
            ServerSecurityOptions server)
        {
            using var bind = Bind.Sasl(credentials, "server", options);
            using var acceptor = Acceptor.Spnego(server, ScriptedFactory.Instance);
            var error = await Assert.ThrowsAsync<SecurityContextException>(async () => await RunAsync(bind, acceptor));
            await Assert.ThrowsAsync<InvalidOperationException>(async () => await acceptor.StepAsync([]));
            Assert.Throws<InvalidOperationException>(acceptor.TakeLayer);
            return error.Error;
        }

        var tls = SaslOptions.Tls([1, 2, 3]);
        Assert.Equal(SecurityError.LogonDenied, await Refusal(Credentials("wrong"), tls, Server()));
        Assert.Equal(
            SecurityError.BadChannelBinding,
            await Refusal(Credentials(), SaslOptions.Tls([9]), Server(Binding)));
        Assert.Equal(
            SecurityError.BadChannelBinding,
            await Refusal(Credentials(), SaslOptions.Tls(null), Server(Binding, true)));
    }

    [Fact]
    public void MechanismsAndPackages()
    {
        var gssapi = new SaslOptions { Mechanism = SaslMechanism.Gssapi };
        Assert.Throws<ArgumentException>(() => Bind.Sasl(Credentials(package: SecurityPackage.Ntlm), "server", gssapi));
        Assert.Throws<ArgumentException>(
            () => Bind.Sicily(Credentials(package: SecurityPackage.Kerberos), "server", new SaslOptions()));
        Assert.Equal("GSSAPI", SaslMechanism.Gssapi.Name());
        Assert.Equal("GSS-SPNEGO", SaslMechanism.GssSpnego.Name());
        Assert.Equal("tls-server-end-point:\u0001\u0002"u8.ToArray(), SaslOptions.Tls([1, 2]).ChannelBinding);
    }

    [Theory]
    [InlineData(SaslMechanism.GssSpnego)]
    [InlineData(SaslMechanism.Gssapi)]
    public async Task ProtocolErrors(SaslMechanism mechanism)
    {
        async Task<Bind> Started()
        {
            var bind = Bind.Sasl(Credentials(), "server", new SaslOptions { Mechanism = mechanism });
            await bind.StartAsync();
            return bind;
        }

        // Success before the context completes.
        using var early = await Started();
        await Assert.ThrowsAsync<LdapProtocolException>(
            async () => await early.HandleResponseAsync(Response(ResultCode.Success)));

        // A garbage challenge ends the bind.
        using var garbage = await Started();
        await Assert.ThrowsAsync<SecurityContextException>(
            async () => await garbage.HandleResponseAsync(Response(ResultCode.SaslBindInProgress, [0xA1, 0x03])));
        await Assert.ThrowsAsync<InvalidOperationException>(
            async () => await garbage.HandleResponseAsync(Response(ResultCode.Success)));

        // The server's refusal comes back as such.
        using var refused = await Started();
        var error = await Assert.ThrowsAsync<LdapResultException>(
            async () => await refused.HandleResponseAsync(Response(ResultCode.StrongerAuthRequired)));
        Assert.Equal(ResultCode.StrongerAuthRequired, error.ResultCode);
    }

    /// <summary>
    /// A <c>GSSAPI</c> bind whose layers were never negotiated, or do not match, does not succeed.
    /// </summary>
    [Theory]
    [InlineData(null, SecurityLayer.Seal)]
    [InlineData(new byte[] { 1, 0, 0, 0 }, SecurityLayer.Seal)]
    [InlineData(new byte[] { 4, 0, 0, 0 }, SecurityLayer.None)]
    [InlineData(new byte[] { 5, 0, 0 }, SecurityLayer.Seal)]
    public async Task GssapiLayerNegotiation(byte[]? offer, SecurityLayer wanted)
    {
        var options = new SaslOptions { Mechanism = SaslMechanism.Gssapi, SecurityLayer = wanted };
        using var bind = Bind.Sasl(Credentials(), "server", options);
        using var server = ScriptedSecurityContext.Server(new ServerSecurityOptions
        {
            Package = SecurityPackage.Kerberos,
            Accounts = Server().Accounts,
        });
        var token = ((BindAuthentication.Sasl)(await bind.StartAsync()).Authentication).Credentials!;
        var answer = await server.StepAsync(token);
        var next = await bind.HandleResponseAsync(Response(ResultCode.SaslBindInProgress, answer.Token.ToArray()));
        Assert.Empty(((BindAuthentication.Sasl)((BindStep.Send)next).Request.Authentication).Credentials!);

        var last = offer is null
            ? Response(ResultCode.Success)
            : Response(ResultCode.SaslBindInProgress, server.Wrap(offer));
        await Assert.ThrowsAsync<LdapProtocolException>(async () => await bind.HandleResponseAsync(last));
    }

    /// <summary>What the client of a <c>GSSAPI</c> bind accepts limits the buffers the server sends.</summary>
    [Fact]
    public async Task GssapiBufferSizes()
    {
        using var bind = Bind.Sasl(Credentials(), "server", new SaslOptions { Mechanism = SaslMechanism.Gssapi });
        using var acceptor = Acceptor.Gssapi(Server(), ScriptedFactory.Instance);
        acceptor.MaxBuffer = 1000;
        var (done, _) = await RunAsync(bind, acceptor);
        using var client = done.SecurityLayer!;
        using var server = acceptor.TakeLayer();
        var plaintext = new byte[5000];
        new Random(1).NextBytes(plaintext);
        ReadOnlySpan<byte> rest = client.Wrap(plaintext);
        List<byte> received = [];
        var buffers = 0;
        for (; !rest.IsEmpty; buffers++)
        {
            Assert.True(server.TryGetLength(rest, out var length));
            received.AddRange(server.Unwrap(rest[..length]));
            rest = rest[length..];
        }

        Assert.Equal(7, buffers);
        Assert.Equal(plaintext, received.ToArray());
        Assert.Throws<ArgumentException>(() => server.Wrap(plaintext));
    }

    [Fact]
    public async Task ALayerRefusesWhatWasAltered()
    {
        async Task<(SaslLayer Client, SaslLayer Server)> Layers()
        {
            var bind = Bind.Sasl(Credentials(), "server", new SaslOptions());
            var acceptor = Acceptor.Spnego(Server(), ScriptedFactory.Instance);
            var (done, _) = await RunAsync(bind, acceptor);
            return (done.SecurityLayer!, acceptor.TakeLayer());
        }

        var (client, server) = await Layers();
        var altered = client.Wrap("text"u8);
        altered[^1] ^= 1;
        Assert.Throws<SecurityContextException>(() => server.Unwrap(altered));

        // Replayed.
        (client, server) = await Layers();
        var once = client.Wrap("text"u8);
        server.Unwrap(once);
        Assert.Throws<SecurityContextException>(() => server.Unwrap(once));
        Assert.Throws<LdapProtocolException>(() => client.Unwrap([0, 0, 0, 5, 1]));
        Assert.Throws<LdapProtocolException>(() => client.Unwrap([0, 0]));

        // Signed, not encrypted.
        var options = new ClientSecurityOptions
        {
            Credential = new NetworkCredential("alice", "password"),
            TargetName = "",
            Encrypt = false,
        };
        using var signing = ScriptedSecurityContext.Client(options);
        using var acceptor = ScriptedSecurityContext.Server(Server());
        var token = (await acceptor.StepAsync((await signing.StepAsync(default)).Token)).Token;
        await acceptor.StepAsync((await signing.StepAsync(token)).Token);
        var signed = signing.Wrap("text"u8);
        using var layer = new SaslLayer(acceptor);
        Assert.Throws<LdapProtocolException>(() => layer.Unwrap([0, 0, 0, (byte)signed.Length, .. signed]));
    }

    /// <summary>
    /// The security context goes with the bind that fails, and to the layer of the one that succeeds.
    /// </summary>
    [Fact]
    public async Task ContextsAreDisposed()
    {
        ScriptedSecurityContext? context = null;
        var credentials = Credentials(factory: o =>
            context = (ScriptedSecurityContext)ScriptedSecurityContext.Client(o));
        Bind.Sasl(credentials, "server", new SaslOptions()).Dispose();
        Assert.True(context!.IsDisposed);

        var bind = Bind.Sasl(credentials, "server", new SaslOptions());
        var (done, _) = await RunAsync(bind, Acceptor.Spnego(Server(), ScriptedFactory.Instance));
        bind.Dispose();
        Assert.False(context!.IsDisposed);
        done.SecurityLayer!.Dispose();
        Assert.True(context.IsDisposed);
    }

    /// <summary>
    /// The real packages: NTLM, raw and in SPNEGO, with and without a security layer, and with the client bound to the
    /// channel.
    /// </summary>
    [Theory]
    [InlineData(SecurityPackage.Ntlm, false, false)]
    [InlineData(SecurityPackage.Ntlm, false, true)]
    [InlineData(SecurityPackage.Ntlm, true, false)]
    [InlineData(SecurityPackage.Ntlm, true, true)]
    [InlineData(SecurityPackage.Negotiate, false, false)]
    [InlineData(SecurityPackage.Negotiate, false, true)]
    public async Task RealNtlm(SecurityPackage package, bool sicily, bool onTls)
    {
        var credentials = Credentials(package: package, factory: SecurityContext.CreateClient);
        var options = onTls ? SaslOptions.Tls([1, 2, 3]) : new SaslOptions();
        var server = onTls ? Server(Binding, true) : Server();
        using var bind = sicily
            ? Bind.Sicily(credentials, "dc.contoso.com", options)
            : Bind.Sasl(credentials, "dc.contoso.com", options);
        using var acceptor = sicily
            ? Acceptor.Ntlm(server, SspiSecurityContextFactory.Instance)
            : Acceptor.Spnego(server, SspiSecurityContextFactory.Instance);
        var (done, client) = await RunAsync(bind, acceptor);
        Assert.Equal(("alice", "CONTOSO", "NTLM"), (client.Account, client.Domain, client.PackageName));
        Assert.Equal(!onTls, acceptor.IsProtected);
        if (onTls)
        {
            Assert.Null(done.SecurityLayer);
            return;
        }

        using var clientLayer = done.SecurityLayer!;
        using var serverLayer = acceptor.TakeLayer();
        ExchangeMessages(clientLayer, serverLayer);
    }

    /// <summary>A client that asks for signing or encryption must then protect its messages.</summary>
    [Theory]
    [InlineData(false, false, false)]
    [InlineData(true, false, true)]
    [InlineData(false, true, true)]
    public async Task ProtectionThatTheClientAsksFor(bool sign, bool encrypt, bool expected)
    {
        using var client = ScriptedSecurityContext.Client(new ClientSecurityOptions
        {
            Package = SecurityPackage.Ntlm,
            Credential = new NetworkCredential("alice", "password", "CONTOSO"),
            TargetName = "ldap/dc.contoso.com",
            Sign = sign,
            Encrypt = encrypt,
        });
        using var acceptor = Acceptor.Spnego(Server(), ScriptedFactory.Instance);
        Assert.True(acceptor.IsProtected);
        AcceptStep step;
        byte[] token = [];
        do
        {
            token = (await client.StepAsync(token)).Token.ToArray();
            step = await acceptor.StepAsync(token);
            token = step.Token;
        }
        while (step.Client is null);

        Assert.Equal(expected, acceptor.IsProtected);
    }
}
