using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Tests.Connector;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Xunit;

namespace Devolutions.IronLdap.Tests.Client;

/// <summary>TLS, SASL security layers, and the names servers are authenticated by.</summary>
public class SecurityTests
{
    private const string Name = "dc1.example.com";

    private static readonly LdapClientOptions Options = new()
    {
        ServerName = Name,
        ConnectTimeout = TimeSpan.FromSeconds(20),
        AllowCleartextPassword = true,
    };

    private static readonly LdapAuthentication Admin = LdapAuthentication.Simple("cn=admin", "secret");

    private static readonly ServerSecurityOptions Accounts = new()
    {
        Accounts = [new NetworkCredential("alice", "password")],
    };

    private static BindResponse Refusal => new(new LdapResult(ResultCode.InvalidCredentials));

    private static LdapCredentials Alice(Func<ClientSecurityOptions, ISecurityContext>? factory = null) => new()
    {
        Credential = new NetworkCredential("alice", "password", "CONTOSO"),
        ServicePrincipalName = "ldap/dc1.example.com",
        SecurityContextFactory = new ScriptedFactory(factory),
    };

    private static (X509Certificate2 Authority, X509Certificate2 Server) Certificates(string name = Name)
    {
        var (from, to) = (DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        using var authorityKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=Test CA", authorityKey, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        var authority = request.CreateSelfSigned(from, to);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA384);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(name);
        request.CertificateExtensions.Add(names.Build());
        using var issued = request.Create(authority, from, to, [1, 2, 3]);
        using var withKey = issued.CopyWithPrivateKey(key);

        // Schannel needs a key that is not ephemeral.
        var server = X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pfx), null);
        return (X509CertificateLoader.LoadCertificate(authority.RawData), server);
    }

    /// <summary>Connects with TLS, and returns the client once a simple bind went through.</summary>
    private static async Task<LdapClient> ConnectAsync(
        LdapTlsMode mode,
        LdapTlsOptions tls,
        X509Certificate2 certificate)
    {
        var (stream, serverEnd) = Duplex.Create();
        var server = new ScriptedServer(serverEnd);
        var serving = Task.Run(async () =>
        {
            await server.StartTlsAsync(certificate, mode == LdapTlsMode.StartTls);
            await server.SendAsync(await server.ReceiveAsync<BindRequest>(), new BindResponse(LdapResult.Success));
        });
        try
        {
            var options = Options with { Tls = mode, TlsOptions = tls, Authentication = Admin };
            var client = await LdapClient.ConnectAsync(new ConnectedStream(stream), options);
            await serving;
            return client;
        }
        catch
        {
            serverEnd.Dispose();
            await Task.WhenAny(serving);
            _ = serving.Exception;
            throw;
        }
    }

    [Theory]
    [InlineData(LdapTlsMode.StartTls)]
    [InlineData(LdapTlsMode.Ldaps)]
    public async Task ServerCertificates(LdapTlsMode mode)
    {
        var (authority, server) = Certificates();
        var (_, other) = Certificates("other.example.com");
        await using (var trusted = await ConnectAsync(mode, new() { CertificateAuthorities = [authority] }, server))
        {
            Assert.True(trusted.IsTls);
        }

        var pinned = new LdapTlsOptions { CertificateAuthorities = [authority], ExcludeSystemRoots = true };
        await (await ConnectAsync(mode, pinned, server)).DisposeAsync();
        await (await ConnectAsync(mode, new() { TrustServerCertificate = true }, other)).DisposeAsync();

        // Unknown authority, another authority, another name.
        await Assert.ThrowsAsync<AuthenticationException>(() => ConnectAsync(mode, new(), server));
        await Assert.ThrowsAsync<AuthenticationException>(
            () => ConnectAsync(mode, new() { ExcludeSystemRoots = true }, server));
        await Assert.ThrowsAsync<AuthenticationException>(() => ConnectAsync(mode, pinned, other));
        var (sameAuthority, _) = (authority, other);
        await Assert.ThrowsAsync<AuthenticationException>(() => ConnectAsync(
            mode,
            new() { CertificateAuthorities = [sameAuthority] },
            other));
    }

    /// <summary>The application decides, with the result of the validation, and in its own time.</summary>
    [Fact]
    public async Task CertificateCallback()
    {
        var (authority, server) = Certificates();
        var seen = new List<SslPolicyErrors>();
        LdapTlsOptions Asking(bool answer, params X509Certificate2[] authorities) => new()
        {
            CertificateAuthorities = [.. authorities],
            CertificateValidationCallback = (_, certificate, _, errors) =>
            {
                Assert.Equal(server.RawData, certificate!.GetRawCertData());
                seen.Add(errors);
                return answer;
            },
        };
        await (await ConnectAsync(LdapTlsMode.Ldaps, Asking(true), server)).DisposeAsync();
        await (await ConnectAsync(LdapTlsMode.Ldaps, Asking(true, authority), server)).DisposeAsync();
        await Assert.ThrowsAsync<AuthenticationException>(
            () => ConnectAsync(LdapTlsMode.Ldaps, Asking(false, authority), server));
        Assert.Equal(
            [SslPolicyErrors.RemoteCertificateChainErrors, SslPolicyErrors.None, SslPolicyErrors.None],
            seen);
    }

    /// <summary>The user reads the certificate for longer than the connection may take.</summary>
    [Fact]
    public async Task TheConnectTimeoutWaitsForTheUser()
    {
        using var timeout = new ConnectTimeout(TimeSpan.FromMilliseconds(300), CancellationToken.None);
        using (timeout.Pause())
        {
            await Task.Delay(700);
            Assert.False(timeout.Token.IsCancellationRequested);
        }

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Task.Delay(20_000, timeout.Token));
        Assert.True(timeout.HasExpired);
    }

    /// <summary>
    /// What comes in clear behind the StartTLS response does not pass for a response that TLS carried.
    /// </summary>
    [Fact]
    public async Task ClearBytesAfterTheStartTlsResponse()
    {
        var (stream, serverEnd) = Duplex.Create();
        var server = new ScriptedServer(serverEnd);
        var connecting = LdapClient.ConnectAsync(
            new ConnectedStream(stream),
            Options with { Tls = LdapTlsMode.StartTls, Authentication = Admin });
        var id = await server.ReceiveAsync<ExtendedRequest>();
        await serverEnd.WriteAsync((byte[])[
            .. server.Encode(id, new ExtendedResponse(LdapResult.Success, ExtendedOids.StartTls)),
            .. server.Encode(id + 1, new BindResponse(LdapResult.Success))]);
        await Assert.ThrowsAsync<LdapProtocolException>(() => connecting.WaitAsync(ScriptedServer.Patience));
    }

    [Fact]
    public async Task StartTlsRefused()
    {
        var (stream, serverEnd) = Duplex.Create();
        var server = new ScriptedServer(serverEnd);
        var connecting = LdapClient.ConnectAsync(
            new ConnectedStream(stream),
            Options with { Tls = LdapTlsMode.StartTls });
        await server.SendAsync(
            await server.ReceiveAsync<ExtendedRequest>(),
            new ExtendedResponse(new LdapResult(ResultCode.Unavailable), ExtendedOids.StartTls));
        var error = await Assert.ThrowsAsync<LdapResultException>(() => connecting.WaitAsync(ScriptedServer.Patience));
        Assert.Equal(ResultCode.Unavailable, error.ResultCode);
    }

    /// <summary>
    /// When whoever opened the connection does TLS, the client does none, has no layer on top and no binding to claim.
    /// </summary>
    [Fact]
    public async Task TlsTerminatedElsewhere()
    {
        var (stream, serverEnd) = Duplex.Create();
        var server = new ScriptedServer(serverEnd);
        ClientSecurityOptions? asked = null;
        var credentials = Alice(options => ScriptedSecurityContext.Client(asked = options));
        var connecting = LdapClient.ConnectAsync(
            new ConnectedStream(stream, IsTlsTerminated: true),
            Options with { Tls = LdapTlsMode.Ldaps, Authentication = LdapAuthentication.Sasl(credentials) });
        using var acceptor = Acceptor.Spnego(Accounts, ScriptedFactory.Instance);
        await serverEnd.WriteAsync(await server.AcceptAsync(acceptor));
        await using var client = await connecting.WaitAsync(ScriptedServer.Patience);
        Assert.True(client.IsTls);
        Assert.False(client.HasSaslLayer);
        Assert.Equal((null, false), (asked!.ChannelBinding, asked.Encrypt));
    }

    /// <summary>
    /// The account and the KDC that come with a connection replace those of every bind on it, the current user too.
    /// </summary>
    [Fact]
    public async Task CredentialsOfTheConnection()
    {
        var account = new NetworkCredential("token", "secret", "GATEWAY");
        var kdc = new Uri("https://gateway.example.com/KdcProxy/token");
        ClientSecurityOptions? asked = null;
        var factory = new ScriptedFactory(options => ScriptedSecurityContext.Client(asked = options));
        LdapCredentials[] own = [.. new[] { SecurityBackend.Auto, SecurityBackend.System }.SelectMany(Own)];
        LdapCredentials[] Own(SecurityBackend backend) =>
        [
            new()
            {
                Backend = backend,
                Credential = new NetworkCredential("alice", "password"),
                KdcUrl = new Uri("tcp://kdc"),
                SecurityContextFactory = factory,
            },
            new() { Backend = backend, Credential = null, UseCurrentUser = true, SecurityContextFactory = factory },
        ];
        var (stream, serverEnd) = Duplex.Create();
        using var closing = serverEnd;
        var server = new ScriptedServer(serverEnd);
        await using var client = await LdapClient.ConnectAsync(
            new ConnectedStream(stream) { Credential = account, KdcUrl = kdc },
            Options with { AllowCleartextPassword = true });
        foreach (var authentication in
            own.Select(LdapAuthentication.Sasl).Concat(own.Select(LdapAuthentication.Sicily)))
        {
            asked = null;
            var refused = client.BindAsync(authentication);
            await server.SendAsync(await server.ReceiveAsync<BindRequest>(), Refusal);
            await Assert.ThrowsAsync<LdapResultException>(() => refused.WaitAsync(ScriptedServer.Patience));
            Assert.Equal((account, kdc, false), (asked!.Credential, asked.KdcUrl, asked.UseCurrentUser));
            Assert.Equal(SecurityBackend.Portable, asked.ResolveBackend());
        }

        var binding = client.BindAsync(Admin);
        var message = await server.ReceiveAsync();
        var simple = Assert.IsType<BindRequest>(message.ProtocolOp);
        Assert.Equal(@"GATEWAY\token", simple.BindName);
        Assert.Equal("secret"u8, Assert.IsType<BindAuthentication.Simple>(simple.Authentication).Password);
        await server.SendAsync(message.MessageId, new BindResponse(LdapResult.Success));
        await binding.WaitAsync(ScriptedServer.Patience);

        // An empty user name is a mistake, not a way to say "the client's own".
        (stream, var otherEnd) = Duplex.Create();
        using var closingOther = otherEnd;
        await Assert.ThrowsAsync<ArgumentException>(() => LdapClient.ConnectAsync(
            new ConnectedStream(stream) { Credential = new NetworkCredential("", "secret") },
            Options with { Authentication = Admin, AllowCleartextPassword = true }));
    }

    /// <summary>
    /// Requests after a sealed bind are encrypted, with the real NTLM context too; a second bind replaces the layer.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SealedConnection(bool real)
    {
        var (client, server) = await ScriptedServer.ConnectAsync(Options with { AllowCleartextPassword = false });
        await using var closing = client;
        for (var i = 0; i < 2; i++)
        {
            var binding = client.BindAsync(LdapAuthentication.Sasl(Alice(real ? SecurityContext.CreateClient : null)));
            using var acceptor = Acceptor.Spnego(
                Accounts,
                real ? SspiSecurityContextFactory.Instance : ScriptedFactory.Instance);
            var response = await server.AcceptAsync(acceptor);
            server.Layer = acceptor.TakeLayer();
            await server.Stream.WriteAsync(response);
            await binding.WaitAsync(ScriptedServer.Patience);
            Assert.True(client.HasSaslLayer);
            var resetting = client.ResetPasswordAsync("CN=a", "new");
            await server.SendAsync(await server.ReceiveAsync<ModifyRequest>(), new ModifyResponse(LdapResult.Success));
            await resetting.WaitAsync(ScriptedServer.Patience);
        }

        // A refused bind ends the layer.
        var refused = client.BindAsync(LdapAuthentication.Anonymous);
        var id = await server.ReceiveAsync<BindRequest>();
        await server.SendAsync(id, new BindResponse(new LdapResult(ResultCode.UnwillingToPerform)));
        await Assert.ThrowsAsync<LdapResultException>(() => refused.WaitAsync(ScriptedServer.Patience));
        Assert.False(client.HasSaslLayer);
        await Assert.ThrowsAsync<InvalidOperationException>(() => client.ResetPasswordAsync("CN=a", "new"));
    }

    /// <summary>
    /// A man in the middle adds the start of a response behind the end of a sealed bind, for the first message that the
    /// layer decrypts to supply the rest of. It must go to the layer, which refuses it.
    /// </summary>
    [Fact]
    public async Task ClearBytesAfterASealedBind()
    {
        var (client, server) = await ScriptedServer.ConnectAsync(Options);
        await using var closing = client;
        var binding = client.BindAsync(LdapAuthentication.Sasl(Alice()));
        using var acceptor = Acceptor.Spnego(Accounts, ScriptedFactory.Instance);
        var response = await server.AcceptAsync(acceptor);
        var bindId = LdapMessage.Decode(response).MessageId;
        var answer = new LdapMessage(
            bindId + 1,
            new ExtendedResponse(LdapResult.Success, null, "u:real"u8.ToArray())).Encode();
        var forged = new LdapMessage(
            bindId + 1,
            new ExtendedResponse(LdapResult.Success, null, new byte[answer.Length])).Encode();
        server.Layer = acceptor.TakeLayer();
        await server.Stream.WriteAsync((byte[])[.. response, .. forged[..^answer.Length]]);
        await binding.WaitAsync(ScriptedServer.Patience);
        var asking = client.ExtendedAsync(new ExtendedRequest("1.2.3"));

        // The client may have refused the bytes, and closed the connection, before its request left.
        var receiving = server.ReceiveAsync<ExtendedRequest>();
        await Task.WhenAny(receiving);
        if (receiving.IsCompletedSuccessfully)
        {
            Assert.Equal(bindId + 1, await receiving);
            await server.Stream.WriteAsync(server.Layer.Wrap(answer));
        }

        var error = await Assert.ThrowsAsync<LdapConnectionClosedException>(
            () => asking.WaitAsync(ScriptedServer.Patience));
        Assert.IsAssignableFrom<WireFormatException>(error.InnerException);
    }

    /// <summary>
    /// The rootDSE, which anyone on the network can forge without TLS, only completes a short name or replaces an
    /// address.
    /// </summary>
    [Theory]
    [InlineData("dc1.example.com", false, "evil.example.net", "ldap/dc1.example.com")]
    [InlineData("example.com", false, "evil.example.com", "ldap/example.com")]
    [InlineData("example.com", true, "dc1.example.com", "ldap/dc1.example.com")]
    [InlineData("dc1", false, "DC1.example.com", "ldap/DC1.example.com")]
    [InlineData("dc1", false, "evil.example.com", "ldap/dc1")]
    [InlineData("192.0.2.1", false, "dc1.example.com", "ldap/dc1.example.com")]
    [InlineData("2001:db8::1", false, "dc1.example.com", "ldap/dc1.example.com")]
    [InlineData("dc1", true, null, "ldap/dc1")]
    public async Task ServicePrincipalNames(string serverName, bool tls, string? found, string expected)
    {
        var (stream, serverEnd) = Duplex.Create();
        var server = new ScriptedServer(serverEnd);
        var asked = new TaskCompletionSource<string>();
        var credentials = new LdapCredentials
        {
            Credential = new NetworkCredential("alice", "password"),
            SecurityContextFactory = new ScriptedFactory(options =>
            {
                asked.SetResult(options.TargetName);
                return ScriptedSecurityContext.Client(options);
            }),
        };
        _ = LdapClient.ConnectAsync(
            new ConnectedStream(stream, tls),
            Options with { ServerName = serverName, Authentication = LdapAuthentication.Sasl(credentials) });
        var message = await server.ReceiveAsync();
        if (message.ProtocolOp is SearchRequest)
        {
            PartialAttribute[] attributes = found is null ? [] : [new("dnsHostName", found)];
            await server.SendAsync(message.MessageId, new SearchResultEntry("", attributes));
            await server.SendAsync(message.MessageId, new SearchResultDone(LdapResult.Success));
        }

        Assert.Equal(expected, await asked.Task.WaitAsync(ScriptedServer.Patience));
        serverEnd.Dispose();
    }

    /// <summary>Hashed as its signature is, but for MD5 and SHA-1 (RFC 5929 section 4.1).</summary>
    [Fact]
    public void CertificateHashes()
    {
        var (authority, server) = Certificates();
        Assert.Equal(SHA256.HashData(authority.RawData), TlsChannelBinding.Hash(authority.RawData));
        Assert.Equal(SHA384.HashData(server.RawData), TlsChannelBinding.Hash(server.RawData));
        Assert.Equal(SHA256.HashData([1, 2]), TlsChannelBinding.Hash([1, 2]));
        using var key = RSA.Create(2048);
        foreach (var (hash, length) in new[] { (HashAlgorithmName.SHA256, 32), (HashAlgorithmName.SHA512, 64) })
        {
            foreach (var padding in new[] { RSASignaturePadding.Pkcs1, RSASignaturePadding.Pss })
            {
                using var signed = new CertificateRequest("CN=a", key, hash, padding)
                    .CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(1));
                Assert.Equal(length, TlsChannelBinding.Hash(signed.RawData).Length);
            }
        }
    }
}
