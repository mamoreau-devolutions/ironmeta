using System.Net;
using System.Net.Quic;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Server;
using static Devolutions.IronSmb.Tests.Client.FileTests;

namespace Devolutions.IronSmb.Tests.Client;

// Every test is skipped where QUIC is not supported.
#pragma warning disable CA1416

/// <summary>SMB over QUIC, on the systems that have it.</summary>
public sealed class QuicTests : IDisposable
{
    private readonly X509Certificate2 _certificate = Certificate("localhost");

    static QuicTests() => CurrentUserTests.LoadAssemblies();

    public void Dispose() => _certificate.Dispose();

    [SkippableTheory]
    [InlineData(EncryptionMode.Disabled)]
    [InlineData(EncryptionMode.Required)]
    public async Task UsesFiles(EncryptionMode encryption)
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync(Trusting(), options => options with { Encryption = encryption });
        Assert.Equal(Dialect.Smb311, tree.Session.Client.Dialect);
        Assert.Equal(encryption == EncryptionMode.Required, tree.IsEncrypted);
        var data = TestData.Pattern(3 << 20, 5);
        await tree.WriteAllBytesAsync("quic.bin", data);
        Same(data, await tree.ReadAllBytesAsync("quic.bin"));
        Same(data, await File.ReadAllBytesAsync(server.Tcp.PathOf("quic.bin")));
        await tree.Session.LogoffAsync();
    }

    /// <summary>The certificate is for the name of the server, wherever the client connects to.</summary>
    [SkippableFact]
    public async Task ChecksTheCertificate()
    {
        await using var server = await StartAsync();
        using var other = Certificate("localhost");
        await Assert.ThrowsAsync<AuthenticationException>(() => server.ConnectAsync(Trusting(other)));
        await Assert.ThrowsAsync<AuthenticationException>(() => server.ConnectAsync(Trusting(), name: "elsewhere"));
        await using var client = await server.ConnectAsync(Trusting());
        Assert.True(client.IsConnected);
    }

    [SkippableFact]
    public async Task NeedsSmb311()
    {
        await using var server = await StartAsync();
        await Assert.ThrowsAsync<ArgumentException>(() => server.ConnectAsync(
            Trusting(), options => options.WithDialectRange(Dialect.Smb21, Dialect.Smb302)));
    }

    /// <summary>
    /// SMB2_TRANSPORT_CAPABILITIES ([MS-SMB2] 2.2.3.1.5): a server that accepts the client's offer leaves sessions and
    /// shares unencrypted, even those that are configured to be; without an offer, or an acceptance, they are
    /// encrypted.
    /// </summary>
    [SkippableTheory]
    [InlineData(true, true)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task QuicSecurityReplacesSmbEncryption(bool accepting, bool offering)
    {
        await using var server = await StartAsync(options => options with
        {
            EncryptSessions = true,
            DisableEncryptionOverSecureTransport = accepting,
        });
        var tree = await server.ConnectTreeAsync(Trusting(offersSecurity: offering));
        var skipped = accepting && offering;
        Assert.Equal(skipped, tree.Session.Client.ConnectionInfo.AcceptTransportSecurity);
        Assert.Equal(!skipped, tree.IsEncrypted);
        await tree.WriteAllBytesAsync("over.txt", "over QUIC"u8.ToArray());

        // Not over TCP, whatever the server accepts.
        Assert.True((await server.Tcp.ConnectTreeAsync()).IsEncrypted);
    }

    /// <summary>Client access control: the server lets in only the certificates it trusts.</summary>
    [SkippableFact]
    public async Task PresentsAClientCertificate()
    {
        using var known = Certificate("client");
        using var stranger = Certificate("stranger");
        await using var server = await StartAsync(tls: new SslServerAuthenticationOptions
        {
            ClientCertificateRequired = true,
            RemoteCertificateValidationCallback = (_, certificate, _, _) =>
                certificate?.GetCertHashString() == known.Thumbprint,
        });
        await Assert.ThrowsAnyAsync<Exception>(() => server.ConnectTreeAsync(Trusting()));
        await Assert.ThrowsAnyAsync<Exception>(() => server.ConnectTreeAsync(Trusting(client: stranger)));
        var tree = await server.ConnectTreeAsync(Trusting(client: known));
        await tree.WriteAllBytesAsync("known.txt", "known"u8.ToArray());
    }

    /// <summary>
    /// A client connects again over QUIC, by itself, to reclaim a durable handle ([MS-SMB2] 3.2.4.4).
    /// </summary>
    [SkippableFact]
    public async Task ReclaimsDurableHandles()
    {
        await using var server = await StartAsync(
            options => options with { DisableEncryptionOverSecureTransport = true });
        var tree = await server.ConnectTreeAsync(Trusting(offersSecurity: true));
        var options = SmbOpenOptions.Create(FileMode.OpenOrCreate, FileAccess.ReadWrite) with
        {
            Lease = LeaseRequest.New(LeaseState.ReadWriteHandle),
            Durable = true,
        };
        await using var file = await tree.OpenAsync("durable.bin", options);
        await file.WriteAsync(0, "before"u8.ToArray());
        server.Tcp.Server.CloseConnections();
        await file.WriteAsync(6, " and after"u8.ToArray());
        Assert.Equal("before and after"u8.ToArray(), await file.ReadToEndAsync());
        Assert.False(tree.Session.Client.IsConnected);
        Assert.True(file.Tree.Session.Client.ConnectionInfo.AcceptTransportSecurity);
    }

    /// <summary>
    /// The time to log in counts from the QUIC connection: the server does not know of a stream on which nothing was
    /// sent.
    /// </summary>
    [SkippableFact]
    public async Task ConnectionsWithoutAStreamEnd()
    {
        var failures = new TaskCompletionSource<Exception>();
        await using var server = await StartAsync(options => options with
        {
            LoginTimeout = TimeSpan.FromSeconds(1),
            OnConnectionFailed = failure => failures.TrySetResult(failure),
        });
        var silent = await Trusting().ConnectAsync("127.0.0.1", server.Port, "localhost", default);
        await using var stream = silent.Stream;
        Assert.IsType<TimeoutException>(await failures.Task.WaitAsync(TestServer.Patience));
        await Assert.ThrowsAnyAsync<IOException>(
            () => stream.ReadAsync(new byte[1]).AsTask().WaitAsync(TestServer.Patience));
    }

    /// <summary>
    /// An application that impersonates a Windows user, on its thread only or wherever it goes on, to whom Windows
    /// refuses TLS. The application's callback has never been theirs.
    /// </summary>
    [SkippableTheory]
    [InlineData(WindowsUserKind.Identified, false)]
    [InlineData(WindowsUserKind.Identified, true)]
    [InlineData(WindowsUserKind.Anonymous, false)]
    [InlineData(WindowsUserKind.LoggedOn, false)]
    [InlineData(WindowsUserKind.LoggedOn, true)]
    public async Task ConnectsWhileImpersonating(WindowsUserKind kind, bool flows)
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "only Windows impersonates");
        await using var server = await StartAsync();
        var process = WindowsUser.Current;
        var asked = new List<(string?, TokenImpersonationLevel)>();
        var connector = Trusting((_, _, _, errors) =>
        {
            asked.Add(WindowsUser.Current);
            return errors == SslPolicyErrors.None;
        });
        var tree = await WindowsUser.RunAsync(kind, flows, () => server.ConnectTreeAsync(connector));
        await tree.WriteAllBytesAsync("over.txt", "over QUIC"u8.ToArray());
        Assert.Equal([process], asked);

        // The certificate is checked for them too.
        using var other = Certificate("localhost");
        await Assert.ThrowsAsync<AuthenticationException>(
            () => WindowsUser.RunAsync(kind, flows, () => server.ConnectAsync(Trusting(other))));
    }

    /// <summary>The connection is the process's, the session is not.</summary>
    [SkippableTheory]
    [InlineData(WindowsUserKind.Identified)]
    [InlineData(WindowsUserKind.LoggedOn)]
    public async Task SessionsAreOfTheUserWhoConnects(WindowsUserKind kind)
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "only Windows impersonates");
        await using var server = await StartAsync();
        var users = new CurrentUserTests.Users();
        (string?, TokenImpersonationLevel) caller = default;
        var session = await WindowsUser.RunAsync(kind, true, async () =>
        {
            caller = WindowsUser.Current;
            var client = await server.ConnectAsync(Trusting(), users.Record);
            return await client.AuthenticateAsync(SmbCredential.CurrentUser);
        });
        await session.ReauthenticateAsync();
        await session.AddChannelAsync(new IPEndPoint(IPAddress.Loopback, server.Port));
        Assert.Equal([caller, caller, caller], users.Identities);
    }

    [SkippableTheory]
    [InlineData(WindowsUserKind.Identified, false)]
    [InlineData(WindowsUserKind.Identified, true)]
    [InlineData(WindowsUserKind.Anonymous, false)]
    [InlineData(WindowsUserKind.LoggedOn, true)]
    public async Task ListensWhileImpersonating(WindowsUserKind kind, bool flows)
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "only Windows impersonates");
        Skip.IfNot(SmbQuicConnector.IsSupported, "no QUIC here");
        var tls = new SslServerAuthenticationOptions { ServerCertificate = _certificate };
        var listener = await WindowsUser.RunAsync(
            kind, flows, () => SmbServer.ListenQuicAsync(new IPEndPoint(IPAddress.Loopback, 0), tls).AsTask());
        await using var server = new QuicServer(LocalServer.Start(), listener);
        await server.ConnectTreeAsync(Trusting());
    }

    /// <summary>With the Rust server, whose TLS and QUIC are others.</summary>
    [SkippableTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ConnectsToTheRustServer(bool encrypts)
    {
        Skip.IfNot(SmbQuicConnector.IsSupported, "no QUIC here");
        var files = Directory.CreateTempSubdirectory("ironsmb-quic");
        try
        {
            var (certificate, key) = (Path.Combine(files.FullName, "a.der"), Path.Combine(files.FullName, "a.key"));
            await File.WriteAllBytesAsync(certificate, _certificate.RawData);
            await File.WriteAllBytesAsync(key, ExportKey());
            await using var server = await RustServer.StartAsync(
                new() { EncryptSessions = encrypts }, $"{certificate},{key}");
            await using var client = await SmbClient.ConnectAsync("localhost", server.Options with
            {
                Connector = Trusting(offersSecurity: true),
                Host = server.QuicAddress!.Address.ToString(),
                Port = server.QuicAddress.Port,
            });
            var tree = await (await client.AuthenticateAsync(TestServer.Credential)).ConnectTreeAsync(TestServer.Share);
            Assert.Equal(encrypts, tree.IsEncrypted);
            var data = TestData.Pattern(3 << 20, 7);
            await tree.WriteAllBytesAsync("rust.bin", data);
            Same(data, await tree.ReadAllBytesAsync("rust.bin"));
        }
        finally
        {
            files.Delete(recursive: true);
        }
    }

    /// <summary>The private key of the server, in PKCS #8.</summary>
    private byte[] ExportKey()
    {
        // The certificate store of Windows gives a key away encrypted only.
        using var key = _certificate.GetECDsaPrivateKey()!;
        var parameters = new PbeParameters(PbeEncryptionAlgorithm.Aes128Cbc, HashAlgorithmName.SHA256, 1);
        using var copy = ECDsa.Create();
        copy.ImportEncryptedPkcs8PrivateKey("key", key.ExportEncryptedPkcs8PrivateKey("key", parameters), out _);
        return copy.ExportPkcs8PrivateKey();
    }

    internal static X509Certificate2 Certificate(string name)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(name);
        request.CertificateExtensions.Add(names.Build());
        var now = DateTimeOffset.UtcNow;
        using var certificate = request.CreateSelfSigned(now.AddDays(-1), now.AddDays(30));

        // Schannel needs a key that is not ephemeral.
        return X509CertificateLoader.LoadPkcs12(
            certificate.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable);
    }

    private SmbQuicConnector Trusting(RemoteCertificateValidationCallback callback) => new()
    {
        CertificateChainPolicy = Trusting().CertificateChainPolicy,
        CertificateValidationCallback = callback,
    };

    /// <summary>A connector that trusts one certificate, that of the server unless told otherwise.</summary>
    private SmbQuicConnector Trusting(
        X509Certificate2? certificate = null, X509Certificate2? client = null, bool offersSecurity = false)
    {
        var policy = new X509ChainPolicy
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            RevocationMode = X509RevocationMode.NoCheck,
        };
        policy.CustomTrustStore.Add(certificate ?? _certificate);
        return new SmbQuicConnector
        {
            CertificateChainPolicy = policy,
            ClientCertificate = client is null ? null : SslStreamCertificateContext.Create(client, null, offline: true),
            AcceptTransportSecurity = offersSecurity,
        };
    }

    private async Task<QuicServer> StartAsync(
        Func<SmbServerOptions, SmbServerOptions>? customize = null, SslServerAuthenticationOptions? tls = null)
    {
        Skip.IfNot(SmbQuicConnector.IsSupported, "no QUIC here");
        tls ??= new SslServerAuthenticationOptions();
        tls.ServerCertificate = _certificate;
        var listener = await SmbServer.ListenQuicAsync(new IPEndPoint(IPAddress.Loopback, 0), tls);
        return new QuicServer(LocalServer.Start(customize: customize), listener);
    }

    /// <summary>A test server that listens on QUIC too.</summary>
    private sealed class QuicServer : IAsyncDisposable
    {
        private readonly QuicListener _listener;
        private readonly CancellationTokenSource _stop = new();
        private readonly Task _serving;
        private readonly List<SmbClient> _clients = [];

        public QuicServer(LocalServer tcp, QuicListener listener)
        {
            Tcp = tcp;
            _listener = listener;
            _serving = tcp.Server.ListenAsync(listener, _stop.Token);
        }

        public LocalServer Tcp { get; }

        public int Port => _listener.LocalEndPoint.Port;

        public async Task<SmbClient> ConnectAsync(
            SmbQuicConnector connector,
            Func<SmbClientOptions, SmbClientOptions>? customize = null,
            string name = "localhost")
        {
            var options = Tcp.Options with
            {
                Connector = connector,
                Host = _listener.LocalEndPoint.Address.ToString(),
                Port = _listener.LocalEndPoint.Port,
            };
            var client = await SmbClient.ConnectAsync(name, customize?.Invoke(options) ?? options);
            _clients.Add(client);
            return client;
        }

        public async Task<SmbTree> ConnectTreeAsync(
            SmbQuicConnector connector, Func<SmbClientOptions, SmbClientOptions>? customize = null)
        {
            var client = await ConnectAsync(connector, customize);
            return await (await client.AuthenticateAsync(TestServer.Credential)).ConnectTreeAsync(TestServer.Share);
        }

        public async ValueTask DisposeAsync()
        {
            _clients.ForEach(client => client.Dispose());
            await _stop.CancelAsync();
            await _serving.WaitAsync(TestServer.Patience);
            await _listener.DisposeAsync();
            _stop.Dispose();
            await Tcp.DisposeAsync();
        }
    }
}
