using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronMeta.Security;
using Devolutions.IronPosh.Server;
using Devolutions.IronPosh.WinRm;
using Devolutions.IronWmi.WinRm;
using Devolutions.IronWmi.WinRm.Server;
using Xunit;

namespace Devolutions.IronPosh.Tests.Server;

/// <summary>What an application decides about each connection: the certificate, the account, the KDC.</summary>
public class ConnectionTests
{
    /// <summary>A self-signed certificate, which no store ever has.</summary>
    internal static X509Certificate2 NewCertificate()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN=IronPosh test {Guid.NewGuid():N}", key, HashAlgorithmName.SHA256);
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));

        // Schannel needs a key that is not ephemeral.
        return X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable);
    }

    private static SimulatedPowerShell Shell() => new(Exercise.RunAsync);

    private static WinRmShellTransport Transport(TestShellServer server, Func<WinRmOptions, WinRmOptions> change, int connections = 3)
    {
        var options = server.Options(connections, WinRmAuthentication.Ntlm);
        return new WinRmShellTransport(options with { Connection = change(options.Connection) });
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task User_decides_on_the_certificate(bool isAccepted)
    {
        using var certificate = NewCertificate();
        await using var server = new TestShellServer(Shell) { Certificate = SslStreamCertificateContext.Create(certificate, null, offline: true) };
        var asked = new ConcurrentBag<(string? Thumbprint, SslPolicyErrors Errors)>();
        var transport = Transport(server, connection => connection with
        {
            // The user takes longer than the connection may.
            ConnectTimeout = TimeSpan.FromSeconds(2),
            TlsOptions = new()
            {
                CertificateValidationCallback = (_, given, _, errors) =>
                {
                    asked.Add((given?.GetCertHashString(), errors));
                    Thread.Sleep(3000);
                    return isAccepted;
                },
            },
        });

        if (isAccepted)
        {
            await using var pool = await RunspacePool.OpenAsync(transport);
            Assert.Equal(5, (await pool.InvokeAsync(Exercise.Command("echo", 5))).Output[0].AsInt32());
        }
        else
        {
            var refused = await Assert.ThrowsAnyAsync<Exception>(() => RunspacePool.OpenAsync(transport));
            Assert.True(refused is WinRmException or AuthenticationException, refused.ToString());
        }

        Assert.All(asked, a => Assert.Equal(certificate.Thumbprint, a.Thumbprint));
        Assert.All(asked, a => Assert.NotEqual(SslPolicyErrors.None, a.Errors));
        Assert.NotEmpty(asked);
    }

    [Fact]
    public async Task Certificate_that_nobody_trusts_is_refused()
    {
        using var certificate = NewCertificate();
        await using var server = new TestShellServer(Shell) { Certificate = SslStreamCertificateContext.Create(certificate, null, offline: true) };
        var refused = await Assert.ThrowsAnyAsync<Exception>(() => RunspacePool.OpenAsync(Transport(server, c => c)));
        Assert.True(refused is WinRmException or AuthenticationException, refused.ToString());
    }

    [Fact]
    public async Task Connector_gives_an_account_for_each_connection()
    {
        // As Devolutions Gateway does: the client has no account of its own, and each connection has another password.
        var accounts = Enumerable.Range(0, 20).Select(i => new NetworkCredential($"temporary{i}", $"secret{i}")).ToArray();
        var next = -1;
        await using var server = new TestShellServer(new SameUser(new WinRmShellService(Shell)), accounts)
        {
            OnConnect = stream => stream with { Credential = accounts[Interlocked.Increment(ref next)] },
        };
        await using var pool = await RunspacePool.OpenAsync(Transport(server, c => c with { Credential = null }));
        var results = await Task.WhenAll(Enumerable.Range(0, 10).Select(i => pool.InvokeAsync(Exercise.Command("echo", i))));
        Assert.Equal(Enumerable.Range(0, 10).Cast<int?>(), results.Select(r => r.Output[0].AsInt32()));
        Assert.InRange(next, 1, accounts.Length);
    }

    /// <summary>Knows that the temporary accounts are all for one user.</summary>
    private sealed class SameUser(IWinRmService service) : IWinRmService
    {
        public IWinRmSession OpenSession(ClientIdentity identity) => service.OpenSession(identity with { User = "user", Domain = null });
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Security_context_gets_what_it_needs(bool byConnector)
    {
        var own = new Uri("tcp://kdc.test:88");
        var other = new Uri("https://gateway.test/jet/KdcProxy/token");
        var factory = new RecordingFactory();
        await using var server = new TestShellServer(Shell)
        {
            OnConnect = stream => byConnector ? stream with { KdcUrl = other } : stream,
        };
        var transport = Transport(server, connection => connection with
        {
            Authentication = WinRmAuthentication.Kerberos,
            Credential = null,
            UseCurrentUser = true,
            KdcUrl = own,
            SecurityContextFactory = factory,
        });
        await Assert.ThrowsAnyAsync<Exception>(() => RunspacePool.OpenAsync(transport));

        var options = factory.Asked!;
        Assert.True(options.UseCurrentUser);
        Assert.Null(options.Credential);
        Assert.Equal(byConnector ? other : own, options.KdcUrl);
        Assert.Equal("HTTP/server.test", options.TargetName);
        Assert.True(options.Encrypt);
    }

    /// <summary>Notes what it is asked for, and refuses.</summary>
    private sealed class RecordingFactory : ISecurityContextFactory
    {
        public ClientSecurityOptions? Asked { get; private set; }

        public ISecurityContext CreateClient(ClientSecurityOptions options)
        {
            Asked = options;
            throw new AuthenticationException("no");
        }

        public ISecurityContext CreateServer(ServerSecurityOptions options) => throw new NotSupportedException();
    }
}
