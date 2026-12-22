using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.WinRm;
using Devolutions.IronWmi.WinRm.Server;
using Xunit;

namespace Devolutions.IronWmi.Tests.Server;

public class TlsTests
{
    private const string Query = "SELECT * FROM Win32_Process";

    private static WinRmServerOptions Options(
        SslStreamCertificateContext? certificate,
        bool requireChannelBinding = false,
        TimeSpan? idleTimeout = null) => new()
        {
            Accounts = TestServer.Options().Accounts,
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            Certificate = certificate,
            RequireChannelBinding = requireChannelBinding,
            AllowBasic = true,
            IdleTimeout = idleTimeout ?? WinRmServerOptions.DefaultIdleTimeout,
        };

    private static WmiService Service() => new(TestRepository.CreateSmall());

    [Theory]
    [InlineData("SHA256", WinRmAuthentication.Ntlm)]
    [InlineData("SHA384", WinRmAuthentication.Negotiate)]
    [InlineData("SHA256", WinRmAuthentication.Basic)]
    public async Task HttpsWithChannelBindings(string hash, WinRmAuthentication authentication)
    {
        using var certificates = new Certificates();
        await using var server = new TestServer(
            Service(),
            Options(certificates.IssueServer(hash: new HashAlgorithmName(hash)), requireChannelBinding: true));
        var trusting = server.Client() with
        {
            Authentication = authentication,
            TlsOptions = new WinRmTlsOptions { CertificateAuthorities = [certificates.Authority], ExcludeSystemRoots = true },
        };
        await using (var client = new WinRmClient(trusting))
        {
            Assert.Equal(2, await client.QueryAsync(Query).CountAsync());
        }

        await using var distrusting = new WinRmClient(server.Client() with { Authentication = authentication });
        await Assert.ThrowsAnyAsync<AuthenticationException>(() => distrusting.ConnectAsync());
    }

    /// <summary>Another does TLS for the client, which knows the certificate only by its hash, if at all.</summary>
    [Fact]
    public async Task ChannelBindingWithoutTheCertificate()
    {
        using var certificates = new Certificates();
        var certificate = certificates.IssueServer();
        await using var strict = new TestServer(Service(), Options(certificate, requireChannelBinding: true));
        await using var lenient = new TestServer(Service(), Options(certificate));
        async Task<int> CountAsync(TestServer server, byte[]? hash)
        {
            var tls = new SslStream(await server.ConnectAsync(), false, (_, _, _, _) => true);
            await tls.AuthenticateAsClientAsync("localhost");
            await using var client = new WinRmClient(server.Client() with
            {
                Connector = new GivenStream(new ConnectedStream(tls, IsTlsTerminated: true)),
                TlsServerEndPointHash = hash,
            });
            return await client.QueryAsync(Query).CountAsync();
        }

        var thumbprint = SHA256.HashData(certificate.TargetCertificate.RawData);
        Assert.Equal(2, await CountAsync(strict, thumbprint));
        Assert.Equal(401, (await Assert.ThrowsAsync<WinRmException>(() => CountAsync(strict, null))).StatusCode);
        Assert.Equal(401, (await Assert.ThrowsAsync<WinRmException>(() => CountAsync(strict, new byte[32]))).StatusCode);

        // A wrong binding is refused even when none is required.
        Assert.Equal(2, await CountAsync(lenient, null));
        Assert.Equal(401, (await Assert.ThrowsAsync<WinRmException>(() => CountAsync(lenient, new byte[32]))).StatusCode);
    }

    /// <summary>The caller of the server does TLS, and gives it the binding of the certificate.</summary>
    [Fact]
    public async Task TlsDoneByTheCaller()
    {
        using var certificates = new Certificates();
        var certificate = certificates.IssueServer().TargetCertificate;
        var binding = ChannelBindings.TlsServerEndPoint(certificate);
        var server = new WinRmServer(Options(null, requireChannelBinding: true), Service());
        await Assert.ThrowsAsync<ArgumentException>(() => server.ServeAsync(new MemoryStream(), WinRmServerTls.Terminated));
        foreach (var hash in new[] { SHA256.HashData(certificate.RawData), new byte[32] })
        {
            var (near, far) = Duplex.Create();
            var serving = server.ServeAsync(far, WinRmServerTls.Terminated, binding);
            await using (var client = new WinRmClient(new WinRmOptions
            {
                ServerName = "localhost",
                Connector = new GivenStream(new ConnectedStream(near, IsTlsTerminated: true)),
                Credential = new("alice", TestServer.Password),
                Authentication = WinRmAuthentication.Ntlm,
                TlsServerEndPointHash = hash,
            }))
            {
                if (hash[0] == 0 && hash[1] == 0)
                {
                    await Assert.ThrowsAsync<WinRmException>(() => client.ConnectAsync());
                }
                else
                {
                    Assert.Equal(2, await client.QueryAsync(Query).CountAsync());
                }
            }

            await serving.WaitAsync(TimeSpan.FromSeconds(60));
        }
    }

    /// <summary>The idle timeout covers the handshake.</summary>
    [Fact]
    public async Task ASilentClientIsDroppedBeforeTheHandshake()
    {
        using var certificates = new Certificates();
        await using var server = new TestServer(
            Service(),
            Options(certificates.IssueServer(), idleTimeout: TimeSpan.FromMilliseconds(300)));
        await using var client = new RawClient(await server.ConnectAsync());
        Assert.Null(await client.ReceiveAsync());
    }

    [Fact]
    public async Task CallsAreCanceledOverTls()
    {
        using var certificates = new Certificates();
        var called = new TaskCompletionSource();
        var canceled = new TaskCompletionSource();
        var service = new ScriptedService(async (_, token) =>
        {
            called.SetResult();
            using var registration = token.Register(canceled.SetResult);
            await Task.Delay(Timeout.Infinite, token);
            return "";
        });
        await using var server = new TestServer(service, Options(certificates.IssueServer()));
        using var cancellation = new CancellationTokenSource();
        await using var transport = new WinRmTransport(server.Client() with
        {
            TlsOptions = new WinRmTlsOptions { TrustServerCertificate = true },
        });
        var call = transport.SendAsync("a", cancellationToken: cancellation.Token);
        await called.Task.WaitAsync(TimeSpan.FromSeconds(60));
        await cancellation.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => call);
        await canceled.Task.WaitAsync(TimeSpan.FromSeconds(60));
    }
}
