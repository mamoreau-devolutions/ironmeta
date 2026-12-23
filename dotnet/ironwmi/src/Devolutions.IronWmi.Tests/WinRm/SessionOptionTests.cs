using System.Collections.Concurrent;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronMeta.Security;
using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.Tests.Server;
using Devolutions.IronWmi.WinRm;
using Xunit;

namespace Devolutions.IronWmi.Tests.WinRm;

/// <summary>What Windows has as options of a CIM session.</summary>
public class SessionOptionTests
{
    [Theory]
    [InlineData(null, "HTTP/localhost")]
    [InlineData("HTTP/localhost:5985", "HTTP/localhost:5985")]
    public async Task ServiceName(string? name, string expected)
    {
        await using var server = new TestServer(new WmiService(TestRepository.CreateSmall()));
        var factory = new RecordingFactory();
        await using var client = new WinRmClient(server.Client() with { TargetName = name, SecurityContextFactory = factory });
        await client.ConnectAsync();
        Assert.Equal(expected, Assert.Single(factory.Names));
    }

    [Fact]
    public async Task Locale()
    {
        var requests = new ConcurrentQueue<string>();
        var service = new ScriptedService((envelope, _) =>
        {
            requests.Enqueue(envelope);
            throw new InvalidOperationException("seen");
        });
        await using var server = new TestServer(service);
        await using var client = new WinRmClient(server.Client() with { Locale = "fr-CA" });
        Assert.Equal("fr-CA", client.Locale);
        await Assert.ThrowsAnyAsync<Exception>(async () => await client.QueryAsync("SELECT * FROM X").CountAsync());
        Assert.True(requests.TryDequeue(out var request));
        Assert.Contains("Locale xml:lang=\"fr-CA\"", request, StringComparison.Ordinal);
        Assert.Contains("DataLocale xml:lang=\"fr-CA\"", request, StringComparison.Ordinal);
    }

    /// <summary>The certificates of the test do not say where to ask if they were revoked.</summary>
    [Theory]
    [InlineData(X509RevocationMode.NoCheck, true)]
    [InlineData(X509RevocationMode.Online, false)]
    public async Task Revocation(X509RevocationMode mode, bool isAccepted)
    {
        using var certificates = new Certificates();
        await using var server = new TestServer(
            new WmiService(TestRepository.CreateSmall()),
            TestServer.Options(certificate: certificates.IssueServer()));
        await using var client = new WinRmClient(server.Client() with
        {
            TlsOptions = new WinRmTlsOptions
            {
                CertificateAuthorities = [certificates.Authority],
                ExcludeSystemRoots = true,
                RevocationMode = mode,
            },
        });
        if (isAccepted)
        {
            await client.ConnectAsync();
        }
        else
        {
            await Assert.ThrowsAnyAsync<AuthenticationException>(() => client.ConnectAsync());
        }
    }

    private sealed class RecordingFactory : ISecurityContextFactory
    {
        public ConcurrentQueue<string> Names { get; } = new();

        public ISecurityContext CreateClient(ClientSecurityOptions options)
        {
            Names.Enqueue(options.TargetName);
            return SspiSecurityContextFactory.Instance.CreateClient(options);
        }

        public ISecurityContext CreateServer(ServerSecurityOptions options) => throw new NotSupportedException();
    }
}
