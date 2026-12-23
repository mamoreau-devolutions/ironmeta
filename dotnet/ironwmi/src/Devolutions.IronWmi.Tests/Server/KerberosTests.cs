using System.Net;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronMeta.Security;
using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.Tests.Proxy;
using Devolutions.IronWmi.WinRm;
using Devolutions.IronWmi.WinRm.Server;
using Xunit;

namespace Devolutions.IronWmi.Tests.Server;

/// <summary>Kerberos clients of the WinRM server and proxy, with the tickets of a KDC in memory.</summary>
[Collection(NativeHttpTests.Name)]
public class KerberosTests
{
    private const string Query = "SELECT * FROM Win32_OperatingSystem";

    private static readonly KerberosServiceKey Key = new()
    {
        ServicePrincipalName = "HTTP/localhost",
        Realm = TestKdc.Realm,
        Account = new NetworkCredential("svc-winrm", "Another 7 staple ü"),
    };

    /// <summary>The account's password is not that of the user: Kerberos does not check it.</summary>
    private static NetworkCredential Account(string user = "alice", string domain = "") => new(user, "unrelated", domain);

    private static WinRmServerOptions Options(NetworkCredential account, Certificates? certificates = null) => new()
    {
        Accounts = [account],
        SecurityContextFactory = SspiSecurityContextFactory.Instance,
        KerberosKey = Key,
        NetBiosDomainName = "CORP",
        Certificate = certificates?.IssueServer(),
        RequireChannelBinding = certificates is not null,
    };

    private static WinRmOptions Client(TestServer server, TestKdc kdc, WinRmAuthentication authentication) =>
        server.Client() with
        {
            Authentication = authentication,
            Credential = TestKdc.Client,
            KdcUrl = kdc.MemoryUrl,
            TlsOptions = new WinRmTlsOptions { TrustServerCertificate = true },
        };

    [Theory]
    [InlineData(WinRmAuthentication.Kerberos, false)]
    [InlineData(WinRmAuthentication.Kerberos, true)]
    [InlineData(WinRmAuthentication.Negotiate, false)]
    [InlineData(WinRmAuthentication.Negotiate, true)]
    public async Task ServerAccepts(WinRmAuthentication authentication, bool isTls)
    {
        await using var kdc = new TestKdc { Service = Key };
        using var certificates = isTls ? new Certificates() : null;
        await using var server = new TestServer(new WmiService(TestRepository.Create()), Options(Account(), certificates));
        await using var client = new WinRmClient(Client(server, kdc, authentication));
        Assert.Equal("ironwmi test OS", (await client.QueryAsync(Query).FirstAsync()).Text("Caption"));
        Assert.Equal(250, await client.QueryAsync(ProxyHost.Query).CountAsync());
    }

    [Theory]
    [InlineData("alice", "", true)]
    [InlineData("ALICE", "example.com", true)]
    [InlineData("alice", "EXAMPLE", false)]
    [InlineData("alice", "CORP", true)]
    [InlineData("CORP\\alice", "", true)]
    [InlineData("alice@example.com", "", true)]
    [InlineData("bob", "", false)]
    [InlineData("alice", "OTHER", false)]
    [InlineData("alice", "OTHER.COM", false)]
    [InlineData("alice@other.com", "", false)]
    public async Task OnlyAccountsAreAccepted(string user, string domain, bool isAccepted)
    {
        await using var kdc = new TestKdc { Service = Key };
        var service = new ScriptedService((_, _) => throw new InvalidOperationException());
        await using var server = new TestServer(service, Options(Account(user, domain)));
        await using var client = new WinRmClient(Client(server, kdc, WinRmAuthentication.Kerberos));
        if (isAccepted)
        {
            await client.ConnectAsync();
            var identity = Assert.Single(service.Clients);
            Assert.Equal(AuthenticationMethod.Kerberos, identity.Method);
            Assert.Equal("alice@EXAMPLE.COM", identity.Name, ignoreCase: true);
        }
        else
        {
            var error = await Assert.ThrowsAsync<WinRmException>(() => client.ConnectAsync());
            Assert.Equal(WinRmError.AuthenticationFailed, error.Error);
            Assert.Empty(service.Clients);
        }
    }

    /// <summary>The user of a trusted realm is not the user of that name in this one.</summary>
    [Theory]
    [InlineData("alice@EXAMPLE.COM", "", true)]
    [InlineData("alice@OTHER.COM", "", false)]
    [InlineData("alice@OTHER.COM", "OTHER.COM", true)]
    [InlineData("alice@OTHER.COM", "OTHER", false)]
    [InlineData("alice@EXAMPLE.ORG", "EXAMPLE", false)]
    [InlineData("alice@OTHER.COM", "CORP", false)]
    [InlineData("alice@OTHER.COM@EXAMPLE.COM", "", false)]
    [InlineData("alice", "", false)]
    [InlineData("@EXAMPLE.COM", "", false)]
    [InlineData("alice@", "", false)]
    public void Realms(string principal, string domain, bool isAccepted) =>
        Assert.Equal(isAccepted, ClientIdentity.OfPrincipal(principal, Options(Account(domain: domain))) is not null);

    [Fact]
    public async Task NtlmStillWorks()
    {
        await using var server = new TestServer(
            new WmiService(TestRepository.Create()), Options(new NetworkCredential("alice", TestServer.Password, "CORP")));
        foreach (var authentication in new[] { WinRmAuthentication.Ntlm, WinRmAuthentication.Negotiate })
        {
            await using var client = new WinRmClient(server.Client() with { Authentication = authentication });
            Assert.NotEmpty(await client.QueryAsync(Query).ToListAsync());
        }
    }

    /// <summary>The proxy ends Kerberos, and logs in to the server with an account of its own.</summary>
    [Fact]
    public async Task ProxyInjectsCredentials()
    {
        await using var kdc = new TestKdc { Service = Key };
        await using var host = new ProxyHost();
        host.Start(new Devolutions.IronWmi.Proxy.WinRmProxy(host.Upstream), Options(Account()));
        await using var client = new WinRmClient(Client(host.Proxy, kdc, WinRmAuthentication.Kerberos));
        Assert.NotEmpty(await client.QueryAsync(ProxyHost.Query).ToListAsync());
    }

    /// <summary>The library of the security contexts tests what they do.</summary>
    [Fact]
    public async Task TheAuthoritiesOfAKdcProxyReachTheContext()
    {
        using var certificates = new Certificates();
        var authorities = new X509Certificate2Collection(certificates.Authority);
        await using var kdc = new TestKdc { Service = Key };
        await using var server = new TestServer(new WmiService(TestRepository.Create()), Options(Account()));
        var factory = new RecordingFactory();
        await using var client = new WinRmClient(Client(server, kdc, WinRmAuthentication.Kerberos) with
        {
            KdcCertificateAuthorities = authorities,
            SecurityContextFactory = factory,
        });
        await client.ConnectAsync();
        Assert.Same(authorities, factory.Options?.KdcCertificateAuthorities);
    }

    [Fact]
    public async Task OffersKerberosWithAKeyOnly()
    {
        await using var server = new TestServer(new WmiService(TestRepository.Create()), Options(Account()));
        using var http = new HttpClient();
        var url = new Uri($"http://127.0.0.1:{server.Port}/wsman");
        using var response = await http.PostAsync(url, new ByteArrayContent([]));
        Assert.Equal(["Negotiate", "Kerberos"], response.Headers.WwwAuthenticate.Select(h => h.Scheme));
    }

    private sealed class RecordingFactory : ISecurityContextFactory
    {
        public ClientSecurityOptions? Options { get; private set; }

        public ISecurityContext CreateClient(ClientSecurityOptions options)
        {
            Options = options;
            return SspiSecurityContextFactory.Instance.CreateClient(options);
        }

        public ISecurityContext CreateServer(ServerSecurityOptions options) =>
            SspiSecurityContextFactory.Instance.CreateServer(options);
    }
}
