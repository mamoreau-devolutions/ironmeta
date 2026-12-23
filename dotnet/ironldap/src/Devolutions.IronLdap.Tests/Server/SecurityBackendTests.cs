using System.Collections.Concurrent;
using System.Net;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Proxy;
using Devolutions.IronLdap.Server;
using Devolutions.IronLdap.Tests.Client;
using Devolutions.IronLdap.Tests.Connector;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Xunit;

namespace Devolutions.IronLdap.Tests.Server;

/// <summary>Which security library binds: the portable one, or that of Windows.</summary>
public sealed class SecurityBackendTests : IDisposable
{
    private const string RemoteUrl = "ldap://remote.example.com/OU=Remote,DC=example,DC=com";

    /// <summary>
    /// The account of these tests; that of the lab when they run as it, as those of <see cref="LiveTests"/> can. No domain
    /// otherwise: Windows would look for its controllers, and take its time.
    /// </summary>
    private static readonly NetworkCredential s_account = IsCurrentUser
        ? new(Variable("IRONLDAP_TEST_USER")!.Split('\\')[^1], Variable("IRONLDAP_TEST_PASSWORD"))
        : new(CurrentUserTests.Users.Alice.UserName, TestServer.Password);

    private readonly Certificates _certificates = new();

    /// <summary>What each context was asked for.</summary>
    private readonly ConcurrentQueue<ClientSecurityOptions> _asked = new();

    public void Dispose() => _certificates.Dispose();

    /// <summary>With a security layer in clear, and a channel binding that the server requires on TLS.</summary>
    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm, SecurityBackend.System, LdapTlsMode.None)]
    [InlineData(SecurityPackage.Ntlm, SecurityBackend.System, LdapTlsMode.StartTls)]
    [InlineData(SecurityPackage.Ntlm, SecurityBackend.System, LdapTlsMode.Ldaps)]
    [InlineData(SecurityPackage.Negotiate, SecurityBackend.System, LdapTlsMode.None)]
    [InlineData(SecurityPackage.Negotiate, SecurityBackend.System, LdapTlsMode.Ldaps)]
    [InlineData(SecurityPackage.Negotiate, SecurityBackend.Auto, LdapTlsMode.None)]
    [InlineData(SecurityPackage.Negotiate, SecurityBackend.Portable, LdapTlsMode.Ldaps)]
    public async Task AnAccountBinds(SecurityPackage package, SecurityBackend backend, LdapTlsMode tls)
    {
        SkipWithoutWindows(backend);
        await using var server = Start();
        var options = Options(server, tls);
        await CheckAsync(
            Account(backend, package),
            authentication => LdapClient.ConnectAsync(options with { Authentication = authentication }));
    }

    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm, SecurityBackend.System, LdapTlsMode.None)]
    [InlineData(SecurityPackage.Ntlm, SecurityBackend.System, LdapTlsMode.Ldaps)]
    [InlineData(SecurityPackage.Negotiate, SecurityBackend.Auto, LdapTlsMode.None)]
    [InlineData(SecurityPackage.Negotiate, SecurityBackend.System, LdapTlsMode.StartTls)]
    public async Task TheCurrentUserBinds(SecurityPackage package, SecurityBackend backend, LdapTlsMode tls)
    {
        await using var server = Start();
        var options = Options(server, tls);
        await CheckAsync(
            CurrentUser(backend, package),
            authentication => BeginAsUserAsync(
                () => LdapClient.ConnectAsync(options with { Authentication = authentication })));
    }

    /// <summary>What a client opens later has its library too: a referral, a domain controller, a proxy's connection.</summary>
    [SkippableTheory]
    [InlineData(SecurityBackend.System, false)]
    [InlineData(SecurityBackend.System, true)]
    [InlineData(SecurityBackend.Portable, false)]
    public async Task LaterConnectionsKeepTheLibrary(SecurityBackend backend, bool isCurrentUser)
    {
        SkipWithoutWindows(backend);
        await using var server = Start();
        var credentials = isCurrentUser ? CurrentUser(backend) : Account(backend);
        var options = Options(server, LdapTlsMode.None) with { Authentication = LdapAuthentication.Sasl(credentials) };
        var locating = options with { ServerName = "127.0.0.1", Host = null };
        await using var follower = new ReferralFollower(options)
        {
            AddressMap = (_, _) => ("127.0.0.1", server.Port),
        };
        await AssertIsAliceAsync(await BeginAsync(() => follower.ConnectAsync(LdapUrl.Parse(RemoteUrl))));
        await using (var located = await BeginAsync(
            () => new DomainControllerLocator().ConnectAsync(locating, ["127.0.0.1"])))
        {
            await AssertIsAliceAsync(located);
        }

        var proxy = new LdapProxy(new LdapProxyOptions { Upstream = options });
        var (near, far) = Duplex.Create();
        var serving = BeginAsync(async () =>
        {
            await proxy.TerminateAsync(far, new Everyone());
            return true;
        });
        await using (var client = await LdapClient.ConnectAsync(
            new ConnectedStream(near),
            Options(server, LdapTlsMode.None) with { Authentication = LdapAuthentication.Simple("CN=Gateway", "token") }))
        {
            await AssertIsAliceAsync(client);

            // The proxy binds again for the client's next bind.
            await client.BindAsync(LdapAuthentication.Simple("CN=Gateway", "token"));
            await AssertIsAliceAsync(client);
        }

        await serving.WaitAsync(ScriptedServer.Patience);
        Assert.True(_asked.Count >= 3, $"{_asked.Count}");
        Assert.All(_asked, asked => Assert.Equal((backend, isCurrentUser), (asked.Backend, asked.UseCurrentUser)));

        async Task<T> BeginAsync<T>(Func<Task<T>> begin)
        {
            if (!isCurrentUser)
            {
                return await begin();
            }

            return await BeginAsUserAsync(begin);
        }
    }

    [SkippableFact]
    public async Task AWrongPasswordIsRefused()
    {
        SkipWithoutWindows(SecurityBackend.System);
        await using var server = Start();
        var credentials = new LdapCredentials
        {
            Backend = SecurityBackend.System,
            Credential = new NetworkCredential("alice", "other"),
        };
        foreach (var tls in new[] { LdapTlsMode.None, LdapTlsMode.Ldaps })
        {
            var error = await Assert.ThrowsAsync<LdapResultException>(() => LdapClient.ConnectAsync(
                Options(server, tls) with { Authentication = LdapAuthentication.Sasl(credentials) }));
            Assert.Equal(ResultCode.InvalidCredentials, error.ResultCode);
        }
    }

    /// <summary>What the chosen library cannot do is an error, and the connection goes on.</summary>
    [Fact]
    public async Task NoLibraryTakesOverFromAnother()
    {
        await using var server = Start();
        await using var client = await LdapClient.ConnectAsync(Options(server, LdapTlsMode.None));
        LdapCredentials[] impossible =
        [
            new() { Backend = SecurityBackend.Portable, Credential = null, UseCurrentUser = true },
            new()
            {
                Backend = SecurityBackend.System,
                Credential = s_account,
                KdcUrl = new Uri("tcp://kdc.example.com:88"),
            },
        ];
        foreach (var credentials in impossible)
        {
            foreach (var authentication in new[]
            {
                LdapAuthentication.Sasl(credentials), LdapAuthentication.Sicily(credentials),
            })
            {
                // Elsewhere than on Windows, there is no other library: also a NotSupportedException.
                await Assert.ThrowsAnyAsync<NotSupportedException>(() => client.BindAsync(authentication));
            }
        }

        Assert.Equal("", await client.WhoAmIAsync());
    }

    /// <summary>A KDC alone, such as the KDC proxy of a gateway, is for the portable library too.</summary>
    [Fact]
    public async Task TheKdcOfAConnectionIsForThePortableLibrary()
    {
        await using var server = Start();
        var kdc = new Uri("https://gateway.example.com/KdcProxy/token");
        await using var client = await LdapClient.ConnectAsync(
            new ConnectedStream(await TestListener.OpenAsync(server.Port)) { KdcUrl = kdc },
            Options(server, LdapTlsMode.None) with
            {
                Authentication = LdapAuthentication.Sasl(Account(SecurityBackend.System)),
            });
        await AssertIsAliceAsync(client);
        var asked = Assert.Single(_asked);
        Assert.Equal((SecurityBackend.Portable, kdc), (asked.Backend, asked.KdcUrl));
    }

    private static void SkipWithoutWindows(SecurityBackend backend) => Skip.If(
        backend == SecurityBackend.System && !OperatingSystem.IsWindows(), "only Windows has its library");

    private static bool IsCurrentUser => Variable("IRONLDAP_TEST_CURRENT_USER") is not null;

    private static string? Variable(string name) =>
        Environment.GetEnvironmentVariable(name) is { Length: > 0 } value ? value : null;

    /// <summary>Starts an operation as the Windows user whose account for the network is that of the tests.</summary>
    private static async Task<T> BeginAsUserAsync<T>(Func<Task<T>> begin)
    {
        if (IsCurrentUser)
        {
            return await begin();
        }

        using var user = CurrentUserTests.LogOn(CurrentUserTests.Users.Alice);
        return await CurrentUserTests.BeginAs(user, begin);
    }

    /// <summary>A SASL and a Sicily bind, then requests and another bind on the connection.</summary>
    private async Task CheckAsync(LdapCredentials credentials, Func<LdapAuthentication, Task<LdapClient>> connect)
    {
        foreach (var authentication in new[]
        {
            LdapAuthentication.Sasl(credentials), LdapAuthentication.Sicily(credentials),
        })
        {
            _asked.Clear();
            await using var client = await connect(authentication);
            await AssertIsAliceAsync(client);
            var asked = Assert.Single(_asked);
            Assert.Equal((credentials.Backend, credentials.UseCurrentUser), (asked.Backend, asked.UseCurrentUser));
            Assert.Equal(client.IsTls, asked.ChannelBinding is not null);
        }

        await using var layered = await connect(LdapAuthentication.Sasl(credentials));
        Assert.Equal(!layered.IsTls, layered.HasSaslLayer);

        // Longer than a buffer of the layer.
        await layered.FindAsync(TestServer.Base, SearchScope.BaseObject, $"(cn={new string('x', 100_000)})");
        await layered.BindAsync(LdapAuthentication.Sasl(Account(SecurityBackend.Auto)));
        await AssertIsAliceAsync(layered);
    }

    private static async Task AssertIsAliceAsync(LdapClient client) =>
        Assert.Equal($"dn:CN=alice,{TestServer.Users}", await client.WhoAmIAsync());

    /// <summary>With the library itself, once it is noted what it was asked for.</summary>
    private ScriptedFactory Factory() => new(options =>
    {
        _asked.Enqueue(options);
        return SecurityContext.CreateClient(options);
    });

    private LdapCredentials Account(SecurityBackend backend, SecurityPackage package = SecurityPackage.Ntlm) => new()
    {
        Package = package,
        Backend = backend,
        Credential = s_account,
        SecurityContextFactory = Factory(),
    };

    private LdapCredentials CurrentUser(SecurityBackend backend, SecurityPackage package = SecurityPackage.Ntlm) => new()
    {
        Package = package,
        Backend = backend,
        Credential = null,
        UseCurrentUser = true,
        SecurityContextFactory = Factory(),
    };

    private TestServer Start() => TestServer.Start(
        new LdapServerOptions
        {
            Certificate = _certificates.IssueServer(),
            ChannelBinding = ChannelBindingCheck.Always,
        },
        TestServer.Directory().Put(
            $"CN=alice,{TestServer.Users}",
            new("objectClass", "user"),
            new("sAMAccountName", s_account.UserName),
            new("userPassword", s_account.Password)));

    private LdapClientOptions Options(TestServer server, LdapTlsMode tls) => server.Options() with
    {
        ServerName = "localhost",
        Host = "127.0.0.1",
        Port = tls == LdapTlsMode.Ldaps ? server.Listen(isLdaps: true) : server.Port,
        Tls = tls,
        TlsOptions = new LdapTlsOptions { CertificateAuthorities = [_certificates.Authority] },
    };

    private sealed class Everyone : LdapProxyAuthenticator
    {
        public override ValueTask AuthenticateAsync(
            string name, ReadOnlyMemory<byte> password, CancellationToken cancellationToken) => ValueTask.CompletedTask;
    }
}
