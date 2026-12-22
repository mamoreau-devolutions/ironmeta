using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Server;
using Devolutions.IronLdap.Tests.Client;
using Devolutions.IronLdap.Tests.Server;
using Xunit;

namespace Devolutions.IronLdap.Tests.Discovery;

/// <summary>Finding the domain controllers of a domain, and choosing one.</summary>
public class LocatorTests
{
    private const string Service = "_ldap._tcp.dc._msdcs.example.com";
    private const DomainControllerFlags Closest = DomainControllerFlags.ClosestSite | DomainControllerFlags.Writable;

    private static readonly LdapClientOptions Options = new()
    {
        ServerName = "example.com",
        Authentication = TestServer.Simple,
        AllowCleartextPassword = true,
    };

    private static SrvRecord Record(string host, int priority = 0, int weight = 100) =>
        new(host, 389, priority, weight);

    private static NetlogonResponse Ping(
        string host, DomainControllerFlags flags = Closest, string clientSite = "Here") => new()
        {
            DnsDomainName = "example.com",
            NetBiosDomainName = "EXAMPLE",
            DnsHostName = host,
            Flags = flags,
            ClientSiteName = clientSite,
        };

    private static TestServer Start(NetlogonResponse? ping) =>
        TestServer.Start(new LdapServerOptions { Netlogon = ping });

    private static IPEndPoint At(TestServer server) => new(IPAddress.Loopback, server.Port);

    [Fact]
    public async Task OrderOfTheControllers()
    {
        var resolver = new Records
        {
            [Service] =
            [
                Record("late.example.com", 9),
                Record("heavy.example.com", 0, 900),
                Record("light.example.com", 0, 100),
                Record("never.example.com", 0, 0),
                Record("HEAVY.example.com."),

                // DNS does not prove anything: a server elsewhere must not get the credentials.
                Record("dc.example.net"),
                Record("example.com"),
                Record("notexample.com"),
                Record("bad_name!.example.com"),
            ],
        };
        var locator = new DomainControllerLocator { Resolver = resolver };
        var firsts = new Dictionary<string, int>();
        for (var i = 0; i < 2000; i++)
        {
            var found = (await locator.FindAsync("example.com.")).Select(name => name.ToLowerInvariant()).ToList();
            Assert.Equal(4, found.Distinct().Count());
            Assert.Equal((4, "late.example.com"), (found.Count, found[^1]));
            firsts[found[0]] = firsts.GetValueOrDefault(found[0]) + 1;
        }

        Assert.InRange(firsts["light.example.com"], 100, 300);
        Assert.InRange(firsts["heavy.example.com"], 1650, 1900);

        // The controllers of a site go first, and the primary domain controller has its own record.
        resolver["_ldap._tcp.Here._sites.dc._msdcs.example.com"] = [Record("late.example.com", 50)];
        resolver["_ldap._tcp.pdc._msdcs.example.com"] = [Record("pdc.example.com")];
        Assert.Equal("late.example.com", (await locator.FindAsync("example.com", "Here"))[0]);
        var primary = new DomainControllerLocator
        {
            Resolver = resolver,
            Required = DomainControllerFlags.PrimaryDomainController,
        };
        Assert.Equal(["pdc.example.com"], await primary.FindAsync("example.com"));
        Assert.Empty(await locator.FindAsync("example.org"));
    }

    /// <summary>It goes past the servers that do not answer, or are not what is needed, to one that is.</summary>
    [Fact]
    public async Task Failover()
    {
        await using var other = Start(Ping("other.example.com") with { DnsDomainName = "example.org" });
        await using var paused = Start(Ping("paused.example.com") with { IsPaused = true });
        await using var readOnly = Start(Ping("ro.example.com", DomainControllerFlags.ClosestSite));
        await using var plain = Start(null);
        await using var good = Start(Ping("good.example.com"));
        using var silent = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        silent.Start();
        var servers = new Dictionary<string, IPEndPoint?>
        {
            ["unreachable.example.com"] = null,
            ["silent.example.com"] = (IPEndPoint)silent.LocalEndpoint,
            ["other.example.com"] = At(other),
            ["paused.example.com"] = At(paused),
            ["ro.example.com"] = At(readOnly),
            ["plain.example.com"] = At(plain),
            ["good.example.com"] = At(good),
        };
        var connector = new RecordingConnector((host, _) => servers[host]);
        var resolver = new Records { [Service] = [.. servers.Keys.Select((host, i) => Record(host, i))] };
        var locator = new DomainControllerLocator
        {
            Resolver = resolver,
            Required = DomainControllerFlags.Writable,
            AttemptTimeout = TimeSpan.FromSeconds(5),
        };
        var options = Options with { Connector = connector };
        await using (var client = await locator.ConnectAsync(options))
        {
            // The connection is ready, and bound.
            Assert.True(
                (await client.FindAsync(TestServer.Base, SearchScope.BaseObject, "(objectClass=*)")).Result.IsSuccess);
            Assert.StartsWith("dn:", await client.WhoAmIAsync(), StringComparison.Ordinal);
            Assert.Equal("good.example.com", (await client.PingAsync())!.DnsHostName);
            Assert.Null(await client.PingAsync("example.org"));
        }

        Assert.Equal(servers.Keys.Select(host => $"{host}:389"), connector.Calls);

        // Without the last one, the error has the reason for each.
        resolver[Service].RemoveAt(resolver[Service].Count - 1);
        var error = await Assert.ThrowsAsync<LdapServerNotFoundException>(() => locator.ConnectAsync(options));
        Assert.Equal(servers.Keys.SkipLast(1), error.Failures.Select(failure => failure.Server));
        Assert.IsType<InvalidOperationException>(error.Failures[0].Error);
        Assert.IsType<TimeoutException>(error.Failures[1].Error);
        Assert.Contains("ro.example.com: the domain controller is not Writable",
            error.Message, StringComparison.Ordinal);
        Assert.Empty((await Assert.ThrowsAsync<LdapServerNotFoundException>(
            () => locator.ConnectAsync(options with { ServerName = "example.org" }))).Failures);

        // One server and a choice of servers contradict each other.
        await Assert.ThrowsAsync<ArgumentException>(() => locator.ConnectAsync(options with { Host = "10.0.0.1" }));
    }

    /// <summary>A wrong password goes to one controller: several would lock the account out.</summary>
    [Fact]
    public async Task RefusedPasswordEndsTheSearch()
    {
        await using var first = Start(Ping("dc1.example.com"));
        await using var second = Start(Ping("dc2.example.com"));
        var connector = new RecordingConnector((host, _) => At(host[2] == '1' ? first : second));
        var locator = new DomainControllerLocator
        {
            Resolver = new Records { [Service] = [Record("dc1.example.com"), Record("dc2.example.com", 1)] },
        };
        var options = Options with
        {
            Connector = connector,
            Authentication = LdapAuthentication.Simple(TestServer.Admin, "wrong"),
        };
        await locator.ConnectAsync(options).AssertFailsAsync(ResultCode.InvalidCredentials);
        Assert.Equal(["dc1.example.com:389"], connector.Calls);
    }

    /// <summary>So does a refused certificate, once shown to the user; the clock stops meanwhile.</summary>
    [Fact]
    public async Task RefusedCertificateEndsTheSearch()
    {
        using var certificates = new Certificates();
        await using var server = TestServer.Start(new LdapServerOptions
        {
            Netlogon = Ping("dc1.example.com"),
            Certificate = certificates.IssueServer("dc1.example.com"),
        });
        var port = server.Listen(isLdaps: true);
        var connector = new RecordingConnector((_, _) => new IPEndPoint(IPAddress.Loopback, port));
        var shown = new List<string>();
        var locator = new DomainControllerLocator
        {
            Resolver = new Records { [Service] = [Record("dc1.example.com"), Record("dc2.example.com", 1)] },
            AttemptTimeout = TimeSpan.FromSeconds(3),
        };
        LdapClientOptions Trusting(bool answer) => Options with
        {
            Connector = connector,
            Tls = LdapTlsMode.Ldaps,
            TlsOptions = new LdapTlsOptions
            {
                CertificateValidationCallback = (sender, _, _, errors) =>
                {
                    Assert.NotEqual(SslPolicyErrors.None, errors);
                    shown.Add(((SslStream)sender).TargetHostName);
                    Thread.Sleep(TimeSpan.FromSeconds(4));
                    return answer;
                },
            },
        };
        await Assert.ThrowsAsync<AuthenticationException>(() => locator.ConnectAsync(Trusting(false)));
        Assert.Equal(["dc1.example.com:636"], connector.Calls);
        await using var client = await locator.ConnectAsync(Trusting(true));
        Assert.True(client.IsTls);
        Assert.Equal(["dc1.example.com", "dc1.example.com"], shown);
    }

    /// <summary>The first controller tells which site the client is in: then one of that site serves it.</summary>
    [Fact]
    public async Task ClosestSite()
    {
        const string SiteService = "_ldap._tcp.Here._sites.dc._msdcs.example.com";
        await using var far = Start(Ping("far.example.com", DomainControllerFlags.Writable));
        await using var near = Start(Ping("near.example.com"));
        var reachable = new HashSet<string> { "far.example.com", "near.example.com" };
        var connector = new RecordingConnector(
            (host, _) => reachable.Contains(host) ? At(host[0] == 'f' ? far : near) : null);
        var options = Options with { Connector = connector };
        var resolver = new Records
        {
            [Service] = [Record("far.example.com"), Record("near.example.com", 1)],
            [SiteService] = [Record("near.example.com")],
        };
        var locator = new DomainControllerLocator { Resolver = resolver };
        async Task<string> HostAsync(DomainControllerLocator of)
        {
            connector.Calls.Clear();
            await using var client = await of.ConnectAsync(options);
            Assert.NotEmpty(await client.WhoAmIAsync());
            return (await client.PingAsync())!.DnsHostName;
        }

        Assert.Equal("near.example.com", await HostAsync(locator));
        Assert.Equal(["far.example.com:389", "near.example.com:389"], connector.Calls);

        // Given the site, it goes there first.
        Assert.Equal("near.example.com", await HostAsync(new() { Resolver = resolver, SiteName = "Here" }));
        Assert.Equal(["near.example.com:389"], connector.Calls);

        // Without a controller there, or if DNS fails, the first one does.
        reachable.Remove("near.example.com");
        Assert.Equal("far.example.com", await HostAsync(locator));
        reachable.Add("near.example.com");
        resolver.Remove(SiteService);
        Assert.Equal("far.example.com", await HostAsync(locator));
        resolver.Failing.Add(SiteService);
        Assert.Equal("far.example.com", await HostAsync(locator));
    }

    /// <summary>A controller that answered is not given up for one of the site whose certificate is refused.</summary>
    [Fact]
    public async Task ClosestSiteWithoutTrust()
    {
        using var certificates = new Certificates();
        LdapServerOptions Of(string host, string certificate, DomainControllerFlags flags) =>
            new() { Netlogon = Ping(host, flags), Certificate = certificates.IssueServer(certificate) };
        await using var far = TestServer.Start(
            Of("far.example.com", "far.example.com", DomainControllerFlags.Writable));
        await using var near = TestServer.Start(Of("near.example.com", "other.example.com", Closest));
        var connector = new RecordingConnector((host, _) => At(host[0] == 'f' ? far : near));
        var locator = new DomainControllerLocator
        {
            Resolver = new Records
            {
                [Service] = [Record("far.example.com")],
                ["_ldap._tcp.Here._sites.dc._msdcs.example.com"] = [Record("near.example.com")],
            },
        };
        await using var client = await locator.ConnectAsync(Options with
        {
            Connector = connector,
            Tls = LdapTlsMode.StartTls,
            TlsOptions = new LdapTlsOptions { CertificateAuthorities = [certificates.Authority] },
        });
        Assert.Equal("far.example.com", (await client.PingAsync())!.DnsHostName);
        Assert.Equal(["far.example.com:389", "near.example.com:389"], connector.Calls);
    }

    /// <summary>DNS may fail for the site or for the domain, when the other answer has controllers.</summary>
    [Fact]
    public async Task HalfOfTheAnswers()
    {
        const string SiteService = "_ldap._tcp.Here._sites.dc._msdcs.example.com";
        var resolver = new Records
        {
            [Service] = [Record("dc.example.com")],
            [SiteService] = [Record("near.example.com")],
        };
        var locator = new DomainControllerLocator { Resolver = resolver };
        resolver.Failing.Add(SiteService);
        Assert.Equal(["dc.example.com"], await locator.FindAsync("example.com", "Here"));
        resolver.Failing.Add(Service);
        await Assert.ThrowsAsync<IOException>(() => locator.FindAsync("example.com", "Here"));
        resolver.Failing.Remove(SiteService);
        Assert.Equal(["near.example.com"], await locator.FindAsync("example.com", "Here"));

        // No controller in the site: that is no answer.
        resolver.Remove(SiteService);
        await Assert.ThrowsAsync<IOException>(() => locator.FindAsync("example.com", "Here"));
    }

    /// <summary>A list of servers of any kind, without DNS.</summary>
    [Fact]
    public async Task ListOfServers()
    {
        await using var server = Start(null);
        var connector = new RecordingConnector((host, _) => host == "b" ? At(server) : null);
        await using var client = await new DomainControllerLocator().ConnectAsync(
            Options with { Connector = connector, Port = 1389 },
            ["a", "b", "c"]);
        Assert.NotEmpty(await client.WhoAmIAsync());
        Assert.Equal(["a:1389", "b:1389"], connector.Calls);
    }

    /// <summary>The referrals of Active Directory name domains, not servers.</summary>
    [Fact]
    public async Task ReferralToADomain()
    {
        await using var server = Start(Ping("dc.child.example.com") with { DnsDomainName = "child.example.com" });
        var connector = new RecordingConnector((_, _) => At(server));
        await using var follower = new ReferralFollower(Options with { Connector = connector })
        {
            Locator = new DomainControllerLocator
            {
                Resolver = new Records
                {
                    ["_ldap._tcp.dc._msdcs.child.example.com"] =
                    [Record("dc.child.example.com")]
                },
            },
        };
        await follower.ConnectAsync(LdapUrl.Parse("ldap://child.example.com/DC=child,DC=example,DC=com"));
        await follower.ConnectAsync(LdapUrl.Parse("ldap://host.example.com/"));
        Assert.Equal(["dc.child.example.com:389", "host.example.com:389"], connector.Calls);
    }

    /// <summary>DNS as a dictionary.</summary>
    private sealed class Records : Dictionary<string, List<SrvRecord>>, ISrvResolver
    {
        public HashSet<string> Failing { get; } = [];

        public ValueTask<IReadOnlyList<SrvRecord>> ResolveAsync(
            string name, CancellationToken cancellationToken = default) =>
            Failing.Contains(name)
                ? throw new IOException("DNS does not answer")
                : ValueTask.FromResult<IReadOnlyList<SrvRecord>>(this.GetValueOrDefault(name, []));
    }
}
