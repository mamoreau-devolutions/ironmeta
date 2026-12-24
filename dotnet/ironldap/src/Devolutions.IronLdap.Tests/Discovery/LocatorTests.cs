using System.Net.Security;
using System.Security.Authentication;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Server;
using Devolutions.IronLdap.Tests.Client;
using Devolutions.IronLdap.Tests.Server;
using Devolutions.IronMeta.Core;
using Xunit;

namespace Devolutions.IronLdap.Tests.Discovery;

/// <summary>
/// Finding the domain controllers of a domain, and choosing one: servers in memory, and time limits that only a silent
/// one reaches.
/// </summary>
public class LocatorTests
{
    private const string Service = "_ldap._tcp.dc._msdcs.example.com";
    private const DomainControllerFlags Closest = DomainControllerFlags.ClosestSite | DomainControllerFlags.Writable;

    /// <summary>Long enough for a busy computer: only a test that hangs gets there.</summary>
    private static readonly TimeSpan Ample = TimeSpan.FromMinutes(5);

    private static readonly LdapClientOptions Options = new()
    {
        ConnectTimeout = Ample,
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

    private static LdapServer Server(NetlogonResponse? ping) => Server(new LdapServerOptions { Netlogon = ping });

    private static LdapServer Server(LdapServerOptions options) => new(TestServer.Directory(), options);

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
        var locator = new DomainControllerLocator { Resolver = resolver, AttemptTimeout = Ample };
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
        var servers = new Dictionary<string, LdapServer?>
        {
            ["unreachable.example.com"] = null,
            ["other.example.com"] = Server(Ping("other.example.com") with { DnsDomainName = "example.org" }),
            ["paused.example.com"] = Server(Ping("paused.example.com") with { IsPaused = true }),
            ["ro.example.com"] = Server(Ping("ro.example.com", DomainControllerFlags.ClosestSite)),
            ["plain.example.com"] = Server((NetlogonResponse?)null),
            ["good.example.com"] = Server(Ping("good.example.com")),
        };
        await using var connector = new MemoryConnector(host => servers[host]);
        var resolver = new Records { [Service] = [.. servers.Keys.Select((host, i) => Record(host, i))] };
        var locator = new DomainControllerLocator
        {
            Resolver = resolver,
            Required = DomainControllerFlags.Writable,
            AttemptTimeout = Ample,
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
        Assert.Contains("ro.example.com: the domain controller is not Writable",
            error.Message, StringComparison.Ordinal);
        Assert.Empty((await Assert.ThrowsAsync<LdapServerNotFoundException>(
            () => locator.ConnectAsync(options with { ServerName = "example.org" }))).Failures);

        // One server and a choice of servers contradict each other.
        await Assert.ThrowsAsync<ArgumentException>(() => locator.ConnectAsync(options with { Host = "10.0.0.1" }));
    }

    /// <summary>A server that says nothing has its own time only: the next one is tried after it.</summary>
    [Fact]
    public async Task SilentServers()
    {
        await using var connector = new MemoryConnector(_ => null) { IsSilent = true };
        var locator = new DomainControllerLocator
        {
            Resolver = new Records { [Service] = [Record("dc1.example.com"), Record("dc2.example.com", 1)] },
            AttemptTimeout = TimeSpan.FromMilliseconds(100),
        };
        var error = await Assert.ThrowsAsync<LdapServerNotFoundException>(
            () => locator.ConnectAsync(Options with { Connector = connector }));
        Assert.Equal(["dc1.example.com:389", "dc2.example.com:389"], connector.Calls);
        Assert.All(error.Failures, failure => Assert.IsType<TimeoutException>(failure.Error));
    }

    /// <summary>A wrong password goes to one controller: several would lock the account out.</summary>
    [Fact]
    public async Task RefusedPasswordEndsTheSearch()
    {
        await using var connector = new MemoryConnector(host => Server(Ping(host)));
        var locator = new DomainControllerLocator
        {
            AttemptTimeout = Ample,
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
        var server = Server(new LdapServerOptions
        {
            Netlogon = Ping("dc1.example.com"),
            Certificate = certificates.IssueServer("dc1.example.com"),
        });
        await using var connector = new MemoryConnector(_ => server);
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
        var far = Server(Ping("far.example.com", DomainControllerFlags.Writable));
        var near = Server(Ping("near.example.com"));
        var reachable = new HashSet<string> { "far.example.com", "near.example.com" };
        await using var connector = new MemoryConnector(
            host => reachable.Contains(host) ? host[0] == 'f' ? far : near : null);
        var options = Options with { Connector = connector };
        var resolver = new Records
        {
            [Service] = [Record("far.example.com"), Record("near.example.com", 1)],
            [SiteService] = [Record("near.example.com")],
        };
        var locator = new DomainControllerLocator { Resolver = resolver, AttemptTimeout = Ample };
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
        Assert.Equal("near.example.com", await HostAsync(new()
        {
            Resolver = resolver,
            SiteName = "Here",
            AttemptTimeout = Ample,
        }));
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

    /// <summary>
    /// A site whose controllers say nothing: with a controller at hand, the client does not wait for each of them.
    /// </summary>
    [Fact]
    public async Task ClosestSiteThatIsSilent()
    {
        var far = Server(Ping("far.example.com", DomainControllerFlags.Writable));
        await using var connector = new MemoryConnector(_ => far) { SilentHosts = "near" };
        var locator = new DomainControllerLocator
        {
            AttemptTimeout = TimeSpan.FromSeconds(2),
            Resolver = new Records
            {
                [Service] = [Record("far.example.com")],
                ["_ldap._tcp.Here._sites.dc._msdcs.example.com"] =
                    [.. Enumerable.Range(0, 20).Select(i => Record($"near{i}.example.com"))],
            },
        };
        Assert.Equal("far.example.com", (await locator.LocateAsync(Options with { Connector = connector })).Name);
        Assert.InRange(connector.Calls.Count, 2, 3);
    }

    /// <summary>Where a controller is, without a bind, and again once it is gone.</summary>
    [Fact]
    public async Task Locate()
    {
        var servers = new Dictionary<string, LdapServer?>
        {
            ["far.example.com"] = Server(Ping("far.example.com", DomainControllerFlags.Writable)),
            ["near.example.com"] = Server(Ping("near.example.com")),
        };
        await using var connector = new MemoryConnector(host => servers[host]);
        var locator = new DomainControllerLocator
        {
            AttemptTimeout = Ample,
            Resolver = new Records
            {
                [Service] = [Record("far.example.com"), Record("near.example.com", 1)],
                ["_ldap._tcp.Here._sites.dc._msdcs.example.com"] = [Record("near.example.com")],
            },
        };
        var options = Options with
        {
            Connector = connector,
            Authentication = LdapAuthentication.Simple(TestServer.Admin, "wrong"),
        };
        Assert.Equal(new DomainController("near.example.com", Ping("near.example.com")), await locator.LocateAsync(options));

        // Nothing is kept: it asks again.
        servers["near.example.com"] = null;
        Assert.Equal("far.example.com", (await locator.LocateAsync(options)).Name);
        servers["far.example.com"] = null;
        var error = await Assert.ThrowsAsync<LdapServerNotFoundException>(() => locator.LocateAsync(options));
        Assert.Equal(2, error.Failures.Count);
    }

    /// <summary>A controller that answered is not given up for one of the site whose certificate is refused.</summary>
    [Fact]
    public async Task ClosestSiteWithoutTrust()
    {
        using var certificates = new Certificates();
        LdapServerOptions Of(string host, string certificate, DomainControllerFlags flags) =>
            new() { Netlogon = Ping(host, flags), Certificate = certificates.IssueServer(certificate) };
        var far = Server(
            Of("far.example.com", "far.example.com", DomainControllerFlags.Writable));
        var near = Server(Of("near.example.com", "other.example.com", Closest));
        await using var connector = new MemoryConnector(host => host[0] == 'f' ? far : near);
        var locator = new DomainControllerLocator
        {
            AttemptTimeout = Ample,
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
        var locator = new DomainControllerLocator { Resolver = resolver, AttemptTimeout = Ample };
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
        var server = Server((NetlogonResponse?)null);
        await using var connector = new MemoryConnector(host => host == "b" ? server : null);
        await using var client = await new DomainControllerLocator { AttemptTimeout = Ample }.ConnectAsync(
            Options with { Connector = connector, Port = 1389 },
            ["a", "b", "c"]);
        Assert.NotEmpty(await client.WhoAmIAsync());
        Assert.Equal(["a:1389", "b:1389"], connector.Calls);
    }

    /// <summary>
    /// A domain by its short name: from a known domain, from the system, from the directory of a known domain, then from DNS.
    /// </summary>
    [Fact]
    public async Task ShortNames()
    {
        const string Configuration = $"CN=Configuration,{TestServer.Base}";
        var directory = TestServer.Directory()
            .PutNamingContext(Configuration, new PartialAttribute("objectClass", "configuration"))
            .Put($"CN=Partitions,{Configuration}", new PartialAttribute("objectClass", "crossRefContainer"))
            .Put($"CN=System,{TestServer.Base}", new PartialAttribute("objectClass", "container"))
            .Put(
                $"CN=CHILD,CN=Partitions,{Configuration}",
                new("objectClass", "crossRef"),
                new("dnsRoot", "child.example.com"),
                new("nETBIOSName", "CHILD"),
                new("nCName", $"DC=child,{TestServer.Base}"),
                new("systemFlags", "3"));
        foreach (var (partner, flat) in new[] { ("partner.test", "PARTNER"), ("OLDNT", "OLDNT") })
        {
            directory.Put(
                $"CN={partner},CN=System,{TestServer.Base}",
                new("objectClass", "trustedDomain"),
                new("trustPartner", partner),
                new("flatName", flat));
        }

        var known = new LdapServer(directory, new LdapServerOptions { Netlogon = Ping("dc.example.com") });
        var other = Server(Ping("dc.child.example.com") with
        {
            DnsDomainName = "child.example.com",
            NetBiosDomainName = "CHILD",
        });
        await using var connector = new MemoryConnector(host => host switch
        {
            "dc.example.com" => known,
            "dc.child.example.com" => other,
            _ => null,
        });
        var asked = new List<string>();
        var locator = new DomainControllerLocator
        {
            Resolver = new Records
            {
                [Service] = [Record("dc.example.com")],
                ["_ldap._tcp.dc._msdcs.child.example.com"] = [Record("dc.child.example.com")],
                ["_ldap._tcp.dc._msdcs.single"] = [Record("dc.single")],
            },
            AttemptTimeout = Ample,
            KnownDomains = ["gone.example.com", "example.com"],
            ShortNames = new Names(name =>
            {
                asked.Add(name);
                return name == "SYSTEM" ? "system.test." : null;
            }),

            // What the controller must be does not matter for those that are only asked.
            Required = DomainControllerFlags.ClosestSite,
        };
        var options = Options with { Connector = connector };
        Task<string> Find(string name, LdapClientOptions options) =>
            locator.FindDomainAsync(options with { ServerName = name });
        Assert.Equal("example.com", await Find("example", options));
        Assert.Equal("any.test", await Find("any.test.", options));
        Assert.Empty(asked);
        Assert.Equal("system.test", await Find("SYSTEM", options));
        Assert.Equal("child.example.com", await Find("child", options with { Port = 3268 }));
        Assert.Equal("partner.test", await Find("partner", options));
        Assert.Equal("single", await Find("single", options));
        Assert.DoesNotContain("dc.example.com:3268", connector.Calls);

        // The whole way, with one controller for the question and another for the answer.
        await using (var client = await locator.ConnectAsync(options with { ServerName = "CHILD" }))
        {
            Assert.Equal("dc.child.example.com", (await client.PingAsync())!.DnsHostName);
        }

        var located = await locator.LocateAsync(options with { ServerName = "Child" });
        Assert.Equal("dc.child.example.com", located.Name);

        // Unknown, or not known without an account: the error says so, and why a known domain was of no use.
        foreach (var (name, without) in new[] { ("OLDNT", false), ("NOBODY", false), ("CHILD", true) })
        {
            var error = await Assert.ThrowsAsync<LdapServerNotFoundException>(
                () => Find(name, without ? options with { Authentication = null } : options));
            Assert.Equal("gone.example.com", Assert.Single(error.Failures).Server);
        }

        var nothing = new DomainControllerLocator { Resolver = new Records(), ShortNames = null };
        var unknown = await Assert.ThrowsAsync<LdapServerNotFoundException>(
            () => nothing.LocateAsync(options with { ServerName = "NOBODY" }));
        Assert.Contains("short name NOBODY", unknown.Message, StringComparison.Ordinal);

        // A refused password is not tried elsewhere.
        connector.Calls.Clear();
        await Assert.ThrowsAsync<LdapResultException>(() => locator.ConnectAsync(options with
        {
            ServerName = "CHILD",
            Authentication = LdapAuthentication.Simple(TestServer.Admin, "wrong"),
        }));
        Assert.DoesNotContain("dc.child.example.com:389", connector.Calls);
    }

    /// <summary>Windows, asked for a domain that does not exist: nothing, not an error.</summary>
    [SkippableFact]
    public async Task ShortNameUnknownToWindows()
    {
        var resolver = new DomainControllerLocator().ShortNames;
        Skip.If(resolver is null, "Windows only");
        foreach (var name in new[] { "IRONLDAPNONE", "a-name-longer-than-NetBIOS-has" })
        {
            Assert.Null(await resolver.ResolveAsync(name));
        }
    }

    /// <summary>The referrals of Active Directory name domains, not servers.</summary>
    [Fact]
    public async Task ReferralToADomain()
    {
        var server = Server(Ping("dc.child.example.com") with { DnsDomainName = "child.example.com" });
        await using var connector = new MemoryConnector(_ => server);
        await using var follower = new ReferralFollower(Options with { Connector = connector })
        {
            Locator = new DomainControllerLocator
            {
                AttemptTimeout = Ample,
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

    /// <summary>What a system knows.</summary>
    private sealed class Names(Func<string, string?> find) : IShortNameResolver
    {
        public ValueTask<string?> ResolveAsync(string shortName, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(find(shortName));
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

    /// <summary>
    /// Connects to servers in memory, with TLS from the start on port 636, and records where the client wanted to go.
    /// </summary>
    private sealed class MemoryConnector(Func<string, LdapServer?> map) : IStreamConnector, IAsyncDisposable
    {
        private readonly CancellationTokenSource _stop = new();
        private readonly List<Task> _serving = [];

        public List<string> Calls { get; } = [];

        /// <summary>Connections open, and nobody answers.</summary>
        public bool IsSilent { get; init; }

        /// <summary>The same, for the hosts whose name starts with this.</summary>
        public string? SilentHosts { get; init; }

        public ValueTask<ConnectedStream> ConnectAsync(
            string host, int port, CancellationToken cancellationToken = default)
        {
            Calls.Add($"{host}:{port}");
            var (client, end) = Duplex.Create();
            if (!IsSilent && !(SilentHosts is { } silent && host.StartsWith(silent, StringComparison.Ordinal)))
            {
                // The error of an application's own tunnel, of a type the client does not know.
                var server = map(host) ?? throw new InvalidOperationException($"the gateway cannot reach {host}");
                _serving.Add(server.ServeAsync(end, port == 636, _stop.Token));
            }

            return ValueTask.FromResult(new ConnectedStream(client));
        }

        public async ValueTask DisposeAsync()
        {
            await _stop.CancelAsync();
            try
            {
                await Task.WhenAll(_serving).WaitAsync(Ample);
            }
            catch (Exception e) when (e is OperationCanceledException or IOException or AuthenticationException)
            {
                // Stopped, or the client left, or refused the certificate.
            }

            _stop.Dispose();
        }
    }
}
