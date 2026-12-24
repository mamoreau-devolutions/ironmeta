using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Server;
using Devolutions.IronLdap.Tests.Discovery;
using Devolutions.IronLdap.Tests.Server;
using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronMeta.Security;
using Xunit;

namespace Devolutions.IronLdap.Tests.Client;

/// <content>Discovery, and the passwords that Active Directory manages.</content>
public partial class LiveTests
{
    /// <summary>Asks the DNS server of the domain controller, as this machine may use another one.</summary>
    private static async Task<DomainControllerLocator> LocatorAsync() => new()
    {
        Resolver = new DnsSrvResolver
        {
            Servers = [.. (await Dns.GetHostAddressesAsync(Host, AddressFamily.InterNetwork))
                .Select(a => new IPEndPoint(a, 53))],
        },
        Required = DomainControllerFlags.Writable | DomainControllerFlags.KeyDistributionCenter,
    };

    [SkippableFact]
    public async Task Discovery()
    {
        var options = Options;
        NetlogonResponse ping;
        await using (var client = await LdapClient.ConnectAsync(options))
        {
            ping = (await client.PingAsync())!;
            Assert.Equal(ping, NetlogonResponse.Decode(ping.Encode()));
            Assert.Equal(ping.DnsDomainName, (await client.PingAsync(ping.DnsDomainName))!.DnsDomainName);
            Assert.Null(await client.PingAsync("ironldap.invalid"));
            Assert.Equal(Domain, ping.NetBiosDomainName, ignoreCase: true);
            Assert.Equal(ping.DnsDomainName, ping.FindDnsDomain(Domain));
        }

        var locator = await LocatorAsync();
        var found = await locator.FindAsync(ping.DnsDomainName);
        Assert.Contains(ping.DnsHostName, found, StringComparer.OrdinalIgnoreCase);
        Assert.NotEmpty(await locator.FindAsync(ping.DnsDomainName, ping.ClientSiteName));
        Assert.Empty(await locator.FindAsync("ironldap.invalid"));
        var located = await locator.LocateAsync(options with { ServerName = ping.DnsDomainName });
        Assert.Equal(located.Name, located.Description.DnsHostName, ignoreCase: true);
        Assert.Equal(ping.DnsForestName, located.Description.DnsForestName);

        // By its short name: from Windows on a computer of the domain, or else from the domain itself.
        var byShortName = new DomainControllerLocator
        {
            Resolver = locator.Resolver,
            KnownDomains = Environment.GetEnvironmentVariable("IRONLDAP_TEST_IN_DOMAIN") == "1"
                ? []
                : [ping.DnsDomainName],
        };
        var fromShortName = await byShortName.LocateAsync(options with { ServerName = Domain });
        Assert.Equal(ping.DnsDomainName, fromShortName.Description.DnsDomainName, ignoreCase: true);
        await Assert.ThrowsAsync<LdapServerNotFoundException>(() => byShortName.LocateAsync(
            options with { ServerName = "IRONLDAPNONE", Authentication = Ntlm() }));
        foreach (var connection in new[] { options, StartTls, Ldaps })
        {
            foreach (var authentication in new[] { Ntlm(), await KerberosAsync($"tcp://{Host}:88") })
            {
                await using var client = await locator.ConnectAsync(
                    connection with { ServerName = ping.DnsDomainName, Authentication = authentication });
                await AssertIdentityAsync(client);
            }
        }
    }

    /// <summary>A KDC proxy whose certificate the system does not trust, but the credentials do.</summary>
    [SkippableFact]
    public async Task KdcProxyWithItsOwnAuthority()
    {
        var options = Options;
        using var certificates = new Certificates();
        using var stop = new CancellationTokenSource();
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var proxy = new KdcProxy(Host, 88, certificates.IssueServer("127.0.0.1"));
        var listening = proxy.ListenAsync(listener, stop.Token);
        string realm;
        await using (var anonymous = await LdapClient.ConnectAsync(options))
        {
            realm = (await anonymous.ReadRootDseAsync()).KerberosRealm!;
        }

        LdapClientOptions Trusting(X509Certificate2Collection? authorities) => options with
        {
            Authentication = LdapAuthentication.Sasl(new LdapCredentials
            {
                Credential = new NetworkCredential(Account, Password, realm),
                Package = SecurityPackage.Kerberos,
                KdcUrl = new Uri($"https://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/KdcProxy"),
                KdcCertificateAuthorities = authorities,
            }),
        };
        using var others = new Certificates();
        var error = await Assert.ThrowsAsync<SecurityContextException>(
            () => LdapClient.ConnectAsync(Trusting([others.Authority])));
        Assert.Equal(SecurityError.NoAuthority, error.Error);
        await using (var client = await LdapClient.ConnectAsync(Trusting([certificates.Authority])))
        {
            await AssertIdentityAsync(client);
        }

        Assert.True(proxy.Requests > 0);
        await stop.CancelAsync();
        await listening.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
    }

    /// <summary>
    /// What Windows LAPS stores, but encrypted here, as the schema of the domain may not have its attributes: read from an
    /// entry, then decrypted with the key of the domain controller, directly, with a KDC proxy, through a gateway, and at an address.
    /// </summary>
    [SkippableFact]
    public async Task EncryptedLapsPassword()
    {
        await using var client = await LdapClient.ConnectAsync(Options with { Authentication = Ntlm() });
        var rootDse = await client.ReadRootDseAsync();
        var sid = ActiveDirectory.SidString(await SidAsync(client))!;
        DpapiNgOptions Dpapi(
            Uri kdc, X509Certificate2Collection? authorities = null, Func<Uri, Uri>? getUrl = null) => new()
            {
                Server = rootDse.DnsHostName!,
                Credential = new NetworkCredential(Account, Password, rootDse.DnsDomain),
                KdcUrl = kdc,
                KdcCertificateAuthorities = authorities,
                GetConnectionUrl = getUrl is null ? null : (destination, _) => new(getUrl(destination)),
            };
        var direct = Dpapi(new Uri($"tcp://{Host}:88"));
        await using var server = StartLaps(("PC", await DpapiNg.ProtectAsync(LapsJson, sid, direct)));
        await using var reader = await server.ConnectAsync(TestServer.Simple);

        using var certificates = new Certificates();
        var kdcProxy = new KdcProxy(Host, 88, certificates.IssueServer("127.0.0.1"));
        await using var kdc = new TestListener(kdcProxy.ListenAsync, (_, _) => Task.CompletedTask);
        var kdcUrl = new Uri($"https://127.0.0.1:{kdc.Port}/KdcProxy");
        await using var tunnel = new Tunnel();
        var address = (await Dns.GetHostAddressesAsync(Host, AddressFamily.InterNetwork))[0];
        foreach (var options in new[]
        {
            direct,
            Dpapi(kdcUrl, [certificates.Authority]),
            Dpapi(kdcUrl, [certificates.Authority], tunnel.Authorize),

            // The name is only for Kerberos.
            Dpapi(kdcUrl, [certificates.Authority], destination => new Uri($"tcp://{address}:{destination.Port}")),
        })
        {
            var requests = kdcProxy.Requests;
            var password = await reader.ReadLapsPasswordAsync(
                Computer("PC"), (encrypted, stop) => DpapiNg.UnprotectAsync(encrypted, options, stop));
            Assert.Equal(LapsAccount, (password!.AccountName, password.Password));
            Assert.Equal(options != direct, kdcProxy.Requests > requests);
        }

        // The endpoint mapper, then the port of the key service.
        Assert.Equal(2, tunnel.Ports.Count);
        Assert.Equal(135, tunnel.Ports.First());
        Assert.NotEqual(135, tunnel.Ports.Last());
    }

    /// <summary>
    /// The same by Windows, without giving it a password: on a computer of the domain (<c>IRONLDAP_TEST_IN_DOMAIN=1</c>), as
    /// another logon session with the account. The secret is for a group, as that of Windows LAPS. What Windows encrypts is
    /// read with a password too, and Windows reads what this library encrypts.
    /// </summary>
    [SkippableFact]
    public async Task EncryptedLapsPasswordAsTheCurrentUser()
    {
        Skip.If(Variable("IRONLDAP_TEST_IN_DOMAIN") != "1", "needs a computer of the domain");
        if (!OperatingSystem.IsWindows())
        {
            throw new SkipException("only Windows has a current user");
        }

        await using var client = await LdapClient.ConnectAsync(Options with { Authentication = Ntlm() });
        var sid = ActiveDirectory.SidString(await SidAsync(client))!;
        var domain = sid[..sid.LastIndexOf('-')];
        var options = new DpapiNgOptions
        {
            Server = Host,
            Credential = new NetworkCredential(Account, Password, Host[(Host.IndexOf('.') + 1)..]),
            KdcUrl = new Uri($"tcp://{Host}:88"),
        };
        if (Variable("IRONLDAP_TEST_CURRENT_USER") is not null)
        {
            await ReadAsync();
            return;
        }

        using var token = WindowsUser.LogOn(NetworkAccount.Get()!);
        await WindowsIdentity.RunImpersonatedAsync(token, ReadAsync);

        async Task ReadAsync()
        {
            await using var server = StartLaps(
                ("DomainUsers", Protect($"{domain}-513")),
                ("DomainControllers", Protect($"{domain}-516")),
                ("Ours", await DpapiNg.ProtectAsync(LapsJson, $"{domain}-513", options)));
            await using var reader = await server.ConnectAsync(TestServer.Simple);
            foreach (var name in new[] { "DomainUsers", "Ours" })
            {
                var password = await reader.ReadLapsPasswordAsync(
                    Computer(name), (blob, stop) => DpapiNg.UnprotectAsCurrentUserAsync(blob, stop));
                Assert.Equal(LapsAccount, (password!.AccountName, password.Password));
                password = await reader.ReadLapsPasswordAsync(
                    Computer(name), (blob, stop) => DpapiNg.UnprotectAsync(blob, options, stop));
                Assert.Equal(LapsAccount, (password!.AccountName, password.Password));
            }

            var error = await Assert.ThrowsAsync<DpapiNgException>(() => reader.ReadLapsPasswordAsync(
                Computer("DomainControllers"), (blob, stop) => DpapiNg.UnprotectAsCurrentUserAsync(blob, stop)));
            Assert.Equal(DpapiNgError.AccessDenied, error.Error);
        }

        static byte[] Protect(string sid) => OperatingSystem.IsWindows()
            ? WindowsProtection.Protect($"SID={sid}", LapsJson)
            : throw new PlatformNotSupportedException();
    }

    private static (string, string) LapsAccount => ("Administrator", "A6a3#7%eb!5");

    /// <summary>What Windows LAPS encrypts, for <see cref="LapsAccount"/>.</summary>
    private static byte[] LapsJson => Encoding.Unicode.GetBytes(
        """{"n":"Administrator","t":"1d8161b41c41cde","p":"A6a3#7%eb!5"}""" + "\0");

    private static string Computer(string name) => $"CN={name},{TestServer.Base}";

    /// <summary>A directory of computers with an encrypted password.</summary>
    private static TestServer StartLaps(params (string Name, byte[] Blob)[] computers)
    {
        var directory = TestServer.Directory();
        foreach (var (name, blob) in computers)
        {
            var value = new byte[16 + blob.Length];
            BinaryPrimitives.WriteInt32LittleEndian(value.AsSpan(8), blob.Length);
            blob.CopyTo(value, 16);
            directory = directory.Put(
                Computer(name), new PartialAttribute(LapsEncryptedPassword.AttributeName, [value]));
        }

        return TestServer.Start(null, directory);
    }

    /// <summary>A window to select a user, in one domain and in the forest.</summary>
    [SkippableFact]
    public async Task Principals()
    {
        await using var client = await LdapClient.ConnectAsync(Options with { Authentication = Ntlm() });
        await using var catalog = await LdapClient.ConnectAsync(
            Options with { Authentication = Ntlm(), Port = 3268 });
        var domain = (await client.ReadRootDseAsync()).DefaultNamingContext!;
        foreach (var (connection, root) in new[] { (client, domain), (catalog, "") })
        {
            // The start of the name, in another case.
            var (users, _) = await connection.FindPrincipalsAsync(
                root, Account[..3].ToUpperInvariant(), PrincipalKinds.User);
            var user = users.Single(u => u.AccountName.Equals(Account, StringComparison.OrdinalIgnoreCase));
            Assert.StartsWith("S-1-5-21-", user.Sid, StringComparison.Ordinal);

            var (groups, _) = await connection.FindPrincipalsAsync(root, "=Domain Admins");
            Assert.Equal(PrincipalKinds.SecurityGroup, Assert.Single(groups).Kind);
            Assert.EndsWith("-512", groups[0].Sid, StringComparison.Ordinal);

            var (some, hasMore) = await connection.FindPrincipalsAsync(root, "Domain", limit: 1);
            Assert.Equal((1, true), (some.Count, hasMore));
        }

        // The names with a domain, in each form, on both. A forest may have no trust: the search must only work.
        var domains = await client.GetForestDomainsAsync();
        await Assert.ThrowsAsync<LdapProtocolException>(() => catalog.GetForestDomainsAsync());
        var own = domains.Single(d => d.NamingContext == domain);
        Assert.All(
            await client.GetDomainTrustsAsync(),
            trust => Assert.True(trust.Partner.Length > 0 && (trust.IsInbound || trust.IsOutbound)));
        foreach (var name in new[]
        {
            $@"{own.NetbiosName}\{Account}", $@"{own.DnsName}\{Account}", $"{Account}@{own.DnsName}", Account,
        })
        {
            foreach (var (connection, root) in new[] { (client, domain), (catalog, "") })
            {
                var found = Assert.Single(await connection.FindPrincipalsByNameAsync(root, name, domains));
                Assert.Equal(Account, found.AccountName, ignoreCase: true);
                Assert.Equal(own, ForestDomain.OfEntry(domains, found.DistinguishedName));
            }
        }
    }

    /// <summary>Creates a managed account whose password the test user may read, and reads it.</summary>
    [SkippableFact]
    public async Task ManagedServiceAccount()
    {
        await using var client = await LdapClient.ConnectAsync(Options with { Authentication = Ntlm() });
        var rootDse = await client.ReadRootDseAsync();
        var account = $"ilcs{DateTime.UtcNow.Ticks % 1_000_000_000}";
        var dn = $"CN={account},CN=Managed Service Accounts,{rootDse.DefaultNamingContext}";
        var sid = await SidAsync(client);

        // O:BAD:(A;;0xF01FF;;;sid): generic rights would not be understood.
        byte[] owner = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0];
        byte[] entry = [0, 0, (byte)(8 + sid.Length), 0, 0xFF, 1, 0x0F, 0, .. sid];
        byte[] list = [2, 0, (byte)(8 + entry.Length), 0, 1, 0, 0, 0, .. entry];
        byte[] descriptor = [1, 0, 4, 0x80, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 36, 0, 0, 0, .. owner, .. list];
        await client.AddAsync(new AddRequest(
            dn,
            [
                new PartialAttribute("objectClass", "msDS-GroupManagedServiceAccount"),
                new PartialAttribute("sAMAccountName", $"{account}$"),
                new PartialAttribute("dNSHostName", $"{account}.{rootDse.DnsDomain}"),
                new PartialAttribute("userAccountControl", "4096"),
                new PartialAttribute("msDS-ManagedPasswordInterval", "30"),
                new PartialAttribute("msDS-SupportedEncryptionTypes", "28"),
                new PartialAttribute("msDS-GroupMSAMembership", [descriptor]),
            ]));
        try
        {
            var entries = await client.SearchAsync(
                new SearchRequest(dn, SearchScope.BaseObject, Filter.MatchAll, ManagedPassword.AttributeName));
            var value = Assert.Single(entries.Entries).Attribute(ManagedPassword.AttributeName)?.FirstValue;
            Assert.True(value is not null, "the domain controller gave no password");
            var password = ManagedPassword.Decode(value);
            Assert.Equal(256, password.Current.Length);
            Assert.InRange(password.QueryInterval, TimeSpan.FromMinutes(1), TimeSpan.FromDays(31));
            Assert.True(password.UnchangedInterval <= password.QueryInterval);
        }
        finally
        {
            await client.DeleteAsync(dn);
        }
    }

    private static async Task<byte[]> SidAsync(LdapClient client)
    {
        var search = await client.SearchAsync(new SearchRequest(
            await BaseAsync(client),
            SearchScope.WholeSubtree,
            Filter.Parse($"(sAMAccountName={Filter.Escape(Account)})"),
            "objectSid"));
        return Assert.Single(search.Entries).Attribute("objectSid")!.FirstValue!;
    }

    /// <summary>The sites of the forest, only read.</summary>
    [SkippableFact]
    public async Task Sites()
    {
        await using var client = await LdapClient.ConnectAsync(Options with { Authentication = Ntlm() });
        var topology = await client.GetSiteTopologyAsync();
        var site = topology.FindSite((await client.PingAsync())!.SiteName)!;
        Assert.NotNull(site.Settings);
        Assert.Contains(
            site.Servers, server => string.Equals(server.DnsHostName, Host, StringComparison.OrdinalIgnoreCase));
        Assert.All(topology.Links, link =>
        {
            Assert.True(link.Cost > 0 && link.IntervalMinutes >= 15);
            Assert.All(link.Sites, dn => Assert.NotNull(topology.FindSite(dn)));
        });
        Assert.All(topology.Subnets, subnet => Assert.NotNull(subnet.Subnet));
    }
}
