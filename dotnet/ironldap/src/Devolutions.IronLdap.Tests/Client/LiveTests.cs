using System.Globalization;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Proxy;
using Devolutions.IronMeta.Security;
using Xunit;

namespace Devolutions.IronLdap.Tests.Client;

/// <summary>
/// The client against a domain controller. Skipped unless <c>IRONLDAP_TEST_SERVER</c> (host or host:port),
/// <c>IRONLDAP_TEST_USER</c> (DOMAIN\user) and <c>IRONLDAP_TEST_PASSWORD</c> are set, as for the Rust tests;
/// <c>IRONLDAP_TEST_LDAPS_PORT</c> and <c>IRONLDAP_TEST_KDC_PROXY</c> are optional.
/// </summary>
public partial class LiveTests
{
    /// <summary>Each skips the test when it is not set, whichever a test reads first.</summary>
    private static string Server => Required("IRONLDAP_TEST_SERVER");

    private static string User => Required("IRONLDAP_TEST_USER");

    private static string Password => Required("IRONLDAP_TEST_PASSWORD");

    private static string Host => Server.Split(':')[0];

    private static string Domain => User.Split('\\')[0];

    private static string Account => User.Split('\\')[^1];

    private static LdapClientOptions Options
    {
        get
        {
            _ = (User, Password);
            return new LdapClientOptions
            {
                ServerName = Host,
                Port = Server.Split(':') is [_, var port] ? int.Parse(port, CultureInfo.InvariantCulture) : null,
            };
        }
    }

    private static LdapClientOptions Ldaps => Options with
    {
        Tls = LdapTlsMode.Ldaps,
        Port = int.Parse(Variable("IRONLDAP_TEST_LDAPS_PORT") ?? "636", CultureInfo.InvariantCulture),
        TlsOptions = new LdapTlsOptions { TrustServerCertificate = true },
    };

    private static LdapClientOptions StartTls => Options with
    {
        Tls = LdapTlsMode.StartTls,
        TlsOptions = new LdapTlsOptions { TrustServerCertificate = true },
    };

    private static LdapAuthentication Simple => LdapAuthentication.Simple(User, Password);

    [SkippableFact]
    public async Task NtlmSealedPagedSearch()
    {
        await using var client = await LdapClient.ConnectAsync(Options with { Authentication = Ntlm() });
        Assert.True(client.HasSaslLayer);
        var request = new SearchRequest(
            await BaseAsync(client),
            SearchScope.WholeSubtree,
            Filter.Parse("(objectClass=user)"),
            "sAMAccountName");
        var paged = client.SearchPaged(request, 3);
        var entries = 0;
        await foreach (var item in paged)
        {
            if (item is SearchItem.Entry { Value: var entry })
            {
                Assert.NotNull(entry.Attribute("sAMAccountName"));
                if (entries++ % 3 == 0)
                {
                    await AssertIdentityAsync(client);
                }
            }
        }

        Assert.True(entries >= 3 && paged.Pages >= 2, $"{entries} users in {paged.Pages} pages");
        await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => AssertIdentityAsync(client)));
    }

    /// <summary>
    /// The groups of a login are those of the entry of the account, and a wrong password has a reason.
    /// </summary>
    [SkippableFact]
    public async Task ChecksALogin()
    {
        foreach (var options in (LdapClientOptions[])
            [Options with { Authentication = Ntlm() }, Ldaps with { Authentication = Simple }])
        {
            await using var client = await LdapClient.ConnectAsync(options);
            var identity = await client.GetLogonIdentityAsync();
            Assert.Equal(User, identity?.Name, ignoreCase: true);
            var groups = (await client.ReadAllValuesAsync($"<SID={identity!.UserSid}>", "tokenGroups"))
                .Select(sid => ActiveDirectory.SidString(sid)!)
                .Where(sid => sid.StartsWith("S-1-5-21-", StringComparison.Ordinal))
                .ToHashSet();
            Assert.NotEmpty(groups);
            Assert.True(groups.SetEquals(identity.GroupSids));
            Assert.Contains("S-1-5-11", identity.ServerSids);
        }

        await using var anonymous = await LdapClient.ConnectAsync(Options);
        Assert.Null(await anonymous.GetLogonIdentityAsync());

        // An account that does not exist: nothing is locked.
        var nobody = LdapAuthentication.Sasl(Credentials($@"{Domain}\no-such-user-1", "x"));
        var error = await Assert.ThrowsAsync<LdapResultException>(
            () => LdapClient.ConnectAsync(Options with { Authentication = nobody }));
        Assert.True(error.LogonError is 0x525 or 0x52E);
    }

    /// <summary>
    /// The limits on what a call gathers stop a paged search of a real directory, and the connection goes on. The domain
    /// controller refuses a control that is there twice, as <c>LdapServer</c> does.
    /// </summary>
    [SkippableFact]
    public async Task ResultLimitsAndDoubledControls()
    {
        await using var client = await LdapClient.ConnectAsync(
            Options with { Authentication = Ntlm(), MaxResults = 4 });
        var baseObject = await BaseAsync(client);
        using var paged = client.SearchPaged(
            new SearchRequest(baseObject, SearchScope.WholeSubtree, Filter.MatchAll, "cn"),
            3);
        await Assert.ThrowsAsync<LdapLimitExceededException>(() => paged.ToResultsAsync());
        await AssertIdentityAsync(client);

        var control = Control.Create(new SdFlags(SecurityInformation.Owner), true);
        var request = new SearchRequest(baseObject, SearchScope.BaseObject, Filter.MatchAll, "cn");
        Assert.Single((await client.SearchAsync(request, [control])).Entries);
        var error = await Assert.ThrowsAnyAsync<LdapResultException>(
            () => client.SearchAsync(request, [control, control]));
        Assert.Equal(ResultCode.ProtocolError, error.ResultCode);
    }

    [SkippableTheory]
    [InlineData(SaslMechanism.GssSpnego)]
    [InlineData(SaslMechanism.Gssapi)]
    public async Task KerberosSealed(SaslMechanism mechanism)
    {
        var options = Options with { SaslMechanism = mechanism };
        var kerberos = await KerberosAsync($"tcp://{Host}:88");
        await using var client = await LdapClient.ConnectAsync(options with { Authentication = kerberos });
        Assert.True(client.HasSaslLayer);
        await AssertIdentityAsync(client);
    }

    [SkippableFact]
    public async Task KerberosThroughTheKdcProxy()
    {
        _ = Options;
        var proxy = Variable("IRONLDAP_TEST_KDC_PROXY");
        Skip.If(proxy is null, "no KDC proxy");
        await using var client = await LdapClient.ConnectAsync(
            Options with { Authentication = await KerberosAsync(proxy) });
        await AssertIdentityAsync(client);
    }

    [SkippableFact]
    public async Task TlsBinds()
    {
        foreach (var options in new[] { StartTls, Ldaps })
        {
            // NTLM with the channel binding of the server's certificate.
            foreach (var authentication in new[] { Simple, Ntlm(), await KerberosAsync($"tcp://{Host}:88") })
            {
                await using var client = await LdapClient.ConnectAsync(
                    options with { Authentication = authentication });
                Assert.True(client.IsTls && !client.HasSaslLayer);
                await AssertIdentityAsync(client);
            }
        }
    }

    [SkippableFact]
    public async Task SicilySealed()
    {
        var sicily = LdapAuthentication.Sicily(Credentials(User, Password));
        await using var client = await LdapClient.ConnectAsync(Options with { Authentication = sicily });
        Assert.True(client.HasSaslLayer);
        await AssertIdentityAsync(client);
    }

    /// <summary>
    /// A search from the domain root finds the DNS zones only through the references to the application partitions. A
    /// name outside the forest gets a referral.
    /// </summary>
    [SkippableFact]
    public async Task Referrals()
    {
        var options = Options with { Authentication = Ntlm() };
        await using var client = await LdapClient.ConnectAsync(options);
        var request = new SearchRequest(
            await BaseAsync(client),
            SearchScope.WholeSubtree,
            Filter.Parse("(objectClass=dnsZone)"),
            "name");
        var plain = await client.SearchAsync(request);
        Assert.NotEmpty(plain.References);

        // The names of the partitions may not resolve here.
        await using var follower = new ReferralFollower(options)
        {
            AddressMap = (_, _) => (options.ServerName, options.PortOrDefault),
        };
        var followed = await follower.SearchAsync(client, request);
        Assert.NotNull(followed.Response);
        Assert.NotEmpty(followed.Followed);
        Assert.True(followed.Entries.Count > plain.Entries.Count);
        Assert.Contains(followed.Entries, e => e.ObjectName.Contains("DnsZones", StringComparison.Ordinal));
        var outside = new SearchRequest("DC=ironldap-referral,DC=invalid", SearchScope.BaseObject, Filter.MatchAll);
        var error = await Assert.ThrowsAsync<LdapSearchException>(() => client.SearchAsync(outside));
        Assert.Contains("ironldap-referral.invalid", error.Referrals![0], StringComparison.Ordinal);
    }

    [SkippableFact]
    public async Task Rebind()
    {
        await using (var client = await LdapClient.ConnectAsync(Options))
        {
            Assert.Equal("", await client.WhoAmIAsync());
            foreach (var authentication in new[] { Ntlm(), await KerberosAsync($"tcp://{Host}:88") })
            {
                await client.BindAsync(authentication);
                Assert.True(client.HasSaslLayer);
                await AssertIdentityAsync(client);
            }

            // The connection survives a refused bind, anonymous and without security layer.
            var wrong = LdapAuthentication.Sasl(Credentials(User, "not the password"));
            var error = await Assert.ThrowsAsync<LdapResultException>(() => client.BindAsync(wrong));
            Assert.Equal(ResultCode.InvalidCredentials, error.ResultCode);
            Assert.False(client.HasSaslLayer);
            Assert.Equal("", await client.WhoAmIAsync());
            await client.BindAsync(Ntlm());
            await AssertIdentityAsync(client);
        }

        await using (var client = await LdapClient.ConnectAsync(StartTls with { Authentication = Simple }))
        {
            await client.BindAsync(LdapAuthentication.Anonymous);
            Assert.Equal("", await client.WhoAmIAsync());
            await client.BindAsync(Ntlm());
            Assert.False(client.HasSaslLayer);
            await AssertIdentityAsync(client);
        }
    }

    /// <summary>
    /// A request too large for the security layer fails alone: a change notification search goes on beside it, on the
    /// same sealed connection. A paged search that the domain controller refuses is over, and does not start again.
    /// </summary>
    [SkippableFact]
    public async Task FailuresThatEndOneOperation()
    {
        await using var client = await LdapClient.ConnectAsync(Options with { Authentication = Ntlm() });
        Assert.True(client.HasSaslLayer);
        var root = await BaseAsync(client);
        using var watch = client.Search(
            new SearchRequest($"CN=Builtin,{root}", SearchScope.BaseObject, Filter.MatchAll),
            [Control.Create(new Notification(), true)]);
        var watching = watch.ReadAsync().AsTask();
        var large = Filter.Equal("description", new string('x', 11 * 1024 * 1024));
        await Assert.ThrowsAsync<ArgumentException>(
            () => client.SearchAsync(new SearchRequest(root, SearchScope.BaseObject, large)));
        await AssertIdentityAsync(client);
        await Task.Delay(500);
        Assert.False(watching.IsCompleted);

        using var paged = client.SearchPaged(
            new SearchRequest($"OU=ironldap-missing,{root}", SearchScope.WholeSubtree, Filter.MatchAll),
            2);
        for (var i = 0; i < 2; i++)
        {
            var refused = await Assert.ThrowsAnyAsync<LdapResultException>(() => paged.ReadAsync().AsTask());
            Assert.Equal(ResultCode.NoSuchObject, refused.ResultCode);
            Assert.Equal(1, paged.Pages);
        }
    }

    /// <summary>
    /// The relay when a side leaves in the middle. The domain controller refuses a message over its size limit and
    /// closes the connection while more of it comes: what it answered before still reaches the client. A client that
    /// goes during a search does not keep the relay.
    /// </summary>
    [SkippableTheory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task RelayWhenASideLeaves(bool serverLeaves)
    {
        var patience = TimeSpan.FromSeconds(30);
        var (client, end) = Duplex.Create();
        var proxy = new LdapProxy(new LdapProxyOptions { Upstream = Options });
        var serving = proxy.RelayAsync(end);
        await client.WriteAsync(new LdapMessage(1, Request(Filter.MatchAll)).Encode());
        if (serverLeaves)
        {
            var large = Filter.Equal("description", new string('x', 20 * 1024 * 1024));
            var sending = client.WriteAsync(new LdapMessage(2, Request(large)).Encode()).AsTask();
            var received = new MemoryStream();
            await client.CopyToAsync(received).WaitAsync(patience);
            await Record.ExceptionAsync(() => sending.WaitAsync(patience));
            var rest = received.ToArray();
            List<int> ids = [];
            while (LdapMessage.TryGetLength(rest, out var length) && length <= rest.Length)
            {
                ids.Add(LdapMessage.DecodeMessageId(rest.AsSpan(0, (int)length)));
                rest = rest[(int)length..];
            }

            // The entry and the end of the first search.
            Assert.Equal([1, 1], ids.Take(2));
        }

        await client.DisposeAsync();
        await Record.ExceptionAsync(() => serving.WaitAsync(patience));
        Assert.True(serving.IsCompleted);

        static SearchRequest Request(Filter filter) => new("", SearchScope.BaseObject, filter);
    }

    [SkippableFact]
    public async Task RangedValues()
    {
        await using var client = await LdapClient.ConnectAsync(Options with { Authentication = Ntlm() });
        var group = $"CN=Users,CN=Builtin,{await BaseAsync(client)}";
        async Task<string[]> Read(string attribute, int? page) =>
            [.. (await client.ReadAllValuesAsync(group, attribute, page)).Select(Encoding.UTF8.GetString).Order()];
        var all = await Read("member", null);
        Assert.True(all.Length >= 2, "the group needs two members for this test");
        Assert.Equal(all, await Read("member", 1));
        Assert.Equal(all, await Read("member", 2));
        Assert.Empty(await Read("mail", 1));
    }

    /// <summary>
    /// Creates a disabled user, sets its password and enables it, then changes its password as that user, over sealed
    /// connections; also sees the changes with a change notification search and with DirSync.
    /// </summary>
    [SkippableFact]
    public async Task PasswordsNotificationsAndDirSync()
    {
        var options = Options with { Authentication = Ntlm() };
        await using var admin = await LdapClient.ConnectAsync(options);
        var root = await BaseAsync(admin);
        var stamp = $"{DateTime.UtcNow.Ticks % 1_000_000_000}";
        var account = $"ilcs{stamp}";
        var unit = $"OU={account},{root}";
        var dn = $"CN={account},{unit}";
        var (first, second) = ($"Ir0n-{stamp}-Aa!", $"Ir0n-{stamp}-Bb?");
        await admin.AddAsync(new AddRequest(unit, [new PartialAttribute("objectClass", "organizationalUnit")]));
        try
        {
            var everything = new SearchRequest(root, SearchScope.WholeSubtree, Filter.MatchAll, "description");
            var (_, cookie) = await admin.DirSyncAsync(everything, DirSyncFlags.None);
            using var watch = admin.Search(
                new SearchRequest(unit, SearchScope.SingleLevel, Filter.MatchAll, "description"),
                [Control.Create(new Notification(), true)]);
            await admin.AddAsync(new AddRequest(
                dn,
                [
                    new PartialAttribute("objectClass", "user"),
                    new PartialAttribute("sAMAccountName", account),
                    new PartialAttribute("userAccountControl", "514"),
                    new PartialAttribute("description", "notified"),
                ]));
            var seen = await watch.ReadAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(20));
            Assert.Equal(dn, Assert.IsType<SearchItem.Entry>(seen).Value.ObjectName, ignoreCase: true);
            var (changed, _) = await admin.DirSyncAsync(everything, DirSyncFlags.None, cookie);
            Assert.Contains(changed, entry => entry.ObjectName.Contains(account, StringComparison.Ordinal));

            await admin.ResetPasswordAsync(dn, first);
            await admin.ModifyAsync(new ModifyRequest(
                dn,
                [new Change(ModifyOperation.Replace, new PartialAttribute("userAccountControl", "512"))]));
            LdapClientOptions As(string password) => Options with
            {
                Authentication = LdapAuthentication.Sasl(Credentials($"{Domain}\\{account}", password)),
            };
            await using (var user = await LdapClient.ConnectAsync(As(first)))
            {
                Assert.EndsWith(account, await user.WhoAmIAsync(), StringComparison.OrdinalIgnoreCase);
                var error = await Assert.ThrowsAsync<LdapResultException>(
                    () => user.ChangePasswordAsync(dn, "not-the-password", second));
                Assert.Equal(ResultCode.ConstraintViolation, error.ResultCode);
                await user.ChangePasswordAsync(dn, first, second);
            }

            await (await LdapClient.ConnectAsync(As(second))).DisposeAsync();
        }
        finally
        {
            await admin.DeleteAsync(unit, [Control.Create(new TreeDelete(), true)]);
        }
    }

    [SkippableFact]
    public async Task FastBind()
    {
        await using var client = await LdapClient.ConnectAsync(Ldaps);
        await client.FastBindAsync();
        await client.BindAsync(Simple);
        Assert.Equal("", await client.WhoAmIAsync());
        var error = await Assert.ThrowsAsync<LdapResultException>(
            () => client.BindAsync(LdapAuthentication.Simple(User, "not the password")));
        Assert.Equal(ResultCode.InvalidCredentials, error.ResultCode);
        await client.BindAsync(Simple);
        await Assert.ThrowsAsync<LdapResultException>(() => client.BindAsync(Ntlm()));
        await using var bound = await LdapClient.ConnectAsync(Ldaps with { Authentication = Ntlm() });
        error = await Assert.ThrowsAsync<LdapResultException>(() => bound.FastBindAsync());
        Assert.Equal(ResultCode.UnwillingToPerform, error.ResultCode);
    }

    /// <summary>
    /// A batch adds a dynamic object, whose time to live is then refreshed; one that fails changes nothing.
    /// </summary>
    [SkippableFact]
    public async Task BatchesAndDynamicObjects()
    {
        await using var client = await LdapClient.ConnectAsync(Options with { Authentication = Ntlm() });
        var dn = $"CN=ilcs{DateTime.UtcNow.Ticks % 1_000_000_000},CN=Users,{await BaseAsync(client)}";
        var add = new AddRequest(
            dn,
            [
                new PartialAttribute("objectClass", "contact", "dynamicObject"),
                new PartialAttribute("entryTTL", "1000"),
            ]);
        var failed = await client.BatchAsync([add, new DelRequest($"CN=none,{dn}")]);
        Assert.NotNull(failed.Failure);
        var read = new SearchRequest(dn, SearchScope.BaseObject, Filter.MatchAll, "entryTTL");
        await Assert.ThrowsAsync<LdapSearchException>(() => client.SearchAsync(read));
        Assert.Null((await client.BatchAsync([add])).Failure);
        try
        {
            Assert.Single((await client.SearchAsync(read)).Entries);

            // The clock may tick before the server answers.
            Assert.InRange(await client.RefreshTtlAsync(dn, 2000), 1990u, 2000u);
            Assert.InRange(await client.RefreshTtlAsync(dn, 10), 890u, 900u);
        }
        finally
        {
            await client.DeleteAsync(dn);
        }
    }

    private static string Required(string name)
    {
        var value = Variable(name);
        Skip.If(value is null, $"{name} is not set");
        return value!;
    }

    private static string? Variable(string name) => Environment.GetEnvironmentVariable(name) is { Length: > 0 } value
        ? value
        : null;

    private static LdapCredentials Credentials(string user, string password) => new()
    {
        Credential = new NetworkCredential(user.Split('\\')[^1], password, user.Split('\\')[0]),
        Package = SecurityPackage.Ntlm,
    };

    private static LdapAuthentication Ntlm() => LdapAuthentication.Sasl(Credentials(User, Password));

    private static async Task<LdapAuthentication> KerberosAsync(
        string kdc,
        X509Certificate2Collection? authorities = null)
    {
        await using var client = await LdapClient.ConnectAsync(Options);
        var realm = (await client.ReadRootDseAsync()).KerberosRealm;
        return LdapAuthentication.Sasl(new LdapCredentials
        {
            Credential = new NetworkCredential(Account, Password, realm),
            Package = SecurityPackage.Kerberos,
            KdcUrl = new Uri(kdc),
            KdcCertificateAuthorities = authorities,
        });
    }

    private static async Task<string> BaseAsync(LdapClient client) =>
        (await client.ReadRootDseAsync()).DefaultNamingContext!;

    private static async Task AssertIdentityAsync(LdapClient client) => Assert.True(
        $"u:{User}".Equals(await client.WhoAmIAsync(), StringComparison.OrdinalIgnoreCase),
        "the server identified another user");
}
