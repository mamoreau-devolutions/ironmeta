using Devolutions.IronLdap.Pdu;
using Xunit;
using static Devolutions.IronLdap.Tests.Server.TestServer;

namespace Devolutions.IronLdap.Tests.Server;

/// <summary>Users, computers and groups that a typed name may mean.</summary>
public class PrincipalTests
{
    [Fact]
    public async Task Search()
    {
        var directory = TestServer.Directory();
        void Put(string cn, string type, string account, string attribute, string value) => directory.Put(
            $"CN={cn},{Users}",
            new("sAMAccountType", type),
            new("sAMAccountName", account),
            new("sn", "Martin"),
            new(attribute, value));
        Put("Alice Martin", "805306368", "amartin", "givenName", "Alice");
        Put("Martin Roy", "805306368", "mroy", "userPrincipalName", "roy@example.com");
        Put("MARTIN-PC", "805306369", "MARTIN-PC$", "displayName", "MARTIN-PC$");
        Put("Martins", "268435456", "Martins", "description", "global");
        Put("Local Martins", "536870912", "Martins L", "displayName", "Martins, local");
        Put("Martin news", "268435457", "Martin news", "description", "mail");
        Put("OTHER$", "805306370", "Martin-trust$", "description", "a trust");
        await using var server = Start(null, directory);
        await using var client = await server.ConnectAsync(Simple);
        async Task<string[]> FindAsync(string text, PrincipalKinds kinds = PrincipalKinds.All)
        {
            var (principals, hasMore) = await client.FindPrincipalsAsync(Base, text, kinds);
            Assert.False(hasMore);
            return [.. principals.Select(p => p.AccountName).Order(StringComparer.Ordinal)];
        }

        // By any of the names, but not the trust.
        Assert.Equal(["amartin", "mroy"], await FindAsync("mart", PrincipalKinds.User));
        Assert.Equal(["MARTIN-PC$"], await FindAsync("mart", PrincipalKinds.Computer));
        Assert.Equal(["Martins", "Martins L"], await FindAsync("mart", PrincipalKinds.SecurityGroup));
        Assert.Equal(["Martin news"], await FindAsync("mart", PrincipalKinds.DistributionGroup));
        Assert.Equal(6, (await FindAsync("mart")).Length);
        Assert.Equal(["amartin"], await FindAsync("mar ali", PrincipalKinds.User));
        Assert.Equal(["mroy"], await FindAsync("ROY@ex"));
        Assert.Empty(await FindAsync("*"));
        Assert.Empty(await FindAsync("x)(sn=*"));

        var (one, more) = await client.FindPrincipalsAsync(Base, "=amartin", limit: 1);
        Assert.False(more);
        Assert.Equal(
            new Principal
            {
                DistinguishedName = $"CN=Alice Martin,{Users}",
                Kind = PrincipalKinds.User,
                AccountName = "amartin",
            },
            Assert.Single(one));
        (one, more) = await client.FindPrincipalsAsync(Base, "mart", PrincipalKinds.User, 1);
        Assert.Equal((1, true), (one.Count, more));
        await Assert.ThrowsAsync<ArgumentException>(() => client.FindPrincipalsAsync(Base, ""));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(
            () => client.FindPrincipalsAsync(Base, "a", PrincipalKinds.None));
    }

    /// <summary>The groups of a login: nested ones, in a circle too, and the primary one.</summary>
    [Fact]
    public async Task Identity()
    {
        static string Sid(int id) => $"S-1-5-21-1-2-3-{id}";
        static PartialAttribute SidOf(string sid) => new("objectSid", [ActiveDirectory.SidFromString(sid)!]);
        var directory = TestServer.Directory().Put(
            Admin, SidOf(Sid(1105)), new("userPassword", Password), new("primaryGroupID", "513"));
        void PutGroup(string name, string sid, string member) =>
            directory.Put($"CN={name},{Base}", SidOf(sid), new("member", member));
        PutGroup("Inner", Sid(1201), Admin.ToUpperInvariant());
        PutGroup("Outer", Sid(1202), $"CN=Inner,{Base}");
        PutGroup("Circle", Sid(1203), $"CN=Outer,{Base}");
        PutGroup("Other", Sid(1204), $"CN=Somebody,{Base}");
        PutGroup("Administrators", "S-1-5-32-544", $"CN=Circle,{Base}");
        directory.Modify(
            $"CN=Inner,{Base}",
            [new Change(ModifyOperation.Add, new PartialAttribute("member", $"CN=Circle,{Base}"))]);
        await using var server = Start(null, directory);
        await using var client = await server.ConnectAsync(Simple);

        var identity = await client.GetLogonIdentityAsync();
        Assert.Equal(Sid(1105), identity?.UserSid);
        Assert.Equal([Sid(1201), Sid(1202), Sid(1203), Sid(513)], identity!.GroupSids.Order(StringComparer.Ordinal));
        Assert.Equal(["S-1-5-32-544"], identity.ServerSids);

        await client.BindAsync(LdapAuthentication.Anonymous);
        Assert.Null(await client.GetLogonIdentityAsync());

        // A user without a SID.
        await using var other = Start();
        await using var withoutSid = await other.ConnectAsync(Simple);
        await Assert.ThrowsAsync<LdapFormatException>(() => withoutSid.GetLogonIdentityAsync());
    }

    /// <summary>The domains of a forest, its trusts, and names with a domain.</summary>
    [Fact]
    public async Task NamesWithADomain()
    {
        const string Configuration = $"CN=Configuration,{Base}";
        const string Child = $"DC=child,{Base}";
        var directory = TestServer.Directory()
            .PutNamingContext(Configuration, new PartialAttribute("objectClass", "configuration"))
            .PutNamingContext(Child, new PartialAttribute("objectClass", "domain"))
            .Put($"CN=Partitions,{Configuration}", new PartialAttribute("objectClass", "crossRefContainer"))
            .Put($"CN=System,{Base}", new PartialAttribute("objectClass", "container"));
        void Partition(string name, string dns, string context, string flags) => directory.Put(
            $"CN={name},CN=Partitions,{Configuration}",
            new("objectClass", "crossRef"),
            new("dnsRoot", dns),
            new("nETBIOSName", name),
            new("nCName", context),
            new("systemFlags", flags));
        void Trust(string partner, string name, string direction, string attributes) => directory.Put(
            $"CN={partner},CN=System,{Base}",
            new("objectClass", "trustedDomain"),
            new("trustPartner", partner),
            new("flatName", name),
            new("trustDirection", direction),
            new("trustAttributes", attributes));
        Partition("EXAMPLE", "example.com", Base, "3");
        Partition("CHILD", "child.example.com", Child, "3");
        Partition("Schema", "example.com", "CN=Schema", "1");
        Trust("child.example.com", "CHILD", "3", "32");
        Trust("partner.test", "PARTNER", "2", "8");

        // The same name in both domains, and another suffix.
        const string First = $"CN=Martin,{Users}";
        const string Second = $"CN=Martin,{Child}";
        directory.Put(First, new("sAMAccountType", "805306368"), new("sAMAccountName", "amartin"));
        directory.Put(
            Second,
            new("sAMAccountType", "805306368"),
            new("sAMAccountName", "amartin"),
            new("userPrincipalName", "alice@other.example"));
        await using var server = Start(null, directory);
        await using var client = await server.ConnectAsync(Simple);

        var domains = await client.GetForestDomainsAsync();
        Assert.Equal(
            [new ForestDomain("child.example.com", "CHILD", Child), new("example.com", "EXAMPLE", Base)],
            domains.OrderBy(d => d.DnsName, StringComparer.Ordinal));
        Assert.Equal(
            [
                new DomainTrust
                {
                    Partner = "child.example.com",
                    NetbiosName = "CHILD",
                    IsInbound = true,
                    IsOutbound = true,
                    Attributes = TrustAttributes.WithinForest,
                },
                new DomainTrust
                {
                    Partner = "partner.test",
                    NetbiosName = "PARTNER",
                    IsOutbound = true,
                    Attributes = TrustAttributes.ForestTransitive,
                },
            ],
            (await client.GetDomainTrustsAsync()).OrderBy(t => t.Partner, StringComparer.Ordinal));

        foreach (var (name, expected) in new[]
        {
            (@"EXAMPLE\AMartin", First),
            (@"example.com\amartin", First),
            (@"child\amartin", Second),
            (@"child.example.com.\amartin", Second),
            ("Alice@Other.example", Second),

            // Without a userPrincipalName, and with another one.
            ("amartin@example.com", First),
            ("amartin@child.example.com", Second),
            (@"PARTNER\amartin", null),
            ("amartin@partner.test", null),

            // Exact, and only text.
            (@"EXAMPLE\amart", null),
            (@"EXAMPLE\*", null),
        })
        {
            var found = await client.FindPrincipalsByNameAsync(Base, name, domains);
            Assert.Equal(expected, found.SingleOrDefault()?.DistinguishedName);
        }

        Assert.Equal(First, Assert.Single(await client.FindPrincipalsByNameAsync(Users, "amartin", [])).DistinguishedName);
        foreach (var name in new[] { "", @"EXAMPLE\", "@example.com" })
        {
            await Assert.ThrowsAsync<ArgumentException>(() => client.FindPrincipalsByNameAsync(Base, name, domains));
        }
    }

    /// <summary>
    /// From the attribute to the clear password, with a decryption made up here: the live test has the real one.
    /// </summary>
    [Fact]
    public async Task LapsPasswordOfAComputer()
    {
        const string Json = """{"n":"Administrator","t":"1d8161b41c41cde","p":"A6a3#7%eb!5"}""";
        byte[] value = [0, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 7, 8, 9];
        await using var server = Start(null, TestServer.Directory()
            .Put($"CN=Clear,{Users}", new PartialAttribute(LapsPassword.AttributeName, Json))
            .Put($"CN=Encrypted,{Users}", new PartialAttribute(LapsEncryptedPassword.AttributeName, [value]))
            .Put($"CN=Cut,{Users}", new PartialAttribute(LapsEncryptedPassword.AttributeName, [value[..15]]))
            .Put($"CN=None,{Users}", new PartialAttribute("cn", "None")));
        await using var client = await server.ConnectAsync(Simple);
        static Task<byte[]> Unused(byte[] blob, CancellationToken stop) =>
            throw new InvalidOperationException("nothing to decrypt");
        var plaintext = System.Text.Encoding.Unicode.GetBytes(Json + "\0");

        var clear = await client.ReadLapsPasswordAsync($"CN=Clear,{Users}", Unused);
        Assert.Equal("A6a3#7%eb!5", clear!.Password);
        Assert.Equal(clear, await client.ReadLapsPasswordAsync($"CN=Encrypted,{Users}", (blob, _) =>
        {
            Assert.Equal([7, 8, 9], blob);
            return Task.FromResult(plaintext);
        }));
        Assert.All(plaintext, b => Assert.Equal(0, b));
        await Assert.ThrowsAsync<InvalidOperationException>(
            () => client.ReadLapsPasswordAsync($"CN=Encrypted,{Users}", Unused));
        await Assert.ThrowsAsync<LdapFormatException>(
            () => client.ReadLapsPasswordAsync($"CN=Cut,{Users}", Unused));
        Assert.Null(await client.ReadLapsPasswordAsync($"CN=None,{Users}", Unused));
    }

    /// <summary>Ambiguous name resolution as the specification describes it.</summary>
    [Theory]
    [InlineData("(anr=ALI)", true)]
    [InlineData("(anr=al van)", true)]
    [InlineData("(anr=van ali)", true)]
    [InlineData("(aNR=ali*zzz)", true)]
    [InlineData("(anr>=van)", true)]
    [InlineData("(anr= =alice)", true)]
    [InlineData("(anr=/o=x/cn=al)", true)]
    [InlineData("(anr=lice)", false)]
    [InlineData("(anr=al dam)", false)]
    [InlineData("(anr=van Dam ali)", false)]
    [InlineData("(anr==ali)", false)]
    [InlineData("(anr=*ali)", false)]
    [InlineData("(anr=*)", false)]
    [InlineData("(anr=)", false)]
    [InlineData("(anr=/o=x)", false)]
    [InlineData("(anr=secret)", false)]
    [InlineData("(anr=alice@example.com)", false)]
    public async Task NameResolution(string filter, bool isFound)
    {
        const string Alice = $"CN=Alice,{Users}";
        await using var server = Start(null, TestServer.Directory().Put(
            Alice,
            new("cn", "Alice"),
            new("mail", "alice@example.com"),
            new("givenName", "Alice"),
            new("sn", "van Dam"),
            new("legacyExchangeDN", "/o=x/cn=al"),
            new("userPassword", "secret")));
        await using var client = await server.ConnectAsync(Simple);
        Assert.Equal(isFound, (await client.FindAsync(Alice, SearchScope.BaseObject, filter)).Entries.Count == 1);
    }

    [Fact]
    public void RequestKeepsTheTextInItsPlace()
    {
        var request = Principal.Request("DC=example", @"a*)(cn=\", PrincipalKinds.SecurityGroup, 20);
        Assert.Equal(
            @"(&(|(sAMAccountType=268435456)(sAMAccountType=536870912))"
                + @"(|(anr=a\2a\29\28cn=\5c)(userPrincipalName=a\2a\29\28cn=\5c*)))",
            request.Filter.ToString());
        Assert.Equal((20, "DC=example"), (request.SizeLimit, request.BaseObject));
    }
}
