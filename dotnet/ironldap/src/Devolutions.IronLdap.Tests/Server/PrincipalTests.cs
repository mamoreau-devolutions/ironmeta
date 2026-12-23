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
