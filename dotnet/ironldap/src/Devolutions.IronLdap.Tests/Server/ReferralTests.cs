using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Server;
using Xunit;
using static Devolutions.IronLdap.Tests.Server.TestServer;

namespace Devolutions.IronLdap.Tests.Server;

/// <summary>Referral objects (RFC 3296), and following them from a server to another.</summary>
public class ReferralTests
{
    private const string All = "(objectClass=*)";
    private const string Remote = $"OU=Remote,{Base}";
    private const string Far = $"CN=Far,{Remote}";
    private const string RemoteUrl = "ldap://remote.example.com:389/OU=Remote,DC=example,DC=com";

    private static LdapDirectory WithAdmin(LdapDirectory directory) =>
        directory.Put(Admin, new("objectClass", "user"), new("cn", "Admin"), new("userPassword", Password));

    private static LdapDirectory Local() => WithAdmin(new LdapDirectory()
        .PutNamingContext(Base, new PartialAttribute("objectClass", "domain"))
        .Put(Users, new PartialAttribute("objectClass", "container"))
        .Put($"CN=Near,{Users}", new PartialAttribute("objectClass", "user"))
        .Put(Remote, new("objectClass", "referral", "extensibleObject"), new("ref", RemoteUrl))
        .Put($"CN=Stale,{Remote}", new PartialAttribute("objectClass", "user")));

    private static LdapDirectory Elsewhere() => WithAdmin(new LdapDirectory()
        .PutNamingContext(Remote, new PartialAttribute("objectClass", "organizationalUnit"))
        .Put(Far, new PartialAttribute("objectClass", "user")));

    [Fact]
    public async Task ReferralObjects()
    {
        await using var server = Start(null, Local());
        await using var client = await server.ConnectAsync(Simple);

        // The object is a reference, with the search's scope; what lies below it is not searched.
        var found = await client.FindAsync(Base, SearchScope.WholeSubtree, All);
        Assert.Equal([Admin, $"CN=Near,{Users}", Users, Base], found.Names());
        Assert.Equal([$"{RemoteUrl}??sub"], Assert.Single(found.References));
        found = await client.FindAsync(Base, SearchScope.SingleLevel, All);
        Assert.Equal([$"{RemoteUrl}??base"], Assert.Single(found.References));

        // A search from below the object, and an update there, are referred with the URL's DN made longer.
        const string Expected = $"ldap://remote.example.com:389/CN=Far,{Remote}";
        var error = await Assert.ThrowsAnyAsync<LdapResultException>(() => client.ReadAsync(Far));
        Assert.Equal([Expected], error.Referrals);
        error = await Assert.ThrowsAnyAsync<LdapResultException>(
            () => client.ModifyAsync(Far, Change.Replace("description", "here")));
        Assert.Equal([Expected], error.Referrals);

        // Nor can an entry move there.
        var rename = new ModifyDnRequest($"CN=Near,{Users}", "CN=Near", false, Remote);
        foreach (var superior in new[] { Remote, $"CN=Stale,{Remote}" })
        {
            error = await Assert.ThrowsAnyAsync<LdapResultException>(
                () => client.ModifyDnAsync(rename with { NewSuperior = superior }));
            Assert.Equal(ResultCode.AffectsMultipleDsas, error.ResultCode);
        }

        // With ManageDsaIT, the referral object and what lies below it are plain entries.
        found = await client.FindAsync(
            Remote,
            SearchScope.WholeSubtree,
            All,
            null,
            Control.Create(new ManageDsaIt(), true));
        Assert.Equal([$"CN=Stale,{Remote}", Remote], found.Names());
        Assert.Empty(found.References);
        await client.ModifyDnAsync(rename, [Control.Create(new ManageDsaIt(), true)]);
    }

    [Fact]
    public async Task FollowerAcrossServers()
    {
        await using var local = Start(null, Local());
        await using var remote = Start(null, Elsewhere());
        await using var client = await local.ConnectAsync(Simple);
        await using var follower = new ReferralFollower(local.Options(Simple))
        {
            AddressMap = (host, port) => host == "remote.example.com" ? ("127.0.0.1", remote.Port) : (host, port),
        };

        // A subtree search: the local users, then the remote one through the reference.
        var followed = await follower.SearchAsync(
            client,
            new SearchRequest(Base, SearchScope.WholeSubtree, Filter.Parse("(objectClass=user)"), "1.1"));
        Assert.Equal(
            [Admin, Far, $"CN=Near,{Users}"],
            followed.Entries.Select(e => e.ObjectName).Order(StringComparer.Ordinal));
        Assert.Equal([$"{RemoteUrl}??sub"], followed.Followed);
        Assert.Empty(followed.Failed);

        // A search whose base is below the referral object: referred, then answered by the remote server.
        followed = await follower.SearchAsync(client, new SearchRequest(Far, SearchScope.BaseObject, Filter.MatchAll));
        Assert.Single(followed.Entries);
    }

    /// <summary>
    /// The alternatives of a reference: one that fails halfway leaves nothing behind, and the next answers. Two
    /// references that lead to the same entries are both followed.
    /// </summary>
    [Fact]
    public async Task ReferralAlternatives()
    {
        await using var good = Start(null, Elsewhere());
        await using var bad = Start(new LdapServerOptions { SizeLimit = 1 }, Elsewhere());
        var directory = WithAdmin(
            new LdapDirectory().PutNamingContext(Base, new PartialAttribute("objectClass", "domain")));
        foreach (var name in new[] { "one", "two" })
        {
            string[] urls = [$"ldap://bad.example.com/{Remote}", $"ldap://{name}.example.com/{Remote}"];
            directory.Put($"OU={name},{Base}", new("objectClass", "referral"), new("ref", urls));
        }

        await using var local = Start(null, directory);
        await using var client = await local.ConnectAsync(Simple);
        await using var follower = new ReferralFollower(local.Options(Simple))
        {
            AddressMap = (host, _) => ("127.0.0.1", host == "bad.example.com" ? bad.Port : good.Port),
        };
        var found = await follower.SearchAsync(
            client,
            new SearchRequest(Base, SearchScope.WholeSubtree, Filter.MatchAll));
        Assert.Empty(found.Failed);
        Assert.Equal(
            [Far, Far, Remote, Remote],
            found.Entries
                .Select(e => e.ObjectName)
                .Where(dn => dn.EndsWith(Remote, StringComparison.Ordinal))
                .Order(StringComparer.Ordinal));
    }

    /// <summary>Disposed as it connects, a follower closes that connection, and opens no other.</summary>
    [Fact]
    public async Task FollowerDisposedAsItConnects()
    {
        await using var remote = Start(null, Elsewhere());
        await using var local = Start(null, Local());
        await using var client = await local.ConnectAsync(Simple);
        var connecting = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var disposing = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var connections = 0;
        var follower = new ReferralFollower(local.Options(Simple))
        {
            AddressMap = (_, _) => ("127.0.0.1", remote.Port),
            Configure = async (_, options, _) =>
            {
                connections++;
                connecting.TrySetResult();
                await disposing.Task;
                return options;
            },
        };
        var first = follower.ConnectAsync(LdapUrl.Parse(RemoteUrl));
        await connecting.Task;
        var second = follower.ConnectAsync(LdapUrl.Parse("ldap://other.example.com"));
        var disposed = follower.DisposeAsync();
        disposing.SetResult();
        await disposed;
        Assert.True((await first).IsClosed);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => second);

        // Not one more reference that failed: the search ends.
        await Assert.ThrowsAsync<ObjectDisposedException>(() => follower.SearchAsync(
            client,
            new SearchRequest(Base, SearchScope.WholeSubtree, Filter.MatchAll)));
        Assert.Equal(1, connections);
    }

    /// <summary>What a server found before its size limit is kept, whichever alternative it is.</summary>
    [Theory]
    [InlineData("bad.example.com", "none.example.com")]
    [InlineData("none.example.com", "bad.example.com")]
    public async Task PartOfAFollowedSearch(params string[] hosts)
    {
        await using var bad = Start(new LdapServerOptions { SizeLimit = 1 }, Elsewhere());
        string[] urls = [.. hosts.Select(host => $"ldap://{host}/{Remote}")];
        await using var local = Start(null, WithAdmin(new LdapDirectory()
            .PutNamingContext(Base, new PartialAttribute("objectClass", "domain"))
            .Put($"OU=one,{Base}", new("objectClass", "referral"), new("ref", urls))));
        await using var client = await local.ConnectAsync(Simple);
        await using var follower = new ReferralFollower(local.Options(Simple))
        {
            AddressMap = (host, port) => host == "bad.example.com" ? ("127.0.0.1", bad.Port) : ("127.0.0.1", 1),
        };
        var found = await follower.SearchAsync(
            client,
            new SearchRequest(Base, SearchScope.WholeSubtree, Filter.MatchAll));
        Assert.Equal(urls.Select(url => $"{url}??sub"), Assert.Single(found.Failed).Uris);
        Assert.Single(found.Entries, e => e.ObjectName.EndsWith(Remote, StringComparison.Ordinal));
    }

    /// <summary>The domain scope leaves references out; the phantom root searches every naming context.</summary>
    [Fact]
    public async Task SearchScoping()
    {
        await using var server = Start(null, Local());
        await using var client = await server.ConnectAsync(Simple);
        var all = await client.FindAsync(Base, SearchScope.WholeSubtree, All);
        Assert.Single(all.References);
        foreach (var control in new[]
        {
            Control.Create(new DomainScope(), true),
            Control.Create(new SearchOptions(SearchOptionsFlags.DomainScope), true),
        })
        {
            var scoped = await client.FindAsync(Base, SearchScope.WholeSubtree, All, null, control);
            Assert.Equal(all.Names(), scoped.Names());
            Assert.Empty(scoped.References);
        }

        await client.FindAsync("", SearchScope.WholeSubtree, All).AssertFailsAsync(ResultCode.NoSuchObject);
        var phantom = await client.FindAsync(
            "",
            SearchScope.WholeSubtree,
            All,
            null,
            Control.Create(new SearchOptions(SearchOptionsFlags.PhantomRoot), true));
        Assert.Equal(all.Names(), phantom.Names());
        Assert.Single(phantom.References);
    }
}
