using System.Security.Principal;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Server;
using Devolutions.IronLdap.Tests.Client;
using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronMeta.Core;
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

    /// <summary>
    /// Servers that refer to each other: no server searches the same base twice, however the URLs are written, but
    /// another base or filter there is another search.
    /// </summary>
    [Fact]
    public async Task ReferralLoops()
    {
        await using var near = Start(null, WithAdmin(new LdapDirectory()
            .PutNamingContext(Base, new PartialAttribute("objectClass", "domain"))
            .Put(Remote, new("objectClass", "referral"), new("ref", RemoteUrl))));
        string[] urls =
        [
            $"ldap://127.0.0.1:{near.Port}/{Base}",
            $"LDAP://127.0.0.1.:{near.Port}/dc=EXAMPLE, dc=com",
            $"ldap://remote.example.com/{Remote.ToLowerInvariant()}",
            $"ldap://REMOTE.example.com./{Remote}",
        ];
        var far = Elsewhere();
        for (var i = 0; i < urls.Length; i++)
        {
            far.Put($"OU=Back{i},{Remote}", new("objectClass", "referral"), new("ref", urls[i]));
        }

        await using var remote = Start(null, far);
        await using var client = await near.ConnectAsync(Simple);
        await using var follower = new ReferralFollower(near.Options(Simple))
        {
            AddressMap = (host, port) => host.StartsWith("remote", StringComparison.OrdinalIgnoreCase)
                ? ("127.0.0.1", remote.Port)
                : (host, port),
        };
        var found = await follower.SearchAsync(
            client,
            new SearchRequest(Base, SearchScope.WholeSubtree, Filter.MatchAll));
        Assert.Empty(found.Failed);
        Assert.Equal([$"{RemoteUrl}??sub"], found.Followed);
        foreach (var name in new[] { Base, Remote, Far })
        {
            Assert.Single(found.Entries, e => e.ObjectName == name);
        }
    }

    /// <summary>
    /// Disposed as it connects, a follower opens no connection, or closes the one it has just opened, although the
    /// connecting has not been cancelled yet: a cancellation reaches one after another, and here waits for the last.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task FollowerDisposedAsItConnects(bool isOpen)
    {
        await using var remote = Start(null, Elsewhere());
        await using var local = Start(null, Local());
        await using var client = await local.ConnectAsync(Simple);
        var connecting = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var disposing = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var cancelling = new ManualResetEventSlim();
        var opened = new List<Duplex>();
        var connections = 0;
        var connector = new Waiting(async (host, port, cancellationToken) =>
        {
            var connected = await TestListener.Connector.ConnectAsync(host, port, cancellationToken);
            opened.Add((Duplex)connected.Stream);
            connecting.TrySetResult();
            await disposing.Task;
            return connected;
        });
        var follower = new ReferralFollower(local.Options(Simple) with { Connector = connector })
        {
            AddressMap = (_, _) => ("127.0.0.1", remote.Port),
            Configure = async (url, options, cancellationToken) =>
            {
                if (url.Host == "last.example.com")
                {
                    await using var wait = cancellationToken.Register(() => cancelling.Wait(ScriptedServer.Patience));
                    await Task.Delay(Timeout.Infinite, cancellationToken);
                }

                connections++;
                if (!isOpen)
                {
                    connecting.TrySetResult();
                    await disposing.Task;
                }

                return options;
            },
        };
        var first = follower.ConnectAsync(LdapUrl.Parse(RemoteUrl));
        await connecting.Task;
        var second = follower.ConnectAsync(LdapUrl.Parse(RemoteUrl));
        var last = follower.ConnectAsync(LdapUrl.Parse("ldap://last.example.com"));
        var disposed = follower.DisposeAsync();
        disposing.SetResult();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => first.WaitAsync(ScriptedServer.Patience));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => second.WaitAsync(ScriptedServer.Patience));
        cancelling.Set();
        await disposed;
        await Assert.ThrowsAsync<ObjectDisposedException>(() => last);

        // Not one more reference that failed: the search ends.
        await Assert.ThrowsAsync<ObjectDisposedException>(() => follower.SearchAsync(
            client,
            new SearchRequest(Base, SearchScope.WholeSubtree, Filter.MatchAll)));
        Assert.Equal(1, connections);
        Assert.Equal(isOpen ? 1 : 0, opened.Count);
        await Task.WhenAll(opened.Select(stream => stream.Disposed)).WaitAsync(ScriptedServer.Patience);
    }

    /// <summary>
    /// A server that does not answer keeps nobody from the others; two callers of one server share a connection.
    /// </summary>
    [Fact]
    public async Task FollowerConnectsToSeveralAtOnce()
    {
        await using var remote = Start(null, Elsewhere());
        using var stop = new CancellationTokenSource();
        var connections = 0;
        await using var follower = new ReferralFollower(remote.Options(Simple))
        {
            AddressMap = (_, _) => ("127.0.0.1", remote.Port),
            Configure = async (url, options, cancellationToken) =>
            {
                if (url.Host == "silent.example.com")
                {
                    await Task.Delay(Timeout.Infinite, cancellationToken);
                }

                Interlocked.Increment(ref connections);
                await Task.Yield();
                return options;
            },
        };
        var silent = follower.ConnectAsync(LdapUrl.Parse("ldap://silent.example.com"), stop.Token);
        var other = LdapUrl.Parse("ldap://remote.example.com");
        var both = await Task.WhenAll(follower.ConnectAsync(other), follower.ConnectAsync(other));
        Assert.Same(both[0], both[1]);
        Assert.Equal(1, connections);
        Assert.False(silent.IsCompleted);
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => silent);
    }

    /// <summary>A connection of the current Windows user is not for another that the application impersonates.</summary>
    [SkippableFact]
    public async Task ConnectionsBelongToOneLogon()
    {
        if (!OperatingSystem.IsWindows())
        {
            Skip.If(true, "only Windows has logon sessions");
            return;
        }

        await using var remote = Start(null, Elsewhere());
        await using var follower = new ReferralFollower(remote.Options(Simple))
        {
            AddressMap = (_, _) => ("127.0.0.1", remote.Port),
        };
        var url = LdapUrl.Parse(RemoteUrl);
        var client = await follower.ConnectAsync(url);
        Assert.Same(client, await follower.ConnectAsync(url));

        // Another session of the same user.
        using (var token = WindowsUser.GetToken(WindowsUserKind.LoggedOn)!)
        {
            var other = await WindowsIdentity.RunImpersonatedAsync(token, () => follower.ConnectAsync(url));
            Assert.NotSame(client, other);
        }

        // The same user, whom the thread may only identify: they could not bind themself.
        var identified = await IdentifiedAsync();
        Assert.NotSame(client, identified);
        Assert.Same(identified, await IdentifiedAsync());
        Assert.Same(client, await follower.ConnectAsync(url));

        Task<LdapClient> IdentifiedAsync() => OperatingSystem.IsWindows()
            ? WindowsUser.RunAsync(WindowsUserKind.Identified, true, () => follower.ConnectAsync(url))
            : throw new PlatformNotSupportedException();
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

    /// <summary>
    /// The limits of the client, or of the template, are for the searches on all the servers together. Another server is
    /// not tried for less.
    /// </summary>
    [Fact]
    public async Task LimitsOnAFollowedSearch()
    {
        await using var far = Start(null, Elsewhere());
        await using var near = Start(null, Local());
        var options = near.Options(Simple);

        // The domain, the users, the administrator, a user, a reference, and the two entries of the other server.
        foreach (var (maxResults, inClient) in new[] { (7, true), (6, true), (6, false) })
        {
            var limited = options with { MaxResults = maxResults };
            await using var client = await LdapClient.ConnectAsync(inClient ? limited : options);
            await using var follower = new ReferralFollower(inClient ? options : limited)
            {
                AddressMap = (_, _) => ("127.0.0.1", far.Port),
            };
            var searching = follower.SearchAsync(
                client,
                new SearchRequest(Base, SearchScope.WholeSubtree, Filter.MatchAll));
            if (maxResults == 7)
            {
                var found = await searching;
                Assert.Empty(found.Failed);
                Assert.Equal(6, found.Entries.Count);
            }
            else
            {
                await Assert.ThrowsAsync<LdapLimitExceededException>(() => searching);
            }
        }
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

    private sealed class Waiting(Func<string, int, CancellationToken, Task<ConnectedStream>> connect) : IStreamConnector
    {
        public async ValueTask<ConnectedStream> ConnectAsync(
            string host, int port, CancellationToken cancellationToken = default) =>
            await connect(host, port, cancellationToken);
    }
}
