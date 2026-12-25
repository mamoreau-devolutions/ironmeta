using System.Globalization;
using System.Net;
using Devolutions.IronLdap.Adws;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Tests.Server;
using Devolutions.IronMeta.Security;
using Xunit;
using SortKey = Devolutions.IronLdap.Pdu.SortKey;

namespace Devolutions.IronLdap.Tests.Adws;

/// <summary>
/// The client of Active Directory Web Services against a domain controller. They only read. Skipped unless
/// <c>IRONLDAP_TEST_SERVER</c>, <c>IRONLDAP_TEST_USER</c> (DOMAIN\user) and <c>IRONLDAP_TEST_PASSWORD</c> are set, as for LDAP;
/// <c>IRONLDAP_TEST_ADWS_PORT</c> is the port when it is not 9389.
/// </summary>
public class LiveTests
{
    private static readonly string[] GroupAttributes =
        ["cn", "groupType", "objectSid", "objectGUID", "whenCreated", "nTSecurityDescriptor"];

    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm, SecurityBackend.Portable)]
    [InlineData(SecurityPackage.Kerberos, SecurityBackend.Portable)]
    [InlineData(SecurityPackage.Negotiate, SecurityBackend.System)]
    public async Task ReadsObjects(SecurityPackage package, SecurityBackend backend)
    {
        Skip.If(backend == SecurityBackend.System && !OperatingSystem.IsWindows(), "only Windows has its SSPI");
        await using var client = new AdwsClient(Options(package, backend));
        var domain = (await client.GetAsync("")).Entry.FirstText("defaultNamingContext")!;
        var all = await client.GetAsync(domain);
        Assert.Equal(("domainDNS", domain), (all.Class, all.Entry.ObjectName));
        var some = await client.GetAsync(all.Guid!, ["objectSid", "dc", "info"]);
        Assert.Equal((domain, all.Guid), (some.Entry.ObjectName, some.Guid));
        Assert.Equal(all.Entry.Texts("dc"), some.Entry.Texts("dc"));
        Assert.Equal(all.Entry.Attribute("objectSid")!.FirstValue, some.Entry.Attribute("objectSid")!.FirstValue);
        Assert.False(some.Entry.Has("info"));
    }

    [SkippableFact]
    public async Task SearchesLikeLdap()
    {
        var options = Options();
        await using var client = new AdwsClient(options);
        var root = (await client.GetAsync("")).Entry;
        var groups = new SearchRequest(
            root.FirstText("defaultNamingContext")!,
            SearchScope.WholeSubtree,
            Filter.Parse("(objectClass=group)"),
            GroupAttributes);
        var schema = new SearchRequest(
            root.FirstText("schemaNamingContext")!, SearchScope.WholeSubtree, Filter.MatchAll);
        var foundGroups = await client.SearchAsync(groups, new() { Sort = new SortKey("cn"), PageSize = 10 });
        Assert.True(foundGroups.Count > 10);
        Assert.All(foundGroups, o => Assert.True(o is { Class: "group", Guid: not null }));
        var foundSchema = await client.SearchAsync(schema);
        Assert.True(foundSchema.Count > 1000);

        await using var ldap = await LdapClient.ConnectAsync(new LdapClientOptions
        {
            ServerName = options.ServerName,
            Authentication = LdapAuthentication.Sasl(options.Credentials),
        });
        foreach (var (request, found) in new[] { (groups, foundGroups), (schema, foundSchema) })
        {
            var entries = (await ldap.SearchPaged(request, 500).ToResultsAsync()).Entries;
            Assert.Equal(entries.Count, found.Count);
            var objects = found.ToDictionary(o => o.Entry.ObjectName, o => o.Entry);
            foreach (var entry in entries)
            {
                foreach (var attribute in entry.Attributes)
                {
                    var actual = objects[entry.ObjectName].Attribute(attribute.AttributeType);
                    Assert.True(
                        actual is not null && actual.Values.Count == attribute.Values.Count
                        && actual.Values.Zip(attribute.Values).All(v => v.First.AsSpan().SequenceEqual(v.Second)),
                        $"{attribute.AttributeType} of {entry.ObjectName}");
                }
            }
        }
    }

    [SkippableFact]
    public async Task ReadsRangesAndGivesUpASearch()
    {
        await using var client = new AdwsClient(Options());
        var root = (await client.GetAsync("")).Entry;
        var person = await client.GetAsync(
            $"CN=Organizational-Person,{root.FirstText("schemaNamingContext")}",
            [ValueRange.Sized(0, 5).Describe("mayContain")]);
        var ranged = person.Entry.RangedAttribute("mayContain");
        Assert.Equal((5, (uint?)4), (ranged?.Attribute.Values.Count, ranged?.Range.High));

        var request = new SearchRequest(
            root.FirstText("defaultNamingContext")!, SearchScope.WholeSubtree, Filter.MatchAll, "cn");
        for (var i = 0; i < 10; i++)
        {
            await foreach (var page in client.SearchPagesAsync(request, new() { PageSize = 3 }))
            {
                Assert.Equal(3, page.Objects.Count);
                break;
            }
        }
    }

    [SkippableFact]
    public async Task TellsWhyItIsRefused()
    {
        var options = Options();
        await using var client = new AdwsClient(options);
        var error = await Assert.ThrowsAsync<AdwsFaultException>(
            () => client.GetAsync("CN=NoSuchObject,DC=example,DC=com"));
        Assert.Equal(ResultCode.Referral, error.Fault.DirectoryError?.ResultCode);
        Assert.Single(error.Fault.DirectoryError!.Referrals);

        // The session goes on.
        var domain = (await client.GetAsync("")).Entry.FirstText("defaultNamingContext")!;
        var request = new SearchRequest(domain, SearchScope.WholeSubtree, Filter.Parse("(cn=a)"), "noSuchName");
        error = await Assert.ThrowsAsync<AdwsFaultException>(() => client.SearchAsync(request));
        Assert.Contains("noSuchName", error.Message, StringComparison.Ordinal);

        // An account that does not exist, so that none is locked.
        await using var wrong = new AdwsClient(options with
        {
            Credentials = new LdapCredentials
            {
                Credential = new NetworkCredential("no-such-account", "Wrong-Passw0rd"),
                Package = SecurityPackage.Ntlm,
            },
        });
        var logon = await Assert.ThrowsAsync<AdwsLogonException>(() => wrong.GetAsync(""));
        Assert.Contains(logon.Status, new uint[] { 0x8009_030C, 0 });
    }

    /// <summary>The custom actions, which agree with one another.</summary>
    [SkippableFact]
    public async Task RunsCustomActions()
    {
        var options = Options();
        await using var client = new AdwsClient(options);
        bool IsServer(string? name) => string.Equals(name, options.ServerName, StringComparison.OrdinalIgnoreCase);
        var domain = await client.GetDomainAsync();
        var partition = domain.DistinguishedName;
        Assert.True(domain is { Class: "domainDNS", Level: > 0, Sid: not null, NetbiosName: not null });
        Assert.Contains(domain.Controllers, IsServer);
        var forest = await client.GetForestAsync();
        Assert.Contains(domain.DnsRoot, forest.Domains);
        Assert.NotEmpty(forest.Sites);
        var controllers = await client.GetDomainControllersAsync();
        Assert.Equal(domain.Controllers.Count + domain.ReadOnlyControllers.Count, controllers.Count);
        var own = Assert.Single(controllers, controller => IsServer(controller.HostName));
        Assert.True(own is { IsEnabled: true, LdapPort: 389, Site: not null });
        Assert.Contains(partition, own.Partitions);
        Assert.Contains(await client.GetOptionalFeaturesAsync(), feature => feature.Id == OptionalFeature.RecycleBin);

        // Domain Admins, whose name depends on the language of the domain.
        byte[] sid = [.. domain.Sid!, 0, 2, 0, 0];
        sid[1]++;
        var search = new SearchRequest(partition, SearchScope.WholeSubtree, Filter.Equal("objectSid", sid));
        var admins = Assert.Single(await client.SearchAsync(search)).Entry.ObjectName;
        var members = await client.GetGroupMembersAsync(partition, admins, isRecursive: true);
        Assert.All(members, principal => Assert.True(principal.Class != "group" && principal.Sid is not null));
        var member = members[0].DistinguishedName;
        var groups = await client.GetAuthorizationGroupsAsync(partition, member);
        var group = Assert.Single(groups, group => group.DistinguishedName == admins);
        Assert.Equal((AdwsGroupScope.Global, AdwsGroupKind.Security), (group.Scope, group.Kind));
        Assert.Equal(sid, group.Sid);
        Assert.NotEmpty(await client.GetDirectGroupsAsync(partition, member));

        var name = Assert.Single(await client.TranslateNamesAsync(
            [member], AdwsNameFormat.DistinguishedName, AdwsNameFormat.CanonicalName)).Name!;
        var back = await client.TranslateNamesAsync(
            [name, $"{domain.DnsRoot}/nobody of this name"],
            AdwsNameFormat.CanonicalName,
            AdwsNameFormat.DistinguishedName);
        Assert.Equal([(member, 0), (null, 2)], back.Select(result => (result.Name, result.Result)));
        var error = await Assert.ThrowsAsync<AdwsFaultException>(
            () => client.GetGroupMembersAsync(partition, $"CN=nobody,{partition}"));
        Assert.True(error.Fault.ActionError is { Message.Length: > 0, DirectoryError: null });
    }

    /// <summary>The proxy in front of the domain controller. Nothing here asks for a change.</summary>
    [SkippableFact]
    public async Task ReadsThroughTheProxy()
    {
        var options = Options();
        await using var direct = new AdwsClient(options);
        var domain = (await direct.GetAsync("")).Entry.FirstText("defaultNamingContext")!;
        var users = $"CN=Users,{domain}";
        var groups = new SearchRequest(users, SearchScope.WholeSubtree, Filter.Parse("(objectClass=group)"));
        var expected = await direct.SearchAsync(groups);

        await using var reader = ProxyTests.ClientOf(options, new Policy { ReadOnly = true });
        var same = await reader.SearchAsync(groups, new() { PageSize = 10 });
        Assert.Equal(expected.Select(o => o.Entry.ObjectName).Order(), same.Select(o => o.Entry.ObjectName).Order());
        Assert.NotEmpty(await reader.GetDomainControllersAsync());

        var policy = new Policy { ReadOnly = true, Subtrees = [users], HiddenAttributes = ["description"] };
        await using var client = ProxyTests.ClientOf(options, policy);
        var found = await client.SearchAsync(groups, new() { Sort = new SortKey("cn"), PageSize = 10 });
        Assert.Equal(expected.Count, found.Count);
        Assert.Contains(expected, o => o.Entry.Has("description"));
        Assert.DoesNotContain(found, o => o.Entry.Has("description"));
        var links = found.SelectMany(o => o.Entry.Texts("memberOf").Concat(o.Entry.Texts("member"))).ToList();
        Assert.NotEmpty(links);
        Assert.All(links, dn => Assert.EndsWith(users, dn, StringComparison.OrdinalIgnoreCase));
        Assert.NotEmpty(await client.GetGroupMembersAsync(domain, $"CN=Domain Admins,{users}", false));

        Func<Task>[] refused = [() => client.GetAsync(domain), () => client.GetDomainAsync()];
        foreach (var request in refused)
        {
            var fault = (await Assert.ThrowsAsync<AdwsFaultException>(request)).Fault;
            Assert.Equal(ResultCode.InsufficientAccessRights, fault.DirectoryError?.ResultCode);
        }
    }

    private static AdwsClientOptions Options(
        SecurityPackage package = SecurityPackage.Ntlm,
        SecurityBackend backend = SecurityBackend.Portable)
    {
        var host = Required("IRONLDAP_TEST_SERVER").Split(':')[0];
        var user = Required("IRONLDAP_TEST_USER").Split('\\');
        return new AdwsClientOptions
        {
            ServerName = host,
            Port = int.Parse(Variable("IRONLDAP_TEST_ADWS_PORT") ?? "9389", CultureInfo.InvariantCulture),
            Credentials = new LdapCredentials
            {
                // The domain of the server is the realm.
                Credential = new NetworkCredential(
                    user[^1],
                    Required("IRONLDAP_TEST_PASSWORD"),
                    package == SecurityPackage.Kerberos ? host[(host.IndexOf('.', StringComparison.Ordinal) + 1)..] : user[0]),
                Package = package,
                Backend = backend,
                KdcUrl = package == SecurityPackage.Kerberos ? new Uri($"tcp://{host}:88") : null,
            },
        };
    }

    private static string Required(string name)
    {
        var value = Variable(name);
        Skip.If(value is null, $"{name} is not set");
        return value!;
    }

    private static string? Variable(string name) =>
        Environment.GetEnvironmentVariable(name) is { Length: > 0 } value ? value : null;
}
