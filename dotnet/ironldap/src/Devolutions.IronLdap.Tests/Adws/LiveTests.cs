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
