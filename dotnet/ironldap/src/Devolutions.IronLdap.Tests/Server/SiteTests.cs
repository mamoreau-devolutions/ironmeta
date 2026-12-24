using System.Net;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Server;
using Xunit;
using static Devolutions.IronLdap.Tests.Server.TestServer;

namespace Devolutions.IronLdap.Tests.Server;

/// <summary>The sites of a forest, their subnets and links: read, created, changed and removed.</summary>
public class SiteTests
{
    private const string Configuration = $"CN=Configuration,{Base}";
    private const string Sites = $"CN=Sites,{Configuration}";
    private const string First = $"CN=Default-First-Site-Name,{Sites}";
    private const string Transports = $"CN=Inter-Site Transports,{Sites}";

    /// <summary>The examples of MS-ADTS 6.1.1.2.2.2.1, and others.</summary>
    [Theory]
    [InlineData("10.2.1.0/24")]
    [InlineData("10.20.1.0/24")]
    [InlineData("10.0.0.1/32")]
    [InlineData("A:A:A:A::/64")]
    [InlineData("a:b::c:d:0:0/64")]
    [InlineData("0:0:e0::/48")]
    [InlineData("A:b:C::/128")]
    [InlineData("A:B::F:0/128")]
    [InlineData("12AB:0:0:CD30::/60")]
    [InlineData("A:a:e:b:0:d:e:f/128")]
    [InlineData("::102:304/128")]
    [InlineData("::/1")]
    public void NamesOfSubnets(string name) =>
        Assert.Equal(name, Subnet.Parse(name).ToString(), ignoreCase: true);

    [Theory]
    [InlineData("10.02.0.0/16")]
    [InlineData("A:B:0C:D::/64")]
    [InlineData("A:B:0:0:0:0:E:F/128")]
    [InlineData("12AB::CD30:0:0:0:0/60")]
    [InlineData("12AB:0:0:CD30::F:0/60")]
    [InlineData("A:a:e:b::d:e:f/128")]
    [InlineData("[a::]/16")]
    [InlineData("fe80::1%3/64")]
    [InlineData("10.0/16")]
    [InlineData("10.0.0.0")]
    [InlineData("10.0.0.0/8/8")]
    [InlineData("10.0.0.0/")]
    [InlineData("10.0.0.0/+8")]
    [InlineData("10.0.0.0/08")]
    [InlineData("10.0.0.0/0")]
    [InlineData("10.0.0.0/33")]
    [InlineData("::/129")]
    [InlineData("10.1.0.0/8")]
    [InlineData("255.0.0.0/8")]
    public void NamesThatAreNotValid(string name)
    {
        Assert.Null(Subnet.TryParse(name));
        Assert.Throws<FormatException>(() => Subnet.Parse(name));
    }

    [Theory]
    [InlineData("10.1.0.0/22", "10.1.3.255", "10.1.4.0")]
    [InlineData("10.0.0.1/32", "10.0.0.1", "10.0.0.2")]
    [InlineData("2001:db8::/33", "2001:db8:7fff::1", "2001:db8:8000::")]
    [InlineData("10.0.0.0/8", "::ffff:10.1.2.3", "::10.1.2.3")]
    public void AddressesOfASubnet(string subnet, string inside, string outside)
    {
        Assert.True(Subnet.Parse(subnet).Contains(IPAddress.Parse(inside)));
        Assert.False(Subnet.Parse(subnet).Contains(IPAddress.Parse(outside)));
    }

    /// <summary>Windows writes the first quarter of an hour in the lowest bit, unlike what MS-ADTS says.</summary>
    [Fact]
    public void Schedules()
    {
        var schedule = ReplicationSchedule.Never;
        for (var quarter = 0; quarter < 4; quarter++)
        {
            schedule = schedule.With(DayOfWeek.Monday, 7, quarter, true);
            var value = schedule.ToBytes();
            Assert.Equal(188, value.Length);
            Assert.Equal([188, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0], value[..20]);
            Assert.Equal((2 << quarter) - 1, value[20 + 24 + 7]);
            Assert.Equal(schedule, ReplicationSchedule.FromBytes(value));
        }

        schedule = schedule.With(DayOfWeek.Monday, 7, 1, false);
        Assert.True(schedule.Allows(DayOfWeek.Monday, 7, 0));
        Assert.False(schedule.Allows(DayOfWeek.Monday, 7, 1));
        Assert.Equal(("3 of 672", "672 of 672"), ($"{schedule}", $"{ReplicationSchedule.Always}"));
        Assert.Throws<ArgumentOutOfRangeException>(() => schedule.Allows((DayOfWeek)7, 0, 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => schedule.Allows(DayOfWeek.Sunday, 24, 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => schedule.Allows(DayOfWeek.Sunday, 0, 4));

        var bytes = schedule.ToBytes();
        Assert.Null(ReplicationSchedule.FromBytes(bytes.AsSpan(0, 187)));
        Assert.Null(ReplicationSchedule.FromBytes([]));
        foreach (var (at, value) in new[] { (8, 0), (12, 1), (16, 21), (19, 0xFF) })
        {
            var wrong = schedule.ToBytes();
            wrong[at] = (byte)value;
            Assert.Null(ReplicationSchedule.FromBytes(wrong));
        }
    }

    [Theory]
    [InlineData("")]
    [InlineData("a.b")]
    [InlineData("a b")]
    [InlineData("a,b")]
    [InlineData("a234567890123456789012345678901234567890123456789012345678901234")]
    public void NamesOfSitesThatAreNotValid(string name) =>
        Assert.Throws<ArgumentException>(() => Site.Create(Configuration, name));

    [Fact]
    public async Task AForestGrows()
    {
        await using var server = Start(new LdapServerOptions { MaxValueRange = 2 }, Forest());
        await using var client = await server.ConnectAsync(Simple);
        var topology = await client.GetSiteTopologyAsync();
        Assert.Equal(Configuration, topology.ConfigurationNamingContext);
        var first = Assert.Single(topology.Sites);
        Assert.Equal(SiteOptions.GroupCachingEnabled, first.Settings?.Options);
        Assert.Equal(ReplicationSchedule.Always, first.Settings?.Schedule);
        Assert.Equal(
            new SiteServer($"CN=DC1,CN=Servers,{First}", "DC1", "dc1.example.com", $"CN=DC1,{Users}"),
            Assert.Single(first.Servers));
        Assert.Empty(topology.Subnets);
        var link = Assert.Single(topology.Links);
        Assert.Equal((100, 180, SiteTransport.IP), (link.Cost, link.IntervalMinutes, link.Transport));
        Assert.Equal([First], link.Sites);

        // More sites than the server gives at once.
        foreach (var name in new[] { "Paris", "Lyon", "Québec" })
        {
            var site = Site.Create(Configuration, name) with { Location = $"{name}/1" };
            await client.CreateSiteAsync(site, link);
            link = link with { Sites = [.. link.Sites, site.DistinguishedName] };
        }

        topology = await client.GetSiteTopologyAsync();
        Assert.Equal(link.Sites, Assert.Single(topology.Links).Sites);
        var (paris, lyon, quebec) = (topology.FindSite("paris")!, topology.FindSite("Lyon")!, topology.FindSite("Québec")!);
        Assert.Equal("Paris/1", paris.Location);
        Assert.NotNull(paris.Settings);

        Task AddAsync(string subnet, Site? site) => client.AddAsync(
            (SiteSubnet.Create(Configuration, Subnet.Parse(subnet), site) with { Description = "made by a test" })
            .ToAddRequest());
        await AddAsync("10.0.0.0/8", paris);
        await AddAsync("10.1.0.0/16", lyon);
        await AddAsync("10.2.0.0/16", null);
        await AddAsync("2001:db8::/32", quebec);
        var added = SiteLink.Create(Configuration, SiteTransport.Smtp, "Paris, Lyon", paris, lyon) with
        {
            Cost = 50,
            Options = SiteLinkOptions.UseNotify,
            Schedule = ReplicationSchedule.Never,
        };
        await client.AddAsync(added.ToAddRequest());

        topology = await client.GetSiteTopologyAsync();
        foreach (var (address, name) in new[]
        {
            ("10.9.0.1", "Paris"), ("10.1.2.3", "Lyon"), ("10.2.0.1", null), ("11.0.0.1", null), ("2001:db8:1::1", "Québec"),
        })
        {
            Assert.Equal(name, topology.FindSite(IPAddress.Parse(address))?.Name);
        }

        AssertSame(added, topology.Links.Single(found => found.Name == "Paris, Lyon"));
        await ChangeAsync(client, topology);
        await RemoveAsync(client, topology);
    }

    private static async Task ChangeAsync(LdapClient client, SiteTopology topology)
    {
        var (lyon, quebec) = (topology.FindSite("Lyon")!, topology.FindSite("Québec")!);
        var subnet = topology.Subnets.Single(found => found.Site is null);
        Assert.Null(subnet.ChangesTo(subnet));
        var newSubnet = subnet with { Site = lyon.DistinguishedName, Description = null };
        await client.ModifyAsync(subnet.ChangesTo(newSubnet)!);

        var link = topology.Links.Single(found => found.Name == "Paris, Lyon");
        Assert.Null(link.ChangesTo(link));
        var newLink = link with
        {
            IntervalMinutes = 15,
            Schedule = null,
            Options = SiteLinkOptions.None,
            Sites = [quebec.DistinguishedName, lyon.DistinguishedName],
        };
        await client.ModifyAsync(link.ChangesTo(newLink)!);

        var newSite = lyon with
        {
            Description = "two rivers",
            Settings = lyon.Settings! with
            {
                Options = SiteOptions.GroupCachingEnabled,
                Schedule = ReplicationSchedule.Always,
            },
        };
        await client.ModifyAsync(lyon.ChangesTo(newSite)!);
        await client.ModifyAsync(lyon.Settings.ChangesTo(newSite.Settings)!);

        topology = await client.GetSiteTopologyAsync();
        Assert.Contains(newSubnet, topology.Subnets);
        var found = topology.FindSite("Lyon")!;
        Assert.Equal((newSite.Description, newSite.Settings), (found.Description, found.Settings));
        AssertSame(newLink, topology.Links.Single(found => found.Name == "Paris, Lyon"));
    }

    private static async Task RemoveAsync(LdapClient client, SiteTopology topology)
    {
        async Task<int> CountAsync() => (await client.SearchAsync(
            new SearchRequest(Configuration, SearchScope.WholeSubtree, Filter.MatchAll))).Entries.Count;
        async Task AssertRefusedAsync(ResultCode code, Func<Task> act)
        {
            var before = await CountAsync();
            var error = await Assert.ThrowsAsync<LdapResultException>(act);
            Assert.Equal((code, before), (error.Result.ResultCode, await CountAsync()));
        }

        // One that exists; one whose link does not: nothing of it stays.
        var everything = await CountAsync();
        var paris = topology.FindSite("Paris")!;
        await AssertRefusedAsync(ResultCode.EntryAlreadyExists, () => client.CreateSiteAsync(paris));
        var link = topology.Links[0] with { DistinguishedName = $"CN=other,{Configuration}" };
        await AssertRefusedAsync(
            ResultCode.NoSuchObject, () => client.CreateSiteAsync(Site.Create(Configuration, "Nice"), link));

        // One that has a controller stays whole.
        await AssertRefusedAsync(ResultCode.NotAllowedOnNonLeaf, () => client.RemoveSiteAsync(First));
        Assert.Equal(everything, await CountAsync());

        await client.RemoveSiteAsync(paris.DistinguishedName);
        await client.DeleteAsync(topology.Subnets[0].DistinguishedName);
        await client.DeleteAsync(topology.Links[0].DistinguishedName);
        Assert.Equal(everything - 5, await CountAsync());
        Assert.Null((await client.GetSiteTopologyAsync()).FindSite("Paris"));
    }

    private static void AssertSame(SiteLink expected, SiteLink actual)
    {
        Assert.Equal(expected.Sites.Order(StringComparer.Ordinal), actual.Sites.Order(StringComparer.Ordinal));
        Assert.Equal(expected with { Sites = actual.Sites }, actual);
    }

    /// <summary>The configuration that Windows makes for the first controller of a forest.</summary>
    private static LdapDirectory Forest()
    {
        var directory = TestServer.Directory()
            .PutNamingContext(Configuration, new PartialAttribute("objectClass", "configuration"));
        foreach (var (dn, name) in new[]
        {
            (Sites, "sitesContainer"),
            ($"CN=Subnets,{Sites}", "subnetContainer"),
            (Transports, "interSiteTransportContainer"),
            ($"CN=IP,{Transports}", "interSiteTransport"),
            ($"CN=SMTP,{Transports}", "interSiteTransport"),
            ($"CN=Servers,{First}", "serversContainer"),
        })
        {
            directory.Put(dn, new PartialAttribute("objectClass", name));
        }

        return directory
            .Put(First, new("objectClass", "site"), new("cn", "Default-First-Site-Name"))
            .Put(
                $"CN=NTDS Site Settings,{First}",
                new("objectClass", "nTDSSiteSettings"),
                new("options", "32"),
                new("schedule", [ReplicationSchedule.Always.ToBytes()]))
            .Put(
                $"CN=DC1,CN=Servers,{First}",
                new("objectClass", "server"),
                new("cn", "DC1"),
                new("dNSHostName", "dc1.example.com"),
                new("serverReference", $"CN=DC1,{Users}"))
            .Put(
                $"CN=DEFAULTIPSITELINK,CN=IP,{Transports}",
                new("objectClass", "siteLink"),
                new("cn", "DEFAULTIPSITELINK"),
                new("siteList", First),
                new("cost", "100"),
                new("replInterval", "180"));
    }
}
