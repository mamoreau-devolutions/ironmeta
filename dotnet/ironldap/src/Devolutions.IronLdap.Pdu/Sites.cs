using System.Globalization;
using System.Net;

namespace Devolutions.IronLdap.Pdu;

/// <summary><c>options</c> of the settings of a site (MS-ADTS 6.1.1.2.2.1.1).</summary>
[Flags]
public enum SiteOptions
{
    None = 0,

    /// <summary>Connections within the site are not made by themselves.</summary>
    AutoTopologyDisabled = 0x1,
    TopologyCleanupDisabled = 0x2,
    MinimumHopsDisabled = 0x4,
    StaleDetectionDisabled = 0x8,

    /// <summary>Connections with other sites are not made by themselves.</summary>
    InterSiteAutoTopologyDisabled = 0x10,

    /// <summary>Universal groups are kept, so that a login needs no global catalog.</summary>
    GroupCachingEnabled = 0x20,
    ForceWindows2003Behavior = 0x40,
    ForceWindows2000Election = 0x80,
    RandomBridgeheadDisabled = 0x100,
    ScheduleHashingEnabled = 0x200,
    RedundantTopologyEnabled = 0x400,
}

/// <summary><c>options</c> of a link between sites (MS-ADTS 6.1.1.2.2.3.3).</summary>
[Flags]
public enum SiteLinkOptions
{
    None = 0,

    /// <summary>Controllers tell those of the other sites of a change at once, whatever the interval.</summary>
    UseNotify = 0x1,
    TwoWaySync = 0x2,
    DisableCompression = 0x4,
}

/// <summary>What replication between sites goes over.</summary>
public enum SiteTransport
{
    /// <summary>RPC, for every partition.</summary>
    IP,

    /// <summary>Mail, for the configuration, the schema and global catalogs only.</summary>
    Smtp,
}

/// <summary>The settings of a site: its <c>nTDSSiteSettings</c> object.</summary>
public sealed record SiteSettings
{
    public string DistinguishedName { get; init; } = "";

    public SiteOptions Options { get; init; }

    /// <summary>The <c>nTDSDSA</c> object of the controller that makes the connections with other sites.</summary>
    public string? TopologyGenerator { get; init; }

    /// <summary>When controllers replicate within the site; once an hour without it.</summary>
    public ReplicationSchedule? Schedule { get; init; }

    /// <summary>
    /// The request that makes the options and the schedule of this one those of <paramref name="changed"/>; null when they are.
    /// </summary>
    public ModifyRequest? ChangesTo(SiteSettings changed)
    {
        ArgumentNullException.ThrowIfNull(changed);
        return new SiteChanges()
            .Replace("options", SiteChanges.Text((int)Options), SiteChanges.Text((int)changed.Options))
            .Replace("schedule", Schedule, changed.Schedule)
            .Of(DistinguishedName);
    }
}

/// <summary>A domain controller, in a site: its <c>server</c> object.</summary>
/// <param name="DistinguishedName">Its DN.</param>
/// <param name="Name">Its short name.</param>
/// <param name="DnsHostName">Its name in DNS.</param>
/// <param name="Account">The DN of its account.</param>
public sealed record SiteServer(string DistinguishedName, string Name, string? DnsHostName, string? Account);

/// <summary>A site: computers that a fast network connects.</summary>
public sealed record Site
{
    internal Site()
    {
    }

    public required string DistinguishedName { get; init; }

    public required string Name { get; init; }

    public string? Description { get; init; }

    public string? Location { get; init; }

    public SiteSettings? Settings { get; init; }

    public IReadOnlyList<SiteServer> Servers { get; init; } = [];

    /// <summary>A site to create, in the <c>configurationNamingContext</c> of the rootDSE.</summary>
    /// <exception cref="ArgumentException">
    /// The name is not a label of DNS: 1 to 63 bytes of letters, digits, hyphens and underscores.
    /// </exception>
    public static Site Create(string configurationNamingContext, string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        var isValid = System.Text.Encoding.UTF8.GetByteCount(name) is >= 1 and <= 63
            && name.All(c => char.IsLetterOrDigit(c) || c is '-' or '_');
        return isValid
            ? new() { DistinguishedName = $"CN={name},CN=Sites,{configurationNamingContext}", Name = name }
            : throw new ArgumentException(
                "the name of a site has 1 to 63 letters, digits, hyphens and underscores", nameof(name));
    }

    /// <summary>
    /// The requests that create it, in this order: the site, its settings, and the container of its servers.
    /// </summary>
    public IReadOnlyList<AddRequest> ToAddRequests() =>
    [
        SiteChanges.Add(DistinguishedName, "site", ("description", Description), ("location", Location)),
        SiteChanges.Add(
            $"CN=NTDS Site Settings,{DistinguishedName}",
            "nTDSSiteSettings",
            ("options", Settings is null ? null : SiteChanges.Text((int)Settings.Options)),
            ("schedule", Settings?.Schedule)),
        SiteChanges.Add($"CN=Servers,{DistinguishedName}", "serversContainer"),
    ];

    /// <summary>
    /// The request that makes the description and the location of this one those of <paramref name="changed"/>; null when they
    /// are. The settings have their own (<see cref="SiteSettings.ChangesTo"/>).
    /// </summary>
    public ModifyRequest? ChangesTo(Site changed)
    {
        ArgumentNullException.ThrowIfNull(changed);
        return new SiteChanges()
            .Replace("description", Description, changed.Description)
            .Replace("location", Location, changed.Location)
            .Of(DistinguishedName);
    }
}

/// <summary>A subnet, and the site that its computers are in: a <c>subnet</c> object.</summary>
public sealed record SiteSubnet
{
    internal SiteSubnet()
    {
    }

    public required string DistinguishedName { get; init; }

    /// <summary>Its name, which <see cref="Subnet"/> reads when it is a valid one.</summary>
    public required string Name { get; init; }

    /// <summary>The addresses in it; null when its name is not valid.</summary>
    public Subnet? Subnet => Subnet.TryParse(Name);

    /// <summary>The DN of the site.</summary>
    public string? Site { get; init; }

    public string? Description { get; init; }

    public string? Location { get; init; }

    /// <summary>A subnet to create, in the <c>configurationNamingContext</c> of the rootDSE.</summary>
    public static SiteSubnet Create(string configurationNamingContext, Subnet subnet, Site? site)
    {
        ArgumentNullException.ThrowIfNull(subnet);
        return new()
        {
            DistinguishedName = $"CN={subnet},CN=Subnets,CN=Sites,{configurationNamingContext}",
            Name = subnet.ToString(),
            Site = site?.DistinguishedName,
        };
    }

    public AddRequest ToAddRequest() => SiteChanges.Add(
        DistinguishedName, "subnet", ("siteObject", Site), ("description", Description), ("location", Location));

    /// <summary>
    /// The request that makes the site, the description and the location of this one those of <paramref name="changed"/>; null
    /// when they are.
    /// </summary>
    public ModifyRequest? ChangesTo(SiteSubnet changed)
    {
        ArgumentNullException.ThrowIfNull(changed);
        return new SiteChanges()
            .Replace("siteObject", Site, changed.Site)
            .Replace("description", Description, changed.Description)
            .Replace("location", Location, changed.Location)
            .Of(DistinguishedName);
    }
}

/// <summary>A link between sites, over which their controllers replicate: a <c>siteLink</c> object.</summary>
public sealed record SiteLink
{
    internal SiteLink()
    {
    }

    public required string DistinguishedName { get; init; }

    public required string Name { get; init; }

    public required SiteTransport Transport { get; init; }

    /// <summary>The DNs of the sites, at least two but in a forest that has one.</summary>
    public required IReadOnlyList<string> Sites { get; init; }

    /// <summary>The cheapest path is taken.</summary>
    public int Cost { get; init; } = 100;

    /// <summary>How often controllers replicate, in minutes: 15 at least, and a multiple of 15.</summary>
    public int IntervalMinutes { get; init; } = 180;

    public SiteLinkOptions Options { get; init; }

    /// <summary>When they may; at any time without it.</summary>
    public ReplicationSchedule? Schedule { get; init; }

    public string? Description { get; init; }

    /// <summary>
    /// A link to create, in the <c>configurationNamingContext</c> of the rootDSE, with the cost and the interval that Windows
    /// gives by default: 100, and three hours.
    /// </summary>
    public static SiteLink Create(
        string configurationNamingContext, SiteTransport transport, string name, params Site[] sites) => new()
        {
            DistinguishedName = $"CN={Pdu.DistinguishedName.Escape(name)},CN={(transport == SiteTransport.IP ? "IP" : "SMTP")},"
                + $"CN=Inter-Site Transports,CN=Sites,{configurationNamingContext}",
            Name = name,
            Transport = transport,
            Sites = [.. sites.Select(site => site.DistinguishedName)],
        };

    public AddRequest ToAddRequest()
    {
        var request = SiteChanges.Add(
            DistinguishedName,
            "siteLink",
            ("cost", SiteChanges.Text(Cost)),
            ("replInterval", SiteChanges.Text(IntervalMinutes)),
            ("options", Options == SiteLinkOptions.None ? null : SiteChanges.Text((int)Options)),
            ("schedule", Schedule),
            ("description", Description));
        return Sites.Count == 0
            ? request
            : request with { Attributes = [.. request.Attributes, new("siteList", [.. Sites])] };
    }

    /// <summary>
    /// The request that makes this link like <paramref name="changed"/>, but for its name and transport; null when it is. Sites
    /// are added and removed one by one: those that somebody else adds meanwhile stay.
    /// </summary>
    public ModifyRequest? ChangesTo(SiteLink changed)
    {
        ArgumentNullException.ThrowIfNull(changed);
        var changes = new SiteChanges()
            .Replace("cost", SiteChanges.Text(Cost), SiteChanges.Text(changed.Cost))
            .Replace("replInterval", SiteChanges.Text(IntervalMinutes), SiteChanges.Text(changed.IntervalMinutes))
            .Replace("options", SiteChanges.Text((int)Options), SiteChanges.Text((int)changed.Options))
            .Replace("schedule", Schedule, changed.Schedule)
            .Replace("description", Description, changed.Description);
        string[] added = [.. changed.Sites.Except(Sites, StringComparer.OrdinalIgnoreCase)];
        string[] removed = [.. Sites.Except(changed.Sites, StringComparer.OrdinalIgnoreCase)];
        if (added.Length > 0)
        {
            changes.Add(Change.Add("siteList", added));
        }

        if (removed.Length > 0)
        {
            changes.Add(Change.Delete("siteList", removed));
        }

        return changes.Of(DistinguishedName);
    }
}

/// <summary>
/// The sites of a forest, their subnets, and the links between them (MS-ADTS 6.1.1.2.2): what domain controllers replicate
/// over, and what tells a computer which controller is near.
/// </summary>
public sealed record SiteTopology
{
    /// <summary>The attribute that can have more values than a server gives at once.</summary>
    public const string RangedAttribute = "siteList";

    private static readonly string[] s_classes = ["site", "nTDSSiteSettings", "server", "subnet", "siteLink"];

    /// <summary>
    /// Where they are: what the methods that create a <see cref="Site"/>, a <see cref="SiteSubnet"/> and a
    /// <see cref="SiteLink"/> take.
    /// </summary>
    public required string ConfigurationNamingContext { get; init; }

    public IReadOnlyList<Site> Sites { get; init; } = [];

    public IReadOnlyList<SiteSubnet> Subnets { get; init; } = [];

    public IReadOnlyList<SiteLink> Links { get; init; } = [];

    /// <summary>
    /// The search for all of it, in the <c>configurationNamingContext</c> of the rootDSE. Ask for its pages: a server gives no
    /// more than 1000 entries at once by default.
    /// </summary>
    public static SearchRequest Request(string configurationNamingContext) => new(
        $"CN=Sites,{configurationNamingContext}",
        SearchScope.WholeSubtree,
        Filter.AnyOf([.. s_classes.Select(name => Filter.Equal("objectClass", name))]),
        "objectClass",
        "cn",
        "description",
        "location",
        "options",
        "schedule",
        "interSiteTopologyGenerator",
        "dNSHostName",
        "serverReference",
        "siteObject",
        "siteList",
        "cost",
        "replInterval");

    /// <summary>
    /// Reads the entries of that search. A <c>siteList</c> of which the server gave a range only is read as far as it goes: put
    /// all its values in the entry before.
    /// </summary>
    public static SiteTopology FromEntries(string configurationNamingContext, IEnumerable<SearchResultEntry> entries)
    {
        ArgumentNullException.ThrowIfNull(entries);
        var byClass = entries.ToLookup(
            entry => s_classes.FirstOrDefault(name => entry.Attribute("objectClass")?.StringValues
                .Contains(name, StringComparer.OrdinalIgnoreCase) == true));

        // They are below their site.
        var settings = byClass["nTDSSiteSettings"]
            .ToLookup(entry => Parent(entry.ObjectName), StringComparer.OrdinalIgnoreCase);
        var servers = byClass["server"]
            .ToLookup(entry => Parent(Parent(entry.ObjectName)), StringComparer.OrdinalIgnoreCase);
        return new()
        {
            ConfigurationNamingContext = configurationNamingContext,
            Sites =
            [
                .. byClass["site"].Select(entry => new Site
                {
                    DistinguishedName = entry.ObjectName,
                    Name = entry.FirstText("cn") ?? "",
                    Description = entry.FirstText("description"),
                    Location = entry.FirstText("location"),
                    Settings = settings[entry.ObjectName].Select(own => new SiteSettings
                    {
                        DistinguishedName = own.ObjectName,
                        Options = (SiteOptions)Number(own, "options"),
                        TopologyGenerator = own.FirstText("interSiteTopologyGenerator"),
                        Schedule = Schedule(own),
                    }).FirstOrDefault(),
                    Servers =
                    [
                        .. servers[entry.ObjectName].Select(server => new SiteServer(
                            server.ObjectName,
                            server.FirstText("cn") ?? "",
                            server.FirstText("dNSHostName"),
                            server.FirstText("serverReference"))),
                    ],
                }),
            ],
            Subnets =
            [
                .. byClass["subnet"].Select(entry => new SiteSubnet
                {
                    DistinguishedName = entry.ObjectName,
                    Name = entry.FirstText("cn") ?? "",
                    Site = entry.FirstText("siteObject"),
                    Description = entry.FirstText("description"),
                    Location = entry.FirstText("location"),
                }),
            ],
            Links =
            [
                .. byClass["siteLink"].Select(entry => new SiteLink
                {
                    DistinguishedName = entry.ObjectName,
                    Name = entry.FirstText("cn") ?? "",
                    Transport = Parent(entry.ObjectName).StartsWith("CN=SMTP,", StringComparison.OrdinalIgnoreCase)
                        ? SiteTransport.Smtp
                        : SiteTransport.IP,
                    Sites = [.. entry.RangedAttribute(RangedAttribute)?.Attribute.StringValues ?? []],
                    Cost = Number(entry, "cost"),
                    IntervalMinutes = Number(entry, "replInterval"),
                    Options = (SiteLinkOptions)Number(entry, "options"),
                    Schedule = Schedule(entry),
                    Description = entry.FirstText("description"),
                }),
            ],
        };

        static string Parent(string name) => DistinguishedName.Parent(name) ?? "";

        static int Number(SearchResultEntry entry, string name) => int.TryParse(
            entry.FirstText(name), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var value) ? value : 0;

        static ReplicationSchedule? Schedule(SearchResultEntry entry) =>
            entry.Attribute("schedule")?.FirstValue is { } value ? ReplicationSchedule.FromBytes(value) : null;
    }

    /// <summary>The site with this DN, as the server writes it, or with this name; null when there is none.</summary>
    public Site? FindSite(string nameOrDistinguishedName) => Sites.FirstOrDefault(
        site => site.DistinguishedName.Equals(nameOrDistinguishedName, StringComparison.OrdinalIgnoreCase)
            || site.Name.Equals(nameOrDistinguishedName, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// The site that a computer with this address is in: that of the smallest subnet that has it, if that one has a site.
    /// </summary>
    public Site? FindSite(IPAddress address)
    {
        var smallest = Subnets
            .Where(entry => entry.Subnet?.Contains(address) == true)
            .MaxBy(entry => entry.Subnet!.PrefixLength);
        return smallest?.Site is { } site ? FindSite(site) : null;
    }
}

/// <summary>What turns an entry into another one.</summary>
internal sealed class SiteChanges
{
    private readonly List<Change> _changes = [];

    /// <summary>An integer of Active Directory.</summary>
    public static string Text(int value) => value.ToString(CultureInfo.InvariantCulture);

    /// <summary>The request that creates an entry, without the attributes that have no value.</summary>
    public static AddRequest Add(string dn, string objectClass, params (string Name, object? Value)[] attributes) => new(
        dn,
        [
            new("objectClass", objectClass),
            .. attributes.Where(attribute => attribute.Value is not null)
                .Select(attribute => new PartialAttribute(attribute.Name, Values(attribute.Value))),
        ]);

    public void Add(Change change) => _changes.Add(change);

    public SiteChanges Replace(string name, object? old, object? changed)
    {
        if (!Equals(old, changed))
        {
            _changes.Add(new(ModifyOperation.Replace, new(name, Values(changed))));
        }

        return this;
    }

    public ModifyRequest? Of(string dn) => _changes.Count > 0 ? new(dn, _changes) : null;

    private static byte[][] Values(object? value) => value switch
    {
        null => [],
        ReplicationSchedule schedule => [schedule.ToBytes()],
        _ => [System.Text.Encoding.UTF8.GetBytes((string)value)],
    };
}
