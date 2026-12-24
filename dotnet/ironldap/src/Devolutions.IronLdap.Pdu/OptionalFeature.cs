using System.Globalization;

namespace Devolutions.IronLdap.Pdu;

/// <summary><c>msDS-OptionalFeatureFlags</c> (MS-ADTS 2.2.17).</summary>
[Flags]
public enum OptionalFeatureScopes
{
    None = 0,

    /// <summary>It is enabled for a forest: the scope is the <c>CN=Partitions</c> container.</summary>
    Forest = 0x1,

    /// <summary>It is enabled for a domain.</summary>
    Domain = 0x2,

    /// <summary>It can be disabled again. Most cannot.</summary>
    Disablable = 0x4,

    /// <summary>It is enabled for one domain controller.</summary>
    Server = 0x8,
}

/// <summary>An optional feature of Active Directory, and where it is enabled (MS-ADTS 3.1.1.9).</summary>
/// <param name="DistinguishedName">Its entry.</param>
/// <param name="Name">Such as <c>Recycle Bin Feature</c>.</param>
/// <param name="Id">The GUID that names it in the request to enable it.</param>
public sealed record OptionalFeature(string DistinguishedName, string Name, Guid Id)
{
    /// <summary>The recycle bin, which keeps the attributes of deleted objects.</summary>
    public static readonly Guid RecycleBin = new("766ddcd8-acd0-445e-f3b9-a7f9b6744f2a");

    public OptionalFeatureScopes Flags { get; init; }

    /// <summary>The DNs of what it is enabled for; none when it is not enabled.</summary>
    public IReadOnlyList<string> EnabledScopes { get; init; } = [];

    /// <summary>The functional level that the forest has to have.</summary>
    public int? RequiredForestLevel { get; init; }

    /// <summary>The functional level that the domain has to have.</summary>
    public int? RequiredDomainLevel { get; init; }

    /// <summary>The search for all of them, in the <c>configurationNamingContext</c> of the rootDSE.</summary>
    public static SearchRequest Request(string configurationNamingContext) => new(
        "CN=Optional Features,CN=Directory Service,CN=Windows NT,CN=Services," + configurationNamingContext,
        SearchScope.SingleLevel,
        Filter.Equal("objectClass", "msDS-OptionalFeature"),
        "cn",
        "msDS-OptionalFeatureGUID",
        "msDS-OptionalFeatureFlags",
        "msDS-EnabledFeatureBL",
        "msDS-RequiredForestBehaviorVersion",
        "msDS-RequiredDomainBehaviorVersion");

    /// <summary>Reads an entry of that search; null for one that lacks a name or the GUID.</summary>
    public static OptionalFeature? FromEntry(SearchResultEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        int? Number(string name) =>
            int.TryParse(entry.FirstText(name), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var number)
                ? number
                : null;
        return entry.FirstText("cn") is { } name
            && entry.Attribute("msDS-OptionalFeatureGUID")?.FirstValue is { Length: 16 } id
            ? new OptionalFeature(entry.ObjectName, name, new Guid(id))
            {
                Flags = (OptionalFeatureScopes)(Number("msDS-OptionalFeatureFlags") ?? 0),
                EnabledScopes = [.. entry.Attribute("msDS-EnabledFeatureBL")?.StringValues ?? []],
                RequiredForestLevel = Number("msDS-RequiredForestBehaviorVersion"),
                RequiredDomainLevel = Number("msDS-RequiredDomainBehaviorVersion"),
            }
            : null;
    }
}
