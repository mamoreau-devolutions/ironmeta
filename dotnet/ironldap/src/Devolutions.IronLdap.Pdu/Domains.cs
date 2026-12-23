using System.Globalization;

namespace Devolutions.IronLdap.Pdu;

/// <summary>
/// A domain of the forest: a <c>crossRef</c> object of the configuration (MS-ADTS 6.1.1.2.1.1), which every domain
/// controller has, but shows on its LDAP ports only, not on those of the global catalog.
/// </summary>
/// <param name="DnsName">Such as <c>corp.example.com</c>.</param>
/// <param name="NetbiosName">Such as <c>CORP</c>, the name before <c>\</c>.</param>
/// <param name="NamingContext">Where its entries are: <c>DC=corp,DC=example,DC=com</c>.</param>
public sealed record ForestDomain(string DnsName, string NetbiosName, string NamingContext)
{
    /// <summary>
    /// FLAG_CR_NTDS_NC and FLAG_CR_NTDS_DOMAIN: not the configuration, the schema or an application partition.
    /// </summary>
    private static readonly Filter s_isDomain =
        new Filter.ExtensibleMatch("1.2.840.113556.1.4.803", "systemFlags", "3"u8.ToArray(), false);

    /// <summary>
    /// The search for all of them, in the <c>configurationNamingContext</c> of the rootDSE.
    /// </summary>
    public static SearchRequest Request(string configurationNamingContext) => new(
        $"CN=Partitions,{configurationNamingContext}",
        SearchScope.SingleLevel,
        Filter.AllOf(Filter.Equal("objectClass", "crossRef"), s_isDomain),
        "dnsRoot",
        "nETBIOSName",
        "nCName");

    /// <summary>Reads an entry of that search; null for one that lacks a name.</summary>
    public static ForestDomain? FromEntry(SearchResultEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        return (entry.FirstText("dnsRoot"), entry.FirstText("nETBIOSName"), entry.FirstText("nCName")) is
            ({ } dnsName, { } netbiosName, { } context)
            ? new ForestDomain(dnsName, netbiosName, context)
            : null;
    }

    /// <summary>
    /// The one that holds an entry: with it, <see cref="Principal.AccountName"/> makes a <c>DOMAIN\user</c>. Null when
    /// it is in none.
    /// </summary>
    public static ForestDomain? OfEntry(IEnumerable<ForestDomain> domains, string distinguishedName)
    {
        ArgumentNullException.ThrowIfNull(distinguishedName);

        // A child domain is below its parent.
        return domains
            .Where(domain => IsWithin(distinguishedName, domain.NamingContext))
            .MaxBy(domain => domain.NamingContext.Length);
    }

    /// <summary>Whether a name is <paramref name="root"/> or below it, both as the server writes them.</summary>
    private static bool IsWithin(string name, string root)
    {
        if (!name.EndsWith(root, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var above = name.AsSpan(0, name.Length - root.Length);
        if (above.IsEmpty)
        {
            return true;
        }

        // Not a comma of a value, "\,"; the backslash can itself be one of a value, "\\,".
        var names = above[..^1];
        return above[^1] == ',' && (names.Length - names.TrimEnd('\\').Length) % 2 == 0;
    }

    /// <summary>Whether a name is one of its names.</summary>
    public bool IsNamed(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        return name.TrimEnd('.').Equals(DnsName, StringComparison.OrdinalIgnoreCase)
            || name.Equals(NetbiosName, StringComparison.OrdinalIgnoreCase);
    }
}

/// <summary><c>trustAttributes</c> (MS-ADTS 6.1.6.7.9).</summary>
[Flags]
public enum TrustAttributes
{
    None = 0,
    NonTransitive = 0x1,
    UplevelOnly = 0x2,

    /// <summary>SIDs of other domains are filtered out.</summary>
    QuarantinedDomain = 0x4,

    /// <summary>Between two forests: the users of every domain of the other one count.</summary>
    ForestTransitive = 0x8,
    CrossOrganization = 0x10,

    /// <summary>With another domain of the same forest.</summary>
    WithinForest = 0x20,
    TreatAsExternal = 0x40,
}

/// <summary>
/// A trust between a domain and another one, in its forest or elsewhere: a <c>trustedDomain</c> object (MS-ADTS 6.1.6).
/// </summary>
public sealed record DomainTrust
{
    /// <summary>
    /// The name of the other domain in DNS; its short name for a domain of Windows NT.
    /// </summary>
    public required string Partner { get; init; }

    /// <summary>The short name of the other domain, the one before <c>\</c>.</summary>
    public string? NetbiosName { get; init; }

    /// <summary>The SID of the other domain, as text; a Kerberos realm has none.</summary>
    public string? Sid { get; init; }

    /// <summary>The other domain trusts this one: the accounts of this one can be used there.</summary>
    public bool IsInbound { get; init; }

    /// <summary>
    /// This domain trusts the other one: the accounts of the other one can be used, and given permissions, here.
    /// </summary>
    public bool IsOutbound { get; init; }

    public TrustAttributes Attributes { get; init; }

    /// <summary>
    /// The search for those of the domain with this naming context, on one of its domain controllers.
    /// </summary>
    public static SearchRequest Request(string domainNamingContext) => new(
        $"CN=System,{domainNamingContext}",
        SearchScope.SingleLevel,
        Filter.Equal("objectClass", "trustedDomain"),
        "trustPartner",
        "flatName",
        "securityIdentifier",
        "trustDirection",
        "trustAttributes");

    /// <summary>Reads an entry of that search; null for one without a partner.</summary>
    public static DomainTrust? FromEntry(SearchResultEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);

        // Unknown when it cannot be read: trusted in no direction.
        int Number(string name) => int.TryParse(
            entry.FirstText(name), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var value) ? value : 0;
        return entry.FirstText("trustPartner") is { } partner
            ? new DomainTrust
            {
                Partner = partner,
                NetbiosName = entry.FirstText("flatName"),
                Sid = ActiveDirectory.SidString(entry.Attribute("securityIdentifier")?.FirstValue),
                IsInbound = (Number("trustDirection") & 1) != 0,
                IsOutbound = (Number("trustDirection") & 2) != 0,
                Attributes = (TrustAttributes)Number("trustAttributes"),
            }
            : null;
    }
}

/// <summary>The name of an account, in one of the forms that users type.</summary>
/// <param name="User">The name of the account in its domain.</param>
/// <param name="Domain">
/// The domain, under its short name or its name in DNS; null for a name alone, in the domain at hand. In
/// <c>user@domain</c>, it need not be the name of a domain: a forest can have other suffixes.
/// </param>
/// <param name="IsUserPrincipalName">
/// Whether the form is <c>user@domain</c>, and not <c>DOMAIN\user</c>.
/// </param>
public sealed record AccountName(string User, string? Domain = null, bool IsUserPrincipalName = false)
{
    /// <summary>
    /// Reads <c>DOMAIN\user</c>, <c>user@domain</c> or <c>user</c>; null when a part of it is missing.
    /// </summary>
    public static AccountName? TryParse(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        AccountName parsed;
        if (name.IndexOf('\\', StringComparison.Ordinal) is >= 0 and var separator)
        {
            parsed = new AccountName(name[(separator + 1)..], name[..separator]);
        }
        else if (name.LastIndexOf('@') is >= 0 and var at)
        {
            parsed = new AccountName(name[..at], name[(at + 1)..], true);
        }
        else
        {
            parsed = new AccountName(name);
        }

        return parsed.User.Length == 0 || parsed.Domain?.Length == 0 ? null : parsed;
    }
}
