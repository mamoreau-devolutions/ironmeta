using System.Globalization;
using System.Net;
using System.Net.Sockets;

using Devolutions.IronGpo.Pdu;
using Devolutions.IronLdap;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronGpo;

/// <summary>What is read from the directory.</summary>
internal sealed class PolicyDirectory(LdapClient client, string domainName, string? configurationName)
{
    public const string PolicyClass = "groupPolicyContainer";

    private const int PageSize = 500;

    private static readonly string[] s_scopeAttributes = ["objectClass", "gPLink", "gPOptions"];

    /// <summary>
    /// Asks for the owner, the group and the access list. Without this, the directory gives the descriptor only to those who
    /// may also see what it audits.
    /// </summary>
    private static readonly Control[] s_securityFlags =
    [
        Control.Create(
            new SdFlags(SecurityInformation.Owner | SecurityInformation.Group | SecurityInformation.Dacl),
            criticality: true),
    ];

    public LdapClient Client => client;

    /// <summary>The distinguished name of the domain.</summary>
    public string DomainName => domainName;

    public string PoliciesName => $"CN=Policies,CN=System,{domainName}";

    /// <summary>The values of an entry, one item for each.</summary>
    public static IEnumerable<(string Name, byte[] Value)> Values(SearchResultEntry entry) =>
        entry.Attributes.SelectMany(attribute => attribute.Values.Select(value => (attribute.AttributeType, value)));

    /// <summary>The entry with this name, null when it is not here: a referral is to another domain.</summary>
    public async Task<SearchResultEntry?> FindAsync(
        string name,
        string? objectClass,
        IReadOnlyList<string> attributes,
        bool withSecurity,
        CancellationToken cancellationToken)
    {
        var filter = objectClass is null ? Filter.MatchAll : Filter.Equal("objectClass", objectClass);
        var request = new SearchRequest(name, SearchScope.BaseObject, filter) { Attributes = attributes };
        try
        {
            var found = await client.SearchAsync(request, withSecurity ? s_securityFlags : null, cancellationToken)
                .ConfigureAwait(false);
            return found.Entries.FirstOrDefault();
        }
        catch (LdapResultException e) when (
            e.ResultCode == ResultCode.NoSuchObject
            || e.ResultCode == ResultCode.Referral
            || e.ResultCode == ResultCode.InvalidDnSyntax)
        {
            return null;
        }
    }

    public Task<IReadOnlyList<SearchResultEntry>> ListPoliciesAsync(CancellationToken cancellationToken) => SearchAsync(
        new SearchRequest(PoliciesName, SearchScope.SingleLevel, Filter.Equal("objectClass", PolicyClass))
        {
            Attributes = GroupPolicyContainer.Attributes,
        },
        s_securityFlags,
        cancellationToken);

    public async Task<PolicyScope?> FindScopeAsync(string name, CancellationToken cancellationToken) =>
        await FindAsync(name, null, s_scopeAttributes, false, cancellationToken).ConfigureAwait(false) is { } entry
            ? ToScope(entry)
            : null;

    /// <summary>The domain, the organizational units and the sites that have links.</summary>
    public async Task<IReadOnlyList<PolicyScope>> ListLinkedScopesAsync(CancellationToken cancellationToken)
    {
        var scopes = new List<PolicyScope>();
        foreach (var (name, depth) in ((string, SearchScope)[])
            [(domainName, SearchScope.WholeSubtree), ($"CN=Sites,{configurationName}", SearchScope.SingleLevel)])
        {
            if (depth == SearchScope.SingleLevel && configurationName is null)
            {
                continue;
            }

            var request = new SearchRequest(name, depth, new Filter.Present("gPLink")) { Attributes = s_scopeAttributes };
            var entries = await SearchAsync(request, [], cancellationToken).ConfigureAwait(false);

            // The configuration lies below the domain that the forest began with, and some servers go on into it. An attribute
            // with a space is what Windows leaves of the last link.
            scopes.AddRange(entries.Select(ToScope).Where(scope =>
                (scope.Kind == ScopeKind.Site) == (depth == SearchScope.SingleLevel) && scope.Links.Links.Count != 0));
        }

        return scopes;
    }

    /// <summary>The distinguished name of the account with this one or this <c>sAMAccountName</c>.</summary>
    public async Task<string> FindAccountAsync(string name, CancellationToken cancellationToken)
    {
        if (name.Contains('='))
        {
            return name;
        }

        var request = new SearchRequest(
            domainName, SearchScope.WholeSubtree, Filter.Equal("sAMAccountName", name), "sAMAccountName");
        var entries = await SearchAsync(request, [], cancellationToken).ConfigureAwait(false);
        return entries.Count != 0
            ? entries[0].ObjectName
            : throw new GroupPolicyException(GroupPolicyError.NotFound, $"The directory has no account '{name}'.");
    }

    public string SiteName(string site)
    {
        if (site.Contains('='))
        {
            return site;
        }

        return configurationName is not null
            && site.Length != 0
            && site.All(c => char.IsLetterOrDigit(c) || c is '-' or '_' or '.')
                ? $"CN={site},CN=Sites,{configurationName}"
                : throw new GroupPolicyException(GroupPolicyError.NotFound, $"The directory has no site '{site}'.");
    }

    /// <summary>The site of the smallest subnet that has this address.</summary>
    public async Task<string?> FindSiteAsync(IPAddress address, CancellationToken cancellationToken)
    {
        if (configurationName is null)
        {
            return null;
        }

        var request = new SearchRequest(
            $"CN=Subnets,CN=Sites,{configurationName}",
            SearchScope.SingleLevel,
            new Filter.Present("siteObject"),
            "cn",
            "siteObject");
        var entries = await SearchAsync(request, [], cancellationToken).ConfigureAwait(false);
        return entries
            .Select(entry => (Length: PrefixLength(entry.FirstText("cn"), address), Site: entry.FirstText("siteObject")))
            .Where(subnet => subnet.Length is not null)
            .OrderByDescending(subnet => subnet.Length)
            .Select(subnet => subnet.Site)
            .FirstOrDefault();
    }

    /// <summary>The length of the prefix of a subnet such as <c>10.0.0.0/8</c>, when the address is in it.</summary>
    internal static int? PrefixLength(string? subnet, IPAddress address)
    {
        address = address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
        if (subnet?.Split('/') is not [var text, var bits]
            || !IPAddress.TryParse(text, out var network)
            || !int.TryParse(bits, NumberStyles.None, CultureInfo.InvariantCulture, out var length)
            || network.AddressFamily != address.AddressFamily
            || length > (network.AddressFamily == AddressFamily.InterNetwork ? 32 : 128))
        {
            return null;
        }

        var (first, second) = (network.GetAddressBytes(), address.GetAddressBytes());
        for (var bit = 0; bit < length; bit++)
        {
            if (((first[bit / 8] ^ second[bit / 8]) & (0x80 >> (bit % 8))) != 0)
            {
                return null;
            }
        }

        return length;
    }

    private static PolicyScope ToScope(SearchResultEntry entry)
    {
        var classes = entry.Attribute("objectClass")?.StringValues.ToArray() ?? [];
        var kind = Is("site") ? ScopeKind.Site
            : Is("domainDNS") || Is("domain") ? ScopeKind.Domain
            : ScopeKind.OrganizationalUnit;
        var options = entry.FirstText("gPOptions") ?? "0";
        return new PolicyScope(
            kind,
            entry.ObjectName,
            GpoLinks.Parse(entry.FirstText("gPLink") ?? ""),
            uint.TryParse(options, NumberStyles.None, CultureInfo.InvariantCulture, out var number)
                ? number
                : throw new WireFormatException($"gPOptions of {entry.ObjectName} is '{options}'."));

        bool Is(string name) => classes.Contains(name, StringComparer.OrdinalIgnoreCase);
    }

    private async Task<IReadOnlyList<SearchResultEntry>> SearchAsync(
        SearchRequest request, IReadOnlyList<Control> controls, CancellationToken cancellationToken)
    {
        using var search = client.SearchPaged(request, PageSize, controls);
        return (await search.ToResultsAsync(cancellationToken).ConfigureAwait(false)).Entries;
    }
}
