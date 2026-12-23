namespace Devolutions.IronLdap.Pdu;

/// <summary>What a <see cref="Principal"/> is, or which ones to search for.</summary>
[Flags]
public enum PrincipalKinds
{
    None = 0,
    User = 1,

    /// <summary>A computer, or a managed service account.</summary>
    Computer = 2,

    /// <summary>A group that permissions can be given to.</summary>
    SecurityGroup = 4,

    /// <summary>A group for mail only.</summary>
    DistributionGroup = 8,
    All = User | Computer | SecurityGroup | DistributionGroup,
}

/// <summary>A user, a computer or a group of a domain, as a window to select one shows it.</summary>
public sealed record Principal
{
    /// <summary>
    /// The values of <c>sAMAccountType</c> (MS-SAMR 2.2.1.9): for groups, global or universal, then local to a domain.
    /// </summary>
    private static readonly (string AccountType, PrincipalKinds Kind)[] AccountTypes =
    [
        ("805306368", PrincipalKinds.User),
        ("805306369", PrincipalKinds.Computer),
        ("268435456", PrincipalKinds.SecurityGroup),
        ("536870912", PrincipalKinds.SecurityGroup),
        ("268435457", PrincipalKinds.DistributionGroup),
        ("536870913", PrincipalKinds.DistributionGroup),
    ];

    public required string DistinguishedName { get; init; }

    /// <summary>One of the kinds.</summary>
    public required PrincipalKinds Kind { get; init; }

    /// <summary><c>sAMAccountName</c>, the name behind <c>DOMAIN\</c>.</summary>
    public required string AccountName { get; init; }

    /// <summary><c>objectSid</c>, as text; null when the server does not show it.</summary>
    public string? Sid { get; init; }

    public string? DisplayName { get; init; }

    /// <summary><c>userPrincipalName</c>, such as <c>alice@example.com</c>.</summary>
    public string? UserPrincipalName { get; init; }

    /// <summary>
    /// The search for those that a text may mean: it starts one of their names, or is the start of a first and a last
    /// name, in any order. That is ambiguous name resolution (MS-ADTS 3.1.1.3.1.3.4), and the start of the
    /// <c>userPrincipalName</c>, which it leaves out.
    /// </summary>
    /// <param name="baseObject">
    /// Where to search, such as a domain; empty for every domain of the forest, on a global catalog.
    /// </param>
    /// <param name="text">
    /// The text, which cannot change the filter, whatever it has in it. When it starts with <c>=</c>, it is a whole
    /// name. A domain in front of it (<c>DOMAIN\</c>) is not understood.
    /// </param>
    /// <param name="kinds">Which kinds to find.</param>
    /// <param name="limit">The most entries to return, 0 for the server's own limit.</param>
    public static SearchRequest Request(string baseObject, string text, PrincipalKinds kinds, int limit = 0)
    {
        ArgumentException.ThrowIfNullOrEmpty(text);
        if ((kinds & PrincipalKinds.All) == 0 || (kinds & ~PrincipalKinds.All) != 0)
        {
            throw new ArgumentOutOfRangeException(nameof(kinds), kinds, "no kind to search for, or an unknown one");
        }

        ArgumentOutOfRangeException.ThrowIfNegative(limit);
        return Search(
            baseObject,
            Filter.AnyOf(
                Filter.Equal("anr", text),
                new Filter.Substrings("userPrincipalName", BerReader.StrictUtf8.GetBytes(text), [], null)),
            kinds,
            limit);
    }

    /// <summary>
    /// The search for the one with this <c>sAMAccountName</c>: one at most in each domain.
    /// </summary>
    public static SearchRequest AccountRequest(string baseObject, string accountName) =>
        Search(baseObject, Filter.Equal("sAMAccountName", accountName), PrincipalKinds.All, 0);

    /// <summary>The search for the one with this <c>userPrincipalName</c>.</summary>
    public static SearchRequest UserPrincipalNameRequest(string baseObject, string name) =>
        Search(baseObject, Filter.Equal("userPrincipalName", name), PrincipalKinds.All, 0);

    private static SearchRequest Search(string baseObject, Filter names, PrincipalKinds kinds, int limit)
    {
        var types = AccountTypes
            .Where(type => kinds.HasFlag(type.Kind))
            .Select(type => Filter.Equal("sAMAccountType", type.AccountType));
        return new SearchRequest(
            baseObject,
            SearchScope.WholeSubtree,
            Filter.AllOf(Filter.AnyOf([.. types]), names),
            "sAMAccountType",
            "sAMAccountName",
            "objectSid",
            "displayName",
            "userPrincipalName")
        {
            SizeLimit = limit,
        };
    }

    /// <summary>
    /// Reads an entry of that search; null for one without an account name or of another type.
    /// </summary>
    public static Principal? FromEntry(SearchResultEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        var type = entry.FirstText("sAMAccountType");
        var kind = AccountTypes.FirstOrDefault(known => known.AccountType == type).Kind;
        return kind != PrincipalKinds.None && entry.FirstText("sAMAccountName") is { } account
            ? new Principal
            {
                DistinguishedName = entry.ObjectName,
                Kind = kind,
                AccountName = account,
                Sid = ActiveDirectory.SidString(entry.Attribute("objectSid")?.FirstValue),
                DisplayName = entry.FirstText("displayName"),
                UserPrincipalName = entry.FirstText("userPrincipalName"),
            }
            : null;
    }
}
