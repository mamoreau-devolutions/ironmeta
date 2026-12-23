using System.Globalization;
using System.Text;
using Devolutions.IronLdap.Pdu;

namespace Devolutions.IronLdap.Server;

/// <summary>Filters over an entry, where an undefined comparison is false, and the order of a sort.</summary>
internal static class Matching
{
    /// <summary><c>LDAP_MATCHING_RULE_BIT_AND</c> (MS-ADTS 3.1.1.3.4.4): every bit of the assertion is set.</summary>
    private const string BitAnd = "1.2.840.113556.1.4.803";

    /// <summary><c>LDAP_MATCHING_RULE_BIT_OR</c>: at least one bit of the assertion is set.</summary>
    private const string BitOr = "1.2.840.113556.1.4.804";

    /// <summary>
    /// The values that a filter or a sort may look at: none for the password, which a search would otherwise find one
    /// character at a time.
    /// </summary>
    public static IReadOnlyList<byte[]> Visible(LdapEntry entry, string attribute) =>
        attribute.Equals(LdapServer.PasswordAttribute, StringComparison.OrdinalIgnoreCase)
            ? []
            : entry.Values(attribute);

    /// <summary>
    /// The attributes of ambiguous name resolution in the schema of Active Directory, and <c>cn</c>, as the entries here
    /// need not have its copy, <c>name</c>. <c>legacyExchangeDN</c> is apart: it must match whole.
    /// </summary>
    private static readonly string[] AnrAttributes =
    [
        "cn",
        "name",
        "displayName",
        "givenName",
        "sn",
        "sAMAccountName",
        "proxyAddresses",
        "physicalDeliveryOfficeName",
    ];

    public static bool Matches(this LdapEntry entry, Filter filter) => filter switch
    {
        Filter.Comparison anr when IsAnr(anr.Attribute) => Resolves(entry, anr.Value),

        // Only the start counts.
        Filter.Substrings anr when IsAnr(anr.Attribute) => Resolves(entry, anr.Initial ?? []),
        Filter.And and => and.Filters.All(entry.Matches),
        Filter.Or or => or.Filters.Any(entry.Matches),
        Filter.Not not => !entry.Matches(not.Inner),
        Filter.GreaterOrEqual ge => Visible(entry, ge.Attribute).Any(v => Compare(v, ge.Value) >= 0),
        Filter.LessOrEqual le => Visible(entry, le.Attribute).Any(v => Compare(v, le.Value) <= 0),
        Filter.Comparison equal => HasValue(entry, equal.Attribute, equal.Value),
        Filter.Present present => present.Attribute.Equals("objectClass", StringComparison.OrdinalIgnoreCase)
            || Visible(entry, present.Attribute).Count > 0,
        Filter.Substrings substrings => Visible(entry, substrings.Attribute).Any(v => Matches(v, substrings)),
        Filter.ExtensibleMatch { Attribute: { } attribute } match => match.MatchingRule switch
        {
            null => HasValue(entry, attribute, match.Value),
            BitAnd => MatchesBits(entry, attribute, match.Value, (value, mask) => (value & mask) == mask),
            BitOr => MatchesBits(entry, attribute, match.Value, (value, mask) => (value & mask) != 0),
            _ => false,
        },
        _ => false,
    };

    public static bool TryParseInteger(ReadOnlySpan<byte> value, out long result) =>
        long.TryParse(
            value,
            NumberStyles.AllowLeadingSign | NumberStyles.AllowLeadingWhite | NumberStyles.AllowTrailingWhite,
            CultureInfo.InvariantCulture,
            out result);

    /// <summary>
    /// Orders two entries by an attribute, as a server-side sort (RFC 2891): by the smallest value of each, an entry
    /// without the attribute after all those with it.
    /// </summary>
    public static int CompareBy(LdapEntry x, LdapEntry y, string attribute) =>
        (Smallest(x, attribute), Smallest(y, attribute)) switch
        {
            ({ } a, { } b) => CompareValues(a, b),
            (null, null) => 0,
            (null, _) => 1,
            _ => -1,
        };

    public static byte[]? Smallest(LdapEntry entry, string attribute) =>
        Visible(entry, attribute).Min(Comparer<byte[]>.Create(CompareValues));

    /// <summary>
    /// Orders two values: integers first, as numbers, then the others, without regard to case. Comparing an integer
    /// with another value as text would not be a total order: <c>9 &lt; 10 &lt; 1a &lt; 9</c>.
    /// </summary>
    public static int CompareValues(byte[] x, byte[] y) =>
        (TryParseInteger(x, out var a), TryParseInteger(y, out var b)) switch
        {
            (true, true) => a.CompareTo(b),
            (true, false) => -1,
            (false, true) => 1,
            _ => ValueComparer.Instance.Compare(x, y),
        };

    private static bool IsAnr(string attribute) => attribute.Equals("anr", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Ambiguous name resolution (MS-ADTS 3.1.1.3.1.3.4): whether <paramref name="text"/> starts one of the names of the
    /// entry, or is the start of its first and last names.
    /// </summary>
    private static bool Resolves(LdapEntry entry, ReadOnlySpan<byte> text)
    {
        var isExact = text.TrimStart((byte)' ').StartsWith("="u8);
        var name = ValueComparer.ToLower((isExact ? text.TrimStart((byte)' ')[1..] : text).ToArray());
        bool Has(string attribute, byte[] start, bool isWhole) => Visible(entry, attribute)
            .Any(value => ValueComparer.ToLower(value).AsSpan().StartsWith(start)
                && (!isWhole || value.Length == start.Length));
        if (name.Length == 0)
        {
            return false;
        }

        var space = Array.IndexOf(name, (byte)' ');
        if (space >= 0)
        {
            var (one, two) = (name[..space], name[(space + 1)..]);
            if ((Has("givenName", one, isExact) && Has("sn", two, isExact))
                || (Has("givenName", two, isExact) && Has("sn", one, isExact)))
            {
                return true;
            }
        }

        return Has("legacyExchangeDN", name, true)
            || AnrAttributes.Any(attribute => Has(attribute, name, isExact));
    }

    /// <summary>Integers compare as numbers, other values as text.</summary>
    private static int Compare(byte[] value, byte[] assertion) =>
        TryParseInteger(value, out var a) && TryParseInteger(assertion, out var b)
            ? a.CompareTo(b)
            : ValueComparer.Instance.Compare(value, assertion);

    /// <summary>An attribute has a value; Active Directory also takes the text of a security identifier.</summary>
    private static bool HasValue(LdapEntry entry, string attribute, byte[] value)
    {
        var values = Visible(entry, attribute);
        return values.Contains(value, ValueComparer.Instance)
            || (value.AsSpan().StartsWith("S-1-"u8)
                && ActiveDirectory.SidFromString(Encoding.UTF8.GetString(value)) is { } sid
                && values.Contains(sid, ValueComparer.Instance));
    }

    private static bool MatchesBits(LdapEntry entry, string attribute, byte[] assertion, Func<long, long, bool> test) =>
        TryParseInteger(assertion, out var mask)
            && Visible(entry, attribute).Any(v => TryParseInteger(v, out var value) && test(value, mask));

    private static bool Matches(byte[] value, Filter.Substrings substrings)
    {
        ReadOnlySpan<byte> rest = ValueComparer.ToLower(value);
        ReadOnlySpan<byte> initial = ValueComparer.ToLower(substrings.Initial ?? []);
        if (!rest.StartsWith(initial))
        {
            return false;
        }

        rest = rest[initial.Length..];
        foreach (var any in substrings.Any)
        {
            var at = rest.IndexOf(ValueComparer.ToLower(any));
            if (at < 0)
            {
                return false;
            }

            rest = rest[(at + any.Length)..];
        }

        return rest.EndsWith(ValueComparer.ToLower(substrings.Final ?? []));
    }
}
