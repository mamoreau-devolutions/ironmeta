using System.Text;
using Devolutions.IronLdap.Pdu;

namespace Devolutions.IronLdap.Server;

/// <summary>Referral objects (RFC 3296).</summary>
internal static class Referrals
{
    /// <summary>
    /// The <c>referral</c> result of an operation on an entry that a referral object holds elsewhere (RFC 3296 section
    /// 5.6.1): the object's URLs, each with the RDNs of the entry below the object put before its DN. Null when none
    /// does.
    /// </summary>
    public static LdapResult? Find(LdapDirectory directory, string dn)
    {
        if (DistinguishedName.Normalize(dn) is not { } key || directory.ReferralAbove(key) is not var (at, urls))
        {
            return null;
        }

        var rdns = DistinguishedName.Split(dn);
        var below = string.Join(',', rdns.Take(rdns.Count - DistinguishedName.Split(at).Count));
        return new LdapResult(ResultCode.Referral, "the entry is held by another server")
        {
            Referral = [.. urls.Select(url => Retarget(url, below, null))],
        };
    }

    /// <summary>
    /// An LDAP URL with RDNs put before its DN, when it has one, and another scope, when given.
    /// </summary>
    public static string Retarget(string url, string rdns, string? scope)
    {
        var start = url.IndexOf("://", StringComparison.Ordinal);
        if (start < 0)
        {
            return url;
        }

        var slash = url.IndexOf('/', start + 3);
        var authority = slash < 0 ? url : url[..slash];
        List<string> parts = [.. (slash < 0 ? "" : url[(slash + 1)..]).Split('?')];
        if (parts[0].Length > 0 && rdns.Length > 0)
        {
            parts[0] = $"{PercentEncode(rdns)},{parts[0]}";
        }

        if (scope is not null)
        {
            while (parts.Count < 3)
            {
                parts.Add("");
            }

            parts[2] = scope;
        }

        return $"{authority}/{string.Join('?', parts).TrimEnd('?')}";
    }

    /// <summary>Encodes what the DN of an LDAP URL may not hold as it is (RFC 4516 section 2.1).</summary>
    private static string PercentEncode(string text)
    {
        var builder = new StringBuilder();
        foreach (var value in Encoding.UTF8.GetBytes(text))
        {
            if (char.IsAsciiLetterOrDigit((char)value) || "-._~,=+;"u8.Contains(value))
            {
                builder.Append((char)value);
            }
            else
            {
                builder.Append(System.Globalization.CultureInfo.InvariantCulture, $"%{value:X2}");
            }
        }

        return builder.ToString();
    }
}
