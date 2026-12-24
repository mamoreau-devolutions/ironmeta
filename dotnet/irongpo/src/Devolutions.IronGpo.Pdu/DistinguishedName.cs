namespace Devolutions.IronGpo.Pdu;

/// <summary>What there is to know about distinguished names here.</summary>
public static class DistinguishedName
{
    /// <summary>
    /// Whether two distinguished names are the same: they may differ in case and in spaces around commas.
    /// </summary>
    public static bool AreSame(string first, string second) => Normalize(first) == Normalize(second);

    /// <summary>
    /// The DNS name of the domain that an object is in: <c>example.com</c> for <c>OU=Staff,DC=example,DC=com</c>. Null when the
    /// name has no domain.
    /// </summary>
    public static string? DomainOf(string dn)
    {
        var labels = Parts(dn).Where(part => HasType(part, "DC")).Select(part => part[(part.IndexOf('=') + 1)..].Trim());
        return string.Join('.', labels) is { Length: > 0 } domain ? domain : null;
    }

    /// <summary>The parts of a name. An escaped comma does not end a part.</summary>
    internal static List<string> Parts(string dn)
    {
        var parts = new List<string>();
        var start = 0;
        var isEscaped = false;
        for (var index = 0; index < dn.Length; index++)
        {
            if (isEscaped)
            {
                isEscaped = false;
            }
            else if (dn[index] == '\\')
            {
                isEscaped = true;
            }
            else if (dn[index] == ',')
            {
                parts.Add(dn[start..index].Trim());
                start = index + 1;
            }
        }

        parts.Add(dn[start..].Trim());
        return parts;
    }

    /// <summary>The same text for names that differ only in case and in spaces around commas.</summary>
    internal static string Normalize(string dn) => string.Join(',', Parts(dn)).ToLowerInvariant();

    internal static bool HasType(string part, string kind)
    {
        var end = part.IndexOf('=');
        return end >= 0 && FileText.Same(part[..end].Trim(), kind);
    }

    /// <summary>The value of the first part, when it has no escapes.</summary>
    internal static string? FirstValue(string dn, string kind)
    {
        var part = Parts(dn)[0];
        return HasType(part, kind) && !part.Contains('\\') ? part[(part.IndexOf('=') + 1)..].Trim() : null;
    }
}
