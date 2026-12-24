namespace Devolutions.IronGpo.Pdu;

/// <summary>What there is to know about distinguished names here: their parts and their parents.</summary>
internal static class DistinguishedName
{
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
