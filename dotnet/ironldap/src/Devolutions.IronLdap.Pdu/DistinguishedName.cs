using System.Globalization;
using System.Text;

namespace Devolutions.IronLdap.Pdu;

/// <summary>
/// Distinguished names (RFC 4514), as text. They are compared the way Active Directory does: without regard to ASCII
/// case, to the spaces around <c>=</c> and <c>,</c>, or to how characters are escaped.
/// </summary>
public static class DistinguishedName
{
    /// <summary>Splits a DN into its RDNs, at the commas that no backslash escapes. The empty DN has none.</summary>
    public static IReadOnlyList<string> Split(string dn)
    {
        ArgumentNullException.ThrowIfNull(dn);
        var rdns = new List<string>();
        var start = 0;
        for (var i = 0; i < dn.Length; i++)
        {
            if (dn[i] == '\\')
            {
                i++;
            }
            else if (dn[i] == ',')
            {
                rdns.Add(Trim(dn[start..i]));
                start = i + 1;
            }
        }

        var last = Trim(dn[start..]);
        if (last.Length > 0 || rdns.Count > 0)
        {
            rdns.Add(last);
        }

        return rdns;
    }

    /// <summary>
    /// The attribute type and the value, with its escapes decoded, of an RDN: <c>CN=Smith\, John</c> gives <c>CN</c>
    /// and <c>Smith, John</c>. Null when it has no <c>=</c> or a malformed escape.
    /// </summary>
    public static (string Attribute, string Value)? ParseRdn(string rdn)
    {
        ArgumentNullException.ThrowIfNull(rdn);
        var equals = rdn.IndexOf('=', StringComparison.Ordinal);
        if (equals < 0)
        {
            return null;
        }

        var attribute = rdn[..equals].Trim(' ');
        return attribute.Length > 0 && Unescape(Trim(rdn[(equals + 1)..])) is { } value ? (attribute, value) : null;
    }

    /// <summary>
    /// Decodes the escapes of an RDN's value. Null when it ends in a lone backslash, or when its <c>\xx</c> are not
    /// UTF-8.
    /// </summary>
    public static string? Unescape(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (!value.Contains('\\', StringComparison.Ordinal))
        {
            return value;
        }

        var bytes = Encoding.UTF8.GetBytes(value);
        var length = 0;
        for (var i = 0; i < bytes.Length; i++)
        {
            var current = bytes[i];
            if (current == '\\')
            {
                if (i + 1 == bytes.Length)
                {
                    return null;
                }

                if (i + 2 < bytes.Length
                    && char.IsAsciiHexDigit((char)bytes[i + 1])
                    && char.IsAsciiHexDigit((char)bytes[i + 2]))
                {
                    current = byte.Parse(
                        bytes.AsSpan(i + 1, 2),
                        NumberStyles.AllowHexSpecifier,
                        CultureInfo.InvariantCulture);
                    i += 2;
                }
                else
                {
                    current = bytes[++i];
                }
            }

            bytes[length++] = current;
        }

        return System.Text.Unicode.Utf8.IsValid(bytes.AsSpan(0, length))
            ? Encoding.UTF8.GetString(bytes, 0, length)
            : null;
    }

    /// <summary>Escapes a value to put it in an RDN: <c>Smith, John</c> gives <c>Smith\, John</c>.</summary>
    public static string Escape(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        var builder = new StringBuilder(value.Length);
        for (var i = 0; i < value.Length; i++)
        {
            var current = value[i];
            if (current is '\0' or '\r' or '\n')
            {
                builder.Append(CultureInfo.InvariantCulture, $"\\{(int)current:X2}");
                continue;
            }

            if (current is ',' or '\\' or '"' or '+' or ';' or '<' or '>' or '='
                || (current == ' ' && (i == 0 || i == value.Length - 1))
                || (current == '#' && i == 0))
            {
                builder.Append('\\');
            }

            builder.Append(current);
        }

        return builder.ToString();
    }

    /// <summary>
    /// One form for every way to write the same DN, itself a DN: compare those. Null when an RDN has no <c>=</c>, or a
    /// malformed escape.
    /// </summary>
    public static string? Normalize(string dn)
    {
        var builder = new StringBuilder();
        foreach (var rdn in Split(dn))
        {
            if (ParseRdn(rdn) is not var (attribute, value))
            {
                return null;
            }

            if (builder.Length > 0)
            {
                builder.Append(',');
            }

            builder.Append(ToLowerAscii(attribute)).Append('=');
            value = ToLowerAscii(value);
            var start = value.Length - value.TrimStart(' ').Length;
            var end = value.TrimEnd(' ').Length;
            for (var i = 0; i < value.Length; i++)
            {
                // Spaces at either end would be ignored without their escape.
                if (value[i] is not (',' or '\\') && i >= start && i < end)
                {
                    builder.Append(value[i]);
                    continue;
                }

                foreach (var escaped in Encoding.UTF8.GetBytes(value, i, 1))
                {
                    builder.Append(CultureInfo.InvariantCulture, $"\\{escaped:x2}");
                }
            }
        }

        return builder.ToString();
    }

    /// <summary>The DN without its first RDN; null for a DN of one RDN, or none.</summary>
    public static string? Parent(string dn)
    {
        var rdns = Split(dn);
        return rdns.Count > 1 ? string.Join(',', rdns.Skip(1)) : null;
    }

    /// <summary>
    /// Whether <paramref name="dn"/> is <paramref name="ancestor"/> or below it, both as <see cref="Normalize"/> gives
    /// them.
    /// </summary>
    public static bool IsUnder(string dn, string ancestor)
    {
        ArgumentNullException.ThrowIfNull(dn);
        ArgumentNullException.ThrowIfNull(ancestor);
        return ancestor.Length == 0
            || (dn.EndsWith(ancestor, StringComparison.Ordinal)
                && (dn.Length == ancestor.Length || dn[dn.Length - ancestor.Length - 1] == ','));
    }

    private static string ToLowerAscii(string text) => string.Create(text.Length, text, (span, source) =>
    {
        for (var i = 0; i < span.Length; i++)
        {
            span[i] = char.IsAsciiLetterUpper(source[i]) ? (char)(source[i] | 0x20) : source[i];
        }
    });

    /// <summary>Without the spaces around it, but for an escaped one at the end (<c>a\ </c>).</summary>
    private static string Trim(string text)
    {
        text = text.TrimStart(' ');
        var end = text.TrimEnd(' ').Length;
        var backslashes = 0;
        while (backslashes < end && text[end - 1 - backslashes] == '\\')
        {
            backslashes++;
        }

        // An odd number: the last one escapes the character after it.
        return text[..(backslashes % 2 == 1 && end < text.Length ? end + 1 : end)];
    }
}
