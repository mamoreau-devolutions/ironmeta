using System.Buffers;
using System.Globalization;
using System.Text;

namespace Devolutions.IronLdap.Connector;

/// <summary>Reads DNs (RFC 4514) for the policy: strictly, since what it misreads it would let through.</summary>
internal static class PolicyDn
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private static readonly SearchValues<byte> Escapable = SearchValues.Create(" \"#+,;<=>\\"u8);

    /// <summary>
    /// The RDNs, each in lowercase with the spaces around its separators removed, for comparisons: an escaped separator
    /// is written <c>\xx</c> (so <c>\,</c> and <c>\2C</c> compare equal), any other escape as its byte. Null for a
    /// malformed DN (a dangling or bad escape, or not UTF-8 once unescaped).
    /// </summary>
    public static List<string>? Parse(string dn)
    {
        var bytes = Encoding.UTF8.GetBytes(dn);
        List<string> rdns = [];
        List<byte> rdn = [];

        // Unescaped spaces not yet known to be inside a value, and whether the last byte was a separator.
        var spaces = 0;
        var afterSeparator = true;
        void Literal(params ReadOnlySpan<byte> literal)
        {
            if (!afterSeparator)
            {
                rdn.AddRange(Enumerable.Repeat((byte)' ', spaces));
            }

            spaces = 0;
            afterSeparator = false;
            rdn.AddRange(literal);
        }

        for (var i = 0; i < bytes.Length; i++)
        {
            switch (bytes[i])
            {
                case (byte)'\\':
                    if (++i >= bytes.Length)
                    {
                        return null;
                    }

                    var value = bytes[i];
                    if (char.IsAsciiHexDigit((char)value))
                    {
                        if (++i >= bytes.Length || !char.IsAsciiHexDigit((char)bytes[i]))
                        {
                            return null;
                        }

                        value = byte.Parse(
                            [(char)value, (char)bytes[i]],
                            NumberStyles.AllowHexSpecifier,
                            CultureInfo.InvariantCulture);
                    }
                    else if (!Escapable.Contains(value))
                    {
                        return null;
                    }

                    if (value is (byte)',' or (byte)'=' or (byte)'+' or (byte)';' or (byte)'\\')
                    {
                        Literal(Encoding.ASCII.GetBytes($"\\{value:x2}"));
                    }
                    else
                    {
                        Literal(value);
                    }

                    break;
                case (byte)' ':
                    spaces++;
                    break;
                case (byte)'=' or (byte)'+':
                    spaces = 0;
                    afterSeparator = true;
                    rdn.Add(bytes[i]);
                    break;
                case (byte)',':
                    spaces = 0;
                    afterSeparator = true;
                    if (!TryFinish(rdn, rdns))
                    {
                        return null;
                    }

                    break;
                default:
                    Literal(bytes[i]);
                    break;
            }
        }

        return (rdn.Count == 0 && rdns.Count == 0) || TryFinish(rdn, rdns) ? rdns : null;
    }

    /// <summary>
    /// The DN in an attribute value of Active Directory, without what may come before it: a link's time to live
    /// (<c>&lt;TTL=60&gt;,dn</c>, or <c>&lt;TTL=60,dn&gt;</c> as MS-ADTS 3.1.1.3.1.2.4 writes it), a binary value or a
    /// string (<c>B:4:0AFF:dn</c>, <c>S:3:abc:dn</c>), and the GUID and SID of the extended form. A value in none of
    /// these forms comes back as it is.
    /// </summary>
    public static string InValue(string value)
    {
        var dn = WithoutTtl(value) ?? WithoutPrefix(value) ?? value;
        return WithoutExtension(dn);
    }

    /// <summary>The DN of an extended DN: <c>&lt;GUID=…&gt;;&lt;SID=…&gt;;dn</c>.</summary>
    public static string WithoutExtension(string dn) =>
        dn.LastIndexOf(">;", StringComparison.Ordinal) is >= 0 and var end ? dn[(end + 2)..] : dn;

    private static bool TryFinish(List<byte> rdn, List<string> rdns)
    {
        try
        {
            rdns.Add(StrictUtf8.GetString([.. rdn]).ToLowerInvariant());
        }
        catch (DecoderFallbackException)
        {
            return false;
        }

        rdn.Clear();
        return true;
    }

    private static string? WithoutTtl(string value)
    {
        if (!value.StartsWith("<TTL=", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var rest = value.AsSpan(5);
        var digits = rest.IndexOfAnyExceptInRange('0', '9');
        if (digits <= 0)
        {
            return null;
        }

        rest = rest[digits..];
        if (rest.StartsWith(">,"))
        {
            return rest[2..].ToString();
        }

        return rest.StartsWith(",") && rest.EndsWith(">") ? rest[1..^1].ToString() : null;
    }

    private static string? WithoutPrefix(string value)
    {
        if (!value.StartsWith("B:", StringComparison.Ordinal) && !value.StartsWith("S:", StringComparison.Ordinal))
        {
            return null;
        }

        var colon = value.IndexOf(':', 2);
        if (colon < 0
            || !int.TryParse(
                value.AsSpan(2, colon - 2),
                NumberStyles.None,
                CultureInfo.InvariantCulture,
                out var length))
        {
            return null;
        }

        // The length is a number of characters. Servers may not agree on what those are outside ASCII: UTF-16 code
        // units, code points or bytes all do, since missing the DN would let it through.
        var rest = value[(colon + 1)..];
        for (var at = rest.IndexOf(':'); at >= 0; at = rest.IndexOf(':', at + 1))
        {
            var text = rest.AsSpan(0, at);
            if (at == length || Encoding.UTF8.GetByteCount(text) == length || CountRunes(text) == length)
            {
                return rest[(at + 1)..];
            }
        }

        return null;
    }

    private static int CountRunes(ReadOnlySpan<char> text)
    {
        var count = 0;
        foreach (var _ in text.EnumerateRunes())
        {
            count++;
        }

        return count;
    }
}
