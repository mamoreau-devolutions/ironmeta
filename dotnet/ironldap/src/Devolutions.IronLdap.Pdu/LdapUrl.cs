using System.Text;

namespace Devolutions.IronLdap.Pdu;

/// <summary>The text is not an LDAP URL (RFC 4516).</summary>
public sealed class LdapUrlException : FormatException
{
    internal LdapUrlException(string reason)
        : base($"invalid LDAP URL: {reason}")
    {
    }
}

/// <summary>An extension of an LDAP URL.</summary>
public sealed record LdapUrlExtension(bool IsCritical, string Name, string? Value);

/// <summary>
/// An LDAP URL (RFC 4516), <c>ldap://host:port/dn?attributes?scope?filter?extensions</c>: the form of referrals and
/// continuation references (RFC 4511 sections 4.1.10 and 4.5.3).
/// </summary>
public sealed record LdapUrl
{
    /// <summary><c>ldaps</c> rather than <c>ldap</c>.</summary>
    public bool IsSecure { get; init; }

    /// <summary>
    /// The host, without brackets for an IPv6 address; null when the URL has none (the client chooses).
    /// </summary>
    public string? Host { get; init; }

    public int? Port { get; init; }

    /// <summary>The port, or the default of the scheme (389 or 636).</summary>
    public int PortOrDefault => Port ?? (IsSecure ? 636 : 389);

    /// <summary>The distinguished name, percent-decoded; empty when the URL has none.</summary>
    public string Dn { get; init; } = "";

    public IReadOnlyList<string> Attributes { get; init; } = [];

    public SearchScope? Scope { get; init; }

    /// <summary>The filter, percent-decoded and checked.</summary>
    public Filter? Filter { get; init; }

    /// <summary>Extensions, percent-decoded, with their critical mark (<c>!</c>).</summary>
    public IReadOnlyList<LdapUrlExtension> Extensions { get; init; } = [];

    /// <summary>
    /// The first critical extension: a client that does not implement it must not use the URL (RFC 4516 section 2.1).
    /// </summary>
    public LdapUrlExtension? CriticalExtension => Extensions.FirstOrDefault(e => e.IsCritical);

    /// <exception cref="LdapUrlException">The text is not an LDAP URL.</exception>
    public static LdapUrl Parse(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var schemeEnd = text.IndexOf("://", StringComparison.Ordinal);
        if (schemeEnd < 0)
        {
            throw new LdapUrlException("no scheme");
        }

        var isSecure = text[..schemeEnd].ToLowerInvariant() switch
        {
            "ldap" => false,
            "ldaps" => true,
            _ => throw new LdapUrlException("unknown scheme"),
        };
        var rest = text[(schemeEnd + 3)..];
        var slash = rest.IndexOf('/', StringComparison.Ordinal);
        var authority = slash < 0 ? rest : rest[..slash];
        if (authority.Contains('?', StringComparison.Ordinal))
        {
            throw new LdapUrlException("no / before the first ?");
        }

        var (host, port) = ParseAuthority(authority);
        var url = new LdapUrl { IsSecure = isSecure, Host = host, Port = port };
        if (slash < 0)
        {
            return url;
        }

        var parts = rest[(slash + 1)..].Split('?', 5);
        string? Part(int index) => index < parts.Length && parts[index].Length > 0 ? parts[index] : null;
        return url with
        {
            Dn = Decode(parts[0]),
            Attributes = Part(1) is { } attributes ? Array.ConvertAll(attributes.Split(','), Decode) : [],
            Scope = Part(2)?.ToLowerInvariant() switch
            {
                null => null,
                "base" => SearchScope.BaseObject,
                "one" => SearchScope.SingleLevel,
                "sub" => SearchScope.WholeSubtree,
                "subordinates" => SearchScope.SubordinateSubtree,
                var other => throw new LdapUrlException($"unknown scope \"{other}\""),
            },
            Filter = Part(3) is { } filter ? ParseFilter(Decode(filter)) : null,
            Extensions = Part(4) is { } extensions ? Array.ConvertAll(extensions.Split(','), ParseExtension) : [],
        };
    }

    /// <summary>
    /// The search to send to this URL to go on with <paramref name="original"/> (RFC 4511 sections 4.1.10 and 4.5.3):
    /// the URL's DN, scope and filter where it has them, the original ones otherwise.
    /// </summary>
    public SearchRequest ContinueSearch(SearchRequest original)
    {
        ArgumentNullException.ThrowIfNull(original);
        return original with
        {
            BaseObject = Dn.Length > 0 ? Dn : original.BaseObject,
            Scope = Scope ?? original.Scope,
            Filter = Filter ?? original.Filter,
        };
    }

    private static Filter ParseFilter(string text)
    {
        try
        {
            return Filter.Parse(text);
        }
        catch (FilterParseException e)
        {
            throw new LdapUrlException(e.Message);
        }
    }

    private static LdapUrlExtension ParseExtension(string text)
    {
        var isCritical = text.StartsWith('!');
        var parts = (isCritical ? text[1..] : text).Split('=', 2);
        return new LdapUrlExtension(isCritical, Decode(parts[0]), parts.Length == 2 ? Decode(parts[1]) : null);
    }

    private static (string? Host, int? Port) ParseAuthority(string authority)
    {
        string host;
        string? port;
        if (authority.StartsWith('['))
        {
            var end = authority.IndexOf(']', StringComparison.Ordinal);
            if (end < 0)
            {
                throw new LdapUrlException("unclosed IPv6 address");
            }

            host = authority[1..end];
            var rest = authority[(end + 1)..];
            port = rest.Length == 0
                ? null
                : rest[0] == ':' ? rest[1..] : throw new LdapUrlException("junk after the IPv6 address");
        }
        else
        {
            var colon = authority.LastIndexOf(':');
            if (colon != authority.IndexOf(':', StringComparison.Ordinal))
            {
                // Its last group is not a port.
                throw new LdapUrlException("an IPv6 address goes in brackets");
            }

            host = Decode(colon < 0 ? authority : authority[..colon]);
            port = colon < 0 ? null : authority[(colon + 1)..];
        }

        int? number = null;
        if (!string.IsNullOrEmpty(port))
        {
            // An error does not show it: in `user:password@host`, it is the password.
            number = Digits.TryParse(port, ushort.MaxValue, out var value)
                ? (int)value
                : throw new LdapUrlException("the port is not a number up to 65535");
        }

        return (host.Length > 0 ? host : null, number);
    }

    /// <summary>Percent-decodes a part as UTF-8.</summary>
    private static string Decode(string part)
    {
        if (!part.Contains('%', StringComparison.Ordinal))
        {
            return part;
        }

        try
        {
            var bytes = BerReader.StrictUtf8.GetBytes(part);
            var length = 0;
            for (var i = 0; i < bytes.Length; i++)
            {
                var current = bytes[i];
                if (current == '%')
                {
                    if (!PercentHex.TryDecode(bytes.AsSpan(i + 1), out current))
                    {
                        throw new LdapUrlException($"bad percent escape in \"{part}\"");
                    }

                    i += 2;
                }

                bytes[length++] = current;
            }

            return BerReader.StrictUtf8.GetString(bytes, 0, length);
        }
        catch (Exception e) when (e is DecoderFallbackException or EncoderFallbackException)
        {
            throw new LdapUrlException($"\"{part}\" is not UTF-8");
        }
    }
}
