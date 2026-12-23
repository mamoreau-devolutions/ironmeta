using System.Globalization;

namespace Devolutions.IronSsh.Proxy;

/// <summary>Which values of one kind a policy lets through: all, none, or those that match one of the patterns.</summary>
public sealed class Allow
{
    public static readonly Allow All = new(null);

    public static readonly Allow Nothing = new([]);

    /// <summary>Null for everything.</summary>
    private readonly string[]? _patterns;

    private Allow(string[]? patterns) => _patterns = patterns;

    /// <summary>
    /// The values that match one of the patterns as a whole, where <c>*</c> stands for any characters, and <c>?</c> for one.
    /// </summary>
    public static Allow Only(params IEnumerable<string> patterns) => new([.. patterns]);

    /// <summary>
    /// Whether a value goes through. Patterns match none with a NUL: a server written in C may take what comes before it for the
    /// whole.
    /// </summary>
    public bool Allows(string value) =>
        _patterns is null || (!value.Contains('\0', StringComparison.Ordinal) && _patterns.Any(pattern => Matches(pattern, value)));

    internal bool AllowsAll => _patterns is null;

    /// <summary>Whether something may go through.</summary>
    internal bool AllowsAny => _patterns is not { Length: 0 };

    /// <summary>
    /// The same for the path of a socket: patterns do not match one with <c>..</c>, which leads <c>/run/app/../docker.sock</c>
    /// out of <c>/run/app/*</c>.
    /// </summary>
    internal bool AllowsSocket(string path) => Allows(path) && (_patterns is null || !RemotePath.HasParent(path));

    /// <summary>
    /// The same for an address and a port, compared apart: the pattern <c>2001:db8::1:*</c> is for every port of
    /// <c>2001:db8::1</c>, not for the host <c>2001:db8::1:5</c>. One without a colon is for all of it.
    /// </summary>
    internal bool AllowsAddress(string host, uint port)
    {
        if (_patterns is null)
        {
            return true;
        }

        var portText = port.ToString(CultureInfo.InvariantCulture);
        return !host.Contains('\0', StringComparison.Ordinal) && _patterns.Any(pattern =>
        {
            var colon = pattern.LastIndexOf(':');
            if (colon < 0)
            {
                return Matches(pattern, $"{host}:{portText}");
            }

            var hosts = pattern[..colon];
            if (hosts is ['[', .. var inner, ']'])
            {
                hosts = inner;
            }

            return Matches(hosts, host) && Matches(pattern[(colon + 1)..], portText);
        });
    }

    private static bool Matches(string pattern, string text)
    {
        var (p, t) = (0, 0);

        // Where the last star is, and what comes after what it stands for.
        var (star, rest) = (-1, 0);
        while (t < text.Length)
        {
            if (p < pattern.Length && pattern[p] == '*')
            {
                (star, rest) = (p++, t);
            }
            else if (p < pattern.Length && (pattern[p] == '?' || pattern[p] == text[t]))
            {
                // One character may be two UTF-16 units.
                t += pattern[p++] == '?' && char.IsSurrogatePair(text, t) ? 2 : 1;
            }
            else if (star >= 0)
            {
                (p, t) = (star + 1, ++rest);
            }
            else
            {
                return false;
            }
        }

        return pattern.AsSpan(p).TrimStart('*').IsEmpty;
    }
}
