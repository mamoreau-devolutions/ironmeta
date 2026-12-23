using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Devolutions.IronWmi.WinRm;

/// <summary>
/// A challenge of HTTP Digest authentication (RFC 7616), with <c>qop=auth</c>, or without <c>qop</c> as RFC 2617 allows: the
/// parameters of <c>WWW-Authenticate: Digest</c>.
/// </summary>
internal sealed record DigestChallenge(string Realm, string Nonce)
{
    public string? Opaque { get; init; }

    /// <summary>The nonce of the last request was too old: the password may be right.</summary>
    public bool IsStale { get; init; }

    /// <summary>SHA-256 instead of MD5.</summary>
    public bool IsSha256 { get; init; }

    public bool IsSession { get; init; }

    /// <summary>False for an old server, whose challenge has no <c>qop</c>: the answer has no counter then.</summary>
    public bool HasQop { get; init; } = true;

    private string Algorithm => (IsSha256 ? "SHA-256" : "MD5") + (IsSession ? "-sess" : "");

    /// <summary>The best challenge that a client can answer, SHA-256 before MD5, among those of a response.</summary>
    public static DigestChallenge? Best(IEnumerable<(string Name, string Value)> headers) => headers
        .Where(h => h.Name.Equals("www-authenticate", StringComparison.OrdinalIgnoreCase))
        .SelectMany(h => Challenges(h.Value))
        .Select(Parse)
        .OfType<DigestChallenge>()
        .OrderByDescending(c => c.IsSha256)
        .FirstOrDefault();

    /// <summary>
    /// The challenges of a header field: a comma separates them, as it does their parameters, so one starts at each scheme, a
    /// name that has no <c>=</c>.
    /// </summary>
    private static IEnumerable<string> Challenges(string field)
    {
        var (challenge, start, isQuoted) = (0, 0, false);
        for (var i = 0; i <= field.Length; i++)
        {
            if (i < field.Length && (isQuoted || field[i] != ','))
            {
                if (field[i] == '"')
                {
                    isQuoted = !isQuoted;
                }
                else if (field[i] == '\\' && isQuoted)
                {
                    i++;
                }

                continue;
            }

            if (IsScheme(field.AsSpan(start, Math.Min(i, field.Length) - start)) && start > challenge)
            {
                yield return field[challenge..(start - 1)];
                challenge = start;
            }

            start = i + 1;
        }

        yield return field[challenge..];

        static bool IsScheme(ReadOnlySpan<char> part)
        {
            part = part.Trim();
            var end = part.IndexOfAny(" \t=");
            return end < 0 ? !part.IsEmpty : !part[end..].TrimStart().StartsWith("=");
        }
    }

    /// <summary>One challenge.</summary>
    public static DigestChallenge? Parse(string field)
    {
        if (DigestAnswer.Parameters(field) is not { } parameters
            || !parameters.TryGetValue("realm", out var realm)
            || !parameters.TryGetValue("nonce", out var nonce)
            || (parameters.TryGetValue("qop", out var qop)
                && !qop.Split(',', StringSplitOptions.TrimEntries).Contains("auth", StringComparer.OrdinalIgnoreCase)))
        {
            return null;
        }

        var algorithm = parameters.GetValueOrDefault("algorithm", "MD5").ToUpperInvariant();
        var isSession = algorithm.EndsWith("-SESS", StringComparison.Ordinal);
        algorithm = isSession ? algorithm[..^5] : algorithm;


        // The key of a session has the client's nonce, which only an answer with a qop carries.
        return algorithm is not ("MD5" or "SHA-256") || (isSession && qop is null) ? null : new DigestChallenge(realm, nonce)
        {
            Opaque = parameters.GetValueOrDefault("opaque"),
            IsStale = parameters.GetValueOrDefault("stale", "").Equals("true", StringComparison.OrdinalIgnoreCase),
            IsSha256 = algorithm == "SHA-256",
            IsSession = isSession,
            HasQop = qop is not null,
        };
    }

    /// <summary>The value of the <c>WWW-Authenticate</c> field.</summary>
    public string Header() =>
        $"Digest realm={Quote(Realm)}, nonce={Quote(Nonce)}, algorithm={Algorithm}"
        + (HasQop ? ", qop=\"auth\"" : "")
        + (Opaque is null ? "" : $", opaque={Quote(Opaque)}")
        + (IsStale ? ", stale=true" : "");

    /// <summary>The value of the <c>Authorization</c> field of a request.</summary>
    public string Authorization(string user, string password, string method, string uri, uint count, string cnonce)
    {
        var nc = count.ToString("x8", CultureInfo.InvariantCulture);
        return $"Digest username={Quote(user)}, realm={Quote(Realm)}, nonce={Quote(Nonce)}, uri={Quote(uri)}, "
            + $"algorithm={Algorithm}, response=\"{Response(user, password, method, uri, nc, cnonce)}\""
            + (HasQop ? $", qop=auth, nc={nc}, cnonce={Quote(cnonce)}" : "")
            + (Opaque is null ? "" : $", opaque={Quote(Opaque)}");
    }

    public string Response(string user, string password, string method, string uri, string nc, string cnonce)
    {
        var secret = Hash($"{user}:{Realm}:{password}");
        if (IsSession)
        {
            secret = Hash($"{secret}:{Nonce}:{cnonce}");
        }

        var target = Hash($"{method}:{uri}");
        return Hash(HasQop ? $"{secret}:{Nonce}:{nc}:{cnonce}:auth:{target}" : $"{secret}:{Nonce}:{target}");
    }

    private string Hash(string text)
    {
        var bytes = Encoding.UTF8.GetBytes(text);
        try
        {
#pragma warning disable CA5351 // The algorithm is the server's choice, and Intel AMT has no other.
            return Convert.ToHexString(IsSha256 ? SHA256.HashData(bytes) : MD5.HashData(bytes)).ToLowerInvariant();
#pragma warning restore CA5351
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    /// <summary>
    /// A quoted string. Control characters would end the header field: they are left out, and the answer is wrong then.
    /// </summary>
    private static string Quote(string text)
    {
        var quoted = new StringBuilder(text.Length + 2).Append('"');
        foreach (var c in text.Where(c => !char.IsControl(c)))
        {
            if (c is '"' or '\\')
            {
                quoted.Append('\\');
            }

            quoted.Append(c);
        }

        return quoted.Append('"').ToString();
    }
}

/// <summary>What the connections of a client know of the server's challenge. Safe for concurrent use.</summary>
internal sealed class DigestState
{
    private readonly object _gate = new();
    private DigestChallenge? _challenge;
    private uint _count;

    /// <summary>The value of the <c>Authorization</c> field of the next request; null before the first challenge.</summary>
    public string? Authorization(string user, string password, string method, string uri)
    {
        DigestChallenge challenge;
        uint count;
        lock (_gate)
        {
            if (_challenge is null)
            {
                return null;
            }

            challenge = _challenge;
            count = ++_count;
        }

        return challenge.Authorization(
            user, password, method, uri, count, Convert.ToHexString(RandomNumberGenerator.GetBytes(16)));
    }

    /// <summary>
    /// Takes the challenge of a 401 response. Whether another try makes sense: not when the server refused the password.
    /// </summary>
    public bool Challenged(DigestChallenge? challenge, bool wasAnswered)
    {
        lock (_gate)
        {
            _challenge = challenge;
            _count = 0;
        }

        return challenge is not null && (!wasAnswered || challenge.IsStale);
    }
}

/// <summary>The <c>Authorization: Digest</c> field of a request, for a server.</summary>
/// <param name="User">The name of the account, as the client gave it.</param>
/// <param name="Nonce">The nonce that the client used.</param>
/// <param name="Count">
/// How many requests used the nonce, this one included. A server refuses one that it has seen.
/// </param>
internal sealed record DigestAnswer(string User, string Nonce, uint Count)
{
    private IReadOnlyDictionary<string, string> Fields { get; init; } = new Dictionary<string, string>();

    public static DigestAnswer? Parse(string field) =>
        Parameters(field) is { } parameters
        && parameters.TryGetValue("username", out var user)
        && parameters.TryGetValue("nonce", out var nonce)
        && uint.TryParse(
            parameters.GetValueOrDefault("nc"), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var count)
            ? new DigestAnswer(user, nonce, count) { Fields = parameters }
            : null;

    /// <summary>
    /// Whether the client that answered <paramref name="challenge"/> has <paramref name="password"/>, and the request is the
    /// one that it signed.
    /// </summary>
    public bool IsValid(DigestChallenge challenge, string password, string method, string uri)
    {
        var expected = challenge.Response(User, password, method, uri, Field("nc"), Field("cnonce"));
        return CryptographicOperations.FixedTimeEquals(
                Encoding.UTF8.GetBytes(expected), Encoding.UTF8.GetBytes(Field("response")))
            && Field("uri") == uri
            && Field("qop") == "auth"
            && Field("realm") == challenge.Realm
            && Nonce == challenge.Nonce;
    }

    private string Field(string name) => Fields.GetValueOrDefault(name, "");

    /// <summary>
    /// <c>name=value, name="value"</c>, after the scheme <c>Digest</c>. Null when it is something else, or a name comes twice.
    /// </summary>
    internal static Dictionary<string, string>? Parameters(string field)
    {
        const string Scheme = "Digest ";
        field = field.Trim();
        if (!field.StartsWith(Scheme, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var parameters = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var i = Scheme.Length;
        while (true)
        {
            while (i < field.Length && (field[i] is ' ' or '\t' or ','))
            {
                i++;
            }

            if (i == field.Length)
            {
                return parameters;
            }

            var equals = field.IndexOf('=', i);
            if (equals < 0)
            {
                return null;
            }

            var name = field[i..equals].Trim();
            i = equals + 1;
            while (i < field.Length && (field[i] is ' ' or '\t'))
            {
                i++;
            }

            var value = new StringBuilder();
            if (i < field.Length && field[i] == '"')
            {
                for (i++; i < field.Length && field[i] != '"'; i++)
                {
                    if (field[i] == '\\' && ++i == field.Length)
                    {
                        return null;
                    }

                    value.Append(field[i]);
                }

                if (i++ >= field.Length)
                {
                    return null;
                }
            }
            else
            {
                var end = field.IndexOf(',', i);
                end = end < 0 ? field.Length : end;
                value.Append(field.AsSpan(i, end - i).TrimEnd());
                i = end;
            }

            if (!parameters.TryAdd(name, value.ToString()))
            {
                return null;
            }
        }
    }
}
