using System.Security.Cryptography;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Crypto;

namespace Devolutions.IronSsh.Connector;

/// <summary>The outcome of looking a host key up.</summary>
public enum KnownHostStatus
{
    /// <summary>The host is not listed.</summary>
    Unknown,

    /// <summary>A line lists this key for this host.</summary>
    Trusted,

    /// <summary>The host is listed, but with other keys: possibly a man in the middle, or a changed key.</summary>
    Changed,

    /// <summary>A <c>@revoked</c> line lists this key, or the authority of its certificate.</summary>
    Revoked,

    /// <summary>
    /// A certificate from an authority trusted for the host, but not valid for it: a user certificate, a host missing from
    /// its principals, or outside its validity period.
    /// </summary>
    InvalidCertificate,
}

/// <summary>
/// The host keys a client trusts, in the format of OpenSSH's <c>known_hosts</c>: patterns with <c>*</c>, <c>?</c> and
/// <c>!</c>, <c>[host]:port</c>, hashed names, <c>@revoked</c> and <c>@cert-authority</c>. Reads no file by itself, so that
/// each connection can have its own.
/// </summary>
public sealed class KnownHosts
{
    private readonly List<Entry> _entries = [];

    private enum Marker
    {
        None,
        Revoked,
        CertAuthority,
    }

    /// <summary>The number of lines that could not be parsed, which are skipped as OpenSSH does.</summary>
    public int SkippedLines { get; private set; }

    /// <summary>The name a host is listed under: <c>host</c> on port 22, <c>[host]:port</c> otherwise.</summary>
    public static string HostName(string host, int port) => port == 22 ? host : $"[{host}]:{port}";

    /// <summary>
    /// Parses the text of a file. A line for a key whose type <paramref name="algorithms"/> lacks is kept.
    /// </summary>
    public static KnownHosts Parse(string text, SshAlgorithms? algorithms = null)
    {
        var knownHosts = new KnownHosts();
        foreach (var line in WithoutMark(text).Split('\n').Select(line => line.Trim()))
        {
            if (line.Length == 0 || line[0] == '#')
            {
                continue;
            }

            if (ParseLine(line, algorithms) is { } entry)
            {
                knownHosts._entries.Add(entry);
            }
            else
            {
                knownHosts.SkippedLines++;
            }
        }

        return knownHosts;
    }

    /// <summary>The line to add to a file for the key of a host; for a certificate, its key.</summary>
    public static string FormatLine(string name, HostKey key) =>
        $"{name} {key.KeyType.Name} {Convert.ToBase64String(key.PublicKeyBlob)}";

    /// <summary>A line that trusts an authority for the hosts of <paramref name="patterns"/>, separated by commas.</summary>
    public static string FormatAuthorityLine(string patterns, HostKey authority) =>
        "@cert-authority " + FormatLine(patterns, authority);

    /// <summary>
    /// The text of a <c>known_hosts</c> file with this key for this host, once the user accepted it. It replaces the keys
    /// of the same type that the host had; keys of other types, of other hosts and of authorities, revoked keys and
    /// comments stay.
    /// </summary>
    /// <param name="text">The text of the file, which may be empty.</param>
    /// <param name="name">The host, as <see cref="HostName"/> gives it.</param>
    /// <param name="key">Its key; that of a certificate is listed without the certificate.</param>
    /// <remarks>
    /// A line that names the host by a pattern stays, and its key stays trusted: it is there for more than this host.
    /// </remarks>
    /// <exception cref="ArgumentException">The name cannot stand in the file.</exception>
    public static string Remember(string text, string name, HostKey key)
    {
        ArgumentNullException.ThrowIfNull(text);
        ArgumentException.ThrowIfNullOrEmpty(name);
        ArgumentNullException.ThrowIfNull(key);
        if (name.AsSpan().ContainsAny(",*?!|#@") || name.Any(c => char.IsWhiteSpace(c) || char.IsControl(c)))
        {
            throw new ArgumentException("The name of the host has characters that a line cannot hold.", nameof(name));
        }

        var newLine = text.Contains("\r\n", StringComparison.Ordinal) ? "\r\n" : "\n";
        var lines = new List<string>();
        var isListed = false;
        foreach (var line in WithoutMark(text).Split('\n').Select(line => line.TrimEnd('\r')))
        {
            var isKey = line.AsSpan().Trim() is not ([] or ['#', ..]);
            if (!isKey || ParseLine(line.Trim(), null) is not { Marker: Marker.None } entry || entry.KeyType != key.KeyType.Name
                || !entry.Matches(name))
            {
                lines.Add(line);
            }
            else if (entry.IsKey(key.PublicKeyBlob))
            {
                lines.Add(line);
                isListed = true;
            }
            else if (!entry.IsHashed)
            {
                // The other names of the line keep their key.
                var hosts = line.TrimStart();
                var end = hosts.AsSpan().IndexOfAny(' ', '\t');
                var others = hosts[..end].Split(',').Where(host => !host.Equals(name, StringComparison.OrdinalIgnoreCase)).ToArray();
                if (others.Any(host => !host.StartsWith('!')))
                {
                    lines.Add(string.Join(',', others) + hosts[end..]);
                }
            }
        }

        while (lines.Count != 0 && lines[^1].Length == 0)
        {
            lines.RemoveAt(lines.Count - 1);
        }

        if (!isListed)
        {
            lines.Add(FormatLine(name, key));
        }

        return string.Join(newLine, lines) + newLine;
    }

    /// <summary>
    /// The text without the byte order mark that some Windows programs write at the start of a file in UTF-8. As part of the
    /// first line, it would hide the host there: a changed key would pass for that of a new host.
    /// </summary>
    internal static string WithoutMark(string text) => text.StartsWith('\uFEFF') ? text[1..] : text;

    /// <summary>Adds the entries of another file.</summary>
    public void Add(KnownHosts other)
    {
        _entries.AddRange(other._entries);
        SkippedLines += other.SkippedLines;
    }

    /// <summary>
    /// Looks a key up for the host <paramref name="name"/>, as <see cref="HostName"/> gives it.
    /// </summary>
    /// <remarks>
    /// A host on another port than 22 that is not listed with its port is looked up without it, as OpenSSH does: the same
    /// key is accepted, another one leaves the host unknown.
    /// </remarks>
    public KnownHostStatus Check(string name, HostKey key, DateTimeOffset? now = null)
    {
        var time = now ?? DateTimeOffset.UtcNow;
        var status = CheckName(name, key, time);
        var host = BareHost(name);
        if (status != KnownHostStatus.Unknown || host == name)
        {
            return status;
        }

        status = CheckName(host, key, time);
        return status == KnownHostStatus.Changed ? KnownHostStatus.Unknown : status;
    }

    /// <summary>
    /// The key types listed for a host, or without its port if there are none, so that a client can ask for a key it can
    /// check.
    /// </summary>
    public IReadOnlyList<string> KeyTypes(string name)
    {
        var types = TypesOf(name);
        return types.Count == 0 ? TypesOf(BareHost(name)) : types;

        List<string> TypesOf(string host) =>
        [
            .. _entries.Where(entry => entry.Marker == Marker.None && entry.Matches(host)).Select(entry => entry.KeyType).Distinct(),
        ];
    }

    /// <summary>Whether an authority is trusted for a host, with or without its port.</summary>
    public bool HasAuthority(string name) => _entries.Any(entry =>
        entry.Marker == Marker.CertAuthority && (entry.Matches(name) || entry.Matches(BareHost(name))));

    /// <summary><c>*</c> matches any run of characters, <c>?</c> any one character.</summary>
    internal static bool WildcardMatch(string pattern, string text)
    {
        var (p, t) = (0, 0);
        var (starPattern, starText) = (-1, 0);
        while (t < text.Length)
        {
            if (p < pattern.Length && pattern[p] == '*')
            {
                (starPattern, starText) = (p, t);
                p++;
            }
            else if (p < pattern.Length && (pattern[p] == '?' || pattern[p] == text[t]))
            {
                p++;
                t++;
            }
            else if (starPattern >= 0)
            {
                p = starPattern + 1;
                starText++;
                t = starText;
            }
            else
            {
                return false;
            }
        }

        return pattern.AsSpan(p).Trim('*').IsEmpty;
    }

    /// <summary>The host of a <see cref="HostName"/>, without the brackets and the port.</summary>
    internal static string BareHost(string name)
    {
        var end = name.StartsWith('[') ? name.LastIndexOf("]:", StringComparison.Ordinal) : -1;
        return end < 0 ? name : name[1..end];
    }

    private static Entry? ParseLine(string line, SshAlgorithms? algorithms)
    {
        var fields = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).AsSpan();
        var marker = fields[0] switch
        {
            "@revoked" => Marker.Revoked,
            "@cert-authority" => Marker.CertAuthority,
            _ => Marker.None,
        };
        if (marker != Marker.None)
        {
            fields = fields[1..];
        }

        if (fields.Length < 3 || fields[0].StartsWith('@') || DecodeBase64(fields[2]) is not { } blob)
        {
            return null;
        }

        string[] patterns = [];
        byte[]? salt = null, hash = null;
        if (fields[0].StartsWith("|1|", StringComparison.Ordinal))
        {
            var parts = fields[0].Split('|');
            salt = parts.Length == 4 ? DecodeBase64(parts[2]) : null;
            hash = parts.Length == 4 ? DecodeBase64(parts[3]) : null;
            if (salt is null || hash is null)
            {
                return null;
            }
        }
        else
        {
            patterns = fields[0].ToLowerInvariant().Split(',');
        }

        // The blob must name the same type as the line, and parse when it is a type we know. Some clients write the signature
        // algorithm of an RSA key instead of its type: without their lines, a changed key would pass for that of a new host.
        var type = fields[1] is "rsa-sha2-256" or "rsa-sha2-512" ? KeyType.Rsa.Name : fields[1];
        try
        {
            if (HostKey.Parse(blob, algorithms).KeyType.Name != type)
            {
                return null;
            }
        }
        catch (WireFormatException)
        {
            // Kept, so that a host known by such a key does not look unknown.
        }

        return new Entry(marker, patterns, salt, hash, type, blob);
    }

    private static byte[]? DecodeBase64(string text)
    {
        var bytes = new byte[text.Length];
        return Convert.TryFromBase64String(text, bytes, out var length) ? bytes[..length] : null;
    }

    private KnownHostStatus CheckName(string name, HostKey key, DateTimeOffset now)
    {
        if (key.Certificate is { } certificate)
        {
            if (_entries.Any(entry => entry.Marker == Marker.Revoked && entry.IsKey(certificate.AuthorityKey)))
            {
                return KnownHostStatus.Revoked;
            }

            if (_entries.Any(entry =>
                entry.Marker == Marker.CertAuthority && entry.IsKey(certificate.AuthorityKey) && entry.Matches(name)))
            {
                // Principals name the host without the port; those of host certificates may be patterns.
                var host = BareHost(name).ToLowerInvariant();
                if (!certificate.IsHost
                    || !certificate.IsValidAt(now)
                    || !certificate.Principals.Any(principal => WildcardMatch(principal.ToLowerInvariant(), host)))
                {
                    return KnownHostStatus.InvalidCertificate;
                }

                return CheckKey(name, key) == KnownHostStatus.Revoked ? KnownHostStatus.Revoked : KnownHostStatus.Trusted;
            }
        }

        // A plain key, or a certificate that no trusted authority signed: the key itself must be listed.
        return CheckKey(name, key);
    }

    /// <summary>The lines of authorities decide nothing here.</summary>
    private KnownHostStatus CheckKey(string name, HostKey key)
    {
        var (listed, trusted) = (false, false);
        foreach (var entry in _entries)
        {
            var isKey = entry.IsKey(key.PublicKeyBlob);
            if (entry.Marker == Marker.Revoked && isKey && (entry.IsWildcard || entry.Matches(name)))
            {
                return KnownHostStatus.Revoked;
            }

            if (entry.Marker == Marker.None && entry.Matches(name))
            {
                listed = true;
                trusted |= isKey;
            }
        }

        return trusted ? KnownHostStatus.Trusted : listed ? KnownHostStatus.Changed : KnownHostStatus.Unknown;
    }

    private sealed class Entry(Marker marker, string[] patterns, byte[]? salt, byte[]? hash, string keyType, byte[] blob)
    {
        public Marker Marker => marker;

        public string KeyType => keyType;

        public bool IsHashed => salt is not null;

        public bool IsWildcard { get; } = patterns.Contains("*");

        public bool IsKey(ReadOnlySpan<byte> key) => key.SequenceEqual(blob);

        public bool Matches(string name)
        {
            name = name.ToLowerInvariant();
            if (salt is not null)
            {
#pragma warning disable CA5350 // The format of the file.
                return CryptographicOperations.FixedTimeEquals(HMACSHA1.HashData(salt, Encoding.UTF8.GetBytes(name)), hash);
#pragma warning restore CA5350
            }

            return !patterns.Any(pattern => pattern.StartsWith('!') && WildcardMatch(pattern[1..], name))
                && patterns.Any(pattern => !pattern.StartsWith('!') && WildcardMatch(pattern, name));
        }
    }
}
