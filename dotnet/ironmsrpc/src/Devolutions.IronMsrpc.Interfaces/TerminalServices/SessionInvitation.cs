using System.Globalization;
using System.Security.Cryptography;
using System.Xml;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronMsrpc.Interfaces.TerminalServices;

/// <summary>
/// The fingerprint of the server: the hash of the <c>PublicKeyBlob</c> of its certificate in <c>TS_UD_SC_SEC1</c>
/// (MS-RDPBCGR 2.2.1.4.3.1.1).
/// </summary>
/// <param name="Algorithm">SHA-1, SHA-256, SHA-384 or SHA-512.</param>
/// <param name="Digest">The hash.</param>
public sealed record SessionKeyHash(HashAlgorithmName Algorithm, ReadOnlyMemory<byte> Digest)
{
    /// <summary>By the bytes of the hash, not by where they are.</summary>
    public bool Equals(SessionKeyHash? other) =>
        other is not null && Algorithm == other.Algorithm && Digest.Span.SequenceEqual(other.Digest.Span);

    public override int GetHashCode()
    {
        var code = new HashCode();
        code.Add(Algorithm);
        code.AddBytes(Digest.Span);
        return code.ToHashCode();
    }

    /// <summary>Whether this is the hash of that key. If it is not, the client must disconnect.</summary>
    public bool Matches(ReadOnlySpan<byte> publicKeyBlob)
    {
        using var hash = IncrementalHash.CreateHash(Algorithm);
        hash.AppendData(publicKeyBlob);
        return hash.GetHashAndReset().AsSpan().SequenceEqual(Digest.Span);
    }
}

/// <summary>Where the session waits for its client: RDP over TCP, or over a WebSocket.</summary>
/// <param name="Host">A name, or an IPv4 or IPv6 address without brackets.</param>
/// <param name="Port">The TCP port; null with a <paramref name="Uri"/>.</param>
/// <param name="Uri">The address of the WebSocket; null for TCP.</param>
public sealed record SessionListener(string Host, ushort? Port, string? Uri);

/// <summary>
/// What an RDP client needs to connect to a session as its shadow: the Remote Assistance Connection String 2 (MS-RAI
/// 2.2.2), a small XML document. Whoever has it can connect: <see cref="ToString"/> hides it.
/// </summary>
/// <remarks>
/// It comes from the server, so it is read strictly: only elements and attributes, within limits, and no references but
/// those of XML itself.
/// </remarks>
public sealed class SessionInvitation
{
    private const int MaxDepth = 8;
    private const int MaxAttributes = 16;
    private const int MaxListeners = 64;
    private const int MaxHost = 255;

    private SessionInvitation(
        string text, string authentication, SessionKeyHash keyHash, string? session, IReadOnlyList<SessionListener> listeners) =>
        (Text, Authentication, KeyHash, Session, Listeners) = (text, authentication, keyHash, session, listeners);

    /// <summary>The invitation as the server sent it, which the <c>remdesk</c> channel of the client needs whole.</summary>
    public string Text { get; }

    /// <summary>The authentication string (<c>ID</c>), for the working directory of the Client Info PDU.</summary>
    public string Authentication { get; }

    /// <summary><c>KH2</c> when the invitation has it, else <c>KH</c>: what to check the key of the server with.</summary>
    public SessionKeyHash KeyHash { get; }

    /// <summary>The identifier of the session (<c>SID</c>), which is not that of the Terminal Services.</summary>
    public string? Session { get; }

    /// <summary>At least one. The server chose them: try each, and take the first that connects.</summary>
    public IReadOnlyList<SessionListener> Listeners { get; }

    /// <summary>
    /// Reads an invitation. Elements and attributes that MS-RAI does not have are left out.
    /// </summary>
    /// <exception cref="WireFormatException">It is none. The message has no part of it.</exception>
    public static SessionInvitation Parse(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (text.Length > SessionEnvironment.MaxInvitation)
        {
            throw Invalid("is too long");
        }

        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null };
        try
        {
            using var reader = XmlReader.Create(new StringReader(text.TrimStart('\uFEFF')), settings);
            return Read(text, reader);
        }
        catch (XmlException)
        {
            // Its message may have a part of the text.
            throw Invalid("is malformed");
        }
    }

    /// <summary>Without what lets one into the session.</summary>
    public override string ToString() =>
        $"{nameof(SessionInvitation)} {{ {nameof(Listeners)} = [{string.Join(", ", Listeners)}] }}";

    private static SessionInvitation Read(string text, XmlReader reader)
    {
        (string Id, SessionKeyHash KeyHash)? authentication = null;
        string? session = null;
        var listeners = new List<SessionListener>();
        var path = new List<string>();
        while (reader.Read())
        {
            if (reader.NodeType is XmlNodeType.XmlDeclaration or XmlNodeType.Whitespace
                or XmlNodeType.SignificantWhitespace or XmlNodeType.EndElement)
            {
                continue;
            }

            if (reader.NodeType != XmlNodeType.Element || reader.Name.Contains(':', StringComparison.Ordinal))
            {
                throw Invalid("is malformed");
            }

            if (reader.Depth >= MaxDepth || reader.AttributeCount > MaxAttributes)
            {
                throw Invalid("has too many parts");
            }

            path.RemoveRange(reader.Depth, path.Count - reader.Depth);
            path.Add(reader.Name);
            switch (string.Join('/', path))
            {
                case "E/A" when authentication is not null:
                    throw Invalid("has an invalid A");
                case "E/A":
                    authentication = (Required(reader, "ID"), ReadKeyHash(reader));
                    break;
                case "E/C/T":
                    session ??= reader.GetAttribute("SID");
                    break;
                case "E/C/T/L" when listeners.Count == MaxListeners:
                    throw Invalid("has too many parts");
                case "E/C/T/L":
                    listeners.Add(ReadListener(reader));
                    break;
                default:
                    if (path[0] != "E")
                    {
                        throw Invalid("has no E");
                    }

                    break;
            }
        }

        var (id, keyHash) = authentication ?? throw Invalid("has no A");
        return listeners.Count == 0
            ? throw Invalid("has no L")
            : new SessionInvitation(text, id, keyHash, session, listeners);
    }

    private static SessionKeyHash ReadKeyHash(XmlReader reader)
    {
        // A KH2 that this client cannot read is an error: KH instead would be the weaker check, unnoticed.
        if (reader.GetAttribute("KH2") is not { } named)
        {
            return ParseHash(HashAlgorithmName.SHA1, SHA1.HashSizeInBytes, Required(reader, "KH"), "KH");
        }

        var parts = named.Split(':', 2);
        var (algorithm, size) = parts[0].ToUpperInvariant() switch
        {
            "SHA256" => (HashAlgorithmName.SHA256, SHA256.HashSizeInBytes),
            "SHA384" => (HashAlgorithmName.SHA384, SHA384.HashSizeInBytes),
            "SHA512" => (HashAlgorithmName.SHA512, SHA512.HashSizeInBytes),
            _ => throw Invalid("has an invalid KH2"),
        };
        return ParseHash(algorithm, size, parts.Length == 2 ? parts[1] : "", "KH2");
    }

    private static SessionKeyHash ParseHash(HashAlgorithmName algorithm, int size, string base64, string name)
    {
        var digest = new byte[size];

        // Encoded again, it is the same only without white space and stray bits.
        return Convert.TryFromBase64String(base64, digest, out var written)
            && written == size
            && Convert.ToBase64String(digest) == base64
                ? new SessionKeyHash(algorithm, digest)
                : throw Invalid($"has an invalid {name}");
    }

    private static SessionListener ReadListener(XmlReader reader)
    {
        var host = Required(reader, "N");
        if (host.Length > MaxHost
            || host.Any(c => char.IsControl(c) || char.IsWhiteSpace(c) || "/\\@?#\"'<>&[]".Contains(c, StringComparison.Ordinal)))
        {
            throw Invalid("has an invalid N");
        }

        if (reader.GetAttribute("U") is { } uri)
        {
            return uri.Length == 0 || uri.Any(c => char.IsControl(c) || char.IsWhiteSpace(c))
                ? throw Invalid("has an invalid U")
                : new SessionListener(host, null, uri);
        }

        var text = Required(reader, "P");
        return text.Length <= 5
            && ushort.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var port)
            && port != 0
                ? new SessionListener(host, port, null)
                : throw Invalid("has an invalid P");
    }

    private static string Required(XmlReader reader, string name) =>
        reader.GetAttribute(name) is { Length: > 0 } value ? value : throw Invalid($"has no {name}");

    private static WireFormatException Invalid(string what) => new($"The invitation {what}");
}
