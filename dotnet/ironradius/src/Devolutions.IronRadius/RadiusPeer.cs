using System.Globalization;
using System.Net;
using Devolutions.IronRadius.Pdu;

namespace Devolutions.IronRadius;

/// <summary>Who may send requests to a <see cref="RadiusListener"/>.</summary>
/// <param name="Name">For the log and the handler.</param>
/// <param name="Network">Its addresses. An address of IPv4 in one of IPv6 counts as itself.</param>
/// <param name="Secret">Not used over TLS, where the secret is always the one of RFC 6614.</param>
public sealed record RadiusPeerOptions(string Name, IPNetwork Network, Secret Secret)
{
    /// <summary>
    /// <see cref="MessageAuthenticatorPolicy.Optional"/> is for an old client without it, and says what that gives up.
    /// </summary>
    public MessageAuthenticatorPolicy MessageAuthenticator { get; init; }

    /// <summary><c>10.0.0.0/8</c>, or one address.</summary>
    /// <exception cref="FormatException">It is neither.</exception>
    public static IPNetwork ParseNetwork(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var slash = text.IndexOf('/', StringComparison.Ordinal);
        if (!IPAddress.TryParse(slash < 0 ? text : text[..slash], out var address))
        {
            throw Wrong();
        }

        var bytes = address.GetAddressBytes();
        var prefix = bytes.Length * 8;
        if (slash >= 0)
        {
            var isNumber = int.TryParse(
                text.AsSpan(slash + 1), NumberStyles.None, CultureInfo.InvariantCulture, out var given);
            prefix = isNumber && given <= prefix ? given : throw Wrong();
        }

        // .NET takes only the first address of a network.
        for (var bit = prefix; bit < bytes.Length * 8; bit++)
        {
            bytes[bit / 8] &= (byte)~(0x80 >> (bit % 8));
        }

        return new IPNetwork(new IPAddress(bytes), prefix);

        FormatException Wrong() => new($"`{text}` is not an address or a network");
    }
}

/// <summary>Who sent a request.</summary>
/// <param name="Name">That of its <see cref="RadiusPeerOptions"/>.</param>
/// <param name="Address">Where from.</param>
public sealed record RadiusPeer(string Name, IPEndPoint Address);

/// <summary>Answers requests that a <see cref="RadiusListener"/> has checked.</summary>
public interface IRadiusHandler
{
    /// <summary>
    /// Null is no answer at all, as is an exception: the client asks again, and then another server.
    /// </summary>
    Task<RadiusResponse?> HandleAsync(RadiusPeer peer, RadiusRequest request, CancellationToken cancellationToken);
}

/// <summary>What a port is for. The listener answers <c>Status-Server</c> itself.</summary>
public enum RadiusService
{
    /// <summary>As on port 2083.</summary>
    Both,

    /// <summary><c>Access-Request</c>, as on port 1812.</summary>
    Authentication,

    /// <summary><c>Accounting-Request</c>, as on port 1813.</summary>
    Accounting,
}

/// <summary>How much clients may take.</summary>
public sealed record RadiusLimits
{
    /// <summary>
    /// Requests that are worked on at the same time, for a UDP port or a connection. More are dropped over UDP, and wait on a
    /// connection.
    /// </summary>
    public int MaxRequests { get; init; } = 256;

    /// <summary>Connections at the same time. More are closed.</summary>
    public int MaxConnections { get; init; } = 1024;

    /// <summary>How long a TLS handshake may take.</summary>
    public TimeSpan HandshakeTimeout { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>How long a connection may say nothing.</summary>
    public TimeSpan IdleTimeout { get; init; } = TimeSpan.FromMinutes(10);

    /// <summary>
    /// How long an answer over UDP is kept for a client that asks again (RFC 5080 section 2.2.2).
    /// </summary>
    public TimeSpan DuplicateTime { get; init; } = TimeSpan.FromSeconds(30);
}
