using Devolutions.IronMeta.Security;

namespace Devolutions.IronSspi.Kerberos;

/// <summary>
/// Takes the messages of one client to the KDCs, and their replies back. It does the I/O that this library leaves to
/// others.
/// </summary>
public interface IKdcClient : IDisposable
{
    /// <summary>The realm of the users of a domain, whose name may be a DNS or a NetBIOS one.</summary>
    string GetRealm(string domain);

    /// <summary>
    /// Sends a message to a KDC of the realm, and returns its reply, which may be an error (<c>KRB-ERROR</c>). Neither
    /// has the length before it that they have over TCP.
    /// </summary>
    /// <param name="isHome">
    /// Whether this is the user's own realm, whose name may change once a KDC has told the true one: what is configured
    /// for the user is for this realm only.
    /// </param>
    /// <exception cref="SecurityContextException">
    /// <see cref="SecurityError.NoAuthority"/>: no KDC of the realm was found, or none answered.
    /// </exception>
    ValueTask<ReadOnlyMemory<byte>> SendAsync(
        string realm, bool isHome, ReadOnlyMemory<byte> message, CancellationToken cancellationToken);
}
