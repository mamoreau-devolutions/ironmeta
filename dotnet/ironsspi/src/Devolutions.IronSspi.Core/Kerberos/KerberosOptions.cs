using System.Security.Cryptography.X509Certificates;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronSspi.Kerberos;

/// <summary>What a client can ask of Kerberos besides its <see cref="ClientSecurityOptions"/>.</summary>
public sealed class KerberosClientOptions
{
    /// <summary>
    /// Asks the server for its own ticket first, and uses the session key of that one instead of the key of the service
    /// (RFC 4120 3.7, <c>ISC_REQ_USE_SESSION_KEY</c>), as Remote Desktop does. It is for a service that runs as a user,
    /// and takes one more leg and a server that accepts it. SPNEGO cannot fall back to NTLM then when there is no KDC.
    /// </summary>
    public bool UserToUser { get; init; }

    /// <summary>
    /// Asks the KDC for tickets that can be forwarded to other computers. They are not: the server gets no more than
    /// without it.
    /// </summary>
    public bool Forwardable { get; init; }

    /// <summary>
    /// The certificate of the user, with its private key, to log on with instead of a password (PKINIT, RFC 4556), as
    /// with a smart card. The key may be one that never leaves the card: it only signs. The caller disposes the
    /// certificate, after the exchange.
    /// </summary>
    /// <remarks>
    /// <see cref="ClientSecurityOptions.Credential"/> then has no password, and the account in it may be empty: it is
    /// that of the certificate's user principal name. There is no NTLM then. The KDC must accept a key agreement on an
    /// elliptic curve (RFC 5349), as Windows does since Windows Server 2008 R2.
    /// </remarks>
    public X509Certificate2? Certificate { get; init; }

    /// <summary>
    /// The root certificates that the KDC's own one must lead to, for <see cref="Certificate"/>. Null for those that
    /// the system trusts.
    /// </summary>
    public X509Certificate2Collection? KdcAuthorities { get; init; }

    /// <summary>
    /// The full DNS name of the KDC, for <see cref="Certificate"/>, when the KDC's own certificate is one for any
    /// server. Without it, the certificate must be one for a KDC and name the realm, as those of the "Kerberos
    /// Authentication" template do. Null takes the host of <see cref="ClientSecurityOptions.KdcUrl"/>, unless that is a
    /// KDC proxy.
    /// </summary>
    public string? KdcHostName { get; init; }
}

/// <summary>What a server can do with Kerberos besides its <see cref="ServerSecurityOptions"/>.</summary>
public sealed class KerberosServerOptions
{
    /// <summary>
    /// Also accepts clients that ask for the server's own ticket (<see cref="KerberosClientOptions.UserToUser"/>). The
    /// server then logs on to its KDC with the account of <see cref="ServerSecurityOptions.KerberosKey"/>, for each
    /// such client.
    /// </summary>
    public bool AcceptUserToUser { get; init; }

    /// <summary>How far the clocks of the clients and of the KDC may be off: at most a day.</summary>
    public TimeSpan MaxClockSkew { get; init; } = TimeSpan.FromMinutes(5);
}
