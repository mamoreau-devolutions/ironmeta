using System.Net;
using System.Security.Cryptography.X509Certificates;

namespace Devolutions.IronMeta.Security;

/// <summary>Which domain controller <see cref="DpapiNg"/> asks for the keys, as whom, and how to reach it.</summary>
public sealed class DpapiNgOptions
{
    /// <summary>The DNS name of the domain controller. An address does not work: Kerberos needs the name.</summary>
    public required string Server { get; init; }

    /// <summary>
    /// The account, with its password and domain. The user name may be <c>DOMAIN\user</c> or a UPN, with an empty domain, but
    /// is never empty: there is no way to use the current user here. The DNS name of the domain is better than its short one,
    /// with which Kerberos may not find the KDC.
    /// </summary>
    public required NetworkCredential Credential { get; init; }

    /// <summary>
    /// The KDC (<c>tcp://</c>), or the URL of a KDC proxy (MS-KKDCP). Null to find the KDC through DNS.
    /// </summary>
    public Uri? KdcUrl { get; init; }

    /// <summary>
    /// Authorities that may also have issued the certificate of the KDC proxy (<c>https://</c>), besides those the system
    /// trusts. When the proxy cannot be used, the library tries NTLM. Null for the system's only. The caller keeps them, also while a cancelled call ends.
    /// </summary>
    public X509Certificate2Collection? KdcCertificateAuthorities { get; init; }

    /// <summary>The name this machine gives for itself; null for its own.</summary>
    public string? ComputerName { get; init; }

    /// <summary>
    /// Where to connect for each connection to the domain controller; null to connect to <see cref="Server"/> itself. It gets
    /// the destination, such as <c>tcp://dc.example.com:135</c>, and gives the whole URL to connect to: that of a gateway that
    /// forwards TCP over a WebSocket (<c>wss://</c>), or another address and port (<c>tcp://</c>). Nothing is added to it.
    /// </summary>
    /// <remarks>
    /// <para>
    /// There are two connections for each secret, one after the other: to the endpoint mapper, port 135, then to the port that
    /// it gives. The native library opens them itself, so an <see cref="Core.IStreamConnector"/> cannot. The system must trust
    /// the certificate of a gateway.
    /// </para>
    /// <para>
    /// Kerberos authenticates <see cref="Server"/> whatever this gives, so that name does not have to resolve here. With a KDC
    /// proxy as well (<see cref="KdcUrl"/>), nothing connects to the domain directly.
    /// </para>
    /// <para>It is called on a thread without a synchronization context.</para>
    /// </remarks>
    /// <example>
    /// Devolutions Gateway, with a session and a token for each connection, whoever makes them:
    /// <code>
    /// GetConnectionUrl = async (destination, cancellationToken) =>
    /// {
    ///     var (session, token) = await AuthorizeAsync(destination, cancellationToken);
    ///     return new Uri($"wss://gateway.example.com/jet/fwd/tcp/{session}?token={token}");
    /// },
    /// </code>
    /// </example>
    public Func<Uri, CancellationToken, ValueTask<Uri>>? GetConnectionUrl { get; init; }
}
