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

    /// <summary>Devolutions Gateway, for the connections to the domain controller; null to connect directly.</summary>
    public DpapiNgProxy? Proxy { get; init; }
}

/// <summary>
/// The WebSocket endpoint of Devolutions Gateway that forwards TCP. The native library opens these connections itself, one
/// for the endpoint mapper and one for the port that it gives, so an <see cref="Core.IStreamConnector"/> cannot.
/// </summary>
public sealed class DpapiNgProxy
{
    /// <summary>
    /// The endpoint without a session or a token, such as <c>wss://gateway.example.com/jet/fwd/tcp</c>. The system must trust
    /// its certificate.
    /// </summary>
    public required Uri Url { get; init; }

    /// <summary>
    /// Gives the token of a connection, from its session ID and its destination (<c>tcp://dc.example.com:135</c>). Called on
    /// a thread without a synchronization context.
    /// </summary>
    public required Func<Guid, Uri, CancellationToken, ValueTask<string>> GetToken { get; init; }
}
