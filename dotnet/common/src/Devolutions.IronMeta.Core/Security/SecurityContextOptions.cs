using System.Net;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronMeta.Security;

/// <summary>The authentication mechanism to use.</summary>
public enum SecurityPackage
{
    /// <summary>SPNEGO: Kerberos when possible, otherwise NTLM.</summary>
    Negotiate,
    Kerberos,
    Ntlm,
}

/// <summary>What a client authenticates with, and to whom.</summary>
public sealed class ClientSecurityOptions
{
    public SecurityPackage Package { get; init; } = SecurityPackage.Negotiate;

    /// <summary>
    /// The account, with its password and domain. The user name may be a UPN, with an empty domain, but is never empty.
    /// Null only with <see cref="UseCurrentUser"/>.
    /// </summary>
    public required NetworkCredential? Credential { get; init; }

    /// <summary>
    /// Authenticates as the Windows user of the thread that creates the context, impersonated or not, instead of
    /// <see cref="Credential"/>, which must be null. Nothing else means the current user: a missing credential or
    /// an empty user name is an error, so that a blank form never signs in as the service's own account.
    /// </summary>
    /// <remarks>
    /// Windows does it with its own security packages, and finds the KDC itself. Elsewhere, creating the context throws
    /// <see cref="PlatformNotSupportedException"/>.
    /// </remarks>
    public bool UseCurrentUser { get; init; }

    /// <summary>
    /// Lets the server log in elsewhere as the user (<c>ISC_REQ_DELEGATE</c>), as linked servers of SQL Server do. Only with
    /// <see cref="UseCurrentUser"/>. The server gets the user's identity for the whole network: ask for it only when it is needed.
    /// </summary>
    /// <remarks>
    /// Kerberos does it only when the domain trusts the service's account for delegation, and NTLM never. The authentication
    /// succeeds all the same without it.
    /// </remarks>
    public bool Delegate { get; init; }

    /// <summary>The service principal name, such as <c>ldap/dc.example.com</c>.</summary>
    public required string TargetName { get; init; }

    /// <summary>
    /// The KDC (<c>tcp://</c>), or the <c>https://</c> URL of a KDC proxy (MS-KKDCP), whose certificate the system or
    /// <see cref="KdcCertificateAuthorities"/> must trust. Null to find the KDC through DNS. Not for
    /// <see cref="UseCurrentUser"/>.
    /// </summary>
    public Uri? KdcUrl { get; init; }

    /// <summary>
    /// The root certificates to trust besides those of the system for an <c>https://</c> <see cref="KdcUrl"/>, which has no
    /// other use for them. The name in the certificate is still checked, and nothing is installed. Null for the system's only.
    /// </summary>
    /// <remarks>
    /// While a step runs with this, it takes the place of a callback that the application gave to
    /// <c>RustSspiSetHttpCallback</c>, and removes it: do not use both.
    /// </remarks>
    public X509Certificate2Collection? KdcCertificateAuthorities { get; init; }

    /// <summary>
    /// The application data of the channel bindings, with its prefix (<c>tls-server-end-point:</c> or
    /// <c>tls-exporter:</c>); null when the transport has none.
    /// </summary>
    public byte[]? ChannelBinding { get; init; }

    /// <summary>Asks for signing (integrity).</summary>
    public bool Sign { get; init; } = true;

    /// <summary>Asks for encryption (confidentiality).</summary>
    public bool Encrypt { get; init; } = true;

    /// <summary>Asks for the three-leg form that MS-RPC uses (<c>ISC_REQ_USE_DCE_STYLE</c>).</summary>
    public bool DceStyle { get; init; }

    /// <summary>
    /// These options for one connection: with the <see cref="ConnectedStream.Credential"/> and the
    /// <see cref="ConnectedStream.KdcUrl"/> that its connector gave, each if it did. A credential also replaces
    /// <see cref="UseCurrentUser"/>.
    /// </summary>
    public ClientSecurityOptions For(ConnectedStream connection) => new()
    {
        Package = Package,
        Credential = connection.Credential ?? Credential,
        UseCurrentUser = UseCurrentUser && connection.Credential is null,
        Delegate = Delegate && connection.Credential is null,
        TargetName = TargetName,
        KdcUrl = connection.KdcUrl ?? KdcUrl,
        KdcCertificateAuthorities = KdcCertificateAuthorities,
        ChannelBinding = ChannelBinding,
        Sign = Sign,
        Encrypt = Encrypt,
        DceStyle = DceStyle,
    };
}

/// <summary>Whom a server accepts. Meant for test servers and for proxies that inject credentials.</summary>
public sealed class ServerSecurityOptions
{
    public SecurityPackage Package { get; init; } = SecurityPackage.Negotiate;

    /// <summary>
    /// The accounts clients may authenticate with, with their passwords. An account without a domain accepts the client's,
    /// whatever it is.
    /// </summary>
    public required IReadOnlyList<NetworkCredential> Accounts { get; init; }

    /// <summary>
    /// The application data of this connection's channel bindings, as in <see cref="ClientSecurityOptions.ChannelBinding"/>.
    /// A client bound to another channel is refused.
    /// </summary>
    public byte[]? ChannelBinding { get; init; }

    /// <summary>Also refuses clients that sent no channel binding (Extended Protection).</summary>
    public bool RequireChannelBinding { get; init; }

    /// <summary>Uses the three-leg form of MS-RPC (<c>ASC_REQ_USE_DCE_STYLE</c>).</summary>
    public bool DceStyle { get; init; }
}
