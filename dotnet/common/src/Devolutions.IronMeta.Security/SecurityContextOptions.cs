using System.Net;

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

    /// <summary>The account, with its password and domain. The user name may be a UPN, with an empty domain.</summary>
    public required NetworkCredential Credential { get; init; }

    /// <summary>The service principal name, such as <c>ldap/dc.example.com</c>.</summary>
    public required string TargetName { get; init; }

    /// <summary>
    /// The KDC or KDC proxy: <c>tcp://</c>, <c>udp://</c> or an <c>https://</c> MS-KKDCP URL. Null to find the KDC
    /// through DNS.
    /// </summary>
    public Uri? KdcUrl { get; init; }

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

    /// <summary>Delegates the user's credentials to a Kerberos service trusted for it.</summary>
    public bool Delegate { get; init; }
}
