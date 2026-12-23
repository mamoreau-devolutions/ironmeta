using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronLdap.Connector;

/// <summary>Who logs in with a SASL or Sicily bind, and how.</summary>
public sealed class LdapCredentials
{
    /// <summary>The package of a <c>GSS-SPNEGO</c> bind.</summary>
    public SecurityPackage Package { get; init; } = SecurityPackage.Negotiate;

    /// <summary>
    /// The security library, also for later connections: referrals, a proxy that connects again. By default, that of Windows
    /// for the current user, and the portable one of <see cref="SecurityContextFactory"/> for an account. What the chosen one
    /// cannot do, such as <see cref="KdcUrl"/> for that of Windows, is an error when the bind starts. A credential or a KDC
    /// that comes with a connection is for the portable one (see <see cref="ClientSecurityOptions.For"/>).
    /// </summary>
    public SecurityBackend Backend { get; init; }

    /// <summary>
    /// The account. Its user name may be a UPN, with an empty domain, but is never empty. Null only with
    /// <see cref="UseCurrentUser"/>.
    /// </summary>
    public required NetworkCredential? Credential { get; init; }

    /// <summary>
    /// Logs in as the current Windows user, instead of <see cref="Credential"/>, which must be null: see
    /// <see cref="ClientSecurityOptions.UseCurrentUser"/>. Only Windows can.
    /// </summary>
    public bool UseCurrentUser { get; init; }

    /// <summary>
    /// The KDC (<c>tcp://dc.example.com:88</c>) or KDC proxy (<c>https://</c>), for Kerberos. Not for the current user, nor
    /// for <see cref="SecurityBackend.System"/>.
    /// </summary>
    public Uri? KdcUrl { get; init; }

    /// <summary>
    /// The authorities to trust, besides those of the system, for the certificate of an <c>https://</c> KDC proxy: see
    /// <see cref="ClientSecurityOptions.KdcCertificateAuthorities"/>.
    /// </summary>
    public X509Certificate2Collection? KdcCertificateAuthorities { get; init; }

    /// <summary>The service principal name; <c>ldap/&lt;server name&gt;</c> when null.</summary>
    public string? ServicePrincipalName { get; init; }

    /// <summary>
    /// Creates the security context. The client defaults to <c>SspiSecurityContextFactory</c>; a <see cref="Bind"/>
    /// used without it needs one.
    /// </summary>
    public ISecurityContextFactory? SecurityContextFactory { get; init; }
}

/// <summary>Protection of the messages that follow a SASL bind.</summary>
public enum SecurityLayer
{
    /// <summary>
    /// None: for connections that TLS already protects, on which Active Directory refuses a layer (MS-ADTS 5.1.1.1.2).
    /// </summary>
    None,

    /// <summary>
    /// Signs and encrypts every message after the bind, which also meets the policy that requires LDAP signing.
    /// </summary>
    Seal,
}

/// <summary>The SASL mechanism of a bind through a security package.</summary>
public enum SaslMechanism
{
    /// <summary><c>GSS-SPNEGO</c> (MS-ADTS 3.1.1.3.4.5.2): NTLM, Kerberos or both. What Windows clients use.</summary>
    GssSpnego,

    /// <summary>
    /// <c>GSSAPI</c> (RFC 4752): Kerberos alone, with the security layer negotiated in two more round trips.
    /// </summary>
    Gssapi,
}

/// <summary>Names of SASL mechanisms and Sicily packages.</summary>
public static class MechanismNames
{
    public const string GssSpnego = "GSS-SPNEGO";

    public const string Gssapi = "GSSAPI";

    /// <summary>Takes the identity the transport established, such as a TLS client certificate.</summary>
    public const string External = "EXTERNAL";

    /// <summary>The Sicily package name of NTLM (MS-ADTS 5.1.1.1.3).</summary>
    public const string SicilyNtlm = "NTLM";

    public static string Name(this SaslMechanism mechanism) => mechanism switch
    {
        SaslMechanism.GssSpnego => GssSpnego,
        SaslMechanism.Gssapi => Gssapi,
        _ => throw new ArgumentOutOfRangeException(nameof(mechanism)),
    };
}

/// <summary>Options of a SASL or Sicily bind.</summary>
public sealed record SaslOptions
{
    /// <summary>Ignored by a Sicily bind.</summary>
    public SaslMechanism Mechanism { get; init; }

    public SecurityLayer SecurityLayer { get; init; } = SecurityLayer.Seal;

    /// <summary>
    /// The channel binding application data of a TLS connection, such as
    /// <see cref="TlsChannelBinding.ServerEndPoint"/>: domain controllers can require it.
    /// </summary>
    public byte[]? ChannelBinding { get; init; }

    /// <summary>
    /// Options for a connection on TLS: no security layer, and the binding to the server's certificate when its hash is
    /// known.
    /// </summary>
    public static SaslOptions Tls(byte[]? certificateHash) => new()
    {
        SecurityLayer = SecurityLayer.None,
        ChannelBinding = certificateHash is null ? null : TlsChannelBinding.ServerEndPoint(certificateHash),
    };
}
