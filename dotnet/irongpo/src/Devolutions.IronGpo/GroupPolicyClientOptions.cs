using System.Net;
using System.Security.Cryptography.X509Certificates;

using Devolutions.IronLdap;
using Devolutions.IronLdap.Connector;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSmb.Connector;

namespace Devolutions.IronGpo;

/// <summary>How to connect to the directory and to SYSVOL of a domain controller.</summary>
public sealed record GroupPolicyClientOptions
{
    /// <summary>
    /// The DNS name of a domain controller, or the name of a domain when there is a <see cref="Locator"/>.
    /// </summary>
    public required string Server { get; init; }

    /// <summary>The account. Null only with <see cref="UseCurrentUser"/>.</summary>
    public required NetworkCredential? Credential { get; init; }

    /// <summary>
    /// Logs in as the current user, instead of <see cref="Credential"/>: that of the thread that connects.
    /// </summary>
    public bool UseCurrentUser { get; init; }

    /// <summary>Negotiate, Kerberos or NTLM, for both connections.</summary>
    public SecurityPackage Package { get; init; } = SecurityPackage.Negotiate;

    /// <summary>The security library: that of Windows, or the portable one.</summary>
    public SecurityBackend Backend { get; init; }

    /// <summary>
    /// The KDC (<c>tcp://dc.example.com:88</c>) or the KDC proxy (<c>https://gateway.example.com/KdcProxy</c>).
    /// </summary>
    public Uri? KdcUrl { get; init; }

    /// <summary>The root certificates to trust for a KDC proxy, besides those of the system.</summary>
    public X509Certificate2Collection? KdcCertificateAuthorities { get; init; }

    /// <summary>Finds a domain controller of the domain <see cref="Server"/> through DNS. It serves both halves.</summary>
    public DomainControllerLocator? Locator { get; init; }

    /// <summary>
    /// Opens the connections, to the directory and to SYSVOL (port 445), instead of TCP. A credential or a KDC that it hands
    /// over wins over those here.
    /// </summary>
    public IStreamConnector? Connector { get; init; }

    public LdapTlsMode Tls { get; init; }

    public LdapTlsOptions TlsOptions { get; init; } = new();

    /// <summary>
    /// The connection to SYSVOL. By default, messages must be signed, as Windows requires for SYSVOL. Its
    /// <see cref="SmbClientOptions.Connector"/> is only used without the <see cref="Connector"/> here.
    /// </summary>
    public SmbClientOptions Smb { get; init; } = new() { RequireSigning = true };

    /// <summary>Creates the security contexts of the portable library; ours by default.</summary>
    public ISecurityContextFactory? SecurityContextFactory { get; init; }

    internal LdapClientOptions ToLdap()
    {
        var options = new LdapClientOptions
        {
            ServerName = Server,
            Tls = Tls,
            TlsOptions = TlsOptions,
            Authentication = LdapAuthentication.Sasl(new LdapCredentials
            {
                Credential = Credential,
                UseCurrentUser = UseCurrentUser,
                Package = Package,
                Backend = Backend,
                KdcUrl = KdcUrl,
                KdcCertificateAuthorities = KdcCertificateAuthorities,
                SecurityContextFactory = SecurityContextFactory,
            }),
        };
        return Connector is null ? options : options with { Connector = Connector };
    }

    internal SmbClientOptions ToSmb() => Smb with
    {
        Connector = Connector ?? Smb.Connector,
        SecurityContextFactory = SecurityContextFactory ?? Smb.SecurityContextFactory,
    };

    /// <param name="user">The current user, captured before anything waited.</param>
    internal SmbCredential ToSmbCredential(CapturedUser? user)
    {
        var credential = user is not null ? new SmbCredential(user)
            : Credential is null ? SmbCredential.CurrentUser
            : new SmbCredential(Credential);
        return credential with
        {
            Package = Package,
            Backend = Backend,
            KdcUrl = KdcUrl,
            KdcCertificateAuthorities = KdcCertificateAuthorities,
        };
    }
}
