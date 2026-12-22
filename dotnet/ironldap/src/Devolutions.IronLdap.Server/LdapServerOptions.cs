using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronLdap.Server;

/// <summary>How the server behaves. The limits are Active Directory's defaults.</summary>
public sealed record LdapServerOptions
{
    /// <summary>
    /// The most values of an attribute in a search result, after which come ranges (<c>MaxValRange</c>, MS-ADTS
    /// 3.1.1.3.1.3.3).
    /// </summary>
    public int MaxValueRange { get; init; } = 1500;

    /// <summary>The most entries a search, or a page, returns (<c>MaxPageSize</c>).</summary>
    public int SizeLimit { get; init; } = 1000;

    /// <summary>Whether an anonymous client may search. Writing always needs a bind.</summary>
    public bool AllowAnonymousSearch { get; init; } = true;

    /// <summary>
    /// The password history (<c>pwdHistoryLength</c>), the current password included: a user's change to one of these
    /// fails, and so does an administrator's reset with the policy hints control. 0 keeps none.
    /// </summary>
    public int PasswordHistory { get; init; }

    /// <summary>
    /// The global catalogs that an add or modify may name in <c>LDAP_SERVER_VERIFY_NAME_OID</c>: with another, it fails
    /// with <c>unavailable</c>.
    /// </summary>
    public IReadOnlyList<string> GlobalCatalogs { get; init; } = ["dc.example.com"];

    /// <summary>
    /// What the server answers to an LDAP ping (MS-ADTS 6.3.3), for the domain
    /// <see cref="NetlogonResponse.DnsDomainName"/>; the rootDSE has the name of the controller. Null for a server that
    /// is no domain controller.
    /// </summary>
    public NetlogonResponse? Netlogon { get; init; }

    /// <summary>The server's <c>invocationId</c>, which <c>LDAP_SERVER_UPDATE_STATS_OID</c> returns.</summary>
    public Guid InvocationId { get; init; } = new("IronLDAP-invocat"u8);

    /// <summary>
    /// The largest request of a bound client, in bytes (<c>MaxReceiveBuffer</c>): a larger one drops the connection, as
    /// does such a SASL buffer.
    /// </summary>
    public int MaxReceiveBuffer { get; init; } = 10_485_760;

    /// <summary>The largest request before a bind (<c>MaxPreAuthReceiveBuffer</c>).</summary>
    public int MaxPreAuthReceiveBuffer { get; init; } = 262_144;

    /// <summary>The most change notification searches on a connection (<c>MaxNotificationPerConn</c>).</summary>
    public int MaxNotificationsPerConnection { get; init; } = 5;

    /// <summary>
    /// The most messages a batch returns (<c>MaxBatchReturnMessages</c>): one that would return more changes nothing.
    /// </summary>
    public int MaxBatchReturnMessages { get; init; } = 1100;

    /// <summary>The server's certificate, for LDAPS and StartTLS. Null for no TLS.</summary>
    /// <remarks>
    /// On Windows,
    /// <see cref="SslStreamCertificateContext.Create(X509Certificate2, X509Certificate2Collection?, bool)"/> installs
    /// the additional certificates that the system lacks in the user's store of intermediates, as Windows sends no
    /// others. Never give it the root, which clients have.
    /// </remarks>
    public SslStreamCertificateContext? Certificate { get; init; }

    /// <summary>
    /// The authorities of client certificates, for <c>EXTERNAL</c> binds: with any, the server asks for a certificate,
    /// and still serves clients without one.
    /// </summary>
    public X509Certificate2Collection? ClientCertificateAuthorities { get; init; }

    /// <summary>The check of the channel binding of NTLM and Kerberos binds on TLS.</summary>
    public ChannelBindingCheck ChannelBinding { get; init; } = ChannelBindingCheck.WhenSupported;

    /// <summary>
    /// Creates the security contexts that accept clients, for <c>GSS-SPNEGO</c> and Sicily binds; without it, there are
    /// only simple binds and certificates. <c>SspiSecurityContextFactory.Instance</c> accepts NTLM, and Kerberos with a
    /// <see cref="KerberosKey"/>.
    /// </summary>
    public ISecurityContextFactory? SecurityContextFactory { get; init; }

    /// <summary>
    /// The service whose Kerberos tickets the server accepts, in <c>GSS-SPNEGO</c> and <c>GSSAPI</c> binds; null for NTLM
    /// only. The client is the entry with the account name of its ticket, which must be of the key's realm: the user of
    /// that name in a trusted realm is someone else.
    /// </summary>
    public KerberosServiceKey? KerberosKey { get; init; }

    /// <summary>The names of the server for NTLM clients; null for none.</summary>
    public string? NetBiosDomainName { get; init; }

    /// <inheritdoc cref="NetBiosDomainName"/>
    public string? NetBiosComputerName { get; init; }

    /// <inheritdoc cref="NetBiosDomainName"/>
    public string? DnsDomainName { get; init; }

    /// <inheritdoc cref="NetBiosDomainName"/>
    public string? DnsComputerName { get; init; }

    /// <summary>Hears why a connection ended, when it did not end well. It must not throw.</summary>
    public Action<Exception>? OnConnectionFailed { get; init; }
}
