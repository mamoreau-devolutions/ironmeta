using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronLdap.Server;

/// <summary>
/// What a server does with the channel binding of a client on TLS (<c>LdapEnforceChannelBinding</c>).
/// </summary>
public enum ChannelBindingCheck
{
    /// <summary>Nothing.</summary>
    Never,

    /// <summary>Refuses a wrong one.</summary>
    WhenSupported,

    /// <summary>Also refuses a bind without one.</summary>
    Always,
}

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
    public SslStreamCertificateContext? Certificate { get; init; }

    /// <summary>
    /// The authorities of client certificates, for <c>EXTERNAL</c> binds: with any, the server asks for a certificate,
    /// and still serves clients without one.
    /// </summary>
    public X509Certificate2Collection? ClientCertificateAuthorities { get; init; }

    /// <summary>The check of the channel binding of NTLM and Kerberos binds on TLS.</summary>
    public ChannelBindingCheck ChannelBinding { get; init; } = ChannelBindingCheck.WhenSupported;

    /// <summary>
    /// Creates the security contexts that accept clients; null for those of <see cref="SecurityContext"/>, which accept
    /// NTLM, alone or in SPNEGO.
    /// </summary>
    public Func<ServerSecurityOptions, ISecurityContext>? SecurityContextFactory { get; init; }

    /// <summary>
    /// Whether to accept <c>GSSAPI</c> binds, whose contexts <see cref="SecurityContextFactory"/> must create:
    /// Kerberos.
    /// </summary>
    public bool AcceptGssapi { get; init; }

    /// <summary>Hears why a connection ended, when it did not end well. It must not throw.</summary>
    public Action<Exception>? OnConnectionFailed { get; init; }
}
