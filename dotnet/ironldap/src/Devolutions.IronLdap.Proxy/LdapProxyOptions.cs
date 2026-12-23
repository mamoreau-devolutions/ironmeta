using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronLdap.Connector;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronLdap.Proxy;

/// <summary>Settings of an <see cref="LdapProxy"/>.</summary>
public sealed record LdapProxyOptions
{
    /// <summary>
    /// The server, and how to reach it. Its <see cref="LdapClientOptions.Authentication"/> is for
    /// <see cref="LdapProxy.TerminateAsync(Stream, LdapProxyAuthenticator, IMessageFilter?, bool, CancellationToken)"/>
    /// only: in a relay, the client binds to the server.
    /// </summary>
    public required LdapClientOptions Upstream { get; init; }

    /// <summary>
    /// The proxy's certificate, for clients that use LDAPS or StartTLS. Without it, StartTLS is answered
    /// <c>unavailable</c>.
    /// </summary>
    /// <remarks>
    /// On Windows,
    /// <see cref="SslStreamCertificateContext.Create(X509Certificate2, X509Certificate2Collection?, bool)"/> installs
    /// the additional certificates that the system lacks in the user's store of intermediates, as Windows sends no
    /// others. Never give it the root, which clients have.
    /// </remarks>
    public SslStreamCertificateContext? Certificate { get; init; }

    /// <summary>
    /// The authorities of client certificates, for <c>EXTERNAL</c> binds: with any, the proxy asks for a certificate,
    /// and still serves clients without one.
    /// </summary>
    public X509Certificate2Collection? ClientCertificateAuthorities { get; init; }

    /// <summary>
    /// In a relay, passes through the traffic that a SASL security layer hides from the filter. When false, the proxy
    /// closes the connection instead: a filter that enforces rules needs this, or a client could evade them.
    /// </summary>
    public bool AllowSaslLayer { get; init; } = true;

    /// <summary>The largest message accepted from either side.</summary>
    public int MaxMessageLength { get; init; } = RelayOptions.DefaultMaxMessageLength;

    /// <summary>
    /// The largest message, or SASL buffer, of a client that has not bound to the proxy yet: a larger one closes the
    /// connection. Active Directory's limit by default, 256 KiB.
    /// </summary>
    public int MaxPreAuthMessageLength { get; init; } = 256 * 1024;

    /// <summary>
    /// The accounts that clients may bind to the proxy with, by NTLM (<c>GSS-SPNEGO</c> or Sicily) or, with a
    /// <see cref="KerberosKey"/>, Kerberos. Null for simple binds (and certificates) only. Needs a <see cref="SecurityContextFactory"/>.
    /// <see cref="LdapProxyAuthenticator.AuthenticateAccountAsync"/> has the last word.
    /// </summary>
    public IReadOnlyList<NetworkCredential>? ClientAccounts { get; init; }

    /// <summary>
    /// Creates the security contexts that accept clients, which allows <c>GSS-SPNEGO</c> and Sicily binds.
    /// <c>SspiSecurityContextFactory.Instance</c> accepts NTLM with the <see cref="ClientAccounts"/>, and Kerberos with
    /// the <see cref="KerberosKey"/>.
    /// </summary>
    public ISecurityContextFactory? SecurityContextFactory { get; init; }

    /// <summary>
    /// The service whose Kerberos tickets the proxy accepts, in <c>GSS-SPNEGO</c> and <c>GSSAPI</c> binds; null for none.
    /// Needs a <see cref="SecurityContextFactory"/> and <see cref="ClientAccounts"/>.
    /// </summary>
    /// <remarks>
    /// Anyone in the domain, or in one it trusts, can get such a ticket: the client must also be one of the
    /// <see cref="ClientAccounts"/>. One without a domain is of this key's realm only; its domain is a realm, or
    /// <see cref="NetBiosDomainName"/> for this key's. Kerberos does not check the account's password, but NTLM lets in
    /// whoever knows it: never leave it empty or easy to guess.
    /// </remarks>
    public KerberosServiceKey? KerberosKey { get; init; }

    /// <summary>The names of the proxy for NTLM clients; null for none.</summary>
    public string? NetBiosDomainName { get; init; }

    /// <inheritdoc cref="NetBiosDomainName"/>
    public string? NetBiosComputerName { get; init; }

    /// <inheritdoc cref="NetBiosDomainName"/>
    public string? DnsDomainName { get; init; }

    /// <inheritdoc cref="NetBiosDomainName"/>
    public string? DnsComputerName { get; init; }

    /// <summary>
    /// How long a client has for its TLS handshake, and to send its first request to a proxy that ends the binds:
    /// Active Directory's <c>InitRecvTimeout</c>, 120 s, by default. Null for no limit.
    /// </summary>
    public TimeSpan? InitialReceiveTimeout { get; init; } = TimeSpan.FromSeconds(120);

    /// <summary>
    /// How long a client may stay idle, with no request in progress, or take nothing of the responses sent to it, before
    /// a proxy that ends the binds closes its connection: Active Directory's <c>MaxConnIdleTime</c>, 900 s, by default. Null for no limit. In a relay, this is
    /// up to the server.
    /// </summary>
    public TimeSpan? MaxIdleTime { get; init; } = TimeSpan.FromSeconds(900);

    /// <summary>
    /// The most requests of a client in progress at the server, for a proxy that ends the binds: the next ones wait,
    /// except abandons and unbinds. Active Directory's <c>MaxActiveQueries</c>, 20, by default.
    /// </summary>
    public int MaxRequestsInFlight { get; init; } = 20;

    /// <summary>
    /// The check of the channel binding of NTLM and Kerberos binds to the proxy on TLS.
    /// </summary>
    public ChannelBindingCheck ClientChannelBinding { get; init; } = ChannelBindingCheck.WhenSupported;

    /// <summary>
    /// The certificate that clients see, and bind to, when it is not <see cref="Certificate"/>: that of a gateway which
    /// ends TLS in front of the proxy.
    /// </summary>
    public X509Certificate2? ClientTlsCertificate { get; init; }

    /// <summary>
    /// The clients' streams are protected by TLS that the caller ended, such as a WebSocket over HTTPS. Their binds are
    /// checked as on LDAPS, against <see cref="ClientTlsCertificate"/>, and StartTLS is refused. Without that
    /// certificate, channel bindings are not checked, or every NTLM and Kerberos bind is refused with
    /// <see cref="ChannelBindingCheck.Always"/>.
    /// </summary>
    public bool ClientTransportIsTls { get; init; }

    /// <summary>
    /// Hears why a connection of <see cref="LdapProxy.ListenAsync"/> ended, when it did not end well, and why the
    /// server of a client could not be reached. It must not throw.
    /// </summary>
    public Action<Exception>? OnFailure { get; init; }
}
