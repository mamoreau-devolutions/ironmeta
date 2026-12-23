using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronLdap.Connector;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronLdap;

/// <summary>How TLS protects the connection.</summary>
public enum LdapTlsMode
{
    /// <summary>Plain LDAP (port 389). SASL binds protect the messages with a security layer.</summary>
    None,

    /// <summary>Plain LDAP upgraded with the StartTLS operation before the bind.</summary>
    StartTls,

    /// <summary>LDAPS: TLS from the first byte (port 636, or 3269 for the global catalog).</summary>
    Ldaps,
}

/// <summary>TLS settings. By default, the system must trust the server's certificate.</summary>
public sealed record LdapTlsOptions
{
    /// <summary>
    /// Decides on the server's certificate instead of the result of the validation, which it receives. It may wait for
    /// the user: the connection timeout does not run meanwhile. Null to accept only a valid certificate. TLS runs as the
    /// process when the caller impersonates a Windows user, but this runs as the caller.
    /// </summary>
    public RemoteCertificateValidationCallback? CertificateValidationCallback { get; init; }

    /// <summary>Accepts any certificate. Insecure: for development and test labs only.</summary>
    public bool TrustServerCertificate { get; init; }

    /// <summary>Certificate authorities to trust besides the system's.</summary>
    public X509Certificate2Collection? CertificateAuthorities { get; init; }

    /// <summary>Trusts only <see cref="CertificateAuthorities"/>.</summary>
    public bool ExcludeSystemRoots { get; init; }

    /// <summary>
    /// The certificate and private key that authenticate the client, for <see cref="LdapAuthentication.External"/>. The
    /// client sends its intermediates only when the system's certificate stores have them: it downloads and installs
    /// none. TLS then runs as the caller, for only a Windows user whom they impersonate may have the key.
    /// </summary>
    public X509Certificate2? ClientCertificate { get; init; }
}

/// <summary>Settings of an LDAP connection.</summary>
public sealed record LdapClientOptions
{
    /// <summary>
    /// The server's name: the one its certificate must have, and the one its service principal name is made from.
    /// </summary>
    public required string ServerName { get; init; }

    /// <summary>
    /// Where to connect, when it is not <see cref="ServerName"/>: an address, or the end of a tunnel.
    /// </summary>
    public string? Host { get; init; }

    /// <summary>The port; when null, that of <see cref="Tls"/>: 389 or 636.</summary>
    public int? Port { get; init; }

    /// <summary>Opens the connection: directly over TCP by default.</summary>
    public IStreamConnector Connector { get; init; } = TcpStreamConnector.Instance;

    public LdapTlsMode Tls { get; init; }

    public LdapTlsOptions TlsOptions { get; init; } = new();

    /// <summary>
    /// How to bind once connected; null for no bind, to call <see cref="LdapClient.BindAsync"/> later or stay
    /// anonymous.
    /// </summary>
    public LdapAuthentication? Authentication { get; init; }

    public SaslMechanism SaslMechanism { get; init; }

    /// <summary>The layer of SASL and Sicily binds on a connection without TLS. On TLS they never have one.</summary>
    public SecurityLayer SecurityLayer { get; init; } = SecurityLayer.Seal;

    /// <summary>
    /// Binds SASL and Sicily authentications to the server's TLS certificate (<c>tls-server-end-point</c>), which
    /// domain controllers can require.
    /// </summary>
    public bool ChannelBinding { get; init; } = true;

    /// <summary>
    /// Allows what sends a password in clear on a connection without TLS: a simple bind, and changing or resetting a
    /// password without a SASL security layer.
    /// </summary>
    public bool AllowCleartextPassword { get; init; }

    /// <summary>The time to connect, start TLS and bind.</summary>
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// The time to wait for each response; null for no limit. Past it, a request fails with
    /// <see cref="TimeoutException"/> and is abandoned: the server may have run it all the same.
    /// </summary>
    public TimeSpan? OperationTimeout { get; init; } = TimeSpan.FromSeconds(120);

    /// <summary>
    /// The most bytes of responses received and not read yet, all requests together. Past it, the client stops reading
    /// the connection until some are read, so that the server waits. Null (the default) for no limit. With a limit,
    /// read the responses of every request: one left unread can hold up the others.
    /// </summary>
    public int? MaxUnreadBytes { get; init; }

    /// <summary>
    /// The most entries and references that a call gathers before it returns, all its pages and rounds together:
    /// <see cref="LdapClient.SearchAsync"/>, <see cref="LdapSearch.ToResultsAsync"/>,
    /// <see cref="LdapPagedSearch.ToResultsAsync"/>, the other calls of <see cref="LdapClient"/> that search, and
    /// <see cref="ReferralFollower"/>. Past it, the call gives the search up and throws
    /// <see cref="LdapLimitExceededException"/>. Null (the default) for no limit: set it, and
    /// <see cref="MaxResultBytes"/>, for a server you do not trust. A caller that reads the results one by one decides
    /// itself when to stop.
    /// </summary>
    public int? MaxResults { get; init; }

    /// <summary>
    /// The most bytes of encoded messages that a call gathers, as <see cref="MaxResults"/>. Decoded, they take several
    /// times that when their values are short. Null (the default) for no limit.
    /// </summary>
    public long? MaxResultBytes { get; init; }

    /// <summary><see cref="Port"/>, or the default one of the TLS mode.</summary>
    public int PortOrDefault => Port ?? (Tls == LdapTlsMode.Ldaps ? 636 : 389);
}
