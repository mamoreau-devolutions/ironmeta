using System.Net;
using System.Net.Security;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronWmi.WinRm.Server;

/// <summary>Whom a <see cref="WinRmServer"/> accepts, and its limits.</summary>
public sealed class WinRmServerOptions
{
    /// <summary>The default <see cref="IdleTimeout"/>, that of HTTP.sys, which WinRM runs behind.</summary>
    public static readonly TimeSpan DefaultIdleTimeout = TimeSpan.FromMinutes(2);

    /// <summary>
    /// The accounts of the clients, with their passwords. An account without a domain accepts any domain, and a client may
    /// leave its domain out. Clients of Kerberos need an account too: see <see cref="KerberosKey"/>.
    /// </summary>
    public required IReadOnlyList<NetworkCredential> Accounts { get; init; }

    /// <summary>
    /// Creates the security contexts: <c>SspiSecurityContextFactory.Instance</c> of
    /// <c>Devolutions.IronMeta.Security</c> outside tests.
    /// </summary>
    public required ISecurityContextFactory SecurityContextFactory { get; init; }

    /// <summary>
    /// The service that Kerberos clients ask for, <c>HTTP/server.example.com</c>, and its account; null to accept NTLM only.
    /// For a proxy, the name is the one by which clients reach the proxy.
    /// </summary>
    /// <remarks>
    /// A ticket is not enough: the client must also be one of <see cref="Accounts"/>, whose password Kerberos does not check.
    /// The domain of the account is the realm of the client, or <see cref="NetBiosDomainName"/> for clients of this service's
    /// realm. An account without a domain accepts this service's realm only: the user of that name in a trusted realm is
    /// someone else. See <see cref="ClientAccounts"/>.
    /// </remarks>
    public KerberosServiceKey? KerberosKey { get; init; }

    /// <summary>
    /// The names of this server that an NTLM client gets, before it has authenticated; each null to send an empty one.
    /// </summary>
    public string? NetBiosDomainName { get; init; }

    /// <inheritdoc cref="NetBiosDomainName"/>
    public string? NetBiosComputerName { get; init; }

    /// <inheritdoc cref="NetBiosDomainName"/>
    public string? DnsDomainName { get; init; }

    /// <inheritdoc cref="NetBiosDomainName"/>
    public string? DnsComputerName { get; init; }

    /// <summary>The server's certificate, for HTTPS.</summary>
    public SslStreamCertificateContext? Certificate { get; init; }

    /// <summary>
    /// On TLS, refuses the clients that do not bind their authentication to the certificate (<c>CbtHardeningLevel</c>
    /// <c>Strict</c>). A client bound to another certificate is always refused.
    /// </summary>
    public bool RequireChannelBinding { get; init; }

    /// <summary>Accepts Basic authentication on TLS, and without TLS if <see cref="AllowUnencrypted"/> is set too.</summary>
    public bool AllowBasic { get; init; }

    /// <summary>
    /// Accepts Digest authentication on TLS, and without TLS if <see cref="AllowUnencrypted"/> is set too. Windows' service never
    /// does; Intel AMT does.
    /// </summary>
    public bool AllowDigest { get; init; }

    /// <summary>
    /// Accepts messages in clear without TLS, after Basic or Digest authentication only: the other clients always encrypt theirs.
    /// </summary>
    public bool AllowUnencrypted { get; init; }

    /// <summary>
    /// The time a client has to do the TLS handshake, then to send each request, and to take each 64 KiB of the answer. It does
    /// not run while the service answers. Null for no limit.
    /// </summary>
    public TimeSpan? IdleTimeout { get; init; } = DefaultIdleTimeout;

    /// <summary>Closes a connection after this many messages; null for no limit.</summary>
    public int? RequestsPerConnection { get; init; }

    /// <summary>
    /// Has the requests whose client gives them an <c>OperationID</c>, as Windows' does, go on when their connection is lost, and
    /// keeps the answers for that client for 3 minutes and 15 seconds, as Windows does (robust connections, [MS-WSMV]
    /// 3.1.4.1.39). Otherwise a request ends with its connection, and clients are not told anything else.
    /// </summary>
    /// <remarks>
    /// The connections of one <see cref="WinRmServer"/> share the answers. A request ends when the token of the connection that
    /// it came by is canceled.
    /// </remarks>
    public bool RobustConnections { get; init; }

    /// <summary>The clock of <see cref="IdleTimeout"/> and <see cref="RobustConnections"/>.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

    /// <summary>The largest request body, in bytes.</summary>
    public int MaxRequestSize { get; init; } = 16 * 1024 * 1024;

    /// <summary>
    /// Told what goes wrong: authentications that failed, exceptions of the service, and connections of a listener that
    /// broke. Called concurrently.
    /// </summary>
    public Action<Exception>? OnFailure { get; init; }

    /// <summary>Canceled when the client had its <see cref="IdleTimeout"/>, from now on.</summary>
    internal CancellationTokenSource StartIdleTimeout() => IdleTimeout is { } idle ? new(idle, TimeProvider) : new();

    internal void Validate()
    {
        ArgumentNullException.ThrowIfNull(Accounts);
        ArgumentNullException.ThrowIfNull(SecurityContextFactory);
        ArgumentNullException.ThrowIfNull(TimeProvider);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(MaxRequestSize);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(MaxRequestSize, 1024 * 1024 * 1024);
        if (RequestsPerConnection is { } requests)
        {
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(requests, nameof(RequestsPerConnection));
        }

        if (IdleTimeout is { } idle)
        {
            ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(idle, TimeSpan.Zero, nameof(IdleTimeout));
        }
    }
}

/// <summary>Who does TLS with the client on a connection.</summary>
public enum WinRmServerTls
{
    /// <summary>Nobody: WinRM message encryption protects the messages.</summary>
    None,

    /// <summary>The server, with <see cref="WinRmServerOptions.Certificate"/>.</summary>
    Accept,

    /// <summary>
    /// The caller already did, and the stream gives what is inside. When that stream does TLS itself, it is best a
    /// <see cref="Devolutions.IronMeta.Core.TlsStream"/>: see <see cref="WinRmServer.ServeAsync"/>.
    /// </summary>
    Terminated,
}
