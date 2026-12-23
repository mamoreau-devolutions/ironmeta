using System.Net.Security;
using System.Net.Sockets;
using Devolutions.IronLdap.Connector;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronLdap.Proxy;

/// <summary>
/// An LDAP proxy, in two ways. <c>RelayAsync</c> moves the messages between a client and the server, which the client
/// binds to. <c>TerminateAsync</c> injects credentials: the client binds to the proxy, which binds to the server with
/// others that the client never sees.
/// </summary>
/// <remarks>
/// <para>
/// Either way a filter sees each message, and may forward, rewrite, deny or drop it; <see cref="Policy"/> is one. TLS
/// ends at the proxy, on both sides.
/// </para>
/// <para>
/// In a relay, a SASL security layer runs end to end, with keys that the proxy does not have: after such a bind the
/// filter sees nothing more (<see cref="LdapProxyOptions.AllowSaslLayer"/>). Active Directory refuses that layer on
/// TLS, so a client that seals its connection to the proxy needs a plain connection from there to the server. And a
/// client on TLS binds its NTLM or Kerberos authentication to the certificate it sees, the proxy's: a server that
/// checks channel bindings refuses it. Injecting credentials has none of these limits.
/// </para>
/// <para>Each method that serves a stream closes it at the end, and throws when the connection did not end well.</para>
/// </remarks>
public sealed class LdapProxy
{
    private static readonly IMessageFilter NoFilter = new Policy();

    public LdapProxy(LdapProxyOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(options.Upstream);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.MaxRequestsInFlight);
        if ((options.ClientAccounts is not null || options.KerberosKey is not null)
            && options.SecurityContextFactory is null)
        {
            throw new ArgumentException(
                "ClientAccounts and KerberosKey need a SecurityContextFactory",
                nameof(options));
        }

        if (options.KerberosKey is not null && options.ClientAccounts is null)
        {
            throw new ArgumentException("KerberosKey needs ClientAccounts: who may come in", nameof(options));
        }

        Options = options;
        var certificate = options.ClientTlsCertificate
            ?? (options.ClientTransportIsTls ? null : options.Certificate?.TargetCertificate);
        ClientChannelBinding = certificate is null ? null : TlsChannelBinding.ServerEndPoint(certificate);
    }

    public LdapProxyOptions Options { get; }

    /// <summary>The channel binding of clients on TLS; null when their certificate is not known.</summary>
    internal byte[]? ClientChannelBinding { get; }

    /// <summary>
    /// Serves each connection of a listener, already started, with one of the methods below, until cancelled; then ends
    /// them all. An error of the listener itself ends this.
    /// </summary>
    /// <param name="listener">The listener, which the caller still owns.</param>
    /// <param name="serve">Serves a connection, whose stream it owns.</param>
    /// <param name="cancellationToken">Stops the proxy.</param>
    public Task ListenAsync(
        TcpListener listener,
        Func<Stream, CancellationToken, Task> serve,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(listener);
        ArgumentNullException.ThrowIfNull(serve);
        return Listening.RunAsync(listener, serve, Options.OnFailure, cancellationToken);
    }

    /// <summary>Relays a client to the server, until either closes the connection.</summary>
    /// <param name="client">The client's connection.</param>
    /// <param name="filter">Sees each message; null for none.</param>
    /// <param name="isLdaps">Whether the client starts with TLS, which needs a certificate.</param>
    /// <param name="cancellationToken">Ends the connection.</param>
    public Task RelayAsync(
        Stream client,
        IMessageFilter? filter = null,
        bool isLdaps = false,
        CancellationToken cancellationToken = default) =>
        RelayAsync(client, null, filter, isLdaps, cancellationToken);

    /// <summary>
    /// As <see cref="RelayAsync(Stream, IMessageFilter?, bool, CancellationToken)"/>, over a connection to the server
    /// that the caller opened. The proxy runs TLS over it as <see cref="LdapProxyOptions.Upstream"/> says, and owns it.
    /// </summary>
    public Task RelayAsync(
        Stream client,
        ConnectedStream upstream,
        IMessageFilter? filter = null,
        bool isLdaps = false,
        CancellationToken cancellationToken = default) =>
        RelayAsync(client, (ConnectedStream?)upstream, filter, isLdaps, cancellationToken);

    /// <summary>
    /// Serves a client that binds to the proxy, and sends its requests on a connection to the server that the proxy
    /// binds, until the client ends its connection.
    /// </summary>
    /// <remarks>
    /// Until it binds, a client may only read the rootDSE and start TLS. The proxy reaches the server when it needs to:
    /// a client that never binds never makes it authenticate. When it cannot, the client's bind or request gets
    /// <c>unavailable</c>; the next one tries again.
    /// </remarks>
    /// <param name="client">The client's connection.</param>
    /// <param name="authenticator">Accepts the client, and chooses the credentials for the server.</param>
    /// <param name="filter">Sees each message; null for none.</param>
    /// <param name="isLdaps">Whether the client starts with TLS, which needs a certificate.</param>
    /// <param name="cancellationToken">Ends the connection.</param>
    public Task TerminateAsync(
        Stream client,
        LdapProxyAuthenticator authenticator,
        IMessageFilter? filter = null,
        bool isLdaps = false,
        CancellationToken cancellationToken = default) =>
        TerminateAsync(client, null, authenticator, filter, isLdaps, cancellationToken);

    /// <summary>
    /// As <see cref="TerminateAsync(Stream, LdapProxyAuthenticator, IMessageFilter?, bool, CancellationToken)"/>, over
    /// a connection to the server that the caller opened. The proxy runs TLS over it as
    /// <see cref="LdapProxyOptions.Upstream"/> says, and owns it. Once it closes, there is no other to try.
    /// </summary>
    public Task TerminateAsync(
        Stream client,
        ConnectedStream upstream,
        LdapProxyAuthenticator authenticator,
        IMessageFilter? filter = null,
        bool isLdaps = false,
        CancellationToken cancellationToken = default) =>
        TerminateAsync(client, (ConnectedStream?)upstream, authenticator, filter, isLdaps, cancellationToken);

    /// <summary>
    /// Runs the TLS handshake with a client over a stream, which the result owns; it is closed on failure.
    /// </summary>
    internal async Task<SslStream> AcceptTlsAsync(Stream stream, CancellationToken cancellationToken)
    {
        using var timeout = new ConnectTimeout(
            Options.InitialReceiveTimeout ?? Timeout.InfiniteTimeSpan,
            cancellationToken);
        await using var closing = timeout.Token.Register(stream.Dispose).ConfigureAwait(false);
        try
        {
            return await ServerTls.AcceptAsync(
                stream,
                Options.Certificate!,
                Options.ClientCertificateAuthorities,
                timeout.Token).ConfigureAwait(false);
        }
        catch (Exception e) when (timeout.HasExpired)
        {
            throw new TimeoutException("the client did not finish its TLS handshake in time", e);
        }
    }

    private async Task RelayAsync(
        Stream client,
        ConnectedStream? given,
        IMessageFilter? filter,
        bool isLdaps,
        CancellationToken cancellationToken)
    {
        CheckArguments(client, given, isLdaps);
        await RunAsync(client, given, cancellationToken, async () =>
        {
            var stream = isLdaps
                ? await AcceptTlsAsync(client, cancellationToken).ConfigureAwait(false)
                : client;
            using var timeout = new ConnectTimeout(Options.Upstream.ConnectTimeout, cancellationToken);
            var server = await LdapClient.OpenAsync(
                async () => given ?? await Options.Upstream.Connector.ConnectAsync(
                    Options.Upstream.Host ?? Options.Upstream.ServerName,
                    Options.Upstream.PortOrDefault,
                    timeout.Token).ConfigureAwait(false),
                Options.Upstream,
                timeout).ConfigureAwait(false);
            await using var closing = cancellationToken.Register(server.Stream.Dispose).ConfigureAwait(false);
            await using var session = new RelaySession(this, filter ?? NoFilter, stream, server, cancellationToken);
            await session.RunAsync().ConfigureAwait(false);
        }).ConfigureAwait(false);
    }

    private async Task TerminateAsync(
        Stream client,
        ConnectedStream? given,
        LdapProxyAuthenticator authenticator,
        IMessageFilter? filter,
        bool isLdaps,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(authenticator);
        CheckArguments(client, given, isLdaps);

        // Before anything that waits, after which this may run on another thread.
        using var user = CurrentUser.Capture();
        await RunAsync(client, given, cancellationToken, async () =>
        {
            var stream = isLdaps
                ? await AcceptTlsAsync(client, cancellationToken).ConfigureAwait(false)
                : client;
            await using var session = new TerminatedSession(
                this,
                authenticator,
                filter ?? NoFilter,
                stream,
                given,
                user,
                cancellationToken);
            await session.RunAsync().ConfigureAwait(false);
        }).ConfigureAwait(false);
    }

    private void CheckArguments(Stream client, ConnectedStream? given, bool isLdaps)
    {
        ArgumentNullException.ThrowIfNull(client);
        if (given is { } upstream)
        {
            ArgumentNullException.ThrowIfNull(upstream.Stream, nameof(upstream));
        }

        if (isLdaps && Options.Certificate is null)
        {
            throw new InvalidOperationException("LDAPS needs a certificate (LdapProxyOptions.Certificate)");
        }
    }

    /// <summary>Runs a connection, then closes its streams.</summary>
    private static async Task RunAsync(
        Stream client,
        ConnectedStream? given,
        CancellationToken cancellationToken,
        Func<Task> run)
    {
        // Some streams do not cancel their reads.
        await using var closing = cancellationToken.Register(client.Dispose).ConfigureAwait(false);
        try
        {
            await run().ConfigureAwait(false);
        }
        catch (Exception e) when (cancellationToken.IsCancellationRequested && e is not OperationCanceledException)
        {
            throw new OperationCanceledException("the proxy stopped", e, cancellationToken);
        }
        finally
        {
            await client.DisposeAsync().ConfigureAwait(false);
            if (given is { Stream: var upstream })
            {
                await upstream.DisposeAsync().ConfigureAwait(false);
            }
        }
    }
}
