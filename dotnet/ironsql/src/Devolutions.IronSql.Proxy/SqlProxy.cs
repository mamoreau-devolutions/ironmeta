using Devolutions.IronMeta.Core;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Server;

namespace Devolutions.IronSql.Proxy;

/// <summary>
/// A proxy for SQL Server, in two ways. <c>RelayAsync</c> moves the messages between a client and the server, which the
/// client logs in to. <c>TerminateAsync</c> injects credentials: the client logs in to the proxy, which logs in to the server
/// with others that the client never sees.
/// </summary>
/// <remarks>
/// <para>
/// Either way a filter sees the messages, and may forward, rewrite, deny or drop each of them: see
/// <see cref="IMessageFilter"/>, and <see cref="StatementFilter"/> to decide on SQL statements. It sees one message at a
/// time.
/// </para>
/// <para>
/// A relay has no keys: it sees what the client and the server do not encrypt (<see cref="Relay"/> says what). A
/// terminating proxy sees everything, and each side has the encryption it wants.
/// </para>
/// <para>
/// Each method closes the streams it is given at the end, and throws when the connection did not end well. Turn Nagle's
/// algorithm off on sockets (<c>NoDelay</c>): each packet is a write of its own.
/// </para>
/// </remarks>
public sealed class SqlProxy : IDisposable
{
    private readonly ServerCertificate? _certificate;

    public SqlProxy(SqlProxyOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        Options = options;
        _certificate = options.Certificate is { } certificate
            ? new ServerCertificate(certificate, options.IntermediateCertificates)
            : null;
    }

    public SqlProxyOptions Options { get; }

    /// <summary>Relays a client to the server, until either closes the connection.</summary>
    /// <param name="client">The connection of the client, on which the proxy runs no TLS: it must not be one itself.</param>
    /// <param name="filter">Sees the messages; null for none.</param>
    /// <param name="cancellationToken">Ends the connection.</param>
    public async Task RelayAsync(
        Stream client,
        IMessageFilter? filter = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(client);
        await using var closing = client.ConfigureAwait(false);
        using var deadline = new Deadline(Options.Upstream.ConnectTimeout, cancellationToken);
        var server = await Establish.OpenStream(Options.Upstream, Options.Client, deadline).ConfigureAwait(false);
        await RelayAsync(client, server, filter, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// As <see cref="RelayAsync(Stream, IMessageFilter?, CancellationToken)"/>, over a connection to the server that the
    /// caller opened. Its account, if it has one, is not used: the client logs in.
    /// </summary>
    /// <exception cref="NotSupportedException">
    /// The connection already is TLS. SQL Server reads one TDS packet per TLS record, and a relay does not write packets one
    /// by one.
    /// </exception>
    public async Task RelayAsync(
        Stream client,
        ConnectedStream server,
        IMessageFilter? filter = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(server.Stream);
        await using var closingClient = client.ConfigureAwait(false);
        await using var closingServer = server.Stream.ConfigureAwait(false);
        if (server.IsTlsTerminated)
        {
            throw new NotSupportedException("a relay cannot use a connection that already is TLS: terminate the client instead");
        }

        // Some streams do not look at the token.
        await using var stopping = cancellationToken
            .UnsafeRegister(_ => Close(client, server.Stream), null)
            .ConfigureAwait(false);
        try
        {
            var relay = new Relay(filter ?? new ForwardAll(), Options.Messages);
            await RelayDriver.RunAsync(client, server.Stream, relay, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (cancellationToken.IsCancellationRequested && e is not OperationCanceledException)
        {
            throw new OperationCanceledException("the relay was stopped", e, cancellationToken);
        }

        static void Close(Stream client, Stream server)
        {
            client.Dispose();
            server.Dispose();
        }
    }

    /// <summary>
    /// Serves a client that logs in to the proxy: once <paramref name="authenticator"/> accepts it, logs in to the server
    /// and sends it the client's requests, until either closes the connection.
    /// </summary>
    /// <param name="client">The connection of the client.</param>
    /// <param name="authenticator">Decides on the login of this client. The caller still owns it.</param>
    /// <param name="filter">Sees the messages that follow the login; null for none.</param>
    /// <param name="cancellationToken">Ends the connection.</param>
    public Task TerminateAsync(
        Stream client,
        ILoginAuthenticator authenticator,
        IMessageFilter? filter = null,
        CancellationToken cancellationToken = default) =>
        TerminateAsync(client, null, authenticator, filter, cancellationToken);

    /// <summary>
    /// As <see cref="TerminateAsync(Stream, ILoginAuthenticator, IMessageFilter?, CancellationToken)"/>, over a connection to
    /// the server that the caller opened.
    /// </summary>
    public Task TerminateAsync(
        Stream client,
        ConnectedStream server,
        ILoginAuthenticator authenticator,
        IMessageFilter? filter = null,
        CancellationToken cancellationToken = default) =>
        TerminateAsync(client, (ConnectedStream?)server, authenticator, filter, cancellationToken);

    public void Dispose() => _certificate?.Dispose();

    private async Task TerminateAsync(
        Stream client,
        ConnectedStream? server,
        ILoginAuthenticator authenticator,
        IMessageFilter? filter,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(authenticator);
        var connection = new TerminatedConnection(
            Options,
            _certificate,
            client,
            server,
            authenticator,
            filter ?? new ForwardAll(),
            cancellationToken);
        await using (connection.ConfigureAwait(false))
        {
            await connection.RunAsync().ConfigureAwait(false);
        }
    }
}
