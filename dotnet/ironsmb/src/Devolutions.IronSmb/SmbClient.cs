using System.Net;
using System.Net.Sockets;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronSmb;

/// <summary>
/// An SMB connection to a server, after NEGOTIATE. Safe to use from several threads: concurrent requests share the
/// connection. Disposing it closes the connection, and those its sessions opened (channels, reconnections).
/// </summary>
public sealed class SmbClient : IAsyncDisposable, IDisposable
{
    /// <summary>Largest read, write or transaction this client issues in one request.</summary>
    private const uint MaxIoSizeLimit = 8 * 1024 * 1024;

    /// <summary>The same, without multi-credit requests.</summary>
    private const uint SmallMtu = 65536;

    private readonly Endpoint? _endpoint;
    private readonly NetworkCredential? _connectionCredential;
    private readonly uint _maxRead;
    private readonly uint _maxWrite;
    private readonly uint _maxTransact;
    private readonly object _lock = new();
    private readonly List<SmbClient> _owned = [];
    private Task? _closing;
    private bool _disposed;

    private SmbClient(
        Connection connection,
        ConnectionInfo info,
        SmbClientOptions options,
        Endpoint? endpoint,
        ConnectedStream connected)
    {
        SecurityContextFactory = new ConnectionFactory(
            options.SecurityContextFactory ?? SspiSecurityContextFactory.Instance, connected);
        _connectionCredential = connected.Credential;
        Connection = connection;
        ConnectionInfo = info;
        Options = options;
        _endpoint = endpoint;
        var cap = info.SupportsLargeMtu ? MaxIoSizeLimit : SmallMtu;
        _maxRead = Math.Clamp(info.MaxReadSize, 1, cap);
        _maxWrite = Math.Clamp(info.MaxWriteSize, 1, cap);
        _maxTransact = Math.Clamp(info.MaxTransactSize, 1, cap);
    }

    /// <summary>What was negotiated.</summary>
    public ConnectionInfo ConnectionInfo { get; }

    /// <summary>The options the client negotiated with.</summary>
    public SmbClientOptions Options { get; }

    public Dialect Dialect => ConnectionInfo.Dialect;

    /// <summary>Authenticates on this connection.</summary>
    internal ISecurityContextFactory SecurityContextFactory { get; }

    /// <summary>The name of the server, for its service principal name and the share paths.</summary>
    public string ServerName => ConnectionInfo.ServerName;

    /// <summary>The largest read in one request, which the credits that the server grants can pay for.</summary>
    public uint MaxReadSize => Math.Min(_maxRead, Connection.AffordableSize);

    /// <summary>The largest write in one request, as for reads.</summary>
    public uint MaxWriteSize => Math.Min(_maxWrite, Connection.AffordableSize);

    /// <summary>The largest query, listing or control output in one request, as for reads.</summary>
    public uint MaxTransactSize => Math.Min(_maxTransact, Connection.AffordableSize);

    /// <summary>
    /// Timeout of each request of this connection, at first <see cref="SmbClientOptions.RequestTimeout"/>; the
    /// connections made from this one later (channels, reconnections) take that of the options.
    /// </summary>
    public TimeSpan? RequestTimeout
    {
        get => Connection.RequestTimeout;
        set => Connection.RequestTimeout = value;
    }

    /// <summary>Whether the connection is still there.</summary>
    public bool IsConnected => !Connection.IsClosed;

    /// <summary>
    /// Whether <see cref="ReconnectAsync"/> knows where to connect: not for a client made over a stream, unless its
    /// options have a <see cref="SmbClientOptions.Connector"/>.
    /// </summary>
    public bool CanReconnect => _endpoint is not null;

    internal Connection Connection { get; }

    /// <summary>The server's address, when the client connected over TCP itself.</summary>
    internal IPEndPoint? Peer { get; private init; }

    /// <summary>The port of the server.</summary>
    internal int Port => _endpoint?.Port ?? Options.Port;

    /// <summary>Connects to a server and negotiates.</summary>
    /// <param name="server">
    /// The name of the server, for its service principal name and the share paths. It is also where to connect, unless
    /// the options have a <see cref="SmbClientOptions.Host"/>.
    /// </param>
    /// <param name="options">Settings; the default ones when null.</param>
    /// <param name="cancellationToken">Gives up.</param>
    public static Task<SmbClient> ConnectAsync(
        string server, SmbClientOptions? options = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(server);
        options ??= new SmbClientOptions();
        return ConnectAsync(EndpointOf(server, options), server, options, cancellationToken);
    }

    /// <summary>
    /// Negotiates over a connection (Direct TCP framing), which the client owns from now on, even when this fails.
    /// </summary>
    /// <param name="stream">
    /// The connection. For TLS, pass a <see cref="TlsStream"/>: any other <see cref="System.Net.Security.SslStream"/> cannot
    /// tell the server that nothing more comes when the client is closed.
    /// </param>
    /// <param name="serverName">The name of the server, for its service principal name and the share paths.</param>
    /// <param name="options">Settings; the default ones when null.</param>
    /// <param name="cancellationToken">Gives up.</param>
    public static Task<SmbClient> ConnectAsync(
        Stream stream,
        string serverName,
        SmbClientOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentException.ThrowIfNullOrEmpty(serverName);
        options ??= new SmbClientOptions();
        var endpoint = options.Connector is null ? null : EndpointOf(serverName, options);
        return WithTimeoutAsync(
            token => NegotiateAsync(new ConnectedStream(stream), serverName, options, endpoint, false, token),
            options.ConnectTimeout,
            serverName,
            cancellationToken);
    }

    /// <summary>
    /// Connects again to the same server with the same options (and so the same <c>ClientGuid</c>), to reclaim durable
    /// handles after this connection was lost.
    /// </summary>
    public Task<SmbClient> ReconnectAsync(CancellationToken cancellationToken = default) => _endpoint is { } endpoint
        ? ConnectAsync(endpoint, ServerName, Options, cancellationToken)
        : throw new InvalidOperationException("a client made over a stream cannot reconnect on its own");

    /// <summary>
    /// Oplock and lease breaks the server sends for the opens of this connection, from now on. The client acknowledges
    /// them itself; this tells an application to drop what it cached (<see cref="SmbFile.Caching"/> shows the new
    /// state).
    /// </summary>
    public BreakSubscription SubscribeBreaks() => Connection.Breaks.Subscribe();

    /// <summary>Sends an ECHO request.</summary>
    public async Task EchoAsync(CancellationToken cancellationToken = default)
    {
        var response = await Connection.SendAsync(new Request(new EchoRequest()), cancellationToken)
            .ConfigureAwait(false);
        response.Check(Command.Echo);
    }

    /// <summary>
    /// Authenticates a new session. The session keeps the credential, to reauthenticate when the server reports that
    /// the session expired.
    /// </summary>
    /// <param name="credential">The user.</param>
    /// <param name="previousSessionId">
    /// The session this one replaces, lost with its connection ([MS-SMB2] 3.2.4.2.3): the server ends it at once, so
    /// its durable opens can be reclaimed without waiting for the server to notice that the old connection is gone. 0
    /// for none.
    /// </param>
    /// <param name="cancellationToken">Gives up.</param>
    /// <exception cref="SmbStatusException">The server refused the user.</exception>
    /// <exception cref="System.Security.Authentication.AuthenticationException">
    /// The security package failed, for want of a KDC for instance.
    /// </exception>
    public async Task<SmbSession> AuthenticateAsync(
        SmbCredential credential, ulong previousSessionId = 0, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(credential);
        credential = credential.WithCapturedUser();
        using var setup = SessionSetup.Create(
            ConnectionInfo, CredentialHere(credential), SecurityContextFactory, previousSessionId);
        var step = await RunSessionSetupAsync(setup, null, false, cancellationToken).ConfigureAwait(false);
        return step is SessionStep.Established { Info: var info }
            ? new SmbSession(this, info, credential)
            : throw new SmbProtocolException("SESSION_SETUP ended without a session");
    }

    /// <summary>
    /// Closes the connection. The server gets the requests that were written before, in the background: it may take them slowly,
    /// but not pause for five seconds, nor take more than thirty.
    /// </summary>
    public void Dispose() => _ = CloseAsync();

    /// <summary>
    /// Closes the connection, once the server has the requests that were written before, or took too long (see
    /// <see cref="Dispose"/>).
    /// </summary>
    public ValueTask DisposeAsync() => new(CloseAsync());

    /// <summary>Closes it once: other calls wait for the first one, and do not cut it short.</summary>
    private Task CloseAsync()
    {
        Task<Task> first;
        Task closing;
        lock (_lock)
        {
            if (_closing is not null)
            {
                return _closing;
            }

            first = new Task<Task>(CloseOnceAsync);
            _closing = closing = first.Unwrap();
        }

        first.RunSynchronously(TaskScheduler.Default);
        return closing;
    }

    private Task CloseOnceAsync()
    {
        SmbClient[] owned;
        lock (_lock)
        {
            _disposed = true;
            owned = [.. _owned];
            _owned.Clear();
        }

        return Task.WhenAll(
            [.. owned.Select(client => client.CloseAsync()), Connection.CloseAsync("the client was disposed")]);
    }

    /// <summary>
    /// Connects to another address of the server, with the same options. <paramref name="reachTimeout"/> limits the
    /// transport's part of it: how long an address that nothing answers on is tried.
    /// </summary>
    internal async Task<SmbClient> ConnectOtherAsync(
        IPEndPoint address, TimeSpan? reachTimeout, CancellationToken cancellationToken)
    {
        var endpoint = new Endpoint(
            _endpoint?.Connector ?? Options.Connector ?? SmbTcpConnector.Instance,
            address.Address.ToString(),
            address.Port);
        return await ConnectAsync(endpoint, ServerName, Options, cancellationToken, reachTimeout).ConfigureAwait(false);
    }

    /// <summary>Makes <paramref name="client"/> close with this one.</summary>
    internal void Own(SmbClient client)
    {
        lock (_lock)
        {
            if (!_disposed)
            {
                _owned.Add(client);
                return;
            }
        }

        client.Dispose();
        ObjectDisposedException.ThrowIf(true, this);
    }

    /// <summary>
    /// What authenticates as <paramref name="credential"/> on this connection: a credential that came with the
    /// connection also takes the place of nobody. <see cref="SecurityContextFactory"/> sees to the others.
    /// </summary>
    internal SmbCredential CredentialHere(SmbCredential credential) =>
        credential.IsAnonymous && _connectionCredential is { } own ? new SmbCredential(own) : credential;

    /// <summary>
    /// Runs a SESSION_SETUP exchange to its end. For a reauthentication, <paramref name="crypto"/> signs or encrypts
    /// the requests.
    /// </summary>
    internal async Task<SessionStep> RunSessionSetupAsync(
        SessionSetup setup, SessionCrypto? crypto, bool encrypt, CancellationToken cancellationToken)
    {
        var request = await setup.StartAsync(cancellationToken).ConfigureAwait(false);
        while (true)
        {
            byte[] sent = [];
            var response = await Connection.SendAsync(
                new Request(request)
                {
                    SessionId = setup.SessionId,
                    Session = crypto,
                    Encrypt = encrypt,
                    Sent = message => sent = message,
                },
                cancellationToken).ConfigureAwait(false);
            setup.RequestSent(sent);
            var step = await setup.ResponseReceivedAsync(response.Raw, cancellationToken).ConfigureAwait(false);
            if (step is not SessionStep.Send next)
            {
                return step;
            }

            request = next.Request;
        }
    }

    private static Endpoint EndpointOf(string server, SmbClientOptions options) =>
        new(options.Connector ?? SmbTcpConnector.Instance, options.Host ?? server, options.Port);

    private static Task<SmbClient> ConnectAsync(
        Endpoint endpoint,
        string serverName,
        SmbClientOptions options,
        CancellationToken cancellationToken,
        TimeSpan? reachTimeout = null) =>
        WithTimeoutAsync(
            async token =>
            {
#if NET9_0_OR_GREATER
                if (endpoint.Connector is SmbQuicConnector connector)
                {
                    return await ConnectQuicAsync(connector, endpoint, serverName, options, reachTimeout, token)
                        .ConfigureAwait(false);
                }
#endif

                var connected = await WithTimeoutAsync(
                    async limited => await endpoint.Connector.ConnectAsync(endpoint.Host, endpoint.Port, limited)
                        .ConfigureAwait(false),
                    reachTimeout ?? options.ConnectTimeout,
                    endpoint.Host,
                    token).ConfigureAwait(false);
                return await NegotiateAsync(connected, serverName, options, endpoint, false, token)
                    .ConfigureAwait(false);
            },
            options.ConnectTimeout,
            endpoint.Host,
            cancellationToken);

#if NET9_0_OR_GREATER
    private static async Task<SmbClient> ConnectQuicAsync(
        SmbQuicConnector connector,
        Endpoint endpoint,
        string serverName,
        SmbClientOptions options,
        TimeSpan? reachTimeout,
        CancellationToken cancellationToken)
    {
        // No other dialect runs over QUIC, whatever the options offer.
        if (!options.Dialects.Contains(Dialect.Smb311))
        {
            throw new ArgumentException("SMB over QUIC needs SMB 3.1.1, which the options do not offer");
        }

        // The platforms of the connector: whoever made it has one.
#pragma warning disable CA1416
        var connected = await WithTimeoutAsync(
            async limited => await connector.ConnectAsync(endpoint.Host, endpoint.Port, serverName, limited)
                .ConfigureAwait(false),
            reachTimeout ?? options.ConnectTimeout,
            endpoint.Host,
            cancellationToken).ConfigureAwait(false);
        var offersSecurity = connector.AcceptTransportSecurity;
#pragma warning restore CA1416
        return await NegotiateAsync(
            connected,
            serverName,
            options with { Dialects = [Dialect.Smb311] },
            endpoint,
            offersSecurity,
            cancellationToken).ConfigureAwait(false);
    }
#endif

    private static async Task<T> WithTimeoutAsync<T>(
        Func<CancellationToken, Task<T>> connect,
        TimeSpan timeout,
        string host,
        CancellationToken cancellationToken)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(timeout);
        try
        {
            return await connect(limit.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException e) when (
            limit.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException($"`{host}` did not answer in time", e);
        }
    }

    /// <param name="connected">The connection.</param>
    /// <param name="serverName">The name of the server.</param>
    /// <param name="options">What to offer.</param>
    /// <param name="endpoint">Where to connect again.</param>
    /// <param name="transportSecurity">
    /// Offers the transport's security in place of SMB encryption (a QUIC stream).
    /// </param>
    /// <param name="cancellationToken">Gives up.</param>
    private static async Task<SmbClient> NegotiateAsync(
        ConnectedStream connected,
        string serverName,
        SmbClientOptions options,
        Endpoint? endpoint,
        bool transportSecurity,
        CancellationToken cancellationToken)
    {
        var peer = connected.Stream switch
        {
            NetworkStream { Socket: var socket } => socket.RemoteEndPoint as IPEndPoint,
            IPeerStream stream => stream.Peer,
            _ => null,
        };
        var connection = Connection.Start(connected.Stream);
        try
        {
            connection.RequestTimeout = options.RequestTimeout;
            var negotiator = new Negotiator(options, serverName, transportSecurity);
            byte[] sent = [];
            var response = await connection.SendAsync(
                new Request(negotiator.Request) { Sent = message => sent = message }, cancellationToken)
                .ConfigureAwait(false);
            negotiator.RequestSent(sent);
            var info = negotiator.ResponseReceived(response.Raw);
            connection.LargeMtu = info.SupportsLargeMtu;
            connection.Compression = info.Compression;
            return new SmbClient(connection, info, options, endpoint, connected) { Peer = peer };
        }
        catch (Exception e)
        {
            connection.Close($"the negotiation failed: {e.Message}");
            throw;
        }
    }

    /// <summary>Authenticates with the credential and the KDC of a connection, if it came with them.</summary>
    private sealed class ConnectionFactory(ISecurityContextFactory inner, ConnectedStream connection)
        : ISecurityContextFactory
    {
        public ISecurityContext CreateClient(ClientSecurityOptions options) =>
            inner.CreateClient(options.For(connection));

        public ISecurityContext CreateServer(ServerSecurityOptions options) => inner.CreateServer(options);
    }

    private sealed record Endpoint(IStreamConnector Connector, string Host, int Port);
}
