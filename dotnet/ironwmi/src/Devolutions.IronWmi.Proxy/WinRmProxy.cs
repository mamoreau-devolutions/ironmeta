using Devolutions.IronMeta.Core;
using Devolutions.IronWmi.WinRm;
using Devolutions.IronWmi.WinRm.Server;
using Devolutions.IronWmi.WsCim;
using Devolutions.IronWmi.WsMan;

namespace Devolutions.IronWmi.Proxy;

/// <summary>
/// The server for a client, and the credentials to use there: the client never holds them. Null refuses its requests.
/// </summary>
public delegate ValueTask<WinRmOptions?> WinRmUpstream(ClientIdentity client, CancellationToken cancellationToken);

/// <summary>
/// A proxy, to serve with a <see cref="WinRmServer"/>, which authenticates the clients. It checks each request with a
/// policy, and forwards it with other credentials. Each client connection has its own to the server, opened with its first
/// request.
/// </summary>
public sealed class WinRmProxy : IWinRmService
{
    /// <summary>The same server and credentials for every client.</summary>
    /// <param name="upstream">The server and the credentials.</param>
    /// <param name="policy">What clients may do; everything by default.</param>
    public WinRmProxy(WinRmOptions upstream, IWinRmPolicy? policy = null)
        : this((_, _) => ValueTask.FromResult<WinRmOptions?>(upstream), policy)
    {
        ArgumentNullException.ThrowIfNull(upstream);
    }

    /// <summary>A server and credentials by client.</summary>
    /// <param name="upstream">Gives them, at the first request of a connection.</param>
    /// <param name="policy">What clients may do; everything by default.</param>
    public WinRmProxy(WinRmUpstream upstream, IWinRmPolicy? policy = null)
    {
        ArgumentNullException.ThrowIfNull(upstream);
        Upstream = upstream;
        Policy = policy ?? new AllowAll();
    }

    public WinRmUpstream Upstream { get; }

    public IWinRmPolicy Policy { get; }

    /// <summary>Told of the requests refused, with the reason. Called concurrently.</summary>
    public Action<ClientIdentity, RequestInfo, string>? OnDenied { get; init; }

    /// <summary>
    /// Told why the server could not be reached or did not answer: the client only learns that it failed. Called
    /// concurrently.
    /// </summary>
    public Action<ClientIdentity, Exception>? OnFailure { get; init; }

    /// <summary>The same proxy, which reaches the server with <paramref name="connector"/>.</summary>
    public WinRmProxy Over(IStreamConnector connector)
    {
        ArgumentNullException.ThrowIfNull(connector);
        var upstream = Upstream;
        return new WinRmProxy(
            async (client, token) => await upstream(client, token).ConfigureAwait(false) is { } options
                ? options with { Connector = connector }
                : null,
            Policy)
        {
            OnDenied = OnDenied,
            OnFailure = OnFailure,
        };
    }

    /// <summary>
    /// The same proxy for one client connection, over a connection to the server that is already open. When the server
    /// closes it, the requests that follow fail. The caller closes it if no request came.
    /// </summary>
    public WinRmProxy Over(ConnectedStream connection) => Over(new OpenConnection(connection));

    /// <inheritdoc />
    public IWinRmSession OpenSession(ClientIdentity identity) => new ProxySession(this, identity);

    private sealed class OpenConnection(ConnectedStream connection) : IStreamConnector
    {
        private int _isUsed;

        public ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken) =>
            Interlocked.Exchange(ref _isUsed, 1) == 0
                ? ValueTask.FromResult(connection)
                : throw new IOException("the connection to the server was used");
    }
}
