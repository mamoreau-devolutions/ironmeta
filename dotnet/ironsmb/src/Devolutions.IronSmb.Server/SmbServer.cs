using System.Net;
using System.Net.Sockets;
using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronSmb.Server;

/// <summary>
/// An SMB2 and SMB3 server for tests ([MS-SMB2] 3.3): it shares local directories and named pipes. Its connections
/// share the sessions, locks, leases and durable handles.
/// </summary>
/// <remarks>
/// It is made to test clients and proxies: it handles one request at a time, whatever the connection, and answers no
/// request about security descriptors.
/// </remarks>
public sealed partial class SmbServer : IDisposable
{
    private readonly ServerState _state;

    public SmbServer(SmbServerOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        _state = new ServerState(options);
    }

    public SmbServerOptions Options => _state.Options;

    /// <summary>
    /// Serves the connections of a listener, already started, until cancelled; then ends them all. An error of the
    /// listener itself ends this.
    /// </summary>
    /// <param name="listener">The listener, which the caller still owns.</param>
    /// <param name="cancellationToken">Stops the server.</param>
    public Task ListenAsync(TcpListener listener, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(listener);
        return ListenAsync(token => AcceptAsync(listener, token), ServeAsync, cancellationToken);
    }

    /// <summary>
    /// Serves a connection until the client ends it, then closes it. Throws when it ends otherwise: the client broke
    /// the protocol (<see cref="SmbDisconnectException"/>), or the connection.
    /// </summary>
    /// <param name="stream">
    /// The connection, which carries the framing of direct TCP. For TLS, pass a <see cref="TlsStream"/>: any other
    /// <see cref="System.Net.Security.SslStream"/> cannot tell the client that nothing more comes.
    /// </param>
    /// <param name="localEndPoint">
    /// The address the client reached, which the server reports as its network interface, unless
    /// <see cref="SmbServerOptions.NetworkInterfaces"/> has others.
    /// </param>
    /// <param name="isSecureTransport">
    /// Whether the stream is a QUIC one: see <see cref="SmbServerOptions.DisableEncryptionOverSecureTransport"/>.
    /// </param>
    /// <param name="cancellationToken">Ends the connection.</param>
    public async Task ServeAsync(
        Stream stream,
        IPEndPoint? localEndPoint = null,
        bool isSecureTransport = false,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        await using (stream.ConfigureAwait(false))
        {
            await new ServerConnection(_state, stream, localEndPoint, isSecureTransport, cancellationToken).RunAsync()
                .ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Expires every session now, as if its lifetime (<see cref="SmbServerOptions.SessionLifetime"/>) had run out:
    /// their next requests but LOGOFF, CLOSE and LOCK fail with <c>STATUS_NETWORK_SESSION_EXPIRED</c> until the client
    /// reauthenticates.
    /// </summary>
    public void ExpireSessions()
    {
        lock (_state.Gate)
        {
            foreach (var session in _state.Sessions.Values)
            {
                session.ExpiresAt = Clock.Now;
            }
        }
    }

    /// <summary>
    /// Replaces the interfaces that <c>FSCTL_QUERY_NETWORK_INTERFACE_INFO</c> reports
    /// (<see cref="SmbServerOptions.NetworkInterfaces"/>), as when those of the server change.
    /// </summary>
    public void SetNetworkInterfaces(IReadOnlyList<NetworkInterfaceInfo> interfaces)
    {
        ArgumentNullException.ThrowIfNull(interfaces);
        lock (_state.Gate)
        {
            _state.NetworkInterfaces = interfaces;
        }
    }

    /// <summary>
    /// Closes every open connection, as a network failure would: durable and persistent handles stay for the clients to
    /// reclaim.
    /// </summary>
    public void CloseConnections()
    {
        lock (_state.Gate)
        {
            foreach (var connection in _state.Connections)
            {
                connection.Close();
            }
        }
    }

    /// <summary>Closes the durable handles that still wait for their client.</summary>
    public void Dispose()
    {
        lock (_state.Gate)
        {
            _state.Clear();
        }
    }

    private async Task ListenAsync<T>(
        Func<CancellationToken, Task<T>> accept,
        Func<T, CancellationToken, Task> serve,
        CancellationToken cancellationToken)
    {
        using var ending = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var connections = new HashSet<Task>();
        try
        {
            while (true)
            {
                var client = await accept(ending.Token).ConfigureAwait(false);
                connections.RemoveWhere(static connection => connection.IsCompleted);
                connections.Add(ServeOneAsync(client));
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        finally
        {
            await ending.CancelAsync().ConfigureAwait(false);
            await Task.WhenAll(connections).ConfigureAwait(false);
        }

        async Task ServeOneAsync(T client)
        {
            // The next connection does not wait for this one.
            await Task.CompletedTask.ConfigureAwait(ConfigureAwaitOptions.ForceYielding);
            try
            {
                await serve(client, ending.Token).ConfigureAwait(false);
            }
            catch (Exception e)
            {
                Options.OnConnectionFailed?.Invoke(e);
            }
        }
    }

    /// <summary>Accepts a connection. One that ended before it was accepted is not an error of the listener.</summary>
    private static async Task<Socket> AcceptAsync(TcpListener listener, CancellationToken cancellationToken)
    {
        while (true)
        {
            try
            {
                return await listener.AcceptSocketAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (SocketException e) when (!IsOfListener(e.SocketErrorCode))
            {
                if (e.SocketErrorCode is not (SocketError.ConnectionAborted or SocketError.ConnectionReset))
                {
                    // Out of sockets or memory: some connection has to end first.
                    await Task.Delay(50, cancellationToken).ConfigureAwait(false);
                }
            }
        }
    }

    /// <summary>
    /// Whether an error of an accept is one of the listener, which stopped or never listened. The others concern one
    /// connection: on Linux, whatever its network had to say, unreachable hosts and refusals of a firewall included.
    /// </summary>
    internal static bool IsOfListener(SocketError error) => error
        is SocketError.OperationAborted or SocketError.Shutdown or SocketError.NotSocket or SocketError.InvalidArgument
        or SocketError.Fault or SocketError.NotInitialized or SocketError.OperationNotSupported;

    private async Task ServeAsync(Socket client, CancellationToken cancellationToken)
    {
        using (client)
        {
            client.NoDelay = true;
            await ServeAsync(
                new NetworkStream(client, ownsSocket: true),
                client.LocalEndPoint as IPEndPoint,
                cancellationToken: cancellationToken).ConfigureAwait(false);
        }
    }
}
