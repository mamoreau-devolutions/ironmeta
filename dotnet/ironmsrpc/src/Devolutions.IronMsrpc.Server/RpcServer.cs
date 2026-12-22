using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Server;

/// <summary>
/// An RPC server of some services: over TCP, any stream, RPC over HTTP, named pipes, or any transport.
/// </summary>
public sealed class RpcServer
{
    private readonly IReadOnlyList<IRpcService> _services;
    private readonly IReadOnlyList<SyntaxId> _interfaces;
    private int _lastGroup = 0x1000;

    /// <param name="services">One service for each interface.</param>
    /// <param name="options">The defaults when null.</param>
    public RpcServer(IEnumerable<IRpcService> services, RpcServerOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        _services = [.. services];
        _interfaces = [.. _services.Select(s => s.Interface)];
        Options = options ?? new RpcServerOptions();
        _ = RpcServerOptions.FactoryFor(Options.Accounts, Options.KerberosKey, Options.SecurityContextFactory);
    }

    public RpcServerOptions Options { get; }

    /// <summary>
    /// Serves the connections of a listener, already started, until cancelled; then ends them all. An error of the listener
    /// itself ends this.
    /// </summary>
    /// <param name="listener">The listener, which the caller still owns.</param>
    /// <param name="cancellationToken">Stops the server.</param>
    public Task ListenAsync(TcpListener listener, CancellationToken cancellationToken = default) =>
        ListenAsync(listener, (stream, address, token) => ServeAsync(new StreamTransport(stream), address, token), cancellationToken);

    /// <summary>
    /// The same for RPC over HTTP v2 (<c>ncacn_http</c>, as on port 593): pairs the two connections of each virtual connection,
    /// then serves it.
    /// </summary>
    public Task ListenHttpAsync(TcpListener listener, CancellationToken cancellationToken = default)
    {
        var channels = new HttpChannels();
        return ListenAsync(
            listener,
            async (stream, address, token) =>
            {
                if (await channels.OfferAsync(stream, token).ConfigureAwait(false) is { } transport)
                {
                    await ServeAsync(transport, address, token).ConfigureAwait(false);
                }
            },
            cancellationToken);
    }

    /// <summary>
    /// The same as an RPC proxy that is also the server: the virtual connections that <paramref name="channels"/> lets in are
    /// served here, whatever server their URL names.
    /// </summary>
    public Task ListenHttpProxyAsync(
        TcpListener listener, HttpProxyChannels channels, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(channels);
        return ListenAsync(
            listener,
            async (stream, _, token) =>
            {
                if (await channels.OfferAsync(stream, token).ConfigureAwait(false) is { } connection)
                {
                    await ServeAsync(connection.Transport, token).ConfigureAwait(false);
                }
            },
            cancellationToken);
    }

    /// <summary>
    /// Serves one connection until the client closes it, then closes the transport. Throws when it ends otherwise: the client
    /// broke the protocol, or the connection.
    /// </summary>
    /// <remarks>
    /// Calls are served one at a time, in order. The other calls that come during a streaming one wait for its end.
    /// </remarks>
    public Task ServeAsync(IRpcTransport transport, CancellationToken cancellationToken = default) =>
        ServeAsync(transport, "", cancellationToken);

    /// <summary>Opens a named pipe, served on an association of its own: see <see cref="PipeServer"/>.</summary>
    public PipeServer OpenPipe() => new(ServeAsync, Options.OnFailure, Options.MaxBuffered);

    /// <summary>Serves the interfaces that have no service, when <see cref="RpcServerOptions.AcceptAnyInterface"/> lets them in.</summary>
    internal IRpcService? Fallback { get; init; }

    internal IRpcService? Find(SyntaxId syntax) =>
        _services.FirstOrDefault(s => s.Interface.Uuid == syntax.Uuid && s.Interface.Major == syntax.Major) ?? Fallback;

    private async Task ServeAsync(IRpcTransport transport, string address, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(transport);
        using var connection = new ServerConnection(
            Options,
            _interfaces,
            (uint)Interlocked.Increment(ref _lastGroup),
            (syntax, opnum) => Find(syntax)?.IsStreaming(opnum) ?? false,
            Options.SecondaryAddress ?? address);
        await new ServerSession(this, connection, transport).RunAsync(cancellationToken).ConfigureAwait(false);
    }

    private async Task ListenAsync(
        TcpListener listener, Func<Stream, string, CancellationToken, Task> serve, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(listener);
        var address = ((IPEndPoint)listener.LocalEndpoint).Port.ToString(CultureInfo.InvariantCulture);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var running = new ConcurrentDictionary<Task, bool>();
        try
        {
            while (true)
            {
                var client = await AcceptAsync(listener, stop.Token).ConfigureAwait(false);
                var task = ServeClientAsync(client);
                running.TryAdd(task, true);
                _ = task.ContinueWith(
                    ended => running.TryRemove(ended, out _),
                    CancellationToken.None,
                    TaskContinuationOptions.ExecuteSynchronously,
                    TaskScheduler.Default);
            }
        }
        finally
        {
            await stop.CancelAsync().ConfigureAwait(false);
            await Task.WhenAll(running.Keys).ConfigureAwait(false);
        }

        async Task ServeClientAsync(Socket client)
        {
            await Task.Yield();
            try
            {
                // The transport owns the stream: a channel of RPC over HTTP goes on after it was handed over.
                client.NoDelay = true;
                await serve(new NetworkStream(client, ownsSocket: true), address, stop.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested)
            {
            }
            catch (Exception e)
            {
                client.Dispose();
                Options.OnFailure?.Invoke(e);
            }
        }
    }

    /// <summary>
    /// The next connection. Errors of one connection (reset before it was accepted), or a passing shortage of sockets, do not
    /// end the listener.
    /// </summary>
    private static async Task<Socket> AcceptAsync(TcpListener listener, CancellationToken cancellationToken)
    {
        while (true)
        {
            try
            {
                return await listener.AcceptSocketAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (SocketException e) when (e.SocketErrorCode is SocketError.ConnectionAborted
                or SocketError.ConnectionReset
                or SocketError.Interrupted
                or SocketError.WouldBlock)
            {
            }
            catch (SocketException e) when (e.SocketErrorCode is SocketError.TooManyOpenSockets
                or SocketError.NoBufferSpaceAvailable)
            {
                await Task.Delay(50, cancellationToken).ConfigureAwait(false);
            }
        }
    }
}
