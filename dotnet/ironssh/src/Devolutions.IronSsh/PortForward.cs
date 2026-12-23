using System.Net;
using System.Net.Sockets;
using Devolutions.IronSsh.Connector;

namespace Devolutions.IronSsh;

/// <summary>
/// A forwarding that runs by itself, until it is disposed of or the connection to the server ends. The connections made before
/// that go on.
/// </summary>
public sealed class PortForward : IDisposable
{
    /// <summary>Ends the listening only: a connection whose channel is still being opened goes on.</summary>
    private readonly CancellationTokenSource _stopping = new();

    /// <summary>The connection to the server ended, and with it whatever is still being set up.</summary>
    private readonly CancellationTokenSource _disconnected = new();
    private readonly IDisposable _listener;

    private PortForward(IDisposable listener) => _listener = listener;

    /// <summary>Where this side listens, for a local or dynamic forwarding.</summary>
    public EndPoint? LocalEndPoint { get; private init; }

    /// <summary>The port where the server listens, for a remote forwarding.</summary>
    public uint RemotePort { get; private init; }

    /// <summary>Completes when the forwarding ends. It does not fail.</summary>
    public Task Completion { get; private set; } = Task.CompletedTask;

    public void Dispose()
    {
        // The source has no timer and no wait handle: it needs no disposal, and may be used again here.
        _stopping.Cancel();
        _listener.Dispose();
    }

    /// <summary>Listens on this side, and hands each connection to <paramref name="serve"/>.</summary>
    internal static PortForward Listen(EndPoint endPoint, Connection connection, Func<Socket, CancellationToken, Task> serve)
    {
        var socket = new Socket(
            endPoint.AddressFamily,
            SocketType.Stream,
            endPoint is IPEndPoint ? ProtocolType.Tcp : ProtocolType.Unspecified);
        try
        {
            socket.Bind(endPoint);
            socket.Listen();
        }
        catch
        {
            socket.Dispose();
            throw;
        }

        var forward = new PortForward(socket) { LocalEndPoint = socket.LocalEndPoint };
        forward.Start(connection, async token =>
        {
            while (true)
            {
                var client = await AcceptAsync(socket.AcceptAsync, token).ConfigureAwait(false);
                _ = Task.Run(() => ServeAsync(client, () => serve(client, forward._disconnected.Token)), CancellationToken.None);
            }
        });
        return forward;
    }

    /// <summary>
    /// The next connection that <paramref name="accept"/> gives. A client that left before it was accepted is skipped, and a
    /// shortage of sockets waits shortly: neither says anything about the listener, whose own failures are thrown.
    /// </summary>
    internal static async Task<Socket> AcceptAsync(Func<CancellationToken, ValueTask<Socket>> accept, CancellationToken token)
    {
        while (true)
        {
            try
            {
                return await accept(token).ConfigureAwait(false);
            }
            catch (SocketException e) when (e.SocketErrorCode is SocketError.ConnectionReset or SocketError.ConnectionAborted)
            {
                // That client left already.
            }
            catch (SocketException e) when (e.SocketErrorCode is SocketError.TooManyOpenSockets or SocketError.NoBufferSpaceAvailable)
            {
                await Task.Delay(100, token).ConfigureAwait(false);
            }
        }
    }

    /// <summary>Takes the connections of a remote forwarding to <paramref name="connect"/>.</summary>
    internal static PortForward Accept(
        RemoteListener listener, Connection connection, Func<CancellationToken, ValueTask<Stream>> connect)
    {
        var forward = new PortForward(listener) { RemotePort = listener.Port };
        forward.Start(connection, async token =>
        {
            while (await listener.AcceptAsync(token).ConfigureAwait(false) is { } accepted)
            {
                _ = Task.Run(
                    () => ServeAsync(accepted.Channel, async () =>
                    {
                        var stream = await connect(forward._disconnected.Token).ConfigureAwait(false);
                        await Relay.JoinAsync(accepted.Channel, stream).ConfigureAwait(false);
                    }),
                    CancellationToken.None);
            }
        });
        return forward;
    }

    private void Start(Connection connection, Func<CancellationToken, Task> run)
    {
        Completion = Task.Run(() => RunAsync(run));
        _ = connection.Ended.ContinueWith(
            static (_, state) =>
            {
                var forward = (PortForward)state!;
                forward.Dispose();
                forward._disconnected.Cancel();
            },
            this,
            CancellationToken.None,
            TaskContinuationOptions.None,
            TaskScheduler.Default);
    }

    private async Task RunAsync(Func<CancellationToken, Task> run)
    {
        try
        {
            await run(_stopping.Token).ConfigureAwait(false);
        }
        catch (Exception e) when (e is OperationCanceledException or ObjectDisposedException or SocketException)
        {
        }
        finally
        {
            _listener.Dispose();
        }
    }

    /// <summary>Serves one connection: its failure is that connection's only.</summary>
    internal static async Task ServeAsync(IDisposable accepted, Func<Task> serve)
    {
        try
        {
            await serve().ConfigureAwait(false);
        }
        catch (Exception e) when (e is IOException or SocketException or OperationCanceledException or ObjectDisposedException
            or SshConnectionException or InvalidDataException)
        {
        }
        finally
        {
            accepted.Dispose();
        }
    }
}
