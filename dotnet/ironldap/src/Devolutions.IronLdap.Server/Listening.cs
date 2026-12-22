using System.Collections.Concurrent;
using System.Net.Sockets;

namespace Devolutions.IronLdap;

/// <summary>Accepts connections, for the test server and the proxy.</summary>
internal static class Listening
{
    /// <summary>
    /// Serves each connection of <paramref name="listener"/> with <paramref name="serve"/>, which owns the stream,
    /// until cancelled; then waits for them to end.
    /// </summary>
    public static async Task RunAsync(
        TcpListener listener,
        Func<Stream, CancellationToken, Task> serve,
        Action<Exception>? onFailure,
        CancellationToken cancellationToken)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var running = new ConcurrentDictionary<Task, bool>();
        try
        {
            while (true)
            {
                var client = await AcceptAsync(listener, stop.Token).ConfigureAwait(false);
                var task = ServeAsync(client);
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

        async Task ServeAsync(Socket client)
        {
            await Task.Yield();
            try
            {
                client.NoDelay = true;
                await serve(new NetworkStream(client, ownsSocket: true), stop.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested)
            {
            }
            catch (Exception e)
            {
                onFailure?.Invoke(e);
            }
            finally
            {
                client.Dispose();
            }
        }
    }

    /// <summary>
    /// The next connection. Errors of one connection (reset before it was accepted), or a passing shortage of sockets,
    /// do not end the listener.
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
