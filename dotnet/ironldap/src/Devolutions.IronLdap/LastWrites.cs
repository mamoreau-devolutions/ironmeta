using System.Diagnostics;
using System.Net.Security;
using System.Net.Sockets;

namespace Devolutions.IronLdap;

/// <summary>
/// Ends a connection so that what was written last gets to the peer. A socket closed before all it received was read, or
/// that receives more afterwards, resets the connection, and what is still on its way is lost. The test server is built
/// with this file too.
/// </summary>
internal static class LastWrites
{
    /// <summary>How long a peer may do nothing.</summary>
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(5);

    /// <summary>How long a peer may go on sending.</summary>
    private static readonly TimeSpan Longest = TimeSpan.FromSeconds(30);

    /// <summary>
    /// Tells the peer that nothing more follows, then drops what it still sends until it closes its side too, or had
    /// its time. Only a socket, or TLS, can tell: for another stream this does nothing. Leaves the stream to the caller
    /// to dispose, as it may still have a read in progress. Fails only as <paramref name="write"/> does.
    /// </summary>
    /// <param name="stream">The connection.</param>
    /// <param name="reading">A read in progress, or null.</param>
    /// <param name="write">
    /// Writes what is left, while what the peer sends is dropped: it may read nothing until then. Or null.
    /// </param>
    /// <param name="cancellationToken">Gives up.</param>
    public static async Task CloseAsync(
        Stream stream,
        Task? reading,
        Func<Task>? write,
        CancellationToken cancellationToken)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        long received = 0;
        var dropping = DropAsync(stream, reading, () => Interlocked.Increment(ref received), stop.Token);
        try
        {
            if (write is not null)
            {
                await write().ConfigureAwait(false);
            }

            if (await EndWritingAsync(stream, cancellationToken).ConfigureAwait(false))
            {
                await WaitAsync(dropping, () => Interlocked.Read(ref received), cancellationToken)
                    .ConfigureAwait(false);
            }
        }
        finally
        {
            await stop.CancelAsync().ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Tells the peer that nothing more follows; false when it is not worth waiting for it to close. Does not fail.
    /// </summary>
    public static async Task<bool> EndWritingAsync(Stream stream, CancellationToken cancellationToken)
    {
        try
        {
            switch (stream)
            {
                case NetworkStream network:
                    network.Socket.Shutdown(SocketShutdown.Send);
                    return true;
                case TlsStream tls:
                    await tls.ShutdownAsync().WaitAsync(Patience, cancellationToken).ConfigureAwait(false);
                    if (tls.Transport is NetworkStream transport)
                    {
                        transport.Socket.Shutdown(SocketShutdown.Send);
                    }

                    return true;
                case SslStream:
                    // TLS that the caller set up. A read is or may be in progress, and it must not end its writing at the
                    // same time (see TlsStream): the peer is not told, but gets the same time.
                    return true;
                default:
                    return false;
            }
        }
        catch (Exception)
        {
            // It is gone, or does not read.
            return false;
        }
    }

    /// <summary>Reads and drops what comes, until the end. Does not fail.</summary>
    public static async Task DropAsync(
        Stream stream,
        Task? reading,
        Action onReceived,
        CancellationToken cancellationToken)
    {
        try
        {
            if (reading is not null)
            {
                await reading.ConfigureAwait(false);
            }

            await ReadAllAsync(stream).ConfigureAwait(false);
        }
        catch (Exception) when (stream is TlsStream && !cancellationToken.IsCancellationRequested)
        {
            await DropRawAsync(stream, onReceived, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception)
        {
            // The peer is gone, or had its time.
        }

        async Task ReadAllAsync(Stream from)
        {
            var buffer = new byte[16 * 1024];
            while (await from.ReadAsync(buffer, cancellationToken).ConfigureAwait(false) > 0)
            {
                onReceived();
            }
        }
    }

    /// <summary>
    /// The same, below TLS when there is any: TLS that ended its writing may read no more.
    /// </summary>
    public static Task DropRawAsync(Stream stream, Action onReceived, CancellationToken cancellationToken) =>
        DropAsync(stream is TlsStream tls ? tls.Transport : stream, null, onReceived, cancellationToken);

    /// <summary>
    /// Waits for the task that reads to end, as long as <paramref name="received"/> changes, up to a limit. Does not
    /// fail.
    /// </summary>
    public static async Task WaitAsync(Task reading, Func<long> received, CancellationToken cancellationToken)
    {
        var start = Stopwatch.GetTimestamp();
        var (last, lastAt) = (received(), start);
        while (!reading.IsCompleted
            && !cancellationToken.IsCancellationRequested
            && Stopwatch.GetElapsedTime(start) < Longest
            && Stopwatch.GetElapsedTime(lastAt) < Patience)
        {
            using var timer = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            await Task.WhenAny(reading, Task.Delay(TimeSpan.FromSeconds(1), timer.Token)).ConfigureAwait(false);
            await timer.CancelAsync().ConfigureAwait(false);
            if (received() is var now && now != last)
            {
                (last, lastAt) = (now, Stopwatch.GetTimestamp());
            }
        }
    }
}
