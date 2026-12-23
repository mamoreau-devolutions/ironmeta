using System.Diagnostics;
using System.Net.Security;
using System.Net.Sockets;

namespace Devolutions.IronMeta.Core;

/// <summary>
/// Ends a connection so that what was written last gets to the peer. A socket closed before all it received was read, or
/// that receives more afterwards, resets the connection, and what is still on its way is lost. So a side that is done ends
/// its writing, and reads until the peer closes the connection: as long as the peer goes on, so that one that is only slow
/// loses nothing, though not for ever.
/// </summary>
public static class LastWrites
{
    /// <summary>How long a peer may do nothing.</summary>
    public static TimeSpan Patience { get; } = TimeSpan.FromSeconds(5);

    /// <summary>How long it may take in all, whatever the peer does.</summary>
    public static TimeSpan Longest { get; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// Tells the peer that nothing more follows, then drops what it still sends until it closes its side too, or had
    /// its time. Only a socket, or <see cref="TlsStream"/>, can tell: for another stream this only writes what is left.
    /// Leaves the stream to the caller to dispose, as it may still have a read in progress. Fails only as
    /// <paramref name="write"/> does.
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
        ArgumentNullException.ThrowIfNull(stream);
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
    /// Tells the peer that nothing more follows; false when it is not worth waiting for it to close. Does not fail. A read may
    /// be in progress.
    /// </summary>
    /// <remarks>
    /// The socket below a <see cref="TlsStream"/> ends its writing too, unless the stream leaves its transport open.
    /// <para>
    /// An <see cref="SslStream"/> that is no <see cref="TlsStream"/> must not end its writing while a read may be in progress.
    /// Its peer is not told, but gets the same time: it closes the connection by itself, or the time runs out.
    /// </para>
    /// </remarks>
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
                    if (tls is { LeavesTransportOpen: false, Transport: NetworkStream transport })
                    {
                        transport.Socket.Shutdown(SocketShutdown.Send);
                    }

                    return true;
                case SslStream:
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
    /// <param name="stream">The connection.</param>
    /// <param name="reading">A read in progress, or null.</param>
    /// <param name="onReceived">Called for whatever comes.</param>
    /// <param name="cancellationToken">Gives up.</param>
    public static async Task DropAsync(
        Stream stream,
        Task? reading,
        Action onReceived,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(onReceived);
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
    /// Waits for the task that reads to end, as long as <paramref name="received"/> changes at least once in
    /// <see cref="Patience"/>, up to <see cref="Longest"/>. Does not fail.
    /// </summary>
    public static async Task WaitAsync(Task reading, Func<long> received, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(reading);
        ArgumentNullException.ThrowIfNull(received);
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
