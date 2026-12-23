using System.Net.Security;
using System.Net.Sockets;

namespace Devolutions.IronSsh;

/// <summary>
/// The time that the end of a connection gives the peer for what is still queued: as long as it goes on, up to a limit. The proxy
/// is built with this file too.
/// </summary>
internal sealed class LastWrites(TimeProvider clock, TimeSpan longest)
{
    /// <summary>How long it may take without anything going through.</summary>
    public static readonly TimeSpan Patience = TimeSpan.FromSeconds(5);

    /// <summary>How long it may take in all, when it goes on slowly.</summary>
    public static readonly TimeSpan Longest = TimeSpan.FromMinutes(2);

    private readonly long _start = clock.GetTimestamp();
    private long _lastMove = clock.GetTimestamp();

    /// <summary>To call when something went out or came in, from any thread.</summary>
    public void OnMoved() => Interlocked.Exchange(ref _lastMove, clock.GetTimestamp());

    /// <summary>
    /// Tells the peer that nothing more comes, where the stream can, and returns whether it did. The peer can still send: a socket
    /// that is closed before all of it was read resets the connection, and what was just written may not get there.
    /// </summary>
    public static async Task<bool> EndWritingAsync(Stream stream)
    {
        switch (stream)
        {
            case NetworkStream network:
                network.Socket.Shutdown(SocketShutdown.Send);
                return true;
            case SslStream tls:
                await tls.ShutdownAsync().ConfigureAwait(false);
                return true;
            default:
                return false;
        }
    }

    /// <summary>
    /// Waits for a task, and returns whether it completed in time. Does not fail, neither as the task nor when it is cancelled.
    /// </summary>
    public async Task<bool> WaitAsync(Task task, CancellationToken cancellationToken)
    {
        using var stopping = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        while (!task.IsCompleted)
        {
            var idle = Patience - clock.GetElapsedTime(Interlocked.Read(ref _lastMove));
            var left = longest - clock.GetElapsedTime(_start);
            var wait = idle < left ? idle : left;
            if (wait <= TimeSpan.Zero || cancellationToken.IsCancellationRequested)
            {
                return false;
            }

            // Rounded up, as the delay itself is not.
            await Task.WhenAny(task, Task.Delay(wait + TimeSpan.FromMilliseconds(1), clock, stopping.Token)).ConfigureAwait(false);
        }

        await stopping.CancelAsync().ConfigureAwait(false);
        return true;
    }
}
