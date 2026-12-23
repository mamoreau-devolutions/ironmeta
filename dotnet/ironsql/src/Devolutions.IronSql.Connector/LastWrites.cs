using System.Net.Security;
using System.Net.Sockets;

namespace Devolutions.IronSql.Connector;

/// <summary>
/// Ends a connection so that the last data written gets to the peer. A socket that is closed before it read everything, or that
/// gets something afterwards, resets the connection, which drops what is still on its way.
/// </summary>
internal static class LastWrites
{
    /// <summary>How long a peer has to close its side.</summary>
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(5);

    /// <summary>
    /// Tells the peer that nothing more comes, then reads and drops what it still sends, until it closes too, for five seconds at
    /// most. Does nothing for a stream that cannot tell. Does not fail, and leaves the disposal to the caller.
    /// </summary>
    public static async Task CloseAsync(Stream stream, CancellationToken cancellationToken)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(Patience);
        if (await EndWritingAsync(stream, limit.Token).ConfigureAwait(false))
        {
            await DrainAsync(stream, limit.Token).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Tells the peer that nothing more comes, and returns whether it did. A stream in general cannot, short of closing. Does not
    /// fail.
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
                case SslStream tls:
                    await tls.ShutdownAsync().WaitAsync(cancellationToken).ConfigureAwait(false);
                    return true;
                default:
                    return false;
            }
        }
        catch (Exception e) when (IsEnd(e))
        {
            return false;
        }
    }

    /// <summary>Reads and drops what comes, until the peer closes, for five seconds at most. Does not fail.</summary>
    public static async Task DrainAsync(Stream stream, CancellationToken cancellationToken)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(Patience);
        var buffer = new byte[16 * 1024];
        try
        {
            while (await stream.ReadAsync(buffer, limit.Token).ConfigureAwait(false) != 0)
            {
            }
        }
        catch (Exception e) when (IsEnd(e))
        {
            // The peer is gone, or had its time.
        }
    }

    /// <remarks>TLS refuses a read while another one is in progress (<see cref="NotSupportedException"/>).</remarks>
    private static bool IsEnd(Exception e) =>
        e is IOException or SocketException or InvalidOperationException or OperationCanceledException or NotSupportedException;
}
