using System.Net.Sockets;

namespace Devolutions.IronSsh;

/// <summary>Joins a channel to a connection on this side.</summary>
internal static class Relay
{
    /// <summary>The time that a program on this side has to read the last output, once the server closed the channel.</summary>
    private static readonly TimeSpan Linger = TimeSpan.FromSeconds(30);

    /// <summary>
    /// Copies both ways, then closes both. The end of one direction is passed on, and the other one goes on; an error, or the
    /// channel closing, ends both. It does not fail: the two ends are told by being closed.
    /// </summary>
    public static async Task JoinAsync(SshChannel channel, Stream local)
    {
        var remote = channel.AsStream();
        void Close()
        {
            channel.Dispose();
            local.Dispose();
        }

        async Task GuardAsync(Func<Task> copy)
        {
            try
            {
                await copy().ConfigureAwait(false);
            }
            catch (Exception e) when (e is IOException or SocketException or ObjectDisposedException
                or OperationCanceledException or InvalidOperationException)
            {
                Close();
            }
        }

        var down = GuardAsync(async () =>
        {
            await remote.CopyToAsync(local).ConfigureAwait(false);
            await local.FlushAsync().ConfigureAwait(false);
            if (local is NetworkStream network)
            {
                network.Socket.Shutdown(SocketShutdown.Send);
            }
            else
            {
                // It cannot be told otherwise.
                Close();
            }
        });
        var up = GuardAsync(async () =>
        {
            try
            {
                await local.CopyToAsync(remote).ConfigureAwait(false);
                channel.EndInput();
            }
            catch (SshException) when (channel.Closed.IsCompleted)
            {
                // The server takes nothing any more, but its last output may still be on its way. The rest is
                // read and dropped: a socket closed with something unread would lose what was sent to it.
                await local.CopyToAsync(Stream.Null).ConfigureAwait(false);
            }
        });
        var closed = CloseWithChannelAsync();
        await Task.WhenAll(up, down).ConfigureAwait(false);
        Close();
        await closed.ConfigureAwait(false);

        async Task CloseWithChannelAsync()
        {
            // The server takes nothing any more: no use in reading what this side still sends.
            await channel.Closed.ConfigureAwait(false);
            await down.ConfigureAwait(false);
            try
            {
                // Something sent to a closed socket would lose what the program has not read yet.
                await up.WaitAsync(Linger).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
            }

            Close();
        }
    }
}
