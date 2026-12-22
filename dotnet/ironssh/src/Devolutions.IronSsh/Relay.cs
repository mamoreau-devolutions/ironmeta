using System.Net.Sockets;

namespace Devolutions.IronSsh;

/// <summary>Joins a channel to a connection on this side.</summary>
internal static class Relay
{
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
            await local.CopyToAsync(remote).ConfigureAwait(false);
            channel.EndInput();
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
            Close();
        }
    }
}
