using System.Net.Security;
using System.Net.Sockets;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronWmi.WinRm.Server;

/// <summary>
/// The end of a connection that the server closes. A socket that is closed before everything was read, or that gets something
/// afterwards, resets the connection, and an answer that is still on its way is lost. So the server ends its sending half, and
/// reads until the client closes the connection too.
/// </summary>
internal static class Ending
{
    /// <summary>How long the client may take for that.</summary>
    private static readonly TimeSpan s_limit = TimeSpan.FromSeconds(5);

    /// <summary>
    /// Ends <paramref name="stream"/>. Does not fail. Streams other than those of TCP and TLS cannot end one half only: they are
    /// left as they are.
    /// </summary>
    /// <param name="stream">The connection, which nothing writes to anymore.</param>
    /// <param name="transport">What is below TLS; otherwise the same.</param>
    /// <param name="drain">Reads until the client closes the connection.</param>
    /// <param name="cancellationToken">Gives up.</param>
    public static async Task EndAsync(
        Stream stream, Stream transport, Func<CancellationToken, Task> drain, CancellationToken cancellationToken)
    {
        if (stream is not (SslStream or NetworkStream))
        {
            return;
        }

        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(s_limit);

        // Both at once: a client may write before it reads again.
        await Task.WhenAll(EndWritingAsync(), drain(limit.Token)).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);

        async Task EndWritingAsync()
        {
            if (stream is SslStream { IsAuthenticated: true } tls)
            {
                await ProcessUser.RunAsync(tls.ShutdownAsync).WaitAsync(limit.Token).ConfigureAwait(false);
            }

            (transport as NetworkStream)?.Socket.Shutdown(SocketShutdown.Send);
        }
    }

    /// <summary>Reads what still comes, and drops it.</summary>
    public static async Task DrainAsync(Stream stream, CancellationToken cancellationToken)
    {
        var buffer = new byte[4096];
        while (await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false) > 0)
        {
        }
    }
}
