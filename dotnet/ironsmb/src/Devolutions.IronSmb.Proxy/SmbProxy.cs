using Devolutions.IronMeta.Core;
using Devolutions.IronSmb.Connector;

namespace Devolutions.IronSmb.Proxy;

/// <summary>
/// An SMB2 and SMB3 proxy between two streams: what a gateway has once it accepted a client and connected to the
/// server.
/// </summary>
public static class SmbProxy
{
    /// <summary>
    /// Relays a connection as it is, but for what the filter denies or rewrites, until either side closes it or a
    /// refused request ends it (see <see cref="SmbRelay"/>). The other side then may give its last answers, or read those, as
    /// long as it goes on (see <see cref="SmbEnding"/>). Closes both streams.
    /// </summary>
    /// <remarks>
    /// The client authenticates to the server itself. The filter sees requests that are signed, though it cannot answer
    /// or change them, and not those that are encrypted. A side whose stream fails has left, like one that closes it.
    /// </remarks>
    /// <param name="client">
    /// The connection of the client, with the framing of direct TCP. For TLS, pass a <see cref="TlsStream"/>, here and for the
    /// server: any other <see cref="System.Net.Security.SslStream"/> cannot tell its peer that nothing more comes.
    /// </param>
    /// <param name="server">The connection to the server.</param>
    /// <param name="filter">Decides on each request.</param>
    /// <param name="cancellationToken">Ends the connection.</param>
    /// <exception cref="WireFormatException">A side broke the protocol.</exception>
    public static async Task RelayAsync(
        Stream client, Stream server, IRequestFilter filter, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(server);
        var relay = new SmbRelay(filter);
        var gate = new object();
        using var ending = new SmbEnding(cancellationToken);

        // Canceled once the server has nothing more to say, whether it closes the connection or not.
        using var answered = CancellationTokenSource.CreateLinkedTokenSource(ending.Token);
        var hasClientLeft = false;

        // Whose end is that of the relay.
        Task? first = null;
        await using (client.ConfigureAwait(false))
        await using (server.ConfigureAwait(false))
        {
            // Each direction on its own: a side that does not read holds up nothing but what it is sent.
            var requests = PumpAsync(client, server, relay.FromClient, ending.Token);
            var responses = PumpAsync(server, client, relay.FromServer, answered.Token);
            await Task.WhenAll(
                EndRequestsAsync(requests), EndAsync(responses, server, client, answered.Token)).ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            await first!.ConfigureAwait(false);
        }

        // Waits for a direction to end. Which one was first is known before its end makes the other one end, by cancelling it
        // too: that is no result.
        async Task EndedAsync(Task pumping)
        {
            await pumping.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            if (Interlocked.CompareExchange(ref first, pumping, null) is null)
            {
                ending.Begin();
            }
        }

        async Task EndRequestsAsync(Task pumping)
        {
            await EndedAsync(pumping).ConfigureAwait(false);
            lock (gate)
            {
                hasClientLeft = true;
            }

            await EndIfAnsweredAsync().ConfigureAwait(false);
            await EndAsync(pumping, client, server, ending.Token).ConfigureAwait(false);
        }

        // An answer that is being written still gets to the client: only the reading ends.
        async Task EndIfAnsweredAsync()
        {
            bool isOver;
            lock (gate)
            {
                isOver = hasClientLeft && relay.IsAnswered;
            }

            if (isOver)
            {
                await answered.CancelAsync().ConfigureAwait(false);
            }
        }

        // Ends one direction: tells the side it goes to, which may have answers to give, and hears out the one it comes from.
        async Task EndAsync(Task pumping, Stream from, Stream to, CancellationToken reading)
        {
            await EndedAsync(pumping).ConfigureAwait(false);
            try
            {
                if (await SmbTransport.EndWritingAsync(to, ending.Token).ConfigureAwait(false))
                {
                    await SmbTransport.DrainAsync(from, ending, reading).ConfigureAwait(false);
                }
                else
                {
                    // Only its end tells that side.
                    await ending.CancelAsync().ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException)
            {
            }
        }

        async Task PumpAsync(
            Stream from, Stream to, Func<byte[], byte[]?> step, CancellationToken reading)
        {
            while (await ReadFrameAsync(from, ending, reading).ConfigureAwait(false) is { } frame)
            {
                byte[]? forwarded;
                lock (gate)
                {
                    forwarded = step(frame);
                }

                if (forwarded is null
                    || !await TryWriteFrameAsync(to, forwarded, ending, ending.Token).ConfigureAwait(false))
                {
                    return;
                }

                await EndIfAnsweredAsync().ConfigureAwait(false);
            }
        }
    }

    /// <summary>
    /// Terminates the connection of a client on the proxy, and makes each of its requests again on a session that the
    /// proxy set up with credentials of its own (credential injection), until the client leaves: it closes the
    /// connection, or its stream fails. Closes the stream of the client; the session stays open, without the trees and
    /// files of the client.
    /// </summary>
    /// <remarks>
    /// The filter sees every request in the clear, and may deny or rewrite any of them. Files are opened without
    /// oplocks, leases or durable handles, which belong to a connection the client does not have. Multichannel,
    /// reauthentication and compression are not offered.
    /// </remarks>
    /// <param name="client">
    /// The connection of the client, with the framing of direct TCP. For TLS, pass a <see cref="TlsStream"/>: any other
    /// <see cref="System.Net.Security.SslStream"/> cannot tell the client that nothing more comes.
    /// </param>
    /// <param name="upstream">The session to the server, an <c>SmbSession</c>.</param>
    /// <param name="options">How the proxy presents itself to the client, and whom it accepts.</param>
    /// <param name="filter">Decides on each request.</param>
    /// <param name="cancellationToken">Ends the connection.</param>
    /// <exception cref="WireFormatException">The client broke the protocol.</exception>
    /// <exception cref="TimeoutException">Nobody logged in within <see cref="InboundOptions.LoginTimeout"/>.</exception>
    public static Task TerminateAsync(
        Stream client,
        IRequestSession upstream,
        InboundOptions options,
        IRequestFilter filter,
        CancellationToken cancellationToken = default) =>
        RunAsync(client, upstream, options, filter, null, cancellationToken);

    /// <summary>
    /// Like the other, but <paramref name="pipes"/> may take over the named pipes the client opens (those of
    /// <c>IPC$</c>), each at its first write: what the client writes to the pipe and reads from it then goes to the
    /// service it returns, not to the server. No service goes on after this ends, unless it ignores its cancellation.
    /// </summary>
    /// <remarks>
    /// The filter still sees every request, before <paramref name="pipes"/> does. A pipe that is not taken is relayed
    /// as it would be without this.
    /// </remarks>
    /// <param name="client">
    /// The connection of the client, with the framing of direct TCP. For TLS, pass a <see cref="TlsStream"/>: any other
    /// <see cref="System.Net.Security.SslStream"/> cannot tell the client that nothing more comes.
    /// </param>
    /// <param name="upstream">The session to the server, an <c>SmbSession</c>.</param>
    /// <param name="options">How the proxy presents itself to the client, and whom it accepts.</param>
    /// <param name="filter">Decides on each request.</param>
    /// <param name="pipes">Decides on each pipe.</param>
    /// <param name="cancellationToken">Ends the connection, and cancels the services at once.</param>
    /// <exception cref="WireFormatException">The client broke the protocol.</exception>
    /// <exception cref="TimeoutException">Nobody logged in within <see cref="InboundOptions.LoginTimeout"/>.</exception>
    public static Task TerminateAsync(
        Stream client,
        IRequestSession upstream,
        InboundOptions options,
        IRequestFilter filter,
        IPipeInterceptor pipes,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(pipes);
        return RunAsync(client, upstream, options, filter, pipes, cancellationToken);
    }

    /// <summary>
    /// Reads a frame; null when the peer left. However it does, that is the end of a connection and no error: whether a
    /// read or a write finds out first, and how, is chance.
    /// </summary>
    internal static async ValueTask<byte[]?> ReadFrameAsync(
        Stream stream, SmbEnding ending, CancellationToken cancellationToken)
    {
        try
        {
            return await SmbTransport.ReadFrameAsync(stream, ending, cancellationToken).ConfigureAwait(false);
        }
        catch (IOException)
        {
            return null;
        }
    }

    /// <summary>Writes a frame; false when the peer left (see <see cref="ReadFrameAsync"/>).</summary>
    internal static async ValueTask<bool> TryWriteFrameAsync(
        Stream stream, byte[] frame, SmbEnding ending, CancellationToken cancellationToken)
    {
        try
        {
            await SmbTransport.WriteFrameAsync(stream, frame, ending, cancellationToken).ConfigureAwait(false);
            return true;
        }
        catch (IOException)
        {
            return false;
        }
    }

    private static async Task RunAsync(
        Stream client,
        IRequestSession upstream,
        InboundOptions options,
        IRequestFilter filter,
        IPipeInterceptor? pipes,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(upstream);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(filter);
        await using (client.ConfigureAwait(false))
        {
            using var session = new TerminatedSession(client, upstream, options, filter, pipes, cancellationToken);
            await session.RunAsync().ConfigureAwait(false);
        }
    }
}
