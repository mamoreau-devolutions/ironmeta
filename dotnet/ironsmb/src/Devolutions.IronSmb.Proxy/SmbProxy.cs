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
    /// refused request ends it (see <see cref="SmbRelay"/>). Closes both streams.
    /// </summary>
    /// <remarks>
    /// The client authenticates to the server itself. The filter sees requests that are signed, though it cannot answer
    /// or change them, and not those that are encrypted.
    /// </remarks>
    /// <param name="client">The connection of the client, with the framing of direct TCP.</param>
    /// <param name="server">The connection to the server.</param>
    /// <param name="filter">Decides on each request.</param>
    /// <param name="cancellationToken">Ends the connection.</param>
    /// <exception cref="WireFormatException">A side broke the protocol.</exception>
    /// <exception cref="IOException">A stream failed.</exception>
    public static async Task RelayAsync(
        Stream client, Stream server, IRequestFilter filter, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(server);
        var relay = new SmbRelay(filter);
        var gate = new object();
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        await using (client.ConfigureAwait(false))
        await using (server.ConfigureAwait(false))
        {
            // Each direction on its own: a side that does not read holds up nothing but what it is sent.
            var requests = PumpAsync(client, server, relay.FromClient);
            var responses = PumpAsync(server, client, relay.FromServer);
            var first = await Task.WhenAny(requests, responses).ConfigureAwait(false);
            await stop.CancelAsync().ConfigureAwait(false);
            try
            {
                await Task.WhenAll(requests, responses).ConfigureAwait(false);
            }
            catch (Exception) when (first.IsCompletedSuccessfully && !cancellationToken.IsCancellationRequested)
            {
                // The other direction, stopped here.
            }
        }

        async Task PumpAsync(Stream from, Stream to, Func<byte[], byte[]?> step)
        {
            while (await SmbTransport.ReadFrameAsync(from, stop.Token).ConfigureAwait(false) is { } frame)
            {
                byte[]? forwarded;
                lock (gate)
                {
                    forwarded = step(frame);
                }

                if (forwarded is null)
                {
                    return;
                }

                await SmbTransport.WriteFrameAsync(to, forwarded, stop.Token).ConfigureAwait(false);
            }
        }
    }

    /// <summary>
    /// Terminates the connection of a client on the proxy, and makes each of its requests again on a session that the
    /// proxy set up with credentials of its own (credential injection), until the client closes the connection. Closes
    /// the stream of the client; the session stays open, without the trees and files of the client.
    /// </summary>
    /// <remarks>
    /// The filter sees every request in the clear, and may deny or rewrite any of them. Files are opened without
    /// oplocks, leases or durable handles, which belong to a connection the client does not have. Multichannel,
    /// reauthentication and compression are not offered.
    /// </remarks>
    /// <param name="client">The connection of the client, with the framing of direct TCP.</param>
    /// <param name="upstream">The session to the server, an <c>SmbSession</c>.</param>
    /// <param name="options">How the proxy presents itself to the client, and whom it accepts.</param>
    /// <param name="filter">Decides on each request.</param>
    /// <param name="cancellationToken">Ends the connection.</param>
    /// <exception cref="WireFormatException">The client broke the protocol.</exception>
    /// <exception cref="IOException">The stream of the client failed.</exception>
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
    /// <param name="client">The connection of the client, with the framing of direct TCP.</param>
    /// <param name="upstream">The session to the server, an <c>SmbSession</c>.</param>
    /// <param name="options">How the proxy presents itself to the client, and whom it accepts.</param>
    /// <param name="filter">Decides on each request.</param>
    /// <param name="pipes">Decides on each pipe.</param>
    /// <param name="cancellationToken">Ends the connection, and cancels the services at once.</param>
    /// <exception cref="WireFormatException">The client broke the protocol.</exception>
    /// <exception cref="IOException">The stream of the client failed.</exception>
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
