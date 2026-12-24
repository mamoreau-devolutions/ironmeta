using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Server;

namespace Devolutions.IronMsrpc.Proxy;

/// <summary>
/// Opens the association of a terminating proxy to the server.
/// </summary>
/// <param name="client">The client that the proxy authenticated; null if it did not authenticate.</param>
/// <param name="interfaces">What the client has bound so far, to bind too. The proxy adds later ones itself.</param>
/// <param name="cancellationToken">Canceled when the client leaves.</param>
/// <returns>A connection bound without NDR64, which the proxy then owns.</returns>
public delegate Task<RpcClient> ConnectServerAsync(
    ClientIdentity? client, IReadOnlyList<SyntaxId> interfaces, CancellationToken cancellationToken);

/// <summary>
/// Stands between an RPC client and a server, over any transports: TCP or any stream (<see cref="StreamTransport"/>), RPC over
/// HTTP (<see cref="HttpChannels"/>, <see cref="HttpProxyChannels"/>, <see cref="HttpTransport"/>), or named pipes
/// (<see cref="PipeServer"/>).
/// </summary>
public static class RpcProxy
{
    /// <summary>
    /// Relays a connection until either side closes it, then closes both. The client and the server authenticate each other:
    /// the filter of the relay sees every call, but not the stubs that are sealed.
    /// </summary>
    /// <remarks>
    /// What one side wrote last still goes to the other one, which then learns that nothing more comes. That
    /// lasts until both close the connection, as long as something moves: 5 seconds at most without anything, 30 in all
    /// (<see cref="LastWrites"/>).
    /// <para>
    /// Throws a <see cref="TimeoutException"/> when the client has not logged in within <see cref="Relay.LoginTimeout"/>.
    /// </para>
    /// </remarks>
    /// <param name="client">The client's connection. Closed at the end.</param>
    /// <param name="server">The connection to the server. Closed at the end.</param>
    /// <param name="relay">Decides what passes, for this connection only.</param>
    /// <param name="cancellationToken">Ends the connection.</param>
    public static async Task RelayAsync(
        IRpcTransport client, IRpcTransport server, Relay relay, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(server);
        ArgumentNullException.ThrowIfNull(relay);
        using var ending = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var stop = ending.Token;
        using var toClient = new SemaphoreSlim(1);
        var moved = 0L;
        Task? endingClient = null, endingServer = null;
        var upstream = PumpAsync(client, relay.FromClient);
        var downstream = PumpAsync(server, relay.FromServer);
        try
        {
            var late = LoginRanOutAsync();
            var first = await Task.WhenAny(upstream, downstream, late).ConfigureAwait(false);
            if (first == late)
            {
                await late.ConfigureAwait(false);
                throw new TimeoutException("the client did not log in in time");
            }

            var finishing = Task.WhenAll(FinishUpstreamAsync(), FinishDownstreamAsync());
            await LastWrites.WaitAsync(finishing, () => Interlocked.Read(ref moved), cancellationToken).ConfigureAwait(false);
            await ending.CancelAsync().ConfigureAwait(false);
            await finishing.ConfigureAwait(false);
            await first.ConfigureAwait(false);
        }
        finally
        {
            await ending.CancelAsync().ConfigureAwait(false);
            await client.DisposeAsync().ConfigureAwait(false);
            await server.DisposeAsync().ConfigureAwait(false);

            // The other direction fails, now that its connections are closed.
            await ((Task)Task.WhenAll(upstream, downstream))
                .ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }

        // Ends once the time to log in is over, unless the client has.
        async Task LoginRanOutAsync()
        {
            await Task.Delay(relay.LoginTimeout, relay.Clock, stop).ConfigureAwait(false);
            bool isLoggedIn;
            lock (relay)
            {
                isLoggedIn = relay.IsLoggedIn;
            }

            if (isLoggedIn)
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, stop).ConfigureAwait(false);
            }
        }

        async Task FinishUpstreamAsync()
        {
            await ((Task)upstream).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);

            // After a denied call that ends the connection, or an error of the relay, nothing passes any more. Else what the
            // server still answers does.
            if (upstream is { IsCompletedSuccessfully: true, Result: true }
                || upstream.Exception?.InnerException is not (null or IOException))
            {
                await EndClientAsync().ConfigureAwait(false);
            }

            await EndServerAsync().ConfigureAwait(false);
            await client.DropAsync(Progress, stop).ConfigureAwait(false);
        }

        async Task FinishDownstreamAsync()
        {
            await ((Task)downstream).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            await EndClientAsync().ConfigureAwait(false);
            await EndServerAsync().ConfigureAwait(false);
            await server.DropAsync(Progress, stop).ConfigureAwait(false);
        }

        void Progress() => Interlocked.Increment(ref moved);

        // Each once: the second time would fail.
        Task EndClientAsync()
        {
            lock (relay)
            {
                return endingClient ??= EndSendingToClientAsync();
            }
        }

        Task EndServerAsync()
        {
            lock (relay)
            {
                return endingServer ??= EndSendingAsync(server);
            }
        }

        async Task EndSendingToClientAsync()
        {
            try
            {
                await toClient.WaitAsync(stop).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }

            await EndSendingAsync(client).ConfigureAwait(false);
            toClient.Release();
        }

        // Does not fail.
        async Task EndSendingAsync(IRpcTransport to)
        {
            try
            {
                if (!await to.EndSendingAsync(stop).ConfigureAwait(false))
                {
                    await to.DisposeAsync().ConfigureAwait(false);
                }
            }
            catch (Exception)
            {
                // It ended, or gets no more time.
            }
        }

        // True when a denied call ends the connection; false when the side closed it.
        async Task<bool> PumpAsync(IRpcTransport from, Func<byte[], RelayOutput> handle)
        {
            while (await from.ReceiveAsync(stop).ConfigureAwait(false) is { } pdu)
            {
                RelayOutput output;
                lock (relay)
                {
                    output = handle(pdu);
                }

                if (output.ToClient.Count > 0)
                {
                    await toClient.WaitAsync(stop).ConfigureAwait(false);
                    try
                    {
                        await SendAsync(client, output.ToClient).ConfigureAwait(false);
                    }
                    finally
                    {
                        toClient.Release();
                    }
                }

                // Only from what the client sends, so one at a time.
                await SendAsync(server, output.ToServer).ConfigureAwait(false);
                Progress();
                if (output.Close)
                {
                    return true;
                }
            }

            return false;
        }

        async Task SendAsync(IRpcTransport to, IReadOnlyList<byte[]> pdus)
        {
            foreach (var pdu in pdus)
            {
                await to.SendAsync(pdu, stop).ConfigureAwait(false);
            }
        }
    }

    /// <summary>
    /// Ends the association of the client here, and makes its calls again on another one, with credentials that the client does
    /// not know (credential injection). Each side signs or seals with its own security context, so the filter gets every stub that
    /// it asks for in the clear, and may rewrite it. The other calls stream through, both ways.
    /// </summary>
    /// <param name="client">The client's connection. Closed at the end.</param>
    /// <param name="connect">
    /// Connects to the server at the first call, so that a client which does not authenticate cannot make the proxy
    /// authenticate. When it fails, every call faults: with <see cref="RpcStatus.NcaSUnkIf"/> when the server does not have the
    /// interface, <see cref="RpcStatus.ErrorAccessDenied"/> when it does not take the credentials, and
    /// <see cref="RpcStatus.RpcSServerUnavailable"/> otherwise, also when it takes longer than
    /// <see cref="RpcServerOptions.OutboundTimeout"/>.
    /// </param>
    /// <param name="options">
    /// How the client authenticates to the proxy: with <see cref="RpcServerOptions.Accounts"/>, at the
    /// <see cref="RpcServerOptions.MinimumAuthLevel"/> or above. It may bind any interface, and NDR 2.0 only, as the stubs go on
    /// as they are: the server says whether it has the interface, at the first call.
    /// </param>
    /// <param name="filter">Decides about the calls, for this connection only.</param>
    /// <param name="cancellationToken">Ends the connection.</param>
    /// <returns>
    /// Ends when the client closes the connection. Throws when it ends otherwise: the client broke the protocol, or the
    /// connection, or did not log in within <see cref="RpcServerOptions.LoginTimeout"/>.
    /// </returns>
    public static async Task TerminateAsync(
        IRpcTransport client,
        ConnectServerAsync connect,
        RpcServerOptions options,
        RpcFilter filter,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(connect);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(filter);
        await using var session = new TerminatedSession(connect, filter, options);
        var server = new RpcServer([], options with { AcceptAnyInterface = true, Syntaxes = [NdrSyntax.Ndr20] })
        {
            Fallback = session,
        };
        await server.ServeAsync(client, cancellationToken).ConfigureAwait(false);
    }
}
