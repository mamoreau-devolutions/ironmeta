using System.Threading.Channels;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Server;

/// <summary>Serves one connection.</summary>
internal sealed class ServerSession(RpcServer server, ServerConnection connection, IRpcTransport transport)
{
    /// <summary>How many PDUs, or parts of a streaming call, wait for the one that takes them.</summary>
    private const int BufferLength = 8;

    /// <summary>What an event takes, besides its data.</summary>
    private const int EventSize = 128;

    private readonly Channel<byte[]> _incoming = Channel.CreateBounded<byte[]>(BufferLength);

    /// <summary>What came and is not handled yet, in order.</summary>
    private readonly Queue<ServerEvent> _pending = new();

    /// <summary>Whether the client has logged in once, for <see cref="LoginRanOutAsync"/>.</summary>
    private volatile bool _isLoggedIn;

    /// <summary>The wait for the next PDU, which outlives the streaming call that started it.</summary>
    private Task<bool>? _arrival;

    /// <summary>
    /// Serves the connection until its end, then closes the transport. When the server ends it, after it refused a bind for
    /// example, that waits until the client closes it too (see <see cref="LastWrites"/>): closing at once could lose what was sent last.
    /// </summary>
    public async Task RunAsync(CancellationToken cancellationToken)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);

        // A task of its own reads, so that the end of the connection shows during a streaming call.
        var reading = ReadAsync(stop.Token);
        try
        {
            if (!await ServeInTimeAsync(stop.Token).ConfigureAwait(false))
            {
                await EndAsync(stop.Token).ConfigureAwait(false);
            }
        }
        catch (Exception e) when (e is not (IOException or OperationCanceledException or ObjectDisposedException))
        {
            await EndAsync(stop.Token).ConfigureAwait(false);
            throw;
        }
        finally
        {
            await stop.CancelAsync().ConfigureAwait(false);
            await transport.DisposeAsync().ConfigureAwait(false);
            await reading.ConfigureAwait(false);
            if (_arrival is { } arrival)
            {
                // A streaming call left it: it may hold the failure that ended the receiving, which was reported already.
                await ((Task)arrival).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            }
        }
    }

    /// <summary>Ends the sending half, then drops what still comes until the client closes the connection. Does not fail.</summary>
    private async Task EndAsync(CancellationToken cancellationToken)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var received = 0L;
        var dropping = DropAsync(() => Interlocked.Increment(ref received), stop.Token);
        try
        {
            if (await transport.EndSendingAsync(cancellationToken).AsTask()
                .WaitAsync(LastWrites.Patience, cancellationToken).ConfigureAwait(false))
            {
                await LastWrites.WaitAsync(dropping, () => Interlocked.Read(ref received), cancellationToken)
                    .ConfigureAwait(false);
            }
        }
        catch (Exception)
        {
            // It ended.
        }

        await stop.CancelAsync().ConfigureAwait(false);
        await dropping.ConfigureAwait(false);
    }

    /// <summary>
    /// Drops what waits, then what still comes, even when it can no more be received as PDUs. Does not fail.
    /// </summary>
    private async Task DropAsync(Action onReceived, CancellationToken cancellationToken)
    {
        try
        {
            await foreach (var _ in _incoming.Reader.ReadAllAsync(cancellationToken).ConfigureAwait(false))
            {
                onReceived();
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // A receive is still in progress.
            return;
        }
        catch (Exception)
        {
            // The receiving ended.
        }

        await transport.DropAsync(onReceived, cancellationToken).ConfigureAwait(false);
    }

    private async Task ReadAsync(CancellationToken cancellationToken)
    {
        await Task.Yield();
        try
        {
            while (await transport.ReceiveAsync(cancellationToken).ConfigureAwait(false) is { } pdu)
            {
                await _incoming.Writer.WriteAsync(pdu, cancellationToken).ConfigureAwait(false);
            }

            _incoming.Writer.TryComplete();
        }
        catch (Exception e)
        {
            _incoming.Writer.TryComplete(e);
        }
    }

    /// <summary><see cref="ServeAsync"/>, for a client that logs in in time.</summary>
    private async Task<bool> ServeInTimeAsync(CancellationToken cancellationToken)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var serving = ServeAsync(stop.Token);
        var isLate = await Task.WhenAny(serving, LoginRanOutAsync(stop.Token)).ConfigureAwait(false) != serving;
        await stop.CancelAsync().ConfigureAwait(false);
        if (!isLate)
        {
            return await serving.ConfigureAwait(false);
        }

        await ((Task)serving).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        throw new TimeoutException("the client did not log in in time");
    }

    /// <summary>Ends once the time to log in is over, unless the client has: not before the token is canceled then.</summary>
    private async Task LoginRanOutAsync(CancellationToken cancellationToken)
    {
        await Task.Delay(server.Options.LoginTimeout, server.Options.Clock, cancellationToken).ConfigureAwait(false);
        if (_isLoggedIn)
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Handles a PDU.</summary>
    private async ValueTask<IReadOnlyList<ServerEvent>> HandleAsync(byte[] pdu, CancellationToken cancellationToken)
    {
        var events = await connection.ReceiveAsync(pdu, cancellationToken).ConfigureAwait(false);
        _isLoggedIn |= connection.IsLoggedIn;
        return events;
    }

    /// <summary>False when the server ended the connection, not the client.</summary>
    private async Task<bool> ServeAsync(CancellationToken cancellationToken)
    {
        while (true)
        {
            if (!_pending.TryDequeue(out var next))
            {
                if (await ReceiveAsync(cancellationToken).ConfigureAwait(false) is not { } pdu)
                {
                    return true;
                }

                foreach (var received in await HandleAsync(pdu, cancellationToken).ConfigureAwait(false))
                {
                    _pending.Enqueue(received);
                }

                continue;
            }

            switch (next)
            {
                case ServerEvent.Send send:
                    await transport.SendAsync(send.Pdu, cancellationToken).ConfigureAwait(false);
                    break;
                case ServerEvent.Refuse refuse:
                    var refusal = connection.Refuse(refuse.CallId, refuse.ContextId, refuse.Status);
                    await transport.SendAsync(refusal, cancellationToken).ConfigureAwait(false);
                    break;
                case ServerEvent.Close:
                    return false;
                case ServerEvent.Call call:
                    if (!await CallAsync(call.Incoming, cancellationToken).ConfigureAwait(false))
                    {
                        return true;
                    }

                    break;
                case ServerEvent.StreamStart start:
                    if (!await StreamAsync(start.Incoming, start.IsLast, cancellationToken).ConfigureAwait(false))
                    {
                        return true;
                    }

                    break;
                default:
                    // A part of a call that ended.
                    break;
            }
        }
    }

    /// <summary>The next PDU; null when the client closed the connection.</summary>
    private async ValueTask<byte[]?> ReceiveAsync(CancellationToken cancellationToken)
    {
        while (true)
        {
            if (_incoming.Reader.TryRead(out var pdu))
            {
                return pdu;
            }

            _arrival ??= _incoming.Reader.WaitToReadAsync(cancellationToken).AsTask();
            var isOpen = await _arrival.ConfigureAwait(false);
            _arrival = null;
            if (!isOpen)
            {
                return null;
            }
        }
    }

    /// <summary>
    /// Runs a call to its end, and answers it unless the client gave it up, which cancels it. False when the connection ended
    /// meanwhile.
    /// </summary>
    private async Task<bool> CallAsync(IncomingCall call, CancellationToken cancellationToken)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        byte[]? response = null;
        var described = Describe(call);
        var stopped = stop.Token;
        var isOpen = true;
        try
        {
            var running = RunAsync(
                call,
                async service => response = await service.CallAsync(described, call.Stub, stopped).ConfigureAwait(false),
                stopped);

            // The client is heard meanwhile, as far as what it sends ahead can be kept.
            var waiting = _pending.Sum(e => (long)SizeOf(e));
            var isAborted = _pending.Any(IsAborted);
            while (!isAborted && waiting <= server.Options.MaxBuffered)
            {
                _arrival ??= _incoming.Reader.WaitToReadAsync(cancellationToken).AsTask();
                if (await Task.WhenAny(running, _arrival).ConfigureAwait(false) == running)
                {
                    break;
                }

                isOpen = await _arrival.ConfigureAwait(false);
                _arrival = null;
                if (!isOpen)
                {
                    break;
                }

                if (_incoming.Reader.TryRead(out var pdu))
                {
                    foreach (var received in await HandleAsync(pdu, cancellationToken).ConfigureAwait(false))
                    {
                        waiting += SizeOf(received);
                        isAborted |= IsAborted(received);
                        _pending.Enqueue(received);
                    }
                }
            }

            if (isAborted || !isOpen)
            {
                await stop.CancelAsync().ConfigureAwait(false);
                await running.ConfigureAwait(false);
                return isOpen;
            }

            var status = await running.ConfigureAwait(false);
            await SendAsync(
                status is null ? connection.Respond(call, response) : [Fault(call, status.Value)],
                cancellationToken).ConfigureAwait(false);
            return true;
        }
        finally
        {
            // After a failure, the service learns that nobody listens.
            await stop.CancelAsync().ConfigureAwait(false);
        }

        bool IsAborted(ServerEvent received) =>
            received is ServerEvent.StreamAborted aborted && aborted.CallId == call.CallId;
    }

    /// <summary>
    /// Runs a call on another thread, as a service may block, which holds up its own connection only. Returns the status of the
    /// fault when it fails.
    /// </summary>
    private Task<uint?> RunAsync(IncomingCall call, Func<IRpcService, Task> run, CancellationToken cancellationToken) =>
        Task.Run(
            async () =>
            {
                if (server.Find(call.Context.Interface) is not { } service)
                {
                    return RpcStatus.NcaSUnkIf;
                }

                try
                {
                    await run(service).ConfigureAwait(false);
                    return (uint?)null;
                }
                catch (RpcException e) when (e.Status != 0)
                {
                    return e.Status;
                }
                catch (WireFormatException)
                {
                    return RpcStatus.RpcXBadStubData;
                }
                catch (Exception e)
                {
                    if (!cancellationToken.IsCancellationRequested)
                    {
                        server.Options.OnFailure?.Invoke(e);
                    }

                    return RpcStatus.NcaSFaultUnspec;
                }
            },
            CancellationToken.None);

    /// <summary>Runs a streaming call to its end. False when the connection ended meanwhile.</summary>
    private async Task<bool> StreamAsync(IncomingCall call, bool isLast, CancellationToken cancellationToken)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var input = Channel.CreateBounded<byte[]>(BufferLength);
        var output = Channel.CreateBounded<byte[]>(BufferLength);
        var stubInput = new StubInput(input.Reader);
        var stopped = stop.Token;
        var described = Describe(call);
        var worker = RunStreamingAsync();
        try
        {
            // Parts that the service has not taken yet: they go to it while its output is sent, so that a service that writes
            // before it read everything never waits for the driver while the driver waits for it.
            var backlog = new Queue<byte[]>();
            backlog.Enqueue(call.Stub);
            var isRequestDone = isLast;
            var isOpen = true;
            var response = connection.StartResponse(call);

            // What came of this call while another one was streaming.
            var others = _pending.ToArray();
            _pending.Clear();
            var waiting = 0L;
            if (Handle(others))
            {
                await AbandonAsync().ConfigureAwait(false);
            }

            Task<bool>? room = null;
            Task<bool>? produced = null;
            while (true)
            {
                while (backlog.TryPeek(out var part) && input.Writer.TryWrite(part))
                {
                    backlog.Dequeue();
                }

                if (isRequestDone && backlog.Count == 0)
                {
                    stubInput.IsComplete = true;
                    input.Writer.TryComplete();
                }

                room = backlog.Count == 0 ? null : room ?? input.Writer.WaitToWriteAsync(cancellationToken).AsTask();
                produced ??= output.Reader.WaitToReadAsync(cancellationToken).AsTask();

                // Once this call has its whole request, the client can wait for it to end.
                var reads = isOpen && backlog.Count < BufferLength
                    && !(isRequestDone && waiting > server.Options.MaxBuffered);
                if (reads)
                {
                    _arrival ??= _incoming.Reader.WaitToReadAsync(cancellationToken).AsTask();
                }

                await Task.WhenAny(new[] { produced, room, reads ? _arrival : null }.OfType<Task>()).ConfigureAwait(false);
                if (room is { IsCompleted: true })
                {
                    room = null;
                }

                if (produced.IsCompleted)
                {
                    if (!await produced.ConfigureAwait(false))
                    {
                        break;
                    }

                    produced = null;
                    if (output.Reader.TryRead(out var part) && response is not null)
                    {
                        await SendAsync(connection.ResponsePart(response, part), cancellationToken).ConfigureAwait(false);
                    }
                }

                if (!reads || _arrival is not { IsCompleted: true })
                {
                    continue;
                }

                isOpen = await _arrival.ConfigureAwait(false);
                _arrival = null;
                if (!isOpen)
                {
                    await AbandonAsync().ConfigureAwait(false);
                }
                else if (_incoming.Reader.TryRead(out var pdu))
                {
                    if (Handle(await HandleAsync(pdu, cancellationToken).ConfigureAwait(false)))
                    {
                        await AbandonAsync().ConfigureAwait(false);
                    }

                    if (waiting > server.Options.MaxBuffered && !isRequestDone)
                    {
                        throw new WireFormatException("too many calls sent during a streaming call");
                    }
                }
            }

            var status = await worker.ConfigureAwait(false);
            if (response is not null)
            {
                await SendAsync(
                    status is null ? connection.FinishResponse(response, default) : [Fault(call, status.Value)],
                    cancellationToken).ConfigureAwait(false);
            }

            return isOpen;

            // Takes the parts of this call, and keeps the rest for later. True when the client gave up the call.
            bool Handle(IReadOnlyList<ServerEvent> events)
            {
                var isAborted = false;
                foreach (var received in events)
                {
                    switch (received)
                    {
                        case ServerEvent.StreamPart part when part.CallId == call.CallId && !isRequestDone:
                            backlog.Enqueue(part.Stub);
                            isRequestDone = part.IsLast;
                            break;
                        case ServerEvent.StreamAborted aborted when aborted.CallId == call.CallId:
                            isAborted = isRequestDone = true;
                            break;
                        default:
                            waiting += SizeOf(received);
                            _pending.Enqueue(received);
                            break;
                    }
                }

                return isAborted;
            }

            async Task AbandonAsync()
            {
                response = null;
                isRequestDone = true;
                backlog.Clear();
                output.Writer.TryComplete();
                await stop.CancelAsync().ConfigureAwait(false);
            }
        }
        finally
        {
            // After a failure, the service learns that nobody listens.
            await stop.CancelAsync().ConfigureAwait(false);
            input.Writer.TryComplete();
            output.Writer.TryComplete();
        }

        async Task<uint?> RunStreamingAsync()
        {
            try
            {
                return await RunAsync(
                    call,
                    service => service.CallStreamingAsync(described, stubInput, new StubOutput(output.Writer), stopped),
                    stopped).ConfigureAwait(false);
            }
            finally
            {
                output.Writer.TryComplete();
            }
        }
    }

    private static int SizeOf(ServerEvent received) => EventSize + received switch
    {
        ServerEvent.Send send => send.Pdu.Length,
        ServerEvent.StreamPart part => part.Stub.Length,
        ServerEvent.Call call => call.Incoming.Stub.Length,
        ServerEvent.StreamStart start => start.Incoming.Stub.Length,
        _ => 0,
    };

    /// <summary>Not while the connection handles a PDU, which can change what this reads.</summary>
    private RpcCall Describe(IncomingCall call) => new()
    {
        Interface = call.Context.Interface,
        Opnum = call.Opnum,
        CallId = call.CallId,
        ContextId = call.Context.ContextId,
        Syntax = call.Context.Syntax,
        Object = call.Object,
        Client = connection.ClientName,
        AuthType = connection.AuthType,
        AuthLevel = connection.AuthLevel,
        IsVerified = call.Verification is not null,
        BoundInterfaces = server.Fallback is null ? [] : [.. connection.Contexts.Select(c => c.Interface).Distinct()],
    };

    private byte[] Fault(IncomingCall call, uint status) => connection.Fault(call.CallId, call.Context.ContextId, status);

    private async Task SendAsync(IReadOnlyList<byte[]> pdus, CancellationToken cancellationToken)
    {
        foreach (var pdu in pdus)
        {
            await transport.SendAsync(pdu, cancellationToken).ConfigureAwait(false);
        }
    }
}
