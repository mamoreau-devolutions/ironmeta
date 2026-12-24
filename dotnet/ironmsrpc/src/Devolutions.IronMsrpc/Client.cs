using System.Threading.Channels;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc;

/// <summary>
/// An RPC client: an association bound on a transport. Its members may be used concurrently, and so may calls: each response
/// goes to its call by call ID.
/// </summary>
/// <remarks>
/// A call that is canceled is still sent whole, so that the connection stays in step, and is then abandoned: its answer is
/// discarded and, when the server keeps connections open after an orphaned PDU (MS-RPCE 3.3.1.5.10, negotiated at bind time),
/// an orphaned PDU tells it to stop the call. When the connection fails, every call fails with
/// <see cref="RpcError.ConnectionClosed"/>.
/// </remarks>
public sealed class RpcClient : IAsyncDisposable
{
    /// <summary>The response fragments a streaming call buffers before the connection waits for it to read them.</summary>
    private const int StreamBuffer = 8;

    private readonly IRpcTransport _transport;

    /// <summary>Guarded by itself, along with every field below.</summary>
    private readonly Association _association;
    private readonly Dictionary<uint, TaskCompletionSource<Received>> _calls = [];
    private readonly Dictionary<uint, Channel<Received>> _streams = [];
    private TaskCompletionSource<Received>? _alter;
    private Exception? _failure;

    /// <summary>
    /// Held while PDUs are protected and written, so that they go out in that order: for the whole request of a streaming
    /// call, whose fragments must not be interleaved with other requests' fragments.
    /// </summary>
    private readonly SemaphoreSlim _sending = new(1);

    /// <summary>One alter_context at a time: held until its answer, even when its caller gave up.</summary>
    private readonly SemaphoreSlim _altering = new(1);

    /// <summary>
    /// Canceled when the connection is closed, ends or fails: whoever waits for a turn, or for a server that stopped reading,
    /// learns it.
    /// </summary>
    private readonly CancellationTokenSource _closing = new();

    private RpcClient(IRpcTransport transport, Association association)
    {
        _transport = transport;
        _association = association;
        AssociationGroupId = association.AssociationGroupId;
        SecondaryAddress = association.SecondaryAddress;
        AuthLevel = association.AuthLevel;
        BindTimeFeatures = association.BindTimeFeatures;
    }

    /// <summary>The association group, to join from another connection.</summary>
    public uint AssociationGroupId { get; }

    /// <summary>The server's secondary address (its port or pipe name).</summary>
    public string SecondaryAddress { get; }

    /// <summary>The authentication level; <see cref="AuthLevel.None"/> without authentication.</summary>
    public AuthLevel AuthLevel { get; }

    /// <summary>The bind time features both sides support.</summary>
    public BindTimeFeatures BindTimeFeatures { get; }

    /// <summary>
    /// The session key of the transport: that of SMB for a named pipe, unless its session is anonymous or a guest's, and
    /// null for the others. Some interfaces encrypt passwords with it. The caller clears it.
    /// </summary>
    public byte[]? GetSessionKey() => _transport.GetSessionKey();

    /// <summary>
    /// Whether the transport itself encrypts the calls, whatever <see cref="AuthLevel"/> is: a named pipe of an encrypted
    /// SMB session or share does.
    /// </summary>
    public bool IsTransportEncrypted => _transport.IsEncrypted;

    /// <summary>Calls sent and not answered yet.</summary>
    public int OutstandingCalls
    {
        get
        {
            lock (_association)
            {
                return _association.OutstandingCalls;
            }
        }
    }

    /// <summary>Whether the connection ended or failed: every call fails from then on.</summary>
    public bool IsClosed
    {
        get
        {
            lock (_association)
            {
                return _failure is not null;
            }
        }
    }

    /// <summary>
    /// Binds on <paramref name="transport"/>, which the client then owns; it is disposed when the bind fails. The binder is
    /// always disposed.
    /// </summary>
    public static async Task<RpcClient> BindAsync(
        IRpcTransport transport, Binder binder, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(transport);
        ArgumentNullException.ThrowIfNull(binder);
        using (binder)
        {
            Association? association = null;
            try
            {
                var bind = await binder.StartAsync(cancellationToken).ConfigureAwait(false);
                await transport.SendAsync(bind, cancellationToken).ConfigureAwait(false);
                while (true)
                {
                    var reply = await transport.ReceiveAsync(cancellationToken).ConfigureAwait(false)
                        ?? throw new RpcException(
                            RpcError.ConnectionClosed, "the server closed the connection during the bind");
                    var step = await binder.StepAsync(reply, cancellationToken).ConfigureAwait(false);
                    association = step.Association;
                    foreach (var pdu in step.Pdus)
                    {
                        await transport.SendAsync(pdu, cancellationToken).ConfigureAwait(false);
                    }

                    if (association is not null)
                    {
                        var client = new RpcClient(transport, association);
                        _ = client.ReadAsync();
                        return client;
                    }
                }
            }
            catch
            {
                association?.Dispose();
                await transport.DisposeAsync().ConfigureAwait(false);
                throw;
            }
        }
    }

    /// <summary>The presentation context of <paramref name="syntax"/>; throws when it is not bound.</summary>
    public PresentationContext Context(SyntaxId syntax)
    {
        lock (_association)
        {
            return _association.Context(syntax) ?? throw Binder.NotBound(syntax);
        }
    }

    /// <summary>Whether <paramref name="syntax"/> is bound on this connection.</summary>
    public bool IsBound(SyntaxId syntax)
    {
        lock (_association)
        {
            return _association.Context(syntax) is not null;
        }
    }

    /// <summary>
    /// Adds <paramref name="syntax"/> to the association; fails with <see cref="RpcError.InterfaceNotBound"/> if the server
    /// rejects it.
    /// </summary>
    public async Task<PresentationContext> AlterContextAsync(
        SyntaxId syntax, bool ndr64 = true, CancellationToken cancellationToken = default)
    {
        await WaitForTurnAsync(_altering, cancellationToken).ConfigureAwait(false);
        TaskCompletionSource<Received> waiter;
        try
        {
            await WaitForTurnAsync(_sending, cancellationToken).ConfigureAwait(false);
            byte[] pdu;
            try
            {
                lock (_association)
                {
                    ThrowIfFailed();
                    pdu = _association.AlterContext(syntax, ndr64, out var callId);
                    waiter = _alter = NewWaiter();
                    _calls.Add(callId, waiter);
                }
            }
            catch
            {
                _sending.Release();
                throw;
            }

            _ = WriteAsync([pdu], release: true);
        }
        catch
        {
            _altering.Release();
            throw;
        }

        // Whoever answers the waiter releases the turn.
        return await waiter.Task.WaitAsync(cancellationToken).ConfigureAwait(false) switch
        {
            Received.ContextsAltered { Added: [var added, ..] } => added,
            Received.ContextsAltered => throw Binder.NotBound(syntax),
            Received.Fault fault => throw RpcException.Fault("alter_context", fault.Status),
            var other => throw Unexpected(other),
        };
    }

    /// <summary>
    /// Calls <paramref name="opnum"/> of <paramref name="syntax"/> with a marshaled stub; returns the response stub.
    /// </summary>
    /// <param name="objectId">The object UUID (an IPID for DCOM).</param>
    public Task<byte[]> CallAsync(
        SyntaxId syntax,
        ushort opnum,
        ReadOnlyMemory<byte> stub,
        Guid? objectId = null,
        CancellationToken cancellationToken = default) =>
        CallAsync(syntax, null, opnum, stub, objectId, cancellationToken);

    /// <param name="contextId">The presentation context; that of <paramref name="syntax"/> when the call is sent if null.</param>
    private async Task<byte[]> CallAsync(
        SyntaxId syntax,
        ushort? contextId,
        ushort opnum,
        ReadOnlyMemory<byte> stub,
        Guid? objectId,
        CancellationToken cancellationToken)
    {
        await WaitForTurnAsync(_sending, cancellationToken).ConfigureAwait(false);
        Call call;
        TaskCompletionSource<Received> waiter;
        try
        {
            lock (_association)
            {
                ThrowIfFailed();
                call = _association.Request(contextId ?? Context(syntax).ContextId, opnum, objectId, stub.Span);
                waiter = NewWaiter();
                _calls.Add(call.CallId, waiter);
            }
        }
        catch
        {
            _sending.Release();
            throw;
        }

        _ = WriteAsync(call.Fragments, release: true);
        Received received;
        try
        {
            received = await waiter.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            Abandon(call.CallId);
            throw;
        }

        if (received is Received.Fault { Status: RpcStatus.NcaSOutArgsTooBig })
        {
            // A response that is too large goes on.
            Abandon(call.CallId);
        }

        return received switch
        {
            Received.Response response => response.StubData,
            Received.Fault fault => throw RpcException.Fault($"opnum {opnum}", fault.Status),
            _ => throw Unexpected(received),
        };
    }

    /// <summary>
    /// Calls <paramref name="opnum"/> of <paramref name="syntax"/>: <paramref name="encode"/> writes the <c>[in]</c>
    /// parameters, in the transfer syntax of the connection, and <paramref name="decode"/> reads the <c>[out]</c> ones.
    /// </summary>
    public async Task<TResult> CallAsync<TResult>(
        SyntaxId syntax,
        ushort opnum,
        Action<NdrEncoder> encode,
        Func<NdrDecoder, TResult> decode,
        Guid? objectId = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(encode);
        ArgumentNullException.ThrowIfNull(decode);

        // The request goes out on the context it is encoded for, even if another one replaces it meanwhile.
        var context = Context(syntax);
        var encoder = new NdrEncoder(context.Syntax);
        encode(encoder);
        var response = await CallAsync(syntax, context.ContextId, opnum, encoder.ToArray(), objectId, cancellationToken)
            .ConfigureAwait(false);
        return decode(new NdrDecoder(context.Syntax, response));
    }

    /// <summary>
    /// Calls <paramref name="operation"/>; returns its response as it is, whose status the caller checks.
    /// </summary>
    public async Task<TResponse> CallAsync<TRequest, TResponse>(
        RpcOperation<TRequest, TResponse> operation, TRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(operation);
        return await CallAsync(
            operation.Interface,
            operation.Opnum,
            encoder => operation.Request.Encode(encoder, request),
            operation.Response.Decode,
            null,
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Starts a call whose request and response stream, for <c>[in]</c> and <c>[out]</c> pipes.
    /// </summary>
    /// <remarks>
    /// Other calls wait until this one's request is finished: the fragments of a request go out together. Up to 8 response
    /// fragments wait to be read; beyond, the connection stops reading until they are, which holds up the other calls'
    /// responses too.
    /// </remarks>
    public async Task<StreamingCall> StartCallAsync(
        SyntaxId syntax, ushort opnum, Guid? objectId = null, CancellationToken cancellationToken = default)
    {
        await WaitForTurnAsync(_sending, cancellationToken).ConfigureAwait(false);
        try
        {
            lock (_association)
            {
                ThrowIfFailed();
                var request = _association.StartRequest(Context(syntax).ContextId, opnum, objectId);
                _association.StreamResponse(request.CallId);
                var answers = Channel.CreateBounded<Received>(
                    new BoundedChannelOptions(StreamBuffer) { SingleWriter = false });
                _streams.Add(request.CallId, answers);
                return new StreamingCall(this, request, opnum, answers);
            }
        }
        catch
        {
            _sending.Release();
            throw;
        }
    }

    /// <summary>Closes the connection. The calls in progress fail.</summary>
    public async ValueTask DisposeAsync()
    {
        Fail(null);
        await _closing.CancelAsync().ConfigureAwait(false);
        await _transport.DisposeAsync().ConfigureAwait(false);
    }

    /// <summary>
    /// Gives up on a call: its answer is discarded and, when the server keeps the connection open after an orphaned PDU, an
    /// orphaned PDU tells it so.
    /// </summary>
    internal void Abandon(uint callId)
    {
        byte[]? orphaned;
        lock (_association)
        {
            _calls.Remove(callId);
            if (_streams.Remove(callId, out var stream))
            {
                stream.Writer.TryComplete();
            }

            orphaned = _association.Orphan(callId);
            if (orphaned is null || _failure is not null)
            {
                return;
            }
        }

        _ = SendOrphanedAsync(orphaned);
    }

    /// <summary>The fragments that <paramref name="stub"/> completes, or the last ones, protected.</summary>
    internal IReadOnlyList<byte[]> Fragment(RequestStream request, ReadOnlySpan<byte> stub, bool isLast)
    {
        lock (_association)
        {
            ThrowIfFailed();
            return isLast ? _association.FinishRequest(request, stub) : _association.RequestPart(request, stub);
        }
    }

    /// <summary>
    /// Writes PDUs, whole: it is not canceled, and a failure fails the connection. The caller holds the turn to send.
    /// </summary>
    internal async Task WriteAsync(IReadOnlyList<byte[]> pdus, bool release)
    {
        try
        {
            foreach (var pdu in pdus)
            {
                await _transport.SendAsync(pdu, _closing.Token).ConfigureAwait(false);
            }
        }
        catch (Exception error)
        {
            Fail(error);
        }
        finally
        {
            if (release)
            {
                _sending.Release();
            }
        }
    }

    internal void ThrowIfFailed()
    {
        if (_failure is not null)
        {
            throw Closed(_failure);
        }
    }

    internal static Exception Unexpected(Received received) =>
        new IronMeta.Core.WireFormatException($"unexpected answer to a call: {received.GetType().Name}");

    private static TaskCompletionSource<Received> NewWaiter() =>
        new(TaskCreationOptions.RunContinuationsAsynchronously);

    /// <summary>A new exception for each call, whose stack trace is its own.</summary>
    private static RpcException Closed(Exception failure) => failure is RpcException { InnerException: null }
        ? new RpcException(RpcError.ConnectionClosed, failure.Message)
        : new RpcException(RpcError.ConnectionClosed, $"the connection failed: {failure.Message}", 0, failure);

    private async Task SendOrphanedAsync(byte[] pdu)
    {
        try
        {
            await _sending.WaitAsync(_closing.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // The connection ended.
            return;
        }

        await WriteAsync([pdu], release: true).ConfigureAwait(false);
    }

    /// <summary>
    /// Waits for a turn, which the caller then holds. Fails with <see cref="RpcError.ConnectionClosed"/> when the connection
    /// ends first: whoever holds the turn may keep it.
    /// </summary>
    private async Task WaitForTurnAsync(SemaphoreSlim turn, CancellationToken cancellationToken)
    {
        using var ending = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _closing.Token);
        try
        {
            await turn.WaitAsync(ending.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            cancellationToken.ThrowIfCancellationRequested();
            lock (_association)
            {
                ThrowIfFailed();
            }

            throw;
        }
    }

    /// <summary>Reads until the connection ends, and hands each answer to its call.</summary>
    private async Task ReadAsync()
    {
        Exception? failure = null;
        try
        {
            while (await _transport.ReceiveAsync(_closing.Token).ConfigureAwait(false) is { } pdu)
            {
                Received received;
                Channel<Received>? stream = null;
                uint? lastOf = null;
                lock (_association)
                {
                    received = _association.Receive(pdu);
                    if (received is Received.Shutdown)
                    {
                        return;
                    }

                    if (received is Received.Fault { CallId: 0 } fault)
                    {
                        throw RpcException.Fault("the connection", fault.Status);
                    }

                    var (callId, isLast) = received switch
                    {
                        Received.Response r => (r.CallId, true),
                        Received.Fault f => (f.CallId, true),
                        Received.ResponsePart part => (part.CallId, part.IsLast),
                        _ => (0u, false),
                    };
                    if (received is Received.ContextsAltered)
                    {
                        AnswerAlter(received);
                    }
                    else if (_calls.Remove(callId, out var waiter))
                    {
                        if (waiter == _alter)
                        {
                            AnswerAlter(received);
                        }
                        else
                        {
                            waiter.TrySetResult(received);
                        }
                    }
                    else if (_streams.TryGetValue(callId, out stream) && isLast)
                    {
                        lastOf = callId;
                    }
                }

                if (stream is not null)
                {
                    // Waited for when it is full: the connection then stops reading, which is the backpressure of a streamed
                    // response.
                    try
                    {
                        await stream.Writer.WriteAsync(received, _closing.Token).ConfigureAwait(false);
                    }
                    catch (ChannelClosedException)
                    {
                        // The call was abandoned meanwhile.
                    }

                    // Not before: whoever gives up the call, or closes the connection, must find the stream to end this wait.
                    if (lastOf is { } answered)
                    {
                        lock (_association)
                        {
                            _streams.Remove(answered);
                        }
                    }
                }
            }
        }
        catch (Exception error)
        {
            failure = error;
        }
        finally
        {
            Fail(failure);
            lock (_association)
            {
                _association.Dispose();
            }
        }
    }

    private void AnswerAlter(Received received)
    {
        if (_alter is null)
        {
            return;
        }

        foreach (var (callId, waiter) in _calls)
        {
            if (waiter == _alter)
            {
                _calls.Remove(callId);
                break;
            }
        }

        _alter.TrySetResult(received);
        _alter = null;
        _altering.Release();
    }

    /// <summary>Marks the connection as unusable, for the first reason given, and fails the calls in progress.</summary>
    private void Fail(Exception? error)
    {
        lock (_association)
        {
            _failure ??= error ?? new RpcException(RpcError.ConnectionClosed, "the connection is closed");
            foreach (var waiter in _calls.Values)
            {
                waiter.TrySetException(Closed(_failure));

                // Its caller may have given up: nobody else observes it then.
                _ = waiter.Task.Exception;
            }

            _calls.Clear();
            foreach (var stream in _streams.Values)
            {
                stream.Writer.TryComplete(Closed(_failure));
            }

            _streams.Clear();
            if (_alter is not null)
            {
                _alter = null;
                _altering.Release();
            }
        }

        // On another thread: what waits goes on with the code of its caller. It does not fail.
        _ = _closing.CancelAsync();
    }
}
