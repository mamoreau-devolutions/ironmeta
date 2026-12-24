using System.Net.Security;
using System.Security.Cryptography;
using System.Threading.Channels;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronLdap;

/// <summary>
/// The connection of a client: a task writes the requests, and another reads the responses and routes them to their
/// requests. It reads while it writes: a server that answers one request at a time reads the next only once its
/// responses are taken.
/// </summary>
internal sealed class Connection : IAsyncDisposable
{
    /// <summary>
    /// How long the server may take nothing of the last requests and the unbind request when the connection closes.
    /// </summary>
    private static readonly TimeSpan CloseTimeout = TimeSpan.FromSeconds(5);

    /// <summary>How much is written at a time: a server that takes some of it in time is only slow.</summary>
    private const int MaxWrite = 16 * 1024;

    /// <summary>How long to go on reading once a write failed.</summary>
    private static readonly TimeSpan LastReadTimeout = TimeSpan.FromSeconds(1);

    private readonly object _gate = new();
    private readonly Stream _stream;
    private readonly UnreadLimit _unread;
    private readonly Dictionary<int, Route> _routes = [];
    private readonly Channel<byte[]> _outgoing =
        Channel.CreateUnbounded<byte[]>(new UnboundedChannelOptions { SingleReader = true });

    /// <summary>Not disposed: the connection may close from several sides at once.</summary>
    private readonly CancellationTokenSource _stop = new();

    /// <summary>
    /// Cancelled when the client unbinds: the reader waits for nobody any more, so that the server goes on reading.
    /// </summary>
    private readonly CancellationTokenSource _leaving = new();
    private long _received;
    private volatile bool _isEndingWriting;
    private readonly Task _completion;
    private readonly List<SaslLayer> _layers = [];

    /// <summary>The security layer of the requests; the reader has its own reference, which changes later.</summary>
    private SaslLayer? _layer;
    private long _nextId;
    private int _bindId;
    private TaskCompletionSource<LayerChange>? _bindEnd;

    /// <summary>
    /// The requests sent during a bind, to encode for the security layer that it ends with; null when there is no bind.
    /// </summary>
    private List<(int Id, byte[] Request)>? _held;
    private bool _isUnbound;
    private bool _areLayersDisposed;

    /// <summary>Why no more requests are sent, while the responses that came are still read.</summary>
    private LdapConnectionClosedException? _broken;
    private LdapConnectionClosedException? _closed;

    /// <param name="stream">The transport, which the connection owns.</param>
    /// <param name="nextId">The message ID of the first request.</param>
    /// <param name="maxUnread">The limit on responses received and not read, or null.</param>
    public Connection(Stream stream, int nextId, int? maxUnread)
    {
        _stream = stream;
        _nextId = nextId;
        _unread = new UnreadLimit(maxUnread ?? long.MaxValue);
        _completion = Task.Run(RunAsync);
    }

    /// <summary>The end of a bind: a new security layer (or none), or the current one kept.</summary>
    private readonly record struct LayerChange(bool Replaces, SaslLayer? Layer);

    public bool IsClosed
    {
        get
        {
            lock (_gate)
            {
                return _closed is not null || _broken is not null || _isUnbound;
            }
        }
    }

    public bool HasSaslLayer
    {
        get
        {
            lock (_gate)
            {
                return _layer is not null;
            }
        }
    }

    /// <summary>
    /// Sends a request. After the response to a bind, the connection stops reading until <see cref="ContinueBind"/> or
    /// the end of the bind, which the other requests wait for.
    /// </summary>
    public Route Send(ProtocolOp operation, IReadOnlyList<Control> controls, bool isBind = false)
    {
        lock (_gate)
        {
            ThrowIfClosed();
            var id = NextId();
            var request = new LdapMessage(id, operation, controls);
            if (isBind)
            {
                _held ??= [];
                Enqueue(request.Encode());
            }
            else
            {
                Send(request);
            }

            var route = new Route(id, _unread);
            _routes.Add(id, route);
            if (isBind)
            {
                _bindId = id;
            }

            return route;
        }
    }

    /// <summary>
    /// Gives up a request, whose responses are dropped. The server is told, unless it has already answered.
    /// </summary>
    public void Abandon(Route route)
    {
        route.Drop();
        lock (_gate)
        {
            if (_routes.Remove(route.MessageId)
                && !(_held?.RemoveAll(held => held.Id == route.MessageId) > 0)
                && _closed is null
                && !_isUnbound
                && _nextId <= int.MaxValue)
            {
                Send(new LdapMessage(NextId(), new AbandonRequest(route.MessageId)));
            }
        }
    }

    /// <summary>The bind goes on with another request: the connection reads again.</summary>
    public void ContinueBind() => ReadOn(new LayerChange(false, null), isOver: false);

    /// <summary>The bind is given up: the connection goes on with the same security layer.</summary>
    public void GiveUpBind() => ReadOn(new LayerChange(false, null), isOver: true);

    /// <summary>The bind is over: the connection goes on with this security layer or none.</summary>
    public void EndBind(SaslLayer? layer) => ReadOn(new LayerChange(true, layer), isOver: true);

    /// <summary>Sends an unbind request, then closes the connection, without waiting for either.</summary>
    public void Unbind()
    {
        lock (_gate)
        {
            if (_closed is not null || _isUnbound)
            {
                return;
            }

            _isUnbound = true;
            _stop.CancelAfter(CloseTimeout);

            // A request's message ID is not zero (RFC 4511 section 4.1.1.1).
            Enqueue(new LdapMessage(_nextId <= int.MaxValue ? NextId() : 1, new UnbindRequest()).Encode());
            _outgoing.Writer.TryComplete();
        }

        _leaving.Cancel();
    }

    /// <summary>Closes the connection at once. Requests in progress fail with this reason.</summary>
    public void Close(string reason, Exception? cause = null)
    {
        Fail(reason, cause);
        _stop.Cancel();
        _leaving.Cancel();

        // Some streams do not cancel their reads.
        _stream.Dispose();
    }

    public async ValueTask DisposeAsync()
    {
        Unbind();
        try
        {
            await _completion.WaitAsync(CloseTimeout * 2).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            // It goes on without its owner, up to a limit: the server is slow, or the stream neither reads, writes nor
            // fails.
        }
    }

    internal static string DisconnectionReason(LdapMessage message) => message.ProtocolOp switch
    {
        ExtendedResponse { IsNoticeOfDisconnection: true } notice =>
            $"Notice of Disconnection: {notice.Result.ResultCode} {notice.Result.DiagnosticMessage.TrimEnd('\0')}",
        ExtendedResponse response => $"unsolicited notification {response.ResponseName}",
        var other => $"unsolicited {other.Name}",
    };

    /// <summary>Requests in progress fail with this reason, and no more are sent. Only the first reason counts.</summary>
    private void Fail(string reason, Exception? cause = null)
    {
        List<Route> routes;
        lock (_gate)
        {
            if (_closed is not null)
            {
                return;
            }

            _closed = new LdapConnectionClosedException(reason, cause);
            routes = [.. _routes.Values];
            _routes.Clear();
            _outgoing.Writer.TryComplete();
        }

        foreach (var route in routes)
        {
            route.Close(_closed);
        }
    }

    private void ThrowIfClosed()
    {
        if (_closed is not null)
        {
            throw new LdapConnectionClosedException(_closed);
        }

        if (_broken is not null)
        {
            throw new LdapConnectionClosedException(_broken);
        }

        if (_isUnbound)
        {
            throw new LdapConnectionClosedException("unbound");
        }

        if (_nextId > int.MaxValue)
        {
            throw new LdapConnectionClosedException("the message IDs are exhausted");
        }
    }

    private int NextId() => (int)_nextId++;

    /// <summary>Sends a request now, or once the bind in progress is over. Under the lock.</summary>
    private void Send(LdapMessage message)
    {
        var bytes = message.Encode();
        if (_held is not null)
        {
            _held.Add((message.MessageId, bytes));
        }
        else
        {
            Enqueue(bytes);
        }
    }

    /// <summary>Queues an encoded request. Under the lock, since the security layer numbers the messages.</summary>
    private void Enqueue(byte[] bytes)
    {
        if (_layer is not null)
        {
            var wrapped = _layer.Wrap(bytes);
            CryptographicOperations.ZeroMemory(bytes);
            bytes = wrapped;
        }

        _outgoing.Writer.TryWrite(bytes);
    }

    private void ReadOn(LayerChange change, bool isOver)
    {
        TaskCompletionSource<LayerChange>? end;
        lock (_gate)
        {
            if (change.Layer is not null)
            {
                _layers.Add(change.Layer);
                if (_areLayersDisposed)
                {
                    change.Layer.Dispose();
                }
            }

            if (change.Replaces)
            {
                _layer = change.Layer;
            }

            _bindId = 0;
            (end, _bindEnd) = (_bindEnd, null);
            if (isOver && _held is { } held)
            {
                _held = null;
                if (_closed is null && !_isUnbound)
                {
                    held.ForEach(SendHeld);
                }
            }
        }

        end?.SetResult(change);
    }

    private void SendHeld((int Id, byte[] Request) held)
    {
        try
        {
            Enqueue(held.Request);
        }
        catch (ArgumentException e)
        {
            // Too large for the security layer.
            if (_routes.Remove(held.Id, out var route))
            {
                route.Close(e);
            }
        }
    }

    private async Task RunAsync()
    {
        var reading = ReadAsync();
        await WriteAsync(reading).ConfigureAwait(false);
        await reading.ConfigureAwait(false);
        await _stream.DisposeAsync().ConfigureAwait(false);
        lock (_gate)
        {
            _layers.ForEach(layer => layer.Dispose());
            _areLayersDisposed = true;
        }
    }

    private async Task WriteAsync(Task reading)
    {
        try
        {
            await Task.Yield();
            var requests = _outgoing.Reader;
            while (await requests.WaitToReadAsync(_stop.Token).ConfigureAwait(false))
            {
                while (requests.TryRead(out var request))
                {
                    for (var start = 0; start < request.Length; start += MaxWrite)
                    {
                        var part = request.AsMemory(start, Math.Min(MaxWrite, request.Length - start));
                        await _stream.WriteAsync(part, _stop.Token).ConfigureAwait(false);
                        if (_leaving.IsCancellationRequested)
                        {
                            _stop.CancelAfter(CloseTimeout);
                        }
                    }

                    // It may hold a password.
                    CryptographicOperations.ZeroMemory(request);
                }

                await _stream.FlushAsync(_stop.Token).ConfigureAwait(false);
            }

            // The server closes the connection. Closed here first, with responses on their way, the last requests could
            // be lost.
            _isEndingWriting = true;
            if (await LastWrites.EndWritingAsync(_stream, _stop.Token).ConfigureAwait(false))
            {
                Fail("unbound");
                _stop.CancelAfter(Timeout.InfiniteTimeSpan);
                await LastWrites.WaitAsync(reading, () => Interlocked.Read(ref _received), _stop.Token)
                    .ConfigureAwait(false);
            }

            Close("unbound");
        }
        catch (Exception e)
        {
            var reason = $"write failed: {e.Message}";
            lock (_gate)
            {
                _broken = new LdapConnectionClosedException(reason, e);
            }

            // The server may have answered, or said why it leaves, before it closed the connection.
            await reading.WaitAsync(_stop.IsCancellationRequested ? TimeSpan.Zero : LastReadTimeout)
                .ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            Close(reason, e);
        }
    }

    private async Task ReadAsync()
    {
        try
        {
            var framer = new Framer();
            while (true)
            {
                while (framer.TryRead(out var received))
                {
                    if (received.Message is not { } message)
                    {
                        FailUnreadable(received.Id, received.Error!);
                        continue;
                    }

                    if (message.IsUnsolicited)
                    {
                        // RFC 4511 defines the Notice of Disconnection only; the server closes the connection after it.
                        Close(DisconnectionReason(message));
                        return;
                    }

                    if (Dispatch(message, received.Length) is { } bindEnd)
                    {
                        // The messages after a bind response may use a new security layer: decode nothing more until
                        // the client has handled the response. Only the client knows whether it ends the bind.
                        var change = await bindEnd.WaitAsync(_leaving.Token).ConfigureAwait(false);
                        if (change.Replaces)
                        {
                            framer.ReplaceLayer(change.Layer);
                        }
                    }
                }

                await _unread.WaitAsync(_leaving.Token).ConfigureAwait(false);
                var count = await _stream.ReadAsync(framer.GetMemory(), _stop.Token).ConfigureAwait(false);
                if (count == 0)
                {
                    End("the server closed it");
                    return;
                }

                Interlocked.Increment(ref _received);
                framer.Advance(count);
            }
        }
        catch (Exception e) when (
            (_isEndingWriting || e is OperationCanceledException) && !_stop.IsCancellationRequested)
        {
            await LastWrites.DropAsync(_stream, null, () => Interlocked.Increment(ref _received), _stop.Token)
                .ConfigureAwait(false);
        }
        catch (Exception e)
        {
            End(e.Message, e);
        }
    }

    /// <summary>Closes the connection, which has nothing more to read; a write that failed before is the reason.</summary>
    private void End(string reason, Exception? cause = null)
    {
        LdapConnectionClosedException? broken;
        lock (_gate)
        {
            broken = _broken;
        }

        if (broken is null)
        {
            Close(reason, cause);
        }
    }

    /// <summary>
    /// Fails the request whose response cannot be read, and tells the server to stop. The others go on, unless the
    /// message may be why the server leaves, or what a bind changed: this then throws.
    /// </summary>
    private void FailUnreadable(int messageId, LdapFormatException error)
    {
        lock (_gate)
        {
            if (messageId == 0 || messageId == _bindId)
            {
                throw error;
            }

            if (!_routes.Remove(messageId, out var route))
            {
                return;
            }

            route.Close(error);
            if (_closed is null && !_isUnbound && _nextId <= int.MaxValue)
            {
                Send(new LdapMessage(NextId(), new AbandonRequest(messageId)));
            }
        }
    }

    /// <summary>Gives a response to its request. Returns the task to wait for after a bind response.</summary>
    private Task<LayerChange>? Dispatch(LdapMessage message, int length)
    {
        Route? route;
        Task<LayerChange>? bindEnd = null;
        lock (_gate)
        {
            if (_routes.TryGetValue(message.MessageId, out route) && message.ProtocolOp.IsFinalResponse())
            {
                _routes.Remove(message.MessageId);
            }

            if (message.MessageId == _bindId && message.ProtocolOp is BindResponse)
            {
                _bindId = 0;
                _bindEnd = new(TaskCreationOptions.RunContinuationsAsynchronously);
                bindEnd = _bindEnd.Task;
            }
        }

        // Without a route, the request was abandoned.
        route?.Add(message, length);
        return bindEnd;
    }
}

internal static class ProtocolOpExtensions
{
    /// <summary>Whether this is the last message of the response to a request.</summary>
    public static bool IsFinalResponse(this ProtocolOp operation) =>
        operation is not (SearchResultEntry or SearchResultReference or IntermediateResponse);
}
