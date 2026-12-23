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
    private bool _isUnbound;
    private bool _areLayersDisposed;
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
                return _closed is not null || _isUnbound;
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
    /// Sends a request. After the response to a bind, the connection stops reading until <see cref="EndBind"/>.
    /// </summary>
    public Route Send(ProtocolOp operation, IReadOnlyList<Control> controls, bool isBind = false)
    {
        lock (_gate)
        {
            ThrowIfClosed();
            var id = NextId();
            Enqueue(new LdapMessage(id, operation, controls));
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
            if (_routes.Remove(route.MessageId) && _closed is null && !_isUnbound && _nextId <= int.MaxValue)
            {
                Enqueue(new LdapMessage(NextId(), new AbandonRequest(route.MessageId)));
            }
        }
    }

    /// <summary>The bind response is handled: the connection reads again, with the same security layer.</summary>
    public void ContinueBind() => EndBind(new LayerChange(false, null));

    /// <summary>The bind is over: the connection reads again, with this security layer or none.</summary>
    public void EndBind(SaslLayer? layer) => EndBind(new LayerChange(true, layer));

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
            Enqueue(new LdapMessage(_nextId <= int.MaxValue ? NextId() : 1, new UnbindRequest()));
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

    /// <summary>Encodes a request. Under the lock, since the security layer numbers the messages.</summary>
    private void Enqueue(LdapMessage message)
    {
        var bytes = message.Encode();
        if (_layer is not null)
        {
            var wrapped = _layer.Wrap(bytes);
            CryptographicOperations.ZeroMemory(bytes);
            bytes = wrapped;
        }

        _outgoing.Writer.TryWrite(bytes);
    }

    private void EndBind(LayerChange change)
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
        }

        end?.SetResult(change);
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
                    await _stream.WriteAsync(request, _stop.Token).ConfigureAwait(false);

                    // It may hold a password.
                    CryptographicOperations.ZeroMemory(request);
                    if (_leaving.IsCancellationRequested)
                    {
                        _stop.CancelAfter(CloseTimeout);
                    }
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
            Close($"write failed: {e.Message}", e);
        }
    }

    private async Task ReadAsync()
    {
        try
        {
            var framer = new Framer();
            while (true)
            {
                while (framer.TryRead(out var message, out var length))
                {
                    if (message.IsUnsolicited)
                    {
                        // RFC 4511 defines the Notice of Disconnection only; the server closes the connection after it.
                        Close(DisconnectionReason(message));
                        return;
                    }

                    if (Dispatch(message, length) is { } bindEnd)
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
                    Close("the server closed it");
                    return;
                }

                Interlocked.Increment(ref _received);
                framer.Advance(count);
            }
        }
        catch (Exception) when (_isEndingWriting && !_stop.IsCancellationRequested)
        {
            await LastWrites.DropRawAsync(_stream, () => Interlocked.Increment(ref _received), _stop.Token)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!_stop.IsCancellationRequested)
        {
            await LastWrites.DropAsync(_stream, null, () => Interlocked.Increment(ref _received), _stop.Token)
                .ConfigureAwait(false);
        }
        catch (Exception e)
        {
            Close(e.Message, e);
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
