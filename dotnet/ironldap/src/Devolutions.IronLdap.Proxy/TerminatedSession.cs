using System.Diagnostics;
using System.Net.Security;
using System.Threading.Channels;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronLdap.Proxy;

/// <summary>A client that binds to the proxy, and the connection to the server that the proxy binds for it.</summary>
internal sealed partial class TerminatedSession : IAsyncDisposable
{
    /// <summary>
    /// How many bytes of requests may wait for room among those in progress before the client is read no more.
    /// </summary>
    private const int MaxQueuedBytes = 1024 * 1024;

    /// <summary>
    /// The most bytes of responses held for a client that does not read them, unless the options say otherwise.
    /// </summary>
    private const int MaxUnreadBytes = 4 * 1024 * 1024;

    private readonly LdapProxy _proxy;
    private readonly LdapProxyAuthenticator _authenticator;
    private readonly IMessageFilter _filter;
    private readonly Peer _client;
    private readonly CancellationTokenSource _stop;

    /// <summary>Whom the credentials of the current user are for, whichever thread connects to the server.</summary>
    private readonly CapturedUser? _user;

    /// <summary>Bytes as received.</summary>
    private readonly ReceiveBuffer _raw = new();

    /// <summary>LDAP messages, once the security layer has unwrapped them.</summary>
    private readonly ReceiveBuffer _plain = new();

    /// <summary>The requests in progress at the server, by the client's message ID.</summary>
    private readonly Dictionary<int, InFlight> _inFlight = [];

    private readonly Channel<Answer> _answers = Channel.CreateBounded<Answer>(8);

    /// <summary>Requests that wait for room among those in progress, with their size.</summary>
    private Queue<(LdapMessage Message, int Size)> _queue = new();
    private int _queuedBytes;
    private long _nextSerial;

    private bool _isTls;
    private bool _isBound;
    private bool _hasSentRequest;

    /// <summary>When the client last sent something, or got an answer.</summary>
    private long _activeAt = Stopwatch.GetTimestamp();

    public TerminatedSession(
        LdapProxy proxy,
        LdapProxyAuthenticator authenticator,
        IMessageFilter filter,
        Stream client,
        ConnectedStream? given,
        CapturedUser? user,
        CancellationToken cancellationToken)
    {
        _proxy = proxy;
        _authenticator = authenticator;
        _filter = filter;
        _client = new Peer(client);
        _isTls = client is SslStream || proxy.Options.ClientTransportIsTls;
        _clientCertificate = (client as SslStream)?.RemoteCertificate;
        _given = given;
        _dials = given is null;
        _user = user;
        _stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
    }

    private LdapProxyOptions Options => _proxy.Options;

    /// <summary>The largest message the client may send now.</summary>
    private int MaxReceive => _isBound
        ? Options.MaxMessageLength
        : Math.Min(Options.MaxPreAuthMessageLength, Options.MaxMessageLength);

    public async Task RunAsync()
    {
        try
        {
            await ServeAsync().ConfigureAwait(false);
        }
        catch (WireFormatException)
        {
            // The answers to the requests before still get to the client.
            await _client.CloseAsync(null, _stop.Token).ConfigureAwait(false);
            throw;
        }

        await _client.CloseAsync(null, _stop.Token).ConfigureAwait(false);
    }

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync().ConfigureAwait(false);
        AbandonAll();
        await _client.DisposeAsync().ConfigureAwait(false);
        await DisposeUpstreamAsync().ConfigureAwait(false);
        _negotiation?.Acceptor.Dispose();
        _layer?.Dispose();
        _stop.Dispose();
    }

    /// <summary>Serves the client until it leaves, or must.</summary>
    private async Task ServeAsync()
    {
        Task<bool>? answering = null;
        while (true)
        {
            var isReading = _queuedBytes < MaxQueuedBytes;
            answering ??= _answers.Reader.WaitToReadAsync(_stop.Token).AsTask();
            List<Task> events = [answering];
            if (isReading)
            {
                events.Add(_client.Read(_stop.Token));
            }

            if (!await WaitAsync(events).ConfigureAwait(false))
            {
                return;
            }

            if (isReading && _client.HasRead)
            {
                var bytes = await _client.TakeAsync().ConfigureAwait(false);
                if (bytes.IsEmpty)
                {
                    return;
                }

                _raw.Append(bytes.Span);
                Unwrap();
                if (!await HandleRequestsAsync().ConfigureAwait(false))
                {
                    return;
                }
            }

            if (answering.IsCompleted)
            {
                await answering.ConfigureAwait(false);
                answering = null;
                while (_answers.Reader.TryRead(out var answer))
                {
                    if (!await DeliverAsync(answer).ConfigureAwait(false))
                    {
                        return;
                    }
                }

                // Those that waited for room.
                if (!await HandleRequestsAsync().ConfigureAwait(false))
                {
                    return;
                }
            }
        }
    }

    /// <summary>Waits for one of the events; false when the client was idle for too long.</summary>
    private async ValueTask<bool> WaitAsync(List<Task> events)
    {
        var limit = !_hasSentRequest
            ? Options.InitialReceiveTimeout
            : _inFlight.Count == 0 ? Options.MaxIdleTime : null;
        if (limit is null || limit == Timeout.InfiniteTimeSpan)
        {
            await Task.WhenAny(events).ConfigureAwait(false);
            return true;
        }

        var left = limit.Value - Stopwatch.GetElapsedTime(_activeAt);
        if (left <= TimeSpan.Zero)
        {
            return events.Exists(task => task.IsCompleted);
        }

        using var timer = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token);
        var idle = Task.Delay(left, timer.Token);
        var first = await Task.WhenAny([.. events, idle]).ConfigureAwait(false);
        await timer.CancelAsync().ConfigureAwait(false);
        return first != idle;
    }

    private void SetActive() => _activeAt = Stopwatch.GetTimestamp();

    /// <summary>
    /// Handles the requests received: those there is room for, abandons and unbinds at once; the others wait. False to
    /// close the connection.
    /// </summary>
    private async ValueTask<bool> HandleRequestsAsync()
    {
        while (true)
        {
            while (_inFlight.Count < Options.MaxRequestsInFlight && _queue.Count > 0)
            {
                var (next, size) = _queue.Dequeue();
                _queuedBytes -= size;
                if (!await HandleAsync(next).ConfigureAwait(false))
                {
                    return false;
                }

                // Idle from the end of the request on: a bind can take long, when the proxy binds to the server.
                SetActive();
            }

            if (_queuedBytes >= MaxQueuedBytes || !TryTakeMessage(out var message, out var length))
            {
                return true;
            }

            _hasSentRequest = true;
            SetActive();
            switch (message.ProtocolOp)
            {
                case AbandonRequest abandon when _queue.Any(q => q.Message.MessageId == abandon.MessageId):
                    // The server never saw it.
                    _queue = new(_queue.Where(q => q.Message.MessageId != abandon.MessageId));
                    _queuedBytes = _queue.Sum(q => q.Size);
                    break;
                case AbandonRequest or UnbindRequest:
                    if (!await HandleAsync(message).ConfigureAwait(false))
                    {
                        return false;
                    }

                    break;
                default:
                    _queue.Enqueue((message, length));
                    _queuedBytes += length;
                    break;
            }
        }
    }

    private bool TryTakeMessage(out LdapMessage message, out int size)
    {
        (message, size) = (null!, 0);
        if (!LdapMessage.TryGetLength(_plain.Span, out var length))
        {
            return false;
        }

        if (length > MaxReceive)
        {
            throw new LdapProtocolException($"message of {length} bytes");
        }

        if (_plain.Count < length)
        {
            return false;
        }

        size = (int)length;
        message = LdapMessage.Decode(_plain.Span[..size]);
        _plain.Consume(size);
        return true;
    }

    /// <summary>Handles a request; false to close the connection.</summary>
    private async ValueTask<bool> HandleAsync(LdapMessage message)
    {
        var id = message.MessageId;
        switch (_filter.Filter(Direction.ClientToServer, message))
        {
            case Verdict.Rewrite rewrite:
                message = rewrite.Message;
                break;
            case Verdict.Deny deny:
                if (Relay.ResponseTo(message.ProtocolOp, deny.Result) is { } refusal)
                {
                    await ReplyAsync(id, refusal).ConfigureAwait(false);
                }

                return true;
            case var verdict when verdict == Verdict.Drop:
                return true;
            case var verdict when verdict == Verdict.Disconnect:
                return false;
        }

        switch (message.ProtocolOp)
        {
            case UnbindRequest:
                return false;
            case BindRequest bind:
                await BindAsync(id, bind).ConfigureAwait(false);
                break;
            case AbandonRequest { MessageId: var abandoned }:
                // The client expects nothing more for it (RFC 4511 section 4.11): it no longer takes room.
                if (_inFlight.Remove(abandoned, out var request))
                {
                    request.Exchange.Dispose();
                }

                break;
            case ExtendedRequest { RequestName: ExtendedOids.StartTls }:
                await StartTlsAsync(id).ConfigureAwait(false);
                break;
            default:
                await ForwardAsync(id, message).ConfigureAwait(false);
                break;
        }

        return true;
    }

    private async ValueTask StartTlsAsync(int id)
    {
        var result = _layer is not null
            ? new LdapResult(ResultCode.OperationsError, "a SASL security layer is in effect")
            : _isTls ? new LdapResult(ResultCode.OperationsError, "TLS is already in effect")
            : Options.Certificate is null ? new LdapResult(ResultCode.Unavailable, "StartTLS is not available")
            : _negotiation is not null ? new LdapResult(ResultCode.OperationsError, "a bind is in progress")
            : _inFlight.Count > 0 ? new LdapResult(ResultCode.OperationsError, "requests are in progress")
            : LdapResult.Success;
        await ReplyAsync(id, new ExtendedResponse(result, ExtendedOids.StartTls)).ConfigureAwait(false);
        if (!result.IsSuccess)
        {
            return;
        }

        // Requests already received came in clear: they must not run as if TLS had carried them.
        if (!_plain.IsEmpty || !_raw.IsEmpty || _queue.Count > 0)
        {
            throw new LdapProtocolException("the client sent data before TLS started");
        }

        var tls = await _client.SecureAsync(stream => _proxy.AcceptTlsAsync(stream, _stop.Token))
            .ConfigureAwait(false);
        _clientCertificate = tls.RemoteCertificate;
        _isTls = true;
    }

    /// <summary>Sends a request to the server.</summary>
    private async ValueTask ForwardAsync(int id, LdapMessage message)
    {
        var operation = message.ProtocolOp;
        var isRootDse = operation is SearchRequest { BaseObject.Length: 0, Scope: SearchScope.BaseObject };
        if (!_isBound && !isRootDse)
        {
            var refused = new LdapResult(ResultCode.OperationsError, "bind to the proxy first");
            if (Relay.ResponseTo(operation, refused) is { } refusal)
            {
                await ReplyAsync(id, refusal).ConfigureAwait(false);
            }

            return;
        }

        // RFC 4511 section 4.1.1.1.
        if (_inFlight.ContainsKey(id))
        {
            throw new LdapProtocolException($"message ID {id} is already in use");
        }

        var unavailable = new LdapResult(ResultCode.Unavailable, "the connection to the server failed");
        if (Relay.ResponseTo(operation, unavailable) is not { } failure)
        {
            // Not a request.
            return;
        }

        LdapExchange exchange;
        try
        {
            var upstream = await UpstreamAsync(_isBound).ConfigureAwait(false);
            try
            {
                exchange = upstream.Send(operation, message.Controls);
            }
            catch (LdapConnectionClosedException)
            {
                // Closed since it was looked at: the server got nothing. A request that did go out is not sent again, as
                // the server may have run it.
                await DisposeUpstreamAsync().ConfigureAwait(false);
                upstream = await UpstreamAsync(_isBound).ConfigureAwait(false);
                exchange = upstream.Send(operation, message.Controls);
            }
        }
        catch (Exception e) when (!_stop.IsCancellationRequested)
        {
            Options.OnFailure?.Invoke(e);
            await ReplyAsync(id, failure).ConfigureAwait(false);
            return;
        }

        // The client decides how long it waits: a change notification search may stay quiet for hours.
        exchange.Timeout = null;
        var request = new InFlight(_nextSerial++, exchange);
        _inFlight.Add(id, request);
        _ = ReceiveAsync(id, request, failure);
    }

    /// <summary>Passes on the responses to a request, for the client's task to send.</summary>
    private async Task ReceiveAsync(int id, InFlight request, ProtocolOp failure)
    {
        try
        {
            try
            {
                while (await request.Exchange.ReadAsync(_stop.Token).ConfigureAwait(false) is { } message)
                {
                    await _answers.Writer.WriteAsync(new Answer(id, request.Serial, message), _stop.Token)
                        .ConfigureAwait(false);
                }
            }
            catch (Exception) when (!_stop.IsCancellationRequested)
            {
                // The server's connection failed, or the request was abandoned: this answer is then dropped.
                await _answers.Writer.WriteAsync(
                    new Answer(id, request.Serial, new LdapMessage(id, failure)),
                    _stop.Token).ConfigureAwait(false);
            }
        }
        catch (Exception e) when (e is OperationCanceledException or ObjectDisposedException
            || _stop.IsCancellationRequested)
        {
            // The client is gone.
        }
    }

    /// <summary>Sends a response of the server to the client; false to close the connection.</summary>
    private async ValueTask<bool> DeliverAsync(Answer answer)
    {
        // What the server still sent for an abandoned request is dropped.
        if (!_inFlight.TryGetValue(answer.Id, out var request) || request.Serial != answer.Serial)
        {
            return true;
        }

        var message = answer.Message;
        var isFinal = message.ProtocolOp.IsFinalResponse();
        if (isFinal)
        {
            _inFlight.Remove(answer.Id);
        }

        switch (_filter.Filter(Direction.ServerToClient, message))
        {
            case Verdict.Rewrite rewrite:
                message = rewrite.Message;
                break;
            case Verdict.Deny deny when isFinal:
                if (message.ProtocolOp is ResultResponse response)
                {
                    message = message with { ProtocolOp = response with { Result = deny.Result } };
                }

                break;
            case Verdict.Deny:
            case var verdict when verdict == Verdict.Drop:
                return true;
            case var verdict when verdict == Verdict.Disconnect:
                return false;
        }

        await SendAsync((message with { MessageId = answer.Id }).Encode()).ConfigureAwait(false);
        SetActive();
        return true;
    }

    private void AbandonAll()
    {
        foreach (var request in _inFlight.Values)
        {
            request.Exchange.Dispose();
        }

        _inFlight.Clear();
    }

    private ValueTask ReplyAsync(int id, ProtocolOp operation) => SendAsync(new LdapMessage(id, operation).Encode());

    /// <summary>
    /// Sends a message to the client. One that takes nothing of it for the idle time is as good as gone: throws
    /// <see cref="TimeoutException"/>.
    /// </summary>
    private async ValueTask SendAsync(byte[] message)
    {
        if (_isSealed == true && _layer is not null)
        {
            message = _layer.Wrap(message);
        }

        const int MaxWrite = 16 * 1024;
        var limit = Options.MaxIdleTime ?? Timeout.InfiniteTimeSpan;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token);
        try
        {
            for (var start = 0; start < message.Length; start += MaxWrite)
            {
                timeout.CancelAfter(limit);
                var part = message.AsMemory(start, Math.Min(MaxWrite, message.Length - start));
                await _client.Stream.WriteAsync(part, timeout.Token).ConfigureAwait(false);
            }

            timeout.CancelAfter(limit);
            await _client.Stream.FlushAsync(timeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!_stop.IsCancellationRequested)
        {
            throw new TimeoutException("the client does not read its responses");
        }
    }

    /// <summary>Moves what was received to <see cref="_plain"/>, out of the security layer when it is in use.</summary>
    private void Unwrap()
    {
        if (_layer is not null && _isSealed is null && !_raw.IsEmpty)
        {
            _isSealed = _raw.Span[0] != 0x30;
        }

        if (_layer is null || _isSealed != true)
        {
            _plain.Append(_raw.Span);
            _raw.Consume(_raw.Count);
            return;
        }

        while (SaslBuffer.TryGetLength(_raw.Span, MaxReceive, out var length) && _raw.Count >= length)
        {
            _plain.Append(_layer.Unwrap(_raw.Span[..length]));
            _raw.Consume(length);
        }
    }

    /// <summary>A request in progress at the server.</summary>
    /// <param name="Serial">Tells it from an earlier, abandoned one with the same message ID.</param>
    /// <param name="Exchange">Its responses.</param>
    private sealed record InFlight(long Serial, LdapExchange Exchange);

    /// <summary>A response of the server, with the message ID and the serial of its request.</summary>
    private readonly record struct Answer(int Id, long Serial, LdapMessage Message);
}
