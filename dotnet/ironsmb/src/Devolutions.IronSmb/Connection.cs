using System.Diagnostics.CodeAnalysis;
using Devolutions.IronMeta.Core;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Pdu.Compression;

namespace Devolutions.IronSmb;

/// <summary>A decoded response.</summary>
/// <param name="Header">Its header.</param>
/// <param name="Body">Its body, whose buffers are slices of <paramref name="Raw"/>.</param>
/// <param name="Raw">The message bytes, from the SMB2 header.</param>
/// <param name="Encrypted">Whether it was encrypted with the session's key.</param>
internal sealed record Response(Header Header, ResponseBody Body, ReadOnlyMemory<byte> Raw, bool Encrypted)
{
    /// <summary>
    /// Fails with the status of an error response. Some failures carry the regular body (IOCTL, [MS-SMB2] 3.3.4.4).
    /// </summary>
    public Response Check(Command command) => Body is ErrorResponse || Header.Status.IsError()
        ? throw new SmbStatusException(command, Header.Status)
        : this;

    /// <summary>
    /// The output of the response, which must not be longer than what was asked for: a caller counts on that.
    /// </summary>
    public ReadOnlyMemory<byte> Within(uint limit, ReadOnlyMemory<byte> output) => output.Length <= limit
        ? output
        : throw new SmbProtocolException(
            $"a {Header.Command} for at most {limit} bytes returned {output.Length}");

    /// <summary>The body of a response that must be a success.</summary>
    public T Expect<T>(Command command)
        where T : ResponseBody => Check(command).Body as T
            ?? throw new SmbProtocolException($"unexpected {command} response");
}

/// <summary>How to send one request.</summary>
internal sealed class Request(RequestBody body)
{
    public RequestBody Body { get; } = body;

    public ulong SessionId { get; init; }

    public uint TreeId { get; init; }

    public SessionCrypto? Session { get; init; }

    public bool Encrypt { get; init; }

    /// <summary>Extra header flags (<see cref="HeaderFlags.DfsOperations"/>).</summary>
    public HeaderFlags Flags { get; init; }

    /// <summary>
    /// Compress the request when the connection negotiated compression (a WRITE on a compressing tree).
    /// </summary>
    public bool Compress { get; init; }

    /// <summary>
    /// The request may wait for something else than the server (a lock, a change, a pipe): it has no timeout.
    /// </summary>
    public bool Waits { get; init; }

    /// <summary>
    /// Completes with the interim response of the server, which says that it has the request and that this one waits.
    /// </summary>
    public TaskCompletionSource? Accepted { get; init; }

    /// <summary>Its timeout, set by the connection.</summary>
    public Deadline? Deadline { get; set; }

    /// <summary>
    /// <c>Session.ChannelSequence</c>, for the header (SMB 3.x, [MS-SMB2] 3.2.4.1.2). Read when the request is written:
    /// it may wait long for its turn or for credits, and the server refuses an older one than it has seen.
    /// </summary>
    public Func<ushort>? ChannelSequence { get; init; }

    /// <summary>
    /// Released once the request is written: no reauthentication starts meanwhile. Not once the response comes, which
    /// may take for ever (a lock, a change notification).
    /// </summary>
    public IDisposable? Gate { get; init; }

    /// <summary>
    /// Sees the message exactly as written (before encryption), for the preauthentication integrity hash.
    /// </summary>
    public Action<byte[]>? Sent { get; init; }
}

/// <summary>
/// The time a request has left, which starts again when an earlier one is answered: on a slow link, those ahead of it
/// take their time, but a request that the server forgot ends however busy the connection is.
/// </summary>
internal sealed class Deadline : IDisposable
{
    private readonly CancellationTokenSource _limit;
    private readonly TimeSpan _timeout;

    public Deadline(TimeSpan timeout, CancellationToken cancellationToken)
    {
        _timeout = timeout;
        _limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        _limit.CancelAfter(timeout);
    }

    public CancellationToken Token => _limit.Token;

    /// <summary>The message id of the request; null until its turn comes.</summary>
    public ulong? MessageId { get; set; }

    public void AfterAnswer(ulong messageId)
    {
        if (MessageId is not { } own || messageId < own)
        {
            _limit.CancelAfter(_timeout);
        }
    }

    public void Dispose() => _limit.Dispose();
}

/// <summary>
/// A multiplexed SMB2 connection: concurrent requests share one transport, responses are matched by message id
/// ([MS-SMB2] 3.2.4.1, 3.2.5.1).
/// </summary>
internal sealed class Connection
{
    /// <summary>Credits asked for on top of what each request consumes.</summary>
    private const uint ExtraCredits = 8;

    /// <summary>Credit balance the client asks for: enough for a few pipelined 8 MiB requests.</summary>
    private const uint TargetCredits = 512;

    /// <summary>
    /// Break acknowledgments that may wait for their answers, on top of one for each open that has something to break.
    /// </summary>
    private const int ExtraAcknowledgments = 64;

    private readonly Stream _stream;

    /// <summary>
    /// Held while a frame is written, and while its request waits for credits: it keeps requests in message id order.
    /// </summary>
    private readonly SemaphoreSlim _writer = new(1, 1);

    /// <summary>Protects the fields below.</summary>
    private readonly object _lock = new();
    private readonly Dictionary<ulong, Pending> _pending = [];
    private readonly Dictionary<ulong, SessionCrypto> _sessions = [];

    /// <summary>The sessions being logged off.</summary>
    private readonly HashSet<ulong> _ending = [];

    /// <summary>The sessions that go on without this connection.</summary>
    private readonly HashSet<ulong> _moved = [];
    private readonly HashSet<Deadline> _deadlines = [];

    /// <summary>CANCELs of abandoned requests, written before the next request.</summary>
    private List<Pending> _cancels = [];
    private ulong _nextMessageId;
    private uint _credits = 1;

    /// <summary>The break acknowledgments without an answer.</summary>
    private int _acknowledging;

    /// <summary>The most credits held at once, since they were last too few for a request.</summary>
    private uint _mostCredits = 1;
    private SmbConnectionClosedException? _closed;

    /// <summary>Completed, and replaced, when credits, a CANCEL or the end of the connection come.</summary>
    private TaskCompletionSource _change = NewSignal();

    private readonly SmbEnding _limit = new();
    private Task _reading = Task.CompletedTask;

    private Connection(Stream stream) => _stream = stream;

    public bool LargeMtu { get; set; }

    /// <summary>What NEGOTIATE agreed on for compression.</summary>
    public CompressionContext? Compression { get; set; }

    public TimeSpan? RequestTimeout { get; set; }

    /// <summary>The opens and break events: a channel of a session shares those of the first connection.</summary>
    public BreakRegistry Breaks { get; set; } = new();

    /// <summary>The largest payload that the credits held allow in one request.</summary>
    public uint AffordableSize
    {
        get
        {
            lock (_lock)
            {
                return Math.Clamp(_mostCredits, 1, ushort.MaxValue) * 65536;
            }
        }
    }

    /// <summary>Whether the connection is closed.</summary>
    public bool IsClosed
    {
        get
        {
            lock (_lock)
            {
                return _closed is not null;
            }
        }
    }

    /// <summary>Starts reading <paramref name="stream"/>, which the connection owns from now on.</summary>
    public static Connection Start(Stream stream)
    {
        var connection = new Connection(stream);
        connection._reading = Task.Run(connection.ReadLoopAsync);
        return connection;
    }

    /// <summary>
    /// Registers an open that holds an oplock or a lease, and processes the breaks that came before.
    /// </summary>
    /// <param name="record">The open.</param>
    /// <param name="since">The <see cref="BreakRegistry.Position"/> before its CREATE was sent.</param>
    public void RegisterOpen(OpenRecord record, long since = 0)
    {
        foreach (var notice in Breaks.Register(record, since))
        {
            HandleBreak(notice);
        }
    }

    public void RegisterSession(ulong sessionId, SessionCrypto crypto)
    {
        lock (_lock)
        {
            _sessions[sessionId] = crypto;
            _moved.Remove(sessionId);
        }
    }

    /// <summary>Tells that a LOGOFF is about to be sent: nothing more goes in the session.</summary>
    public void BeginLogoff(ulong sessionId)
    {
        lock (_lock)
        {
            _ending.Add(sessionId);
        }
    }

    /// <summary>
    /// Forgets a session that ended. The server may never answer what waits in it (a watch, a lock): that ends too.
    /// Returns whether answers, which need the keys of the session, may still come.
    /// </summary>
    /// <param name="sessionId">The session.</param>
    /// <param name="goesOn">
    /// The session does not end, but goes on over other connections: its requests fail as if this one was lost.
    /// </param>
    public bool UnregisterSession(ulong sessionId, bool goesOn = false)
    {
        Pending[] waiting;
        lock (_lock)
        {
            _sessions.Remove(sessionId);
            _ending.Remove(sessionId);
            if (goesOn)
            {
                _moved.Add(sessionId);
            }

            waiting = [.. _pending.Values.Where(pending => pending.SessionId == sessionId)];
        }

        foreach (var pending in waiting)
        {
            pending.Fail(
                goesOn ? Moved() : new SmbStatusException(pending.Command, NtStatus.UserSessionDeleted));
        }

        return waiting.Length != 0;
    }

    /// <summary>
    /// Ends the connection: its requests, those waiting and those to come, fail with <paramref name="reason"/>.
    /// </summary>
    public void Close(string reason, Exception? cause = null)
    {
        End(reason, cause);

        // Ends the read, and a write that a silent server holds up.
        _stream.Dispose();
    }

    /// <summary>
    /// The same, but the server gets the requests written before, in the background: a CLOSE may be among them, for which
    /// nobody waits.
    /// </summary>
    public async Task CloseAsync(string reason)
    {
        // With every request answered, nothing is on its way.
        if (!End(reason, null))
        {
            _stream.Dispose();
            return;
        }

        _limit.Begin();
        try
        {
            await _writer.WaitAsync(_limit.Token).ConfigureAwait(false);
            if (await SmbTransport.EndWritingAsync(_stream, _limit.Token).ConfigureAwait(false))
            {
                await _reading.WaitAsync(_limit.Token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
        }
        finally
        {
            _stream.Dispose();
            _limit.Dispose();
        }
    }

    /// <summary>Fails the requests, and returns whether there were any.</summary>
    private bool End(string reason, Exception? cause)
    {
        Pending[] pending;
        SmbConnectionClosedException closed;
        TaskCompletionSource change;
        lock (_lock)
        {
            closed = _closed ??= new SmbConnectionClosedException(reason, cause);
            pending = [.. _pending.Values];
            _pending.Clear();
            change = TakeChange();
        }

        foreach (var request in pending)
        {
            request.Fail(new SmbConnectionClosedException(closed.Reason, closed.InnerException));
        }

        change.TrySetResult();
        return pending.Length != 0;
    }

    /// <summary>
    /// Sends a request and waits for its final response (interim <c>STATUS_PENDING</c> responses are skipped). The
    /// request timeout (<see cref="SmbClientOptions.RequestTimeout"/>) covers the writing too: a server that stops
    /// reading holds up the write, and the requests waiting behind it. A request whose caller leaves is cancelled on
    /// the server.
    /// </summary>
    public async Task<Response> SendAsync(Request request, CancellationToken cancellationToken)
    {
        if (request.Waits || RequestTimeout is not { } timeout)
        {
            return await ExchangeAsync(request, cancellationToken).ConfigureAwait(false);
        }

        using var deadline = new Deadline(timeout, cancellationToken);
        request.Deadline = deadline;
        lock (_lock)
        {
            _deadlines.Add(deadline);
        }

        try
        {
            return await ExchangeAsync(request, deadline.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException($"the server did not answer the {request.Body.Command} request in time");
        }
        finally
        {
            lock (_lock)
            {
                _deadlines.Remove(deadline);
            }
        }
    }

    private static SmbConnectionClosedException Moved() => new("the session left this connection", null);

    private static TaskCompletionSource NewSignal() => new(TaskCreationOptions.RunContinuationsAsynchronously);

    /// <summary>
    /// The request that undoes what an abandoned one did: its caller left before the response came, and nobody else
    /// knows the handle, the tree or the locks it made.
    /// </summary>
    private static (RequestBody Body, uint TreeId)? Undo(Response response, Pending request)
    {
        if (!response.Header.Status.IsSuccess())
        {
            return null;
        }

        return response.Body switch
        {
            CreateResponse create => (new CloseRequest { FileId = create.FileId }, request.TreeId),
            TreeConnectResponse => (new TreeDisconnectRequest(), response.Header.TreeId),
            LockResponse when request.Unlock is { } unlock => (unlock, request.TreeId),
            _ => null,
        };
    }

    private TaskCompletionSource TakeChange()
    {
        var change = _change;
        _change = NewSignal();
        return change;
    }

    private async Task<Response> ExchangeAsync(Request request, CancellationToken cancellationToken)
    {
        Pending pending;
        try
        {
            pending = await WriteRequestAsync(request, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            request.Gate?.Dispose();
        }

        Response response;
        try
        {
            response = await pending.Completion.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            if (Abandon(pending))
            {
                throw;
            }

            // The answer is being checked, or came at the same time: the caller gets it after all.
            response = await pending.Completion.Task.ConfigureAwait(false);
        }

        return request.Encrypt && !response.Encrypted
            ? throw new SmbProtocolException("the response to an encrypted request is not encrypted")
            : response;
    }

    private async Task<Pending> WriteRequestAsync(Request request, CancellationToken cancellationToken)
    {
        var charge = LargeMtu ? request.Body.CreditCharge : (ushort)1;
        await _writer.WaitAsync(cancellationToken).ConfigureAwait(false);

        // A write goes to its end even when the caller leaves: half a frame would garble everything after it.
        var writing = Task.CompletedTask;
        try
        {
            Pending? pending;
            ushort creditRequest;
            while (true)
            {
                // CANCELs cost no credit, and may be what gives some back: they do not wait for credits.
                var cancels = MakeCancelFrames();
                if (cancels.Count != 0)
                {
                    writing = WriteFramesAsync(cancels);
                    await writing.WaitAsync(cancellationToken).ConfigureAwait(false);
                }

                if (TryReserve(request, charge, out pending, out creditRequest, out var change))
                {
                    break;
                }

                await change.WaitAsync(cancellationToken).ConfigureAwait(false);
            }

            byte[] frame;
            try
            {
                frame = Encode(request, pending.MessageId, charge, creditRequest);
            }
            catch
            {
                Unreserve(pending, charge);
                throw;
            }

            writing = WriteFramesAsync([frame]);
            try
            {
                await writing.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                // The server gets the request whole: it must be cancelled like any other.
                if (Abandon(pending))
                {
                    throw;
                }
            }

            return pending;
        }
        finally
        {
            if (writing.IsCompleted)
            {
                _writer.Release();
            }
            else
            {
                _ = writing.ContinueWith(
                    static (task, writer) =>
                    {
                        _ = task.Exception;
                        ((SemaphoreSlim)writer!).Release();
                    },
                    _writer,
                    CancellationToken.None,
                    TaskContinuationOptions.ExecuteSynchronously,
                    TaskScheduler.Default);
            }
        }
    }

    /// <summary>
    /// Whether a request may still go in a session. After its logoff, or its failed reauthentication, a server ends the
    /// connection, which has other sessions to serve, with an encrypted message for a session it does not know. The
    /// caller holds the lock.
    /// </summary>
    private bool Accepts(ulong sessionId, Command command) => sessionId == 0
        || command is Command.SessionSetup or Command.Logoff
        || (_sessions.ContainsKey(sessionId) && !_ending.Contains(sessionId));

    /// <summary>
    /// Takes the credits and the message ids of a request, when there are enough. The caller holds the writer lock.
    /// Otherwise, <paramref name="change"/> completes when there may be.
    /// </summary>
    private bool TryReserve(
        Request request,
        ushort charge,
        [NotNullWhen(true)] out Pending? pending,
        out ushort creditRequest,
        out Task change)
    {
        lock (_lock)
        {
            ThrowIfClosed();
            if (!Accepts(request.SessionId, request.Body.Command))
            {
                throw _moved.Contains(request.SessionId)
                    ? Moved()
                    : new SmbStatusException(request.Body.Command, NtStatus.UserSessionDeleted);
            }

            pending = null;
            creditRequest = 0;
            change = _change.Task;
            if (_credits < charge)
            {
                // Is a response coming to grant more? The interim one of a request that waits did, and its final one
                // grants none ([MS-SMB2] 3.3.4.2).
                if (_pending.Count != 0
                    && (_credits == 0 || _pending.Values.Any(request => request.AsyncId is null)))
                {
                    return false;
                }

                _mostCredits = _credits;
                throw new SmbCreditsException(_credits, charge);
            }

            _credits -= charge;
            pending = new Pending
            {
                Command = request.Body.Command,
                MessageId = _nextMessageId,
                SessionId = request.SessionId,
                Session = _sessions.GetValueOrDefault(request.SessionId),
                TreeId = request.TreeId,
                Encrypt = request.Encrypt,
                Unlock = (request.Body as LockRequest)?.Undo(),
                Accepted = request.Accepted,
            };
            _nextMessageId += charge;
            _pending.Add(pending.MessageId, pending);
            if (request.Deadline is { } deadline)
            {
                deadline.MessageId = pending.MessageId;
            }

            // Ask for what this request consumes, plus enough to reach the target balance.
            var missing = TargetCredits > _credits ? TargetCredits - _credits : 0;
            creditRequest = (ushort)Math.Min(charge + Math.Max(missing, ExtraCredits), ushort.MaxValue);
            return true;
        }
    }

    /// <summary>
    /// Gives back what <see cref="TryReserve"/> took, for a request that was not sent. The writer lock kept other
    /// requests from taking the ids after these.
    /// </summary>
    private void Unreserve(Pending pending, ushort charge)
    {
        lock (_lock)
        {
            _pending.Remove(pending.MessageId);
            _credits += charge;
            _nextMessageId = pending.MessageId;
        }
    }

    private void ThrowIfClosed()
    {
        if (_closed is { } closed)
        {
            throw new SmbConnectionClosedException(closed.Reason, closed.InnerException);
        }
    }

    private byte[] Encode(Request request, ulong messageId, ushort charge, ushort creditRequest)
    {
        var header = new Header(request.Body.Command)
        {
            MessageId = messageId,
            CreditCharge = LargeMtu ? charge : (ushort)0,
            Credits = creditRequest,
            SessionId = request.SessionId,
            TreeId = request.TreeId,
            Flags = request.Flags,

            // In a request, the Status field carries the ChannelSequence (SMB 3.x).
            Status = (NtStatus)(request.ChannelSequence?.Invoke() ?? 0),
        };
        var compression = request.Compress ? Compression : null;
        var sealedRequest = Codec.SealRequest(header, request.Body, request.Session, request.Encrypt, compression);
        if (sealedRequest.Frame.Length > Framing.MaxTransportFrame)
        {
            throw new ArgumentException("SMB frame larger than 16 MiB");
        }

        request.Sent?.Invoke(sealedRequest.Message);
        return sealedRequest.Frame;
    }

    private async Task WriteFramesAsync(IReadOnlyList<byte[]> frames)
    {
        try
        {
            foreach (var frame in frames)
            {
                await SmbTransport.WriteFrameAsync(_stream, frame, _limit).ConfigureAwait(false);
            }
        }
        catch (Exception e)
        {
            Close($"write failed: {e.Message}", e);
            throw new SmbConnectionClosedException($"write failed: {e.Message}", e);
        }
    }

    /// <summary>
    /// Leaves a request ([MS-SMB2] 3.2.4.24): its CANCEL is written before any request sent after this call, so a
    /// request that is cancelled cannot be answered with what a later request did. Returns false when it was answered
    /// already.
    /// </summary>
    private bool Abandon(Pending pending)
    {
        TaskCompletionSource change;
        lock (_lock)
        {
            if (pending.Answered || _closed is not null)
            {
                return false;
            }

            pending.Abandoned = true;
            _cancels.Add(pending);

            // A request waiting for credits has the writer: it writes the CANCEL.
            change = TakeChange();
        }

        change.TrySetResult();
        _ = Task.Run(WriteCancelsAsync);
        return true;
    }

    private async Task WriteCancelsAsync()
    {
        await _writer.WaitAsync().ConfigureAwait(false);
        try
        {
            await WriteFramesAsync(MakeCancelFrames()).ConfigureAwait(false);
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException or WireFormatException)
        {
            // The connection is closed, or the session: nothing is left to cancel.
        }
        finally
        {
            _writer.Release();
        }
    }

    /// <summary>
    /// The queued CANCELs, to write now, except those of requests that were answered; the caller holds the writer lock.
    /// A CANCEL has the <c>AsyncId</c> of the interim response when there was one, else the <c>MessageId</c> of the
    /// request. It consumes no credit and gets no response.
    /// </summary>
    private List<byte[]> MakeCancelFrames()
    {
        List<(Header Header, SessionCrypto? Session, bool Encrypt)> cancels = [];
        lock (_lock)
        {
            if (_closed is null)
            {
                foreach (var pending in _cancels)
                {
                    // One that waited in a session that ended, ended with it.
                    if (pending.Answered || pending.Command == Command.Logoff
                        || !Accepts(pending.SessionId, pending.Command))
                    {
                        continue;
                    }

                    var header = new Header(Command.Cancel)
                    {
                        SessionId = pending.SessionId,
                        MessageId = pending.MessageId,
                    };
                    if (pending.AsyncId is { } asyncId)
                    {
                        header.Flags = HeaderFlags.AsyncCommand;
                        header.AsyncId = asyncId;
                    }

                    // Encrypted when the request was and the key is still known, signed otherwise.
                    var session = _sessions.GetValueOrDefault(pending.SessionId);
                    cancels.Add((header, session, pending.Encrypt && session?.Encryption is not null));
                }
            }

            if (_cancels.Count != 0)
            {
                _cancels = [];
            }
        }

        var frames = new List<byte[]>(cancels.Count);
        foreach (var (header, session, encrypt) in cancels)
        {
            frames.Add(Codec.SealRequest(header, new CancelRequest(), session, encrypt).Frame);
        }

        return frames;
    }

    [SuppressMessage("Design", "CA1031", Justification = "whatever ends the reading ends the connection")]
    private async Task ReadLoopAsync()
    {
        try
        {
            while (await SmbTransport.ReadFrameAsync(_stream, _limit).ConfigureAwait(false) is { } frame)
            {
                // Once closed, the server only has to be heard out.
                if (!IsClosed)
                {
                    Dispatch(frame);
                }
            }

            Close("the server closed the connection");
        }
        catch (WireFormatException e)
        {
            Close(e.Message, e);
        }
        catch (Exception e)
        {
            if (IsClosed)
            {
                // TLS may read no more once it ended its writing, but the server still has to be heard out.
                await SmbTransport.DrainAsync(_stream, _limit, _limit.Token)
                    .ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            }

            Close($"read failed: {e.Message}", e);
        }
    }

    /// <summary>Handles one frame from the server. A failure closes the connection.</summary>
    private void Dispatch(byte[] frame)
    {
        var opened = Codec.OpenFrame(
            frame,
            id =>
            {
                lock (_lock)
                {
                    // A response may come after its session ended; the connection has others to serve.
                    var session = _sessions.GetValueOrDefault(id)
                        ?? _pending.Values.FirstOrDefault(request => request.SessionId == id)?.Session;
                    return session?.Decryption;
                }
            },
            Compression);
        foreach (var message in opened.SplitMessages())
        {
            DispatchMessage(message, opened.EncryptedBy);
        }
    }

    /// <param name="message">One message, from its SMB2 header.</param>
    /// <param name="encryptedBy">The session whose key decrypted the message, if it was encrypted.</param>
    private void DispatchMessage(ReadOnlyMemory<byte> message, ulong? encryptedBy)
    {
        Header header;
        try
        {
            header = Header.Decode(message.Span);
            if (header.MessageId == Header.UnsolicitedMessageId)
            {
                // Break notifications are not signed ([MS-SMB2] 3.2.5.1.3). Others are ignored.
                if (header.Command == Command.OplockBreak)
                {
                    HandleBreak(ResponseMessage.Decode(message).Body);
                }

                return;
            }
        }
        catch (WireFormatException)
        {
            // Nobody waits for it.
            return;
        }

        var interim = header.Status == NtStatus.Pending && header.IsAsync;
        Pending? pending;
        SessionCrypto? session = null;
        TaskCompletionSource change;
        lock (_lock)
        {
            _credits = uint.MaxValue - _credits < header.Credits ? uint.MaxValue : _credits + header.Credits;
            _mostCredits = Math.Max(_mostCredits, _credits);
            if (_pending.TryGetValue(header.MessageId, out pending))
            {
                if (interim)
                {
                    pending.AsyncId = header.AsyncId;
                    pending.Accepted?.TrySetResult();
                }
                else
                {
                    pending.Answered = true;
                    _pending.Remove(header.MessageId);
                    foreach (var deadline in _deadlines)
                    {
                        deadline.AfterAnswer(header.MessageId);
                    }

                    session = _sessions.GetValueOrDefault(pending.SessionId) ?? pending.Session;
                }
            }

            change = TakeChange();
        }

        change.TrySetResult();
        if (interim || pending is null)
        {
            return;
        }

        Response response;
        try
        {
            var encrypted = encryptedBy == pending.SessionId;
            Codec.VerifyResponse(message.Span, header, session, encrypted);
            if (header.Command != pending.Command)
            {
                throw new SmbProtocolException($"the response to a {pending.Command} is for a {header.Command}");
            }

            var decoded = ResponseMessage.Decode(message);
            response = new Response(decoded.Header, decoded.Body, message, encrypted);
        }
        catch (Exception e) when (e is WireFormatException or ObjectDisposedException)
        {
            pending.Fail(e);
            return;
        }

        if (!pending.Abandoned)
        {
            pending.Completion.TrySetResult(response);
        }
        else if (Undo(response, pending) is var (body, treeId))
        {
            SendInBackground(new Request(body)
            {
                SessionId = pending.SessionId,
                TreeId = treeId,
                Session = session,
                Encrypt = pending.Encrypt,
            });
        }
    }

    private void HandleBreak(ResponseBody notice)
    {
        if (Breaks.Handle(notice) is not var (acknowledgment, record))
        {
            return;
        }

        SessionCrypto? session;
        lock (_lock)
        {
            session = _sessions.GetValueOrDefault(record.SessionId);
        }

        // A server that breaks the same lease again and again, and answers none of the acknowledgments.
        if (Interlocked.Increment(ref _acknowledging) > Breaks.OpenCount + ExtraAcknowledgments)
        {
            Close("the server leaves too many break acknowledgments unanswered");
            return;
        }

        // On the open's session and tree ([MS-SMB2] 3.2.4.25 and 3.2.4.26).
        SendInBackground(
            new Request(acknowledgment)
            {
                SessionId = record.SessionId,
                TreeId = record.TreeId,
                Session = session,
                Encrypt = record.Encrypt,
            },
            response =>
            {
                if (response.Header.Status != NtStatus.Success)
                {
                    // 3.2.5.19.3 and 3.2.5.19.4: the oplock or lease is gone.
                    record.Caching = default;
                }
            },
            () => Interlocked.Decrement(ref _acknowledging));
    }

    private void SendInBackground(
        Request request, Action<Response>? answered = null, Action? ended = null) => _ = Task.Run(async () =>
    {
        try
        {
            var response = await SendAsync(request, CancellationToken.None).ConfigureAwait(false);
            answered?.Invoke(response);
        }
        catch (Exception e) when (
            e is IOException or WireFormatException or TimeoutException or ObjectDisposedException)
        {
            // Nobody waits for it, and a connection that failed takes its opens along.
        }
        finally
        {
            ended?.Invoke();
        }
    });

    private sealed class Pending
    {
        public required Command Command { get; init; }

        public required ulong MessageId { get; init; }

        /// <summary>
        /// The session of the request, whatever session its response names ([MS-SMB2] 3.2.5.1.3).
        /// </summary>
        public required ulong SessionId { get; init; }

        /// <summary>Its keys when the request left, for a response that comes after the session is gone.</summary>
        public SessionCrypto? Session { get; init; }

        public uint TreeId { get; init; }

        public bool Encrypt { get; init; }

        /// <summary>For a LOCK, what gives the ranges back.</summary>
        public LockRequest? Unlock { get; init; }

        /// <summary><c>AsyncId</c> from an interim response, which a CANCEL must use.</summary>
        public ulong? AsyncId { get; set; }

        /// <summary>Told about that response.</summary>
        public TaskCompletionSource? Accepted { get; init; }

        /// <summary>The final response came.</summary>
        public bool Answered { get; set; }

        /// <summary>The caller left.</summary>
        public bool Abandoned { get; set; }

        public TaskCompletionSource<Response> Completion { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public void Fail(Exception error)
        {
            if (Completion.TrySetException(error))
            {
                // Observed here: the caller may have left.
                _ = Completion.Task.Exception;
            }
        }
    }
}
