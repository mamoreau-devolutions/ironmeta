using System.Net;
using System.Threading.Channels;
using Devolutions.IronMeta.Core;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Crypto;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Pdu.Compression;

namespace Devolutions.IronSmb.Server;

/// <summary>What a NEGOTIATE settled.</summary>
internal sealed record Negotiated
{
    public required NegotiateRequest Request { get; init; }

    public required Dialect Dialect { get; init; }

    public Cipher? Cipher { get; init; }

    public SigningAlgorithm Signing { get; init; }

    public Capabilities Capabilities { get; init; }

    public SecurityMode SecurityMode { get; init; }

    public uint MaxIO { get; init; }

    public CompressionContext? Compression { get; init; }

    /// <summary>
    /// <c>Connection.AcceptTransportSecurity</c>: QUIC's security replaces SMB encryption on this connection.
    /// </summary>
    public bool AcceptTransportSecurity { get; init; }

    public Guid ClientGuid => Request.ClientGuid;
}

/// <summary>The response to one request.</summary>
internal sealed record Reply(NtStatus Status, ResponseBody Body)
{
    public Reply(ResponseBody body)
        : this(NtStatus.Success, body)
    {
    }

    /// <summary>The <c>SessionId</c> of the response, when it is not the request's (new session).</summary>
    public ulong? SessionId { get; init; }

    /// <summary>The <c>TreeId</c> of the response, when it is not the request's (new tree connect).</summary>
    public uint? TreeId { get; init; }

    /// <summary>Signs the response whatever the request (the final SESSION_SETUP response).</summary>
    public bool ForceSign { get; init; }

    /// <summary>Signs the response with this key rather than the session's (session binding).</summary>
    public Signer? Signer { get; init; }

    /// <summary>The file that the request created, for the related requests of its compound.</summary>
    public FileId? FileId { get; init; }

    /// <summary>
    /// Makes this an interim response: the request it stands for completes later ([MS-SMB2] 3.3.4.2).
    /// </summary>
    public PendingRequest? Pending { get; init; }

    /// <summary>
    /// The reply is still to come from <see cref="AuthenticationStep.Complete"/>, once this step ran.
    /// </summary>
    public AuthenticationStep? Step { get; init; }

    public static Reply Error(NtStatus status) => new(status, new ErrorResponse());
}

/// <summary>A step of an authentication, which runs while the state of the server is not locked.</summary>
/// <param name="Acceptor">Whose step it is.</param>
/// <param name="Token">What the client sent.</param>
/// <param name="Complete">Makes the reply of the step; null for one that failed.</param>
internal sealed record AuthenticationStep(
    Acceptor Acceptor, ReadOnlyMemory<byte> Token, Func<IronMeta.Security.SecurityStep?, Reply> Complete);

/// <summary>A request that got an interim response and completes later ([MS-SMB2] 3.3.4.2).</summary>
internal sealed class PendingRequest
{
    public required Header Header { get; init; }

    public required bool IsEncrypted { get; init; }

    public required ulong AsyncId { get; init; }

    /// <summary>The final response; null while there is none.</summary>
    public required Func<Reply?> TryComplete { get; init; }

    /// <summary>When to look again, whatever happens.</summary>
    public TimeSpan? Deadline { get; set; }

    /// <summary>The pipe whose next message is for this request.</summary>
    public OpenPipe? Pipe { get; init; }

    /// <summary>What it counts in, until its final response.</summary>
    public CountedRequest? Counted { get; set; }
}

/// <summary>
/// A request counted in the outstanding ones of an open ([MS-SMB2] 3.3.5.2.10), until its final response (3.3.4.1).
/// </summary>
internal sealed record CountedRequest(Open Open, ushort Sequence);

/// <summary>
/// One connection of a client: framing, signing and encryption, sessions, and the dispatch of the commands.
/// </summary>
internal sealed partial class ServerConnection
{
    /// <summary>
    /// The requests a connection may have waiting: their interim responses give their credits back, which limit nothing
    /// then.
    /// </summary>
    private const int MaxPending = 512;

    private readonly ServerState _state;
    private readonly SmbServerOptions _options;
    private readonly Stream _stream;
    private readonly IPEndPoint? _localEndPoint;
    private readonly bool _isSecureTransport;

    /// <summary>The message ids the client may use: its credits.</summary>
    private readonly SequenceWindow _window = new();

    private readonly List<PendingRequest> _pending = [];

    /// <summary>The break notifications to send.</summary>
    private readonly Queue<(ulong SessionId, bool Encrypt, ResponseBody Body)> _notices = [];

    private readonly Channel<bool> _wakes = Channel.CreateBounded<bool>(
        new BoundedChannelOptions(1) { FullMode = BoundedChannelFullMode.DropWrite });

    private readonly CancellationTokenSource _closing;
    private readonly SmbEnding _ending;
    private ulong _nextAsyncId = 1;

    /// <summary>Somebody authenticated on this connection. Under the gate.</summary>
    private bool _isLoggedIn;

    public ServerConnection(
        ServerState state,
        Stream stream,
        IPEndPoint? localEndPoint,
        bool isSecureTransport,
        CancellationToken cancellationToken)
    {
        _state = state;
        _options = state.Options;
        _stream = stream;
        _localEndPoint = localEndPoint;
        _isSecureTransport = isSecureTransport;
        _closing = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        _ending = new SmbEnding(_closing.Token);
    }

    /// <summary>
    /// Serves the connection until it ends; whatever ends it badly is thrown. The client gets the answers written before.
    /// </summary>
    public async Task RunAsync()
    {
        lock (_state.Gate)
        {
            _state.Connections.Add(this);
        }

        // Reading on its own never leaves a frame half read.
        var frames = Channel.CreateBounded<byte[]>(4);

        // Whatever the connection is doing: a client that does not read holds up the writes.
        using var login = _options.Time.CreateTimer(
            static state => ((ServerConnection)state!).EndWithoutLogin(),
            this,
            _options.LoginTimeout,
            Timeout.InfiniteTimeSpan);
        var reading = ReadFramesAsync(frames.Writer);
        try
        {
            await ServeAsync(frames.Reader).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (_closing.IsCancellationRequested)
        {
        }
        finally
        {
            // Nobody waits for the client: what it has open is closed first.
            frames.Writer.TryComplete();
            lock (_state.Gate)
            {
                Disconnect();
            }

            await EndAsync(reading).ConfigureAwait(false);
            await _closing.CancelAsync().ConfigureAwait(false);
            await reading.ConfigureAwait(false);
            _ending.Dispose();
            _closing.Dispose();
        }
    }

    /// <summary>
    /// Ends the connection so that the client gets the last answers: see <see cref="SmbTransport.EndWritingAsync"/>. Not
    /// when the server is told to close it.
    /// </summary>
    private async Task EndAsync(Task reading)
    {
        _ending.Begin();
        try
        {
            if (!_closing.IsCancellationRequested
                && await SmbTransport.EndWritingAsync(_stream, _ending.Token).ConfigureAwait(false))
            {
                await reading.WaitAsync(_ending.Token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    /// <summary>Closes the connection, as a network failure would. Under the gate.</summary>
    public void Close()
    {
        if (_state.Connections.Contains(this))
        {
            _ = _closing.CancelAsync();
        }
    }

    private void EndWithoutLogin()
    {
        lock (_state.Gate)
        {
            if (!_isLoggedIn)
            {
                Close();
            }
        }
    }

    /// <summary>Queues the break notification of an open.</summary>
    public void SendBreak(Open open, ResponseBody body)
    {
        _notices.Enqueue((open.Session?.Id ?? 0, open.EncryptBreaks, body));
        Wake();
    }

    /// <summary>Has the requests that wait looked at again, if there are any.</summary>
    public void WakePending()
    {
        if (_pending.Count != 0)
        {
            Wake();
        }
    }

    private void Wake() => _wakes.Writer.TryWrite(true);

    /// <summary>
    /// Reads until the client ends the connection. What comes once the frames are complete is dropped. Does not fail.
    /// </summary>
    private async Task ReadFramesAsync(ChannelWriter<byte[]> frames)
    {
        try
        {
            while (await SmbTransport.ReadFrameAsync(_stream, _closing.Token).ConfigureAwait(false) is { } frame)
            {
                await frames.WriteAsync(frame, _closing.Token).ConfigureAwait(false);
            }

            frames.TryComplete();
        }
        catch (Exception e)
        {
            frames.TryComplete(e);
        }

        await SmbTransport.DrainAsync(_stream, _ending, _closing.Token).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
    }

    private async Task ServeAsync(ChannelReader<byte[]> frames)
    {
        using var timer = new Timer(static state => ((ServerConnection)state!).Wake(), this, -1, -1);
        Task<bool>? frameReady = null;
        while (true)
        {
            List<byte[]> outgoing;
            TimeSpan? deadline = null;
            lock (_state.Gate)
            {
                // What comes from here on wakes the connection again.
                _wakes.Reader.TryRead(out _);
                outgoing = CompletePending();
                while (_notices.TryDequeue(out var notice))
                {
                    outgoing.Add(EncodeNotice(notice.SessionId, notice.Encrypt, notice.Body));
                }

                deadline = _pending.Min(request => request.Deadline);
            }

            foreach (var message in outgoing)
            {
                await WriteAsync(message).ConfigureAwait(false);
            }

            if (frames.TryRead(out var frame))
            {
                if (await HandleFrameAsync(frame).ConfigureAwait(false) is { } response)
                {
                    await WriteAsync(response).ConfigureAwait(false);
                }

                continue;
            }

            if (frameReady is { IsCompleted: true })
            {
                if (!await frameReady.ConfigureAwait(false))
                {
                    return;
                }

                frameReady = null;
                continue;
            }

            timer.Change(
                deadline is { } time ? Max(time - Clock.Now, TimeSpan.Zero) : Timeout.InfiniteTimeSpan,
                Timeout.InfiniteTimeSpan);
            frameReady ??= frames.WaitToReadAsync(_closing.Token).AsTask();
            using var waiting = CancellationTokenSource.CreateLinkedTokenSource(_closing.Token);
            var woken = _wakes.Reader.WaitToReadAsync(waiting.Token).AsTask();
            await Task.WhenAny(frameReady, woken).ConfigureAwait(false);
            await waiting.CancelAsync().ConfigureAwait(false);
            _closing.Token.ThrowIfCancellationRequested();
        }

        static TimeSpan Max(TimeSpan left, TimeSpan right) => left > right ? left : right;
    }

    private ValueTask WriteAsync(byte[] message) => SmbTransport.WriteFrameAsync(_stream, message, _closing.Token);

    /// <summary>
    /// An oplock or lease break notification ([MS-SMB2] 3.3.4.6, 3.3.4.7): not signed, and encrypted when the open
    /// needs it.
    /// </summary>
    private byte[] EncodeNotice(ulong sessionId, bool encrypt, ResponseBody body)
    {
        var header = new Header(Command.OplockBreak)
        {
            MessageId = Header.UnsolicitedMessageId,

            // Lease breaks name no session ([MS-SMB2] 3.3.4.7).
            SessionId = body is OplockBreakResponse ? sessionId : 0,
        };
        return Seal(
            [new Outgoing(new ResponseMessage(header, body).Encode(), null, false)],
            encrypt && FindSession(sessionId) is { IsValid: true } ? sessionId : null);
    }

    private List<byte[]> CompletePending()
    {
        var messages = new List<byte[]>();
        for (var index = 0; index < _pending.Count;)
        {
            var request = _pending[index];
            if (Attempt(request.TryComplete) is not { } reply)
            {
                index++;
                continue;
            }

            _pending.RemoveAt(index);
            if (Complete(request, reply) is { } message)
            {
                messages.Add(message);
            }
        }

        return messages;
    }

    /// <summary>
    /// The final response of a request that waited ([MS-SMB2] 3.3.4.2); null when its session is gone.
    /// </summary>
    private byte[]? Complete(PendingRequest request, Reply reply)
    {
        Uncount(request.Counted);
        var received = request.Header;
        if (FindSession(received.SessionId) is not { } session)
        {
            return null;
        }

        var header = new Header(received.Command)
        {
            CreditCharge = received.CreditCharge,
            Status = reply.Status,
            Flags = HeaderFlags.AsyncCommand,
            MessageId = received.MessageId,
            AsyncId = request.AsyncId,
            SessionId = received.SessionId,
        };
        var signs = !request.IsEncrypted && session.IsValid && (received.IsSigned || session.SigningRequired);
        return Seal(
            [
                new Outgoing(
                    new ResponseMessage(header, reply.Body).Encode(), signs ? session.SignerOf(this) : null, false),
            ],
            request.IsEncrypted ? received.SessionId : null);
    }

    /// <summary>
    /// The interim response of a request that completes later. <paramref name="tryComplete"/> makes the final one, or
    /// fails; it returns null to go on waiting.
    /// </summary>
    private Reply GoAsync(
        in Request request, Func<Reply?> tryComplete, TimeSpan? deadline = null, OpenPipe? pipe = null)
    {
        if (_pending.Count >= MaxPending)
        {
            throw new StatusException(NtStatus.InsufficientResources);
        }

        var pending = new PendingRequest
        {
            Header = request.Header,
            IsEncrypted = request.IsEncrypted,
            AsyncId = _nextAsyncId++,
            TryComplete = tryComplete,
            Deadline = deadline,
            Pipe = pipe,
        };
        _pending.Add(pending);
        return Reply.Error(NtStatus.Pending) with { Pending = pending };
    }

    /// <summary>CANCEL ([MS-SMB2] 3.3.5.16): completes the request it names with <c>STATUS_CANCELLED</c>.</summary>
    private byte[]? Cancel(Header header, ReadOnlySpan<byte> raw)
    {
        if (header.IsSigned && FindSession(header.SessionId)?.SignerOf(this)?.Verify(raw) == false)
        {
            return null;
        }

        var index = _pending.FindIndex(request => request.Header.SessionId == header.SessionId
            && (header.IsAsync
                ? request.AsyncId == header.AsyncId
                : request.Header.MessageId == header.MessageId));
        if (index < 0)
        {
            return null;
        }

        var cancelled = _pending[index];
        _pending.RemoveAt(index);
        return Complete(cancelled, Reply.Error(NtStatus.Cancelled));
    }

    /// <summary>A session that this connection is a channel of.</summary>
    private Session? FindSession(ulong sessionId) =>
        _state.Sessions.GetValueOrDefault(sessionId) is { } session && session.Channels.ContainsKey(this)
            ? session
            : null;

    private void Disconnect()
    {
        // The requests still outstanding end with the connection.
        foreach (var request in _pending)
        {
            Uncount(request.Counted);
        }

        _pending.Clear();
        _notices.Clear();
        _state.Connections.Remove(this);
        foreach (var binding in _bindings.Values)
        {
            binding.Acceptor.Dispose();
        }

        _bindings.Clear();
        _state.Disconnect(this);
    }

    /// <summary>Runs a handler, whose failures become the status of the reply.</summary>
    private static Reply? Attempt(Func<Reply?> handler)
    {
        try
        {
            return handler();
        }
        catch (StatusException e)
        {
            return Reply.Error(e.Status);
        }
        catch (Exception e) when (FileSystem.IsFailure(e))
        {
            return Reply.Error(FileSystem.StatusOf(e));
        }
    }

    /// <summary>A request that passed the checks, for its handler.</summary>
    private readonly record struct Request(
        Header Header, ReadOnlyMemory<byte> Raw, bool IsEncrypted, bool IsCompound, Session Session, TreeConnect Tree);
}
