using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Threading.Channels;
using Devolutions.IronPosh.Psrp;
using Devolutions.IronWmi.WinRm;
using Devolutions.IronWmi.WsMan;

namespace Devolutions.IronPosh.WinRm;

/// <summary>
/// A session in a WinRM shell: PowerShell remoting to Windows, over HTTP or HTTPS. Give it to
/// <see cref="RunspacePool.OpenAsync"/>.
/// </summary>
/// <remarks>
/// <para>WinRM gives output only to requests that wait for it, and a connection does one request at a time. With several
/// connections, one is always left for requests that send. With only one, the client waits for output for a second at a
/// time, and for that of the session only when it expects an answer.</para>
/// <para>A request that waits for output is never canceled: that would lose its connection, and maybe the output.</para>
/// <para>For the same reason the session ends when a connection is lost with such a request on it, unless
/// <see cref="WinRmShellOptions.RobustConnections"/> is set. One that is lost while nothing uses it is replaced.</para>
/// </remarks>
public sealed class WinRmShellTransport : IPsrpTransport
{
    /// <summary>What the envelope takes besides the data, amply.</summary>
    private const int EnvelopeOverhead = 4096;

    /// <summary>How long the server waits for output before it answers that there is none.</summary>
    private const uint LongPoll = 20, MediumPoll = 2, ShortPoll = 1;

    /// <summary>How often a request that exceeds a quota is sent again: after 1, 2 and 4 seconds.</summary>
    private const int QuotaRetries = 3;

    /// <summary>What a request may take longer than the time the server has for it.</summary>
    private static readonly TimeSpan s_grace = TimeSpan.FromSeconds(30);

    /// <summary>With a single connection: how often it is used, so that nobody on the way closes it.</summary>
    private static readonly TimeSpan s_keepAlive = TimeSpan.FromSeconds(30);

    /// <summary>
    /// How long it may take to delete a shell that nobody closed, and how much of that the caller waits for.
    /// </summary>
    private static readonly TimeSpan s_cleanUp = TimeSpan.FromSeconds(15), s_cleanUpWait = TimeSpan.FromSeconds(1);

    /// <summary>
    /// With few connections: the milliseconds between two polls for the session's own messages while a pipeline is silent.
    /// It may wait for one, such as the key for a secure string that it returns.
    /// </summary>
    private const long SilentInterval = 3000;

    private readonly WinRmShellOptions _options;
    private readonly WinRmTransport _connections;
    private readonly bool _isSingle;
    private readonly bool _pollsSession;

    /// <summary>Bounded: no more is asked for while nobody takes it, so that the server holds the pipelines up.</summary>
    private readonly Channel<PsrpBlock> _received = Channel.CreateBounded<PsrpBlock>(new BoundedChannelOptions(64) { SingleReader = true });

    /// <summary>For the requests that wait for output: all connections but one, if there is more than one.</summary>
    private readonly SemaphoreSlim _polls;
    private readonly int _maxPolls;
    private readonly ConcurrentDictionary<Guid, Pipeline> _pipelines = new();
    private readonly CancellationTokenSource _closing = new();
    private readonly SemaphoreSlim _sessionDataExpected = new(0, 1);
    private volatile bool _expectsSessionData;
    private volatile bool _isPipelineSilent;
    private Task _sessionPoll = Task.CompletedTask;
    private volatile List<(string Name, string Value)> _shell = [];

    /// <summary>The request that creates the shell, for as long as its answer may come.</summary>
    private Task _creating = Task.CompletedTask;
    private volatile bool _isShellGone;

    /// <summary>How many polls run, or wait for their turn.</summary>
    private int _pollers;
    private int _requests;
    private long _lastRequest;
    private int _isDisposed;

    /// <summary>A pipeline, which WinRM calls a command.</summary>
    private sealed class Pipeline(Guid id)
    {
        public Guid Id { get; } = id;

        /// <summary>The number the server uses; old ones choose their own.</summary>
        public string CommandId { get; set; } = Shell.Format(id);

        public volatile bool IsClosed;

        /// <summary>Completes when the server has answered the request that creates it, or never will.</summary>
        public TaskCompletionSource Created { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>Whether a message said how it ended. Only used by its poll.</summary>
        public bool HasEnded { get; set; }
    }

    /// <summary>
    /// Connects nowhere yet. With <see cref="WinRmOptions.UseCurrentUser"/>, the session is that of the user of the thread
    /// that calls this, whoever opens and uses it.
    /// </summary>
    /// <exception cref="ArgumentException">The options contradict each other.</exception>
    public WinRmShellTransport(WinRmShellOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        _options = options;
        _connections = new WinRmTransport(
            options.RobustConnections ? options.Connection with { RobustConnections = true } : options.Connection);
        _isSingle = options.Connection.MaxConnections == 1;
        _pollsSession = options.Connection.MaxConnections > 2;
        _maxPolls = Math.Max(1, options.Connection.MaxConnections - 1);
        _polls = new SemaphoreSlim(_maxPolls);
    }

    public int MaxFragmentSize => (_options.MaxEnvelopeSize - EnvelopeOverhead) / 4 * 3;

    public bool ExpectsSessionData
    {
        get => _expectsSessionData;
        set
        {
            _expectsSessionData = value;
            if (value)
            {
                WakeSessionPoll();
            }
        }
    }

    /// <inheritdoc cref="WinRmTransport.SendAsync" path="/exception"/>
    /// <exception cref="WinRmFaultException">The server refused to create the session.</exception>
    public Task OpenAsync(Guid poolId, ReadOnlyMemory<byte> block, CancellationToken cancellationToken)
    {
        // Canceling only stops waiting: the server may have created the shell, and then it must be deleted.
        var creating = CreateShellAsync(Shell.CreateRequest(_options, poolId, block.Span));
        _creating = creating;
        return creating.WaitAsync(cancellationToken);
    }

    private async Task CreateShellAsync(Request request)
    {
        // First, to tell a server that is not there from one that may have created the shell.
        await _connections.ConnectAsync(CancellationToken.None).ConfigureAwait(false);
        Element body;
        try
        {
            body = await ExchangeAsync(request, _options.OpenTimeout, CancellationToken.None).ConfigureAwait(false);
        }
        catch (IOException e)
        {
            throw new IOException(
                "the connection was lost while the server created the session. If there is one, the server ends it when it has been " +
                $"idle for long enough: {e.Message}",
                e);
        }

        var selectors = body.Path("ResourceCreated", "ReferenceParameters", "SelectorSet")?.ChildrenNamed("Selector")
            .Select(s => (Name: s.Attribute("Name") ?? "", Value: s.Text.Trim())).ToList() ?? [];
        if (selectors.Count == 0)
        {
            var id = body.Path("Shell", "ShellId")?.Text.Trim()
                ?? throw new WsManException(WsManErrorKind.Protocol, "the server did not say which shell it created");
            selectors = [("ShellId", id)];
        }

        _shell = selectors;
        _sessionPoll = PollSessionAsync();
    }

    public Task SendAsync(
        Guid pipelineId, PsrpStream stream, ReadOnlyMemory<byte> block, CancellationToken cancellationToken)
    {
        string? commandId = null;
        if (pipelineId != Guid.Empty)
        {
            if (!_pipelines.TryGetValue(pipelineId, out var pipeline))
            {
                // It has been closed in the meantime.
                return Task.CompletedTask;
            }

            commandId = pipeline.CommandId;
        }

        return RequestAsync(Shell.SendRequest(commandId, stream, block.Span), cancellationToken);
    }

    public Task CreatePipelineAsync(Guid pipelineId, ReadOnlyMemory<byte> block, CancellationToken cancellationToken)
    {
        var pipeline = new Pipeline(pipelineId);
        _pipelines[pipelineId] = pipeline;
        if (cancellationToken.IsCancellationRequested)
        {
            // Looked at only now: whoever cancels and then closes it may already have been here, and found nothing to close.
            _pipelines.TryRemove(pipelineId, out _);
            pipeline.Created.TrySetResult();
            return Task.FromCanceled(cancellationToken);
        }

        var request = Shell.CommandRequest(pipelineId, block.Span);
        return CreateAsync().WaitAsync(cancellationToken);

        async Task CreateAsync()
        {
            try
            {
                var body = await RequestAsync(request, CancellationToken.None).ConfigureAwait(false);
                if (body.Path("CommandResponse", "CommandId")?.Text.Trim() is { Length: > 0 } id)
                {
                    pipeline.CommandId = id;
                }
            }
            catch
            {
                _pipelines.TryRemove(pipelineId, out _);
                throw;
            }
            finally
            {
                pipeline.Created.TrySetResult();
            }

            _ = PollPipelineAsync(pipeline);
        }
    }

    /// <exception cref="WinRmRequestLostException">The connection was lost: the pipeline may still run.</exception>
    public async Task SignalAsync(Guid pipelineId, CancellationToken cancellationToken)
    {
        if (!_pipelines.TryGetValue(pipelineId, out var pipeline))
        {
            return;
        }

        try
        {
            await SignalAsync(pipeline, Shell.StopCode, cancellationToken).ConfigureAwait(false);
        }
        catch (IOException e)
        {
            throw new WinRmRequestLostException(
                $"the connection was lost while the server was told to stop the pipeline, which may still run: {e.Message}", e);
        }
    }

    public Task ClosePipelineAsync(Guid pipelineId, CancellationToken cancellationToken)
    {
        if (!_pipelines.TryRemove(pipelineId, out var pipeline))
        {
            return Task.CompletedTask;
        }

        pipeline.IsClosed = true;
        return SignalAsync(pipeline, Shell.TerminateCode, cancellationToken);
    }

    /// <summary>
    /// On another connection the signal could overtake the request that creates the pipeline, which would run on with
    /// nobody to end it. So it goes after it, even when nobody waits for either any more.
    /// </summary>
    private Task SignalAsync(Pipeline pipeline, string code, CancellationToken cancellationToken)
    {
        return IgnoreGoneAsync(SignalAsync()).WaitAsync(cancellationToken);

        async Task SignalAsync()
        {
            await pipeline.Created.Task.ConfigureAwait(false);

            // The server answers when the pipeline has ended, and that waits until its output has been read. A single
            // connection has to do both, so there the answer must not take long. The signal counts all the same.
            var timeout = _isSingle ? TimeSpan.FromSeconds(ShortPoll) : _options.OperationTimeout;
            await RequestAsync(Shell.SignalRequest(pipeline.CommandId, code), CancellationToken.None, timeout).ConfigureAwait(false);
        }
    }

    /// <summary>A pipeline that ended may be gone: the request was for nothing then.</summary>
    private static async Task IgnoreGoneAsync(Task request)
    {
        try
        {
            await request.ConfigureAwait(false);
        }
        catch (WinRmFaultException)
        {
            // If the shell is gone as well, the polls tell.
        }
    }

    public async Task CloseAsync(CancellationToken cancellationToken)
    {
        // The polls end with the shell.
        await _closing.CancelAsync().ConfigureAwait(false);
        await DeleteShellAsync(cancellationToken).ConfigureAwait(false);
        _received.Writer.TryComplete();
    }

    private async Task DeleteShellAsync(CancellationToken cancellationToken)
    {
        if (_shell.Count > 0 && !_isShellGone)
        {
            try
            {
                await RequestAsync(new Request("", Actions.Delete), cancellationToken, isClosing: true).ConfigureAwait(false);
                _isShellGone = true;
            }
            catch (WinRmFaultException e) when (!Shell.IsQuota(e.Fault))
            {
                // It is gone already.
                _isShellGone = true;
            }
            catch (IOException e)
            {
                // Not again: the server may have done it.
                _isShellGone = true;
                throw new IOException(
                    "the connection was lost while the server closed the session. If it did not, it ends the session when it has " +
                    $"been idle for long enough: {e.Message}",
                    e);
            }
        }
    }

    public async ValueTask<PsrpBlock?> ReceiveAsync(CancellationToken cancellationToken)
    {
        try
        {
            return await _received.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (ChannelClosedException e) when (e.InnerException is null)
        {
            return null;
        }
        catch (ChannelClosedException e)
        {
            throw e.InnerException is IOException
                ? new IOException(e.InnerException.Message, e.InnerException)
                : e.InnerException!;
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _isDisposed, 1) != 0)
        {
            return;
        }

        await _closing.CancelAsync().ConfigureAwait(false);
        await CleanUpAsync().WaitAsync(s_cleanUpWait).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        _received.Writer.TryComplete();
    }

    /// <summary>
    /// Deletes a shell that was not closed: after an error here, or when opening it took too long. The server would keep
    /// it, and what runs in it, for hours. One that cannot be reached must not hold up the caller for long, though.
    /// </summary>
    private async Task CleanUpAsync()
    {
        using var limit = new CancellationTokenSource(s_cleanUp);
        try
        {
            await _creating.WaitAsync(limit.Token).ConfigureAwait(false);
            await DeleteShellAsync(limit.Token).ConfigureAwait(false);
        }
        catch (Exception)
        {
            // It ends when it has been idle for long enough.
        }

        await _connections.DisposeAsync().ConfigureAwait(false);
        await _sessionPoll.ConfigureAwait(false);
    }

    #region Requests

    /// <summary>
    /// Sends a request for the shell. Canceling only stops waiting for it: canceled for real, it would take a connection
    /// with it.
    /// </summary>
    private Task<Element> RequestAsync(
        Request request, CancellationToken cancellationToken, TimeSpan? timeout = null, bool isClosing = false)
    {
        cancellationToken.ThrowIfCancellationRequested();
        request.ResourceUri = _options.ResourceUri;
        request.Selectors = _shell;
        return SendAsync().WaitAsync(cancellationToken);

        async Task<Element> SendAsync()
        {
            Interlocked.Increment(ref _requests);
            try
            {
                return await ExchangeAsync(request, timeout ?? _options.OperationTimeout, CancellationToken.None, isClosing)
                    .ConfigureAwait(false);
            }
            finally
            {
                Volatile.Write(ref _lastRequest, Environment.TickCount64);
                Interlocked.Decrement(ref _requests);
            }
        }
    }

    /// <summary>
    /// Sends a request, again after a while if the server has too much to do for this user: what it counts, such as shells
    /// and requests at the same time, is often free again soon, and the refused request has done nothing. When the session
    /// closes, only the request that closes it (<paramref name="isClosing"/>) goes on.
    /// </summary>
    /// <exception cref="WinRmFaultException">The server refused it.</exception>
    private async Task<Element> ExchangeAsync(
        Request request, TimeSpan timeout, CancellationToken cancellationToken, bool isClosing = false)
    {
        var giveUp = isClosing ? CancellationToken.None : _closing.Token;
        for (var retry = 0; ; retry++)
        {
            try
            {
                return await ExchangeOnceAsync(request, timeout, cancellationToken).ConfigureAwait(false);
            }
            catch (WinRmFaultException e) when (retry < QuotaRetries && Shell.IsQuota(e.Fault) && !giveUp.IsCancellationRequested)
            {
                await Task.Delay(TimeSpan.FromSeconds(1 << retry), giveUp).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
                if (giveUp.IsCancellationRequested)
                {
                    throw;
                }
            }
        }
    }

    private async Task<Element> ExchangeOnceAsync(Request request, TimeSpan timeout, CancellationToken cancellationToken)
    {
        var settings = new Settings(_connections.Endpoint)
        {
            MaxEnvelopeSize = (uint)_options.MaxEnvelopeSize,
            OperationTimeout = (uint)timeout.TotalSeconds,
            Locale = _options.Locale,
        };
        var response = await _connections.SendAsync(
            request.Envelope(settings, WinRmTransport.NewMessageId()), timeout + s_grace, cancellationToken)
            .ConfigureAwait(false);
        try
        {
            return Response.Body(response);
        }
        catch (WsManFaultException e)
        {
            throw new WinRmFaultException(e);
        }
    }

    #endregion

    #region Output

    private void WakeSessionPoll()
    {
        lock (_sessionDataExpected)
        {
            if (_sessionDataExpected.CurrentCount == 0)
            {
                _sessionDataExpected.Release();
            }
        }
    }

    private async Task PollSessionAsync()
    {
        var last = Environment.TickCount64;
        try
        {
            while (!_closing.IsCancellationRequested)
            {
                if (!_pollsSession && !_expectsSessionData)
                {
                    var isWoken = await _sessionDataExpected.WaitAsync(s_keepAlive, _closing.Token).ConfigureAwait(false);
                    var isDue = _isPipelineSilent && Environment.TickCount64 - last >= SilentInterval;
                    if (isWoken && !_expectsSessionData && !isDue)
                    {
                        continue;
                    }
                }

                await PollAsync(null).ConfigureAwait(false);
                last = Environment.TickCount64;
                _isPipelineSilent = false;
            }
        }
        catch (Exception) when (_closing.IsCancellationRequested)
        {
            // The request did not outlive the shell.
        }
        catch (Exception e)
        {
            _received.Writer.TryComplete(e);
        }
    }

    private async Task PollPipelineAsync(Pipeline pipeline)
    {
        try
        {
            while (!pipeline.IsClosed && !_closing.IsCancellationRequested)
            {
                if (await PollAsync(pipeline).ConfigureAwait(false))
                {
                    if (!pipeline.HasEnded)
                    {
                        await FailAsync(new RunspacePoolException("the server ended the pipeline without a word")).ConfigureAwait(false);
                    }

                    return;
                }
            }
        }
        catch (Exception) when (pipeline.IsClosed || _closing.IsCancellationRequested)
        {
            // The request did not outlive the command.
        }
        catch (WinRmFaultException e) when (e.Fault.WsManCode != Shell.ShellNotFound)
        {
            await FailAsync(e).ConfigureAwait(false);
        }
        catch (Exception e)
        {
            _received.Writer.TryComplete(e);
        }

        async Task FailAsync(PowerShellException e)
        {
            try
            {
                await _received.Writer.WriteAsync(new PsrpBlock(pipeline.Id, default) { Failure = e }, _closing.Token).ConfigureAwait(false);
            }
            catch (Exception x) when (x is OperationCanceledException or ChannelClosedException)
            {
                // The session is over, which says enough.
            }
        }
    }

    /// <summary>Waits for output once.</summary>
    /// <returns>Whether the pipeline is over.</returns>
    private async Task<bool> PollAsync(Pipeline? pipeline)
    {
        var pollers = Interlocked.Increment(ref _pollers);
        try
        {
            await _polls.WaitAsync(_closing.Token).ConfigureAwait(false);
            try
            {
                if (_isSingle)
                {
                    await LetRequestsPassAsync().ConfigureAwait(false);
                }

                // Long only when the next pipeline does not have to wait for it.
                pollers = Math.Max(pollers, Volatile.Read(ref _pollers));
                var seconds = _isSingle || pollers > _maxPolls ? ShortPoll : pollers == _maxPolls ? MediumPoll : LongPoll;
                var request = Shell.ReceiveRequest(pipeline?.CommandId);
                request.ResourceUri = _options.ResourceUri;
                request.Selectors = _shell;
                var body = await ExchangeAsync(request, TimeSpan.FromSeconds(seconds), CancellationToken.None).ConfigureAwait(false);
                return await ReadAsync(body, pipeline).ConfigureAwait(false);
            }
            catch (WinRmFaultException e) when (Shell.IsTimeout(e.Fault))
            {
                if (pipeline is not null && !_pollsSession)
                {
                    _isPipelineSilent = true;
                    WakeSessionPoll();
                }

                return false;
            }
            finally
            {
                _polls.Release();
            }
        }
        finally
        {
            Interlocked.Decrement(ref _pollers);
        }
    }

    /// <summary>
    /// Requests often come one after the other, and each would have to wait for a poll: lets them all pass, but for no more
    /// than a second, as the server may wait for its output to be read.
    /// </summary>
    private async Task LetRequestsPassAsync()
    {
        const int Pause = 30;
        var start = Environment.TickCount64;
        while (Environment.TickCount64 - start < 1000
            && (Volatile.Read(ref _requests) > 0 || Environment.TickCount64 - Volatile.Read(ref _lastRequest) < Pause))
        {
            await Task.Delay(Pause / 2, _closing.Token).ConfigureAwait(false);
        }
    }

    /// <summary>Whether a message about the state of the pipeline starts in a block.</summary>
    private static bool HasState(ReadOnlySpan<byte> block)
    {
        const int TypeOffset = 4;
        while (block.Length >= Fragmenter.HeaderSize)
        {
            var isStart = (block[16] & 1) != 0;
            var length = BinaryPrimitives.ReadUInt32BigEndian(block[17..]);
            block = block[Fragmenter.HeaderSize..];
            if (length > block.Length)
            {
                break;
            }

            if (isStart && length >= TypeOffset + 4
                && BinaryPrimitives.ReadUInt32LittleEndian(block[TypeOffset..]) == (uint)PsrpMessageType.PipelineState)
            {
                return true;
            }

            block = block[(int)length..];
        }

        return false;
    }

    private async Task<bool> ReadAsync(Element body, Pipeline? pipeline)
    {
        var response = body.Child("ReceiveResponse")
            ?? throw new WsManException(WsManErrorKind.Protocol, "expected rsp:ReceiveResponse");
        foreach (var stream in response.ChildrenNamed("Stream"))
        {
            byte[] data;
            try
            {
                data = Convert.FromBase64String(stream.Text);
            }
            catch (FormatException e)
            {
                throw new WsManException(WsManErrorKind.Protocol, "output that is not base64", e);
            }

            if (data.Length > 0)
            {
                if (pipeline is not null)
                {
                    pipeline.HasEnded |= HasState(data);
                }

                await _received.Writer.WriteAsync(new PsrpBlock(pipeline?.Id ?? Guid.Empty, data), _closing.Token).ConfigureAwait(false);
            }
        }

        return pipeline is not null && response.Child("CommandState")?.Attribute("State") == Shell.Done;
    }

    #endregion
}
