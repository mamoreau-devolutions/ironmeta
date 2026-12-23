using System.Collections.Concurrent;
using System.Threading.Channels;
using Devolutions.IronPosh.Psrp;

namespace Devolutions.IronPosh.Proxy;

/// <summary>
/// Checks what a client sends to a session: a proxy puts it between its server side, such as a <c>WinRmShellService</c>,
/// and the transport to the real server, which has other credentials than the client's.
/// </summary>
/// <remarks>
/// Whole messages are judged, however they were cut. The server gets the pipeline that the policy saw, written again, and
/// not the bytes of the client: two readers could take those for two different things. Messages that a client has no
/// reason to send end the request that brought them.
/// </remarks>
public sealed class FilteredTransport : IPsrpTransport
{
    private readonly IPsrpTransport _server;
    private readonly IPipelinePolicy _policy;
    private readonly Fragmenter _fragmenter;
    private readonly IncomingMessages _incoming;
    private readonly IncomingMessages.Stream _session;
    private readonly ConcurrentDictionary<Guid, Pipeline> _pipelines = new();
    private readonly CancellationTokenSource _disposing = new();

    /// <summary>Bounded, so that the server waits for a client that does not read.</summary>
    private readonly Channel<PsrpBlock> _toClient = Channel.CreateBounded<PsrpBlock>(new BoundedChannelOptions(64) { SingleReader = true });

    /// <summary>
    /// The client should send the blocks of a stream one after the other. One that does not must not break what puts them
    /// together, nor mix the messages at the server.
    /// </summary>
    private readonly SemaphoreSlim _sessionLock = new(1, 1);
    private Task _forwarding = Task.CompletedTask;
    private Guid _poolId;
    private int _isDisposed;

    /// <param name="server">The session at the server, not opened yet. It is disposed of with this.</param>
    /// <param name="policy">The rules.</param>
    public FilteredTransport(IPsrpTransport server, IPipelinePolicy policy)
    {
        ArgumentNullException.ThrowIfNull(server);
        ArgumentNullException.ThrowIfNull(policy);
        _server = server;
        _policy = policy;
        _fragmenter = new Fragmenter(server.MaxFragmentSize);
        _incoming = new IncomingMessages();
        _session = _incoming.AddStream();
    }

    /// <summary>
    /// Told of the pipelines refused, with the reason. The command is null for a request to describe commands. Called
    /// concurrently.
    /// </summary>
    public Action<CreatePipeline?, string>? OnRefused { get; init; }

    public int MaxFragmentSize => _server.MaxFragmentSize;

    public bool ExpectsSessionData
    {
        get => _server.ExpectsSessionData;
        set => _server.ExpectsSessionData = value;
    }

    private enum PipelineState
    {
        /// <summary>The message that creates it has not come whole.</summary>
        New,

        /// <summary>The server has it, or is getting it.</summary>
        Created,

        /// <summary>The server never gets it: the policy refused it, or the client stopped it first.</summary>
        Refused,
    }

    private sealed class Pipeline(IncomingMessages incoming)
    {
        public IncomingMessages.Stream Default { get; } = incoming.AddStream();

        public IncomingMessages.Stream PromptResponse { get; } = incoming.AddStream();

        public SemaphoreSlim DefaultLock { get; } = new(1, 1);

        public SemaphoreSlim PromptResponseLock { get; } = new(1, 1);

        /// <summary>Changed under a lock of this object.</summary>
        public volatile PipelineState State;

        public bool IsClosed { get; set; }

        public bool IsSignaled { get; set; }

        /// <summary>Whether the server has all of the message that creates it.</summary>
        public bool IsSent { get; set; }
    }

    public async Task OpenAsync(Guid poolId, ReadOnlyMemory<byte> block, CancellationToken cancellationToken)
    {
        _poolId = poolId;
        var messages = _session.Add(block);
        if (messages.Count == 0)
        {
            throw new PsrpException("the first request of the client has no whole message");
        }

        foreach (var message in messages)
        {
            CheckSessionMessage(message);
        }

        _forwarding = ForwardAsync();
        var blocks = _fragmenter.Fragment([.. messages]);
        await _server.OpenAsync(poolId, blocks[0], cancellationToken).ConfigureAwait(false);
        foreach (var next in blocks.Skip(1))
        {
            await _server.SendAsync(Guid.Empty, PsrpStream.Default, next, cancellationToken).ConfigureAwait(false);
        }
    }

    public Task CreatePipelineAsync(Guid pipelineId, ReadOnlyMemory<byte> block, CancellationToken cancellationToken) =>
        pipelineId != Guid.Empty && _pipelines.TryAdd(pipelineId, new Pipeline(_incoming))
            ? SendAsync(pipelineId, PsrpStream.Default, block, cancellationToken)
            : throw new PsrpException($"the client created the pipeline {pipelineId} again");

    public async Task SendAsync(
        Guid pipelineId, PsrpStream stream, ReadOnlyMemory<byte> block, CancellationToken cancellationToken)
    {
        Pipeline? pipeline = null;
        if (pipelineId != Guid.Empty && !_pipelines.TryGetValue(pipelineId, out pipeline))
        {
            return;
        }

        var streamLock = pipeline is null ? _sessionLock
            : stream == PsrpStream.PromptResponse ? pipeline.PromptResponseLock
            : pipeline.DefaultLock;
        await streamLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await (pipeline is null
                ? SendToSessionAsync(stream, block, cancellationToken)
                : SendToPipelineAsync(pipeline, pipelineId, stream, block, cancellationToken)).ConfigureAwait(false);
        }
        finally
        {
            streamLock.Release();
        }
    }

    private async Task SendToSessionAsync(PsrpStream stream, ReadOnlyMemory<byte> block, CancellationToken cancellationToken)
    {
        var messages = _session.Add(block);
        foreach (var message in messages)
        {
            CheckSessionMessage(message);
        }

        await SendAsync(messages, Guid.Empty, stream, cancellationToken).ConfigureAwait(false);
    }

    private async Task SendToPipelineAsync(
        Pipeline pipeline, Guid pipelineId, PsrpStream stream, ReadOnlyMemory<byte> block, CancellationToken cancellationToken)
    {
        if (pipeline.State == PipelineState.Refused)
        {
            return;
        }

        // The state is read once for each message: a signal may change it at any time.
        var isPrompt = stream == PsrpStream.PromptResponse;
        var forwarded = new List<PsrpMessage>();
        foreach (var message in (isPrompt ? pipeline.PromptResponse : pipeline.Default).Add(block))
        {
            Check(message, pipelineId);
            var state = pipeline.State;
            if (state == PipelineState.Refused)
            {
                return;
            }

            if (state == PipelineState.New)
            {
                if (isPrompt)
                {
                    throw Unexpected(message);
                }

                var judged = await JudgeAsync(message, cancellationToken).ConfigureAwait(false);
                await CreateAsync(pipeline, judged, pipelineId, cancellationToken).ConfigureAwait(false);
            }
            else if (message.Type is PsrpMessageType.PipelineInput or PsrpMessageType.EndOfPipelineInput
                or PsrpMessageType.PipelineHostResponse)
            {
                forwarded.Add(message);
            }
            else
            {
                throw Unexpected(message);
            }
        }

        await SendAsync(forwarded, pipelineId, stream, cancellationToken).ConfigureAwait(false);
    }

    public async Task SignalAsync(Guid pipelineId, CancellationToken cancellationToken)
    {
        if (!_pipelines.TryGetValue(pipelineId, out var pipeline))
        {
            return;
        }

        PipelineState state;
        bool isSent;
        lock (pipeline)
        {
            pipeline.IsSignaled = true;
            isSent = pipeline.IsSent;
            state = pipeline.State;
            if (state == PipelineState.New)
            {
                pipeline.State = PipelineState.Refused;
            }
        }

        if (state == PipelineState.Created)
        {
            // One that the server does not have whole is stopped when it does: PowerShell would only forget it, and not say that
            // it ended.
            if (isSent)
            {
                await _server.SignalAsync(pipelineId, cancellationToken).ConfigureAwait(false);
            }
        }
        else if (state == PipelineState.New)
        {
            foreach (var block in PipelineFailure.Stopped(_poolId, pipelineId))
            {
                await _toClient.Writer.WriteAsync(block, cancellationToken).ConfigureAwait(false);
            }
        }
    }

    public Task ClosePipelineAsync(Guid pipelineId, CancellationToken cancellationToken)
    {
        if (!_pipelines.TryRemove(pipelineId, out var pipeline))
        {
            return Task.CompletedTask;
        }

        lock (pipeline)
        {
            pipeline.IsClosed = true;
        }

        pipeline.Default.Close();
        pipeline.PromptResponse.Close();
        return pipeline.State == PipelineState.Created
            ? _server.ClosePipelineAsync(pipelineId, cancellationToken)
            : Task.CompletedTask;
    }

    public Task CloseAsync(CancellationToken cancellationToken) => _server.CloseAsync(cancellationToken);

    public async ValueTask<PsrpBlock?> ReceiveAsync(CancellationToken cancellationToken)
    {
        try
        {
            return await _toClient.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (ChannelClosedException e) when (e.InnerException is null)
        {
            return null;
        }
        catch (ChannelClosedException e)
        {
            throw new IOException(e.InnerException!.Message, e.InnerException);
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _isDisposed, 1) != 0)
        {
            return;
        }

        await _disposing.CancelAsync().ConfigureAwait(false);
        await _server.DisposeAsync().ConfigureAwait(false);
        await _forwarding.ConfigureAwait(false);
    }

    private async Task ForwardAsync()
    {
        await Task.Yield();
        try
        {
            while (await _server.ReceiveAsync(_disposing.Token).ConfigureAwait(false) is { } block)
            {
                await _toClient.Writer.WriteAsync(block, _disposing.Token).ConfigureAwait(false);
            }

            _toClient.Writer.TryComplete();
        }
        catch (Exception e)
        {
            _toClient.Writer.TryComplete(e);
        }
    }

    private void CheckSessionMessage(PsrpMessage message)
    {
        Check(message, Guid.Empty);
        if (message.Type is not (PsrpMessageType.SessionCapability or PsrpMessageType.InitRunspacePool
            or PsrpMessageType.PublicKey or PsrpMessageType.SetMaxRunspaces or PsrpMessageType.SetMinRunspaces
            or PsrpMessageType.GetAvailableRunspaces or PsrpMessageType.ResetRunspaceState
            or PsrpMessageType.RunspacePoolHostResponse))
        {
            throw Unexpected(message);
        }
    }

    /// <summary>A message says itself for whom it is, which could be another than who gets it.</summary>
    private void Check(PsrpMessage message, Guid pipelineId)
    {
        if (message.Destination != PsrpDestination.Server || message.PoolId != _poolId || message.PipelineId != pipelineId)
        {
            throw Unexpected(message);
        }
    }

    private static PsrpException Unexpected(PsrpMessage message) =>
        new($"the client sent an unexpected message ({message.Type})");

    /// <summary>What the server gets instead of the message that creates a pipeline; null when it is refused.</summary>
    private async Task<PsrpMessage?> JudgeAsync(PsrpMessage message, CancellationToken cancellationToken)
    {
        var value = message.ReadValue(maxElements: IncomingMessages.MaxElements);
        CreatePipeline? pipeline = null;
        string? refusal;
        try
        {
            switch (message.Type)
            {
                case PsrpMessageType.CreatePipeline:
                    pipeline = CreatePipeline.Read(value);
                    refusal = _policy.Decide(pipeline).Refusal;
                    value = pipeline.ToValue();
                    break;
                case PsrpMessageType.GetCommandMetadata:
                    var request = GetCommandMetadata.Read(value);
                    refusal = _policy.Decide(request).Refusal;
                    value = request.ToValue();
                    break;
                default:
                    throw Unexpected(message);
            }
        }
        catch (Exception e) when (e is not PsrpException)
        {
            refusal = "it could not be checked";
        }

        if (refusal is not null)
        {
            OnRefused?.Invoke(pipeline, refusal);
            var error = new PsErrorRecord(refusal)
            {
                Category = PsErrorCategory.PermissionDenied,
                FullyQualifiedErrorId = "RefusedByProxy",
            };
            foreach (var block in PipelineFailure.Blocks(_poolId, message.PipelineId, error))
            {
                await _toClient.Writer.WriteAsync(block, cancellationToken).ConfigureAwait(false);
            }

            return null;
        }

        return PsrpMessage.Create(
            message.Destination, message.Type, message.PoolId, message.PipelineId, value,
            maxSize: IncomingMessages.MaxMessageSize - PsrpMessage.HeaderSize);
    }

    private async Task CreateAsync(Pipeline pipeline, PsrpMessage? message, Guid pipelineId, CancellationToken cancellationToken)
    {
        lock (pipeline)
        {
            // Whoever closes or signals it from here on turns to the server.
            pipeline.State = message is null || pipeline.IsClosed || pipeline.State == PipelineState.Refused
                ? PipelineState.Refused
                : PipelineState.Created;
        }

        if (message is null || pipeline.State == PipelineState.Refused)
        {
            return;
        }

        var blocks = _fragmenter.Fragment(message);
        await _server.CreatePipelineAsync(pipelineId, blocks[0], cancellationToken).ConfigureAwait(false);
        bool isClosed;
        lock (pipeline)
        {
            isClosed = pipeline.IsClosed;
        }

        // The server may have been told before it knew the pipeline, which would run on. Telling it twice does no harm.
        if (isClosed)
        {
            await _server.ClosePipelineAsync(pipelineId, cancellationToken).ConfigureAwait(false);
            return;
        }

        foreach (var block in blocks.Skip(1))
        {
            await _server.SendAsync(pipelineId, PsrpStream.Default, block, cancellationToken).ConfigureAwait(false);
        }

        bool isSignaled;
        lock (pipeline)
        {
            pipeline.IsSent = true;
            isSignaled = pipeline.IsSignaled;
        }

        if (isSignaled)
        {
            await _server.SignalAsync(pipelineId, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Small messages go together, as they came: one request for each could take longer than the client waits for its own.
    /// </summary>
    private async Task SendAsync(
        IReadOnlyList<PsrpMessage> messages, Guid pipelineId, PsrpStream stream, CancellationToken cancellationToken)
    {
        foreach (var block in _fragmenter.Fragment([.. messages]))
        {
            await _server.SendAsync(pipelineId, stream, block, cancellationToken).ConfigureAwait(false);
        }
    }
}
