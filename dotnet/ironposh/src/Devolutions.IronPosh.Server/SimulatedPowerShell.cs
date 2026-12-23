using System.Collections.Concurrent;
using System.Threading.Channels;
using Devolutions.IronPosh.Psrp;

namespace Devolutions.IronPosh.Server;

/// <summary>Runs a pipeline of a <see cref="SimulatedPowerShell"/>.</summary>
/// <param name="pipeline">What the client asks for, and where the output goes.</param>
/// <param name="cancellationToken">Canceled when the client stops the pipeline.</param>
/// <remarks>
/// When it returns, the pipeline is completed. An exception fails it: a <see cref="PipelineFailedException"/> with its
/// error record, any other with its message.
/// </remarks>
public delegate Task PipelineHandler(ServerPipeline pipeline, CancellationToken cancellationToken);

/// <summary>
/// The server end of a session, without PowerShell: a handler in .NET runs the pipelines. It is a transport, so a
/// <see cref="RunspacePool"/> can use it directly, and <see cref="WinRmShellService"/> offers it over WinRM.
/// </summary>
/// <param name="handler">Runs each pipeline.</param>
public sealed class SimulatedPowerShell(PipelineHandler handler) : IPsrpTransport
{
    /// <summary>The blocks that may wait for the client before pipelines do.</summary>
    private const int MaxWaiting = 256;

    private readonly PipelineHandler _handler = handler ?? throw new ArgumentNullException(nameof(handler));

    /// <summary>Not for a single reader: such a channel does not count what is in it.</summary>
    private readonly Channel<PsrpBlock> _toClient = Channel.CreateUnbounded<PsrpBlock>();
    private readonly ConcurrentDictionary<Guid, ServerPipeline> _pipelines = new();
    private readonly IncomingMessages _incoming = new();
    private readonly ConcurrentDictionary<(Guid, PsrpStream), IncomingMessages.Stream> _streams = new();
    private readonly TaskCompletionSource<SessionKey> _key = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly CancellationTokenSource _closing = new();
    private readonly Fragmenter _fragmenter = new(OutOfProcessPacket.MaxFragmentSize);
    private readonly object _gate = new();
    private Guid _poolId;
    private int _maxRunspaces = 1;
    private int _running;
    private readonly LinkedList<ServerPipeline> _waiting = new();

    /// <summary>How many pipelines wait for a runspace.</summary>
    internal int WaitingCount
    {
        get
        {
            lock (_gate)
            {
                return _waiting.Count;
            }
        }
    }

    public int MaxFragmentSize => OutOfProcessPacket.MaxFragmentSize;

    /// <summary>Not used: it sends without being asked.</summary>
    public bool ExpectsSessionData { get; set; }

    /// <summary>What the client told when it opened the session; null before.</summary>
    public InitRunspacePool? Client { get; private set; }

    /// <summary>What the client gets as <see cref="RunspacePool.ApplicationPrivateData"/>.</summary>
    public PsDictionary? ApplicationPrivateData { get; init; }

    public Task OpenAsync(Guid poolId, ReadOnlyMemory<byte> block, CancellationToken cancellationToken)
    {
        _poolId = poolId;
        return SendAsync(Guid.Empty, PsrpStream.Default, block, cancellationToken);
    }

    public Task CreatePipelineAsync(Guid pipelineId, ReadOnlyMemory<byte> block, CancellationToken cancellationToken)
    {
        if (!_pipelines.TryAdd(pipelineId, new ServerPipeline(this, pipelineId)))
        {
            throw new InvalidOperationException($"there is a pipeline {pipelineId} already");
        }

        return SendAsync(pipelineId, PsrpStream.Default, block, cancellationToken);
    }

    /// <remarks>
    /// Completes when there is room for more: a client may send input that the handler does not read, or requests whose
    /// answers it does not take.
    /// </remarks>
    public async Task SendAsync(
        Guid pipelineId, PsrpStream stream, ReadOnlyMemory<byte> block, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_closing.IsCancellationRequested, this);
        ServerPipeline? pipeline = null;
        if (pipelineId != Guid.Empty && !_pipelines.TryGetValue(pipelineId, out pipeline))
        {
            // It was closed in the meantime.
            return;
        }

        foreach (var message in _streams.GetOrAdd((pipelineId, stream), _ => _incoming.AddStream()).Add(block))
        {
            Handle(message);
        }

        using var waiting = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _closing.Token);
        await (pipeline?.WaitForReaderAsync(waiting.Token) ?? WaitForClientAsync(waiting.Token)).ConfigureAwait(false);
    }

    public Task SignalAsync(Guid pipelineId, CancellationToken cancellationToken)
    {
        if (!_pipelines.TryGetValue(pipelineId, out var pipeline))
        {
            return Task.CompletedTask;
        }

        lock (_gate)
        {
            // One that never ran is not kept until there is a runspace for it.
            _waiting.Remove(pipeline);
        }

        return pipeline.StopAsync().WaitAsync(cancellationToken);
    }

    public async Task ClosePipelineAsync(Guid pipelineId, CancellationToken cancellationToken)
    {
        try
        {
            await SignalAsync(pipelineId, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _pipelines.TryRemove(pipelineId, out _);
            foreach (var stream in Enum.GetValues<PsrpStream>())
            {
                if (_streams.TryRemove((pipelineId, stream), out var incoming))
                {
                    incoming.Close();
                }
            }
        }
    }

    public async Task CloseAsync(CancellationToken cancellationToken)
    {
        await Task.WhenAll(_pipelines.Values.Select(p => p.StopAsync())).WaitAsync(cancellationToken).ConfigureAwait(false);
        Post(PsrpMessageType.RunspacePoolState, Guid.Empty, new RunspacePoolStateMessage(PsRunspacePoolState.Closed).ToValue());
        await _closing.CancelAsync().ConfigureAwait(false);
        _toClient.Writer.TryComplete();
    }

    /// <summary>Ends the session as if the server broke down.</summary>
    public void Abort(string reason) => _toClient.Writer.TryComplete(new IOException(reason));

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
        await _closing.CancelAsync().ConfigureAwait(false);
        await Task.WhenAll(_pipelines.Values.Select(p => p.StopAsync())).ConfigureAwait(false);
        _toClient.Writer.TryComplete();
        if (_key.Task.IsCompletedSuccessfully)
        {
            _key.Task.Result.Dispose();
        }
    }

    private static PsValue Read(PsrpMessage message, SessionKey? key = null) =>
        message.ReadValue(key, IncomingMessages.MaxElements);

    private void Handle(PsrpMessage message)
    {
        if (message.Destination != PsrpDestination.Server)
        {
            throw new PsrpException($"the client sent a message for a client ({message.Type})");
        }

        if (message.PipelineId != Guid.Empty)
        {
            if (_pipelines.TryGetValue(message.PipelineId, out var pipeline))
            {
                Handle(pipeline, message);
            }

            return;
        }

        switch (message.Type)
        {
            case PsrpMessageType.SessionCapability:
                _ = SessionCapability.Read(Read(message));
                break;
            case PsrpMessageType.InitRunspacePool:
                Client = InitRunspacePool.Read(Read(message));
                _maxRunspaces = Client.MaxRunspaces;
                Post(PsrpMessageType.SessionCapability, Guid.Empty, SessionCapability.Default.ToValue());
                Post(
                    PsrpMessageType.ApplicationPrivateData, Guid.Empty,
                    new ApplicationPrivateData(ApplicationPrivateData).ToValue());
                Post(
                    PsrpMessageType.RunspacePoolState, Guid.Empty,
                    new RunspacePoolStateMessage(PsRunspacePoolState.Opened).ToValue());
                break;
            case PsrpMessageType.PublicKey:
                AnswerKey(PublicKeyMessage.Read(Read(message)));
                break;
            case PsrpMessageType.SetMaxRunspaces:
                var setMax = SetMaxRunspaces.Read(Read(message));
                lock (_gate)
                {
                    _maxRunspaces = Math.Max(1, setMax.MaxRunspaces);
                }

                Answer(setMax.MaxRunspaces >= 1, setMax.CallId);
                StartWaiting();
                break;
            case PsrpMessageType.SetMinRunspaces:
                var setMin = SetMinRunspaces.Read(Read(message));
                Answer(setMin.MinRunspaces >= 1 && setMin.MinRunspaces <= _maxRunspaces, setMin.CallId);
                break;
            case PsrpMessageType.GetAvailableRunspaces:
                // 32 bits, or PowerShell as a client does not take it.
                Answer(_maxRunspaces - Volatile.Read(ref _running), RunspacePoolRequest.Read(Read(message)).CallId);
                break;
            case PsrpMessageType.ResetRunspaceState:
                Answer(_maxRunspaces == 1, RunspacePoolRequest.Read(Read(message)).CallId);
                break;
        }
    }

    private void Handle(ServerPipeline pipeline, PsrpMessage message)
    {
        switch (message.Type)
        {
            case PsrpMessageType.CreatePipeline:
                pipeline.Create(CreatePipeline.Read(Read(message, Key)));
                lock (_gate)
                {
                    _waiting.AddLast(pipeline);
                }

                StartWaiting();
                break;
            case PsrpMessageType.GetCommandMetadata:
                pipeline.Refuse("this server does not describe commands");
                break;
            case PsrpMessageType.PipelineInput:
                pipeline.AddInput(Read(message, Key), message.Data.Length);
                break;
            case PsrpMessageType.EndOfPipelineInput:
                pipeline.EndInput();
                break;
            case PsrpMessageType.PipelineHostResponse:
                pipeline.Answer(PsHostResponse.Read(Read(message, Key)));
                break;
        }
    }

    private void Answer(PsValue response, long callId) =>
        Post(PsrpMessageType.RunspaceAvailability, Guid.Empty, new RunspaceAvailability(response, callId).ToValue());

    private void AnswerKey(PublicKeyMessage message)
    {
        var key = SessionKey.Generate();
        var encrypted = key.EncryptFor(message.PublicKey);
        if (_key.TrySetResult(key))
        {
            Post(PsrpMessageType.EncryptedSessionKey, Guid.Empty, new EncryptedSessionKeyMessage(encrypted).ToValue());
        }
        else
        {
            key.Dispose();
        }
    }

    /// <summary>Starts as many pipelines as there are free runspaces.</summary>
    private void StartWaiting()
    {
        lock (_gate)
        {
            while (_running < _maxRunspaces && _waiting.First?.Value is { } pipeline)
            {
                _waiting.RemoveFirst();
                _running++;
                _ = Task.Run(async () =>
                {
                    await pipeline.RunAsync(_handler).ConfigureAwait(false);
                    lock (_gate)
                    {
                        _running--;
                    }

                    StartWaiting();
                });
            }
        }
    }

    internal SessionKey? Key => _key.Task.IsCompletedSuccessfully ? _key.Task.Result : null;

    /// <summary>The session key, for a value that needs it: the client is asked for its public key.</summary>
    internal async Task<SessionKey?> KeyForAsync(PsValue value, CancellationToken cancellationToken)
    {
        if (Key is null && ClixmlWriter.HasSecureString(value))
        {
            Post(PsrpMessageType.PublicKeyRequest, Guid.Empty, "");
            return await _key.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
        }

        return Key;
    }

    /// <summary>Waits while there is much that the client did not take: a pipeline could write without end.</summary>
    internal async Task WaitForClientAsync(CancellationToken cancellationToken)
    {
        while (_toClient.Reader.Count > MaxWaiting)
        {
            await Task.Delay(10, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Sends to the client.</summary>
    internal void Post(PsrpMessageType type, Guid pipelineId, PsValue value, SessionKey? key = null)
    {
        // The fragments of different messages may alternate, so nothing keeps them together.
        var message = PsrpMessage.Create(PsrpDestination.Client, type, _poolId, pipelineId, value, key);
        foreach (var block in _fragmenter.Fragment(message))
        {
            _toClient.Writer.TryWrite(new PsrpBlock(pipelineId, block));
        }
    }
}
