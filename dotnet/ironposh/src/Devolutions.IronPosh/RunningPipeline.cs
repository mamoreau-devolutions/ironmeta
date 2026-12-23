using System.Runtime.CompilerServices;
using System.Threading.Channels;
using Devolutions.IronPosh.Psrp;

namespace Devolutions.IronPosh;

/// <summary>
/// A pipeline that <see cref="RunspacePool.StartAsync"/> started. Dispose of it when done: it is stopped if it still runs.
/// </summary>
public sealed class RunningPipeline : IAsyncDisposable
{
    private readonly RunspacePool _pool;
    private readonly bool _hasInput;
    private readonly Channel<PipelineRecord> _records = Channel.CreateUnbounded<PipelineRecord>(
        new UnboundedChannelOptions { SingleWriter = false });

    private readonly TaskCompletionSource _ended = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly SemaphoreSlim _inputLock = new(1, 1);
    private readonly CancellationTokenSource _over = new();
    private readonly HostCallQueue _hostCalls;

    private bool _isInputComplete;
    private int _isDisposed;

    internal RunningPipeline(RunspacePool pool, bool hasInput)
    {
        _pool = pool;
        _hasInput = hasInput;
        _hostCalls = new HostCallQueue(pool, Id, _over.Token);
    }

    public Guid Id { get; } = Guid.NewGuid();

    public PsPipelineState State { get; private set; } = PsPipelineState.Running;

    /// <summary>
    /// Completes when the pipeline has ended: with an exception as <see cref="ReadAllAsync"/> throws, if it did not complete.
    /// Its last records may not have been read yet.
    /// </summary>
    public Task Completion => _ended.Task;

    /// <summary>What the pipeline writes, in the order it arrives, until it ends. Each record is given to one reader.</summary>
    /// <param name="cancellationToken">
    /// Stops reading. The pipeline goes on until <see cref="StopAsync"/> or <see cref="DisposeAsync"/> is called.
    /// </param>
    /// <exception cref="PipelineFailedException">An exception ended it.</exception>
    /// <exception cref="PipelineStoppedException">It was stopped.</exception>
    /// <exception cref="RunspacePoolException">The session is lost or closed.</exception>
    /// <remarks>
    /// Records are kept until they are read, so that a slow reader does not hold up other pipelines. Stop a pipeline of
    /// which the rest is not wanted.
    /// </remarks>
    public async IAsyncEnumerable<PipelineRecord> ReadAllAsync(
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        await foreach (var record in _records.Reader.ReadAllAsync(cancellationToken).ConfigureAwait(false))
        {
            if (record is HostCallRecord { Call: var call })
            {
                await _hostCalls.InvokeAsync(call).WaitAsync(cancellationToken).ConfigureAwait(false);
                continue;
            }

            yield return record;
        }

        await _ended.Task.ConfigureAwait(false);
    }

    /// <summary>Sends an object to the input of the pipeline.</summary>
    /// <param name="value">Any value that <see cref="PsValue.From"/> takes.</param>
    /// <param name="cancellationToken">Gives up.</param>
    /// <exception cref="InvalidOperationException">The pipeline was started without input, or the input is complete.</exception>
    /// <exception cref="RunspacePoolException">The session is lost or closed.</exception>
    /// <remarks>Input for a pipeline that has ended is ignored.</remarks>
    public async Task WriteInputAsync(object? value, CancellationToken cancellationToken = default)
    {
        ThrowIfNoInput();
        await SendInputAsync(PsrpMessageType.PipelineInput, PsValue.From(value), cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Tells the pipeline that there is no more input.</summary>
    /// <inheritdoc cref="WriteInputAsync"/>
    public async Task CompleteInputAsync(CancellationToken cancellationToken = default)
    {
        ThrowIfNoInput();
        _isInputComplete = true;
        try
        {
            await SendInputAsync(PsrpMessageType.EndOfPipelineInput, null, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // It was not sent, and the pipeline still waits for it.
            _isInputComplete = false;
            throw;
        }
    }

    private void ThrowIfNoInput()
    {
        if (!_hasInput || _isInputComplete)
        {
            throw new InvalidOperationException(
                _hasInput ? "the input of the pipeline is complete" : "the pipeline was started without input");
        }
    }

    private async Task SendInputAsync(PsrpMessageType type, PsValue? value, CancellationToken cancellationToken)
    {
        if (_ended.Task.IsCompleted)
        {
            return;
        }

        try
        {
            await _pool.SendAsync(type, Id, PsrpStream.Default, _inputLock, value, _over.Token, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (RunspacePool.IsExpected(e) && _ended.Task.IsCompleted
            && !cancellationToken.IsCancellationRequested)
        {
            // It ended in the meantime, and so did what the server had of it.
        }
    }

    /// <summary>
    /// Stops the pipeline, as Ctrl+C does, and waits until it has. What it wrote before can still be read, after which
    /// <see cref="ReadAllAsync"/> throws a <see cref="PipelineStoppedException"/>.
    /// </summary>
    /// <exception cref="TimeoutException">The server did not stop it in time; see
    /// <see cref="RunspacePoolOptions.OperationTimeout"/>.</exception>
    /// <exception cref="RunspacePoolException">The session is lost or closed.</exception>
    public async Task StopAsync(CancellationToken cancellationToken = default)
    {
        if (_ended.Task.IsCompleted)
        {
            return;
        }

        lock (_ended)
        {
            // It may have ended by now, and that is what counts.
            if (!_ended.Task.IsCompleted)
            {
                State = PsPipelineState.Stopping;
            }
        }

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(_pool.Options.OperationTimeout);
        try
        {
            await _pool.SignalAsync(Id, timeout.Token).ConfigureAwait(false);
            await _ended.Task.WaitAsync(timeout.Token).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
        catch (Exception e) when (_ended.Task.IsCompleted && RunspacePool.IsExpected(e))
        {
        }
        catch (OperationCanceledException e) when (!cancellationToken.IsCancellationRequested)
        {
            throw NotStopped(e);
        }

        cancellationToken.ThrowIfCancellationRequested();
        if (!_ended.Task.IsCompleted)
        {
            throw NotStopped(null);
        }

        if (_ended.Task.Exception?.InnerException is RunspacePoolException failure)
        {
            throw failure;
        }

        static TimeoutException NotStopped(Exception? e) => new("the server did not stop the pipeline in time", e);
    }

    /// <summary>Stops the pipeline if it still runs, and releases what the server keeps of it.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _isDisposed, 1) != 0)
        {
            return;
        }

        try
        {
            await StopAsync().ConfigureAwait(false);
        }
        catch (Exception e) when (RunspacePool.IsExpected(e))
        {
            // Closing it ends it too.
        }

        Abandon();
        await _hostCalls.Completion.ConfigureAwait(false);
        await _pool.ClosePipelineAsync(this).ConfigureAwait(false);
    }

    /// <summary>Called by the loop that receives only.</summary>
    internal void Handle(PsrpMessage message)
    {
        if (_ended.Task.IsCompleted)
        {
            return;
        }

        var value = message.ReadValue(_pool.Key);
        switch (message.Type)
        {
            case PsrpMessageType.PipelineOutput:
                Add(new OutputRecord(value));
                break;
            case PsrpMessageType.ErrorRecord:
                Add(new ErrorRecord(PsErrorRecord.Read(value)));
                break;
            case PsrpMessageType.WarningRecord:
                Add(new WarningRecord(PsInformationalRecord.Read(value)));
                break;
            case PsrpMessageType.VerboseRecord:
                Add(new VerboseRecord(PsInformationalRecord.Read(value)));
                break;
            case PsrpMessageType.DebugRecord:
                Add(new DebugRecord(PsInformationalRecord.Read(value)));
                break;
            case PsrpMessageType.ProgressRecord:
                Add(new ProgressRecord(PsProgressRecord.Read(value)));
                break;
            case PsrpMessageType.InformationRecord:
                Add(new InformationRecord(PsInformationRecord.Read(value)));
                break;
            case PsrpMessageType.PipelineHostCall:
                var call = PsHostCall.Read(value);
                if (_pool.Options.CallHostInOrder)
                {
                    Add(new HostCallRecord(call));
                }
                else
                {
                    _hostCalls.Add(call);
                }

                break;
            case PsrpMessageType.PipelineState:
                Handle(PipelineStateMessage.Read(value));
                break;
        }
    }

    private void Handle(PipelineStateMessage message)
    {
        switch (message.State)
        {
            case PsPipelineState.Completed:
                End(message.State, null);
                break;
            case PsPipelineState.Failed:
                End(message.State, new PipelineFailedException(message.Error));
                break;
            case PsPipelineState.Stopped:
                End(message.State, new PipelineStoppedException(message.Error));
                break;
        }
    }

    private void Add(PipelineRecord record) => _records.Writer.TryWrite(record);

    /// <summary>The session is over.</summary>
    internal void Fail(RunspacePoolException failure) =>
        End(PsPipelineState.Failed, new RunspacePoolException(failure.Message, failure.InnerException, failure.ErrorRecord));

    /// <summary>The input cannot be sent, or the transport can receive nothing more.</summary>
    internal void Fail(Exception e) => End(PsPipelineState.Failed, e);

    /// <summary>Nobody is interested any more.</summary>
    internal void Abandon() => End(PsPipelineState.Stopped, new PipelineStoppedException(null));

    private void End(PsPipelineState state, Exception? exception)
    {
        lock (_ended)
        {
            if (_ended.Task.IsCompleted)
            {
                return;
            }

            // First: whoever waits for the end goes on at once.
            State = state;
            if (exception is null)
            {
                _ended.SetResult();
            }
            else
            {
                _ended.SetException(exception);
            }
        }

        // It may have nobody who waits for it.
        _ = _ended.Task.Exception;
        _records.Writer.TryComplete();
        _hostCalls.Complete();

        // Not here: this is the loop that receives, and what is canceled may take a while.
        _ = _over.CancelAsync();
    }
}
