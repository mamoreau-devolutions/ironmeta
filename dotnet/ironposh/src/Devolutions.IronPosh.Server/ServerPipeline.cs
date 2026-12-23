using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using System.Threading.Channels;
using Devolutions.IronPosh.Psrp;

namespace Devolutions.IronPosh.Server;

/// <summary>A pipeline that a client started in a <see cref="SimulatedPowerShell"/>.</summary>
public sealed class ServerPipeline
{
    /// <summary>The bytes of input that may wait for the handler before the client does.</summary>
    private const long MaxWaitingInput = 16 << 20;

    /// <summary>
    /// How often that much may wait while the handler waits for an answer of the host, and the milliseconds that the client waits
    /// with each block then. Over a stream the answer comes only after the input before it was taken.
    /// </summary>
    private const int QuestionFactor = 4, QuestionPause = 1000;

    private readonly SimulatedPowerShell _session;

    /// <summary>Of who created it, which may have to wait for the pipeline of somebody else.</summary>
    private readonly CallerContext _caller = new();
    private readonly Channel<(PsValue Value, int Size)> _input = Channel.CreateUnbounded<(PsValue, int)>();
    private readonly ConcurrentDictionary<long, TaskCompletionSource<PsHostResponse>> _calls = new();
    private readonly CancellationTokenSource _stopping = new();
    private readonly TaskCompletionSource _ended = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private long _lastCall;
    private long _waitingInput;
    private int _state;
    private int _isCreated;

    internal ServerPipeline(SimulatedPowerShell session, Guid id)
    {
        _session = session;
        Id = id;
    }

    public Guid Id { get; }

    /// <summary>What to run.</summary>
    public CreatePipeline Command { get; private set; } = new([[]]);

    /// <summary>The text of the first command: a script, or the name of a command.</summary>
    public string Text => Command.Statements[0].Count > 0 ? Command.Statements[0][0].Text : "";

    /// <summary>The input, until the client ends it.</summary>
    public async IAsyncEnumerable<PsValue> ReadInputAsync([EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        await foreach (var (value, size) in _input.Reader.ReadAllAsync(cancellationToken).ConfigureAwait(false))
        {
            Interlocked.Add(ref _waitingInput, -size);
            yield return value;
        }
    }

    /// <summary>Writes an object of the output.</summary>
    public Task WriteAsync(PsValue value) => WriteAsync(new OutputRecord(value));

    /// <summary>Writes to any stream.</summary>
    public async Task WriteAsync(PipelineRecord record)
    {
        var (type, value) = record switch
        {
            OutputRecord r => (PsrpMessageType.PipelineOutput, r.Value),
            ErrorRecord r => (PsrpMessageType.ErrorRecord, r.Error.ToValue()),
            WarningRecord r => (PsrpMessageType.WarningRecord, r.Warning.ToValue()),
            VerboseRecord r => (PsrpMessageType.VerboseRecord, r.Verbose.ToValue()),
            DebugRecord r => (PsrpMessageType.DebugRecord, r.Debug.ToValue()),
            ProgressRecord r => (PsrpMessageType.ProgressRecord, r.Progress.ToValue()),
            InformationRecord r => (PsrpMessageType.InformationRecord, Complete(r.Information).ToValue()),
            _ => throw new ArgumentException($"{record} is not a record of a stream", nameof(record)),
        };
        await PostAsync(type, value).ConfigureAwait(false);
    }

    /// <summary>With what PowerShell as a client insists on: without them it drops the session.</summary>
    private static PsInformationRecord Complete(PsInformationRecord record) => record with
    {
        TimeGenerated = record.TimeGenerated ?? DateTime.UtcNow,
        ProcessId = record.ProcessId ?? 0,
        NativeThreadId = record.NativeThreadId ?? 0,
        ManagedThreadId = record.ManagedThreadId ?? 0,
    };

    /// <summary>Calls the host of the client.</summary>
    /// <returns>What it answered; null for nothing, or when the method has no answer.</returns>
    /// <exception cref="PipelineFailedException">The host could not do it.</exception>
    public async Task<PsValue?> CallHostAsync(PsHostMethod method, params PsValue[] parameters)
    {
        var call = new PsHostCall(Interlocked.Increment(ref _lastCall), method, parameters);
        if (!call.NeedsResponse)
        {
            await PostAsync(PsrpMessageType.PipelineHostCall, (call with { CallId = PsHostCall.NoResponse }).ToValue()).ConfigureAwait(false);
            return null;
        }

        var answer = new TaskCompletionSource<PsHostResponse>(TaskCreationOptions.RunContinuationsAsynchronously);
        _calls[call.CallId] = answer;
        await PostAsync(PsrpMessageType.PipelineHostCall, call.ToValue()).ConfigureAwait(false);
        var response = await answer.Task.WaitAsync(_stopping.Token).ConfigureAwait(false);
        return response.Error is null ? response.Result : throw new PipelineFailedException(response.Error);
    }

    /// <exception cref="PsrpException">It has its command already.</exception>
    internal void Create(CreatePipeline command)
    {
        if (Interlocked.Exchange(ref _isCreated, 1) != 0)
        {
            throw new PsrpException($"the client created the pipeline {Id} again");
        }

        Command = command;
    }

    internal void AddInput(PsValue value, int size)
    {
        if (!_ended.Task.IsCompleted && _input.Writer.TryWrite((value, size)))
        {
            Interlocked.Add(ref _waitingInput, size);
        }
    }

    /// <summary>Waits while there is much input that the handler did not read: a client could send it without end.</summary>
    internal async Task WaitForReaderAsync(CancellationToken cancellationToken)
    {
        var start = Environment.TickCount64;
        while (Interlocked.Read(ref _waitingInput) is > MaxWaitingInput and var waiting && !_ended.Task.IsCompleted)
        {
            if (!_calls.IsEmpty && waiting <= MaxWaitingInput * QuestionFactor && Environment.TickCount64 - start >= QuestionPause)
            {
                return;
            }

            await Task.Delay(10, cancellationToken).ConfigureAwait(false);
        }
    }

    internal void EndInput() => _input.Writer.TryComplete();

    internal void Answer(PsHostResponse response)
    {
        if (_calls.TryRemove(response.CallId, out var call))
        {
            call.TrySetResult(response);
        }
    }

    /// <summary>Runs it on another thread.</summary>
    internal Task StartAsync(PipelineHandler handler) => _caller.Start(() => RunAsync(handler));

    private async Task RunAsync(PipelineHandler handler)
    {
        if (Interlocked.CompareExchange(ref _state, 1, 0) != 0)
        {
            return;
        }

        if (Command.NoInput)
        {
            EndInput();
        }

        PipelineStateMessage state;
        try
        {
            await handler(this, _stopping.Token).ConfigureAwait(false);
            state = new(PsPipelineState.Completed);
        }
        catch (OperationCanceledException) when (_stopping.IsCancellationRequested)
        {
            state = new(PsPipelineState.Stopped, Stopped());
        }
        catch (PipelineFailedException e)
        {
            state = new(PsPipelineState.Failed, e.ErrorRecord ?? new PsErrorRecord(e.Message));
        }
        catch (Exception e)
        {
            state = new(PsPipelineState.Failed, new PsErrorRecord(e.Message) { FullyQualifiedErrorId = e.GetType().Name });
        }

        try
        {
            await PostStateAsync(state).ConfigureAwait(false);
        }
        finally
        {
            _ended.TrySetResult();
        }
    }

    private async Task PostStateAsync(PipelineStateMessage state)
    {
        try
        {
            // The error may have a secret in it, such as the credential that a command could not use.
            var value = state.ToValue();
            var key = await _session.KeyForAsync(value, _stopping.Token).ConfigureAwait(false);
            _session.Post(PsrpMessageType.PipelineState, Id, value, key);
        }
        catch (Exception) when (state.Error is not null)
        {
            // It cannot be sent, or the key did not come. The client must learn of the end all the same.
            var error = new PsErrorRecord(state.Error.Message)
            {
                Category = state.Error.Category,
                FullyQualifiedErrorId = state.Error.FullyQualifiedErrorId,
            };
            _session.Post(PsrpMessageType.PipelineState, Id, (state with { Error = error }).ToValue());
        }
    }

    /// <summary>Fails one that no handler runs.</summary>
    internal void Refuse(string reason)
    {
        if (Interlocked.CompareExchange(ref _state, 2, 0) == 0)
        {
            var error = new PsErrorRecord(reason) { Category = PsErrorCategory.NotImplemented, FullyQualifiedErrorId = "NotSupported" };
            _session.Post(PsrpMessageType.PipelineState, Id, new PipelineStateMessage(PsPipelineState.Failed, error).ToValue());
            _ended.TrySetResult();
        }
    }

    /// <summary>Stops it, and waits until the handler has returned.</summary>
    internal async Task StopAsync()
    {
        if (Interlocked.CompareExchange(ref _state, 2, 0) == 0)
        {
            // It waits for a runspace, or for the rest of its command.
            _session.Post(PsrpMessageType.PipelineState, Id, new PipelineStateMessage(PsPipelineState.Stopped, Stopped()).ToValue());
            _ended.TrySetResult();
        }

        await _stopping.CancelAsync().ConfigureAwait(false);
        await _ended.Task.ConfigureAwait(false);
    }

    private static PsErrorRecord Stopped() =>
        new("The pipeline has been stopped.") { Category = PsErrorCategory.OperationStopped, FullyQualifiedErrorId = "PipelineStopped" };

    private async Task PostAsync(PsrpMessageType type, PsValue value)
    {
        _stopping.Token.ThrowIfCancellationRequested();
        var key = await _session.KeyForAsync(value, _stopping.Token).ConfigureAwait(false);
        _session.Post(type, Id, value, key);
        await _session.WaitForClientAsync(_stopping.Token).ConfigureAwait(false);
    }
}
