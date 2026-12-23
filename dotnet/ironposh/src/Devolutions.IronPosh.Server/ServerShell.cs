using System.Collections.Concurrent;
using System.Text;
using Devolutions.IronPosh.Psrp;
using Devolutions.IronPosh.WinRm;
using Devolutions.IronWmi.WsMan;

namespace Devolutions.IronPosh.Server;

/// <summary>A WinRM shell with a PowerShell in it.</summary>
internal sealed class ServerShell : IAsyncDisposable
{
    /// <summary>What a response has at most, as the client gets it: it stays below the 500 KB of WinRM.</summary>
    private const int MaxOutput = 350_000;

    /// <summary>What the envelope of a response takes besides the streams, and a stream besides its data, amply.</summary>
    private const int EnvelopeOverhead = 2048, StreamOverhead = 128;

    /// <summary>
    /// How often the limit for output that waits goes in what makes requests fail that would add to it, and in what waits at
    /// most, also while requests need the shell to go on.
    /// </summary>
    private const int RefusalFactor = 2, UrgentFactor = 4;

    /// <summary>How long ending a session may take, whatever the client asks for: it does not count as one any more.</summary>
    private static readonly TimeSpan s_closeLimit = TimeSpan.FromMinutes(1);

    /// <summary>How long the client waits at most for the end of what does not stop, once that is given up.</summary>
    private static readonly TimeSpan s_disposeWait = TimeSpan.FromSeconds(2);

    /// <summary>
    /// How long a session that ended by itself is kept while the client takes none of its last output, and how long the client
    /// may take to ask for more after it had the last of a pipeline.
    /// </summary>
    private static readonly TimeSpan s_lastOutput = TimeSpan.FromSeconds(5), s_lastAnswer = TimeSpan.FromSeconds(1);

    private readonly IPsrpTransport _transport;
    private readonly WinRmShellService _service;
    private readonly SessionAnswers _answers;
    private readonly ConcurrentDictionary<Guid, Output> _outputs = new() { [Guid.Empty] = new Output() };
    private readonly CancellationTokenSource _closing = new();
    private readonly object _gate = new();
    private readonly Timer _idle;
    private Task _receiving = Task.CompletedTask;
    private Guid _poolId;

    /// <summary>The number of the pool in the messages of the client.</summary>
    private Guid _clientPoolId;
    private int _uses;
    private int _isDisposed;

    /// <summary>Whether the session behind has ended by itself, and when the client last took some of what it left.</summary>
    private volatile bool _isOver;
    private long _lastTake;

    /// <summary>The bytes that wait for the client, how many requests need the shell to go on, and what tells of a change.</summary>
    private long _waiting;
    private int _urgent;
    private readonly SemaphoreSlim _changed = new(0);

    public ServerShell(string id, string owner, IPsrpTransport transport, WinRmShellService service)
    {
        Id = id;
        Owner = owner;
        _transport = transport;
        _answers = new SessionAnswers(transport);
        _service = service;
        _idle = new Timer(_ => service.Forget(this, null));
    }

    public string Id { get; }

    public string Owner { get; }

    /// <summary>Whether the data of the streams is compressed, both ways; see <see cref="ShellCompression"/>.</summary>
    public bool IsCompressed { get; init; }

    /// <summary>The output of a command, or of the shell, that no request took yet.</summary>
    private sealed class Output
    {
        /// <summary>The number of the pipeline in the messages of the client.</summary>
        public Guid ClientId { get; init; }

        private readonly Queue<ReadOnlyMemory<byte>> _blocks = new();
        private TaskCompletionSource _changed = New();
        private bool _isDone;
        private bool _isAbandoned;

        /// <summary>Whether some was taken, and the client did not ask for more yet: it may still be on its way.</summary>
        private bool _isOnItsWay;

        /// <summary>Finds the end of the pipeline, which WinRM tells apart from the messages.</summary>
        public Defragmenter Messages { get; } = new();

        /// <summary>Whether a message said how it ended. Only used by the loop that receives.</summary>
        public bool HasEnded { get; set; }

        /// <summary>Whether the client asked to stop it.</summary>
        public volatile bool IsSignaled;

        /// <summary>Whether a request has told the client that the command is over.</summary>
        public bool IsDoneTold { get; private set; }

        /// <returns>The bytes that wait from now on.</returns>
        public int Add(ReadOnlyMemory<byte> block, bool isDone)
        {
            lock (_blocks)
            {
                var isKept = !block.IsEmpty && !_isAbandoned;
                if (isKept)
                {
                    _blocks.Enqueue(block);
                }

                _isDone |= isDone;
                _changed.TrySetResult();
                return isKept ? block.Length : 0;
            }
        }

        /// <summary>Whether there is some for the client, and whether the last of it may still be on its way.</summary>
        public (bool IsWaiting, bool IsOnItsWay) Rest
        {
            get
            {
                lock (_blocks)
                {
                    return (_blocks.Count > 0, _isOnItsWay);
                }
            }
        }

        public Task WaitAsync(CancellationToken cancellationToken)
        {
            lock (_blocks)
            {
                _isOnItsWay = false;
                return _changed.Task.WaitAsync(cancellationToken);
            }
        }

        /// <summary>Drops what nobody will take, now or later.</summary>
        /// <returns>The bytes that waited.</returns>
        public long Abandon()
        {
            lock (_blocks)
            {
                var size = _blocks.Sum(b => (long)b.Length);
                _blocks.Clear();
                _isAbandoned = true;
                _isOnItsWay = false;
                return size;
            }
        }

        /// <summary>Takes what a response of <paramref name="room"/> bytes has room for, and one block in any case.</summary>
        public (List<ReadOnlyMemory<byte>> Blocks, bool IsDone) Take(long room)
        {
            lock (_blocks)
            {
                var result = new List<ReadOnlyMemory<byte>>();
                while (_blocks.TryPeek(out var block))
                {
                    room -= StreamOverhead + ((block.Length + 2L) / 3 * 4);
                    if (room < 0 && result.Count > 0)
                    {
                        break;
                    }

                    result.Add(_blocks.Dequeue());
                }

                _isOnItsWay = result.Count > 0;

                var isDone = _isDone && _blocks.Count == 0;
                IsDoneTold |= isDone;
                if (_blocks.Count == 0 && !_isDone)
                {
                    _changed = New();
                }

                return (result, isDone);
            }
        }

        private static TaskCompletionSource New() => new(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    private sealed class Usage(ServerShell shell) : IDisposable
    {
        public void Dispose()
        {
            lock (shell._gate)
            {
                if (--shell._uses == 0 && shell._isDisposed == 0)
                {
                    shell._idle.Change(shell._service.Options.IdleTimeout, Timeout.InfiniteTimeSpan);
                }
            }
        }
    }

    /// <summary>Keeps the shell from being idle, until disposed.</summary>
    public IDisposable Use()
    {
        lock (_gate)
        {
            if (_uses++ == 0 && _isDisposed == 0)
            {
                _idle.Change(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
            }
        }

        return new Usage(this);
    }

    public async Task OpenAsync(Guid poolId, byte[] creation, CancellationToken cancellationToken)
    {
        using var use = Use();
        _poolId = poolId;
        _clientPoolId = MessageIds.Read(creation)?.Pool ?? poolId;
        MessageIds.Write(creation, poolId, Guid.Empty);
        _receiving = ReceiveAsync();
        _answers.Sending(creation);
        await _transport.OpenAsync(poolId, creation, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Tells the loop that receives that less waits, or that a request needs it.</summary>
    private void Taken(long bytes)
    {
        Interlocked.Add(ref _waiting, -bytes);
        if (_changed.CurrentCount == 0)
        {
            _changed.Release();
        }
    }

    /// <summary>
    /// The answer to a request may come after output that waits, and a client with a single connection takes no output before
    /// it has the answer: the limit does not count for that long.
    /// </summary>
    private async Task UrgentAsync(Task request)
    {
        Interlocked.Increment(ref _urgent);
        Taken(0);
        try
        {
            await request.ConfigureAwait(false);
        }
        finally
        {
            Interlocked.Decrement(ref _urgent);
        }
    }

    /// <summary>
    /// A client that only sends, and takes no output, could fill the memory: each request lets the shell go on for a while.
    /// </summary>
    private void RefuseIfFull()
    {
        if (_isOver)
        {
            throw Ended();
        }

        if (Interlocked.Read(ref _waiting) > (long)_service.Options.MaxWaitingOutput * RefusalFactor)
        {
            throw WinRmShellService.Refuse("w:QuotaLimit", "too much output waits for the client");
        }
    }

    public async Task CreateCommandAsync(Guid id, byte[] creation, CancellationToken cancellationToken)
    {
        RefuseIfFull();
        if (_outputs.Count > _service.Options.MaxPipelines)
        {
            throw WinRmShellService.Refuse("w:QuotaLimit", $"there are {_service.Options.MaxPipelines} pipelines already");
        }

        var output = new Output { ClientId = MessageIds.Read(creation)?.Pipeline ?? id };
        if (id == Guid.Empty || !_outputs.TryAdd(id, output))
        {
            throw WinRmShellService.Refuse("w:AlreadyExists", $"there is a command {id} already");
        }

        MessageIds.Write(creation, _poolId, id);
        try
        {
            await UrgentAsync(_transport.CreatePipelineAsync(id, creation, cancellationToken)).ConfigureAwait(false);
        }
        catch
        {
            if (_outputs.TryRemove(id, out _))
            {
                Taken(output.Abandon());
            }

            // The connection of the client may be gone, but not the request, and nobody else ends what it started.
            _ = EndAbandonedAsync(id);
            throw;
        }

        // On another connection the client may have ended or stopped it before the shell knew it, and it would run on.
        if (!_outputs.ContainsKey(id))
        {
            _ = EndAbandonedAsync(id);
        }
        else if (output.IsSignaled)
        {
            _ = SignalAgainAsync(id);
        }
    }

    private async Task EndAbandonedAsync(Guid id)
    {
        try
        {
            await UrgentAsync(_transport.ClosePipelineAsync(id, _closing.Token)).ConfigureAwait(false);
        }
        catch (Exception)
        {
            // It ends with the session.
        }
    }

    private async Task SignalAgainAsync(Guid id)
    {
        try
        {
            await UrgentAsync(_transport.SignalAsync(id, _closing.Token)).ConfigureAwait(false);
        }
        catch (Exception)
        {
            // It ends with the session.
        }
    }

    public Task SendAsync(Guid id, PsrpStream stream, byte[] data, CancellationToken cancellationToken)
    {
        _ = OutputOf(id);
        RefuseIfFull();
        MessageIds.Write(data, _poolId, id);
        if (id == Guid.Empty)
        {
            _answers.Sending(data);
        }

        return UrgentAsync(_transport.SendAsync(id, stream, data, cancellationToken));
    }

    /// <summary>
    /// Stops a pipeline, or ends it. It goes on after the time is up: the pipeline may wait until its output has been read,
    /// and a client with a single connection cannot do that before it has an answer.
    /// </summary>
    public async Task SignalAsync(Guid id, bool isEnd, TimeSpan timeout, CancellationToken cancellationToken)
    {
        var output = OutputOf(id);
        output.IsSignaled = true;
        try
        {
            await UrgentAsync(isEnd ? EndAsync() : _transport.SignalAsync(id, _closing.Token))
                .WaitAsync(timeout, cancellationToken).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            throw WinRmShellService.Refuse("w:TimedOut", "the pipeline has not ended yet", Shell.TimedOut, isSender: false);
        }

        async Task EndAsync()
        {
            Taken(output.Abandon());
            try
            {
                await _transport.ClosePipelineAsync(id, _closing.Token).ConfigureAwait(false);
            }
            finally
            {
                output.Add(default, isDone: true);
                _outputs.TryRemove(id, out _);
            }
        }
    }

    private WsManFaultException Ended() =>
        WinRmShellService.Refuse("w:InvalidSelectors", $"the shell {Id} has ended", Shell.ShellNotFound);

    /// <param name="id">The command; empty for the shell.</param>
    /// <param name="timeout">How long to wait for output.</param>
    /// <param name="maxEnvelope">The bytes that the client takes in a response.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    public async Task<string> ReceiveAsync(Guid id, TimeSpan timeout, long maxEnvelope, CancellationToken cancellationToken)
    {
        var output = OutputOf(id);
        using var waiting = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _closing.Token);
        waiting.CancelAfter(timeout);
        try
        {
            await output.WaitAsync(waiting.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw _closing.IsCancellationRequested
                ? Ended()
                : WinRmShellService.Refuse("w:TimedOut", "there is no output yet", Shell.TimedOut, isSender: false);
        }

        var (blocks, isDone) = output.Take(Math.Min(maxEnvelope - EnvelopeOverhead, MaxOutput));
        Volatile.Write(ref _lastTake, Environment.TickCount64);
        Taken(blocks.Sum(b => (long)b.Length));
        var command = id == Guid.Empty ? "" : $" CommandId=\"{Shell.Format(id)}\"";
        var result = new StringBuilder("<rsp:ReceiveResponse>");
        foreach (var block in blocks)
        {
            result.Append("<rsp:Stream Name=\"stdout\"").Append(command).Append('>')
                .Append(Convert.ToBase64String(IsCompressed ? ShellCompression.Wrap(block.Span) : block.Span)).Append("</rsp:Stream>");
        }

        if (id != Guid.Empty)
        {
            result.Append("<rsp:CommandState").Append(command).Append(" State=\"")
                .Append(isDone ? Shell.Done : Shell.Namespace + "/CommandState/Running").Append("\"/>");
        }

        return result.Append("</rsp:ReceiveResponse>").ToString();
    }

    /// <summary>Ends the session, in an orderly way if that is done in time.</summary>
    public async Task CloseAsync(TimeSpan timeout, CancellationToken cancellationToken)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(timeout < s_closeLimit ? timeout : s_closeLimit);
        try
        {
            await UrgentAsync(_transport.CloseAsync(limit.Token)).WaitAsync(limit.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            // What runs in it does not stop. It is not among the shells any more, so it must not stay.
        }
        finally
        {
            // It goes on without the client, if need be: a command may not listen at all.
            var disposing = DisposeAsync().AsTask();
            await Task.WhenAny(disposing, Task.Delay(s_disposeWait, CancellationToken.None)).ConfigureAwait(false);
            if (disposing.IsCompleted)
            {
                await disposing.ConfigureAwait(false);
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        lock (_gate)
        {
            if (_isDisposed != 0)
            {
                return;
            }

            _isDisposed = 1;
        }

        await _idle.DisposeAsync().ConfigureAwait(false);
        await _closing.CancelAsync().ConfigureAwait(false);
        await _transport.DisposeAsync().ConfigureAwait(false);
        await _receiving.ConfigureAwait(false);
    }

    private Output OutputOf(Guid id) => _outputs.TryGetValue(id, out var output)
        ? output
        : throw WinRmShellService.Refuse("w:InvalidParameter", $"there is no command {id}");

    private async Task AddAsync(Output output, PsrpBlock block)
    {
        // All are read, for the parts of a message that are in different blocks.
        foreach (var message in output.Messages.Add(block.Data))
        {
            output.HasEnded |= message.Type == PsrpMessageType.PipelineState
                && PipelineStateMessage.Read(message.ReadValue()).IsFinal;
        }

        var data = block.Data;
        if (_clientPoolId != _poolId || output.ClientId != block.PipelineId)
        {
            var copy = data.ToArray();
            MessageIds.Write(copy, _clientPoolId, output.ClientId);
            data = copy;
        }

        var waiting = Interlocked.Add(ref _waiting, output.Add(data, output.HasEnded));
        while (waiting > _service.Options.MaxWaitingOutput
            && (Volatile.Read(ref _urgent) == 0 || waiting > (long)_service.Options.MaxWaitingOutput * UrgentFactor))
        {
            await _changed.WaitAsync(_closing.Token).ConfigureAwait(false);
            waiting = Interlocked.Read(ref _waiting);
        }
    }

    private async Task ReceiveAsync()
    {
        await Task.Yield();
        Exception? reason = null;
        try
        {
            while (await _transport.ReceiveAsync(_closing.Token).ConfigureAwait(false) is { } block)
            {
                if (_outputs.TryGetValue(block.PipelineId, out var output))
                {
                    if (block.PipelineId == Guid.Empty)
                    {
                        _answers.Received(block.Data);
                    }

                    if (block.Failure is not { } failure)
                    {
                        await AddAsync(output, block).ConfigureAwait(false);
                    }
                    else if (output.HasEnded)
                    {
                        output.Add(default, isDone: true);
                    }
                    else
                    {
                        // Why it failed is in the messages only.
                        foreach (var part in PipelineFailure.Blocks(_poolId, block.PipelineId, failure))
                        {
                            await AddAsync(output, part).ConfigureAwait(false);
                        }
                    }
                }
            }
        }
        catch (Exception) when (_closing.IsCancellationRequested)
        {
            return;
        }
        catch (Exception e)
        {
            reason = e;
        }

        try
        {
            await WaitForLastOutputAsync().ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return;
        }

        _service.Forget(this, reason);
    }

    /// <summary>
    /// The client learns that the shell is gone from the first request that says so, and then ends all pipelines: it must have
    /// what they wrote before. One that takes nothing does not keep the shell, though.
    /// </summary>
    private async Task WaitForLastOutputAsync()
    {
        Volatile.Write(ref _lastTake, Environment.TickCount64);
        _isOver = true;
        while (true)
        {
            var rests = _outputs.Values.Select(o => o.Rest).ToList();
            var limit = rests.Any(r => r.IsWaiting) ? s_lastOutput : rests.Any(r => r.IsOnItsWay) ? s_lastAnswer : TimeSpan.Zero;
            if (Environment.TickCount64 - Volatile.Read(ref _lastTake) >= limit.TotalMilliseconds)
            {
                return;
            }

            await Task.Delay(20, _closing.Token).ConfigureAwait(false);
        }
    }
}
