using System.Collections.Concurrent;
using System.Text;
using Devolutions.IronPosh.Psrp;
using Devolutions.IronPosh.WinRm;

namespace Devolutions.IronPosh.Server;

/// <summary>A WinRM shell with a PowerShell in it.</summary>
internal sealed class ServerShell : IAsyncDisposable
{
    /// <summary>What a response has at most, in fragments: with base64 it stays below the 500 KB of WinRM.</summary>
    private const int MaxOutput = 256 * 1024;

    private readonly IPsrpTransport _transport;
    private readonly WinRmShellService _service;
    private readonly ConcurrentDictionary<Guid, Output> _outputs = new() { [Guid.Empty] = new Output() };
    private readonly CancellationTokenSource _closing = new();
    private readonly object _gate = new();
    private readonly Timer _idle;
    private Task _receiving = Task.CompletedTask;
    private int _uses;
    private int _isDisposed;

    public ServerShell(string id, string owner, IPsrpTransport transport, WinRmShellService service)
    {
        Id = id;
        Owner = owner;
        _transport = transport;
        _service = service;
        _idle = new Timer(_ => service.Forget(this, null));
    }

    public string Id { get; }

    public string Owner { get; }

    /// <summary>The output of a command, or of the shell, that no request took yet.</summary>
    private sealed class Output
    {
        private readonly Queue<ReadOnlyMemory<byte>> _blocks = new();
        private TaskCompletionSource _changed = New();
        private bool _isDone;

        /// <summary>Finds the end of the pipeline, which WinRM tells apart from the messages.</summary>
        public Defragmenter Messages { get; } = new();

        /// <summary>Whether a request has told the client that the command is over.</summary>
        public bool IsDoneTold { get; private set; }

        public void Add(ReadOnlyMemory<byte> block, bool isDone)
        {
            lock (_blocks)
            {
                if (!block.IsEmpty)
                {
                    _blocks.Enqueue(block);
                }

                _isDone |= isDone;
                _changed.TrySetResult();
            }
        }

        public Task WaitAsync(CancellationToken cancellationToken)
        {
            lock (_blocks)
            {
                return _changed.Task.WaitAsync(cancellationToken);
            }
        }

        public (List<ReadOnlyMemory<byte>> Blocks, bool IsDone) Take()
        {
            lock (_blocks)
            {
                var result = new List<ReadOnlyMemory<byte>>();
                for (var size = 0; _blocks.TryPeek(out var block) && (size == 0 || size + block.Length <= MaxOutput);)
                {
                    size += block.Length;
                    result.Add(_blocks.Dequeue());
                }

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
        _receiving = ReceiveAsync();
        _transport.ExpectsSessionData = true;
        await _transport.OpenAsync(poolId, creation, cancellationToken).ConfigureAwait(false);
    }

    public async Task CreateCommandAsync(Guid id, byte[] creation, CancellationToken cancellationToken)
    {
        if (id == Guid.Empty || !_outputs.TryAdd(id, new Output()))
        {
            throw WinRmShellService.Refuse("w:AlreadyExists", $"there is a command {id} already");
        }

        try
        {
            await _transport.CreatePipelineAsync(id, creation, cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            _outputs.TryRemove(id, out _);
            throw;
        }
    }

    public Task SendAsync(Guid id, PsrpStream stream, byte[] data, CancellationToken cancellationToken)
    {
        _ = OutputOf(id);
        return _transport.SendAsync(id, stream, data, cancellationToken);
    }

    public async Task SignalAsync(Guid id, bool isEnd, CancellationToken cancellationToken)
    {
        var output = OutputOf(id);
        if (!isEnd)
        {
            await _transport.SignalAsync(id, cancellationToken).ConfigureAwait(false);
            return;
        }

        await _transport.ClosePipelineAsync(id, cancellationToken).ConfigureAwait(false);
        output.Add(default, isDone: true);
        _outputs.TryRemove(id, out _);
    }

    public async Task<string> ReceiveAsync(Guid id, TimeSpan timeout, CancellationToken cancellationToken)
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
                ? WinRmShellService.Refuse("w:InvalidSelectors", $"the shell {Id} has ended", Shell.ShellNotFound)
                : WinRmShellService.Refuse("w:TimedOut", "there is no output yet", Shell.TimedOut, isSender: false);
        }

        var (blocks, isDone) = output.Take();
        var command = id == Guid.Empty ? "" : $" CommandId=\"{Shell.Format(id)}\"";
        var result = new StringBuilder("<rsp:ReceiveResponse>");
        foreach (var block in blocks)
        {
            result.Append("<rsp:Stream Name=\"stdout\"").Append(command).Append('>')
                .Append(Convert.ToBase64String(block.Span)).Append("</rsp:Stream>");
        }

        if (id != Guid.Empty)
        {
            result.Append("<rsp:CommandState").Append(command).Append(" State=\"")
                .Append(isDone ? Shell.Done : Shell.Namespace + "/CommandState/Running").Append("\"/>");
        }

        return result.Append("</rsp:ReceiveResponse>").ToString();
    }

    public async Task CloseAsync(CancellationToken cancellationToken)
    {
        try
        {
            await _transport.CloseAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            await DisposeAsync().ConfigureAwait(false);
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
                    // All are read, for the parts of a message that are in different blocks.
                    var isDone = block.Failure is not null;
                    foreach (var message in output.Messages.Add(block.Data))
                    {
                        isDone |= message.Type == PsrpMessageType.PipelineState
                            && PipelineStateMessage.Read(message.ReadValue()).IsFinal;
                    }

                    output.Add(block.Data, isDone);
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

        if (!_closing.IsCancellationRequested)
        {
            _service.Forget(this, reason);
        }
    }
}
