using Devolutions.IronSmb.Connector;

namespace Devolutions.IronSmb.Proxy;

/// <summary>Who has a pipe.</summary>
internal enum PipeState
{
    /// <summary>The server, until the client writes.</summary>
    Undecided,

    /// <summary>The server.</summary>
    Relayed,

    /// <summary>A service of the proxy.</summary>
    Served,

    /// <summary>Nobody: the interceptor failed, or the pipe is being closed.</summary>
    Broken,
}

/// <summary>An open pipe, until and after the decision of who serves it.</summary>
internal sealed class InterceptedPipe(
    ulong sessionId, PipeOpen open, LentOpen server, IPipeInterceptor interceptor)
{
    private readonly object _gate = new();

    /// <summary>Ends the reads that wait at the server from before the decision. It has no timer.</summary>
    private readonly CancellationTokenSource _taken = new();

    /// <summary>
    /// Completed when none of those reads is left: the service must not read next to them, and their CANCELs go to the
    /// server before what it writes.
    /// </summary>
    private readonly TaskCompletionSource _readsLeft = new(TaskCreationOptions.RunContinuationsAsynchronously);

    private PipeState _state;
    private ServedPipe? _service;
    private int _reads;

    /// <summary>The client's session.</summary>
    public ulong SessionId => sessionId;

    public uint TreeId => server.TreeId;

    /// <summary>Set when it is <see cref="PipeState.Served"/>.</summary>
    public ServedPipe? Service
    {
        get
        {
            lock (_gate)
            {
                return _service;
            }
        }
    }

    /// <summary>Cancelled when the server is no longer the one to answer the reads that wait there.</summary>
    public CancellationToken Taken => _taken.Token;

    /// <summary>
    /// Who answers a read. When it is <see cref="PipeState.Undecided"/>, the caller sends it to the server until
    /// <see cref="Taken"/>, then calls <see cref="EndRead"/>.
    /// </summary>
    public PipeState StartRead()
    {
        lock (_gate)
        {
            _reads += _state == PipeState.Undecided ? 1 : 0;
            return _state;
        }
    }

    public void EndRead()
    {
        lock (_gate)
        {
            _reads--;
            if (_reads == 0 && _state == PipeState.Served)
            {
                _readsLeft.TrySetResult();
            }
        }
    }

    /// <summary>
    /// Who gets what the client writes, which the first write decides. Then the service has <paramref name="data"/>
    /// already (<c>IsWritten</c>).
    /// </summary>
    public (PipeState State, bool IsWritten) Decide(ReadOnlySpan<byte> data)
    {
        lock (_gate)
        {
            if (_state != PipeState.Undecided || data.IsEmpty)
            {
                return (_state, false);
            }

            PipeService? service;
            try
            {
                service = interceptor.Intercept(open, data);
            }
            catch (Exception)
            {
                _state = PipeState.Broken;
                _ = _taken.CancelAsync();
                return (_state, false);
            }

            if (service is null)
            {
                _state = PipeState.Relayed;
                return (_state, false);
            }

            _state = PipeState.Served;
            _service = new ServedPipe(service, server, data.ToArray(), _readsLeft.Task);
            if (_reads == 0)
            {
                _readsLeft.TrySetResult();
            }

            _ = _taken.CancelAsync();
            return (_state, true);
        }
    }

    /// <summary>
    /// The client closes the pipe, or is gone: ends the service, and none starts any more.
    /// </summary>
    public Task EndAsync(TimeSpan grace)
    {
        lock (_gate)
        {
            if (_state == PipeState.Undecided)
            {
                // What waits at the server ends there.
                _state = PipeState.Broken;
            }

            return _service?.EndAsync(grace) ?? Task.CompletedTask;
        }
    }
}
