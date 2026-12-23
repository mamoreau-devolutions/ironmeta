using System.Diagnostics;

namespace Devolutions.IronLdap;

/// <summary>
/// The time a connection may take to set up, which stops running while the application decides something.
/// </summary>
internal sealed class ConnectTimeout : IDisposable
{
    private readonly object _gate = new();
    private readonly CancellationToken _caller;
    private readonly CancellationTokenSource _source;
    private readonly Stopwatch _clock = Stopwatch.StartNew();
    private readonly TimeSpan _limit;

    public ConnectTimeout(TimeSpan limit, CancellationToken caller)
    {
        _limit = limit;
        _caller = caller;
        _source = CancellationTokenSource.CreateLinkedTokenSource(caller);
        _source.CancelAfter(limit);
    }

    public CancellationToken Token => _source.Token;

    /// <summary>The caller's part of <see cref="Token"/>.</summary>
    public CancellationToken Caller => _caller;

    /// <summary>Whether a cancellation of <see cref="Token"/> comes from the time, not from the caller.</summary>
    public bool HasExpired => _source.IsCancellationRequested && !_caller.IsCancellationRequested;

    /// <summary>Stops the clock until the result is disposed.</summary>
    public IDisposable Pause()
    {
        lock (_gate)
        {
            _clock.Stop();
            _source.CancelAfter(Timeout.InfiniteTimeSpan);
        }

        return new Resumption(this);
    }

    public void Dispose() => _source.Dispose();

    private void Resume()
    {
        lock (_gate)
        {
            _clock.Start();
            if (_limit != Timeout.InfiniteTimeSpan)
            {
                var left = _limit - _clock.Elapsed;
                _source.CancelAfter(left > TimeSpan.Zero ? left : TimeSpan.Zero);
            }
        }
    }

    private sealed class Resumption(ConnectTimeout timeout) : IDisposable
    {
        public void Dispose() => timeout.Resume();
    }
}
