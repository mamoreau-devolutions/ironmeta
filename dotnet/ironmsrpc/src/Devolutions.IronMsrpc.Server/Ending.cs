namespace Devolutions.IronMsrpc.Server;

/// <summary>
/// How long the end of a connection may take: as long as the peer goes on, so that one that is only slow loses nothing, though
/// not for ever.
/// </summary>
internal sealed class Ending : IDisposable
{
    private readonly TimeProvider _clock;
    private readonly CancellationTokenSource _source;
    private readonly CancellationTokenRegistration _registration;
    private readonly object _lock = new();
    private long? _start;
    private bool _isDisposed;

    /// <summary>One that has not begun.</summary>
    /// <param name="cancellationToken">Ends it at once.</param>
    /// <param name="clock">The clock of the system by default.</param>
    public Ending(CancellationToken cancellationToken, TimeProvider? clock = null)
    {
        _clock = clock ?? TimeProvider.System;
        _source = new CancellationTokenSource(Timeout.InfiniteTimeSpan, _clock);
        Token = _source.Token;
        _registration = cancellationToken.Register(_source.Cancel);
    }

    /// <summary>How long the peer may do nothing.</summary>
    public static TimeSpan Patience { get; } = TimeSpan.FromSeconds(5);

    /// <summary>How long it may take, whatever it does.</summary>
    public static TimeSpan Longest { get; } = TimeSpan.FromSeconds(30);

    /// <summary>Canceled when the time is over.</summary>
    public CancellationToken Token { get; }

    /// <summary>The connection ends: the time runs from now on.</summary>
    public void Begin()
    {
        lock (_lock)
        {
            _start ??= _clock.GetTimestamp();
        }

        Progress();
    }

    /// <summary>The peer sent something, or took something.</summary>
    public void Progress()
    {
        lock (_lock)
        {
            if (_start is not { } start || _isDisposed)
            {
                return;
            }

            var left = Longest - _clock.GetElapsedTime(start);
            _source.CancelAfter(left < Patience ? TimeSpan.FromTicks(Math.Max(left.Ticks, 0)) : Patience);
        }
    }

    /// <summary>Nothing is left to wait for.</summary>
    public Task CancelAsync() => _source.CancelAsync();

    /// <inheritdoc/>
    public void Dispose()
    {
        lock (_lock)
        {
            _isDisposed = true;
        }

        _registration.Dispose();
        _source.Dispose();
    }
}
