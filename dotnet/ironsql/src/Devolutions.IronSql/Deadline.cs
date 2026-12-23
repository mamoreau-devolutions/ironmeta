using System.Diagnostics;

namespace Devolutions.IronSql;

/// <summary>
/// The time to make a connection in, and the wish of the caller to give up. At either, what is being opened closes: that
/// also ends synchronous operations.
/// </summary>
internal sealed class Deadline : IDisposable
{
    private readonly CancellationToken _caller;
    private readonly CancellationTokenSource _source;
    private readonly TimeSpan _timeout;
    private readonly Stopwatch _elapsed = Stopwatch.StartNew();
    private readonly Deadline? _whole;

    /// <param name="timeout">Zero for no limit.</param>
    public Deadline(TimeSpan timeout, CancellationToken caller)
    {
        _caller = caller;
        _timeout = timeout;
        _source = CancellationTokenSource.CreateLinkedTokenSource(caller);
        Resume();
    }

    /// <summary>A part of the time of <paramref name="whole"/>, whose clock stops along with this one.</summary>
    private Deadline(TimeSpan timeout, Deadline whole)
        : this(timeout, whole.Token) => _whole = whole;

    public CancellationToken Token => _source.Token;

    /// <summary>The token of the caller, who gave up when it is cancelled.</summary>
    public CancellationToken Caller => _whole?.Caller ?? _caller;

    public bool IsExpired => _source.IsCancellationRequested && !_caller.IsCancellationRequested;

    /// <summary>What is left; null without a limit.</summary>
    public TimeSpan? Remaining
    {
        get
        {
            if (_timeout <= TimeSpan.Zero)
            {
                return null;
            }

            var left = _timeout - _elapsed.Elapsed;
            return left > TimeSpan.Zero ? left : TimeSpan.Zero;
        }
    }

    /// <summary>Half of what is left, for an attempt that another one may follow; everything when there is no limit.</summary>
    public Deadline Half() => new(Remaining is { } left ? left / 2 : TimeSpan.Zero, this);

    /// <summary>Closes <paramref name="resource"/> when the time is up, until the registration is disposed.</summary>
    public CancellationTokenRegistration Attach(IDisposable resource) =>
        Token.UnsafeRegister(static state => ((IDisposable)state!).Dispose(), resource);

    /// <summary>Stops the clock while somebody else, maybe a person, takes time.</summary>
    public void Pause()
    {
        _whole?.Pause();
        _elapsed.Stop();
        _source.CancelAfter(Timeout.InfiniteTimeSpan);
    }

    public void Resume()
    {
        _whole?.Resume();
        _elapsed.Start();
        if (Remaining is { } left)
        {
            _source.CancelAfter(left);
        }
    }

    public void Dispose() => _source.Dispose();
}
