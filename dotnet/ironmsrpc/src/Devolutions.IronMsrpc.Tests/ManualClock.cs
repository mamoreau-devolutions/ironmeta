using System.Diagnostics;
using Xunit;

namespace Devolutions.IronMsrpc.Tests;

/// <summary>A clock that only the test moves, so that a busy machine changes nothing.</summary>
internal sealed class ManualClock : TimeProvider
{
    private readonly object _gate = new();
    private readonly List<Timer> _timers = [];
    private long _now;

    public override long TimestampFrequency => TimeSpan.TicksPerSecond;

    public override long GetTimestamp()
    {
        lock (_gate)
        {
            return _now;
        }
    }

    public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
    {
        Assert.Equal(Timeout.InfiniteTimeSpan, period);
        var timer = new Timer(this, () => callback(state));
        timer.Change(dueTime, period);
        return timer;
    }

    /// <summary>
    /// Moves on, and stops at each timer on the way. What waits for one with <c>ConfigureAwait(false)</c> goes on before this
    /// returns, up to where it waits again.
    /// </summary>
    public void Advance(TimeSpan time)
    {
        var context = SynchronizationContext.Current;

        // With a context, the continuations would go to the thread pool.
        SynchronizationContext.SetSynchronizationContext(null);
        try
        {
            var end = GetTimestamp() + time.Ticks;
            while (TakeNext(end) is { } timer)
            {
                timer.Run();
            }
        }
        finally
        {
            SynchronizationContext.SetSynchronizationContext(context);
        }
    }

    /// <summary>Moves on in steps until <paramref name="task"/> ends.</summary>
    public async Task AdvanceUntilAsync(Task task, TimeSpan step)
    {
        var elapsed = Stopwatch.StartNew();
        while (!task.IsCompleted)
        {
            Assert.True(elapsed.Elapsed < TimeSpan.FromSeconds(30), "the task does not end");
            Advance(step);
            await Task.Delay(1);
        }
    }

    /// <summary>
    /// Moves on from timer to timer until <paramref name="task"/> ends, but only while <paramref name="count"/> of them
    /// run: that is when the task pauses, and not when it waits for something else, however long that takes.
    /// </summary>
    public async Task AdvancePausesUntilAsync(Task task, int count)
    {
        var elapsed = Stopwatch.StartNew();
        while (!task.IsCompleted)
        {
            Assert.True(elapsed.Elapsed < TimeSpan.FromSeconds(60), "the task does not end");
            TimeSpan? next;
            lock (_gate)
            {
                next = _timers.Count < count ? null : TimeSpan.FromTicks(_timers.Min(timer => timer.Due) - _now);
            }

            if (next is { } time)
            {
                Advance(time);
            }
            else
            {
                await Task.Delay(1);
            }
        }
    }

    /// <summary>Moves on to the next timer that is due, or to the end.</summary>
    private Timer? TakeNext(long end)
    {
        lock (_gate)
        {
            var next = _timers.Where(timer => timer.Due <= end).MinBy(timer => timer.Due);
            _now = Math.Max(_now, next?.Due ?? end);
            if (next is not null)
            {
                _timers.Remove(next);
            }

            return next;
        }
    }

    private sealed class Timer(ManualClock clock, Action run) : ITimer
    {
        public long Due { get; private set; }

        public Action Run => run;

        public bool Change(TimeSpan dueTime, TimeSpan period)
        {
            lock (clock._gate)
            {
                clock._timers.Remove(this);
                if (dueTime != Timeout.InfiniteTimeSpan)
                {
                    Due = clock._now + dueTime.Ticks;
                    clock._timers.Add(this);
                }
            }

            return true;
        }

        public void Dispose() => Change(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);

        public ValueTask DisposeAsync()
        {
            Dispose();
            return ValueTask.CompletedTask;
        }
    }
}
