using System.Diagnostics;
using Xunit;

namespace Devolutions.IronSsh.Tests.Client;

/// <summary>
/// A clock that only the test moves, so that a busy machine changes nothing. What waits for it goes on within
/// <see cref="Advance"/>.
/// </summary>
internal sealed class ManualClock : TimeProvider
{
    private readonly Lock _gate = new();
    private readonly List<Timer> _timers = [];
    private long _now;

    public override long TimestampFrequency => TimeSpan.TicksPerSecond;

    public override long GetTimestamp() => Interlocked.Read(ref _now);

    public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
    {
        Assert.Equal(Timeout.InfiniteTimeSpan, period);
        var timer = new Timer(this, () => callback(state));
        timer.Change(dueTime, period);
        return timer;
    }

    /// <summary>Moves on, and stops at each timer on the way to let it run. Returns whether there was any.</summary>
    public bool Advance(TimeSpan time)
    {
        var hasRun = false;
        long end;
        lock (_gate)
        {
            end = _now + time.Ticks;
        }

        while (true)
        {
            Timer? next;
            lock (_gate)
            {
                next = _timers.Where(timer => timer.Due <= end).MinBy(timer => timer.Due);
                _now = Math.Max(_now, next?.Due ?? end);
                if (next is null)
                {
                    return hasRun;
                }

                _timers.Remove(next);
            }

            hasRun = true;
            next.Run();
        }
    }

    /// <summary>
    /// <see cref="Advance"/>, after which whoever waited for a timer has the time to see to it and to set the next one, if it
    /// does.
    /// </summary>
    public async Task AdvanceSlowlyAsync(TimeSpan time)
    {
        if (Advance(time))
        {
            await WaitForTimerAsync();
        }
    }

    /// <summary>Waits a while until something waits for this clock.</summary>
    public async Task WaitForTimerAsync()
    {
        for (var i = 0; i < 200; i++)
        {
            lock (_gate)
            {
                if (_timers.Count != 0)
                {
                    return;
                }
            }

            await Task.Delay(1);
        }
    }

    /// <summary>Waits until something waits for this clock, and moves on to when it is due.</summary>
    public async Task AdvanceToNextAsync()
    {
        var elapsed = Stopwatch.StartNew();
        while (true)
        {
            TimeSpan? wait;
            lock (_gate)
            {
                wait = _timers.Count == 0 ? null : TimeSpan.FromTicks(Math.Max(0, _timers.Min(timer => timer.Due) - _now));
            }

            if (wait is { } time)
            {
                Advance(time);
                return;
            }

            Assert.True(elapsed.Elapsed < ClientFixture.Limit, "nothing waits for the clock");
            await Task.Delay(1);
        }
    }

    /// <summary>Moves on in steps until <paramref name="task"/> ends.</summary>
    public async Task AdvanceUntilAsync(Task task, TimeSpan step)
    {
        var elapsed = Stopwatch.StartNew();
        while (!task.IsCompleted)
        {
            Assert.True(elapsed.Elapsed < ClientFixture.Limit, "the task does not end");
            Advance(step);
            await Task.Delay(1);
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

        public void Dispose()
        {
            lock (clock._gate)
            {
                clock._timers.Remove(this);
            }
        }

        public ValueTask DisposeAsync()
        {
            Dispose();
            return ValueTask.CompletedTask;
        }
    }
}
