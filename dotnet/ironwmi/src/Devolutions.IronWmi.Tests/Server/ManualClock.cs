using System.Collections.Concurrent;
using Xunit;

namespace Devolutions.IronWmi.Tests.Server;

/// <summary>Its timers end when the test says.</summary>
internal sealed class ManualClock : TimeProvider
{
    private readonly ConcurrentDictionary<ManualTimer, bool> _timers = new();
    private readonly SemaphoreSlim _created = new(0);
    private TimeSpan _now;

    /// <summary>Waits for one more timer.</summary>
    public async Task TimerAsync() => Assert.True(await _created.WaitAsync(TimeSpan.FromSeconds(60)));

    public void Advance(TimeSpan time)
    {
        _now += time;
        foreach (var timer in _timers.Keys.Where(t => t.Due <= _now))
        {
            _timers.TryRemove(timer, out _);
            timer.Run();
        }
    }

    public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
    {
        var timer = new ManualTimer(this, () => callback(state), _now + dueTime);
        _timers.TryAdd(timer, true);
        _created.Release();
        return timer;
    }

    private sealed class ManualTimer(ManualClock clock, Action run, TimeSpan due) : ITimer
    {
        public TimeSpan Due => due;

        public void Run() => run();

        public bool Change(TimeSpan dueTime, TimeSpan period) => throw new NotSupportedException();

        public void Dispose() => clock._timers.TryRemove(this, out _);

        public ValueTask DisposeAsync()
        {
            Dispose();
            return ValueTask.CompletedTask;
        }
    }
}
