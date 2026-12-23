using Devolutions.IronMsrpc.Server;

namespace Devolutions.IronMsrpc.Tests.Server;

public class EndingTests
{
    [Fact]
    public void APeerThatDoesNothingIsGivenUp()
    {
        var clock = new ManualClock();
        using var ending = new Ending(CancellationToken.None, clock);
        clock.Advance(TimeSpan.FromMinutes(1));
        ending.Progress();
        Assert.False(ending.Token.IsCancellationRequested);
        ending.Begin();
        clock.Advance(TimeSpan.FromSeconds(4.9));
        Assert.False(ending.Token.IsCancellationRequested);
        clock.Advance(TimeSpan.FromSeconds(0.2));
        Assert.True(ending.Token.IsCancellationRequested);
    }

    [Fact]
    public void APeerThatGoesOnHasThirtySeconds()
    {
        var clock = new ManualClock();
        using var ending = new Ending(CancellationToken.None, clock);
        ending.Begin();
        for (var second = 4; second < 30; second += 4)
        {
            clock.Advance(TimeSpan.FromSeconds(4));
            Assert.False(ending.Token.IsCancellationRequested);
            ending.Progress();
        }

        clock.Advance(TimeSpan.FromSeconds(2));
        Assert.True(ending.Token.IsCancellationRequested);
    }

    [Fact]
    public void ACancellationEndsItAtOnce()
    {
        using var stop = new CancellationTokenSource();
        using var ending = new Ending(stop.Token);
        stop.Cancel();
        Assert.True(ending.Token.IsCancellationRequested);
    }
}
