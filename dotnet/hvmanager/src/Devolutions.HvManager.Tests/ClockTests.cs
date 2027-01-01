using Devolutions.HvManager.Core;
using Xunit;

namespace Devolutions.HvManager.Tests;

public sealed class ClockTests
{
    [Fact]
    public void DmtfHasTheOffsetInMinutes()
    {
        var time = new HostTime(2027, 1, 2, 3, 4, -300);
        Assert.Equal("20270102030400.000000-300", time.ToDmtf());
        time = time with { UtcOffsetMins = 60 };
        Assert.Equal("20270102030400.000000+060", time.ToDmtf());
    }

    [Fact]
    public void TimesCompareFromTheYearDown()
    {
        static HostTime Time(byte day, byte hour) => new(2027, 1, day, hour, 0, 0);
        Assert.True(Time(2, 0).IsAfter(Time(1, 23)));
        Assert.False(Time(1, 5).IsAfter(Time(1, 5)));
    }
}
