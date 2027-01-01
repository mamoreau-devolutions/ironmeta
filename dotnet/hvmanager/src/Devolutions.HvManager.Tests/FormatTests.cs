using Devolutions.HvManager.Core;
using Xunit;

namespace Devolutions.HvManager.Tests;

public sealed class FormatTests
{
    [Fact]
    public void UptimeFormatsDaysAndHours()
    {
        Assert.Equal("", Format.FormatUptime(TimeSpan.Zero));
        Assert.Equal("01:01:01", Format.FormatUptime(TimeSpan.FromSeconds(3661)));
        Assert.Equal("1.01:01:01", Format.FormatUptime(TimeSpan.FromSeconds(90_061)));
    }

    [Fact]
    public void MacAddressFormatsHexPairs()
    {
        Assert.Equal("00-15-5D-02-DC-01", Format.FormatMacAddress("00155d02dc01"));
        Assert.Equal("00-15-5D-02-DC-01", Format.FormatMacAddress("00:15:5D:02:DC:01"));
        Assert.Equal("invalid", Format.FormatMacAddress("invalid"));
    }

    [Fact]
    public void IntervalsRoundTrip()
    {
        Assert.Equal(1800U, Format.ParseWmiIntervalSeconds("P0DT0H30M0S"));
        Assert.Equal(45U, Format.ParseWmiIntervalSeconds("00000000000045.000000:000"));
        Assert.Equal("00000000000135.000000:000", Format.FormatDmtfIntervalSeconds(95));
        Assert.Equal(3725U, Format.ParseWmiIntervalSeconds(Format.FormatDmtfIntervalSeconds(3725)));
    }

    [Fact]
    public void TheZeroOfFileTimesIsNever()
    {
        Assert.Equal("", Format.FormatOptionalDateTime("16010101000000.000000-000"));
        Assert.Equal("", Format.FormatOptionalDateTime("16001231190000.000000-300"));
        Assert.NotEqual("", Format.FormatOptionalDateTime("20261230143025.000000-300"));
    }

    [Fact]
    public void DatetimesParseBothDmtfAndIso()
    {
        static string Show(string raw, int minutes)
        {
            var time = Format.ParseDateTime(raw);
            Assert.NotNull(time);
            return Format.ShowDateTime(time.Value, TimeSpan.FromMinutes(minutes));
        }

        Assert.Equal("2026-12-30 19:30:25", Show("20261230143025.000000-300", 0));
        Assert.Equal("2026-12-30 14:30:25", Show("20261230143025.000000-300", -300));
        Assert.Equal("2026-12-30 20:30:25", Show("2026-12-30T19:30:25.123456Z", 60));
        Assert.Equal("2026-12-31 00:30:25", Show("2026-12-30T19:30:25-05:00", 0));
        Assert.Equal("soon", Format.FormatDmtfDateTime("soon"));
        Assert.Equal("", Format.FormatDmtfDateTime(""));
    }
}
