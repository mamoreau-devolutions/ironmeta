using System.Globalization;

namespace Devolutions.HvManager.Core;

/// <summary>A minute on the clock of a host, with that host's offset from UTC.</summary>
public readonly record struct HostTime(ushort Year, byte Month, byte Day, byte Hour, byte Minute, short UtcOffsetMins)
{
    /// <summary>The DMTF form that WMI methods take.</summary>
    public string ToDmtf()
    {
        var sign = UtcOffsetMins < 0 ? '-' : '+';
        return string.Create(
            CultureInfo.InvariantCulture,
            $"{Year:D4}{Month:D2}{Day:D2}{Hour:D2}{Minute:D2}00.000000{sign}{Math.Abs((int)UtcOffsetMins):D3}");
    }

    /// <summary>Whether this comes after <paramref name="other"/>, both being on the same clock.</summary>
    public bool IsAfter(HostTime other) =>
        (Year, Month, Day, Hour, Minute).CompareTo((other.Year, other.Month, other.Day, other.Hour, other.Minute)) > 0;

    public override string ToString() =>
        string.Create(CultureInfo.InvariantCulture, $"{Year:D4}-{Month:D2}-{Day:D2} {Hour:D2}:{Minute:D2}");
}
