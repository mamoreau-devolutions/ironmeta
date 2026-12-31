using System.Globalization;
using System.Text;

namespace Devolutions.HvManager.Core;

/// <summary>Human-readable formatting utilities for Hyper-V metrics and WMI properties.</summary>
public static class Formatting
{
    public static string FormatUptime(TimeSpan uptime)
    {
        var totalSecs = (long)uptime.TotalSeconds;
        if (totalSecs <= 0)
        {
            return "";
        }

        var days = totalSecs / 86_400;
        var hours = (totalSecs % 86_400) / 3_600;
        var minutes = (totalSecs % 3_600) / 60;
        var seconds = totalSecs % 60;
        return days > 0
            ? string.Create(CultureInfo.InvariantCulture, $"{days}.{hours:D2}:{minutes:D2}:{seconds:D2}")
            : string.Create(CultureInfo.InvariantCulture, $"{hours:D2}:{minutes:D2}:{seconds:D2}");
    }

    public static string FormatMemoryMb(ulong mb) =>
        mb == 0 ? "" : string.Create(CultureInfo.InvariantCulture, $"{mb} MB");

    public static string FormatBytes(ulong bytes)
    {
        const double Kib = 1024.0;
        const double Mib = Kib * 1024.0;
        const double Gib = Mib * 1024.0;
        const double Tib = Gib * 1024.0;

        double value = bytes;
        if (value >= Tib)
        {
            return string.Create(CultureInfo.InvariantCulture, $"{value / Tib:F2} TB");
        }

        if (value >= Gib)
        {
            return string.Create(CultureInfo.InvariantCulture, $"{value / Gib:F2} GB");
        }

        if (value >= Mib)
        {
            return string.Create(CultureInfo.InvariantCulture, $"{value / Mib:F2} MB");
        }

        if (value >= Kib)
        {
            return string.Create(CultureInfo.InvariantCulture, $"{value / Kib:F1} KB");
        }

        return string.Create(CultureInfo.InvariantCulture, $"{bytes} B");
    }

    public static string FormatMacAddress(string raw)
    {
        if (string.IsNullOrEmpty(raw))
        {
            return "";
        }

        var hex = new StringBuilder(12);
        foreach (var c in raw)
        {
            if (Uri.IsHexDigit(c))
            {
                hex.Append(char.ToUpperInvariant(c));
            }
        }

        if (hex.Length != 12)
        {
            return raw;
        }

        return string.Create(
            CultureInfo.InvariantCulture,
            $"{hex[0]}{hex[1]}-{hex[2]}{hex[3]}-{hex[4]}{hex[5]}-{hex[6]}{hex[7]}-{hex[8]}{hex[9]}-{hex[10]}{hex[11]}");
    }

    public static string StripMacSeparators(string raw)
    {
        var sb = new StringBuilder(12);
        foreach (var c in raw)
        {
            if (Uri.IsHexDigit(c))
            {
                sb.Append(char.ToUpperInvariant(c));
            }
        }

        return sb.ToString();
    }

    public static string FormatDmtfDateTime(string raw)
    {
        var trimmed = raw.Trim();
        if (trimmed.Length >= 14 && AllAsciiDigits(trimmed.AsSpan(0, 14)))
        {
            return $"{trimmed[..4]}-{trimmed[4..6]}-{trimmed[6..8]} {trimmed[8..10]}:{trimmed[10..12]}:{trimmed[12..14]}";
        }

        var tIdx = trimmed.IndexOf('T', StringComparison.Ordinal);
        if (tIdx > 0)
        {
            var date = trimmed[..tIdx];
            var time = trimmed[(tIdx + 1)..];
            var dot = time.IndexOf('.', StringComparison.Ordinal);
            if (dot >= 0)
            {
                time = time[..dot];
            }

            var plus = time.IndexOfAny(['+', '-', 'Z']);
            if (plus >= 0)
            {
                time = time[..plus];
            }

            return $"{date} {time}";
        }

        return trimmed;
    }

    public static uint ParseWmiIntervalSeconds(string raw)
    {
        var trimmed = raw.Trim();
        if (trimmed.Length >= 14 && AllAsciiDigits(trimmed.AsSpan(0, 14)))
        {
            _ = uint.TryParse(trimmed.AsSpan(0, 8), NumberStyles.None, CultureInfo.InvariantCulture, out var days);
            _ = uint.TryParse(trimmed.AsSpan(8, 2), NumberStyles.None, CultureInfo.InvariantCulture, out var hours);
            _ = uint.TryParse(trimmed.AsSpan(10, 2), NumberStyles.None, CultureInfo.InvariantCulture, out var mins);
            _ = uint.TryParse(trimmed.AsSpan(12, 2), NumberStyles.None, CultureInfo.InvariantCulture, out var secs);
            return (days * 86_400) + (hours * 3_600) + (mins * 60) + secs;
        }

        if (trimmed.StartsWith('P'))
        {
            uint total = 0;
            uint num = 0;
            var inTime = false;
            foreach (var ch in trimmed.AsSpan(1))
            {
                if (ch == 'T')
                {
                    inTime = true;
                }
                else if (ch is >= '0' and <= '9')
                {
                    num = (num * 10) + (uint)(ch - '0');
                }
                else if (ch == 'D')
                {
                    total += num * 86_400;
                    num = 0;
                }
                else if (ch == 'H' && inTime)
                {
                    total += num * 3_600;
                    num = 0;
                }
                else if (ch == 'M' && inTime)
                {
                    total += num * 60;
                    num = 0;
                }
                else if (ch == 'S' && inTime)
                {
                    total += num;
                    num = 0;
                }
                else
                {
                    num = 0;
                }
            }

            return total;
        }

        return uint.TryParse(trimmed, NumberStyles.None, CultureInfo.InvariantCulture, out var direct) ? direct : 0;
    }

    public static string FormatDmtfIntervalSeconds(uint seconds)
    {
        var days = seconds / 86_400;
        var hours = (seconds % 86_400) / 3_600;
        var mins = (seconds % 3_600) / 60;
        var secs = seconds % 60;
        return string.Create(CultureInfo.InvariantCulture, $"{days:D8}{hours:D2}{mins:D2}{secs:D2}.000000:000");
    }

    private static bool AllAsciiDigits(ReadOnlySpan<char> span)
    {
        foreach (var c in span)
        {
            if (c is < '0' or > '9')
            {
                return false;
            }
        }

        return true;
    }
}
