using System.Globalization;
using System.Text;

namespace Devolutions.HvManager.Core;

/// <summary>Human-readable formatting utilities for Hyper-V metrics and properties.</summary>
public static class Format
{
    /// <summary>Format a VM uptime duration as <c>d.hh:mm:ss</c> or <c>hh:mm:ss</c> (empty when zero).</summary>
    public static string FormatUptime(TimeSpan uptime)
    {
        var totalSecs = (ulong)Math.Max(0, (long)uptime.TotalSeconds);
        if (totalSecs == 0)
        {
            return "";
        }

        var days = totalSecs / 86_400;
        var hours = totalSecs % 86_400 / 3_600;
        var minutes = totalSecs % 3_600 / 60;
        var seconds = totalSecs % 60;
        return days > 0
            ? string.Create(CultureInfo.InvariantCulture, $"{days}.{hours:D2}:{minutes:D2}:{seconds:D2}")
            : string.Create(CultureInfo.InvariantCulture, $"{hours:D2}:{minutes:D2}:{seconds:D2}");
    }

    /// <summary>Format megabytes cleanly (<c>4096 MB</c>, empty for 0).</summary>
    public static string FormatMemoryMb(ulong mb) =>
        mb == 0 ? "" : string.Create(CultureInfo.InvariantCulture, $"{mb} MB");

    /// <summary>Format bytes into GiB / MiB / KiB / B for virtual disk inspection and sizing.</summary>
    public static string FormatBytes(ulong bytes)
    {
        const double Kib = 1024.0;
        const double Mib = Kib * 1024.0;
        const double Gib = Mib * 1024.0;
        const double Tib = Gib * 1024.0;

        var value = (double)bytes;
        return value switch
        {
            >= Tib => string.Create(CultureInfo.InvariantCulture, $"{value / Tib:F2} TB"),
            >= Gib => string.Create(CultureInfo.InvariantCulture, $"{value / Gib:F2} GB"),
            >= Mib => string.Create(CultureInfo.InvariantCulture, $"{value / Mib:F2} MB"),
            >= Kib => string.Create(CultureInfo.InvariantCulture, $"{value / Kib:F1} KB"),
            _ => string.Create(CultureInfo.InvariantCulture, $"{bytes} B"),
        };
    }

    /// <summary>Format a MAC address string (<c>00155D02DC01</c>) into hyphen-delimited form (<c>00-15-5D-02-DC-01</c>).</summary>
    public static string FormatMacAddress(string raw)
    {
        ArgumentNullException.ThrowIfNull(raw);
        var hex = new string([.. raw.Where(char.IsAsciiHexDigit)]);
        if (hex.Length != 12)
        {
            return raw;
        }

        var output = new StringBuilder(17);
        for (var i = 0; i < 12; i += 2)
        {
            if (i > 0)
            {
                output.Append('-');
            }

            output.Append(char.ToUpperInvariant(hex[i])).Append(char.ToUpperInvariant(hex[i + 1]));
        }

        return output.ToString();
    }

    /// <summary>
    /// Show a time of WMI, in the DMTF form (<c>20261230143025.000000-300</c>) or that of WinRM
    /// (<c>2026-12-30T19:30:25.123456Z</c>), on the clock of this computer.
    /// </summary>
    public static string FormatDmtfDateTime(string raw)
    {
        ArgumentNullException.ThrowIfNull(raw);
        if (ParseDateTime(raw) is not { } time)
        {
            return raw.Trim();
        }

        return ShowDateTime(time, TimeZoneInfo.Local.GetUtcOffset(time));
    }

    /// <summary>As <see cref="FormatDmtfDateTime"/>, but empty for the zero of Windows file times: Hyper-V gives it for "never".</summary>
    public static string FormatOptionalDateTime(string raw)
    {
        ArgumentNullException.ThrowIfNull(raw);
        var trimmed = raw.Trim();
        if (trimmed.StartsWith("1601", StringComparison.Ordinal)
            || trimmed.StartsWith("1600-12-31", StringComparison.Ordinal)
            || trimmed.StartsWith("16001231", StringComparison.Ordinal))
        {
            return "";
        }

        return FormatDmtfDateTime(trimmed);
    }

    /// <summary>
    /// Parse an ISO-8601 duration (<c>P0DT0H0M30S</c>) or DMTF interval (<c>00000000000030.000000:000</c>) into seconds.
    /// </summary>
    public static uint ParseWmiIntervalSeconds(string raw)
    {
        ArgumentNullException.ThrowIfNull(raw);
        var trimmed = raw.Trim();
        if (trimmed.Length >= 14 && !trimmed.AsSpan(0, 14).ContainsAnyExceptInRange('0', '9'))
        {
            var days = Parse(trimmed[..8]);
            var hours = Parse(trimmed[8..10]);
            var mins = Parse(trimmed[10..12]);
            var secs = Parse(trimmed[12..14]);
            return SaturatingAdd(
                SaturatingAdd(SaturatingMul(days, 86_400), SaturatingMul(hours, 3_600)),
                SaturatingAdd(SaturatingMul(mins, 60), secs));
        }

        if (trimmed.StartsWith('P'))
        {
            uint total = 0;
            uint num = 0;
            var inTime = false;
            foreach (var ch in trimmed.AsSpan(1))
            {
                switch (ch)
                {
                    case 'T':
                        inTime = true;
                        break;
                    case >= '0' and <= '9':
                        num = SaturatingAdd(SaturatingMul(num, 10), (uint)(ch - '0'));
                        break;
                    case 'D':
                        total = SaturatingAdd(total, SaturatingMul(num, 86_400));
                        num = 0;
                        break;
                    case 'H' when inTime:
                        total = SaturatingAdd(total, SaturatingMul(num, 3_600));
                        num = 0;
                        break;
                    case 'M' when inTime:
                        total = SaturatingAdd(total, SaturatingMul(num, 60));
                        num = 0;
                        break;
                    case 'S' when inTime:
                        total = SaturatingAdd(total, num);
                        num = 0;
                        break;
                    default:
                        num = 0;
                        break;
                }
            }

            return total;
        }

        return Parse(trimmed);

        static uint Parse(string text) =>
            uint.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var value) ? value : 0;
    }

    /// <summary>Format seconds as a DMTF WMI interval (<c>ddddddddhhmmss.000000:000</c>).</summary>
    public static string FormatDmtfIntervalSeconds(uint seconds)
    {
        var days = seconds / 86_400;
        var hours = seconds % 86_400 / 3_600;
        var mins = seconds % 3_600 / 60;
        var secs = seconds % 60;
        return string.Create(CultureInfo.InvariantCulture, $"{days:D8}{hours:D2}{mins:D2}{secs:D2}.000000:000");
    }

    internal static string ShowDateTime(DateTimeOffset time, TimeSpan offset) =>
        time.ToOffset(offset).ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);

    internal static DateTimeOffset? ParseDateTime(string raw)
    {
        raw = raw.Trim();

        // The date and the time, then the rest from the fraction of the second on.
        var isIso = raw.Contains('T', StringComparison.Ordinal);
        var digits = new string([.. raw.Where(char.IsAsciiDigit).Take(14)]);
        if (digits.Length < 14)
        {
            return null;
        }

        int Number(int start, int length) => int.Parse(digits.AsSpan(start, length), CultureInfo.InvariantCulture);

        var restStart = isIso ? 19 : 14;
        if (raw.Length < restStart)
        {
            return null;
        }

        var rest = raw[restStart..];
        TimeSpan offset;
        var sign = rest.LastIndexOfAny(['+', '-']);
        if (sign >= 0)
        {
            var text = rest[(sign + 1)..];
            int minutes;
            if (text.Split(':', 2) is [var h, var m])
            {
                if (!int.TryParse(h, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var hours)
                    || !int.TryParse(m, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var mins))
                {
                    return null;
                }

                minutes = (hours * 60) + mins;
            }
            else if (!int.TryParse(text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out minutes))
            {
                return null;
            }

            offset = TimeSpan.FromMinutes(rest[sign] == '-' ? -minutes : minutes);
            if (offset.Duration() > TimeSpan.FromHours(14))
            {
                return null;
            }
        }
        else
        {
            offset = TimeSpan.Zero;
        }

        try
        {
            return new DateTimeOffset(
                Number(0, 4), Number(4, 2), Number(6, 2), Number(8, 2), Number(10, 2), Number(12, 2), offset);
        }
        catch (ArgumentOutOfRangeException)
        {
            return null;
        }
    }

    private static uint SaturatingMul(uint a, uint b) => (ulong)a * b is var p && p > uint.MaxValue ? uint.MaxValue : (uint)p;

    private static uint SaturatingAdd(uint a, uint b) => (ulong)a + b is var s && s > uint.MaxValue ? uint.MaxValue : (uint)s;
}
