using System.Globalization;

namespace Devolutions.IronSql.Pdu;

/// <summary>A <c>date</c>: days since 0001-01-01.</summary>
public readonly record struct TdsDate : IComparable<TdsDate>
{
    /// <summary>9999-12-31.</summary>
    public const int MaxDays = 3_652_058;

    /// <summary>Days between 0001-01-01 and 1900-01-01.</summary>
    internal const int SqlEpochDays = 693_595;

    private TdsDate(int days) => Days = days;

    /// <summary>Days since 0001-01-01, as in <see cref="DateOnly.DayNumber"/>.</summary>
    public int Days { get; }

    /// <summary>Null out of the range of the type.</summary>
    public static TdsDate? FromDays(long days) => days is >= 0 and <= MaxDays ? new TdsDate((int)days) : null;

    /// <summary>Null when there is no such day.</summary>
    public static TdsDate? FromYmd(int year, int month, int day) =>
        year is >= 1 and <= 9999 && month is >= 1 and <= 12 && day >= 1 && day <= DateTime.DaysInMonth(year, month)
            ? FromDateOnly(new DateOnly(year, month, day))
            : null;

    public static TdsDate FromDateOnly(DateOnly date) => new(date.DayNumber);

    public DateOnly ToDateOnly() => DateOnly.FromDayNumber(Days);

    public int CompareTo(TdsDate other) => Days.CompareTo(other.Days);

    public override string ToString() => ToDateOnly().ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

    /// <summary>
    /// The date and time of day of a time rounded to <paramref name="perDay"/> units a day, which may have reached the next
    /// day.
    /// </summary>
    internal (TdsDate Date, long Time)? Carry(long time, long perDay) =>
        time < perDay ? (this, time) : FromDays(Days + 1) is { } next ? (next, time - perDay) : null;
}

/// <summary>A <c>time(n)</c>: the number of 10^-<see cref="Scale"/> seconds since midnight.</summary>
public readonly record struct TdsTime
{
    private static ReadOnlySpan<int> Powers => [1, 10, 100, 1_000, 10_000, 100_000, 1_000_000, 10_000_000];

    private TdsTime(long increments, byte scale)
    {
        Increments = increments;
        Scale = scale;
    }

    public long Increments { get; }

    public byte Scale { get; }

    /// <summary>100-nanosecond ticks since midnight.</summary>
    public long Ticks => Increments * Powers[7 - Scale];

    /// <summary>Null for a scale above 7 or a day or more.</summary>
    public static TdsTime? Create(ulong increments, byte scale) =>
        scale <= 7 && increments < 86_400ul * (ulong)Powers[scale] ? new TdsTime((long)increments, scale) : null;

    /// <summary>A <c>time(7)</c>; null for a day or more.</summary>
    public static TdsTime? FromTicks(long ticks) => ticks >= 0 ? Create((ulong)ticks, 7) : null;

    /// <summary>The size on the wire for a scale.</summary>
    public static int WireSize(byte scale) => scale switch
    {
        <= 2 => 3,
        <= 4 => 4,
        _ => 5,
    };

    /// <summary>Changes the scale (at most 7), truncating what it cannot hold.</summary>
    public TdsTime Rescale(byte scale)
    {
        scale = Math.Min(scale, (byte)7);
        return new TdsTime(
            scale >= Scale ? Increments * Powers[scale - Scale] : Increments / Powers[Scale - scale],
            scale);
    }

    public override string ToString()
    {
        var text = new TimeSpan(Ticks).ToString(@"hh\:mm\:ss\.fffffff", CultureInfo.InvariantCulture);
        return Scale == 0 ? text[..8] : text[..(9 + Scale)];
    }
}

/// <summary>A <c>datetime2(n)</c>.</summary>
public readonly record struct TdsDateTime2(TdsDate Date, TdsTime Time)
{
    /// <summary>As a <c>datetime2(7)</c>.</summary>
    public static TdsDateTime2 FromDateTime(DateTime value) => new(
        TdsDate.FromDateOnly(DateOnly.FromDateTime(value)),
        TdsTime.FromTicks(value.TimeOfDay.Ticks)!.Value);

    public DateTime ToDateTime() => new((Date.Days * TimeSpan.TicksPerDay) + Time.Ticks);

    public override string ToString() => $"{Date} {Time}";
}

/// <summary>A <c>datetimeoffset(n)</c>: a UTC date and time, and the offset to local time in minutes.</summary>
public readonly record struct TdsDateTimeOffset(TdsDateTime2 Utc, short OffsetMinutes)
{
    /// <summary>As a <c>datetimeoffset(7)</c>.</summary>
    public static TdsDateTimeOffset FromDateTimeOffset(DateTimeOffset value) =>
        new(TdsDateTime2.FromDateTime(value.UtcDateTime), (short)value.TotalOffsetMinutes);

    /// <summary>The local date and time. Out of the range of the type, the UTC one.</summary>
    public TdsDateTime2 ToLocal()
    {
        var ticks = (Utc.Date.Days * TimeSpan.TicksPerDay) + Utc.Time.Ticks + (OffsetMinutes * TimeSpan.TicksPerMinute);
        var days = Math.DivRem(ticks, TimeSpan.TicksPerDay, out var time);
        return time >= 0 && TdsDate.FromDays(days) is { } date
            ? new TdsDateTime2(date, TdsTime.FromTicks(time)!.Value.Rescale(Utc.Time.Scale))
            : Utc;
    }

    public override string ToString()
    {
        var offset = Math.Abs((int)OffsetMinutes);
        return $"{ToLocal()} {(OffsetMinutes < 0 ? '-' : '+')}{offset / 60:00}:{offset % 60:00}";
    }
}

/// <summary>A legacy <c>datetime</c>: days since 1900-01-01, and 1/300 second ticks since midnight.</summary>
public readonly record struct TdsDateTime(int Days, uint Ticks)
{
    private const long TicksPerDay = 86_400 * 300;

    /// <summary>1753-01-01.</summary>
    private const int MinDays = -53_690;

    /// <summary>As a <c>datetime2(7)</c>. Out of the range of dates, 0001-01-01.</summary>
    public TdsDateTime2 ToDateTime2()
    {
        // A tick is 33,333.33 units of 100 ns: to the nearest.
        var time = Math.Min(((Ticks * 20_000_000L) + 300) / 600, TimeSpan.TicksPerDay - 1);
        return new TdsDateTime2(
            TdsDate.FromDays((long)Days + TdsDate.SqlEpochDays) ?? default,
            TdsTime.FromTicks(time)!.Value);
    }

    /// <summary>
    /// To the nearest tick: the last instants of a day round to midnight of the next. Null out of the range of the type,
    /// 1753-01-01 to 9999-12-31.
    /// </summary>
    public static TdsDateTime? FromDateTime2(TdsDateTime2 value)
    {
        var ticks = ((value.Time.Ticks * 300) + 5_000_000) / 10_000_000;
        return value.Date.Carry(ticks, TicksPerDay) is { } carried
            && carried.Date.Days - TdsDate.SqlEpochDays is >= MinDays and var days
            ? new TdsDateTime(days, (uint)carried.Time)
            : null;
    }

    public override string ToString()
    {
        // To the nearest millisecond, as SQL Server writes it: .000, .003 or .007. The last tick of a second is .997.
        var value = ToDateTime2();
        var milliseconds = (value.Time.Ticks % 10_000_000 + 5_000) / 10_000;
        return $"{value.Date} {value.Time.Rescale(0)}.{milliseconds:000}";
    }
}

/// <summary>A legacy <c>smalldatetime</c>: days since 1900-01-01, and minutes since midnight.</summary>
public readonly record struct TdsSmallDateTime(ushort Days, ushort Minutes)
{
    /// <summary>
    /// To the nearest minute: the last half minute of a day rounds to midnight of the next. Null out of the range of the
    /// type, 1900-01-01 to 2079-06-06.
    /// </summary>
    public static TdsSmallDateTime? FromDateTime2(TdsDateTime2 value)
    {
        var minutes = (value.Time.Ticks + (TimeSpan.TicksPerMinute / 2)) / TimeSpan.TicksPerMinute;
        return value.Date.Carry(minutes, 24 * 60) is { } carried
            && carried.Date.Days - TdsDate.SqlEpochDays is >= 0 and <= ushort.MaxValue and var days
            ? new TdsSmallDateTime((ushort)days, (ushort)carried.Time)
            : null;
    }

    public TdsDateTime2 ToDateTime2() => new(
        TdsDate.FromDays(Days + TdsDate.SqlEpochDays) ?? default,
        TdsTime.Create(Minutes * 60ul, 0) ?? default);

    public override string ToString()
    {
        var value = ToDateTime2();
        return $"{value.Date} {value.Time}";
    }
}
