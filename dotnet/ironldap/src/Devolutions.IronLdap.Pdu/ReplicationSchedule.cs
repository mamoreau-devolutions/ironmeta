using System.Buffers.Binary;
using System.Numerics;

namespace Devolutions.IronLdap.Pdu;

/// <summary>
/// <c>schedule</c>: when replication may take place, in each quarter of an hour of a week (MS-ADTS 6.1.4.5.2), in UTC. It does
/// not change: <see cref="With"/> gives another one.
/// </summary>
public sealed class ReplicationSchedule : IEquatable<ReplicationSchedule>
{
    private const int Hours = 7 * 24;

    /// <summary>Its size, no bandwidth, one schedule, of type 0, that starts at byte 20.</summary>
    private static readonly byte[] s_header = [188, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0];

    /// <summary>The quarters of each hour, from Sunday, the first one in the lowest bit.</summary>
    private readonly byte[] _hours;

    private ReplicationSchedule(byte[] hours) => _hours = hours;

    /// <summary>At no time.</summary>
    public static ReplicationSchedule Never { get; } = new(new byte[Hours]);

    /// <summary>At any time.</summary>
    public static ReplicationSchedule Always { get; } = new([.. Enumerable.Repeat((byte)0xF, Hours)]);

    /// <summary>Reads a value of the attribute; null when it is not a schedule.</summary>
    public static ReplicationSchedule? FromBytes(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < 12)
        {
            return null;
        }

        var count = Math.Min(BinaryPrimitives.ReadUInt32LittleEndian(bytes[8..]), 3);
        for (var at = 12; at < 12 + (8 * count) && at + 8 <= bytes.Length; at += 8)
        {
            // The one of type 0 is about time.
            if (BinaryPrimitives.ReadUInt32LittleEndian(bytes[at..]) != 0)
            {
                continue;
            }

            var start = BinaryPrimitives.ReadUInt32LittleEndian(bytes[(at + 4)..]);
            if (start > bytes.Length - Hours)
            {
                return null;
            }

            // The other bits are not about time.
            var hours = bytes.Slice((int)start, Hours).ToArray();
            return new([.. hours.Select(hour => (byte)(hour & 0xF))]);
        }

        return null;
    }

    /// <summary>The value of the attribute.</summary>
    public byte[] ToBytes() => [.. s_header, .. _hours];

    /// <summary>
    /// Whether replication may take place on a day, in one of the four quarters of an hour, from 0, in UTC.
    /// </summary>
    public bool Allows(DayOfWeek day, int hour, int quarter)
    {
        var (at, bit) = Position(day, hour, quarter);
        return (_hours[at] & bit) != 0;
    }

    /// <summary>The same, but for what <see cref="Allows"/> says of one quarter of an hour.</summary>
    public ReplicationSchedule With(DayOfWeek day, int hour, int quarter, bool isAllowed)
    {
        var (at, bit) = Position(day, hour, quarter);
        var hours = (byte[])_hours.Clone();
        hours[at] = (byte)(isAllowed ? hours[at] | bit : hours[at] & ~bit);
        return new(hours);
    }

    public bool Equals(ReplicationSchedule? other) => other is not null && _hours.AsSpan().SequenceEqual(other._hours);

    public override bool Equals(object? obj) => Equals(obj as ReplicationSchedule);

    public override int GetHashCode()
    {
        var hash = default(HashCode);
        hash.AddBytes(_hours);
        return hash.ToHashCode();
    }

    /// <summary>How many quarters of an hour, of the 672 of a week.</summary>
    public override string ToString() => $"{_hours.Sum(hour => BitOperations.PopCount(hour))} of 672";

    private static (int At, int Bit) Position(DayOfWeek day, int hour, int quarter)
    {
        ArgumentOutOfRangeException.ThrowIfNegative((int)day, nameof(day));
        ArgumentOutOfRangeException.ThrowIfGreaterThan((int)day, 6, nameof(day));
        ArgumentOutOfRangeException.ThrowIfNegative(hour);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(hour, 23);
        ArgumentOutOfRangeException.ThrowIfNegative(quarter);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(quarter, 3);
        return (((int)day * 24) + hour, 1 << quarter);
    }
}
