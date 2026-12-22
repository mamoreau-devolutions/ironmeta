namespace Devolutions.IronSmb.Server;

/// <summary>One range of a LOCK request.</summary>
internal readonly record struct LockRange(ulong Offset, ulong Length, bool Exclusive);

/// <summary>
/// The byte-range locks of a file ([MS-SMB2] 3.3.5.14), by the open that holds them.
/// </summary>
/// <remarks>
/// They follow [MS-FSA] 2.1.4.10: an exclusive lock cannot overlap any locked range; a shared lock can overlap shared
/// locks, and the exclusive locks of its own open. Reads conflict with the exclusive locks of other opens; writes
/// conflict with every lock but the writer's own exclusive locks.
/// </remarks>
internal sealed class RangeLocks
{
    /// <summary>The locks a file may have: each new one is compared with all of them.</summary>
    private const int MaxLocks = 8192;

    private readonly List<(object Owner, LockRange Range)> _locks = [];

    public bool IsEmpty => _locks.Count == 0;

    /// <summary>Whether the file may have this many more locks.</summary>
    public bool HasRoom(int count) => _locks.Count + count <= MaxLocks;

    /// <summary>Takes every range or none of them.</summary>
    public bool TryLock(object owner, params ReadOnlySpan<LockRange> ranges)
    {
        var held = _locks.Count;
        foreach (var range in ranges)
        {
            foreach (var (other, locked) in _locks)
            {
                if ((range.Exclusive || (locked.Exclusive && other != owner)) && Conflicts(locked, range))
                {
                    _locks.RemoveRange(held, _locks.Count - held);
                    return false;
                }
            }

            _locks.Add((owner, range));
        }

        return true;
    }

    /// <summary>Releases the lock of <paramref name="owner"/> on exactly this range.</summary>
    public bool Unlock(object owner, ulong offset, ulong length)
    {
        var index = _locks.FindIndex(
            held => held.Owner == owner && held.Range.Offset == offset && held.Range.Length == length);
        if (index < 0)
        {
            return false;
        }

        _locks.RemoveAt(index);
        return true;
    }

    /// <summary>Releases the locks of a closed open; whether there were any.</summary>
    public bool Release(object owner) => _locks.RemoveAll(held => held.Owner == owner) != 0;

    /// <summary>Whether the locks of other opens forbid this read or write.</summary>
    public bool Forbid(object owner, ulong offset, ulong length, bool write)
    {
        foreach (var (holder, locked) in _locks)
        {
            var allowed = write ? holder == owner && locked.Exclusive : holder == owner || !locked.Exclusive;
            if (!allowed && Overlap(locked.Offset, locked.Length, offset, length))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Whether the ranges share a byte; an empty one overlaps nothing.</summary>
    internal static bool Overlap(ulong offset, ulong length, ulong otherOffset, ulong otherLength) =>
        length != 0 && otherLength != 0
        && offset < (UInt128)otherOffset + otherLength
        && otherOffset < (UInt128)offset + length;

    /// <summary>
    /// Whether a range to lock overlaps a locked one ([MS-FSA] 2.1.4.10). An empty one does inside another, not at its
    /// ends; one at offset 0 never does.
    /// </summary>
    private static bool Conflicts(LockRange locked, LockRange range)
    {
        static Int128 Last(LockRange range) => (Int128)range.Offset + range.Length - 1;
        return (locked.Offset | locked.Length) != 0 && (range.Offset | range.Length) != 0
            && range.Offset <= Last(locked) && Last(range) >= locked.Offset;
    }
}

/// <summary>
/// <c>Open.LockSequenceArray</c> ([MS-SMB2] 3.3.1.10): the last LOCK that succeeded in each of the 64 buckets, so that
/// one sent again after a lost response is not carried out twice.
/// </summary>
internal sealed class LockSequences
{
    private readonly Dictionary<uint, uint> _last = [];

    /// <summary>
    /// Whether this LOCK, by its <c>LockSequence</c>, already succeeded. A new one takes the place of the last of its
    /// bucket.
    /// </summary>
    public bool IsRepeated(uint sequence)
    {
        if (!TrySplit(sequence, out var bucket, out var number))
        {
            return false;
        }

        if (_last.TryGetValue(bucket, out var last) && last == number)
        {
            return true;
        }

        _last.Remove(bucket);
        return false;
    }

    public void Succeeded(uint sequence)
    {
        if (TrySplit(sequence, out var bucket, out var number))
        {
            _last[bucket] = number;
        }
    }

    /// <summary>The bucket (1 to 64) and the number of a <c>LockSequence</c>; none is for one out of range.</summary>
    private static bool TrySplit(uint sequence, out uint bucket, out uint number)
    {
        (bucket, number) = (sequence >> 4, sequence & 0xF);
        return bucket is >= 1 and <= 64;
    }
}
