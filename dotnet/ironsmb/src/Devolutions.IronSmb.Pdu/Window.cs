namespace Devolutions.IronSmb.Pdu;

/// <summary>
/// <c>Connection.CommandSequenceWindow</c> of a server ([MS-SMB2] 3.3.1.1, 3.3.1.7): each credit granted allows one
/// more message id, usable once. A new window allows id 0 only, for the NEGOTIATE.
/// </summary>
public sealed class SequenceWindow
{
    /// <summary>How many used ids above the oldest unused one are remembered.</summary>
    internal const int MaxUsed = 16 * 1024;

    // The ids used from _low (every id below was used) up to _high (no id from there on is allowed yet).
    private readonly HashSet<ulong> _used = [];
    private ulong _low;
    private ulong _high = 1;

    internal int UsedCount => _used.Count;

    /// <summary>The credits the client holds: ids it may still use.</summary>
    public uint Credits
    {
        get
        {
            var span = _high - _low;
            var unused = span - Math.Min(span, (ulong)_used.Count);
            return (uint)Math.Min(unused, uint.MaxValue);
        }
    }

    /// <summary>Allows <paramref name="credits"/> more ids.</summary>
    public void Grant(uint credits) => _high = ulong.MaxValue - _high < credits ? ulong.MaxValue : _high + credits;

    /// <summary>
    /// Uses <paramref name="charge"/> ids (at least one) from <paramref name="messageId"/>; <see langword="false"/>,
    /// using none, when one of them is not allowed or was used before.
    /// </summary>
    public bool Take(ulong messageId, ushort charge)
    {
        ulong count = Math.Max(charge, (ushort)1);
        if (messageId > ulong.MaxValue - count || messageId < _low || messageId + count > _high)
        {
            return false;
        }

        for (var id = messageId; id < messageId + count; id++)
        {
            if (_used.Contains(id))
            {
                return false;
            }
        }

        for (var id = messageId; id < messageId + count; id++)
        {
            _used.Add(id);
        }

        // Ids a client skips would make the set grow for ever: past a limit, they are lost to it.
        while (_used.Remove(_low) || _used.Count > MaxUsed)
        {
            _low++;
        }

        return true;
    }
}
