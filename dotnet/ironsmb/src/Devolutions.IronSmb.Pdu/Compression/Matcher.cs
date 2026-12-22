namespace Devolutions.IronSmb.Pdu.Compression;

/// <summary>
/// LZ77 match finding shared by the compressors: a hash of the next three bytes leads to a chain of earlier positions
/// with the same hash ([MS-XCA] 2.1.4.1).
/// </summary>
internal ref struct Matcher
{
    private const int HashBits = 15;
    private const int None = -1;

    /// <summary>How many earlier positions a search looks at: more finds longer matches, slower.</summary>
    private const int MaxChain = 24;

    private readonly ReadOnlySpan<byte> _data;
    private readonly int[] _head;
    private readonly int[] _previous;
    private int _inserted; // Positions below this are in the hash chains.

    public Matcher(ReadOnlySpan<byte> data)
    {
        _data = data;
        _head = new int[1 << HashBits];
        _head.AsSpan().Fill(None);
        _previous = new int[data.Length];
        _inserted = 0;
    }

    /// <summary>
    /// The longest match for the bytes at <paramref name="position"/>, at least 3 bytes long, at most
    /// <paramref name="maxLength"/> long and ending before <paramref name="end"/>, from at most
    /// <paramref name="maxDistance"/> bytes back and not before <paramref name="floor"/>. No match has length 0.
    /// </summary>
    public (int Length, int Distance) Find(int position, int end, int maxLength, int maxDistance, int floor)
    {
        InsertUntil(position);
        if (position + 3 > end)
        {
            return default;
        }

        var target = _data.Slice(position, Math.Min(end - position, maxLength));
        var candidate = _head[Hash(position)];
        (int Length, int Distance) best = default;
        for (var i = 0; i < MaxChain && candidate != None; i++)
        {
            var distance = position - candidate;
            if (candidate < floor || distance > maxDistance)
            {
                break;
            }

            var length = target.CommonPrefixLength(_data[candidate..]);
            if (length >= 3 && length > best.Length)
            {
                best = (length, distance);
                if (length == target.Length)
                {
                    break;
                }
            }

            candidate = _previous[candidate];
        }

        return best;
    }

    private readonly int Hash(int position)
    {
        var value = (uint)(_data[position] | (_data[position + 1] << 8) | (_data[position + 2] << 16));
        return (int)((value * 2_654_435_761u) >> (32 - HashBits));
    }

    private void InsertUntil(int position)
    {
        var last = Math.Min(position, _data.Length - 2);
        for (; _inserted < last; _inserted++)
        {
            ref var head = ref _head[Hash(_inserted)];
            _previous[_inserted] = head;
            head = _inserted;
        }

        _inserted = Math.Max(_inserted, position);
    }
}
