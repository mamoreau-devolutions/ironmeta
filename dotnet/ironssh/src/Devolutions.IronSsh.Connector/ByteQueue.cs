namespace Devolutions.IronSsh.Connector;

/// <summary>Bytes added at the end and taken from the start.</summary>
internal sealed class ByteQueue
{
    /// <summary>The largest buffer that is always kept once the queue is empty.</summary>
    internal const int SmallCapacity = 128 * 1024;

    /// <summary>The largest buffer that is kept while it serves.</summary>
    internal const int MaxKeptCapacity = 1024 * 1024;

    /// <summary>A larger buffer than <see cref="SmallCapacity"/> goes after this many uses in a row that did not need it.</summary>
    internal const int MaxSmallUses = 64;

    private byte[] _buffer = [];
    private int _start;

    /// <summary>The most that the queue held since it was last empty.</summary>
    private int _peak;
    private int _smallUses;

    public int Length { get; private set; }

    internal int Capacity => _buffer.Length;

    public ReadOnlySpan<byte> Span => _buffer.AsSpan(_start, Length);

    public void Append(ReadOnlySpan<byte> bytes)
    {
        if (_buffer.Length - _start - Length < bytes.Length)
        {
            var needed = checked(Length + bytes.Length);

            // Moving is cheap once at least half of the buffer is consumed.
            var target = needed <= _buffer.Length / 2
                ? _buffer
                : GC.AllocateUninitializedArray<byte>(Math.Max(needed, (int)Math.Min(Array.MaxLength, 2L * _buffer.Length)));
            Span.CopyTo(target);
            _buffer = target;
            _start = 0;
        }

        bytes.CopyTo(_buffer.AsSpan(_start + Length));
        Length += bytes.Length;
        _peak = Math.Max(_peak, Length);
    }

    public void Consume(int count)
    {
        ArgumentOutOfRangeException.ThrowIfGreaterThan(count, Length);
        _start += count;
        Length -= count;
        if (Length == 0)
        {
            Clear();
        }
    }

    public byte[] Take(int count)
    {
        var bytes = Span[..count].ToArray();
        Consume(count);
        return bytes;
    }

    public void Clear()
    {
        _start = 0;
        Length = 0;

        // A large transfer fills the queue again and again, with small messages in between: allocating it each time takes a
        // third of its speed. Once it is over, the memory goes back.
        _smallUses = _peak > SmallCapacity ? 0 : _smallUses + 1;
        if (_buffer.Length > MaxKeptCapacity || (_buffer.Length > SmallCapacity && _smallUses >= MaxSmallUses))
        {
            _buffer = [];
        }

        _peak = 0;
    }
}
