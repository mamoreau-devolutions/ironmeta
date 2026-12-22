namespace Devolutions.IronSsh.Connector;

/// <summary>Bytes added at the end and taken from the start.</summary>
internal sealed class ByteQueue
{
    private byte[] _buffer = [];
    private int _start;

    public int Length { get; private set; }

    public ReadOnlySpan<byte> Span => _buffer.AsSpan(_start, Length);

    public void Append(ReadOnlySpan<byte> bytes)
    {
        if (_buffer.Length - _start - Length < bytes.Length)
        {
            var needed = checked(Length + bytes.Length);

            // Moving is cheap once at least half of the buffer is consumed.
            var target = needed <= _buffer.Length / 2
                ? _buffer
                : new byte[Math.Max(needed, (int)Math.Min(Array.MaxLength, 2L * _buffer.Length))];
            Span.CopyTo(target);
            _buffer = target;
            _start = 0;
        }

        bytes.CopyTo(_buffer.AsSpan(_start + Length));
        Length += bytes.Length;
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

        // Not kept once it grew for a large transfer.
        if (_buffer.Length > 128 * 1024)
        {
            _buffer = [];
        }
    }
}
