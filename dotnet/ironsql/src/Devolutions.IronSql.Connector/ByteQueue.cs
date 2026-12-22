namespace Devolutions.IronSql.Connector;

/// <summary>Bytes received and not used yet.</summary>
internal sealed class ByteQueue
{
    private byte[] _buffer = [];
    private int _start;
    private int _end;

    public int Length => _end - _start;

    public ReadOnlySpan<byte> Span => _buffer.AsSpan(_start, Length);

    public void Append(ReadOnlySpan<byte> bytes)
    {
        bytes.CopyTo(GetMemory(bytes.Length).Span);
        Advance(bytes.Length);
    }

    /// <summary>Room for <paramref name="size"/> bytes at least after the last: see <see cref="Advance"/>.</summary>
    public Memory<byte> GetMemory(int size)
    {
        if (_buffer.Length - _end < size)
        {
            // The bytes used at the front make room first, unless moving what is left would be most of the work.
            var length = Length;
            var target = _start >= length && _buffer.Length - length >= size
                ? _buffer
                : new byte[(int)Math.Min(Array.MaxLength, Math.Max((long)length + size, _buffer.Length * 2L))];
            Span.CopyTo(target);
            _buffer = target;
            _start = 0;
            _end = length;
        }

        return _buffer.AsMemory(_end);
    }

    public void Advance(int count) => _end += count;

    public void Skip(int count)
    {
        _start += count;
        if (_start == _end)
        {
            _start = _end = 0;
        }
    }

    public byte[] Take(int count)
    {
        var bytes = Span[..count].ToArray();
        Skip(count);
        return bytes;
    }

    public void Clear() => _start = _end = 0;
}
