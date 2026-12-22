namespace Devolutions.IronLdap.Connector;

/// <summary>Received bytes, taken from the front one message at a time.</summary>
/// <remarks>
/// Consuming a message does not move the ones after it: a SASL buffer can hold 10 MB of the smallest messages, and
/// moving the rest down for each would take minutes.
/// </remarks>
public sealed class ReceiveBuffer
{
    private byte[] _bytes = [];
    private int _start;
    private int _end;

    public int Count => _end - _start;

    public bool IsEmpty => _start == _end;

    /// <summary>The bytes not consumed. Valid until more are added.</summary>
    public ReadOnlySpan<byte> Span => _bytes.AsSpan(_start, Count);

    /// <summary>Consumes bytes from the front: every byte, when there are fewer.</summary>
    public void Consume(int count)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        if (count >= Count)
        {
            _start = _end = 0;
            return;
        }

        _start += count;
    }

    public void Append(ReadOnlySpan<byte> bytes)
    {
        if (bytes.IsEmpty)
        {
            return;
        }

        bytes.CopyTo(GetMemory(bytes.Length).Span);
        Advance(bytes.Length);
    }

    /// <summary>
    /// Room for at least <paramref name="size"/> bytes at the end. Call <see cref="Advance"/> after writing.
    /// </summary>
    public Memory<byte> GetMemory(int size)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(size);
        if (_bytes.Length - _end < size)
        {
            var needed = checked(Count + size);
            var target = _bytes;
            if (_bytes.Length < needed)
            {
                var doubled = (int)Math.Min(Array.MaxLength, 2L * _bytes.Length);
                target = new byte[Math.Max(needed, doubled)];
            }

            Span.CopyTo(target);
            (_bytes, _start, _end) = (target, 0, Count);
        }

        return _bytes.AsMemory(_end);
    }

    public void Advance(int count)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(count, _bytes.Length - _end);
        _end += count;
    }

    /// <summary>Consumes every byte, and returns them.</summary>
    public byte[] TakeAll()
    {
        var bytes = Span.ToArray();
        _start = _end = 0;
        return bytes;
    }
}
