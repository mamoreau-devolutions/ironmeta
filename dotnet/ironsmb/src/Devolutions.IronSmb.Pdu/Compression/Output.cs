using Devolutions.IronMeta.Core;

namespace Devolutions.IronSmb.Pdu.Compression;

/// <summary>The output of a decompressor, of a size known beforehand.</summary>
internal ref struct Output(string algorithm, Span<byte> buffer)
{
    private readonly Span<byte> _buffer = buffer;

    public int Length { get; private set; } = 0;

    public readonly int Capacity => _buffer.Length;

    public readonly WireFormatException Error(string reason) => Body.Invalid("compressed data", algorithm, reason);

    public void Add(byte value)
    {
        if (Length == _buffer.Length)
        {
            throw Error("more data than announced");
        }

        _buffer[Length++] = value;
    }

    public void Add(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length > _buffer.Length - Length)
        {
            throw Error("more data than announced");
        }

        bytes.CopyTo(_buffer[Length..]);
        Length += bytes.Length;
    }

    /// <summary>
    /// Copies <paramref name="length"/> bytes from <paramref name="distance"/> bytes back, one at a time when the
    /// source overlaps the copy.
    /// </summary>
    public void Copy(int distance, long length)
    {
        if (distance <= 0 || distance > Length)
        {
            throw Error("a match before the start of the data");
        }

        if (length > _buffer.Length - Length)
        {
            throw Error("more data than announced");
        }

        var count = (int)length;
        var start = Length - distance;
        if (distance >= count)
        {
            _buffer.Slice(start, count).CopyTo(_buffer[Length..]);
        }
        else
        {
            for (var i = 0; i < count; i++)
            {
                _buffer[Length + i] = _buffer[start + i];
            }
        }

        Length += count;
    }

    public readonly void EnsureComplete()
    {
        if (Length != _buffer.Length)
        {
            throw Error("less data than announced");
        }
    }
}
