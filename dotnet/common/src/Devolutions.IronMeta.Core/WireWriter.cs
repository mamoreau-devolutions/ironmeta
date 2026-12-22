using System.Buffers;
using System.Buffers.Binary;

namespace Devolutions.IronMeta.Core;

/// <summary>Writes protocol fields to a growing buffer, with patching of lengths and offsets known only later.</summary>
public sealed class WireWriter : IBufferWriter<byte>
{
    private byte[] _buffer;

    public WireWriter(int initialCapacity = 256)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(initialCapacity);
        _buffer = new byte[Math.Max(initialCapacity, 16)];
    }

    /// <summary>The number of bytes written.</summary>
    public int Length { get; private set; }

    public ReadOnlySpan<byte> WrittenSpan => _buffer.AsSpan(0, Length);

    public ReadOnlyMemory<byte> WrittenMemory => _buffer.AsMemory(0, Length);

    public byte[] ToArray() => WrittenSpan.ToArray();

    /// <summary>Forgets what was written and clears it, so the buffer can be reused.</summary>
    public void Clear()
    {
        _buffer.AsSpan(0, Length).Clear();
        Length = 0;
    }

    /// <summary>Writes these bytes, which may be some of those already written.</summary>
    public void WriteBytes(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length <= _buffer.Length - Length || !bytes.Overlaps(_buffer))
        {
            bytes.CopyTo(Reserve(bytes.Length));
            return;
        }

        // Growing clears the old buffer, and these bytes with it.
        var copy = bytes.ToArray();
        copy.CopyTo(Reserve(copy.Length));
        copy.AsSpan().Clear();
    }

    public void WriteZeros(int count) => Reserve(count).Clear();

    public void WriteByte(byte value) => Reserve(1)[0] = value;

    public void WriteUInt16LittleEndian(ushort value) =>
        BinaryPrimitives.WriteUInt16LittleEndian(Reserve(sizeof(ushort)), value);

    public void WriteUInt16BigEndian(ushort value) =>
        BinaryPrimitives.WriteUInt16BigEndian(Reserve(sizeof(ushort)), value);

    public void WriteUInt32LittleEndian(uint value) =>
        BinaryPrimitives.WriteUInt32LittleEndian(Reserve(sizeof(uint)), value);

    public void WriteUInt32BigEndian(uint value) =>
        BinaryPrimitives.WriteUInt32BigEndian(Reserve(sizeof(uint)), value);

    public void WriteUInt64LittleEndian(ulong value) =>
        BinaryPrimitives.WriteUInt64LittleEndian(Reserve(sizeof(ulong)), value);

    public void WriteUInt64BigEndian(ulong value) =>
        BinaryPrimitives.WriteUInt64BigEndian(Reserve(sizeof(ulong)), value);

    public void WriteInt16LittleEndian(short value) => WriteUInt16LittleEndian((ushort)value);

    public void WriteInt32LittleEndian(int value) => WriteUInt32LittleEndian((uint)value);

    public void WriteInt64LittleEndian(long value) => WriteUInt64LittleEndian((ulong)value);

    /// <summary>Writes a GUID in the Windows (mixed-endian) layout.</summary>
    public void WriteGuid(Guid value) => value.TryWriteBytes(Reserve(16));

    /// <summary>
    /// The <paramref name="count"/> written bytes at <paramref name="offset"/>, to fill in a length or an offset
    /// afterwards. Valid until the next write.
    /// </summary>
    public Span<byte> Patch(int offset, int count) => _buffer.AsSpan(0, Length).Slice(offset, count);

    /// <inheritdoc/>
    public void Advance(int count)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(count, _buffer.Length - Length);
        Length += count;
    }

    /// <inheritdoc/>
    public Memory<byte> GetMemory(int sizeHint = 0)
    {
        EnsureCapacity(Math.Max(sizeHint, 1));
        return _buffer.AsMemory(Length);
    }

    /// <inheritdoc/>
    public Span<byte> GetSpan(int sizeHint = 0) => GetMemory(sizeHint).Span;

    private Span<byte> Reserve(int count)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        EnsureCapacity(count);
        var span = _buffer.AsSpan(Length, count);
        Length += count;
        return span;
    }

    private void EnsureCapacity(int additional)
    {
        var needed = checked(Length + additional);
        if (needed <= _buffer.Length)
        {
            return;
        }

        // Not Array.Resize alone: the old array may hold secrets, such as a login.
        var grown = new byte[Math.Max(needed, (int)Math.Min((long)_buffer.Length * 2, Array.MaxLength))];
        WrittenSpan.CopyTo(grown);
        _buffer.AsSpan(0, Length).Clear();
        _buffer = grown;
    }
}
