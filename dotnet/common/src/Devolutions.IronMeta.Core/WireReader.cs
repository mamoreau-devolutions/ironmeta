using System.Buffers.Binary;

namespace Devolutions.IronMeta.Core;

/// <summary>
/// A bounds-checked cursor over received bytes. Reading past the end throws <see cref="WireFormatException"/>, never an
/// index or range exception, so a hostile peer cannot cause any other failure.
/// </summary>
public ref struct WireReader
{
    private readonly ReadOnlySpan<byte> _buffer;

    public WireReader(ReadOnlySpan<byte> buffer)
    {
        _buffer = buffer;
        Position = 0;
    }

    /// <summary>The number of bytes already read.</summary>
    public int Position { get; private set; }

    public readonly int Remaining => _buffer.Length - Position;

    public readonly bool IsEmpty => Remaining == 0;

    /// <summary>The bytes not read yet, without advancing.</summary>
    public readonly ReadOnlySpan<byte> RemainingSpan => _buffer[Position..];

    /// <summary>Reads <paramref name="count"/> bytes. The result borrows the input.</summary>
    public ReadOnlySpan<byte> ReadBytes(int count)
    {
        if (count < 0 || count > Remaining)
        {
            throw new WireFormatException($"{count} bytes expected at offset {Position}, {Remaining} left");
        }

        var bytes = _buffer.Slice(Position, count);
        Position += count;
        return bytes;
    }

    public void Skip(int count) => ReadBytes(count);

    public byte ReadByte() => ReadBytes(1)[0];

    public ushort ReadUInt16LittleEndian() => BinaryPrimitives.ReadUInt16LittleEndian(ReadBytes(sizeof(ushort)));

    public ushort ReadUInt16BigEndian() => BinaryPrimitives.ReadUInt16BigEndian(ReadBytes(sizeof(ushort)));

    public uint ReadUInt32LittleEndian() => BinaryPrimitives.ReadUInt32LittleEndian(ReadBytes(sizeof(uint)));

    public uint ReadUInt32BigEndian() => BinaryPrimitives.ReadUInt32BigEndian(ReadBytes(sizeof(uint)));

    public ulong ReadUInt64LittleEndian() => BinaryPrimitives.ReadUInt64LittleEndian(ReadBytes(sizeof(ulong)));

    public ulong ReadUInt64BigEndian() => BinaryPrimitives.ReadUInt64BigEndian(ReadBytes(sizeof(ulong)));

    public short ReadInt16LittleEndian() => (short)ReadUInt16LittleEndian();

    public int ReadInt32LittleEndian() => (int)ReadUInt32LittleEndian();

    public long ReadInt64LittleEndian() => (long)ReadUInt64LittleEndian();

    /// <summary>Reads a GUID in the Windows (mixed-endian) layout.</summary>
    public Guid ReadGuid() => new(ReadBytes(16));

    /// <summary>Fails when bytes are left, for messages that must be consumed entirely.</summary>
    public readonly void EnsureEnd()
    {
        if (!IsEmpty)
        {
            throw new WireFormatException($"{Remaining} unexpected bytes at offset {Position}");
        }
    }
}
