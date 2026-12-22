using Devolutions.IronMeta.Core;

namespace Devolutions.IronSql.Pdu;

/// <summary>
/// A <see cref="WireReader"/> that tells input that stops too early (<see cref="IncompleteDataException"/>) from input that
/// is wrong. The body of a token whose length is known is read with <see cref="Split"/>: past its end, waiting for more
/// data would not help.
/// </summary>
public ref struct TdsReader
{
    private WireReader _inner;
    private readonly bool _bounded;

    public TdsReader(ReadOnlySpan<byte> buffer)
        : this(buffer, bounded: false)
    {
    }

    private TdsReader(ReadOnlySpan<byte> buffer, bool bounded)
    {
        _inner = new WireReader(buffer);
        _bounded = bounded;
    }

    public readonly int Position => _inner.Position;

    public readonly int Remaining => _inner.Remaining;

    public readonly bool IsEmpty => _inner.IsEmpty;

    public readonly ReadOnlySpan<byte> RemainingSpan => _inner.RemainingSpan;

    public ReadOnlySpan<byte> ReadBytes(int count)
    {
        Require((uint)count);
        return _inner.ReadBytes(count);
    }

    /// <summary>Reads as many bytes as a 32-bit length field says.</summary>
    public ReadOnlySpan<byte> ReadBytes(uint count)
    {
        Require(count);
        return _inner.ReadBytes((int)count);
    }

    public void Skip(int count) => ReadBytes(count);

    /// <summary>A reader over the next <paramref name="count"/> bytes, which this one skips.</summary>
    public TdsReader Split(int count) => new(ReadBytes(count), bounded: true);

    /// <inheritdoc cref="Split(int)"/>
    public TdsReader Split(uint count) => new(ReadBytes(count), bounded: true);

    public readonly byte PeekByte()
    {
        Require(1);
        return _inner.RemainingSpan[0];
    }

    public byte ReadByte()
    {
        Require(1);
        return _inner.ReadByte();
    }

    public ushort ReadUInt16()
    {
        Require(2);
        return _inner.ReadUInt16LittleEndian();
    }

    public ushort ReadUInt16BigEndian()
    {
        Require(2);
        return _inner.ReadUInt16BigEndian();
    }

    public uint ReadUInt32()
    {
        Require(4);
        return _inner.ReadUInt32LittleEndian();
    }

    public uint ReadUInt32BigEndian()
    {
        Require(4);
        return _inner.ReadUInt32BigEndian();
    }

    public int ReadInt32() => (int)ReadUInt32();

    public ulong ReadUInt64()
    {
        Require(8);
        return _inner.ReadUInt64LittleEndian();
    }

    /// <summary>Fails when bytes are left, for messages that must be consumed entirely.</summary>
    public readonly void EnsureEnd() => _inner.EnsureEnd();

    private readonly void Require(uint count)
    {
        if (count > (uint)Remaining)
        {
            var message = $"{count} bytes expected at offset {Position}, {Remaining} left";
            throw _bounded ? new WireFormatException(message) : new IncompleteDataException(message);
        }
    }
}
