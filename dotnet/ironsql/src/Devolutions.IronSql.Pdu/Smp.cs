using Devolutions.IronMeta.Core;

namespace Devolutions.IronSql.Pdu;

/// <summary>The type of an SMP packet ([MC-SMP] 2.2.1.1). The flags are never combined.</summary>
public enum SmpKind : byte
{
    /// <summary>Opens a session.</summary>
    Syn = 0x01,

    /// <summary>Updates the peer's send window.</summary>
    Ack = 0x02,

    /// <summary>The sender will no longer use the session.</summary>
    Fin = 0x04,

    /// <summary>Carries data.</summary>
    Data = 0x08,
}

/// <summary>The header of a Session Multiplex Protocol packet ([MC-SMP] 2.2.1), which carries MARS.</summary>
/// <param name="Session"><c>SID</c>, the session identifier.</param>
/// <param name="Length"><c>LENGTH</c>, header included.</param>
/// <param name="Sequence"><c>SEQNUM</c>, the number of the last DATA packet sent in the session.</param>
/// <param name="Window"><c>WNDW</c>, the highest sequence number the sender accepts to receive.</param>
public readonly record struct SmpHeader(SmpKind Kind, ushort Session, uint Length, uint Sequence, uint Window)
{
    public const int Size = 16;

    /// <summary>The first byte of every SMP packet.</summary>
    public const byte Smid = 0x53;

    /// <summary>The length of the data behind the header.</summary>
    public long DataLength => Math.Max(0L, Length - (long)Size);

    public static SmpHeader Decode(ReadOnlySpan<byte> bytes)
    {
        var reader = new TdsReader(bytes);
        reader.ReadBytes(Size);
        reader = new TdsReader(bytes);
        var smid = reader.ReadByte();
        if (smid != Smid)
        {
            throw new WireFormatException($"SMP header: invalid SMID 0x{smid:x2}");
        }

        var kind = (SmpKind)reader.ReadByte();
        if (!Enum.IsDefined(kind))
        {
            throw new WireFormatException($"SMP header: invalid FLAGS 0x{(byte)kind:x2}");
        }

        var session = reader.ReadUInt16();
        var length = reader.ReadUInt32();
        var sequence = reader.ReadUInt32();
        var window = reader.ReadUInt32();
        if (kind == SmpKind.Data ? length < Size : length != Size)
        {
            throw new WireFormatException($"SMP header: invalid LENGTH {length} for a {kind} packet");
        }

        return new SmpHeader(kind, session, length, sequence, window);
    }

    public void Encode(WireWriter writer)
    {
        writer.WriteByte(Smid);
        writer.WriteByte((byte)Kind);
        writer.WriteUInt16LittleEndian(Session);
        writer.WriteUInt32LittleEndian(Length);
        writer.WriteUInt32LittleEndian(Sequence);
        writer.WriteUInt32LittleEndian(Window);
    }

    /// <summary>Writes the header, with the length of <paramref name="data"/>, then the data.</summary>
    public void Encode(WireWriter writer, ReadOnlySpan<byte> data)
    {
        (this with { Length = (uint)(Size + data.Length) }).Encode(writer);
        writer.WriteBytes(data);
    }
}
