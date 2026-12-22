using Devolutions.IronMeta.Core;

namespace Devolutions.IronSql.Pdu;

/// <summary>The <c>Type</c> field of the packet header ([MS-TDS] 2.2.3.1.1).</summary>
public enum PacketType : byte
{
    SqlBatch = 1,
    PreTds7Login = 2,
    Rpc = 3,
    TabularResult = 4,
    Attention = 6,
    BulkLoad = 7,
    FedAuthToken = 8,
    TransactionManager = 14,
    Login7 = 16,
    Sspi = 17,
    PreLogin = 18,
}

/// <summary>The <c>Status</c> field of the packet header ([MS-TDS] 2.2.3.1.2).</summary>
[Flags]
public enum PacketStatus : byte
{
    None = 0,

    /// <summary>The last packet of the message.</summary>
    EndOfMessage = 0x01,

    /// <summary>The server ignores this message (requires <see cref="EndOfMessage"/>).</summary>
    Ignore = 0x02,

    /// <summary>Resets the connection before processing the message.</summary>
    ResetConnection = 0x08,

    /// <summary>Resets the connection but keeps its transaction.</summary>
    ResetConnectionSkipTran = 0x10,
}

/// <summary>The 8-byte packet header ([MS-TDS] 2.2.3).</summary>
public readonly record struct PacketHeader(
    PacketType Type,
    PacketStatus Status,
    ushort Length,
    byte PacketId,
    ushort Spid = 0,
    byte Window = 0)
{
    /// <summary>The size of the header.</summary>
    public const int Size = 8;

    /// <summary>The length of the data behind the header.</summary>
    public int PayloadLength => Length - Size;

    public bool IsEndOfMessage => (Status & PacketStatus.EndOfMessage) != 0;

    public static PacketHeader Decode(ReadOnlySpan<byte> bytes)
    {
        var reader = new TdsReader(bytes);
        var type = (PacketType)reader.ReadByte();
        if (!Enum.IsDefined(type))
        {
            throw new WireFormatException($"packet header: unknown packet type {(byte)type}");
        }

        var status = (PacketStatus)reader.ReadByte();
        var length = reader.ReadUInt16BigEndian();
        if (length < Size)
        {
            throw new WireFormatException($"packet header: length {length} is smaller than the header");
        }

        var spid = reader.ReadUInt16BigEndian();
        var packetId = reader.ReadByte();
        return new PacketHeader(type, status, length, packetId, spid, reader.ReadByte());
    }

    public void Encode(WireWriter writer)
    {
        writer.WriteByte((byte)Type);
        writer.WriteByte((byte)Status);
        writer.WriteUInt16BigEndian(Length);
        writer.WriteUInt16BigEndian(Spid);
        writer.WriteByte(PacketId);
        writer.WriteByte(Window);
    }
}

/// <summary>Packet sizes and the splitting of messages into packets.</summary>
public static class Packet
{
    /// <summary>The smallest negotiable packet size.</summary>
    public const int MinSize = 512;

    /// <summary>The largest negotiable packet size.</summary>
    public const int MaxSize = 32_767;

    /// <summary>
    /// The largest packet size on an encrypted connection, as Microsoft documents it: SQL Server reads one TDS packet per
    /// TLS record, which holds 16,384 bytes of plaintext at most.
    /// </summary>
    public const int MaxEncryptedSize = 16_383;

    /// <summary>With MARS, the 16-byte SMP header shares the TLS record.</summary>
    public const int MaxEncryptedMarsSize = 16_368;

    /// <summary>The packet size until the server acknowledges another one.</summary>
    public const int DefaultSize = 4_096;

    /// <summary>Whether a server may set this packet size ([MS-TDS] 2.2.6.4, <c>PacketSize</c>).</summary>
    public static bool IsValidSize(uint size) => size is >= MinSize and <= MaxSize;

    /// <summary>
    /// The largest packet size to use: what fits in a TLS record when the session is <paramref name="encrypted"/> (not
    /// just its LOGIN7), less with <paramref name="mars"/>.
    /// </summary>
    public static int MaxSizeFor(bool encrypted, bool mars) => (encrypted, mars) switch
    {
        (false, _) => MaxSize,
        (true, false) => MaxEncryptedSize,
        (true, true) => MaxEncryptedMarsSize,
    };

    /// <summary>
    /// Splits a message into packets of at most <paramref name="packetSize"/> bytes. <paramref name="firstStatus"/> holds
    /// bits set on the first packet only; <paramref name="packetId"/> grows with each packet, modulo 256.
    /// </summary>
    public static void WriteMessage(
        WireWriter writer,
        PacketType type,
        ReadOnlySpan<byte> payload,
        int packetSize,
        PacketStatus firstStatus,
        ref byte packetId)
    {
        var chunkSize = Math.Clamp(packetSize, MinSize, MaxSize) - PacketHeader.Size;
        var status = firstStatus;

        // A message has at least one packet, even without data (an ATTENTION).
        do
        {
            var chunk = payload[..Math.Min(chunkSize, payload.Length)];
            payload = payload[chunk.Length..];
            if (payload.IsEmpty)
            {
                status |= PacketStatus.EndOfMessage;
            }

            new PacketHeader(type, status, (ushort)(chunk.Length + PacketHeader.Size), packetId).Encode(writer);
            writer.WriteBytes(chunk);
            unchecked
            {
                packetId++;
            }

            status = PacketStatus.None;
        }
        while (!payload.IsEmpty);
    }
}
