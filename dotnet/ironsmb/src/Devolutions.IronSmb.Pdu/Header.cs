using System.Buffers.Binary;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSmb.Pdu;

/// <summary>SMB2 command codes ([MS-SMB2] 2.2.1.2).</summary>
public enum Command : ushort
{
    Negotiate = 0x0000,
    SessionSetup = 0x0001,
    Logoff = 0x0002,
    TreeConnect = 0x0003,
    TreeDisconnect = 0x0004,
    Create = 0x0005,
    Close = 0x0006,
    Flush = 0x0007,
    Read = 0x0008,
    Write = 0x0009,
    Lock = 0x000A,
    Ioctl = 0x000B,
    Cancel = 0x000C,
    Echo = 0x000D,
    QueryDirectory = 0x000E,
    ChangeNotify = 0x000F,
    QueryInfo = 0x0010,
    SetInfo = 0x0011,
    OplockBreak = 0x0012,
}

/// <summary>SMB2 header flags ([MS-SMB2] 2.2.1.2).</summary>
[Flags]
public enum HeaderFlags : uint
{
    None = 0,
    ServerToRedir = 0x0000_0001,
    AsyncCommand = 0x0000_0002,
    RelatedOperations = 0x0000_0004,
    Signed = 0x0000_0008,
    PriorityMask = 0x0000_0070,
    DfsOperations = 0x1000_0000,
    ReplayOperation = 0x2000_0000,
}

/// <summary>The 64-byte SMB2 header ([MS-SMB2] 2.2.1), in its synchronous or asynchronous form.</summary>
public record struct Header
{
    /// <summary>Size of the SMB2 header.</summary>
    public const int Size = 64;

    /// <summary>Offset of the <c>Command</c> field.</summary>
    public const int CommandOffset = 12;

    /// <summary>Offset of the <c>Flags</c> field.</summary>
    public const int FlagsOffset = 16;

    /// <summary>Offset of the <c>NextCommand</c> field.</summary>
    public const int NextCommandOffset = 20;

    /// <summary>Offset of the <c>MessageId</c> field.</summary>
    public const int MessageIdOffset = 24;

    /// <summary>Offset of the 16-byte signature.</summary>
    public const int SignatureOffset = 48;

    /// <summary><c>MessageId</c> of unsolicited server messages (oplock and lease breaks).</summary>
    public const ulong UnsolicitedMessageId = ulong.MaxValue;

    public Header(Command command) => Command = command;

    /// <summary><c>0xFE 'S' 'M' 'B'</c>.</summary>
    public static ReadOnlySpan<byte> ProtocolId => [0xFE, (byte)'S', (byte)'M', (byte)'B'];

    /// <summary><c>0xFF 'S' 'M' 'B'</c>: an SMB1 message.</summary>
    public static ReadOnlySpan<byte> Smb1ProtocolId => [0xFF, (byte)'S', (byte)'M', (byte)'B'];

    public ushort CreditCharge { get; set; }

    /// <summary><c>Status</c> in responses; <c>ChannelSequence</c> and <c>Reserved</c> in requests (3.x).</summary>
    public NtStatus Status { get; set; }

    /// <summary>The command, which may be one this library does not know (see <see cref="IsKnownCommand"/>).</summary>
    public Command Command { get; set; }

    /// <summary><c>CreditRequest</c> in requests, <c>CreditResponse</c> in responses.</summary>
    public ushort Credits { get; set; }

    public HeaderFlags Flags { get; set; }

    public uint NextCommand { get; set; }

    public ulong MessageId { get; set; }

    /// <summary><c>AsyncId</c>, when <see cref="Flags"/> has <see cref="HeaderFlags.AsyncCommand"/>.</summary>
    public ulong AsyncId { get; set; }

    public uint TreeId { get; set; }

    public ulong SessionId { get; set; }

    /// <summary>The 16 signature bytes, as a little-endian integer.</summary>
    public UInt128 Signature { get; set; }

    public readonly bool IsKnownCommand => Command <= Command.OplockBreak;

    public readonly bool IsResponse => (Flags & HeaderFlags.ServerToRedir) != 0;

    public readonly bool IsAsync => (Flags & HeaderFlags.AsyncCommand) != 0;

    public readonly bool IsSigned => (Flags & HeaderFlags.Signed) != 0;

    public readonly bool IsRelated => (Flags & HeaderFlags.RelatedOperations) != 0;

    public readonly void Encode(WireWriter writer)
    {
        ArgumentNullException.ThrowIfNull(writer);
        writer.WriteBytes(ProtocolId);
        writer.WriteUInt16LittleEndian(Size);
        writer.WriteUInt16LittleEndian(CreditCharge);
        writer.WriteUInt32LittleEndian((uint)Status);
        writer.WriteUInt16LittleEndian((ushort)Command);
        writer.WriteUInt16LittleEndian(Credits);
        writer.WriteUInt32LittleEndian((uint)Flags);
        writer.WriteUInt32LittleEndian(NextCommand);
        writer.WriteUInt64LittleEndian(MessageId);
        if (IsAsync)
        {
            writer.WriteUInt64LittleEndian(AsyncId);
        }
        else
        {
            writer.WriteUInt32LittleEndian(0); // Reserved (ProcessId)
            writer.WriteUInt32LittleEndian(TreeId);
        }

        writer.WriteUInt64LittleEndian(SessionId);
        writer.WriteUInt64LittleEndian((ulong)Signature);
        writer.WriteUInt64LittleEndian((ulong)(Signature >> 64));
    }

    public static Header Decode(ref WireReader reader)
    {
        if (reader.Remaining < Size)
        {
            throw new WireFormatException($"[Header] not enough bytes: received {reader.Remaining}, expected {Size}");
        }

        if (!reader.ReadBytes(4).SequenceEqual(ProtocolId))
        {
            throw Body.Invalid("Header", "ProtocolId", "expected FE 'SMB'");
        }

        Body.ReadStructureSize(ref reader, "Header", Size);
        var header = new Header
        {
            CreditCharge = reader.ReadUInt16LittleEndian(),
            Status = (NtStatus)reader.ReadUInt32LittleEndian(),
            Command = (Command)reader.ReadUInt16LittleEndian(),
            Credits = reader.ReadUInt16LittleEndian(),
            Flags = (HeaderFlags)reader.ReadUInt32LittleEndian(),
            NextCommand = reader.ReadUInt32LittleEndian(),
            MessageId = reader.ReadUInt64LittleEndian(),
        };
        if (header.IsAsync)
        {
            header.AsyncId = reader.ReadUInt64LittleEndian();
        }
        else
        {
            reader.Skip(4);
            header.TreeId = reader.ReadUInt32LittleEndian();
        }

        header.SessionId = reader.ReadUInt64LittleEndian();
        var low = reader.ReadUInt64LittleEndian();
        header.Signature = new UInt128(reader.ReadUInt64LittleEndian(), low);
        return header;
    }

    /// <summary>Decodes the header at the start of a message.</summary>
    public static Header Decode(ReadOnlySpan<byte> message)
    {
        var reader = new WireReader(message);
        return Decode(ref reader);
    }
}

/// <summary>The Direct TCP transport framing ([MS-SMB2] 2.1) and compound chains ([MS-SMB2] 2.2.1).</summary>
public static class Framing
{
    /// <summary>Size of the Direct TCP header.</summary>
    public const int TransportHeaderSize = 4;

    /// <summary>Largest Direct TCP frame payload (24-bit length).</summary>
    public const int MaxTransportFrame = 0x00FF_FFFF;

    /// <summary>
    /// Prefixes an SMB2 message (or a compound chain, or a transform) with the 4-byte Direct TCP header.
    /// </summary>
    public static byte[] TransportFrame(ReadOnlySpan<byte> payload)
    {
        if (payload.Length > MaxTransportFrame)
        {
            throw new ArgumentException("message larger than 16 MiB", nameof(payload));
        }

        var frame = new byte[TransportHeaderSize + payload.Length];
        BinaryPrimitives.WriteUInt32BigEndian(frame, (uint)payload.Length);
        payload.CopyTo(frame.AsSpan(TransportHeaderSize));
        return frame;
    }

    /// <summary>Decodes the 4-byte Direct TCP header and returns the payload length.</summary>
    public static int TransportFrameLength(ReadOnlySpan<byte> header)
    {
        var value = new WireReader(header).ReadUInt32BigEndian();
        return value <= MaxTransportFrame
            ? (int)value
            : throw Body.Invalid("transport", "zero", $"unexpected NetBIOS session message type 0x{value >> 24:X2}");
    }

    /// <summary>
    /// Splits a compound chain into its messages, following <c>NextCommand</c>. Each one starts at an SMB2 header and
    /// includes the padding up to the next message.
    /// </summary>
    public static List<ReadOnlyMemory<byte>> SplitCompound(ReadOnlyMemory<byte> chain)
    {
        var messages = new List<ReadOnlyMemory<byte>>(1);
        while (true)
        {
            if (chain.Length < Header.Size)
            {
                throw new WireFormatException(
                    $"[compound] not enough bytes: received {chain.Length}, expected {Header.Size}");
            }

            var next = BinaryPrimitives.ReadUInt32LittleEndian(chain.Span[Header.NextCommandOffset..]);
            if (next == 0)
            {
                messages.Add(chain);
                return messages;
            }

            if (next < Header.Size || next > chain.Length || next % 8 != 0)
            {
                throw Body.Invalid("compound", "NextCommand", $"invalid offset {next} in a {chain.Length}-byte chain");
            }

            messages.Add(chain[..(int)next]);
            chain = chain[(int)next..];
        }
    }

    /// <summary>
    /// Chains encoded messages into a compound: pads each one to 8 bytes and sets <c>NextCommand</c>. Messages must be
    /// signed after this step, since the signature covers the padding and <c>NextCommand</c>.
    /// </summary>
    public static void ChainCompound(IList<byte[]> messages)
    {
        ArgumentNullException.ThrowIfNull(messages);
        for (var i = 0; i + 1 < messages.Count; i++)
        {
            var message = messages[i];
            var padded = Body.AlignUp(message.Length, 8);
            if (padded != message.Length)
            {
                Array.Resize(ref message, padded);
                messages[i] = message;
            }

            BinaryPrimitives.WriteUInt32LittleEndian(message.AsSpan(Header.NextCommandOffset), (uint)padded);
        }
    }
}
