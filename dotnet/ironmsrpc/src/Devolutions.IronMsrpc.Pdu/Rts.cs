using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronMsrpc.Pdu;

/// <summary><c>Flags</c> of the RTS header (MS-RPCH 2.2.3.6.1).</summary>
[Flags]
public enum RtsFlags : ushort
{
    None = 0x0000,
    Ping = 0x0001,
    OtherCommand = 0x0002,
    RecycleChannel = 0x0004,
    InChannel = 0x0008,
    OutChannel = 0x0010,
    Eof = 0x0020,
    Echo = 0x0040,
}

/// <summary>Forward destinations (MS-RPCH 2.2.3.3).</summary>
public enum RtsDestination : uint
{
    Client = 0,
    InProxy = 1,
    Server = 2,
    OutProxy = 3,
}

/// <summary>RTS commands (MS-RPCH 2.2.3.5).</summary>
public abstract record RtsCommand
{
    private RtsCommand()
    {
    }

    public sealed record ReceiveWindowSize(uint Bytes) : RtsCommand;

    /// <summary>Flow control acknowledgment (MS-RPCH 2.2.3.4).</summary>
    public sealed record FlowControlAck(uint BytesReceived, uint AvailableWindow, Guid ChannelCookie) : RtsCommand;

    public sealed record ConnectionTimeout(uint Milliseconds) : RtsCommand;

    public sealed record Cookie(Guid Value) : RtsCommand;

    public sealed record ChannelLifetime(uint Bytes) : RtsCommand;

    public sealed record ClientKeepalive(uint Milliseconds) : RtsCommand;

    public sealed record Version(uint Value) : RtsCommand;

    public sealed record Empty : RtsCommand;

    public sealed record Padding(int Length) : RtsCommand;

    public sealed record NegativeAnce : RtsCommand;

    public sealed record Ance : RtsCommand;

    public sealed record ClientAddress(IPAddress Address) : RtsCommand;

    public sealed record AssociationGroupId(Guid Value) : RtsCommand;

    public sealed record Destination(RtsDestination Value) : RtsCommand;

    public sealed record PingTrafficSentNotify(uint Bytes) : RtsCommand;

    internal static RtsCommand Read(ref WireReader reader)
    {
        var type = reader.ReadUInt32LittleEndian();
        switch (type)
        {
            case 0:
                return new ReceiveWindowSize(reader.ReadUInt32LittleEndian());
            case 1:
                return new FlowControlAck(
                    reader.ReadUInt32LittleEndian(), reader.ReadUInt32LittleEndian(), reader.ReadGuid());
            case 2:
                return new ConnectionTimeout(reader.ReadUInt32LittleEndian());
            case 3:
                return new Cookie(reader.ReadGuid());
            case 4:
                return new ChannelLifetime(reader.ReadUInt32LittleEndian());
            case 5:
                return new ClientKeepalive(reader.ReadUInt32LittleEndian());
            case 6:
                return new Version(reader.ReadUInt32LittleEndian());
            case 7:
                return new Empty();
            case 8:
                var length = reader.ReadInt32LittleEndian();
                reader.Skip(length);
                return new Padding(length);
            case 9:
                return new NegativeAnce();
            case 10:
                return new Ance();
            case 11:
                var family = reader.ReadUInt32LittleEndian();
                var address = family switch
                {
                    0 => new IPAddress(reader.ReadBytes(4)),
                    1 => new IPAddress(reader.ReadBytes(16)),
                    _ => throw new WireFormatException($"RTS client address of type {family}"),
                };
                reader.Skip(12);
                return new ClientAddress(address);
            case 12:
                return new AssociationGroupId(reader.ReadGuid());
            case 13:
                return new Destination((RtsDestination)reader.ReadUInt32LittleEndian());
            case 14:
                return new PingTrafficSentNotify(reader.ReadUInt32LittleEndian());
            default:
                throw new WireFormatException($"unknown RTS command {type}");
        }
    }

    internal void Write(WireWriter writer)
    {
        switch (this)
        {
            case ReceiveWindowSize command:
                WriteNumber(writer, 0, command.Bytes);
                break;
            case FlowControlAck command:
                WriteNumber(writer, 1, command.BytesReceived);
                writer.WriteUInt32LittleEndian(command.AvailableWindow);
                writer.WriteGuid(command.ChannelCookie);
                break;
            case ConnectionTimeout command:
                WriteNumber(writer, 2, command.Milliseconds);
                break;
            case Cookie command:
                writer.WriteUInt32LittleEndian(3);
                writer.WriteGuid(command.Value);
                break;
            case ChannelLifetime command:
                WriteNumber(writer, 4, command.Bytes);
                break;
            case ClientKeepalive command:
                WriteNumber(writer, 5, command.Milliseconds);
                break;
            case Version command:
                WriteNumber(writer, 6, command.Value);
                break;
            case Empty:
                writer.WriteUInt32LittleEndian(7);
                break;
            case Padding command:
                WriteNumber(writer, 8, (uint)command.Length);
                writer.WriteZeros(command.Length);
                break;
            case NegativeAnce:
                writer.WriteUInt32LittleEndian(9);
                break;
            case Ance:
                writer.WriteUInt32LittleEndian(10);
                break;
            case ClientAddress command:
                WriteNumber(writer, 11, command.Address.AddressFamily == AddressFamily.InterNetworkV6 ? 1u : 0);
                writer.WriteBytes(command.Address.GetAddressBytes());
                writer.WriteZeros(12);
                break;
            case AssociationGroupId command:
                writer.WriteUInt32LittleEndian(12);
                writer.WriteGuid(command.Value);
                break;
            case Destination command:
                WriteNumber(writer, 13, (uint)command.Value);
                break;
            case PingTrafficSentNotify command:
                WriteNumber(writer, 14, command.Bytes);
                break;
        }
    }

    private static void WriteNumber(WireWriter writer, uint type, uint value)
    {
        writer.WriteUInt32LittleEndian(type);
        writer.WriteUInt32LittleEndian(value);
    }
}

/// <summary>
/// RTS PDUs of RPC over HTTP v2 (MS-RPCH 2.2.3, 2.2.4): connection-oriented PDUs of type 20 that set up and run the virtual
/// connection made of an IN and an OUT channel.
/// </summary>
public sealed class RtsPdu
{
    /// <summary><c>PTYPE</c> of RTS PDUs.</summary>
    public const byte PacketType = 20;

    /// <summary>The header: the common header (16 bytes), then <c>Flags</c> and <c>NumberOfCommands</c>.</summary>
    public const int HeaderSize = 20;

    /// <summary>The RPC over HTTP v2 version this implementation speaks.</summary>
    public const uint RtsVersion = 1;

    public RtsPdu(RtsFlags flags, params RtsCommand[] commands)
    {
        Flags = flags;
        Commands = commands;
    }

    public RtsFlags Flags { get; }

    public IReadOnlyList<RtsCommand> Commands { get; }

    /// <summary>Whether a PDU (at least its common header) is an RTS PDU.</summary>
    public static bool IsRts(ReadOnlySpan<byte> pdu) => pdu.Length > 2 && pdu[2] == PacketType;

    public byte[] Encode()
    {
        var writer = new WireWriter(128);
        writer.WriteBytes([5, 0, PacketType, 0x03, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        writer.WriteUInt16LittleEndian((ushort)Flags);
        writer.WriteUInt16LittleEndian(checked((ushort)Commands.Count));
        foreach (var command in Commands)
        {
            command.Write(writer);
        }

        BinaryPrimitives.WriteUInt16LittleEndian(
            writer.Patch(PduHeader.FragmentLengthOffset, 2), checked((ushort)writer.Length));
        return writer.ToArray();
    }

    public static RtsPdu Decode(ReadOnlySpan<byte> pdu)
    {
        if (pdu.Length < HeaderSize || !IsRts(pdu))
        {
            throw new WireFormatException("not an RTS PDU");
        }

        var length = BinaryPrimitives.ReadUInt16LittleEndian(pdu[PduHeader.FragmentLengthOffset..]);
        if (length < HeaderSize || length > pdu.Length)
        {
            throw new WireFormatException($"RTS PDU: frag_length {length} for {pdu.Length} bytes");
        }

        var reader = new WireReader(pdu[..length]);
        reader.Skip(PduHeader.Size);
        var flags = (RtsFlags)reader.ReadUInt16LittleEndian();
        var count = reader.ReadUInt16LittleEndian();
        var commands = new List<RtsCommand>();
        for (var i = 0; i < count; i++)
        {
            commands.Add(RtsCommand.Read(ref reader));
        }

        return new RtsPdu(flags, [.. commands]);
    }

    /// <summary>The first command of this type, or null.</summary>
    public T? Find<T>()
        where T : RtsCommand => Commands.OfType<T>().FirstOrDefault();

    /// <summary>CONN/A1: client to outbound proxy, on the OUT channel.</summary>
    public static RtsPdu ConnA1(Guid connection, Guid outChannel, uint receiveWindow) => new(
        RtsFlags.None,
        new RtsCommand.Version(RtsVersion),
        new RtsCommand.Cookie(connection),
        new RtsCommand.Cookie(outChannel),
        new RtsCommand.ReceiveWindowSize(receiveWindow));

    /// <summary>CONN/A2: outbound proxy to server, on the OUT channel.</summary>
    public static RtsPdu ConnA2(Guid connection, Guid outChannel, uint channelLifetime, uint receiveWindow) => new(
        RtsFlags.OutChannel,
        new RtsCommand.Version(RtsVersion),
        new RtsCommand.Cookie(connection),
        new RtsCommand.Cookie(outChannel),
        new RtsCommand.ChannelLifetime(channelLifetime),
        new RtsCommand.ReceiveWindowSize(receiveWindow));

    /// <summary>CONN/B1: client to inbound proxy, on the IN channel.</summary>
    public static RtsPdu ConnB1(
        Guid connection, Guid inChannel, uint channelLifetime, uint keepalive, Guid associationGroup) => new(
        RtsFlags.None,
        new RtsCommand.Version(RtsVersion),
        new RtsCommand.Cookie(connection),
        new RtsCommand.Cookie(inChannel),
        new RtsCommand.ChannelLifetime(channelLifetime),
        new RtsCommand.ClientKeepalive(keepalive),
        new RtsCommand.AssociationGroupId(associationGroup));

    /// <summary>CONN/B2: inbound proxy to server, on the IN channel.</summary>
    public static RtsPdu ConnB2(
        Guid connection,
        Guid inChannel,
        uint receiveWindow,
        uint connectionTimeout,
        Guid associationGroup,
        IPAddress client) => new(
        RtsFlags.InChannel,
        new RtsCommand.Version(RtsVersion),
        new RtsCommand.Cookie(connection),
        new RtsCommand.Cookie(inChannel),
        new RtsCommand.ReceiveWindowSize(receiveWindow),
        new RtsCommand.ConnectionTimeout(connectionTimeout),
        new RtsCommand.AssociationGroupId(associationGroup),
        new RtsCommand.ClientAddress(client));

    /// <summary>IN_R1/A1 (identical to IN_R2/A1): client to inbound proxy, on the successor IN channel.</summary>
    public static RtsPdu InR1A1(Guid connection, Guid predecessor, Guid successor) => new(
        RtsFlags.RecycleChannel,
        new RtsCommand.Version(RtsVersion),
        new RtsCommand.Cookie(connection),
        new RtsCommand.Cookie(predecessor),
        new RtsCommand.Cookie(successor));

    /// <summary>
    /// IN_R1/A4: outbound proxy to client, on the OUT channel, when a new inbound proxy took the IN channel.
    /// </summary>
    public static RtsPdu InR1A4(uint version, uint receiveWindow, uint connectionTimeout) => new(
        RtsFlags.None,
        new RtsCommand.Destination(RtsDestination.Client),
        new RtsCommand.Version(version),
        new RtsCommand.ReceiveWindowSize(receiveWindow),
        new RtsCommand.ConnectionTimeout(connectionTimeout));

    /// <summary>
    /// IN_R2/A4: outbound proxy to client, on the OUT channel, when the same inbound proxy took the IN channel.
    /// </summary>
    public static RtsPdu InR2A4() => new(RtsFlags.None, new RtsCommand.Destination(RtsDestination.Client));

    /// <summary>
    /// IN_R1/A5 (identical to IN_R2/A5): client to inbound proxy, on the predecessor IN channel, its last PDU.
    /// </summary>
    public static RtsPdu InR1A5(Guid successor) => new(RtsFlags.None, new RtsCommand.Cookie(successor));

    /// <summary>
    /// OUT_R1/A2 (identical to OUT_R2/A2): outbound proxy to client, on the OUT channel, to recycle it.
    /// </summary>
    public static RtsPdu OutR1A2() => new(RtsFlags.RecycleChannel, new RtsCommand.Destination(RtsDestination.Client));

    /// <summary>
    /// OUT_R1/A3 (identical to OUT_R2/A3): client to outbound proxy, on the successor OUT channel.
    /// </summary>
    public static RtsPdu OutR1A3(Guid connection, Guid predecessor, Guid successor, uint receiveWindow) => new(
        RtsFlags.RecycleChannel,
        new RtsCommand.Version(RtsVersion),
        new RtsCommand.Cookie(connection),
        new RtsCommand.Cookie(predecessor),
        new RtsCommand.Cookie(successor),
        new RtsCommand.ReceiveWindowSize(receiveWindow));

    /// <summary>
    /// OUT_R1/A6: predecessor outbound proxy to client, when a new outbound proxy took the OUT channel.
    /// </summary>
    public static RtsPdu OutR1A6(uint version, uint connectionTimeout) => new(
        RtsFlags.OutChannel,
        new RtsCommand.Destination(RtsDestination.Client),
        new RtsCommand.Version(version),
        new RtsCommand.ConnectionTimeout(connectionTimeout));

    /// <summary>OUT_R1/A7: client to server, on the IN channel.</summary>
    public static RtsPdu OutR1A7(Guid successor) => new(
        RtsFlags.OutChannel,
        new RtsCommand.Destination(RtsDestination.Server),
        new RtsCommand.Cookie(successor));

    /// <summary>
    /// OUT_R1/A10: predecessor outbound proxy to client; OUT_R1/A11: client to successor outbound proxy. The successor OUT
    /// channel is established.
    /// </summary>
    public static RtsPdu OutR1A10() => new(RtsFlags.None, new RtsCommand.Ance());

    /// <summary>
    /// OUT_R2/A6: outbound proxy to client, on the predecessor OUT channel, when the same proxy took the OUT channel.
    /// </summary>
    public static RtsPdu OutR2A6() =>
        new(RtsFlags.None, new RtsCommand.Destination(RtsDestination.Client), new RtsCommand.Ance());

    /// <summary>OUT_R2/A7: client to server, on the IN channel.</summary>
    public static RtsPdu OutR2A7(Guid successor) => new(
        RtsFlags.OutChannel,
        new RtsCommand.Destination(RtsDestination.Server),
        new RtsCommand.Cookie(successor),
        new RtsCommand.Version(RtsVersion));

    /// <summary>OUT_R2/B3: outbound proxy to client, the last PDU of the predecessor OUT channel.</summary>
    public static RtsPdu OutR2B3() => new(RtsFlags.Eof, new RtsCommand.Ance());

    /// <summary>
    /// OUT_R2/C1: client to outbound proxy, on the successor OUT channel, filling its request body (as long as OUT_R1/A11).
    /// </summary>
    public static RtsPdu OutR2C1() => new(RtsFlags.Ping, new RtsCommand.Empty());

    /// <summary>FlowControlAck: to the sender of the acknowledged traffic.</summary>
    public static RtsPdu Acknowledge(RtsCommand.FlowControlAck ack) => new(RtsFlags.OtherCommand, ack);

    /// <summary>
    /// FlowControlAckWithDestination: the client acknowledges OUT channel traffic through the IN channel.
    /// </summary>
    public static RtsPdu AcknowledgeTo(RtsDestination destination, RtsCommand.FlowControlAck ack) =>
        new(RtsFlags.OtherCommand, new RtsCommand.Destination(destination), ack);
}
