using System.Buffers.Binary;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;

namespace Devolutions.IronSql.Server;

/// <summary>A whole message of the client.</summary>
/// <param name="Status">That of its first packet, which carries <c>RESETCONNECTION</c>.</param>
/// <param name="IsIgnored">Whether the client abandoned the message in its last packet ([MS-TDS] 2.2.1.6).</param>
internal sealed record IncomingMessage(PacketType Type, PacketStatus Status, byte[] Payload, bool IsIgnored);

internal static class Framing
{
    /// <summary>
    /// Reads a message of at most <paramref name="maxLength"/> bytes; null when the client left between two messages.
    /// </summary>
    /// <param name="afterFirstPacket">Called once the first packet is read, before anything else is.</param>
    public static async ValueTask<IncomingMessage?> ReadMessageAsync(
        IPacketStream stream,
        int maxLength,
        Action? afterFirstPacket,
        CancellationToken cancellationToken)
    {
        var headerBytes = new byte[PacketHeader.Size];
        if (!await ReadExactlyAsync(stream, headerBytes, mayEnd: true, cancellationToken).ConfigureAwait(false))
        {
            return null;
        }

        var first = PacketHeader.Decode(headerBytes);
        var header = first;
        var payload = new ByteQueue();
        while (true)
        {
            var ignored = (header.Status & PacketStatus.Ignore) != 0;
            if (ignored && !header.IsEndOfMessage)
            {
                // [MS-TDS] 2.2.3.1.2: the end must be marked too.
                throw new SqlProtocolException("IGNORE on a packet that does not end its message");
            }

            var length = header.PayloadLength;
            if (payload.Length + (long)length > maxLength)
            {
                throw new SqlProtocolException($"a message of more than {maxLength} bytes");
            }

            var buffer = payload.GetMemory(length)[..length];
            await ReadExactlyAsync(stream, buffer, mayEnd: false, cancellationToken).ConfigureAwait(false);
            payload.Advance(length);
            afterFirstPacket?.Invoke();
            afterFirstPacket = null;
            if (header.IsEndOfMessage)
            {
                return new IncomingMessage(first.Type, first.Status, payload.Take(payload.Length), ignored);
            }

            await ReadExactlyAsync(stream, headerBytes, mayEnd: false, cancellationToken).ConfigureAwait(false);
            header = PacketHeader.Decode(headerBytes);
        }
    }

    /// <summary>
    /// Fills <paramref name="buffer"/>; false when the client sent nothing more and <paramref name="mayEnd"/>.
    /// </summary>
    public static async ValueTask<bool> ReadExactlyAsync(
        IPacketStream stream,
        Memory<byte> buffer,
        bool mayEnd,
        CancellationToken cancellationToken)
    {
        while (!buffer.IsEmpty)
        {
            var read = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                return mayEnd ? false : throw new EndOfStreamException("the client left in the middle of a message");
            }

            mayEnd = false;
            buffer = buffer[read..];
        }

        return true;
    }
}

/// <summary>Cuts messages in packets.</summary>
internal sealed class PacketWriter(IPacketStream stream)
{
    private byte[] _packet = [];
    private byte _packetId = 1;

    public int PacketSize { get; set; } = Packet.DefaultSize;

    public int PayloadSize => PacketSize - PacketHeader.Size;

    /// <summary>
    /// Sends a message, or the next part of one: all the parts but the last fill whole packets, unless the client is
    /// not to wait for what fills them.
    /// </summary>
    public async ValueTask WriteAsync(
        PacketType type,
        ReadOnlyMemory<byte> payload,
        bool isLast,
        CancellationToken cancellationToken)
    {
        if (_packet.Length < PacketSize)
        {
            _packet = new byte[PacketSize];
        }

        // The last part makes one packet at least, even if it is empty.
        for (var more = isLast || !payload.IsEmpty; more; more = !payload.IsEmpty)
        {
            var length = Math.Min(payload.Length, PayloadSize);
            _packet.AsSpan(0, PacketHeader.Size).Clear();
            _packet[0] = (byte)type;
            _packet[1] = (byte)(isLast && length == payload.Length ? PacketStatus.EndOfMessage : PacketStatus.None);
            BinaryPrimitives.WriteUInt16BigEndian(_packet.AsSpan(2), (ushort)(PacketHeader.Size + length));
            _packet[6] = unchecked(_packetId++);
            payload[..length].CopyTo(_packet.AsMemory(PacketHeader.Size));
            payload = payload[length..];
            await stream.WritePacketAsync(_packet.AsMemory(0, PacketHeader.Size + length), cancellationToken)
                .ConfigureAwait(false);
        }
    }
}
