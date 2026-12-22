using Devolutions.IronMeta.Core;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;

namespace Devolutions.IronSql;

/// <summary>Sends and receives TDS messages. One reader and any number of writers at a time.</summary>
internal sealed class PacketChannel(Transport transport, int packetSize = Packet.DefaultSize)
{
    private readonly SemaphoreSlim _writing = new(1);
    private readonly byte[] _header = new byte[PacketHeader.Size];
    private readonly WireWriter _packet = new(Packet.DefaultSize);
    private byte _packetId = 1;

    public Transport Transport { get; set; } = transport;

    /// <summary>The size of the packets sent, header included.</summary>
    public int PacketSize { get; set; } = packetSize;

    /// <summary>How much data a packet holds.</summary>
    public int PayloadSize => PacketSize - PacketHeader.Size;

    /// <summary>Sends a whole message. Nothing else is written among its packets.</summary>
    public async ValueTask Send(bool async, PacketType type, ReadOnlyMemory<byte> payload, PacketStatus status = PacketStatus.None)
    {
        await Enter(async).ConfigureAwait(false);
        try
        {
            do
            {
                var chunk = payload[..Math.Min(PayloadSize, payload.Length)];
                payload = payload[chunk.Length..];
                await WritePacket(async, type, chunk, payload.IsEmpty ? status | PacketStatus.EndOfMessage : status)
                    .ConfigureAwait(false);
                status = PacketStatus.None;
            }
            while (!payload.IsEmpty);
        }
        finally
        {
            _writing.Release();
        }
    }

    /// <summary>
    /// Sends the first packet of LOGIN7, calls <paramref name="downgrade"/> for a transport without TLS, and sends the others
    /// in clear ([MS-TDS] 3.2.5.3).
    /// </summary>
    public async ValueTask SendThenDisableTls(
        bool async,
        PacketType type,
        ReadOnlyMemory<byte> payload,
        Func<Transport> downgrade)
    {
        var first = payload[..Math.Min(PayloadSize, payload.Length)];
        var rest = payload[first.Length..];
        await WritePacket(async, type, first, rest.IsEmpty ? PacketStatus.EndOfMessage : PacketStatus.None)
            .ConfigureAwait(false);
        Transport = downgrade();
        if (!rest.IsEmpty)
        {
            await Send(async, type, rest).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Sends full packets of a message that goes on: <paramref name="payload"/> is a multiple of <see cref="PayloadSize"/>.
    /// </summary>
    public async ValueTask SendPart(bool async, PacketType type, ReadOnlyMemory<byte> payload)
    {
        await Enter(async).ConfigureAwait(false);
        try
        {
            for (; !payload.IsEmpty; payload = payload[PayloadSize..])
            {
                await WritePacket(async, type, payload[..PayloadSize], PacketStatus.None).ConfigureAwait(false);
            }
        }
        finally
        {
            _writing.Release();
        }
    }

    /// <summary>
    /// Reads a packet, adds its data to <paramref name="destination"/> and returns its header. It reads no further: some
    /// streams wait for as much as they are asked for.
    /// </summary>
    /// <exception cref="EndOfStreamException">The server closed the connection.</exception>
    public async ValueTask<PacketHeader> ReadPacket(bool async, ByteQueue destination)
    {
        await ReadExactly(async, _header).ConfigureAwait(false);
        var header = PacketHeader.Decode(_header);
        var length = header.Length - PacketHeader.Size;
        if (length > 0)
        {
            await ReadExactly(async, destination.GetMemory(length)[..length]).ConfigureAwait(false);
            destination.Advance(length);
        }

        return header;
    }

    /// <summary>Reads a whole message, of <paramref name="maxLength"/> bytes at most.</summary>
    public async ValueTask<byte[]> ReadMessage(bool async, int maxLength)
    {
        var message = new ByteQueue();
        while (true)
        {
            var header = await ReadPacket(async, message).ConfigureAwait(false);
            if (message.Length > maxLength)
            {
                throw new SqlProtocolException($"a message is larger than {maxLength} bytes");
            }

            if (header.IsEndOfMessage)
            {
                return message.Take(message.Length);
            }
        }
    }

    private async ValueTask Enter(bool async)
    {
        if (async)
        {
            await _writing.WaitAsync().ConfigureAwait(false);
        }
        else
        {
            _writing.Wait();
        }
    }

    private async ValueTask WritePacket(bool async, PacketType type, ReadOnlyMemory<byte> data, PacketStatus status)
    {
        // The writer clears what it held: some packets carry passwords.
        _packet.Clear();
        new PacketHeader(type, status, (ushort)(data.Length + PacketHeader.Size), _packetId).Encode(_packet);
        _packet.WriteBytes(data.Span);
        unchecked
        {
            _packetId++;
        }

        await Transport.Write(async, _packet.WrittenMemory).ConfigureAwait(false);
        if (type is PacketType.Login7 or PacketType.FedAuthToken)
        {
            _packet.Clear();
        }
    }

    private async ValueTask ReadExactly(bool async, Memory<byte> buffer)
    {
        while (!buffer.IsEmpty)
        {
            var read = await Transport.Read(async, buffer).ConfigureAwait(false);
            if (read == 0)
            {
                throw new EndOfStreamException("the server closed the connection");
            }

            buffer = buffer[read..];
        }
    }
}
