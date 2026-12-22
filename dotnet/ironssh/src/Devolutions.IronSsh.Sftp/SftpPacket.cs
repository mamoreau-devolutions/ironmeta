using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Pdu;

namespace Devolutions.IronSsh.Sftp;

/// <summary><c>SSH_FXP_INIT</c> (client) or <c>SSH_FXP_VERSION</c> (server).</summary>
/// <param name="Version">The protocol version.</param>
/// <param name="Extensions">The extensions, as name and data (a version number).</param>
public sealed record SftpHello(uint Version, IReadOnlyList<(string Name, string Data)> Extensions)
{
    /// <summary><c>SSH_FXP_INIT</c> for version 3, without extensions.</summary>
    public static readonly SftpHello Init = new(SftpProtocol.Version, []);

    /// <summary>The whole packet, with its length.</summary>
    /// <param name="packetType"><see cref="SftpPacketType.Init"/> or <see cref="SftpPacketType.Version"/>.</param>
    public byte[] EncodePacket(byte packetType)
    {
        var writer = SftpPacket.Start(packetType, Version);
        foreach (var (name, data) in Extensions)
        {
            writer.WriteSshString(name);
            writer.WriteSshString(data);
        }

        return SftpPacket.Finish(writer);
    }

    /// <summary>Decodes a packet without its length, checking its type.</summary>
    public static SftpHello DecodePacket(ReadOnlySpan<byte> packet, byte packetType)
    {
        var reader = new WireReader(packet);
        var type = reader.ReadByte();
        if (type != packetType)
        {
            throw new WireFormatException($"SFTP packet type {packetType} expected, got {type}");
        }

        var version = reader.ReadUInt32BigEndian();
        var extensions = new List<(string, string)>();
        while (!reader.IsEmpty)
        {
            extensions.Add((reader.ReadSshText(), reader.ReadSshText()));
        }

        return new SftpHello(version, extensions);
    }
}

/// <summary>Cuts a byte stream into packets, without their length.</summary>
public sealed class SftpPacketReader
{
    private byte[] _buffer = [];
    private int _start;
    private int _end;

    /// <summary>The bytes pushed but not returned as a packet yet: 0 at a packet boundary.</summary>
    public int Buffered => _end - _start;

    public void Push(ReadOnlySpan<byte> data)
    {
        if (data.Length > _buffer.Length - _end)
        {
            var needed = checked(Buffered + data.Length);
            // Moving the bytes left to the front of the same buffer only when that frees half of it keeps the cost
            // linear.
            var target = needed <= _buffer.Length / 2
                ? _buffer
                : new byte[Math.Max(needed, Math.Min(needed * 2L, Array.MaxLength))];
            _buffer.AsSpan(_start, Buffered).CopyTo(target);
            (_buffer, _start, _end) = (target, 0, Buffered);
        }

        data.CopyTo(_buffer.AsSpan(_end));
        _end += data.Length;
    }

    /// <summary>
    /// Takes the next packet; false when more bytes are needed. An empty packet, or one over
    /// <see cref="SftpProtocol.MaxPacketLength"/>, is an error.
    /// </summary>
    public bool TryRead([NotNullWhen(true)] out byte[]? packet)
    {
        packet = null;
        var buffered = _buffer.AsSpan(_start, Buffered);
        if (buffered.Length < sizeof(uint))
        {
            return false;
        }

        var length = BinaryPrimitives.ReadUInt32BigEndian(buffered);
        if (length is 0 or > SftpProtocol.MaxPacketLength)
        {
            throw new WireFormatException($"SFTP packet of {length} bytes");
        }

        if (buffered.Length - sizeof(uint) < length)
        {
            return false;
        }

        packet = buffered.Slice(sizeof(uint), (int)length).ToArray();
        _start += sizeof(uint) + packet.Length;
        return true;
    }
}

/// <summary>The framing every packet shares: a length, a type, and a number (the request id, or the version).</summary>
internal static class SftpPacket
{
    public static WireWriter Start(byte type, uint number)
    {
        var writer = new WireWriter();
        writer.WriteUInt32BigEndian(0);
        writer.WriteByte(type);
        writer.WriteUInt32BigEndian(number);
        return writer;
    }

    public static byte[] Finish(WireWriter writer)
    {
        BinaryPrimitives.WriteUInt32BigEndian(writer.Patch(0, sizeof(uint)), (uint)(writer.Length - sizeof(uint)));
        return writer.ToArray();
    }
}
