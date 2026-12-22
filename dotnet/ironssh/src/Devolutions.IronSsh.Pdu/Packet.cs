using System.Buffers.Binary;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSsh.Pdu;

/// <summary>
/// How packets are framed under the current algorithms (RFC 4253 section 6): <c>uint32 packet_length, byte
/// padding_length, payload, random padding, MAC</c>. This works on plaintext: ciphers and MACs are the caller's.
/// </summary>
/// <param name="BlockSize">The cipher's block size: packets are a multiple of it, and of 8 at least.</param>
/// <param name="MacLength">The number of MAC or AEAD tag bytes after the packet.</param>
/// <param name="LengthAligned">
/// Whether <c>packet_length</c> counts towards the alignment. It does not with AEAD ciphers and encrypt-then-MAC MACs,
/// where it is sent apart from the encrypted blocks.
/// </param>
public readonly record struct Framing(int BlockSize, int MacLength, bool LengthAligned)
{
    /// <summary>The size of the <c>packet_length</c> field.</summary>
    public const int LengthSize = 4;

    public const int MinPadding = 4;

    public const int MaxPadding = 255;

    public const int MinBlockSize = 8;

    /// <summary>The largest <c>packet_length</c> accepted, as OpenSSH does.</summary>
    public const int MaxPacketLength = 256 * 1024;

    /// <summary>The largest uncompressed payload every implementation must accept.</summary>
    public const int MinSupportedPayload = 32768;

    /// <summary>The framing before the first key exchange: no cipher, no MAC.</summary>
    public static readonly Framing Initial = new(MinBlockSize, 0, true);

    private int Alignment => Math.Max(BlockSize, MinBlockSize);

    /// <summary>The smallest valid padding for a payload.</summary>
    public int PaddingLength(int payloadLength)
    {
        var padding = Alignment - (AlignedLength(1 + payloadLength) % Alignment);
        return padding < MinPadding ? padding + Alignment : padding;
    }

    /// <summary>
    /// The size on the wire of the packet that <paramref name="packetLength"/> announces, MAC included; throws when the
    /// length is not acceptable.
    /// </summary>
    public int WireLength(uint packetLength)
    {
        if (packetLength is > MaxPacketLength or < 1 + MinPadding || AlignedLength((int)packetLength) % Alignment != 0)
        {
            throw new WireFormatException($"packet length {packetLength} is too small, too large or not aligned");
        }

        return LengthSize + (int)packetLength + MacLength;
    }

    /// <summary>Appends a packet without its MAC. <paramref name="padding"/> must be random, and keep the alignment.</summary>
    public void Write(WireWriter writer, ReadOnlySpan<byte> payload, ReadOnlySpan<byte> padding)
    {
        var packetLength = 1 + payload.Length + padding.Length;
        if (padding.Length is < MinPadding or > MaxPadding || AlignedLength(packetLength) % Alignment != 0)
        {
            throw new ArgumentException("the padding is too short, too long or does not align the packet", nameof(padding));
        }

        writer.WriteUInt32BigEndian((uint)packetLength);
        writer.WriteByte((byte)padding.Length);
        writer.WriteBytes(payload);
        writer.WriteBytes(padding);
    }

    /// <summary>
    /// The payload of a plaintext packet, without its MAC. <paramref name="packet"/> holds exactly the packet, length
    /// field included.
    /// </summary>
    public static ReadOnlySpan<byte> GetPayload(ReadOnlySpan<byte> packet)
    {
        var reader = new WireReader(packet);
        var body = reader.ReadSshBytes();
        reader.EnsureEnd();
        var fields = new WireReader(body);
        var padding = fields.ReadByte();
        if (padding < MinPadding)
        {
            throw new WireFormatException($"padding of {padding} bytes");
        }

        return fields.ReadBytes(fields.Remaining - padding);
    }

    /// <summary>
    /// Reads the plaintext packet at the start of <paramref name="source"/>, with its MAC; false until it is whole.
    /// </summary>
    public bool TryRead(ReadOnlySpan<byte> source, out Packet packet)
    {
        packet = default;
        if (source.Length < LengthSize)
        {
            return false;
        }

        var length = WireLength(BinaryPrimitives.ReadUInt32BigEndian(source));
        if (source.Length < length)
        {
            return false;
        }

        var plaintext = source[..(length - MacLength)];
        packet = new Packet(GetPayload(plaintext), source[plaintext.Length..length], length);
        return true;
    }

    private int AlignedLength(int packetLength) => LengthAligned ? packetLength + LengthSize : packetLength;
}

/// <summary>A decoded packet, borrowing the input.</summary>
public readonly ref struct Packet
{
    internal Packet(ReadOnlySpan<byte> payload, ReadOnlySpan<byte> mac, int length)
    {
        Payload = payload;
        Mac = mac;
        Length = length;
    }

    public ReadOnlySpan<byte> Payload { get; }

    /// <summary>The MAC, not checked.</summary>
    public ReadOnlySpan<byte> Mac { get; }

    /// <summary>The number of bytes the packet took, MAC included.</summary>
    public int Length { get; }
}
