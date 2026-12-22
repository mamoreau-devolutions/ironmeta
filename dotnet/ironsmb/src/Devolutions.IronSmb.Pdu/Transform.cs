using Devolutions.IronMeta.Core;

namespace Devolutions.IronSmb.Pdu;

/// <summary>SMB2 TRANSFORM_HEADER ([MS-SMB2] 2.2.41), which carries encrypted messages.</summary>
public sealed record TransformHeader
{
    /// <summary>Size of the transform header.</summary>
    public const int Size = 52;

    /// <summary>Offset of the authentication tag.</summary>
    public const int SignatureOffset = 4;

    /// <summary>
    /// The authenticated data of the AEAD cipher: the transform header from <c>Nonce</c> to its end.
    /// </summary>
    public const int AadOffset = 20;

    public const int OriginalMessageSizeOffset = 36;

    public const int SessionIdOffset = 44;

    public const ushort FlagEncrypted = 0x0001;

    /// <summary><c>0xFD 'S' 'M' 'B'</c>.</summary>
    public static ReadOnlySpan<byte> ProtocolId => [0xFD, (byte)'S', (byte)'M', (byte)'B'];

    /// <summary><c>0xFC 'S' 'M' 'B'</c>: a compressed message ([MS-SMB2] 2.2.42).</summary>
    public static ReadOnlySpan<byte> CompressionProtocolId => [0xFC, (byte)'S', (byte)'M', (byte)'B'];

    /// <summary>AEAD authentication tag (16 bytes).</summary>
    public byte[] Signature { get; init; } = new byte[16];

    /// <summary>16 bytes: 11 are used for AES-CCM, 12 for AES-GCM; the rest is zero.</summary>
    public byte[] Nonce { get; init; } = new byte[16];

    public uint OriginalMessageSize { get; init; }

    /// <summary>
    /// <c>Flags</c> (3.1.1) or <c>EncryptionAlgorithm</c> (3.0, 3.0.2): always 1 (encrypted).
    /// </summary>
    public ushort Flags { get; init; }

    public ulong SessionId { get; init; }

    public void Encode(WireWriter writer)
    {
        ArgumentNullException.ThrowIfNull(writer);
        writer.WriteBytes(ProtocolId);
        writer.WriteBytes(Signature.AsSpan(0, 16));
        writer.WriteBytes(Nonce.AsSpan(0, 16));
        writer.WriteUInt32LittleEndian(OriginalMessageSize);
        writer.WriteUInt16LittleEndian(0);
        writer.WriteUInt16LittleEndian(Flags);
        writer.WriteUInt64LittleEndian(SessionId);
    }

    public static TransformHeader Decode(ref WireReader reader)
    {
        if (!reader.ReadBytes(4).SequenceEqual(ProtocolId))
        {
            throw Body.Invalid(nameof(TransformHeader), "ProtocolId", "expected FD 'SMB'");
        }

        var signature = reader.ReadBytes(16).ToArray();
        var nonce = reader.ReadBytes(16).ToArray();
        var size = reader.ReadUInt32LittleEndian();
        reader.Skip(2);
        return new TransformHeader
        {
            Signature = signature,
            Nonce = nonce,
            OriginalMessageSize = size,
            Flags = reader.ReadUInt16LittleEndian(),
            SessionId = reader.ReadUInt64LittleEndian(),
        };
    }
}

/// <summary>What kind of message a transport frame carries, from its protocol identifier.</summary>
public enum FrameKind
{
    /// <summary>A plain SMB2 message or compound chain.</summary>
    Smb2,

    /// <summary>An encrypted message.</summary>
    Transform,

    /// <summary>A compressed message.</summary>
    Compressed,

    /// <summary>An SMB1 message (such as a multi-protocol NEGOTIATE).</summary>
    Smb1,
}

public static class FrameKinds
{
    public static FrameKind Detect(ReadOnlySpan<byte> frame)
    {
        if (frame.Length < 4)
        {
            throw new WireFormatException($"[frame] not enough bytes: received {frame.Length}, expected 4");
        }

        var protocol = frame[..4];
        if (!protocol[1..].SequenceEqual(Header.ProtocolId[1..]) || protocol[0] < 0xFC)
        {
            throw Body.Invalid("frame", "ProtocolId", $"unknown protocol identifier {Convert.ToHexString(protocol)}");
        }

        return protocol[0] switch
        {
            0xFE => FrameKind.Smb2,
            0xFD => FrameKind.Transform,
            0xFC => FrameKind.Compressed,
            _ => FrameKind.Smb1,
        };
    }
}
