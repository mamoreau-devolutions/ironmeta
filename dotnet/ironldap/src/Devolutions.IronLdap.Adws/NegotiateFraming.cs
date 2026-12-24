using System.Buffers;
using System.Buffers.Binary;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronLdap.Adws;

/// <summary>The types of the frames of a handshake (MS-NNS 2.2.1).</summary>
public enum HandshakeType : byte
{
    /// <summary>The last token of the sender, which may be empty: its side is authenticated.</summary>
    Done = 0x14,

    /// <summary>The sender refuses: an HRESULT, or 0x6FE when the protection is not what it requires.</summary>
    Error = 0x15,

    /// <summary>A token that another one follows.</summary>
    InProgress = 0x16,
}

/// <summary>The frames of the .NET NegotiateStream protocol (MS-NNS).</summary>
public static class NegotiateFraming
{
    /// <summary>The most protected data in a frame.</summary>
    public const int MaxData = 0xFC30;

    private const int HeaderLength = 5;

    public static void WriteHandshake(IBufferWriter<byte> writer, HandshakeType type, ReadOnlySpan<byte> payload)
    {
        ArgumentNullException.ThrowIfNull(writer);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(payload.Length, ushort.MaxValue, nameof(payload));
        if (type == HandshakeType.InProgress && payload.IsEmpty)
        {
            throw new ArgumentException("the token is empty", nameof(payload));
        }

        writer.Write<byte>([(byte)type, 1, 0, (byte)(payload.Length >> 8), (byte)payload.Length]);
        writer.Write(payload);
    }

    /// <summary>The frame that refuses, with an HRESULT.</summary>
    public static byte[] Error(uint code)
    {
        var writer = new ArrayBufferWriter<byte>();
        Span<byte> payload = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(payload, code);
        WriteHandshake(writer, HandshakeType.Error, payload);
        return writer.WrittenSpan.ToArray();
    }

    /// <summary>The HRESULT of a frame that refuses.</summary>
    public static uint ReadError(ReadOnlySpan<byte> payload) => payload.Length == 8
        ? BinaryPrimitives.ReadUInt32BigEndian(payload[4..])
        : throw new WireFormatException("an error of the handshake is not eight bytes long");

    /// <summary>
    /// Reads the frame at the start of <paramref name="bytes"/>, of <paramref name="length"/> bytes in all. False when more
    /// bytes are needed.
    /// </summary>
    public static bool TryReadHandshake(
        ReadOnlySpan<byte> bytes,
        out HandshakeType type,
        out ReadOnlySpan<byte> payload,
        out int length)
    {
        type = default;
        payload = default;
        length = 0;
        if (bytes.IsEmpty)
        {
            return false;
        }

        type = (HandshakeType)bytes[0];
        if (!Enum.IsDefined(type))
        {
            throw new WireFormatException($"unknown handshake message 0x{bytes[0]:X2}");
        }

        // The version is ignored, as the specification asks.
        if (bytes.Length < HeaderLength)
        {
            return false;
        }

        var size = BinaryPrimitives.ReadUInt16BigEndian(bytes[3..]);
        if (size == 0 && type == HandshakeType.InProgress)
        {
            throw new WireFormatException("a token of the handshake is empty");
        }

        if (bytes.Length - HeaderLength < size)
        {
            return false;
        }

        payload = bytes.Slice(HeaderLength, size);
        length = HeaderLength + size;
        return true;
    }

    /// <summary>Writes a frame that holds <paramref name="data"/>, which the security package protected.</summary>
    public static void WriteData(IBufferWriter<byte> writer, ReadOnlySpan<byte> data)
    {
        ArgumentNullException.ThrowIfNull(writer);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(data.Length, MaxData, nameof(data));
        BinaryPrimitives.WriteInt32LittleEndian(writer.GetSpan(sizeof(int)), data.Length);
        writer.Advance(sizeof(int));
        writer.Write(data);
    }

    /// <summary>
    /// Reads the protected data at the start of <paramref name="bytes"/>, whose frame has <paramref name="length"/> bytes.
    /// False when more bytes are needed.
    /// </summary>
    public static bool TryReadData(ReadOnlySpan<byte> bytes, out ReadOnlySpan<byte> data, out int length)
    {
        data = default;
        length = 0;
        if (bytes.Length < sizeof(int))
        {
            return false;
        }

        var size = BinaryPrimitives.ReadUInt32LittleEndian(bytes);
        if (size > MaxData)
        {
            throw new WireFormatException($"protected data of {size} bytes");
        }

        if (bytes.Length - sizeof(int) < size)
        {
            return false;
        }

        data = bytes.Slice(sizeof(int), (int)size);
        length = sizeof(int) + (int)size;
        return true;
    }
}
