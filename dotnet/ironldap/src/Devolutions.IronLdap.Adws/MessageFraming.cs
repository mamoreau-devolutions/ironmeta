using System.Buffers;
using System.Text;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronLdap.Adws;

/// <summary>The types of the records of the .NET message framing protocol (MC-NMF 2.2.1).</summary>
public enum FramingRecordType : byte
{
    Version = 0x00,
    Mode = 0x01,

    /// <summary>The URI that the messages are for.</summary>
    Via = 0x02,
    KnownEncoding = 0x03,
    ExtensibleEncoding = 0x04,

    /// <summary>A whole message.</summary>
    SizedEnvelope = 0x06,
    End = 0x07,

    /// <summary>The URI of an error; the sender then closes the connection.</summary>
    Fault = 0x08,
    UpgradeRequest = 0x09,
    UpgradeResponse = 0x0A,
    PreambleAck = 0x0B,
    PreambleEnd = 0x0C,
}

/// <summary>A record: its type and what it has, without its size.</summary>
public readonly record struct FramingRecord(FramingRecordType Type, ReadOnlyMemory<byte> Payload)
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    /// <summary>The value of a record that is text.</summary>
    public string Text
    {
        get
        {
            try
            {
                return StrictUtf8.GetString(Payload.Span);
            }
            catch (DecoderFallbackException e)
            {
                throw new WireFormatException("a record is not UTF-8", e);
            }
        }
    }
}

/// <summary>The records of the .NET message framing protocol (MC-NMF), those of a duplex session.</summary>
public static class MessageFraming
{
    /// <summary>The value of <see cref="FramingRecordType.Mode"/> for messages both ways.</summary>
    public const byte DuplexMode = 2;

    /// <summary>The value of <see cref="FramingRecordType.KnownEncoding"/> for binary XML with the strings of a session.</summary>
    public const byte BinarySessionEncoding = 8;

    /// <summary>What asks for the protection of NTLM or Kerberos.</summary>
    public const string NegotiateUpgrade = "application/negotiate";

    private const int MaxText = 2048;
    private const int MaxSizeLength = 5;

    /// <summary>
    /// The records that open a session with the service at <paramref name="via"/>, up to the request to protect the stream.
    /// </summary>
    public static byte[] Preamble(string via)
    {
        ArgumentException.ThrowIfNullOrEmpty(via);
        var writer = new ArrayBufferWriter<byte>();
        Write(writer, FramingRecordType.Version, [1, 0]);
        Write(writer, FramingRecordType.Mode, [DuplexMode]);
        Write(writer, FramingRecordType.Via, Encoding.UTF8.GetBytes(via));
        Write(writer, FramingRecordType.KnownEncoding, [BinarySessionEncoding]);
        Write(writer, FramingRecordType.UpgradeRequest, Encoding.UTF8.GetBytes(NegotiateUpgrade));
        return writer.WrittenSpan.ToArray();
    }

    /// <summary>Writes a record.</summary>
    public static void Write(IBufferWriter<byte> writer, FramingRecordType type, ReadOnlySpan<byte> payload)
    {
        ArgumentNullException.ThrowIfNull(writer);
        writer.Write<byte>([(byte)type]);
        if (IsSized(type))
        {
            if (payload.IsEmpty)
            {
                throw new ArgumentException("the record is empty", nameof(payload));
            }

            WriteSize(writer, payload.Length);
        }
        else if (payload.Length != FixedLength(type))
        {
            throw new ArgumentException("the record has another length", nameof(payload));
        }

        writer.Write(payload);
    }

    /// <summary>
    /// Reads the record at the start of <paramref name="bytes"/>, whose length, with its type and its size, is
    /// <paramref name="length"/>. False when more bytes are needed.
    /// </summary>
    /// <exception cref="WireFormatException">
    /// It is not valid, or is an envelope of more than <paramref name="maxEnvelope"/> bytes.
    /// </exception>
    public static bool TryRead(ReadOnlySpan<byte> bytes, int maxEnvelope, out FramingRecord record, out int length)
    {
        (record, length) = (default, 0);
        if (bytes.IsEmpty)
        {
            return false;
        }

        var type = (FramingRecordType)bytes[0];
        if (!Enum.IsDefined(type))
        {
            throw new WireFormatException($"unknown record 0x{bytes[0]:X2}");
        }

        var rest = bytes[1..];
        var size = FixedLength(type);
        var sizeLength = 0;
        if (IsSized(type))
        {
            if (!TryReadSize(rest, out size, out sizeLength))
            {
                return false;
            }

            if (size == 0 || size > (type == FramingRecordType.SizedEnvelope ? maxEnvelope : MaxText))
            {
                throw new WireFormatException($"a record {type} of {size} bytes");
            }
        }

        if (rest.Length - sizeLength < size)
        {
            return false;
        }

        record = new(type, rest.Slice(sizeLength, size).ToArray());
        length = 1 + sizeLength + size;
        return true;
    }

    /// <summary>Reads a <c>MultiByteInt31</c>; false when more bytes are needed.</summary>
    internal static bool TryReadSize(ReadOnlySpan<byte> bytes, out int size, out int length)
    {
        ulong value = 0;
        for (length = 0; length < Math.Min(bytes.Length, MaxSizeLength); length++)
        {
            value |= (ulong)(bytes[length] & 0x7F) << (7 * length);
            if (bytes[length] < 0x80)
            {
                length++;
                size = value <= int.MaxValue
                    ? (int)value
                    : throw new WireFormatException("a size has more than 31 bits");
                return true;
            }
        }

        size = 0;
        return length < MaxSizeLength ? false : throw new WireFormatException("a size has more than five bytes");
    }

    private static void WriteSize(IBufferWriter<byte> writer, int size)
    {
        for (; size >= 0x80; size >>= 7)
        {
            writer.Write<byte>([(byte)(size | 0x80)]);
        }

        writer.Write<byte>([(byte)size]);
    }

    private static bool IsSized(FramingRecordType type) => type is FramingRecordType.Via
        or FramingRecordType.ExtensibleEncoding or FramingRecordType.SizedEnvelope or FramingRecordType.Fault
        or FramingRecordType.UpgradeRequest;

    private static int FixedLength(FramingRecordType type) => type switch
    {
        FramingRecordType.Version => 2,
        FramingRecordType.Mode or FramingRecordType.KnownEncoding => 1,
        _ => 0,
    };
}
