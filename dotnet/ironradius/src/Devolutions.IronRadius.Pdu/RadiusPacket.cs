using System.Buffers.Binary;

namespace Devolutions.IronRadius.Pdu;

/// <summary>The kind of a packet.</summary>
public enum RadiusCode : byte
{
    AccessRequest = 1,
    AccessAccept = 2,
    AccessReject = 3,
    AccountingRequest = 4,
    AccountingResponse = 5,
    AccessChallenge = 11,
    StatusServer = 12,
}

/// <summary>The names of <see cref="RadiusCode"/>.</summary>
public static class RadiusCodes
{
    /// <summary>As in the RFCs, such as <c>Access-Accept</c>.</summary>
    public static string GetName(this RadiusCode code) => code switch
    {
        RadiusCode.AccessRequest => "Access-Request",
        RadiusCode.AccessAccept => "Access-Accept",
        RadiusCode.AccessReject => "Access-Reject",
        RadiusCode.AccountingRequest => "Accounting-Request",
        RadiusCode.AccountingResponse => "Accounting-Response",
        RadiusCode.AccessChallenge => "Access-Challenge",
        RadiusCode.StatusServer => "Status-Server",
        _ => $"packet of code {(byte)code}",
    };
}

/// <summary>The bytes of a packet, taken apart and not checked.</summary>
public sealed class RadiusPacket
{
    /// <summary>The code, the identifier, the length and the authenticator.</summary>
    public const int HeaderLength = 20;

    /// <summary>The longest packet (RFC 2865 section 3).</summary>
    public const int MaxLength = 4096;

    public required RadiusCode Code { get; init; }

    public required byte Identifier { get; init; }

    /// <summary>16 bytes.</summary>
    public required byte[] Authenticator { get; set; }

    public required List<RadiusAttribute> Attributes { get; init; }

    /// <summary>
    /// The length of the packet that starts with <paramref name="start"/>, of four bytes at least: TCP and TLS carry packets
    /// one after the other.
    /// </summary>
    public static int ReadLength(ReadOnlySpan<byte> start)
    {
        if (start.Length < 4)
        {
            throw RadiusException.Malformed("packet", $"cut off at {start.Length} bytes");
        }

        int length = BinaryPrimitives.ReadUInt16BigEndian(start[2..]);
        return length is >= HeaderLength and <= MaxLength
            ? length
            : throw RadiusException.Malformed("packet", $"a length of {length}");
    }

    /// <summary>Bytes after the packet are padding, and ignored.</summary>
    public static RadiusPacket Decode(ReadOnlySpan<byte> bytes)
    {
        var length = ReadLength(bytes);
        if (length > bytes.Length)
        {
            throw RadiusException.Malformed("packet", $"cut off at {bytes.Length} bytes");
        }

        var attributes = new List<RadiusAttribute>();
        var rest = bytes[HeaderLength..length];
        while (rest.Length >= 2)
        {
            var kind = new AttributeKind(rest[0]);
            var size = rest[1];
            if (size < 2 || size > rest.Length)
            {
                throw RadiusException.Malformed(
                    "attribute", $"{kind} has a length of {size}, and {rest.Length} bytes are left");
            }

            attributes.Add(new RadiusAttribute(kind, rest[2..size]));
            rest = rest[size..];
        }

        if (!rest.IsEmpty)
        {
            throw RadiusException.Malformed("packet", "a byte after the attributes");
        }

        return new RadiusPacket
        {
            Code = (RadiusCode)bytes[0],
            Identifier = bytes[1],
            Authenticator = bytes[4..HeaderLength].ToArray(),
            Attributes = attributes,
        };
    }

    /// <exception cref="ArgumentException">It is too long for one packet.</exception>
    public byte[] Encode()
    {
        var length = HeaderLength + Attributes.Sum(attribute => attribute.Value.Length + 2);
        if (length > MaxLength)
        {
            throw new ArgumentException($"a packet of {length} bytes is longer than {MaxLength}");
        }

        var bytes = new byte[length];
        bytes[0] = (byte)Code;
        bytes[1] = Identifier;
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(2), (ushort)length);
        Authenticator.CopyTo(bytes, 4);
        var offset = HeaderLength;
        foreach (var attribute in Attributes)
        {
            bytes[offset] = attribute.Kind.Value;
            bytes[offset + 1] = (byte)(attribute.Value.Length + 2);
            attribute.Value.CopyTo(bytes.AsSpan(offset + 2));
            offset += attribute.Value.Length + 2;
        }

        return bytes;
    }

    /// <summary>The same packet with another authenticator.</summary>
    internal RadiusPacket With(byte[] authenticator) => new()
    {
        Code = Code,
        Identifier = Identifier,
        Authenticator = authenticator,
        Attributes = Attributes,
    };
}
