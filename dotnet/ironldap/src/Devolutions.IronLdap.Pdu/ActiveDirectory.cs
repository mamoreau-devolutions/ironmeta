using System.Buffers.Binary;
using System.Globalization;
using System.Text;

namespace Devolutions.IronLdap.Pdu;

/// <summary>The binary attribute values of Active Directory: passwords, GUIDs, SIDs and security descriptors.</summary>
public static partial class ActiveDirectory
{
    /// <summary>
    /// The attribute that holds a password, written as the quoted password in UTF-16LE (MS-ADTS 3.1.1.3.1.5.1). Domain
    /// controllers accept the write only over an encrypted connection (TLS, or a SASL layer with confidentiality).
    /// </summary>
    public const string UnicodePwd = "unicodePwd";

    internal static readonly UnicodeEncoding StrictUtf16 =
        new(bigEndian: false, byteOrderMark: false, throwOnInvalidBytes: true);

    private const ushort DaclPresent = 0x0004;
    private const ushort SaclPresent = 0x0010;
    private const ushort SelfRelative = 0x8000;
    private const int DescriptorHeader = 20;

    /// <summary>Encodes a password as a <c>unicodePwd</c> value: between double quotes, in UTF-16LE.</summary>
    public static byte[] EncodeUnicodePwd(string password)
    {
        ArgumentNullException.ThrowIfNull(password);

        // Built in place: a quoted copy as a string could not be cleared.
        var value = new byte[StrictUtf16.GetByteCount(password) + 4];
        value[0] = (byte)'"';
        StrictUtf16.GetBytes(password, value.AsSpan(2));
        value[^2] = (byte)'"';
        return value;
    }

    /// <summary>Decodes a <c>unicodePwd</c> value; null unless it is quoted UTF-16LE.</summary>
    public static string? DecodeUnicodePwd(ReadOnlySpan<byte> value) =>
        value.Length >= 4 && value.StartsWith("\"\0"u8) && value.EndsWith("\"\0"u8) ? DecodeUtf16(value[2..^2]) : null;

    /// <summary>
    /// The dashed string of an <c>objectGUID</c> value, such as <c>bdbfd4b3-453c-42ee-98e2-7b4a698a61b8</c>; null
    /// unless it has 16 bytes.
    /// </summary>
    public static string? GuidString(ReadOnlySpan<byte> guid) => guid.Length == 16 ? new Guid(guid).ToString() : null;

    /// <summary>
    /// The SDDL string of an <c>objectSid</c> value (MS-DTYP 2.4.2.1), such as <c>S-1-5-21-…-500</c>; null when the
    /// bytes are not a SID.
    /// </summary>
    public static string? SidString(ReadOnlySpan<byte> sid)
    {
        if (sid.Length < 8 || sid.Length != 8 + (4 * sid[1]))
        {
            return null;
        }

        ulong authority = 0;
        foreach (var octet in sid[2..8])
        {
            authority = (authority << 8) | octet;
        }

        var text = new StringBuilder();
        var culture = CultureInfo.InvariantCulture;
        text.Append(culture, $"S-{sid[0]}-");
        _ = authority <= uint.MaxValue ? text.Append(authority) : text.Append(culture, $"0x{authority:X12}");
        for (var rest = sid[8..]; !rest.IsEmpty; rest = rest[4..])
        {
            text.Append('-').Append(BinaryPrimitives.ReadUInt32LittleEndian(rest));
        }

        return text.ToString();
    }

    /// <summary>The bytes of a SID from its string form: the inverse of <see cref="SidString"/>. Null when it is not
    /// one.
    /// </summary>
    public static byte[]? SidFromString(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var parts = text.Split('-');
        var culture = CultureInfo.InvariantCulture;

        // S, the revision, the authority and 1 to 15 sub-authorities.
        if (parts.Length is < 4 or > 18
            || parts[0] is not ("S" or "s")
            || !Digits.TryParse(parts[1], byte.MaxValue, out var revision))
        {
            return null;
        }

        var isHex = parts[2].StartsWith("0x", StringComparison.OrdinalIgnoreCase);
        if (parts[2].EndsWith('\0')
            || !ulong.TryParse(
                isHex ? parts[2].AsSpan(2) : parts[2],
                isHex ? NumberStyles.AllowHexSpecifier : NumberStyles.None,
                culture,
                out var authority)
            || authority >= 1UL << 48)
        {
            return null;
        }

        var sid = new byte[8 + (4 * (parts.Length - 3))];
        BinaryPrimitives.WriteUInt64BigEndian(sid, authority);
        sid[0] = (byte)revision;
        sid[1] = (byte)(parts.Length - 3);
        for (var i = 3; i < parts.Length; i++)
        {
            if (!Digits.TryParse(parts[i], uint.MaxValue, out var subAuthority))
            {
                return null;
            }

            BinaryPrimitives.WriteUInt32LittleEndian(sid.AsSpan(8 + (4 * (i - 3))), subAuthority);
        }

        return sid;
    }

    /// <summary>
    /// The extended form of a DN that <see cref="ExtendedDn"/> asks for, <c>&lt;GUID=…&gt;;&lt;SID=…&gt;;dn</c>: each
    /// part present when the object has the attribute (<c>objectGUID</c>, <c>objectSid</c>).
    /// </summary>
    public static string FormatExtendedDn(ExtendedDnFormat format, byte[]? guid, byte[]? sid, string dn)
    {
        var isString = format == ExtendedDnFormat.String;
        var text = new StringBuilder();
        if (guid is not null && (isString ? GuidString(guid) : Hex(guid)) is { } guidText)
        {
            text.Append("<GUID=").Append(guidText).Append(">;");
        }

        if (sid is not null && (isString ? SidString(sid) : Hex(sid)) is { } sidText)
        {
            text.Append("<SID=").Append(sidText).Append(">;");
        }

        return text.Append(dn).ToString();
    }

    /// <summary>
    /// The parts of a self-relative <c>SECURITY_DESCRIPTOR</c> (MS-DTYP 2.4.6) that <paramref name="flags"/> names, as
    /// a domain controller returns <c>nTSecurityDescriptor</c> under <see cref="SdFlags"/>: the offsets of the other
    /// parts are 0, and the present bits of a dropped ACL are cleared. No flags means all four parts. Null when the
    /// descriptor is malformed.
    /// </summary>
    public static byte[]? FilterSecurityDescriptor(ReadOnlySpan<byte> descriptor, SecurityInformation flags)
    {
        if (flags == SecurityInformation.None)
        {
            flags = SecurityInformation.All;
        }

        if (descriptor.Length < DescriptorHeader)
        {
            return null;
        }

        var control = BinaryPrimitives.ReadUInt16LittleEndian(descriptor[2..]);
        var output = new List<byte>(descriptor.Length);
        output.AddRange(descriptor[..DescriptorHeader]);
        Span<uint> offsets = stackalloc uint[4];

        // The owner, group, SACL and DACL, in the order of their offsets from byte 4 of the header.
        ReadOnlySpan<SecurityInformation> parts =
            [SecurityInformation.Owner, SecurityInformation.Group, SecurityInformation.Sacl, SecurityInformation.Dacl];
        for (var i = 0; i < parts.Length; i++)
        {
            if (!flags.HasFlag(parts[i]))
            {
                control &= parts[i] switch
                {
                    SecurityInformation.Sacl => unchecked((ushort)~SaclPresent),
                    SecurityInformation.Dacl => unchecked((ushort)~DaclPresent),
                    _ => ushort.MaxValue,
                };
                continue;
            }

            // An offset of 0 is absent, or with the present bit a NULL DACL (MS-DTYP 2.4.6), which stays as it is.
            if (!TryGetPart(descriptor, i, out var part))
            {
                return null;
            }

            if (!part.IsEmpty)
            {
                offsets[i] = (uint)output.Count;
                output.AddRange(part);
            }
        }

        return Finish(output, control, offsets);
    }

    /// <summary>
    /// A self-relative security descriptor with <paramref name="owner"/> (the bytes of a SID) as its owner: the other
    /// parts of <paramref name="descriptor"/> are kept; with no descriptor, one with only the owner. What
    /// <see cref="SetOwner"/> asks of an add. Null when the descriptor is malformed.
    /// </summary>
    public static byte[]? SecurityDescriptorWithOwner(byte[]? descriptor, ReadOnlySpan<byte> owner)
    {
        var output = new List<byte>(DescriptorHeader + owner.Length);
        output.AddRange(new byte[DescriptorHeader]);
        output[0] = 1;
        output.AddRange(owner);
        Span<uint> offsets = [DescriptorHeader, 0, 0, 0];
        var control = SelfRelative;
        if (descriptor is not null)
        {
            if (descriptor.Length < DescriptorHeader)
            {
                return null;
            }

            output[0] = descriptor[0];
            control |= BinaryPrimitives.ReadUInt16LittleEndian(descriptor.AsSpan(2));
            for (var i = 1; i < 4; i++)
            {
                if (!TryGetPart(descriptor, i, out var part))
                {
                    return null;
                }

                if (!part.IsEmpty)
                {
                    offsets[i] = (uint)output.Count;
                    output.AddRange(part);
                }
            }
        }

        return Finish(output, control, offsets);
    }

    /// <summary>The length a SID says it has at <paramref name="offset"/>; null when it does not fit.</summary>
    internal static int? SidLength(ReadOnlySpan<byte> bytes, long offset)
    {
        if (offset < 0 || offset > bytes.Length - 8)
        {
            return null;
        }

        var length = 8 + (4 * bytes[(int)offset + 1]);
        return length <= bytes.Length - offset ? length : null;
    }

    internal static string? DecodeUtf16(ReadOnlySpan<byte> bytes)
    {
        try
        {
            return StrictUtf16.GetString(bytes);
        }
        catch (DecoderFallbackException)
        {
            return null;
        }
    }

    /// <summary>
    /// The owner (0), group (1), SACL (2) or DACL (3) of a descriptor, empty when its offset is 0; false when it does
    /// not fit.
    /// </summary>
    private static bool TryGetPart(ReadOnlySpan<byte> descriptor, int index, out ReadOnlySpan<byte> part)
    {
        part = default;
        var offset = (long)BinaryPrimitives.ReadUInt32LittleEndian(descriptor[(4 + (4 * index))..]);
        if (offset == 0)
        {
            return true;
        }

        int length;
        if (index < 2)
        {
            if (SidLength(descriptor, offset) is not { } sidLength)
            {
                return false;
            }

            length = sidLength;
        }
        else
        {
            // An ACL is at least its 8-byte header (MS-DTYP 2.4.5).
            if (offset > descriptor.Length - 8)
            {
                return false;
            }

            length = BinaryPrimitives.ReadUInt16LittleEndian(descriptor[((int)offset + 2)..]);
            if (length < 8 || length > descriptor.Length - offset)
            {
                return false;
            }
        }

        part = descriptor.Slice((int)offset, length);
        return true;
    }

    private static byte[] Finish(List<byte> output, ushort control, ReadOnlySpan<uint> offsets)
    {
        var descriptor = output.ToArray();
        BinaryPrimitives.WriteUInt16LittleEndian(descriptor.AsSpan(2), control);
        for (var i = 0; i < offsets.Length; i++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(descriptor.AsSpan(4 + (4 * i)), offsets[i]);
        }

        return descriptor;
    }

    private static string Hex(ReadOnlySpan<byte> bytes) => Convert.ToHexString(bytes).ToLowerInvariant();
}
