using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Unicode;

namespace Devolutions.IronRadius.Pdu;

/// <summary>An attribute of a packet: a kind, and up to 253 bytes whose meaning depends on it.</summary>
public sealed class RadiusAttribute : IEquatable<RadiusAttribute>
{
    /// <summary>The enterprise number of Microsoft, for <see cref="ForVendor"/>.</summary>
    public const uint Microsoft = 311;

    internal const int MaxValueLength = 253;

    private readonly byte[] _value;

    /// <summary>Copies the bytes.</summary>
    public RadiusAttribute(AttributeKind kind, ReadOnlySpan<byte> value)
    {
        if (value.Length > MaxValueLength)
        {
            throw new ArgumentException($"{kind} of {value.Length} bytes is longer than {MaxValueLength}", nameof(value));
        }

        Kind = kind;
        _value = value.ToArray();
    }

    /// <summary>The text in UTF-8.</summary>
    public RadiusAttribute(AttributeKind kind, string value)
        : this(kind, Encoding.UTF8.GetBytes(value))
    {
    }

    /// <summary>A number, or one of a list, such as <see cref="AttributeKind.NasPort"/>.</summary>
    public RadiusAttribute(AttributeKind kind, uint value)
    {
        Kind = kind;
        _value = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(_value, value);
    }

    public AttributeKind Kind { get; }

    public ReadOnlySpan<byte> Value => _value;

    /// <summary><c>NAS-IP-Address</c>, or <c>NAS-IPv6-Address</c>.</summary>
    public static RadiusAttribute NasIp(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        var bytes = address.GetAddressBytes();
        return new(bytes.Length == 4 ? AttributeKind.NasIpAddress : AttributeKind.NasIpv6Address, bytes);
    }

    /// <summary>One attribute of a vendor, in a <c>Vendor-Specific</c> of its own.</summary>
    public static RadiusAttribute ForVendor(uint vendor, byte kind, ReadOnlySpan<byte> value)
    {
        const int Max = MaxValueLength - 6;
        if (value.Length > Max)
        {
            throw new ArgumentException($"a vendor attribute of {value.Length} bytes is longer than {Max}", nameof(value));
        }

        var bytes = new byte[value.Length + 6];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, vendor);
        bytes[4] = kind;
        bytes[5] = (byte)(value.Length + 2);
        value.CopyTo(bytes.AsSpan(6));
        return new RadiusAttribute(AttributeKind.VendorSpecific, bytes);
    }

    /// <summary>
    /// The attributes in a <c>Vendor-Specific</c>, when it has the usual form: a kind, a length and a value for each. Null for
    /// other attributes, and for vendors with a form of their own.
    /// </summary>
    public IReadOnlyList<VendorAttribute>? VendorAttributes()
    {
        if (Kind != AttributeKind.VendorSpecific || _value.Length < 6)
        {
            return null;
        }

        var vendor = BinaryPrimitives.ReadUInt32BigEndian(_value);
        var attributes = new List<VendorAttribute>();
        ReadOnlySpan<byte> rest = _value.AsSpan(4);
        while (rest.Length >= 2)
        {
            var length = rest[1];
            if (length < 2 || length > rest.Length)
            {
                return null;
            }

            attributes.Add(new VendorAttribute(vendor, rest[0], rest[2..length].ToArray()));
            rest = rest[length..];
        }

        return rest.IsEmpty ? attributes : null;
    }

    public bool Equals(RadiusAttribute? other) => other is not null && Kind == other.Kind && Value.SequenceEqual(other.Value);

    public override bool Equals(object? obj) => Equals(obj as RadiusAttribute);

    public override int GetHashCode()
    {
        var hash = default(HashCode);
        hash.Add(Kind);
        hash.AddBytes(_value);
        return hash.ToHashCode();
    }

    /// <summary>
    /// The name and the value. Text comes from the network: what could change a log or a terminal is escaped in it.
    /// </summary>
    public override string ToString()
    {
        if (Kind == AttributeKind.UserPassword)
        {
            return $"{Kind}=***";
        }

        return Kind.IsText && Utf8.IsValid(_value)
            ? $"{Kind}=\"{Escape(Encoding.UTF8.GetString(_value))}\""
            : $"{Kind}=0x{Convert.ToHexString(_value).ToLowerInvariant()}";
    }

    private static string Escape(string text)
    {
        var builder = new StringBuilder();
        foreach (var rune in text.EnumerateRunes())
        {
            _ = rune.Value switch
            {
                '"' or '\\' => builder.Append('\\').Append(rune),
                '\n' => builder.Append("\\n"),
                '\r' => builder.Append("\\r"),
                '\t' => builder.Append("\\t"),
                _ when Rune.GetUnicodeCategory(rune) is UnicodeCategory.Control or UnicodeCategory.Format
                    or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator =>
                    builder.Append(CultureInfo.InvariantCulture, $"\\u{{{rune.Value:x}}}"),
                _ => builder.Append(rune),
            };
        }

        return builder.ToString();
    }
}

/// <summary>An attribute inside of a <c>Vendor-Specific</c>.</summary>
public readonly record struct VendorAttribute(uint Vendor, byte Kind, ReadOnlyMemory<byte> Value);

/// <summary>Finds attributes in a list.</summary>
public static class RadiusAttributes
{
    /// <summary>The first attribute of this kind.</summary>
    public static RadiusAttribute? Find(this IEnumerable<RadiusAttribute> attributes, AttributeKind kind) =>
        attributes.FirstOrDefault(attribute => attribute.Kind == kind);

    /// <summary>
    /// The text of all attributes of this kind, one after the other: a long <c>Reply-Message</c> comes in several. Bytes that
    /// are not UTF-8 are replaced.
    /// </summary>
    public static string? Text(this IEnumerable<RadiusAttribute> attributes, AttributeKind kind) =>
        attributes.Joined(kind) is { } bytes ? Encoding.UTF8.GetString(bytes) : null;

    /// <summary>The number in the first attribute of this kind, when it has four bytes.</summary>
    public static uint? UInt32(this IEnumerable<RadiusAttribute> attributes, AttributeKind kind) =>
        attributes.Find(kind) is { Value.Length: 4 } attribute
            ? BinaryPrimitives.ReadUInt32BigEndian(attribute.Value)
            : null;

    /// <summary>The address in the first attribute of this kind, when it has four or sixteen bytes.</summary>
    public static IPAddress? Address(this IEnumerable<RadiusAttribute> attributes, AttributeKind kind) =>
        attributes.Find(kind) is { Value.Length: 4 or 16 } attribute ? new IPAddress(attribute.Value) : null;

    /// <summary>
    /// The EAP message in the attributes, which this library passes through: it implements none of the methods of EAP.
    /// </summary>
    public static byte[]? EapMessage(this IEnumerable<RadiusAttribute> attributes) =>
        attributes.Joined(AttributeKind.EapMessage);

    /// <summary>An EAP message in as many <c>EAP-Message</c> attributes as it takes (RFC 3579 section 3.1).</summary>
    public static IEnumerable<RadiusAttribute> SplitEap(ReadOnlyMemory<byte> message)
    {
        for (var rest = message; !rest.IsEmpty; rest = rest[Math.Min(rest.Length, RadiusAttribute.MaxValueLength)..])
        {
            var length = Math.Min(rest.Length, RadiusAttribute.MaxValueLength);
            yield return new RadiusAttribute(AttributeKind.EapMessage, rest.Span[..length]);
        }
    }

    /// <summary>The first attribute of Microsoft's of this kind.</summary>
    internal static byte[]? FindMicrosoft(this IEnumerable<RadiusAttribute> attributes, byte kind)
    {
        foreach (var attribute in attributes)
        {
            foreach (var inner in attribute.VendorAttributes() ?? [])
            {
                if (inner.Vendor == RadiusAttribute.Microsoft && inner.Kind == kind)
                {
                    return inner.Value.ToArray();
                }
            }
        }

        return null;
    }

    private static byte[]? Joined(this IEnumerable<RadiusAttribute> attributes, AttributeKind kind)
    {
        var values = attributes.Where(attribute => attribute.Kind == kind).ToList();
        return values.Count == 0 ? null : [.. values.SelectMany(attribute => attribute.Value.ToArray())];
    }
}
