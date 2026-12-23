using System.Diagnostics.CodeAnalysis;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Ndr;

namespace Devolutions.IronMsrpc.Interfaces.DnsServer;

/// <summary>
/// A name or another string of the protocol, in UTF-8 as far as the server keeps to it. A <see cref="string"/>
/// converts to it.
/// </summary>
/// <remarks>
/// It holds the bytes as they came: a record can only be deleted with the bytes that were read, and a DNS label may
/// have any byte. <see cref="ToString"/> replaces what is not UTF-8. Two of them are equal when their bytes are;
/// <see cref="NameComparer"/> compares as DNS does.
/// </remarks>
public sealed class DnsText : IEquatable<DnsText>
{
    /// <summary><c>[string] char*</c>: the terminator is added when encoding and removed when decoding.</summary>
    internal static readonly NdrType<DnsText> Ndr = new TextType();

    /// <summary>It refuses half a surrogate pair, which would become another name.</summary>
    private static readonly UTF8Encoding Utf8 = new(false, throwOnInvalidBytes: true);

    private readonly byte[] _bytes;

    /// <summary>A copy of these bytes.</summary>
    public DnsText(ReadOnlySpan<byte> bytes) => _bytes = bytes.ToArray();

    /// <summary>The text in UTF-8.</summary>
    public DnsText(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        _bytes = Utf8.GetBytes(text);
    }

    private DnsText(byte[] bytes, bool _) => _bytes = bytes;

    public static DnsText Empty { get; } = new([], true);

    /// <summary>Compares names as DNS does: without the case of ASCII letters.</summary>
    public static IEqualityComparer<DnsText> NameComparer { get; } = new IgnoreCaseComparer();

    public ReadOnlySpan<byte> Span => _bytes;

    /// <summary>The number of bytes.</summary>
    public int Length => _bytes.Length;

    public bool IsEmpty => _bytes.Length == 0;

    /// <summary>Whether it is the root of a zone in the calls for records: empty, or <c>@</c>.</summary>
    public bool IsZoneRoot => IsEmpty || Span.SequenceEqual("@"u8);

    /// <summary>Whether it ends with the dot that makes a name absolute, and not with an escaped one.</summary>
    public bool IsAbsolute
    {
        get
        {
            if (IsEmpty || Span[^1] != (byte)'.')
            {
                return false;
            }

            var rest = Span[..^1];
            return (rest.Length - (rest.LastIndexOfAnyExcept((byte)'\\') + 1)) % 2 == 0;
        }
    }

    internal static DnsText ZoneRoot { get; } = new("@");

    [return: NotNullIfNotNull(nameof(text))]
    public static implicit operator DnsText?(string? text) => text is null ? null : new(text);

    public static bool operator ==(DnsText? left, DnsText? right) => left is null ? right is null : left.Equals(right);

    public static bool operator !=(DnsText? left, DnsText? right) => !(left == right);

    /// <summary>Whether the names are the same, as DNS compares them.</summary>
    public bool IsSameName(DnsText other) => NameComparer.Equals(this, other);

    /// <summary>
    /// This name below <paramref name="parent"/>, or alone when the parent is the root of the zone.
    /// </summary>
    public DnsText Below(DnsText parent)
    {
        ArgumentNullException.ThrowIfNull(parent);
        return parent.IsZoneRoot ? this : new([.. _bytes, (byte)'.', .. parent._bytes], true);
    }

    /// <summary>The absolute name of this node of <paramref name="zone"/>: an absolute name stays as it is.</summary>
    public DnsText ToAbsolute(DnsText zone)
    {
        ArgumentNullException.ThrowIfNull(zone);
        if (IsAbsolute)
        {
            return this;
        }

        var name = IsZoneRoot ? zone : Below(zone);
        return name.IsAbsolute ? name : new([.. name._bytes, (byte)'.'], true);
    }

    public byte[] ToArray() => [.. _bytes];

    public bool Equals(DnsText? other) => other is not null && Span.SequenceEqual(other.Span);

    public override bool Equals(object? obj) => Equals(obj as DnsText);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.AddBytes(_bytes);
        return hash.ToHashCode();
    }

    /// <summary>The text, with a replacement character for what is not UTF-8.</summary>
    public override string ToString() => Encoding.UTF8.GetString(_bytes);

    private sealed class IgnoreCaseComparer : IEqualityComparer<DnsText>
    {
        public bool Equals(DnsText? x, DnsText? y)
        {
            if (x is null || y is null || x.Length != y.Length)
            {
                return x is null && y is null;
            }

            for (var i = 0; i < x._bytes.Length; i++)
            {
                if (ToLower(x._bytes[i]) != ToLower(y._bytes[i]))
                {
                    return false;
                }
            }

            return true;
        }

        public int GetHashCode(DnsText obj)
        {
            var hash = new HashCode();
            foreach (var value in obj._bytes)
            {
                hash.Add(ToLower(value));
            }

            return hash.ToHashCode();
        }

        private static byte ToLower(byte value) =>
            value is >= (byte)'A' and <= (byte)'Z' ? (byte)(value | 0x20) : value;
    }

    private sealed class TextType : NdrType<DnsText>
    {
        public override bool IsConformant => true;

        public override int Alignment(NdrSyntax syntax) => syntax.PointerSize();

        public override void EncodeConformance(NdrEncoder encoder, DnsText value) =>
            encoder.WriteCount(value.Length + 1L);

        public override void EncodeInline(NdrEncoder encoder, DnsText value)
        {
            if (value.Span.Contains((byte)0))
            {
                throw new ArgumentException("a zero byte would end the string for the server", nameof(value));
            }

            encoder.WriteCount(0);
            encoder.WriteCount(value.Length + 1L);
            encoder.WriteBytes(value.Span);
            encoder.WriteByte(0);
        }

        public override void DecodeConformance(NdrDecoder decoder) => decoder.PushConformance(decoder.ReadCount());

        public override DnsText DecodeInline(NdrDecoder decoder)
        {
            var maximum = decoder.PopConformance();
            var offset = decoder.ReadCount();
            var count = decoder.ReadCount();
            if (offset > maximum || count > maximum - offset)
            {
                throw new WireFormatException(
                    $"NDR offset {offset} + {count} characters exceed the maximum count {maximum}");
            }

            var bytes = decoder.ReadBytes(count);
            var end = bytes.IndexOf((byte)0);
            return new DnsText(end < 0 ? bytes : bytes[..end]);
        }
    }
}
