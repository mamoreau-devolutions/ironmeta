using System.Buffers.Binary;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSsh.Pdu;

/// <summary>
/// An <c>mpint</c> (RFC 4251 section 5): a two's complement, big-endian integer of any size, kept in its minimal form.
/// It does no arithmetic. Never printed: it may be a secret.
/// </summary>
public sealed class Mpint : IEquatable<Mpint>
{
    public static readonly Mpint Zero = new([]);

    private readonly byte[] _bytes;

    private Mpint(byte[] bytes) => _bytes = bytes;

    /// <summary>The minimal two's complement big-endian bytes, as on the wire.</summary>
    public ReadOnlySpan<byte> TwosComplement => _bytes;

    public bool IsZero => _bytes.Length == 0;

    public bool IsNegative => !IsZero && (_bytes[0] & 0x80) != 0;

    /// <summary>Builds a non-negative integer from unsigned big-endian bytes, leading zeros allowed.</summary>
    public static Mpint FromUnsigned(ReadOnlySpan<byte> bytes)
    {
        var start = bytes.IndexOfAnyExcept((byte)0);
        if (start < 0)
        {
            return Zero;
        }

        var magnitude = bytes[start..];
        var sign = (magnitude[0] & 0x80) != 0 ? 1 : 0;
        var result = new byte[sign + magnitude.Length];
        magnitude.CopyTo(result.AsSpan(sign));
        return new Mpint(result);
    }

    /// <summary>Builds an integer from two's complement big-endian bytes, dropping redundant sign bytes.</summary>
    public static Mpint FromTwosComplement(ReadOnlySpan<byte> bytes) => new(bytes[MinimalStart(bytes)..].ToArray());

    public static Mpint FromInt64(long value)
    {
        Span<byte> bytes = stackalloc byte[sizeof(long)];
        BinaryPrimitives.WriteInt64BigEndian(bytes, value);
        return FromTwosComplement(bytes);
    }

    /// <summary>
    /// Parses the content of an <c>mpint</c>, the bytes after its length, rejecting redundant leading bytes as the RFC
    /// requires.
    /// </summary>
    public static Mpint Parse(ReadOnlySpan<byte> bytes)
    {
        if (MinimalStart(bytes) != 0)
        {
            throw new WireFormatException("mpint with an unnecessary leading byte");
        }

        return new Mpint(bytes.ToArray());
    }

    /// <summary>The magnitude as unsigned big-endian bytes without leading zeros; false when negative.</summary>
    public bool TryGetUnsigned(out ReadOnlySpan<byte> magnitude)
    {
        magnitude = IsNegative ? default : _bytes.AsSpan(!IsZero && _bytes[0] == 0 ? 1 : 0);
        return !IsNegative;
    }

    public bool Equals(Mpint? other) => other is not null && _bytes.AsSpan().SequenceEqual(other._bytes);

    public override bool Equals(object? obj) => Equals(obj as Mpint);

    public override int GetHashCode()
    {
        var hash = default(HashCode);
        hash.AddBytes(_bytes);
        return hash.ToHashCode();
    }

    private static int MinimalStart(ReadOnlySpan<byte> bytes)
    {
        var start = 0;
        while (start + 1 < bytes.Length
            && ((bytes[start] == 0x00 && (bytes[start + 1] & 0x80) == 0)
                || (bytes[start] == 0xff && (bytes[start + 1] & 0x80) != 0)))
        {
            start++;
        }

        return bytes[start..] is [0] ? bytes.Length : start;
    }
}
