using System.Globalization;
using System.Numerics;
using System.Text;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronLdap.Pdu;

/// <summary>The class of a BER tag; the values are the two high bits of the identifier octet.</summary>
public enum BerTagClass : byte
{
    Universal = 0x00,
    Application = 0x40,
    ContextSpecific = 0x80,
    Private = 0xC0,
}

/// <summary>A BER identifier: class, primitive or constructed, and tag number.</summary>
public readonly record struct BerTag(BerTagClass Class, bool IsConstructed, uint Number)
{
    public static BerTag Boolean => Universal(1, false);

    public static BerTag Integer => Universal(2, false);

    public static BerTag OctetString => Universal(4, false);

    public static BerTag Null => Universal(5, false);

    public static BerTag Enumerated => Universal(10, false);

    public static BerTag Sequence => Universal(16, true);

    public static BerTag Set => Universal(17, true);

    public static BerTag Universal(uint number, bool constructed) => new(BerTagClass.Universal, constructed, number);

    /// <summary><c>[APPLICATION n]</c>.</summary>
    public static BerTag Application(uint number, bool constructed) =>
        new(BerTagClass.Application, constructed, number);

    /// <summary><c>[n]</c>, a context-specific tag.</summary>
    public static BerTag Context(uint number, bool constructed) =>
        new(BerTagClass.ContextSpecific, constructed, number);

    /// <summary>The number of bytes of the encoded identifier.</summary>
    public int EncodedLength => Number < 31 ? 1 : 1 + ((32 - BitOperations.LeadingZeroCount(Number) + 6) / 7);

    public override string ToString()
    {
        var kind = IsConstructed ? "constructed" : "primitive";
        return Class switch
        {
            BerTagClass.Universal => $"[UNIVERSAL {Number}] ({kind})",
            BerTagClass.Application => $"[APPLICATION {Number}] ({kind})",
            BerTagClass.ContextSpecific => $"[{Number}] ({kind})",
            _ => $"[PRIVATE {Number}] ({kind})",
        };
    }
}

/// <summary>
/// Reads BER (X.690) restricted as RFC 4511 section 5.1 requires:
/// <list type="bullet">
/// <item>only the definite form of length: the indefinite form (<c>0x80</c>) is refused;</item>
/// <item>long-form lengths need not be minimal (Active Directory writes every length on four bytes);</item>
/// <item><c>OCTET STRING</c>s are primitive only;</item>
/// <item>a <c>BOOLEAN</c> is true for any non-zero octet.</item>
/// </list>
/// <c>System.Formats.Asn1</c> does not fit: its BER accepts indefinite lengths and constructed strings, refuses
/// integers with redundant octets, and does not tell a message not fully received from a malformed one.
/// </summary>
public ref struct BerReader
{
    internal static readonly UTF8Encoding StrictUtf8 = new(false, true);

    private readonly ReadOnlySpan<byte> _buffer;
    private readonly bool _isPartial;

    /// <param name="buffer">The bytes to read.</param>
    /// <param name="isPartial">
    /// Whether more bytes may follow <paramref name="buffer"/>, as on a stream: running out of bytes is then reported
    /// with <see cref="LdapFormatException.IsIncomplete"/>. The contents of an element are never partial.
    /// </param>
    public BerReader(ReadOnlySpan<byte> buffer, bool isPartial = false)
    {
        _buffer = buffer;
        _isPartial = isPartial;
        Position = 0;
    }

    public int Position { get; private set; }

    public readonly int Remaining => _buffer.Length - Position;

    public readonly bool IsEmpty => Remaining == 0;

    /// <summary>Takes every remaining byte.</summary>
    public ReadOnlySpan<byte> ReadRemaining()
    {
        var bytes = _buffer[Position..];
        Position = _buffer.Length;
        return bytes;
    }

    /// <summary>
    /// The total size (identifier, length and contents) of the element at the start of <paramref name="bytes"/>, from
    /// its header alone: a stream reader learns how many bytes to wait for, and can refuse an oversized message before
    /// buffering it. False while the header is incomplete.
    /// </summary>
    public static bool TryGetFrameLength(ReadOnlySpan<byte> bytes, out long length)
    {
        length = 0;
        if (!TryGetHeaderLength(bytes, out var header) || bytes.Length < header)
        {
            return false;
        }

        var reader = new BerReader(bytes, isPartial: true);
        reader.ReadTag();
        var contents = reader.ReadLength();
        if (contents > long.MaxValue - reader.Position)
        {
            throw new LdapFormatException("element length overflows");
        }

        length = reader.Position + contents;
        return true;
    }

    /// <summary>Reads a BER identifier.</summary>
    public BerTag ReadTag()
    {
        var first = ReadByte();
        var tagClass = (BerTagClass)(first & 0xC0);
        var constructed = (first & 0x20) != 0;
        var number = (uint)(first & 0x1F);
        if (number != 0x1F)
        {
            return new BerTag(tagClass, constructed, number);
        }

        number = 0;
        for (var i = 0; ; i++)
        {
            var next = ReadByte();
            if (i == 0 && next == 0x80)
            {
                throw new LdapFormatException("non-minimal high tag number");
            }

            if (number > uint.MaxValue >> 7)
            {
                throw new LdapFormatException("tag number larger than 32 bits");
            }

            number = (number << 7) | (uint)(next & 0x7F);
            if ((next & 0x80) == 0)
            {
                break;
            }
        }

        // X.690 8.1.2.4: the high-tag form only for numbers from 31 on.
        if (number < 0x1F)
        {
            throw new LdapFormatException("high tag form for a low tag number");
        }

        return new BerTag(tagClass, constructed, number);
    }

    /// <summary>The next identifier, without consuming it.</summary>
    public readonly BerTag PeekTag()
    {
        var copy = this;
        return copy.ReadTag();
    }

    /// <summary>
    /// Whether the next element has the identifier <paramref name="tag"/>; false at the end of the input.
    /// </summary>
    public readonly bool NextIs(BerTag tag)
    {
        // Compares the encoded identifier: an incomplete or malformed one is not the tag, and does not throw here.
        Span<byte> expected = stackalloc byte[6];
        var length = BerWriter.EncodeTag(tag, expected);
        return _buffer[Position..].StartsWith(expected[..length]);
    }

    /// <summary>Reads a definite-form BER length.</summary>
    public long ReadLength()
    {
        var first = ReadByte();
        if (first < 0x80)
        {
            return first;
        }

        if (first == 0x80)
        {
            throw new LdapFormatException("indefinite length is not allowed in LDAP");
        }

        if (first == 0xFF)
        {
            throw new LdapFormatException("reserved length octet 0xFF");
        }

        long length = 0;
        foreach (var next in ReadBytes(first & 0x7F))
        {
            if (length > long.MaxValue >> 8)
            {
                throw new LdapFormatException("length larger than the address space");
            }

            length = (length << 8) | next;
        }

        return length;
    }

    /// <summary>Reads any element, returning a reader over its contents.</summary>
    public BerReader ReadElement(out BerTag tag)
    {
        tag = ReadTag();
        return new BerReader(ReadBytes(ReadLength()));
    }

    /// <summary>Reads an element that must have the identifier <paramref name="expected"/>.</summary>
    public BerReader ReadElement(BerTag expected)
    {
        var found = PeekTag();
        if (found != expected)
        {
            throw UnexpectedTag(expected, found);
        }

        return ReadElement(out _);
    }

    /// <summary>Reads an element with the identifier <paramref name="tag"/> if it comes next.</summary>
    public bool TryReadElement(BerTag tag, out BerReader contents)
    {
        if (NextIs(tag))
        {
            contents = ReadElement(tag);
            return true;
        }

        contents = default;
        return false;
    }

    public bool ReadBoolean(BerTag tag)
    {
        var contents = ReadElement(tag).ReadRemaining();
        return contents.Length == 1
            ? contents[0] != 0
            : throw new LdapFormatException($"BOOLEAN with {contents.Length} content bytes instead of 1");
    }

    /// <summary>Reads an <c>INTEGER</c> or <c>ENUMERATED</c> that fits 64 bits.</summary>
    public long ReadInteger(BerTag tag) => DecodeInteger(ReadElement(tag).ReadRemaining());

    /// <summary>Reads an <c>INTEGER</c> or <c>ENUMERATED</c> that must fit an unsigned 32-bit value.</summary>
    public uint ReadUInt32(BerTag tag, string field)
    {
        var value = ReadInteger(tag);
        return value is >= 0 and <= uint.MaxValue
            ? (uint)value
            : throw new LdapFormatException($"{field}: {value} is out of range");
    }

    /// <summary>Reads an <c>OCTET STRING</c>. The result borrows the input.</summary>
    public ReadOnlySpan<byte> ReadOctetString(BerTag tag) => ReadElement(tag).ReadRemaining();

    /// <summary>Reads an <c>OCTET STRING</c> holding UTF-8 text, such as an <c>LDAPString</c>.</summary>
    public string ReadString(BerTag tag) => DecodeUtf8(ReadOctetString(tag));

    public void ReadNull(BerTag tag)
    {
        if (!ReadElement(tag).IsEmpty)
        {
            throw new LdapFormatException("NULL with contents");
        }
    }

    /// <summary>Decodes the contents of an <c>INTEGER</c>, redundant leading octets included.</summary>
    public static long DecodeInteger(ReadOnlySpan<byte> bytes)
    {
        if (bytes.IsEmpty)
        {
            throw new LdapFormatException("INTEGER without contents");
        }

        var sign = (byte)((bytes[0] & 0x80) != 0 ? 0xFF : 0x00);
        while (bytes.Length > 1 && bytes[0] == sign && ((bytes[1] ^ sign) & 0x80) == 0)
        {
            bytes = bytes[1..];
        }

        if (bytes.Length > 8)
        {
            throw new LdapFormatException("INTEGER larger than 64 bits");
        }

        long value = sign == 0xFF ? -1 : 0;
        foreach (var next in bytes)
        {
            value = (value << 8) | next;
        }

        return value;
    }

    internal static string DecodeUtf8(ReadOnlySpan<byte> bytes)
    {
        try
        {
            return StrictUtf8.GetString(bytes);
        }
        catch (DecoderFallbackException e)
        {
            throw new LdapFormatException($"text is not UTF-8 at byte {e.Index}");
        }
    }

    internal static LdapFormatException UnexpectedTag(BerTag expected, BerTag found) =>
        new($"unexpected tag: expected {expected}, found {found}");

    /// <summary>The size of the identifier and length, as far as the bytes present tell. Does not validate.</summary>
    private static bool TryGetHeaderLength(ReadOnlySpan<byte> bytes, out int length)
    {
        length = 0;
        if (bytes.IsEmpty)
        {
            return false;
        }

        var position = 1;
        if ((bytes[0] & 0x1F) == 0x1F)
        {
            // Six octets hold any 32-bit number: the reader refuses longer ones, or non-minimal ones, by itself.
            while (position < 7 && position < bytes.Length && (bytes[position] & 0x80) != 0)
            {
                position++;
            }

            position++;
        }

        if (position >= bytes.Length)
        {
            return false;
        }

        var first = bytes[position++];
        length = position + (first is > 0x80 and < 0xFF ? first & 0x7F : 0);
        return true;
    }

    private byte ReadByte() => ReadBytes(1)[0];

    private ReadOnlySpan<byte> ReadBytes(long count)
    {
        if (count > Remaining)
        {
            throw new LdapFormatException(
                string.Create(CultureInfo.InvariantCulture, $"{count} bytes expected, {Remaining} left"),
                _isPartial);
        }

        var bytes = _buffer.Slice(Position, (int)count);
        Position += (int)count;
        return bytes;
    }
}

/// <summary>Writes BER with minimal definite lengths.</summary>
public sealed class BerWriter
{
    private readonly WireWriter _inner;

    public BerWriter(int initialCapacity = 256)
    {
        _inner = new WireWriter(initialCapacity);
    }

    public int Length => _inner.Length;

    public ReadOnlySpan<byte> WrittenSpan => _inner.WrittenSpan;

    public byte[] ToArray() => _inner.ToArray();

    /// <summary>Clears what was written, for messages with a password.</summary>
    public void Clear() => _inner.Clear();

    public void WriteTag(BerTag tag)
    {
        Span<byte> bytes = stackalloc byte[6];
        _inner.WriteBytes(bytes[..EncodeTag(tag, bytes)]);
    }

    public void WriteLength(int length)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(length);
        Span<byte> bytes = stackalloc byte[5];
        _inner.WriteBytes(bytes[..EncodeLength(length, bytes)]);
    }

    /// <summary>Writes bytes that are already BER.</summary>
    public void WriteEncoded(ReadOnlySpan<byte> encoded) => _inner.WriteBytes(encoded);

    public void WriteOctetString(BerTag tag, ReadOnlySpan<byte> value)
    {
        WriteTag(tag);
        WriteLength(value.Length);
        _inner.WriteBytes(value);
    }

    /// <summary>Writes text as UTF-8. Text that is not valid UTF-16 is an <see cref="ArgumentException"/>.</summary>
    public void WriteString(BerTag tag, string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        WriteTag(tag);
        var length = BerReader.StrictUtf8.GetByteCount(value);
        WriteLength(length);
        BerReader.StrictUtf8.GetBytes(value, _inner.GetSpan(length));
        _inner.Advance(length);
    }

    public void WriteBoolean(BerTag tag, bool value) => WriteOctetString(tag, [value ? (byte)0xFF : (byte)0x00]);

    /// <summary>Writes an <c>INTEGER</c> or <c>ENUMERATED</c>, in as few bytes as possible.</summary>
    public void WriteInteger(BerTag tag, long value)
    {
        Span<byte> bytes = stackalloc byte[8];
        System.Buffers.Binary.BinaryPrimitives.WriteInt64BigEndian(bytes, value);
        while (bytes.Length > 1
            && ((bytes[0] == 0x00 && (bytes[1] & 0x80) == 0) || (bytes[0] == 0xFF && (bytes[1] & 0x80) != 0)))
        {
            bytes = bytes[1..];
        }

        WriteOctetString(tag, bytes);
    }

    /// <summary>Writes an <c>INTEGER (0 .. maxInt)</c>.</summary>
    public void WriteMaxInt(int value, string field)
    {
        if (value < 0)
        {
            throw new ArgumentException($"{field} is negative: {value}");
        }

        WriteInteger(BerTag.Integer, value);
    }

    public void WriteNull(BerTag tag) => WriteOctetString(tag, []);

    /// <summary>
    /// Starts a constructed element, whose contents are what is written until <see cref="Constructed.Dispose"/>, which
    /// fills in the length.
    /// </summary>
    public Constructed WriteConstructed(BerTag tag)
    {
        WriteTag(tag);
        _inner.WriteByte(0);
        return new Constructed(this, _inner.Length);
    }

    internal static int EncodeTag(BerTag tag, Span<byte> destination)
    {
        var first = (byte)((byte)tag.Class | (tag.IsConstructed ? 0x20 : 0));
        if (tag.Number < 31)
        {
            destination[0] = (byte)(first | tag.Number);
            return 1;
        }

        destination[0] = (byte)(first | 0x1F);
        var length = tag.EncodedLength;
        for (var i = 1; i < length; i++)
        {
            var group = (byte)((tag.Number >> (7 * (length - 1 - i))) & 0x7F);
            destination[i] = i == length - 1 ? group : (byte)(group | 0x80);
        }

        return length;
    }

    private static int EncodeLength(int length, Span<byte> destination)
    {
        if (length < 0x80)
        {
            destination[0] = (byte)length;
            return 1;
        }

        var count = (32 - BitOperations.LeadingZeroCount((uint)length) + 7) / 8;
        destination[0] = (byte)(0x80 | count);
        for (var i = 1; i <= count; i++)
        {
            destination[i] = (byte)(length >> (8 * (count - i)));
        }

        return count + 1;
    }

    private void EndConstructed(int start)
    {
        var length = _inner.Length - start;
        Span<byte> encoded = stackalloc byte[5];
        encoded = encoded[..EncodeLength(length, encoded)];
        var extra = encoded.Length - 1;
        if (extra > 0)
        {
            // The contents make room for a length longer than the byte reserved.
            _inner.WriteZeros(extra);
            var contents = _inner.Patch(start, length + extra);
            contents[..length].CopyTo(contents[extra..]);
        }

        encoded.CopyTo(_inner.Patch(start - 1, encoded.Length));
    }

    /// <summary>An element being written: dispose it when its contents are complete.</summary>
    public readonly ref struct Constructed
    {
        private readonly BerWriter _writer;
        private readonly int _start;

        internal Constructed(BerWriter writer, int start)
        {
            _writer = writer;
            _start = start;
        }

        public void Dispose() => _writer.EndConstructed(_start);
    }
}
