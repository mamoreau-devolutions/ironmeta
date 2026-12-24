using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Text;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSspi.Kerberos;

/// <summary>
/// What the messages of Kerberos (RFC 4120 5) have in common. They are read as BER, and written as DER.
/// </summary>
internal static class KerberosAsn
{
    internal const int Version = 5;

    /// <summary>More than a list of names, of keys or of pre-authentication data ever has.</summary>
    internal const int MaxItems = 64;

    /// <summary>In bytes: a number of 32 bits, whose first bit may take one more.</summary>
    private const int MaxIntegerLength = 5;

    private static readonly Asn1Tag s_generalString = new(UniversalTagNumber.GeneralString);
    private static readonly UTF8Encoding s_utf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    internal static Asn1Tag Application(int value) => new(TagClass.Application, value, isConstructed: true);

    internal static Asn1Tag Tag(int value) => new(TagClass.ContextSpecific, value, isConstructed: true);

    /// <summary>Writes a message: a sequence in the tag of an application.</summary>
    internal static byte[] Write(int application, Action<AsnWriter> write)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence(Application(application)))
        using (writer.PushSequence())
        {
            write(writer);
        }

        return writer.Encode();
    }

    internal static byte[] Write(Action<AsnWriter> write)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            write(writer);
        }

        return writer.Encode();
    }

    internal static void WriteField(this AsnWriter writer, int tag, Action write)
    {
        using (writer.PushSequence(Tag(tag)))
        {
            write();
        }
    }

    internal static void WriteInteger(this AsnWriter writer, int tag, long value) =>
        writer.WriteField(tag, () => writer.WriteInteger(value));

    internal static void WriteOctets(this AsnWriter writer, int tag, byte[] value) =>
        writer.WriteField(tag, () => writer.WriteOctetString(value));

    /// <summary>A KerberosString, which Windows has in UTF-8 when it is not in ASCII.</summary>
    internal static void WriteText(this AsnWriter writer, string value)
    {
        // AsnWriter has no GeneralString, which differs from an octet string in its tag alone.
        var text = new AsnWriter(AsnEncodingRules.DER);
        text.WriteOctetString(s_utf8.GetBytes(value));
        var encoded = text.Encode();
        encoded[0] = (byte)UniversalTagNumber.GeneralString;
        writer.WriteEncodedValue(encoded);
    }

    internal static void WriteText(this AsnWriter writer, int tag, string value) =>
        writer.WriteField(tag, () => writer.WriteText(value));

    internal static void WriteTime(this AsnWriter writer, int tag, DateTimeOffset value) =>
        writer.WriteField(tag, () => writer.WriteGeneralizedTime(value, omitFractionalSeconds: true));

    /// <summary>Flags, of which the first of the bit string is the highest.</summary>
    internal static void WriteFlags(this AsnWriter writer, int tag, uint value) => writer.WriteField(
        tag, () => writer.WriteBitString([(byte)(value >> 24), (byte)(value >> 16), (byte)(value >> 8), (byte)value]));

    /// <summary>Enters the sequence in the tag of an application, which is all there is.</summary>
    internal static AsnReader ReadMessage(ReadOnlyMemory<byte> message, int application, int? otherApplication = null)
    {
        var outer = new AsnReader(message, AsnEncodingRules.BER);
        var tag = outer.PeekTag();
        if (tag.TagClass != TagClass.Application || (tag.TagValue != application && tag.TagValue != otherApplication))
        {
            throw new WireFormatException("a Kerberos message is not of the expected type");
        }

        var content = outer.ReadSequence(Application(tag.TagValue));
        outer.ThrowIfNotEmpty();
        var fields = content.ReadSequence();
        content.ThrowIfNotEmpty();
        return fields;
    }

    /// <summary>Enters the sequence that is all there is.</summary>
    internal static AsnReader ReadSequence(ReadOnlyMemory<byte> message)
    {
        var outer = new AsnReader(message, AsnEncodingRules.BER);
        var fields = outer.ReadSequence();
        outer.ThrowIfNotEmpty();
        return fields;
    }

    /// <summary>The type of a message, by the tag of its application; null when it is none.</summary>
    internal static int? GetMessageType(ReadOnlySpan<byte> message) =>
        Asn1Tag.TryDecode(message, out var tag, out _) && tag.TagClass == TagClass.Application ? tag.TagValue : null;

    /// <summary>Whether the tag is that of the next field.</summary>
    internal static bool HasField(this AsnReader fields, int tag) =>
        fields.HasData && fields.PeekTag().HasSameClassAndValue(Tag(tag));

    /// <summary>Enters the tag, when that is the next field.</summary>
    internal static AsnReader? Enter(this AsnReader fields, int tag) =>
        fields.HasField(tag) ? fields.ReadSequence(Tag(tag)) : null;

    internal static AsnReader EnterRequired(this AsnReader fields, int tag) =>
        fields.Enter(tag) ?? throw new WireFormatException($"field {tag} of a Kerberos message is missing");

    /// <summary>Enters the sequence in the tag.</summary>
    internal static AsnReader EnterSequence(this AsnReader fields, int tag) => ReadOnly(fields.EnterRequired(tag));

    /// <summary>Passes over the field, when it is the next.</summary>
    internal static void Skip(this AsnReader fields, int tag) => _ = fields.Enter(tag);

    /// <summary>
    /// A number of 32 bits. It may have been written as a negative one: Windows does so, and peers are not of one mind.
    /// </summary>
    internal static uint ReadUInt32(this AsnReader fields, int tag) =>
        fields.ReadOptionalUInt32(tag) ?? throw new WireFormatException($"field {tag} of a Kerberos message is missing");

    internal static uint? ReadOptionalUInt32(this AsnReader fields, int tag)
    {
        if (fields.Enter(tag) is not { } field)
        {
            return null;
        }

        var bytes = field.ReadIntegerBytes().Span;
        field.ThrowIfNotEmpty();
        if (bytes.Length > MaxIntegerLength)
        {
            throw new WireFormatException("a number of a Kerberos message is too big");
        }

        long value = (sbyte)bytes[0];
        foreach (var next in bytes[1..])
        {
            value = (value << 8) | next;
        }

        return value is >= int.MinValue and <= uint.MaxValue
            ? unchecked((uint)value)
            : throw new WireFormatException("a number of a Kerberos message is too big");
    }

    internal static int ReadInt32(this AsnReader fields, int tag) => unchecked((int)fields.ReadUInt32(tag));

    internal static void ReadExpected(this AsnReader fields, int tag, int expected)
    {
        if (fields.ReadInt32(tag) != expected)
        {
            throw new WireFormatException("the version or the type of a Kerberos message is not the expected one");
        }
    }

    internal static byte[]? ReadOptionalOctets(this AsnReader fields, int tag)
    {
        if (fields.Enter(tag) is not { } field)
        {
            return null;
        }

        var value = field.ReadOctetString();
        field.ThrowIfNotEmpty();
        return value;
    }

    internal static byte[] ReadOctets(this AsnReader fields, int tag) =>
        fields.ReadOptionalOctets(tag) ?? throw new WireFormatException($"field {tag} of a Kerberos message is missing");

    internal static string ReadText(this AsnReader reader)
    {
        if (!reader.TryReadPrimitiveCharacterStringBytes(s_generalString, out var bytes))
        {
            throw new WireFormatException("a text of a Kerberos message is in pieces");
        }

        try
        {
            return s_utf8.GetString(bytes.Span);
        }
        catch (DecoderFallbackException e)
        {
            throw new WireFormatException("a text of a Kerberos message is not in UTF-8", e);
        }
    }

    internal static string? ReadOptionalText(this AsnReader fields, int tag)
    {
        if (fields.Enter(tag) is not { } field)
        {
            return null;
        }

        var value = field.ReadText();
        field.ThrowIfNotEmpty();
        return value;
    }

    internal static string ReadText(this AsnReader fields, int tag) =>
        fields.ReadOptionalText(tag) ?? throw new WireFormatException($"field {tag} of a Kerberos message is missing");

    internal static DateTimeOffset? ReadOptionalTime(this AsnReader fields, int tag)
    {
        if (fields.Enter(tag) is not { } field)
        {
            return null;
        }

        var value = field.ReadGeneralizedTime();
        field.ThrowIfNotEmpty();
        return value;
    }

    internal static DateTimeOffset ReadTime(this AsnReader fields, int tag) =>
        fields.ReadOptionalTime(tag) ?? throw new WireFormatException($"field {tag} of a Kerberos message is missing");

    /// <summary>Flags, of which there are 32 (RFC 4120 5.2.8).</summary>
    internal static uint ReadFlags(this AsnReader fields, int tag)
    {
        var field = fields.EnterRequired(tag);
        var bytes = field.ReadBitString(out var unused);
        field.ThrowIfNotEmpty();
        return bytes.Length == sizeof(uint) && unused == 0
            ? BinaryPrimitives.ReadUInt32BigEndian(bytes)
            : throw new WireFormatException("the flags of a Kerberos message are not 32 bits");
    }

    /// <summary>The only sequence of a field.</summary>
    internal static AsnReader ReadOnly(AsnReader field)
    {
        var sequence = field.ReadSequence();
        field.ThrowIfNotEmpty();
        return sequence;
    }

    /// <summary>The items of a sequence, of which there are at most <see cref="MaxItems"/>.</summary>
    internal static List<T> ReadList<T>(AsnReader items, Func<AsnReader, T> read)
    {
        var list = new List<T>();
        while (items.HasData)
        {
            if (list.Count == MaxItems)
            {
                throw new WireFormatException("a list of a Kerberos message is too long");
            }

            list.Add(read(items));
        }

        return list;
    }
}
