namespace Devolutions.IronLdap.Pdu;

/// <summary>Fields shared by the messages (<c>common.rs</c>).</summary>
internal static class Wire
{
    /// <summary>Reads every remaining element of a <c>SEQUENCE OF LDAPString</c>.</summary>
    public static List<string> ReadStrings(ref BerReader source)
    {
        var strings = new List<string>();
        while (!source.IsEmpty)
        {
            strings.Add(source.ReadString(BerTag.OctetString));
        }

        return strings;
    }

    public static void WriteStrings(BerWriter destination, IReadOnlyList<string> strings)
    {
        foreach (var text in strings)
        {
            destination.WriteString(BerTag.OctetString, text);
        }
    }

    /// <summary>Reads an <c>INTEGER (0 .. maxInt)</c> (RFC 4511 section 4.1.1).</summary>
    public static int ReadMaxInt(ref BerReader source, string field) =>
        CheckMaxInt(source.ReadInteger(BerTag.Integer), field);

    public static int CheckMaxInt(long value, string field) =>
        value is >= 0 and <= int.MaxValue
            ? (int)value
            : throw new LdapFormatException($"{field}: {value} is outside 0..maxInt");

    /// <summary>Reads an <c>ENUMERATED</c> from 0 to <paramref name="last"/>.</summary>
    public static int ReadEnum(ref BerReader source, int last, string field)
    {
        var value = source.ReadInteger(BerTag.Enumerated);
        return value >= 0 && value <= last
            ? (int)value
            : throw new LdapFormatException($"{field}: unknown value {value}");
    }

    public static byte[]? ReadOptionalBytes(ref BerReader source, BerTag tag) =>
        source.TryReadElement(tag, out var contents) ? contents.ReadRemaining().ToArray() : null;

    public static string? ReadOptionalString(ref BerReader source, BerTag tag) =>
        source.TryReadElement(tag, out var contents) ? BerReader.DecodeUtf8(contents.ReadRemaining()) : null;

    /// <summary>
    /// The contents of a value made of a single <c>SEQUENCE</c>. Components after the ones the caller reads are ignored,
    /// as RFC 4511 section 4 asks for extensibility.
    /// </summary>
    public static BerReader Sequence(byte[]? value, string context) =>
        new BerReader(Required(value, context)).ReadElement(BerTag.Sequence);

    public static byte[] Required(byte[]? value, string context) =>
        value ?? throw new LdapFormatException($"{context}: no value");

    /// <summary>Encodes a value made of a <c>SEQUENCE</c>.</summary>
    public static byte[] EncodeSequence(Action<BerWriter> components)
    {
        var writer = new BerWriter();
        using (writer.WriteConstructed(BerTag.Sequence))
        {
            components(writer);
        }

        return writer.ToArray();
    }
}

/// <summary>Decimal numbers in text: digits only.</summary>
internal static class Digits
{
    /// <summary>Unlike <c>uint.TryParse</c>, refuses the trailing NUL characters that .NET ignores.</summary>
    public static bool TryParse(ReadOnlySpan<char> text, uint maximum, out uint value)
    {
        value = 0;
        return !text.ContainsAnyExceptInRange('0', '9')
            && uint.TryParse(
                text,
                System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture,
                out value)
            && value <= maximum;
    }
}
