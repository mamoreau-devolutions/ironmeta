using System.Text;

namespace Devolutions.IronLdap.Pdu;

/// <summary>
/// <c>Filter</c>: the condition entries must meet to be returned by a search (RFC 4511 section 4.5.1.7), and its string
/// representation (RFC 4515), which <see cref="ToString"/> writes and <see cref="Parse"/> reads.
/// </summary>
/// <remarks>Like every message, compares values by reference: compare the strings instead.</remarks>
public abstract record Filter
{
    /// <summary>
    /// The deepest nesting of <c>and</c>, <c>or</c> and <c>not</c> filters accepted, on the wire and in strings: it
    /// bounds the recursion of the decoders against hostile input.
    /// </summary>
    public const int MaxDepth = 64;

    private protected Filter()
    {
    }

    /// <summary><c>(objectClass=*)</c>, the filter that matches every entry.</summary>
    public static Filter MatchAll { get; } = new Present("objectClass");

    private protected abstract BerTag Tag { get; }

    /// <summary><c>(attribute=value)</c>.</summary>
    public static Filter Equal(string attribute, string value) =>
        new EqualityMatch(attribute, BerReader.StrictUtf8.GetBytes(value));

    /// <summary><c>(attribute=value)</c>, with a binary value.</summary>
    public static Filter Equal(string attribute, byte[] value) => new EqualityMatch(attribute, value);

    /// <summary><c>(&amp;...)</c>.</summary>
    public static Filter AllOf(params Filter[] filters) => new And(filters);

    /// <summary><c>(|...)</c>.</summary>
    public static Filter AnyOf(params Filter[] filters) => new Or(filters);

    /// <summary><c>(!filter)</c>.</summary>
    public static Filter operator !(Filter filter) => new Not(filter);

    /// <summary>
    /// Parses the string representation, such as <c>(&amp;(objectClass=user)(cn=adm*))</c>. The outer parentheses may
    /// be omitted around a single item (<c>cn=admin</c>).
    /// </summary>
    /// <exception cref="FilterParseException">The text is not a filter.</exception>
    public static Filter Parse(string text) => FilterParser.Parse(text, isLenient: false);

    /// <summary>
    /// As <see cref="Parse"/>, for filters that users type: it also takes spaces between the components, a filter
    /// without its outer parentheses (<c>&amp;(a=1)(b=2)</c>), and an item without its own behind <c>!</c>
    /// (<c>(!cn=admin)</c>). Anything else is an error, as ignoring a part would match other entries than asked.
    /// </summary>
    /// <exception cref="FilterParseException">The text is not a filter.</exception>
    public static Filter ParseLenient(string text) => FilterParser.Parse(text, isLenient: true);

    /// <summary>
    /// Escapes text for use as a value in a filter string, so that it cannot change the filter's structure, nor lose the
    /// spaces around it.
    /// </summary>
    public static string Escape(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        var builder = new StringBuilder();
        var start = value.Length > 0 && char.IsWhiteSpace(value[0]) ? 1 : 0;
        var end = value.Length > start && char.IsWhiteSpace(value[^1]) ? 1 : 0;
        AppendHex(builder, BerReader.StrictUtf8.GetBytes(value[..start]));
        AppendEscaped(builder, BerReader.StrictUtf8.GetBytes(value[start..^end]));
        AppendHex(builder, BerReader.StrictUtf8.GetBytes(value[^end..]));
        return builder.ToString();
    }

    public void Encode(BerWriter destination) => Encode(destination, 0);

    public static Filter Decode(ref BerReader source) => Decode(ref source, 0);

    /// <summary>The string representation of RFC 4515.</summary>
    public sealed override string ToString()
    {
        var builder = new StringBuilder();
        Append(builder);
        return builder.ToString();
    }

    private protected abstract void EncodeContents(BerWriter destination, int depth);

    private protected abstract void Append(StringBuilder text);

    private void Encode(BerWriter destination, int depth)
    {
        if (depth > MaxDepth)
        {
            throw new ArgumentException("filter nested too deeply");
        }

        if (!Tag.IsConstructed)
        {
            EncodeContents(destination, depth);
            return;
        }

        using var contents = destination.WriteConstructed(Tag);
        EncodeContents(destination, depth);
    }

    private static Filter Decode(ref BerReader source, int depth)
    {
        if (depth > MaxDepth)
        {
            throw new LdapFormatException("filter nested too deeply");
        }

        var contents = source.ReadElement(out var tag);
        if (tag.Class != BerTagClass.ContextSpecific || tag.Number > 9)
        {
            throw new LdapFormatException($"{tag} is not a filter choice");
        }

        // `present` is the only primitive choice.
        if (tag.IsConstructed != (tag.Number != 7))
        {
            throw new LdapFormatException($"filter: {tag} has the wrong form");
        }

        switch (tag.Number)
        {
            case 0:
                return new And(DecodeList(ref contents, depth));
            case 1:
                return new Or(DecodeList(ref contents, depth));
            case 2:
                var inner = Decode(ref contents, depth + 1);
                return contents.IsEmpty ? new Not(inner) : throw new LdapFormatException("more than one filter in not");
            case 4:
                return DecodeSubstrings(ref contents);
            case 7:
                return new Present(BerReader.DecodeUtf8(contents.ReadRemaining()));
            case 9:
                return DecodeExtensible(ref contents);
        }

        var attribute = contents.ReadString(BerTag.OctetString);
        var value = contents.ReadOctetString(BerTag.OctetString).ToArray();
        return tag.Number switch
        {
            3 => new EqualityMatch(attribute, value),
            5 => new GreaterOrEqual(attribute, value),
            6 => new LessOrEqual(attribute, value),
            _ => new ApproxMatch(attribute, value),
        };
    }

    private static List<Filter> DecodeList(ref BerReader contents, int depth)
    {
        var filters = new List<Filter>();
        while (!contents.IsEmpty)
        {
            filters.Add(Decode(ref contents, depth + 1));
        }

        return filters;
    }

    private static Substrings DecodeSubstrings(ref BerReader contents)
    {
        var attribute = contents.ReadString(BerTag.OctetString);
        var list = contents.ReadElement(BerTag.Sequence);
        byte[]? initial = null;
        byte[]? final = null;
        var any = new List<byte[]>();

        // RFC 4511 4.5.1.7.2: `initial` at most once and first, `final` at most once and last; and no empty piece,
        // which the string form (RFC 4515) cannot write.
        while (!list.IsEmpty)
        {
            var piece = list.ReadElement(out var tag);
            var value = piece.ReadRemaining().ToArray();
            var misplaced = value.Length == 0 || final is not null;
            if (tag == BerTag.Context(0, false))
            {
                misplaced |= initial is not null || any.Count > 0;
                initial = value;
            }
            else if (tag == BerTag.Context(1, false))
            {
                any.Add(value);
            }
            else if (tag == BerTag.Context(2, false))
            {
                final = value;
            }
            else
            {
                throw new LdapFormatException($"substrings: unexpected {tag}");
            }

            if (misplaced)
            {
                throw new LdapFormatException(
                    "substrings: initial first, final last, each at most once, none empty");
            }
        }

        return initial is null && final is null && any.Count == 0
            ? throw new LdapFormatException("substrings: empty")
            : new Substrings(attribute, initial, any, final);
    }

    private static ExtensibleMatch DecodeExtensible(ref BerReader contents)
    {
        var rule = Wire.ReadOptionalString(ref contents, BerTag.Context(1, false));
        var attribute = Wire.ReadOptionalString(ref contents, BerTag.Context(2, false));
        var value = contents.ReadOctetString(BerTag.Context(3, false)).ToArray();

        // RFC 4511 4.5.1.7.7: without a matching rule, the type must be present.
        if (rule is null && attribute is null)
        {
            throw new LdapFormatException("extensible match with neither matchingRule nor type");
        }

        var dnAttributes = contents.NextIs(BerTag.Context(4, false)) && contents.ReadBoolean(BerTag.Context(4, false));
        return new ExtensibleMatch(rule, attribute, value, dnAttributes);
    }

    /// <summary>
    /// Writes a value with the escapes of RFC 4515: the special characters always, and the bytes that are not printable
    /// UTF-8 text.
    /// </summary>
    private static void AppendEscaped(StringBuilder text, ReadOnlySpan<byte> value)
    {
        var isText = System.Text.Unicode.Utf8.IsValid(value);
        while (!value.IsEmpty)
        {
            Rune.DecodeFromUtf8(value, out var rune, out var length);
            var printable = isText
                ? !Rune.IsControl(rune)
                : value[0] is >= 0x20 and < 0x7F;
            if (!isText)
            {
                length = 1;
            }

            if (printable && value[0] is not ((byte)'*' or (byte)'(' or (byte)')' or (byte)'\\'))
            {
                text.Append(isText ? rune.ToString() : ((char)value[0]).ToString());
            }
            else
            {
                AppendHex(text, value[..length]);
            }

            value = value[length..];
        }
    }

    private static void AppendHex(StringBuilder text, ReadOnlySpan<byte> octets)
    {
        foreach (var octet in octets)
        {
            text.Append('\\').Append(octet.ToString("x2", System.Globalization.CultureInfo.InvariantCulture));
        }
    }

    /// <summary>
    /// Writes the name of an attribute or of a rule, which may come from a hostile client. RFC 4515 has no escapes in
    /// it: what it cannot hold is written as one all the same, so that the text is no filter rather than another one.
    /// </summary>
    private static void AppendName(StringBuilder text, string? name)
    {
        foreach (var character in name ?? "")
        {
            if (FilterParser.IsInAttribute(character))
            {
                text.Append(character);
            }
            else
            {
                AppendHex(text, [(byte)character]);
            }
        }
    }

    private static void AppendList(StringBuilder text, char op, IReadOnlyList<Filter> filters)
    {
        text.Append('(').Append(op);
        foreach (var filter in filters)
        {
            filter.Append(text);
        }

        text.Append(')');
    }

    /// <summary><c>(&amp;...)</c>; empty, the absolute true filter of RFC 4526.</summary>
    public sealed record And(IReadOnlyList<Filter> Filters) : Filter
    {
        private protected override BerTag Tag => BerTag.Context(0, true);

        private protected override void EncodeContents(BerWriter destination, int depth)
        {
            foreach (var filter in Filters)
            {
                filter.Encode(destination, depth + 1);
            }
        }

        private protected override void Append(StringBuilder text) => AppendList(text, '&', Filters);
    }

    /// <summary><c>(|...)</c>; empty, the absolute false filter of RFC 4526.</summary>
    public sealed record Or(IReadOnlyList<Filter> Filters) : Filter
    {
        private protected override BerTag Tag => BerTag.Context(1, true);

        private protected override void EncodeContents(BerWriter destination, int depth)
        {
            foreach (var filter in Filters)
            {
                filter.Encode(destination, depth + 1);
            }
        }

        private protected override void Append(StringBuilder text) => AppendList(text, '|', Filters);
    }

    /// <summary><c>(!...)</c>.</summary>
    public sealed record Not(Filter Inner) : Filter
    {
        private protected override BerTag Tag => BerTag.Context(2, true);

        private protected override void EncodeContents(BerWriter destination, int depth) =>
            Inner.Encode(destination, depth + 1);

        private protected override void Append(StringBuilder text) => AppendList(text, '!', [Inner]);
    }

    /// <summary>A comparison of an attribute with a value (<c>AttributeValueAssertion</c>).</summary>
    public abstract record Comparison(string Attribute, byte[] Value) : Filter
    {
        private protected abstract string Operator { get; }

        private protected sealed override void EncodeContents(BerWriter destination, int depth)
        {
            destination.WriteString(BerTag.OctetString, Attribute);
            destination.WriteOctetString(BerTag.OctetString, Value);
        }

        private protected sealed override void Append(StringBuilder text)
        {
            text.Append('(');
            AppendName(text, Attribute);
            text.Append(Operator);
            AppendEscaped(text, Value);
            text.Append(')');
        }
    }

    /// <summary><c>(attribute=value)</c>.</summary>
    public sealed record EqualityMatch(string Attribute, byte[] Value) : Comparison(Attribute, Value)
    {
        private protected override BerTag Tag => BerTag.Context(3, true);

        private protected override string Operator => "=";
    }

    /// <summary><c>(attribute&gt;=value)</c>.</summary>
    public sealed record GreaterOrEqual(string Attribute, byte[] Value) : Comparison(Attribute, Value)
    {
        private protected override BerTag Tag => BerTag.Context(5, true);

        private protected override string Operator => ">=";
    }

    /// <summary><c>(attribute&lt;=value)</c>.</summary>
    public sealed record LessOrEqual(string Attribute, byte[] Value) : Comparison(Attribute, Value)
    {
        private protected override BerTag Tag => BerTag.Context(6, true);

        private protected override string Operator => "<=";
    }

    /// <summary><c>(attribute~=value)</c>.</summary>
    public sealed record ApproxMatch(string Attribute, byte[] Value) : Comparison(Attribute, Value)
    {
        private protected override BerTag Tag => BerTag.Context(8, true);

        private protected override string Operator => "~=";
    }

    /// <summary><c>(attribute=initial*any*final)</c>: at least one piece, none empty.</summary>
    public sealed record Substrings(string Attribute, byte[]? Initial, IReadOnlyList<byte[]> Any, byte[]? Final)
        : Filter
    {
        private protected override BerTag Tag => BerTag.Context(4, true);

        private protected override void EncodeContents(BerWriter destination, int depth)
        {
            destination.WriteString(BerTag.OctetString, Attribute);
            using var pieces = destination.WriteConstructed(BerTag.Sequence);
            if (Initial is not null)
            {
                destination.WriteOctetString(BerTag.Context(0, false), Initial);
            }

            foreach (var piece in Any)
            {
                destination.WriteOctetString(BerTag.Context(1, false), piece);
            }

            if (Final is not null)
            {
                destination.WriteOctetString(BerTag.Context(2, false), Final);
            }
        }

        private protected override void Append(StringBuilder text)
        {
            text.Append('(');
            AppendName(text, Attribute);
            text.Append('=');
            AppendEscaped(text, Initial);
            text.Append('*');
            foreach (var piece in Any)
            {
                AppendEscaped(text, piece);
                text.Append('*');
            }

            AppendEscaped(text, Final);
            text.Append(')');
        }
    }

    /// <summary><c>(attribute=*)</c>.</summary>
    public sealed record Present(string Attribute) : Filter
    {
        private protected override BerTag Tag => BerTag.Context(7, false);

        private protected override void EncodeContents(BerWriter destination, int depth) =>
            destination.WriteString(Tag, Attribute);

        private protected override void Append(StringBuilder text)
        {
            text.Append('(');
            AppendName(text, Attribute);
            text.Append("=*)");
        }
    }

    /// <summary><c>(attribute:dn:rule:=value)</c>.</summary>
    /// <param name="MatchingRule"><c>matchingRule [1]</c>: OID or name of the matching rule.</param>
    /// <param name="Attribute">
    /// <c>type [2]</c>: the attribute to match; all attributes supporting the rule when null.
    /// </param>
    /// <param name="Value"><c>matchValue [3]</c>.</param>
    /// <param name="DnAttributes"><c>dnAttributes [4]</c>: also match the attributes of the entry's DN.</param>
    public sealed record ExtensibleMatch(string? MatchingRule, string? Attribute, byte[] Value, bool DnAttributes)
        : Filter
    {
        private protected override BerTag Tag => BerTag.Context(9, true);

        private protected override void EncodeContents(BerWriter destination, int depth)
        {
            if (MatchingRule is not null)
            {
                destination.WriteString(BerTag.Context(1, false), MatchingRule);
            }

            if (Attribute is not null)
            {
                destination.WriteString(BerTag.Context(2, false), Attribute);
            }

            destination.WriteOctetString(BerTag.Context(3, false), Value);

            // DEFAULT FALSE: omitted when false.
            if (DnAttributes)
            {
                destination.WriteBoolean(BerTag.Context(4, false), true);
            }
        }

        private protected override void Append(StringBuilder text)
        {
            text.Append('(');
            AppendName(text, Attribute);
            if (DnAttributes)
            {
                text.Append(":dn");
            }

            if (MatchingRule is not null)
            {
                // A rule of that name would pass for the mark above.
                var isMark = !DnAttributes && MatchingRule.Equals("dn", StringComparison.OrdinalIgnoreCase);
                text.Append(isMark ? ":\\" : ":");
                AppendName(text, MatchingRule);
            }

            text.Append(":=");
            AppendEscaped(text, Value);
            text.Append(')');
        }
    }
}
