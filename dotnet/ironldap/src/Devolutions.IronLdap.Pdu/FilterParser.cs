using System.Buffers;
using System.Text;

namespace Devolutions.IronLdap.Pdu;

/// <summary>The text is not a filter (RFC 4515).</summary>
public sealed class FilterParseException : FormatException
{
    internal FilterParseException(int position, string reason)
        : base($"invalid filter at byte {position}: {reason}")
    {
        Position = position;
    }

    /// <summary>The offset of the problem in the UTF-8 form of the (trimmed) text.</summary>
    public int Position { get; }
}

/// <summary>Parses the string representation of filters (RFC 4515).</summary>
internal static class FilterParser
{
    private static readonly SearchValues<byte> NotInAttribute = SearchValues.Create(
        [.. "()*\\=~<>:&|! \x7F"u8, .. Enumerable.Range(0, 0x20).Select(control => (byte)control)]);

    /// <summary>Whether the name of an attribute or of a rule can hold a character: no name can escape it.</summary>
    public static bool IsInAttribute(char character) =>
        !char.IsAscii(character) || !NotInAttribute.Contains((byte)character);

    public static Filter Parse(string text, bool isLenient)
    {
        ArgumentNullException.ThrowIfNull(text);
        byte[] bytes;
        try
        {
            bytes = BerReader.StrictUtf8.GetBytes(text.Trim());
        }
        catch (EncoderFallbackException)
        {
            throw new FilterParseException(0, "the text is not valid Unicode");
        }

        var position = 0;
        Filter filter;
        if (bytes.AsSpan().StartsWith("("u8))
        {
            filter = ParseFilter(bytes, ref position, 0, isLenient);
        }
        else if (isLenient && bytes is [(byte)'&' or (byte)'|' or (byte)'!', ..])
        {
            filter = ParseComponent(bytes, ref position, 0, isLenient);
        }
        else
        {
            return ParseItem(bytes, 0);
        }

        return position == bytes.Length
            ? filter
            : throw new FilterParseException(position, "trailing characters after the filter");
    }

    /// <summary><c>filter = "(" filtercomp ")"</c>.</summary>
    private static Filter ParseFilter(ReadOnlySpan<byte> text, ref int position, int depth, bool isLenient)
    {
        CheckDepth(position, depth);
        Expect(text, ref position, '(');
        var filter = ParseComponent(text, ref position, depth, isLenient);
        SkipSpaces(text, ref position, isLenient);
        Expect(text, ref position, ')');
        return filter;
    }

    private static void CheckDepth(int position, int depth)
    {
        if (depth > Filter.MaxDepth)
        {
            throw new FilterParseException(position, "filter nested too deeply");
        }
    }

    /// <summary><c>filtercomp = and / or / not / item</c>.</summary>
    private static Filter ParseComponent(ReadOnlySpan<byte> text, ref int position, int depth, bool isLenient)
    {
        SkipSpaces(text, ref position, isLenient);
        switch (Peek(text, position))
        {
            case '&':
                position++;
                return new Filter.And(ParseList(text, ref position, depth, isLenient));
            case '|':
                position++;
                return new Filter.Or(ParseList(text, ref position, depth, isLenient));
            case '!':
                position++;
                SkipSpaces(text, ref position, isLenient);
                CheckDepth(position, depth + 1);
                return new Filter.Not(
                    isLenient && Peek(text, position) is not ('(' or '&' or '|' or '!')
                        ? ParseItem(text, ref position)
                        : ParseFilter(text, ref position, depth + 1, isLenient));
            default:
                return ParseItem(text, ref position);
        }
    }

    /// <summary>An item, up to the parenthesis that ends it, or the end of a text without one.</summary>
    private static Filter ParseItem(ReadOnlySpan<byte> text, ref int position)
    {
        var start = position;
        var length = text[start..].IndexOf((byte)')');
        if (length < 0)
        {
            if (text[0] == '(')
            {
                throw new FilterParseException(start, "unterminated item");
            }

            length = text.Length - start;
        }

        position += length;
        return ParseItem(text.Slice(start, length), start);
    }

    private static List<Filter> ParseList(ReadOnlySpan<byte> text, ref int position, int depth, bool isLenient)
    {
        var filters = new List<Filter>();
        SkipSpaces(text, ref position, isLenient);
        while (Peek(text, position) == '(')
        {
            filters.Add(ParseFilter(text, ref position, depth + 1, isLenient));
            SkipSpaces(text, ref position, isLenient);
        }

        return filters;
    }

    private static void SkipSpaces(ReadOnlySpan<byte> text, ref int position, bool isLenient)
    {
        while (isLenient && Peek(text, position) is ' ' or '\t' or '\r' or '\n')
        {
            position++;
        }
    }

    private static int Peek(ReadOnlySpan<byte> text, int position) => position < text.Length ? text[position] : -1;

    private static void Expect(ReadOnlySpan<byte> text, ref int position, char expected)
    {
        if (Peek(text, position) != expected)
        {
            throw new FilterParseException(position, $"expected `{expected}`");
        }

        position++;
    }

    /// <summary>
    /// <c>item = simple / present / substring / extensible</c>; <paramref name="offset"/> locates it in the input.
    /// </summary>
    private static Filter ParseItem(ReadOnlySpan<byte> item, int offset)
    {
        var equals = item.IndexOf((byte)'=');
        if (equals < 0)
        {
            throw new FilterParseException(offset, "missing `=`");
        }

        var op = equals == 0 ? '=' : (char)item[equals - 1];
        var attributeEnd = op is '~' or '>' or '<' or ':' ? equals - 1 : equals;
        var value = item[(equals + 1)..];
        var valueOffset = offset + equals + 1;
        if (op == ':')
        {
            return ParseExtensible(item[..attributeEnd], value, offset, valueOffset);
        }

        var attribute = ParseAttribute(item[..attributeEnd], offset);
        switch (op)
        {
            case '~':
                return new Filter.ApproxMatch(attribute, Unescape(value, valueOffset));
            case '>':
                return new Filter.GreaterOrEqual(attribute, Unescape(value, valueOffset));
            case '<':
                return new Filter.LessOrEqual(attribute, Unescape(value, valueOffset));
        }

        if (value.SequenceEqual("*"u8))
        {
            return new Filter.Present(attribute);
        }

        return value.Contains((byte)'*')
            ? ParseSubstrings(attribute, value, valueOffset)
            : new Filter.EqualityMatch(attribute, Unescape(value, valueOffset));
    }

    private static Filter.Substrings ParseSubstrings(string attribute, ReadOnlySpan<byte> value, int offset)
    {
        byte[]? initial = null;
        var any = new List<byte[]>();
        for (var isFirst = true; ; isFirst = false)
        {
            var star = value.IndexOf((byte)'*');
            var piece = Unescape(star < 0 ? value : value[..star], offset);
            if (star < 0)
            {
                // `(cn=**)`: RFC 4511 needs at least one substring, and this one would print as a presence filter.
                return initial is null && any.Count == 0 && piece.Length == 0
                    ? throw new FilterParseException(offset, "a substring filter needs a value")
                    : new Filter.Substrings(attribute, initial, any, piece.Length == 0 ? null : piece);
            }

            if (piece.Length > 0)
            {
                if (isFirst)
                {
                    initial = piece;
                }
                else
                {
                    any.Add(piece);
                }
            }

            value = value[(star + 1)..];
            offset += star + 1;
        }
    }

    /// <summary>
    /// <c>extensible = ( attr [dnattrs] [matchingrule] COLON EQUALS assertionvalue )
    /// / ( [dnattrs] matchingrule COLON EQUALS assertionvalue )</c>.
    /// </summary>
    private static Filter.ExtensibleMatch ParseExtensible(
        ReadOnlySpan<byte> left,
        ReadOnlySpan<byte> value,
        int offset,
        int valueOffset)
    {
        string? attribute = null;
        string? rule = null;
        var dnAttributes = false;
        for (var isFirst = true; ; isFirst = false)
        {
            var colon = left.IndexOf((byte)':');
            var part = colon < 0 ? left : left[..colon];
            if (isFirst)
            {
                attribute = part.IsEmpty ? null : ParseAttribute(part, offset);
            }
            else if (rule is null && !dnAttributes && Ascii.EqualsIgnoreCase(part, "dn"u8))
            {
                dnAttributes = true;
            }
            else if (rule is null && !part.IsEmpty)
            {
                rule = ParseAttribute(part, offset);
            }
            else
            {
                throw new FilterParseException(offset, "malformed extensible match");
            }

            if (colon < 0)
            {
                break;
            }

            left = left[(colon + 1)..];
        }

        return attribute is null && rule is null
            ? throw new FilterParseException(offset, "an extensible match needs an attribute or a matching rule")
            : new Filter.ExtensibleMatch(rule, attribute, Unescape(value, valueOffset), dnAttributes);
    }

    /// <summary>Validates an attribute description (or matching rule).</summary>
    private static string ParseAttribute(ReadOnlySpan<byte> bytes, int offset)
    {
        if (bytes.IsEmpty)
        {
            throw new FilterParseException(offset, "empty attribute description");
        }

        var bad = bytes.IndexOfAny(NotInAttribute);
        return bad < 0
            ? BerReader.DecodeUtf8(bytes)
            : throw new FilterParseException(
                offset + bad,
                $"unexpected `{(char)bytes[bad]}` in attribute description");
    }

    /// <summary>Decodes the <c>\XX</c> escapes of an assertion value.</summary>
    private static byte[] Unescape(ReadOnlySpan<byte> bytes, int offset)
    {
        var output = new byte[bytes.Length];
        var length = 0;
        for (var i = 0; i < bytes.Length; i++)
        {
            var current = bytes[i];
            if (current is (byte)'(' or (byte)')' or (byte)'*' or 0)
            {
                throw new FilterParseException(
                    offset + i,
                    $"`{(current == 0 ? "\\0" : ((char)current).ToString())}` must be escaped in a value");
            }

            if (current == '\\')
            {
                if (!PercentHex.TryDecode(bytes[(i + 1)..], out current))
                {
                    throw new FilterParseException(offset + i, "`\\` must be followed by two hex digits");
                }

                i += 2;
            }

            output[length++] = current;
        }

        return output[..length];
    }
}

/// <summary>The two hex digits of an escape: exactly two, without a sign or spaces.</summary>
internal static class PercentHex
{
    public static bool TryDecode(ReadOnlySpan<byte> digits, out byte value)
    {
        value = 0;
        if (digits.Length < 2 || !char.IsAsciiHexDigit((char)digits[0]) || !char.IsAsciiHexDigit((char)digits[1]))
        {
            return false;
        }

        value = (byte)((Digit(digits[0]) << 4) | Digit(digits[1]));
        return true;

        static int Digit(byte digit) => digit <= '9' ? digit - '0' : (digit | 0x20) - 'a' + 10;
    }
}
