using System.Globalization;
using System.Text;

namespace Devolutions.IronPosh.Psrp;

/// <summary>
/// The escapes of CLIXML strings (MS-PSRP 2.2.5.3.2): a UTF-16 code unit that XML cannot carry, or would change, is
/// <c>_xHHHH_</c>, and so is an underscore that would otherwise start an escape.
/// </summary>
public static class ClixmlText
{
    public static string Encode(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var first = 0;
        while (first < text.Length && !IsEscaped(text, first))
        {
            first++;
        }

        if (first == text.Length)
        {
            return text;
        }

        var result = new StringBuilder(text.Length + 16).Append(text, 0, first);
        for (var i = first; i < text.Length; i++)
        {
            if (IsEscaped(text, i))
            {
                result.Append(CultureInfo.InvariantCulture, $"_x{(int)text[i]:X4}_");
            }
            else
            {
                result.Append(text[i]);
            }
        }

        return result.ToString();
    }

    public static string Decode(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var start = text.IndexOf("_x", StringComparison.OrdinalIgnoreCase);
        if (start < 0)
        {
            return text;
        }

        var result = new StringBuilder(text.Length).Append(text, 0, start);
        for (var i = start; i < text.Length; i++)
        {
            if (text[i] == '_' && i + 6 < text.Length && text[i + 1] is ('x' or 'X') && text[i + 6] == '_'
                && ushort.TryParse(
                    text.AsSpan(i + 2, 4), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var code))
            {
                result.Append((char)code);
                i += 6;
            }
            else
            {
                result.Append(text[i]);
            }
        }

        return result.ToString();
    }

    /// <summary>
    /// Control characters, surrogates and the two code units that are never characters; an underscore before an x.
    /// </summary>
    private static bool IsEscaped(string text, int index)
    {
        var c = text[index];
        return char.IsControl(c) || char.IsSurrogate(c) || c >= '\uFFFE'
            || (c == '_' && index + 1 < text.Length && text[index + 1] is ('x' or 'X'));
    }
}
