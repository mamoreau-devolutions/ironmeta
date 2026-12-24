using System.Text;

using Devolutions.IronMeta.Core;

namespace Devolutions.IronGpo.Pdu;

/// <summary>How the characters of a text file are written.</summary>
public enum TextEncoding
{
    /// <summary>
    /// Bytes in the code page of the computer that wrote the file, which the file does not say. The bytes above 127 are read
    /// as the characters U+0080 to U+00FF: they may show wrong, but are written back as they were. Only ASCII can be written
    /// anew.
    /// </summary>
    Ansi,

    /// <summary>With a byte order mark.</summary>
    Utf8,

    /// <summary>With a byte order mark: what the security template and the lists of scripts have.</summary>
    Utf16,
}

/// <summary>What all files of a policy share.</summary>
public static class FileText
{
    /// <summary>The largest file that is read, in bytes. Those of Windows have a few hundred KiB at most.</summary>
    public const int MaxFile = 32 * 1024 * 1024;

    private static readonly UnicodeEncoding Utf16 = new(bigEndian: false, byteOrderMark: true, throwOnInvalidBytes: true);
    private static readonly UTF8Encoding Utf8 = new(encoderShouldEmitUTF8Identifier: true, throwOnInvalidBytes: true);

    internal static void CheckSize(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length > MaxFile)
        {
            throw new WireFormatException($"A file of {bytes.Length} bytes.");
        }
    }

    /// <summary>Reads a whole file. Text that could not be written back as it was is an error.</summary>
    internal static (TextEncoding Encoding, string Text) Decode(ReadOnlySpan<byte> bytes)
    {
        CheckSize(bytes);
        if (bytes.StartsWith(Utf16.Preamble))
        {
            return (TextEncoding.Utf16, DecodeUtf16(bytes[2..]));
        }

        return bytes.StartsWith(Utf8.Preamble)
            ? (TextEncoding.Utf8, DecodeStrict(Utf8, bytes[3..]))
            : (TextEncoding.Ansi, Encoding.Latin1.GetString(bytes));
    }

    /// <summary>The text of UTF-16LE bytes, all of them.</summary>
    internal static string DecodeUtf16(ReadOnlySpan<byte> bytes) => DecodeStrict(Utf16, bytes);

    internal static string DecodeUtf8(ReadOnlySpan<byte> bytes) => DecodeStrict(Utf8, bytes);

    /// <summary>The bytes of UTF-16LE. Half of a pair of surrogates is an <see cref="ArgumentException"/>.</summary>
    internal static byte[] EncodeUtf16(string text) => Utf16.GetBytes(text);

    internal static byte[] Encode(TextEncoding encoding, string text) => encoding switch
    {
        // The characters come from Decode, or are ASCII.
        TextEncoding.Ansi => Encoding.Latin1.GetBytes(text),
        TextEncoding.Utf8 => [.. Utf8.Preamble, .. Utf8.GetBytes(text)],
        _ => [.. Utf16.Preamble, .. Utf16.GetBytes(text)],
    };

    private static string DecodeStrict(Encoding encoding, ReadOnlySpan<byte> bytes)
    {
        try
        {
            return encoding.GetString(bytes);
        }
        catch (DecoderFallbackException e)
        {
            throw new WireFormatException("Text that is not valid.", e);
        }
    }

    /// <summary>In braces and capitals, as group policies have them.</summary>
    internal static string Format(Guid id) => id.ToString("B").ToUpperInvariant();

    /// <summary>Takes only the form with braces.</summary>
    internal static bool TryParse(string text, out Guid id)
    {
        id = default;

        // Guid takes spaces and signs in places where a policy has none.
        return text.Length == 38 && text.All(c => char.IsAsciiHexDigit(c) || c is '-' or '{' or '}')
            && Guid.TryParseExact(text, "B", out id);
    }

    internal static bool Same(string a, string b) => a.Equals(b, StringComparison.OrdinalIgnoreCase);
}
