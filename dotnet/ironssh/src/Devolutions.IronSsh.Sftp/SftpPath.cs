using System.Buffers;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Pdu;

namespace Devolutions.IronSsh.Sftp;

/// <summary>Paths and names of files as strings, whatever their bytes.</summary>
/// <remarks>
/// <para>
/// SFTP version 3 gives them no encoding: they are the bytes of the server's file system, nearly always UTF-8, which Unix does not
/// require. A string of this library keeps a byte that is not UTF-8 as the lone surrogate from U+DC80 to U+DCFF with its value, as
/// Python does (PEP 383), and sends that byte for it. So a name from a listing, or a path made from it, names the same file.
/// </para>
/// <para>Such a string is not valid Unicode: show <see cref="ToDisplay"/>, and store <see cref="GetBytes"/>.</para>
/// </remarks>
public static class SftpPath
{
    private const char FirstByte = '\uDC80';
    private const char LastByte = '\uDCFF';

    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    /// <summary>Whether the path is UTF-8 on the wire, as nearly all are.</summary>
    public static bool IsUtf8(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        for (var rest = path.AsSpan(); IndexOfSurrogate(rest) is >= 0 and var i;)
        {
            rest = rest[i..];
            if (Rune.DecodeFromUtf16(rest, out _, out var length) != OperationStatus.Done)
            {
                return false;
            }

            rest = rest[length..];
        }

        return true;
    }

    /// <summary>The path that has these bytes.</summary>
    public static string FromBytes(ReadOnlySpan<byte> bytes)
    {
        try
        {
            return StrictUtf8.GetString(bytes);
        }
        catch (DecoderFallbackException)
        {
            // Below.
        }

        var path = new StringBuilder(bytes.Length);
        Span<char> chars = stackalloc char[2];
        while (!bytes.IsEmpty)
        {
            var isText = Rune.DecodeFromUtf8(bytes, out var rune, out var length) == OperationStatus.Done;
            if (isText)
            {
                path.Append(chars[..rune.EncodeToUtf16(chars)]);
            }
            else
            {
                foreach (var value in bytes[..length])
                {
                    path.Append((char)(0xDC00 | value));
                }
            }

            bytes = bytes[length..];
        }

        return path.ToString();
    }

    /// <summary>The bytes of the path on the wire.</summary>
    /// <exception cref="EncoderFallbackException">The path has half a character that stands for no byte.</exception>
    public static byte[] GetBytes(string path)
    {
        if (IsUtf8(path))
        {
            return StrictUtf8.GetBytes(path);
        }

        var bytes = new ArrayBufferWriter<byte>(path.Length + 16);
        for (var rest = path.AsSpan(); !rest.IsEmpty;)
        {
            var isText = Rune.DecodeFromUtf16(rest, out var rune, out var length) == OperationStatus.Done;
            if (isText)
            {
                bytes.Advance(rune.EncodeToUtf8(bytes.GetSpan(4)));
            }
            else if (rest[0] is >= FirstByte and <= LastByte)
            {
                bytes.Write([(byte)rest[0]]);
            }
            else
            {
                // Throws.
                _ = StrictUtf8.GetByteCount(rest[..length]);
            }

            rest = rest[length..];
        }

        return bytes.WrittenSpan.ToArray();
    }

    /// <summary>
    /// The path to show, to people or in a log: itself when it is UTF-8. In one with other bytes, those are <c>\xE9</c> and a
    /// backslash is <c>\\</c>. For no two paths to be shown alike, so is the odd one in UTF-8 with such an escape in it (a
    /// backslash, an <c>x</c> and two digits from <c>80</c> to <c>FF</c>).
    /// </summary>
    public static string ToDisplay(string path)
    {
        if (IsUtf8(path) && !HasEscape(path))
        {
            return path;
        }

        var shown = new StringBuilder(path.Length + 16);
        for (var rest = path.AsSpan(); !rest.IsEmpty;)
        {
            var isText = Rune.DecodeFromUtf16(rest, out _, out var length) == OperationStatus.Done;
            if (!isText && rest[0] is >= FirstByte and <= LastByte)
            {
                shown.Append("\\x").Append(((byte)rest[0]).ToString("X2", null));
            }
            else
            {
                shown.Append(rest[0] == '\\' ? "\\" : "").Append(rest[..length]);
            }

            rest = rest[length..];
        }

        return shown.ToString();
    }

    internal static string ReadSshPath(this scoped ref WireReader reader) => FromBytes(reader.ReadSshBytes());

    internal static void WriteSshPath(this WireWriter writer, string path)
    {
        if (IsUtf8(path))
        {
            writer.WriteSshString(path);
        }
        else
        {
            writer.WriteSshBytes(GetBytes(path));
        }
    }

    private static int IndexOfSurrogate(ReadOnlySpan<char> text) => text.IndexOfAnyInRange('\uD800', '\uDFFF');

    /// <summary>Whether something in the text looks like the escape of a byte.</summary>
    private static bool HasEscape(string text)
    {
        for (var i = text.IndexOf("\\x", StringComparison.Ordinal); i >= 0; i = text.IndexOf("\\x", i + 1, StringComparison.Ordinal))
        {
            if (i + 3 < text.Length
                && text[i + 2] is ('8' or '9' or (>= 'A' and <= 'F'))
                && char.IsAsciiHexDigitUpper(text[i + 3]))
            {
                return true;
            }
        }

        return false;
    }
}
