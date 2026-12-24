using System.Text;

namespace Devolutions.IronRdWeb.Pdu;

/// <summary>The encoding of an <see cref="RdpFile"/>.</summary>
public enum RdpEncoding
{
    Utf8,
    Utf8WithMark,

    /// <summary>Little endian, with its mark: as Windows saves the files.</summary>
    Utf16,
}

/// <summary>The text of a file, in UTF-8 or, with a byte order mark, in UTF-16.</summary>
internal static class FileText
{
    private static readonly UTF8Encoding Utf8 = new(false, true);

    public static (RdpEncoding Encoding, string Text) Decode(string what, ReadOnlySpan<byte> bytes)
    {
        try
        {
            return bytes switch
            {
                [0xFF, 0xFE, .. var rest] =>
                    (RdpEncoding.Utf16, new UnicodeEncoding(false, false, true).GetString(rest)),
                [0xFE, 0xFF, .. var rest] =>
                    (RdpEncoding.Utf16, new UnicodeEncoding(true, false, true).GetString(rest)),
                [0xEF, 0xBB, 0xBF, .. var rest] => (RdpEncoding.Utf8WithMark, Utf8.GetString(rest)),
                _ => (RdpEncoding.Utf8, Utf8.GetString(bytes)),
            };
        }
        catch (DecoderFallbackException)
        {
            throw FeedException.Malformed(what, "neither UTF-8 nor UTF-16");
        }
    }

    public static byte[] Encode(RdpEncoding encoding, string text) => encoding switch
    {
        RdpEncoding.Utf8 => Encoding.UTF8.GetBytes(text),
        RdpEncoding.Utf8WithMark => [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(text)],
        _ => [0xFF, 0xFE, .. Encoding.Unicode.GetBytes(text)],
    };
}
