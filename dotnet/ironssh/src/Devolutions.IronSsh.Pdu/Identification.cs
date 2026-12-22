using System.Text;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSsh.Pdu;

/// <summary>
/// An identification line (RFC 4253 section 4.2), such as <c>SSH-2.0-OpenSSH_9.6 Ubuntu-3</c>.
/// </summary>
/// <param name="SoftwareVersion">The software's name and version, without spaces or <c>-</c>.</param>
/// <param name="Comments">What follows the first space.</param>
/// <param name="ProtoVersion"><c>2.0</c>, or <c>1.99</c> for a server that also speaks SSH-1.</param>
public sealed record Identification(string SoftwareVersion, string? Comments = null, string ProtoVersion = "2.0")
{
    /// <summary>The largest line, CR LF included.</summary>
    public const int MaxLength = 255;

    /// <summary>
    /// The largest line a server may send before its identification. The RFC sets no limit; this one bounds the buffering.
    /// </summary>
    public const int MaxOtherLineLength = 8192;

    /// <summary>Whether the peer speaks SSH-2.</summary>
    public bool IsSsh2 => ProtoVersion is "2.0" or "1.99";

    /// <summary>The line without CR LF: <c>V_C</c> or <c>V_S</c> of the exchange hash.</summary>
    public string ToLine() =>
        Comments is null ? $"SSH-{ProtoVersion}-{SoftwareVersion}" : $"SSH-{ProtoVersion}-{SoftwareVersion} {Comments}";

    public override string ToString() => ToLine();

    /// <summary>The line with CR LF, to send.</summary>
    public byte[] ToArray()
    {
        if (SoftwareVersion.Length == 0
            || !IsPrintable(ProtoVersion)
            || !IsPrintable(SoftwareVersion)
            || Comments?.AsSpan().ContainsAny('\r', '\n') == true)
        {
            throw new InvalidOperationException("the identification has characters that are not allowed");
        }

        var line = SshWire.StrictUtf8.GetBytes(ToLine() + "\r\n");
        return line.Length <= MaxLength
            ? line
            : throw new InvalidOperationException("the identification is longer than 255 bytes");

        static bool IsPrintable(string text) => text.All(c => c is > ' ' and <= '~' and not '-');
    }

    /// <summary>
    /// Parses a line without its end. The software version goes up to the first space: it may contain <c>-</c>, which the
    /// RFC forbids but several implementations send.
    /// </summary>
    public static Identification Parse(ReadOnlySpan<byte> line)
    {
        string text;
        try
        {
            text = SshWire.StrictUtf8.GetString(line);
        }
        catch (DecoderFallbackException e)
        {
            throw new WireFormatException("the identification is not UTF-8", e);
        }

        var dash = text.StartsWith("SSH-", StringComparison.Ordinal) ? text.IndexOf('-', 4) : -1;
        if (dash < 0)
        {
            throw new WireFormatException("not an SSH identification");
        }

        var rest = text[(dash + 1)..];
        var space = rest.IndexOf(' ');
        var software = space < 0 ? rest : rest[..space];
        if (dash == 4 || software.Length == 0)
        {
            throw new WireFormatException("the identification has an empty version");
        }

        return new Identification(software, space < 0 ? null : rest[(space + 1)..], text[4..dash]);
    }

    /// <summary>
    /// Reads the next line of the version exchange; false until a whole line is there. Lines end with CR LF, or a lone
    /// LF. Only a server may send other lines before its identification: a server must reject them.
    /// </summary>
    /// <param name="source">The bytes received.</param>
    /// <param name="identification">The identification, or null for another line.</param>
    /// <param name="consumed">The size of the line, with its end.</param>
    public static bool TryReadLine(ReadOnlySpan<byte> source, out Identification? identification, out int consumed)
    {
        identification = null;
        consumed = 0;
        var isIdentification = source.StartsWith("SSH-"u8);
        var limit = isIdentification ? MaxLength : MaxOtherLineLength;
        var end = source[..Math.Min(source.Length, limit)].IndexOf((byte)'\n');
        if (end < 0)
        {
            return source.Length < limit
                ? false
                : throw new WireFormatException($"no end of line within {limit} bytes");
        }

        consumed = end + 1;
        if (isIdentification)
        {
            var line = source[..end];
            identification = Parse(line.EndsWith("\r"u8) ? line[..^1] : line);
        }

        return true;
    }
}
