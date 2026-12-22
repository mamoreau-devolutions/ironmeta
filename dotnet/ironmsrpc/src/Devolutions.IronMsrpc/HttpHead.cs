using System.Globalization;
using System.Text;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronMsrpc;

/// <summary>The first line and the headers of an HTTP/1.1 request or response.</summary>
internal sealed class HttpHead
{
    /// <summary>The longest head, and the longest body of an authentication message.</summary>
    private const int MaxLength = 16 * 1024;

    private readonly List<(string Name, string Value)> _headers = [];

    private HttpHead(string firstLine) => FirstLine = firstLine;

    public string FirstLine { get; }

    /// <summary>The status of a response; 0 for a request.</summary>
    public int Status { get; private init; }

    /// <summary>Reads a head, and nothing after it: PDUs follow. Null at the end of the stream.</summary>
    public static async ValueTask<HttpHead?> ReadAsync(Stream stream, CancellationToken cancellationToken)
    {
        var buffer = new byte[1024];
        var length = 0;
        while (!buffer.AsSpan(0, length).EndsWith("\r\n\r\n"u8))
        {
            if (length == buffer.Length)
            {
                if (length >= MaxLength)
                {
                    throw new WireFormatException("the HTTP header is too long");
                }

                Array.Resize(ref buffer, length * 2);
            }

            if (await stream.ReadAsync(buffer.AsMemory(length, 1), cancellationToken).ConfigureAwait(false) == 0)
            {
                return length == 0
                    ? null
                    : throw new EndOfStreamException("the connection ended in an HTTP header");
            }

            length++;
        }

        return Parse(Encoding.Latin1.GetString(buffer, 0, length));
    }

    /// <summary>The values of a header, in order.</summary>
    public IEnumerable<string> Values(string name) =>
        _headers.Where(h => h.Name.Equals(name, StringComparison.OrdinalIgnoreCase)).Select(h => h.Value);

    public long ContentLength()
    {
        var value = Values("Content-Length").FirstOrDefault();
        if (value is null)
        {
            return 0;
        }

        return long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var length)
            ? length
            : throw new WireFormatException("the Content-Length header is malformed");
    }

    /// <summary>Reads and drops the body of an authentication message, which is short.</summary>
    public async ValueTask SkipBodyAsync(Stream stream, CancellationToken cancellationToken)
    {
        var length = ContentLength();
        if (length > MaxLength)
        {
            throw new WireFormatException("the body of an HTTP authentication message is too long");
        }

        await stream.ReadExactlyAsync(new byte[length], cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The token of <paramref name="scheme"/> in the <c>WWW-Authenticate</c> headers; null without one.</summary>
    public byte[]? Challenge(string scheme)
    {
        foreach (var value in Values("WWW-Authenticate"))
        {
            var (name, token) = SplitCredentials(value);
            if (name.Equals(scheme, StringComparison.OrdinalIgnoreCase))
            {
                return token.Length == 0 ? null : DecodeToken(token);
            }
        }

        return null;
    }

    /// <summary>The scheme and the token of the <c>Authorization</c> header.</summary>
    public (string Scheme, byte[] Token)? Authorization()
    {
        if (Values("Authorization").FirstOrDefault() is not { } value)
        {
            return null;
        }

        var (scheme, token) = SplitCredentials(value);
        return (scheme, DecodeToken(token));
    }

    private static (string Scheme, string Token) SplitCredentials(string value)
    {
        var space = value.IndexOf(' ', StringComparison.Ordinal);
        return space < 0 ? (value, "") : (value[..space], value[(space + 1)..].Trim());
    }

    private static byte[] DecodeToken(string token)
    {
        try
        {
            return Convert.FromBase64String(token);
        }
        catch (FormatException e)
        {
            throw new WireFormatException("an HTTP authentication token is malformed", e);
        }
    }

    private static HttpHead Parse(string text)
    {
        var lines = text.Split("\r\n");
        var status = 0;
        if (lines[0].StartsWith("HTTP/", StringComparison.Ordinal))
        {
            var parts = lines[0].Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2
                || !int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out status)
                || status is < 100 or > 999)
            {
                throw new WireFormatException("the HTTP status line is malformed");
            }
        }

        var head = new HttpHead(lines[0]) { Status = status };
        foreach (var line in lines.AsSpan(1))
        {
            var colon = line.IndexOf(':', StringComparison.Ordinal);
            if (colon > 0)
            {
                head._headers.Add((line[..colon].Trim(), line[(colon + 1)..].Trim()));
            }
        }

        return head;
    }
}
