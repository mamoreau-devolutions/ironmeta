using System.Globalization;
using System.Text;

namespace Devolutions.IronWmi.WinRm;

/// <summary>An HTTP response.</summary>
/// <param name="Status">The status code.</param>
/// <param name="Headers">The header fields, in order.</param>
/// <param name="Body">The body, de-chunked.</param>
/// <param name="Closes">
/// Whether the connection carries no other request: the server closes it, or sent more than it was asked.
/// </param>
internal sealed record HttpReply(
    int Status, IReadOnlyList<(string Name, string Value)> Headers, byte[] Body, bool Closes)
{
    /// <summary>The value of the first header field named <paramref name="name"/> (case ignored).</summary>
    public string? Header(string name) => Http.Header(Headers, name);

    /// <summary>The token after <paramref name="scheme"/> in <c>WWW-Authenticate</c>; null when it is absent or invalid.</summary>
    public byte[]? AuthenticationToken(string scheme)
    {
        foreach (var challenge in Challenges())
        {
            if (challenge.Length > scheme.Length
                && challenge[scheme.Length] == ' '
                && challenge.StartsWith(scheme, StringComparison.OrdinalIgnoreCase)
                && Http.DecodeBase64(challenge[(scheme.Length + 1)..]) is { } token)
            {
                return token;
            }
        }

        return null;
    }

    /// <summary>Whether <c>WWW-Authenticate</c> names <paramref name="scheme"/>.</summary>
    public bool Offers(string scheme) => Challenges().Any(c =>
        c.StartsWith(scheme, StringComparison.OrdinalIgnoreCase) && (c.Length == scheme.Length || c[scheme.Length] == ' '));

    private IEnumerable<string> Challenges() => Headers
        .Where(h => h.Name.Equals("www-authenticate", StringComparison.OrdinalIgnoreCase))
        .SelectMany(h => h.Value.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries));
}

/// <summary>HTTP/1.1 framing over a stream, with limits on what a response can make the client keep.</summary>
internal static class Http
{
    /// <summary>The largest response head.</summary>
    public const int MaxHead = 64 * 1024;

    /// <summary>The largest response body, unless the options say less.</summary>
    public const int MaxBody = 64 * 1024 * 1024;

    private const int ReadSize = 8192;

    public static string? Header(IReadOnlyList<(string Name, string Value)> headers, string name)
    {
        foreach (var (n, v) in headers)
        {
            if (n.Equals(name, StringComparison.OrdinalIgnoreCase))
            {
                return v;
            }
        }

        return null;
    }

    /// <summary>The items of the comma-separated lists in the fields named <paramref name="name"/>.</summary>
    private static IEnumerable<string> List(IEnumerable<(string Name, string Value)> headers, string name) => headers
        .Where(h => h.Name.Equals(name, StringComparison.OrdinalIgnoreCase))
        .SelectMany(h => h.Value.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries));

    /// <summary>The head and body of a <c>POST</c>.</summary>
    public static byte[] Request(
        string path,
        string host,
        string userAgent,
        IEnumerable<(string Name, string Value)> headers,
        ReadOnlySpan<byte> body)
    {
        var head = new StringBuilder();
        head.Append("POST ").Append(path).Append(" HTTP/1.1\r\nHost: ").Append(host)
            .Append("\r\nUser-Agent: ").Append(userAgent)
            .Append("\r\nConnection: Keep-Alive\r\nContent-Length: ")
            .Append(body.Length.ToString(CultureInfo.InvariantCulture)).Append("\r\n");
        foreach (var (name, value) in headers)
        {
            head.Append(name).Append(": ").Append(value).Append("\r\n");
        }

        head.Append("\r\n");
        var length = Encoding.UTF8.GetByteCount(head.ToString());
        var message = new byte[length + body.Length];
        Encoding.UTF8.GetBytes(head.ToString(), message);
        body.CopyTo(message.AsSpan(length));
        return message;
    }

    /// <summary>
    /// Reads one response. Throws
    /// <see cref="ClosedBeforeReplyException"/> when the connection ended without one. A success of a <c>CONNECT</c> has no
    /// body, whatever its fields say, and the connection is then the tunnel (RFC 9110 9.3.6).
    /// </summary>
    public static async ValueTask<HttpReply> ReadReplyAsync(
        ReadAhead stream, int maxBody, CancellationToken cancellationToken, bool isConnect = false)
    {
        var reader = new Reader(stream);

        // Interim responses and trailers count: a server could send them for ever.
        var head = 0;
        while (true)
        {
            var end = await reader.FindAsync("\r\n\r\n"u8.ToArray(), MaxHead, "response head", cancellationToken)
                .ConfigureAwait(false);
            head += end + 4;
            if (head > MaxHead)
            {
                throw WinRmException.Protocol("response head too long");
            }

            var lines = Encoding.UTF8.GetString(reader.Take(end)).Split("\r\n");
            reader.Take(4);

            // Values of fields go back to the server (those of a Digest challenge): a lone LF would end a line there.
            if (lines.Any(line => line.AsSpan().ContainsAny('\r', '\n', '\0')))
            {
                throw WinRmException.Protocol("a control character in the response head");
            }

            var fields = lines[0].Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (fields.Length < 2
                || !fields[0].StartsWith("HTTP/", StringComparison.Ordinal)
                || !int.TryParse(fields[1], NumberStyles.None, CultureInfo.InvariantCulture, out var status))
            {
                throw WinRmException.Protocol("malformed status line");
            }

            // An interim response (`100 Continue`) comes before the final one (RFC 9110 15.2).
            if (status is >= 100 and < 200)
            {
                continue;
            }

            var headers = new List<(string Name, string Value)>();
            foreach (var line in lines.Skip(1))
            {
                var colon = line.IndexOf(':', StringComparison.Ordinal);
                if (colon >= 0)
                {
                    headers.Add((line[..colon].Trim(), line[(colon + 1)..].Trim()));
                }
            }

            if (isConnect && status is >= 200 and < 300)
            {
                return new HttpReply(status, headers, [], reader.Length > 0);
            }

            // HTTP/1.0 closes the connection unless it says otherwise.
            var options = List(headers, "connection").ToList();
            var closes = options.Contains("close", StringComparer.OrdinalIgnoreCase)
                || (fields[0] == "HTTP/1.0" && !options.Contains("keep-alive", StringComparer.OrdinalIgnoreCase));
            var (body, isToEnd) = await ReadBodyAsync(reader, status, headers, maxBody, MaxHead - head, cancellationToken)
                .ConfigureAwait(false);

            // More than was asked: it would be read as the answer to the next request.
            return new HttpReply(status, headers, body, closes || isToEnd || reader.Length > 0);
        }
    }

    /// <summary>The body, and whether it ran to the end of the connection.</summary>
    private static async ValueTask<(byte[] Body, bool IsToEnd)> ReadBodyAsync(
        Reader reader,
        int status,
        List<(string Name, string Value)> headers,
        int maxBody,
        int maxTrailer,
        CancellationToken cancellationToken)
    {
        // No body by definition (RFC 9112 6.3).
        if (status is 204 or 304)
        {
            return ([], false);
        }

        var codings = List(headers, "transfer-encoding")
            .Where(coding => !coding.Equals("identity", StringComparison.OrdinalIgnoreCase))
            .ToList();
        if (codings.Count > 0)
        {
            // Otherwise its end is not known, or it is not what it seems.
            return codings.Count == 1 && codings[0].Equals("chunked", StringComparison.OrdinalIgnoreCase)
                ? (await ReadChunkedAsync(reader, maxBody, maxTrailer, cancellationToken).ConfigureAwait(false), false)
                : throw WinRmException.Protocol("unsupported Transfer-Encoding");
        }

        long? announced = null;
        foreach (var (_, text) in headers.Where(h => h.Name.Equals("content-length", StringComparison.OrdinalIgnoreCase)))
        {
            // Digits only, without a sign.
            if (text.Length == 0
                || text.AsSpan().ContainsAnyExceptInRange('0', '9')
                || !long.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var length))
            {
                throw WinRmException.Protocol("invalid Content-Length");
            }

            if (length > maxBody)
            {
                throw WinRmException.Protocol("response body too large");
            }

            if (announced is not null && announced != length)
            {
                throw WinRmException.Protocol("conflicting Content-Length fields");
            }

            announced = length;
        }

        if (announced is { } size)
        {
            return (await reader.TakeAsync((int)size, "body", cancellationToken).ConfigureAwait(false), false);
        }

        // Otherwise the body runs to the end of the connection.
        while (await reader.FillAsync(cancellationToken).ConfigureAwait(false))
        {
            if (reader.Length > maxBody)
            {
                throw WinRmException.Protocol("response body too large");
            }
        }

        return (reader.Take(reader.Length), true);
    }

    private static async ValueTask<byte[]> ReadChunkedAsync(
        Reader reader, int maxBody, int maxTrailer, CancellationToken cancellationToken)
    {
        using var body = new MemoryStream();
        while (true)
        {
            var end = await reader.FindAsync("\r\n"u8.ToArray(), MaxHead, "chunk size line", cancellationToken)
                .ConfigureAwait(false);
            var line = Encoding.UTF8.GetString(reader.Take(end));
            reader.Take(2);
            var digits = line.Split(';')[0].Trim();
            if (!ulong.TryParse(digits, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var size))
            {
                throw WinRmException.Protocol("bad chunk size");
            }

            // Checked before reading, so that a hostile size does not make the client keep data without bound.
            if (size > (ulong)(maxBody - body.Length))
            {
                throw WinRmException.Protocol("response body too large");
            }

            if (size == 0)
            {
                break;
            }

            var chunk = await reader.TakeAsync((int)size + 2, "chunk", cancellationToken).ConfigureAwait(false);
            if (!chunk.AsSpan((int)size).SequenceEqual("\r\n"u8))
            {
                throw WinRmException.Protocol("a chunk longer than its size");
            }

            body.Write(chunk.AsSpan(0, (int)size));
        }

        // The fields after the last chunk (RFC 9112 7.1.2), then an empty line.
        while (true)
        {
            var end = await reader.FindAsync("\r\n"u8.ToArray(), MaxHead, "trailer", cancellationToken).ConfigureAwait(false);
            reader.Take(end + 2);
            maxTrailer -= end + 2;
            if (maxTrailer < 0)
            {
                throw WinRmException.Protocol("trailer too long");
            }

            if (end == 0)
            {
                return body.ToArray();
            }
        }
    }

    /// <summary>Base64 with optional padding; null when invalid.</summary>
    public static byte[]? DecodeBase64(string text)
    {
        text = text.Trim().TrimEnd('=');
        if (text.Length % 4 == 1 || text.AsSpan().ContainsAny(" \t\r\n"))
        {
            return null;
        }

        var bytes = new byte[(text.Length * 3 / 4) + 3];
        return Convert.TryFromBase64String(text.PadRight((text.Length + 3) / 4 * 4, '='), bytes, out var written)
            ? bytes[..written]
            : null;
    }

    /// <summary>What was read of the connection and not used yet.</summary>
    private sealed class Reader(ReadAhead stream)
    {
        private byte[] _buffer = new byte[ReadSize];
        private int _start;
        private int _end;
        private bool _received;

        public int Length => _end - _start;

        public async ValueTask<bool> FillAsync(CancellationToken cancellationToken)
        {
            if (_end == _buffer.Length)
            {
                if (_start > 0)
                {
                    Buffer.BlockCopy(_buffer, _start, _buffer, 0, Length);
                }
                else
                {
                    Array.Resize(ref _buffer, _buffer.Length * 2);
                }

                _end -= _start;
                _start = 0;
            }

            int read;
            try
            {
                read = await stream.ReadAsync(_buffer.AsMemory(_end), cancellationToken).ConfigureAwait(false);
            }
            catch (IOException e) when (!_received)
            {
                throw new ClosedBeforeReplyException(e);
            }

            _received |= read > 0;
            _end += read;
            return read > 0;
        }

        /// <summary>The position of <paramref name="marker"/>, once it came.</summary>
        public async ValueTask<int> FindAsync(byte[] marker, int limit, string what, CancellationToken cancellationToken)
        {
            var from = 0;
            while (true)
            {
                var found = _buffer.AsSpan(_start + from, Length - from).IndexOf(marker);
                if (found >= 0)
                {
                    return found + from;
                }

                if (Length > limit)
                {
                    throw WinRmException.Protocol($"{what} too long");
                }

                from = Math.Max(0, Length - marker.Length + 1);
                if (!await FillAsync(cancellationToken).ConfigureAwait(false))
                {
                    throw _received
                        ? new EndOfStreamException($"connection closed in the {what}")
                        : new ClosedBeforeReplyException(null);
                }
            }
        }

        public byte[] Take(int count)
        {
            var bytes = _buffer.AsSpan(_start, count).ToArray();
            _start += count;
            return bytes;
        }

        public async ValueTask<byte[]> TakeAsync(int count, string what, CancellationToken cancellationToken)
        {
            // The buffer grows with what comes, not with what the peer announced.
            while (Length < count)
            {
                if (!await FillAsync(cancellationToken).ConfigureAwait(false))
                {
                    throw new EndOfStreamException($"connection closed in the {what}");
                }
            }

            return Take(count);
        }
    }
}

/// <summary>
/// The server closed the connection before any byte of the response. It may have processed the request.
/// </summary>
internal sealed class ClosedBeforeReplyException(Exception? innerException)
    : IOException("connection closed before the response", innerException);

/// <summary>The connection failed before the request was written whole: the server did not process it.</summary>
internal sealed class NotSentException(Exception innerException)
    : IOException("connection closed before the request was sent", innerException);
