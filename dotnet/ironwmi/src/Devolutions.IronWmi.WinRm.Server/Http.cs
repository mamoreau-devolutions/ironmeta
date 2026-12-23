using System.Globalization;
using System.Text;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronWmi.WinRm.Server;

/// <summary>A request that the server cannot take as HTTP, with the status that says so.</summary>
internal sealed class BadRequestException(string status, string message) : WireFormatException(message)
{
    /// <summary>Such as <c>400 Bad Request</c>.</summary>
    public string Status { get; } = status;

    public static BadRequestException Bad(string message) => new("400 Bad Request", message);
}

/// <summary>An HTTP request.</summary>
internal sealed record HttpRequest(
    string Method, string Target, IReadOnlyList<(string Name, string Value)> Headers, byte[] Body)
{
    public string? Header(string name) => HttpMessage.Header(Headers, name);

    public bool HasContentType(string prefix) =>
        Header("content-type")?.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) == true;
}

/// <summary>HTTP/1.1 messages.</summary>
internal static class HttpMessage
{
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

    /// <summary>The header fields of a request head, without its final empty line.</summary>
    public static List<(string Name, string Value)> ParseHead(string head)
    {
        var lines = head.Split("\r\n");
        if (lines.Any(line => line.AsSpan().ContainsAny('\r', '\n', '\0')))
        {
            throw BadRequestException.Bad("a control character in the request head");
        }

        var fields = lines[0].Split(' ');
        if (fields.Length != 3 || fields[0].Length == 0 || !fields[2].StartsWith("HTTP/1.", StringComparison.Ordinal))
        {
            throw BadRequestException.Bad("malformed request line");
        }

        var headers = new List<(string Name, string Value)>();
        foreach (var line in lines.Skip(1))
        {
            // White space in a name is a continuation line, or a field that others may read differently (RFC 9112 5).
            var colon = line.IndexOf(':', StringComparison.Ordinal);
            if (colon <= 0 || line.AsSpan(0, colon).ContainsAny(' ', '\t'))
            {
                throw BadRequestException.Bad("malformed header field");
            }

            headers.Add((line[..colon], line[(colon + 1)..].Trim(' ', '\t')));
        }

        return headers;
    }

    /// <summary>
    /// The length of a request's body (RFC 9112 6.3). Only one framing is accepted: with <c>Transfer-Encoding</c>, or a
    /// <c>Content-Length</c> that is not a number or not the same everywhere, a proxy in front could see the end of the
    /// request elsewhere, and let another one through inside it.
    /// </summary>
    public static int BodyLength(IReadOnlyList<(string Name, string Value)> headers, int maximum)
    {
        if (Header(headers, "transfer-encoding") is not null)
        {
            throw new BadRequestException("501 Not Implemented", "Transfer-Encoding is not supported");
        }

        int? length = null;
        foreach (var (_, text) in headers.Where(h => h.Name.Equals("content-length", StringComparison.OrdinalIgnoreCase)))
        {
            // Digits only, without a sign.
            if (text.Length == 0 || text.AsSpan().ContainsAnyExceptInRange('0', '9'))
            {
                throw BadRequestException.Bad("invalid Content-Length");
            }

            if (!int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var value) || value > maximum)
            {
                throw new BadRequestException("413 Content Too Large", "request body too large");
            }

            if (length is not null && length != value)
            {
                throw BadRequestException.Bad("conflicting Content-Length fields");
            }

            length = value;
        }

        return length ?? 0;
    }

    public static byte[] Response(string status, IEnumerable<(string Name, string Value)> headers, ReadOnlySpan<byte> body) =>
        Message(status, ("Content-Length", body.Length.ToString(CultureInfo.InvariantCulture)), headers, body);

    /// <summary>The start of a response whose body comes in chunks (RFC 9112 7.1), with the first one.</summary>
    public static byte[] ChunkedResponse(
        string status, IEnumerable<(string Name, string Value)> headers, ReadOnlySpan<byte> body) =>
        Message(status, ("Transfer-Encoding", "chunked"), headers, Chunk(body));

    /// <summary>A chunk; the empty one ends the body.</summary>
    public static byte[] Chunk(ReadOnlySpan<byte> data) =>
        [.. Encoding.ASCII.GetBytes($"{data.Length:x}\r\n"), .. data, .. "\r\n"u8];

    private static byte[] Message(
        string status,
        (string Name, string Value) framing,
        IEnumerable<(string Name, string Value)> headers,
        ReadOnlySpan<byte> body)
    {
        var head = new StringBuilder();
        head.Append("HTTP/1.1 ").Append(status).Append("\r\nServer: ironwmi-server\r\n")
            .Append(framing.Name).Append(": ").Append(framing.Value).Append("\r\n");
        foreach (var (name, value) in headers)
        {
            head.Append(name).Append(": ").Append(value).Append("\r\n");
        }

        var bytes = Encoding.UTF8.GetBytes(head.Append("\r\n").ToString());
        var message = new byte[bytes.Length + body.Length];
        bytes.CopyTo(message, 0);
        body.CopyTo(message.AsSpan(bytes.Length));
        return message;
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

    /// <summary>
    /// The text of a request envelope: UTF-8, or UTF-16 after its byte order mark, as Windows clients send encrypted
    /// messages.
    /// </summary>
    public static string EnvelopeText(ReadOnlySpan<byte> body) => body switch
    {
        [0xFF, 0xFE, .. var rest] => Encoding.Unicode.GetString(rest[..(rest.Length & ~1)]),
        [0xFE, 0xFF, .. var rest] => Encoding.BigEndianUnicode.GetString(rest[..(rest.Length & ~1)]),
        [0xEF, 0xBB, 0xBF, .. var rest] => Encoding.UTF8.GetString(rest),
        _ => Encoding.UTF8.GetString(body),
    };
}

/// <summary>
/// Reads the requests of a connection. A read may be under way between two requests, which is how a client that goes away
/// is noticed while its request is answered.
/// </summary>
internal sealed class RequestReader(Stream stream, int maxBody, CancellationToken cancellationToken)
{
    /// <summary>
    /// The largest request head. With the largest body, it is also what is kept of the next requests while one is answered.
    /// </summary>
    private const int MaxHead = 64 * 1024;

    private const int ReadSize = 8192;

    private byte[] _buffer = new byte[ReadSize];
    private int _start;
    private int _end;
    private Task<int>? _read;

    private int Length => _end - _start;

    /// <summary>The read under way, or null.</summary>
    public Task? Reading => _read;

    /// <summary>Whether the client closed the connection.</summary>
    public bool HasEnded { get; private set; }

    /// <summary>The next request; null when the connection ended instead.</summary>
    /// <param name="idle">Gives up waiting for the client.</param>
    public async ValueTask<HttpRequest?> ReadAsync(CancellationToken idle)
    {
        int end;
        var from = 0;
        while ((end = _buffer.AsSpan(_start + from, Length - from).IndexOf("\r\n\r\n"u8)) < 0)
        {
            if (Length > MaxHead)
            {
                throw new BadRequestException("431 Request Header Fields Too Large", "request head too large");
            }

            from = Math.Max(0, Length - 3);
            if (!await FillAsync(idle).ConfigureAwait(false))
            {
                return null;
            }
        }

        end += from;
        var head = Encoding.UTF8.GetString(_buffer, _start, end);
        var headers = HttpMessage.ParseHead(head);
        var line = head.Split(' ', 3);
        var length = HttpMessage.BodyLength(headers, maxBody);
        _start += end + 4;

        // The buffer grows with what comes, not with what the client announced.
        while (Length < length)
        {
            if (!await FillAsync(idle).ConfigureAwait(false))
            {
                return null;
            }
        }

        var body = _buffer.AsSpan(_start, length).ToArray();
        _start += length;
        return new HttpRequest(line[0], line[1], headers, body);
    }

    /// <summary>
    /// Cancels <paramref name="request"/> if the client closes the connection before <paramref name="answered"/>. What it
    /// sends meanwhile is kept, up to the size of one request: beyond, the connection ends too.
    /// </summary>
    public async Task WatchAsync(CancellationTokenSource request, Task answered)
    {
        while (true)
        {
            var read = StartRead();
            if (!read.IsCompleted && await Task.WhenAny(read, answered).ConfigureAwait(false) != read)
            {
                // The read stays under way, for the next request.
                return;
            }

            bool more;
            try
            {
                more = await FillAsync(CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception)
            {
                more = false;
            }

            // One that sends more than a whole request meanwhile does not wait for its answers, and could hide that it left.
            if (!more || Length > MaxHead + maxBody)
            {
                HasEnded = true;
                await request.CancelAsync().ConfigureAwait(false);
                return;
            }
        }
    }

    /// <summary>Forgets the read under way: the stream is closed.</summary>
    public void Abandon() => _read?.ContinueWith(
        static read => _ = read.Exception,
        CancellationToken.None,
        TaskContinuationOptions.OnlyOnFaulted,
        TaskScheduler.Default);

    private async ValueTask<bool> FillAsync(CancellationToken idle)
    {
        if (HasEnded)
        {
            return false;
        }

        var count = await StartRead().WaitAsync(idle).ConfigureAwait(false);
        _read = null;
        _end += count;
        HasEnded = count == 0;
        return count > 0;
    }

    private Task<int> StartRead()
    {
        if (_read is null)
        {
            MakeRoom();
            _read = stream.ReadAsync(_buffer.AsMemory(_end), cancellationToken).AsTask();
        }

        return _read;
    }

    private void MakeRoom()
    {
        if (Length == 0)
        {
            _start = _end = 0;
            if (_buffer.Length > MaxHead)
            {
                _buffer = new byte[ReadSize];
            }
        }
        else if (_end == _buffer.Length)
        {
            if (_start > 0)
            {
                Buffer.BlockCopy(_buffer, _start, _buffer, 0, Length);
                _end -= _start;
                _start = 0;
            }
            else
            {
                Array.Resize(ref _buffer, _buffer.Length * 2);
            }
        }
    }
}
