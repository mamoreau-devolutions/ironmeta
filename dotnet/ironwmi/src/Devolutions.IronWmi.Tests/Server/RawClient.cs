using System.Globalization;
using System.Net;
using System.Text;
using Devolutions.IronMeta.Security;
using Devolutions.IronWmi.WsMan;

namespace Devolutions.IronWmi.Tests.Server;

/// <summary>A response, as it came.</summary>
internal sealed record RawResponse(int Status, IReadOnlyList<(string Name, string Value)> Headers, byte[] Body)
{
    public IEnumerable<string> Values(string name) =>
        Headers.Where(h => h.Name.Equals(name, StringComparison.OrdinalIgnoreCase)).Select(h => h.Value);

    public string Text => Encoding.UTF8.GetString(Body);
}

/// <summary>An HTTP client that sends what a test tells it to, right or wrong.</summary>
internal sealed class RawClient(Stream stream) : IAsyncDisposable
{
    public const string Soap = "Content-Type: application/soap+xml;charset=UTF-8";

    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(60);

    private ISecurityContext? _security;

    public static string Basic(string user, string password) =>
        $"Authorization: Basic {Convert.ToBase64String(Encoding.UTF8.GetBytes($"{user}:{password}"))}";

    public async Task SendAsync(byte[] body, params string[] fields)
    {
        var head = new StringBuilder("POST /wsman HTTP/1.1\r\nHost: server\r\n");
        foreach (var field in fields)
        {
            head.Append(field).Append("\r\n");
        }

        head.Append(CultureInfo.InvariantCulture, $"Content-Length: {body.Length}\r\n\r\n");
        await WriteAsync([.. Encoding.ASCII.GetBytes(head.ToString()), .. body]);
    }

    public async Task WriteAsync(byte[] data)
    {
        await stream.WriteAsync(data);
        await stream.FlushAsync();
    }

    /// <summary>The next response; null when the server closed the connection.</summary>
    public async Task<RawResponse?> ReceiveAsync()
    {
        using var limit = new CancellationTokenSource(Limit);
        var head = new List<byte>();
        var octet = new byte[1];
        while (!head.TakeLast(4).SequenceEqual("\r\n\r\n"u8.ToArray()))
        {
            try
            {
                if (await stream.ReadAsync(octet, limit.Token) == 0)
                {
                    return null;
                }
            }
            catch (IOException)
            {
                return null;
            }

            head.Add(octet[0]);
        }

        var lines = Encoding.ASCII.GetString([.. head]).Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
        var headers = lines.Skip(1).Select(l => l.Split(": ", 2)).Select(l => (l[0], l[1])).ToList();
        var length = headers.Single(h => h.Item1 == "Content-Length").Item2;
        var body = new byte[int.Parse(length, CultureInfo.InvariantCulture)];
        await stream.ReadExactlyAsync(body, limit.Token);
        return new(int.Parse(lines[0].Split(' ')[1], CultureInfo.InvariantCulture), headers, body);
    }

    /// <summary>The next chunk of a response, after its head when it is the first one.</summary>
    public async Task<(string Head, string Chunk)> ReceiveChunkAsync(bool hasHead = true)
    {
        using var limit = new CancellationTokenSource(Limit);
        var head = hasHead ? await LineAsync("\r\n\r\n") : "";
        var length = int.Parse(await LineAsync("\r\n"), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
        var chunk = new byte[length + 2];
        await stream.ReadExactlyAsync(chunk, limit.Token);
        return (head, Encoding.UTF8.GetString(chunk, 0, length));

        async Task<string> LineAsync(string end)
        {
            var line = new StringBuilder();
            var octet = new byte[1];
            while (!line.ToString().EndsWith(end, StringComparison.Ordinal))
            {
                await stream.ReadExactlyAsync(octet, limit.Token);
                line.Append((char)octet[0]);
            }

            return line.ToString()[..^2];
        }
    }

    public async Task<RawResponse> ExchangeAsync(byte[] body, params string[] fields)
    {
        await SendAsync(body, fields);
        return await ReceiveAsync() ?? throw new IOException("the server closed the connection");
    }

    /// <summary>
    /// Authenticates with NTLM, and sends <paramref name="message"/>, encrypted, with the last token; no message for null.
    /// </summary>
    public async Task<RawResponse> AuthenticateAsync(byte[]? message = null, string password = TestServer.Password)
    {
        _security?.Dispose();
        _security = SspiSecurityContextFactory.Instance.CreateClient(new ClientSecurityOptions
        {
            Package = SecurityPackage.Ntlm,
            Credential = new NetworkCredential("alice", password),
            TargetName = "HTTP/server",
        });
        var step = await _security.StepAsync(default);
        var response = await ExchangeAsync([], Token(step));
        if (response.Status != 401)
        {
            return response;
        }

        var challenge = response.Values("WWW-Authenticate").Single()["Negotiate ".Length..];
        step = await _security.StepAsync(Convert.FromBase64String(challenge));
        return message is null
            ? await ExchangeAsync([], Token(step))
            : await ExchangeAsync(Encrypt(message), Token(step), $"Content-Type: {Encryption.ContentType(Encryption.Protocol.Spnego)}");
    }

    public Task<RawResponse> ExchangeEncryptedAsync(byte[] message) =>
        ExchangeAsync(Encrypt(message), $"Content-Type: {Encryption.ContentType(Encryption.Protocol.Spnego)}");

    public byte[] Encrypt(byte[] message)
    {
        var data = message.ToArray();
        var signature = _security!.Seal(default, data, default);
        return Encryption.Encode(Encryption.Protocol.Spnego, message.Length, signature, data);
    }

    public string Decrypt(RawResponse response)
    {
        var part = Encryption.Decode(response.Body);
        var data = part.Sealed.ToArray();
        _security!.Unseal(default, data, default, part.Signature.Span);
        return Encoding.UTF8.GetString(data);
    }

    public async ValueTask DisposeAsync()
    {
        _security?.Dispose();
        await stream.DisposeAsync();
    }

    private static string Token(SecurityStep step) => $"Authorization: Negotiate {Convert.ToBase64String(step.Token.Span)}";
}
