using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSsh;

/// <summary>What a <see cref="ProxyConnector"/> speaks with its proxy.</summary>
public enum ProxyKind
{
    /// <summary>SOCKS 4: IPv4 addresses only, so names are always resolved here.</summary>
    Socks4,

    /// <summary>SOCKS 4a, which takes names too.</summary>
    Socks4a,

    /// <summary>SOCKS 5 (RFC 1928), with a user name and password (RFC 1929) if there are any.</summary>
    Socks5,

    /// <summary>The <c>CONNECT</c> method of HTTP (RFC 9110), with a <c>Basic</c> login if there is one.</summary>
    Http,

    /// <summary>A host that connects on a line of text: see <see cref="ProxyConnector.TelnetCommand"/>.</summary>
    Telnet,
}

/// <summary>
/// Reaches servers through a proxy of the network: give it as <see cref="SshClientOptions.StreamConnector"/>. A refusal is an
/// <see cref="SshException"/> with the answer of the proxy, whose text is made printable.
/// </summary>
public sealed class ProxyConnector : IStreamConnector
{
    /// <summary>The largest header of an HTTP answer.</summary>
    private const int MaxHeader = 16 * 1024;

    /// <param name="kind">The protocol of the proxy.</param>
    /// <param name="host">The name or address of the proxy.</param>
    /// <param name="port">Its port: often 1080 for SOCKS, 3128 or 8080 for HTTP, 23 for Telnet.</param>
    public ProxyConnector(ProxyKind kind, string host, int port)
    {
        ArgumentException.ThrowIfNullOrEmpty(host);
        (Kind, Host, Port) = (kind, host, port);
    }

    public ProxyKind Kind { get; }

    /// <summary>The name or address of the proxy.</summary>
    public string Host { get; }

    public int Port { get; }

    /// <summary>
    /// The account on the proxy, null for none. SOCKS 4 only sends its user name. A domain goes in front of the name, as in
    /// <c>DOMAIN\user</c>. These protocols do not hide the password from the network.
    /// </summary>
    public NetworkCredential? Credential { get; init; }

    /// <summary>
    /// Whether to resolve the name of the server here, instead of leaving it to the proxy, which may know other names. Always
    /// so for <see cref="ProxyKind.Socks4"/>.
    /// </summary>
    public bool ResolvesLocally { get; init; }

    /// <summary>
    /// What <see cref="ProxyKind.Telnet"/> sends, as in PuTTY: with <c>%host</c>, <c>%port</c>, <c>%user</c>, <c>%pass</c>,
    /// <c>%proxyhost</c>, <c>%proxyport</c> and <c>%%</c>, and the escapes <c>\r</c>, <c>\n</c>, <c>\t</c>, <c>\\</c>,
    /// <c>\%</c> and <c>\xHH</c>. What the proxy answers before the server speaks is only shown if the server never does.
    /// </summary>
    public string TelnetCommand { get; init; } = @"connect %host %port\n";

    /// <summary>Reaches the proxy itself, directly by default. Another <see cref="ProxyConnector"/> makes a chain.</summary>
    public IStreamConnector StreamConnector { get; init; } = TcpStreamConnector.Instance;

    /// <inheritdoc/>
    public async ValueTask<ConnectedStream> ConnectAsync(
        string host, int port, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(host);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(port);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(port, ushort.MaxValue);
        if (host.Any(c => char.IsControl(c) || char.IsWhiteSpace(c)))
        {
            throw new ArgumentException("The name of the server has spaces or control characters.", nameof(host));
        }

        // Before the proxy is bothered: these refuse what it could not be told.
        var name = await GetNameAsync(host, cancellationToken).ConfigureAwait(false);
        var telnet = Kind == ProxyKind.Telnet ? GetTelnetCommand(name, port) : null;
        var (user, password) = GetAccount();

        Stream stream;
        try
        {
            stream = (await StreamConnector.ConnectAsync(Host, Port, cancellationToken).ConfigureAwait(false)).Stream;
        }
        catch (Exception e) when (e is IOException or SocketException)
        {
            throw Fail($"cannot be reached: {e.Message}", e);
        }

        try
        {
            switch (Kind)
            {
                case ProxyKind.Socks4 or ProxyKind.Socks4a:
                    await ConnectSocks4Async(stream, name, port, user, cancellationToken).ConfigureAwait(false);
                    break;
                case ProxyKind.Socks5:
                    await ConnectSocks5Async(stream, name, port, user, password, cancellationToken).ConfigureAwait(false);
                    break;
                case ProxyKind.Http:
                    await ConnectHttpAsync(stream, name, port, user, password, cancellationToken).ConfigureAwait(false);
                    break;
                default:
                    await SendAsync(stream, telnet!, cancellationToken).ConfigureAwait(false);
                    stream = new AnsweringStream(stream, (text, _) => new ValueTask<string>(
                        $"the proxy {Host}:{Port} ended the connection{(text.Length == 0 ? "" : $": {text}")}"));
                    break;
            }

            return new ConnectedStream(stream);
        }
        catch (Exception e)
        {
            await stream.DisposeAsync().ConfigureAwait(false);
            if (e is EndOfStreamException)
            {
                throw Fail("ended the connection without an answer", e);
            }

            if (e is (IOException and not SshException) or SocketException)
            {
                throw Fail($"failed: {e.Message}", e);
            }

            throw;
        }
    }

    private SshException Fail(string what, Exception? inner = null) =>
        new(SshError.Unreachable, $"the proxy {Host}:{Port} {what}", inner);

    private (string? User, string Password) GetAccount() => Credential switch
    {
        null or { UserName: "" } => (null, ""),
        { Domain: "" } => (Credential.UserName, Credential.Password),
        _ => ($@"{Credential.Domain}\{Credential.UserName}", Credential.Password),
    };

    /// <summary>The server as the proxy is told: its address, or its name in ASCII.</summary>
    private async Task<string> GetNameAsync(string host, CancellationToken cancellationToken)
    {
        var bare = host is ['[', .. var inner, ']'] ? inner : host;
        if (IPAddress.TryParse(bare, out var address) && (address.AddressFamily == AddressFamily.InterNetworkV6 || IsDotted(bare)))
        {
            return Kind == ProxyKind.Socks4 && address.AddressFamily != AddressFamily.InterNetwork
                ? throw new SshException(SshError.Unreachable, "SOCKS 4 has no IPv6 addresses")
                : address.ToString();
        }

        if (!ResolvesLocally && Kind != ProxyKind.Socks4)
        {
            return Ascii.IsValid(bare) ? bare : new IdnMapping().GetAscii(bare);
        }

        try
        {
            var family = Kind is ProxyKind.Socks4 or ProxyKind.Socks4a ? AddressFamily.InterNetwork : AddressFamily.Unspecified;
            return (await Dns.GetHostAddressesAsync(bare, family, cancellationToken).ConfigureAwait(false))[0].ToString();
        }
        catch (Exception e) when (e is SocketException or IndexOutOfRangeException)
        {
            throw new SshException(SshError.Unreachable, $"no address for {host}: {e.Message}", e);
        }

        // IPAddress also takes "1" and "0x7f.1", which may be names.
        static bool IsDotted(string text) => text.Count(c => c == '.') == 3 && text.All(c => c is '.' or (>= '0' and <= '9'));
    }

    private async Task ConnectSocks4Async(
        Stream stream, string host, int port, string? user, CancellationToken cancellationToken)
    {
        var request = new List<byte> { 4, 1, (byte)(port >> 8), (byte)port };
        var isAddress = IPAddress.TryParse(host, out var address) && address.AddressFamily == AddressFamily.InterNetwork
            && address.ToString() == host;
        request.AddRange(isAddress ? address!.GetAddressBytes() : [0, 0, 0, 1]);
        request.AddRange(Encode(user ?? "", "the user name"));
        request.Add(0);
        if (!isAddress)
        {
            request.AddRange(Encode(host, "the name of the server"));
            request.Add(0);
        }

        await SendAsync(stream, [.. request], cancellationToken).ConfigureAwait(false);
        var answer = await ReadAsync(stream, 8, cancellationToken).ConfigureAwait(false);
        if (answer[0] != 0)
        {
            throw Fail("does not speak SOCKS 4");
        }

        if (answer[1] != 0x5a)
        {
            throw Refuse(host, port, answer[1] switch
            {
                0x5b => "request rejected or failed (91)",
                0x5c => "it cannot reach the identd of this machine (92)",
                0x5d => "identd names another user (93)",
                var code => $"code {code}",
            });
        }
    }

    private async Task ConnectSocks5Async(
        Stream stream, string host, int port, string? user, string password, CancellationToken cancellationToken)
    {
        await SendAsync(stream, user is null ? [5, 1, 0] : [5, 2, 0, 2], cancellationToken).ConfigureAwait(false);
        var method = await ReadAsync(stream, 2, cancellationToken).ConfigureAwait(false);
        if (method[0] != 5)
        {
            throw Fail("does not speak SOCKS 5");
        }

        switch (method[1])
        {
            case 0:
                break;
            case 2 when user is not null:
                var (name, secret) = (Encode(user, "the user name"), Encode(password, "the password"));
                await SendAsync(stream, [1, (byte)name.Length, .. name, (byte)secret.Length, .. secret], cancellationToken)
                    .ConfigureAwait(false);
                var status = await ReadAsync(stream, 2, cancellationToken).ConfigureAwait(false);
                if (status[1] != 0)
                {
                    throw Fail($"refused the user name and password (status {status[1]})");
                }

                break;
            default:
                throw Fail(user is null ? "wants a login" : "takes no login with a user name and password");
        }

        byte[] destination = IPAddress.TryParse(host, out var address) && address.ToString() == host
            ? [(byte)(address.AddressFamily == AddressFamily.InterNetwork ? 1 : 4), .. address.GetAddressBytes()]
            : [3, (byte)Encode(host, "the name of the server").Length, .. Encode(host, "the name of the server")];
        await SendAsync(stream, [5, 1, 0, .. destination, (byte)(port >> 8), (byte)port], cancellationToken).ConfigureAwait(false);
        var answer = await ReadAsync(stream, 4, cancellationToken).ConfigureAwait(false);
        if (answer[0] != 5)
        {
            throw Fail("does not speak SOCKS 5");
        }

        if (answer[1] != 0)
        {
            throw Refuse(host, port, answer[1] switch
            {
                1 => "general failure (1)",
                2 => "not allowed by its rules (2)",
                3 => "network unreachable (3)",
                4 => "host unreachable (4)",
                5 => "connection refused (5)",
                6 => "time to live expired (6)",
                7 => "command not supported (7)",
                8 => "kind of address not supported (8)",
                var code => $"code {code}",
            });
        }

        // Its own address, which says nothing here.
        var length = answer[3] switch
        {
            1 => 4,
            3 => (await ReadAsync(stream, 1, cancellationToken).ConfigureAwait(false))[0],
            4 => 16,
            _ => throw Fail("answered with an unknown kind of address"),
        };
        await ReadAsync(stream, length + 2, cancellationToken).ConfigureAwait(false);
    }

    private async Task ConnectHttpAsync(
        Stream stream, string host, int port, string? user, string password, CancellationToken cancellationToken)
    {
        var target = host.Contains(':') ? $"[{host}]:{port}" : $"{host}:{port}";
        var request = $"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n";
        if (user is not null)
        {
            if (user.Contains(':'))
            {
                throw new ArgumentException("The user name of an HTTP proxy cannot have a colon.");
            }

            request += $"Proxy-Authorization: Basic {Convert.ToBase64String(Encoding.UTF8.GetBytes($"{user}:{password}"))}\r\n";
        }

        await SendAsync(stream, Encoding.ASCII.GetBytes(request + "\r\n"), cancellationToken).ConfigureAwait(false);

        // A byte at a time: what follows the header is the server's.
        var header = new List<byte>();
        while (!(header is [.., (byte)'\n', (byte)'\n'] or [.., (byte)'\n', (byte)'\r', (byte)'\n']))
        {
            if (header.Count == MaxHeader || (header.Count == 5 && !header.SequenceEqual("HTTP/"u8.ToArray())))
            {
                throw Fail("does not speak HTTP");
            }

            header.Add((await ReadAsync(stream, 1, cancellationToken).ConfigureAwait(false))[0]);
        }

        var lines = Encoding.Latin1.GetString([.. header]).Split('\n', StringSplitOptions.TrimEntries);
        if (lines[0].Split(' ', 3) is not [_, { Length: 3 } code, ..] || !code.All(char.IsAsciiDigit))
        {
            throw Fail("does not speak HTTP");
        }

        if (code[0] != '2')
        {
            var schemes = lines.Where(line => line.StartsWith("Proxy-Authenticate:", StringComparison.OrdinalIgnoreCase))
                .Select(line => line[19..].Trim().Split(' ')[0]);
            var logins = code == "407" ? $" (it takes: {string.Join(", ", schemes)})" : "";
            throw Refuse(host, port, AnsweringStream.Printable(lines[0][(lines[0].IndexOf(' ') + 1)..] + logins));
        }
    }

    private SshException Refuse(string host, int port, string answer) => Fail($"refused to connect to {host}:{port}: {answer}");

    private byte[] GetTelnetCommand(string host, int port)
    {
        var (user, password) = GetAccount();
        var result = new List<byte>();
        for (var rest = TelnetCommand; rest.Length > 0;)
        {
            var (text, length) = rest switch
            {
                ['\\', 'x' or 'X', var high, var low, ..] when char.IsAsciiHexDigit(high) && char.IsAsciiHexDigit(low) => (null, 4),
                ['\\', 'r', ..] => ("\r", 2),
                ['\\', 'n', ..] => ("\n", 2),
                ['\\', 't', ..] => ("\t", 2),
                ['\\', var other, ..] => (other.ToString(), 2),
                _ when rest.StartsWith("%proxyhost", StringComparison.OrdinalIgnoreCase) => (Host, 10),
                _ when rest.StartsWith("%proxyport", StringComparison.OrdinalIgnoreCase) => (Invariant(Port), 10),
                _ when rest.StartsWith("%host", StringComparison.OrdinalIgnoreCase) => (host, 5),
                _ when rest.StartsWith("%port", StringComparison.OrdinalIgnoreCase) => (Invariant(port), 5),
                _ when rest.StartsWith("%user", StringComparison.OrdinalIgnoreCase) => (OneLine(user ?? ""), 5),
                _ when rest.StartsWith("%pass", StringComparison.OrdinalIgnoreCase) => (OneLine(password), 5),
                ['%', '%', ..] => ("%", 2),
                _ when char.IsSurrogatePair(rest, 0) => (rest[..2], 2),
                _ => (rest[..1], 1),
            };
            result.AddRange(text is null ? [Convert.ToByte(rest[2..4], 16)] : Encoding.UTF8.GetBytes(text));
            rest = rest[length..];
        }

        return [.. result];

        static string Invariant(int value) => value.ToString(CultureInfo.InvariantCulture);

        // A line end would begin another command.
        static string OneLine(string text) => text.Any(char.IsControl)
            ? throw new ArgumentException("The account of the proxy has control characters.")
            : text;
    }

    /// <summary>A field of SOCKS: at most 255 bytes, none zero.</summary>
    private static byte[] Encode(string text, string what) =>
        Encoding.UTF8.GetBytes(text) is { Length: <= 255 } bytes && !bytes.Contains((byte)0)
            ? bytes
            : throw new ArgumentException($"SOCKS cannot carry {what}: it has more than 255 bytes, or a zero.");

    private static async Task SendAsync(Stream stream, byte[] data, CancellationToken cancellationToken)
    {
        try
        {
            await stream.WriteAsync(data, cancellationToken).ConfigureAwait(false);
            await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (IOException)
        {
            // What is read next tells: the proxy may have said why it hung up.
        }
    }

    private static async Task<byte[]> ReadAsync(Stream stream, int count, CancellationToken cancellationToken)
    {
        var buffer = new byte[count];
        await stream.ReadExactlyAsync(buffer, cancellationToken).ConfigureAwait(false);
        return buffer;
    }
}
