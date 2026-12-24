using System.Diagnostics;
using System.Net;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Server;
using Xunit;

namespace Devolutions.IronSsh.Tests.Client;

/// <summary>Reaching servers through the proxies of others.</summary>
public class ProxyConnectorTests
{
    /// <summary>
    /// Each protocol: what the client says, byte by byte, and what the proxy answers, before the server takes over the stream.
    /// The name of the server is one that nothing here could resolve.
    /// </summary>
    public static TheoryData<ProxyKind, bool, string[]> Handshakes => new()
    {
        { ProxyKind.Socks4a, false, ["04010016 00000001 00 7365727665722e696e76616c696400", "005a000000000000"] },
        { ProxyKind.Socks4a, true, ["04010016 00000001 6d6500 7365727665722e696e76616c696400", "005a000000000000"] },
        {
            ProxyKind.Socks5, false,
            ["050100", "0500", "05010003 0e7365727665722e696e76616c6964 0016", "05000001 7f000001 1234"]
        },
        {
            ProxyKind.Socks5, true,
            [
                "05020002", "0502", "01 026d65 06733a63726574", "0100",
                "05010003 0e7365727665722e696e76616c6964 0016", "05000003 03616263 1234",
            ]
        },
        {
            ProxyKind.Http, false,
            [
                Text("CONNECT server.invalid:22 HTTP/1.1\r\nHost: server.invalid:22\r\n\r\n"),
                Text("HTTP/1.0 200 Connection established\r\nVia: x\r\n\r\n"),
            ]
        },
        {
            ProxyKind.Http, true,
            [
                Text("CONNECT server.invalid:22 HTTP/1.1\r\nHost: server.invalid:22\r\nProxy-Authorization: Basic bWU6czpjcmV0\r\n\r\n"),
                Text("HTTP/1.1 200 OK\r\n\r\n"),
            ]
        },
        { ProxyKind.Telnet, false, [Text("connect server.invalid 22\n"), Text("Trying...\r\nSS\r\nConnected.\r\n")] },
        { ProxyKind.Telnet, true, [Text("me/s:cret%\r\nserver.invalid:22 via proxy:99 \u0001x\n"), Text("Welcome\r\n")] },
    };

    [Theory]
    [MemberData(nameof(Handshakes))]
    public async Task Logins(ProxyKind kind, bool hasAccount, string[] talk)
    {
        var network = new Network(talk);
        var connector = new ProxyConnector(kind, "proxy", 99)
        {
            StreamConnector = network,
            Credential = hasAccount ? new NetworkCredential("me", "s:cret") : null,
            TelnetCommand = hasAccount
                ? @"%user/%PASS%%\r\n%host:%port via %proxyhost:%proxyport \x01x\n"
                : new ProxyConnector(kind, "proxy", 99).TelnetCommand,
        };
        await using var client = await SshClient.ConnectAsync(
            "server.invalid", 22, ClientFixture.Options() with { StreamConnector = connector }).WaitAsync(ClientFixture.Limit);
        Assert.Equal(("hi\n", 0u), await client.RunAsync("echo hi"));
        Assert.Equal(("proxy", 99), network.Asked);
        await network.Ended;
    }

    /// <summary>Addresses are sent as such, and names are resolved here when asked for.</summary>
    [Theory]
    [InlineData(ProxyKind.Socks4, "localhost", "04010016 7f000001 00", "005a000000000000")]
    [InlineData(ProxyKind.Socks4a, "192.0.2.7", "04010016 c0000207 00", "005a000000000000")]
    [InlineData(ProxyKind.Socks5, "192.0.2.7", "050100", "0500", "05010001 c0000207 0016", "05000001 00000000 0000")]
    [InlineData(
        ProxyKind.Socks5, "[2001:db8::7]",
        "050100", "0500", "05010004 20010db8000000000000000000000007 0016", "05000004 00000000000000000000000000000000 0000")]
    [InlineData(
        ProxyKind.Http, "2001:db8::7",
        "434f4e4e454354205b323030313a6462383a3a375d3a323220485454502f312e310d0a486f73743a205b323030313a6462383a3a375d3a32320d0a0d0a",
        "485454502f312e3120323030200d0a0d0a")]
    public async Task Addresses(ProxyKind kind, string host, params string[] talk)
    {
        var network = new Network(talk);
        await using var client = await SshClient.ConnectAsync(host, 22, ClientFixture.Options() with
        {
            StreamConnector = new ProxyConnector(kind, "proxy", 99) { StreamConnector = network },
        }).WaitAsync(ClientFixture.Limit);
        await network.Ended;
    }

    [Theory]
    [InlineData(ProxyKind.Socks4a, "005b000000000000", "refused to connect to server:22: request rejected or failed (91)")]
    [InlineData(ProxyKind.Socks4a, "005d000000000000", "identd names another user (93)")]
    [InlineData(ProxyKind.Socks4a, "0502", "ended the connection without an answer")]
    [InlineData(ProxyKind.Socks4a, "485454502f312e31", "does not speak SOCKS 4")]
    [InlineData(ProxyKind.Socks5, "05ff", "takes no login with a user name and password")]
    [InlineData(ProxyKind.Socks5, "05020101", "refused the user name and password (status 1)")]
    [InlineData(ProxyKind.Socks5, "05000502", "ended the connection without an answer")]
    [InlineData(ProxyKind.Socks5, "0500050200010000", "refused to connect to server:22: not allowed by its rules (2)")]
    [InlineData(ProxyKind.Socks5, "05000505000100000000", "connection refused (5)")]
    [InlineData(ProxyKind.Http, "HTTP/1.1 403 Not\u001b[2J here\r\nX: y\r\n\r\n", "refused to connect to server:22: 403 Not?[2J here")]
    [InlineData(
        ProxyKind.Http, "HTTP/1.1 407 Who?\r\nProxy-Authenticate: Negotiate\r\nproxy-authenticate: Basic realm=\"x\"\r\n\r\n",
        "407 Who? (it takes: Negotiate, Basic)")]
    [InlineData(ProxyKind.Http, "SSH-2.0-x\r\n", "does not speak HTTP")]
    [InlineData(ProxyKind.Http, "HTTP/1.1 200", "ended the connection without an answer")]
    [InlineData(ProxyKind.Telnet, "Trying\r\nSorry, no route\r\nto it", "ended the connection: Trying  Sorry, no route  to it")]
    [InlineData(ProxyKind.Telnet, "", "ended the connection")]
    public async Task Refusals(ProxyKind kind, string answer, string message)
    {
        var bytes = kind is ProxyKind.Http or ProxyKind.Telnet ? Encoding.UTF8.GetBytes(answer) : Convert.FromHexString(answer);
        var error = await Assert.ThrowsAsync<SshException>(() => SshClient.ConnectAsync(
            "server", 22, ClientFixture.Options() with
            {
                StreamConnector = new ProxyConnector(kind, "proxy", 99)
                {
                    StreamConnector = new Network(bytes),
                    Credential = new NetworkCredential("me", "s:cret"),
                },
            }).WaitAsync(ClientFixture.Limit));
        Assert.Equal(SshError.Unreachable, error.Error);
        Assert.Contains("the proxy proxy:99 ", error.Message, StringComparison.Ordinal);
        Assert.EndsWith(message, error.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("cret", error.ToString(), StringComparison.Ordinal);
    }

    /// <summary>Proxies that hang up before they are told anything: writing to them fails.</summary>
    [Theory]
    [InlineData(ProxyKind.Http, "HTTP/1.1 403 No\r\n\r\n", "refused to connect to server:22: 403 No")]
    [InlineData(ProxyKind.Socks5, "", "ended the connection without an answer")]
    [InlineData(ProxyKind.Telnet, "Access denied\r\n", "ended the connection: Access denied")]
    public async Task HungUpOn(ProxyKind kind, string answer, string message)
    {
        var (stream, end) = DuplexStream.Create(1024);
        await end.WriteAsync(Encoding.UTF8.GetBytes(answer));
        end.EndWriting();
        var error = await Assert.ThrowsAsync<SshException>(() => SshClient.ConnectAsync(
            "server", 22, ClientFixture.Options() with
            {
                StreamConnector = new ProxyConnector(kind, "proxy", 99) { StreamConnector = new Given(new Unwritable(stream)) },
            }).WaitAsync(ClientFixture.Limit));
        Assert.Equal($"the proxy proxy:99 {message}", error.Message);
    }

    [Fact]
    public async Task AProxyThatWantsALogin()
    {
        var connector = new ProxyConnector(ProxyKind.Socks5, "proxy", 99) { StreamConnector = new Network([5, 0xff]) };
        var error = await Assert.ThrowsAsync<SshException>(() => connector.ConnectAsync("server", 22).AsTask());
        Assert.Equal("the proxy proxy:99 wants a login", error.Message);
    }

    /// <summary>What could not be said, or would say something else.</summary>
    [Fact]
    public async Task WhatNoProxyIsTold()
    {
        static Task ConnectAsync(ProxyKind kind, string host, string user = "me", string password = "x") =>
            new ProxyConnector(kind, "proxy", 99)
            {
                StreamConnector = new Network(Array.Empty<byte>()),
                Credential = new NetworkCredential(user, password),
                TelnetCommand = "%user %pass",
            }.ConnectAsync(host, 22).AsTask();

        await Assert.ThrowsAsync<ArgumentException>(() => ConnectAsync(ProxyKind.Http, "a\r\nX: y"));
        await Assert.ThrowsAsync<ArgumentException>(() => ConnectAsync(ProxyKind.Http, "server", user: "a:b"));
        await Assert.ThrowsAsync<ArgumentException>(() => ConnectAsync(ProxyKind.Socks4a, "server", user: "a\0b"));
        await Assert.ThrowsAsync<ArgumentException>(() => ConnectAsync(ProxyKind.Telnet, "server", password: "a\nreboot"));
        var error = await Assert.ThrowsAsync<ArgumentException>(
            () => ConnectAsync(ProxyKind.Socks4a, new string('a', 256)));
        Assert.DoesNotContain("aaa", error.Message, StringComparison.Ordinal);
        Assert.Contains(
            "no IPv6",
            (await Assert.ThrowsAsync<SshException>(() => ConnectAsync(ProxyKind.Socks4, "::1"))).Message,
            StringComparison.Ordinal);
    }

    /// <summary>A silent proxy counts as an unreachable server.</summary>
    [Fact]
    public async Task ASilentProxy()
    {
        var (stream, _) = DuplexStream.Create(1024);
        var error = await Assert.ThrowsAsync<SshException>(() => SshClient.ConnectAsync("server", 22, ClientFixture.Options() with
        {
            ConnectTimeout = TimeSpan.FromMilliseconds(100),
            StreamConnector = new ProxyConnector(ProxyKind.Http, "proxy", 99) { StreamConnector = new Given(stream) },
        }).WaitAsync(ClientFixture.Limit));
        Assert.Equal(SshError.Timeout, error.Error);
    }

    /// <summary>A program between the two, without a shell and with one.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Commands(bool isShell)
    {
        using var server = new TcpServer(stream => new SshServer(ClientFixture.ServerConfig()).ServeAsync(stream));
        const string Bash = "exec 3<>/dev/tcp/%host/%port; cat <&3 & cat >&3";
        const string PowerShell = "$s = [Net.Sockets.TcpClient]::new('%h', %p).GetStream();"
            + "$t = $s.CopyToAsync([Console]::OpenStandardOutput());"
            + "$i = [Console]::OpenStandardInput(); $b = [byte[]]::new(65536);"
            + "while (($n = $i.Read($b, 0, $b.Length)) -gt 0) { $s.Write($b, 0, $n) }";
        var connector = (isShell, OperatingSystem.IsWindows()) switch
        {
            (false, true) => new CommandConnector("powershell.exe", "-NoProfile", "-Command", PowerShell),
            (true, true) => CommandConnector.FromShell($"powershell.exe -NoProfile -Command \"{PowerShell}\""),
            (false, false) => new CommandConnector("/bin/bash", "-c", Bash),
            (true, false) => CommandConnector.FromShell($"exec /bin/bash -c '{Bash}'"),
        };
        await using var client = await SshClient.ConnectAsync(
            "127.0.0.1", server.Port, ClientFixture.Options() with { StreamConnector = connector }).WaitAsync(ClientFixture.Limit);
        Assert.Equal(("hi\n", 0u), await client.RunAsync("echo hi"));
    }

    [Fact]
    public async Task CommandsThatFail()
    {
        static Task<SshException> FailAsync(CommandConnector connector) => Assert.ThrowsAsync<SshException>(
            () => SshClient.ConnectAsync("server", 22, ClientFixture.Options() with { StreamConnector = connector })
                .WaitAsync(ClientFixture.Limit));

        var error = await FailAsync(CommandConnector.FromShell("echo to %host %p %%&& echo no route 1>&2&& exit 3"));
        Assert.Equal(SshError.Unreachable, error.Error);
        Assert.Matches("the proxy command ended with code 3: to server 22 % +no route$", error.Message);

        // It ended before the client wrote anything, so that writing fails first.
        var connector = CommandConnector.FromShell("echo to %host %p %%&& echo no route 1>&2&& exit 3");
        var stream = (await connector.ConnectAsync("server", 22)).Stream;
        await Assert.ThrowsAsync<IOException>(async () =>
        {
            for (var time = Stopwatch.StartNew(); time.Elapsed < ClientFixture.Limit; await Task.Delay(5))
            {
                await stream.WriteAsync("x"u8.ToArray());
            }
        });
        var second = await Assert.ThrowsAsync<SshException>(
            () => SshClient.ConnectAsync(stream, ClientFixture.Options()).WaitAsync(ClientFixture.Limit));
        Assert.Equal(error.Message, second.Message);

        error = await FailAsync(new CommandConnector("ironssh-no-such-program"));
        Assert.Contains("cannot run the proxy command", error.Message, StringComparison.Ordinal);

        foreach (var host in (string[])["a&calc", "$(id)", "-oProxyCommand=id", "a b", "a%PATH%"])
        {
            await Assert.ThrowsAsync<ArgumentException>(
                () => CommandConnector.FromShell("echo %host").ConnectAsync(host, 22).AsTask());
        }

        await Assert.ThrowsAsync<ArgumentException>(() => new CommandConnector("echo", "%h").ConnectAsync("-x", 22).AsTask());
    }

    private static string Text(string text) => Convert.ToHexString(Encoding.UTF8.GetBytes(text));

    private sealed class Unwritable(Stream inner) : StubbornStream(inner)
    {
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            ValueTask.FromException(new IOException("broken pipe"));
    }

    private sealed class Given(Stream stream) : IStreamConnector
    {
        public ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken = default) =>
            new(new ConnectedStream(stream));
    }

    /// <summary>A proxy: it checks each thing it is told, answers, and is then the server; or only says something and leaves.</summary>
    private sealed class Network : IStreamConnector
    {
        private readonly DuplexStream _client;

        public Network(string[] talk)
        {
            (_client, var stream) = DuplexStream.Create(256 * 1024);
            Ended = Task.Run(async () =>
            {
                for (var i = 0; i < talk.Length; i += 2)
                {
                    var expected = Convert.FromHexString(talk[i].Replace(" ", "", StringComparison.Ordinal));
                    Assert.Equal(Convert.ToHexString(expected), Convert.ToHexString(await stream.ReadBytesAsync(expected.Length)));
                    await stream.WriteAsync(Convert.FromHexString(talk[i + 1].Replace(" ", "", StringComparison.Ordinal)));
                }

                _ = new SshServer(ClientFixture.ServerConfig()).ServeAsync(stream);
            });
        }

        public Network(byte[] answer)
        {
            (_client, var stream) = DuplexStream.Create(256 * 1024);
            Ended = Task.Run(async () =>
            {
                await stream.WriteAsync(answer);
                stream.EndWriting();
            });
        }

        public Task Ended { get; }

        public (string Host, int Port) Asked { get; private set; }

        public ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken = default)
        {
            Asked = (host, port);
            return new(new ConnectedStream(_client));
        }
    }
}
