using System.Collections.Concurrent;
using System.Net;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.Tests.Server;
using Devolutions.IronWmi.WinRm;
using Xunit;

namespace Devolutions.IronWmi.Tests.WinRm;

/// <summary>WinRM through an HTTP proxy that has another account than the server.</summary>
public class HttpProxyTests
{
    private const string Query = "SELECT * FROM Win32_Process";

    private static HttpProxyConnector Connector(TestHttpProxy proxy, WinRmAuthentication authentication, string password) =>
        new("proxy.example.com", 8080)
        {
            Connector = proxy,
            Authentication = authentication,
            Credential = new NetworkCredential("carol", password),
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
        };

    [Theory]
    [InlineData(WinRmAuthentication.Basic, true)]
    [InlineData(WinRmAuthentication.Digest, false)]
    [InlineData(WinRmAuthentication.Digest, true)]
    [InlineData(WinRmAuthentication.Ntlm, false)]
    [InlineData(WinRmAuthentication.Negotiate, true)]
    public async Task ItsOwnAccount(WinRmAuthentication authentication, bool useTls)
    {
        using var certificates = new Certificates();
        var serverOptions = TestServer.Options(certificate: useTls ? certificates.IssueServer() : null);
        await using var server = new TestServer(new WmiService(TestRepository.CreateSmall()), serverOptions);
        await using var proxy = new TestHttpProxy(server, authentication) { ClosesWithTheChallenge = useTls };
        var options = server.Client() with
        {
            Connector = Connector(proxy, authentication, TestHttpProxy.Password),
            TlsOptions = new WinRmTlsOptions { CertificateAuthorities = [certificates.Authority], ExcludeSystemRoots = true },
        };
        await using (var client = new WinRmClient(options))
        {
            Assert.Equal(2, await client.QueryAsync(Query).CountAsync());
        }

        Assert.All(proxy.Targets, target => Assert.Equal($"127.0.0.1:{server.Port}", target));

        // DCOM does not go through the proxy: it is not the way out of a wrong password.
        await using var refused = new WinRmClient(options with { Connector = Connector(proxy, authentication, "wrong") });
        var error = await Assert.ThrowsAsync<WinRmException>(() => refused.ConnectAsync());
        Assert.Equal((WinRmError.AuthenticationFailed, 407), (error.Error, error.StatusCode));
        Assert.Equal(unchecked((int)0x8019_0197), WmiError.HResultOf(error));
        Assert.False(WmiQueryClient.IsUnavailable(error));
    }

    [Theory]
    [InlineData("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 4\r\n\r\ngone", WinRmError.HttpStatus, 502)]
    [InlineData("HTTP/1.1 200 OK\r\n\r\nx", WinRmError.Protocol, null)]
    [InlineData("HTTP/1.1 407 Who\r\nProxy-Authenticate: Basic realm=\"p\"\r\nContent-Length: 0\r\n\r\n", WinRmError.AuthenticationFailed, 407)]
    public async Task ProxyWithoutATunnel(string answer, WinRmError expected, int? status)
    {
        var (near, far) = Duplex.Create();
        await far.WriteAsync(Encoding.ASCII.GetBytes(answer));
        var connector = new HttpProxyConnector("proxy") { Connector = new GivenStream(new ConnectedStream(near)) };
        var error = await Assert.ThrowsAsync<WinRmException>(async () => await connector.ConnectAsync("server", 5985));
        Assert.Equal((expected, status), (error.Error, error.StatusCode));
        await far.DisposeAsync();
    }

    /// <summary>What a success says of a body does not count (RFC 9110 9.3.6).</summary>
    [Fact]
    public async Task NoBodyBeforeTheTunnel()
    {
        var (near, far) = Duplex.Create();
        await far.WriteAsync("HTTP/1.0 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: x\r\n\r\n"u8.ToArray());
        var connector = new HttpProxyConnector("proxy") { Connector = new GivenStream(new ConnectedStream(near)) };
        await using var stream = (await connector.ConnectAsync("::1", 5986)).Stream;
        var buffer = new byte[1024];
        var request = Encoding.ASCII.GetString(buffer, 0, await far.ReadAsync(buffer));
        Assert.StartsWith("CONNECT [::1]:5986 HTTP/1.1\r\nHost: [::1]:5986\r\n", request, StringComparison.Ordinal);
        Assert.DoesNotContain("Authorization", request, StringComparison.Ordinal);
        await far.WriteAsync("hello"u8.ToArray());
        Assert.Equal(5, await stream.ReadAsync(buffer));
        await far.DisposeAsync();
    }

    [Fact]
    public async Task InvalidOptions()
    {
        Assert.Throws<ArgumentException>(() => new HttpProxyConnector("proxy\r\nX: y"));
        Assert.Throws<ArgumentOutOfRangeException>(() => new HttpProxyConnector("proxy", 0));
        var connector = new HttpProxyConnector("proxy");
        await Assert.ThrowsAsync<ArgumentException>(async () => await connector.ConnectAsync("server\r\nX: y", 5985));
    }

    /// <summary>An HTTP proxy in memory, with the account <c>carol</c>, in front of a server.</summary>
    private sealed class TestHttpProxy(TestServer server, WinRmAuthentication authentication) : IStreamConnector, IAsyncDisposable
    {
        public const string Password = "of the proxy";

        private readonly DigestChallenge _challenge = new("proxy", "nonce");
        private readonly ConcurrentBag<Task> _connections = [];

        public ConcurrentQueue<string> Targets { get; } = new();

        /// <summary>Whether it closes the connection when it sends its challenge of Digest.</summary>
        public bool ClosesWithTheChallenge { get; init; }

        public ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken = default)
        {
            Assert.Equal(("proxy.example.com", 8080), (host, port));
            var (client, stream) = Duplex.Create();
            _connections.Add(ServeAsync(stream));
            return ValueTask.FromResult(new ConnectedStream(client));
        }

        public async ValueTask DisposeAsync() => await Task.WhenAll(_connections).WaitAsync(TimeSpan.FromMinutes(1));

        private async Task ServeAsync(Stream stream)
        {
            await using var closing = stream;
            using var security = SspiSecurityContextFactory.Instance.CreateServer(new ServerSecurityOptions
            {
                Package = SecurityPackage.Negotiate,
                Accounts = [new NetworkCredential("carol", Password)],
            });
            while (await ReadHeadAsync(stream) is { } head)
            {
                var target = head[0].Split(' ')[1];
                var credential = head.FirstOrDefault(line => line.StartsWith("Proxy-Authorization: ", StringComparison.Ordinal))?
                    .Split(": ", 2)[1];
                var (isAccepted, challenge) = await CheckAsync(security, target, credential);
                if (isAccepted)
                {
                    Targets.Enqueue(target);
                    await stream.WriteAsync("HTTP/1.1 200 Connection established\r\n\r\n"u8.ToArray());
                    await RelayAsync(stream);
                    return;
                }

                var closes = ClosesWithTheChallenge && authentication == WinRmAuthentication.Digest;
                await stream.WriteAsync(Encoding.ASCII.GetBytes(
                    $"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: {challenge}\r\n"
                    + $"Proxy-Connection: {(closes ? "close" : "keep-alive")}\r\nContent-Length: 4\r\n\r\npage"));
                if (closes)
                {
                    return;
                }
            }
        }

        private async Task<(bool IsAccepted, string Challenge)> CheckAsync(
            ISecurityContext security, string target, string? credential)
        {
            switch (authentication)
            {
                case WinRmAuthentication.Basic:
                    var basic = "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes($"carol:{Password}"));
                    return (credential == basic, "Basic realm=\"proxy\"");
                case WinRmAuthentication.Digest:
                    var answer = credential is null ? null : DigestAnswer.Parse(credential);
                    return (answer?.IsValid(_challenge, Password, "CONNECT", target) == true, _challenge.Header());
                default:
                    var scheme = authentication == WinRmAuthentication.Ntlm ? "NTLM" : "Negotiate";
                    if (credential?.StartsWith(scheme + " ", StringComparison.Ordinal) != true)
                    {
                        return (false, scheme);
                    }

                    try
                    {
                        var step = await security.StepAsync(Convert.FromBase64String(credential[(scheme.Length + 1)..]));
                        return (step.IsComplete, $"{scheme} {Convert.ToBase64String(step.Token.Span)}");
                    }
                    catch (SecurityContextException)
                    {
                        return (false, scheme);
                    }
            }
        }

        private async Task RelayAsync(Stream client)
        {
            await using var upstream = (await server.ConnectAsync("127.0.0.1", server.Port)).Stream;
            var up = CopyAsync(client, upstream);
            var down = CopyAsync(upstream, client);
            await Task.WhenAny(up, down);
        }

        private static async Task CopyAsync(Stream from, Stream to)
        {
            var buffer = new byte[16 * 1024];
            try
            {
                while (await from.ReadAsync(buffer) is > 0 and var count)
                {
                    await to.WriteAsync(buffer.AsMemory(0, count));
                    await to.FlushAsync();
                }
            }
            catch (Exception e) when (e is IOException or ObjectDisposedException or InvalidOperationException)
            {
                // The other direction ended.
            }
        }

        /// <summary>The lines of a request; null when the client closed the connection.</summary>
        private static async Task<string[]?> ReadHeadAsync(Stream stream)
        {
            var head = new StringBuilder();
            var octet = new byte[1];
            while (!head.ToString().EndsWith("\r\n\r\n", StringComparison.Ordinal))
            {
                if (await stream.ReadAsync(octet) == 0)
                {
                    return null;
                }

                head.Append((char)octet[0]);
            }

            return head.ToString().Split("\r\n");
        }
    }
}
