using System.Buffers.Binary;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Kdc;
using Devolutions.IronSspi.Kerberos;
using Devolutions.IronSspi.Tests.Kerberos;
using Xunit;

namespace Devolutions.IronSspi.Tests.Kdc;

/// <summary>The exchanges with KDCs and KDC proxies on this machine.</summary>
public sealed class KdcTransportTests
{
    private const string Path = "/KdcProxy?token=s3cret";

    private static readonly byte[] s_request = [0x6A, 3, 1, 2, 3];
    private static readonly byte[] s_reply = [0x6B, 2, 4, 5];

    [Fact]
    public async Task SendsOverTcp()
    {
        await using var kdc = new LoopbackServer(async (stream, stop) =>
        {
            Assert.Equal([0, 0, 0, 5, .. s_request], await ReadAsync(stream, 9, stop));
            await stream.WriteAsync((byte[])[0, 0, 0, 4, .. s_reply], stop);
        });

        // This name also has an address of IPv6 on most machines, where nobody listens.
        await SendsAsync(kdc, new Uri($"tcp://localhost:{kdc.Port}"));
        await SendsAsync(kdc, new Uri($"tcp://127.0.0.1:{kdc.Port}"));
    }

    /// <summary>A length is not a reason to reserve memory.</summary>
    [Theory]
    [InlineData("")]
    [InlineData("000000")]
    [InlineData("00000000")]
    [InlineData("00100001")]
    [InlineData("FFFFFFFF")]
    [InlineData("00000005010203")]
    public async Task RefusesBrokenReplies(string reply)
    {
        await using var kdc = new LoopbackServer(async (stream, stop) =>
        {
            _ = await ReadAsync(stream, 9, stop);
            await stream.WriteAsync(Convert.FromHexString(reply), stop);
        });
        await FailsAsync(new Uri($"tcp://127.0.0.1:{kdc.Port}"), kdc);
    }

    [Fact]
    public async Task GivesUpOnASilentKdc()
    {
        await using var kdc = new LoopbackServer(static (_, stop) => Task.Delay(Timeout.Infinite, stop));
        using var transport = new KdcTransport(null) { ExchangeTimeout = TimeSpan.FromMilliseconds(200) };
        await Assert.ThrowsAsync<KdcUnreachableException>(async () => await transport.SendAsync(
            new Uri($"tcp://127.0.0.1:{kdc.Port}"), "EXAMPLE.COM", s_request, default));

        using var cancellation = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));
        using var patient = new KdcTransport(null);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await patient.SendAsync(
            new Uri($"tcp://127.0.0.1:{kdc.Port}"), "EXAMPLE.COM", s_request, cancellation.Token));
    }

    [Fact]
    public async Task ReportsWhatDoesNotListen()
    {
        int port;
        using (var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
        {
            // Bound, but not listening, so that nobody else takes the port.
            socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            port = ((IPEndPoint)socket.LocalEndPoint!).Port;
            await FailsAsync(new Uri($"tcp://127.0.0.1:{port}"));
        }

        await FailsAsync(new Uri("tcp://kdc.ironsspi.invalid"));
    }

    /// <summary>What the other tests here rely on, with a port that takes no connection until it is tried again.</summary>
    [Theory]
    [InlineData("connects", 2)]
    [InlineData("does not connect", 1)]
    [InlineData("was heard", 1)]
    [InlineData("is given up", 2)]
    public async Task TriesAgainOnlyWhenAConnectionWasLost(string client, int attempts)
    {
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        var port = ((IPEndPoint)socket.LocalEndPoint!).Port;
        var (count, accepted) = (0, 0);
        var error = await Record.ExceptionAsync(() => LoopbackConnections.RepeatIfLostAsync(port, () => accepted, async () =>
        {
            count++;
            accepted += client == "was heard" ? 1 : 0;
            if (count == 1 && client == "is given up")
            {
                throw new IOException("lost", new SocketException((int)SocketError.TimedOut));
            }

            if (count == 1 && client != "does not connect")
            {
                await SendAsync(new Uri($"tcp://127.0.0.1:{port}"));
            }

            Assert.Equal(2, count);
        }));
        Assert.Equal(attempts, count);
        Assert.Equal(attempts == 1, error is not null);
    }

    /// <summary>A reply that does not fit in a datagram, or gets lost, is asked for again over TCP.</summary>
    [Theory]
    [InlineData("fits")]
    [InlineData("too big")]
    [InlineData("lost")]
    public async Task SendsOverUdp(string fate)
    {
        var tcp = new TcpListener(IPAddress.Loopback, 0);
        using var udp = KdcLocatorTests.Listen(tcp);
        await using var kdc = new LoopbackServer(
            async (stream, stop) =>
            {
                Assert.Equal([0, 0, 0, 5, .. s_request], await ReadAsync(stream, 9, stop));
                await stream.WriteAsync((byte[])[0, 0, 0, 4, .. s_reply], stop);
            },
            tcp);
        var datagrams = 0;
        await LoopbackConnections.RepeatIfLostAsync(kdc.Port, () => kdc.Connections + datagrams, async () =>
        {
            using var transport = new KdcTransport(null)
            {
                DatagramTimeout = fate == "lost" ? TimeSpan.FromMilliseconds(200) : TimeSpan.FromSeconds(30),
            };
            var reply = transport.SendAsync(new Uri($"udp://127.0.0.1:{kdc.Port}"), "EXAMPLE.COM", s_request, default).AsTask();
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var request = await udp.ReceiveAsync(timeout.Token);
            datagrams++;
            Assert.Equal(s_request, request.Buffer);
            if (fate != "lost")
            {
                await udp.SendAsync(
                    fate == "fits" ? s_reply : TestKdc.WriteError(52, DateTimeOffset.UtcNow), request.RemoteEndPoint, timeout.Token);
            }

            Assert.Equal(s_reply, (await reply).ToArray());
        });
        Assert.Equal(fate == "fits" ? 0 : 1, kdc.Connections);
    }

    [Fact]
    public async Task SendsThroughAProxy()
    {
        await using var proxy = Proxy(null, static body =>
        {
            Assert.Equal(KdcProxyClient.EncodeRequest(s_request, "EXAMPLE.COM"), body);
            return (200, Reply(s_reply));
        });
        await SendsAsync(proxy, new Uri($"http://127.0.0.1:{proxy.Port}{Path}"));
    }

    /// <summary>A KDC-PROXY-MESSAGE as MS-KKDCP has it: the message with its length, and the realm.</summary>
    [Fact]
    public void EncodesTheRequestOfAProxy() => Assert.Equal(
        "301C" + "A00B" + "0409" + "00000005" + "6A03010203" + "A10D" + "1B0B" + "4558414D504C452E434F4D",
        Convert.ToHexString(KdcProxyClient.EncodeRequest(s_request, "EXAMPLE.COM")));

    [Fact]
    public async Task RefusesWhatIsNoReplyOfAProxy()
    {
        foreach (var (status, body) in new (int, byte[])[]
        {
            (200, "<html>"u8.ToArray()),
            (200, []),
            (200, Convert.FromHexString("3008A006040400000000")),
            (200, Convert.FromHexString("3009A00704050000000201")),
            (200, new byte[KdcTransport.MaxReplySize + 5000]),
            (302, Reply(s_reply)),
            (403, Reply(s_reply)),
            (503, []),
        })
        {
            await using var proxy = Proxy(null, _ => (status, body));
            await FailsAsync(new Uri($"http://127.0.0.1:{proxy.Port}{Path}"), proxy);
            Assert.Equal(1, proxy.Connections);
        }
    }

    [Theory]
    [InlineData("127.0.0.1", true, true)]
    [InlineData("127.0.0.1", false, false)]
    [InlineData("other.example", true, false)]
    public async Task ChecksTheCertificateOfAProxy(string name, bool isTrusted, bool isAccepted)
    {
        using var authority = CreateAuthority();
        using var certificate = CreateCertificate(authority, name, "1.3.6.1.5.5.7.3.1");
        await using var proxy = Proxy(certificate, static _ => (200, Reply(s_reply)));
        using var root = X509CertificateLoader.LoadCertificate(authority.RawData);
        using var other = CreateAuthority();
        X509Certificate2Collection roots = [isTrusted ? root : other];
        var url = new Uri($"https://127.0.0.1:{proxy.Port}{Path}");
        if (isAccepted)
        {
            await SendsAsync(proxy, url, roots);
            return;
        }

        await FailsAsync(url, proxy, roots);
        await FailsAsync(url, proxy);
    }

    [Fact]
    public async Task RefusesACertificateThatIsNotForServers()
    {
        using var authority = CreateAuthority();
        using var certificate = CreateCertificate(authority, "127.0.0.1", "1.3.6.1.5.5.7.3.2");
        await using var proxy = Proxy(certificate, static _ => (200, Reply(s_reply)));
        await FailsAsync(new Uri($"https://127.0.0.1:{proxy.Port}{Path}"), proxy, [authority]);
    }

    /// <summary>All of it: the factory, its KDC over TCP and through a proxy, and the server of sspi-rs.</summary>
    [Theory]
    [InlineData("tcp", SecurityPackage.Kerberos)]
    [InlineData("tcp", SecurityPackage.Negotiate)]
    [InlineData("https", SecurityPackage.Kerberos)]
    [InlineData("https", SecurityPackage.Negotiate)]
    public async Task AuthenticatesWithTheKdcOfTheOptions(string scheme, SecurityPackage package)
    {
        using var authority = CreateAuthority();
        using var certificate = CreateCertificate(authority, "127.0.0.1", "1.3.6.1.5.5.7.3.1");
        using var kdc = new TestKdc();
        await using var server = scheme == "tcp"
            ? new LoopbackServer(async (stream, stop) =>
            {
                var length = BinaryPrimitives.ReadInt32BigEndian(await ReadAsync(stream, 4, stop));
                var reply = await kdc.SendAsync(TestKdc.Realm, true, await ReadAsync(stream, length, stop), stop);
                await stream.WriteAsync(KdcTransport.Frame(reply.Span), stop);
            })
            : Proxy(certificate, body =>
            {
                var reply = kdc.SendAsync(TestKdc.Realm, true, KdcProxyClient.DecodeReply(body), default);
                return (200, Reply(reply.AsTask().GetAwaiter().GetResult().Span));
            });
        await server.RepeatIfLostAsync(async () =>
        {
            using var client = IronSspiSecurityContextFactory.Instance.CreateClient(new ClientSecurityOptions
            {
                Package = package,
                Credential = new NetworkCredential("alice", Peers.Password, TestKdc.Realm),
                TargetName = TestKdc.ServiceName,
                KdcUrl = new Uri($"{scheme}://127.0.0.1:{server.Port}{(scheme == "tcp" ? string.Empty : Path)}"),
                KdcCertificateAuthorities = [authority],
            });
            using var service = SspiSecurityContextFactory.Instance.CreateServer(new ServerSecurityOptions
            {
                Package = package,
                Accounts = [],
                KerberosKey = TestKdc.Service,
            });
            await Peers.AuthenticateAsync(client, service);
            Assert.Equal("Kerberos", client.PackageName);
            Peers.ExchangeMessages(client, service);
        });
    }

    [Theory]
    [InlineData("ftp://user:s3cret@kdc.example.com/")]
    [InlineData("file:///s3cret")]
    [InlineData("s3cret")]
    public void RefusesOtherUrls(string url)
    {
        var error = Assert.Throws<NotSupportedException>(() => IronSspiSecurityContextFactory.Instance.CreateClient(new()
        {
            Credential = Peers.Account,
            TargetName = TestKdc.ServiceName,
            KdcUrl = new Uri(url, UriKind.RelativeOrAbsolute),
        }));
        Assert.DoesNotContain("s3cret", error.ToString(), StringComparison.Ordinal);
    }

    private static async Task<byte[]> SendAsync(Uri url, X509Certificate2Collection? authorities = null)
    {
        using var transport = new KdcTransport(authorities);
        return (await transport.SendAsync(url, "EXAMPLE.COM", s_request, default)).ToArray();
    }

    private static Task SendsAsync(LoopbackServer server, Uri url, X509Certificate2Collection? authorities = null) =>
        server.RepeatIfLostAsync(async () => Assert.Equal(s_reply, await SendAsync(url, authorities)));

    /// <summary>Nothing that is thrown has the token of the URL in it.</summary>
    private static async Task FailsAsync(Uri url)
    {
        var error = await Assert.ThrowsAsync<KdcUnreachableException>(() => SendAsync(url));
        Assert.DoesNotContain("s3cret", error.ToString(), StringComparison.Ordinal);
    }

    /// <summary>Fails for what the server answers, not because it was not reached.</summary>
    private static async Task FailsAsync(Uri url, LoopbackServer server, X509Certificate2Collection? authorities = null)
    {
        var before = server.Connections;
        await server.RepeatIfLostAsync(async () =>
        {
            var error = await Assert.ThrowsAsync<KdcUnreachableException>(() => SendAsync(url, authorities));
            Assert.DoesNotContain("s3cret", error.ToString(), StringComparison.Ordinal);
        });
        Assert.True(server.Connections > before, "the server was not reached");
    }

    private static byte[] Reply(ReadOnlySpan<byte> message)
    {
        var framed = KdcTransport.Frame(message);
        return KerberosAsn.Write(writer => writer.WriteOctets(0, framed));
    }

    private static async Task<byte[]> ReadAsync(Stream stream, int length, CancellationToken cancellationToken)
    {
        var data = new byte[length];
        await stream.ReadExactlyAsync(data, cancellationToken);
        return data;
    }

    /// <summary>A server of HTTP that answers one request on each connection.</summary>
    private static LoopbackServer Proxy(X509Certificate2? certificate, Func<byte[], (int Status, byte[] Body)> answer) =>
        new(async (stream, stop) =>
        {
            var head = new StringBuilder();
            while (!head.ToString().EndsWith("\r\n\r\n", StringComparison.Ordinal))
            {
                _ = head.Append((char)(await ReadAsync(stream, 1, stop))[0]);
            }

            var lines = head.ToString().Split("\r\n");
            Assert.Equal($"POST {Path} HTTP/1.1", lines[0]);
            Assert.Contains("Content-Type: application/kerberos", lines);
            const string name = "Content-Length: ";
            var length = int.Parse(
                lines.Single(static line => line.StartsWith(name, StringComparison.Ordinal))[name.Length..]);
            var (status, body) = answer(await ReadAsync(stream, length, stop));
            await stream.WriteAsync(
                Encoding.ASCII.GetBytes(
                    $"HTTP/1.1 {status} X\r\nLocation: /KdcProxy\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n"),
                stop);
            await stream.WriteAsync(body, stop);
        })
        { Certificate = certificate };

    private static X509Certificate2 CreateAuthority()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest(
            $"CN=IronSspi test {Guid.NewGuid():N}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
    }

    private static X509Certificate2 CreateCertificate(X509Certificate2 authority, string name, string usage)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        if (IPAddress.TryParse(name, out var address))
        {
            names.AddIpAddress(address);
        }
        else
        {
            names.AddDnsName(name);
        }

        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(usage)], false));
        using var certificate = request.Create(
            authority, DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddHours(1), RandomNumberGenerator.GetBytes(8));
        using var withKey = certificate.CopyWithPrivateKey(key);

        // Windows needs the key in a store of its own for TLS.
        return X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pkcs12), null);
    }

    /// <summary>Serves connections to this machine.</summary>
    private sealed class LoopbackServer : IAsyncDisposable
    {
        private readonly TcpListener _listener;
        private readonly CancellationTokenSource _stop = new();
        private readonly Func<Stream, CancellationToken, Task> _serve;
        private readonly Task _serving;
        private int _connections;

        internal LoopbackServer(Func<Stream, CancellationToken, Task> serve, TcpListener? listener = null)
        {
            _serve = serve;
            _listener = listener ?? new TcpListener(IPAddress.Loopback, 0);
            _listener.Start();
            _serving = Task.Run(AcceptAsync);
        }

        internal X509Certificate2? Certificate { get; init; }

        internal int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

        internal int Connections => Volatile.Read(ref _connections);

        internal Task RepeatIfLostAsync(Func<Task> run) =>
            LoopbackConnections.RepeatIfLostAsync(Port, () => Connections, run);

        public async ValueTask DisposeAsync()
        {
            await _stop.CancelAsync();
            await _serving.WaitAsync(TimeSpan.FromSeconds(30));
            _listener.Stop();
            _stop.Dispose();
        }

        private async Task AcceptAsync()
        {
            // At the same time: this machine may tell late that a client left, and the next one is not to wait for that.
            var clients = new List<Task>();
            try
            {
                while (true)
                {
                    var client = await _listener.AcceptTcpClientAsync(_stop.Token);
                    _ = Interlocked.Increment(ref _connections);
                    clients.Add(ServeAsync(client));
                }
            }
            catch (Exception) when (_stop.IsCancellationRequested)
            {
            }

            await Task.WhenAll(clients);
        }

        private async Task ServeAsync(TcpClient client)
        {
            try
            {
                using var connection = client;
                Stream stream = client.GetStream();
                if (Certificate is not null)
                {
                    var tls = new SslStream(stream);
                    await tls.AuthenticateAsServerAsync(
                        new SslServerAuthenticationOptions { ServerCertificate = Certificate }, _stop.Token);
                    stream = tls;
                }

                using (stream)
                {
                    await _serve(stream, _stop.Token);
                }
            }
            catch (Exception e) when (e is IOException or OperationCanceledException or AuthenticationException
                || _stop.IsCancellationRequested)
            {
                // The client left, as those that refuse a certificate do, or the test is over.
            }
        }
    }
}
