using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using Devolutions.IronMeta.Core;
using Xunit;

namespace Devolutions.IronMeta.Common.Tests;

public sealed class WebSocketTests
{
    private const string Token = "token-that-must-not-show";
    private static readonly TimeSpan s_patience = TimeSpan.FromSeconds(30);

    [Fact]
    public async Task ReadsWhatIsAvailable()
    {
        await using var pair = await Pair.OpenAsync();
        await pair.Server.SendAsync(new byte[] { 1, 2, 3, 4, 5 }, WebSocketMessageType.Binary, true, default);

        // Reading ahead does not wait for the rest of the buffer.
        var buffer = new byte[8192];
        Assert.Equal(5, await pair.Client.ReadAsync(buffer).AsTask().WaitAsync(s_patience));
        Assert.Equal([1, 2, 3, 4, 5], buffer[..5]);

        // A message in pieces, larger and smaller than the reads, with empty ones in between.
        await pair.Server.SendAsync(Array.Empty<byte>(), WebSocketMessageType.Binary, true, default);
        var data = RandomNumberGenerator.GetBytes(100_000);
        var sending = Task.Run(async () =>
        {
            await pair.Server.SendAsync(data.AsMemory(0, 7), WebSocketMessageType.Binary, false, default);
            await pair.Server.SendAsync(data.AsMemory(7, 50_000), WebSocketMessageType.Binary, true, default);
            await pair.Server.SendAsync(data.AsMemory(50_007), WebSocketMessageType.Binary, true, default);
        });
        var received = new byte[data.Length];
        await pair.Client.ReadExactlyAsync(received.AsMemory(0, 3));
        await pair.Client.ReadExactlyAsync(received.AsMemory(3));
        await sending;
        Assert.Equal(data, received);
        Assert.Equal(0, await pair.Client.ReadAsync(Memory<byte>.Empty));
    }

    [Fact]
    public async Task WritesInBothForms()
    {
        await using var pair = await Pair.OpenAsync();
        var data = RandomNumberGenerator.GetBytes(300_000);
        var receiving = pair.ReceiveAsync(2 * data.Length + 2);
        await pair.Client.WriteAsync(data);
        await Task.Run(() =>
        {
            pair.Client.Write(data, 0, data.Length);
            pair.Client.Write([8]);
            pair.Client.WriteByte(9);
            pair.Client.Flush();
        });
        Assert.Equal([.. data, .. data, 8, 9], await receiving.WaitAsync(s_patience));

        // Synchronous reads, and the older form, with a read waiting while another thread writes.
        var buffer = new byte[4];
        var read = pair.Client.BeginRead(buffer, 1, 3, null, null);
        pair.Client.EndWrite(pair.Client.BeginWrite([7], 0, 1, null, null));
        Assert.Equal([7], await pair.ReceiveAsync(1).WaitAsync(s_patience));
        await pair.Server.SendAsync(new byte[] { 1, 2, 3, 4, 5, 6 }, WebSocketMessageType.Binary, true, default);
        Assert.Equal(3, pair.Client.EndRead(read));
        Assert.Equal([0, 1, 2, 3], buffer);
        Assert.Equal(4, pair.Client.ReadByte());
        Assert.Equal(2, pair.Client.Read(buffer.AsSpan()));
    }

    [Fact]
    public async Task ConcurrentWritesDoNotMix()
    {
        await using var pair = await Pair.OpenAsync();
        var receiving = pair.ReceiveAsync(20 * 1000);
        await Task.WhenAll(Enumerable.Range(0, 20).Select(
            i => pair.Client.WriteAsync(Enumerable.Repeat((byte)i, 1000).ToArray()).AsTask()));
        var received = await receiving.WaitAsync(s_patience);
        Assert.All(received.Chunk(1000), chunk => Assert.Single(chunk.Distinct()));
    }

    [Fact]
    public async Task ACancelledReadLosesNothing()
    {
        await using var pair = await Pair.OpenAsync();
        var buffer = new byte[10];
        for (byte round = 0; round < 3; round++)
        {
            using var source = new CancellationTokenSource();
            var read = pair.Client.ReadAsync(buffer, source.Token).AsTask();
            Assert.False(read.IsCompleted);
            await Assert.ThrowsAsync<InvalidOperationException>(async () => await pair.Client.ReadExactlyAsync(buffer));
            await source.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => read.WaitAsync(s_patience));

            await pair.Server.SendAsync(new[] { round }, WebSocketMessageType.Binary, true, default);
            Assert.Equal(1, await pair.Client.ReadAsync(buffer).AsTask().WaitAsync(s_patience));
            Assert.Equal(round, buffer[0]);
        }

        await pair.Client.WriteAsync(new byte[] { 1 });
        Assert.Equal([1], await pair.ReceiveAsync(1).WaitAsync(s_patience));
    }

    [Fact]
    public async Task ANormalCloseIsTheEnd()
    {
        await using var pair = await Pair.OpenAsync();
        await pair.Server.SendAsync(new byte[] { 1 }, WebSocketMessageType.Binary, true, default);
        await pair.Server.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, null, default);
        var buffer = new byte[10];
        Assert.Equal(1, await pair.Client.ReadAsync(buffer));
        Assert.Equal(0, await pair.Client.ReadAsync(buffer));
        Assert.Equal(0, await pair.Client.ReadAsync(buffer));
    }

    [Fact]
    public async Task AnyOtherEndIsAnError()
    {
        var buffer = new byte[10];
        await using (var pair = await Pair.OpenAsync())
        {
            await pair.Server.CloseOutputAsync((WebSocketCloseStatus)1014, "no route", default);
            for (var round = 0; round < 2; round++)
            {
                var error = await Assert.ThrowsAsync<WebSocketTunnelException>(
                    async () => await pair.Client.ReadExactlyAsync(buffer));
                Assert.Equal(1014, (int)error.CloseStatus!);
                Assert.Contains("no route", error.Message, StringComparison.Ordinal);
            }
        }

        await using (var pair = await Pair.OpenAsync())
        {
            pair.Cut();
            var error = await Assert.ThrowsAsync<WebSocketTunnelException>(
                async () => await pair.Client.ReadAsync(buffer).AsTask().WaitAsync(s_patience));
            Assert.Null(error.CloseStatus);
        }

        await using (var pair = await Pair.OpenAsync())
        {
            await pair.Server.SendAsync(new byte[] { 65 }, WebSocketMessageType.Text, true, default);
            await Assert.ThrowsAsync<WebSocketTunnelException>(async () => await pair.Client.ReadExactlyAsync(buffer));
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DisposingClosesTheTunnel(bool synchronously)
    {
        await using var pair = await Pair.OpenAsync();
        var data = new byte[200_000];
        var receiving = pair.ReceiveAsync(data.Length);
        await pair.Client.WriteAsync(data);
        if (synchronously)
        {
            pair.Client.Dispose();
        }
        else
        {
            await pair.Client.DisposeAsync();
        }

        Assert.Equal(data, await receiving.WaitAsync(s_patience));
        var end = await pair.Server.ReceiveAsync(new byte[10], default).WaitAsync(s_patience);
        Assert.Equal(WebSocketMessageType.Close, end.MessageType);
        Assert.Equal(WebSocketCloseStatus.NormalClosure, end.CloseStatus);
        Assert.False(pair.Client.CanRead);
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await pair.Client.ReadExactlyAsync(new byte[1]));
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await pair.Client.WriteAsync(new byte[1]));
    }

    [Fact]
    public async Task DisposingEndsAReadInProgress()
    {
        await using var pair = await Pair.OpenAsync();
        var read = pair.Client.ReadAsync(new byte[10]).AsTask();
        await pair.Client.DisposeAsync();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => read.WaitAsync(s_patience));
    }

    [Fact]
    public async Task CarriesTls()
    {
        await using var pair = await Pair.OpenAsync();
        using var certificate = Certificate("server.example.com");
        await using var server = new SslStream(new WebSocketTunnelStream(pair.Server));
        await using var client = new SslStream(pair.Client, false, (_, _, _, _) => true);
        await Task.WhenAll(
            server.AuthenticateAsServerAsync(certificate),
            client.AuthenticateAsClientAsync("server.example.com")).WaitAsync(s_patience);
        var data = RandomNumberGenerator.GetBytes(100_000);
        var writing = client.WriteAsync(data).AsTask();
        var received = new byte[data.Length];
        await server.ReadExactlyAsync(received).AsTask().WaitAsync(s_patience);
        await writing;
        Assert.Equal(data, received);
    }

    [Fact]
    public async Task ConnectsWithWhatTheApplicationGives()
    {
        await using var gateway = new Gateway();
        var credential = new NetworkCredential("injected", "temporary");
        var asked = new List<(string, int)>();
        var connector = new WebSocketConnector((host, port, _) =>
        {
            asked.Add((host, port));
            return new(new WebSocketTunnel
            {
                Url = gateway.Url,
                IsTlsTerminated = true,
                Credential = credential,
                KdcUrl = new Uri("https://gateway.example.com/kdc"),
            });
        });
        for (var round = 0; round < 2; round++)
        {
            var connected = await connector.ConnectAsync("dc.example.com", 389 + round);
            await using var stream = connected.Stream;
            Assert.True(connected.IsTlsTerminated);
            Assert.Same(credential, connected.Credential);
            Assert.Equal("/kdc", connected.KdcUrl!.AbsolutePath);
            Assert.DoesNotContain(Token, connected.ToString(), StringComparison.Ordinal);
            await stream.WriteAsync("echo"u8.ToArray());
            var reply = new byte[4];
            await stream.ReadExactlyAsync(reply).AsTask().WaitAsync(s_patience);
            Assert.Equal("echo"u8.ToArray(), reply);
        }

        Assert.Equal([("dc.example.com", 389), ("dc.example.com", 390)], asked);
        Assert.Contains(Token, gateway.LastRequest, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n", 403)]
    [InlineData("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/\r\nContent-Length: 0\r\n\r\n", 302)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", 200)]
    public async Task ReportsARefusal(string answer, int status)
    {
        await using var gateway = new Gateway { Answer = answer };
        var error = await Assert.ThrowsAsync<WebSocketTunnelException>(() => ConnectAsync(gateway.Url));
        Assert.Equal(status, (int)error.StatusCode!);
        Assert.DoesNotContain(Token, error.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task ReportsAServerThatIsNotThere()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var url = new Uri($"ws://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/?token={Token}");
        listener.Stop();
        var error = await Assert.ThrowsAsync<WebSocketTunnelException>(() => ConnectAsync(url));
        Assert.Null(error.StatusCode);
        Assert.DoesNotContain(Token, error.ToString(), StringComparison.Ordinal);

        var wrong = await Assert.ThrowsAsync<ArgumentException>(
            () => ConnectAsync(new Uri($"https://gateway.example.com/?token={Token}")));
        Assert.DoesNotContain(Token, wrong.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task GivesUp()
    {
        await using var gateway = new Gateway { Answer = "" };
        await Assert.ThrowsAsync<TimeoutException>(() => ConnectAsync(
            gateway.Url, new WebSocketConnectorOptions { ConnectTimeout = TimeSpan.FromMilliseconds(200) }));

        using var source = new CancellationTokenSource(200);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => ConnectAsync(gateway.Url, cancellationToken: source.Token));
    }

    /// <summary>The user takes longer than the timeout to accept the certificate.</summary>
    [Fact]
    public async Task ChecksTheCertificateWithoutHurryingTheUser()
    {
        using var certificate = Certificate("localhost");
        await using var gateway = new Gateway { Certificate = certificate };
        var error = await Assert.ThrowsAsync<WebSocketTunnelException>(() => ConnectAsync(gateway.Url));
        Assert.IsType<AuthenticationException>(error.GetBaseException());

        var errors = SslPolicyErrors.None;
        var clock = new Clock();
        var stream = await gateway.ConnectAsync(new WebSocketConnectorOptions
        {
            Clock = clock,
            ConnectTimeout = TimeSpan.FromSeconds(8),
            CertificateValidationCallback = (_, _, _, found) =>
            {
                errors = found;
                clock.Advance(TimeSpan.FromSeconds(9));
                return true;
            },
        });
        await stream.DisposeAsync();
        Assert.Equal(SslPolicyErrors.RemoteCertificateChainErrors, errors);
        Assert.True(gateway.LastProtocol is SslProtocols.Tls12 or SslProtocols.Tls13);
    }

    /// <summary>The TLS runs as the process, and the application decides on the certificate as itself.</summary>
    [SkippableTheory]
    [MemberData(nameof(ImpersonationTests.Users), MemberType = typeof(ImpersonationTests))]
    public async Task ConnectsWhileTheCallerImpersonates(WindowsUserKind kind, bool flows)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new SkipException("only Windows has users to impersonate");
        }

        using var certificate = Certificate("localhost");
        await using var gateway = new Gateway { Certificate = certificate };
        var asked = new List<TokenImpersonationLevel>();
        await ConnectOnceAsync();
        await WindowsUser.RunAsync(kind, flows, ConnectOnceAsync);
        Assert.Equal(2, asked.Count);
        Assert.Equal(TokenImpersonationLevel.None, asked[0]);
        Assert.Equal(flows, asked[1] != TokenImpersonationLevel.None);

        async Task<int> ConnectOnceAsync()
        {
            var stream = await gateway.ConnectAsync(new WebSocketConnectorOptions
            {
                CertificateValidationCallback = (_, _, _, errors) =>
                {
                    asked.Add(OperatingSystem.IsWindows() ? WindowsUser.Current.Level : default);
                    return errors == SslPolicyErrors.RemoteCertificateChainErrors;
                },
            });
            await stream.DisposeAsync();
            return 0;
        }
    }

    /// <summary>The same twice, for an HTTPS proxy and for the server behind it.</summary>
    [Fact]
    public async Task ChecksTheCertificateOfAProxyWithoutHurryingTheUser()
    {
        using var certificate = Certificate("localhost");
        await using var gateway = new Gateway { Certificate = certificate };
        var asked = 0;
        var clock = new Clock();
        var stream = await gateway.ConnectAsync(new WebSocketConnectorOptions
        {
            Proxy = new WebProxy(new Uri(gateway.Url.AbsoluteUri.Replace("wss:", "https:", StringComparison.Ordinal))),
            Clock = clock,
            ConnectTimeout = TimeSpan.FromSeconds(8),
            CertificateValidationCallback = (_, _, _, _) =>
            {
                asked++;
                clock.Advance(TimeSpan.FromSeconds(9));
                return true;
            },
        }, new Uri("wss://gateway.example.com/"));
        await stream.DisposeAsync();
        Assert.Equal(2, asked);
    }

    /// <summary>The time before the question counts, and so does the time after it.</summary>
    [Fact]
    public async Task TheTimeoutGoesOnAfterTheCertificate()
    {
        using var certificate = Certificate("localhost");
        await using var gateway = new Gateway { Certificate = certificate, Answer = string.Empty };
        var clock = new Clock();
        var connecting = ConnectAsync(gateway.Url, new WebSocketConnectorOptions
        {
            Clock = clock,
            ConnectTimeout = TimeSpan.FromSeconds(8),
            CertificateValidationCallback = (_, _, _, _) =>
            {
                clock.Advance(TimeSpan.FromSeconds(9));
                return true;
            },
        });

        // The server has the request, so the certificate was accepted, and does not answer.
        await gateway.Requested.WaitAsync(s_patience);
        clock.Advance(TimeSpan.FromSeconds(7));
        Assert.False(connecting.IsCompleted);
        clock.Advance(TimeSpan.FromSeconds(1));
        await Assert.ThrowsAsync<TimeoutException>(() => connecting);
    }

    /// <summary>A write that starts while the stream is disposed fails instead of waiting forever.</summary>
    [Fact]
    public async Task DisposingEndsAWriteThatStarts()
    {
        // Which one comes first is a matter of nanoseconds, so this takes many tries.
        for (var i = 0; i < 500; i++)
        {
            var stream = new WebSocketTunnelStream(new IdleWebSocket());
            using var start = new Barrier(5);
            var writing = Enumerable.Range(0, 4).Select(writer => Task.Factory.StartNew(
                async () =>
                {
                    start.SignalAndWait();
                    Thread.SpinWait((i % 50) + writer);
                    while (true)
                    {
                        await stream.WriteAsync(new byte[1]);
                    }
                },
                TaskCreationOptions.LongRunning).Unwrap()).ToArray();
            start.SignalAndWait();
            await stream.DisposeAsync();
            foreach (var write in writing)
            {
                await Assert.ThrowsAsync<ObjectDisposedException>(() => write.WaitAsync(s_patience));
            }
        }
    }

    /// <summary>A client always has a read in progress. Its last write needs the other side's answer to the close all the same.</summary>
    [Fact]
    public async Task DisposingDuringAReadWaitsForTheOtherSide()
    {
        var webSocket = new ScriptedWebSocket();
        var stream = new WebSocketTunnelStream(webSocket);
        var reading = stream.ReadAsync(new byte[1]).AsTask();
        await stream.WriteAsync(new byte[] { 1 });
        var disposing = stream.DisposeAsync().AsTask();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => reading.WaitAsync(s_patience));
        await webSocket.CloseSent.WaitAsync(s_patience);
        Assert.False(webSocket.IsDisposed);
        webSocket.CloseFromTheOtherSide();
        await disposing.WaitAsync(s_patience);
        Assert.True(webSocket.IsDisposed);
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => _ = await stream.ReadAsync(new byte[1]));
    }

    [Fact]
    public async Task ACancelledWriteIsACancellation()
    {
        using var source = new CancellationTokenSource();
        await using var stream = new WebSocketTunnelStream(new ScriptedWebSocket
        {
            Sending = _ =>
            {
                // What a WebSocket throws depends on where the cancellation finds it.
                source.Cancel();
                throw new WebSocketException(WebSocketError.ConnectionClosedPrematurely);
            },
        });
        var error = await Assert.ThrowsAnyAsync<OperationCanceledException>(
            async () => await stream.WriteAsync(new byte[1], source.Token));
        Assert.Equal(source.Token, error.CancellationToken);
    }

    [Fact]
    public void ASynchronousWriteKeepsNoCopy()
    {
        ArraySegment<byte> sent = default;
        using var stream = new WebSocketTunnelStream(new ScriptedWebSocket
        {
            Sending = data =>
            {
                sent = data;
                Assert.Equal("secret"u8.ToArray(), data.ToArray());
                return Task.CompletedTask;
            },
        });
        stream.Write("secret"u8);
        Assert.Equal(new byte[6], sent.ToArray());
    }

    private static async Task<Stream> ConnectAsync(
        Uri url, WebSocketConnectorOptions? options = null, CancellationToken cancellationToken = default)
    {
        var connector = new WebSocketConnector((_, _, _) => new(new WebSocketTunnel { Url = url }), options);
        return (await connector.ConnectAsync("dc.example.com", 389, cancellationToken).AsTask().WaitAsync(s_patience))
            .Stream;
    }

    private static X509Certificate2 Certificate(string name)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(name);
        request.CertificateExtensions.Add(names.Build());
        using var certificate = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));

        // Windows only serves TLS with a key from a file.
        return X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pkcs12), null);
    }

    /// <summary>One whose other side does what the test says.</summary>
    private sealed class ScriptedWebSocket : IdleWebSocket
    {
        private readonly TaskCompletionSource _closeSent = new(TaskCreationOptions.RunContinuationsAsynchronously);

        internal Func<ArraySegment<byte>, Task> Sending { get; init; } = _ => Task.CompletedTask;

        internal Task CloseSent => _closeSent.Task;

        internal bool IsDisposed { get; private set; }

        internal void CloseFromTheOtherSide() => Closed.TrySetResult();

        public override Task CloseOutputAsync(
            WebSocketCloseStatus closeStatus, string? statusDescription, CancellationToken cancellationToken)
        {
            _closeSent.TrySetResult();
            return Task.CompletedTask;
        }

        public override void Dispose()
        {
            IsDisposed = true;
            Closed.TrySetException(new ObjectDisposedException(null));
        }

        public override Task SendAsync(
            ArraySegment<byte> buffer, WebSocketMessageType messageType, bool endOfMessage, CancellationToken cancellationToken) =>
            Sending(buffer);
    }

    /// <summary>One that takes everything, and answers nothing but a close.</summary>
    private class IdleWebSocket : WebSocket
    {
        protected TaskCompletionSource Closed { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public override WebSocketCloseStatus? CloseStatus => WebSocketCloseStatus.NormalClosure;

        public override string? CloseStatusDescription => null;

        public override WebSocketState State => WebSocketState.Open;

        public override string? SubProtocol => null;

        public override void Abort()
        {
        }

        public override Task CloseAsync(
            WebSocketCloseStatus closeStatus, string? statusDescription, CancellationToken cancellationToken) =>
            CloseOutputAsync(closeStatus, statusDescription, cancellationToken);

        public override Task CloseOutputAsync(
            WebSocketCloseStatus closeStatus, string? statusDescription, CancellationToken cancellationToken)
        {
            Closed.TrySetResult();
            return Task.CompletedTask;
        }

        public override void Dispose()
        {
        }

        public override async Task<WebSocketReceiveResult> ReceiveAsync(
            ArraySegment<byte> buffer, CancellationToken cancellationToken)
        {
            await Closed.Task;
            return new WebSocketReceiveResult(0, WebSocketMessageType.Close, true);
        }

        public override Task SendAsync(
            ArraySegment<byte> buffer, WebSocketMessageType messageType, bool endOfMessage, CancellationToken cancellationToken) =>
            Task.CompletedTask;
    }

    /// <summary>Our stream and the other end's WebSocket, over a connection to this machine.</summary>
    private sealed class Pair : IAsyncDisposable
    {
        private readonly TcpClient _connection;

        private Pair(WebSocketTunnelStream client, WebSocket server, TcpClient connection)
        {
            Client = client;
            Server = server;
            _connection = connection;
        }

        internal WebSocketTunnelStream Client { get; }

        internal WebSocket Server { get; }

        internal static async Task<Pair> OpenAsync()
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var client = new TcpClient();
            var accepting = listener.AcceptTcpClientAsync();
            await client.ConnectAsync((IPEndPoint)listener.LocalEndpoint);
            var server = await accepting;
            return new Pair(
                new WebSocketTunnelStream(WebSocket.CreateFromStream(client.GetStream(), new WebSocketCreationOptions())),
                WebSocket.CreateFromStream(server.GetStream(), new WebSocketCreationOptions { IsServer = true }),
                server);
        }

        internal async Task<byte[]> ReceiveAsync(int count)
        {
            var data = new byte[count];
            for (var read = 0; read < count;)
            {
                var result = await Server.ReceiveAsync(data.AsMemory(read), default);
                Assert.Equal(WebSocketMessageType.Binary, result.MessageType);
                read += result.Count;
            }

            return data;
        }

        internal void Cut() => _connection.Dispose();

        public async ValueTask DisposeAsync()
        {
            _connection.Dispose();
            await Client.DisposeAsync();
        }
    }

    /// <summary>Answers WebSocket requests, then sends back what it receives.</summary>
    private sealed class Gateway : IAsyncDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _stopping = new();
        private readonly TaskCompletionSource _requested = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly Task _running;

        internal Gateway()
        {
            _listener.Start();
            _running = RunAsync();
        }

        /// <summary>What to answer instead of opening the WebSocket; nothing when empty.</summary>
        internal string? Answer { get; init; }

        internal X509Certificate2? Certificate { get; init; }

        internal string LastRequest { get; private set; } = "";

        /// <summary>How its connections ended, but for those that ended well.</summary>
        private ConcurrentQueue<Exception> Failures { get; } = new();

        /// <summary>Ends once a request came.</summary>
        internal Task Requested => _requested.Task;

        internal SslProtocols LastProtocol { get; private set; }

        internal Uri Url
        {
            get
            {
                var port = ((IPEndPoint)_listener.LocalEndpoint).Port;
                return new Uri($"{(Certificate is null ? "ws://127.0.0.1" : "wss://localhost")}:{port}/jet/fwd/tcp?token={Token}");
            }
        }

        /// <summary>Connects to it, and tells its side too when that fails.</summary>
        internal async Task<Stream> ConnectAsync(WebSocketConnectorOptions options, Uri? url = null)
        {
            try
            {
                return await WebSocketTests.ConnectAsync(url ?? Url, options);
            }
            catch (Exception exception)
            {
                // Then its side of the connections is complete.
                await StopAsync();
                throw new InvalidOperationException(
                    $"no connection; the server's side: {string.Join(Environment.NewLine, Failures)}", exception);
            }
        }

        public async ValueTask DisposeAsync()
        {
            await StopAsync();
            _stopping.Dispose();
        }

        private async Task StopAsync()
        {
            await _stopping.CancelAsync();
            _listener.Stop();
            await _running.WaitAsync(s_patience);
        }

        private async Task RunAsync()
        {
            var serving = new List<Task>();
            try
            {
                while (true)
                {
                    serving.Add(ServeAsync(await _listener.AcceptTcpClientAsync(_stopping.Token)));
                }
            }
            catch (Exception) when (_stopping.IsCancellationRequested)
            {
                // Cancelled, or stopped between two connections.
                await Task.WhenAll(serving);
            }
            finally
            {
                // Whoever comes after a failure is refused, instead of waiting for nobody.
                _listener.Stop();
            }
        }

        private async Task<(Stream Stream, string Request)> ReceiveRequestAsync(Stream stream)
        {
            if (Certificate is not null)
            {
                var tls = new SslStream(stream);
                await tls.AuthenticateAsServerAsync(
                    new SslServerAuthenticationOptions
                    {
                        // Offline: it would look for the issuer on the network.
                        ServerCertificateContext = SslStreamCertificateContext.Create(Certificate, null, offline: true),
                    },
                    _stopping.Token);
                LastProtocol = tls.SslProtocol;
                stream = tls;
            }

            var request = new StringBuilder();
            var one = new byte[1];
            while (!request.ToString().EndsWith("\r\n\r\n", StringComparison.Ordinal))
            {
                await stream.ReadExactlyAsync(one, _stopping.Token);
                request.Append((char)one[0]);
            }

            return (stream, request.ToString());
        }

        private async Task ServeAsync(TcpClient connection)
        {
            using (connection)
            {
                try
                {
                    Stream stream = connection.GetStream();
                    (stream, LastRequest) = await ReceiveRequestAsync(stream);
                    if (LastRequest.StartsWith("CONNECT ", StringComparison.Ordinal))
                    {
                        // A proxy, whose destination is this same server.
                        await stream.WriteAsync("HTTP/1.1 200 OK\r\n\r\n"u8.ToArray(), _stopping.Token);
                        (stream, LastRequest) = await ReceiveRequestAsync(stream);
                    }

                    _requested.TrySetResult();
                    if (Answer is not null)
                    {
                        await stream.WriteAsync(Encoding.ASCII.GetBytes(Answer), _stopping.Token);
                        await Task.Delay(Answer.Length == 0 ? Timeout.Infinite : 100, _stopping.Token);
                        return;
                    }

                    const string name = "Sec-WebSocket-Key: ";
                    var key = LastRequest.Split("\r\n").Single(
                        line => line.StartsWith(name, StringComparison.OrdinalIgnoreCase))[name.Length..];
#pragma warning disable CA5350 // The WebSocket handshake (RFC 6455 4.2.2) is SHA-1.
                    var accept = Convert.ToBase64String(SHA1.HashData(
                        Encoding.ASCII.GetBytes($"{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11")));
#pragma warning restore CA5350
                    await stream.WriteAsync(
                        Encoding.ASCII.GetBytes(
                            "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                            + $"Sec-WebSocket-Accept: {accept}\r\n\r\n"),
                        _stopping.Token);
                    using var webSocket = WebSocket.CreateFromStream(
                        stream, new WebSocketCreationOptions { IsServer = true });
                    var buffer = new byte[1000];
                    while (true)
                    {
                        var result = await webSocket.ReceiveAsync(buffer.AsMemory(), _stopping.Token);
                        if (result.MessageType == WebSocketMessageType.Close)
                        {
                            await webSocket.CloseOutputAsync(
                                WebSocketCloseStatus.NormalClosure, null, _stopping.Token);
                            return;
                        }

                        await webSocket.SendAsync(
                            buffer.AsMemory(0, result.Count), result.MessageType, result.EndOfMessage, _stopping.Token);
                    }
                }
                catch (Exception exception) when (exception is IOException or OperationCanceledException
                    or AuthenticationException or WebSocketException)
                {
                    // The client left, or the test is over.
                    Failures.Enqueue(exception);
                }
            }
        }
    }

    /// <summary>A time that only the test moves.</summary>
    private sealed class Clock : TimeProvider
    {
        private readonly List<Timer> _timers = [];
        private long _now;

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;

        public override long GetTimestamp() => Interlocked.Read(ref _now);

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            var timer = new Timer(this, () => callback(state));
            timer.Change(dueTime, period);
            lock (_timers)
            {
                _timers.Add(timer);
            }

            return timer;
        }

        internal void Advance(TimeSpan time)
        {
            var now = Interlocked.Add(ref _now, time.Ticks);
            Timer[] timers;
            lock (_timers)
            {
                timers = [.. _timers];
            }

            foreach (var timer in timers)
            {
                timer.RunIfDue(now);
            }
        }

        /// <summary>A timer that runs once.</summary>
        private sealed class Timer(Clock clock, Action callback) : ITimer
        {
            private long _due = long.MaxValue;

            public bool Change(TimeSpan dueTime, TimeSpan period)
            {
                Volatile.Write(
                    ref _due, dueTime == Timeout.InfiniteTimeSpan ? long.MaxValue : clock.GetTimestamp() + dueTime.Ticks);
                return true;
            }

            internal void RunIfDue(long now)
            {
                if (Volatile.Read(ref _due) <= now)
                {
                    _due = long.MaxValue;
                    callback();
                }
            }

            public void Dispose() => Volatile.Write(ref _due, long.MaxValue);

            public ValueTask DisposeAsync()
            {
                Dispose();
                return default;
            }
        }
    }
}
