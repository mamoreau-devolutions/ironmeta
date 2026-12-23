using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using Devolutions.IronMeta.Core;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;
using Devolutions.IronSql.Proxy;
using Devolutions.IronSql.Server;
using Devolutions.IronSql.Tests.Server;
using Xunit;
using static Devolutions.IronSql.Tests.Proxy.ProxyFixture;

namespace Devolutions.IronSql.Tests.Proxy;

/// <summary>What a side writes last gets through a socket to a peer that is behind, and that still sends.</summary>
public class LastWritesTests
{
    private const int Length = 150_000;

    /// <summary>
    /// The computer may lose a connection to itself. Without what these tests are about, they fail every time.
    /// </summary>
    private const int Attempts = 4;

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task A_refused_login_says_why(bool proxied) => TryAsync(async () =>
    {
        var reason = new string('x', 30_000);
        var refusal = new LoginDecision.Reject(18456, reason);
        var handler = new DelegateHandler((_, _) => []) { OnLogin = _ => refusal };
        await using var server = new SqlServer(handler, new());
        var proxy = new SqlProxy(new SqlProxyOptions { Upstream = TestTdsClient.Config() });
        var (near, far) = await ConnectAsync();
        var serving = proxied ? proxy.TerminateAsync(far, new Decided(refusal)) : server.ServeAsync(far, default);
        var failure = await Assert.ThrowsAnyAsync<Exception>(() => TestTdsClient.ConnectAsync(new SlowStream(near)));
        await serving.WaitAsync(Limit);
        Assert.Contains(reason, failure.ToString(), StringComparison.Ordinal);
    });

    /// <summary>The server answers and is gone, while the client goes on sending.</summary>
    [Theory]
    [InlineData(EncryptionMode.NotSupported)]
    [InlineData(EncryptionMode.On)]
    [InlineData(EncryptionMode.Strict)]
    public Task The_last_response_gets_through_the_terminating_proxy(EncryptionMode encryption) => TryAsync(async () =>
    {
        var handler = new DelegateHandler((_, _) => [Reply.Scalar("v", new string('x', Length / 2))])
        {
            OnLogin = _ => new LoginDecision.Accept(),
        };
        await using var server = new MemoryListener(new SqlServer(handler, new()).ServeAsync);
        var proxy = new SqlProxy(new SqlProxyOptions
        {
            Upstream = TestTdsClient.Config(),
            Certificate = TestTdsClient.Certificate,
        });
        var (near, far) = await ConnectAsync();
        var serving = proxy.TerminateAsync(far, new ConnectedStream(server.Connect()), new Decided(new LoginDecision.Accept()));
        int received;
        using (var client = await TestTdsClient.ConnectAsync(near, TestTdsClient.Config(encryption)))
        {
            await client.SendBatchAsync("LARGE");
            var (header, payload) = await client.ReadPacketAsync();
            received = payload.Length;

            // Before the server leaves, the proxy has most of the response, and the client next to nothing.
            var dropping = DropAsync();
            while (!header.IsEndOfMessage)
            {
                await Task.Delay(1);
                try
                {
                    await client.SendAsync(PacketType.Attention, []);
                }
                catch (IOException)
                {
                    // The proxy may be gone.
                }

                (header, payload) = await client.ReadPacketAsync();
                received += payload.Length;
            }

            await dropping;
        }

        await serving.WaitAsync(Limit).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        Assert.True(received > Length, $"{received} bytes");

        async Task DropAsync()
        {
            await Task.Delay(100);
            await server.DropConnectionsAsync();
        }
    });

    /// <summary>
    /// With messages that the relay follows (a response), and with those it only copies (TLS). The caller may have TLS of its
    /// own under them.
    /// </summary>
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public Task The_last_response_gets_through_the_relay(bool opaque, bool tls) => TryAsync(async () =>
    {
        var (near, far) = await ConnectAsync(tls ? stream => new TlsStream(stream) : null);
        var (upstream, server) = MemoryListener.CreatePair();
        var serving = Relay(far, upstream);
        await using var client = new SlowStream(near);
        var request = Request(opaque, 100);
        await client.WriteAsync(request);
        await server.ReadExactlyAsync(new byte[request.Length]).AsTask().WaitAsync(Limit);
        var response = Message(PacketType.TabularResult, Length);
        var answering = AnswerAsync();
        Assert.Equal(response.Length, await client.CountAsync());
        await answering;
        await client.DisposeAsync();
        try
        {
            await serving.WaitAsync(Limit);
        }
        catch (IOException)
        {
            // The server is gone, and an attention came for it before its end did.
        }

        async Task AnswerAsync()
        {
            await server.WriteAsync(response);
            await server.DisposeAsync();
        }
    });

    /// <summary>A client that leaves after its last request: the server gets all of it, though it still sends.</summary>
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public Task The_last_request_gets_through_the_relay(bool opaque, bool tls) => TryAsync(async () =>
    {
        var (near, far) = await ConnectAsync(tls ? stream => new TlsStream(stream) : null);
        await CheckLastRequestAsync(near, far, opaque);
    });

    /// <summary>TLS that cannot tell its end while it is read: the server gets the request all the same, and the time to.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task The_last_request_gets_through_other_TLS(bool opaque) => TryAsync(async () =>
    {
        var (near, far) = await ConnectAsync(stream => new SslStream(stream));
        await CheckLastRequestAsync(near, far, opaque);
    });

    private static async Task CheckLastRequestAsync(Stream near, Stream far, bool opaque)
    {
        var (downstream, client) = MemoryListener.CreatePair();
        var serving = Relay(downstream, far);
        var request = Request(opaque, Length);
        var asking = AskAsync();
        await using var server = new SlowStream(near);
        Assert.Equal(request.Length, await server.CountAsync());
        await asking;
        await server.DisposeAsync();
        await serving.WaitAsync(Limit);

        async Task AskAsync()
        {
            await client.WriteAsync(request);
            await client.DisposeAsync();
        }
    }

    private static async Task Relay(Stream client, Stream server)
    {
        await using (client)
        await using (server)
        {
            await RelayDriver.RunAsync(client, server, new Relay(new ForwardAll()), default);
        }
    }

    private static byte[] Request(bool opaque, int length)
    {
        var request = Message(PacketType.SqlBatch, length);
        if (opaque)
        {
            request.AsSpan().Fill(0x16);
        }

        return request;
    }

    private static byte[] Message(PacketType type, int length) =>
        new TdsMessage(type, new byte[length]).ToPackets(Packet.DefaultSize);

    /// <summary>The two ends of a connection; the first one has a small receive buffer.</summary>
    private static async Task<(NetworkStream Near, NetworkStream Far)> ConnectAsync()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var near = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true, ReceiveBufferSize = 4096 };
        var accepting = listener.AcceptSocketAsync();
        await near.ConnectAsync(listener.LocalEndpoint);
        var far = await accepting;
        far.NoDelay = true;
        return (new NetworkStream(near, ownsSocket: true), new NetworkStream(far, ownsSocket: true));
    }

    /// <summary>The same, in TLS or not. <paramref name="tls"/> makes that of the far end, which is the client of it.</summary>
    private static async Task<(Stream Near, Stream Far)> ConnectAsync(Func<Stream, SslStream>? tls)
    {
        var (near, far) = await ConnectAsync();
        if (tls is null)
        {
            return (near, far);
        }

        using var certificate = new ServerCertificate(TestTdsClient.Certificate, null);
        var (server, client) = (new TlsStream(near), tls(far));
        var accepting = server.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
        {
            ServerCertificateContext = certificate.Context,
        });
        var connecting = client.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = "server",
            RemoteCertificateValidationCallback = (_, _, _, _) => true,
        });
        await Task.WhenAll(accepting, connecting).WaitAsync(Limit);
        return (server, client);
    }

    private static async Task TryAsync(Func<Task> test)
    {
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                await test();
                return;
            }
            catch (Exception) when (attempt < Attempts)
            {
                // Again.
            }
        }
    }

    private sealed class Decided(LoginDecision decision) : ILoginAuthenticator
    {
        public ClientIdentity? Identity => null;

        public ValueTask<LoginDecision> AuthenticateAsync(LoginRequest request, CancellationToken cancellationToken) =>
            new(decision);

        public void Dispose()
        {
        }
    }

    /// <summary>Reads little at a time, and once enough came sends an attention with each.</summary>
    private sealed class SlowStream(Stream inner) : Stream
    {
        private static readonly byte[] Attention = [(byte)PacketType.Attention, 1, 0, 8, 0, 0, 1, 0];

        private int _received;

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        /// <summary>Reads to the end, or to a reset, and returns how much that was.</summary>
        public async Task<int> CountAsync()
        {
            var buffer = new byte[4096];
            try
            {
                while (await ReadAsync(buffer).AsTask().WaitAsync(Limit) != 0)
                {
                }
            }
            catch (IOException)
            {
                // The rest is lost.
            }

            return _received;
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await Task.Delay(1, cancellationToken);
            var length = await inner.ReadAsync(buffer[..Math.Min(buffer.Length, 2048)], cancellationToken);
            _received += length;
            if (_received > 2048 && length != 0)
            {
                try
                {
                    await inner.WriteAsync(Attention, cancellationToken);
                }
                catch (IOException)
                {
                    // The other side may be gone.
                }
            }

            return length;
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            inner.WriteAsync(buffer, cancellationToken);

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                inner.Dispose();
            }

            base.Dispose(disposing);
        }
    }
}
