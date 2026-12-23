using System.Diagnostics;
using System.Net;
using System.Net.Quic;
using System.Net.Security;
using System.Net.Sockets;
using Devolutions.IronMeta.Core;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Proxy;
using Devolutions.IronSmb.Server;
using Devolutions.IronSmb.Tests.Client;
using Devolutions.IronSmb.Tests.Server;
using static Devolutions.IronSmb.Tests.Proxy.TerminateProtocolTests;

namespace Devolutions.IronSmb.Tests.Proxy;

// The tests of QUIC are skipped where it is not supported.
#pragma warning disable CA1416

/// <summary>Who answers the client of a <see cref="SocketEndingTests"/>.</summary>
public enum Answering
{
    Server,
    Relay,
    Termination,
}

/// <summary>What the connections run on.</summary>
public enum Transport
{
    Tcp,
    Tls,
    Quic,
}

/// <summary>
/// A socket that is closed before everything was read, or that gets something afterwards, resets the connection, and drops what
/// is still on its way to the other side. So whoever ends a connection waits for the peer to close it too.
/// </summary>
public class SocketEndingTests
{
    private const int Reads = 14;
    private const int ReadLength = 65536;

    /// <summary>
    /// A client that asks for much, and says at once that nothing more comes, or breaks the protocol and goes on sending, gets
    /// the answers to what it asked for before, however slowly it reads.
    /// </summary>
    [SkippableTheory]
    [InlineData(Answering.Server, Transport.Tcp, false)]
    [InlineData(Answering.Server, Transport.Tcp, true)]
    [InlineData(Answering.Server, Transport.Tls, false)]
    [InlineData(Answering.Server, Transport.Tls, true)]
    [InlineData(Answering.Server, Transport.Quic, false)]
    [InlineData(Answering.Server, Transport.Quic, true)]
    [InlineData(Answering.Relay, Transport.Tcp, false)]
    [InlineData(Answering.Relay, Transport.Tcp, true)]
    [InlineData(Answering.Relay, Transport.Tls, false)]
    [InlineData(Answering.Termination, Transport.Tcp, false)]
    [InlineData(Answering.Termination, Transport.Tcp, true)]
    [InlineData(Answering.Termination, Transport.Tls, false)]
    [InlineData(Answering.Termination, Transport.Tls, true)]
    public Task TheLastAnswersGetToASlowClient(Answering answering, Transport transport, bool isViolation) =>
        LastAnswersAsync(answering, transport, isViolation, TimeSpan.FromMilliseconds(10));

    /// <summary>
    /// The network stands still for longer than a peer may do nothing: while the server writes, and when it is done, so that
    /// it closes the connection meanwhile.
    /// </summary>
    [Fact]
    public Task TheLastAnswersGetThroughAPauseOfTheNetwork() => Task.WhenAll(
        from standsStillAt in new[] { Reads * ReadLength / 4, Reads * ReadLength - 1000 }
        from isViolation in new[] { false, true }
        select LastAnswersAsync(
            Answering.Server, Transport.Tcp, isViolation, TimeSpan.FromMilliseconds(1), standsStillAt));

    private static async Task LastAnswersAsync(
        Answering answering, Transport transport, bool isViolation, TimeSpan pause, int? standsStillAt = null)
    {
        await using var server = LocalServer.Start();
        await File.WriteAllBytesAsync(server.PathOf("large.bin"), TestData.Pattern(Reads * ReadLength, 3));
        await ManageAsync(Reads, async () =>
        {
            await using var connection = standsStillAt is { } at
                ? await ThroughAPauseAsync(at)
                : await PairAsync(transport, server);
            var serving = ServeAsync(answering, server, connection.Far);
            using var client = await RawClient.ConnectAsync(connection.Near, server.Options, TestServer.Credential);
            await client.AuthenticateAsync();
            var tree = await ConnectTreeAsync(client);
            await client.SendEncryptedAsync(On(client, tree, PolicyTests.Open("large.bin")));
            var file = Assert.IsType<CreateResponse>((await FinalsAsync(client, 1))[0].Body).FileId;
            for (var index = 0; index < Reads; index++)
            {
                var read = new ReadRequest { FileId = file, Offset = (ulong)(index * ReadLength), Length = ReadLength };
                await client.SendEncryptedAsync(On(client, tree, read));
            }

            var sending = isViolation ? BreakAsync(client) : EndWritingAsync(connection.Near);
            await Task.Delay(300);
            var received = 0;
            try
            {
                while (await client.TryReceiveAsync() is { } responses)
                {
                    received += responses.Count(response => response.Body is ReadResponse { Data.Length: ReadLength });
                    await Task.Delay(pause);
                }
            }
            catch (TimeoutException) when (transport != Transport.Quic && serving.IsCompleted)
            {
                // The other side closed the connection long ago, and the machine lost that: nobody sends a reset again.
                return -1;
            }

            client.Dispose();
            await ((Task)Task.WhenAll(serving, sending)).WaitAsync(TestServer.Patience)
                .ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            return received;
        });

        // Then something that nobody reads.
        static async Task BreakAsync(RawClient client)
        {
            await client.SendAsync("this is not SMB"u8.ToArray());
            for (var index = 0; index < 20; index++)
            {
                await client.SendUnframedAsync(new byte[1000]);
            }
        }
    }

    /// <summary>
    /// A client that leaves gets its last answer, after which the relay does not wait for the server to close the connection.
    /// </summary>
    [Fact]
    public async Task TheRelayEndsWithTheLastAnswer()
    {
        await using var client = await PairAsync(Transport.Tcp);
        await using var server = await PairAsync(Transport.Tcp);
        var relaying = SmbProxy.RelayAsync(client.Far, server.Near, new SmbPolicy { AllowAnyShare = true });
        var request = new Header(Command.Echo) { CreditCharge = 1, Credits = 1, MessageId = 1 };
        await SmbTransport.WriteFrameAsync(client.Near, new EchoRequest().EncodeRequest(request));
        await EndWritingAsync(client.Near);
        Assert.NotNull(await SmbTransport.ReadFrameAsync(server.Far));
        Assert.Null(await SmbTransport.ReadFrameAsync(server.Far));
        await Task.Delay(100);
        Assert.False(relaying.IsCompleted, "the server did not answer yet");

        var clock = Stopwatch.StartNew();
        await SmbTransport.WriteFrameAsync(
            server.Far, new ResponseMessage(request with { Credits = 1 }, new EchoResponse()).Encode());
        Assert.NotNull(await SmbTransport.ReadFrameAsync(client.Near));
        Assert.Null(await SmbTransport.ReadFrameAsync(client.Near));
        await client.Near.DisposeAsync();
        await relaying.WaitAsync(TestServer.Patience);
        Assert.InRange(clock.Elapsed, TimeSpan.Zero, LastWrites.Patience - TimeSpan.FromMilliseconds(500));
    }

    /// <summary>
    /// A client that takes longer for its answers than a peer may do nothing, but goes on reading.
    /// </summary>
    [Fact]
    public async Task TheLastAnswersGetToAVerySlowClient()
    {
        var pause = LastWrites.Patience * 1.4 / Reads;
        await Task.WhenAll(Enum.GetValues<Answering>().Select(
            answering => LastAnswersAsync(answering, Transport.Tcp, false, pause)));
    }

    /// <summary>
    /// What a client wrote gets to a slow server when the client is closed without waiting for the answers. Where the
    /// socket takes them all, as on Linux, the server takes longer than a peer may do nothing.
    /// </summary>
    [Fact]
    public async Task TheLastRequestsGetToASlowServer()
    {
        await using var server = LocalServer.Start();
        await ManageAsync(0, async () =>
        {
            await using var connection = await PairAsync(Transport.Tcp);
            var near = new Counting(((NetworkStream)connection.Near).Socket);
            var received = 0L;
            var clock = Stopwatch.StartNew();
            var relaying = Task.Run(async () =>
            {
                var upstream = await TestNetwork.Instance.ConnectAsync(server.Address);
                var answers = upstream.CopyToAsync(connection.Far);
                var buffer = new byte[16384];
                while (await connection.Far.ReadAsync(buffer) is var count and not 0)
                {
                    received += count;
                    await upstream.WriteAsync(buffer.AsMemory(0, count));
                    if (received > 100_000)
                    {
                        // Some systems are slow enough by themselves with such a buffer.
                        var due = LastWrites.Patience * 1.4 * received / (Reads * ReadLength);
                        await Task.Delay(due > clock.Elapsed ? due - clock.Elapsed : TimeSpan.FromMilliseconds(1));
                    }
                }

                await upstream.DisposeAsync();
                await answers.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
                await connection.Far.DisposeAsync();
            });
            var client = await SmbClient.ConnectAsync(near, "localhost", server.Options);
            var tree = await (await client.AuthenticateAsync(TestServer.Credential)).ConnectTreeAsync(TestServer.Share);
            var file = await tree.OpenAsync(
                "written.bin", SmbOpenOptions.Create(FileMode.OpenOrCreate, FileAccess.ReadWrite));
            var writes = Enumerable.Range(0, Reads)
                .Select(index => file.WriteAsync((ulong)(index * ReadLength), new byte[ReadLength]))
                .ToArray();
            await Task.Delay(100);
            await client.DisposeAsync();
            await relaying.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            await Task.WhenAll(writes).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            Assert.InRange(near.Written, 200_000, long.MaxValue);
            return (int)(near.Written - received);
        });
    }

    /// <summary>
    /// A client over TLS that is closed without waiting for its answers tells the server that nothing more comes, when its
    /// stream can do that while it reads: any other is only closed after a time.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AClientOverTlsEndsItsWriting(bool isShared)
    {
        await using var server = LocalServer.Start();
        await using var connection = await PairAsync(Transport.Tls, isShared: isShared);
        var serving = Task.Run(async () =>
        {
            // Then the server falls silent, so that the client has a request without an answer.
            await using var upstream = await TestNetwork.Instance.ConnectAsync(server.Address);
            using var silence = new CancellationTokenSource();
            var answers = upstream.CopyToAsync(connection.Far, silence.Token);
            var buffer = new byte[16384];
            while (await connection.Far.ReadAsync(buffer) is var count and not 0)
            {
                if (count > 10_000)
                {
                    await silence.CancelAsync();
                }

                await upstream.WriteAsync(buffer.AsMemory(0, count));
            }

            await answers.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        });
        var client = await SmbClient.ConnectAsync(connection.Near, "localhost", server.Options);
        var tree = await (await client.AuthenticateAsync(TestServer.Credential)).ConnectTreeAsync(TestServer.Share);
        var file = await tree.OpenAsync("written.bin", SmbOpenOptions.Create(FileMode.OpenOrCreate, FileAccess.ReadWrite));
        var writing = file.WriteAsync(0, new byte[60_000]);
        await Task.Delay(200);
        var closing = client.DisposeAsync().AsTask();
        var isTold = await Task.WhenAny(serving, Task.Delay(LastWrites.Patience / 2)) == serving;
        Assert.Equal(isShared, isTold);
        await connection.Far.DisposeAsync();
        await closing.WaitAsync(TestServer.Patience);
        await serving.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing | ConfigureAwaitOptions.ContinueOnCapturedContext);
        await writing.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing | ConfigureAwaitOptions.ContinueOnCapturedContext);
    }

    /// <summary>
    /// The end of a QUIC connection drops what the peer did not acknowledge: a stream ends its writes, and waits for that.
    /// </summary>
    [SkippableFact]
    public async Task TheLastRequestsGetThroughQuic()
    {
        Skip.IfNot(SmbQuicConnector.IsSupported, "no QUIC here");
        using var certificate = QuicTests.Certificate("localhost");
        await using var listener = await SmbServer.ListenQuicAsync(
            new IPEndPoint(IPAddress.Loopback, 0),
            new SslServerAuthenticationOptions { ServerCertificate = certificate });
        var accepting = Task.Run(async () =>
        {
            var received = 0;
            await using var connection = await listener.AcceptConnectionAsync();
            await using var stream = await connection.AcceptInboundStreamAsync();
            var buffer = new byte[16384];
            while (await stream.ReadAsync(buffer) is var count and not 0)
            {
                received += count;
                await stream.WriteAsync(buffer.AsMemory(0, 10));
                await Task.Delay(5);
            }

            return received;
        });
        var trusting = new SmbQuicConnector { CertificateValidationCallback = (_, _, _, _) => true };
        var connected = await trusting.ConnectAsync("127.0.0.1", listener.LocalEndPoint.Port, "localhost", default);
        await using (var stream = connected.Stream)
        {
            await stream.WriteAsync(new byte[900_000]);
            using var limit = new CancellationTokenSource(TestServer.Patience);
            Assert.True(await SmbTransport.EndWritingAsync(stream, limit.Token));
            await SmbTransport.DrainAsync(stream, limit.Token);
        }

        Assert.Equal(900_000, await accepting.WaitAsync(TestServer.Patience));
    }

    /// <summary>Again when the machine itself drops a connection, which some do now and then.</summary>
    private static async Task ManageAsync(int expected, Func<Task<int>> run)
    {
        var got = new List<int>();
        while (got.Count < 4 && (got.Count == 0 || got[^1] != expected))
        {
            try
            {
                got.Add(await run());
            }
            catch (Exception e) when (e is IOException or SmbConnectionClosedException)
            {
                got.Add(-1);
            }
        }

        Assert.True(got[^1] == expected, $"{string.Join(", ", got)} instead of {expected}");
    }

    private static async Task ServeAsync(Answering answering, LocalServer server, Stream client)
    {
        switch (answering)
        {
            case Answering.Server when client == Stream.Null:
                // Its listener does.
                break;
            case Answering.Server:
                await server.Server.ServeAsync(client);
                break;
            case Answering.Relay:
                // The server ends its own end well: see above.
                var pair = await PairAsync(Transport.Tcp);
                var serving = server.Server.ServeAsync(pair.Far);
                await SmbProxy.RelayAsync(
                    client, pair.Near, new SmbPolicy { AllowAnyShare = true, AllowOpaqueFrames = true });
                await serving;
                break;
            default:
                var upstream = await server.AuthenticateAsync();
                var inbound = ProxyFixture.Inbound with
                {
                    Accounts = [new NetworkCredential(TestServer.User, TestServer.Password)],
                };
                await SmbProxy.TerminateAsync(client, upstream, inbound, new SmbPolicy { AllowAnyShare = true });
                break;
        }
    }

    private static async Task EndWritingAsync(Stream stream)
    {
        switch (stream)
        {
            case NetworkStream network:
                network.Socket.Shutdown(SocketShutdown.Send);
                break;
            case TlsStream tls:
                await tls.ShutdownAsync();
                break;
            case QuicStream quic:
                quic.CompleteWrites();
                break;
        }
    }

    /// <summary>Two ends of a connection, of which the near one takes little before it is read.</summary>
    private static async Task<Pair> PairAsync(
        Transport transport, LocalServer? server = null, bool isShared = true)
    {
        if (transport == Transport.Quic)
        {
            return await OverQuicAsync(server!);
        }

        if (transport == Transport.Tcp)
        {
            var (near, far) = await TcpPair.ConnectAsync(receiveBufferSize: 8192);
            return new Pair(near.GetStream(), far.GetStream());
        }

        using var certificate = QuicTests.Certificate("localhost");
        return await TcpPair.ConnectAsync(
            async (near, far, cancellationToken) =>
            {
                SslStream client = isShared ? new TlsStream(near.GetStream()) : new SslStream(near.GetStream());
                var accepting = new TlsStream(far.GetStream());
                await Task.WhenAll(
                    client.AuthenticateAsClientAsync(
                        new SslClientAuthenticationOptions
                        {
                            TargetHost = "localhost",
                            RemoteCertificateValidationCallback = (_, _, _, _) => true,
                        },
                        cancellationToken),
                    accepting.AuthenticateAsServerAsync(
                        new SslServerAuthenticationOptions { ServerCertificate = certificate }, cancellationToken));
                return new Pair(client, accepting);
            },
            receiveBufferSize: 8192);
    }

    /// <summary>
    /// A connection through a network that stands still once, for longer than a peer may do nothing, when the near end is due
    /// so many bytes.
    /// </summary>
    private static async Task<Pair> ThroughAPauseAsync(int standsStillAt)
    {
        var near = await PairAsync(Transport.Tcp);
        var far = await PairAsync(Transport.Tcp);
        var network = Task.WhenAll(
            CopyAsync(near.Far, far.Near, long.MaxValue), CopyAsync(far.Near, near.Far, standsStillAt));
        return new Pair(near.Near, far.Far)
        {
            EndAsync = async () =>
            {
                await network.WaitAsync(TestServer.Patience);
                await near.DisposeAsync();
                await far.DisposeAsync();
            },
        };

        static async Task CopyAsync(Stream from, Stream to, long standsStillAt)
        {
            var (buffer, copied) = (new byte[4096], 0L);
            try
            {
                while (await from.ReadAsync(buffer) is var count and not 0)
                {
                    if (copied < standsStillAt && copied + count >= standsStillAt)
                    {
                        await Task.Delay(LastWrites.Patience * 1.4);
                    }

                    copied += count;
                    await to.WriteAsync(buffer.AsMemory(0, count));
                }

                await EndWritingAsync(to);
            }
            catch (Exception e) when (e is IOException or SocketException or ObjectDisposedException)
            {
                // One end is gone, which the other learns.
                await to.DisposeAsync();
            }
        }
    }

    /// <summary>A connection that the server accepts by itself.</summary>
    private static async Task<Pair> OverQuicAsync(LocalServer server)
    {
        Skip.IfNot(SmbQuicConnector.IsSupported, "no QUIC here");
        var certificate = QuicTests.Certificate("localhost");
        var listener = await SmbServer.ListenQuicAsync(
            new IPEndPoint(IPAddress.Loopback, 0),
            new SslServerAuthenticationOptions { ServerCertificate = certificate });
        var stop = new CancellationTokenSource();
        var serving = server.Server.ListenAsync(listener, stop.Token);
        var connection = await QuicConnection.ConnectAsync(new QuicClientConnectionOptions
        {
            RemoteEndPoint = listener.LocalEndPoint,
            DefaultCloseErrorCode = 0,
            DefaultStreamErrorCode = 0,
            InitialReceiveWindowSizes = new QuicReceiveWindowSizes
            {
                LocallyInitiatedBidirectionalStream = 16384,
            },
            ClientAuthenticationOptions = new SslClientAuthenticationOptions
            {
                ApplicationProtocols = [SmbQuic.ApplicationProtocol],
                TargetHost = "localhost",
                RemoteCertificateValidationCallback = (_, _, _, _) => true,
            },
        });
        var stream = await connection.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
        return new Pair(stream, Stream.Null)
        {
            EndAsync = async () =>
            {
                await connection.DisposeAsync();
                await stop.CancelAsync();
                await serving;
                await listener.DisposeAsync();
                certificate.Dispose();
                stop.Dispose();
            },
        };
    }

    private sealed record Pair(Stream Near, Stream Far) : IAsyncDisposable
    {
        /// <summary>Ends what the streams run on.</summary>
        public Func<Task> EndAsync { get; init; } = () => Task.CompletedTask;

        public async ValueTask DisposeAsync()
        {
            await Near.DisposeAsync();
            await Far.DisposeAsync();
            await EndAsync();
        }
    }

    private sealed class Counting(Socket socket) : NetworkStream(socket, ownsSocket: true)
    {
        public long Written { get; private set; }

        public override async ValueTask WriteAsync(
            ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await base.WriteAsync(buffer, cancellationToken);
            Written += buffer.Length;
        }
    }
}
