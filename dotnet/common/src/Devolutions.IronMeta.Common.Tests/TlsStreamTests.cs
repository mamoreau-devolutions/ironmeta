using System.IO.Pipelines;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronMeta.Core;
using Xunit;

namespace Devolutions.IronMeta.Common.Tests;

/// <summary>What holds for <see cref="SslStream"/> too is tested with both.</summary>
public sealed class TlsStreamTests : IDisposable
{
    private static readonly TimeSpan s_patience = TimeSpan.FromSeconds(30);

    private readonly X509Certificate2 _server = Certificate("localhost");
    private readonly X509Certificate2 _client = Certificate("client");

    /// <summary>All the ways to read, none of which may miss that the writing ends.</summary>
    private static readonly Dictionary<string, Func<Stream, byte[], CancellationToken, Task<int>>> s_reads = new()
    {
        ["ReadAsync"] = async (tls, buffer, stop) => await tls.ReadAsync(buffer, stop),
        ["ReadAsync of an array"] = (tls, buffer, stop) => tls.ReadAsync(buffer, 0, buffer.Length, stop),
        ["ReadAtLeastAsync"] = async (tls, buffer, stop) =>
            await tls.ReadAtLeastAsync(buffer, buffer.Length, throwOnEndOfStream: false, stop),
        ["Read"] = (tls, buffer, _) => Task.FromResult(tls.Read(buffer, 0, buffer.Length)),
        ["Read of a span"] = (tls, buffer, _) => Task.FromResult(tls.Read(buffer.AsSpan())),
        ["ReadByte"] = (tls, buffer, _) => Task.FromResult(ReadByte(tls, buffer)),
        ["BeginRead"] = (tls, buffer, _) => Task.Factory.FromAsync(tls.BeginRead, tls.EndRead, buffer, 0, buffer.Length, null),
        ["CopyToAsync"] = async (tls, _, stop) =>
        {
            await tls.CopyToAsync(Stream.Null, stop);
            return 0;
        },
        ["CopyTo"] = (tls, _, _) =>
        {
            tls.CopyTo(Stream.Null);
            return Task.FromResult(0);
        },
    };

    /// <summary>All the ways to write.</summary>
    private static readonly Dictionary<string, Func<Stream, byte[], Task>> s_writes = new()
    {
        ["WriteAsync"] = async (tls, data) => await tls.WriteAsync(data),
        ["WriteAsync of an array"] = (tls, data) => tls.WriteAsync(data, 0, data.Length),
        ["Write"] = (tls, data) => Task.Run(() => tls.Write(data, 0, data.Length)),
        ["Write of a span"] = (tls, data) => Task.Run(() => tls.Write(data.AsSpan())),
        ["WriteByte"] = (tls, data) => Task.Run(() => Array.ForEach(data, tls.WriteByte)),
        ["BeginWrite"] = (tls, data) => Task.Factory.FromAsync(tls.BeginWrite, tls.EndWrite, data, 0, data.Length, null),
    };

    public static TheoryData<string> Reads => [.. s_reads.Keys];

    public static TheoryData<string> Writes => [.. s_writes.Keys];

    public void Dispose()
    {
        _server.Dispose();
        _client.Dispose();
    }

    /// <summary>
    /// One side ends its writing while it writes, and decrypts what the other sends, without a pause, many times over. What it
    /// wrote before is whole, and followed by the end. The memory of this program is tested too: it ends here if they run at the
    /// same time.
    /// </summary>
    [Theory]
    [MemberData(nameof(Reads))]
    public async Task EndsItsWritingWhileItReads(string read)
    {
        await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => Task.Run(async () =>
        {
            for (var i = 0; i < 100; i++)
            {
                await RunAsync();
            }
        }))).WaitAsync(TimeSpan.FromMinutes(2));

        async Task RunAsync()
        {
            var (tls, peer, near, _) = await ConnectAsync(isShared: true);
            await using var first = tls;
            await using var second = peer;
            using var stop = new CancellationTokenSource();
            var enough = Random.Shared.Next(20_000, 100_000);
            var sending = Task.Run(async () =>
            {
                var data = new byte[1000];
                while (!stop.IsCancellationRequested)
                {
                    await peer.WriteAsync(data, stop.Token);
                }
            });
            var reading = Task.Run(async () =>
            {
                var buffer = new byte[500];
                while (await s_reads[read](tls, buffer, stop.Token) > 0)
                {
                }
            });
            var writing = Task.Run(async () =>
            {
                var data = new byte[1000];
                while (true)
                {
                    await tls.WriteAsync(data);
                }
            });
            var draining = peer.CopyToAsync(Stream.Null);
            while (near.Received < enough)
            {
                await Task.Yield();
            }

            await tls.ShutdownAsync().WaitAsync(s_patience);
            await Assert.ThrowsAsync<InvalidOperationException>(() => writing.WaitAsync(s_patience));
            await draining.WaitAsync(s_patience);
            await stop.CancelAsync();
            near.End();
            await EndedAsync(reading);
            await EndedAsync(sending);
        }
    }

    /// <summary>A side that ended its writing still gets everything, also in a read that began before.</summary>
    [Theory]
    [InlineData(SslProtocols.Tls12, false, false)]
    [InlineData(SslProtocols.Tls12, false, true)]
    [InlineData(SslProtocols.Tls12, true, false)]
    [InlineData(SslProtocols.Tls12, true, true)]
    [InlineData(SslProtocols.Tls13, false, false)]
    [InlineData(SslProtocols.Tls13, false, true)]
    [InlineData(SslProtocols.Tls13, true, false)]
    [InlineData(SslProtocols.Tls13, true, true)]
    public async Task ReadsAfterItsWritingEnded(SslProtocols version, bool isServer, bool isReading)
    {
        var (near, far) = Pipes.Create();
        await using var tls = new TlsStream(near);
        await using var peer = new SslStream(far);
        await (isServer ? ShakeHandsAsync(peer, tls, version) : ShakeHandsAsync(tls, peer, version));
        var sent = RandomNumberGenerator.GetBytes(300_000);
        using var received = new MemoryStream();
        Task? reading = null;
        if (isReading)
        {
            var isWaiting = near.WaitForARead();
            reading = tls.CopyToAsync(received);
            await isWaiting.WaitAsync(s_patience);
        }

        var writing = Task.Run(async () =>
        {
            await peer.WriteAsync(sent.AsMemory(0, 100_000));
            Assert.Equal(0, await peer.ReadAsync(new byte[1]));
            await peer.WriteAsync(sent.AsMemory(100_000));
            await peer.ShutdownAsync();
        });
        Assert.True(await LastWrites.EndWritingAsync(tls, CancellationToken.None));
        await (reading ?? tls.CopyToAsync(received)).WaitAsync(s_patience);
        await writing.WaitAsync(s_patience);
        Assert.Equal(sent, received.ToArray());
    }

    [Theory]
    [MemberData(nameof(Writes))]
    public async Task EndsItsWritingAfterAWrite(string write)
    {
        var (tls, peer, near, _) = await ConnectAsync(isShared: true);
        await using var first = tls;
        await using var second = peer;
        var held = near.HoldWrites();
        var writing = s_writes[write](tls, "!"u8.ToArray());
        await held.WaitAsync(s_patience);
        var ending = tls.ShutdownAsync();

        // What comes is still read, and the shutdown still waits.
        await peer.WriteAsync("more"u8.ToArray());
        var buffer = new byte[4];
        await tls.ReadExactlyAsync(buffer).AsTask().WaitAsync(s_patience);
        Assert.Equal("more"u8.ToArray(), buffer);
        Assert.False(ending.IsCompleted);

        near.LetWritesGo();
        await writing.WaitAsync(s_patience);
        await ending.WaitAsync(s_patience);
        await peer.ReadExactlyAsync(buffer, 0, 1).AsTask().WaitAsync(s_patience);
        Assert.Equal((byte)'!', buffer[0]);
        Assert.Equal(0, await peer.ReadAsync(buffer).AsTask().WaitAsync(s_patience));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task NothingIsWrittenAfterTheEnd(bool isShared)
    {
        var (tls, peer, _, _) = await ConnectAsync(isShared);
        await using var first = tls;
        await using var second = peer;
        await tls.ShutdownAsync();
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await tls.WriteAsync(new byte[1]));
        Assert.Throws<InvalidOperationException>(() => tls.Write(new byte[1], 0, 1));
        await Assert.ThrowsAsync<InvalidOperationException>(() => tls.ShutdownAsync());
        Assert.False(tls.CanWrite);
    }

    [Theory]
    [CombinatorialReads]
    public async Task ReadsTheSameWay(string read, bool isShared)
    {
        var (tls, peer, near, _) = await ConnectAsync(isShared);
        await using var first = tls;
        await using var second = peer;
        var buffer = new byte[4];
        var isWaiting = near.WaitForARead();
        var reading = Task.Run(() => s_reads[read](tls, buffer, CancellationToken.None));
        await isWaiting.WaitAsync(s_patience);
        Assert.False(reading.IsCompleted);
        await peer.WriteAsync("datamore"u8.ToArray());
        await peer.ShutdownAsync();

        var count = await reading.WaitAsync(s_patience);
        if (read.StartsWith("Copy", StringComparison.Ordinal))
        {
            Assert.Equal(0, count);
        }
        else
        {
            Assert.Equal("data"u8[..count].ToArray(), buffer[..count]);
            Assert.True(count > 0);
        }

        // Then the end, as often as one asks.
        await tls.CopyToAsync(Stream.Null).WaitAsync(s_patience);
        Assert.Equal(0, await s_reads[read](tls, buffer, CancellationToken.None).WaitAsync(s_patience));
        Assert.Equal(-1, tls.ReadByte());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AReadOfNothingWaitsForData(bool isShared)
    {
        var (tls, peer, _, _) = await ConnectAsync(isShared);
        await using var first = tls;
        await using var second = peer;
        var reading = tls.ReadAsync(Memory<byte>.Empty).AsTask();
        await Task.Delay(50);
        Assert.False(reading.IsCompleted);
        await peer.WriteAsync("data"u8.ToArray());
        Assert.Equal(0, await reading.WaitAsync(s_patience));
        var buffer = new byte[4];
        await tls.ReadExactlyAsync(buffer);
        Assert.Equal("data"u8.ToArray(), buffer);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ACancelledReadHarmsNothing(bool isShared)
    {
        var (tls, peer, _, _) = await ConnectAsync(isShared);
        await using var first = tls;
        await using var second = peer;
        var buffer = new byte[4];
        for (var i = 0; i < 3; i++)
        {
            using var stop = new CancellationTokenSource(TimeSpan.FromMilliseconds(20));
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => ReadSomeAsync(tls, stop.Token));
        }

        await peer.WriteAsync("datamore"u8.ToArray());
        await tls.ReadExactlyAsync(buffer);
        Assert.Equal("data"u8.ToArray(), buffer);

        // What was decrypted already is given even so.
        Assert.Equal(4, await tls.ReadAsync(buffer, new CancellationToken(canceled: true)));
        Assert.Equal("more"u8.ToArray(), buffer);

        await tls.ShutdownAsync().WaitAsync(s_patience);
        Assert.Equal(0, await peer.ReadAsync(buffer).AsTask().WaitAsync(s_patience));
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task DisposingEndsARead(bool isShared, bool isAsync)
    {
        var (tls, peer, near, _) = await ConnectAsync(isShared);
        await using var second = peer;
        var reading = tls.ReadAsync(new byte[4]).AsTask();
        if (isAsync)
        {
            await tls.DisposeAsync();
        }
        else
        {
            tls.Dispose();
        }

        Assert.True(near.IsDisposed);
        await EndedAsync(reading);
        Assert.True(reading.IsFaulted || await reading == 0);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => ReadSomeAsync(tls));
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await tls.WriteAsync(new byte[4]));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => tls.ShutdownAsync());
        tls.Dispose();
    }

    [Fact]
    public async Task DisposingEndsAShutdownThatWaits()
    {
        var (tls, peer, near, _) = await ConnectAsync(isShared: true);
        await using var second = peer;
        var held = near.HoldWrites();
        var writing = tls.WriteAsync(new byte[4]).AsTask();
        await held.WaitAsync(s_patience);
        var ending = tls.ShutdownAsync();
        await tls.DisposeAsync();
        await EndedAsync(writing);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => ending.WaitAsync(s_patience));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RefusesASecondReadOrWrite(bool isShared)
    {
        var (tls, peer, near, _) = await ConnectAsync(isShared);
        await using var first = tls;
        await using var second = peer;
        var buffer = new byte[4];
        var reading = tls.ReadAsync(buffer).AsTask();
        await Assert.ThrowsAsync<NotSupportedException>(() => ReadSomeAsync(tls));
        Assert.Throws<NotSupportedException>(() => tls.ReadByte());
        var held = near.HoldWrites();
        var writing = tls.WriteAsync("last"u8.ToArray()).AsTask();
        await held.WaitAsync(s_patience);
        await Assert.ThrowsAsync<NotSupportedException>(async () => await tls.WriteAsync(new byte[4]));

        // The first ones go on.
        near.LetWritesGo();
        await writing.WaitAsync(s_patience);
        await peer.WriteAsync("data"u8.ToArray());
        Assert.Equal(4, await reading.WaitAsync(s_patience));
        Assert.Equal("data"u8.ToArray(), buffer);
        await peer.ReadExactlyAsync(buffer);
        Assert.Equal("last"u8.ToArray(), buffer);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RefusesToWorkBeforeTheHandshake(bool isShared)
    {
        var (near, _) = Pipes.Create();
        await using var tls = Tls(near, isShared);
        await Assert.ThrowsAsync<InvalidOperationException>(() => ReadSomeAsync(tls));
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await tls.WriteAsync(new byte[4]));
        await Assert.ThrowsAsync<InvalidOperationException>(() => tls.ShutdownAsync());
        Assert.False(tls.CanRead);
    }

    /// <summary>Both sides at once: with options, with the old methods, and without async.</summary>
    [Theory]
    [InlineData(false, "options")]
    [InlineData(true, "options")]
    [InlineData(false, "selected options")]
    [InlineData(true, "selected options")]
    [InlineData(false, "synchronous")]
    [InlineData(true, "synchronous")]
    public async Task ShakesHands(bool isShared, string kind)
    {
        var (near, far) = Pipes.Create();
        await using var client = Tls(near, isShared);
        await using var server = Tls(far, isShared);
        var protocol = new SslApplicationProtocol("test");
        var clientOptions = new SslClientAuthenticationOptions
        {
            TargetHost = "localhost",
            ApplicationProtocols = [protocol],
            ClientCertificates = [_client],
            RemoteCertificateValidationCallback = (_, certificate, _, _) => certificate!.Subject == _server.Subject,
        };
        var serverOptions = new SslServerAuthenticationOptions
        {
            ServerCertificate = _server,
            ApplicationProtocols = [protocol],
            ClientCertificateRequired = true,
            RemoteCertificateValidationCallback = (_, certificate, _, _) => certificate?.Subject == _client.Subject,
        };
        var accepting = Task.Run(async () =>
        {
            switch (kind)
            {
                case "options":
                    await server.AuthenticateAsServerAsync(serverOptions);
                    break;
                case "selected options":
                    await server.AuthenticateAsServerAsync(
                        (stream, hello, _, _) =>
                        {
                            Assert.Same(server, stream);
                            Assert.Equal("localhost", hello.ServerName);
                            return new ValueTask<SslServerAuthenticationOptions>(serverOptions);
                        },
                        null);
                    break;
                default:
                    server.AuthenticateAsServer(serverOptions);
                    break;
            }
        });
        if (kind == "synchronous")
        {
            await Task.Run(() => client.AuthenticateAsClient(clientOptions)).WaitAsync(s_patience);
        }
        else
        {
            await client.AuthenticateAsClientAsync(clientOptions).WaitAsync(s_patience);
        }

        await accepting.WaitAsync(s_patience);
        Assert.Equal(protocol, client.NegotiatedApplicationProtocol);
        Assert.Equal(_client.Subject, server.RemoteCertificate?.Subject);
        await ExchangeAsync(client, server);
        await ExchangeAsync(server, client);
    }

    /// <summary>
    /// The server asks for the certificate afterwards: with TLS 1.2 in another handshake, while the client reads. Where the
    /// system cannot, both streams fail alike.
    /// </summary>
    [SkippableTheory]
    [InlineData(SslProtocols.Tls12)]
    [InlineData(SslProtocols.Tls13)]
    public async Task AsksForTheClientCertificateLater(SslProtocols version)
    {
        var expected = await RunAsync(isShared: false);
        Assert.Equal(expected, await RunAsync(isShared: true));
        Skip.If(expected != _client.Subject, $"not here: {expected}");

        async Task<string?> RunAsync(bool isShared)
        {
            var (near, far) = Pipes.Create();
            await using var client = Tls(near, isShared);
            await using var server = Tls(far, isShared);
            using var stop = new CancellationTokenSource(s_patience);
            try
            {
                await Task.WhenAll(
                    client.AuthenticateAsClientAsync(
                        new SslClientAuthenticationOptions
                        {
                            TargetHost = "localhost",
                            EnabledSslProtocols = version,
                            AllowRenegotiation = true,

                            // A resumed session has the certificate of the one before.
                            AllowTlsResume = false,
                            LocalCertificateSelectionCallback = (_, _, _, _, _) => _client,
                            RemoteCertificateValidationCallback = (_, _, _, _) => true,
                        },
                        stop.Token),
                    server.AuthenticateAsServerAsync(
                        new SslServerAuthenticationOptions
                        {
                            ServerCertificate = _server,
                            EnabledSslProtocols = version,
                            AllowRenegotiation = true,

                            // A resumed session has the certificate of the one before.
                            AllowTlsResume = false,
                            RemoteCertificateValidationCallback = (_, _, _, _) => true,
                        },
                        stop.Token));
                Assert.Null(server.RemoteCertificate);
                var buffer = new byte[4];
                var reading = client.ReadAtLeastAsync(buffer, 4, cancellationToken: stop.Token).AsTask();
                if (OperatingSystem.IsWindows() || OperatingSystem.IsLinux())
                {
                    await server.NegotiateClientCertificateAsync(stop.Token);
                }

                await server.WriteAsync("data"u8.ToArray(), stop.Token);
                await reading;
                Assert.Equal("data"u8.ToArray(), buffer);
                await ExchangeAsync(client, server);
                await client.ShutdownAsync().WaitAsync(stop.Token);
                Assert.Equal(0, await server.ReadAsync(buffer, stop.Token));
                return server.RemoteCertificate?.Subject;
            }
            catch (Exception e) when (e is IOException or AuthenticationException or PlatformNotSupportedException)
            {
                return e.GetType().Name;
            }
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LeavesTheTransportOpenWhenAsked(bool leaveOpen)
    {
        var (near, _) = Pipes.Create();
        await using var transport = near;
        var tls = leaveOpen ? new TlsStream(near, leaveTransportOpen: true) : new TlsStream(near);
        Assert.Same(near, tls.Transport);
        await tls.DisposeAsync();
        Assert.Equal(!leaveOpen, near.IsDisposed);
    }

    /// <summary>What is left of a stream that was not made is finalized all the same, and must not end the program.</summary>
    [Fact]
    public void RefusesATransportThatCannotWork()
    {
        Assert.Throws<ArgumentNullException>(() => new TlsStream(null!));
        using var readOnly = new MemoryStream(new byte[1], writable: false);
        Assert.Throws<ArgumentException>(() => new TlsStream(readOnly));
        GC.Collect();
        GC.WaitForPendingFinalizers();
    }

    /// <summary>
    /// A peer that sends a lot before it reads still gets what was written last. An <see cref="SslStream"/> of the caller does
    /// not end its writing: the peer gets the data, and its time.
    /// </summary>
    [Theory]
    [InlineData(null)]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TheLastWriteGetsThere(bool? isShared)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var one = new TcpClient();
        var connecting = one.ConnectAsync((IPEndPoint)listener.LocalEndpoint);
        using var other = await listener.AcceptTcpClientAsync();
        await connecting;
        Stream near = one.GetStream();
        Stream far = other.GetStream();
        if (isShared is { } shared)
        {
            (near, far) = await ConnectAsync(near, far, shared);
        }

        await using var first = near;
        await using var second = far;
        var reading = near.ReadAsync(new byte[100]).AsTask();
        var peer = Task.Run(async () =>
        {
            await far.WriteAsync(new byte[1_000_000]);
            var got = new byte[4];
            await far.ReadExactlyAsync(got);
            if (isShared is not false)
            {
                Assert.Equal(0, await far.ReadAsync(got));
            }

            await far.DisposeAsync();
            return got;
        });
        await LastWrites.CloseAsync(near, reading, () => near.WriteAsync("last"u8.ToArray()).AsTask(), CancellationToken.None)
            .WaitAsync(s_patience);
        await near.DisposeAsync();
        Assert.Equal("last"u8.ToArray(), await peer.WaitAsync(s_patience));
    }

    [Fact]
    public async Task TheEndOfTlsIsNotThatOfATransportThatStaysOpen()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var one = new TcpClient();
        var connecting = one.ConnectAsync((IPEndPoint)listener.LocalEndpoint);
        using var other = await listener.AcceptTcpClientAsync();
        await connecting;
        await using var tls = new TlsStream(one.GetStream(), leaveTransportOpen: true);
        await using var peer = new SslStream(other.GetStream(), leaveInnerStreamOpen: true);
        await ShakeHandsAsync(tls, peer);
        Assert.True(await LastWrites.EndWritingAsync(tls, CancellationToken.None));
        var buffer = new byte[4];
        Assert.Equal(0, await peer.ReadAsync(buffer).AsTask().WaitAsync(s_patience));
        await tls.Transport.WriteAsync("more"u8.ToArray());
        await other.GetStream().ReadExactlyAsync(buffer).AsTask().WaitAsync(s_patience);
        Assert.Equal("more"u8.ToArray(), buffer);
    }

    private static int ReadByte(Stream stream, byte[] buffer)
    {
        if (stream.ReadByte() is >= 0 and var value)
        {
            buffer[0] = (byte)value;
            return 1;
        }

        return 0;
    }

    private static async Task<int> ReadSomeAsync(Stream stream, CancellationToken cancellationToken = default)
    {
        var count = await stream.ReadAsync(new byte[4], cancellationToken);
        return count;
    }

    private static async Task ExchangeAsync(Stream from, Stream to)
    {
        var sent = RandomNumberGenerator.GetBytes(100_000);
        var received = new byte[sent.Length];
        var writing = from.WriteAsync(sent).AsTask();
        await to.ReadExactlyAsync(received).AsTask().WaitAsync(s_patience);
        await writing;
        Assert.Equal(sent, received);
    }

    /// <summary>However it ends, but it does.</summary>
    private static async Task EndedAsync(Task task)
    {
        await task.WaitAsync(s_patience).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        Assert.True(task.IsCompleted);
    }

    private static SslStream Tls(Stream transport, bool isShared) =>
        isShared ? new TlsStream(transport) : new SslStream(transport);

    private async Task<(SslStream Tls, SslStream Peer, Pipes Near, Pipes Far)> ConnectAsync(bool isShared)
    {
        var (near, far) = Pipes.Create();
        var (tls, peer) = await ConnectAsync(near, far, isShared);
        return (tls, peer, near, far);
    }

    private async Task<(SslStream Tls, SslStream Peer)> ConnectAsync(Stream near, Stream far, bool isShared)
    {
        var tls = Tls(near, isShared);
        var peer = new SslStream(far);
        await ShakeHandsAsync(tls, peer);
        return (tls, peer);
    }

    private Task ShakeHandsAsync(SslStream tls, SslStream peer, SslProtocols version = SslProtocols.None) =>
        Task.WhenAll(
            peer.AuthenticateAsServerAsync(
                new SslServerAuthenticationOptions { ServerCertificate = _server, EnabledSslProtocols = version }),
            tls.AuthenticateAsClientAsync(
                new SslClientAuthenticationOptions
                {
                    TargetHost = "localhost",
                    EnabledSslProtocols = version,
                    RemoteCertificateValidationCallback = (_, _, _, _) => true,
                })).WaitAsync(s_patience);

    private static X509Certificate2 Certificate(string name)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256);
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));

        // Windows only serves TLS with a key from a file.
        return X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pkcs12), null);
    }

    /// <summary>Every way to read, with each of the two streams.</summary>
    private sealed class CombinatorialReadsAttribute : Xunit.Sdk.DataAttribute
    {
        public override IEnumerable<object[]> GetData(System.Reflection.MethodInfo testMethod) =>
            from read in s_reads.Keys from isShared in new[] { false, true } select new object[] { read, isShared };
    }

    /// <summary>One end of a connection in memory.</summary>
    private sealed class Pipes(PipeReader input, PipeWriter output) : Stream
    {
        private readonly CancellationTokenSource _disposed = new();
        private readonly Stream _input = input.AsStream();
        private readonly Stream _output = output.AsStream();
        private volatile TaskCompletionSource? _read;
        private volatile TaskCompletionSource? _held;
        private volatile TaskCompletionSource? _released;
        private long _received;

        public long Received => Interlocked.Read(ref _received);

        public bool IsDisposed => _disposed.IsCancellationRequested;

        public override bool CanRead => true;

        public override bool CanWrite => true;

        public override bool CanSeek => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public static (Pipes Near, Pipes Far) Create()
        {
            var (up, down) = (new Pipe(), new Pipe());
            return (new Pipes(down.Reader, up.Writer), new Pipes(up.Reader, down.Writer));
        }

        /// <summary>Done once a read waits here, after this call.</summary>
        public Task WaitForARead() => (_read = new(TaskCreationOptions.RunContinuationsAsynchronously)).Task;

        /// <summary>Writes wait from now on. Done once one does.</summary>
        public Task HoldWrites()
        {
            _released = new(TaskCreationOptions.RunContinuationsAsynchronously);
            return (_held = new(TaskCreationOptions.RunContinuationsAsynchronously)).Task;
        }

        public void LetWritesGo()
        {
            _held = null;
            _released!.SetResult();
        }

        /// <summary>Ends a read, also one that no token can cancel.</summary>
        public void End() => _disposed.Cancel();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _disposed.Token);
            try
            {
                var reading = _input.ReadAsync(buffer, stop.Token);
                _read?.TrySetResult();

                var count = await reading.ConfigureAwait(false);
                Interlocked.Add(ref _received, count);
                return count;
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                throw new IOException("disposed");
            }
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override int Read(byte[] buffer, int offset, int count) =>
            ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_held is { } held)
            {
                held.TrySetResult();
                try
                {
                    await _released!.Task.WaitAsync(_disposed.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    throw new IOException("disposed");
                }
            }

            await _output.WriteAsync(buffer, cancellationToken).ConfigureAwait(false);
        }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override void Write(byte[] buffer, int offset, int count) =>
            WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            _disposed.Cancel();
            _output.Dispose();
            base.Dispose(disposing);
        }
    }
}
