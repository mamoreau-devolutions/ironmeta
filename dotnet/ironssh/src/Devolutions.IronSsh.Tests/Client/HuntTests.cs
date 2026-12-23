using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Pdu;
using Devolutions.IronSsh.Server;
using Xunit;

namespace Devolutions.IronSsh.Tests.Client;

/// <summary>Bugs of the client that only showed on a closer look.</summary>
public class HuntTests
{
    /// <summary>
    /// An interval of zero or less, which other libraries take for "never", ended the connection after a few keepalives, and
    /// one of months at once.
    /// </summary>
    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(100L * 24 * 3600 * 1000)]
    public async Task KeepaliveIntervals(long milliseconds)
    {
        var clock = new ManualClock();
        var options = ClientFixture.Options() with { Clock = clock };
        options = options with
        {
            Config = options.Config with { KeepaliveInterval = TimeSpan.FromMilliseconds(milliseconds), KeepaliveCountMax = 0 },
        };
        await using var client = await ClientFixture.ConnectAsync(options: options);
        clock.Advance(TimeSpan.FromDays(99));
        Assert.False(client.Closed.IsCompleted);
        Assert.Equal(("alive\n", 0u), await client.RunAsync("echo alive"));
    }

    /// <summary>
    /// Rust, round 20: the keepalives waited behind the data on a slow link, and counted as unanswered meanwhile. The server
    /// says nothing until it has everything, which takes a few seconds of a clock that the link moves.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task KeepalivesDuringASlowUpload(bool isProxy)
    {
        const int Length = 900_000;
        var received = 0;
        var clock = new ManualClock();
        Stream Serve() => new SlowWrites(ScriptedServer.Start((server, e) =>
        {
            if (e is ServerEvent.ChannelData data && (received += data.Data.Length) == Length)
            {
                server.SendData(data.Channel, "done"u8);
            }

            return Task.FromResult(true);
        }).Client, clock);
        var options = ClientFixture.Options() with { Clock = clock };
        options = options with
        {
            Config = options.Config with { KeepaliveInterval = TimeSpan.FromMilliseconds(400), KeepaliveCountMax = 3 },
        };
        var proxy = new Proxy.ProxyFixture
        {
            Clock = clock,
            Upstream = () => Proxy.ProxyFixture.Inject(Serve(), options.Config),
        };
        await using var client = isProxy ? await proxy.ConnectAsync() : await SshClient.ConnectAsync(Serve(), options);
        using var channel = await client.StartAsync("sink");
        await channel.StandardInput.WriteAsync(new byte[Length]).AsTask().WaitAsync(ClientFixture.Limit);
        Assert.Equal("done"u8.ToArray(), await channel.StandardOutput.ReadBytesAsync(4));
    }

    /// <summary>
    /// The last output of a server that closes the channel while the program on this side still sends: the failed write
    /// dropped what was not read yet.
    /// </summary>
    [Fact]
    public async Task AForwardKeepsTheLastOutput()
    {
        const int Length = 1_500_000;
        var (stream, _) = ScriptedServer.Start((server, received) =>
        {
            if (received is ServerEvent.ChannelData data)
            {
                server.SendData(data.Channel, new byte[Length]);
                server.CloseChannel(data.Channel);
            }

            return Task.FromResult(true);
        });
        await using var client = await SshClient.ConnectAsync(stream, ClientFixture.Options());
        using var forward = client.ForwardLocal(new IPEndPoint(IPAddress.Loopback, 0), "echo", 7);
        using var program = new TcpClient();
        await program.ConnectAsync((IPEndPoint)forward.LocalEndPoint!);
        var local = program.GetStream();
        await local.WriteAsync("go"u8.ToArray());
        await Task.Delay(300);
        try
        {
            await local.WriteAsync("more"u8.ToArray());
        }
        catch (IOException)
        {
        }

        await Task.Delay(200);
        using var output = new MemoryStream();
        try
        {
            await local.CopyToAsync(output).WaitAsync(ClientFixture.Limit);
        }
        catch (IOException)
        {
        }

        Assert.Equal(Length, output.Length);
    }

    /// <summary>The answers to a server that asks and reads nothing filled the memory of the client.</summary>
    [Fact]
    public async Task AnswersThatTheServerDoesNotReadAreBounded()
    {
        var (near, far) = DuplexStream.Create(256 * 1024);
        await using var stream = far;
        using var server = new ServerConnector(ClientFixture.ServerConfig() with { RekeyAfterBytes = null });
        var connecting = SshClient.ConnectAsync(near, ClientFixture.Options());
        var buffer = new byte[64 * 1024];
        while (!server.IsAuthenticated)
        {
            await stream.WriteAsync(server.TakeOutput());
            var count = await stream.ReadAsync(buffer).AsTask().WaitAsync(ClientFixture.Limit);
            server.Receive(buffer.AsSpan(0, count));
        }

        await stream.WriteAsync(server.TakeOutput());
        await using var client = await connecting.WaitAsync(ClientFixture.Limit);
        var request = new GlobalRequest(true, new GlobalRequestKind.Other("x", [])).ToArray();
        var sent = 0;
        await Assert.ThrowsAsync<TimeoutException>(async () =>
        {
            // About 24 MB.
            for (; sent < 500; sent++)
            {
                for (var i = 0; i < 1000; i++)
                {
                    server.SendRaw(request);
                }

                await stream.WriteAsync(server.TakeOutput()).AsTask().WaitAsync(TimeSpan.FromSeconds(3));
            }
        });
        Assert.InRange(sent, 10, 400);
    }

    /// <summary>What arrives as the time runs out: no answer or an answer, but never an exception.</summary>
    [Fact]
    public async Task ExpectAtTheLastMoment()
    {
        for (var i = 0; i < 3000; i++)
        {
            var (near, far) = DuplexStream.Create(1024);
            await using var _ = near;
            await using var __ = far;
            var expect = new SshExpect(near);
            var waiting = expect.ExpectAsync(new Regex("ok"), TimeSpan.FromMilliseconds(1));
            Thread.SpinWait(i * 37 % 60_000);
            await far.WriteAsync("ok"u8.ToArray());
            var result = await waiting.WaitAsync(ClientFixture.Limit);
            Assert.Equal("ok", result ?? await expect.ExpectAsync("ok", ClientFixture.Limit));
        }
    }

    /// <summary>
    /// A client that does not speak SOCKS is hung up on, wherever what it sends is cut, without an exception that nobody sees.
    /// Over a Unix socket: a loopback connection that the machine loses would look like a client that is left waiting.
    /// </summary>
    [Fact]
    public async Task ANonsenseSocksClient()
    {
        await using var client = await ClientFixture.ConnectAsync();
        var path = Path.Combine(Path.GetTempPath(), $"ironssh-{Guid.NewGuid():N}");
        using var forward = client.ForwardDynamic(new UnixDomainSocketEndPoint(path));
        var unseen = new List<Exception>();
        EventHandler<UnobservedTaskExceptionEventArgs> handler = (_, e) => unseen.AddRange(e.Exception.InnerExceptions);
        TaskScheduler.UnobservedTaskException += handler;
        try
        {
            foreach (var nonsense in new byte[][] { [.. "GET / HTTP/1.1\r\n\r\n"u8], [5, 1, 0, .. "GET /"u8], [5, 1, 2] })
            {
                await Task.WhenAll(Enumerable.Range(0, nonsense.Length).SelectMany(cut => new[]
                {
                    SendNonsenseAsync(forward, nonsense, cut, isEnded: false),
                    SendNonsenseAsync(forward, nonsense, cut, isEnded: true),
                }));
            }

            await Task.Delay(100);
            GC.Collect();
            GC.WaitForPendingFinalizers();
            GC.Collect();
        }
        finally
        {
            TaskScheduler.UnobservedTaskException -= handler;
            File.Delete(path);
        }

        Assert.DoesNotContain(unseen, e => e is InvalidDataException);
    }

    private static async Task SendNonsenseAsync(PortForward forward, byte[] nonsense, int cut, bool isEnded)
    {
        using var program = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        await program.ConnectAsync(forward.LocalEndPoint!);

        // Less than what a client may take for its handshake.
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        try
        {
            await program.SendAsync(nonsense.AsMemory(0, cut), limit.Token);
            await Task.Delay(20);
            await program.SendAsync(nonsense.AsMemory(cut), limit.Token);
            if (isEnded)
            {
                program.Shutdown(SocketShutdown.Send);
            }

            while (await program.ReceiveAsync(new byte[10], limit.Token) > 0)
            {
            }
        }
        catch (SocketException)
        {
            // Hung up on before all was read.
        }
    }

    /// <summary>
    /// A subsystem that answers as much as it reads fills both directions: the server must go on taking its output while the
    /// input waits, for this channel and for the others.
    /// </summary>
    [Fact]
    public async Task ASubsystemThatEchoes()
    {
        await using var client = await SshClient.ConnectAsync(
            ClientFixture.Serve(subsystems: (name, stream) =>
            {
                _ = Task.Run(async () =>
                {
                    await using (stream)
                    {
                        await stream.CopyToAsync(stream, 1024);
                    }
                });
                return true;
            }),
            ClientFixture.Options());
        using var channel = await client.StartSubsystemAsync("echo");
        var data = new byte[5_000_000];
        Random.Shared.NextBytes(data);
        var writing = Task.Run(async () =>
        {
            await channel.StandardInput.WriteAsync(data);
            channel.EndInput();
        });
        using var copy = new MemoryStream();
        await channel.StandardOutput.CopyToAsync(copy).WaitAsync(TimeSpan.FromSeconds(30));
        await writing.WaitAsync(ClientFixture.Limit);
        Assert.Equal(data, copy.ToArray());
        Assert.Equal(0u, (await channel.WaitForExitAsync().WaitAsync(ClientFixture.Limit)).Status);
    }

    /// <summary>
    /// A server that opens a large window and then reads slowly, or not at all: what the application wrote went to the memory,
    /// as only what waits for a window held it back.
    /// </summary>
    [Fact]
    public async Task ALargeWindowDoesNotTakeAllThatIsWritten()
    {
        var stalled = new TaskCompletionSource();
        var stream = ScriptedServer.Start(async (server, received) =>
        {
            if (received is ServerEvent.ChannelRequest)
            {
                server.SendRaw(new ChannelWindowAdjust(0, 0x7000_0000).ToArray());
            }
            else if (received is ServerEvent.ChannelData)
            {
                await stalled.Task;
            }

            return true;
        }).Client;
        await using var client = await SshClient.ConnectAsync(stream, ClientFixture.Options());
        using var channel = await client.StartAsync("sink");
        var data = new byte[64 * 1024];
        var written = 0;
        await Assert.ThrowsAsync<TimeoutException>(async () =>
        {
            // 32 MB.
            for (; written < 512; written++)
            {
                await channel.StandardInput.WriteAsync(data).AsTask().WaitAsync(TimeSpan.FromSeconds(3));
            }
        });
        stalled.SetResult();
        Assert.InRange(written, 10, 100);
    }

    /// <summary>
    /// A server that sends one byte at a time took many times the memory of its data. Whatever the sizes, the data stays the same.
    /// </summary>
    [Fact]
    public void SmallPacketsTakeLittleMemory()
    {
        const int Count = 1_000_000;
        var buffer = new ReceiveBuffer(_ => { }, int.MaxValue);
        var bytes = Enumerable.Range(0, Count).Select(i => (byte)i).ToArray();
        var before = GC.GetAllocatedBytesForCurrentThread();
        for (var i = 0; i < Count; i++)
        {
            buffer.Add(bytes.AsMemory(i, 1));
        }

        Assert.InRange(GC.GetAllocatedBytesForCurrentThread() - before, Count, 2 * Count);
        var random = new Random(1);
        var expected = new MemoryStream();
        expected.Write(bytes);
        using var actual = new MemoryStream();
        var part = new byte[20_000];
        for (var i = 0; i < 2000; i++)
        {
            var data = new byte[random.Next(3) switch { 0 => random.Next(1, 10), 1 => random.Next(1, 5000), _ => 4096 }];
            random.NextBytes(data);
            buffer.Add(data);
            expected.Write(data);
            if (random.Next(2) == 0)
            {
                Assert.True(buffer.TryRead(part.AsSpan(0, random.Next(1, part.Length)), out var count, out _));
                actual.Write(part, 0, count);
            }
        }

        buffer.End(() => null);
        while (buffer.TryRead(part, out var count, out _) && count != 0)
        {
            actual.Write(part, 0, count);
        }

        Assert.Equal(expected.ToArray(), actual.ToArray());
    }

    /// <summary>The proxy tool ended at the first connection that failed before it was accepted.</summary>
    [Fact]
    public async Task OnlyAFailureOfTheListenerEndsIt()
    {
        using var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
        var results = new Queue<SocketError>(
        [
            SocketError.ConnectionReset, SocketError.ConnectionAborted, SocketError.TooManyOpenSockets, SocketError.Success,
            SocketError.InvalidArgument,
        ]);
        Task<Socket> NextAsync() => PortForward.AcceptAsync(
            _ => results.Dequeue() is var error and not SocketError.Success
                ? ValueTask.FromException<Socket>(new SocketException((int)error))
                : ValueTask.FromResult(socket),
            CancellationToken.None);
        Assert.Same(socket, await NextAsync());
        Assert.Equal(SocketError.InvalidArgument, (await Assert.ThrowsAsync<SocketException>(NextAsync)).SocketErrorCode);
    }
}
