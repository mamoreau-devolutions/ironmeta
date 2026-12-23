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

    /// <summary>A client that does not speak SOCKS is hung up on, without an exception that nobody sees.</summary>
    [Fact]
    public async Task ANonsenseSocksClient()
    {
        await using var client = await ClientFixture.ConnectAsync();
        using var forward = client.ForwardDynamic(new IPEndPoint(IPAddress.Loopback, 0));
        var unseen = new List<Exception>();
        EventHandler<UnobservedTaskExceptionEventArgs> handler = (_, e) => unseen.AddRange(e.Exception.InnerExceptions);
        TaskScheduler.UnobservedTaskException += handler;
        try
        {
            await SendNonsenseAsync(forward);
            await Task.Delay(100);
            GC.Collect();
            GC.WaitForPendingFinalizers();
            GC.Collect();
        }
        finally
        {
            TaskScheduler.UnobservedTaskException -= handler;
        }

        Assert.DoesNotContain(unseen, e => e is InvalidDataException);
    }

    private static async Task SendNonsenseAsync(PortForward forward)
    {
        using var program = new TcpClient();
        await program.ConnectAsync((IPEndPoint)forward.LocalEndPoint!);
        await program.GetStream().WriteAsync(Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\n\r\n"));
        try
        {
            Assert.Equal(0, await program.GetStream().ReadAsync(new byte[10]).AsTask().WaitAsync(ClientFixture.Limit));
        }
        catch (IOException)
        {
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
}
