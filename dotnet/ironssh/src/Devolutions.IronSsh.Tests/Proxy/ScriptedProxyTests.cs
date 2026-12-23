using System.Diagnostics;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Pdu;
using Devolutions.IronSsh.Server;
using Devolutions.IronSsh.Sftp;
using Devolutions.IronSsh.Tests.Client;
using Xunit;

namespace Devolutions.IronSsh.Tests.Proxy;

/// <summary>The proxy between peers that answer at awkward moments: the port of <c>tests/scripted.rs</c>.</summary>
public class ScriptedProxyTests
{
    /// <summary>A proxy in front of a server that gives its events to the test.</summary>
    private static ProxyFixture Before(
        Func<ServerConnector, ServerEvent, Task> handle, ServerConfig? config = null, int capacity = 256 * 1024) => new()
        {
            Upstream = () => ProxyFixture.Inject(ScriptedServer.Start(
                async (server, received) =>
                {
                    await handle(server, received);
                    return true;
                },
                config,
                capacity).Client),
        };

    /// <summary>The same, with a server that takes every login and channel.</summary>
    private static ProxyFixture BeforeDelegate(Action<ServerConnector, ServerEvent> handle) => Before(
        (server, received) =>
        {
            switch (received)
            {
                case ServerEvent.AuthRequest:
                    server.AcceptAuth();
                    break;
                case ServerEvent.ChannelOpenRequest request:
                    server.AcceptChannel(request.Channel);
                    break;
                default:
                    handle(server, received);
                    break;
            }

            return Task.CompletedTask;
        },
        ClientFixture.ServerConfig() with { Delegate = true });

    /// <summary>A client driven by hand: it reads and answers only when the test lets it.</summary>
    private sealed class SlowClient(Stream stream, ClientConfig config) : IDisposable
    {
        private readonly byte[] _buffer = new byte[64 * 1024];

        public ClientConnector Connector { get; } = new(config);

        public static async Task<SlowClient> LogInAsync(
            ProxyFixture proxy, ClientConfig? config = null, Stream? stream = null)
        {
            var client = new SlowClient(stream ?? proxy.Serve(), config ?? ProxyFixture.Alice().Config);
            await client.WaitAsync<ClientEvent.Authenticated>();
            return client;
        }

        public Task SendAsync() => SendAsync(ClientFixture.Limit);

        public Task SendAsync(TimeSpan patience) => stream.WriteAsync(Connector.TakeOutput()).AsTask().WaitAsync(patience);

        public async Task<T> WaitAsync<T>(Func<T, bool>? fits = null)
            where T : ClientEvent
        {
            while (true)
            {
                while (Connector.TryGetEvent(out var received))
                {
                    if (received is T fitting && fits?.Invoke(fitting) != false)
                    {
                        return fitting;
                    }
                }

                try
                {
                    await SendAsync();
                }
                catch (IOException)
                {
                    // The proxy is gone; what it sent is still there.
                }

                var count = await stream.ReadAsync(_buffer).AsTask().WaitAsync(ClientFixture.Limit);
                Assert.True(count != 0, "the proxy ended the connection");
                Connector.Receive(_buffer.AsSpan(0, count));
            }
        }

        /// <summary>Exchanges bytes until the proxy has all the data of a channel.</summary>
        public async Task SendAllAsync(ChannelId channel)
        {
            await SendAsync();
            while (Connector.GetPendingLength(channel) != 0)
            {
                Connector.Receive(_buffer.AsSpan(0, await stream.ReadAsync(_buffer).AsTask().WaitAsync(ClientFixture.Limit)));
                await SendAsync();
            }
        }

        /// <summary>Exchanges bytes until the proxy is quiet for a while.</summary>
        public async Task PumpAsync(TimeSpan quiet)
        {
            while (true)
            {
                await SendAsync();
                var reading = stream.ReadAsync(_buffer).AsTask();
                if (await Task.WhenAny(reading, Task.Delay(quiet)) != reading)
                {
                    return;
                }

                Connector.Receive(_buffer.AsSpan(0, await reading));
            }
        }

        public async Task<ChannelId> OpenSessionAsync()
        {
            var channel = Connector.OpenChannel(new ChannelType.Session());
            await WaitAsync<ClientEvent.ChannelOpened>(opened => opened.Channel == channel);
            return channel;
        }

        public void Dispose()
        {
            Connector.Dispose();
            stream.Dispose();
        }
    }

    /// <summary>
    /// Rust, round 7: output of the server for a channel that the client had just closed ended the connection, or went to a newer
    /// channel with the number of the closed one.
    /// </summary>
    [Fact]
    public async Task LateOutputOfAClosedChannel()
    {
        var asked = new TaskCompletionSource();
        var isClosed = new TaskCompletionSource();
        using var client = await SlowClient.LogInAsync(Before(async (server, received) =>
        {
            if (received is ServerEvent.ChannelRequest request)
            {
                asked.SetResult();
                await isClosed.Task;
                server.SendData(request.Channel, "late"u8);
                server.SendChannelRequest(request.Channel, new ChannelRequestKind.ExitStatus(0));
            }
        }));
        var first = await client.OpenSessionAsync();
        client.Connector.SendChannelRequest(first, new ChannelRequestKind.Exec("slow"), true);
        await client.SendAsync();
        await asked.Task.WaitAsync(ClientFixture.Limit);
        client.Connector.CloseChannel(first);
        var second = client.Connector.OpenChannel(new ChannelType.Session());
        await client.SendAsync();
        await Task.Delay(100);
        isClosed.SetResult();
        var next = await client.WaitAsync<ClientEvent>(
            received => received is ClientEvent.ChannelData or ClientEvent.ExitStatus or ClientEvent.ChannelOpened);
        Assert.Equal(new ClientEvent.ChannelOpened(second), next);

        // Nothing comes before the answer to a later request either.
        client.Connector.SendKeepalive();
        await client.WaitAsync<ClientEvent>(received =>
        {
            Assert.False(received is ClientEvent.ChannelData or ClientEvent.ExitStatus);
            return received is ClientEvent.GlobalRequestResult;
        });
    }

    /// <summary>Rust, round 7: a request that crossed the close of its channel by the server ended the connection.</summary>
    [Fact]
    public async Task ARequestCrossingTheClose()
    {
        using var client = await SlowClient.LogInAsync(Before((server, received) =>
        {
            if (received is ServerEvent.ChannelRequest { Request: ChannelRequestKind.Exec } request)
            {
                server.CloseChannel(request.Channel);
            }

            return Task.CompletedTask;
        }));
        var channel = await client.OpenSessionAsync();
        client.Connector.SendChannelRequest(channel, new ChannelRequestKind.Exec("brief"), true);
        await client.SendAsync();

        // The close is on its way here, unread.
        await Task.Delay(200);
        client.Connector.SendChannelRequest(channel, new ChannelRequestKind.WindowChange(100, 40), false);
        client.Connector.SendData(channel, "more"u8);
        client.Connector.SendEof(channel);
        await client.OpenSessionAsync();
    }

    /// <summary>
    /// Rust, round 7: the filter never heard of the end of a channel that the server closed before the client refused it.
    /// </summary>
    [Fact]
    public async Task ARefusedChannelThatTheServerClosed()
    {
        var proxy = Before((server, received) =>
        {
            if (received is ServerEvent.GlobalRequest)
            {
                server.CloseChannel(server.OpenForwarded("127.0.0.1", 8022, "198.51.100.7", 5555));
            }

            return Task.CompletedTask;
        });

        // The client refuses every channel of the server.
        using var client = await SlowClient.LogInAsync(proxy, ProxyFixture.Alice().Config with { MaxChannels = 0 });
        client.Connector.SendGlobalRequest(new GlobalRequestKind.TcpipForward("127.0.0.1", 8022), true);
        await client.SendAsync();
        await proxy.ExpectAsync("opened forwarded-tcpip");
        await Task.Delay(200);
        Assert.Equal(0, proxy.Count("closed"));
        await client.WaitAsync<ClientEvent.GlobalRequestResult>();
        await client.SendAsync();
        client.Connector.SendKeepalive();
        await client.WaitAsync<ClientEvent.GlobalRequestResult>();
        await proxy.ExpectAsync("closed");
    }

    /// <summary>
    /// Rust, round 8: once the client had asked for the <c>sftp</c> subsystem, the channel was read as SFTP even when the server
    /// had refused it, and closed as soon as something else ran on it.
    /// </summary>
    [Fact]
    public async Task ARefusedSftpLeavesTheChannelUsable()
    {
        using var client = await SlowClient.LogInAsync(BeforeDelegate((server, received) =>
        {
            if (received is ServerEvent.ChannelRequest request)
            {
                server.ReplyToRequest(request.Channel, request.Request is ChannelRequestKind.Exec);
            }
            else if (received is ServerEvent.ChannelData data)
            {
                server.SendData(data.Channel, data.Data.Span);
            }
        }));
        var channel = await client.OpenSessionAsync();
        client.Connector.SendChannelRequest(channel, new ChannelRequestKind.Subsystem("sftp"), true);
        Assert.False((await client.WaitAsync<ClientEvent.ChannelRequestResult>()).Success);
        client.Connector.SendChannelRequest(channel, new ChannelRequestKind.Exec("cat"), true);
        client.Connector.SendData(channel, "plain text, no SFTP"u8);
        var data = await client.WaitAsync<ClientEvent>(
            received => received is ClientEvent.ChannelData or ClientEvent.ChannelClosed);
        Assert.Equal("plain text, no SFTP"u8.ToArray(), Assert.IsType<ClientEvent.ChannelData>(data).Data.ToArray());
    }

    /// <summary>
    /// Rust, round 8: the connections of a remote forwarding were refused when the server reported another form of the address
    /// than the client had asked for, or when the client had not asked for an answer.
    /// </summary>
    [Theory]
    [InlineData("", "0.0.0.0", true)]
    [InlineData("127.0.0.1", "127.0.0.1", false)]
    public async Task AForwardingThatIsReportedInAnotherWay(string asked, string reported, bool wantsReply)
    {
        using var client = await SlowClient.LogInAsync(BeforeDelegate((server, received) =>
        {
            if (received is ServerEvent.GlobalRequest { Request: GlobalRequestKind.TcpipForward forward } request)
            {
                if (request.WantReply)
                {
                    server.ReplyToGlobalRequest([]);
                }

                server.AddForward(reported, forward.Port);
                server.OpenForwarded(reported, forward.Port, "198.51.100.7", 5555);
            }
        }));
        client.Connector.SendGlobalRequest(new GlobalRequestKind.TcpipForward(asked, 8022), wantsReply);
        await client.WaitAsync<ClientEvent.ServerChannelOpened>();
    }

    /// <summary>
    /// Rust, round 9: what a client wrote right before it closed a channel was lost when the window of the server was used up.
    /// </summary>
    [Fact]
    public async Task DataBeforeACloseGoesThrough()
    {
        const int Length = 5 << 20;
        var received = 0;
        var closed = new TaskCompletionSource<int>();
        using var client = await SlowClient.LogInAsync(Before(async (_, sent) =>
        {
            if (sent is ServerEvent.ChannelData data)
            {
                received += data.Data.Length;
                if (received % (1 << 18) < data.Data.Length)
                {
                    await Task.Delay(1);
                }
            }
            else if (sent is ServerEvent.ChannelClosed)
            {
                closed.SetResult(received);
            }
        }));
        var channel = await client.OpenSessionAsync();
        client.Connector.SendChannelRequest(channel, new ChannelRequestKind.Exec("sink"), true);
        client.Connector.SendData(channel, new byte[Length]);
        client.Connector.CloseChannel(channel);
        await client.WaitAsync<ClientEvent.ChannelClosed>();
        Assert.Equal(Length, await closed.Task.WaitAsync(ClientFixture.Limit));
    }

    /// <summary>Rust, round 4: what the server sent right before it left was lost.</summary>
    [Fact]
    public async Task TheOutputBeforeADisconnectGoesThrough()
    {
        var proxy = new ProxyFixture
        {
            Upstream = () => ProxyFixture.Inject(ScriptedServer.Start((server, received) =>
            {
                if (received is not ServerEvent.ChannelRequest request)
                {
                    return Task.FromResult(true);
                }

                server.SendData(request.Channel, "last words\n"u8);
                server.SendChannelRequest(request.Channel, new ChannelRequestKind.ExitStatus(3));
                server.CloseChannel(request.Channel);
                server.Disconnect(DisconnectReason.ByApplication, "bye");
                return Task.FromResult(false);
            }).Client),
        };
        await using var client = await proxy.ConnectAsync();
        Assert.Equal(("last words\n", 3u), await client.RunAsync("anything"));
        await proxy.Ended.WaitAsync(ClientFixture.Limit);
    }

    /// <summary>The same when a write to the server fails before its last output is read.</summary>
    [Fact]
    public async Task TheOutputBeforeAFailedWriteGoesThrough()
    {
        var isGone = false;
        var stream = ScriptedServer.Start(async (server, received) =>
        {
            if (received is not ServerEvent.ChannelRequest request)
            {
                return true;
            }

            Volatile.Write(ref isGone, true);
            await Task.Delay(300);
            server.SendData(request.Channel, "last words\n"u8);
            server.SendChannelRequest(request.Channel, new ChannelRequestKind.ExitStatus(3));
            server.CloseChannel(request.Channel);
            return false;
        }).Client;
        var proxy = new ProxyFixture
        {
            Upstream = () => ProxyFixture.Inject(new LateFailureStream(stream, () => Volatile.Read(ref isGone))),
        };
        await using var client = await proxy.ConnectAsync();
        Assert.Equal(("last words\n", 3u), await client.RunAsync("anything"));
        await proxy.Ended.WaitAsync(ClientFixture.Limit);
    }

    /// <summary>
    /// Rust, round 5: the proxy wrote to a side without reading it, so with a server that writes before it reads again, each
    /// waited for the other for good.
    /// </summary>
    [Fact]
    public async Task TheProxyReadsWhileItWrites()
    {
        const int Length = 1 << 20;

        // Less than what goes each way at once.
        var proxy = Before(
            (server, received) =>
            {
                if (received is ServerEvent.ChannelData data)
                {
                    server.SendData(data.Channel, data.Data.Span);
                }
                else if (received is ServerEvent.ChannelEof eof)
                {
                    server.CloseChannel(eof.Channel);
                }

                return Task.CompletedTask;
            },
            capacity: 4096);
        await using var client = await proxy.ConnectAsync();
        using var channel = await client.StartAsync("echo everything");
        var writing = channel.StandardInput.WriteAsync(new byte[Length]).AsTask();
        await channel.StandardOutput.ReadBytesAsync(Length);
        await writing;
    }

    /// <summary>
    /// Rust, round 7: a flush cut short by something else was never taken up again. Both streams keep what is written until a
    /// flush ends, which takes a while, and requests without an answer keep the proxy busy.
    /// </summary>
    [Fact]
    public async Task BufferedStreamsAreFlushed()
    {
        var proxy = new ProxyFixture
        {
            Upstream = () => ProxyFixture.Inject(new BufferedDuplex(ClientFixture.Serve())),
        };
        await using var client = await SshClient.ConnectAsync(
            proxy.Serve(stream => new BufferedDuplex(stream)), ProxyFixture.Alice()).WaitAsync(ClientFixture.Limit);
        using var busy = await client.OpenSessionAsync();
        using var source = new CancellationTokenSource();
        var noise = Task.Run(async () =>
        {
            while (!source.IsCancellationRequested)
            {
                busy.Resize(80, 24);
                await Task.Delay(1);
            }
        });
        Assert.Equal(("flushed\n", 0u), await client.RunAsync("echo flushed"));
        await source.CancelAsync();
        await noise;
    }

    /// <summary>
    /// The end does not wait for a client that reads no more, and tells the filter that the channels are closed.
    /// </summary>
    [Fact]
    public async Task AClientThatStopsReadingDoesNotHoldTheEnd()
    {
        var leave = new TaskCompletionSource();
        var proxy = new ProxyFixture
        {
            Upstream = () => ProxyFixture.Inject(ScriptedServer.Start(async (server, received) =>
            {
                if (received is not ServerEvent.ChannelRequest request)
                {
                    return true;
                }

                server.SendData(request.Channel, new byte[1 << 20]);
                await leave.Task;
                return false;
            }).Client),
        };
        using var client = await SlowClient.LogInAsync(proxy);
        var channel = await client.OpenSessionAsync();
        client.Connector.SendChannelRequest(channel, new ChannelRequestKind.Exec("flood"), true);
        await client.SendAsync();
        leave.SetResult();
        var start = Stopwatch.GetTimestamp();
        await proxy.Ended.WaitAsync(ClientFixture.Limit);
        Assert.True(Stopwatch.GetElapsedTime(start) > TimeSpan.FromSeconds(4), "the client had no time to read");
        await proxy.ExpectAsync("closed");
    }

    /// <summary>A client that does not read holds the server back, instead of filling the memory of the proxy.</summary>
    [Theory]
    [InlineData(0)]
    [InlineData(0x7000_0000)] // As large as PuTTY's: no data waits for it, but for the connection.
    public async Task AStalledClientHoldsTheServerBack(uint window)
    {
        var proxy = new ProxyFixture();
        using var client = await SlowClient.LogInAsync(proxy);
        var channel = await client.OpenSessionAsync();
        client.Connector.SendRaw(new ChannelWindowAdjust(0, window).ToArray());
        client.Connector.SendChannelRequest(channel, new ChannelRequestKind.Exec("flood 50000000"), true);
        await client.SendAsync();
        for (var before = -1L; before < 1 << 20 || before != Volatile.Read(ref proxy.ToClient);)
        {
            before = Volatile.Read(ref proxy.ToClient);
            await Task.Delay(500);
        }

        Assert.InRange(proxy.ToClient, 1 << 20, 8 << 20);
    }

    /// <summary>A channel of the server that the filter refuses does not stay open there.</summary>
    [Fact]
    public async Task ARefusedChannelOfTheServerIsClosedThere()
    {
        var closed = new TaskCompletionSource();
        var proxy = BeforeDelegate((server, received) =>
        {
            if (received is ServerEvent.GlobalRequest)
            {
                server.AddForward("127.0.0.1", 8022);
                server.OpenForwarded("127.0.0.1", 8022, ProxyFixture.RefusedOriginator, 5555);
            }
            else if (received is ServerEvent.ChannelRefused or ServerEvent.ChannelClosed)
            {
                closed.TrySetResult();
            }
        });
        using var client = await SlowClient.LogInAsync(proxy);
        client.Connector.SendGlobalRequest(new GlobalRequestKind.TcpipForward("127.0.0.1", 8022), false);
        await client.SendAsync();
        await closed.Task.WaitAsync(ClientFixture.Limit);
        await proxy.ExpectAsync("refused channel ForwardedTcpip");
    }

    /// <summary>
    /// A client that is still writing when the server leaves, and reads nothing until it is done, gets the last output, however
    /// slow it is: it had five seconds in all, even while its data came in. It cannot go on like that for ever, though.
    /// </summary>
    [Theory]
    [InlineData(200, true)]
    [InlineData(3000, false)]
    public async Task AClientThatStillWritesGetsTheEnd(int milliseconds, bool isInTime)
    {
        var clock = new ManualClock();
        var hasLeft = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var proxy = new ProxyFixture
        {
            Clock = clock,
            Upstream = () => ProxyFixture.Inject(new EndReport(ScriptedServer.Start((server, received) =>
            {
                if (received is ServerEvent.ChannelRequest request)
                {
                    server.SendData(request.Channel, new byte[100_000]);
                    server.CloseChannel(request.Channel);
                }

                return Task.FromResult(received is not ServerEvent.ChannelRequest);
            }).Client, hasLeft)),
        };
        using var client = await SlowClient.LogInAsync(
            proxy,
            stream: proxy.Serve(
                stream => new SlowReadsAfter(stream, hasLeft.Task, clock, TimeSpan.FromMilliseconds(milliseconds)), capacity: 4096));
        var channel = await client.OpenSessionAsync();
        client.Connector.SendChannelRequest(channel, new ChannelRequestKind.Exec("leave"), true);
        client.Connector.SendData(channel, new byte[400_000]);
        if (!isInTime)
        {
            await Assert.ThrowsAsync<IOException>(() => client.SendAsync(TimeSpan.FromSeconds(60)));
            await proxy.Ended.WaitAsync(ClientFixture.Limit);
            return;
        }

        await client.SendAsync(TimeSpan.FromSeconds(60));
        var length = 0;
        await client.WaitAsync<ClientEvent>(received =>
        {
            length += received is ClientEvent.ChannelData data ? data.Data.Length : 0;
            return received is ClientEvent.ChannelClosed;
        });
        Assert.Equal(100_000, length);
    }

    /// <summary>
    /// The server leaves while its last output waits for the window of the client: that got lost, as nothing that the client sent
    /// counted any more. A client that never opens its window is left after a while.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task TheEndWaitsForTheWindowOfTheClient(bool isOpened)
    {
        // Twice this is more than a window.
        const int Length = 1_500_000;
        var clock = new ManualClock();
        var hasLeft = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var proxy = new ProxyFixture
        {
            Clock = clock,
            Upstream = () => ProxyFixture.Inject(new EndReport(ScriptedServer.Start((server, received) =>
            {
                if (received is ServerEvent.ChannelRequest request)
                {
                    server.SendData(request.Channel, new byte[Length]);
                }
                else if (received is ServerEvent.ChannelData data)
                {
                    server.SendData(data.Channel, new byte[Length]);
                    server.CloseChannel(data.Channel);
                }

                return Task.FromResult(received is not ServerEvent.ChannelData);
            }).Client, hasLeft)),
        };
        using var client = await SlowClient.LogInAsync(proxy, ProxyFixture.Alice().Config with { AutoWindowAdjust = false });
        var channel = await client.OpenSessionAsync();
        var length = 0;
        async Task ReadAsync(int end) => await client.WaitAsync<ClientEvent.ChannelData>(data => (length += data.Data.Length) >= end);
        client.Connector.SendChannelRequest(channel, new ChannelRequestKind.Exec("leave"), true);
        await ReadAsync(Length);
        client.Connector.SendData(channel, "more"u8);
        await ReadAsync(2 << 20);
        await hasLeft.Task.WaitAsync(ClientFixture.Limit);

        // The proxy is at its end once it measures the time.
        await clock.WaitForTimerAsync();
        var start = clock.GetTimestamp();
        if (!isOpened)
        {
            await clock.AdvanceUntilAsync(proxy.Ended, TimeSpan.FromSeconds(1));
            Assert.InRange(clock.GetElapsedTime(start).TotalSeconds, 5, 10);
            return;
        }

        clock.Advance(TimeSpan.FromSeconds(3));
        client.Connector.Consume(channel, length);
        await client.WaitAsync<ClientEvent>(received =>
        {
            length += received is ClientEvent.ChannelData data ? data.Data.Length : 0;
            return received is ClientEvent.ChannelClosed;
        });
        Assert.Equal(2 * Length, length);
        await proxy.Ended.WaitAsync(ClientFixture.Limit);
    }

    /// <summary>
    /// The other way: the client leaves while its last data waits for the window of the server.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task TheEndWaitsForTheWindowOfTheServer(bool isOpened)
    {
        // More than a window.
        const int Length = 1_500_000;
        const int Window = 1 << 20;
        var clock = new ManualClock();
        var opening = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var received = 0;
        Task<Exception?>? ended = null;
        var proxy = new ProxyFixture
        {
            Clock = clock,
            Upstream = () =>
            {
                (var stream, ended) = ScriptedServer.Start(
                    async (server, happened) =>
                    {
                        if (happened is ServerEvent.ChannelData data)
                        {
                            var isFull = received < Window && received + data.Data.Length >= Window;
                            received += data.Data.Length;
                            if (isFull)
                            {
                                await opening.Task;
                                server.Consume(data.Channel, received);
                            }
                        }

                        return true;
                    },
                    ClientFixture.ServerConfig() with { AutoWindowAdjust = false });
                return ProxyFixture.Inject(stream);
            },
        };
        using (var client = await SlowClient.LogInAsync(proxy))
        {
            var channel = await client.OpenSessionAsync();
            client.Connector.SendChannelRequest(channel, new ChannelRequestKind.Exec("sink"), true);
            client.Connector.SendData(channel, new byte[Length]);
            await client.SendAllAsync(channel);
            client.Connector.Disconnect("bye");
            await client.SendAsync();
        }

        // The proxy is at its end once it measures the time.
        await clock.WaitForTimerAsync();
        var start = clock.GetTimestamp();
        if (isOpened)
        {
            clock.Advance(TimeSpan.FromSeconds(3));
            opening.SetResult();
            await proxy.Ended.WaitAsync(ClientFixture.Limit);
        }
        else
        {
            await clock.AdvanceUntilAsync(proxy.Ended, TimeSpan.FromSeconds(1));
            Assert.InRange(clock.GetElapsedTime(start).TotalSeconds, 5, 10);
            opening.SetResult();
        }

        await ended!.WaitAsync(ClientFixture.Limit);
        Assert.Equal(isOpened ? Length : Window, received);
    }

    /// <summary>
    /// A client that asks without reading the answers does not fill the memory: the proxy stops reading from it.
    /// </summary>
    [Fact]
    public async Task AnswersThatNobodyReadsAreBounded()
    {
        var proxy = new ProxyFixture();
        using var client = await SlowClient.LogInAsync(proxy);
        var request = new GlobalRequestKind.TcpipForward("127.0.0.1", 7777);
        var sent = 0;
        await Assert.ThrowsAsync<TimeoutException>(async () =>
        {
            // About 60 MB of answers.
            for (; sent < 1500; sent++)
            {
                for (var i = 0; i < 1000; i++)
                {
                    client.Connector.SendGlobalRequest(request, true);
                }

                await client.SendAsync(TimeSpan.FromSeconds(10));
            }
        });
        Assert.InRange(sent, 50, 1400);
    }

    /// <summary>
    /// The proxy answers the SFTP requests that the filter refuses. They never wait for the server: a client that takes no
    /// answers could have any number of them wait for its window.
    /// </summary>
    [Fact]
    public async Task RefusalsThatNobodyReadsAreBounded()
    {
        const int Length = 16 << 20;
        var proxy = new ProxyFixture
        {
            Upstream = () => ProxyFixture.Inject(ClientFixture.Serve(subsystems: (name, stream) =>
            {
                _ = SftpClientTests.ServeAsync(stream, new SftpServer(new MemoryFileSystem()));
                return name == "sftp";
            })),
        };
        using var client = await SlowClient.LogInAsync(
            proxy, ProxyFixture.Alice().Config with { AutoWindowAdjust = false, RekeyAfterBytes = null });
        var channel = await client.OpenSessionAsync();
        client.Connector.SendChannelRequest(channel, new ChannelRequestKind.Subsystem("sftp"), true);
        await client.WaitAsync<ClientEvent.ChannelRequestResult>(result => result.Success);
        client.Connector.SendData(channel, new byte[] { 0, 0, 0, 5, 1, 0, 0, 0, 3 });
        await client.WaitAsync<ClientEvent.ChannelData>();
        var request = new SftpRequest.Remove("/protected").EncodePacket(7);
        var requests = new byte[Length / request.Length * request.Length];
        for (var i = 0; i < requests.Length; i += request.Length)
        {
            request.CopyTo(requests, i);
        }

        client.Connector.SendData(channel, requests);
        await client.PumpAsync(TimeSpan.FromSeconds(3));
        Assert.InRange(client.Connector.GetPendingLength(channel), Length / 2, Length);
    }

    /// <summary>
    /// What a client asks for reaches a server that reads nothing (or is slower) only in the memory of the proxy, which had no
    /// bound: channel data waits for the server's window, and requests for nothing.
    /// </summary>
    [Fact]
    public async Task RequestsForAStalledServerHoldTheClientBack()
    {
        var stalled = new TaskCompletionSource();
        using var client = await SlowClient.LogInAsync(Before(
            (_, received) => received is ServerEvent.ChannelOpened ? stalled.Task : Task.CompletedTask));
        client.Connector.OpenChannel(new ChannelType.Session());
        await client.SendAsync();
        var request = new GlobalRequestKind.Other("flood@example.com", new byte[128 * 1024]);
        var sent = 0;
        await Assert.ThrowsAsync<TimeoutException>(async () =>
        {
            // 48 MB.
            for (; sent < 384; sent++)
            {
                client.Connector.SendGlobalRequest(request, false);
                await client.SendAsync(TimeSpan.FromSeconds(3));
            }
        });
        stalled.SetResult();
        Assert.InRange(sent, 100, 200);
    }

    /// <summary>
    /// The limit of forwardings, which the configuration has, did nothing in the proxy. Those that wait for the server count.
    /// </summary>
    [Fact]
    public async Task ForwardingsHaveALimit()
    {
        var proxy = new ProxyFixture();
        proxy = new ProxyFixture { Config = proxy.Config with { MaxForwards = 2 } };
        using var client = await SlowClient.LogInAsync(proxy);
        for (var port = 8001u; port <= 8003; port++)
        {
            client.Connector.SendGlobalRequest(new GlobalRequestKind.TcpipForward("localhost", port), true);
        }

        Assert.Equal("yes yes no", await ReadAsync(3));
        client.Connector.SendGlobalRequest(new GlobalRequestKind.CancelTcpipForward("localhost", 8001), true);
        client.Connector.SendGlobalRequest(new GlobalRequestKind.StreamlocalForward("/run/a.sock"), true);
        Assert.Equal("yes no", await ReadAsync(2));
        client.Connector.SendGlobalRequest(new GlobalRequestKind.StreamlocalForward("/run/a.sock"), true);
        Assert.Equal("yes", await ReadAsync(1));

        async Task<string> ReadAsync(int count)
        {
            var results = new string[count];
            for (var i = 0; i < count; i++)
            {
                results[i] = (await client.WaitAsync<ClientEvent.GlobalRequestResult>()).Success ? "yes" : "no";
            }

            return string.Join(' ', results);
        }
    }

    /// <summary>
    /// The proxy remembers each request until the server answers it: with a server that reads and never answers, a client could
    /// fill the memory.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RequestsWithoutAnAnswerHaveALimit(bool onChannel)
    {
        using var client = await SlowClient.LogInAsync(BeforeDelegate((server, received) =>
        {
        }));
        var channel = await client.OpenSessionAsync();
        for (var i = 0; i < 2000; i++)
        {
            if (onChannel)
            {
                client.Connector.SendChannelRequest(channel, new ChannelRequestKind.Env("NAME", "value"), true);
            }
            else
            {
                client.Connector.SendGlobalRequest(new GlobalRequestKind.Other("ask@example.com", []), true);
            }
        }

        var error = await Assert.ThrowsAsync<SshConnectionException>(() => client.WaitAsync<ClientEvent.ChannelClosed>());
        Assert.Contains("too many requests", error.Message, StringComparison.Ordinal);
    }

    /// <summary>
    /// Rust, round 6: the opening of a channel, or a request, of a known type with malformed fields ended the connection. It is
    /// refused, and not passed on as an unknown one, whatever the policy says of these.
    /// </summary>
    [Fact]
    public async Task MalformedRequestsAreRefused()
    {
        byte[] path = [0, 0, 0, 5, .. "/caf"u8, 0xe9];
        var proxy = new ProxyFixture();
        using var client = await SlowClient.LogInAsync(proxy);
        client.Connector.OpenChannel(
            new ChannelType.Other(ChannelType.DirectStreamlocalName, [.. path, 0, 0, 0, 0, 0, 0, 0, 0]));
        Assert.Equal("refused by the proxy", (await client.WaitAsync<ClientEvent.ChannelOpenFailed>()).Description);
        client.Connector.SendGlobalRequest(new GlobalRequestKind.Other(GlobalRequestKind.StreamlocalForwardName, path), true);
        Assert.False((await client.WaitAsync<ClientEvent.GlobalRequestResult>()).Success);
        var channel = await client.OpenSessionAsync();
        client.Connector.SendChannelRequest(channel, new ChannelRequestKind.Other(ChannelRequestKind.ExecName, path), true);
        Assert.False((await client.WaitAsync<ClientEvent.ChannelRequestResult>()).Success);

        // The filter was not asked.
        Assert.Equal(["login password", "channel Session", "opened session"], proxy.Journal.Select(
            line => line.StartsWith("channel Session", StringComparison.Ordinal) ? "channel Session" : line));
    }
}
