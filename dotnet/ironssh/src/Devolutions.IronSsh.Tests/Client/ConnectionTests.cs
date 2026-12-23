using System.Net;
using System.Text;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Pdu;
using Devolutions.IronSsh.Server;
using Xunit;

namespace Devolutions.IronSsh.Tests.Client;

/// <summary>How a connection ends, and what becomes of calls given up half-way, against servers scripted per test.</summary>
public class ConnectionTests
{
    /// <summary>Rust, round 4: what the server sent right before its disconnect, in the same segment, was lost.</summary>
    [Fact]
    public async Task TheOutputBeforeADisconnectIsDelivered()
    {
        await using var client = await ScriptedServer.ConnectAsync((server, received) =>
        {
            if (received is not ServerEvent.ChannelRequest request)
            {
                return true;
            }

            server.SendData(request.Channel, "last words\n"u8);
            server.SendChannelRequest(request.Channel, new ChannelRequestKind.ExitStatus(3));
            server.CloseChannel(request.Channel);
            server.Disconnect(DisconnectReason.ByApplication, "bye");
            return false;
        });
        Assert.Equal(("last words\n", 3u), await client.RunAsync("anything"));
        var reason = await client.Closed.WaitAsync(ClientFixture.Limit);
        Assert.Equal(SshError.Disconnected, reason!.Error);
        Assert.Contains("bye", reason.Message);
    }

    /// <summary>Rust, round 4: a connection lost in the middle of a stream read as its end.</summary>
    [Fact]
    public async Task ALostConnectionIsNotTheEndOfTheStream()
    {
        await using var client = await ScriptedServer.ConnectAsync((server, received) =>
        {
            if (received is ServerEvent.ChannelRequest request)
            {
                server.SendData(request.Channel, "the first half"u8);
                return false;
            }

            return true;
        });
        using var channel = await client.OpenSessionAsync();
        await channel.ExecuteAsync("send");
        Assert.Equal("the first half"u8.ToArray(), await channel.StandardOutput.ReadBytesAsync(14));
        await Assert.ThrowsAsync<SshException>(() => channel.StandardOutput.ReadToEndAsync());
        await Assert.ThrowsAsync<SshException>(() => channel.WaitForExitAsync());
    }

    /// <summary>Rust, rounds 4, 7 and 9: a channel or a forwarding given up stayed on the server.</summary>
    [Fact]
    public async Task WhatNobodyWaitsForIsClosed()
    {
        var (closed, cancelled) = (new TaskCompletionSource(), new TaskCompletionSource());
        using var asked = new SemaphoreSlim(0);
        using var givenUp = new SemaphoreSlim(0);
        var (stream, _) = ScriptedServer.Start(async (_, received) =>
        {
            switch (received)
            {
                case ServerEvent.ChannelOpened or ServerEvent.GlobalRequest { Request: GlobalRequestKind.TcpipForward }:
                    // The confirmation waits.
                    asked.Release();
                    await givenUp.WaitAsync();
                    break;
                case ServerEvent.GlobalRequest { Request: GlobalRequestKind.CancelTcpipForward }:
                    cancelled.TrySetResult();
                    break;
                case ServerEvent.ChannelClosed:
                    closed.TrySetResult();
                    break;
            }

            return true;
        });
        await using var client = await SshClient.ConnectAsync(stream, ClientFixture.Options());
        await GiveUpAsync(token => client.OpenDirectTcpAsync("echo", 7, token));
        await closed.Task.WaitAsync(ClientFixture.Limit);
        await GiveUpAsync(token => client.ListenAsync("127.0.0.1", 0, token));
        await cancelled.Task.WaitAsync(ClientFixture.Limit);

        async Task GiveUpAsync(Func<CancellationToken, Task> call)
        {
            using var source = new CancellationTokenSource();
            var calling = call(source.Token);
            Assert.True(await asked.WaitAsync(ClientFixture.Limit));
            await source.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => calling);
            givenUp.Release();
        }
    }

    /// <summary>Rust, round 7: connections that a dropped listener had not accepted stayed open.</summary>
    [Fact]
    public async Task UnacceptedConnectionsAreClosed()
    {
        var closed = new TaskCompletionSource();
        await using var client = await ScriptedServer.ConnectAsync((server, received) =>
        {
            if (received is ServerEvent.GlobalRequest { Request: GlobalRequestKind.TcpipForward forward })
            {
                server.OpenForwarded(forward.Address, forward.Port, "198.51.100.7", 5555);
            }
            else if (received is ServerEvent.ChannelClosed)
            {
                closed.TrySetResult();
            }

            return true;
        });
        var listener = await client.ListenAsync("127.0.0.1", 0);
        await Task.Delay(100);
        Assert.False(closed.Task.IsCompleted);
        listener.Dispose();
        await closed.Task.WaitAsync(ClientFixture.Limit);
    }

    /// <summary>Rust, round 4: forwardings were told apart by their port only.</summary>
    [Fact]
    public async Task OnePortForwardedOnTwoAddresses()
    {
        var forwards = new List<GlobalRequestKind.TcpipForward>();
        await using var client = await ScriptedServer.ConnectAsync((server, received) =>
        {
            if (received is ServerEvent.GlobalRequest { Request: GlobalRequestKind.TcpipForward forward })
            {
                forwards.Add(forward);
            }
            else if (received is ServerEvent.ChannelRequest request)
            {
                foreach (var (address, port) in forwards)
                {
                    var channel = server.OpenForwarded(address, port, "198.51.100.7", 5555);
                    server.SendData(channel, Encoding.UTF8.GetBytes(address));
                    server.CloseChannel(channel);
                }

                server.CloseChannel(request.Channel);
            }

            return true;
        });
        using var first = await client.ListenAsync("10.0.0.1", 8080);
        using var second = await client.ListenAsync("10.0.0.2", 8080);
        await client.RunAsync("connect");
        foreach (var listener in new[] { first, second })
        {
            var accepted = await listener.AcceptAsync().WaitAsync(ClientFixture.Limit);
            Assert.Equal(listener.Address, await accepted!.Channel.AsStream().ReadToEndAsync());
        }
    }

    /// <summary>
    /// Rust, round 5: a connection attempt given up left the connection open. Also with a stream that ignores cancellation.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AConnectionAttemptGivenUpEndsTheConnection(bool ignoresCancellation)
    {
        var (client, server) = DuplexStream.Create();
        using var source = new CancellationTokenSource();
        var connecting = SshClient.ConnectAsync(
            ignoresCancellation ? new StubbornStream(client) : client, ClientFixture.Options(), source.Token);
        var greeting = new byte[8];
        await server.ReadExactlyAsync(greeting).AsTask().WaitAsync(ClientFixture.Limit);
        Assert.Equal("SSH-2.0-"u8.ToArray(), greeting);
        source.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => connecting.WaitAsync(ClientFixture.Limit));
        await server.ReadToEndAsync().WaitAsync(ClientFixture.Limit);
    }

    /// <summary>Rust, round 5: the answer to a request given up was taken for the answer to the next one.</summary>
    [Fact]
    public async Task AnAnswerGoesToItsOwnRequest()
    {
        var (stream, _) = ScriptedServer.Start(async (_, received) =>
        {
            if (received is ServerEvent.ChannelOpened)
            {
                // The answers to come wait for the first cancellation.
                await Task.Delay(1);
            }

            return true;
        });
        await using var client = await SshClient.ConnectAsync(stream, ClientFixture.Options());
        using var channel = await client.OpenSessionAsync();
        using var source = new CancellationTokenSource();

        // The server refuses it.
        var unknown = channel.RequestAsync(new ChannelRequestKind.Other("unknown@test", []), source.Token);
        await source.CancelAsync();
        try
        {
            Assert.False(await unknown);
        }
        catch (OperationCanceledException)
        {
        }

        await channel.ExecuteAsync("accepted").WaitAsync(ClientFixture.Limit);
    }

    /// <summary>Rust, round 5: while one destination took its time to answer, no other connection was served.</summary>
    [Fact]
    public async Task ASlowDestinationDoesNotHoldOtherForwards()
    {
        var opened = new TaskCompletionSource();
        var (stream, _) = ScriptedServer.Start(
            (server, received) =>
            {
                if (received is ServerEvent.AuthRequest)
                {
                    server.AcceptAuth();
                }
                else if (received is ServerEvent.ChannelOpenRequest request && !opened.TrySetResult())
                {
                    // The first is never answered.
                    server.AcceptChannel(request.Channel);
                    server.SendData(request.Channel, "hi"u8);
                    server.CloseChannel(request.Channel);
                }

                return Task.FromResult(true);
            },
            ClientFixture.ServerConfig() with { Delegate = true });
        await using var client = await SshClient.ConnectAsync(stream, ClientFixture.Options());
        using var forward = client.ForwardLocal(new IPEndPoint(IPAddress.Loopback, 0), "slow", 80);
        await using var first = await LocalSocket.ConnectAsync(forward.LocalEndPoint!, CancellationToken.None);
        await opened.Task.WaitAsync(ClientFixture.Limit);
        await using var second = await LocalSocket.ConnectAsync(forward.LocalEndPoint!, CancellationToken.None);
        Assert.Equal("hi", await second.ReadToEndAsync());
    }

    /// <summary>
    /// The end of a forwarding cut the connections whose channel the server had not opened yet, though those made before it go on.
    /// </summary>
    [Fact]
    public async Task AConnectionBeingOpenedOutlivesItsForward()
    {
        var (asked, answering) = (Connection.CreateSource(), Connection.CreateSource());
        var (stream, _) = ScriptedServer.Start(
            async (server, received) =>
            {
                if (received is ServerEvent.AuthRequest)
                {
                    server.AcceptAuth();
                }
                else if (received is ServerEvent.ChannelOpenRequest request)
                {
                    asked.SetResult();
                    await answering.Task;
                    server.AcceptChannel(request.Channel);
                    server.SendData(request.Channel, "hi"u8);
                    server.CloseChannel(request.Channel);
                }

                return true;
            },
            ClientFixture.ServerConfig() with { Delegate = true });
        await using var client = await SshClient.ConnectAsync(stream, ClientFixture.Options());
        var forward = client.ForwardLocal(new IPEndPoint(IPAddress.Loopback, 0), "slow", 80);
        await using var program = await LocalSocket.ConnectAsync(forward.LocalEndPoint!, CancellationToken.None);
        await asked.Task.WaitAsync(ClientFixture.Limit);
        forward.Dispose();
        await forward.Completion.WaitAsync(ClientFixture.Limit);
        answering.SetResult();
        Assert.Equal("hi", await program.ReadToEndAsync());
    }

    /// <summary>
    /// Rust, round 14: the client wrote its last output without reading, so with a server that writes before it reads again,
    /// each waited for the other.
    /// </summary>
    [Fact]
    public async Task TheEndOfAConnectionWaitsForNobody()
    {
        // Less than what goes each way at once, and the client is still reading when it leaves.
        var (stream, ended) = ScriptedServer.Start(
            (server, received) =>
            {
                if (received is ServerEvent.ChannelRequest request)
                {
                    server.SendData(request.Channel, new byte[1 << 18]);
                }

                return Task.FromResult(true);
            },
            capacity: 4096);
        var client = await SshClient.ConnectAsync(new SlowReads(stream), ClientFixture.Options());
        var channel = await client.StartAsync("cat");
        var writing = channel.StandardInput.WriteAsync(new byte[1 << 19]).AsTask();
        await Task.Delay(100);
        channel.Dispose();
        await client.DisconnectAsync().WaitAsync(ClientFixture.Limit / 2);

        // The server got it all, down to the goodbye.
        var error = Assert.IsType<SshConnectionException>(await ended.WaitAsync(ClientFixture.Limit));
        Assert.Equal(SshConnectionError.Disconnected, error.Error);
        try
        {
            await writing.WaitAsync(ClientFixture.Limit);
        }
        catch (ObjectDisposedException)
        {
        }
    }

    /// <summary>
    /// A server leaves while the client writes: the writing fails before the last output is read. It is not lost, nor is the
    /// reason of a refused login.
    /// </summary>
    [Fact]
    public async Task AFailedWriteDoesNotHideWhatTheServerSent()
    {
        var isGone = false;
        var stream = ScriptedServer.Start((server, received) =>
        {
            if (received is not ServerEvent.ChannelRequest request)
            {
                return Task.FromResult(true);
            }

            server.SendData(request.Channel, new byte[200_000]);
            server.SendChannelRequest(request.Channel, new ChannelRequestKind.ExitStatus(3));
            server.CloseChannel(request.Channel);
            server.Disconnect(DisconnectReason.ByApplication, "bye");
            Volatile.Write(ref isGone, true);
            return Task.FromResult(false);
        }).Client;
        await using var client = await SshClient.ConnectAsync(
            new SlowReads(new LateFailureStream(stream, () => Volatile.Read(ref isGone))), ClientFixture.Options());
        var result = await client.ExecuteAsync("anything").WaitAsync(ClientFixture.Limit);
        Assert.Equal((200_000, 3u), (result.Output.Length, result.Exit.Status));
        Assert.Contains("bye", (await client.Closed)!.Message);

        isGone = false;
        stream = ScriptedServer.Start(
            (server, received) =>
            {
                if (received is ServerEvent.AuthRequest)
                {
                    server.Disconnect(DisconnectReason.ByApplication, "go away");
                    Volatile.Write(ref isGone, true);
                }

                return Task.FromResult(received is not ServerEvent.AuthRequest);
            },
            ClientFixture.ServerConfig() with { Delegate = true }).Client;
        var error = await Assert.ThrowsAsync<SshException>(() => SshClient.ConnectAsync(
            new LateFailureStream(stream, () => Volatile.Read(ref isGone)), ClientFixture.Options()));
        Assert.Contains("go away", error.Message);
    }

    /// <summary>
    /// A server that takes nothing more does not hold the end of the connection for longer than the time for the last writes.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AServerThatStopsReadingDoesNotHoldTheEnd(bool isInTime)
    {
        var stuck = new TaskCompletionSource();
        var (stream, _) = ScriptedServer.Start(
            async (_, received) =>
            {
                if (received is ServerEvent.ChannelRequest)
                {
                    await stuck.Task;
                }

                return true;
            },
            capacity: 4096);
        var clock = new ManualClock();
        var client = await SshClient.ConnectAsync(stream, ClientFixture.Options() with { Clock = clock });
        using var channel = await client.OpenSessionAsync();
        var starting = channel.ExecuteAsync("cat");
        var writing = channel.StandardInput.WriteAsync(new byte[1 << 23]).AsTask();
        await Task.Delay(100);
        var closing = client.DisconnectAsync();

        // The callers learn it at once.
        await Assert.ThrowsAsync<SshException>(() => writing.WaitAsync(ClientFixture.Limit / 2));
        await Assert.ThrowsAsync<SshException>(() => starting.WaitAsync(ClientFixture.Limit / 2));
        if (isInTime)
        {
            clock.Advance(TimeSpan.FromSeconds(4));
            await Task.Delay(50);
            Assert.False(closing.IsCompleted);
            stuck.SetResult();
            await closing.WaitAsync(ClientFixture.Limit / 2);
            return;
        }

        await clock.AdvanceUntilAsync(closing, TimeSpan.FromSeconds(1));
        await closing;
        stuck.SetResult();
    }

    /// <summary>
    /// A server on a slow link gets the last data for as long as it goes on: it had five seconds in all. It cannot go on like
    /// that for ever, though.
    /// </summary>
    [Theory]
    [InlineData(100, true)]
    [InlineData(600, false)]
    public async Task ASlowServerGetsTheEnd(int milliseconds, bool isInTime)
    {
        const int Length = 1_000_000;
        var received = 0;
        var clock = new ManualClock();
        var (stream, ended) = ScriptedServer.Start((_, happened) =>
        {
            received += happened is ServerEvent.ChannelData data ? data.Data.Length : 0;
            return Task.FromResult(true);
        });
        var link = new SlowWrites(stream, clock, milliseconds);
        var client = await SshClient.ConnectAsync(link, ClientFixture.Options() with { Clock = clock });
        var channel = await client.StartAsync("cat");
        var closing = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        link.Start = closing.Task;
        await channel.StandardInput.WriteAsync(new byte[Length]).AsTask().WaitAsync(ClientFixture.Limit);
        var closed = client.DisconnectAsync();

        // Whoever measures the time has begun to.
        await clock.WaitForTimerAsync();
        closing.SetResult();
        await closed.WaitAsync(TimeSpan.FromSeconds(60));
        await ended.WaitAsync(ClientFixture.Limit);
        Assert.True(isInTime ? received == Length : received is > 0 and < Length, $"{received} bytes");
    }

    /// <summary>
    /// What was written during a key exchange goes out once it ends: a client that disconnected meanwhile dropped it.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ADisconnectDuringAKeyExchangeKeepsWhatWasWritten(bool isGraceful)
    {
        var (reading, silence) = (Connection.CreateSource(), Connection.CreateSource());
        var received = new List<byte>();
        var (stream, ended) = ScriptedServer.Start(async (_, happened) =>
        {
            if (happened is ServerEvent.ChannelData data)
            {
                received.AddRange(data.Data.ToArray());
                reading.TrySetResult();
                await silence.Task;
            }

            return true;
        });
        var client = await SshClient.ConnectAsync(stream, ClientFixture.Options());
        var channel = await client.StartAsync("cat");
        await channel.StandardInput.WriteAsync("first "u8.ToArray());
        await reading.Task.WaitAsync(ClientFixture.Limit);

        // The server answers nothing until the client is done.
        client.Rekey();
        await channel.StandardInput.WriteAsync("last"u8.ToArray());
        var closing = isGraceful ? client.DisconnectAsync() : client.DisposeAsync().AsTask();
        await Assert.ThrowsAsync<SshException>(() => channel.StandardInput.WriteAsync("late"u8.ToArray()).AsTask());
        silence.SetResult();
        await closing.WaitAsync(ClientFixture.Limit);
        await ended.WaitAsync(ClientFixture.Limit);
        Assert.Equal("first last", Encoding.UTF8.GetString([.. received]));
        Assert.Null(await client.Closed);
    }

    /// <summary>The same for what waits for the window of the server, for as long as it goes on.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ADisconnectWaitsForTheWindowOfTheServer(bool isOpened)
    {
        // More than a window, though not so much that the writer waits.
        const int Length = 1_200_000;
        const int Window = 1 << 20;
        var (full, opening) = (Connection.CreateSource(), Connection.CreateSource());
        var received = 0;
        var (stream, ended) = ScriptedServer.Start(
            async (server, happened) =>
            {
                if (happened is ServerEvent.ChannelData data)
                {
                    received += data.Data.Length;
                    if (received == Window)
                    {
                        full.SetResult();
                        if (isOpened)
                        {
                            await opening.Task;
                            server.Consume(data.Channel, received);
                        }
                    }
                }

                return true;
            },
            ClientFixture.ServerConfig() with { AutoWindowAdjust = false });
        var clock = new ManualClock();
        var client = await SshClient.ConnectAsync(stream, ClientFixture.Options() with { Clock = clock });
        var channel = await client.StartAsync("cat");
        await channel.StandardInput.WriteAsync(new byte[Length]).AsTask().WaitAsync(ClientFixture.Limit);
        await full.Task.WaitAsync(ClientFixture.Limit);
        var closing = client.DisconnectAsync();
        if (isOpened)
        {
            clock.Advance(TimeSpan.FromSeconds(4));
            opening.SetResult();
            await closing.WaitAsync(ClientFixture.Limit);
        }
        else
        {
            await clock.AdvanceUntilAsync(closing, TimeSpan.FromSeconds(1));
        }

        await ended.WaitAsync(ClientFixture.Limit);
        Assert.Equal(isOpened ? Length : Window, received);
    }

    /// <summary>A caller that has no time for the last writes ends the connection at once.</summary>
    [Fact]
    public async Task ACancelledDisconnectEndsAtOnce()
    {
        var (stream, ended) = ScriptedServer.Start((_, _) => Task.FromResult(true));
        var link = new SlowWrites(stream, new ManualClock());
        var client = await SshClient.ConnectAsync(link, ClientFixture.Options() with { Clock = new ManualClock() });
        var never = new TaskCompletionSource();
        link.Start = never.Task;
        using var cancellation = new CancellationTokenSource();
        var closing = client.DisconnectAsync(cancellation.Token);
        await Task.Delay(50);
        Assert.False(closing.IsCompleted);
        await cancellation.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => closing.WaitAsync(ClientFixture.Limit));
        await ended.WaitAsync(ClientFixture.Limit);
        never.SetResult();
    }

    /// <summary>
    /// Rust, rounds 5 and 7: a client that does not read while it writes waits for good on a server that does the same. With
    /// little room on the way, and a stream that keeps what is written until it is flushed.
    /// </summary>
    [Fact]
    public async Task WritingDoesNotStopTheReading()
    {
        await using var client = await SshClient.ConnectAsync(
            new BufferedDuplex(ClientFixture.Serve(capacity: 16 * 1024)), ClientFixture.Options());
        var input = Enumerable.Repeat((byte)'x', 1_500_000).ToArray();
        var result = await client.ExecuteAsync("cat", input).WaitAsync(ClientFixture.Limit);
        Assert.Equal(input.Length, result.Output.Length);
    }

    /// <summary>
    /// A standard error that no one reads does not stop the standard output, though both share the window. The server sends
    /// 5 MiB of each, more than the window.
    /// </summary>
    [Fact]
    public async Task AnUnreadStandardErrorDoesNotStopTheOutput()
    {
        const int Length = 5 << 20;
        await using var client = await ScriptedServer.ConnectAsync((server, received) =>
        {
            if (received is ServerEvent.ChannelRequest request)
            {
                for (var sent = 0; sent < Length; sent += 1 << 20)
                {
                    server.SendStderr(request.Channel, new byte[1 << 20]);
                    server.SendData(request.Channel, new byte[1 << 20]);
                }

                server.CloseChannel(request.Channel);
            }

            return true;
        });
        using var channel = await client.StartAsync("both");
        Assert.Equal(Length, (await channel.StandardOutput.ReadToEndAsync()).Length);
        Assert.Equal(Length, (await channel.StandardError.ReadToEndAsync()).Length);
    }

    /// <summary>What no one reads stays on the server: the client keeps no more than the window.</summary>
    [Fact]
    public async Task AnUnreadOutputFillsTheWindowOnly()
    {
        long pending = 0;
        await using var client = await ScriptedServer.ConnectAsync((server, received) =>
        {
            if (received is ServerEvent.ChannelRequest { Request: ChannelRequestKind.Exec } request)
            {
                server.SendData(request.Channel, new byte[20 << 20]);
            }
            else if (received is ServerEvent.ChannelRequest later)
            {
                Interlocked.Exchange(ref pending, server.GetPendingLength(later.Channel));
            }

            return true;
        });
        using var channel = await client.StartAsync("much");
        await Task.Delay(200);
        await channel.SetEnvironmentAsync("A", "B").WaitAsync(ClientFixture.Limit);
        Assert.InRange(Interlocked.Read(ref pending), 17 << 20, 20 << 20);
        Assert.Equal(20 << 20, (await channel.StandardOutput.ReadBytesAsync(20 << 20)).Length);
    }

    /// <summary>Writers wait while the server takes nothing, and go on when it does.</summary>
    [Fact]
    public async Task WritersWaitForTheServer()
    {
        ChannelId? session = null;
        var received = 0;
        var (stream, _) = ScriptedServer.Start(
            (server, e) =>
            {
                switch (e)
                {
                    case ServerEvent.ChannelRequest { Request: ChannelRequestKind.Exec } request:
                        session = request.Channel;
                        break;
                    case ServerEvent.ChannelRequest:
                        // Takes what came.
                        server.Consume(session!.Value, received);
                        received = 0;
                        break;
                    case ServerEvent.ChannelData data:
                        received += data.Data.Length;
                        break;
                }

                return Task.FromResult(true);
            },
            ClientFixture.ServerConfig() with { AutoWindowAdjust = false });
        await using var client = await SshClient.ConnectAsync(stream, ClientFixture.Options());
        using var channel = await client.StartAsync("sink");
        var writing = channel.StandardInput.WriteAsync(new byte[8 << 20]).AsTask();
        await Task.Delay(200);
        Assert.False(writing.IsCompleted);
        for (var i = 0; i < 1000 && !writing.IsCompleted; i++)
        {
            await channel.SetEnvironmentAsync("A", "B").WaitAsync(ClientFixture.Limit);
            await Task.Delay(20);
        }

        await writing.WaitAsync(ClientFixture.Limit);
    }

    /// <summary>A server that breaks the protocol ends the connection with an error that says so.</summary>
    [Fact]
    public async Task GarbageIsAProtocolError()
    {
        var (client, server) = DuplexStream.Create();
        await server.WriteAsync("SSH-2.0-x\r\n\0\0\0\x0c\x0a garbage, garbage, garbage"u8.ToArray());
        var error = await Assert.ThrowsAsync<SshException>(
            () => SshClient.ConnectAsync(client, ClientFixture.Options()).WaitAsync(ClientFixture.Limit));
        Assert.Equal(SshError.Protocol, error.Error);
    }
}
