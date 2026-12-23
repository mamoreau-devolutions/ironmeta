using System.Net.Sockets;
using System.Text;
using Devolutions.IronPosh.Proxy;
using Devolutions.IronPosh.Psrp;
using Devolutions.IronPosh.Server;
using Devolutions.IronPosh.WinRm;
using Xunit;

namespace Devolutions.IronPosh.Tests.Server;

/// <summary>What comes late, or is given up halfway.</summary>
public partial class RobustnessTests
{
    private static async Task WriteAsync(Stream stream, params OutOfProcessPacket[] packets)
    {
        await stream.WriteAsync(Encoding.UTF8.GetBytes(string.Concat(packets.Select(p => p.Encode() + "\n"))));
        await stream.FlushAsync();
    }

    /// <summary>Several may ask to stop a pipeline: the user, and whoever disposes of it.</summary>
    [Fact]
    public async Task Giving_up_on_a_stop_leaves_the_answer_to_the_others()
    {
        var (client, server) = DuplexStream.Pair();
        await using (server)
        await using (var transport = new OutOfProcessTransport(client))
        {
            var id = Guid.NewGuid();
            var opening = transport.OpenAsync(Guid.NewGuid(), new byte[1], default);
            await WriteAsync(server, new OutOfProcessPacket(OutOfProcessPacketKind.DataAck, Guid.Empty));
            await opening.WaitAsync(Limit);

            using var cancellation = new CancellationTokenSource();
            var first = transport.SignalAsync(id, cancellation.Token);
            var second = transport.SignalAsync(id, default);
            await cancellation.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first.WaitAsync(Limit));
            await WriteAsync(server, new OutOfProcessPacket(OutOfProcessPacketKind.SignalAck, id));
            await second.WaitAsync(TimeSpan.FromSeconds(5));

            // The next one is a request of its own.
            var third = transport.SignalAsync(id, default);
            await Task.Delay(100);
            Assert.False(third.IsCompleted);
            await WriteAsync(server, new OutOfProcessPacket(OutOfProcessPacketKind.SignalAck, id));
            await third.WaitAsync(Limit);
        }
    }

    private sealed class RudeHost : PsHost
    {
        public TaskCompletionSource Asked { get; } = new();

        public override async ValueTask<string> ReadLineAsync(CancellationToken cancellationToken)
        {
            Asked.TrySetResult();
            await Task.Delay(Timeout.Infinite, cancellationToken).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            throw new InvalidOperationException("the window is closed");
        }
    }

    [Fact]
    public async Task Host_that_fails_when_it_is_canceled_does_not_matter()
    {
        var host = new RudeHost();
        var isStopped = new TaskCompletionSource();
        await using var pool = await RunspacePool.OpenAsync(
            new SimulatedPowerShell(async (pipeline, _) =>
            {
                try
                {
                    await pipeline.CallHostAsync(PsHostMethod.ReadLine);
                }
                finally
                {
                    isStopped.TrySetResult();
                }
            }),
            new() { Host = host });
        var running = await pool.StartAsync("x");
        await host.Asked.Task.WaitAsync(Limit);
        await running.DisposeAsync().AsTask().WaitAsync(Limit);
        await isStopped.Task.WaitAsync(Limit);
    }

    /// <summary>
    /// Ending something may take a new connection, and what an application gives for that may throw anything.
    /// </summary>
    [Fact]
    public async Task Disposing_goes_on_after_any_error()
    {
        var isBroken = false;
        Task Break() => isBroken ? throw new ArithmeticException("not a transport's") : Task.CompletedTask;
        var shell = new SimulatedPowerShell(Exercise.RunAsync);
        var pool = await RunspacePool.OpenAsync(new Hooked(shell) { OnSignal = Break, OnClose = Break });
        var running = await pool.StartAsync(Exercise.Command("sleep"));
        isBroken = true;
        await running.DisposeAsync().AsTask().WaitAsync(Limit);
        Assert.True(running.Completion.IsCompleted);
        await pool.DisposeAsync().AsTask().WaitAsync(Limit);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => shell.SendAsync(Guid.Empty, PsrpStream.Default, default, default));
    }

    /// <summary>A session may open connections at any time, and what refuses one is not an <see cref="IOException"/>.</summary>
    [Fact]
    public async Task Refused_connection_is_a_lost_session()
    {
        var isDown = false;
        var ended = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        static Exception Refused() => new SocketException((int)SocketError.ConnectionRefused);
        await using var pool = await RunspacePool.OpenAsync(new Hooked(new SimulatedPowerShell(Exercise.RunAsync))
        {
            OnCreate = () => isDown ? throw Refused() : Task.CompletedTask,
            OnSend = async id =>
            {
                if (id != Guid.Empty)
                {
                    await ended.Task;
                    throw Refused();
                }
            },
        });

        // Input that nobody needs any more is not missed.
        await using var running = await pool.StartAsync(Exercise.Command("echo", 1), hasInput: true);
        var completing = running.CompleteInputAsync();
        await running.Completion.WaitAsync(Limit);
        ended.SetResult();
        await completing.WaitAsync(Limit);

        isDown = true;
        var lost = await Assert.ThrowsAsync<RunspacePoolException>(() => pool.StartAsync(Exercise.Command("echo", 1)));
        Assert.IsType<SocketException>(lost.InnerException);
    }

    /// <summary>The script would wait for ever.</summary>
    [Fact]
    public async Task Answer_that_the_server_refuses_ends_the_pipeline()
    {
        var isLost = false;
        await using var pool = await RunspacePool.OpenAsync(
            new Hooked(new SimulatedPowerShell(Exercise.RunAsync))
            {
                OnSend = id => isLost && id != Guid.Empty ? throw new RunspacePoolException("not now") : Task.CompletedTask,
            },
            new() { Host = new Exercise.Host() });
        isLost = true;
        await using var running = await pool.StartAsync(Exercise.Command("ask"));
        var e = await Assert.ThrowsAsync<RunspacePoolException>(() => running.Completion.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.Equal("not now", e.Message);
        isLost = false;
        await running.DisposeAsync();
        Assert.Equal(1, (await pool.InvokeAsync(Exercise.Command("echo", 1))).Output[0].AsInt32());
    }

    [Fact]
    public async Task End_of_the_input_that_was_not_sent_may_be_sent_again()
    {
        await using var pool = await RunspacePool.OpenAsync(new SimulatedPowerShell(Exercise.RunAsync));
        await using var running = await pool.StartAsync(Exercise.Command("sum"), hasInput: true);
        await running.WriteInputAsync(3);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => running.CompleteInputAsync(new CancellationToken(canceled: true)));
        await running.CompleteInputAsync();
        await running.Completion.WaitAsync(Limit);
        await Assert.ThrowsAsync<InvalidOperationException>(() => running.CompleteInputAsync());
    }

    /// <summary>The server says that the session is closed before it is, and that is not why it ended.</summary>
    [Fact]
    public async Task Pipelines_learn_that_the_client_closed_the_session()
    {
        await using var pool = await RunspacePool.OpenAsync(
            new Hooked(new SimulatedPowerShell((_, _) => Task.CompletedTask)) { OnClosed = () => Task.Delay(200) });
        await pool.CloseAsync();
        await pool.Closed.WaitAsync(Limit);
        var e = await Assert.ThrowsAsync<RunspacePoolException>(() => pool.StartAsync("x"));
        Assert.Equal("the session is closed", e.Message);
    }

    [Fact]
    public async Task Pipeline_that_was_canceled_before_it_was_sent_does_not_run()
    {
        var started = 0;
        await using var server = new TestShellServer(() => new SimulatedPowerShell((_, _) =>
        {
            Interlocked.Increment(ref started);
            return Task.CompletedTask;
        }));
        await using var transport = new WinRmShellTransport(server.Options());
        var (poolId, id) = (Guid.NewGuid(), Guid.NewGuid());
        await transport.OpenAsync(poolId, Opening(poolId), default);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => transport.CreatePipelineAsync(id, Creation(poolId, id, "a"), new CancellationToken(canceled: true)));
        await Task.Delay(500);
        Assert.Equal(0, Volatile.Read(ref started));
        await transport.CreatePipelineAsync(id, Creation(poolId, id, "a"), default);
        await UntilAsync(() => Volatile.Read(ref started) == 1, "started");
    }

    /// <summary>A session behind a server whose only pipeline fails after half a message, or after its end.</summary>
    private sealed class HalfMessage(bool isWhole) : IPsrpTransport
    {
        private readonly SimulatedPowerShell _inner = new((_, _) => Task.CompletedTask);
        private readonly TaskCompletionSource<Guid> _created = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private Guid _poolId;
        private int _count;

        public int MaxFragmentSize => _inner.MaxFragmentSize;

        public bool ExpectsSessionData { get; set; }

        public Task OpenAsync(Guid poolId, ReadOnlyMemory<byte> block, CancellationToken cancellationToken)
        {
            _poolId = poolId;
            return _inner.OpenAsync(poolId, block, cancellationToken);
        }

        public Task SendAsync(Guid pipelineId, PsrpStream stream, ReadOnlyMemory<byte> block, CancellationToken cancellationToken) =>
            pipelineId == Guid.Empty ? _inner.SendAsync(pipelineId, stream, block, cancellationToken) : Task.CompletedTask;

        public Task CreatePipelineAsync(Guid pipelineId, ReadOnlyMemory<byte> block, CancellationToken cancellationToken)
        {
            _created.TrySetResult(pipelineId);
            return Task.CompletedTask;
        }

        public Task SignalAsync(Guid pipelineId, CancellationToken cancellationToken) => Task.CompletedTask;

        public Task ClosePipelineAsync(Guid pipelineId, CancellationToken cancellationToken) => Task.CompletedTask;

        public Task CloseAsync(CancellationToken cancellationToken) => _inner.CloseAsync(cancellationToken);

        public async ValueTask<PsrpBlock?> ReceiveAsync(CancellationToken cancellationToken)
        {
            // What the session says when it is opened.
            if (_count < 3)
            {
                _count++;
                return await _inner.ReceiveAsync(cancellationToken);
            }

            var id = await _created.Task.WaitAsync(cancellationToken);
            switch (_count++)
            {
                case 3:
                    var message = isWhole
                        ? PsrpMessage.Create(
                            PsrpDestination.Client, PsrpMessageType.PipelineState, _poolId, id,
                            new PipelineStateMessage(PsPipelineState.Completed).ToValue())
                        : PsrpMessage.Create(PsrpDestination.Client, PsrpMessageType.PipelineOutput, _poolId, id, new string('x', 100));
                    return new PsrpBlock(id, new Fragmenter(isWhole ? 10_000 : 100).Fragment(message)[0]);
                case 4:
                    return new PsrpBlock(id, default) { Failure = new RunspacePoolException("the server is full") };
                default:
                    return await _inner.ReceiveAsync(cancellationToken);
            }
        }

        public ValueTask DisposeAsync() => _inner.DisposeAsync();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Client_learns_why_a_pipeline_behind_the_server_failed(bool isWinRm)
    {
        await using var shell = new HalfMessage(isWhole: false);
        await CheckAsync(shell, isWinRm, async (pool, running) =>
        {
            var e = await Assert.ThrowsAsync<PipelineFailedException>(() => running.Completion.WaitAsync(Limit));
            Assert.Equal("the server is full", e.Message);
            Assert.Equal(PsErrorCategory.ConnectionError, e.ErrorRecord!.Category);
            Assert.True(pool.IsOpen);
        });
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Failure_after_the_end_of_a_pipeline_does_not_matter(bool isWinRm)
    {
        await using var shell = new HalfMessage(isWhole: true);
        await CheckAsync(shell, isWinRm, async (pool, running) =>
        {
            await running.Completion.WaitAsync(Limit);
            await Task.Delay(200);
            Assert.True(pool.IsOpen);
        });
    }

    private static async Task CheckAsync(IPsrpTransport shell, bool isWinRm, Func<RunspacePool, RunningPipeline, Task> check)
    {
        await using var server = new TestShellServer(() => shell);
        var (client, other) = DuplexStream.Pair();
        await using (other)
        {
            var serving = isWinRm ? Task.CompletedTask : OutOfProcessServer.RunAsync(other, shell);
            await using (var pool = await RunspacePool.OpenAsync(
                isWinRm ? new WinRmShellTransport(server.Options()) : new OutOfProcessTransport(client)))
            {
                await using var running = await pool.StartAsync("x");
                await check(pool, running);
            }

            await serving.WaitAsync(Limit).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }

    /// <summary>The signal may come before the server has the whole message that creates the pipeline.</summary>
    [Fact]
    public async Task Filter_stops_a_pipeline_that_has_not_come_whole()
    {
        var started = 0;
        await using var filter = new FilteredTransport(
            new SimulatedPowerShell((_, _) =>
            {
                Interlocked.Increment(ref started);
                return Task.CompletedTask;
            }),
            new AllowAll());
        var (poolId, id) = (Guid.NewGuid(), Guid.NewGuid());
        await filter.OpenAsync(poolId, Opening(poolId), default);
        var blocks = new Fragmenter(1000).Fragment(PsrpMessage.Create(
            PsrpDestination.Server, PsrpMessageType.CreatePipeline, poolId, id, new CreatePipeline([[new PsCommand("a")]]).ToValue()));
        await filter.CreatePipelineAsync(id, blocks[0], default);
        await filter.SignalAsync(id, default);
        foreach (var block in blocks.Skip(1))
        {
            await filter.SendAsync(id, PsrpStream.Default, block, default);
        }

        Assert.Equal(PsPipelineState.Stopped, (await OutputAsync(filter, id)).State.State);
        await Task.Delay(50);
        Assert.Equal(0, Volatile.Read(ref started));
    }

    [Fact]
    public async Task Stream_server_stops_a_pipeline_that_has_not_come()
    {
        var started = 0;
        await using var shell = new SimulatedPowerShell((_, _) =>
        {
            Interlocked.Increment(ref started);
            return Task.CompletedTask;
        });
        var (client, server) = DuplexStream.Pair();
        await using (client)
        await using (server)
        {
            var serving = OutOfProcessServer.RunAsync(server, shell);
            var (poolId, id) = (Guid.NewGuid(), Guid.NewGuid());
            await WriteAsync(
                client,
                new OutOfProcessPacket(OutOfProcessPacketKind.Data, Guid.Empty, PsrpStream.Default, Opening(poolId)),
                new OutOfProcessPacket(OutOfProcessPacketKind.Command, id),
                new OutOfProcessPacket(OutOfProcessPacketKind.Signal, id),
                new OutOfProcessPacket(OutOfProcessPacketKind.Data, id, PsrpStream.Default, Creation(poolId, id, "a")));
            var reader = new LineReader(client);
            var messages = new Defragmenter();
            using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            PipelineStateMessage? state = null;
            while (state is null)
            {
                var packet = OutOfProcessPacket.Decode((await reader.ReadLineAsync(limit.Token))!);
                if (packet.Kind == OutOfProcessPacketKind.Data && packet.Id == id)
                {
                    state = messages.Add(packet.Data).Select(m => PipelineStateMessage.Read(m.ReadValue())).LastOrDefault();
                }
            }

            Assert.Equal(PsPipelineState.Stopped, state.State);
            await Task.Delay(50);
            Assert.Equal(0, Volatile.Read(ref started));
            await WriteAsync(client, new OutOfProcessPacket(OutOfProcessPacketKind.Close, Guid.Empty));
            await serving.WaitAsync(Limit);
        }
    }

    /// <summary>
    /// An object may be in a message many times, and the text of a command too: written again, a small message could be a
    /// huge one.
    /// </summary>
    [Fact]
    public async Task Filter_does_not_make_large_messages_of_small_ones()
    {
        var received = 0L;
        await using var filter = new FilteredTransport(
            new Hooked(new SimulatedPowerShell((_, _) => Task.CompletedTask))
            {
                OnSend = _ =>
                {
                    received++;
                    return Task.CompletedTask;
                },
            },
            new AllowAll());
        var (poolId, id) = (Guid.NewGuid(), Guid.NewGuid());
        await filter.OpenAsync(poolId, Opening(poolId), default);
        var command = PsObject.Create(("Cmd", new string('x', 1 << 20)), ("IsScript", false));
        var value = PsObject.Create(
            ("PowerShell", PsObject.Create(("Cmds", PsCollection.ArrayList(Enumerable.Repeat((PsValue)command, 100))))));
        var blocks = new Fragmenter(2 << 20).Fragment(
            PsrpMessage.Create(PsrpDestination.Server, PsrpMessageType.CreatePipeline, poolId, id, value));
        await Assert.ThrowsAsync<PsrpException>(() => filter.CreatePipelineAsync(id, Assert.Single(blocks), default));
        Assert.Equal(0, received);
    }
}
