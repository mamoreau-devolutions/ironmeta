using System.Text;
using Devolutions.IronPosh.Proxy;
using Devolutions.IronPosh.Psrp;
using Devolutions.IronPosh.Server;
using Devolutions.IronPosh.WinRm;
using Devolutions.IronWmi.WsMan;
using Xunit;

namespace Devolutions.IronPosh.Tests.Server;

/// <summary>What a peer could make the other side hold, or wait for, without end.</summary>
public partial class RobustnessTests
{
    private static IReadOnlyList<byte[]> Large(Guid poolId, Guid pipelineId, int size, PsrpMessageType type = PsrpMessageType.PipelineInput) =>
        new Fragmenter(size).Fragment(
            PsrpMessage.Create(PsrpDestination.Server, type, poolId, pipelineId, new string('x', size)));

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Messages_that_never_end_are_limited_for_all_pipelines(bool isFiltered)
    {
        const int Size = 10 << 20, Count = 20;
        var poolId = Guid.NewGuid();
        await using IPsrpTransport transport = isFiltered
            ? new FilteredTransport(new SimulatedPowerShell(Exercise.RunAsync), new AllowAll())
            : new SimulatedPowerShell(Exercise.RunAsync);
        await transport.OpenAsync(poolId, Opening(poolId), default);
        var first = Large(poolId, Guid.NewGuid(), Size)[0];
        var ids = Enumerable.Range(0, Count).Select(_ => Guid.NewGuid()).ToArray();
        var started = 0;
        await Assert.ThrowsAsync<PsrpException>(async () =>
        {
            for (; started < Count; started++)
            {
                await transport.CreatePipelineAsync(ids[started], first, default);
            }
        });
        Assert.InRange(started, 10, 14);

        // What was closed does not count any more.
        foreach (var id in ids[..(started + 1)])
        {
            await transport.ClosePipelineAsync(id, default);
        }

        for (var i = 0; i < 10; i++)
        {
            await transport.CreatePipelineAsync(Guid.NewGuid(), first, default);
        }
    }

    private sealed class Expecting : IPsrpTransport
    {
        public int MaxFragmentSize => 1000;

        public bool ExpectsSessionData { get; set; }

        public Task OpenAsync(Guid poolId, ReadOnlyMemory<byte> block, CancellationToken cancellationToken) => throw new NotSupportedException();

        public Task SendAsync(Guid pipelineId, PsrpStream stream, ReadOnlyMemory<byte> block, CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public Task CreatePipelineAsync(Guid pipelineId, ReadOnlyMemory<byte> block, CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public Task SignalAsync(Guid pipelineId, CancellationToken cancellationToken) => throw new NotSupportedException();

        public Task ClosePipelineAsync(Guid pipelineId, CancellationToken cancellationToken) => throw new NotSupportedException();

        public Task CloseAsync(CancellationToken cancellationToken) => throw new NotSupportedException();

        public ValueTask<PsrpBlock?> ReceiveAsync(CancellationToken cancellationToken) => throw new NotSupportedException();

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    /// <summary>A server that passes messages on counts them, and does not have to hold them for it.</summary>
    [Fact]
    public async Task Counting_messages_does_not_hold_them()
    {
        await using var transport = new Expecting();
        var answers = new SessionAnswers(transport);
        var poolId = Guid.NewGuid();
        var question = PsrpMessage.Create(
            PsrpDestination.Server, PsrpMessageType.PublicKey, poolId, Guid.Empty, new string('x', 20 << 20));
        var blocks = new Fragmenter(1 << 20).Fragment(question);
        var before = GC.GetAllocatedBytesForCurrentThread();
        foreach (var block in blocks.SkipLast(1))
        {
            answers.Sending(block);
            Assert.False(transport.ExpectsSessionData);
        }

        answers.Sending(blocks[^1]);
        Assert.InRange(GC.GetAllocatedBytesForCurrentThread() - before, 0, 1 << 20);
        Assert.True(transport.ExpectsSessionData);

        foreach (var block in new Fragmenter(100).Fragment(PsrpMessage.Create(
            PsrpDestination.Client, PsrpMessageType.EncryptedSessionKey, poolId, Guid.Empty, new string('x', 200))))
        {
            Assert.True(transport.ExpectsSessionData);
            answers.Received(block);
        }

        Assert.False(transport.ExpectsSessionData);
        answers.Received(new byte[5]);
        Assert.True(transport.ExpectsSessionData);
    }

    /// <summary>A few megabytes would become gigabytes.</summary>
    [Fact]
    public async Task Filter_refuses_commands_of_very_many_elements()
    {
        await using var filter = new FilteredTransport(new SimulatedPowerShell(Exercise.RunAsync), new AllowAll());
        var (poolId, id) = (Guid.NewGuid(), Guid.NewGuid());
        await filter.OpenAsync(poolId, Opening(poolId), default);
        var message = new PsrpMessage(
            PsrpDestination.Server, PsrpMessageType.CreatePipeline, poolId, id,
            Encoding.UTF8.GetBytes("<Obj><LST>" + string.Concat(Enumerable.Repeat("<S/>", 1_100_000)) + "</LST></Obj>"));
        var e = await Assert.ThrowsAsync<PsrpException>(
            () => filter.CreatePipelineAsync(id, Assert.Single(new Fragmenter(10 << 20).Fragment(message)), default));
        Assert.Contains("elements", e.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Closed_pipelines_do_not_wait_for_a_runspace()
    {
        await using var transport = new SimulatedPowerShell(Exercise.RunAsync);
        var poolId = Guid.NewGuid();
        await transport.OpenAsync(poolId, Opening(poolId), default);
        var running = Guid.NewGuid();
        await transport.CreatePipelineAsync(running, Creation(poolId, running, "sleep"), default);
        for (var i = 0; i < 5; i++)
        {
            var id = Guid.NewGuid();
            await transport.CreatePipelineAsync(id, Creation(poolId, id, "sleep"), default);
            Assert.Equal(1, transport.WaitingCount);
            await transport.ClosePipelineAsync(id, default);
            Assert.Equal(0, transport.WaitingCount);
        }

        // Nor can a client put one there several times.
        await Assert.ThrowsAsync<PsrpException>(
            () => transport.SendAsync(running, PsrpStream.Default, Creation(poolId, running, "sleep"), default));
        Assert.Equal(0, transport.WaitingCount);
    }

    [Fact]
    public async Task Client_waits_when_nobody_reads_its_input()
    {
        const int Count = 40, Size = 1 << 20;
        var go = new TaskCompletionSource();
        await using var transport = new SimulatedPowerShell(async (pipeline, cancellationToken) =>
        {
            await go.Task.WaitAsync(cancellationToken);
            var count = 0;
            await foreach (var _ in pipeline.ReadInputAsync(cancellationToken))
            {
                count++;
            }

            await pipeline.WriteAsync(count);
        });
        var (poolId, id) = (Guid.NewGuid(), Guid.NewGuid());
        await transport.OpenAsync(poolId, Opening(poolId), default);
        var command = new CreatePipeline([[new PsCommand("a")]]) { NoInput = false };
        await transport.CreatePipelineAsync(id, Fragments(poolId, id, (PsrpMessageType.CreatePipeline, command.ToValue())), default);
        var sent = 0;
        var sending = Task.Run(async () =>
        {
            for (; sent < Count; sent++)
            {
                foreach (var block in Large(poolId, id, Size))
                {
                    await transport.SendAsync(id, PsrpStream.Default, block, default);
                }
            }

            await transport.SendAsync(id, PsrpStream.Default, Assert.Single(new Fragmenter(1000).Fragment(
                PsrpMessage.Create(PsrpDestination.Server, PsrpMessageType.EndOfPipelineInput, poolId, id, null))), default);
        });
        await UntilAsync(() => Volatile.Read(ref sent) >= 15, "input");
        await Task.Delay(500);
        Assert.InRange(Volatile.Read(ref sent), 15, 17);
        go.SetResult();
        await sending.WaitAsync(Limit);
        Assert.Equal(Count, (await OutputAsync(transport, id)).Value!.AsInt32());
    }

    [Fact]
    public async Task Client_waits_when_it_does_not_take_its_answers()
    {
        const int Count = 1000;
        await using var transport = new SimulatedPowerShell(Exercise.RunAsync);
        var poolId = Guid.NewGuid();
        await transport.OpenAsync(poolId, Opening(poolId), default);
        var sent = 0;
        var sending = Task.Run(async () =>
        {
            for (; sent < Count; sent++)
            {
                await transport.SendAsync(Guid.Empty, PsrpStream.Default, Fragments(
                    poolId, Guid.Empty, (PsrpMessageType.GetAvailableRunspaces, new RunspacePoolRequest(sent).ToValue())), default);
            }
        });
        await UntilAsync(() => Volatile.Read(ref sent) > 200, "requests");
        await Task.Delay(300);
        Assert.InRange(Volatile.Read(ref sent), 200, 300);
        using var limit = new CancellationTokenSource(Limit);
        for (var i = 0; i < Count; i++)
        {
            Assert.NotNull(await transport.ReceiveAsync(limit.Token));
        }

        await sending.WaitAsync(Limit);
    }

    /// <summary>Each request lets the shell go on past the limit, and there may be any number of them.</summary>
    [Fact]
    public async Task Client_that_only_sends_does_not_fill_the_memory()
    {
        const int Max = 200_000;
        var transport = new Hooked(new SimulatedPowerShell(async (pipeline, token) =>
        {
            while (!token.IsCancellationRequested)
            {
                await pipeline.WriteAsync(new string('x', 20_000));
            }
        }))
        {
            OnSend = _ => Task.Delay(100),
        };
        await using var service = new WinRmShellService(() => transport, new() { MaxWaitingOutput = Max });
        await using var shell = new ServerShell("1", "alice", transport, service);
        var (poolId, id) = (Guid.NewGuid(), Guid.NewGuid());
        await shell.OpenAsync(poolId, Opening(poolId), default);
        await shell.CreateCommandAsync(id, Creation(poolId, id, "a"), default);
        var refused = 0;
        for (var i = 0; i < 10; i++)
        {
            try
            {
                await SendAsync();
            }
            catch (WsManFaultException e) when (e.Fault.Subcode == "w:QuotaLimit")
            {
                refused++;
            }
        }

        Assert.InRange(refused, 1, 9);
        Assert.InRange(Interlocked.Read(ref transport.Received), Max, (Max * 4) + 100_000);

        // It may go on when it has taken some.
        while (Interlocked.Read(ref transport.Received) < Max * 8)
        {
            await shell.ReceiveAsync(id, Limit, long.MaxValue, default);
        }

        for (var i = 0; i < 3; i++)
        {
            await shell.ReceiveAsync(id, Limit, long.MaxValue, default);
        }

        await SendAsync();
        await shell.CloseAsync(Limit, default).WaitAsync(Limit);

        Task SendAsync() => shell.SendAsync(
            id, PsrpStream.Default, Fragments(poolId, id, (PsrpMessageType.PipelineInput, 1)), default).WaitAsync(Limit);
    }

    /// <summary>PowerShell does not close a session in which something runs that cannot be stopped.</summary>
    [Fact]
    public async Task Shell_that_does_not_close_is_ended()
    {
        var isDisposed = new TaskCompletionSource();
        var never = new TaskCompletionSource();
        await using var server = new TestShellServer(() => new Hooked(new SimulatedPowerShell(async (_, token) =>
        {
            await Task.Delay(Timeout.Infinite, token).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            isDisposed.TrySetResult();
        }))
        {
            OnClose = () => never.Task,
        });
        var options = server.Options() with { OperationTimeout = TimeSpan.FromSeconds(1) };
        await using var pool = await RunspacePool.OpenAsync(new WinRmShellTransport(options));
        await using var running = await pool.StartAsync(Exercise.Command("sleep"));
        await pool.CloseAsync().WaitAsync(TimeSpan.FromSeconds(15));
        await isDisposed.Task.WaitAsync(Limit);
        Assert.Equal(0, ((WinRmShellService)server.Service).ShellCount);
    }

    /// <summary>
    /// On another connection a client can end or stop a pipeline just before the server behind is told of it, which then
    /// does not know what to end.
    /// </summary>
    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task Pipeline_that_ends_before_it_is_created_does_not_run_on(bool isFiltered, bool isEnd)
    {
        var (started, ended) = (0, 0);
        var (poolId, id) = (Guid.NewGuid(), Guid.NewGuid());
        Func<Task> end = () => Task.CompletedTask;
        var server = new Hooked(new SimulatedPowerShell(async (_, token) =>
        {
            Interlocked.Increment(ref started);
            await Task.Delay(Timeout.Infinite, token).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            Interlocked.Increment(ref ended);
        }))
        {
            OnCreate = () => end(),
        };
        if (isFiltered)
        {
            await using var filter = new FilteredTransport(server, new AllowAll());
            end = () => isEnd ? filter.ClosePipelineAsync(id, default) : filter.SignalAsync(id, default);
            await filter.OpenAsync(poolId, Opening(poolId), default);
            await filter.CreatePipelineAsync(id, Creation(poolId, id, "a"), default);
            await HasEndedAsync();
        }
        else
        {
            await using var service = new WinRmShellService(() => server);
            await using var shell = new ServerShell("1", "alice", server, service);
            end = () => shell.SignalAsync(id, isEnd, Limit, default);
            await shell.OpenAsync(poolId, Opening(poolId), default);
            await shell.CreateCommandAsync(id, Creation(poolId, id, "a"), default);
            await HasEndedAsync();
        }

        // It may be ended before it runs, or while it does.
        async Task HasEndedAsync()
        {
            await Task.Delay(500);
            await UntilAsync(() => Volatile.Read(ref started) == Volatile.Read(ref ended), "ended");
        }
    }

    /// <summary>
    /// A client puts small messages together. A request to the server for each could take longer than the client waits.
    /// </summary>
    [Fact]
    public async Task Filter_sends_small_messages_together()
    {
        var sent = 0;
        await using var filter = new FilteredTransport(
            new Hooked(new SimulatedPowerShell(Exercise.RunAsync))
            {
                OnSend = id =>
                {
                    sent += id == Guid.Empty ? 0 : 1;
                    return Task.CompletedTask;
                },
            },
            new AllowAll());
        var (poolId, id) = (Guid.NewGuid(), Guid.NewGuid());
        await filter.OpenAsync(poolId, Opening(poolId), default);
        var command = new CreatePipeline([[new PsCommand("sum")]]) { NoInput = false };
        await filter.CreatePipelineAsync(id, Fragments(poolId, id, (PsrpMessageType.CreatePipeline, command.ToValue())), default);
        var input = Enumerable.Repeat(PsrpMessage.Create(PsrpDestination.Server, PsrpMessageType.PipelineInput, poolId, id, 1), 200)
            .Append(PsrpMessage.Create(PsrpDestination.Server, PsrpMessageType.EndOfPipelineInput, poolId, id, null));
        await filter.SendAsync(id, PsrpStream.Default, Assert.Single(new Fragmenter(32_000).Fragment([.. input])), default);
        Assert.Equal(1, sent);
        Assert.Equal(200, (await OutputAsync(filter, id)).Value!.AsInt32());
    }
}
