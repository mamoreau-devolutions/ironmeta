using System.Diagnostics;
using Devolutions.IronPosh.Proxy;
using Devolutions.IronPosh.Psrp;
using Devolutions.IronPosh.Server;
using Devolutions.IronPosh.WinRm;
using Xunit;

namespace Devolutions.IronPosh.Tests.Server;

/// <summary>What must not go wrong when calls are canceled, connections break, or the other side does not behave.</summary>
public partial class RobustnessTests
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(20);

    /// <summary>Does something before some calls go on to a transport.</summary>
    private sealed class Hooked(IPsrpTransport inner) : IPsrpTransport
    {
        public Func<Task> OnCreate { get; init; } = () => Task.CompletedTask;

        public Func<Guid, Task> OnSend { get; init; } = _ => Task.CompletedTask;

        public Func<Task> OnSignal { get; init; } = () => Task.CompletedTask;

        public Func<Task> OnClose { get; init; } = () => Task.CompletedTask;

        public Func<Task> OnClosed { get; init; } = () => Task.CompletedTask;

        public long Received;

        public int MaxFragmentSize => inner.MaxFragmentSize;

        public bool ExpectsSessionData { get; set; }

        public Task OpenAsync(Guid poolId, ReadOnlyMemory<byte> block, CancellationToken cancellationToken) =>
            inner.OpenAsync(poolId, block, cancellationToken);

        public async Task SendAsync(Guid pipelineId, PsrpStream stream, ReadOnlyMemory<byte> block, CancellationToken cancellationToken)
        {
            await OnSend(pipelineId).WaitAsync(cancellationToken);
            await inner.SendAsync(pipelineId, stream, block, cancellationToken);
        }

        public async Task CreatePipelineAsync(Guid pipelineId, ReadOnlyMemory<byte> block, CancellationToken cancellationToken)
        {
            await OnCreate().WaitAsync(cancellationToken);
            await inner.CreatePipelineAsync(pipelineId, block, cancellationToken);
        }

        public async Task SignalAsync(Guid pipelineId, CancellationToken cancellationToken)
        {
            await OnSignal().WaitAsync(cancellationToken);
            await inner.SignalAsync(pipelineId, cancellationToken);
        }

        public Task ClosePipelineAsync(Guid pipelineId, CancellationToken cancellationToken) =>
            inner.ClosePipelineAsync(pipelineId, cancellationToken);

        public async Task CloseAsync(CancellationToken cancellationToken)
        {
            await OnClose().WaitAsync(cancellationToken);
            await inner.CloseAsync(cancellationToken);
            await OnClosed().WaitAsync(cancellationToken);
        }

        public async ValueTask<PsrpBlock?> ReceiveAsync(CancellationToken cancellationToken)
        {
            var block = await inner.ReceiveAsync(cancellationToken);
            Interlocked.Add(ref Received, block?.Data.Length ?? 0);
            return block;
        }

        public ValueTask DisposeAsync() => inner.DisposeAsync();
    }

    private static async Task UntilAsync(Func<bool> condition, string what)
    {
        for (var watch = Stopwatch.StartNew(); !condition(); await Task.Delay(20))
        {
            Assert.True(watch.Elapsed < TimeSpan.FromSeconds(12), $"never: {what}");
        }
    }

    #region Client

    private sealed class Console(List<string> lines) : PsHost
    {
        public override void Write(string text, ConsoleColor? foreground, ConsoleColor? background) => lines.Add(text.Trim());

        public override async ValueTask<string> ReadLineAsync(CancellationToken cancellationToken)
        {
            await Task.Delay(50, cancellationToken);
            lines.Add("asked");
            return "an answer";
        }
    }

    /// <summary>However slowly the records are read, what a console shows is in the order in which the script wrote it.</summary>
    [Fact]
    public async Task Host_is_called_in_order()
    {
        var lines = new List<string>();
        await using var pool = await RunspacePool.OpenAsync(
            new SimulatedPowerShell(async (pipeline, _) =>
            {
                for (var i = 0; i < 20; i++)
                {
                    await pipeline.WriteAsync($"output {i}");
                    await pipeline.CallHostAsync(PsHostMethod.WriteLine2, $"host {i}");
                }

                await pipeline.WriteAsync(await pipeline.CallHostAsync(PsHostMethod.ReadLine) ?? PsValue.Null);
                await pipeline.CallHostAsync(PsHostMethod.WriteLine2, "last");
            }),
            new() { Host = new Console(lines), CallHostInOrder = true });
        await using (var running = await pool.StartAsync("x"))
        {
            await foreach (var record in running.ReadAllAsync().WithCancellation(new CancellationTokenSource(Limit).Token))
            {
                await Task.Delay(5);
                lines.Add(((OutputRecord)record).Value.ToString()!);
            }
        }

        Assert.Equal([.. Enumerable.Range(0, 20).SelectMany(i => new[] { $"output {i}", $"host {i}" }), "asked", "an answer", "last"], lines);

        // Nobody reads this one, and so nobody is asked: it still ends.
        await using (var running = await pool.StartAsync("x"))
        {
            await Task.Delay(100);
            await running.StopAsync().WaitAsync(Limit);
        }

        Assert.Equal("last", lines[^1]);
    }

    /// <summary>
    /// Windows answers a request to stop when the pipeline has ended, which may wait until its output has been read: with a
    /// single connection there must be time for both.
    /// </summary>
    [Theory]
    [InlineData(1)]
    [InlineData(3)]
    public async Task Output_is_read_while_a_pipeline_stops(int connections)
    {
        var stopping = new TaskCompletionSource();
        var read = new TaskCompletionSource();
        await using var server = new TestShellServer(() => new Hooked(new SimulatedPowerShell(async (pipeline, cancellationToken) =>
        {
            await pipeline.WriteAsync("before");
            await stopping.Task;
            await pipeline.WriteAsync("while");
            await Task.Delay(Timeout.Infinite, cancellationToken);
        }))
        {
            OnSignal = () =>
            {
                stopping.TrySetResult();
                return read.Task;
            },
        });
        await using var pool = await RunspacePool.OpenAsync(new WinRmShellTransport(server.Options(connections)));
        await using var running = await pool.StartAsync("x");
        await using var records = running.ReadAllAsync().GetAsyncEnumerator();
        Assert.True(await records.MoveNextAsync().AsTask().WaitAsync(Limit));
        var stop = running.StopAsync();
        var next = records.MoveNextAsync().AsTask();
        try
        {
            Assert.True(await next.WaitAsync(Limit));
            Assert.Equal("while", ((OutputRecord)records.Current).Value.AsString());
            Assert.False(stop.IsCompleted);
        }
        finally
        {
            read.SetResult();
            await stop.WaitAsync(Limit);
            await next;
        }

        Assert.Equal(PsPipelineState.Stopped, running.State);
    }

    [Fact]
    public async Task Input_without_end_ends_with_the_pipeline()
    {
        await using var pool = await RunspacePool.OpenAsync(new SimulatedPowerShell(async (pipeline, _) =>
        {
            await foreach (var value in pipeline.ReadInputAsync(CancellationToken.None))
            {
                await pipeline.WriteAsync(value);
                return;
            }
        }));
        using var stop = new CancellationTokenSource();
        try
        {
            var result = await Task.Run(() => pool.InvokeAsync(Exercise.Command("first"), Endless(stop.Token))).WaitAsync(Limit);
            Assert.Equal(1, Assert.Single(result.Output).AsInt32());
        }
        finally
        {
            await stop.CancelAsync();
        }

        static IEnumerable<object?> Endless(CancellationToken stop)
        {
            while (!stop.IsCancellationRequested)
            {
                yield return 1;
            }
        }
    }

    [Fact]
    public async Task Input_that_is_canceled_elsewhere_fails_the_pipeline()
    {
        await using var pool = await RunspacePool.OpenAsync(new SimulatedPowerShell(Exercise.RunAsync));
        await Assert.ThrowsAsync<OperationCanceledException>(() => pool.InvokeAsync(Exercise.Command("sum"), Input()).WaitAsync(Limit));
        Assert.Equal(5, (await pool.InvokeAsync(Exercise.Command("echo", 5))).Output[0].AsInt32());

        static IEnumerable<object?> Input()
        {
            yield return 1;
            throw new OperationCanceledException("another token");
        }
    }

    /// <summary>The key of the session is exchanged once, for all who need it.</summary>
    [Fact]
    public async Task Canceling_the_first_secret_leaves_the_key_to_the_others()
    {
        var held = new TaskCompletionSource();
        var isHeld = false;
        await using var pool = await RunspacePool.OpenAsync(new Hooked(new SimulatedPowerShell(Exercise.RunAsync))
        {
            OnSend = id => id == Guid.Empty && isHeld ? held.Task : Task.CompletedTask,
        });
        isHeld = true;
        using var cancellation = new CancellationTokenSource();
        var first = pool.InvokeAsync(Exercise.Command("echo", PsSecureString.From("one")), cancellationToken: cancellation.Token);
        var second = pool.InvokeAsync(Exercise.Command("echo", PsSecureString.From("two")));
        await Task.Delay(300);
        await cancellation.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first);
        held.SetResult();
        Assert.Equal("two", ((PsSecureString)(await second.WaitAsync(Limit)).Output[0]).Reveal());
        var third = await pool.InvokeAsync(Exercise.Command("echo", PsSecureString.From("three"))).WaitAsync(Limit);
        Assert.Equal("three", ((PsSecureString)third.Output[0]).Reveal());
        Assert.True(pool.IsOpen);
    }

    private sealed class BadHost : PsHost
    {
        public override ValueTask<PsValue?> InvokeAsync(PsHostCall call, CancellationToken cancellationToken) =>
            new(PsSecureString.FromCipherText([1, 2, 3]));
    }

    [Fact]
    public async Task Answer_that_cannot_be_sent_is_an_error_for_the_script()
    {
        await using var pool = await RunspacePool.OpenAsync(
            new SimulatedPowerShell(async (pipeline, _) => await pipeline.CallHostAsync(PsHostMethod.ReadLine)), new() { Host = new BadHost() });
        await using var running = await pool.StartAsync(Exercise.Command("ask"));
        var failed = await Assert.ThrowsAsync<PipelineFailedException>(() => running.Completion.WaitAsync(Limit));
        Assert.Equal(nameof(InvalidOperationException), failed.ErrorRecord?.FullyQualifiedErrorId);
    }

    [Fact]
    public async Task Pipeline_that_the_server_does_not_take_is_an_error()
    {
        await using var pool = await RunspacePool.OpenAsync(
            new Hooked(new SimulatedPowerShell(Exercise.RunAsync)) { OnCreate = () => Task.Delay(Timeout.Infinite) },
            new() { OperationTimeout = TimeSpan.FromMilliseconds(300) });
        var late = await Assert.ThrowsAsync<TimeoutException>(() => pool.StartAsync(Exercise.Command("echo", 1)).WaitAsync(Limit));
        Assert.Equal("the server did not take the pipeline in time", late.Message);
        Assert.True(pool.IsOpen);
    }

    [Fact]
    public async Task State_is_final_once_the_pipeline_is_complete()
    {
        await using var pool = await RunspacePool.OpenAsync(
            new SimulatedPowerShell((_, _) => Task.CompletedTask), new() { MaxRunspaces = 8 });
        await Parallel.ForAsync(0, 3000, new ParallelOptions { MaxDegreeOfParallelism = 8 }, async (i, _) =>
        {
            await using var running = await pool.StartAsync(Exercise.Command("nothing"));
            var stopping = i % 2 == 0 ? running.StopAsync(CancellationToken.None) : Task.CompletedTask;
            await running.Completion.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            Assert.True(running.State is PsPipelineState.Completed or PsPipelineState.Stopped, $"{running.State}");
            await stopping;
            Assert.True(running.State is PsPipelineState.Completed or PsPipelineState.Stopped, $"{running.State}");
        });
    }

    [Fact]
    public async Task Everyone_who_closes_waits_until_it_is_closed()
    {
        var closed = new TaskCompletionSource();
        await using var pool = await RunspacePool.OpenAsync(
            new Hooked(new SimulatedPowerShell(Exercise.RunAsync)) { OnClose = () => closed.Task });
        var first = pool.CloseAsync();
        var second = pool.DisposeAsync().AsTask();
        await Task.WhenAny(second, Task.Delay(200));
        Assert.False(second.IsCompleted);
        closed.SetResult();
        await Task.WhenAll(first, second).WaitAsync(Limit);
    }

    #endregion

    #region WinRM

    /// <summary>The server may be creating the shell when the client gives up. It must not stay there.</summary>
    [Theory]
    [InlineData(1)]
    [InlineData(3)]
    public async Task Canceled_opening_leaves_no_shell(int connections)
    {
        var asked = new TaskCompletionSource();
        var go = new TaskCompletionSource();
        await using var service = new WinRmShellService(async (_, _) =>
        {
            asked.TrySetResult();
            await go.Task;
            return new SimulatedPowerShell(Exercise.RunAsync);
        });
        await using var server = new TestShellServer(service);
        using var cancellation = new CancellationTokenSource();
        var opening = RunspacePool.OpenAsync(new WinRmShellTransport(server.Options(connections)), cancellationToken: cancellation.Token);
        await asked.Task.WaitAsync(Limit);
        await cancellation.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => opening.WaitAsync(Limit));
        go.SetResult();
        await Task.Delay(500);
        await UntilAsync(() => service.ShellCount == 0, "no shell");
    }

    [Fact]
    public async Task Session_that_fails_at_the_client_leaves_no_shell()
    {
        await using var service = new WinRmShellService(() => new SimulatedPowerShell(Exercise.RunAsync));
        await using var server = new TestShellServer(service);
        await using (var pool = await RunspacePool.OpenAsync(
            new WinRmShellTransport(server.Options()), new() { MaxMessageSize = 5000 }))
        {
            Assert.Equal(1, service.ShellCount);
            await Assert.ThrowsAsync<RunspacePoolException>(() => pool.InvokeAsync(Exercise.Command("large")).WaitAsync(Limit));
        }

        await UntilAsync(() => service.ShellCount == 0, "no shell");
    }

    /// <summary>On another connection, the end of a pipeline can overtake the request that creates it.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Canceled_pipeline_does_not_run_on(bool isProxied)
    {
        var (started, ended) = (0, 0);
        var asked = new TaskCompletionSource();
        var go = new TaskCompletionSource();
        await using var server = new TestShellServer(() => new Hooked(new SimulatedPowerShell(async (_, token) =>
        {
            Interlocked.Increment(ref started);
            await Task.Delay(Timeout.Infinite, token).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            Interlocked.Increment(ref ended);
        }))
        {
            OnCreate = () =>
            {
                asked.TrySetResult();
                return go.Task;
            },
        });
        await using var proxy = new TestShellServer(
            () => new FilteredTransport(new WinRmShellTransport(server.Options(5)), new AllowAll()));
        await using var pool = await RunspacePool.OpenAsync(new WinRmShellTransport((isProxied ? proxy : server).Options(5)));
        using var cancellation = new CancellationTokenSource();
        var starting = pool.StartAsync(Exercise.Command("sleep"), cancellationToken: cancellation.Token);
        await asked.Task.WaitAsync(Limit);
        await cancellation.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => starting.WaitAsync(Limit));
        await Task.Delay(300);
        go.SetResult();
        await UntilAsync(() => Volatile.Read(ref started) > 0, "started");
        await UntilAsync(() => Volatile.Read(ref ended) > 0, "ended");
    }

    private sealed class AllowAll : IPipelinePolicy
    {
        public PolicyDecision Decide(CreatePipeline pipeline) => PolicyDecision.Allow;

        public PolicyDecision Decide(GetCommandMetadata request) => PolicyDecision.Allow;
    }

    #endregion

    #region Server

    [Fact]
    public async Task Limit_of_shells_holds_for_clients_at_the_same_time()
    {
        var go = new TaskCompletionSource();
        await using var service = new WinRmShellService(
            async (_, _) =>
            {
                await go.Task;
                return new SimulatedPowerShell(Exercise.RunAsync);
            },
            new() { MaxShells = 2 });
        await using var server = new TestShellServer(service);
        var opening = Enumerable.Range(0, 6).Select(_ => RunspacePool.OpenAsync(new WinRmShellTransport(server.Options()))).ToArray();
        await Task.WhenAny(UntilAsync(() => opening.Count(o => o.IsFaulted) == 4, "4 refused"));
        go.SetResult();
        await UntilAsync(() => opening.All(o => o.IsCompleted), "all are answered");
        Assert.Equal(2, service.ShellCount);
        foreach (var pool in opening.Where(o => o.IsCompletedSuccessfully))
        {
            await (await pool).DisposeAsync();
        }

        // Those that failed do not count for ever.
        await using var another = await RunspacePool.OpenAsync(new WinRmShellTransport(server.Options()));
        Assert.Equal(1, service.ShellCount);
    }

    private static byte[] Fragments(Guid poolId, Guid pipelineId, params (PsrpMessageType Type, PsValue Value)[] messages) =>
        Assert.Single(new Fragmenter(32_000).Fragment(
            [.. messages.Select(m => PsrpMessage.Create(PsrpDestination.Server, m.Type, poolId, pipelineId, m.Value))]));

    private static byte[] Opening(Guid poolId, int maxRunspaces = 1) => Fragments(
        poolId, Guid.Empty,
        (PsrpMessageType.SessionCapability, SessionCapability.Default.ToValue()),
        (PsrpMessageType.InitRunspacePool, new InitRunspacePool(1, maxRunspaces, PsHostInfo.None).ToValue()));

    private static byte[] Creation(Guid poolId, Guid pipelineId, string command) => Fragments(
        poolId, pipelineId, (PsrpMessageType.CreatePipeline, new CreatePipeline([[new PsCommand(command)]]).ToValue()));

    /// <summary>A client that starts pipelines and reads nothing must not fill the memory of the server.</summary>
    [Fact]
    public async Task Output_that_nobody_takes_is_not_read_without_end()
    {
        const int Count = 300, Size = 20_000;
        var transport = new Hooked(new SimulatedPowerShell(async (pipeline, _) =>
        {
            for (var i = 0; i < Count; i++)
            {
                await pipeline.WriteAsync(new string('x', Size));
            }
        }));
        await using var service = new WinRmShellService(() => transport, new() { MaxWaitingOutput = 200_000 });
        await using var shell = new ServerShell("1", "alice", transport, service);
        var (poolId, first, second) = (Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid());
        await shell.OpenAsync(poolId, Opening(poolId, 2), default);
        await shell.CreateCommandAsync(first, Creation(poolId, first, "a"), default);
        await UntilAsync(() => Interlocked.Read(ref transport.Received) > 200_000, "output");
        await Task.Delay(300);
        Assert.InRange(Interlocked.Read(ref transport.Received), 200_000, 300_000);

        // Nothing is lost for one that reads later.
        var total = 0L;
        for (var isDone = false; !isDone;)
        {
            var answer = await shell.ReceiveAsync(first, Limit, long.MaxValue, default);
            isDone = answer.Contains("CommandState/Done", StringComparison.Ordinal);
            total += answer.Length;
        }

        Assert.InRange(total, (long)Count * Size, long.MaxValue);

        // Ending a pipeline makes room for the others.
        await shell.CreateCommandAsync(second, Creation(poolId, second, "b"), default);
        await Task.Delay(300);
        await shell.SignalAsync(second, isEnd: true, Limit, default).WaitAsync(Limit);
        await shell.SignalAsync(first, isEnd: true, Limit, default).WaitAsync(Limit);
        var third = Guid.NewGuid();
        await shell.CreateCommandAsync(third, Creation(poolId, third, "c"), default);
        Assert.Contains("rsp:Stream", await shell.ReceiveAsync(third, Limit, long.MaxValue, default), StringComparison.Ordinal);
        await shell.CloseAsync(Limit, default).WaitAsync(Limit);
    }

    /// <summary>
    /// PowerShell acknowledges a request behind the output it has already written, and a client with a single connection
    /// takes output only between its requests.
    /// </summary>
    [Fact]
    public async Task Requests_are_answered_while_output_waits()
    {
        var needed = long.MaxValue;
        Hooked? transport = null;
        Task AfterMoreOutput()
        {
            var current = transport!;
            if (needed == long.MaxValue)
            {
                return Task.CompletedTask;
            }

            var target = Interlocked.Read(ref current.Received) + needed;
            return UntilAsync(() => Interlocked.Read(ref current.Received) >= target, "more output");
        }

        transport = new Hooked(new SimulatedPowerShell(async (pipeline, token) =>
        {
            while (!token.IsCancellationRequested)
            {
                await pipeline.WriteAsync(new string('x', 20_000));
            }
        }))
        {
            OnCreate = AfterMoreOutput,
            OnSend = _ => AfterMoreOutput(),
        };
        await using var service = new WinRmShellService(() => transport, new() { MaxWaitingOutput = 200_000 });
        await using var shell = new ServerShell("1", "alice", transport, service);
        var (poolId, first, second) = (Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid());
        await shell.OpenAsync(poolId, Opening(poolId, 2), default);
        await shell.CreateCommandAsync(first, Creation(poolId, first, "a"), default);
        await UntilAsync(() => Interlocked.Read(ref transport.Received) > 200_000, "output");
        await Task.Delay(300);
        needed = 100_000;
        await shell.CreateCommandAsync(second, Creation(poolId, second, "b"), default).WaitAsync(Limit);
        for (var i = 0; i < 5; i++)
        {
            await shell.ReceiveAsync(first, Limit, long.MaxValue, default).WaitAsync(Limit);
        }

        await Task.Delay(300);
        await shell.SendAsync(second, PsrpStream.Default, Fragments(
            poolId, second, (PsrpMessageType.PipelineInput, 1)), default).WaitAsync(Limit);
        await Task.Delay(300);
        var received = Interlocked.Read(ref transport.Received);
        await Task.Delay(300);
        Assert.Equal(received, Interlocked.Read(ref transport.Received));
        await shell.CloseAsync(Limit, default).WaitAsync(Limit);
    }

    [Fact]
    public async Task Command_waits_when_nobody_takes_its_output()
    {
        const int Count = 2000;
        var written = 0;
        await using var transport = new SimulatedPowerShell(async (pipeline, _) =>
        {
            for (; written < Count; written++)
            {
                await pipeline.WriteAsync(written);
            }
        });
        var (poolId, id) = (Guid.NewGuid(), Guid.NewGuid());
        await transport.OpenAsync(poolId, Opening(poolId), default);
        await transport.CreatePipelineAsync(id, Creation(poolId, id, "a"), default);
        await UntilAsync(() => Volatile.Read(ref written) > 200, "output");
        await Task.Delay(300);
        Assert.InRange(Volatile.Read(ref written), 200, 300);
        Assert.Equal(PsPipelineState.Completed, (await OutputAsync(transport, id)).State.State);
        Assert.Equal(Count, written);
    }

    /// <summary>PowerShell must not fill the memory of a client that is busy with what it has.</summary>
    [Fact]
    public async Task Output_of_a_stream_is_not_read_without_end()
    {
        const int Count = 2000;
        var (client, server) = DuplexStream.Pair();
        await using (server)
        await using (var transport = new OutOfProcessTransport(client))
        {
            var line = System.Text.Encoding.UTF8.GetBytes(new OutOfProcessPacket(
                OutOfProcessPacketKind.Data, Guid.Empty, Data: new byte[20_000]).Encode() + "\n");
            var opening = transport.OpenAsync(Guid.NewGuid(), new byte[1], default);
            var written = 0;
            var writing = Task.Run(async () =>
            {
                await server.WriteAsync(System.Text.Encoding.UTF8.GetBytes(
                    new OutOfProcessPacket(OutOfProcessPacketKind.DataAck, Guid.Empty).Encode() + "\n"));
                for (; written < Count; written++)
                {
                    await server.WriteAsync(line);
                }
            });
            await opening.WaitAsync(Limit);
            await UntilAsync(() => Volatile.Read(ref written) > 200, "output");
            await Task.Delay(500);
            Assert.InRange(Volatile.Read(ref written), 200, 300);
            for (var i = 0; i < Count; i++)
            {
                Assert.Equal(20_000, (await transport.ReceiveAsync(default).AsTask().WaitAsync(Limit))!.Value.Data.Length);
            }

            await writing.WaitAsync(Limit);
        }
    }

    [Fact]
    public async Task Pipelines_of_a_session_are_limited()
    {
        await using var service = new WinRmShellService(() => new SimulatedPowerShell(Exercise.RunAsync), new() { MaxPipelines = 2 });
        await using var server = new TestShellServer(service);
        await using var pool = await RunspacePool.OpenAsync(new WinRmShellTransport(server.Options()));
        await using var first = await pool.StartAsync(Exercise.Command("sleep"));
        await using (await pool.StartAsync(Exercise.Command("sleep")))
        {
            var refused = await Assert.ThrowsAsync<WinRmFaultException>(() => pool.StartAsync(Exercise.Command("sleep")));
            Assert.Equal("w:QuotaLimit", refused.Fault.Subcode);
        }

        await using var third = await pool.StartAsync(Exercise.Command("sleep"));
    }

    [Fact]
    public async Task Filter_keeps_messages_whole_when_a_client_sends_them_at_once()
    {
        const int Count = 400;
        await using var transport = new FilteredTransport(new SimulatedPowerShell(Exercise.RunAsync), new AllowAll());
        var (poolId, id) = (Guid.NewGuid(), Guid.NewGuid());
        await transport.OpenAsync(poolId, Opening(poolId), default);
        var command = new CreatePipeline([[new PsCommand("sum")]]) { NoInput = false };
        await transport.CreatePipelineAsync(id, Fragments(poolId, id, (PsrpMessageType.CreatePipeline, command.ToValue())), default);
        var fragmenter = new Fragmenter(Fragmenter.HeaderSize + 20);
        var inputs = Enumerable.Range(0, Count).Select(_ => fragmenter.Fragment(
            PsrpMessage.Create(PsrpDestination.Server, PsrpMessageType.PipelineInput, poolId, id, 1))).ToArray();
        Assert.All(inputs, i => Assert.True(i.Count > 1));
        await Parallel.ForEachAsync(inputs, new ParallelOptions { MaxDegreeOfParallelism = 16 }, async (blocks, _) =>
        {
            foreach (var block in blocks)
            {
                await transport.SendAsync(id, PsrpStream.Default, block, default);
            }
        });
        await transport.SendAsync(id, PsrpStream.Default, Assert.Single(new Fragmenter(1000).Fragment(
            PsrpMessage.Create(PsrpDestination.Server, PsrpMessageType.EndOfPipelineInput, poolId, id, null))), default);
        Assert.Equal(Count, (await OutputAsync(transport, id)).Value!.AsInt32());
    }

    /// <summary>The first object of the output, if any, and how the pipeline ended.</summary>
    private static async Task<(PsValue? Value, PipelineStateMessage State)> OutputAsync(IPsrpTransport transport, Guid id)
    {
        using var limit = new CancellationTokenSource(Limit);
        var messages = new Defragmenter();
        PsValue? value = null;
        while (await transport.ReceiveAsync(limit.Token) is { } block)
        {
            if (block.PipelineId != id)
            {
                continue;
            }

            foreach (var message in messages.Add(block.Data))
            {
                if (message.Type == PsrpMessageType.PipelineOutput)
                {
                    value ??= message.ReadValue();
                }
                else if (message.Type == PsrpMessageType.PipelineState)
                {
                    return (value, PipelineStateMessage.Read(message.ReadValue()));
                }
            }
        }

        throw new EndOfStreamException();
    }

    [Fact]
    public async Task Request_to_describe_commands_is_answered_without_PowerShell()
    {
        await using var transport = new SimulatedPowerShell(Exercise.RunAsync);
        var (poolId, id) = (Guid.NewGuid(), Guid.NewGuid());
        await transport.OpenAsync(poolId, Opening(poolId), default);
        await transport.CreatePipelineAsync(
            id, Fragments(poolId, id, (PsrpMessageType.GetCommandMetadata, new GetCommandMetadata(["*"]).ToValue())), default);
        var (_, state) = await OutputAsync(transport, id);
        Assert.Equal((PsPipelineState.Failed, PsErrorCategory.NotImplemented), (state.State, state.Error!.Category));
    }

    [Fact]
    public async Task Pipeline_before_the_session_is_an_error()
    {
        var (client, server) = DuplexStream.Pair();
        await using (client)
        await using (server)
        {
            await using var shell = new SimulatedPowerShell(Exercise.RunAsync);
            var serving = OutOfProcessServer.RunAsync(server, shell);
            await client.WriteAsync(System.Text.Encoding.UTF8.GetBytes(
                new OutOfProcessPacket(OutOfProcessPacketKind.Command, Guid.NewGuid()).Encode() + "\n"));
            await client.FlushAsync();
            await Assert.ThrowsAsync<PsrpException>(() => serving.WaitAsync(Limit));
        }
    }

    #endregion
}
