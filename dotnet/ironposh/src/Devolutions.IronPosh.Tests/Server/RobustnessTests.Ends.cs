using System.Collections.Concurrent;
using System.Text;
using Devolutions.IronPosh.Proxy;
using Devolutions.IronPosh.Psrp;
using Devolutions.IronPosh.Server;
using Devolutions.IronPosh.WinRm;
using Devolutions.IronWmi.WinRm.Server;
using Devolutions.IronWmi.WsMan;
using Xunit;

namespace Devolutions.IronPosh.Tests.Server;

/// <summary>What must end when one side stops, waits or refuses.</summary>
public partial class RobustnessTests
{
    /// <summary>Changes or refuses requests, and sees the answers.</summary>
    private sealed class Watched(IWinRmService inner) : IWinRmService, IAsyncDisposable
    {
        public Func<string, string?> Refuse { get; init; } = _ => null;

        public ConcurrentBag<int> Sizes { get; } = [];

        public IWinRmSession OpenSession(ClientIdentity identity) => new Session(this, inner.OpenSession(identity));

        public ValueTask DisposeAsync() => ((IAsyncDisposable)inner).DisposeAsync();

        private sealed class Session(Watched service, IWinRmSession inner) : IWinRmSession
        {
            public async Task<string> RespondAsync(string envelope, CancellationToken cancellationToken)
            {
                if (service.Refuse(envelope) is { } subcode)
                {
                    return Inspect.FaultEnvelope("", WinRmShellService.Refuse(subcode, "refused").Fault);
                }

                var answer = await inner.RespondAsync(envelope, cancellationToken);
                service.Sizes.Add(Encoding.UTF8.GetByteCount(answer));
                return answer;
            }

            public ValueTask DisposeAsync() => inner.DisposeAsync();
        }
    }

    /// <summary>The server may have too much to do for the user just when the session is closed.</summary>
    [Fact]
    public async Task Closing_that_is_refused_for_a_moment_leaves_no_shell()
    {
        var refused = 0;
        var service = new WinRmShellService(() => new SimulatedPowerShell(Exercise.RunAsync));
        await using var server = new TestShellServer(new Watched(service)
        {
            Refuse = e => e.Contains("transfer/Delete<", StringComparison.Ordinal) && Interlocked.Increment(ref refused) == 1
                ? "w:QuotaLimit" : null,
        });
        await using (var pool = await RunspacePool.OpenAsync(new WinRmShellTransport(server.Options())))
        {
            await pool.CloseAsync();
        }

        await UntilAsync(() => service.ShellCount == 0, "closed");
        Assert.Equal(2, refused);
    }

    /// <summary>Asks the user in a way that cannot be canceled, as <see cref="System.Console.ReadLine"/> does.</summary>
    private sealed class StubbornHost(bool isBlocking) : PsHost
    {
        public TaskCompletionSource Asked { get; } = new();

        public ManualResetEventSlim Answered { get; } = new();

        public override async ValueTask<string> ReadLineAsync(CancellationToken cancellationToken)
        {
            Asked.TrySetResult();
            if (isBlocking)
            {
                Answered.Wait(TimeSpan.FromMinutes(1), CancellationToken.None);
            }
            else
            {
                await Task.Run(() => Answered.Wait(TimeSpan.FromMinutes(1)), CancellationToken.None);
            }

            return "late";
        }
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task Host_that_does_not_answer_does_not_hold_up_a_canceled_pipeline(bool isBlocking, bool isInOrder)
    {
        var host = new StubbornHost(isBlocking);
        await using var pool = await RunspacePool.OpenAsync(
            new SimulatedPowerShell(Exercise.RunAsync), new() { Host = host, CallHostInOrder = isInOrder });
        try
        {
            using var cancellation = new CancellationTokenSource();
            var asking = Task.Run(() => pool.InvokeAsync(Exercise.Command("ask"), cancellationToken: cancellation.Token));
            await host.Asked.Task.WaitAsync(Limit);
            await cancellation.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => asking.WaitAsync(TimeSpan.FromSeconds(10)));

            // The session goes on.
            Assert.Equal(1, (await pool.InvokeAsync(Exercise.Command("echo", 1)).WaitAsync(Limit)).Output[0].AsInt32());
        }
        finally
        {
            host.Answered.Set();
        }
    }

    /// <summary>The input may come from a user, or from a queue that nobody fills any more.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Input_that_does_not_come_does_not_hold_up_the_pipeline(bool isCanceled)
    {
        using var go = new ManualResetEventSlim();
        IEnumerable<object?> Input()
        {
            yield return 1;
            go.Wait(TimeSpan.FromMinutes(1));
        }

        await using var pool = await RunspacePool.OpenAsync(new SimulatedPowerShell(async (pipeline, token) =>
        {
            await foreach (var value in pipeline.ReadInputAsync(token))
            {
                await pipeline.WriteAsync(value);
                if (!isCanceled)
                {
                    break;
                }
            }
        }));
        try
        {
            using var cancellation = new CancellationTokenSource();
            var invoking = Task.Run(() => pool.InvokeAsync("x", Input(), cancellation.Token));
            if (isCanceled)
            {
                await Task.Delay(300);
                await cancellation.CancelAsync();
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => invoking.WaitAsync(TimeSpan.FromSeconds(10)));
            }
            else
            {
                Assert.Equal(1, (await invoking.WaitAsync(TimeSpan.FromSeconds(10))).Output[0].AsInt32());
            }
        }
        finally
        {
            go.Set();
        }
    }

    /// <summary>
    /// PowerShell forgets a pipeline that is stopped between its announcement and its first data, without a word: the
    /// client would wait for its end for ever.
    /// </summary>
    [Fact]
    public async Task Stop_does_not_overtake_the_pipeline_on_a_stream()
    {
        var (client, server) = DuplexStream.Pair();
        await using (server)
        await using (var transport = new OutOfProcessTransport(client))
        {
            var id = Guid.NewGuid();
            var reader = new LineReader(server);
            var opening = transport.OpenAsync(Guid.NewGuid(), new byte[1], default);
            Assert.Equal(OutOfProcessPacketKind.Data, (await ReadAsync()).Kind);
            await WriteAsync(server, new OutOfProcessPacket(OutOfProcessPacketKind.DataAck, Guid.Empty));
            await opening.WaitAsync(Limit);

            var creating = transport.CreatePipelineAsync(id, new byte[1], default);
            Assert.Equal(OutOfProcessPacketKind.Command, (await ReadAsync()).Kind);
            var stopping = transport.SignalAsync(id, default);
            await Task.Delay(100);
            await WriteAsync(server, new OutOfProcessPacket(OutOfProcessPacketKind.CommandAck, id));
            Assert.Equal(OutOfProcessPacketKind.Data, (await ReadAsync()).Kind);
            await WriteAsync(server, new OutOfProcessPacket(OutOfProcessPacketKind.DataAck, id));
            await creating.WaitAsync(Limit);
            Assert.Equal(OutOfProcessPacketKind.Signal, (await ReadAsync()).Kind);
            await WriteAsync(server, new OutOfProcessPacket(OutOfProcessPacketKind.SignalAck, id));
            await stopping.WaitAsync(Limit);

            async Task<OutOfProcessPacket> ReadAsync()
            {
                using var limit = new CancellationTokenSource(Limit);
                return OutOfProcessPacket.Decode((await reader.ReadLineAsync(limit.Token))!);
            }
        }
    }

    /// <summary>The same behind the proxy, when the pipeline is too large for one block.</summary>
    [Fact]
    public async Task Stop_does_not_overtake_the_pipeline_behind_the_filter()
    {
        var steps = new ConcurrentQueue<string>();
        var (isCreating, go) = (new TaskCompletionSource(), new TaskCompletionSource());
        Task Step(string name)
        {
            steps.Enqueue(name);
            return Task.CompletedTask;
        }

        await using var filter = new FilteredTransport(
            new Hooked(new SimulatedPowerShell((_, token) => Task.Delay(Timeout.Infinite, token)))
            {
                OnCreate = () =>
                {
                    isCreating.TrySetResult();
                    return go.Task;
                },
                OnSend = _ => Step("send"),
                OnSignal = () => Step("signal"),
            },
            new AllowAll());
        var (poolId, id) = (Guid.NewGuid(), Guid.NewGuid());
        await filter.OpenAsync(poolId, Opening(poolId), default);
        var command = new CreatePipeline([[new PsCommand(new string('x', 40_000))]]);
        var blocks = new Fragmenter(filter.MaxFragmentSize).Fragment(
            PsrpMessage.Create(PsrpDestination.Server, PsrpMessageType.CreatePipeline, poolId, id, command.ToValue()));
        Assert.Equal(2, blocks.Count);
        await filter.CreatePipelineAsync(id, blocks[0], default);
        var creating = filter.SendAsync(id, PsrpStream.Default, blocks[1], default);
        await isCreating.Task.WaitAsync(Limit);
        var stopping = filter.SignalAsync(id, default);
        go.SetResult();
        await Task.WhenAll(creating, stopping).WaitAsync(Limit);
        Assert.Equal(PsPipelineState.Stopped, (await OutputAsync(filter, id)).State.State);
        Assert.Equal(["send", "signal"], steps);
    }

    /// <summary>A connection that breaks in the middle of a packet is lost, and not a PowerShell that talks nonsense.</summary>
    [Fact]
    public async Task Packet_that_is_cut_is_a_lost_connection()
    {
        await using var shell = new SimulatedPowerShell(Exercise.RunAsync);
        var (client, server) = DuplexStream.Pair();
        var serving = OutOfProcessServer.RunAsync(server, shell);
        await client.WriteAsync(Encoding.UTF8.GetBytes($"<Data Stream='Default' PSGuid='{Guid.Empty}'>AAAA"));
        await client.DisposeAsync();
        await Assert.ThrowsAsync<EndOfStreamException>(() => serving.WaitAsync(Limit));
    }
}
