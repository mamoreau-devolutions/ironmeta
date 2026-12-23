using Devolutions.IronPosh.Psrp;
using Devolutions.IronPosh.Server;
using Devolutions.IronPosh.WinRm;
using Xunit;

namespace Devolutions.IronPosh.Tests.Server;

/// <summary>What the clients of our servers must get, however a pipeline or a session ends.</summary>
public partial class RobustnessTests
{
    /// <summary>The error of a pipeline may have a secret in it, such as the credential that a command could not use.</summary>
    [Fact]
    public async Task Error_with_a_secret_ends_the_pipeline()
    {
        await using var pool = await RunspacePool.OpenAsync(new SimulatedPowerShell((pipeline, _) => pipeline.Text == "bad"
            ? throw new PipelineFailedException(new PsErrorRecord("no") { TargetObject = PsSecureString.From("secret") })
            : Task.CompletedTask));
        var error = await Assert.ThrowsAsync<PipelineFailedException>(() => pool.InvokeAsync("bad").WaitAsync(TimeSpan.FromSeconds(10)));
        Assert.Equal("no", error.Message);
        Assert.Equal("secret", ((PsSecureString)error.ErrorRecord!.TargetObject!).Reveal());

        // The only runspace is free again.
        await pool.InvokeAsync("good").WaitAsync(TimeSpan.FromSeconds(10));
    }

    /// <summary>One that cannot be written: its secret has the key of another session.</summary>
    [Fact]
    public async Task Error_that_cannot_be_sent_ends_the_pipeline()
    {
        var other = PsSecureString.FromCipherText(new byte[16]);
        await using var pool = await RunspacePool.OpenAsync(new SimulatedPowerShell(async (pipeline, _) =>
        {
            await pipeline.WriteAsync(PsSecureString.From("so that there is a key"));
            throw new PipelineFailedException(new PsErrorRecord("no") { TargetObject = other });
        }));
        for (var i = 0; i < 2; i++)
        {
            var error = await Assert.ThrowsAsync<PipelineFailedException>(() => pool.InvokeAsync("x").WaitAsync(TimeSpan.FromSeconds(10)));
            Assert.Equal("no", error.Message);
        }
    }

    /// <summary>The answer to a question must not wait behind input that is only read after it.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Question_is_answered_while_much_input_waits(bool isWinRm)
    {
        const int Count = 30;
        SimulatedPowerShell Shell() => new(async (pipeline, token) =>
        {
            await Task.Delay(1000, token);
            var answer = await pipeline.CallHostAsync(PsHostMethod.ReadLine);
            var count = 0;
            await foreach (var _ in pipeline.ReadInputAsync(token))
            {
                count++;
            }

            await pipeline.WriteAsync($"{answer} {count}");
        });
        await using var winRm = new TestShellServer(Shell);
        await using var shell = Shell();
        var (client, server) = DuplexStream.Pair();
        var serving = isWinRm ? Task.CompletedTask : OutOfProcessServer.RunAsync(server, shell);
        await using (var pool = await RunspacePool.OpenAsync(
            isWinRm ? new WinRmShellTransport(winRm.Options(1)) : new OutOfProcessTransport(client),
            new() { Host = new Exercise.Host() }))
        {
            var item = new string('x', 1 << 20);
            var result = await pool.InvokeAsync("x", Enumerable.Repeat((object?)item, Count)).WaitAsync(TimeSpan.FromSeconds(30));
            Assert.Equal($"an answer {Count}", result.Output[0].AsString());
        }

        await serving.WaitAsync(Limit);
    }

    /// <summary>A script may end the process it runs in: what it wrote before must arrive, as it does without WinRM.</summary>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(4)]
    public async Task Last_output_arrives_when_the_session_ends(int connections)
    {
        const int Count = 60;
        SimulatedPowerShell? shell = null;
        SimulatedPowerShell Shell() => shell = new(async (pipeline, _) =>
        {
            for (var i = 0; i < Count; i++)
            {
                await pipeline.WriteAsync($"{i} {new string('x', 20_000)}");
            }

            shell!.Abort("the process ended");
            await Task.Delay(Timeout.Infinite, _);
        });
        await using var server = new TestShellServer(Shell);
        await using var pool = await RunspacePool.OpenAsync(
            connections == 0 ? Shell() : new WinRmShellTransport(server.Options(connections)));
        await using var running = await pool.StartAsync("x");
        var received = new List<int>();
        await Assert.ThrowsAsync<RunspacePoolException>(async () =>
        {
            using var limit = new CancellationTokenSource(Limit);
            await foreach (var record in running.ReadAllAsync(limit.Token))
            {
                received.Add(int.Parse(((OutputRecord)record).Value.ToString()!.Split(' ')[0]));
            }
        });
        Assert.Equal(Enumerable.Range(0, Count), received);
        await pool.Closed.WaitAsync(Limit);
    }

    /// <summary>A command that cannot be stopped must not hold up the client that closes the session.</summary>
    [Fact]
    public async Task Shell_that_cannot_be_disposed_does_not_hold_up_its_client()
    {
        var go = new TaskCompletionSource();
        var server = new TestShellServer(() => new SimulatedPowerShell((_, _) => go.Task));
        try
        {
            var options = server.Options() with { OperationTimeout = TimeSpan.FromSeconds(1) };
            var pool = await RunspacePool.OpenAsync(new WinRmShellTransport(options));
            var running = await pool.StartAsync("x");
            await pool.CloseAsync().WaitAsync(TimeSpan.FromSeconds(10));
            Assert.Equal(0, ((WinRmShellService)server.Service).ShellCount);
        }
        finally
        {
            go.TrySetResult();
            await server.DisposeAsync();
        }
    }

    /// <summary>A client says how much it takes; WinRM 2 takes 150 KB.</summary>
    [Fact]
    public async Task Answers_are_as_small_as_the_client_wants()
    {
        const int Max = 150 * 1024;
        var service = new Watched(new WinRmShellService(() => new SimulatedPowerShell(Exercise.RunAsync)));
        await using var server = new TestShellServer(service);
        await using var pool = await RunspacePool.OpenAsync(
            new WinRmShellTransport(server.Options() with { MaxEnvelopeSize = Max }));
        Assert.Equal(100, (await pool.InvokeAsync(Exercise.Command("large"))).Output.Count);
        Assert.InRange(service.Sizes.Max(), 50_000, Max);
    }

    /// <summary>One request that fails is not the end of the other pipelines.</summary>
    [Fact]
    public async Task Stop_that_fails_behind_a_stream_server_leaves_the_session()
    {
        await using var shell = new SimulatedPowerShell(Exercise.RunAsync);
        var (client, server) = DuplexStream.Pair();
        var serving = OutOfProcessServer.RunAsync(server, new Hooked(shell)
        {
            OnSignal = () => throw new WinRmRequestLostException("the connection was lost", new IOException()),
        });
        await using (var pool = await RunspacePool.OpenAsync(new OutOfProcessTransport(client), new() { MaxRunspaces = 2 }))
        {
            await using var running = await pool.StartAsync(Exercise.Command("sleep"));
            _ = running.StopAsync();
            Assert.Equal("text", (await pool.InvokeAsync(Exercise.Command("echo", "text"))).Output[0].AsString());
            var error = await Assert.ThrowsAsync<PipelineFailedException>(() => running.Completion.WaitAsync(Limit));
            Assert.Equal("the connection was lost", error.Message);
            await pool.CloseAsync();
        }

        await serving.WaitAsync(Limit);
    }
}
