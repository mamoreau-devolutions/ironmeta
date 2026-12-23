using Devolutions.IronPosh.Psrp;
using Devolutions.IronPosh.Server;
using Xunit;

namespace Devolutions.IronPosh.Tests.Server;

/// <summary>Commands for a <see cref="SimulatedPowerShell"/>, and a client that uses them all.</summary>
internal static class Exercise
{
    /// <summary>A few commands, enough to see that everything passes.</summary>
    public static async Task RunAsync(ServerPipeline pipeline, CancellationToken cancellationToken)
    {
        switch (pipeline.Text)
        {
            case "echo":
                await pipeline.WriteAsync(pipeline.Command.Statements[0][0].Parameters[0].Value);
                break;
            case "sum":
                var sum = 0;
                await foreach (var value in pipeline.ReadInputAsync(cancellationToken))
                {
                    sum += value.AsInt32()!.Value;
                }

                await pipeline.WriteAsync(sum);
                break;
            case "streams":
                await pipeline.WriteAsync(new ErrorRecord(new PsErrorRecord("bad") { Category = PsErrorCategory.InvalidData }));
                await pipeline.WriteAsync(new WarningRecord(new PsInformationalRecord("careful")));
                await pipeline.WriteAsync(new VerboseRecord(new PsInformationalRecord("more")));
                await pipeline.WriteAsync(new DebugRecord(new PsInformationalRecord("inside")));
                await pipeline.WriteAsync(new InformationRecord(new PsInformationRecord("note")));
                break;
            case "ask":
                await pipeline.CallHostAsync(PsHostMethod.WriteLine2, "a question");
                await pipeline.WriteAsync(await pipeline.CallHostAsync(PsHostMethod.ReadLine) ?? PsValue.Null);
                break;
            case "secret":
                await pipeline.WriteAsync(PsSecureString.From("from the server"));
                break;
            case "sleep":
                await pipeline.WriteAsync("sleeping");
                await Task.Delay(Timeout.Infinite, cancellationToken);
                break;
            case "nap":
                await Task.Delay(pipeline.Command.Statements[0][0].Parameters[0].Value.AsInt32()!.Value, cancellationToken);
                await pipeline.WriteAsync("awake");
                break;
            case "large":
                for (var i = 0; i < 100; i++)
                {
                    await pipeline.WriteAsync(new string((char)('a' + (i % 26)), 20_000));
                }

                break;
            default:
                throw new InvalidOperationException($"no {pipeline.Text} here");
        }
    }

    public sealed class Host : PsHost
    {
        public List<string> Written { get; } = [];

        public override void Write(string text, ConsoleColor? foreground, ConsoleColor? background) => Written.Add(text);

        public override ValueTask<string> ReadLineAsync(CancellationToken cancellationToken) => new("an answer");
    }

    public static PsPipeline Command(string name, object? argument = null)
    {
        var result = new PsPipeline().AddCommand(name);
        return argument is null ? result : result.AddArgument(argument);
    }

    /// <summary>What does the same as a command in a real PowerShell.</summary>
    public static string Script(string name) => name switch
    {
        "echo" => "param($value) $value",
        "sum" => "$sum = 0; foreach ($value in $input) { $sum += $value }; $sum",
        "ask" => "Write-Host 'a question'; Read-Host",
        "sleep" => "'sleeping'; Start-Sleep 600",
        "unknown" => "throw 'no unknown here'",
        _ => throw new ArgumentException($"no {name} here", nameof(name)),
    };

    /// <param name="pool">A pool with 3 runspaces.</param>
    /// <param name="host">The host of the pool.</param>
    public static async Task CheckAsync(RunspacePool pool, Host host)
    {
        Assert.Equal("text", (await pool.InvokeAsync(Command("echo", "text"))).Output[0].AsString());
        Assert.Equal(210, (await pool.InvokeAsync(Command("sum"), Enumerable.Range(1, 20).Cast<object?>())).Output[0].AsInt32());

        var streams = await pool.InvokeAsync(Command("streams"));
        Assert.Equal(("bad", PsErrorCategory.InvalidData), (streams.Errors[0].Message, streams.Errors[0].Category));
        Assert.Equal(
            ["careful", "more", "inside", "note"],
            [streams.Warnings[0].Message, streams.Verbose[0].Message, streams.Debug[0].Message, streams.Information[0].ToString()]);

        Assert.Equal("an answer", (await pool.InvokeAsync(Command("ask"))).Output[0].AsString());
        Assert.Equal("a question", string.Concat(host.Written).TrimEnd());

        Assert.Equal("from the server", ((PsSecureString)(await pool.InvokeAsync(Command("secret"))).Output[0]).Reveal());
        var echoed = await pool.InvokeAsync(Command("echo", PsSecureString.From("from the client")));
        Assert.Equal("from the client", ((PsSecureString)echoed.Output[0]).Reveal());

        var text = new string('x', 700_000);
        Assert.Equal(text, (await pool.InvokeAsync(Command("echo", text))).Output[0].AsString());
        Assert.Equal(100, (await pool.InvokeAsync(Command("large"))).Output.Count);

        var failed = await Assert.ThrowsAsync<PipelineFailedException>(() => pool.InvokeAsync(Command("unknown")));
        Assert.Equal("no unknown here", failed.Message);

        await using (var running = await pool.StartAsync(Command("sleep")))
        {
            await using var records = running.ReadAllAsync().GetAsyncEnumerator();
            Assert.True(await records.MoveNextAsync());
            await running.StopAsync();
            await Assert.ThrowsAsync<PipelineStoppedException>(async () => await records.MoveNextAsync());
        }

        var naps = await Task.WhenAll(Enumerable.Range(0, 6).Select(_ => pool.InvokeAsync(Command("nap", 50))));
        Assert.All(naps, n => Assert.Equal("awake", n.Output[0].AsString()));
        Assert.Equal(3, await pool.GetAvailableRunspacesAsync());
        Assert.True(await pool.SetMaxRunspacesAsync(1));
    }
}
