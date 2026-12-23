using System.Diagnostics;
using System.Net;
using Devolutions.IronPosh.Proxy;
using Devolutions.IronPosh.Psrp;
using Devolutions.IronPosh.Server;
using Devolutions.IronPosh.WinRm;
using Xunit;

namespace Devolutions.IronPosh.Tests.Server;

public class ProxyTests
{
    private const string ServerUser = "service", ServerPassword = "only the proxy knows";

    private sealed class AllowAll : IPipelinePolicy
    {
        public PolicyDecision Decide(CreatePipeline pipeline) => PolicyDecision.Allow;
    }

    /// <summary>A server that only the proxy can sign in to, and the proxy in front of it.</summary>
    private static (TestShellServer Proxy, TestShellServer Server, List<string> Users) Start(IPipelinePolicy policy)
    {
        var users = new List<string>();
        var server = new TestShellServer(
            new WinRmShellService((request, _) =>
            {
                users.Add(request.Client.Name);
                return ValueTask.FromResult<IPsrpTransport?>(new SimulatedPowerShell(Exercise.RunAsync));
            }),
            new NetworkCredential(ServerUser, ServerPassword));
        var upstream = server.Options();
        upstream = upstream with
        {
            Connection = upstream.Connection with { Credential = new NetworkCredential(ServerUser, ServerPassword) },
        };
        var proxy = new TestShellServer(new WinRmShellService((request, _) =>
        {
            users.Add(request.Client.Name);
            return ValueTask.FromResult<IPsrpTransport?>(new FilteredTransport(
                new WinRmShellTransport(upstream with { ConfigurationName = request.ConfigurationName }), policy));
        }));
        return (proxy, server, users);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(4)]
    public async Task Everything_passes_with_other_credentials(int connections)
    {
        var (proxy, server, users) = Start(new AllowAll());
        await using var ofProxy = proxy;
        await using var ofServer = server;
        var host = new Exercise.Host();
        await using var pool = await RunspacePool.OpenAsync(
            new WinRmShellTransport(proxy.Options(connections)), new() { Host = host, MaxRunspaces = 3 });
        await Exercise.CheckAsync(pool, host);
        Assert.Equal(["alice", ServerUser], users);
        await pool.CloseAsync();
        Assert.Equal(0, ((WinRmShellService)server.Service).ShellCount);
    }

    [Fact]
    public async Task Refused_pipelines_do_not_reach_the_server()
    {
        var (proxy, server, _) = Start(new AllowedCommandsPolicy("Echo", "sum"));
        await using var ofProxy = proxy;
        await using var ofServer = server;
        await using var pool = await RunspacePool.OpenAsync(new WinRmShellTransport(proxy.Options()));
        Assert.Equal(1, (await pool.InvokeAsync(Exercise.Command("echo", 1))).Output[0].AsInt32());

        var refused = await Assert.ThrowsAsync<PipelineFailedException>(() => pool.InvokeAsync(Exercise.Command("streams")));
        Assert.Equal("the command streams is not allowed", refused.Message);
        Assert.Equal(PsErrorCategory.PermissionDenied, refused.ErrorRecord!.Category);
        var script = await Assert.ThrowsAsync<PipelineFailedException>(
            () => pool.InvokeAsync(PsPipeline.Script("echo 1" + new string(' ', 800_000)), [1, 2]));
        Assert.Equal("scripts are not allowed", script.Message);
        var second = Exercise.Command("echo", 1).AddCommand("streams");
        await Assert.ThrowsAsync<PipelineFailedException>(() => pool.InvokeAsync(second));

        Assert.Equal(1, (await pool.InvokeAsync(Exercise.Command("echo", 1))).Output[0].AsInt32());
    }

    private static readonly Guid s_pool = Guid.NewGuid(), s_pipeline = Guid.NewGuid();
    private static readonly Fragmenter s_fragmenter = new(1000);

    private static byte[][] Blocks(PsrpMessageType type, Guid pipeline, PsValue? value, Guid? pool = null) =>
        [.. s_fragmenter.Fragment(PsrpMessage.Create(PsrpDestination.Server, type, pool ?? s_pool, pipeline, value))];

    private static PsValue Create(string command) =>
        new CreatePipeline([[new PsCommand(command)]]) { NoInput = false }.ToValue();

    /// <summary>A filter in front of a session, as a client opened it.</summary>
    private static async Task<(FilteredTransport Filter, List<string> Seen)> OpenAsync(IPipelinePolicy policy)
    {
        var seen = new List<string>();
        var filter = new FilteredTransport(
            new SimulatedPowerShell(async (pipeline, cancellationToken) =>
            {
                lock (seen)
                {
                    seen.Add(pipeline.Text);
                }

                await foreach (var _ in pipeline.ReadInputAsync(cancellationToken))
                {
                }
            }),
            policy);
        var init = new InitRunspacePool(1, 5, PsHostInfo.OfRunspacePool).ToValue();
        var first = s_fragmenter.Fragment(
            PsrpMessage.Create(PsrpDestination.Server, PsrpMessageType.SessionCapability, s_pool, Guid.Empty, SessionCapability.Default.ToValue()));
        await filter.OpenAsync(s_pool, first[0], default);
        foreach (var block in Blocks(PsrpMessageType.InitRunspacePool, Guid.Empty, init))
        {
            await filter.SendAsync(Guid.Empty, PsrpStream.Default, block, default);
        }

        return (filter, seen);
    }

    [Fact]
    public async Task Messages_in_wrong_places_are_not_forwarded()
    {
        var policy = new AllowedCommandsPolicy("good");
        var bad = Create("bad");
        var good = Blocks(PsrpMessageType.CreatePipeline, s_pipeline, Create("good"));

        // On the stream of the session.
        await CheckAsync(async f => await SendAsync(f, Guid.Empty, Blocks(PsrpMessageType.CreatePipeline, s_pipeline, bad)));
        await CheckAsync(async f => await SendAsync(f, Guid.Empty, Blocks(PsrpMessageType.CreatePipeline, Guid.Empty, bad)));

        // For another pipeline, or another pool.
        await CheckAsync(async f => await CreateAsync(f, s_pipeline, Blocks(PsrpMessageType.CreatePipeline, Guid.NewGuid(), bad)));
        await CheckAsync(async f => await CreateAsync(f, s_pipeline, Blocks(PsrpMessageType.CreatePipeline, s_pipeline, bad, Guid.NewGuid())));

        // After one that was allowed.
        await CheckAsync(
            async f =>
            {
                await CreateAsync(f, s_pipeline, good);
                await SendAsync(f, s_pipeline, Blocks(PsrpMessageType.CreatePipeline, s_pipeline, bad));
            },
            "good");
        await CheckAsync(
            async f =>
            {
                await CreateAsync(f, s_pipeline, good);
                await CreateAsync(f, s_pipeline, Blocks(PsrpMessageType.CreatePipeline, s_pipeline, bad));
            },
            "good");

        // Instead of the command.
        await CheckAsync(async f => await CreateAsync(f, s_pipeline, Blocks(PsrpMessageType.PipelineInput, s_pipeline, 1)));
        await CheckAsync(async f =>
        {
            await f.CreatePipelineAsync(s_pipeline, default, default);
            await f.SendAsync(s_pipeline, PsrpStream.PromptResponse, Blocks(PsrpMessageType.CreatePipeline, s_pipeline, 1)[0], default);
        });

        async Task CheckAsync(Func<FilteredTransport, Task> send, params string[] expected)
        {
            var (filter, seen) = await OpenAsync(policy);
            await using (filter)
            {
                await Assert.ThrowsAsync<PsrpException>(() => send(filter));
                await AssertSeenAsync(expected, seen);
            }
        }
    }

    [Fact]
    public async Task Server_gets_what_the_policy_saw()
    {
        // The same property twice: which one counts would be up to the reader.
        var data = System.Text.Encoding.UTF8.GetString(
            PsrpMessage.Create(PsrpDestination.Server, PsrpMessageType.CreatePipeline, s_pool, s_pipeline, Create("bad")).Data.Span);
        var twice = data.Replace("<S N=\"Cmd\">bad</S>", "<S N=\"Cmd\">bad</S><S N=\"Cmd\">good</S>");
        Assert.NotEqual(data, twice);
        var (filter, seen) = await OpenAsync(new AllowedCommandsPolicy("good"));
        await using (filter)
        {
            var message = new PsrpMessage(
                PsrpDestination.Server, PsrpMessageType.CreatePipeline, s_pool, s_pipeline, System.Text.Encoding.UTF8.GetBytes(twice));
            await CreateAsync(filter, s_pipeline, [.. s_fragmenter.Fragment(message)]);
            await AssertSeenAsync(["good"], seen);
        }
    }

    /// <summary>Waits for what is expected, which starts on another thread, and a little more for what is not.</summary>
    private static async Task AssertSeenAsync(string[] expected, List<string> seen)
    {
        for (var watch = Stopwatch.StartNew(); Count() < expected.Length && watch.Elapsed < TimeSpan.FromSeconds(20);)
        {
            await Task.Delay(10);
        }

        await Task.Delay(50);
        lock (seen)
        {
            Assert.Equal(expected, seen);
        }

        int Count()
        {
            lock (seen)
            {
                return seen.Count;
            }
        }
    }

    [Fact]
    public async Task Policies_that_fail_refuse()
    {
        var refused = new List<string>();
        await using var filter = new FilteredTransport(
            new SimulatedPowerShell(Exercise.RunAsync), new PolicyChain(new AllowAll(), new Broken()))
        {
            OnRefused = (_, reason) => refused.Add(reason),
        };
        await using var pool = await RunspacePool.OpenAsync(filter);
        await Assert.ThrowsAsync<PipelineFailedException>(() => pool.InvokeAsync(Exercise.Command("echo", 1)));
        Assert.Equal(["it could not be checked"], refused);
    }

    private sealed class Broken : IPipelinePolicy
    {
        public PolicyDecision Decide(CreatePipeline pipeline) => throw new InvalidOperationException("out of order");
    }

    private static async Task CreateAsync(FilteredTransport filter, Guid id, byte[][] blocks)
    {
        await filter.CreatePipelineAsync(id, blocks[0], default);
        await SendAsync(filter, id, blocks[1..]);
    }

    private static async Task SendAsync(FilteredTransport filter, Guid id, byte[][] blocks)
    {
        foreach (var block in blocks)
        {
            await filter.SendAsync(id, PsrpStream.Default, block, default);
        }
    }
}
