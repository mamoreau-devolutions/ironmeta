using System.Collections.Concurrent;
using System.Net.Security;
using System.Reflection;
using System.Runtime.Versioning;
using System.Security.Principal;
using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronMeta.Security;
using Devolutions.IronPosh.Psrp;
using Devolutions.IronPosh.Server;
using Devolutions.IronPosh.WinRm;
using Devolutions.IronWmi.WinRm;
using Xunit;

namespace Devolutions.IronPosh.Tests.Server;

/// <summary>
/// An application that impersonates a Windows user while it uses a session. <see cref="WindowsUser.RunAsync"/> checks that the
/// thread has its user back whenever a call returns.
/// </summary>
[SupportedOSPlatform("windows")]
public class ImpersonationTests
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(30);

    /// <summary>
    /// Loads all assemblies first. The runtime loads them when code first needs them, as the user of the thread: the
    /// anonymous user may not read them, and the runtime keeps that failure for the rest of the process.
    /// </summary>
    static ImpersonationTests()
    {
        var names = new HashSet<string>();
        var assemblies = new Stack<Assembly>([typeof(ImpersonationTests).Assembly]);
        while (assemblies.TryPop(out var assembly))
        {
            foreach (var name in assembly.GetReferencedAssemblies())
            {
                if (names.Add(name.FullName))
                {
                    assemblies.Push(Assembly.Load(name));
                }
            }
        }
    }

    /// <summary>Who impersonates, and whether other threads do too.</summary>
    public static TheoryData<WindowsUserKind, bool> Users => new()
    {
        { WindowsUserKind.Identified, false },
        { WindowsUserKind.Anonymous, false },
        { WindowsUserKind.LoggedOn, false },
        { WindowsUserKind.Identified, true },
        { WindowsUserKind.LoggedOn, true },
    };

    public static TheoryData<WindowsUserKind, bool, int, WinRmAuthentication, bool> Sessions
    {
        get
        {
            var result = new TheoryData<WindowsUserKind, bool, int, WinRmAuthentication, bool>();
            foreach (var user in Users)
            {
                result.Add((WindowsUserKind)user[0], (bool)user[1], 5, WinRmAuthentication.Ntlm, false);
                result.Add((WindowsUserKind)user[0], (bool)user[1], 5, WinRmAuthentication.Negotiate, false);
                result.Add((WindowsUserKind)user[0], (bool)user[1], 5, WinRmAuthentication.Ntlm, true);
            }

            // Slower: a single connection waits for output a second at a time.
            result.Add(WindowsUserKind.Anonymous, false, 1, WinRmAuthentication.Ntlm, false);
            result.Add(WindowsUserKind.LoggedOn, true, 1, WinRmAuthentication.Ntlm, false);
            result.Add(WindowsUserKind.Anonymous, false, 1, WinRmAuthentication.Basic, true);
            return result;
        }
    }

    private static readonly Func<Func<Task<object?>>, Task<object?>> AsProcess = static work => work();

    internal static Func<Func<Task<object?>>, Task<object?>> As(WindowsUserKind kind, bool flows) =>
        work => WindowsUser.RunAsync(kind, flows, work);

    /// <summary>Notes who is asked.</summary>
    internal sealed class Host : PsHost
    {
        public ConcurrentQueue<(string? User, TokenImpersonationLevel Level)> Callers { get; } = new();

        public override void Write(string text, ConsoleColor? foreground, ConsoleColor? background) => Note();

        public override ValueTask<string> ReadLineAsync(CancellationToken cancellationToken)
        {
            Note();
            return new("an answer");
        }

        public void Note() => Callers.Enqueue(OperatingSystem.IsWindows() ? WindowsUser.Current : default);
    }

    /// <summary>All that a caller does, each on a thread that has to have its user back.</summary>
    /// <param name="run">Runs something as the caller.</param>
    /// <param name="transport">A new session.</param>
    /// <param name="options">The host, and at least 2 runspaces.</param>
    /// <param name="isReal">Whether it is a real PowerShell, or one with the commands of <see cref="Exercise"/>.</param>
    internal static async Task UseAsync(
        Func<Func<Task<object?>>, Task<object?>> run, Func<IPsrpTransport> transport, RunspacePoolOptions options, bool isReal = false)
    {
        PsPipeline Command(string name, object? argument = null)
        {
            var result = isReal ? PsPipeline.Script(Exercise.Script(name)) : new PsPipeline().AddCommand(name);
            return argument is null ? result : result.AddArgument(argument);
        }

        var pool = (RunspacePool)(await run(async () => await RunspacePool.OpenAsync(transport(), options)).WaitAsync(Limit))!;
        await using (pool)
        {
            Assert.Equal("text", (await InvokeAsync(Command("echo", "text"))).AsString());
            Assert.Equal("from the client", ((PsSecureString)await InvokeAsync(
                Command("echo", PsSecureString.From("from the client")))).Reveal());
            Assert.Equal("an answer", (await InvokeAsync(Command("ask"))).AsString());
            Assert.Equal(5050, (await InvokeAsync(Command("sum"), Enumerable.Range(1, 100).Cast<object?>())).AsInt32());

            // Input as it comes.
            var running = (RunningPipeline)(await run(async () => await pool.StartAsync(Command("sum"), true)))!;
            for (var i = 0; i < 3; i++)
            {
                await run(() => DoneAsync(running.WriteInputAsync(7))).WaitAsync(Limit);
            }

            await run(() => DoneAsync(running.CompleteInputAsync())).WaitAsync(Limit);
            await run(() => DoneAsync(running.Completion)).WaitAsync(Limit);
            await run(() => DoneAsync(running.DisposeAsync().AsTask())).WaitAsync(Limit);

            // Errors, and what is given up.
            await run(() => DoneAsync(Assert.ThrowsAsync<PipelineFailedException>(
                () => pool.InvokeAsync(Command("unknown"))))).WaitAsync(Limit);
            using var cancellation = new CancellationTokenSource(300);
            await run(() => DoneAsync(Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => pool.InvokeAsync(Command("sleep"), cancellationToken: cancellation.Token)))).WaitAsync(Limit);
            await run(async () => await pool.GetAvailableRunspacesAsync()).WaitAsync(Limit);
            await run(() => DoneAsync(pool.CloseAsync())).WaitAsync(Limit);

            async Task<PsValue> InvokeAsync(PsPipeline pipeline, IEnumerable<object?>? input = null) =>
                ((PipelineResult)(await run(async () => await pool.InvokeAsync(pipeline, input)).WaitAsync(Limit))!).Output[0];
        }
    }

    private static async Task<object?> DoneAsync(Task task)
    {
        await task;
        return null;
    }

    [SkippableTheory]
    [MemberData(nameof(Sessions))]
    public async Task Session_works_and_calls_the_host_as_the_caller(
        WindowsUserKind kind, bool flows, int connections, WinRmAuthentication authentication, bool isTls)
    {
        SkipIfNotWindows();
        using var certificate = isTls ? TestShellServer.NewCertificate() : null;
        await using var server = new TestShellServer(() => new SimulatedPowerShell(Exercise.RunAsync))
        {
            Certificate = certificate is null ? null : SslStreamCertificateContext.Create(certificate, null, offline: true),
            RequireChannelBinding = isTls && authentication != WinRmAuthentication.Basic,
        };
        var host = new Host();
        WinRmShellTransport Transport()
        {
            var options = server.Options(connections, authentication);
            return new(options with
            {
                Connection = options.Connection with
                {
                    TlsOptions = new()
                    {
                        // The application is asked as the caller too.
                        CertificateValidationCallback = (_, given, _, _) =>
                        {
                            host.Note();
                            return given?.GetCertHashString() == certificate?.Thumbprint;
                        },
                    },
                },
            });
        }

        await UseAsync(AsProcess, Transport, new() { Host = host, MaxRunspaces = 2 });
        var process = Assert.Single(host.Callers.Distinct());
        Assert.Equal(TokenImpersonationLevel.None, process.Level);

        host.Callers.Clear();
        var run = As(kind, flows);
        await UseAsync(run, Transport, new() { Host = host, MaxRunspaces = 2 });
        (string? User, TokenImpersonationLevel Level) caller = default;
        await run(() =>
        {
            caller = WindowsUser.Current;
            return Task.FromResult<object?>(null);
        });
        Assert.Equal(flows ? caller : process, Assert.Single(host.Callers.Distinct()));
        Assert.Empty(server.Failures);
    }

    /// <summary>A pool may be opened by one and used by others.</summary>
    [SkippableTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Pipeline_calls_the_host_as_who_started_it(bool isInOrder)
    {
        SkipIfNotWindows();
        var (first, second) = (new Host(), new Host());
        await using var one = await RunspacePool.OpenAsync(
            new SimulatedPowerShell(Exercise.RunAsync), new() { Host = first, CallHostInOrder = isInOrder });
        await using var other = (RunspacePool)(await As(WindowsUserKind.LoggedOn, true)(async () => await RunspacePool.OpenAsync(
            new SimulatedPowerShell(Exercise.RunAsync), new() { Host = second, CallHostInOrder = isInOrder })))!;
        var caller = ((string?, TokenImpersonationLevel))(await As(WindowsUserKind.LoggedOn, true)(async () =>
        {
            await one.InvokeAsync(Exercise.Command("ask"));
            return WindowsUser.Current;
        }))!;
        await other.InvokeAsync(Exercise.Command("ask"));
        Assert.Equal(caller, Assert.Single(first.Callers.Distinct()));
        Assert.Equal(TokenImpersonationLevel.None, Assert.Single(second.Callers.Distinct()).Level);
    }

    /// <summary>A pipeline that waited for a runspace runs as who created it, and not as who had the runspace before.</summary>
    [SkippableFact]
    public async Task Waiting_pipeline_runs_as_who_created_it()
    {
        SkipIfNotWindows();
        var levels = new ConcurrentQueue<TokenImpersonationLevel>();
        await using var pool = await RunspacePool.OpenAsync(new SimulatedPowerShell(async (pipeline, cancellationToken) =>
        {
            levels.Enqueue(WindowsUser.Current.Level);
            await Exercise.RunAsync(pipeline, cancellationToken);
        }));
        var first = Task.Run(() => As(WindowsUserKind.LoggedOn, true)(
            async () => await pool.InvokeAsync(Exercise.Command("nap", 500))));
        for (; levels.IsEmpty; await Task.Delay(10))
        {
        }

        await pool.InvokeAsync(Exercise.Command("echo", "text")).WaitAsync(Limit);
        await first;
        Assert.Equal([false, true], levels.Select(l => l == TokenImpersonationLevel.None));
    }

    /// <summary>What an application keeps to itself does not come from somebody else instead.</summary>
    [Fact]
    public async Task Callers_who_suppress_the_flow_are_not_mixed_up()
    {
        var local = new AsyncLocal<string?>();
        CallerContext context;
        using (ExecutionContext.SuppressFlow())
        {
            context = new CallerContext();
        }

        local.Value = "somebody else's";
        var found = "nothing";
        await context.Start(async () =>
        {
            await Task.Yield();
            found = local.Value;
        });
        Assert.Null(found);
        Assert.False(ExecutionContext.IsFlowSuppressed());
        local.Value = "the caller's";
        context = new CallerContext();
        local.Value = "somebody else's";
        context.Run(() => found = local.Value);
        Assert.Equal("the caller's", found);
        Assert.Equal("somebody else's", local.Value);
    }

    /// <summary>The current user is not one who can log in: that is an error, and nobody else logs in instead.</summary>
    [SkippableTheory]
    [InlineData(WindowsUserKind.Identified, false)]
    [InlineData(WindowsUserKind.Anonymous, false)]
    [InlineData(WindowsUserKind.Identified, true)]
    public async Task Current_user_who_cannot_log_in_is_an_error(WindowsUserKind kind, bool flows)
    {
        SkipIfNotWindows();
        await using var server = new TestShellServer(() => new SimulatedPowerShell(Exercise.RunAsync));
        var options = server.Options(5, WinRmAuthentication.Ntlm);
        options = options with { Connection = options.Connection with { Credential = null, UseCurrentUser = true } };
        var error = (Exception?)await As(kind, flows)(async () =>
            await Record.ExceptionAsync(() => RunspacePool.OpenAsync(new WinRmShellTransport(options)))).WaitAsync(Limit);
        Assert.Contains("impersonat", Assert.IsType<SecurityContextException>(error).Message, StringComparison.Ordinal);
        Assert.Equal(0, ((WinRmShellService)server.Service).ShellCount);
    }

    private static void SkipIfNotWindows() => Skip.IfNot(OperatingSystem.IsWindows(), "only Windows has users to impersonate");
}
