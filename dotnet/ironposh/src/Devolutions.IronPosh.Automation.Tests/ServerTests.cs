using System.Diagnostics;
using System.Globalization;
using System.Management.Automation;
using System.Management.Automation.Remoting;
using System.Management.Automation.Runspaces;
using System.Net;
using System.Security;
using Devolutions.IronMeta.Security;
using Devolutions.IronPosh.Server;
using Devolutions.IronPosh.Tests.Server;
using Devolutions.IronWmi.WinRm;
using Xunit;

namespace Devolutions.IronPosh.Automation.Tests;

using RunspacePool = System.Management.Automation.Runspaces.RunspacePool;

/// <summary>PowerShell itself as the client of our own server.</summary>
public class ServerTests
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(30);

    private static TestShellServer Server() => new(() => new SimulatedPowerShell(Exercise.RunAsync));

    private static int Shells(TestShellServer server) => ((WinRmShellService)server.Service).ShellCount;

    internal static async Task<PSDataCollection<PSObject>> InvokeAsync(RunspacePool pool, Action<PowerShell> commands)
    {
        using var shell = PowerShell.Create();
        shell.RunspacePool = pool;
        commands(shell);
        return await shell.InvokeAsync().WaitAsync(Limit);
    }

    /// <summary>What an application does: it opens a pool as PowerShell suggests, and runs commands at the same time.</summary>
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(6)]
    public async Task Pool_runs_commands_at_the_same_time(int connections)
    {
        await using var server = Server();
        using (var pool = RunspaceFactory.CreateRunspacePool(1, 4, new WinRmConnectionInfo(server.Options(connections))))
        {
            await Task.Factory.FromAsync(pool.BeginOpen, pool.EndOpen, null).WaitAsync(Limit);
            Assert.Equal(RunspacePoolState.Opened, pool.RunspacePoolStateInfo.State);
            Assert.Equal(1, Shells(server));

            var results = await Task.WhenAll(Enumerable.Range(0, 20).Select(i =>
                InvokeAsync(pool, p => p.AddCommand("echo").AddArgument($"number {i}"))));
            Assert.Equal(Enumerable.Range(0, 20).Select(i => $"number {i}"), results.Select(r => (string)r[0].BaseObject));

            var naps = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => InvokeAsync(pool, p => p.AddCommand("nap").AddArgument(50))));
            Assert.All(naps, n => Assert.Equal("awake", n[0].BaseObject));
        }

        Assert.Equal(0, Shells(server));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(5)]
    public async Task Values_and_streams_pass(int connections)
    {
        await using var server = Server();
        using var pool = RunspaceFactory.CreateRunspacePool(1, 3, new WinRmConnectionInfo(server.Options(connections)));
        await pool.OpenAsync().WaitAsync(Limit);

        var text = new string('x', 700_000);
        Assert.Equal(text, (await InvokeAsync(pool, p => p.AddCommand("echo").AddArgument(text)))[0].BaseObject);
        Assert.Equal(100, (await InvokeAsync(pool, p => p.AddCommand("large"))).Count);

        var secret = new NetworkCredential("", "from the client").SecurePassword;
        var echoed = (await InvokeAsync(pool, p => p.AddCommand("echo").AddArgument(secret)))[0].BaseObject;
        Assert.Equal("from the client", new NetworkCredential("", (SecureString)echoed).Password);
        var received = (await InvokeAsync(pool, p => p.AddCommand("secret")))[0].BaseObject;
        Assert.Equal("from the server", new NetworkCredential("", (SecureString)received).Password);

        using (var shell = PowerShell.Create())
        {
            shell.RunspacePool = pool;
            shell.AddCommand("streams");
            await shell.InvokeAsync().WaitAsync(Limit);
            Assert.Equal(ErrorCategory.InvalidData, shell.Streams.Error[0].CategoryInfo.Category);
            Assert.Equal(
                ["bad", "careful", "more", "inside", "note"],
                [
                    shell.Streams.Error[0].Exception.Message, shell.Streams.Warning[0].Message, shell.Streams.Verbose[0].Message,
                    shell.Streams.Debug[0].Message, shell.Streams.Information[0].MessageData.ToString()!,
                ]);
        }

        using (var shell = PowerShell.Create())
        {
            shell.RunspacePool = pool;
            shell.AddCommand("sum");
            using var input = new PSDataCollection<int>(Enumerable.Range(1, 200));
            input.Complete();
            Assert.Equal(20_100, (await shell.InvokeAsync(input).WaitAsync(Limit))[0].BaseObject);
        }

        var failed = await Assert.ThrowsAsync<RemoteException>(() => InvokeAsync(pool, p => p.AddCommand("unknown")));
        Assert.Equal("no unknown here", failed.Message);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(5)]
    public async Task Pipeline_is_stopped(int connections)
    {
        await using var server = Server();
        using var pool = RunspaceFactory.CreateRunspacePool(1, 1, new WinRmConnectionInfo(server.Options(connections)));
        await pool.OpenAsync().WaitAsync(Limit);
        using (var shell = PowerShell.Create())
        {
            shell.RunspacePool = pool;
            shell.AddCommand("sleep");
            using var output = new PSDataCollection<PSObject>();
            var started = new TaskCompletionSource();
            output.DataAdded += (_, _) => started.TrySetResult();
            var running = shell.InvokeAsync<PSObject, PSObject>(null, output);
            await started.Task.WaitAsync(Limit);
            await Task.Run(shell.Stop).WaitAsync(Limit);
            await Assert.ThrowsAnyAsync<RuntimeException>(() => running.WaitAsync(Limit));
            Assert.Equal(PSInvocationState.Stopped, shell.InvocationStateInfo.State);
        }

        // Its runspace is free for the next one.
        Assert.Equal("text", (await InvokeAsync(pool, p => p.AddCommand("echo").AddArgument("text")))[0].BaseObject);
    }

    /// <summary>Asking for something of the pool right after it was opened waits for ever after <c>BeginOpen</c>.</summary>
    [Fact]
    public async Task Pool_can_be_used_at_once_after_opening()
    {
        await using var server = Server();
        using var pool = RunspaceFactory.CreateRunspacePool(1, 3, new WinRmConnectionInfo(server.Options()));
        var available = Task.Run(async () =>
        {
            await pool.OpenAsync();
            return pool.GetAvailableRunspaces();
        });
        Assert.Equal(3, await available.WaitAsync(Limit));
        Assert.True(await Task.Run(() => pool.SetMaxRunspaces(5)).WaitAsync(Limit));
    }

    [Fact]
    public async Task Host_answers()
    {
        await using var server = Server();
        var host = new TestHost();
        using var pool = RunspaceFactory.CreateRunspacePool(1, 1, new WinRmConnectionInfo(server.Options()), host);
        await pool.OpenAsync().WaitAsync(Limit);
        Assert.Equal("an answer", (await InvokeAsync(pool, p => p.AddCommand("ask")))[0].BaseObject);
        Assert.Contains("a question", host.Interface.Written);
    }

    [Fact]
    public async Task Single_runspace_works()
    {
        await using var server = Server();
        using var runspace = RunspaceFactory.CreateRunspace(new WinRmConnectionInfo(server.Options()));
        await Task.Run(runspace.Open).WaitAsync(Limit);
        Assert.Equal("server.test", runspace.ConnectionInfo.ComputerName);
        using var shell = PowerShell.Create();
        shell.Runspace = runspace;
        shell.AddCommand("echo").AddArgument(5);
        Assert.Equal(5, (await shell.InvokeAsync().WaitAsync(Limit))[0].BaseObject);
    }

    [Fact]
    public async Task Refused_account_is_an_error()
    {
        await using var server = Server();
        var info = new WinRmConnectionInfo(server.Options())
        {
            Credential = new PSCredential("alice", new NetworkCredential("", "wrong").SecurePassword),
        };
        using var pool = RunspaceFactory.CreateRunspacePool(1, 1, info);
        var watch = Stopwatch.StartNew();
        var failed = await Assert.ThrowsAsync<PSRemotingTransportException>(() => pool.OpenAsync().WaitAsync(Limit));
        Assert.IsType<WinRmException>(failed.InnerException);
        Assert.Equal(RunspacePoolState.Broken, pool.RunspacePoolStateInfo.State);
        Assert.InRange(watch.Elapsed, TimeSpan.Zero, TimeSpan.FromSeconds(10));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(5)]
    public async Task Lost_connection_ends_pool_and_pipelines(int connections)
    {
        await using var server = Server();
        using var pool = RunspaceFactory.CreateRunspacePool(1, 2, new WinRmConnectionInfo(server.Options(connections)));
        await pool.OpenAsync().WaitAsync(Limit);
        var running = InvokeAsync(pool, p => p.AddCommand("sleep"));
        await Task.Delay(500);
        await server.DisposeAsync();
        var watch = Stopwatch.StartNew();
        await Assert.ThrowsAnyAsync<RuntimeException>(() => running);
        for (; pool.RunspacePoolStateInfo.State == RunspacePoolState.Opened; await Task.Delay(20))
        {
            Assert.True(watch.Elapsed < Limit);
        }

        Assert.Equal(RunspacePoolState.Broken, pool.RunspacePoolStateInfo.State);
        await Task.Run(pool.Dispose).WaitAsync(Limit);
    }

    [Fact]
    public async Task Opening_is_canceled()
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
        using var pool = RunspaceFactory.CreateRunspacePool(1, 1, new WinRmConnectionInfo(server.Options()));
        using var cancellation = new CancellationTokenSource();
        var opening = pool.OpenAsync(cancellation.Token);
        await asked.Task.WaitAsync(Limit);
        await cancellation.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => opening.WaitAsync(Limit));
        go.SetResult();
        await Task.Delay(500);
        for (var watch = Stopwatch.StartNew(); service.ShellCount > 0; await Task.Delay(20))
        {
            Assert.True(watch.Elapsed < Limit);
        }
    }

    [Fact]
    public void Properties_show_the_options()
    {
        var info = new WinRmConnectionInfo(new()
        {
            Connection = new()
            {
                ServerName = "one.test",
                Credential = new NetworkCredential("user", "password", "DOMAIN"),
                Authentication = WinRmAuthentication.Kerberos,
                Backend = SecurityBackend.Portable,
            },
            OperationTimeout = TimeSpan.FromSeconds(20),
        });
        Assert.Equal(("one.test", "DOMAIN\\user", AuthenticationMechanism.Kerberos, 20_000), (
            info.ComputerName, info.Credential!.UserName, info.AuthenticationMechanism, info.OperationTimeout));

        info.ComputerName = "two.test";
        info.Credential = null;
        info.AuthenticationMechanism = AuthenticationMechanism.Credssp;
        info.OperationTimeout = 30_000;
        info.IdleTimeout = 120_000;
        Assert.Equal("en-US", info.UICulture.Name);
        info.UICulture = CultureInfo.GetCultureInfo("fr-CA");
        foreach (var options in new[] { info.Options, ((WinRmConnectionInfo)info.Clone()).Options })
        {
            var connection = options.Connection;
            Assert.Equal(("two.test", null, true, WinRmAuthentication.CredSsp), (
                connection.ServerName, connection.Credential, connection.UseCurrentUser, connection.Authentication));
            Assert.Equal((TimeSpan.FromSeconds(30), TimeSpan.FromMinutes(2)), (options.OperationTimeout, options.IdleTimeout));
            Assert.Equal("fr-CA", options.Locale);
            Assert.Equal(SecurityBackend.Portable, connection.Backend);
        }

        Assert.Throws<NotSupportedException>(() => info.AuthenticationMechanism = AuthenticationMechanism.Digest);
    }

    /// <summary>The security library of Windows, for all connections of a pool.</summary>
    [SkippableTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Windows_logs_in_by_choice(bool isCurrentUser)
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "only Windows has its SSPI");
        var alice = new NetworkCredential("alice", "password", "EXAMPLE");
        await using var server = new TestShellServer(new WinRmShellService(() => new SimulatedPowerShell(Exercise.RunAsync)), alice)
        {
            AllowUnencrypted = false,
        };
        var backends = new SecurityBackends();
        var options = server.Options(5, WinRmAuthentication.Ntlm);
        var info = new WinRmConnectionInfo(options with
        {
            Connection = options.Connection with { Backend = SecurityBackend.System, SecurityContextFactory = backends },
        })
        {
            Credential = isCurrentUser ? null : new PSCredential("EXAMPLE\\alice", alice.SecurePassword),
        };
        if (isCurrentUser)
        {
            await NetworkUser.RunAsync(alice, UseAsync);
        }
        else
        {
            await UseAsync();
        }

        async Task UseAsync()
        {
            using var pool = RunspaceFactory.CreateRunspacePool(1, 3, info);
            await pool.OpenAsync().WaitAsync(Limit);
            await Task.WhenAll(Enumerable.Range(0, 3).Select(_ => InvokeAsync(pool, p => p.AddCommand("nap").AddArgument(200))))
                .WaitAsync(Limit);
            Assert.InRange(backends.Used.Count, 2, 5);
            Assert.All(backends.Used, b => Assert.Equal(SecurityBackend.System, b));
        }
    }

    /// <summary>The result is there: that the server does not answer any more must not hold it up for a minute.</summary>
    [Fact]
    public async Task Result_does_not_wait_for_a_lost_connection()
    {
        await using var server = new TestShellServer(() => new SimulatedPowerShell(Exercise.RunAsync))
        {
            OnConnect = TestShellServer.LoseFirstEnd(),
        };
        using var pool = RunspaceFactory.CreateRunspacePool(1, 1, new WinRmConnectionInfo(server.Options()));
        await pool.OpenAsync();
        for (var i = 0; i < 3; i++)
        {
            using var shell = PowerShell.Create();
            shell.RunspacePool = pool;
            shell.AddCommand("echo").AddArgument(i);
            Assert.Equal(i, (await shell.InvokeAsync().WaitAsync(TimeSpan.FromSeconds(20)))[0].BaseObject);
        }
    }

    /// <summary>Commands, their input and their output, whose connections are lost.</summary>
    [Fact]
    public async Task Robust_connections_lose_nothing()
    {
        var (isOpen, requests, cuts) = (false, 0, 0);
        await using var server = new TestShellServer(() => new SimulatedPowerShell(Exercise.RunAsync))
        {
            RobustConnections = true,
            OnConnect = TestShellServer.CutDuring(r => Volatile.Read(ref isOpen)
                && (r.Contains("shell/Command<", StringComparison.Ordinal) || r.Contains("shell/Send<", StringComparison.Ordinal)
                    || r.Contains("shell/Receive<", StringComparison.Ordinal))
                && Interlocked.Increment(ref requests) % 3 == 0 && Interlocked.Increment(ref cuts) > 0),
        };
        var info = new WinRmConnectionInfo(server.Options(3) with { RobustConnections = true });
        using var pool = RunspaceFactory.CreateRunspacePool(1, 1, info);
        await pool.OpenAsync();
        Volatile.Write(ref isOpen, true);
        for (var i = 0; i < 5; i++)
        {
            using var shell = PowerShell.Create();
            shell.RunspacePool = pool;
            using var input = new PSDataCollection<int>(Enumerable.Range(1, 20));
            input.Complete();
            shell.AddCommand("sum");
            Assert.Equal(210, Assert.Single(await shell.InvokeAsync(input).WaitAsync(Limit)).BaseObject);
            Assert.Equal(100, (await InvokeAsync(pool, p => p.AddCommand("large"))).Count);
        }

        Assert.NotEqual(0, cuts);
    }

    /// <summary>As with PowerShell's own client, the pipeline fails, and says why: nobody knows whether it still runs.</summary>
    [Fact]
    public async Task Lost_stop_is_an_error()
    {
        var stops = 0;
        await using var server = new TestShellServer(() => new SimulatedPowerShell(Exercise.RunAsync))
        {
            RobustConnections = true,
            OnConnect = connected => connected with
            {
                Stream = new CutStream(
                    new LosingStream(connected.Stream, IsStop), r => IsStop(r) && Interlocked.Increment(ref stops) > 0, isAnswered: false),
            },
        };
        static bool IsStop(string request) => request.Contains("signal/crtl_c", StringComparison.Ordinal);
        using var pool = RunspaceFactory.CreateRunspacePool(
            1, 1, new WinRmConnectionInfo(server.Options() with { RobustConnections = true }));
        await pool.OpenAsync();
        using var shell = PowerShell.Create();
        shell.RunspacePool = pool;
        shell.AddCommand("sleep");
        using var output = new PSDataCollection<PSObject>();
        var written = new TaskCompletionSource();
        output.DataAdded += (_, _) => written.TrySetResult();
        var running = shell.InvokeAsync<PSObject, PSObject>(null, output);
        await written.Task.WaitAsync(Limit);
        await Task.Run(shell.Stop).WaitAsync(Limit);
        await Assert.ThrowsAnyAsync<Exception>(() => running.WaitAsync(Limit));
        Assert.Equal(1, stops);
        Assert.Contains("which may still run", $"{shell.InvocationStateInfo.Reason}", StringComparison.Ordinal);
        Assert.Equal("text", (await InvokeAsync(pool, p => p.AddCommand("echo").AddArgument("text")))[0].BaseObject);
    }
}
